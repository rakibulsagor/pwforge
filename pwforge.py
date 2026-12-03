#!/usr/bin/env python3
"""
pwforge - password candidate generator

Turns facts about a client (name, nickname, pet, city, birthday, words,
numbers) into password guesses, or into a few readable password ideas.

Two very different outputs:
  * a wordlist  - many likely guesses, best first, for checking your own
                  accounts with your permission
  * suggestions - a short list of memorable passwords built from the same
                  facts, with a strength score

The random mode is the safe one: passwords that are not based on the
client at all.

Run `pwforge` with no arguments for the menu.

NOTE: passwords built from personal facts are guessable by anyone who knows
those facts. This is the same category of tool as CUPP. Use the wordlist only
on accounts you own or are allowed to test.

Usage:
    pwforge
    pwforge --name John --nickname Johnny --dob 1998-05-21 --city Dhaka \
        --pet Max --words snowflake cookie --nums 7 2024 \
        -o john_passwords.txt
    pwforge --name John --pet Max --recommend
    pwforge --name John --dob 1998-05-21 --check 'John1998!'
    pwforge --random chars --random-count 3
    pwforge --profile john --format json -o john.json
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import re
import secrets
import shutil
import string
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime
from functools import lru_cache
from pathlib import Path

VERSION = "3.3.1"

CONFIG_PATH = Path(os.environ.get("PWFORGE_CONFIG", "~/.pwforgerc")).expanduser()
PROFILE_DIR = Path(os.environ.get("PWFORGE_PROFILES", "~/.pwforge/profiles")).expanduser()

# --------------------------------------------------------------------------- art
BANNER = r"""
██████╗ ██╗    ██╗███████╗ ██████╗ ██████╗  ██████╗ ███████╗
██╔══██╗██║    ██║██╔════╝██╔═══██╗██╔══██╗██╔════╝ ██╔════╝
██████╔╝██║ █╗ ██║█████╗  ██║   ██║██████╔╝██║  ███╗█████╗
██╔═══╝ ██║███╗██║██╔══╝  ██║   ██║██╔══██╗██║   ██║██╔══╝
██║     ╚███╔███╔╝██║     ╚██████╔╝██║  ██║╚██████╔╝███████╗
╚═╝      ╚══╝╚══╝ ╚═╝      ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝
""".strip("\n")

BANNER_PLAIN = r"""
 +==========================================================+
 |                                                          |
 |   P W F O R G E                                          |
 |                                                          |
 |   password candidate generator                           |
 |                                                          |
 +==========================================================+
""".strip("\n")

C_RESET = "\033[0m"
C_BOLD = "\033[1m"
C_DIM = "\033[2m"
C_RED = "\033[31m"
C_GREEN = "\033[32m"
C_YELLOW = "\033[33m"
C_CYAN = "\033[36m"
C_BRIGHT_CYAN = "\033[96m"

VERDICT_COLORS = {
    "weak": C_RED,
    "fair": C_YELLOW,
    "strong": C_GREEN,
    "excellent": C_CYAN,
}

# ------------------------------------------------------------------- text tools
LEET_LIGHT = str.maketrans({"a": "@", "e": "3", "i": "1", "o": "0", "s": "$"})
LEET_HEAVY = str.maketrans(
    {"a": "4", "e": "3", "i": "!", "o": "0", "s": "5", "t": "7", "g": "9", "b": "8", "l": "1"}
)

_UNLEET_L = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "l", "0": "o", "$": "s",
                           "5": "s", "!": "i", "7": "t", "9": "g", "8": "b"})
_UNLEET_I = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "0": "o", "$": "s",
                           "5": "s", "!": "i", "7": "t", "9": "g", "8": "b"})

_LEET_DIGITS = frozenset("43105798")
_SYMBOL_LEET = str.maketrans({"@": "a", "$": "s", "!": "i"})


def unleet_variants(text: str) -> set[str]:
    """Lowercase readings of text with leet characters expanded."""
    low = text.lower()
    return {low, low.translate(_UNLEET_L), low.translate(_UNLEET_I)}


def word_variants(seed: str, *, leet: bool = True, max_len: int = 32) -> list[str]:
    """Useful spellings of one word, most plausible first."""
    raw = seed.strip()
    if not raw:
        return []

    out: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        if 2 <= len(value) <= max_len and value not in seen:
            seen.add(value)
            out.append(value)

    low = raw.lower()
    add(low)
    add(raw[:1].upper() + low[1:])
    add(raw)
    add(raw.upper())
    if leet:
        add(low.translate(LEET_LIGHT))
        add(low.translate(LEET_HEAVY))
    return out


# ------------------------------------------------------------------------- dates
MONTHS = ("jan", "feb", "mar", "apr", "may", "jun",
          "jul", "aug", "sep", "oct", "nov", "dec")

DATE_FORMATS = (
    "%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y", "%d.%m.%Y",
    "%Y/%m/%d", "%Y%m%d", "%d%m%Y", "%b %d %Y", "%d %b %Y",
)


def parse_dob(raw: str) -> datetime | None:
    """Best-effort date parser; day-first for ambiguous numeric dates."""
    value = (raw or "").strip()
    if not value:
        return None
    for fmt in DATE_FORMATS:
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    if re.fullmatch(r"\d{4}", value):
        return datetime(int(value), 1, 1)
    return None


def date_tokens(value: datetime) -> list[str]:
    """Numeric and month-name spellings of one date, most common first."""
    day = f"{value.day:02d}"
    month = f"{value.month:02d}"
    short_year = f"{value.year % 100:02d}"
    year = f"{value.year}"
    mon = MONTHS[value.month - 1]

    candidates = [
        year, short_year,
        day + month + year, day + month + short_year,
        month + day + year, month + day + short_year,
        year + month + day,
        day + month, month + day,
        day + mon, mon + day, day + mon + short_year, mon,
        f"{day}.{month}.{year}", f"{day}-{month}-{year}",
        f"{day}_{month}_{year}", f"{day}/{month}/{year}",
        f"{day}.{month}.{short_year}",
    ]

    out: list[str] = []
    seen: set[str] = set()
    for item in candidates:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


# ----------------------------------------------------------------------- profile
@dataclass(frozen=True)
class Seed:
    text: str
    kind: str
    priority: int


@dataclass
class Profile:
    label: str = ""
    name: str = ""
    nickname: str = ""
    surname: str = ""
    partner: str = ""
    pets: list[str] = field(default_factory=list)
    kids: list[str] = field(default_factory=list)
    city: str = ""
    country: str = ""
    street: str = ""
    company: str = ""
    team: str = ""
    dob: str = ""
    anniversary: str = ""
    words: list[str] = field(default_factory=list)
    nums: list[str] = field(default_factory=list)
    house: str = ""
    phone: str = ""
    email: str = ""
    favorite_color: str = ""
    favorite_band: str = ""
    favorite_food: str = ""
    car: str = ""
    postal: str = ""
    birthplace: str = ""
    zodiac: str = ""
    siblings: list[str] = field(default_factory=list)
    old_passwords: list[str] = field(default_factory=list)

    SCALAR_FIELDS = ("label", "name", "nickname", "surname", "partner", "city",
                     "country", "street", "company", "team", "dob", "anniversary",
                     "house", "phone", "email", "favorite_color", "favorite_band",
                     "favorite_food", "car", "postal", "birthplace", "zodiac")
    LIST_FIELDS = ("pets", "kids", "words", "nums", "siblings", "old_passwords")

    @classmethod
    def from_dict(cls, data: dict) -> "Profile":
        if not isinstance(data, dict):
            raise ValueError("profile must be a JSON object")
        aliases = {
            "keywords": "words", "numbers": "nums", "birthdate": "dob",
            "birthday": "dob", "date_of_birth": "dob", "phone_last4": "phone",
            "children": "kids", "pet": "pets", "word": "words",
            "employer": "company", "school": "company", "sports_team": "team",
            "favourite_team": "team", "colour": "favorite_color",
            "color": "favorite_color", "favourite_colour": "favorite_color",
            "favourite_color": "favorite_color", "favorite_colour": "favorite_color",
            "band": "favorite_band", "favourite_band": "favorite_band",
            "food": "favorite_food", "favourite_food": "favorite_food",
            "zip": "postal", "zip_code": "postal", "postcode": "postal",
            "sibling": "siblings", "old_password": "old_passwords",
            "star_sign": "zodiac",
        }
        profile = cls()
        for key, value in data.items():
            key = aliases.get(key, key)
            if key in cls.LIST_FIELDS:
                if isinstance(value, str):
                    value = re.split(r"[,;]", value)
                elif not isinstance(value, (list, tuple, set)):
                    value = [value]
                items = [str(item).strip() for item in value if str(item).strip()]
                setattr(profile, key, items)
            elif key in cls.SCALAR_FIELDS and value is not None:
                setattr(profile, key, str(value).strip())
        return profile

    def to_dict(self) -> dict:
        data: dict = {}
        for key in self.SCALAR_FIELDS:
            value = getattr(self, key)
            if value:
                data[key] = value
        for key in self.LIST_FIELDS:
            value = getattr(self, key)
            if value:
                data[key] = list(value)
        return data

    def seeds(self, *, include_dates: bool = True) -> list[Seed]:
        """Every fact worth turning into password material, best first."""
        out: list[Seed] = []

        def add(text: str, kind: str, priority: int) -> None:
            text = "".join((text or "").split())
            if text:
                out.append(Seed(text, kind, priority))

        parts = [part for part in self.name.split() if part]
        if parts:
            add("".join(parts), "name", 1)
            add(parts[0], "name", 1)
            add(parts[-1], "name", 1)
            if len(parts) > 1:
                add("".join(part[0] for part in parts), "name", 2)

        add(self.nickname, "nickname", 1)
        add(self.surname, "surname", 1)
        add(self.partner, "person", 2)
        for kid in self.kids:
            add(kid, "person", 2)
        for pet in self.pets:
            add(pet, "pet", 2)
        for word in self.words:
            add(word, "word", 2)

        add(self.company, "org", 3)
        add(self.team, "org", 3)
        add(self.email, "email", 2)
        if "@" in self.email:
            add(self.email.split("@", 1)[0], "email", 2)
        add(self.favorite_color, "word", 2)
        add(self.favorite_band, "word", 2)
        add(self.favorite_food, "word", 2)
        add(self.car, "word", 2)
        add(self.zodiac, "word", 3)
        for sibling in self.siblings:
            add(sibling, "person", 2)
        for old in self.old_passwords:
            add(old, "old", 1)
        add(self.birthplace, "place", 4)
        add(self.city, "place", 4)
        add(self.country, "place", 4)
        add(self.street, "place", 4)

        if include_dates:
            for raw in (self.dob, self.anniversary):
                if not raw:
                    continue
                parsed = parse_dob(raw)
                if parsed is None:
                    add(raw, "date", 4)
                else:
                    for token in date_tokens(parsed):
                        add(token, "date", 4)

        for value in (self.house, self.phone, self.postal, *self.nums):
            add(value, "number", 3)

        return self._dedupe(out)

    @staticmethod
    def _dedupe(seeds: list[Seed]) -> list[Seed]:
        seen: set[str] = set()
        out: list[Seed] = []
        for seed in seeds:
            key = seed.text.lower()
            if key not in seen:
                seen.add(key)
                out.append(seed)
        return out

    def word_seeds(self) -> list[Seed]:
        return [seed for seed in self.seeds(include_dates=False) if seed.kind != "number"]

    def is_empty(self) -> bool:
        return not self.seeds()

    def summary(self) -> str:
        bits: list[str] = []
        if self.name:
            bits.append(self.name)
        elif self.nickname:
            bits.append(self.nickname)
        if self.city:
            bits.append(self.city)
        if self.dob:
            bits.append(self.dob)
        if self.pets:
            bits.append(", ".join(self.pets))
        return " · ".join(bits) or "empty"


# ------------------------------------------------------------------------- pools
COMMON_SUFFIXES = (
    "1", "123", "1234", "!", "12345", "12", "21", "0", "69", "007",
    "11", "22", "99", "13", "101", "111", "666", "777", "999", "2025",
    "2024", "2026", "@", "#", "!!", "1!", "123!", "@123", "01", "07",
    "09", "10", "100", "2000", "2020", "2021", "2022", "2023", "_1",
)

DEFAULT_SYMBOLS = ("!", "@", "#", "$", "_", "-", ".", "?", "*")

COMMON_PASSWORDS = frozenset("""
123456 password 12345678 qwerty 123456789 12345 1234 111111 1234567 dragon
123123 baseball abc123 football monkey letmein shadow master 666666 qwertyuiop
123321 mustang 1234567890 michael 654321 superman 1qaz2wsx 7777777 121212
000000 qazwsx 123qwe killer trustno1 jordan jennifer zxcvbnm asdfgh hunter
buster soccer harley batman andrew tigger sunshine iloveyou 2000 charlie
robert thomas hockey ranger daniel starwars klaster 112233 george computer
michelle jessica pepper 1111 zxcvbn 555555 11111111 131313 freedom 777777
pass maggie 159753 aaaaaa ginger princess joshua cheese amanda summer love
ashley 6969 nicole chelsea biteme matthew access yankees 987654321 dallas
austin thunder taylor matrix william corvette hello martin heather secret
merlin diamond 1234qwer gfhjkm hammer silver 222222 88888888 anthony
justin test bailey q1w2e3r4t5 patrick internet scooter orange 11111 golfer
cookie richard samantha bigdog guitar jackson whatever mickey chicken sparky
snoopy maverick phoenix camouflage sexy peanut morgan welcome falcon cowboy
ferrari samsung andrea smokey steelers joseph mercedes dakota arsenal eagles
melissa boomer booboo spider nascar monster tigers yellow xxxxxx 123123123
gateway marina diablo bulldog qwer1234 compaq purple hardcore banana junior
hannah 123654 porsche lakers iceman money cowboys 987654 london tennis
999999 ncc1701 coffee scooby 0000 miller boston q1w2e3r4 brandon yamaha
chester mother forever johnny edward 333333 oliver redsox player nikita
knight fender barney midnight please brandy chicago badboy iwantu slayer
rangers charles angel flower bigdaddy rabbit wizard bigdick jasper enter
rachel chris steven winner adidas 313131 marine ghbdtn fishing cocacola
""".split())

FILLER_WORDS = """
otter willow copper meadow lantern velvet harbor pepper maple rocket canyon
plum thunder marble basket cricket dragon falcon ginger island jacket
kettle ladder magnet napkin oyster paddle quiver rabbit saddle turtle umbrella
violet walnut yonder zephyr amber beacon candle dolphin ember forest glacier
honey igloo jigsaw kitten lemon muffin nectar onion pebble quartz ribbon
teapot urchin wagon yarrow zebra anchor blossom cinder dusk eclipse
frost garnet hollow ivory jasmine kelp lagoon mica nimbus oasis prairie
quill raven saffron tulip upland vapor wispy yucca zinnia acorn basil
bramble cactus daisy elm fern grove hazel iris juniper lilac moss nettle
oak pine reed sage thorn vine birch cedar dogwood spruce aspen
badger beaver bobcat cougar coyote ferret gecko heron ibis jackal koala
lemur llama marmot newt ocelot panda quail raccoon seal tapir vole walrus
yak alpaca bison camel donkey elk fox goat hare iguana jaguar lynx mole
narwhal orca pony quokka rhino sheep toad viper wolf wombat
apple apricot banana berry cherry coconut date fig grape guava kiwi lemon
mango melon olive papaya peach pear plum quince raisin starfruit tomato
almond cashew chestnut peanut pecan pistachio walnut bread butter cheese
cream honey jam molasses mustard pepper salt sugar vanilla vinegar
""".split()

_COMMON_LOWER = frozenset(word.lower() for word in COMMON_PASSWORDS)


def number_pool(profile: Profile) -> list[str]:
    """Ordered numeric endings: profile numbers, dates, common values, years."""
    out: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        value = str(value).strip()
        if value and value.isdigit() and len(value) <= 8 and value not in seen:
            seen.add(value)
            out.append(value)

    for seed in profile.seeds():
        if seed.kind in {"number", "date"}:
            add(seed.text)

    for value in ("1", "123", "1234", "12345", "0", "12", "21", "69", "007",
                  "111", "666", "777", "786", "999", "101", "11", "22", "33",
                  "99", "100", "1000", "123456", "654321", "1212", "1122",
                  "6969", "1313", "2000", "2020", "2021", "2022", "2023",
                  "2024", "2025", "2026"):
        add(value)

    for value in range(100):
        add(str(value))
    for year in range(1950, 2027):
        add(str(year))
    return out


def suffix_pool(profile: Profile, *, special: bool = True) -> list[str]:
    """Ordered endings to append to a base word."""
    numbers = number_pool(profile)
    symbols = list(DEFAULT_SYMBOLS) if special else []

    out: list[str] = [""]
    seen: set[str] = {""}

    def add(value: str) -> None:
        if value not in seen:
            seen.add(value)
            out.append(value)

    for value in COMMON_SUFFIXES:
        add(value)
    for value in numbers:
        add(value)
    for value in symbols:
        add(value)
    for number in numbers[:10]:
        for symbol in symbols[:4]:
            add(number + symbol)
            add(symbol + number)
    return out


# ----------------------------------------------------------------------- scoring
_POOL = {"lower": 26, "upper": 26, "digit": 10, "symbol": 33}

_KEYBOARD = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890",
             "qazwsx", "1qaz2wsx", "!@#$%^&*")
_SEQUENCE = "abcdefghijklmnopqrstuvwxyz0123456789"

_WORD_BITS = 10.0
_LETTER_BITS = 4.7
_DIGIT_BITS = 3.32
_SYMBOL_BITS = 2.5
_MAX_WORD = 20


@lru_cache(maxsize=16)
def _known_words(seed_texts: tuple[str, ...]) -> frozenset[str]:
    return frozenset(FILLER_WORDS) | frozenset(text.lower() for text in seed_texts)


def char_classes(password: str) -> set[str]:
    found: set[str] = set()
    if any(ch.islower() for ch in password):
        found.add("lower")
    if any(ch.isupper() for ch in password):
        found.add("upper")
    if any(ch.isdigit() for ch in password):
        found.add("digit")
    if any(not ch.isalnum() for ch in password):
        found.add("symbol")
    return found


def entropy_bits(password: str) -> float:
    """Brute-force search space, assuming random characters (upper bound)."""
    if not password:
        return 0.0
    size = sum(_POOL[cls] for cls in char_classes(password)) or 1
    return len(password) * math.log2(size)


def _segment(text: str, known: frozenset[str]) -> tuple[float, int, int]:
    """Return (bits, characters matched as known words, letters seen)."""
    total = 0.0
    known_chars = 0
    letters = 0
    index = 0
    while index < len(text):
        char = text[index]
        if char.isdigit():
            end = index
            while end < len(text) and text[end].isdigit():
                end += 1
            # Long digit blocks are usually dates or fragments, not randomness.
            total += min((end - index) * _DIGIT_BITS, 13.0)
            index = end
            continue
        if not char.isalpha():
            total += _SYMBOL_BITS
            index += 1
            continue
        letters += 1
        matched = 0
        for size in range(min(len(text) - index, _MAX_WORD), 2, -1):
            chunk = text[index:index + size]
            if chunk.isalpha() and chunk in known:
                matched = size
                break
        if matched:
            total += _WORD_BITS
            known_chars += matched
            letters += matched - 1
            index += matched
        else:
            total += _LETTER_BITS
            index += 1
    return total, known_chars, letters


def _alnum_stats(run: str, known: frozenset[str]) -> tuple[float, int, int]:
    low = run.lower()
    best = _segment(low, known)
    if any(char in _LEET_DIGITS for char in low):
        for table in (_UNLEET_L, _UNLEET_I):
            variant = low.translate(table)
            if variant != low:
                candidate = _segment(variant, known)
                if candidate[0] < best[0]:
                    best = candidate
    return best


def _estimate(text: str, known: frozenset[str]) -> tuple[float, int, int]:
    total = 0.0
    known_chars = 0
    letters = 0
    for run in re.findall(r"\w+|[^\w]+", text):
        if run[0].isalnum():
            bits, matched, seen = _alnum_stats(run, known)
            total += bits
            known_chars += matched
            letters += seen
        else:
            total += len(run) * _SYMBOL_BITS
    return total, known_chars, letters


def _symbol_normalized(password: str) -> str:
    """Read "@cme" as "acme" and "$now" as "snow" for the estimation pass."""
    chars = list(password)
    changed = False
    for index, char in enumerate(chars):
        if char not in "@$!":
            continue
        left = chars[index - 1] if index else ""
        right = chars[index + 1] if index + 1 < len(chars) else ""
        if left.isalnum() or right.isalnum():
            chars[index] = char.translate(_SYMBOL_LEET)
            changed = True
    return "".join(chars) if changed else password


def _estimation(password: str, seeds: list[Seed]) -> tuple[float, float]:
    """Return (word-aware bits, share of letters recognised as words)."""
    if not password:
        return 0.0, 0.0
    known = _known_words(tuple(seed.text for seed in seeds))
    bits, known_chars, letters = _estimate(password, known)
    normalized = _symbol_normalized(password)
    if normalized != password:
        alt_bits, alt_known, alt_letters = _estimate(normalized, known)
        if alt_bits < bits:
            bits, known_chars, letters = alt_bits, alt_known, alt_letters
    return bits, (known_chars / letters if letters else 0.0)


def effective_bits(password: str, seeds: list[Seed]) -> float:
    """Word-aware guess-resistance estimate."""
    return _estimation(password, seeds)[0]


def detect_patterns(password: str) -> list[str]:
    found: list[str] = []
    low = password.lower()
    if re.search(r"(.)\1{2,}", password):
        found.append("repeat")
    for sequence in (_SEQUENCE, _SEQUENCE[::-1]):
        if any(sequence[i:i + 3] in low for i in range(len(sequence) - 2)):
            found.append("sequence")
            break
    if any(row in low for row in _KEYBOARD):
        found.append("keyboard")
    return found


def personal_coverage(password: str, seeds: list[Seed]) -> tuple[float, list[str]]:
    """Fraction of characters covered by personal facts, plus the matches."""
    if not password:
        return 0.0, []

    forms = unleet_variants(password)
    mask = [False] * len(password)
    hits: list[str] = []
    seen: set[str] = set()

    for seed in seeds:
        text = seed.text.lower()
        if len(text) < 3:
            continue
        for needle in (text, text[::-1]):
            for form in forms:
                start = form.find(needle)
                while start != -1:
                    for index in range(start, start + len(needle)):
                        if index < len(mask):
                            mask[index] = True
                    if text not in seen:
                        seen.add(text)
                        hits.append(seed.text)
                    start = form.find(needle, start + 1)

    return sum(mask) / len(password), hits


def verdict_for(score: float) -> str:
    if score >= 80:
        return "excellent"
    if score >= 60:
        return "strong"
    if score >= 40:
        return "fair"
    return "weak"


def analyze(password: str, seeds: list[Seed]) -> dict:
    classes = char_classes(password)
    brute = entropy_bits(password)
    guess, known_share = _estimation(password, seeds)
    coverage, hits = personal_coverage(password, seeds)
    if (known_share < 0.34 and coverage < 0.25
            and any(char.isalpha() for char in password)):
        # Letters but no known words: this is probably random, not word-based.
        guess = max(guess, brute - 3.0)
    patterns = detect_patterns(password)
    is_common = password.lower() in _COMMON_LOWER

    if is_common:
        score = 5.0
    else:
        score = min(100.0, guess * 1.4)
        score -= 25.0 * coverage
        if coverage >= 0.8:
            score = min(score, 55.0)
        elif coverage >= 0.6:
            score = min(score, 70.0)
        if "repeat" in patterns:
            score -= 6.0
        if "sequence" in patterns:
            score -= 6.0
        if "keyboard" in patterns:
            score -= 8.0
        if len(password) < 8:
            score -= 20.0
    score = max(0.0, min(100.0, round(score)))

    return {
        "password": password,
        "length": len(password),
        "classes": sorted(classes),
        "entropy": round(brute, 1),
        "effective": round(guess, 1),
        "coverage": round(coverage, 3),
        "personal": bool(hits),
        "personal_hits": hits,
        "common": is_common,
        "patterns": patterns,
        "score": int(score),
        "verdict": verdict_for(score),
    }


# --------------------------------------------------------------------- settings
@dataclass
class Options:
    min_len: int = 8
    max_len: int = 24
    max_output: int = 0
    leet: bool = True
    dates: bool = True
    special: bool = True
    complexity: bool = False
    seed: int = 42
    count: int = 10
    salt_words: int = 0
    use_year: bool = False


def load_config() -> dict:
    try:
        data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def load_settings() -> Options:
    options = Options()
    data = load_config()
    for name in ("min_len", "max_len", "max_output", "count", "salt_words"):
        value = data.get(name)
        if not isinstance(value, int) or isinstance(value, bool):
            continue
        if name == "max_output" and value >= 0:
            options.max_output = value
        elif value > 0:
            setattr(options, name, value)
    for name in ("leet", "dates", "special", "use_year"):
        value = data.get(name)
        if isinstance(value, bool):
            setattr(options, name, value)
    if options.min_len > options.max_len:
        options.max_len = options.min_len
    return options


def save_config(options: Options) -> Path:
    data = {name: getattr(options, name) for name in (
        "min_len", "max_len", "max_output", "count", "salt_words",
        "leet", "dates", "special", "use_year")}
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return CONFIG_PATH


# -------------------------------------------------------------------- wordlist
@dataclass(frozen=True)
class Candidate:
    password: str
    recipe: str


def _units(profile: Profile, options: Options) -> list[tuple[str, str]]:
    seeds = sorted(profile.seeds(include_dates=options.dates), key=lambda s: s.priority)
    units: list[tuple[str, str]] = []
    for seed in seeds:
        if seed.kind == "number":
            continue
        for spelling in word_variants(seed.text, leet=options.leet, max_len=options.max_len):
            units.append((spelling, seed.text))
    return units


def generate_candidates(profile: Profile, options: Options | None = None) -> list[Candidate]:
    """Guesses in rough order of likelihood, capped at options.max_output."""
    options = options or Options()
    bases = _units(profile, options)
    if not bases:
        return []

    suffixes = suffix_pool(profile, special=options.special)
    endings = suffixes[1:]
    numbers = number_pool(profile)
    symbols = list(DEFAULT_SYMBOLS) if options.special else []

    results: list[Candidate] = []
    seen: set[str] = set()

    def take(password: str, recipe: str) -> None:
        if options.max_output > 0 and len(results) >= options.max_output:
            return
        if password in seen:
            return
        if not (options.min_len <= len(password) <= options.max_len):
            return
        if options.complexity and len(char_classes(password)) < 3:
            return
        seen.add(password)
        results.append(Candidate(password, recipe))

    def full() -> bool:
        # 0 means "make every combination", not "make none".
        return options.max_output > 0 and len(results) >= options.max_output

    for text, source in bases:
        if full():
            return results
        take(text, source)

    for suffix in endings[:12]:
        if full():
            return results
        for text, source in bases:
            if full():
                return results
            take(text + suffix, f"{source} + {suffix}")

    primary = bases[:50]
    for separator in ("", "_", "-", "."):
        if full():
            return results
        for left, left_source in primary:
            if full():
                return results
            for right, right_source in primary:
                if left == right:
                    continue
                take(f"{left}{separator}{right}", f"{left_source} + {right_source}")

    for suffix in endings[12:]:
        if full():
            return results
        for text, source in bases:
            if full():
                return results
            take(text + suffix, f"{source} + {suffix}")

    for prefix in [*numbers[:15], *symbols[:5]]:
        if full():
            return results
        for text, source in bases:
            if full():
                return results
            take(prefix + text, f"{prefix} + {source}")

    for suffix in endings[:10]:
        if full():
            return results
        for separator in ("", "_"):
            if full():
                return results
            for left, left_source in primary[:40]:
                if full():
                    return results
                for right, right_source in primary[:40]:
                    if left == right:
                        continue
                    take(f"{left}{separator}{right}{suffix}",
                         f"{left_source} + {right_source} + {suffix}")

    return results


def generate_wordlist(profile: Profile, options: Options | None = None) -> list[str]:
    """Backwards-friendly helper: just the passwords."""
    return [candidate.password for candidate in generate_candidates(profile, options)]


def score_candidates(candidates: list[Candidate], profile: Profile) -> list[dict]:
    seeds = profile.seeds()
    rows = []
    for candidate in candidates:
        row = analyze(candidate.password, seeds)
        row["recipe"] = candidate.recipe
        rows.append(row)
    return rows


def json_record(row: dict) -> dict:
    return {
        "password": row["password"],
        "length": row["length"],
        "score": row["score"],
        "verdict": row["verdict"],
        "bits_bruteforce": row["entropy"],
        "bits_realistic": row["effective"],
        "personal": row["personal"],
        "personal_words": row["personal_hits"],
        "common": row["common"],
        "recipe": row.get("recipe", ""),
    }


# ----------------------------------------------------------------- suggestions
_LEET_MAP = {"a": "@", "e": "3", "i": "1", "o": "0", "s": "$"}
_MIN_WORDS = 2
_MAX_WORDS = 6


def _leet_one(word: str, rng: random.Random) -> str:
    spots = [index for index, char in enumerate(word.lower())
             if char in _LEET_MAP and index < len(word) - 1]
    if not spots:
        return word.lower()
    index = rng.choice(spots)
    return word[:index] + _LEET_MAP[word[index].lower()] + word[index + 1:]


def _transform(word: str, rng: random.Random) -> str:
    if word.isupper() and len(word) <= 3:
        return word
    roll = rng.random()
    if roll < 0.42:
        return word.capitalize()
    if roll < 0.62:
        return word.lower()
    if roll < 0.76:
        return _leet_one(word, rng)
    if roll < 0.84:
        return word.upper()
    return word


def _build_suggestion(rng: random.Random, personal: list[str], fillers: list[str],
                      years: list[str], options: Options) -> tuple[str, str]:
    count = min(rng.choice((2, 2, 3)), len(personal))
    picks = rng.sample(personal, count)

    for _ in range(max(0, options.salt_words)):
        picks.insert(rng.randrange(len(picks) + 1), rng.choice(fillers))
    if len(picks) < _MIN_WORDS:
        picks.append(rng.choice(fillers))
    rng.shuffle(picks)

    pairs = [(word, _transform(word, rng)) for word in picks]
    separator = rng.choice(("-", "_", ".", ""))
    if options.use_year and years:
        digits = rng.choice(years)
    else:
        digits = "".join(rng.choice("0123456789")
                         for _ in range(rng.choice((2, 3, 3, 4))))
    symbol = rng.choice("!@#$%&*?")

    def body() -> str:
        return separator.join(text for _, text in pairs)

    while len(body()) + len(digits) + 2 > options.max_len and len(pairs) > _MIN_WORDS:
        pairs.pop()
    while len(body()) + len(digits) + 2 < options.min_len:
        if len(digits) < 7:
            digits += rng.choice("0123456789")
        elif options.salt_words > 0 and len(pairs) < _MAX_WORDS:
            filler = rng.choice(fillers)
            pairs.insert(rng.randrange(len(pairs) + 1),
                         (filler, _transform(filler, rng)))
        else:
            break

    style = rng.randrange(4)
    text = body()
    if style == 0:
        password = f"{text}{digits}{symbol}"
    elif style == 1:
        password = f"{text}{symbol}{digits}"
    elif style == 2:
        password = f"{symbol}{text}{digits}"
    else:
        password = f"{text}{digits}{symbol}{rng.choice('!#')}"

    recipe = " + ".join(word for word, _ in pairs) + f" + {digits}{symbol}"
    return password, recipe


def _word_set(recipe: str) -> frozenset[str]:
    words = recipe.rsplit(" + ", 1)[0]
    return frozenset(part.strip().lower() for part in words.split(" + "))


def suggest_passwords(profile: Profile, options: Options | None = None) -> list[dict]:
    options = options or Options()
    personal: list[str] = []
    for seed in profile.word_seeds():
        if seed.priority > 3 or not seed.text:
            continue
        if seed.text.lower() not in {item.lower() for item in personal}:
            personal.append(seed.text)
    if not personal:
        raise ValueError("profile has no words to build passwords from")

    personal = [
        word for word in personal
        if not any(other.lower() != word.lower() and other.lower() in word.lower()
                   for other in personal)
    ]

    years: list[str] = []
    for raw in (profile.dob, profile.anniversary):
        parsed = parse_dob(raw)
        if parsed:
            years.extend([str(parsed.year), f"{parsed.year % 100:02d}"])
    years = list(dict.fromkeys(years))

    seeds = profile.seeds()
    rng = random.Random(options.seed)
    found: dict[str, dict] = {}
    goal = max(options.count * 6, 60)
    attempts = 0

    while len(found) < goal and attempts < 8000:
        attempts += 1
        password, recipe = _build_suggestion(rng, personal, FILLER_WORDS, years, options)
        if not (options.min_len <= len(password) <= options.max_len):
            continue
        if password in found:
            continue
        report = analyze(password, seeds)
        report["recipe"] = recipe
        found[password] = report

    ranked = sorted(found.values(), key=lambda item: (-item["score"], len(item["password"])))

    chosen: list[dict] = []
    used: set[frozenset[str]] = set()
    for item in ranked:
        key = _word_set(item["recipe"])
        if key in used:
            continue
        used.add(key)
        chosen.append(item)
        if len(chosen) == options.count:
            break

    if len(chosen) < options.count:
        for item in ranked:
            if item not in chosen:
                chosen.append(item)
            if len(chosen) == options.count:
                break

    return chosen[: options.count]


# ------------------------------------------------------------------ true random
CHARSET = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"


def random_chars(length: int) -> str:
    """A password with no connection to the client."""
    length = max(4, length)
    while True:
        value = "".join(secrets.choice(CHARSET) for _ in range(length))
        if len(char_classes(value)) == 4:
            return value


def random_words(count: int) -> str:
    """A short passphrase of unrelated words plus two digits."""
    words = [secrets.choice(FILLER_WORDS) for _ in range(max(2, count))]
    return "-".join(words) + f"{secrets.randbelow(100):02d}"


# -------------------------------------------------------------------- clipboard
def copy_to_clipboard(text: str) -> tuple[bool, str]:
    """Copy text using the first clipboard tool that exists."""
    commands = (
        (["wl-copy"], "wl-copy"),
        (["xclip", "-selection", "clipboard"], "xclip"),
        (["xsel", "--clipboard", "--input"], "xsel"),
        (["pbcopy"], "pbcopy"),
    )
    for command, name in commands:
        if shutil.which(command[0]) is None:
            continue
        try:
            subprocess.run(command, input=text, text=True, check=True, timeout=5)
            return True, name
        except (OSError, subprocess.SubprocessError):
            continue
    return False, "install xclip or wl-clipboard to use copy"


# --------------------------------------------------------------- named profiles
def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "profile"


def list_profiles() -> list[str]:
    if not PROFILE_DIR.is_dir():
        return []
    return sorted(path.stem for path in PROFILE_DIR.glob("*.json"))


def save_profile(profile: Profile, name: str) -> Path:
    PROFILE_DIR.mkdir(parents=True, exist_ok=True)
    path = PROFILE_DIR / f"{slugify(name)}.json"
    path.write_text(json.dumps(profile.to_dict(), indent=2) + "\n", encoding="utf-8")
    return path


def load_saved_profile(name: str) -> Profile:
    path = PROFILE_DIR / f"{slugify(name)}.json"
    return Profile.from_dict(json.loads(path.read_text(encoding="utf-8")))


def delete_saved_profile(name: str) -> bool:
    path = PROFILE_DIR / f"{slugify(name)}.json"
    if not path.exists():
        return False
    path.unlink()
    return True


# ---------------------------------------------------------------------- display
def render_table(headers: list[str], rows: list[list[object]],
                 aligns: list[str] | None = None, color: bool = False) -> str:
    widths = [len(str(header)) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(str(cell)))
    aligns = aligns or ["l"] * len(headers)

    def cell_text(value: object, index: int) -> str:
        text = str(value)
        pad = " " * (widths[index] - len(text))
        return (pad + text) if aligns[index] == "r" else (text + pad)

    lines = ["  ".join(cell_text(header, i) for i, header in enumerate(headers))]
    lines.append("  ".join("-" * width for width in widths))
    for row in rows:
        cells = []
        for index, value in enumerate(row):
            text = cell_text(value, index)
            if color and str(value) in VERDICT_COLORS:
                text = f"{VERDICT_COLORS[str(value)]}{text}{C_RESET}"
            cells.append(text)
        lines.append("  ".join(cells))
    return "\n".join(lines)


def print_report(report: dict, color: bool = True) -> None:
    verdict = report["verdict"]
    verdict_text = verdict
    if color:
        verdict_text = f"{VERDICT_COLORS.get(verdict, '')}{verdict}{C_RESET}"
    print(f"  Length          : {report['length']}")
    print(f"  Character types : {', '.join(report['classes']) or 'none'}")
    print(f"  Brute force     : {report['entropy']} bits (if fully random)")
    print(f"  Realistic       : {report['effective']} bits (words counted as words)")
    if report["personal"]:
        print(f"  Personal info   : {', '.join(report['personal_hits'])}"
              f" ({report['coverage']:.0%} of it)")
    else:
        print("  Personal info   : none found")
    print(f"  Common password : {'yes' if report['common'] else 'no'}")
    print(f"  Weak patterns   : {', '.join(report['patterns']) or 'none'}")
    print(f"  Score           : {report['score']} / 100  ({verdict_text})")


# -------------------------------------------------------------------------- ui
class UI:
    def __init__(self, color: bool = True, unicode: bool = True,
                 clear: bool = True) -> None:
        self.color = color
        self.unicode = unicode
        self.clear_enabled = clear
        # Interactive input with captured output still deserves a clean screen.
        self.interactive = sys.stdin.isatty() or sys.stdout.isatty()

    def paint(self, text: str, code: str) -> str:
        return f"{code}{text}{C_RESET}" if self.color else text

    def rule(self, width: int = 58) -> str:
        return ("─" if self.unicode else "-") * width

    def clear(self) -> None:
        if self.clear_enabled and self.interactive:
            # 2J wipes the visible screen, 3J wipes the scrollback, H goes home.
            sys.stdout.write("\033[2J\033[3J\033[H")
            sys.stdout.flush()


def color_enabled() -> bool:
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def unicode_enabled() -> bool:
    return "utf" in (sys.stdout.encoding or "").lower()


def print_banner(ui: UI, show_version: bool = True) -> None:
    art = BANNER if ui.unicode else BANNER_PLAIN
    lines = art.splitlines()
    art_width = max((len(line) for line in lines), default=0)
    columns = shutil.get_terminal_size((80, 24)).columns
    left = max(0, (columns - art_width) // 2) if ui.interactive else 0
    for line in lines:
        print(" " * left + ui.paint(line, C_BRIGHT_CYAN + C_BOLD))
    if show_version:
        print()
        for text in (f"password candidate generator  ·  v{VERSION}",
                     "wordlists · password ideas · strength checks"):
            pad = max(0, (columns - len(text)) // 2) if ui.interactive else 2
            print(" " * pad + ui.paint(text, C_DIM))
        print()


def read_key(prompt: str = "  choice") -> str:
    try:
        return input(f"{prompt} > ").strip().lower()
    except EOFError as exc:
        raise KeyboardInterrupt from exc


def ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        value = input(f"  {prompt}{suffix}: ").strip()
    except EOFError as exc:
        raise KeyboardInterrupt from exc
    if value == "-":
        return ""
    return value or default


def ask_value(prompt: str, current: str) -> str:
    """Blank keeps the current value; a single '-' clears it."""
    suffix = f" [{current}]" if current else ""
    try:
        value = input(f"  {prompt}{suffix}: ").strip()
    except EOFError as exc:
        raise KeyboardInterrupt from exc
    if value == "":
        return current
    if value == "-":
        return ""
    return value


def ask_list_value(prompt: str, current: list[str]) -> list[str]:
    default = ", ".join(current)
    suffix = f" [{default}]" if default else ""
    try:
        value = input(f"  {prompt}{suffix}: ").strip()
    except EOFError as exc:
        raise KeyboardInterrupt from exc
    if value == "":
        return current
    if value == "-":
        return []
    return [part.strip() for part in re.split(r"[,;]", value) if part.strip()]


def ask_bool(prompt: str, current: bool) -> bool:
    suffix = "y/n"
    default = "y" if current else "n"
    try:
        raw = input(f"  {prompt} ({suffix}) [{default}]: ").strip().lower()
    except EOFError as exc:
        raise KeyboardInterrupt from exc
    if raw in ("y", "yes", "1", "true"):
        return True
    if raw in ("n", "no", "0", "false"):
        return False
    return current


def ask_int(prompt: str, current: int, low: int, high: int) -> int:
    while True:
        raw = ask(prompt, str(current))
        try:
            value = int(raw)
        except ValueError:
            print("  Please type a number.")
            continue
        if low <= value <= high:
            return value
        print(f"  Please use a number from {low} to {high}.")


def pause() -> None:
    try:
        input("  Press Enter to return to the menu... ")
    except EOFError as exc:
        raise KeyboardInterrupt from exc


def offer_copy(passwords: list[str]) -> None:
    if not passwords:
        return
    try:
        raw = input("  Copy one? Type its number, or press Enter: ").strip()
    except EOFError as exc:
        raise KeyboardInterrupt from exc
    if not raw:
        return
    try:
        index = int(raw)
    except ValueError:
        print("  That is not a number.")
        return
    if not 1 <= index <= len(passwords):
        print("  There is no password with that number.")
        return
    copied, detail = copy_to_clipboard(passwords[index - 1])
    print("  Copied to clipboard." if copied else f"  Could not copy: {detail}")


# -------------------------------------------------------------------- ui screens
@dataclass
class Session:
    profile: Profile
    options: Options
    profile_name: str = ""
    notice: str = ""
    last_output: str = ""


MAIN_MENU = (
    ("1", "Make a wordlist", "gen"),
    ("2", "Top strongest", "top"),
    ("3", "Suggest passwords", "suggest"),
    ("4", "Random password", "random"),
    ("5", "Check a password", "check"),
    ("6", "Profiles", "profiles"),
    ("7", "Settings", "set"),
    ("0", "Quit", "q"),
)


def print_header(ui: UI, session: Session, trail: str, clear: bool = True) -> None:
    if clear:
        ui.clear()
    print(ui.paint(f"  pwforge · {trail}", C_BOLD + C_CYAN))
    print(ui.paint("  " + ui.rule(), C_DIM))
    saved = f"  (saved as {session.profile_name})" if session.profile_name else ""
    print(f"  Profile : {session.profile.summary()}{saved}")
    opts = session.options
    guesses = ("all combinations" if opts.max_output == 0
               else f"up to {opts.max_output:,} guesses")
    print(f"  Settings: {opts.min_len}-{opts.max_len} chars · {guesses} · "
          f"leet {'on' if opts.leet else 'off'} · dates {'on' if opts.dates else 'off'}")
    if session.last_output:
        print(f"  Last file: {session.last_output}")
    if session.notice:
        print(f"  ! {session.notice}")
        session.notice = ""
    print()


def print_choices(choices: tuple) -> None:
    for key, label, *rest in choices:
        shortcut = rest[0] if rest else ""
        suffix = f"  · {shortcut}" if shortcut else ""
        print(f"   {key:>2}  {label:<26}{suffix}")


def ensure_profile(ui: UI, session: Session) -> bool:
    if not session.profile.is_empty():
        return True
    session.notice = "No client details yet. Choose 6 (Profiles), then 3 (Edit)."
    return False


def show_main(ui: UI, session: Session, clear: bool = True) -> None:
    print_header(ui, session, "Main", clear=clear)
    print("  Pick a number, or type the word after the dot.")
    print()
    print_choices(MAIN_MENU)
    print()


# ------------------------------------------------------------------- wordlists
def screen_wordlist(ui: UI, session: Session) -> None:
    if not ensure_profile(ui, session):
        return
    print_header(ui, session, "Main > Make a wordlist")
    print("  Saves many likely passwords to a file, best guesses first.")
    print(f"  Folder: {Path.cwd()}")
    print()

    name = ask("File name", default_output_name(session.profile, "txt"))
    if not name:
        return
    choice = ask("Format: 1 = plain text, 2 = JSON with scores", "1")
    as_json = choice.strip().lower().startswith(("2", "j"))

    target = Path(name).expanduser()
    if as_json:
        target = target.with_suffix(".json")

    print()
    print("  Making guesses...")
    candidates = generate_candidates(session.profile, session.options)
    if not candidates:
        print("  Nothing came out. Add more details or lower the minimum length.")
        pause()
        return

    if as_json:
        print(f"  Checking {len(candidates):,} guesses...")
        rows = score_candidates(candidates, session.profile)
        payload = json.dumps([json_record(row) for row in rows], indent=2)
    else:
        payload = "\n".join(candidate.password for candidate in candidates) + "\n"

    try:
        target.write_text(payload, encoding="utf-8")
    except OSError as exc:
        print(f"  Could not save: {exc}")
        pause()
        return

    full = target.resolve()
    session.last_output = str(full)
    print(f"  Saved {len(candidates):,} guesses to:")
    print(f"    {full}")
    if not as_json:
        print(f"  First: {', '.join(candidate.password for candidate in candidates[:5])}")
    pause()


def screen_top(ui: UI, session: Session) -> None:
    if not ensure_profile(ui, session):
        return
    print_header(ui, session, "Main > Top strongest")
    candidates = generate_candidates(session.profile, session.options)
    print(f"  Checking {len(candidates):,} guesses for strength...")
    if not candidates:
        print("  Nothing came out. Add more details or lower the minimum length.")
        pause()
        return

    rows = score_candidates(candidates, session.profile)
    rows.sort(key=lambda row: (-row["score"], -row["effective"]))
    top = rows[: session.options.count]

    table_rows = [[
        index, row["password"], row["length"], row["score"],
        row["verdict"], row["recipe"],
    ] for index, row in enumerate(top, 1)]
    print()
    print(render_table(["#", "Password", "Chars", "Score", "Verdict", "Built from"],
                       table_rows, ["r", "l", "r", "r", "l", "l"], color=ui.color))
    common = sum(1 for row in top if row["common"])
    if common:
        print(f"\n  {common} of these are known common passwords.")
    if top and top[0]["score"] >= 60:
        print("\n  These are the hardest of the generated guesses.")
    else:
        print("\n  None of these are strong - they all use the client's details.")
    offer_copy([row["password"] for row in top])
    pause()


def screen_suggest(ui: UI, session: Session) -> None:
    if not ensure_profile(ui, session):
        return
    print_header(ui, session, "Main > Suggest passwords")
    try:
        results = suggest_passwords(session.profile, session.options)
    except ValueError as exc:
        print(f"  {exc}")
        pause()
        return
    if not results:
        print("  No ideas fit the length window. Try a wider range in Settings.")
        pause()
        return

    table_rows = [[
        index, item["password"], item["length"], item["score"],
        item["verdict"], item["recipe"],
    ] for index, item in enumerate(results, 1)]
    print()
    print(render_table(["#", "Password", "Chars", "Score", "Verdict", "Built from"],
                       table_rows, ["r", "l", "r", "r", "l", "l"], color=ui.color))
    print()
    print("  These are easy to remember because they use the client's own words.")
    print("  For stronger ones, raise 'Extra random words' in Settings.")
    offer_copy([item["password"] for item in results])
    pause()


def screen_check(ui: UI, session: Session) -> None:
    print_header(ui, session, "Main > Check a password")
    print("  Type a password to score it. The typing is visible.")
    try:
        password = input("  Password: ").strip()
    except EOFError as exc:
        raise KeyboardInterrupt from exc
    if not password:
        return
    print()
    print_report(analyze(password, session.profile.seeds()), color=ui.color)
    pause()


# ----------------------------------------------------------------- random mode
def screen_random(ui: UI, session: Session) -> None:
    while True:
        print_header(ui, session, "Main > Random password")
        print("  Passwords with no connection to the client.")
        print()
        print_choices((
            ("1", "Letters, numbers, symbols", "chars"),
            ("2", "A few random words", "words"),
            ("0", "Back", ""),
        ))
        print()
        key = read_key()
        if key in ("0", "b", "back"):
            return
        if key in ("1", "chars", "c"):
            count = ask_int("How many", 5, 1, 50)
            length = ask_int("Length", 16, 8, 128)
            passwords = [random_chars(length) for _ in range(count)]
            kind = "random characters"
        elif key in ("2", "words", "w"):
            count = ask_int("How many", 5, 1, 50)
            words = ask_int("Words per password", 5, 2, 10)
            passwords = [random_words(words) for _ in range(count)]
            kind = "random words"
        else:
            continue

        print()
        rows = []
        for index, password in enumerate(passwords, 1):
            report = analyze(password, [])
            rows.append([index, password, report["length"], report["score"], report["verdict"]])
        print(render_table(["#", "Password", "Chars", "Score", "Verdict"], rows,
                           ["r", "l", "r", "r", "l"], color=ui.color))
        print(f"\n  Made from {kind}, using the system's secure random generator.")
        offer_copy(passwords)
        pause()


# -------------------------------------------------------------------- profiles
class _StopEditing(Exception):
    """Raised when the user types 0 during the one-by-one questions."""


def _ask_field(prompt: str, current: str) -> str:
    suffix = f" [{current}]" if current else ""
    try:
        raw = input(f"  {prompt}{suffix}: ").strip()
    except EOFError as exc:
        raise KeyboardInterrupt from exc
    if raw == "0":
        raise _StopEditing
    if raw == "":
        return current
    if raw == "-":
        return ""
    return raw


def _ask_field_list(prompt: str, current: list[str]) -> list[str]:
    default = ", ".join(current)
    suffix = f" [{default}]" if default else ""
    try:
        raw = input(f"  {prompt}{suffix}: ").strip()
    except EOFError as exc:
        raise KeyboardInterrupt from exc
    if raw == "0":
        raise _StopEditing
    if raw == "":
        return current
    if raw == "-":
        return []
    return [part.strip() for part in re.split(r"[,;]", raw) if part.strip()]


def screen_edit_profile(ui: UI, session: Session, new: bool = False) -> None:
    if new:
        if (not session.profile.is_empty()
                and not ask_bool("Clear the current details", False)):
            return
        session.profile = Profile()
        session.profile_name = ""

    profile = session.profile
    print_header(ui, session, "Main > Profiles > New" if new else "Main > Profiles > Edit")
    print("  I will ask one question at a time.")
    print("  Press Enter to skip anything you do not have.")
    print("  Type 0 alone to stop, or - to clear a field.")
    print()

    try:
        profile.name = _ask_field("Full name", profile.name)
        profile.nickname = _ask_field("Nickname", profile.nickname)
        profile.surname = _ask_field("Surname", profile.surname)
        profile.partner = _ask_field("Partner's name", profile.partner)
        profile.pets = _ask_field_list("Pets, comma separated", profile.pets)
        profile.kids = _ask_field_list("Kids, comma separated", profile.kids)
        profile.city = _ask_field("City", profile.city)
        profile.country = _ask_field("Country", profile.country)
        profile.dob = _ask_field("Date of birth (YYYY-MM-DD)", profile.dob)
        profile.anniversary = _ask_field("Anniversary (YYYY-MM-DD)", profile.anniversary)
        profile.words = _ask_field_list("Extra words, comma separated", profile.words)
        profile.nums = _ask_field_list("Numbers, comma separated", profile.nums)
        profile.email = _ask_field("Email or username", profile.email)
        profile.company = _ask_field("Employer or school", profile.company)
        profile.favorite_color = _ask_field("Favourite colour", profile.favorite_color)
        profile.team = _ask_field("Favourite sports team", profile.team)
        profile.favorite_band = _ask_field("Favourite band or artist", profile.favorite_band)
        profile.favorite_food = _ask_field("Favourite food", profile.favorite_food)
        profile.car = _ask_field("Car make and model", profile.car)
        profile.phone = _ask_field("Phone, last 4 digits", profile.phone)
        profile.postal = _ask_field("Postal or zip code", profile.postal)
        profile.birthplace = _ask_field("Birthplace", profile.birthplace)
        profile.siblings = _ask_field_list("Sibling names, comma separated", profile.siblings)
        print()
        print("  Old passwords are stored as plain text in your profile file.")
        profile.old_passwords = _ask_field_list(
            "Old passwords, comma separated", profile.old_passwords)
        profile.zodiac = _ask_field("Zodiac sign", profile.zodiac)
        extra = _ask_field_list("Anything else? (comma separated)", [])
        if extra:
            profile.words.extend(extra)
    except _StopEditing:
        session.notice = "Stopped. Nothing new was saved."
        return

    if profile.is_empty():
        session.notice = "Nothing entered, so there is nothing to save."
        return

    print()
    print(f"  Profile: {profile.summary()}")
    print()
    if not ask_bool("Save these details", True):
        session.notice = "Kept for this session. Use 2 (Save) to store them later."
        return

    default = session.profile_name or slugify(profile.name or profile.label or "profile")
    name = ask("Profile name (0 to cancel)", default)
    if not name or name == "0":
        session.notice = "Not saved. Use 2 (Save) when you are ready."
        return
    try:
        path = save_profile(profile, name)
    except OSError as exc:
        session.notice = f"Could not save: {exc}"
        return
    session.profile_name = path.stem
    session.notice = f"Saved {path.stem} to {path}"


def screen_open_profile(ui: UI, session: Session) -> None:
    names = list_profiles()
    print_header(ui, session, "Main > Profiles > Open")
    if not names:
        session.notice = "No saved profiles yet. Use 3 (Edit) to add details, then 2 (Save)."
        return
    for index, name in enumerate(names, 1):
        print(f"   {index:>2}  {name}")
    print("\n    0  Back")
    print()
    key = read_key()
    if key in ("0", "b", "back", ""):
        return
    if not key.isdigit() or not 1 <= int(key) <= len(names):
        session.notice = f"Type a number from 1 to {len(names)}, or 0 to go back."
        return
    name = names[int(key) - 1]
    try:
        session.profile = load_saved_profile(name)
        session.profile_name = name
        session.notice = f"Opened {name}."
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        session.notice = f"Could not open {name}: {exc}"


def screen_save_profile(ui: UI, session: Session) -> None:
    print_header(ui, session, "Main > Profiles > Save")
    if session.profile.is_empty():
        session.notice = "There is nothing to save yet. Use 3 (Edit) first."
        return
    default = session.profile_name or slugify(
        session.profile.name or session.profile.label or "profile")
    name = ask("Profile name (0 to cancel)", default)
    if not name or name == "0":
        return
    try:
        path = save_profile(session.profile, name)
    except OSError as exc:
        session.notice = f"Could not save: {exc}"
        return
    session.profile_name = path.stem
    session.notice = f"Saved {path.stem} to {path}"


def screen_delete_profile(ui: UI, session: Session) -> None:
    names = list_profiles()
    print_header(ui, session, "Main > Profiles > Delete")
    if not names:
        session.notice = "There are no saved profiles to delete."
        return
    for index, name in enumerate(names, 1):
        print(f"   {index:>2}  {name}")
    print("\n    0  Back")
    print()
    key = read_key()
    if key in ("0", "b", "back", ""):
        return
    if not key.isdigit() or not 1 <= int(key) <= len(names):
        session.notice = f"Type a number from 1 to {len(names)}, or 0 to go back."
        return
    name = names[int(key) - 1]
    if not ask_bool(f"Delete {name}", False):
        return
    if delete_saved_profile(name):
        if session.profile_name == name:
            session.profile_name = ""
        session.notice = f"Deleted {name}."
    else:
        session.notice = f"Could not delete {name}."


def screen_profiles(ui: UI, session: Session) -> None:
    while True:
        names = list_profiles()
        print_header(ui, session, "Main > Profiles")
        if names:
            print(f"  Folder: {PROFILE_DIR}  ({len(names)} saved)")
        else:
            print(f"  Folder: {PROFILE_DIR}  (nothing saved yet)")
        print()
        print_choices((
            ("1", "Open a saved profile", "open"),
            ("2", "Save current profile", "save"),
            ("3", "Edit this profile", "edit"),
            ("4", "New profile", "new"),
            ("5", "Delete a profile", "delete"),
            ("0", "Back", ""),
        ))
        print()
        key = read_key()
        if key in ("0", "b", "back"):
            return
        if key in ("1", "open", "o"):
            screen_open_profile(ui, session)
        elif key in ("2", "save", "s"):
            screen_save_profile(ui, session)
        elif key in ("3", "edit", "e"):
            screen_edit_profile(ui, session)
        elif key in ("4", "new", "n"):
            screen_edit_profile(ui, session, new=True)
        elif key in ("5", "delete", "d"):
            screen_delete_profile(ui, session)
        else:
            session.notice = "Type a number from 0 to 5."


# -------------------------------------------------------------------- settings
SETTING_NUMBERS = (
    ("1", "Shortest password", "min_len", 1, 64),
    ("2", "Longest password", "max_len", 1, 128),
    ("3", "Most guesses (0 = all)", "max_output", 0, 5_000_000),
    ("4", "Passwords to show", "count", 1, 100),
    ("5", "Extra random words", "salt_words", 0, 4),
)

SETTING_TOGGLES = (
    ("6", "Leet spellings", "leet"),
    ("7", "Include dates", "dates"),
    ("8", "Include symbols", "special"),
    ("9", "Use birth year", "use_year"),
)


def screen_settings(ui: UI, session: Session) -> None:
    options = session.options
    while True:
        print_header(ui, session, "Main > Settings")
        for key, label, name, *_ in SETTING_NUMBERS:
            value = getattr(options, name)
            shown = "all" if name == "max_output" and value == 0 else value
            print(f"   {key}  {label:<24} {shown}")
        for key, label, name in SETTING_TOGGLES:
            state = "on" if getattr(options, name) else "off"
            print(f"   {key}  {label:<24} {state}")
        print(f"   s  {'Save as defaults':<22} {CONFIG_PATH}")
        print("\n   0  Back")
        print()
        key = read_key()

        if key in ("0", "b", "back"):
            return
        if key in ("s", "save"):
            try:
                path = save_config(options)
                print(f"  Saved defaults to {path}")
            except OSError as exc:
                print(f"  Could not save: {exc}")
            pause()
            continue

        changed = False
        for menu_key, label, name, low, high in SETTING_NUMBERS:
            if key == menu_key:
                setattr(options, name, ask_int(label, getattr(options, name), low, high))
                changed = True
                break
        if not changed:
            for menu_key, label, name in SETTING_TOGGLES:
                if key == menu_key:
                    setattr(options, name, ask_bool(label, getattr(options, name)))
                    changed = True
                    break
        if options.min_len > options.max_len:
            options.max_len = options.min_len


# -------------------------------------------------------------------- run menu
def run_menu(plain: bool = False, no_color: bool = False,
             no_clear: bool = False) -> int:
    clear = not (no_clear or os.environ.get("PWFORGE_NO_CLEAR"))
    ui = UI(color=color_enabled() and not no_color,
            unicode=unicode_enabled() and not plain, clear=clear)
    session = Session(Profile(), load_settings())
    ui.clear()
    print_banner(ui)

    first = True
    try:
        while True:
            show_main(ui, session, clear=not first)
            first = False
            key = read_key()

            if key in ("0", "q", "quit", "exit"):
                break
            if key in ("1", "gen", "g"):
                screen_wordlist(ui, session)
            elif key in ("2", "top"):
                screen_top(ui, session)
            elif key in ("3", "suggest", "passwords"):
                screen_suggest(ui, session)
            elif key in ("4", "random", "rnd"):
                screen_random(ui, session)
            elif key in ("5", "check"):
                screen_check(ui, session)
            elif key in ("6", "profiles", "p"):
                screen_profiles(ui, session)
            elif key in ("7", "set", "settings"):
                screen_settings(ui, session)
            elif key in ("edit", "e"):
                screen_edit_profile(ui, session)
            else:
                print("  Unknown choice.")
                pause()

    except (KeyboardInterrupt, EOFError):
        print()
    if not sys.stdin.isatty():
        print()
    print("  bye.")
    return 0


# -------------------------------------------------------------------------- cli
def default_output_name(profile: Profile, fmt: str) -> str:
    base = slugify(profile.label or profile.name or profile.nickname or "passwords")
    return f"{base}_passwords.{'json' if fmt == 'json' else 'txt'}"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pwforge",
        description="Build password guesses and password ideas from client details.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  pwforge\n"
            "      menu with banner\n"
            "  pwforge --name John --nickname Johnny --dob 1998-05-21 --city Dhaka \\\n"
            "      --pet Max --words snowflake cookie --nums 7 2024 -o john_passwords.txt\n"
            "  pwforge --name John --pet Max --recommend\n"
            "  pwforge --name John --dob 1998-05-21 --check 'John1998!'\n"
            "  pwforge --random chars --random-count 3\n"
            "  pwforge --profile john --format json -o john.json\n"
            "  pwforge --profile john --top 10 --format txt -o best.txt\n"
            "\n"
            "Only use the wordlist against accounts you are authorised to test."
        ),
    )
    parser.add_argument("--version", action="version", version=f"pwforge {VERSION}")
    parser.add_argument("--menu", action="store_true", help="force the menu")
    parser.add_argument("--list-profiles", action="store_true",
                        help="list saved profiles and exit")

    client = parser.add_argument_group("client details")
    client.add_argument("--profile", metavar="NAME|FILE",
                        help="saved profile name or JSON file")
    client.add_argument("--name", help="full name")
    client.add_argument("--nickname", help="nickname")
    client.add_argument("--surname", help="surname, if not in --name")
    client.add_argument("--partner", help="partner's name")
    client.add_argument("--pet", action="append", metavar="NAME", help="pet (repeatable)")
    client.add_argument("--kid", action="append", metavar="NAME", help="child (repeatable)")
    client.add_argument("--city", help="city")
    client.add_argument("--country", help="country")
    client.add_argument("--street", help="street name")
    client.add_argument("--company", help="employer or school")
    client.add_argument("--team", help="favourite sports team")
    client.add_argument("--house", help="house number")
    client.add_argument("--phone", help="last 4 digits of a phone number")
    client.add_argument("--email", help="email or username")
    client.add_argument("--color", dest="favorite_color", help="favourite colour")
    client.add_argument("--band", dest="favorite_band", help="favourite band or artist")
    client.add_argument("--food", dest="favorite_food", help="favourite food")
    client.add_argument("--car", help="car make and model")
    client.add_argument("--postal", help="postal or zip code")
    client.add_argument("--birthplace", help="birthplace")
    client.add_argument("--zodiac", help="zodiac sign")
    client.add_argument("--sibling", action="append", dest="siblings",
                        metavar="NAME", help="sibling name (repeatable)")
    client.add_argument("--old-password", action="append", dest="old_passwords",
                        metavar="PASSWORD", help="old password (repeatable)")
    client.add_argument("--dob", help="date of birth, e.g. 1998-05-21")
    client.add_argument("--anniversary", help="anniversary date")
    client.add_argument("--words", nargs="+", metavar="WORD",
                        help="extra words, e.g. --words snowflake cookie")
    client.add_argument("--nums", nargs="+", metavar="N", help="meaningful numbers")

    mode = parser.add_argument_group("what to make")
    mode.add_argument("--recommend", action="store_true",
                      help="print password ideas instead of a wordlist")
    mode.add_argument("--check", metavar="PASSWORD", help="score one password and exit")
    mode.add_argument("--random", choices=("chars", "words"),
                      help="make unconnected random passwords")

    out = parser.add_argument_group("output")
    out.add_argument("-o", "--output", metavar="FILE",
                     help="where to write (default: <name>_passwords.txt)")
    out.add_argument("--stdout", action="store_true", help="print instead of writing a file")
    out.add_argument("--format", choices=("txt", "json", "hashcat"), default="txt",
                     help="txt / json with scores / hashcat wordlist (same as txt)")
    out.add_argument("--top", type=int, metavar="N", help="keep only the N strongest")
    out.add_argument("--min-score", type=int, metavar="N", help="drop anything below this score")
    out.add_argument("--sort", choices=("likely", "strength"), default="likely",
                     help="keep generation order, or sort by strength")
    out.add_argument("--drop-common", action="store_true",
                     help="remove passwords from the known-common list")

    settings = parser.add_argument_group("settings")
    settings.add_argument("--min-len", type=int, metavar="N")
    settings.add_argument("--max-len", type=int, metavar="N")
    settings.add_argument("--max-output", type=int, metavar="N",
                          help="how many guesses to make (0 = all, the default)")
    settings.add_argument("--count", type=int, metavar="N",
                          help="password ideas to show (default: 10)")
    settings.add_argument("--salt-words", type=int, metavar="N",
                          help="unrelated words mixed into ideas")
    settings.add_argument("--use-year", action=argparse.BooleanOptionalAction, default=None,
                          help="use the birth year in ideas (weaker)")
    settings.add_argument("--seed", type=int, default=42, help="random seed for ideas")
    settings.add_argument("--leet", action=argparse.BooleanOptionalAction, default=None,
                          help="1337 spellings such as p@ssword")
    settings.add_argument("--dates", action=argparse.BooleanOptionalAction, default=None,
                          help="include dates of birth and anniversaries")
    settings.add_argument("--special", action=argparse.BooleanOptionalAction, default=None,
                          help="include symbols")
    settings.add_argument("--require-complexity", action="store_true",
                          help="keep only guesses with 3+ character types")
    settings.add_argument("--random-count", type=int, default=5, metavar="N")
    settings.add_argument("--random-len", type=int, default=16, metavar="N")
    settings.add_argument("--random-words", type=int, default=5, metavar="N")

    ui = parser.add_argument_group("interface")
    ui.add_argument("--no-banner", action="store_true", help="hide the ASCII art")
    ui.add_argument("--no-color", action="store_true", help="disable colour")
    ui.add_argument("--no-clear", action="store_true",
                    help="keep old screens in the scrollback")
    ui.add_argument("--plain", action="store_true", help="plain-ASCII banner")
    ui.add_argument("--quiet", action="store_true", help="suppress the summary")
    return parser


def resolve_profile_file(value: str) -> Path:
    path = Path(value).expanduser()
    if path.is_file():
        return path
    saved = PROFILE_DIR / f"{slugify(value)}.json"
    if saved.is_file():
        return saved
    raise ValueError(f"no profile file or saved profile named {value!r}")


def profile_from_args(args: argparse.Namespace) -> Profile:
    data: dict = {}
    if args.profile:
        path = resolve_profile_file(args.profile)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise ValueError(f"cannot read profile {path}: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path} is not valid JSON: {exc}") from exc

    profile = Profile.from_dict(data)

    for name in ("label", "name", "nickname", "surname", "partner", "city",
                 "country", "street", "company", "team", "house", "phone",
                 "dob", "anniversary", "email", "favorite_color", "favorite_band",
                 "favorite_food", "car", "postal", "birthplace", "zodiac"):
        value = getattr(args, name, None)
        if value:
            setattr(profile, name, value.strip())

    for name in ("pets", "kids", "siblings", "old_passwords"):
        for value in getattr(args, name, None) or []:
            if value.strip():
                getattr(profile, name).append(value.strip())
    for name in ("words", "nums"):
        for value in getattr(args, name, None) or []:
            if str(value).strip():
                getattr(profile, name).append(str(value).strip())

    return profile


def apply_args(options: Options, args: argparse.Namespace) -> None:
    for name in ("min_len", "max_len", "max_output", "count", "salt_words"):
        value = getattr(args, name)
        if value is not None:
            setattr(options, name, value)
    for name in ("leet", "dates", "special", "use_year"):
        value = getattr(args, name)
        if value is not None:
            setattr(options, name, value)
    options.complexity = args.require_complexity


def cmd_random(args: argparse.Namespace) -> int:
    count = max(1, args.random_count)
    if args.random == "words":
        passwords = [random_words(args.random_words) for _ in range(count)]
        kind = "random words"
    else:
        passwords = [random_chars(args.random_len) for _ in range(count)]
        kind = "random characters"

    if args.stdout:
        sys.stdout.write("\n".join(passwords) + "\n")
        return 0

    rows = []
    for index, password in enumerate(passwords, 1):
        report = analyze(password, [])
        rows.append([index, password, report["length"], report["score"], report["verdict"]])
    print(render_table(["#", "Password", "Chars", "Score", "Verdict"], rows,
                       ["r", "l", "r", "r", "l"],
                       color=color_enabled() and not args.no_color))
    print(f"\n  {kind}, using the system's secure random generator.")

    if args.output:
        path = Path(args.output).expanduser()
        try:
            path.write_text("\n".join(passwords) + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"pwforge: cannot write {path}: {exc}", file=sys.stderr)
            return 1
        print(f"  wrote {len(passwords)} to {path.resolve()}")
    return 0


def cmd_wordlist(args: argparse.Namespace, profile: Profile, options: Options) -> int:
    candidates = generate_candidates(profile, options)
    if not candidates:
        print("pwforge: nothing generated - add more details or lower --min-len",
              file=sys.stderr)
        return 1

    need_scores = (args.format == "json" or args.top is not None
                   or args.min_score is not None or args.drop_common
                   or args.sort == "strength")
    rows: list[dict] = []
    if need_scores:
        rows = score_candidates(candidates, profile)
        if args.drop_common:
            rows = [row for row in rows if not row["common"]]
        if args.min_score is not None:
            rows = [row for row in rows if row["score"] >= args.min_score]
        if args.sort == "strength" or args.top is not None:
            rows.sort(key=lambda row: (-row["score"], -row["effective"]))
        if args.top is not None:
            rows = rows[: args.top]
        if not rows:
            print("pwforge: nothing left after filtering", file=sys.stderr)
            return 1
        candidates = [Candidate(row["password"], row["recipe"]) for row in rows]

    if args.format == "json":
        payload = json.dumps([json_record(row) for row in rows], indent=2) + "\n"
    else:
        payload = "\n".join(candidate.password for candidate in candidates) + "\n"

    if args.stdout:
        sys.stdout.write(payload)
        return 0

    target = Path(args.output).expanduser() if args.output else Path(
        default_output_name(profile, "json" if args.format == "json" else "txt"))
    try:
        target.write_text(payload, encoding="utf-8")
    except OSError as exc:
        print(f"pwforge: cannot write {target}: {exc}", file=sys.stderr)
        return 1

    if not args.quiet:
        print(f"  wrote {len(candidates):,} guesses to {target.resolve()}")
        print(f"  first: {', '.join(candidate.password for candidate in candidates[:5])}")
    return 0


def cmd_recommend(args: argparse.Namespace, profile: Profile, options: Options) -> int:
    try:
        results = suggest_passwords(profile, options)
    except ValueError as exc:
        print(f"pwforge: {exc}", file=sys.stderr)
        return 1
    if not results:
        print("pwforge: no ideas fit the length window", file=sys.stderr)
        return 1

    table_rows = [[
        index, item["password"], item["length"], item["score"],
        item["verdict"], item["recipe"],
    ] for index, item in enumerate(results, 1)]
    print(render_table(["#", "Password", "Chars", "Score", "Verdict", "Built from"],
                       table_rows, ["r", "l", "r", "r", "l", "l"],
                       color=color_enabled() and not args.no_color))
    print()
    print("  Personal = built from the client's facts. Add --salt-words to harden.")

    if args.output:
        path = Path(args.output).expanduser()
        try:
            path.write_text("\n".join(item["password"] for item in results) + "\n",
                            encoding="utf-8")
        except OSError as exc:
            print(f"pwforge: cannot write {path}: {exc}", file=sys.stderr)
            return 1
        print(f"  wrote {len(results)} ideas to {path.resolve()}")
    return 0


def cmd_check(args: argparse.Namespace, profile: Profile) -> int:
    print_report(analyze(args.check, profile.seeds()),
                 color=color_enabled() and not args.no_color)
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        return run_menu()

    parser = build_parser()
    args = parser.parse_args(argv)

    if args.menu:
        return run_menu(args.plain, args.no_color, args.no_clear)

    if args.list_profiles:
        names = list_profiles()
        if not names:
            print(f"no saved profiles in {PROFILE_DIR}")
            return 0
        for name in names:
            print(name)
        return 0

    options = load_settings()
    apply_args(options, args)

    if options.min_len < 1 or options.min_len > options.max_len:
        parser.error("need 1 <= --min-len <= --max-len")
    if options.max_output < 0:
        parser.error("--max-output cannot be negative (0 = all)")
    if options.count < 1:
        parser.error("--count must be at least 1")
    if args.top is not None and args.top < 1:
        parser.error("--top must be at least 1")
    if args.min_score is not None and not 0 <= args.min_score <= 100:
        parser.error("--min-score must be between 0 and 100")
    if args.random_count < 1:
        parser.error("--random-count must be at least 1")

    try:
        if args.random:
            return cmd_random(args)

        profile = profile_from_args(args)

        if args.check is not None:
            return cmd_check(args, profile)

        if profile.is_empty():
            parser.error("no client details: pass --name, --pet, --words, "
                         "--profile NAME, or run `pwforge` for the menu")

        if (not args.stdout and not args.no_banner and not args.quiet
                and sys.stdout.isatty()):
            print_banner(UI(color_enabled() and not args.no_color,
                            unicode_enabled() and not args.plain))
            print()

        if args.recommend:
            return cmd_recommend(args, profile, options)
        return cmd_wordlist(args, profile, options)

    except BrokenPipeError:
        try:
            sys.stdout.close()
        except OSError:
            pass
        return 0
    except ValueError as exc:
        print(f"pwforge: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"pwforge: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n  interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
