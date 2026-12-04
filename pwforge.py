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

OSINT recon (never attempts logins):
    pwforge find johndoe
    pwforge find --from handles.txt --format json -o hits.json
    pwforge info johndoe --format md
    pwforge breach password --stdin < candidates.txt
    pwforge dork "John Doe" --city Dhaka
    pwforge wordlist --name "John Doe" --depth 3 --rules-out leet.rule
    pwforge strength wordlist.txt
    pwforge rules -o suffixes.rule
    pwforge config --set timeout=5 --set depth=3

The only login-testing command is `pwforge lab`, and it refuses anything that
does not resolve to a loopback (or explicitly allowed private) address.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import html as html_module
import io
import ipaddress
import itertools
import json
import math
import os
import random
import re
import secrets
import shutil
import socket
import ssl
import string
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from functools import lru_cache
from http.cookiejar import CookieJar
from pathlib import Path

VERSION = "3.3.1"

CONFIG_PATH = Path(os.environ.get("PWFORGE_CONFIG", "~/.pwforgerc")).expanduser()
PROFILE_DIR = Path(os.environ.get("PWFORGE_PROFILES", "~/.pwforge/profiles")).expanduser()
RECON_CACHE_PATH = Path(
    os.environ.get("PWFORGE_CACHE", "~/.pwforge/recon-cache.json")).expanduser()

# ------------------------------------------------------------------- osint recon
PLATFORMS = {
    "github":       "https://github.com/{h}",
    "x/twitter":    "https://x.com/{h}",
    "instagram":    "https://www.instagram.com/{h}/",
    "reddit":       "https://www.reddit.com/user/{h}",
    "facebook":     "https://www.facebook.com/{h}",
    "tiktok":       "https://www.tiktok.com/@{h}",
    "youtube":      "https://www.youtube.com/@{h}",
    "telegram":     "https://t.me/{h}",
    "medium":       "https://medium.com/@{h}",
    "pinterest":    "https://www.pinterest.com/{h}/",
    "linkedin":     "https://www.linkedin.com/in/{h}",
    "gitlab":       "https://gitlab.com/{h}",
    "steam":        "https://steamcommunity.com/id/{h}",
    "keybase":      "https://keybase.io/{h}",
    "threads":      "https://www.threads.net/@{h}",
    "twitch":       "https://www.twitch.tv/{h}",
    "tumblr":       "https://{h}.tumblr.com",
    "vk":           "https://vk.com/{h}",
    "soundcloud":   "https://soundcloud.com/{h}",
    "spotify":      "https://open.spotify.com/user/{h}",
    "flickr":       "https://www.flickr.com/people/{h}",
    "deviantart":   "https://www.deviantart.com/{h}",
    "behance":      "https://www.behance.net/{h}",
    "dribbble":     "https://dribbble.com/{h}",
    "goodreads":    "https://www.goodreads.com/{h}",
    "lastfm":       "https://www.last.fm/user/{h}",
    "replit":       "https://replit.com/@{h}",
    "dockerhub":    "https://hub.docker.com/u/{h}",
    "npm":          "https://www.npmjs.com/~{h}",
    "pypi":         "https://pypi.org/user/{h}/",
    "kaggle":       "https://www.kaggle.com/{h}",
    "chess":        "https://www.chess.com/member/{h}",
    "wordpress":    "https://{h}.wordpress.com",
    "buymeacoffee": "https://www.buymeacoffee.com/{h}",
}

RECON_USER_AGENT = "Mozilla/5.0 (compatible; pwforge OSINT recon)"
RECON_DEFAULTS = {
    "timeout": 10.0,
    "threads": 12,
    "cache_ttl": 24.0,
    "depth": 2,
}
TARGETED_LEET = str.maketrans("aeiostAEIOST", "431057431057")
DORK_SITES = {
    "linkedin": "linkedin.com",
    "github": "github.com",
    "facebook": "facebook.com",
    "x": "x.com",
    "instagram": "instagram.com",
    "reddit": "reddit.com",
    "tiktok": "tiktok.com",
    "youtube": "youtube.com",
}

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
    data = load_config()
    data.update({name: getattr(options, name) for name in (
        "min_len", "max_len", "max_output", "count", "salt_words",
        "leet", "dates", "special", "use_year")})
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
        if seed.priority > 4 or not seed.text:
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
    ("8", f"OSINT recon ({len(PLATFORMS)} sites)", "recon"),
    ("9", "Help & usage", "help"),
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
    print_header(ui, session, "Quick start")
    print("  No client details yet.")
    print("  Enter a name or nickname to use right now, or 0 to go back.")
    print("  Add the other details later with 6 (Profiles) -> 3 (Edit).")
    print()
    name = ask("Name or nickname", "")
    if not name or name == "0":
        session.notice = "No client details yet. Choose 6 (Profiles), then 3 (Edit)."
        return False
    session.profile.name = name
    session.notice = f"Using {name} for this session. Save it from 6 (Profiles)."
    return True


def show_main(ui: UI, session: Session, clear: bool = True) -> None:
    print_header(ui, session, "Main", clear=clear)
    print("  Pick a number, or type the word after the dot.")
    print("  Type 9 or h for the full help menu.")
    print()
    print_choices(MAIN_MENU)
    print()


# ------------------------------------------------------------------- wordlists
def screen_wordlist(ui: UI, session: Session) -> None:
    if not ensure_profile(ui, session):
        return
    print_header(ui, session, "Main > Make a wordlist")
    print("  Saves many likely passwords to a file, best guesses first.")
    folder = default_download_dir()
    print(f"  Folder: {folder}")
    print("  Type a full path at the file name prompt to save somewhere else.")
    print()

    name = ask("File name", default_output_name(session.profile, "txt"))
    if not name:
        return
    choice = ask("Format: 1 = plain text, 2 = JSON with scores", "1")
    as_json = choice.strip().lower().startswith(("2", "j"))

    target = resolve_menu_output(name, folder)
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
    try:
        candidates = generate_candidates(session.profile, session.options)
        print(f"  Checking {len(candidates):,} guesses for strength...")
        if not candidates:
            print("  Nothing came out. Add more details or lower the minimum length.")
            pause()
            return

        rows = score_candidates(candidates, session.profile)
    except (ValueError, OSError) as exc:
        print(f"  Could not score the guesses: {exc}")
        pause()
        return
    except KeyboardInterrupt:
        print("\n  Cancelled. Try a smaller 'Most guesses' in Settings.")
        pause()
        return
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
        print("  Add a name, pet, place, or favourite word in 6 (Profiles).")
        pause()
        return
    except KeyboardInterrupt:
        print("\n  Cancelled.")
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
def _help_block(title: str, body: str) -> str:
    rule = "=" * max(8, min(72, len(title) + 8))
    return f"\n  {title}\n  {rule}\n{body.rstrip()}\n"


def help_overview() -> str:
    return f"""
  pwforge v{VERSION} - complete help

  QUICK START
    pwforge                         open the interactive menu
    pwforge help                    this overview
    pwforge help <topic>            detailed help for one area
    pwforge help all                print every help topic
    pwforge --help                  argparse flags for the classic mode
    pwforge <command> --help        flags for one command

  TOPICS
    menu       the numbered interactive panel
    profile    save/open/edit client profiles
    settings   interactive settings and saved defaults
    wordlist   two wordlist engines, suffixes, leet, streaming, hashcat rules
    recon      OSINT overview: {len(PLATFORMS)} platforms, formats, caching
    find       concurrent handle search and username variants
    info       public GitHub profile lookup
    breach     HaveIBeenPwned Pwned-Passwords check (k-anonymity)
    dork       search-engine dork generator for manual review
    rules      hashcat .rule export
    strength   offline wordlist analysis
    lab        guarded login testing against local/private lab targets
    config     ~/.pwforgerc defaults and output paths
    tips       pipes, colour, timeouts, caching, scripting
    legal      authorization and acceptable use

  EXAMPLES
    pwforge find "John Doe" --only-found --format json -o john.json
    pwforge find --from handles.txt --threads 20 --timeout 5
    pwforge breach password --stdin < candidates.txt
    pwforge wordlist --name "John Doe" --year 1995 --depth 3
    pwforge lab --url http://127.0.0.1/dvwa/login.php --user admin \\
        --wordlist candidates.txt --success-text Logout --i-own-this-target

  Type 9 or h from the main menu to open this help interactively.
""".rstrip() + "\n"


_HELP_TOPICS: dict[str, str] = {
    "menu": """
  The interactive panel
    Run `pwforge` with no arguments. Every screen accepts the number, or the
    short word shown after the dot.

      1 / gen       Make a wordlist from the loaded profile.
      2 / top       Generate, score, and show only the strongest guesses.
      3 / suggest   Show readable password ideas built from profile facts.
      4 / random    Create disconnected random passwords or passphrases.
      5 / check     Score one password against the current profile.
      6 / profiles  Save, open, edit, delete, or create client profiles.
      7 / set       Change lengths, limits, leet/dates/special toggles.
      8 / recon     OSINT: find, GitHub info, dorks, breach checks.
      9 / h / help  This complete help menu.
      0 / q         Go back one screen, or quit from the main menu.

    Ctrl+C inside a sub-screen returns to the panel. 0 always goes back.
""",
    "profile": """
  Client profiles
    A profile stores the facts a wordlist is built from: name, nickname,
    surname, partner, pets, kids, city, country, street, birthday,
    anniversary, employer/school, team, email, favourites, car, phone last
    four, postal code, birthplace, siblings, old passwords, zodiac, extra
    words, and meaningful numbers.

    In the menu: 6 -> 3 Edit. Press Enter to keep a value, `-` to clear it,
    and `0` alone to stop. At the end you can save the profile under a name.

    Saved profiles live in ~/.pwforge/profiles/<name>.json. Change the folder
    with PWFORGE_PROFILES. From the shell:

      pwforge --list-profiles
      pwforge --profile john --recommend
      pwforge --profile ~/clients/john.json -o john.txt

    Old passwords are stored as plain text in the profile file, and are used
    to generate variations. Only include them if that file is safe.
""",
    "settings": """
  Interactive settings and saved defaults
    Menu option 7 changes the in-memory defaults:
      minimum and maximum password length, maximum output, idea count,
      salt words, leet, dates, symbols, and whether to use the birth year.

    Values are saved to ~/.pwforgerc (override with PWFORGE_CONFIG) so the
    next run starts with them. Command-line flags still win over the file.

    The same file also holds recon defaults and output paths. See:
      pwforge help config
""",
    "wordlist": """
  Wordlist engines
    There are two ways to make candidates.

    1. Classic flag mode (kept for compatibility and profiles):
         pwforge --name John --nickname Johnny --dob 1998-05-21 \\
             --city Dhaka --pet Max --words snowflake cookie --nums 7 2024 \\
             -o john_passwords.txt
         pwforge --profile john --top 10 --format json -o best.json
       Options include --min-len, --max-len, --max-output, --top,
       --min-score, --drop-common, --sort likely|strength, --leet,
       --dates, --special, --require-complexity, --stdout.

       With no -o, files go to ~/Downloads. Change that folder permanently:
         pwforge config --set download_dir=/path/to/wordlists
       Or for one run: PWFORGE_DOWNLOAD_DIR=/path pwforge ...

    2. Streaming targeted mode (new, no RAM ceiling):
         pwforge wordlist --name "John Doe" --year 1995 --city Dhaka \\
             --pet rex --depth 3 -o john.txt
       Each candidate is written as it is generated, so depth 4+ runs do not
       need to fit in memory. Key options:
         --depth N       combine up to N seed words (default 2, max 6)
         --max N         stop after N candidates (0 = no cap)
         --max-join N    maximum length of the joined part (0 = no limit)
         --min-len/--max-len
         --no-leet       skip 1337 spellings
         --suffix TEXT   add a custom suffix (repeatable)
         --append        append instead of overwriting
         --rules-out F   also write matching hashcat rules
         --stdout        stream to a pipe instead of a file
         -o/--out F      write somewhere other than ~/Downloads

    Variants include lower/Capitalized/UPPER, a light and heavy leet spelling,
    initials, first+last joins, suffixes (1, 123, 1234, 12345, !, !!, years),
    and separators (none, underscore, dot, hyphen).

    Only use the output on accounts/systems you own or are authorised to test.
""",
    "recon": f"""
  OSINT recon overview
    The recon commands look at public pages and APIs. They never submit login
    forms. There are {len(PLATFORMS)} platforms:

      github, x/twitter, instagram, reddit, facebook, tiktok, youtube,
      telegram, medium, pinterest, linkedin, gitlab, steam, keybase, threads,
      twitch, tumblr, vk, soundcloud, spotify, flickr, deviantart, behance,
      dribbble, goodreads, lastfm, replit, dockerhub, npm, pypi, kaggle,
      chess, wordpress, buymeacoffee.

    Commands:
      find     probe platforms for a handle/name (concurrent)
      info     pull public GitHub profile data
      breach   check candidates against HIBP Pwned Passwords
      dork     generate search queries for manual review

    All four support --format txt|json|csv|md and -o FILE. Use --stdout to
    force a pipe even when an output path is configured.

    Status codes are weak signals. Instagram, Facebook, Threads, Spotify, and
    Twitch often answer with anti-bot pages instead of clean 404s. Tumblr and
    WordPress are subdomain-style, so a miss is DNS failure (empty code), not
    a 404. Verify every possible hit yourself.

    Results are cached in ~/.pwforge/recon-cache.json for 24 hours. Override
    with --cache-ttl HOURS or --no-cache.
""",
    "find": f"""
  find - concurrent handle search
    Searches {len(PLATFORMS)} platforms in parallel with ThreadPoolExecutor.

      pwforge find johndoe
      pwforge find "John Doe" --variants
      pwforge find johndoe --only-found --format json -o hits.json
      pwforge find --from handles.txt --threads 20 --timeout 5
      pwforge find johndoe --no-variants --no-cache

    Username variants (on by default) expand a name into forms such as
    johndoe, john.doe, john_doe, john-doe, jdoe, j_doe, j.doe, johnd.
    Cap them with --max-variants N.

    Statuses:
      found      HTTP 200
      not_found  HTTP 404 or 410
      blocked    HTTP 401, 403, 429 or 999 (anti-bot)
      unknown    other codes, DNS failure, timeout, or network error

    Other flags: --from FILE, --no-variants, --max-variants N, --threads N,
    --timeout SECONDS, --cache-ttl HOURS, --no-cache, --only-found,
    -o/--out FILE, --format, --stdout.
""",
    "info": """
  info - public GitHub profile lookup
      pwforge info johndoe
      pwforge info johndoe --format json -o github.json
      pwforge info johndoe --format md

    Shows login, name, company, website, location, bio, email, Twitter,
    public repos/gists, followers/following, join date, update date, and
    profile URL. GitHub's API is rate-limited; a 403 means try again later.
    A 404 means no account with that handle.

    This command only reads GitHub's public API. For deeper OSINT, review
    the profiles returned by `pwforge find` manually.
""",
    "breach": """
  breach - HaveIBeenPwned Pwned-Passwords check
      pwforge breach password
      pwforge breach hunter2 correcthorsebattery
      pwforge breach --file candidates.txt --format json -o breach.json
      pwforge breach --stdin < candidates.txt
      pwforge breach password --show

    This uses the range API with k-anonymity: pwforge hashes each password
    with SHA-1, sends only the first five hex characters, and compares the
    returned suffixes locally. The password itself never leaves the machine.
    The padding header is enabled so response sizes do not leak extra data.

    A hit means the candidate appears in known public breaches and should not
    be reused. Passwords are masked by default; --show prints them in full.

    This is the intended use of the Pwned-Passwords API. It is not a login
    attempt and does not test whether a password works for an account.
""",
    "dork": """
  dork - search-engine query generator
      pwforge dork "John Doe"
      pwforge dork "John Doe" --city Dhaka
      pwforge dork "John Doe" --site linkedin.com --site github.com
      pwforge dork "John Doe" --engine duckduckgo --format json

    Emits queries such as:
      site:linkedin.com "John Doe" Dhaka
      site:github.com "John Doe"
      "John Doe" Dhaka email
      "John Doe" Dhaka resume
      "John Doe" filetype:pdf Dhaka

    Engines: google, bing, duckduckgo. The output includes a ready-to-open
    search URL, but you run the search yourself. Do not automate search
    engines; that violates their terms of service.
""",
    "rules": """
  rules - hashcat .rule export
      pwforge rules -o pwforge.rule
      pwforge rules --no-years --no-leet -o simple.rule
      pwforge wordlist --name "John Doe" --depth 2 --rules-out leet.rule

    The rule file follows hashcat's rule syntax:
      :            identity
      c / u / l    capitalise / uppercase / lowercase
      sa@ se3 ...  1337 substitutions
      $1$2$3      append "123"
      ^1^2^3      prepend "123"

    Use it to expand a small base list offline:
      hashcat -a 0 -r pwforge.rule hashes.txt base_words.txt

    The default export includes common suffixes, years, leet substitutions,
    and the append/prepend forms. --suffix TEXT adds your own.
""",
    "strength": """
  strength - offline wordlist analysis
      pwforge strength wordlist.txt
      pwforge strength wordlist.txt --format json

    Reports total lines, unique lines, average length, a rough full-charset
    entropy estimate, and how many entries end in digits (a predictable
    pattern). It never contacts a service.

    Entropy is a rough upper bound: word-based passwords score lower in the
    realistic estimator used by --check and the scoring engine.
""",
    "lab": """
  lab - guarded login testing
    This is the only command that submits login forms. It is deliberately
    restricted and requires an explicit authorization acknowledgement.

    Required: --url, --user, --wordlist, --i-own-this-target.
    Targets must resolve only to loopback (127.0.0.0/8, ::1). Add
    --allow-private to permit private/link-local lab addresses (10/8,
    172.16/12, 192.168/16, 169.254/16). Public addresses are always refused.

    Example against a local DVWA or lab VM:
      pwforge lab --url http://127.0.0.1/dvwa/login.php --user admin \\
          --user-field username --pass-field password \\
          --wordlist candidates.txt --success-text Logout \\
          --max-attempts 50 --delay 0.5 --i-own-this-target

    The harness GETs the login page first, keeps cookies, and carries hidden
    fields (such as CSRF tokens) into each POST. Detect success with
    --success-text, --failure-text, or --success-url. Without a detector,
    outcomes are marked unknown. It is rate-limited (--delay) and stops at
    the first success unless --keep-going is used.

    Other flags: --data KEY=VALUE (repeatable), --insecure for a self-signed
    local TLS box, --dry-run, --show-passwords, --max-attempts N.

    Never point this at a service you do not own or have written permission
    to test. It is not a tool for live social-media accounts.
""",
    "config": """
  config - ~/.pwforgerc
      pwforge config
      pwforge config --set timeout=5 --set depth=3
      pwforge config --set download_dir=/path/to/wordlists
      pwforge config --set wordlist_out=wordlists/default.txt
      pwforge config --reset

    Recognised keys include:
      timeout (seconds), threads, cache_ttl (hours), depth,
      min_len, max_len, max_output, count, salt_words,
      leet, dates, special, use_year, download_dir,
      output, wordlist_out, find_out, info_out, breach_out, dork_out.

    download_dir is the default password-file folder (~/Downloads). Use an
    absolute path. PWFORGE_DOWNLOAD_DIR overrides it for one command.

    A shared `output` key is used when a command-specific *_out key is absent.
    Command-line flags always win. Override the file path with PWFORGE_CONFIG.
    The recon cache lives at ~/.pwforge/recon-cache.json; override with
    PWFORGE_CACHE.
""",
    "tips": """
  Tips, pipes, and scripting
    - Use --format json and --stdout for pipelines:
        pwforge find johndoe --format json --stdout | jq .
    - --no-color (or NO_COLOR=1) keeps ANSI codes out of files and pipes.
    - --timeout SECONDS controls network waits. Subcommands accept it after
      the command, and the classic mode accepts it before flags.
    - --threads N raises concurrency for find. The default is 12; values are
      capped at 64.
    - --no-cache forces fresh probes. --cache-ttl HOURS changes reuse.
    - Set default output paths with config instead of retyping them:
        pwforge config --set download_dir=/path/to/wordlists
        pwforge config --set find_out=recon/find.json
    - Password files default to ~/Downloads. Use -o/--out for one file, or
      PWFORGE_DOWNLOAD_DIR=/path for one run.
    - The menu clears the screen between steps. Use --no-clear or
      PWFORGE_NO_CLEAR=1 to keep scrollback.
    - --plain gives an ASCII banner. --no-banner hides it entirely.
    - The `ntfy`-style progress messages from streaming wordlist go to stderr,
      so stdout stays clean for pipes.
    - Install with ./install.sh, or copy pwforge.py to /usr/local/bin.
""",
    "legal": """
  Authorization and acceptable use
    - Build wordlists only for your own accounts, a lab you own, a CTF, or a
      client engagement with written permission.
    - `find`, `info`, `dork`, and `breach` read public data or public breach
      corpora. They do not authenticate or attack anything.
    - `lab` is the only login-testing mode, and it refuses non-local targets.
      Keep the --i-own-this-target acknowledgement honest.
    - Automated password attempts against live social media or other people's
      accounts are illegal in many jurisdictions (for example the ICT Act in
      Bangladesh and the CFAA in the US) and are not supported by this tool.
    - Prefer offline hash cracking on an authorized engagement, or a lab
      target, over testing live accounts.
    - Verify every OSINT hit manually. A 200 response is not proof of identity.
""",
}

HELP_TOPIC_ALIASES = {
    "usage": "menu", "commands": "menu",
    "osint": "recon", "reconnaissance": "recon", "hashes": "rules",
    "hashcat": "rules", "pwned": "breach", "password": "wordlist",
    "wordlists": "wordlist", "profiles": "profile", "settings": "settings",
}


def resolve_help_topic(topic: str | None) -> str | None:
    key = (topic or "").strip().lower()
    if not key or key in ("overview", "home", "help"):
        return "overview"
    if key in ("all", "everything"):
        return "all"
    key = HELP_TOPIC_ALIASES.get(key, key)
    if key in _HELP_TOPICS:
        return key
    matches = [name for name in _HELP_TOPICS if name.startswith(key)]
    if len(matches) == 1:
        return matches[0]
    return None


def help_topic(topic: str | None) -> str:
    key = resolve_help_topic(topic)
    if key == "overview":
        return help_overview()
    if key == "all":
        blocks = [help_overview()]
        for name in _HELP_TOPICS:
            blocks.append(_help_block(name.upper(), _HELP_TOPICS[name]))
        return "".join(blocks).rstrip() + "\n"
    if key is None:
        names = ", ".join(sorted(_HELP_TOPICS))
        return (f"\n  Unknown help topic {topic!r}.\n"
                f"  Try `pwforge help` or one of: {names}.\n")
    return _help_block(key.upper(), _HELP_TOPICS[key])


def cmd_help(args: argparse.Namespace) -> int:
    if getattr(args, "list", False):
        print("help topics:")
        for name in sorted(_HELP_TOPICS):
            print(f"  {name}")
        return 0
    topic = getattr(args, "topic", None)
    text = help_topic(topic)
    sys.stdout.write(text)
    return 0 if resolve_help_topic(topic) is not None else 2


def screen_help(ui: UI, session: Session) -> None:
    """Interactive help browser reached with 9 or h."""
    while True:
        print_header(ui, session, "Help", clear=True)
        print(help_overview())
        key = read_key("help topic (0 = back)")
        if key in ("0", "b", "back", "q"):
            return
        print(help_topic(key))
        if resolve_help_topic(key) is None:
            print("  Tip: type `all` to print every topic.")
        pause()


RECON_MENU = (
    ("1", "Find handles", "find"),
    ("2", "GitHub profile info", "info"),
    ("3", "Search dorks", "dork"),
    ("4", "Breach check (HIBP)", "breach"),
    ("0", "Back", "back"),
)


def screen_recon(ui: UI, session: Session) -> None:
    """Interactive front end for the OSINT commands."""
    while True:
        print_header(ui, session, "OSINT Recon", clear=True)
        print(f"  {len(PLATFORMS)} platforms · concurrent probes · JSON/CSV/MD output")
        print("  Human review only: verify every hit yourself, and never automate logins.")
        print()
        print_choices(RECON_MENU)
        key = read_key()
        if key in ("0", "b", "back", "q"):
            return
        try:
            if key in ("1", "find"):
                handle = ask("Handle or name to search",
                             session.profile.nickname or session.profile.name)
                if not handle:
                    continue
                out = ask("Save results to file (blank = skip)")
                cmd_find(argparse.Namespace(
                    handles=[handle], from_file=None, no_variants=False,
                    max_variants=8, timeout=None, threads=None, cache_ttl=None,
                    no_cache=False, format="txt", out=out or None, stdout=False,
                    only_found=False, no_color=not ui.color))
            elif key in ("2", "info"):
                handle = ask("GitHub handle to look up",
                             session.profile.nickname or session.profile.name)
                if not handle:
                    continue
                cmd_info(argparse.Namespace(
                    handle=handle, format="txt", out=None, stdout=False,
                    timeout=None, no_color=not ui.color))
            elif key in ("3", "dork"):
                name = ask("Full name", session.profile.name)
                if not name:
                    continue
                city = ask("City (blank = skip)", session.profile.city)
                cmd_dork(argparse.Namespace(
                    name=name, city=city or None, site=None, engine="google",
                    format="txt", out=None, stdout=False,
                    no_color=not ui.color))
            elif key in ("4", "breach"):
                password = ask("Password to check (input is hidden only in shell history)")
                if not password:
                    continue
                cmd_breach(argparse.Namespace(
                    passwords=[password], file=None, stdin=False, show=False,
                    format="txt", out=None, stdout=False, timeout=None,
                    no_color=not ui.color))
            else:
                print("  Unknown choice.")
            pause()
        except KeyboardInterrupt:
            print("\n  Back to the menu.")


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
            elif key in ("8", "recon", "osint"):
                screen_recon(ui, session)
            elif key in ("9", "h", "help", "?"):
                screen_help(ui, session)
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


# ----------------------------------------------------------------- osint recon
def recon_defaults() -> dict:
    """Defaults merged with values saved in ~/.pwforgerc."""
    data = load_config()
    merged = dict(RECON_DEFAULTS)
    for key in merged:
        value = data.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            merged[key] = value
    return merged


def configured_output(command: str, fallback: str | None = None) -> str | None:
    """Config default such as wordlist_out, find_out, or a shared output path."""
    data = load_config()
    return data.get(f"{command}_out") or data.get("output") or fallback


def read_target_lines(path: str) -> list[str]:
    text = Path(path).expanduser().read_text(encoding="utf-8")
    return [line.strip() for line in text.splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


def username_variants(value: str, limit: int = 8) -> list[str]:
    """Likely spellings of a name/handle: johndoe, john.doe, j_doe, jdoe ..."""
    raw = value.strip().lstrip("@")
    parts = [part for part in re.split(r"[\s._\-]+", raw) if part]
    out: list[str] = []

    def add(candidate: str) -> None:
        candidate = candidate.strip().lower()
        if candidate and candidate not in out:
            out.append(candidate)

    add(raw.replace(" ", ""))
    if len(parts) > 1:
        add("".join(parts))
        add(".".join(parts))
        add("_".join(parts))
        add("-".join(parts))
        add(parts[0][0] + parts[-1])
        add(parts[0][0] + "_" + parts[-1])
        add(parts[0][0] + "." + parts[-1])
        add(parts[0] + parts[-1][0])
    if len(parts) == 1:
        token = parts[0]
        add(token)
        compact = re.sub(r"[._\-]", "", token)
        add(compact)
        add(re.sub(r"[.\-]", "_", token))
        add(re.sub(r"[._\-]", ".", token))
    if limit > 0:
        return out[:limit]
    return out


def probe_url(url: str, timeout: float) -> tuple[int | None, str]:
    """Return (HTTP status or None, short reason when there is no status)."""
    request = urllib.request.Request(
        url, headers={"User-Agent": RECON_USER_AGENT,
                      "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, ""
    except urllib.error.HTTPError as exc:
        return exc.code, ""
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, socket.gaierror):
            return None, "dns"
        if isinstance(reason, socket.timeout):
            return None, "timeout"
        return None, str(reason)
    except Exception as exc:  # noqa: BLE001 - network failures are all weak signals
        return None, str(exc)


def classify_status(code: int | None) -> str:
    if code == 200:
        return "found"
    if code in (404, 410):
        return "not_found"
    if code in (401, 403, 429, 999):
        return "blocked"
    return "unknown"


def load_recon_cache() -> dict:
    try:
        data = json.loads(RECON_CACHE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def save_recon_cache(cache: dict) -> None:
    RECON_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    RECON_CACHE_PATH.write_text(json.dumps(cache, indent=2) + "\n", encoding="utf-8")


def cache_key(handle: str, platform: str) -> str:
    return f"{handle.lower()}|{platform}"


def cache_lookup(cache: dict, handle: str, platform: str, ttl_hours: float) -> dict | None:
    if ttl_hours <= 0:
        return None
    entry = cache.get(cache_key(handle, platform))
    if not isinstance(entry, dict):
        return None
    stamp = entry.get("ts")
    if not isinstance(stamp, (int, float)):
        return None
    if time.time() - stamp > ttl_hours * 3600:
        return None
    return entry


def probe_one(handle: str, platform: str, url: str, timeout: float) -> dict:
    code, detail = probe_url(url, timeout)
    return {
        "target": handle,
        "handle": handle,
        "platform": platform,
        "url": url,
        "status": classify_status(code),
        "code": code,
        "detail": detail,
        "cached": False,
    }


def render_records(records: list[dict], fields: list[str], headers: list[str],
                   fmt: str) -> str:
    if fmt == "json":
        return json.dumps(records, indent=2, ensure_ascii=False) + "\n"
    if fmt == "csv":
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for record in records:
            writer.writerow({field: record.get(field, "") for field in fields})
        return buffer.getvalue()
    if fmt == "md":
        def md_cell(value: object) -> str:
            return str(value).replace("|", "\\|").replace("\n", " ")
        lines = ["| " + " | ".join(headers) + " |",
                 "| " + " | ".join("---" for _ in headers) + " |"]
        for record in records:
            lines.append("| " + " | ".join(md_cell(record.get(field, ""))
                                           for field in fields) + " |")
        return "\n".join(lines) + "\n"
    rows = [[record.get(field, "") for field in fields] for record in records]
    return render_table(headers, rows, color=False) + "\n"


def emit_output(text: str, out_path: str | None) -> Path | None:
    if out_path:
        path = Path(out_path).expanduser()
        if path.parent and str(path.parent) != ".":
            path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path
    sys.stdout.write(text)
    return None


def cmd_find(args: argparse.Namespace) -> int:
    """Probe the platform list for one or more handles, concurrently."""
    values = list(getattr(args, "handles", None) or [])
    from_file = getattr(args, "from_file", None)
    if from_file:
        try:
            values += read_target_lines(from_file)
        except OSError as exc:
            print(f"pwforge: cannot read {from_file}: {exc}", file=sys.stderr)
            return 1
    if not values:
        print("pwforge: give a handle or use --from FILE", file=sys.stderr)
        return 2

    defaults = recon_defaults()
    timeout = getattr(args, "timeout", None)
    timeout = float(timeout if timeout is not None else defaults["timeout"])
    threads = getattr(args, "threads", None)
    threads = int(threads if threads is not None else defaults["threads"])
    ttl = getattr(args, "cache_ttl", None)
    ttl = float(ttl if ttl is not None else defaults["cache_ttl"])
    use_cache = not getattr(args, "no_cache", False)
    no_variants = getattr(args, "no_variants", False)
    max_variants = max(1, int(getattr(args, "max_variants", 8) or 8))

    targets: list[tuple[str, str]] = []
    seen_variants: set[str] = set()
    for value in values:
        variants = [value.strip().lstrip("@")] if no_variants else username_variants(
            value, limit=max_variants)
        for variant in variants:
            if variant and variant not in seen_variants:
                seen_variants.add(variant)
                targets.append((value.strip(), variant))
    if not targets:
        print("pwforge: no usable handles after variant expansion", file=sys.stderr)
        return 2

    cache = load_recon_cache() if use_cache else {}
    results: list[dict] = []
    jobs: list[tuple[str, str, str]] = []
    for original, handle in targets:
        for platform, template in PLATFORMS.items():
            url = template.format(h=handle)
            entry = cache_lookup(cache, handle, platform, ttl) if use_cache else None
            if entry:
                results.append({
                    "target": original, "handle": handle, "platform": platform,
                    "url": entry.get("url", url), "status": entry.get("status", "unknown"),
                    "code": entry.get("code"), "detail": entry.get("detail", ""),
                    "cached": True,
                })
            else:
                jobs.append((original, handle, platform))

    max_workers = max(1, min(threads, 64))
    if jobs:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {}
            for original, handle, platform in jobs:
                url = PLATFORMS[platform].format(h=handle)
                future = pool.submit(probe_one, handle, platform, url, timeout)
                futures[future] = (original, handle, platform)
            for future in as_completed(futures):
                original, handle, platform = futures[future]
                try:
                    record = future.result()
                except Exception as exc:  # noqa: BLE001
                    record = {"target": original, "handle": handle, "platform": platform,
                              "url": PLATFORMS[platform].format(h=handle),
                              "status": "unknown", "code": None, "detail": str(exc),
                              "cached": False}
                record["target"] = original
                results.append(record)
                if use_cache:
                    cache[cache_key(handle, platform)] = {
                        "ts": time.time(), "status": record["status"],
                        "code": record["code"], "detail": record.get("detail", ""),
                        "url": record["url"],
                    }
        if use_cache:
            try:
                save_recon_cache(cache)
            except OSError as exc:
                print(f"pwforge: could not save cache: {exc}", file=sys.stderr)

    order = {"found": 0, "blocked": 1, "unknown": 2, "not_found": 3}
    results.sort(key=lambda item: (str(item.get("target", "")),
                                   order.get(item.get("status", ""), 9),
                                   str(item.get("platform", ""))))

    only_found = getattr(args, "only_found", False)
    shown = [item for item in results if item["status"] == "found"] if only_found else results
    fields = ["target", "platform", "status", "code", "url", "cached"]
    headers = ["Target", "Platform", "Status", "Code", "URL", "Cached"]
    fmt = getattr(args, "format", "txt") or "txt"
    text = render_records(shown, fields, headers, fmt)
    out_path = None if getattr(args, "stdout", False) else (
        getattr(args, "out", None) or configured_output("find"))
    if out_path:
        path = emit_output(text, out_path)
        print(f"  wrote {len(shown)} row(s) to {path.resolve()}")
    else:
        sys.stdout.write(text)

    counts: dict[str, int] = {}
    for item in results:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    if fmt == "txt":
        print(f"  summary: {len(results)} probe(s) across {len(PLATFORMS)} platforms "
              f"and {len(targets)} handle(s)")
        print(f"  found {counts.get('found', 0)} · not found {counts.get('not_found', 0)} · "
              f"blocked {counts.get('blocked', 0)} · unknown {counts.get('unknown', 0)}")
        if use_cache:
            print("  cached results are reused within the configured TTL; "
                  "use --no-cache to force a fresh scan.")
        print("  status codes are weak signals - verify every hit manually.")
    return 0


def github_profile(handle: str, timeout: float) -> dict:
    url = f"https://api.github.com/users/{handle.lstrip('@')}"
    request = urllib.request.Request(
        url, headers={"User-Agent": RECON_USER_AGENT,
                      "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


INFO_FIELDS = (
    ("login", "Login"), ("name", "Name"), ("company", "Company"),
    ("blog", "Website"), ("location", "Location"), ("bio", "Bio"),
    ("email", "Email"), ("twitter_username", "Twitter"),
    ("public_repos", "Public repos"), ("public_gists", "Public gists"),
    ("followers", "Followers"), ("following", "Following"),
    ("created_at", "Joined GitHub"), ("updated_at", "Updated"),
    ("html_url", "Profile URL"),
)


def cmd_info(args: argparse.Namespace) -> int:
    handle = args.handle.lstrip("@")
    defaults = recon_defaults()
    timeout = getattr(args, "timeout", None)
    timeout = float(timeout if timeout is not None else defaults["timeout"])
    try:
        data = github_profile(handle, timeout)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            print(f"pwforge: no GitHub account named {handle!r}", file=sys.stderr)
        elif exc.code == 403:
            print("pwforge: GitHub API rate limit reached - try again later", file=sys.stderr)
        else:
            print(f"pwforge: GitHub lookup failed (HTTP {exc.code})", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"pwforge: network error reaching GitHub API: {exc}", file=sys.stderr)
        return 1

    record = {"handle": handle}
    for key, _label in INFO_FIELDS:
        record[key] = data.get(key, "")
    fmt = getattr(args, "format", "txt") or "txt"
    out_path = None if getattr(args, "stdout", False) else (
        getattr(args, "out", None) or configured_output("info"))

    if fmt == "txt":
        rows = []
        for key, label in INFO_FIELDS:
            value = record.get(key)
            if value not in (None, "", 0):
                rows.append([label, value])
        text = render_table(["Field", "Value"], rows, color=False) + "\n"
    else:
        fields = ["handle", *[key for key, _ in INFO_FIELDS]]
        headers = ["Handle", *[label for _, label in INFO_FIELDS]]
        text = render_records([record], fields, headers, fmt)

    if out_path:
        path = emit_output(text, out_path)
        print(f"  wrote profile to {path.resolve()}")
    else:
        sys.stdout.write(text)
    print("  For deeper OSINT review the profiles surfaced by `pwforge find`.",
          file=sys.stderr)
    return 0


HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"


def hibp_count(password: str, timeout: float) -> tuple[int, str]:
    """k-anonymity lookup: only the first five SHA-1 characters leave the machine."""
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    request = urllib.request.Request(
        HIBP_RANGE_URL.format(prefix=prefix),
        headers={"User-Agent": RECON_USER_AGENT, "Add-Padding": "true"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = response.read().decode("utf-8", errors="replace")
    for line in body.splitlines():
        left, _, right = line.partition(":")
        if left.strip().upper() == suffix:
            try:
                return int(right.strip()), prefix
            except ValueError:
                return 0, prefix
    return 0, prefix


def mask_secret(value: str) -> str:
    if len(value) <= 2:
        return "*" * len(value)
    return value[0] + "*" * (len(value) - 1)


def cmd_breach(args: argparse.Namespace) -> int:
    passwords = list(getattr(args, "passwords", None) or [])
    source_file = getattr(args, "file", None)
    if source_file:
        try:
            passwords += [line.rstrip("\n") for line in
                          Path(source_file).expanduser().read_text(
                              encoding="utf-8", errors="ignore").splitlines()
                          if line.strip()]
        except OSError as exc:
            print(f"pwforge: cannot read {source_file}: {exc}", file=sys.stderr)
            return 1
    if getattr(args, "stdin", False):
        passwords += [line.rstrip("\n") for line in sys.stdin if line.strip()]
    if not passwords:
        print("pwforge: give a password, --file wordlist.txt, or --stdin",
              file=sys.stderr)
        return 2

    defaults = recon_defaults()
    timeout = getattr(args, "timeout", None)
    timeout = float(timeout if timeout is not None else defaults["timeout"])
    show = getattr(args, "show", False)
    records: list[dict] = []
    for password in passwords:
        try:
            count, prefix = hibp_count(password, timeout)
        except Exception as exc:  # noqa: BLE001
            print(f"pwforge: HIBP lookup failed: {exc}", file=sys.stderr)
            return 1
        records.append({
            "password": password if show else mask_secret(password),
            "breached": bool(count),
            "occurrences": count,
            "sha1_prefix": prefix,
        })

    fields = ["password", "breached", "occurrences", "sha1_prefix"]
    headers = ["Password", "Breached", "Occurrences", "SHA-1 prefix"]
    fmt = getattr(args, "format", "txt") or "txt"
    text = render_records(records, fields, headers, fmt)
    out_path = None if getattr(args, "stdout", False) else (
        getattr(args, "out", None) or configured_output("breach"))
    if out_path:
        path = emit_output(text, out_path)
        print(f"  wrote {len(records)} result(s) to {path.resolve()}")
    else:
        sys.stdout.write(text)
    if fmt == "txt":
        breached = sum(1 for record in records if record["breached"])
        print(f"  {breached} of {len(records)} password(s) appear in known breaches.")
        print("  Only the first 5 SHA-1 characters were sent (k-anonymity).")
        print("  A breach hit means the password is known - change it if you still use it.")
    return 0


ENGINE_URLS = {
    "google": "https://www.google.com/search?q={query}",
    "bing": "https://www.bing.com/search?q={query}",
    "duckduckgo": "https://duckduckgo.com/?q={query}",
}


def cmd_dork(args: argparse.Namespace) -> int:
    name = args.name.strip()
    city = (getattr(args, "city", None) or "").strip()
    sites = getattr(args, "site", None) or list(DORK_SITES)
    engine = getattr(args, "engine", "google") or "google"
    template = ENGINE_URLS.get(engine, ENGINE_URLS["google"])

    records: list[dict] = []
    seen: set[str] = set()

    def add(scope: str, query: str) -> None:
        if query in seen:
            return
        seen.add(query)
        records.append({
            "site": scope,
            "query": query,
            "url": template.format(query=urllib.parse.quote_plus(query)),
        })

    for entry in sites:
        key = entry.strip().lower()
        domain = DORK_SITES.get(key, entry.strip())
        if not domain:
            continue
        add(domain, f'site:{domain} "{name}"')
        if city:
            add(domain, f'site:{domain} "{name}" "{city}"')
    add("generic", f'"{name}"' + (f' "{city}"' if city else "") + " email")
    add("generic", f'"{name}"' + (f' "{city}"' if city else "") + " resume")
    add("generic", f'"{name}"' + (f' "{city}"' if city else "") + " intitle:profile")
    add("generic", f'"{name}" filetype:pdf' + (f' "{city}"' if city else ""))

    fields = ["site", "query", "url"]
    headers = ["Site", "Query", "Search URL"]
    fmt = getattr(args, "format", "txt") or "txt"
    text = render_records(records, fields, headers, fmt)
    out_path = None if getattr(args, "stdout", False) else (
        getattr(args, "out", None) or configured_output("dork"))
    if out_path:
        path = emit_output(text, out_path)
        print(f"  wrote {len(records)} dork(s) to {path.resolve()}")
    else:
        sys.stdout.write(text)
    if fmt == "txt":
        print("  Run these yourself in a browser. Do not automate the search engine.")
    return 0


def targeted_seeds(args: argparse.Namespace) -> list[str]:
    seeds: list[str] = []
    if getattr(args, "name", None):
        parts = [part for part in args.name.split() if part]
        seeds += parts
        if len(parts) > 1:
            seeds.append("".join(parts))
            seeds.append("".join(part[0] for part in parts))
            seeds.append(parts[0] + parts[-1])
    if getattr(args, "handle", None):
        seeds.append(args.handle.lstrip("@"))
    for value in (getattr(args, "year", None), getattr(args, "city", None),
                  getattr(args, "pet", None), getattr(args, "extra", None)):
        if value:
            seeds.append(value)
    for value in getattr(args, "words", None) or []:
        if value:
            seeds.append(value)
    return list(dict.fromkeys(seed for seed in seeds if seed))


def targeted_bases(seeds: list[str], leet: bool = True) -> list[str]:
    bases: list[str] = []
    for seed in seeds:
        variants = [seed.lower(), seed.capitalize(), seed.upper()]
        if leet:
            converted = seed.translate(TARGETED_LEET)
            variants += [converted.lower(), converted.capitalize(), converted.upper()]
        for variant in variants:
            if variant and variant not in bases:
                bases.append(variant)
    return bases


def targeted_suffixes(year: str | None = None, extra: list[str] | None = None) -> list[str]:
    suffixes = ["", "1", "123", "1234", "12345", "!", "!!",
                "2024", "2025", "2026", "2027"]
    if year:
        suffixes += [year, year + "!", "@" + year]
    for item in extra or []:
        if item and item not in suffixes:
            suffixes.append(item)
    return list(dict.fromkeys(suffixes))


def iter_targeted_candidates(seeds: list[str], *, depth: int = 2, leet: bool = True,
                             suffixes: list[str] | None = None,
                             separators: list[str] | None = None,
                             max_join: int = 40, min_len: int = 0, max_len: int = 128,
                             max_output: int = 0):
    """Yield candidates one at a time so depth-4 runs never sit in RAM."""
    bases = targeted_bases(seeds, leet=leet)
    suffixes = suffixes if suffixes is not None else targeted_suffixes()
    separators = separators if separators is not None else ["", "_", ".", "-"]
    seen: set[str] = set()
    emitted = 0

    for size in range(1, max(1, depth) + 1):
        for combo in itertools.permutations(bases, size):
            if size == 1:
                joined_values = [combo[0]]
            else:
                joined_values = [separator.join(combo) for separator in separators]
            for joined in joined_values:
                if max_join and len(joined) > max_join:
                    continue
                for suffix in suffixes:
                    candidate = joined + suffix
                    if len(candidate) < min_len or len(candidate) > max_len:
                        continue
                    if candidate in seen:
                        continue
                    seen.add(candidate)
                    yield candidate
                    emitted += 1
                    if max_output and emitted >= max_output:
                        return


def hashcat_rules(suffixes: list[str], *, leet: bool = True) -> list[str]:
    rules: list[str] = [":", "c", "u", "l"]
    if leet:
        rules += ["sa@", "se3", "si1", "so0", "ss$", "st7",
                  "sa@se3si1so0ss$"]
    for suffix in suffixes:
        if not suffix:
            continue
        append_rule = "".join(f"${char}" for char in suffix)
        prepend_rule = "".join(f"^{char}" for char in suffix)
        rules.append(append_rule)
        rules.append(prepend_rule)
    return list(dict.fromkeys(rules))


def write_hashcat_rules(path: str | Path, suffixes: list[str], *,
                        leet: bool = True) -> Path:
    target = Path(path).expanduser()
    if target.parent and str(target.parent) != ".":
        target.parent.mkdir(parents=True, exist_ok=True)
    rules = hashcat_rules(suffixes, leet=leet)
    target.write_text("\n".join(rules) + "\n", encoding="utf-8")
    return target


def cmd_wordlist_targeted(args: argparse.Namespace) -> int:
    seeds = targeted_seeds(args)
    if not seeds:
        print("pwforge: give at least --name or --handle", file=sys.stderr)
        return 1

    defaults = recon_defaults()
    depth = getattr(args, "depth", None)
    depth = int(depth if depth is not None else defaults["depth"])
    depth = max(1, min(depth, 6))
    leet = not getattr(args, "no_leet", False)
    suffixes = targeted_suffixes(getattr(args, "year", None),
                                 getattr(args, "suffix", None))
    separators = ["", "_", ".", "-"] if depth >= 2 else [""]
    max_join = int(getattr(args, "max_join", 40) or 0)
    min_len = int(getattr(args, "min_len", 0) or 0)
    max_len = int(getattr(args, "max_len", 128) or 128)
    max_output = int(getattr(args, "max_output", 0) or 0)
    quiet = getattr(args, "quiet", False)
    use_stdout = getattr(args, "stdout", False)

    if not quiet:
        print(f"  seeds: {', '.join(seeds)}", file=sys.stderr)
        print(f"  depth {depth} · {len(targeted_bases(seeds, leet=leet))} base form(s) · "
              f"{len(suffixes)} suffix(es)", file=sys.stderr)

    count = 0
    if use_stdout:
        handle = sys.stdout
        close_handle = False
    else:
        out = getattr(args, "out", None) or configured_output("wordlist")
        target = Path(out).expanduser() if out else default_download_dir() / "wordlist.txt"
        if target.parent and str(target.parent) != ".":
            target.parent.mkdir(parents=True, exist_ok=True)
        handle = open(target, "a" if getattr(args, "append", False) else "w",
                      encoding="utf-8")
        close_handle = True

    try:
        for candidate in iter_targeted_candidates(
                seeds, depth=depth, leet=leet, suffixes=suffixes,
                separators=separators, max_join=max_join, min_len=min_len,
                max_len=max_len, max_output=max_output):
            handle.write(candidate + "\n")
            count += 1
            if not use_stdout and count % 100000 == 0 and not quiet:
                print(f"  ... {count:,} candidates", file=sys.stderr)
    except BrokenPipeError:
        return 0
    finally:
        if close_handle:
            handle.close()

    rules_out = getattr(args, "rules_out", None)
    if rules_out:
        rules_path = write_hashcat_rules(rules_out, suffixes, leet=leet)
        print(f"  wrote {len(hashcat_rules(suffixes, leet=leet))} hashcat rule(s) "
              f"to {rules_path.resolve()}", file=sys.stderr)

    if not quiet:
        if use_stdout:
            print(f"  streamed {count:,} candidates to stdout", file=sys.stderr)
        else:
            print(f"  wrote {count:,} candidates to {target.resolve()}", file=sys.stderr)
        print("  use only on accounts/systems you own or are authorised to test.",
              file=sys.stderr)
    return 0


def cmd_strength(args: argparse.Namespace) -> int:
    try:
        lines = [line.rstrip("\n") for line in Path(args.file).expanduser().read_text(
            encoding="utf-8", errors="ignore").splitlines() if line.strip()]
    except OSError as exc:
        print(f"pwforge: cannot read {args.file}: {exc}", file=sys.stderr)
        return 1
    unique = len(set(lines))
    average = sum(len(line) for line in lines) / max(len(lines), 1)
    charset = 26 + 26 + 10 + 33
    entropy = average * charset.bit_length()
    digit_tails = sum(1 for line in lines if any(char.isdigit() for char in line[-4:]))
    record = {
        "file": args.file,
        "lines": len(lines),
        "unique": unique,
        "average_length": round(average, 1),
        "rough_entropy_bits": round(entropy),
        "digit_tails": digit_tails,
    }
    fmt = getattr(args, "format", "txt") or "txt"
    if fmt == "json":
        sys.stdout.write(json.dumps(record, indent=2) + "\n")
        return 0
    print(f"  file           : {args.file}")
    print(f"  total lines    : {len(lines)}")
    print(f"  unique         : {unique}")
    print(f"  average length : {average:.1f} chars")
    print(f"  rough entropy  : ~{entropy:.0f} bits (full-charset estimate)")
    if digit_tails:
        print(f"  warning        : {digit_tails} entries end in digits - predictable")
    print("  offline analysis only - never test services you lack permission to test.")
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    suffixes = list(dict.fromkeys(
        [*COMMON_SUFFIXES, *targeted_suffixes(None, getattr(args, "suffix", None))]))
    if getattr(args, "no_years", False):
        suffixes = [suffix for suffix in suffixes
                    if not re.fullmatch(r"(19|20)\d{2}!?", suffix)]
    path = write_hashcat_rules(getattr(args, "out", "pwforge.rule"),
                               suffixes, leet=not getattr(args, "no_leet", False))
    print(f"  wrote {len(hashcat_rules(suffixes, leet=not getattr(args, 'no_leet', False)))} "
          f"rule(s) to {path.resolve()}")
    print("  example: hashcat -a 0 -r " + str(path) + " hashes.txt base_words.txt")
    return 0


CONFIG_INT_KEYS = frozenset({"threads", "depth", "min_len", "max_len", "max_output",
                             "count", "salt_words", "random_count", "random_len",
                             "random_words"})
CONFIG_FLOAT_KEYS = frozenset({"timeout", "cache_ttl", "delay"})
CONFIG_BOOL_KEYS = frozenset({"leet", "dates", "special", "use_year", "no_color"})
CONFIG_STR_KEYS = frozenset({"output", "format", "engine"})


def _coerce_config_value(key: str, raw: str):
    if key in CONFIG_INT_KEYS:
        return int(raw)
    if key in CONFIG_FLOAT_KEYS:
        return float(raw)
    if key in CONFIG_BOOL_KEYS:
        lowered = raw.strip().lower()
        if lowered in ("1", "true", "yes", "on"):
            return True
        if lowered in ("0", "false", "no", "off"):
            return False
        raise ValueError(f"{key} needs true/false")
    return raw


def cmd_config(args: argparse.Namespace) -> int:
    data = load_config()
    if getattr(args, "reset", False):
        data = {}
        CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        CONFIG_PATH.write_text("{}\n", encoding="utf-8")
        print(f"  reset {CONFIG_PATH}")
    for item in getattr(args, "set", None) or []:
        key, separator, raw = item.partition("=")
        key = key.strip()
        if not separator or not key:
            print(f"pwforge: expected KEY=VALUE, got {item!r}", file=sys.stderr)
            return 2
        try:
            data[key] = _coerce_config_value(key, raw.strip())
        except ValueError as exc:
            print(f"pwforge: {exc}", file=sys.stderr)
            return 2
    if getattr(args, "set", None):
        CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        CONFIG_PATH.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        print(f"  updated {CONFIG_PATH}")
    print(json.dumps(data, indent=2))
    return 0


def _resolve_addresses(host: str) -> tuple[set[str], str]:
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError as exc:
        return set(), str(exc)
    return {info[4][0] for info in infos}, ""


def _address_allowed(address: str, allow_private: bool) -> bool:
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return False
    if ip.is_loopback:
        return True
    if allow_private and (ip.is_private or ip.is_link_local):
        return True
    return False


def _hidden_inputs(body: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for tag in re.findall(r"<input\b[^>]*>", body, re.IGNORECASE | re.DOTALL):
        if not re.search(r'type\s*=\s*["\']hidden["\']', tag, re.IGNORECASE):
            continue
        name = re.search(r'name\s*=\s*["\']([^"\']+)["\']', tag, re.IGNORECASE)
        value = re.search(r'value\s*=\s*["\']([^"\']*)["\']', tag, re.IGNORECASE)
        if name:
            fields[name.group(1)] = html_module.unescape(value.group(1) if value else "")
    return fields


def cmd_lab(args: argparse.Namespace) -> int:
    """Rate-limited login test that only accepts loopback/private-lab targets."""
    if not getattr(args, "i_own_this_target", False):
        print("pwforge: lab mode needs --i-own-this-target. It is for systems you own "
              "or have written permission to test.", file=sys.stderr)
        return 2

    parsed = urllib.parse.urlsplit(args.url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        print("pwforge: --url must be an http(s) URL", file=sys.stderr)
        return 2

    addresses, error = _resolve_addresses(parsed.hostname)
    if not addresses:
        print(f"pwforge: cannot resolve {parsed.hostname}: {error}", file=sys.stderr)
        return 2
    allow_private = getattr(args, "allow_private", False)
    blocked = [address for address in addresses
               if not _address_allowed(address, allow_private)]
    if blocked:
        print(f"pwforge: refusing target {parsed.hostname} -> {', '.join(blocked)}. "
              "lab mode only accepts loopback or (with --allow-private) private/link-local "
              "addresses.", file=sys.stderr)
        return 2

    try:
        passwords = [line.rstrip("\n") for line in Path(args.wordlist).expanduser()
                     .read_text(encoding="utf-8", errors="ignore").splitlines()
                     if line.strip()]
    except OSError as exc:
        print(f"pwforge: cannot read {args.wordlist}: {exc}", file=sys.stderr)
        return 1
    if not passwords:
        print("pwforge: the wordlist is empty", file=sys.stderr)
        return 1

    defaults = recon_defaults()
    timeout = getattr(args, "timeout", None)
    timeout = float(timeout if timeout is not None else defaults["timeout"])
    extra_data: dict[str, str] = {}
    for item in getattr(args, "data", None) or []:
        key, separator, value = item.partition("=")
        if not separator or not key:
            print(f"pwforge: expected --data KEY=VALUE, got {item!r}", file=sys.stderr)
            return 2
        extra_data[key] = value

    if getattr(args, "dry_run", False):
        print(f"  target      : {args.url}")
        print(f"  addresses   : {', '.join(sorted(addresses))}")
        print(f"  username    : {args.user}")
        print(f"  fields      : {args.user_field} / {args.pass_field}")
        print(f"  attempts    : {min(len(passwords), args.max_attempts)} of {len(passwords)}")
        print(f"  delay       : {args.delay}s")
        print("  dry run - nothing sent.")
        return 0

    cookie_jar = CookieJar()
    handlers: list = [urllib.request.HTTPCookieProcessor(cookie_jar)]
    if getattr(args, "insecure", False):
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=context))
    opener = urllib.request.build_opener(*handlers)
    headers = {"User-Agent": RECON_USER_AGENT}

    hidden: dict[str, str] = {}
    try:
        with opener.open(urllib.request.Request(args.url, headers=headers),
                         timeout=timeout) as response:
            hidden = _hidden_inputs(response.read().decode("utf-8", errors="replace"))
    except Exception as exc:  # noqa: BLE001
        print(f"pwforge: could not load login page: {exc}", file=sys.stderr)
        return 1

    has_detector = bool(getattr(args, "success_text", None)
                        or getattr(args, "failure_text", None)
                        or getattr(args, "success_url", None))
    if not has_detector:
        print("  warning: no --success-text/--failure-text/--success-url; "
              "attempt outcomes will be marked unknown.", file=sys.stderr)

    attempts = min(len(passwords), max(1, args.max_attempts))
    successes = 0
    print(f"  testing {attempts} candidate(s) against {args.url} "
          f"({', '.join(sorted(addresses))})")
    for index, password in enumerate(passwords[:attempts], 1):
        data = dict(hidden)
        data[args.user_field] = args.user
        data[args.pass_field] = password
        data.update(extra_data)
        request = urllib.request.Request(
            args.url, data=urllib.parse.urlencode(data).encode("utf-8"),
            headers=headers, method="POST")
        try:
            with opener.open(request, timeout=timeout) as response:
                body = response.read().decode("utf-8", errors="replace")
                status = response.status
                final_url = response.geturl()
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            status = exc.code
            final_url = exc.geturl()
        except Exception as exc:  # noqa: BLE001
            print(f"  {index:>4}  network error: {exc}")
            continue

        success_text = getattr(args, "success_text", None)
        failure_text = getattr(args, "failure_text", None)
        success_url = getattr(args, "success_url", None)
        if success_text or success_url:
            success = bool((success_text and success_text in body)
                           or (success_url and success_url in final_url))
        elif failure_text:
            success = failure_text not in body
        else:
            success = None

        label = password if getattr(args, "show_passwords", False) else mask_secret(password)
        verdict = "SUCCESS" if success else ("fail" if success is False else "unknown")
        print(f"  {index:>4}  {status}  {verdict:<7} {label}")
        if success:
            successes += 1
            print(f"        password works: {password}")
            if not getattr(args, "keep_going", False):
                break
        if args.delay > 0:
            time.sleep(args.delay)

    print(f"  finished: {successes} success(es) out of {attempts} attempt(s).")
    return 0


# -------------------------------------------------------------------------- cli
def default_output_name(profile: Profile, fmt: str) -> str:
    base = slugify(profile.label or profile.name or profile.nickname or "passwords")
    return f"{base}_passwords.{'json' if fmt == 'json' else 'txt'}"


def default_download_dir() -> Path:
    """Favorite output folder: env, config, then ~/Downloads."""
    raw = os.environ.get("PWFORGE_DOWNLOAD_DIR", "").strip()
    if not raw:
        value = load_config().get("download_dir")
        if isinstance(value, str):
            raw = value.strip()
    folder = Path(raw).expanduser() if raw else Path.home() / "Downloads"
    try:
        folder.mkdir(parents=True, exist_ok=True)
    except OSError:
        return Path.cwd()
    return folder


def default_password_path(profile: Profile, fmt: str) -> Path:
    return default_download_dir() / default_output_name(profile, fmt)


def resolve_menu_output(name: str, folder: Path | None = None) -> Path:
    """Bare filenames land in the download folder; explicit paths are kept."""
    target = Path(name).expanduser()
    if not target.is_absolute() and target.parent == Path("."):
        return (folder or default_download_dir()) / target
    return target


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
                     help="where to write (default: ~/Downloads/<name>_passwords.txt)")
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
    settings.add_argument("--timeout", type=float, default=None, metavar="SECONDS",
                          help="network timeout for find/info/breach/lab")

    ui = parser.add_argument_group("interface")
    ui.add_argument("--no-banner", action="store_true", help="hide the ASCII art")
    ui.add_argument("--no-color", action="store_true", help="disable colour")
    ui.add_argument("--no-clear", action="store_true",
                    help="keep old screens in the scrollback")
    ui.add_argument("--plain", action="store_true", help="plain-ASCII banner")
    ui.add_argument("--quiet", action="store_true", help="suppress the summary")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--timeout", type=float, default=argparse.SUPPRESS,
                        metavar="SECONDS", help="network timeout")
    common.add_argument("--threads", type=int, default=argparse.SUPPRESS,
                        metavar="N", help="parallel workers (default: 12)")
    common.add_argument("--cache-ttl", dest="cache_ttl", type=float,
                        default=argparse.SUPPRESS, metavar="HOURS",
                        help="reuse cached probe results for this long (default: 24)")
    common.add_argument("--no-cache", dest="no_cache", action="store_true",
                        default=argparse.SUPPRESS, help="ignore the recon cache")
    common.add_argument("--no-color", dest="no_color", action="store_true",
                        default=argparse.SUPPRESS, help="disable colour")

    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    help_parser = sub.add_parser(
        "help", help="explain every command, flag, and config key",
        description="Complete built-in manual. Use a topic for focused help.")
    help_parser.add_argument(
        "topic", nargs="?", metavar="TOPIC",
        help="menu, profile, settings, wordlist, recon, find, info, breach, "
             "dork, rules, strength, lab, config, tips, legal, or all")
    help_parser.add_argument("--list", action="store_true", help="list topics")
    help_parser.set_defaults(func=cmd_help)

    find = sub.add_parser(
        "find", parents=[common],
        help=f"search {len(PLATFORMS)} platforms for a name/handle",
        description=f"Probe {len(PLATFORMS)} platforms concurrently for one or more handles.")
    find.add_argument("handles", nargs="*", metavar="HANDLE",
                      help="handle, name, or several of them")
    find.add_argument("--from", dest="from_file", metavar="FILE",
                      help="read handles from a file, one per line")
    find.add_argument("--no-variants", dest="no_variants", action="store_true",
                      help="probe only the exact handle, not john.doe/johndoe/j_doe")
    find.add_argument("--max-variants", type=int, default=8, metavar="N",
                      help="cap username variants per target (default: 8)")
    find.add_argument("-o", "--out", metavar="FILE", help="write results to FILE")
    find.add_argument("--format", choices=("txt", "json", "csv", "md"), default="txt",
                      help="output format (default: txt)")
    find.add_argument("--stdout", action="store_true",
                      help="write to stdout even when --out is given")
    find.add_argument("--only-found", action="store_true",
                      help="hide not-found/unknown platforms from the report")
    find.set_defaults(func=cmd_find)

    info = sub.add_parser(
        "info", parents=[common], help="pull public info for a handle",
        description="Pull public GitHub profile data and format it.")
    info.add_argument("handle")
    info.add_argument("-o", "--out", metavar="FILE", help="write results to FILE")
    info.add_argument("--format", choices=("txt", "json", "csv", "md"), default="txt",
                      help="output format (default: txt)")
    info.add_argument("--stdout", action="store_true",
                      help="write to stdout even when --out is given")
    info.set_defaults(func=cmd_info)

    wordlist = sub.add_parser(
        "wordlist", parents=[common],
        help="stream a targeted wordlist (no RAM ceiling)",
        description="Generate candidates one at a time and write them as they are made.")
    wordlist.add_argument("--name", help="full name, e.g. 'John Doe'")
    wordlist.add_argument("--handle", help="username/alias")
    wordlist.add_argument("--year", help="birth year, e.g. 1995")
    wordlist.add_argument("--city", help="city name")
    wordlist.add_argument("--pet", help="pet name")
    wordlist.add_argument("--extra", help="any extra keyword")
    wordlist.add_argument("--words", nargs="*", metavar="WORD", help="extra words")
    wordlist.add_argument("--depth", type=int, default=None, metavar="N",
                          help="max seed words combined per candidate (default: 2)")
    wordlist.add_argument("--max", dest="max_output", type=int, default=0, metavar="N",
                          help="optional cap on total candidates (0 = no cap)")
    wordlist.add_argument("--max-join", dest="max_join", type=int, default=40, metavar="N",
                          help="max length of the joined part (0 = no limit)")
    wordlist.add_argument("--min-len", dest="min_len", type=int, default=0, metavar="N")
    wordlist.add_argument("--max-len", dest="max_len", type=int, default=128, metavar="N")
    wordlist.add_argument("--no-leet", dest="no_leet", action="store_true",
                          help="skip 1337 spellings")
    wordlist.add_argument("--suffix", action="append", metavar="TEXT",
                          help="add a custom suffix (repeatable)")
    wordlist.add_argument("-o", "--out", default=None, metavar="FILE",
                          help="output file (default: ~/Downloads/wordlist.txt or config)")
    wordlist.add_argument("--stdout", action="store_true", help="stream to stdout")
    wordlist.add_argument("--append", action="store_true", help="append to the output file")
    wordlist.add_argument("--rules-out", dest="rules_out", metavar="FILE",
                          help="also export hashcat rules matching the suffixes")
    wordlist.add_argument("--quiet", action="store_true", help="suppress progress messages")
    wordlist.set_defaults(func=cmd_wordlist_targeted)

    strength = sub.add_parser(
        "strength", parents=[common], help="offline analysis of a wordlist",
        description="Offline size, entropy, and pattern analysis of a wordlist.")
    strength.add_argument("file")
    strength.add_argument("--format", choices=("txt", "json"), default="txt")
    strength.set_defaults(func=cmd_strength)

    breach = sub.add_parser(
        "breach", parents=[common],
        help="check passwords against HaveIBeenPwned (k-anonymity)",
        description="Check candidates against the Pwned Passwords range API. "
                    "Only the first five SHA-1 characters are sent.")
    breach.add_argument("passwords", nargs="*", metavar="PASSWORD",
                        help="password(s) to check")
    breach.add_argument("--file", metavar="FILE", help="read passwords from a file")
    breach.add_argument("--stdin", action="store_true", help="read passwords from stdin")
    breach.add_argument("--show", action="store_true",
                        help="show full passwords instead of masking them")
    breach.add_argument("-o", "--out", metavar="FILE", help="write results to FILE")
    breach.add_argument("--format", choices=("txt", "json", "csv", "md"), default="txt")
    breach.add_argument("--stdout", action="store_true",
                        help="write to stdout even when --out is given")
    breach.set_defaults(func=cmd_breach)

    dork = sub.add_parser(
        "dork", parents=[common], help="generate search-engine dorks for manual review",
        description="Emit Google/Bing/DuckDuckGo queries. You run them yourself.")
    dork.add_argument("name", help="full name to search")
    dork.add_argument("--city", help="optional city/district")
    dork.add_argument("--site", action="append", metavar="DOMAIN|KEY",
                      help="site or platform key (repeatable)")
    dork.add_argument("--engine", choices=("google", "bing", "duckduckgo"),
                      default="google")
    dork.add_argument("-o", "--out", metavar="FILE", help="write results to FILE")
    dork.add_argument("--format", choices=("txt", "json", "csv", "md"), default="txt")
    dork.add_argument("--stdout", action="store_true",
                      help="write to stdout even when --out is given")
    dork.set_defaults(func=cmd_dork)

    rules = sub.add_parser(
        "rules", parents=[common], help="export hashcat .rule expansions",
        description="Export hashcat rules matching pwforge's suffix/leet logic.")
    rules.add_argument("-o", "--out", default="pwforge.rule", metavar="FILE")
    rules.add_argument("--suffix", action="append", metavar="TEXT",
                       help="add a custom suffix (repeatable)")
    rules.add_argument("--no-leet", dest="no_leet", action="store_true")
    rules.add_argument("--no-years", dest="no_years", action="store_true")
    rules.set_defaults(func=cmd_rules)

    config = sub.add_parser(
        "config", parents=[common], help="show or update ~/.pwforgerc",
        description="Show the config file, or set defaults such as timeout/depth.")
    config.add_argument("--set", action="append", metavar="KEY=VALUE",
                        help="set a value (repeatable)")
    config.add_argument("--reset", action="store_true", help="clear the config file")
    config.set_defaults(func=cmd_config)

    lab = sub.add_parser(
        "lab", parents=[common],
        help="rate-limited login test against a local target you own",
        description="Authorized lab harness. Only loopback targets are accepted by "
                    "default; use --allow-private for a lab VM on a private network.")
    lab.add_argument("--url", required=True, help="login form URL")
    lab.add_argument("--user", required=True, help="username to test")
    lab.add_argument("--user-field", default="username", help="username form field")
    lab.add_argument("--pass-field", default="password", help="password form field")
    lab.add_argument("--wordlist", required=True, help="candidate passwords")
    lab.add_argument("--data", action="append", default=[], metavar="KEY=VALUE",
                     help="extra form field (repeatable)")
    lab.add_argument("--success-text", help="text present only after a successful login")
    lab.add_argument("--failure-text", help="text present when login fails")
    lab.add_argument("--success-url", help="URL fragment present after success")
    lab.add_argument("--max-attempts", type=int, default=50, metavar="N")
    lab.add_argument("--delay", type=float, default=0.5, metavar="SECONDS")
    lab.add_argument("--keep-going", action="store_true",
                     help="do not stop after the first success")
    lab.add_argument("--dry-run", action="store_true", help="show the plan, send nothing")
    lab.add_argument("--show-passwords", action="store_true",
                     help="print candidates instead of masking them")
    lab.add_argument("--allow-private", action="store_true",
                     help="allow private/link-local lab addresses")
    lab.add_argument("--insecure", action="store_true",
                     help="skip TLS verification on a local self-signed box")
    lab.add_argument("--i-own-this-target", dest="i_own_this_target",
                     action="store_true", help="required authorization acknowledgement")
    lab.set_defaults(func=cmd_lab)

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

    if args.output:
        target = Path(args.output).expanduser()
    else:
        configured = configured_output("wordlist")
        fmt = "json" if args.format == "json" else "txt"
        target = Path(configured).expanduser() if configured else default_password_path(
            profile, fmt)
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

    if getattr(args, "command", None):
        func = getattr(args, "func", None)
        if func is None:
            parser.error(f"unknown command {args.command!r}")
        return func(args)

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
