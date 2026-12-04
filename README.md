```
                       ██████╗ ██╗    ██╗███████╗ ██████╗ ██████╗  ██████╗ ███████╗
                       ██╔══██╗██║    ██║██╔════╝██╔═══██╗██╔══██╗██╔════╝ ██╔════╝
                       ██████╔╝██║ █╗ ██║█████╗  ██║   ██║██████╔╝██║  ███╗█████╗
                       ██╔═══╝ ██║███╗██║██╔══╝  ██║   ██║██╔══██╗██║   ██║██╔══╝
                       ██║     ╚███╔███╔╝██║     ╚██████╔╝██║  ██║╚██████╔╝███████╗
                       ╚═╝      ╚══╝╚══╝ ╚═╝      ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝

                              password candidate generator
```

# pwforge

One Python file. Install it once, then type `pwforge`.

It turns facts about a client into password guesses, or into a few readable
password ideas. A separate random mode makes passwords that are not based on
the client at all. It also includes OSINT recon: concurrent handle search across
34 platforms, GitHub profile lookup, HIBP breach checks, dorks, and a guarded
local-only lab mode.

No dependencies beyond Python 3.9+.

> **Use it only on accounts you own or are allowed to test.** The wordlist
> mode builds guesses at somebody's password. That is fine for your own
> accounts, a lab, or a client who hired you to test theirs. It is not fine
> for anyone else's.

## Install

```bash
cd password-forge
chmod +x install.sh

./install.sh                       # installs to ~/.local/bin/pwforge
sudo ./install.sh /usr/local/bin   # or system-wide
```

Then:

```bash
pwforge
```

If `~/.local/bin` is not on your `PATH`, the installer tells you what to add:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

Remove it with `./install.sh --uninstall`.

If a different `pwforge` already exists, the installer refuses to overwrite
it. Use `./install.sh --force` to keep a backup and replace it.

You can also run it without installing: `python3 pwforge.py`.

## The menu

Running `pwforge` with no arguments shows the banner and this menu:

```
  pwforge · Main
  ──────────────────────────────────────────────────────────
  Profile : John Carter · Dhaka · 1998-05-21  (saved as john)
  Settings: 8-24 chars · all combinations · leet on · dates on

  Pick a number, or type the word after the dot.

    1  Make a wordlist               · gen
    2  Top strongest                 · top
    3  Suggest passwords             · suggest
    4  Random password               · random
    5  Check a password              · check
    6  Profiles                      · profiles
    7  Settings                      · set
    8  OSINT recon (34 sites)        · recon
    9  Help & usage                  · help
    0  Quit                          · q
```

Every screen uses the same rules:

- `0` goes back. Always.
- The top line shows where you are: `Main > Settings`.
- The banner is your header: current profile and current settings at a glance.
- Type the number, or the short word (`gen`, `top`, `suggest`, `random`,
  `check`, `profiles`, `set`, `edit`, `help`, `q`).
- Type `9` or `h` anywhere in the main menu to open the built-in help browser.
- If no profile is loaded, wordlist/top/suggest ask for a name first, so you can
  try them immediately and save the details later.
- The screen clears between steps, scrollback included. Add `--no-clear`
  (or set `PWFORGE_NO_CLEAR=1`) if you want to keep history.

### What each choice does

| Choice | What happens |
|---|---|
| Make a wordlist | Writes many guesses to `~/Downloads`: plain text, or JSON with scores |
| Top strongest | Checks all guesses and shows only the best few |
| Suggest passwords | Shows 10 readable passwords built from the client's words |
| Random password | Letters/numbers/symbols, or a few random words — not personal |
| Check a password | Scores one password as a number out of 100 |
| Profiles | Save, open, edit, delete named clients |
| Settings | Lengths, limits, defaults |
| OSINT recon | Concurrent handle search, GitHub info, dorks, breach checks |
| Help & usage | Full manual for every command, flag, config key, and safety rule |

### Built-in help

Everything is also explained inside the tool, so it works offline:

```bash
pwforge help              # overview and topic list
pwforge help lab          # one focused topic
pwforge help all          # every topic
pwforge help --list       # topic names only
pwforge find --help       # flags for one command
```

Topics: `menu`, `profile`, `settings`, `wordlist`, `recon`, `find`, `info`,
`breach`, `dork`, `rules`, `strength`, `lab`, `config`, `tips`, `legal`.
`osint` maps to `recon`; `hashcat` to `rules`. In the menu, choose `9` or type
`h`, then enter a topic (`lab`, `recon`, `all`, ...) or `0` to go back.


## Profiles

Type `pwforge`, choose `6` (Profiles), then `3` (Edit). It asks one question
at a time — 26 short questions: name, nickname, surname, partner, pets, kids,
city, country, birthday, anniversary, extra words, numbers, email/username,
employer or school, favourite colour, sports team, band or artist, food, car,
phone last 4, postal code, birthplace, siblings, old passwords, zodiac sign,
and finally "Anything else?" for any other words you want to include.
Press Enter to skip anything you don't have (or to keep the value already
there), `-` to clear a field, and `0` alone to stop. At the end it shows the
profile and offers to save it under a name.

Old passwords are used to generate variations of them, and they are stored as
plain text in the profile file — only add them if that file is somewhere safe.

After a wordlist or JSON export, the full path is printed. It also stays at the
top of every menu screen as "Last file", so you can find it again.

Save it with `2` — it lands in `~/.pwforge/profiles/<name>.json` and shows up
in your header next time. Open it with `1`. You never retype a client.

If a screen has nothing to show (no saved profiles yet, empty profile), a
short message appears at the top telling you the next step. It never sits
there doing nothing, and `0` still goes back.

The same profiles work from the command line:

```bash
pwforge --list-profiles
pwforge --profile john --recommend
```

Or use the JSON file directly:

```bash
pwforge --profile ~/clients/john.json -o john.txt
```

## Settings and the config file

`7` (Settings) changes lengths, limits and toggles. `s` saves them to
`~/.pwforgerc`, so the next run starts with your values.

```json
{
  "min_len": 8,
  "max_len": 24,
  "max_output": 0,
  "count": 10,
  "salt_words": 0,
  "leet": true,
  "dates": true,
  "special": true,
  "use_year": false
}
```

Recon defaults can live in the same file:

```json
{
  "timeout": 10,
  "threads": 12,
  "cache_ttl": 24,
  "depth": 2,
  "wordlist_out": "wordlists/default.txt",
  "find_out": "recon/find.json"
}
```

`wordlist_out`, `find_out`, `info_out`, `breach_out`, and `dork_out` set default
output paths; a shared `output` key works too. Set them with
`pwforge config --set timeout=5 --set depth=3`. Command-line flags still win
over the file.

## Where password files are saved

Generated password files are saved in `~/Downloads` by default. On this machine
that is `/home/d4rkman/Downloads`. The menu shows the folder before asking for a
file name. A bare name goes to Downloads; type a full path to use another folder.

To use a different folder permanently:

```bash
pwforge config --set download_dir=/home/d4rkman/Documents/wordlists
```

This writes `"download_dir"` into `~/.pwforgerc`. You can also edit that file by
hand:

```json
{
  "download_dir": "/home/d4rkman/Documents/wordlists"
}
```

For one command only, pass an output path:

```bash
pwforge --name John -o /home/d4rkman/Documents/wordlists/john.txt
pwforge wordlist --name "John Doe" --out /home/d4rkman/Documents/wordlists/john.txt
```

Or override the folder with an environment variable:

```bash
PWFORGE_DOWNLOAD_DIR=/home/d4rkman/Desktop pwforge --name John
```

To print instead of writing a file:

```bash
pwforge --name John --stdout > /home/d4rkman/Documents/wordlists/john.txt
```

Precedence, highest first:

1. `-o` / `--out`
2. `wordlist_out` or shared `output` config key
3. `download_dir` config key or `PWFORGE_DOWNLOAD_DIR`
4. `~/Downloads`

Use absolute paths in the config file when you want a fixed location.

## Command line

```bash
pwforge --name John --nickname Johnny --dob 1998-05-21 --city Dhaka \
    --pet Max --words snowflake cookie --nums 7 2024 -o john.txt

pwforge --name John --pet Max --recommend
pwforge --name John --dob 1998-05-21 --check 'John1998!'
pwforge --random chars --random-count 3
pwforge --random words --random-count 2 --stdout
pwforge --profile john --top 10 -o best.txt
pwforge --profile john --format json -o john.json
```

### Options

| Option | Meaning |
|---|---|
| `--name`, `--nickname`, `--surname` | names, also split into parts and initials |
| `--partner`, `--kid`, `--pet` | family and pets (repeatable) |
| `--city`, `--country`, `--street` | places |
| `--company`, `--team` | employer/school and sports team |
| `--email`, `--color`, `--band`, `--food` | handle and favourites |
| `--car`, `--postal`, `--birthplace`, `--zodiac` | car, zip/postal code, birthplace, star sign |
| `--sibling`, `--old-password` | sibling names, old passwords (repeatable) |
| `--dob`, `--anniversary` | dates, many spellings |
| `--house`, `--phone` | short numbers |
| `--words W [W ...]` | extra words |
| `--nums N [N ...]` | lucky or meaningful numbers |
| `--profile NAME\|FILE` | a saved profile or a JSON file |
| `--recommend` | show password ideas instead of a wordlist |
| `--check PASSWORD` | score one password and exit |
| `--random chars\|words` | make unconnected random passwords |
| `--format txt\|json\|hashcat` | plain text, JSON with scores, or hashcat-ready |
| `-o`, `--output FILE` | where to write (default: `~/Downloads/...`) |
| `--stdout` | print instead of writing a file |
| `--top N` | keep only the N strongest |
| `--min-score N` | drop guesses below this score |
| `--sort likely\|strength` | keep generation order, or sort by strength |
| `--drop-common` | remove known common passwords |
| `--min-len`, `--max-len` | length window |
| `--max-output N` | how many guesses to make (`0` = all, the default) |
| `--count N` | ideas to show |
| `--salt-words N` | unrelated words mixed into ideas |
| `--leet / --no-leet` | 1337 spellings |
| `--dates / --no-dates` | dates of birth and anniversaries |
| `--special / --no-special` | symbols |
| `--random-count`, `--random-len`, `--random-words` | random mode sizes |
| `--no-banner`, `--no-color` | quieter output |

`hashcat` output is the same as plain text: one password per line, no spaces,
no duplicates, so `hashcat -a 0` or `john --wordlist` can read it directly.

## OSINT recon

The recon commands probe public pages and APIs. They never attempt logins.

```bash
pwforge find johndoe --format json -o johndoe.json
pwforge find "John Doe" --variants --only-found
pwforge find --from handles.txt --threads 20 --timeout 5
pwforge info johndoe --format md -o github.md
pwforge breach password hunter2 --stdin < candidates.txt
pwforge dork "John Doe" --city Dhaka --engine duckduckgo
pwforge wordlist --name "John Doe" --year 1995 --depth 3 --rules-out leet.rule
pwforge strength wordlist.txt --format json
pwforge rules -o suffixes.rule
pwforge config --set timeout=5 --set depth=3
```

`find` checks 34 platforms concurrently. Instagram, Facebook, Threads, Spotify,
and Twitch often answer with `blocked`/`unknown` instead of a clean 404. Tumblr
and WordPress are subdomain-style, so a miss is a DNS failure (`code` is empty),
not a 404. Treat every status as a weak signal and verify hits yourself.

`breach` uses the HaveIBeenPwned Pwned-Passwords range API with k-anonymity:
only the first five SHA-1 characters are sent, never the password. A hit means
the candidate is already in a public breach corpus and should not be reused.

`lab` is the only mode that submits login forms, and it refuses anything that
does not resolve to loopback. Add `--allow-private` for a lab VM on a private
network, and `--i-own-this-target` to acknowledge authorization:

```bash
pwforge lab --url http://127.0.0.1/dvwa/login.php --user admin \
    --wordlist candidates.txt --success-text "Logout" --i-own-this-target
```

Recon results are cached in `~/.pwforge/recon-cache.json` for 24 hours. Override
with `--cache-ttl HOURS` or `--no-cache`. `--format` accepts `txt`, `json`, `csv`,
and `md` for `find`, `info`, `breach`, and `dork`.

## What the wordlist contains

Guesses come out roughly in order of likelihood, in six steps:

1. the words themselves: `Snowflakes`, `sn0wflakes`
2. word + popular ending: `janedoe123`, `janedoe!`, `janedoe2025`
3. word + word: `janecookie`, `jane_cookie`, `janecookie1`
4. word + every number/year/symbol: `janedoe1990`, `janedoe42!`
5. number/symbol + word: `123jane`, `!janedoe`
6. two words + ending: `jane_cookie123`

Words are expanded with lowercase, Capitalised, UPPER, a light and a heavy
1337 spelling. Dates become `12041990`, `120490`, `12apr`, `90`,
`1990.04.12` and friends. Spaces are removed (`Green Road` → `GreenRoad`).
Duplicates and out-of-range lengths are dropped.

## Strength scores

Every guess can get a score from 0 to 100:

- **Brute force** — the size of the search space if every character were
  random. It flatters word-based passwords, so it is shown for reference.
- **Realistic** — words are counted as words. `c00kie` is read as `cookie`,
  and a long run of digits is treated as a date, not as randomness.
- **Personal info** — how much of the password is one of the client's facts.
  This is the part that matters if someone knows the client.

| Score | Verdict |
|---|---|
| 80–100 | excellent |
| 60–79 | strong |
| 40–59 | fair |
| 0–39 | weak |

A password made only of the client's facts is rarely above "fair" — that is
intentional. Add `--salt-words` (or "Extra random words" in Settings) to mix
in unrelated words and watch the score rise. The random mode is the honest
way to get an "excellent".

## Saving and copying

- Wordlists: plain `.txt` (also hashcat/john-ready), or `.json` with score,
  verdict, bits, personal words, common-password flag and how it was built.
- Menu results: after a list of passwords, type a number to copy it to the
  clipboard. It uses `wl-copy`, `xclip`, `xsel` or `pbcopy`, whichever exists;
  if none does, it tells you what to install.
- `--top 10` and "Top strongest" give you just the best few instead of the
  full dump.

## Not built yet

Batch mode (a CSV of clients in, one wordlist per client out) is the one item
from the wish list that is not here. It is a different workflow from the
menu, and the tool is already long. Ask and it can be added as
`pwforge --batch clients.csv --outdir wordlists/`.

## Honest limits

- These are guesses. A 12-character personal password can be excellent
  against brute force and still fall in five minutes of targeted guessing.
- The bundled common-password list (230 entries) and word list (202) are
  small on purpose. Swap in `rockyou`/`10k-most-common` and a Diceware list
  for real work.
- Never reuse a password. For actual security use a password manager with
  random 20+ character secrets. Random mode gives you those.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

78 tests: dates, word variants, profiles, config, wordlist limits, scoring,
suggestions, quick-start menu flows, random mode, clipboard fallback, default
Download output paths, OSINT recon, caching, lab target guards, help topics,
CLI, menu navigation and the installer.
