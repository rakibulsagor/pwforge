"""Tests for pwforge 3.

Run with:  python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = ROOT / "pwforge.py"

_spec = importlib.util.spec_from_file_location("pwforge_under_test", MODULE_PATH)
pw = importlib.util.module_from_spec(_spec)
sys.modules["pwforge_under_test"] = pw
_spec.loader.exec_module(pw)

PROFILE = pw.Profile.from_dict({
    "name": "Jane Doe",
    "dob": "1990-04-12",
    "pets": ["Snowflakes", "Cookie"],
    "words": ["sunset"],
    "nums": ["7"],
})

TEMP_ROOT = Path(tempfile.mkdtemp(prefix="pwforge-tests-"))
TEST_ENV = {
    **os.environ,
    "PWFORGE_CONFIG": str(TEMP_ROOT / "rc"),
    "PWFORGE_PROFILES": str(TEMP_ROOT / "profiles"),
    "PWFORGE_DOWNLOAD_DIR": str(TEMP_ROOT / "Downloads"),
}


def tearDownModule() -> None:
    import shutil

    shutil.rmtree(TEMP_ROOT, ignore_errors=True)


def run_cli(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(MODULE_PATH), *args],
        capture_output=True, text=True, input=stdin, cwd=ROOT, timeout=180,
        env=TEST_ENV,
    )


class DateTests(unittest.TestCase):
    def test_parse_formats(self):
        self.assertEqual(pw.parse_dob("1998-05-21").month, 5)
        self.assertEqual(pw.parse_dob("21/05/1998").day, 21)
        self.assertEqual(pw.parse_dob("1998").year, 1998)
        self.assertIsNone(pw.parse_dob("not a date"))

    def test_tokens(self):
        values = pw.date_tokens(pw.parse_dob("1990-04-12"))
        for expected in ("1990", "90", "12041990", "120490", "12apr", "apr12"):
            self.assertIn(expected, values)


class TextTests(unittest.TestCase):
    def test_variants(self):
        values = pw.word_variants("Cookie")
        self.assertIn("cookie", values)
        self.assertIn("Cookie", values)
        self.assertIn("c00k13", values)
        self.assertEqual(len(values), len(set(values)))

    def test_variants_ignore_empty(self):
        self.assertEqual(pw.word_variants("   "), [])


class ProfileTests(unittest.TestCase):
    def test_seeds_are_compacted_and_unique(self):
        texts = [seed.text for seed in PROFILE.seeds()]
        self.assertIn("JaneDoe", texts)
        self.assertNotIn("Jane Doe", texts)
        self.assertEqual(len(texts), len({text.lower() for text in texts}))

    def test_from_dict_aliases(self):
        profile = pw.Profile.from_dict({"birthdate": "1990-04-12",
                                        "keywords": "a, b", "pet": "Rex"})
        self.assertEqual(profile.dob, "1990-04-12")
        self.assertEqual(profile.words, ["a", "b"])
        self.assertEqual(profile.pets, ["Rex"])

    def test_new_fields_become_seeds(self):
        profile = pw.Profile.from_dict({
            "email": "john.smith@example.com",
            "color": "blue",
            "car": "Tesla",
            "zodiac": "scorpio",
            "siblings": ["Ana"],
            "old_passwords": ["Summer2019!"],
            "postal": "1207",
        })
        texts = {seed.text for seed in profile.seeds()}
        for expected in ("john.smith@example.com", "john.smith", "blue", "Tesla",
                         "scorpio", "Ana", "Summer2019!", "1207"):
            self.assertIn(expected, texts)

    def test_to_dict_roundtrip(self):
        again = pw.Profile.from_dict(PROFILE.to_dict())
        self.assertEqual(again.seeds(), PROFILE.seeds())

    def test_empty_profile(self):
        self.assertTrue(pw.Profile().is_empty())
        self.assertFalse(PROFILE.is_empty())


class WordlistTests(unittest.TestCase):
    def test_cap_bounds_and_uniqueness(self):
        candidates = pw.generate_wordlist(
            PROFILE, pw.Options(max_output=200, min_len=8, max_len=20))
        self.assertEqual(len(candidates), 200)
        self.assertTrue(all(8 <= len(value) <= 20 for value in candidates))
        self.assertEqual(len(candidates), len(set(candidates)))

    def test_deterministic(self):
        options = pw.Options(max_output=300)
        self.assertEqual(pw.generate_wordlist(PROFILE, options),
                         pw.generate_wordlist(PROFILE, options))

    def test_expected_combinations(self):
        candidates = pw.generate_wordlist(
            PROFILE, pw.Options(max_output=20000, min_len=6, max_len=24))
        for expected in ("janedoe", "janecookie", "janedoe123", "12041990"):
            self.assertIn(expected, candidates)

    def test_complexity_filter(self):
        candidates = pw.generate_wordlist(
            PROFILE, pw.Options(max_output=100, complexity=True))
        self.assertTrue(candidates)
        self.assertTrue(all(len(pw.char_classes(value)) >= 3 for value in candidates))

    def test_default_makes_every_combination(self):
        candidates = pw.generate_wordlist(PROFILE)
        self.assertGreater(len(candidates), 5000)

    def test_candidates_have_recipes(self):
        candidates = pw.generate_candidates(PROFILE, pw.Options(max_output=50))
        self.assertTrue(all(candidate.recipe for candidate in candidates))


class ScoringTests(unittest.TestCase):
    def setUp(self):
        self.seeds = PROFILE.seeds()

    def test_personal_with_leet_and_reverse(self):
        for password in ("Cookie123", "c00kie99", "sekalfwons42"):
            self.assertTrue(pw.analyze(password, self.seeds)["personal"], password)

    def test_common_password(self):
        report = pw.analyze("password", self.seeds)
        self.assertTrue(report["common"])
        self.assertEqual(report["score"], 5)

    def test_word_aware_bits_below_brute_force(self):
        password = "Snowflakes_Cookie1990!"
        self.assertLess(pw.effective_bits(password, self.seeds),
                        pw.entropy_bits(password))

    def test_random_string_is_strong(self):
        report = pw.analyze("kR7#mQ2$vX9pLw", [])
        self.assertIn(report["verdict"], {"strong", "excellent"})

    def test_random_characters_score_high(self):
        report = pw.analyze("Q7#vL2$mR9@xK4", [])
        self.assertGreaterEqual(report["score"], 80)

    def test_heavily_personal_is_not_excellent(self):
        report = pw.analyze("Snowflakes_Cookie1990!", self.seeds)
        self.assertNotEqual(report["verdict"], "excellent")
        self.assertLessEqual(report["score"], 55)

    def test_short_password_is_weak(self):
        self.assertEqual(pw.analyze("abc", [])["verdict"], "weak")


class SuggestTests(unittest.TestCase):
    def test_count_and_bounds(self):
        results = pw.suggest_passwords(PROFILE, pw.Options(count=6, seed=7))
        self.assertEqual(len(results), 6)
        for item in results:
            self.assertTrue(8 <= item["length"] <= 24)
            self.assertIn("recipe", item)

    def test_deterministic(self):
        options = pw.Options(count=5, seed=99)
        first = [item["password"] for item in pw.suggest_passwords(PROFILE, options)]
        second = [item["password"] for item in pw.suggest_passwords(PROFILE, options)]
        self.assertEqual(first, second)

    def test_salts_reduce_personal_share(self):
        window = {"count": 8, "seed": 5, "min_len": 12, "max_len": 28}
        plain = pw.suggest_passwords(PROFILE, pw.Options(salt_words=0, **window))
        salted = pw.suggest_passwords(PROFILE, pw.Options(salt_words=2, **window))
        self.assertLess(sum(item["coverage"] for item in salted),
                        sum(item["coverage"] for item in plain))

    def test_no_words_raises(self):
        with self.assertRaises(ValueError):
            pw.suggest_passwords(pw.Profile.from_dict({"dob": "1990-04-12"}))


class RandomTests(unittest.TestCase):
    def test_random_chars(self):
        value = pw.random_chars(20)
        self.assertEqual(len(value), 20)
        self.assertEqual(len(pw.char_classes(value)), 4)

    def test_random_words(self):
        value = pw.random_words(5)
        parts = value.split("-")
        self.assertEqual(len(parts), 5)
        self.assertRegex(value, r"\d{2}$")


class StorageTests(unittest.TestCase):
    def test_profile_save_load_delete(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(pw, "PROFILE_DIR", Path(tmp)):
                path = pw.save_profile(PROFILE, "jane")
                self.assertTrue(path.exists())
                self.assertEqual(pw.list_profiles(), ["jane"])
                loaded = pw.load_saved_profile("jane")
                self.assertEqual(loaded.name, "Jane Doe")
                self.assertTrue(pw.delete_saved_profile("jane"))
                self.assertEqual(pw.list_profiles(), [])

    def test_config_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(pw, "CONFIG_PATH", Path(tmp) / "rc"):
                options = pw.Options(min_len=11, max_len=30, count=7, leet=False)
                pw.save_config(options)
                loaded = pw.load_settings()
                self.assertEqual(loaded.min_len, 11)
                self.assertEqual(loaded.max_len, 30)
                self.assertEqual(loaded.count, 7)
                self.assertFalse(loaded.leet)

    def test_clipboard_reports_missing_tool(self):
        with patch.object(pw.shutil, "which", return_value=None):
            copied, detail = pw.copy_to_clipboard("secret")
        self.assertFalse(copied)
        self.assertIn("install", detail)


class CliTests(unittest.TestCase):
    def test_version(self):
        result = run_cli("--version")
        self.assertEqual(result.returncode, 0)
        self.assertIn("pwforge 3.3.1", result.stdout)

    def test_stdout_wordlist(self):
        result = run_cli("--name", "John", "--words", "snowflake",
                         "--max-output", "50", "--stdout")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(result.stdout.splitlines()), 50)

    def test_file_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "out.txt"
            result = run_cli("--name", "John", "--words", "snowflake",
                             "--max-output", "40", "-o", str(target))
            self.assertEqual(result.returncode, 0)
            self.assertEqual(len(target.read_text(encoding="utf-8").splitlines()), 40)

    def test_check(self):
        result = run_cli("--name", "John", "--dob", "1998-05-21",
                         "--check", "John1998!")
        self.assertEqual(result.returncode, 0)
        self.assertIn("Personal info", result.stdout)

    def test_recommend_table(self):
        result = run_cli("--name", "John", "--pet", "Max", "--recommend",
                         "--count", "4", "--seed", "3")
        self.assertEqual(result.returncode, 0)
        self.assertIn("Password", result.stdout)
        self.assertIn("Verdict", result.stdout)

    def test_output_path_is_shown(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "out.txt"
            result = run_cli("--name", "John", "--words", "snowflake",
                             "--max-output", "20", "-o", str(target))
            self.assertEqual(result.returncode, 0)
            self.assertIn(str(target.resolve()), result.stdout)

    def test_new_cli_flags(self):
        result = run_cli("--email", "jane@example.com", "--color", "teal",
                         "--car", "Mini", "--min-len", "4", "--max-output", "200",
                         "--stdout")
        self.assertEqual(result.returncode, 0)
        lines = result.stdout.splitlines()
        self.assertIn("teal", lines)
        self.assertIn("Mini", lines)

    def test_missing_details_is_usage_error(self):
        result = run_cli("--recommend")
        self.assertEqual(result.returncode, 2)

    def test_json_export(self):
        result = run_cli("--name", "John", "--dob", "1998-05-21",
                         "--max-output", "20", "--format", "json", "--stdout")
        self.assertEqual(result.returncode, 0)
        rows = json.loads(result.stdout)
        self.assertEqual(len(rows), 20)
        self.assertIn("score", rows[0])
        self.assertIn("bits_realistic", rows[0])
        self.assertIn("recipe", rows[0])

    def test_top_strongest(self):
        result = run_cli("--name", "John", "--max-output", "300",
                         "--top", "3", "--stdout")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(result.stdout.splitlines()), 3)

    def test_drop_common(self):
        plain = run_cli("--name", "cookie", "--min-len", "4",
                        "--max-output", "80", "--stdout")
        self.assertIn("cookie", plain.stdout.splitlines())
        dropped = run_cli("--name", "cookie", "--min-len", "4",
                          "--max-output", "80", "--drop-common", "--stdout")
        self.assertEqual(dropped.returncode, 0)
        self.assertNotIn("cookie", dropped.stdout.splitlines())

    def test_random_mode(self):
        result = run_cli("--random", "chars", "--random-count", "3", "--stdout")
        self.assertEqual(result.returncode, 0)
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 3)
        self.assertTrue(all(len(line) == 16 for line in lines))

    def test_list_profiles(self):
        folder = Path(TEST_ENV["PWFORGE_PROFILES"])
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "demo.json").write_text('{"name": "Demo"}', encoding="utf-8")
        result = run_cli("--list-profiles")
        self.assertEqual(result.returncode, 0)
        self.assertIn("demo", result.stdout)

    def test_open_without_profiles_is_not_a_dead_end(self):
        folder = Path(TEST_ENV["PWFORGE_PROFILES"])
        folder.mkdir(parents=True, exist_ok=True)
        for path in folder.glob("*.json"):
            path.unlink()
        result = run_cli(stdin="6\n1\n0\n0\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn("No saved profiles yet", result.stdout)

    def test_menu_save_profile(self):
        stdin = "6\n3\nMenuTester\n" + "\n" * 25 + "y\n\n0\n0\n"
        result = run_cli(stdin=stdin)
        self.assertEqual(result.returncode, 0)
        self.assertIn("Saved", result.stdout)
        saved = Path(TEST_ENV["PWFORGE_PROFILES"]) / "menutester.json"
        self.assertTrue(saved.is_file())

    def test_menu_quits(self):
        result = run_cli(stdin="0\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn("password candidate generator", result.stdout)
        self.assertIn("Make a wordlist", result.stdout)

    def test_menu_settings_breadcrumb(self):
        result = run_cli(stdin="7\n0\n0\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn("Main > Settings", result.stdout)

    def test_menu_edit_one_by_one(self):
        stdin = "6\n3\nJane Doe\n" + "\n" * 25 + "n\n0\n0\n"
        result = run_cli(stdin=stdin)
        self.assertEqual(result.returncode, 0)
        self.assertIn("Main > Profiles > Edit", result.stdout)
        self.assertIn("Press Enter to skip", result.stdout)
        self.assertIn("Jane Doe", result.stdout)

    def test_menu_skip_everything(self):
        stdin = "6\n3\n" + "\n" * 26 + "0\n0\n"
        result = run_cli(stdin=stdin)
        self.assertEqual(result.returncode, 0)
        self.assertIn("Nothing entered", result.stdout)

    def test_menu_stop_with_zero(self):
        result = run_cli(stdin="6\n3\nJane\n0\n0\n0\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn("Stopped", result.stdout)

    def test_back_from_random_screen(self):
        result = run_cli(stdin="4\n0\n0\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn("Random password", result.stdout)


class ReconTests(unittest.TestCase):
    def test_platform_list_is_expanded(self):
        self.assertGreaterEqual(len(pw.PLATFORMS), 30)
        for name in ("threads", "twitch", "tumblr", "wordpress", "npm", "pypi"):
            self.assertIn(name, pw.PLATFORMS)

    def test_username_variants(self):
        variants = pw.username_variants("John Doe")
        for expected in ("johndoe", "john.doe", "john_doe", "jdoe", "j_doe"):
            self.assertIn(expected, variants)
        self.assertIn("johndoe", pw.username_variants("john.doe"))

    def test_targeted_stream_and_rules(self):
        args = pw.build_parser().parse_args([
            "wordlist", "--name", "John Doe", "--year", "1995",
        ])
        seeds = pw.targeted_seeds(args)
        candidates = list(pw.iter_targeted_candidates(
            seeds, depth=2, leet=False, suffixes=["", "1"], separators=["", "_", "."],
            max_output=100))
        self.assertEqual(len(candidates), 100)
        self.assertIn("johndoe", candidates)
        self.assertIn("john.doe", candidates)
        rules = pw.hashcat_rules(["123"], leet=True)
        self.assertIn("$1$2$3", rules)
        self.assertIn("sa@", rules)

    def test_render_formats(self):
        records = [{"a": 1, "b": "x|y"}]
        self.assertEqual(json.loads(pw.render_records(records, ["a", "b"],
                                                      ["A", "B"], "json")), records)
        self.assertIn("a,b", pw.render_records(records, ["a", "b"], ["A", "B"], "csv"))
        self.assertIn("| A | B |", pw.render_records(records, ["a", "b"],
                                                     ["A", "B"], "md"))
        self.assertIn("x|y", pw.render_records(records, ["a", "b"], ["A", "B"], "txt"))

    def test_cache_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_path = Path(tmp) / "cache.json"
            with patch.object(pw, "RECON_CACHE_PATH", cache_path):
                cache = {}
                cache[pw.cache_key("John", "github")] = {
                    "ts": 0, "status": "found", "code": 200,
                    "detail": "", "url": "https://github.com/John",
                }
                pw.save_recon_cache(cache)
                loaded = pw.load_recon_cache()
                self.assertIn("john|github", loaded)
                self.assertIsNotNone(
                    pw.cache_lookup(loaded, "John", "github", ttl_hours=10 ** 6))

    def test_find_concurrent_formats_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_path = Path(tmp) / "cache.json"

            def fake_probe(url, timeout):
                return (200 if "github.com" in url else 404, "")

            buffer = io.StringIO()
            with patch.object(pw, "probe_url", side_effect=fake_probe), \
                    patch.object(pw, "RECON_CACHE_PATH", cache_path), \
                    redirect_stdout(buffer):
                code = pw.main([
                    "find", "tester", "--no-variants", "--no-cache",
                    "--threads", "4", "--format", "json", "--stdout",
                ])
            self.assertEqual(code, 0)
            records = json.loads(buffer.getvalue())
            self.assertEqual(len(records), len(pw.PLATFORMS))
            self.assertEqual(len([r for r in records if r["status"] == "found"]), 1)

    def test_breach_parses_range_response(self):
        digest = hashlib.sha1(b"password").hexdigest().upper()
        suffix = digest[5:]

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self):
                return f"ABCDEF:1\r\n{suffix}:42\r\n".encode()

        with patch.object(pw.urllib.request, "urlopen", return_value=FakeResponse()):
            count, prefix = pw.hibp_count("password", 1)
        self.assertEqual(count, 42)
        self.assertEqual(prefix, digest[:5])

    def test_lab_refuses_public_targets(self):
        with tempfile.TemporaryDirectory() as tmp:
            wordlist = Path(tmp) / "wl.txt"
            wordlist.write_text("admin\n", encoding="utf-8")
            args = pw.build_parser().parse_args([
                "lab", "--url", "http://example.com/login", "--user", "admin",
                "--wordlist", str(wordlist), "--i-own-this-target",
            ])
            errors = io.StringIO()
            with redirect_stderr(errors):
                code = pw.cmd_lab(args)
            self.assertEqual(code, 2)
            self.assertIn("refusing target", errors.getvalue())

    def test_config_preserves_recon_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rc"
            path.write_text('{"timeout": 3, "depth": 4}\n', encoding="utf-8")
            with patch.object(pw, "CONFIG_PATH", path):
                pw.save_config(pw.Options(min_len=10))
                data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["timeout"], 3)
            self.assertEqual(data["depth"], 4)
            self.assertEqual(data["min_len"], 10)

    def test_new_cli_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            wordlist = Path(tmp) / "wl.txt"
            result = run_cli("wordlist", "--name", "John", "--depth", "1",
                             "--max", "12", "--out", str(wordlist), "--quiet")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(wordlist.read_text(encoding="utf-8").splitlines()), 12)

            rules = Path(tmp) / "pw.rule"
            result = run_cli("rules", "--out", str(rules))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("$1$2$3", rules.read_text(encoding="utf-8"))

            result = run_cli("dork", "John Doe", "--city", "Dhaka", "--format", "json")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)[0]["site"], "linkedin.com")

            result = run_cli("strength", str(wordlist), "--format", "json")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["lines"], 12)

            result = run_cli("config", "--set", "timeout=3", "--set", "depth=3")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('"timeout": 3.0', result.stdout)

            result = run_cli("--help")
            self.assertEqual(result.returncode, 0)
            self.assertIn(f"search {len(pw.PLATFORMS)} platforms", result.stdout)

    def test_menu_has_recon_entry(self):
        result = run_cli(stdin="8\n0\n0\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn("OSINT recon", result.stdout)
        self.assertIn("Breach check", result.stdout)


class OutputPathTests(unittest.TestCase):
    def test_default_download_dir_uses_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"PWFORGE_DOWNLOAD_DIR": tmp}):
                self.assertEqual(pw.default_download_dir(), Path(tmp))

    def test_default_download_dir_uses_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "rc"
            target = Path(tmp) / "wordlists"
            config.write_text(json.dumps({"download_dir": str(target)}),
                              encoding="utf-8")
            with patch.object(pw, "CONFIG_PATH", config), \
                    patch.dict(os.environ, {"PWFORGE_DOWNLOAD_DIR": ""}):
                self.assertEqual(pw.default_download_dir(), target)
            self.assertTrue(target.is_dir())

    def test_classic_default_saves_to_downloads(self):
        result = run_cli("--name", "Downloader", "--words", "snowflake",
                         "--max-output", "10")
        self.assertEqual(result.returncode, 0, result.stderr)
        target = Path(TEST_ENV["PWFORGE_DOWNLOAD_DIR"]) / "downloader_passwords.txt"
        self.assertTrue(target.is_file())
        self.assertEqual(len(target.read_text(encoding="utf-8").splitlines()), 10)
        self.assertIn(str(target.resolve()), result.stdout)

    def test_streaming_default_saves_to_downloads(self):
        result = run_cli("wordlist", "--name", "Streamtest", "--depth", "1",
                         "--max", "10", "--quiet")
        self.assertEqual(result.returncode, 0, result.stderr)
        target = Path(TEST_ENV["PWFORGE_DOWNLOAD_DIR"]) / "wordlist.txt"
        self.assertTrue(target.is_file())
        self.assertEqual(len(target.read_text(encoding="utf-8").splitlines()), 10)

    def test_menu_default_saves_to_downloads(self):
        result = run_cli(stdin="1\nMenu Person\n\n1\n\n0\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        target = Path(TEST_ENV["PWFORGE_DOWNLOAD_DIR"]) / "menu-person_passwords.txt"
        self.assertTrue(target.is_file())
        self.assertIn(str(target.resolve()), result.stdout)

    def test_explicit_output_goes_where_asked(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "custom.txt"
            result = run_cli("--name", "Explicit", "--max-output", "5",
                             "-o", str(target))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(target.is_file())
            self.assertEqual(len(target.read_text(encoding="utf-8").splitlines()), 5)


class HelpTests(unittest.TestCase):
    def test_help_overview(self):
        result = run_cli("help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("complete help", result.stdout)
        self.assertIn("TOPICS", result.stdout)
        self.assertIn("pwforge help all", result.stdout)
        self.assertIn("legal", result.stdout)

    def test_help_topics_and_aliases(self):
        result = run_cli("help", "lab")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("guarded login testing", result.stdout)
        self.assertIn("--i-own-this-target", result.stdout)

        result = run_cli("help", "osint")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("OSINT recon overview", result.stdout)

        result = run_cli("help", "nope")
        self.assertEqual(result.returncode, 2)
        self.assertIn("Unknown help topic", result.stdout)

    def test_help_lists_every_topic(self):
        result = run_cli("help", "--list")
        self.assertEqual(result.returncode, 0, result.stderr)
        for topic in ("menu", "profile", "wordlist", "recon", "find", "info",
                      "breach", "dork", "rules", "strength", "lab", "config",
                      "tips", "legal"):
            self.assertIn(topic, result.stdout)

        result = run_cli("help", "all")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("WORDLIST", result.stdout)
        self.assertIn("LEGAL", result.stdout)

    def test_help_command_has_help(self):
        result = run_cli("help", "--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Complete built-in manual", result.stdout)

    def test_menu_has_help_entry(self):
        result = run_cli(stdin="9\nlab\n0\n0\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn("Help & usage", result.stdout)
        self.assertIn("guarded login testing", result.stdout)


class MenuWorkflowTests(unittest.TestCase):
    def test_top_strongest_quick_start_without_profile(self):
        result = run_cli(stdin="2\nJane Doe\n\n\n0\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Quick start", result.stdout)
        self.assertIn("Top strongest", result.stdout)
        self.assertIn("Checking", result.stdout)
        self.assertIn("Built from", result.stdout)

    def test_suggest_quick_start_without_profile(self):
        result = run_cli(stdin="3\nJane Doe\n\n\n0\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Quick start", result.stdout)
        self.assertIn("Suggest passwords", result.stdout)
        self.assertIn("easy to remember", result.stdout)

    def test_suggest_works_with_place_only_profile(self):
        result = run_cli("--city", "Dhaka", "--recommend")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Dhaka", result.stdout)
        self.assertNotIn("no words", result.stdout)


class InstallTests(unittest.TestCase):
    def test_install_to_prefix(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(["bash", str(ROOT / "install.sh"), tmp],
                                    capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            target = Path(tmp) / "pwforge"
            self.assertTrue(target.is_file())
            self.assertTrue(os.access(target, os.X_OK))
            version = subprocess.run([str(target), "--version"],
                                     capture_output=True, text=True, timeout=60)
            self.assertIn("pwforge 3.3.1", version.stdout)


if __name__ == "__main__":
    unittest.main()
