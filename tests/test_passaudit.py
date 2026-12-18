"""Zestaw 42 testów jednostkowych weryfikujących wszystkie moduły narzędzia PassAudit."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from passaudit.complexity import ComplexityAnalyzer
from passaudit.config import load_policy
from passaudit.dictionary import (
    DictionaryAnalyzer,
    build_wordlist_db,
    normalize_diacritics,
    reverse_leetspeak,
)
from passaudit.engine import AuditEngine, classify_score, mask_password
from passaudit.heuristics import HeuristicAnalyzer
from passaudit.models import AuditPolicy
from passaudit.reporting import export_csv, export_html, export_json

BASE_WORDS = [
    "password", "password123", "123456", "qwerty", "qwerty123", "kochamcie",
    "haslo", "haslo123", "polska", "lato", "wiosna", "zima", "krakow",
    "warszawa", "katowice", "zielony", "rower", "chmura", "kawa", "sekret",
    "marcin", "kamil", "gdansk", "poznan", "admin", "student", "slonce",
]


class TestPassAudit(unittest.TestCase):
    """Kompleksowy zestaw 42 testów jednostkowych (zgodny z pytest i unittest)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = TemporaryDirectory()
        cls.tmp = Path(cls._tmpdir.name)
        cls.wordlist_path = cls.tmp / "words.txt"
        cls.wordlist_path.write_text("\n".join(BASE_WORDS) + "\n", encoding="utf-8")
        cls.db_path = cls.tmp / "test_passaudit.db"
        build_wordlist_db([cls.wordlist_path], cls.db_path)
        cls.policy = AuditPolicy()
        cls.complexity = ComplexityAnalyzer(cls.policy)
        cls.heuristics = HeuristicAnalyzer(cls.policy)
        cls.engine = AuditEngine(policy=cls.policy, db_path=cls.db_path)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.engine.close()
        cls._tmpdir.cleanup()

    # --- 1. Moduł konfiguracji (1–3) ---

    def test_01_default_policy_values(self) -> None:
        p = load_policy(None)
        self.assertEqual(p.min_length, 12)
        self.assertEqual(p.recommended_length, 16)
        self.assertEqual(p.penalties.exact_dictionary_match, 80)

    def test_02_load_policy_from_yaml_file(self) -> None:
        yml = self.tmp / "custom_policy.yaml"
        yml.write_text(
            "min_length: 14\nmax_repeated_chars: 3\npenalties:\n  date_pattern: 35\n",
            encoding="utf-8",
        )
        p = load_policy(yml)
        self.assertEqual(p.min_length, 14)
        self.assertEqual(p.max_repeated_chars, 3)
        self.assertEqual(p.penalties.date_pattern, 35)

    def test_03_missing_policy_file_falls_back_to_defaults(self) -> None:
        p = load_policy(self.tmp / "nonexistent.yaml")
        self.assertEqual(p.min_length, 12)

    # --- 2. Moduł złożoności i entropii (4–11) ---

    def test_04_empty_password_complexity(self) -> None:
        res = self.complexity.analyze("")
        self.assertEqual(res.length, 0)
        self.assertEqual(res.entropy_bits, 0.0)
        self.assertFalse(res.meets_policy)

    def test_05_lowercase_only_alphabet_and_entropy(self) -> None:
        res = self.complexity.analyze("abcdefghijklmnop")
        self.assertEqual(res.alphabet_size, 26)
        self.assertAlmostEqual(res.entropy_bits, 75.21, places=1)

    def test_06_full_ascii_alphabet_size_95(self) -> None:
        res = self.complexity.analyze("Lato2026!")
        self.assertEqual(res.alphabet_size, 95)
        self.assertAlmostEqual(res.entropy_bits, 59.13, places=2)

    def test_07_entropy_for_krakow1995(self) -> None:
        res = self.complexity.analyze("Krakow1995!")
        self.assertAlmostEqual(res.entropy_bits, 72.27, places=2)

    def test_08_entropy_for_random_16_char(self) -> None:
        res = self.complexity.analyze("mX9#vL2!pQ7$zR4@")
        self.assertAlmostEqual(res.entropy_bits, 105.12, places=2)

    def test_09_classic_policy_passed_for_8_chars_4_classes(self) -> None:
        res = self.complexity.analyze("Abcdef1!")
        self.assertTrue(res.meets_classic_policy)
        self.assertFalse(res.meets_policy)

    def test_10_classic_policy_failed_for_passphrase_without_digits(self) -> None:
        res = self.complexity.analyze("zielony-rower-chmura")
        self.assertFalse(res.meets_classic_policy)
        self.assertEqual(res.length, 20)

    def test_11_missing_requirements_populated(self) -> None:
        res = self.complexity.analyze("tylkomale")
        self.assertGreaterEqual(len(res.missing_requirements), 4)

    # --- 3. Moduł heurystyczny (12–21) ---

    def test_12_detect_qwerty_horizontal_walk(self) -> None:
        res = self.heuristics.analyze("qwerty99")
        self.assertTrue(res.has_keyboard_pattern)

    def test_13_detect_qwerty_column_walk_with_shift(self) -> None:
        res = self.heuristics.analyze("1qaz@WSX3edc")
        self.assertTrue(res.has_keyboard_pattern)

    def test_14_detect_qwerty_reverse_column_walk(self) -> None:
        res = self.heuristics.analyze("zaq12wsx!")
        self.assertTrue(res.has_keyboard_pattern)

    def test_15_no_keyboard_false_positive_on_random(self) -> None:
        res = self.heuristics.analyze("mX9#vL2!pQ7$zR4@")
        self.assertFalse(res.has_keyboard_pattern)

    def test_16_no_keyboard_false_positive_on_polish_passphrase(self) -> None:
        res = self.heuristics.analyze("zielony-rower-chmura")
        self.assertFalse(res.has_keyboard_pattern)

    def test_17_detect_year_pattern(self) -> None:
        res = self.heuristics.analyze("Lato2026!")
        self.assertTrue(res.has_date_pattern)
        self.assertIn("2026", res.date_patterns)

    def test_18_detect_full_date_iso_format(self) -> None:
        res = self.heuristics.analyze("haslo-1998-05-12")
        self.assertTrue(res.has_date_pattern)
        self.assertIn("1998-05-12", res.date_patterns)

    def test_19_detect_full_date_ddmmyyyy(self) -> None:
        res = self.heuristics.analyze("user12052001!")
        self.assertTrue(res.has_date_pattern)
        self.assertIn("12052001", res.date_patterns)

    def test_20_detect_repeated_chars_and_substrings(self) -> None:
        res = self.heuristics.analyze("kotkot1111")
        self.assertTrue(res.repeated_chars)
        self.assertTrue(res.repeated_substrings)

    def test_21_detect_alphabetical_and_numeric_sequences(self) -> None:
        res = self.heuristics.analyze("abcd9876")
        self.assertTrue(res.sequential_patterns)
        self.assertGreaterEqual(len(res.sequential_patterns), 2)

    # --- 4. Moduł słownikowy i baza SQLite WITHOUT ROWID (22–30) ---

    def test_22_normalize_polish_diacritics(self) -> None:
        self.assertEqual(normalize_diacritics("ŻółćGęśląJaźń"), "zolcgeslajazn")

    def test_23_reverse_leetspeak(self) -> None:
        self.assertEqual(reverse_leetspeak("P0l$k@"), "polska")
        self.assertEqual(reverse_leetspeak("P@ssw0rd"), "password")

    def test_24_build_db_deduplication(self) -> None:
        dup_file = self.tmp / "dups.txt"
        dup_file.write_text("Polska\npolska\nPOLSKA\nKraków\n", encoding="utf-8")
        dup_db = self.tmp / "dup.db"
        total, unique = build_wordlist_db([dup_file], dup_db)
        self.assertEqual(total, 4)
        self.assertEqual(unique, 3)

    def test_25_exact_dictionary_match(self) -> None:
        with DictionaryAnalyzer(self.db_path) as da:
            res = da.analyze("password123")
            self.assertTrue(res.exact_match)
            self.assertEqual(res.match_type, "exact")

    def test_26_mutated_leetspeak_and_year_match_polska(self) -> None:
        with DictionaryAnalyzer(self.db_path) as da:
            res = da.analyze("P0l$k@2025!")
            self.assertTrue(res.mutated_match)
            self.assertEqual(res.matched_term, "polska")

    def test_27_mutated_affix_strip_krakow(self) -> None:
        with DictionaryAnalyzer(self.db_path) as da:
            res = da.analyze("Krakow1995!")
            self.assertTrue(res.mutated_match)
            self.assertEqual(res.matched_term, "krakow")

    def test_28_substring_match_in_mixed_password(self) -> None:
        with DictionaryAnalyzer(self.db_path) as da:
            res = da.analyze("x9#polska#q8")
            self.assertEqual(res.match_type, "substring")
            self.assertIn("polska", res.substring_matches)

    def test_29_passphrase_recognized_and_not_penalized(self) -> None:
        with DictionaryAnalyzer(self.db_path) as da:
            res = da.analyze("zielony-rower-chmura")
            self.assertTrue(res.is_passphrase)
            self.assertEqual(res.match_type, "none")

    def test_30_random_password_has_no_dictionary_match(self) -> None:
        with DictionaryAnalyzer(self.db_path) as da:
            res = da.analyze("mX9#vL2!pQ7$zR4@")
            self.assertEqual(res.match_type, "none")

    # --- 5. Silnik audytu AuditEngine i scoring (31–38) ---

    def test_31_classify_score_boundaries(self) -> None:
        self.assertEqual(classify_score(0), "Bardzo słabe")
        self.assertEqual(classify_score(20), "Bardzo słabe")
        self.assertEqual(classify_score(21), "Słabe")
        self.assertEqual(classify_score(40), "Słabe")
        self.assertEqual(classify_score(50), "Średnie")
        self.assertEqual(classify_score(75), "Silne")
        self.assertEqual(classify_score(95), "Bardzo silne")

    def test_32_audit_password123_very_weak(self) -> None:
        res = self.engine.audit_password("password123")
        self.assertEqual(res.strength_class, "Bardzo słabe")
        self.assertLessEqual(res.score, 20)

    def test_33_audit_lato2026_weak_or_very_weak(self) -> None:
        res = self.engine.audit_password("Lato2026!")
        self.assertIn(res.strength_class, ("Bardzo słabe", "Słabe"))
        self.assertLessEqual(res.score, 30)

    def test_34_audit_krakow1995_and_polska2025_weak(self) -> None:
        r1 = self.engine.audit_password("Krakow1995!")
        r2 = self.engine.audit_password("P0l$k@2025!")
        self.assertIn(r1.strength_class, ("Bardzo słabe", "Słabe"))
        self.assertIn(r2.strength_class, ("Bardzo słabe", "Słabe"))

    def test_35_audit_keyboard_walk_1qaz_weak(self) -> None:
        res = self.engine.audit_password("1qaz@WSX3edc")
        self.assertIn(res.strength_class, ("Bardzo słabe", "Słabe"))
        self.assertTrue(res.heuristics.has_keyboard_pattern)

    def test_36_audit_passphrase_strong_or_very_strong(self) -> None:
        res = self.engine.audit_password("zielony-rower-chmura")
        self.assertIn(res.strength_class, ("Silne", "Bardzo silne"))
        self.assertGreaterEqual(res.score, 76)

    def test_37_audit_random_password_very_strong(self) -> None:
        res = self.engine.audit_password("mX9#vL2!pQ7$zR4@")
        self.assertEqual(res.strength_class, "Bardzo silne")
        self.assertGreaterEqual(res.score, 90)
        self.assertEqual(res.weaknesses, [])

    def test_38_batch_audit_summary_statistics(self) -> None:
        batch = ["password123", "Lato2026!", "Krakow1995!", "zielony-rower-chmura", "mX9#vL2!pQ7$zR4@"]
        results, summary = self.engine.audit_batch(batch)
        self.assertEqual(len(results), 5)
        self.assertEqual(summary.total_passwords, 5)
        self.assertEqual(summary.classic_policy_passed, 3)
        self.assertEqual(summary.classic_policy_but_weak, 2)

    # --- 6. Prywatność i eksport raportów (39–42) ---

    def test_39_password_masking(self) -> None:
        self.assertEqual(mask_password("Lato2026!"), "L*******!")
        self.assertEqual(mask_password("ab"), "**")

    def test_40_export_json_report(self) -> None:
        results, summary = self.engine.audit_batch(["Lato2026!", "mX9#vL2!pQ7$zR4@"])
        out = export_json(results, summary, self.tmp / "report.json")
        data = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(data["tool"], "PassAudit")
        self.assertEqual(data["summary"]["total_passwords"], 2)
        self.assertEqual(data["results"][0]["masked_password"], "L*******!")

    def test_41_export_csv_report(self) -> None:
        results, _ = self.engine.audit_batch(["Lato2026!", "mX9#vL2!pQ7$zR4@"])
        out = export_csv(results, self.tmp / "report.csv")
        lines = out.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 3)

    def test_42_export_html_report(self) -> None:
        results, summary = self.engine.audit_batch(["Lato2026!", "mX9#vL2!pQ7$zR4@"])
        out = export_html(results, summary, self.tmp / "report.html")
        html = out.read_text(encoding="utf-8")
        self.assertIn("PassAudit", html)
        self.assertIn("Luka reguł złożoności", html)
        self.assertNotIn("Lato2026!", html)


if __name__ == "__main__":
    unittest.main()
