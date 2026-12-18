"""Skrypt generujący pełny materiał dowodowy (Załączniki A-D) dla pracy inżynierskiej PassAudit."""

from __future__ import annotations

import gc
import json
import os
import platform
import random
import string
import subprocess
import sys
import time
import tracemalloc
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Dict, List

try:
    import psutil
except ImportError:
    psutil = None

from passaudit.engine import AuditEngine
from passaudit.reporting import export_csv, export_html, export_json

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "passaudit.db"
POLICY_PATH = ROOT / "policy.yaml"
DATA_100K_PATH = ROOT / "data" / "dane_100k.txt"
ROCKYOU_PATH = ROOT / "data" / "rockyou.txt"
EVIDENCE_DIR = ROOT / "evidence"

SEED = 42


def get_rss_mb() -> float:
    if psutil is not None:
        return psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024)
    return 0.0


def load_lines(path: Path, limit: int | None = None) -> List[str]:
    items: List[str] = []
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            pw = line.rstrip("\r\n")
            if pw:
                items.append(pw)
                if limit is not None and len(items) >= limit:
                    break
    return items


def generate_dataset_a(seed: int = SEED) -> Dict[str, List[str]]:
    """Deterministyczny generator Zbioru A (1 000 haseł, 5 grup po 200)."""
    rng = random.Random(seed)

    a1_pool: List[str] = []
    if ROCKYOU_PATH.exists():
        for pw in load_lines(ROCKYOU_PATH, limit=5000):
            if 5 <= len(pw) <= 12 and pw.isascii() and pw.isalnum() and pw.islower():
                a1_pool.append(pw)
            if len(a1_pool) >= 400:
                break
    a1 = rng.sample(list(dict.fromkeys(a1_pool)), 200)

    pl_words = [
        "polska", "lato", "wiosna", "zima", "jesien", "krakow", "warszawa",
        "gdansk", "poznan", "katowice", "wroclaw", "marcin", "kamil", "tomasz",
        "anna", "kasia", "haslo", "sekret", "student", "rower", "kawa", "slonce",
        "kocham", "rodzina", "praca", "szkola", "wakacje", "pilka", "muzyka",
        "komputer", "telefon", "samochod", "koty", "piesek", "gory", "morze",
        "zamek", "las", "chmura", "deszcz",
    ]
    leet_map = {"a": "@", "e": "3", "o": "0", "i": "1", "s": "$"}
    specials = ["!", "@", "#", "$", "?"]
    a2_set = set()
    while len(a2_set) < 200:
        word = rng.choice(pl_words)
        variant = word.capitalize()
        if rng.random() < 0.55:
            chars = list(variant)
            for idx, ch in enumerate(chars):
                if ch.lower() in leet_map and rng.random() < 0.6:
                    chars[idx] = leet_map[ch.lower()]
            variant = "".join(chars)
        year = str(rng.randint(1975, 2026))
        sym = rng.choice(specials)
        cand = f"{variant}{year}{sym}" if rng.random() < 0.7 else f"{variant}{sym}{year}"
        a2_set.add(cand)
    a2 = sorted(a2_set)

    walks = [
        "1qaz2wsx", "1qaz@WSX", "zaq12wsx", "zaq1@WSX", "qazwsxedc",
        "qwertyuiop", "asdfghjkl", "zxcvbnm", "1qaz@WSX3edc", "qweasdzxc",
        "1q2w3e4r", "1q2w3e4r5t", "poiuytrewq", "lkjhgfdsa", "mnbvcxz",
        "wsxedc", "edcrfv", "rfvtgb", "tgbyhn", "qazxsw",
    ]
    a3_set = set()
    while len(a3_set) < 200:
        base = rng.choice(walks)
        suffix = rng.choice(["", "!", "1", "12", "123", "!@", "2025", "2026", "#$"])
        prefix = rng.choice(["", "!", "A", "1"])
        cand = prefix + base + suffix
        if rng.random() < 0.5:
            cand = cand[: len(cand) // 2].lower() + cand[len(cand) // 2 :].upper()
        a3_set.add(cand)
    a3 = sorted(a3_set)

    passphrase_words = [
        "zielony", "rower", "chmura", "kawa", "las", "strumien", "latarnia",
        "ksiazka", "kompas", "pociag", "most", "zegarek", "kredka", "okno",
        "dywan", "kubek", "szalik", "kamien", "jezioro", "wiatr", "planeta",
        "gitara", "lampa", "klucz", "drzewo", "kwiat", "bursztyn", "fala",
        "mgla", "srebro", "jablko", "gruszka", "orzech", "brzoza", "sosna",
    ]
    seps = ["-", "_", " "]
    a4_set = set()
    while len(a4_set) < 200:
        words = rng.sample(passphrase_words, rng.choice([3, 4]))
        phrase = rng.choice(seps).join(words)
        if len(phrase) >= 16:
            a4_set.add(phrase)
    a4 = sorted(a4_set)

    sym_chars = "!@#$%^&*()-_=+[]{}|;:,.<>?"
    full_alpha = string.ascii_lowercase + string.ascii_uppercase + string.digits + sym_chars
    a5_set = set()
    while len(a5_set) < 200:
        length = rng.randint(16, 24)
        chars = [
            rng.choice(string.ascii_lowercase),
            rng.choice(string.ascii_uppercase),
            rng.choice(string.digits),
            rng.choice(sym_chars),
        ] + [rng.choice(full_alpha) for _ in range(length - 4)]
        rng.shuffle(chars)
        a5_set.add("".join(chars))
    a5 = sorted(a5_set)

    return {
        "A1_proste_slownikowe": a1,
        "A2_polskie_mutacje_daty": a2,
        "A3_wzorce_klawiaturowe": a3,
        "A4_frazy_haslowe": a4,
        "A5_losowe_menedzer": a5,
    }


def generate_dataset_b(seed: int = SEED) -> List[str]:
    """Deterministyczny generator zróżnicowanego Zbioru B (100 000 haseł, zgodny z rozdz. 5.2)."""
    rng = random.Random(seed + 100)
    dataset: List[str] = []

    # 1. 55 000 haseł z historycznego zbioru wycieków (dane_100k.txt)
    historical = load_lines(DATA_100K_PATH, limit=100_000)
    dataset.extend(rng.sample(historical, 55_000))

    # 2. 22 000 polskich schematów z mutacjami/datami (wiele spełnia klasyczną politykę 8+ i 4 klasy)
    pl_roots = [
        "polska", "lato", "wiosna", "zima", "jesien", "krakow", "warszawa",
        "gdansk", "poznan", "katowice", "wroclaw", "lodz", "szczecin", "lublin",
        "marcin", "kamil", "tomasz", "anna", "kasia", "pawel", "michal", "piotr",
        "haslo", "sekret", "student", "rower", "kawa", "slonce", "rodzina",
        "wakacje", "praca", "szkola", "pilka", "muzyka", "komputer", "telefon",
        "gory", "morze", "zamek", "chmura", "deszcz", "motor", "kotek", "piesek",
    ]
    leet_map = {"a": "@", "e": "3", "o": "0", "i": "1", "s": "$"}
    syms = ["!", "@", "#", "$", "?", "*"]
    for _ in range(22_000):
        w = rng.choice(pl_roots)
        if rng.random() < 0.75:
            w = w.capitalize()
        if rng.random() < 0.45:
            w = "".join(leet_map.get(c.lower(), c) if rng.random() < 0.5 else c for c in w)
        year_or_num = str(rng.randint(1965, 2026)) if rng.random() < 0.7 else str(rng.randint(10, 999))
        sym = rng.choice(syms) if rng.random() < 0.65 else ""
        dataset.append(f"{w}{year_or_num}{sym}")

    # 3. 7 000 wzorców klawiaturowych (w tym z Shift, spełniających klasyczną politykę)
    kb_bases = [
        "1qaz@WSX", "zaq1@WSX", "1qaz2wsx", "qwerty", "qazwsx", "1q2w3e4r",
        "asdfgh", "zxcvbn", "qweasdzxc", "1qaz@WSX3edc", "zaq12wsx!",
    ]
    for _ in range(7_000):
        b = rng.choice(kb_bases)
        tail = rng.choice(["", "!", "123", "2025!", "2026@", "#1", "$9", "3edc", "C#"])
        dataset.append(b + tail)

    # 4. 10 000 haseł średnich (losowe krótsze 8-11 zn. lub 2-3 klasy znaków, poza słownikiem)
    safe_lower = "bcdfghjklmnpqrstvwxz"
    safe_upper = safe_lower.upper()
    digits = string.digits
    sym_chars = "!@#$%&*-_"
    for _ in range(10_000):
        mode = rng.random()
        if mode < 0.55:
            # 8-10 znaków, 3 klasy (bez słów)
            pool = safe_lower + safe_upper + digits
            ln = rng.randint(8, 10)
            pw = (
                rng.choice(safe_lower)
                + rng.choice(safe_upper)
                + rng.choice(digits)
                + "".join(rng.choices(pool, k=ln - 3))
            )
        else:
            # 9-11 znaków, 4 klasy (spełnia klasyczną politykę, ale krótsze niż policy min_length=12)
            pool = safe_lower + safe_upper + digits + sym_chars
            ln = rng.randint(9, 11)
            pw = (
                rng.choice(safe_lower)
                + rng.choice(safe_upper)
                + rng.choice(digits)
                + rng.choice(sym_chars)
                + "".join(rng.choices(pool, k=ln - 4))
            )
        chars = list(pw)
        rng.shuffle(chars)
        dataset.append("".join(chars))

    # 5. 4 200 silnych fraz hasłowych (14-24 znaki)
    phrase_words = [
        "zielony", "rower", "chmura", "kawa", "las", "strumien", "latarnia",
        "ksiazka", "kompas", "pociag", "most", "zegarek", "kredka", "okno",
        "dywan", "kubek", "szalik", "kamien", "jezioro", "wiatr", "planeta",
        "gitara", "lampa", "klucz", "drzewo", "kwiat", "bursztyn", "fala",
        "mgla", "srebro", "jablko", "gruszka", "orzech", "brzoza", "sosna",
        "kosmos", "trawa", "pioro", "kotwica", "szczyt", "dolina", "tarcza",
    ]
    for _ in range(4_200):
        sep = rng.choice(["-", "_", " "])
        words = rng.sample(phrase_words, rng.choice([3, 4]))
        dataset.append(sep.join(words))

    # 6. 1 800 bardzo silnych losowych haseł z menedżera (15-22 znaki, 4 klasy)
    full_alpha = safe_lower + safe_upper + digits + sym_chars
    for _ in range(1_800):
        ln = rng.randint(15, 22)
        chars = [
            rng.choice(safe_lower),
            rng.choice(safe_upper),
            rng.choice(digits),
            rng.choice(sym_chars),
        ] + rng.choices(full_alpha, k=ln - 4)
        rng.shuffle(chars)
        dataset.append("".join(chars))

    rng.shuffle(dataset)
    return dataset


def run_pytest(log_path: Path) -> str:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-v", "--tb=short"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    output = proc.stdout + ("\n" + proc.stderr if proc.stderr else "")
    log_path.write_text(output, encoding="utf-8")
    summary_line = [ln for ln in output.splitlines() if "passed" in ln or "failed" in ln]
    return summary_line[-1] if summary_line else f"kod wyjścia: {proc.returncode}"


def main() -> None:
    EVIDENCE_DIR.mkdir(exist_ok=True)
    log_lines: List[str] = []

    def log(msg: str = "") -> None:
        print(msg)
        log_lines.append(msg)

    log("=" * 78)
    log("PASSAUDIT - RAPORT DOWODOWY I POMIARY WYDAJNOSCIOWE")
    log(f"Data uruchomienia : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    log(f"System operacyjny : {platform.system()} {platform.release()} ({platform.version()})")
    log(f"Python            : {platform.python_version()}")
    log(f"Baza SQLite       : {DB_PATH.name} ({DB_PATH.stat().st_size / (1024 * 1024):.2f} MB)")
    log(f"Pomiar RSS psutil : {'TAK' if psutil else 'BRAK'}")
    log("=" * 78)

    # 1. Załącznik A: 42 testy jednostkowe pytest
    log("\n[1/5] Uruchamianie 42 testow jednostkowych (pytest)...")
    pytest_summary = run_pytest(EVIDENCE_DIR / "pytest_results.log")
    log(f"  Wynik pytest : {pytest_summary}")
    log("  Zapisano log : evidence/pytest_results.log")

    t0 = time.perf_counter()
    engine = AuditEngine(policy_path=POLICY_PATH, db_path=DB_PATH)
    sqlite_init_s = time.perf_counter() - t0
    log(f"\n  Czas inicjalizacji AuditEngine (SQLite): {sqlite_init_s:.4f} s (RSS: {get_rss_mb():.2f} MB)")

    # 2. Załącznik B: Scenariusz 1 - Zbiór A (1 000 haseł)
    log("\n[2/5] Scenariusz 1: Analiza Zbioru A (1 000 hasel, seed=42)...")
    dataset_a = generate_dataset_a(SEED)
    all_a_passwords = [pw for grp in dataset_a.values() for pw in grp]
    (EVIDENCE_DIR / "zbior_a.txt").write_text("\n".join(all_a_passwords) + "\n", encoding="utf-8")

    zbior_a_report: Dict[str, dict] = {"seed": SEED, "total_passwords": len(all_a_passwords), "groups": {}}
    for group_name, passwords in dataset_a.items():
        results, summary = engine.audit_batch(passwords, include_raw=False)
        dominant_class = max(summary.class_distribution.items(), key=lambda kv: kv[1])[0]

        if group_name.startswith("A1"):
            metric_hits = sum(1 for r in results if r.dictionary.exact_match)
            metric_label = "exact_match"
        elif group_name.startswith("A2"):
            metric_hits = sum(
                1 for r in results
                if r.dictionary.exact_match or r.dictionary.mutated_match or r.heuristics.has_date_pattern
            )
            metric_label = "mutated_or_date_detected"
        elif group_name.startswith("A3"):
            metric_hits = sum(1 for r in results if r.heuristics.has_keyboard_pattern)
            metric_label = "keyboard_pattern_detected"
        elif group_name.startswith("A4"):
            metric_hits = sum(1 for r in results if r.score >= 61)
            metric_label = "rated_strong_or_very_strong"
        else:
            metric_hits = sum(1 for r in results if r.score >= 81)
            metric_label = "rated_very_strong_no_fp"

        pct = (metric_hits / len(passwords)) * 100.0
        zbior_a_report["groups"][group_name] = {
            "count": len(passwords),
            "avg_score": round(summary.avg_score, 2),
            "dominant_class": dominant_class,
            "class_distribution": summary.class_distribution,
            "metric": metric_label,
            "metric_hits": metric_hits,
            "metric_percent": round(pct, 2),
        }
        log(
            f"  {group_name:<25} | sr. wynik: {summary.avg_score:5.2f}/100 | "
            f"dominujaca: {dominant_class:<14} | {metric_label}: {pct:6.2f}% ({metric_hits}/200)"
        )

    (EVIDENCE_DIR / "raport_zbior_a.json").write_text(
        json.dumps(zbior_a_report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    log("  Zapisano     : evidence/zbior_a.txt, evidence/raport_zbior_a.json")

    # Przygotowanie Zbioru B (100 000 haseł) przed testami wydajności (rosnąco 1k -> 10k -> 50k -> 100k)
    passwords_b = generate_dataset_b(SEED)
    (EVIDENCE_DIR / "zbior_b_100k.txt").write_text("\n".join(passwords_b) + "\n", encoding="utf-8")

    # 3. Załącznik D: Scenariusz 3 - Wydajność i skalowalność RAM (od najmniejszej do największej paczki)
    log("\n[3/5] Scenariusz 3: Pomiary wydajnosciowe i skalowalnosci RAM (rosnaco)...")
    log(f"  {'Paczka':>8} | {'Czas [s]':>9} | {'Sr. czas [ms]':>13} | {'Przep. [h/s]':>12} | {'Peak tracemalloc [MB]':>21} | {'RSS [MB]':>9}")
    log("  " + "-" * 86)

    results_b = None
    summary_b = None
    for size in (1_000, 10_000, 50_000, 100_000):
        subset = passwords_b[:size]
        gc.collect()
        tracemalloc.start()
        t_start = time.perf_counter()
        res_tmp, sum_tmp = engine.audit_batch(subset, include_raw=False)
        elapsed = time.perf_counter() - t_start
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        rss_now = get_rss_mb()

        avg_ms = (elapsed / len(subset)) * 1000.0
        throughput = len(subset) / elapsed if elapsed > 0 else 0.0
        log(
            f"  {len(subset):>8} | {elapsed:>9.2f} | {avg_ms:>13.3f} | "
            f"{throughput:>12.0f} | {peak_bytes / (1024 * 1024):>21.2f} | {rss_now:>9.2f}"
        )
        if size == 100_000:
            results_b, summary_b = res_tmp, sum_tmp
        else:
            del res_tmp, sum_tmp
            gc.collect()

    # 4. Załącznik C: Scenariusz 2 - Wyniki audytu wsadowego Zbioru B (100 000 haseł)
    log("\n[4/5] Scenariusz 2: Analiza wynikow Zbioru B (100 000 hasel, seed=142)...")
    assert results_b is not None and summary_b is not None

    classic_weak = [r for r in results_b if r.complexity.meets_classic_policy and r.score <= 40]
    primary_cause: Counter[str] = Counter()
    for r in classic_weak:
        if r.dictionary.exact_match or r.dictionary.mutated_match or r.dictionary.substring_matches:
            primary_cause["slownik_lub_mutacja"] += 1
        elif r.heuristics.has_date_pattern:
            primary_cause["data_lub_rocznik"] += 1
        elif r.heuristics.has_keyboard_pattern:
            primary_cause["sekwencja_klawiaturowa"] += 1
        else:
            primary_cause["inne_powtorzenia_lub_dlugosc"] += 1

    export_json(results_b, summary_b, EVIDENCE_DIR / "raport_zbior_b.json", include_details=False)
    export_html(results_b, summary_b, EVIDENCE_DIR / "raport_zbior_b.html", sample_limit=50)
    export_csv(results_b[:1000], EVIDENCE_DIR / "raport_zbior_b_probka1000.csv")

    log(f"  Przebadano          : {summary_b.total_passwords}")
    log(f"  Rozklad klas        : {summary_b.class_distribution}")
    log(
        f"  Klasyczna polityka  : {summary_b.classic_policy_passed} "
        f"({summary_b.classic_policy_passed / summary_b.total_passwords * 100:.2f}%)"
    )
    log(
        f"  W tym slabe/b.slabe : {summary_b.classic_policy_but_weak} "
        f"({summary_b.classic_policy_weak_ratio:.2f}%)"
    )
    if classic_weak:
        log("  Dominujace przyczyny degradacji (lacznie = 100%):")
        for cause, cnt in primary_cause.most_common():
            log(f"    - {cause:<28}: {cnt:6d} ({cnt / len(classic_weak) * 100:5.2f}%)")
    log("  Zapisano     : evidence/zbior_b_100k.txt, evidence/raport_zbior_b.json, evidence/raport_zbior_b.html")

    # Weryfikacja tabeli 5.5
    log("\n  Weryfikacja hasel z tabeli 5.5 (PassAudit):")
    sample_55 = [
        "password123",
        "Lato2026!",
        "Krakow1995!",
        "P0l$k@2025!",
        "1qaz@WSX3edc",
        "zielony-rower-chmura",
        "mX9#vL2!pQ7$zR4@",
    ]
    for pw in sample_55:
        r = engine.audit_password(pw)
        log(
            f"    {pw:<22} | entropia: {r.complexity.entropy_bits:6.2f} bit | "
            f"wynik: {r.score:3d} pkt ({r.strength_class}) | slownik: {r.dictionary.match_type}"
        )

    engine.close()
    del results_b, summary_b, passwords_b
    gc.collect()

    # 5. Porównanie: wariant naiwny (Python set w RAM)
    log("\n[5/5] Test wariantu naiwnego (wczytanie rockyou.txt do Python set w RAM)...")
    if ROCKYOU_PATH.exists():
        rss_before = get_rss_mb()
        t_naive_start = time.perf_counter()
        naive_set = set()
        with ROCKYOU_PATH.open("r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                w = line.strip().lower()
                if w:
                    naive_set.add(w)
        naive_elapsed = time.perf_counter() - t_naive_start
        rss_after = get_rss_mb()
        log(f"  Zaladowano unikalnych hasel : {len(naive_set):,}")
        log(f"  Czas inicjalizacji (set)    : {naive_elapsed:.2f} s (vs SQLite: {sqlite_init_s:.4f} s)")
        log(f"  Zuzycie RAM procesu (RSS)   : {rss_after:.2f} MB (przyrost: +{rss_after - rss_before:.2f} MB)")
        del naive_set
        gc.collect()

    log("\n" + "=" * 78)
    log("ZAKONCZONO POMYSLNIE. Wszystkie artefakty zapisano w katalogu: evidence/")
    log("=" * 78)

    (EVIDENCE_DIR / "benchmark_results.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()