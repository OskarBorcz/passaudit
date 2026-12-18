"""Weryfikacja niezależności zbiorów testowych (Zbiór A i Zbiór B) od bazy passaudit.db."""

from __future__ import annotations

import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "passaudit.db"
EVIDENCE_DIR = ROOT / "evidence"
ZBIOR_A = EVIDENCE_DIR / "zbior_a.txt"
ZBIOR_B = EVIDENCE_DIR / "zbior_b_100k.txt"


def is_in_db(cur: sqlite3.Cursor, pw: str) -> bool:
    row = cur.execute("SELECT 1 FROM wordlist WHERE word = ? LIMIT 1", (pw.strip().lower(),)).fetchone()
    return row is not None


def meets_classic_policy(pw: str) -> bool:
    return (
        len(pw) >= 8
        and any(c.islower() for c in pw)
        and any(c.isupper() for c in pw)
        and any(c.isdigit() for c in pw)
        and any(not c.isalnum() for c in pw)
    )


def main() -> None:
    conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
    cur = conn.cursor()
    total_db = cur.execute("SELECT COUNT(*) FROM wordlist").fetchone()[0]

    lines = [
        "=" * 76,
        "WERYFIKACJA NIEZALEZNOSCI ZBIOROW TESTOWYCH OD BAZY SLOWNIKOWEJ (SQLITE)",
        f"Liczba unikalnych rekordow w passaudit.db: {total_db:,}",
        "=" * 76,
    ]

    # Zbiór A (5 grup po 200 haseł w kolejności zapisu)
    a_all = [ln.rstrip("\r\n") for ln in ZBIOR_A.read_text(encoding="utf-8").splitlines() if ln.strip()]
    group_names = [
        "A1 - Proste slownikowe (kontrola pozytywna)",
        "A2 - Polskie mutacje i daty (niezalezny)",
        "A3 - Wzorce klawiaturowe (niezalezny)",
        "A4 - Frazy haslowe 16+ (niezalezny)",
        "A5 - Losowe z menedzera (niezalezny)",
    ]

    lines.append("\n[ZBIOR A - 1 000 hasel]")
    a2_a5_overlap = 0
    for idx, name in enumerate(group_names):
        chunk = a_all[idx * 200 : (idx + 1) * 200]
        hits = sum(1 for pw in chunk if is_in_db(cur, pw))
        pct = hits / len(chunk) * 100.0
        if idx >= 1:
            a2_a5_overlap += hits
        lines.append(f"  {name:<45} | w bazie: {hits:4d}/200 ({pct:6.2f}%)")
    lines.append(f"  Lacznie grupy niezalezne A2-A5 (800 hasel)    | w bazie: {a2_a5_overlap:4d}/800 ({a2_a5_overlap / 8:.2f}%)")

    # Zbiór B (100 000 haseł)
    b_all = [ln.rstrip("\r\n") for ln in ZBIOR_B.read_text(encoding="utf-8").splitlines() if ln.strip()]
    b_in_db = 0
    b_not_in_db = 0
    classic_total = 0
    classic_in_db = 0
    classic_not_in_db = 0

    for pw in b_all:
        in_db = is_in_db(cur, pw)
        if in_db:
            b_in_db += 1
        else:
            b_not_in_db += 1

        if meets_classic_policy(pw):
            classic_total += 1
            if in_db:
                classic_in_db += 1
            else:
                classic_not_in_db += 1

    lines.append("\n[ZBIOR B - 100 000 hasel]")
    lines.append(f"  Obecne bezposrednio w bazie (exact overlap)   : {b_in_db:6d} ({b_in_db / len(b_all) * 100:6.2f}%)")
    lines.append(f"  Niezalezne od bazy (brak exact match w DB)    : {b_not_in_db:6d} ({b_not_in_db / len(b_all) * 100:6.2f}%)")
    lines.append(f"  Podzbior klasycznej polityki (8+ zn, 4 klasy) : {classic_total:6d}")
    lines.append(f"    - w tym obecne wprost w passaudit.db        : {classic_in_db:6d} ({classic_in_db / classic_total * 100:6.2f}%)")
    lines.append(f"    - w tym NIEZALEZNE od bazy (poza DB)        : {classic_not_in_db:6d} ({classic_not_in_db / classic_total * 100:6.2f}%)")

    conn.close()
    report = "\n".join(lines) + "\n"
    print(report)
    (EVIDENCE_DIR / "independence_report.log").write_text(report, encoding="utf-8")
    print("Zapisano raport do: evidence/independence_report.log")


if __name__ == "__main__":
    main()