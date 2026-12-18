"""Moduł słownikowy z bazą SQLite (WITHOUT ROWID) i 4-etapowym potokiem normalizacji."""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Iterable, List, Optional, Set, Tuple

from .models import DictionaryResult

_POLISH_DIACRITICS = str.maketrans(
    "ąćęłńóśźżĄĆĘŁŃÓŚŹŻ",
    "acelnoszzacelnoszz",
)

_LEETSPEAK_MAP = str.maketrans(
    {
        "@": "a",
        "4": "a",
        "3": "e",
        "1": "i",
        "!": "i",
        "0": "o",
        "$": "s",
        "5": "s",
        "7": "t",
    }
)

_LEET_NO_BANG_MAP = str.maketrans(
    {
        "@": "a",
        "4": "a",
        "3": "e",
        "1": "i",
        "0": "o",
        "$": "s",
        "5": "s",
        "7": "t",
    }
)

_AFFIX_STRIP_RE = re.compile(r"^[\d\W_]+|[\d\W_]+$")
_ALPHA_CHUNKS_RE = re.compile(r"[a-z]{4,}")
_PASSPHRASE_SPLIT_RE = re.compile(r"[-_\s.]+")


def normalize_diacritics(text: str) -> str:
    return text.lower().translate(_POLISH_DIACRITICS)


def reverse_leetspeak(text: str, include_bang: bool = True) -> str:
    lowered = normalize_diacritics(text)
    return lowered.translate(_LEETSPEAK_MAP if include_bang else _LEET_NO_BANG_MAP)


def build_wordlist_db(
    source_files: Iterable[Path],
    db_path: Path,
    batch_size: int = 50_000,
) -> Tuple[int, int]:
    """
    Buduje zindeksowaną bazę słownikową SQLite (WITHOUT ROWID) z podanych plików tekstowych.
    Zwraca krotkę: (liczba przetworzonych linii, liczba unikalnych rekordów w bazie).
    """
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA synchronous = OFF;")
        conn.execute("PRAGMA journal_mode = MEMORY;")
        conn.execute("PRAGMA temp_store = MEMORY;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS wordlist (
                word TEXT PRIMARY KEY
            ) WITHOUT ROWID;
            """
        )

        total_lines = 0
        batch: List[Tuple[str]] = []

        for src in source_files:
            src_path = Path(src)
            if not src_path.exists():
                raise FileNotFoundError(f"Nie znaleziono pliku słownikowego: {src_path}")

            with src_path.open("r", encoding="utf-8", errors="replace") as fh:
                for raw_line in fh:
                    word = raw_line.strip().lower()
                    if not word:
                        continue
                    total_lines += 1
                    batch.append((word,))
                    ascii_word = word.translate(_POLISH_DIACRITICS)
                    if ascii_word != word:
                        batch.append((ascii_word,))

                    if len(batch) >= batch_size:
                        conn.executemany(
                            "INSERT OR IGNORE INTO wordlist(word) VALUES (?);",
                            batch,
                        )
                        conn.commit()
                        batch.clear()

        if batch:
            conn.executemany(
                "INSERT OR IGNORE INTO wordlist(word) VALUES (?);",
                batch,
            )
            conn.commit()

        conn.execute("ANALYZE;")
        unique_count = conn.execute("SELECT COUNT(*) FROM wordlist;").fetchone()[0]
        return total_lines, int(unique_count)
    finally:
        conn.close()


class DictionaryAnalyzer:
    """Przeszukuje lokalną bazę SQLite (tryb tylko do odczytu) z normalizacją mutacji."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else None
        self._conn: Optional[sqlite3.Connection] = None
        if self.db_path is not None and self.db_path.exists():
            uri = f"file:{self.db_path.resolve()}?mode=ro"
            self._conn = sqlite3.connect(uri, uri=True)

    @property
    def is_ready(self) -> bool:
        return self._conn is not None

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def __enter__(self) -> "DictionaryAnalyzer":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def exists(self, word: str) -> bool:
        if self._conn is None or not word:
            return False
        row = self._conn.execute(
            "SELECT 1 FROM wordlist WHERE word = ? LIMIT 1;",
            (word,),
        ).fetchone()
        return row is not None

    @staticmethod
    def _is_multiword_passphrase(password: str) -> bool:
        if len(password) < 16:
            return False
        tokens = [
            t for t in _PASSPHRASE_SPLIT_RE.split(normalize_diacritics(password))
            if len(t) >= 3 and t.isalpha()
        ]
        return len(tokens) >= 3 and len(set(tokens)) >= 3

    def analyze(self, password: str) -> DictionaryResult:
        if not password or self._conn is None:
            return DictionaryResult()

        low = password.lower()
        low_ascii = normalize_diacritics(password)

        # Etap 1: Dopasowanie dokładne (exact match)
        if self.exists(low):
            return DictionaryResult(
                exact_match=True,
                matched_term=low,
                match_type="exact",
            )
        if low_ascii != low and self.exists(low_ascii):
            return DictionaryResult(
                exact_match=True,
                matched_term=low_ascii,
                match_type="exact",
            )

        # Rozpoznanie wielowyrazowych fraz hasłowych (passphrases)
        if self._is_multiword_passphrase(password):
            return DictionaryResult(is_passphrase=True, match_type="none")

        # Etap 2 i 3: Normalizacja leetspeak oraz redukcja afiksów (rdzeń wyrazowy)
        candidates: Set[str] = set()

        leet_full = reverse_leetspeak(password, include_bang=True)
        leet_nobang = reverse_leetspeak(password, include_bang=False)
        candidates.add(leet_full)
        candidates.add(leet_nobang)

        trimmed_tail = re.sub(r"[\d!?.#*]+$", "", low_ascii)
        trimmed_both = re.sub(r"^[\d!?.#*]+", "", trimmed_tail)
        for base in (trimmed_tail, trimmed_both):
            if base:
                candidates.add(reverse_leetspeak(base, include_bang=True))
                candidates.add(reverse_leetspeak(base, include_bang=False))

        core_plain = _AFFIX_STRIP_RE.sub("", low_ascii)
        core_leet = _AFFIX_STRIP_RE.sub("", leet_nobang)
        core_leet_bang = _AFFIX_STRIP_RE.sub("", leet_full)
        for core in (core_plain, core_leet, core_leet_bang):
            if len(core) >= 4:
                candidates.add(core)

        for cand in sorted(candidates, key=len, reverse=True):
            if len(cand) >= 4 and self.exists(cand):
                return DictionaryResult(
                    mutated_match=True,
                    matched_term=cand,
                    match_type="mutated",
                )

        # Etap 4: Analiza podciągów dla dłuższych haseł (min. 8 znaków)
        if len(password) >= 8:
            sub_matches: List[str] = []
            search_sources = {low_ascii, leet_nobang}
            seen_chunks: Set[str] = set()
            for src in search_sources:
                for chunk in _ALPHA_CHUNKS_RE.findall(src):
                    if chunk in seen_chunks:
                        continue
                    seen_chunks.add(chunk)
                    if self.exists(chunk) and chunk not in sub_matches:
                        sub_matches.append(chunk)
                    elif len(chunk) >= 6:
                        for win in range(len(chunk) - 1, 4, -1):
                            matched_win = False
                            for start in range(0, len(chunk) - win + 1):
                                sub = chunk[start : start + win]
                                if self.exists(sub):
                                    if sub not in sub_matches:
                                        sub_matches.append(sub)
                                    matched_win = True
                                    break
                            if matched_win:
                                break

            if sub_matches:
                return DictionaryResult(
                    substring_matches=sub_matches,
                    matched_term=sub_matches[0],
                    match_type="substring",
                )

        return DictionaryResult()
