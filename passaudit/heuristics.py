"""Moduł analizy heurystycznej: graf QWERTY, daty, powtórzenia i sekwencje."""

from __future__ import annotations

import re
from typing import Dict, List, Tuple

from .models import AuditPolicy, HeuristicResult

# Układ klawiatury QWERTY jako współrzędne (wiersz, kolumna)
_QWERTY_ROWS = [
    "`1234567890-=",
    "qwertyuiop[]\\",
    "asdfghjkl;'",
    "zxcvbnm,./",
]

# Mapowanie znaków wpisywanych z klawiszem Shift na odpowiadający im klawisz bazowy
_SHIFT_TO_BASE = str.maketrans(
    "~!@#$%^&*()_+{}|:\"<>?",
    "`1234567890-=[]\\;',./",
)

_QWERTY_COORDS: Dict[str, Tuple[int, int]] = {}
for _r, _row in enumerate(_QWERTY_ROWS):
    for _c, _key in enumerate(_row):
        _QWERTY_COORDS[_key] = (_r, _c)

# Jawne popularne ciągi kolumnowe i ukośne QWERTY (w przód i wspak)
_KNOWN_KEYBOARD_WALKS = [
    "1qaz", "2wsx", "3edc", "4rfv", "5tgb", "6yhn", "7ujm", "8ik,", "9ol.", "0p;/",
    "qazw", "wsxe", "edcr", "rfvt", "tgby", "yhnu", "ujmi",
    "qwerty", "asdfg", "zxcvb", "qwertz", "poiuyt", "lkjhgf", "mnbvcx",
]

# Wzorce dat i roczników (1950–2035 oraz formaty pełnych dat)
_FULL_DATE_RE = re.compile(
    r"(?:"
    r"(?:19[5-9]\d|20[0-2]\d|203[0-5])[-./](?:0[1-9]|1[0-2])[-./](?:0[1-9]|[12]\d|3[01])"
    r"|"
    r"(?:0[1-9]|[12]\d|3[01])[-./](?:0[1-9]|1[0-2])[-./](?:19[5-9]\d|20[0-2]\d|203[0-5])"
    r"|"
    r"(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])(?:19[5-9]\d|20[0-2]\d|203[0-5])"
    r"|"
    r"(?:19[5-9]\d|20[0-2]\d|203[0-5])(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])"
    r")"
)
_YEAR_RE = re.compile(r"(?<!\d)(?:19[5-9]\d|20[0-2]\d|203[0-5])(?!\d)")
_REPEATED_SUBSTR_RE = re.compile(r"(.{2,}?)\1+")


class HeuristicAnalyzer:
    """Wykrywa wzorce przestrzenne QWERTY, daty/roczniki, powtórzenia oraz ciągi znaków."""

    def __init__(self, policy: AuditPolicy) -> None:
        self.policy = policy

    def analyze(self, password: str) -> HeuristicResult:
        return HeuristicResult(
            keyboard_patterns=self._detect_keyboard_patterns(password),
            date_patterns=self._detect_dates(password),
            repeated_chars=self._detect_repeated_chars(password),
            repeated_substrings=self._detect_repeated_substrings(password),
            sequential_patterns=self._detect_sequences(password),
        )

    @staticmethod
    def _are_adjacent(k1: str, k2: str) -> bool:
        c1 = _QWERTY_COORDS.get(k1)
        c2 = _QWERTY_COORDS.get(k2)
        if c1 is None or c2 is None or c1 == c2:
            return False
        dr = abs(c1[0] - c2[0])
        dc = abs(c1[1] - c2[1])
        return dr <= 1 and dc <= 1

    def _detect_keyboard_patterns(self, password: str) -> List[str]:
        if len(password) < 4:
            return []

        unshifted = password.lower().translate(_SHIFT_TO_BASE)
        patterns: List[str] = []

        # 1. Analiza ścieżek sąsiedztwa w grafie QWERTY
        n = len(unshifted)
        i = 0
        while i < n - 3:
            j = i + 1
            while j < n and self._are_adjacent(unshifted[j - 1], unshifted[j]):
                j += 1
            run_len = j - i
            if run_len >= 4:
                segment = unshifted[i:j]
                if len(set(segment)) >= 3 and self._is_monotonic_or_structured(segment):
                    raw_seg = password[i:j]
                    if raw_seg not in patterns:
                        patterns.append(raw_seg)
                i = j
            else:
                i += 1

        # 2. Uzupełniające wyszukiwanie znanych wzorców kolumnowych (w przód i wspak)
        for walk in _KNOWN_KEYBOARD_WALKS:
            for candidate in (walk, walk[::-1]):
                idx = unshifted.find(candidate)
                if idx != -1:
                    raw_seg = password[idx : idx + len(candidate)]
                    if not any(raw_seg in existing for existing in patterns):
                        patterns.append(raw_seg)

        return patterns

    @staticmethod
    def _is_monotonic_or_structured(segment: str) -> bool:
        """Odróżnia celowe przejścia klawiaturowe (wiersz/kolumna/skos) od przypadkowych liter w słowach."""
        coords = [_QWERTY_COORDS[ch] for ch in segment]
        steps = [
            (coords[k + 1][0] - coords[k][0], coords[k + 1][1] - coords[k][1])
            for k in range(len(coords) - 1)
        ]
        direction_changes = sum(
            1 for k in range(len(steps) - 1) if steps[k] != steps[k + 1]
        )
        return direction_changes <= max(1, len(steps) // 3)

    @staticmethod
    def _detect_dates(password: str) -> List[str]:
        found: List[str] = []
        for match in _FULL_DATE_RE.finditer(password):
            val = match.group(0)
            if val not in found:
                found.append(val)

        for match in _YEAR_RE.finditer(password):
            val = match.group(0)
            if not any(val in full for full in found) and val not in found:
                found.append(val)

        return found

    def _detect_repeated_chars(self, password: str) -> List[str]:
        limit = max(1, self.policy.max_repeated_chars)
        pattern = re.compile(rf"(.)\1{{{limit},}}")
        return [m.group(0) for m in pattern.finditer(password)]

    @staticmethod
    def _detect_repeated_substrings(password: str) -> List[str]:
        found: List[str] = []
        for m in _REPEATED_SUBSTR_RE.finditer(password.lower()):
            full = m.group(0)
            unit = m.group(1)
            if len(set(unit)) > 1 and full not in found:
                found.append(full)
        return found

    @staticmethod
    def _detect_sequences(password: str) -> List[str]:
        """Wykrywa rosnące lub malejące ciągi alfabetyczne i liczbowe (długość >= 4)."""
        if len(password) < 4:
            return []

        low = password.lower()
        found: List[str] = []
        n = len(low)
        i = 0
        while i < n - 3:
            if not low[i].isalnum():
                i += 1
                continue
            step = ord(low[i + 1]) - ord(low[i])
            if step not in (-1, 1):
                i += 1
                continue
            j = i + 2
            while (
                j < n
                and low[j].isalnum()
                and (low[j].isdigit() == low[i].isdigit())
                and (ord(low[j]) - ord(low[j - 1]) == step)
            ):
                j += 1
            if j - i >= 4:
                seg = password[i:j]
                if seg not in found:
                    found.append(seg)
                i = j
            else:
                i += 1
        return found
