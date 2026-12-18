"""Moduł analizy złożoności i obliczania entropii kombinatorycznej."""

from __future__ import annotations

import math
from typing import List

from .models import AuditPolicy, ComplexityResult

LOWERCASE_POOL = 26
UPPERCASE_POOL = 26
DIGITS_POOL = 10
SPECIAL_POOL = 33


class ComplexityAnalyzer:
    """Analizuje długość, klasy znaków, zgodność z polityką oraz entropię H = L * log2(N)."""

    def __init__(self, policy: AuditPolicy) -> None:
        self.policy = policy

    def analyze(self, password: str) -> ComplexityResult:
        length = len(password)
        has_lower = any(ch.islower() for ch in password)
        has_upper = any(ch.isupper() for ch in password)
        has_digit = any(ch.isdigit() for ch in password)
        has_special = any(not ch.isalnum() for ch in password)

        alphabet_size = 0
        if has_lower:
            alphabet_size += LOWERCASE_POOL
        if has_upper:
            alphabet_size += UPPERCASE_POOL
        if has_digit:
            alphabet_size += DIGITS_POOL
        if has_special:
            alphabet_size += SPECIAL_POOL

        entropy_bits = (
            round(length * math.log2(alphabet_size), 2)
            if length > 0 and alphabet_size > 0
            else 0.0
        )

        class_count = sum([has_lower, has_upper, has_digit, has_special])

        missing: List[str] = []
        if length < self.policy.min_length:
            missing.append(
                f"Długość poniżej minimum polityki ({length} < {self.policy.min_length} znaków)"
            )
        if self.policy.require_lowercase and not has_lower:
            missing.append("Brak małych liter")
        if self.policy.require_uppercase and not has_upper:
            missing.append("Brak wielkich liter")
        if self.policy.require_digits and not has_digit:
            missing.append("Brak cyfr")
        if self.policy.require_special and not has_special:
            missing.append("Brak znaków specjalnych")

        meets_classic_policy = (
            length >= 8 and has_lower and has_upper and has_digit and has_special
        )

        return ComplexityResult(
            length=length,
            has_lowercase=has_lower,
            has_uppercase=has_upper,
            has_digits=has_digit,
            has_special=has_special,
            alphabet_size=alphabet_size,
            entropy_bits=entropy_bits,
            class_count=class_count,
            meets_policy=len(missing) == 0,
            meets_classic_policy=meets_classic_policy,
            missing_requirements=missing,
        )
