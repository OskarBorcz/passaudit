"""Modele danych wykorzystywane w potoku analitycznym PassAudit."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class PenaltyConfig:
    exact_dictionary_match: int = 80
    mutated_dictionary_match: int = 60
    substring_dictionary_match: int = 30
    keyboard_pattern: int = 25
    date_pattern: int = 20
    repeated_sequence: int = 15


@dataclass
class AuditPolicy:
    min_length: int = 12
    recommended_length: int = 16
    require_lowercase: bool = True
    require_uppercase: bool = True
    require_digits: bool = True
    require_special: bool = True
    max_repeated_chars: int = 2
    penalties: PenaltyConfig = field(default_factory=PenaltyConfig)


@dataclass
class ComplexityResult:
    length: int
    has_lowercase: bool
    has_uppercase: bool
    has_digits: bool
    has_special: bool
    alphabet_size: int
    entropy_bits: float
    class_count: int
    meets_policy: bool
    meets_classic_policy: bool  # min. 8 znaków + 4 klasy znaków
    missing_requirements: List[str] = field(default_factory=list)


@dataclass
class HeuristicResult:
    keyboard_patterns: List[str] = field(default_factory=list)
    date_patterns: List[str] = field(default_factory=list)
    repeated_chars: List[str] = field(default_factory=list)
    repeated_substrings: List[str] = field(default_factory=list)
    sequential_patterns: List[str] = field(default_factory=list)

    @property
    def has_keyboard_pattern(self) -> bool:
        return len(self.keyboard_patterns) > 0

    @property
    def has_date_pattern(self) -> bool:
        return len(self.date_patterns) > 0

    @property
    def has_repetitions_or_sequences(self) -> bool:
        return bool(
            self.repeated_chars
            or self.repeated_substrings
            or self.sequential_patterns
        )


@dataclass
class DictionaryResult:
    exact_match: bool = False
    mutated_match: bool = False
    substring_matches: List[str] = field(default_factory=list)
    matched_term: Optional[str] = None
    match_type: str = "none"  # none | exact | mutated | substring
    is_passphrase: bool = False


@dataclass
class AuditResult:
    masked_password: str
    score: int
    strength_class: str
    complexity: ComplexityResult
    heuristics: HeuristicResult
    dictionary: DictionaryResult
    weaknesses: List[str] = field(default_factory=list)
    weakness_categories: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    analysis_time_ms: float = 0.0
    raw_password: Optional[str] = None  # wypełniane tylko w trybie badawczym


@dataclass
class BatchSummary:
    total_passwords: int
    elapsed_seconds: float
    throughput_per_sec: float
    avg_time_ms: float
    avg_length: float
    avg_entropy: float
    avg_score: float
    class_distribution: Dict[str, int]
    classic_policy_passed: int
    classic_policy_but_weak: int
    classic_policy_weak_ratio: float
    dictionary_compromised_count: int
    top_weaknesses: Dict[str, int]
    peak_memory_mb: float = 0.0
