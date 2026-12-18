"""Wczytywanie konfiguracji polityki bezpieczeństwa z pliku YAML."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover - awaryjny parser bez zewnętrznego PyYAML
    yaml = None

from .models import AuditPolicy, PenaltyConfig


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    try:
        return int(val)
    except ValueError:
        try:
            return float(val)
        except ValueError:
            return val.strip("'\"")


def _parse_simple_yaml(text: str) -> Dict[str, Any]:
    """Minimalny parser dla dwupoziomowego pliku policy.yaml."""
    data: Dict[str, Any] = {}
    current_section: Optional[str] = None
    for line in text.splitlines():
        stripped = line.split("#", 1)[0].rstrip()
        if not stripped.strip():
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        key, _, value = stripped.strip().partition(":")
        key = key.strip()
        value = value.strip()
        if indent == 0:
            if value == "":
                data[key] = {}
                current_section = key
            else:
                data[key] = _parse_scalar(value)
                current_section = None
        elif current_section is not None and isinstance(data.get(current_section), dict):
            data[current_section][key] = _parse_scalar(value)
    return data


def load_policy(path: Optional[Path] = None) -> AuditPolicy:
    """Wczytuje plik policy.yaml i zwraca obiekt AuditPolicy."""
    if path is None or not Path(path).exists():
        return AuditPolicy()

    raw_text = Path(path).read_text(encoding="utf-8")
    if yaml is not None:
        raw_data = yaml.safe_load(raw_text) or {}
    else:
        raw_data = _parse_simple_yaml(raw_text)

    penalties_raw = raw_data.get("penalties") or {}
    penalties = PenaltyConfig(
        exact_dictionary_match=int(penalties_raw.get("exact_dictionary_match", 80)),
        mutated_dictionary_match=int(penalties_raw.get("mutated_dictionary_match", 60)),
        substring_dictionary_match=int(penalties_raw.get("substring_dictionary_match", 30)),
        keyboard_pattern=int(penalties_raw.get("keyboard_pattern", 25)),
        date_pattern=int(penalties_raw.get("date_pattern", 20)),
        repeated_sequence=int(penalties_raw.get("repeated_sequence", 15)),
    )

    return AuditPolicy(
        min_length=int(raw_data.get("min_length", 12)),
        recommended_length=int(raw_data.get("recommended_length", 16)),
        require_lowercase=bool(raw_data.get("require_lowercase", True)),
        require_uppercase=bool(raw_data.get("require_uppercase", True)),
        require_digits=bool(raw_data.get("require_digits", True)),
        require_special=bool(raw_data.get("require_special", True)),
        max_repeated_chars=int(raw_data.get("max_repeated_chars", 2)),
        penalties=penalties,
    )
