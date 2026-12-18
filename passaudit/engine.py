"""Główny silnik audytu (AuditEngine) koordynujący moduły i wyliczający ocenę 0-100 pkt."""

from __future__ import annotations

import time
from collections import Counter
from pathlib import Path
from typing import Callable, Iterable, List, Optional, Tuple

from .complexity import ComplexityAnalyzer
from .config import load_policy
from .dictionary import DictionaryAnalyzer
from .heuristics import HeuristicAnalyzer
from .models import AuditPolicy, AuditResult, BatchSummary

STRENGTH_CLASSES = [
    (20, "Bardzo słabe"),
    (40, "Słabe"),
    (60, "Średnie"),
    (80, "Silne"),
    (100, "Bardzo silne"),
]


def classify_score(score: int) -> str:
    for upper, label in STRENGTH_CLASSES:
        if score <= upper:
            return label
    return "Bardzo silne"


def mask_password(password: str) -> str:
    """Maskuje hasło do bezpiecznej prezentacji (np. L*******!)."""
    if len(password) <= 2:
        return "*" * len(password)
    return f"{password[0]}{'*' * (len(password) - 2)}{password[-1]}"


class AuditEngine:
    """Potok analityczny PassAudit: złożoność -> heurystyki -> słownik -> agregator ocen."""

    def __init__(
        self,
        policy: Optional[AuditPolicy] = None,
        policy_path: Optional[Path] = None,
        db_path: Optional[Path] = None,
    ) -> None:
        self.policy = policy if policy is not None else load_policy(policy_path)
        self.complexity_analyzer = ComplexityAnalyzer(self.policy)
        self.heuristic_analyzer = HeuristicAnalyzer(self.policy)
        self.dictionary_analyzer = DictionaryAnalyzer(db_path=db_path)

    def close(self) -> None:
        self.dictionary_analyzer.close()

    def __enter__(self) -> "AuditEngine":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def audit_password(
        self,
        password: str,
        include_raw: bool = False,
    ) -> AuditResult:
        t0 = time.perf_counter()

        comp = self.complexity_analyzer.analyze(password)
        heur = self.heuristic_analyzer.analyze(password)
        dct = self.dictionary_analyzer.analyze(password)

        # 1. Punktacja bazowa (0–100 pkt) zależna od długości, entropii oraz różnorodności klas
        if comp.length == 0:
            base_score = 0.0
        else:
            length_pts = min(50.0, comp.length * 3.1)
            entropy_pts = min(38.0, comp.entropy_bits * 0.37)
            diversity_pts = comp.class_count * 3.0  # maks. 12 pkt
            base_score = min(100.0, length_pts + entropy_pts + diversity_pts)

        # 2. Multiplikatywne nakładanie kar z policy.yaml: S = S_base * prod(1 - p_i / 100)
        score = base_score
        weaknesses: List[str] = []
        categories: List[str] = []
        recommendations: List[str] = []
        pen = self.policy.penalties

        if dct.exact_match:
            score *= max(0.0, 1.0 - pen.exact_dictionary_match / 100.0)
            weaknesses.append(
                f"Dokładne dopasowanie w bazie wycieków/słowniku: '{dct.matched_term}'"
            )
            categories.append("Słownik / baza wycieków")
            recommendations.append(
                "Natychmiast zmień hasło — występuje bezpośrednio w znanych listach wycieków lub słownikach."
            )
        elif dct.mutated_match:
            score *= max(0.0, 1.0 - pen.mutated_dictionary_match / 100.0)
            weaknesses.append(
                f"Wykryto zmutowane słowo słownikowe (leetspeak/afiksy): rdzeń '{dct.matched_term}'"
            )
            categories.append("Mutacja słownikowa (leetspeak/afiksy)")
            recommendations.append(
                "Unikaj prostych mutacji znanych słów (zamiana liter na cyfry lub dopisanie roku nie chroni przed atakiem hybrydowym)."
            )
        elif dct.substring_matches:
            score *= max(0.0, 1.0 - pen.substring_dictionary_match / 100.0)
            joined = ", ".join(dct.substring_matches[:3])
            weaknesses.append(f"Hasło zawiera znane podciągi słownikowe: {joined}")
            categories.append("Podciąg słownikowy")
            recommendations.append(
                "Zastąp znane wyrazy losowym ciągiem znaków albo zbuduj dłuższą frazę z min. 3–4 niepowiązanych słów."
            )

        # 3. Kary z modułu heurystycznego
        if heur.has_keyboard_pattern:
            covered = sum(len(p) for p in heur.keyboard_patterns)
            coverage_ratio = covered / max(1, comp.length)
            kb_factor = max(0.0, 1.0 - pen.keyboard_pattern / 100.0)
            # Gdy sekwencja klawiaturowa stanowi większość hasła, kara jest wzmacniana
            if coverage_ratio >= 0.65 or len(heur.keyboard_patterns) >= 2:
                kb_factor = max(0.20, kb_factor ** 3)
            score *= kb_factor
            weaknesses.append(
                f"Wykryto sekwencję klawiaturową QWERTY: {', '.join(heur.keyboard_patterns)}"
            )
            categories.append("Sekwencja klawiaturowa QWERTY")
            recommendations.append(
                "Usuń sąsiadujące sekwencje klawiszy (np. qwerty, 1qaz2wsx) — są one sprawdzane na początku ataków."
            )

        if heur.has_date_pattern:
            score *= max(0.0, 1.0 - pen.date_pattern / 100.0)
            weaknesses.append(
                f"Wykryto wzorzec daty lub rocznika: {', '.join(heur.date_patterns)}"
            )
            categories.append("Data lub rocznik")
            recommendations.append(
                "Nie umieszczaj w haśle roczników ani dat kalendarzowych (są łatwo odgadywane przez reguły ataku hybrydowego)."
            )

        if heur.has_repetitions_or_sequences:
            score *= max(0.0, 1.0 - pen.repeated_sequence / 100.0)
            details: List[str] = []
            if heur.repeated_chars:
                details.append(f"powtórzenia znaków ({', '.join(heur.repeated_chars)})")
            if heur.repeated_substrings:
                details.append(f"powtórzone segmenty ({', '.join(heur.repeated_substrings)})")
            if heur.sequential_patterns:
                details.append(f"ciągi znaków ({', '.join(heur.sequential_patterns)})")
            weaknesses.append(f"Wykryto powtórzenia lub ciągi: {'; '.join(details)}")
            categories.append("Powtórzenia / ciągi znaków")
            recommendations.append(
                "Wyeliminuj powtarzające się znaki oraz proste ciągi alfabetyczne lub liczbowe."
            )

        # 4. Korekta za niespełnienie wymagań polityki (zgodna z NIST SP 800-63B)
        if comp.length < self.policy.min_length:
            shortfall = self.policy.min_length - comp.length
            score *= max(0.55, 1.0 - shortfall * 0.05)
            weaknesses.append(
                f"Hasło jest krótsze niż zalecane minimum ({comp.length} < {self.policy.min_length} znaków)"
            )
            categories.append("Zbyt krótka długość")
            recommendations.append(
                f"Wydłuż hasło do co najmniej {self.policy.recommended_length} znaków (długość wpływa liniowo na entropię)."
            )

        if not dct.is_passphrase and comp.class_count < 3 and comp.length < self.policy.recommended_length:
            score *= 0.88
            weaknesses.append("Niska różnorodność klas znaków w krótkim haśle")
            categories.append("Mała różnorodność klas znaków")

        # 5. Twarde ograniczenia (hard caps)
        final_score = int(max(0, min(100, round(score))))
        if dct.exact_match:
            final_score = min(final_score, 12)
        elif comp.length < 6:
            final_score = min(final_score, 20)
        elif dct.mutated_match and heur.has_date_pattern:
            final_score = min(final_score, 25)
        elif dct.is_passphrase and not heur.has_keyboard_pattern and not heur.has_date_pattern:
            # Frazy hasłowe są doceniane zgodnie z NIST SP 800-63B, proporcjonalnie do długości
            final_score = min(88, max(76, final_score - 8))

        strength_class = classify_score(final_score)

        if not recommendations:
            if final_score >= 81:
                recommendations.append(
                    "Hasło wykazuje bardzo wysoką odporność. Pamiętaj o jego unikalności (nie używaj go w innych serwisach) oraz o włączeniu MFA."
                )
            else:
                recommendations.append(
                    "Rozważ wydłużenie frazy hasłowej (min. 16 znaków) lub wygenerowanie losowego hasła w menedżerze haseł."
                )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        return AuditResult(
            masked_password=mask_password(password),
            score=final_score,
            strength_class=strength_class,
            complexity=comp,
            heuristics=heur,
            dictionary=dct,
            weaknesses=weaknesses,
            weakness_categories=categories,
            recommendations=recommendations,
            analysis_time_ms=round(elapsed_ms, 4),
            raw_password=password if include_raw else None,
        )

    def audit_batch(
        self,
        passwords: Iterable[str],
        include_raw: bool = False,
        progress_callback: Optional[Callable[[int], None]] = None,
    ) -> Tuple[List[AuditResult], BatchSummary]:
        """Przeprowadza audyt wsadowy i zwraca wyniki cząstkowe oraz statystyki zbiorcze."""
        t0 = time.perf_counter()
        results: List[AuditResult] = []
        class_dist = {label: 0 for _, label in STRENGTH_CLASSES}
        weakness_counter: Counter[str] = Counter()

        total_length = 0
        total_entropy = 0.0
        total_score = 0
        classic_passed = 0
        classic_but_weak = 0
        dict_compromised = 0

        for idx, raw_pw in enumerate(passwords, start=1):
            pw = raw_pw.rstrip("\r\n")
            if not pw:
                continue
            res = self.audit_password(pw, include_raw=include_raw)
            results.append(res)

            class_dist[res.strength_class] += 1
            total_length += res.complexity.length
            total_entropy += res.complexity.entropy_bits
            total_score += res.score

            if res.complexity.meets_classic_policy:
                classic_passed += 1
                if res.strength_class in ("Bardzo słabe", "Słabe"):
                    classic_but_weak += 1

            if res.dictionary.match_type != "none":
                dict_compromised += 1

            for cat in res.weakness_categories:
                weakness_counter[cat] += 1

            if progress_callback is not None:
                progress_callback(idx)

        elapsed = max(1e-9, time.perf_counter() - t0)
        count = len(results)
        summary = BatchSummary(
            total_passwords=count,
            elapsed_seconds=round(elapsed, 4),
            throughput_per_sec=round(count / elapsed, 1) if count else 0.0,
            avg_time_ms=round((elapsed / count) * 1000.0, 4) if count else 0.0,
            avg_length=round(total_length / count, 2) if count else 0.0,
            avg_entropy=round(total_entropy / count, 2) if count else 0.0,
            avg_score=round(total_score / count, 2) if count else 0.0,
            class_distribution=class_dist,
            classic_policy_passed=classic_passed,
            classic_policy_but_weak=classic_but_weak,
            classic_policy_weak_ratio=(
                round((classic_but_weak / classic_passed) * 100.0, 2)
                if classic_passed
                else 0.0
            ),
            dictionary_compromised_count=dict_compromised,
            top_weaknesses=dict(weakness_counter.most_common(10)),
        )
        return results, summary
