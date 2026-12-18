"""Warstwa raportowania: widok konsolowy (Rich) oraz eksport JSON, CSV i HTML (Jinja2)."""

from __future__ import annotations

import csv
import json
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import List

from jinja2 import Environment, FileSystemLoader, select_autoescape
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__
from .models import AuditResult, BatchSummary

CLASS_COLORS = {
    "Bardzo słabe": "bold red",
    "Słabe": "red",
    "Średnie": "yellow",
    "Silne": "green",
    "Bardzo silne": "bold bright_green",
}


def render_single_result(
    result: AuditResult,
    console: Console,
    show_password: bool = False,
) -> None:
    """Wyświetla czytelny panel podsumowania audytu pojedynczego hasła."""
    color = CLASS_COLORS.get(result.strength_class, "white")
    displayed_pw = (
        result.raw_password
        if (show_password and result.raw_password is not None)
        else result.masked_password
    )

    header = Text()
    header.append("Hasło: ", style="bold")
    header.append(f"{displayed_pw}\n", style="cyan")
    header.append("Ocena końcowa: ", style="bold")
    header.append(f"{result.score} / 100 pkt ", style=color)
    header.append(f"[{result.strength_class}]\n", style=color)
    header.append("Długość: ", style="bold")
    header.append(f"{result.complexity.length} znaków  |  ")
    header.append("Entropia teoretyczna: ", style="bold")
    header.append(f"{result.complexity.entropy_bits:.2f} bitów (N={result.complexity.alphabet_size})\n")
    header.append("Czas analizy: ", style="bold")
    header.append(f"{result.analysis_time_ms:.2f} ms")

    console.print(Panel(header, title="PassAudit — Wynik audytu hasła", border_style=color))

    cls_table = Table(title="Analiza kompozycji znaków", show_header=True, header_style="bold")
    cls_table.add_column("Małe litery", justify="center")
    cls_table.add_column("Wielkie litery", justify="center")
    cls_table.add_column("Cyfry", justify="center")
    cls_table.add_column("Znaki specjalne", justify="center")
    cls_table.add_column("Dopasowanie słownikowe", justify="center")

    yes = "[green]TAK[/green]"
    no = "[red]NIE[/red]"
    dict_label = {
        "none": "[green]Brak[/green]",
        "exact": f"[bold red]DOKŁADNE ({result.dictionary.matched_term})[/bold red]",
        "mutated": f"[red]MUTACJA ({result.dictionary.matched_term})[/red]",
        "substring": f"[yellow]PODCIĄG ({result.dictionary.matched_term})[/yellow]",
    }[result.dictionary.match_type]

    cls_table.add_row(
        yes if result.complexity.has_lowercase else no,
        yes if result.complexity.has_uppercase else no,
        yes if result.complexity.has_digits else no,
        yes if result.complexity.has_special else no,
        dict_label,
    )
    console.print(cls_table)

    if result.weaknesses:
        w_lines = "\n".join(f"• {w}" for w in result.weaknesses)
        console.print(Panel(w_lines, title="Wykryte podatności", border_style="red"))

    rec_lines = "\n".join(f"• {r}" for r in result.recommendations)
    console.print(Panel(rec_lines, title="Rekomendacje (NIST SP 800-63B)", border_style="blue"))


def render_batch_summary(summary: BatchSummary, console: Console) -> None:
    """Wyświetla tabelę podsumowania audytu wsadowego w terminalu."""
    kpi = Table(title="PassAudit — Podsumowanie audytu wsadowego", show_header=True)
    kpi.add_column("Wskaźnik (KPI)", style="bold")
    kpi.add_column("Wartość", justify="right")

    kpi.add_row("Przebadane hasła", f"{summary.total_passwords:,}".replace(",", " "))
    kpi.add_row("Czas całkowity", f"{summary.elapsed_seconds:.2f} s")
    kpi.add_row("Przepustowość", f"{summary.throughput_per_sec:,.1f} haseł/s".replace(",", " "))
    kpi.add_row("Średni czas / hasło", f"{summary.avg_time_ms:.3f} ms")
    kpi.add_row("Średnia długość", f"{summary.avg_length:.2f} znaków")
    kpi.add_row("Średnia entropia", f"{summary.avg_entropy:.2f} bitów")
    kpi.add_row("Średnia ocena", f"{summary.avg_score:.2f} / 100 pkt")
    kpi.add_row(
        "Spełniające klasyczne reguły (8+ zn., 4 klasy)",
        f"{summary.classic_policy_passed:,}".replace(",", " "),
    )
    kpi.add_row(
        "  └─ w tym ocenione jako Słabe / Bardzo słabe",
        f"{summary.classic_policy_but_weak:,} ({summary.classic_policy_weak_ratio:.2f}%)".replace(",", " "),
    )
    console.print(kpi)

    dist = Table(title="Rozkład klas bezpieczeństwa", show_header=True)
    dist.add_column("Klasa")
    dist.add_column("Liczba haseł", justify="right")
    dist.add_column("Udział [%]", justify="right")

    for label, cnt in summary.class_distribution.items():
        pct = (cnt / summary.total_passwords * 100.0) if summary.total_passwords else 0.0
        color = CLASS_COLORS.get(label, "white")
        dist.add_row(
            f"[{color}]{label}[/{color}]",
            f"{cnt:,}".replace(",", " "),
            f"{pct:.2f}%",
        )
    console.print(dist)


def export_json(
    results: List[AuditResult],
    summary: BatchSummary,
    output_path: Path,
    include_details: bool = True,
) -> Path:
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "tool": "PassAudit",
        "version": __version__,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "summary": asdict(summary),
    }
    if include_details:
        payload["results"] = [
            {
                "masked_password": r.masked_password,
                "score": r.score,
                "strength_class": r.strength_class,
                "length": r.complexity.length,
                "entropy_bits": r.complexity.entropy_bits,
                "meets_classic_policy": r.complexity.meets_classic_policy,
                "dictionary_match": r.dictionary.match_type,
                "weaknesses": r.weaknesses,
            }
            for r in results
        ]

    output_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return output_path


def export_csv(results: List[AuditResult], output_path: Path) -> Path:
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            [
                "index",
                "masked_password",
                "length",
                "entropy_bits",
                "score",
                "strength_class",
                "meets_classic_policy",
                "dictionary_match",
                "weaknesses",
            ]
        )
        for idx, r in enumerate(results, start=1):
            writer.writerow(
                [
                    idx,
                    r.masked_password,
                    r.complexity.length,
                    r.complexity.entropy_bits,
                    r.score,
                    r.strength_class,
                    r.complexity.meets_classic_policy,
                    r.dictionary.match_type,
                    " | ".join(r.weaknesses),
                ]
            )
    return output_path


def export_html(
    results: List[AuditResult],
    summary: BatchSummary,
    output_path: Path,
    sample_limit: int = 50,
) -> Path:
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    template_dir = Path(__file__).parent / "templates"
    env = Environment(
        loader=FileSystemLoader(str(template_dir)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    template = env.get_template("report.html.j2")
    html = template.render(
        version=__version__,
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        summary=summary,
        sample_results=results[:sample_limit],
    )
    output_path.write_text(html, encoding="utf-8")
    return output_path
