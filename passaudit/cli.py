"""Interfejs wiersza poleceń (CLI) narzędzia PassAudit oparty o Typer i Rich."""

from __future__ import annotations

import time
import tracemalloc
from pathlib import Path
from typing import List, Optional

import typer
from rich.console import Console
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)

from .dictionary import build_wordlist_db
from .engine import AuditEngine
from .reporting import (
    export_csv,
    export_html,
    export_json,
    render_batch_summary,
    render_single_result,
)

app = typer.Typer(
    name="passaudit",
    help="PassAudit — narzędzie do audytu siły haseł użytkowników (słowniki, heurystyki, reguły złożoności).",
    add_completion=False,
)
console = Console()


@app.command("build-db")
def build_db(
    files: List[Path] = typer.Argument(
        ...,
        exists=True,
        readable=True,
        help="Pliki tekstowe ze słownikami lub listami wycieków (np. rockyou.txt, sjp.txt).",
    ),
    db: Path = typer.Option(
        Path("passaudit.db"),
        "--db",
        help="Ścieżka wyjściowej bazy SQLite (WITHOUT ROWID).",
    ),
) -> None:
    """Importuje pliki słownikowe i buduje zindeksowaną bazę SQLite."""
    t0 = time.perf_counter()
    with console.status("[bold blue]Budowanie zindeksowanej bazy słownikowej SQLite...[/bold blue]"):
        total_lines, unique_count = build_wordlist_db(files, db)
    elapsed = time.perf_counter() - t0
    size_mb = db.stat().st_size / (1024 * 1024)
    console.print(
        f"[bold green]Gotowe![/bold green] Przetworzono {total_lines:,} linii -> "
        f"[bold]{unique_count:,}[/bold] unikalnych rekordów w [cyan]{db}[/cyan] "
        f"({size_mb:.2f} MB) w czasie {elapsed:.2f} s.".replace(",", " ")
    )


@app.command("check")
def check(
    password: Optional[str] = typer.Option(
        None,
        "--password",
        "-p",
        help="Hasło do analizy (zaleca się pominięcie tej opcji i użycie ukrytego trybu interaktywnego).",
    ),
    db: Path = typer.Option(
        Path("passaudit.db"),
        "--db",
        help="Ścieżka do bazy słownikowej SQLite.",
    ),
    policy: Path = typer.Option(
        Path("policy.yaml"),
        "--policy",
        help="Ścieżka do pliku polityki YAML.",
    ),
    show: bool = typer.Option(
        False,
        "--show",
        help="Wyświetl hasło w postaci jawnej w raporcie konsolowym (domyślnie maskowane).",
    ),
) -> None:
    """Przeprowadza audyt pojedynczego hasła (domyślnie z ukrytym wpisywaniem)."""
    if password is None:
        password = typer.prompt("Wprowadź hasło do audytu", hide_input=True)

    if not db.exists():
        console.print(
            f"[yellow]Uwaga: nie znaleziono bazy słownikowej '{db}'. "
            "Analiza słownikowa będzie pominięta (uruchom najpierw 'passaudit build-db').[/yellow]"
        )

    with AuditEngine(policy_path=policy, db_path=db if db.exists() else None) as engine:
        result = engine.audit_password(password, include_raw=show)
    render_single_result(result, console=console, show_password=show)


@app.command("batch")
def batch(
    input_file: Path = typer.Argument(
        ...,
        exists=True,
        readable=True,
        help="Plik tekstowy z listą haseł (jedno hasło w linii).",
    ),
    db: Path = typer.Option(
        Path("passaudit.db"),
        "--db",
        help="Ścieżka do bazy słownikowej SQLite.",
    ),
    policy: Path = typer.Option(
        Path("policy.yaml"),
        "--policy",
        help="Ścieżka do pliku polityki YAML.",
    ),
    json_out: Optional[Path] = typer.Option(
        None,
        "--json",
        help="Ścieżka eksportu raportu JSON.",
    ),
    csv_out: Optional[Path] = typer.Option(
        None,
        "--csv",
        help="Ścieżka eksportu raportu CSV.",
    ),
    html_out: Optional[Path] = typer.Option(
        None,
        "--html",
        help="Ścieżka eksportu raportu HTML (Jinja2).",
    ),
) -> None:
    """Realizuje audyt wsadowy pliku z hasłami oraz generuje raporty (JSON, CSV, HTML)."""
    with input_file.open("r", encoding="utf-8", errors="replace") as fh:
        passwords = [line.rstrip("\r\n") for line in fh if line.strip()]

    if not passwords:
        console.print("[yellow]Plik wejściowy nie zawiera żadnych haseł.[/yellow]")
        raise typer.Exit(code=1)

    if not db.exists():
        console.print(
            f"[yellow]Uwaga: brak bazy słownikowej '{db}'. Wyniki nie uwzględnią słowników.[/yellow]"
        )

    tracemalloc.start()
    with AuditEngine(policy_path=policy, db_path=db if db.exists() else None) as engine:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("{task.completed}/{task.total}"),
            TimeElapsedColumn(),
            TimeRemainingColumn(),
            console=console,
        ) as progress:
            task_id = progress.add_task("Audyt wsadowy...", total=len(passwords))
            results, summary = engine.audit_batch(
                passwords,
                progress_callback=lambda completed: progress.update(task_id, completed=completed),
            )

    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    summary.peak_memory_mb = round(peak_bytes / (1024 * 1024), 2)

    render_batch_summary(summary, console=console)

    if json_out is not None:
        export_json(results, summary, json_out)
        console.print(f"[green]Zapisano raport JSON:[/green] {json_out}")
    if csv_out is not None:
        export_csv(results, csv_out)
        console.print(f"[green]Zapisano raport CSV:[/green] {csv_out}")
    if html_out is not None:
        export_html(results, summary, html_out)
        console.print(f"[green]Zapisano raport HTML:[/green] {html_out}")


if __name__ == "__main__":
    app()
