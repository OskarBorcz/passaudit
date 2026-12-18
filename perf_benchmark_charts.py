"""Wielokrotne pomiary wydajnościowe (n=5), test wpływu cache oraz generowanie wykresów 300 DPI."""

from __future__ import annotations

import gc
import json
import os
import statistics
import time
import tracemalloc
from datetime import datetime
from pathlib import Path
from typing import Dict, List

import psutil

from passaudit.engine import AuditEngine

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "passaudit.db"
POLICY_PATH = ROOT / "policy.yaml"
ZBIOR_B_PATH = ROOT / "evidence" / "zbior_b_100k.txt"
ROCKYOU_PATH = ROOT / "data" / "rockyou.txt"
EVIDENCE_DIR = ROOT / "evidence"

REPEATS = 5
NAIVE_REPEATS = 3
BATCH_SIZES = (1_000, 10_000, 50_000, 100_000)


def get_rss_mb() -> float:
    return psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024)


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


def generate_charts(
    batch_stats: List[Dict],
    sqlite_init_mean: float,
    sqlite_base_rss: float,
    naive_init_mean: float,
    naive_rss_mean: float,
) -> None:
    import matplotlib.pyplot as plt  # import opóźniony, aby nie zawyżać RSS podczas pomiarów

    plt.rcParams.update({
        "font.size": 10,
        "axes.titlesize": 11,
        "axes.titleweight": "bold",
        "axes.grid": True,
        "grid.alpha": 0.3,
        "grid.linestyle": "--",
    })

    labels = [f"{s['size']:,}".replace(",", " ") for s in batch_stats]
    sizes_k = [s["size"] / 1000 for s in batch_stats]
    times_mean = [s["time_mean_s"] for s in batch_stats]
    times_std = [s["time_std_s"] for s in batch_stats]
    thr_mean = [s["throughput_mean"] for s in batch_stats]
    thr_std = [s["throughput_std"] for s in batch_stats]
    tm_peak = [s["tracemalloc_mb"] for s in batch_stats]
    rss_peak = [s["rss_max_mb"] for s in batch_stats]

    # --- WYKRES 1: Skalowalność czasu i przepustowości ---
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.8), dpi=300)

    ax1.errorbar(
        sizes_k,
        times_mean,
        yerr=times_std,
        fmt="-o",
        color="#1f5a99",
        ecolor="#c0392b",
        capsize=4,
        linewidth=2,
        markersize=6,
        label="Średni czas ± s (n=5)",
    )
    for x, y in zip(sizes_k, times_mean):
        ax1.annotate(f"{y:.2f} s", (x, y), textcoords="offset points", xytext=(0, 8), ha="center", fontsize=9)
    ax1.set_title("Czas całkowity analizy vs liczba haseł")
    ax1.set_xlabel("Liczba analizowanych haseł [tys.]")
    ax1.set_ylabel("Czas całkowity [s]")
    ax1.set_xticks(sizes_k)
    ax1.set_xticklabels(labels)
    ax1.set_ylim(0, max(times_mean) * 1.18)
    ax1.legend(loc="upper left")

    bars = ax2.bar(
        labels,
        thr_mean,
        yerr=thr_std,
        capsize=4,
        color="#2e86c1",
        edgecolor="#1b4f72",
        width=0.55,
        error_kw={"ecolor": "#c0392b", "lw": 1.4},
    )
    for bar, val in zip(bars, thr_mean):
        ax2.text(
            bar.get_x() + bar.get_width() / 2,
            val + max(thr_std) + max(thr_mean) * 0.025,
            f"{val:,.0f}".replace(",", " "),
            ha="center",
            va="bottom",
            fontsize=9,
            fontweight="bold",
        )
    ax2.set_title("Średnia przepustowość analizy (n=5)")
    ax2.set_xlabel("Rozmiar paczki testowej [liczba haseł]")
    ax2.set_ylabel("Przepustowość [haseł/s]")
    ax2.set_ylim(0, max(thr_mean) * 1.22)

    plt.tight_layout()
    fig.savefig(EVIDENCE_DIR / "wykres_1_skalowalnosc_wydajnosci.png", dpi=300, bbox_inches="tight")
    plt.close(fig)

    # --- WYKRES 2: Skalowalność pamięci RAM oraz porównanie SQLite vs set ---
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.8), dpi=300)

    x_idx = list(range(len(labels)))
    width = 0.36
    b1 = ax1.bar(
        [x - width / 2 for x in x_idx],
        tm_peak,
        width=width,
        label="Alokacja sterty Python (tracemalloc)",
        color="#3498db",
        edgecolor="#1f5a99",
    )
    b2 = ax1.bar(
        [x + width / 2 for x in x_idx],
        rss_peak,
        width=width,
        label="Całkowity RAM procesu (RSS)",
        color="#1b4f72",
        edgecolor="#0e2a3d",
    )
    for bar in b1:
        h = bar.get_height()
        ax1.text(bar.get_x() + bar.get_width() / 2, h + 4, f"{h:.1f}", ha="center", va="bottom", fontsize=8)
    for bar in b2:
        h = bar.get_height()
        ax1.text(bar.get_x() + bar.get_width() / 2, h + 4, f"{h:.1f}", ha="center", va="bottom", fontsize=8)

    ax1.set_title("Zużycie pamięci RAM w trybie wsadowym (SQLite)")
    ax1.set_xlabel("Rozmiar paczki testowej [liczba haseł]")
    ax1.set_ylabel("Szczytowe zużycie pamięci [MB]")
    ax1.set_xticks(x_idx)
    ax1.set_xticklabels(labels)
    ax1.set_ylim(0, max(rss_peak) * 1.2)
    ax1.legend(loc="upper left")

    comp_labels = [
        f"SQLite\n(start)\n[init: {sqlite_init_mean:.4f} s]",
        f"SQLite\n(batch 100 tys.)\n[init: {sqlite_init_mean:.4f} s]",
        f"Python set\n(sam słownik)\n[init: {naive_init_mean:.2f} s]",
    ]
    comp_vals = [sqlite_base_rss, rss_peak[-1], naive_rss_mean]
    comp_colors = ["#27ae60", "#2980b9", "#c0392b"]
    bars2 = ax2.bar(comp_labels, comp_vals, color=comp_colors, edgecolor="#2c3e50", width=0.52)
    for bar, val in zip(bars2, comp_vals):
        ax2.text(
            bar.get_x() + bar.get_width() / 2,
            val + max(comp_vals) * 0.02,
            f"{val:,.1f} MB".replace(",", " "),
            ha="center",
            va="bottom",
            fontsize=9,
            fontweight="bold",
        )
    ax2.set_title("Porównanie architektury słownika: SQLite vs set")
    ax2.set_ylabel("Szczytowe zużycie pamięci RSS [MB]")
    ax2.set_ylim(0, max(comp_vals) * 1.18)

    plt.tight_layout()
    fig.savefig(EVIDENCE_DIR / "wykres_2_pamiec_i_architektura.png", dpi=300, bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    if not ZBIOR_B_PATH.exists():
        raise FileNotFoundError(f"Brak pliku {ZBIOR_B_PATH}. Uruchom najpierw benchmark.py.")

    passwords_100k = load_lines(ZBIOR_B_PATH, limit=100_000)
    log_lines: List[str] = []

    def log(msg: str = "") -> None:
        print(msg, flush=True)
        log_lines.append(msg)

    log("=" * 84)
    log(f"PASSAUDIT - ROZSZERZONE POMIARY WYDAJNOSCIOWE (n={REPEATS} powtorzen + warm-up)")
    log(f"Data uruchomienia: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    log("Metodyka: osobny pomiar czasu (bez narzutu tracemalloc) oraz osobny pomiar pamieci")
    log("=" * 84)

    # 1. Pomiar czasu inicjalizacji SQLite (n=5)
    init_times: List[float] = []
    for _ in range(REPEATS):
        t0 = time.perf_counter()
        eng_tmp = AuditEngine(policy_path=POLICY_PATH, db_path=DB_PATH)
        init_times.append(time.perf_counter() - t0)
        eng_tmp.close()
    sqlite_init_mean = statistics.mean(init_times)
    sqlite_init_std = statistics.stdev(init_times)

    engine = AuditEngine(policy_path=POLICY_PATH, db_path=DB_PATH)
    sqlite_base_rss = get_rss_mb()
    log(
        f"\n[1/4] Inicjalizacja SQLite (n={REPEATS}): "
        f"{sqlite_init_mean:.4f} +/- {sqlite_init_std:.4f} s | Bazowy RSS: {sqlite_base_rss:.2f} MB"
    )

    # 2. Test wpływu pamięci podręcznej SQLite (świeże połączenie vs rozgrzane połączenie, 10 000 haseł)
    log("\n[2/4] Test wplywu pamieci podrecznej (paczka 10 000 hasel)...")
    sample_10k = passwords_100k[:10_000]
    fresh_times: List[float] = []
    for _ in range(3):
        eng_fresh = AuditEngine(policy_path=POLICY_PATH, db_path=DB_PATH)
        t0 = time.perf_counter()
        res_f, _ = eng_fresh.audit_batch(sample_10k, include_raw=False)
        fresh_times.append(time.perf_counter() - t0)
        eng_fresh.close()
        del res_f
        gc.collect()
    log(
        f"  Swieze polaczenia SQLite (n=3) : {[round(x, 3) for x in fresh_times]} s "
        f"(sr: {statistics.mean(fresh_times):.3f} s)"
    )

    # 3. Pomiary skalowalności (1 warm-up + n=5 czystych pomiarów czasu + 1 osobny pomiar pamięci)
    log(f"\n[3/4] Pomiary skalowalnosci (1 warm-up + n={REPEATS} powtorzen czasowych + pomiar RAM)...")
    batch_stats: List[Dict] = []

    for size in BATCH_SIZES:
        subset = passwords_100k[:size]

        # Przebieg rozgrzewkowy (warm-up) - nie wliczany do średniej
        gc.collect()
        t_w0 = time.perf_counter()
        res_w, _ = engine.audit_batch(subset, include_raw=False)
        warmup_s = time.perf_counter() - t_w0
        del res_w
        gc.collect()

        # Czyste pomiary czasu (BEZ tracemalloc)
        run_times: List[float] = []
        run_throughputs: List[float] = []
        rss_samples: List[float] = []

        for _ in range(REPEATS):
            gc.collect()
            t0 = time.perf_counter()
            res_tmp, _ = engine.audit_batch(subset, include_raw=False)
            elapsed = time.perf_counter() - t0
            rss_samples.append(get_rss_mb())
            run_times.append(elapsed)
            run_throughputs.append(size / elapsed)
            del res_tmp
            gc.collect()

        # Osobny, pojedynczy przebieg profilowania sterty Pythona (tracemalloc)
        gc.collect()
        tracemalloc.start()
        res_mem, _ = engine.audit_batch(subset, include_raw=False)
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        del res_mem
        gc.collect()

        t_mean = statistics.mean(run_times)
        t_std = statistics.stdev(run_times)
        avg_ms = (t_mean / size) * 1000.0
        avg_ms_std = (t_std / size) * 1000.0
        thr_mean = statistics.mean(run_throughputs)
        thr_std = statistics.stdev(run_throughputs)
        tm_mb = peak_bytes / (1024 * 1024)
        rss_max = max(rss_samples)

        stat_entry = {
            "size": size,
            "warmup_s": round(warmup_s, 4),
            "runs_s": [round(x, 4) for x in run_times],
            "time_mean_s": round(t_mean, 4),
            "time_std_s": round(t_std, 4),
            "avg_ms_mean": round(avg_ms, 4),
            "avg_ms_std": round(avg_ms_std, 4),
            "throughput_mean": round(thr_mean, 1),
            "throughput_std": round(thr_std, 1),
            "tracemalloc_mb": round(tm_mb, 2),
            "rss_max_mb": round(rss_max, 2),
        }
        batch_stats.append(stat_entry)

        log(
            f"  Paczka {size:>7} | warm-up: {warmup_s:6.3f} s | "
            f"sr. czas: {t_mean:6.3f} +/- {t_std:5.3f} s | "
            f"haslo: {avg_ms:.3f} +/- {avg_ms_std:.3f} ms | "
            f"przep.: {thr_mean:6.0f} +/- {thr_std:4.0f} h/s | "
            f"tracemalloc: {tm_mb:6.2f} MB | max RSS: {rss_max:6.2f} MB"
        )

    engine.close()
    del passwords_100k
    gc.collect()

    # 4. Wariant naiwny (Python set w RAM, n=3)
    log(f"\n[4/4] Wariant naiwny (Python set w RAM dla rockyou.txt, n={NAIVE_REPEATS})...")
    naive_times: List[float] = []
    naive_rss: List[float] = []
    for _ in range(NAIVE_REPEATS):
        gc.collect()
        t0 = time.perf_counter()
        s_tmp = set()
        with ROCKYOU_PATH.open("r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                w = line.strip().lower()
                if w:
                    s_tmp.add(w)
        naive_times.append(time.perf_counter() - t0)
        naive_rss.append(get_rss_mb())
        del s_tmp
        gc.collect()

    naive_init_mean = statistics.mean(naive_times)
    naive_init_std = statistics.stdev(naive_times)
    naive_rss_mean = statistics.mean(naive_rss)
    log(
        f"  Czas inicjalizacji (set): {naive_init_mean:.2f} +/- {naive_init_std:.2f} s | "
        f"Szczytowy RSS: {naive_rss_mean:.2f} MB"
    )

    # Generowanie wykresów PNG (300 DPI)
    generate_charts(batch_stats, sqlite_init_mean, sqlite_base_rss, naive_init_mean, naive_rss_mean)

    summary_payload = {
        "repeats": REPEATS,
        "sqlite_init_mean_s": round(sqlite_init_mean, 5),
        "sqlite_init_std_s": round(sqlite_init_std, 5),
        "sqlite_base_rss_mb": round(sqlite_base_rss, 2),
        "fresh_10k_runs_s": [round(x, 4) for x in fresh_times],
        "batch_stats": batch_stats,
        "naive_set_init_mean_s": round(naive_init_mean, 3),
        "naive_set_init_std_s": round(naive_init_std, 3),
        "naive_set_rss_mean_mb": round(naive_rss_mean, 2),
    }
    (EVIDENCE_DIR / "perf_stats_n5.json").write_text(
        json.dumps(summary_payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (EVIDENCE_DIR / "perf_stats_n5.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")

    log("\nZapisano czyste artefakty i wykresy 300 DPI w katalogu evidence/.")


if __name__ == "__main__":
    main()