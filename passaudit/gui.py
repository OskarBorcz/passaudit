"""Nowoczesny interfejs graficzny (Desktop GUI) narzędzia PassAudit."""

from __future__ import annotations

import ctypes
import secrets
import string
import sys
import threading
import time
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Dict, List, Optional

from . import __version__
from .config import load_policy, save_policy
from .dictionary import build_wordlist_db, get_db_stats
from .engine import AuditEngine, STRENGTH_CLASSES
from .models import AuditPolicy, AuditResult, BatchSummary, PenaltyConfig
from .reporting import export_csv, export_html, export_json

# --- Motywy kolorystyczne (Ciemny domyślny + Jasny do zrzutów w pracy) ---
THEMES: Dict[str, Dict[str, str]] = {
    "dark": {
        "bg": "#0b1120",
        "sidebar": "#0f172a",
        "card": "#162033",
        "card_alt": "#1e293b",
        "border": "#26354d",
        "text": "#f1f5f9",
        "muted": "#94a3b8",
        "accent": "#38bdf8",
        "accent_btn": "#2563eb",
        "accent_hover": "#1d4ed8",
        "input_bg": "#0f172a",
        "chip_bg": "#1e293b",
        "chip_hover": "#334155",
        "nav_active": "#1e3a5f",
        "ok": "#10b981",
        "ok_bg": "#064e3b",
        "err": "#ef4444",
        "err_bg": "#450a0a",
        "warn": "#f59e0b",
        "warn_bg": "#451a03",
        "info": "#38bdf8",
        "track": "#26354d",
        "tree_sel": "#1d4ed8",
    },
    "light": {
        "bg": "#f1f5f9",
        "sidebar": "#0f172a",
        "card": "#ffffff",
        "card_alt": "#f8fafc",
        "border": "#cbd5e1",
        "text": "#0f172a",
        "muted": "#475569",
        "accent": "#2563eb",
        "accent_btn": "#2563eb",
        "accent_hover": "#1d4ed8",
        "input_bg": "#ffffff",
        "chip_bg": "#e2e8f0",
        "chip_hover": "#cbd5e1",
        "nav_active": "#1e3a5f",
        "ok": "#059669",
        "ok_bg": "#d1fae5",
        "err": "#dc2626",
        "err_bg": "#fee2e2",
        "warn": "#d97706",
        "warn_bg": "#fef3c7",
        "info": "#0284c7",
        "track": "#e2e8f0",
        "tree_sel": "#2563eb",
    },
}

CLASS_HEX = {
    "Bardzo słabe": "#ef4444",
    "Słabe": "#f97316",
    "Średnie": "#eab308",
    "Silne": "#22c55e",
    "Bardzo silne": "#10b981",
}

THESIS_EXAMPLES = [
    "Lato2026!",
    "Krakow1995!",
    "P0l$k@2025!",
    "1qaz@WSX3edc",
    "zielony-rower-chmura",
    "mX9#vL2!pQ7$zR4@",
]


def _enable_high_dpi() -> None:
    """Włącza ostre skalowanie High-DPI na Windows 10/11."""
    if sys.platform == "win32":
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass


def _app_base_dir() -> Path:
    """Katalog uruchomieniowy (obok .exe lub w katalogu projektu)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def _resource_path(rel_path: str) -> Path:
    """Szuka zasobu obok aplikacji, a następnie wewnątrz paczki PyInstaller (_MEIPASS)."""
    local = _app_base_dir() / rel_path
    if local.exists():
        return local
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        bundled = Path(sys._MEIPASS) / rel_path
        if bundled.exists():
            return bundled
    return local


def _generate_strong_password(length: int = 18) -> str:
    """Generuje kryptograficznie losowe hasło spełniające wszystkie klasy znaków."""
    specials = "!@#$%^&*-_+=?"
    required = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice(specials),
    ]
    pool = string.ascii_letters + string.digits + specials
    rest = [secrets.choice(pool) for _ in range(max(0, length - len(required)))]
    chars = required + rest
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


class PassAuditApp(tk.Tk):
    """Główne okno aplikacji desktopowej PassAudit."""

    def __init__(self) -> None:
        super().__init__()
        self.title(f"PassAudit v{__version__} — Audyt Siły Haseł Użytkowników")
        self.geometry("1160x760")
        self.minsize(980, 660)

        # Stan aplikacji
        self.theme_name = "dark"
        self.colors = THEMES[self.theme_name]
        self.base_dir = _app_base_dir()
        self.policy_path = _resource_path("policy.yaml")
        self.db_path: Optional[Path] = _resource_path("passaudit.db")
        if self.db_path is not None and not self.db_path.exists():
            # Jeśli baza nie istnieje obok pliku, sprawdź bieżący katalog
            cwd_db = Path.cwd() / "passaudit.db"
            self.db_path = cwd_db if cwd_db.exists() else None

        self.policy: AuditPolicy = load_policy(self.policy_path)
        self.engine = AuditEngine(policy=self.policy, db_path=self.db_path)

        # Ostatnie wyniki wsadowe
        self.batch_results: List[AuditResult] = []
        self.batch_summary: Optional[BatchSummary] = None
        self.batch_file_var = tk.StringVar(value=str(_resource_path("data/sample_batch.txt")))
        self.build_source_files: List[Path] = []
        self.active_tab = "single"
        self._last_single_result: Optional[AuditResult] = None

        # Ikona okna
        self._apply_window_icon()

        # Konfiguracja stylów ttk i budowa interfejsu
        self.style = ttk.Style(self)
        try:
            self.style.theme_use("clam")
        except tk.TclError:
            pass

        self._build_layout()
        self._apply_theme()
        self._show_tab("single")
        self._refresh_db_status()

        # Wstępny pokaz na przykładzie z pracy
        self.pw_var.set("Lato2026!")
        self._run_single_audit()

        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _apply_window_icon(self) -> None:
        ico = _resource_path("assets/passaudit.ico")
        png = _resource_path("assets/passaudit.png")
        try:
            if sys.platform == "win32" and ico.exists():
                self.iconbitmap(default=str(ico))
            elif png.exists():
                self._icon_img = tk.PhotoImage(file=str(png))
                self.iconphoto(True, self._icon_img)
        except Exception:
            pass

    def _on_close(self) -> None:
        try:
            self.engine.close()
        except Exception:
            pass
        self.destroy()

    def _reload_engine(self) -> None:
        try:
            self.engine.close()
        except Exception:
            pass
        db = self.db_path if (self.db_path and self.db_path.exists()) else None
        self.engine = AuditEngine(policy=self.policy, db_path=db)
        self._refresh_db_status()
        if self.pw_var.get():
            self._run_single_audit()

    # =========================================================================
    # UKŁAD GŁÓWNY (SIDEBAR + ZAWARTOŚĆ)
    # =========================================================================

    def _build_layout(self) -> None:
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # --- Lewy pasek nawigacyjny ---
        self.sidebar = tk.Frame(self, width=235)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_propagate(False)

        # Nagłówek z wektorową tarczą
        brand_frame = tk.Frame(self.sidebar, bg="#0f172a")
        brand_frame.pack(fill="x", padx=18, pady=(22, 18))

        logo_cv = tk.Canvas(brand_frame, width=42, height=42, bg="#0f172a", highlightthickness=0)
        logo_cv.pack(side="left")
        logo_cv.create_polygon(
            21, 3, 37, 10, 35, 27, 21, 39, 7, 27, 5, 10,
            fill="#1e3a8a", outline="#38bdf8", width=2,
        )
        logo_cv.create_rectangle(14, 18, 28, 30, fill="#10b981", outline="")
        logo_cv.create_arc(16, 11, 26, 23, start=0, extent=180, style="arc", outline="#e2e8f0", width=2)

        brand_txt = tk.Frame(brand_frame, bg="#0f172a")
        brand_txt.pack(side="left", padx=(10, 0))
        tk.Label(
            brand_txt, text="PassAudit", fg="#f8fafc", bg="#0f172a",
            font=("Segoe UI", 15, "bold"),
        ).pack(anchor="w")
        tk.Label(
            brand_txt, text=f"Desktop v{__version__}", fg="#38bdf8", bg="#0f172a",
            font=("Segoe UI", 9),
        ).pack(anchor="w")

        tk.Frame(self.sidebar, height=1, bg="#1e293b").pack(fill="x", padx=16, pady=(0, 14))

        # Przyciski nawigacji
        self.nav_buttons: Dict[str, tk.Button] = {}
        nav_items = [
            ("single", "  🔐  Audyt hasła"),
            ("batch", "  📊  Audyt wsadowy"),
            ("database", "  🗄️  Baza słownikowa"),
            ("policy", "  ⚙️  Polityka (YAML)"),
        ]
        for key, label in nav_items:
            btn = tk.Button(
                self.sidebar,
                text=label,
                anchor="w",
                relief="flat",
                bd=0,
                padx=14,
                pady=11,
                cursor="hand2",
                font=("Segoe UI", 10, "bold"),
                command=lambda k=key: self._show_tab(k),
            )
            btn.pack(fill="x", padx=12, pady=3)
            self.nav_buttons[key] = btn

        # Karta statusu bazy na dole sidebaru
        bottom_box = tk.Frame(self.sidebar, bg="#0f172a")
        bottom_box.pack(side="bottom", fill="x", padx=14, pady=16)

        self.db_badge = tk.Frame(bottom_box, bg="#162033", padx=12, pady=10, highlightthickness=1, highlightbackground="#26354d")
        self.db_badge.pack(fill="x", pady=(0, 12))
        tk.Label(
            self.db_badge, text="BAZA SŁOWNIKOWA SQLITE", fg="#94a3b8", bg="#162033",
            font=("Segoe UI", 8, "bold"),
        ).pack(anchor="w")
        self.sidebar_db_label = tk.Label(
            self.db_badge, text="Sprawdzanie...", fg="#10b981", bg="#162033",
            font=("Segoe UI", 9, "bold"), justify="left",
        )
        self.sidebar_db_label.pack(anchor="w", pady=(3, 0))
        self.sidebar_db_sub = tk.Label(
            self.db_badge, text="", fg="#94a3b8", bg="#162033",
            font=("Segoe UI", 8), justify="left",
        )
        self.sidebar_db_sub.pack(anchor="w")

        self.theme_btn = tk.Button(
            bottom_box,
            text="☀️  Motyw jasny (do druku)",
            relief="flat",
            bd=0,
            bg="#1e293b",
            fg="#e2e8f0",
            activebackground="#334155",
            activeforeground="#ffffff",
            pady=8,
            cursor="hand2",
            font=("Segoe UI", 9, "bold"),
            command=self._toggle_theme,
        )
        self.theme_btn.pack(fill="x")

        # --- Główny obszar zawartości ---
        self.main_area = tk.Frame(self)
        self.main_area.grid(row=0, column=1, sticky="nsew")
        self.main_area.grid_rowconfigure(0, weight=1)
        self.main_area.grid_columnconfigure(0, weight=1)

        self.tabs: Dict[str, tk.Frame] = {}
        self._build_single_tab()
        self._build_batch_tab()
        self._build_database_tab()
        self._build_policy_tab()

    def _show_tab(self, name: str) -> None:
        self.active_tab = name
        for key, frame in self.tabs.items():
            if key == name:
                frame.tkraise()
        self._update_nav_styles()

    def _update_nav_styles(self) -> None:
        for key, btn in self.nav_buttons.items():
            if key == self.active_tab:
                btn.configure(bg="#1e3a5f", fg="#38bdf8", activebackground="#1e3a5f", activeforeground="#38bdf8")
            else:
                btn.configure(bg="#0f172a", fg="#cbd5e1", activebackground="#1e293b", activeforeground="#f8fafc")

    def _toggle_theme(self) -> None:
        self.theme_name = "light" if self.theme_name == "dark" else "dark"
        self.colors = THEMES[self.theme_name]
        self.theme_btn.configure(
            text="🌙  Motyw ciemny" if self.theme_name == "light" else "☀️  Motyw jasny (do druku)"
        )
        self._apply_theme()
        if self._last_single_result is not None:
            self._render_single_result(self._last_single_result)
        if self.batch_summary is not None:
            self._draw_batch_chart(self.batch_summary)

    # =========================================================================
    # ZAKŁADKA 1: AUDYT POJEDYNCZEGO HASŁA
    # =========================================================================

    def _build_single_tab(self) -> None:
        tab = tk.Frame(self.main_area)
        tab.grid(row=0, column=0, sticky="nsew")
        self.tabs["single"] = tab

        container = tk.Frame(tab)
        container.pack(fill="both", expand=True, padx=26, pady=20)
        self.single_container = container

        # Tytuł strony
        self.single_title = tk.Label(container, text="Audyt pojedynczego hasła", font=("Segoe UI", 18, "bold"))
        self.single_title.pack(anchor="w")
        self.single_subtitle = tk.Label(
            container,
            text="Analiza wielokryterialna: reguły złożoności, entropia Shannona, graf QWERTY oraz baza słownikowa SQLite (tryb offline).",
            font=("Segoe UI", 9),
        )
        self.single_subtitle.pack(anchor="w", pady=(2, 14))

        # Karta wprowadzania hasła
        self.input_card = tk.Frame(container, padx=18, pady=16, highlightthickness=1)
        self.input_card.pack(fill="x", pady=(0, 14))

        top_row = tk.Frame(self.input_card)
        top_row.pack(fill="x")

        self.pw_var = tk.StringVar()
        self.show_pw_var = tk.BooleanVar(value=True)
        self.live_audit_var = tk.BooleanVar(value=True)

        self.pw_entry = tk.Entry(
            top_row,
            textvariable=self.pw_var,
            font=("Consolas", 14, "bold"),
            relief="flat",
            bd=8,
        )
        self.pw_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.pw_entry.bind("<Return>", lambda _e: self._run_single_audit())
        self.pw_var.trace_add("write", self._on_pw_change)

        self.eye_btn = tk.Button(
            top_row, text="👁 Ukryj", relief="flat", bd=0, padx=12, pady=8,
            cursor="hand2", font=("Segoe UI", 9, "bold"), command=self._toggle_pw_visibility,
        )
        self.eye_btn.pack(side="left", padx=(0, 6))

        self.check_btn = tk.Button(
            top_row, text="Sprawdź siłę", relief="flat", bd=0, padx=16, pady=8,
            cursor="hand2", font=("Segoe UI", 10, "bold"), command=self._run_single_audit,
        )
        self.check_btn.pack(side="left", padx=(0, 6))

        self.gen_btn = tk.Button(
            top_row, text="⚡ Generuj silne", relief="flat", bd=0, padx=12, pady=8,
            cursor="hand2", font=("Segoe UI", 9, "bold"), command=self._on_generate_password,
        )
        self.gen_btn.pack(side="left")

        # Pasek przykładów + opcja live
        chips_row = tk.Frame(self.input_card)
        chips_row.pack(fill="x", pady=(10, 0))
        self.chips_label = tk.Label(chips_row, text="Przykłady z pracy:", font=("Segoe UI", 8, "bold"))
        self.chips_label.pack(side="left", padx=(0, 8))

        self.chip_buttons: List[tk.Button] = []
        for ex in THESIS_EXAMPLES:
            b = tk.Button(
                chips_row, text=ex, relief="flat", bd=0, padx=8, pady=3,
                cursor="hand2", font=("Consolas", 8),
                command=lambda p=ex: self._fill_example(p),
            )
            b.pack(side="left", padx=3)
            self.chip_buttons.append(b)

        self.live_chk = tk.Checkbutton(
            chips_row, text="Na żywo", variable=self.live_audit_var,
            font=("Segoe UI", 8), bd=0, highlightthickness=0,
        )
        self.live_chk.pack(side="right")

        # Karta główna wyniku (Score + Pasek + Metryki)
        self.score_card = tk.Frame(container, padx=20, pady=16, highlightthickness=1)
        self.score_card.pack(fill="x", pady=(0, 14))

        score_head = tk.Frame(self.score_card)
        score_head.pack(fill="x")

        self.score_num_lbl = tk.Label(score_head, text="0 / 100 pkt", font=("Segoe UI", 24, "bold"))
        self.score_num_lbl.pack(side="left")

        self.score_badge_lbl = tk.Label(
            score_head, text="OCZEKIWANIE", font=("Segoe UI", 10, "bold"),
            padx=12, pady=4,
        )
        self.score_badge_lbl.pack(side="left", padx=(14, 0))

        self.score_meta_lbl = tk.Label(score_head, text="", font=("Segoe UI", 9))
        self.score_meta_lbl.pack(side="right")

        # Pasek siły na Canvas
        self.meter_canvas = tk.Canvas(self.score_card, height=16, highlightthickness=0)
        self.meter_canvas.pack(fill="x", pady=(12, 14))
        self.meter_canvas.bind("<Configure>", lambda _e: self._redraw_meter())

        # 5 pigułek kompozycji i słownika
        self.pills_row = tk.Frame(self.score_card)
        self.pills_row.pack(fill="x")
        self.pills: Dict[str, tk.Label] = {}
        for key, caption in [
            ("lower", "Małe litery (a-z)"),
            ("upper", "Wielkie litery (A-Z)"),
            ("digit", "Cyfry (0-9)"),
            ("special", "Znaki specjalne"),
            ("dict", "Słownik: Brak"),
        ]:
            lbl = tk.Label(
                self.pills_row, text=caption, font=("Segoe UI", 9, "bold"),
                padx=10, pady=6,
            )
            lbl.pack(side="left", padx=(0, 8), fill="x", expand=(key == "dict"))
            self.pills[key] = lbl

        # Dolne dwie karty: Podatności oraz Rekomendacje
        bottom_split = tk.Frame(container)
        bottom_split.pack(fill="both", expand=True)
        bottom_split.grid_columnconfigure(0, weight=1)
        bottom_split.grid_columnconfigure(1, weight=1)
        bottom_split.grid_rowconfigure(0, weight=1)
        self.single_bottom_split = bottom_split

        self.weak_card = tk.Frame(bottom_split, padx=16, pady=14, highlightthickness=1)
        self.weak_card.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        self.weak_title = tk.Label(self.weak_card, text="Wykryte podatności", font=("Segoe UI", 11, "bold"))
        self.weak_title.pack(anchor="w", pady=(0, 8))
        self.weak_text = tk.Text(
            self.weak_card, wrap="word", relief="flat", bd=0,
            font=("Segoe UI", 10), state="disabled", height=8,
        )
        self.weak_text.pack(fill="both", expand=True)

        self.rec_card = tk.Frame(bottom_split, padx=16, pady=14, highlightthickness=1)
        self.rec_card.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        self.rec_title = tk.Label(self.rec_card, text="Rekomendacje (NIST SP 800-63B)", font=("Segoe UI", 11, "bold"))
        self.rec_title.pack(anchor="w", pady=(0, 8))
        self.rec_text = tk.Text(
            self.rec_card, wrap="word", relief="flat", bd=0,
            font=("Segoe UI", 10), state="disabled", height=8,
        )
        self.rec_text.pack(fill="both", expand=True)

    def _toggle_pw_visibility(self) -> None:
        showing = not self.show_pw_var.get()
        self.show_pw_var.set(showing)
        self.pw_entry.configure(show="" if showing else "•")
        self.eye_btn.configure(text="👁 Ukryj" if showing else "👁 Pokaż")

    def _fill_example(self, pw: str) -> None:
        self.pw_var.set(pw)
        if not self.live_audit_var.get():
            self._run_single_audit()

    def _on_generate_password(self) -> None:
        self.pw_var.set(_generate_strong_password(18))
        self._run_single_audit()

    def _on_pw_change(self, *_args) -> None:
        if self.live_audit_var.get():
            self._run_single_audit()

    def _run_single_audit(self) -> None:
        pw = self.pw_var.get()
        if not pw:
            self._last_single_result = None
            self.score_num_lbl.configure(text="— / 100 pkt", fg=self.colors["muted"])
            self.score_badge_lbl.configure(text="WPROWADŹ HASŁO", bg=self.colors["card_alt"], fg=self.colors["muted"])
            self.score_meta_lbl.configure(text="")
            self._redraw_meter(0, self.colors["track"])
            self._set_readonly_text(self.weak_text, "Wpisz hasło powyżej lub kliknij jeden z przykładów.")
            self._set_readonly_text(self.rec_text, "Rekomendacje pojawią się po uruchomieniu analizy.")
            return

        res = self.engine.audit_password(pw, include_raw=False)
        self._last_single_result = res
        self._render_single_result(res)

    def _render_single_result(self, res: AuditResult) -> None:
        c = self.colors
        cls_color = CLASS_HEX.get(res.strength_class, c["accent"])
        self.score_num_lbl.configure(text=f"{res.score} / 100 pkt", fg=cls_color)
        self.score_badge_lbl.configure(
            text=res.strength_class.upper(),
            bg=cls_color,
            fg="#ffffff",
        )
        self.score_meta_lbl.configure(
            text=(
                f"Długość: {res.complexity.length} zn.   |   "
                f"Entropia: {res.complexity.entropy_bits:.2f} bitów (N={res.complexity.alphabet_size})   |   "
                f"Czas: {res.analysis_time_ms:.2f} ms"
            ),
            fg=c["muted"],
        )
        self._redraw_meter(res.score, cls_color)

        # Pigułki klas
        flags = [
            ("lower", "✓ Małe (a-z)", "✗ Małe (a-z)", res.complexity.has_lowercase),
            ("upper", "✓ Wielkie (A-Z)", "✗ Wielkie (A-Z)", res.complexity.has_uppercase),
            ("digit", "✓ Cyfry (0-9)", "✗ Cyfry (0-9)", res.complexity.has_digits),
            ("special", "✓ Specjalne", "✗ Specjalne", res.complexity.has_special),
        ]
        for key, yes_txt, no_txt, present in flags:
            self.pills[key].configure(
                text=yes_txt if present else no_txt,
                bg=c["ok_bg"] if present else c["card_alt"],
                fg=c["ok"] if present else c["muted"],
            )

        # Pigułka słownika
        mt = res.dictionary.match_type
        if mt == "none":
            if res.dictionary.is_passphrase:
                self.pills["dict"].configure(text="✓ Fraza hasłowa (Passphrase)", bg=c["ok_bg"], fg=c["ok"])
            else:
                self.pills["dict"].configure(text="✓ Słownik: Brak trafień", bg=c["ok_bg"], fg=c["ok"])
        elif mt == "exact":
            self.pills["dict"].configure(
                text=f"✗ DOKŁADNE W BAZIE: {res.dictionary.matched_term}", bg=c["err_bg"], fg=c["err"],
            )
        elif mt == "mutated":
            self.pills["dict"].configure(
                text=f"✗ MUTACJA SŁOWA: {res.dictionary.matched_term}", bg=c["err_bg"], fg=c["err"],
            )
        else:
            self.pills["dict"].configure(
                text=f"! PODCIĄG SŁOWNIKOWY: {res.dictionary.matched_term}", bg=c["warn_bg"], fg=c["warn"],
            )

        if res.weaknesses:
            self._set_readonly_text(self.weak_text, "\n\n".join(f"•  {w}" for w in res.weaknesses))
        else:
            self._set_readonly_text(self.weak_text, "✓  Nie wykryto znanych podatności słownikowych ani heurystycznych.")

        self._set_readonly_text(self.rec_text, "\n\n".join(f"•  {r}" for r in res.recommendations))

    def _redraw_meter(self, score: Optional[int] = None, bar_color: Optional[str] = None) -> None:
        cv = self.meter_canvas
        cv.delete("all")
        w = max(cv.winfo_width(), 200)
        h = max(cv.winfo_height(), 14)
        c = self.colors
        cv.configure(bg=c["card"])
        cv.create_rectangle(0, 2, w, h - 2, fill=c["track"], outline="")

        if score is None and self._last_single_result is not None:
            score = self._last_single_result.score
            bar_color = CLASS_HEX.get(self._last_single_result.strength_class, c["accent"])
        if score and score > 0:
            fill_w = max(8, int(w * (score / 100.0)))
            cv.create_rectangle(0, 2, fill_w, h - 2, fill=bar_color or c["accent"], outline="")

    @staticmethod
    def _set_readonly_text(widget: tk.Text, content: str) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", content)
        widget.configure(state="disabled")

    # =========================================================================
    # ZAKŁADKA 2: AUDYT WSADOWY (BATCH)
    # =========================================================================

    def _build_batch_tab(self) -> None:
        tab = tk.Frame(self.main_area)
        tab.grid(row=0, column=0, sticky="nsew")
        self.tabs["batch"] = tab

        container = tk.Frame(tab)
        container.pack(fill="both", expand=True, padx=26, pady=20)
        self.batch_container = container

        self.batch_title = tk.Label(container, text="Audyt wsadowy (Batch)", font=("Segoe UI", 18, "bold"))
        self.batch_title.pack(anchor="w")
        self.batch_subtitle = tk.Label(
            container,
            text="Masowa analiza plików z hasłami, wyznaczanie luki klasycznych reguł złożoności oraz eksport raportów HTML / JSON / CSV.",
            font=("Segoe UI", 9),
        )
        self.batch_subtitle.pack(anchor="w", pady=(2, 12))

        # Pasek wyboru pliku
        self.batch_ctrl_card = tk.Frame(container, padx=14, pady=12, highlightthickness=1)
        self.batch_ctrl_card.pack(fill="x", pady=(0, 12))

        row1 = tk.Frame(self.batch_ctrl_card)
        row1.pack(fill="x")
        self.batch_path_entry = tk.Entry(row1, textvariable=self.batch_file_var, font=("Consolas", 10), relief="flat", bd=6)
        self.batch_path_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))

        self.batch_browse_btn = tk.Button(
            row1, text="📂 Wybierz plik...", relief="flat", bd=0, padx=12, pady=6,
            cursor="hand2", font=("Segoe UI", 9, "bold"), command=self._browse_batch_file,
        )
        self.batch_browse_btn.pack(side="left", padx=(0, 6))

        self.batch_run_btn = tk.Button(
            row1, text="▶ Uruchom audyt", relief="flat", bd=0, padx=16, pady=6,
            cursor="hand2", font=("Segoe UI", 10, "bold"), command=self._start_batch_thread,
        )
        self.batch_run_btn.pack(side="left")

        row2 = tk.Frame(self.batch_ctrl_card)
        row2.pack(fill="x", pady=(8, 0))
        self.batch_progress = ttk.Progressbar(row2, mode="determinate")
        self.batch_progress.pack(side="left", fill="x", expand=True, padx=(0, 12))
        self.batch_status_lbl = tk.Label(row2, text="Gotowy do analizy", font=("Segoe UI", 8))
        self.batch_status_lbl.pack(side="right")

        # 4 karty KPI
        self.kpi_row = tk.Frame(container)
        self.kpi_row.pack(fill="x", pady=(0, 12))
        self.kpi_cards: List[tk.Frame] = []
        self.kpi_vals: Dict[str, tk.Label] = {}
        self.kpi_subs: Dict[str, tk.Label] = {}
        kpi_defs = [
            ("total", "PRZEBADANE HASŁA", "—", "Czas analizy: —"),
            ("avg", "ŚREDNIA OCENA", "—", "Śr. długość / entropia: —"),
            ("gap", "LUKA REGUŁ ZŁOŻONOŚCI", "—", "8+ zn. i 4 klasy ocenione jako słabe"),
            ("speed", "PRZEPUSTOWOŚĆ", "—", "Śr. czas na hasło: —"),
        ]
        for idx, (key, title, val, sub) in enumerate(kpi_defs):
            card = tk.Frame(self.kpi_row, padx=14, pady=10, highlightthickness=1)
            card.pack(side="left", fill="x", expand=True, padx=(0 if idx == 0 else 8, 0))
            tk.Label(card, text=title, font=("Segoe UI", 8, "bold"), name="kpi_t").pack(anchor="w")
            v_lbl = tk.Label(card, text=val, font=("Segoe UI", 17, "bold"))
            v_lbl.pack(anchor="w", pady=(2, 0))
            s_lbl = tk.Label(card, text=sub, font=("Segoe UI", 8))
            s_lbl.pack(anchor="w")
            self.kpi_cards.append(card)
            self.kpi_vals[key] = v_lbl
            self.kpi_subs[key] = s_lbl

        # Wykres rozkładu klas na Canvas
        self.chart_card = tk.Frame(container, padx=14, pady=10, highlightthickness=1)
        self.chart_card.pack(fill="x", pady=(0, 12))
        self.chart_title = tk.Label(self.chart_card, text="Rozkład klas bezpieczeństwa", font=("Segoe UI", 10, "bold"))
        self.chart_title.pack(anchor="w", pady=(0, 6))
        self.batch_chart = tk.Canvas(self.chart_card, height=130, highlightthickness=0)
        self.batch_chart.pack(fill="x")
        self.batch_chart.bind("<Configure>", lambda _e: self.batch_summary and self._draw_batch_chart(self.batch_summary))

        # Tabela wyników + pasek eksportu
        table_card = tk.Frame(container, padx=10, pady=10, highlightthickness=1)
        table_card.pack(fill="both", expand=True)
        self.batch_table_card = table_card

        exp_row = tk.Frame(table_card)
        exp_row.pack(fill="x", pady=(0, 8))
        self.batch_table_lbl = tk.Label(exp_row, text="Wyniki szczegółowe (zanonimizowane)", font=("Segoe UI", 10, "bold"))
        self.batch_table_lbl.pack(side="left")

        self.export_html_btn = tk.Button(
            exp_row, text="🌐 Raport HTML (otwórz)", relief="flat", bd=0, padx=12, pady=5,
            cursor="hand2", font=("Segoe UI", 9, "bold"), command=self._export_batch_html,
        )
        self.export_html_btn.pack(side="right", padx=(6, 0))
        self.export_csv_btn = tk.Button(
            exp_row, text="📄 CSV", relief="flat", bd=0, padx=10, pady=5,
            cursor="hand2", font=("Segoe UI", 9, "bold"), command=self._export_batch_csv,
        )
        self.export_csv_btn.pack(side="right", padx=(6, 0))
        self.export_json_btn = tk.Button(
            exp_row, text="{ } JSON", relief="flat", bd=0, padx=10, pady=5,
            cursor="hand2", font=("Segoe UI", 9, "bold"), command=self._export_batch_json,
        )
        self.export_json_btn.pack(side="right")

        tree_wrap = tk.Frame(table_card)
        tree_wrap.pack(fill="both", expand=True)

        cols = ("pw", "len", "ent", "score", "cls", "dict", "weak")
        self.batch_tree = ttk.Treeview(tree_wrap, columns=cols, show="headings", height=8)
        headers = [
            ("pw", "Hasło (maskowane)", 150),
            ("len", "Dł.", 45),
            ("ent", "Entropia [b]", 85),
            ("score", "Ocena", 60),
            ("cls", "Klasa", 110),
            ("dict", "Słownik", 95),
            ("weak", "Wykryte podatności", 320),
        ]
        for col_id, col_text, width in headers:
            self.batch_tree.heading(col_id, text=col_text)
            self.batch_tree.column(col_id, width=width, anchor="center" if col_id in ("len", "ent", "score") else "w")

        vsb = ttk.Scrollbar(tree_wrap, orient="vertical", command=self.batch_tree.yview)
        self.batch_tree.configure(yscrollcommand=vsb.set)
        self.batch_tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

    def _browse_batch_file(self) -> None:
        path = filedialog.askopenfilename(
            title="Wybierz plik tekstowy z listą haseł",
            filetypes=[("Pliki tekstowe", "*.txt"), ("Wszystkie pliki", "*.*")],
        )
        if path:
            self.batch_file_var.set(path)

    def _start_batch_thread(self) -> None:
        p = Path(self.batch_file_var.get().strip())
        if not p.exists():
            messagebox.showerror("Błąd pliku", f"Nie znaleziono pliku:\n{p}")
            return
        self.batch_run_btn.configure(state="disabled", text="Analizowanie...")
        self.batch_progress["value"] = 0
        self.batch_status_lbl.configure(text="Wczytywanie pliku...")
        threading.Thread(target=self._run_batch_worker, args=(p,), daemon=True).start()

    def _run_batch_worker(self, input_path: Path) -> None:
        try:
            with input_path.open("r", encoding="utf-8", errors="replace") as fh:
                passwords = [line.rstrip("\r\n") for line in fh if line.strip()]
            total = len(passwords)
            if total == 0:
                self.after(0, lambda: messagebox.showwarning("Pusty plik", "Wybrany plik nie zawiera żadnych haseł."))
                return

            # Osobne połączenie SQLite w wątku roboczym (wymóg bezpieczeństwa wątkowego sqlite3)
            db = self.db_path if (self.db_path and self.db_path.exists()) else None
            step = max(1, total // 100)

            def on_prog(done: int) -> None:
                if done % step == 0 or done == total:
                    pct = (done / total) * 100.0
                    self.after(0, lambda p=pct, d=done, t=total: self._update_batch_progress(p, d, t))

            with AuditEngine(policy=self.policy, db_path=db) as worker_engine:
                results, summary = worker_engine.audit_batch(passwords, progress_callback=on_prog)

            self.after(0, lambda: self._finish_batch(results, summary))
        except Exception as exc:
            self.after(0, lambda e=exc: messagebox.showerror("Błąd audytu wsadowego", str(e)))
        finally:
            self.after(0, lambda: self.batch_run_btn.configure(state="normal", text="▶ Uruchom audyt"))

    def _update_batch_progress(self, pct: float, done: int, total: int) -> None:
        self.batch_progress["value"] = pct
        self.batch_status_lbl.configure(text=f"Przetworzono {done:,} / {total:,}".replace(",", " "))

    def _finish_batch(self, results: List[AuditResult], summary: BatchSummary) -> None:
        self.batch_results = results
        self.batch_summary = summary
        self.batch_progress["value"] = 100
        self.batch_status_lbl.configure(
            text=f"Zakończono w {summary.elapsed_seconds:.2f} s ({summary.throughput_per_sec:,.0f} haseł/s)".replace(",", " ")
        )

        # Aktualizacja KPI
        self.kpi_vals["total"].configure(text=f"{summary.total_passwords:,}".replace(",", " "))
        self.kpi_subs["total"].configure(text=f"Czas całkowity: {summary.elapsed_seconds:.2f} s")

        self.kpi_vals["avg"].configure(text=f"{summary.avg_score:.1f} / 100")
        self.kpi_subs["avg"].configure(text=f"Śr. dł.: {summary.avg_length:.1f} zn. | H: {summary.avg_entropy:.1f} b")

        self.kpi_vals["gap"].configure(text=f"{summary.classic_policy_weak_ratio:.1f}%", fg="#ef4444")
        self.kpi_subs["gap"].configure(
            text=f"{summary.classic_policy_but_weak} z {summary.classic_policy_passed} spełniających 8+ zn. i 4 klasy"
        )

        self.kpi_vals["speed"].configure(text=f"{summary.throughput_per_sec:,.0f} /s".replace(",", " "))
        self.kpi_subs["speed"].configure(text=f"Śr. czas: {summary.avg_time_ms:.3f} ms / hasło")

        self._draw_batch_chart(summary)

        # Tabela (maks. 500 pierwszych wierszy w widoku GUI dla płynności; eksport zapisuje WSZYSTKIE)
        for item in self.batch_tree.get_children():
            self.batch_tree.delete(item)
        dict_map = {"none": "Brak", "exact": "Dokładne", "mutated": "Mutacja", "substring": "Podciąg"}
        limit = min(500, len(results))
        for r in results[:limit]:
            self.batch_tree.insert(
                "",
                "end",
                values=(
                    r.masked_password,
                    r.complexity.length,
                    f"{r.complexity.entropy_bits:.2f}",
                    f"{r.score}",
                    r.strength_class,
                    dict_map.get(r.dictionary.match_type, r.dictionary.match_type),
                    "; ".join(r.weaknesses) if r.weaknesses else "Brak",
                ),
            )
        suffix = f" (podgląd {limit} z {len(results)})" if len(results) > limit else f" ({len(results)} rekordów)"
        self.batch_table_lbl.configure(text=f"Wyniki szczegółowe — zanonimizowane{suffix}")

    def _draw_batch_chart(self, summary: BatchSummary) -> None:
        cv = self.batch_chart
        cv.delete("all")
        c = self.colors
        cv.configure(bg=c["card"])
        w = max(cv.winfo_width(), 400)
        label_w = 115
        right_w = 125
        bar_max = max(60, w - label_w - right_w - 20)
        total = max(1, summary.total_passwords)

        for i, (_, cls_name) in enumerate(STRENGTH_CLASSES):
            cnt = summary.class_distribution.get(cls_name, 0)
            pct = (cnt / total) * 100.0
            y = 10 + i * 24
            cv.create_text(4, y + 8, text=cls_name, anchor="w", fill=c["text"], font=("Segoe UI", 9, "bold"))
            cv.create_rectangle(label_w, y + 2, label_w + bar_max, y + 16, fill=c["track"], outline="")
            fill_w = int(bar_max * (pct / 100.0))
            if fill_w > 0:
                cv.create_rectangle(
                    label_w, y + 2, label_w + max(4, fill_w), y + 16,
                    fill=CLASS_HEX[cls_name], outline="",
                )
            cv.create_text(
                label_w + bar_max + 10, y + 8,
                text=f"{cnt:,} ({pct:.1f}%)".replace(",", " "),
                anchor="w", fill=c["muted"], font=("Segoe UI", 9),
            )

    def _ensure_batch_ready(self) -> bool:
        if not self.batch_results or self.batch_summary is None:
            messagebox.showinfo("Brak wyników", "Najpierw uruchom audyt wsadowy.")
            return False
        return True

    def _export_batch_html(self) -> None:
        if not self._ensure_batch_ready():
            return
        path = filedialog.asksaveasfilename(
            title="Zapisz raport HTML", defaultextension=".html",
            initialfile="raport_passaudit.html", filetypes=[("Raport HTML", "*.html")],
        )
        if path:
            out = export_html(self.batch_results, self.batch_summary, Path(path))  # type: ignore[arg-type]
            webbrowser.open(out.resolve().as_uri())

    def _export_batch_json(self) -> None:
        if not self._ensure_batch_ready():
            return
        path = filedialog.asksaveasfilename(
            title="Zapisz raport JSON", defaultextension=".json",
            initialfile="raport_passaudit.json", filetypes=[("Plik JSON", "*.json")],
        )
        if path:
            export_json(self.batch_results, self.batch_summary, Path(path))  # type: ignore[arg-type]
            messagebox.showinfo("Zapisano", f"Raport JSON zapisany w:\n{path}")

    def _export_batch_csv(self) -> None:
        if not self._ensure_batch_ready():
            return
        path = filedialog.asksaveasfilename(
            title="Zapisz raport CSV", defaultextension=".csv",
            initialfile="raport_passaudit.csv", filetypes=[("Plik CSV", "*.csv")],
        )
        if path:
            export_csv(self.batch_results, Path(path))
            messagebox.showinfo("Zapisano", f"Raport CSV zapisany w:\n{path}")

    # =========================================================================
    # ZAKŁADKA 3: BAZA SŁOWNIKOWA SQLITE
    # =========================================================================

    def _build_database_tab(self) -> None:
        tab = tk.Frame(self.main_area)
        tab.grid(row=0, column=0, sticky="nsew")
        self.tabs["database"] = tab

        container = tk.Frame(tab)
        container.pack(fill="both", expand=True, padx=26, pady=20)
        self.db_container = container

        self.db_title = tk.Label(container, text="Baza słownikowa (SQLite WITHOUT ROWID)", font=("Segoe UI", 18, "bold"))
        self.db_title.pack(anchor="w")
        self.db_subtitle = tk.Label(
            container,
            text="Zarządzanie zindeksowaną bazą B-Tree (odczyt O(log n) przy minimalnym zużyciu pamięci RAM).",
            font=("Segoe UI", 9),
        )
        self.db_subtitle.pack(anchor="w", pady=(2, 14))

        # Karta aktywnej bazy
        self.db_info_card = tk.Frame(container, padx=18, pady=16, highlightthickness=1)
        self.db_info_card.pack(fill="x", pady=(0, 14))

        self.db_info_title = tk.Label(self.db_info_card, text="Aktywna baza danych", font=("Segoe UI", 11, "bold"))
        self.db_info_title.pack(anchor="w")
        self.db_details_lbl = tk.Label(self.db_info_card, text="", font=("Consolas", 10), justify="left")
        self.db_details_lbl.pack(anchor="w", pady=(6, 10))

        btn_row = tk.Frame(self.db_info_card)
        btn_row.pack(fill="x")
        self.switch_db_btn = tk.Button(
            btn_row, text="📂 Wskaż istniejący plik .db", relief="flat", bd=0, padx=12, pady=6,
            cursor="hand2", font=("Segoe UI", 9, "bold"), command=self._choose_existing_db,
        )
        self.switch_db_btn.pack(side="left", padx=(0, 12))

        # Szybkie sprawdzenie słowa w bazie
        self.lookup_var = tk.StringVar()
        self.lookup_entry = tk.Entry(btn_row, textvariable=self.lookup_var, font=("Consolas", 10), relief="flat", bd=6, width=26)
        self.lookup_entry.pack(side="left", padx=(0, 6))
        self.lookup_entry.bind("<Return>", lambda _e: self._lookup_word())
        self.lookup_btn = tk.Button(
            btn_row, text="🔍 Sprawdź w bazie", relief="flat", bd=0, padx=12, pady=6,
            cursor="hand2", font=("Segoe UI", 9, "bold"), command=self._lookup_word,
        )
        self.lookup_btn.pack(side="left")
        self.lookup_res_lbl = tk.Label(btn_row, text="", font=("Segoe UI", 9, "bold"))
        self.lookup_res_lbl.pack(side="left", padx=(12, 0))

        # Kreator budowania bazy
        self.db_build_card = tk.Frame(container, padx=18, pady=16, highlightthickness=1)
        self.db_build_card.pack(fill="both", expand=True)

        self.db_build_title = tk.Label(
            self.db_build_card,
            text="Zbuduj nową bazę słownikową z plików tekstowych (np. rockyou.txt, sjp.txt, SecLists)",
            font=("Segoe UI", 11, "bold"),
        )
        self.db_build_title.pack(anchor="w", pady=(0, 10))

        src_btns = tk.Frame(self.db_build_card)
        src_btns.pack(fill="x", pady=(0, 8))
        self.add_src_btn = tk.Button(
            src_btns, text="➕ Dodaj pliki słowników (.txt)", relief="flat", bd=0, padx=12, pady=6,
            cursor="hand2", font=("Segoe UI", 9, "bold"), command=self._add_wordlist_sources,
        )
        self.add_src_btn.pack(side="left", padx=(0, 8))
        self.clear_src_btn = tk.Button(
            src_btns, text="Wyczyść listę", relief="flat", bd=0, padx=12, pady=6,
            cursor="hand2", font=("Segoe UI", 9), command=self._clear_wordlist_sources,
        )
        self.clear_src_btn.pack(side="left")

        self.src_listbox = tk.Listbox(self.db_build_card, height=7, relief="flat", bd=4, font=("Consolas", 9))
        self.src_listbox.pack(fill="both", expand=True, pady=(0, 10))

        out_row = tk.Frame(self.db_build_card)
        out_row.pack(fill="x")
        self.out_db_lbl = tk.Label(out_row, text="Plik wyjściowy:", font=("Segoe UI", 9, "bold"))
        self.out_db_lbl.pack(side="left", padx=(0, 8))
        self.out_db_var = tk.StringVar(value=str(self.base_dir / "passaudit.db"))
        self.out_db_entry = tk.Entry(out_row, textvariable=self.out_db_var, font=("Consolas", 10), relief="flat", bd=6)
        self.out_db_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))

        self.build_db_btn = tk.Button(
            out_row, text="🛠️ Zbuduj bazę SQLite", relief="flat", bd=0, padx=16, pady=7,
            cursor="hand2", font=("Segoe UI", 10, "bold"), command=self._start_build_db,
        )
        self.build_db_btn.pack(side="left")

        self.build_status_lbl = tk.Label(self.db_build_card, text="", font=("Segoe UI", 9))
        self.build_status_lbl.pack(anchor="w", pady=(8, 0))

    def _refresh_db_status(self) -> None:
        ok, count, size_mb = get_db_stats(self.db_path)
        if ok and self.db_path is not None:
            self.sidebar_db_label.configure(text=f"Aktywna ({count:,} słów)".replace(",", " "), fg="#10b981")
            self.sidebar_db_sub.configure(text=f"{self.db_path.name}  •  {size_mb:.2f} MB")
            self.db_details_lbl.configure(
                text=(
                    f"Ścieżka:   {self.db_path}\n"
                    f"Rekordy:   {count:,} unikalnych haseł / wyrazów\n"
                    f"Rozmiar:   {size_mb:.2f} MB  (indeks B-Tree WITHOUT ROWID)"
                ).replace(",", " ")
            )
        else:
            self.sidebar_db_label.configure(text="Brak załadowanej bazy", fg="#f59e0b")
            self.sidebar_db_sub.configure(text="Zbuduj lub wskaż plik .db")
            self.db_details_lbl.configure(text="Nie załadowano żadnej bazy SQLite. Zbuduj bazę poniżej lub wskaż plik .db.")

    def _choose_existing_db(self) -> None:
        path = filedialog.askopenfilename(
            title="Wybierz bazę słownikową SQLite",
            filetypes=[("Baza SQLite", "*.db *.sqlite *.sqlite3"), ("Wszystkie pliki", "*.*")],
        )
        if path:
            self.db_path = Path(path)
            self._reload_engine()

    def _lookup_word(self) -> None:
        word = self.lookup_var.get().strip()
        if not word:
            return
        t0 = time.perf_counter()
        res = self.engine.dictionary_analyzer.analyze(word)
        ms = (time.perf_counter() - t0) * 1000.0
        if res.match_type == "none":
            self.lookup_res_lbl.configure(text=f"Brak w bazie ({ms:.2f} ms)", fg=self.colors["ok"])
        else:
            self.lookup_res_lbl.configure(
                text=f"ZNALEZIONO [{res.match_type}: {res.matched_term}] ({ms:.2f} ms)",
                fg=self.colors["err"],
            )

    def _add_wordlist_sources(self) -> None:
        paths = filedialog.askopenfilenames(
            title="Wybierz pliki ze słownikami",
            filetypes=[("Pliki tekstowe", "*.txt"), ("Wszystkie pliki", "*.*")],
        )
        for p in paths:
            path_obj = Path(p)
            if path_obj not in self.build_source_files:
                self.build_source_files.append(path_obj)
                self.src_listbox.insert("end", str(path_obj))

    def _clear_wordlist_sources(self) -> None:
        self.build_source_files.clear()
        self.src_listbox.delete(0, "end")

    def _start_build_db(self) -> None:
        if not self.build_source_files:
            messagebox.showwarning("Brak plików", "Dodaj co najmniej jeden plik tekstowy ze słownikiem.")
            return
        out_path = Path(self.out_db_var.get().strip())
        self.build_db_btn.configure(state="disabled", text="Budowanie...")
        self.build_status_lbl.configure(text="Trwa importowanie i indeksowanie rekordów SQLite WITHOUT ROWID...")
        threading.Thread(
            target=self._build_db_worker,
            args=(list(self.build_source_files), out_path),
            daemon=True,
        ).start()

    def _build_db_worker(self, files: List[Path], out_path: Path) -> None:
        t0 = time.perf_counter()
        try:
            total, unique = build_wordlist_db(files, out_path)
            elapsed = time.perf_counter() - t0
            self.after(0, lambda: self._finish_build_db(out_path, total, unique, elapsed))
        except Exception as exc:
            self.after(0, lambda e=exc: messagebox.showerror("Błąd budowania bazy", str(e)))
        finally:
            self.after(0, lambda: self.build_db_btn.configure(state="normal", text="🛠️ Zbuduj bazę SQLite"))

    def _finish_build_db(self, out_path: Path, total: int, unique: int, elapsed: float) -> None:
        self.db_path = out_path
        self._reload_engine()
        self.build_status_lbl.configure(
            text=f"Gotowe! Przetworzono {total:,} linii -> {unique:,} unikalnych rekordów w {elapsed:.2f} s.".replace(",", " ")
        )

    # =========================================================================
    # ZAKŁADKA 4: POLITYKA BEZPIECZEŃSTWA (YAML)
    # =========================================================================

    def _build_policy_tab(self) -> None:
        tab = tk.Frame(self.main_area)
        tab.grid(row=0, column=0, sticky="nsew")
        self.tabs["policy"] = tab

        container = tk.Frame(tab)
        container.pack(fill="both", expand=True, padx=26, pady=20)
        self.policy_container = container

        self.pol_title = tk.Label(container, text="Polityka bezpieczeństwa (policy.yaml)", font=("Segoe UI", 18, "bold"))
        self.pol_title.pack(anchor="w")
        self.pol_subtitle = tk.Label(
            container,
            text="Dostosuj progi długości, wymagania kompozycji oraz wagi kar punktowych bez ingerencji w kod źródłowy.",
            font=("Segoe UI", 9),
        )
        self.pol_subtitle.pack(anchor="w", pady=(2, 14))

        grid = tk.Frame(container)
        grid.pack(fill="both", expand=True)
        grid.grid_columnconfigure(0, weight=1)
        grid.grid_columnconfigure(1, weight=1)
        self.policy_grid = grid

        # Lewa karta: wymagania strukturalne
        self.pol_left = tk.Frame(grid, padx=18, pady=16, highlightthickness=1)
        self.pol_left.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        self.pol_left_title = tk.Label(self.pol_left, text="Wymagania podstawowe", font=("Segoe UI", 11, "bold"))
        self.pol_left_title.pack(anchor="w", pady=(0, 12))

        self.pol_vars: Dict[str, tk.Variable] = {
            "min_length": tk.IntVar(value=self.policy.min_length),
            "recommended_length": tk.IntVar(value=self.policy.recommended_length),
            "max_repeated_chars": tk.IntVar(value=self.policy.max_repeated_chars),
            "require_lowercase": tk.BooleanVar(value=self.policy.require_lowercase),
            "require_uppercase": tk.BooleanVar(value=self.policy.require_uppercase),
            "require_digits": tk.BooleanVar(value=self.policy.require_digits),
            "require_special": tk.BooleanVar(value=self.policy.require_special),
            "exact_dictionary_match": tk.IntVar(value=self.policy.penalties.exact_dictionary_match),
            "mutated_dictionary_match": tk.IntVar(value=self.policy.penalties.mutated_dictionary_match),
            "substring_dictionary_match": tk.IntVar(value=self.policy.penalties.substring_dictionary_match),
            "keyboard_pattern": tk.IntVar(value=self.policy.penalties.keyboard_pattern),
            "date_pattern": tk.IntVar(value=self.policy.penalties.date_pattern),
            "repeated_sequence": tk.IntVar(value=self.policy.penalties.repeated_sequence),
        }

        self.pol_entries: List[tk.Entry] = []
        self.pol_checks: List[tk.Checkbutton] = []
        self.pol_field_labels: List[tk.Label] = []

        for key, label in [
            ("min_length", "Minimalna długość hasła:"),
            ("recommended_length", "Zalecana długość hasła (NIST):"),
            ("max_repeated_chars", "Maks. liczba powtórzeń znaku:"),
        ]:
            self._add_num_row(self.pol_left, label, self.pol_vars[key])

        for key, label in [
            ("require_lowercase", "Wymagaj małych liter (a-z)"),
            ("require_uppercase", "Wymagaj wielkich liter (A-Z)"),
            ("require_digits", "Wymagaj cyfr (0-9)"),
            ("require_special", "Wymagaj znaków specjalnych (!@#)"),
        ]:
            cb = tk.Checkbutton(
                self.pol_left, text=label, variable=self.pol_vars[key],
                font=("Segoe UI", 10), anchor="w", bd=0, highlightthickness=0,
            )
            cb.pack(fill="x", pady=4)
            self.pol_checks.append(cb)

        # Prawa karta: kary punktowe
        self.pol_right = tk.Frame(grid, padx=18, pady=16, highlightthickness=1)
        self.pol_right.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        self.pol_right_title = tk.Label(self.pol_right, text="Wagi kar (0–100%)", font=("Segoe UI", 11, "bold"))
        self.pol_right_title.pack(anchor="w", pady=(0, 12))

        for key, label in [
            ("exact_dictionary_match", "Dokładne trafienie słownikowe:"),
            ("mutated_dictionary_match", "Mutacja słownikowa (leetspeak):"),
            ("substring_dictionary_match", "Podciąg słownikowy:"),
            ("keyboard_pattern", "Sekwencja klawiaturowa QWERTY:"),
            ("date_pattern", "Wzorzec daty / rocznika:"),
            ("repeated_sequence", "Powtórzenia i ciągi znaków:"),
        ]:
            self._add_num_row(self.pol_right, label, self.pol_vars[key])

        # Przyciski zapisu
        actions = tk.Frame(container)
        actions.pack(fill="x", pady=(14, 0))
        self.pol_actions = actions
        self.save_pol_btn = tk.Button(
            actions, text="💾 Zastosuj i zapisz (policy.yaml)", relief="flat", bd=0,
            padx=16, pady=9, cursor="hand2", font=("Segoe UI", 10, "bold"),
            command=self._save_policy_from_form,
        )
        self.save_pol_btn.pack(side="left", padx=(0, 10))
        self.reset_pol_btn = tk.Button(
            actions, text="Przywróć domyślne", relief="flat", bd=0,
            padx=14, pady=9, cursor="hand2", font=("Segoe UI", 9, "bold"),
            command=self._reset_policy_defaults,
        )
        self.reset_pol_btn.pack(side="left")
        self.pol_status_lbl = tk.Label(actions, text="", font=("Segoe UI", 9, "bold"))
        self.pol_status_lbl.pack(side="left", padx=(14, 0))

    def _add_num_row(self, parent: tk.Frame, label: str, var: tk.Variable) -> None:
        row = tk.Frame(parent)
        row.pack(fill="x", pady=5)
        lbl = tk.Label(row, text=label, font=("Segoe UI", 10))
        lbl.pack(side="left")
        ent = tk.Entry(row, textvariable=var, width=8, justify="center", font=("Consolas", 10, "bold"), relief="flat", bd=5)
        ent.pack(side="right")
        self.pol_field_labels.append(lbl)
        self.pol_entries.append(ent)

    def _save_policy_from_form(self) -> None:
        try:
            new_policy = AuditPolicy(
                min_length=int(self.pol_vars["min_length"].get()),
                recommended_length=int(self.pol_vars["recommended_length"].get()),
                require_lowercase=bool(self.pol_vars["require_lowercase"].get()),
                require_uppercase=bool(self.pol_vars["require_uppercase"].get()),
                require_digits=bool(self.pol_vars["require_digits"].get()),
                require_special=bool(self.pol_vars["require_special"].get()),
                max_repeated_chars=int(self.pol_vars["max_repeated_chars"].get()),
                penalties=PenaltyConfig(
                    exact_dictionary_match=int(self.pol_vars["exact_dictionary_match"].get()),
                    mutated_dictionary_match=int(self.pol_vars["mutated_dictionary_match"].get()),
                    substring_dictionary_match=int(self.pol_vars["substring_dictionary_match"].get()),
                    keyboard_pattern=int(self.pol_vars["keyboard_pattern"].get()),
                    date_pattern=int(self.pol_vars["date_pattern"].get()),
                    repeated_sequence=int(self.pol_vars["repeated_sequence"].get()),
                ),
            )
            self.policy = new_policy
            target = self.base_dir / "policy.yaml"
            save_policy(self.policy, target)
            self._reload_engine()
            self.pol_status_lbl.configure(text=f"Zapisano w {target.name} i zastosowano!", fg=self.colors["ok"])
        except Exception as exc:
            messagebox.showerror("Nieprawidłowe wartości", f"Sprawdź poprawność liczb w formularzu:\n{exc}")

    def _reset_policy_defaults(self) -> None:
        d = AuditPolicy()
        self.pol_vars["min_length"].set(d.min_length)
        self.pol_vars["recommended_length"].set(d.recommended_length)
        self.pol_vars["max_repeated_chars"].set(d.max_repeated_chars)
        self.pol_vars["require_lowercase"].set(d.require_lowercase)
        self.pol_vars["require_uppercase"].set(d.require_uppercase)
        self.pol_vars["require_digits"].set(d.require_digits)
        self.pol_vars["require_special"].set(d.require_special)
        self.pol_vars["exact_dictionary_match"].set(d.penalties.exact_dictionary_match)
        self.pol_vars["mutated_dictionary_match"].set(d.penalties.mutated_dictionary_match)
        self.pol_vars["substring_dictionary_match"].set(d.penalties.substring_dictionary_match)
        self.pol_vars["keyboard_pattern"].set(d.penalties.keyboard_pattern)
        self.pol_vars["date_pattern"].set(d.penalties.date_pattern)
        self.pol_vars["repeated_sequence"].set(d.penalties.repeated_sequence)
        self._save_policy_from_form()

    # =========================================================================
    # STYLIZACJA MOTYWU
    # =========================================================================

    def _apply_theme(self) -> None:
        c = self.colors
        self.configure(bg=c["bg"])
        self.sidebar.configure(bg=c["sidebar"])
        self.main_area.configure(bg=c["bg"])
        self._update_nav_styles()

        # Tła zakładek i kontenerów
        for f in [
            *self.tabs.values(),
            self.single_container, self.single_bottom_split,
            self.batch_container, self.kpi_row,
            self.db_container,
            self.policy_container, self.policy_grid, self.pol_actions,
        ]:
            f.configure(bg=c["bg"])

        # Karty
        cards = [
            self.input_card, self.score_card, self.weak_card, self.rec_card,
            self.batch_ctrl_card, *self.kpi_cards, self.chart_card, self.batch_table_card,
            self.db_info_card, self.db_build_card,
            self.pol_left, self.pol_right,
        ]
        for card in cards:
            card.configure(bg=c["card"], highlightbackground=c["border"])
            for child in card.winfo_children():
                if isinstance(child, tk.Frame):
                    child.configure(bg=c["card"])
                    for sub in child.winfo_children():
                        if isinstance(sub, tk.Frame):
                            sub.configure(bg=c["card"])

        # Tytuły i podtytuły
        for lbl in [self.single_title, self.batch_title, self.db_title, self.pol_title]:
            lbl.configure(bg=c["bg"], fg=c["text"])
        for lbl in [self.single_subtitle, self.batch_subtitle, self.db_subtitle, self.pol_subtitle]:
            lbl.configure(bg=c["bg"], fg=c["muted"])

        # Etykiety wewnątrz kart
        for lbl in [
            self.chips_label, self.weak_title, self.rec_title, self.chart_title,
            self.batch_table_lbl, self.db_info_title, self.db_build_title, self.out_db_lbl,
            self.pol_left_title, self.pol_right_title, *self.pol_field_labels,
        ]:
            lbl.configure(bg=c["card"], fg=c["text"])

        self.weak_title.configure(fg=c["err"])
        self.rec_title.configure(fg=c["info"])
        self.score_num_lbl.configure(bg=c["card"])
        self.score_meta_lbl.configure(bg=c["card"], fg=c["muted"])
        self.batch_status_lbl.configure(bg=c["card"], fg=c["muted"])
        self.db_details_lbl.configure(bg=c["card"], fg=c["text"])
        self.lookup_res_lbl.configure(bg=c["card"])
        self.build_status_lbl.configure(bg=c["card"], fg=c["muted"])
        self.pol_status_lbl.configure(bg=c["bg"])

        for card in self.kpi_cards:
            for child in card.winfo_children():
                if isinstance(child, tk.Label):
                    child.configure(bg=c["card"])
            card.nametowidget("kpi_t").configure(fg=c["muted"])
        for key, lbl in self.kpi_vals.items():
            lbl.configure(fg=c["err"] if key == "gap" else c["text"])
        for lbl in self.kpi_subs.values():
            lbl.configure(fg=c["muted"])

        # Pola tekstowe i wejściowe
        for ent in [self.pw_entry, self.batch_path_entry, self.lookup_entry, self.out_db_entry, *self.pol_entries]:
            ent.configure(
                bg=c["input_bg"], fg=c["text"], insertbackground=c["accent"],
                highlightthickness=1, highlightbackground=c["border"], highlightcolor=c["accent"],
            )

        for txt in [self.weak_text, self.rec_text]:
            txt.configure(bg=c["card"], fg=c["text"])
        self.src_listbox.configure(bg=c["input_bg"], fg=c["text"], selectbackground=c["accent_btn"])

        # Checkboxy
        for cb in [self.live_chk, *self.pol_checks]:
            cb.configure(bg=c["card"], fg=c["text"], selectcolor=c["input_bg"], activebackground=c["card"], activeforeground=c["text"])

        # Przyciski główne (akcent)
        for btn in [self.check_btn, self.batch_run_btn, self.export_html_btn, self.build_db_btn, self.save_pol_btn]:
            btn.configure(bg=c["accent_btn"], fg="#ffffff", activebackground=c["accent_hover"], activeforeground="#ffffff")

        # Przyciski drugorzędne
        for btn in [
            self.eye_btn, self.gen_btn, self.batch_browse_btn,
            self.export_csv_btn, self.export_json_btn,
            self.switch_db_btn, self.lookup_btn, self.add_src_btn, self.clear_src_btn,
            self.reset_pol_btn,
        ]:
            btn.configure(bg=c["chip_bg"], fg=c["text"], activebackground=c["chip_hover"], activeforeground=c["text"])

        for btn in self.chip_buttons:
            btn.configure(bg=c["chip_bg"], fg=c["accent"], activebackground=c["chip_hover"], activeforeground=c["accent"])

        # Styl ttk (Treeview + Progressbar)
        self.style.configure(
            "Treeview",
            background=c["input_bg"],
            foreground=c["text"],
            fieldbackground=c["input_bg"],
            rowheight=26,
            borderwidth=0,
            font=("Segoe UI", 9),
        )
        self.style.configure(
            "Treeview.Heading",
            background=c["card_alt"],
            foreground=c["text"],
            font=("Segoe UI", 9, "bold"),
            relief="flat",
        )
        self.style.map("Treeview", background=[("selected", c["tree_sel"])], foreground=[("selected", "#ffffff")])
        self.style.configure("TProgressbar", troughcolor=c["track"], background=c["accent_btn"], bordercolor=c["track"])

        self.meter_canvas.configure(bg=c["card"])
        self.batch_chart.configure(bg=c["card"])


def main() -> None:
    _enable_high_dpi()
    app = PassAuditApp()
    app.mainloop()


if __name__ == "__main__":
    main()
