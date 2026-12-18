# PassAudit

Narzędzie CLI do audytu siły haseł użytkowników łączące konfigurowalne reguły złożoności, analizę heurystyczną (graf klawiatury QWERTY, daty, powtórzenia i sekwencje) oraz szybkie przeszukiwanie zindeksowanych baz słownikowych i list wycieków w SQLite (`WITHOUT ROWID`).

Opracowane w ramach pracy dyplomowej inżynierskiej: *„Opracowanie i testowanie narzędzia do audytu siły haseł użytkowników w oparciu o popularne słowniki i reguły złożoności”*.

## Wymagania

- Python 3.10+ (zalecany 3.11+)
- Biblioteki z `requirements.txt`: `typer`, `rich`, `PyYAML`, `Jinja2`, `pytest`, `psutil`

## Instalacja (zalecane środowisko wirtualne)

```bash
python -m venv .venv
# Windows (PowerShell):
.venv\Scripts\Activate.ps1
# Linux / macOS:
source .venv/bin/activate

pip install -r requirements.txt
pip install -e .
```

## Szybki start

### 1. Zbudowanie bazy słownikowej SQLite (`WITHOUT ROWID`)

słownik demonstracyjny:

```bash
passaudit build-db data/sample_wordlist.txt --db passaudit.db
```

Do pełnych badań z Rozdziału 5 podaj pobrane pliki (np. `rockyou.txt`, `sjp.txt`, listy z `SecLists`):

```bash
passaudit build-db rockyou.txt sjp.txt seclists.txt --db passaudit.db
```

### 2. Audyt pojedynczego hasła (tryb interaktywny — ukryte wpisywanie)

```bash
passaudit check --db passaudit.db --policy policy.yaml
```

Do szybkiego zrzutu ekranu (np. dla hasła `Lato2026!` z podrozdziału 4.6 pracy):

```bash
passaudit check --password "Lato2026!" --show --db passaudit.db --policy policy.yaml
```

### 3. Audyt wsadowy (Batch) i eksport raportów JSON / CSV / HTML

```bash
passaudit batch data/sample_batch.txt --db passaudit.db --policy policy.yaml --json raport.json --csv raport.csv --html raport.html
```

Po zakończeniu otwórz wygenerowany plik `raport.html` w przeglądarce — zawiera wskaźniki KPI, rozkład klas bezpieczeństwa oraz analizę luki klasycznych reguł złożoności.

### 4. Uruchomienie 42 testów jednostkowych

```bash
python -m pytest -vvc
```

## Struktura projektu

```text
passaudit/
├── policy.yaml              # Konfigurowalna polityka złożoności i wag kar
├── pyproject.toml           # Konfiguracja pakietu i punktu wejścia CLI
├── requirements.txt         # Zależności projektu
├── data/
│   ├── sample_wordlist.txt  # Przykładowy słownik PL/EN i popularnych wycieków
│   └── sample_batch.txt     # Przykładowy plik wsadowy do testów
├── passaudit/
│   ├── cli.py               # Interfejs CLI (Typer)
│   ├── complexity.py        # Analiza długości, klas znaków i entropii Shannona
│   ├── config.py            # Wczytywanie policy.yaml
│   ├── dictionary.py        # Baza SQLite (WITHOUT ROWID) + 4-etapowa normalizacja
│   ├── engine.py            # Potok analityczny AuditEngine i scoring 0–100 pkt
│   ├── heuristics.py        # Graf QWERTY, daty/roczniki, powtórzenia i sekwencje
│   ├── models.py            # Modele danych (dataclasses)
│   ├── reporting.py         # Widok konsolowy (Rich) + eksport JSON/CSV/HTML
│   └── templates/
│       └── report.html.j2   # Szablon Jinja2 raportu zarządczego HTML
└── tests/
    └── test_passaudit.py    # 42 testy jednostkowe (pytest / unittest)
```
