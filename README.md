# CliniVault — Mini Clinical Data Platform

A privacy-first clinical ETL pipeline, de-identified analytical store, and aggregate cohort research platform built for **Dumroo Hackathon 2026 (Problem 3: Healthcare)**.

CliniVault ingests any folder containing `patients.csv`, `conditions.csv`, `medications.csv`, and `observations.csv` (`1.89M` rows in `~12.9s` via DuckDB with crash-safe atomic DB replacement), logs every rejected or deduplicated row in a PII-redacted quarantine ledger (zero silent drops), harmonizes dates, generic drug names, and 33 curated LOINC lab specs + universal dominant-unit rules, strips all PII with unified RFC 2104 HMAC-SHA256 pseudonyms + consistent per-patient HIPAA date shifting, and exposes a privacy-hardened Query API + air-gapped Clinical Research Workbench UI.

---

## Verified Research Question Answer

> *How many patients aged 18 or over when they started metformin, with type 2 diabetes (`SNOMED 44054006`), had at least one HbA1c (`LOINC 4548-4`) above 5.7% after their first metformin date?*

- **Answer:** **`66` patients** *(verified identical with HIPAA date shifting both OFF and ON: `66 == 66`)*
- **Cohort funnel:** `3,539` clean patients → `382` Type 2 Diabetes → `215` started Metformin at age ≥ 18 → **`66`** with HbA1c > 5.7% on a strictly later calendar day.

---

## Quick Start (One-Command Install & Run)

### Option A — One-Click Auto-Install & Launch
- **Windows:** Double-click `launch_clinivault.bat` (auto-creates `.venv`, installs dependencies if missing, runs ETL if `clinivault.duckdb` is missing, starts the server, and opens the UI).
- **macOS / Linux:** Run `./launch_clinivault.sh`.

### Option B — Standard Python Package Install
```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -e ".[dev]"
```
*(Or `pip install -r requirements.txt` if you prefer running via `python -m clinivault`.)*

---

## Choosing Your Own Clinical CSV Folder (Panel & Custom Datasets)

Judges and researchers can point CliniVault at **any folder** containing the 4 clinical CSV files (`patients.csv`, `conditions.csv`, `medications.csv`, `observations.csv`) in three ways — without editing code:

### 1. Directly Inside the Web UI (Recommended — No CLI Required)
Click **`Change folder`** in the top navigation bar (or press `Ctrl+K` → *Switch clinical CSV dataset folder*). If you launch the app on a fresh machine with no pre-built `clinivault.duckdb`, the folder picker opens automatically.

Inside the **Choose clinical CSV folder** dialog, you can use either mode:
- **Browse a folder on your computer (`POST /api/dataset/upload`):** Opens your OS folder picker, validates all 4 required CSVs client-side with file sizes before uploading, ingests only those 4 files atomically into DuckDB, and deletes temporary raw upload copies immediately after ETL (zero raw PII left on disk).
- **Load directly from a local folder path (`POST /api/dataset/load-folder`):** Paste any local folder path (or click a detected folder under `./data/`) so DuckDB reads directly off disk with zero file copy — fastest for 100 MB+ datasets.

You can also toggle consistent per-patient HIPAA date shifting (`±365 days`) before ingesting. Once ETL finishes, the entire workbench (funnel, catalogs, Table 1 SMDs, Time-to-Event curve, Kahn scorecard, quarantine ledger, and privacy manifest) reloads automatically against the newly chosen folder.

### 2. Via the One-Click Launchers (Drag-and-Drop or Path Argument)
- **Windows drag-and-drop:** Drag any CSV folder directly onto `launch_clinivault.bat`.
- **Windows command line:**
  ```bat
  launch_clinivault.bat "C:\path\to\your-csv-folder"
  ```
- **macOS / Linux:**
  ```bash
  ./launch_clinivault.sh /path/to/your-csv-folder
  ```

### 3. Via the CLI
```bash
clinivault run --data-dir /path/to/your-csv-folder
# or: python -m clinivault run --data-dir /path/to/your-csv-folder
```

Optional CLI flags:
- `--db-path ./my_store.duckdb` — custom DuckDB output path
- `--date-shift` / `--no-date-shift` — toggle consistent per-patient `±365`-day HIPAA date shifting (enabled by default)
- `--verify-shift` — runs an unshifted comparison pass to prove `unshifted_answer == shifted_answer`
- `--report-out ./reports/audit.json` — exports a zero-PII JSON compliance & audit report
- `--json` — outputs machine-readable JSON

> **Schema compatibility:** CliniVault accepts standard Synthea/Coherent headers as well as common case-insensitive column aliases (e.g. `PATIENT_ID`/`Id`, `BIRTH_DATE`/`BIRTHDATE`, `OBS_DATE`/`DATE`, `DRUG_NAME`/`DESCRIPTION`, `UNIT`/`UNITS`), strips UTF-8 BOMs, parses 6 date/timestamp formats (`YYYY-MM-DD`, ISO timestamps, `YYYY/MM/DD`, `MM/DD/YYYY`, `YYYYMMDD`, `DD-Mon-YYYY`), and tolerates missing optional columns cleanly.

---

## Verification, CLI Queries & Testing

### 1. Run the 8-Scenario Adversarial Bad-Input & Privacy Attack Suite
```bash
python -m clinivault verify-attacks
```
Tests (derived from your real CSV folder in an isolated temporary sandbox):
1. Incompatible (`mg/dL`) & implausible (`-3.2%`) HbA1c units → quarantined
2. Universal auto dominant-unit rejection on unlisted numeric LOINCs → quarantined
3. Valid alternate IFCC HbA1c unit (`48 mmol/mol`) → auto-converted to `6.54%`
4. Impossible dates (`2021-02-30`, `2099-05-01`, event before birth, `STOP < START`) → quarantined
5. Unknown/orphan patient records across conditions, medications, and observations → quarantined
6. Singling-out query (`< 10` patients) → refused (`SUPPRESSED_SMALL_CELL`)
7. Two-query differencing attack (`|A Δ B| = 1 < 10`) → actively blocked (`BLOCKED_DIFFERENCING_ATTACK`)
8. Asymmetric differencing (`-1 / +12`) & strict session ε-Differential Privacy budget lockout (`BLOCKED_BUDGET_EXHAUSTED`)

### 2. Launch the Clinical Research Workbench UI & Query API Manually
```bash
python -m clinivault serve --db-path clinivault.duckdb --port 8000
```
Open **http://127.0.0.1:8000** in your browser (interactive OpenAPI docs at **http://127.0.0.1:8000/docs**).

### 3. Run CLI Cohort Queries Directly
```bash
python -m clinivault query --diagnosis-code 44054006 --drug metformin --min-age 18 --lab-code 4548-4 --lab-op ">" --lab-threshold 5.7 --lab-temporal after_first_drug --group-by gender
```

### 4. Run Automated Tests (20 Pytest Cases)
```bash
pytest -v
```

---

## Design Brief & AI Log

- **Design Rationale, Limits & Honest AI Log:** [`docs/DESIGN_AND_AI_LOG.md`](docs/DESIGN_AND_AI_LOG.md)

---

## Project Structure

```text
clinivault/
  config.py        # PipelineConfig, 25-column patient privacy manifest, post-mortem allowed codes
  normalizers.py   # 6-format calendar-date parser, RxNorm generic drug normalizer, 33 LOINC unit specs
  privacy.py       # RFC 2104 HMAC-SHA256 pseudonyms, HIPAA date shifter, 6-pattern PII scanner, PrivacyFirewall, SHA-256 receipts
  pipeline.py      # Atomic DuckDB ETL, CSV header aliasing, zone-map clustering, precomputed catalogs, Kahn 10/10 DQD
  queries.py       # Thread-safe pooled DuckDB query engine, NL parser, Table 1 SMDs, Time-to-Event, live folder reload
  attacks.py       # Isolated 8-attack real-derived adversarial harness & date-shift invariance proof
  api.py           # FastAPI REST endpoints (cohort, analytics, dataset folder switcher, quarantine, receipts)
  cli.py           # Single-command Typer + Rich CLI
  web/             # Air-gapped Swiss Clinical Research Workbench UI + self-hosted IBM Plex fonts
docs/
  DESIGN_AND_AI_LOG.md                     # Design brief, limitations & honest AI log
tests/
  test_clinivault.py                       # 20 unit, integration, privacy, concurrency & red-team tests
launch_clinivault.bat                      # One-click Windows auto-installer & drag-and-drop folder launcher
launch_clinivault.sh                       # One-click macOS/Linux auto-installer & folder launcher
pyproject.toml                             # Standard Python package metadata
requirements.txt                           # Runtime + dev dependencies
```
