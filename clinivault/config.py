"""Configuration models and defaults for CliniVault."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class PipelineConfig:
    data_dir: Path
    db_path: Path = Path("clinivault.duckdb")
    salt: str = "clinivault-default-research-salt-2026"
    date_shift: bool = True
    date_shift_max_days: int = 365
    min_cell_size: int = 10
    allow_utc_death_rollover_days: int = 1
    dataset_name: str | None = None
    persist_data_dir_path: bool = True

    @property
    def patients_csv(self) -> Path:
        return self.data_dir / "patients.csv"

    @property
    def conditions_csv(self) -> Path:
        return self.data_dir / "conditions.csv"

    @property
    def medications_csv(self) -> Path:
        return self.data_dir / "medications.csv"

    @property
    def observations_csv(self) -> Path:
        return self.data_dir / "observations.csv"


# Direct identifiers and quasi-identifiers stripped from analytical tables
PATIENT_PII_COLUMNS: tuple[str, ...] = (
    "Id",
    "SSN",
    "DRIVERS",
    "PASSPORT",
    "PREFIX",
    "FIRST",
    "MIDDLE",
    "LAST",
    "SUFFIX",
    "MAIDEN",
    "BIRTHPLACE",
    "ADDRESS",
    "CITY",
    "COUNTY",
    "FIPS",
    "ZIP",
    "LAT",
    "LON",
)

# Complete 25-column disposition manifest for patients.csv (transparent privacy governance)
PATIENT_COLUMN_MANIFEST: tuple[dict[str, str], ...] = (
    {"column": "Id", "disposition": "PSEUDONYMIZED_HMAC", "detail": "Replaced with stable salted HMAC-SHA256 token (PAT-...)"},
    {"column": "BIRTHDATE", "disposition": "DATE_SHIFTED", "detail": "Standardized YYYY-MM-DD and shifted by consistent per-patient offset"},
    {"column": "DEATHDATE", "disposition": "DATE_SHIFTED", "detail": "Standardized YYYY-MM-DD (NULL if living) and shifted by identical offset"},
    {"column": "SSN", "disposition": "STRIPPED_PII", "detail": "Direct HIPAA identifier removed"},
    {"column": "DRIVERS", "disposition": "STRIPPED_PII", "detail": "Direct HIPAA identifier removed"},
    {"column": "PASSPORT", "disposition": "STRIPPED_PII", "detail": "Direct HIPAA identifier removed"},
    {"column": "PREFIX", "disposition": "STRIPPED_PII", "detail": "Name component removed"},
    {"column": "FIRST", "disposition": "STRIPPED_PII", "detail": "Direct patient name removed"},
    {"column": "LAST", "disposition": "STRIPPED_PII", "detail": "Direct patient name removed"},
    {"column": "SUFFIX", "disposition": "STRIPPED_PII", "detail": "Name component removed"},
    {"column": "MAIDEN", "disposition": "STRIPPED_PII", "detail": "Direct patient name removed"},
    {"column": "MARITAL", "disposition": "RETAINED_RESEARCH_SAFE", "detail": "Coarse demographic attribute for aggregate stratification"},
    {"column": "RACE", "disposition": "RETAINED_RESEARCH_SAFE", "detail": "Coarse demographic attribute (k>=10 protected)"},
    {"column": "ETHNICITY", "disposition": "RETAINED_RESEARCH_SAFE", "detail": "Coarse demographic attribute (k>=10 protected)"},
    {"column": "GENDER", "disposition": "RETAINED_RESEARCH_SAFE", "detail": "Coarse demographic attribute (k>=10 protected)"},
    {"column": "BIRTHPLACE", "disposition": "STRIPPED_PII", "detail": "Fine-grained geographic quasi-identifier removed"},
    {"column": "ADDRESS", "disposition": "STRIPPED_PII", "detail": "Direct street address removed"},
    {"column": "CITY", "disposition": "STRIPPED_PII", "detail": "Sub-state geographic identifier removed"},
    {"column": "STATE", "disposition": "RETAINED_RESEARCH_SAFE", "detail": "State-level geography permitted under HIPAA Safe Harbor"},
    {"column": "COUNTY", "disposition": "STRIPPED_PII", "detail": "Sub-state geographic identifier removed"},
    {"column": "ZIP", "disposition": "STRIPPED_PII", "detail": "Postal code removed to prevent small-area re-identification"},
    {"column": "LAT", "disposition": "STRIPPED_PII", "detail": "Exact household coordinates removed"},
    {"column": "LON", "disposition": "STRIPPED_PII", "detail": "Exact household coordinates removed"},
    {"column": "HEALTHCARE_EXPENSES", "disposition": "RETAINED_RESEARCH_SAFE", "detail": "Aggregate health-economics metric"},
    {"column": "HEALTHCARE_COVERAGE", "disposition": "RETAINED_RESEARCH_SAFE", "detail": "Aggregate health-economics metric"},
)

# Codes legitimately recorded after a patient's DEATHDATE (e.g. death certificate & Synthea QALY/DALY summaries)
POST_MORTEM_ALLOWED_OBS_CODES: frozenset[str] = frozenset(
    {
        "69453-9",  # Cause of Death [US Standard Certificate of Death]
        "QALY",
        "DALY",
        "QOLS",
    }
)
