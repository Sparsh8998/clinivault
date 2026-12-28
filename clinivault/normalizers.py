"""Clinical normalization rules: calendar dates, generic drug names, and LOINC lab units."""

from __future__ import annotations

import datetime as dt
import math
import re
from dataclasses import dataclass
from typing import Callable


# ---------------------------------------------------------------------------
# 1. Date / Timestamp Calendar-Date Normalization
# ---------------------------------------------------------------------------

_ISO_DATE_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})(?:[T\s]([01]\d|2[0-3]):([0-5]\d)(?::([0-5]\d)(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$")
_SLASH_DATE_RE = re.compile(r"^(\d{4})/(\d{2})/(\d{2})$")
_US_SLASH_DATE_RE = re.compile(r"^(\d{1,2})/(\d{1,2})/(\d{4})$")
_COMPACT_DATE_RE = re.compile(r"^(\d{4})(\d{2})(\d{2})$")
_MON_DATE_RE = re.compile(r"^(\d{1,2})-([A-Za-z]{3})-(\d{4})$")
_MONTH_MAP = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}
MIN_VALID_YEAR = 1850


def parse_calendar_date(raw: str | None, *, max_date: dt.date | None = None) -> tuple[dt.date | None, str | None]:
    """Parse a date or UTC timestamp into a calendar date as written in the source file.

    Supports YYYY-MM-DD, ISO timestamps, YYYY/MM/DD, MM/DD/YYYY, YYYYMMDD, and DD-Mon-YYYY.
    Returns (parsed_date, error_code). Blank/None input returns (None, None).
    """
    if raw is None:
        return None, None
    s = raw.strip()
    if not s:
        return None, None

    year = month = day = 0
    m = _ISO_DATE_RE.match(s) or _SLASH_DATE_RE.match(s) or _COMPACT_DATE_RE.match(s)
    if m:
        year, month, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
    else:
        m_us = _US_SLASH_DATE_RE.match(s)
        if m_us:
            month, day, year = int(m_us.group(1)), int(m_us.group(2)), int(m_us.group(3))
        else:
            m_mon = _MON_DATE_RE.match(s)
            if m_mon:
                day = int(m_mon.group(1))
                month = _MONTH_MAP.get(m_mon.group(2).lower(), 0)
                year = int(m_mon.group(3))
                if month == 0:
                    return None, "INVALID_DATE_FORMAT"
            else:
                return None, "INVALID_DATE_FORMAT"

    if year < MIN_VALID_YEAR:
        return None, "IMPOSSIBLE_DATE_TOO_OLD"

    try:
        parsed = dt.date(year, month, day)
    except ValueError:
        return None, "IMPOSSIBLE_CALENDAR_DATE"

    upper = max_date or dt.date.today()
    if parsed > upper:
        return None, "IMPOSSIBLE_FUTURE_DATE"

    return parsed, None


# ---------------------------------------------------------------------------
# 2. Generic Drug Name Normalization
# ---------------------------------------------------------------------------

# Brand / multi-ingredient pack mappings (standard RxNorm brand -> generic ingredients)
BRAND_TO_GENERIC: dict[str, str] = {
    "camila": "norethindrone",
    "errin": "norethindrone",
    "jolivette": "norethindrone",
    "mirena": "levonorgestrel",
    "kyleena": "levonorgestrel",
    "liletta": "levonorgestrel",
    "verzenio": "abemaciclib",
    "pulmozyme": "dornase alfa",
    "yaz": "drospirenone / ethinyl estradiol",
    "nuvaring": "ethinyl estradiol / etonogestrel",
    "estrostep fe": "ethinyl estradiol / norethindrone acetate",
    "levora": "ethinyl estradiol / levonorgestrel",
    "seasonique": "ethinyl estradiol / levonorgestrel",
    "ortho tri-cyclen": "ethinyl estradiol / norgestimate",
    "trinessa": "ethinyl estradiol / norgestimate",
    "natazia": "dienogest / estradiol valerate",
    "norinyl": "mestranol / norethindrone",
    "tegretol": "carbamazepine",
    "epogen": "epoetin alfa",
    "humalog": "insulin lispro",
    "humulin": "insulin human",
    "enovid": "mestranol / norethynodrel",
    "glucophage": "metformin",
    "fortamet": "metformin",
    "glumetza": "metformin",
    "lipitor": "atorvastatin",
    "zocor": "simvastatin",
    "plavix": "clopidogrel",
    "coumadin": "warfarin",
    "tylenol": "acetaminophen",
    "advil": "ibuprofen",
    "motrin": "ibuprofen",
    "aleve": "naproxen",
}

# Leading packaging / release-duration / volume / FDA NDA prefixes
_LEADING_PREFIX_RE = re.compile(
    r"^(?:"
    r"nda\d+\s+|"
    r"abuse-deterrent\s+|"
    r"\d+(?:\.\d+)?\s*(?:ml|hr|actuat|mg|mcg|unt|day)\b\s*|"
    r"\d+hr\b\s*"
    r")+",
    re.IGNORECASE,
)

# Strength / dosage unit trigger (cuts off strength + dosage form)
_STRENGTH_START_RE = re.compile(
    r"\s+\d+(?:\.\d+)?(?:/\d+(?:\.\d+)?)?\s*(?:mg|mcg|g|ml|unt|%|hr|day|actuat|meq|iu)\b.*$",
    re.IGNORECASE,
)

# Trailing dosage form words when no strength appears (e.g. "24hr nicotine transdermal patch")
_TRAILING_FORM_RE = re.compile(
    r"\s+(?:oral|topical|injectable|inhalation|inhalant|transdermal|vaginal|mucosal|"
    r"extended release|delayed release|chewable|prefilled|metered dose|dry powder|"
    r"tablet|capsule|solution|suspension|injection|syringe|patch|cream|spray|inhaler|"
    r"ring|implant|system|pack|auto-injector|pen injector|intrauterine)\b.*$",
    re.IGNORECASE,
)

# Pharmaceutical salt / modifier suffixes (includes Synthea typo "hydrocholoride")
_SALT_SUFFIX_RE = re.compile(
    r"\s+(?:hydrochloride|hydrocholoride|hydrobromide|sodium|potassium|calcium|sulfate|"
    r"maleate|tartrate|bitartrate|mesylate|succinate|propionate|acetate|monohydrate|"
    r"bromide|chloride|fumarate|citrate|phosphate|carbonate|nitrate|besylate|tromethamine|"
    r"macrocrystals|porcine|modified|isophane|human)\b",
    re.IGNORECASE,
)

_BRACKET_BRAND_RE = re.compile(r"\s*\[[^\]]*\]")
_PAREN_GENERIC_RE = re.compile(r"^([^(]+?)\s*\(([^)]+)\)\s*$")


def _clean_single_ingredient(part: str) -> str:
    s = part.strip()
    # Handle "Pulmozyme (Dornase Alfa)"
    paren = _PAREN_GENERIC_RE.match(s)
    if paren:
        left_key = paren.group(1).strip().lower()
        if left_key in BRAND_TO_GENERIC:
            return BRAND_TO_GENERIC[left_key]
        s = paren.group(2).strip()

    s = _BRACKET_BRAND_RE.sub("", s)
    s = _LEADING_PREFIX_RE.sub("", s)
    s = _STRENGTH_START_RE.sub("", s)
    s = _TRAILING_FORM_RE.sub("", s)
    s = re.sub(r"\s+", " ", s).strip(" ,;-/")

    lower_s = s.lower()
    # Check exact brand match before stripping salts
    if lower_s in BRAND_TO_GENERIC:
        return BRAND_TO_GENERIC[lower_s]

    # Check brand prefix (e.g. "Norinyl 1+50 28 Day Pack" -> "norinyl 1+50")
    for brand, generic in BRAND_TO_GENERIC.items():
        if lower_s == brand or lower_s.startswith(brand + " "):
            return generic

    # Special case: preserve "insulin human" / "insulin lispro" / "regular insulin"
    if "insulin" in lower_s:
        if "lispro" in lower_s:
            return "insulin lispro"
        if "glargine" in lower_s:
            return "insulin glargine"
        if "aspart" in lower_s:
            return "insulin aspart"
        return "insulin human"

    # Preserve "vitamin b 12" -> "vitamin b12", "vitamin k" -> "vitamin k"
    if lower_s.startswith("vitamin b 12"):
        return "vitamin b12"

    # Preserve inorganic salts where the salt IS the active drug
    if lower_s in {"sodium chloride", "calcium carbonate", "ferrous sulfate", "potassium chloride"}:
        return lower_s

    # Strip pharmaceutical salt / formulation modifiers iteratively
    cleaned = lower_s
    while True:
        next_cleaned = _SALT_SUFFIX_RE.sub("", cleaned).strip()
        if next_cleaned == cleaned or not next_cleaned:
            break
        cleaned = next_cleaned

    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned or lower_s


# Split combination drugs on " / " (space-slash-space) or alpha-word/alpha-word (excluding dosage ratios like MG/ML, UNT/ML, MG/ACTUAT, MG/HR)
_COMBO_SPLIT_RE = re.compile(
    r"\s+/\s+|(?<=[A-Za-z]{4})/(?=[A-Za-z]{4})(?!(?:actuat|ml|mg|hr|unt|day)\b)",
    re.IGNORECASE,
)


def normalize_generic_drug_name(description: str | None) -> str | None:
    """Extract a canonical lowercase generic ingredient name from an RxNorm/Synthea drug description."""
    if not description or not description.strip():
        return None

    raw = description.strip()
    # Extract bracketed brand names before stripping in case the string is bracket-only (e.g. "[Tylenol] 500 MG")
    bracket_brands = [b.strip().lower() for b in re.findall(r"\[([^\]]+)\]", raw) if b.strip()]
    # Strip bracketed brand names at the end before splitting combinations
    no_brackets = _BRACKET_BRAND_RE.sub("", raw).strip()

    # Check if the whole string is a known brand pack (e.g., "Levora 0.15/30 28 Day Pack", "NuvaRing 0.12/0.015 ...")
    first_token_clean = _LEADING_PREFIX_RE.sub("", no_brackets).lower()
    for brand, generic in BRAND_TO_GENERIC.items():
        if first_token_clean == brand or first_token_clean.startswith(brand + " "):
            return generic

    parts = _COMBO_SPLIT_RE.split(no_brackets)
    ingredients: list[str] = []
    for p in parts:
        cleaned = _clean_single_ingredient(p)
        if cleaned and not re.fullmatch(r"[\d.\s/%+-]+", cleaned) and cleaned not in ingredients:
            ingredients.append(cleaned)

    if not ingredients and bracket_brands:
        for bb in bracket_brands:
            mapped = BRAND_TO_GENERIC.get(bb) or _clean_single_ingredient(bb)
            if mapped and mapped not in ingredients:
                ingredients.append(mapped)

    if not ingredients:
        return raw.lower()

    # Sort multi-ingredient combinations canonically so "B / A" == "A / B"
    if len(ingredients) > 1:
        ingredients = sorted(ingredients)
    return " / ".join(ingredients)


# ---------------------------------------------------------------------------
# 3. Observation Lab Unit Normalization & Plausibility Rules
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class UnitConversionSpec:
    canonical_unit: str
    # Map lowercase source unit -> (converter_fn, note_code)
    converters: dict[str, tuple[Callable[[float], float], str]]
    min_plausible: float | None = None
    max_plausible: float | None = None


def _identity(v: float) -> float:
    return v


def _ifcc_hba1c_to_ngsp(mmol_mol: float) -> float:
    """IFCC mmol/mol to NGSP %: NGSP = 0.09148 * IFCC + 2.152."""
    return round(0.09148 * mmol_mol + 2.152, 2)


def _globulin_gl_to_gdl(val: float) -> float:
    """Convert g/L to g/dL, handling the Synthea Coherent unit-label typo.

    Normal serum globulin is 2.0–4.5 g/dL (20–45 g/L). In the MITRE Coherent
    dataset, 12,773 rows for LOINC 10834-0 store g/dL-scale values (2.0–3.5)
    under the label 'g/L'. Values >= 10.0 are true g/L and divided by 10;
    values < 10.0 are corrected from the mislabeled unit without distorting scale.
    """
    if val >= 10.0:
        return round(val / 10.0, 3)
    return round(val, 3)


LOINC_UNIT_SPECS: dict[str, UnitConversionSpec] = {
    # HbA1c (%)
    "4548-4": UnitConversionSpec(
        canonical_unit="%",
        converters={
            "%": (_identity, "CANONICAL"),
            "percent": (_identity, "UNIT_SYNONYM"),
            "mmol/mol": (_ifcc_hba1c_to_ngsp, "UNIT_CONVERTED_IFCC_TO_NGSP"),
        },
        min_plausible=0.5,
        max_plausible=30.0,
    ),
    # eGFR
    "33914-3": UnitConversionSpec(
        canonical_unit="mL/min/{1.73_m2}",
        converters={
            "ml/min/{1.73_m2}": (_identity, "CANONICAL"),
            "ml/min/1.73m2": (_identity, "UNIT_SYNONYM"),
            "ml/min": (_identity, "UNIT_SYNONYM_EGFR"),
        },
        min_plausible=0.0,
        max_plausible=500.0,
    ),
    # ALT
    "1742-6": UnitConversionSpec(
        canonical_unit="U/L",
        converters={
            "u/l": (_identity, "CANONICAL"),
            "[iu]/l": (_identity, "UNIT_SYNONYM_UCUM"),
            "iu/l": (_identity, "UNIT_SYNONYM_UCUM"),
        },
        min_plausible=0.0,
        max_plausible=25000.0,
    ),
    # AST
    "1920-8": UnitConversionSpec(
        canonical_unit="U/L",
        converters={
            "u/l": (_identity, "CANONICAL"),
            "[iu]/l": (_identity, "UNIT_SYNONYM_UCUM"),
            "iu/l": (_identity, "UNIT_SYNONYM_UCUM"),
        },
        min_plausible=0.0,
        max_plausible=25000.0,
    ),
    # Alkaline Phosphatase
    "6768-6": UnitConversionSpec(
        canonical_unit="U/L",
        converters={
            "u/l": (_identity, "CANONICAL"),
            "[iu]/l": (_identity, "UNIT_SYNONYM_UCUM"),
            "iu/l": (_identity, "UNIT_SYNONYM_UCUM"),
        },
        min_plausible=0.0,
        max_plausible=10000.0,
    ),
    # Globulin
    "10834-0": UnitConversionSpec(
        canonical_unit="g/dL",
        converters={
            "g/dl": (_identity, "CANONICAL"),
            "g/l": (_globulin_gl_to_gdl, "UNIT_CONVERTED_G_L_TO_G_DL"),
        },
        min_plausible=0.0,
        max_plausible=20.0,
    ),
    # Glucose
    "2339-0": UnitConversionSpec(
        canonical_unit="mg/dL",
        converters={
            "mg/dl": (_identity, "CANONICAL"),
            "mmol/l": (lambda v: round(v * 18.0182, 2), "UNIT_CONVERTED_MMOL_TO_MGDL"),
        },
        min_plausible=0.0,
        max_plausible=2000.0,
    ),
    # Creatinine
    "38483-4": UnitConversionSpec(
        canonical_unit="mg/dL",
        converters={
            "mg/dl": (_identity, "CANONICAL"),
            "umol/l": (lambda v: round(v / 88.4, 3), "UNIT_CONVERTED_UMOL_TO_MGDL"),
            "µmol/l": (lambda v: round(v / 88.4, 3), "UNIT_CONVERTED_UMOL_TO_MGDL"),
        },
        min_plausible=0.0,
        max_plausible=200.0,
    ),
    # Total Cholesterol, LDL, HDL
    "2093-3": UnitConversionSpec(
        canonical_unit="mg/dL",
        converters={
            "mg/dl": (_identity, "CANONICAL"),
            "mmol/l": (lambda v: round(v * 38.67, 2), "UNIT_CONVERTED_MMOL_TO_MGDL"),
        },
        min_plausible=0.0,
        max_plausible=2000.0,
    ),
    "18262-6": UnitConversionSpec(
        canonical_unit="mg/dL",
        converters={
            "mg/dl": (_identity, "CANONICAL"),
            "mmol/l": (lambda v: round(v * 38.67, 2), "UNIT_CONVERTED_MMOL_TO_MGDL"),
        },
        min_plausible=0.0,
        max_plausible=1500.0,
    ),
    "2085-9": UnitConversionSpec(
        canonical_unit="mg/dL",
        converters={
            "mg/dl": (_identity, "CANONICAL"),
            "mmol/l": (lambda v: round(v * 38.67, 2), "UNIT_CONVERTED_MMOL_TO_MGDL"),
        },
        min_plausible=0.0,
        max_plausible=500.0,
    ),
    # Triglycerides
    "2571-8": UnitConversionSpec(
        canonical_unit="mg/dL",
        converters={
            "mg/dl": (_identity, "CANONICAL"),
            "mmol/l": (lambda v: round(v * 88.57, 2), "UNIT_CONVERTED_MMOL_TO_MGDL"),
        },
        min_plausible=0.0,
        max_plausible=10000.0,
    ),
    # Body Height
    "8302-2": UnitConversionSpec(
        canonical_unit="cm",
        converters={
            "cm": (_identity, "CANONICAL"),
            "m": (lambda v: round(v * 100.0, 2), "UNIT_CONVERTED_M_TO_CM"),
            "in": (lambda v: round(v * 2.54, 2), "UNIT_CONVERTED_IN_TO_CM"),
            "[in_i]": (lambda v: round(v * 2.54, 2), "UNIT_CONVERTED_IN_TO_CM"),
        },
        min_plausible=10.0,
        max_plausible=300.0,
    ),
    # Body Weight
    "29463-7": UnitConversionSpec(
        canonical_unit="kg",
        converters={
            "kg": (_identity, "CANONICAL"),
            "lb": (lambda v: round(v * 0.45359237, 2), "UNIT_CONVERTED_LB_TO_KG"),
            "[lb_av]": (lambda v: round(v * 0.45359237, 2), "UNIT_CONVERTED_LB_TO_KG"),
        },
        min_plausible=0.1,
        max_plausible=600.0,
    ),
    # Body Temperature
    "8310-5": UnitConversionSpec(
        canonical_unit="Cel",
        converters={
            "cel": (_identity, "CANONICAL"),
            "c": (_identity, "UNIT_SYNONYM"),
            "degf": (lambda v: round((v - 32.0) * 5.0 / 9.0, 2), "UNIT_CONVERTED_F_TO_C"),
            "[degf]": (lambda v: round((v - 32.0) * 5.0 / 9.0, 2), "UNIT_CONVERTED_F_TO_C"),
            "f": (lambda v: round((v - 32.0) * 5.0 / 9.0, 2), "UNIT_CONVERTED_F_TO_C"),
        },
        min_plausible=20.0,
        max_plausible=50.0,
    ),
    # Pain severity (0-10 verbal numeric rating)
    "72514-3": UnitConversionSpec(
        canonical_unit="{score}",
        converters={
            "{score}": (_identity, "CANONICAL"),
            "score": (_identity, "UNIT_SYNONYM"),
            "/10": (_identity, "UNIT_SYNONYM"),
        },
        min_plausible=0.0,
        max_plausible=10.0,
    ),
    # Blood Pressure (Systolic & Diastolic)
    "8480-6": UnitConversionSpec(
        canonical_unit="mm[Hg]",
        converters={
            "mm[hg]": (_identity, "CANONICAL"),
            "mmhg": (_identity, "UNIT_SYNONYM_UCUM"),
            "mm hg": (_identity, "UNIT_SYNONYM_UCUM"),
        },
        min_plausible=20.0,
        max_plausible=320.0,
    ),
    "8462-4": UnitConversionSpec(
        canonical_unit="mm[Hg]",
        converters={
            "mm[hg]": (_identity, "CANONICAL"),
            "mmhg": (_identity, "UNIT_SYNONYM_UCUM"),
            "mm hg": (_identity, "UNIT_SYNONYM_UCUM"),
        },
        min_plausible=10.0,
        max_plausible=220.0,
    ),
    # Heart Rate & Respiratory Rate
    "8867-4": UnitConversionSpec(
        canonical_unit="/min",
        converters={
            "/min": (_identity, "CANONICAL"),
            "bpm": (_identity, "UNIT_SYNONYM_UCUM"),
            "beats/min": (_identity, "UNIT_SYNONYM_UCUM"),
            "{beats}/min": (_identity, "UNIT_SYNONYM_UCUM"),
        },
        min_plausible=15.0,
        max_plausible=300.0,
    ),
    "9279-1": UnitConversionSpec(
        canonical_unit="/min",
        converters={
            "/min": (_identity, "CANONICAL"),
            "breaths/min": (_identity, "UNIT_SYNONYM_UCUM"),
            "{breaths}/min": (_identity, "UNIT_SYNONYM_UCUM"),
        },
        min_plausible=2.0,
        max_plausible=100.0,
    ),
    # Body Mass Index
    "39156-5": UnitConversionSpec(
        canonical_unit="kg/m2",
        converters={
            "kg/m2": (_identity, "CANONICAL"),
            "kg/m^2": (_identity, "UNIT_SYNONYM_UCUM"),
        },
        min_plausible=5.0,
        max_plausible=120.0,
    ),
    # Basic Metabolic Panel (Electrolytes & BUN)
    "2069-3": UnitConversionSpec(
        canonical_unit="mmol/L",
        converters={
            "mmol/l": (_identity, "CANONICAL"),
            "meq/l": (_identity, "UNIT_SYNONYM_UCUM"),
        },
        min_plausible=40.0,
        max_plausible=180.0,
    ),
    "6299-2": UnitConversionSpec(
        canonical_unit="mg/dL",
        converters={
            "mg/dl": (_identity, "CANONICAL"),
            "mmol/l": (lambda v: round(v * 2.801, 2), "UNIT_CONVERTED_MMOL_TO_MGDL"),
        },
        min_plausible=0.0,
        max_plausible=250.0,
    ),
    "6298-4": UnitConversionSpec(
        canonical_unit="mmol/L",
        converters={
            "mmol/l": (_identity, "CANONICAL"),
            "meq/l": (_identity, "UNIT_SYNONYM_UCUM"),
        },
        min_plausible=1.0,
        max_plausible=12.0,
    ),
    "49765-1": UnitConversionSpec(
        canonical_unit="mg/dL",
        converters={
            "mg/dl": (_identity, "CANONICAL"),
            "mmol/l": (lambda v: round(v * 4.008, 2), "UNIT_CONVERTED_MMOL_TO_MGDL"),
        },
        min_plausible=2.0,
        max_plausible=25.0,
    ),
    "20565-8": UnitConversionSpec(
        canonical_unit="mmol/L",
        converters={
            "mmol/l": (_identity, "CANONICAL"),
            "meq/l": (_identity, "UNIT_SYNONYM_UCUM"),
        },
        min_plausible=2.0,
        max_plausible=60.0,
    ),
    "2947-0": UnitConversionSpec(
        canonical_unit="mmol/L",
        converters={
            "mmol/l": (_identity, "CANONICAL"),
            "meq/l": (_identity, "UNIT_SYNONYM_UCUM"),
        },
        min_plausible=80.0,
        max_plausible=200.0,
    ),
    # Hepatic & Hematology Panel (Albumin, Bilirubin, CBC)
    "1751-7": UnitConversionSpec(
        canonical_unit="g/dL",
        converters={
            "g/dl": (_identity, "CANONICAL"),
            "g/l": (lambda v: round(v / 10.0, 2), "UNIT_CONVERTED_G_L_TO_G_DL"),
        },
        min_plausible=0.5,
        max_plausible=12.0,
    ),
    "1975-2": UnitConversionSpec(
        canonical_unit="mg/dL",
        converters={
            "mg/dl": (_identity, "CANONICAL"),
            "umol/l": (lambda v: round(v / 17.1, 2), "UNIT_CONVERTED_UMOL_TO_MGDL"),
            "µmol/l": (lambda v: round(v / 17.1, 2), "UNIT_CONVERTED_UMOL_TO_MGDL"),
        },
        min_plausible=0.0,
        max_plausible=60.0,
    ),
    "718-7": UnitConversionSpec(
        canonical_unit="g/dL",
        converters={
            "g/dl": (_identity, "CANONICAL"),
            "g/l": (lambda v: round(v / 10.0, 2), "UNIT_CONVERTED_G_L_TO_G_DL"),
        },
        min_plausible=1.0,
        max_plausible=30.0,
    ),
    "777-3": UnitConversionSpec(
        canonical_unit="10*3/uL",
        converters={
            "10*3/ul": (_identity, "CANONICAL"),
            "k/ul": (_identity, "UNIT_SYNONYM_UCUM"),
            "10^3/ul": (_identity, "UNIT_SYNONYM_UCUM"),
            "10*9/l": (_identity, "UNIT_SYNONYM_UCUM"),
        },
        min_plausible=0.0,
        max_plausible=3000.0,
    ),
    "789-8": UnitConversionSpec(
        canonical_unit="10*6/uL",
        converters={
            "10*6/ul": (_identity, "CANONICAL"),
            "m/ul": (_identity, "UNIT_SYNONYM_UCUM"),
            "10^6/ul": (_identity, "UNIT_SYNONYM_UCUM"),
            "10*12/l": (_identity, "UNIT_SYNONYM_UCUM"),
        },
        min_plausible=0.5,
        max_plausible=15.0,
    ),
    "6690-2": UnitConversionSpec(
        canonical_unit="10*3/uL",
        converters={
            "10*3/ul": (_identity, "CANONICAL"),
            "k/ul": (_identity, "UNIT_SYNONYM_UCUM"),
            "10^3/ul": (_identity, "UNIT_SYNONYM_UCUM"),
            "10*9/l": (_identity, "UNIT_SYNONYM_UCUM"),
        },
        min_plausible=0.0,
        max_plausible=500.0,
    ),
}


def normalize_lab_observation(
    code: str,
    raw_value: str | None,
    raw_unit: str | None,
    obs_type: str | None,
) -> tuple[float | None, str | None, str, str | None]:
    """Normalize a single observation value & unit.

    Returns (numeric_value, canonical_unit, action_code, error_code).
    For text observations, numeric_value is None and error_code is None.
    """
    otype = (obs_type or "").strip().lower()
    if otype == "text":
        return None, (raw_unit.strip() if raw_unit and raw_unit.strip() else None), "TEXT_PASSTHROUGH", None

    if raw_value is None or not raw_value.strip():
        return None, None, "REJECTED", "MISSING_OBSERVATION_VALUE"

    try:
        val = float(raw_value.strip())
    except ValueError:
        return None, None, "REJECTED", "NON_NUMERIC_VALUE"
    if not math.isfinite(val):
        return None, None, "REJECTED", "NON_NUMERIC_VALUE"

    unit_clean = (raw_unit or "").strip()
    unit_key = unit_clean.lower()

    spec = LOINC_UNIT_SPECS.get(code)
    if spec is not None:
        if not unit_key:
            return None, None, "REJECTED", "MISSING_REQUIRED_UNIT"
        if unit_key not in spec.converters:
            return None, None, "REJECTED", "INCOMPATIBLE_LAB_UNIT"
        conv_fn, action = spec.converters[unit_key]
        converted = conv_fn(val)
        if code == "10834-0" and unit_key == "g/l" and val < 10.0:
            action = "UNIT_RELABELED_SYNTHEA_GLOBULIN"
        if spec.min_plausible is not None and converted < spec.min_plausible:
            return None, None, "REJECTED", "IMPLAUSIBLE_LAB_VALUE"
        if spec.max_plausible is not None and converted > spec.max_plausible:
            return None, None, "REJECTED", "IMPLAUSIBLE_LAB_VALUE"
        return converted, spec.canonical_unit, action, None

    # Generic numeric observation without custom LOINC conversion spec
    return val, (unit_clean or None), "CANONICAL", None
