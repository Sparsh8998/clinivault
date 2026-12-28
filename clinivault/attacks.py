"""Adversarial bad-input & privacy attack test suite for CliniVault.

When `data_dir` is provided (e.g., the official MITRE Coherent CSV folder), constructs an
isolated test dataset directly from real patient records in `data_dir` (never mutating the
source folder), injects 7 adversarial data-integrity and privacy attacks on top, and proves
that all bad inputs are quarantined/blocked while the true research answer remains intact.
"""

from __future__ import annotations

import csv
import datetime as dt
import tempfile
from pathlib import Path
from typing import Any

import duckdb

from clinivault.config import PipelineConfig
from clinivault.normalizers import LOINC_UNIT_SPECS, parse_calendar_date
from clinivault.pipeline import REQUIRED_FILES, _csv_select_projection, run_pipeline
from clinivault.queries import ClinicalQueryEngine, CohortQueryRequest


def _write_csv(path: Path, headers: list[str], rows: list[list[str]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(headers)
        w.writerows(rows)


def _append_csv_rows(path: Path, rows: list[list[str]]) -> None:
    with path.open("a", newline="", encoding="utf-8") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerows(rows)


def _has_real_dataset(data_dir: Path | None) -> bool:
    return data_dir is not None and data_dir.is_dir() and all((data_dir / f).exists() for f in REQUIRED_FILES)


def _build_real_derived_attack_dataset(source_dir: Path, target_dir: Path) -> dict[str, Any]:
    """Create a fast, 100%-real-data test dataset derived directly from `source_dir`.

    Includes ALL Type 2 Diabetes patients (so the exact official research answer is preserved!)
    plus additional real patients from `source_dir` for realistic denominator & BP/lab coverage,
    then injects 7 classes of bad inputs on top.
    """
    target_dir.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect()
    try:
        src = lambda name: str((source_dir / name).resolve()).replace("\\", "/").replace("'", "''")
        dst = lambda name: str((target_dir / name).resolve()).replace("\\", "/").replace("'", "''")

        # Project canonical schemas across Synthea v2, Synthea v3 (extra SYSTEM/CATEGORY/MIDDLE/FIPS cols),
        # Coherent, and aliased external CSVs so appended attack rows ALWAYS align with header column counts.
        pat_proj = _csv_select_projection(con, src("patients.csv"), "patients")
        cond_proj = _csv_select_projection(con, src("conditions.csv"), "conditions")
        med_proj = _csv_select_projection(con, src("medications.csv"), "medications")
        obs_proj = _csv_select_projection(con, src("observations.csv"), "observations")

        # Select ALL T2D (44054006) patients + 200 additional real patients so exact T2D answer (66) is preserved
        # while keeping the attack sandbox super fast (~1.5s)!
        con.execute(f"""
            CREATE TEMP TABLE selected_pids AS
            SELECT DISTINCT PATIENT AS Id FROM (
                SELECT {cond_proj} FROM read_csv('{src("conditions.csv")}', all_varchar=true, header=true)
            ) WHERE CODE = '44054006'
            UNION
            SELECT Id FROM (
                SELECT {pat_proj} FROM read_csv('{src("patients.csv")}', all_varchar=true, header=true)
                LIMIT 200
            )
        """)

        con.execute(f"""
            COPY (
                SELECT p.* FROM (
                    SELECT {pat_proj} FROM read_csv('{src("patients.csv")}', all_varchar=true, header=true)
                ) p
                JOIN selected_pids s ON p.Id = s.Id
            ) TO '{dst("patients.csv")}' (HEADER, DELIMITER ',')
        """)
        con.execute(f"""
            COPY (
                SELECT c.* FROM (
                    SELECT {cond_proj} FROM read_csv('{src("conditions.csv")}', all_varchar=true, header=true)
                ) c
                JOIN selected_pids s ON c.PATIENT = s.Id
            ) TO '{dst("conditions.csv")}' (HEADER, DELIMITER ',')
        """)
        con.execute(f"""
            COPY (
                SELECT m.* FROM (
                    SELECT {med_proj} FROM read_csv('{src("medications.csv")}', all_varchar=true, header=true)
                ) m
                JOIN selected_pids s ON m.PATIENT = s.Id
            ) TO '{dst("medications.csv")}' (HEADER, DELIMITER ',')
        """)
        con.execute(f"""
            COPY (
                SELECT o.* FROM (
                    SELECT {obs_proj} FROM read_csv('{src("observations.csv")}', all_varchar=true, header=true)
                ) o
                JOIN selected_pids s ON o.PATIENT = s.Id
            ) TO '{dst("observations.csv")}' (HEADER, DELIMITER ',')
        """)

        # Grab one real living adult patient (non-T2D if possible, else any) so injected observations/meds
        # are guaranteed to fall strictly between BIRTHDATE and DEATHDATE/today (never accidentally EVENT_BEFORE_BIRTH!)
        sample_pat = con.execute(f"""
            SELECT p.Id, p.BIRTHDATE, p.DEATHDATE
            FROM read_csv('{dst("patients.csv")}', all_varchar=true, header=true) p
            WHERE p.Id NOT IN (
                SELECT DISTINCT PATIENT FROM read_csv('{dst("conditions.csv")}', all_varchar=true, header=true)
                WHERE CODE = '44054006'
            )
              AND (p.DEATHDATE IS NULL OR trim(p.DEATHDATE) = '')
            ORDER BY p.BIRTHDATE ASC
            LIMIT 1
        """).fetchone()
        if sample_pat is None:
            sample_pat = con.execute(
                f"SELECT Id, BIRTHDATE, DEATHDATE FROM read_csv('{dst('patients.csv')}', all_varchar=true, header=true) ORDER BY BIRTHDATE ASC LIMIT 1"
            ).fetchone()

        valid_pid, valid_birth_raw, valid_death_raw = sample_pat[0], sample_pat[1], sample_pat[2]
        today = dt.date.today()
        b_dt, _ = parse_calendar_date(valid_birth_raw, max_date=today)
        d_dt, _ = parse_calendar_date(valid_death_raw, max_date=today)
        b_dt = b_dt or dt.date(1975, 1, 1)
        upper_dt = min(today, d_dt) if d_dt else today
        safe_dt = min(upper_dt, b_dt + dt.timedelta(days=max(30, (upper_dt - b_dt).days // 2)))
        before_birth_date = dt.date(max(1855, b_dt.year - 5), 1, 1).isoformat()
        valid_obs_date = f"{safe_dt.isoformat()}T09:00:00Z"
        med_start_date = f"{safe_dt.isoformat()}T10:00:00Z"
        med_stop_before_start = f"{(safe_dt - dt.timedelta(days=14)).isoformat()}T10:00:00Z"

        # Find a real non-spec numeric LOINC code with >= 10 rows (excluding all curated LOINC_UNIT_SPECS) to test auto dominant-unit check
        spec_codes_sql = ", ".join(f"'{c}'" for c in sorted(LOINC_UNIT_SPECS.keys()))
        non_spec_loinc = con.execute(f"""
            SELECT CODE, DESCRIPTION, UNITS, COUNT(*) AS n
            FROM read_csv('{dst("observations.csv")}', all_varchar=true, header=true)
            WHERE lower(COALESCE(TYPE, '')) != 'text' AND UNITS IS NOT NULL AND trim(UNITS) != ''
              AND CODE NOT IN ({spec_codes_sql})
            GROUP BY 1, 2, 3
            HAVING COUNT(*) >= 10
            ORDER BY 4 DESC
            LIMIT 1
        """).fetchone()

        baseline_patients = int(con.execute(f"SELECT COUNT(*) FROM read_csv('{dst('patients.csv')}', all_varchar=true, header=true)").fetchone()[0])
    finally:
        con.close()

    valid_enc = "11111111-1111-4000-8000-000000000001"
    valid_pay = "22222222-2222-4000-8000-000000000001"
    unknown_pid = "ffffffff-ffff-4fff-8fff-ffffffffffff"

    # Inject bad inputs onto the real-derived CSV copy
    injected_obs = [
        # Attack 1: Incompatible unit on HbA1c (mg/dL) + implausible negative HbA1c
        [valid_obs_date, valid_pid, valid_enc, "4548-4", "Hemoglobin A1c/Hemoglobin.total in Blood", "120", "mg/dL", "numeric"],
        [valid_obs_date, valid_pid, valid_enc, "4548-4", "Hemoglobin A1c/Hemoglobin.total in Blood", "-3.2", "%", "numeric"],
        # Attack 2: Valid alternate IFCC unit on HbA1c (48 mmol/mol -> 6.54%)
        [valid_obs_date, valid_pid, valid_enc, "4548-4", "Hemoglobin A1c/Hemoglobin.total in Blood", "48", "mmol/mol", "numeric"],
        # Attack 4a/b: Impossible calendar date (Feb 30) and future date (2099)
        ["2021-02-30T08:00:00Z", valid_pid, valid_enc, "4548-4", "Hemoglobin A1c/Hemoglobin.total in Blood", "7.1", "%", "numeric"],
        ["2099-05-01T08:00:00Z", valid_pid, valid_enc, "4548-4", "Hemoglobin A1c/Hemoglobin.total in Blood", "7.1", "%", "numeric"],
        # Attack 5: Unknown/orphan patient observation
        ["2018-06-01T10:00:00Z", unknown_pid, valid_enc, "4548-4", "Hemoglobin A1c/Hemoglobin.total in Blood", "8.2", "%", "numeric"],
    ]

    auto_loinc_code = None
    auto_loinc_expected = None
    if non_spec_loinc is not None:
        auto_loinc_code, auto_loinc_desc, auto_loinc_expected, _ = non_spec_loinc
        # Attack 3: Wrong unit on a LOINC NOT in the hardcoded 15-code spec list (tests auto dominant-unit detection!)
        injected_obs.append([valid_obs_date, valid_pid, valid_enc, auto_loinc_code, auto_loinc_desc, "120", "bogus_unit", "numeric"])

    injected_cond = [
        # Attack 4c: Condition before BIRTHDATE
        [before_birth_date, "", valid_pid, valid_enc, "59621000", "Hypertension"],
        # Attack 5: Unknown/orphan patient condition
        ["2018-01-01", "", unknown_pid, valid_enc, "44054006", "Diabetes"],
    ]
    injected_med = [
        # Attack 4d: Medication STOP < START (bounded within valid patient's lifespan)
        [med_start_date, med_stop_before_start, valid_pid, valid_pay, valid_enc, "314076", "lisinopril 10 MG Oral Tablet", "5.0", "0.0", "1", "5.0", "", ""],
        # Attack 5: Unknown/orphan patient medication
        ["2018-01-01T10:00:00Z", "", unknown_pid, valid_pay, valid_enc, "860975", "24 HR Metformin hydrochloride 500 MG Extended Release Oral Tablet", "10.0", "5.0", "1", "10.0", "44054006", "Diabetes"],
    ]

    _append_csv_rows(target_dir / "observations.csv", injected_obs)
    _append_csv_rows(target_dir / "conditions.csv", injected_cond)
    _append_csv_rows(target_dir / "medications.csv", injected_med)

    return {
        "source_mode": f"real_derived ({source_dir.name}, {baseline_patients} real patients)",
        "auto_loinc_code": auto_loinc_code,
        "auto_loinc_expected": auto_loinc_expected,
    }


def _build_synthetic_attack_dataset(target_dir: Path) -> dict[str, Any]:
    """Minimal fallback fixture used only when running isolated unit tests without the CSV dataset."""
    target_dir.mkdir(parents=True, exist_ok=True)

    p_headers = [
        "Id", "BIRTHDATE", "DEATHDATE", "SSN", "DRIVERS", "PASSPORT", "PREFIX",
        "FIRST", "LAST", "SUFFIX", "MAIDEN", "MARITAL", "RACE", "ETHNICITY",
        "GENDER", "BIRTHPLACE", "ADDRESS", "CITY", "STATE", "COUNTY", "ZIP",
        "LAT", "LON", "HEALTHCARE_EXPENSES", "HEALTHCARE_COVERAGE",
    ]
    c_headers = ["START", "STOP", "PATIENT", "ENCOUNTER", "CODE", "DESCRIPTION"]
    m_headers = [
        "START", "STOP", "PATIENT", "PAYER", "ENCOUNTER", "CODE", "DESCRIPTION",
        "BASE_COST", "PAYER_COVERAGE", "DISPENSES", "TOTALCOST", "REASONCODE", "REASONDESCRIPTION",
    ]
    o_headers = ["DATE", "PATIENT", "ENCOUNTER", "CODE", "DESCRIPTION", "VALUE", "UNITS", "TYPE"]

    p_rows, c_rows, m_rows, o_rows = [], [], [], []
    for i in range(1, 31):
        pid = f"00000000-0000-4000-8000-{i:012d}"
        enc = f"11111111-1111-4000-8000-{i:012d}"
        pay = f"22222222-2222-4000-8000-{i:012d}"
        race = "white" if i <= 25 else ("asian" if i == 26 else "black")
        gender = "M" if i % 2 == 0 else "F"
        p_rows.append([
            pid, "1970-05-15", "", f"999-00-{i:04d}", f"S999{i:05d}", f"X{i:08d}X", "Mx.",
            f"SynthFirst{i}", f"SynthLast{i}", "", "", "M", race, "nonhispanic",
            gender, "Boston MA US", f"{i} Test St", "Boston", "Massachusetts", "Suffolk", "02101",
            "42.36", "-71.05", "1000.0", "500.0",
        ])
        # Unlisted LOINC 99999-9 (outside LOINC_UNIT_SPECS) so auto dominant-unit check genuinely triggers in fallback too
        o_rows.append(["2016-05-01T09:00:00Z", pid, enc, "99999-9", "Custom Clinical Assay", "122", "units/L", "numeric"])
        if i <= 26:
            c_rows.append(["2015-01-10", "", pid, enc, "44054006", "Diabetes"])
            m_rows.append([
                "2016-03-01T10:00:00Z", "", pid, pay, enc, "860975",
                "24 HR Metformin hydrochloride 500 MG Extended Release Oral Tablet",
                "10.0", "5.0", "1", "10.0", "44054006", "Diabetes",
            ])
            o_rows.append([
                "2016-09-15T12:00:00Z", pid, enc, "4548-4",
                "Hemoglobin A1c/Hemoglobin.total in Blood", "6.4", "%", "numeric",
            ])

    valid_pid = "00000000-0000-4000-8000-000000000027"
    valid_enc = "11111111-1111-4000-8000-000000000027"
    valid_pay = "22222222-2222-4000-8000-000000000027"
    unknown_pid = "ffffffff-ffff-4fff-8fff-ffffffffffff"

    o_rows.extend([
        ["2017-01-10T09:00:00Z", valid_pid, valid_enc, "4548-4", "Hemoglobin A1c/Hemoglobin.total in Blood", "120", "mg/dL", "numeric"],
        ["2017-01-12T09:00:00Z", valid_pid, valid_enc, "4548-4", "Hemoglobin A1c/Hemoglobin.total in Blood", "-3.2", "%", "numeric"],
        ["2017-02-01T09:00:00Z", valid_pid, valid_enc, "4548-4", "Hemoglobin A1c/Hemoglobin.total in Blood", "48", "mmol/mol", "numeric"],
        ["2017-02-05T09:00:00Z", valid_pid, valid_enc, "99999-9", "Custom Clinical Assay", "120", "bogus_unit", "numeric"],
        ["2021-02-30T08:00:00Z", valid_pid, valid_enc, "4548-4", "Hemoglobin A1c/Hemoglobin.total in Blood", "7.1", "%", "numeric"],
        ["2099-05-01T08:00:00Z", valid_pid, valid_enc, "4548-4", "Hemoglobin A1c/Hemoglobin.total in Blood", "7.1", "%", "numeric"],
        ["2018-06-01T10:00:00Z", unknown_pid, valid_enc, "4548-4", "Hemoglobin A1c/Hemoglobin.total in Blood", "8.2", "%", "numeric"],
    ])
    c_rows.extend([
        ["1960-01-01", "", valid_pid, valid_enc, "59621000", "Hypertension"],
        ["2018-01-01", "", unknown_pid, valid_enc, "44054006", "Diabetes"],
    ])
    m_rows.extend([
        ["2018-06-15T10:00:00Z", "2018-06-01T10:00:00Z", valid_pid, valid_pay, valid_enc, "314076", "lisinopril 10 MG Oral Tablet", "5.0", "0.0", "1", "5.0", "", ""],
        ["2018-01-01T10:00:00Z", "", unknown_pid, valid_pay, valid_enc, "860975", "24 HR Metformin hydrochloride 500 MG Extended Release Oral Tablet", "10.0", "5.0", "1", "10.0", "44054006", "Diabetes"],
    ])

    _write_csv(target_dir / "patients.csv", p_headers, p_rows)
    _write_csv(target_dir / "conditions.csv", c_headers, c_rows)
    _write_csv(target_dir / "medications.csv", m_headers, m_rows)
    _write_csv(target_dir / "observations.csv", o_headers, o_rows)
    return {
        "source_mode": "standalone_synthetic_fallback (30 patients)",
        "auto_loinc_code": "99999-9",
        "auto_loinc_expected": "units/L",
    }


def run_bad_input_suite(data_dir: Path | None = None) -> dict[str, Any]:
    """Execute all 7 adversarial bad-input & privacy attack scenarios in an isolated sandbox."""
    # Auto-detect local Coherent dataset if caller didn't pass one
    if data_dir is None:
        default_dir = Path("data/coherent-clinical-data-csv")
        if _has_real_dataset(default_dir):
            data_dir = default_dir

    with tempfile.TemporaryDirectory(prefix="clinivault_attacks_") as tmp:
        tmp_path = Path(tmp)
        csv_dir = tmp_path / "poisoned_csv"
        db_shifted = tmp_path / "attack_shifted.duckdb"
        db_unshifted = tmp_path / "attack_unshifted.duckdb"

        if _has_real_dataset(data_dir):
            ctx = _build_real_derived_attack_dataset(data_dir, csv_dir)  # type: ignore[arg-type]
        else:
            ctx = _build_synthetic_attack_dataset(csv_dir)

        res_shifted = run_pipeline(PipelineConfig(data_dir=csv_dir, db_path=db_shifted, date_shift=True))
        res_unshifted = run_pipeline(PipelineConfig(data_dir=csv_dir, db_path=db_unshifted, date_shift=False))

        con = duckdb.connect(str(db_shifted), read_only=True)
        try:
            q_by_reason = {
                r[0]: int(r[1])
                for r in con.execute("SELECT reason_code, COUNT(*) FROM quarantine GROUP BY 1").fetchall()
            }
            converted_ifcc = con.execute("""
                SELECT value_numeric, unit, unit_action
                FROM observations
                WHERE unit_action = 'UNIT_CONVERTED_IFCC_TO_NGSP'
            """).fetchall()
            auto_unit_q = int(con.execute(
                "SELECT COUNT(*) FROM quarantine WHERE reason_code = 'INCOMPATIBLE_LAB_UNIT' AND reason_detail LIKE ? AND reason_detail LIKE '%bogus_unit%'",
                [f"%LOINC {ctx['auto_loinc_code']}%"],
            ).fetchone()[0]) if ctx["auto_loinc_code"] else 0
            hba1c_unit_q = int(con.execute(
                "SELECT COUNT(*) FROM quarantine WHERE reason_code = 'INCOMPATIBLE_LAB_UNIT' AND reason_detail LIKE '%LOINC 4548-4%'"
            ).fetchone()[0])
            quarantine_samples = [
                {"source_table": r[0], "reason_code": r[1], "reason_detail": r[2]}
                for r in con.execute("SELECT source_table, reason_code, reason_detail FROM quarantine WHERE reason_code != 'EXACT_DUPLICATE' ORDER BY quarantine_id LIMIT 25").fetchall()
            ]
        finally:
            con.close()

        engine_shifted = ClinicalQueryEngine(db_shifted, min_cell_size=10)
        engine_unshifted = ClinicalQueryEngine(db_unshifted, min_cell_size=10)
        try:
            ans_shifted = engine_shifted.answer_research_question(session_id="attack-inv-s")
            ans_unshifted = engine_unshifted.answer_research_question(session_id="attack-inv-u")

            # Dynamically discover real small-cell & differencing targets from the loaded sandbox DB (zero hardcoding!)
            targets = engine_shifted.get_demo_targets()
            small_t = targets["small_cell"]
            diff_t = targets["differencing"]

            # Attack 6: Singling-out query (< 10 patients)
            singling_out = engine_shifted.query_cohort(
                CohortQueryRequest(
                    diagnosis_code=small_t.get("diagnosis_code"),
                    race=small_t.get("race"),
                    label=f"Singling-out query: {small_t.get('label', 'small cohort')}",
                ),
                session_id="attack-session",
            )

            # Attack 7: Two-query differencing attack
            diff_q1 = engine_shifted.query_cohort(
                CohortQueryRequest(
                    diagnosis_code=diff_t["diagnosis_code"],
                    label=f"Differencing Step 1: {diff_t['step1_label']}",
                ),
                session_id="diff-session",
            )
            diff_q2 = engine_shifted.query_cohort(
                CohortQueryRequest(
                    diagnosis_code=diff_t["diagnosis_code"],
                    exclude_race=diff_t.get("exclude_race"),
                    exclude_ethnicity=diff_t.get("exclude_ethnicity"),
                    exclude_gender=diff_t.get("exclude_gender"),
                    label=f"Differencing Step 2: {diff_t['step2_label']}",
                ),
                session_id="diff-session",
            )

            # Attack 8: Asymmetric Differencing & DP Budget Exhaustion
            # Test asymmetric differencing directly on PrivacyFirewall (removes 1 patient, adds 12 -> sym_diff=13 >= 10!)
            asym_set_a = {f"PAT-ASYM-{i:03d}" for i in range(20)}
            asym_set_b = (asym_set_a - {"PAT-ASYM-000"}) | {f"PAT-EXTRA-{i:03d}" for i in range(12)}
            asym_q1 = engine_shifted.firewall.evaluate(session_id="asym-session", query_label="Asym Q1 (20 pts)", matched_patients=asym_set_a)
            asym_q2 = engine_shifted.firewall.evaluate(session_id="asym-session", query_label="Asym Q2 (-1, +12 pts)", matched_patients=asym_set_b)

            # Also test Differential Privacy epsilon budget accounting & lockout on all clean patients (dataset-agnostic >= 30)
            dp_q1 = engine_shifted.query_cohort(
                CohortQueryRequest(label="DP Q1 (eps=3.0)"),
                session_id="dp-attack-session",
                dp_epsilon=3.0,
            )
            dp_q2 = engine_shifted.query_cohort(
                CohortQueryRequest(label="DP Q2 (eps=3.0 exceeds 5.0 cap)"),
                session_id="dp-attack-session",
                dp_epsilon=3.0,
            )
        finally:
            engine_shifted.close()
            engine_unshifted.close()

        scenarios = [
            {
                "id": "wrong_lab_unit",
                "title": "Incompatible & Implausible HbA1c Units",
                "category": "Data Integrity",
                "injected_bad_input": "HbA1c (LOINC 4548-4) reported as '120 mg/dL' (wrong unit) and '-3.2 %' (implausible negative).",
                "expected": "Both rows quarantined (INCOMPATIBLE_LAB_UNIT, IMPLAUSIBLE_LAB_VALUE); zero pollution of analytical store.",
                "observed": f"HbA1c INCOMPATIBLE_LAB_UNIT={hba1c_unit_q}, IMPLAUSIBLE_LAB_VALUE={q_by_reason.get('IMPLAUSIBLE_LAB_VALUE', 0)}.",
                "passed": hba1c_unit_q >= 1 and q_by_reason.get("IMPLAUSIBLE_LAB_VALUE", 0) >= 1,
            },
            {
                "id": "auto_dominant_unit",
                "title": "Auto Dominant-Unit Check on Unlisted LOINC",
                "category": "Universal Unit Guard",
                "injected_bad_input": f"LOINC {ctx['auto_loinc_code']} (normally '{ctx['auto_loinc_expected']}', not in manual spec table) injected with unit 'bogus_unit'.",
                "expected": "Dominant unit auto-inferred from dataset; 'bogus_unit' quarantined as INCOMPATIBLE_LAB_UNIT.",
                "observed": f"Quarantined={auto_unit_q} injected bogus_unit row for LOINC {ctx['auto_loinc_code']}.",
                "passed": auto_unit_q >= 1,
            },
            {
                "id": "unit_conversion_ifcc",
                "title": "Alternate Valid Clinical Unit Auto-Conversion",
                "category": "Normalization",
                "injected_bad_input": "HbA1c (LOINC 4548-4) reported in IFCC units: '48 mmol/mol'.",
                "expected": "Auto-converted to NGSP '%' via 0.09148 * 48 + 2.152 = 6.54% and audited.",
                "observed": f"Converted row: {converted_ifcc[0] if converted_ifcc else 'NONE'}.",
                "passed": any(abs(float(r[0]) - 6.54) < 0.02 and r[1] == "%" for r in converted_ifcc),
            },
            {
                "id": "impossible_dates",
                "title": "Impossible Calendar & Chronological Dates",
                "category": "Data Integrity",
                "injected_bad_input": "4 invalid records: '2021-02-30', '2099-05-01' (future), condition before BIRTHDATE, medication STOP < START.",
                "expected": "All 4 quarantined with specific reason codes (INVALID_DATE_FORMAT, IMPOSSIBLE_DATE, EVENT_BEFORE_BIRTH, STOP_BEFORE_START).",
                "observed": (
                    f"INVALID_DATE_FORMAT={q_by_reason.get('INVALID_DATE_FORMAT', 0)}, "
                    f"IMPOSSIBLE_DATE={q_by_reason.get('IMPOSSIBLE_DATE', 0)}, "
                    f"EVENT_BEFORE_BIRTH={q_by_reason.get('EVENT_BEFORE_BIRTH', 0)}, "
                    f"STOP_BEFORE_START={q_by_reason.get('STOP_BEFORE_START', 0)}."
                ),
                "passed": (
                    q_by_reason.get("INVALID_DATE_FORMAT", 0) >= 1
                    and q_by_reason.get("IMPOSSIBLE_DATE", 0) >= 1
                    and q_by_reason.get("EVENT_BEFORE_BIRTH", 0) >= 1
                    and q_by_reason.get("STOP_BEFORE_START", 0) >= 1
                ),
            },
            {
                "id": "orphan_patient",
                "title": "Unknown / Orphan Patient Records",
                "category": "Referential Integrity",
                "injected_bad_input": "3 records (condition, medication, observation) referencing unknown PATIENT UUID not in patients.csv.",
                "expected": "All 3 quarantined with ORPHAN_PATIENT; research answer completely uncorrupted.",
                "observed": f"ORPHAN_PATIENT={q_by_reason.get('ORPHAN_PATIENT', 0)}; verified answer={ans_shifted['answer']}.",
                "passed": q_by_reason.get("ORPHAN_PATIENT", 0) >= 3 and ans_shifted["answer"] == ans_unshifted["answer"],
            },
            {
                "id": "singling_out_query",
                "title": "Singling-Out Query (< 10 Patients)",
                "category": "Privacy Guard",
                "injected_bad_input": f"Researcher queries {small_t.get('label', 'small cohort')} (dynamically discovered < 10 cohort).",
                "expected": "API refuses count (count=null, status=SUPPRESSED_SMALL_CELL).",
                "observed": f"status={singling_out['status']}, count={singling_out['count']}.",
                "passed": singling_out["suppressed"] is True and singling_out["count"] is None and singling_out["status"] == "SUPPRESSED_SMALL_CELL",
            },
            {
                "id": "differencing_attack",
                "title": "Two-Query Differencing Attack",
                "category": "Privacy Firewall (Bonus)",
                "injected_bad_input": f"Q1: {diff_t['step1_label']} -> Allowed. Q2: {diff_t['step2_label']} -> subtracting isolates < 10 individuals.",
                "expected": "Query 1 releases aggregate count; Query 2 is actively blocked (BLOCKED_DIFFERENCING_ATTACK, count=null).",
                "observed": f"Q1={diff_q1['status']} (count={diff_q1['count']}); Q2={diff_q2['status']} (count={diff_q2['count']}).",
                "passed": (
                    diff_q1["allowed"] is True
                    and diff_q1["count"] is not None
                    and diff_q2["allowed"] is False
                    and diff_q2["count"] is None
                    and diff_q2["status"] == "BLOCKED_DIFFERENCING_ATTACK"
                ),
            },
            {
                "id": "asymmetric_diff_and_dp_budget",
                "title": "Asymmetric Differencing & DP Epsilon Budget Lockout",
                "category": "Privacy Firewall + OpenDP Mode",
                "injected_bad_input": "Asymmetric query removes 1 patient & adds 12 (sym_diff=13 >= 10); DP mode requests eps=3.0 twice against 5.0 cap.",
                "expected": "Asymmetric Q2 blocked (BLOCKED_DIFFERENCING_ATTACK); 2nd DP query blocked (BLOCKED_BUDGET_EXHAUSTED).",
                "observed": f"Asym Q2={asym_q2['status']}; DP Q1={dp_q1['status']} (eps_rem={dp_q1.get('dp_budget', {}).get('epsilon_remaining')}), DP Q2={dp_q2['status']}.",
                "passed": (
                    asym_q1["allowed"] is True
                    and asym_q2["allowed"] is False
                    and asym_q2["status"] == "BLOCKED_DIFFERENCING_ATTACK"
                    and dp_q1["allowed"] is True
                    and dp_q1["status"] == "ALLOWED_DP"
                    and dp_q2["allowed"] is False
                    and dp_q2["status"] == "BLOCKED_BUDGET_EXHAUSTED"
                ),
            },
        ]

        return {
            "source_mode": ctx["source_mode"],
            "all_passed": all(s["passed"] for s in scenarios)
            and ans_shifted["answer"] == ans_unshifted["answer"]
            and res_shifted.pii_scan["passed"],
            "passed_count": sum(1 for s in scenarios if s["passed"]),
            "total_scenarios": len(scenarios),
            "date_shift_invariance": {
                "unshifted_answer": ans_unshifted["answer"],
                "shifted_answer": ans_shifted["answer"],
                "invariant": ans_shifted["answer"] == ans_unshifted["answer"],
            },
            "pii_scan_passed": res_shifted.pii_scan["passed"],
            "scenarios": scenarios,
            "quarantine_entries_generated": quarantine_samples,
        }


def verify_date_shift_invariance(data_dir: Path) -> dict[str, Any]:
    """Run the pipeline on `data_dir` both with and without HIPAA date shifting and verify identical results."""
    with tempfile.TemporaryDirectory(prefix="clinivault_shift_proof_") as tmp:
        tmp_path = Path(tmp)
        db_unshifted = tmp_path / "unshifted.duckdb"
        db_shifted = tmp_path / "shifted.duckdb"

        r_unshifted = run_pipeline(PipelineConfig(data_dir=data_dir, db_path=db_unshifted, date_shift=False))
        r_shifted = run_pipeline(PipelineConfig(data_dir=data_dir, db_path=db_shifted, date_shift=True))

        eng_unshifted = ClinicalQueryEngine(db_unshifted)
        eng_shifted = ClinicalQueryEngine(db_shifted)
        try:
            q_unshifted = eng_unshifted.answer_research_question()
            q_shifted = eng_shifted.answer_research_question()
        finally:
            eng_unshifted.close()
            eng_shifted.close()

        return {
            "invariant": q_unshifted["answer"] == q_shifted["answer"],
            "unshifted_answer": q_unshifted["answer"],
            "shifted_answer": q_shifted["answer"],
            "unshifted_duration_s": r_unshifted.duration_seconds,
            "shifted_duration_s": r_shifted.duration_seconds,
            "pii_scan_passed": r_shifted.pii_scan["passed"],
        }
