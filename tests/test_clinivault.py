"""Comprehensive unit, integration, privacy, and reusability test suite for CliniVault."""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import json
from pathlib import Path

import duckdb
import pytest
from fastapi.testclient import TestClient

from clinivault.api import create_app
from clinivault.attacks import _build_synthetic_attack_dataset, run_bad_input_suite
from clinivault.config import PipelineConfig
from clinivault.normalizers import (
    normalize_generic_drug_name,
    normalize_lab_observation,
    parse_calendar_date,
)
from clinivault.pipeline import run_pipeline
from clinivault.privacy import (
    PrivacyFirewall,
    apply_disclosure_control_to_breakdown,
    patient_date_shift_days,
    pseudonymize_id,
    scan_text_for_pii,
)
from clinivault.queries import ClinicalQueryEngine, CohortQueryRequest


# ---------------------------------------------------------------------------
# 1. Normalizer Unit Tests
# ---------------------------------------------------------------------------

def test_parse_calendar_date_formats_and_errors():
    assert parse_calendar_date("1985-07-14") == (dt.date(1985, 7, 14), None)
    assert parse_calendar_date("2016-03-01T23:55:00Z") == (dt.date(2016, 3, 1), None)
    assert parse_calendar_date("") == (None, None)
    assert parse_calendar_date(None) == (None, None)

    d, err = parse_calendar_date("2021-02-30")
    assert d is None and err == "IMPOSSIBLE_CALENDAR_DATE"

    d, err = parse_calendar_date("2099-01-01")
    assert d is None and err == "IMPOSSIBLE_FUTURE_DATE"

    d, err = parse_calendar_date("not-a-date")
    assert d is None and err == "INVALID_DATE_FORMAT"


def test_generic_drug_name_normalization():
    assert normalize_generic_drug_name("24 HR Metformin hydrochloride 500 MG Extended Release Oral Tablet") == "metformin"
    assert normalize_generic_drug_name("amLODIPine 2.5 MG Oral Tablet") == "amlodipine"
    assert normalize_generic_drug_name("Amlodipine 5 MG Oral Tablet") == "amlodipine"
    assert normalize_generic_drug_name("PACLitaxel 100 MG Injection") == "paclitaxel"
    assert normalize_generic_drug_name("1 ML Epoetin Alfa 4000 UNT/ML Injection [Epogen]") == "epoetin alfa"
    assert normalize_generic_drug_name("NDA020503 200 ACTUAT Albuterol 0.09 MG/ACTUAT Metered Dose Inhaler") == "albuterol"
    assert normalize_generic_drug_name("Camila 28 Day Pack") == "norethindrone"
    assert normalize_generic_drug_name("Verzenio 100 MG Oral Tablet") == "abemaciclib"
    assert normalize_generic_drug_name("Acetaminophen 325 MG / oxyCODONE Hydrochloride 5 MG Oral Tablet") == "acetaminophen / oxycodone"
    assert normalize_generic_drug_name("Acetaminophen/Hydrocodone") == "acetaminophen / hydrocodone"
    assert normalize_generic_drug_name("3 ML Amiodarone hydrocholoride 50 MG/ML Prefilled Syringe") == "amiodarone"


def test_lab_unit_normalization_and_rejection():
    # Canonical HbA1c
    val, unit, action, err = normalize_lab_observation("4548-4", "6.2", "%", "numeric")
    assert (val, unit, action, err) == (6.2, "%", "CANONICAL", None)

    # IFCC mmol/mol -> NGSP %
    val, unit, action, err = normalize_lab_observation("4548-4", "48", "mmol/mol", "numeric")
    assert err is None and unit == "%" and action == "UNIT_CONVERTED_IFCC_TO_NGSP"
    assert abs(val - 6.54) < 0.02

    # Incompatible unit for HbA1c
    val, unit, action, err = normalize_lab_observation("4548-4", "120", "mg/dL", "numeric")
    assert err == "INCOMPATIBLE_LAB_UNIT"

    # Implausible negative HbA1c
    val, unit, action, err = normalize_lab_observation("4548-4", "-2.5", "%", "numeric")
    assert err == "IMPLAUSIBLE_LAB_VALUE"

    # UCUM synonym
    val, unit, action, err = normalize_lab_observation("1742-6", "120.5", "[iU]/L", "numeric")
    assert (val, unit, action, err) == (120.5, "U/L", "UNIT_SYNONYM_UCUM", None)

    # Text passthrough with blank unit
    val, unit, action, err = normalize_lab_observation("69453-9", "Myocardial Infarction", "", "text")
    assert (val, unit, action, err) == (None, None, "TEXT_PASSTHROUGH", None)


# ---------------------------------------------------------------------------
# 2. Privacy Primitive Tests
# ---------------------------------------------------------------------------

def test_pseudonymization_stability_and_non_reversibility():
    p1 = pseudonymize_id("8b0484cd-3dbd-8b8d-1b72-a32f74a5a846", salt="test-salt", prefix="PAT")
    p2 = pseudonymize_id("8b0484cd-3dbd-8b8d-1b72-a32f74a5a846", salt="test-salt", prefix="PAT")
    p3 = pseudonymize_id("8b0484cd-3dbd-8b8d-1b72-a32f74a5a846", salt="other-salt", prefix="PAT")
    assert p1 == p2
    assert p1 != p3
    assert p1.startswith("PAT-")
    assert scan_text_for_pii(p1) == []


def test_date_shift_is_nonzero_and_deterministic():
    s1 = patient_date_shift_days("pid-1", salt="s", max_days=365)
    s2 = patient_date_shift_days("pid-1", salt="s", max_days=365)
    assert s1 == s2
    assert s1 != 0
    assert -365 <= s1 <= 365


def test_privacy_firewall_small_cell_and_differencing():
    fw = PrivacyFirewall(min_cell_size=10)
    # Small cell (< 10) refused
    r_small = fw.evaluate(session_id="s1", query_label="tiny", matched_patients={f"P{i}" for i in range(9)})
    assert r_small["allowed"] is False and r_small["count"] is None and r_small["status"] == "SUPPRESSED_SMALL_CELL"

    # Large cohort (20) allowed
    cohort_a = {f"P{i}" for i in range(20)}
    r_a = fw.evaluate(session_id="s1", query_label="cohort A", matched_patients=cohort_a)
    assert r_a["allowed"] is True and r_a["count"] == 20

    # Differencing attack: cohort B removes 1 patient -> |A \ B| = 1 < 10 -> BLOCKED
    cohort_b = {f"P{i}" for i in range(19)}
    r_b = fw.evaluate(session_id="s1", query_label="cohort B", matched_patients=cohort_b)
    assert r_b["allowed"] is False and r_b["count"] is None and r_b["status"] == "BLOCKED_DIFFERENCING_ATTACK"

    # Asymmetric differencing: remove 1, add 12 -> sym_diff=13 >= 10, but only_in_prev=1 -> STILL BLOCKED!
    cohort_asym = {f"P{i}" for i in range(1, 20)} | {f"X{i}" for i in range(12)}
    r_asym = fw.evaluate(session_id="s1", query_label="cohort asym", matched_patients=cohort_asym)
    assert r_asym["allowed"] is False and r_asym["status"] == "BLOCKED_DIFFERENCING_ATTACK"

    # Narrow intersection: overlap = 2 (< 10) -> BLOCKED!
    cohort_narrow = {"P0", "P1"} | {f"Z{i}" for i in range(20)}
    r_narrow = fw.evaluate(session_id="s1", query_label="cohort narrow", matched_patients=cohort_narrow)
    assert r_narrow["allowed"] is False and r_narrow["status"] == "BLOCKED_DIFFERENCING_ATTACK"

    # Non-overlapping cohort C (diff >= 10, overlap = 0) -> ALLOWED
    cohort_c = {f"P{i}" for i in range(100, 125)}
    r_c = fw.evaluate(session_id="s1", query_label="cohort C", matched_patients=cohort_c)
    assert r_c["allowed"] is True and r_c["count"] == 25


def test_privacy_firewall_persistence_and_dp_budget(tmp_path: Path):
    audit_db = tmp_path / "audit.db"
    fw1 = PrivacyFirewall(min_cell_size=10, max_session_epsilon=2.0, audit_db_path=audit_db)
    cohort = {f"PAT-{i}" for i in range(40)}
    r1 = fw1.evaluate(session_id="pers-s", query_label="Q1", matched_patients=cohort)
    assert r1["allowed"] is True

    # Simulate server restart by instantiating a brand-new PrivacyFirewall over the same SQLite DB
    fw2 = PrivacyFirewall(min_cell_size=10, max_session_epsilon=2.0, audit_db_path=audit_db)
    r2 = fw2.evaluate(session_id="pers-s", query_label="Q2 (-1 pt)", matched_patients=cohort - {"PAT-0"})
    assert r2["allowed"] is False and r2["status"] == "BLOCKED_DIFFERENCING_ATTACK"

    # Differential Privacy budget spend + lockout across restart
    dp1 = fw2.evaluate(session_id="dp-s", query_label="DP1", matched_patients=cohort, dp_epsilon=1.5)
    assert dp1["allowed"] is True and dp1["status"] == "ALLOWED_DP"
    fw3 = PrivacyFirewall(min_cell_size=10, max_session_epsilon=2.0, audit_db_path=audit_db)
    dp2 = fw3.evaluate(session_id="dp-s", query_label="DP2", matched_patients=cohort, dp_epsilon=1.0)
    assert dp2["allowed"] is False and dp2["status"] == "BLOCKED_BUDGET_EXHAUSTED"


# ---------------------------------------------------------------------------
# 3. End-to-End Pipeline, Attack Suite, Reusability & API Tests
# ---------------------------------------------------------------------------

def test_group_certainty_attribute_disclosure_guard():
    # 100% homogeneous group (30 Female, 0 Male) -> must suppress to prevent proving every member is Female!
    res_homog = apply_disclosure_control_to_breakdown([("F", 30)], total_count=30, min_cell_size=10)
    assert res_homog[0]["suppressed"] is True
    assert res_homog[0]["suppression_reason"] == "SUPPRESSED_GROUP_CERTAINTY"

    # Dominant group leaving residual < 10 (50 white, 2 asian -> residual=2 < 10) -> both suppressed!
    res_dom = apply_disclosure_control_to_breakdown([("white", 50), ("asian", 2)], total_count=52, min_cell_size=10)
    assert all(r["suppressed"] for r in res_dom)
    assert res_dom[0]["suppression_reason"] == "SUPPRESSED_GROUP_CERTAINTY"

    # Balanced groups (30 F, 25 M) -> both released cleanly
    res_ok = apply_disclosure_control_to_breakdown([("F", 30), ("M", 25)], total_count=55, min_cell_size=10)
    assert all(not r["suppressed"] for r in res_ok)


def test_adversarial_bad_input_suite_all_pass():
    report = run_bad_input_suite()
    assert report["all_passed"] is True
    assert report["passed_count"] == report["total_scenarios"] == 8
    assert report["date_shift_invariance"]["invariant"] is True
    assert report["pii_scan_passed"] is True
    if Path("data/coherent-clinical-data-csv/patients.csv").exists():
        assert "real_derived" in report["source_mode"]
        assert report["date_shift_invariance"]["shifted_answer"] == 66


def test_pipeline_reusable_on_custom_folder_and_api(tmp_path: Path):
    custom_dir = tmp_path / "other_hospital_export"
    _build_synthetic_attack_dataset(custom_dir)

    db_path = tmp_path / "hospital.duckdb"
    res = run_pipeline(PipelineConfig(data_dir=custom_dir, db_path=db_path, date_shift=True))
    assert res.pii_scan["passed"] is True

    # Zero silent drops across all 4 tables
    for tbl, c in res.counts.items():
        assert c["raw"] == c["clean"] + c["quarantined"], f"Row mismatch in {tbl}"

    # Verify raw staging tables were dropped
    con = duckdb.connect(str(db_path), read_only=True)
    tables = {r[0] for r in con.execute("SHOW TABLES").fetchall()}
    assert "raw_patients" not in tables
    assert "patient_map" not in tables
    con.close()

    # Verify FastAPI endpoints
    app = create_app(db_path=db_path, min_cell_size=10, audit_db_path=tmp_path / "test_audit.db")
    client = TestClient(app)

    assert client.get("/api/health").status_code == 200
    ov = client.get("/api/overview").json()
    assert ov["pii_scan"]["passed"] is True

    rq = client.get("/api/research-question").json()
    assert rq["answer"] == 26
    assert rq["date_shift_enabled"] is True

    # Test complementary suppression on group_by="race" (white=25, asian=1 -> both must suppress asian AND complementary if only 1!)
    q_grp = client.post("/api/query", json={
        "diagnosis_code": "44054006",
        "group_by": "race",
        "session_id": "test-grp",
    }).json()
    assert q_grp["allowed"] is True
    assert q_grp["count"] == 26
    suppressed_groups = [b for b in q_grp["breakdown"] if b["suppressed"]]
    # Because 'asian' (1) was the only <10 cell, complementary suppression must also hide 'white' (25) so 26-25 cannot leak 1!
    assert len(suppressed_groups) == 2

    # Test differencing attack via API
    q1 = client.post("/api/query", json={"diagnosis_code": "44054006", "session_id": "api-diff"}).json()
    assert q1["allowed"] is True and q1["count"] == 26
    q2 = client.post("/api/query", json={"diagnosis_code": "44054006", "exclude_race": "asian", "session_id": "api-diff"}).json()
    assert q2["allowed"] is False and q2["count"] is None and q2["status"] == "BLOCKED_DIFFERENCING_ATTACK"


@pytest.mark.skipif(not Path("clinivault.duckdb").exists(), reason="Full Coherent dataset DB not built yet")
def test_coherent_dataset_verified_answer():
    engine = ClinicalQueryEngine(Path("clinivault.duckdb"), min_cell_size=10)
    ov = engine.get_overview()
    assert ov["pii_scan"]["passed"] is True
    assert ov["pii_scan"]["rows_scanned"] >= 1_890_000
    assert ov["unit_invariant"]["passed"] is True
    assert len(ov["blank_field_report"]) >= 5
    assert len(ov["pii_scan"]["column_manifest"]) == 25
    assert ov["kahn_dq"]["passed_checks"] == ov["kahn_dq"]["total_checks"] == 10
    assert ov["kahn_dq"]["score_pct"] == 100.0

    rq = engine.answer_research_question()
    assert rq["answer"] == 66
    assert rq["date_shift_enabled"] is True
    assert rq["funnel"][0]["count"] == 3539
    assert rq["funnel"][1]["count"] == 382
    assert rq["funnel"][2]["count"] == 215
    assert rq["funnel"][3]["count"] == 66
    assert len(rq["hba1c_distribution"]) >= 4


@pytest.mark.skipif(not Path("clinivault.duckdb").exists(), reason="Full Coherent dataset DB not built yet")
def test_v2_convenience_endpoints_comorbidity_and_export(tmp_path: Path):
    app = create_app(db_path=Path("clinivault.duckdb"), min_cell_size=10, audit_db_path=tmp_path / "v2_audit.db")
    client = TestClient(app)

    # Dedicated GET count endpoints
    r_diag = client.get("/api/count/by-diagnosis?code=44054006&session_id=v2-a").json()
    assert r_diag["allowed"] is True and r_diag["count"] == 382

    r_drug = client.get("/api/count/by-drug?generic=metformin&min_age=18&session_id=v2-b").json()
    assert r_drug["allowed"] is True and r_drug["count"] == 215

    r_lab = client.get("/api/count/by-lab?code=4548-4&op=>&threshold=5.7&session_id=v2-c").json()
    assert r_lab["allowed"] is True and r_lab["count"] >= 10

    # Comorbidity + lab window query (Diabetes + Hypertension + Metformin + HbA1c > 5.7 within 3650d)
    r_combo = client.post("/api/query", json={
        "diagnosis_code": "44054006",
        "diagnosis_code_2": "59621000",
        "drug_generic": "metformin",
        "lab_code": "4548-4",
        "lab_operator": ">",
        "lab_threshold": 5.7,
        "lab_temporal": "after_first_drug",
        "lab_window_days": 3650,
        "session_id": "v2-d",
    }).json()
    assert r_combo["status"] in {"ALLOWED", "SUPPRESSED_SMALL_CELL"}

    # Live differencing attack against real Coherent DB (382 vs 381 -> blocked!)
    s1 = client.post("/api/query", json={"diagnosis_code": "44054006", "session_id": "v2-diff"}).json()
    assert s1["allowed"] is True and s1["count"] == 382
    s2 = client.post("/api/query", json={"diagnosis_code": "44054006", "exclude_race": "native", "session_id": "v2-diff"}).json()
    assert s2["allowed"] is False and s2["count"] is None and s2["status"] == "BLOCKED_DIFFERENCING_ATTACK"

    # Zero-PII compliance export
    rep = client.get("/api/report/export").json()
    assert rep["research_question"]["answer"] == 66
    assert rep["overview"]["pii_scan"]["passed"] is True

    # Dynamic dataset-agnostic demo targets
    targets = client.get("/api/privacy/demo-targets").json()
    assert "small_cell" in targets and "differencing" in targets
    assert targets["small_cell"]["diagnosis_code"]

    # Live De-ID & normalization transform endpoint (zero hardcoded output)
    tr = client.post("/api/privacy/preview-transform", json={
        "sample_patient_id": "test-live-123",
        "sample_birth_date": "1974-04-12",
        "sample_drug_date": "2018-06-01T09:15:00Z",
        "sample_lab_date": "2018-11-18T14:20:00Z",
        "sample_drug_description": "amLODIPine 2.5 MG Oral Tablet",
        "sample_lab_code": "4548-4",
        "sample_lab_value": "48",
        "sample_lab_unit": "mmol/mol",
    }).json()
    assert tr["pseudonym_id"].startswith("PAT-")
    assert tr["dates"]["interval_preserved"] is True
    assert tr["medication"]["generic_name"] == "amlodipine"
    assert tr["observation"]["canonical_unit"] == "%" and abs(tr["observation"]["normalized_value"] - 6.54) < 0.02

    # Natural-language clinical cohort parser + custom attrition waterfall + DP mode
    nl = client.post("/api/query/parse-nl", json={
        "prompt": "Type 2 diabetes and hypertension patients on metformin aged >= 18 with HbA1c > 5.7 after drug by gender"
    }).json()
    assert nl["parsed_ok"] is True
    assert nl["fields"]["diagnosis_code"] == "44054006"
    assert nl["fields"]["diagnosis_code_2"] == "59621000"
    assert nl["fields"]["drug_generic"] == "metformin"
    assert nl["fields"]["lab_code"] == "4548-4"
    assert nl["fields"]["lab_temporal"] == "after_first_drug"
    assert nl["fields"]["group_by"] == "gender"

    # Custom attrition waterfall
    q_wf = client.post("/api/query", json={
        "diagnosis_code": "44054006",
        "drug_generic": "metformin",
        "min_age_at_drug": 18,
        "lab_code": "4548-4",
        "lab_operator": ">",
        "lab_threshold": 5.7,
        "lab_temporal": "after_first_drug",
        "session_id": "v2-wf",
    }).json()
    assert q_wf["allowed"] is True and q_wf["count"] == 66
    assert len(q_wf["attrition"]) == 5

    # Differential Privacy endpoint + budget tracking
    dp_res = client.post("/api/query", json={
        "diagnosis_code": "44054006",
        "dp_epsilon": 0.5,
        "session_id": "v2-dp",
    }).json()
    assert dp_res["allowed"] is True and dp_res["status"] == "ALLOWED_DP"
    assert dp_res["dp_budget"]["epsilon_remaining"] == 4.5

    # Cryptographic Study Reproducibility Receipt verification (valid + tamper detection)
    receipt = q_wf["reproducibility_receipt"]
    assert receipt is not None and len(receipt["receipt_hash"]) == 64
    vr_ok = client.post("/api/verify-receipt", json={"receipt": receipt}).json()
    assert vr_ok["verified"] is True and vr_ok["hash_valid"] is True and vr_ok["count_matches"] is True

    tampered = {**receipt, "released_count": 999}
    vr_bad = client.post("/api/verify-receipt", json={"receipt": tampered}).json()
    assert vr_bad["verified"] is False and vr_bad["hash_valid"] is False

    # Table 1 Cohort Comparator with SMDs
    cmp_res = client.post("/api/compare", json={
        "name_a": "Diabetes",
        "cohort_a": {"diagnosis_code": "44054006"},
        "name_b": "Hypertension",
        "cohort_b": {"diagnosis_code": "59621000"},
        "session_id": "v3-cmp",
    }).json()
    assert cmp_res["allowed"] is True and len(cmp_res["rows"]) >= 8

    # Privacy-safe Longitudinal Time-to-Event Curve
    tte_res = client.post("/api/analytics/time-to-event", json={
        "diagnosis_code": "44054006",
        "drug_generic": "metformin",
        "min_age_at_drug": 18,
        "lab_code": "4548-4",
        "lab_operator": ">",
        "lab_threshold": 5.7,
    }).json()
    assert tte_res["allowed"] is True
    assert tte_res["total_at_risk"] == 215
    assert tte_res["total_events"] == 66
    assert tte_res["date_shift_invariant"] is True
    assert len(tte_res["intervals"]) == 5


def test_sql_date_parity_header_aliases_atomic_swap_and_hmac_parity(tmp_path: Path):
    """Verify non-ISO dates across SQL stages, case-insensitive CSV header aliases,
    unified RFC 2104 HMAC parity on encounters/payers, atomic crash preservation,
    expanded LOINC bounds, email/phone PII scan, and quarantine search/pagination."""
    import duckdb
    from clinivault.privacy import pseudonymize_id, scan_text_for_pii

    # 1. Expanded PII scanner detects email & phone patterns
    assert "EMAIL_PATTERN_DETECTED" in scan_text_for_pii("contact alice.smith@hospital.org for labs")
    assert "PHONE_PATTERN_DETECTED" in scan_text_for_pii("call 617-555-0192 immediately")
    assert scan_text_for_pii("SNOMED 44054006 HbA1c 6.4% on 2021-05-12") == []

    # 2. Expanded LOINC specs (vitals, CBC, BMP)
    val_hb, unit_hb, act_hb, err_hb = normalize_lab_observation("718-7", "142", "g/L", "numeric")
    assert err_hb is None and unit_hb == "g/dL" and abs(val_hb - 14.2) < 0.01 and act_hb == "UNIT_CONVERTED_G_L_TO_G_DL"
    _, _, _, err_pain = normalize_lab_observation("72514-3", "15", "{score}", "numeric")
    assert err_pain == "IMPLAUSIBLE_LAB_VALUE"

    # 3. Non-ISO dates + aliased CSV headers + unified HMAC-SHA256 parity
    data_dir = tmp_path / "aliased_csvs"
    data_dir.mkdir()
    salt = "unit-test-salt-hmac"

    (data_dir / "patients.csv").write_text(
        "PATIENT_ID,BIRTH_DATE,DEATH_DATE,GENDER,RACE,STATE\n"
        "p-alpha,04/12/1974,,F,white,Massachusetts\n"
        "p-beta,19800520,,M,black,Massachusetts\n",
        encoding="utf-8",
    )
    (data_dir / "conditions.csv").write_text(
        "START_DATE,STOP_DATE,PATIENT_ID,ENCOUNTER_ID,SNOMED_CODE,CONDITION_DESCRIPTION\n"
        "06/15/2019,,p-alpha,enc-100,44054006,Diabetes\n"
        "15-Jun-2019,,p-beta,enc-200,44054006,Diabetes\n",
        encoding="utf-8",
    )
    (data_dir / "medications.csv").write_text(
        "RX_DATE,END_DATE,PATIENT_ID,PAYER_ID,ENCOUNTER_ID,DRUG_CODE,DRUG_NAME\n"
        "20190701,,p-alpha,pay-99,enc-100,860975,24 HR Metformin hydrochloride 500 MG Extended Release Oral Tablet\n"
        "07/02/2019,06/01/2019,p-beta,pay-99,enc-200,860975,Metformin 500 MG Oral Tablet\n",
        encoding="utf-8",
    )
    (data_dir / "observations.csv").write_text(
        "OBS_DATE,PATIENT_ID,ENCOUNTER_ID,LOINC_CODE,LAB_NAME,RESULT,UNIT,OBS_TYPE\n"
        "10-Nov-2019,p-alpha,enc-100,4548-4,HbA1c,48,mmol/mol,numeric\n"
        "11/12/2019,p-alpha,enc-100,8480-6,Systolic BP,128,mmHg,numeric\n"
        "20191113,p-alpha,enc-100,72514-3,Pain score,99,{score},numeric\n",
        encoding="utf-8",
    )

    db_path = tmp_path / "aliased.duckdb"
    res = run_pipeline(PipelineConfig(data_dir=data_dir, db_path=db_path, salt=salt, date_shift=False))
    assert res.counts["patients"]["clean"] == 2
    assert res.counts["conditions"]["clean"] == 2
    assert res.counts["medications"]["clean"] == 1
    assert res.counts["medications"]["quarantined"] == 1  # STOP_BEFORE_START
    assert res.counts["observations"]["clean"] == 2       # HbA1c IFCC + Systolic BP mmHg
    assert res.counts["observations"]["quarantined"] == 1 # Pain 99 implausible

    # Verify RFC 2104 HMAC parity on encounter_id and payer_id
    con = duckdb.connect(str(db_path), read_only=True)
    enc_id, pay_id = con.execute("SELECT encounter_id, payer_id FROM medications LIMIT 1").fetchone()
    tables = {r[0] for r in con.execute("SHOW TABLES").fetchall()}
    con.close()
    assert enc_id == pseudonymize_id("enc-100", salt=salt, prefix="ENC")
    assert pay_id == pseudonymize_id("pay-99", salt=salt, prefix="PAY")
    assert {"catalog_conditions", "catalog_medications", "catalog_labs", "patient_first_drug"}.issubset(tables)

    # 4. Quarantine search + offset pagination + stage_timings
    engine = ClinicalQueryEngine(db_path, min_cell_size=1)
    ov = engine.get_overview()
    assert "observations" in ov["stage_timings"] and "catalogs" in ov["stage_timings"]
    q_search = engine.get_quarantine_records(search="IMPLAUSIBLE", offset=0, limit=10)
    assert q_search["total"] == 1 and q_search["items"][0]["reason_code"] == "IMPLAUSIBLE_LAB_VALUE"
    q_page = engine.get_quarantine_records(offset=1, limit=1)
    assert q_page["total"] == 2 and len(q_page["items"]) == 1 and q_page["offset"] == 1
    engine.close()

    # 5. Atomic swap preserves existing DB if a subsequent pipeline run fails
    orig_size = db_path.stat().st_size
    bad_dir = tmp_path / "missing_csv_dir"
    bad_dir.mkdir()
    try:
        run_pipeline(PipelineConfig(data_dir=bad_dir, db_path=db_path, salt=salt))
        assert False, "Expected FileNotFoundError on missing CSVs"
    except FileNotFoundError:
        pass
    assert db_path.exists() and db_path.stat().st_size == orig_size


def test_api_dataset_folder_switch_and_upload(tmp_path: Path):
    """Verify panel members can switch datasets live via local folder path OR browser folder upload
    even while FastAPI holds an active DuckDB connection, and bad folders fail safely."""
    folder_a = tmp_path / "panel_dataset_a"
    folder_b = tmp_path / "panel_dataset_b"
    folder_bad = tmp_path / "incomplete_folder"
    for d in (folder_a, folder_b, folder_bad):
        d.mkdir()

    def _write_mini_dataset(target: Path, n_patients: int) -> None:
        pat_lines = ["Id,BIRTHDATE,DEATHDATE,SSN,DRIVERS,PASSPORT,PREFIX,FIRST,LAST,SUFFIX,MAIDEN,MARITAL,RACE,ETHNICITY,GENDER,BIRTHPLACE,ADDRESS,CITY,STATE,COUNTY,ZIP,LAT,LON,HEALTHCARE_EXPENSES,HEALTHCARE_COVERAGE"]
        cond_lines = ["START,STOP,PATIENT,ENCOUNTER,CODE,DESCRIPTION"]
        med_lines = ["START,STOP,PATIENT,PAYER,ENCOUNTER,CODE,DESCRIPTION,BASE_COST,PAYER_COVERAGE,DISPENSES,TOTALCOST,REASONCODE,REASONDESCRIPTION"]
        obs_lines = ["DATE,PATIENT,ENCOUNTER,CODE,DESCRIPTION,VALUE,UNITS,TYPE"]
        for i in range(n_patients):
            pid = f"p-{target.name}-{i:03d}"
            pat_lines.append(f"{pid},1975-03-10,,111-11-1111,,,Mr.,Test,User,,,M,white,nonhispanic,M,Boston,1 St,Boston,Massachusetts,Suffolk,02101,42.3,-71.0,1000,500")
            cond_lines.append(f"2018-01-01,,{pid},e-{i},44054006,Diabetes")
            med_lines.append(f"2018-02-01,,{pid},pay-1,e-{i},860975,24 HR Metformin hydrochloride 500 MG Extended Release Oral Tablet,10,5,1,10,44054006,Diabetes")
            obs_lines.append(f"2018-06-01T10:00:00Z,{pid},e-{i},4548-4,Hemoglobin A1c,6.4,%,numeric")
        (target / "patients.csv").write_text("\n".join(pat_lines) + "\n", encoding="utf-8")
        (target / "conditions.csv").write_text("\n".join(cond_lines) + "\n", encoding="utf-8")
        (target / "medications.csv").write_text("\n".join(med_lines) + "\n", encoding="utf-8")
        (target / "observations.csv").write_text("\n".join(obs_lines) + "\n", encoding="utf-8")

    _write_mini_dataset(folder_a, 12)
    _write_mini_dataset(folder_b, 15)
    (folder_bad / "patients.csv").write_text("Id,BIRTHDATE\n", encoding="utf-8")

    db_path = tmp_path / "live_switch.duckdb"
    run_pipeline(PipelineConfig(data_dir=folder_a, db_path=db_path))

    app = create_app(db_path=db_path, min_cell_size=10, audit_db_path=tmp_path / "audit.db")
    client = TestClient(app)

    # 1. Initial load opens a cached DuckDB connection on folder_a (12 patients)
    ov1 = client.get("/api/overview").json()
    assert ov1["data_dir_name"] == "panel_dataset_a"
    assert ov1["counts"]["patients"]["clean"] == 12
    assert client.get("/api/research-question").json()["answer"] == 12

    # 2. Invalid/incomplete folder returns HTTP 400 and leaves folder_a intact
    bad_resp = client.post("/api/dataset/load-folder", json={"data_dir": str(folder_bad)})
    assert bad_resp.status_code == 400
    assert client.get("/api/overview").json()["counts"]["patients"]["clean"] == 12

    # 3. Live hot-swap to folder_b via local disk path (15 patients)
    sw = client.post("/api/dataset/load-folder", json={"data_dir": str(folder_b), "date_shift": True})
    assert sw.status_code == 200
    sw_body = sw.json()
    assert sw_body["switched"] is True and sw_body["data_dir_name"] == "panel_dataset_b"
    assert sw_body["research_question_answer"] == 15
    assert client.get("/api/overview").json()["counts"]["patients"]["clean"] == 15

    # 4. Live hot-swap back to folder_a via browser folder multipart upload
    with (
        (folder_a / "patients.csv").open("rb") as f_pat,
        (folder_a / "conditions.csv").open("rb") as f_cond,
        (folder_a / "medications.csv").open("rb") as f_med,
        (folder_a / "observations.csv").open("rb") as f_obs,
    ):
        up = client.post(
            "/api/dataset/upload",
            data={"folder_name": "judge-uploaded-cohort", "date_shift": "true"},
            files={
                "patients": ("patients.csv", f_pat, "text/csv"),
                "conditions": ("conditions.csv", f_cond, "text/csv"),
                "medications": ("medications.csv", f_med, "text/csv"),
                "observations": ("observations.csv", f_obs, "text/csv"),
            },
        )
    assert up.status_code == 200
    up_body = up.json()
    assert up_body["switched"] is True
    assert up_body["data_dir_name"] == "judge-uploaded-cohort"
    assert up_body["research_question_answer"] == 12
    assert client.get("/api/overview").json()["data_dir_name"] == "judge-uploaded-cohort"

    # 5. Candidates endpoint returns valid JSON
    cand = client.get("/api/dataset/candidates")
    assert cand.status_code == 200 and "candidates" in cand.json()


def test_search_and_query_validation_edge_cases():
    """Ensure impossible ages (e.g. 300), orphan filters (age-at-drug without drug),
    inverted ranges, directional NL age queries, negated drugs, and dynamic condition search
    all behave accurately without silent filter drops."""
    db_path = Path("clinivault.duckdb")
    if not db_path.exists():
        pytest.skip("Full clinivault.duckdb not built in current directory.")

    app = create_app(db_path=db_path, min_cell_size=10)
    client = TestClient(app)

    # 1. "hypertension at age 300" must fail NL validation cleanly (not return 1,126!)
    nl_300 = client.post("/api/query/parse-nl", json={"prompt": "hypertension at age 300"}).json()
    assert nl_300["parsed_ok"] is False
    assert nl_300["error"] and "300" in nl_300["error"] and "125" in nl_300["error"]

    # 2. Direct API rejects age > 125 (422) AND orphan age-at-drug without drug_generic (400)
    assert client.post("/api/query", json={"diagnosis_code": "59621000", "min_age_at_drug": 300}).status_code == 422
    r_orphan_drug_age = client.post("/api/query", json={"diagnosis_code": "59621000", "min_age_at_drug": 50})
    assert r_orphan_drug_age.status_code == 400 and "medication" in r_orphan_drug_age.json()["detail"].lower()

    # 3. Orphan age-at-diagnosis, lab threshold without LOINC, window with temporal='any', inverted ranges
    assert client.post("/api/query", json={"min_age_at_diagnosis": 40}).status_code == 400
    assert client.post("/api/query", json={"lab_threshold": 5.7}).status_code == 400
    assert client.post("/api/query", json={"lab_code": "4548-4", "lab_window_days": 365}).status_code == 400
    assert client.post("/api/query", json={"diagnosis_code": "59621000", "min_age_at_diagnosis": 60, "max_age_at_diagnosis": 40}).status_code == 400

    # 4. Directional & exact NL age parsing (under 40, range 40 to 60, exact at age 50, adults)
    nl_lt = client.post("/api/query/parse-nl", json={"prompt": "hypertension under age 40"}).json()
    assert nl_lt["parsed_ok"] is True
    assert nl_lt["fields"]["diagnosis_code"] == "59621000"
    assert nl_lt["fields"]["max_age_at_diagnosis"] == 39
    assert "min_age_at_diagnosis" not in nl_lt["fields"]

    nl_rng = client.post("/api/query/parse-nl", json={"prompt": "hypertension aged 40 to 60"}).json()
    assert nl_rng["parsed_ok"] is True
    assert nl_rng["fields"]["min_age_at_diagnosis"] == 40 and nl_rng["fields"]["max_age_at_diagnosis"] == 60

    nl_exact = client.post("/api/query/parse-nl", json={"prompt": "hypertension at age 50"}).json()
    assert nl_exact["parsed_ok"] is True
    assert nl_exact["fields"]["min_age_at_diagnosis"] == 50 and nl_exact["fields"]["max_age_at_diagnosis"] == 50

    nl_adults = client.post("/api/query/parse-nl", json={"prompt": "adults with hypertension"}).json()
    assert nl_adults["parsed_ok"] is True and nl_adults["fields"]["min_age_at_diagnosis"] == 18

    # 5. Negated drug ("diabetes without metformin") excludes metformin instead of including it!
    nl_neg = client.post("/api/query/parse-nl", json={"prompt": "diabetes without metformin"}).json()
    assert nl_neg["parsed_ok"] is True
    assert nl_neg["fields"]["diagnosis_code"] == "44054006"
    assert nl_neg["fields"]["exclude_drug_generic"] == "metformin"
    assert "drug_generic" not in nl_neg["fields"]
    q_neg = client.post("/api/query", json={**nl_neg["fields"], "session_id": "test-neg-drug"}).json()
    assert q_neg["allowed"] is True and 10 <= q_neg["count"] < 382

    # 6. Dynamic DB diagnosis search ("viral sinusitis" from catalog_conditions)
    nl_dyn = client.post("/api/query/parse-nl", json={"prompt": "viral sinusitis"}).json()
    assert nl_dyn["parsed_ok"] is True and nl_dyn["fields"]["diagnosis_code"] == "444814009"

    # 7. Valid high age (e.g. 115) executes properly and gets suppressed (< 10), never returning all 1,126
    q_115 = client.post("/api/query", json={"diagnosis_code": "59621000", "min_age_at_diagnosis": 115, "session_id": "test-115"}).json()
    assert q_115["allowed"] is False and q_115["status"] == "SUPPRESSED_SMALL_CELL"

    # 8. Lab-value vs age collision immunity ("systolic bp over 140", "egfr below 60", explicit LOINC)
    nl_sbp = client.post("/api/query/parse-nl", json={"prompt": "hypertension with systolic bp over 140"}).json()
    assert nl_sbp["parsed_ok"] is True and nl_sbp["error"] is None
    assert nl_sbp["fields"]["lab_code"] == "8480-6" and nl_sbp["fields"]["lab_threshold"] == 140.0
    assert "min_age_at_diagnosis" not in nl_sbp["fields"] and "max_age_at_diagnosis" not in nl_sbp["fields"]

    nl_egfr = client.post("/api/query/parse-nl", json={"prompt": "diabetes with egfr below 60"}).json()
    assert nl_egfr["parsed_ok"] is True and nl_egfr["fields"]["lab_code"] == "33914-3" and nl_egfr["fields"]["lab_operator"] == "<"
    assert "max_age_at_diagnosis" not in nl_egfr["fields"]

    nl_loinc = client.post("/api/query/parse-nl", json={"prompt": "diabetes with LOINC 4548-4 >= 6.5"}).json()
    assert nl_loinc["parsed_ok"] is True and nl_loinc["fields"]["lab_code"] == "4548-4" and nl_loinc["fields"]["lab_operator"] == ">=" and nl_loinc["fields"]["lab_threshold"] == 6.5

    # 9. Gender negation ("diabetes excluding female" must set exclude_gender='F', NOT gender='F')
    nl_exg = client.post("/api/query/parse-nl", json={"prompt": "diabetes excluding female"}).json()
    assert nl_exg["parsed_ok"] is True and nl_exg["fields"]["exclude_gender"] == "F" and "gender" not in nl_exg["fields"]

    # 10. Contradictory filters, invalid gender, and invalid group_by rejected cleanly (HTTP 400)
    assert client.post("/api/query", json={"diagnosis_code": "44054006", "exclude_diagnosis_code": "44054006"}).status_code == 400
    assert client.post("/api/query", json={"drug_generic": "metformin", "exclude_drug_generic": "metformin"}).status_code == 400
    assert client.post("/api/query", json={"gender": "F", "exclude_gender": "F"}).status_code == 400
    assert client.post("/api/query", json={"gender": "X"}).status_code == 400
    assert client.post("/api/query", json={"diagnosis_code": "44054006", "group_by": "ssn"}).status_code == 400

    # 11. Table 1 Comparator blocks differencing bypass (382 vs 381) while allowing valid presets!
    cmp_attack = client.post("/api/compare", json={
        "name_a": "All T2D",
        "cohort_a": {"diagnosis_code": "44054006"},
        "name_b": "T2D excluding native",
        "cohort_b": {"diagnosis_code": "44054006", "exclude_race": "native"},
        "session_id": "test-cmp-attack",
    }).json()
    assert cmp_attack["allowed"] is False and "BLOCKED_DIFFERENCING_ATTACK" in cmp_attack["reason"]

    # 12. Malformed receipts never crash with HTTP 500
    for bad_rcpt in ({}, {"kahn_dq_score": "not-a-float", "cohort_definition": {}}, {"cohort_definition": {"min_age_at_drug": 999}}):
        vr = client.post("/api/verify-receipt", json={"receipt": bad_rcpt})
        assert vr.status_code == 200 and vr.json()["verified"] is False

    # 13. Time-to-Event rejects impossible age and empty drug/LOINC
    assert client.post("/api/analytics/time-to-event", json={"drug_generic": "metformin", "min_age_at_drug": 300}).status_code == 422
    assert client.post("/api/analytics/time-to-event", json={"drug_generic": "", "lab_code": "4548-4"}).status_code == 422

    # 14. Live transform sandbox flags EVENT_BEFORE_BIRTH chronologically
    tr_bad = client.post("/api/privacy/preview-transform", json={
        "sample_patient_id": "p-chrono",
        "sample_birth_date": "2020-01-01",
        "sample_drug_date": "2018-06-01",
        "sample_lab_date": "2019-06-01",
    }).json()
    assert tr_bad["dates"]["drug_date"]["error"] == "EVENT_BEFORE_BIRTH"
    assert tr_bad["dates"]["lab_date"]["error"] == "EVENT_BEFORE_BIRTH"


def test_round2_nan_inf_empty_csv_and_firewall_concurrency(tmp_path: Path):
    """Round 2 hardening: NaN/Infinity lab values quarantined, empty CSV gives clear ValueError,
    and PrivacyFirewall is thread-safe under concurrent exact + DP requests."""
    # 1. Unit-level NaN / Infinity rejection in normalize_lab_observation
    for bad_val in ("NaN", "nan", "Infinity", "-inf", "inf"):
        val, unit, action, err = normalize_lab_observation("4548-4", bad_val, "%", "numeric")
        assert val is None and err == "NON_NUMERIC_VALUE"

    # 2. Pipeline quarantines NaN/Infinity observations cleanly (zero JSON NaN serialization crashes)
    nan_dir = tmp_path / "nan_csvs"
    nan_dir.mkdir()
    (nan_dir / "patients.csv").write_text(
        "Id,BIRTHDATE,DEATHDATE,GENDER,RACE,STATE\n"
        "p-1,1975-01-01,,F,white,MA\n",
        encoding="utf-8",
    )
    (nan_dir / "conditions.csv").write_text(
        "START,STOP,PATIENT,ENCOUNTER,CODE,DESCRIPTION\n"
        "2018-01-01,,p-1,e-1,44054006,Diabetes\n",
        encoding="utf-8",
    )
    (nan_dir / "medications.csv").write_text(
        "START,STOP,PATIENT,PAYER,ENCOUNTER,CODE,DESCRIPTION\n"
        "2018-02-01,,p-1,pay-1,e-1,860975,Metformin 500 MG\n",
        encoding="utf-8",
    )
    (nan_dir / "observations.csv").write_text(
        "DATE,PATIENT,ENCOUNTER,CODE,DESCRIPTION,VALUE,UNITS,TYPE\n"
        "2018-06-01,p-1,e-1,4548-4,HbA1c,6.4,%,numeric\n"
        "2018-06-02,p-1,e-1,4548-4,HbA1c,NaN,%,numeric\n"
        "2018-06-03,p-1,e-1,4548-4,HbA1c,Infinity,%,numeric\n"
        "2018-06-04,p-1,e-1,4548-4,HbA1c,-inf,%,numeric\n",
        encoding="utf-8",
    )
    nan_db = tmp_path / "nan_test.duckdb"
    res = run_pipeline(PipelineConfig(data_dir=nan_dir, db_path=nan_db, date_shift=False))
    assert res.counts["observations"]["clean"] == 1
    assert res.counts["observations"]["quarantined"] == 3
    # Confirm strict JSON serialization (allow_nan=False) succeeds on overview & quarantine
    eng = ClinicalQueryEngine(nan_db, min_cell_size=1)
    json.dumps(eng.get_overview(), allow_nan=False)
    json.dumps(eng.get_quarantine_records(), allow_nan=False)
    eng.close()

    # 3. 0-byte / empty CSV produces a clear ValueError instead of an uncaught StopIteration/duckdb crash
    empty_dir = tmp_path / "empty_csvs"
    empty_dir.mkdir()
    for fn in ("patients.csv", "conditions.csv", "medications.csv", "observations.csv"):
        (empty_dir / fn).write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="empty"):
        run_pipeline(PipelineConfig(data_dir=empty_dir, db_path=tmp_path / "empty.duckdb"))

    # 4. Concurrent multi-threaded PrivacyFirewall stress test (exact + DP budget cap + SQLite persistence)
    fw = PrivacyFirewall(min_cell_size=10, max_session_epsilon=2.0, audit_db_path=tmp_path / "concurrent_audit.db")
    cohort = {f"PAT-{i:04d}" for i in range(50)}

    def _dp_worker(idx: int) -> dict:
        return fw.evaluate(
            session_id="race-session",
            query_label=f"DP concurrent #{idx}",
            matched_patients=cohort,
            dp_epsilon=0.5,
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_dp_worker, range(16)))

    allowed_dp = [r for r in results if r["allowed"]]
    blocked_dp = [r for r in results if r["status"] == "BLOCKED_BUDGET_EXHAUSTED"]
    assert len(allowed_dp) == 4  # 4 * 0.5 == 2.0 exact max budget, zero overspend!
    assert len(blocked_dp) == 12
    assert len({r["query_id"] for r in results}) == 16  # Unique sequential IDs, zero SQLite IntegrityError
    assert fw.get_budget_status("race-session")["epsilon_spent"] == 2.0


def test_round2_tte_disclosure_nl_and_api_hardening():
    """Round 2 hardening on full Coherent store: zero Time-to-Event subtraction leaks,
    NL thousands/birth-year/vital-status/extra-filter warnings, and GET endpoint validation."""
    db_path = Path("clinivault.duckdb")
    if not db_path.exists():
        pytest.skip("Full clinivault.duckdb not built in current directory.")

    app = create_app(db_path=db_path, min_cell_size=10)
    client = TestClient(app)

    # 1. Time-to-Event disclosure audit: NO subtraction of visible numbers may reveal 1..9!
    tte = client.post("/api/analytics/time-to-event", json={
        "diagnosis_code": "44054006",
        "drug_generic": "metformin",
        "min_age_at_drug": 18,
        "lab_code": "4548-4",
        "lab_operator": ">",
        "lab_threshold": 5.7,
    }).json()
    assert tte["allowed"] is True
    assert tte["total_at_risk"] == 215 and tte["total_events"] == 66
    ivs = tte["intervals"]

    # Every visible at_risk_start[i] (i>0) MUST correspond to a visible cum[i-1]
    for i, iv in enumerate(ivs):
        if i > 0 and iv["at_risk_start"] is not None:
            assert ivs[i - 1]["cumulative_events"] is not None
            assert iv["at_risk_start"] == tte["total_at_risk"] - ivs[i - 1]["cumulative_events"]

    # Every consecutive pair of visible cumulative anchors (including 0 and total_events) differs by 0 or >= 10
    vis_cums = [0] + [iv["cumulative_events"] for iv in ivs if iv["cumulative_events"] is not None]
    for prev_c, curr_c in zip(vis_cums, vis_cums[1:]):
        diff = curr_c - prev_c
        assert diff == 0 or diff >= 10, f"Cumulative anchor subtraction leaked <10 count: {curr_c} - {prev_c} = {diff}"

    # Every visible at_risk_start pair differs by 0 or >= 10
    vis_risks = [iv["at_risk_start"] for iv in ivs if iv["at_risk_start"] is not None]
    for prev_r, curr_r in zip(vis_risks, vis_risks[1:]):
        diff = prev_r - curr_r
        assert diff == 0 or diff >= 10, f"At-risk subtraction leaked <10 count: {prev_r} - {curr_r} = {diff}"

    # Within every segment between visible cumulative anchors, no residual (seg_sum - visible_bins) is in 1..9
    anchor_idxs = [-1] + [i for i, iv in enumerate(ivs) if iv["cumulative_events"] is not None]
    for a_prev, a_next in zip(anchor_idxs, anchor_idxs[1:]):
        seg_sum = ivs[a_next]["cumulative_events"] - (0 if a_prev == -1 else ivs[a_prev]["cumulative_events"])
        seg_ivs = ivs[a_prev + 1 : a_next + 1]
        if any(iv["bin_suppressed"] for iv in seg_ivs):
            vis_bin_sum = sum(iv["events_in_bin"] for iv in seg_ivs if not iv["bin_suppressed"])
            residual = seg_sum - vis_bin_sum
            assert residual >= 10, f"Segment subtraction leaked <10 residual: {seg_sum} - {vis_bin_sum} = {residual}"

    # 2. NL parser: thousands separator ("1,200"), 3-diagnosis warning, birth year, vital status
    nl_comma = client.post("/api/query/parse-nl", json={"prompt": "diabetes with glucose > 1,200"}).json()
    assert nl_comma["parsed_ok"] is True and nl_comma["fields"]["lab_threshold"] == 1200.0

    nl_three = client.post("/api/query/parse-nl", json={"prompt": "diabetes hypertension asthma"}).json()
    assert nl_three["parsed_ok"] is True
    assert nl_three["fields"]["diagnosis_code"] == "44054006"
    assert nl_three["fields"]["diagnosis_code_2"] == "59621000"
    assert any("ignored extra diagnosis" in w.lower() for w in nl_three["warnings"])

    nl_born = client.post("/api/query/parse-nl", json={"prompt": "deceased diabetes patients born after 1960 born before 1990"}).json()
    assert nl_born["parsed_ok"] is True
    assert nl_born["fields"]["deceased_only"] is True
    assert nl_born["fields"]["min_birth_year"] == 1960
    assert nl_born["fields"]["max_birth_year"] == 1990

    # 3. GET endpoints validate inputs cleanly (422 / 400, never 500!)
    assert client.get("/api/count/by-drug", params={"generic": "metformin", "min_age": 300}).status_code == 422
    assert client.get("/api/count/by-lab", params={"code": "4548-4", "op": "DROP TABLE"}).status_code == 400


def test_round3_privacy_etl_and_ui_regression_fixes(tmp_path: Path, monkeypatch):
    """Verify all Round-3 audit fixes: 3-query partition differencing, multi-cell residual SDC,
    missing TYPE column auto-inference, mixed-case auto_dominant_units, SQL timestamp validation,
    strict privacy mode, and frontend input parity."""
    # 1. 3-query disjoint partition differencing attack (100 - 50 - 49 = 1) must be BLOCKED!
    fw = PrivacyFirewall(min_cell_size=10)
    total = {f"PAT-{i:04d}" for i in range(100)}
    g1 = {f"PAT-{i:04d}" for i in range(50)}
    g2 = {f"PAT-{i:04d}" for i in range(50, 99)}  # leaves exactly 1 residual patient PAT-0099!
    assert fw.evaluate(session_id="p3", query_label="Total", matched_patients=total)["allowed"] is True
    assert fw.evaluate(session_id="p3", query_label="G1", matched_patients=g1)["allowed"] is True
    v3 = fw.evaluate(session_id="p3", query_label="G2", matched_patients=g2)
    assert v3["allowed"] is False and v3["status"] == "BLOCKED_DIFFERENCING_ATTACK"

    # 2. Multi-cell residual complementary suppression ([2, 3, 20, 25], total=50)
    bdc = apply_disclosure_control_to_breakdown(
        [("A", 2), ("B", 3), ("C", 20), ("D", 25)],
        total_count=50,
        min_cell_size=10,
    )
    by_grp = {r["group"]: r for r in bdc}
    assert by_grp["A"]["suppressed"] is True
    assert by_grp["B"]["suppressed"] is True
    assert by_grp["C"]["suppressed"] is True and by_grp["C"]["suppression_reason"] == "COMPLEMENTARY_SUPPRESSION"
    assert by_grp["D"]["suppressed"] is False and by_grp["D"]["count"] == 25

    # 3. Missing TYPE column + mixed-case auto_dominant_units + SQL invalid timestamp + short ISO
    ext_dir = tmp_path / "ext_obs"
    ext_dir.mkdir()
    (ext_dir / "patients.csv").write_text(
        "Id,BIRTHDATE,GENDER\n"
        "p1,1970-01-01,F\n"
        "p2,1975-05-05,M\n",
        encoding="utf-8",
    )
    (ext_dir / "conditions.csv").write_text(
        "START,STOP,PATIENT,ENCOUNTER,CODE,DESCRIPTION\n"
        "2018-01-01T10:00Z,,p1,e1,44054006,Diabetes\n"
        "2018-01-01T99:99:99BAD,,p2,e2,44054006,Diabetes\n",
        encoding="utf-8",
    )
    (ext_dir / "medications.csv").write_text(
        "START,STOP,PATIENT,PAYER,ENCOUNTER,CODE,DESCRIPTION\n"
        "2018-02-01,,p1,pay1,e1,860975,Metformin 500 MG\n"
        "2018-02-01,,p2,pay1,e2,198440,Acetaminophen 500 MG Oral Tablet\n",
        encoding="utf-8",
    )
    # Note: NO TYPE column at all, plus custom non-spec LOINC 99999-9 with mixed-case units + orphan spam!
    obs_lines = [
        "DATE,PATIENT,ENCOUNTER,CODE,DESCRIPTION,VALUE,UNITS",
        "2018-06-01,p1,e1,4548-4,HbA1c,6.5,%",
        "2018-06-02,p1,e1,99999-9,Custom Lab,10,mg/dL",
        "2018-06-03,p1,e1,99999-9,Custom Lab,11,mg/dL",
        "2018-06-04,p1,e1,99999-9,Custom Lab,12,mg/dL",
        "2018-06-05,p1,e1,99999-9,Custom Lab,13,mg/dL",
        "2018-06-06,p2,e2,99999-9,Custom Lab,14,MG/DL",  # mixed case -> normalized to mg/dL!
        "2018-06-07,p2,e2,99999-9,Custom Lab,15,bogus",  # incompatible -> quarantined!
    ]
    # Add 20 orphan rows with 'bogus' unit to prove orphans cannot hijack auto_dominant_units!
    for idx in range(20):
        obs_lines.append(f"2018-07-{(idx % 20) + 1:02d},ghost-{idx},e-g,99999-9,Custom Lab,99,bogus")
    (ext_dir / "observations.csv").write_text("\n".join(obs_lines) + "\n", encoding="utf-8")

    ext_db = tmp_path / "ext_obs.duckdb"
    res = run_pipeline(PipelineConfig(data_dir=ext_dir, db_path=ext_db, date_shift=False))
    assert res.counts["conditions"]["clean"] == 1  # short ISO accepted; T99:99:99BAD quarantined!
    assert res.counts["conditions"]["quarantined"] == 1
    assert res.counts["observations"]["clean"] == 6  # HbA1c + 5 valid 99999-9 rows!

    eng = ClinicalQueryEngine(ext_db, min_cell_size=1)
    ov = eng.get_overview()
    assert ov["unit_invariant"]["passed"] is True  # MG/DL normalized to mg/dL!
    # Lab query works even though TYPE column was omitted!
    q_lab = eng.query_cohort(CohortQueryRequest(lab_code="4548-4", lab_operator=">", lab_threshold=6.0))
    assert q_lab["allowed"] is True and q_lab["count"] == 1
    # Word-boundary drug matching: "ace" must NOT match "acetaminophen"!
    q_ace = eng.query_cohort(CohortQueryRequest(drug_generic="ace"), session_id="s-ace")
    assert q_ace["allowed"] is False  # 0 patients, NOT 1 (acetaminophen)!
    eng.close()

    # 4. Strict privacy mode disables /api/privacy/reset (403) and blocks session_id rotation
    monkeypatch.setenv("CLINIVAULT_STRICT_PRIVACY", "1")
    strict_app = create_app(db_path=ext_db, min_cell_size=1, audit_db_path=tmp_path / "strict_audit.db")
    strict_client = TestClient(strict_app)
    assert strict_client.post("/api/privacy/reset").status_code == 403
    monkeypatch.delenv("CLINIVAULT_STRICT_PRIVACY", raising=False)

    # 5. Frontend HTML includes inputs for exclude_gender, max_birth_year, deceased_only
    html = Path("clinivault/web/index.html").read_text(encoding="utf-8")
    for field_name in ('name="exclude_gender"', 'name="max_birth_year"', 'name="deceased_only"'):
        assert field_name in html

    # 6. Full Coherent DB checks: waterfall step-diff guard, cross-endpoint compare check, NL multi-diag/lab
    full_db = Path("clinivault.duckdb")
    if full_db.exists():
        app = create_app(db_path=full_db, min_cell_size=10)
        client = TestClient(app)

        # Waterfall step-to-step diff must never expose 1..9 difference!
        q_wf = client.post("/api/query", json={
            "diagnosis_code": "44054006",
            "exclude_race": "native",
            "gender": "F",
            "session_id": "test-wf-guard",
        }).json()
        assert q_wf["allowed"] is True
        vis_steps = [s["count"] for s in q_wf["attrition"] if not s["suppressed"]]
        for prev_n, curr_n in zip(vis_steps, vis_steps[1:]):
            diff = prev_n - curr_n
            assert diff == 0 or diff >= 10, f"Waterfall leaked <10 step diff: {prev_n} - {curr_n} = {diff}"

        # Birth year query emits date-shift notice & rejects out-of-range year with 422
        q_by = client.post("/api/query", json={"diagnosis_code": "44054006", "min_birth_year": 1960, "session_id": "test-by"}).json()
        assert q_by["allowed"] is True and any("date-shifted" in w.lower() for w in q_by["warnings"])
        assert client.post("/api/query", json={"min_birth_year": 1700}).status_code == 422

        # NL parser matches dynamic comorbidity alongside known synonym + warns on 2nd lab
        nl_both = client.post("/api/query/parse-nl", json={"prompt": "diabetes and viral sinusitis"}).json()
        assert nl_both["parsed_ok"] is True
        assert nl_both["fields"]["diagnosis_code"] == "44054006"
        assert nl_both["fields"]["diagnosis_code_2"] == "444814009"

        nl_2lab = client.post("/api/query/parse-nl", json={"prompt": "diabetes with hba1c > 5.7 and glucose > 140"}).json()
        assert nl_2lab["parsed_ok"] is True and any("1 lab filter" in w.lower() for w in nl_2lab["warnings"])

        # Cross-endpoint firewall: /api/query (All T2D = 382) then /api/compare (T2D excl native = 381 vs HTN) under same session_id is blocked!
        sid = "test-cross-ep"
        r1 = client.post("/api/query", json={"diagnosis_code": "44054006", "session_id": sid}).json()
        assert r1["allowed"] is True
        r2 = client.post("/api/compare", json={
            "name_a": "T2D excl native",
            "cohort_a": {"diagnosis_code": "44054006", "exclude_race": "native"},
            "name_b": "Hypertension",
            "cohort_b": {"diagnosis_code": "59621000"},
            "session_id": sid,
        }).json()
        assert r2["allowed"] is False and "BLOCKED_DIFFERENCING_ATTACK" in r2["reason"]


def test_round4_complete_25_bug_audit_fixes(tmp_path: Path, monkeypatch):
    """Verify all 25 Round-4 audit fixes across privacy, ETL, normalizers, query engine, and API."""
    from clinivault.privacy import redact_quarantine_payload

    # 1. Allowlist quarantine redaction scrubs unknown PII columns (FULL_NAME, MRN) & masks dates
    red = redact_quarantine_payload(
        {
            "Id": "raw-id-1",
            "FULL_NAME": "Alice Secret",
            "MRN": "MRN-998877",
            "BIRTHDATE": "1974-04-12",
            "GENDER": "F",
        },
        salt="test-salt",
    )
    assert red["FULL_NAME"] == "[REDACTED]" and red["MRN"] == "[REDACTED]"
    assert red["BIRTHDATE"] == "[REDACTED_DATE]" and red["GENDER"] == "F"
    assert str(red["Id"]).startswith("PAT-")

    # 2. Bracket-first brand drug normalization
    assert normalize_generic_drug_name("[Tylenol]") == "acetaminophen"
    assert normalize_generic_drug_name("[Tylenol] 500 MG") == "acetaminophen"

    # 3. ETL: Male/Female normalization, age > 125 quarantine, 50/50 mixed-case auto_dominant_units,
    #    NaN medication costs nullified, and content-aware dataset_fingerprint!
    d1 = tmp_path / "d1"
    d2 = tmp_path / "d2"
    d1.mkdir()
    d2.mkdir()
    pat_csv_text = (
        "Id,BIRTHDATE,DEATHDATE,GENDER,RACE\n"
        "p1,1975-01-01,,Female,white\n"
        "p2,1980-01-01,,Male,black\n"
        "p3,1851-01-01,,Male,white\n"  # age > 125 -> quarantined!
    )
    for d, val_hba1c in ((d1, "6.5"), (d2, "8.9")):
        (d / "patients.csv").write_text(pat_csv_text, encoding="utf-8")
        (d / "conditions.csv").write_text(
            "START,STOP,PATIENT,ENCOUNTER,CODE,DESCRIPTION\n"
            "2018-01-01,,p1,e1,44054006,Diabetes\n",
            encoding="utf-8",
        )
        (d / "medications.csv").write_text(
            "START,STOP,PATIENT,PAYER,ENCOUNTER,CODE,DESCRIPTION,BASE_COST,TOTALCOST\n"
            "2018-02-01,,p1,pay1,e1,860975,Metformin 500 MG,NaN,Infinity\n",
            encoding="utf-8",
        )
        # 50% mg/dL + 50% MG/DL on unlisted LOINC 99999-9 -> must sum to 100% and pass unit_invariant!
        (d / "observations.csv").write_text(
            "DATE,PATIENT,ENCOUNTER,CODE,DESCRIPTION,VALUE,UNITS,TYPE\n"
            f"2018-06-01,p1,e1,4548-4,HbA1c,{val_hba1c},%,numeric\n"
            "2018-06-02,p1,e1,99999-9,Custom Lab,10,mg/dL,numeric\n"
            "2018-06-03,p1,e1,99999-9,Custom Lab,11,mg/dL,numeric\n"
            "2018-06-04,p1,e1,99999-9,Custom Lab,12,mg/dL,numeric\n"
            "2018-06-05,p2,e2,99999-9,Custom Lab,13,MG/DL,numeric\n"
            "2018-06-06,p2,e2,99999-9,Custom Lab,14,MG/DL,numeric\n"
            "2018-06-07,p2,e2,99999-9,Custom Lab,15,MG/DL,numeric\n",
            encoding="utf-8",
        )

    db1 = tmp_path / "d1.duckdb"
    db2 = tmp_path / "d2.duckdb"
    r1 = run_pipeline(PipelineConfig(data_dir=d1, db_path=db1, date_shift=False))
    run_pipeline(PipelineConfig(data_dir=d2, db_path=db2, date_shift=False))
    assert r1.counts["patients"]["clean"] == 2 and r1.counts["patients"]["quarantined"] == 1

    e1 = ClinicalQueryEngine(db1, min_cell_size=1)
    e2 = ClinicalQueryEngine(db2, min_cell_size=1)
    try:
        ov1 = e1.get_overview()
        ov2 = e2.get_overview()
        assert ov1["unit_invariant"]["passed"] is True
        # Content-aware fingerprint differs when HbA1c value changed even with identical row counts!
        assert ov1["dataset_fingerprint"] != ov2["dataset_fingerprint"]
        # Normalized Female/Male -> F/M works in queries!
        assert e1.query_cohort(CohortQueryRequest(gender="F"), session_id="g1")["count"] == 1
        assert e1.query_cohort(CohortQueryRequest(gender="M"), session_id="g2")["count"] == 1
        # NaN/Infinity medication costs sanitized to NULL (strict JSON passes!)
        con = duckdb.connect(str(db1), read_only=True)
        bc, tc = con.execute("SELECT base_cost, total_cost FROM medications LIMIT 1").fetchone()
        con.close()
        assert bc is None and tc is None
    finally:
        e1.close()
        e2.close()

    # 4. Full Coherent DB checks: receipt oracle closed, cross-waterfall differencing, no RQ audit spam, NL gaps, strict mode
    full_db = Path("clinivault.duckdb")
    if full_db.exists():
        app = create_app(db_path=full_db, min_cell_size=10, audit_db_path=tmp_path / "r4_audit.db")
        client = TestClient(app)

        # (a) /api/verify-receipt NEVER echoes live_count when receipt_hash is fake!
        oracle_try = client.post("/api/verify-receipt", json={
            "receipt": {
                "dataset_fingerprint": "000000000000",
                "kahn_dq_score": 100.0,
                "date_shift_enabled": True,
                "min_cell_size": 10,
                "privacy_mode": "exact",
                "cohort_definition": {"diagnosis_code": "44054006", "exclude_race": "native"},
                "released_count": -1,
                "receipt_hash": "forged-hash",
            }
        }).json()
        assert oracle_try["verified"] is False
        assert "381" not in oracle_try["detail"] and "computes" not in oracle_try["detail"].lower()

        # (b) answer_research_question does NOT pollute firewall audit log on repeated page loads!
        before_audit = len(client.get("/api/privacy/audit").json()["events"])
        client.get("/api/research-question")
        client.get("/api/research-question")
        after_audit = len(client.get("/api/privacy/audit").json()["events"])
        assert after_audit == before_audit

        # (c) Cross-waterfall 2-query differencing blocked!
        #     Q1 releases main count (T2D + Female) AND waterfall Step 2 (All T2D = 382);
        #     Q2 (T2D excluding native = 381) must be BLOCKED because |382 - 381| = 1!
        wf_sid = "test-cross-wf-r4"
        q_w1 = client.post("/api/query", json={
            "diagnosis_code": "44054006",
            "gender": "F",
            "session_id": wf_sid,
            "include_funnel": True,
        }).json()
        assert q_w1["allowed"] is True
        q_w2 = client.post("/api/query", json={
            "diagnosis_code": "44054006",
            "exclude_race": "native",
            "session_id": wf_sid,
        }).json()
        assert q_w2["allowed"] is False and q_w2["status"] == "BLOCKED_DIFFERENCING_ATTACK"

        # (d) NL parser fixes: "hypertension over 50", "no history of diabetes", "non-diabetic", extra race warning
        nl_over = client.post("/api/query/parse-nl", json={"prompt": "hypertension over 50"}).json()
        assert nl_over["parsed_ok"] is True and nl_over["fields"]["min_age_at_diagnosis"] == 51

        nl_nohist = client.post("/api/query/parse-nl", json={"prompt": "hypertension with no history of diabetes"}).json()
        assert nl_nohist["parsed_ok"] is True
        assert nl_nohist["fields"]["diagnosis_code"] == "59621000"
        assert nl_nohist["fields"]["exclude_diagnosis_code"] == "44054006"

        nl_nondiab = client.post("/api/query/parse-nl", json={"prompt": "non-diabetic hypertension"}).json()
        assert nl_nondiab["parsed_ok"] is True
        assert nl_nondiab["fields"]["exclude_diagnosis_code"] == "44054006"

        nl_races = client.post("/api/query/parse-nl", json={"prompt": "white and black diabetes patients"}).json()
        assert nl_races["parsed_ok"] is True and any("ignored extra race" in w.lower() for w in nl_races["warnings"])

        # (e) Strict privacy mode blocks /api/privacy/demo-targets (403) and blocks session_id rotation on GET /api/count/by-diagnosis!
        monkeypatch.setenv("CLINIVAULT_STRICT_PRIVACY", "1")
        s_app = create_app(db_path=full_db, min_cell_size=10, audit_db_path=tmp_path / "r4_strict.db")
        s_client = TestClient(s_app)
        assert s_client.get("/api/privacy/demo-targets").status_code == 403
        # Query 1 on session_id="a" via GET, Query 2 on session_id="b" via POST -> must STILL be blocked in strict mode!
        assert s_client.get("/api/count/by-diagnosis", params={"code": "44054006", "session_id": "rot-a"}).json()["allowed"] is True
        rot_q2 = s_client.post("/api/query", json={"diagnosis_code": "44054006", "exclude_race": "native", "session_id": "rot-b"}).json()
        assert rot_q2["allowed"] is False and rot_q2["status"] == "BLOCKED_DIFFERENCING_ATTACK"
        monkeypatch.delenv("CLINIVAULT_STRICT_PRIVACY", raising=False)


def test_round5_receipt_js_roundtrip_atomic_batch_and_synthea_v3_attacks(tmp_path: Path):
    """Deep-dive Round-5 fixes:
    1. JS JSON round-trip (140.0 -> 140) verifies cleanly in /api/verify-receipt.
    2. Failed Table 1 compare / TTE never commits a phantom ALLOWED entry for Cohort A.
    3. Browser upload never exposes server temp path in /api/overview.data_dir_path.
    4. patients.csv quarantine reason_detail never echoes raw unshifted dates or misplaced PII.
    5. run_bad_input_suite() passes 8/8 on Synthea v3 CSVs with extra SYSTEM/CATEGORY/MIDDLE/FIPS columns."""
    # 1. patients.csv quarantine reason_detail strips raw bad BIRTHDATE/DEATHDATE strings
    bad_p = tmp_path / "bad_p"
    bad_p.mkdir()
    (bad_p / "patients.csv").write_text(
        "Id,BIRTHDATE,DEATHDATE,GENDER\n"
        "p1,1975-01-01,,F\n"
        "p2,not-a-date-secret@example.com,,M\n"
        "p3,1980-01-01,2099-12-31,M\n",
        encoding="utf-8",
    )
    (bad_p / "conditions.csv").write_text("START,STOP,PATIENT,ENCOUNTER,CODE,DESCRIPTION\n2018-01-01,,p1,e1,44054006,Diabetes\n", encoding="utf-8")
    (bad_p / "medications.csv").write_text("START,STOP,PATIENT,PAYER,ENCOUNTER,CODE,DESCRIPTION\n2018-02-01,,p1,pay1,e1,860975,Metformin 500 MG\n", encoding="utf-8")
    (bad_p / "observations.csv").write_text("DATE,PATIENT,ENCOUNTER,CODE,DESCRIPTION,VALUE,UNITS,TYPE\n2018-06-01,p1,e1,4548-4,HbA1c,6.4,%,numeric\n", encoding="utf-8")
    bad_db = tmp_path / "bad_p.duckdb"
    res = run_pipeline(PipelineConfig(data_dir=bad_p, db_path=bad_db, persist_data_dir_path=False))
    assert res.pii_scan["passed"] is True
    eng = ClinicalQueryEngine(bad_db, min_cell_size=1)
    try:
        assert eng.get_overview()["data_dir_path"] == ""
        q_items = eng.get_quarantine_records()["items"]
        assert len(q_items) == 2
        for item in q_items:
            assert "secret@example.com" not in item["reason_detail"]
            assert "2099-12-31" not in item["reason_detail"]
    finally:
        eng.close()

    # 2. Full Coherent DB: JS float->int receipt round-trip + atomic batch firewall
    full_db = Path("clinivault.duckdb")
    if full_db.exists():
        app = create_app(db_path=full_db, min_cell_size=10, audit_db_path=tmp_path / "r5_audit.db")
        client = TestClient(app)

        # Whole-number lab threshold (140.0 -> JS JSON 140) MUST verify hash_valid=True!
        q = client.post("/api/query", json={
            "diagnosis_code": "59621000",
            "lab_code": "8480-6",
            "lab_operator": ">",
            "lab_threshold": 140.0,
            "group_by": "gender",
            "session_id": "r5-rcpt",
        }).json()
        assert q["allowed"] is True and q["count"] == 356
        rcpt = q["reproducibility_receipt"]
        js_sim = json.loads(json.dumps(rcpt).replace("140.0", "140").replace("100.0", "100"))
        vr = client.post("/api/verify-receipt", json={"receipt": js_sim}).json()
        assert vr["verified"] is True and vr["hash_valid"] is True and vr["count_matches"] is True

        # Atomic batch firewall: failed Cohort B must NOT leak a phantom ALLOWED Cohort A!
        sid = "r5-atomic-cmp"
        cmp_fail = client.post("/api/compare", json={
            "name_a": "All T2D",
            "cohort_a": {"diagnosis_code": "44054006"},
            "name_b": "Empty",
            "cohort_b": {"diagnosis_code": "000000000"},
            "session_id": sid,
        }).json()
        assert cmp_fail["allowed"] is False
        events = client.get("/api/privacy/audit", params={"session_id": sid}).json()["events"]
        assert all(e["status"] != "ALLOWED" for e in events)

    # 3. Real Synthea v3 dataset (extra SYSTEM/CATEGORY/MIDDLE/FIPS columns + child row 1) passes 8/8 attacks!
    syn_dir = Path("data/synthea-sample-csv")
    if syn_dir.is_dir():
        syn_rep = run_bad_input_suite(data_dir=syn_dir)
        assert syn_rep["passed_count"] == syn_rep["total_scenarios"] == 8, f"Synthea v3 attack failures: {[s for s in syn_rep['scenarios'] if not s['passed']]}"
        assert syn_rep["pii_scan_passed"] is True
        assert syn_rep["date_shift_invariance"]["invariant"] is True
