"""FastAPI Privacy-Safe Clinical Research API & Web Workbench Server."""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from clinivault.attacks import run_bad_input_suite
from clinivault.pipeline import REQUIRED_FILES
from clinivault.queries import ClinicalQueryEngine, CohortQueryRequest


class CohortQueryPayload(BaseModel):
    diagnosis_code: str | None = Field(default=None, description="SNOMED diagnosis code (e.g. 44054006)")
    diagnosis_text: str | None = Field(default=None, description="Case-insensitive diagnosis text filter")
    diagnosis_code_2: str | None = Field(default=None, description="Optional 2nd SNOMED comorbidity (AND)")
    exclude_diagnosis_code: str | None = Field(default=None, description="Optional SNOMED exclusion code (NOT)")
    drug_generic: str | None = Field(default=None, description="Canonical generic medication name (e.g. metformin)")
    drug_generic_2: str | None = Field(default=None, description="Optional 2nd co-prescribed generic medication (AND)")
    exclude_drug_generic: str | None = Field(default=None, description="Optional excluded generic medication (NOT)")
    lab_code: str | None = Field(default=None, description="LOINC observation code (e.g. 4548-4)")
    lab_operator: str = Field(default=">", description="Comparison operator: >, >=, <, <=, =")
    lab_threshold: float | None = Field(default=None, description="Numeric lab threshold in canonical units")
    lab_temporal: str = Field(
        default="any",
        description="Temporal relation: any | after_first_drug | on_or_after_first_drug | before_first_drug | after_first_diagnosis",
    )
    lab_window_days: int | None = Field(default=None, ge=1, le=36500, description="Optional max days window for temporal lab match")
    min_age_at_drug: int | None = Field(default=None, ge=0, le=125, description="Minimum exact age in years on first drug date")
    max_age_at_drug: int | None = Field(default=None, ge=0, le=125, description="Maximum exact age in years on first drug date")
    min_age_at_diagnosis: int | None = Field(default=None, ge=0, le=125, description="Minimum exact age in years on first diagnosis date")
    max_age_at_diagnosis: int | None = Field(default=None, ge=0, le=125, description="Maximum exact age in years on first diagnosis date")
    gender: str | None = None
    race: str | None = None
    ethnicity: str | None = None
    state: str | None = None
    exclude_race: str | None = None
    exclude_ethnicity: str | None = None
    exclude_gender: str | None = None
    min_birth_year: int | None = Field(default=None, ge=1850, le=2026)
    max_birth_year: int | None = Field(default=None, ge=1850, le=2026)
    deceased_only: bool | None = None
    group_by: str | None = Field(default=None, description="Optional demographic breakdown: gender | race | ethnicity | state | marital_status")
    label: str | None = None
    session_id: str = Field(default="workbench-session", description="Researcher session ID for differencing firewall")
    dp_epsilon: float | None = Field(default=None, gt=0.0, le=5.0, description="Optional Differential Privacy epsilon spend per query (Laplace noise mode)")
    include_funnel: bool = Field(default=True, description="Include ATLAS-style step-by-step inclusion attrition waterfall")


class NaturalLanguageQueryPayload(BaseModel):
    prompt: str = Field(..., min_length=2, description="Plain-English clinical cohort question")


class CohortComparePayload(BaseModel):
    name_a: str = Field(default="Uncontrolled T2D (Metformin + HbA1c > 5.7%)")
    cohort_a: CohortQueryPayload
    name_b: str = Field(default="Other T2D on Metformin (Age >= 18)")
    cohort_b: CohortQueryPayload
    session_id: str = Field(default="compare-session")


class TimeToEventPayload(BaseModel):
    drug_generic: str = Field(default="metformin", min_length=1)
    diagnosis_code: str | None = Field(default="44054006")
    min_age_at_drug: int | None = Field(default=18, ge=0, le=125)
    lab_code: str = Field(default="4548-4", min_length=1)
    lab_operator: str = Field(default=">")
    lab_threshold: float = Field(default=5.7)
    session_id: str = Field(default="tte-session")


class ReceiptVerifyPayload(BaseModel):
    receipt: dict[str, Any]


class LoadFolderPayload(BaseModel):
    data_dir: str = Field(..., min_length=1, description="Local path to a folder containing the 4 clinical CSVs")
    date_shift: bool = Field(default=True, description="Apply consistent per-patient +/-365d HIPAA date shifting")
    salt: str | None = Field(default=None, description="Optional custom pseudonymization salt")


class TransformPreviewPayload(BaseModel):
    sample_patient_id: str = Field(default="example-patient-001")
    sample_birth_date: str = Field(default="1974-04-12")
    sample_drug_date: str = Field(default="2018-06-01T09:15:00Z")
    sample_lab_date: str = Field(default="2018-11-18T14:20:00Z")
    sample_drug_description: str = Field(default="24 HR Metformin hydrochloride 500 MG Extended Release Oral Tablet")
    sample_lab_code: str = Field(default="4548-4")
    sample_lab_value: str = Field(default="48")
    sample_lab_unit: str = Field(default="mmol/mol")


def create_app(
    db_path: Path | None = None,
    min_cell_size: int = 10,
    audit_db_path: Path | None = None,
) -> FastAPI:
    resolved_db = Path(db_path or os.environ.get("CLINIVAULT_DB", "clinivault.duckdb"))
    resolved_audit_db = audit_db_path
    if resolved_audit_db is None and os.environ.get("CLINIVAULT_PERSIST_AUDIT", "1") == "1":
        resolved_audit_db = resolved_db.with_name(f"{resolved_db.stem}_audit.db")
    engine = ClinicalQueryEngine(
        resolved_db,
        min_cell_size=min_cell_size,
        audit_db_path=resolved_audit_db,
    )

    app = FastAPI(
        title="CliniVault Clinical Data Platform API",
        version="1.0.0",
        description=(
            "Privacy-safe aggregate clinical research API with k>=10 small-cell suppression, "
            "complementary suppression, HIPAA consistent date shifting, and active multi-query differencing defense."
        ),
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$",
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "Accept"],
    )

    strict_privacy = os.environ.get("CLINIVAULT_STRICT_PRIVACY", "0") == "1"
    max_upload_bytes = int(os.environ.get("CLINIVAULT_MAX_UPLOAD_MB", "500")) * 1024 * 1024

    def _effective_session_id(client_sid: str) -> str:
        # In strict deployment mode, pin all unauthenticated callers to one shared server-enforced session
        # so client-side session_id rotation cannot bypass the differencing firewall or DP budget.
        return "server-enforced-session" if strict_privacy else client_sid

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "db_exists": resolved_db.exists(), "min_cell_size": min_cell_size}

    @app.get("/api/overview")
    def overview() -> dict[str, Any]:
        try:
            return engine.get_overview()
        except FileNotFoundError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.get("/api/research-question")
    def research_question() -> dict[str, Any]:
        try:
            return engine.answer_research_question()
        except FileNotFoundError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.get("/api/catalog")
    def catalog() -> dict[str, Any]:
        try:
            return engine.get_catalog()
        except FileNotFoundError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.get("/api/count/by-diagnosis")
    def count_by_diagnosis(
        code: str | None = Query(default=None, description="SNOMED diagnosis code (e.g. 44054006)"),
        text: str | None = Query(default=None, description="Diagnosis keyword"),
        session_id: str = Query(default="api-session"),
    ) -> dict[str, Any]:
        if not code and not text:
            raise HTTPException(status_code=400, detail="Provide at least one of 'code' or 'text'.")
        try:
            return engine.query_cohort(
                CohortQueryRequest(diagnosis_code=code, diagnosis_text=text),
                session_id=_effective_session_id(session_id),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.get("/api/count/by-drug")
    def count_by_drug(
        generic: str = Query(..., description="Normalized generic drug name (e.g. metformin)"),
        min_age: int | None = Query(default=None, ge=0, le=125, description="Minimum exact age at first prescription"),
        session_id: str = Query(default="api-session"),
    ) -> dict[str, Any]:
        try:
            return engine.query_cohort(
                CohortQueryRequest(drug_generic=generic, min_age_at_drug=min_age),
                session_id=_effective_session_id(session_id),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.get("/api/count/by-lab")
    def count_by_lab(
        code: str = Query(..., description="LOINC code (e.g. 4548-4)"),
        op: str = Query(default=">", description="Operator: >, >=, <, <=, ="),
        threshold: float | None = Query(default=None, description="Numeric threshold in canonical unit"),
        session_id: str = Query(default="api-session"),
    ) -> dict[str, Any]:
        try:
            return engine.query_cohort(
                CohortQueryRequest(lab_code=code, lab_operator=op, lab_threshold=threshold),
                session_id=_effective_session_id(session_id),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.get("/api/report/export")
    def export_report() -> dict[str, Any]:
        try:
            return engine.export_compliance_report()
        except FileNotFoundError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.post("/api/query")
    def run_query(payload: CohortQueryPayload) -> dict[str, Any]:
        try:
            req = CohortQueryRequest(
                diagnosis_code=payload.diagnosis_code,
                diagnosis_text=payload.diagnosis_text,
                diagnosis_code_2=payload.diagnosis_code_2,
                exclude_diagnosis_code=payload.exclude_diagnosis_code,
                drug_generic=payload.drug_generic,
                drug_generic_2=payload.drug_generic_2,
                exclude_drug_generic=payload.exclude_drug_generic,
                lab_code=payload.lab_code,
                lab_operator=payload.lab_operator,
                lab_threshold=payload.lab_threshold,
                lab_temporal=payload.lab_temporal,
                lab_window_days=payload.lab_window_days,
                min_age_at_drug=payload.min_age_at_drug,
                max_age_at_drug=payload.max_age_at_drug,
                min_age_at_diagnosis=payload.min_age_at_diagnosis,
                max_age_at_diagnosis=payload.max_age_at_diagnosis,
                gender=payload.gender,
                race=payload.race,
                ethnicity=payload.ethnicity,
                state=payload.state,
                exclude_race=payload.exclude_race,
                exclude_ethnicity=payload.exclude_ethnicity,
                exclude_gender=payload.exclude_gender,
                min_birth_year=payload.min_birth_year,
                max_birth_year=payload.max_birth_year,
                deceased_only=payload.deceased_only,
                group_by=payload.group_by,
                label=payload.label,
            )
            return engine.query_cohort(
                req,
                session_id=_effective_session_id(payload.session_id),
                dp_epsilon=payload.dp_epsilon,
                include_funnel=payload.include_funnel,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.post("/api/query/parse-nl")
    def parse_nl_query(payload: NaturalLanguageQueryPayload) -> dict[str, Any]:
        try:
            return engine.parse_natural_language_query(payload.prompt)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.get("/api/privacy/budget")
    def privacy_budget(session_id: str = Query(default="workbench-session")) -> dict[str, Any]:
        return engine.firewall.get_budget_status(_effective_session_id(session_id))

    @app.post("/api/compare")
    def compare_cohorts(payload: CohortComparePayload) -> dict[str, Any]:
        def _to_req(p: CohortQueryPayload) -> CohortQueryRequest:
            return CohortQueryRequest(
                diagnosis_code=p.diagnosis_code,
                diagnosis_text=p.diagnosis_text,
                diagnosis_code_2=p.diagnosis_code_2,
                exclude_diagnosis_code=p.exclude_diagnosis_code,
                drug_generic=p.drug_generic,
                drug_generic_2=p.drug_generic_2,
                exclude_drug_generic=p.exclude_drug_generic,
                lab_code=p.lab_code,
                lab_operator=p.lab_operator,
                lab_threshold=p.lab_threshold,
                lab_temporal=p.lab_temporal,
                lab_window_days=p.lab_window_days,
                min_age_at_drug=p.min_age_at_drug,
                max_age_at_drug=p.max_age_at_drug,
                min_age_at_diagnosis=p.min_age_at_diagnosis,
                max_age_at_diagnosis=p.max_age_at_diagnosis,
                gender=p.gender,
                race=p.race,
                ethnicity=p.ethnicity,
                state=p.state,
                exclude_race=p.exclude_race,
                exclude_ethnicity=p.exclude_ethnicity,
                exclude_gender=p.exclude_gender,
                min_birth_year=p.min_birth_year,
                max_birth_year=p.max_birth_year,
                deceased_only=p.deceased_only,
            )

        try:
            return engine.compare_cohorts(
                _to_req(payload.cohort_a),
                _to_req(payload.cohort_b),
                name_a=payload.name_a,
                name_b=payload.name_b,
                session_id=_effective_session_id(payload.session_id),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.post("/api/analytics/time-to-event")
    def time_to_event(payload: TimeToEventPayload) -> dict[str, Any]:
        try:
            return engine.compute_time_to_event(
                drug_generic=payload.drug_generic,
                diagnosis_code=payload.diagnosis_code,
                min_age_at_drug=payload.min_age_at_drug,
                lab_code=payload.lab_code,
                lab_operator=payload.lab_operator,
                lab_threshold=payload.lab_threshold,
                session_id=_effective_session_id(payload.session_id),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.post("/api/verify-receipt")
    def verify_receipt(payload: ReceiptVerifyPayload) -> dict[str, Any]:
        try:
            return engine.verify_study_receipt(payload.receipt)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.get("/api/quarantine")
    def quarantine(
        source_table: str | None = Query(default=None),
        reason_code: str | None = Query(default=None),
        search: str | None = Query(default=None),
        offset: int = Query(default=0, ge=0),
        limit: int = Query(default=40, ge=1, le=200),
    ) -> dict[str, Any]:
        try:
            return engine.get_quarantine_records(
                source_table=source_table,
                reason_code=reason_code,
                search=search,
                offset=offset,
                limit=limit,
            )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.get("/api/privacy/audit")
    def privacy_audit(session_id: str | None = Query(default=None)) -> dict[str, Any]:
        return {"events": engine.firewall.audit_log(session_id=session_id)}

    @app.post("/api/privacy/reset")
    def reset_privacy_session(session_id: str = Query(default="workbench-session")) -> dict[str, Any]:
        if strict_privacy:
            raise HTTPException(
                status_code=403,
                detail="Privacy firewall reset is disabled when CLINIVAULT_STRICT_PRIVACY=1.",
            )
        engine.firewall.reset_session(session_id)
        return {"reset": True, "session_id": session_id}

    @app.get("/api/privacy/demo-targets")
    def privacy_demo_targets() -> dict[str, Any]:
        if strict_privacy:
            raise HTTPException(
                status_code=403,
                detail="Demo target discovery is disabled when CLINIVAULT_STRICT_PRIVACY=1.",
            )
        try:
            return engine.get_demo_targets()
        except FileNotFoundError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.post("/api/privacy/preview-transform")
    def privacy_preview_transform(payload: TransformPreviewPayload) -> dict[str, Any]:
        return engine.preview_transform(
            sample_patient_id=payload.sample_patient_id,
            sample_birth_date=payload.sample_birth_date,
            sample_drug_date=payload.sample_drug_date,
            sample_lab_date=payload.sample_lab_date,
            sample_drug_description=payload.sample_drug_description,
            sample_lab_code=payload.sample_lab_code,
            sample_lab_value=payload.sample_lab_value,
            sample_lab_unit=payload.sample_lab_unit,
        )

    @app.get("/api/dataset/candidates")
    def dataset_candidates() -> dict[str, Any]:
        """Discover local folders under ./data (plus the active folder) containing all 4 required CSVs."""
        seen: set[str] = set()
        candidates: list[dict[str, Any]] = []
        active_path = ""
        try:
            ov = engine.get_overview()
            active_path = ov.get("data_dir_path") or ""
        except FileNotFoundError:
            pass

        def _maybe_add(folder: Path) -> None:
            try:
                resolved = folder.resolve()
            except OSError:
                return
            key = str(resolved).lower()
            if key in seen or not resolved.is_dir():
                return
            if all((resolved / req).is_file() for req in REQUIRED_FILES):
                seen.add(key)
                candidates.append({
                    "name": resolved.name,
                    "path": str(resolved),
                    "active": active_path.lower() == key,
                })

        if active_path:
            _maybe_add(Path(active_path))
        data_root = Path.cwd() / "data"
        if data_root.is_dir():
            _maybe_add(data_root)
            for child in sorted(data_root.iterdir()):
                if child.is_dir():
                    _maybe_add(child)
        return {"active_path": active_path, "candidates": candidates}

    @app.post("/api/dataset/load-folder")
    def load_dataset_folder(payload: LoadFolderPayload) -> dict[str, Any]:
        """Ingest a user-chosen local folder directly off disk and switch the live workbench to it."""
        folder = Path(payload.data_dir.strip().strip('"').strip("'")).expanduser()
        if not folder.exists() or not folder.is_dir():
            raise HTTPException(status_code=400, detail=f"Folder does not exist: {folder}")
        missing = [f for f in REQUIRED_FILES if not (folder / f).is_file()]
        if missing:
            raise HTTPException(
                status_code=400,
                detail=f"Folder '{folder.name}' is missing required CSV file(s): {', '.join(missing)}",
            )
        try:
            return engine.reload_from_folder(
                folder,
                date_shift=payload.date_shift,
                salt=payload.salt,
                display_name=folder.name,
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Dataset ingestion failed: {exc}") from exc

    @app.post("/api/dataset/upload")
    def upload_dataset_folder(
        patients: UploadFile = File(...),
        conditions: UploadFile = File(...),
        medications: UploadFile = File(...),
        observations: UploadFile = File(...),
        folder_name: str = Form(default="uploaded-clinical-folder"),
        date_shift: bool = Form(default=True),
        salt: str | None = Form(default=None),
    ) -> dict[str, Any]:
        """Accept the 4 clinical CSVs selected via browser folder picker, ingest into DuckDB,
        and immediately discard the temporary raw CSV copies (zero raw PII left on disk)."""
        safe_name = Path(folder_name.strip() or "uploaded-clinical-folder").name
        uploads = {
            "patients.csv": patients,
            "conditions.csv": conditions,
            "medications.csv": medications,
            "observations.csv": observations,
        }
        tmp_dir = Path(tempfile.mkdtemp(prefix="clinivault_upload_"))
        try:
            for fname, up in uploads.items():
                dest = tmp_dir / fname
                written = 0
                with dest.open("wb") as fh:
                    while True:
                        chunk = up.file.read(1024 * 1024)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > max_upload_bytes:
                            raise HTTPException(
                                status_code=413,
                                detail=f"Uploaded file '{fname}' exceeds the maximum allowed size ({max_upload_bytes // (1024 * 1024)} MB).",
                            )
                        fh.write(chunk)
            return engine.reload_from_folder(
                tmp_dir,
                date_shift=date_shift,
                salt=(salt.strip() if salt and salt.strip() else None),
                display_name=safe_name,
                persist_data_dir_path=False,
            )
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Dataset ingestion failed: {exc}") from exc
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    @app.post("/api/attacks/run")
    def run_attacks() -> dict[str, Any]:
        source_dir: Path | None = None
        try:
            ov = engine.get_overview()
            p = ov.get("data_dir_path")
            if p and Path(p).is_dir():
                source_dir = Path(p)
        except FileNotFoundError:
            source_dir = None
        return run_bad_input_suite(data_dir=source_dir)

    # Serve static Clinical Research Workbench UI if present
    web_dir = Path(__file__).resolve().parent / "web"
    if web_dir.exists():
        app.mount("/static", StaticFiles(directory=str(web_dir)), name="static")

        @app.get("/")
        def index() -> FileResponse:
            return FileResponse(str(web_dir / "index.html"))

    return app


_LAZY_APP: FastAPI | None = None


def __getattr__(name: str) -> Any:
    """Lazy PEP 562 factory for `uvicorn clinivault.api:app` so importing `create_app` has zero side effects."""
    global _LAZY_APP
    if name == "app":
        if _LAZY_APP is None:
            _LAZY_APP = create_app()
        return _LAZY_APP
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
