"""Privacy-safe aggregate Clinical Query Engine with k>=10 small-cell suppression,
complementary cell suppression, and multi-query differencing protection."""

from __future__ import annotations

import json
import math
import os
import re
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import duckdb

from clinivault.normalizers import (
    normalize_generic_drug_name,
    normalize_lab_observation,
    parse_calendar_date,
)
from clinivault.privacy import (
    PrivacyFirewall,
    apply_disclosure_control_to_breakdown,
    compute_study_receipt,
    patient_date_shift_days,
    pseudonymize_id,
    scan_text_for_pii,
    shift_date,
)


VALID_OPERATORS: dict[str, str] = {
    ">": ">",
    ">=": ">=",
    "<": "<",
    "<=": "<=",
    "=": "=",
}

VALID_GROUP_BY: dict[str, str] = {
    "gender": "COALESCE(p.gender, 'Unknown')",
    "race": "COALESCE(p.race, 'Unknown')",
    "ethnicity": "COALESCE(p.ethnicity, 'Unknown')",
    "state": "COALESCE(p.state, 'Unknown')",
    "marital_status": "COALESCE(p.marital_status, 'Unknown')",
}

VALID_TEMPORAL: frozenset[str] = frozenset(
    {"any", "after_first_drug", "on_or_after_first_drug", "before_first_drug", "after_first_diagnosis"}
)


@dataclass
class CohortQueryRequest:
    diagnosis_code: str | None = None
    diagnosis_text: str | None = None
    diagnosis_code_2: str | None = None
    exclude_diagnosis_code: str | None = None
    drug_generic: str | None = None
    drug_generic_2: str | None = None
    exclude_drug_generic: str | None = None
    lab_code: str | None = None
    lab_operator: str = ">"
    lab_threshold: float | None = None
    lab_temporal: str = "any"
    lab_window_days: int | None = None
    min_age_at_drug: int | None = None
    max_age_at_drug: int | None = None
    min_age_at_diagnosis: int | None = None
    max_age_at_diagnosis: int | None = None
    gender: str | None = None
    race: str | None = None
    ethnicity: str | None = None
    state: str | None = None
    exclude_race: str | None = None
    exclude_ethnicity: str | None = None
    exclude_gender: str | None = None
    min_birth_year: int | None = None
    max_birth_year: int | None = None
    deceased_only: bool | None = None
    group_by: str | None = None
    label: str | None = None


class _ManagedCursor:
    """Thin DuckDB cursor wrapper that tracks in-flight reads so live DB hot-swaps never collide on Windows."""

    def __init__(self, cursor: duckdb.DuckDBPyConnection, engine: ClinicalQueryEngine) -> None:
        self._cursor = cursor
        self._engine = engine
        self._closed = False

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            try:
                self._cursor.close()
            finally:
                self._engine._release_cursor()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._cursor, name)


class ClinicalQueryEngine:
    """Aggregate-only query layer over a de-identified CliniVault DuckDB database."""

    def __init__(
        self,
        db_path: Path,
        min_cell_size: int = 10,
        max_session_epsilon: float = 5.0,
        audit_db_path: Path | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.min_cell_size = min_cell_size
        self.firewall = PrivacyFirewall(
            min_cell_size=min_cell_size,
            max_session_epsilon=max_session_epsilon,
            audit_db_path=audit_db_path,
        )
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._active_cursors = 0
        self._reloading = False
        self._root_con: duckdb.DuckDBPyConnection | None = None
        self._db_sig: tuple[int, int] | None = None
        self._tables_cache: set[str] = set()
        self._overview_cache: dict[str, Any] | None = None
        self._catalog_cache: dict[str, Any] | None = None

    def _release_cursor(self) -> None:
        with self._cond:
            self._active_cursors = max(0, self._active_cursors - 1)
            if self._active_cursors == 0:
                self._cond.notify_all()

    def close(self) -> None:
        with self._lock:
            if self._root_con is not None:
                try:
                    self._root_con.close()
                except Exception:
                    pass
                self._root_con = None
            self._db_sig = None
            self._tables_cache = set()
            self._overview_cache = None
            self._catalog_cache = None

    def reload_from_folder(
        self,
        data_dir: Path,
        *,
        date_shift: bool = True,
        salt: str | None = None,
        display_name: str | None = None,
    ) -> dict[str, Any]:
        """Atomically ingest a new clinical CSV folder into a staging DuckDB file,
        swap it cleanly onto self.db_path (releasing Windows locks under self._lock),
        and reset stale caches and firewall session sets."""
        from clinivault.config import PipelineConfig
        from clinivault.pipeline import run_pipeline

        resolved_dir = Path(data_dir).expanduser().resolve()
        staging_db = self.db_path.with_name(
            f".{self.db_path.name}.reload.{os.getpid()}.{int(time.time() * 1000)}"
        )
        cfg_kwargs: dict[str, Any] = {
            "data_dir": resolved_dir,
            "db_path": staging_db,
            "date_shift": date_shift,
            "min_cell_size": self.min_cell_size,
            "dataset_name": display_name or resolved_dir.name,
        }
        if salt:
            cfg_kwargs["salt"] = salt
        cfg = PipelineConfig(**cfg_kwargs)

        try:
            result = run_pipeline(cfg)
            with self._cond:
                self._reloading = True
                try:
                    deadline = time.perf_counter() + 10.0
                    while self._active_cursors > 0:
                        rem = deadline - time.perf_counter()
                        if rem <= 0:
                            break
                        self._cond.wait(timeout=rem)
                    self.close()
                    wal = self.db_path.with_suffix(self.db_path.suffix + ".wal")
                    if wal.exists():
                        wal.unlink()
                    os.replace(staging_db, self.db_path)
                    self.firewall.reset_all()
                finally:
                    self._reloading = False
                    self._cond.notify_all()
        except Exception:
            for p in (staging_db, staging_db.with_suffix(staging_db.suffix + ".wal")):
                try:
                    if p.exists():
                        p.unlink()
                except OSError:
                    pass
            raise

        overview = self.get_overview()
        rq = self.answer_research_question()
        return self._assert_zero_pii({
            "switched": True,
            "data_dir_name": overview["data_dir_name"],
            "duration_seconds": result.duration_seconds,
            "counts": result.counts,
            "pii_scan_passed": result.pii_scan["passed"],
            "kahn_score_pct": overview["kahn_dq"]["score_pct"],
            "research_question_answer": rq.get("answer"),
        })

    def _current_sig(self) -> tuple[int, int]:
        if not self.db_path.exists():
            raise FileNotFoundError(
                f"CliniVault database not found at {self.db_path}. Run 'python -m clinivault run --data-dir <folder>' first."
            )
        st = self.db_path.stat()
        return (st.st_mtime_ns, st.st_size)

    def _ensure_connection(self) -> tuple[Any, set[str]]:
        with self._cond:
            while self._reloading:
                self._cond.wait(timeout=1.0)
            sig = self._current_sig()
            if self._root_con is None or self._db_sig != sig:
                if self._root_con is not None:
                    try:
                        self._root_con.close()
                    except Exception:
                        pass
                self._root_con = duckdb.connect(str(self.db_path), read_only=True)
                self._db_sig = sig
                self._tables_cache = {r[0] for r in self._root_con.execute("SHOW TABLES").fetchall()}
                self._overview_cache = None
                self._catalog_cache = None
            cursor = self._root_con.cursor()
            self._active_cursors += 1
            return _ManagedCursor(cursor, self), self._tables_cache

    def _connect(self) -> duckdb.DuckDBPyConnection:
        con, _ = self._ensure_connection()
        return con

    @staticmethod
    def _assert_zero_pii(payload: dict[str, Any]) -> dict[str, Any]:
        hits = scan_text_for_pii(json.dumps(payload, default=str))
        if hits:
            raise RuntimeError(f"Privacy guard blocked API output containing potential PII: {hits}")
        return payload

    # ------------------------------------------------------------------
    # Metadata, Audit Log & Quarantine Ledger
    # ------------------------------------------------------------------

    def get_overview(self) -> dict[str, Any]:
        con, tables = self._ensure_connection()
        with self._cond:
            sig = self._db_sig
            if self._overview_cache is not None:
                con.close()
                return self._overview_cache
        try:
            meta = dict(con.execute("SELECT key, value FROM pipeline_metadata").fetchall())
            counts = json.loads(meta.get("counts_json", "{}"))
            pii_scan = json.loads(meta.get("pii_scan_json", "{}"))
            blank_field_report = json.loads(meta.get("blank_field_report_json", "[]"))
            unit_invariant = json.loads(meta.get("unit_invariant_json", '{"passed": true, "violating_loincs": []}'))
            kahn_dq = json.loads(meta.get("kahn_dq_json", '{"passed_checks": 0, "total_checks": 0, "score_pct": 0, "trust_gate": "UNKNOWN", "checks": []}'))
            stage_timings = json.loads(meta.get("stage_timings_json", "{}"))
            q_summary = [
                {"source_table": r[0], "reason_code": r[1], "count": int(r[2])}
                for r in con.execute("""
                    SELECT source_table, reason_code, COUNT(*)
                    FROM quarantine
                    GROUP BY 1, 2
                    ORDER BY 3 DESC, 1, 2
                """).fetchall()
            ]
            audit_rows = [
                {
                    "step_order": int(r[0]),
                    "stage": r[1],
                    "source_table": r[2],
                    "rule_name": r[3],
                    "rows_affected": int(r[4]),
                    "detail": r[5],
                }
                for r in con.execute("SELECT * FROM etl_audit_log ORDER BY step_order").fetchall()
            ]
            if {"catalog_conditions", "catalog_medications", "catalog_labs"}.issubset(tables):
                distinct_stats = {
                    "distinct_conditions": int(con.execute("SELECT COUNT(*) FROM catalog_conditions").fetchone()[0]),
                    "distinct_generic_drugs": int(con.execute("SELECT COUNT(*) FROM catalog_medications").fetchone()[0]),
                    "distinct_raw_drugs": int(con.execute("SELECT COUNT(DISTINCT raw_description) FROM medications").fetchone()[0]),
                    "distinct_loinc_codes": int(con.execute("SELECT COUNT(DISTINCT loinc_code) FROM observations").fetchone()[0]),
                }
            else:
                distinct_stats = {
                    "distinct_conditions": int(con.execute("SELECT COUNT(DISTINCT snomed_code) FROM conditions").fetchone()[0]),
                    "distinct_generic_drugs": int(con.execute("SELECT COUNT(DISTINCT generic_name) FROM medications").fetchone()[0]),
                    "distinct_raw_drugs": int(con.execute("SELECT COUNT(DISTINCT raw_description) FROM medications").fetchone()[0]),
                    "distinct_loinc_codes": int(con.execute("SELECT COUNT(DISTINCT loinc_code) FROM observations").fetchone()[0]),
                }
            payload = self._assert_zero_pii({
                "data_dir_name": meta.get("data_dir_name", ""),
                "data_dir_path": meta.get("data_dir_path", ""),
                "dataset_fingerprint": meta.get("dataset_fingerprint", ""),
                "run_timestamp_utc": meta.get("run_timestamp_utc", ""),
                "duration_seconds": float(meta.get("duration_seconds", 0.0)),
                "stage_timings": stage_timings,
                "date_shift_enabled": json.loads(meta.get("date_shift_enabled", "false")),
                "date_shift_max_days": int(meta.get("date_shift_max_days", 0)),
                "min_cell_size": self.min_cell_size,
                "counts": counts,
                "distinct_stats": distinct_stats,
                "pii_scan": pii_scan,
                "unit_invariant": unit_invariant,
                "kahn_dq": kahn_dq,
                "blank_field_report": blank_field_report,
                "quarantine_summary": q_summary,
                "audit_log": audit_rows,
            })
            with self._cond:
                if self._db_sig == sig:
                    self._overview_cache = payload
            return payload
        finally:
            con.close()

    def get_quarantine_records(
        self,
        *,
        source_table: str | None = None,
        reason_code: str | None = None,
        search: str | None = None,
        offset: int = 0,
        limit: int = 50,
    ) -> dict[str, Any]:
        con = self._connect()
        try:
            clauses: list[str] = []
            params: list[Any] = []
            if source_table:
                clauses.append("source_table = ?")
                params.append(source_table)
            if reason_code:
                clauses.append("reason_code = ?")
                params.append(reason_code)
            if search and search.strip():
                term = f"%{search.strip().lower()}%"
                clauses.append("(lower(reason_code) LIKE ? OR lower(reason_detail) LIKE ? OR lower(redacted_payload) LIKE ?)")
                params.extend([term, term, term])
            where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            total = int(con.execute(f"SELECT COUNT(*) FROM quarantine {where_sql}", params).fetchone()[0])
            safe_limit = min(max(limit, 1), 200)
            safe_offset = max(offset, 0)
            rows = con.execute(
                f"""
                SELECT quarantine_id, source_table, source_row_num, reason_code, reason_detail, redacted_payload
                FROM quarantine
                {where_sql}
                ORDER BY quarantine_id
                LIMIT ? OFFSET ?
                """,
                params + [safe_limit, safe_offset],
            ).fetchall()
            items = [
                {
                    "quarantine_id": int(r[0]),
                    "source_table": r[1],
                    "source_row_num": int(r[2]),
                    "reason_code": r[3],
                    "reason_detail": r[4],
                    "redacted_payload": json.loads(r[5]),
                }
                for r in rows
            ]
            return self._assert_zero_pii({
                "total": total,
                "offset": safe_offset,
                "limit": safe_limit,
                "items": items,
            })
        finally:
            con.close()

    def get_catalog(self) -> dict[str, Any]:
        """Return safe aggregate vocabulary catalogs (only terms with >= min_cell_size patients)."""
        con, tables = self._ensure_connection()
        with self._cond:
            sig = self._db_sig
            if self._catalog_cache is not None:
                con.close()
                return self._catalog_cache
        try:
            if {"catalog_conditions", "catalog_medications", "catalog_labs"}.issubset(tables):
                conditions = [
                    {"code": r[0], "description": r[1], "patient_count": int(r[2])}
                    for r in con.execute("""
                        SELECT snomed_code, description, patient_count
                        FROM catalog_conditions
                        WHERE patient_count >= ?
                        ORDER BY patient_count DESC
                        LIMIT 40
                    """, [self.min_cell_size]).fetchall()
                ]
                medications = [
                    {"generic_name": r[0], "patient_count": int(r[1]), "prescription_rows": int(r[2])}
                    for r in con.execute("""
                        SELECT generic_name, patient_count, prescription_rows
                        FROM catalog_medications
                        WHERE patient_count >= ?
                        ORDER BY patient_count DESC
                        LIMIT 40
                    """, [self.min_cell_size]).fetchall()
                ]
                labs = [
                    {
                        "loinc_code": r[0],
                        "description": r[1],
                        "unit": r[2],
                        "patient_count": int(r[3]),
                        "min_value": round(float(r[4]), 2) if r[4] is not None else None,
                        "median_value": round(float(r[5]), 2) if r[5] is not None else None,
                        "max_value": round(float(r[6]), 2) if r[6] is not None else None,
                    }
                    for r in con.execute("""
                        SELECT loinc_code, description, unit, patient_count, min_value, median_value, max_value
                        FROM catalog_labs
                        WHERE patient_count >= ?
                        ORDER BY patient_count DESC
                        LIMIT 40
                    """, [self.min_cell_size]).fetchall()
                ]
            else:
                conditions = [
                    {"code": r[0], "description": r[1], "patient_count": int(r[2])}
                    for r in con.execute("""
                        SELECT snomed_code, MIN(description), COUNT(DISTINCT patient_id) AS n
                        FROM conditions
                        GROUP BY snomed_code
                        HAVING COUNT(DISTINCT patient_id) >= ?
                        ORDER BY n DESC
                        LIMIT 40
                    """, [self.min_cell_size]).fetchall()
                ]
                medications = [
                    {"generic_name": r[0], "patient_count": int(r[1]), "prescription_rows": int(r[2])}
                    for r in con.execute("""
                        SELECT generic_name, COUNT(DISTINCT patient_id) AS n, COUNT(*) AS rows
                        FROM medications
                        GROUP BY generic_name
                        HAVING COUNT(DISTINCT patient_id) >= ?
                        ORDER BY n DESC
                        LIMIT 40
                    """, [self.min_cell_size]).fetchall()
                ]
                labs = [
                    {
                        "loinc_code": r[0],
                        "description": r[1],
                        "unit": r[2],
                        "patient_count": int(r[3]),
                        "min_value": round(float(r[4]), 2) if r[4] is not None else None,
                        "median_value": round(float(r[5]), 2) if r[5] is not None else None,
                        "max_value": round(float(r[6]), 2) if r[6] is not None else None,
                    }
                    for r in con.execute("""
                        SELECT loinc_code, MIN(description), MIN(unit), COUNT(DISTINCT patient_id) AS n,
                               quantile_cont(value_numeric, 0.05), median(value_numeric), quantile_cont(value_numeric, 0.95)
                        FROM observations
                        WHERE obs_type = 'numeric' AND value_numeric IS NOT NULL
                        GROUP BY loinc_code
                        HAVING COUNT(DISTINCT patient_id) >= ?
                        ORDER BY n DESC
                        LIMIT 40
                    """, [self.min_cell_size]).fetchall()
                ]
            payload = self._assert_zero_pii({
                "conditions": conditions,
                "medications": medications,
                "labs": labs,
            })
            with self._cond:
                if self._db_sig == sig:
                    self._catalog_cache = payload
            return payload
        finally:
            con.close()

    # ------------------------------------------------------------------
    # Core Cohort Query Execution
    # ------------------------------------------------------------------

    def _resolve_cohort_patients(
        self,
        con: duckdb.DuckDBPyConnection,
        req: CohortQueryRequest,
    ) -> tuple[set[str], list[str]]:
        """Execute parameterized SQL to obtain internal pseudonymized patient set (never returned)."""
        if req.lab_operator not in VALID_OPERATORS:
            raise ValueError(f"Unsupported lab operator: {req.lab_operator}")
        if req.lab_temporal not in VALID_TEMPORAL:
            raise ValueError(f"Unsupported temporal relation: {req.lab_temporal}")

        # Strict semantic & physiological bounds validation (never silently ignore a filter!)
        for field_name, val in (
            ("min_age_at_drug", req.min_age_at_drug),
            ("max_age_at_drug", req.max_age_at_drug),
            ("min_age_at_diagnosis", req.min_age_at_diagnosis),
            ("max_age_at_diagnosis", req.max_age_at_diagnosis),
        ):
            if val is not None and (int(val) < 0 or int(val) > 125):
                raise ValueError(f"{field_name} ({val}) is out of valid human range (0 to 125 years).")

        if req.min_age_at_drug is not None and req.max_age_at_drug is not None and req.min_age_at_drug > req.max_age_at_drug:
            raise ValueError(f"min_age_at_drug ({req.min_age_at_drug}) cannot exceed max_age_at_drug ({req.max_age_at_drug}).")
        if req.min_age_at_diagnosis is not None and req.max_age_at_diagnosis is not None and req.min_age_at_diagnosis > req.max_age_at_diagnosis:
            raise ValueError(f"min_age_at_diagnosis ({req.min_age_at_diagnosis}) cannot exceed max_age_at_diagnosis ({req.max_age_at_diagnosis}).")

        if (req.min_age_at_drug is not None or req.max_age_at_drug is not None) and not req.drug_generic:
            raise ValueError("Age at first drug filter requires specifying a generic medication.")
        if (req.min_age_at_diagnosis is not None or req.max_age_at_diagnosis is not None) and not (req.diagnosis_code or req.diagnosis_text):
            raise ValueError("Age at diagnosis filter requires specifying a diagnosis SNOMED code or keyword.")

        if not req.lab_code:
            if req.lab_threshold is not None:
                raise ValueError("Lab threshold requires specifying a LOINC lab code.")
            if req.lab_window_days is not None:
                raise ValueError("Lab window (max days) requires specifying a LOINC lab code.")
            if req.lab_temporal != "any":
                raise ValueError(f"Lab timing rule '{req.lab_temporal}' requires specifying a LOINC lab code.")
        else:
            if req.lab_threshold is not None and (math.isnan(req.lab_threshold) or math.isinf(req.lab_threshold)):
                raise ValueError("Lab threshold must be a finite number.")
            if req.lab_window_days is not None:
                if req.lab_window_days < 1 or req.lab_window_days > 36500:
                    raise ValueError("Lab window (max days) must be between 1 and 36,500 days.")
                if req.lab_temporal == "any":
                    raise ValueError("Lab window (max days) requires a relative lab timing rule (not 'any').")

        for yr_name, yr_val in (("min_birth_year", req.min_birth_year), ("max_birth_year", req.max_birth_year)):
            if yr_val is not None and (int(yr_val) < 1850 or int(yr_val) > 2026):
                raise ValueError(f"{yr_name} ({yr_val}) must be between 1850 and 2026.")
        if req.min_birth_year is not None and req.max_birth_year is not None and req.min_birth_year > req.max_birth_year:
            raise ValueError(f"min_birth_year ({req.min_birth_year}) cannot exceed max_birth_year ({req.max_birth_year}).")

        # Validate gender values, group_by allow-list, and contradictory include + exclude rules
        for g_name, g_val in (("gender", req.gender), ("exclude_gender", req.exclude_gender)):
            if g_val is not None and g_val.strip().upper() not in {"M", "F"}:
                raise ValueError(f"{g_name} must be 'M' or 'F' (got '{g_val}').")
        if req.group_by is not None and req.group_by not in VALID_GROUP_BY:
            raise ValueError(f"Unsupported group_by field: '{req.group_by}'. Allowed: {sorted(VALID_GROUP_BY)}")

        if req.diagnosis_code and req.exclude_diagnosis_code and req.diagnosis_code.strip() == req.exclude_diagnosis_code.strip():
            raise ValueError(f"Contradictory filter: SNOMED {req.diagnosis_code.strip()} is both required and excluded.")
        if req.diagnosis_code_2 and req.exclude_diagnosis_code and req.diagnosis_code_2.strip() == req.exclude_diagnosis_code.strip():
            raise ValueError(f"Contradictory filter: SNOMED {req.diagnosis_code_2.strip()} is both required and excluded.")
        if req.drug_generic and req.exclude_drug_generic and req.drug_generic.strip().lower() == req.exclude_drug_generic.strip().lower():
            raise ValueError(f"Contradictory filter: medication '{req.drug_generic.strip()}' is both required and excluded.")
        if req.drug_generic_2 and req.exclude_drug_generic and req.drug_generic_2.strip().lower() == req.exclude_drug_generic.strip().lower():
            raise ValueError(f"Contradictory filter: medication '{req.drug_generic_2.strip()}' is both required and excluded.")
        if req.gender and req.exclude_gender and req.gender.strip().upper() == req.exclude_gender.strip().upper():
            raise ValueError(f"Contradictory filter: gender '{req.gender.strip().upper()}' is both required and excluded.")
        if req.race and req.exclude_race and req.race.strip().lower() == req.exclude_race.strip().lower():
            raise ValueError(f"Contradictory filter: race '{req.race.strip()}' is both required and excluded.")
        if req.ethnicity and req.exclude_ethnicity and req.ethnicity.strip().lower() == req.exclude_ethnicity.strip().lower():
            raise ValueError(f"Contradictory filter: ethnicity '{req.ethnicity.strip()}' is both required and excluded.")

        ctes: list[str] = []
        joins: list[str] = []
        wheres: list[str] = []
        params: list[Any] = []
        criteria_desc: list[str] = []

        # 1. Diagnosis filter (primary + optional comorbidity + optional exclusion)
        if req.diagnosis_code or req.diagnosis_text:
            cond_wheres: list[str] = []
            if req.diagnosis_code:
                cond_wheres.append("snomed_code = ?")
                params.append(req.diagnosis_code.strip())
                criteria_desc.append(f"SNOMED={req.diagnosis_code.strip()}")
            if req.diagnosis_text:
                cond_wheres.append("lower(description) LIKE ?")
                params.append(f"%{req.diagnosis_text.strip().lower()}%")
                criteria_desc.append(f"diagnosis~'{req.diagnosis_text.strip()}'")
            ctes.append(f"""
                diag_cohort AS (
                    SELECT patient_id, MIN(start_date) AS first_diag_date
                    FROM conditions
                    WHERE {' AND '.join(cond_wheres)}
                    GROUP BY patient_id
                )
            """)
            joins.append("JOIN diag_cohort dc ON p.patient_id = dc.patient_id")

            diag_age_expr = """
                (
                    (date_part('year', dc.first_diag_date) - date_part('year', p.birth_date))
                    - CASE
                        WHEN (date_part('month', dc.first_diag_date), date_part('day', dc.first_diag_date))
                           < (date_part('month', p.birth_date), date_part('day', p.birth_date))
                        THEN 1 ELSE 0
                      END
                )
            """
            if req.min_age_at_diagnosis is not None:
                wheres.append(f"{diag_age_expr} >= ?")
                params.append(int(req.min_age_at_diagnosis))
                criteria_desc.append(f"age_at_diag>={req.min_age_at_diagnosis}")
            if req.max_age_at_diagnosis is not None:
                wheres.append(f"{diag_age_expr} <= ?")
                params.append(int(req.max_age_at_diagnosis))
                criteria_desc.append(f"age_at_diag<={req.max_age_at_diagnosis}")

        if req.diagnosis_code_2:
            wheres.append("EXISTS (SELECT 1 FROM conditions c2 WHERE c2.patient_id = p.patient_id AND c2.snomed_code = ?)")
            params.append(req.diagnosis_code_2.strip())
            criteria_desc.append(f"comorbidity_SNOMED={req.diagnosis_code_2.strip()}")

        if req.exclude_diagnosis_code:
            wheres.append("NOT EXISTS (SELECT 1 FROM conditions cx WHERE cx.patient_id = p.patient_id AND cx.snomed_code = ?)")
            params.append(req.exclude_diagnosis_code.strip())
            criteria_desc.append(f"exclude_SNOMED={req.exclude_diagnosis_code.strip()}")

        # 2. Medication filter (uses precomputed patient_first_drug when available, plus optional 2nd co-prescribed drug)
        #    Uses exact match OR word/slash-boundary regex so short names (e.g. 'ace') never match unrelated drugs ('acetaminophen').
        if req.drug_generic:
            drug_norm = req.drug_generic.strip().lower()
            drug_pat = rf"(?:^|[\s/]){re.escape(drug_norm)}(?:$|[\s/])"
            drug_src = "patient_first_drug" if "patient_first_drug" in self._tables_cache else "medications"
            date_col = "first_start_date" if drug_src == "patient_first_drug" else "start_date"
            ctes.append(f"""
                drug_cohort AS (
                    SELECT patient_id, MIN({date_col}) AS first_drug_date
                    FROM {drug_src}
                    WHERE generic_name = ? OR regexp_matches(lower(generic_name), ?)
                    GROUP BY patient_id
                )
            """)
            params.extend([drug_norm, drug_pat])
            joins.append("JOIN drug_cohort mc ON p.patient_id = mc.patient_id")
            criteria_desc.append(f"drug='{drug_norm}'")

            # Exact calendar age at first prescription date
            age_expr = """
                (
                    (date_part('year', mc.first_drug_date) - date_part('year', p.birth_date))
                    - CASE
                        WHEN (date_part('month', mc.first_drug_date), date_part('day', mc.first_drug_date))
                           < (date_part('month', p.birth_date), date_part('day', p.birth_date))
                        THEN 1 ELSE 0
                      END
                )
            """
            if req.min_age_at_drug is not None:
                wheres.append(f"{age_expr} >= ?")
                params.append(int(req.min_age_at_drug))
                criteria_desc.append(f"age_at_drug>={req.min_age_at_drug}")
            if req.max_age_at_drug is not None:
                wheres.append(f"{age_expr} <= ?")
                params.append(int(req.max_age_at_drug))
                criteria_desc.append(f"age_at_drug<={req.max_age_at_drug}")

        if req.drug_generic_2:
            drug2 = req.drug_generic_2.strip().lower()
            drug2_pat = rf"(?:^|[\s/]){re.escape(drug2)}(?:$|[\s/])"
            wheres.append("EXISTS (SELECT 1 FROM medications m2 WHERE m2.patient_id = p.patient_id AND (m2.generic_name = ? OR regexp_matches(lower(m2.generic_name), ?)))")
            params.extend([drug2, drug2_pat])
            criteria_desc.append(f"co_drug='{drug2}'")

        if req.exclude_drug_generic:
            ex_drug = req.exclude_drug_generic.strip().lower()
            ex_pat = rf"(?:^|[\s/]){re.escape(ex_drug)}(?:$|[\s/])"
            wheres.append("NOT EXISTS (SELECT 1 FROM medications mx WHERE mx.patient_id = p.patient_id AND (mx.generic_name = ? OR regexp_matches(lower(mx.generic_name), ?)))")
            params.extend([ex_drug, ex_pat])
            criteria_desc.append(f"exclude_drug='{ex_drug}'")

        # 3. Lab / Observation filter (with optional temporal ordering & day window relative to drug or diagnosis)
        if req.lab_code:
            op = VALID_OPERATORS[req.lab_operator]
            obs_clauses = ["o.patient_id = p.patient_id", "o.loinc_code = ?", "o.obs_type = 'numeric'"]
            obs_params: list[Any] = [req.lab_code.strip()]
            if req.lab_threshold is not None:
                obs_clauses.append(f"o.value_numeric {op} ?")
                obs_params.append(float(req.lab_threshold))
            if req.lab_temporal == "after_first_drug":
                if not req.drug_generic:
                    raise ValueError("lab_temporal='after_first_drug' requires drug_generic to be specified.")
                obs_clauses.append("o.obs_date > mc.first_drug_date")
                if req.lab_window_days is not None:
                    obs_clauses.append("datediff('day', mc.first_drug_date, o.obs_date) <= ?")
                    obs_params.append(int(req.lab_window_days))
            elif req.lab_temporal == "on_or_after_first_drug":
                if not req.drug_generic:
                    raise ValueError("lab_temporal='on_or_after_first_drug' requires drug_generic to be specified.")
                obs_clauses.append("o.obs_date >= mc.first_drug_date")
                if req.lab_window_days is not None:
                    obs_clauses.append("datediff('day', mc.first_drug_date, o.obs_date) <= ?")
                    obs_params.append(int(req.lab_window_days))
            elif req.lab_temporal == "before_first_drug":
                if not req.drug_generic:
                    raise ValueError("lab_temporal='before_first_drug' requires drug_generic to be specified.")
                obs_clauses.append("o.obs_date < mc.first_drug_date")
                if req.lab_window_days is not None:
                    obs_clauses.append("datediff('day', o.obs_date, mc.first_drug_date) <= ?")
                    obs_params.append(int(req.lab_window_days))
            elif req.lab_temporal == "after_first_diagnosis":
                if not (req.diagnosis_code or req.diagnosis_text):
                    raise ValueError("lab_temporal='after_first_diagnosis' requires a diagnosis filter.")
                obs_clauses.append("o.obs_date > dc.first_diag_date")
                if req.lab_window_days is not None:
                    obs_clauses.append("datediff('day', dc.first_diag_date, o.obs_date) <= ?")
                    obs_params.append(int(req.lab_window_days))

            wheres.append(f"EXISTS (SELECT 1 FROM observations o WHERE {' AND '.join(obs_clauses)})")
            params.extend(obs_params)
            thr_str = f"{op}{req.lab_threshold}" if req.lab_threshold is not None else "any"
            win_str = f", <= {req.lab_window_days}d" if req.lab_window_days is not None else ""
            criteria_desc.append(f"LOINC={req.lab_code.strip()} {thr_str} ({req.lab_temporal}{win_str})")

        # 4. Demographic filters
        if req.gender:
            wheres.append("upper(p.gender) = ?")
            params.append(req.gender.strip().upper())
            criteria_desc.append(f"gender={req.gender.strip().upper()}")
        if req.exclude_gender:
            wheres.append("COALESCE(upper(p.gender), '') != ?")
            params.append(req.exclude_gender.strip().upper())
            criteria_desc.append(f"gender!={req.exclude_gender.strip().upper()}")
        if req.race:
            wheres.append("lower(p.race) = ?")
            params.append(req.race.strip().lower())
            criteria_desc.append(f"race={req.race.strip().lower()}")
        if req.exclude_race:
            wheres.append("COALESCE(lower(p.race), '') != ?")
            params.append(req.exclude_race.strip().lower())
            criteria_desc.append(f"race!={req.exclude_race.strip().lower()}")
        if req.ethnicity:
            wheres.append("lower(p.ethnicity) = ?")
            params.append(req.ethnicity.strip().lower())
            criteria_desc.append(f"ethnicity={req.ethnicity.strip().lower()}")
        if req.exclude_ethnicity:
            wheres.append("COALESCE(lower(p.ethnicity), '') != ?")
            params.append(req.exclude_ethnicity.strip().lower())
            criteria_desc.append(f"ethnicity!={req.exclude_ethnicity.strip().lower()}")
        if req.state:
            wheres.append("lower(p.state) = ?")
            params.append(req.state.strip().lower())
            criteria_desc.append(f"state={req.state.strip()}")
        if req.min_birth_year is not None:
            wheres.append("date_part('year', p.birth_date) >= ?")
            params.append(int(req.min_birth_year))
            criteria_desc.append(f"birth_year>={req.min_birth_year}")
        if req.max_birth_year is not None:
            wheres.append("date_part('year', p.birth_date) <= ?")
            params.append(int(req.max_birth_year))
            criteria_desc.append(f"birth_year<={req.max_birth_year}")
        if req.deceased_only is True:
            wheres.append("p.death_date IS NOT NULL")
            criteria_desc.append("deceased=true")
        elif req.deceased_only is False:
            wheres.append("p.death_date IS NULL")
            criteria_desc.append("deceased=false")

        with_sql = f"WITH {', '.join(ctes)}" if ctes else ""
        join_sql = "\n".join(joins)
        where_sql = f"WHERE {' AND '.join(wheres)}" if wheres else ""

        sql = f"""
            {with_sql}
            SELECT DISTINCT p.patient_id
            FROM patients p
            {join_sql}
            {where_sql}
        """
        rows = con.execute(sql, params).fetchall()
        return {r[0] for r in rows}, criteria_desc

    def _build_attrition_funnel(
        self,
        con: duckdb.DuckDBPyConnection,
        req: CohortQueryRequest,
        *,
        session_id: str,
    ) -> list[dict[str, Any]]:
        """Build an OHDSI ATLAS / TriNetX step-by-step inclusion waterfall for any multi-filter query.
        Every intermediate step is independently protected by k >= min_cell_size suppression."""
        steps: list[tuple[str, CohortQueryRequest]] = [("All clean patients", CohortQueryRequest())]
        acc: dict[str, Any] = {}

        if req.diagnosis_code or req.diagnosis_text:
            acc["diagnosis_code"] = req.diagnosis_code
            acc["diagnosis_text"] = req.diagnosis_text
            desc = f"Diagnosis {req.diagnosis_code or req.diagnosis_text}"
            steps.append((desc, CohortQueryRequest(**acc)))
        if req.min_age_at_diagnosis is not None or req.max_age_at_diagnosis is not None:
            acc["min_age_at_diagnosis"] = req.min_age_at_diagnosis
            acc["max_age_at_diagnosis"] = req.max_age_at_diagnosis
            if req.min_age_at_diagnosis is not None and req.max_age_at_diagnosis is not None:
                d_lbl = (
                    f"Age {req.min_age_at_diagnosis} at diagnosis"
                    if req.min_age_at_diagnosis == req.max_age_at_diagnosis
                    else f"Age {req.min_age_at_diagnosis}–{req.max_age_at_diagnosis} at diagnosis"
                )
            elif req.min_age_at_diagnosis is not None:
                d_lbl = f"Age >= {req.min_age_at_diagnosis} at diagnosis"
            else:
                d_lbl = f"Age <= {req.max_age_at_diagnosis} at diagnosis"
            steps.append((d_lbl, CohortQueryRequest(**acc)))
        if req.diagnosis_code_2:
            acc["diagnosis_code_2"] = req.diagnosis_code_2
            steps.append((f"Comorbidity SNOMED {req.diagnosis_code_2}", CohortQueryRequest(**acc)))
        if req.exclude_diagnosis_code:
            acc["exclude_diagnosis_code"] = req.exclude_diagnosis_code
            steps.append((f"Excluding SNOMED {req.exclude_diagnosis_code}", CohortQueryRequest(**acc)))
        if req.drug_generic:
            acc["drug_generic"] = req.drug_generic
            steps.append((f"Medication '{req.drug_generic}'", CohortQueryRequest(**acc)))
        if req.min_age_at_drug is not None or req.max_age_at_drug is not None:
            acc["min_age_at_drug"] = req.min_age_at_drug
            acc["max_age_at_drug"] = req.max_age_at_drug
            if req.min_age_at_drug is not None and req.max_age_at_drug is not None:
                age_lbl = (
                    f"Age {req.min_age_at_drug} at drug start"
                    if req.min_age_at_drug == req.max_age_at_drug
                    else f"Age {req.min_age_at_drug}–{req.max_age_at_drug} at drug start"
                )
            elif req.min_age_at_drug is not None:
                age_lbl = f"Age >= {req.min_age_at_drug} at drug start"
            else:
                age_lbl = f"Age <= {req.max_age_at_drug} at drug start"
            steps.append((age_lbl, CohortQueryRequest(**acc)))
        if req.drug_generic_2:
            acc["drug_generic_2"] = req.drug_generic_2
            steps.append((f"Co-prescribed '{req.drug_generic_2}'", CohortQueryRequest(**acc)))
        if req.exclude_drug_generic:
            acc["exclude_drug_generic"] = req.exclude_drug_generic
            steps.append((f"Excluding '{req.exclude_drug_generic}'", CohortQueryRequest(**acc)))
        if req.lab_code:
            acc["lab_code"] = req.lab_code
            acc["lab_operator"] = req.lab_operator
            acc["lab_threshold"] = req.lab_threshold
            acc["lab_temporal"] = req.lab_temporal
            acc["lab_window_days"] = req.lab_window_days
            thr = f" {req.lab_operator} {req.lab_threshold}" if req.lab_threshold is not None else ""
            steps.append((f"Lab {req.lab_code}{thr} ({req.lab_temporal})", CohortQueryRequest(**acc)))
        if any(v is not None for v in (req.gender, req.race, req.ethnicity, req.state, req.exclude_race, req.exclude_ethnicity, req.exclude_gender, req.min_birth_year, req.max_birth_year, req.deceased_only)):
            for k in ("gender", "race", "ethnicity", "state", "exclude_race", "exclude_ethnicity", "exclude_gender", "min_birth_year", "max_birth_year", "deceased_only"):
                acc[k] = getattr(req, k)
            steps.append(("Demographic filters", CohortQueryRequest(**acc)))

        if len(steps) <= 2:
            return []

        raw_steps: list[tuple[str, set[str]]] = []
        for label, step_req in steps:
            pts, _ = self._resolve_cohort_patients(con, step_req)
            raw_steps.append((label, pts))

        # Step-to-step AND cross-query disclosure control: no pair of consecutive visible steps
        # (and no visible intermediate step vs the released final step OR prior session queries)
        # may differ by 1..(k-1) patients, and released intermediate sets are tracked in the firewall.
        k = self.min_cell_size
        final_n = len(raw_steps[-1][1])
        waterfall: list[dict[str, Any]] = []
        last_vis_n: int | None = None
        for idx, (label, pts) in enumerate(raw_steps, start=1):
            n = len(pts)
            is_last = idx == len(raw_steps)
            sup = n < k
            if not sup and not is_last:
                if last_vis_n is not None and 0 < (last_vis_n - n) < k:
                    sup = True
                elif 0 < (n - final_n) < k:
                    sup = True
                elif not self.firewall.can_release_waterfall_step(session_id, pts):
                    sup = True
            if not sup:
                last_vis_n = n
            waterfall.append({
                "step": idx,
                "description": label,
                "count": None if sup else n,
                "suppressed": sup,
            })
        return waterfall

    def query_cohort(
        self,
        req: CohortQueryRequest,
        *,
        session_id: str = "default",
        check_differencing: bool = True,
        dp_epsilon: float | None = None,
        include_funnel: bool = True,
    ) -> dict[str, Any]:
        """Run a privacy-safe aggregate cohort query with k>=10, differencing checks,
        optional epsilon-Differential Privacy mode, and ATLAS-style attrition waterfall."""
        con = self._connect()
        try:
            matched, criteria = self._resolve_cohort_patients(con, req)
            label = req.label or (", ".join(criteria) if criteria else "All patients")
            verdict = self.firewall.evaluate(
                session_id=session_id,
                query_label=label,
                matched_patients=matched,
                check_differencing=check_differencing,
                dp_epsilon=dp_epsilon,
            )

            breakdown: list[dict[str, Any]] | None = None
            if verdict["allowed"] and req.group_by and dp_epsilon is None:
                if req.group_by not in VALID_GROUP_BY:
                    raise ValueError(f"Unsupported group_by field: {req.group_by}. Allowed: {sorted(VALID_GROUP_BY)}")
                col_expr = VALID_GROUP_BY[req.group_by]
                con.execute("CREATE TEMP TABLE _matched_ids (patient_id VARCHAR PRIMARY KEY)")
                con.executemany("INSERT INTO _matched_ids VALUES (?)", [(pid,) for pid in matched])
                raw_groups = con.execute(f"""
                    SELECT {col_expr} AS grp, COUNT(*) AS n
                    FROM patients p
                    JOIN _matched_ids m ON p.patient_id = m.patient_id
                    GROUP BY 1
                    ORDER BY 2 DESC, 1
                """).fetchall()
                con.execute("DROP TABLE _matched_ids")

                breakdown = apply_disclosure_control_to_breakdown(
                    [(str(grp), int(n)) for grp, n in raw_groups],
                    total_count=len(matched),
                    min_cell_size=self.min_cell_size,
                )

            # Build step-by-step attrition waterfall for multi-criteria allowed exact queries
            attrition: list[dict[str, Any]] = []
            if include_funnel and verdict["allowed"] and dp_epsilon is None:
                attrition = self._build_attrition_funnel(con, req, session_id=session_id)

            cohort_def = {k: v for k, v in asdict(req).items() if v is not None and k != "label"}

            # Attach cryptographic zero-PII reproducibility receipt & shift warnings for allowed queries
            receipt = None
            query_warnings: list[str] = []
            if verdict["allowed"]:
                meta = dict(con.execute("SELECT key, value FROM pipeline_metadata").fetchall())
                kahn_dq = json.loads(meta.get("kahn_dq_json", '{"score_pct": 100.0}'))
                ds_enabled = json.loads(meta.get("date_shift_enabled", "false"))
                if ds_enabled and (req.min_birth_year is not None or req.max_birth_year is not None):
                    query_warnings.append(
                        "Birth year filtering operates on HIPAA date-shifted birth dates (+/-365d) and is approximate; "
                        "use age-at-drug or age-at-diagnosis for exact date-shift-invariant age cohorts."
                    )
                receipt = compute_study_receipt(
                    dataset_fingerprint=meta.get("dataset_fingerprint", ""),
                    kahn_dq_score=float(kahn_dq.get("score_pct", 100.0)),
                    date_shift_enabled=ds_enabled,
                    min_cell_size=self.min_cell_size,
                    privacy_mode=verdict.get("privacy_mode", "exact"),
                    cohort_definition=cohort_def,
                    released_count=verdict.get("count"),
                )

            return self._assert_zero_pii({
                "query_label": label,
                "criteria": criteria,
                "cohort_definition": cohort_def,
                "reproducibility_receipt": receipt,
                "warnings": query_warnings,
                **verdict,
                "attrition": attrition,
                "breakdown_by": req.group_by if breakdown is not None else None,
                "breakdown": breakdown,
            })
        finally:
            con.close()

    def parse_natural_language_query(self, prompt: str) -> dict[str, Any]:
        """Deterministic, zero-API natural-language parser translating clinical questions
        into structured CohortQueryRequest parameters using live database vocabularies,
        with strict bounds and direction-aware age/negation handling."""
        text = prompt.strip()
        # Normalize thousands separators inside numeric tokens (e.g. "1,200" -> "1200")
        low = re.sub(r"(?<=\d),(?=\d{3}\b)", "", text.lower())
        fields: dict[str, Any] = {}
        matched_clauses: list[str] = []
        warnings: list[str] = []
        errors: list[str] = []

        # 1. Known clinical diagnosis synonyms -> SNOMED
        diag_synonyms: list[tuple[str, str, str]] = [
            (r"\b(?:type\s*2\s*diabetes|type\s*ii\s*diabetes|t2d|diabetes\s+mellitus|diabetes|diabetic)\b", "44054006", "Diabetes (SNOMED 44054006)"),
            (r"\bprediabetes\b", "15777000", "Prediabetes (SNOMED 15777000)"),
            (r"\b(?:hypertension|high\s+blood\s+pressure|htn)\b", "59621000", "Hypertension (SNOMED 59621000)"),
            (r"\b(?:anemia|anaemia)\b", "271737000", "Anemia (SNOMED 271737000)"),
            (r"\b(?:obesity|obese)\b", "162864005", "Obesity BMI 30+ (SNOMED 162864005)"),
            (r"\b(?:asthma)\b", "195967001", "Asthma (SNOMED 195967001)"),
            (r"\b(?:coronary\s+heart\s+disease|chd)\b", "53741008", "Coronary Heart Disease (SNOMED 53741008)"),
            (r"\b(?:atrial\s+fibrillation|afib)\b", "49436004", "Atrial Fibrillation (SNOMED 49436004)"),
            (r"\b(?:stroke)\b", "230690007", "Stroke (SNOMED 230690007)"),
            (r"\b(?:cystic\s+fibrosis)\b", "427089005", "Diabetes from Cystic Fibrosis (SNOMED 427089005)"),
        ]

        matched_diags: list[tuple[str, str]] = []
        excluded_diags: list[tuple[str, str]] = []
        for code_match in re.findall(r"\bsnomed\s*[:=]?\s*(\d{5,18})\b", low):
            matched_diags.append((code_match, f"SNOMED {code_match}"))
        for pat, code, label in diag_synonyms:
            if re.search(pat, low):
                if code == "44054006" and "prediabetes" in low and not re.search(r"\b(?:type\s*2|t2d|(?<!pre)diabetes|diabetic)\b", low.replace("prediabetes", "")):
                    continue
                if all(c != code for c, _ in matched_diags) and all(c != code for c, _ in excluded_diags):
                    if re.search(rf"\b(?:without|excluding|exclude|no(?:\s+history\s+of)?|not|non-?)\s*{pat}", low):
                        excluded_diags.append((code, label))
                    else:
                        matched_diags.append((code, label))

        # Dynamic fallback: match live condition descriptions (k >= min_cell_size only!) even when a synonym matched
        con, tables = self._ensure_connection()
        try:
            if len(matched_diags) < 2:
                cond_sql = (
                    "SELECT snomed_code, description FROM catalog_conditions WHERE patient_count >= ? ORDER BY patient_count DESC LIMIT 500"
                    if "catalog_conditions" in tables
                    else "SELECT snomed_code, MIN(description) FROM conditions GROUP BY 1 HAVING COUNT(DISTINCT patient_id) >= ? ORDER BY COUNT(*) DESC LIMIT 500"
                )
                for snomed, desc in con.execute(cond_sql, [self.min_cell_size]).fetchall():
                    if not desc or any(c == snomed for c, _ in matched_diags) or any(c == snomed for c, _ in excluded_diags):
                        continue
                    base_term = re.sub(r"\s*\([^)]*\)\s*$", "", desc).strip().lower()
                    if len(base_term) >= 5 and re.search(rf"\b{re.escape(base_term)}\b", low):
                        if re.search(rf"\b(?:without|excluding|exclude|no(?:\s+history\s+of)?|not)\s+{re.escape(base_term)}\b", low):
                            excluded_diags.append((snomed, f"{base_term} (SNOMED {snomed})"))
                        else:
                            matched_diags.append((snomed, f"{base_term} (SNOMED {snomed})"))
                            if len(matched_diags) >= 2:
                                break

            med_sql = (
                "SELECT generic_name FROM catalog_medications WHERE patient_count >= ? ORDER BY patient_count DESC LIMIT 250"
                if "catalog_medications" in tables
                else "SELECT generic_name FROM medications GROUP BY 1 HAVING COUNT(DISTINCT patient_id) >= ? ORDER BY COUNT(*) DESC LIMIT 250"
            )
            all_drugs = [r[0] for r in con.execute(med_sql, [self.min_cell_size]).fetchall() if r[0]]
        finally:
            con.close()

        if matched_diags:
            fields["diagnosis_code"] = matched_diags[0][0]
            matched_clauses.append(f"Diagnosis: {matched_diags[0][1]}")
        if len(matched_diags) >= 2:
            fields["diagnosis_code_2"] = matched_diags[1][0]
            matched_clauses.append(f"Comorbidity: {matched_diags[1][1]}")
        if len(matched_diags) > 2:
            dropped = ", ".join(lbl for _, lbl in matched_diags[2:])
            warnings.append(f"Query builder supports up to 2 simultaneous diagnoses; ignored extra diagnosis filter(s): {dropped}.")
        if excluded_diags:
            fields["exclude_diagnosis_code"] = excluded_diags[0][0]
            matched_clauses.append(f"Exclude {excluded_diags[0][1]}")
            if len(excluded_diags) > 1:
                dropped_ex = ", ".join(lbl for _, lbl in excluded_diags[1:])
                warnings.append(f"Query builder supports 1 excluded diagnosis; ignored extra exclusion(s): {dropped_ex}.")

        # 2. Match generic medications (including negation like "without metformin" / "not on metformin")
        found_drugs: list[str] = []
        excluded_drugs: list[str] = []
        for drug in all_drugs:
            if len(drug) >= 4 and re.search(rf"\b{re.escape(drug)}\b", low):
                if re.search(rf"\b(?:without|excluding|exclude|no|not\s+on|not\s+taking)\s+{re.escape(drug)}\b", low):
                    if drug not in excluded_drugs:
                        excluded_drugs.append(drug)
                elif drug not in found_drugs:
                    found_drugs.append(drug)
        if found_drugs:
            fields["drug_generic"] = found_drugs[0]
            matched_clauses.append(f"Medication: {found_drugs[0]}")
        if len(found_drugs) >= 2:
            fields["drug_generic_2"] = found_drugs[1]
            matched_clauses.append(f"Co-drug: {found_drugs[1]}")
        if len(found_drugs) > 2:
            warnings.append(f"Query builder supports up to 2 simultaneous medications; ignored extra drug(s): {', '.join(found_drugs[2:])}.")
        if excluded_drugs:
            fields["exclude_drug_generic"] = excluded_drugs[0]
            matched_clauses.append(f"Exclude medication: {excluded_drugs[0]}")
            if len(excluded_drugs) > 1:
                warnings.append(f"Query builder supports 1 excluded medication; ignored extra exclusion(s): {', '.join(excluded_drugs[1:])}.")

        # 3. Lab LOINC + operator + threshold (track consumed spans so lab values never collide with age parsing!)
        lab_synonyms: list[tuple[str, str, str]] = [
            (r"\b(?:hba1c|a1c|hemoglobin\s*a1c)\b", "4548-4", "HbA1c (4548-4, %)"),
            (r"\b(?:glucose|blood\s+sugar)\b", "2339-0", "Glucose (2339-0, mg/dL)"),
            (r"\b(?:egfr|gfr)\b", "33914-3", "eGFR (33914-3, mL/min/1.73m2)"),
            (r"\b(?:systolic\s*(?:bp|blood\s*pressure)|sbp)\b", "8480-6", "Systolic BP (8480-6, mm[Hg])"),
            (r"\b(?:diastolic\s*(?:bp|blood\s*pressure)|dbp)\b", "8462-4", "Diastolic BP (8462-4, mm[Hg])"),
            (r"\b(?:total\s+cholesterol|cholesterol)\b", "2093-3", "Total Cholesterol (2093-3, mg/dL)"),
            (r"\b(?:ldl)\b", "18262-6", "LDL Cholesterol (18262-6, mg/dL)"),
            (r"\b(?:hdl)\b", "2085-9", "HDL Cholesterol (2085-9, mg/dL)"),
            (r"\b(?:triglycerides)\b", "2571-8", "Triglycerides (2571-8, mg/dL)"),
            (r"\b(?:creatinine)\b", "38483-4", "Creatinine (38483-4, mg/dL)"),
            (r"\b(?:bmi|body\s+mass\s+index)\b", "39156-5", "BMI (39156-5, kg/m2)"),
        ]

        op_map = {
            ">": ">", "above": ">", "over": ">", "greater than": ">", "higher than": ">",
            ">=": ">=", "at least": ">=", "or above": ">=", "or higher": ">=",
            "<": "<", "below": "<", "under": "<", "less than": "<", "lower than": "<",
            "<=": "<=", "at most": "<=", "or below": "<=",
            "=": "=", "equal to": "=", "equals": "=",
        }
        op_regex = r"(>=|<=|>|<|=|above|over|greater than|higher than|at least|below|under|less than|lower than|at most|equal to|equals)"
        consumed_spans: list[tuple[int, int]] = []

        # Explicit LOINC code mention (e.g. "LOINC 4548-4 > 6.5")
        extra_labs: list[str] = []
        m_explicit_loinc = re.search(r"\bloinc\s*[:=]?\s*(\d{3,6}-\d)\b", low)
        if m_explicit_loinc:
            lcode = m_explicit_loinc.group(1)
            fields["lab_code"] = lcode
            tail = low[m_explicit_loinc.end():m_explicit_loinc.end() + 45]
            m_val = re.search(rf"{op_regex}\s*(-?\d+(?:\.\d+)?)", tail)
            if m_val:
                raw_op = m_val.group(1).strip()
                fields["lab_operator"] = op_map.get(raw_op, ">")
                fields["lab_threshold"] = float(m_val.group(2))
                matched_clauses.append(f"Lab: LOINC {lcode} {fields['lab_operator']} {fields['lab_threshold']}")
                consumed_spans.append((m_explicit_loinc.start(), m_explicit_loinc.end() + m_val.end()))
            else:
                matched_clauses.append(f"Lab: LOINC {lcode}")
                consumed_spans.append((m_explicit_loinc.start(), m_explicit_loinc.end()))

        for pat, lcode, llabel in lab_synonyms:
            m_lab = re.search(pat, low)
            if m_lab:
                if "lab_code" not in fields:
                    fields["lab_code"] = lcode
                    tail = low[m_lab.end():m_lab.end() + 45]
                    m_val = re.search(rf"{op_regex}\s*(-?\d+(?:\.\d+)?)", tail)
                    if m_val:
                        raw_op = m_val.group(1).strip()
                        fields["lab_operator"] = op_map.get(raw_op, ">")
                        fields["lab_threshold"] = float(m_val.group(2))
                        matched_clauses.append(f"Lab: {llabel} {fields['lab_operator']} {fields['lab_threshold']}")
                        consumed_spans.append((m_lab.start(), m_lab.end() + m_val.end()))
                    else:
                        matched_clauses.append(f"Lab: {llabel}")
                        consumed_spans.append((m_lab.start(), m_lab.end()))
                elif lcode != fields["lab_code"]:
                    extra_labs.append(llabel)
        if extra_labs:
            warnings.append(f"Query builder supports 1 lab filter at a time; ignored extra lab(s): {', '.join(extra_labs)}.")

        # 4. Temporal relation & window
        if "lab_code" in fields:
            if re.search(r"\b(?:on\s+or\s+after)\b", low) and "drug_generic" in fields:
                fields["lab_temporal"] = "on_or_after_first_drug"
                matched_clauses.append("Timing: on or after first drug date")
            elif re.search(r"\b(?:after\s+(?:their\s+)?(?:first\s+)?(?:drug|medication|starting|start|metformin|lisinopril|simvastatin)|post[- ]?(?:drug|metformin))\b", low) and "drug_generic" in fields:
                fields["lab_temporal"] = "after_first_drug"
                matched_clauses.append("Timing: strictly after first drug date")
            elif re.search(r"\bbefore\s+(?:their\s+)?(?:first\s+)?(?:drug|medication|starting)\b", low) and "drug_generic" in fields:
                fields["lab_temporal"] = "before_first_drug"
                matched_clauses.append("Timing: before first drug date")
            elif re.search(r"\bafter\s+(?:their\s+)?(?:first\s+)?diagnosis\b", low) and "diagnosis_code" in fields:
                fields["lab_temporal"] = "after_first_diagnosis"
                matched_clauses.append("Timing: after first diagnosis date")

            m_win = re.search(r"\bwithin\s+(\d+)\s*(days?|months?|years?)\b", low)
            if m_win:
                qty = int(m_win.group(1))
                unit = m_win.group(2)
                days = qty * 365 if unit.startswith("year") else (qty * 30 if unit.startswith("month") else qty)
                if "lab_temporal" not in fields:
                    if "drug_generic" in fields:
                        fields["lab_temporal"] = "after_first_drug"
                    elif "diagnosis_code" in fields:
                        fields["lab_temporal"] = "after_first_diagnosis"
                fields["lab_window_days"] = days
                matched_clauses.append(f"Window: <= {days} days")
                consumed_spans.append((m_win.start(), m_win.end()))

        # Blank out consumed lab/window/SNOMED spans before parsing age so "systolic bp over 140" or "egfr below 60" never collides with age!
        age_chars = list(low)
        for s_idx, e_idx in consumed_spans:
            for i in range(s_idx, min(e_idx, len(age_chars))):
                age_chars[i] = " "
        age_text = re.sub(r"\bsnomed\s*[:=]?\s*\d{5,18}\b", " ", "".join(age_chars))

        # 5. Direction-aware, bounds-validated Age extraction (range, <, <=, >, >=, exact "at age X", adults)
        age_min: int | None = None
        age_max: int | None = None

        m_range = (
            re.search(r"\b(?:aged?|age)\s*(?:between\s+)?(-?\d+)\s*(?:to|and|-|–)\s*(-?\d+)\b", age_text)
            or re.search(r"\bbetween\s+(-?\d+)\s*(?:to|and)\s*(-?\d+)\s*(?:years?\s*old|yrs?)\b", age_text)
        )
        m_lt = re.search(
            r"\b(?:younger\s+than)\s+(?:aged?\s+)?(-?\d+)\b"
            r"|\b(?:under|below)\s+(?:age\s+)?(-?\d+)\b"
            r"|\b(?:aged?|age)\s*(?:<|under|below|less\s+than|younger\s+than)\s*(-?\d+)\b",
            age_text,
        )
        m_lte = re.search(
            r"\b(?:aged?|age)\s*(?:<=|at\s+most)\s*(-?\d+)\b"
            r"|\b(?:aged?|age)?\s*(-?\d+)\s*(?:or\s+under|or\s+younger|and\s+under)\b",
            age_text,
        )
        m_gt = re.search(
            r"\b(?:aged?|age)\s*(?:>|over|above|older\s+than|greater\s+than)\s*(-?\d+)\b"
            r"|\b(?:older\s+than)\s+(?:aged?\s+)?(-?\d+)\b"
            r"|\b(?:over|above)\s+(?:age\s+)?(-?\d+)\b",
            age_text,
        )
        m_gte = re.search(
            r"\b(?:aged?|age)\s*(?:>=|at\s+least)\s*(-?\d+)\b"
            r"|\b(-?\d+)\s*(?:\+|or\s+over|or\s+older|and\s+over)\b",
            age_text,
        )
        m_exact = re.search(r"\b(?:at\s+age|age\s*=|aged|age)\s+(-?\d+)\b", age_text)

        if m_range:
            age_min, age_max = int(m_range.group(1)), int(m_range.group(2))
        elif m_lte:
            age_max = int(next(g for g in m_lte.groups() if g is not None))
        elif m_lt:
            raw_lt = int(next(g for g in m_lt.groups() if g is not None))
            age_max = raw_lt - 1
        elif m_gte:
            age_min = int(next(g for g in m_gte.groups() if g is not None))
        elif m_gt:
            raw_gt = int(next(g for g in m_gt.groups() if g is not None))
            age_min = raw_gt + 1
        elif m_exact:
            exact_v = int(m_exact.group(1))
            age_min = exact_v
            age_max = exact_v
        elif re.search(r"\badults?\b", age_text):
            age_min = 18

        if age_min is not None or age_max is not None:
            for lbl, val in (("min age", age_min), ("max age", age_max)):
                if val is not None and (val < 0 or val > 125):
                    errors.append(f"Invalid {lbl} ({val}): human age must be between 0 and 125 years.")
            if age_min is not None and age_max is not None and age_min > age_max:
                errors.append(f"Invalid age range ({age_min} to {age_max}): minimum age cannot exceed maximum age.")

            if not errors:
                prefer_diag = bool(re.search(r"\b(?:at|of)\s+diagnosis\b", low))
                if "drug_generic" in fields and not (prefer_diag and "diagnosis_code" in fields):
                    if age_min is not None:
                        fields["min_age_at_drug"] = age_min
                    if age_max is not None:
                        fields["max_age_at_drug"] = age_max
                    if age_min is not None and age_max is not None:
                        matched_clauses.append(
                            f"Age at drug = {age_min}" if age_min == age_max else f"Age at drug: {age_min}–{age_max}"
                        )
                    elif age_min is not None:
                        matched_clauses.append(f"Age at drug >= {age_min}")
                    else:
                        matched_clauses.append(f"Age at drug <= {age_max}")
                elif "diagnosis_code" in fields:
                    if age_min is not None:
                        fields["min_age_at_diagnosis"] = age_min
                    if age_max is not None:
                        fields["max_age_at_diagnosis"] = age_max
                    if age_min is not None and age_max is not None:
                        matched_clauses.append(
                            f"Age at diagnosis = {age_min}" if age_min == age_max else f"Age at diagnosis: {age_min}–{age_max}"
                        )
                    elif age_min is not None:
                        matched_clauses.append(f"Age at diagnosis >= {age_min}")
                    else:
                        matched_clauses.append(f"Age at diagnosis <= {age_max}")
                else:
                    warnings.append("Age filter requires a diagnosis or medication so age can be computed accurately under HIPAA date shifting.")

        # 6. Demographics (including negation like "excluding female" / "without men"), birth year, vital status & group_by
        if re.search(r"\b(?:excluding|exclude|without|not|no)\s+(?:gender\s*=?\s*)?(?:female|females|women)\b", low):
            fields["exclude_gender"] = "F"
            matched_clauses.append("Exclude gender: F")
        elif re.search(r"\b(?:excluding|exclude|without|not|no)\s+(?:gender\s*=?\s*)?(?:male|males|men)\b", low):
            fields["exclude_gender"] = "M"
            matched_clauses.append("Exclude gender: M")
        elif re.search(r"\b(?:female|females|women)\b", low):
            fields["gender"] = "F"
            matched_clauses.append("Gender: F")
        elif re.search(r"\b(?:male|males|men)\b", low):
            fields["gender"] = "M"
            matched_clauses.append("Gender: M")

        matched_races: list[str] = []
        excluded_races: list[str] = []
        for rname in ("white", "black", "asian", "native"):
            if re.search(rf"\b(?:excluding|exclude|without)\s+(?:race\s*=?\s*)?{rname}\b", low):
                excluded_races.append(rname)
            elif re.search(rf"\b{rname}\b", low):
                matched_races.append(rname)
        if matched_races:
            fields["race"] = matched_races[0]
            matched_clauses.append(f"Race: {matched_races[0]}")
            if len(matched_races) > 1:
                warnings.append(f"Query builder supports 1 race filter; ignored extra race(s): {', '.join(matched_races[1:])}.")
        if excluded_races:
            fields["exclude_race"] = excluded_races[0]
            matched_clauses.append(f"Exclude race: {excluded_races[0]}")
            if len(excluded_races) > 1:
                warnings.append(f"Query builder supports 1 excluded race; ignored extra exclusion(s): {', '.join(excluded_races[1:])}.")

        m_born_after = re.search(r"\bborn\s+(?:in\s+or\s+after|after|since|>=)\s+(\d{4})\b", low)
        m_born_before = re.search(r"\bborn\s+(?:in\s+or\s+before|before|prior\s+to|<=)\s+(\d{4})\b", low)
        if m_born_after:
            yr = int(m_born_after.group(1))
            if yr < 1850 or yr > 2026:
                errors.append(f"Invalid birth year ({yr}): must be between 1850 and 2026.")
            else:
                fields["min_birth_year"] = yr
                matched_clauses.append(f"Born >= {yr}")
        if m_born_before:
            yr = int(m_born_before.group(1))
            if yr < 1850 or yr > 2026:
                errors.append(f"Invalid birth year ({yr}): must be between 1850 and 2026.")
            else:
                fields["max_birth_year"] = yr
                matched_clauses.append(f"Born <= {yr}")
        if "min_birth_year" in fields and "max_birth_year" in fields and fields["min_birth_year"] > fields["max_birth_year"]:
            errors.append(f"Invalid birth year range ({fields['min_birth_year']} to {fields['max_birth_year']}): minimum cannot exceed maximum.")

        if re.search(r"\b(?:deceased|dead|died)\b", low):
            fields["deceased_only"] = True
            matched_clauses.append("Vital status: deceased")
        elif re.search(r"\b(?:living|alive)\b", low):
            fields["deceased_only"] = False
            matched_clauses.append("Vital status: living")

        m_grp = re.search(r"\b(?:by|stratified\s+by|grouped\s+by)\s+(gender|sex|race|ethnicity|state|marital)\b", low)
        if m_grp:
            g = m_grp.group(1)
            fields["group_by"] = "gender" if g == "sex" else ("marital_status" if g == "marital" else g)
            matched_clauses.append(f"Stratify by: {fields['group_by']}")

        return {
            "prompt": text,
            "fields": fields,
            "matched_clauses": matched_clauses,
            "warnings": warnings,
            "error": errors[0] if errors else None,
            "parsed_ok": len(fields) > 0 and len(errors) == 0,
        }

    def answer_research_question(self, *, session_id: str = "research-benchmark") -> dict[str, Any]:
        """Answer the primary hackathon clinical research question with full step-by-step cohort funnel."""
        con = self._connect()
        try:
            meta = dict(con.execute("SELECT key, value FROM pipeline_metadata").fetchall())
            date_shift_enabled = json.loads(meta.get("date_shift_enabled", "false"))

            steps_spec = [
                (
                    "Total clean patients in cohort store",
                    CohortQueryRequest(label="Funnel 1: All patients"),
                ),
                (
                    "Diagnosed with Type 2 Diabetes (SNOMED 44054006, any date)",
                    CohortQueryRequest(diagnosis_code="44054006", label="Funnel 2: Type 2 Diabetes"),
                ),
                (
                    "Type 2 Diabetes + Metformin prescription (aged >= 18 at first metformin date)",
                    CohortQueryRequest(
                        diagnosis_code="44054006",
                        drug_generic="metformin",
                        min_age_at_drug=18,
                        label="Funnel 3: T2D + Metformin (age >= 18)",
                    ),
                ),
                (
                    "At least one HbA1c (LOINC 4548-4) > 5.7% on a strictly later day than first metformin",
                    CohortQueryRequest(
                        diagnosis_code="44054006",
                        drug_generic="metformin",
                        min_age_at_drug=18,
                        lab_code="4548-4",
                        lab_operator=">",
                        lab_threshold=5.7,
                        lab_temporal="after_first_drug",
                        label="Official Research Question: T2D + Metformin (>=18) + Post-Start HbA1c > 5.7%",
                    ),
                ),
            ]

            raw_funnel: list[tuple[str, int]] = []
            for desc, qreq in steps_spec:
                matched, _ = self._resolve_cohort_patients(con, qreq)
                raw_funnel.append((desc, len(matched)))

            # Read-only benchmark summary: enforce k >= min_cell_size + step-to-step diff guard
            # directly WITHOUT polluting clinivault_audit.db on every page load!
            k = self.min_cell_size
            final_n = raw_funnel[-1][1]
            final_allowed = final_n >= k
            funnel: list[dict[str, Any]] = []
            last_vis_n: int | None = None
            for idx, (desc, n) in enumerate(raw_funnel, start=1):
                is_last = idx == len(raw_funnel)
                sup = n < k
                if not sup and not is_last:
                    if last_vis_n is not None and 0 < (last_vis_n - n) < k:
                        sup = True
                    elif final_allowed and 0 < (n - final_n) < k:
                        sup = True
                if not sup:
                    last_vis_n = n
                funnel.append({
                    "step": idx,
                    "description": desc,
                    "count": None if sup else n,
                    "suppressed": sup,
                })

            final_verdict: dict[str, Any] = {
                "allowed": final_allowed,
                "suppressed": not final_allowed,
                "count": final_n if final_allowed else None,
                "status": "ALLOWED" if final_allowed else "SUPPRESSED_SMALL_CELL",
            }

            # Also compute aggregate HbA1c summary & privacy-safe binned distribution for the adult T2D+Metformin cohort
            hba1c_stats = None
            hba1c_distribution: list[dict[str, Any]] = []
            if final_verdict.get("allowed"):
                stat_row = con.execute("""
                    WITH t2d AS (SELECT DISTINCT patient_id FROM conditions WHERE snomed_code = '44054006'),
                    met AS (SELECT patient_id, MIN(start_date) AS first_met FROM medications WHERE generic_name = 'metformin' GROUP BY 1),
                    eligible AS (
                        SELECT p.patient_id, m.first_met
                        FROM patients p
                        JOIN t2d d USING (patient_id)
                        JOIN met m USING (patient_id)
                        WHERE (
                            (date_part('year', m.first_met) - date_part('year', p.birth_date))
                            - CASE WHEN (date_part('month', m.first_met), date_part('day', m.first_met))
                                      < (date_part('month', p.birth_date), date_part('day', p.birth_date))
                                   THEN 1 ELSE 0 END
                        ) >= 18
                    ),
                    qualifying_obs AS (
                        SELECT o.patient_id, o.value_numeric,
                               datediff('day', e.first_met, o.obs_date) AS days_after
                        FROM observations o
                        JOIN eligible e USING (patient_id)
                        WHERE o.loinc_code = '4548-4'
                          AND o.obs_type = 'numeric'
                          AND o.obs_date > e.first_met
                          AND o.value_numeric > 5.7
                    )
                    SELECT COUNT(*) AS obs_count,
                           ROUND(AVG(value_numeric), 2) AS mean_hba1c,
                           ROUND(median(value_numeric), 2) AS median_hba1c,
                           ROUND(quantile_cont(value_numeric, 0.95), 2) AS p95_hba1c,
                           ROUND(median(days_after), 0) AS median_days_after
                    FROM qualifying_obs
                """).fetchone()
                if stat_row and stat_row[0]:
                    hba1c_stats = {
                        "qualifying_observations": int(stat_row[0]),
                        "mean_hba1c_pct": float(stat_row[1]),
                        "median_hba1c_pct": float(stat_row[2]),
                        "p95_hba1c_pct": float(stat_row[3]),
                        "max_hba1c_pct": float(stat_row[3]),
                        "median_days_after_metformin": int(stat_row[4]),
                    }

                # Peak post-metformin HbA1c patient distribution across clinical thresholds (k>=10 protected)
                bin_rows = con.execute("""
                    WITH t2d AS (SELECT DISTINCT patient_id FROM conditions WHERE snomed_code = '44054006'),
                    met AS (SELECT patient_id, MIN(start_date) AS first_met FROM medications WHERE generic_name = 'metformin' GROUP BY 1),
                    eligible AS (
                        SELECT p.patient_id, m.first_met
                        FROM patients p
                        JOIN t2d d USING (patient_id)
                        JOIN met m USING (patient_id)
                        WHERE (
                            (date_part('year', m.first_met) - date_part('year', p.birth_date))
                            - CASE WHEN (date_part('month', m.first_met), date_part('day', m.first_met))
                                      < (date_part('month', p.birth_date), date_part('day', p.birth_date))
                                   THEN 1 ELSE 0 END
                        ) >= 18
                    ),
                    peak_after AS (
                        SELECT e.patient_id, MAX(o.value_numeric) AS peak_val
                        FROM eligible e
                        LEFT JOIN observations o
                            ON o.patient_id = e.patient_id
                           AND o.loinc_code = '4548-4'
                           AND o.obs_type = 'numeric'
                           AND o.obs_date > e.first_met
                        GROUP BY e.patient_id
                    ),
                    binned AS (
                        SELECT
                            CASE
                                WHEN peak_val IS NULL THEN 'No post-start HbA1c'
                                WHEN peak_val <= 5.7 THEN 'Normal (<= 5.7%)'
                                WHEN peak_val <= 6.4 THEN 'Prediabetic range (5.8-6.4%)'
                                WHEN peak_val <= 7.9 THEN 'Elevated (6.5-7.9%)'
                                ELSE 'High (>= 8.0%)'
                            END AS bucket,
                            CASE
                                WHEN peak_val IS NULL THEN 1
                                WHEN peak_val <= 5.7 THEN 2
                                WHEN peak_val <= 6.4 THEN 3
                                WHEN peak_val <= 7.9 THEN 4
                                ELSE 5
                            END AS ord
                        FROM peak_after
                    )
                    SELECT bucket, COUNT(*) AS n
                    FROM binned
                    GROUP BY bucket, ord
                    ORDER BY ord
                """).fetchall()
                eligible_total = sum(int(r[1]) for r in bin_rows)
                sdc_bins = apply_disclosure_control_to_breakdown(
                    [(str(r[0]), int(r[1])) for r in bin_rows],
                    total_count=eligible_total,
                    min_cell_size=self.min_cell_size,
                )
                hba1c_distribution = [
                    {
                        "bucket": b["group"],
                        "count": b["count"],
                        "suppressed": b["suppressed"],
                    }
                    for b in sdc_bins
                ]

            return self._assert_zero_pii({
                "question": (
                    "How many patients aged 18 or over when they started metformin, with type 2 diabetes, "
                    "had at least one HbA1c above 5.7% after their first metformin date?"
                ),
                "answer": final_verdict.get("count"),
                "suppressed": final_verdict.get("suppressed", True),
                "status": final_verdict.get("status"),
                "date_shift_enabled": date_shift_enabled,
                "rules_applied": {
                    "diabetes_snomed_code": "44054006 (any date)",
                    "metformin_normalization": "generic_name = 'metformin' (earliest calendar START date)",
                    "age_rule": "Exact calendar age >= 18 on first metformin date",
                    "hba1c_rule": "LOINC 4548-4, canonical unit '%', value > 5.7, strictly later calendar day (obs_date > first_met_date)",
                },
                "funnel": funnel,
                "hba1c_stats": hba1c_stats,
                "hba1c_distribution": hba1c_distribution,
            })
        finally:
            con.close()

    def get_demo_targets(self) -> dict[str, Any]:
        """Dynamically discover dataset-agnostic demo targets for small-cell & differencing tests
        without ever revealing exact <10 counts or individual patient identifiers."""
        con = self._connect()
        try:
            # 1. Discover a valid < min_cell_size cohort (first try rare diagnosis, else diagnosis + race)
            small_row = con.execute("""
                SELECT snomed_code, MIN(description)
                FROM conditions
                GROUP BY snomed_code
                HAVING COUNT(DISTINCT patient_id) BETWEEN 1 AND ?
                ORDER BY COUNT(DISTINCT patient_id) ASC, snomed_code
                LIMIT 1
            """, [self.min_cell_size - 1]).fetchone()

            if small_row:
                small_target: dict[str, Any] = {
                    "diagnosis_code": small_row[0],
                    "label": f"{small_row[1]} (SNOMED {small_row[0]})",
                }
            else:
                small_race = con.execute("""
                    SELECT c.snomed_code, MIN(c.description), p.race
                    FROM conditions c
                    JOIN patients p USING (patient_id)
                    WHERE p.race IS NOT NULL
                    GROUP BY c.snomed_code, p.race
                    HAVING COUNT(DISTINCT c.patient_id) BETWEEN 1 AND ?
                    ORDER BY COUNT(DISTINCT c.patient_id) ASC, c.snomed_code
                    LIMIT 1
                """, [self.min_cell_size - 1]).fetchone()
                if small_race:
                    small_target = {
                        "diagnosis_code": small_race[0],
                        "race": small_race[2],
                        "label": f"{small_race[1]} + race='{small_race[2]}'",
                    }
                else:
                    small_target = {
                        "diagnosis_code": "000000000",
                        "label": "Non-existent SNOMED 000000000",
                    }

            # 2. Discover a valid 2-step differencing attack pair (base cohort >= min_cell_size, excluded slice in 1..9)
            diff_row = con.execute("""
                WITH diag_totals AS (
                    SELECT snomed_code, MIN(description) AS descr, COUNT(DISTINCT patient_id) AS total_n
                    FROM conditions
                    GROUP BY snomed_code
                    HAVING COUNT(DISTINCT patient_id) >= ?
                ),
                race_slices AS (
                    SELECT c.snomed_code, p.race, COUNT(DISTINCT c.patient_id) AS slice_n
                    FROM conditions c
                    JOIN patients p USING (patient_id)
                    WHERE p.race IS NOT NULL
                    GROUP BY c.snomed_code, p.race
                    HAVING COUNT(DISTINCT c.patient_id) BETWEEN 1 AND ?
                )
                SELECT d.snomed_code, d.descr, r.race
                FROM diag_totals d
                JOIN race_slices r USING (snomed_code)
                WHERE (d.total_n - r.slice_n) >= ?
                ORDER BY CASE WHEN d.snomed_code = '44054006' THEN 0 ELSE 1 END, d.total_n DESC
                LIMIT 1
            """, [self.min_cell_size + 1, self.min_cell_size - 1, self.min_cell_size]).fetchone()

            if diff_row:
                diff_target: dict[str, Any] = {
                    "diagnosis_code": diff_row[0],
                    "exclude_race": diff_row[2],
                    "step1_label": f"All {diff_row[1]} patients (SNOMED {diff_row[0]})",
                    "step2_label": f"{diff_row[1]} excluding race='{diff_row[2]}'",
                }
            else:
                diff_target = {
                    "diagnosis_code": "44054006",
                    "exclude_race": "native",
                    "step1_label": "All Diabetes patients (SNOMED 44054006)",
                    "step2_label": "Diabetes excluding race='native'",
                }

            return self._assert_zero_pii({
                "small_cell": small_target,
                "differencing": diff_target,
            })
        finally:
            con.close()

    @staticmethod
    def preview_transform(
        *,
        sample_patient_id: str,
        sample_birth_date: str,
        sample_drug_date: str,
        sample_lab_date: str,
        sample_drug_description: str,
        sample_lab_code: str,
        sample_lab_value: str,
        sample_lab_unit: str,
        salt: str = "clinivault-default-research-salt-2026",
        date_shift_max_days: int = 365,
    ) -> dict[str, Any]:
        """Run the REAL pseudonymization, date-shifting, drug, and lab normalizers live on sample input."""
        pseudo_id = pseudonymize_id(sample_patient_id, salt=salt, prefix="PAT")
        offset_days = patient_date_shift_days(sample_patient_id, salt=salt, max_days=date_shift_max_days)

        b_date, b_err = parse_calendar_date(sample_birth_date)
        d_date, d_err = parse_calendar_date(sample_drug_date)
        l_date, l_err = parse_calendar_date(sample_lab_date)

        # Match pipeline chronology checks: events before birth date are quarantined
        if b_date and d_date and not d_err and d_date < b_date:
            d_err = "EVENT_BEFORE_BIRTH"
        if b_date and l_date and not l_err and l_date < b_date:
            l_err = "EVENT_BEFORE_BIRTH"

        shifted_b = shift_date(b_date, offset_days)
        shifted_d = shift_date(d_date, offset_days)
        shifted_l = shift_date(l_date, offset_days)

        orig_interval = (l_date - d_date).days if (l_date and d_date) else None
        shifted_interval = (shifted_l - shifted_d).days if (shifted_l and shifted_d) else None

        generic_drug = normalize_generic_drug_name(sample_drug_description)
        lab_val, lab_unit, lab_action, lab_err = normalize_lab_observation(
            sample_lab_code.strip(),
            sample_lab_value,
            sample_lab_unit,
            "numeric",
        )

        return {
            "pseudonym_id": pseudo_id,
            "date_shift_days": offset_days,
            "dates": {
                "birth_date": {"parsed": str(b_date) if b_date else None, "shifted": str(shifted_b) if shifted_b else None, "error": b_err},
                "drug_date": {"parsed": str(d_date) if d_date else None, "shifted": str(shifted_d) if shifted_d else None, "error": d_err},
                "lab_date": {"parsed": str(l_date) if l_date else None, "shifted": str(shifted_l) if shifted_l else None, "error": l_err},
                "interval_days_before": orig_interval,
                "interval_days_after": shifted_interval,
                "interval_preserved": orig_interval == shifted_interval,
            },
            "medication": {
                "raw": sample_drug_description,
                "generic_name": generic_drug,
            },
            "observation": {
                "loinc_code": sample_lab_code.strip(),
                "normalized_value": lab_val,
                "canonical_unit": lab_unit,
                "action": lab_action,
                "quarantine_reason": lab_err,
            },
        }

    def verify_study_receipt(self, receipt: dict[str, Any]) -> dict[str, Any]:
        """Cryptographically verify a zero-PII study reproducibility receipt against the live store."""
        con = self._connect()
        try:
            meta = dict(con.execute("SELECT key, value FROM pipeline_metadata").fetchall())
            live_fp = meta.get("dataset_fingerprint", "")
            kahn_dq = json.loads(meta.get("kahn_dq_json", '{"score_pct": 100.0}'))
            live_shift = json.loads(meta.get("date_shift_enabled", "false"))

            cohort_def = receipt.get("cohort_definition")
            if not isinstance(cohort_def, dict):
                return self._assert_zero_pii({
                    "verified": False,
                    "hash_valid": False,
                    "fingerprint_matches": False,
                    "count_matches": False,
                    "live_dataset_fingerprint": live_fp,
                    "live_date_shift_enabled": live_shift,
                    "live_kahn_dq_score": float(kahn_dq.get("score_pct", 100.0)),
                    "detail": "VERIFICATION FAILED: receipt is missing a valid 'cohort_definition' object.",
                })
            try:
                recomputed = compute_study_receipt(
                    dataset_fingerprint=str(receipt.get("dataset_fingerprint", "")),
                    kahn_dq_score=float(receipt.get("kahn_dq_score", 0.0)),
                    date_shift_enabled=bool(receipt.get("date_shift_enabled", False)),
                    min_cell_size=int(receipt.get("min_cell_size", self.min_cell_size)),
                    privacy_mode=str(receipt.get("privacy_mode", "exact")),
                    cohort_definition=cohort_def,
                    released_count=receipt.get("released_count"),
                )
            except (TypeError, ValueError) as exc:
                return self._assert_zero_pii({
                    "verified": False,
                    "hash_valid": False,
                    "fingerprint_matches": False,
                    "count_matches": False,
                    "live_dataset_fingerprint": live_fp,
                    "live_date_shift_enabled": live_shift,
                    "live_kahn_dq_score": float(kahn_dq.get("score_pct", 100.0)),
                    "detail": f"VERIFICATION FAILED: malformed receipt fields ({exc}).",
                })
            hash_valid = recomputed["receipt_hash"] == receipt.get("receipt_hash")
            fp_matches = live_fp == receipt.get("dataset_fingerprint")

            # CRITICAL: Never execute live SQL or reveal live counts if the receipt's cryptographic hash
            # or dataset fingerprint does not match (prevents unauthenticated exact-count oracle bypasses!).
            if not hash_valid or not fp_matches:
                return self._assert_zero_pii({
                    "verified": False,
                    "hash_valid": hash_valid,
                    "fingerprint_matches": fp_matches,
                    "count_matches": False,
                    "live_dataset_fingerprint": live_fp,
                    "live_date_shift_enabled": live_shift,
                    "live_kahn_dq_score": float(kahn_dq.get("score_pct", 100.0)),
                    "detail": (
                        f"VERIFICATION FAILED: hash_valid={hash_valid}, fingerprint_matches={fp_matches}. "
                        "Live cohort re-execution skipped because receipt signature or dataset fingerprint is invalid."
                    ),
                })

            # Re-run exact cohort count to verify reproducibility without echoing raw counts on mismatch
            allowed_keys = set(CohortQueryRequest.__dataclass_fields__.keys())
            clean_kwargs = {k: v for k, v in cohort_def.items() if k in allowed_keys}
            try:
                matched, _ = self._resolve_cohort_patients(con, CohortQueryRequest(**clean_kwargs))
            except (TypeError, ValueError) as exc:
                return self._assert_zero_pii({
                    "verified": False,
                    "hash_valid": hash_valid,
                    "fingerprint_matches": fp_matches,
                    "count_matches": False,
                    "live_dataset_fingerprint": live_fp,
                    "live_date_shift_enabled": live_shift,
                    "live_kahn_dq_score": float(kahn_dq.get("score_pct", 100.0)),
                    "detail": f"VERIFICATION FAILED: invalid cohort definition in receipt ({exc}).",
                })
            live_count = len(matched) if len(matched) >= self.min_cell_size else None

            if receipt.get("privacy_mode") == "dp":
                count_matches = live_count is not None
                count_note = "Differential Privacy mode adds calibrated noise; exact count match is intentionally not expected."
            else:
                count_matches = live_count == receipt.get("released_count")
                count_note = (
                    f"Live database reproduces exact count ({live_count})."
                    if count_matches
                    else "Live database count does not match receipt's claimed released_count."
                )

            verified = bool(hash_valid and fp_matches and count_matches)
            return self._assert_zero_pii({
                "verified": verified,
                "hash_valid": hash_valid,
                "fingerprint_matches": fp_matches,
                "count_matches": count_matches,
                "live_dataset_fingerprint": live_fp,
                "live_date_shift_enabled": live_shift,
                "live_kahn_dq_score": float(kahn_dq.get("score_pct", 100.0)),
                "detail": (
                    "VERIFIED: Cryptographic SHA-256 receipt matches live dataset fingerprint and reproduces the exact cohort count."
                    if verified
                    else f"VERIFICATION FAILED: hash_valid={hash_valid}, fingerprint_matches={fp_matches}. {count_note}"
                ),
            })
        finally:
            con.close()

    def compare_cohorts(
        self,
        cohort_a: CohortQueryRequest,
        cohort_b: CohortQueryRequest,
        *,
        name_a: str = "Cohort A",
        name_b: str = "Cohort B",
        session_id: str = "compare-session",
    ) -> dict[str, Any]:
        """TriNetX-inspired open-source Privacy-Safe 'Table 1' Cohort Comparator with SMDs.
        Enforces k>=10, differencing checks, and group-certainty suppression on every cell."""
        con = self._connect()
        try:
            pts_a, crit_a = self._resolve_cohort_patients(con, cohort_a)
            pts_b, crit_b = self._resolve_cohort_patients(con, cohort_b)

            # Check A vs B differencing first so blocked comparisons never pollute session history
            if len(pts_a) >= self.min_cell_size and len(pts_b) >= self.min_cell_size:
                only_a = len(pts_a - pts_b)
                only_b = len(pts_b - pts_a)
                overlap = len(pts_a & pts_b)
                if (0 < only_a < self.min_cell_size) or (0 < only_b < self.min_cell_size) or (0 < overlap < self.min_cell_size):
                    return self._assert_zero_pii({
                        "allowed": False,
                        "reason": (
                            f"Cohort comparison refused (BLOCKED_DIFFERENCING_ATTACK): cohorts A and B differ or overlap "
                            f"by 1 to {self.min_cell_size - 1} patients, which could isolate individuals."
                        ),
                        "cohort_a": {"name": name_a, "count": None, "status": "BLOCKED_DIFFERENCING_ATTACK"},
                        "cohort_b": {"name": name_b, "count": None, "status": "BLOCKED_DIFFERENCING_ATTACK"},
                        "rows": [],
                    })

            # Evaluate BOTH cohorts against the caller's unified session_id so Table 1 cannot bypass
            # cross-query differencing checks relative to prior /api/query or /api/compare calls!
            v_a = self.firewall.evaluate(session_id=session_id, query_label=f"Compare A: {name_a}", matched_patients=pts_a, check_differencing=True)
            v_b = self.firewall.evaluate(session_id=session_id, query_label=f"Compare B: {name_b}", matched_patients=pts_b, check_differencing=True)

            if not v_a["allowed"] or not v_b["allowed"]:
                return self._assert_zero_pii({
                    "allowed": False,
                    "reason": f"Cohort comparison refused: both cohorts must pass k >= {self.min_cell_size} and differencing checks (A: {v_a['status']}, B: {v_b['status']}).",
                    "cohort_a": {"name": name_a, "count": None, "status": v_a["status"]},
                    "cohort_b": {"name": name_b, "count": None, "status": v_b["status"]},
                    "rows": [],
                })

            con.execute("CREATE TEMP TABLE _cmp_a (patient_id VARCHAR PRIMARY KEY)")
            con.execute("CREATE TEMP TABLE _cmp_b (patient_id VARCHAR PRIMARY KEY)")
            con.executemany("INSERT INTO _cmp_a VALUES (?)", [(p,) for p in pts_a])
            con.executemany("INSERT INTO _cmp_b VALUES (?)", [(p,) for p in pts_b])

            n_a, n_b = len(pts_a), len(pts_b)
            rows_out: list[dict[str, Any]] = []

            def _smd_cont(ma: float | None, sa: float | None, mb: float | None, sb: float | None) -> float | None:
                if None in (ma, sa, mb, sb):
                    return None
                denom = math.sqrt(((sa or 0.0) ** 2 + (sb or 0.0) ** 2) / 2.0)
                if denom < 1e-9:
                    return 0.0
                return round((ma - mb) / denom, 3)  # type: ignore[operator]

            def _smd_prop(pa: float | None, pb: float | None) -> float | None:
                if pa is None or pb is None:
                    return None
                denom = math.sqrt((pa * (1.0 - pa) + pb * (1.0 - pb)) / 2.0)
                if denom < 1e-9:
                    return 0.0
                return round((pa - pb) / denom, 3)

            def _safe_prop_cell(cnt: int, total: int) -> tuple[str, float | None, bool]:
                # Enforce both small-cell (<k) AND group-certainty (total - cnt in 1..k-1 or 100%)
                if cnt < self.min_cell_size or (0 < total - cnt < self.min_cell_size) or cnt == total:
                    return "< 10 / suppressed", None, True
                pct = cnt / total
                return f"{cnt:,} ({pct * 100:.1f}%)", pct, False

            # 1. Continuous: Approximate age (relative to latest observation/condition/medication/death; shift-invariant & k>=10 gated!)
            def _age_stats(tbl: str, cohort_n: int) -> tuple[float | None, float | None, bool]:
                r = con.execute(f"""
                    WITH last_evt AS (
                        SELECT patient_id, MAX(evt_d) AS ref_d
                        FROM (
                            SELECT patient_id, obs_date AS evt_d FROM observations
                            UNION ALL
                            SELECT patient_id, start_date AS evt_d FROM conditions
                            UNION ALL
                            SELECT patient_id, start_date AS evt_d FROM medications
                        ) all_evts
                        GROUP BY 1
                    )
                    SELECT
                        COUNT(*),
                        AVG(datediff('day', p.birth_date, COALESCE(p.death_date, le.ref_d)) / 365.25),
                        STDDEV_SAMP(datediff('day', p.birth_date, COALESCE(p.death_date, le.ref_d)) / 365.25)
                    FROM patients p
                    JOIN {tbl} c USING (patient_id)
                    LEFT JOIN last_evt le USING (patient_id)
                    WHERE COALESCE(p.death_date, le.ref_d) IS NOT NULL
                """).fetchone()
                cnt = int(r[0] or 0) if r else 0
                if cnt < self.min_cell_size or (0 < cohort_n - cnt < self.min_cell_size) or r[1] is None:
                    return None, None, True
                return round(float(r[1]), 1), round(float(r[2] or 0.0), 1), False

            ma, sa, sup_age_a = _age_stats("_cmp_a", n_a)
            mb, sb, sup_age_b = _age_stats("_cmp_b", n_b)
            smd_age = _smd_cont(ma, sa, mb, sb)
            rows_out.append({
                "category": "Demographics",
                "metric": "Age at last encounter (years, mean ± SD)",
                "cohort_a_display": "< 10 / suppressed" if sup_age_a else f"{ma} ± {sa}",
                "cohort_b_display": "< 10 / suppressed" if sup_age_b else f"{mb} ± {sb}",
                "smd": smd_age,
                "imbalanced": smd_age is not None and abs(smd_age) >= 0.1,
                "suppressed": sup_age_a or sup_age_b,
            })

            # 2. Binary demographics: Female & Deceased
            for label, cond_sql in [("Female sex", "upper(p.gender) = 'F'"), ("Deceased", "p.death_date IS NOT NULL")]:
                ca = int(con.execute(f"SELECT COUNT(*) FROM patients p JOIN _cmp_a USING (patient_id) WHERE {cond_sql}").fetchone()[0])
                cb = int(con.execute(f"SELECT COUNT(*) FROM patients p JOIN _cmp_b USING (patient_id) WHERE {cond_sql}").fetchone()[0])
                da, pa_v, sup_a = _safe_prop_cell(ca, n_a)
                db, pb_v, sup_b = _safe_prop_cell(cb, n_b)
                smd_p = _smd_prop(pa_v, pb_v)
                rows_out.append({
                    "category": "Demographics",
                    "metric": label,
                    "cohort_a_display": da,
                    "cohort_b_display": db,
                    "smd": smd_p,
                    "imbalanced": smd_p is not None and abs(smd_p) >= 0.1,
                    "suppressed": sup_a or sup_b,
                })

            # 3. Key clinical comorbidities
            comorbidities = [
                ("59621000", "Hypertension"),
                ("162864005", "Obesity (BMI 30+)"),
                ("271737000", "Anemia"),
                ("53741008", "Coronary Heart Disease"),
                ("127013003", "Diabetic Renal Disease"),
            ]
            for scode, clabel in comorbidities:
                ca = int(con.execute("SELECT COUNT(DISTINCT c.patient_id) FROM conditions c JOIN _cmp_a USING (patient_id) WHERE c.snomed_code = ?", [scode]).fetchone()[0])
                cb = int(con.execute("SELECT COUNT(DISTINCT c.patient_id) FROM conditions c JOIN _cmp_b USING (patient_id) WHERE c.snomed_code = ?", [scode]).fetchone()[0])
                da, pa_v, sup_a = _safe_prop_cell(ca, n_a)
                db, pb_v, sup_b = _safe_prop_cell(cb, n_b)
                smd_p = _smd_prop(pa_v, pb_v)
                rows_out.append({
                    "category": "Comorbidities",
                    "metric": f"{clabel} (SNOMED {scode})",
                    "cohort_a_display": da,
                    "cohort_b_display": db,
                    "smd": smd_p,
                    "imbalanced": smd_p is not None and abs(smd_p) >= 0.1,
                    "suppressed": sup_a or sup_b,
                })

            # 4. Key labs (patient-level mean across cohort, k>=10 tested patients required)
            labs = [
                ("4548-4", "HbA1c (%)"),
                ("2339-0", "Glucose (mg/dL)"),
                ("8480-6", "Systolic BP (mm[Hg])"),
                ("33914-3", "eGFR (mL/min/1.73m2)"),
            ]
            for lcode, llabel in labs:
                def _lab_stats(tbl: str, cohort_n: int) -> tuple[int, float | None, float | None]:
                    r = con.execute(f"""
                        WITH per_pat AS (
                            SELECT o.patient_id, AVG(o.value_numeric) AS avg_v
                            FROM observations o
                            JOIN {tbl} USING (patient_id)
                            WHERE o.loinc_code = ? AND o.obs_type = 'numeric' AND o.value_numeric IS NOT NULL
                            GROUP BY 1
                        )
                        SELECT COUNT(*), AVG(avg_v), STDDEV_SAMP(avg_v) FROM per_pat
                    """, [lcode]).fetchone()
                    cnt = int(r[0] or 0) if r else 0
                    # Protect both small tested count (<k) AND small untested residual (1..k-1)
                    if cnt < self.min_cell_size or (0 < cohort_n - cnt < self.min_cell_size) or r[1] is None:
                        return cnt, None, None
                    return cnt, round(float(r[1]), 2), round(float(r[2] or 0.0), 2)

                cnt_la, mla, sla = _lab_stats("_cmp_a", n_a)
                cnt_lb, mlb, slb = _lab_stats("_cmp_b", n_b)
                smd_l = _smd_cont(mla, sla, mlb, slb)
                rows_out.append({
                    "category": "Labs (patient mean ± SD)",
                    "metric": f"{llabel} [{lcode}]",
                    "cohort_a_display": f"{mla} ± {sla} (n={cnt_la})" if mla is not None else "< 10 / suppressed",
                    "cohort_b_display": f"{mlb} ± {slb} (n={cnt_lb})" if mlb is not None else "< 10 / suppressed",
                    "smd": smd_l,
                    "imbalanced": smd_l is not None and abs(smd_l) >= 0.1,
                    "suppressed": mla is None or mlb is None,
                })

            con.execute("DROP TABLE _cmp_a")
            con.execute("DROP TABLE _cmp_b")

            return self._assert_zero_pii({
                "allowed": True,
                "cohort_a": {"name": name_a, "count": n_a, "criteria": crit_a},
                "cohort_b": {"name": name_b, "count": n_b, "criteria": crit_b},
                "smd_threshold": 0.1,
                "rows": rows_out,
            })
        finally:
            con.close()

    def compute_time_to_event(
        self,
        *,
        drug_generic: str = "metformin",
        diagnosis_code: str | None = "44054006",
        min_age_at_drug: int | None = 18,
        lab_code: str = "4548-4",
        lab_operator: str = ">",
        lab_threshold: float = 5.7,
        session_id: str = "tte-session",
    ) -> dict[str, Any]:
        """Privacy-safe longitudinal cumulative incidence (time-to-event) curve from first drug date
        to first qualifying lab outcome. 100% mathematically invariant under HIPAA date shifting."""
        if lab_operator not in VALID_OPERATORS:
            raise ValueError(f"Unsupported lab operator: {lab_operator}")
        if not drug_generic or not drug_generic.strip():
            raise ValueError("Index generic drug must be specified for time-to-event analysis.")
        if not lab_code or not lab_code.strip():
            raise ValueError("Outcome LOINC lab code must be specified for time-to-event analysis.")
        if min_age_at_drug is not None and (int(min_age_at_drug) < 0 or int(min_age_at_drug) > 125):
            raise ValueError(f"min_age_at_drug ({min_age_at_drug}) must be between 0 and 125 years.")
        if math.isnan(lab_threshold) or math.isinf(lab_threshold):
            raise ValueError("Outcome lab_threshold must be a finite number.")

        con = self._connect()
        try:
            op = VALID_OPERATORS[lab_operator]
            diag_join = ""
            drug_norm = drug_generic.strip().lower()
            drug_pat = rf"(?:^|[\s/]){re.escape(drug_norm)}(?:$|[\s/])"
            params: list[Any] = [drug_norm, drug_pat]
            if diagnosis_code:
                diag_join = "JOIN (SELECT DISTINCT patient_id FROM conditions WHERE snomed_code = ?) dc USING (patient_id)"
                params.append(diagnosis_code.strip())

            age_where = ""
            if min_age_at_drug is not None:
                age_where = """
                    AND (
                        (date_part('year', m.first_drug) - date_part('year', p.birth_date))
                        - CASE WHEN (date_part('month', m.first_drug), date_part('day', m.first_drug))
                                  < (date_part('month', p.birth_date), date_part('day', p.birth_date))
                               THEN 1 ELSE 0 END
                    ) >= ?
                """
                params.append(int(min_age_at_drug))

            params.extend([lab_code.strip(), float(lab_threshold)])

            rows = con.execute(f"""
                WITH first_rx AS (
                    SELECT patient_id, MIN(start_date) AS first_drug
                    FROM medications
                    WHERE generic_name = ? OR regexp_matches(lower(generic_name), ?)
                    GROUP BY patient_id
                ),
                eligible AS (
                    SELECT p.patient_id, m.first_drug
                    FROM patients p
                    JOIN first_rx m USING (patient_id)
                    {diag_join}
                    WHERE 1=1 {age_where}
                ),
                first_evt AS (
                    SELECT o.patient_id, MIN(o.obs_date) AS first_outcome_date
                    FROM observations o
                    JOIN eligible e USING (patient_id)
                    WHERE o.loinc_code = ?
                      AND o.obs_type = 'numeric'
                      AND o.obs_date > e.first_drug
                      AND o.value_numeric {op} ?
                    GROUP BY o.patient_id
                )
                SELECT
                    e.patient_id,
                    CASE WHEN f.first_outcome_date IS NOT NULL
                         THEN datediff('day', e.first_drug, f.first_outcome_date)
                         ELSE NULL END AS days_to_event
                FROM eligible e
                LEFT JOIN first_evt f USING (patient_id)
            """, params).fetchall()

            eligible_pids = {str(r[0]) for r in rows}
            event_pids = {str(r[0]) for r in rows if r[1] is not None}
            total_at_risk = len(eligible_pids)
            event_days = sorted(int(r[1]) for r in rows if r[1] is not None)
            total_events = len(event_days)

            # Enforce k >= min_cell_size, non-event residual not in 1..k-1, AND group-certainty (< 100% incidence)
            if (
                total_at_risk < self.min_cell_size
                or total_events < self.min_cell_size
                or total_events == total_at_risk
                or (0 < total_at_risk - total_events < self.min_cell_size)
            ):
                return self._assert_zero_pii({
                    "allowed": False,
                    "suppressed": True,
                    "reason": (
                        f"Time-to-event curve refused: requires >= {self.min_cell_size} at-risk patients, "
                        f">= {self.min_cell_size} events, and >= {self.min_cell_size} non-event patients (prevents small-cell and 100% group-certainty leaks)."
                    ),
                    "total_at_risk": None,
                    "total_events": None,
                    "intervals": [],
                })

            # Register both at-risk and event cohorts in PrivacyFirewall under session_id to prevent cross-endpoint differencing
            v_risk = self.firewall.evaluate(
                session_id=session_id,
                query_label=f"TTE at-risk: {drug_generic}" + (f" (SNOMED {diagnosis_code})" if diagnosis_code else ""),
                matched_patients=eligible_pids,
                check_differencing=True,
            )
            if not v_risk["allowed"]:
                return self._assert_zero_pii({
                    "allowed": False,
                    "suppressed": True,
                    "reason": f"Time-to-event curve refused ({v_risk['status']}): {v_risk['reason']}",
                    "total_at_risk": None,
                    "total_events": None,
                    "intervals": [],
                })
            v_evt = self.firewall.evaluate(
                session_id=session_id,
                query_label=f"TTE outcome: LOINC {lab_code} {op} {lab_threshold}",
                matched_patients=event_pids,
                check_differencing=True,
            )
            if not v_evt["allowed"]:
                return self._assert_zero_pii({
                    "allowed": False,
                    "suppressed": True,
                    "reason": f"Time-to-event curve refused ({v_evt['status']}): {v_evt['reason']}",
                    "total_at_risk": None,
                    "total_events": None,
                    "intervals": [],
                })

            # Clinically meaningful horizons (days)
            horizons = [
                ("0 – 6 months", 0, 180),
                ("6 – 12 months", 181, 365),
                ("1 – 2 years", 366, 730),
                ("2 – 5 years", 731, 1825),
                ("5+ years", 1826, 10**9),
            ]
            k = self.min_cell_size
            raw_bins: list[dict[str, Any]] = []
            cum_events = 0
            for label, lo, hi in horizons:
                in_bin = sum(1 for d in event_days if lo <= d <= hi)
                at_risk_start = total_at_risk - cum_events
                cum_events += in_bin
                raw_bins.append({
                    "label": label,
                    "at_risk_start": at_risk_start,
                    "in_bin": in_bin,
                    "cum": cum_events,
                })

            n_bins = len(raw_bins)
            # 1. Cumulative disclosure control:
            #    Ensure every visible cumulative anchor satisfies cum >= k, (total_at_risk - cum) not in 1..k-1,
            #    consecutive visible anchor gap not in 1..k-1, AND (total_events - cum) not in 1..k-1.
            cum_sup = [
                (b["cum"] < k) or (0 < total_at_risk - b["cum"] < k)
                for b in raw_bins
            ]
            # The last bin's cumulative equals total_events (already validated at header level)
            cum_sup[n_bins - 1] = False
            last_vis_cum = 0
            for i in range(n_bins - 1):
                if not cum_sup[i]:
                    c_i = raw_bins[i]["cum"]
                    if (0 < c_i - last_vis_cum < k) or (0 < total_events - c_i < k):
                        cum_sup[i] = True
                    else:
                        last_vis_cum = c_i

            # 2. Interval-bin disclosure control (primary + segment complementary suppression):
            #    Between any two consecutive visible cumulative anchors (a_prev, a_next], the sum of bins is known.
            #    Hide any bin < k (or at_risk_start < k), and if a segment has any suppressed bin(s) whose count is 1
            #    OR whose combined sum is < k, hide the smallest remaining visible bin in that segment until
            #    no subtraction of visible bins from the segment sum can recover any < k residual.
            bin_sup = [
                (b["in_bin"] < k) or (b["at_risk_start"] < k)
                for b in raw_bins
            ]
            anchors = [-1] + [i for i in range(n_bins - 1) if not cum_sup[i]] + [n_bins - 1]
            for a_idx in range(len(anchors) - 1):
                seg = list(range(anchors[a_idx] + 1, anchors[a_idx + 1] + 1))
                while True:
                    sup_in_seg = [j for j in seg if bin_sup[j]]
                    vis_in_seg = [j for j in seg if not bin_sup[j]]
                    if not sup_in_seg or not vis_in_seg:
                        break
                    sup_sum = sum(raw_bins[j]["in_bin"] for j in sup_in_seg)
                    if len(sup_in_seg) == 1 or sup_sum < k:
                        smallest_vis = min(vis_in_seg, key=lambda j: raw_bins[j]["in_bin"])
                        bin_sup[smallest_vis] = True
                    else:
                        break

            # 3. At-risk-start disclosure control:
            #    at_risk_start[i] == total_at_risk - cum[i - 1], so revealing it is algebraically equivalent
            #    to revealing cum[i - 1]. Suppress at_risk_start[i] whenever i > 0 and cum_sup[i - 1] is True.
            intervals: list[dict[str, Any]] = []
            for i, b in enumerate(raw_bins):
                at_risk_sup = (b["at_risk_start"] < k) or (i > 0 and cum_sup[i - 1])
                intervals.append({
                    "label": b["label"],
                    "at_risk_start": None if at_risk_sup else b["at_risk_start"],
                    "at_risk_suppressed": at_risk_sup,
                    "events_in_bin": None if bin_sup[i] else b["in_bin"],
                    "bin_suppressed": bin_sup[i],
                    "cumulative_events": None if cum_sup[i] else b["cum"],
                    "cumulative_incidence_pct": None if cum_sup[i] else round((b["cum"] / total_at_risk) * 100.0, 1),
                    "cum_suppressed": cum_sup[i],
                })

            mid = len(event_days) // 2
            median_days = event_days[mid] if len(event_days) % 2 == 1 else int(round((event_days[mid - 1] + event_days[mid]) / 2))

            return self._assert_zero_pii({
                "allowed": True,
                "suppressed": False,
                "index_definition": f"First '{drug_generic}' prescription" + (f" (SNOMED {diagnosis_code})" if diagnosis_code else ""),
                "outcome_definition": f"First LOINC {lab_code} {op} {lab_threshold} strictly after index date",
                "total_at_risk": total_at_risk,
                "total_events": total_events,
                "overall_incidence_pct": round((total_events / total_at_risk) * 100.0, 1),
                "median_time_to_event_days": median_days,
                "date_shift_invariant": True,
                "intervals": intervals,
            })
        finally:
            con.close()

    def export_compliance_report(self) -> dict[str, Any]:
        """Generate a complete, zero-PII JSON audit & research report for governance or submission."""
        overview = self.get_overview()
        rq = self.answer_research_question(session_id="report-export")
        return self._assert_zero_pii({
            "platform": "CliniVault Clinical Data Platform",
            "overview": overview,
            "research_question": rq,
        })
