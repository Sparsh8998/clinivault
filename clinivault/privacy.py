"""Privacy primitives: HMAC pseudonymization, HIPAA consistent date shifting,
PII leak scanning, small-cell suppression (<10), asymmetric & intersection differencing
firewall, optional epsilon-Differential Privacy budget accounting, and SQLite persistence."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import math
import re
import secrets
import sqlite3
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# 1. Deterministic Salted HMAC Pseudonymization
# ---------------------------------------------------------------------------

def pseudonymize_id(raw_id: str | None, *, salt: str, prefix: str) -> str | None:
    """Map an identifier (patient, encounter, payer) to a stable, non-reversible pseudonym."""
    if raw_id is None or not raw_id.strip():
        return None
    digest = hmac.new(
        salt.encode("utf-8"),
        f"{prefix}:{raw_id.strip()}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:16].upper()
    return f"{prefix}-{digest}"


# ---------------------------------------------------------------------------
# 2. Consistent Per-Patient Date Shifting (HIPAA Safe Harbor Longitudinal Extension)
# ---------------------------------------------------------------------------

def patient_date_shift_days(raw_patient_id: str, *, salt: str, max_days: int = 365) -> int:
    """Compute a stable, non-zero per-patient shift in [-max_days, +max_days]."""
    if max_days <= 0:
        return 0
    digest = hmac.new(
        salt.encode("utf-8"),
        f"DATE_SHIFT:{raw_patient_id.strip()}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    raw_int = int.from_bytes(digest[:4], "big")
    span = 2 * max_days
    idx = raw_int % span
    offset = idx - max_days
    if offset >= 0:
        offset += 1
    return offset


def shift_date(d: dt.date | None, offset_days: int) -> dt.date | None:
    if d is None or offset_days == 0:
        return d
    return d + dt.timedelta(days=offset_days)


# ---------------------------------------------------------------------------
# 3. PII Redaction & Leak Scanner
# ---------------------------------------------------------------------------

_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
_PASSPORT_RE = re.compile(r"\bX\d{8}X\b")
_DRIVERS_RE = re.compile(r"\bS999\d{5}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"\b(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b")


_SAFE_QUARANTINE_KEYS: frozenset[str] = frozenset({
    "MARITAL", "MARITAL_STATUS", "RACE", "ETHNICITY", "GENDER", "SEX", "STATE",
    "HEALTHCARE_EXPENSES", "HEALTHCARE_COVERAGE",
    "CODE", "SNOMED_CODE", "RXNORM_CODE", "DRUG_CODE", "LOINC_CODE", "LAB_CODE",
    "DESCRIPTION", "CONDITION_DESCRIPTION", "DRUG_NAME", "MEDICATION_NAME", "LAB_NAME",
    "VALUE", "LAB_VALUE", "RESULT", "UNITS", "UNIT", "LAB_UNIT", "TYPE", "OBS_TYPE",
    "BASE_COST", "PAYER_COVERAGE", "DISPENSES", "TOTALCOST", "TOTAL_COST",
    "REASONCODE", "REASON_CODE", "REASONDESCRIPTION", "REASON_DESCRIPTION",
})
_DATE_QUARANTINE_KEYS: frozenset[str] = frozenset({
    "BIRTHDATE", "BIRTH_DATE", "DOB", "DEATHDATE", "DEATH_DATE", "DOD",
    "START", "START_DATE", "STOP", "STOP_DATE", "END_DATE", "DATE", "OBS_DATE", "RX_DATE",
})


def redact_quarantine_payload(payload: dict[str, Any], *, salt: str) -> dict[str, Any]:
    """Allowlist-based PII redaction for quarantined row snapshots:
    - IDs are replaced with salted HMAC pseudonyms
    - Known non-PII clinical/coarse demographic keys are retained
    - Dates are masked to '[REDACTED_DATE]' when non-empty
    - Any unknown/unlisted column (e.g. FULL_NAME, MRN, HOME_ADDRESS) is redacted as '[REDACTED]'."""
    redacted: dict[str, Any] = {}
    id_prefixes = {
        "ID": "PAT", "PATIENT": "PAT", "PATIENT_ID": "PAT",
        "ENCOUNTER": "ENC", "ENCOUNTER_ID": "ENC",
        "PAYER": "PAY", "PAYER_ID": "PAY",
    }

    for k, v in payload.items():
        ku = k.strip().upper()
        if ku == "_ROW_NUM":
            continue
        if ku in id_prefixes and v not in (None, ""):
            redacted[k] = pseudonymize_id(str(v), salt=salt, prefix=id_prefixes[ku])
        elif ku in _DATE_QUARANTINE_KEYS:
            redacted[k] = "[REDACTED_DATE]" if v not in (None, "") else None
        elif ku in _SAFE_QUARANTINE_KEYS:
            redacted[k] = v
        else:
            redacted[k] = "[REDACTED]" if v not in (None, "") else None
    return redacted


def scan_text_for_pii(text: str) -> list[str]:
    """Scan any output string/JSON for raw UUIDs, SSNs, emails, phone numbers, or synthetic IDs."""
    findings: list[str] = []
    if _SSN_RE.search(text):
        findings.append("SSN_PATTERN_DETECTED")
    if _UUID_RE.search(text):
        findings.append("RAW_UUID_DETECTED")
    if _PASSPORT_RE.search(text):
        findings.append("PASSPORT_PATTERN_DETECTED")
    if _DRIVERS_RE.search(text):
        findings.append("DRIVERS_LICENSE_PATTERN_DETECTED")
    if _EMAIL_RE.search(text):
        findings.append("EMAIL_PATTERN_DETECTED")
    if _PHONE_RE.search(text):
        findings.append("PHONE_PATTERN_DETECTED")
    return findings


# ---------------------------------------------------------------------------
# 4. Calibrated Laplace Mechanism for Counting Queries (Sensitivity Δf = 1)
# ---------------------------------------------------------------------------

def sample_laplace_noise(epsilon: float) -> float:
    """Draw cryptographically secure Laplace(0, 1/epsilon) noise for count queries (sensitivity=1)."""
    if epsilon <= 0:
        raise ValueError("Epsilon must be strictly positive.")
    # Uniform in (-0.5, 0.5) avoiding exact 0 endpoints
    u = (secrets.randbelow(10_000_000) + 0.5) / 10_000_000.0 - 0.5
    scale = 1.0 / epsilon
    return -scale * math.copysign(1.0, u) * math.log(1.0 - 2.0 * abs(u))


# ---------------------------------------------------------------------------
# 4b. Automated Disclosure Control for Stratified Breakdowns
#     (Primary k>=10 + Complementary Suppression + Group-Certainty / l-Diversity Guard)
# ---------------------------------------------------------------------------

def apply_disclosure_control_to_breakdown(
    raw_groups: list[tuple[str, int]],
    *,
    total_count: int,
    min_cell_size: int = 10,
) -> list[dict[str, Any]]:
    """Apply automated Statistical Disclosure Control (SDC) to a grouped count table:
    1. Primary suppression: hide any cell with count < min_cell_size.
    2. Group-certainty / attribute-disclosure guard (solves OpenSAFELY's manual airlock check):
       If 100% of a cohort falls into a single category (l-diversity = 1) or the largest group
       leaves a residual complement of 1..(k-1), suppress the dominant cell to prevent proving
       an attribute with 100% certainty for every member of the cohort.
    3. Complementary (secondary) suppression: if exactly 1 cell is suppressed, hide the
       next-smallest visible cell so subtracting from the total cannot recover the hidden count.
    """
    entries = [
        {
            "group": str(grp),
            "raw_n": int(n),
            "suppressed": int(n) < min_cell_size,
            "reason": "SUPPRESSED_SMALL_CELL" if int(n) < min_cell_size else None,
        }
        for grp, n in raw_groups
    ]

    non_zero = [e for e in entries if e["raw_n"] > 0]
    # Group-certainty check (100% homogeneous breakdown -> l-diversity = 1)
    if len(non_zero) == 1 and total_count >= min_cell_size:
        non_zero[0]["suppressed"] = True
        non_zero[0]["reason"] = "SUPPRESSED_GROUP_CERTAINTY"
    elif len(non_zero) >= 2:
        largest = max(non_zero, key=lambda e: e["raw_n"])
        residual = total_count - largest["raw_n"]
        if 0 < residual < min_cell_size:
            largest["suppressed"] = True
            largest["reason"] = "SUPPRESSED_GROUP_CERTAINTY"

    # Complementary suppression (iterative): ensure no single cell AND no multi-cell
    # suppressed group has a combined residual in 1..(k-1) recoverable by subtracting
    # visible cells from total_count.
    while True:
        suppressed_indices = [i for i, e in enumerate(entries) if e["suppressed"]]
        visible = [i for i, e in enumerate(entries) if not e["suppressed"]]
        if not suppressed_indices or not visible:
            break
        sup_sum = sum(entries[i]["raw_n"] for i in suppressed_indices)
        if len(suppressed_indices) == 1 or (0 < sup_sum < min_cell_size):
            smallest_visible = min(visible, key=lambda idx: entries[idx]["raw_n"])
            entries[smallest_visible]["suppressed"] = True
            entries[smallest_visible]["reason"] = "COMPLEMENTARY_SUPPRESSION"
        else:
            break

    return [
        {
            "group": e["group"],
            "count": None if e["suppressed"] else e["raw_n"],
            "suppressed": e["suppressed"],
            "suppression_reason": e["reason"],
        }
        for e in entries
    ]


# ---------------------------------------------------------------------------
# 4c. Cryptographic Study Reproducibility Receipt (Zero-PII SHA-256 Attestation)
# ---------------------------------------------------------------------------

def _canonicalize_json_value(val: Any) -> Any:
    """Normalize numeric types so JS JSON.stringify (140) and Python float (140.0) hash identically."""
    if isinstance(val, bool) or val is None:
        return val
    if isinstance(val, float):
        if val.is_integer():
            return int(val)
        return val
    if isinstance(val, dict):
        return {str(k): _canonicalize_json_value(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_canonicalize_json_value(x) for x in val]
    return val


def compute_study_receipt(
    *,
    dataset_fingerprint: str,
    kahn_dq_score: float,
    date_shift_enabled: bool,
    min_cell_size: int,
    privacy_mode: str,
    cohort_definition: dict[str, Any],
    released_count: int | None,
) -> dict[str, Any]:
    """Generate a deterministic, zero-PII SHA-256 attestation binding dataset, DQ grade,
    privacy policy, cohort query definition, and released aggregate count."""
    norm_def = _canonicalize_json_value(cohort_definition)
    canonical_def = json.dumps(norm_def, sort_keys=True, separators=(",", ":"))
    def_hash = hashlib.sha256(canonical_def.encode("utf-8")).hexdigest()[:16]
    payload = {
        "dataset_fingerprint": dataset_fingerprint,
        "kahn_dq_score": _canonicalize_json_value(float(kahn_dq_score)),
        "date_shift_enabled": bool(date_shift_enabled),
        "min_cell_size": int(min_cell_size),
        "privacy_mode": str(privacy_mode),
        "cohort_definition_hash": def_hash,
        "released_count": int(released_count) if released_count is not None else None,
    }
    receipt_hash = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return {
        **payload,
        "cohort_definition": norm_def,
        "receipt_hash": receipt_hash,
    }


# ---------------------------------------------------------------------------
# 5. Small-Cell Suppression (<10), Asymmetric/Intersection Differencing Firewall,
#    Optional Epsilon-DP Budget Mode & SQLite Persistence
# ---------------------------------------------------------------------------

@dataclass
class QueryAuditRecord:
    query_id: int
    session_id: str
    query_label: str
    raw_count: int
    released_count: int | None
    status: str  # ALLOWED | ALLOWED_DP | SUPPRESSED_SMALL_CELL | BLOCKED_DIFFERENCING_ATTACK | BLOCKED_BUDGET_EXHAUSTED
    reason: str
    privacy_mode: str = "exact"  # exact | dp
    epsilon_spent: float = 0.0
    patient_set: frozenset[str] = field(default_factory=frozenset, repr=False)
    timestamp_utc: str = field(default_factory=lambda: dt.datetime.now(dt.timezone.utc).isoformat())


class PrivacyFirewall:
    """Enforces aggregate-only outputs, k >= 10 small-cell suppression,
    asymmetric + narrow-intersection differencing defense, optional epsilon-DP budgets,
    and optional SQLite persistence across server restarts."""

    def __init__(
        self,
        min_cell_size: int = 10,
        max_session_epsilon: float = 5.0,
        audit_db_path: Path | None = None,
    ) -> None:
        self.min_cell_size = min_cell_size
        self.max_session_epsilon = max_session_epsilon
        self.audit_db_path = Path(audit_db_path) if audit_db_path is not None else None
        self._sessions: dict[str, list[QueryAuditRecord]] = {}
        self._waterfall_sets: dict[str, list[frozenset[str]]] = {}
        self._epsilon_used: dict[str, float] = {}
        self._counter = 0
        self._lock = threading.RLock()

        if self.audit_db_path is not None:
            self._init_persistence()
            self._load_persisted_state()

    # -- SQLite Persistence --------------------------------------------------

    def _init_persistence(self) -> None:
        assert self.audit_db_path is not None
        self.audit_db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(str(self.audit_db_path)) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS firewall_events (
                    query_id INTEGER PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    query_label TEXT NOT NULL,
                    raw_count INTEGER NOT NULL,
                    released_count INTEGER,
                    status TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    privacy_mode TEXT NOT NULL,
                    epsilon_spent REAL NOT NULL,
                    patient_set_json TEXT NOT NULL,
                    timestamp_utc TEXT NOT NULL
                )
            """)
            conn.commit()

    def _load_persisted_state(self) -> None:
        assert self.audit_db_path is not None
        with sqlite3.connect(str(self.audit_db_path)) as conn:
            rows = conn.execute(
                """
                SELECT query_id, session_id, query_label, raw_count, released_count,
                       status, reason, privacy_mode, epsilon_spent, patient_set_json, timestamp_utc
                FROM firewall_events
                ORDER BY query_id ASC
                """
            ).fetchall()
        for r in rows:
            pset = frozenset(json.loads(r[9])) if r[9] else frozenset()
            rec = QueryAuditRecord(
                query_id=int(r[0]),
                session_id=str(r[1]),
                query_label=str(r[2]),
                raw_count=int(r[3]),
                released_count=int(r[4]) if r[4] is not None else None,
                status=str(r[5]),
                reason=str(r[6]),
                privacy_mode=str(r[7]),
                epsilon_spent=float(r[8]),
                patient_set=pset,
                timestamp_utc=str(r[10]),
            )
            self._sessions.setdefault(rec.session_id, []).append(rec)
            if rec.epsilon_spent > 0:
                self._epsilon_used[rec.session_id] = round(
                    self._epsilon_used.get(rec.session_id, 0.0) + rec.epsilon_spent, 6
                )
            self._counter = max(self._counter, rec.query_id)

    def _persist_record(self, rec: QueryAuditRecord) -> None:
        if self.audit_db_path is None:
            return
        # Store patient pseudonyms only for allowed exact queries (needed for restart-safe differencing checks)
        pset_json = json.dumps(sorted(rec.patient_set)) if rec.status == "ALLOWED" else "[]"
        with sqlite3.connect(str(self.audit_db_path)) as conn:
            conn.execute(
                "INSERT INTO firewall_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    rec.query_id,
                    rec.session_id,
                    rec.query_label,
                    rec.raw_count,
                    rec.released_count,
                    rec.status,
                    rec.reason,
                    rec.privacy_mode,
                    rec.epsilon_spent,
                    pset_json,
                    rec.timestamp_utc,
                ),
            )
            conn.commit()

    def reset_session(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)
            self._waterfall_sets.pop(session_id, None)
            self._epsilon_used.pop(session_id, None)
            if self.audit_db_path is not None:
                with sqlite3.connect(str(self.audit_db_path)) as conn:
                    conn.execute("DELETE FROM firewall_events WHERE session_id = ?", (session_id,))
                    conn.commit()

    def reset_all(self) -> None:
        with self._lock:
            self._sessions.clear()
            self._waterfall_sets.clear()
            self._epsilon_used.clear()
            self._counter = 0
            if self.audit_db_path is not None:
                with sqlite3.connect(str(self.audit_db_path)) as conn:
                    conn.execute("DELETE FROM firewall_events")
                    conn.commit()

    def can_release_waterfall_step(self, session_id: str, patient_set: set[str] | frozenset[str]) -> bool:
        """Check if releasing an intermediate waterfall step count is safe against prior session releases,
        and if safe, record its patient set so future queries cannot difference against it."""
        pset = frozenset(patient_set)
        if len(pset) < self.min_cell_size:
            return False
        with self._lock:
            prior_sets = [
                r.patient_set for r in self._sessions.get(session_id, [])
                if r.status == "ALLOWED" and r.patient_set
            ] + self._waterfall_sets.get(session_id, [])
            for prev_set in prior_sets:
                if prev_set == pset:
                    continue
                only_prev = len(prev_set - pset)
                only_curr = len(pset - prev_set)
                overlap = len(prev_set & pset)
                if (0 < only_prev < self.min_cell_size) or (0 < only_curr < self.min_cell_size) or (0 < overlap < self.min_cell_size):
                    return False
            self._waterfall_sets.setdefault(session_id, []).append(pset)
            return True

    def get_budget_status(self, session_id: str) -> dict[str, Any]:
        with self._lock:
            spent = round(self._epsilon_used.get(session_id, 0.0), 4)
            remaining = round(max(0.0, self.max_session_epsilon - spent), 4)
            return {
                "session_id": session_id,
                "max_epsilon": self.max_session_epsilon,
                "epsilon_spent": spent,
                "epsilon_remaining": remaining,
                "exhausted": remaining <= 1e-9,
            }

    # -- Evaluation ----------------------------------------------------------

    def evaluate_batch(
        self,
        *,
        session_id: str,
        items: list[tuple[str, set[str] | frozenset[str]]],
        check_differencing: bool = True,
    ) -> tuple[bool, list[dict[str, Any]]]:
        """Atomically evaluate multiple cohorts (e.g. Table 1 A/B or TTE at-risk/events) under one lock.
        Commits ALLOWED entries ONLY if every item passes; if any item fails, commits a single
        refusal audit record and leaves zero partial ALLOWED entries in history or SQLite."""
        with self._lock:
            history = self._sessions.setdefault(session_id, [])
            prior_sets: list[tuple[int | None, str, frozenset[str]]] = [
                (r.query_id, r.query_label, r.patient_set)
                for r in history
                if r.status == "ALLOWED" and r.patient_set
            ]
            for wf in self._waterfall_sets.get(session_id, []):
                prior_sets.append((None, "attrition step", wf))

            psets = [(label, frozenset(pts)) for label, pts in items]

            # 1. Validate small-cell floor for every item first
            for idx, (label, pset) in enumerate(psets):
                if len(pset) < self.min_cell_size:
                    self._counter += 1
                    qid = self._counter
                    reason = f"Cohort size is below the minimum privacy threshold ({self.min_cell_size})."
                    rec = QueryAuditRecord(
                        query_id=qid,
                        session_id=session_id,
                        query_label=label,
                        raw_count=len(pset),
                        released_count=None,
                        status="SUPPRESSED_SMALL_CELL",
                        reason=reason,
                        privacy_mode="exact",
                    )
                    history.append(rec)
                    self._persist_record(rec)
                    statuses = [
                        {
                            "allowed": False,
                            "suppressed": True,
                            "status": "SUPPRESSED_SMALL_CELL" if j == idx else "ABORTED_BATCH",
                            "count": None,
                            "reason": reason,
                            "query_id": qid,
                        }
                        for j in range(len(psets))
                    ]
                    return False, statuses

            # 2. Validate pairwise & 3-query partition differencing for each item against prior sets
            #    (and against earlier items in this same batch, treated tentatively)
            if check_differencing:
                tentative = list(prior_sets)
                for idx, (label, pset) in enumerate(psets):
                    conflict_reason: str | None = None
                    for prev_qid, prev_lbl, prev_set in tentative:
                        if prev_set == pset:
                            continue
                        only_prev = len(prev_set - pset)
                        only_curr = len(pset - prev_set)
                        overlap = len(prev_set & pset)
                        if (0 < only_prev < self.min_cell_size) or (0 < only_curr < self.min_cell_size) or (0 < overlap < self.min_cell_size):
                            ref = f"prior query #{prev_qid} ('{prev_lbl}')" if prev_qid is not None else f"prior {prev_lbl}"
                            conflict_reason = (
                                f"Blocked potential differencing attack relative to {ref}: "
                                f"set difference or overlap falls between 1 and {self.min_cell_size - 1} patients."
                            )
                            break

                    if conflict_reason is None:
                        recent = tentative[-30:]
                        for i in range(len(recent)):
                            _, _, s1 = recent[i]
                            if s1 == pset:
                                continue
                            for j in range(i + 1, len(recent)):
                                _, _, s2 = recent[j]
                                if s2 == pset or s1 == s2:
                                    continue
                                r1 = len(s1 - (s2 | pset))
                                r2 = len(s2 - (s1 | pset))
                                r3 = len(pset - (s1 | s2))
                                if (0 < r1 < self.min_cell_size) or (0 < r2 < self.min_cell_size) or (0 < r3 < self.min_cell_size):
                                    conflict_reason = (
                                        f"Blocked potential 3-query partition differencing attack: "
                                        f"union residual falls between 1 and {self.min_cell_size - 1} patients."
                                    )
                                    break
                            if conflict_reason is not None:
                                break

                    if conflict_reason is not None:
                        self._counter += 1
                        qid = self._counter
                        rec = QueryAuditRecord(
                            query_id=qid,
                            session_id=session_id,
                            query_label=label,
                            raw_count=len(pset),
                            released_count=None,
                            status="BLOCKED_DIFFERENCING_ATTACK",
                            reason=conflict_reason,
                            privacy_mode="exact",
                        )
                        history.append(rec)
                        self._persist_record(rec)
                        statuses = [
                            {
                                "allowed": False,
                                "suppressed": True,
                                "status": "BLOCKED_DIFFERENCING_ATTACK" if j == idx else "ABORTED_BATCH",
                                "count": None,
                                "reason": conflict_reason,
                                "query_id": qid,
                            }
                            for j in range(len(psets))
                        ]
                        return False, statuses

                    tentative.append((None, label, pset))

            # 3. All items passed! Commit every ALLOWED record atomically.
            verdicts: list[dict[str, Any]] = []
            for label, pset in psets:
                self._counter += 1
                qid = self._counter
                rec = QueryAuditRecord(
                    query_id=qid,
                    session_id=session_id,
                    query_label=label,
                    raw_count=len(pset),
                    released_count=len(pset),
                    status="ALLOWED",
                    reason="Passed k-anonymity small-cell threshold and multi-query differencing checks.",
                    privacy_mode="exact",
                    patient_set=pset,
                )
                history.append(rec)
                self._persist_record(rec)
                verdicts.append({
                    "allowed": True,
                    "suppressed": False,
                    "status": "ALLOWED",
                    "count": len(pset),
                    "min_cell_size": self.min_cell_size,
                    "privacy_mode": "exact",
                    "reason": rec.reason,
                    "query_id": qid,
                })
            return True, verdicts

    def evaluate(
        self,
        *,
        session_id: str,
        query_label: str,
        matched_patients: set[str] | frozenset[str],
        check_differencing: bool = True,
        dp_epsilon: float | None = None,
    ) -> dict[str, Any]:
        """Evaluate whether releasing `len(matched_patients)` is privacy-safe.

        When `dp_epsilon` is set (> 0), operates in Differential Privacy mode using a
        per-session epsilon budget and calibrated Laplace(1/epsilon) noise.
        """
        with self._lock:
            return self._evaluate_locked(
                session_id=session_id,
                query_label=query_label,
                matched_patients=matched_patients,
                check_differencing=check_differencing,
                dp_epsilon=dp_epsilon,
            )

    def _evaluate_locked(
        self,
        *,
        session_id: str,
        query_label: str,
        matched_patients: set[str] | frozenset[str],
        check_differencing: bool = True,
        dp_epsilon: float | None = None,
    ) -> dict[str, Any]:
        pset = frozenset(matched_patients)
        count = len(pset)
        self._counter += 1
        qid = self._counter
        history = self._sessions.setdefault(session_id, [])

        # ---- Differential Privacy Mode (Tumult / OpenDP style epsilon budget) ----
        if dp_epsilon is not None:
            if dp_epsilon <= 0 or dp_epsilon > self.max_session_epsilon:
                raise ValueError(f"dp_epsilon must be between 0 and {self.max_session_epsilon}.")
            budget = self.get_budget_status(session_id)
            if dp_epsilon > budget["epsilon_remaining"] + 1e-9:
                rec = QueryAuditRecord(
                    query_id=qid,
                    session_id=session_id,
                    query_label=query_label,
                    raw_count=count,
                    released_count=None,
                    status="BLOCKED_BUDGET_EXHAUSTED",
                    reason=(
                        f"Insufficient differential privacy budget: requested epsilon={dp_epsilon}, "
                        f"only {budget['epsilon_remaining']} remaining of {self.max_session_epsilon}."
                    ),
                    privacy_mode="dp",
                    epsilon_spent=0.0,
                )
                history.append(rec)
                self._persist_record(rec)
                return {
                    "allowed": False,
                    "suppressed": True,
                    "status": rec.status,
                    "count": None,
                    "min_cell_size": self.min_cell_size,
                    "privacy_mode": "dp",
                    "dp_budget": budget,
                    "reason": rec.reason,
                    "query_id": qid,
                }

            # Apply calibrated Laplace(0, 1/epsilon) noise and gate on the NOISY count (post-processing)
            # so thresholding itself preserves formal epsilon-DP without leaking the exact k-1 <-> k boundary.
            noise = sample_laplace_noise(dp_epsilon)
            noisy_count = max(0, int(round(count + noise)))
            new_spent = round(self._epsilon_used.get(session_id, 0.0) + dp_epsilon, 4)
            self._epsilon_used[session_id] = new_spent
            updated_budget = self.get_budget_status(session_id)

            if noisy_count < self.min_cell_size:
                rec = QueryAuditRecord(
                    query_id=qid,
                    session_id=session_id,
                    query_label=query_label,
                    raw_count=count,
                    released_count=None,
                    status="SUPPRESSED_SMALL_CELL",
                    reason=f"Noisy cohort count fell below the minimum privacy threshold ({self.min_cell_size}); epsilon={dp_epsilon} charged.",
                    privacy_mode="dp",
                    epsilon_spent=dp_epsilon,
                )
                history.append(rec)
                self._persist_record(rec)
                return {
                    "allowed": False,
                    "suppressed": True,
                    "status": rec.status,
                    "count": None,
                    "min_cell_size": self.min_cell_size,
                    "privacy_mode": "dp",
                    "epsilon_spent": dp_epsilon,
                    "dp_budget": updated_budget,
                    "reason": rec.reason,
                    "query_id": qid,
                }

            rec = QueryAuditRecord(
                query_id=qid,
                session_id=session_id,
                query_label=query_label,
                raw_count=count,
                released_count=noisy_count,
                status="ALLOWED_DP",
                reason=(
                    f"Released differentially private count with Laplace(0, {round(1.0 / dp_epsilon, 2)}) noise "
                    f"(spent epsilon={dp_epsilon}; {updated_budget['epsilon_remaining']} remaining)."
                ),
                privacy_mode="dp",
                epsilon_spent=dp_epsilon,
            )
            history.append(rec)
            self._persist_record(rec)
            return {
                "allowed": True,
                "suppressed": False,
                "status": rec.status,
                "count": noisy_count,
                "min_cell_size": self.min_cell_size,
                "privacy_mode": "dp",
                "noise_mechanism": f"Laplace(scale={round(1.0 / dp_epsilon, 3)})",
                "epsilon_spent": dp_epsilon,
                "dp_budget": updated_budget,
                "reason": rec.reason,
                "query_id": qid,
            }

        # ---- Exact Mode (k >= 10 + Asymmetric & Narrow-Intersection Differencing Defense) ----
        if count < self.min_cell_size:
            rec = QueryAuditRecord(
                query_id=qid,
                session_id=session_id,
                query_label=query_label,
                raw_count=count,
                released_count=None,
                status="SUPPRESSED_SMALL_CELL",
                reason=f"Cohort size is below the minimum privacy threshold ({self.min_cell_size}).",
                privacy_mode="exact",
            )
            history.append(rec)
            self._persist_record(rec)
            return {
                "allowed": False,
                "suppressed": True,
                "status": rec.status,
                "count": None,
                "min_cell_size": self.min_cell_size,
                "privacy_mode": "exact",
                "reason": rec.reason,
                "query_id": qid,
            }

        if check_differencing:
            allowed_prior = [prev for prev in history if prev.status == "ALLOWED" and prev.patient_set]
            # Also include intermediate waterfall sets released to this session so a follow-up query
            # cannot difference against an earlier waterfall step!
            waterfall_prior = self._waterfall_sets.get(session_id, [])
            for wf_set in waterfall_prior:
                if wf_set == pset:
                    continue
                only_prev = len(wf_set - pset)
                only_curr = len(pset - wf_set)
                overlap = len(wf_set & pset)
                if (0 < only_prev < self.min_cell_size) or (0 < only_curr < self.min_cell_size) or (0 < overlap < self.min_cell_size):
                    rec = QueryAuditRecord(
                        query_id=qid,
                        session_id=session_id,
                        query_label=query_label,
                        raw_count=count,
                        released_count=None,
                        status="BLOCKED_DIFFERENCING_ATTACK",
                        reason=(
                            f"Blocked potential cross-waterfall differencing attack relative to a prior released "
                            f"attrition step: set difference or overlap falls between 1 and {self.min_cell_size - 1} patients."
                        ),
                        privacy_mode="exact",
                    )
                    history.append(rec)
                    self._persist_record(rec)
                    return {
                        "allowed": False,
                        "suppressed": True,
                        "status": rec.status,
                        "count": None,
                        "min_cell_size": self.min_cell_size,
                        "privacy_mode": "exact",
                        "reason": rec.reason,
                        "query_id": qid,
                    }
            for prev in allowed_prior:
                if prev.patient_set == pset:
                    continue
                only_in_prev = len(prev.patient_set - pset)
                only_in_curr = len(pset - prev.patient_set)
                overlap = len(prev.patient_set & pset)

                # Block symmetric, asymmetric subset-differencing (only_in_prev or only_in_curr in 1..k-1),
                # AND narrow-intersection attacks (0 < |A ∩ B| < k)!
                asymmetric_diff = (0 < only_in_prev < self.min_cell_size) or (0 < only_in_curr < self.min_cell_size)
                narrow_overlap = 0 < overlap < self.min_cell_size
                if asymmetric_diff or narrow_overlap:
                    attack_kind = "asymmetric/subset differencing" if asymmetric_diff else "narrow-overlap intersection"
                    rec = QueryAuditRecord(
                        query_id=qid,
                        session_id=session_id,
                        query_label=query_label,
                        raw_count=count,
                        released_count=None,
                        status="BLOCKED_DIFFERENCING_ATTACK",
                        reason=(
                            f"Blocked potential {attack_kind} attack relative to prior query "
                            f"#{prev.query_id} ('{prev.query_label}'): set difference or overlap falls between "
                            f"1 and {self.min_cell_size - 1} patients, which could isolate individuals."
                        ),
                        privacy_mode="exact",
                    )
                    history.append(rec)
                    self._persist_record(rec)
                    return {
                        "allowed": False,
                        "suppressed": True,
                        "status": rec.status,
                        "count": None,
                        "min_cell_size": self.min_cell_size,
                        "privacy_mode": "exact",
                        "reason": rec.reason,
                        "query_id": qid,
                        "conflicting_query_id": prev.query_id,
                    }

            # 3-query union / disjoint-partition differencing defense:
            # Blocks e.g. Total(100), G1(50), G2(49) -> 100 - 50 - 49 = 1!
            recent_allowed = allowed_prior[-30:]
            for i in range(len(recent_allowed)):
                p1 = recent_allowed[i]
                if p1.patient_set == pset:
                    continue
                for j in range(i + 1, len(recent_allowed)):
                    p2 = recent_allowed[j]
                    if p2.patient_set == pset or p1.patient_set == p2.patient_set:
                        continue
                    r1 = len(p1.patient_set - (p2.patient_set | pset))
                    r2 = len(p2.patient_set - (p1.patient_set | pset))
                    r3 = len(pset - (p1.patient_set | p2.patient_set))
                    if (
                        (0 < r1 < self.min_cell_size)
                        or (0 < r2 < self.min_cell_size)
                        or (0 < r3 < self.min_cell_size)
                    ):
                        rec = QueryAuditRecord(
                            query_id=qid,
                            session_id=session_id,
                            query_label=query_label,
                            raw_count=count,
                            released_count=None,
                            status="BLOCKED_DIFFERENCING_ATTACK",
                            reason=(
                                f"Blocked potential 3-query partition differencing attack combining prior queries "
                                f"#{p1.query_id} and #{p2.query_id}: union residual falls between 1 and "
                                f"{self.min_cell_size - 1} patients, which could isolate individuals."
                            ),
                            privacy_mode="exact",
                        )
                        history.append(rec)
                        self._persist_record(rec)
                        return {
                            "allowed": False,
                            "suppressed": True,
                            "status": rec.status,
                            "count": None,
                            "min_cell_size": self.min_cell_size,
                            "privacy_mode": "exact",
                            "reason": rec.reason,
                            "query_id": qid,
                            "conflicting_query_id": p1.query_id,
                        }

        rec = QueryAuditRecord(
            query_id=qid,
            session_id=session_id,
            query_label=query_label,
            raw_count=count,
            released_count=count,
            status="ALLOWED",
            reason="Passed k-anonymity small-cell threshold and multi-query differencing checks.",
            privacy_mode="exact",
            patient_set=pset,
        )
        history.append(rec)
        self._persist_record(rec)
        return {
            "allowed": True,
            "suppressed": False,
            "status": rec.status,
            "count": count,
            "min_cell_size": self.min_cell_size,
            "privacy_mode": "exact",
            "reason": rec.reason,
            "query_id": qid,
        }

    def audit_log(self, session_id: str | None = None) -> list[dict[str, Any]]:
        """Return safe audit history (never exposing suppressed raw counts or patient sets)."""
        with self._lock:
            records: list[QueryAuditRecord] = []
            if session_id is not None:
                records = list(self._sessions.get(session_id, []))
            else:
                for hist in self._sessions.values():
                    records.extend(hist)
            records.sort(key=lambda r: r.query_id, reverse=True)
            return [
                {
                    "query_id": r.query_id,
                    "session_id": r.session_id,
                    "query_label": r.query_label,
                    "status": r.status,
                    "privacy_mode": r.privacy_mode,
                    "epsilon_spent": r.epsilon_spent,
                    "released_count": r.released_count,
                    "reason": r.reason,
                    "timestamp_utc": r.timestamp_utc,
                }
                for r in records
            ]
