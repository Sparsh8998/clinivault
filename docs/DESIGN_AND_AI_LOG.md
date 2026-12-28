# CliniVault — Design, Limitations & AI Log (One-Page Brief)

**Repository:** https://github.com/Sparsh8998/clinivault &nbsp;|&nbsp; **Primary Answer:** **`66` patients** (`3,539 → 382 T2D → 215 Metformin age ≥ 18 → 66 post-start HbA1c > 5.7%`, verified `unshifted 66 == shifted 66`)

## 1. Architecture, Ingestion & Normalization Rules

CliniVault runs an atomic single-command **DuckDB** ETL pipeline (`python -m clinivault run --data-dir <folder>` or live via the UI's **Change folder** picker) with **zero hardcoded patient IDs or answers**, BOM-safe column aliasing across 6 date formats, and **zero silent row drops** (`raw == clean + quarantined` across all 1,891,032 rows):

| Table | Raw Rows | Clean Rows | Quarantined | Key Normalization, Validation & De-Identification Rules |
| :--- | ---: | ---: | ---: | :--- |
| `patients.csv` | 3,539 | 3,539 | 0 | Validated `BIRTHDATE`/`DEATHDATE` (rejects ages/lifespans > 125); normalized gender (`Male`/`Female` → `M`/`F`); stripped 16 direct/quasi-PII columns (`FIRST`, `LAST`, `SSN`, `DRIVERS`, `PASSPORT`, `ADDRESS`, `CITY`, `ZIP`, `LAT`, `LON`, etc.); replaced `Id` with unified salted **RFC 2104 HMAC-SHA256** (`PAT-…`). |
| `conditions.csv` | 35,874 | 35,874 | 0 | Standardized ISO calendar dates (`YYYY-MM-DD`); preserved 22,007 NULL `STOP` dates (active chronic diagnoses); verified referential integrity; zone-map sorted by `(snomed_code, patient_id, start_date)`. |
| `medications.csv` | 371,210 | 371,140 | 70 | Extracted calendar dates from UTC timestamps as written; quarantined **70** inverted prescriptions (`STOP < START`); nullified `NaN`/`Infinity` costs; collapsed **164** raw RxNorm strings (Tall-Man casing, brand packs like `Camila`/`Verzenio`, dosage/salt suffixes, typo `hydrocholoride`) into **131** canonical generics; retained 141 `+1d` UTC-rollover end-of-life rows. |
| `observations.csv` | 1,480,409 | 1,479,160 | 1,249 | Quarantined **1,249** exact duplicates; unified **33** curated LOINC specs (`14,640` eGFR `mL/min → mL/min/{1.73_m2}`, `30` `[iU]/L → U/L`, IFCC `mmol/mol → %` HbA1c, `degF → Cel`); audit-tagged **12,773** Synthea `10834-0` Globulin rows mislabeled `g/L` on a `g/dL` scale (`≥10` divide by 10); auto-infers dominant units (deduplicated, case-merged) for **all** unlisted numeric LOINCs; auto-infers `obs_type` when `TYPE` is omitted; preserved post-mortem `69453-9`/`QALY`/`DALY`/`QOLS`. |

Full ETL builds a staging DuckDB file (`~13–16s`), swaps atomically via `os.replace()`, drops all raw ID maps, generates a **10/10 Kahn Framework DQ Scorecard**, computes a content-aware `dataset_fingerprint`, and passes an **exhaustive 6-pattern PII Leak Scanner** (UUID, SSN, passport, driver ID, email, phone across all columns + allowlist-redacted quarantine with `[REDACTED_DATE]`). All **8 adversarial tests** run on a real-derived sandbox (`unshifted 66 == shifted 66`, **19/19 `pytest` tests passing**).

---

## 2. Privacy Model, Bonuses & Standout Features

- **Bonus 1 — Consistent Per-Patient HIPAA Date Shifting:** Deterministic non-zero offset in `[-365, +365]` days via `HMAC-SHA256(salt, patient_id)` applied identically across all 4 tables; exact ages and longitudinal intervals remain mathematically invariant (`66 == 66`).
- **Multi-Layer Statistical Disclosure Control:** Aggregate-only Query API (`k ≥ 10`); iterative multi-cell complementary suppression + group-certainty ($l$-diversity) checks on breakdowns, Table 1 SMDs, and Time-to-Event curves (preventing subtraction leaks across `at_risk_start`, intervals, and cumulative anchors); trimmed P5/P95 lab ranges instead of single-patient min/max.
- **Bonus 2 (Original Features) — Active Differencing Firewall, ε-DP Mode & Clinical Workbench:** Beyond documenting multi-query differencing (`382 − 381 = 1`), CliniVault enforces a thread-safe, SQLite-persisted `PrivacyFirewall` blocking pairwise (`|A \ B|`, `|B \ A|`, `|A ∩ B| ∈ 1..9`), **3-query disjoint-partition** (`100 − 50 − 49 = 1`), cross-waterfall, and cross-endpoint (`Table 1` / `Time-to-Event`) differencing—plus optional **ε-Differential Privacy** (`Laplace(1/ε)` noise with noisy thresholding & budget lockout), **SHA-256 Reproducibility Receipts**, plain-English NL query parsing, and live browser **Change folder** switching (`webkitdirectory` or disk path).

---

## 3. Limits & What We Left Out (and Why)

1. **Multi-GB OHDSI/Athena Vocabulary Tables:** Replaced with a deterministic RxNorm string parser + brand lookup table and 33 curated LOINC specs + universal dominant-unit inference to keep setup under 15 seconds and offline-ready.
2. **Unstructured Clinical Notes NER:** The four CSVs hold structured codes and short observation strings rather than clinical prose; heavy transformer NER was omitted to stay fast and dependency-free.
3. **Enterprise Auth / Cross-Account Collusion:** Default demo mode uses per-tab sessions and an interactive firewall reset; production deployments enable `CLINIVAULT_STRICT_PRIVACY=1` (pinning a server-enforced session and disabling reset/demo-target endpoints) and would pair with OAuth/SSO org-level ε-quotas.
4. **Leap-Year Birthday & Birth-Year Filtering Under Date Shifting:** Relative ages (`age_at_drug`, `age_at_diagnosis`) and Time-to-Event intervals are shift-invariant (aside from theoretical ±1d Feb 29 crossings; youngest metformin patient here is 22). Calendar `birth_year` filtering operates on shifted dates and explicitly displays an approximation warning.

---

## 4. Honest AI Log

- **What AI was used for:** Profiling the 1.89M-row CSVs with DuckDB, scaffolding the modular ETL/FastAPI/Workbench stack, generating adversarial edge-case test suites, and iterative security red-teaming.
- **What AI got wrong (and what we caught, changed, or rejected):**
  1. *Broken drug combination regex & Globulin trap:* Early AI regex split dosage ratios (`4000 UNT/ML` → `epoetin alfa / ml`) and blindly divided `10834-0` Globulin `g/L` by 10 (corrupting 12,773 Synthea rows already on a `g/dL` scale). Profiling all 164 drugs and `(LOINC, UNITS)` distributions caught both; we constrained slash-splitting and implemented the scale-aware Globulin rule.
  2. *False-positive creatinine bounds & medication dedup:* AI initially capped creatinine at `30 mg/dL` (quarantining 84 valid synthetic CKD rows) and omitted cost/reason columns from medication dedup (flagging 66 distinct billing rows). Inspecting quarantine outputs caught both.
  3. *Silent filter drops & privacy leaks found during red-teaming:* Early versions silently dropped `min_age_at_drug=300` without a drug (returning `1,126` instead of an error), leaked `< 10` counts via Time-to-Event `at_risk_start` subtraction (`215 − 214 = 1`) and `/api/verify-receipt` error text, and left `observations.csv` rows invisible if the optional `TYPE` column was omitted. We fixed every case and locked them under 19 regression tests.
  4. *Generic "AI-slop" dashboard styling & bloated graph tools:* We rejected the initial generic card-heavy UI and third-party visualization clutter, redesigning the workbench into an air-gapped, Swiss-clinical layout with self-hosted IBM Plex fonts and zero external CDN calls.
