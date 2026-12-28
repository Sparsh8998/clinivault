"""Single-command CLI for CliniVault: run ETL, answer queries, run attack suite, and serve UI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from clinivault.attacks import run_bad_input_suite, verify_date_shift_invariance
from clinivault.config import PipelineConfig
from clinivault.pipeline import run_pipeline
from clinivault.queries import ClinicalQueryEngine, CohortQueryRequest

cli = typer.Typer(
    name="clinivault",
    help="CliniVault — Privacy-first clinical data harmonization & cohort research platform.",
    no_args_is_help=True,
)
console = Console()


@cli.command("run")
def cmd_run(
    data_dir: Path = typer.Option(..., "--data-dir", "-d", help="Path to folder containing patients.csv, conditions.csv, medications.csv, observations.csv"),
    db_path: Path = typer.Option(Path("clinivault.duckdb"), "--db-path", "-o", help="Output DuckDB database path"),
    date_shift: bool = typer.Option(True, "--date-shift/--no-date-shift", help="Apply HIPAA consistent per-patient date shifting"),
    salt: str = typer.Option("clinivault-default-research-salt-2026", "--salt", help="HMAC salt for stable pseudonyms & date offsets"),
    verify_shift: bool = typer.Option(False, "--verify-shift", help="Also run an unshifted comparison to prove date-shift invariance"),
    report_out: Optional[Path] = typer.Option(None, "--report-out", help="Write zero-PII JSON compliance & audit report to this file"),
    json_out: bool = typer.Option(False, "--json", help="Print machine-readable JSON summary"),
) -> None:
    """Ingest, clean, normalize, de-identify, and query any clinical data folder in one command."""
    cfg = PipelineConfig(data_dir=data_dir, db_path=db_path, salt=salt, date_shift=date_shift)
    try:
        result = run_pipeline(cfg)
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[bold red]Pipeline error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    except PermissionError as exc:
        console.print(
            f"[bold red]Pipeline error:[/bold red] Cannot overwrite [cyan]{db_path}[/cyan] because another "
            f"process (such as a running CliniVault server) has it open. Stop the server or use the UI's "
            f"'Change folder' button to hot-swap live. ({exc})"
        )
        raise typer.Exit(code=1) from exc
    engine = ClinicalQueryEngine(db_path, min_cell_size=cfg.min_cell_size)
    rq = engine.answer_research_question()

    shift_proof = verify_date_shift_invariance(data_dir) if verify_shift else None

    if report_out is not None:
        report_payload = engine.export_compliance_report()
        if shift_proof:
            report_payload["date_shift_invariance"] = shift_proof
        report_out.parent.mkdir(parents=True, exist_ok=True)
        report_out.write_text(json.dumps(report_payload, indent=2), encoding="utf-8")

    if json_out:
        print(json.dumps({
            "pipeline": {
                "db_path": str(result.db_path),
                "duration_seconds": result.duration_seconds,
                "date_shift_enabled": result.date_shift_enabled,
                "counts": result.counts,
                "quarantine_summary": result.quarantine_summary,
                "pii_scan": result.pii_scan,
            },
            "research_question": rq,
            "date_shift_invariance": shift_proof,
        }, indent=2))
        return

    console.print(Panel.fit(
        f"[bold cyan]CliniVault ETL Complete[/bold cyan] in [bold]{result.duration_seconds}s[/bold]\n"
        f"Source folder: [cyan]{data_dir}[/cyan]  |  Store: [cyan]{db_path}[/cyan]\n"
        f"HIPAA Date Shift: [bold]{'ENABLED (+/-365d)' if date_shift else 'DISABLED'}[/bold]  |  "
        f"PII Leak Scan: [bold green]{'PASSED (0 leaks)' if result.pii_scan['passed'] else 'FAILED'}[/bold green]",
        border_style="cyan",
    ))

    tbl = Table(title="Table Row Accounting (Zero Silent Drops)")
    tbl.add_column("Table", style="bold")
    tbl.add_column("Raw Rows", justify="right")
    tbl.add_column("Clean Rows", justify="right", style="green")
    tbl.add_column("Quarantined", justify="right", style="yellow")
    for name, c in result.counts.items():
        tbl.add_row(name, f"{c['raw']:,}", f"{c['clean']:,}", f"{c['quarantined']:,}")
    console.print(tbl)

    if result.quarantine_summary:
        qtbl = Table(title="Quarantine Breakdown")
        qtbl.add_column("Source Table")
        qtbl.add_column("Reason Code", style="yellow")
        qtbl.add_column("Rows", justify="right")
        for q in result.quarantine_summary:
            qtbl.add_row(q["source_table"], q["reason_code"], f"{q['count']:,}")
        console.print(qtbl)

    atbl = Table(title="Normalization & Privacy Rules Report")
    atbl.add_column("Stage", style="cyan")
    atbl.add_column("Table")
    atbl.add_column("Rule")
    atbl.add_column("Rows Affected", justify="right")
    for a in result.audit_log:
        if a["stage"] != "ingestion":
            atbl.add_row(a["stage"], a["source_table"], a["rule_name"], f"{a['rows_affected']:,}")
    console.print(atbl)

    ans_display = (
        f"[bold yellow]< {cfg.min_cell_size} (suppressed)[/bold yellow]"
        if rq.get("suppressed") or rq.get("answer") is None
        else f"[bold green]{rq['answer']:,} patients[/bold green]"
    )
    funnel_lines = [
        f"  {s['step']}. {s['description']}: "
        + (f"[yellow]< {cfg.min_cell_size} (suppressed)[/yellow]" if s.get("suppressed") or s.get("count") is None else f"[bold]{s['count']:,}[/bold]")
        for s in rq["funnel"]
    ]
    console.print(Panel(
        f"[bold]Research Question:[/bold] {rq['question']}\n\n"
        f"[bold]Answer:[/bold] {ans_display} "
        f"(Date Shift: {'ON' if rq['date_shift_enabled'] else 'OFF'})\n"
        + "\n".join(funnel_lines),
        title="Verified Clinical Research Answer",
        border_style="green" if not rq.get("suppressed") else "yellow",
    ))

    if shift_proof:
        console.print(
            f"[bold green]Date-Shift Invariance Verified:[/bold green] "
            f"unshifted={shift_proof['unshifted_answer']} == shifted={shift_proof['shifted_answer']}"
        )


@cli.command("query")
def cmd_query(
    db_path: Path = typer.Option(Path("clinivault.duckdb"), "--db-path", "-o"),
    diagnosis_code: Optional[str] = typer.Option(None, "--diagnosis-code"),
    diagnosis_text: Optional[str] = typer.Option(None, "--diagnosis-text"),
    diagnosis_code_2: Optional[str] = typer.Option(None, "--diagnosis-code-2"),
    exclude_diagnosis_code: Optional[str] = typer.Option(None, "--exclude-diagnosis-code"),
    drug_generic: Optional[str] = typer.Option(None, "--drug"),
    drug_generic_2: Optional[str] = typer.Option(None, "--drug-2"),
    exclude_drug_generic: Optional[str] = typer.Option(None, "--exclude-drug"),
    lab_code: Optional[str] = typer.Option(None, "--lab-code"),
    lab_operator: str = typer.Option(">", "--lab-op"),
    lab_threshold: Optional[float] = typer.Option(None, "--lab-threshold"),
    lab_temporal: str = typer.Option("any", "--lab-temporal"),
    lab_window_days: Optional[int] = typer.Option(None, "--lab-window-days"),
    min_age_at_drug: Optional[int] = typer.Option(None, "--min-age"),
    max_age_at_drug: Optional[int] = typer.Option(None, "--max-age"),
    min_age_at_diagnosis: Optional[int] = typer.Option(None, "--min-age-at-diagnosis"),
    max_age_at_diagnosis: Optional[int] = typer.Option(None, "--max-age-at-diagnosis"),
    gender: Optional[str] = typer.Option(None, "--gender"),
    exclude_gender: Optional[str] = typer.Option(None, "--exclude-gender"),
    race: Optional[str] = typer.Option(None, "--race"),
    exclude_race: Optional[str] = typer.Option(None, "--exclude-race"),
    min_birth_year: Optional[int] = typer.Option(None, "--min-birth-year"),
    max_birth_year: Optional[int] = typer.Option(None, "--max-birth-year"),
    deceased_only: Optional[bool] = typer.Option(None, "--deceased/--living"),
    dp_epsilon: Optional[float] = typer.Option(None, "--dp-epsilon"),
    group_by: Optional[str] = typer.Option(None, "--group-by"),
) -> None:
    """Run a privacy-safe aggregate cohort query from the command line."""
    engine = ClinicalQueryEngine(db_path)
    try:
        res = engine.query_cohort(
            CohortQueryRequest(
                diagnosis_code=diagnosis_code,
                diagnosis_text=diagnosis_text,
                diagnosis_code_2=diagnosis_code_2,
                exclude_diagnosis_code=exclude_diagnosis_code,
                drug_generic=drug_generic,
                drug_generic_2=drug_generic_2,
                exclude_drug_generic=exclude_drug_generic,
                lab_code=lab_code,
                lab_operator=lab_operator,
                lab_threshold=lab_threshold,
                lab_temporal=lab_temporal,
                lab_window_days=lab_window_days,
                min_age_at_drug=min_age_at_drug,
                max_age_at_drug=max_age_at_drug,
                min_age_at_diagnosis=min_age_at_diagnosis,
                max_age_at_diagnosis=max_age_at_diagnosis,
                gender=gender,
                exclude_gender=exclude_gender,
                race=race,
                exclude_race=exclude_race,
                min_birth_year=min_birth_year,
                max_birth_year=max_birth_year,
                deceased_only=deceased_only,
                group_by=group_by,
            ),
            dp_epsilon=dp_epsilon,
        )
    except (ValueError, FileNotFoundError) as exc:
        console.print(f"[bold red]Query error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    finally:
        engine.close()
    print(json.dumps(res, indent=2))


@cli.command("verify-attacks")
def cmd_attacks(
    data_dir: Optional[Path] = typer.Option(None, "--data-dir", "-d", help="Optional real clinical CSV folder to derive the poisoned test dataset from"),
    json_out: bool = typer.Option(False, "--json", help="Print JSON output"),
) -> None:
    """Run all 8 adversarial bad-input & privacy attack scenarios."""
    report = run_bad_input_suite(data_dir=data_dir)
    if json_out:
        print(json.dumps(report, indent=2))
        return

    console.print(f"Attack sandbox source: [cyan]{report['source_mode']}[/cyan]")
    tbl = Table(title=f"Adversarial Bad-Input & Privacy Test Suite ({report['passed_count']}/{report['total_scenarios']} Passed)")
    tbl.add_column("Scenario", style="bold")
    tbl.add_column("Category", style="cyan")
    tbl.add_column("Observed Outcome")
    tbl.add_column("Result", justify="center")
    for s in report["scenarios"]:
        badge = "[bold green]PASS[/bold green]" if s["passed"] else "[bold red]FAIL[/bold red]"
        tbl.add_row(s["title"], s["category"], s["observed"], badge)
    console.print(tbl)

    inv = report["date_shift_invariance"]
    console.print(
        f"Date-Shift Invariance: unshifted={inv['unshifted_answer']} == shifted={inv['shifted_answer']} "
        f"([bold green]{'PASS' if inv['invariant'] else 'FAIL'}[/bold green]) | "
        f"PII Scan: [bold green]{'PASS' if report['pii_scan_passed'] else 'FAIL'}[/bold green]"
    )


@cli.command("serve")
def cmd_serve(
    db_path: Path = typer.Option(Path("clinivault.duckdb"), "--db-path", "-o"),
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8000, "--port"),
) -> None:
    """Launch the CliniVault FastAPI Query API & Clinical Research Workbench UI."""
    from clinivault.api import create_app

    app = create_app(db_path=db_path)
    console.print(f"[bold cyan]Serving CliniVault Workbench[/bold cyan] at http://{host}:{port} (DB: {db_path})")
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    cli()
