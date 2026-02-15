#!/usr/bin/env python3
"""PipeGuard CLI — CI/CD Pipeline Security Scanner."""
import sys
import json
import click
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from pipeguard import scan_directory, scan_workflow, risk_score

console = Console()
COLORS = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "cyan"}
FREE_RULES = {"PG001", "PG004", "PG005"}
ALL_RULES = {"PG001", "PG002", "PG003", "PG004", "PG005", "PG006", "YAML_ERR"}


@click.command()
@click.argument("path", default=".")
@click.option("--format", "fmt", type=click.Choice(["table", "json", "sarif"]), default="table")
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low", "none"]),
              default="high", help="Exit 1 if severity >= threshold")
@click.option("--pro", is_flag=True, envvar="PIPEGUARD_PRO", help="Unlock all rules ($49/mo)")
def main(path, fmt, fail_on, pro):
    """Scan CI/CD pipeline configs for security vulnerabilities."""
    target = Path(path)
    if target.is_file():
        findings = scan_workflow(str(target), target.read_text(errors="replace"))
    else:
        findings = scan_directory(path)
    allowed = ALL_RULES if pro else FREE_RULES
    findings = [f for f in findings if f.rule_id in allowed]
    score = risk_score(findings)
    if fmt == "json":
        out = [{"rule": f.rule_id, "severity": f.severity, "file": f.file,
                "line": f.line, "message": f.message, "fix": f.fix} for f in findings]
        click.echo(json.dumps(out, indent=2))
    elif fmt == "sarif":
        click.echo(json.dumps(_sarif(findings), indent=2))
    else:
        _table(findings, score, pro)
    thresholds = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}
    if fail_on != "none" and max((f.score for f in findings), default=0) >= thresholds[fail_on]:
        sys.exit(1)


def _table(findings, score, pro):
    if not findings:
        console.print(Panel("[bold green]\u2705 No issues found[/]", title="PipeGuard"))
        return
    c = "red" if score > 60 else "yellow" if score > 30 else "green"
    console.print(Panel(f"[bold {c}]Risk: {score}/100[/] | {len(findings)} findings", title="PipeGuard"))
    t = Table(show_header=True, header_style="bold")
    for col in ["Rule", "Sev", "File", "Line", "Message"]:
        t.add_column(col)
    for f in sorted(findings, key=lambda x: -x.score):
        t.add_row(f.rule_id, f"[{COLORS.get(f.severity, 'dim')}]{f.severity}[/]",
                  f.file, str(f.line), f.message[:80])
    console.print(t)
    if not pro:
        console.print("[dim]\U0001f512 3 rules free \u00b7 Unlock all: PIPEGUARD_PRO=1 \u00b7 pipeguard.dev/pricing[/]")


def _sarif(findings):
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "PipeGuard", "version": "0.1.0"}},
            "results": [{"ruleId": f.rule_id,
                "level": "error" if f.score >= 3 else "warning",
                "message": {"text": f.message},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f.file},
                    "region": {"startLine": f.line}}}]
            } for f in findings]}]}


if __name__ == "__main__":
    main()
