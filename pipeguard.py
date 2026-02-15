"""PipeGuard — CI/CD Pipeline Security Audit Engine."""
import re
import yaml
from dataclasses import dataclass
from pathlib import Path
from typing import List

SEVERITY_SCORE = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
UNSAFE_CONTEXTS = [
    "github.event.issue.title", "github.event.issue.body",
    "github.event.pull_request.title", "github.event.pull_request.body",
    "github.event.comment.body", "github.event.review.body",
    "github.event.head_commit.message", "github.event.head_commit.author.email",
    "github.event.commits.*.message", "github.head_ref", "github.event.inputs.*",
]
_esc = [re.escape(c).replace(r"\*", r"[^}]+") for c in UNSAFE_CONTEXTS]
INJECTION_RE = re.compile(r"\$\{\{\s*(" + "|".join(_esc) + r")\s*\}\}")
SHA_RE = re.compile(r"@[0-9a-f]{40}$")


@dataclass
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int
    message: str
    fix: str

    @property
    def score(self) -> int:
        return SEVERITY_SCORE.get(self.severity, 0)


def _has_trigger(wf: dict, name: str) -> bool:
    t = wf.get("on", wf.get(True, {}))
    if isinstance(t, str):
        return t == name
    if isinstance(t, (list, dict)):
        return name in t
    return False


def _step_line(lines: list, step: dict) -> int:
    needle = str(step.get("name", step.get("uses", "")))
    short = needle.split("\n")[0][:40]
    for i, ln in enumerate(lines):
        if short and short in ln:
            return i + 1
    return 1


def scan_workflow(filepath: str, content: str) -> List[Finding]:
    findings: List[Finding] = []
    lines = content.split("\n")
    try:
        wf = yaml.safe_load(content)
    except yaml.YAMLError:
        return [Finding("YAML_ERR", "HIGH", filepath, 1, "Invalid YAML syntax", "Fix YAML")]
    if not isinstance(wf, dict):
        return []
    perms = wf.get("permissions")
    if perms is None:
        findings.append(Finding("PG001", "HIGH", filepath, 1,
            "No top-level permissions — defaults may grant write-all", "Add permissions: read-all"))
    elif perms == "write-all":
        findings.append(Finding("PG002", "CRITICAL", filepath, 1,
            "permissions: write-all grants excessive token scope", "Set least-privilege permissions"))
    if _has_trigger(wf, "pull_request_target"):
        findings.append(Finding("PG003", "CRITICAL", filepath, 1,
            "pull_request_target exposes secrets to untrusted PR code", "Use workflow_run pattern"))
    for job_name, job in (wf.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        if "self-hosted" in str(job.get("runs-on", "")):
            findings.append(Finding("PG006", "MEDIUM", filepath, 1,
                f"Job '{job_name}' uses self-hosted runner", "Use ephemeral runners"))
        for step in job.get("steps") or []:
            if not isinstance(step, dict):
                continue
            ln = _step_line(lines, step)
            run_cmd = step.get("run", "")
            if isinstance(run_cmd, str):
                for m in INJECTION_RE.finditer(run_cmd):
                    findings.append(Finding("PG004", "CRITICAL", filepath, ln,
                        f"Script injection via ${{{{ {m.group(1)} }}}}",
                        "Use env var intermediary: env: VAL: ${{ ... }}"))
            uses = step.get("uses", "")
            if isinstance(uses, str) and "/" in uses and not uses.startswith("./"):
                if not SHA_RE.search(uses):
                    sev = "HIGH" if "@" not in uses else "MEDIUM"
                    findings.append(Finding("PG005", sev, filepath, ln,
                        f"Action '{uses}' not pinned to SHA",
                        f"Pin: {uses.split('@')[0]}@<commit-sha>"))
    return findings


def risk_score(findings: List[Finding]) -> int:
    return min(sum(f.score * 25 for f in findings), 100)


def scan_directory(path: str, max_files: int = 50) -> List[Finding]:
    results, p, seen = [], Path(path), 0
    for g in [".github/workflows/*.yml", ".github/workflows/*.yaml", ".gitlab-ci.yml"]:
        for f in p.glob(g):
            if seen >= max_files:
                return results
            results.extend(scan_workflow(str(f.relative_to(p)), f.read_text(errors="replace")))
            seen += 1
    return results
