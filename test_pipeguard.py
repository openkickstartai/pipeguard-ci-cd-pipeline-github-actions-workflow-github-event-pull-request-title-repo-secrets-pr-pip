"""Tests for PipeGuard scanner."""
import pytest
from pipeguard import scan_workflow, risk_score, Finding

VULN_WORKFLOW = """
name: PR Greet
on: pull_request_target
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - name: Greet PR
        run: |
          echo "Thanks for PR: ${{ github.event.pull_request.title }}"
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v3
"""

SAFE_WORKFLOW = """
name: CI
on: push
permissions: read-all
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
      - name: Run tests
        run: echo "all good"
"""

WRITE_ALL_WORKFLOW = """
name: Deploy
on: push
permissions: write-all
jobs:
  deploy:
    runs-on: self-hosted
    steps:
      - uses: actions/checkout@v4
      - run: echo deploy
"""


def test_detects_script_injection():
    findings = scan_workflow("test.yml", VULN_WORKFLOW)
    injection = [f for f in findings if f.rule_id == "PG004"]
    assert len(injection) == 1
    assert "script injection" in injection[0].message.lower()


def test_detects_unpinned_actions():
    findings = scan_workflow("test.yml", VULN_WORKFLOW)
    unpinned = [f for f in findings if f.rule_id == "PG005"]
    assert len(unpinned) >= 2


def test_detects_pull_request_target():
    findings = scan_workflow("test.yml", VULN_WORKFLOW)
    prt = [f for f in findings if f.rule_id == "PG003"]
    assert len(prt) == 1


def test_safe_workflow_no_critical():
    findings = scan_workflow("safe.yml", SAFE_WORKFLOW)
    critical = [f for f in findings if f.severity == "CRITICAL"]
    assert len(critical) == 0


def test_risk_score_calculation():
    findings = [
        Finding("PG004", "CRITICAL", "t.yml", 1, "injection", "fix"),
        Finding("PG005", "MEDIUM", "t.yml", 2, "unpinned", "pin"),
    ]
    score = risk_score(findings)
    assert 50 <= score <= 100


def test_write_all_permissions():
    findings = scan_workflow("deploy.yml", WRITE_ALL_WORKFLOW)
    perm = [f for f in findings if f.rule_id == "PG002"]
    assert len(perm) == 1
    assert perm[0].severity == "CRITICAL"


def test_self_hosted_runner():
    findings = scan_workflow("deploy.yml", WRITE_ALL_WORKFLOW)
    sh = [f for f in findings if f.rule_id == "PG006"]
    assert len(sh) == 1


def test_invalid_yaml():
    findings = scan_workflow("bad.yml", "{{invalid: yaml: [")
    assert any(f.rule_id == "YAML_ERR" for f in findings)


def test_empty_workflow():
    findings = scan_workflow("empty.yml", "---\n")
    assert findings == []
