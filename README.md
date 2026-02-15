# 🛡️ PipeGuard — CI/CD Pipeline Security Scanner

Detect script injection, unpinned actions, and secret exposure risks in your GitHub Actions / GitLab CI workflows **before** attackers exploit them.

> "Your `${{ github.event.pull_request.title }}` is an RCE waiting to happen."

## 🚀 Quick Start

```bash
pip install -r requirements.txt

# Scan current repo
python main.py .

# Scan single workflow file
python main.py .github/workflows/ci.yml

# JSON output for CI integration
python main.py . --format json --fail-on high

# SARIF for GitHub Code Scanning
python main.py . --format sarif > results.sarif

# Enable Pro rules
PIPEGUARD_PRO=1 python main.py .
```

## 🔍 What It Catches

| Rule | Severity | Description |
|------|----------|-------------|
| PG001 | HIGH | Missing `permissions` — token defaults to write-all |
| PG002 | CRITICAL | `permissions: write-all` — excessive token scope |
| PG003 | CRITICAL | `pull_request_target` exposes secrets to fork PRs |
| PG004 | CRITICAL | Script injection via `${{ github.event.* }}` in `run:` |
| PG005 | HIGH/MED | Action not pinned to SHA — tag hijacking risk |
| PG006 | MEDIUM | Self-hosted runner — persistent supply chain risk |

## 💰 Pricing

| | Free | Pro $49/mo | Enterprise $399/mo |
|---|---|---|---|
| Core rules (PG001, PG004, PG005) | ✅ | ✅ | ✅ |
| All 6+ rules | ❌ | ✅ | ✅ |
| JSON & SARIF output | ✅ | ✅ | ✅ |
| CI gate (`--fail-on`) | ✅ | ✅ | ✅ |
| GitHub Action | ❌ | ✅ | ✅ |
| Custom rule YAML policies | ❌ | ❌ | ✅ |
| Multi-repo dashboard | ❌ | ❌ | ✅ |
| PDF compliance reports (SOC2) | ❌ | ❌ | ✅ |
| Slack/PagerDuty alerts | ❌ | ❌ | ✅ |
| SSO/SAML | ❌ | ❌ | ✅ |
| Priority support | ❌ | Email | Dedicated |

## 📊 Why Pay?

- **One Codecov-style incident costs $500K+** in breach response. PipeGuard Pro is $588/year.
- **SOC2/PCI-DSS auditors** ask for CI/CD security evidence — Enterprise generates PDF audit trails.
- **Platform teams** managing 50+ repos need the dashboard to track org-wide security posture.
- **ROI**: Catches the exact vulnerability classes used in real supply chain attacks (Codecov 2021, SolarWinds 2020).

## 🧪 Run Tests

```bash
pytest test_pipeguard.py -v
```

## License

BSL 1.1 — Free for teams ≤5 devs. Commercial license required for larger teams.
