# claude-action-auditor

**Detect misconfigured [claude-code-action](https://github.com/anthropics/claude-code-action) deployments before attackers do.**

A Python CLI scanner that finds GitHub Actions workflows where Anthropic's `claude-code-action` is configured in ways that allow untrusted external contributors to trigger it — potentially exposing API keys, cloud credentials, and repository secrets to prompt injection attacks.

---

## What it catches

| Rule | Severity | Description |
|------|----------|-------------|
| CAA-001 | CRITICAL/HIGH | `allowed_non_write_users: "*"` — any GitHub user can trigger the action |
| CAA-002 | HIGH | `allowed_bots: "*"` — any GitHub App can trigger the action |
| CAA-003 | CRITICAL | Write/admin permissions combined with an open trigger configuration |
| CAA-004 | CRITICAL | `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB: 0` — secret scrubbing disabled |
| CAA-005 | HIGH | Cloud/infra credentials (AWS, GCP, Slack, etc.) exposed to untrusted trigger |

Anthropic's own documentation labels `allowed_non_write_users: "*"` **"a significant security risk"** and requires minimal permissions when this setting is used. This tool helps you find deployments that ignore that guidance.

---

## Why this matters

When `allowed_non_write_users: "*"` is set, any GitHub user can:

1. Fork the repository
2. Open a pull request (no approval required)
3. Trigger the workflow with their content feeding directly into Claude

If the workflow also provisions `ANTHROPIC_API_KEY`, AWS credentials, or a write-scoped GitHub token, a well-crafted prompt injection payload in the PR content could attempt to access or exfiltrate those credentials.

---

## Example output

```
======================================================================
  claude-action-auditor — Security Scan Report
  github.com/dhiaa2/claude-action-auditor
======================================================================
  Repos scanned  : 12
  Repos flagged  : 2
  Total findings : 3
  [CRITICAL]                     2
  [HIGH]                         1
======================================================================

──────────────────────────────────────────────────────────────────────
  [CRITICAL]  example-org/ai-code-reviewer
  https://github.com/example-org/ai-code-reviewer
  2 finding(s)

    [CRITICAL] CAA-001  allowed_non_write_users set to '*'
    File: .github/workflows/claude-review.yml
    Evidence: allowed_non_write_users: "*" | secrets detected: ['ANTHROPIC_API_KEY', 'AWS_SECRET_ACCESS_KEY']
    Fix: Remove `allowed_non_write_users: '*'` or replace with a comma-separated list
         of trusted usernames. Use a separate read-only workflow for external contributors.

    [CRITICAL] CAA-003  Excessive write permissions with open trigger access
    File: .github/workflows/claude-review.yml
    Evidence: Open trigger + write permissions: ['job-level.pull-requests: write']
    Fix: Set permissions to read-only for all scopes when using allowed_non_write_users.

──────────────────────────────────────────────────────────────────────

  Scan complete. Apply remediations above and re-run to verify.
```

---

## Installation

```bash
git clone https://github.com/dhiaa2/claude-action-auditor
cd claude-action-auditor
pip install -e .
```

Or install directly:

```bash
pip install git+https://github.com/dhiaa2/claude-action-auditor.git
```

---

## Usage

```bash
# Scan a specific repository
claude-action-auditor --repo owner/repo

# Scan all public repos in a GitHub org
claude-action-auditor --org my-company --token ghp_xxx

# Scan all public repos for a user
claude-action-auditor --user github-username

# Search all of GitHub for claude-code-action deployments (requires token)
claude-action-auditor --search --token ghp_xxx

# Output JSON for CI/CD pipelines (exits with code 1 on CRITICAL findings)
claude-action-auditor --repo owner/repo --output json

# Show clean repos too
claude-action-auditor --org my-company --show-clean
```

### GitHub token

A token is optional for single-repo scans but recommended for everything else. The unauthenticated rate limit is 60 requests/hour. A token (no special scopes needed) raises it to 5000.

```bash
export GITHUB_TOKEN=ghp_yourtoken
claude-action-auditor --org my-company --token "$GITHUB_TOKEN"
```

---

## Remediation guide

### CAA-001 / CAA-002 — Open trigger configuration

Remove the wildcard or replace with trusted usernames:

```yaml
# Before (vulnerable)
with:
  allowed_non_write_users: "*"

# After (safe)
with:
  allowed_non_write_users: "trusted-contributor-1,trusted-contributor-2"
```

If you genuinely need external contributors to trigger Claude, use a separate workflow with:
- `permissions: read-all` (or more restrictive)
- No cloud credentials in env blocks
- `claude_args` set to restrict the tools Claude can use

### CAA-003 — Excessive permissions

```yaml
# Add this to the job or workflow
permissions:
  contents: read
  pull-requests: read
```

### CAA-004 — Secret scrubbing disabled

Remove this line from all `env:` blocks:

```yaml
# Remove this
CLAUDE_CODE_SUBPROCESS_ENV_SCRUB: 0
```

### CAA-005 — Non-essential secrets

Move cloud credentials to a separate workflow that is not accessible to external triggers.

---

## CI/CD integration

The tool exits with code `1` if any CRITICAL findings are detected, making it suitable for pipeline gates:

```yaml
- name: Audit claude-code-action configuration
  run: |
    pip install git+https://github.com/dhiaa2/claude-action-auditor.git
    claude-action-auditor --repo ${{ github.repository }} --token ${{ secrets.GITHUB_TOKEN }}
```

---

## How it works

1. Lists all `.github/workflows/*.yml` files in the target repos
2. Parses each YAML file and looks for steps using `anthropics/claude-code-action` or `anthropics/claude-code-base-action`
3. Applies five detection rules against the step's `with:` block, the job's `permissions:` block, and all visible `env:` blocks
4. Reports findings ranked by severity

No data leaves your machine. The scanner only reads public workflow files via the GitHub API.

---

## Responsible disclosure

Found a misconfigured repo? This scanner helps you identify and fix it before attackers do.

If you discover a novel vulnerability in `claude-code-action` itself (not a misconfiguration), please report it to Anthropic's security team at **security@anthropic.com** before disclosing publicly.

---

## License

MIT — see [LICENSE](LICENSE)
