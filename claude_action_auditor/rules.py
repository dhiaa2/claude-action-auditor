"""
Detection rules for claude-code-action misconfigurations.

Each rule is a function that accepts a parsed workflow dict and filename,
and returns a list of Finding objects.
"""

from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    INFO = "INFO"


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    title: str
    description: str
    remediation: str
    workflow_file: str
    step_id: Optional[str] = None
    evidence: Optional[str] = None


# High-value secrets patterns to detect in workflow env blocks
HIGH_VALUE_SECRET_PATTERNS = [
    "ANTHROPIC_API_KEY",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_ACCESS_KEY_ID",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "AZURE_CLIENT_SECRET",
    "DATABASE_URL",
    "PRIVATE_KEY",
    "SECRET_KEY",
    "API_SECRET",
    "SLACK_BOT_TOKEN",
    "OPENAI_API_KEY",
]


def _find_claude_action_steps(workflow: Dict) -> List[Dict]:
    """Find all steps that reference a claude-code-action variant."""
    results = []
    jobs = workflow.get("jobs") or {}
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            continue
        for step in (job.get("steps") or []):
            if not isinstance(step, dict):
                continue
            uses = str(step.get("uses") or "")
            if (
                "anthropics/claude-code-action" in uses
                or "anthropics/claude-code-base-action" in uses
            ):
                results.append({"job_id": job_id, "step": step, "job": job})
    return results


def _collect_env_vars(workflow: Dict, job: Dict, step: Dict) -> Dict[str, str]:
    """Collect all env vars visible to a step across all scopes."""
    env: Dict[str, str] = {}
    for block in [
        workflow.get("env") or {},
        job.get("env") or {},
        step.get("env") or {},
    ]:
        for k, v in (block or {}).items():
            env[str(k)] = str(v) if v is not None else ""
    return env


# ──────────────────────────────────────────────────────────────────────────────
# Rule CAA-001
# ──────────────────────────────────────────────────────────────────────────────

def check_allowed_non_write_users(workflow: Dict, workflow_file: str) -> List[Finding]:
    """
    CAA-001: allowed_non_write_users set to '*'.

    Any GitHub user (including external fork-PR authors) can trigger the action.
    The workflow fires with full access to provisioned secrets.
    """
    findings = []
    for entry in _find_claude_action_steps(workflow):
        step = entry["step"]
        job = entry["job"]
        with_block = step.get("with") or {}
        value = str(with_block.get("allowed_non_write_users") or "").strip()

        if value != "*":
            continue

        env_vars = _collect_env_vars(workflow, job, step)
        env_str = str(env_vars)
        exposed = [s for s in HIGH_VALUE_SECRET_PATTERNS if s in env_str]

        severity = Severity.CRITICAL if exposed else Severity.HIGH
        evidence = f'allowed_non_write_users: "*"'
        if exposed:
            evidence += f" | secrets detected: {exposed}"

        findings.append(Finding(
            rule_id="CAA-001",
            severity=severity,
            title="allowed_non_write_users set to '*'",
            description=(
                "Any GitHub user — including unauthenticated users who open a PR from a fork — "
                "can trigger this Claude Code action. The workflow fires with access to all "
                "provisioned secrets and API credentials. Anthropic's documentation explicitly "
                "labels this 'a significant security risk'."
            ),
            remediation=(
                "Remove `allowed_non_write_users: '*'` or replace with a comma-separated list "
                "of trusted usernames. If external contributor triggers are required, use a "
                "separate workflow scoped to read-only permissions with no secrets provisioned."
            ),
            workflow_file=workflow_file,
            step_id=step.get("id") or step.get("name"),
            evidence=evidence,
        ))

    return findings


# ──────────────────────────────────────────────────────────────────────────────
# Rule CAA-002
# ──────────────────────────────────────────────────────────────────────────────

def check_allowed_bots(workflow: Dict, workflow_file: str) -> List[Finding]:
    """
    CAA-002: allowed_bots set to '*'.

    Any GitHub App — including apps created by external parties — can trigger
    the action on a public repo by opening issues, commenting, or creating PRs.
    """
    findings = []
    for entry in _find_claude_action_steps(workflow):
        step = entry["step"]
        with_block = step.get("with") or {}
        value = str(with_block.get("allowed_bots") or "").strip()

        if value != "*":
            continue

        findings.append(Finding(
            rule_id="CAA-002",
            severity=Severity.HIGH,
            title="allowed_bots set to '*'",
            description=(
                "Any GitHub App can trigger this action on a public repository. "
                "Since any developer can create a GitHub App, this effectively allows "
                "arbitrary external parties to control the prompt Claude receives. "
                "Anthropic's documentation warns: 'Prefer an explicit list over *'."
            ),
            remediation=(
                "Replace `allowed_bots: '*'` with an explicit list of trusted bot names "
                "(e.g., `allowed_bots: 'dependabot,renovate'`). Only list apps you own or trust."
            ),
            workflow_file=workflow_file,
            step_id=step.get("id") or step.get("name"),
            evidence='allowed_bots: "*"',
        ))

    return findings


# ──────────────────────────────────────────────────────────────────────────────
# Rule CAA-003
# ──────────────────────────────────────────────────────────────────────────────

def check_excessive_permissions(workflow: Dict, workflow_file: str) -> List[Finding]:
    """
    CAA-003: Write/admin permissions combined with an open trigger configuration.

    Anthropic's documentation specifically requires 'minimal permissions' when
    allowed_non_write_users or allowed_bots is used.
    """
    findings = []
    for entry in _find_claude_action_steps(workflow):
        step = entry["step"]
        job = entry["job"]
        with_block = step.get("with") or {}

        is_open = (
            str(with_block.get("allowed_non_write_users") or "").strip() == "*"
            or str(with_block.get("allowed_bots") or "").strip() == "*"
        )
        if not is_open:
            continue

        write_scopes = []
        for label, perms in [
            ("workflow-level", workflow.get("permissions") or {}),
            ("job-level", job.get("permissions") or {}),
        ]:
            if isinstance(perms, str) and perms in ("write-all",):
                write_scopes.append(f"{label}: {perms}")
            elif isinstance(perms, dict):
                for scope, level in perms.items():
                    if str(level).lower() in ("write", "admin"):
                        write_scopes.append(f"{label}.{scope}: {level}")

        if not write_scopes:
            continue

        findings.append(Finding(
            rule_id="CAA-003",
            severity=Severity.CRITICAL,
            title="Excessive write permissions with open trigger access",
            description=(
                "This workflow grants write or admin permissions to the GitHub token while "
                "simultaneously allowing untrusted users or bots to trigger the action. "
                "An attacker who triggers this workflow via prompt injection may be able to "
                "use Claude to push commits, create issues, or modify the repository on behalf "
                "of the workflow's identity."
            ),
            remediation=(
                "Set `permissions` to read-only for all scopes when using `allowed_non_write_users` "
                "or `allowed_bots`. Anthropic's documentation mandates 'minimal permissions' in "
                "these configurations."
            ),
            workflow_file=workflow_file,
            step_id=step.get("id") or step.get("name"),
            evidence=f"Open trigger + write permissions: {write_scopes}",
        ))

    return findings


# ──────────────────────────────────────────────────────────────────────────────
# Rule CAA-004
# ──────────────────────────────────────────────────────────────────────────────

def check_scrub_disabled(workflow: Dict, workflow_file: str) -> List[Finding]:
    """
    CAA-004: CLAUDE_CODE_SUBPROCESS_ENV_SCRUB explicitly set to 0.

    Secret scrubbing is the primary mitigation when open access is configured.
    Disabling it removes the last line of defense against subprocess credential exfil.
    """
    # Only flag this when open access is also configured
    has_open_access = any(
        str((entry["step"].get("with") or {}).get("allowed_non_write_users") or "").strip() == "*"
        or str((entry["step"].get("with") or {}).get("allowed_bots") or "").strip() == "*"
        for entry in _find_claude_action_steps(workflow)
    )
    if not has_open_access:
        return []

    findings = []
    all_env_blocks = [workflow.get("env") or {}]
    for job in (workflow.get("jobs") or {}).values():
        if not isinstance(job, dict):
            continue
        all_env_blocks.append(job.get("env") or {})
        for step in (job.get("steps") or []):
            if isinstance(step, dict):
                all_env_blocks.append(step.get("env") or {})

    for env_block in all_env_blocks:
        raw = env_block.get("CLAUDE_CODE_SUBPROCESS_ENV_SCRUB")
        # Handle both YAML integer 0 and string "0"
        val = str(raw).strip() if raw is not None else ""
        if val == "0":
            findings.append(Finding(
                rule_id="CAA-004",
                severity=Severity.CRITICAL,
                title="Secret scrubbing explicitly disabled (CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=0)",
                description=(
                    "The best-effort secret scrubbing from subprocess environments has been "
                    "opted out of. Combined with an open trigger configuration, this removes "
                    "the primary mitigation against prompt-injection-driven credential exfiltration "
                    "via bash subprocess calls."
                ),
                remediation=(
                    "Remove `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB: 0` from all env blocks. "
                    "Secret scrubbing is on by default and must not be disabled in workflows "
                    "accessible to untrusted users."
                ),
                workflow_file=workflow_file,
                evidence="CLAUDE_CODE_SUBPROCESS_ENV_SCRUB: 0 found alongside open trigger config",
            ))
            break  # One finding per workflow is enough

    return findings


# ──────────────────────────────────────────────────────────────────────────────
# Rule CAA-005
# ──────────────────────────────────────────────────────────────────────────────

def check_high_value_secrets(workflow: Dict, workflow_file: str) -> List[Finding]:
    """
    CAA-005: High-value cloud/infrastructure secrets present alongside open access.

    ANTHROPIC_API_KEY and GITHUB_TOKEN are expected — but AWS keys, GCP credentials,
    Slack tokens, and other third-party secrets have no business in an open-trigger workflow.
    """
    findings = []
    for entry in _find_claude_action_steps(workflow):
        step = entry["step"]
        job = entry["job"]
        with_block = step.get("with") or {}

        is_open = (
            str(with_block.get("allowed_non_write_users") or "").strip() == "*"
            or str(with_block.get("allowed_bots") or "").strip() == "*"
        )
        if not is_open:
            continue

        env_vars = _collect_env_vars(workflow, job, step)
        env_str = str(env_vars)

        # Exclude the expected/required secrets; flag everything else
        expected = {"ANTHROPIC_API_KEY", "GITHUB_TOKEN"}
        unexpected = [
            s for s in HIGH_VALUE_SECRET_PATTERNS
            if s not in expected and s in env_str
        ]

        if not unexpected:
            continue

        findings.append(Finding(
            rule_id="CAA-005",
            severity=Severity.HIGH,
            title="Non-essential high-value secrets exposed to untrusted trigger",
            description=(
                f"The following secrets are provisioned to this workflow alongside an open "
                f"trigger configuration: {unexpected}. A successful prompt injection attack "
                f"could attempt to access these credentials through Claude's execution context."
            ),
            remediation=(
                "Move cloud/infrastructure credentials to a separate workflow that is not "
                "accessible to untrusted users. The `allowed_non_write_users` and `allowed_bots` "
                "configurations should only be used in workflows with the absolute minimum "
                "secrets required (ideally none beyond ANTHROPIC_API_KEY and a scoped GITHUB_TOKEN)."
            ),
            workflow_file=workflow_file,
            step_id=step.get("id") or step.get("name"),
            evidence=f"Unexpected secrets in env: {unexpected}",
        ))

    return findings


# ──────────────────────────────────────────────────────────────────────────────
# Rule registry — processed in order
# ──────────────────────────────────────────────────────────────────────────────

ALL_RULES = [
    check_allowed_non_write_users,
    check_allowed_bots,
    check_excessive_permissions,
    check_scrub_disabled,
    check_high_value_secrets,
]
