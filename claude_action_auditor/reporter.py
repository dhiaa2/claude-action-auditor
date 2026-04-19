"""
Output formatting for claude-action-auditor scan results.

Supports two modes:
  text  — human-readable, colour-coded terminal report
  json  — machine-readable structured output for CI/CD pipelines
"""

import json
import sys
from typing import Dict, List

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "INFO": 3}

SEVERITY_COLORS = {
    "CRITICAL": "\033[91m",   # bright red
    "HIGH": "\033[93m",       # bright yellow
    "MEDIUM": "\033[94m",     # bright blue
    "INFO": "\033[97m",       # white
}
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"


def _c(text: str, code: str) -> str:
    """Apply ANSI color only when output is a real terminal."""
    if sys.stdout.isatty():
        return f"{code}{text}{RESET}"
    return text


def _sev_label(severity: str) -> str:
    color = SEVERITY_COLORS.get(severity, "")
    return _c(f"[{severity}]", color)


def _worst_severity(findings: List[Dict]) -> str:
    if not findings:
        return "INFO"
    return min(findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], 99))["severity"]


# ──────────────────────────────────────────────────────────────────────────────
# Text report
# ──────────────────────────────────────────────────────────────────────────────

def print_text_report(results: List[Dict], show_clean: bool = False) -> None:
    total_repos = len(results)
    flagged_results = [r for r in results if r["findings"]]
    all_findings = [f for r in results for f in r["findings"]]

    counts: Dict[str, int] = {}
    for f in all_findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    # ── Header ─────────────────────────────────────────────────────────────────
    print()
    print(_c("=" * 70, BOLD))
    print(_c("  claude-action-auditor — Security Scan Report", BOLD))
    print(_c("  github.com/dhiaa2/claude-action-auditor", DIM))
    print(_c("=" * 70, BOLD))
    print(f"  Repos scanned  : {total_repos}")
    print(f"  Repos flagged  : {len(flagged_results)}")
    print(f"  Total findings : {len(all_findings)}")

    for sev in ("CRITICAL", "HIGH", "MEDIUM", "INFO"):
        n = counts.get(sev, 0)
        if n:
            print(f"  {_sev_label(sev):<30} {n}")

    print(_c("=" * 70, BOLD))
    print()

    # ── No findings ────────────────────────────────────────────────────────────
    if not flagged_results:
        print("  No misconfigured claude-code-action deployments detected.\n")
        if show_clean:
            for r in results:
                uses = "uses claude-code-action" if r["uses_claude_action"] else "no claude-code-action"
                print(f"  {_c('✓', chr(27) + '[92m')} {r['repo']}  {_c(f'({uses})', DIM)}")
        return

    # ── Sort: worst severity first ─────────────────────────────────────────────
    flagged_results.sort(
        key=lambda r: SEVERITY_ORDER.get(_worst_severity(r["findings"]), 99)
    )

    for result in flagged_results:
        findings = sorted(
            result["findings"],
            key=lambda f: SEVERITY_ORDER.get(f["severity"], 99),
        )
        worst = _worst_severity(findings)
        color = SEVERITY_COLORS.get(worst, "")

        print(_c("─" * 70, BOLD))
        print(f"  {_sev_label(worst)}  {_c(result['repo'], BOLD)}")
        print(f"  {_c(result['url'], DIM)}")
        print(f"  {len(findings)} finding(s)\n")

        for finding in findings:
            sev = finding["severity"]
            rule = finding["rule_id"]
            print(f"    {_sev_label(sev)} {_c(rule, BOLD)}  {finding['title']}")
            print(f"    {_c('File:', DIM)} {finding['workflow_file']}")
            if finding.get("step_id"):
                print(f"    {_c('Step:', DIM)} {finding['step_id']}")
            if finding.get("evidence"):
                print(f"    {_c('Evidence:', DIM)} {finding['evidence']}")
            print(f"    {_c('Fix:', DIM)} {finding['remediation']}")
            print()

    print(_c("─" * 70, BOLD))
    print()
    print("  Scan complete. Apply remediations above and re-run to verify.\n")


# ──────────────────────────────────────────────────────────────────────────────
# JSON report
# ──────────────────────────────────────────────────────────────────────────────

def print_json_report(results: List[Dict]) -> None:
    all_findings = [f for r in results for f in r["findings"]]

    output = {
        "tool": "claude-action-auditor",
        "version": "1.0.0",
        "summary": {
            "repos_scanned": len(results),
            "repos_flagged": sum(1 for r in results if r["findings"]),
            "total_findings": len(all_findings),
            "by_severity": {
                sev: sum(1 for f in all_findings if f["severity"] == sev)
                for sev in ("CRITICAL", "HIGH", "MEDIUM", "INFO")
            },
        },
        "results": [r for r in results if r["findings"]],
    }

    print(json.dumps(output, indent=2))
