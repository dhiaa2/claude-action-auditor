"""
claude-action-auditor — CLI entry point.

Usage examples:
  claude-action-auditor --org anthropics
  claude-action-auditor --user dhiaa2
  claude-action-auditor --repo myorg/myrepo --token ghp_xxx
  claude-action-auditor --search --token ghp_xxx --output json
"""

import argparse
import logging
import sys

from .scanner import GitHubClient, RepoScanner
from .reporter import print_text_report, print_json_report
from . import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="claude-action-auditor",
        description=(
            "Detect misconfigured Anthropic claude-code-action deployments\n"
            "in public GitHub repositories.\n\n"
            "Scans for: allowed_non_write_users='*', allowed_bots='*',\n"
            "excessive permissions, disabled secret scrubbing, and exposed\n"
            "cloud credentials alongside open trigger configurations."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  # Scan all repos in an org\n"
            "  claude-action-auditor --org my-company --token ghp_xxx\n\n"
            "  # Scan a specific repo\n"
            "  claude-action-auditor --repo owner/repo\n\n"
            "  # Scan multiple repos\n"
            "  claude-action-auditor --repo org/repo1 --repo org/repo2\n\n"
            "  # Search all public GitHub repos using claude-code-action\n"
            "  claude-action-auditor --search --token ghp_xxx\n\n"
            "  # Output as JSON for CI/CD pipelines\n"
            "  claude-action-auditor --repo owner/repo --output json\n"
        ),
    )

    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )

    # ── Target selection (mutually exclusive) ──────────────────────────────────
    target = parser.add_mutually_exclusive_group()
    target.add_argument(
        "--org",
        metavar="ORG",
        help="Scan all public repos in a GitHub organization",
    )
    target.add_argument(
        "--user",
        metavar="USERNAME",
        help="Scan all public repos for a GitHub user",
    )
    target.add_argument(
        "--repo",
        metavar="OWNER/REPO",
        action="append",
        dest="repos",
        help="Scan a specific repo (repeat to scan multiple)",
    )
    target.add_argument(
        "--search",
        action="store_true",
        help=(
            "Search all of GitHub for public claude-code-action deployments. "
            "Requires --token (GitHub code search needs authentication)."
        ),
    )

    # ── Options ────────────────────────────────────────────────────────────────
    parser.add_argument(
        "--token",
        metavar="TOKEN",
        help=(
            "GitHub personal access token. "
            "Increases rate limit from 60 to 5000 requests/hour. "
            "Required for --search and large orgs. "
            "Needs no special scopes for public repo scanning."
        ),
    )
    parser.add_argument(
        "--output",
        choices=["text", "json"],
        default="text",
        help="Output format: human-readable text (default) or JSON for pipelines",
    )
    parser.add_argument(
        "--show-clean",
        action="store_true",
        help="Include repos with no findings in text output",
    )
    parser.add_argument(
        "--max-search-results",
        type=int,
        default=100,
        metavar="N",
        help="Max repos to scan when using --search (default: 100)",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable verbose debug logging to stderr",
    )

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    # ── Logging setup ──────────────────────────────────────────────────────────
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s  %(message)s",
        stream=sys.stderr,
    )

    # ── Validate: must have at least one target ────────────────────────────────
    if not any([args.org, args.user, args.repos, args.search]):
        parser.print_help(sys.stderr)
        print("\nError: specify one of --org, --user, --repo, or --search\n", file=sys.stderr)
        sys.exit(2)

    if args.search and not args.token:
        print(
            "Warning: --search works best with --token. "
            "GitHub code search requires authentication for most queries.\n",
            file=sys.stderr,
        )

    # ── Build client and scanner ───────────────────────────────────────────────
    client = GitHubClient(token=args.token)
    scanner = RepoScanner(client)
    all_results = []

    try:
        if args.org:
            all_results = scanner.scan_org(args.org)

        elif args.user:
            all_results = scanner.scan_user(args.user)

        elif args.repos:
            for repo_spec in args.repos:
                if "/" not in repo_spec:
                    print(
                        f"Error: --repo must be in OWNER/REPO format, got: '{repo_spec}'",
                        file=sys.stderr,
                    )
                    sys.exit(2)
                owner, repo = repo_spec.split("/", 1)
                result = scanner.scan_repo(owner, repo)
                all_results.append(result)

        elif args.search:
            all_results = scanner.search_public_repos(max_results=args.max_search_results)

    except KeyboardInterrupt:
        print("\nScan interrupted by user.", file=sys.stderr)

    # ── Render output ──────────────────────────────────────────────────────────
    if args.output == "json":
        print_json_report(all_results)
    else:
        print_text_report(all_results, show_clean=args.show_clean)

    # ── Exit code: 1 if any CRITICAL finding (useful in CI) ───────────────────
    has_critical = any(
        f["severity"] == "CRITICAL"
        for r in all_results
        for f in r["findings"]
    )
    sys.exit(1 if has_critical else 0)


if __name__ == "__main__":
    main()
