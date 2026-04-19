"""
GitHub API client and repository scanner for claude-action-auditor.

Uses the GitHub REST API directly — no heavy SDK dependencies.
Works unauthenticated (60 req/hr) or with a token (5000 req/hr).
"""

import base64
import logging
import time
from typing import Any, Dict, Generator, List, Optional

import requests
import yaml

from .rules import ALL_RULES, Finding

logger = logging.getLogger(__name__)

GITHUB_API = "https://api.github.com"
CLAUDE_ACTION_IDENTIFIERS = (
    "anthropics/claude-code-action",
    "anthropics/claude-code-base-action",
)


# ──────────────────────────────────────────────────────────────────────────────
# GitHub API client
# ──────────────────────────────────────────────────────────────────────────────

class GitHubClient:
    def __init__(self, token: Optional[str] = None):
        self.session = requests.Session()
        self.session.headers.update({
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "claude-action-auditor/1.0.0 (github.com/dhiaa2/claude-action-auditor)",
        })
        if token:
            self.session.headers["Authorization"] = f"Bearer {token}"

    def _request(self, path: str, params: Optional[Dict] = None) -> Optional[Any]:
        url = f"{GITHUB_API}{path}"
        try:
            resp = self.session.get(url, params=params, timeout=30)

            # Handle rate limiting
            if resp.status_code == 403:
                remaining = int(resp.headers.get("X-RateLimit-Remaining", 1))
                if remaining == 0:
                    reset = int(resp.headers.get("X-RateLimit-Reset", 0))
                    wait = max(1, reset - int(time.time())) + 2
                    logger.warning(f"Rate limited. Sleeping {wait}s (reset at {reset})...")
                    time.sleep(min(wait, 120))
                    return self._request(path, params)

            if resp.status_code == 404:
                return None
            if resp.status_code == 422:
                logger.debug(f"422 Unprocessable on {path}: {resp.text[:200]}")
                return None

            resp.raise_for_status()
            return resp.json()

        except requests.exceptions.Timeout:
            logger.warning(f"Timeout on {path}")
            return None
        except requests.exceptions.RequestException as e:
            logger.error(f"Request failed {path}: {e}")
            return None

    def get(self, path: str, params: Optional[Dict] = None) -> Optional[Any]:
        return self._request(path, params)

    def paginate(self, path: str, params: Optional[Dict] = None) -> Generator[Any, None, None]:
        """Yield all items across paginated results."""
        params = dict(params or {})
        params["per_page"] = 100
        page = 1

        while True:
            params["page"] = page
            result = self._request(path, params)

            if result is None:
                break

            if isinstance(result, list):
                if not result:
                    break
                yield from result
                if len(result) < 100:
                    break

            elif isinstance(result, dict):
                items = result.get("items") or []
                yield from items
                # Code search caps at 1000 total
                total = result.get("total_count", 0)
                fetched = (page - 1) * 100 + len(items)
                if len(items) < 100 or fetched >= min(total, 1000):
                    break

            page += 1

    def get_file_content(self, owner: str, repo: str, path: str) -> Optional[str]:
        """Fetch and decode a file from a repo. Returns UTF-8 string or None."""
        data = self._request(f"/repos/{owner}/{repo}/contents/{path}")
        if not isinstance(data, dict):
            return None
        if data.get("encoding") != "base64":
            return None
        try:
            raw = base64.b64decode(data["content"].replace("\n", ""))
            return raw.decode("utf-8", errors="replace")
        except Exception as e:
            logger.debug(f"Decode failed {path}: {e}")
            return None


# ──────────────────────────────────────────────────────────────────────────────
# Repository scanner
# ──────────────────────────────────────────────────────────────────────────────

class RepoScanner:
    def __init__(self, client: GitHubClient):
        self.client = client

    def _list_workflow_files(self, owner: str, repo: str) -> List[str]:
        """List all YAML files in .github/workflows/."""
        data = self.client.get(f"/repos/{owner}/{repo}/contents/.github/workflows")
        if not isinstance(data, list):
            return []
        return [
            item["path"]
            for item in data
            if isinstance(item, dict)
            and item.get("type") == "file"
            and item.get("name", "").endswith((".yml", ".yaml"))
        ]

    def _scan_workflow_content(self, content: str, path: str) -> List[Finding]:
        """Parse YAML and apply all detection rules."""
        try:
            workflow = yaml.safe_load(content)
        except yaml.YAMLError as e:
            logger.debug(f"YAML parse error in {path}: {e}")
            return []

        if not isinstance(workflow, dict):
            return []

        # Quick pre-filter: skip workflows with no claude-code-action reference
        if not any(ident in content for ident in CLAUDE_ACTION_IDENTIFIERS):
            return []

        findings = []
        for rule_fn in ALL_RULES:
            try:
                findings.extend(rule_fn(workflow, path))
            except Exception as e:
                logger.debug(f"Rule {rule_fn.__name__} raised on {path}: {e}")

        return findings

    def scan_repo(self, owner: str, repo: str) -> Dict:
        """
        Scan all workflow files in a single repository.

        Returns a structured dict with repo metadata and all findings.
        """
        result: Dict = {
            "repo": f"{owner}/{repo}",
            "url": f"https://github.com/{owner}/{repo}",
            "workflows_scanned": 0,
            "uses_claude_action": False,
            "findings": [],
        }

        workflow_paths = self._list_workflow_files(owner, repo)
        result["workflows_scanned"] = len(workflow_paths)

        for wf_path in workflow_paths:
            content = self.client.get_file_content(owner, repo, wf_path)
            if not content:
                continue

            # Track whether this repo uses the action at all
            if any(ident in content for ident in CLAUDE_ACTION_IDENTIFIERS):
                result["uses_claude_action"] = True

            findings = self._scan_workflow_content(content, wf_path)
            for f in findings:
                result["findings"].append({
                    "rule_id": f.rule_id,
                    "severity": f.severity.value,
                    "title": f.title,
                    "description": f.description,
                    "remediation": f.remediation,
                    "workflow_file": f.workflow_file,
                    "step_id": f.step_id,
                    "evidence": f.evidence,
                })

        return result

    def scan_org(self, org: str) -> List[Dict]:
        """Scan all public repos in a GitHub org."""
        repos = list(self.client.paginate(f"/orgs/{org}/repos", {"type": "public"}))
        logger.info(f"Found {len(repos)} public repos in org '{org}'")
        return self._scan_repo_list(repos)

    def scan_user(self, username: str) -> List[Dict]:
        """Scan all public repos for a GitHub user."""
        repos = list(self.client.paginate(f"/users/{username}/repos", {"type": "public"}))
        logger.info(f"Found {len(repos)} public repos for user '{username}'")
        return self._scan_repo_list(repos)

    def _scan_repo_list(self, repos: List[Any]) -> List[Dict]:
        results = []
        for repo_data in repos:
            if not isinstance(repo_data, dict):
                continue
            owner = (repo_data.get("owner") or {}).get("login", "")
            name = repo_data.get("name", "")
            if not owner or not name:
                continue
            logger.info(f"Scanning {owner}/{name}...")
            result = self.scan_repo(owner, name)
            results.append(result)
        return results

    def search_public_repos(self, max_results: int = 100) -> List[Dict]:
        """
        Use GitHub code search to discover ALL public repos using claude-code-action.

        Note: GitHub code search requires authentication for most queries.
        Pass --token to use this mode reliably.
        """
        query = "anthropics/claude-code-action path:.github/workflows"
        logger.info("Searching GitHub code for claude-code-action deployments...")

        seen: set = set()
        results = []

        for item in self.client.paginate("/search/code", {"q": query}):
            if not isinstance(item, dict):
                continue
            if len(results) >= max_results:
                break

            repo_data = item.get("repository") or {}
            owner = (repo_data.get("owner") or {}).get("login", "")
            name = repo_data.get("name", "")

            if not owner or not name:
                continue
            key = (owner, name)
            if key in seen:
                continue
            seen.add(key)

            logger.info(f"Scanning {owner}/{name}...")
            result = self.scan_repo(owner, name)
            results.append(result)

        if not results:
            logger.warning(
                "Code search returned no results. "
                "This endpoint requires authentication — use --token."
            )

        return results
