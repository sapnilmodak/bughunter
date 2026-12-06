"""
GitHub Integration - Create and manage GitHub issues from findings

Supports creating GitHub issues, linking to repository, and auto-closing on fix verification.
"""

import asyncio
from typing import Optional, Dict, Any, List
from datetime import datetime

from siorf.utils.logger import Logger


class GitHubIntegration:
    """
    GitHub integration for creating issues from findings.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize GitHub integration.
        
        Args:
            config: Configuration dictionary with:
                - github_token: GitHub personal access token
                - github_owner: Repository owner
                - github_repo: Repository name
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        self.github_token = self.config.get("github_token")
        self.github_owner = self.config.get("github_owner")
        self.github_repo = self.config.get("github_repo")
        
        self.enabled = bool(self.github_token and self.github_owner and self.github_repo)
        
        if not self.enabled:
            self.logger.warning("GitHub integration disabled - configuration not set")
        
        # Try to import PyGithub
        try:
            from github import Github
            self.github = Github(self.github_token)
            self.repo = self.github.get_repo(f"{self.github_owner}/{self.github_repo}") if self.enabled else None
        except ImportError:
            self.logger.warning("PyGithub not installed. Install with: pip install PyGithub")
            self.github = None
            self.repo = None
        except Exception as e:
            self.logger.error(f"Failed to initialize GitHub integration: {e}")
            self.github = None
            self.repo = None
    
    async def create_issue_from_finding(
        self,
        finding: Dict[str, Any],
        finding_id: str,
        scan_id: str,
        labels: Optional[List[str]] = None
    ) -> Optional[Dict[str, Any]]:
        """
        Create a GitHub issue from a finding.
        
        Args:
            finding: Finding dictionary
            finding_id: Finding ID
            scan_id: Scan ID
            labels: Optional issue labels
            
        Returns:
            Created issue information or None
        """
        if not self.enabled or not self.repo:
            self.logger.warning("GitHub integration not enabled")
            return None
        
        try:
            # Build issue title
            title = f"[SIORF] {finding.get('vulnerability', finding.get('type', 'Vulnerability'))} on {finding.get('endpoint', 'Unknown endpoint')}"
            
            # Build issue body
            body = self._build_issue_body(finding, finding_id, scan_id)
            
            # Create issue
            issue = self.repo.create_issue(
                title=title,
                body=body,
                labels=labels or ["security", "vulnerability", finding.get("severity", "medium").lower()]
            )
            
            self.logger.info(f"Created GitHub issue #{issue.number} for finding {finding_id}")
            
            return {
                "issue_number": issue.number,
                "issue_url": issue.html_url,
                "finding_id": finding_id,
                "scan_id": scan_id
            }
            
        except Exception as e:
            self.logger.error(f"Failed to create GitHub issue: {e}", exc_info=True)
            return None
    
    async def get_file_content(self, file_path: str, ref: Optional[str] = None) -> Optional[str]:
        """Fetch a file's current text content from the repo at `ref` (the
        repo's default branch if omitted). Returns None if disabled, the
        file doesn't exist, or it isn't decodable as text (e.g. binary)."""
        if not self.enabled or not self.repo:
            return None
        try:
            return await asyncio.to_thread(self._get_file_content_sync, file_path, ref)
        except Exception as e:
            self.logger.error(f"Failed to fetch {file_path}: {e}")
            return None

    def _get_file_content_sync(self, file_path: str, ref: Optional[str]) -> Optional[str]:
        content_file = self.repo.get_contents(file_path, ref=ref) if ref else self.repo.get_contents(file_path)
        return content_file.decoded_content.decode("utf-8", errors="replace")

    async def create_fix_pull_request(
        self,
        file_path: str,
        fixed_content: str,
        finding: Dict[str, Any],
        finding_id: str,
        explanation: str = "",
        base_branch: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Opens a pull request proposing an LLM-generated fix for `file_path`:
        creates a new branch off `base_branch` (the repo's default branch
        if omitted), commits the fixed content to that one file, and opens
        a PR back to `base_branch`. The PR is always left open for human
        review - this method never merges anything, and the PR body always
        leads with an explicit "AI-generated, review required" notice.
        """
        if not self.enabled or not self.repo:
            self.logger.warning("GitHub integration not enabled")
            return None
        try:
            return await asyncio.to_thread(
                self._create_fix_pull_request_sync,
                file_path, fixed_content, finding, finding_id, explanation, base_branch,
            )
        except Exception as e:
            self.logger.error(f"Failed to create fix pull request: {e}", exc_info=True)
            return None

    def _create_fix_pull_request_sync(
        self,
        file_path: str,
        fixed_content: str,
        finding: Dict[str, Any],
        finding_id: str,
        explanation: str,
        base_branch: Optional[str],
    ) -> Optional[Dict[str, Any]]:
        base = base_branch or self.repo.default_branch
        base_ref = self.repo.get_branch(base)

        branch_name = f"siorf-fix/{finding_id}"[:250]
        try:
            self.repo.create_git_ref(ref=f"refs/heads/{branch_name}", sha=base_ref.commit.sha)
        except Exception as e:
            # A prior attempt for the same finding may have already created this branch -
            # reuse it rather than failing, so a retried request is idempotent.
            if "Reference already exists" not in str(e):
                raise

        existing_file = self.repo.get_contents(file_path, ref=branch_name)
        vulnerability_label = finding.get("vulnerability") or finding.get("rule_id") or "vulnerability"
        commit_message = f"[SIORF] Fix {vulnerability_label} in {file_path}"
        self.repo.update_file(
            path=file_path,
            message=commit_message,
            content=fixed_content,
            sha=existing_file.sha,
            branch=branch_name,
        )

        pr = self.repo.create_pull(
            title=f"[SIORF] Fix: {vulnerability_label} in {file_path}",
            body=self._build_fix_pr_body(finding, finding_id, explanation),
            head=branch_name,
            base=base,
        )

        self.logger.info(f"Created GitHub PR #{pr.number} for finding {finding_id}")
        return {
            "pr_number": pr.number,
            "pr_url": pr.html_url,
            "branch": branch_name,
            "finding_id": finding_id,
        }

    def _build_fix_pr_body(self, finding: Dict[str, Any], finding_id: str, explanation: str) -> str:
        return f"""## ⚠️ AI-generated fix — review required before merge

This pull request was generated automatically by ANAVESHAK's GenAI auto-remediation and has
**not** been verified for correctness. Review the diff carefully, run your test suite, and
confirm the fix is appropriate before merging.

## Finding

**Vulnerability:** {finding.get('vulnerability') or finding.get('rule_id') or 'Unknown'}
**Severity:** {str(finding.get('severity', 'medium')).upper()}
**CWE:** {finding.get('cwe', 'N/A')}
**Line:** {finding.get('line', 'N/A')}

{finding.get('description', '')}

## What changed

{explanation or 'No explanation was provided by the model.'}

## SIORF Information

- **Finding ID:** {finding_id}
""".strip()

    async def close_issue(
        self,
        issue_number: int,
        comment: Optional[str] = None
    ) -> bool:
        """
        Close a GitHub issue.
        
        Args:
            issue_number: Issue number
            comment: Optional closing comment
            
        Returns:
            True if closed successfully
        """
        if not self.enabled or not self.repo:
            return False
        
        try:
            issue = self.repo.get_issue(issue_number)
            
            if comment:
                issue.create_comment(comment)
            
            issue.edit(state="closed")
            
            self.logger.info(f"Closed GitHub issue #{issue_number}")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to close GitHub issue: {e}", exc_info=True)
            return False
    
    async def link_finding_to_issue(
        self,
        finding_id: str,
        issue_number: int
    ) -> bool:
        """
        Link finding to GitHub issue (store in database).
        
        Args:
            finding_id: Finding ID
            issue_number: GitHub issue number
            
        Returns:
            True if linked successfully
        """
        try:
            from siorf.storage.database_factory import create_database
            import time
            
            db = create_database()
            
            # Store link in database
            await db.execute(
                """
                INSERT OR REPLACE INTO finding_metadata (finding_id, key, value, updated_at)
                VALUES (?, ?, ?, ?)
                """,
                (finding_id, "github_issue", str(issue_number), time.time())
            )
            
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to link finding to issue: {e}")
            return False
    
    async def bulk_create_issues(
        self,
        findings: List[Dict[str, Any]],
        finding_ids: List[str],
        scan_id: str
    ) -> List[Dict[str, Any]]:
        """
        Create multiple GitHub issues from findings.
        
        Args:
            findings: List of finding dictionaries
            finding_ids: List of finding IDs
            scan_id: Scan ID
            
        Returns:
            List of created issue information
        """
        results = []
        for finding, finding_id in zip(findings, finding_ids):
            issue = await self.create_issue_from_finding(finding, finding_id, scan_id)
            if issue:
                results.append(issue)
                await self.link_finding_to_issue(finding_id, issue["issue_number"])
        return results
    
    def _build_issue_body(
        self,
        finding: Dict[str, Any],
        finding_id: str,
        scan_id: str
    ) -> str:
        """
        Build GitHub issue body from finding.
        
        Args:
            finding: Finding dictionary
            finding_id: Finding ID
            scan_id: Scan ID
            
        Returns:
            Formatted issue body
        """
        body = f"""## Vulnerability Details

**Vulnerability Type:** {finding.get('vulnerability', finding.get('type', 'Unknown'))}
**Severity:** {finding.get('severity', 'medium').upper()}
**Confidence:** {finding.get('confidence', 0.0):.2%}

## Affected Endpoint

```
{finding.get('endpoint', 'Unknown')}
Method: {finding.get('method', 'GET')}
Parameter: {finding.get('parameter', 'N/A')}
```

## Payload

```
{finding.get('payload', 'N/A')}
```

## Evidence

```json
{finding.get('evidence', {})}
```

## SIORF Information

- **Finding ID:** {finding_id}
- **Scan ID:** {scan_id}
- **Detected At:** {datetime.fromtimestamp(finding.get('timestamp', 0)).isoformat() if finding.get('timestamp') else 'Unknown'}

## Remediation

Please review and remediate this vulnerability.
"""
        return body.strip()

