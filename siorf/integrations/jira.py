"""
JIRA Integration - Create and manage JIRA tickets from findings

Supports creating JIRA tickets, syncing status updates, and linking findings to tickets.
"""

from typing import Optional, Dict, Any, List
from datetime import datetime

from siorf.utils.logger import Logger
from siorf.utils.safe_http import SafeHTTPClient as HTTPClient  # settings-supplied URL: SSRF-protected, and supports the base_url/auth this module relies on


class JIRAIntegration:
    """
    JIRA integration for creating tickets from findings.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize JIRA integration.
        
        Args:
            config: Configuration dictionary with:
                - jira_url: JIRA instance URL
                - jira_email: JIRA email/username
                - jira_api_token: JIRA API token
                - jira_project_key: JIRA project key
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        self.jira_url = self.config.get("jira_url")
        self.jira_email = self.config.get("jira_email")
        self.jira_api_token = self.config.get("jira_api_token")
        self.jira_project_key = self.config.get("jira_project_key")
        
        self.enabled = bool(self.jira_url and self.jira_email and self.jira_api_token and self.jira_project_key)
        
        if not self.enabled:
            self.logger.warning("JIRA integration disabled - configuration not set")
        
        # HTTP client with JIRA auth
        self.http_client = HTTPClient(config={
            "base_url": self.jira_url,
            "auth": {
                "type": "basic",
                "username": self.jira_email,
                "password": self.jira_api_token
            }
        })
    
    async def create_ticket_from_finding(
        self,
        finding: Dict[str, Any],
        finding_id: str,
        scan_id: str,
        issue_type: str = "Bug"
    ) -> Optional[Dict[str, Any]]:
        """
        Create a JIRA ticket from a finding.
        
        Args:
            finding: Finding dictionary
            issue_type: JIRA issue type (default: Bug)
            
        Returns:
            Created ticket information or None
        """
        if not self.enabled:
            self.logger.warning("JIRA integration not enabled")
            return None
        
        try:
            # Build issue description
            description = self._build_description(finding, finding_id, scan_id)
            
            # Build issue summary
            summary = f"[SIORF] {finding.get('vulnerability', finding.get('type', 'Vulnerability'))} on {finding.get('endpoint', 'Unknown endpoint')}"
            
            # Create issue payload
            issue_payload = {
                "fields": {
                    "project": {"key": self.jira_project_key},
                    "summary": summary,
                    "description": description,
                    "issuetype": {"name": issue_type},
                    "priority": self._map_severity_to_priority(finding.get("severity", "medium"))
                }
            }
            
            # Create issue
            response = await self.http_client.post(
                "/rest/api/3/issue",
                json=issue_payload,
                headers={"Content-Type": "application/json"}
            )
            
            if response and response.status_code == 201:
                issue_data = response.json()
                ticket_key = issue_data.get("key")
                ticket_id = issue_data.get("id")
                
                self.logger.info(f"Created JIRA ticket {ticket_key} for finding {finding_id}")
                
                return {
                    "ticket_key": ticket_key,
                    "ticket_id": ticket_id,
                    "ticket_url": f"{self.jira_url}/browse/{ticket_key}",
                    "finding_id": finding_id
                }
            else:
                self.logger.error(f"Failed to create JIRA ticket: {response.status_code if response else 'No response'}")
                return None
                
        except Exception as e:
            self.logger.error(f"Failed to create JIRA ticket: {e}", exc_info=True)
            return None
    
    async def update_ticket_status(
        self,
        ticket_key: str,
        status: str
    ) -> bool:
        """
        Update JIRA ticket status.
        
        Args:
            ticket_key: JIRA ticket key (e.g., PROJ-123)
            status: New status (e.g., "In Progress", "Done", "Closed")
            
        Returns:
            True if updated successfully
        """
        if not self.enabled:
            return False
        
        try:
            # Get available transitions
            transitions_response = await self.http_client.get(
                f"/rest/api/3/issue/{ticket_key}/transitions"
            )
            
            if not transitions_response or transitions_response.status_code != 200:
                return False
            
            transitions = transitions_response.json().get("transitions", [])
            
            # Find matching transition
            transition_id = None
            for transition in transitions:
                if transition.get("to", {}).get("name", "").lower() == status.lower():
                    transition_id = transition.get("id")
                    break
            
            if not transition_id:
                self.logger.warning(f"Status transition '{status}' not found for ticket {ticket_key}")
                return False
            
            # Perform transition
            transition_payload = {
                "transition": {"id": transition_id}
            }
            
            response = await self.http_client.post(
                f"/rest/api/3/issue/{ticket_key}/transitions",
                json=transition_payload,
                headers={"Content-Type": "application/json"}
            )
            
            if response and response.status_code == 204:
                self.logger.info(f"Updated JIRA ticket {ticket_key} status to {status}")
                return True
            else:
                return False
                
        except Exception as e:
            self.logger.error(f"Failed to update JIRA ticket status: {e}", exc_info=True)
            return False
    
    async def link_finding_to_ticket(
        self,
        finding_id: str,
        ticket_key: str,
        link_type: str = "relates to"
    ) -> bool:
        """
        Link finding to JIRA ticket (store in database).
        
        Args:
            finding_id: Finding ID
            ticket_key: JIRA ticket key
            link_type: Link type description
            
        Returns:
            True if linked successfully
        """
        try:
            from siorf.storage.database_factory import create_database
            import time
            
            db = create_database()
            
            # Store link in database (we'll add a jira_links table or use metadata)
            # For now, we'll store in a simple way
            await db.execute(
                """
                INSERT OR REPLACE INTO finding_metadata (finding_id, key, value, updated_at)
                VALUES (?, ?, ?, ?)
                """,
                (finding_id, "jira_ticket", ticket_key, time.time())
            )
            
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to link finding to ticket: {e}")
            return False
    
    async def bulk_create_tickets(
        self,
        findings: List[Dict[str, Any]],
        finding_ids: List[str],
        scan_id: str
    ) -> List[Dict[str, Any]]:
        """
        Create multiple JIRA tickets from findings.
        
        Args:
            findings: List of finding dictionaries
            finding_ids: List of finding IDs
            scan_id: Scan ID
            
        Returns:
            List of created ticket information
        """
        results = []
        for finding, finding_id in zip(findings, finding_ids):
            ticket = await self.create_ticket_from_finding(finding, finding_id, scan_id)
            if ticket:
                results.append(ticket)
                await self.link_finding_to_ticket(finding_id, ticket["ticket_key"])
        return results
    
    def _build_description(
        self,
        finding: Dict[str, Any],
        finding_id: str,
        scan_id: str
    ) -> str:
        """
        Build JIRA issue description from finding.
        
        Args:
            finding: Finding dictionary
            finding_id: Finding ID
            scan_id: Scan ID
            
        Returns:
            Formatted description
        """
        description = f"""
h2. Vulnerability Details

*Vulnerability Type:* {finding.get('vulnerability', finding.get('type', 'Unknown'))}
*Severity:* {finding.get('severity', 'medium').upper()}
*Confidence:* {finding.get('confidence', 0.0):.2%}

h2. Affected Endpoint

{finding.get('endpoint', 'Unknown')}
*Method:* {finding.get('method', 'GET')}
*Parameter:* {finding.get('parameter', 'N/A')}

h2. Payload

{{code}}
{finding.get('payload', 'N/A')}
{{code}}

h2. Evidence

{{code:json}}
{finding.get('evidence', {})}
{{code}}

h2. SIORF Information

*Finding ID:* {finding_id}
*Scan ID:* {scan_id}
*Detected At:* {datetime.fromtimestamp(finding.get('timestamp', 0)).isoformat() if finding.get('timestamp') else 'Unknown'}

h2. Remediation

Please review and remediate this vulnerability.
"""
        return description.strip()
    
    def _map_severity_to_priority(self, severity: str) -> Dict[str, str]:
        """
        Map finding severity to JIRA priority.
        
        Args:
            severity: Finding severity
            
        Returns:
            JIRA priority dictionary
        """
        severity_lower = severity.lower()
        if severity_lower == "high":
            return {"name": "Highest"}
        elif severity_lower == "medium":
            return {"name": "High"}
        elif severity_lower == "low":
            return {"name": "Medium"}
        else:
            return {"name": "Low"}

