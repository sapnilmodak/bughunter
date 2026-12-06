"""
Slack Integration - Slack webhook notifications

Sends notifications to Slack channels via webhooks.
"""

import json
import asyncio
from typing import Optional, Dict, Any, List
from datetime import datetime

from siorf.utils.logger import Logger
from siorf.utils.safe_http import SafeHTTPClient as HTTPClient  # settings-supplied webhook URL: SSRF-protected


class SlackIntegration:
    """
    Slack integration for sending notifications.
    """
    
    def __init__(self, webhook_url: str, config: Optional[Dict[str, Any]] = None):
        """
        Initialize Slack integration.
        
        Args:
            webhook_url: Slack webhook URL
            config: Optional configuration
        """
        self.webhook_url = webhook_url
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.http_client = HTTPClient(config=self.config.get("http", {}))
        
        # Default channel (can be overridden per message)
        self.default_channel = self.config.get("channel")
        self.username = self.config.get("username", "SIORF")
        self.icon_emoji = self.config.get("icon_emoji", ":shield:")
    
    async def send_message(
        self,
        text: str,
        channel: Optional[str] = None,
        attachments: Optional[List[Dict[str, Any]]] = None,
        thread_ts: Optional[str] = None
    ) -> bool:
        """
        Send message to Slack.
        
        Args:
            text: Message text
            channel: Channel to send to (uses default if not provided)
            attachments: Optional rich attachments
            thread_ts: Optional thread timestamp (for replies)
            
        Returns:
            True if sent successfully
        """
        try:
            payload = {
                "text": text,
                "username": self.username,
                "icon_emoji": self.icon_emoji
            }
            
            if channel:
                payload["channel"] = channel
            elif self.default_channel:
                payload["channel"] = self.default_channel
            
            if attachments:
                payload["attachments"] = attachments
            
            if thread_ts:
                payload["thread_ts"] = thread_ts
            
            # Send to webhook
            response = await self.http_client.post(
                self.webhook_url,
                json=payload,
                headers={"Content-Type": "application/json"}
            )
            
            if response and response.status_code == 200:
                self.logger.info("Slack message sent successfully")
                return True
            else:
                self.logger.warning(f"Slack webhook returned status {response.status_code if response else 'None'}")
                return False
                
        except Exception as e:
            self.logger.error(f"Failed to send Slack message: {e}", exc_info=True)
            return False
    
    async def send_scan_complete(
        self,
        scan_id: str,
        scan_target: str,
        findings_count: int,
        high_severity_count: int,
        channel: Optional[str] = None
    ) -> bool:
        """
        Send scan complete notification to Slack.
        
        Args:
            scan_id: Scan job ID
            scan_target: Scan target URL
            findings_count: Total findings count
            high_severity_count: High severity findings count
            channel: Optional channel override
            
        Returns:
            True if sent successfully
        """
        color = "danger" if high_severity_count > 0 else "good"
        
        attachments = [{
            "color": color,
            "title": "Scan Completed",
            "fields": [
                {
                    "title": "Target",
                    "value": scan_target,
                    "short": True
                },
                {
                    "title": "Scan ID",
                    "value": scan_id,
                    "short": True
                },
                {
                    "title": "Total Findings",
                    "value": str(findings_count),
                    "short": True
                },
                {
                    "title": "High Severity",
                    "value": str(high_severity_count),
                    "short": True
                }
            ],
            "footer": "SIORF Security Scanner",
            "ts": int(datetime.now().timestamp())
        }]
        
        text = f"Scan completed: {scan_target}"
        if high_severity_count > 0:
            text += f" - {high_severity_count} high severity findings!"
        
        return await self.send_message(text, channel=channel, attachments=attachments)
    
    async def send_high_severity_finding(
        self,
        finding_id: str,
        vulnerability: str,
        endpoint: str,
        severity: str,
        channel: Optional[str] = None
    ) -> bool:
        """
        Send high severity finding notification to Slack.
        
        Args:
            finding_id: Finding ID
            vulnerability: Vulnerability type
            endpoint: Vulnerable endpoint
            severity: Finding severity
            channel: Optional channel override
            
        Returns:
            True if sent successfully
        """
        attachments = [{
            "color": "danger",
            "title": f"High Severity Finding: {vulnerability}",
            "fields": [
                {
                    "title": "Endpoint",
                    "value": endpoint,
                    "short": False
                },
                {
                    "title": "Severity",
                    "value": severity.upper(),
                    "short": True
                },
                {
                    "title": "Finding ID",
                    "value": finding_id,
                    "short": True
                }
            ],
            "footer": "SIORF Security Scanner",
            "ts": int(datetime.now().timestamp())
        }]
        
        text = f"🚨 High severity finding: {vulnerability} on {endpoint}"
        
        return await self.send_message(text, channel=channel, attachments=attachments)
    
    async def send_scan_failed(
        self,
        scan_id: str,
        scan_target: str,
        error: str,
        channel: Optional[str] = None
    ) -> bool:
        """
        Send scan failure notification to Slack.
        
        Args:
            scan_id: Scan job ID
            scan_target: Scan target URL
            error: Error message
            channel: Optional channel override
            
        Returns:
            True if sent successfully
        """
        attachments = [{
            "color": "warning",
            "title": "Scan Failed",
            "fields": [
                {
                    "title": "Target",
                    "value": scan_target,
                    "short": True
                },
                {
                    "title": "Scan ID",
                    "value": scan_id,
                    "short": True
                },
                {
                    "title": "Error",
                    "value": error[:500],  # Limit error length
                    "short": False
                }
            ],
            "footer": "SIORF Security Scanner",
            "ts": int(datetime.now().timestamp())
        }]
        
        text = f"Scan failed: {scan_target}"
        
        return await self.send_message(text, channel=channel, attachments=attachments)
    
    async def send_custom_message(
        self,
        message: str,
        title: Optional[str] = None,
        color: str = "good",
        fields: Optional[List[Dict[str, str]]] = None,
        channel: Optional[str] = None
    ) -> bool:
        """
        Send custom formatted message to Slack.
        
        Args:
            message: Message text
            title: Optional attachment title
            color: Attachment color (good, warning, danger)
            fields: Optional attachment fields
            channel: Optional channel override
            
        Returns:
            True if sent successfully
        """
        attachments = None
        
        if title or fields:
            attachments = [{
                "color": color,
                "title": title,
                "text": message,
                "fields": fields or [],
                "footer": "SIORF Security Scanner",
                "ts": int(datetime.now().timestamp())
            }]
        
        return await self.send_message(message, channel=channel, attachments=attachments)

