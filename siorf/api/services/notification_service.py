"""
Notification Service - Email and notification management

Handles email notifications, notification preferences, and notification history.
"""

import os
import asyncio
from typing import Optional, List, Dict, Any, Union
from fastapi import Depends
from datetime import datetime
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

from siorf.utils.logger import Logger
from siorf.api.dependencies import get_database
from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase


class NotificationService:
    """
    Service for sending notifications (email, etc.) and managing notification preferences.
    """
    
    def __init__(self, db: Union[Database, PostgreSQLDatabase]):
        """
        Initialize notification service.
        
        Args:
            db: Database instance
        """
        self.db = db
        self.logger = Logger.get_logger(__name__)
        
        # SMTP configuration from environment
        self.smtp_host = os.getenv("SMTP_HOST")
        self.smtp_port = int(os.getenv("SMTP_PORT", "587"))
        self.smtp_user = os.getenv("SMTP_USER")
        self.smtp_password = os.getenv("SMTP_PASSWORD")
        self.smtp_from = os.getenv("SMTP_FROM", self.smtp_user)
        self.smtp_use_tls = os.getenv("SMTP_USE_TLS", "true").lower() == "true"
        
        self.email_enabled = bool(self.smtp_host and self.smtp_user and self.smtp_password)
        
        if not self.email_enabled:
            self.logger.warning("Email notifications disabled - SMTP configuration not set")
    
    async def send_email(
        self,
        to: str | List[str],
        subject: str,
        body: str,
        html_body: Optional[str] = None,
        retry_count: int = 3
    ) -> bool:
        """
        Send email notification.
        
        Args:
            to: Recipient email(s)
            subject: Email subject
            body: Plain text body
            html_body: Optional HTML body
            retry_count: Number of retry attempts
            
        Returns:
            True if sent successfully
        """
        if not self.email_enabled:
            self.logger.warning("Email sending attempted but SMTP not configured")
            return False
        
        try:
            import aiosmtplib
            
            # Create message
            msg = MIMEMultipart('alternative')
            msg['From'] = self.smtp_from
            msg['To'] = to if isinstance(to, str) else ', '.join(to)
            msg['Subject'] = subject
            
            # Add plain text part
            msg.attach(MIMEText(body, 'plain'))
            
            # Add HTML part if provided
            if html_body:
                msg.attach(MIMEText(html_body, 'html'))
            
            # Send email with retry
            for attempt in range(retry_count):
                try:
                    # Port 465 speaks TLS from the first byte; elsewhere (587) the
                    # connection starts in clear text and is upgraded with STARTTLS,
                    # which is then required before the password is sent.
                    implicit_tls = self.smtp_use_tls and self.smtp_port == 465
                    await aiosmtplib.send(
                        msg,
                        hostname=self.smtp_host,
                        port=self.smtp_port,
                        username=self.smtp_user,
                        password=self.smtp_password,
                        use_tls=implicit_tls,
                        start_tls=self.smtp_use_tls and not implicit_tls,
                    )
                    self.logger.info(f"Email sent successfully to {to}")
                    return True
                except Exception as e:
                    if attempt < retry_count - 1:
                        await asyncio.sleep(2 ** attempt)  # Exponential backoff
                        continue
                    raise
            
            return False
            
        except ImportError:
            self.logger.error("aiosmtplib not installed. Install with: pip install aiosmtplib")
            return False
        except Exception as e:
            self.logger.error(f"Failed to send email: {e}", exc_info=True)
            return False
    
    async def send_scan_complete_notification(
        self,
        user_id: str,
        scan_id: str,
        scan_target: str,
        findings_count: int,
        high_severity_count: int
    ) -> bool:
        """
        Send notification when scan completes.
        
        Args:
            user_id: User ID to notify
            scan_id: Scan job ID
            scan_target: Scan target URL
            findings_count: Total findings count
            high_severity_count: High severity findings count
            
        Returns:
            True if notification sent
        """
        # Check user preferences
        prefs = await self.get_user_preferences(user_id)
        if not prefs.get("scan_complete", True):
            return False
        
        # Get user email
        user = await self.db.get_user(user_id)
        if not user or not user.get("email"):
            return False
        
        email = user.get("email")
        
        # Generate email content
        subject = f"SIORF: Scan Complete - {scan_target}"
        
        body = f"""
Scan completed successfully.

Target: {scan_target}
Scan ID: {scan_id}
Total Findings: {findings_count}
High Severity: {high_severity_count}

View scan details: /api/v1/scans/{scan_id}
"""
        
        html_body = f"""
<html>
<body>
    <h2>Scan Completed</h2>
    <p><strong>Target:</strong> {scan_target}</p>
    <p><strong>Scan ID:</strong> {scan_id}</p>
    <p><strong>Total Findings:</strong> {findings_count}</p>
    <p><strong>High Severity:</strong> <span style="color: red;">{high_severity_count}</span></p>
    <p><a href="/api/v1/scans/{scan_id}">View Scan Details</a></p>
</body>
</html>
"""
        
        success = await self.send_email(email, subject, body, html_body)
        
        # Log notification
        if success:
            await self.log_notification(
                user_id=user_id,
                type="scan_complete",
                title=subject,
                message=f"Scan {scan_id} completed with {findings_count} findings",
                metadata={"scan_id": scan_id, "findings_count": findings_count}
            )
        
        return success
    
    async def send_high_severity_notification(
        self,
        user_id: str,
        finding_id: str,
        vulnerability: str,
        endpoint: str,
        severity: str
    ) -> bool:
        """
        Send notification for high severity finding.
        
        Args:
            user_id: User ID to notify
            finding_id: Finding ID
            vulnerability: Vulnerability type
            endpoint: Vulnerable endpoint
            severity: Finding severity
            
        Returns:
            True if notification sent
        """
        # Check user preferences
        prefs = await self.get_user_preferences(user_id)
        if not prefs.get("high_severity", True):
            return False
        
        # Get user email
        user = await self.db.get_user(user_id)
        if not user or not user.get("email"):
            return False
        
        email = user.get("email")
        
        subject = f"SIORF: High Severity Finding - {vulnerability}"
        
        body = f"""
High severity vulnerability detected!

Vulnerability: {vulnerability}
Endpoint: {endpoint}
Severity: {severity}
Finding ID: {finding_id}

Please review this finding immediately.
"""
        
        html_body = f"""
<html>
<body>
    <h2 style="color: red;">High Severity Finding Detected</h2>
    <p><strong>Vulnerability:</strong> {vulnerability}</p>
    <p><strong>Endpoint:</strong> {endpoint}</p>
    <p><strong>Severity:</strong> <span style="color: red;">{severity}</span></p>
    <p><strong>Finding ID:</strong> {finding_id}</p>
    <p>Please review this finding immediately.</p>
</body>
</html>
"""
        
        success = await self.send_email(email, subject, body, html_body)
        
        # Log notification
        if success:
            await self.log_notification(
                user_id=user_id,
                type="high_severity",
                title=subject,
                message=f"High severity finding: {vulnerability} on {endpoint}",
                metadata={"finding_id": finding_id, "vulnerability": vulnerability}
            )
        
        return success
    
    async def get_user_preferences(self, user_id: str) -> Dict[str, Any]:
        """
        Get user notification preferences.
        
        Args:
            user_id: User ID
            
        Returns:
            Notification preferences dictionary
        """
        try:
            prefs = await self.db.fetchone(
                "SELECT preferences FROM notification_preferences WHERE user_id = ?",
                (user_id,)
            )
            
            if prefs:
                stored = prefs.get("preferences") or {}
                if isinstance(stored, str):
                    import json
                    stored = json.loads(stored)
                return stored
            
            # Return defaults
            return {
                "scan_complete": True,
                "high_severity": True,
                "scan_failed": True,
                "email_enabled": True
            }
        except Exception as e:
            self.logger.error(f"Failed to get user preferences: {e}")
            return {
                "scan_complete": True,
                "high_severity": True,
                "scan_failed": True,
                "email_enabled": True
            }
    
    async def update_user_preferences(
        self,
        user_id: str,
        preferences: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Update user notification preferences.
        
        Args:
            user_id: User ID
            preferences: Preferences dictionary
            
        Returns:
            Updated preferences
        """
        try:
            import time
            import json
            
            prefs_json = json.dumps(preferences)
            
            await self.db.execute(
                """
                INSERT INTO notification_preferences (user_id, preferences, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    preferences = ?,
                    updated_at = ?
                """,
                (user_id, prefs_json, time.time(), prefs_json, time.time())
            )
            
            return preferences
        except Exception as e:
            self.logger.error(f"Failed to update preferences: {e}")
            raise
    
    async def log_notification(
        self,
        user_id: str,
        type: str,
        title: str,
        message: str,
        metadata: Optional[Dict[str, Any]] = None
    ) -> str:
        """
        Log notification to database.
        
        Args:
            user_id: User ID
            type: Notification type
            title: Notification title
            message: Notification message
            metadata: Optional metadata
            
        Returns:
            Notification ID
        """
        try:
            import time
            import json
            import uuid
            
            notification_id = f"notif_{int(time.time())}_{user_id}_{uuid.uuid4().hex[:8]}"   # two in one second must not collide
            
            await self.db.execute(
                """
                INSERT INTO notifications (notification_id, user_id, type, title, message, metadata, created_at, read)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    notification_id,
                    user_id,
                    type,
                    title,
                    message,
                    json.dumps(metadata or {}),
                    time.time(),
                    False
                )
            )
            
            return notification_id
        except Exception as e:
            self.logger.error(f"Failed to log notification: {e}")
            return ""
    
    async def list_notifications(
        self,
        user_id: str,
        limit: int = 50,
        offset: int = 0,
        unread_only: bool = False
    ) -> List[Dict[str, Any]]:
        """
        List notifications for user.
        
        Args:
            user_id: User ID
            limit: Maximum results
            offset: Offset for pagination
            unread_only: Only return unread notifications
            
        Returns:
            List of notifications
        """
        try:
            import json
            
            query = "SELECT * FROM notifications WHERE user_id = ?"
            params = [user_id]
            
            if unread_only:
                query += " AND read = ?"
                params.append(False)
            
            query += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
            params.extend([limit, offset])
            
            notifications = await self.db.fetchall(query, tuple(params))
            
            result = []
            for notif in notifications:
                result.append({
                    "notification_id": notif.get("notification_id"),
                    "type": notif.get("type"),
                    "title": notif.get("title"),
                    "message": notif.get("message"),
                    "metadata": json.loads(notif.get("metadata", "{}")),
                    "created_at": notif.get("created_at"),
                    "read": bool(notif.get("read", False))
                })
            
            return result
        except Exception as e:
            self.logger.error(f"Failed to list notifications: {e}")
            raise
    
    async def mark_as_read(
        self,
        user_id: str,
        notification_id: str
    ) -> bool:
        """
        Mark notification as read.
        
        Args:
            user_id: User ID
            notification_id: Notification ID
            
        Returns:
            True if this user has a notification with that id
        """
        try:
            result = await self.db.execute(
                "UPDATE notifications SET read = ? WHERE notification_id = ? AND user_id = ?",
                (True, notification_id, user_id)
            )
            return result.rowcount > 0
        except Exception as e:
            self.logger.error(f"Failed to mark notification as read: {e}")
            raise
    
    async def get_unread_count(self, user_id: str) -> int:
        """
        Get count of unread notifications for user.
        
        Args:
            user_id: User ID
            
        Returns:
            Count of unread notifications
        """
        try:
            result = await self.db.fetchone(
                "SELECT COUNT(*) as count FROM notifications WHERE user_id = ? AND read = ?",
                (user_id, False)
            )
            if result:
                return result.get("count", 0)
            return 0
        except Exception as e:
            self.logger.error(f"Failed to get unread count: {e}")
            raise
    
    async def mark_all_as_read(self, user_id: str) -> bool:

        """
        Mark all notifications as read for user.
        
        Args:
            user_id: User ID
            
        Returns:
            True if updated
        """
        try:
            await self.db.execute(
                "UPDATE notifications SET read = ? WHERE user_id = ?",
                (True, user_id)
            )
            return True
        except Exception as e:
            self.logger.error(f"Failed to mark all as read: {e}")
            return False


def get_notification_service(
    db: Union[Database, PostgreSQLDatabase] = Depends(get_database)
) -> NotificationService:
    """
    FastAPI dependency to get notification service instance.
    
    Args:
        db: Database instance (injected)
        
    Returns:
        NotificationService instance
    """
    return NotificationService(db)

