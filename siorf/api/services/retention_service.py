"""
Retention Service - Data retention policy enforcement

Handles automatic deletion of old scans based on retention policies.
"""

import time
from typing import Optional, List, Dict, Any
from datetime import datetime, timedelta

from siorf.utils.logger import Logger
from siorf.storage.database_factory import create_database
from siorf.api.services.scan_service import ScanService
from siorf.api.services.archive_service import ArchiveService


class RetentionService:
    """
    Service for managing data retention policies.
    """

    def __init__(self, scan_service: Optional[ScanService] = None, archive_service: Optional[ArchiveService] = None):
        """
        Initialize retention service.

        Args:
            scan_service: Optional scan service instance
            archive_service: Optional archive service instance, used when a policy
                sets archive_before_delete
        """
        self.scan_service = scan_service
        self.archive_service = archive_service
        self.logger = Logger.get_logger(__name__)
    
    async def create_policy(
        self,
        name: str,
        retention_days: int,
        scan_type: Optional[str] = None,
        archive_before_delete: bool = False
    ) -> Dict[str, Any]:
        """
        Create a retention policy.
        
        Args:
            name: Policy name
            retention_days: Number of days to retain
            scan_type: Optional scan type filter
            archive_before_delete: Whether to archive before deleting
            
        Returns:
            Created policy
        """
        db = create_database()
        policy_id = f"policy_{int(time.time())}"
        
        await db.execute(
            """
            INSERT INTO retention_policies (
                policy_id, name, retention_days, scan_type, archive_before_delete, active, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                policy_id,
                name,
                retention_days,
                scan_type,
                archive_before_delete,
                True,
                time.time(),
                time.time()
            )
        )
        
        return {
            "policy_id": policy_id,
            "name": name,
            "retention_days": retention_days,
            "scan_type": scan_type,
            "archive_before_delete": archive_before_delete,
            "active": True
        }
    
    async def list_policies(self) -> List[Dict[str, Any]]:
        """
        List all retention policies.
        
        Returns:
            List of policies
        """
        db = create_database()
        
        policies = await db.fetchall(
            "SELECT * FROM retention_policies ORDER BY created_at DESC"
        )
        
        result = []
        for policy in policies:
            result.append({
                "policy_id": policy.get("policy_id"),
                "name": policy.get("name"),
                "retention_days": policy.get("retention_days"),
                "scan_type": policy.get("scan_type"),
                "archive_before_delete": bool(policy.get("archive_before_delete", False)),
                "active": bool(policy.get("active", True)),
                "created_at": policy.get("created_at", 0),
                "updated_at": policy.get("updated_at", 0)
            })
        
        return result
    
    async def execute_policies(self, requesting_user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Execute all active retention policies: for every scan past its cutoff,
        archive it (if the policy asks for that) and then actually delete the
        scan record. Counts only reflect operations that really completed.

        Returns:
            Execution results
        """
        if not self.scan_service:
            raise RuntimeError("Scan service not available; cannot execute retention policies")

        db = create_database()
        current_time = time.time()

        # Get active policies
        policies = await db.fetchall(
            "SELECT * FROM retention_policies WHERE active = ?",
            (True,)
        )

        results = {
            "policies_executed": 0,
            "scans_deleted": 0,
            "scans_archived": 0,
            "errors": []
        }

        for policy in policies:
            try:
                retention_days = policy.get("retention_days")
                scan_type = policy.get("scan_type")
                archive_before_delete = bool(policy.get("archive_before_delete", False))

                # Calculate cutoff time
                cutoff_time = current_time - (retention_days * 24 * 60 * 60)

                # Get scans to process
                all_scans, _ = await self.scan_service.list_scans(
                    limit=10000, offset=0, requesting_user=requesting_user
                )

                # Filter by age and type
                scans_to_process = []
                for scan in all_scans:
                    if scan.created_at < cutoff_time:
                        if not scan_type or scan.config.get("type") == scan_type:
                            scans_to_process.append(scan)

                # Process scans
                for scan in scans_to_process:
                    try:
                        if archive_before_delete:
                            if not self.archive_service:
                                raise RuntimeError("archive_before_delete is set but no archive service is available")
                            await self.archive_service.archive_scan(scan.job_id, requesting_user=requesting_user)
                            results["scans_archived"] += 1

                        deleted = await self.scan_service.delete_scan(scan.job_id, requesting_user=requesting_user)
                        if deleted:
                            results["scans_deleted"] += 1
                        else:
                            results["errors"].append(f"Scan {scan.job_id} could not be deleted (not found or not visible)")
                    except Exception as e:
                        results["errors"].append(f"Error processing scan {scan.job_id}: {str(e)}")

                results["policies_executed"] += 1

            except Exception as e:
                results["errors"].append(f"Error executing policy {policy.get('policy_id')}: {str(e)}")
                self.logger.error(f"Failed to execute retention policy: {e}", exc_info=True)

        return results


def get_retention_service() -> RetentionService:
    """
    FastAPI dependency to get retention service instance.

    Returns:
        RetentionService instance
    """
    # Get global scan_service from retention router
    from siorf.api.routers.retention import scan_service
    from siorf.api.services.archive_service import get_archive_service
    return RetentionService(scan_service, get_archive_service())

