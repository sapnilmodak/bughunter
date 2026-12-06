"""
Settings Service - Business logic for settings management.

Handles settings operations with proper validation.
"""

from typing import Dict, Union
from fastapi import HTTPException, Depends

from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase
from siorf.utils.logger import Logger
from siorf.api.dependencies import get_database
from siorf.api.models import SettingsResponse, SettingsUpdate


class SettingsService:
    """
    Service layer for settings management.
    
    Handles business logic, validation, and database operations.
    """
    
    def __init__(self, db: Union[Database, PostgreSQLDatabase]):
        """
        Initialize settings service.
        
        Args:
            db: Database instance
        """
        self.db = db
        self.logger = Logger.get_logger(__name__)
    
    async def get_settings(self) -> SettingsResponse:
        """
        Get current settings.
        
        Returns:
            Settings response
        """
        try:
            settings = await self.db.get_settings()
            return SettingsResponse(settings=settings)
        except Exception as e:
            self.logger.error(f"Failed to load settings: {e}", exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to load settings")
    
    async def update_settings(
        self,
        settings_data: SettingsUpdate,
        actor: str = "system"
    ) -> SettingsResponse:
        """
        Update settings.
        
        Args:
            settings_data: Settings update data
            actor: Actor performing the action (for audit)
            
        Returns:
            Updated settings response
        """
        try:
            # Update settings (atomic operation)
            settings = await self.db.update_settings(settings_data.settings)
            
            # Add audit log asynchronously (truly non-blocking fire-and-forget)
            # Create background task to avoid blocking the response
            import asyncio
            async def log_audit():
                try:
                    await self.db.add_audit(
                        actor,
                        "settings.update",
                        {"keys": list(settings.keys())}
                    )
                except asyncio.CancelledError:
                    # Ignore cancellation during shutdown
                    pass
                except Exception as audit_error:
                    # Log but don't fail the request if audit fails
                    self.logger.warning(f"Failed to add audit log: {audit_error}")
            
            # Schedule audit logging as background task (fire-and-forget)
            try:
                asyncio.create_task(log_audit())
            except Exception as e:
                # If task creation fails, log but continue
                self.logger.warning(f"Failed to schedule audit log task: {e}")
            
            return SettingsResponse(settings=settings)
        except Exception as e:
            self.logger.error(f"Failed to update settings: {e}", exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to update settings")


def get_settings_service(
    db: Union[Database, PostgreSQLDatabase] = Depends(get_database)
) -> SettingsService:
    """
    FastAPI dependency to get settings service instance.
    
    Args:
        db: Database instance (injected)
        
    Returns:
        SettingsService instance
    """
    return SettingsService(db)

