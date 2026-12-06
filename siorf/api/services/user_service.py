"""
User Service - Business logic for user management.

Handles user operations with proper business logic and validation.
"""

from typing import Optional, List, Dict, Union
from fastapi import HTTPException, Depends

from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase
from siorf.utils.logger import Logger
from siorf.api.dependencies import get_database
from siorf.api.models import UserCreate, UserUpdate, UserResponse


class UserService:
    """
    Service layer for user management.
    
    Handles business logic, validation, and database operations.
    """
    
    def __init__(self, db: Union[Database, PostgreSQLDatabase]):
        """
        Initialize user service.
        
        Args:
            db: Database instance
        """
        self.db = db
        self.logger = Logger.get_logger(__name__)
    
    async def list_users(self) -> List[UserResponse]:
        """
        List all users.
        
        Returns:
            List of user responses
        """
        try:
            users = await self.db.list_users()
            return [UserResponse(**user) for user in users]
        except Exception as e:
            self.logger.error(f"Failed to list users: {e}", exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to list users")
    
    async def get_user(self, user_id: str) -> UserResponse:
        """
        Get user by ID.
        
        Args:
            user_id: User identifier
            
        Returns:
            User response
            
        Raises:
            HTTPException: If user not found
        """
        user = await self.db.get_user(user_id)
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        return UserResponse(**user)
    
    async def create_user(
        self,
        user_data: UserCreate,
        actor: str = "system"
    ) -> UserResponse:
        """
        Create a new user.
        
        Args:
            user_data: User creation data
            actor: Actor performing the action (for audit)
            
        Returns:
            Created user response
            
        Raises:
            HTTPException: If user already exists
        """
        # Check if user already exists
        existing = await self.db.get_user(user_data.user_id)
        if existing:
            raise HTTPException(status_code=409, detail="User already exists")
        
        # Convert to dict and add timestamps
        import time
        user_dict = user_data.dict()
        user_dict["created_at"] = time.time()
        user_dict["updated_at"] = time.time()
        
        # Use transaction for atomic operation
        async with self.db.transaction():
            await self.db.upsert_user(user_dict)
            await self.db.add_audit(actor, "users.create", {"user_id": user_data.user_id})
        
        return UserResponse(**user_dict)
    
    async def update_user(
        self,
        user_id: str,
        user_data: UserUpdate,
        actor: str = "system"
    ) -> UserResponse:
        """
        Update an existing user.
        
        Args:
            user_id: User identifier
            user_data: User update data
            actor: Actor performing the action (for audit)
            
        Returns:
            Updated user response
            
        Raises:
            HTTPException: If user not found
        """
        # Get existing user
        existing = await self.db.get_user(user_id)
        if not existing:
            raise HTTPException(status_code=404, detail="User not found")
        
        # Merge updates
        import time
        updated = {
            **existing,
            **{k: v for k, v in user_data.dict().items() if v is not None},
            "user_id": user_id,
            "updated_at": time.time()
        }
        
        role_changed = updated.get("role") != existing.get("role")
        deactivated = bool(existing.get("active", True)) and not updated.get("active", True)

        # Use transaction for atomic operation
        async with self.db.transaction():
            await self.db.upsert_user(updated)
            await self.db.add_audit(actor, "users.update", {"user_id": user_id})
            if role_changed:
                await self.db.add_audit(actor, "users.role_changed", {
                    "user_id": user_id, "old_role": existing.get("role"), "new_role": updated.get("role"),
                })
            if deactivated:
                await self.db.add_audit(actor, "users.deactivated", {"user_id": user_id})

        # Tokens already issued carry the old role / an active account: void them.
        # After the write, so a token issued in between cannot keep the old role.
        if role_changed or deactivated:
            await self._revoke_sessions(actor, user_id, "role changed" if role_changed else "account deactivated")

        return UserResponse(**updated)

    async def _revoke_sessions(self, actor: str, user_id: str, reason: str) -> None:
        """Delete refresh tokens/sessions and record cg_user_revocations, which voids
        access tokens (and API keys) created before now."""
        from siorf.campaigns.governance import Actor
        from siorf.campaigns.service import service_for

        await service_for(self.db).revoke_user_sessions(
            Actor(actor, True, frozenset()), user_id, reason
        )
    
    async def delete_user(
        self,
        user_id: str,
        actor: str = "system"
    ) -> Dict[str, str]:
        """
        Delete a user.
        
        Args:
            user_id: User identifier
            actor: Actor performing the action (for audit)
            
        Returns:
            Success message
            
        Raises:
            HTTPException: If user not found
        """
        # Check if user exists
        existing = await self.db.get_user(user_id)
        if not existing:
            raise HTTPException(status_code=404, detail="User not found")
        
        # Before the delete: revocation needs the user row. A failure here aborts the delete.
        await self._revoke_sessions(actor, user_id, "account deleted")

        # Use transaction for atomic operation
        async with self.db.transaction():
            await self.db.delete_user(user_id)
            await self.db.add_audit(actor, "users.delete", {"user_id": user_id})

        # A later account with the same id must not inherit this second factor.
        from siorf.api.auth.mfa import MfaService
        await MfaService(self.db).remove(user_id)

        return {"message": f"User {user_id} deleted"}


def get_user_service(
    db: Union[Database, PostgreSQLDatabase] = Depends(get_database)
) -> UserService:
    """
    FastAPI dependency to get user service instance.
    
    Args:
        db: Database instance (injected)
        
    Returns:
        UserService instance
    """
    return UserService(db)

