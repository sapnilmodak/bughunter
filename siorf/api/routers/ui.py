"""
UI Router - UI preferences and theme management

Provides endpoints for UI customization, themes, and user preferences.
"""

from typing import Optional, List, Dict, Any, Literal
from fastapi import APIRouter, HTTPException, Query, Depends, Body
from pydantic import BaseModel, Field
import time
import json

from siorf.api.dependencies import get_database
from siorf.api.models import ErrorResponse
from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/ui", tags=["ui"])
logger = Logger.get_logger(__name__)

ThemeId = Literal["dark", "light", "auto", "genz", "nextgen", "formal"]


class UIPreferences(BaseModel):
    """UI preferences model"""
    theme: ThemeId = Field("dark", description="Theme: dark, light, auto, genz, nextgen, formal")
    language: str = Field("en", description="Language code")
    timezone: str = Field("UTC", description="Timezone")
    date_format: str = Field("YYYY-MM-DD", description="Date format")
    items_per_page: int = Field(50, description="Default items per page")
    compact_mode: bool = Field(False, description="Compact UI mode")
    sidebar_collapsed: bool = Field(False, description="Sidebar collapsed by default")


# ============================================================================
# UI Preferences
# ============================================================================

@router.get("/preferences")
async def get_ui_preferences(
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get UI preferences for current user."""
    try:
        db = await get_database()
        user_id = current_user.get("user_id", "default")
        
        row = await db.fetchone(
            "SELECT * FROM ui_preferences WHERE user_id = ?",
            (user_id,)
        )
        
        if row:
            return {
                "user_id": user_id,
                "preferences": json.loads(row["preferences"]) if row["preferences"] else {},
                "updated_at": row["updated_at"],
                "saved": True
            }
        else:
            # Return defaults
            return {
                "user_id": user_id,
                "preferences": {
                    "theme": "dark",
                    "language": "en",
                    "timezone": "UTC",
                    "date_format": "YYYY-MM-DD",
                    "items_per_page": 50,
                    "compact_mode": False,
                    "sidebar_collapsed": False
                },
                "updated_at": time.time(),
                # Nothing stored yet: clients must not overwrite local choices with these defaults.
                "saved": False
            }
    except Exception as e:
        logger.error(f"Failed to get UI preferences: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get UI preferences. Please check logs.")


@router.put("/preferences")
async def save_ui_preferences(
    preferences: UIPreferences,
    current_user: Dict = Depends(require_permission(Permission.SCANS_UPDATE))
) -> Dict[str, Any]:
    """Save UI preferences."""
    try:
        db = await get_database()
        user_id = current_user.get("user_id", "default")
        
        prefs_dict = preferences.dict()
        
        await db.execute(
            """
            INSERT INTO ui_preferences (user_id, preferences, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                preferences = excluded.preferences,
                updated_at = excluded.updated_at
            """,
            (user_id, json.dumps(prefs_dict), time.time())
        )
        
        return {
            "status": "success",
            "message": "Preferences saved"
        }
    except Exception as e:
        logger.error(f"Failed to save UI preferences: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to save UI preferences. Please check logs.")


@router.get("/themes")
async def get_available_themes(
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get available themes."""
    themes = [
        {
            "id": "dark",
            "name": "Dark",
            "description": "Dark theme optimized for security analysis",
            "colors": {
                "primary": "#00ff88",
                "background": "#0a0a0a",
                "surface": "#1a1a1a",
                "text": "#ffffff"
            }
        },
        {
            "id": "light",
            "name": "Light",
            "description": "Light theme",
            "colors": {
                "primary": "#0066cc",
                "background": "#ffffff",
                "surface": "#f5f5f5",
                "text": "#000000"
            }
        },
        {
            "id": "auto",
            "name": "Auto",
            "description": "Follow system preference",
            "colors": {}
        },
        {
            "id": "genz",
            "name": "Gen Z",
            "description": "Vibrant candy-neon on deep violet, rounded and bold",
            "colors": {
                "primary": "#ec4899",
                "background": "#0d0a18",
                "surface": "#171228",
                "text": "#f5f0ff"
            }
        },
        {
            "id": "nextgen",
            "name": "Next-Gen",
            "description": "Holographic cyan and indigo on near-black, sharp and futuristic",
            "colors": {
                "primary": "#22d3ee",
                "background": "#060810",
                "surface": "#0c101c",
                "text": "#e0e8ff"
            }
        },
        {
            "id": "formal",
            "name": "Formal",
            "description": "Professional corporate light with a navy accent",
            "colors": {
                "primary": "#1e407c",
                "background": "#f0f3f7",
                "surface": "#ffffff",
                "text": "#17253c"
            }
        }
    ]
    
    return {
        "themes": themes,
        "count": len(themes)
    }


@router.put("/theme")
async def set_theme(
    theme: ThemeId = Body(..., description="Theme ID"),
    current_user: Dict = Depends(require_permission(Permission.SCANS_UPDATE))
) -> Dict[str, Any]:
    """Set theme for current user."""
    try:
        db = await get_database()
        user_id = current_user.get("user_id", "default")
        
        # Get existing preferences
        row = await db.fetchone(
            "SELECT * FROM ui_preferences WHERE user_id = ?",
            (user_id,)
        )
        
        if row:
            prefs = json.loads(row["preferences"]) if row["preferences"] else {}
        else:
            prefs = {}
        
        prefs["theme"] = theme
        
        await db.execute(
            """
            INSERT INTO ui_preferences (user_id, preferences, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                preferences = excluded.preferences,
                updated_at = excluded.updated_at
            """,
            (user_id, json.dumps(prefs), time.time())
        )
        
        return {
            "status": "success",
            "theme": theme,
            "message": "Theme updated"
        }
    except Exception as e:
        logger.error(f"Failed to set theme: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to set theme. Please check logs.")

