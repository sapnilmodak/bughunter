"""Anaveshak Sakha — friendly, read-only in-product assistant.

Sakha reasons only over the evidence the client sends from the page the user is
on (plus optional server reads), on the local air-gapped LLM. It never acts.
"""
import json
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.services.sakha_service import SakhaService
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/assistant", tags=["assistant"])
logger = Logger.get_logger(__name__)

# Injected at startup (siorf/api/server.py) so Sakha can roll up project-wide
# scans/findings for aggregate questions, scoped to the requesting user.
scan_service: Any = None


def set_scan_service(service: Any) -> None:
    global scan_service
    scan_service = service


class EvidenceItem(BaseModel):
    key: Optional[str] = None
    title: Optional[str] = None
    data: Any = None


class HistoryTurn(BaseModel):
    role: str = Field(..., pattern="^(user|assistant)$")
    content: str = Field(..., max_length=4000)


class ChatBody(BaseModel):
    message: str = Field(..., min_length=1, max_length=4000)
    page_context: Dict[str, Any] = Field(default_factory=dict)
    context_bundle: List[EvidenceItem] = Field(default_factory=list, max_length=40)
    history: List[HistoryTurn] = Field(default_factory=list, max_length=20)


@router.get("/status")
async def status(current_user: Dict[str, Any] = Depends(get_current_user_dependency)):
    try:
        return await SakhaService().status()
    except Exception as exc:  # noqa: BLE001
        logger.error(f"Sakha status failed: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to load assistant status")


@router.post("/chat")
async def chat(body: ChatBody, current_user: Dict[str, Any] = Depends(get_current_user_dependency)):
    try:
        return await SakhaService().chat(
            message=body.message,
            page_context=body.page_context,
            context_bundle=[item.model_dump() for item in body.context_bundle],
            history=[turn.model_dump() for turn in body.history],
            scan_service=scan_service,
            user=current_user,
        )
    except Exception as exc:  # noqa: BLE001
        logger.error(f"Sakha chat failed: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="Assistant could not answer right now")


@router.post("/chat/stream")
async def chat_stream(body: ChatBody, current_user: Dict[str, Any] = Depends(get_current_user_dependency)):
    bundle = [item.model_dump() for item in body.context_bundle]
    history = [turn.model_dump() for turn in body.history]

    async def events():
        try:
            async for event in SakhaService().chat_stream(
                message=body.message,
                page_context=body.page_context,
                context_bundle=bundle,
                history=history,
                scan_service=scan_service,
                user=current_user,
            ):
                yield f"data: {json.dumps(event)}\n\n"
        except Exception as exc:  # noqa: BLE001
            logger.error(f"Sakha stream failed: {exc}", exc_info=True)
            yield f"data: {json.dumps({'type': 'done', 'available': False, 'answer': 'Assistant could not answer right now.', 'citations': [], 'suggestions': []})}\n\n"

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no", "Connection": "keep-alive"},
    )
