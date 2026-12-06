"""
Batch Operations Router - Multiple operations in one request

Allows executing multiple API operations in a single request with transaction support.
"""

import asyncio
import json
import time
import uuid
from typing import Optional, List, Dict, Any, Union
from urllib.parse import unquote, urlsplit
import httpx
from fastapi import APIRouter, HTTPException, Depends, Body, Query, Request
from pydantic import BaseModel, Field

from siorf.api.models import ErrorResponse
from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.dependencies import get_database
from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1", tags=["batch"])
logger = Logger.get_logger(__name__)

MAX_BATCH_OPERATIONS = 50
OPERATION_TIMEOUT_SECONDS = 30.0


class BatchOperation(BaseModel):
    """Single batch operation"""
    method: str = Field(..., description="HTTP method (GET, POST, PUT, DELETE)")
    path: str = Field(..., description="API path (e.g., '/scans')")
    body: Optional[Dict[str, Any]] = Field(None, description="Request body (for POST/PUT)")


class BatchRequest(BaseModel):
    """Batch request model"""
    operations: List[BatchOperation] = Field(
        ..., max_length=MAX_BATCH_OPERATIONS, description="List of operations to execute"
    )
    stop_on_error: bool = Field(default=False, description="Stop execution on first error")


class BatchResponse(BaseModel):
    """Batch response model"""
    batch_id: str = Field(..., description="ID of the stored batch operation record")
    results: List[Dict[str, Any]] = Field(..., description="Results for each operation")
    success_count: int
    error_count: int


@router.post("/batch", response_model=BatchResponse)
async def execute_batch(
    http_request: Request,
    request: BatchRequest = Body(...),
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE)),
    db: Union[Database, PostgreSQLDatabase] = Depends(get_database)
):
    """
    Execute multiple operations in one request.
    
    Args:
        request: Batch request with operations
        current_user: Current authenticated user
        db: Database instance
        
    Returns:
        Batch response with results
    """
    # Generate batch ID
    batch_id = str(uuid.uuid4())
    user_id = current_user.get("user_id", "unknown")
    
    # Store initial batch operation in database
    operations_json = json.dumps([op.dict() for op in request.operations])
    current_time = time.time()
    
    try:
        # Insert batch operation record
        await db.execute(
            """
            INSERT INTO batch_operations (
                batch_id, user_id, status, operations, results,
                success_count, error_count, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                batch_id,
                user_id,
                "running",
                operations_json,
                None,
                0,
                0,
                current_time,
                current_time
            )
        )
    except Exception as e:
        logger.error(f"Failed to store batch operation: {e}", exc_info=True)
        # Continue execution even if storage fails
    
    results = []
    success_count = 0
    error_count = 0
    
    try:
        for i, operation in enumerate(request.operations):
            try:
                # Route to appropriate handler based on path
                result = await _execute_operation(http_request, operation)
                entry = {"index": i, "success": result["success"], "result": result}
                if not result["success"]:
                    body = result.get("body")
                    detail = body.get("detail") if isinstance(body, dict) else None
                    entry["error"] = detail if isinstance(detail, str) else f"HTTP {result['status_code']}"
            except Exception as e:
                entry = {"index": i, "success": False, "error": str(e) or type(e).__name__}

            results.append(entry)
            if entry["success"]:
                success_count += 1
            else:
                error_count += 1
                # Stop on error if requested
                if request.stop_on_error:
                    break

        # Update batch operation with results
        status = "completed" if error_count == 0 else "completed_with_errors"
        results_json = json.dumps(results)
        
        try:
            await db.execute(
                """
                UPDATE batch_operations
                SET status = ?, results = ?, success_count = ?, error_count = ?, updated_at = ?
                WHERE batch_id = ?
                """,
                (status, results_json, success_count, error_count, time.time(), batch_id)
            )
        except Exception as e:
            logger.error(f"Failed to update batch operation: {e}", exc_info=True)
    
    except Exception as e:
        # Mark batch as failed
        try:
            await db.execute(
                """
                UPDATE batch_operations
                SET status = ?, error_count = ?, updated_at = ?
                WHERE batch_id = ?
                """,
                ("failed", error_count + 1, time.time(), batch_id)
            )
        except:
            pass
        raise
    
    return BatchResponse(
        batch_id=batch_id,
        results=results,
        success_count=success_count,
        error_count=error_count
    )


async def _execute_operation(request: Request, operation: BatchOperation) -> Dict[str, Any]:
    """
    Execute a single batch operation.
    
    Args:
        request: Incoming request context
        operation: Operation to execute
        
    Returns:
        Operation result
    """
    method = operation.method.upper()
    path = operation.path if operation.path.startswith("/") else f"/{operation.path}"
    
    if method not in ["GET", "POST", "PUT", "DELETE", "PATCH"]:
        raise ValueError(f"Unsupported method: {method}")

    # Only a path on this API: no scheme or host, and no encoded or dotted
    # spelling of the batch route.
    parts = urlsplit(path)
    if parts.scheme or parts.netloc:
        raise ValueError("Operation path must be a relative API path")
    segments = [seg for seg in unquote(parts.path).split("/") if seg]
    if ".." in segments or "." in segments:
        raise ValueError("Operation path must not contain dot segments")
    if segments[:3] == ["api", "v1", "batch"]:
        raise ValueError("Nested batch operations are not allowed")

    forwarded_headers = {}
    authorization = request.headers.get("authorization")
    if authorization:
        forwarded_headers["authorization"] = authorization
    correlation_id = request.headers.get("x-correlation-id")
    if correlation_id:
        forwarded_headers["x-correlation-id"] = correlation_id
    accept_language = request.headers.get("accept-language")
    if accept_language:
        forwarded_headers["accept-language"] = accept_language
    workspace_id = request.headers.get("x-workspace-id")
    if workspace_id:
        forwarded_headers["x-workspace-id"] = workspace_id

    # Replay inside this process. A URL built from the request's Host header would
    # let the caller send this request (and their credentials) to another server.
    client_address = (request.client.host, request.client.port) if request.client else ("127.0.0.1", 0)
    transport = httpx.ASGITransport(app=request.app, client=client_address, raise_app_exceptions=False)
    async with httpx.AsyncClient(
        transport=transport,
        base_url=f"{request.url.scheme}://localhost",
        cookies=request.cookies,
    ) as client:
        response = await asyncio.wait_for(
            client.request(
                method,
                path,
                json=operation.body,
                headers=forwarded_headers,
                follow_redirects=True,
            ),
            timeout=OPERATION_TIMEOUT_SECONDS,
        )
    response_status = response.status_code
    response_text = response.text

    try:
        response_body = json.loads(response_text)
    except ValueError:
        response_body = response_text

    return {
        "method": method,
        "path": path,
        "status_code": response_status,
        "success": 200 <= response_status < 300,
        "body": response_body,
    }


@router.get("/batch/status/{batch_id}")
async def get_batch_status(
    batch_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ)),
    db: Union[Database, PostgreSQLDatabase] = Depends(get_database)
) -> Dict[str, Any]:
    """
    Get status of a batch operation.
    
    Args:
        batch_id: Batch operation ID
        current_user: Current authenticated user
        db: Database instance
        
    Returns:
        Batch status
    """
    user_id = current_user.get("user_id")
    
    # Fetch batch operation from database
    row = await db.fetchone(
        """
        SELECT * FROM batch_operations
        WHERE batch_id = ? AND user_id = ?
        """,
        (batch_id, user_id)
    )
    
    if not row:
        raise HTTPException(status_code=404, detail=f"Batch operation {batch_id} not found")
    
    # Parse JSON fields
    operations = json.loads(row.get("operations", "[]"))
    results = json.loads(row.get("results", "[]")) if row.get("results") else None
    
    return {
        "batch_id": row["batch_id"],
        "user_id": row["user_id"],
        "status": row["status"],
        "operations": operations,
        "results": results,
        "success_count": row.get("success_count", 0),
        "error_count": row.get("error_count", 0),
        "created_at": row.get("created_at"),
        "updated_at": row.get("updated_at")
    }


@router.get("/batch/history")
async def list_batch_history(
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ)),
    db: Union[Database, PostgreSQLDatabase] = Depends(get_database)
) -> Dict[str, Any]:
    """
    List batch operation history.
    
    Args:
        limit: Maximum number of results
        offset: Offset for pagination
        current_user: Current authenticated user
        db: Database instance
        
    Returns:
        List of batch operations
    """
    user_id = current_user.get("user_id")
    
    # Fetch batch operations from database
    rows = await db.fetchall(
        """
        SELECT batch_id, user_id, status, success_count, error_count, created_at, updated_at
        FROM batch_operations
        WHERE user_id = ?
        ORDER BY created_at DESC
        LIMIT ? OFFSET ?
        """,
        (user_id, limit, offset)
    )
    
    # Get total count
    count_row = await db.fetchone(
        """
        SELECT COUNT(*) as count
        FROM batch_operations
        WHERE user_id = ?
        """,
        (user_id,)
    )
    total_count = count_row.get("count", 0) if count_row else 0
    
    # Format results
    batches = []
    for row in rows:
        batches.append({
            "batch_id": row["batch_id"],
            "status": row["status"],
            "success_count": row.get("success_count", 0),
            "error_count": row.get("error_count", 0),
            "created_at": row.get("created_at"),
            "updated_at": row.get("updated_at")
        })
    
    return {
        "batches": batches,
        "count": total_count,
        "limit": limit,
        "offset": offset
    }
