"""
Repeater - Burp Suite-like Repeater tool

Provides HTTP request editor, request/response viewer, history management,
request modification, response analysis, follow redirects, and request signing.
"""

import time
from typing import Optional, Dict, Any, List
from dataclasses import dataclass, field
from datetime import datetime

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPClient


@dataclass
class RepeaterRequest:
    """Repeater request"""
    request_id: str
    method: str
    url: str
    headers: Dict[str, str]
    body: Optional[str]
    timestamp: float
    name: Optional[str] = None


@dataclass
class RepeaterResponse:
    """Repeater response"""
    request_id: str
    status_code: int
    headers: Dict[str, str]
    body: bytes
    response_time: float
    redirects: List[str] = field(default_factory=list)


@dataclass
class RepeaterHistoryEntry:
    """Repeater history entry"""
    request: RepeaterRequest
    response: Optional[RepeaterResponse]
    timestamp: float


class Repeater:
    """
    Repeater tool for SIORF.
    
    Provides Burp Suite-like Repeater functionality for manual
    request editing and testing.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize Repeater.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        self.http_client = HTTPClient(config=self.config.get("http", {}))
        
        # History storage
        self.history: List[RepeaterHistoryEntry] = []
        self.max_history = self.config.get("max_history", 1000)
        
        # Saved requests
        self.saved_requests: Dict[str, RepeaterRequest] = {}
    
    async def send_request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
        follow_redirects: bool = True,
        session_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Send HTTP request.
        
        Args:
            method: HTTP method
            url: Request URL
            headers: Optional headers
            body: Optional request body
            follow_redirects: Whether to follow redirects
            session_id: Optional session identifier
            
        Returns:
            Response dictionary
        """
        # Create request
        if not url.startswith(('http://', 'https://')):
            url = f"http://{url}"

        request_id = f"repeater_{int(time.time())}_{len(self.history)}"
        request = RepeaterRequest(
            request_id=request_id,
            method=method,
            url=url,
            headers=headers or {},
            body=body,
            timestamp=time.time(),
            name=None
        )
        
        # Execute request
        start_time = time.time()
        try:
            if method.upper() == "GET":
                response = await self.http_client.get(
                    url,
                    headers=headers,
                    session_id=session_id,
                    allow_redirects=follow_redirects
                )
            elif method.upper() == "POST":
                response = await self.http_client.post(
                    url,
                    headers=headers,
                    data=body,
                    session_id=session_id,
                    allow_redirects=follow_redirects
                )
            elif method.upper() == "PUT":
                response = await self.http_client.put(
                    url,
                    headers=headers,
                    data=body,
                    session_id=session_id,
                    allow_redirects=follow_redirects
                )
            elif method.upper() == "DELETE":
                response = await self.http_client.delete(
                    url,
                    headers=headers,
                    session_id=session_id,
                    allow_redirects=follow_redirects
                )
            elif method.upper() == "PATCH":
                response = await self.http_client.patch(
                    url,
                    headers=headers,
                    data=body,
                    session_id=session_id,
                    allow_redirects=follow_redirects
                )
            else:
                # Generic request
                response = await self.http_client.request(
                    method,
                    url,
                    headers=headers,
                    data=body,
                    session_id=session_id,
                    allow_redirects=follow_redirects
                )
            
            response_time = time.time() - start_time
            
            # Create response object
            repeater_response = RepeaterResponse(
                request_id=request_id,
                status_code=response.status_code,
                headers=dict(response.headers),
                body=response.body,
                response_time=response_time,
                redirects=response.redirects if hasattr(response, 'redirects') else []
            )
            
            # Add to history
            history_entry = RepeaterHistoryEntry(
                request=request,
                response=repeater_response,
                timestamp=time.time()
            )
            self.history.append(history_entry)
            
            # Limit history
            if len(self.history) > self.max_history:
                self.history = self.history[-self.max_history:]
            
            # Return formatted response
            return {
                "request_id": request_id,
                "status_code": response.status_code,
                "headers": dict(response.headers),
                "body": response.body.decode('utf-8', errors='ignore'),
                "body_bytes": len(response.body),
                "response_time": response_time,
                "redirects": repeater_response.redirects
            }
            
        except Exception as e:
            self.logger.error(f"Repeater request failed: {e}")
            
            # Add to history even on failure
            history_entry = RepeaterHistoryEntry(
                request=request,
                response=None,
                timestamp=time.time()
            )
            self.history.append(history_entry)
            
            raise
    
    async def save_request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
        name: Optional[str] = None
    ) -> str:
        """
        Save request for later use.
        
        Args:
            method: HTTP method
            url: Request URL
            headers: Optional headers
            body: Optional request body
            name: Optional request name
            
        Returns:
            Saved request ID
        """
        request_id = f"saved_{int(time.time())}"
        
        request = RepeaterRequest(
            request_id=request_id,
            method=method,
            url=url,
            headers=headers or {},
            body=body,
            timestamp=time.time(),
            name=name or f"Request {len(self.saved_requests) + 1}"
        )
        
        self.saved_requests[request_id] = request
        
        self.logger.info(f"Saved request: {request_id} ({request.name})")
        
        return request_id
    
    def get_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        """
        Get request history.
        
        Args:
            limit: Maximum number of entries to return
            
        Returns:
            List of history entry dictionaries
        """
        recent_history = self.history[-limit:] if len(self.history) > limit else self.history
        
        return [
            {
                "request_id": entry.request.request_id,
                "method": entry.request.method,
                "url": entry.request.url,
                "timestamp": entry.timestamp,
                "name": entry.request.name,
                "status_code": entry.response.status_code if entry.response else None,
                "response_time": entry.response.response_time if entry.response else None
            }
            for entry in recent_history
        ]
    
    def get_saved_requests(self) -> List[Dict[str, Any]]:
        """Get all saved requests."""
        return [
            {
                "request_id": req.request_id,
                "name": req.name,
                "method": req.method,
                "url": req.url,
                "timestamp": req.timestamp
            }
            for req in self.saved_requests.values()
        ]
    
    def get_request(self, request_id: str) -> Optional[Dict[str, Any]]:
        """
        Get request by ID.
        
        Args:
            request_id: Request ID
            
        Returns:
            Request dictionary or None
        """
        # Check history
        for entry in self.history:
            if entry.request.request_id == request_id:
                return {
                    "request": {
                        "method": entry.request.method,
                        "url": entry.request.url,
                        "headers": entry.request.headers,
                        "body": entry.request.body
                    },
                    "response": {
                        "status_code": entry.response.status_code,
                        "headers": entry.response.headers,
                        "body": entry.response.body.decode('utf-8', errors='ignore'),
                        "response_time": entry.response.response_time
                    } if entry.response else None
                }
        
        # Check saved requests
        if request_id in self.saved_requests:
            req = self.saved_requests[request_id]
            return {
                "request": {
                    "method": req.method,
                    "url": req.url,
                    "headers": req.headers,
                    "body": req.body
                },
                "response": None
            }
        
        return None

