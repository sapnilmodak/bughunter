"""
File Upload Detector - Comprehensive file upload vulnerability detection

Detects successful file upload and dangerous file type upload responses,
identifies upload execution paths, and classifies upload severity.
"""

from typing import Dict, Any, List, Optional
import re


class FileUploadDetector:
    """
    Detect file upload vulnerabilities in HTTP responses.

    Checks for:
    - Successful file upload indicators
    - Uploaded file execution paths exposed in response
    - Dangerous MIME type acceptance
    - Path traversal in upload destinations
    - Web shell upload success indicators
    """

    # Patterns indicating a file was successfully uploaded
    SUCCESS_PATTERNS = [
        r"upload\s+(succeeded|successful|complete[d]?|ok)",
        r"file\s+uploaded",
        r"file\s+saved",
        r"successfully\s+uploaded",
        r"upload\s+was\s+successful",
        r"your\s+file\s+has\s+been\s+uploaded",
        r"upload\s+complete",
        r"file\s+received",
        r"downloads?/",
        r"uploads?/",
        r"stored\s+as",
        r"saved\s+to",
        r"download\s+your\s+file",
        r"click\s+here\s+to\s+download",
        r"attachment\s+uploaded",
    ]

    # Patterns indicating a shell was uploaded (critical severity)
    SHELL_PATTERNS = [
        r"<?php\s+echo",
        r"system\(",
        r"exec\(",
        r"passthru\(",
        r"shell_exec\(",
        r"popen\(",
        r"proc_open\(",
        r"eval\(",
    ]

    # Dangerous file extensions in upload paths
    DANGEROUS_EXTENSIONS = [
        r"\.(php\d?|phtml|phar|asp|aspx|jsp|jspx|cfm|cfc|pl|py|rb|sh|bat|cmd|ps1)\b",
    ]

    # Path traversal in upload destination
    TRAVERSAL_PATTERNS = [
        r"\.\./",
        r"\.\.\\",
        r"%2e%2e%2f",
        r"%2e%2e/",
        r"\.\.%2f",
    ]

    # MIME type bypass indicators
    MIME_BYPASS_PATTERNS = [
        r"content.type.*?application/octet.stream",
        r"content.type.*?image/gif",
        r"content.type.*?image/jpeg",
    ]

    def detect(self, response_text: str, response_headers: Optional[Dict[str, str]] = None,
               upload_path: Optional[str] = None) -> Dict[str, Any]:
        """
        Detect file upload vulnerability indicators.

        Args:
            response_text: HTTP response body
            response_headers: Optional response headers dict
            upload_path: Optional path returned in response (upload destination)

        Returns:
            Dict with:
              - is_upload: bool
              - severity: "critical" | "high" | "medium" | "low" | None
              - confidence: 0.0–1.0
              - indicators: list of matched patterns
              - has_shell_execution: bool
              - has_dangerous_extension: bool
              - has_path_traversal: bool
              - matched_pattern: str (first match)
        """
        result: Dict[str, Any] = {
            "is_upload": False,
            "severity": None,
            "confidence": 0.0,
            "indicators": [],
            "has_shell_execution": False,
            "has_dangerous_extension": False,
            "has_path_traversal": False,
            "matched_pattern": None,
        }

        if not response_text:
            return result

        text = response_text
        indicators = []
        confidence = 0.0

        # Check upload success patterns
        for pattern in self.SUCCESS_PATTERNS:
            m = re.search(pattern, text, re.IGNORECASE)
            if m:
                indicators.append(f"upload_success:{pattern}")
                result["is_upload"] = True
                result["matched_pattern"] = result["matched_pattern"] or pattern
                confidence = max(confidence, 0.7)

        # Check for dangerous file extension in response
        check_text = text
        if upload_path:
            check_text = text + " " + upload_path

        for pattern in self.DANGEROUS_EXTENSIONS:
            m = re.search(pattern, check_text, re.IGNORECASE)
            if m:
                indicators.append(f"dangerous_ext:{m.group()}")
                result["has_dangerous_extension"] = True
                result["is_upload"] = True
                confidence = max(confidence, 0.85)

        # Check for shell execution indicators (critical)
        for pattern in self.SHELL_PATTERNS:
            m = re.search(pattern, text, re.IGNORECASE)
            if m:
                indicators.append(f"shell_exec:{pattern}")
                result["has_shell_execution"] = True
                result["is_upload"] = True
                confidence = max(confidence, 0.95)

        # Check path traversal
        for pattern in self.TRAVERSAL_PATTERNS:
            m = re.search(pattern, check_text, re.IGNORECASE)
            if m:
                indicators.append(f"path_traversal:{pattern}")
                result["has_path_traversal"] = True
                confidence = max(confidence, 0.8)

        # Determine severity
        if result["is_upload"]:
            if result["has_shell_execution"]:
                result["severity"] = "critical"
            elif result["has_dangerous_extension"]:
                result["severity"] = "high"
            elif result["has_path_traversal"]:
                result["severity"] = "high"
            else:
                result["severity"] = "medium"

        result["indicators"] = indicators
        result["confidence"] = round(confidence, 2)
        return result

    def detect_upload_response(self, response_text: str) -> Dict[str, Any]:
        """Backward-compatible alias."""
        return self.detect(response_text)
