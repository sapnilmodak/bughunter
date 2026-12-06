"""
Parse endpoint descriptors (OpenAPI-style or simple URL list) into fuzz targets.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qsl, urlparse


def load_endpoints_json(raw: str) -> List[Dict[str, Any]]:
    data = json.loads(raw)
    if isinstance(data, list):
        return [e for e in data if isinstance(e, dict)]
    if isinstance(data, dict) and "endpoints" in data:
        inner = data["endpoints"]
        return [e for e in inner if isinstance(e, dict)] if isinstance(inner, list) else []
    return []


def parse_url_to_target(url: str, method: str = "GET") -> Dict[str, Any]:
    parsed = urlparse(url)
    params = [{"name": k, "location": "query"} for k, _ in parse_qsl(parsed.query, keep_blank_values=True)]
    return {
        "method": method.upper(),
        "url": url,
        "path": parsed.path or "/",
        "host": parsed.hostname or "",
        "params": params,
    }


def infer_params_from_url(url: str) -> List[Dict[str, str]]:
    parsed = urlparse(url)
    return [{"name": k, "location": "query"} for k, _ in parse_qsl(parsed.query, keep_blank_values=True)]


_PATH_PARAM = re.compile(r"\{([^}]+)\}")


def extract_path_params(url_template: str) -> List[str]:
    return _PATH_PARAM.findall(url_template or "")
