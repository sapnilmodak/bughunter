"""Secret reference resolution for local and enterprise providers.

Supported local formats:
- env:NAME -> environment variable NAME
- file:/absolute/or/relative/path -> file contents
- plain refs -> SIORF_SECRET_<NORMALIZED_REF>

External managers can be integrated by adding providers without changing scan
engines. Missing secrets resolve to an empty string by design so dry runs do
not accidentally expose values in errors.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any


def _normalize_ref(ref: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", ref).strip("_").upper()


class SecretManager:
    def resolve(self, ref: Any) -> str:
        if not ref:
            return ""
        value = str(ref)
        if value.startswith("env:"):
            return os.getenv(value[4:], "")
        if value.startswith("file:"):
            path = Path(value[5:]).expanduser()
            try:
                return path.read_text(encoding="utf-8").strip()
            except OSError:
                return ""
        if value.startswith(("vault:", "aws-sm:", "gcp-sm:", "azure-kv:")):
            return os.getenv(f"SIORF_SECRET_{_normalize_ref(value)}", "")
        return os.getenv(f"SIORF_SECRET_{_normalize_ref(value)}", "")


default_secret_manager = SecretManager()
