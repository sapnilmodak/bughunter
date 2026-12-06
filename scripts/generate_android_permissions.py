"""
Generate siorf/android_intel/data/android_permissions.json from AOSP's own
framework manifests (platform/frameworks/base, core/res/AndroidManifest.xml).

Usage:
    python scripts/generate_android_permissions.py <dir with manifest-<api>.xml files>

Download each input from
    https://android.googlesource.com/platform/frameworks/base/+/refs/tags/<tag>/core/res/AndroidManifest.xml?format=TEXT
(base64) using the tags listed in TAGS below. AOSP is Apache-2.0 licensed.
"""

from __future__ import annotations

import hashlib
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

TAGS = {
    23: "android-6.0.0_r1", 24: "android-7.0.0_r1", 25: "android-7.1.0_r1",
    26: "android-8.0.0_r1", 27: "android-8.1.0_r1", 28: "android-9.0.0_r1",
    29: "android-10.0.0_r1", 30: "android-11.0.0_r1", 31: "android-12.0.0_r1",
    32: "android-12.1.0_r1", 33: "android-13.0.0_r1", 34: "android-14.0.0_r1",
    35: "android-15.0.0_r1", 36: "android-16.0.0_r1",
}
NS = "{http://schemas.android.com/apk/res/android}"
OUTPUT = Path(__file__).resolve().parents[1] / "siorf" / "android_intel" / "data" / "android_permissions.json"


def main(source_dir: str) -> None:
    permissions: dict = {}
    sources = []
    for api, tag in sorted(TAGS.items()):
        raw = (Path(source_dir) / f"manifest-{api}.xml").read_bytes()
        sources.append({"api": api, "tag": tag, "sha256": hashlib.sha256(raw).hexdigest()})
        seen: set = set()
        for element in ET.fromstring(raw).iter("permission"):
            name = element.get(f"{NS}name")
            # Feature-flagged duplicates exist from API 35; the first declaration wins.
            if not name or name in seen:
                continue
            seen.add(name)
            state = [
                element.get(f"{NS}protectionLevel") or "normal",
                element.get(f"{NS}permissionFlags") or "",
            ]
            history = permissions.setdefault(name, [])
            # history rows are [from_api, to_api, protectionLevel, permissionFlags]
            if history and history[-1][2:] == state and history[-1][1] == _previous(api):
                history[-1][1] = api
            else:
                history.append([api, api, *state])

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(
        json.dumps(
            {
                "source": "AOSP platform/frameworks/base core/res/AndroidManifest.xml (Apache-2.0)",
                "min_api": min(TAGS),
                "max_api": max(TAGS),
                "sources": sources,
                "permissions": dict(sorted(permissions.items())),
            },
            separators=(",", ":"),
        ) + "\n",
        encoding="utf-8",
    )
    print(f"{len(permissions)} permissions -> {OUTPUT}")


def _previous(api: int) -> int:
    ordered = sorted(TAGS)
    index = ordered.index(api)
    return ordered[index - 1] if index else api


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    main(sys.argv[1])
