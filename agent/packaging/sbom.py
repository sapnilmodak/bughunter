#!/usr/bin/env python3
"""Software bill of materials (CycloneDX 1.5 JSON) for the agent and the Python distributions it needs at runtime, taken from the environment this script is run in.

  python sbom.py > sbom.json

It lists exactly what is installed here (name, version, and for the agent itself a SHA-256 per source file). It is an inventory, not a vulnerability assessment, and it does not describe
the base OS layers of a container image (generate that with an image scanner of your choice)."""
import hashlib
import json
import os
import re
import sys
from importlib import metadata

HERE = os.path.dirname(os.path.abspath(__file__))
PKG = os.path.join(os.path.dirname(HERE), "anaveshak_agent")


def agent_version() -> str:
    return re.search(r'^VERSION = "([^"]+)"', open(os.path.join(PKG, "__init__.py"), encoding="utf-8").read(), re.M).group(1)


def closure(root: str) -> dict:
    seen, todo = {}, [root]
    while todo:
        n = todo.pop()
        key = re.sub(r"[-_.]+", "-", n).lower()
        if key in seen:
            continue
        try:
            d = metadata.distribution(n)
        except metadata.PackageNotFoundError:
            continue
        seen[key] = d
        for r in d.requires or []:
            if "extra ==" in r:
                continue
            m = re.match(r"^([A-Za-z0-9_.-]+)", r)
            if m:
                todo.append(m.group(1))
    return seen


def main() -> None:
    files = []
    for root, dirs, fs in os.walk(PKG):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for f in sorted(fs):
            p = os.path.join(root, f)
            files.append({"name": os.path.relpath(p, os.path.dirname(PKG)).replace(os.sep, "/"), "hash": hashlib.sha256(open(p, "rb").read()).hexdigest()})
    comps = []
    for key, d in sorted(closure("cryptography").items()):
        comps.append({"type": "library", "name": d.metadata["Name"], "version": d.version, "purl": f"pkg:pypi/{key}@{d.version}", "scope": "required"})
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
           "metadata": {"component": {"type": "application", "name": "anaveshak-agent", "version": agent_version(), "bom-ref": "anaveshak-agent",
                                      "properties": [{"name": f"file:{f['name']}", "value": f"sha256:{f['hash']}"} for f in files]}},
           "components": comps, "dependencies": [{"ref": "anaveshak-agent", "dependsOn": [c["purl"] for c in comps if c["name"].lower() == "cryptography"]}]}
    json.dump(bom, sys.stdout, indent=2, sort_keys=True)
    print()


if __name__ == "__main__":
    main()
