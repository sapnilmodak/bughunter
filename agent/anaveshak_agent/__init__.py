"""ANAVESHAK agent: an explicitly installed, authorized, auditable agent for inventory, health, configuration validation and non-destructive diagnostics.

What it does NOT do, by design: no shell or script execution (no subprocess/os.system anywhere in this package; a test enforces that), no arbitrary file reads, no credential access, no
persistence tricks, no self-hiding, no traffic disguise, no arbitrary remote tasking. Every operation is a named capability from a signed policy, validated again locally.

The one way new code arrives is a signed agent release: staged by updates.py and, after re-verification against a key pinned by the administrator, imported at the next start by launcher.py.
"""
VERSION = "1.0.0"
SDK_INTERFACE_VERSION = "1.0"                 # bumped on any breaking change to anaveshak_agent.sdk; see docs/phase5/PHASE_5_AGENT_SDK.md
PROTOCOL_VERSION = 1
