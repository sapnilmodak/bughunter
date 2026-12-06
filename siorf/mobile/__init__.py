"""
Mobile - Android APK and iOS IPA static security analysis.

Two scan modes, each reusing existing pure-stdlib binary parsers
(APKParser for AXML/DEX/resources.arsc; UniversalArtifactParser for
Info.plist/entitlements/Mach-O) and running a shared rule set over the
extracted manifest/permissions/transport-security/binary-hardening signals.
"""

from siorf.mobile.engine import MobileEngine
from siorf.mobile.dynamic_frida import attach, dynamic_status, list_devices

__all__ = ["MobileEngine", "attach", "dynamic_status", "list_devices"]
