"""
Shared Android artifact intelligence used by Mobile Analysis and Binary
Analysis, so one APK yields one set of manifest facts and findings.
"""

from siorf.android_intel.pipeline import analyze_apk

__all__ = ["analyze_apk"]
