"""
Binary format parsers.

Pure Python parsers for native binaries plus universal artifact parsing.
"""

from .pe_parser import PEParser, PEData
from .elf_parser import ELFParser, ELFData
from .apk_parser import APKParser, APKData
from .pkg_parser import PKGParser, PKGData
from .universal_parser import UniversalArtifactParser
from ..models import UniversalArtifactData
from .binary_detector import BinaryDetector, BinaryFormat

__all__ = [
    "PEParser", "PEData",
    "ELFParser", "ELFData",
    "APKParser", "APKData",
    "PKGParser", "PKGData",
    "UniversalArtifactParser", "UniversalArtifactData",
    "BinaryDetector", "BinaryFormat",
]

