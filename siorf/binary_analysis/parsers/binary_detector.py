"""
Binary Detector - Automatic binary format detection

Detects file format by magic bytes and routes to appropriate parser.
"""

from pathlib import Path
from typing import Optional, Tuple, Union
from enum import Enum

from siorf.utils.logger import Logger
from siorf.binary_analysis.exceptions import BinaryParseError


class BinaryFormat(Enum):
    """Binary format enumeration."""
    PE = "pe"
    ELF = "elf"
    APK = "apk"
    PKG = "pkg"
    MACHO = "macho"
    IPA = "ipa"
    JAR = "jar"
    OFFICE = "office"
    PDF = "pdf"
    SCRIPT = "script"
    ARCHIVE = "archive"
    WASM = "wasm"
    MSI = "msi"
    ISO = "iso"
    FIRMWARE = "firmware"
    DEX = "dex"
    OAT = "oat"
    VDEX = "vdex"
    UNKNOWN = "unknown"


class BinaryDetector:
    """
    Binary format detector.
    
    Detects file format by magic bytes and provides routing to parsers.
    """
    
    # Magic bytes
    PE_MAGIC = b'MZ'
    ELF_MAGIC = b'\x7fELF'
    ZIP_MAGIC = b'PK\x03\x04'
    RAR4_MAGIC = b'Rar!\x1a\x07\x00'
    RAR5_MAGIC = b'Rar!\x1a\x07\x01\x00'
    SEVEN_Z_MAGIC = b"7z\xbc\xaf\x27\x1c"
    XAR_MAGIC = b'xar!'
    MACHO_MAGIC_32 = b'\xfe\xed\xfa\xce'
    MACHO_MAGIC_64 = b'\xfe\xed\xfa\xcf'
    PDF_MAGIC = b'%PDF-'
    WASM_MAGIC = b'\x00asm'
    CFBF_MAGIC = b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'
    DEX_MAGIC = b'dex\n'
    OAT_MAGIC = b'oat\n'
    VDEX_MAGIC = b'vdex'
    GPT_MAGIC = b'EFI PART'
    # COFF / PE machine types (subset of Microsoft PE spec) — used to reject "MZ" false positives
    _PE_KNOWN_MACHINES: frozenset = frozenset({
        0x014C,  # I386
        0x8664,  # AMD64
        0xAA64,  # ARM64
        0x01C0, 0x01C2, 0x01C4,  # ARM family
        0x0200,  # IA64
        0x0EBC,  # EFI byte code
        0x5032, 0x5031,  # LoongArch (seen in the wild)
    })
    
    def __init__(self):
        """Initialize binary detector."""
        self.logger = Logger.get_logger(__name__)

    def _lower_filename_for_hints(
        self,
        file_path: Union[str, Path, bytes],
        hint_name: Optional[str],
    ) -> str:
        """Use original client filename (hint) when the path is a temp or opaque name."""
        if hint_name and str(hint_name).strip():
            return Path(hint_name).name.lower()
        if not isinstance(file_path, bytes):
            return Path(file_path).name.lower()
        return ""

    def _format_from_filename_only(self, lower_name: str) -> Optional[Tuple[BinaryFormat, float]]:
        """Format guessed only from file name (e.g. .bin firmware, .apk)."""
        if not lower_name:
            return None
        if lower_name.endswith('.apk'):
            return (BinaryFormat.APK, 0.9)
        if lower_name.endswith('.ipa'):
            return (BinaryFormat.IPA, 0.9)
        if lower_name.endswith(('.docx', '.xlsx', '.pptx')):
            return (BinaryFormat.OFFICE, 0.9)
        if lower_name.endswith(('.jar', '.war', '.ear')):
            return (BinaryFormat.JAR, 0.9)
        if lower_name.endswith('.zip'):
            return (BinaryFormat.ARCHIVE, 0.8)
        if lower_name.endswith(('.rar', '.7z', '.tar', '.gz', '.tgz', '.bz2', '.xz', '.txz', '.tbz2')):
            return (BinaryFormat.ARCHIVE, 0.8)
        if lower_name.endswith(('.ps1', '.psm1', '.bat', '.cmd', '.sh', '.bash', '.zsh', '.py', '.js', '.vbs', '.rb', '.pl', '.php')):
            return (BinaryFormat.SCRIPT, 0.9)
        if lower_name.endswith(('.c', '.cc', '.cpp', '.cxx', '.h', '.hpp', '.go', '.java', '.kt', '.kts', '.swift', '.rs', '.cs', '.ts')):
            return (BinaryFormat.SCRIPT, 0.85)
        if lower_name.endswith('.iso'):
            return (BinaryFormat.ISO, 0.8)
        if lower_name.endswith('.msi'):
            return (BinaryFormat.MSI, 0.8)
        if lower_name.endswith(('.img', '.bin', '.squashfs', '.ubifs', '.ubi', '.cramfs')):
            return (BinaryFormat.FIRMWARE, 0.7)
        if lower_name.endswith('.dex'):
            return (BinaryFormat.DEX, 0.9)
        if lower_name.endswith('.oat'):
            return (BinaryFormat.OAT, 0.9)
        if lower_name.endswith('.vdex'):
            return (BinaryFormat.VDEX, 0.9)
        if lower_name.endswith('.pkg'):
            return (BinaryFormat.PKG, 0.9)
        if lower_name.endswith(('.app', '.dylib', '.macho')):
            return (BinaryFormat.MACHO, 0.9)
        return None

    @staticmethod
    def _coff_looks_valid(data: bytes) -> bool:
        """
        Return True if bytes contain a structurally valid PE COFF+optional start.

        Rejects data that only begins with ``MZ`` (e.g. disk/layout blobs) without a real NT header.
        """
        if len(data) < 64 or data[:2] != BinaryDetector.PE_MAGIC:
            return False
        e_lfanew = int.from_bytes(data[60:64], "little")
        if e_lfanew < 4 or e_lfanew + 4 > len(data):
            return False
        if e_lfanew + 24 > len(data):
            return False
        if data[e_lfanew : e_lfanew + 4] != b"PE\0\0":
            return False
        machine = int.from_bytes(data[e_lfanew + 4 : e_lfanew + 6], "little")
        n_sect = int.from_bytes(data[e_lfanew + 6 : e_lfanew + 8], "little")
        size_opt = int.from_bytes(data[e_lfanew + 20 : e_lfanew + 22], "little")
        if machine not in BinaryDetector._PE_KNOWN_MACHINES:
            return False
        if n_sect == 0 or n_sect > 256:
            return False
        if size_opt < 0xE0 or size_opt > 0x2000:
            return False
        if e_lfanew + 24 + size_opt > len(data):
            return False
        o_magic = int.from_bytes(data[e_lfanew + 24 : e_lfanew + 26], "little")
        if o_magic not in (0x10B, 0x20B, 0x107):
            return False
        return True

    def _load_pe_probe_bytes(
        self, file_path: Union[str, Path, bytes]
    ) -> tuple[bytes, int]:
        """
        Load enough of the file (or the full in-memory buffer) to validate a PE.
        """
        if isinstance(file_path, bytes):
            return file_path, len(file_path)

        path = Path(file_path)
        file_size = path.stat().st_size
        with path.open("rb") as f:
            head = f.read(1024)
        if len(head) < 64 or head[:2] != self.PE_MAGIC:
            return head, file_size
        e_lfanew = int.from_bytes(head[60:64], "little")
        if e_lfanew < 0 or e_lfanew > 0x3FFFFF or e_lfanew + 24 > len(head):
            return head, file_size
        size_opt = 0xE0
        if e_lfanew + 22 <= len(head):
            so = int.from_bytes(head[e_lfanew + 20 : e_lfanew + 22], "little")
            if 0xE0 <= so <= 0x2000:
                size_opt = so
        need = e_lfanew + 24 + size_opt + 0x80
        if need > 300_000:
            return head, file_size
        cap = min(
            file_size,
            262_144,  # 256 KiB: enough for normal headers + section table
            max(1024, need),
        )
        with path.open("rb") as f:
            return f.read(cap), file_size

    def detect(
        self,
        file_path: Union[str, Path, bytes],
        hint_name: Optional[str] = None,
    ) -> tuple[BinaryFormat, float]:
        """
        Detect binary format.
        
        Args:
            file_path: Path to file or bytes data
            hint_name: Optional original filename (e.g. user upload name) when file_path
                is a temp file or uninformative, so extension and routing still apply.
            
        Returns:
            (BinaryFormat, confidence) tuple
            - BinaryFormat: Detected format
            - confidence: Confidence level (0.0 to 1.0)
        """
        try:
            if isinstance(file_path, bytes):
                data = file_path
                if len(data) < 4:
                    return (BinaryFormat.UNKNOWN, 0.0)
            else:
                path = Path(file_path)
                if not path.exists():
                    raise BinaryParseError(f"File not found: {file_path}")
                # Read enough to validate a real PE (COFF + optional), not just an ``MZ`` prefix
                data, _file_size = self._load_pe_probe_bytes(file_path)

            lower_fn = self._lower_filename_for_hints(file_path, hint_name)
            
            # PE: require valid COFF + optional header — bare ``MZ`` (random blobs, MBR, flash) is not PE
            if len(data) >= 2 and data[:2] == self.PE_MAGIC:
                if self._coff_looks_valid(data):
                    return (BinaryFormat.PE, 1.0)
                if self._looks_like_partition_table(data):
                    return (BinaryFormat.FIRMWARE, 0.9)
            
            # Check ELF (0x7F 'ELF' at offset 0)
            if len(data) >= 4 and data[:4] == self.ELF_MAGIC:
                return (BinaryFormat.ELF, 1.0)
            
            # Check APK (ZIP signature + AndroidManifest.xml)
            if len(data) >= 4 and data[:4] == self.ZIP_MAGIC:
                # Check for AndroidManifest.xml in ZIP
                if isinstance(file_path, bytes):
                    import io
                    import zipfile
                    try:
                        zip_file = zipfile.ZipFile(io.BytesIO(file_path), 'r')
                        if 'AndroidManifest.xml' in zip_file.namelist():
                            zip_file.close()
                            return (BinaryFormat.APK, 1.0)
                        names = set(zip_file.namelist())
                        if any(name.endswith('.app/Info.plist') and name.startswith('Payload/') for name in names):
                            zip_file.close()
                            return (BinaryFormat.IPA, 1.0)
                        if '[Content_Types].xml' in names and any(
                            name.startswith(('word/', 'xl/', 'ppt/')) for name in names
                        ):
                            zip_file.close()
                            return (BinaryFormat.OFFICE, 0.95)
                        if 'META-INF/MANIFEST.MF' in names or any(name.endswith('.class') for name in names):
                            zip_file.close()
                            return (BinaryFormat.JAR, 0.95)
                        zip_file.close()
                    except Exception:
                        pass
                
                # Check if file path / original filename suggests container type
                if lower_fn:
                    if lower_fn.endswith('.apk'):
                        return (BinaryFormat.APK, 0.9)
                    if lower_fn.endswith('.ipa'):
                        return (BinaryFormat.IPA, 0.9)
                    if lower_fn.endswith(('.docx', '.xlsx', '.pptx')):
                        return (BinaryFormat.OFFICE, 0.9)
                    if lower_fn.endswith(('.jar', '.war', '.ear')):
                        return (BinaryFormat.JAR, 0.9)
                    if lower_fn.endswith('.zip'):
                        return (BinaryFormat.ARCHIVE, 0.8)
                
                # Could be regular ZIP, not APK
                return (BinaryFormat.ARCHIVE, 0.6)

            if data.startswith(self.RAR5_MAGIC) or data.startswith(self.RAR4_MAGIC):
                return (BinaryFormat.ARCHIVE, 0.95)

            if data.startswith(self.SEVEN_Z_MAGIC):
                return (BinaryFormat.ARCHIVE, 0.95)

            if len(data) >= 262 and data[257:262] == b"ustar":
                return (BinaryFormat.ARCHIVE, 0.9)

            if len(data) >= 2 and data[:2] in {b"\x1f\x8b", b"BZ", b"\xfd7"}:
                return (BinaryFormat.ARCHIVE, 0.75)

            if len(data) >= 5 and data[:5] == self.PDF_MAGIC:
                return (BinaryFormat.PDF, 1.0)

            if len(data) >= 4 and data[:4] == self.WASM_MAGIC:
                return (BinaryFormat.WASM, 1.0)

            if len(data) >= 8 and data[:8] == self.CFBF_MAGIC:
                if lower_fn.endswith('.msi'):
                    return (BinaryFormat.MSI, 1.0)
                return (BinaryFormat.MSI, 0.85)

            if len(data) >= 4 and data[:4] == self.DEX_MAGIC:
                return (BinaryFormat.DEX, 1.0)

            if len(data) >= 4 and data[:4] == self.OAT_MAGIC:
                return (BinaryFormat.OAT, 1.0)

            if len(data) >= 4 and data[:4] == self.VDEX_MAGIC:
                return (BinaryFormat.VDEX, 1.0)

            if len(data) >= 0x8006 and data[0x8001:0x8006] == b'CD001':
                return (BinaryFormat.ISO, 0.95)

            if self._looks_like_partition_table(data):
                return (BinaryFormat.FIRMWARE, 0.85)
            
            # Check PKG (XAR or Mach-O)
            if len(data) >= 4:
                if data[:4] == self.XAR_MAGIC:
                    return (BinaryFormat.PKG, 1.0)
                
                # Check for Mach-O magic
                if len(data) >= 4:
                    macho_32_be = b'\xce\xfa\xed\xfe'
                    macho_64_be = b'\xcf\xfa\xed\xfe'
                    macho_fat_be = b'\xca\xfe\xba\xbe'
                    macho_fat_le = b'\xbe\xba\xfe\xca'
                    if data[:4] in [self.MACHO_MAGIC_32, self.MACHO_MAGIC_64,
                                   macho_32_be, macho_64_be, macho_fat_be, macho_fat_le]:
                        # Check if file path / hint suggests macOS package vs generic Mach-O
                        if lower_fn:
                            if lower_fn.endswith('.pkg'):
                                return (BinaryFormat.PKG, 0.9)
                            if lower_fn.endswith(('.app', '.dylib', '.macho', '.bin')):
                                return (BinaryFormat.MACHO, 0.9)
                        return (BinaryFormat.MACHO, 0.85)

            if lower_fn:
                by_name = self._format_from_filename_only(lower_fn)
                if by_name is not None:
                    return by_name
            if data.startswith((b'#!', b'@echo off', b'function ', b'param(')):
                return (BinaryFormat.SCRIPT, 0.7)

            if b'hsqs' in data[:262144] or b'UBI#' in data[:262144] or b'Compressed ROMFS' in data[:262144]:
                return (BinaryFormat.FIRMWARE, 0.75)
            
            return (BinaryFormat.UNKNOWN, 0.0)

        except Exception as e:
            self.logger.warning(f"Error detecting binary format: {e}")
            return (BinaryFormat.UNKNOWN, 0.0)

    def _looks_like_partition_table(self, data: bytes) -> bool:
        """Detect classic MBR / GPT partition table blobs from raw bytes."""
        if len(data) >= 520 and data[512:520] == self.GPT_MAGIC:
            return True

        if len(data) < 512 or data[510:512] != b"\x55\xaa":
            return False

        entries = data[446:510]
        if len(entries) != 64:
            return False

        non_zero_entries = 0
        for offset in range(0, 64, 16):
            entry = entries[offset:offset + 16]
            partition_type = entry[4]
            start_lba = int.from_bytes(entry[8:12], "little")
            sectors = int.from_bytes(entry[12:16], "little")
            if partition_type == 0 and start_lba == 0 and sectors == 0:
                continue
            non_zero_entries += 1
            if partition_type == 0xEE:
                return True
            if sectors > 0:
                return True

        return non_zero_entries > 0

    def detect_format(self, data: bytes) -> BinaryFormat:
        """
        Detect format from raw bytes.

        alias of detect() that takes raw bytes and returns just the BinaryFormat
        (without confidence) — used by tests and legacy code.

        Args:
            data: Raw binary bytes

        Returns:
            BinaryFormat enum value
        """
        fmt, _ = self.detect(data)
        return fmt.value.upper()  # Returns "PE", "ELF", "APK", "PKG", "UNKNOWN"
    
    def get_parser_class(self, format_type: BinaryFormat):
        """
        Get appropriate parser class for format.
        
        Args:
            format_type: Detected binary format
            
        Returns:
            Parser class
        """
        if format_type == BinaryFormat.PE:
            from .pe_parser import PEParser
            return PEParser
        elif format_type == BinaryFormat.ELF:
            from .elf_parser import ELFParser
            return ELFParser
        elif format_type == BinaryFormat.APK:
            from .apk_parser import APKParser
            return APKParser
        elif format_type == BinaryFormat.PKG:
            from .pkg_parser import PKGParser
            return PKGParser
        elif format_type in {
            BinaryFormat.MACHO,
            BinaryFormat.IPA,
            BinaryFormat.JAR,
            BinaryFormat.OFFICE,
            BinaryFormat.PDF,
            BinaryFormat.SCRIPT,
            BinaryFormat.ARCHIVE,
            BinaryFormat.WASM,
            BinaryFormat.MSI,
            BinaryFormat.ISO,
            BinaryFormat.FIRMWARE,
            BinaryFormat.DEX,
            BinaryFormat.OAT,
            BinaryFormat.VDEX,
        }:
            from .universal_parser import UniversalArtifactParser
            return UniversalArtifactParser
        else:
            raise BinaryParseError(f"No parser available for format: {format_type}")

