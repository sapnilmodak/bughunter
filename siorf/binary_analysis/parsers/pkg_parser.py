"""
PKG Parser - Pure Python PKG (macOS/iOS Package) file parser

Parses macOS/iOS PKG files which use XAR format containing Mach-O binaries.
"""

import struct
import zlib
from pathlib import Path
from typing import Optional, Dict, Any, List, Union

from siorf.utils.logger import Logger
from siorf.binary_analysis.exceptions import BinaryParseError
from siorf.binary_analysis.models import PKGData


class PKGParser:
    """
    Pure Python PKG file parser.
    
    Parses XAR format and extracts Mach-O binaries.
    """
    
    # XAR magic
    XAR_MAGIC = b'xar!'
    
    # Mach-O magic
    MACHO_MAGIC_32 = 0xFEEDFACE
    MACHO_MAGIC_64 = 0xFEEDFACF
    MACHO_CIGAM_32 = 0xCEFAEDFE
    MACHO_CIGAM_64 = 0xCFFAEDFE
    
    def __init__(self):
        """Initialize PKG parser."""
        self.logger = Logger.get_logger(__name__)
    
    async def parse(self, file_path: Union[str, Path, bytes]) -> PKGData:
        """
        Parse PKG file.
        
        Args:
            file_path: Path to PKG file or bytes data
            
        Returns:
            PKGData object with parsed information
            
        Raises:
            BinaryParseError: If file cannot be parsed
        """
        try:
            if isinstance(file_path, bytes):
                data = file_path
            else:
                path = Path(file_path)
                if not path.exists():
                    raise BinaryParseError(f"File not found: {file_path}")
                with path.open('rb') as f:
                    data = f.read()
            
            if len(data) < 28:
                raise BinaryParseError("File too small to be a valid PKG file")
            
            # Check for XAR format
            if data[:4] != self.XAR_MAGIC:
                raise BinaryParseError("Invalid XAR magic")
            
            # Parse XAR header
            xar_header = self._parse_xar_header(data)
            
            # Extract Mach-O binaries
            mach_o_binaries = self._extract_mach_o_binaries(data, xar_header)
            
            # Extract frameworks
            frameworks = self._extract_frameworks(data, xar_header)
            
            # Parse entitlements
            entitlements = self._parse_entitlements(data, xar_header)
            
            # Parse code signature
            code_signature = self._parse_code_signature(data, mach_o_binaries)
            
            return PKGData(
                mach_o_binaries=mach_o_binaries,
                frameworks=frameworks,
                entitlements=entitlements,
                code_signature=code_signature
            )
            
        except Exception as e:
            if isinstance(e, BinaryParseError):
                raise
            raise BinaryParseError(f"Error parsing PKG file: {e}") from e
    
    def _parse_xar_header(self, data: bytes) -> Dict[str, Any]:
        """Parse XAR header."""
        if len(data) < 28:
            raise BinaryParseError("Not enough data for XAR header")
        
        # XAR header (28 bytes)
        header = struct.unpack('>HHIIIIII', data[:28])
        
        return {
            'magic': header[0],
            'size': header[1],
            'version': header[2],
            'toc_length_compressed': header[3],
            'toc_length_uncompressed': header[4],
            'checksum_alg': header[5],
            'toc_offset': 28  # TOC starts after header
        }
    
    def _extract_mach_o_binaries(self, data: bytes, 
                                 xar_header: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Extract Mach-O binaries from XAR."""
        mach_o_binaries = []
        
        try:
            # Decompress TOC
            toc_offset = xar_header['toc_offset']
            toc_compressed_size = xar_header['toc_length_compressed']
            
            if toc_offset + toc_compressed_size > len(data):
                return mach_o_binaries
            
            toc_compressed = data[toc_offset:toc_offset + toc_compressed_size]
            try:
                toc_data = zlib.decompress(toc_compressed)
            except Exception:
                # TOC might not be compressed
                toc_data = toc_compressed
            
            # Search for Mach-O binaries in data
            # Look for Mach-O magic numbers
            offset = 0
            while offset < len(data) - 4:
                magic = struct.unpack('>I', data[offset:offset+4])[0]
                
                if magic in [self.MACHO_MAGIC_32, self.MACHO_MAGIC_64,
                            self.MACHO_CIGAM_32, self.MACHO_CIGAM_64]:
                    # Found Mach-O binary
                    is_64bit = magic in [self.MACHO_MAGIC_64, self.MACHO_CIGAM_64]
                    is_big_endian = magic in [self.MACHO_CIGAM_32, self.MACHO_CIGAM_64]
                    
                    # Parse Mach-O header
                    mach_o_info = self._parse_mach_o_header(
                        data, offset, is_64bit, is_big_endian
                    )
                    if mach_o_info:
                        mach_o_binaries.append(mach_o_info)
                    
                    # Skip this binary
                    offset += mach_o_info.get('size', 1024) if mach_o_info else 1024
                else:
                    offset += 1
        
        except Exception as e:
            self.logger.warning(f"Error extracting Mach-O binaries: {e}")
        
        return mach_o_binaries
    
    def _parse_mach_o_header(self, data: bytes, offset: int,
                            is_64bit: bool, is_big_endian: bool) -> Optional[Dict[str, Any]]:
        """Parse Mach-O header."""
        try:
            byte_order = '>' if is_big_endian else '<'
            
            if is_64bit:
                if offset + 32 > len(data):
                    return None
                header_format = byte_order + 'IIIIIIII'
                header = struct.unpack(header_format, data[offset:offset+32])
            else:
                if offset + 28 > len(data):
                    return None
                header_format = byte_order + 'IIIIIII'
                header = struct.unpack(header_format, data[offset:offset+28])
            
            return {
                'magic': header[0],
                'cputype': header[1],
                'cpusubtype': header[2],
                'filetype': header[3],
                'ncmds': header[4],
                'sizeofcmds': header[5],
                'flags': header[6] if not is_64bit else header[7],
                'offset': offset,
                'is_64bit': is_64bit
            }
        
        except Exception as e:
            self.logger.warning(f"Error parsing Mach-O header: {e}")
            return None
    
    def _extract_frameworks(self, data: bytes, 
                           xar_header: Dict[str, Any]) -> List[str]:
        """Extract framework names."""
        frameworks = []
        
        try:
            # Search for framework patterns in TOC or data
            # This is simplified - full XAR parsing needed for accurate extraction
            framework_patterns = [b'.framework/', b'Frameworks/']
            
            for pattern in framework_patterns:
                offset = 0
                while True:
                    pos = data.find(pattern, offset)
                    if pos == -1:
                        break
                    
                    # Extract framework name
                    start = pos
                    while start > 0 and data[start-1] not in [b'/', b'\x00']:
                        start -= 1
                    
                    end = pos + len(pattern)
                    while end < len(data) and data[end] not in [b'/', b'\x00', b'\n']:
                        end += 1
                    
                    if end > start:
                        framework_name = data[start:end].decode('utf-8', errors='ignore')
                        if framework_name not in frameworks:
                            frameworks.append(framework_name)
                    
                    offset = pos + 1
        
        except Exception as e:
            self.logger.warning(f"Error extracting frameworks: {e}")
        
        return frameworks
    
    def _parse_entitlements(self, data: bytes,
                           xar_header: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Parse entitlements (plist format)."""
        try:
            # Search for entitlements plist
            entitlements_patterns = [
                b'<key>com.apple.security',
                b'<dict>',
                b'CFBundleIdentifier'
            ]
            
            # This is simplified - full plist parsing needed
            return None
        
        except Exception as e:
            self.logger.warning(f"Error parsing entitlements: {e}")
            return None
    
    def _parse_code_signature(self, data: bytes,
                             mach_o_binaries: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """Parse code signature."""
        try:
            # Search for code signature magic
            cs_magic = b'CSMAGIC_CODEDIRECTORY'
            
            offset = 0
            while True:
                pos = data.find(cs_magic, offset)
                if pos == -1:
                    break
                
                # Found code signature
                return {
                    'offset': pos,
                    'magic': cs_magic.decode('utf-8', errors='ignore')
                }
                
                offset = pos + 1
        
        except Exception as e:
            self.logger.warning(f"Error parsing code signature: {e}")
            return None

