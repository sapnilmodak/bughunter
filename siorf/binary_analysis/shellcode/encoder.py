"""
Shellcode Encoder - Shellcode Encoding

Encodes shellcode to avoid bad characters and null bytes.
"""

from typing import List, Optional
import base64

from siorf.utils.logger import Logger
from siorf.binary_analysis.models import Shellcode


class ShellcodeEncoder:
    """
    Encode shellcode.
    
    Encodes shellcode using various schemes to avoid bad characters.
    """
    
    def __init__(self):
        """Initialize shellcode encoder."""
        self.logger = Logger.get_logger(__name__)
    
    def encode_xor(self, shellcode: Shellcode, key: int = 0xAA) -> Shellcode:
        """
        XOR encode shellcode.
        
        Args:
            shellcode: Shellcode to encode
            key: XOR key
            
        Returns:
            Encoded shellcode
        """
        encoded = bytes(b ^ key for b in shellcode.bytes)
        
        return Shellcode(
            bytes=encoded,
            length=len(encoded),
            description=f"XOR encoded (key: {hex(key)})",
            platform=shellcode.platform,
            architecture=shellcode.architecture
        )
    
    def encode_rot(self, shellcode: Shellcode, rotation: int = 13) -> Shellcode:
        """ROT encode shellcode."""
        encoded = bytes((b + rotation) & 0xFF for b in shellcode.bytes)
        
        return Shellcode(
            bytes=encoded,
            length=len(encoded),
            description=f"ROT encoded (rotation: {rotation})",
            platform=shellcode.platform,
            architecture=shellcode.architecture
        )
    
    def encode_base64(self, shellcode: Shellcode) -> Shellcode:
        """Base64 encode shellcode."""
        encoded = base64.b64encode(shellcode.bytes)
        
        return Shellcode(
            bytes=encoded,
            length=len(encoded),
            description="Base64 encoded",
            platform=shellcode.platform,
            architecture=shellcode.architecture
        )
    
    def eliminate_null_bytes(self, shellcode: Shellcode) -> Shellcode:
        """Eliminate null bytes from shellcode."""
        # Replace null bytes with NOPs or other safe bytes
        encoded = shellcode.bytes.replace(b'\x00', b'\x90')
        
        return Shellcode(
            bytes=encoded,
            length=len(encoded),
            description="Null bytes eliminated",
            platform=shellcode.platform,
            architecture=shellcode.architecture
        )

