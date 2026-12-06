"""
Opcode Entry - Dataclass for Opcode Table Entries

Defines the complete structure for opcode table entries.
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any
from .opcode_enums import OperandType, EncodingType


@dataclass
class OpcodeEntry:
    """
    Complete opcode table entry.
    
    Contains all metadata for a single instruction opcode.
    """
    mnemonic: str
    operands: List[OperandType]
    encoding: EncodingType
    flags_affected: List[str] = field(default_factory=list)  # ["ZF", "CF", "OF", "SF", "PF", "AF", "DF", "IF", "TF"]
    flags_undefined: List[str] = field(default_factory=list)
    cpu_features: List[str] = field(default_factory=list)  # ["8086", "186", "286", "386", "486", "586", "686", "SSE", "SSE2", "SSE3", "SSSE3", "SSE4.1", "SSE4.2", "AVX", "AVX2", "AVX-512"]
    opcode: int = 0
    extensions: Optional[Dict[int, 'OpcodeEntry']] = None  # ModR/M reg field extensions
    prefix_required: Optional[List[str]] = None  # ["66", "F2", "F3"] for operand size override
    rex_required: bool = False  # Requires REX prefix
    vex_required: bool = False  # Requires VEX prefix
    evex_required: bool = False  # Requires EVEX prefix
    lock_allowed: bool = False  # LOCK prefix allowed
    rep_allowed: bool = False   # REP/REPE/REPNE allowed
    modrm_required: bool = True  # Requires ModR/M byte
    sib_possible: bool = False  # May have SIB byte
    immediate_size: Optional[int] = None  # Immediate operand size in bytes (if present)
    displacement_size: Optional[int] = None  # Displacement size in bytes (if present)
    
    def to_dict(self) -> Dict[str, Any]:
        """
        Convert to dictionary format (for compatibility with existing code).
        
        Returns:
            Dictionary representation
        """
        return {
            "mnemonic": self.mnemonic,
            "operands": [op.value for op in self.operands],
            "encoding": self.encoding.value,
            "flags_affected": self.flags_affected,
            "flags_undefined": self.flags_undefined,
            "cpu_features": self.cpu_features,
            "opcode": self.opcode,
            "prefix_required": self.prefix_required,
            "rex_required": self.rex_required,
            "vex_required": self.vex_required,
            "evex_required": self.evex_required,
            "lock_allowed": self.lock_allowed,
            "rep_allowed": self.rep_allowed,
            "modrm_required": self.modrm_required,
            "sib_possible": self.sib_possible,
            "immediate_size": self.immediate_size,
            "displacement_size": self.displacement_size
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'OpcodeEntry':
        """
        Create from dictionary format.
        
        Args:
            data: Dictionary with opcode entry data
            
        Returns:
            OpcodeEntry object
        """
        # Convert operand strings to OperandType enums
        operands = []
        for op in data.get("operands", []):
            if isinstance(op, str):
                try:
                    operands.append(OperandType(op))
                except ValueError:
                    # Handle legacy format
                    if op.startswith("REGISTER"):
                        size = op.replace("REGISTER", "").strip()
                        if size == "8":
                            operands.append(OperandType.REG8)
                        elif size == "16":
                            operands.append(OperandType.REG16)
                        elif size == "32":
                            operands.append(OperandType.REG32)
                        elif size == "64":
                            operands.append(OperandType.REG64)
                        else:
                            operands.append(OperandType.R)
                    elif op.startswith("MEMORY"):
                        size = op.replace("MEMORY", "").strip()
                        if size == "8":
                            operands.append(OperandType.MEM8)
                        elif size == "16":
                            operands.append(OperandType.MEM16)
                        elif size == "32":
                            operands.append(OperandType.MEM32)
                        elif size == "64":
                            operands.append(OperandType.MEM64)
                        elif size == "128":
                            operands.append(OperandType.MEM128)
                        elif size == "256":
                            operands.append(OperandType.MEM256)
                        elif size == "512":
                            operands.append(OperandType.MEM512)
                        else:
                            operands.append(OperandType.M)
                    elif op.startswith("IMMEDIATE"):
                        size = op.replace("IMMEDIATE", "").strip()
                        if size == "8":
                            operands.append(OperandType.IMM8)
                        elif size == "16":
                            operands.append(OperandType.IMM16)
                        elif size == "32":
                            operands.append(OperandType.IMM32)
                        elif size == "64":
                            operands.append(OperandType.IMM64)
                        else:
                            operands.append(OperandType.IMM32)
                    else:
                        operands.append(OperandType.M)
            else:
                operands.append(op)
        
        # Convert encoding string to EncodingType enum
        encoding_str = data.get("encoding", "MR")
        try:
            encoding = EncodingType(encoding_str)
        except ValueError:
            encoding = EncodingType.MR  # Default
        
        return cls(
            mnemonic=data.get("mnemonic", "UNKNOWN"),
            operands=operands,
            encoding=encoding,
            flags_affected=data.get("flags_affected", []),
            flags_undefined=data.get("flags_undefined", []),
            cpu_features=data.get("cpu_features", []),
            opcode=data.get("opcode", 0),
            prefix_required=data.get("prefix_required"),
            rex_required=data.get("rex_required", False),
            vex_required=data.get("vex_required", False),
            evex_required=data.get("evex_required", False),
            lock_allowed=data.get("lock_allowed", False),
            rep_allowed=data.get("rep_allowed", False),
            modrm_required=data.get("modrm", True),
            sib_possible=data.get("sib_possible", False),
            immediate_size=data.get("immediate_size"),
            displacement_size=data.get("displacement_size")
        )

