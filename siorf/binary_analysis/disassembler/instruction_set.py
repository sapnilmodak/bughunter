"""
Instruction Set - x86/x64 Instruction Set Definitions

Defines instruction set categories, instruction groups, and metadata.
"""

from typing import Dict, List, Set
from enum import Enum


class InstructionCategory(Enum):
    """Instruction categories."""
    GENERAL_PURPOSE = "general_purpose"
    STRING_OPERATIONS = "string_operations"
    SYSTEM_INSTRUCTIONS = "system_instructions"
    FLOATING_POINT = "floating_point"
    SIMD_SSE = "simd_sse"
    SIMD_SSE2 = "simd_sse2"
    SIMD_SSE3 = "simd_sse3"
    SIMD_SSSE3 = "simd_ssse3"
    SIMD_SSE4_1 = "simd_sse4_1"
    SIMD_SSE4_2 = "simd_sse4_2"
    AVX = "avx"
    AVX2 = "avx2"
    AVX512 = "avx512"
    FMA = "fma"
    AES = "aes"
    SHA = "sha"
    BMI = "bmi"
    TBM = "tbm"
    ADX = "adx"
    CLMUL = "clmul"


class InstructionSet:
    """
    x86/x64 instruction set definitions.
    
    Provides instruction categorization and metadata.
    """
    
    # General Purpose Instructions
    GENERAL_PURPOSE_INSTRUCTIONS: Set[str] = {
        "MOV", "ADD", "SUB", "MUL", "DIV", "INC", "DEC",
        "AND", "OR", "XOR", "NOT", "SHL", "SHR", "ROL", "ROR",
        "CMP", "TEST", "JMP", "CALL", "RET", "PUSH", "POP",
        "LEA", "NOP", "INT", "IRET"
    }
    
    # String Operations
    STRING_INSTRUCTIONS: Set[str] = {
        "MOVS", "CMPS", "SCAS", "LODS", "STOS",
        "REP", "REPE", "REPNE"
    }
    
    # System Instructions
    SYSTEM_INSTRUCTIONS: Set[str] = {
        "SYSCALL", "SYSENTER", "SYSEXIT", "SYSRET",
        "INT", "INTO", "BOUND", "IRET", "IRETD", "IRETQ"
    }
    
    # Floating Point
    FLOATING_POINT_INSTRUCTIONS: Set[str] = {
        "FLD", "FST", "FSTP", "FADD", "FSUB", "FMUL", "FDIV",
        "FCOM", "FCOMP", "FCOMPP", "FTST", "FXAM"
    }
    
    # SSE Instructions
    SSE_INSTRUCTIONS: Set[str] = {
        "MOVAPS", "MOVUPS", "MOVSS", "MOVD", "MOVQ",
        "ADDPS", "SUBPS", "MULPS", "DIVPS",
        "CMPPS", "MAXPS", "MINPS", "SQRTPS"
    }
    
    # SSE2 Instructions
    SSE2_INSTRUCTIONS: Set[str] = {
        "MOVAPD", "MOVUPD", "MOVSD", "MOVDQA", "MOVDQU",
        "ADDPD", "SUBPD", "MULPD", "DIVPD",
        "CMPPD", "MAXPD", "MINPD", "SQRTPD"
    }
    
    # AVX Instructions
    AVX_INSTRUCTIONS: Set[str] = {
        "VMOVAPS", "VMOVUPS", "VMOVAPD", "VMOVUPD",
        "VADDPS", "VSUBPS", "VMULPS", "VDIVPS",
        "VCMPPS", "VMAXPS", "VMINPS", "VSQRTPS"
    }
    
    # AVX2 Instructions
    AVX2_INSTRUCTIONS: Set[str] = {
        "VPADDB", "VPSUBB", "VPMULLW", "VPADDD", "VPSUBD",
        "VPMULLD", "VPSLLD", "VPSRLD", "VPSRAD"
    }
    
    # AVX-512 Instructions
    AVX512_INSTRUCTIONS: Set[str] = {
        "VMOVAPS", "VMOVAPD", "VADDPD", "VSUBPD",
        "VMULPD", "VDIVPD", "VCMPPD", "VMAXPD", "VMINPD"
    }
    
    # AES Instructions
    AES_INSTRUCTIONS: Set[str] = {
        "AESENC", "AESENCLAST", "AESDEC", "AESDECLAST",
        "AESIMC", "AESKEYGENASSIST"
    }
    
    # SHA Instructions
    SHA_INSTRUCTIONS: Set[str] = {
        "SHA1RNDS4", "SHA1NEXTE", "SHA1MSG1", "SHA1MSG2",
        "SHA256RNDS2", "SHA256MSG1", "SHA256MSG2"
    }
    
    # BMI Instructions
    BMI_INSTRUCTIONS: Set[str] = {
        "BLSI", "BLSMSK", "BLSR", "TZCNT", "LZCNT",
        "ANDN", "BEXTR", "PDEP", "PEXT"
    }
    
    @classmethod
    def get_category(cls, mnemonic: str) -> InstructionCategory:
        """
        Get instruction category.
        
        Args:
            mnemonic: Instruction mnemonic
            
        Returns:
            InstructionCategory
        """
        mnemonic_upper = mnemonic.upper()
        
        if mnemonic_upper in cls.GENERAL_PURPOSE_INSTRUCTIONS:
            return InstructionCategory.GENERAL_PURPOSE
        elif mnemonic_upper in cls.STRING_INSTRUCTIONS:
            return InstructionCategory.STRING_OPERATIONS
        elif mnemonic_upper in cls.SYSTEM_INSTRUCTIONS:
            return InstructionCategory.SYSTEM_INSTRUCTIONS
        elif mnemonic_upper in cls.FLOATING_POINT_INSTRUCTIONS:
            return InstructionCategory.FLOATING_POINT
        elif mnemonic_upper in cls.SSE_INSTRUCTIONS:
            return InstructionCategory.SIMD_SSE
        elif mnemonic_upper in cls.SSE2_INSTRUCTIONS:
            return InstructionCategory.SIMD_SSE2
        elif mnemonic_upper in cls.AVX_INSTRUCTIONS:
            return InstructionCategory.AVX
        elif mnemonic_upper in cls.AVX2_INSTRUCTIONS:
            return InstructionCategory.AVX2
        elif mnemonic_upper in cls.AVX512_INSTRUCTIONS:
            return InstructionCategory.AVX512
        elif mnemonic_upper in cls.AES_INSTRUCTIONS:
            return InstructionCategory.AES
        elif mnemonic_upper in cls.SHA_INSTRUCTIONS:
            return InstructionCategory.SHA
        elif mnemonic_upper in cls.BMI_INSTRUCTIONS:
            return InstructionCategory.BMI
        else:
            return InstructionCategory.GENERAL_PURPOSE
    
    @classmethod
    def requires_special_features(cls, mnemonic: str) -> List[str]:
        """
        Get required CPU features for instruction.
        
        Args:
            mnemonic: Instruction mnemonic
            
        Returns:
            List of required CPU features
        """
        features = []
        mnemonic_upper = mnemonic.upper()
        
        if mnemonic_upper in cls.SSE_INSTRUCTIONS:
            features.append("SSE")
        elif mnemonic_upper in cls.SSE2_INSTRUCTIONS:
            features.append("SSE2")
        elif mnemonic_upper in cls.AVX_INSTRUCTIONS:
            features.append("AVX")
        elif mnemonic_upper in cls.AVX2_INSTRUCTIONS:
            features.append("AVX2")
        elif mnemonic_upper in cls.AVX512_INSTRUCTIONS:
            features.append("AVX-512")
        elif mnemonic_upper in cls.AES_INSTRUCTIONS:
            features.append("AES")
        elif mnemonic_upper in cls.SHA_INSTRUCTIONS:
            features.append("SHA")
        elif mnemonic_upper in cls.BMI_INSTRUCTIONS:
            features.append("BMI")
        
        return features
