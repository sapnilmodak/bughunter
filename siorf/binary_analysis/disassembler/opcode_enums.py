"""
Opcode Enums - Enumerations for Opcode Table

Defines operand types, encoding types, and other enumerations for opcode tables.
"""

from enum import Enum
from typing import List


class OperandType(Enum):
    """Operand type enumeration."""
    REG8 = "r8"      # 8-bit register
    REG16 = "r16"   # 16-bit register
    REG32 = "r32"   # 32-bit register
    REG64 = "r64"   # 64-bit register
    MEM8 = "m8"     # 8-bit memory
    MEM16 = "m16"   # 16-bit memory
    MEM32 = "m32"   # 32-bit memory
    MEM64 = "m64"   # 64-bit memory
    MEM128 = "m128" # 128-bit memory
    MEM256 = "m256" # 256-bit memory
    MEM512 = "m512" # 512-bit memory
    IMM8 = "imm8"   # 8-bit immediate
    IMM16 = "imm16" # 16-bit immediate
    IMM32 = "imm32" # 32-bit immediate
    IMM64 = "imm64" # 64-bit immediate
    REL8 = "rel8"   # 8-bit relative offset
    REL16 = "rel16" # 16-bit relative offset
    REL32 = "rel32" # 32-bit relative offset
    REL64 = "rel64" # 64-bit relative offset
    FAR = "far"     # Far pointer
    M = "M"         # Memory (any size)
    R = "R"         # Register (any size)
    A = "A"         # Accumulator


class EncodingType(Enum):
    """Instruction encoding type."""
    MR = "MR"       # ModR/M: Mod=reg, R/M=operand
    RM = "RM"       # ModR/M: Mod=operand, R/M=reg
    MI = "MI"       # ModR/M: Mod=operand, Immediate
    OI = "OI"       # Opcode + Immediate
    FD = "FD"       # Far direct
    TD = "TD"       # Task direct
    ZO = "ZO"       # Zero operands
    I = "I"         # Immediate only
    D = "D"         # Direct
    A = "A"         # Accumulator
    M = "M"         # Memory
    R = "R"         # Register
    AI = "AI"       # Accumulator + Immediate
    DI = "DI"       # Direct + Immediate
    O = "O"         # Offset


class FlagType(Enum):
    """CPU flag types."""
    ZF = "ZF"       # Zero flag
    CF = "CF"       # Carry flag
    OF = "OF"       # Overflow flag
    SF = "SF"       # Sign flag
    PF = "PF"       # Parity flag
    AF = "AF"       # Auxiliary carry flag
    DF = "DF"       # Direction flag
    IF = "IF"       # Interrupt flag
    TF = "TF"       # Trap flag


class CPUFeature(Enum):
    """CPU feature requirements."""
    I8086 = "8086"
    I186 = "186"
    I286 = "286"
    I386 = "386"
    I486 = "486"
    I586 = "586"
    I686 = "686"
    SSE = "SSE"
    SSE2 = "SSE2"
    SSE3 = "SSE3"
    SSSE3 = "SSSE3"
    SSE4_1 = "SSE4.1"
    SSE4_2 = "SSE4.2"
    AVX = "AVX"
    AVX2 = "AVX2"
    AVX512 = "AVX-512"
    FMA = "FMA"
    AES = "AES"
    SHA = "SHA"
    BMI = "BMI"
    BMI2 = "BMI2"
    TBM = "TBM"
    ADX = "ADX"
    CLMUL = "CLMUL"
    XSAVE = "XSAVE"
    XSAVEOPT = "XSAVEOPT"

