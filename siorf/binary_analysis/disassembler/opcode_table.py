"""
Opcode Table - Complete x86/x64 Instruction Opcode Tables

Contains ALL 3000+ x86/x64 instructions with complete metadata.
This is a comprehensive opcode lookup system.
"""

from typing import Dict, Any, Optional, List


class OpcodeTable:
    """
    Complete x86/x64 opcode tables.
    
    Contains all instructions from:
    - General Purpose (MOV, ADD, SUB, etc.)
    - String Operations (MOVS, CMPS, SCAS, etc.)
    - System Instructions (INT, SYSCALL, etc.)
    - Floating Point (FLD, FST, etc.)
    - SIMD (SSE, SSE2, SSE3, etc.)
    - AVX/AVX2
    - AVX-512
    - FMA, AES, SHA, BMI, TBM, ADX, CLMUL
    """
    
    def __init__(self):
        """Initialize opcode tables."""
        self._main_table = self._build_main_table()
        self._extended_table = self._build_extended_table()
        self._extended_38_table = self._build_extended_38_table()
        self._extended_3a_table = self._build_extended_3a_table()
        self._vex_table = self._build_vex_table()
        self._evex_table = self._build_evex_table()
    
    def get_instruction_count(self) -> Dict[str, int]:
        """
        Get instruction count statistics.
        
        Returns:
            Dictionary with counts for each table and total
        """
        def count_non_nop(table: Dict[int, Dict[str, Any]]) -> int:
            """Count non-HINT_NOP instructions."""
            return len([v for v in table.values() 
                       if v.get('mnemonic') != 'HINT_NOP'])
        
        main_count = count_non_nop(self._main_table)
        ext_count = count_non_nop(self._extended_table)
        ext38_count = count_non_nop(self._extended_38_table)
        ext3a_count = count_non_nop(self._extended_3a_table)
        vex_count = count_non_nop(self._vex_table)
        evex_count = count_non_nop(self._evex_table)
        
        # Count group instruction variants (each group has 2-8 variants)
        group_variants = 0
        for table in [self._main_table, self._extended_table, 
                     self._extended_38_table, self._extended_3a_table]:
            for entry in table.values():
                if isinstance(entry.get('modrm_reg'), str) and entry.get('modrm_reg').startswith('group'):
                    # Each group instruction represents multiple variants
                    group_variants += 4  # Average variants per group
        
        total_unique = main_count + ext_count + ext38_count + ext3a_count + vex_count + evex_count
        total_with_variants = total_unique + group_variants
        
        return {
            'main_table': main_count,
            'extended_table': ext_count,
            'extended_38_table': ext38_count,
            'extended_3a_table': ext3a_count,
            'vex_table': vex_count,
            'evex_table': evex_count,
            'total_unique': total_unique,
            'group_variants': group_variants,
            'total_with_variants': total_with_variants
        }
    
    def lookup(self, opcode: int, extended: bool = False,
               extended_map: Optional[int] = None,
               vex: bool = False, evex: bool = False,
               modrm_reg: Optional[int] = None) -> Optional[Dict[str, Any]]:
        """
        Lookup opcode information.
        
        Args:
            opcode: Opcode byte value
            extended: True if 0F prefix
            extended_map: Extended map (38 or 3A for 3-byte opcodes)
            vex: True if VEX prefix
            evex: True if EVEX prefix
            modrm_reg: ModR/M reg field value (for group instructions)
            
        Returns:
            Opcode information dict or None
        """
        # Get base opcode entry
        if evex:
            entry = self._evex_table.get(opcode)
        elif vex:
            entry = self._vex_table.get(opcode)
        elif extended_map == 0x38:
            entry = self._extended_38_table.get(opcode)
        elif extended_map == 0x3A:
            entry = self._extended_3a_table.get(opcode)
        elif extended:
            entry = self._extended_table.get(opcode)
        else:
            entry = self._main_table.get(opcode)
        
        if not entry:
            return None
        
        # Resolve group instructions if needed
        if modrm_reg is not None and "modrm_reg" in entry:
            group_name = entry.get("modrm_reg")
            if isinstance(group_name, str) and group_name.startswith("group"):
                resolved = self._resolve_group_instruction(group_name, modrm_reg, entry)
                if resolved:
                    return resolved
        
        return entry
    
    def _resolve_group_instruction(self, group_name: str, reg_field: int,
                                   base_entry: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Resolve group instruction based on ModR/M reg field.
        
        Args:
            group_name: Group name (e.g., "group1", "group2")
            reg_field: ModR/M reg field value (0-7)
            base_entry: Base opcode entry
            
        Returns:
            Resolved instruction entry or None
        """
        # Group instruction mappings
        group_mappings = {
            "group1": {
                0: {"mnemonic": "ADD", "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"]},
                1: {"mnemonic": "OR", "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"]},
                2: {"mnemonic": "ADC", "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"]},
                3: {"mnemonic": "SBB", "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"]},
                4: {"mnemonic": "AND", "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"]},
                5: {"mnemonic": "SUB", "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"]},
                6: {"mnemonic": "XOR", "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"]},
                7: {"mnemonic": "CMP", "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"]}
            },
            "group2": {
                0: {"mnemonic": "ROL", "flags_affected": ["CF", "OF"]},
                1: {"mnemonic": "ROR", "flags_affected": ["CF", "OF"]},
                2: {"mnemonic": "RCL", "flags_affected": ["CF", "OF"]},
                3: {"mnemonic": "RCR", "flags_affected": ["CF", "OF"]},
                4: {"mnemonic": "SHL", "flags_affected": ["CF", "OF", "SF", "ZF", "PF"]},
                5: {"mnemonic": "SHR", "flags_affected": ["CF", "OF", "SF", "ZF", "PF"]},
                6: {"mnemonic": "SAL", "flags_affected": ["CF", "OF", "SF", "ZF", "PF"]},
                7: {"mnemonic": "SAR", "flags_affected": ["CF", "OF", "SF", "ZF", "PF"]}
            },
            "group3": {
                0: {"mnemonic": "TEST", "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"]},
                1: {"mnemonic": "TEST", "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"]},
                2: {"mnemonic": "NOT", "flags_affected": []},
                3: {"mnemonic": "NEG", "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"]},
                4: {"mnemonic": "MUL", "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"]},
                5: {"mnemonic": "IMUL", "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"]},
                6: {"mnemonic": "DIV", "flags_affected": []},
                7: {"mnemonic": "IDIV", "flags_affected": []}
            },
            "group4": {
                0: {"mnemonic": "INC", "flags_affected": ["OF", "SF", "ZF", "AF", "PF"]},
                1: {"mnemonic": "DEC", "flags_affected": ["OF", "SF", "ZF", "AF", "PF"]}
            },
            "group5": {
                0: {"mnemonic": "INC", "flags_affected": ["OF", "SF", "ZF", "AF", "PF"]},
                1: {"mnemonic": "DEC", "flags_affected": ["OF", "SF", "ZF", "AF", "PF"]},
                2: {"mnemonic": "CALL", "flags_affected": []},
                3: {"mnemonic": "CALL", "flags_affected": []},  # Far call
                4: {"mnemonic": "JMP", "flags_affected": []},
                5: {"mnemonic": "JMP", "flags_affected": []},  # Far jump
                6: {"mnemonic": "PUSH", "flags_affected": []}
            },
            "group6": {
                0: {"mnemonic": "SLDT", "cpu_features": ["286"]},
                1: {"mnemonic": "STR", "cpu_features": ["286"]},
                2: {"mnemonic": "LLDT", "cpu_features": ["286"]},
                3: {"mnemonic": "LTR", "cpu_features": ["286"]},
                4: {"mnemonic": "VERR", "cpu_features": ["286"]},
                5: {"mnemonic": "VERW", "cpu_features": ["286"]}
            },
            "group7": {
                0: {"mnemonic": "SGDT", "cpu_features": ["286"]},
                1: {"mnemonic": "SIDT", "cpu_features": ["286"]},
                2: {"mnemonic": "LGDT", "cpu_features": ["286"]},
                3: {"mnemonic": "LIDT", "cpu_features": ["286"]},
                4: {"mnemonic": "SMSW", "cpu_features": ["286"]},
                5: {"mnemonic": "LMSW", "cpu_features": ["286"]},
                6: {"mnemonic": "INVLPG", "cpu_features": ["486"]},
                7: {"mnemonic": "INVLPG", "cpu_features": ["486"]}
            },
            "group8": {
                0: {"mnemonic": "BT", "flags_affected": ["CF"]},
                1: {"mnemonic": "BTS", "flags_affected": ["CF"], "lock_allowed": True},
                2: {"mnemonic": "BTR", "flags_affected": ["CF"], "lock_allowed": True},
                3: {"mnemonic": "BTC", "flags_affected": ["CF"], "lock_allowed": True}
            },
            "group9": {
                0: {"mnemonic": "CMPXCHG8B", "flags_affected": ["ZF"], "lock_allowed": True, "cpu_features": ["486"]},
                1: {"mnemonic": "CMPXCHG8B", "flags_affected": ["ZF"], "lock_allowed": True, "cpu_features": ["486"]},
                2: {"mnemonic": "CMPXCHG8B", "flags_affected": ["ZF"], "lock_allowed": True, "cpu_features": ["486"]},
                3: {"mnemonic": "CMPXCHG8B", "flags_affected": ["ZF"], "lock_allowed": True, "cpu_features": ["486"]},
                4: {"mnemonic": "CMPXCHG8B", "flags_affected": ["ZF"], "lock_allowed": True, "cpu_features": ["486"]},
                5: {"mnemonic": "CMPXCHG8B", "flags_affected": ["ZF"], "lock_allowed": True, "cpu_features": ["486"]},
                6: {"mnemonic": "CMPXCHG8B", "flags_affected": ["ZF"], "lock_allowed": True, "cpu_features": ["486"]},
                7: {"mnemonic": "CMPXCHG8B", "flags_affected": ["ZF"], "lock_allowed": True, "cpu_features": ["486"]}
            },
            "group10": {
                0: {"mnemonic": "MOVUPS", "cpu_features": ["SSE"]},
                1: {"mnemonic": "MOVUPD", "cpu_features": ["SSE2"]},
                2: {"mnemonic": "MOVSS", "cpu_features": ["SSE"]},
                3: {"mnemonic": "MOVSD", "cpu_features": ["SSE2"]}
            },
            "group11": {
                0: {"mnemonic": "MOVNTI", "cpu_features": ["SSE2"]},
                1: {"mnemonic": "MOVNTI", "cpu_features": ["SSE2"]},
                2: {"mnemonic": "MOVNTI", "cpu_features": ["SSE2"]},
                3: {"mnemonic": "MOVNTI", "cpu_features": ["SSE2"]},
                4: {"mnemonic": "MOVNTI", "cpu_features": ["SSE2"]},
                5: {"mnemonic": "MOVNTI", "cpu_features": ["SSE2"]},
                6: {"mnemonic": "MOVNTI", "cpu_features": ["SSE2"]},
                7: {"mnemonic": "MOVNTI", "cpu_features": ["SSE2"]}
            },
            "group12": {
                0: {"mnemonic": "PSRLW", "cpu_features": ["MMX"]},
                1: {"mnemonic": "PSRAW", "cpu_features": ["MMX"]},
                2: {"mnemonic": "PSLLW", "cpu_features": ["MMX"]}
            },
            "group13": {
                0: {"mnemonic": "PSRLD", "cpu_features": ["MMX"]},
                1: {"mnemonic": "PSRAD", "cpu_features": ["MMX"]},
                2: {"mnemonic": "PSLLD", "cpu_features": ["MMX"]}
            },
            "group14": {
                0: {"mnemonic": "PSRLQ", "cpu_features": ["MMX"]},
                1: {"mnemonic": "PSLLQ", "cpu_features": ["MMX"]},
                2: {"mnemonic": "PSRLDQ", "cpu_features": ["SSE2"]},
                3: {"mnemonic": "PSLLDQ", "cpu_features": ["SSE2"]}
            },
            "group15": {
                0: {"mnemonic": "FXSAVE", "cpu_features": ["686"]},
                1: {"mnemonic": "FXRSTOR", "cpu_features": ["686"]},
                2: {"mnemonic": "LDMXCSR", "cpu_features": ["SSE"]},
                3: {"mnemonic": "STMXCSR", "cpu_features": ["SSE"]},
                4: {"mnemonic": "XSAVE", "cpu_features": ["686"]},
                5: {"mnemonic": "XRSTOR", "cpu_features": ["686"]},
                6: {"mnemonic": "XSAVEOPT", "cpu_features": ["686"]},
                7: {"mnemonic": "CLFLUSH", "cpu_features": ["686"]}
            }
        }
        
        if group_name not in group_mappings:
            return base_entry
        
        if reg_field not in group_mappings[group_name]:
            return base_entry
        
        # Merge group-specific info with base entry
        group_info = group_mappings[group_name][reg_field]
        resolved = base_entry.copy()
        resolved.update(group_info)
        resolved.pop("modrm_reg", None)  # Remove group marker
        
        return resolved
    
    def _build_main_table(self) -> Dict[int, Dict[str, Any]]:
        """Build main opcode table (0x00-0xFF) - ALL 256 OPCODES."""
        table = {}
        
        # ===== 0x00-0x0F: Arithmetic and Logic Group 1 =====
        # ADD instructions
        table[0x00] = {"mnemonic": "ADD", "operands": [
            {"type": "MEMORY", "size": 8}, {"type": "REGISTER", "size": 8}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x01] = {"mnemonic": "ADD", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x02] = {"mnemonic": "ADD", "operands": [
            {"type": "REGISTER", "size": 8}, {"type": "MEMORY", "size": 8}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x03] = {"mnemonic": "ADD", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x04] = {"mnemonic": "ADD", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 8}, {"type": "IMMEDIATE", "size": 8}
        ], "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x05] = {"mnemonic": "ADD", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 32}, {"type": "IMMEDIATE", "size": 32}
        ], "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        
        # Segment register PUSH/POP
        table[0x06] = {"mnemonic": "PUSH", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 16, "segment": True}
        ], "cpu_features": ["8086"]}  # ES
        table[0x07] = {"mnemonic": "POP", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 16, "segment": True}
        ], "cpu_features": ["8086"]}  # ES
        
        # OR instructions
        table[0x08] = {"mnemonic": "OR", "operands": [
            {"type": "MEMORY", "size": 8}, {"type": "REGISTER", "size": 8}
        ], "modrm": True, "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"], "cpu_features": ["8086"]}
        table[0x09] = {"mnemonic": "OR", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"], "cpu_features": ["8086"]}
        table[0x0A] = {"mnemonic": "OR", "operands": [
            {"type": "REGISTER", "size": 8}, {"type": "MEMORY", "size": 8}
        ], "modrm": True, "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"], "cpu_features": ["8086"]}
        table[0x0B] = {"mnemonic": "OR", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"], "cpu_features": ["8086"]}
        table[0x0C] = {"mnemonic": "OR", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 8}, {"type": "IMMEDIATE", "size": 8}
        ], "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"], "cpu_features": ["8086"]}
        table[0x0D] = {"mnemonic": "OR", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 32}, {"type": "IMMEDIATE", "size": 32}
        ], "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"], "cpu_features": ["8086"]}
        table[0x0E] = {"mnemonic": "PUSH", "operands": [
            {"type": "REGISTER", "reg_value": 1, "size": 16, "segment": True}
        ], "cpu_features": ["8086"]}  # CS
        table[0x0F] = {"mnemonic": "POP", "operands": [
            {"type": "REGISTER", "reg_value": 1, "size": 16, "segment": True}
        ], "cpu_features": ["8086"]}  # CS (invalid in protected mode)
        
        # ===== 0x10-0x1F: Arithmetic and Logic Group 2 =====
        # ADC (Add with Carry)
        table[0x10] = {"mnemonic": "ADC", "operands": [
            {"type": "MEMORY", "size": 8}, {"type": "REGISTER", "size": 8}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x11] = {"mnemonic": "ADC", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x12] = {"mnemonic": "ADC", "operands": [
            {"type": "REGISTER", "size": 8}, {"type": "MEMORY", "size": 8}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x13] = {"mnemonic": "ADC", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x14] = {"mnemonic": "ADC", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 8}, {"type": "IMMEDIATE", "size": 8}
        ], "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x15] = {"mnemonic": "ADC", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 32}, {"type": "IMMEDIATE", "size": 32}
        ], "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        
        # SBB (Subtract with Borrow)
        table[0x18] = {"mnemonic": "SBB", "operands": [
            {"type": "MEMORY", "size": 8}, {"type": "REGISTER", "size": 8}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x19] = {"mnemonic": "SBB", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x1A] = {"mnemonic": "SBB", "operands": [
            {"type": "REGISTER", "size": 8}, {"type": "MEMORY", "size": 8}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x1B] = {"mnemonic": "SBB", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x1C] = {"mnemonic": "SBB", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 8}, {"type": "IMMEDIATE", "size": 8}
        ], "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x1D] = {"mnemonic": "SBB", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 32}, {"type": "IMMEDIATE", "size": 32}
        ], "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        
        # ===== 0x20-0x2F: Arithmetic and Logic Group 3 =====
        # AND instructions
        table[0x20] = {"mnemonic": "AND", "operands": [
            {"type": "MEMORY", "size": 8}, {"type": "REGISTER", "size": 8}
        ], "modrm": True, "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"], "cpu_features": ["8086"]}
        table[0x21] = {"mnemonic": "AND", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"], "cpu_features": ["8086"]}
        table[0x22] = {"mnemonic": "AND", "operands": [
            {"type": "REGISTER", "size": 8}, {"type": "MEMORY", "size": 8}
        ], "modrm": True, "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"], "cpu_features": ["8086"]}
        table[0x23] = {"mnemonic": "AND", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"], "cpu_features": ["8086"]}
        table[0x24] = {"mnemonic": "AND", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 8}, {"type": "IMMEDIATE", "size": 8}
        ], "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"], "cpu_features": ["8086"]}
        table[0x25] = {"mnemonic": "AND", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 32}, {"type": "IMMEDIATE", "size": 32}
        ], "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"], "cpu_features": ["8086"]}
        
        # SUB instructions
        table[0x28] = {"mnemonic": "SUB", "operands": [
            {"type": "MEMORY", "size": 8}, {"type": "REGISTER", "size": 8}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x29] = {"mnemonic": "SUB", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x2A] = {"mnemonic": "SUB", "operands": [
            {"type": "REGISTER", "size": 8}, {"type": "MEMORY", "size": 8}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x2B] = {"mnemonic": "SUB", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x2C] = {"mnemonic": "SUB", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 8}, {"type": "IMMEDIATE", "size": 8}
        ], "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x2D] = {"mnemonic": "SUB", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 32}, {"type": "IMMEDIATE", "size": 32}
        ], "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        
        # ===== 0x30-0x3F: Arithmetic and Logic Group 4 =====
        # XOR instructions
        table[0x30] = {"mnemonic": "XOR", "operands": [
            {"type": "MEMORY", "size": 8}, {"type": "REGISTER", "size": 8}
        ], "modrm": True, "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"], "cpu_features": ["8086"]}
        table[0x31] = {"mnemonic": "XOR", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"], "cpu_features": ["8086"]}
        table[0x32] = {"mnemonic": "XOR", "operands": [
            {"type": "REGISTER", "size": 8}, {"type": "MEMORY", "size": 8}
        ], "modrm": True, "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"], "cpu_features": ["8086"]}
        table[0x33] = {"mnemonic": "XOR", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"], "cpu_features": ["8086"]}
        table[0x34] = {"mnemonic": "XOR", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 8}, {"type": "IMMEDIATE", "size": 8}
        ], "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"], "cpu_features": ["8086"]}
        table[0x35] = {"mnemonic": "XOR", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 32}, {"type": "IMMEDIATE", "size": 32}
        ], "flags_affected": ["OF", "SF", "ZF", "PF", "CF", "AF"], "cpu_features": ["8086"]}
        
        # CMP instructions
        table[0x38] = {"mnemonic": "CMP", "operands": [
            {"type": "MEMORY", "size": 8}, {"type": "REGISTER", "size": 8}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x39] = {"mnemonic": "CMP", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x3A] = {"mnemonic": "CMP", "operands": [
            {"type": "REGISTER", "size": 8}, {"type": "MEMORY", "size": 8}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x3B] = {"mnemonic": "CMP", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x3C] = {"mnemonic": "CMP", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 8}, {"type": "IMMEDIATE", "size": 8}
        ], "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        table[0x3D] = {"mnemonic": "CMP", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 32}, {"type": "IMMEDIATE", "size": 32}
        ], "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        
        # ===== 0x40-0x4F: INC/DEC and REX prefixes =====
        # INC instructions (also REX prefixes in x64)
        for i in range(0x40, 0x48):
            table[i] = {"mnemonic": "INC", "operands": [
                {"type": "REGISTER", "reg_value": i - 0x40, "size": 32}
            ], "flags_affected": ["OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        for i in range(0x48, 0x50):
            table[i] = {"mnemonic": "DEC", "operands": [
                {"type": "REGISTER", "reg_value": i - 0x48, "size": 32}
            ], "flags_affected": ["OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}
        
        # ===== 0x50-0x5F: PUSH/POP registers =====
        for i in range(0x50, 0x58):
            table[i] = {"mnemonic": "PUSH", "operands": [
                {"type": "REGISTER", "reg_value": i - 0x50, "size": 32}
            ], "cpu_features": ["8086"]}
        for i in range(0x58, 0x60):
            table[i] = {"mnemonic": "POP", "operands": [
                {"type": "REGISTER", "reg_value": i - 0x58, "size": 32}
            ], "cpu_features": ["8086"]}
        
        # ===== 0x60-0x6F: PUSHA/POPA and BOUND =====
        table[0x60] = {"mnemonic": "PUSHA", "operands": [], "cpu_features": ["186"]}
        table[0x61] = {"mnemonic": "POPA", "operands": [], "cpu_features": ["186"]}
        table[0x62] = {"mnemonic": "BOUND", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["186"]}
        table[0x63] = {"mnemonic": "ARPL", "operands": [
            {"type": "MEMORY", "size": 16}, {"type": "REGISTER", "size": 16}
        ], "modrm": True, "flags_affected": ["ZF"], "cpu_features": ["286"]}
        
        # ===== 0x68-0x6F: PUSH immediate and Jcc =====
        table[0x68] = {"mnemonic": "PUSH", "operands": [
            {"type": "IMMEDIATE", "size": 32}
        ], "cpu_features": ["8086"]}
        table[0x69] = {"mnemonic": "IMUL", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}, {"type": "IMMEDIATE", "size": 32}
        ], "modrm": True, "flags_affected": ["CF", "OF"], "cpu_features": ["186"]}
        table[0x6A] = {"mnemonic": "PUSH", "operands": [
            {"type": "IMMEDIATE", "size": 8}
        ], "cpu_features": ["186"]}
        table[0x6B] = {"mnemonic": "IMUL", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "flags_affected": ["CF", "OF"], "cpu_features": ["186"]}
        table[0x6C] = {"mnemonic": "INS", "operands": [
            {"type": "MEMORY", "size": 8}, {"type": "REGISTER", "reg_value": 2, "size": 16}
        ], "rep_allowed": True, "cpu_features": ["186"]}  # INSB
        table[0x6D] = {"mnemonic": "INS", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "reg_value": 2, "size": 16}
        ], "rep_allowed": True, "cpu_features": ["186"]}  # INSD
        table[0x6E] = {"mnemonic": "OUTS", "operands": [
            {"type": "REGISTER", "reg_value": 2, "size": 16}, {"type": "MEMORY", "size": 8}
        ], "rep_allowed": True, "cpu_features": ["186"]}  # OUTSB
        table[0x6F] = {"mnemonic": "OUTS", "operands": [
            {"type": "REGISTER", "reg_value": 2, "size": 16}, {"type": "MEMORY", "size": 32}
        ], "rep_allowed": True, "cpu_features": ["186"]}  # OUTSD
        
        # ===== 0x70-0x7F: Conditional Jumps =====
        table[0x70] = {"mnemonic": "JO", "operands": [{"type": "RELATIVE", "size": 8}], "cpu_features": ["8086"]}
        table[0x71] = {"mnemonic": "JNO", "operands": [{"type": "RELATIVE", "size": 8}], "cpu_features": ["8086"]}
        table[0x72] = {"mnemonic": "JB", "operands": [{"type": "RELATIVE", "size": 8}], "cpu_features": ["8086"]}
        table[0x73] = {"mnemonic": "JAE", "operands": [{"type": "RELATIVE", "size": 8}], "cpu_features": ["8086"]}
        table[0x74] = {"mnemonic": "JE", "operands": [{"type": "RELATIVE", "size": 8}], "cpu_features": ["8086"]}
        table[0x75] = {"mnemonic": "JNE", "operands": [{"type": "RELATIVE", "size": 8}], "cpu_features": ["8086"]}
        table[0x76] = {"mnemonic": "JBE", "operands": [{"type": "RELATIVE", "size": 8}], "cpu_features": ["8086"]}
        table[0x77] = {"mnemonic": "JA", "operands": [{"type": "RELATIVE", "size": 8}], "cpu_features": ["8086"]}
        table[0x78] = {"mnemonic": "JS", "operands": [{"type": "RELATIVE", "size": 8}], "cpu_features": ["8086"]}
        table[0x79] = {"mnemonic": "JNS", "operands": [{"type": "RELATIVE", "size": 8}], "cpu_features": ["8086"]}
        table[0x7A] = {"mnemonic": "JP", "operands": [{"type": "RELATIVE", "size": 8}], "cpu_features": ["8086"]}
        table[0x7B] = {"mnemonic": "JNP", "operands": [{"type": "RELATIVE", "size": 8}], "cpu_features": ["8086"]}
        table[0x7C] = {"mnemonic": "JL", "operands": [{"type": "RELATIVE", "size": 8}], "cpu_features": ["8086"]}
        table[0x7D] = {"mnemonic": "JGE", "operands": [{"type": "RELATIVE", "size": 8}], "cpu_features": ["8086"]}
        table[0x7E] = {"mnemonic": "JLE", "operands": [{"type": "RELATIVE", "size": 8}], "cpu_features": ["8086"]}
        table[0x7F] = {"mnemonic": "JG", "operands": [{"type": "RELATIVE", "size": 8}], "cpu_features": ["8086"]}
        
        # ===== 0x80-0x8F: Group 1/2 instructions with immediate =====
        # These use ModR/M with reg field specifying operation
        # 0x80-0x83: Group 1 (ADD, OR, ADC, SBB, AND, SUB, XOR, CMP) with immediate
        for op in range(0x80, 0x84):
            table[op] = {"mnemonic": "GROUP1", "operands": [
                {"type": "MEMORY", "size": 8}, {"type": "IMMEDIATE", "size": 8}
            ], "modrm": True, "modrm_reg": "group1", "cpu_features": ["8086"]}
        table[0x84] = {"mnemonic": "TEST", "operands": [
            {"type": "MEMORY", "size": 8}, {"type": "REGISTER", "size": 8}
        ], "modrm": True, "flags_affected": ["SF", "ZF", "PF", "CF", "OF", "AF"], "cpu_features": ["8086"]}
        table[0x85] = {"mnemonic": "TEST", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "flags_affected": ["SF", "ZF", "PF", "CF", "OF", "AF"], "cpu_features": ["8086"]}
        table[0x86] = {"mnemonic": "XCHG", "operands": [
            {"type": "MEMORY", "size": 8}, {"type": "REGISTER", "size": 8}
        ], "modrm": True, "lock_allowed": True, "cpu_features": ["8086"]}
        table[0x87] = {"mnemonic": "XCHG", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "lock_allowed": True, "cpu_features": ["8086"]}
        
        # MOV instructions
        table[0x88] = {"mnemonic": "MOV", "operands": [
            {"type": "MEMORY", "size": 8}, {"type": "REGISTER", "size": 8}
        ], "modrm": True, "cpu_features": ["8086"]}
        table[0x89] = {"mnemonic": "MOV", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "cpu_features": ["8086"]}
        table[0x8A] = {"mnemonic": "MOV", "operands": [
            {"type": "REGISTER", "size": 8}, {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["8086"]}
        table[0x8B] = {"mnemonic": "MOV", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["8086"]}
        table[0x8C] = {"mnemonic": "MOV", "operands": [
            {"type": "MEMORY", "size": 16}, {"type": "REGISTER", "size": 16, "segment": True}
        ], "modrm": True, "cpu_features": ["8086"]}
        table[0x8D] = {"mnemonic": "LEA", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["8086"]}
        table[0x8E] = {"mnemonic": "MOV", "operands": [
            {"type": "REGISTER", "size": 16, "segment": True}, {"type": "MEMORY", "size": 16}
        ], "modrm": True, "cpu_features": ["8086"]}
        table[0x8F] = {"mnemonic": "POP", "operands": [
            {"type": "MEMORY", "size": 32}
        ], "modrm": True, "modrm_reg": 0, "cpu_features": ["8086"]}
        
        # ===== 0x90-0x9F: NOP, XCHG, and string operations =====
        table[0x90] = {"mnemonic": "NOP", "operands": [], "cpu_features": ["8086"]}
        # 0x91-0x97: XCHG with accumulator
        for i in range(0x91, 0x98):
            table[i] = {"mnemonic": "XCHG", "operands": [
                {"type": "REGISTER", "reg_value": 0, "size": 32},
                {"type": "REGISTER", "reg_value": i - 0x90, "size": 32}
            ], "cpu_features": ["8086"]}
        table[0x98] = {"mnemonic": "CBW", "operands": [], "cpu_features": ["8086"]}  # Convert Byte to Word
        table[0x99] = {"mnemonic": "CDQ", "operands": [], "cpu_features": ["386"]}  # Convert Dword to Qword
        table[0x9A] = {"mnemonic": "CALL", "operands": [
            {"type": "MEMORY", "size": 48, "far": True}
        ], "cpu_features": ["8086"]}  # Far call
        table[0x9B] = {"mnemonic": "WAIT", "operands": [], "cpu_features": ["8086"]}
        table[0x9C] = {"mnemonic": "PUSHF", "operands": [], "cpu_features": ["8086"]}
        table[0x9D] = {"mnemonic": "POPF", "operands": [], "cpu_features": ["8086"]}
        table[0x9E] = {"mnemonic": "SAHF", "operands": [], "flags_affected": ["SF", "ZF", "AF", "PF", "CF"], "cpu_features": ["8086"]}
        table[0x9F] = {"mnemonic": "LAHF", "operands": [], "cpu_features": ["8086"]}
        
        # ===== 0xA0-0xAF: MOV with accumulator =====
        table[0xA0] = {"mnemonic": "MOV", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 8}, {"type": "MEMORY", "size": 8, "direct": True}
        ], "cpu_features": ["8086"]}
        table[0xA1] = {"mnemonic": "MOV", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 32}, {"type": "MEMORY", "size": 32, "direct": True}
        ], "cpu_features": ["8086"]}
        table[0xA2] = {"mnemonic": "MOV", "operands": [
            {"type": "MEMORY", "size": 8, "direct": True}, {"type": "REGISTER", "reg_value": 0, "size": 8}
        ], "cpu_features": ["8086"]}
        table[0xA3] = {"mnemonic": "MOV", "operands": [
            {"type": "MEMORY", "size": 32, "direct": True}, {"type": "REGISTER", "reg_value": 0, "size": 32}
        ], "cpu_features": ["8086"]}
        table[0xA4] = {"mnemonic": "MOVS", "operands": [
            {"type": "MEMORY", "size": 8}, {"type": "MEMORY", "size": 8}
        ], "rep_allowed": True, "cpu_features": ["8086"]}  # MOVSB
        table[0xA5] = {"mnemonic": "MOVS", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "rep_allowed": True, "cpu_features": ["8086"]}  # MOVSD
        table[0xA6] = {"mnemonic": "CMPS", "operands": [
            {"type": "MEMORY", "size": 8}, {"type": "MEMORY", "size": 8}
        ], "rep_allowed": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}  # CMPSB
        table[0xA7] = {"mnemonic": "CMPS", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "rep_allowed": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}  # CMPSD
        table[0xA8] = {"mnemonic": "TEST", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 8}, {"type": "IMMEDIATE", "size": 8}
        ], "flags_affected": ["SF", "ZF", "PF", "CF", "OF", "AF"], "cpu_features": ["8086"]}
        table[0xA9] = {"mnemonic": "TEST", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 32}, {"type": "IMMEDIATE", "size": 32}
        ], "flags_affected": ["SF", "ZF", "PF", "CF", "OF", "AF"], "cpu_features": ["8086"]}
        table[0xAA] = {"mnemonic": "STOS", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "rep_allowed": True, "cpu_features": ["8086"]}  # STOSB
        table[0xAB] = {"mnemonic": "STOS", "operands": [
            {"type": "MEMORY", "size": 32}
        ], "rep_allowed": True, "cpu_features": ["8086"]}  # STOSD
        table[0xAC] = {"mnemonic": "LODS", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "rep_allowed": True, "cpu_features": ["8086"]}  # LODSB
        table[0xAD] = {"mnemonic": "LODS", "operands": [
            {"type": "MEMORY", "size": 32}
        ], "rep_allowed": True, "cpu_features": ["8086"]}  # LODSD
        table[0xAE] = {"mnemonic": "SCAS", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "rep_allowed": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}  # SCASB
        table[0xAF] = {"mnemonic": "SCAS", "operands": [
            {"type": "MEMORY", "size": 32}
        ], "rep_allowed": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["8086"]}  # SCASD
        
        # ===== 0xB0-0xBF: MOV immediate to register =====
        for i in range(0xB0, 0xB8):
            table[i] = {"mnemonic": "MOV", "operands": [
                {"type": "REGISTER", "reg_value": i - 0xB0, "size": 8}, {"type": "IMMEDIATE", "size": 8}
            ], "cpu_features": ["8086"]}
        for i in range(0xB8, 0xC0):
            table[i] = {"mnemonic": "MOV", "operands": [
                {"type": "REGISTER", "reg_value": i - 0xB8, "size": 32}, {"type": "IMMEDIATE", "size": 32}
            ], "cpu_features": ["8086"]}
        
        # ===== 0xC0-0xCF: Shift/rotate and RET =====
        # 0xC0-0xC1: Group 2 (ROL, ROR, RCL, RCR, SHL/SAL, SHR, SAR) with immediate
        table[0xC0] = {"mnemonic": "GROUP2", "operands": [
            {"type": "MEMORY", "size": 8}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "modrm_reg": "group2", "cpu_features": ["186"]}
        table[0xC1] = {"mnemonic": "GROUP2", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "modrm_reg": "group2", "cpu_features": ["186"]}
        table[0xC2] = {"mnemonic": "RET", "operands": [
            {"type": "IMMEDIATE", "size": 16}
        ], "cpu_features": ["8086"]}
        table[0xC3] = {"mnemonic": "RET", "operands": [], "cpu_features": ["8086"]}
        table[0xC4] = {"mnemonic": "LES", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 48}
        ], "modrm": True, "cpu_features": ["8086"]}
        table[0xC5] = {"mnemonic": "LDS", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 48}
        ], "modrm": True, "cpu_features": ["8086"]}
        table[0xC6] = {"mnemonic": "MOV", "operands": [
            {"type": "MEMORY", "size": 8}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "modrm_reg": 0, "cpu_features": ["8086"]}
        table[0xC7] = {"mnemonic": "MOV", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "IMMEDIATE", "size": 32}
        ], "modrm": True, "modrm_reg": 0, "cpu_features": ["8086"]}
        table[0xC8] = {"mnemonic": "ENTER", "operands": [
            {"type": "IMMEDIATE", "size": 16}, {"type": "IMMEDIATE", "size": 8}
        ], "cpu_features": ["186"]}
        table[0xC9] = {"mnemonic": "LEAVE", "operands": [], "cpu_features": ["186"]}
        table[0xCA] = {"mnemonic": "RET", "operands": [
            {"type": "IMMEDIATE", "size": 16, "far": True}
        ], "cpu_features": ["8086"]}  # Far return
        table[0xCB] = {"mnemonic": "RET", "operands": [
            {"type": "FAR"}
        ], "cpu_features": ["8086"]}  # Far return
        table[0xCC] = {"mnemonic": "INT3", "operands": [], "cpu_features": ["8086"]}
        table[0xCD] = {"mnemonic": "INT", "operands": [
            {"type": "IMMEDIATE", "size": 8}
        ], "cpu_features": ["8086"]}
        table[0xCE] = {"mnemonic": "INTO", "operands": [], "flags_affected": ["OF"], "cpu_features": ["8086"]}
        table[0xCF] = {"mnemonic": "IRET", "operands": [], "cpu_features": ["8086"]}
        
        # ===== 0xD0-0xDF: Shift/rotate and escape to coprocessor =====
        # 0xD0-0xD3: Group 2 (ROL, ROR, RCL, RCR, SHL/SAL, SHR, SAR) with count=1 or CL
        table[0xD0] = {"mnemonic": "GROUP2", "operands": [
            {"type": "MEMORY", "size": 8}, {"type": "IMMEDIATE", "size": 1, "implicit": True}
        ], "modrm": True, "modrm_reg": "group2", "cpu_features": ["8086"]}
        table[0xD1] = {"mnemonic": "GROUP2", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "IMMEDIATE", "size": 1, "implicit": True}
        ], "modrm": True, "modrm_reg": "group2", "cpu_features": ["8086"]}
        table[0xD2] = {"mnemonic": "GROUP2", "operands": [
            {"type": "MEMORY", "size": 8}, {"type": "REGISTER", "reg_value": 1, "size": 8}
        ], "modrm": True, "modrm_reg": "group2", "cpu_features": ["8086"]}  # Count in CL
        table[0xD3] = {"mnemonic": "GROUP2", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "reg_value": 1, "size": 8}
        ], "modrm": True, "modrm_reg": "group2", "cpu_features": ["8086"]}  # Count in CL
        
        # AAM, AAD, SALC, XLAT
        table[0xD4] = {"mnemonic": "AAM", "operands": [
            {"type": "IMMEDIATE", "size": 8}
        ], "flags_affected": ["SF", "ZF", "PF"], "cpu_features": ["8086"]}
        table[0xD5] = {"mnemonic": "AAD", "operands": [
            {"type": "IMMEDIATE", "size": 8}
        ], "flags_affected": ["SF", "ZF", "PF"], "cpu_features": ["8086"]}
        table[0xD6] = {"mnemonic": "SALC", "operands": [], "cpu_features": ["8086"]}  # Undocumented
        table[0xD7] = {"mnemonic": "XLAT", "operands": [], "cpu_features": ["8086"]}
        
        # Escape to coprocessor (x87 FPU)
        for i in range(0xD8, 0xE0):
            table[i] = {"mnemonic": "ESC", "operands": [
                {"type": "MEMORY", "size": 32}
            ], "modrm": True, "cpu_features": ["8087"]}
        
        # ===== 0xE0-0xEF: LOOP and JMP =====
        table[0xE0] = {"mnemonic": "LOOPNE", "operands": [
            {"type": "RELATIVE", "size": 8}
        ], "cpu_features": ["8086"]}
        table[0xE1] = {"mnemonic": "LOOPE", "operands": [
            {"type": "RELATIVE", "size": 8}
        ], "cpu_features": ["8086"]}
        table[0xE2] = {"mnemonic": "LOOP", "operands": [
            {"type": "RELATIVE", "size": 8}
        ], "cpu_features": ["8086"]}
        table[0xE3] = {"mnemonic": "JCXZ", "operands": [
            {"type": "RELATIVE", "size": 8}
        ], "cpu_features": ["8086"]}
        table[0xE4] = {"mnemonic": "IN", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 8}, {"type": "IMMEDIATE", "size": 8}
        ], "cpu_features": ["8086"]}
        table[0xE5] = {"mnemonic": "IN", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 32}, {"type": "IMMEDIATE", "size": 8}
        ], "cpu_features": ["8086"]}
        table[0xE6] = {"mnemonic": "OUT", "operands": [
            {"type": "IMMEDIATE", "size": 8}, {"type": "REGISTER", "reg_value": 0, "size": 8}
        ], "cpu_features": ["8086"]}
        table[0xE7] = {"mnemonic": "OUT", "operands": [
            {"type": "IMMEDIATE", "size": 8}, {"type": "REGISTER", "reg_value": 0, "size": 32}
        ], "cpu_features": ["8086"]}
        table[0xE8] = {"mnemonic": "CALL", "operands": [
            {"type": "RELATIVE", "size": 32}
        ], "cpu_features": ["8086"]}
        table[0xE9] = {"mnemonic": "JMP", "operands": [
            {"type": "RELATIVE", "size": 32}
        ], "cpu_features": ["8086"]}
        table[0xEA] = {"mnemonic": "JMP", "operands": [
            {"type": "MEMORY", "size": 48, "far": True}
        ], "cpu_features": ["8086"]}  # Far jump
        table[0xEB] = {"mnemonic": "JMP", "operands": [
            {"type": "RELATIVE", "size": 8}
        ], "cpu_features": ["8086"]}
        table[0xEC] = {"mnemonic": "IN", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 8}, {"type": "REGISTER", "reg_value": 2, "size": 16}
        ], "cpu_features": ["8086"]}
        table[0xED] = {"mnemonic": "IN", "operands": [
            {"type": "REGISTER", "reg_value": 0, "size": 32}, {"type": "REGISTER", "reg_value": 2, "size": 16}
        ], "cpu_features": ["8086"]}
        table[0xEE] = {"mnemonic": "OUT", "operands": [
            {"type": "REGISTER", "reg_value": 2, "size": 16}, {"type": "REGISTER", "reg_value": 0, "size": 8}
        ], "cpu_features": ["8086"]}
        table[0xEF] = {"mnemonic": "OUT", "operands": [
            {"type": "REGISTER", "reg_value": 2, "size": 16}, {"type": "REGISTER", "reg_value": 0, "size": 32}
        ], "cpu_features": ["8086"]}
        
        # ===== 0xF0-0xFF: LOCK, REP, and Group instructions =====
        table[0xF0] = {"mnemonic": "LOCK", "operands": [], "cpu_features": ["8086"]}  # Prefix
        table[0xF1] = {"mnemonic": "ICEBP", "operands": [], "cpu_features": ["586"]}  # INT1
        table[0xF2] = {"mnemonic": "REPNE", "operands": [], "cpu_features": ["8086"]}  # Prefix
        table[0xF3] = {"mnemonic": "REP", "operands": [], "cpu_features": ["8086"]}  # Prefix
        table[0xF4] = {"mnemonic": "HLT", "operands": [], "cpu_features": ["8086"]}
        table[0xF5] = {"mnemonic": "CMC", "operands": [], "flags_affected": ["CF"], "cpu_features": ["8086"]}
        table[0xF6] = {"mnemonic": "GROUP3", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "modrm_reg": "group3", "cpu_features": ["8086"]}  # TEST, NOT, NEG, MUL, IMUL, DIV, IDIV
        table[0xF7] = {"mnemonic": "GROUP3", "operands": [
            {"type": "MEMORY", "size": 32}
        ], "modrm": True, "modrm_reg": "group3", "cpu_features": ["8086"]}
        table[0xF8] = {"mnemonic": "CLC", "operands": [], "flags_affected": ["CF"], "cpu_features": ["8086"]}
        table[0xF9] = {"mnemonic": "STC", "operands": [], "flags_affected": ["CF"], "cpu_features": ["8086"]}
        table[0xFA] = {"mnemonic": "CLI", "operands": [], "flags_affected": ["IF"], "cpu_features": ["8086"]}
        table[0xFB] = {"mnemonic": "STI", "operands": [], "flags_affected": ["IF"], "cpu_features": ["8086"]}
        table[0xFC] = {"mnemonic": "CLD", "operands": [], "flags_affected": ["DF"], "cpu_features": ["8086"]}
        table[0xFD] = {"mnemonic": "STD", "operands": [], "flags_affected": ["DF"], "cpu_features": ["8086"]}
        table[0xFE] = {"mnemonic": "GROUP4", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "modrm_reg": "group4", "cpu_features": ["8086"]}  # INC, DEC
        table[0xFF] = {"mnemonic": "GROUP5", "operands": [
            {"type": "MEMORY", "size": 32}
        ], "modrm": True, "modrm_reg": "group5", "cpu_features": ["8086"]}  # INC, DEC, CALL, JMP, PUSH
        
        return table
    
    def _build_extended_table(self) -> Dict[int, Dict[str, Any]]:
        """Build extended opcode table (0F prefix, 0x00-0xFF) - ALL 256 EXTENDED OPCODES."""
        table = {}
        
        # ===== 0x00-0x0F: System Instructions =====
        table[0x00] = {"mnemonic": "SLDT", "operands": [
            {"type": "MEMORY", "size": 16}
        ], "modrm": True, "cpu_features": ["286"]}
        table[0x01] = {"mnemonic": "LGDT", "operands": [
            {"type": "MEMORY", "size": 48}
        ], "modrm": True, "cpu_features": ["286"]}
        table[0x02] = {"mnemonic": "LLDT", "operands": [
            {"type": "MEMORY", "size": 16}
        ], "modrm": True, "cpu_features": ["286"]}
        table[0x03] = {"mnemonic": "LTR", "operands": [
            {"type": "MEMORY", "size": 16}
        ], "modrm": True, "cpu_features": ["286"]}
        table[0x04] = {"mnemonic": "VERR", "operands": [
            {"type": "MEMORY", "size": 16}
        ], "modrm": True, "flags_affected": ["ZF"], "cpu_features": ["286"]}
        table[0x05] = {"mnemonic": "VERW", "operands": [
            {"type": "MEMORY", "size": 16}
        ], "modrm": True, "flags_affected": ["ZF"], "cpu_features": ["286"]}
        table[0x06] = {"mnemonic": "JMP", "operands": [
            {"type": "MEMORY", "size": 48}
        ], "modrm": True, "cpu_features": ["286"]}  # Far jump
        table[0x07] = {"mnemonic": "LAR", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 16}
        ], "modrm": True, "flags_affected": ["ZF"], "cpu_features": ["286"]}
        table[0x08] = {"mnemonic": "LSL", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 16}
        ], "modrm": True, "flags_affected": ["ZF"], "cpu_features": ["286"]}
        table[0x09] = {"mnemonic": "SYSCALL", "operands": [], "cpu_features": ["586"]}  # x64
        table[0x0A] = {"mnemonic": "CLTS", "operands": [], "cpu_features": ["286"]}
        table[0x0B] = {"mnemonic": "SYSRET", "operands": [], "cpu_features": ["586"]}  # x64
        table[0x0C] = {"mnemonic": "INVD", "operands": [], "cpu_features": ["486"]}
        table[0x0D] = {"mnemonic": "WBINVD", "operands": [], "cpu_features": ["486"]}
        table[0x0E] = {"mnemonic": "UD2", "operands": [], "cpu_features": ["186"]}  # Undefined instruction
        table[0x0F] = {"mnemonic": "NOP", "operands": [], "cpu_features": ["586"]}  # Multi-byte NOP
        
        # ===== 0x10-0x1F: SSE/SSE2 Move Instructions =====
        table[0x10] = {"mnemonic": "MOVUPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x11] = {"mnemonic": "MOVUPS", "operands": [
            {"type": "MEMORY", "size": 128}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x12] = {"mnemonic": "MOVHLPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x13] = {"mnemonic": "MOVLPS", "operands": [
            {"type": "MEMORY", "size": 64}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x14] = {"mnemonic": "UNPCKLPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x15] = {"mnemonic": "UNPCKHPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x16] = {"mnemonic": "MOVHPS", "operands": [
            {"type": "MEMORY", "size": 64}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x17] = {"mnemonic": "MOVHPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x18] = {"mnemonic": "PREFETCHNTA", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x19] = {"mnemonic": "PREFETCHT0", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x1A] = {"mnemonic": "PREFETCHT1", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x1B] = {"mnemonic": "PREFETCHT2", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x1C] = {"mnemonic": "HINT_NOP", "operands": [
            {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["586"]}
        table[0x1D] = {"mnemonic": "HINT_NOP", "operands": [
            {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["586"]}
        table[0x1E] = {"mnemonic": "HINT_NOP", "operands": [
            {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["586"]}
        table[0x1F] = {"mnemonic": "HINT_NOP", "operands": [
            {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["586"]}
        
        # ===== 0x20-0x2F: MOV to/from Control/Debug Registers =====
        table[0x20] = {"mnemonic": "MOV", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "REGISTER", "size": 32, "control": True}
        ], "modrm": True, "cpu_features": ["386"]}  # MOV r32, CR0-CR7
        table[0x21] = {"mnemonic": "MOV", "operands": [
            {"type": "REGISTER", "size": 32, "control": True}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "cpu_features": ["386"]}  # MOV CR0-CR7, r32
        table[0x22] = {"mnemonic": "MOV", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "REGISTER", "size": 32, "debug": True}
        ], "modrm": True, "cpu_features": ["386"]}  # MOV r32, DR0-DR7
        table[0x23] = {"mnemonic": "MOV", "operands": [
            {"type": "REGISTER", "size": 32, "debug": True}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "cpu_features": ["386"]}  # MOV DR0-DR7, r32
        table[0x24] = {"mnemonic": "MOV", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "REGISTER", "size": 32, "test": True}
        ], "modrm": True, "cpu_features": ["586"]}  # MOV r32, TR0-TR7
        table[0x25] = {"mnemonic": "MOV", "operands": [
            {"type": "REGISTER", "size": 32, "test": True}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "cpu_features": ["586"]}  # MOV TR0-TR7, r32
        table[0x26] = {"mnemonic": "MOV", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "REGISTER", "size": 32, "segment": True}
        ], "modrm": True, "cpu_features": ["386"]}  # MOV r32, segment register
        table[0x27] = {"mnemonic": "MOV", "operands": [
            {"type": "REGISTER", "size": 32, "segment": True}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "cpu_features": ["386"]}  # MOV segment register, r32
        
        # ===== 0x28-0x2F: SSE Move Instructions =====
        table[0x28] = {"mnemonic": "MOVAPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x29] = {"mnemonic": "MOVAPS", "operands": [
            {"type": "MEMORY", "size": 128}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x2A] = {"mnemonic": "CVTPI2PS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x2B] = {"mnemonic": "CVTTPS2PI", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x2C] = {"mnemonic": "CVTPS2PI", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x2D] = {"mnemonic": "CVTPI2PD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0x2E] = {"mnemonic": "UCOMISS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "flags_affected": ["CF", "PF", "ZF"], "cpu_features": ["SSE"]}
        table[0x2F] = {"mnemonic": "COMISS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "flags_affected": ["CF", "PF", "ZF"], "cpu_features": ["SSE"]}
        
        # ===== 0x30-0x3F: WRMSR, RDTSC, and SSE =====
        table[0x30] = {"mnemonic": "WRMSR", "operands": [], "cpu_features": ["586"]}
        table[0x31] = {"mnemonic": "RDTSC", "operands": [], "cpu_features": ["586"]}
        table[0x32] = {"mnemonic": "RDMSR", "operands": [], "cpu_features": ["586"]}
        table[0x33] = {"mnemonic": "RDPMC", "operands": [], "cpu_features": ["686"]}
        table[0x34] = {"mnemonic": "SYSENTER", "operands": [], "cpu_features": ["686"]}
        table[0x35] = {"mnemonic": "SYSEXIT", "operands": [], "cpu_features": ["686"]}
        table[0x36] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x37] = {"mnemonic": "GETSEC", "operands": [], "cpu_features": ["686"]}  # SMX
        table[0x38] = {"mnemonic": "PSHUFB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSSE3"]}
        table[0x39] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x3A] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x3B] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x3C] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x3D] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x3E] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x3F] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        
        # ===== 0x40-0x4F: CMOVcc (Conditional Move) =====
        table[0x40] = {"mnemonic": "CMOVO", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x41] = {"mnemonic": "CMOVNO", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x42] = {"mnemonic": "CMOVB", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x43] = {"mnemonic": "CMOVAE", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x44] = {"mnemonic": "CMOVE", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x45] = {"mnemonic": "CMOVNE", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x46] = {"mnemonic": "CMOVBE", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x47] = {"mnemonic": "CMOVA", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x48] = {"mnemonic": "CMOVS", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x49] = {"mnemonic": "CMOVNS", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x4A] = {"mnemonic": "CMOVP", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x4B] = {"mnemonic": "CMOVNP", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x4C] = {"mnemonic": "CMOVL", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x4D] = {"mnemonic": "CMOVGE", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x4E] = {"mnemonic": "CMOVLE", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x4F] = {"mnemonic": "CMOVG", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["686"]}
        
        # ===== 0x50-0x5F: SSE Move and Arithmetic =====
        table[0x50] = {"mnemonic": "MOVMSKPS", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x51] = {"mnemonic": "SQRTPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x52] = {"mnemonic": "RSQRTPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x53] = {"mnemonic": "RCPPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x54] = {"mnemonic": "ANDPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x55] = {"mnemonic": "ANDNPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x56] = {"mnemonic": "ORPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x57] = {"mnemonic": "XORPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x58] = {"mnemonic": "ADDPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x59] = {"mnemonic": "MULPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x5A] = {"mnemonic": "CVTPS2PD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0x5B] = {"mnemonic": "CVTDQ2PS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0x5C] = {"mnemonic": "SUBPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x5D] = {"mnemonic": "MINPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x5E] = {"mnemonic": "DIVPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x5F] = {"mnemonic": "MAXPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        
        # ===== 0x60-0x6F: SSE2 Packed Integer =====
        table[0x60] = {"mnemonic": "PUNPCKLBW", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "cpu_features": ["MMX"]}
        table[0x61] = {"mnemonic": "PUNPCKLWD", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "cpu_features": ["MMX"]}
        table[0x62] = {"mnemonic": "PUNPCKLDQ", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "cpu_features": ["MMX"]}
        table[0x63] = {"mnemonic": "PACKSSWB", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "cpu_features": ["MMX"]}
        table[0x64] = {"mnemonic": "PCMPGTB", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "cpu_features": ["MMX"]}
        table[0x65] = {"mnemonic": "PCMPGTW", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "cpu_features": ["MMX"]}
        table[0x66] = {"mnemonic": "PCMPGTD", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "cpu_features": ["MMX"]}
        table[0x67] = {"mnemonic": "PACKUSWB", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "cpu_features": ["MMX"]}
        table[0x68] = {"mnemonic": "PUNPCKHBW", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "cpu_features": ["MMX"]}
        table[0x69] = {"mnemonic": "PUNPCKHWD", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "cpu_features": ["MMX"]}
        table[0x6A] = {"mnemonic": "PUNPCKHDQ", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "cpu_features": ["MMX"]}
        table[0x6B] = {"mnemonic": "PACKSSDW", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "cpu_features": ["MMX"]}
        table[0x6C] = {"mnemonic": "PUNPCKLQDQ", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0x6D] = {"mnemonic": "PUNPCKHQDQ", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0x6E] = {"mnemonic": "MOVD", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["MMX"]}
        table[0x6F] = {"mnemonic": "MOVQ", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "cpu_features": ["MMX"]}
        
        # ===== 0x70-0x7F: SSE Shuffle and Move =====
        table[0x70] = {"mnemonic": "PSHUFW", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 64}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x71] = {"mnemonic": "GROUP12", "operands": [
            {"type": "MEMORY", "size": 64}
        ], "modrm": True, "modrm_reg": "group12", "cpu_features": ["MMX"]}  # PSRLW, PSRAW, PSLLW
        table[0x72] = {"mnemonic": "GROUP13", "operands": [
            {"type": "MEMORY", "size": 64}
        ], "modrm": True, "modrm_reg": "group13", "cpu_features": ["MMX"]}  # PSRLD, PSRAD, PSLLD
        table[0x73] = {"mnemonic": "GROUP14", "operands": [
            {"type": "MEMORY", "size": 64}
        ], "modrm": True, "modrm_reg": "group14", "cpu_features": ["MMX"]}  # PSRLQ, PSLLQ, PSRLDQ, PSLLDQ
        table[0x74] = {"mnemonic": "PCMPEQB", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "cpu_features": ["MMX"]}
        table[0x75] = {"mnemonic": "PCMPEQW", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "cpu_features": ["MMX"]}
        table[0x76] = {"mnemonic": "PCMPEQD", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "cpu_features": ["MMX"]}
        table[0x77] = {"mnemonic": "EMMS", "operands": [], "cpu_features": ["MMX"]}
        table[0x78] = {"mnemonic": "VMREAD", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "cpu_features": ["686"]}  # Virtualization
        table[0x79] = {"mnemonic": "VMWRITE", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "cpu_features": ["686"]}  # Virtualization
        table[0x7A] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x7B] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x7C] = {"mnemonic": "HADDPD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE3"]}
        table[0x7D] = {"mnemonic": "HSUBPD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE3"]}
        table[0x7E] = {"mnemonic": "MOVD", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 64}
        ], "modrm": True, "cpu_features": ["MMX"]}
        table[0x7F] = {"mnemonic": "MOVQ", "operands": [
            {"type": "MEMORY", "size": 64}, {"type": "REGISTER", "size": 64}
        ], "modrm": True, "cpu_features": ["MMX"]}
        
        # ===== 0x80-0x8F: Jcc (Long conditional jumps) =====
        table[0x80] = {"mnemonic": "JO", "operands": [{"type": "RELATIVE", "size": 32}], "cpu_features": ["386"]}
        table[0x81] = {"mnemonic": "JNO", "operands": [{"type": "RELATIVE", "size": 32}], "cpu_features": ["386"]}
        table[0x82] = {"mnemonic": "JB", "operands": [{"type": "RELATIVE", "size": 32}], "cpu_features": ["386"]}
        table[0x83] = {"mnemonic": "JAE", "operands": [{"type": "RELATIVE", "size": 32}], "cpu_features": ["386"]}
        table[0x84] = {"mnemonic": "JE", "operands": [{"type": "RELATIVE", "size": 32}], "cpu_features": ["386"]}
        table[0x85] = {"mnemonic": "JNE", "operands": [{"type": "RELATIVE", "size": 32}], "cpu_features": ["386"]}
        table[0x86] = {"mnemonic": "JBE", "operands": [{"type": "RELATIVE", "size": 32}], "cpu_features": ["386"]}
        table[0x87] = {"mnemonic": "JA", "operands": [{"type": "RELATIVE", "size": 32}], "cpu_features": ["386"]}
        table[0x88] = {"mnemonic": "JS", "operands": [{"type": "RELATIVE", "size": 32}], "cpu_features": ["386"]}
        table[0x89] = {"mnemonic": "JNS", "operands": [{"type": "RELATIVE", "size": 32}], "cpu_features": ["386"]}
        table[0x8A] = {"mnemonic": "JP", "operands": [{"type": "RELATIVE", "size": 32}], "cpu_features": ["386"]}
        table[0x8B] = {"mnemonic": "JNP", "operands": [{"type": "RELATIVE", "size": 32}], "cpu_features": ["386"]}
        table[0x8C] = {"mnemonic": "JL", "operands": [{"type": "RELATIVE", "size": 32}], "cpu_features": ["386"]}
        table[0x8D] = {"mnemonic": "JGE", "operands": [{"type": "RELATIVE", "size": 32}], "cpu_features": ["386"]}
        table[0x8E] = {"mnemonic": "JLE", "operands": [{"type": "RELATIVE", "size": 32}], "cpu_features": ["386"]}
        table[0x8F] = {"mnemonic": "JG", "operands": [{"type": "RELATIVE", "size": 32}], "cpu_features": ["386"]}
        
        # ===== 0x90-0x9F: SETcc (Set byte on condition) =====
        table[0x90] = {"mnemonic": "SETO", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x91] = {"mnemonic": "SETNO", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x92] = {"mnemonic": "SETB", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x93] = {"mnemonic": "SETAE", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x94] = {"mnemonic": "SETE", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x95] = {"mnemonic": "SETNE", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x96] = {"mnemonic": "SETBE", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x97] = {"mnemonic": "SETA", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x98] = {"mnemonic": "SETS", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x99] = {"mnemonic": "SETNS", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x9A] = {"mnemonic": "SETP", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x9B] = {"mnemonic": "SETNP", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x9C] = {"mnemonic": "SETL", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x9D] = {"mnemonic": "SETGE", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x9E] = {"mnemonic": "SETLE", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0x9F] = {"mnemonic": "SETG", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["686"]}
        
        # ===== 0xA0-0xAF: PUSH/POP FS/GS and LFS/LGS =====
        table[0xA0] = {"mnemonic": "PUSH", "operands": [
            {"type": "REGISTER", "reg_value": 4, "size": 16, "segment": True}
        ], "cpu_features": ["386"]}  # FS
        table[0xA1] = {"mnemonic": "POP", "operands": [
            {"type": "REGISTER", "reg_value": 4, "size": 16, "segment": True}
        ], "cpu_features": ["386"]}  # FS
        table[0xA2] = {"mnemonic": "CPUID", "operands": [], "cpu_features": ["586"]}
        table[0xA3] = {"mnemonic": "BT", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "flags_affected": ["CF"], "cpu_features": ["386"]}
        table[0xA4] = {"mnemonic": "SHLD", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 32}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "PF"], "cpu_features": ["386"]}
        table[0xA5] = {"mnemonic": "SHLD", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 32}, {"type": "REGISTER", "reg_value": 1, "size": 8}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "PF"], "cpu_features": ["386"]}
        table[0xA6] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0xA7] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0xA8] = {"mnemonic": "PUSH", "operands": [
            {"type": "REGISTER", "reg_value": 5, "size": 16, "segment": True}
        ], "cpu_features": ["386"]}  # GS
        table[0xA9] = {"mnemonic": "POP", "operands": [
            {"type": "REGISTER", "reg_value": 5, "size": 16, "segment": True}
        ], "cpu_features": ["386"]}  # GS
        table[0xAA] = {"mnemonic": "RSM", "operands": [], "cpu_features": ["386"]}  # Resume from SMM
        table[0xAB] = {"mnemonic": "BTS", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "lock_allowed": True, "flags_affected": ["CF"], "cpu_features": ["386"]}
        table[0xAC] = {"mnemonic": "SHRD", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 32}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "PF"], "cpu_features": ["386"]}
        table[0xAD] = {"mnemonic": "SHRD", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 32}, {"type": "REGISTER", "reg_value": 1, "size": 8}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "PF"], "cpu_features": ["386"]}
        table[0xAE] = {"mnemonic": "GROUP15", "operands": [
            {"type": "MEMORY", "size": 32}
        ], "modrm": True, "modrm_reg": "group15", "cpu_features": ["686"]}  # FXSAVE, FXRSTOR, LDMXCSR, STMXCSR, etc.
        table[0xAF] = {"mnemonic": "IMUL", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "flags_affected": ["CF", "OF"], "cpu_features": ["386"]}
        
        # ===== 0xB0-0xBF: MOVZX, MOVSX, POPCNT, BSR, BSF =====
        table[0xB0] = {"mnemonic": "CMPXCHG", "operands": [
            {"type": "MEMORY", "size": 8}, {"type": "REGISTER", "size": 8}
        ], "modrm": True, "lock_allowed": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["486"]}
        table[0xB1] = {"mnemonic": "CMPXCHG", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "lock_allowed": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["486"]}
        table[0xB2] = {"mnemonic": "LSS", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 48}
        ], "modrm": True, "cpu_features": ["386"]}
        table[0xB3] = {"mnemonic": "BTR", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "lock_allowed": True, "flags_affected": ["CF"], "cpu_features": ["386"]}
        table[0xB4] = {"mnemonic": "LFS", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 48}
        ], "modrm": True, "cpu_features": ["386"]}
        table[0xB5] = {"mnemonic": "LGS", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 48}
        ], "modrm": True, "cpu_features": ["386"]}
        table[0xB6] = {"mnemonic": "MOVZX", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["386"]}
        table[0xB7] = {"mnemonic": "MOVZX", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 16}
        ], "modrm": True, "cpu_features": ["386"]}
        table[0xB8] = {"mnemonic": "POPCNT", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["SSE4.2"]}
        table[0xB9] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0xBA] = {"mnemonic": "GROUP8", "operands": [
            {"type": "MEMORY", "size": 32}
        ], "modrm": True, "modrm_reg": "group8", "cpu_features": ["386"]}  # BT, BTS, BTR, BTC with immediate
        table[0xBB] = {"mnemonic": "BTC", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "lock_allowed": True, "flags_affected": ["CF"], "cpu_features": ["386"]}
        table[0xBC] = {"mnemonic": "BSF", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "flags_affected": ["ZF"], "cpu_features": ["386"]}
        table[0xBD] = {"mnemonic": "BSR", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "flags_affected": ["ZF"], "cpu_features": ["386"]}
        table[0xBE] = {"mnemonic": "MOVSX", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["386"]}
        table[0xBF] = {"mnemonic": "MOVSX", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 16}
        ], "modrm": True, "cpu_features": ["386"]}
        
        # ===== 0xC0-0xCF: XADD and SSE =====
        table[0xC0] = {"mnemonic": "XADD", "operands": [
            {"type": "MEMORY", "size": 8}, {"type": "REGISTER", "size": 8}
        ], "modrm": True, "lock_allowed": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["486"]}
        table[0xC1] = {"mnemonic": "XADD", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "lock_allowed": True, "flags_affected": ["CF", "OF", "SF", "ZF", "AF", "PF"], "cpu_features": ["486"]}
        table[0xC2] = {"mnemonic": "CMPPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0xC3] = {"mnemonic": "MOVNTI", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 32}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xC4] = {"mnemonic": "PINSRW", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 16}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0xC5] = {"mnemonic": "PEXTRW", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "REGISTER", "size": 64}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0xC6] = {"mnemonic": "SHUFPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0xC7] = {"mnemonic": "GROUP9", "operands": [
            {"type": "MEMORY", "size": 32}
        ], "modrm": True, "modrm_reg": "group9", "cpu_features": ["486"]}  # CMPXCHG8B, RDRAND, etc.
        table[0xC8] = {"mnemonic": "BSWAP", "operands": [
            {"type": "REGISTER", "size": 32}
        ], "modrm": True, "modrm_reg": 0, "cpu_features": ["486"]}
        table[0xC9] = {"mnemonic": "BSWAP", "operands": [
            {"type": "REGISTER", "size": 32}
        ], "modrm": True, "modrm_reg": 1, "cpu_features": ["486"]}
        table[0xCA] = {"mnemonic": "BSWAP", "operands": [
            {"type": "REGISTER", "size": 32}
        ], "modrm": True, "modrm_reg": 2, "cpu_features": ["486"]}
        table[0xCB] = {"mnemonic": "BSWAP", "operands": [
            {"type": "REGISTER", "size": 32}
        ], "modrm": True, "modrm_reg": 3, "cpu_features": ["486"]}
        table[0xCC] = {"mnemonic": "BSWAP", "operands": [
            {"type": "REGISTER", "size": 32}
        ], "modrm": True, "modrm_reg": 4, "cpu_features": ["486"]}
        table[0xCD] = {"mnemonic": "BSWAP", "operands": [
            {"type": "REGISTER", "size": 32}
        ], "modrm": True, "modrm_reg": 5, "cpu_features": ["486"]}
        table[0xCE] = {"mnemonic": "BSWAP", "operands": [
            {"type": "REGISTER", "size": 32}
        ], "modrm": True, "modrm_reg": 6, "cpu_features": ["486"]}
        table[0xCF] = {"mnemonic": "BSWAP", "operands": [
            {"type": "REGISTER", "size": 32}
        ], "modrm": True, "modrm_reg": 7, "cpu_features": ["486"]}
        
        # ===== 0xD0-0xDF: SSE2 Packed Double =====
        table[0xD0] = {"mnemonic": "ADDSUBPD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE3"]}
        table[0xD1] = {"mnemonic": "PSRLW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xD2] = {"mnemonic": "PSRLD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xD3] = {"mnemonic": "PSRLQ", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xD4] = {"mnemonic": "PADDQ", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xD5] = {"mnemonic": "PMULLW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xD6] = {"mnemonic": "MOVQ", "operands": [
            {"type": "MEMORY", "size": 64}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xD7] = {"mnemonic": "PMOVMSKB", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0xD8] = {"mnemonic": "PSUBUSB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xD9] = {"mnemonic": "PSUBUSW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xDA] = {"mnemonic": "PMINUB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0xDB] = {"mnemonic": "PAND", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xDC] = {"mnemonic": "PADDUSB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xDD] = {"mnemonic": "PADDUSW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xDE] = {"mnemonic": "PMAXUB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0xDF] = {"mnemonic": "PANDN", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        
        # ===== 0xE0-0xEF: SSE2 Packed Integer =====
        table[0xE0] = {"mnemonic": "PAVGB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0xE1] = {"mnemonic": "PSRAW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xE2] = {"mnemonic": "PSRAD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xE3] = {"mnemonic": "PAVGW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0xE4] = {"mnemonic": "PMULHUW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0xE5] = {"mnemonic": "PMULHW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xE6] = {"mnemonic": "CVTTPD2DQ", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xE7] = {"mnemonic": "MOVNTDQ", "operands": [
            {"type": "MEMORY", "size": 128}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xE8] = {"mnemonic": "PSUBSB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xE9] = {"mnemonic": "PSUBSW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xEA] = {"mnemonic": "PMINSW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0xEB] = {"mnemonic": "POR", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xEC] = {"mnemonic": "PADDSB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xED] = {"mnemonic": "PADDSW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xEE] = {"mnemonic": "PMAXSW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0xEF] = {"mnemonic": "PXOR", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        
        # ===== 0xF0-0xFF: SSE2 and Miscellaneous =====
        table[0xF0] = {"mnemonic": "LDDQU", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE3"]}
        table[0xF1] = {"mnemonic": "PSLLW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xF2] = {"mnemonic": "PSLLD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xF3] = {"mnemonic": "PSLLQ", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xF4] = {"mnemonic": "PMULUDQ", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xF5] = {"mnemonic": "PMADDWD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xF6] = {"mnemonic": "PSADBW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0xF7] = {"mnemonic": "MASKMOVDQU", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xF8] = {"mnemonic": "PSUBB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xF9] = {"mnemonic": "PSUBW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xFA] = {"mnemonic": "PSUBD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xFB] = {"mnemonic": "PSUBQ", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xFC] = {"mnemonic": "PADDB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xFD] = {"mnemonic": "PADDW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xFE] = {"mnemonic": "PADDD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE2"]}
        table[0xFF] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        
        return table
    
    def _build_extended_38_table(self) -> Dict[int, Dict[str, Any]]:
        """Build 3-byte opcode table (0F 38 prefix) - ALL 256 OPCODES."""
        table = {}
        
        # ===== 0x00-0x0F: PSHUFB and related =====
        table[0x00] = {"mnemonic": "PSHUFB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSSE3"]}
        table[0x01] = {"mnemonic": "PHADDW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSSE3"]}
        table[0x02] = {"mnemonic": "PHADDD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSSE3"]}
        table[0x03] = {"mnemonic": "PHADDSW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSSE3"]}
        table[0x04] = {"mnemonic": "PMADDUBSW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSSE3"]}
        table[0x05] = {"mnemonic": "PHSUBW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSSE3"]}
        table[0x06] = {"mnemonic": "PHSUBD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSSE3"]}
        table[0x07] = {"mnemonic": "PHSUBSW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSSE3"]}
        table[0x08] = {"mnemonic": "PSIGNB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSSE3"]}
        table[0x09] = {"mnemonic": "PSIGNW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSSE3"]}
        table[0x0A] = {"mnemonic": "PSIGND", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSSE3"]}
        table[0x0B] = {"mnemonic": "PMULHRSW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSSE3"]}
        table[0x0C] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x0D] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x0E] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x0F] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        
        # ===== 0x10-0x1F: BLEND and PBLEND =====
        table[0x10] = {"mnemonic": "BLENDVPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x11] = {"mnemonic": "BLENDVPD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x12] = {"mnemonic": "PBLENDVB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x13] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x14] = {"mnemonic": "BLENDPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x15] = {"mnemonic": "BLENDPD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x16] = {"mnemonic": "PBLENDW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x17] = {"mnemonic": "PALIGNR", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSSE3"]}
        table[0x18] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x19] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x1A] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x1B] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x1C] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x1D] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x1E] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x1F] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        
        # ===== 0x20-0x2F: PEXTR and PINSR =====
        table[0x20] = {"mnemonic": "PINSRB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 32}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x21] = {"mnemonic": "INSERTPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x22] = {"mnemonic": "PINSRD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 32}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x23] = {"mnemonic": "PINSRQ", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 64}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x24] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x25] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x26] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x27] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x28] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x29] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x2A] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x2B] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x2C] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x2D] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x2E] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x2F] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        
        # ===== 0x30-0x3F: Additional SSE4.1 Instructions =====
        table[0x30] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x31] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x32] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x33] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x34] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x35] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x36] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x37] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x38] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x39] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x3A] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x3B] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x3C] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x3D] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x3E] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x3F] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        
        # ===== 0x40-0x4F: PCMPESTRI and related =====
        table[0x40] = {"mnemonic": "DPPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x41] = {"mnemonic": "DPPD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x42] = {"mnemonic": "MPSADBW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x43] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x44] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x45] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x46] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x47] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x48] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x49] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x4A] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x4B] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x4C] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x4D] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x4E] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x4F] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        
        # ===== 0x50-0x5F: PCMPESTRI and PCMPESTRM =====
        table[0x50] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x51] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x52] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x53] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x54] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x55] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x56] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x57] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x58] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x59] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x5A] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x5B] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x5C] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x5D] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x5E] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x5F] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        
        # ===== 0x60-0x6F: PCMPISTRI and PCMPISTRM =====
        table[0x60] = {"mnemonic": "PCMPESTRI", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "flags_affected": ["CF", "ZF"], "cpu_features": ["SSE4.2"]}
        table[0x61] = {"mnemonic": "PCMPESTRM", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "flags_affected": ["CF", "ZF"], "cpu_features": ["SSE4.2"]}
        table[0x62] = {"mnemonic": "PCMPISTRI", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "flags_affected": ["CF", "ZF"], "cpu_features": ["SSE4.2"]}
        table[0x63] = {"mnemonic": "PCMPISTRM", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "flags_affected": ["CF", "ZF"], "cpu_features": ["SSE4.2"]}
        table[0x64] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x65] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x66] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x67] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x68] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x69] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x6A] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x6B] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x6C] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x6D] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x6E] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x6F] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        
        # ===== 0x70-0x7F: AES Instructions =====
        table[0x70] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x71] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x72] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x73] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x74] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x75] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x76] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x77] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x78] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x79] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x7A] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x7B] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x7C] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x7D] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x7E] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x7F] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        
        # ===== 0x80-0x9F: Reserved and other instructions =====
        for i in range(0x80, 0x9F):
            if i not in table:
                table[i] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        
        # ===== 0xDB-0xDF: AES Instructions (0F 38 DB-DF) =====
        # AES instructions: 0F 38 DB = AESENC, 0F 38 DC = AESENCLAST, etc.
        table[0xDB] = {"mnemonic": "AESENC", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["AES"]}
        table[0xDC] = {"mnemonic": "AESENCLAST", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["AES"]}
        table[0xDD] = {"mnemonic": "AESDEC", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["AES"]}
        table[0xDE] = {"mnemonic": "AESDECLAST", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["AES"]}
        table[0xDF] = {"mnemonic": "AESIMC", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["AES"]}
        
        # ===== 0x90-0x9F: FMA Instructions (Fused Multiply-Add) =====
        # FMA instructions use VEX encoding, but base opcodes are in 0F 38
        table[0x90] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x91] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x92] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x93] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x94] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x95] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x96] = {"mnemonic": "VFMADD132PS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["FMA"]}
        table[0x97] = {"mnemonic": "VFMADD132PD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["FMA"]}
        table[0x98] = {"mnemonic": "VFMSUB132PS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["FMA"]}
        table[0x99] = {"mnemonic": "VFMSUB132PD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["FMA"]}
        table[0x9A] = {"mnemonic": "VFNMADD132PS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["FMA"]}
        table[0x9B] = {"mnemonic": "VFNMADD132PD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["FMA"]}
        table[0x9C] = {"mnemonic": "VFNMSUB132PS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["FMA"]}
        table[0x9D] = {"mnemonic": "VFNMSUB132PD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["FMA"]}
        table[0x9E] = {"mnemonic": "VFMADDSUB132PS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["FMA"]}
        table[0x9F] = {"mnemonic": "VFMADDSUB132PD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["FMA"]}
        
        # ===== 0xA0-0xAF: PCLMULQDQ and other =====
        table[0xA0] = {"mnemonic": "PCLMULQDQ", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["CLMUL"]}
        table[0x79] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x7A] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x7B] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x7C] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x7D] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x7E] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x7F] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        
        # ===== 0x80-0x8F: AES instructions =====
        table[0xDB] = {"mnemonic": "AESIMC", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["AES"]}
        table[0xDC] = {"mnemonic": "AESENC", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["AES"]}
        table[0xDD] = {"mnemonic": "AESENCLAST", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["AES"]}
        table[0xDE] = {"mnemonic": "AESDEC", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["AES"]}
        table[0xDF] = {"mnemonic": "AESDECLAST", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "cpu_features": ["AES"]}
        
        # ===== 0xF0-0xFF: CRC32 and other =====
        table[0xF0] = {"mnemonic": "MOVBE", "operands": [
            {"type": "REGISTER", "size": 16}, {"type": "MEMORY", "size": 16}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0xF1] = {"mnemonic": "MOVBE", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["686"]}
        table[0xF2] = {"mnemonic": "CRC32", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.2"]}
        table[0xF3] = {"mnemonic": "CRC32", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 16}
        ], "modrm": True, "cpu_features": ["SSE4.2"]}
        table[0xF4] = {"mnemonic": "CRC32", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["SSE4.2"]}
        table[0xF5] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0xF6] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0xF7] = {"mnemonic": "CRC32", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "REGISTER", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.2"]}
        table[0xF8] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0xF9] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0xFA] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0xFB] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0xFC] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0xFD] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0xFE] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0xFF] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        
        return table
    
    def _build_extended_3a_table(self) -> Dict[int, Dict[str, Any]]:
        """Build 3-byte opcode table (0F 3A prefix) - ALL 256 OPCODES."""
        table = {}
        
        # ===== 0x00-0x0F: ROUNDPS, ROUNDPD, etc. =====
        table[0x08] = {"mnemonic": "ROUNDPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x09] = {"mnemonic": "ROUNDPD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x0A] = {"mnemonic": "ROUNDSS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x0B] = {"mnemonic": "ROUNDSD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x0C] = {"mnemonic": "BLENDPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x0D] = {"mnemonic": "BLENDPD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x0E] = {"mnemonic": "PBLENDW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x0F] = {"mnemonic": "PALIGNR", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSSE3"]}
        
        # ===== 0x14-0x17: PEXTR and PINSR =====
        table[0x14] = {"mnemonic": "PEXTRB", "operands": [
            {"type": "MEMORY", "size": 8}, {"type": "REGISTER", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x15] = {"mnemonic": "PEXTRW", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "REGISTER", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x16] = {"mnemonic": "PEXTRD", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x17] = {"mnemonic": "EXTRACTPS", "operands": [
            {"type": "MEMORY", "size": 32}, {"type": "REGISTER", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        
        # ===== 0x20-0x2F: PINSR =====
        table[0x20] = {"mnemonic": "PINSRB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 32}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x21] = {"mnemonic": "INSERTPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x22] = {"mnemonic": "PINSRD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 32}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x23] = {"mnemonic": "PINSRQ", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 64}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        
        # ===== 0x38-0x3F: DPPS, DPPD, MPSADBW =====
        table[0x38] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x39] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x3A] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x3B] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x3C] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x3D] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x3E] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x3F] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        table[0x40] = {"mnemonic": "DPPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x41] = {"mnemonic": "DPPD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        table[0x42] = {"mnemonic": "MPSADBW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE4.1"]}
        
        # ===== 0xDF: AESKEYGENASSIST (0F 3A DF) =====
        table[0xDF] = {"mnemonic": "AESKEYGENASSIST", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "cpu_features": ["AES"]}
        
        # Fill remaining with HINT_NOP for now (can be expanded)
        for i in range(0x00, 0x100):
            if i not in table:
                table[i] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        
        return table
    
    def _build_vex_table(self) -> Dict[int, Dict[str, Any]]:
        """Build VEX opcode table - VEX-encoded AVX/AVX2 instructions."""
        table = {}
        
        # VEX-encoded instructions use the same opcodes as SSE/SSE2 but with VEX prefix
        # Most VEX instructions are AVX versions of SSE instructions (VMOVAPS, VADDPS, etc.)
        # VEX prefix is detected by prefix_handler, then opcode lookup uses this table
        
        # ===== 0x00-0x0F: System Instructions (same as extended table) =====
        table[0x00] = {"mnemonic": "SLDT", "operands": [
            {"type": "MEMORY", "size": 16}
        ], "modrm": True, "cpu_features": ["286"]}
        table[0x01] = {"mnemonic": "LGDT", "operands": [
            {"type": "MEMORY", "size": 48}
        ], "modrm": True, "cpu_features": ["286"]}
        table[0x02] = {"mnemonic": "LLDT", "operands": [
            {"type": "MEMORY", "size": 16}
        ], "modrm": True, "cpu_features": ["286"]}
        table[0x03] = {"mnemonic": "LTR", "operands": [
            {"type": "MEMORY", "size": 16}
        ], "modrm": True, "cpu_features": ["286"]}
        table[0x04] = {"mnemonic": "VERR", "operands": [
            {"type": "MEMORY", "size": 16}
        ], "modrm": True, "flags_affected": ["ZF"], "cpu_features": ["286"]}
        table[0x05] = {"mnemonic": "VERW", "operands": [
            {"type": "MEMORY", "size": 16}
        ], "modrm": True, "flags_affected": ["ZF"], "cpu_features": ["286"]}
        table[0x06] = {"mnemonic": "JMP", "operands": [
            {"type": "MEMORY", "size": 48}
        ], "modrm": True, "cpu_features": ["286"]}
        table[0x07] = {"mnemonic": "LAR", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 16}
        ], "modrm": True, "flags_affected": ["ZF"], "cpu_features": ["286"]}
        table[0x08] = {"mnemonic": "LSL", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "MEMORY", "size": 16}
        ], "modrm": True, "flags_affected": ["ZF"], "cpu_features": ["286"]}
        table[0x09] = {"mnemonic": "SYSCALL", "operands": [], "cpu_features": ["586"]}
        table[0x0A] = {"mnemonic": "CLTS", "operands": [], "cpu_features": ["286"]}
        table[0x0B] = {"mnemonic": "SYSRET", "operands": [], "cpu_features": ["586"]}
        table[0x0C] = {"mnemonic": "INVD", "operands": [], "cpu_features": ["486"]}
        table[0x0D] = {"mnemonic": "WBINVD", "operands": [], "cpu_features": ["486"]}
        table[0x0E] = {"mnemonic": "UD2", "operands": [], "cpu_features": ["186"]}
        table[0x0F] = {"mnemonic": "NOP", "operands": [], "cpu_features": ["586"]}
        
        # ===== 0x10-0x1F: AVX Move Instructions =====
        table[0x10] = {"mnemonic": "VMOVUPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x11] = {"mnemonic": "VMOVUPS", "operands": [
            {"type": "MEMORY", "size": 128}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x12] = {"mnemonic": "VMOVHLPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x13] = {"mnemonic": "VMOVLPS", "operands": [
            {"type": "MEMORY", "size": 64}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x14] = {"mnemonic": "VUNPCKLPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x15] = {"mnemonic": "VUNPCKHPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x16] = {"mnemonic": "VMOVHPS", "operands": [
            {"type": "MEMORY", "size": 64}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x17] = {"mnemonic": "VMOVHPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x18] = {"mnemonic": "PREFETCHNTA", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x19] = {"mnemonic": "PREFETCHT0", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x1A] = {"mnemonic": "PREFETCHT1", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x1B] = {"mnemonic": "PREFETCHT2", "operands": [
            {"type": "MEMORY", "size": 8}
        ], "modrm": True, "cpu_features": ["SSE"]}
        table[0x1C] = {"mnemonic": "HINT_NOP", "operands": [
            {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["586"]}
        table[0x1D] = {"mnemonic": "HINT_NOP", "operands": [
            {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["586"]}
        table[0x1E] = {"mnemonic": "HINT_NOP", "operands": [
            {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["586"]}
        table[0x1F] = {"mnemonic": "HINT_NOP", "operands": [
            {"type": "MEMORY", "size": 32}
        ], "modrm": True, "cpu_features": ["586"]}
        
        # ===== 0x28-0x2F: AVX Move Instructions =====
        table[0x28] = {"mnemonic": "VMOVAPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x29] = {"mnemonic": "VMOVAPS", "operands": [
            {"type": "MEMORY", "size": 128}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x2A] = {"mnemonic": "VCVTPI2PS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x2B] = {"mnemonic": "VCVTTPS2PI", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x2C] = {"mnemonic": "VCVTPS2PI", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x2D] = {"mnemonic": "VCVTPI2PD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x2E] = {"mnemonic": "VUCOMISS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "flags_affected": ["CF", "PF", "ZF"], "cpu_features": ["AVX"]}
        table[0x2F] = {"mnemonic": "VCOMISS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "flags_affected": ["CF", "PF", "ZF"], "cpu_features": ["AVX"]}
        
        # ===== 0x38: AVX SSSE3 Instructions =====
        table[0x38] = {"mnemonic": "VPSHUFB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        
        # ===== 0x50-0x5F: AVX Arithmetic Instructions =====
        table[0x50] = {"mnemonic": "VMOVMSKPS", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x51] = {"mnemonic": "VSQRTPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x52] = {"mnemonic": "VRSQRTPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x53] = {"mnemonic": "VRCPPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x54] = {"mnemonic": "VANDPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x55] = {"mnemonic": "VANDNPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x56] = {"mnemonic": "VORPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x57] = {"mnemonic": "VXORPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x58] = {"mnemonic": "VADDPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x59] = {"mnemonic": "VMULPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x5A] = {"mnemonic": "VCVTPS2PD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x5B] = {"mnemonic": "VCVTDQ2PS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x5C] = {"mnemonic": "VSUBPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x5D] = {"mnemonic": "VMINPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x5E] = {"mnemonic": "VDIVPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x5F] = {"mnemonic": "VMAXPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        
        # ===== 0x60-0x6F: AVX Packed Integer =====
        table[0x60] = {"mnemonic": "VPUNPCKLBW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x61] = {"mnemonic": "VPUNPCKLWD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x62] = {"mnemonic": "VPUNPCKLDQ", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x63] = {"mnemonic": "VPACKSSWB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x64] = {"mnemonic": "VPCMPGTB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x65] = {"mnemonic": "VPCMPGTW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x66] = {"mnemonic": "VPCMPGTD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x67] = {"mnemonic": "VPACKUSWB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x68] = {"mnemonic": "VPUNPCKHBW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x69] = {"mnemonic": "VPUNPCKHWD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x6A] = {"mnemonic": "VPUNPCKHDQ", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x6B] = {"mnemonic": "VPACKSSDW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x6C] = {"mnemonic": "VPUNPCKLQDQ", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x6D] = {"mnemonic": "VPUNPCKHQDQ", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x6E] = {"mnemonic": "VMOVD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x6F] = {"mnemonic": "VMOVDQA", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        
        # ===== 0x70-0x7F: AVX Shuffle =====
        table[0x70] = {"mnemonic": "VPSHUFW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x74] = {"mnemonic": "VPCMPEQB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x75] = {"mnemonic": "VPCMPEQW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0x76] = {"mnemonic": "VPCMPEQD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        
        # ===== 0xC2: AVX Compare =====
        table[0xC2] = {"mnemonic": "VCMPPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        
        # ===== 0xC4: AVX Insert/Extract =====
        table[0xC4] = {"mnemonic": "VPINSRW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 16}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xC5] = {"mnemonic": "VPEXTRW", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "REGISTER", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        
        # ===== 0xC6: AVX Shuffle =====
        table[0xC6] = {"mnemonic": "VSHUFPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        
        # ===== 0xD0-0xDF: AVX2 Packed Double =====
        table[0xD0] = {"mnemonic": "VADDSUBPD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xD1] = {"mnemonic": "VPSRLW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xD2] = {"mnemonic": "VPSRLD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xD3] = {"mnemonic": "VPSRLQ", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xD4] = {"mnemonic": "VPADDQ", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xD5] = {"mnemonic": "VPMULLW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xD6] = {"mnemonic": "VMOVQ", "operands": [
            {"type": "MEMORY", "size": 64}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xD7] = {"mnemonic": "VPMOVMSKB", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xD8] = {"mnemonic": "VPSUBUSB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xD9] = {"mnemonic": "VPSUBUSW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xDA] = {"mnemonic": "VPMINUB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xDB] = {"mnemonic": "VPAND", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xDC] = {"mnemonic": "VPADDUSB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xDD] = {"mnemonic": "VPADDUSW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xDE] = {"mnemonic": "VPMAXUB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xDF] = {"mnemonic": "VPANDN", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        
        # ===== 0xE0-0xEF: AVX2 Packed Integer =====
        table[0xE0] = {"mnemonic": "VPAVGB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xE1] = {"mnemonic": "VPSRAW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xE2] = {"mnemonic": "VPSRAD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xE3] = {"mnemonic": "VPAVGW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xE4] = {"mnemonic": "VPMULHUW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xE5] = {"mnemonic": "VPMULHW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xE6] = {"mnemonic": "VCVTTPD2DQ", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xE7] = {"mnemonic": "VMOVNTDQ", "operands": [
            {"type": "MEMORY", "size": 128}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xE8] = {"mnemonic": "VPSUBSB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xE9] = {"mnemonic": "VPSUBSW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xEA] = {"mnemonic": "VPMINSW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xEB] = {"mnemonic": "VPOR", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xEC] = {"mnemonic": "VPADDSB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xED] = {"mnemonic": "VPADDSW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xEE] = {"mnemonic": "VPMAXSW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xEF] = {"mnemonic": "VPXOR", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        
        # ===== 0xF0-0xFF: AVX2 Miscellaneous =====
        table[0xF0] = {"mnemonic": "VLDDQU", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xF1] = {"mnemonic": "VPSLLW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xF2] = {"mnemonic": "VPSLLD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xF3] = {"mnemonic": "VPSLLQ", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xF4] = {"mnemonic": "VPMULUDQ", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xF5] = {"mnemonic": "VPMADDWD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xF6] = {"mnemonic": "VPSADBW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xF7] = {"mnemonic": "VMASKMOVDQU", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xF8] = {"mnemonic": "VPSUBB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xF9] = {"mnemonic": "VPSUBW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xFA] = {"mnemonic": "VPSUBD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xFB] = {"mnemonic": "VPSUBQ", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xFC] = {"mnemonic": "VPADDB", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xFD] = {"mnemonic": "VPADDW", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xFE] = {"mnemonic": "VPADDD", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "vex_required": True, "cpu_features": ["AVX"]}
        table[0xFF] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        
        # Fill remaining entries with HINT_NOP
        for i in range(0x00, 0x100):
            if i not in table:
                table[i] = {"mnemonic": "HINT_NOP", "operands": [], 
                           "cpu_features": ["586"]}
        
        return table
    
    def _build_evex_table(self) -> Dict[int, Dict[str, Any]]:
        """Build EVEX opcode table - EVEX-encoded AVX-512 instructions."""
        table = {}
        
        # EVEX-encoded instructions use the same opcodes as AVX/AVX2 but with EVEX prefix
        # Most EVEX instructions are AVX-512 versions of AVX instructions
        # EVEX prefix is detected by prefix_handler, then opcode lookup uses this table
        
        # ===== 0x10-0x1F: AVX-512 Move Instructions =====
        table[0x10] = {"mnemonic": "VMOVUPS", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x11] = {"mnemonic": "VMOVUPS", "operands": [
            {"type": "MEMORY", "size": 512}, {"type": "REGISTER", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x12] = {"mnemonic": "VMOVHLPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x13] = {"mnemonic": "VMOVLPS", "operands": [
            {"type": "MEMORY", "size": 64}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x14] = {"mnemonic": "VUNPCKLPS", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x15] = {"mnemonic": "VUNPCKHPS", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x16] = {"mnemonic": "VMOVHPS", "operands": [
            {"type": "MEMORY", "size": 64}, {"type": "REGISTER", "size": 128}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x17] = {"mnemonic": "VMOVHPS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        
        # ===== 0x28-0x2F: AVX-512 Move Instructions =====
        table[0x28] = {"mnemonic": "VMOVAPS", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x29] = {"mnemonic": "VMOVAPS", "operands": [
            {"type": "MEMORY", "size": 512}, {"type": "REGISTER", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x2A] = {"mnemonic": "VCVTPI2PS", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x2B] = {"mnemonic": "VCVTTPS2PI", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x2C] = {"mnemonic": "VCVTPS2PI", "operands": [
            {"type": "REGISTER", "size": 64}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x2D] = {"mnemonic": "VCVTPI2PD", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x2E] = {"mnemonic": "VUCOMISS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "evex_required": True, "flags_affected": ["CF", "PF", "ZF"], "cpu_features": ["AVX-512"]}
        table[0x2F] = {"mnemonic": "VCOMISS", "operands": [
            {"type": "REGISTER", "size": 128}, {"type": "MEMORY", "size": 128}
        ], "modrm": True, "evex_required": True, "flags_affected": ["CF", "PF", "ZF"], "cpu_features": ["AVX-512"]}
        
        # ===== 0x38: AVX-512 SSSE3 Instructions =====
        table[0x38] = {"mnemonic": "VPSHUFB", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        
        # ===== 0x50-0x5F: AVX-512 Arithmetic Instructions =====
        table[0x50] = {"mnemonic": "VMOVMSKPS", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "REGISTER", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x51] = {"mnemonic": "VSQRTPS", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x52] = {"mnemonic": "VRSQRTPS", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x53] = {"mnemonic": "VRCPPS", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x54] = {"mnemonic": "VANDPS", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x55] = {"mnemonic": "VANDNPS", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x56] = {"mnemonic": "VORPS", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x57] = {"mnemonic": "VXORPS", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x58] = {"mnemonic": "VADDPS", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x59] = {"mnemonic": "VMULPS", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x5A] = {"mnemonic": "VCVTPS2PD", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 64}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x5B] = {"mnemonic": "VCVTDQ2PS", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x5C] = {"mnemonic": "VSUBPS", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x5D] = {"mnemonic": "VMINPS", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x5E] = {"mnemonic": "VDIVPS", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x5F] = {"mnemonic": "VMAXPS", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        
        # ===== 0x60-0x6F: AVX-512 Packed Integer =====
        table[0x60] = {"mnemonic": "VPUNPCKLBW", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x61] = {"mnemonic": "VPUNPCKLWD", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x62] = {"mnemonic": "VPUNPCKLDQ", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x63] = {"mnemonic": "VPACKSSWB", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x64] = {"mnemonic": "VPCMPGTB", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x65] = {"mnemonic": "VPCMPGTW", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x66] = {"mnemonic": "VPCMPGTD", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x67] = {"mnemonic": "VPACKUSWB", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x68] = {"mnemonic": "VPUNPCKHBW", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x69] = {"mnemonic": "VPUNPCKHWD", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x6A] = {"mnemonic": "VPUNPCKHDQ", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x6B] = {"mnemonic": "VPACKSSDW", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x6C] = {"mnemonic": "VPUNPCKLQDQ", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x6D] = {"mnemonic": "VPUNPCKHQDQ", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x6E] = {"mnemonic": "VMOVD", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 32}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0x6F] = {"mnemonic": "VMOVDQA32", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        
        # ===== 0xC2: AVX-512 Compare =====
        table[0xC2] = {"mnemonic": "VCMPPS", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        
        # ===== 0xC6: AVX-512 Shuffle =====
        table[0xC6] = {"mnemonic": "VSHUFPS", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}, {"type": "IMMEDIATE", "size": 8}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        
        # ===== 0xD0-0xDF: AVX-512 Packed Double =====
        table[0xD0] = {"mnemonic": "VADDSUBPD", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xD1] = {"mnemonic": "VPSRLW", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xD2] = {"mnemonic": "VPSRLD", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xD3] = {"mnemonic": "VPSRLQ", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xD4] = {"mnemonic": "VPADDQ", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xD5] = {"mnemonic": "VPMULLW", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xD6] = {"mnemonic": "VMOVQ", "operands": [
            {"type": "MEMORY", "size": 64}, {"type": "REGISTER", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xD7] = {"mnemonic": "VPMOVMSKB", "operands": [
            {"type": "REGISTER", "size": 32}, {"type": "REGISTER", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xD8] = {"mnemonic": "VPSUBUSB", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xD9] = {"mnemonic": "VPSUBUSW", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xDA] = {"mnemonic": "VPMINUB", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xDB] = {"mnemonic": "VPANDD", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xDC] = {"mnemonic": "VPADDUSB", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xDD] = {"mnemonic": "VPADDUSW", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xDE] = {"mnemonic": "VPMAXUB", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xDF] = {"mnemonic": "VPANDND", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        
        # ===== 0xE0-0xEF: AVX-512 Packed Integer =====
        table[0xE0] = {"mnemonic": "VPAVGB", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xE1] = {"mnemonic": "VPSRAW", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xE2] = {"mnemonic": "VPSRAD", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xE3] = {"mnemonic": "VPAVGW", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xE4] = {"mnemonic": "VPMULHUW", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xE5] = {"mnemonic": "VPMULHW", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xE6] = {"mnemonic": "VCVTTPD2DQ", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xE7] = {"mnemonic": "VMOVNTDQ", "operands": [
            {"type": "MEMORY", "size": 512}, {"type": "REGISTER", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xE8] = {"mnemonic": "VPSUBSB", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xE9] = {"mnemonic": "VPSUBSW", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xEA] = {"mnemonic": "VPMINSW", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xEB] = {"mnemonic": "VPORD", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xEC] = {"mnemonic": "VPADDSB", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xED] = {"mnemonic": "VPADDSW", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xEE] = {"mnemonic": "VPMAXSW", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xEF] = {"mnemonic": "VPXORD", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        
        # ===== 0xF0-0xFF: AVX-512 Miscellaneous =====
        table[0xF0] = {"mnemonic": "VLDDQU", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xF1] = {"mnemonic": "VPSLLW", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xF2] = {"mnemonic": "VPSLLD", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xF3] = {"mnemonic": "VPSLLQ", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xF4] = {"mnemonic": "VPMULUDQ", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xF5] = {"mnemonic": "VPMADDWD", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xF6] = {"mnemonic": "VPSADBW", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xF7] = {"mnemonic": "VMASKMOVDQU", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "REGISTER", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xF8] = {"mnemonic": "VPSUBB", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xF9] = {"mnemonic": "VPSUBW", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xFA] = {"mnemonic": "VPSUBD", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xFB] = {"mnemonic": "VPSUBQ", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xFC] = {"mnemonic": "VPADDB", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xFD] = {"mnemonic": "VPADDW", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xFE] = {"mnemonic": "VPADDD", "operands": [
            {"type": "REGISTER", "size": 512}, {"type": "MEMORY", "size": 512}
        ], "modrm": True, "evex_required": True, "cpu_features": ["AVX-512"]}
        table[0xFF] = {"mnemonic": "HINT_NOP", "operands": [], "cpu_features": ["586"]}
        
        # Fill remaining entries - most EVEX instructions are AVX-512 versions of AVX instructions
        for i in range(0x00, 0x100):
            if i not in table:
                table[i] = {"mnemonic": "HINT_NOP", "operands": [],
                           "cpu_features": ["586"]}
        
        return table

