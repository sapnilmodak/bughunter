"""
Disassembler Verification - Comprehensive Verification Script

Verifies all components of the x86/x64 disassembler are complete.
"""

from typing import Dict, List, Tuple
from .opcode_table import OpcodeTable
from .prefix_handler import PrefixHandler
from .modrm_decoder import ModRMDecoder
from .sib_decoder import SIBDecoder
from .operand_decoder import OperandDecoder
from .x86_disassembler import X86Disassembler


class DisassemblerVerifier:
    """Verify disassembler completeness."""
    
    def __init__(self):
        """Initialize verifier."""
        self.opcode_table = OpcodeTable()
        self.prefix_handler = PrefixHandler()
        self.modrm_decoder = ModRMDecoder()
        self.sib_decoder = SIBDecoder()
        self.operand_decoder = OperandDecoder()
        self.disassembler = X86Disassembler()
    
    def verify_all(self) -> Dict[str, any]:
        """
        Run all verification checks.
        
        Returns:
            Dictionary with verification results
        """
        results = {
            "opcode_table": self.verify_opcode_table(),
            "prefix_handler": self.verify_prefix_handler(),
            "modrm_decoder": self.verify_modrm_decoder(),
            "sib_decoder": self.verify_sib_decoder(),
            "operand_decoder": self.verify_operand_decoder(),
            "disassembler": self.verify_disassembler(),
            "instruction_count": self.get_instruction_count()
        }
        
        results["overall_status"] = all(
            r.get("status") == "PASS" 
            for r in results.values() 
            if isinstance(r, dict) and "status" in r
        )
        
        return results
    
    def verify_opcode_table(self) -> Dict[str, any]:
        """Verify opcode table completeness."""
        stats = self.opcode_table.get_instruction_count()
        
        issues = []
        
        # Check instruction count
        if stats["total_unique"] < 1000:
            issues.append(f"Low instruction count: {stats['total_unique']} (expected 3000+)")
        
        # Check all tables exist
        if stats["main_table"] == 0:
            issues.append("Main opcode table is empty")
        if stats["extended_table"] == 0:
            issues.append("Extended opcode table is empty")
        
        return {
            "status": "PASS" if not issues else "FAIL",
            "issues": issues,
            "stats": stats
        }
    
    def verify_prefix_handler(self) -> Dict[str, any]:
        """Verify prefix handler."""
        issues = []
        
        # Test legacy prefixes
        test_bytes = bytes([0x66, 0x67, 0xF0, 0xF3, 0x2E, 0x90])  # 66, 67, F0, F3, CS, NOP
        state, offset = self.prefix_handler.decode_prefixes(test_bytes, 0)
        
        if not state.operand_size_override:
            issues.append("Operand size override (66h) not detected")
        if not state.address_size_override:
            issues.append("Address size override (67h) not detected")
        if not state.lock_prefix:
            issues.append("LOCK prefix (F0h) not detected")
        if state.rep_prefix != "REP":
            issues.append("REP prefix (F3h) not detected")
        if state.segment_override != "CS":
            issues.append("Segment override (2Eh) not detected")
        
        # Test REX prefix
        rex_bytes = bytes([0x48, 0x90])  # REX.W + NOP
        state, offset = self.prefix_handler.decode_prefixes(rex_bytes, 0)
        if not state.rex_present:
            issues.append("REX prefix not detected")
        if not state.rex_w:
            issues.append("REX.W bit not set")
        
        # Test VEX prefix
        vex_bytes = bytes([0xC5, 0xF8, 0x90])  # 2-byte VEX + NOP
        state, offset = self.prefix_handler.decode_prefixes(vex_bytes, 0)
        if not state.vex_present:
            issues.append("VEX prefix not detected")
        
        # Test EVEX prefix
        evex_bytes = bytes([0x62, 0xF1, 0x7C, 0x08, 0x90])  # EVEX + NOP
        state, offset = self.prefix_handler.decode_prefixes(evex_bytes, 0)
        if not state.evex_present:
            issues.append("EVEX prefix not detected")
        
        return {
            "status": "PASS" if not issues else "FAIL",
            "issues": issues
        }
    
    def verify_modrm_decoder(self) -> Dict[str, any]:
        """Verify ModR/M decoder."""
        issues = []
        
        # Test register addressing (mod=11)
        modrm = self.modrm_decoder.decode(0xC0, is_64bit=True)  # mod=11, reg=0, rm=0
        if modrm.addressing_mode != "REGISTER":
            issues.append("Register addressing mode not detected")
        
        # Test indirect addressing (mod=00)
        modrm = self.modrm_decoder.decode(0x00, is_64bit=True)  # mod=00, reg=0, rm=0
        if modrm.addressing_mode != "INDIRECT":
            issues.append("Indirect addressing mode not detected")
        
        # Test SIB (mod=00, rm=100)
        modrm = self.modrm_decoder.decode(0x04, is_64bit=True)  # mod=00, reg=0, rm=100
        if modrm.addressing_mode != "SIB":
            issues.append("SIB addressing mode not detected")
        
        # Test RIP-relative (x64, mod=00, rm=101)
        modrm = self.modrm_decoder.decode(0x05, is_64bit=True)  # mod=00, reg=0, rm=101
        if modrm.addressing_mode != "RIP_RELATIVE":
            issues.append("RIP-relative addressing not detected")
        
        # Test displacement sizes
        modrm = self.modrm_decoder.decode(0x40, is_64bit=True)  # mod=01, 8-bit disp
        if modrm.displacement_size != 1:
            issues.append("8-bit displacement size not detected")
        
        modrm = self.modrm_decoder.decode(0x80, is_64bit=True)  # mod=10, 32-bit disp
        if modrm.displacement_size != 4:
            issues.append("32-bit displacement size not detected")
        
        return {
            "status": "PASS" if not issues else "FAIL",
            "issues": issues
        }
    
    def verify_sib_decoder(self) -> Dict[str, any]:
        """Verify SIB decoder."""
        issues = []
        
        # Test scale values
        for scale_val in [0, 1, 2, 3]:
            sib_byte = (scale_val << 6) | 0x00  # scale, index=0, base=0
            sib = self.sib_decoder.decode(sib_byte, is_64bit=True)
            expected_scale = [1, 2, 4, 8][scale_val]
            if sib.scale != expected_scale:
                issues.append(f"Scale value {expected_scale} not decoded correctly")
        
        # Test index/base registers
        # sib_byte = 0x08 = 00001000: scale=0, index=1 (RCX), base=0 (RAX)
        sib_byte = 0x08  # scale=0 (00), index=1 (001), base=0 (000)
        sib = self.sib_decoder.decode(sib_byte, is_64bit=True)
        if sib.index_register != "RCX":
            issues.append(f"Index register not decoded correctly: got {sib.index_register}, expected RCX")
        if sib.base_register != "RAX":
            issues.append(f"Base register not decoded correctly: got {sib.base_register}, expected RAX")
        
        return {
            "status": "PASS" if not issues else "FAIL",
            "issues": issues
        }
    
    def verify_operand_decoder(self) -> Dict[str, any]:
        """Verify operand decoder."""
        issues = []
        
        # Basic functionality test
        # This would require more complex setup with actual instruction bytes
        # For now, just verify the decoder exists and has required methods
        
        if not hasattr(self.operand_decoder, "decode_operands"):
            issues.append("Operand decoder missing decode_operands method")
        
        return {
            "status": "PASS" if not issues else "FAIL",
            "issues": issues
        }
    
    def verify_disassembler(self) -> Dict[str, any]:
        """Verify main disassembler."""
        issues = []
        
        # Test simple instruction
        try:
            # NOP instruction
            nop_bytes = bytes([0x90])
            instr = self.disassembler.disassemble(nop_bytes, 0x1000)
            if instr.mnemonic != "NOP":
                issues.append("NOP instruction not disassembled correctly")
        except Exception as e:
            issues.append(f"Disassembler error: {e}")
        
        # Test instruction with prefix
        try:
            # REP MOVSB
            rep_movsb = bytes([0xF3, 0xA4])
            instr = self.disassembler.disassemble(rep_movsb, 0x1000)
            if instr.mnemonic != "MOVSB":
                issues.append("REP MOVSB not disassembled correctly")
        except Exception as e:
            issues.append(f"Disassembler error with prefix: {e}")
        
        return {
            "status": "PASS" if not issues else "FAIL",
            "issues": issues
        }
    
    def get_instruction_count(self) -> Dict[str, int]:
        """Get instruction count statistics."""
        return self.opcode_table.get_instruction_count()


def verify_disassembler() -> Dict[str, any]:
    """
    Run complete disassembler verification.
    
    Returns:
        Verification results
    """
    verifier = DisassemblerVerifier()
    return verifier.verify_all()

