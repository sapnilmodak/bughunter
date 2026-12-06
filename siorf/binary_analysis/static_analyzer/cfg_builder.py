"""
CFG Builder - Control Flow Graph Construction

Builds control flow graphs from disassembled code.
"""

from typing import List, Dict, Set, Optional
from dataclasses import dataclass, field

from siorf.utils.logger import Logger
from siorf.binary_analysis.models import Instruction


@dataclass
class BasicBlock:
    """Basic block in control flow graph."""
    start_address: int
    end_address: int
    instructions: List[Instruction]
    successors: List[int] = field(default_factory=list)
    predecessors: List[int] = field(default_factory=list)


@dataclass
class CFG:
    """Control Flow Graph."""
    basic_blocks: List[BasicBlock]
    entry_block: Optional[int] = None
    edges: List[tuple[int, int]] = field(default_factory=list)


class CFGBuilder:
    """
    Build Control Flow Graph from instructions.
    
    Identifies basic blocks and control flow edges.
    """
    
    def __init__(self):
        """Initialize CFG builder."""
        self.logger = Logger.get_logger(__name__)
    
    def build(self, instructions: List[Instruction]) -> CFG:
        """
        Build CFG from instructions.
        
        Args:
            instructions: List of disassembled instructions
            
        Returns:
            CFG object
        """
        if not instructions:
            return CFG(basic_blocks=[])
        
        # Step 1: Identify basic block boundaries
        block_starts = self._identify_block_starts(instructions)
        
        # Step 2: Create basic blocks
        basic_blocks = self._create_basic_blocks(instructions, block_starts)
        
        # Step 3: Build control flow edges
        edges = self._build_edges(basic_blocks, instructions)
        
        # Step 4: Set entry block
        entry_block = 0 if basic_blocks else None
        
        return CFG(
            basic_blocks=basic_blocks,
            entry_block=entry_block,
            edges=edges
        )
    
    def _identify_block_starts(self, instructions: List[Instruction]) -> Set[int]:
        """Identify basic block start addresses."""
        block_starts = {0}  # First instruction is always a block start
        
        for i, inst in enumerate(instructions):
            mnemonic = inst.mnemonic.upper()
            
            # Instructions that end basic blocks
            if mnemonic in ["RET", "RETN", "RETQ", "JMP", "CALL"]:
                # Next instruction (if exists) is a block start
                if i + 1 < len(instructions):
                    block_starts.add(instructions[i + 1].address)
            
            # Conditional jumps
            elif mnemonic.startswith("J") and mnemonic not in ["JMP"]:
                # Both target and next instruction are block starts
                if i + 1 < len(instructions):
                    block_starts.add(instructions[i + 1].address)
                # Target address would be extracted from operand
        
        return block_starts
    
    def _create_basic_blocks(self, instructions: List[Instruction],
                            block_starts: Set[int]) -> List[BasicBlock]:
        """Create basic blocks."""
        basic_blocks = []
        current_block_insts = []
        current_start = None
        
        for inst in instructions:
            if inst.address in block_starts:
                # Start new block
                if current_start is not None and current_block_insts:
                    # Finish previous block
                    basic_blocks.append(BasicBlock(
                        start_address=current_start,
                        end_address=current_block_insts[-1].address + current_block_insts[-1].length,
                        instructions=current_block_insts
                    ))
                
                current_start = inst.address
                current_block_insts = [inst]
            else:
                current_block_insts.append(inst)
        
        # Add last block
        if current_start is not None and current_block_insts:
            basic_blocks.append(BasicBlock(
                start_address=current_start,
                end_address=current_block_insts[-1].address + current_block_insts[-1].length,
                instructions=current_block_insts
            ))
        
        return basic_blocks
    
    def _build_edges(self, basic_blocks: List[BasicBlock],
                    instructions: List[Instruction]) -> List[tuple[int, int]]:
        """Build control flow edges."""
        edges = []
        address_to_block = {block.start_address: i for i, block in enumerate(basic_blocks)}
        
        for i, block in enumerate(basic_blocks):
            last_inst = block.instructions[-1]
            mnemonic = last_inst.mnemonic.upper()
            
            if mnemonic == "RET" or mnemonic == "RETN" or mnemonic == "RETQ":
                # No successors
                pass
            elif mnemonic == "JMP":
                # Unconditional jump - one successor
                target = self._extract_jump_target(last_inst)
                if target and target in address_to_block:
                    target_idx = address_to_block[target]
                    edges.append((i, target_idx))
                    block.successors.append(target_idx)
                    basic_blocks[target_idx].predecessors.append(i)
            elif mnemonic.startswith("J") and mnemonic != "JMP":
                # Conditional jump - two successors (taken and not taken)
                target = self._extract_jump_target(last_inst)
                if target and target in address_to_block:
                    target_idx = address_to_block[target]
                    edges.append((i, target_idx))
                    block.successors.append(target_idx)
                    basic_blocks[target_idx].predecessors.append(i)
                
                # Not taken (fall through)
                if i + 1 < len(basic_blocks):
                    edges.append((i, i + 1))
                    block.successors.append(i + 1)
                    basic_blocks[i + 1].predecessors.append(i)
            elif mnemonic == "CALL":
                # Call - fall through to next block
                if i + 1 < len(basic_blocks):
                    edges.append((i, i + 1))
                    block.successors.append(i + 1)
                    basic_blocks[i + 1].predecessors.append(i)
            else:
                # Fall through to next block
                if i + 1 < len(basic_blocks):
                    edges.append((i, i + 1))
                    block.successors.append(i + 1)
                    basic_blocks[i + 1].predecessors.append(i)
        
        return edges
    
    def _extract_jump_target(self, inst: Instruction) -> Optional[int]:
        """Extract jump target address from instruction."""
        if not inst.operands:
            return None
        
        # Try to parse first operand as address
        target_str = inst.operands[0]
        try:
            if target_str.startswith("0x"):
                return int(target_str, 16)
            else:
                return int(target_str)
        except ValueError:
            return None

