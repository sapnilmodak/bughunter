import os

filepath = "d:/bug huinter/siorf/binary_analysis/engine.py"

with open(filepath, 'r', encoding='utf-8') as f:
    content = f.read()

# 1. Update caller to pass sections
old_call = """                static_results = await self.static_analysis(
                    binary_path, 
                    progress_callback,
                    imports=binary_data.get('imports', []),
                    base_address=binary_data.get('base_address', 0)
                )"""

new_call = """                static_results = await self.static_analysis(
                    binary_path, 
                    progress_callback,
                    imports=binary_data.get('imports', []),
                    base_address=binary_data.get('base_address', 0),
                    sections=binary_data.get('sections', [])
                )"""

if old_call in content:
    content = content.replace(old_call, new_call)
    print("Updated caller signature.")
else:
    # Try with single-line or slightly differentSpacing
    print("Could not find old caller. Edits might have changed lines.")

# 2. Update def signature 
old_def = """    async def static_analysis(self, binary_path: str,
                             progress_callback: Optional[Callable[[str, float], None]] = None,
                             imports: Optional[List[Dict]] = None,
                             base_address: int = 0) -> Dict[str, Any]:"""

new_def = """    async def static_analysis(self, binary_path: str,
                             progress_callback: Optional[Callable[[str, float], None]] = None,
                             imports: Optional[List[Dict]] = None,
                             base_address: int = 0,
                             sections: Optional[List[Dict]] = None) -> Dict[str, Any]:"""

if old_def in content:
    content = content.replace(old_def, new_def)
    print("Updated definition signature.")

# 3. Update disassembly loop INSIDE static_analysis
old_disas = """            if self.x86_disassembler:
                instructions = await asyncio.to_thread(self.x86_disassembler.disassemble_range, binary_data)
            elif self.arm_disassembler:
                instructions = await asyncio.to_thread(self.arm_disassembler.disassemble_range, binary_data)
            else:
                instructions = []"""

new_disas = """            # Filter executable sections
            exec_sections = []
            if sections:
                exec_sections = [s for s in sections if 'EXECUTE' in s.get('Permissions', [])]
                if not exec_sections:
                    exec_sections = [s for s in sections if s.get('Name') in ['.text', 'CODE']]
            
            instructions = []
            if exec_sections:
                for sec in exec_sections:
                    offset = sec.get('PointerToRawData', 0)
                    size = sec.get('SizeOfRawData', 0)
                    vaddr = sec.get('VirtualAddress', 0)
                    # Use VirtualAddress as starting address for relative offsets
                    if offset > 0 and size > 0 and (offset + size) <= len(binary_data):
                        sec_bytes = binary_data[offset : offset + size]
                        if self.x86_disassembler:
                            sec_inst = await asyncio.to_thread(
                                self.x86_disassembler.disassemble_range, sec_bytes, start_address=vaddr
                            )
                            instructions.extend(sec_inst)
                        elif self.arm_disassembler:
                            sec_inst = await asyncio.to_thread(
                                self.arm_disassembler.disassemble_range, sec_bytes, start_address=vaddr
                            )
                            instructions.extend(sec_inst)
            else:
                # Fallback to entire file
                if self.x86_disassembler:
                    instructions = await asyncio.to_thread(self.x86_disassembler.disassemble_range, binary_data)
                elif self.arm_disassembler:
                    instructions = await asyncio.to_thread(self.arm_disassembler.disassemble_range, binary_data)"""

if old_disas in content:
    content = content.replace(old_disas, new_disas)
    print("Updated disassembly range loops.")

with open(filepath, 'w', encoding='utf-8') as f:
    f.write(content)

print("Patch complete.")
