"""
ELF Parser - Pure Python ELF (Executable and Linkable Format) file parser

Parses Linux/Unix ELF files including ELF32 and ELF64 formats.
Supports little-endian and big-endian byte orders.
"""

import struct
from pathlib import Path
from typing import Optional, Dict, Any, List, Union

from siorf.utils.logger import Logger
from siorf.binary_analysis.exceptions import BinaryParseError
from siorf.binary_analysis.models import ELFData


class ELFParser:
    """
    Pure Python ELF file parser.
    
    Parses ELF32 and ELF64 formats with complete error handling.
    """
    
    # ELF magic
    ELF_MAGIC = b'\x7fELF'
    
    # ELF class
    ELFCLASS32 = 1
    ELFCLASS64 = 2
    
    # Endianness
    ELFDATA2LSB = 1  # Little-endian
    ELFDATA2MSB = 2  # Big-endian
    
    # Machine types
    EM_386 = 3
    EM_X86_64 = 62
    EM_ARM = 40
    EM_AARCH64 = 183
    EM_MIPS = 8
    
    # Program header types
    PT_LOAD = 1
    PT_DYNAMIC = 2
    PT_INTERP = 3
    PT_NOTE = 4
    
    def __init__(self):
        """Initialize ELF parser."""
        self.logger = Logger.get_logger(__name__)
    
    async def parse(self, file_path: Union[str, Path, bytes]) -> ELFData:
        """
        Parse ELF file.
        
        Args:
            file_path: Path to ELF file or bytes data
            
        Returns:
            ELFData object with parsed information
            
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
            
            if len(data) < 16:
                raise BinaryParseError("File too small to be a valid ELF file")
            
            # Parse ELF header
            elf_header = self._parse_elf_header(data)
            
            # Determine endianness and bitness
            endianness = "little" if elf_header['e_ident'][5] == self.ELFDATA2LSB else "big"
            bitness = 32 if elf_header['e_ident'][4] == self.ELFCLASS32 else 64
            byte_order = '<' if endianness == "little" else '>'
            
            # Parse program headers
            program_headers = self._parse_program_headers(
                data, elf_header, byte_order, bitness
            )
            
            # Parse section headers
            section_headers = self._parse_section_headers(
                data, elf_header, byte_order, bitness
            )
            
            # Parse symbol table
            symbols = self._parse_symbol_table(
                data, section_headers, byte_order, bitness
            )
            
            # Parse dynamic linking info
            dynamic_info = self._parse_dynamic_info(
                data, program_headers, section_headers, byte_order, bitness
            )
            
            # Parse relocations
            relocations = self._parse_relocations(
                data, section_headers, byte_order, bitness
            )
            
            # Get architecture
            architecture = self._get_architecture(elf_header['e_machine'])
            
            return ELFData(
                architecture=architecture,
                entry_point=elf_header['e_entry'],
                sections=section_headers,
                segments=program_headers,
                symbols=symbols,
                dynamic_info=dynamic_info,
                relocations=relocations,
                endianness=endianness,
                bitness=bitness
            )
            
        except struct.error as e:
            raise BinaryParseError(f"Struct unpack error: {e}") from e
        except Exception as e:
            if isinstance(e, BinaryParseError):
                raise
            raise BinaryParseError(f"Error parsing ELF file: {e}") from e
    
    def _parse_elf_header(self, data: bytes) -> Dict[str, Any]:
        """Parse ELF header."""
        if len(data) < 16:
            raise BinaryParseError("Not enough data for ELF header")
        
        # Check magic
        if data[:4] != self.ELF_MAGIC:
            raise BinaryParseError("Invalid ELF magic")
        
        # Parse e_ident (16 bytes)
        e_ident = list(data[:16])
        ei_class = e_ident[4]
        ei_data = e_ident[5]
        
        if ei_class not in [self.ELFCLASS32, self.ELFCLASS64]:
            raise BinaryParseError(f"Invalid ELF class: {ei_class}")
        
        if ei_data not in [self.ELFDATA2LSB, self.ELFDATA2MSB]:
            raise BinaryParseError(f"Invalid ELF data encoding: {ei_data}")
        
        byte_order = '<' if ei_data == self.ELFDATA2LSB else '>'
        
        if ei_class == self.ELFCLASS32:
            # ELF32 header (52 bytes total)
            if len(data) < 52:
                raise BinaryParseError("Not enough data for ELF32 header")
            
            header_format = byte_order + 'HHIIIIIHHHHHH'
            header = struct.unpack(header_format, data[16:52])
            
            return {
                'e_ident': e_ident,
                'e_type': header[0],
                'e_machine': header[1],
                'e_version': header[2],
                'e_entry': header[3],
                'e_phoff': header[4],
                'e_shoff': header[5],
                'e_flags': header[6],
                'e_ehsize': header[7],
                'e_phentsize': header[8],
                'e_phnum': header[9],
                'e_shentsize': header[10],
                'e_shnum': header[11],
                'e_shstrndx': header[12]
            }
        else:
            # ELF64 header (64 bytes total)
            if len(data) < 64:
                raise BinaryParseError("Not enough data for ELF64 header")
            
            header_format = byte_order + 'HHIQQQIHHHHHH'
            header = struct.unpack(header_format, data[16:64])
            
            return {
                'e_ident': e_ident,
                'e_type': header[0],
                'e_machine': header[1],
                'e_version': header[2],
                'e_entry': header[3],
                'e_phoff': header[4],
                'e_shoff': header[5],
                'e_flags': header[6],
                'e_ehsize': header[7],
                'e_phentsize': header[8],
                'e_phnum': header[9],
                'e_shentsize': header[10],
                'e_shnum': header[11],
                'e_shstrndx': header[12]
            }
    
    def _parse_program_headers(self, data: bytes, elf_header: Dict[str, Any],
                              byte_order: str, bitness: int) -> List[Dict[str, Any]]:
        """Parse program headers."""
        program_headers = []
        
        e_phoff = elf_header['e_phoff']
        e_phentsize = elf_header['e_phentsize']
        e_phnum = elf_header['e_phnum']
        
        if e_phoff == 0 or e_phnum == 0:
            return program_headers
        
        for i in range(e_phnum):
            offset = e_phoff + (i * e_phentsize)
            
            if bitness == 32:
                if offset + 32 > len(data):
                    break
                ph_format = byte_order + 'IIIIIIII'
                ph = struct.unpack(ph_format, data[offset:offset+32])
                program_headers.append({
                    'p_type': ph[0],
                    'p_offset': ph[1],
                    'p_vaddr': ph[2],
                    'p_paddr': ph[3],
                    'p_filesz': ph[4],
                    'p_memsz': ph[5],
                    'p_flags': ph[6],
                    'p_align': ph[7]
                })
            else:
                if offset + 56 > len(data):
                    break
                ph_format = byte_order + 'IIQQQQQQ'
                ph = struct.unpack(ph_format, data[offset:offset+56])
                program_headers.append({
                    'p_type': ph[0],
                    'p_flags': ph[1],
                    'p_offset': ph[2],
                    'p_vaddr': ph[3],
                    'p_paddr': ph[4],
                    'p_filesz': ph[5],
                    'p_memsz': ph[6],
                    'p_align': ph[7]
                })
            
            # Extract permissions
            if bitness == 32:
                flags = program_headers[-1]['p_flags']
            else:
                flags = program_headers[-1]['p_flags']
            
            permissions = []
            if flags & 0x1:  # PF_X
                permissions.append('EXECUTE')
            if flags & 0x2:  # PF_W
                permissions.append('WRITE')
            if flags & 0x4:  # PF_R
                permissions.append('READ')
            program_headers[-1]['Permissions'] = permissions
        
        return program_headers
    
    def _parse_section_headers(self, data: bytes, elf_header: Dict[str, Any],
                              byte_order: str, bitness: int) -> List[Dict[str, Any]]:
        """Parse section headers."""
        section_headers = []
        
        e_shoff = elf_header['e_shoff']
        e_shentsize = elf_header['e_shentsize']
        e_shnum = elf_header['e_shnum']
        e_shstrndx = elf_header['e_shstrndx']
        
        if e_shoff == 0 or e_shnum == 0:
            return section_headers
        
        # Get string table for section names
        string_table = None
        if e_shstrndx < e_shnum:
            strtab_offset = e_shoff + (e_shstrndx * e_shentsize)
            if bitness == 32:
                if strtab_offset + 16 <= len(data):
                    sh_offset = struct.unpack(byte_order + 'I', 
                                            data[strtab_offset+16:strtab_offset+20])[0]
                    sh_size = struct.unpack(byte_order + 'I',
                                          data[strtab_offset+20:strtab_offset+24])[0]
                    if sh_offset + sh_size <= len(data):
                        string_table = data[sh_offset:sh_offset+sh_size]
            else:
                if strtab_offset + 24 <= len(data):
                    sh_offset = struct.unpack(byte_order + 'Q',
                                            data[strtab_offset+24:strtab_offset+32])[0]
                    sh_size = struct.unpack(byte_order + 'Q',
                                          data[strtab_offset+32:strtab_offset+40])[0]
                    if sh_offset + sh_size <= len(data):
                        string_table = data[sh_offset:sh_offset+sh_size]
        
        for i in range(e_shnum):
            offset = e_shoff + (i * e_shentsize)
            
            if bitness == 32:
                if offset + 40 > len(data):
                    break
                sh_format = byte_order + 'IIIIIIIIII'
                sh = struct.unpack(sh_format, data[offset:offset+40])
                section = {
                    'sh_name': sh[0],
                    'sh_type': sh[1],
                    'sh_flags': sh[2],
                    'sh_addr': sh[3],
                    'sh_offset': sh[4],
                    'sh_size': sh[5],
                    'sh_link': sh[6],
                    'sh_info': sh[7],
                    'sh_addralign': sh[8],
                    'sh_entsize': sh[9]
                }
            else:
                if offset + 64 > len(data):
                    break
                sh_format = byte_order + 'IIQQQQIIQQ'
                sh = struct.unpack(sh_format, data[offset:offset+64])
                section = {
                    'sh_name': sh[0],
                    'sh_type': sh[1],
                    'sh_flags': sh[2],
                    'sh_addr': sh[3],
                    'sh_offset': sh[4],
                    'sh_size': sh[5],
                    'sh_link': sh[6],
                    'sh_info': sh[7],
                    'sh_addralign': sh[8],
                    'sh_entsize': sh[9]
                }
            
            # Get section name
            if string_table and section['sh_name'] < len(string_table):
                name_end = section['sh_name']
                while name_end < len(string_table) and string_table[name_end] != 0:
                    name_end += 1
                section['Name'] = string_table[section['sh_name']:name_end].decode('utf-8', errors='ignore')
            else:
                section['Name'] = f"section_{i}"
            
            # Extract permissions
            flags = section['sh_flags']
            permissions = []
            if flags & 0x1:  # SHF_WRITE
                permissions.append('WRITE')
            if flags & 0x2:  # SHF_ALLOC
                permissions.append('ALLOC')
            if flags & 0x4:  # SHF_EXECINSTR
                permissions.append('EXECUTE')
            section['Permissions'] = permissions
            
            section_headers.append(section)
        
        return section_headers
    
    def _parse_symbol_table(self, data: bytes, sections: List[Dict[str, Any]],
                           byte_order: str, bitness: int) -> List[Dict[str, Any]]:
        """Parse symbol table."""
        symbols = []
        
        # Find .symtab section
        symtab_section = None
        strtab_section = None
        
        for section in sections:
            if section.get('Name') == '.symtab':
                symtab_section = section
            elif section.get('Name') == '.strtab':
                strtab_section = section
        
        if not symtab_section:
            return symbols
        
        # Get string table
        string_table = None
        if strtab_section:
            strtab_offset = strtab_section['sh_offset']
            strtab_size = strtab_section['sh_size']
            if strtab_offset + strtab_size <= len(data):
                string_table = data[strtab_offset:strtab_offset+strtab_size]
        
        # Parse symbols
        symtab_offset = symtab_section['sh_offset']
        symtab_size = symtab_section['sh_size']
        symtab_entsize = symtab_section['sh_entsize']
        
        if symtab_entsize == 0:
            return symbols
        
        num_symbols = symtab_size // symtab_entsize
        
        for i in range(num_symbols):
            offset = symtab_offset + (i * symtab_entsize)
            
            if bitness == 32:
                if offset + 16 > len(data):
                    break
                sym_format = byte_order + 'IIIBBH'
                sym = struct.unpack(sym_format, data[offset:offset+16])
                symbol = {
                    'st_name': sym[0],
                    'st_value': sym[1],
                    'st_size': sym[2],
                    'st_info': sym[3],
                    'st_other': sym[4],
                    'st_shndx': sym[5]
                }
            else:
                if offset + 24 > len(data):
                    break
                sym_format = byte_order + 'IBBHQQ'
                sym = struct.unpack(sym_format, data[offset:offset+24])
                symbol = {
                    'st_name': sym[0],
                    'st_info': sym[1],
                    'st_other': sym[2],
                    'st_shndx': sym[3],
                    'st_value': sym[4],
                    'st_size': sym[5]
                }
            
            # Get symbol name
            if string_table and symbol['st_name'] < len(string_table):
                name_end = symbol['st_name']
                while name_end < len(string_table) and string_table[name_end] != 0:
                    name_end += 1
                symbol['Name'] = string_table[symbol['st_name']:name_end].decode('utf-8', errors='ignore')
            else:
                symbol['Name'] = None
            
            symbols.append(symbol)
        
        return symbols
    
    def _parse_dynamic_info(self, data: bytes, program_headers: List[Dict[str, Any]],
                           sections: List[Dict[str, Any]], byte_order: str,
                           bitness: int) -> Optional[Dict[str, Any]]:
        """Parse dynamic linking information."""
        # Find PT_DYNAMIC segment
        dynamic_seg = None
        for ph in program_headers:
            if ph['p_type'] == self.PT_DYNAMIC:
                dynamic_seg = ph
                break
        
        if not dynamic_seg:
            return None
        
        dynamic_info = {
            'DT_NEEDED': [],
            'DT_SONAME': None,
            'DT_RPATH': None,
            'DT_RUNPATH': None,
            'DT_SYMTAB': None,
            'DT_STRTAB': None,
            'DT_REL': None,
            'DT_RELA': None,
            'DT_PLTGOT': None,
            'DT_INIT': None,
            'DT_FINI': None
        }
        
        try:
            dyn_offset = dynamic_seg['p_offset']
            dyn_size = dynamic_seg['p_filesz']
            dyn_entsize = 16 if bitness == 64 else 8
            
            num_entries = dyn_size // dyn_entsize
            
            for i in range(num_entries):
                entry_offset = dyn_offset + (i * dyn_entsize)
                
                if bitness == 32:
                    if entry_offset + 8 > len(data):
                        break
                    dyn_format = byte_order + 'II'
                    dyn = struct.unpack(dyn_format, data[entry_offset:entry_offset+8])
                    d_tag = dyn[0]
                    d_val = dyn[1]
                else:
                    if entry_offset + 16 > len(data):
                        break
                    dyn_format = byte_order + 'QQ'
                    dyn = struct.unpack(dyn_format, data[entry_offset:entry_offset+16])
                    d_tag = dyn[0]
                    d_val = dyn[1]
                
                # DT_NULL marks end
                if d_tag == 0:
                    break
                
                # Parse dynamic tags
                if d_tag == 1:  # DT_NEEDED
                    # d_val is offset in string table
                    dynamic_info['DT_NEEDED'].append(d_val)
                elif d_tag == 14:  # DT_SONAME
                    dynamic_info['DT_SONAME'] = d_val
                elif d_tag == 15:  # DT_RPATH
                    dynamic_info['DT_RPATH'] = d_val
                elif d_tag == 29:  # DT_RUNPATH
                    dynamic_info['DT_RUNPATH'] = d_val
                elif d_tag == 6:  # DT_SYMTAB
                    dynamic_info['DT_SYMTAB'] = d_val
                elif d_tag == 5:  # DT_STRTAB
                    dynamic_info['DT_STRTAB'] = d_val
                elif d_tag == 17:  # DT_REL
                    dynamic_info['DT_REL'] = d_val
                elif d_tag == 7:  # DT_RELA
                    dynamic_info['DT_RELA'] = d_val
                elif d_tag == 3:  # DT_PLTGOT
                    dynamic_info['DT_PLTGOT'] = d_val
                elif d_tag == 12:  # DT_INIT
                    dynamic_info['DT_INIT'] = d_val
                elif d_tag == 13:  # DT_FINI
                    dynamic_info['DT_FINI'] = d_val
        
        except Exception as e:
            self.logger.warning(f"Error parsing dynamic info: {e}")
        
        return dynamic_info
    
    def _parse_relocations(self, data: bytes, sections: List[Dict[str, Any]],
                          byte_order: str, bitness: int) -> List[Dict[str, Any]]:
        """Parse relocation entries."""
        relocations = []
        
        # Find .rel or .rela sections
        for section in sections:
            section_name = section.get('Name', '')
            if section_name.startswith('.rel') and section_name != '.rela':
                # REL format
                rel_offset = section['sh_offset']
                rel_size = section['sh_size']
                rel_entsize = section['sh_entsize']
                
                if rel_entsize == 0:
                    continue
                
                num_entries = rel_size // rel_entsize
                
                for i in range(num_entries):
                    entry_offset = rel_offset + (i * rel_entsize)
                    
                    if bitness == 32:
                        if entry_offset + 8 > len(data):
                            break
                        rel_format = byte_order + 'II'
                        rel = struct.unpack(rel_format, data[entry_offset:entry_offset+8])
                        relocations.append({
                            'r_offset': rel[0],
                            'r_info': rel[1]
                        })
                    else:
                        if entry_offset + 16 > len(data):
                            break
                        rel_format = byte_order + 'QQ'
                        rel = struct.unpack(rel_format, data[entry_offset:entry_offset+16])
                        relocations.append({
                            'r_offset': rel[0],
                            'r_info': rel[1]
                        })
            
            elif section_name.startswith('.rela'):
                # RELA format (with addend)
                rela_offset = section['sh_offset']
                rela_size = section['sh_size']
                rela_entsize = section['sh_entsize']
                
                if rela_entsize == 0:
                    continue
                
                num_entries = rela_size // rela_entsize
                
                for i in range(num_entries):
                    entry_offset = rela_offset + (i * rela_entsize)
                    
                    if bitness == 32:
                        if entry_offset + 12 > len(data):
                            break
                        rela_format = byte_order + 'III'
                        rela = struct.unpack(rela_format, data[entry_offset:entry_offset+12])
                        relocations.append({
                            'r_offset': rela[0],
                            'r_info': rela[1],
                            'r_addend': rela[2]
                        })
                    else:
                        if entry_offset + 24 > len(data):
                            break
                        rela_format = byte_order + 'QQQ'
                        rela = struct.unpack(rela_format, data[entry_offset:entry_offset+24])
                        relocations.append({
                            'r_offset': rela[0],
                            'r_info': rela[1],
                            'r_addend': rela[2]
                        })
        
        return relocations
    
    def _get_architecture(self, machine: int) -> str:
        """Get architecture string from machine type."""
        arch_map = {
            self.EM_386: "x86",
            self.EM_X86_64: "x64",
            self.EM_ARM: "arm",
            self.EM_AARCH64: "arm64",
            self.EM_MIPS: "mips"
        }
        return arch_map.get(machine, f"unknown_{hex(machine)}")

