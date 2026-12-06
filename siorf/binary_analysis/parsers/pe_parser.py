"""
PE Parser - Pure Python PE (Portable Executable) file parser

Parses Windows PE files including PE32 and PE32+ formats.
Supports parsing of DOS header, NT header, sections, imports, exports,
resources, relocations, and debug information.
"""

import struct
from pathlib import Path
from typing import Optional, Dict, Any, List, Union
import mmap

from siorf.utils.logger import Logger
from siorf.binary_analysis.exceptions import BinaryParseError
from siorf.binary_analysis.models import PEData


class PEParser:
    """
    Pure Python PE file parser.
    
    Parses PE32 and PE32+ formats with complete error handling.
    """
    
    # PE constants
    DOS_SIGNATURE = 0x5A4D  # "MZ"
    PE_SIGNATURE = 0x00004550  # "PE\0\0"
    
    # Machine types
    IMAGE_FILE_MACHINE_I386 = 0x014C
    IMAGE_FILE_MACHINE_AMD64 = 0x8664
    IMAGE_FILE_MACHINE_ARM = 0x01C0
    IMAGE_FILE_MACHINE_ARM64 = 0xAA64
    
    # Section characteristics
    IMAGE_SCN_MEM_EXECUTE = 0x20000000
    IMAGE_SCN_MEM_READ = 0x40000000
    IMAGE_SCN_MEM_WRITE = 0x80000000
    
    # DLL characteristics
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040  # ASLR
    IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100  # DEP
    
    def __init__(self):
        """Initialize PE parser."""
        self.logger = Logger.get_logger(__name__)
    
    async def parse(self, file_path: Union[str, Path, bytes]) -> PEData:
        """
        Parse PE file.
        
        Args:
            file_path: Path to PE file or bytes data
            
        Returns:
            PEData object with parsed information
            
        Raises:
            BinaryParseError: If file cannot be parsed
        """
        try:
            if isinstance(file_path, bytes):
                data = file_path
                file_size = len(data)
            else:
                path = Path(file_path)
                if not path.exists():
                    raise BinaryParseError(f"File not found: {file_path}")
                
                file_size = path.stat().st_size
                with path.open('rb') as f:
                    data = f.read()
            
            if len(data) < 64:
                raise BinaryParseError("File too small to be a valid PE file")
            
            # Parse DOS header
            dos_header = self._parse_dos_header(data)
            if dos_header['e_magic'] != self.DOS_SIGNATURE:
                raise BinaryParseError("Invalid DOS signature")
            
            e_lfanew = dos_header['e_lfanew']
            if e_lfanew >= len(data) or e_lfanew < 0:
                raise BinaryParseError(f"Invalid e_lfanew value: {e_lfanew}")
            
            # Parse NT header
            nt_header = self._parse_nt_header(data, e_lfanew)
            
            # Determine architecture
            architecture = self._get_architecture(nt_header['coff']['Machine'])
            
            # Parse sections
            sections = self._parse_sections(data, nt_header, e_lfanew)
            
            # Parse imports
            imports_list = self._parse_imports(data, nt_header, sections)
            
            # Parse exports
            exports_list = self._parse_exports(data, nt_header, sections)
            
            # Parse resources
            resources = self._parse_resources(data, nt_header, sections)
            
            # Parse relocations
            relocations = self._parse_relocations(data, nt_header, sections)
            
            # Parse debug info
            debug_info = self._parse_debug_info(data, nt_header, sections)
            
            # Extract optional header info
            optional_header = nt_header.get('optional', {})
            entry_point = optional_header.get('AddressOfEntryPoint', 0)
            base_address = optional_header.get('ImageBase', 0)
            subsystem = optional_header.get('Subsystem', 0)
            dll_characteristics = optional_header.get('DllCharacteristics', 0)
            timestamp = nt_header['coff'].get('TimeDateStamp', 0)
            
            return PEData(
                architecture=architecture,
                entry_point=entry_point,
                base_address=base_address,
                sections=sections,
                imports=imports_list,
                exports=exports_list,
                resources=resources,
                relocations=relocations,
                debug_info=debug_info,
                subsystem=self._get_subsystem_name(subsystem),
                dll_characteristics=dll_characteristics,
                timestamp=timestamp
            )
            
        except struct.error as e:
            raise BinaryParseError(f"Struct unpack error: {e}") from e
        except Exception as e:
            if isinstance(e, BinaryParseError):
                raise
            raise BinaryParseError(f"Error parsing PE file: {e}") from e
    
    def _parse_dos_header(self, data: bytes) -> Dict[str, Any]:
        """Parse DOS header."""
        if len(data) < 64:
            raise BinaryParseError("Not enough data for DOS header")
        
        # DOS header structure (64 bytes: 30 WORDs + 1 DWORD for e_lfanew)
        dos_fields = struct.unpack('<30HI', data[:64])
        
        return {
            'e_magic': dos_fields[0],
            'e_cblp': dos_fields[1],
            'e_cp': dos_fields[2],
            'e_crlc': dos_fields[3],
            'e_cparhdr': dos_fields[4],
            'e_minalloc': dos_fields[5],
            'e_maxalloc': dos_fields[6],
            'e_ss': dos_fields[7],
            'e_sp': dos_fields[8],
            'e_csum': dos_fields[9],
            'e_ip': dos_fields[10],
            'e_cs': dos_fields[11],
            'e_lfarlc': dos_fields[12],
            'e_ovno': dos_fields[13],
            'e_res': dos_fields[14:18],
            'e_oemid': dos_fields[18],
            'e_oeminfo': dos_fields[19],
            'e_res2': dos_fields[20:30],
            'e_lfanew': dos_fields[30]
        }
    
    def _parse_nt_header(self, data: bytes, offset: int) -> Dict[str, Any]:
        """Parse NT header (PE signature + COFF header + Optional header)."""
        if offset + 4 > len(data):
            raise BinaryParseError("Not enough data for PE signature")
        
        # Check PE signature
        pe_sig = struct.unpack('<I', data[offset:offset+4])[0]
        if pe_sig != self.PE_SIGNATURE:
            raise BinaryParseError(f"Invalid PE signature: {hex(pe_sig)}")
        
        coff_offset = offset + 4
        
        # Parse COFF header (20 bytes)
        if coff_offset + 20 > len(data):
            raise BinaryParseError("Not enough data for COFF header")
        
        coff = struct.unpack('<HHIIIHH', data[coff_offset:coff_offset+20])
        coff_header = {
            'Machine': coff[0],
            'NumberOfSections': coff[1],
            'TimeDateStamp': coff[2],
            'PointerToSymbolTable': coff[3],
            'NumberOfSymbols': coff[4],
            'SizeOfOptionalHeader': coff[5],
            'Characteristics': coff[6]
        }
        
        # Parse Optional header
        optional_offset = coff_offset + 20
        optional_header = {}
        
        if coff_header['SizeOfOptionalHeader'] > 0:
            if optional_offset + 2 > len(data):
                raise BinaryParseError("Not enough data for optional header magic")
            
            magic = struct.unpack('<H', data[optional_offset:optional_offset+2])[0]
            is_pe32_plus = (magic == 0x20B)  # PE32+ (64-bit)
            is_pe32 = (magic == 0x10B)  # PE32 (32-bit)
            
            if not (is_pe32 or is_pe32_plus):
                raise BinaryParseError(f"Invalid optional header magic: {hex(magic)}")
            
            if is_pe32_plus:
                # PE32+ optional header (112 bytes)
                if optional_offset + 112 > len(data):
                    raise BinaryParseError("Not enough data for PE32+ optional header")
                
                opt = struct.unpack('<HBBIIIIIQIIHHHHHHIIIIHHQQQQII', 
                                   data[optional_offset:optional_offset+112])
                optional_header = {
                    'Magic': opt[0],
                    'MajorLinkerVersion': opt[1],
                    'MinorLinkerVersion': opt[2],
                    'SizeOfCode': opt[3],
                    'SizeOfInitializedData': opt[4],
                    'SizeOfUninitializedData': opt[5],
                    'AddressOfEntryPoint': opt[6],
                    'BaseOfCode': opt[7],
                    'ImageBase': opt[8],
                    'SectionAlignment': opt[9],
                    'FileAlignment': opt[10],
                    'MajorOperatingSystemVersion': opt[11],
                    'MinorOperatingSystemVersion': opt[12],
                    'MajorImageVersion': opt[13],
                    'MinorImageVersion': opt[14],
                    'MajorSubsystemVersion': opt[15],
                    'MinorSubsystemVersion': opt[16],
                    'Win32VersionValue': opt[17],
                    'SizeOfImage': opt[18],
                    'SizeOfHeaders': opt[19],
                    'CheckSum': opt[20],
                    'Subsystem': opt[21],
                    'DllCharacteristics': opt[22],
                    'SizeOfStackReserve': opt[23],
                    'SizeOfStackCommit': opt[24],
                    'SizeOfHeapReserve': opt[25],
                    'SizeOfHeapCommit': opt[26],
                    'LoaderFlags': opt[27],
                    'NumberOfRvaAndSizes': opt[28]
                }
                
                # Data directories (16 entries, 8 bytes each = 128 bytes)
                data_dir_offset = optional_offset + 112
                if data_dir_offset + 128 <= len(data):
                    optional_header['DataDirectory'] = self._parse_data_directories(
                        data, data_dir_offset, 16
                    )
            else:
                # PE32 optional header (96 bytes)
                if optional_offset + 96 > len(data):
                    raise BinaryParseError("Not enough data for PE32 optional header")
                
                opt = struct.unpack('<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII', 
                                   data[optional_offset:optional_offset+96])
                optional_header = {
                    'Magic': opt[0],
                    'MajorLinkerVersion': opt[1],
                    'MinorLinkerVersion': opt[2],
                    'SizeOfCode': opt[3],
                    'SizeOfInitializedData': opt[4],
                    'SizeOfUninitializedData': opt[5],
                    'AddressOfEntryPoint': opt[6],
                    'BaseOfCode': opt[7],
                    'BaseOfData': opt[8],
                    'ImageBase': opt[9],
                    'SectionAlignment': opt[10],
                    'FileAlignment': opt[11],
                    'MajorOperatingSystemVersion': opt[12],
                    'MinorOperatingSystemVersion': opt[13],
                    'MajorImageVersion': opt[14],
                    'MinorImageVersion': opt[15],
                    'MajorSubsystemVersion': opt[16],
                    'MinorSubsystemVersion': opt[17],
                    'Win32VersionValue': opt[18],
                    'SizeOfImage': opt[19],
                    'SizeOfHeaders': opt[20],
                    'CheckSum': opt[21],
                    'Subsystem': opt[22],
                    'DllCharacteristics': opt[23],
                    'SizeOfStackReserve': opt[24],
                    'SizeOfStackCommit': opt[25],
                    'SizeOfHeapReserve': opt[26],
                    'SizeOfHeapCommit': opt[27],
                    'LoaderFlags': opt[28],
                    'NumberOfRvaAndSizes': opt[29]
                }
                
                # Data directories
                data_dir_offset = optional_offset + 96
                if data_dir_offset + 128 <= len(data):
                    optional_header['DataDirectory'] = self._parse_data_directories(
                        data, data_dir_offset, 16
                    )
        
        return {
            'signature': pe_sig,
            'coff': coff_header,
            'optional': optional_header
        }
    
    def _parse_data_directories(self, data: bytes, offset: int, count: int) -> List[Dict[str, Any]]:
        """Parse data directory entries."""
        directories = []
        for i in range(count):
            dir_offset = offset + (i * 8)
            if dir_offset + 8 > len(data):
                break
            rva, size = struct.unpack('<II', data[dir_offset:dir_offset+8])
            directories.append({
                'RVA': rva,
                'Size': size
            })
        return directories
    
    def _parse_sections(self, data: bytes, nt_header: Dict[str, Any], 
                       nt_offset: int) -> List[Dict[str, Any]]:
        """Parse section table."""
        sections = []
        coff = nt_header['coff']
        num_sections = coff['NumberOfSections']
        
        if num_sections == 0:
            return sections
        
        # Calculate section table offset
        coff_offset = nt_offset + 4
        optional_size = coff.get('SizeOfOptionalHeader', 0)
        section_table_offset = coff_offset + 20 + optional_size
        
        for i in range(num_sections):
            section_offset = section_table_offset + (i * 40)
            if section_offset + 40 > len(data):
                self.logger.warning(f"Section {i} extends beyond file size")
                break
            
            # Section header (40 bytes)
            sec = struct.unpack('<8sIIIIIIHHI', data[section_offset:section_offset+40])
            section = {
                'Name': sec[0].rstrip(b'\x00').decode('utf-8', errors='ignore'),
                'VirtualSize': sec[1],
                'VirtualAddress': sec[2],
                'SizeOfRawData': sec[3],
                'PointerToRawData': sec[4],
                'PointerToRelocations': sec[5],
                'PointerToLinenumbers': sec[6],
                'NumberOfRelocations': sec[7],
                'NumberOfLinenumbers': sec[8],
                'Characteristics': sec[9]
            }
            
            # Extract permissions
            characteristics = section['Characteristics']
            permissions = []
            if characteristics & self.IMAGE_SCN_MEM_EXECUTE:
                permissions.append('EXECUTE')
            if characteristics & self.IMAGE_SCN_MEM_READ:
                permissions.append('READ')
            if characteristics & self.IMAGE_SCN_MEM_WRITE:
                permissions.append('WRITE')
            section['Permissions'] = permissions
            
            sections.append(section)
        
        return sections
    
    def _parse_imports(self, data: bytes, nt_header: Dict[str, Any],
                      sections: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Parse import table."""
        imports_list = []
        
        try:
            data_dir = nt_header['optional'].get('DataDirectory', [])
            if len(data_dir) < 2:
                return imports_list
            
            import_dir = data_dir[1]  # Import table is index 1
            if import_dir['RVA'] == 0 or import_dir['Size'] == 0:
                return imports_list
            
            # Find section containing import table
            import_rva = import_dir['RVA']
            import_offset = self._rva_to_offset(import_rva, sections)
            
            if import_offset is None:
                self.logger.warning("Could not find section for import table")
                return imports_list
            
            # Parse IMAGE_IMPORT_DESCRIPTOR array
            offset = import_offset
            while offset + 20 <= len(data):
                desc = struct.unpack('<IIIII', data[offset:offset+20])
                
                # Last entry is all zeros
                if desc[0] == 0 and desc[1] == 0:
                    break
                
                original_first_thunk = desc[0]
                time_date_stamp = desc[1]
                forwarder_chain = desc[2]
                dll_name_rva = desc[3]
                first_thunk = desc[4]

                # Get DLL name
                dll_name_offset = self._rva_to_offset(dll_name_rva, sections)
                dll_name = ""
                if dll_name_offset is not None:
                    dll_name = self._read_null_terminated_string(data, dll_name_offset)
                
                # Parse names from the ILT when available, otherwise fall back to
                # the IAT. Export resolution still uses the FirstThunk RVA.
                lookup_rva = original_first_thunk or first_thunk
                lookup_offset = self._rva_to_offset(lookup_rva, sections)
                
                functions = []
                if lookup_offset is not None:
                    functions = self._parse_import_functions(
                        data, lookup_offset, sections, nt_header, first_thunk
                    )
                
                imports_list.append({
                    'DLL': dll_name,
                    'OriginalFirstThunk': original_first_thunk,
                    'TimeDateStamp': time_date_stamp,
                    'ForwarderChain': forwarder_chain,
                    'FirstThunk': first_thunk,
                    'Functions': functions
                })
                
                offset += 20
                
        except Exception as e:
            self.logger.warning(f"Error parsing imports: {e}")
        
        return imports_list
    
    def _parse_import_functions(self, data: bytes, offset: int,
                               sections: List[Dict[str, Any]],
                               nt_header: Dict[str, Any],
                               iat_rva: int) -> List[Dict[str, Any]]:
        """Parse import functions from IAT/ILT."""
        functions = []
        is_64bit = self._is_64bit(nt_header)
        
        try:
            current_offset = offset
            while current_offset + (8 if is_64bit else 4) <= len(data):
                if is_64bit:
                    thunk = struct.unpack('<Q', data[current_offset:current_offset+8])[0]
                else:
                    thunk = struct.unpack('<I', data[current_offset:current_offset+4])[0]
                
                if thunk == 0:
                    break
                
                # Check if imported by ordinal (MSB set)
                if is_64bit:
                    is_ordinal = (thunk & 0x8000000000000000) != 0
                else:
                    is_ordinal = (thunk & 0x80000000) != 0
                
                if is_ordinal:
                    ordinal = thunk & 0xFFFF
                    functions.append({
                        'Name': None,
                        'Ordinal': ordinal,
                        'RVA': iat_rva + (current_offset - offset)
                    })
                else:
                    # Import by name
                    name_rva = thunk & 0xFFFFFFFF
                    name_offset = self._rva_to_offset(name_rva, sections)
                    if name_offset and name_offset + 2 <= len(data):
                        # Skip hint (2 bytes)
                        name_offset += 2
                        func_name = self._read_null_terminated_string(data, name_offset)
                        functions.append({
                            'Name': func_name,
                            'Ordinal': None,
                            'RVA': iat_rva + (current_offset - offset)
                        })
                
                current_offset += (8 if is_64bit else 4)
                
        except Exception as e:
            self.logger.warning(f"Error parsing import functions: {e}")
        
        return functions
    
    def _parse_exports(self, data: bytes, nt_header: Dict[str, Any],
                      sections: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Parse export table."""
        exports_list = []
        
        try:
            data_dir = nt_header['optional'].get('DataDirectory', [])
            if len(data_dir) < 1:
                return exports_list
            
            export_dir = data_dir[0]  # Export table is index 0
            if export_dir['RVA'] == 0 or export_dir['Size'] == 0:
                return exports_list
            
            export_rva = export_dir['RVA']
            export_offset = self._rva_to_offset(export_rva, sections)
            
            if export_offset is None:
                return exports_list
            
            # Parse IMAGE_EXPORT_DIRECTORY (40 bytes)
            if export_offset + 40 > len(data):
                return exports_list
            
            exp = struct.unpack('<IIHHIIIIIII', data[export_offset:export_offset+40])
            export_dir_struct = {
                'Characteristics': exp[0],
                'TimeDateStamp': exp[1],
                'MajorVersion': exp[2],
                'MinorVersion': exp[3],
                'Name': exp[4],
                'Base': exp[5],
                'NumberOfFunctions': exp[6],
                'NumberOfNames': exp[7],
                'AddressOfFunctions': exp[8],
                'AddressOfNames': exp[9],
                'AddressOfNameOrdinals': exp[10]
            }
            
            # Parse function addresses
            func_addr_rva = export_dir_struct['AddressOfFunctions']
            func_addr_offset = self._rva_to_offset(func_addr_rva, sections)
            
            # Parse function names
            names_rva = export_dir_struct['AddressOfNames']
            names_offset = self._rva_to_offset(names_rva, sections)
            
            # Parse name ordinals
            ordinals_rva = export_dir_struct['AddressOfNameOrdinals']
            ordinals_offset = self._rva_to_offset(ordinals_rva, sections)
            
            num_functions = export_dir_struct['NumberOfFunctions']
            num_names = export_dir_struct['NumberOfNames']
            base = export_dir_struct['Base']
            
            # Read function addresses
            func_addresses = []
            if func_addr_offset:
                for i in range(num_functions):
                    addr_offset = func_addr_offset + (i * 4)
                    if addr_offset + 4 <= len(data):
                        rva = struct.unpack('<I', data[addr_offset:addr_offset+4])[0]
                        func_addresses.append(rva)
            
            # Read name ordinals
            name_ordinals = []
            if ordinals_offset:
                for i in range(num_names):
                    ord_offset = ordinals_offset + (i * 2)
                    if ord_offset + 2 <= len(data):
                        ordinal = struct.unpack('<H', data[ord_offset:ord_offset+2])[0]
                        name_ordinals.append(ordinal)
            
            # Read function names
            name_rvas = []
            if names_offset:
                for i in range(num_names):
                    name_rva_offset = names_offset + (i * 4)
                    if name_rva_offset + 4 <= len(data):
                        name_rva = struct.unpack('<I', data[name_rva_offset:name_rva_offset+4])[0]
                        name_rvas.append(name_rva)
            
            # Build export list
            for i, name_rva in enumerate(name_rvas):
                name_offset = self._rva_to_offset(name_rva, sections)
                func_name = ""
                if name_offset:
                    func_name = self._read_null_terminated_string(data, name_offset)
                
                ordinal_idx = name_ordinals[i] if i < len(name_ordinals) else None
                if ordinal_idx is not None and ordinal_idx < len(func_addresses):
                    func_rva = func_addresses[ordinal_idx]
                    exports_list.append({
                        'Name': func_name,
                        'Ordinal': base + ordinal_idx,
                        'RVA': func_rva
                    })
            
            # Add exports without names (by ordinal only)
            for i, func_rva in enumerate(func_addresses):
                ordinal = base + i
                # Check if already added
                if not any(e.get('Ordinal') == ordinal for e in exports_list):
                    exports_list.append({
                        'Name': None,
                        'Ordinal': ordinal,
                        'RVA': func_rva
                    })
                    
        except Exception as e:
            self.logger.warning(f"Error parsing exports: {e}")
        
        return exports_list
    
    def _parse_resources(self, data: bytes, nt_header: Dict[str, Any],
                        sections: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Parse resource section."""
        resources = []
        
        try:
            data_dir = nt_header['optional'].get('DataDirectory', [])
            if len(data_dir) < 3:
                return resources
            
            resource_dir = data_dir[2]  # Resource table is index 2
            if resource_dir['RVA'] == 0 or resource_dir['Size'] == 0:
                return resources
            
            resource_rva = resource_dir['RVA']
            resource_offset = self._rva_to_offset(resource_rva, sections)
            
            if resource_offset is None:
                return resources
            
            # Parse resource directory recursively
            resources = self._parse_resource_directory(
                data, resource_offset, sections, resource_rva
            )
            
        except Exception as e:
            self.logger.warning(f"Error parsing resources: {e}")
        
        return resources
    
    _MAX_RESOURCE_DIRECTORY_DEPTH = 8

    def _parse_resource_directory(self, data: bytes, offset: int,
                                 sections: List[Dict[str, Any]],
                                 base_rva: int,
                                 _visited: Optional[set] = None,
                                 _depth: int = 0) -> List[Dict[str, Any]]:
        """Parse resource directory recursively.

        Resource directories are conventionally <=3 levels deep (type/name/
        language). A crafted subdirectory entry can point back at an already
        visited (or the same) offset, so depth and visited-offset guards are
        required to avoid unbounded recursion on attacker-controlled input.
        """
        resources = []
        if _visited is None:
            _visited = set()

        if _depth > self._MAX_RESOURCE_DIRECTORY_DEPTH or offset in _visited:
            return resources
        _visited.add(offset)

        try:
            if offset + 16 > len(data):
                return resources

            # Resource directory header (16 bytes)
            dir_header = struct.unpack('<IIHHHHHH', data[offset:offset+16])
            num_named_entries = dir_header[3]
            num_id_entries = dir_header[4]

            entries_offset = offset + 16
            total_entries = num_named_entries + num_id_entries

            for i in range(total_entries):
                entry_offset = entries_offset + (i * 8)
                if entry_offset + 8 > len(data):
                    break

                entry = struct.unpack('<II', data[entry_offset:entry_offset+8])
                name_or_id = entry[0]
                data_or_subdir = entry[1]

                # Check if it's a subdirectory (MSB set)
                is_subdir = (data_or_subdir & 0x80000000) != 0

                if is_subdir:
                    # Recurse into subdirectory
                    subdir_offset = self._rva_to_offset(
                        data_or_subdir & 0x7FFFFFFF, sections
                    )
                    if subdir_offset:
                        sub_resources = self._parse_resource_directory(
                            data, subdir_offset, sections, base_rva,
                            _visited=_visited, _depth=_depth + 1
                        )
                        resources.extend(sub_resources)
                else:
                    # Data entry
                    data_entry_offset = self._rva_to_offset(
                        data_or_subdir, sections
                    )
                    if data_entry_offset and data_entry_offset + 16 <= len(data):
                        data_entry = struct.unpack('<IIII', 
                                                  data[data_entry_offset:data_entry_offset+16])
                        resources.append({
                            'Type': self._get_resource_type(name_or_id),
                            'ID': name_or_id if name_or_id < 16 else None,
                            'RVA': data_entry[0],
                            'Size': data_entry[1],
                            'CodePage': data_entry[2],
                            'Reserved': data_entry[3]
                        })
        
        except Exception as e:
            self.logger.warning(f"Error parsing resource directory: {e}")
        
        return resources
    
    def _parse_relocations(self, data: bytes, nt_header: Dict[str, Any],
                          sections: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Parse relocation table."""
        relocations = []
        
        try:
            data_dir = nt_header['optional'].get('DataDirectory', [])
            if len(data_dir) < 6:
                return relocations
            
            reloc_dir = data_dir[5]  # Base relocation table is index 5
            if reloc_dir['RVA'] == 0 or reloc_dir['Size'] == 0:
                return relocations
            
            reloc_rva = reloc_dir['RVA']
            reloc_offset = self._rva_to_offset(reloc_rva, sections)
            
            if reloc_offset is None:
                return relocations
            
            # Parse IMAGE_BASE_RELOCATION blocks
            current_offset = reloc_offset
            max_offset = reloc_offset + reloc_dir['Size']
            
            while current_offset + 8 <= len(data) and current_offset < max_offset:
                # Block header (8 bytes)
                block = struct.unpack('<II', data[current_offset:current_offset+8])
                page_rva = block[0]
                block_size = block[1]
                
                if block_size == 0:
                    break
                
                if block_size < 8:
                    break
                
                num_entries = (block_size - 8) // 2
                entries_offset = current_offset + 8
                
                block_relocs = []
                for i in range(num_entries):
                    entry_offset = entries_offset + (i * 2)
                    if entry_offset + 2 > len(data):
                        break
                    
                    entry = struct.unpack('<H', data[entry_offset:entry_offset+2])[0]
                    reloc_type = (entry >> 12) & 0xF
                    offset = entry & 0xFFF
                    
                    block_relocs.append({
                        'Type': reloc_type,
                        'Offset': offset,
                        'RVA': page_rva + offset
                    })
                
                relocations.append({
                    'PageRVA': page_rva,
                    'Size': block_size,
                    'Entries': block_relocs
                })
                
                current_offset += block_size
                
        except Exception as e:
            self.logger.warning(f"Error parsing relocations: {e}")
        
        return relocations
    
    def _parse_debug_info(self, data: bytes, nt_header: Dict[str, Any],
                         sections: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """Parse debug directory."""
        try:
            data_dir = nt_header['optional'].get('DataDirectory', [])
            if len(data_dir) < 7:
                return None
            
            debug_dir_entry = data_dir[6]  # Debug table is index 6
            if debug_dir_entry['RVA'] == 0 or debug_dir_entry['Size'] == 0:
                return None
            
            debug_rva = debug_dir_entry['RVA']
            debug_offset = self._rva_to_offset(debug_rva, sections)
            
            if debug_offset is None:
                return None
            
            # Parse IMAGE_DEBUG_DIRECTORY entries
            num_entries = debug_dir_entry['Size'] // 28  # Each entry is 28 bytes
            debug_entries = []
            
            for i in range(num_entries):
                entry_offset = debug_offset + (i * 28)
                if entry_offset + 28 > len(data):
                    break
                
                entry = struct.unpack('<IIIIIIII', data[entry_offset:entry_offset+28])
                debug_entries.append({
                    'Characteristics': entry[0],
                    'TimeDateStamp': entry[1],
                    'MajorVersion': entry[2],
                    'MinorVersion': entry[3],
                    'Type': entry[4],
                    'SizeOfData': entry[5],
                    'AddressOfRawData': entry[6],
                    'PointerToRawData': entry[7]
                })
            
            return {
                'Entries': debug_entries,
                'Count': len(debug_entries)
            }
            
        except Exception as e:
            self.logger.warning(f"Error parsing debug info: {e}")
            return None
    
    def _rva_to_offset(self, rva: int, sections: List[Dict[str, Any]]) -> Optional[int]:
        """Convert RVA to file offset."""
        for section in sections:
            va = section['VirtualAddress']
            size = section['VirtualSize']
            if va <= rva < va + size:
                file_offset = section['PointerToRawData']
                if file_offset > 0:
                    return file_offset + (rva - va)
        return None
    
    def _read_null_terminated_string(self, data: bytes, offset: int) -> str:
        """Read null-terminated string from data."""
        end = offset
        while end < len(data) and data[end] != 0:
            end += 1
        return data[offset:end].decode('utf-8', errors='ignore')
    
    def _get_architecture(self, machine: int) -> str:
        """Get architecture string from machine type."""
        arch_map = {
            self.IMAGE_FILE_MACHINE_I386: "x86",
            self.IMAGE_FILE_MACHINE_AMD64: "x64",
            self.IMAGE_FILE_MACHINE_ARM: "arm",
            self.IMAGE_FILE_MACHINE_ARM64: "arm64"
        }
        return arch_map.get(machine, f"unknown_{hex(machine)}")
    
    def _is_64bit(self, nt_header: Dict[str, Any]) -> bool:
        """Check if PE is 64-bit."""
        optional = nt_header.get('optional', {})
        magic = optional.get('Magic', 0)
        return magic == 0x20B  # PE32+
    
    def _get_subsystem_name(self, subsystem: int) -> str:
        """Get subsystem name."""
        subsystems = {
            1: "NATIVE",
            2: "WINDOWS_GUI",
            3: "WINDOWS_CUI",
            5: "OS2_CUI",
            7: "POSIX_CUI",
            9: "WINDOWS_CE_GUI",
            10: "EFI_APPLICATION",
            11: "EFI_BOOT_SERVICE_DRIVER",
            12: "EFI_RUNTIME_DRIVER",
            13: "EFI_ROM",
            14: "XBOX",
            16: "WINDOWS_BOOT_APPLICATION"
        }
        return subsystems.get(subsystem, f"UNKNOWN_{subsystem}")
    
    def _get_resource_type(self, type_id: int) -> str:
        """Get resource type name."""
        types = {
            1: "RT_CURSOR",
            2: "RT_BITMAP",
            3: "RT_ICON",
            4: "RT_MENU",
            5: "RT_DIALOG",
            6: "RT_STRING",
            7: "RT_FONTDIR",
            8: "RT_FONT",
            9: "RT_ACCELERATOR",
            10: "RT_RCDATA",
            11: "RT_MESSAGETABLE",
            12: "RT_GROUP_CURSOR",
            14: "RT_GROUP_ICON",
            16: "RT_VERSION",
            17: "RT_DLGINCLUDE",
            19: "RT_PLUGPLAY",
            20: "RT_VXD",
            21: "RT_ANICURSOR",
            22: "RT_ANIICON",
            23: "RT_HTML",
            24: "RT_MANIFEST"
        }
        return types.get(type_id, f"UNKNOWN_{type_id}")

