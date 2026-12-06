"""
Memory Manager - Virtual Memory Management

Manages virtual memory, allocation, and memory protection.
"""

from typing import Dict, Optional, List
from dataclasses import dataclass

from siorf.utils.logger import Logger
from siorf.binary_analysis.models import MemoryRegion


@dataclass
class MemoryPage:
    """Memory page."""
    start: int
    end: int
    permissions: str  # "rwx", "rw-", "r--", etc.
    data: bytes


class MemoryManager:
    """
    Manage virtual memory.
    
    Handles memory allocation, deallocation, and protection.
    """
    
    PAGE_SIZE = 4096  # 4KB pages
    
    def __init__(self):
        """Initialize memory manager."""
        self.logger = Logger.get_logger(__name__)
        self.memory_regions: Dict[int, MemoryPage] = {}
        self.next_address = 0x100000  # Start at 1MB
    
    def allocate(self, start_or_size: int, end_or_permissions=None,
                 permissions_or_address=None) -> "MemoryPage":
        """
        Allocate memory region. Supports two calling conventions:
          allocate(size, permissions, address)  — original API
          allocate(start, end, permissions)     — range-based API used in tests

        Returns:
            MemoryPage object (so callers can read .start / .end)
        """
        # Detect calling convention
        if isinstance(end_or_permissions, int):
            # Range-based: allocate(start, end, permissions)
            start = start_or_size
            end = end_or_permissions
            permissions = permissions_or_address if isinstance(permissions_or_address, str) else "rw-"
            size = end - start
            address = start
        else:
            # Size-based: allocate(size, permissions, address)
            size = start_or_size
            permissions = end_or_permissions if isinstance(end_or_permissions, str) else "rw-"
            address = permissions_or_address if isinstance(permissions_or_address, int) else None
            if address is None:
                address = self.next_address
                self.next_address += (size + self.PAGE_SIZE - 1) & ~(self.PAGE_SIZE - 1)
            end = address + size

        page = MemoryPage(
            start=address,
            end=end,
            permissions=permissions,
            data=b'\x00' * size
        )

        self.memory_regions[address] = page
        return page
    
    def deallocate(self, address: int) -> None:
        """
        Deallocate memory region.
        
        Args:
            address: Base address of region
        """
        if address in self.memory_regions:
            del self.memory_regions[address]
    
    def read(self, address: int, size: int) -> bytes:
        """
        Read from memory.
        
        Args:
            address: Memory address
            size: Number of bytes to read
            
        Returns:
            Memory data
        """
        # Find containing region
        for region_addr, region in self.memory_regions.items():
            if region_addr <= address < region.end:
                offset = address - region_addr
                if 'r' in region.permissions:
                    return region.data[offset:offset+size]
                else:
                    raise PermissionError(f"No read permission at {hex(address)}")
        
        # Address not mapped
        return b'\x00' * size
    
    def write(self, address: int, data: bytes) -> None:
        """
        Write to memory.
        
        Args:
            address: Memory address
            data: Data to write
        """
        # Find containing region
        for region_addr, region in self.memory_regions.items():
            if region_addr <= address < region.end:
                offset = address - region_addr
                if 'w' in region.permissions:
                    region_data = bytearray(region.data)
                    region_data[offset:offset+len(data)] = data
                    region.data = bytes(region_data)
                    return
                else:
                    raise PermissionError(f"No write permission at {hex(address)}")
        
        # Address not mapped - allocate new region
        self.allocate(len(data), "rw-", address)
        self.write(address, data)
    
    def get_regions(self) -> List[MemoryRegion]:
        """
        Get all memory regions.
        
        Returns:
            List of MemoryRegion objects
        """
        regions = []
        for region in self.memory_regions.values():
            regions.append(MemoryRegion(
                start=region.start,
                end=region.end,
                permissions=region.permissions,
                data=region.data
            ))
        return regions

