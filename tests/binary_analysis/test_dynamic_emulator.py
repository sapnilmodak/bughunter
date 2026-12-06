"""
Tests for dynamic emulators.
"""

import unittest

from siorf.binary_analysis.dynamic_emulator.cpu_emulator import CPUEmulator
from siorf.binary_analysis.dynamic_emulator.memory_manager import MemoryManager
from siorf.binary_analysis.dynamic_emulator.syscall_handler import SyscallHandler
from siorf.binary_analysis.dynamic_emulator.execution_tracer import ExecutionTracer


class TestCPUEmulator(unittest.TestCase):
    """Test CPU emulator."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.emulator = CPUEmulator(architecture="x64")
    
    def test_emulator_initialization(self):
        """Test emulator initialization."""
        self.assertIsNotNone(self.emulator)
        state = self.emulator.get_state()
        self.assertIsNotNone(state)


class TestMemoryManager(unittest.TestCase):
    """Test memory manager."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.manager = MemoryManager()
    
    def test_memory_allocation(self):
        """Test memory allocation."""
        region = self.manager.allocate(0x1000, 0x2000, "rwx")
        self.assertIsNotNone(region)
        self.assertEqual(region.start, 0x1000)
        self.assertEqual(region.end, 0x2000)


class TestSyscallHandler(unittest.TestCase):
    """Test syscall handler."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.handler = SyscallHandler()
    
    def test_handler_initialization(self):
        """Test handler initialization."""
        self.assertIsNotNone(self.handler)


class TestExecutionTracer(unittest.TestCase):
    """Test execution tracer."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.tracer = ExecutionTracer()
    
    def test_tracer_initialization(self):
        """Test tracer initialization."""
        self.assertIsNotNone(self.tracer)


if __name__ == '__main__':
    unittest.main()

