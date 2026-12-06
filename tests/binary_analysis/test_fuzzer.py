"""
Tests for fuzzers.
"""

import unittest
from unittest.mock import MagicMock

from siorf.binary_analysis.fuzzer.register_fuzzer import RegisterFuzzer
from siorf.binary_analysis.fuzzer.instruction_breaker import InstructionBreaker
from siorf.binary_analysis.fuzzer.function_breaker import FunctionBreaker
from siorf.binary_analysis.fuzzer.mutation_engine import MutationEngine


class TestRegisterFuzzer(unittest.TestCase):
    """Test register fuzzer."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.fuzzer = RegisterFuzzer()
    
    def test_fuzzer_initialization(self):
        """Test fuzzer initialization."""
        self.assertIsNotNone(self.fuzzer)

    def test_register_fuzz_ignores_unicorn_not_installed(self):
        """Do not treat missing Unicorn as a program crash in register fuzzing."""
        mock_cpu = MagicMock()
        mock_cpu.architecture = "x64"
        mock_cpu.reset = MagicMock()
        mock_cpu.set_register = MagicMock()

        def _emulate(*_a, **_k):
            r = MagicMock()
            r.crash = MagicMock(
                crash_type="UNICORN_NOT_INSTALLED",
                address=0,
                registers={},
                exception_message="install unicorn",
            )
            r.instructions_executed = 0
            r.coverage = []
            r.trace = []
            return r

        mock_cpu.emulate_code = MagicMock(side_effect=_emulate)
        self.fuzzer.fuzz_registers(
            mock_cpu, registers=["RAX"], code=b"\x90" * 16 + b"\xc3", iterations_per_register=1
        )
        self.assertEqual(self.fuzzer.get_crash_report(), [])


class TestInstructionBreaker(unittest.TestCase):
    """Test instruction breaker."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.breaker = InstructionBreaker()
    
    def test_breaker_initialization(self):
        """Test breaker initialization."""
        self.assertIsNotNone(self.breaker)


class TestFunctionBreaker(unittest.TestCase):
    """Test function breaker."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.breaker = FunctionBreaker()
    
    def test_breaker_initialization(self):
        """Test breaker initialization."""
        self.assertIsNotNone(self.breaker)


class TestMutationEngine(unittest.TestCase):
    """Test mutation engine."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.engine = MutationEngine()
    
    def test_engine_initialization(self):
        """Test engine initialization."""
        self.assertIsNotNone(self.engine)


if __name__ == '__main__':
    unittest.main()

