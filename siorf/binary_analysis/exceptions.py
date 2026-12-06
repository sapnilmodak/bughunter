"""
Binary Analysis Exceptions

Custom exceptions for binary analysis operations.
"""


class BinaryAnalysisError(Exception):
    """Base exception for binary analysis."""
    pass


class BinaryParseError(BinaryAnalysisError):
    """Error parsing binary file."""
    pass


class DisassemblyError(BinaryAnalysisError):
    """Error during disassembly."""
    pass


class EmulationError(BinaryAnalysisError):
    """Error during emulation."""
    pass


class ExploitGenerationError(BinaryAnalysisError):
    """Error generating exploit."""
    pass

