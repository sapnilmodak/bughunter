"""Shellcode generation errors (no silent stubs)."""


class ShellcodeCapabilityUnavailable(RuntimeError):
    """Raised when an in-process payload is not shipped for this OS/arch combo."""

    def __init__(
        self,
        *,
        capability: str,
        platform: str,
        architecture: str,
        remediation: str,
    ) -> None:
        self.capability = capability
        self.platform = platform
        self.architecture = architecture
        self.remediation = remediation
        super().__init__(
            f"{capability} shellcode is not generated in-process for "
            f"{platform}/{architecture}. {remediation}"
        )
