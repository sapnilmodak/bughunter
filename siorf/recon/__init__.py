"""
Recon - Subdomain, IP, port, API-endpoint, and directory discovery.

Every scan is gated on the target being an active row in authorized_targets
(siorf/storage/authorized_targets_repository.py) - the same allow-list that
gates PoC execution. See ReconEngine.run_recon() for the authorization gate.
"""

from .engine import ReconEngine, ReconError
from .models import DirectoryResult, EndpointResult, PortResult, ReconResult, Subdomain

__all__ = [
    "ReconEngine",
    "ReconError",
    "ReconResult",
    "Subdomain",
    "PortResult",
    "EndpointResult",
    "DirectoryResult",
]
