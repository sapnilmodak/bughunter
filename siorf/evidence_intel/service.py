"""EvidenceIntelService: Phase 4E evidence intelligence on top of the Phase 4A evidence store, custody ledger and campaign events (no second evidence system)."""
from __future__ import annotations

from typing import Any, Optional

from siorf.campaigns.service import service_for
from siorf.evidence_intel.checkpoints import CheckpointMixin
from siorf.evidence_intel.exports import ExportMixin
from siorf.evidence_intel.graph import GraphMixin
from siorf.evidence_intel.integrity import IntegrityMixin
from siorf.evidence_intel.journal import JournalMixin
from siorf.evidence_intel.ops import OpsMixin

_cache: dict = {}


class EvidenceIntelService(CheckpointMixin, IntegrityMixin, GraphMixin, JournalMixin, ExportMixin, OpsMixin):
    pass


def evidence_intel_for(db: Any, cg: Optional[Any] = None, anchor: Any = None) -> EvidenceIntelService:
    s = _cache.get(id(db))
    if s is None or s.db is not db:
        s = _cache[id(db)] = EvidenceIntelService(cg or service_for(db), anchor)
    return s
