"""
Audit Anomaly Detector - deterministic rule-based checks over recent audit
log entries, looking for behavioral patterns worth a human second look.

Not a statistical/ML model - each check is an explicit, explainable rule,
consistent with the rest of this codebase's "deterministic first" scoring
discipline (see e.g. siorf/code_audit/engine.py's weighted-penalty honesty
score). Designed to run periodically over a rolling window (see the
scheduler wiring in siorf/api/services/audit_anomaly_service.py), not on
every single audit write - burst-pattern detection inherently needs a
window of data to be meaningful.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class AuditAnomaly:
    anomaly_type: str
    severity: str  # "low" | "medium" | "high" | "critical"
    actor: Optional[str]
    entries_involved: List[int]
    description: str
    detected_at: float
    anomaly_id: str = field(default_factory=lambda: str(uuid.uuid4()))


# Curated escalation sequence: consecutive actions from the same actor
# matching this order within a short window is a plausible "privilege
# ramp-up" pattern worth flagging. Deliberately small and explicit - not a
# general sequence-mining system.
_ESCALATION_SEQUENCE = ["target_added", "scope_expanded", "exploit_execution_requested"]


class AuditAnomalyDetector:
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.off_hours_entry_threshold = int(self.config.get("off_hours_entry_threshold", 20))
        self.off_hours_fraction_threshold = float(self.config.get("off_hours_fraction_threshold", 0.7))
        self.off_hours_start_hour = int(self.config.get("off_hours_start_hour", 0))
        self.off_hours_end_hour = int(self.config.get("off_hours_end_hour", 5))
        self.escalation_window_seconds = float(self.config.get("escalation_window_seconds", 1800.0))

    def analyze_recent(
        self,
        entries: List[Dict[str, Any]],
        window_hours: int = 24,
        chain_verification: Optional[Dict[str, Any]] = None,
    ) -> List[AuditAnomaly]:
        """
        Args:
            entries: audit rows (as returned by AuditService.list_audits()'s
                underlying items, or get_all_audits_for_verification()),
                already filtered to the desired window by the caller -
                this method does not itself query the database.
            window_hours: informational only, used in produced descriptions;
                the actual windowing is the caller's responsibility.
            chain_verification: optional ChainVerificationResult-shaped
                dict (see siorf/utils/audit_chain.py) - when supplied and
                invalid, immediately produces a critical anomaly regardless
                of the other heuristics, since a broken hash chain means
                the log itself may have been tampered with.
        """
        anomalies: List[AuditAnomaly] = []

        if chain_verification is not None and not chain_verification.get("valid", True):
            anomalies.append(AuditAnomaly(
                anomaly_type="chain_integrity_violation",
                severity="critical",
                actor=None,
                entries_involved=[
                    e for e in [chain_verification.get("broken_entry_id")] if e is not None
                ],
                description=(
                    f"Audit hash chain verification failed at entry "
                    f"{chain_verification.get('broken_entry_id')} - this means an audit row "
                    f"was altered, deleted, or reordered outside the normal add_audit() write "
                    f"path. Treat every entry from this point forward as unverified."
                ),
                detected_at=_now(),
            ))

        anomalies.extend(self._detect_off_hours_burst(entries, window_hours))
        anomalies.extend(self._detect_scope_escalation(entries))

        return anomalies

    def _detect_off_hours_burst(
        self, entries: List[Dict[str, Any]], window_hours: int
    ) -> List[AuditAnomaly]:
        by_actor: Dict[str, List[Dict[str, Any]]] = {}
        for e in entries:
            actor = e.get("actor")
            if not actor:
                continue
            by_actor.setdefault(actor, []).append(e)

        anomalies: List[AuditAnomaly] = []
        for actor, actor_entries in by_actor.items():
            if len(actor_entries) < self.off_hours_entry_threshold:
                continue

            off_hours_entries = [
                e for e in actor_entries if self._is_off_hours(e.get("created_at"))
            ]
            fraction = len(off_hours_entries) / len(actor_entries)
            if fraction > self.off_hours_fraction_threshold:
                anomalies.append(AuditAnomaly(
                    anomaly_type="off_hours_burst",
                    severity="medium",
                    actor=actor,
                    entries_involved=[e.get("id") for e in off_hours_entries if e.get("id") is not None],
                    description=(
                        f"Actor '{actor}' produced {len(actor_entries)} audit entries in the last "
                        f"{window_hours}h, with {len(off_hours_entries)} ({fraction:.0%}) falling "
                        f"between {self.off_hours_start_hour:02d}:00-{self.off_hours_end_hour:02d}:00 UTC "
                        f"- unusual activity concentration outside normal working hours."
                    ),
                    detected_at=_now(),
                ))
        return anomalies

    def _is_off_hours(self, created_at: Optional[float]) -> bool:
        if not created_at:
            return False
        hour = datetime.fromtimestamp(created_at, tz=timezone.utc).hour
        if self.off_hours_start_hour <= self.off_hours_end_hour:
            return self.off_hours_start_hour <= hour < self.off_hours_end_hour
        # Wraparound window (e.g. 22:00-05:00) - not the default, but supported.
        return hour >= self.off_hours_start_hour or hour < self.off_hours_end_hour

    def _detect_scope_escalation(self, entries: List[Dict[str, Any]]) -> List[AuditAnomaly]:
        by_actor: Dict[str, List[Dict[str, Any]]] = {}
        for e in entries:
            actor = e.get("actor")
            if not actor:
                continue
            by_actor.setdefault(actor, []).append(e)

        anomalies: List[AuditAnomaly] = []
        for actor, actor_entries in by_actor.items():
            sorted_entries = sorted(actor_entries, key=lambda e: e.get("created_at", 0))
            match_idx = 0
            matched_entries: List[Dict[str, Any]] = []
            window_start: Optional[float] = None

            for entry in sorted_entries:
                action = entry.get("action")
                created_at = entry.get("created_at", 0)

                if match_idx < len(_ESCALATION_SEQUENCE) and action == _ESCALATION_SEQUENCE[match_idx]:
                    if match_idx == 0:
                        window_start = created_at
                    elif window_start is not None and (created_at - window_start) > self.escalation_window_seconds:
                        # Too much time elapsed since the sequence started - reset and
                        # only re-start the match if this entry is itself the first step.
                        match_idx = 0
                        matched_entries = []
                        if action == _ESCALATION_SEQUENCE[0]:
                            window_start = created_at
                        else:
                            continue
                    matched_entries.append(entry)
                    match_idx += 1

                    if match_idx == len(_ESCALATION_SEQUENCE):
                        anomalies.append(AuditAnomaly(
                            anomaly_type="rapid_scope_escalation",
                            severity="high",
                            actor=actor,
                            entries_involved=[e.get("id") for e in matched_entries if e.get("id") is not None],
                            description=(
                                f"Actor '{actor}' performed the sequence "
                                f"{' -> '.join(_ESCALATION_SEQUENCE)} within "
                                f"{self.escalation_window_seconds:.0f}s - a plausible privilege/scope "
                                f"ramp-up pattern worth reviewing."
                            ),
                            detected_at=_now(),
                        ))
                        match_idx = 0
                        matched_entries = []
                        window_start = None

        return anomalies


def _now() -> float:
    import time
    return time.time()
