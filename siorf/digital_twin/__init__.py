"""Phase 7 Stage 1: Digital Twin core (registry/orchestration layer).

This module does NOT rebuild the graph, snapshot, risk, blast-radius or AI-assistant machinery
that already exists in `siorf.reasoning`, `siorf.identity`, `siorf.intelligence`, `siorf.purpleops`,
`siorf.blast_radius` and `siorf.evidence_intel` (see docs/phase7/PHASE_7_READINESS.md and
PHASE_7_DEPENDENCY_MATRIX.md). It is the thin registry that says WHICH slice of that existing data
counts as "a twin", tracks sync/quality/snapshot bookkeeping for that slice, and gives later Phase 7
stages (business-service modeling, blast-radius/simulation extensions, risk propagation,
forecasting, AI assistant, frontend) one shared `DigitalTwinPlatform` object to attach onto.
"""
