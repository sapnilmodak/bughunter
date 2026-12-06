"""Prometheus metrics for Phase 6. Every value is incremented where the observed thing happens; nothing is derived or estimated."""
from __future__ import annotations

try:
    from prometheus_client import Counter, Gauge, Histogram
    _PROM = True
except ImportError:                                      # pragma: no cover
    _PROM = False


class PMetrics:
    def __init__(self) -> None:
        self.ok = _PROM
        if not _PROM:
            return
        self.events = Counter("anaveshak_purple_events_total", "Telemetry records by ingestion result", ["result"])
        self.connector = Counter("anaveshak_purple_connector_requests_total", "Connector operations by kind and result", ["kind", "result"])
        self.connector_up = Gauge("anaveshak_purple_connectors_healthy", "Connectors whose latest health check passed")
        self.rules = Counter("anaveshak_purple_rule_checks_total", "Rule compilations and tests by format and result", ["format", "check", "result"])
        self.validations = Counter("anaveshak_purple_validations_total", "Validations by execution status", ["status"])
        self.queue = Gauge("anaveshak_purple_validations_open", "Validations still running")
        self.correlation = Histogram("anaveshak_purple_correlation_seconds", "Time to correlate one validation")
        self.coverage_errors = Counter("anaveshak_purple_coverage_failures_total", "Coverage calculations that failed")
        self.schedules = Counter("anaveshak_purple_schedule_runs_total", "Scheduled validations by outcome", ["outcome"])
        self.reports = Histogram("anaveshak_purple_report_seconds", "Report generation time", ["kind"])
        self.evidence_failures = Counter("anaveshak_purple_evidence_failures_total", "Purple team evidence that could not be stored or verified")

    def inc(self, name: str, *labels: str, n: float = 1) -> None:
        if self.ok:
            m = getattr(self, name)
            (m.labels(*labels) if labels else m).inc(n)

    def set(self, name: str, v: float) -> None:
        if self.ok:
            getattr(self, name).set(v)

    def observe(self, name: str, v: float, *labels: str) -> None:
        if self.ok:
            m = getattr(self, name)
            (m.labels(*labels) if labels else m).observe(v)


PMET = PMetrics()
