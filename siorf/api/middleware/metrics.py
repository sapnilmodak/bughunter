"""
Prometheus metrics middleware.

Requires prometheus-client (listed in requirements.txt). When the library is
absent, middleware becomes a no-op and /api/v1/metrics returns 503 — no silent
dummy counters.
"""

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
import time

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

try:
    from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST

    PROMETHEUS_AVAILABLE = True
except ImportError:
    PROMETHEUS_AVAILABLE = False
    logger.warning(
        "prometheus_client not installed — HTTP metrics collection disabled. "
        "Install prometheus-client (see requirements.txt) for production observability."
    )

    def generate_latest() -> bytes:
        return b"# ERROR: prometheus_client not installed\n"

    CONTENT_TYPE_LATEST = "text/plain; version=0.0.4; charset=utf-8"

if PROMETHEUS_AVAILABLE:
    http_requests_total = Counter(
        "http_requests_total",
        "Total HTTP requests",
        ["method", "endpoint", "status_code"],
    )

    http_request_duration_seconds = Histogram(
        "http_request_duration_seconds",
        "HTTP request duration in seconds",
        ["method", "endpoint"],
        buckets=(0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0),
    )

    http_errors_total = Counter(
        "http_errors_total",
        "Total HTTP errors",
        ["method", "endpoint", "status_code"],
    )

    active_scans = Gauge(
        "siorf_active_scans",
        "Number of active scans",
    )

    worker_pool_size = Gauge(
        "siorf_worker_pool_size",
        "Worker pool size",
    )

    worker_pool_active = Gauge(
        "siorf_worker_pool_active",
        "Number of active workers",
    )

    database_connections = Gauge(
        "siorf_database_connections",
        "Number of database connections",
    )
else:
    http_requests_total = None  # type: ignore[assignment]
    http_request_duration_seconds = None  # type: ignore[assignment]
    http_errors_total = None  # type: ignore[assignment]
    active_scans = None  # type: ignore[assignment]
    worker_pool_size = None  # type: ignore[assignment]
    worker_pool_active = None  # type: ignore[assignment]
    database_connections = None  # type: ignore[assignment]


class MetricsMiddleware(BaseHTTPMiddleware):
    """
    Middleware to collect Prometheus metrics.

    Collects:
    - Request count by method, endpoint, status
    - Request duration
    - Error count
    """

    async def dispatch(self, request: Request, call_next):
        """Process request and collect metrics."""
        if not PROMETHEUS_AVAILABLE:
            return await call_next(request)

        start_time = time.time()

        method = request.method
        path = request.url.path

        normalized_path = self._normalize_path(path)

        try:
            response = await call_next(request)
            status_code = response.status_code

            duration = time.time() - start_time

            http_requests_total.labels(
                method=method,
                endpoint=normalized_path,
                status_code=status_code,
            ).inc()

            http_request_duration_seconds.labels(
                method=method,
                endpoint=normalized_path,
            ).observe(duration)

            if status_code >= 400:
                http_errors_total.labels(
                    method=method,
                    endpoint=normalized_path,
                    status_code=status_code,
                ).inc()

            return response

        except Exception:
            http_errors_total.labels(
                method=method,
                endpoint=normalized_path,
                status_code=500,
            ).inc()
            raise

    def _normalize_path(self, path: str) -> str:
        """Normalize path by replacing IDs with placeholders."""
        import re

        path = re.sub(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            "{id}",
            path,
            flags=re.IGNORECASE,
        )

        path = re.sub(r"/\d+", "/{id}", path)

        path = re.sub(r"/scan_\d+", "/{scan_id}", path)

        return path


def update_active_scans(count: int) -> None:
    """Update active scans gauge."""
    if PROMETHEUS_AVAILABLE and active_scans is not None:
        active_scans.set(count)


def update_worker_pool_metrics(size: int, active: int) -> None:
    """Update worker pool metrics."""
    if PROMETHEUS_AVAILABLE and worker_pool_size is not None and worker_pool_active is not None:
        worker_pool_size.set(size)
        worker_pool_active.set(active)


def update_database_connections(count: int) -> None:
    """Update database connections gauge."""
    if PROMETHEUS_AVAILABLE and database_connections is not None:
        database_connections.set(count)
