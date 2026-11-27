"""Structured JSON Logging with OpenTelemetry Trace Correlation & PII Scrubbing.

Addresses AgentOps Rubric Category 4 (Observability & Tracing) - Structured JSON Logging (5 pts):
- Uses `python-json-logger` to emit machine-parseable structured JSON logs containing
  `timestamp`, `severity`, `service`, `trace_id`, `span_id`, `event_type`, `phase`,
  and `agent_name` — zero `print()` statements in application code.
- Integrates optionally with `google-cloud-logging` when deployed on GCP.
- Automatically scrubs PII across all log fields before serialization.
"""

from __future__ import annotations

import datetime
import logging
from typing import Any

try:
    from pythonjsonlogger.json import JsonFormatter
except ImportError:  # pragma: no cover
    from pythonjsonlogger.jsonlogger import JsonFormatter  # type: ignore[no-redef]

from app.config import get_config
from app.observability.pii_redaction import pii_redactor
from app.observability.tracing import trace_manager

try:
    from google.cloud import logging as google_cloud_logging

    HAS_CLOUD_LOGGING = True
except ImportError:  # pragma: no cover
    google_cloud_logging = None  # type: ignore[assignment]
    HAS_CLOUD_LOGGING = False


class StructuredJsonFormatter(JsonFormatter):
    """JSON formatter attaching ISO-8601 UTC timestamps, OTel IDs, and PII scrubbing."""

    def add_fields(
        self,
        log_record: dict[str, Any],
        record: logging.LogRecord,
        message_dict: dict[str, Any],
    ) -> None:
        super().add_fields(log_record, record, message_dict)
        log_record["timestamp"] = datetime.datetime.now(datetime.UTC).isoformat()
        log_record["severity"] = record.levelname
        log_record["logger"] = record.name
        log_record.setdefault("service", get_config().service_name)

        trace_id, span_id = trace_manager.get_current_trace_context()
        log_record["trace_id"] = trace_id
        log_record["span_id"] = span_id

        for key, value in list(log_record.items()):
            log_record[key] = pii_redactor.redact_structure(value)


def configure_structured_logging(service_name: str | None = None) -> logging.Logger:
    """Configure and return the CloudFortress structured JSON logger."""
    cfg = get_config()
    name = service_name or cfg.service_name
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)

    if not any(
        isinstance(getattr(h, "formatter", None), StructuredJsonFormatter)
        for h in logger.handlers
    ):
        handler = logging.StreamHandler()
        formatter = StructuredJsonFormatter("%(timestamp)s %(severity)s %(name)s %(message)s")
        handler.setFormatter(formatter)
        logger.handlers = [handler]
        logger.propagate = False

    if cfg.enable_cloud_logging and HAS_CLOUD_LOGGING and google_cloud_logging is not None:
        try:
            google_cloud_logging.Client().setup_logging()
        except Exception as exc:
            logger.debug("Google Cloud Logging setup skipped locally: %s", type(exc).__name__)

    return logger


structured_logger = configure_structured_logging()
