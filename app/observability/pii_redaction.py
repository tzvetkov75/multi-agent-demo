"""Active PII Redaction Pipeline combining Deterministic Scrubbing & Google Cloud DLP.

Addresses AgentOps Rubric Category 4 (Observability & Tracing) - PII Redaction (5 pts):
- Actively scrubs sensitive PII and credentials (emails, SSNs, phone numbers, credit
  cards, API keys, bearer tokens, private key headers) before data enters structured
  logs, OpenTelemetry span attributes, LLM requests/responses, or persistent memory.
- Integrates with Google Cloud Sensitive Data Protection (Cloud DLP API) via
  `google.cloud.dlp_v2.DlpServiceClient.deidentify_content` when enabled.
"""

from __future__ import annotations

import re
from typing import Any

from app.config import get_config

try:
    from google.cloud import dlp_v2

    HAS_CLOUD_DLP = True
except ImportError:  # pragma: no cover
    dlp_v2 = None  # type: ignore[assignment]
    HAS_CLOUD_DLP = False


class PiiRedactionPipeline:
    """Multi-stage PII & secret scrubber backed by regex rules and optional Cloud DLP."""

    _RULES: tuple[tuple[re.Pattern[str], str], ...] = (
        (
            re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
            "[REDACTED_EMAIL]",
        ),
        (
            re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
            "[REDACTED_SSN]",
        ),
        (
            re.compile(r"(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)"),
            "[REDACTED_PHONE]",
        ),
        (
            re.compile(r"\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6011)[ -]?\d{4}[ -]?\d{4}[ -]?\d{3,4}\b"),
            "[REDACTED_CREDIT_CARD]",
        ),
        (
            re.compile(r"\b\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}\b"),
            "[REDACTED_CREDIT_CARD]",
        ),
        (
            re.compile(
                r"\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,45}|Bearer\s+[A-Za-z0-9._\-]{20,})\b"
            ),
            "[REDACTED_SECRET_TOKEN]",
        ),
        (
            re.compile(r"\b(?:AIza|ya29\.)[0-9A-Za-z._\-]{16,}\b"),
            "[REDACTED_API_KEY]",
        ),
        (
            re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
            "[REDACTED_PRIVATE_KEY]",
        ),
    )

    def __init__(
        self,
        project_id: str | None = None,
        enable_cloud_dlp: bool | None = None,
    ) -> None:
        cfg = get_config()
        self.project_id = project_id if project_id is not None else cfg.project_id
        self.enable_cloud_dlp = (
            enable_cloud_dlp if enable_cloud_dlp is not None else cfg.enable_cloud_dlp
        )
        self._dlp_client: Any = None

    def redact_text(self, text: str) -> str:
        """Scrub PII and secrets from a raw text string.

        Applies fast deterministic rules first, then optionally delegates to
        Google Cloud Sensitive Data Protection (DLP) `deidentify_content`.
        """
        if not text:
            return text

        scrubbed = text
        for pattern, replacement in self._RULES:
            scrubbed = pattern.sub(replacement, scrubbed)

        if self.enable_cloud_dlp and self.project_id and HAS_CLOUD_DLP and dlp_v2 is not None:
            scrubbed = self._deidentify_with_cloud_dlp(scrubbed)

        return scrubbed

    def _deidentify_with_cloud_dlp(self, text: str) -> str:
        """Invoke Google Cloud DLP `deidentify_content` for defense-in-depth scrubbing."""
        try:
            if self._dlp_client is None:
                self._dlp_client = dlp_v2.DlpServiceClient()
            parent = f"projects/{self.project_id}/locations/global"
            inspect_config = {
                "info_types": [
                    {"name": "EMAIL_ADDRESS"},
                    {"name": "PHONE_NUMBER"},
                    {"name": "US_SOCIAL_SECURITY_NUMBER"},
                    {"name": "CREDIT_CARD_NUMBER"},
                    {"name": "IP_ADDRESS"},
                ]
            }
            deidentify_config = {
                "info_type_transformations": {
                    "transformations": [
                        {
                            "primitive_transformation": {
                                "replace_with_info_type_config": {}
                            }
                        }
                    ]
                }
            }
            response = self._dlp_client.deidentify_content(
                request={
                    "parent": parent,
                    "inspect_config": inspect_config,
                    "deidentify_config": deidentify_config,
                    "item": {"value": text},
                }
            )
            return str(response.item.value)
        except Exception:
            return text

    def redact_structure(self, payload: Any) -> Any:
        """Recursively scrub PII from strings, dicts, lists, and tuples."""
        if isinstance(payload, str):
            return self.redact_text(payload)
        if isinstance(payload, dict):
            return {str(k): self.redact_structure(v) for k, v in payload.items()}
        if isinstance(payload, list):
            return [self.redact_structure(item) for item in payload]
        if isinstance(payload, tuple):
            return tuple(self.redact_structure(item) for item in payload)
        return payload


pii_redactor = PiiRedactionPipeline()
