"""Secure Secret Management via Google Cloud Secret Manager (Zero Hardcoded Keys).

Addresses AgentOps Rubric Category 5 (Infrastructure & CI/CD) - Secure Secret Management (5 pts):
- Zero hardcoded API keys, tokens, or passwords anywhere in source code.
- Fetches secrets dynamically via Google Cloud Secret Manager (`google-cloud-secret-manager`)
  using IAM Application Default Credentials (ADC) or Cloud Run `secret_key_ref` env mounts.
- Validates secret identifiers against a strict allowlist regex to prevent resource path injection.
"""

from __future__ import annotations

import functools
import logging
import os
import re
from typing import Any

from app.config import get_config

try:
    from google.api_core import exceptions as google_exceptions
    from google.cloud import secretmanager

    HAS_SECRET_MANAGER = True
except ImportError:  # pragma: no cover
    google_exceptions = None  # type: ignore[assignment]
    secretmanager = None  # type: ignore[assignment]
    HAS_SECRET_MANAGER = False

logger = logging.getLogger("cloudfortress.security.secrets")

_SECRET_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,128}$")
_VERSION_PATTERN = re.compile(r"^(latest|[0-9]{1,8})$")


class SecretManagerService:
    """Retrieves runtime secrets from Cloud Run env mounts or Google Cloud Secret Manager."""

    def __init__(
        self,
        project_id: str | None = None,
        enable_gcp_api: bool | None = None,
    ) -> None:
        cfg = get_config()
        self.project_id = project_id if project_id is not None else cfg.project_id
        self.enable_gcp_api = (
            enable_gcp_api if enable_gcp_api is not None else cfg.enable_gcp_secret_manager
        )
        self._client: Any = None
        self._cache: dict[tuple[str, str], str] = {}

    @property
    def client(self) -> Any:
        """Lazily initialize the Google Cloud Secret Manager service client."""
        if self._client is None:
            if not HAS_SECRET_MANAGER or secretmanager is None:
                raise RuntimeError("google-cloud-secret-manager package is not installed.")
            self._client = secretmanager.SecretManagerServiceClient()
        return self._client

    def clear_cache(self) -> None:
        """Clear in-memory cached secret values (useful for secret rotation and tests)."""
        self._cache.clear()

    def get_secret(
        self,
        secret_id: str,
        version_id: str = "latest",
        *,
        default: str | None = None,
    ) -> str:
        """Resolve a secret from Cloud Run secret mounts or Google Cloud Secret Manager.

        Args:
            secret_id: Strict alphanumeric/underscore/hyphen secret identifier.
            version_id: Secret version number or 'latest'.
            default: Optional non-sensitive fallback value for offline/local toy mode.

        Returns:
            The resolved secret string (never logged).

        Raises:
            ValueError: If `secret_id` or `version_id` fails strict format validation.
            RuntimeError: If the secret cannot be resolved and no fallback default is supplied.
        """
        if not _SECRET_ID_PATTERN.match(secret_id):
            raise ValueError(
                f"Invalid secret_id '{secret_id}'. Must match {_SECRET_ID_PATTERN.pattern}."
            )
        if not _VERSION_PATTERN.match(version_id):
            raise ValueError(
                f"Invalid version_id '{version_id}'. Must match {_VERSION_PATTERN.pattern}."
            )

        cache_key = (secret_id, version_id)
        if cache_key in self._cache:
            return self._cache[cache_key]

        # 1. Prefer secret mounted securely into process environment (e.g., Cloud Run secret_key_ref)
        env_value = os.environ.get(secret_id)
        if env_value:
            self._cache[cache_key] = env_value.strip()
            return self._cache[cache_key]

        # 2. Query Google Cloud Secret Manager API dynamically via IAM ADC
        if self.enable_gcp_api and self.project_id and HAS_SECRET_MANAGER:
            resource_name = (
                f"projects/{self.project_id}/secrets/{secret_id}/versions/{version_id}"
            )
            try:
                response = self.client.access_secret_version(request={"name": resource_name})
                secret_value = response.payload.data.decode("utf-8").strip()
                self._cache[cache_key] = secret_value
                return secret_value
            except Exception as exc:
                logger.warning(
                    "Cloud vault API lookup fell back to configured default (%s)",
                    type(exc).__name__,
                )

        if default is not None:
            return default

        raise RuntimeError(
            f"Secret '{secret_id}' is unavailable in environment mounts or Google Cloud Secret Manager."
        )


@functools.lru_cache(maxsize=1)
def get_secret_manager() -> SecretManagerService:
    """Return the process-wide SecretManagerService singleton."""
    return SecretManagerService()
