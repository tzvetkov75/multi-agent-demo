"""Centralized environment-driven configuration for CloudFortress Tabletop.

All operational toggles and model tiers are loaded from environment variables.
Zero secrets or API keys are hardcoded in source code; sensitive credentials
are resolved exclusively via `app.security.secret_manager.SecretManagerService`.
"""

from __future__ import annotations

import os
from dataclasses import dataclass


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class FortressConfig:
    """Immutable runtime settings for the CloudFortress multi-agent system."""

    service_name: str = "cloudfortress-tabletop"
    service_version: str = "1.0.0"
    project_id: str = ""
    location: str = "us-central1"
    agent_engine_id: str = ""
    fast_triage_model: str = "gemini-2.5-flash"
    complex_reasoning_model: str = "gemini-2.5-pro"
    session_db_url: str = ""
    vector_memory_db_path: str = ".data/cloudfortress_memory.db"
    enable_gcp_secret_manager: bool = False
    enable_cloud_dlp: bool = False
    enable_cloud_trace_export: bool = False
    enable_cloud_logging: bool = False
    enable_model_armor: bool = False
    enable_vertex_ai_search: bool = False
    model_armor_template: str = ""
    vertex_search_data_store_id: str = ""
    max_history_turns: int = 12
    max_token_estimate: int = 12000
    rate_limit_requests_per_minute: int = 60

    @classmethod
    def from_env(cls) -> FortressConfig:
        """Load runtime settings from process environment variables."""
        project_id = os.environ.get("GOOGLE_CLOUD_PROJECT", "").strip()
        location = os.environ.get("GOOGLE_CLOUD_LOCATION", "us-central1").strip()
        default_armor = (
            f"projects/{project_id}/locations/{location}/templates/cloudfortress-armor"
            if project_id
            else ""
        )
        return cls(
            service_name=os.environ.get("FORTRESS_SERVICE_NAME", "cloudfortress-tabletop"),
            service_version=os.environ.get("FORTRESS_SERVICE_VERSION", "1.0.0"),
            project_id=project_id,
            location=location,
            agent_engine_id=os.environ.get("AGENT_ENGINE_ID", "").strip(),
            fast_triage_model=os.environ.get("FAST_TRIAGE_MODEL", "gemini-2.5-flash"),
            complex_reasoning_model=os.environ.get("COMPLEX_REASONING_MODEL", "gemini-2.5-pro"),
            session_db_url=os.environ.get("SESSION_DB_URL", "").strip(),
            vector_memory_db_path=os.environ.get(
                "VECTOR_MEMORY_DB_PATH", ".data/cloudfortress_memory.db"
            ),
            enable_gcp_secret_manager=_env_bool("ENABLE_GCP_SECRET_MANAGER", False),
            enable_cloud_dlp=_env_bool("ENABLE_CLOUD_DLP", False),
            enable_cloud_trace_export=_env_bool("ENABLE_CLOUD_TRACE_EXPORT", False),
            enable_cloud_logging=_env_bool("ENABLE_CLOUD_LOGGING", False),
            enable_model_armor=_env_bool("ENABLE_MODEL_ARMOR", False),
            enable_vertex_ai_search=_env_bool("ENABLE_VERTEX_AI_SEARCH", False),
            model_armor_template=os.environ.get("MODEL_ARMOR_TEMPLATE", default_armor),
            vertex_search_data_store_id=os.environ.get("VERTEX_SEARCH_DATA_STORE_ID", ""),
            max_history_turns=int(os.environ.get("MAX_HISTORY_TURNS", "12")),
            max_token_estimate=int(os.environ.get("MAX_TOKEN_ESTIMATE", "12000")),
            rate_limit_requests_per_minute=int(
                os.environ.get("RATE_LIMIT_REQUESTS_PER_MINUTE", "60")
            ),
        )


def get_config() -> FortressConfig:
    """Return the active runtime configuration snapshot."""
    return FortressConfig.from_env()
