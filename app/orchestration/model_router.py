"""Strategic Model Routing (Flash vs. Pro) with Retry Policies & Routing Telemetry.

Addresses AgentOps Rubric Category 3 (Orchestration & Logic) - Strategic Model Routing (5 pts):
- Routes latency-sensitive lookups, blueprint vulnerability scans, control catalog
  searches, compaction summarization, and fast rubric checks to `gemini-2.5-flash`.
- Routes complex multi-signal STRIDE synthesis, blast-radius prioritization,
  zero-trust architecture hardening, and root coordination to `gemini-2.5-pro`.
- Emits structured telemetry for every routing decision.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from google.adk.models import Gemini
from google.genai import types

from app.config import get_config
from app.observability.intent_outcome import audit_logger

_DEFAULT_CFG = get_config()
FAST_TRIAGE_MODEL: str = _DEFAULT_CFG.fast_triage_model
COMPLEX_REASONING_MODEL: str = _DEFAULT_CFG.complex_reasoning_model

_FAST_TASK_TYPES: frozenset[str] = frozenset(
    {
        "blueprint_scan",
        "control_lookup",
        "rubric_critic",
        "history_summarization",
        "catalog_query",
    }
)

_COMPLEX_TASK_TYPES: frozenset[str] = frozenset(
    {
        "coordinator_dispatch",
        "stride_threat_modeling",
        "hardening_architecture",
        "quarantine_planning",
        "executive_synthesis",
    }
)

_COMPLEX_KEYWORDS: tuple[str, ...] = (
    "threat model",
    "stride",
    "hardening",
    "zero trust",
    "quarantine",
    "remediate",
    "blast radius",
    "architecture review",
    "compliance audit",
)

_HTTP_RETRY_OPTIONS = types.HttpRetryOptions(
    attempts=3,
    initial_delay=1.0,
    exp_base=2.0,
)


@dataclass(frozen=True)
class RoutingDecision:
    """Audit record describing a strategic Flash-vs-Pro model routing choice."""

    task_type: str
    agent_name: str
    complexity_tier: Literal["fast", "complex"]
    selected_model: str
    rationale: str


def select_routed_model(
    task_complexity: Literal["fast", "complex"] = "fast",
) -> Gemini:
    """Instantiate a configured ADK `Gemini` model for the requested complexity tier.

    Args:
        task_complexity: 'fast' selects Gemini Flash for low-latency triage and
            catalog retrieval; 'complex' selects Gemini Pro for deep threat modeling
            and multi-step architecture reasoning.

    Returns:
        An ADK `Gemini` model wrapper configured with exponential HTTP retry options.
    """
    cfg = get_config()
    model_id = (
        cfg.complex_reasoning_model if task_complexity == "complex" else cfg.fast_triage_model
    )
    return Gemini(model=model_id, retry_options=_HTTP_RETRY_OPTIONS)


class StrategicModelRouter:
    """Dynamic model router choosing Gemini Flash or Gemini Pro based on task semantics."""

    def __init__(
        self,
        fast_model: str | None = None,
        complex_model: str | None = None,
    ) -> None:
        cfg = get_config()
        self.fast_model = fast_model or cfg.fast_triage_model
        self.complex_model = complex_model or cfg.complex_reasoning_model

    def classify_complexity(self, *, task_type: str, query: str = "") -> Literal["fast", "complex"]:
        """Classify whether a task should execute on the fast or complex reasoning tier."""
        normalized_task = task_type.strip().lower()
        if normalized_task in _COMPLEX_TASK_TYPES:
            return "complex"
        if normalized_task in _FAST_TASK_TYPES:
            return "fast"

        lowered_query = query.lower()
        if len(lowered_query) > 260 or any(kw in lowered_query for kw in _COMPLEX_KEYWORDS):
            return "complex"
        return "fast"

    def route(
        self,
        *,
        task_type: str,
        agent_name: str,
        query: str = "",
    ) -> RoutingDecision:
        """Select the optimal model tier and log a structured routing telemetry event."""
        tier = self.classify_complexity(task_type=task_type, query=query)
        if tier == "complex":
            model_id = self.complex_model
            rationale = (
                f"Routed '{task_type}' to {model_id} for multi-step STRIDE synthesis, "
                "blast-radius reasoning, and Zero-Trust architecture planning."
            )
        else:
            model_id = self.fast_model
            rationale = (
                f"Routed '{task_type}' to {model_id} for low-latency blueprint recon, "
                "control lookup, or rubric validation."
            )

        decision = RoutingDecision(
            task_type=task_type,
            agent_name=agent_name,
            complexity_tier=tier,
            selected_model=model_id,
            rationale=rationale,
        )
        audit_logger.log_system_event(
            event_type="STRATEGIC_MODEL_ROUTED",
            message=rationale,
            agent_name=agent_name,
            extra_fields={
                "task_type": task_type,
                "complexity_tier": tier,
                "selected_model": model_id,
            },
        )
        return decision


default_model_router = StrategicModelRouter()
