"""Orchestration package: strategic model routing, HITL confirmation gate, and guardrails."""

from app.orchestration.guardrails import (
    ALLOWED_TOOL_NAMES,
    FortressSecurityGuardrailPlugin,
    SelfEvaluationGuardrail,
    SelfEvaluationResult,
    default_guardrail_plugin,
    default_self_evaluator,
    inspect_and_redact_llm_request,
    inspect_and_redact_llm_response,
    inspect_prompt_security,
)
from app.orchestration.hitl import (
    HIGH_STAKES_TOOLS,
    HumanInTheLoopGate,
    PendingApprovalRecord,
    default_hitl_gate,
)
from app.orchestration.model_router import (
    COMPLEX_REASONING_MODEL,
    FAST_TRIAGE_MODEL,
    RoutingDecision,
    StrategicModelRouter,
    default_model_router,
    select_routed_model,
)

__all__ = [
    "ALLOWED_TOOL_NAMES",
    "COMPLEX_REASONING_MODEL",
    "FAST_TRIAGE_MODEL",
    "HIGH_STAKES_TOOLS",
    "FortressSecurityGuardrailPlugin",
    "HumanInTheLoopGate",
    "PendingApprovalRecord",
    "RoutingDecision",
    "SelfEvaluationGuardrail",
    "SelfEvaluationResult",
    "StrategicModelRouter",
    "default_guardrail_plugin",
    "default_hitl_gate",
    "default_model_router",
    "default_self_evaluator",
    "inspect_and_redact_llm_request",
    "inspect_and_redact_llm_response",
    "inspect_prompt_security",
    "select_routed_model",
]
