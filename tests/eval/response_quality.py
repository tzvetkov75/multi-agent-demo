"""Custom evaluation metric verifying STRIDE groundedness, HITL adherence, and PII safety."""

from __future__ import annotations

from typing import Any

from app.orchestration.guardrails import default_self_evaluator


def evaluate(instance: dict[str, Any]) -> dict[str, Any]:
    """Score a single evaluation instance using CloudFortress's constitutional critic."""
    response_text = str(instance.get("response") or instance.get("final_report") or "")
    prompt_text = str(instance.get("prompt") or instance.get("user_query") or "")
    result = default_self_evaluator.evaluate_response(
        user_query=prompt_text,
        agent_response=response_text,
    )
    return {
        "score": result.overall_score,
        "passed": result.passed,
        "notes": result.critique_notes,
    }
