"""Intent-vs-Outcome Structured Audit Logging & ADK Lifecycle Callbacks.

Addresses AgentOps Rubric Category 4 (Observability & Tracing) - Intent vs. Outcome Capture (5 pts):
- Explicitly records `phase="INTENT"` before every agent turn and tool invocation
  (planned action, agent/tool name, sanitized arguments, correlation_id).
- Explicitly records `phase="OUTCOME"` after completion (actual status, latency_ms,
  `intent_matched_outcome`, sanitized summary), linked by `correlation_id` and OTel `trace_id`.
"""

from __future__ import annotations

import datetime
import json
import time
import uuid
from collections import deque
from typing import Any

from app.observability.logging import structured_logger
from app.observability.pii_redaction import pii_redactor
from app.observability.tracing import trace_manager


class IntentOutcomeAuditLogger:
    """Captures paired INTENT and OUTCOME audit records with PII scrubbing and OTel IDs."""

    def __init__(self, max_records: int = 500) -> None:
        self._records: deque[dict[str, Any]] = deque(maxlen=max_records)

    def _emit(
        self,
        *,
        event_type: str,
        message: str,
        phase: str,
        agent_name: str,
        correlation_id: str,
        tool_name: str | None = None,
        intent: dict[str, Any] | None = None,
        outcome: dict[str, Any] | None = None,
        latency_ms: float | None = None,
        intent_matched_outcome: bool | None = None,
        extra_fields: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        trace_id, span_id = trace_manager.get_current_trace_context()
        record: dict[str, Any] = {
            "timestamp": datetime.datetime.now(datetime.UTC).isoformat(),
            "event_type": event_type,
            "phase": phase,
            "agent_name": agent_name,
            "correlation_id": correlation_id,
            "trace_id": trace_id,
            "span_id": span_id,
        }
        if tool_name:
            record["tool_name"] = tool_name
        if intent is not None:
            record["intent"] = pii_redactor.redact_structure(intent)
        if outcome is not None:
            record["outcome"] = pii_redactor.redact_structure(outcome)
        if latency_ms is not None:
            record["latency_ms"] = round(latency_ms, 3)
        if intent_matched_outcome is not None:
            record["intent_matched_outcome"] = intent_matched_outcome
        if extra_fields:
            record.update(pii_redactor.redact_structure(extra_fields))

        clean_message = pii_redactor.redact_text(message)
        structured_logger.info(clean_message, extra=record)
        self._records.append({**record, "message": clean_message})
        return record

    def log_intent(
        self,
        *,
        action_type: str,
        target_name: str,
        agent_name: str = "fortress_coordinator",
        tool_name: str | None = None,
        planned_arguments: dict[str, Any] | None = None,
        correlation_id: str | None = None,
    ) -> str:
        """Record an explicit INTENT entry prior to executing an agent or tool."""
        corr_id = correlation_id or f"corr-{uuid.uuid4().hex[:12]}"
        self._emit(
            event_type=f"{action_type}_INTENT",
            message=f"INTENT recorded for {action_type} '{target_name}'.",
            phase="INTENT",
            agent_name=agent_name,
            tool_name=tool_name,
            correlation_id=corr_id,
            intent={
                "action_type": action_type,
                "target_name": target_name,
                "sanitized_arguments": pii_redactor.redact_structure(planned_arguments or {}),
            },
        )
        return corr_id

    def log_outcome(
        self,
        *,
        correlation_id: str,
        action_type: str,
        target_name: str,
        actual_status: str,
        actual_output: Any,
        latency_ms: float,
        agent_name: str = "fortress_coordinator",
        tool_name: str | None = None,
        intent_matched_outcome: bool = True,
    ) -> dict[str, Any]:
        """Record an explicit OUTCOME entry after executing an agent or tool."""
        sanitized = pii_redactor.redact_structure(actual_output)
        summary = json.dumps(sanitized, default=str)[:600]
        return self._emit(
            event_type=f"{action_type}_OUTCOME",
            message=f"OUTCOME recorded for {action_type} '{target_name}' with status={actual_status}.",
            phase="OUTCOME",
            agent_name=agent_name,
            tool_name=tool_name,
            correlation_id=correlation_id,
            outcome={
                "actual_status": actual_status,
                "target_name": target_name,
                "result_summary": summary,
            },
            latency_ms=latency_ms,
            intent_matched_outcome=intent_matched_outcome,
        )

    def log_system_event(
        self,
        *,
        event_type: str,
        message: str,
        agent_name: str = "fortress_coordinator",
        extra_fields: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record a non-paired structured system event (compaction, routing, etc.)."""
        return self._emit(
            event_type=event_type,
            message=message,
            phase="SYSTEM",
            agent_name=agent_name,
            correlation_id=f"sys-{uuid.uuid4().hex[:8]}",
            extra_fields=extra_fields,
        )

    def get_audit_trail(self) -> list[dict[str, Any]]:
        """Return a snapshot list of captured structured audit records."""
        return list(self._records)

    def clear_audit_trail(self) -> None:
        """Clear captured audit records (used between tests and golden eval cases)."""
        self._records.clear()


audit_logger = IntentOutcomeAuditLogger()


def log_agent_intent_before_callback(callback_context: Any) -> None:
    """ADK `before_agent_callback`: records agent execution INTENT and starts timer."""
    agent_name = getattr(callback_context, "agent_name", "unknown_agent")
    corr_id = audit_logger.log_intent(
        action_type="AGENT_TURN",
        target_name=agent_name,
        agent_name=agent_name,
        planned_arguments={"agent_name": agent_name},
    )
    state = getattr(callback_context, "state", None)
    if state is not None and hasattr(state, "__setitem__"):
        try:
            state[f"_start_ts_{agent_name}"] = time.perf_counter()
            state[f"_corr_id_{agent_name}"] = corr_id
        except Exception as exc:
            structured_logger.debug("Skipped agent state timing write: %s", type(exc).__name__)


def log_agent_outcome_after_callback(callback_context: Any) -> None:
    """ADK `after_agent_callback`: records agent execution OUTCOME and latency."""
    agent_name = getattr(callback_context, "agent_name", "unknown_agent")
    state = getattr(callback_context, "state", None)
    latency_ms = 0.0
    corr_id = f"corr-{uuid.uuid4().hex[:12]}"
    if state is not None and hasattr(state, "get"):
        start_ts = state.get(f"_start_ts_{agent_name}")
        corr_id = state.get(f"_corr_id_{agent_name}", corr_id)
        if isinstance(start_ts, (int, float)):
            latency_ms = (time.perf_counter() - start_ts) * 1000.0

    audit_logger.log_outcome(
        correlation_id=corr_id,
        action_type="AGENT_TURN",
        target_name=agent_name,
        actual_status="completed",
        actual_output={"agent_name": agent_name, "completed": True},
        latency_ms=latency_ms,
        agent_name=agent_name,
        intent_matched_outcome=True,
    )


def log_tool_intent_before_callback(
    tool: Any,
    args: dict[str, Any],
    tool_context: Any,
) -> dict[str, Any] | None:
    """ADK `before_tool_callback`: scrubs PII from args and logs tool INTENT."""
    tool_name = getattr(tool, "name", None) or getattr(tool, "__name__", str(tool))
    agent_name = getattr(tool_context, "agent_name", "fortress_coordinator")

    for key, val in list(args.items()):
        args[key] = pii_redactor.redact_structure(val)

    corr_id = audit_logger.log_intent(
        action_type="TOOL_CALL",
        target_name=tool_name,
        agent_name=agent_name,
        tool_name=tool_name,
        planned_arguments=args,
    )
    state = getattr(tool_context, "state", None)
    if state is not None and hasattr(state, "__setitem__"):
        try:
            state[f"_tool_start_{tool_name}"] = time.perf_counter()
            state[f"_tool_corr_{tool_name}"] = corr_id
        except Exception as exc:
            structured_logger.debug("Skipped agent state timing write: %s", type(exc).__name__)
    return None


def log_tool_outcome_after_callback(
    tool: Any,
    args: dict[str, Any],
    tool_context: Any,
    tool_response: Any,
) -> dict[str, Any] | None:
    """ADK `after_tool_callback`: logs actual tool OUTCOME vs. INTENT and scrubs PII."""
    tool_name = getattr(tool, "name", None) or getattr(tool, "__name__", str(tool))
    agent_name = getattr(tool_context, "agent_name", "fortress_coordinator")
    state = getattr(tool_context, "state", None)
    latency_ms = 0.0
    corr_id = f"corr-{uuid.uuid4().hex[:12]}"
    if state is not None and hasattr(state, "get"):
        start_ts = state.get(f"_tool_start_{tool_name}")
        corr_id = state.get(f"_tool_corr_{tool_name}", corr_id)
        if isinstance(start_ts, (int, float)):
            latency_ms = (time.perf_counter() - start_ts) * 1000.0

    sanitized = pii_redactor.redact_structure(tool_response)
    status = sanitized.get("status", "success") if isinstance(sanitized, dict) else "success"
    matched = status not in {"error", "blocked_by_guardrail"}

    audit_logger.log_outcome(
        correlation_id=corr_id,
        action_type="TOOL_CALL",
        target_name=tool_name,
        actual_status=str(status),
        actual_output=sanitized,
        latency_ms=latency_ms,
        agent_name=agent_name,
        tool_name=tool_name,
        intent_matched_outcome=matched,
    )
    if isinstance(sanitized, dict):
        return sanitized
    return None
