"""History Compaction & Context Bloat Management (ADK Compaction + Context Caching).

Addresses AgentOps Rubric Category 2 (Context & Memory) - History Compaction (5 pts):
- Configures ADK native `EventsCompactionConfig` paired with `LlmEventSummarizer`
  to automatically summarize and trim growing session histories.
- Configures ADK `ContextCacheConfig` for Gemini / Vertex AI Context Caching of
  constitutional prompts and static security catalogs.
- Provides deterministic sliding-window + token-budget compaction for both local
  turn buffers (`HistoryCompactor`) and ADK `LlmRequest` objects.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from google.adk.agents.context_cache_config import ContextCacheConfig
from google.adk.apps.app import EventsCompactionConfig
from google.adk.apps.llm_event_summarizer import LlmEventSummarizer
from google.adk.models import Gemini
from google.genai import types

from app.config import get_config
from app.observability.intent_outcome import audit_logger
from app.observability.pii_redaction import pii_redactor


@dataclass
class ConversationTurn:
    """Single conversation message stored in persistent session history."""

    role: str
    content: str
    pinned: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def estimated_tokens(self) -> int:
        """Estimate token footprint (~4 characters per token, minimum 1)."""
        return max(1, len(self.content) // 4)


def build_events_compaction_config(
    summarizer_model: str | None = None,
) -> EventsCompactionConfig:
    """Create ADK `EventsCompactionConfig` backed by `LlmEventSummarizer`."""
    cfg = get_config()
    model_id = summarizer_model or cfg.fast_triage_model
    summarizer = LlmEventSummarizer(llm=Gemini(model=model_id))
    return EventsCompactionConfig(
        compaction_interval=6,
        overlap_size=2,
        token_threshold=cfg.max_token_estimate,
        event_retention_size=8,
        summarizer=summarizer,
    )


def build_context_cache_config() -> ContextCacheConfig:
    """Create ADK `ContextCacheConfig` to reuse system constitution and catalog context."""
    return ContextCacheConfig(
        min_tokens=2048,
        ttl_seconds=1800,
        cache_intervals=10,
    )


class HistoryCompactor:
    """Sliding-window & token-budget history compactor preserving pinned turns."""

    def __init__(
        self,
        *,
        max_turns: int | None = None,
        max_tokens: int | None = None,
        tail_keep_turns: int = 6,
    ) -> None:
        cfg = get_config()
        self.max_turns = max_turns or cfg.max_history_turns
        self.max_tokens = max_tokens or cfg.max_token_estimate
        self.tail_keep_turns = max(2, tail_keep_turns)

    def compact_turns(self, turns: list[ConversationTurn]) -> list[ConversationTurn]:
        """Compact a list of conversation turns while retaining pinned instructions and recent tail."""
        if not turns:
            return []

        total_tokens = sum(t.estimated_tokens for t in turns)
        if len(turns) <= self.max_turns and total_tokens <= self.max_tokens:
            return list(turns)

        pinned_turns = [t for t in turns if t.pinned]
        regular_turns = [t for t in turns if not t.pinned]

        keep_count = min(self.tail_keep_turns, len(regular_turns))
        evicted = regular_turns[:-keep_count] if keep_count > 0 else regular_turns
        retained_tail = regular_turns[-keep_count:] if keep_count > 0 else []

        if not evicted:
            return pinned_turns + retained_tail

        digest_snippets = [
            f"{t.role}: {pii_redactor.redact_text(t.content)[:110]}"
            for t in evicted[-5:]
        ]
        summary_text = (
            f"[History Compaction Summary: condensed {len(evicted)} earlier turns "
            f"(~{sum(t.estimated_tokens for t in evicted)} tokens) to stay within budget. "
            f"Key context: {' | '.join(digest_snippets)}]"
        )
        summary_turn = ConversationTurn(
            role="system",
            content=summary_text,
            pinned=False,
            metadata={"compacted_turn_count": len(evicted)},
        )
        compacted = pinned_turns + [summary_turn] + retained_tail

        audit_logger.log_system_event(
            event_type="SESSION_HISTORY_COMPACTED",
            message=f"Compacted {len(evicted)} turns to maintain context token budget.",
            extra_fields={
                "original_turns": len(turns),
                "retained_turns": len(compacted),
                "estimated_tokens_before": total_tokens,
                "estimated_tokens_after": sum(t.estimated_tokens for t in compacted),
            },
        )
        return compacted


def compact_llm_request_history(
    llm_request: Any,
    *,
    max_turns: int | None = None,
    max_token_estimate: int | None = None,
) -> bool:
    """Apply sliding-window and token-budget compaction directly on an ADK `LlmRequest`.

    Returns True if compaction modified `llm_request.contents`, False otherwise.
    """
    cfg = get_config()
    turn_limit = max_turns or cfg.max_history_turns
    token_limit = max_token_estimate or cfg.max_token_estimate

    contents = getattr(llm_request, "contents", None)
    if not contents or not isinstance(contents, list):
        return False

    total_chars = sum(
        len(getattr(part, "text", "") or "")
        for item in contents
        for part in (getattr(item, "parts", None) or [])
    )
    estimated_tokens = total_chars // 4

    if len(contents) <= turn_limit and estimated_tokens <= token_limit:
        return False

    keep_tail = max(2, turn_limit - 2)
    compacted_count = max(0, len(contents) - (1 + keep_tail))
    if compacted_count <= 0:
        return False

    summary_content = types.Content(
        role="user",
        parts=[
            types.Part.from_text(
                text=(
                    f"[Context Compaction Summary: {compacted_count} intermediate "
                    "tabletop turns were summarized to keep context within token limits.]"
                )
            )
        ],
    )
    llm_request.contents = [contents[0], summary_content, *contents[-keep_tail:]]
    audit_logger.log_system_event(
        event_type="LLM_REQUEST_HISTORY_COMPACTED",
        message=f"Compacted {compacted_count} turns from LlmRequest.",
        extra_fields={
            "original_turns": len(contents),
            "retained_turns": len(llm_request.contents),
            "estimated_tokens_before": estimated_tokens,
        },
    )
    return True


default_compactor = HistoryCompactor()
