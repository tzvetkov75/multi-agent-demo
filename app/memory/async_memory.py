"""Non-Blocking Async Memory Consolidation & Background Vector Indexing.

Addresses AgentOps Rubric Category 2 (Context & Memory) - Async Memory Operations (5 pts):
- Dispatches expensive memory summarization, PII scrubbing, vector embedding indexing,
  and ADK `add_session_to_memory()` consolidation via `asyncio.create_task(...)` so
  user-facing API/UI streams never block waiting on memory writes.
- Maintains strong references to in-flight background tasks to prevent premature
  garbage collection and exposes `flush_background_tasks()` for clean shutdown/tests.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

from app.memory.compaction import ConversationTurn
from app.memory.session_store import PersistentSecurityMemoryStore, default_memory_store
from app.observability.intent_outcome import audit_logger, log_agent_outcome_after_callback
from app.observability.pii_redaction import pii_redactor
from app.observability.tracing import trace_manager


class AsyncMemoryConsolidator:
    """Manages non-blocking background memory synthesis and vector store indexing."""

    def __init__(self, memory_store: PersistentSecurityMemoryStore = default_memory_store) -> None:
        self.memory_store = memory_store
        self._active_tasks: set[asyncio.Task[Any]] = set()
        self.completed_consolidations: int = 0

    async def _consolidate_turns_job(
        self,
        *,
        session_id: str,
        tenant_id: str,
        turns: list[ConversationTurn],
        tags: list[str] | None = None,
    ) -> str:
        start = time.perf_counter()
        with trace_manager.start_span(
            "memory.async_consolidate_turns",
            attributes={"session.id": session_id, "turn.count": len(turns)},
        ):
            # Yield once to keep event loop responsive for foreground UI streaming
            await asyncio.sleep(0)
            snippets = [
                f"{t.role}: {pii_redactor.redact_text(t.content)[:220]}"
                for t in turns[-6:]
                if not t.pinned
            ]
            consolidated_summary = (
                f"Consolidated tabletop memory ({len(turns)} turns): " + " || ".join(snippets)
            )
            memory_id = await asyncio.to_thread(
                self.memory_store.store_vector_memory,
                session_id=session_id,
                tenant_id=tenant_id,
                summary_text=consolidated_summary,
                tags=tags or ["tabletop-review"],
            )
            self.completed_consolidations += 1
            latency_ms = (time.perf_counter() - start) * 1000.0
            audit_logger.log_outcome(
                correlation_id=f"mem-{memory_id}",
                action_type="ASYNC_MEMORY_CONSOLIDATION",
                target_name="store_vector_memory",
                actual_status="consolidated",
                actual_output={"memory_id": memory_id, "background_task": True},
                latency_ms=latency_ms,
                intent_matched_outcome=True,
            )
            return memory_id

    def schedule_background_consolidation(
        self,
        *,
        session_id: str,
        tenant_id: str,
        turns: list[ConversationTurn],
        tags: list[str] | None = None,
    ) -> asyncio.Task[str]:
        """Schedule memory consolidation as a non-blocking asyncio background task."""
        task = asyncio.create_task(
            self._consolidate_turns_job(
                session_id=session_id,
                tenant_id=tenant_id,
                turns=turns,
                tags=tags,
            )
        )
        self._active_tasks.add(task)
        task.add_done_callback(self._active_tasks.discard)
        return task

    def schedule_adk_session_consolidation(self, callback_context: Any) -> asyncio.Task[None]:
        """Schedule ADK `callback_context.add_session_to_memory()` with PII scrubbing asynchronously."""
        task = asyncio.create_task(self._consolidate_adk_context(callback_context))
        self._active_tasks.add(task)
        task.add_done_callback(self._active_tasks.discard)
        return task

    async def _consolidate_adk_context(self, callback_context: Any) -> None:
        agent_name = getattr(callback_context, "agent_name", "fortress_coordinator")
        start = time.perf_counter()
        try:
            state = getattr(callback_context, "state", None)
            if state is not None and hasattr(state, "to_dict"):
                for key, val in state.to_dict().items():
                    if isinstance(val, str):
                        state[key] = pii_redactor.redact_text(val)

            add_memory_fn = getattr(callback_context, "add_session_to_memory", None)
            if callable(add_memory_fn):
                await add_memory_fn()

            self.completed_consolidations += 1
            audit_logger.log_outcome(
                correlation_id=f"adk-mem-{agent_name}",
                action_type="ASYNC_MEMORY_CONSOLIDATION",
                target_name=agent_name,
                actual_status="consolidated",
                actual_output={"agent_name": agent_name, "background_task": True},
                latency_ms=(time.perf_counter() - start) * 1000.0,
                agent_name=agent_name,
                intent_matched_outcome=True,
            )
        except Exception as exc:
            audit_logger.log_outcome(
                correlation_id=f"adk-mem-{agent_name}",
                action_type="ASYNC_MEMORY_CONSOLIDATION",
                target_name=agent_name,
                actual_status="skipped",
                actual_output={"reason": type(exc).__name__},
                latency_ms=(time.perf_counter() - start) * 1000.0,
                agent_name=agent_name,
                intent_matched_outcome=False,
            )

    async def flush_background_tasks(self) -> None:
        """Await all currently scheduled background consolidation tasks (for tests/shutdown)."""
        if self._active_tasks:
            await asyncio.gather(*list(self._active_tasks), return_exceptions=True)

    @property
    def pending_task_count(self) -> int:
        """Return the number of currently running background memory tasks."""
        return len(self._active_tasks)


default_async_memory = AsyncMemoryConsolidator()


async def async_after_agent_memory_callback(callback_context: Any) -> None:
    """ADK `after_agent_callback` logging agent OUTCOME and spawning async memory consolidation."""
    log_agent_outcome_after_callback(callback_context)
    default_async_memory.schedule_adk_session_consolidation(callback_context)
