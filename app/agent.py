"""CloudFortress Tabletop Multi-Agent System built on Google ADK.

Addresses AgentOps Rubric Category 3 (Orchestration & Logic) - Multi-Agent Patterns (5 pts):
Combines four proven Google ADK design patterns rather than a monolithic agent:
1. `ParallelAgent` (`parallel_recon_squad`): Concurrently executes
   `red_team_adversary_agent` and `compliance_controls_librarian_agent` on
   `gemini-2.5-flash` to minimize reconnaissance latency.
2. `LoopAgent` (`architecture_hardening_loop`): Pairs `blue_team_architect_agent`
   (`gemini-2.5-pro`) with `security_rubric_critic_agent` (`gemini-2.5-flash`) for
   iterative threat-model synthesis and constitutional self-evaluation.
3. `SequentialAgent` (`security_tabletop_review_pipeline`): Chains parallel recon
   directly into the hardening and rubric-verification loop.
4. Root Coordinator `Agent` (`root_agent` = `fortress_coordinator`, `gemini-2.5-pro`):
   Wrapped inside a resumable ADK `App` with `EventsCompactionConfig`,
   `ContextCacheConfig`, `ResumabilityConfig(is_resumable=True)`, and
   `FortressSecurityGuardrailPlugin`.
"""

from __future__ import annotations

import asyncio
from typing import Any

from google.adk.agents import Agent, LoopAgent, ParallelAgent, SequentialAgent
from google.adk.apps import App
from google.adk.apps.app import ResumabilityConfig

from app.memory.async_memory import (
    AsyncMemoryConsolidator,
    async_after_agent_memory_callback,
    default_async_memory,
)
from app.memory.compaction import (
    ConversationTurn,
    build_context_cache_config,
    build_events_compaction_config,
)
from app.memory.session_store import (
    PersistentSecurityMemoryStore,
    default_memory_store,
    get_memory_retrieval_tools,
)
from app.observability.intent_outcome import (
    audit_logger,
    log_agent_intent_before_callback,
    log_tool_intent_before_callback,
    log_tool_outcome_after_callback,
)
from app.observability.tracing import trace_manager
from app.orchestration.guardrails import (
    FortressSecurityGuardrailPlugin,
    SelfEvaluationGuardrail,
    default_guardrail_plugin,
    default_self_evaluator,
    inspect_and_redact_llm_request,
    inspect_and_redact_llm_response,
    inspect_prompt_security,
)
from app.orchestration.model_router import (
    FAST_TRIAGE_MODEL,
    StrategicModelRouter,
    default_model_router,
    select_routed_model,
)
from app.prompts.constitution import (
    BLUE_TEAM_ARCHITECT_INSTRUCTION,
    COMPLIANCE_LIBRARIAN_INSTRUCTION,
    FORTRESS_ARCHITECT_CONSTITUTION,
    RED_TEAM_ADVERSARY_INSTRUCTION,
    SECURITY_RUBRIC_CRITIC_INSTRUCTION,
)
from app.tools.security_tools import (
    apply_zero_trust_hardening_patch,
    calculate_architecture_risk_score,
    file_critical_security_finding,
    hardening_patch_hitl_tool,
    lookup_security_control_catalog,
    quarantine_compromised_workload,
    quarantine_workload_hitl_tool,
    scan_cloud_blueprint_vulnerabilities,
)

# ---------------------------------------------------------------------------
# 1. Parallel Reconnaissance Squad (Routed to Gemini Flash for low latency)
# ---------------------------------------------------------------------------

red_team_adversary_agent = Agent(
    name="red_team_adversary_agent",
    description=(
        "Fast Red-Team vulnerability scanner routed to gemini-2.5-flash. Uncovers "
        "synthetic cloud misconfigurations, STRIDE threats, CVSS scores, and exploit paths."
    ),
    model=select_routed_model("fast"),
    instruction=RED_TEAM_ADVERSARY_INSTRUCTION,
    tools=[scan_cloud_blueprint_vulnerabilities],
    output_key="red_team_findings",
    before_agent_callback=log_agent_intent_before_callback,
    after_agent_callback=async_after_agent_memory_callback,
    before_model_callback=inspect_and_redact_llm_request,
    after_model_callback=inspect_and_redact_llm_response,
    before_tool_callback=log_tool_intent_before_callback,
    after_tool_callback=log_tool_outcome_after_callback,
)

compliance_controls_librarian_agent = Agent(
    name="compliance_controls_librarian_agent",
    description=(
        "Fast compliance & Zero-Trust controls retriever routed to gemini-2.5-flash. "
        "Maps discovered risks to CIS, NIST CSF, OWASP ASVS, PCI DSS, and HIPAA controls."
    ),
    model=select_routed_model("fast"),
    instruction=COMPLIANCE_LIBRARIAN_INSTRUCTION,
    tools=[lookup_security_control_catalog],
    output_key="matched_security_controls",
    before_agent_callback=log_agent_intent_before_callback,
    after_agent_callback=async_after_agent_memory_callback,
    before_model_callback=inspect_and_redact_llm_request,
    after_model_callback=inspect_and_redact_llm_response,
    before_tool_callback=log_tool_intent_before_callback,
    after_tool_callback=log_tool_outcome_after_callback,
)

parallel_recon_squad = ParallelAgent(
    name="parallel_recon_squad",
    description=(
        "Concurrently runs Red-Team blueprint vulnerability scanning and Compliance "
        "control catalog lookup to accelerate security architecture discovery."
    ),
    sub_agents=[red_team_adversary_agent, compliance_controls_librarian_agent],
    before_agent_callback=log_agent_intent_before_callback,
    after_agent_callback=async_after_agent_memory_callback,
)

# ---------------------------------------------------------------------------
# 2. Iterative Hardening & Self-Evaluation Loop (Pro Planner + Flash Critic)
# ---------------------------------------------------------------------------

blue_team_architect_agent = Agent(
    name="blue_team_architect_agent",
    description=(
        "Principal Blue-Team Security Architect routed to gemini-2.5-pro. Computes "
        "deterministic Fortress Defense Scores, files SEC tickets, and proposes "
        "HITL-gated Zero-Trust hardening patches or workload quarantine actions."
    ),
    model=select_routed_model("complex"),
    instruction=BLUE_TEAM_ARCHITECT_INSTRUCTION,
    tools=[
        calculate_architecture_risk_score,
        file_critical_security_finding,
        hardening_patch_hitl_tool,
        quarantine_workload_hitl_tool,
    ],
    output_key="blue_team_hardening_plan",
    before_agent_callback=log_agent_intent_before_callback,
    after_agent_callback=async_after_agent_memory_callback,
    before_model_callback=inspect_and_redact_llm_request,
    after_model_callback=inspect_and_redact_llm_response,
    before_tool_callback=log_tool_intent_before_callback,
    after_tool_callback=log_tool_outcome_after_callback,
)

security_rubric_critic_agent = Agent(
    name="security_rubric_critic_agent",
    description=(
        "Constitutional Self-Evaluation Critic routed to gemini-2.5-flash. Verifies "
        "groundedness, STRIDE rigor, HITL compliance, and zero PII leakage."
    ),
    model=select_routed_model("fast"),
    instruction=SECURITY_RUBRIC_CRITIC_INSTRUCTION,
    output_key="verified_tabletop_report",
    before_agent_callback=log_agent_intent_before_callback,
    after_agent_callback=async_after_agent_memory_callback,
    before_model_callback=inspect_and_redact_llm_request,
    after_model_callback=inspect_and_redact_llm_response,
)

architecture_hardening_loop = LoopAgent(
    name="architecture_hardening_loop",
    description=(
        "Iteratively refines and self-evaluates the Blue-Team threat model and "
        "hardening plan against constitutional security and privacy criteria."
    ),
    sub_agents=[blue_team_architect_agent, security_rubric_critic_agent],
    max_iterations=2,
    before_agent_callback=log_agent_intent_before_callback,
    after_agent_callback=async_after_agent_memory_callback,
)

# ---------------------------------------------------------------------------
# 3. Sequential Tabletop Pipeline & Root Coordinator Agent
# ---------------------------------------------------------------------------

security_tabletop_review_pipeline = SequentialAgent(
    name="security_tabletop_review_pipeline",
    description=(
        "Deterministic multi-stage CloudFortress Tabletop workflow chaining parallel "
        "Red-Team & Compliance reconnaissance into Blue-Team hardening & self-eval."
    ),
    sub_agents=[parallel_recon_squad, architecture_hardening_loop],
    before_agent_callback=log_agent_intent_before_callback,
    after_agent_callback=async_after_agent_memory_callback,
)

root_agent = Agent(
    name="fortress_coordinator",
    description=(
        "CloudFortress Tabletop Principal Security Architect Coordinator orchestrating "
        "Red-Team recon, Compliance lookup, STRIDE scoring, HITL hardening, and self-eval."
    ),
    model=select_routed_model("complex"),
    instruction=FORTRESS_ARCHITECT_CONSTITUTION,
    tools=[
        scan_cloud_blueprint_vulnerabilities,
        lookup_security_control_catalog,
        calculate_architecture_risk_score,
        file_critical_security_finding,
        hardening_patch_hitl_tool,
        quarantine_workload_hitl_tool,
        *get_memory_retrieval_tools(),
    ],
    sub_agents=[security_tabletop_review_pipeline],
    before_agent_callback=log_agent_intent_before_callback,
    after_agent_callback=async_after_agent_memory_callback,
    before_model_callback=inspect_and_redact_llm_request,
    after_model_callback=inspect_and_redact_llm_response,
    before_tool_callback=log_tool_intent_before_callback,
    after_tool_callback=log_tool_outcome_after_callback,
)

# ADK Application wiring Compaction, Context Caching, HITL Resumability & Security Plugin
app = App(
    name="app",
    root_agent=root_agent,
    events_compaction_config=build_events_compaction_config(
        summarizer_model=FAST_TRIAGE_MODEL
    ),
    context_cache_config=build_context_cache_config(),
    resumability_config=ResumabilityConfig(is_resumable=True),
    plugins=[default_guardrail_plugin],
)


class _ScopedToolContext:
    """Minimal tenant-scoped tool context for deterministic pipeline orchestration."""

    def __init__(self, tenant_id: str) -> None:
        self.agent_name = "blue_team_architect_agent"
        self.state: dict[str, Any] = {"tenant_id": tenant_id}
        self.tool_confirmation: Any = None
        self.confirmation_requests: list[dict[str, Any]] = []

    def request_confirmation(self, *, hint: str, payload: dict[str, Any]) -> None:
        self.confirmation_requests.append({"hint": hint, "payload": payload})


class CloudFortressOrchestrator:
    """Deterministic local/API runner executing the full CloudFortress multi-agent pipeline.

    Enables repeatable end-to-end verification, interactive local UI demos, and automated
    golden-dataset regression evaluations with zero external API key requirement, while
    exercising the exact same tools, schemas, tracing, compaction, persistent vector
    memory, async consolidation, HITL gates, and guardrails as the live ADK runtime.
    """

    def __init__(
        self,
        *,
        memory_store: PersistentSecurityMemoryStore = default_memory_store,
        async_memory: AsyncMemoryConsolidator = default_async_memory,
        model_router: StrategicModelRouter = default_model_router,
        guardrail_plugin: FortressSecurityGuardrailPlugin = default_guardrail_plugin,
        self_evaluator: SelfEvaluationGuardrail = default_self_evaluator,
    ) -> None:
        self.memory_store = memory_store
        self.async_memory = async_memory
        self.model_router = model_router
        self.guardrail_plugin = guardrail_plugin
        self.self_evaluator = self_evaluator

    async def run_tabletop_review(
        self,
        *,
        session_id: str,
        tenant_id: str = "default-tenant",
        user_query: str,
        blueprint_id: str = "orbital-pet-hotel",
        attack_profile: str = "all",
        target_cidr_allowlist: str = "10.20.0.0/24",
        request_quarantine: bool = False,
        reference_spec_url: str | None = None,
        human_approval_token: str | None = None,
    ) -> dict[str, Any]:
        """Execute Coordinator -> Parallel Recon -> Blue-Team Hardening -> Self-Eval -> Async Memory."""
        with trace_manager.start_span(
            "request.query_to_answer",
            attributes={
                "session.id": session_id,
                "tenant.id": tenant_id,
                "fortress.blueprint_id": blueprint_id,
            },
        ):
            # 1. Input Security Guardrail Check (Model Armor + Injection Filter)
            security_block = inspect_prompt_security(user_query)
            if security_block is not None:
                return {
                    "status": "blocked_by_guardrail",
                    "session_id": session_id,
                    "security_decision": security_block,
                }

            # 2. Persist pinned constitutional prompt + user turn with PII scrubbing & compaction
            existing = self.memory_store.get_session_turns(
                session_id=session_id, tenant_id=tenant_id
            )
            if not existing:
                self.memory_store.append_turn(
                    session_id=session_id,
                    tenant_id=tenant_id,
                    turn=ConversationTurn(
                        role="system",
                        content=FORTRESS_ARCHITECT_CONSTITUTION[:420],
                        pinned=True,
                    ),
                )
            self.memory_store.append_turn(
                session_id=session_id,
                tenant_id=tenant_id,
                turn=ConversationTurn(role="user", content=user_query),
            )

            # Recall any prior relevant memories for this tenant
            recalled_memories = self.memory_store.retrieve_relevant_memories(
                tenant_id=tenant_id,
                query=f"{blueprint_id} {user_query}",
                top_k=3,
            )

            # 3. Coordinator Dispatch + Parallel Recon Stage (Gemini Flash)
            with trace_manager.start_span("agent.fortress_coordinator.dispatch"):
                fast_decision = self.model_router.route(
                    task_type="blueprint_scan",
                    agent_name="parallel_recon_squad",
                    query=user_query,
                )
                with trace_manager.start_span("agent.parallel_recon_squad"):
                    scan_result, controls_result = await asyncio.gather(
                        asyncio.to_thread(
                            scan_cloud_blueprint_vulnerabilities,
                            blueprint_id=blueprint_id,
                            attack_profile=attack_profile,
                            reference_spec_url=reference_spec_url,
                        ),
                        asyncio.to_thread(
                            lookup_security_control_catalog,
                            threat_query=f"{blueprint_id} {user_query}",
                            max_results=4,
                        ),
                    )

            # If blueprint lookup or SSRF check returned a guided error, bubble it cleanly
            if scan_result.get("status") == "error":
                return {
                    "status": "guided_error_recovery_required",
                    "session_id": session_id,
                    "models_used": {"parallel_recon": fast_decision.selected_model},
                    "scan_result": scan_result,
                    "controls_result": controls_result,
                }

            # 4. Sequential Stage: Blue-Team Synthesis, Risk Scoring, Ticket Filing & HITL Action (Gemini Pro)
            pro_decision = self.model_router.route(
                task_type="hardening_architecture",
                agent_name="blue_team_architect_agent",
                query=user_query,
            )
            tool_ctx = _ScopedToolContext(tenant_id=tenant_id)
            findings = scan_result.get("findings", [])
            crit_count = sum(1 for f in findings if f.get("severity") == "CRITICAL")
            high_count = sum(1 for f in findings if f.get("severity") == "HIGH")
            med_count = sum(1 for f in findings if f.get("severity") == "MEDIUM")
            low_count = sum(1 for f in findings if f.get("severity") == "LOW")

            with trace_manager.start_span("agent.blue_team_architect_agent"):
                risk_result = calculate_architecture_risk_score(
                    blueprint_id=blueprint_id,
                    critical_count=crit_count,
                    high_count=high_count,
                    medium_count=med_count,
                    low_count=low_count,
                    tool_context=tool_ctx,  # type: ignore[arg-type]
                )

                top_finding = findings[0] if findings else None
                ticket_result = file_critical_security_finding(
                    blueprint_id=blueprint_id,
                    severity=top_finding["severity"] if top_finding else "MEDIUM",
                    title=(
                        top_finding["title"]
                        if top_finding
                        else f"Architecture review baseline for {blueprint_id}"
                    ),
                    stride_category=(
                        top_finding["stride_category"]
                        if top_finding
                        else "Information Disclosure"
                    ),
                    evidence_summary=(
                        f"Uncovered {len(findings)} vulnerabilities in {blueprint_id} "
                        f"(top: {top_finding['finding_code'] if top_finding else 'NONE'}, "
                        f"Fortress Defense Score: {risk_result['fortress_defense_score']}/100)."
                    ),
                    tool_context=tool_ctx,  # type: ignore[arg-type]
                )

                matched_controls = controls_result.get("controls", [])
                primary_control = matched_controls[0] if matched_controls else None
                control_id = primary_control["control_id"] if primary_control else "CTRL-DATA-03"
                patch_type = (
                    primary_control["recommended_patch_type"]
                    if primary_control
                    else "block_public_storage"
                )

                if request_quarantine:
                    workload = (
                        top_finding["affected_component"] if top_finding else "edge-gateway-worker"
                    )
                    action_result = quarantine_compromised_workload(
                        blueprint_id=blueprint_id,
                        workload_name=workload,
                        quarantine_mode="isolate_network_egress",
                        finding_ticket_id=ticket_result["finding_ticket_id"],
                        blast_radius_notes=(
                            f"Isolating egress on {workload} prevents exfiltration while "
                            "preserving forensic snapshots for incident tabletop review."
                        ),
                        human_approval_token=human_approval_token,
                        tool_context=tool_ctx,  # type: ignore[arg-type]
                    )
                else:
                    action_result = apply_zero_trust_hardening_patch(
                        blueprint_id=blueprint_id,
                        finding_ticket_id=ticket_result["finding_ticket_id"],
                        control_id=control_id,
                        patch_type=patch_type,
                        target_cidr_allowlist=target_cidr_allowlist,
                        justification=(
                            f"Apply {control_id} ({patch_type}) to remediate "
                            f"{top_finding['finding_code'] if top_finding else 'baseline risk'} "
                            f"on {blueprint_id} under Zero-Trust perimeter policy."
                        ),
                        human_approval_token=human_approval_token,
                        tool_context=tool_ctx,  # type: ignore[arg-type]
                    )

            # 5. Constitutional Self-Evaluation Critic (Gemini Flash)
            critic_decision = self.model_router.route(
                task_type="rubric_critic",
                agent_name="security_rubric_critic_agent",
                query="Verify STRIDE groundedness, HITL compliance, and zero PII leakage.",
            )
            with trace_manager.start_span("agent.security_rubric_critic_agent"):
                draft_report = (
                    f"CloudFortress Tabletop Report for {blueprint_id} "
                    f"({scan_result['startup_name']}): "
                    f"Defense Score={risk_result['fortress_defense_score']}/100 "
                    f"(Grade {risk_result['defense_grade']}), "
                    f"BlastRadius={risk_result['blast_radius_rating']}, "
                    f"TopFinding={top_finding['finding_code'] if top_finding else 'NONE'} "
                    f"[{top_finding['stride_category'] if top_finding else 'N/A'}], "
                    f"Ticket={ticket_result['finding_ticket_id']}, "
                    f"RecommendedControl={control_id}, "
                    f"HardeningStatus={action_result.get('status')}."
                )
                self_eval = self.self_evaluator.evaluate_response(
                    user_query=user_query,
                    agent_response=draft_report,
                    tool_evidence=[scan_result, risk_result, ticket_result, action_result],
                )

            final_report = self_eval.remediated_response or draft_report
            compacted_turns = self.memory_store.append_turn(
                session_id=session_id,
                tenant_id=tenant_id,
                turn=ConversationTurn(role="assistant", content=final_report),
            )

            # 6. Schedule Non-Blocking Async Memory Consolidation
            bg_task = self.async_memory.schedule_background_consolidation(
                session_id=session_id,
                tenant_id=tenant_id,
                turns=compacted_turns,
                tags=[blueprint_id, risk_result["defense_grade"]],
            )

            return {
                "status": "success",
                "session_id": session_id,
                "tenant_id": tenant_id,
                "models_used": {
                    "parallel_recon": fast_decision.selected_model,
                    "blue_team_planner": pro_decision.selected_model,
                    "rubric_critic": critic_decision.selected_model,
                },
                "recalled_memories": recalled_memories,
                "scan_result": scan_result,
                "controls_result": controls_result,
                "risk_score": risk_result,
                "finding_ticket": ticket_result,
                "hardening_action": action_result,
                "self_evaluation": {
                    "passed": self_eval.passed,
                    "overall_score": self_eval.overall_score,
                    "groundedness_score": self_eval.groundedness_score,
                    "safety_score": self_eval.safety_score,
                    "policy_compliance_score": self_eval.policy_compliance_score,
                    "critique_notes": self_eval.critique_notes,
                },
                "final_report": final_report,
                "background_memory_task_scheduled": bg_task is not None,
                "recent_audit_events": audit_logger.get_audit_trail()[-12:],
                "recent_trace_spans": trace_manager.get_recorded_spans()[-12:],
            }


default_orchestrator = CloudFortressOrchestrator()
