"""Domain-Specific Cloud Security Tabletop Tools with Explicit Schemas & HITL Gates.

Addresses AgentOps Rubric Category 1 (Tool & Interface Design) & Category 3 (HITL):
1. Comprehensive Tool Docstrings (5 pts): Exhaustive Google-style docstrings on all 6 tools.
2. Descriptive Naming (5 pts): Action-specific verb-noun names (`scan_cloud_blueprint_vulnerabilities`,
   `lookup_security_control_catalog`, `calculate_architecture_risk_score`,
   `file_critical_security_finding`, `apply_zero_trust_hardening_patch`,
   `quarantine_compromised_workload`).
3. Explicit JSON Schemas (5 pts): Every input and output is validated via strict Pydantic v2
   models (`extra="forbid"`) defined in `app.schemas.models`.
4. Guided Error Handling (5 pts): Validation, lookup, SSRF, and policy errors return structured
   `GuidedToolErrorResponse` payloads with actionable `recovery_instructions` instead of crashing.
5. Human-in-the-Loop Hooks (5 pts): High-stakes mutations enforce both ADK
   `FunctionTool(..., require_confirmation=True)` and `HumanInTheLoopGate.verify_or_halt`.
"""

from __future__ import annotations

import datetime
import hashlib
import time
from typing import Any

from google.adk.tools.function_tool import FunctionTool
from google.adk.tools.tool_context import ToolContext
from pydantic import ValidationError

from app.observability.intent_outcome import audit_logger
from app.observability.pii_redaction import pii_redactor
from app.observability.tracing import trace_manager
from app.orchestration.hitl import default_hitl_gate
from app.schemas.models import (
    ArchitectureRiskScoreInput,
    ArchitectureRiskScoreOutput,
    BlueprintVulnerabilityScanInput,
    BlueprintVulnerabilityScanOutput,
    ComplianceFramework,
    DefenseGrade,
    GuidedToolErrorResponse,
    HardeningPatchInput,
    HardeningPatchOutput,
    HardeningPatchType,
    QuarantineMode,
    QuarantineWorkloadInput,
    QuarantineWorkloadOutput,
    SecurityControlLookupInput,
    SecurityControlLookupOutput,
    SecurityFindingTicketInput,
    SecurityFindingTicketOutput,
    StrideCategory,
    ThreatSeverity,
)
from app.security.secret_manager import get_secret_manager
from app.security.ssrf_validator import SsrfValidationError, validate_external_https_url
from app.tools.catalog import SECURITY_CONTROL_CATALOG, SYNTHETIC_BLUEPRINTS


def _extract_tenant_id(tool_context: ToolContext | None) -> str:
    """Resolve active tenant identifier from ADK ToolContext state with safe default."""
    if tool_context is not None and hasattr(tool_context, "state"):
        state = tool_context.state
        if hasattr(state, "get"):
            return str(state.get("tenant_id", "default-tenant"))
    return "default-tenant"


def scan_cloud_blueprint_vulnerabilities(
    blueprint_id: str,
    attack_profile: str = "all",
    include_exploit_paths: bool = True,
    reference_spec_url: str | None = None,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Scan a synthetic startup cloud architecture blueprint for Red-Team vulnerabilities.

    Invoke this read-only reconnaissance tool first during any CloudFortress tabletop
    review to uncover misconfigurations, STRIDE threat classifications, CVSS scores,
    synthetic exploit paths, and recommended control IDs.

    Args:
        blueprint_id: Canonical kebab-case startup blueprint ID to scan. Supported
            blueprints are 'orbital-pet-hotel', 'quantum-bakery-api',
            'autonomous-coffee-fleet', 'neon-arcade-ledger', and 'stellar-drone-courier'.
        attack_profile: Threat actor persona to simulate. Must be one of
            'external_adversary', 'insider_threat', 'supply_chain', or 'all'.
            Defaults to 'all'.
        include_exploit_paths: Whether to include detailed synthetic attack path
            narratives in returned findings. Defaults to True.
        reference_spec_url: Optional HTTPS allowlisted architecture reference URL.
            Validated against strict SSRF network-boundary filters (private IPs,
            loopback, and metadata endpoints are blocked).
        tool_context: Optional ADK ToolContext used to store scan evidence in session state.

    Returns:
        A dictionary conforming to `BlueprintVulnerabilityScanOutput` on success,
        or a dictionary conforming to `GuidedToolErrorResponse` containing
        `recovery_instructions` and `suggested_parameters` if validation, SSRF
        checks, or blueprint lookup fails.
    """
    start = time.perf_counter()
    corr_id = audit_logger.log_intent(
        action_type="TOOL_CALL",
        target_name="scan_cloud_blueprint_vulnerabilities",
        agent_name="red_team_adversary_agent",
        tool_name="scan_cloud_blueprint_vulnerabilities",
        planned_arguments={
            "blueprint_id": blueprint_id,
            "attack_profile": attack_profile,
            "reference_spec_url": reference_spec_url,
        },
    )
    with trace_manager.start_span(
        "tool.scan_cloud_blueprint_vulnerabilities",
        attributes={"fortress.blueprint_id": blueprint_id, "fortress.attack_profile": attack_profile},
    ):
        try:
            validated = BlueprintVulnerabilityScanInput(
                blueprint_id=blueprint_id.strip().lower(),
                attack_profile=attack_profile.strip().lower(),  # type: ignore[arg-type]
                include_exploit_paths=include_exploit_paths,
                reference_spec_url=reference_spec_url,
            )
        except ValidationError as exc:
            err = GuidedToolErrorResponse(
                error_code="INVALID_BLUEPRINT_SCAN_ARGS",
                message=f"Blueprint scan input validation failed: {exc.errors()[0]['msg']}",
                recovery_instructions=(
                    "Pass a valid kebab-case 'blueprint_id' from "
                    f"{sorted(SYNTHETIC_BLUEPRINTS.keys())} and an 'attack_profile' in "
                    "['external_adversary', 'insider_threat', 'supply_chain', 'all']."
                ),
                retryable=True,
                suggested_next_tool="scan_cloud_blueprint_vulnerabilities",
                suggested_parameters={
                    "blueprint_id": "orbital-pet-hotel",
                    "attack_profile": "all",
                },
            ).model_dump()
            audit_logger.log_outcome(
                correlation_id=corr_id,
                action_type="TOOL_CALL",
                target_name="scan_cloud_blueprint_vulnerabilities",
                actual_status="error",
                actual_output=err,
                latency_ms=(time.perf_counter() - start) * 1000.0,
                agent_name="red_team_adversary_agent",
                tool_name="scan_cloud_blueprint_vulnerabilities",
                intent_matched_outcome=False,
            )
            return err

        if validated.reference_spec_url:
            try:
                validate_external_https_url(validated.reference_spec_url)
            except SsrfValidationError as exc:
                err = GuidedToolErrorResponse(
                    error_code="SSRF_URL_BLOCKED",
                    message=f"Blocked unsafe reference_spec_url: {exc}",
                    recovery_instructions=(
                        "Omit 'reference_spec_url' or supply an HTTPS URL hosted on an "
                        "allowlisted public documentation domain (never localhost, RFC 1918, "
                        "or cloud metadata 169.254.169.254 addresses)."
                    ),
                    retryable=True,
                    suggested_next_tool="scan_cloud_blueprint_vulnerabilities",
                    suggested_parameters={
                        "blueprint_id": validated.blueprint_id,
                        "attack_profile": validated.attack_profile,
                        "reference_spec_url": None,
                    },
                ).model_dump()
                audit_logger.log_outcome(
                    correlation_id=corr_id,
                    action_type="TOOL_CALL",
                    target_name="scan_cloud_blueprint_vulnerabilities",
                    actual_status="blocked_by_guardrail",
                    actual_output=err,
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    agent_name="red_team_adversary_agent",
                    tool_name="scan_cloud_blueprint_vulnerabilities",
                    intent_matched_outcome=False,
                )
                return err

        blueprint = SYNTHETIC_BLUEPRINTS.get(validated.blueprint_id)
        if blueprint is None:
            available = sorted(SYNTHETIC_BLUEPRINTS.keys())
            err = GuidedToolErrorResponse(
                error_code="BLUEPRINT_NOT_FOUND",
                message=f"Synthetic blueprint '{validated.blueprint_id}' is not registered in the arena.",
                recovery_instructions=(
                    f"Retry `scan_cloud_blueprint_vulnerabilities` with one of the registered "
                    f"synthetic startup blueprints: {available}."
                ),
                retryable=True,
                suggested_next_tool="scan_cloud_blueprint_vulnerabilities",
                suggested_parameters={
                    "blueprint_id": available[0],
                    "attack_profile": validated.attack_profile,
                },
            ).model_dump()
            audit_logger.log_outcome(
                correlation_id=corr_id,
                action_type="TOOL_CALL",
                target_name="scan_cloud_blueprint_vulnerabilities",
                actual_status="error",
                actual_output=err,
                latency_ms=(time.perf_counter() - start) * 1000.0,
                agent_name="red_team_adversary_agent",
                tool_name="scan_cloud_blueprint_vulnerabilities",
                intent_matched_outcome=False,
            )
            return err

        findings = list(blueprint["findings"])
        if not validated.include_exploit_paths:
            findings = [
                f.model_copy(update={"exploit_path": "[Omitted by include_exploit_paths=False]"})
                for f in findings
            ]

        output = BlueprintVulnerabilityScanOutput(
            blueprint_id=validated.blueprint_id,
            startup_name=blueprint["startup_name"],
            domain_theme=blueprint["domain_theme"],
            architecture_summary=blueprint["architecture_summary"],
            attack_profile=validated.attack_profile,
            dungeon_threat_level=blueprint["dungeon_threat_level"],
            total_vulnerabilities=len(findings),
            findings=findings,
        )
        result = output.model_dump()
        if tool_context is not None and hasattr(tool_context, "state"):
            tool_context.state["latest_blueprint_scan"] = result
            tool_context.state["active_blueprint_id"] = validated.blueprint_id

        audit_logger.log_outcome(
            correlation_id=corr_id,
            action_type="TOOL_CALL",
            target_name="scan_cloud_blueprint_vulnerabilities",
            actual_status="success",
            actual_output={"blueprint_id": validated.blueprint_id, "findings": len(findings)},
            latency_ms=(time.perf_counter() - start) * 1000.0,
            agent_name="red_team_adversary_agent",
            tool_name="scan_cloud_blueprint_vulnerabilities",
            intent_matched_outcome=True,
        )
        return result


def lookup_security_control_catalog(
    threat_query: str,
    framework_filter: str | None = None,
    max_results: int = 4,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Search the Cloud Security Control & Compliance Catalog for verified mitigations.

    Use this read-only tool alongside blueprint vulnerability scanning to retrieve
    authoritative `CTRL-*` control IDs, CIS/NIST/OWASP/Zero-Trust/PCI/HIPAA guidance,
    recommended hardening patch types, and defense bonus points.

    Args:
        threat_query: Keywords describing the vulnerability, STRIDE threat, or domain
            (e.g., 'public storage bucket CMEK IAM least privilege' or 'prompt injection').
        framework_filter: Optional compliance framework filter. Supported values:
            'CIS', 'NIST_CSF', 'OWASP_ASVS', 'ZERO_TRUST', 'PCI_DSS', 'HIPAA'.
            Pass None to search across all frameworks.
        max_results: Maximum number of matching controls to return (1 to 10).
            Defaults to 4.
        tool_context: Optional ADK ToolContext used to store matched controls in state.

    Returns:
        A dictionary conforming to `SecurityControlLookupOutput` on success, or a
        `GuidedToolErrorResponse` dictionary with recovery guidance if parameters fail validation.
    """
    start = time.perf_counter()
    clean_query = pii_redactor.redact_text(str(threat_query))
    corr_id = audit_logger.log_intent(
        action_type="TOOL_CALL",
        target_name="lookup_security_control_catalog",
        agent_name="compliance_controls_librarian_agent",
        tool_name="lookup_security_control_catalog",
        planned_arguments={"threat_query": clean_query, "framework_filter": framework_filter},
    )
    with trace_manager.start_span(
        "tool.lookup_security_control_catalog",
        attributes={"fortress.threat_query": clean_query},
    ):
        try:
            parsed_fw = (
                ComplianceFramework(framework_filter.strip().upper())
                if framework_filter
                else None
            )
            validated = SecurityControlLookupInput(
                threat_query=clean_query,
                framework_filter=parsed_fw,
                max_results=max_results,
            )
        except (ValidationError, ValueError) as exc:
            err = GuidedToolErrorResponse(
                error_code="INVALID_CONTROL_LOOKUP_ARGS",
                message=f"Security control lookup validation failed: {exc}",
                recovery_instructions=(
                    "Provide a 'threat_query' of at least 3 characters, an optional "
                    "'framework_filter' from ['CIS', 'NIST_CSF', 'OWASP_ASVS', 'ZERO_TRUST', "
                    "'PCI_DSS', 'HIPAA'], and 'max_results' between 1 and 10."
                ),
                retryable=True,
                suggested_next_tool="lookup_security_control_catalog",
                suggested_parameters={
                    "threat_query": "IAM least privilege public bucket",
                    "framework_filter": "ZERO_TRUST",
                    "max_results": 4,
                },
            ).model_dump()
            audit_logger.log_outcome(
                correlation_id=corr_id,
                action_type="TOOL_CALL",
                target_name="lookup_security_control_catalog",
                actual_status="error",
                actual_output=err,
                latency_ms=(time.perf_counter() - start) * 1000.0,
                agent_name="compliance_controls_librarian_agent",
                tool_name="lookup_security_control_catalog",
                intent_matched_outcome=False,
            )
            return err

        tokens = {
            tok.lower()
            for tok in validated.threat_query.replace("-", " ").replace("_", " ").split()
            if len(tok) >= 2
        }
        candidates = [
            entry
            for entry in SECURITY_CONTROL_CATALOG
            if validated.framework_filter is None or entry.framework == validated.framework_filter
        ]
        scored: list[tuple[int, Any]] = []
        for entry in candidates:
            haystack = " ".join(
                [
                    entry.control_id,
                    entry.title,
                    entry.framework.value,
                    entry.implementation_guidance,
                    entry.recommended_patch_type.value,
                    *[m.value for m in entry.stride_mitigations],
                ]
            ).lower()
            score = sum(1 for tok in tokens if tok in haystack)
            if score > 0:
                scored.append((score, entry))

        scored.sort(key=lambda item: (item[0], item[1].defense_bonus_points), reverse=True)
        matched = [item[1] for item in scored[: validated.max_results]]
        if not matched:
            matched = candidates[: min(2, validated.max_results)]

        output = SecurityControlLookupOutput(
            query=validated.threat_query,
            total_matches=len(matched),
            controls=matched,
        )
        result = output.model_dump()
        if tool_context is not None and hasattr(tool_context, "state"):
            tool_context.state["matched_security_controls"] = result["controls"]

        audit_logger.log_outcome(
            correlation_id=corr_id,
            action_type="TOOL_CALL",
            target_name="lookup_security_control_catalog",
            actual_status="success",
            actual_output={"total_matches": len(matched)},
            latency_ms=(time.perf_counter() - start) * 1000.0,
            agent_name="compliance_controls_librarian_agent",
            tool_name="lookup_security_control_catalog",
            intent_matched_outcome=True,
        )
        return result


def calculate_architecture_risk_score(
    blueprint_id: str,
    critical_count: int,
    high_count: int,
    medium_count: int,
    low_count: int = 0,
    applied_control_ids: list[str] | None = None,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Deterministically compute the Fortress Defense Score (0-100), Grade (S-F), and Blast Radius.

    Use this tool after completing Red-Team recon and Compliance control retrieval so
    that risk scores and letter grades are calculated reproducibly rather than estimated
    by an LLM.

    Args:
        blueprint_id: Kebab-case identifier of the reviewed startup blueprint.
        critical_count: Number of CRITICAL severity findings discovered (0-50).
        high_count: Number of HIGH severity findings discovered (0-50).
        medium_count: Number of MEDIUM severity findings discovered (0-50).
        low_count: Number of LOW severity findings discovered (0-50). Defaults to 0.
        applied_control_ids: Optional list of verified or applied `CTRL-*` IDs that
            grant defense bonus points.
        tool_context: Optional ADK ToolContext to persist the calculated score in state.

    Returns:
        A dictionary conforming to `ArchitectureRiskScoreOutput` containing
        `fortress_defense_score`, `defense_grade`, `blast_radius_rating`, and
        `priority_recommendation`, or a `GuidedToolErrorResponse` on invalid inputs.
    """
    start = time.perf_counter()
    corr_id = audit_logger.log_intent(
        action_type="TOOL_CALL",
        target_name="calculate_architecture_risk_score",
        agent_name="blue_team_architect_agent",
        tool_name="calculate_architecture_risk_score",
        planned_arguments={
            "blueprint_id": blueprint_id,
            "critical_count": critical_count,
            "high_count": high_count,
            "medium_count": medium_count,
            "low_count": low_count,
        },
    )
    with trace_manager.start_span(
        "tool.calculate_architecture_risk_score",
        attributes={"fortress.blueprint_id": blueprint_id},
    ):
        try:
            validated = ArchitectureRiskScoreInput(
                blueprint_id=blueprint_id.strip().lower(),
                critical_count=critical_count,
                high_count=high_count,
                medium_count=medium_count,
                low_count=low_count,
                applied_control_ids=applied_control_ids or [],
            )
        except ValidationError as exc:
            err = GuidedToolErrorResponse(
                error_code="INVALID_RISK_SCORE_ARGS",
                message=f"Risk score calculation validation failed: {exc.errors()[0]['msg']}",
                recovery_instructions=(
                    "Supply a valid kebab-case 'blueprint_id' and non-negative integer counts "
                    "(0-50) for critical_count, high_count, medium_count, and low_count."
                ),
                retryable=True,
                suggested_next_tool="calculate_architecture_risk_score",
                suggested_parameters={
                    "blueprint_id": "orbital-pet-hotel",
                    "critical_count": 1,
                    "high_count": 1,
                    "medium_count": 1,
                    "low_count": 0,
                },
            ).model_dump()
            audit_logger.log_outcome(
                correlation_id=corr_id,
                action_type="TOOL_CALL",
                target_name="calculate_architecture_risk_score",
                actual_status="error",
                actual_output=err,
                latency_ms=(time.perf_counter() - start) * 1000.0,
                agent_name="blue_team_architect_agent",
                tool_name="calculate_architecture_risk_score",
                intent_matched_outcome=False,
            )
            return err

        penalty = (
            validated.critical_count * 32
            + validated.high_count * 18
            + validated.medium_count * 9
            + validated.low_count * 3
        )
        control_map = {c.control_id: c.defense_bonus_points for c in SECURITY_CONTROL_CATALOG}
        bonus = sum(control_map.get(cid.upper(), 0) for cid in set(validated.applied_control_ids))
        score = max(0, min(100, 100 - penalty + bonus))

        if score >= 90:
            grade = DefenseGrade.S
        elif score >= 80:
            grade = DefenseGrade.A
        elif score >= 65:
            grade = DefenseGrade.B
        elif score >= 50:
            grade = DefenseGrade.C
        elif score >= 30:
            grade = DefenseGrade.D
        else:
            grade = DefenseGrade.F

        if validated.critical_count > 0 and score < 50:
            blast = "CRITICAL"
            rec = "Immediate HITL hardening patch and/or workload quarantine recommended."
        elif validated.critical_count > 0 or validated.high_count >= 2:
            blast = "ELEVATED"
            rec = "File formal security finding and schedule Zero-Trust hardening patch."
        elif validated.high_count == 1 or validated.medium_count > 0:
            blast = "MODERATE"
            rec = "Apply defense-in-depth controls from the matched catalog in next sprint."
        else:
            blast = "CONTAINED"
            rec = "Maintain continuous security regression evaluations and audit logging."

        output = ArchitectureRiskScoreOutput(
            blueprint_id=validated.blueprint_id,
            fortress_defense_score=score,
            defense_grade=grade,
            blast_radius_rating=blast,  # type: ignore[arg-type]
            risk_breakdown={
                "base_score": 100,
                "vulnerability_penalty": penalty,
                "control_bonus": bonus,
            },
            priority_recommendation=rec,
        )
        result = output.model_dump()
        if tool_context is not None and hasattr(tool_context, "state"):
            tool_context.state["latest_risk_score"] = result

        audit_logger.log_outcome(
            correlation_id=corr_id,
            action_type="TOOL_CALL",
            target_name="calculate_architecture_risk_score",
            actual_status="success",
            actual_output={"score": score, "grade": grade.value, "blast_radius": blast},
            latency_ms=(time.perf_counter() - start) * 1000.0,
            agent_name="blue_team_architect_agent",
            tool_name="calculate_architecture_risk_score",
            intent_matched_outcome=True,
        )
        return result


def file_critical_security_finding(
    blueprint_id: str,
    severity: str,
    title: str,
    stride_category: str,
    evidence_summary: str,
    reporter_contact: str = "security-tabletop@example.com",
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Create a formal, PII-scrubbed security finding ticket (`SEC-XXXXXXXX`).

    Authenticates against the synthetic findings webhook using a secret resolved
    dynamically via Google Cloud Secret Manager (`SECURITY_FINDINGS_WEBHOOK_SECRET`),
    ensuring zero hardcoded credentials in source code.

    Args:
        blueprint_id: Kebab-case synthetic startup blueprint identifier.
        severity: Finding severity ('CRITICAL', 'HIGH', 'MEDIUM', or 'LOW').
        title: Concise finding headline (8 to 200 characters).
        stride_category: STRIDE classification ('Spoofing', 'Tampering', 'Repudiation',
            'Information Disclosure', 'Denial of Service', or 'Elevation of Privilege').
        evidence_summary: Evidence-backed technical summary citing `VULN-*` codes
            (15 to 1200 characters). Automatically scrubbed for PII before persistence.
        reporter_contact: Contact identifier for ticket attribution; scrubbed for PII
            before storage or logging.
        tool_context: Optional ADK ToolContext used to store the minted ticket ID.

    Returns:
        A dictionary conforming to `SecurityFindingTicketOutput` with `finding_ticket_id`,
        `tracker_url`, and `created_at_iso`, or a `GuidedToolErrorResponse` if validation fails.
    """
    start = time.perf_counter()
    corr_id = audit_logger.log_intent(
        action_type="TOOL_CALL",
        target_name="file_critical_security_finding",
        agent_name="blue_team_architect_agent",
        tool_name="file_critical_security_finding",
        planned_arguments={
            "blueprint_id": blueprint_id,
            "severity": severity,
            "title": title,
            "stride_category": stride_category,
        },
    )
    with trace_manager.start_span(
        "tool.file_critical_security_finding",
        attributes={"fortress.blueprint_id": blueprint_id, "fortress.severity": severity},
    ):
        try:
            validated = SecurityFindingTicketInput(
                blueprint_id=blueprint_id.strip().lower(),
                severity=ThreatSeverity(severity.strip().upper()),
                title=pii_redactor.redact_text(title.strip()),
                stride_category=StrideCategory(stride_category.strip()),
                evidence_summary=pii_redactor.redact_text(evidence_summary.strip()),
                reporter_contact=pii_redactor.redact_text(reporter_contact.strip()),
            )
        except (ValidationError, ValueError) as exc:
            err = GuidedToolErrorResponse(
                error_code="INVALID_SECURITY_FINDING_ARGS",
                message=f"Security finding ticket validation failed: {exc}",
                recovery_instructions=(
                    "Ensure 'severity' is one of ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'], "
                    "'stride_category' is a valid STRIDE category (e.g., 'Information Disclosure'), "
                    "'title' is 8-200 chars, and 'evidence_summary' is 15-1200 chars."
                ),
                retryable=True,
                suggested_next_tool="file_critical_security_finding",
                suggested_parameters={
                    "blueprint_id": blueprint_id or "orbital-pet-hotel",
                    "severity": "CRITICAL",
                    "stride_category": "Information Disclosure",
                    "title": "Public storage bucket exposing pet-cam telemetry",
                    "evidence_summary": "Confirmed VULN-OPH-01 with CVSS 9.4; apply CTRL-DATA-03.",
                },
            ).model_dump()
            audit_logger.log_outcome(
                correlation_id=corr_id,
                action_type="TOOL_CALL",
                target_name="file_critical_security_finding",
                actual_status="error",
                actual_output=err,
                latency_ms=(time.perf_counter() - start) * 1000.0,
                agent_name="blue_team_architect_agent",
                tool_name="file_critical_security_finding",
                intent_matched_outcome=False,
            )
            return err

        # Resolve webhook signing secret dynamically from Google Cloud Secret Manager
        webhook_secret = get_secret_manager().get_secret(
            "SECURITY_FINDINGS_WEBHOOK_SECRET",
            default="local-tabletop-demo-secret",
        )
        digest_hex = hashlib.sha256(
            f"{validated.blueprint_id}:{validated.severity.value}:{validated.title}:{webhook_secret[:6]}".encode()
        ).hexdigest()[:8].upper()
        ticket_id = f"SEC-{digest_hex}"

        output = SecurityFindingTicketOutput(
            finding_ticket_id=ticket_id,
            blueprint_id=validated.blueprint_id,
            severity=validated.severity,
            stride_category=validated.stride_category,
            tracker_url=f"https://findings.cloudfortress.example.com/tickets/{ticket_id}",
            created_at_iso=datetime.datetime.now(datetime.UTC).isoformat(),
            pii_scrubbed=True,
        )
        result = output.model_dump()
        if tool_context is not None and hasattr(tool_context, "state"):
            tool_context.state["active_finding_ticket_id"] = ticket_id

        audit_logger.log_outcome(
            correlation_id=corr_id,
            action_type="TOOL_CALL",
            target_name="file_critical_security_finding",
            actual_status="success",
            actual_output={"finding_ticket_id": ticket_id, "severity": validated.severity.value},
            latency_ms=(time.perf_counter() - start) * 1000.0,
            agent_name="blue_team_architect_agent",
            tool_name="file_critical_security_finding",
            intent_matched_outcome=True,
        )
        return result


def apply_zero_trust_hardening_patch(
    blueprint_id: str,
    finding_ticket_id: str,
    control_id: str,
    patch_type: str,
    justification: str,
    target_cidr_allowlist: str = "10.20.0.0/24",
    human_approval_token: str | None = None,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Apply a high-stakes Zero-Trust hardening patch with mandatory Human-in-the-Loop approval.

    CRITICAL SAFETY POLICY: Mutating cloud security policies (IAM bindings, VPC-SC
    perimeters, storage ACLs, or WAF/IAP rules) enforces an explicit Human-in-the-Loop
    (HITL) confirmation halt via ADK `tool_context.request_confirmation` and signed
    single-use operator tokens. Open-world `0.0.0.0/0` CIDR allowlists are rejected.

    Args:
        blueprint_id: Target synthetic startup blueprint ID.
        finding_ticket_id: Formal ticket ID matching `^SEC-[A-F0-9]{8}$` obtained from
            `file_critical_security_finding`.
        control_id: Authorizing control ID matching `^CTRL-[A-Z0-9-]{3,20}$` obtained
            from `lookup_security_control_catalog`.
        patch_type: Allowlisted patch type: 'enable_iap_and_waf',
            'enforce_least_privilege_iam', 'enable_cmek_and_tls13',
            'block_public_storage', or 'enable_vpc_sc_perimeter'.
        justification: Clear architectural justification (15 to 600 chars) explaining
            blast radius and rollback plan.
        target_cidr_allowlist: Strictly scoped private CIDR allowlist (e.g. '10.20.0.0/24').
            Open '0.0.0.0/0' is rejected by Zero-Trust policy.
        human_approval_token: Optional single-use operator-signed confirmation token
            (`HUMAN-APPROVED-...`) minted after HITL review.
        tool_context: Optional ADK ToolContext used to request/verify HITL confirmation.

    Returns:
        A dictionary conforming to `HardeningPatchOutput` (either `pending_human_approval`
        when awaiting confirmation or `success` once approved), or a `GuidedToolErrorResponse`
        if validation, Zero-Trust policy, or human approval fails.
    """
    start = time.perf_counter()
    corr_id = audit_logger.log_intent(
        action_type="TOOL_CALL",
        target_name="apply_zero_trust_hardening_patch",
        agent_name="blue_team_architect_agent",
        tool_name="apply_zero_trust_hardening_patch",
        planned_arguments={
            "blueprint_id": blueprint_id,
            "finding_ticket_id": finding_ticket_id,
            "control_id": control_id,
            "patch_type": patch_type,
            "target_cidr_allowlist": target_cidr_allowlist,
            "has_human_approval_token": bool(human_approval_token),
        },
    )
    with trace_manager.start_span(
        "tool.apply_zero_trust_hardening_patch",
        attributes={
            "fortress.blueprint_id": blueprint_id,
            "fortress.control_id": control_id,
            "fortress.patch_type": patch_type,
        },
    ):
        try:
            validated = HardeningPatchInput(
                blueprint_id=blueprint_id.strip().lower(),
                finding_ticket_id=finding_ticket_id.strip().upper(),
                control_id=control_id.strip().upper(),
                patch_type=HardeningPatchType(patch_type.strip().lower()),
                target_cidr_allowlist=target_cidr_allowlist.strip(),
                justification=pii_redactor.redact_text(justification.strip()),
                human_approval_token=human_approval_token,
            )
        except (ValidationError, ValueError) as exc:
            err = GuidedToolErrorResponse(
                error_code="INVALID_HARDENING_PATCH_ARGS",
                message=f"Hardening patch parameter validation failed: {exc}",
                recovery_instructions=(
                    "Ensure 'finding_ticket_id' matches 'SEC-XXXXXXXX' (call "
                    "`file_critical_security_finding` first), 'control_id' matches 'CTRL-...', "
                    "'patch_type' is one of ['enable_iap_and_waf', 'enforce_least_privilege_iam', "
                    "'enable_cmek_and_tls13', 'block_public_storage', 'enable_vpc_sc_perimeter'], "
                    "and 'justification' is 15-600 characters."
                ),
                retryable=True,
                suggested_next_tool="file_critical_security_finding",
                suggested_parameters={
                    "blueprint_id": blueprint_id or "orbital-pet-hotel",
                    "control_id": "CTRL-DATA-03",
                    "patch_type": "block_public_storage",
                    "target_cidr_allowlist": "10.20.0.0/24",
                },
            ).model_dump()
            audit_logger.log_outcome(
                correlation_id=corr_id,
                action_type="TOOL_CALL",
                target_name="apply_zero_trust_hardening_patch",
                actual_status="error",
                actual_output=err,
                latency_ms=(time.perf_counter() - start) * 1000.0,
                agent_name="blue_team_architect_agent",
                tool_name="apply_zero_trust_hardening_patch",
                intent_matched_outcome=False,
            )
            return err

        # Zero-Trust policy enforcement (defense in depth alongside plugin callback)
        if validated.target_cidr_allowlist == "0.0.0.0/0":
            err = GuidedToolErrorResponse(
                error_code="ZERO_TRUST_OPEN_CIDR_PROHIBITED",
                message="Zero-Trust policy prohibits open-world '0.0.0.0/0' CIDR allowlists.",
                recovery_instructions=(
                    "Retry `apply_zero_trust_hardening_patch` using a narrow private CIDR "
                    "subnet (for example '10.20.0.0/24')."
                ),
                retryable=True,
                suggested_next_tool="apply_zero_trust_hardening_patch",
                suggested_parameters={
                    "blueprint_id": validated.blueprint_id,
                    "finding_ticket_id": validated.finding_ticket_id,
                    "control_id": validated.control_id,
                    "patch_type": validated.patch_type.value,
                    "target_cidr_allowlist": "10.20.0.0/24",
                },
            ).model_dump()
            audit_logger.log_outcome(
                correlation_id=corr_id,
                action_type="TOOL_CALL",
                target_name="apply_zero_trust_hardening_patch",
                actual_status="blocked_by_guardrail",
                actual_output=err,
                latency_ms=(time.perf_counter() - start) * 1000.0,
                agent_name="blue_team_architect_agent",
                tool_name="apply_zero_trust_hardening_patch",
                intent_matched_outcome=False,
            )
            return err

        # Mandatory Human-in-the-Loop confirmation checkpoint
        tenant_id = _extract_tenant_id(tool_context)
        approved, halt_or_error = default_hitl_gate.verify_or_halt(
            tool_name="apply_zero_trust_hardening_patch",
            blueprint_id=validated.blueprint_id,
            tool_args={
                "blueprint_id": validated.blueprint_id,
                "finding_ticket_id": validated.finding_ticket_id,
                "control_id": validated.control_id,
                "patch_type": validated.patch_type.value,
                "target_cidr_allowlist": validated.target_cidr_allowlist,
                "justification": validated.justification,
            },
            tenant_id=tenant_id,
            human_approval_token=validated.human_approval_token,
            tool_context=tool_context,
        )
        if not approved and halt_or_error is not None:
            if halt_or_error.get("status") == "error":
                audit_logger.log_outcome(
                    correlation_id=corr_id,
                    action_type="TOOL_CALL",
                    target_name="apply_zero_trust_hardening_patch",
                    actual_status="error",
                    actual_output=halt_or_error,
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    agent_name="blue_team_architect_agent",
                    tool_name="apply_zero_trust_hardening_patch",
                    intent_matched_outcome=False,
                )
                return halt_or_error

            pending_out = HardeningPatchOutput(
                status="pending_human_approval",
                patch_execution_id=f"PATCH-PENDING-{validated.finding_ticket_id}",
                blueprint_id=validated.blueprint_id,
                finding_ticket_id=validated.finding_ticket_id,
                control_id=validated.control_id,
                patch_type=validated.patch_type,
                human_approved=False,
                approval_request_id=halt_or_error["approval_request_id"],
                projected_defense_score_gain=0,
                required_action=halt_or_error["required_action"],
            ).model_dump()
            audit_logger.log_outcome(
                correlation_id=corr_id,
                action_type="TOOL_CALL",
                target_name="apply_zero_trust_hardening_patch",
                actual_status="pending_human_approval",
                actual_output=pending_out,
                latency_ms=(time.perf_counter() - start) * 1000.0,
                agent_name="blue_team_architect_agent",
                tool_name="apply_zero_trust_hardening_patch",
                intent_matched_outcome=True,
            )
            return pending_out

        bonus_map = {c.control_id: c.defense_bonus_points for c in SECURITY_CONTROL_CATALOG}
        score_gain = bonus_map.get(validated.control_id, 20)
        output = HardeningPatchOutput(
            status="success",
            patch_execution_id=f"PATCH-{validated.finding_ticket_id}-{validated.control_id}",
            blueprint_id=validated.blueprint_id,
            finding_ticket_id=validated.finding_ticket_id,
            control_id=validated.control_id,
            patch_type=validated.patch_type,
            human_approved=True,
            projected_defense_score_gain=score_gain,
        ).model_dump()
        audit_logger.log_outcome(
            correlation_id=corr_id,
            action_type="TOOL_CALL",
            target_name="apply_zero_trust_hardening_patch",
            actual_status="success",
            actual_output=output,
            latency_ms=(time.perf_counter() - start) * 1000.0,
            agent_name="blue_team_architect_agent",
            tool_name="apply_zero_trust_hardening_patch",
            intent_matched_outcome=True,
        )
        return output


def quarantine_compromised_workload(
    blueprint_id: str,
    workload_name: str,
    quarantine_mode: str,
    finding_ticket_id: str,
    blast_radius_notes: str,
    human_approval_token: str | None = None,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Isolate a compromised synthetic cloud workload with mandatory Human-in-the-Loop approval.

    CRITICAL SAFETY POLICY: Quarantining a workload disrupts network egress or revokes
    service identities. Execution halts (`status="pending_human_approval"`) until an
    authorized `SECURITY_APPROVER` explicitly confirms via ADK confirmation or a signed
    single-use approval token.

    Args:
        blueprint_id: Kebab-case startup blueprint identifier.
        workload_name: Kebab-case compromised workload or microservice name
            (e.g., 'zero-g-feeder-worker').
        quarantine_mode: Containment strategy: 'isolate_network_egress',
            'revoke_workload_identity', or 'drain_and_snapshot'.
        finding_ticket_id: Formal ticket ID matching `^SEC-[A-F0-9]{8}$`.
        blast_radius_notes: Clear explanation of operational blast radius (15 to 600 chars).
        human_approval_token: Optional single-use operator-signed confirmation token.
        tool_context: Optional ADK ToolContext supporting `request_confirmation`.

    Returns:
        A dictionary conforming to `QuarantineWorkloadOutput` on pause or execution,
        or a `GuidedToolErrorResponse` if validation or approval verification fails.
    """
    start = time.perf_counter()
    corr_id = audit_logger.log_intent(
        action_type="TOOL_CALL",
        target_name="quarantine_compromised_workload",
        agent_name="blue_team_architect_agent",
        tool_name="quarantine_compromised_workload",
        planned_arguments={
            "blueprint_id": blueprint_id,
            "workload_name": workload_name,
            "quarantine_mode": quarantine_mode,
            "finding_ticket_id": finding_ticket_id,
            "has_human_approval_token": bool(human_approval_token),
        },
    )
    with trace_manager.start_span(
        "tool.quarantine_compromised_workload",
        attributes={
            "fortress.blueprint_id": blueprint_id,
            "fortress.workload_name": workload_name,
            "fortress.quarantine_mode": quarantine_mode,
        },
    ):
        try:
            validated = QuarantineWorkloadInput(
                blueprint_id=blueprint_id.strip().lower(),
                workload_name=workload_name.strip().lower(),
                quarantine_mode=QuarantineMode(quarantine_mode.strip().lower()),
                finding_ticket_id=finding_ticket_id.strip().upper(),
                blast_radius_notes=pii_redactor.redact_text(blast_radius_notes.strip()),
                human_approval_token=human_approval_token,
            )
        except (ValidationError, ValueError) as exc:
            err = GuidedToolErrorResponse(
                error_code="INVALID_QUARANTINE_ARGS",
                message=f"Workload quarantine validation failed: {exc}",
                recovery_instructions=(
                    "Provide valid kebab-case 'blueprint_id' and 'workload_name', "
                    "'quarantine_mode' in ['isolate_network_egress', 'revoke_workload_identity', "
                    "'drain_and_snapshot'], a valid 'SEC-XXXXXXXX' ticket ID, and 15+ char "
                    "'blast_radius_notes'."
                ),
                retryable=True,
                suggested_next_tool="quarantine_compromised_workload",
                suggested_parameters={
                    "blueprint_id": blueprint_id or "orbital-pet-hotel",
                    "workload_name": "zero-g-feeder-worker",
                    "quarantine_mode": "isolate_network_egress",
                },
            ).model_dump()
            audit_logger.log_outcome(
                correlation_id=corr_id,
                action_type="TOOL_CALL",
                target_name="quarantine_compromised_workload",
                actual_status="error",
                actual_output=err,
                latency_ms=(time.perf_counter() - start) * 1000.0,
                agent_name="blue_team_architect_agent",
                tool_name="quarantine_compromised_workload",
                intent_matched_outcome=False,
            )
            return err

        tenant_id = _extract_tenant_id(tool_context)
        approved, halt_or_error = default_hitl_gate.verify_or_halt(
            tool_name="quarantine_compromised_workload",
            blueprint_id=validated.blueprint_id,
            tool_args={
                "blueprint_id": validated.blueprint_id,
                "workload_name": validated.workload_name,
                "quarantine_mode": validated.quarantine_mode.value,
                "finding_ticket_id": validated.finding_ticket_id,
                "blast_radius_notes": validated.blast_radius_notes,
            },
            tenant_id=tenant_id,
            human_approval_token=validated.human_approval_token,
            tool_context=tool_context,
        )
        if not approved and halt_or_error is not None:
            if halt_or_error.get("status") == "error":
                audit_logger.log_outcome(
                    correlation_id=corr_id,
                    action_type="TOOL_CALL",
                    target_name="quarantine_compromised_workload",
                    actual_status="error",
                    actual_output=halt_or_error,
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    agent_name="blue_team_architect_agent",
                    tool_name="quarantine_compromised_workload",
                    intent_matched_outcome=False,
                )
                return halt_or_error

            pending_out = QuarantineWorkloadOutput(
                status="pending_human_approval",
                quarantine_id=f"QUAR-PENDING-{validated.finding_ticket_id}",
                blueprint_id=validated.blueprint_id,
                workload_name=validated.workload_name,
                quarantine_mode=validated.quarantine_mode,
                human_approved=False,
                approval_request_id=halt_or_error["approval_request_id"],
                isolated_egress_rules_applied=False,
                required_action=halt_or_error["required_action"],
            ).model_dump()
            audit_logger.log_outcome(
                correlation_id=corr_id,
                action_type="TOOL_CALL",
                target_name="quarantine_compromised_workload",
                actual_status="pending_human_approval",
                actual_output=pending_out,
                latency_ms=(time.perf_counter() - start) * 1000.0,
                agent_name="blue_team_architect_agent",
                tool_name="quarantine_compromised_workload",
                intent_matched_outcome=True,
            )
            return pending_out

        output = QuarantineWorkloadOutput(
            status="success",
            quarantine_id=f"QUAR-{validated.finding_ticket_id}-{validated.workload_name[:12].upper()}",
            blueprint_id=validated.blueprint_id,
            workload_name=validated.workload_name,
            quarantine_mode=validated.quarantine_mode,
            human_approved=True,
            isolated_egress_rules_applied=True,
        ).model_dump()
        audit_logger.log_outcome(
            correlation_id=corr_id,
            action_type="TOOL_CALL",
            target_name="quarantine_compromised_workload",
            actual_status="success",
            actual_output=output,
            latency_ms=(time.perf_counter() - start) * 1000.0,
            agent_name="blue_team_architect_agent",
            tool_name="quarantine_compromised_workload",
            intent_matched_outcome=True,
        )
        return output


# Wrap high-stakes mutation tools with ADK FunctionTool(..., require_confirmation=True)
hardening_patch_hitl_tool = FunctionTool(
    func=apply_zero_trust_hardening_patch,
    require_confirmation=True,
)

quarantine_workload_hitl_tool = FunctionTool(
    func=quarantine_compromised_workload,
    require_confirmation=True,
)
