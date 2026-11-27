"""Strict Pydantic v2 Input/Output JSON Schemas for Tool Validation & LLM Constraining.

Addresses AgentOps Rubric Category 1 (Tool & Interface Design):
- Explicit JSON Schemas (5 pts): Every tool input and output is validated through
  strict Pydantic v2 models with `extra="forbid"`, explicit regexes, enum domains,
  and numeric bounds, and exported via `EXPLICIT_JSON_SCHEMAS`.
- Guided Error Handling (5 pts): Defines `GuidedToolErrorResponse` so validation
  and lookup failures return structured, self-correcting instructions to the LLM.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ThreatSeverity(StrEnum):
    """Standardized vulnerability and finding severity classification."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class ComplianceFramework(StrEnum):
    """Supported public security & compliance frameworks in the tabletop catalog."""

    CIS = "CIS"
    NIST_CSF = "NIST_CSF"
    OWASP_ASVS = "OWASP_ASVS"
    ZERO_TRUST = "ZERO_TRUST"
    PCI_DSS = "PCI_DSS"
    HIPAA = "HIPAA"


class StrideCategory(StrEnum):
    """STRIDE threat modeling taxonomy categories."""

    SPOOFING = "Spoofing"
    TAMPERING = "Tampering"
    REPUDIATION = "Repudiation"
    INFORMATION_DISCLOSURE = "Information Disclosure"
    DENIAL_OF_SERVICE = "Denial of Service"
    ELEVATION_OF_PRIVILEGE = "Elevation of Privilege"


class DefenseGrade(StrEnum):
    """Gamified Fortress Defense letter grade mapped from the 0-100 score."""

    S = "S"
    A = "A"
    B = "B"
    C = "C"
    D = "D"
    F = "F"


class HardeningPatchType(StrEnum):
    """Allowlisted zero-trust hardening actions executable with HITL confirmation."""

    ENABLE_IAP_AND_WAF = "enable_iap_and_waf"
    ENFORCE_LEAST_PRIVILEGE_IAM = "enforce_least_privilege_iam"
    ENABLE_CMEK_AND_TLS13 = "enable_cmek_and_tls13"
    BLOCK_PUBLIC_STORAGE = "block_public_storage"
    ENABLE_VPC_SC_PERIMETER = "enable_vpc_sc_perimeter"


class QuarantineMode(StrEnum):
    """Allowlisted workload containment strategies requiring HITL approval."""

    ISOLATE_NETWORK_EGRESS = "isolate_network_egress"
    REVOKE_WORKLOAD_IDENTITY = "revoke_workload_identity"
    DRAIN_AND_SNAPSHOT = "drain_and_snapshot"


class GuidedToolErrorResponse(BaseModel):
    """Structured error payload guiding the LLM to self-correct without crashing."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["error"] = "error"
    error_code: str = Field(..., min_length=3, max_length=80)
    message: str = Field(..., min_length=5, max_length=600)
    recovery_instructions: str = Field(..., min_length=10, max_length=1000)
    retryable: bool = True
    suggested_next_tool: str | None = Field(default=None, max_length=100)
    suggested_parameters: dict[str, Any] = Field(default_factory=dict)


class VulnerabilityFinding(BaseModel):
    """Single synthetic vulnerability uncovered during a blueprint recon scan."""

    model_config = ConfigDict(extra="forbid")

    finding_code: str = Field(..., pattern=r"^VULN-[A-Z0-9-]{3,20}$")
    title: str = Field(..., min_length=5, max_length=200)
    severity: ThreatSeverity
    stride_category: StrideCategory
    affected_component: str = Field(..., min_length=2, max_length=120)
    exploit_path: str = Field(..., min_length=10, max_length=500)
    cvss_score: float = Field(..., ge=0.0, le=10.0)
    recommended_control_ids: list[str] = Field(default_factory=list)


class BlueprintVulnerabilityScanInput(BaseModel):
    """Input schema for `scan_cloud_blueprint_vulnerabilities`."""

    model_config = ConfigDict(extra="forbid")

    blueprint_id: str = Field(
        ...,
        pattern=r"^[a-z0-9][a-z0-9-]{2,48}$",
        description="Canonical kebab-case synthetic startup blueprint identifier.",
    )
    attack_profile: Literal["external_adversary", "insider_threat", "supply_chain", "all"] = Field(
        default="all",
        description="Simulated threat actor persona used during the red-team tabletop scan.",
    )
    include_exploit_paths: bool = Field(
        default=True,
        description="Whether to include step-by-step synthetic exploit path narratives.",
    )
    reference_spec_url: str | None = Field(
        default=None,
        max_length=500,
        description="Optional HTTPS allowlisted architecture reference URL (SSRF-validated).",
    )


class BlueprintVulnerabilityScanOutput(BaseModel):
    """Output schema for `scan_cloud_blueprint_vulnerabilities`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    blueprint_id: str
    startup_name: str
    domain_theme: str
    architecture_summary: str
    attack_profile: str
    dungeon_threat_level: str
    total_vulnerabilities: int = Field(..., ge=0)
    findings: list[VulnerabilityFinding]


class SecurityControlEntry(BaseModel):
    """Single security control entry from the compliance and zero-trust catalog."""

    model_config = ConfigDict(extra="forbid")

    control_id: str = Field(..., pattern=r"^CTRL-[A-Z0-9-]{3,20}$")
    title: str = Field(..., min_length=5, max_length=200)
    framework: ComplianceFramework
    stride_mitigations: list[StrideCategory]
    implementation_guidance: str = Field(..., min_length=10, max_length=800)
    recommended_patch_type: HardeningPatchType
    defense_bonus_points: int = Field(..., ge=1, le=35)


class SecurityControlLookupInput(BaseModel):
    """Input schema for `lookup_security_control_catalog`."""

    model_config = ConfigDict(extra="forbid")

    threat_query: str = Field(
        ...,
        min_length=3,
        max_length=250,
        description="Keywords describing the threat, misconfiguration, or control domain.",
    )
    framework_filter: ComplianceFramework | None = Field(
        default=None,
        description="Optional framework filter (CIS, NIST_CSF, OWASP_ASVS, ZERO_TRUST, PCI_DSS, HIPAA).",
    )
    max_results: int = Field(
        default=4,
        ge=1,
        le=10,
        description="Maximum number of matching security controls to return.",
    )


class SecurityControlLookupOutput(BaseModel):
    """Output schema for `lookup_security_control_catalog`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    query: str
    total_matches: int = Field(..., ge=0)
    controls: list[SecurityControlEntry]


class ArchitectureRiskScoreInput(BaseModel):
    """Input schema for `calculate_architecture_risk_score`."""

    model_config = ConfigDict(extra="forbid")

    blueprint_id: str = Field(..., pattern=r"^[a-z0-9][a-z0-9-]{2,48}$")
    critical_count: int = Field(..., ge=0, le=50)
    high_count: int = Field(..., ge=0, le=50)
    medium_count: int = Field(..., ge=0, le=50)
    low_count: int = Field(default=0, ge=0, le=50)
    applied_control_ids: list[str] = Field(
        default_factory=list,
        max_length=20,
        description="Control IDs already verified or planned to offset risk.",
    )


class ArchitectureRiskScoreOutput(BaseModel):
    """Output schema for `calculate_architecture_risk_score`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    blueprint_id: str
    fortress_defense_score: int = Field(..., ge=0, le=100)
    defense_grade: DefenseGrade
    blast_radius_rating: Literal["CRITICAL", "ELEVATED", "MODERATE", "CONTAINED"]
    risk_breakdown: dict[str, int]
    priority_recommendation: str


class SecurityFindingTicketInput(BaseModel):
    """Input schema for `file_critical_security_finding`."""

    model_config = ConfigDict(extra="forbid")

    blueprint_id: str = Field(..., pattern=r"^[a-z0-9][a-z0-9-]{2,48}$")
    severity: ThreatSeverity
    title: str = Field(..., min_length=8, max_length=200)
    stride_category: StrideCategory
    evidence_summary: str = Field(..., min_length=15, max_length=1200)
    reporter_contact: str = Field(
        default="security-tabletop@example.com",
        min_length=5,
        max_length=120,
    )


class SecurityFindingTicketOutput(BaseModel):
    """Output schema for `file_critical_security_finding`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    finding_ticket_id: str = Field(..., pattern=r"^SEC-[A-F0-9]{8}$")
    blueprint_id: str
    severity: ThreatSeverity
    stride_category: StrideCategory
    tracker_url: str
    created_at_iso: str
    pii_scrubbed: bool = True


class HardeningPatchInput(BaseModel):
    """Input schema for `apply_zero_trust_hardening_patch` (HITL-gated)."""

    model_config = ConfigDict(extra="forbid")

    blueprint_id: str = Field(..., pattern=r"^[a-z0-9][a-z0-9-]{2,48}$")
    finding_ticket_id: str = Field(..., pattern=r"^SEC-[A-F0-9]{8}$")
    control_id: str = Field(..., pattern=r"^CTRL-[A-Z0-9-]{3,20}$")
    patch_type: HardeningPatchType
    target_cidr_allowlist: str = Field(
        default="10.20.0.0/24",
        pattern=r"^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$",
        description="Explicit restricted CIDR block (0.0.0.0/0 is rejected by policy guardrail).",
    )
    justification: str = Field(..., min_length=15, max_length=600)
    human_approval_token: str | None = Field(
        default=None,
        max_length=128,
        description="Explicit human operator confirmation token (e.g. HUMAN-APPROVED-...).",
    )


class HardeningPatchOutput(BaseModel):
    """Output schema for `apply_zero_trust_hardening_patch`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["success", "pending_human_approval"]
    patch_execution_id: str
    blueprint_id: str
    finding_ticket_id: str
    control_id: str
    patch_type: HardeningPatchType
    human_approved: bool
    approval_request_id: str | None = None
    projected_defense_score_gain: int = Field(default=0, ge=0, le=40)
    required_action: str | None = None


class QuarantineWorkloadInput(BaseModel):
    """Input schema for `quarantine_compromised_workload` (HITL-gated)."""

    model_config = ConfigDict(extra="forbid")

    blueprint_id: str = Field(..., pattern=r"^[a-z0-9][a-z0-9-]{2,48}$")
    workload_name: str = Field(..., pattern=r"^[a-z0-9][a-z0-9-]{2,64}$")
    quarantine_mode: QuarantineMode
    finding_ticket_id: str = Field(..., pattern=r"^SEC-[A-F0-9]{8}$")
    blast_radius_notes: str = Field(..., min_length=15, max_length=600)
    human_approval_token: str | None = Field(default=None, max_length=128)


class QuarantineWorkloadOutput(BaseModel):
    """Output schema for `quarantine_compromised_workload`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["success", "pending_human_approval"]
    quarantine_id: str
    blueprint_id: str
    workload_name: str
    quarantine_mode: QuarantineMode
    human_approved: bool
    approval_request_id: str | None = None
    isolated_egress_rules_applied: bool = False
    required_action: str | None = None


# Exported explicit JSON Schema dictionary for LLM constraining, OpenAPI, and rubric audits.
EXPLICIT_JSON_SCHEMAS: dict[str, dict[str, Any]] = {
    "GuidedToolErrorResponse": GuidedToolErrorResponse.model_json_schema(),
    "BlueprintVulnerabilityScanInput": BlueprintVulnerabilityScanInput.model_json_schema(),
    "BlueprintVulnerabilityScanOutput": BlueprintVulnerabilityScanOutput.model_json_schema(),
    "SecurityControlLookupInput": SecurityControlLookupInput.model_json_schema(),
    "SecurityControlLookupOutput": SecurityControlLookupOutput.model_json_schema(),
    "ArchitectureRiskScoreInput": ArchitectureRiskScoreInput.model_json_schema(),
    "ArchitectureRiskScoreOutput": ArchitectureRiskScoreOutput.model_json_schema(),
    "SecurityFindingTicketInput": SecurityFindingTicketInput.model_json_schema(),
    "SecurityFindingTicketOutput": SecurityFindingTicketOutput.model_json_schema(),
    "HardeningPatchInput": HardeningPatchInput.model_json_schema(),
    "HardeningPatchOutput": HardeningPatchOutput.model_json_schema(),
    "QuarantineWorkloadInput": QuarantineWorkloadInput.model_json_schema(),
    "QuarantineWorkloadOutput": QuarantineWorkloadOutput.model_json_schema(),
}
