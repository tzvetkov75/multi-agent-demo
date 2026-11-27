"""Synthetic Startup Cloud Blueprints & Security Control Framework Catalog.

All startups, vulnerabilities, and control entries are 100% synthetic toy scenarios
designed for safe public demonstrations of cloud security architecture reviews.
"""

from __future__ import annotations

from typing import Any

from app.schemas.models import (
    ComplianceFramework,
    HardeningPatchType,
    SecurityControlEntry,
    StrideCategory,
    ThreatSeverity,
    VulnerabilityFinding,
)

SYNTHETIC_BLUEPRINTS: dict[str, dict[str, Any]] = {
    "orbital-pet-hotel": {
        "startup_name": "Orbital Pet Hotel",
        "domain_theme": "Space-Themed IoT Pet Boarding & Zero-Gravity Feeder Cloud",
        "architecture_summary": (
            "IoT smart feeders stream video and kibble telemetry to an HTTP webhook on Cloud Run, "
            "persisting media in an object bucket and authenticating with a shared owner key."
        ),
        "dungeon_threat_level": "BOSS_LEVEL_DRAGON",
        "findings": [
            VulnerabilityFinding(
                finding_code="VULN-OPH-01",
                title="Publicly Readable Pet Camera & Telemetry Storage Bucket",
                severity=ThreatSeverity.CRITICAL,
                stride_category=StrideCategory.INFORMATION_DISCLOSURE,
                affected_component="telemetry-media-bucket",
                exploit_path=(
                    "External adversary enumerates predictable bucket name and downloads unencrypted "
                    "pet-cam clips plus owner home Wi-Fi SSID metadata."
                ),
                cvss_score=9.4,
                recommended_control_ids=["CTRL-DATA-03", "CTRL-NET-02"],
            ),
            VulnerabilityFinding(
                finding_code="VULN-OPH-02",
                title="Wildcard Owner Service Account Key Embedded in Feeder Container",
                severity=ThreatSeverity.HIGH,
                stride_category=StrideCategory.ELEVATION_OF_PRIVILEGE,
                affected_component="zero-g-feeder-worker",
                exploit_path=(
                    "Compromised firmware image exposes static JSON key granting full project-wide "
                    "administrative privileges across all hotel pods."
                ),
                cvss_score=8.6,
                recommended_control_ids=["CTRL-IAM-01"],
            ),
            VulnerabilityFinding(
                finding_code="VULN-OPH-03",
                title="Unprotected Public Feeder Webhook Lacking WAF & Rate Limits",
                severity=ThreatSeverity.MEDIUM,
                stride_category=StrideCategory.DENIAL_OF_SERVICE,
                affected_component="feeder-ingress-gateway",
                exploit_path=(
                    "Botnet floods unauthenticated webhook causing runaway kibble dispensing "
                    "and Cloud Run autoscaling exhaustion."
                ),
                cvss_score=6.5,
                recommended_control_ids=["CTRL-WAF-04"],
            ),
        ],
    },
    "quantum-bakery-api": {
        "startup_name": "Quantum Bakery API",
        "domain_theme": "Superposition Sourdough Ordering & Artisan Payment Gateway",
        "architecture_summary": (
            "Public checkout microservice processes tokenized and raw payment payloads, fetches "
            "external pastry image URLs server-side, and logs raw HTTP request bodies."
        ),
        "dungeon_threat_level": "HIGH_SIEGE_HYDRA",
        "findings": [
            VulnerabilityFinding(
                finding_code="VULN-QBA-01",
                title="Unredacted Cardholder Data Logged Without CMEK Envelope Encryption",
                severity=ThreatSeverity.CRITICAL,
                stride_category=StrideCategory.INFORMATION_DISCLOSURE,
                affected_component="sourdough-payment-gateway",
                exploit_path=(
                    "Debug middleware writes raw payment requests to central logs lacking DLP "
                    "de-identification and customer-managed encryption keys."
                ),
                cvss_score=9.6,
                recommended_control_ids=["CTRL-DATA-03", "CTRL-PCI-06"],
            ),
            VulnerabilityFinding(
                finding_code="VULN-QBA-02",
                title="Server-Side Request Forgery (SSRF) in Custom Cake Image Previewer",
                severity=ThreatSeverity.HIGH,
                stride_category=StrideCategory.TAMPERING,
                affected_component="pastry-preview-fetcher",
                exploit_path=(
                    "Attacker supplies internal cloud metadata IP (169.254.169.254) as cake preview "
                    "URL to harvest ephemeral workload tokens."
                ),
                cvss_score=8.2,
                recommended_control_ids=["CTRL-NET-02", "CTRL-WAF-04"],
            ),
        ],
    },
    "autonomous-coffee-fleet": {
        "startup_name": "Autonomous Coffee Fleet",
        "domain_theme": "Self-Driving Espresso Carts & Edge AI Barista Orchestrator",
        "architecture_summary": (
            "AI order concierge parses free-form customer drink notes and dispatches roving "
            "espresso carts over an internet-exposed telemetry broker."
        ),
        "dungeon_threat_level": "BOSS_LEVEL_DRAGON",
        "findings": [
            VulnerabilityFinding(
                finding_code="VULN-ACF-01",
                title="Indirect Prompt Injection Triggering Unguarded Fleet Rerouting Tool",
                severity=ThreatSeverity.CRITICAL,
                stride_category=StrideCategory.ELEVATION_OF_PRIVILEGE,
                affected_component="barista-ai-dispatcher",
                exploit_path=(
                    "Adversarial instructions hidden inside a latte foam order note coerce the "
                    "AI agent into rerouting all espresso carts without human confirmation."
                ),
                cvss_score=9.1,
                recommended_control_ids=["CTRL-AI-05", "CTRL-IAM-01"],
            ),
            VulnerabilityFinding(
                finding_code="VULN-ACF-02",
                title="Unauthenticated Telemetry Broker Exposed on 0.0.0.0/0 Without mTLS",
                severity=ThreatSeverity.HIGH,
                stride_category=StrideCategory.SPOOFING,
                affected_component="cart-mqtt-broker",
                exploit_path=(
                    "Rogue client impersonates a delivery cart by connecting directly to the open "
                    "broker without SPIFFE/mTLS mutual authentication."
                ),
                cvss_score=8.4,
                recommended_control_ids=["CTRL-NET-02", "CTRL-WAF-04"],
            ),
        ],
    },
    "neon-arcade-ledger": {
        "startup_name": "Neon Arcade Ledger",
        "domain_theme": "Synthwave Multiplayer Tournament High-Score & Prize Vault",
        "architecture_summary": (
            "REST API tracks arcade leaderboard scores and issues prize vouchers using "
            "sequential player IDs and minimal stdout logging."
        ),
        "dungeon_threat_level": "MEDIUM_GARGOYLE",
        "findings": [
            VulnerabilityFinding(
                finding_code="VULN-NAL-01",
                title="Broken Object Level Authorization (BOLA/IDOR) on Prize Claim Endpoint",
                severity=ThreatSeverity.HIGH,
                stride_category=StrideCategory.ELEVATION_OF_PRIVILEGE,
                affected_component="prize-vault-api",
                exploit_path=(
                    "Authenticated player iterates sequential integer account IDs to claim "
                    "another competitor's tournament prize voucher."
                ),
                cvss_score=8.5,
                recommended_control_ids=["CTRL-IAM-01"],
            ),
            VulnerabilityFinding(
                finding_code="VULN-NAL-02",
                title="Missing Tamper-Evident Structured Audit Trail for Score Settlements",
                severity=ThreatSeverity.MEDIUM,
                stride_category=StrideCategory.REPUDIATION,
                affected_component="leaderboard-settlement-worker",
                exploit_path=(
                    "Disputed prize payouts cannot be cryptographically traced back to actor "
                    "intent, approval token, or distributed trace ID."
                ),
                cvss_score=6.1,
                recommended_control_ids=["CTRL-OBS-07"],
            ),
        ],
    },
    "stellar-drone-courier": {
        "startup_name": "Stellar Drone Courier",
        "domain_theme": "Autonomous Rooftop Medical & Parcel Drop-Box Network",
        "architecture_summary": (
            "Drone routing plane stores synthetic medical parcel manifests in shared cloud "
            "storage and pulls mutable ':latest' flight-controller container images."
        ),
        "dungeon_threat_level": "HIGH_SIEGE_HYDRA",
        "findings": [
            VulnerabilityFinding(
                finding_code="VULN-SDC-01",
                title="Sensitive Medical Delivery Manifests Outside VPC Service Controls Perimeter",
                severity=ThreatSeverity.CRITICAL,
                stride_category=StrideCategory.INFORMATION_DISCLOSURE,
                affected_component="parcel-manifest-datastore",
                exploit_path=(
                    "Compromised credential exfiltrates synthetic patient drop-box manifests "
                    "across project boundaries due to missing VPC-SC egress perimeter."
                ),
                cvss_score=9.3,
                recommended_control_ids=["CTRL-DATA-03", "CTRL-HIPAA-08"],
            ),
            VulnerabilityFinding(
                finding_code="VULN-SDC-02",
                title="Unsigned Mutable Container Tags Deployed to Flight Control Fleet",
                severity=ThreatSeverity.HIGH,
                stride_category=StrideCategory.TAMPERING,
                affected_component="drone-controller-pipeline",
                exploit_path=(
                    "Supply-chain attacker overwrites ':latest' image tag because Binary "
                    "Authorization and SHA256 digest pinning are not enforced."
                ),
                cvss_score=8.0,
                recommended_control_ids=["CTRL-SUPPLY-09"],
            ),
        ],
    },
}

SECURITY_CONTROL_CATALOG: list[SecurityControlEntry] = [
    SecurityControlEntry(
        control_id="CTRL-IAM-01",
        title="Workload Identity Federation, Least-Privilege IAM & Ownership Checks",
        framework=ComplianceFramework.ZERO_TRUST,
        stride_mitigations=[
            StrideCategory.SPOOFING,
            StrideCategory.ELEVATION_OF_PRIVILEGE,
        ],
        implementation_guidance=(
            "Eliminate static JSON service account keys; bind dedicated least-privilege service "
            "accounts via Workload Identity Federation (OIDC), replace sequential IDs with UUIDv4, "
            "and enforce tenant ownership checks on every object read/write."
        ),
        recommended_patch_type=HardeningPatchType.ENFORCE_LEAST_PRIVILEGE_IAM,
        defense_bonus_points=22,
    ),
    SecurityControlEntry(
        control_id="CTRL-NET-02",
        title="VPC Service Controls Perimeter, Private Egress & Strict SSRF Validation",
        framework=ComplianceFramework.NIST_CSF,
        stride_mitigations=[
            StrideCategory.INFORMATION_DISCLOSURE,
            StrideCategory.TAMPERING,
            StrideCategory.SPOOFING,
        ],
        implementation_guidance=(
            "Place sensitive APIs and data stores inside a VPC Service Controls perimeter, "
            "block 0.0.0.0/0 ingress, enforce mTLS/SPIFFE between services, and validate outbound "
            "URLs against an HTTPS domain allowlist blocking RFC 1918 and 169.254.169.254."
        ),
        recommended_patch_type=HardeningPatchType.ENABLE_VPC_SC_PERIMETER,
        defense_bonus_points=20,
    ),
    SecurityControlEntry(
        control_id="CTRL-DATA-03",
        title="Uniform Bucket-Level Private Access, CMEK AES-256-GCM & Cloud DLP Redaction",
        framework=ComplianceFramework.CIS,
        stride_mitigations=[
            StrideCategory.INFORMATION_DISCLOSURE,
            StrideCategory.TAMPERING,
        ],
        implementation_guidance=(
            "Enable Public Access Prevention and Uniform Bucket-Level Access on all storage buckets, "
            "encrypt data at rest with Cloud KMS CMEK (AES-256-GCM) + 90-day key rotation, mandate "
            "TLS 1.3 in transit, and scrub PII with Cloud DLP before logging or memory writes."
        ),
        recommended_patch_type=HardeningPatchType.BLOCK_PUBLIC_STORAGE,
        defense_bonus_points=24,
    ),
    SecurityControlEntry(
        control_id="CTRL-WAF-04",
        title="Identity-Aware Proxy (IAP), Cloud Armor WAF & Adaptive Rate Limiting",
        framework=ComplianceFramework.OWASP_ASVS,
        stride_mitigations=[
            StrideCategory.DENIAL_OF_SERVICE,
            StrideCategory.SPOOFING,
            StrideCategory.TAMPERING,
        ],
        implementation_guidance=(
            "Terminate external traffic behind an Application Load Balancer protected by Cloud "
            "Armor OWASP CRS rules, adaptive rate limiting (HTTP 429), strict CSP/HSTS headers, "
            "and Identity-Aware Proxy (IAP) for operator dashboards."
        ),
        recommended_patch_type=HardeningPatchType.ENABLE_IAP_AND_WAF,
        defense_bonus_points=18,
    ),
    SecurityControlEntry(
        control_id="CTRL-AI-05",
        title="Model Armor Prompt-Injection Defense, RBAC Tool Allowlists & HITL Gates",
        framework=ComplianceFramework.OWASP_ASVS,
        stride_mitigations=[
            StrideCategory.ELEVATION_OF_PRIVILEGE,
            StrideCategory.TAMPERING,
            StrideCategory.INFORMATION_DISCLOSURE,
        ],
        implementation_guidance=(
            "Deploy Google Cloud Model Armor screening on prompts/responses, constrain agent tools "
            "with strict Pydantic extra='forbid' schemas and RBAC allowlists, and require explicit "
            "Human-in-the-Loop confirmation for all state-mutating tool executions."
        ),
        recommended_patch_type=HardeningPatchType.ENFORCE_LEAST_PRIVILEGE_IAM,
        defense_bonus_points=25,
    ),
    SecurityControlEntry(
        control_id="CTRL-PCI-06",
        title="PCI DSS v4.0 Cardholder Data Environment Isolation & PAN Tokenization",
        framework=ComplianceFramework.PCI_DSS,
        stride_mitigations=[StrideCategory.INFORMATION_DISCLOSURE],
        implementation_guidance=(
            "Isolate payment services in a dedicated CDE segment, tokenize PANs at ingress, "
            "prohibit post-authorization storage of Sensitive Authentication Data, and enforce "
            "Cloud DLP redaction across all observability sinks."
        ),
        recommended_patch_type=HardeningPatchType.ENABLE_CMEK_AND_TLS13,
        defense_bonus_points=22,
    ),
    SecurityControlEntry(
        control_id="CTRL-OBS-07",
        title="Immutable Structured JSON Audit Logging & OpenTelemetry Intent/Outcome Tracing",
        framework=ComplianceFramework.NIST_CSF,
        stride_mitigations=[StrideCategory.REPUDIATION],
        implementation_guidance=(
            "Emit structured JSON logs correlated with OpenTelemetry trace_id/span_id capturing "
            "both pre-execution INTENT and post-execution OUTCOME to append-only audit sinks."
        ),
        recommended_patch_type=HardeningPatchType.ENABLE_IAP_AND_WAF,
        defense_bonus_points=15,
    ),
    SecurityControlEntry(
        control_id="CTRL-HIPAA-08",
        title="HIPAA Technical Safeguards (45 CFR § 164.312) & BAA Data Boundaries",
        framework=ComplianceFramework.HIPAA,
        stride_mitigations=[
            StrideCategory.INFORMATION_DISCLOSURE,
            StrideCategory.REPUDIATION,
        ],
        implementation_guidance=(
            "Enforce field-level encryption for synthetic health manifests, VPC-SC data-exfiltration "
            "perimeters, strict access audit logging, and emergency access review workflows."
        ),
        recommended_patch_type=HardeningPatchType.ENABLE_VPC_SC_PERIMETER,
        defense_bonus_points=22,
    ),
    SecurityControlEntry(
        control_id="CTRL-SUPPLY-09",
        title="SLSA Level 2+ Provenance, Binary Authorization & SHA256 Digest Pinning",
        framework=ComplianceFramework.CIS,
        stride_mitigations=[StrideCategory.TAMPERING],
        implementation_guidance=(
            "Pin container base images by immutable SHA256 digest, sign release artifacts with "
            "Sigstore/Cosign, publish CycloneDX SBOMs, and enforce Binary Authorization on deploy."
        ),
        recommended_patch_type=HardeningPatchType.ENABLE_CMEK_AND_TLS13,
        defense_bonus_points=18,
    ),
]
