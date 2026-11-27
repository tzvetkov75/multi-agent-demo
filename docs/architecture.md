# CloudFortress Tabletop — System & Security Architecture

## 1. Executive Summary & System Overview

**CloudFortress Tabletop** is a synthetic, public-safe, production-grade **Red-vs-Blue Cloud Security Architecture Simulator** built on the **Google Agent Development Kit (ADK)**. Users submit fictional startup cloud blueprints (for example, *Orbital Pet Hotel* or *Quantum Bakery API*) and a coordinated multi-agent squad performs automated threat discovery, control-framework mapping, STRIDE risk scoring, security finding creation, and **Human-in-the-Loop (HITL)** zero-trust hardening.

> **Public Toy & Safety Notice:** All startup blueprints, telemetry values, finding tickets, and hardening actions in this repository are strictly synthetic and designed for educational and architectural demonstration purposes. No real cloud infrastructure, customer workloads, or live credentials are accessed or modified.

---

## 2. Multi-Agent Orchestration Topology

The system avoids monolithic single-prompt designs by composing four proven Google ADK orchestration patterns inside a resumable `App`:

```mermaid
flowchart TD
    Client["Architect / Tabletop Operator<br/>(Web UI / FastAPI / ADK CLI / A2A)"] --> Guard["FortressSecurityGuardrailPlugin (BasePlugin)<br/>Model Armor + Injection Filter + PII Scrubber + RBAC"]
    Guard --> Root["root_agent: fortress_coordinator<br/>(ADK Agent — gemini-2.5-pro)"]
    Root --> Pipeline["security_tabletop_review_pipeline<br/>(ADK SequentialAgent)"]

    subgraph ParallelStage["Stage 1: parallel_recon_squad (ADK ParallelAgent — gemini-2.5-flash)"]
        RedAgent["red_team_adversary_agent<br/>Tool: scan_cloud_blueprint_vulnerabilities"]
        LibAgent["compliance_controls_librarian_agent<br/>Tool: lookup_security_control_catalog"]
    end

    subgraph LoopStage["Stage 2: architecture_hardening_loop (ADK LoopAgent)"]
        BlueAgent["blue_team_architect_agent (gemini-2.5-pro)<br/>Tools: calculate_architecture_risk_score,<br/>file_critical_security_finding,<br/>apply_zero_trust_hardening_patch [HITL],<br/>quarantine_compromised_workload [HITL]"]
        CriticAgent["security_rubric_critic_agent (gemini-2.5-flash)<br/>Self-Evaluation Guardrail + Groundedness Check"]
        BlueAgent --> CriticAgent
    end

    Pipeline --> ParallelStage
    ParallelStage --> LoopStage
    LoopStage --> Mem["Persistent Session & Vector Memory<br/>VertexAiSessionService / DatabaseSessionService /<br/>Vertex AI Search + SQLite Vector Store"]
    LoopStage --> AsyncMem["AsyncMemoryConsolidator (asyncio.create_task)<br/>Non-blocking PII Scrub + Memory Bank Indexing"]
    Root -.-> OTel["Observability Pipeline<br/>Structured JSON Logs + Intent/Outcome Audit +<br/>OpenTelemetry Cloud Trace + Cloud DLP Redaction"]
```

### Strategic Model Routing
- **Fast Triage Tier (`gemini-2.5-flash`)**: Low-latency vulnerability blueprint scanning (`red_team_adversary_agent`), security control catalog retrieval (`compliance_controls_librarian_agent`), event compaction summarization (`LlmEventSummarizer`), and deterministic rubric verification (`security_rubric_critic_agent`).
- **Complex Reasoning Tier (`gemini-2.5-pro`)**: Root coordination (`fortress_coordinator`), cross-signal STRIDE synthesis, blast-radius analysis, and zero-trust hardening planning (`blue_team_architect_agent`).

---

## 3. Identity & Access Management (IAM)

1. **Authentication**:
   - External users authenticate via **OAuth 2.0 / OpenID Connect (OIDC)** with **PKCE (Proof Key for Code Exchange)** for browser/SPA clients and **FIDO2 / hardware MFA** for privileged tabletop approval actions.
   - Deployed Cloud Run services enforce **Identity-Aware Proxy (IAP)** or IAM-authenticated invocation (`roles/run.invoker`), never unauthenticated public admin endpoints.
2. **Authorization (RBAC / ABAC & Complete Mediation)**:
   - Explicit role separation between `VIEWER` (read-only blueprint scanning and scoring), `ARCHITECT` (file security findings and propose hardening patches), and `SECURITY_APPROVER` (authorize HITL mutations).
   - Every session and pending HITL approval enforces **tenant/owner isolation** (BOLA/IDOR defense): requests must supply a matching tenant/actor identity verified against session ownership claims before reading or acting on approval records.
   - Tool execution is further constrained by an RBAC allowlist enforced inside `FortressSecurityGuardrailPlugin.before_tool_callback`.
3. **Token Lifecycle**:
   - Access tokens use asymmetric cryptographic signatures (**RS256 / EdDSA**), strict lifetime (`<= 15 minutes`), strict `iss`/`aud` validation, refresh-token rotation, and immediate revocation on logout or compromise.
   - HITL approval tokens are **single-use, cryptographically signed / bound to the exact approval request ID**, and atomically consumed under a lock to prevent replay and TOCTOU race conditions.
4. **Workload Identity (Zero Static Keys)**:
   - Cloud Run runtime uses a dedicated least-privilege GCP Service Account (`cloudfortress-runtime-sa`).
   - CI/CD deployments authenticate via **Workload Identity Federation (OIDC)** from GitHub Actions—zero long-lived JSON service account keys.
   - Service-to-service communication in production deployments uses **mutual TLS (mTLS)** / **SPIFFE/SPIRE** workload identities.

---

## 4. Data Protection & Cryptographic Architecture

1. **Data at Rest**:
   - Persistent session databases (Cloud SQL / Firestore Native) and Cloud Storage buckets use **AES-256-GCM** encryption at rest with **Cloud KMS envelope encryption** and automated 90-day key rotation.
   - Local SQLite vector/session stores run strictly parameterized queries (`sqlite3` placeholders) and never persist unredacted PII or raw credentials.
2. **Data in Transit**:
   - Mandatory **TLS 1.3** (minimum fallback TLS 1.2 with Perfect Forward Secrecy cipher suites only).
   - **HSTS** enforced via HTTP response headers (`Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`).
3. **Field-Level PII Redaction & Secret Protection**:
   - Active scrubbing via `PiiRedactionPipeline` (deterministic regex patterns + **Google Cloud Sensitive Data Protection / DLP API** `deidentify_content`) runs across four boundaries: structured JSON logs, OpenTelemetry span attributes, LLM request/response callbacks, and persistent/async memory writes.
   - All API tokens, webhook secrets, and signing keys are retrieved dynamically from **Google Cloud Secret Manager** (`google-cloud-secret-manager`) or Cloud Run `secret_key_ref` mounts. Zero secrets exist in source code, environment templates, or logs.
4. **Cryptographic Primitives**:
   - Standard, audited libraries only (`hashlib`, `hmac`, `secrets` CSPRNG, `cryptography`). Constant-time comparisons (`hmac.compare_digest`) are used for approval token verification.

---

## 5. Network Architecture & Perimeter Segmentation

1. **Defense-in-Depth Perimeter**:
   - Production ingress terminates at an **External/Internal Application Load Balancer** protected by **Cloud Armor WAF** (OWASP CRS rules + rate limiting) and **IAP**, routing to Cloud Run with `INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER`.
2. **Network Isolation**:
   - Separate VPC subnets for ingress proxy, serverless VPC connector / application tier, and private-IP database / Vertex AI Private Service Connect (PSC) endpoints.
3. **Egress Filtering & SSRF Defense**:
   - Outbound egress from application workloads is restricted to explicitly allowlisted Google APIs (`*.googleapis.com`) via Cloud NAT / Secure Web Proxy.
   - Custom blueprint reference URLs are validated by `app/security/ssrf_validator.py`, which enforces `https`-only schemes, strict domain allowlists, DNS/IP inspection blocking loopback (`127.0.0.0/8`, `::1`), RFC 1918 private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local and cloud metadata endpoints (`169.254.169.254`, `fe80::/10`, `fc00::/7`), and disables automatic HTTP redirects.

---

## 6. Context-Aware Regulatory & Domain Compliance

Although CloudFortress Tabletop processes **only synthetic toy data**, its architecture enforces enterprise compliance controls by design and models regulatory control catalogs during tabletop reviews:

| Regulatory / Trust Domain | Applicable Architectural Controls |
| :--- | :--- |
| **Personal Data / Privacy (GDPR, CCPA, ISO/IEC 27701)** | Privacy by Design; active Cloud DLP + regex PII scrubbing before logging or persistence; data minimization; session compaction and retention limits; tenant-scoped deletion support. |
| **Enterprise Cloud SaaS (SOC 2 Type II, ISO/IEC 27001)** | Tenant session isolation; immutable structured JSON Intent-vs-Outcome audit logs correlated via OpenTelemetry trace IDs; least-privilege IAM; mandatory HITL approval for state changes. |
| **Payments Tabletop Domain (PCI DSS v4.0)** | Control catalog (`CTRL-DATA-03`, `CTRL-NET-02`) models CDE isolation, PAN tokenization, and prohibition of Sensitive Authentication Data storage; PII redactor scrubs credit-card patterns automatically. |
| **Healthcare Tabletop Domain (HIPAA 45 CFR § 164.312)** | Control catalog models audit controls, field-level encryption, emergency access boundaries, and BAA perimeter segmentation for healthcare-themed synthetic blueprints. |

---

## 7. Supply Chain & Build Integrity (SLSA Framework)

- **SLSA Level 2+ Provenance**: GitHub Actions workflows build, test, and verify artifacts in isolated hosted runners with OIDC Workload Identity Federation and SLSA build provenance / CycloneDX SBOM generation.
- **Container Hardening**: Multi-stage `Dockerfile` using minimal Python slim base images, running strictly as an unprivileged non-root user (`UID 10001`), with explicit version bounds in dependency manifests.
- **Continuous Security Gates**: Local `.pre-commit-config.yaml` and GitHub Actions CI enforce:
  1. Secret scanning (`gitleaks`, `detect-private-key`)
  2. Static Application Security Testing (`semgrep --error --config auto` + `ruff`)
  3. Software Composition Analysis (`pip-audit`)
  4. Automated Adversarial Security Tests (`tests/security/test_security_controls.py`)
  5. Golden Dataset Regression Evaluation (`tests/eval/run_evaluation.py`)
  6. Terraform Infrastructure Validation (`terraform fmt -check`, `terraform validate`)

---

## 8. Core Security Principles Validation

| Principle | Architectural Realization |
| :--- | :--- |
| **Least Privilege** | Dedicated runtime service account with minimal per-secret `secretAccessor` bindings; strict RBAC tool allowlist; non-root container UID `10001`; read-only recon tools separated from HITL mutation tools. |
| **Defense in Depth** | Layered protections: HTTP security headers + rate limiting -> Model Armor & injection guardrail plugin -> Pydantic `extra="forbid"` strict schema validation -> SSRF IP validator -> HITL confirmation gate -> Cloud DLP PII redaction -> self-evaluation critic. |
| **Complete Mediation** | Every API request, LLM turn, tool invocation, and HITL approval passes through centralized callbacks (`before_model_callback`, `before_tool_callback`, `after_model_callback`) and ownership checks with zero cached authorization bypasses. |
| **Fail-Secure Defaults** | High-stakes tools halt (`pending_human_approval`) unless explicitly approved; invalid/missing HITL tokens or SSRF checks reject closed; API errors return sanitized generic error messages with opaque request IDs (zero stack traces). |
