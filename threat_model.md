# Application Threat Model & Security Review — CloudFortress Tabletop

## 1. Executive Summary & Scope

- **Scope of Evaluation**: The **CloudFortress Tabletop** multi-agent cloud security architecture simulator (`app/`), including the Google ADK Coordinator/Parallel/Loop/Sequential agent hierarchy, six Pydantic-validated security tools, Human-in-the-Loop (HITL) single-use token gate, persistent SQLite/Firestore/Vertex AI Search memory layer, non-blocking async memory consolidator, OpenTelemetry/JSON observability & Cloud DLP redaction pipeline, hardened FastAPI + A2A HTTP API + Web UI, Dockerfile, Terraform IaC, and GitHub Actions CI/CD pipelines.
- **Data Classification Notice**: The repository is a strictly synthetic, public-safe educational/architectural demonstration toy containing zero real customer data, production infrastructure targets, or hardcoded credentials.
- **Overall Security Posture**: **Low Residual Risk** — defense-in-depth guardrails (Model Armor + deterministic injection filtering, strict Pydantic `extra="forbid"` schemas, SSRF IP/domain allowlists, atomic single-use HITL approval tokens, tenant-isolated storage, Cloud DLP PII scrubbing, CSP-strict security headers, and automated SAST/SCA/pentest suites) protect every trust boundary.

---

## 2. System Architecture & Data Flow Diagram (DFD)

```mermaid
flowchart LR
    subgraph TB1["Trust Boundary 1: External Client / Operator Browser"]
        User["Architect / Tabletop Operator"]
        Approver["SECURITY_APPROVER Operator"]
    end

    subgraph TB2["Trust Boundary 2: Perimeter & Hardened FastAPI / A2A Layer"]
        WAF["Cloud Armor WAF + IAP + TLS 1.3"]
        API["FastAPI Server (app/api/server.py)<br/>Security Headers + Rate Limiter + Tenant Header"]
    end

    subgraph TB3["Trust Boundary 3: ADK Multi-Agent Runtime & Guardrails"]
        Plugin["FortressSecurityGuardrailPlugin (BasePlugin)<br/>Model Armor + Injection Filter + RBAC + PII Scrub"]
        Coord["fortress_coordinator (Gemini 2.5 Pro)"]
        Recon["parallel_recon_squad (Gemini 2.5 Flash)<br/>Red-Team + Compliance Librarian"]
        Loop["architecture_hardening_loop<br/>Blue-Team (Pro) + Critic (Flash)"]
        HITL["HumanInTheLoopGate<br/>Atomic Single-Use HMAC Tokens"]
        SSRF["SSRF URL Validator"]
    end

    subgraph TB4["Trust Boundary 4: Persistence, Secrets & Observability"]
        MemDB[("Persistent SQLite / Firestore<br/>+ Vector Memory Store")]
        AsyncMem["AsyncMemoryConsolidator<br/>(asyncio.create_task)"]
        Secrets[("Google Cloud Secret Manager")]
        DLP["PiiRedactionPipeline + Cloud DLP"]
        OTel[("Structured JSON Logs &<br/>OpenTelemetry Cloud Trace")]
    end

    User -->|"HTTPS / JSON"| WAF --> API
    Approver -->|"HTTPS + X-Actor-Role"| WAF
    API -->|"Validated DTO"| Plugin --> Coord
    Coord --> Recon --> Loop
    Loop -->|"High-Stakes Tools"| HITL
    Recon -->|"Optional Spec URL"| SSRF
    Loop -->|"Dynamic Secret Lookup"| Secrets
    Coord -->|"Parameterized SQL"| MemDB
    Coord -.->|"Non-blocking Task"| AsyncMem -->|"PII Scrubbed"| MemDB
    Plugin --> DLP --> OTel
```

---

## 3. Assets & Sensitivity Classification

| Asset | Location / Store | Sensitivity Tier | Protection Controls |
| :--- | :--- | :--- | :--- |
| Signing & Webhook Secrets (`SECURITY_FINDINGS_WEBHOOK_SECRET`, `FORTRESS_API_SIGNING_SECRET`) | Google Cloud Secret Manager / Cloud Run `secret_key_ref` | **Restricted (Credentials)** | Per-secret IAM `secretAccessor`, zero code hardcoding, never logged, constant-time HMAC verification. |
| HITL Single-Use Approval Tokens (`HUMAN-APPROVED-...`) | Ephemeral memory in `HumanInTheLoopGate` | **Restricted (Auth Tokens)** | HMAC-SHA256 signed, 15-minute TTL, lock-protected single-use consumption, tenant-bound. |
| User Prompts & Session Turns (may accidentally include PII) | `PersistentSecurityMemoryStore` / Firestore / Vertex AI Sessions | **Confidential (Potential PII)** | Active Cloud DLP + regex scrubbing prior to persistence, tenant-scoped queries, compaction retention bounds. |
| Observability Audit Logs & OpenTelemetry Spans | Structured JSON stdout / Cloud Logging / Cloud Trace | **Internal / Audit** | PII scrubbing in `StructuredJsonFormatter` & `DistributedTraceManager.start_span`, correlation IDs. |
| Synthetic Startup Blueprints & Security Controls Catalog | `app/tools/catalog.py` | **Public (Synthetic)** | Read-only in-code synthetic catalog, validated by Pydantic schemas. |

---

## 4. Trust Boundaries & Threat Actors

### Trust Boundaries
1. **TB1 → TB2 (Internet / Client → API Gateway / FastAPI)**: Untrusted user input, prompt payloads, HTTP headers, and external URLs cross into the HTTP service.
2. **TB2 → TB3 (API Layer → ADK Multi-Agent & Tool Runtime)**: Validated requests enter LLM reasoning and tool dispatch; adversarial instructions could attempt tool misuse or prompt injection.
3. **TB3 → TB4 (Agent Runtime → Persistence, Secret Manager & Telemetry)**: Agent outputs, memory records, and tool metadata are written to databases and observability sinks.
4. **Tenant Boundary (Tenant A ↔ Tenant B)**: Multi-tenant isolation separating session histories, vector memories, and HITL approval records by `tenant_id`.

### Threat Actor Profiles
- **External Malicious Actor**: Attempts prompt injection, SQL injection, shell command injection, SSRF to cloud metadata (`169.254.169.254`), DoS flooding, or forged HITL token submission.
- **Compromised / Malicious Peer Tenant**: Attempts horizontal BOLA/IDOR to read another tenant's memories or approve another tenant's pending HITL mutations.
- **Unprivileged Authenticated Insider**: Attempts vertical privilege escalation (`VIEWER` or `ARCHITECT` calling `SECURITY_APPROVER` endpoints).
- **Compromised Dependency / Supply-Chain Actor**: Attempts to inject vulnerable packages, leaked secrets, or tampered container images.

---

## 5. STRIDE Threat Assessment Matrix

| ID | STRIDE Category | Component / Boundary | Threat Description | Inherent Risk | Mitigation / Control | OWASP ASVS / NIST Ref | Residual Risk |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **STR-01** | **Spoofing** | HITL Approval API (`app/api/server.py`, `app/orchestration/hitl.py`) | Attacker forges or replays a `human_approval_token` to bypass human confirmation on high-stakes hardening/quarantine tools. | **High** | HMAC-SHA256 signed tokens using Secret Manager key, `hmac.compare_digest`, 15m TTL, lock-protected atomic single-use consumption (`_consumed_tokens`). | ASVS V2.1, V3.5 / NIST IA-5 | **Low** |
| **STR-02** | **Tampering** | FastAPI & Tool Inputs (`app/schemas/models.py`) | Attacker injects unexpected JSON fields (mass assignment), SQL injection payloads, or shell metacharacters into prompts or tool parameters. | **High** | Strict Pydantic v2 `ConfigDict(extra="forbid")`, regex/enum bounds, strictly parameterized `sqlite3` queries, zero `shell=True`, Model Armor + regex injection filter. | ASVS V5.1, V5.3 / NIST SI-10 | **Low** |
| **STR-03** | **Tampering** | Custom Spec URL Parameter (`app/security/ssrf_validator.py`) | Attacker supplies `http://169.254.169.254` or internal RFC 1918 IP as `reference_spec_url` to perform SSRF against cloud metadata. | **High** | Strict HTTPS-only scheme check, explicit domain allowlist, raw IP literal rejection, RFC 1918/loopback/metadata IP blocking, and `SSRF_URL_BLOCKED` guided error. | ASVS V12.6 / OWASP A10:2021 | **Low** |
| **STR-04** | **Repudiation** | Multi-Agent Execution & HITL Decisions (`app/observability/intent_outcome.py`) | Operator or agent disputes whether a vulnerability scan, ticket creation, or hardening action was intended or approved. | **Medium** | Immutable structured JSON logging capturing explicit `phase="INTENT"` before and `phase="OUTCOME"` after every action linked by `correlation_id` and OpenTelemetry `trace_id`/`span_id`. | ASVS V7.2 / NIST AU-2, AU-10 | **Low** |
| **STR-05** | **Information Disclosure** | Logs, Traces, Memory Store & Error Responses (`app/observability/pii_redaction.py`) | Accidental user PII (email, SSN, phone, credit card) or API secrets leak into logs, trace spans, vector store, or HTTP 500 stack traces. | **High** | `PiiRedactionPipeline` (regex + Google Cloud DLP API) enforced across logs, spans, LLM callbacks, and async memory writes; generic HTTP 500 error handler with opaque Request IDs. | ASVS V7.1, V7.4 / NIST SC-28 | **Low** |
| **STR-06** | **Denial of Service** | API Endpoints & Long Sessions (`app/api/server.py`, `app/memory/compaction.py`) | Flood of API requests exhausts compute/LLM quota, or unbounded conversation histories cause context window overflow / latency spikes. | **Medium** | Per-client sliding-window `SlidingWindowRateLimiter` (HTTP `429`), Cloud Run max scaling cap, ADK `EventsCompactionConfig` + sliding-window token compaction, async non-blocking memory tasks. | ASVS V11.1 / NIST SC-5 | **Low** |
| **STR-07** | **Elevation of Privilege** | Tool Execution, Multi-Tenant Approvals & Container Runtime (`app/orchestration/guardrails.py`, `Dockerfile`, `terraform/main.tf`) | Prompt injection coerces agent to call unauthorized tools or open `0.0.0.0/0` ingress; Tenant B approves Tenant A's HITL action; `VIEWER` approves mutations; container runs as root. | **Critical** | `FortressSecurityGuardrailPlugin` RBAC tool allowlist + `0.0.0.0/0` CIDR block; tenant-scoped BOLA/IDOR checks (`404`); `SECURITY_APPROVER` role check (`403`); non-root `USER 10001:10001`; least-privilege per-secret GCP IAM. | ASVS V4.1, V4.2 / NIST AC-6 | **Low** |

---

## 6. LINDDUN Privacy Threat Assessment Matrix

| ID | LINDDUN Category | Data Asset | Threat Description | Inherent Risk | Privacy Control | ISO 27701 / GDPR Ref | Residual Risk |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **LIN-01** | **Linkability** | Session Turns & Vector Memories | Cross-session correlation links an individual's queries across separate tenants or tabletop runs. | **Medium** | Strict `tenant_id` partitioning on every SQLite/vector query; non-sequential UUIDv4 session and memory identifiers. | ISO 27701 §7.4 / GDPR Art. 25 | **Low** |
| **LIN-02** | **Identifiability** | Prompts, Finding Tickets & Audit Logs | Real user emails, SSNs, phone numbers, or card numbers inadvertently pasted into tabletop prompts identify data subjects. | **High** | Mandatory `PiiRedactionPipeline` (deterministic regex + Cloud DLP `deidentify_content`) scrubs PII in `before_model_callback`, `before_tool_callback`, log formatter, span attributes, and memory writes. | ISO 27701 §7.4.5 / GDPR Art. 5(1)(c) | **Low** |
| **LIN-03** | **Non-repudiation (Privacy)** | Tabletop Exploration Queries | Exploratory read-only questions by learners retain unnecessarily verbose personal metadata in long-term storage. | **Low** | Data minimization: PII is stripped prior to persistence, and `HistoryCompactor` / `EventsCompactionConfig` condenses raw turns into bounded summaries. | GDPR Art. 5(1)(e) | **Low** |
| **LIN-04** | **Detectability** | HITL Approval Endpoint (`/api/v1/approvals/{id}`) | Cross-tenant attacker probes approval IDs to detect whether another tenant has an active security incident. | **Medium** | Opaque random `HITL-<10-hex>` IDs and identical `404 Not Found` responses for both missing and foreign-tenant records (zero existence oracle). | ISO 27701 §7.2 / ASVS V4.2 | **Low** |
| **LIN-05** | **Disclosure of Information** | LLM Prompts/Responses & Cloud Storage | Unencrypted buckets or unfiltered LLM responses expose sensitive attributes to unauthorized consumers. | **High** | Terraform enforces `uniform_bucket_level_access = true` and `public_access_prevention = "enforced"`; `after_model_callback` + `SelfEvaluationGuardrail` scrub outputs before return. | GDPR Art. 32 / ISO 27701 §6.10 | **Low** |
| **LIN-06** | **Unawareness** | Web UI & Documentation | Users are unaware that tabletop demonstrations are synthetic or that actions are logged and HITL-gated. | **Low** | Explicit synthetic-toy notices in UI, README, and architecture docs; transparent live Intent/Outcome and HITL confirmation UI banners. | GDPR Art. 13 / ISO 27701 §7.3 | **Low** |
| **LIN-07** | **Non-compliance** | CI/CD & Production Infrastructure | Drift introduces hardcoded secrets, open network access, or vulnerable third-party libraries violating privacy/security standards. | **Medium** | Mandatory pre-commit hooks (`semgrep`, `gitleaks`, `detect-private-key`), GitHub Actions SAST/SCA (`semgrep`, `pip-audit`), adversarial security tests, and Terraform validation gates. | GDPR Art. 25, 32 / SOC 2 CC7 | **Low** |

---

## 7. Risk Scoring & Priority Remediation Matrix

| Priority | Threat IDs | Likelihood × Impact | Status | Verification Artifact |
| :--- | :--- | :--- | :--- | :--- |
| **P0 (Critical)** | STR-01, STR-07 | Medium × Critical | **Mitigated** | `tests/security/test_security_controls.py` (`TestAuthenticationAndTokenIntegrity`, `TestBolaIdorAndPrivilegeEscalation`, `TestConcurrencyAndRaceConditions`) |
| **P1 (High)** | STR-02, STR-03, STR-05, LIN-02 | High × High | **Mitigated** | `tests/security/test_security_controls.py` (`TestInjectionAttacks`, `TestSsrfDefense`), `tests/eval/golden_dataset.json` (`eval-03`, `eval-05`, `eval-08`) |
| **P2 (Medium)** | STR-04, STR-06, LIN-01, LIN-04, LIN-07 | Medium × Medium | **Mitigated** | `tests/unit/test_agentops_matrix.py`, `.pre-commit-config.yaml`, `.github/workflows/ci_agentops.yml` |
| **P3 (Low)** | LIN-03, LIN-06 | Low × Low | **Mitigated** | `app/memory/compaction.py`, `docs/architecture.md`, `README.md` |

### Production Hardening Checklist (Before Promoting Beyond Toy / Demo Mode)
- [ ] Replace header-based demo identity (`X-Tenant-Id`, `X-Actor-Role`) with verified Google Identity-Aware Proxy (IAP) JWT claims (`X-Goog-IAP-JWT-Assertion`) signed by Google's public JWKS.
- [ ] Configure Cloud SQL (PostgreSQL with private IP & CMEK) for `SESSION_DB_URL` and enable `ENABLE_CLOUD_DLP=true`, `ENABLE_MODEL_ARMOR=true`, `ENABLE_GCP_SECRET_MANAGER=true`, and `ENABLE_CLOUD_TRACE_EXPORT=true`.
- [ ] Pin `Dockerfile` base images to exact SHA256 digests and enable Cloud Run Binary Authorization with Cosign verification.
- [ ] Replace in-memory `SlidingWindowRateLimiter` with Cloud Armor edge rate-limiting policies and/or Redis Memorystore shared counters for multi-instance Cloud Run autoscaling.

---

## 8. Residual Risk & Acceptance Criteria

- **Local Toy Mode Identity Headers**: To keep the local Tabletop Arena interactive and zero-config for public demonstrations and automated tests, `/api/v1/*` accepts `X-Tenant-Id` and `X-Actor-Role` headers locally. This residual risk is **explicitly accepted for local synthetic demo mode only**; production deployment via `terraform/main.tf` restricts Cloud Run ingress to `INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER` behind IAP/WAF.
- **In-Memory Rate Limiter & Ephemeral HITL State**: When running locally without external databases, rate-limit buckets and pending HITL token records live in process memory (thread-safe under `threading.Lock`). Production deployments should back these with Redis/Firestore/Cloud Armor as noted in the checklist above.
- **Regex vs. Cloud DLP**: When `ENABLE_CLOUD_DLP=false` (offline/CI runs), deterministic regex redaction covers common structured PII formats (emails, SSNs, phones, credit cards, tokens/keys); enabling `ENABLE_CLOUD_DLP=true` in GCP activates full Google Cloud Sensitive Data Protection inspection for unstructured free-text PII.
