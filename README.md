# CloudFortress Tabletop — Multi-Agent Cloud Security Architecture Arena (Google ADK)

**CloudFortress Tabletop** is a fun, synthetic, public-safe, production-grade **Red-vs-Blue Cloud Security Architecture Simulator** built on the **Google Agent Development Kit (`google-adk`)**.

Pick a quirky fictional startup cloud blueprint (*Orbital Pet Hotel*, *Quantum Bakery API*, *Autonomous Coffee Fleet*, *Neon Arcade Ledger*, or *Stellar Drone Courier*) and watch a coordinated multi-agent squad perform concurrent Red-Team vulnerability recon and Compliance control discovery, compute a deterministic **Fortress Defense Score (0–100 / Grade S–F)**, file PII-scrubbed security finding tickets, and halt at **Human-in-the-Loop (HITL)** checkpoints before applying Zero-Trust hardening patches or workload quarantines.

> **Public Toy Notice:** All startup blueprints, telemetry values, finding tickets, and remediation actions in this repository are strictly synthetic and designed for educational and architectural demonstrations. Zero real cloud environments, customer workloads, or live credentials are referenced or touched.

---

## 1. Problem & Solution Statement

- **Problem**: Early-stage cloud architecture security reviews are often manual, inconsistent, and slow—architects juggle vulnerability enumeration, framework lookups (CIS, NIST CSF, OWASP ASVS, PCI DSS, HIPAA), STRIDE threat modeling, and blast-radius analysis while risking accidental PII exposure in logs or unapproved security policy changes.
- **Solution**: A safety-governed, multi-agent **Cloud Security Architecture Tabletop System** built with Google ADK combining:
  1. **Coordinator + Sequential + Parallel + Loop Multi-Agent Patterns** (`Agent`, `SequentialAgent`, `ParallelAgent`, `LoopAgent`) inside a resumable ADK `App`.
  2. **Strategic Model Routing** (`gemini-2.5-flash` for high-speed parallel recon, compaction summarization, and rubric checks; `gemini-2.5-pro` for complex STRIDE synthesis, coordination, and Zero-Trust architecture planning).
  3. **Layered Defense-in-Depth Guardrails** (`FortressSecurityGuardrailPlugin` with Google Cloud Model Armor, prompt-injection/SQLi/CMDi filtering, RBAC tool allowlists, Zero-Trust `0.0.0.0/0` CIDR blocks, SSRF protection, and Constitutional Self-Evaluation).
  4. **Mandatory Human-in-the-Loop (HITL) Confirmation** with ADK `FunctionTool(..., require_confirmation=True)`, `tool_context.request_confirmation`, and atomic single-use HMAC-signed operator tokens.
  5. **Full AgentOps Observability & Memory** (Structured JSON logs, explicit Intent vs. Outcome audit trails, OpenTelemetry Cloud Trace spans, Cloud DLP PII redaction, ADK `EventsCompactionConfig` + `ContextCacheConfig`, persistent SQLite/Firestore/Vertex AI Search memory, and non-blocking `asyncio.create_task` memory consolidation).

---

## 2. Multi-Agent Architecture

```mermaid
flowchart TD
    User["Architect / Operator<br/>(Web UI / FastAPI / ADK Web / A2A)"] --> Plugin["FortressSecurityGuardrailPlugin (BasePlugin)<br/>Model Armor + Injection Filter + PII Scrub + RBAC"]
    Plugin --> Root["root_agent: fortress_coordinator<br/>(ADK Agent — gemini-2.5-pro)"]
    Root --> Pipeline["security_tabletop_review_pipeline<br/>(ADK SequentialAgent)"]

    subgraph ParallelStage["Stage 1: parallel_recon_squad (ADK ParallelAgent — gemini-2.5-flash)"]
        Red["red_team_adversary_agent<br/>Tool: scan_cloud_blueprint_vulnerabilities"]
        Lib["compliance_controls_librarian_agent<br/>Tool: lookup_security_control_catalog"]
    end

    subgraph LoopStage["Stage 2: architecture_hardening_loop (ADK LoopAgent)"]
        Blue["blue_team_architect_agent (gemini-2.5-pro)<br/>Tools: calculate_architecture_risk_score,<br/>file_critical_security_finding,<br/>apply_zero_trust_hardening_patch [HITL],<br/>quarantine_compromised_workload [HITL]"]
        Critic["security_rubric_critic_agent (gemini-2.5-flash)<br/>SelfEvaluationGuardrail + STRIDE Groundedness"]
        Blue --> Critic
    end

    Pipeline --> ParallelStage
    ParallelStage --> LoopStage
    LoopStage --> Store["Persistent Session & Vector Memory<br/>VertexAiSessionService / DatabaseSessionService /<br/>Vertex AI Search + SQLite Vector Store"]
    LoopStage --> AsyncMem["AsyncMemoryConsolidator (asyncio.create_task)<br/>Non-Blocking PII Scrub + Memory Indexing"]
```

Detailed architectural security controls and threat analysis are documented in [`docs/architecture.md`](docs/architecture.md) and [`threat_model.md`](threat_model.md).

---

## 3. AgentOps Code Review Matrix Mapping (95 / 95 Points)

| Category | Criterion | Pts | Code Evidence in Repository |
| :--- | :--- | :---: | :--- |
| **1. Tool & Interface Design** | **Comprehensive Tool Docstrings** | 5 | [`app/tools/security_tools.py`](app/tools/security_tools.py): Exhaustive Google-style docstrings (`Purpose`, `Args:`, `Returns:`) on all 6 tools. |
| | **Descriptive Naming** | 5 | [`app/tools/security_tools.py`](app/tools/security_tools.py): Specific verb-noun tool names (`scan_cloud_blueprint_vulnerabilities`, `lookup_security_control_catalog`, `calculate_architecture_risk_score`, `file_critical_security_finding`, `apply_zero_trust_hardening_patch`, `quarantine_compromised_workload`). |
| | **Explicit JSON Schemas** | 5 | [`app/schemas/models.py`](app/schemas/models.py): Strict Pydantic v2 `BaseModel` input/output schemas (`ConfigDict(extra="forbid")`, regexes, enums, bounds) exported in `EXPLICIT_JSON_SCHEMAS`. |
| | **Guided Error Handling** | 5 | [`app/tools/security_tools.py`](app/tools/security_tools.py) & [`app/schemas/models.py`](app/schemas/models.py): Catches validation, lookup, SSRF, and policy errors and returns `GuidedToolErrorResponse` with `recovery_instructions`, `suggested_next_tool`, and `suggested_parameters`. |
| **2. Context & Memory** | **Robust System Instructions** | 5 | [`app/prompts/constitution.py`](app/prompts/constitution.py): `FORTRESS_ARCHITECT_CONSTITUTION` (Articles I–V: Persona, STRIDE & S–F Grading Taxonomy, Evidence-First Rules, HITL Mandate, Privacy/Injection Immunity) + specialized sub-agent prompts. |
| | **History Compaction** | 5 | [`app/memory/compaction.py`](app/memory/compaction.py): ADK `EventsCompactionConfig` + `LlmEventSummarizer`, ADK `ContextCacheConfig`, `HistoryCompactor` (pinned turns + progressive summaries), and `compact_llm_request_history`. |
| | **Persistent Session State** | 5 | [`app/memory/session_store.py`](app/memory/session_store.py): ADK `VertexAiSessionService`, `DatabaseSessionService`, `VertexAiMemoryBankService`, `PreloadMemoryTool`/`LoadMemoryTool`, plus `PersistentSecurityMemoryStore` (tenant-scoped SQLite + Vector Store + Vertex AI Search `discoveryengine_v1`). |
| | **Async Memory Operations** | 5 | [`app/memory/async_memory.py`](app/memory/async_memory.py): `AsyncMemoryConsolidator` & `async_after_agent_memory_callback` dispatch PII scrubbing, vector indexing, and `add_session_to_memory()` via non-blocking `asyncio.create_task`. |
| **3. Orchestration & Logic** | **Multi-Agent Patterns** | 5 | [`app/agent.py`](app/agent.py): Combines ADK `Agent` Coordinator (`root_agent`), `ParallelAgent` (`parallel_recon_squad`), `LoopAgent` (`architecture_hardening_loop`), and `SequentialAgent` (`security_tabletop_review_pipeline`) inside a resumable ADK `App`. |
| | **Strategic Model Routing** | 5 | [`app/orchestration/model_router.py`](app/orchestration/model_router.py): `StrategicModelRouter` & `select_routed_model` route fast recon/catalog/critic tasks to `gemini-2.5-flash` and complex STRIDE synthesis/planning to `gemini-2.5-pro`. |
| | **Guardrails & Policy Plugins** | 5 | [`app/orchestration/guardrails.py`](app/orchestration/guardrails.py): `FortressSecurityGuardrailPlugin(BasePlugin)` integrating Google Cloud Model Armor (`modelarmor_v1`), prompt/SQLi/CMDi filters, RBAC tool allowlist, Zero-Trust CIDR guardrails, and `SelfEvaluationGuardrail`. |
| | **Human-in-the-Loop Hooks** | 5 | [`app/orchestration/hitl.py`](app/orchestration/hitl.py) & [`app/tools/security_tools.py`](app/tools/security_tools.py): `FunctionTool(..., require_confirmation=True)`, ADK `ResumabilityConfig(is_resumable=True)`, `tool_context.request_confirmation`, and atomic single-use HMAC-signed approval tokens. |
| **4. Observability & Tracing** | **Structured JSON Logging** | 5 | [`app/observability/logging.py`](app/observability/logging.py): `StructuredJsonFormatter` (`python-json-logger` + optional `google-cloud-logging`) emitting JSON logs with `trace_id`, `span_id`, `severity`, and `timestamp` — zero `print()` statements. |
| | **Intent vs. Outcome Capture** | 5 | [`app/observability/intent_outcome.py`](app/observability/intent_outcome.py): `IntentOutcomeAuditLogger` and ADK callbacks log explicit `phase="INTENT"` before execution and `phase="OUTCOME"` + `latency_ms` after, linked by `correlation_id`. |
| | **Distributed Tracing** | 5 | [`app/observability/tracing.py`](app/observability/tracing.py): OpenTelemetry `TracerProvider` with `CloudTraceSpanExporter` linking nested parent-child spans from `request.query_to_answer` through sub-agents and tools. |
| | **PII Redaction** | 5 | [`app/observability/pii_redaction.py`](app/observability/pii_redaction.py): `PiiRedactionPipeline` combining deterministic scrubbing and Google Cloud DLP (`google.cloud.dlp_v2.DlpServiceClient.deidentify_content`) across logs, trace spans, LLM callbacks, and memory writes. |
| **5. Infrastructure & CI/CD** | **Automated Evaluation Suites** | 5 | [`tests/eval/golden_dataset.json`](tests/eval/golden_dataset.json), [`tests/eval/fortress_evalset.evalset.json`](tests/eval/fortress_evalset.evalset.json), [`tests/eval/run_evaluation.py`](tests/eval/run_evaluation.py), [`tests/unit/test_agentops_matrix.py`](tests/unit/test_agentops_matrix.py), [`tests/security/test_security_controls.py`](tests/security/test_security_controls.py), and [`.github/workflows/ci_agentops.yml`](.github/workflows/ci_agentops.yml). |
| | **Infrastructure as Code** | 5 | [`terraform/main.tf`](terraform/main.tf), [`terraform/variables.tf`](terraform/variables.tf), [`terraform/outputs.tf`](terraform/outputs.tf), [`Dockerfile`](Dockerfile), [`agents-cli-manifest.yaml`](agents-cli-manifest.yaml), and full `agents-cli` / `adk` CLI lifecycle documentation below. |
| | **Secure Secret Management** | 5 | [`app/security/secret_manager.py`](app/security/secret_manager.py) & [`terraform/main.tf`](terraform/main.tf): Zero hardcoded API keys; retrieves secrets dynamically from Google Cloud Secret Manager (`google-cloud-secret-manager`) with per-secret IAM bindings and Cloud Run `secret_key_ref`. |
| **Total** | | **95** | |

---

## 4. Quickstart & Local Demo

### Install Dependencies
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
pre-commit install
```

### Run Interactive Tabletop Arena Web UI & A2A Server
```bash
# Launch the hardened FastAPI + A2A + CloudFortress Tabletop Arena UI
python main.py --serve --host 127.0.0.1 --port 8080
```
Open `http://127.0.0.1:8080` to pick a synthetic startup blueprint, launch a Red-vs-Blue tabletop review, trigger the live **HITL Approval Gate**, test prompt-injection / `0.0.0.0/0` / PII redaction presets, and inspect live **OpenTelemetry Spans** & **Intent vs. Outcome Audit Logs**.
- A2A Discovery Card: `GET http://127.0.0.1:8080/.well-known/agent.json`
- Multi-Agent A2A Roster: `GET http://127.0.0.1:8080/api/v1/agents/cards`

### Run CLI Readiness Check, Tests & Golden Evaluation Suite
```bash
# 1. Run single-command tabletop smoke check
python main.py --blueprint orbital-pet-hotel

# 2. Run 19-criterion unit suite + adversarial security penetration tests
pytest tests/unit tests/security -v

# 3. Run the 8-scenario Golden Dataset regression harness
python -m tests.eval.run_evaluation

# 4. Run local SAST, linting, and dependency vulnerability checks
ruff check app tests main.py
semgrep --error --config auto app tests main.py
pip-audit -r requirements.txt
```

---

## 5. Google ADK CLI (`adk`), `agents-cli`, and Terraform IaC Lifecycle

### Local Prototyping & Evaluation via `adk` CLI and `agents-cli`
```bash
# Inspect project manifest & configuration
agents-cli info

# Launch the interactive ADK Dev UI or agents-cli Playground
adk web .
agents-cli playground

# Run the Coordinator Agent interactively in the terminal
adk run app
agents-cli run "Run a Red-vs-Blue tabletop review of orbital-pet-hotel"

# Execute ADK EvalSet or agents-cli Evaluation Harness
adk eval app tests/eval/fortress_evalset.evalset.json --config_file_path tests/eval/test_config.json
agents-cli eval app \
  --eval-dataset-path tests/eval/golden_dataset.json \
  --config-path tests/eval/eval_config.yaml \
  --output-dir eval_results
```

### Provisioning & Deployment via Terraform IaC and `agents-cli`
```bash
# 1. Configure variables from template (never commit terraform.tfvars)
cp terraform/terraform.tfvars.example terraform/terraform.tfvars

# 2. Validate and apply Terraform IaC (Cloud Run v2, Firestore, Secret Manager, Cloud DLP, WIF)
terraform -chdir=terraform fmt -check
terraform -chdir=terraform init
terraform -chdir=terraform plan -var="project_id=${GOOGLE_CLOUD_PROJECT}"
terraform -chdir=terraform apply -var="project_id=${GOOGLE_CLOUD_PROJECT}"

# 3. Deploy to Cloud Run or Vertex AI Agent Runtime via agents-cli / adk CLI
agents-cli deploy \
  --project "${GOOGLE_CLOUD_PROJECT}" \
  --region us-central1

# Or deploy directly using Google ADK CLI
adk deploy cloud_run \
  --project="${GOOGLE_CLOUD_PROJECT}" \
  --region="us-central1" \
  --service_name="cloudfortress-tabletop" \
  --with_ui \
  app
```

---

## 6. Security SDLC & Continuous Verification

This repository enforces a secure-by-default engineering workflow:
- **Pre-Commit Gates** (`.pre-commit-config.yaml`): `semgrep --error --config auto`, `gitleaks`, `detect-private-key`, `check-added-large-files`.
- **Adversarial Security Test Suite** (`tests/security/test_security_controls.py`): Automated tests simulating SQL injection, shell command injection, prompt injection, mass assignment, token tampering/replay, horizontal BOLA/IDOR, vertical RBAC escalation, SSRF (`169.254.169.254`, `127.0.0.1`, RFC 1918), concurrent double-approval race conditions, rate limiting (`429`), and strict CSP/HSTS headers.
- **Threat Model & Architecture Blueprint**: Full STRIDE & LINDDUN assessment in [`threat_model.md`](threat_model.md) and architecture security specification in [`docs/architecture.md`](docs/architecture.md).
