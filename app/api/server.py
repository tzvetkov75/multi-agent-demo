"""Hardened FastAPI Server with A2A Agent Cards, HITL Endpoints, Rate Limiting & Web UI.

Security Controls Embedded (AppSec Engineer & Security Architect Directives):
- Strict HTTP Security Headers on every response: Content-Security-Policy (zero unsafe-inline),
  X-Content-Type-Options: nosniff, X-Frame-Options: DENY, Strict-Transport-Security, Referrer-Policy.
- Strict Pydantic v2 request validation (`ConfigDict(extra="forbid")`) preventing mass assignment.
- Tenant isolation headers (`X-Tenant-Id`) enforcing BOLA/IDOR ownership checks across sessions,
  memories, and HITL approval checkpoints.
- Role-Based Access Control (`X-Actor-Role`) restricting HITL approval/rejection to `SECURITY_APPROVER`.
- Sliding-window per-client rate limiter emitting `429 Too Many Requests`.
- Generic unhandled exception handler returning opaque Request IDs (zero stack trace leakage).
- Agent-to-Agent (A2A) discovery endpoints (`/.well-known/agent.json`, `/api/v1/agents/cards`).
"""

from __future__ import annotations

import threading
import time
import uuid
from collections import deque
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from app.agent import CloudFortressOrchestrator, default_orchestrator
from app.config import get_config
from app.observability.intent_outcome import audit_logger
from app.observability.pii_redaction import pii_redactor
from app.observability.tracing import trace_manager
from app.orchestration.hitl import default_hitl_gate
from app.tools.catalog import SECURITY_CONTROL_CATALOG, SYNTHETIC_BLUEPRINTS

_FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


class TabletopReviewRequest(BaseModel):
    """Strict input payload for executing a CloudFortress Tabletop review."""

    model_config = ConfigDict(extra="forbid")

    session_id: str = Field(
        default_factory=lambda: f"sess-{uuid.uuid4().hex[:12]}",
        pattern=r"^[A-Za-z0-9_-]{4,64}$",
    )
    user_query: str = Field(..., min_length=5, max_length=1500)
    blueprint_id: str = Field(default="orbital-pet-hotel", pattern=r"^[a-z0-9][a-z0-9-]{2,48}$")
    attack_profile: Literal["external_adversary", "insider_threat", "supply_chain", "all"] = "all"
    target_cidr_allowlist: str = Field(
        default="10.20.0.0/24",
        pattern=r"^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$",
    )
    request_quarantine: bool = False
    reference_spec_url: str | None = Field(default=None, max_length=500)
    human_approval_token: str | None = Field(default=None, max_length=128)


class ApprovalDecisionRequest(BaseModel):
    """Strict input payload for approving or rejecting a halted HITL action."""

    model_config = ConfigDict(extra="forbid")

    decision: Literal["approve", "reject"]
    approver_id: str = Field(default="security-approver", min_length=3, max_length=120)
    notes: str = Field(default="Reviewed blast radius and Zero-Trust controls.", max_length=400)


class SlidingWindowRateLimiter:
    """Thread-safe in-memory per-client sliding-window rate limiter."""

    def __init__(self, max_requests: int = 60, window_seconds: float = 60.0) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def allow(self, client_key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._buckets.setdefault(client_key, deque())
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                return False
            bucket.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


def _build_a2a_agent_cards() -> list[dict[str, Any]]:
    """Generate A2A Protocol Agent Cards describing the multi-agent squad."""
    return [
        {
            "name": "fortress_coordinator",
            "version": "1.0.0",
            "protocol": "a2a/1.0",
            "model_tier": "gemini-2.5-pro",
            "description": (
                "CloudFortress Tabletop Principal Security Architect Coordinator orchestrating "
                "Red-Team recon, Compliance lookup, STRIDE scoring, HITL hardening, and self-eval."
            ),
            "url": "/api/v1/tabletop/review",
            "capabilities": {
                "streaming": False,
                "hitl_resumable": True,
                "pii_redaction": True,
                "distributed_tracing": True,
            },
            "skills": [
                {"id": "tabletop-review", "name": "Cloud Security Architecture Tabletop Review"},
                {"id": "hitl-hardening", "name": "Human-Approved Zero-Trust Hardening"},
            ],
        },
        {
            "name": "red_team_adversary_agent",
            "version": "1.0.0",
            "protocol": "a2a/1.0",
            "model_tier": "gemini-2.5-flash",
            "description": "Low-latency synthetic cloud blueprint vulnerability scanner.",
            "url": "/api/v1/tabletop/review",
            "skills": [{"id": "vuln-scan", "name": "Synthetic Blueprint Vulnerability Scan"}],
        },
        {
            "name": "compliance_controls_librarian_agent",
            "version": "1.0.0",
            "protocol": "a2a/1.0",
            "model_tier": "gemini-2.5-flash",
            "description": "Maps STRIDE risks to CIS, NIST CSF, OWASP ASVS, PCI DSS, and HIPAA controls.",
            "url": "/api/v1/tabletop/review",
            "skills": [{"id": "control-lookup", "name": "Security Controls Catalog Search"}],
        },
        {
            "name": "blue_team_architect_agent",
            "version": "1.0.0",
            "protocol": "a2a/1.0",
            "model_tier": "gemini-2.5-pro",
            "description": "Synthesizes STRIDE findings, computes Fortress Defense Score, and prepares HITL patches.",
            "url": "/api/v1/tabletop/review",
            "skills": [{"id": "blue-team-plan", "name": "Zero-Trust Hardening & Risk Scoring"}],
        },
        {
            "name": "security_rubric_critic_agent",
            "version": "1.0.0",
            "protocol": "a2a/1.0",
            "model_tier": "gemini-2.5-flash",
            "description": "Constitutional self-evaluation critic verifying groundedness and zero PII leakage.",
            "url": "/api/v1/tabletop/review",
            "skills": [{"id": "self-eval", "name": "Constitutional Security Self-Evaluation"}],
        },
    ]


def create_fastapi_app(
    *,
    orchestrator: CloudFortressOrchestrator = default_orchestrator,
    rate_limit_rpm: int | None = None,
) -> FastAPI:
    """Create and configure the hardened CloudFortress Tabletop FastAPI application."""
    cfg = get_config()
    limiter = SlidingWindowRateLimiter(
        max_requests=rate_limit_rpm or cfg.rate_limit_requests_per_minute,
        window_seconds=60.0,
    )

    api = FastAPI(
        title="CloudFortress Tabletop — Multi-Agent Security Architecture Arena",
        version=cfg.service_version,
        docs_url="/api/docs",
        redoc_url=None,
    )
    api.state.rate_limiter = limiter

    if _FRONTEND_DIR.exists():
        api.mount("/static", StaticFiles(directory=str(_FRONTEND_DIR)), name="static")

    @api.middleware("http")
    async def security_headers_and_rate_limit_middleware(
        request: Request, call_next: Any
    ) -> Response:
        client_host = request.client.host if request.client else "unknown"
        tenant_key = request.headers.get("x-tenant-id", "default-tenant")
        bucket_key = f"{client_host}:{tenant_key}"

        if request.url.path.startswith("/api/") and not limiter.allow(bucket_key):
            resp = JSONResponse(
                status_code=429,
                content={
                    "status": "error",
                    "error_code": "RATE_LIMIT_EXCEEDED",
                    "message": "Too many requests. Please slow down and retry shortly.",
                },
            )
        else:
            try:
                resp = await call_next(request)
            except Exception:
                req_id = f"req-{uuid.uuid4().hex[:10]}"
                audit_logger.log_system_event(
                    event_type="UNHANDLED_API_ERROR",
                    message=f"Unhandled error trapped safely under request_id={req_id}.",
                    extra_fields={"request_id": req_id, "path": request.url.path},
                )
                resp = JSONResponse(
                    status_code=500,
                    content={
                        "status": "error",
                        "error_code": "INTERNAL_SERVER_ERROR",
                        "message": f"An unexpected error occurred. Request ID: {req_id}",
                    },
                )

        # Mandatory Defense-in-Depth HTTP Security Headers
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none';"
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"
        resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        return resp

    @api.get("/", include_in_schema=False)
    async def serve_arena_ui() -> Response:
        index_path = _FRONTEND_DIR / "index.html"
        if index_path.exists():
            return FileResponse(str(index_path))
        return JSONResponse({"service": cfg.service_name, "status": "ok"})

    @api.get("/healthz")
    async def health_check() -> dict[str, str]:
        return {"status": "healthy", "service": cfg.service_name, "version": cfg.service_version}

    @api.get("/.well-known/agent.json")
    async def well_known_agent_card() -> dict[str, Any]:
        return _build_a2a_agent_cards()[0]

    @api.get("/api/v1/agents/cards")
    async def list_a2a_agent_cards() -> dict[str, Any]:
        return {"protocol": "a2a/1.0", "agents": _build_a2a_agent_cards()}

    @api.get("/api/v1/blueprints")
    async def list_synthetic_blueprints() -> dict[str, Any]:
        blueprints = [
            {
                "blueprint_id": bid,
                "startup_name": data["startup_name"],
                "domain_theme": data["domain_theme"],
                "architecture_summary": data["architecture_summary"],
                "dungeon_threat_level": data["dungeon_threat_level"],
                "vulnerability_count": len(data["findings"]),
            }
            for bid, data in SYNTHETIC_BLUEPRINTS.items()
        ]
        controls = [c.model_dump() for c in SECURITY_CONTROL_CATALOG]
        return {"blueprints": blueprints, "controls": controls}

    @api.post("/api/v1/tabletop/review")
    async def execute_tabletop_review(
        payload: TabletopReviewRequest,
        x_tenant_id: str = Header(default="default-tenant", min_length=2, max_length=64),
    ) -> dict[str, Any]:
        result = await orchestrator.run_tabletop_review(
            session_id=payload.session_id,
            tenant_id=x_tenant_id.strip(),
            user_query=payload.user_query,
            blueprint_id=payload.blueprint_id,
            attack_profile=payload.attack_profile,
            target_cidr_allowlist=payload.target_cidr_allowlist,
            request_quarantine=payload.request_quarantine,
            reference_spec_url=payload.reference_spec_url,
            human_approval_token=payload.human_approval_token,
        )
        return result

    @api.get("/api/v1/approvals")
    async def list_pending_approvals(
        x_tenant_id: str = Header(default="default-tenant", min_length=2, max_length=64),
    ) -> dict[str, Any]:
        return {"approvals": default_hitl_gate.list_requests_for_tenant(x_tenant_id.strip())}

    @api.post("/api/v1/approvals/{approval_request_id}")
    async def decide_hitl_approval(
        approval_request_id: str,
        body: ApprovalDecisionRequest,
        x_tenant_id: str = Header(default="default-tenant", min_length=2, max_length=64),
        x_actor_role: str = Header(default="VIEWER", min_length=3, max_length=32),
    ) -> dict[str, Any]:
        role = x_actor_role.strip().upper()
        tenant = x_tenant_id.strip()

        if body.decision == "approve":
            ok, reason, token = default_hitl_gate.approve_request(
                approval_request_id=approval_request_id,
                tenant_id=tenant,
                approver_id=body.approver_id,
                approver_role=role,
            )
            if not ok:
                status_code = 403 if reason == "FORBIDDEN_ROLE" else (404 if reason == "NOT_FOUND" else 409)
                raise HTTPException(
                    status_code=status_code,
                    detail={"error_code": reason, "message": f"Approval failed: {reason}"},
                )
            return {
                "status": "approved",
                "approval_request_id": approval_request_id,
                "human_approval_token": token,
                "notes": pii_redactor.redact_text(body.notes),
            }

        ok, reason = default_hitl_gate.reject_request(
            approval_request_id=approval_request_id,
            tenant_id=tenant,
            approver_id=body.approver_id,
            approver_role=role,
        )
        if not ok:
            status_code = 403 if reason == "FORBIDDEN_ROLE" else (404 if reason == "NOT_FOUND" else 409)
            raise HTTPException(
                status_code=status_code,
                detail={"error_code": reason, "message": f"Rejection failed: {reason}"},
            )
        return {
            "status": "rejected",
            "approval_request_id": approval_request_id,
            "notes": pii_redactor.redact_text(body.notes),
        }

    @api.get("/api/v1/memories")
    async def search_tenant_memories(
        query: str = "orbital security",
        x_tenant_id: str = Header(default="default-tenant", min_length=2, max_length=64),
    ) -> dict[str, Any]:
        memories = orchestrator.memory_store.retrieve_relevant_memories(
            tenant_id=x_tenant_id.strip(),
            query=query[:200],
            top_k=5,
        )
        return {"tenant_id": x_tenant_id.strip(), "memories": memories}

    @api.get("/api/v1/observability/snapshot")
    async def observability_snapshot() -> dict[str, Any]:
        return {
            "audit_events": audit_logger.get_audit_trail()[-20:],
            "trace_spans": trace_manager.get_recorded_spans()[-20:],
        }

    return api


fastapi_app = create_fastapi_app()
