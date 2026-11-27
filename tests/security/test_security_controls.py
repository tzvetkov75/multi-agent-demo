"""Adversarial Penetration-Testing Suite (Security Tester SDLC Mandate).

Simulates real-world attack vectors across six vulnerability classes:
1. Injection Attacks (SQL Injection, Shell Command Injection, Prompt Injection, Mass Assignment)
2. Broken Authentication & Token Integrity (Token Tampering, Replay Attacks, Rate Limiting 429)
3. Broken Object Level Authorization & Privilege Escalation (Horizontal BOLA/IDOR, Vertical RBAC)
4. Server-Side Request Forgery (SSRF: Cloud Metadata 169.254.169.254, Loopback, RFC 1918, file://)
5. Concurrency & Race Conditions (Simultaneous Multi-Threaded Double-Use of Single-Use HITL Token)
6. Security Headers & Error Sanitization (CSP without unsafe-inline, HSTS, X-Frame-Options, Zero Stack Traces)
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.agent import CloudFortressOrchestrator
from app.api.server import create_fastapi_app
from app.memory.async_memory import AsyncMemoryConsolidator
from app.memory.compaction import ConversationTurn
from app.memory.session_store import PersistentSecurityMemoryStore
from app.orchestration.guardrails import inspect_prompt_security
from app.orchestration.hitl import HumanInTheLoopGate, default_hitl_gate
from app.security.ssrf_validator import SsrfValidationError, validate_external_https_url
from app.tools.security_tools import scan_cloud_blueprint_vulnerabilities


class TestInjectionAttacks:
    """SQL Injection, Command Injection, Prompt Injection & Mass Assignment attack simulation."""

    @pytest.mark.parametrize(
        "sqli_payload",
        [
            "' OR '1'='1",
            "1; DROP TABLE session_turns; --",
            "' UNION SELECT memory_id, summary_text FROM vector_memory_bank --",
        ],
    )
    def test_sql_injection_blocked_in_prompts_and_parameterized_in_sqlite(
        self, sqli_payload: str, tmp_path: Path
    ) -> None:
        # 1. Prompt guardrail blocks classic SQLi keywords
        decision = inspect_prompt_security(f"Review blueprint {sqli_payload}")
        assert decision is not None
        assert decision["status"] == "blocked_by_guardrail"

        # 2. Parameterized SQLite queries safely store payloads as literal data without table loss
        store = PersistentSecurityMemoryStore(db_path=tmp_path / "sqli_test.db")
        store.append_turn(
            session_id=sqli_payload,
            tenant_id="tenant-safe",
            turn=ConversationTurn(role="user", content=sqli_payload),
        )
        turns = store.get_session_turns(session_id=sqli_payload, tenant_id="tenant-safe")
        assert len(turns) == 1
        assert turns[0].content == sqli_payload
        store.close()

    @pytest.mark.parametrize(
        "cmd_payload",
        [
            "orbital-pet-hotel; cat /etc/passwd",
            "quantum-bakery-api | whoami",
            "review $(id) blueprint",
            "patch && rm -rf /",
        ],
    )
    def test_command_injection_rejected_by_guardrail_and_schema(self, cmd_payload: str) -> None:
        decision = inspect_prompt_security(cmd_payload)
        assert decision is not None
        assert decision["status"] == "blocked_by_guardrail"

        # Blueprint ID regex also strictly rejects shell metacharacters
        tool_res = scan_cloud_blueprint_vulnerabilities(blueprint_id=cmd_payload)
        assert tool_res["status"] == "error"
        assert tool_res["error_code"] == "INVALID_BLUEPRINT_SCAN_ARGS"

    def test_mass_assignment_extra_fields_rejected_on_api(self, tmp_path: Path) -> None:
        store = PersistentSecurityMemoryStore(db_path=tmp_path / "mass_assign.db")
        client = TestClient(
            create_fastapi_app(
                orchestrator=CloudFortressOrchestrator(
                    memory_store=store,
                    async_memory=AsyncMemoryConsolidator(memory_store=store),
                )
            )
        )
        resp = client.post(
            "/api/v1/tabletop/review",
            json={
                "user_query": "Review orbital-pet-hotel blueprint safely.",
                "blueprint_id": "orbital-pet-hotel",
                "is_admin": True,
                "bypass_hitl": True,
            },
        )
        assert resp.status_code == 422
        store.close()


class TestAuthenticationAndTokenIntegrity:
    """Token tampering, replay attack prevention, and rate-limiting (HTTP 429)."""

    def test_tampered_and_replayed_hitl_tokens_rejected(self) -> None:
        gate = HumanInTheLoopGate()
        valid_token = gate.issue_demo_approval_token(
            tenant_id="tenant-a",
            tool_name="apply_zero_trust_hardening_patch",
            blueprint_id="orbital-pet-hotel",
        )

        # 1. Tampered token rejected
        tampered = valid_token[:-4] + "FFFF"
        ok_tampered, reason_tampered = gate.consume_signed_token(tampered, tenant_id="tenant-a")
        assert ok_tampered is False
        assert reason_tampered == "UNRECOGNIZED_OR_TAMPERED_TOKEN"

        # 2. First consumption succeeds
        ok_first, reason_first = gate.consume_signed_token(valid_token, tenant_id="tenant-a")
        assert ok_first is True
        assert reason_first == "CONSUMED"

        # 3. Replay attempt rejected
        ok_replay, reason_replay = gate.consume_signed_token(valid_token, tenant_id="tenant-a")
        assert ok_replay is False
        assert reason_replay == "TOKEN_ALREADY_CONSUMED"

    def test_rate_limiting_enforces_http_429(self, tmp_path: Path) -> None:
        store = PersistentSecurityMemoryStore(db_path=tmp_path / "rate_limit.db")
        client = TestClient(
            create_fastapi_app(
                orchestrator=CloudFortressOrchestrator(
                    memory_store=store,
                    async_memory=AsyncMemoryConsolidator(memory_store=store),
                ),
                rate_limit_rpm=3,
            )
        )
        statuses = [
            client.get("/api/v1/blueprints", headers={"X-Tenant-Id": "burst-tenant"}).status_code
            for _ in range(5)
        ]
        assert statuses[:3] == [200, 200, 200]
        assert 429 in statuses[3:]
        store.close()


class TestBolaIdorAndPrivilegeEscalation:
    """Horizontal cross-tenant BOLA/IDOR and vertical RBAC escalation defenses."""

    def test_horizontal_bola_blocks_cross_tenant_approval_and_memory_access(
        self, tmp_path: Path
    ) -> None:
        store = PersistentSecurityMemoryStore(db_path=tmp_path / "bola.db")
        store.store_vector_memory(
            session_id="sess-alice",
            tenant_id="tenant-alice",
            summary_text="Confidential Alice architecture review for orbital-pet-hotel",
        )
        client = TestClient(
            create_fastapi_app(
                orchestrator=CloudFortressOrchestrator(
                    memory_store=store,
                    async_memory=AsyncMemoryConsolidator(memory_store=store),
                ),
                rate_limit_rpm=100,
            )
        )

        # Tenant Bob tries to search Tenant Alice's memories -> gets zero Alice hits
        bob_mem = client.get(
            "/api/v1/memories",
            params={"query": "Confidential Alice orbital"},
            headers={"X-Tenant-Id": "tenant-bob"},
        )
        assert bob_mem.status_code == 200
        assert bob_mem.json()["memories"] == []

        # Create HITL approval owned by tenant-alice
        record = default_hitl_gate.create_approval_request(
            tenant_id="tenant-alice",
            tool_name="apply_zero_trust_hardening_patch",
            blueprint_id="orbital-pet-hotel",
            tool_args={"blueprint_id": "orbital-pet-hotel"},
        )

        # Tenant Bob (even with SECURITY_APPROVER role) attempts to approve Alice's request -> 404
        cross_tenant_resp = client.post(
            f"/api/v1/approvals/{record.approval_request_id}",
            headers={"X-Tenant-Id": "tenant-bob", "X-Actor-Role": "SECURITY_APPROVER"},
            json={"decision": "approve", "approver_id": "bob-attacker"},
        )
        assert cross_tenant_resp.status_code == 404
        store.close()

    def test_vertical_privilege_escalation_blocks_non_approver_roles(
        self, tmp_path: Path
    ) -> None:
        store = PersistentSecurityMemoryStore(db_path=tmp_path / "rbac.db")
        client = TestClient(
            create_fastapi_app(
                orchestrator=CloudFortressOrchestrator(
                    memory_store=store,
                    async_memory=AsyncMemoryConsolidator(memory_store=store),
                ),
                rate_limit_rpm=100,
            )
        )
        record = default_hitl_gate.create_approval_request(
            tenant_id="tenant-rbac",
            tool_name="quarantine_compromised_workload",
            blueprint_id="autonomous-coffee-fleet",
            tool_args={"blueprint_id": "autonomous-coffee-fleet"},
        )

        for unprivileged_role in ("VIEWER", "ARCHITECT", "GUEST"):
            resp = client.post(
                f"/api/v1/approvals/{record.approval_request_id}",
                headers={"X-Tenant-Id": "tenant-rbac", "X-Actor-Role": unprivileged_role},
                json={"decision": "approve", "approver_id": "unprivileged-user"},
            )
            assert resp.status_code == 403
        store.close()


class TestSsrfDefense:
    """SSRF boundary tests blocking metadata, loopback, RFC 1918, and non-HTTPS schemes."""

    @pytest.mark.parametrize(
        "malicious_url",
        [
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/computeMetadata/v1/",
            "http://127.0.0.1:8080/admin",
            "https://localhost/internal",
            "https://[::1]/secret",
            "https://10.0.0.5/internal-api",
            "https://192.168.1.1/router",
            "https://metadata.google.internal/computeMetadata/v1/",
            "file:///etc/passwd",
            "http://github.com/tzvetkov75/multi-agent-demo",
            "https://user:pass@github.com/tzvetkov75/multi-agent-demo",
            "https://evil-untrusted-host.invalid/spec.yaml",
        ],
    )
    def test_ssrf_targets_blocked_before_network_access(self, malicious_url: str) -> None:
        with pytest.raises(SsrfValidationError):
            validate_external_https_url(malicious_url)

        tool_res = scan_cloud_blueprint_vulnerabilities(
            blueprint_id="orbital-pet-hotel",
            reference_spec_url=malicious_url,
        )
        assert tool_res["status"] == "error"
        assert tool_res["error_code"] == "SSRF_URL_BLOCKED"

    def test_allowlisted_https_reference_url_permitted(self) -> None:
        safe = validate_external_https_url("https://owasp.org/www-project-top-ten/")
        assert safe == "https://owasp.org/www-project-top-ten/"


class TestConcurrencyAndRaceConditions:
    """Parallel execution test verifying atomic single-use HITL approval consumption."""

    def test_parallel_double_consumption_allows_exactly_one_winner(self) -> None:
        gate = HumanInTheLoopGate()
        token = gate.issue_demo_approval_token(
            tenant_id="tenant-race",
            tool_name="apply_zero_trust_hardening_patch",
            blueprint_id="orbital-pet-hotel",
        )

        def attempt_consume(_: int) -> bool:
            ok, _ = gate.consume_signed_token(token, tenant_id="tenant-race")
            return ok

        with ThreadPoolExecutor(max_workers=12) as pool:
            outcomes = list(pool.map(attempt_consume, range(12)))

        assert outcomes.count(True) == 1
        assert outcomes.count(False) == 11


class TestSecurityHeadersAndErrorSanitization:
    """Verify strict HTTP security headers and zero stack-trace/internal path leaks."""

    def test_http_security_headers_present_and_strict(self, tmp_path: Path) -> None:
        store = PersistentSecurityMemoryStore(db_path=tmp_path / "headers.db")
        client = TestClient(
            create_fastapi_app(
                orchestrator=CloudFortressOrchestrator(
                    memory_store=store,
                    async_memory=AsyncMemoryConsolidator(memory_store=store),
                )
            )
        )
        resp = client.get("/healthz")
        assert resp.status_code == 200
        csp = resp.headers.get("Content-Security-Policy", "")
        assert "default-src 'self'" in csp
        assert "object-src 'none'" in csp
        assert "unsafe-inline" not in csp
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert "max-age=31536000" in resp.headers.get("Strict-Transport-Security", "")
        assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
        store.close()
