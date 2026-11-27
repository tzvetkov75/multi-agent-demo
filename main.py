"""CloudFortress Tabletop CLI & FastAPI/A2A Server Entrypoint.

Usage:
    # Run an end-to-end local tabletop readiness check
    python main.py

    # Launch the hardened FastAPI + A2A + Interactive Tabletop Arena UI
    python main.py --serve --host 127.0.0.1 --port 8080
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

import uvicorn

from app.agent import default_orchestrator
from app.observability.logging import structured_logger


async def _run_smoke_demo(blueprint_id: str) -> int:
    result = await default_orchestrator.run_tabletop_review(
        session_id="cli-smoke-session",
        tenant_id="demo-tenant",
        user_query=f"Run a full Red-vs-Blue security architecture review on {blueprint_id}.",
        blueprint_id=blueprint_id,
    )
    await default_orchestrator.async_memory.flush_background_tasks()
    structured_logger.info(
        "CLI tabletop smoke check completed.",
        extra={"blueprint_id": blueprint_id, "status": result.get("status")},
    )
    sys.stdout.write(
        json.dumps(
            {
                "status": result.get("status"),
                "models_used": result.get("models_used"),
                "risk_score": result.get("risk_score"),
                "finding_ticket": result.get("finding_ticket"),
                "hardening_action": result.get("hardening_action"),
                "self_evaluation": result.get("self_evaluation"),
                "final_report": result.get("final_report"),
            },
            indent=2,
        )
        + "\n"
    )
    return 0 if result.get("status") == "success" else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="CloudFortress Tabletop Multi-Agent CLI")
    parser.add_argument("--serve", action="store_true", help="Run the FastAPI + A2A Web UI server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080)")
    parser.add_argument(
        "--blueprint",
        default="orbital-pet-hotel",
        help="Synthetic blueprint ID for CLI smoke demo",
    )
    args = parser.parse_args()

    if args.serve:
        uvicorn.run("app.api.server:fastapi_app", host=args.host, port=args.port, reload=False)
        return 0

    return asyncio.run(_run_smoke_demo(args.blueprint))


if __name__ == "__main__":
    raise SystemExit(main())
