"""Hardened FastAPI, A2A Agent Card, and Tabletop Web UI Server Package."""

from app.api.server import create_fastapi_app, fastapi_app

__all__ = ["create_fastapi_app", "fastapi_app"]
