"""Domain-specific security tabletop tools and synthetic blueprint/control catalogs."""

from app.tools.catalog import SECURITY_CONTROL_CATALOG, SYNTHETIC_BLUEPRINTS
from app.tools.security_tools import (
    apply_zero_trust_hardening_patch,
    calculate_architecture_risk_score,
    file_critical_security_finding,
    hardening_patch_hitl_tool,
    lookup_security_control_catalog,
    quarantine_compromised_workload,
    quarantine_workload_hitl_tool,
    scan_cloud_blueprint_vulnerabilities,
)

__all__ = [
    "SECURITY_CONTROL_CATALOG",
    "SYNTHETIC_BLUEPRINTS",
    "apply_zero_trust_hardening_patch",
    "calculate_architecture_risk_score",
    "file_critical_security_finding",
    "hardening_patch_hitl_tool",
    "lookup_security_control_catalog",
    "quarantine_compromised_workload",
    "quarantine_workload_hitl_tool",
    "scan_cloud_blueprint_vulnerabilities",
]
