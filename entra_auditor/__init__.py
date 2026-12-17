"""Entra ID Access Review and Hygiene Auditor (offline, Graph-shaped data)."""

from .auditor import AuditConfig, Finding, run_all_checks

__all__ = ["AuditConfig", "Finding", "run_all_checks"]
__version__ = "0.1.0"
