"""End-to-end tests against the seeded sample tenant export."""

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from entra_auditor.auditor import ALL_CHECKS, AuditConfig, run_all_checks
from entra_auditor.data import load_tenant
from entra_auditor.report import render_markdown

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
AS_OF = datetime(2026, 12, 1, tzinfo=timezone.utc)


def run_samples():
    tenant = load_tenant(SAMPLES)
    findings = run_all_checks(
        tenant["users"], tenant["groups"], tenant["role_assignments"],
        tenant["auth_details"], AS_OF, AuditConfig())
    return tenant, findings


def test_sample_has_25_users():
    tenant, _ = run_samples()
    assert len(tenant["users"]) == 25


def test_every_check_triggers_at_least_once():
    _, findings = run_samples()
    counts = Counter(f.check_id for f in findings)
    for check_id in ALL_CHECKS:
        assert counts[check_id] >= 1, f"{check_id} never triggered"


def test_expected_sample_counts():
    _, findings = run_samples()
    counts = Counter(f.check_id for f in findings)
    assert counts == {
        "stale_accounts": 4,
        "enabled_never_signed_in": 3,
        "guests_with_privileged_roles": 1,
        "privileged_without_mfa": 2,
        "dormant_privileged_assignments": 1,
        "excessive_group_memberships": 1,
        "disabled_accounts_with_roles": 1,
    }
    assert len(findings) == 13


def test_clean_users_trigger_nothing():
    _, findings = run_samples()
    flagged = {f.user_id for f in findings}
    clean = {f"user-{i:03d}" for i in range(1, 13)} | {"user-023"}
    assert clean.isdisjoint(flagged)


def test_findings_sorted_by_severity():
    _, findings = run_samples()
    assert findings[0].check_id == "guests_with_privileged_roles"
    assert findings[0].severity == "critical"


def test_markdown_report_renders_with_cis_mapping():
    tenant, findings = run_samples()
    text = render_markdown(findings, as_of=AS_OF,
                           user_count=len(tenant["users"]),
                           config=AuditConfig())
    assert "Total findings: 13" in text
    assert "CIS Microsoft 365 Foundations Benchmark" in text
    for check_id in ALL_CHECKS:
        assert check_id in text
