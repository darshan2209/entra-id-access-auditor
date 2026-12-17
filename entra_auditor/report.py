"""Write the CSV reviewer sheet and the Markdown summary report."""

from __future__ import annotations

import csv
from collections import Counter
from pathlib import Path

from .auditor import ALL_CHECKS, CIS_SECTIONS

CSV_FIELDS = [
    "check_id", "severity", "user_principal_name", "display_name",
    "user_id", "detail", "cis_benchmark_area",
]


def write_csv(findings, path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for finding in findings:
            writer.writerow(finding.as_row())
    return path


def render_markdown(findings, *, as_of, user_count, config) -> str:
    by_check = Counter(f.check_id for f in findings)
    by_severity = Counter(f.severity for f in findings)
    lines = [
        "# Entra ID Access Review - Summary Report",
        "",
        f"- Review date (as of): {as_of.date().isoformat()}",
        f"- Users in export: {user_count}",
        f"- Total findings: {len(findings)}",
        f"- Stale threshold: {config.stale_days} days",
        f"- Group membership review threshold: "
        f"{config.group_membership_threshold} groups",
        "",
        "## Findings by severity",
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    for severity in ("critical", "high", "medium", "low"):
        if by_severity.get(severity):
            lines.append(f"| {severity} | {by_severity[severity]} |")
    lines += [
        "",
        "## Findings by check",
        "",
        "| Check | Findings | CIS Microsoft 365 Foundations Benchmark area |",
        "|---|---|---|",
    ]
    for check_id in ALL_CHECKS:
        lines.append(
            f"| {check_id} | {by_check.get(check_id, 0)} | "
            f"{CIS_SECTIONS[check_id]} |"
        )
    lines += ["", "## Findings", ""]
    if not findings:
        lines.append("No findings.")
    for finding in findings:
        lines.append(
            f"- **{finding.severity}** `{finding.check_id}` - "
            f"{finding.display_name} ({finding.user_principal_name}): "
            f"{finding.detail}"
        )
    lines += [
        "",
        "## Notes and limitations",
        "",
        "- This report is only as complete as the export it was run on. "
        "In particular, `signInActivity` in Microsoft Graph requires an "
        "Entra ID P1/P2 licence and the AuditLog.Read.All permission in a "
        "live tenant; an export without it makes active accounts look "
        "like they never signed in.",
        "- Group membership counts cover only the groups present in the "
        "export, including nested/dynamic membership only if the export "
        "expanded it.",
        "- A finding is a review candidate, not proof of misuse. Break-glass "
        "accounts, service accounts and just-in-time (PIM) assignments are "
        "common legitimate explanations and should be confirmed with the "
        "account owner.",
        "- CIS mapping uses benchmark section/topic names only. Control "
        "numbering differs between benchmark versions, so no specific "
        "numbered control IDs are claimed.",
        "",
    ]
    return "\n".join(lines)


def write_markdown(findings, path, **kwargs) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_markdown(findings, **kwargs), encoding="utf-8")
    return path
