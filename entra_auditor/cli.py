"""Command line interface.

Example (offline demo, from the repository root):

    python -m entra_auditor --data-dir samples --as-of 2026-12-01 \
        --output-dir out
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone

from .auditor import AuditConfig, run_all_checks
from .data import load_tenant
from .report import write_csv, write_markdown


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Audit an Entra ID tenant export for access hygiene.")
    parser.add_argument("--data-dir", required=True,
                        help="Directory of Graph-shaped JSON export files.")
    parser.add_argument("--output-dir", default="out",
                        help="Where to write findings.csv and report.md "
                             "(default: out).")
    parser.add_argument("--as-of", default=None,
                        help="Review date, YYYY-MM-DD. Defaults to today "
                             "(UTC). Pass the export date for reproducible "
                             "results on sample data.")
    parser.add_argument("--stale-days", type=int, default=90,
                        help="Days without sign-in before an account is "
                             "stale (default: 90).")
    parser.add_argument("--group-threshold", type=int, default=20,
                        help="Group memberships above this count are "
                             "flagged for review (default: 20).")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    if args.as_of:
        as_of = datetime.fromisoformat(args.as_of).replace(
            tzinfo=timezone.utc)
    else:
        as_of = datetime.now(timezone.utc)
    config = AuditConfig(stale_days=args.stale_days,
                         group_membership_threshold=args.group_threshold)
    tenant = load_tenant(args.data_dir)
    findings = run_all_checks(
        tenant["users"], tenant["groups"], tenant["role_assignments"],
        tenant["auth_details"], as_of, config)
    csv_path = write_csv(findings, f"{args.output_dir}/findings.csv")
    md_path = write_markdown(
        findings, f"{args.output_dir}/report.md",
        as_of=as_of, user_count=len(tenant["users"]), config=config)
    counts = Counter(f.check_id for f in findings)
    print(f"Users audited: {len(tenant['users'])}")
    print(f"Findings: {len(findings)}")
    for check_id in sorted(counts):
        print(f"  {check_id}: {counts[check_id]}")
    print(f"Wrote {csv_path}")
    print(f"Wrote {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
