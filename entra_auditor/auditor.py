"""Core audit logic.

Everything in this module works offline on plain dictionaries shaped like
Microsoft Graph API responses (a JSON object with a ``value`` list, or a bare
list). No network access, no third-party packages: standard library only.

Graph shapes assumed
---------------------
users (GET /users?$select=...,signInActivity)
    id, displayName, userPrincipalName, userType ("Member"/"Guest"),
    accountEnabled, createdDateTime,
    signInActivity { lastSignInDateTime, lastNonInteractiveSignInDateTime }
    ``signInActivity`` may be missing entirely, null, or contain null fields.
    All of those are handled and treated as "no recorded sign-in".

directory role assignments (GET /roleManagement/directory/roleAssignments)
    id, principalId, roleDefinitionId, directoryScopeId,
    roleDefinition { id, displayName }

groups (GET /groups, with members expanded or supplied per group)
    id, displayName, members [ {id, ...}, ... ]  (or memberIds [str, ...])

authentication method registration details
    (GET /reports/authenticationMethods/userRegistrationDetails)
    id, userPrincipalName, isMfaRegistered, isMfaCapable, methodsRegistered
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

# Directory roles treated as privileged for this auditor. Matching is
# case-insensitive on the role definition display name.
PRIVILEGED_ROLES = {
    "global administrator",
    "privileged role administrator",
    "privileged authentication administrator",
    "security administrator",
    "user administrator",
    "exchange administrator",
    "sharepoint administrator",
    "conditional access administrator",
    "application administrator",
    "cloud application administrator",
    "identity governance administrator",
    "helpdesk administrator",
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# CIS Microsoft 365 Foundations Benchmark mapping.
# Only benchmark *section / topic names* are used, not specific numbered
# control IDs: numbering changes between benchmark versions, and this tool
# was not validated against a licensed copy of a specific version.
CIS_SECTIONS = {
    "stale_accounts": "Account management: review and disable unused accounts",
    "enabled_never_signed_in": "Account management: review and disable unused accounts",
    "guests_with_privileged_roles": (
        "Account management / external collaboration: restrict guest access "
        "and privileged role assignment"
    ),
    "privileged_without_mfa": (
        "Authentication: require multi-factor authentication for "
        "administrative / privileged users"
    ),
    "dormant_privileged_assignments": (
        "Account management: regularly review privileged role assignments "
        "(access reviews)"
    ),
    "excessive_group_memberships": (
        "Account management: regularly review group memberships and access"
    ),
    "disabled_accounts_with_roles": (
        "Account management: remove role assignments when accounts are disabled"
    ),
}


@dataclass(frozen=True)
class AuditConfig:
    stale_days: int = 90
    group_membership_threshold: int = 20


@dataclass
class Finding:
    check_id: str
    severity: str  # critical | high | medium | low
    user_id: str
    user_principal_name: str
    display_name: str
    detail: str

    @property
    def cis_section(self) -> str:
        return CIS_SECTIONS.get(self.check_id, "")

    def as_row(self) -> dict:
        return {
            "check_id": self.check_id,
            "severity": self.severity,
            "user_principal_name": self.user_principal_name,
            "display_name": self.display_name,
            "user_id": self.user_id,
            "detail": self.detail,
            "cis_benchmark_area": self.cis_section,
        }


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def parse_datetime(value):
    """Parse an ISO-8601 Graph timestamp. Return None for missing/bad input."""
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def last_sign_in(user: dict):
    """Most recent recorded sign-in, or None if there is none recorded.

    Handles: no ``signInActivity`` key, ``signInActivity: null``, and a
    ``signInActivity`` object whose date fields are both null/missing.
    """
    activity = user.get("signInActivity")
    if not isinstance(activity, dict):
        return None
    candidates = [
        parse_datetime(activity.get("lastSignInDateTime")),
        parse_datetime(activity.get("lastNonInteractiveSignInDateTime")),
    ]
    present = [c for c in candidates if c is not None]
    return max(present) if present else None


def is_guest(user: dict) -> bool:
    """True when Graph userType is Guest (case-insensitive, whitespace-safe)."""
    return str(user.get("userType") or "").strip().lower() == "guest"


def role_name(assignment: dict) -> str:
    definition = assignment.get("roleDefinition")
    if isinstance(definition, dict) and definition.get("displayName"):
        return str(definition["displayName"])
    return str(assignment.get("roleDefinitionId") or "unknown role")


def assignments_by_principal(role_assignments):
    result = {}
    for assignment in role_assignments or []:
        principal = assignment.get("principalId")
        if principal:
            result.setdefault(principal, []).append(assignment)
    return result


def privileged_assignments_by_principal(role_assignments):
    result = {}
    for principal, items in assignments_by_principal(role_assignments).items():
        privileged = [
            a for a in items if role_name(a).strip().lower() in PRIVILEGED_ROLES
        ]
        if privileged:
            result[principal] = privileged
    return result


def group_membership_counts(groups):
    """Return {user_id: (count, [group display names])} from group members."""
    counts = {}
    for group in groups or []:
        name = group.get("displayName") or group.get("id") or "unknown group"
        member_ids = []
        for member in group.get("members") or []:
            if isinstance(member, dict) and member.get("id"):
                member_ids.append(member["id"])
            elif isinstance(member, str):
                member_ids.append(member)
        member_ids.extend(group.get("memberIds") or [])
        for user_id in set(member_ids):
            count, names = counts.get(user_id, (0, []))
            counts[user_id] = (count + 1, names + [name])
    return counts


def mfa_registered_map(auth_details):
    """Return {user_id_or_upn_lower: bool isMfaRegistered}."""
    result = {}
    for entry in auth_details or []:
        registered = bool(entry.get("isMfaRegistered"))
        if entry.get("id"):
            result[entry["id"]] = registered
        upn = entry.get("userPrincipalName")
        if upn:
            result[str(upn).lower()] = registered
    return result


def _finding(check_id, severity, user, detail):
    return Finding(
        check_id=check_id,
        severity=severity,
        user_id=str(user.get("id") or ""),
        user_principal_name=str(user.get("userPrincipalName") or ""),
        display_name=str(user.get("displayName") or ""),
        detail=detail,
    )


def _users_by_id(users):
    return {u.get("id"): u for u in users or [] if u.get("id")}


# --------------------------------------------------------------------------
# Checks (one function per check)
# --------------------------------------------------------------------------

def check_stale_accounts(users, as_of, config: AuditConfig):
    """Enabled accounts whose last sign-in is older than the threshold."""
    findings = []
    for user in users or []:
        if not user.get("accountEnabled"):
            continue
        seen = last_sign_in(user)
        if seen is None:
            continue  # covered by enabled_never_signed_in
        age = (as_of - seen).days
        if age > config.stale_days:
            findings.append(_finding(
                "stale_accounts", "medium", user,
                f"Enabled account last signed in {seen.date().isoformat()} "
                f"({age} days before the review date, threshold "
                f"{config.stale_days} days).",
            ))
    return findings


def check_enabled_never_signed_in(users, as_of, config: AuditConfig):
    """Enabled accounts with no recorded sign-in at all."""
    findings = []
    for user in users or []:
        if not user.get("accountEnabled"):
            continue
        if last_sign_in(user) is None:
            created = parse_datetime(user.get("createdDateTime"))
            created_text = (
                f" Created {created.date().isoformat()}." if created else ""
            )
            findings.append(_finding(
                "enabled_never_signed_in", "medium", user,
                "Enabled account has no recorded sign-in activity."
                + created_text,
            ))
    return findings


def check_guests_with_privileged_roles(users, role_assignments, as_of, config):
    """Guest users (userType=Guest) holding a privileged directory role."""
    findings = []
    privileged = privileged_assignments_by_principal(role_assignments)
    by_id = _users_by_id(users)
    for principal_id, items in privileged.items():
        user = by_id.get(principal_id)
        if user is None or not is_guest(user):
            continue
        roles = ", ".join(sorted(role_name(a) for a in items))
        findings.append(_finding(
            "guests_with_privileged_roles", "critical", user,
            f"Guest account holds privileged directory role(s): {roles}.",
        ))
    return findings


def check_privileged_without_mfa(users, role_assignments, auth_details,
                                 as_of, config):
    """Privileged role holders with no registered MFA method.

    A holder with no registration record at all is also flagged: from the
    export alone there is no evidence of a registered method.
    """
    findings = []
    privileged = privileged_assignments_by_principal(role_assignments)
    registered = mfa_registered_map(auth_details)
    by_id = _users_by_id(users)
    for principal_id, items in privileged.items():
        user = by_id.get(principal_id)
        if user is None:
            continue
        is_registered = registered.get(
            principal_id,
            registered.get(str(user.get("userPrincipalName") or "").lower()),
        )
        if is_registered:
            continue
        roles = ", ".join(sorted(role_name(a) for a in items))
        reason = (
            "no MFA registration record in the export"
            if is_registered is None
            else "isMfaRegistered is false"
        )
        findings.append(_finding(
            "privileged_without_mfa", "high", user,
            f"Holds privileged role(s) {roles} but {reason}.",
        ))
    return findings


def check_dormant_privileged_assignments(users, role_assignments,
                                         as_of, config):
    """Privileged assignments whose holder has not signed in recently."""
    findings = []
    privileged = privileged_assignments_by_principal(role_assignments)
    by_id = _users_by_id(users)
    for principal_id, items in privileged.items():
        user = by_id.get(principal_id)
        if user is None:
            continue
        roles = ", ".join(sorted(role_name(a) for a in items))
        seen = last_sign_in(user)
        if seen is None:
            detail = (
                f"Privileged role(s) {roles} held by an account with no "
                "recorded sign-in."
            )
        elif (as_of - seen).days > config.stale_days:
            detail = (
                f"Privileged role(s) {roles} not exercised recently: last "
                f"sign-in {seen.date().isoformat()} "
                f"({(as_of - seen).days} days before the review date)."
            )
        else:
            continue
        findings.append(_finding(
            "dormant_privileged_assignments", "high", user, detail))
    return findings


def check_excessive_group_memberships(users, groups, as_of, config):
    """Users in more groups than the review threshold (review candidate)."""
    findings = []
    counts = group_membership_counts(groups)
    by_id = _users_by_id(users)
    for user_id, (count, names) in counts.items():
        if count <= config.group_membership_threshold:
            continue
        user = by_id.get(user_id)
        if user is None:
            continue
        findings.append(_finding(
            "excessive_group_memberships", "low", user,
            f"Member of {count} groups (review threshold "
            f"{config.group_membership_threshold}). Review whether all "
            "memberships are still needed.",
        ))
    return findings


def check_disabled_accounts_with_roles(users, role_assignments, as_of, config):
    """Disabled accounts that still hold any directory role assignment."""
    findings = []
    by_principal = assignments_by_principal(role_assignments)
    for user in users or []:
        if user.get("accountEnabled"):
            continue
        items = by_principal.get(user.get("id")) or []
        if not items:
            continue
        roles = ", ".join(sorted(role_name(a) for a in items))
        findings.append(_finding(
            "disabled_accounts_with_roles", "high", user,
            f"Account is disabled but still holds directory role(s): {roles}.",
        ))
    return findings


ALL_CHECKS = (
    "stale_accounts",
    "enabled_never_signed_in",
    "guests_with_privileged_roles",
    "privileged_without_mfa",
    "dormant_privileged_assignments",
    "excessive_group_memberships",
    "disabled_accounts_with_roles",
)


def run_all_checks(users, groups, role_assignments, auth_details,
                   as_of, config: AuditConfig | None = None):
    """Run every check and return findings sorted by severity, then user."""
    config = config or AuditConfig()
    if as_of.tzinfo is None:
        as_of = as_of.replace(tzinfo=timezone.utc)
    findings = []
    findings += check_stale_accounts(users, as_of, config)
    findings += check_enabled_never_signed_in(users, as_of, config)
    findings += check_guests_with_privileged_roles(
        users, role_assignments, as_of, config)
    findings += check_privileged_without_mfa(
        users, role_assignments, auth_details, as_of, config)
    findings += check_dormant_privileged_assignments(
        users, role_assignments, as_of, config)
    findings += check_excessive_group_memberships(users, groups, as_of, config)
    findings += check_disabled_accounts_with_roles(
        users, role_assignments, as_of, config)
    findings.sort(key=lambda f: (
        SEVERITY_ORDER.get(f.severity, 99),
        f.check_id,
        f.user_principal_name.lower(),
    ))
    return findings
