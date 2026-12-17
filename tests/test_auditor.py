"""Unit tests per check, plus edge cases for Graph data quirks."""

from datetime import datetime, timezone

import pytest

from entra_auditor.auditor import (
    AuditConfig,
    check_disabled_accounts_with_roles,
    check_dormant_privileged_assignments,
    check_enabled_never_signed_in,
    check_excessive_group_memberships,
    check_guests_with_privileged_roles,
    check_privileged_without_mfa,
    check_stale_accounts,
    is_guest,
    last_sign_in,
)

AS_OF = datetime(2026, 12, 1, tzinfo=timezone.utc)
CONFIG = AuditConfig(stale_days=90, group_membership_threshold=20)
RECENT = "2026-11-24T09:15:00Z"
OLD = "2026-06-15T10:00:00Z"


def make_user(uid="u1", upn="user@example.invalid", user_type="Member",
              enabled=True, last=RECENT, **extra):
    user = {
        "id": uid, "displayName": uid, "userPrincipalName": upn,
        "userType": user_type, "accountEnabled": enabled,
        "createdDateTime": "2024-03-01T09:00:00Z",
        "signInActivity": {
            "lastSignInDateTime": last,
            "lastNonInteractiveSignInDateTime": last,
        },
    }
    user.update(extra)
    return user


def assignment(principal, role="Global Administrator"):
    return {
        "id": f"a-{principal}", "principalId": principal,
        "roleDefinitionId": "r1", "directoryScopeId": "/",
        "roleDefinition": {"id": "r1", "displayName": role},
    }


def auth(uid, upn, registered=True):
    return {"id": uid, "userPrincipalName": upn,
            "isMfaRegistered": registered, "isMfaCapable": registered,
            "methodsRegistered": ["microsoftAuthenticator"] if registered
            else []}


# --- stale accounts --------------------------------------------------------

def test_stale_account_flagged():
    findings = check_stale_accounts([make_user(last=OLD)], AS_OF, CONFIG)
    assert [f.user_id for f in findings] == ["u1"]


def test_recent_account_not_stale():
    assert check_stale_accounts([make_user()], AS_OF, CONFIG) == []


def test_stale_boundary_exactly_90_days_not_flagged():
    # 2026-09-02 is exactly 90 days before 2026-12-01.
    user = make_user(last="2026-09-02T00:00:00Z")
    assert check_stale_accounts([user], AS_OF, CONFIG) == []
    older = make_user(last="2026-09-01T00:00:00Z")
    assert len(check_stale_accounts([older], AS_OF, CONFIG)) == 1


def test_disabled_account_not_stale():
    user = make_user(enabled=False, last=OLD)
    assert check_stale_accounts([user], AS_OF, CONFIG) == []


def test_stale_threshold_is_configurable():
    user = make_user(last="2026-10-20T00:00:00Z")  # 42 days old
    assert check_stale_accounts([user], AS_OF, CONFIG) == []
    strict = AuditConfig(stale_days=30)
    assert len(check_stale_accounts([user], AS_OF, strict)) == 1


def test_noninteractive_signin_counts_as_activity():
    user = make_user(last=None)
    user["signInActivity"]["lastNonInteractiveSignInDateTime"] = RECENT
    assert check_stale_accounts([user], AS_OF, CONFIG) == []
    assert check_enabled_never_signed_in([user], AS_OF, CONFIG) == []


# --- never signed in / missing signInActivity ------------------------------

@pytest.mark.parametrize("mutate", [
    lambda u: u.pop("signInActivity"),                     # key missing
    lambda u: u.update(signInActivity=None),               # null object
    lambda u: u.update(signInActivity={}),                 # empty object
    lambda u: u.update(signInActivity={                    # null fields
        "lastSignInDateTime": None,
        "lastNonInteractiveSignInDateTime": None}),
])
def test_missing_signin_activity_means_never_signed_in(mutate):
    user = make_user()
    mutate(user)
    assert last_sign_in(user) is None
    findings = check_enabled_never_signed_in([user], AS_OF, CONFIG)
    assert len(findings) == 1
    # ...and it is not double-reported as stale.
    assert check_stale_accounts([user], AS_OF, CONFIG) == []


def test_disabled_never_signed_in_not_flagged():
    user = make_user(enabled=False)
    user.pop("signInActivity")
    assert check_enabled_never_signed_in([user], AS_OF, CONFIG) == []


# --- guests with privileged roles ------------------------------------------

@pytest.mark.parametrize("user_type", ["Guest", "guest", "GUEST", " Guest "])
def test_guest_user_type_handling(user_type):
    user = make_user(user_type=user_type)
    assert is_guest(user)
    findings = check_guests_with_privileged_roles(
        [user], [assignment("u1")], AS_OF, CONFIG)
    assert len(findings) == 1
    assert findings[0].severity == "critical"


def test_member_with_privileged_role_not_a_guest_finding():
    user = make_user(user_type="Member")
    assert check_guests_with_privileged_roles(
        [user], [assignment("u1")], AS_OF, CONFIG) == []


def test_guest_without_role_not_flagged():
    user = make_user(user_type="Guest")
    assert check_guests_with_privileged_roles(
        [user], [], AS_OF, CONFIG) == []


def test_missing_user_type_is_not_guest():
    user = make_user()
    user.pop("userType")
    assert not is_guest(user)


def test_guest_with_non_privileged_role_not_flagged():
    user = make_user(user_type="Guest")
    findings = check_guests_with_privileged_roles(
        [user], [assignment("u1", role="Directory Readers")], AS_OF, CONFIG)
    assert findings == []


# --- privileged without MFA --------------------------------------------------

def test_privileged_without_mfa_flagged():
    user = make_user()
    findings = check_privileged_without_mfa(
        [user], [assignment("u1")],
        [auth("u1", user["userPrincipalName"], registered=False)],
        AS_OF, CONFIG)
    assert len(findings) == 1


def test_privileged_with_mfa_not_flagged():
    user = make_user()
    findings = check_privileged_without_mfa(
        [user], [assignment("u1")],
        [auth("u1", user["userPrincipalName"], registered=True)],
        AS_OF, CONFIG)
    assert findings == []


def test_privileged_with_no_mfa_record_flagged():
    user = make_user()
    findings = check_privileged_without_mfa(
        [user], [assignment("u1")], [], AS_OF, CONFIG)
    assert len(findings) == 1
    assert "no MFA registration record" in findings[0].detail


def test_non_privileged_without_mfa_not_flagged():
    user = make_user()
    findings = check_privileged_without_mfa(
        [user], [], [auth("u1", user["userPrincipalName"], False)],
        AS_OF, CONFIG)
    assert findings == []


# --- dormant privileged assignments -----------------------------------------

def test_dormant_privileged_flagged_for_old_signin():
    user = make_user(last=OLD)
    findings = check_dormant_privileged_assignments(
        [user], [assignment("u1")], AS_OF, CONFIG)
    assert len(findings) == 1


def test_dormant_privileged_flagged_for_never_signed_in():
    user = make_user()
    user.pop("signInActivity")
    findings = check_dormant_privileged_assignments(
        [user], [assignment("u1")], AS_OF, CONFIG)
    assert len(findings) == 1


def test_active_privileged_not_dormant():
    user = make_user()
    assert check_dormant_privileged_assignments(
        [user], [assignment("u1")], AS_OF, CONFIG) == []


# --- excessive group memberships --------------------------------------------

def make_groups(user_id, count):
    return [{"id": f"g{i}", "displayName": f"Group {i}",
             "members": [{"id": user_id}]} for i in range(count)]


def test_excessive_groups_flagged_above_threshold():
    user = make_user()
    findings = check_excessive_group_memberships(
        [user], make_groups("u1", 21), AS_OF, CONFIG)
    assert len(findings) == 1


def test_group_threshold_boundary_not_flagged():
    user = make_user()
    assert check_excessive_group_memberships(
        [user], make_groups("u1", 20), AS_OF, CONFIG) == []


def test_duplicate_membership_in_same_group_counted_once():
    user = make_user()
    groups = [{"id": "g1", "displayName": "G",
               "members": [{"id": "u1"}, {"id": "u1"}]}]
    strict = AuditConfig(group_membership_threshold=0)
    findings = check_excessive_group_memberships(
        [user], groups, AS_OF, strict)
    assert "Member of 1 groups" in findings[0].detail


# --- disabled accounts with roles -------------------------------------------

def test_disabled_with_role_flagged():
    user = make_user(enabled=False)
    findings = check_disabled_accounts_with_roles(
        [user], [assignment("u1", role="Directory Readers")], AS_OF, CONFIG)
    assert len(findings) == 1


def test_disabled_without_role_not_flagged():
    user = make_user(enabled=False)
    assert check_disabled_accounts_with_roles(
        [user], [], AS_OF, CONFIG) == []


def test_enabled_with_role_not_flagged_as_disabled():
    user = make_user(enabled=True)
    assert check_disabled_accounts_with_roles(
        [user], [assignment("u1")], AS_OF, CONFIG) == []
