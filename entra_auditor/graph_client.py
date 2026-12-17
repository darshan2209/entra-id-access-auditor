"""LIVE PATH ONLY - optional Microsoft Graph client.

This module is *not* used by the offline demo, the CLI's sample run, or the
tests. It exists for pointing the auditor at a real tenant once an app
registration exists. It has NOT been tested against a real tenant; it was
written against the documented Microsoft Graph endpoints and response
shapes, which are exactly the shapes the sample data and the auditor use.

Requirements (live mode only):
    pip install -r requirements-live.txt     # msal, requests

Setup: see "Optional: live tenant" in README.md. In short: register an app
in Entra ID, grant it read-only application permissions with admin consent
(User.Read.All, Directory.Read.All, AuditLog.Read.All,
RoleManagement.Read.Directory), and provide tenant/client IDs plus a client
secret or certificate through environment variables. Never commit secrets.

Note: signInActivity on /users requires AuditLog.Read.All *and* an
Entra ID P1/P2 licence in the tenant.
"""

from __future__ import annotations

import os

GRAPH_BASE = "https://graph.microsoft.com/v1.0"


class GraphConfig:
    def __init__(self, tenant_id=None, client_id=None, client_secret=None):
        self.tenant_id = tenant_id or os.environ.get("ENTRA_TENANT_ID")
        self.client_id = client_id or os.environ.get("ENTRA_CLIENT_ID")
        self.client_secret = (
            client_secret or os.environ.get("ENTRA_CLIENT_SECRET")
        )
        missing = [
            name for name, value in (
                ("ENTRA_TENANT_ID", self.tenant_id),
                ("ENTRA_CLIENT_ID", self.client_id),
                ("ENTRA_CLIENT_SECRET", self.client_secret),
            ) if not value
        ]
        if missing:
            raise ValueError(
                "Missing live-mode configuration: " + ", ".join(missing)
            )


def _get_token(config: GraphConfig) -> str:
    import msal  # live-only dependency, imported lazily

    app = msal.ConfidentialClientApplication(
        client_id=config.client_id,
        client_credential=config.client_secret,
        authority=f"https://login.microsoftonline.com/{config.tenant_id}",
    )
    result = app.acquire_token_for_client(
        scopes=["https://graph.microsoft.com/.default"]
    )
    if "access_token" not in result:
        raise RuntimeError(
            "Token acquisition failed: "
            + str(result.get("error_description") or result.get("error"))
        )
    return result["access_token"]


def _get_all(token: str, url: str):
    """GET a collection, following @odata.nextLink pagination."""
    import requests  # live-only dependency, imported lazily

    items = []
    headers = {"Authorization": f"Bearer {token}"}
    while url:
        response = requests.get(url, headers=headers, timeout=60)
        response.raise_for_status()
        payload = response.json()
        items.extend(payload.get("value", []))
        url = payload.get("@odata.nextLink")
    return items


def fetch_tenant_export(config: GraphConfig | None = None) -> dict:
    """Fetch the same five collections the offline loader reads.

    Returns a dict with the keys used by ``entra_auditor.data.load_tenant``
    so the result can be passed straight to ``run_all_checks`` or written
    to JSON files and audited offline later.
    """
    config = config or GraphConfig()
    token = _get_token(config)
    users = _get_all(token, GRAPH_BASE + "/users?$select=id,displayName,"
                       "userPrincipalName,userType,accountEnabled,"
                       "createdDateTime,signInActivity")
    groups = _get_all(token, GRAPH_BASE + "/groups?$select=id,displayName"
                             "&$expand=members($select=id)")
    role_assignments = _get_all(
        token, GRAPH_BASE + "/roleManagement/directory/roleAssignments"
               "?$expand=roleDefinition")
    app_role_assignments = _get_all(
        token, GRAPH_BASE + "/users?$expand=appRoleAssignments")
    auth_details = _get_all(
        token, GRAPH_BASE + "/reports/authenticationMethods/"
               "userRegistrationDetails")
    return {
        "users": users,
        "groups": groups,
        "role_assignments": role_assignments,
        "app_role_assignments": app_role_assignments,
        "auth_details": auth_details,
    }
