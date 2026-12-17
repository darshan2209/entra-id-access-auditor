"""Load a tenant export from a directory of Graph-shaped JSON files.

Expected files (each either ``{"value": [...]}`` or a bare JSON list):
    users.json                        Graph /users with signInActivity
    groups.json                       Graph /groups with members
    directory_role_assignments.json   Graph roleManagement roleAssignments
    app_role_assignments.json         Graph appRoleAssignments (loaded for
                                      completeness; no check uses it yet)
    authentication_methods.json       Graph userRegistrationDetails report
Missing files are treated as empty lists so partial exports still audit.
"""

from __future__ import annotations

import json
from pathlib import Path

FILES = {
    "users": "users.json",
    "groups": "groups.json",
    "role_assignments": "directory_role_assignments.json",
    "app_role_assignments": "app_role_assignments.json",
    "auth_details": "authentication_methods.json",
}


def _load(path: Path):
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        value = data.get("value")
        return value if isinstance(value, list) else []
    return data if isinstance(data, list) else []


def load_tenant(data_dir) -> dict:
    base = Path(data_dir)
    return {key: _load(base / filename) for key, filename in FILES.items()}
