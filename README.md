# Entra ID Access Review and Hygiene Auditor

A Python tool that audits Microsoft Entra ID access hygiene from data
shaped like Microsoft Graph API responses. It runs fully offline: point it
at a directory of JSON exports and it produces a CSV reviewer sheet and a
Markdown summary report. No tenant, credentials or network access are
needed to run the demo or the tests.

## What it checks

| Check | Severity | What it flags |
|---|---|---|
| `stale_accounts` | medium | Enabled accounts with no sign-in in the last 90 days (configurable) |
| `enabled_never_signed_in` | medium | Enabled accounts with no recorded sign-in at all |
| `guests_with_privileged_roles` | critical | Guest users (`userType = Guest`) holding a privileged directory role |
| `privileged_without_mfa` | high | Privileged role holders with `isMfaRegistered = false`, or with no MFA registration record in the export |
| `dormant_privileged_assignments` | high | Privileged assignments whose holder has not signed in within the stale threshold, or never |
| `excessive_group_memberships` | low | Users in more than 20 groups (configurable), as review candidates |
| `disabled_accounts_with_roles` | high | Disabled accounts that still hold directory role assignments |

Privileged roles are the built-in Entra ID roles listed in
`entra_auditor/auditor.py` (`PRIVILEGED_ROLES`), for example Global
Administrator, Security Administrator, User Administrator and Privileged
Role Administrator.

## CIS Microsoft 365 Foundations Benchmark mapping

Each check is mapped to a benchmark area in the CSV and Markdown output.
The mapping uses benchmark section/topic names only, not numbered control
IDs: numbering changes between benchmark versions, and this project was
not validated against a specific licensed benchmark version.

| Check | Benchmark area |
|---|---|
| `stale_accounts`, `enabled_never_signed_in` | Account management: review and disable unused accounts |
| `guests_with_privileged_roles` | Account management / external collaboration: restrict guest access and privileged role assignment |
| `privileged_without_mfa` | Authentication: require multi-factor authentication for administrative / privileged users |
| `dormant_privileged_assignments` | Account management: regularly review privileged role assignments (access reviews) |
| `excessive_group_memberships` | Account management: regularly review group memberships and access |
| `disabled_accounts_with_roles` | Account management: remove role assignments when accounts are disabled |

## Setup

Python 3.10 or newer. The core offline mode uses only the standard
library, so there is nothing to install to run it.

```bash
git clone <this-repo>
cd entra-id-access-auditor
```

For the tests you need pytest:

```bash
python -m pip install pytest
python -m pytest
```

## Offline demo

Sample data for a fictional tenant (25 users) is in `samples/`. It is
seeded so that every check triggers at least once, and 13 of the users
trigger nothing. See `samples/README.md` for what is in each file.

```bash
python -m entra_auditor --data-dir samples --as-of 2026-12-01 --output-dir out
```

`--as-of` pins the review date so the sample results are reproducible.
Other options: `--stale-days` (default 90) and `--group-threshold`
(default 20).

Actual output of that command on the sample data:

```text
Users audited: 25
Findings: 13
  disabled_accounts_with_roles: 1
  dormant_privileged_assignments: 1
  enabled_never_signed_in: 3
  excessive_group_memberships: 1
  guests_with_privileged_roles: 1
  privileged_without_mfa: 2
  stale_accounts: 4
Wrote out/findings.csv
Wrote out/report.md
```

The generated `examples/sample-report.md` and
`examples/sample-findings.csv` are copies of that run's output. The first
finding in the report:

```text
- **critical** `guests_with_privileged_roles` - Guest Admin - Vera Kozlova
  (vera.kozlova@vendor.example.invalid): Guest account holds privileged
  directory role(s): Global Administrator.
```

### Input format

The data directory holds Graph-shaped JSON files, each either a
`{"value": [...]}` collection or a bare list. Missing files are treated
as empty.

| File | Graph source it mirrors |
|---|---|
| `users.json` | `GET /users` with `signInActivity` selected |
| `groups.json` | `GET /groups` with `members` |
| `directory_role_assignments.json` | `GET /roleManagement/directory/roleAssignments` with `roleDefinition` expanded |
| `app_role_assignments.json` | App role assignments (loaded; no check uses it yet) |
| `authentication_methods.json` | `GET /reports/authenticationMethods/userRegistrationDetails` |

`signInActivity` may be missing, null, or have null date fields. All three
cases are treated as "no recorded sign-in" rather than an error, and are
covered by tests.

## Optional: live tenant

`entra_auditor/graph_client.py` is the live path. It can fetch the same
five collections from Microsoft Graph using MSAL and requests, so the
result can be audited offline afterwards. It is not used by the demo or
the tests.

> Development and testing of this project were done offline against
> Graph-shaped sample data. The live client has **not** been tested
> against a real tenant.

To try it against your own tenant:

1. In the Microsoft Entra admin center, register an app
   (App registrations > New registration). A single-tenant app is enough.
2. Under API permissions, add Microsoft Graph **application** permissions
   (read-only):
   - `User.Read.All`
   - `Directory.Read.All`
   - `AuditLog.Read.All` (needed for `signInActivity`)
   - `RoleManagement.Read.Directory`
3. Grant admin consent for the tenant.
4. Create a client secret (or, preferably, a certificate) and set:
   `ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID`, `ENTRA_CLIENT_SECRET`.
   Never commit these values.
5. Install the live dependencies and fetch an export:

   ```bash
   python -m pip install -r requirements-live.txt
   ```

   ```python
   import json, pathlib
   from entra_auditor.graph_client import fetch_tenant_export

   export = fetch_tenant_export()  # reads the ENTRA_* env vars
   # then write each collection to a data directory as {"value": [...]}
   # and run the CLI on it, or pass the lists to run_all_checks directly.
   ```

Note: `signInActivity` also requires an Entra ID P1/P2 licence in the
tenant. Without it, Graph does not return sign-in dates.

## Limitations

- A finding is a review candidate, not proof of misuse. Break-glass
  accounts, service accounts, and just-in-time PIM assignments are common
  legitimate explanations.
- Results are only as complete as the export. If `signInActivity` is
  absent from the export, active accounts look like they never signed in.
- Group counts cover only the groups in the export. Nested and dynamic
  memberships count only if the export expanded them.
- Privileged-role detection matches built-in role display names. Custom
  roles are treated as non-privileged unless they are in the list.
- Eligible (PIM) versus active assignments are not distinguished; the
  export shape used here carries active assignments only.
- App role assignments are loaded but no check uses them yet.
- The live Graph client is untested against a real tenant (see above).

## Tests

38 tests: one or more unit tests per check, boundary cases (exactly 90
days, exactly the group threshold), and edge cases for missing
`signInActivity` fields and guest `userType` values (`Guest`, `guest`,
`GUEST`, surrounding whitespace, missing). End-to-end tests run the full
audit on the sample data and assert the expected count per check.

```bash
python -m pytest
# 38 passed
```

## Project layout

```text
entra_auditor/
  auditor.py       checks, severities, CIS area mapping (stdlib only)
  data.py          loads a Graph-shaped JSON export directory
  report.py        CSV reviewer sheet and Markdown summary
  cli.py           command line entry point (python -m entra_auditor)
  graph_client.py  optional live Graph client (untested on a real tenant)
samples/           fictional tenant export used by the demo and tests
tests/             pytest suite
examples/          output of the sample run (report.md / findings.csv copies)
```

## Licence

MIT, see `LICENSE`.
