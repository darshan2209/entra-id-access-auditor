# Sample tenant export

Fictional, seeded data shaped like Microsoft Graph API responses
(`{"value": [...]}` collections). All names, domains (`.invalid` /
`.example.invalid`) and IDs are made up. Review date for the demo:
2026-12-01.

- `users.json` - 25 users (members, guests, enabled and disabled,
  one user with no `signInActivity` key, one with it set to null)
- `groups.json` - 25 groups; one user is in 23 of them
- `directory_role_assignments.json` - 6 directory role assignments
- `app_role_assignments.json` - 2 app role assignments (loaded, not yet
  used by a check)
- `authentication_methods.json` - MFA registration details for 24 of the
  25 users; one privileged holder deliberately has no record

The data deliberately triggers every check at least once, and 13 users
trigger no check at all.
