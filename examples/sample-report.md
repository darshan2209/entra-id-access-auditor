# Entra ID Access Review - Summary Report

- Review date (as of): 2026-12-01
- Users in export: 25
- Total findings: 13
- Stale threshold: 90 days
- Group membership review threshold: 20 groups

## Findings by severity

| Severity | Count |
|---|---|
| critical | 1 |
| high | 4 |
| medium | 7 |
| low | 1 |

## Findings by check

| Check | Findings | CIS Microsoft 365 Foundations Benchmark area |
|---|---|---|
| stale_accounts | 4 | Account management: review and disable unused accounts |
| enabled_never_signed_in | 3 | Account management: review and disable unused accounts |
| guests_with_privileged_roles | 1 | Account management / external collaboration: restrict guest access and privileged role assignment |
| privileged_without_mfa | 2 | Authentication: require multi-factor authentication for administrative / privileged users |
| dormant_privileged_assignments | 1 | Account management: regularly review privileged role assignments (access reviews) |
| excessive_group_memberships | 1 | Account management: regularly review group memberships and access |
| disabled_accounts_with_roles | 1 | Account management: remove role assignments when accounts are disabled |

## Findings

- **critical** `guests_with_privileged_roles` - Guest Admin - Vera Kozlova (vera.kozlova@vendor.example.invalid): Guest account holds privileged directory role(s): Global Administrator.
- **high** `disabled_accounts_with_roles` - Former Admin - Uwe Schmitt (uwe.schmitt@example.invalid): Account is disabled but still holds directory role(s): User Administrator.
- **high** `dormant_privileged_assignments` - Admin - Petra Lang (petra.lang.admin@example.invalid): Privileged role(s) Security Administrator not exercised recently: last sign-in 2026-05-10 (204 days before the review date).
- **high** `privileged_without_mfa` - Admin - Nils Berg (nils.berg.admin@example.invalid): Holds privileged role(s) User Administrator but isMfaRegistered is false.
- **high** `privileged_without_mfa` - Admin - Sara Lind (sara.lind.admin@example.invalid): Holds privileged role(s) Helpdesk Administrator but no MFA registration record in the export.
- **medium** `enabled_never_signed_in` - New Joiner - Karl Braun (karl.braun@example.invalid): Enabled account has no recorded sign-in activity. Created 2026-03-10.
- **medium** `enabled_never_signed_in` - New Joiner - Lena Fischer (lena.fischer@example.invalid): Enabled account has no recorded sign-in activity. Created 2026-04-02.
- **medium** `enabled_never_signed_in` - Provisioned - Omar Haddad (omar.haddad@example.invalid): Enabled account has no recorded sign-in activity. Created 2026-05-01.
- **medium** `stale_accounts` - Marco Rossi (marco.rossi@example.invalid): Enabled account last signed in 2026-06-15 (168 days before the review date, threshold 90 days).
- **medium** `stale_accounts` - Admin - Petra Lang (petra.lang.admin@example.invalid): Enabled account last signed in 2026-05-10 (204 days before the review date, threshold 90 days).
- **medium** `stale_accounts` - Guest - Rita Mendes (rita.mendes@partner.example.invalid): Enabled account last signed in 2026-07-01 (152 days before the review date, threshold 90 days).
- **medium** `stale_accounts` - Sofia Almeida (sofia.almeida@example.invalid): Enabled account last signed in 2026-08-20 (102 days before the review date, threshold 90 days).
- **low** `excessive_group_memberships` - Heidi Braun (heidi.braun@example.invalid): Member of 23 groups (review threshold 20). Review whether all memberships are still needed.

## Notes and limitations

- This report is only as complete as the export it was run on. In particular, `signInActivity` in Microsoft Graph requires an Entra ID P1/P2 licence and the AuditLog.Read.All permission in a live tenant; an export without it makes active accounts look like they never signed in.
- Group membership counts cover only the groups present in the export, including nested/dynamic membership only if the export expanded it.
- A finding is a review candidate, not proof of misuse. Break-glass accounts, service accounts and just-in-time (PIM) assignments are common legitimate explanations and should be confirmed with the account owner.
- CIS mapping uses benchmark section/topic names only. Control numbering differs between benchmark versions, so no specific numbered control IDs are claimed.
