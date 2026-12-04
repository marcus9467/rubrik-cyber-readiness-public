# Read-only access for the assessment

**Status: a 35-permission custom role verified on a Rubrik lab tenant (2026-11-19).** Preflight printed
`all collectors can read` (18 of 18 collectors, 11 of 11 restart probes), and a parity run (every collector run
in memory with this role and with a full-admin account, results compared field by field) found no difference
beyond activity that happened between the two runs. Every permission starts with `VIEW_`.

The built-in Read-only Administrator role passed the collectors on one tenant on 2026-10-22, before the restart
queries and the parity check existed. It has not been re-run since, so it is now the fallback, not the
recommendation.

## Recommended: custom role with these 35 view permissions

Create a custom role, add the permissions below scoped to all objects, and assign it to a dedicated service account.

| Permission | RSC label (area in brackets where RSC's label was not seen) | Needed by (where verified) |
|---|---|---|
| `VIEW_ANOMALY_DETECTION_RESULTS` | View anomaly detection results | detection (ransomware enablement, anomaly scan) |
| `VIEW_ARCHIVAL_LOCATION` | View cloud, NoSQL, and Rubrik Cloud Vault archival locations | archive entitlements; licensing (Cloud Vault tier) |
| `VIEW_CLUSTER_LICENSES` | View Rubrik cluster licenses | licensing (products). **Silent if missing** |
| `VIEW_DATA_SECURITY_DETAILS` | View security scores | dhrc |
| `VIEW_ORGANIZATION` | (organizations) | quorum (lists the org whose quorum settings are read). **Silent if missing** |
| `VIEW_SECURITY_POLICY` | View access policy, including MFA, session timeout, password complexity | mfa; access (IP allowlist, lockout, session, password policy) |
| `VIEW_TPR_CONFIGURATION` | (quorum authorization settings) | quorum. **Silent if missing** |
| `VIEW_TPR_POLICY` | (quorum authorization policies) | quorum. **Silent if missing**. Scope: `CUSTOM_TPR_POLICY_ROOT` (see below) |
| `VIEW_AWS_CLOUD_ACCOUNT` | | |
| `VIEW_AZURE_CLOUD_ACCOUNT` | | |
| `VIEW_CDM_NETWORK_SETTING` | | |
| `VIEW_CDM_SUPPORT_SETTING` | | |
| `VIEW_CDM_SYS_CONFIG` | | |
| `VIEW_CHILD_ACCOUNTS` | | |
| `VIEW_CLUSTER` | | |
| `VIEW_CLUSTER_REFERENCE` | | |
| `VIEW_DATA_CLASS_GLOBAL` | | |
| `VIEW_GCP_CLOUD_ACCOUNT` | | |
| `VIEW_IDENTITY_RESILIENCY` | | |
| `VIEW_INVENTORY` | | |
| `VIEW_NON_SYSTEM_EVENT` | | |
| `VIEW_OCI_CLOUD_ACCOUNT` | | |
| `VIEW_ORCHESTRATED_RECOVERY_APP` | | |
| `VIEW_ORGANIZATION_NETWORKS` | | |
| `VIEW_ROLE` | | |
| `VIEW_SERVICE_ACCOUNT` | | |
| `VIEW_SLA` | | |
| `VIEW_SNMP` | | |
| `VIEW_STORAGE_SETTINGS` | | |
| `VIEW_SYSLOG` | | |
| `VIEW_SYSTEM_EVENT` | | |
| `VIEW_SYSTEM_PREFERENCE` | | |
| `VIEW_THREAT_HUNT_RESULTS` | | |
| `VIEW_USER` | | |
| `VIEW_WEBHOOKS` | | |

The first eight rows were each proven by a denial: removing the permission made a named collector fail or come back
empty. The other 27 came from RSC's Auditor role and were kept because the trimmed role passed with them; they were
not tested one at a time, so a smaller set may still work.

**Scope.** Every permission is scoped to all objects (`AllSubHierarchyType`, `GlobalResource`), except
`VIEW_TPR_POLICY`, which RSC only accepts on the `CUSTOM_TPR_POLICY_ROOT` object. That matches how the built-in
Administrator role scopes it. A role limited to some hierarchies makes coverage counts understate what exists, and
the report cannot tell the difference.

### Silent gaps

Four permissions fail quietly: RSC answers with an empty list instead of a denial, so the collector pass prints `ok`.
The parity run found them.

| Missing | What happens |
|---|---|
| `VIEW_ORGANIZATION`, `VIEW_TPR_CONFIGURATION`, `VIEW_TPR_POLICY` | `customTprPolicies` returns zero policies with no error. A service account always gets an empty `currentUser.allOrgs` (admin too), so the policies are the collector's only source of org ids, and with none it never reads the settings. Quorum reads as no configuration and no policies |
| `VIEW_CLUSTER_LICENSES` | `licensing.products` is replaced by an entry in the section's `errors` list beside partial data |

Preflight now catches all four. It reads the account's own role (`currentUser.roles`, then `getRolesByIds`) and
prints a `silent-gap permissions` block naming any that are missing; if it cannot read the role it fails rather
than passing. It also reports entries in an `errors` list, which it used to skip. Both `preflight.py` and
`-Preflight` do this. Verified on a Rubrik lab tenant: with `VIEW_CLUSTER_LICENSES` removed both versions failed twice
(the `licensing.errors` line and the silent-gap line); with it restored both printed `all collectors can read`.

## How the list was found (2026-11-19, Rubrik lab tenant)

| Step | Role | Result |
|---|---|---|
| 1 | RSC Auditor role as created | 2 denials: `VIEW_ANOMALY_DETECTION_RESULTS`, `VIEW_ARCHIVAL_LOCATION` |
| 2 | Plus those two, then `VIEW_SECURITY_POLICY` | Preflight clean at 53 permissions, including 5 that are not VIEW |
| 3 | Removed 23, including the `CATEGORY_VIEW_DATA_SOURCE` bundle | 1 denial: `VIEW_DATA_SECURITY_DETAILS` (added back) |
| 4 | 31 permissions, all VIEW | Preflight clean; parity found quorum and licensing silently empty |
| 5 | Plus the four silent-gap permissions | Preflight clean, parity matches admin. **35 permissions, final** |

Removed from the Auditor role and not needed: `CREATE_REPORT`, `USE_AS_REPLICATION_TARGET`,
`CATEGORY_VIEW_DATA_SOURCE`, `REFRESH_DATA_SOURCE`, `ACCESS_CDM_CLUSTER`, `VIEW_AUDIT_LOG`, `VIEW_CERTIFICATE`,
`VIEW_CROSS_ACCOUNT_PAIR`, `VIEW_DL_EMAIL_SETTINGS`, `VIEW_DSPM_INTEGRATIONS`, `VIEW_GOOGLE_SECOPS_INTEGRATION`,
`VIEW_GUEST_OS_CREDENTIAL`, `VIEW_IP_ADDRESS_IN_AUDITS`, `VIEW_KMS_KEY_VAULT`, `VIEW_MODEL_ROUTER`,
`VIEW_NETWORK_THROTTLE_SETTINGS`, `VIEW_OKTA_INTEGRATION`, `VIEW_PERSONAL_ACCESS_TOKENS`, `VIEW_REPORT`,
`VIEW_SERVICENOW_INTEGRATION`, `VIEW_SMB_DOMAIN`, `VIEW_SUPPORT_BUNDLE`, `VIEW_SUPPORT_USER_SESSIONS`,
`VIEW_ZSCALER_DLP_INTEGRATION`.

`CATEGORY_VIEW_DATA_SOURCE` is a bundle: RSC refuses to save a role that keeps it but drops `REFRESH_DATA_SOURCE` or
`ACCESS_CDM_CLUSTER`, and `REFRESH_DATA_SOURCE` can start a rescan. Leave the whole bundle out.

Caveats: one tenant, with M365, AD, Entra and CDM in use. A tenant with workloads the test tenant lacks may hit a denial this
run could not see. Preflight will name it.

## Fallback: built-in Read-only Administrator

Simplest to hand over, but unverified against the restart queries and never parity-checked. If a customer insists on
it, run preflight and expect the silent quorum and licensing gaps above to be possible.

## The toolkit is read-only

Every operation is a GraphQL `query`. There are no mutations or subscriptions in the shipped code, and
`tests/test_read_only.py` fails the build if one is added. The role needs no permission that changes anything.

Do not add any permission that does not start with `VIEW_`. If a query is denied for a `MANAGE_` permission, that is
a bug in the toolkit; report it rather than granting the permission.

**Do not grant `MANAGE_AUTH_DOMAIN` ("Manage LDAP and SSO").** An earlier version read the full identity
provider record (`allCurrentOrgIdentityProviders`), and one of its fields was denied without that permission.
The toolkit now asks only `hasIdpConfigured`, a yes or no, which the role above can run.

## What a denial looks like

A query the role cannot run is recorded as an error for that section. The report marks the affected area "not
assessed" instead of scoring it, so a missing permission never produces a falsely clean score. Preflight lists each
denied section by name, and RSC's message names the missing permission (for example `(VIEW_SECURITY_POLICY)`).

**Preflight probes; it does not walk every object.** `-Preflight` asks every collector query once with one record per
page, so it takes a few minutes on any tenant size. A denied field fails the same way under one record as under a full
page. `-Preflight -Full` walks every object, as the collection does, and also reports data errors a single record
cannot show, such as an archive target RSC fails to read. The Python `preflight.py` is deprecated.

**Some NAS Cloud Direct SLA Domains are not readable through RSC, even for an admin role.** Shares can point at an
NCD SLA that the SLA listing never returns. Asked for by id, RSC answers "not authorized ... VIEW_SLA for the relevant
objects", with both the 35-permission role and a full admin account (lab tenant, 2026-12-04). Granting VIEW_SLA does
not fix it. The collector names these SLAs in `sla.ncd.unreadable`: their retention lock and immutability must be
confirmed on the NAS Cloud Direct cluster. Do not ask the customer for a permission.

**`NOT_ENTITLED` on recovery plans is the edition, not the role.** A Business Edition tenant was denied
`recoveryPlansBasicInfo` with "Not entitled to access this resource" and no permission named; the collector tags it
`NOT_ENTITLED`. Orchestrated Recovery is Enterprise Edition only, so there is nothing to read. Do not ask the customer
to add a permission for it.

The same tenant was denied the threat hunt queries for lack of `VIEW_THREAT_HUNT_RESULTS`. On Business Edition that
also changes nothing, because Threat Hunting and Threat Monitoring are Enterprise Edition only, but grant the full 35
anyway so a later upgrade is assessed without a new role.

A probe that RSC answers with "Account does not have the appropriate features enabled" prints `n/a` and is not
counted as a problem. That means a tenant feature is off; no permission fixes it. Do not ask the customer to grant
anything for an `n/a` line.

## Credential handling

- Create a dedicated service account for this assessment and delete it afterwards.
- The JSON file holds a client secret. Keep it in `~/.rubrik/`, out of email and shared or synced folders.
- The toolkit never writes the secret to its output.
