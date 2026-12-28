# Migration Guide: M365, On-Prem Exchange (EWS), IMAP, Zimbra

Choose the migration flow that matches your source and access level.

- **Admin > Migration** supports IMAP, Exchange EWS and Microsoft 365 (Graph).
  The [admin adapter](../../server/crates/admin-adapters/src/migration.rs)
  creates one job per accepted source and target mailbox pair. Bulk starts
  and EWS impersonation require an administrator. Admin writes require
  the organization-wide `mail.pipeline` grant.
- **Settings > Migration** supports personal IMAP and EWS jobs. Use your own
  account for EWS. For IMAP, you can include calendar and contact exports.
  The Microsoft 365 tab shows configuration status only. The
  [self-service adapter](../../server/crates/admin-adapters/src/identity_migration.rs)
  rejects M365 starts with HTTP 403.

## Coverage matrix

These are Rust import capabilities. See [Live-run status](#live-run-status)
for the separate qualification requirements. **Recreate inbox rules and
filters manually** for every source.

| Source | Mail | Calendar | Contacts | Delta/incremental | Rules |
|---|---|---|---|---|---|
| [On-prem Exchange (EWS)](../../server/crates/admin-adapters/src/migration_runner/ews.rs) | `ItemId` and MIME via `GetItem` | EWS calendar folders | EWS contact folders | `SyncFolderItems` with per-folder `SyncState` | Non-goal |
| [Microsoft 365 / Exchange Online (Graph)](../../server/crates/admin-adapters/src/migration_runner/m365.rs) | One selected user per target, immutable IDs and `$value` downloads | Paginated `/events` enumeration, no calendar delta | Global cloud uses contact folders. China uses paginated `/contacts` enumeration | Per-mail-folder delta and global-cloud per-contact-folder delta only | Non-goal |
| [Generic IMAP](../../server/crates/admin-adapters/src/migration_runner/imap.rs) | Folder, `UIDVALIDITY` and UID within the bound source | Separate `.ics` upload | Separate `.vcf` upload | Resume by folder and UID within the same `UIDVALIDITY` | Non-goal |
| [Zimbra](#zimbra-migration) | Generic IMAP only, no native connector | Lossy `.ics` export and upload | Lossy `.vcf` export and upload | One-shot files, no Zimbra delta sync | Non-goal |

## Correctness and reset contract

[setjoind startup](../../server/bins/setjoind/src/runtime/workers.rs) selects
`migration-runner` through `RUST_WORKERS_ON`. Without the runner, job starts,
controls and connection tests fail locally. The
[mailboxes domain](../../server/crates/domains/mailboxes/src/migration.rs)
owns job reads, source profiles and consent transactions. The
[Rust orchestrator](../../server/crates/admin-adapters/src/migration_runner/mod.rs)
runs the connectors and manages checkpoints.

- Each job binds one source mailbox to one target. The runner rechecks the
  source identity before enumeration and stops on a mismatch.
- A page cursor tracks progress. The runner uses the source object ID and
  version to identify changes. On the source identity path, the
  [import reducers](../../server/crates/domains/mailboxes/RUNNER_EXCHANGE.md#job-runner-431)
  commit each source mapping with its target mutation. The runner commits
  the page checkpoint only after processing all its objects. A failed item
  prevents the page from advancing.
- Graph follows `@odata.nextLink` until the delta sequence returns
  `@odata.deltaLink`. A continuation can be checkpointed between pages.
  Calendar and China contact pages do not establish incremental sync.
- Graph HTTP 410 and invalid or expired EWS `SyncState` stop the import.
  Plan a fresh baseline for the affected scope. Do not assume an automatic
  reset or delete target mail to match counts. An IMAP `UIDVALIDITY` change
  invalidates the saved UID and starts a new folder generation.
- The runner reconciles threads in batches before completing the connector
  phase. A stalled reconciliation fails the job.

Keep `feature.mail_migration_source_identity` OFF pending shadow readiness
and a rollout decision. Checkpoints alone cannot establish exactly-once
delivery. Verify source mappings, counts and duplicates during rehearsal.

# Microsoft 365 / Exchange Online (Graph)

## Prerequisites

- A Microsoft 365 tenant with Exchange Online
- An account with Global Administrator or Privileged Role Administrator rights
- PowerShell 7+ with the Exchange Online Management module installed:
  ```powershell
  Install-Module -Name ExchangeOnlineManagement -Scope CurrentUser
  ```

---

## 1. App Registration in Azure

Register the application Setjoin will use to read Exchange Online data.

1. Navigate to the Azure Portal: [https://portal.azure.com](https://portal.azure.com)
2. Go to **Microsoft Entra ID** > **App registrations** > **+ New registration**
3. Fill in the registration form:

   | Field | Value |
   |---|---|
   | Name | `Setjoin Migration` (or any name your organization prefers) |
   | Supported account types | Accounts in this organizational directory only (Single tenant) |
   | Redirect URI | For admin consent, register the public Setjoin callback `https://<public-host>/admin/migration/m365/callback` |

4. Click **Register**
5. After registration completes, note these two values from the Overview page:
   - **Application (client) ID** — identifies the app to Azure AD
   - **Directory (tenant) ID** — identifies your tenant

Save the client ID for the admin form. Use the tenant ID to verify the binding after consent.

---

## 2. Required Application Permissions

The admin setup guide lists four Microsoft Graph application permissions: three
for mailbox data and one for directory lookup. Tenant-wide consent grants access
across the organization. If access must be limited to selected mailboxes, review
section 4 before granting consent. The
[Graph connector](../../server/crates/admin-adapters/src/migration_runner/m365.rs)
queries `/users?$top=1` to verify connectivity during consent and resolves the
selected user by ID or address, so the directory permission is required.

1. In the app registration page, go to **API permissions** > **+ Add a permission**
2. Select **Microsoft Graph** > **Application permissions**
3. Add each of the following permissions:

| Permission | Purpose |
|---|---|
| `Mail.Read` | Read mail in all mailboxes |
| `Calendars.Read` | Read calendar events in all mailboxes |
| `Contacts.Read` | Read contacts in all mailboxes |
| `User.Read.All` | Enumerate/resolve users (`/users?$top=1` and user lookup) |

4. Verify each row shows **Type: Application** (not Delegated)
5. Click **Grant admin consent for &lt;tenant&gt;** and confirm

After consent, each permission row should show a green checkmark under **Status** and "Granted for &lt;tenant&gt;" in the details.

---

## 3. Client Secret Creation

Setjoin uses the client secret to request an application token.

1. In the app registration page, go to **Certificates & secrets** > **Client secrets** > **+ New client secret**
2. Fill in:
   | Field | Value |
   |---|---|
   | Description | `Setjoin Migration Secret` (or any label) |
   | Expires | Follow your tenant policy and rotate before expiry |

3. Click **Add**
4. **Copy the secret value immediately.** It is shown only once — if you navigate away, you must create a new secret.
5. Store the value in your approved secrets vault.
6. In **Admin > Migration > Microsoft 365**, choose the cloud, enter the
   client ID and secret, then select **Save**. Once the permission scope
   is approved, select **Connect to Microsoft 365** and verify the tenant
   shown after consent.

---

## 4. RBAC for Applications Scoping

Exchange Online RBAC for Applications can scope role assignments to a group
of mailboxes. Application Access Policies are a separate mechanism. Scoped
roles do not narrow existing tenant-wide grants. Review all effective grants
and verify both allowed and denied access before starting a migration.

### 4.1 Connect to Exchange Online

```powershell
Connect-ExchangeOnline
```

### 4.2 Register the Service Principal

Use an authenticated Microsoft Graph PowerShell session for the lookup.

```powershell
$appId = "your-client-id"   # replace with the Application (client) ID from step 1
$sp = Get-MgServicePrincipal -Filter "appId eq '$appId'"
New-ServicePrincipal -AppId $appId -ObjectId $sp.Id
```

### 4.3 Create a Mail-Enabled Security Group

Create a mail-enabled security group in the Exchange admin center (Recipients > Groups > Mail-enabled security group) or via PowerShell:

```powershell
New-DistributionGroup -Name "Migration Users" `
  -Type Security `
  -Members @("user1@contoso.com", "user2@contoso.com")
```

Add the mailboxes you want to migrate as members of this group.

### 4.4 Create a Management Scope

```powershell
$group = Get-DistributionGroup "Migration Users"

New-ManagementScope -Name "MigrationMailboxes" `
  -RecipientRestrictionFilter "MemberOfGroup -eq '$($group.DistinguishedName)'"
```

### 4.5 Assign Roles with Custom Scope

```powershell
New-ManagementRoleAssignment -App $appId `
  -Role "Application Mail.Read" `
  -CustomResourceScope "MigrationMailboxes"

New-ManagementRoleAssignment -App $appId `
  -Role "Application Calendars.Read" `
  -CustomResourceScope "MigrationMailboxes"

New-ManagementRoleAssignment -App $appId `
  -Role "Application Contacts.Read" `
  -CustomResourceScope "MigrationMailboxes"
```

### 4.6 Verify Access

```powershell
Test-ServicePrincipalAuthorization -Identity $sp.Id `
  -Resource "user@domain.com" | Format-Table
```

Replace `user@domain.com` with a group member's address. Check that each
assigned role is in scope. Repeat with an address outside the group and
confirm that the roles are out of scope. Verify actual mailbox access
separately before cutover.

---

## 5. 21Vianet (China) Differences

Organizations using Microsoft 365 operated by 21Vianet in China use separate endpoints and a separate Azure portal.

| Resource | Global | China (21Vianet) |
|---|---|---|
| Azure Portal | [https://portal.azure.com](https://portal.azure.com) | [https://portal.azure.cn](https://portal.azure.cn) |
| OAuth2 token endpoint | `https://login.microsoftonline.com` | `https://login.chinacloudapi.cn` |
| Microsoft Graph API | `https://graph.microsoft.com` | `https://microsoftgraph.chinacloudapi.cn` |

The app registration, permission consent, and client secret steps are identical. When configuring the Setjoin admin UI, select **China (21Vianet)** from the cloud dropdown so Setjoin uses the correct endpoints.

---

## 6. Troubleshooting

### "Need admin approval" during permission consent

You are signed in with an account that does not have permission to grant tenant-wide consent. Sign in with a Global Administrator or Privileged Role Administrator account, or ask your admin to run the consent step.

### "Insufficient privileges" when testing access

Check the application permissions and the consent granted for the selected
tenant. Verify that the app can both query users and read the intended
mailbox within its approved scope.

### "Tenant not found" in Setjoin

Verify the Directory (tenant) ID and select the matching cloud in **Admin > Migration > Microsoft 365**.

### "Access denied to mailbox"

1. If using scoped roles, confirm the mailbox is a member of the security group referenced in the management scope.
2. Confirm the management role assignments were created with the correct service principal (`-App $appId`).
3. Run `Test-ServicePrincipalAuthorization` again — scope changes can take up to 30 minutes to propagate.
4. Verify the client secret has not expired. In the Azure portal, go to the app registration > Certificates & secrets and check the expiration date. If expired, create a new secret and update Setjoin.

### Connection test fails in Setjoin

- Verify the client secret value was copied correctly (no extraneous whitespace).
- Check that the client secret has not expired.
- Ensure the tenant ID and client ID match the app registration.
- If using 21Vianet, confirm the cloud selector is set to China.
- Check that no Conditional Access policy blocks the service principal.

---

# On-Prem Exchange (EWS) Migration

For Exchange 2016 or 2019 (Exchange 2013 compatibility is unverified because
the connector sends `RequestServerVersion Version="Exchange2016"`), the
[EWS connector](../../server/crates/admin-adapters/src/migration_runner/ews.rs)
talks directly to the on-premises server over HTTPS. It has no Graph
dependency. Use the Graph workflow above for Exchange Online.

## Prerequisites

- Confirm that EWS is enabled and reachable from Setjoin on port 443.
  Use the server's trusted HTTPS endpoint, normally
  `https://<exchange-host>/EWS/Exchange.asmx`. Administrators control the
  global endpoint, TLS settings and private-network exceptions. Keep
  certificate verification enabled in production.
- For a personal job, use the mailbox owner's account. For admin
  impersonation, grant the service account `ApplicationImpersonation`
  for the intended mailboxes. Rehearse access to each target scope.

## EWS endpoint and auth

In **Admin > Migration > Exchange EWS**, enter the server URL, domain, user
and password for the selected authentication mode. For **Settings > Migration**,
enter your own EWS account details. Self-service jobs cannot impersonate
another user.

The admin **Test Connection** action validates the URL and calls `GetFolder`
for the inbox. It does not test impersonation for every source mailbox.

## What transfers

- **Mail** — `FindFolder` discovers the folder hierarchy. `SyncFolderItems`
  identifies changes and `GetItem` fetches MIME content, `ItemId`,
  `ChangeKey`, read state and flags.
- **Calendar and contacts** — the connector reads calendar items and
  contacts from their EWS folders. The calendar item UID must match its
  iCalendar master. See the [provider and import limits](../../server/crates/domains/mailboxes/MICROSOFT.md).
- **Incremental progress** — the runner saves `SyncState` per folder after
  applying the page. An invalid state requires a full resync.

## Known-lossy items

This workflow excludes public folders, inbox rules, free/busy and delegate
permissions. Recreate rules and delegation in Setjoin after cutover.

## Launching from the admin UI

1. Select **Save EWS Config**, then **Test Connection**.
2. Add source and target mailbox pairs individually or by CSV.
3. Select **Start Migration**. The [admin route](../../server/crates/edge-contract/src/route_catalog.rs)
   is `POST /admin/migration/start`. Check the jobs table for each target
   and use pause, resume, cancel or retry as the job state permits.

## Live-run status

**Live qualification remains unverified for EX13-08 (#1556).** This guide
reports no live Outlook, Exchange SE CU1, on-premises EWS or Microsoft 365
(M365) pass. The historical live EWS check was **skipped** because the
environment lacked configuration. A production cutover still needs an
authorized rehearsal against the intended source.

The [Rust provider fixtures](../../server/bins/setjoind/tests/migration_providers.rs)
exercise EWS and Graph against local HTTPS peers. The
[runner cases](../../server/bins/setjoind/tests/migration_runner.rs) cover
job controls, provider failures, consent and uploads. See the
[focused protocol checks](VERIFICATION_COMMANDS.md#focused-protocol-checks).
The [PST verification worker](../../server/crates/worker-adapters/src/exchange_dpv_worker.rs)
checks a separate PST source stream under a migration claim. It provides
no live connector or Outlook evidence.

The [Exchange evidence matrix](../mail-feature-matrix.html#exchange)
separates synthetic lab observations, independently pinned Exchange SE CU1
runs and customer acceptance for a specific tenant and candidate. Customer
acceptance also requires an independent approval receipt.

- [exchange_4client_evidence.py](../../scripts/qualify/exchange_4client_evidence.py)
  validates an offline capture and emits a sanitized bundle. Outlook 2024
  LTSC on Windows, Android Outlook and iOS Outlook require seven passes
  each. The seven native iOS Mail observations are informational.
- [exchange_feature_matrix_check.py](../../scripts/qualify/exchange_feature_matrix_check.py)
  checks supplied client and journey claims against the independently pinned
  bundle, including outcome, artifact digest and freshness (at most seven days).

Neither script runs clients, verifies a live tenant migration or grants GA.

---

# Generic IMAP Migration

Use the [IMAP connector](../../server/crates/admin-adapters/src/migration_runner/imap.rs)
for mail from an IMAP source such as Gmail, Zimbra or Dovecot. Select **IMAP**
under **Admin > Migration** or **Settings > Migration**, enter the server,
port, TLS mode and account details, then test the connection.

- **Mail** — the connector discovers folders, maps special-use attributes
  and known localized names to tags, and fetches messages in pages of up to
  100 UIDs. The initial import reads `\Seen` and `\Flagged`. Resuming does
  not synchronize later flag changes. The [scripted IMAP tests](../../server/bins/setjoind/tests/migration_runner_connector.rs)
  cover paging, folder tags and `UIDVALIDITY` changes. They do not establish
  a live Dovecot result.
- **Calendar and contacts** — IMAP carries neither. In **Settings > Migration**,
  select the optional `.ics` and `.vcf` exports before starting the job.
  The [upload phases](../../server/crates/admin-adapters/src/migration_runner/auxiliary.rs)
  import these snapshots separately. For duplicate UIDs, choose `skip`,
  `overwrite` or `rename`. The [runner tests](../../server/bins/setjoind/tests/migration_runner.rs)
  include `provider_upload_ics_success`, `provider_upload_vcf_success` and
  `provider_upload_compound_success`.

---

# Zimbra Migration

**There is no native Zimbra connector or preset planned for GA.** The
[accepted scope decision](../audit/2026-07-04-ga-gap-list.md) (G0-007)
uses generic IMAP for mail and one-shot exports for calendar and contacts.

## Runbook: migrate a Zimbra mailbox with the generic IMAP connector

1. Confirm that the Zimbra administrator has enabled IMAP for the mailbox.
   Verify the hostname and TLS port, typically 993.
2. Export the calendar as `.ics` and the address book as `.vcf` from Zimbra.
3. In **Settings > Migration**, choose **IMAP**, enter the server and
   mailbox details and test the connection. Use an app-specific password
   if required by the source.
4. Select the exported files, choose a conflict strategy and start the job.
   For bulk mail migration, use **Admin > Migration** and plan file imports
   separately for each user. Check the imported items before cutover.

## Known-lossy items

- File uploads have no incremental resync. Repeat the export and upload if
  calendar or contact data changes before cutover.
- Zimbra briefcase files, tasks, shared folder ACLs and mail filters do
  not transfer. Recreate filters manually. This workflow has no migration
  path for briefcase files or tasks.
