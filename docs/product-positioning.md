# Setjoin: self-hosted workplace and Exchange replacement

Status: updated 2026-12-04 per [ARCH-041](adr/ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md) and [ARCH-042](adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md). This document separates product direction from delivered capability and release evidence gates.

## Selling point

**Self-hosted Exchange replacement and workplace suite. Open standards, MCP agent access, and complete custody of your data.**

**集合：自主可控的企业邮件与协同办公平台。面向 Exchange 替代，原生支持开放标准与受控 AI Agent 接入，数据完全留存本地。**

Setjoin's First-GA focus is a high-reliability, self-hosted single-organization (`300–10k` seats) **Exchange replacement** (`Mail`, `Calendar`, `Contacts`, `Tasks`, `Drive`, `Admin/Compliance`, and optional `Chat`/`Meet`/`Collabora Office`). Organizations integrate and extend workflows through **Open Protocols (IMAP, SMTP, JMAP, CalDAV, CardDAV, LDAP, OIDC/SAML, SCIM)**, the **[Agent Access Door / MCP](adr/ARCH-039-agent-access-door.md)**, **Webhooks**, and typed **Admin Surface Switches** ([ARCH-041](adr/ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md))—without waiting on a proprietary third-party plugin runtime or Marketplace control plane (deferred post-GA per [ARCH-042](adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md)).

## What customers gain at First GA

| Promise | Concrete customer outcome | Authority / gate |
|---|---|---|
| Replace Exchange cleanly | Rock-solid Mail, Calendar, Contacts, Tasks, Drive, GAL/AD sync, DLP/Retention/eDiscovery, and standards-compliant clients (Webmail, Electron desktop, IMAP/SMTP/CalDAV/CardDAV) | Core GA gate ([release maturity](design/release-maturity-and-first-ga-boundary.md)) |
| Integrate without forking | Connect external apps and AI assistants via JMAP/IMAP/SMTP/CalDAV/CardDAV, OIDC/SAML/SCIM, Webhooks, and scoped `AgentGrant` + `PendingAgentAction` MCP tools | [ARCH-039](adr/ARCH-039-agent-access-door.md) |
| Toggle workloads honestly | Enable core protocols or optional sidecar workloads (`meet`, `office`) via typed Admin Surface Switches; Exchange-only installs run zero media/office sidecars | [ARCH-041](adr/ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md) |
| Upgrade like standard Linux/OCI infrastructure | Named `YYYY.MM.PATCH` `.deb`/`.rpm` and OCI/Compose releases with `mailctl` backup/schema verification and `systemd` socket-activated restarts | [ARCH-042](adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md) |
| Keep data ownership clear | Mail, Drive files, versions, ACLs, and compliance/audit records always stay in PostgreSQL + content-addressed object storage owned by the deployment | Core GA gate |

## Claims we will not make without evidence

- "Complete Exchange MAPI/EWS-server/ActiveSync drop-in parity" without an explicit protocol/feature matrix and qualification run.
- "Any third-party plugin marketplace or hot-reload app ecosystem" before First GA (deferred post-GA per `ARCH-042`).
- "Any Office/Meet/HA topology is supported" beyond the exact single-node profile and tested matrix in [release maturity](design/release-maturity-and-first-ga-boundary.md).
- "Production ready" or "certified" solely from build or unit-test completion; see [feature inventory](features.md) and [release maturity](design/release-maturity-and-first-ga-boundary.md).
