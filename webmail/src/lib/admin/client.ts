// Admin REST API client
import { SvelteSet } from "svelte/reactivity";
import { httpRequest, typedFetch } from "$lib/http";
import { adminEdgeClient, toEdgeProblemError, type components } from "$lib/edge/client";
import type { EffectiveCapabilitiesPayload } from "$lib/types/jmap";
import { problemDetail, translateWithFallback } from "$lib/errors";
import type { Recipient } from "$lib/types/delivery";
import { adminFetch } from "./transport";
import { mailJson, mailResponse, mailboxBlob, requireRows, validId, verifyReceipt, type MailRequest } from "./mailReceipts";
import { roleInstant } from "./jitStatus";
import { decodeMAMPolicyListResponse } from "./mamPolicies";
import {
  decodeOfficeAdminState,
  decodeOfficeAppsState,
  decodeOfficeProviderActivationResult,
  decodeOfficeProviderConfigureResult,
  decodeOfficeProviderQualificationResult,
} from "./office";
import type {
  OfficeAdminState as DecodedOfficeAdminState,
  OfficeAppOperation as DecodedOfficeAppOperation,
  OfficeAppsState as DecodedOfficeAppsState,
  OfficeEntitlementState as DecodedOfficeEntitlementState,
  OfficeProviderPolicy as DecodedOfficeProviderPolicy,
  OfficeProviderConfigureResult,
  OfficeProviderQualificationResult,
  OfficeProviderActivationResult,
} from "./office";
export { adminFetch } from "./transport";
export { adminHealth } from "./health";
export type { HealthCheck, HealthResponse } from "./health";

// scopeSetFetch deliberately bypasses adminFetch to surface problem details;
// it still targets the same canonical application API namespace.
const API_BASE = "/api";

/**
 * Encode one interpolated PATH SEGMENT for an admin API URL.
 *
 * The module's convention is encode-by-default (encodeURIComponent at the
 * call site); this helper is the guarded form for string segments whose
 * values may be server-sourced or config-sourced: it rejects the
 * segment-boundary hostiles outright (empty, '/', '?', '#', '.', '..' — the
 * request-retargeting primitives) instead of merely percent-encoding them,
 * then encodes so even benign delimiters cannot cross a segment.
 *
 * Throws on a hostile value: callers pass ids minted by the server or closed
 * unions; seeing a hostile value is a caller bug, not a request to send.
 */
export function adminPathSegment(value: string | number): string {
  // Number-typed ids stay raw on the wire (String() of a finite JS number is
  // already a safe segment); the hostile-value grammar only applies to
  // string segments, which may carry server/config-sourced text.
  const segment = typeof value === "number" ? String(value) : value;
  if (
    segment.length === 0 ||
    segment === "." ||
    segment.includes("/") ||
    segment.includes("?") ||
    segment.includes("#") ||
    segment.includes("..")
  ) {
    throw new RangeError(
      `adminPathSegment: refusing hostile path segment ${JSON.stringify(segment)}`,
    );
  }
  return encodeURIComponent(segment);
}


export type OfficeEntitlementState = DecodedOfficeEntitlementState;
export type OfficeProviderPolicy = DecodedOfficeProviderPolicy;
export type OfficeAdminState = DecodedOfficeAdminState;
export type OfficeAppOperation = DecodedOfficeAppOperation;
export type OfficeAppsState = DecodedOfficeAppsState;

export async function adminOfficeGet(): Promise<OfficeAdminState> {
  const response = await adminFetch("/admin/office");
  return decodeOfficeAdminState(await response.json());
}

export async function adminOfficeConfigureProvider(
  providerId: string,
  input: {
    expectedGeneration: number;
    profile: string;
    entitlementState: OfficeEntitlementState;
    buildId: string | null;
    proofDiscoveryUrl: string;
    wopiPublicBaseUrl: string;
    editorUrl: string;
    privateAllowHosts: string[];
    privateAllowCidrs: string[];
  },
  reason: string,
): Promise<OfficeProviderConfigureResult> {
  const response = await adminFetch(
    `/admin/office/providers/${encodeURIComponent(providerId)}`,
    {
      method: "PUT",
      headers: { "X-Audit-Reason": reason },
      body: JSON.stringify({
        expectedGeneration: input.expectedGeneration,
        profile: input.profile,
        entitlementState: input.entitlementState,
        buildId: input.buildId,
        config: {
          proofDiscoveryUrl: input.proofDiscoveryUrl.trim(),
          wopiPublicBaseUrl: input.wopiPublicBaseUrl.trim(),
          editorUrl: input.editorUrl.trim(),
          profile: input.profile,
          privateAllowHosts: input.privateAllowHosts,
          privateAllowCidrs: input.privateAllowCidrs,
        },
      }),
    },
  );
  return decodeOfficeProviderConfigureResult(await response.json());
}

export async function adminOfficeQualifyProvider(
  providerId: string,
  input: {
    expectedGeneration: number;
    syntheticReceiptId: number;
    buildDigest?: string;
    routeRevision?: number;
  },
  reason: string,
): Promise<OfficeProviderQualificationResult> {
  const response = await adminFetch(
    `/admin/office/providers/${encodeURIComponent(providerId)}/qualify`,
    {
      method: "POST",
      headers: { "X-Audit-Reason": reason },
      body: JSON.stringify(input),
    },
  );
  return decodeOfficeProviderQualificationResult(await response.json());
}

export async function adminOfficeActivateProvider(
  providerId: string,
  input: {
    expectedGeneration: number;
    qualificationId: string;
    scope: Record<string, unknown>;
  },
  reason: string,
): Promise<OfficeProviderActivationResult> {
  const response = await adminFetch(
    `/admin/office/providers/${encodeURIComponent(providerId)}/activate`,
    {
      method: "POST",
      headers: { "X-Audit-Reason": reason },
      body: JSON.stringify(input),
    },
  );
  return decodeOfficeProviderActivationResult(await response.json());
}

export async function adminOfficeAppsGet(): Promise<OfficeAppsState> {
  const response = await adminFetch("/admin/apps");
  return decodeOfficeAppsState(await response.json());
}

export async function adminOfficeRemoveProvider(
  providerId: string,
  reason: string,
): Promise<void> {
  await adminFetch(
    `/admin/office/providers/${encodeURIComponent(providerId)}`,
    {
      method: "DELETE",
      headers: { "X-Audit-Reason": reason },
    },
  );
}

// ── Users ──

export interface AdminUser {
  id: number;
  email: string;
  displayName: string;
  enabled: boolean;
  isLocalAdmin: boolean;
  departmentId?: number | null;
  createdAt: string;
  mailboxId?: number;
  /** True when the caller has sufficient authority to manage this user. Only set by the List endpoint. */
  manageable: boolean;
  /** True when this row is the caller's own account. Only set by the List endpoint. */
  isSelf: boolean;
}

function asMailRequest(request?: MailRequest | AbortSignal): MailRequest | undefined {
  if (!request) return undefined;
  return "aborted" in request ? { signal: request } : request;
}

export async function adminUserList(
  q?: string,
  limit = 50,
  offset = 0,
  request?: MailRequest | AbortSignal,
): Promise<AdminUser[]> {
  const params = new URLSearchParams();
  if (q) params.set("q", q);
  params.set("limit", String(limit));
  params.set("offset", String(offset));
  const rows = await mailJson<AdminUser[] | null>("/admin/users?" + params.toString(), asMailRequest(request), 200);
  // Older servers can encode an empty user list as null.
  return requireRows(rows ?? [], row => typeof row.email === "string");
}

export async function adminUserCreate(data: {
  email: string;
  displayName?: string;
  password: string;
  isLocalAdmin?: boolean;
}): Promise<{ id: number }> {
  const res = await adminFetch("/admin/users", {
    method: "POST",
    body: JSON.stringify(data),
    // Surface the server's actionable rejection (password policy, duplicate,
    // non-local domain) — the create dialog renders this string in-dialog.
    onError: problemDetail,
  });
  return (await res.json()) as { id: number };
}

export async function adminUserUpdate(
  id: number,
  patch: Partial<Pick<AdminUser, "displayName" | "enabled" | "isLocalAdmin">>,
): Promise<void> {
  await adminFetch(`/admin/users/${id}`, {
    method: "PUT",
    body: JSON.stringify(patch),
    onError: problemDetail,
  });
}

export async function adminUserResetPassword(
  id: number,
  password: string,
  mustChange = true,
): Promise<void> {
  await adminFetch(`/admin/users/${id}/password`, {
    method: "PUT",
    body: JSON.stringify({ password, mustChange }),
    // Surface the server's actionable password-policy rejection in the reset
    // dialog instead of a generic status string; never echo raw 5xx bodies.
    onError: problemDetail,
  });
}

export interface Alias {
  id: number;
  email: string;
  isPrimary: boolean;
}

export async function adminUserAliases(id: number): Promise<Alias[]> {
  const res = await adminFetch(`/admin/users/${id}/aliases`);
  return (await res.json()) as Alias[];
}

export async function adminUserAddAlias(
  id: number,
  email: string,
): Promise<{ id: number }> {
  const res = await adminFetch(`/admin/users/${id}/aliases`, {
    method: "POST",
    body: JSON.stringify({ email }),
    onError: problemDetail,
  });
  return (await res.json()) as { id: number };
}

export async function adminUserRemoveAlias(
  userId: number,
  aliasId: number,
): Promise<void> {
  await adminFetch(`/admin/users/${userId}/aliases/${aliasId}`, {
    method: "DELETE",
  });
}

export interface Quota {
  quotaBytes: number;
  usedBytes: number;
  sendingQuotaDay: number;
  sendingSentToday: number;
}

export async function adminUserQuota(id: number, request?: MailRequest): Promise<Quota> {
  verifyReceipt(validId(id));
  const quota = await mailJson<Quota>(`/admin/users/${id}/quota`, request, 200);
  verifyReceipt(quota && [quota.quotaBytes, quota.usedBytes, quota.sendingQuotaDay, quota.sendingSentToday]
    .every((value) => Number.isSafeInteger(value) && value >= 0)
    && quota.sendingQuotaDay <= 2147483647 && quota.sendingSentToday <= 2147483647);
  return quota;
}

export async function adminUserDelete(id: number): Promise<void> {
  await adminFetch(`/admin/users/${id}`, { method: "DELETE" });
}

export interface MailboxLifecycleState {
  mailboxId: string;
  binding: "bound" | "retained" | "shared";
  access: "active" | "suspended" | "detached";
  delivery: "accepting" | "rejecting" | "redirecting";
  boundUserId: string | null;
  generation: string;
  retainedAt: string | null;
  retentionUntil: string | null;
  reason: string | null;
}

export interface MailboxLifecyclePreview {
  state: MailboxLifecycleState;
  addresses: string[];
  messageCount: number;
  blobCount: number;
  blockers: Array<{
    domain: string;
    kind: string;
    count: number;
    until?: string | null;
  }>;
  previewDigest: string;
}

export interface RetainedMailbox {
  mailboxId: string;
  email: string;
  displayName: string;
  generation: string;
  access: "detached";
  delivery: "accepting" | "rejecting" | "redirecting";
  retainedAt: string;
  retentionUntil: string;
  addresses: string[];
}

export async function adminRetainedMailboxes(): Promise<RetainedMailbox[]> {
  const response = await adminFetch("/admin/mailboxes/retained", {
    onError: problemDetail,
  });
  return ((await response.json()) ?? []) as RetainedMailbox[];
}

export async function adminMailboxLifecyclePreview(
  mailboxId: number,
): Promise<MailboxLifecyclePreview> {
  const response = await adminFetch(
    `/admin/mailboxes/${mailboxId}/lifecycle/preview`,
    { onError: problemDetail },
  );
  return (await response.json()) as MailboxLifecyclePreview;
}

export async function adminMailboxLifecycleTransition(
  mailboxId: number,
  action: "suspend" | "resume" | "detach_retain" | "reconnect",
  expectedGeneration: string,
  reason: string,
  extra: Record<string, string> = {},
): Promise<MailboxLifecycleState> {
  const idempotencyKey = crypto.randomUUID();
  const response = await adminFetch(`/admin/mailboxes/${mailboxId}/lifecycle`, {
    method: "POST",
    headers: { "Idempotency-Key": idempotencyKey, "X-Audit-Reason": reason },
    body: JSON.stringify({
      action,
      expectedGeneration,
      reason,
      idempotencyKey,
      ...extra,
    }),
    onError: problemDetail,
  });
  return (await response.json()) as MailboxLifecycleState;
}

export async function adminMailboxPurgeSchedule(
  mailboxId: number,
  expectedGeneration: string,
  previewDigest: string,
  approverUserId: number,
  reason: string,
): Promise<{
  purgeRequestId: string;
  approvalRequestId: number;
  eligibleAt: string;
}> {
  const idempotencyKey = crypto.randomUUID();
  const response = await adminFetch(`/admin/mailboxes/${mailboxId}/purge`, {
    method: "POST",
    headers: { "Idempotency-Key": idempotencyKey, "X-Audit-Reason": reason },
    body: JSON.stringify({
      expectedGeneration,
      previewDigest,
      approverUserId: String(approverUserId),
      reason,
      idempotencyKey,
    }),
    onError: problemDetail,
  });
  return (await response.json()) as {
    purgeRequestId: string;
    approvalRequestId: number;
    eligibleAt: string;
  };
}

export async function adminMailboxPurgeCancel(
  purgeRequestId: string,
  reason: string,
): Promise<{
  purgeRequestId: string;
  mailboxId: string;
  state: "cancelled";
  generation: string;
}> {
  const idempotencyKey = crypto.randomUUID();
  const response = await adminFetch(
    `/admin/mailbox-purges/${adminPathSegment(purgeRequestId)}/cancel`,
    {
      method: "POST",
      headers: { "Idempotency-Key": idempotencyKey, "X-Audit-Reason": reason },
      body: JSON.stringify({ reason, idempotencyKey }),
      onError: problemDetail,
    },
  );
  return (await response.json()) as {
    purgeRequestId: string;
    mailboxId: string;
    state: "cancelled";
    generation: string;
  };
}

export async function adminUserImportCSV(file: File): Promise<{
  created: number;
  failed: Array<{ row: number; email: string; error: string }>;
}> {
  const form = new FormData();
  form.append("file", file);
  const res = await adminFetch("/admin/users/import", {
    method: "POST",
    body: form,
  });
  return (await res.json()) as {
    created: number;
    failed: Array<{ row: number; email: string; error: string }>;
  };
}

export async function adminUserSetQuota(
  id: number,
  patch: Partial<Quota>,
  request?: MailRequest,
): Promise<void> {
  verifyReceipt(validId(id));
  const { quotaBytes, sendingQuotaDay } = patch;
  verifyReceipt(
    (quotaBytes !== undefined || sendingQuotaDay !== undefined) &&
    (quotaBytes === undefined || validId(quotaBytes)) &&
    (sendingQuotaDay === undefined || (validId(sendingQuotaDay) && sendingQuotaDay <= 2147483647)),
  );
  await mailResponse(`/admin/users/${id}/quota`, request, 204, {
    method: "PUT",
    body: JSON.stringify({ quotaBytes, sendingQuotaDay }),
  });
}

// ── App access entitlements (B8) ──

export interface AppEntitlement {
  app: string;
  enabled: boolean;
}

export async function adminUserAppAccess(
  userId: number,
): Promise<AppEntitlement[]> {
  const res = await adminFetch(`/admin/users/${userId}/app-access`);
  return (await res.json()) as AppEntitlement[];
}

export async function adminUserSetAppAccess(
  userId: number,
  app: string,
  enabled: boolean,
): Promise<void> {
  await adminFetch(`/admin/users/${adminPathSegment(userId)}/app-access/${adminPathSegment(app)}`, {
    method: "PUT",
    body: JSON.stringify({ enabled }),
  });
}

// ── Rules ──

export type AdminRule = components["schemas"]["Rules.AdminRule"];
export type AdminRuleUpdateInput = components["schemas"]["Rules.AdminRuleUpdateInput"];

// ── Retention Policies ──

export interface RetentionPolicy {
  id: number;
  name: string;
  description?: string;
  retainDays: number | null; // null = forever
  action: "delete" | "hold" | "archive";
  isDefault: boolean;
  domainId?: number;
  createdAt: string;
}

export interface LogRetentionSettings {
  messageTraceDays: number | null;
  mailboxAuditLogDays: number | null;
  authEventDays: number | null;
  webhookDeliveryDays: number | null;
}

type RetentionRequest = { signal?: AbortSignal; stillCurrent?: () => boolean };

function requireReceipt(response: Response, status: number): void {
  if (response.status !== status) throw new Error("Unconfirmed retention response");
}

export async function adminRetentionPolicies(request?: RetentionRequest): Promise<RetentionPolicy[]> {
  const res = await adminFetch("/admin/retention/policies", request);
  requireReceipt(res, 200);
  return (await res.json()) as RetentionPolicy[];
}

export async function adminRetentionCreate(
  data: Omit<RetentionPolicy, "id" | "createdAt">,
  request?: RetentionRequest,
): Promise<{ id: number }> {
  const res = await adminFetch("/admin/retention/policies", {
    ...request,
    method: "POST",
    body: JSON.stringify(data),
  });
  requireReceipt(res, 201);
  const result = await res.json();
  if (!Number.isSafeInteger(result?.id) || result.id <= 0) throw new Error("Unconfirmed policy ID");
  return { id: result.id };
}

export async function adminRetentionUpdate(
  id: number,
  patch: Partial<Omit<RetentionPolicy, "id" | "createdAt">>,
  request?: RetentionRequest,
): Promise<void> {
  const response = await adminFetch(`/admin/retention/policies/${id}`, {
    ...request,
    method: "PUT",
    body: JSON.stringify(patch),
  });
  requireReceipt(response, 204);
}

export async function adminRetentionDelete(id: number, request?: RetentionRequest): Promise<void> {
  const response = await adminFetch(`/admin/retention/policies/${id}`, { ...request, method: "DELETE" });
  requireReceipt(response, 204);
}

export async function adminLogRetention(request?: RetentionRequest): Promise<LogRetentionSettings> {
  const res = await adminFetch("/admin/retention/logs", request);
  requireReceipt(res, 200);
  return (await res.json()) as LogRetentionSettings;
}

export async function adminLogRetentionSet(
  settings: LogRetentionSettings,
  request?: RetentionRequest,
): Promise<void> {
  const response = await adminFetch("/admin/retention/logs", {
    ...request,
    method: "PUT",
    body: JSON.stringify(settings),
  });
  requireReceipt(response, 204);
}

export async function adminRetentionPrune(request?: RetentionRequest): Promise<
  { table: string; deleted: number }[]
> {
  const res = await adminFetch("/admin/retention/prune", { ...request, method: "POST" });
  requireReceipt(res, 200);
  return (await res.json()) as { table: string; deleted: number }[];
}

// ── Rules ──

// ── Domains ──

export interface Domain {
  id: number;
  name: string;
  isPrimary: boolean;
  isLocal: boolean;
  catchAllMailboxId?: number;
  dkimSelector?: string;
  dkimKeyExpiresAt?: string;
  spfRecord?: string;
  dmarcPolicy: string;
  dmarcRua?: string;
  dmarcRuf?: string;
  mtaStsPolicy: string;
  maxMessageBytes: number;
  createdAt: string;
}

export async function adminDomainList(): Promise<Domain[]> {
  const res = await adminFetch("/admin/domains");
  return (await res.json()) as Domain[];
}

export async function adminDomainCreate(
  data: Omit<Domain, "id" | "createdAt">,
): Promise<{ id: number }> {
  const res = await adminFetch("/admin/domains", {
    method: "POST",
    body: JSON.stringify(data),
    onError: problemDetail,
  });
  return (await res.json()) as { id: number };
}

export async function adminDomainUpdate(
  id: number,
  patch: Partial<Omit<Domain, "id" | "createdAt">>,
): Promise<void> {
  await adminFetch(`/admin/domains/${id}`, {
    method: "PUT",
    body: JSON.stringify(patch),
    onError: problemDetail,
  });
}

export async function adminDomainDelete(id: number): Promise<void> {
  await adminFetch(`/admin/domains/${id}`, {
    method: "DELETE",
    onError: problemDetail,
  });
}

// ── Rules ──

export async function adminRuleList(): Promise<AdminRule[]> {
  const { data, error, response } = await adminEdgeClient.GET("/api/admin/rules");
  if (!response.ok || data === undefined) throw toEdgeProblemError(error, response);
  return data;
}

export async function adminRuleUpdate(
  id: number,
  data: AdminRuleUpdateInput,
): Promise<void> {
  const { error, response } = await adminEdgeClient.PUT("/api/admin/rules/{id}", {
    params: { path: { id } },
    body: data,
  });
  if (!response.ok) throw toEdgeProblemError(error, response);
}

export async function adminRuleDelete(id: number): Promise<void> {
  const { error, response } = await adminEdgeClient.DELETE("/api/admin/rules/{id}", {
    params: { path: { id } },
  });
  if (!response.ok) throw toEdgeProblemError(error, response);
}

// ── System Config ──

export interface ConfigItem {
  key: string;
  value: unknown;
  encrypted: boolean;
}

export async function adminConfigGet(key: string, request?: RetentionRequest): Promise<ConfigItem> {
  const res = await adminFetch(`/admin/system/config/${adminPathSegment(key)}`, request);
  if (request) requireReceipt(res, 200);
  return (await res.json()) as ConfigItem;
}

export async function adminConfigSet(
  key: string,
  value: unknown,
  encrypted = false,
  options: RetentionRequest & { requireNoContent?: boolean } = {},
): Promise<void> {
  const { requireNoContent, ...request } = options;
  const res = await adminFetch(`/admin/system/config/${adminPathSegment(key)}`, {
    ...request,
    method: "PUT",
    body: JSON.stringify({ value, encrypted }),
  });
  if (requireNoContent) requireReceipt(res, 204);
}

// ── Auth Methods ──

export interface AuthMethod {
  slug: string;
  name: string;
  enabled: boolean;
  priority: number;
  config?: unknown;
}

export async function adminAuthMethodList(): Promise<AuthMethod[]> {
  const res = await adminFetch("/admin/auth/methods");
  return (await res.json()) as AuthMethod[];
}

export async function adminAuthMethodUpdate(
  slug: string,
  patch: Partial<Pick<AuthMethod, "enabled" | "priority">>,
): Promise<void> {
  await adminFetch(`/admin/auth/methods/${adminPathSegment(slug)}`, {
    method: "PUT",
    body: JSON.stringify(patch),
  });
}

// ── Departments ──

export interface TreeNode {
  id: number;
  name: string;
  parentId?: number;
  path: string;
  ldapOu: string;
  sortOrder: number;
  userCount: number;
  children: TreeNode[];
}

export async function adminDeptTree(): Promise<TreeNode[]> {
  const res = await adminFetch("/admin/departments/tree");
  // Go marshals a nil slice as `null` (zero departments) — normalize so
  // flatDepts()/#each consumers don't throw "not iterable" and wedge the page.
  return ((await res.json()) ?? []) as TreeNode[];
}

export async function adminDeptCreate(data: {
  name: string;
  parentId?: number | null;
  ldapOu?: string;
}): Promise<{ id: number }> {
  const res = await adminFetch("/admin/departments", {
    method: "POST",
    body: JSON.stringify(data),
    onError: problemDetail,
  });
  return (await res.json()) as { id: number };
}

export async function adminDeptUpdate(
  id: number,
  data: {
    name?: string;
    ldapOu?: string;
    parentId?: number | null;
    sortOrder?: number;
  },
): Promise<void> {
  await adminFetch(`/admin/departments/${id}`, {
    method: "PUT",
    body: JSON.stringify(data),
    onError: problemDetail,
  });
}

export async function adminDeptDelete(id: number): Promise<void> {
  await adminFetch(`/admin/departments/${id}`, {
    method: "DELETE",
    onError: problemDetail,
  });
}

export async function adminDeptAssignUser(
  userId: number,
  departmentId: number | null,
): Promise<void> {
  await adminFetch("/admin/departments/assign-user", {
    method: "POST",
    body: JSON.stringify({ userId, departmentId }),
    onError: problemDetail,
  });
}

// ── Message Trace ──

export interface TraceRecord {
  id: number;
  messageId: string;
  event: string;
  fromAddr: string;
  rcptAddr: string;
  remoteHost?: string;
  details?: unknown;
  occurredAt: string;
}

export interface TraceResponse {
  records: TraceRecord[];
  total: number;
  limit: number;
  offset: number;
}

// ── Reports ──

export interface DailyStat {
  date: string;
  sent: number;
  received: number;
  bounced: number;
  spam: number;
}

export interface ActorStat {
  email: string;
  count: number;
}

export interface RuleStat {
  ruleName: string;
  count: number;
}

export interface MailFlowSummary {
  period: string;
  totalSent: number;
  totalReceived: number;
  totalBounced: number;
  spamCount: number;
  daily: DailyStat[];
  topSenders: ActorStat[];
  topRecipients: ActorStat[];
  ruleTriggers: RuleStat[];
}

// ── DNS Wizard ──

export interface DKIMRecord {
  selector: string;
  record: string;
}

export interface DNSRecords {
  domain: string;
  mx: string;
  spf: string;
  dkim: DKIMRecord[];
  dmarc: string;
  mtasts?: string;
  tlsa?: string;
  reverseDns?: string;
  recommendedA?: string;
}

export interface DNSCheck {
  type: string;
  name: string;
  status: string;
  value?: string;
  expected?: string;
}

export interface DNSHealth {
  domain: string;
  checks: DNSCheck[];
  allPass: boolean;
}

export async function adminDNSGenerate(domain: string): Promise<DNSRecords> {
  const res = await adminFetch(
    `/admin/dns/records?domain=${encodeURIComponent(domain)}`,
  );
  return (await res.json()) as DNSRecords;
}

export async function adminDNSVerify(domain: string): Promise<DNSHealth> {
  const res = await adminFetch(
    `/admin/dns/verify?domain=${encodeURIComponent(domain)}`,
  );
  return (await res.json()) as DNSHealth;
}

// ── TLS Policy ──

export type TLSPolicy = components["schemas"]["Admin.OutboundTlsPolicy"];

export async function adminGetTLSPolicy(): Promise<TLSPolicy> {
  const { data, error, response } = await adminEdgeClient.GET(
    "/api/admin/outbound-tls-policy",
  );
  if (!response.ok || error !== undefined || data === undefined) {
    throw toEdgeProblemError(error, response);
  }
  return data;
}

export async function adminPutTLSPolicy(policy: TLSPolicy): Promise<void> {
  const { error, response } = await adminEdgeClient.PUT(
    "/api/admin/outbound-tls-policy",
    {
      body: policy,
    },
  );
  if (!response.ok || error !== undefined) {
    throw toEdgeProblemError(error, response);
  }
}

// ── Alerts ──

export interface AlertStatus {
  checkName: string;
  consecutive: number;
  lastError?: string;
  lastChecked?: string;
  alertSentAt?: string;
  suppressed: boolean;
}

export async function adminAlertList(): Promise<AlertStatus[]> {
  const res = await adminFetch("/admin/alerts");
  return (await res.json()) as AlertStatus[];
}

export async function adminAlertAck(checkName: string): Promise<void> {
  await adminFetch("/admin/alerts/ack", {
    method: "POST",
    body: JSON.stringify({ checkName }),
  });
}

export async function adminAlertUnsuppress(checkName: string): Promise<void> {
  await adminFetch("/admin/alerts/unsuppress", {
    method: "POST",
    body: JSON.stringify({ checkName }),
  });
}

// ── Mailboxes ──

export interface AdminMailbox {
  id: number;
  userId: number | null;
  userEmail: string;
  email: string;
  displayName: string;
  domainName: string;
  isPrimary: boolean;
  type: string;
  quotaBytes: number;
  usedBytes: number;
  enabled: boolean;
  deletedPurgeDays: number | null;
  spamPurgeDays: number | null;
  litigationHold: boolean;
  createdAt: string;
}

export interface AdminFolder {
  id: number;
  mailboxId: number;
  name: string;
  role: string;
  path: string;
  totalCount: number;
  unreadCount: number;
}

export async function adminMailboxList(
  q?: string,
  userId?: number,
  request?: MailRequest | AbortSignal,
): Promise<AdminMailbox[]> {
  const sp = new URLSearchParams();
  if (q) sp.set("q", q);
  if (userId) sp.set("user_id", String(userId));
  const result = await mailJson<AdminMailbox[]>("/admin/mailboxes?" + sp.toString(), asMailRequest(request), 200);
  return requireRows(result, row => typeof row.email === "string" && row.email.trim().length > 0
    && typeof row.displayName === "string" && typeof row.userEmail === "string"
    && (row.userId === null || validId(row.userId)) && typeof row.enabled === "boolean"
    && Number.isSafeInteger(row.usedBytes) && row.usedBytes >= 0
    && Number.isSafeInteger(row.quotaBytes) && row.quotaBytes >= 0);
}

export async function adminMailboxCreate(data: {
  userId: number;
  email: string;
  displayName: string;
  type: "personal";
  quotaBytes?: number;
}, request?: MailRequest): Promise<{ id: number }> {
  const result = await mailJson<{ id: number }>("/admin/mailboxes", request, 201, {
    method: "POST",
    body: JSON.stringify(data),
    onError: problemDetail,
  });
  verifyReceipt(validId(result?.id));
  return { id: result.id };
}

export async function adminMailboxUpdate(
  id: number,
  // PUT resets either missing purge value to the global default.
  patch: Pick<AdminMailbox, "deletedPurgeDays" | "spamPurgeDays"> &
    Partial<Pick<AdminMailbox, "displayName" | "quotaBytes" | "enabled" | "litigationHold">>,
  request?: MailRequest,
): Promise<void> {
  verifyReceipt(validId(id));
  await mailResponse(`/admin/mailboxes/${id}`, request, 204, {
    method: "PUT",
    body: JSON.stringify(patch),
    onError: problemDetail,
  });
}

export async function adminMailboxDelete(id: number, request?: MailRequest): Promise<void> {
  verifyReceipt(validId(id));
  await mailResponse(`/admin/mailboxes/${id}`, request, 204, { method: "DELETE" });
}

export async function adminMailboxFolders(
  mbId: number,
  request?: MailRequest,
): Promise<AdminFolder[]> {
  verifyReceipt(validId(mbId));
  const result = await mailJson<AdminFolder[]>(`/admin/mailboxes/${mbId}/folders`, request, 200);
  return requireRows(result, row => row.mailboxId === mbId && typeof row.path === "string" && row.path.length > 0
    && typeof row.name === "string" && typeof row.role === "string"
    && Number.isSafeInteger(row.unreadCount) && row.unreadCount >= 0
    && Number.isSafeInteger(row.totalCount) && row.totalCount >= 0);
}

export async function adminMailboxCreateFolder(
  mbId: number,
  data: { name: string; parentId?: number },
  request?: MailRequest,
): Promise<{ id: number }> {
  verifyReceipt(validId(mbId));
  const result = await mailJson<{ id: number }>(`/admin/mailboxes/${mbId}/folders`, request, 201, {
    method: "POST",
    body: JSON.stringify(data),
  });
  verifyReceipt(validId(result?.id));
  return { id: result.id };
}

export async function adminMailboxDeleteFolder(
  mbId: number,
  folderId: number,
  request?: MailRequest,
): Promise<void> {
  verifyReceipt(validId(mbId) && validId(folderId));
  await mailResponse(`/admin/mailboxes/${mbId}/folders/${folderId}`, request, 204, {
    method: "DELETE",
  });
}

type ImportSummary = {
  imported: number;
  failed: Array<{ index?: number; file?: string; error: string }>;
};
type ImportWire = { imported: number; failed: ImportSummary["failed"] | null };

export async function adminMailboxImport(
  mbId: number,
  file: File,
  folderId?: number,
  request?: MailRequest,
): Promise<ImportSummary> {
  verifyReceipt(validId(mbId) && (folderId === undefined || validId(folderId)));
  const form = new FormData();
  form.append("file", file);
  if (folderId) form.append("folder_id", String(folderId));
  const result = await mailJson<ImportWire>(`/admin/mailboxes/${mbId}/import`, request, 200, {
    method: "POST",
    body: form,
  });
  verifyReceipt(Number.isSafeInteger(result?.imported) && result.imported >= 0);
  const failed = result.failed === null ? [] : result.failed;
  verifyReceipt(Array.isArray(failed) && failed.every(item => typeof item?.error === "string"
    && (item.index === undefined || (Number.isSafeInteger(item.index) && item.index >= 0))
    && (item.file === undefined || typeof item.file === "string")));
  return { imported: result.imported, failed };
}

export async function adminMailboxExport(
  mbId: number,
  format: "mbox" | "eml",
  folderId?: number,
  request?: MailRequest,
): Promise<Blob> {
  verifyReceipt(validId(mbId) && (folderId === undefined || validId(folderId)));
  const sp = new URLSearchParams();
  sp.set("format", format);
  if (folderId) sp.set("folder_id", String(folderId));

  return mailboxBlob(`/admin/mailboxes/${mbId}/export?` + sp.toString(), request,
    format === "mbox" ? "application/mbox" : "application/zip");
}

// ── Reports ──

export async function adminReportsSummary(
  days = 7,
  signal?: AbortSignal,
): Promise<MailFlowSummary> {
  const res = await adminFetch(`/admin/reports/summary?days=${days}`, signal ? { signal } : undefined);
  return (await res.json()) as MailFlowSummary;
}

// ── Message Trace ──

interface TraceFilters {
  from?: string;
  to?: string;
  subject?: string;
  event?: string;
  status?: string;
  dateFrom?: string;
  dateTo?: string;
}

type TraceSearchParams = TraceFilters & { limit?: number; offset?: number };

function traceQuery(params: TraceSearchParams, paged: boolean): string {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (!paged && (key === "limit" || key === "offset")) continue;
    if (value === undefined || value === "") continue;
    const text = String(value);
    // datetime-local has no offset. Preserve already qualified timestamps,
    // including fractions more precise than JavaScript milliseconds.
    const local =
      (key === "dateFrom" || key === "dateTo") &&
      /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?$/.test(text);
    query.set(key, local ? new Date(text).toISOString() : text);
  }
  return query.toString();
}

export async function adminTraceExport(params: TraceFilters): Promise<Blob> {
  const res = await adminFetch("/admin/trace/export?" + traceQuery(params, false));
  return await res.blob();
}

export async function adminTraceSearch(
  params: TraceSearchParams,
): Promise<TraceResponse> {
  const res = await adminFetch("/admin/trace?" + traceQuery(params, true));
  return (await res.json()) as TraceResponse;
}

export interface TraceEvent {
  event: string;
  rcptAddr: string | null;
  fromAddr: string | null;
  remoteHost: string | null;
  details: unknown | null;
  occurredAt: string;
}

export interface QueueState {
  status: string;
  attemptCount: number;
  nextAttemptAt: string | null;
  lastError: string | null;
  rcptAddrs: string[];
  queuedAt: string;
}

export interface TraceTimeline {
  messageId: string;
  events: TraceEvent[];
  queue: QueueState | null;
  multiRecipient: boolean;
  // Phase 2b: per-recipient cross-mailbox delivery, server-sorted problems-first.
  // Reuses the `Recipient` shape from `$lib/types/delivery` verbatim (do NOT redefine it).
  recipients?: Recipient[];
  // Phase 2b: the server-MAPPED queue verdict (e.g. pending→queued) — NOT the raw
  // `queue.status` enum. Rendered directly into `OutboundTimeline`.
  overallStatus?: string;
  // Phase 2b: attempts pruned (retention window) but the queue row is terminal →
  // show the "detail expired" note instead of fabricating per-recipient rows.
  detailExpired?: boolean;
}

export async function adminTraceTimeline(
  messageId: string,
): Promise<TraceTimeline> {
  const res = await adminFetch(`/admin/trace/${encodeURIComponent(messageId)}`);
  return (await res.json()) as TraceTimeline;
}

// ── Storage ──

export interface StorageStatus {
  mode: string;
  deploymentID: string;
  version: string;
  buckets: { count: number };
  objects: { count: number };
  usage: { size: number };
  backend: {
    type: number;
    onlineDisks: number;
    offlineDisks: number;
    totalSets: number[];
    drivesPerSet: number[];
    standardParity: number;
  };
  pools: Array<{
    index: number;
    sets: number;
    rawUsage: number;
    rawCapacity: number;
    objects: number;
  }>;
  servers: Array<{
    endpoint: string;
    state: string;
    version: string;
    uptime: number;
    poolNumber: number;
    drives: Array<{
      endpoint: string;
      state: string;
      used: number;
      total: number;
    }>;
  }>;
  healing: {
    scannedItems: number;
    healDisks: string[];
    sets: unknown[];
  };
}

export interface DRScan {
  id: number;
  status: string;
  totalScanned: number;
  orphanedCount: number;
  missingCount: number;
  reimportedCount: number;
  startedAt: string;
  completedAt?: string;
  details?: Array<{ sha256: string; issue: string; size?: number }>;
}

export async function adminStorageStatus(): Promise<StorageStatus> {
  const res = await adminFetch("/admin/storage/status");
  return (await res.json()) as StorageStatus;
}

export async function adminStorageDRScanStart(): Promise<{ id: number }> {
  const res = await adminFetch("/admin/storage/dr-scan", { method: "POST" });
  return (await res.json()) as { id: number };
}

export async function adminStorageDRScanList(): Promise<DRScan[]> {
  const res = await adminFetch("/admin/storage/dr-scan");
  return (await res.json()) as DRScan[];
}

export async function adminStorageDRScanGet(id: number): Promise<DRScan> {
  const res = await adminFetch(`/admin/storage/dr-scan/${id}`);
  return (await res.json()) as DRScan;
}

export async function adminStorageDRScanReconcile(
  id: number,
): Promise<{ reimported: number }> {
  const res = await adminFetch(`/admin/storage/dr-scan/${id}/reconcile`, {
    method: "POST",
  });
  return (await res.json()) as { reimported: number };
}

// ── Feature Toggles ──

export interface FeatureToggle {
  key: string;
  enabled: boolean;
  storedEnabled: boolean | null;
  defaultEnabled: boolean;
  classification: "known" | "unknown";
  registryMode: "observe" | "enforce";
  gatewayEffective: boolean;
  gatewaySource: "environment" | "database" | "default";
  authserverEffective: null;
  authserverSource: "not_reported";
  changeMode: "live" | "disconnect-live-clients" | "";
  disableBehavior: "immediate" | "stop-admission-drain-existing" | "";
  dependencies: string[];
  confirmationRequired: boolean;
  description?: string;
}

export async function adminFeatureList(): Promise<FeatureToggle[]> {
  const res = await adminFetch("/admin/features");
  const rows = (await res.json()) as FeatureToggle[];
  if (!Array.isArray(rows)) throw new Error("invalid feature registry response");
  const keys = new SvelteSet<string>();
  for (const row of rows) {
    if (
      typeof row?.key !== "string" || !row.key.trim() || keys.has(row.key) ||
      typeof row.enabled !== "boolean" ||
      typeof row.defaultEnabled !== "boolean" ||
      typeof row.gatewayEffective !== "boolean" ||
      row.authserverEffective !== null ||
      row.authserverSource !== "not_reported" ||
      !["environment", "database", "default"].includes(row.gatewaySource) ||
      !["known", "unknown"].includes(row.classification) ||
      !["observe", "enforce"].includes(row.registryMode) ||
      !["", "live", "disconnect-live-clients"].includes(row.changeMode ?? "") ||
      !["", "immediate", "stop-admission-drain-existing"].includes(
        row.disableBehavior ?? "",
      ) ||
      !Array.isArray(row.dependencies ?? []) ||
      !(row.dependencies ?? []).every((key) => typeof key === "string") ||
      !["boolean", "undefined"].includes(typeof row.confirmationRequired) ||
      (row.storedEnabled !== null && typeof row.storedEnabled !== "boolean")
    ) {
      throw new Error("invalid feature registry response");
    }
    keys.add(row.key);
  }
  for (const row of rows) {
    row.changeMode ??= "";
    row.disableBehavior ??= "";
    row.dependencies ??= [];
    row.confirmationRequired ??= false;
  }
  return rows;
}

export async function adminFeatureSet(
  key: string,
  enabled: boolean,
  reason: string,
): Promise<void> {
  await adminFetch(`/admin/features/${encodeURIComponent(key)}`, {
    method: "PUT",
    headers: { "X-Audit-Reason": reason.trim() },
    body: JSON.stringify({ enabled }),
  });
}

export async function adminFeatureDeleteUnknown(
  key: string,
  reason: string,
): Promise<void> {
  await adminFetch(`/admin/features/${encodeURIComponent(key)}`, {
    method: "DELETE",
    headers: { "X-Audit-Reason": reason.trim() },
  });
}

export async function adminFeatureRegistryModeSet(
  mode: "observe" | "enforce",
  reason: string,
): Promise<{ mode: "observe" | "enforce"; registryDigest: string }> {
  const res = await adminFetch("/admin/features/registry-mode", {
    method: "PUT",
    headers: { "X-Audit-Reason": reason.trim() },
    body: JSON.stringify({ mode }),
  });
  return (await res.json()) as {
    mode: "observe" | "enforce";
    registryDigest: string;
  };
}

// ── AD (Active Directory) ──

export interface ADHealth {
  lastSync: string | null;
  status: "healthy" | "error" | "unknown";
  checked: number;
  created: number;
  updated: number;
  disabled: number;
  skipped: number;
  errors: number;
  pendingConflicts: number;
}

export async function adminADHealth(): Promise<ADHealth> {
  const res = await adminFetch("/admin/ad/health");
  return (await res.json()) as ADHealth;
}

export async function adminADConfig(): Promise<Record<string, string>> {
  const res = await adminFetch("/admin/ad/config");
  return (await res.json()) as Record<string, string>;
}

export async function adminADSetConfig(
  cfg: Record<string, string>,
): Promise<void> {
  await adminFetch("/admin/ad/config", {
    method: "PUT",
    body: JSON.stringify(cfg),
  });
}

export async function adminADTestConnection(): Promise<{ checked: number }> {
  const res = await adminFetch("/admin/ad/test-connection", { method: "POST" });
  return (await res.json()) as { checked: number };
}

export async function adminADSync(): Promise<{
  checked: number;
  created: number;
  updated: number;
}> {
  const res = await adminFetch("/admin/ad/sync", { method: "POST" });
  return (await res.json()) as {
    checked: number;
    created: number;
    updated: number;
  };
}

export interface SyncLogEntry {
  source: string;
  checked: number;
  created: number;
  updated: number;
  disabled: number;
  skipped: number;
  errors: number;
  durationSeconds: number;
  syncedAt: string;
  details: unknown;
}

export interface SyncConflict {
  id: number;
  userId: number;
  email: string;
  field: string;
  localValue: string;
  remoteValue: string;
  detectedAt: string;
}

export async function adminADConflicts(): Promise<SyncConflict[]> {
  const res = await adminFetch("/admin/ad/conflicts");
  return (await res.json()) as SyncConflict[];
}

export async function adminADResolveConflict(
  id: number,
  resolution: "keep_local" | "accept_remote",
): Promise<void> {
  await adminFetch(`/admin/ad/conflicts/${id}/resolve`, {
    method: "POST",
    body: JSON.stringify({ resolution }),
  });
}

export async function adminADResolveAllConflicts(
  resolution: "keep_local" | "accept_remote",
): Promise<void> {
  await adminFetch("/admin/ad/conflicts/resolve-all", {
    method: "POST",
    body: JSON.stringify({ resolution }),
  });
}

// ── Custom LDAP sync ─────────────────────────────────────────────────
// Mirrors the AD functions above; "Test connection" is a true dry-run (bind +
// search first N + count, zero writes) — unlike the AD twin, it never
// mutates the users table.

export interface LDAPHealth {
  lastSync: string | null;
  status: "healthy" | "error" | "unknown";
  checked: number;
  created: number;
  updated: number;
  disabled: number;
  skipped: number;
  errors: number;
  pendingConflicts: number;
}

export async function adminLDAPHealth(): Promise<LDAPHealth> {
  const res = await adminFetch("/admin/ldap/health");
  return (await res.json()) as LDAPHealth;
}

export async function adminLDAPConfig(): Promise<Record<string, string>> {
  const res = await adminFetch("/admin/ldap/config");
  return (await res.json()) as Record<string, string>;
}

export async function adminLDAPSetConfig(
  cfg: Record<string, string>,
): Promise<void> {
  await adminFetch("/admin/ldap/config", {
    method: "PUT",
    body: JSON.stringify(cfg),
  });
}

// The Rust LDAP dry run reports its three public failure classes as 500s.
// Translate exact known classifications locally. All other 5xx details stay private.
async function ldapTestConnectionError(res: Response): Promise<string> {
  const mediaType = res.headers.get("content-type")?.split(";", 1)[0].trim().toLowerCase();
  if (res.status !== 500 || mediaType !== "application/problem+json") {
    return problemDetail(res);
  }
  const body = await res.json().catch(() => null);
  if (body?.status !== 500) return problemDetail(res);
  switch (body.detail) {
    case "Could not reach the directory server. Check the host, port, and network path.":
      return translateWithFallback("admin.ldap.error.network", "Could not reach the directory server. Check the host, port, and network path.");
    case "Bind failed. Check the bind DN and password.":
      return translateWithFallback("admin.ldap.error.bind_auth", "Bind failed. Check the bind DN and password.");
    case "Directory search failed. Check the base DN and user filter.":
      return translateWithFallback("admin.ldap.error.search", "Directory search failed. Check the base DN and user filter.");
    default:
      return problemDetail(res);
  }
}

export async function adminLDAPTestConnection(): Promise<{ checked: number }> {
  const res = await adminFetch("/admin/ldap/test-connection", {
    method: "POST",
    onError: ldapTestConnectionError,
  });
  return (await res.json()) as { checked: number };
}

export interface LDAPPreviewRow {
  email: string;
  displayName: string;
  action: "create" | "update" | "disable" | "skip";
  reason?: string;
}

export interface LDAPPreview {
  total: number;
  rows: LDAPPreviewRow[];
}

export async function adminLDAPPreview(limit = 25): Promise<LDAPPreview> {
  const res = await adminFetch(`/admin/ldap/preview?limit=${limit}`, {
    onError: problemDetail,
  });
  return (await res.json()) as LDAPPreview;
}

export async function adminLDAPSync(): Promise<{
  checked: number;
  created: number;
  updated: number;
}> {
  const res = await adminFetch("/admin/ldap/sync", { method: "POST" });
  return (await res.json()) as {
    checked: number;
    created: number;
    updated: number;
  };
}

export async function adminLDAPSyncLog(
  limit?: number,
): Promise<SyncLogEntry[]> {
  const res = await adminFetch(`/admin/ldap/sync-log?limit=${limit || 20}`);
  return (await res.json()) as SyncLogEntry[];
}

// ── Global Migration Source Config ───────────────────────────────────────

export interface GlobalIMAPConfig {
  host: string;
  port: number;
  tls_mode: string;
}

export interface GlobalEWSConfig {
  serverURL: string;
  username: string;
  password: string;
  authMode: "impersonation" | "per_user";
  insecureSkipVerify: boolean;
}

export interface M365Config {
  client_id: string;
  client_secret: string;
  tenant_id: string;
  cloud: "global" | "china";
}

export async function getGlobalSourceConfig(
  sourceType: string,
  request?: { signal?: AbortSignal; stillCurrent?: () => boolean },
): Promise<GlobalIMAPConfig | GlobalEWSConfig | M365Config | null> {
  const res = await httpRequest(`/api/admin/migration/source/${adminPathSegment(sourceType)}`, {
    signal: request?.signal,
    stillCurrent: request?.stillCurrent,
    cache: "no-store",
    loginRedirect: "/login",
    forbiddenMessage: "Admin access required",
    allowStatuses: [404],
  });
  if (res.status === 404) return null;
  return res.json();
}

export async function saveGlobalIMAPConfig(
  config: GlobalIMAPConfig,
): Promise<void> {
  await adminFetch("/admin/migration/source/imap", {
    method: "PUT",
    body: JSON.stringify(config),
  });
}

export async function saveGlobalEWSConfig(
  config: GlobalEWSConfig,
): Promise<void> {
  await adminFetch("/admin/migration/source/ews", {
    method: "PUT",
    body: JSON.stringify(config),
  });
}

export async function saveM365Config(config: {
  client_id: string;
  client_secret: string;
  cloud: string;
}): Promise<void> {
  await adminFetch("/admin/migration/source/m365", {
    method: "PUT",
    body: JSON.stringify(config),
  });
}

export async function deleteGlobalSourceConfig(
  sourceType: string,
): Promise<void> {
  await adminFetch(`/admin/migration/source/${adminPathSegment(sourceType)}`, {
    method: "DELETE",
  });
}

export function getM365ConnectUrl(cloud: string): string {
  return `/admin/migration/m365/connect?cloud=${encodeURIComponent(cloud)}`;
}

// ── Group Mappings ────────────────────────────────────────────────────

export interface GroupMapping {
  idp_group: string;
  distribution_group_id?: number | null;
  admin_role?: string | null;
  department_id?: number | null;
}

export async function adminGetGroupMappings(): Promise<
  Record<string, Record<string, GroupMapping[]>>
> {
  const res = await adminFetch("/admin/identity/group-mappings");
  return res.json();
}

export async function adminUpdateGroupMappings(
  type: string,
  id: string,
  mappings: GroupMapping[],
  reason?: string,
): Promise<void> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  if (reason) headers["X-Audit-Reason"] = reason;
  await adminFetch(
    `/admin/identity/group-mappings/${adminPathSegment(type)}/${encodeURIComponent(id)}`,
    {
      method: "PUT",
      headers,
      body: JSON.stringify(mappings),
    },
  );
}

export interface IdentityV2Source {
  sourceKey: string;
  displayName: string;
  kind: string;
  state: string;
  generation: string;
  mappingVersion?: string;
  capabilities?: Record<string, unknown>;
  attentionCount: number;
  lastSuccessAt?: string | null;
  lastFailureAt?: string | null;
  lastErrorCode?: string | null;
  hasCursor?: boolean;
}

export interface IdentityV2Conflict {
  id: string;
  sourceKey: string;
  evidenceClass: string;
  state: string;
  generation: string;
  explanation: string;
  createdAt: string;
  expiresAt?: string;
}

export interface IdentityV2Person {
  userId: string;
  email: string;
  displayName?: string | null;
  enabled: boolean;
  lifecycleAuthority: "local" | "source";
  sourceKey?: string | null;
  activeLinks: number;
  detachedLinks: number;
}

export interface IdentityV2Transition {
  id: string;
  userId: string;
  kind: string;
  state: string;
  sourceKey: string;
  protected: boolean;
  reason?: string;
  failureCode?: string | null;
  pendingEffects: number;
  createdAt?: string;
  updatedAt: string;
}

export interface IdentityV2Event {
  id: string;
  occurredAt: string;
  userId?: string | null;
  sourceKey?: string | null;
  linkId?: string | null;
  transitionId?: string | null;
  action: string;
  reason: string;
  correlationId: string;
  metadata?: Record<string, unknown>;
}

export interface IdentitySourceDocument {
  apiVersion: "setjoin.io/v1";
  kind: "IdentitySource";
  metadata: {
    sourceKey: string;
    displayName: string;
  };
  spec: Record<string, unknown> & { type: string };
}

export interface IdentitySourceDetail extends Omit<
  IdentityV2Source,
  "attentionCount"
> {
  document: IdentitySourceDocument;
  secretConfigured: Record<string, boolean>;
}

export interface IdentitySourcePlan {
  sourceKey: string;
  create: boolean;
  changed: boolean;
  currentGeneration?: string;
  desired: IdentitySourceDocument;
  operations: string[];
}

export interface IdentitySourceMutationResult {
  sourceKey?: string;
  state?: string;
  generation: string;
  replayed?: boolean;
  valid?: boolean;
  transport?: string;
  personWrites?: number;
  blockers?: string[];
  secretConfigured?: Record<string, boolean>;
}

export interface IdentityPersonLink {
  id: string;
  sourceKey: string;
  sourceKind: string;
  purposes: string[];
  state: string;
  generation: string;
  linkMethod: string;
  subjectFingerprint: string;
  firstSeenAt: string;
  lastSeenAt: string;
  detachedAt?: string | null;
}

export interface IdentityPersonDetail {
  userId: string;
  email: string;
  displayName?: string | null;
  enabled: boolean;
  relationship: string;
  protected: boolean;
  lifecycleAuthority: {
    kind: "local" | "source";
    generation: string;
    linkId?: string | null;
    sourceKey?: string | null;
  };
  recovery: {
    hasLocalPassword: boolean;
    passkeyCount: number;
    activeAuthenticationLinks: number;
  };
  links: IdentityPersonLink[];
  fieldAuthority: Array<{
    field: string;
    authorityKind: string;
    sourceKey?: string | null;
    linkId?: string | null;
    generation: string;
    localOverrideState: string;
  }>;
  entitlementProvenance: Array<{
    id: string;
    targetKind: string;
    targetId: string;
    entitlementKind: string;
    entitlementId: string;
    provenanceKind: string;
    sourceKey?: string | null;
    linkId?: string | null;
    sourceGeneration: string;
    validUntil?: string | null;
    revokedAt?: string | null;
  }>;
  transitionHistory: Array<{
    id: string;
    kind: string;
    state: string;
    protected: boolean;
    generation: string;
    createdAt: string;
    updatedAt: string;
    completedAt?: string | null;
    failureCode?: string | null;
  }>;
  linkHistory: Array<{
    id: string;
    occurredAt: string;
    action: string;
    sourceKey?: string | null;
    linkId?: string | null;
    reason: string;
    correlationId: string;
  }>;
}

export interface IdentityConflictDetail {
  id: string;
  source: {
    sourceKey: string;
    displayName: string;
    kind: string;
    state: string;
    generation: string;
  };
  subjectFingerprint: string;
  evidenceClass: string;
  evidenceDigest: string;
  explanation: string;
  state: string;
  generation: string;
  createdAt: string;
  expiresAt: string;
  decidedAt?: string | null;
  candidatePerson?: {
    userId: string;
    email: string;
    displayName?: string | null;
    enabled: boolean;
    protected: boolean;
  } | null;
  allowedDecisions: Array<"link" | "create" | "reject" | "defer">;
  decisionHistory: Array<{
    id: string;
    decision: string;
    reason: string;
    personId?: string | null;
    linkId?: string | null;
    decidedBy: string;
    occurredAt: string;
  }>;
}

export interface IdentityConflictDecisionResult {
  candidateId?: string;
  decision: string;
  status: string;
  generation?: string;
  personId?: string | null;
  linkId?: string | null;
  replayed?: boolean;
}

export interface IdentityUpgradeStatus {
  schemaVersion: number;
  masterEnabled: boolean;
  normalizedReadsEnabled: boolean;
  transitionsEnabled: boolean;
  sources: {
    total: number;
    shadow: number;
    canary: number;
    normalized: number;
    cohortMembers: number;
  };
  blockers: {
    criticalDivergences: number;
    pendingCandidates: number;
    pendingEffects: number;
  };
}

export interface IdentityTransitionPreview {
  transitionId: string;
  state: "previewed";
  transitionGeneration: string;
  previewDigest: string;
  previewExpiresAt: string;
  protected: boolean;
  recoveryReady: boolean;
  sourceGeneration: string;
  linkGeneration: string;
  lifecycleGeneration: string;
  targetSourceGeneration?: string;
  targetLinkGeneration?: string;
  preview?: {
    type?: "directory_to_local" | "source_to_source";
    personId?: string;
    oldSourceId?: string;
    targetSourceId?: string;
    targetLinkId?: string;
  };
  replayed: boolean;
}

export interface IdentityTransitionEffect {
  effectId: string;
  kind: string;
  state: string;
  attemptCount: number;
  nextAttemptAt: string;
  lastErrorCode?: string | null;
  completedAt?: string | null;
}

export interface IdentityTransitionDetail {
  transitionId: string;
  correlationId: string;
  personId: string;
  type: string;
  targetLinkId?: string | null;
  state: string;
  transitionGeneration: string;
  previewVersion: string;
  previewDigest: string;
  previewExpiresAt: string;
  protected: boolean;
  requestedBy?: string;
  requestedAt?: string | null;
  approvalRequestId?: string | null;
  approvedBy?: string | null;
  approvedAt?: string | null;
  authorizedAt?: string | null;
  rollback: {
    boundary: string;
    previewDigest?: string | null;
    previewExpiresAt?: string | null;
    approvalRequestId?: string | null;
    requestedAt?: string | null;
    approvedBy?: string | null;
    approvedAt?: string | null;
  };
  failureCode?: string | null;
  createdAt?: string;
  committedAt?: string | null;
  completedAt?: string | null;
  steps?: Array<{
    ordinal: number;
    stage: string;
    state: string;
    attemptCount: number;
    startedAt?: string | null;
    finishedAt?: string | null;
    retryAt?: string | null;
    errorCode?: string | null;
  }>;
  effects: IdentityTransitionEffect[];
}

export interface IdentityTransitionChallenge {
  challengeId: string;
  transitionId: string;
  transitionGeneration: string;
  previewDigest: string;
  expiresAt: string;
  handoffMethod: "browser";
  displayCode: string;
  completed: boolean;
  invalidated: boolean;
}

export interface IdentityTransitionElevation {
  challengeId: string;
  elevationId: string;
  transitionId: string;
  transitionGeneration: string;
  expiresAt: string;
  consumed: boolean;
  invalidated: boolean;
  replayed: boolean;
}

async function identityProblemDetail(res: Response): Promise<string> {
  const body = (await res.json().catch(() => null)) as {
    detail?: unknown;
    title?: unknown;
    code?: unknown;
    remediation?: unknown;
    retryable?: unknown;
  } | null;
  const detail =
    body && typeof body.detail === "string"
      ? body.detail
      : body && typeof body.title === "string"
        ? body.title
        : "Identity operation failed";
  const evidence: string[] = [];
  if (body && typeof body.code === "string") evidence.push(body.code);
  if (body && typeof body.remediation === "string" && body.remediation) {
    evidence.push(body.remediation);
  }
  if (body?.retryable === true)
    evidence.push("Retry is safe without changing the request.");
  return evidence.length > 0 ? `${detail} — ${evidence.join(" · ")}` : detail;
}

interface IdentityV2ListPage<T> {
  items: T[];
  nextCursor?: string;
}

async function identityV2ListPage<T>(
  kind: "sources" | "people" | "conflicts" | "transitions" | "events",
  params?: Record<string, string | undefined>,
): Promise<IdentityV2ListPage<T>> {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params ?? {})) {
    if (value) query.set(key, value);
  }
  const suffix = query.size > 0 ? `?${query.toString()}` : "";
  const res = await adminFetch(`/admin/identity/v2/${kind}${suffix}`, {
    onError: identityProblemDetail,
  });
  const body: unknown = await res.json();
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    throw new Error("Invalid identity list response");
  }
  const { items, nextCursor } = body as {
    items?: unknown;
    nextCursor?: unknown;
  };
  if (!Array.isArray(items) || items.length > 500) {
    throw new Error("Invalid identity list response");
  }
  if (
    nextCursor !== undefined &&
    (typeof nextCursor !== "string" ||
      nextCursor.length === 0 ||
      Array.from(nextCursor).length > 4096)
  ) {
    throw new Error("Invalid identity list response");
  }
  return nextCursor !== undefined
    ? { items: items as T[], nextCursor }
    : { items: items as T[] };
}

async function identityV2List<T>(
  kind: "sources" | "people" | "conflicts" | "transitions" | "events",
  params?: Record<string, string | undefined>,
): Promise<T[]> {
  // Array callers use an empty result to offer setup or report zero matches.
  // Keep the first populated page contract, even across sparse pages.
  let page = await identityV2ListPage<T>(kind, params);
  const seen = new Set<string>();
  while (!page.items.length && page.nextCursor) {
    if (seen.has(page.nextCursor) || seen.size >= 10) {
      throw new Error("Incomplete identity list response");
    }
    seen.add(page.nextCursor);
    page = await identityV2ListPage<T>(kind, { ...params, cursor: page.nextCursor });
  }
  return page.items;
}

export const adminIdentitySources = (filter?: string) =>
  identityV2List<IdentityV2Source>("sources", { filter });
export const adminIdentitySourcesPage = (filter?: string, cursor?: string) =>
  identityV2ListPage<IdentityV2Source>("sources", { filter, cursor });
export const adminIdentityPeople = (filter?: string) =>
  identityV2List<IdentityV2Person>("people", { filter });
export const adminIdentityPeoplePage = (filter?: string, cursor?: string) =>
  identityV2ListPage<IdentityV2Person>("people", { filter, cursor });
export const adminIdentityConflicts = (filter?: string) =>
  identityV2List<IdentityV2Conflict>("conflicts", { filter });
export const adminIdentityConflictsPage = (filter?: string, cursor?: string) =>
  identityV2ListPage<IdentityV2Conflict>("conflicts", { filter, cursor });
export const adminIdentityTransitions = (filter?: string) =>
  identityV2List<IdentityV2Transition>("transitions", { filter });
export const adminIdentityTransitionsPage = (filter?: string, cursor?: string) =>
  identityV2ListPage<IdentityV2Transition>("transitions", { filter, cursor });
export const adminIdentityEvents = (filter?: string) =>
  identityV2List<IdentityV2Event>("events", { filter });
export const adminIdentityEventsPage = (filter?: string, cursor?: string) =>
  identityV2ListPage<IdentityV2Event>("events", { filter, cursor });

export async function adminIdentitySourceDetail(
  sourceKey: string,
): Promise<IdentitySourceDetail> {
  const res = await adminFetch(
    `/admin/identity/v2/sources/${encodeURIComponent(sourceKey)}`,
    { onError: identityProblemDetail },
  );
  return (await res.json()) as IdentitySourceDetail;
}

export async function adminIdentitySourcePlan(
  document: IdentitySourceDocument,
): Promise<IdentitySourcePlan> {
  const res = await adminFetch("/admin/identity/v2/sources/plan", {
    method: "POST",
    body: JSON.stringify(document),
    onError: identityProblemDetail,
  });
  return (await res.json()) as IdentitySourcePlan;
}

export async function adminIdentitySourceApply(
  document: IdentitySourceDocument,
  reason: string,
  idempotencyKey: string,
  expectedGeneration?: string,
): Promise<IdentitySourceMutationResult> {
  const sourceKey = document.metadata.sourceKey;
  const headers: Record<string, string> = {
    "Idempotency-Key": idempotencyKey,
    "X-Audit-Reason": reason,
  };
  if (expectedGeneration) headers["If-Match"] = `"${expectedGeneration}"`;
  const res = await adminFetch(
    expectedGeneration
      ? `/admin/identity/v2/sources/${encodeURIComponent(sourceKey)}`
      : "/admin/identity/v2/sources",
    {
      method: expectedGeneration ? "PUT" : "POST",
      headers,
      body: JSON.stringify({ document, reason, idempotencyKey }),
      onError: identityProblemDetail,
    },
  );
  return (await res.json()) as IdentitySourceMutationResult;
}

async function adminIdentitySourceGenerationMutation(
  sourceKey: string,
  action: "dry-run" | "activate" | "pause" | "resume" | "retire",
  expectedGeneration: string,
  reason: string,
  idempotencyKey: string,
): Promise<IdentitySourceMutationResult> {
  const res = await adminFetch(
    `/admin/identity/v2/sources/${encodeURIComponent(sourceKey)}/${action}`,
    {
      method: "POST",
      headers: {
        "Idempotency-Key": idempotencyKey,
        "If-Match": `"${expectedGeneration}"`,
        "X-Audit-Reason": reason,
      },
      body: JSON.stringify({ expectedGeneration, reason, idempotencyKey }),
      onError: identityProblemDetail,
    },
  );
  return (await res.json()) as IdentitySourceMutationResult;
}

export const adminIdentitySourceDryRun = (
  sourceKey: string,
  generation: string,
  reason: string,
  idempotencyKey: string,
) =>
  adminIdentitySourceGenerationMutation(
    sourceKey,
    "dry-run",
    generation,
    reason,
    idempotencyKey,
  );
export const adminIdentitySourceActivate = (
  sourceKey: string,
  generation: string,
  reason: string,
  idempotencyKey: string,
) =>
  adminIdentitySourceGenerationMutation(
    sourceKey,
    "activate",
    generation,
    reason,
    idempotencyKey,
  );
export const adminIdentitySourcePause = (
  sourceKey: string,
  generation: string,
  reason: string,
  idempotencyKey: string,
) =>
  adminIdentitySourceGenerationMutation(
    sourceKey,
    "pause",
    generation,
    reason,
    idempotencyKey,
  );
export const adminIdentitySourceResume = (
  sourceKey: string,
  generation: string,
  reason: string,
  idempotencyKey: string,
) =>
  adminIdentitySourceGenerationMutation(
    sourceKey,
    "resume",
    generation,
    reason,
    idempotencyKey,
  );
export const adminIdentitySourceRetire = (
  sourceKey: string,
  generation: string,
  reason: string,
  idempotencyKey: string,
) =>
  adminIdentitySourceGenerationMutation(
    sourceKey,
    "retire",
    generation,
    reason,
    idempotencyKey,
  );

export async function adminIdentitySourceSecret(
  sourceKey: string,
  name: string,
  secret: string,
  expectedGeneration: string,
  reason: string,
  idempotencyKey: string,
  rotate: boolean,
): Promise<IdentitySourceMutationResult> {
  const suffix = rotate ? "/rotate" : "";
  const res = await adminFetch(
    `/admin/identity/v2/sources/${encodeURIComponent(sourceKey)}/secrets/${encodeURIComponent(name)}${suffix}`,
    {
      method: rotate ? "POST" : "PUT",
      headers: {
        "Content-Type": "application/octet-stream",
        "Idempotency-Key": idempotencyKey,
        "If-Match": `"${expectedGeneration}"`,
        "X-Audit-Reason": reason,
        "X-Identity-Reason": reason,
      },
      body: secret,
      onError: identityProblemDetail,
    },
  );
  return (await res.json()) as IdentitySourceMutationResult;
}

export async function adminIdentityPersonDetail(
  id: string,
): Promise<IdentityPersonDetail> {
  const res = await adminFetch(
    `/admin/identity/v2/people/${encodeURIComponent(id)}`,
    { onError: identityProblemDetail },
  );
  return (await res.json()) as IdentityPersonDetail;
}

export async function adminIdentityConflictDetail(
  id: string,
): Promise<IdentityConflictDetail> {
  const res = await adminFetch(
    `/admin/identity/v2/conflicts/${encodeURIComponent(id)}`,
    { onError: identityProblemDetail },
  );
  return (await res.json()) as IdentityConflictDetail;
}

export async function adminIdentityConflictDecide(
  detail: IdentityConflictDetail,
  decision: "link" | "create" | "reject" | "defer",
  reason: string,
  idempotencyKey: string,
  personId?: string,
): Promise<IdentityConflictDecisionResult> {
  const res = await adminFetch(
    `/admin/identity/v2/conflicts/${encodeURIComponent(detail.id)}/decision`,
    {
      method: "POST",
      headers: {
        "Idempotency-Key": idempotencyKey,
        "If-Match": `"${detail.generation}"`,
        "X-Audit-Reason": reason,
      },
      body: JSON.stringify({
        decision,
        ...(personId ? { personId } : {}),
        expectedGeneration: detail.generation,
        reason,
        idempotencyKey,
      }),
      onError: identityProblemDetail,
    },
  );
  return (await res.json()) as IdentityConflictDecisionResult;
}

export async function adminIdentityUpgradeStatus(): Promise<IdentityUpgradeStatus> {
  const res = await adminFetch("/admin/identity/v2/upgrade/status", {
    onError: identityProblemDetail,
  });
  return (await res.json()) as IdentityUpgradeStatus;
}

export interface SystemVersion {
  version: string;
  stagedVersion: string | null;
  advisory: {
    status: "current" | "update_available" | "stale" | "unknown";
    latestVersion: string | null;
    publishedAt: string | null;
    expiresAt: string | null;
  };
}

export async function adminSystemVersion(): Promise<SystemVersion> {
  const response = await adminFetch("/admin/system/version", { method: "GET" });
  return (await response.json()) as SystemVersion;
}

function identityTransitionMutationHeaders(
  idempotencyKey: string,
  ifMatch: string,
  reason?: string,
): Record<string, string> {
  const headers: Record<string, string> = {
    "Idempotency-Key": idempotencyKey,
    "If-Match": `"${ifMatch}"`,
  };
  if (reason) headers["X-Audit-Reason"] = reason;
  return headers;
}

export async function adminIdentityTransitionPreview(
  userId: string,
  reason: string,
  idempotencyKey: string,
  targetLinkId?: string,
): Promise<IdentityTransitionPreview> {
  const res = await adminFetch("/admin/identity/v2/transitions/preview", {
    method: "POST",
    headers: {
      "X-Audit-Reason": reason,
      "Idempotency-Key": idempotencyKey,
    },
    body: JSON.stringify({
      userId,
      reason,
      idempotencyKey,
      ...(targetLinkId ? { targetLinkId } : {}),
    }),
    onError: identityProblemDetail,
  });
  return (await res.json()) as IdentityTransitionPreview;
}

export async function adminIdentityTransitionDetail(
  id: string,
): Promise<IdentityTransitionDetail> {
  const res = await adminFetch(
    `/admin/identity/v2/transitions/${encodeURIComponent(id)}`,
    { onError: identityProblemDetail },
  );
  return (await res.json()) as IdentityTransitionDetail;
}

export async function adminIdentityTransitionChallenge(
  preview: Pick<IdentityTransitionPreview, "transitionId" | "previewDigest">,
  idempotencyKey: string,
): Promise<IdentityTransitionChallenge> {
  const res = await adminFetch(
    `/admin/identity/v2/transitions/${encodeURIComponent(preview.transitionId)}/step-up/challenge`,
    {
      method: "POST",
      headers: identityTransitionMutationHeaders(
        idempotencyKey,
        preview.previewDigest,
      ),
      body: JSON.stringify({
        previewDigest: preview.previewDigest,
        idempotencyKey,
      }),
      onError: identityProblemDetail,
    },
  );
  return (await res.json()) as IdentityTransitionChallenge;
}

export async function adminIdentityTransitionChallengeComplete(
  preview: Pick<IdentityTransitionPreview, "transitionId" | "previewDigest">,
  challengeId: string,
  idempotencyKey: string,
): Promise<IdentityTransitionElevation> {
  const res = await adminFetch(
    `/admin/identity/v2/transitions/${encodeURIComponent(preview.transitionId)}/step-up/complete`,
    {
      method: "POST",
      headers: identityTransitionMutationHeaders(
        idempotencyKey,
        preview.previewDigest,
      ),
      body: JSON.stringify({
        challengeId,
        previewDigest: preview.previewDigest,
        idempotencyKey,
      }),
      onError: identityProblemDetail,
    },
  );
  return (await res.json()) as IdentityTransitionElevation;
}

async function adminIdentityTransitionAuthorizedCommand(
  command: "request" | "approve" | "deny" | "execute" | "rollback",
  transitionId: string,
  previewDigest: string,
  elevationId: string,
  reason: string,
  idempotencyKey: string,
  approvalRequestId?: string,
): Promise<IdentityTransitionDetail> {
  const res = await adminFetch(
    `/admin/identity/v2/transitions/${encodeURIComponent(transitionId)}/${command}`,
    {
      method: "POST",
      headers: identityTransitionMutationHeaders(
        idempotencyKey,
        previewDigest,
        reason,
      ),
      body: JSON.stringify({
        previewDigest,
        elevationId,
        reason,
        idempotencyKey,
        ...(approvalRequestId ? { approvalRequestId } : {}),
      }),
      onError: identityProblemDetail,
    },
  );
  return (await res.json()) as IdentityTransitionDetail;
}

export const adminIdentityTransitionRequest = (
  preview: IdentityTransitionPreview,
  elevationId: string,
  reason: string,
  idempotencyKey: string,
) =>
  adminIdentityTransitionAuthorizedCommand(
    "request",
    preview.transitionId,
    preview.previewDigest,
    elevationId,
    reason,
    idempotencyKey,
  );

export const adminIdentityTransitionApprove = (
  detail: IdentityTransitionDetail,
  elevationId: string,
  reason: string,
  idempotencyKey: string,
) =>
  adminIdentityTransitionAuthorizedCommand(
    "approve",
    detail.transitionId,
    detail.previewDigest,
    elevationId,
    reason,
    idempotencyKey,
  );

export const adminIdentityTransitionDeny = (
  detail: IdentityTransitionDetail,
  elevationId: string,
  reason: string,
  idempotencyKey: string,
) =>
  adminIdentityTransitionAuthorizedCommand(
    "deny",
    detail.transitionId,
    detail.previewDigest,
    elevationId,
    reason,
    idempotencyKey,
  );

export const adminIdentityTransitionExecute = (
  detail: IdentityTransitionDetail,
  elevationId: string,
  reason: string,
  idempotencyKey: string,
  approvalRequestId?: string,
) =>
  adminIdentityTransitionAuthorizedCommand(
    "execute",
    detail.transitionId,
    detail.previewDigest,
    elevationId,
    reason,
    idempotencyKey,
    approvalRequestId,
  );

export async function adminIdentityTransitionCancel(
  detail: IdentityTransitionDetail,
  reason: string,
  idempotencyKey: string,
): Promise<IdentityTransitionDetail> {
  const res = await adminFetch(
    `/admin/identity/v2/transitions/${encodeURIComponent(detail.transitionId)}/cancel`,
    {
      method: "POST",
      headers: identityTransitionMutationHeaders(
        idempotencyKey,
        detail.transitionGeneration,
        reason,
      ),
      body: JSON.stringify({
        expectedGeneration: detail.transitionGeneration,
        reason,
        idempotencyKey,
      }),
      onError: identityProblemDetail,
    },
  );
  return (await res.json()) as IdentityTransitionDetail;
}

export async function adminIdentityTransitionRetry(
  detail: IdentityTransitionDetail,
  effectId: string,
  reason: string,
  idempotencyKey: string,
): Promise<IdentityTransitionDetail> {
  const res = await adminFetch(
    `/admin/identity/v2/transitions/${encodeURIComponent(detail.transitionId)}/effects/${encodeURIComponent(effectId)}/retry`,
    {
      method: "POST",
      headers: identityTransitionMutationHeaders(
        idempotencyKey,
        detail.transitionGeneration,
        reason,
      ),
      body: JSON.stringify({
        expectedGeneration: detail.transitionGeneration,
        reason,
        idempotencyKey,
      }),
      onError: identityProblemDetail,
    },
  );
  return (await res.json()) as IdentityTransitionDetail;
}

export async function adminIdentityTransitionRollbackPreview(
  detail: IdentityTransitionDetail,
  reason: string,
  idempotencyKey: string,
): Promise<IdentityTransitionDetail> {
  const res = await adminFetch(
    `/admin/identity/v2/transitions/${encodeURIComponent(detail.transitionId)}/rollback-preview`,
    {
      method: "POST",
      headers: identityTransitionMutationHeaders(
        idempotencyKey,
        detail.transitionGeneration,
        reason,
      ),
      body: JSON.stringify({
        expectedGeneration: detail.transitionGeneration,
        reason,
        idempotencyKey,
      }),
      onError: identityProblemDetail,
    },
  );
  return (await res.json()) as IdentityTransitionDetail;
}

export async function adminIdentityTransitionRollback(
  detail: IdentityTransitionDetail,
  elevationId: string,
  reason: string,
  idempotencyKey: string,
  approvalRequestId: string,
): Promise<IdentityTransitionDetail> {
  const previewDigest = detail.rollback.previewDigest;
  if (!previewDigest) throw new Error("Rollback preview is missing or stale.");
  const res = await adminFetch(
    `/admin/identity/v2/transitions/${encodeURIComponent(detail.transitionId)}/rollback`,
    {
      method: "POST",
      headers: identityTransitionMutationHeaders(
        idempotencyKey,
        previewDigest,
        reason,
      ),
      body: JSON.stringify({
        previewDigest,
        elevationId,
        reason,
        idempotencyKey,
        approvalRequestId,
      }),
      onError: identityProblemDetail,
    },
  );
  return (await res.json()) as IdentityTransitionDetail;
}

export async function adminIdentityTransitionReport(id: string): Promise<Blob> {
  const res = await adminFetch(
    `/admin/identity/v2/transitions/${encodeURIComponent(id)}/report`,
    {
      onError: identityProblemDetail,
    },
  );
  return await res.blob();
}

// ── Email Address Policies ────────────────────────────────────────────

export interface EmailAddressPolicy {
  id: number;
  priority: number;
  name: string;
  enabled: boolean;
  overwriteDirectoryAddress: boolean;
  condDepartment?: string[] | null;
  condDomainIds?: number[] | null;
  condMailboxType?: string[] | null;
  condAdOu?: string[] | null;
  primaryTemplate: string;
  additionalTemplates?: string[] | null;
  duplicateResolution: string;
  createdAt: string;
  updatedAt: string;
}

export interface EmailAddressPolicyInput {
  priority?: number;
  name: string;
  enabled?: boolean;
  overwriteDirectoryAddress?: boolean;
  condDepartment?: string[] | null;
  condDomainIds?: number[] | null;
  condMailboxType?: string[] | null;
  condAdOu?: string[] | null;
  primaryTemplate: string;
  additionalTemplates?: string[] | null;
  duplicateResolution?: string;
}

export async function adminListEAPolicies(): Promise<EmailAddressPolicy[]> {
  // -list suffix: the SPA page lives at /admin/email-address-policies, so the List
  // API must use a disjoint path or it shadows the SPA on deep-link/refresh.
  const res = await adminFetch("/admin/email-address-policies-list");
  return (await res.json()) as EmailAddressPolicy[];
}

// Reads omit cleared lists. The editor uses null for an empty selection and
// the API accepts only arrays or omitted keys.
function emailAddressPolicyBody(data: Partial<EmailAddressPolicyInput>) {
  const body = { ...data };
  for (const key of [
    "condDepartment",
    "condDomainIds",
    "condMailboxType",
    "condAdOu",
    "additionalTemplates",
  ] as const) {
    if (body[key] === null) body[key] = [];
  }
  return JSON.stringify(body);
}

export async function adminCreateEAPolicy(
  data: EmailAddressPolicyInput,
): Promise<EmailAddressPolicy> {
  const res = await adminFetch("/admin/email-address-policies", {
    method: "POST",
    body: emailAddressPolicyBody(data),
    onError: problemDetail,
  });
  return (await res.json()) as EmailAddressPolicy;
}

export async function adminUpdateEAPolicy(
  id: number,
  data: EmailAddressPolicyInput,
): Promise<EmailAddressPolicy> {
  const res = await adminFetch(`/admin/email-address-policies/${id}`, {
    method: "PUT",
    body: emailAddressPolicyBody(data),
    onError: problemDetail,
  });
  return (await res.json()) as EmailAddressPolicy;
}

export async function adminDeleteEAPolicy(id: number): Promise<void> {
  await adminFetch(`/admin/email-address-policies/${id}`, {
    method: "DELETE",
    onError: problemDetail,
  });
}

export async function adminReorderEAPolicies(ids: number[]): Promise<void> {
  await adminFetch("/admin/email-address-policies/reorder", {
    method: "POST",
    body: JSON.stringify({ order: ids }),
    onError: problemDetail,
  });
}

export async function adminPreviewEAPolicy(
  policyId: number,
  userId: number,
  mailboxId: number,
): Promise<{
  primary: string;
  additionals: string[];
  collided: boolean;
  suffix: string;
}> {
  const res = await adminFetch(
    `/admin/email-address-policies/${policyId}/preview`,
    {
      method: "POST",
      body: JSON.stringify({ policyId, userId, mailboxId }),
      onError: problemDetail,
    },
  );
  return (await res.json()) as {
    primary: string;
    additionals: string[];
    collided: boolean;
    suffix: string;
  };
}

export async function adminApplyEAPolicy(
  policyId?: number,
): Promise<{ jobId: number }> {
  const res = await adminFetch("/admin/email-address-policies/apply", {
    method: "POST",
    body: JSON.stringify({ policyId: policyId ?? null }),
  });
  return (await res.json()) as { jobId: number };
}

export async function adminApplyStatusEAPolicy(jobId: number): Promise<{
  status: string;
  applied: number;
  total: number | null;
  error: string | null;
}> {
  const res = await adminFetch(`/admin/email-address-policies/apply/${jobId}`);
  return (await res.json()) as {
    status: string;
    applied: number;
    total: number | null;
    error: string | null;
  };
}

export async function adminMatchCountEAPolicy(cond: {
  condDepartment?: string[] | null;
  condDomainIds?: number[] | null;
  condMailboxType?: string[] | null;
  condAdOu?: string[] | null;
}): Promise<{ count: number }> {
  const res = await adminFetch("/admin/email-address-policies/match-count", {
    method: "POST",
    body: emailAddressPolicyBody(cond),
  });
  return (await res.json()) as { count: number };
}

// ── MAM (Managed Application Management) ──────────────────────────────

export interface MAMDevice {
  id: number;
  user_id: number;
  platform: string;
  device_name: string;
  os_version: string;
  app_version: string;
  compliance_status: string;
  last_checkin_at: string | null;
  wipe_requested: boolean;
  created_at: string | null;
}

export interface MAMDeviceListResponse {
  devices: MAMDevice[];
  total: number;
}

export type MAMPolicyListResponse = ReturnType<typeof decodeMAMPolicyListResponse>;
export type MAMPolicyItem = MAMPolicyListResponse["global"][number];
export type MAMGroupPolicyItem = MAMPolicyListResponse["groups"][number];

export interface MAMDeviceEvent {
  id?: number;
  device_id: number;
  event_type: string;
  severity: string;
  details?: Record<string, unknown> | null;
  occurred_at: string;
}

export interface MAMDeviceEventsResponse {
  events: MAMDeviceEvent[];
  total: number;
}

export async function adminMAMListDevices(
  stillCurrent?: () => boolean,
): Promise<MAMDeviceListResponse> {
  const res = await adminFetch("/admin/mam/devices", { stillCurrent });
  return (await res.json()) as MAMDeviceListResponse;
}

export async function adminMAMLockDevice(
  deviceId: number,
  stillCurrent?: () => boolean,
): Promise<{ status: string; device_id: string }> {
  const res = await adminFetch(`/admin/mam/devices/${deviceId}/lock`, {
    method: "POST",
    stillCurrent,
  });
  return (await res.json()) as { status: string; device_id: string };
}

export async function adminMAMUnlockDevice(
  deviceId: number,
  stillCurrent?: () => boolean,
): Promise<{ status: string; device_id: string }> {
  const res = await adminFetch(`/admin/mam/devices/${deviceId}/unlock`, {
    method: "POST",
    stillCurrent,
  });
  return (await res.json()) as { status: string; device_id: string };
}

export async function adminMAMGetDeviceEvents(
  deviceId: number,
  limit = 50,
  stillCurrent?: () => boolean,
): Promise<MAMDeviceEventsResponse> {
  const res = await adminFetch(
    `/admin/mam/devices/${deviceId}/events?limit=${limit}`,
    { stillCurrent },
  );
  return (await res.json()) as MAMDeviceEventsResponse;
}

export async function adminMAMSetPerDevicePolicy(
  deviceId: number,
  policies: Record<string, string>,
  stillCurrent?: () => boolean,
): Promise<{ status: string; device_id: string }> {
  const res = await adminFetch(`/admin/mam/devices/${deviceId}/policy`, {
    method: "PUT",
    body: JSON.stringify({ policies }),
    stillCurrent,
  });
  return (await res.json()) as { status: string; device_id: string };
}

export async function adminMAMUnsetPerDevicePolicy(
  deviceId: number,
  key: string,
  stillCurrent?: () => boolean,
): Promise<{ status: string }> {
  const res = await adminFetch(
    `/admin/mam/devices/${deviceId}/policy/${encodeURIComponent(key)}`,
    { method: "DELETE", stillCurrent },
  );
  return (await res.json()) as { status: string };
}

export async function adminMAMListPolicies(
  stillCurrent?: () => boolean,
): Promise<MAMPolicyListResponse> {
  const res = await adminFetch("/admin/mam/policies", { stillCurrent });
  const body: unknown = await res.json();
  return decodeMAMPolicyListResponse(body);
}

export async function adminMAMSetGlobalPolicy(
  policies: Record<string, string>,
  stillCurrent?: () => boolean,
): Promise<{ status: string }> {
  const res = await adminFetch("/admin/mam/policies", {
    method: "PUT",
    body: JSON.stringify({ policies }),
    stillCurrent,
  });
  return (await res.json()) as { status: string };
}

export async function adminMAMSetGroupPolicy(
  groupType: string,
  groupId: number,
  policies: Record<string, string>,
  stillCurrent?: () => boolean,
): Promise<{ status: string }> {
  const res = await adminFetch("/admin/mam/policies/group", {
    method: "PUT",
    body: JSON.stringify({
      group_type: groupType,
      group_id: groupId,
      policies,
    }),
    stillCurrent,
  });
  return (await res.json()) as { status: string };
}

export async function adminMAMUnsetGroupPolicy(
  groupType: string,
  groupId: number,
  key: string,
  stillCurrent?: () => boolean,
): Promise<{ status: string }> {
  const res = await adminFetch(
    `/admin/mam/policies/group/${encodeURIComponent(groupType)}/${groupId}/${encodeURIComponent(key)}`,
    { method: "DELETE", stillCurrent },
  );
  return (await res.json()) as { status: string };
}

// ── Threat Flows ────────────────────────────────────────────────────────

export interface ThreatApiResponse {
  rows: Record<string, unknown>[];
  total: number;
  limit: number;
  offset: number;
}

export interface ThreatQueryParams {
  view?: string;
  limit?: number;
  offset?: number;
  since?: string;
  q?: string;
  sort?: string;
  dir?: string;
  risk?: string;
}

/**
 * Fetch threat-flow rows from GET /admin/threat/{view}.
 * Views: attempts, lockouts, feed-blocks, rate-counters.
 * Envelope: {rows, total, limit, offset}.
 */
export async function fetchThreatFlows(
  view: string,
  params: ThreatQueryParams = {},
): Promise<ThreatApiResponse> {
  const sp = new URLSearchParams();
  if (params.limit !== undefined) sp.set("limit", String(params.limit));
  if (params.offset !== undefined) sp.set("offset", String(params.offset));
  if (params.since) sp.set("since", params.since);
  if (params.q) sp.set("q", params.q);
  if (params.sort) sp.set("sort", params.sort);
  if (params.dir) sp.set("dir", params.dir);
  if (params.risk) sp.set("risk", params.risk);
  const qs = sp.toString();
  const res = await adminFetch(
    `/admin/threat/${encodeURIComponent(view)}${qs ? "?" + qs : ""}`,
  );
  return (await res.json()) as ThreatApiResponse;
}

// ── IP Rules ────────────────────────────────────────────────────────────

export interface IPRule {
  id: number;
  cidr: string;
  action: "allow" | "block";
  description: string;
  expiresAt: string | null;
  createdAt: string;
  createdBy: number | null;
}

export interface IPRuleListResponse {
  rows: IPRule[];
  total: number;
  limit: number;
  offset: number;
}

export interface IPRuleCreateRequest {
  cidr: string;
  action: "allow" | "block";
  description: string;
  expiresAt?: string | null;
}

/**
 * List IP rules from GET /admin/threat/ip-rules.
 */
export async function listIPRules(
  limit = 100,
  offset = 0,
): Promise<IPRuleListResponse> {
  const res = await adminFetch(
    `/admin/threat/ip-rules?limit=${limit}&offset=${offset}`,
  );
  return (await res.json()) as IPRuleListResponse;
}

/**
 * Create an IP rule via POST /admin/threat/ip-rules.
 */
export async function createIPRule(data: IPRuleCreateRequest): Promise<IPRule> {
  const res = await adminFetch("/admin/threat/ip-rules", {
    method: "POST",
    body: JSON.stringify(data),
  });
  return (await res.json()) as IPRule;
}

/**
 * Delete an IP rule via DELETE /admin/threat/ip-rules/{id}.
 */
export async function deleteIPRule(id: number): Promise<void> {
  await adminFetch(`/admin/threat/ip-rules/${id}`, { method: "DELETE" });
}

// ── Audit Log ────────────────────────────────────────────────────────────

export interface AuditEntry {
  id: number;
  occurredAt: string;
  userId?: number | null;
  userEmail: string;
  ip: string;
  action: string;
  targetType?: string | null;
  targetId?: number | null;
  beforeState?: unknown;
  afterState?: unknown;
  notes?: string;
}

export interface AuditApiResponse {
  items: AuditEntry[];
  total: number;
}

/**
 * Fetch audit log entries from GET /admin/audit.
 * Query params: q (substring match over notes+action), action, limit, offset.
 */
export async function fetchAuditLog(
  params: {
    q?: string;
    action?: string;
    limit?: number;
    offset?: number;
  } = {},
): Promise<AuditApiResponse> {
  const sp = new URLSearchParams();
  if (params.q) sp.set("q", params.q);
  if (params.action) sp.set("action", params.action);
  if (params.limit !== undefined) sp.set("limit", String(params.limit));
  if (params.offset !== undefined) sp.set("offset", String(params.offset));
  const qs = sp.toString();
  const res = await adminFetch(`/admin/audit${qs ? "?" + qs : ""}`);
  return (await res.json()) as AuditApiResponse;
}

/**
 * Export audit log as CSV. Returns a Blob.
 */
export async function exportAuditCSV(): Promise<Blob> {
  const res = await adminFetch("/admin/audit/csv");
  return await res.blob();
}

export interface VerifyChainRow {
  id: number;
  valid: boolean;
  occurredAt: string;
  action: string;
}

/**
 * Verify the audit chain for a contiguous id-range.
 * Calls GET /admin/audit/verify?from_id=&to_id= → {chain: [{id,valid,occurredAt,action}]}
 */
export async function verifyAuditChain(
  fromId: number,
  toId: number,
): Promise<{ chain: VerifyChainRow[] }> {
  const res = await adminFetch(
    `/admin/audit/verify?from_id=${fromId}&to_id=${toId}`,
  );
  return (await res.json()) as { chain: VerifyChainRow[] };
}

// ── Welcome email (system config; gated on system.config) ──

export interface WelcomeLocaleContent {
  subject: string;
  body_text: string;
  body_html: string;
}

export interface WelcomeEmailConfig {
  enabled: boolean;
  default_locale: string;
  locales: Record<string, WelcomeLocaleContent>;
}

/** GET the org-wide welcome-email config (seeded by V018). */
export async function adminGetWelcomeEmail(): Promise<WelcomeEmailConfig> {
  const res = await adminFetch("/admin/system/welcome-email");
  return (await res.json()) as WelcomeEmailConfig;
}

/** PUT the full welcome-email config (super-admin + system.config). */
export async function adminPutWelcomeEmail(
  cfg: WelcomeEmailConfig,
): Promise<void> {
  const res = await adminFetch("/admin/system/welcome-email", {
    method: "PUT",
    body: JSON.stringify(cfg),
  });
  if (res.status !== 204) {
    throw new Error("unconfirmed_receipt");
  }
}

/** POST a test-send of the given locale's content to the signed-in admin's mailbox. */
export async function adminTestSendWelcomeEmail(req: {
  locale: string;
  subject: string;
  body_text: string;
  body_html: string;
}): Promise<void> {
  const res = await adminFetch("/admin/system/welcome-email/test", {
    method: "POST",
    body: JSON.stringify(req),
  });
  if (res.status !== 202) {
    throw new Error("unconfirmed_receipt");
  }
}

// ── Per-user sign-in activity (Task 13 / admin_signin.go) ──

export interface AdminSignInEvent {
  id: number;
  occurred_at: string;
  source_ip: string;
  location: string;
  device_name: string;
  platform: string;
  client: string;
  protocol: string;
  auth_method: string;
  success: boolean;
  fail_reason: string;
}

export interface AdminSession {
  id: string;
  kind: string;
  client_id: string;
  device: string;
  location: string;
  last_used_at: string;
  auth_method: string;
}

/** GET /admin/users/{id}/sign-ins — per-user login_events (200 row cap, newest first). */
export async function adminGetSignIns(
  userId: number,
): Promise<{ status: number; items: AdminSignInEvent[] }> {
  const res = await adminFetch(`/admin/users/${userId}/sign-ins`);
  if (!res.ok) return { status: res.status, items: [] };
  const data = await res.json();
  return {
    status: res.status,
    items: (data.items ?? []) as AdminSignInEvent[],
  };
}

/** GET /admin/users/{id}/sessions — per-user active sessions + oauth families. */
export async function adminGetSessions(
  userId: number,
): Promise<{ status: number; sessions: AdminSession[] }> {
  const res = await adminFetch(`/admin/users/${userId}/sessions`);
  if (!res.ok) return { status: res.status, sessions: [] };
  const data = await res.json();
  return {
    status: res.status,
    sessions: (data.sessions ?? []) as AdminSession[],
  };
}

/** POST /admin/users/{id}/secure-account — force-secure: revoke sessions + force password reset. */
export async function adminSecureAccount(userId: number): Promise<void> {
  const res = await adminFetch(`/admin/users/${userId}/secure-account`, {
    method: "POST",
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(
      (body as { detail?: string }).detail ?? `HTTP ${res.status}`,
    );
  }
}

// ── Offline-mail governance (#2a) ──────────────────────────────────────────
// ponytail: no res.ok checks — adminFetch (via httpRequest) already throws on
// any non-2xx before control returns here.

export type OfflineApprovalState =
  "pending" | "approved" | "denied" | "revoked";

export interface OfflinePolicy {
  id: number;
  name: string;
  scope_type: "global" | "group" | "user";
  scope_id: number | null;
  enabled: boolean;
  max_offline_days: number;
  require_approval: boolean;
  background_sync_allowed: boolean;
  automatic_network_max: "never" | "unmetered" | "any";
  attachment_prefetch_max: "never" | "unmetered" | "always";
  wipe_on_logout: "always" | "admin_default" | "never";
  priority: number;
  updated_at?: string;
}

export interface OfflinePendingDevice {
  id: number;
  user_id: number;
  user_email?: string;
  platform: "desktop" | "ios" | "android";
  device_name: string;
  offline_approval: OfflineApprovalState;
  last_seen_at: string;
  // V041: wipe lifecycle (async push-driven wipe)
  wipe_requested?: boolean;
  wipe_acked_at?: string | null;
}

export interface OfflinePolicyInput {
  name: string;
  scope_type: "global" | "group" | "user";
  scope_id: number | null;
  enabled: boolean;
  max_offline_days: number;
  require_approval: boolean;
  background_sync_allowed: boolean;
  automatic_network_max: "never" | "unmetered" | "any";
  attachment_prefetch_max: "never" | "unmetered" | "always";
  wipe_on_logout: "always" | "admin_default" | "never";
  priority: number;
}

export async function adminOfflinePolicyList(signal?: AbortSignal): Promise<OfflinePolicy[]> {
  const res = await adminFetch("/admin/offline/policies", { signal });
  return (await res.json()) as OfflinePolicy[];
}

async function readOfflinePolicyReceipt(res: Response, expectedStatus: number) {
  const unexpected = new Error("Unexpected offline policy response");
  if (res.status !== expectedStatus) throw unexpected;
  const data: unknown = await res.json().catch(() => null);
  if (typeof data !== "object" || data === null || Array.isArray(data)) {
    throw unexpected;
  }
  return data;
}

async function readOfflinePolicyId(
  res: Response,
  expectedStatus: number,
  expectedId?: number,
): Promise<{ id: number }> {
  const value = await readOfflinePolicyReceipt(res, expectedStatus);
  const id = "id" in value ? value.id : undefined;
  if (
    typeof id !== "number" ||
    !Number.isSafeInteger(id) ||
    id <= 0 ||
    (expectedId !== undefined && id !== expectedId)
  ) {
    throw new Error("Unexpected offline policy ID");
  }
  return { id };
}

export async function adminOfflinePolicyCreate(
  body: OfflinePolicyInput,
  stillCurrent?: () => boolean,
): Promise<{ id: number }> {
  const res = await adminFetch("/admin/offline/policies", {
    method: "POST",
    body: JSON.stringify(body),
    stillCurrent,
  });
  return readOfflinePolicyId(res, 201);
}

function requireOfflinePolicyId(id: number): void {
  if (!Number.isSafeInteger(id) || id <= 0) {
    throw new Error("Invalid offline policy id");
  }
}

export async function adminOfflinePolicyUpdate(
  id: number,
  body: OfflinePolicyInput,
  stillCurrent?: () => boolean,
): Promise<{ id: number }> {
  requireOfflinePolicyId(id);
  const res = await adminFetch(`/admin/offline/policies/${id}`, {
    method: "PUT",
    body: JSON.stringify(body),
    stillCurrent,
  });
  return readOfflinePolicyId(res, 200, id);
}

export async function adminOfflinePolicyDelete(
  id: number,
  stillCurrent?: () => boolean,
): Promise<void> {
  requireOfflinePolicyId(id);
  const res = await adminFetch(`/admin/offline/policies/${id}`, {
    method: "DELETE",
    stillCurrent,
  });
  const data = await readOfflinePolicyReceipt(res, 200);
  if (!("status" in data) || data.status !== "deleted") {
    throw new Error("Unexpected offline policy deletion response");
  }
}

export async function adminOfflineGetEnabled(): Promise<boolean> {
  const res = await adminFetch("/admin/offline/enabled");
  const data = (await res.json()) as { enabled: boolean };
  return data.enabled;
}

export async function adminOfflineSetEnabled(enabled: boolean): Promise<void> {
  await adminFetch("/admin/offline/enabled", {
    method: "PUT",
    body: JSON.stringify({ enabled }),
  });
}

// User-facing: opt this device into offline mail (surfaces it in the admin pending queue).
// ponytail: uses httpRequest (not adminFetch) — this is a user endpoint, not admin.
export async function offlineOptIn(optIn: boolean): Promise<{ effectiveCapabilities: EffectiveCapabilitiesPayload }> {
  return typedFetch("/api/user/offline/sync-preferences", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ optIn }),
    loginRedirect: "/login",
  });
}

export async function adminOfflineListPendingDevices(signal?: AbortSignal): Promise<
  OfflinePendingDevice[]
> {
  const res = await adminFetch("/admin/offline/devices/pending", { signal });
  return (await res.json()) as OfflinePendingDevice[];
}

async function offlineDeviceAction(
  id: number,
  action: "approve" | "deny" | "revoke" | "wipe",
  stillCurrent?: () => boolean,
): Promise<void> {
  if (!Number.isSafeInteger(id) || id <= 0) {
    throw new Error("Invalid offline device id");
  }

  const res = await adminFetch(`/admin/offline/devices/${id}/${action}`, {
    method: "POST",
    stillCurrent,
  });

  const expectedStatus = action === "wipe" ? 202 : 200;
  if (res.status !== expectedStatus) {
    throw new Error("Unexpected offline device action response status");
  }

  const body: unknown = await res.json();
  if (action === "wipe") {
    if (
      typeof body !== "object" ||
      body === null ||
      Array.isArray(body) ||
      !("status" in body) ||
      body.status !== "wipe_requested" ||
      !("device_id" in body) ||
      typeof body.device_id !== "number" ||
      !Number.isSafeInteger(body.device_id) ||
      body.device_id <= 0 ||
      body.device_id !== id
    ) {
      throw new Error("Invalid offline wipe response body");
    }
    return;
  }

  if (
    typeof body !== "object" ||
    body === null ||
    Array.isArray(body) ||
    !("status" in body) ||
    body.status !== "ok"
  ) {
    throw new Error("Invalid offline device action response body");
  }
}

export const adminOfflineApproveDevice = (
  id: number,
  stillCurrent?: () => boolean,
) => offlineDeviceAction(id, "approve", stillCurrent);
export const adminOfflineDenyDevice = (
  id: number,
  stillCurrent?: () => boolean,
) => offlineDeviceAction(id, "deny", stillCurrent);
export const adminOfflineRevokeDevice = (
  id: number,
  stillCurrent?: () => boolean,
) => offlineDeviceAction(id, "revoke", stillCurrent);
// WipeDevice: POST /admin/offline/devices/{id}/wipe → 202 Accepted (async wipe push).
export const adminOfflineWipeDevice = (
  id: number,
  stillCurrent?: () => boolean,
) => offlineDeviceAction(id, "wipe", stillCurrent);

// ── Bulk role assignment ──

export interface BulkRoleJob {
  id: number;
  op: "assign" | "revoke";
  role_id: number;
  actor_id: number;
  user_ids: number[];
  expires_at: string | null;
  status: "queued" | "running" | "done" | "error";
  total: number;
  processed: number;
  results: Array<{ user_id: number; status: string; reason?: string }>;
  error: string | null;
  created_at: string;
  updated_at: string;
}

/** POST /admin/roles/{roleId}/members:bulk — enqueue a bulk assign job. */
export async function bulkAssignRole(
  roleId: number,
  userIds: number[],
  expiresAt?: string,
  reason?: string,
  scope?: { scopeType: "ou"; scopeId: number } | null,
): Promise<{ jobId: number }> {
  const headers: Record<string, string> = {};
  if (reason) headers["X-Audit-Reason"] = reason;
  const res = await adminFetch(`/admin/roles/${roleId}/members:bulk`, {
    method: "POST",
    body: JSON.stringify({
      userIds,
      ...(expiresAt ? { expiresAt } : {}),
      ...(scope ? { scopeType: scope.scopeType, scopeId: scope.scopeId } : {}),
    }),
    headers,
  });
  return (await res.json()) as { jobId: number };
}

/** DELETE /admin/roles/{roleId}/members:bulk — enqueue a bulk revoke job. */
export async function bulkRevokeRole(
  roleId: number,
  userIds: number[],
  reason?: string,
): Promise<{ jobId: number }> {
  const headers: Record<string, string> = {};
  if (reason) headers["X-Audit-Reason"] = reason;
  const res = await adminFetch(`/admin/roles/${roleId}/members:bulk`, {
    method: "DELETE",
    body: JSON.stringify({ userIds }),
    headers,
  });
  return (await res.json()) as { jobId: number };
}

/** GET /admin/jobs/bulk_role/{id} — fetch full job row incl. results. */
export async function getBulkRoleJob(id: number): Promise<BulkRoleJob> {
  const res = await adminFetch(`/admin/jobs/bulk_role/${id}`);
  return (await res.json()) as BulkRoleJob;
}

// ── Audit Policy ──

export interface AuditPolicy {
  level: "lean" | "full";
  reasonRequiredAreas: string[];
}

/** GET /admin/audit/policy — fetch the singleton audit policy. */
export async function getAuditPolicy(): Promise<AuditPolicy> {
  const res = await adminFetch("/admin/audit/policy");
  return (await res.json()) as AuditPolicy;
}

/** PUT /admin/audit/policy — update the audit policy (audit.export gated). */
export async function putAuditPolicy(
  payload: AuditPolicy & { reason: string },
): Promise<void> {
  await adminFetch("/admin/audit/policy", {
    method: "PUT",
    body: JSON.stringify(payload),
    headers: { "X-Audit-Reason": payload.reason },
  });
}

// ── Scope sets (RBAC named governed scope containers; scope_sets.manage, Super-only) ──

export interface ScopeSetMember {
  memberType: "ou" | "group" | "user";
  memberId: number;
  label?: string;
}

export interface ScopeSet {
  id: number;
  name: string;
  domainId?: number | null;
  description?: string;
  createdAt?: string;
  updatedAt?: string;
  members?: ScopeSetMember[];
}

/** A directory group as a candidate scope-set member (eligibility computed by the UI). */
export interface DirectoryGroup {
  id: number;
  name: string;
  isDynamic: boolean;
  /** scim_external_id IS NOT NULL — directory/SCIM-synced. */
  scimSynced: boolean;
  usableAsAdminScope: boolean;
  memberCount: number;
}

// scope-set mutations route through httpRequest directly (not adminFetch) so the
// backend problem `detail` flows through on 403/409 — adminFetch pins a generic
// forbiddenMessage that would mask the out-of-reach / in-use reasons. The POST/
// PUT/DELETE routes are wrapped in requireReason(scope_sets.manage): the optional
// `reason` becomes the X-Audit-Reason header when the audit policy lists the
// scope_sets area (no-op by default — reason_required_areas defaults to '{}').
function scopeSetFetch(
  path: string,
  init: RequestInit = {},
  reason?: string,
): Promise<Response> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(init.headers as Record<string, string> | undefined),
  };
  if (reason) headers["X-Audit-Reason"] = reason;
  return httpRequest(API_BASE + path, {
    ...init,
    headers,
    cache: "no-store",
    loginRedirect: "/login",
    onError: problemDetail,
  });
}

export async function adminListScopeSets(): Promise<ScopeSet[]> {
  const res = await adminFetch("/admin/scope-sets");
  return (await res.json()) as ScopeSet[];
}

/** GET a single set. The wire shape is {set, members}; this flattens it to ScopeSet. */
export async function adminGetScopeSet(id: number): Promise<ScopeSet> {
  const res = await adminFetch(`/admin/scope-sets/${id}`);
  const data = (await res.json()) as {
    set: ScopeSet;
    members: ScopeSetMember[];
  };
  return { ...data.set, members: data.members };
}

export async function adminCreateScopeSet(
  d: {
    name: string;
    domainId?: number | null;
    description?: string;
    members?: Pick<ScopeSetMember, "memberType" | "memberId">[];
  },
  reason?: string,
): Promise<{ id: number }> {
  const res = await scopeSetFetch(
    "/admin/scope-sets",
    { method: "POST", body: JSON.stringify(d) },
    reason,
  );
  return (await res.json()) as { id: number };
}

export async function adminUpdateScopeSet(
  id: number,
  p: Partial<Pick<ScopeSet, "name" | "description">>,
  reason?: string,
): Promise<void> {
  await scopeSetFetch(
    `/admin/scope-sets/${id}`,
    { method: "PUT", body: JSON.stringify(p) },
    reason,
  );
}

export async function adminDeleteScopeSet(
  id: number,
  reason?: string,
): Promise<void> {
  await scopeSetFetch(`/admin/scope-sets/${id}`, { method: "DELETE" }, reason);
}

export async function adminAddScopeSetMember(
  id: number,
  m: ScopeSetMember,
  reason?: string,
): Promise<void> {
  await scopeSetFetch(
    `/admin/scope-sets/${id}/members`,
    { method: "POST", body: JSON.stringify(m) },
    reason,
  );
}

export async function adminRemoveScopeSetMember(
  id: number,
  m: ScopeSetMember,
  reason?: string,
): Promise<void> {
  await scopeSetFetch(
    `/admin/scope-sets/${adminPathSegment(id)}/members/${adminPathSegment(m.memberType)}/${adminPathSegment(m.memberId)}`,
    { method: "DELETE" },
    reason,
  );
}

/** GET /admin/distribution-groups — candidate group members for a scope set. */
export async function adminListDirectoryGroups(): Promise<DirectoryGroup[]> {
  const res = await adminFetch("/admin/distribution-groups");
  return (await res.json()) as DirectoryGroup[];
}

// ── JIT activation (P3 — eligible vs active, time-boxed admin roles) ──

export interface ActivationPolicy {
  maxDurationMinutes: number;
  requireJustification: boolean;
}

/** One row of the caller's own roles, from GET /admin/me/roles. */
export interface MyRole {
  roleGroupId: number;
  name: string;
  /** Optional human scope label (whole-org / domain / OU). Absent on the current backend; rendered when present. */
  scope?: string;
  /** false = standing (always-on); true = eligible (JIT-gated). */
  eligible: boolean;
  /** When set + in the future, the role is currently active until this instant. */
  activatedUntil?: string | null;
  /** Grant expiry — caps activation windows; null = never. */
  expiresAt?: string | null;
  policy: ActivationPolicy;
}

export type ActivateResult =
  | { activatedUntil: string; tokenRefreshRequired?: boolean }
  | { status: "pending_approval"; pendingApproval: true };

/** GET /admin/me/roles — the caller's roles with eligible/active state + policy. */
export async function adminMyRoles(): Promise<MyRole[]> {
  const res = await adminFetch("/admin/me/roles");
  const roles: unknown = await res.json();
  if (
    res.status !== 200 ||
    !Array.isArray(roles) ||
    !roles.every((role) =>
      Number.isSafeInteger(role?.roleGroupId) && role.roleGroupId > 0 &&
      typeof role.name === "string" && role.name.trim().length > 0 &&
      typeof role.eligible === "boolean" &&
      Number.isSafeInteger(role.policy?.maxDurationMinutes) &&
      role.policy.maxDurationMinutes > 0 &&
      typeof role.policy.requireJustification === "boolean"
    ) ||
    new Set(roles.map((role) => role.roleGroupId)).size !== roles.length
  ) {
    throw new Error("Invalid personal role assignments");
  }
  return roles;
}

/**
 * POST /admin/me/roles/{id}/activate. On a 400 the thrown Error carries the
 * backend's problem `detail` (BZ104 not-eligible/JIT-off; BZ105 justification
 * required) so the dialog can show the cause inline.
 */
export async function adminActivateRole(
  roleGroupId: number,
  durationMinutes: number,
  justification?: string,
): Promise<ActivateResult> {
  // Direct httpRequest (not adminFetch) so the 400 problem `detail` surfaces via
  // onError instead of a generic status text — the dialog shows the cause inline.
  const res = await httpRequest(`/api/admin/me/roles/${roleGroupId}/activate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      durationMinutes,
      ...(justification ? { justification } : {}),
    }),
    loginRedirect: "/login",
    onError: problemDetail,
  });
  // A successful HTTP response can acknowledge an application without opening a window.
  const result: unknown = await res.json();
  if (result && typeof result === "object" && !Array.isArray(result)) {
    const refresh = "tokenRefreshRequired" in result ? result.tokenRefreshRequired : undefined;
    if (
      res.status === 200 &&
      "activatedUntil" in result && typeof result.activatedUntil === "string" &&
      roleInstant(result.activatedUntil) !== null &&
      !("pendingApproval" in result) && !("status" in result) &&
      (refresh === undefined || typeof refresh === "boolean")
    ) {
      return {
        activatedUntil: result.activatedUntil,
        ...(refresh !== undefined && { tokenRefreshRequired: refresh }),
      };
    }
    if (
      res.status === 202 &&
      "status" in result && result.status === "pending_approval" &&
      "pendingApproval" in result && result.pendingApproval === true &&
      !("activatedUntil" in result) && (refresh === undefined || refresh === false)
    ) {
      return { status: "pending_approval", pendingApproval: true };
    }
  }
  throw new Error("Unconfirmed role activation response");
}

/** POST /admin/me/roles/{id}/deactivate — end the caller's active window early. */
export async function adminDeactivateRole(roleGroupId: number): Promise<void> {
  await adminFetch(`/admin/me/roles/${roleGroupId}/deactivate`, {
    method: "POST",
  });
}

/** GET /admin/roles/{id}/activation-policy — per-role override, else resolved org defaults. */
export async function adminGetActivationPolicy(
  roleId: number,
): Promise<ActivationPolicy> {
  const res = await adminFetch(`/admin/roles/${roleId}/activation-policy`);
  return (await res.json()) as ActivationPolicy;
}

/** PUT /admin/roles/{id}/activation-policy — upsert the per-role policy. */
export async function adminPutActivationPolicy(
  roleId: number,
  p: ActivationPolicy,
): Promise<void> {
  await adminFetch(`/admin/roles/${roleId}/activation-policy`, {
    method: "PUT",
    body: JSON.stringify(p),
  });
}

export interface JitDefaults {
  defaultMaxDurationMinutes: number;
  defaultRequireJustification: boolean;
}

/** GET /admin/system/jit-defaults — the org-wide fallback policy. */
export async function adminGetJitDefaults(): Promise<JitDefaults> {
  const res = await adminFetch("/admin/system/jit-defaults");
  return (await res.json()) as JitDefaults;
}

/** PUT /admin/system/jit-defaults — update the org-wide fallback policy. */
export async function adminPutJitDefaults(d: JitDefaults): Promise<void> {
  await adminFetch("/admin/system/jit-defaults", {
    method: "PUT",
    body: JSON.stringify(d),
  });
}

// ── Approval policy admin (Task 13) ───────────────────────────────────────────

export type ApprovalConsumerType =
  | "rbac.jit_activation"
  | "mail.external_send"
  | "mail.group_moderation"
  | "guest.invite"
  | "drive.share"
  | "drive.export";

export type ApproverKind =
  "manager" | "named" | "role_group" | "default_admin";

export interface ApproverFallbackStep {
  kind: "default_admin" | "named" | "skip";
  userId?: number;
}

export interface ApproverSpec {
  kind: ApproverKind;
  userId?: number;
  roleGroupId?: number;
  fallback?: ApproverFallbackStep[];
}

export interface ApprovalPolicy {
  id: number;
  consumerType: ApprovalConsumerType;
  name: string;
  enabled: boolean;
  priority: number;
  conditions: Record<string, unknown>;
  requiresApproval: boolean;
  approverSpec: ApproverSpec;
  createdAt: string;
  updatedAt: string;
}

export interface ApprovalRequestAuditRow {
  id: number;
  consumerType: ApprovalConsumerType | "drive.access";
  requesterUserId?: number; // absent for mail.group_moderation (external sender)
  subject: string;
  status: string;
  approverKind: string;
  approverRef: number;
  decidedByUserId?: number;
  decidedAt?: string;
  decisionComment?: string;
  createdAt: string;
  expiresAt: string;
}

// The outer policy is camelCase. The reducer stores approverSpec verbatim and
// resolves references by snake_case keys. Keep older picker values readable.
type StoredApproverSpec = Omit<ApproverSpec, "fallback"> & {
  user_id?: number;
  role_group_id?: number;
  fallback?: (ApproverFallbackStep & { user_id?: number })[];
};

function pickerApprover({
  user_id, role_group_id, fallback, ...spec
}: StoredApproverSpec): ApproverSpec {
  if (user_id !== undefined) spec.userId = user_id;
  if (role_group_id !== undefined) spec.roleGroupId = role_group_id;
  if (!fallback) return spec;
  return {
    ...spec,
    fallback: fallback.map(({ user_id, ...step }) =>
      user_id === undefined ? step : { ...step, userId: user_id },
    ),
  };
}

/** GET /admin/approval-policies?consumer_type={ct} */
export async function adminListApprovalPolicies(
  consumerType: ApprovalConsumerType,
): Promise<ApprovalPolicy[]> {
  const res = await adminFetch(
    `/admin/approval-policies?consumer_type=${encodeURIComponent(consumerType)}`,
  );
  const rows = (await res.json()) as (Omit<ApprovalPolicy, "approverSpec"> & {
    approverSpec: StoredApproverSpec;
  })[];
  return rows.map((row) => ({ ...row, approverSpec: pickerApprover(row.approverSpec) }));
}

function storedApprover({ kind, userId, roleGroupId, fallback }: ApproverSpec) {
  if (kind === "named") return { kind, user_id: userId };
  if (kind === "role_group") return { kind, role_group_id: roleGroupId };
  if (kind !== "manager") return { kind };
  return {
    kind,
    fallback: fallback?.map((step) => step.kind === "named"
      ? { kind: step.kind, user_id: step.userId }
      : { kind: step.kind }),
  };
}

// A policy's priority is assigned on creation and changed only by reorder.
function approvalPolicyFields(p: Partial<ApprovalPolicy>) {
  const { name, enabled, requiresApproval, conditions, approverSpec } = p;
  return {
    name, enabled, requiresApproval, conditions,
    approverSpec: approverSpec && storedApprover(approverSpec),
  };
}

/** POST /admin/approval-policies */
export async function adminCreateApprovalPolicy(
  p: Omit<ApprovalPolicy, "id" | "createdAt" | "updatedAt" | "priority">,
): Promise<{ id: number }> {
  const res = await adminFetch("/admin/approval-policies", {
    method: "POST",
    body: JSON.stringify({ consumerType: p.consumerType, ...approvalPolicyFields(p) }),
    onError: problemDetail,
  });
  return (await res.json()) as { id: number };
}

/** PUT /admin/approval-policies/{id} */
export async function adminUpdateApprovalPolicy(
  id: number,
  p: Partial<Omit<ApprovalPolicy, "id" | "createdAt" | "updatedAt" | "priority" | "consumerType">>,
): Promise<void> {
  await adminFetch(`/admin/approval-policies/${id}`, {
    method: "PUT",
    body: JSON.stringify(approvalPolicyFields(p)),
    onError: problemDetail,
  });
}

/** DELETE /admin/approval-policies/{id} */
export async function adminDeleteApprovalPolicy(id: number): Promise<void> {
  await adminFetch(`/admin/approval-policies/${id}`, { method: "DELETE", onError: problemDetail });
}

/** POST /admin/approval-policies/reorder */
export async function adminReorderApprovalPolicies(
  consumerType: ApprovalConsumerType,
  orderedIds: number[],
): Promise<void> {
  await adminFetch("/admin/approval-policies/reorder", {
    method: "POST",
    body: JSON.stringify({ consumerType, orderedIds }),
    onError: problemDetail,
  });
}

/** GET /admin/approval-requests/audit */
export async function adminListApprovalAudit(
  limit = 50,
  offset = 0,
): Promise<ApprovalRequestAuditRow[]> {
  const res = await adminFetch(
    `/admin/approval-requests/audit?limit=${limit}&offset=${offset}`,
  );
  return (await res.json()) as ApprovalRequestAuditRow[];
}

// ── Chat compliance admin (Chat A4a Task 11a/11b — retention/hold/classification/audit) ──

export type ChatAppliesTo = "channel" | "dm" | "group_dm" | "all";

export interface ChatRetentionPolicy {
  id: number;
  name: string;
  appliesTo: ChatAppliesTo;
  durationDays: number;
  enabled: boolean;
  effectiveAt: string;
  createdAt: string;
  updatedAt: string;
}

export interface ChatChannelParticipant {
  userId: number;
  displayName: string;
  email: string;
}

export interface ChatChannelRow {
  id: number;
  kind: string;
  name?: string;
  classification: "regular" | "gxp";
  retentionDays?: number;
  wormMode?: string;
  legalHold: boolean;
  legalHoldReason?: string;
  lastPurgedSeq: number;
  effectiveRetentionDays?: number;
  memberCount: number;
  participants: ChatChannelParticipant[];
}

export interface ChatPurgePreviewRow {
  channelId: number;
  purgedCount: number;
  idFrom: number;
  idTo: number;
  retentionDays: number;
}

export interface ChatPurgePreview {
  channels: ChatPurgePreviewRow[];
  totalChannels: number;
  totalMessages: number;
}

export interface ChatComplianceOverviewChannel {
  id: number;
  kind: string;
  name?: string;
  legalHoldReason?: string;
  retentionDays?: number;
  wormMode?: string;
}

export interface ChatLastPurgeRun {
  channels: number;
  messages: number;
  drained: boolean;
  occurredAt: string;
}

export interface ChatComplianceOverview {
  channelsUnderHold: ChatComplianceOverviewChannel[];
  gxpChannels: ChatComplianceOverviewChannel[];
  channelsWithOverrides: ChatComplianceOverviewChannel[];
  lastPurgeRun: ChatLastPurgeRun | null;
  nextRunAt: string;
}

export interface ChatAuditAct {
  id: number;
  occurredAt: string;
  userId?: number;
  ip?: string;
  action: string;
  targetType?: string;
  targetId?: number;
  beforeState?: unknown;
  afterState?: unknown;
  notes?: string;
}

export interface ChatAuditHead {
  id: number;
  checksum: string;
}

export interface ChatAnchorVerdict {
  anchorId: number;
  idFrom: number;
  idTo: number;
  valid: boolean;
  reconciledFromPurge: number;
  revisionsUnchained: number;
}

export interface ChatAuditVerifyResult {
  channelId: number;
  checked: number;
  fromId: number | null;
  toId: number | null;
  chainValid: boolean;
  firstInvalid: number | null;
  verifiedAt: string;
  keyVersion: string;
  truncationDetected: boolean;
  notarizedHead?: ChatAuditHead;
  liveHead?: ChatAuditHead;
  anchors?: ChatAnchorVerdict[];
}

export interface ChatPolicyExposureConflict {
  code: "exposure";
  exposedChannels: number;
}

// ── Chat A4b Task 9 — durable case/custodian holds (chat.compliance_manage) ──

export interface ChatEDiscoveryCase {
  id: number;
  name: string;
  status: "active" | "closed";
}

export interface ChatCaseHold {
  id: number;
  caseId: number;
  custodianUserId?: number;
  channelId?: number;
  reason: string;
  createdBy: number;
  createdAt: string;
  releasedAt?: string;
  releasedBy?: number;
  /** Covered-channel count (snapshot + join growth), not the raw scope. */
  channels: number;
}

/** GET /admin/chat-retention-policies */
export async function adminListChatRetentionPolicies(): Promise<
  ChatRetentionPolicy[]
> {
  const res = await adminFetch("/admin/chat-retention-policies", {
    onError: problemDetail,
  });
  return (await res.json()) as ChatRetentionPolicy[];
}

/** POST /admin/chat-retention-policies */
export async function adminCreateChatRetentionPolicy(p: {
  name: string;
  appliesTo: ChatAppliesTo;
  durationDays: number;
  enabled: boolean;
}): Promise<{ id: number; effectiveAt: string }> {
  const res = await adminFetch("/admin/chat-retention-policies", {
    method: "POST",
    body: JSON.stringify(p),
    onError: problemDetail,
  });
  return (await res.json()) as { id: number; effectiveAt: string };
}

/** PUT /admin/chat-retention-policies/{id} — response carries the (possibly re-armed) effectiveAt (N4). */
export async function adminUpdateChatRetentionPolicy(
  id: number,
  p: {
    name: string;
    appliesTo: ChatAppliesTo;
    durationDays: number;
    enabled: boolean;
  },
): Promise<{ effectiveAt: string }> {
  const res = await adminFetch(`/admin/chat-retention-policies/${id}`, {
    method: "PUT",
    body: JSON.stringify(p),
    onError: problemDetail,
  });
  return (await res.json()) as { effectiveAt: string };
}

/**
 * DELETE /admin/chat-retention-policies/{id}[?confirm=DESTROY] (FIX 3). Returns
 * the exposure conflict body on a 409 (caller opens ConfirmDestructive and
 * retries with confirmDestroy=true); returns null on a successful delete.
 */
export async function adminDeleteChatRetentionPolicy(
  id: number,
  confirmDestroy = false,
): Promise<ChatPolicyExposureConflict | null> {
  const qs = confirmDestroy ? "?confirm=DESTROY" : "";
  const res = await adminFetch(`/admin/chat-retention-policies/${id}${qs}`, {
    method: "DELETE",
    allowStatuses: [409],
    onError: problemDetail,
  });
  if (res.status !== 409) return null;
  const conflict = (await res.json()) as ChatPolicyExposureConflict | null;
  if (
    conflict?.code !== "exposure" ||
    !Number.isSafeInteger(conflict.exposedChannels) ||
    conflict.exposedChannels <= 0
  ) {
    throw new Error(translateWithFallback("errors.generic", "Something went wrong"));
  }
  return conflict;
}

/** GET /admin/chat-channels?q=&userId=&limit=&offset= — participant-projecting (verify C3). */
export async function adminListChatChannels(
  params: { q?: string; userId?: number; limit?: number; offset?: number } = {},
): Promise<ChatChannelRow[]> {
  const sp = new URLSearchParams();
  if (params.q) sp.set("q", params.q);
  if (params.userId != null) sp.set("userId", String(params.userId));
  if (params.limit != null) sp.set("limit", String(params.limit));
  if (params.offset != null) sp.set("offset", String(params.offset));
  const qs = sp.toString();
  const res = await adminFetch(`/admin/chat-channels${qs ? "?" + qs : ""}`, {
    onError: problemDetail,
  });
  return (await res.json()) as ChatChannelRow[];
}

/** POST /admin/chat-channels/{id}/hold */
export async function adminSetChatChannelHold(
  id: number,
  on: boolean,
  reason?: string,
): Promise<void> {
  await adminFetch(`/admin/chat-channels/${id}/hold`, {
    method: "POST",
    body: JSON.stringify({ on, reason }),
    onError: problemDetail,
  });
}

/**
 * GET /admin/chat-ediscovery/cases — the Task 5 chat-side case projection
 * (review F3): the mail console's own GET /admin/ediscovery/cases is
 * requireMailPerm-gated and 403s a chat-compliance-only persona. D-H still
 * holds — one case registry (ediscovery_cases), two permission-gated reads.
 */
export async function adminListChatEDiscoveryCases(): Promise<
  ChatEDiscoveryCase[]
> {
  const res = await adminFetch("/admin/chat-ediscovery/cases", {
    onError: problemDetail,
  });
  return (await res.json()) as ChatEDiscoveryCase[];
}

/** GET /admin/chat-ediscovery/holds?caseId= */
export async function adminListChatCaseHolds(
  caseId: number,
): Promise<ChatCaseHold[]> {
  const res = await adminFetch(
    `/admin/chat-ediscovery/holds?caseId=${caseId}`,
    { onError: problemDetail },
  );
  return (await res.json()) as ChatCaseHold[];
}

/**
 * POST /admin/chat-ediscovery/holds — exactly one of custodianUserId/channelId
 * (chat_case_hold_set BZ197 otherwise). Idempotent re-set of an identical
 * active hold returns the existing holdId.
 */
export async function adminSetChatCaseHold(p: {
  caseId: number;
  custodianUserId?: number;
  channelId?: number;
  reason: string;
}): Promise<{ holdId: number }> {
  const res = await adminFetch("/admin/chat-ediscovery/holds", {
    method: "POST",
    body: JSON.stringify(p),
    onError: problemDetail,
  });
  return (await res.json()) as { holdId: number };
}

/** POST /admin/chat-ediscovery/holds/{id}/release — case-scoped by construction. */
export async function adminReleaseChatCaseHold(
  id: number,
  reason: string,
): Promise<void> {
  await adminFetch(`/admin/chat-ediscovery/holds/${id}/release`, {
    method: "POST",
    body: JSON.stringify({ reason }),
    onError: problemDetail,
  });
}

// ── Chat A4b Task 10 — eDiscovery search/reader/export (chat.ediscovery) ──
// Every shape below is the reducer's JSONB verbatim (admin_chat_ediscovery.go
// writes it straight through — zero result-shaping in Go), which is why
// these interfaces exist here rather than being inferred: the wire contract
// IS the reducer's RETURN, not a Go DTO.

export interface ChatEDiscoveryHit {
  messageId: number;
  channelId: number;
  authorId: number;
  createdAt: string;
  deleted: boolean;
  matchedIn: string[];
  excerpt: string;
}

export interface ChatEDiscoveryScheduledHit {
  /** scheduled_actions.id is a uuid, not a bigint (review F4). */
  scheduledActionId: string;
  channelId: number;
  authorId: number;
  status: string;
  fireAt: string;
  excerpt: string;
}

export interface ChatEDiscoverySearchResult {
  searchId: number;
  hits: ChatEDiscoveryHit[];
  scheduledHits: ChatEDiscoveryScheduledHit[];
  resultCount: number;
}

export interface ChatEDiscoveryRevision {
  id: number;
  priorBody: string;
  editedBy: number;
  createdAt: string;
}

export interface ChatEDiscoveryAttachment {
  id: number;
  filename: string;
  contentType?: string;
  sizeBytes?: number;
  fileNodeId: number;
  versionId: number;
  sha256?: string;
}

export interface ChatEDiscoveryPollOption {
  id: number;
  ordinal: number;
  label: string;
}

export interface ChatEDiscoveryPollVote {
  optionId: number;
  userId: number;
  createdAt: string;
}

export interface ChatEDiscoveryPoll {
  question: string;
  multi: boolean;
  closesAt?: string;
  options: ChatEDiscoveryPollOption[];
  votes: ChatEDiscoveryPollVote[];
}

export interface ChatEDiscoveryMessage {
  messageId: number;
  channelId: number;
  authorId: number;
  seq: number;
  createdAt: string;
  editedAt?: string;
  deletedAt?: string;
  msgType: string;
  body: string;
  revisions: ChatEDiscoveryRevision[];
  reactions: ChatEDiscoveryReaction[];
  attachments: ChatEDiscoveryAttachment[];
  poll: ChatEDiscoveryPoll | null;
}

export interface ChatEDiscoveryReaction {
  emoji: string;
  userId: number;
}

export interface ChatEDiscoveryPurgeAct {
  actId: number;
  idFrom: number;
  idTo: number;
  purgedCount: number;
}

export interface ChatEDiscoveryScheduledRow {
  scheduledActionId: string;
  channelId: number;
  authorId: number;
  status: string;
  fireAt: string;
  body: string;
}

export interface ChatEDiscoveryReadResult {
  channelId: number;
  lastPurgedSeq: number;
  purgeActs: ChatEDiscoveryPurgeAct[];
  scheduledRows: ChatEDiscoveryScheduledRow[];
  messages: ChatEDiscoveryMessage[];
}

/**
 * POST /admin/chat-ediscovery/search — named-field request (R2: the server
 * builds the reducer's JSONB query itself; this is not a raw body pass-through).
 */
export async function adminChatEDiscoverySearch(req: {
  caseId: number;
  terms: string;
  channelIds?: number[];
  authorId?: number;
  dateFrom?: string;
  dateTo?: string;
  beforeId?: number;
  limit?: number;
}): Promise<ChatEDiscoverySearchResult> {
  const res = await adminFetch("/admin/chat-ediscovery/search", {
    method: "POST",
    body: JSON.stringify(req),
    onError: problemDetail,
  });
  return (await res.json()) as ChatEDiscoverySearchResult;
}

/** GET /admin/chat-ediscovery/channels/{id}/messages?caseId=&beforeId=&limit= */
export async function adminChatEDiscoveryMessages(
  channelId: number,
  caseId: number,
  opts: { beforeId?: number; limit?: number } = {},
): Promise<ChatEDiscoveryReadResult> {
  const sp = new URLSearchParams();
  sp.set("caseId", String(caseId));
  if (opts.beforeId != null) sp.set("beforeId", String(opts.beforeId));
  if (opts.limit != null) sp.set("limit", String(opts.limit));
  const res = await adminFetch(
    `/admin/chat-ediscovery/channels/${channelId}/messages?${sp.toString()}`,
    {
      onError: problemDetail,
    },
  );
  return (await res.json()) as ChatEDiscoveryReadResult;
}

/**
 * GET /admin/chat-ediscovery/export?caseId=&channels=&includeAttachments= — a
 * plain same-origin cookie-authed download URL (the chatChannelAuditCsvUrl
 * precedent), not a fetch call: export destroys nothing (spec §8), so a
 * plain `<a download>` is enough — no ConfirmDestructive.
 */
export function adminChatEDiscoveryExportUrl(
  caseId: number,
  channelIds: number[],
  includeAttachments: boolean,
): string {
  const sp = new URLSearchParams();
  sp.set("caseId", String(caseId));
  sp.set("channels", channelIds.join(","));
  if (includeAttachments) sp.set("includeAttachments", "1");
  return `/api/admin/chat-ediscovery/export?${sp.toString()}`;
}

/** POST /admin/chat-channels/{id}/classification — the only reducer-valid transition is to 'gxp'. */
export async function adminSetChatChannelClassification(
  id: number,
  retentionDays: number,
  wormMode: "governance" | "compliance",
): Promise<void> {
  await adminFetch(`/admin/chat-channels/${id}/classification`, {
    method: "POST",
    body: JSON.stringify({ classification: "gxp", retentionDays, wormMode }),
    onError: problemDetail,
  });
}

/** PUT /admin/chat-channels/{id}/retention — immediate-by-design (no org grace), null clears. */
export async function adminSetChatChannelRetention(
  id: number,
  retentionDays: number | null,
): Promise<void> {
  await adminFetch(`/admin/chat-channels/${id}/retention`, {
    method: "PUT",
    body: JSON.stringify({ retentionDays }),
    onError: problemDetail,
  });
}

/** GET /admin/chat-purge/preview — dry-runs the sweep; N is the total backlog, not one night's work. */
export async function adminPreviewChatPurge(): Promise<ChatPurgePreview> {
  const res = await adminFetch("/admin/chat-purge/preview", {
    onError: problemDetail,
  });
  return (await res.json()) as ChatPurgePreview;
}

/** GET /admin/chat-compliance/overview */
export async function adminGetChatComplianceOverview(): Promise<ChatComplianceOverview> {
  const res = await adminFetch("/admin/chat-compliance/overview", {
    onError: problemDetail,
  });
  return (await res.json()) as ChatComplianceOverview;
}

/** GET /admin/chat-channels/{id}/audit?limit=&beforeId= (newest first, keyset). */
export async function adminGetChatChannelAudit(
  id: number,
  opts: { limit?: number; beforeId?: number } = {},
): Promise<ChatAuditAct[]> {
  const sp = new URLSearchParams();
  if (opts.limit != null) sp.set("limit", String(opts.limit));
  if (opts.beforeId != null) sp.set("beforeId", String(opts.beforeId));
  const qs = sp.toString();
  const res = await adminFetch(
    `/admin/chat-channels/${id}/audit${qs ? "?" + qs : ""}`,
    {
      onError: problemDetail,
    },
  );
  return (await res.json()) as ChatAuditAct[];
}

/** GET /admin/chat-channels/{id}/audit/verify — the ordered notary/chain/anchor check (FIX 1). */
export async function adminVerifyChatChannelAudit(
  id: number,
): Promise<ChatAuditVerifyResult> {
  const res = await adminFetch(`/admin/chat-channels/${id}/audit/verify`, {
    onError: problemDetail,
  });
  return (await res.json()) as ChatAuditVerifyResult;
}

/** The downloadable evidence CSV — a plain same-origin GET (cookie auth), opened in a new tab. */
export function chatChannelAuditCsvUrl(id: number): string {
  return `/api/admin/chat-channels/${id}/audit?format=csv`;
}

// ── Sharing console (spec 2026-06-27-sharing-delegation-design.md §7) ──
// Defaults CRUD (sharing.manage), per-user oversight + audit (sharing.read).
// POST/DELETE on defaults sit behind requireReason(sharing.manage) — the
// optional reason threads through as X-Audit-Reason (same pattern as roles).

export interface SharingDefaultAdminRow {
  id: number;
  resource: string;
  ownerScope: "org" | "ou" | "group" | "user";
  ownerRef: number;
  ownerLabel: string;
  audience: "everyone" | "ou" | "group";
  audienceRef: number;
  audienceLabel: string;
  level: "none" | "freebusy" | "read";
  createdBy: number;
  updatedAt: string;
}

export interface SharingUserOversight {
  userId: number;
  email: string;
  displayName: string;
  delegates: {
    userId: number;
    email: string;
    name: string;
    permission: string;
    grantedAt: string;
  }[];
  calendarGrants: {
    calendarId: number;
    calendarName: string;
    userEmail: string;
    userName: string;
    level: string;
  }[];
  defaults: SharingDefaultAdminRow[];
}

export interface SharingAuditRow {
  id: number;
  occurredAt: string;
  userId?: number;
  userEmail: string;
  action: string;
  targetType?: string;
  targetId?: number;
  beforeState?: unknown;
  afterState?: unknown;
}

/** GET /admin/sharing/defaults */
export async function adminListSharingDefaults(): Promise<
  SharingDefaultAdminRow[]
> {
  const res = await adminFetch("/admin/sharing/defaults");
  return ((await res.json()) ?? []) as SharingDefaultAdminRow[];
}

/** POST /admin/sharing/defaults — upsert on (resource, scope, ref, audience, ref). */
export async function adminCreateSharingDefault(
  p: {
    ownerScope: SharingDefaultAdminRow["ownerScope"];
    ownerRef: number;
    audience: SharingDefaultAdminRow["audience"];
    audienceRef: number;
    level: SharingDefaultAdminRow["level"];
  },
  reason?: string,
): Promise<{ id: number }> {
  const res = await adminFetch("/admin/sharing/defaults", {
    method: "POST",
    headers: reason ? { "X-Audit-Reason": reason } : undefined,
    body: JSON.stringify(p),
    onError: problemDetail,
  });
  return (await res.json()) as { id: number };
}

/** DELETE /admin/sharing/defaults/{id} */
export async function adminDeleteSharingDefault(
  id: number,
  reason?: string,
): Promise<void> {
  await adminFetch(`/admin/sharing/defaults/${id}`, {
    method: "DELETE",
    headers: reason ? { "X-Audit-Reason": reason } : undefined,
    onError: problemDetail,
  });
}

/** GET /admin/sharing/users/{id} — per-user oversight panel. */
export async function adminSharingUserOversight(
  userId: number,
): Promise<SharingUserOversight> {
  const res = await adminFetch(`/admin/sharing/users/${userId}`, {
    onError: problemDetail,
  });
  return (await res.json()) as SharingUserOversight;
}

/** GET /admin/sharing/audit?user_id=&limit=&offset= */
export async function adminListSharingAudit(
  limit = 50,
  offset = 0,
  userId?: number,
): Promise<SharingAuditRow[]> {
  const params = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
  });
  if (userId) params.set("user_id", String(userId));
  const res = await adminFetch("/admin/sharing/audit?" + params.toString());
  return ((await res.json()) ?? []) as SharingAuditRow[];
}

// ── Meet recordings admin (Meet B2 Task 8's admin_meet_recordings.go, whole-pipeline review UX #11) ──
// GET /admin/meet/recordings?state=&meetingId= — drive.view-gated (no new
// permission minted; recordings are Drive-governed content). Deliberately NO
// feature.meet_recording toggle gate — D10: the registry row exists from
// 'requested' onward regardless of the toggle, this is a findability surface.

/** meetRecordingResponse wire shape (admin_meet_recordings.go). */
export interface AdminMeetRecordingRow {
  id: number;
  meetingId: number;
  meetingTitle: string;
  state:
    "requested" | "active" | "stopping" | "pending_ingest" | "ready" | "failed";
  startedBy: number;
  startedAt: string;
  stoppedAt?: string;
  durationMs?: number;
  sizeBytes?: number;
  fileNodeId?: number;
  versionId?: number;
  error?: string;
}

/** GET /admin/meet/recordings?state=&meetingId= */
export async function adminListMeetRecordings(
  params: { state?: string; meetingId?: number } = {},
): Promise<AdminMeetRecordingRow[]> {
  const sp = new URLSearchParams();
  if (params.state) sp.set("state", params.state);
  if (params.meetingId != null) sp.set("meetingId", String(params.meetingId));
  const qs = sp.toString();
  const res = await adminFetch(`/admin/meet/recordings${qs ? "?" + qs : ""}`, {
    onError: problemDetail,
  });
  return ((await res.json()) ?? []) as AdminMeetRecordingRow[];
}

// ── Federation admin console (Pillar C1 Task 8's admin_federation.go) ──
// GET/POST/DELETE /admin/federation/peers[/{domain}] — federation.manage-gated.
// NOT toggle-gated: the console must be usable to prep an allow-list before
// feature.federation ever flips ON.

/** federationPeerResponse wire shape (admin_federation.go). The anchor PEM is
 * NEVER echoed back — an admin re-pastes it to change it, never round-trips it. */
export interface FederationPeer {
  peerDomain: string;
  scope: "dm" | "room";
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
  unackedDepth?: number;
  lastAckAgeSeconds?: number;
}

/** GET /admin/federation/peers */
export async function adminListFederationPeers(): Promise<FederationPeer[]> {
  const res = await adminFetch("/admin/federation/peers", {
    onError: problemDetail,
  });
  return ((await res.json()) ?? []) as FederationPeer[];
}

/** POST /admin/federation/peers — add or update (upsert on domain). */
export async function adminUpsertFederationPeer(p: {
  domain: string;
  anchorPem: string;
  scope: "dm" | "room";
  enabled: boolean;
}): Promise<void> {
  await adminFetch("/admin/federation/peers", {
    method: "POST",
    body: JSON.stringify(p),
    onError: problemDetail,
  });
}

/** DELETE /admin/federation/peers/{domain} — requires the peer already disabled. */
export async function adminDeleteFederationPeer(domain: string): Promise<void> {
  await adminFetch(`/admin/federation/peers/${encodeURIComponent(domain)}`, {
    method: "DELETE",
    onError: problemDetail,
  });
}

// ── Exchange replacement assessment (V1A, default OFF) ──

export interface ExchangeLocalizedText {
  zh: string;
  en: string;
}
export interface ExchangeCapability {
  id: string;
  category: string;
  outcome: ExchangeLocalizedText;
  mappingMaximum: "native" | "transformed" | "alternative" | "none";
  claimMaximum: string;
  phaseImpacts: Array<{ phase: string; impact: string; reason: string }>;
}
export interface ExchangeRegistryProjection {
  schemaVersion: string;
  registryVersion: number;
  catalogVersion: number;
  sourceDigest: string;
  capabilities: ExchangeCapability[];
  supportCells: Array<{
    id: string;
    productFamily: string;
    topology: string;
    admission: string;
    digest: string;
    collectorVersion: string;
  }>;
}
export interface ExchangeAssessmentProject {
  id: number;
  domainId: number;
  name: string;
  state: string;
  retentionUntil: string | null;
  createdAt: string;
  updatedAt: string;
}
export interface ExchangeAssessmentRun {
  id: number;
  projectId: number;
  generation: number;
  state: string;
  supportCellId: string;
  supportCellDigest: string;
  registryVersion: number;
  registryDigest: string;
  catalogVersion: number;
  collectorVersion: string;
  errorCode: string | null;
  createdAt: string;
  updatedAt: string;
  completedAt: string | null;
}

// GET projections use camelCase. The three write reducers return database rows.
type ProjectCreation = { id: number; domain_id: number };
type RunUpdate = { id: number; project_id: number; generation: number };
type RunAudit = Record<"claims" | "attestations" | "evidence" | "publications", Record<string, unknown>[]>;

export async function adminExchangeRegistry(request?: MailRequest): Promise<ExchangeRegistryProjection> {
  const result = await mailJson<ExchangeRegistryProjection>("/admin/exchange-replacement/registry", request, 200, {
    onError: problemDetail,
  });
  verifyReceipt(validId(result?.registryVersion) && typeof result.sourceDigest === "string"
    && Array.isArray(result.capabilities) && Array.isArray(result.supportCells));
  const ids = new Set<string>();
  for (const item of result.capabilities) {
    verifyReceipt(typeof item?.id === "string" && item.id.length > 0 && !ids.has(item.id)
      && typeof item.outcome?.en === "string" && typeof item.outcome?.zh === "string");
    ids.add(item.id);
  }
  return result;
}

export async function adminExchangeProjects(request?: MailRequest): Promise<ExchangeAssessmentProject[]> {
  const result = await mailJson<ExchangeAssessmentProject[]>("/admin/exchange-replacement/projects", request, 200, {
    onError: problemDetail,
  });
  return requireRows(result, project => validId(project.domainId) && typeof project.name === "string"
    && typeof project.state === "string");
}

export async function adminCreateExchangeProject(input: {
  domainId: number;
  name: string;
  retentionUntil?: string;
}, request?: MailRequest): Promise<ProjectCreation> {
  verifyReceipt(validId(input.domainId));
  const result = await mailJson<ProjectCreation>("/admin/exchange-replacement/projects", request, 201, {
    method: "POST",
    headers: {
      "X-Audit-Reason": "Create Exchange replacement assessment project",
      "Idempotency-Key": crypto.randomUUID(),
    },
    body: JSON.stringify(input),
    onError: problemDetail,
  });
  verifyReceipt(validId(result?.id) && result.domain_id === input.domainId);
  return { id: result.id, domain_id: input.domainId };
}

export async function adminExchangeRuns(
  projectId: number,
  request?: MailRequest,
): Promise<ExchangeAssessmentRun[]> {
  verifyReceipt(validId(projectId));
  const result = await mailJson<ExchangeAssessmentRun[]>(`/admin/exchange-replacement/projects/${projectId}/runs`, request, 200,
    { onError: problemDetail },
  );
  return requireRows(result, run => run.projectId === projectId && validId(run.generation) && typeof run.state === "string");
}

export async function adminCreateExchangeRun(
  projectId: number,
  input: {
    supportCellId: string;
    supportCellDigest: string;
    registryVersion: number;
    registryDigest: string;
    catalogVersion: number;
    collectorVersion: string;
  },
  request?: MailRequest,
): Promise<RunUpdate> {
  verifyReceipt(validId(projectId));
  const result = await mailJson<RunUpdate>(`/admin/exchange-replacement/projects/${projectId}/runs`, request, 201,
    {
      method: "POST",
      headers: {
        "X-Audit-Reason": "Create Exchange replacement assessment run",
        "Idempotency-Key": crypto.randomUUID(),
      },
      body: JSON.stringify(input),
      onError: problemDetail,
    },
  );
  verifyReceipt(validId(result?.id) && result.project_id === projectId && validId(result.generation));
  return { id: result.id, project_id: projectId, generation: result.generation };
}
export async function adminExchangeTransitionRun(
  runId: number,
  expectedGeneration: number,
  state: string,
  errorCode?: string,
  request?: MailRequest,
): Promise<RunUpdate> {
  verifyReceipt(validId(runId) && validId(expectedGeneration));
  const result = await mailJson<RunUpdate>(`/admin/exchange-replacement/runs/${runId}/transition`, request, 200,
    {
      method: "POST",
      headers: {
        "X-Audit-Reason": `Transition Exchange assessment run to ${state}`,
      },
      body: JSON.stringify({ expectedGeneration, state, errorCode }),
      onError: problemDetail,
    },
  );
  verifyReceipt(result?.id === runId && validId(result.project_id) && validId(result.generation)
    && result.generation === expectedGeneration + 1 && "state" in result && result.state === state);
  return { id: result.id, project_id: result.project_id, generation: result.generation };
}
export async function adminExchangeDecision(
  runId: number,
  input: {
    expectedGeneration: number;
    capabilityId: string;
    outcomeMapping: string;
    decision: string;
    reason: string;
    waiverExpiresAt?: string;
  },
  request?: MailRequest,
): Promise<Record<string, unknown>> {
  verifyReceipt(validId(runId) && validId(input.expectedGeneration));
  // HTTP header values are byte strings in browsers; the operator's reason can
  // contain CJK and belongs in the reducer-validated JSON body. Keep the routing
  // audit header stable ASCII so valid localized input cannot fail before fetch.
  const result = await mailJson<Record<string, unknown>>(`/admin/exchange-replacement/runs/${runId}/decisions`, request, 200,
    {
      method: "POST",
      headers: { "X-Audit-Reason": "Record Exchange assessment decision" },
      body: JSON.stringify(input),
      onError: problemDetail,
    },
  );
  verifyReceipt(result?.run_id === runId && result.capability_id === input.capabilityId
    && result.outcome_mapping === input.outcomeMapping && result.decision === input.decision);
  return result;
}
export async function adminExchangeAttest(
  runId: number,
  input: {
    kind: string;
    subjectDigest: string;
    statement: Record<string, unknown>;
  },
  request?: MailRequest,
): Promise<Record<string, unknown>> {
  verifyReceipt(validId(runId));
  const result = await mailJson<Record<string, unknown>>(`/admin/exchange-replacement/runs/${runId}/attestations`, request, 201,
    {
      method: "POST",
      headers: { "X-Audit-Reason": `Create ${input.kind} attestation` },
      body: JSON.stringify(input),
      onError: problemDetail,
    },
  );
  verifyReceipt(result?.run_id === runId && result.kind === input.kind && result.subject_digest === input.subjectDigest);
  return result;
}
export async function adminExchangeResolveClaims(
  runId: number,
  expectedGeneration: number,
  request?: MailRequest,
): Promise<Record<string, unknown>> {
  verifyReceipt(validId(runId) && validId(expectedGeneration));
  const result = await mailJson<Record<string, unknown>>(`/admin/exchange-replacement/runs/${runId}/claims/resolve`, request, 201,
    {
      method: "POST",
      headers: {
        "X-Audit-Reason": "Resolve Exchange assessment claim snapshot",
      },
      body: JSON.stringify({ expectedGeneration }),
      onError: problemDetail,
    },
  );
  verifyReceipt(result?.run_id === runId && result.run_generation === expectedGeneration
    && typeof result.projection_digest === "string" && /^[0-9a-f]{64}$/.test(result.projection_digest));
  return result;
}
export async function adminExchangeAudit(
  runId: number,
  request?: MailRequest,
): Promise<RunAudit> {
  verifyReceipt(validId(runId));
  const result = await mailJson<RunAudit>(`/admin/exchange-replacement/runs/${runId}/audit`, request, 200,
    { onError: problemDetail },
  );
  for (const rows of [result?.claims, result?.attestations, result?.evidence, result?.publications]) {
    verifyReceipt(Array.isArray(rows) && rows.every(row => row?.run_id === runId));
  }
  return result;
}
export async function adminExchangePublish(
  runId: number,
  projectionDigest: string,
  request?: MailRequest,
): Promise<Record<string, unknown>> {
  verifyReceipt(validId(runId));
  const result = await mailJson<Record<string, unknown>>(`/admin/exchange-replacement/runs/${runId}/publications`, request, [200, 201],
    {
      method: "POST",
      headers: {
        "X-Audit-Reason": "Publish evidence-derived Exchange comparison",
      },
      body: JSON.stringify({ projectionDigest }),
      onError: problemDetail,
    },
  );
  verifyReceipt(result?.run_id === runId && result.projection_digest === projectionDigest);
  return result;
}
export * from './agentAccess';

export async function adminExchangeDelete(
  projectId: number,
  input: {
    scope: "artifact" | "run" | "project";
    runId?: number;
    artifactId?: number;
    reason: string;
  },
  request?: MailRequest,
): Promise<Record<string, unknown>> {
  verifyReceipt(validId(projectId) && (input.scope === "project" ? input.runId === undefined : validId(input.runId))
    && (input.scope === "artifact" ? validId(input.artifactId) : input.artifactId === undefined));
  const result = await mailJson<Record<string, unknown>>(`/admin/exchange-replacement/projects/${projectId}/deletions`, request, 202,
    {
      method: "POST",
      headers: { "X-Audit-Reason": "Request Exchange assessment deletion" },
      body: JSON.stringify(input),
      onError: problemDetail,
    },
  );
  verifyReceipt(result?.project_id === projectId && result.scope === input.scope
    && result.run_id === (input.runId ?? null) && result.artifact_id === (input.artifactId ?? null));
  return result;
}
