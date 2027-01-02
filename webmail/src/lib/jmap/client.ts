// JMAP HTTP client (RFC 8620)
import { SvelteSet } from "svelte/reactivity";
import { protectRead } from "$lib/mail/protectedMail";
import { mailLoginGeneration, mailLoginSignal } from "$lib/offline/mailLogin";
import { httpRequest, typedFetch } from "$lib/http";
import { attachDeviceProofHeaders } from "$lib/native/deviceProof";
import { hasCapability } from "$lib/native";
import { deviceBlock } from "$lib/stores/deviceBlock";
import { validateAvailabilityQuery, checkedAvailability, isPositiveBigIntId } from "./calendarAvailability";
import type {
  Reminder,
  JmapSession,
  JmapMethodCall,
  JmapResponse,
  JmapMethodResponse,
  Mailbox,
  Email,
  EmailBundle,
  EmailNudge,
  EmailSubmission,
  Calendar,
  CalendarEvent,
  AvailabilityQuery,
  AvailabilityResult,
  AddressBook,
  ContactCard,
  DirectoryAddress,
  ContactGroup,
  ContactGroupMember,
  ExpandedRecipient,
  Task,
  TaskActivity,
  TaskList,
  AssignedTask,
  Identity,
} from "$lib/types/jmap";

const API_URL = "/jmap";

/**
 * Throw if the gateway returned a method-level error envelope (name "error",
 * carrying `type`/`description` per mapReducerErr). Mirrors quicksteps.assertOk
 * and stores/directory's name-check so mutation helpers surface reducer failures
 * (RLS/quota/invalid-state) instead of casting the error body to a success shape.
 * Checks ONLY the method-level envelope — per-record notCreated is left for the
 * caller (compose reads notCreated.addresses).
 */
/**
 * Method-level JMAP error envelope (b1r2-011 r3). The thrown Error carries the
 * STRUCTURED `type` (and optional `description`) from the gateway's error
 * response instead of flattening them into one prose string. The message text
 * is unchanged (`description || type`), so every catch block reading `.message`
 * keeps working byte-for-byte; consumers that need the closed-vocabulary type
 * (offline replay classification) read `.jmapType` directly.
 */
export class JmapMethodError extends Error {
  /** Structured JMAP error type, e.g. 'notFound' | 'forbidden' | 'serverFail'. */
  readonly jmapType: string;
  /** Server description, when the envelope supplied one. */
  readonly jmapDescription: string | undefined;
  constructor(type: string, description?: string) {
    super(description || type);
    this.name = "JmapMethodError";
    this.jmapType = type;
    this.jmapDescription = description;
  }
}

/**
 * Typed guard for a method-level JMAP error, optionally of one exact
 * closed-vocabulary `type` (e.g. `isJmapMethodError(e, 'cannotCalculateChanges')`).
 * Use this instead of casting an unknown catch value to read `.jmapType`.
 */
export function isJmapMethodError(err: unknown, type?: string): err is JmapMethodError {
  return err instanceof JmapMethodError && (type === undefined || err.jmapType === type);
}

function assertOk(resp: JmapMethodResponse): JmapMethodResponse {
  if (resp && typeof resp.type === "string") {
    throw new JmapMethodError(resp.type, resp.description);
  }
  return resp;
}

function strictMethodResponse(
  data: JmapResponse,
  method: string,
  scope: string | { ownerEmail: string; viewerId?: number },
  callId: string,
): Record<string, unknown> {
  const responses: unknown = data.methodResponses;
  if (!Array.isArray(responses) || responses.length !== 1) {
    throw new Error("JMAP error: unexpected method response count");
  }
  const tuple: unknown = responses[0];
  if (!Array.isArray(tuple) || tuple.length !== 3) {
    throw new Error("JMAP error: malformed method response");
  }
  const name = tuple[0];
  const body = tuple[1];
  const id = tuple[2];
  if (typeof name !== "string" || typeof id !== "string") {
    throw new Error("JMAP error: malformed method response");
  }
  if (id !== callId) {
    throw new Error("JMAP error: mismatched call id");
  }
  if (name !== method && name !== "error") {
    throw new Error("JMAP error: unexpected method response");
  }
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    throw new Error("JMAP error: malformed method response");
  }
  const record = body as Record<string, unknown>;
  if (name === "error" || "type" in record) {
    if (typeof record.type !== "string" || !record.type.trim() ||
        (record.description !== undefined && typeof record.description !== "string") ||
        (typeof scope === "string" && record.accountId !== undefined && record.accountId !== scope)) {
      throw new Error("JMAP error: malformed error response");
    }
    assertOk({ type: record.type, description: record.description });
  }
  if (typeof scope !== "string") {
    if (!isPositiveBigIntId(record.accountId) || record.ownerEmail !== scope.ownerEmail ||
        (scope.viewerId !== undefined && record.accountId !== String(scope.viewerId))) {
      throw new Error("JMAP error: mismatched shared calendar");
    }
  } else if (record.accountId !== scope) {
    throw new Error("JMAP error: mismatched account");
  }
  return record;
}
let session: JmapSession | null = null;
let accountId: string | null = null;
let accountIdCacheTime = 0;
let authGeneration = 0;
const ACCOUNT_ID_TTL_MS = 60_000; // 1 minute

class JmapAuthGenerationError extends Error {
  constructor() {
    super("JMAP auth context changed during session discovery");
    this.name = "JmapAuthGenerationError";
  }
}

/**
 * Clear every user-scoped JMAP discovery value synchronously. Auth teardown
 * calls this before another identity can start discovery; the generation also
 * fences completions which were already in flight for the prior identity.
 */
export function resetJmapAuthContext(): void {
  authGeneration++;
  session = null;
  accountId = null;
  accountIdCacheTime = 0;
}

// A slow logout or foreground login also retires discovery before /auth/me resolves.
mailLoginGeneration.subscribe(resetJmapAuthContext);

// ── Capability table (c4) ─────────────────────────────────────────────────
// One table, keyed by method-type prefix, mirroring the server's JMAP method
// registry (`server/crates/domains/jmap/src/http/family/`). The vitest
// in client.test.ts reads the server's method metadata
// (`server/bins/setjoind/data/jmap_methods.tsv`) and pins every method row against
// this table, so the two sides cannot drift silently.
const CORE = "urn:ietf:params:jmap:core";
const MAIL = "urn:ietf:params:jmap:mail";
const SUBMISSION = "urn:ietf:params:jmap:submission";
const VENDOR = "urn:setjoin:params:jmap:mail";

const CAP_BY_PREFIX: Record<string, string> = {
  Core: CORE,
  Mailbox: MAIL,
  Email: MAIL,
  Thread: MAIL,
  SearchSnippet: MAIL,
  MailWork: MAIL,
  MailWorkCollaborators: MAIL,
  MailWorkMetrics: MAIL,
  MailWorkNotificationPreferences: MAIL,
  MailWorkPolicy: MAIL,
  MailComment: MAIL,
  MailDraft: MAIL,
  // Identity/* is a submission-capability type (RFC 8621 §6).
  EmailSubmission: SUBMISSION,
  Identity: SUBMISSION,
  Calendar: "urn:ietf:params:jmap:calendars",
  CalendarEvent: "urn:ietf:params:jmap:calendars",
  AddressBook: "urn:ietf:params:jmap:contacts",
  ContactCard: "urn:ietf:params:jmap:contacts",
  ContactGroup: "urn:ietf:params:jmap:contacts",
  Task: "urn:ietf:params:jmap:tasks",
  // TaskComment/* — QoL #17 activity-feed extension over the tasks capability.
  TaskComment: "urn:ietf:params:jmap:tasks",
  // TaskList/* + TaskAssigned/* — shared/team task lists (Phase 1, V112).
  TaskList: "urn:ietf:params:jmap:tasks",
  TaskListMember: "urn:ietf:params:jmap:tasks",
  TaskAssigned: "urn:ietf:params:jmap:tasks",
  Reminder: "urn:setjoin:params:jmap:reminders",
  Blob: "urn:ietf:params:jmap:blob",
  // setjoin vendor surfaces (Quick Steps, saved searches, compose templates).
  QuickStep: VENDOR,
  SavedSearch: VENDOR,
  EmailTemplate: VENDOR,
};

/**
 * Derive the `using` array for a batch of method calls: core plus each
 * method's required capability, in table order. EmailSubmission/* also keeps
 * mail declared for its onSuccessUpdateEmail references.
 */
export function usingFor(methods: string[]): string[] {
  const caps = new Set([CORE]);
  for (const m of methods) {
    const cap = CAP_BY_PREFIX[m.split("/")[0]];
    if (cap) caps.add(cap);
    if (cap === SUBMISSION) caps.add(MAIL);
  }
  return [...caps];
}

function requireCurrent(current?: () => boolean, method?: JmapMethodCall[0]): void {
  if (!current || current()) return;
  if (method === "Email/set" || method === "EmailSubmission/set") {
    // A stale write may already have committed. Keep the caller's existing
    // unconfirmed-result path and never turn it into a method rejection.
    throw new Error("Unconfirmed mail response");
  }
  throw new DOMException("Operation expired", "AbortError");
}

const scopedReads = new SvelteSet<string>([
  "Mailbox/get", "Mailbox/query", "Email/query", "Email/get", "Email/changes", "Email/bundles",
  "Email/nudges", "Email/deletedQuery", "EmailSubmission/query", "EmailSubmission/get", "Thread/get", "Identity/get",
  "SearchSnippet/get", "ContactCard/get", "ContactCard/query", "ContactCard/galSearch",
  "AddressBook/get", "Calendar/get", "CalendarEvent/get", "CalendarEvent/query",
  "Calendar/getShared", "CalendarEvent/getShared", "Calendar/shareGet", "Calendar/delegateList",
  "CalendarEvent/queryFreeSlots", "CalendarEvent/queryAvailability", "ContactCard/findDuplicates",
  "ContactCard/directorySearch", "ContactGroup/get", "ContactGroup/query", "ContactGroup/expand", "SavedSearch/list",
  "QuickStep/get", "EmailTemplate/list", "Reminder/get", "CalendarEvent/resourceList",
  "MailWork/get", "MailComment/get", "MailWorkCollaborators/get", "MailWorkPolicy/get",
  "MailWorkNotificationPreferences/get", "MailWorkMetrics/get",
]);

export async function jmapCall(
  methodCalls: JmapMethodCall[],
  capabilities?: string[],
  signal?: AbortSignal,
  stillCurrent?: () => boolean,
): Promise<JmapResponse> {
  const method = methodCalls.length === 1 ? methodCalls[0][0] : undefined;

  // A late read must not trigger error handling (including 401 recovery)
  // in the next login. Leave the uncertain-result contract for writes intact.
  const login = mailLoginSignal();
  if (methodCalls.length && methodCalls.every(([name]) => scopedReads.has(name))) {
    signal = signal ? AbortSignal.any([signal, login]) : login;
  }
  // Writes can also outlive their login while awaiting device proof.
  const current = stillCurrent;
  stillCurrent = () => !login.aborted && (current?.() ?? true);
  const checkCurrent = () => requireCurrent(stillCurrent, method);
  checkCurrent();
  const using = capabilities || usingFor(methodCalls.map((c) => c[0]));
  const headers = new Headers({ "Content-Type": "application/json" });
  // ponytail: guard before await to skip the microtask when capability is absent —
  // an unconditional `await asyncFn()` yields even on early return, which races
  // with test-controlled mock-fetch resolvers.
  if (hasCapability("deviceProof")) {
    await attachDeviceProofHeaders(headers);
    checkCurrent();
  }
  const res = await httpRequest(API_URL, {
    method: "POST",
    stillCurrent,
    signal,
    loginRedirect: "/?reason=session_expired",
    headers,
    body: JSON.stringify({ using, methodCalls }),
    // ponytail: detect BZ095 (device lockdown) before surfacing a generic 403 —
    // set the deviceBlock store so +layout.svelte navigates to /blocked, keeping
    // the user in the SPA rather than showing a broken inbox.
    onError: async (r) => {
      checkCurrent();
      if (r.status === 403) {
        let blocked = false;
        try {
          blocked = (await r.clone().json())?.code === "BZ095";
        } catch {
          // A non-JSON denial keeps the generic JMAP error.
        }
        checkCurrent();
        if (blocked) {
          const ref = r.headers.get("X-CA-Correlation-Id") ?? undefined;
          deviceBlock.set({ blocked: true, ref });
          throw new Error("device_blocked");
        }
      }
      return "JMAP error: " + r.status;
    },
  });
  checkCurrent();
  const body = await res.json();
  checkCurrent();
  return parseJmapResponse(body);
}

/**
 * Boundary validation for the one response seam every read helper flows
 * through (replaces the historical blind `as JmapResponse`): the body must be
 * an object carrying a methodResponses array of [name, args, callId] triples.
 * A structurally invalid body — a gateway regression, a proxy error page —
 * fails closed here instead of surfacing as `undefined` field access or a
 * positional [0] hit on garbage downstream.
 */
function parseJmapResponse(body: unknown): JmapResponse {
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    throw new Error("JMAP error: malformed response");
  }
  const responses = (body as Record<string, unknown>).methodResponses;
  if (
    !Array.isArray(responses) ||
    !responses.every(
      (m) =>
        Array.isArray(m) &&
        m.length === 3 &&
        typeof m[0] === "string" &&
        typeof m[1] === "object" &&
        m[1] !== null &&
        typeof m[2] === "string",
    )
  ) {
    throw new Error("JMAP error: malformed response");
  }
  return body as JmapResponse;
}

export async function loadSession(
  options?: {
    fresh?: boolean;
    stillCurrent?: () => boolean;
    signal?: AbortSignal;
  },
): Promise<JmapSession> {
  const generation = authGeneration;
  const login = mailLoginSignal();
  const signal = options?.signal ? AbortSignal.any([login, options.signal]) : login;
  let loaded: JmapSession;
  try {
    const res = await httpRequest("/.well-known/jmap", {
      cache: "no-store",
      signal,
      stillCurrent: options?.stillCurrent,
      loginRedirect: null,
      unauthorizedMessage: "Session load failed",
      onError: () => "Session load failed",
    });
    loaded = (await res.json()) as JmapSession;
  } catch (e) {
    if (generation !== authGeneration) {
      throw new JmapAuthGenerationError();
    }
    // A REFRESH failure must not fail an action that only needs the
    // already-loaded session — e.g. the service worker's first-install
    // clients.claim() aborts in-flight fetches (net::ERR_ABORTED), which
    // made the mutation racing it fail with a spurious "Network error".
    signal.throwIfAborted();
    if (!options?.fresh && session) return session;
    throw e;
  }
  if (generation !== authGeneration) {
    throw new JmapAuthGenerationError();
  }
  // Replay validates this exact discovery response against its captured
  // principal. Never let an unverified response replace the shared cache.
  signal.throwIfAborted();
  if (options?.fresh) return loaded;
  session = loaded;
  // BUG FIX (found building #13): `Object.keys(session.accounts)[0]` looked
  // like "the caller's own account" back when accounts had exactly one entry,
  // but JS objects iterate integer-like string keys in ASCENDING NUMERIC order
  // regardless of insertion order — so once #13 added delegated mailboxes as
  // additional accounts, a delegated mailbox with a SMALLER id than the
  // caller's own primary mailbox silently became "accountId" everywhere
  // (every JMAP call would act on the wrong account). primaryAccounts.mail is
  // the one field the server always sets to the caller's OWN primary (see
  // handler.go Session(): "delegated accounts are additional, never primary").
  const ids = Object.keys(session.accounts ?? {});
  accountId = session.primaryAccounts?.[MAIL] ??
    (ids.length === 1 && session.accounts[ids[0]].isPersonal !== false ? ids[0] : null);
  accountIdCacheTime = Date.now();
  return session;
}

export async function getAccountId(): Promise<string | null> {
  if (
    accountId !== null &&
    Date.now() - accountIdCacheTime < ACCOUNT_ID_TTL_MS
  ) {
    return accountId;
  }
  const generation = authGeneration;
  try {
    await loadSession();
  } catch (error) {
    // Same-generation refresh failures retain the established stale-cache
    // fallback. A prior user's in-flight discovery must never borrow the next
    // user's cache after teardown, so generation errors are non-swallowable.
    if (
      error instanceof JmapAuthGenerationError ||
      generation !== authGeneration
    ) {
      throw error;
    }
  }
  if (generation !== authGeneration) throw new JmapAuthGenerationError();
  return accountId;
}

// ── #13 shared-mailbox use-surface: delegated-account enumeration ──────────
// The JMAP session already carries every MAIL-delegated mailbox as an
// additional account (handler.go Session()) — this is the ONE identity
// enumeration the sidebar's SHARED MAILBOXES section and the compose From
// Select consume, no second roundtrip.

export interface DelegatedAccount {
  id: string;
  name: string;
  isReadOnly: boolean;
  /** Raw mailbox_delegates.permission values (read|send_as|send_on_behalf|full_access). */
  grants: string[];
  /** Only an explicit send_as grant makes these aliases available. */
  sendAsAliases: string[];
}

/** Every account in the session other than the caller's own (primaryAccounts.mail). */
export async function getDelegatedAccounts(discovery?: JmapSession): Promise<DelegatedAccount[]> {
  const s = discovery ?? await loadSession();
  const ownId = s.primaryAccounts?.["urn:ietf:params:jmap:mail"];
  const out: DelegatedAccount[] = [];
  for (const [id, acct] of Object.entries(s.accounts)) {
    if (id === ownId || acct.isPersonal === true) continue;
    const vendor = (acct.accountCapabilities?.[
      "urn:setjoin:params:jmap:mail"
    ] ?? {}) as {
      delegateGrants?: string[];
      sendAsAliases?: string[];
    };
    const grants = Array.isArray(vendor.delegateGrants) ? vendor.delegateGrants : [];
    out.push({
      id,
      name: acct.name,
      isReadOnly: acct.isReadOnly ?? true,
      grants,
      sendAsAliases: grants.includes("send_as") && Array.isArray(vendor.sendAsAliases) ? vendor.sendAsAliases : [],
    });
  }
  return out;
}

// #13 shared-mailbox use-surface — the MAIL-family accountId override.
// `accountId` (above) is a module singleton (the caller's own primary mailbox);
// the shared-mailbox workspace (/inbox?mbx=<id>) needs a PER-CALL override for
// MAIL calls only (Tasks/Contacts/Calendar stay personal — they never take
// one). Read helpers separate that selection from their method-envelope policy
// through MailReadOptions. Their legacy string override remains only to preserve
// the existing shared-workspace behavior while callers migrate incrementally.
function mailAccount(acct?: string | null): string | null {
  return acct ?? accountId;
}

export type MailReadErrorPolicy = "return-empty" | "throw";

export interface MailReadOptions {
  accountId?: string | null;
  errorPolicy?: MailReadErrorPolicy;
  /** Guarded page reads require the caller's explicit verified mailbox. */
  stillCurrent?: () => boolean;
}

type MailReadContext = MailReadOptions | string | null | undefined;

/**
 * Resolve account selection separately from response policy. The string/null
 * branch is a compatibility shim for existing shared-mailbox callers and keeps
 * their wire/error behavior byte-for-byte: a non-empty string historically
 * enabled assertOk, while empty/null did not. New call sites use explicit
 * options and can select either policy independently of account identity.
 */
function mailReadContext(value: MailReadContext): {
  accountId: string | null;
  errorPolicy: MailReadErrorPolicy;
} {
  if (typeof value === "string" || value === null) {
    return {
      accountId: mailAccount(value),
      errorPolicy: value ? "throw" : "return-empty",
    };
  }
  return {
    accountId: mailAccount(value?.accountId),
    errorPolicy: value?.errorPolicy ?? "return-empty",
  };
}

function applyMailReadErrorPolicy(
  response: JmapMethodResponse,
  policy: MailReadErrorPolicy,
): JmapMethodResponse {
  return policy === "throw" ? assertOk(response) : response;
}

export async function mailboxGet(
  ids?: string[],
  options?: MailReadOptions | string | null,
  signal?: AbortSignal,
): Promise<Mailbox[]> {
  const context = mailPageContext(options, signal);
  // V025 scopes a delegated get to its target, but a personal get also
  // includes delegated tags. Only Mailbox/query filters by tags.mailbox_id.
  const target = context.accountId;
  const delegated = target && target !== accountId && session?.accounts?.[target]?.isPersonal === false;
  const query = (position: number): JmapMethodCall =>
    ["Mailbox/query", { accountId: target, position, limit: 256 }, "scope"];
  const calls: JmapMethodCall[] = [["Mailbox/get", { accountId: target, ids }, "0"]];
  if (!delegated) calls.push(query(0));
  // Keep the original login fence across any additional query pages.
  const login = mailLoginSignal();
  const current = () => !login.aborted && (context.stillCurrent?.() ?? true);
  const { methodResponses } = await jmapCall(calls, undefined, signal, current);
  const [get, firstPage] = methodResponses;
  if (!get) throw new Error("Unconfirmed mailbox response");
  const resp = applyMailReadErrorPolicy(get[1], context.errorPolicy);
  if (resp.accountId !== undefined && resp.accountId !== target) {
    throw new Error("Unconfirmed mailbox response");
  }
  if (!context.stillCurrent && (resp.list === undefined || resp.list.length === 0)) return [];
  if (!target || get[0] !== "Mailbox/get" || get[2] !== "0" || resp.accountId !== target ||
      resp.type || !Array.isArray(resp.list) || methodResponses.length !== calls.length) {
    throw new Error("Unconfirmed mailbox response");
  }
  const owned = new Set<string>();
  if (!delegated) {
    let entry = firstPage;
    const total = firstPage[1].total;
    for (;;) {
      const [method, payload, tag] = entry;
      const page = applyMailReadErrorPolicy(payload, context.errorPolicy);
      if (page.type) return [];
      if (method !== "Mailbox/query" || tag !== "scope" || page.accountId !== target ||
          page.position !== owned.size || !Array.isArray(page.ids) || page.ids.length > 256 ||
          typeof total !== "number" || !Number.isSafeInteger(total) || total < 0 ||
          page.total !== total || page.state !== resp.state) {
        throw new Error("Unconfirmed mailbox scope");
      }
      for (const id of page.ids) {
        if (typeof id !== "string" || !id || owned.has(id)) throw new Error("Invalid mailbox ID");
        owned.add(id);
      }
      if (owned.size === total) break;
      if (!page.ids.length || owned.size > total) throw new Error("Invalid mailbox page");
      const next = await jmapCall([query(owned.size)], undefined, signal, current);
      if (next.methodResponses.length !== 1) throw new Error("Unconfirmed mailbox scope");
      [entry] = next.methodResponses;
    }
  }
  return (resp.list as Mailbox[])
    .filter(row => (row.accountId === undefined || row.accountId === target) && (delegated || owned.has(row.id)))
    .map(row => ({ ...row, accountId: target }));
}

/**
 * The account's current Mailbox state string (RFC 8620 §5.1 `state`), read with
 * an id-only projection. The gateway treats `ids: []` as get-all, so the record
 * payload is kept to ids; callers use only the state (InboxStore push/reconnect
 * anchoring, #225).
 */
export async function mailboxState(
  options?: MailReadOptions | string | null,
  signal?: AbortSignal,
): Promise<string> {
  const context = mailPageContext(options, signal);
  const data = await jmapCall(
    [["Mailbox/get", { accountId: context.accountId, properties: ["id"] }, "0"]],
    undefined,
    signal,
    context.stillCurrent,
  );
  const resp = mailPageResponse(data, "Mailbox/get", context);
  return String((resp as unknown as Record<string, unknown>).state ?? "");
}

function mailPageContext(options: MailReadContext, signal?: AbortSignal) {
  const explicit = typeof options === "object" ? options : undefined;
  const current = explicit?.stillCurrent;
  if (current && !explicit?.accountId?.trim()) {
    throw new Error("Guarded mail read requires an explicit account");
  }
  const stillCurrent = current && (() => !signal?.aborted && current());
  return { ...mailReadContext(options), stillCurrent };
}

// A missing or unrelated response cannot stand in for an empty page. Method
// errors such as cannotCalculateChanges remain typed for the re-anchor path.
function mailPageResponse(
  data: JmapResponse,
  method:
    | "Mailbox/get"
    | "Email/query"
    | "Email/changes"
    | "Email/get"
    | "SearchSnippet/get"
    | "Thread/get"
    | "Email/deletedQuery"
    | "Email/recover"
    | "Email/purge",
  context: ReturnType<typeof mailPageContext>,
): JmapMethodResponse {
  const [entry] = data.methodResponses;
  if (!context.stillCurrent) {
    const response = applyMailReadErrorPolicy(entry[1], context.errorPolicy);
    if (response.accountId !== undefined && response.accountId !== context.accountId) throw new Error("Unconfirmed mail response");
    return response;
  }
  requireCurrent(context.stillCurrent);
  if (data.methodResponses.length !== 1 || !entry || entry[2] !== "0") {
    throw new Error("Unconfirmed mail response");
  }
  // Method-level errors use the protocol's "error" token outside the
  // request-method union, just like guarded writes.
  const name: string = entry[0];
  const response = entry[1];
  if (name === "error" && typeof response.type === "string" && response.type &&
      (response.accountId === undefined || response.accountId === context.accountId)) {
    throw new JmapMethodError(response.type, response.description);
  }
  if (name !== method || response.accountId !== context.accountId || response.type !== undefined) {
    throw new Error("Unconfirmed mail response");
  }
  return response;
}

// Each ID identifies one row. Hydration may reorder or omit vanished
// messages, but it must never introduce unrelated or duplicate rows.
function validateMailRows(rows: unknown, ids: string[], key: "id" | "emailId"): void {
  const pending = new Set(ids);
  if (!Array.isArray(rows) || !rows.every(row =>
    typeof row?.[key] === "string" && pending.delete(row[key])
  )) throw new Error("Unconfirmed mail response");
}

export async function emailQuery(
  filter: Record<string, unknown>,
  sort: unknown,
  limit = 20,
  position?: number,
  signal?: AbortSignal,
  options?: MailReadOptions | string | null,
): Promise<{ ids: string[]; total?: number; position?: number; queryState?: string }> {
  const context = mailPageContext(options, signal);
  const args: Record<string, unknown> = {
    accountId: context.accountId,
    filter,
    sort: sort || [{ property: "receivedAt", isAscending: false }],
    limit,
  };
  if (position !== undefined) args.position = position;
  const guardedAllMail = Boolean(context.stillCurrent) && filter.inAllMail === true;
  for (let attempt = 0; ; attempt++) {
    const data = await jmapCall([["Email/query", args, "0"]], undefined, signal, context.stillCurrent);
    const resp = mailPageResponse(data, "Email/query", context);
    if (!guardedAllMail) {
      const page = resp as JmapMethodResponse & { queryState?: unknown; state?: unknown };
      const state = page.queryState ?? page.state;
      return {
        ids: resp.ids ?? [], total: resp.total, position: resp.position,
        ...(typeof state === "string" && { queryState: state }),
      };
    }
    const { ids, total } = resp;
    const offset = position ?? 0;
    const shapeOk = Array.isArray(ids) &&
      ids.every(id => typeof id === "string" && id.trim().length > 0) &&
      new Set(ids).size === ids.length && ids.length <= limit &&
      Number.isSafeInteger(offset) && offset >= 0 && resp.position === offset &&
      typeof total === "number" && Number.isSafeInteger(total) && total >= 0;
    if (!shapeOk) throw new Error("Unconfirmed mail response");
    const pageAgrees = ids.length === 0 ? total <= offset : offset + ids.length <= total;
    if (!pageAgrees) {
      // The reducer counts and pages in two READ COMMITTED statements, so a
      // commit between them can make the arithmetic disagree even though both
      // replies are real. Re-read once before declaring the response unconfirmed.
      if (attempt === 0) continue;
      throw new Error("Unconfirmed mail response");
    }
    const page = resp as JmapMethodResponse & { queryState?: unknown; state?: unknown };
    const state = page.queryState ?? page.state;
    return { ids, total, position: offset, ...(typeof state === "string" && { queryState: state }) };
  }
}

// Bounded Email/changes page for the E4-I offline coordinator's delta step
// (lib/offline/steps.ts DeltaChangesClient). Same account/error-policy
// conventions as emailQuery; the caller bounds maxChanges (the coordinator
// enforces the 64-record page limit) and passes its AbortSignal through.
export async function emailChanges(
  sinceState: string,
  maxChanges: number,
  signal?: AbortSignal,
  options?: MailReadOptions | string | null,
): Promise<{
  newState: string;
  hasMoreChanges: boolean;
  created: string[];
  updated: string[];
  destroyed: string[];
}> {
  const context = mailPageContext(options, signal);
  const args = { accountId: context.accountId, sinceState, maxChanges };
  const data = await jmapCall([["Email/changes", args, "0"]], undefined, signal, context.stillCurrent);
  const resp = mailPageResponse(data, "Email/changes", context);
  const raw = resp as unknown as Record<string, unknown>;
  // A guarded delta may advance the offline cursor. Never interpret a
  // missing bucket as no changes or a malformed continuation as the end.
  if (context.stillCurrent) {
    const seen = new SvelteSet<string>();
    if (typeof raw.newState !== "string" || !raw.newState ||
        typeof raw.hasMoreChanges !== "boolean" ||
        (raw.oldState !== undefined && raw.oldState !== sinceState) ||
        (raw.hasMoreChanges && raw.newState === sinceState)) {
      throw new Error("Unconfirmed mail response");
    }
    for (const ids of [raw.created, raw.updated, raw.destroyed]) {
      if (!Array.isArray(ids) || seen.size + ids.length > maxChanges) throw new Error("Unconfirmed mail response");
      for (const id of ids) {
        if (typeof id !== "string" || !id.trim() || seen.has(id)) throw new Error("Unconfirmed mail response");
        seen.add(id);
      }
    }
  }
  return {
    newState: String(raw.newState ?? ""),
    hasMoreChanges: raw.hasMoreChanges === true,
    created: (raw.created as string[] | undefined) ?? [],
    updated: (raw.updated as string[] | undefined) ?? [],
    destroyed: (raw.destroyed as string[] | undefined) ?? [],
  };
}

// Full single-message read projection — body + recipients + every compose option.
// The reading-pane open and the draft/reply loads MUST pass this; the list keeps the
// narrow default below for bandwidth. (The reducer honours `properties`, so the
// default's omission of bodyHTML/bodyText silently truncated every read to `preview`.)
export const FULL_EMAIL_PROPS = [
  "id",
  "blobId",
  "threadId",
  "mailboxIds",
  "from",
  "sender",
  "to",
  "cc",
  "bcc",
  "replyTo",
  "subject",
  "receivedAt",
  "sentAt",
  "hasAttachment",
  "preview",
  "keywords",
  "flagDueAt",
  "flagReminderAt",
  "cryptoType",
  "smimeStatus",
  "smimeSignerCn",
  "smimeSignerEmail",
  "bodyText",
  "bodyHTML",
  "inlineImages",
  "attachments",
  "priority",
  "sensitivity",
  "voteOptions",
  "scheduledAt",
  "readReceiptRequested",
];

/** Email/get result WITH the response `state` string (RFC 8620 §5.1). */
export interface EmailGetResult {
  list: Email[];
  /**
   * The server's current Email state exactly as the gateway returned it.
   * Callers that anchor a delta cursor on it (offline steps.ts re-anchor)
   * must commit THIS string — a fabricated state commits a delta walk the
   * gateway can never calculate changes from.
   */
  state: string;
}

/**
 * Email/get carrying the response `state` (ids=[] reads state without
 * records). The list-only {@link emailGet} stays the convenience form for
 * every caller that does not consume the state string.
 */
export async function emailGetWithState(
  ids: string[],
  properties?: string[],
  signal?: AbortSignal,
  options?: MailReadOptions | string | null,
): Promise<EmailGetResult> {
  const login = mailLoginSignal();
  // Include protection metadata on partial reads too (including native prefetch).
  if (properties && !properties.includes("cryptoType") &&
      properties.some(key => [
        "subject", "preview", "bodyText", "bodyHTML", "hasAttachment", "attachments", "inlineImages", "smimeStatus",
      ].includes(key))) {
    properties = [...properties, "cryptoType"];
  }
  const context = mailPageContext(options, signal);
  const data = await jmapCall(
    [
      [
        "Email/get",
        {
          accountId: context.accountId,
          ids,
          properties: properties || [
            "id",
            "threadId",
            "mailboxIds",
            "from",
            "to",
            "subject",
            "receivedAt",
            "hasAttachment",
            "cryptoType",
            "preview",
            "keywords",
            "flagDueAt",
            "flagReminderAt",
          ],
        },
        "0",
      ],
    ],
    undefined,
    signal,
    context.stillCurrent,
  );
  const resp = mailPageResponse(data, "Email/get", context);
  if (context.stillCurrent) validateMailRows(resp.list, ids, "id");
  // `state` is a plain RFC 8620 Email/get response field; the shared response
  // type does not carry it yet (unvalidated wire cast, same as emailChanges).
  const raw = resp as unknown as Record<string, unknown>;
  // Hosted decryption needs the ciphertext blob even when the caller requests text.
  const full = properties?.includes("bodyText") && properties.includes("blobId") && !login.aborted &&
    resp.accountId === context.accountId && data.methodResponses.length === 1 &&
    data.methodResponses[0][0] === "Email/get" && data.methodResponses[0][2] === "0" && !resp.type;
  const requested = new Set(ids);
  return {
    list: ((resp.list as Email[]) ?? []).map(mail =>
      protectRead(mail, full && requested.has(mail.id) ? context.accountId : null, signal)),
    state: String(raw.state ?? ""),
  };
}

export async function emailGet(
  ids: string[],
  properties?: string[],
  signal?: AbortSignal,
  options?: MailReadOptions | string | null,
): Promise<Email[]> {
  return (await emailGetWithState(ids, properties, signal, options)).list;
}

/** One BM25 highlight match — subject/preview are server HTML with <mark> tags. */
export interface SearchSnippet {
  emailId: string;
  subject: string;
  preview: string;
}

// SearchSnippet/get — per-match highlighted subject/preview for a text query.
// Same capability set as emailQuery/emailGet (default core+mail); the gateway
// requires a text/subject/body filter or the reducer raises invalidArguments.
export async function searchSnippetGet(
  filter: Record<string, unknown>,
  ids: string[],
  options?: MailReadOptions | string | null,
  signal?: AbortSignal,
): Promise<SearchSnippet[]> {
  const context = mailPageContext(options, signal);
  const data = await jmapCall([
    [
      "SearchSnippet/get",
      { accountId: context.accountId, filter, emailIds: ids },
      "0",
    ],
  ], undefined, signal, context.stillCurrent);
  const resp = mailPageResponse(data, "SearchSnippet/get", context);
  if (context.stillCurrent) {
    validateMailRows(resp.list, ids, "emailId");
    if (!(resp.list as SearchSnippet[]).every(row =>
      typeof row.subject === "string" && typeof row.preview === "string"
    )) throw new Error("Unconfirmed mail response");
  }
  return (resp.list as SearchSnippet[]) ?? [];
}

// Replays and guarded compose operations must correlate their receipt before
// the caller can turn it into an acknowledgment or an irreversible cleanup.
function writeResponse(
  data: JmapResponse, expected: string, account: string | null, stillCurrent?: () => boolean,
): JmapMethodResponse {
  const [entry] = data.methodResponses;
  if (stillCurrent) {
    const name: string | undefined = entry?.[0];
    const response = entry?.[1];
    if (
      !stillCurrent() || data.methodResponses.length !== 1 || !entry ||
      (name !== expected && name !== "error") || entry[2] !== "0" ||
      !response || Array.isArray(response) ||
      (response.accountId !== undefined && response.accountId !== account) ||
      (name === "error"
        ? typeof response.type !== "string" || !response.type.trim()
        : response.type !== undefined)
    ) throw new Error("Unconfirmed mail response");
  }
  return assertOk(entry[1]);
}

export async function emailSet(
  create: Record<string, Partial<Email>> | null,
  update: Record<string, Partial<Email>> | null,
  destroy: string[] | null,
  acct?: string | null,
  stillCurrent?: () => boolean,
): Promise<JmapMethodResponse> {
  const account = mailAccount(acct);
  const data = await jmapCall([
    [
      "Email/set",
      { accountId: account, create, update, destroy },
      "0",
    ],
  ], undefined, undefined, stillCurrent);
  return writeResponse(data, "Email/set", account, stillCurrent);
}

export async function identityGet(): Promise<Identity[]> {
  const data = await jmapCall([["Identity/get", { accountId }, "0"]]);
  return (
    ((data.methodResponses[0][1] as JmapMethodResponse).list as Identity[]) ??
    []
  );
}

function personalPimAccount(app: "calendar" | "contacts"): string {
  const account = accountId;
  const capability = CAP_BY_PREFIX[app === "calendar" ? "Calendar" : "ContactCard"];
  if (!validPimId(account) || !session?.accounts?.[account] ||
      session.accounts[account].isPersonal === false || session.isGuest ||
      session.effectiveCapabilities?.apps?.[app] === false ||
      (session.primaryAccounts?.[capability] !== undefined && session.primaryAccounts[capability] !== account)) {
    throw new Error("JMAP error: missing or changed personal account");
  }
  return account;
}

// Personal PIM methods echo the primary mailbox. Shared calendar methods
// instead echo the authenticated viewer's user ID.
async function pimRead(
  method: "Calendar/get" | "CalendarEvent/query" | "CalendarEvent/get" |
    "Calendar/getShared" | "CalendarEvent/getShared" |
    "AddressBook/get" | "ContactCard/query" | "ContactCard/get" | "ContactCard/galSearch",
  args: Record<string, unknown>,
  signal?: AbortSignal,
  expectedAccount?: string,
  viewerId?: number,
) {
  const generation = authGeneration;
  signal?.throwIfAborted();
  if (!accountId && !expectedAccount) await loadSession({ signal });
  const account = personalPimAccount(method.startsWith("Calendar") ? "calendar" : "contacts");
  const username = session?.username;
  const current = () => generation === authGeneration && account === accountId &&
    username === session?.username && !signal?.aborted;
  requireCurrent(current);
  if (expectedAccount !== undefined && account !== expectedAccount) {
    throw new Error("JMAP error: missing or changed personal account");
  }
  const data = await jmapCall([[method, { ...args, accountId: account }, "0"]], undefined, signal, current);
  signal?.throwIfAborted();
  requireCurrent(current);
  const scope = method.endsWith("/getShared") && typeof args.ownerEmail === "string"
    ? { ownerEmail: args.ownerEmail, viewerId } : account;
  return strictMethodResponse(data, method, scope, "0");
}

function validPimId(value: unknown): value is string {
  return typeof value === "string" && value !== "" && value === value.trim();
}

function pimIds(ids: unknown, limit: number): string[] {
  if (!Array.isArray(ids) || ids.length > limit ||
      !ids.every(validPimId) || new Set(ids).size !== ids.length) {
    throw new Error("JMAP error: invalid result IDs");
  }
  return ids;
}

function pimRows<T extends { id: string }>(
  body: Record<string, unknown>,
  requested?: string[],
  limit?: number,
): T[] {
  const { list, notFound } = body;
  if (!Array.isArray(list) || (limit !== undefined && list.length > limit) ||
      (notFound != null && (!Array.isArray(notFound) || notFound.length))) {
    throw new Error("JMAP error: incomplete result list");
  }
  const pending = requested && new Set(requested);
  const seen = new Set<string>();
  for (const row of list) {
    if (!row || typeof row !== "object" || Array.isArray(row) ||
        !validPimId(row.id) || seen.has(row.id) || (pending && !pending.delete(row.id))) {
      throw new Error("JMAP error: unexpected result row");
    }
    seen.add(row.id);
  }
  if (pending?.size) throw new Error("JMAP error: missing result row");
  return list;
}

// Calendar JMAP helpers

export async function calendarGet(ids?: string[], signal?: AbortSignal): Promise<Calendar[]> {
  const list = pimRows<Calendar>(await pimRead("Calendar/get", { ids }, signal), ids);
  if (list.some(row => typeof row.name !== "string" || row.ownerEmail != null)) {
    throw new Error("JMAP error: invalid personal calendar");
  }
  return list;
}

export async function calendarEventQuery(
  filter: Record<string, unknown>,
  limit = 500,
  signal?: AbortSignal,
): Promise<string[]> {
  const body = await pimRead("CalendarEvent/query", { filter, limit }, signal);
  return pimIds(body.ids, limit);
}

export async function calendarEventGet(
  ids: string[],
  signal?: AbortSignal,
): Promise<CalendarEvent[]> {
  const list = pimRows<CalendarEvent>(await pimRead("CalendarEvent/get", { ids }, signal), ids);
  if (list.some(row => !validPimId(row.calendarId) || typeof row.start !== "string" ||
      !Number.isFinite(Date.parse(row.start)))) throw new Error("JMAP error: invalid calendar event");
  return list;
}

export async function calendarEventSet(
  create: Record<string, Partial<CalendarEvent>> | null,
  update: Record<string, Partial<CalendarEvent>> | null,
  destroy: string[] | null,
): Promise<JmapMethodResponse> {
  const args: {
    accountId: string | null;
    create?: Record<string, Partial<CalendarEvent>>;
    update?: Record<string, Partial<CalendarEvent>>;
    destroy?: string[];
  } = { accountId };
  if (create) args.create = create;
  if (update) args.update = update;
  if (destroy) args.destroy = destroy;
  const data = await jmapCall([["CalendarEvent/set", args, "0"]]);
  return assertOk(data.methodResponses[0][1] as JmapMethodResponse);
}

export interface IcsImportResult {
  imported: number;
  skipped: number;
}

/**
 * CalendarEvent/import — import an uploaded .ics file into one owned calendar.
 * The gateway parses the iCal and routes each event through the ownership-checked
 * calendar_import_ics reducer (never a raw INSERT). strategy ∈ skip|overwrite|rename.
 */
export async function calendarEventImport(
  calendarId: string,
  ics: string,
  strategy: "skip" | "overwrite" | "rename",
): Promise<IcsImportResult> {
  const data = await jmapCall([
    ["CalendarEvent/import", { accountId, calendarId, ics, strategy }, "0"],
  ]);
  const res = assertOk(
    data.methodResponses[0][1] as JmapMethodResponse,
  ) as unknown as {
    imported?: number;
    skipped?: number;
  };
  return { imported: res.imported ?? 0, skipped: res.skipped ?? 0 };
}

export async function calendarEventRsvp(
  eventId: string,
  status: string,
): Promise<JmapMethodResponse> {
  const data = await jmapCall([
    ["CalendarEvent/rsvp", { accountId, eventId, status }, "0"],
  ]);
  return assertOk(data.methodResponses[0][1] as JmapMethodResponse);
}

// Outbound iTIP COUNTER: an invitee proposes new times to the organizer. The proposing
// attendee is the authenticated user server-side (never passed from the client). start/end
// are the PROPOSED times; the event itself is unchanged until the organizer accepts.
export async function calendarEventCounter(
  eventId: string,
  start: string,
  end: string,
): Promise<JmapMethodResponse> {
  const data = await jmapCall([
    ["CalendarEvent/counter", { accountId, eventId, start, end }, "0"],
  ]);
  return assertOk(data.methodResponses[0][1] as JmapMethodResponse);
}

export async function calendarEventQueryFreeSlots(params: {
  userIds: string[];
  start: string;
  end: string;
  durationMinutes?: number;
  slotIntervalMinutes?: number;
  workingStartTime?: string;
  workingEndTime?: string;
  maxSlots?: number;
}): Promise<JmapMethodResponse> {
  const data = await jmapCall([
    ["CalendarEvent/queryFreeSlots", { ...params, accountId }, "0"],
  ]);
  return data.methodResponses[0][1] as JmapMethodResponse;
}

export async function calendarEventQueryAvailability(
  accountId: string,
  query: AvailabilityQuery,
  signal?: AbortSignal,
  stillCurrent?: () => boolean,
): Promise<AvailabilityResult> {
  validateAvailabilityQuery(accountId, query);
  const data = await jmapCall(
    [["CalendarEvent/queryAvailability", { ...query, accountId }, "0"]],
    undefined,
    signal,
    stillCurrent,
  );
  const body = strictMethodResponse(
    data,
    "CalendarEvent/queryAvailability",
    accountId,
    "0",
  );
  return checkedAvailability(accountId, query, body);
}
// ── Calendar A3: sharing, shared reads, occurrence edit, delegate, rooms, send update ──

export async function calendarGetShared(
  ownerEmail: string,
  viewerId?: number,
): Promise<Calendar[]> {
  const body = await pimRead("Calendar/getShared", { ownerEmail }, undefined, undefined, viewerId);
  const list = pimRows<Calendar>(body);
  if (list.some(row => typeof row.name !== "string" ||
      (row.ownerEmail !== undefined && row.ownerEmail !== ownerEmail))) {
    throw new Error("JMAP error: unexpected shared calendar");
  }
  return list;
}

export async function calendarEventGetShared(
  ownerEmail: string,
  after?: string,
  before?: string,
  viewerId?: number,
): Promise<CalendarEvent[]> {
  const body = await pimRead("CalendarEvent/getShared", { ownerEmail, after, before }, undefined, undefined, viewerId);
  // The server expands recurrences. Distinct starts may share a master ID.
  if (!Array.isArray(body.list) || body.list.some(row => !validPimId(row?.id) ||
      !validPimId(row.calendarId) || typeof row.start !== "string" || !Number.isFinite(Date.parse(row.start)))) {
    throw new Error("JMAP error: invalid shared calendar events");
  }
  return body.list;
}

export async function calendarShareGet(
  calendarId: string,
): Promise<JmapMethodResponse> {
  const data = await jmapCall([
    ["Calendar/shareGet", { accountId, calendarId }, "0"],
  ]);
  return data.methodResponses[0][1] as JmapMethodResponse;
}

export async function calendarShareSet(
  calendarId: string,
  grants: { userEmail: string; level: string }[],
  revokes: { userEmail: string }[],
): Promise<JmapMethodResponse> {
  const data = await jmapCall([
    ["Calendar/shareSet", { accountId, calendarId, grants, revokes }, "0"],
  ]);
  return assertOk(data.methodResponses[0][1] as JmapMethodResponse);
}

export async function calendarDelegateList(): Promise<JmapMethodResponse> {
  const data = await jmapCall([["Calendar/delegateList", { accountId }, "0"]]);
  return data.methodResponses[0][1] as JmapMethodResponse;
}

export async function calendarEventSetOccurrence(
  masterId: string,
  recurrenceId: string,
  scope: "this" | "following" | "series",
  patch: Record<string, unknown>,
): Promise<JmapMethodResponse> {
  const data = await jmapCall([
    [
      "CalendarEvent/setOccurrence",
      { accountId, masterId, recurrenceId, scope, patch },
      "0",
    ],
  ]);
  return assertOk(data.methodResponses[0][1] as JmapMethodResponse);
}

export async function calendarEventResourceList(): Promise<JmapMethodResponse> {
  const data = await jmapCall([
    ["CalendarEvent/resourceList", { accountId }, "0"],
  ]);
  return data.methodResponses[0][1] as JmapMethodResponse;
}

export async function calendarEventSendUpdate(
  eventId: string,
): Promise<JmapMethodResponse> {
  const data = await jmapCall([
    ["CalendarEvent/sendUpdate", { accountId, eventId }, "0"],
  ]);
  return assertOk(data.methodResponses[0][1] as JmapMethodResponse);
}

export async function calendarEventRsvpOnBehalf(
  eventId: string,
  status: string,
  onBehalfOf: string,
): Promise<JmapMethodResponse> {
  const data = await jmapCall([
    ["CalendarEvent/rsvp", { accountId, eventId, status, onBehalfOf }, "0"],
  ]);
  return assertOk(data.methodResponses[0][1] as JmapMethodResponse);
}

// Contact JMAP helpers

export async function addressBookGet(ids?: string[]): Promise<AddressBook[]> {
  const list = pimRows<AddressBook>(await pimRead("AddressBook/get", { ids }), ids);
  if (list.some(row => typeof row.name !== "string")) throw new Error("JMAP error: invalid address book");
  return list;
}

export async function addressBookSet(
  create: Record<string, Partial<AddressBook>> | null,
  update: Record<string, Partial<AddressBook>> | null,
  destroy: string[] | null,
): Promise<JmapMethodResponse> {
  const args: {
    accountId: string | null;
    create?: Record<string, Partial<AddressBook>>;
    update?: Record<string, Partial<AddressBook>>;
    destroy?: string[];
  } = { accountId };
  if (create) args.create = create;
  if (update) args.update = update;
  if (destroy) args.destroy = destroy;
  const data = await jmapCall([["AddressBook/set", args, "0"]]);
  return assertOk(data.methodResponses[0][1] as JmapMethodResponse);
}

export async function contactQuery(
  filter: Record<string, unknown>,
  sort: unknown,
  position: number | undefined,
  limit: number | undefined,
  signal?: AbortSignal,
  expectedAccount?: string,
): Promise<{ ids: string[]; total?: number; position?: number; accountId?: string; state?: string }> {
  const body = await pimRead("ContactCard/query", { filter, sort, position, limit }, signal, expectedAccount);
  const ids = pimIds(body.ids, limit ?? 50);
  const { total, state, accountId } = body;
  if (!validPimId(accountId) || !validPimId(state) || typeof total !== "number" ||
      !Number.isSafeInteger(total) || total < 0 || total > 2_147_483_647 ||
      body.position !== (position ?? 0)) {
    throw new Error("JMAP error: invalid contact page");
  }
  return { ids, total, position: position ?? 0, accountId, state };
}

export async function contactGet(
  ids: string[],
  properties?: string[],
  signal?: AbortSignal,
  snapshot?: { accountId: string; state: string },
): Promise<ContactCard[]> {
  const body = await pimRead("ContactCard/get", { ids, properties }, signal, snapshot?.accountId);
  if (snapshot && body.state !== snapshot.state) throw new Error("JMAP error: contacts changed during retrieval");
  return pimRows<ContactCard>(body, ids);
}

export async function contactSet(
  create: Record<string, Partial<ContactCard>> | null,
  update: Record<string, Partial<ContactCard>> | null,
  destroy: string[] | null,
): Promise<JmapMethodResponse> {
  // A write belongs to the already discovered mailbox. Never rediscover a
  // target on behalf of an expired editor.
  const generation = authGeneration;
  const username = session?.username;
  const args: {
    accountId: string;
    create?: Record<string, Partial<ContactCard>>;
    update?: Record<string, Partial<ContactCard>>;
    destroy?: string[];
  } = { accountId: personalPimAccount("contacts") };
  if (create) args.create = create;
  if (update) args.update = update;
  if (destroy) args.destroy = destroy;
  const current = () => generation === authGeneration && username === session?.username && args.accountId === accountId;
  const data = await jmapCall([["ContactCard/set", args, "0"]], undefined, undefined, current);
  const receipt = contactResult(data, "ContactCard/set");
  if (!current() || receipt.accountId !== args.accountId) {
    throw new Error("Unconfirmed contact change");
  }
  return receipt;
}

export async function galSearch(
  text: string,
  limit = 50,
  signal?: AbortSignal,
): Promise<ContactCard[]> {
  const body = await pimRead("ContactCard/galSearch", { text, limit }, signal);
  const cards = pimRows<ContactCard>(body, undefined, limit);
  for (const card of cards) {
    if (card.addresses !== undefined) checkedDirectoryAddresses(card.addresses);
    if ((card.phone != null && typeof card.phone !== "string") ||
        (card.email != null && typeof card.email !== "string") ||
        (card.displayName != null && typeof card.displayName !== "string") ||
        (card.emails != null && (!Array.isArray(card.emails) ||
          card.emails.some(entry => typeof entry?.address !== "string"))) ||
        (card.phones != null && (!Array.isArray(card.phones) ||
          card.phones.some(entry => typeof entry?.number !== "string"))) ||
        (!card.email?.trim() && !card.addresses?.length && !card.emails?.length)) {
      throw new Error("JMAP error: malformed directory card");
    }
  }
  return cards;
}

const MAX_DIRECTORY_SEARCH_TEXT = 200;

function checkedDirectoryAddresses(value: unknown): DirectoryAddress[] {
  if (!Array.isArray(value)) {
    throw new Error("JMAP error: malformed directory addresses");
  }
  const seen = new Set<string>();
  return value.map((raw, position) => {
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
      throw new Error("JMAP error: malformed directory address");
    }
    const record = raw as Record<string, unknown>;
    const email = record.email;
    if (
      typeof email !== "string" ||
      email.length === 0 ||
      email.length > 254 ||
      email !== email.trim() ||
      email !== email.toLowerCase() ||
      /\s/.test(email) ||
      seen.has(email)
    ) {
      throw new Error("JMAP error: malformed directory address");
    }
    const type = record.type;
    if (type !== "primary" && type !== "alias" && type !== "upn") {
      throw new Error("JMAP error: malformed directory address");
    }
    const isPrimary = record.isPrimary;
    if (typeof isPrimary !== "boolean") {
      throw new Error("JMAP error: malformed directory address");
    }
    // directory_address_set retains each mailbox alias's own primary flag.
    // Only the user's primary address has a reserved position in the list.
    if (
      (type === "primary" && (position !== 0 || !isPrimary)) ||
      (type === "upn" && isPrimary)
    ) {
      throw new Error("JMAP error: malformed directory address set");
    }
    seen.add(email);
    return { email, type, isPrimary };
  });
}

function checkedDirectoryCard(raw: unknown): ContactCard {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("JMAP error: malformed directory card");
  }
  const record = raw as Record<string, unknown>;
  const id = record.id;
  if (!isPositiveBigIntId(id)) {
    throw new Error("JMAP error: malformed directory card id");
  }
  const email = record.email;
  if (
    typeof email !== "string" ||
    email.length === 0 ||
    email.length > 254 ||
    email !== email.trim() ||
    /\s/.test(email)
  ) {
    throw new Error("JMAP error: malformed directory card email");
  }
  const displayName = record.displayName;
  if (typeof displayName !== "string" || displayName.trim().length === 0) {
    throw new Error("JMAP error: malformed directory card name");
  }
  const addresses = checkedDirectoryAddresses(record.addresses);
  return { id, email, addresses, displayName };
}

export async function calendarDirectorySearch(
  accountId: string,
  text: string,
  signal?: AbortSignal,
  stillCurrent?: () => boolean,
): Promise<ContactCard[]> {
  if (!isPositiveBigIntId(accountId)) {
    throw new Error("Invalid primary account id");
  }
  if (typeof text !== "string") {
    throw new Error("Directory search text is required");
  }
  const trimmed = text.trim();
  if (trimmed.length === 0) {
    throw new Error("Directory search text is required");
  }
  if (trimmed.length > MAX_DIRECTORY_SEARCH_TEXT) {
    throw new Error("Directory search text is too long");
  }
  const data = await jmapCall(
    [["ContactCard/galSearch", { accountId, text: trimmed, limit: 20 }, "0"]],
    undefined,
    signal,
    stillCurrent,
  );
  const body = strictMethodResponse(
    data,
    "ContactCard/galSearch",
    accountId,
    "0",
  );
  const list = body.list;
  if (!Array.isArray(list)) {
    throw new Error("JMAP error: malformed directory result");
  }
  if (list.length > 20) {
    throw new Error("JMAP error: directory result too large");
  }
  const seen = new Set<string>();
  return list.map((raw) => {
    const card = checkedDirectoryCard(raw);
    if (seen.has(card.id)) {
      throw new Error("JMAP error: duplicate directory card id");
    }
    seen.add(card.id);
    return card;
  });
}
/** One find-duplicates cluster: an email shared by ≥2 of the caller's contacts. */
export interface DuplicateCluster {
  email: string;
  contactIds: string[];
}

function duplicateContactId(value: unknown): string {
  const id = typeof value === "string" ? Number(value) : value;
  if (typeof id !== "number" || !Number.isSafeInteger(id) || id <= 0 || String(id) !== String(value)) {
    throw new Error("Invalid duplicate contact ID");
  }
  return String(id);
}

function contactResult(data: JmapResponse, method: string): JmapMethodResponse {
  const [reply] = data.methodResponses;
  if (data.methodResponses.length !== 1 || !reply || reply[2] !== "0") {
    throw new Error("Missing contact response");
  }
  const result = assertOk(reply[1] as JmapMethodResponse);
  if (reply[0] !== method) throw new Error("Unexpected contact response");
  return result;
}

/**
 * ContactCard/findDuplicates — clusters of the caller's contacts sharing an
 * email. The reducer returns a BARE array (jsonb_agg), not a `{list}` envelope,
 * and emits contactIds as JSON numbers — map them to the string ids the rest of
 * the JMAP contract (and contactMerge) use.
 */
export async function contactFindDuplicates(): Promise<DuplicateCluster[]> {
  const data = await jmapCall([
    ["ContactCard/findDuplicates", { accountId }, "0"],
  ]);
  const raw: unknown = contactResult(data, "ContactCard/findDuplicates");
  if (!Array.isArray(raw)) throw new Error("Invalid duplicate search result");
  return raw.map((cluster: unknown) => {
    if (!cluster || typeof cluster !== "object" || !("email" in cluster) ||
        typeof cluster.email !== "string" || !cluster.email.trim() ||
        !("contactIds" in cluster) || !Array.isArray(cluster.contactIds)) {
      throw new Error("Invalid duplicate cluster");
    }
    const contactIds = cluster.contactIds.map(duplicateContactId);
    if (contactIds.length < 2 || new Set(contactIds).size !== contactIds.length) {
      throw new Error("Invalid duplicate contact pair");
    }
    return { email: cluster.email, contactIds };
  });
}

/** ContactCard/merge — union dropId into keepId (returns {merged}); throws on error. */
export async function contactMerge(
  keepId: string,
  dropId: string,
): Promise<void> {
  if (duplicateContactId(keepId) === duplicateContactId(dropId)) {
    throw new Error("Choose two different contacts");
  }
  const data = await jmapCall([
    ["ContactCard/merge", { accountId, keepId, dropId }, "0"],
  ]);
  const result: unknown = contactResult(data, "ContactCard/merge");
  if (!result || typeof result !== "object" || !("merged" in result) ||
      duplicateContactId(result.merged) !== keepId) {
    throw new Error("Contact merge was not confirmed");
  }
}

// ── Personal contact groups (A4) ──

export async function contactGroupGet(ids?: string[]): Promise<ContactGroup[]> {
  const args: { accountId: string | null; ids?: string[] } = { accountId };
  if (ids) args.ids = ids;
  const data = await jmapCall([["ContactGroup/get", args, "0"]]);
  const resp = assertOk(data.methodResponses[0][1] as JmapMethodResponse);
  return (resp.list as ContactGroup[]) ?? [];
}

export async function contactGroupQuery(
  filter?: Record<string, unknown>,
): Promise<{ ids: string[]; total?: number }> {
  const args: Record<string, unknown> = { accountId };
  if (filter) args.filter = filter;
  const data = await jmapCall([["ContactGroup/query", args, "0"]]);
  const resp = assertOk(data.methodResponses[0][1] as JmapMethodResponse);
  return { ids: resp.ids ?? [], total: resp.total };
}

export async function contactGroupSet(
  create: Record<string, { name: string }> | null,
  update: Record<string, { name?: string }> | null,
  destroy: string[] | null,
  members?: {
    groupId: string;
    add?: ContactGroupMember[];
    remove?: ContactGroupMember[];
  },
): Promise<JmapMethodResponse> {
  const args: {
    accountId: string | null;
    create?: Record<string, { name: string }>;
    update?: Record<string, { name?: string }>;
    destroy?: string[];
    members?: {
      groupId: string;
      add?: ContactGroupMember[];
      remove?: ContactGroupMember[];
    };
  } = { accountId };
  if (create) args.create = create;
  if (update) args.update = update;
  if (destroy) args.destroy = destroy;
  if (members) args.members = members;
  const data = await jmapCall([["ContactGroup/set", args, "0"]]);
  return assertOk(data.methodResponses[0][1] as JmapMethodResponse);
}

export async function contactGroupExpand(
  groupId: string,
): Promise<ExpandedRecipient[]> {
  const data = await jmapCall([
    ["ContactGroup/expand", { accountId, groupId }, "0"],
  ]);
  return (
    ((data.methodResponses[0][1] as JmapMethodResponse)
      .list as ExpandedRecipient[]) ?? []
  );
}

// ── Blob upload (SHA-256-first PUT /api/blobs/{sha}) ──
// The content-addressed contract: hash the whole file client-side, then PUT the
// bytes under that key. sha256Hex + putBlob are exported separately so the
// compose upload UI can surface the two phases (hashing = indeterminate
// "preparing", PUT = real progress) and skip the PUT for an already-staged
// blob; uploadBlob stays the one-shot helper for everything else (avatars).

/** Whole-file SHA-256 as lowercase hex — the blob's content address. */
export async function sha256Hex(file: File): Promise<string> {
  const buf = await file.arrayBuffer();
  const hash = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(hash))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * PUT the file bytes under their SHA-256 key. XHR, not fetch: fetch cannot
 * report UPLOAD progress (its streams cover the response side only) and
 * xhr.abort() gives cancel. Same-origin, so cookies ride along as with fetch.
 * Rejects with an 'AbortError'-named DOMException when opts.signal fires.
 */
export function putBlob(
  blobId: string,
  file: File,
  opts?: { onProgress?: (fraction: number) => void; signal?: AbortSignal },
): Promise<void> {
  return new Promise((resolve, reject) => {
    if (opts?.signal?.aborted) {
      reject(new DOMException("Aborted", "AbortError"));
      return;
    }
    // URL parsing normalizes dot segments even after encodeURIComponent.
    if (!blobId || blobId === "." || blobId === "..") {
      reject(new Error("Invalid blob ID"));
      return;
    }
    const xhr = new XMLHttpRequest();
    xhr.open("PUT", `/api/blobs/${encodeURIComponent(blobId)}`);
    if (file.type) xhr.setRequestHeader("Content-Type", file.type);
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable && e.total > 0)
        opts?.onProgress?.(e.loaded / e.total);
    };
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) resolve();
      else reject(new Error(`Upload failed (${xhr.status})`));
    };
    xhr.onerror = () => reject(new Error("Upload failed"));
    xhr.onabort = () => reject(new DOMException("Aborted", "AbortError"));
    opts?.signal?.addEventListener("abort", () => xhr.abort(), { once: true });
    xhr.send(file);
  });
}

/** One-shot hash + PUT (no progress surface) — avatar upload etc. */
export async function uploadBlob(
  file: File,
): Promise<{ blobId: string; size: number }> {
  const login = mailLoginSignal();
  const blobId = await sha256Hex(file);
  login.throwIfAborted();
  await putBlob(blobId, file);
  return { blobId, size: file.size };
}

// Task JMAP helpers

function isCanonicalTaskId(value: unknown): value is string {
  if (typeof value !== "string" || !/^[1-9]\d*$/.test(value)) return false;
  const max = "9223372036854775807";
  return value.length < max.length ||
    (value.length === max.length && value <= max);
}

function callTaskMethod(call: JmapMethodCall): Promise<JmapResponse> {
  const generation = authGeneration;
  return jmapCall([call], undefined, undefined, () => generation === authGeneration);
}

function emptyTaskSection(value: unknown): boolean {
  return value === undefined || value === null ||
    (!!value && typeof value === "object" && !Object.keys(value).length);
}

function matchesRequestedTaskId(value: unknown, requested: string): boolean {
  return value === requested ||
    (typeof value === "number" && Number.isSafeInteger(value) && String(value) === requested);
}

function singleUpdateKey(update: Record<string, unknown> | null): string | null {
  if (!update) return null;
  const keys = Object.keys(update);
  return keys.length === 1 && keys[0].length > 0 ? keys[0] : null;
}

function assertSingleTaskCommand(
  create: Record<string, unknown> | null,
  update: Record<string, unknown> | null,
  destroy: string[] | null,
  label: "task" | "task list",
): void {
  const commandCount = Number(!!create) + Number(!!update) + Number(!!destroy);
  if (commandCount !== 1 ||
      (create && Object.keys(create).length !== 1) ||
      (update && singleUpdateKey(update) === null) ||
      (destroy && destroy.length !== 1)) {
    throw new Error(`Expected one ${label} command`);
  }
}

// Single-item TasksApp commands need proof of the requested operation.
// Other consumers keep the ordinary batched JMAP response contract.
function verifiedTaskWrite(
  data: JmapResponse,
  method: "Task/set" | "TaskList/taskSet",
  scope: string | null,
  create: Record<string, Partial<Task>> | null,
  update: Record<string, Partial<Task>> | null,
  destroy: string[] | null,
): JmapMethodResponse {
  const response = taskResponse(data, method, scope);
  const key = create && Object.keys(create)[0];
  if (key && response.notCreated?.[key]?.type === "alreadyExists" &&
      Object.keys(response.notCreated).length === 1 &&
      [response.created, response.updated, response.destroyed, response.notUpdated, response.notDestroyed].every(emptyTaskSection)) {
    throw new JmapMethodError("alreadyExists");
  }
  if (![response.notUpdated, response.notCreated, response.notDestroyed].every(emptyTaskSection)) {
    throw new Error("Unconfirmed task operation");
  }
  if (create && !update && !destroy) {
    const created = response.created;
    const keys = Object.keys(create);
    if (keys.length === 1 && emptyTaskSection(response.updated) && created && Object.keys(created).length === 1 &&
        isCanonicalTaskId(created[keys[0]]?.id) && emptyTaskSection(response.destroyed)) return response;
  } else if (update && !create && !destroy) {
    const key = singleUpdateKey(update);
    if (key !== null && emptyTaskSection(response.created) && emptyTaskSection(response.destroyed) &&
        Array.isArray(response.updated) && response.updated.length === 1 &&
        matchesRequestedTaskId(response.updated[0], key)) return response;
  } else if (!create && !update && destroy?.length === 1 && isCanonicalTaskId(destroy[0]) &&
      emptyTaskSection(response.created) && emptyTaskSection(response.updated) &&
      Array.isArray(response.destroyed) && response.destroyed.length === 1) {
    const id: unknown = response.destroyed[0];
    if (id === destroy[0] || (typeof id === "number" && Number.isSafeInteger(id) &&
        String(id) === destroy[0])) return response;
  }
  throw new Error("Unconfirmed task operation");
}

function verifiedTaskListSet(
  data: JmapResponse,
  create: Record<string, { name: string; color?: string | null }> | null,
  update: Record<string, { name?: string; color?: string | null }> | null,
  destroy: string[] | null,
): JmapMethodResponse {
  const response = taskResponse(data, "TaskList/set", undefined);
  if (![response.notUpdated, response.notCreated, response.notDestroyed].every(emptyTaskSection)) {
    throw new Error("Unconfirmed task list operation");
  }
  if (create && !update && !destroy) {
    const keys = Object.keys(create);
    const created = response.created as Record<string, { id?: unknown }> | undefined;
    if (keys.length === 1 && emptyTaskSection(response.updated) && emptyTaskSection(response.destroyed) &&
        created && Object.keys(created).length === 1 && Object.hasOwn(created, keys[0]) &&
        isCanonicalTaskId(created[keys[0]]?.id)) return response;
  } else if (update && !create && !destroy) {
    const key = singleUpdateKey(update);
    if (key !== null && emptyTaskSection(response.created) && emptyTaskSection(response.destroyed) &&
        Array.isArray(response.updated) && response.updated.length === 1 &&
        matchesRequestedTaskId(response.updated[0], key)) return response;
  } else if (!create && !update && destroy?.length === 1 && isCanonicalTaskId(destroy[0]) &&
      emptyTaskSection(response.created) && emptyTaskSection(response.updated) &&
      Array.isArray(response.destroyed) && response.destroyed.length === 1 &&
      matchesRequestedTaskId(response.destroyed[0], destroy[0])) {
    return response;
  }
  throw new Error("Unconfirmed task list operation");
}

function verifiedTaskRows<T>(
  data: JmapResponse,
  method: "Task/get" | "Task/query" | "TaskAssigned/get",
  scope?: string | null,
): T[] {
  const response = taskResponse(data, method, scope);
  const rows = method === "Task/query" ? response.ids : response.list;
  if (!Array.isArray(rows)) throw new Error("Missing task results");
  return rows as T[];
}

export async function taskGet(
  ids: string[],
  opts?: { verify: true },
): Promise<Task[]> {
  const scope = accountId;
  const data = await callTaskMethod(["Task/get", { accountId: scope, ids }, "0"]);
  if (!opts?.verify) {
    return (
      ((data.methodResponses[0][1] as JmapMethodResponse).list as Task[]) ?? []
    );
  }
  return verifiedTaskRows<Task>(data, "Task/get", scope);
}

export async function taskQuery(
  filter: Record<string, unknown>,
  limit = 100,
  opts?: { verify: true },
): Promise<string[]> {
  const args = { accountId, filter, limit };
  const data = await callTaskMethod(["Task/query", args, "0"]);
  if (!opts?.verify) {
    return (data.methodResponses[0][1] as JmapMethodResponse).ids ?? [];
  }
  return verifiedTaskRows<string>(data, "Task/query", args.accountId);
}

export async function taskSet(
  create: Record<string, Partial<Task>> | null,
  update: Record<string, Partial<Task>> | null,
  destroy: string[] | null,
  opts?: { verify: true },
): Promise<JmapMethodResponse> {
  const args: {
    accountId: string | null;
    create?: Record<string, Partial<Task>>;
    update?: Record<string, Partial<Task>>;
    destroy?: string[];
  } = { accountId };
  if (create) args.create = create;
  if (update) args.update = update;
  if (destroy) args.destroy = destroy;
  if (opts?.verify) assertSingleTaskCommand(create, update, destroy, "task");
  const data = await callTaskMethod(["Task/set", args, "0"]);
  return opts?.verify
    ? verifiedTaskWrite(data, "Task/set", args.accountId, create, update, destroy)
    : assertOk(data.methodResponses[0][1] as JmapMethodResponse);
}

// ── Task comments / activity feed (QoL #17) ──

/** TaskComment/get — the ownership-checked activity feed for one task. */
export async function taskActivityList(
  taskId: string,
): Promise<TaskActivity[]> {
  const data = await callTaskMethod(["TaskComment/get", { accountId, taskId }, "0"]);
  const resp = assertOk(data.methodResponses[0][1] as JmapMethodResponse);
  return (resp.list as TaskActivity[]) ?? [];
}

/** TaskComment/set — append a comment (with optional @mention emails) to a task. */
export async function taskCommentCreate(
  taskId: string,
  body: string,
  mentionedEmails: string[] = [],
): Promise<void> {
  const scope = accountId;
  const data = await callTaskMethod(["TaskComment/set", { accountId: scope, taskId, body, mentionedEmails }, "0"]);
  const response = taskResponse(data, "TaskComment/set", scope);
  if (!emptyTaskSection(response.notCreated) || canonicalTaskId(response.id) === null) {
    throw new Error("Unconfirmed task comment operation");
  }
}

// ── Shared / team task lists (Phase 1) ── all USER-scoped: no accountId.

function canonicalTaskId(value: unknown): string | null {
  if (typeof value === "string") return isCanonicalTaskId(value) ? value : null;
  if (typeof value === "number" && Number.isSafeInteger(value) && value > 0) {
    const text = String(value);
    return isCanonicalTaskId(text) ? text : null;
  }
  return null;
}

function taskListMemberFailure(value: unknown): JmapMethodError | null {
  if (value === undefined || value === null || typeof value !== "object" || Array.isArray(value)) return null;
  const entries = Object.entries(value as Record<string, unknown>);
  if (!entries.length) return null;
  const detail = entries[0][1];
  if (detail && typeof detail === "object" && !Array.isArray(detail)) {
    const record = detail as Record<string, unknown>;
    const type = typeof record.type === "string" && record.type ? record.type : "serverFail";
    const description = typeof record.description === "string" && record.description
      ? record.description
      : undefined;
    return new JmapMethodError(type, description);
  }
  return new JmapMethodError("serverFail");
}

function isPlainEmptyObject(value: unknown): boolean {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) return false;
  return Object.keys(value).length === 0;
}

function taskResponse(
  data: JmapResponse,
  method: "TaskList/get" | "TaskList/tasks" | "Task/get" | "Task/query" | "TaskAssigned/get" | "Task/set" | "TaskList/taskSet" | "TaskList/set" | "TaskListMember/set" | "TaskComment/set",
  scope?: string | null,
): JmapMethodResponse {
  const replies = data.methodResponses;
  const entry = replies?.[0];
  if (!Array.isArray(replies) || replies.length !== 1 ||
      !Array.isArray(entry) || entry.length !== 3 || entry[2] !== "0") {
    throw new Error("Unexpected task list reply");
  }
  const [name, args] = entry;
  if (!args || typeof args !== "object" || Array.isArray(args)) {
    throw new Error("Malformed task list reply");
  }
  if (String(name) === "error") {
    assertOk(args);
    throw new Error("Malformed task list error");
  }
  if (name !== method) throw new Error("Mismatched task list reply");
  const echoed = method.startsWith("TaskList/") || method === "TaskListMember/set"
    ? ("listId" in args ? args.listId : undefined)
    : args.accountId;
  if (scope !== undefined && echoed !== undefined && echoed !== scope) throw new Error("Mismatched task scope");
  return assertOk(args);
}

export async function taskListGet(opts?: { verify: true }): Promise<TaskList[]> {
  const data = await callTaskMethod(["TaskList/get", {}, "0"]);
  const resp = opts?.verify
    ? taskResponse(data, "TaskList/get")
    : assertOk(data.methodResponses[0][1]);
  if (opts?.verify && !Array.isArray(resp.lists)) {
    throw new Error("Malformed TaskList/get response: lists must be an array");
  }
  return (resp.lists as TaskList[]) ?? [];
}

export async function taskListSet(
  create: Record<string, { name: string; color?: string | null }> | null,
  update: Record<string, { name?: string; color?: string | null }> | null,
  destroy: string[] | null,
  opts?: { verify: true },
): Promise<JmapMethodResponse> {
  if (opts?.verify) assertSingleTaskCommand(create, update, destroy, "task list");
  const args: Record<string, unknown> = {};
  if (create) args.create = create;
  if (update) args.update = update;
  if (destroy) args.destroy = destroy;
  const data = await callTaskMethod(["TaskList/set", args, "0"]);
  return opts?.verify
    ? verifiedTaskListSet(data, create, update, destroy)
    : assertOk(data.methodResponses[0][1] as JmapMethodResponse);
}

export async function taskListMemberSet(
  listId: string,
  add: string[] = [],
  remove: string[] = [],
): Promise<JmapMethodResponse> {
  const hasEmptyEntry = [...add, ...remove].some((value) => typeof value !== "string" || !value.trim());
  if (hasEmptyEntry || add.length + remove.length !== 1) {
    throw new Error("Expected one task list member command");
  }
  const data = await callTaskMethod(["TaskListMember/set", { listId, add, remove }, "0"]);
  const response = taskResponse(data, "TaskListMember/set", listId);
  const echoedListId = (response as JmapMethodResponse & { listId?: unknown }).listId;
  if (echoedListId !== listId) {
    throw new Error("Unconfirmed task list member operation");
  }
  const error = taskListMemberFailure(response.notAdded) ?? taskListMemberFailure(response.notRemoved);
  if (error) throw error;
  if (!isPlainEmptyObject(response.notAdded) ||
      !isPlainEmptyObject(response.notRemoved)) {
    throw new Error("Unconfirmed task list member operation");
  }
  if (!Array.isArray(response.members) || response.members.length === 0) {
    throw new Error("Unconfirmed task list member operation");
  }
  for (const member of response.members) {
    if (!member || typeof member !== "object" || Array.isArray(member)) {
      throw new Error("Unconfirmed task list member operation");
    }
    const record = member as Record<string, unknown>;
    if (canonicalTaskId(record.userId) === null ||
        typeof record.email !== "string" || !record.email.trim() ||
        (record.role !== "owner" && record.role !== "member")) {
      throw new Error("Unconfirmed task list member operation");
    }
  }
  return response;
}

export async function taskListTasks(
  listId: string,
  opts?: { verify: true },
): Promise<{ state: string; list: Task[] }> {
  const data = await callTaskMethod(["TaskList/tasks", { listId }, "0"]);
  const resp = opts?.verify
    ? taskResponse(data, "TaskList/tasks", listId)
    : assertOk(data.methodResponses[0][1]);
  if (opts?.verify && !Array.isArray(resp.list)) {
    throw new Error("Malformed TaskList/tasks response: list must be an array");
  }
  return {
    state: (resp.state as string) ?? "0",
    list: (resp.list as Task[]) ?? [],
  };
}

export async function taskListTaskSet(
  listId: string,
  create: Record<string, Partial<Task>> | null,
  update: Record<string, Partial<Task>> | null,
  destroy: string[] | null,
  opts?: { verify: true },
): Promise<JmapMethodResponse> {
  const args: Record<string, unknown> = { listId };
  if (create) args.create = create;
  if (update) args.update = update;
  if (destroy) args.destroy = destroy;
  if (opts?.verify) assertSingleTaskCommand(create, update, destroy, "task");
  const data = await callTaskMethod(["TaskList/taskSet", args, "0"]);
  return opts?.verify
    ? verifiedTaskWrite(data, "TaskList/taskSet", listId, create, update, destroy)
    : assertOk(data.methodResponses[0][1] as JmapMethodResponse);
}

export async function taskAssignedGet(
  opts?: { verify: true },
): Promise<AssignedTask[]> {
  const data = await callTaskMethod(["TaskAssigned/get", {}, "0"]);
  if (!opts?.verify) {
    const resp = assertOk(data.methodResponses[0][1] as JmapMethodResponse);
    return (resp.list as AssignedTask[]) ?? [];
  }
  return verifiedTaskRows<AssignedTask>(data, "TaskAssigned/get");
}

export async function taskAssignedSetStatus(
  taskId: string,
  status: string,
): Promise<{ id: string; status: string }> {
  const data = await callTaskMethod(["TaskAssigned/setStatus", { taskId, status }, "0"]);
  const replies = data.methodResponses;
  const entry = replies?.[0];
  if (!Array.isArray(replies) || replies.length !== 1 ||
      !Array.isArray(entry) || entry.length !== 3 || entry[2] !== "0") {
    throw new Error("Unexpected task status reply");
  }
  const [name, args] = entry;
  if (!args || typeof args !== "object" || Array.isArray(args)) {
    throw new Error("Malformed task status reply");
  }
  if (String(name) === "error") {
    assertOk(args as JmapMethodResponse);
    throw new Error("Malformed task status error");
  }
  if (name !== "TaskAssigned/setStatus") throw new Error("Mismatched task status reply");
  const response = assertOk(args as JmapMethodResponse) as Record<string, unknown>;
  if (!matchesRequestedTaskId(response.id, taskId) || response.status !== status) {
    throw new Error("Unconfirmed task status");
  }
  return { id: taskId, status };
}

// EmailSubmission/* lives under the JMAP submission capability (RFC 8621);
// usingFor derives it (and keeps `mail` for onSuccessUpdateEmail references).

export async function emailSubmissionSet(
  create: Record<string, unknown>,
  acct?: string | null,
  stillCurrent?: () => boolean,
): Promise<JmapMethodResponse> {
  const account = mailAccount(acct);
  const inline = Object.values(create).some(item =>
    item !== null && typeof item === "object" && Object.hasOwn(item, "inlineEmail")
  );
  const data = await jmapCall([
    ["EmailSubmission/set", { accountId: account, create }, "0"],
  ], inline ? [...usingFor(["EmailSubmission/set"]), VENDOR] : undefined, undefined, stillCurrent);
  return writeResponse(data, "EmailSubmission/set", account, stillCurrent);
}

// Undo-window cancel: the gateway returns a method-level error envelope when the
// send already left the window (or the delegation was revoked) — assertOk surfaces
// that instead of letting the UI treat the send as canceled when it still delivers.
export async function emailSubmissionCancel(
  emailId: string,
  acct?: string | null,
): Promise<JmapMethodResponse> {
  const data = await jmapCall([
    ["EmailSubmission/cancel", { accountId: mailAccount(acct), emailId }, "0"],
  ]);
  return assertOk(data.methodResponses[0][1] as JmapMethodResponse);
}

export async function emailSubmissionQuery(
  filter?: Record<string, unknown>,
  position?: number,
  limit?: number,
  signal?: AbortSignal,
): Promise<{ ids: string[]; total?: number; position?: number }> {
  const args: Record<string, unknown> = { accountId, filter: filter ?? {} };
  if (position !== undefined) args.position = position;
  if (limit !== undefined) args.limit = limit;
  const data = await jmapCall([["EmailSubmission/query", args, "0"]], undefined, signal);
  const resp = data.methodResponses[0][1] as JmapMethodResponse;
  return { ids: resp.ids ?? [], total: resp.total, position: resp.position };
}

export async function emailSubmissionGet(
  ids: string[],
  signal?: AbortSignal,
): Promise<EmailSubmission[]> {
  const data = await jmapCall([
    ["EmailSubmission/get", { accountId, ids }, "0"],
  ], undefined, signal);
  return (
    ((data.methodResponses[0][1] as JmapMethodResponse)
      .list as EmailSubmission[]) ?? []
  );
}

export async function emailBundles(
  limit = 50,
  position = 0,
  signal?: AbortSignal,
): Promise<{ bundles: EmailBundle[]; position: number }> {
  // Email/bundles is an Email/* method: usingFor derives the STANDARD mail
  // capability the gateway requires (declaring only the vendor URN 400s).
  const data = await jmapCall([
    ["Email/bundles", { accountId, limit, position }, "0"],
  ], undefined, signal);
  const resp = data.methodResponses[0][1] as JmapMethodResponse & {
    bundles?: EmailBundle[];
    position?: number;
  };
  return { bundles: resp.bundles ?? [], position: resp.position ?? 0 };
}

/**
 * Email/nudges (#13) — the computed stale-thread / no-reply nudge list for the
 * caller's mailbox.
 */
export async function emailNudges(
  limit = 50,
  position = 0,
): Promise<EmailNudge[]> {
  const data = await jmapCall([
    ["Email/nudges", { accountId, limit, position }, "0"],
  ]);
  const resp = data.methodResponses[0][1] as JmapMethodResponse & {
    nudges?: EmailNudge[];
  };
  return resp.nudges ?? [];
}

/** Email/nudgeDismiss (#13) — dismiss one stale-thread nudge by thread id. */
export async function emailNudgeDismiss(threadId: string): Promise<void> {
  const data = await jmapCall([
    ["Email/nudgeDismiss", { accountId, threadId }, "0"],
  ]);
  assertOk(data.methodResponses[0][1] as JmapMethodResponse);
}

export async function threadGet(
  ids: string[],
  options?: MailReadOptions | string | null,
  signal?: AbortSignal,
): Promise<{ id: string; emailIds: string[] }[]> {
  const context = mailPageContext(options, signal);
  const data = await jmapCall([
    ["Thread/get", { accountId: context.accountId, ids }, "0"],
  ], undefined, signal, context.stillCurrent);
  const resp = mailPageResponse(data, "Thread/get", context);
  if (context.stillCurrent) {
    validateMailRows(resp.list, ids, "id");
    for (const row of resp.list as { emailIds: string[] }[]) {
      if (!Array.isArray(row.emailIds) || !row.emailIds.every(id => typeof id === "string" && id.trim())) {
        throw new Error("Unconfirmed mail response");
      }
    }
  }
  return (resp.list as { id: string; emailIds: string[] }[] | undefined) ?? [];
}

export async function emailDeletedQuery(
  limit?: number,
  position = 0,
  signal?: AbortSignal,
  options?: MailReadOptions,
): Promise<{ list: unknown[]; total?: number; position?: number }> {
  const context = mailPageContext(options, signal);
  const data = await jmapCall(
    [["Email/deletedQuery", { accountId: context.accountId, limit, position }, "0"]],
    undefined, signal, context.stillCurrent,
  );
  const result = mailPageResponse(data, "Email/deletedQuery", context);
  const { list, ids, total } = result;
  if (context.stillCurrent) {
    // Empty query pages have a null aggregate of ids. A missing list or a
    // mismatched page is never evidence that the mailbox is empty.
    if (!Array.isArray(list) || result.position !== position ||
        typeof total !== "number" || !Number.isSafeInteger(total) || total < 0 ||
        list.length !== Math.min(limit ?? 50, Math.max(0, total - position)) ||
        !(ids === null && list.length === 0) && (
          !Array.isArray(ids) || ids.length !== list.length || new Set(ids).size !== ids.length ||
          ids.some((id, index) => typeof id !== "string" || !/^[1-9]\d{0,18}$/.test(id) ||
            BigInt(id) > 9223372036854775807n || id !== (list[index] as { id?: unknown } | null)?.id)
        )) {
      throw new Error("Unconfirmed deleted mail page");
    }
  }
  return { list: list ?? [], total, position: result.position };
}

async function changeDeletedMail(
  method: "Email/recover" | "Email/purge",
  ids: string[],
  options?: MailReadOptions,
): Promise<JmapMethodResponse> {
  const context = mailPageContext({ ...options, errorPolicy: "throw" });
  const data = await jmapCall(
    [[method, { accountId: context.accountId, ids }, "0"]],
    undefined, undefined, context.stillCurrent,
  );
  return mailPageResponse(data, method, context);
}

export async function emailRecover(ids: string[], options?: MailReadOptions): Promise<JmapMethodResponse> {
  return changeDeletedMail("Email/recover", ids, options);
}

export async function emailPurge(ids: string[], options?: MailReadOptions): Promise<JmapMethodResponse> {
  return changeDeletedMail("Email/purge", ids, options);
}

/**
 * Move a message to the Focused (focused=true) or Other (focused=false) pile of the
 * Focused/Other inbox split (V078). The gateway also learns a per-sender override so
 * future mail from the same sender lands the same way. Backed by POST
 * /messages/{id}/focus (mirrors the recall REST surface).
 */
export async function setMessageFocus(
  id: string,
  focused: boolean,
): Promise<void> {
  await httpRequest(`/api/messages/${encodeURIComponent(id)}/focus`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ focused }),
  });
}

// ── Reminders (A6 — Scheduled Actions remind surface) ──

export type { Reminder } from "$lib/types/jmap";

/** Reminder/get — the account's active (fired, not dismissed, not snoozed) reminders. */
export async function reminderGet(signal = mailLoginSignal()): Promise<Reminder[]> {
  const login = mailLoginSignal();
  const id = await getAccountId();
  login.throwIfAborted();
  const data = await jmapCall([["Reminder/get", { accountId: id }, "0"]], undefined, signal);
  const res = data.methodResponses[0][1] as { list?: Reminder[] };
  return res.list ?? [];
}

/** Reminder/dismiss — dismiss one reminder, or all when no id is given. */
export async function reminderDismiss(reminderId?: string): Promise<void> {
  if (reminderId !== undefined && (typeof reminderId !== "string" || !reminderId.trim())) {
    throw new Error("Invalid reminder ID");
  }
  const login = mailLoginSignal();
  const id = await getAccountId();
  login.throwIfAborted();
  const args: Record<string, unknown> = { accountId: id };
  if (reminderId !== undefined) args.reminderId = reminderId;
  else args.all = true;
  const data = await jmapCall([["Reminder/dismiss", args, "0"]]);
  assertOk(data.methodResponses[0][1] as JmapMethodResponse);
}

/** Reminder/snooze — re-arm a reminder for a later ISO time. */
export async function reminderSnooze(
  reminderId: string,
  until: string,
): Promise<void> {
  const login = mailLoginSignal();
  const id = await getAccountId();
  login.throwIfAborted();
  const data = await jmapCall([
    ["Reminder/snooze", { accountId: id, reminderId, until }, "0"],
  ]);
  assertOk(data.methodResponses[0][1] as JmapMethodResponse);
}

export interface AssistMessage {
  role: string;
  content: string;
}

/**
 * Calls the B4 assist endpoint (POST /assist/complete).
 * Returns the generated completion text; throws on non-2xx with the parsed detail.
 */
export async function assistComplete(
  messages: AssistMessage[],
  locale?: string,
): Promise<string> {
  const signal = mailLoginSignal();
  const body: Record<string, unknown> = { messages };
  if (locale) body.locale = locale;
  const data = await typedFetch<{ content?: string }>("/api/assist/complete", {
    signal,
    stillCurrent: () => !signal.aborted,
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    loginRedirect: null,
    onError: async (res) => {
      const detail = await res.json().catch(() => ({}));
      return (detail as { detail?: string }).detail || "Assist unavailable";
    },
  });
  return data.content ?? "";
}
