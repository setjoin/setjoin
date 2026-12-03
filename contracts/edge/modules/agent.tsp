import "@typespec/http";
import "../common/problem.tsp";

using TypeSpec.Http;
using SetjoinEdge.Common;

namespace SetjoinEdge.Agent;

@doc("Org-wide Agent Access policy bounds exposed to grant management.")
model AgentPolicySummary {
  maxScopes: string[];
  grantDefaultTtlSeconds: int32;
  grantMaxTtlSeconds: int32;
  grantIdleTtlSeconds: int32;
  pendingActionDefaultTtlSeconds: int32;
  pendingActionMaxTtlSeconds: int32;
}

@doc("Summary of a personal or OAuth AgentGrant (token hash is never exposed).")
model AgentGrantSummary {
  id: string;
  name: string;
  clientId: string;
  tokenKind: string;
  tokenPrefix: string | null;
  scopes: string[];
  allowDelegatedMailboxes: boolean;
  createdAt: string;
  lastUsedAt: string;
  expiresAt: string;
  revokedAt: string | null;
  revokedReason: string | null;
}

@doc("Request to mint a new personal AgentGrant (defaults to read-only scopes; requires fresh interactive step-up).")
model CreateAgentGrantRequest {
  name: string;
  scopes?: string[];
  allowDelegatedMailboxes?: boolean;
  ttlSeconds?: int32;
  reauthToken?: string;
}

@doc("Created AgentGrant response returning the raw sja_... secret token exactly once.")
model CreateAgentGrantResponse {
  grant: AgentGrantSummary;
  token: string;
}

@doc("Request to update/widen an AgentGrant (widening scopes or enabling delegated mailboxes requires fresh step-up).")
model UpdateAgentGrantRequest {
  name?: string;
  scopes?: string[];
  allowDelegatedMailboxes?: boolean;
  reauthToken?: string;
}

@doc("Agent grant revocation confirmation.")
model RevokeAgentGrantResponse {
  revoked: boolean;
  grantId: string;
}

@doc("List of owned AgentGrants plus active org policy bounds.")
model AgentGrantsListResponse {
  grants: AgentGrantSummary[];
  policy: AgentPolicySummary;
}

@doc("Metadata-only Agent Access audit entry (zero message/file body content).")
model AgentAuditEntry {
  id: int64;
  occurredAt: string;
  agentGrantId: string | null;
  clientId: string;
  surface: string;
  toolOrAction: string;
  targetType: string | null;
  targetIds: string[];
  outcome: string;
  confirmationId: string | null;
}

@doc("List of recent metadata-only agent audit entries for the authenticated user.")
model AgentAuditListResponse {
  entries: AgentAuditEntry[];
}

@doc("Authenticated AgentGrant identity and live intersected scopes returned on ProtocolSurface::Agent.")
model AgentMeResponse {
  userId: int64;
  grantId: string;
  clientId: string;
  tokenKind: string;
  scopes: string[];
  allowDelegatedMailboxes: boolean;
}

@doc("Untrusted-content framing envelope wrapping sanitized plain-text body/description content.")
model AgentUntrustedContent {
  untrusted_content: boolean;
  source: string;
  truncated: boolean;
  content: string;
}

model AgentMailAddress {
  name: string | null;
  email: string;
}

model AgentMailAttachmentMeta {
  filename: string | null;
  contentType: string;
  disposition: string;
  sizeBytes: int64;
}

@doc("Metadata-first mail search request (list capped at 25 items; Spam and Quarantined always excluded).")
model AgentMailSearchRequest {
  query?: string;
  from?: string;
  subject?: string;
  folder?: string;
  unreadOnly?: boolean;
  hasAttachment?: boolean;
  after?: string;
  before?: string;
  mailboxId?: int64;
  limit?: int32;
  offset?: int32;
}

model AgentMailSearchItem {
  id: string;
  threadId: string;
  mailboxId: int64;
  subject: string;
  from: AgentMailAddress;
  to: AgentMailAddress[];
  receivedAt: string;
  isRead: boolean;
  isFlagged: boolean;
  isDraft: boolean;
  hasAttachment: boolean;
  smimeEncrypted: boolean;
  sizeBytes: int64;
  tags: string[];
}

model AgentMailSearchResponse {
  mailboxId: int64;
  items: AgentMailSearchItem[];
  hasMore: boolean;
  truncated: boolean;
}

model AgentMailThreadMessage {
  id: string;
  threadId: string;
  mailboxId: int64;
  subject: string;
  from: AgentMailAddress;
  to: AgentMailAddress[];
  cc: AgentMailAddress[];
  receivedAt: string;
  isRead: boolean;
  isFlagged: boolean;
  isDraft: boolean;
  smimeEncrypted: boolean;
  attachments: AgentMailAttachmentMeta[];
  body: AgentUntrustedContent;
}

model AgentMailThreadResponse {
  threadId: string;
  mailboxId: int64;
  messages: AgentMailThreadMessage[];
  hasMore: boolean;
  truncated: boolean;
}

model AgentCalendarSummary {
  id: string;
  name: string;
  description: string | null;
  timezone: string;
  isDefault: boolean;
  isShared: boolean;
  isReadOnly: boolean;
}

model AgentCalendarEventSummary {
  id: string;
  calendarId: string;
  uid: string | null;
  title: string;
  start: string | null;
  end: string | null;
  allDay: boolean;
  timezone: string | null;
  status: string;
  freeBusyStatus: string;
  privacy: string;
  isMeeting: boolean;
  isReadOnly: boolean;
  redacted: boolean;
}

model AgentCalendarListResponse {
  calendars: AgentCalendarSummary[];
  events: AgentCalendarEventSummary[];
  hasMore: boolean;
  truncated: boolean;
}

model AgentCalendarAttendee {
  name: string | null;
  email: string;
  role: string | null;
  participationStatus: string | null;
}

model AgentCalendarEventResponse {
  id: string;
  calendarId: string;
  uid: string | null;
  title: string;
  location: string | null;
  start: string | null;
  end: string | null;
  allDay: boolean;
  timezone: string | null;
  status: string;
  freeBusyStatus: string;
  privacy: string;
  recurrenceRule: string | null;
  isMeeting: boolean;
  meetingUrl: string | null;
  isReadOnly: boolean;
  redacted: boolean;
  organizer: AgentMailAddress | null;
  attendees: AgentCalendarAttendee[];
  body: AgentUntrustedContent | null;
}

model AgentCalendarFreeBusyRequest {
  start: string;
  end: string;
  emails?: string[];
  calendarIds?: int64[];
  mailboxId?: int64;
}

model AgentCalendarBusyInterval {
  start: string;
  end: string;
  status: string;
}

model AgentCalendarFreeBusyEntry {
  targetType: string;
  targetId: string;
  email: string | null;
  intervals: AgentCalendarBusyInterval[];
}

model AgentCalendarFreeBusyResponse {
  start: string;
  end: string;
  entries: AgentCalendarFreeBusyEntry[];
  truncated: boolean;
}

@doc("Metadata-first Drive search request (excludes secure, gxp, chat-bound, and meeting-bound spaces; max 25 items).")
model AgentDriveSearchRequest {
  query?: string;
  spaceId?: int64;
  limit?: int32;
  offset?: int32;
}

model AgentDriveSearchItem {
  id: string;
  spaceId: int64;
  spaceName: string;
  parentId: string | null;
  kind: string;
  name: string;
  contentType: string | null;
  sizeBytes: int64 | null;
  headVersionId: string | null;
  createdAt: string;
}

model AgentDriveSearchResponse {
  items: AgentDriveSearchItem[];
  hasMore: boolean;
  truncated: boolean;
}

model AgentDriveReadTextResponse {
  nodeId: string;
  spaceId: int64;
  spaceName: string;
  versionId: string;
  name: string;
  contentType: string;
  sizeBytes: int64;
  body: AgentUntrustedContent;
}

model AgentChatChannelSummary {
  id: string;
  kind: string;
  name: string | null;
  topic: string | null;
  classification: string;
  unreadCount: int32;
  hasMention: boolean;
  hasExternalMembers: boolean;
  federated: boolean;
  federatedKind: string | null;
  federatedPeerDomain: string | null;
  federatedRemoteId: string | null;
  federatedRoomId: string | null;
  isFederatedRoomHub: boolean;
  federatedRoomRemoved: boolean;
  provenance: string | null;
}

model AgentChatChannelListResponse {
  channels: AgentChatChannelSummary[];
  hasMore: boolean;
  truncated: boolean;
}

model AgentChatAttachmentMeta {
  id: string;
  fileNodeId: string;
  filename: string;
  contentType: string;
  sizeBytes: int64;
}

model AgentChatMessageItem {
  id: string;
  channelId: string;
  seq: int64;
  authorId: int64 | null;
  authorExternal: boolean;
  authorRemoved: boolean;
  federated: boolean;
  federatedSenderAddr: string | null;
  federatedOriginDomain: string | null;
  provenance: string | null;
  parentMessageId: string | null;
  msgType: string;
  replyCount: int64;
  createdAt: string;
  editedAt: string | null;
  deleted: boolean;
  attachments: AgentChatAttachmentMeta[];
  body: AgentUntrustedContent;
}

model AgentChatMessagesResponse {
  channelId: string;
  kind: string;
  name: string | null;
  federated: boolean;
  federatedKind: string | null;
  federatedPeerDomain: string | null;
  federatedRoomId: string | null;
  provenance: string | null;
  messages: AgentChatMessageItem[];
  hasMore: boolean;
  truncated: boolean;
}

model AgentGrantsOkResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentGrantsListResponse;
}

model AgentGrantCreatedResponse {
  @statusCode statusCode: 201;
  @header("content-type") contentType: "application/json";
  @body body: CreateAgentGrantResponse;
}

model AgentGrantUpdatedResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentGrantSummary;
}

model AgentGrantRevokedResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: RevokeAgentGrantResponse;
}

model AgentAuditOkResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentAuditListResponse;
}

model AgentMeOkResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentMeResponse;
}

@doc("OAuth 2.1 authorization request consent preview returned on GET /api/v1/agent/oauth/authorize.")
model AgentOAuthAuthorizePreviewResponse {
  clientId: string;
  clientName: string;
  redirectUri: string;
  resource: string;
  scopes: string[];
  state: string | null;
  codeChallengeMethod: string;
}

@doc("Request body to approve an OAuth 2.1 + PKCE authorization request.")
model AgentOAuthAuthorizeRequest {
  clientId: string;
  redirectUri: string;
  responseType: string;
  resource: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  scope?: string;
  state?: string;
  allowDelegatedMailboxes?: boolean;
}

@doc("Issued OAuth 2.1 authorization code response (JSON mode).")
model AgentOAuthAuthorizeIssuedResponse {
  code: string;
  redirectUri: string;
  redirectTo: string;
  state: string | null;
  scopes: string[];
}

@doc("OAuth 2.1 authorization_code or refresh_token exchange request.")
model AgentOAuthTokenRequest {
  grant_type: string;
  code?: string;
  redirect_uri?: string;
  client_id?: string;
  resource?: string;
  code_verifier?: string;
  refresh_token?: string;
  scope?: string;
}

@doc("OAuth 2.1 token response (15-min ES256 access JWT + rotating refresh token).")
model AgentOAuthTokenResponse {
  access_token: string;
  token_type: string;
  expires_in: int64;
  refresh_token: string;
  scope: string;
}

@doc("RFC 6749 OAuth error body.")
model AgentOAuthErrorResponse {
  error: string;
  error_description: string;
}

model AgentOAuthAuthorizePreviewOkResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentOAuthAuthorizePreviewResponse;
}

model AgentOAuthAuthorizeIssuedOkResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentOAuthAuthorizeIssuedResponse;
}

model AgentOAuthTokenOkResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentOAuthTokenResponse;
}

model AgentOAuthBadRequestResponse {
  @statusCode statusCode: 400;
  @header("content-type") contentType: "application/json";
  @body body: AgentOAuthErrorResponse;
}

model AgentOAuthUnauthorizedResponse {
  @statusCode statusCode: 401;
  @header("content-type") contentType: "application/json";
  @body body: AgentOAuthErrorResponse;
}

model AgentOAuthForbiddenResponse {
  @statusCode statusCode: 403;
  @header("content-type") contentType: "application/json";
  @body body: AgentOAuthErrorResponse;
}

model AgentMailSearchOkResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentMailSearchResponse;
}

model AgentMailThreadOkResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentMailThreadResponse;
}

model AgentCalendarListOkResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentCalendarListResponse;
}

model AgentCalendarEventOkResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentCalendarEventResponse;
}

model AgentCalendarFreeBusyOkResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentCalendarFreeBusyResponse;
}

model AgentDriveSearchOkResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentDriveSearchResponse;
}

model AgentDriveReadTextOkResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentDriveReadTextResponse;
}

model AgentChatChannelListOkResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentChatChannelListResponse;
}

model AgentChatMessagesOkResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentChatMessagesResponse;
}

model AgentMailAddressInput {
  name?: string;
  email: string;
}

@doc("Create or update a local mail draft (requires mail:write_local; honors grant.allowDelegatedMailboxes for shared mailboxes).")
model AgentMailUpsertDraftRequest {
  draftId?: string;
  mailboxId?: int64;
  to?: AgentMailAddressInput[];
  cc?: AgentMailAddressInput[];
  bcc?: AgentMailAddressInput[];
  subject?: string;
  bodyText?: string;
  inReplyTo?: string;
  references?: string;
}

model AgentMailUpsertDraftResponse {
  draftId: string;
  threadId: string;
  mailboxId: int64;
  subject: string;
  created: boolean;
  state: string;
}

model AgentMailUpsertDraftOkResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentMailUpsertDraftResponse;
}

@doc("Organize messages via read/flag toggles, non-sensitive folders/tags, archive, or snooze (requires mail:write_local; rejects Trash, Spam, and Quarantined).")
model AgentMailOrganizeRequest {
  messageIds: string[];
  mailboxId?: int64;
  markRead?: boolean;
  flagged?: boolean;
  addTags?: string[];
  removeTags?: string[];
  moveToFolder?: string;
  archive?: boolean;
  snoozeUntil?: string;
}

model AgentMailOrganizeResponse {
  mailboxId: int64;
  updatedIds: string[];
  state: string;
}

model AgentMailOrganizeOkResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentMailOrganizeResponse;
}

model AgentCalendarAttendeeInput {
  name?: string;
  email: string;
  role?: string;
}

@doc("Create or update an own non-attendee calendar event (requires calendar:write_local; rejects attendee payloads, existing attendee events, shared calendars, and deletions).")
model AgentCalendarMutateRequest {
  action: string;
  eventId?: string;
  calendarId?: string;
  mailboxId?: int64;
  delegatedFrom?: string;
  title?: string;
  description?: string;
  location?: string;
  start?: string;
  end?: string;
  allDay?: boolean;
  timezone?: string;
  status?: string;
  freeBusyStatus?: string;
  privacy?: string;
  recurrenceRule?: string;
  attendees?: AgentCalendarAttendeeInput[];
}

model AgentCalendarMutateResponse {
  action: string;
  eventId: string;
  calendarId: string;
  state: string;
}

model AgentCalendarMutateOkResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentCalendarMutateResponse;
}

@doc("Create or update a plain-text draft file in a regular Drive space (requires drive:write_local; excludes secure, gxp, chat-bound, and meeting-bound spaces).")
model AgentDriveWriteDraftRequest {
  spaceId?: int64;
  parentId?: int64;
  nodeId?: string;
  name?: string;
  contentType?: string;
  content: string;
  baseVersionId?: string;
  note?: string;
}

model AgentDriveWriteDraftResponse {
  nodeId: string;
  spaceId: int64;
  versionId: string;
  headVersionId: string;
  branchId: string;
  created: boolean;
  conflict: boolean;
  sizeBytes: int64;
  contentType: string;
}

model AgentDriveWriteDraftOkResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentDriveWriteDraftResponse;
}

@tag("Agent")
interface AgentOperations {
  @get
  @route("/api/v1/agent/grants")
  @summary("List AgentGrants owned by the authenticated user")
  listAgentGrants():
    | AgentGrantsOkResponse
    | UnauthorizedProblem
    | ForbiddenProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/api/v1/agent/grants")
  @summary("Mint a new personal AgentGrant (step-up gated, read-only default)")
  createAgentGrant(
    @header("X-Reauth-Token") reauthHeader?: string,
    @body body: CreateAgentGrantRequest,
  ):
    | AgentGrantCreatedResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @patch
  @route("/api/v1/agent/grants/{grantId}")
  @summary("Update or widen an owned AgentGrant (widening requires step-up)")
  updateAgentGrant(
    @path grantId: string,
    @header("X-Reauth-Token") reauthHeader?: string,
    @body body: UpdateAgentGrantRequest,
  ):
    | AgentGrantUpdatedResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @delete
  @route("/api/v1/agent/grants/{grantId}")
  @summary("Revoke an owned AgentGrant immediately")
  revokeAgentGrant(
    @path grantId: string,
  ):
    | AgentGrantRevokedResponse
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @get
  @route("/api/v1/agent/audit")
  @summary("List metadata-only agent audit events for the authenticated user")
  listAgentAudit(
    @query limit?: int32,
  ):
    | AgentAuditOkResponse
    | UnauthorizedProblem
    | ForbiddenProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @get
  @route("/api/v1/agent/me")
  @summary("Inspect authenticated AgentGrant identity and live intersected scopes (ProtocolSurface::Agent)")
  getAgentMe():
    | AgentMeOkResponse
    | UnauthorizedProblem
    | ForbiddenProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @get
  @route("/api/v1/agent/oauth/authorize")
  @summary("Validate OAuth 2.1 + PKCE + RFC 8707 authorization parameters and preview client consent")
  previewAgentOAuthAuthorize(
    @query client_id: string,
    @query redirect_uri: string,
    @query response_type: string,
    @query resource: string,
    @query code_challenge: string,
    @query code_challenge_method: string,
    @query scope?: string,
    @query state?: string,
  ):
    | AgentOAuthAuthorizePreviewOkResponse
    | AgentOAuthBadRequestResponse
    | UnauthorizedProblem
    | AgentOAuthForbiddenResponse
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/api/v1/agent/oauth/authorize")
  @summary("Approve an OAuth 2.1 + PKCE S256 + RFC 8707 authorization request for an authenticated member")
  approveAgentOAuthAuthorize(
    @body body: AgentOAuthAuthorizeRequest,
  ):
    | AgentOAuthAuthorizeIssuedOkResponse
    | AgentOAuthBadRequestResponse
    | UnauthorizedProblem
    | AgentOAuthForbiddenResponse
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/api/v1/agent/oauth/token")
  @summary("Exchange an OAuth 2.1 PKCE authorization_code or rotate a grant-bound refresh_token")
  exchangeAgentOAuthToken(
    @body body: AgentOAuthTokenRequest,
  ):
    | AgentOAuthTokenOkResponse
    | AgentOAuthBadRequestResponse
    | AgentOAuthUnauthorizedResponse
    | AgentOAuthForbiddenResponse
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/api/v1/agent/oauth/register")
  @summary("Reject open Dynamic Client Registration (DCR forbidden; use allowlist or CIMD)")
  rejectAgentOAuthRegister():
    | AgentOAuthForbiddenResponse
    | InternalServerProblem;

  @post
  @route("/api/v1/agent/mail/search")
  @summary("Search mail metadata (Spam/Quarantined excluded, max 25 items, ProtocolSurface::Agent)")
  searchAgentMail(
    @body body: AgentMailSearchRequest,
  ):
    | AgentMailSearchOkResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @get
  @route("/api/v1/agent/mail/threads/{threadId}")
  @summary("Read a mail thread with untrusted-content framing (ProtocolSurface::Agent)")
  getAgentMailThread(
    @path threadId: string,
    @query mailboxId?: int64,
  ):
    | AgentMailThreadOkResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @get
  @route("/api/v1/agent/calendar/list")
  @summary("List calendars and metadata-first events (max 25 items, ProtocolSurface::Agent)")
  listAgentCalendar(
    @query calendarId?: int64,
    @query ownerEmail?: string,
    @query mailboxId?: int64,
    @query after?: string,
    @query before?: string,
    @query query?: string,
    @query limit?: int32,
    @query offset?: int32,
  ):
    | AgentCalendarListOkResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @get
  @route("/api/v1/agent/calendar/events/{eventId}")
  @summary("Get a calendar event with ACL redaction and untrusted-content framing (ProtocolSurface::Agent)")
  getAgentCalendarEvent(
    @path eventId: string,
    @query ownerEmail?: string,
    @query mailboxId?: int64,
  ):
    | AgentCalendarEventOkResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/api/v1/agent/calendar/freebusy")
  @summary("Query free/busy intervals honoring calendar_effective_acl (ProtocolSurface::Agent)")
  queryAgentCalendarFreeBusy(
    @body body: AgentCalendarFreeBusyRequest,
  ):
    | AgentCalendarFreeBusyOkResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/api/v1/agent/drive/search")
  @summary("Search regular unbound Drive nodes metadata-first (max 25 items; excludes secure/gxp/chat-bound/meeting-bound, ProtocolSurface::Agent)")
  searchAgentDrive(
    @body body: AgentDriveSearchRequest,
  ):
    | AgentDriveSearchOkResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @get
  @route("/api/v1/agent/drive/files/{nodeId}/text")
  @summary("Stream and frame plain-text Drive file content (text MIME allowlist, 64 KiB cap, excludes secure/gxp/chat-bound/meeting-bound, ProtocolSurface::Agent)")
  readAgentDriveText(
    @path nodeId: string,
    @query versionId?: int64,
  ):
    | AgentDriveReadTextOkResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @get
  @route("/api/v1/agent/chat/channels")
  @summary("List joined Chat channels metadata-first (max 25 items, federated provenance flags, ProtocolSurface::Agent)")
  listAgentChatChannels(
    @query query?: string,
    @query limit?: int32,
    @query offset?: int32,
  ):
    | AgentChatChannelListOkResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @get
  @route("/api/v1/agent/chat/channels/{channelId}/messages")
  @summary("Read framed Chat channel messages with [EXTERNAL FEDERATED] provenance markers (max 25 items, ProtocolSurface::Agent)")
  readAgentChatMessages(
    @path channelId: string,
    @query beforeSeq?: int64,
    @query aroundSeq?: int64,
    @query limit?: int32,
  ):
    | AgentChatMessagesOkResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/api/v1/agent/mail/drafts")
  @summary("Create or update a local mail draft (requires mail:write_local; honors allowDelegatedMailboxes, ProtocolSurface::Agent)")
  upsertAgentMailDraft(
    @body body: AgentMailUpsertDraftRequest,
  ):
    | AgentMailUpsertDraftOkResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/api/v1/agent/mail/organize")
  @summary("Organize messages via read/flag toggles, non-sensitive folders/tags, archive, or snooze (requires mail:write_local; rejects Trash/Spam/Quarantined, ProtocolSurface::Agent)")
  organizeAgentMail(
    @body body: AgentMailOrganizeRequest,
  ):
    | AgentMailOrganizeOkResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/api/v1/agent/calendar/events")
  @summary("Create or update an own non-attendee calendar event (requires calendar:write_local; rejects attendee inputs, existing attendee events, shared calendars, and deletions, ProtocolSurface::Agent)")
  mutateAgentCalendarEvent(
    @body body: AgentCalendarMutateRequest,
  ):
    | AgentCalendarMutateOkResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/api/v1/agent/drive/drafts")
  @summary("Create or update a plain-text draft file in a regular Drive space (requires drive:write_local; excludes secure/gxp/chat-bound/meeting-bound spaces, ProtocolSurface::Agent)")
  writeAgentDriveDraft(
    @body body: AgentDriveWriteDraftRequest,
  ):
    | AgentDriveWriteDraftOkResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;
}
