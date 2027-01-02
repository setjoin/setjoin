import "@typespec/http";
import "@typespec/openapi";
import "../common/problem.tsp";

using TypeSpec.Http;
using TypeSpec.OpenAPI;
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
@extension("additionalProperties", false)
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
@extension("additionalProperties", false)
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
@extension("additionalProperties", false)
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

@extension("additionalProperties", false)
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
@extension("additionalProperties", false)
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

@doc("OAuth 2.1 issues a 15-minute ES256 or ES384 access JWT and a rotating refresh token.")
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

@extension("additionalProperties", false)
model AgentMailAddressInput {
  name?: string;
  email: string;
}

@doc("Create or update a local mail draft (requires mail:write_local; honors grant.allowDelegatedMailboxes for shared mailboxes).")
@extension("additionalProperties", false)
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
@extension("additionalProperties", false)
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

@extension("additionalProperties", false)
model AgentCalendarAttendeeInput {
  name?: string;
  email: string;
  role?: string;
}

@doc("Create, update, or stage a calendar mutation (calendar:write_local for own non-attendee edits; calendar:act stages attendee/shared/delete/cancel mutations for human confirmation).")
@extension("additionalProperties", false)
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
  ttlSeconds?: int32;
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
@extension("additionalProperties", false)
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

@doc("Out-of-band confirmation ticket returned when an agent calls a side-effecting *:act tool.")
model AgentConfirmationRequiredPayload {
  status: "confirmation_required";
  actionId: string;
  toolName: string;
  requiredScope: string;
  summary: string;
  payloadSha256: string;
  expiresAt: string;
  confirmUrl: string;
}

model AgentConfirmationRequiredAcceptedResponse {
  @statusCode statusCode: 202;
  @header("content-type") contentType: "application/json";
  @body body: AgentConfirmationRequiredPayload;
}

@doc("Stage sending an email from an existing draft or immutable inline snapshot for out-of-band human confirmation (requires mail:act; honors allowDelegatedMailboxes).")
@extension("additionalProperties", false)
model AgentMailSendRequest {
  draftId?: string;
  mailboxId?: int64;
  fromEmail?: string;
  to?: AgentMailAddressInput[];
  cc?: AgentMailAddressInput[];
  bcc?: AgentMailAddressInput[];
  subject?: string;
  bodyText?: string;
  inReplyTo?: string;
  references?: string;
  ttlSeconds?: int32;
}

@doc("Stage moving one or more non-Spam/non-Quarantined messages to Trash for out-of-band human confirmation (requires mail:act; honors allowDelegatedMailboxes).")
@extension("additionalProperties", false)
model AgentMailTrashRequest {
  messageIds: string[];
  mailboxId?: int64;
  ttlSeconds?: int32;
}

@doc("Stage granting or updating Drive space or folder membership in a regular unbound space for out-of-band human confirmation (requires drive:act; hard-excludes secure, gxp, chat-bound, and meeting-bound spaces).")
@extension("additionalProperties", false)
model AgentDriveShareRequest {
  spaceId: int64;
  folderNodeId?: string;
  granteeEmail?: string;
  granteeUserId?: int64;
  role: string;
  ttlSeconds?: int32;
}

@doc("Stage moving a file/folder in a regular unbound Drive space to Trash (or permanently destroying an already-trashed node) for out-of-band human confirmation (requires drive:act; hard-excludes secure, gxp, chat-bound, and meeting-bound spaces).")
@extension("additionalProperties", false)
model AgentDriveDeleteRequest {
  nodeId: string;
  spaceId?: int64;
  permanent?: boolean;
  ttlSeconds?: int32;
}

@doc("Stage posting, editing, or deleting a Chat message (including Federated DMs and Federated rooms) for out-of-band human confirmation (requires chat:act).")
@extension("additionalProperties", false)
model AgentChatPostMessageRequest {
  action?: string;
  channelId?: string;
  messageId?: string;
  parentMessageId?: string;
  body?: string;
  ttlSeconds?: int32;
}

@doc("PendingAgentAction status and immutable snapshot projection for polling and human confirmation preview.")
model AgentPendingActionResponse {
  actionId: string;
  agentGrantId: string;
  grantName: string;
  grantRevoked: boolean;
  clientId: string;
  toolName: string;
  requiredScope: string;
  summary: string;
  status: string;
  payload: Record<unknown>;
  payloadSha256: string;
  expiresAt: string;
  createdAt: string;
  decidedAt: string | null;
  resultSummary: Record<unknown> | null;
  errorDetail: string | null;
  agentAccessEnabled?: boolean;
}

model AgentPendingActionOkResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentPendingActionResponse;
}

@doc("List of owned PendingAgentActions and live open pending count for the authenticated user.")
model AgentPendingActionsListResponse {
  actions: AgentPendingActionResponse[];
  pendingCount: int32;
}

model AgentPendingActionsListOkResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentPendingActionsListResponse;
}

@doc("Human confirmation decision on a PendingAgentAction (approve or reject).")
@extension("additionalProperties", false)
model AgentConfirmDecisionRequest {
  decision: "approve" | "reject";
  reason?: string;
}

@doc("Outcome of a human confirmation decision on a PendingAgentAction.")
model AgentConfirmDecisionResponse {
  actionId: string;
  status: string;
  decidedAt: string;
  resultSummary: Record<unknown> | null;
  errorDetail: string | null;
}

model AgentConfirmDecisionOkResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: AgentConfirmDecisionResponse;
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
    | BadRequestProblem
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
  @summary("Create, update, or stage a calendar mutation (200 for local calendar:write_local, 202 confirmation_required for calendar:act, ProtocolSurface::Agent)")
  mutateAgentCalendarEvent(
    @body body: AgentCalendarMutateRequest,
  ):
    | AgentCalendarMutateOkResponse
    | AgentConfirmationRequiredAcceptedResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/api/v1/agent/mail/send")
  @summary("Stage sending an email from a draft or immutable snapshot for human confirmation (requires mail:act, ProtocolSurface::Agent)")
  stageAgentMailSend(
    @body body: AgentMailSendRequest,
  ):
    | AgentConfirmationRequiredAcceptedResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/api/v1/agent/mail/trash")
  @summary("Stage moving messages to Trash for human confirmation (requires mail:act, ProtocolSurface::Agent)")
  stageAgentMailTrash(
    @body body: AgentMailTrashRequest,
  ):
    | AgentConfirmationRequiredAcceptedResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @get
  @route("/api/v1/agent/actions")
  @summary("List PendingAgentActions owned by the authenticated user (ProtocolSurface::Http ONLY)")
  listAgentActions(
    @query status?: string,
    @query limit?: int32,
  ):
    | AgentPendingActionsListOkResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @get
  @route("/api/v1/agent/actions/{actionId}")
  @summary("Poll status of an owned PendingAgentAction (ProtocolSurface::Agent)")
  getAgentActionStatus(
    @path actionId: string,
  ):
    | AgentPendingActionOkResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @get
  @route("/api/v1/agent/confirm/{actionId}")
  @summary("Preview a PendingAgentAction for human out-of-band confirmation (ProtocolSurface::Http ONLY)")
  previewAgentConfirmAction(
    @path actionId: string,
  ):
    | AgentPendingActionOkResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/api/v1/agent/confirm/{actionId}")
  @summary("Approve or reject a PendingAgentAction for human out-of-band confirmation (ProtocolSurface::Http ONLY)")
  decideAgentConfirmAction(
    @path actionId: string,
    @body body: AgentConfirmDecisionRequest,
  ):
    | AgentConfirmDecisionOkResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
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

  @post
  @route("/api/v1/agent/drive/share")
  @summary("Stage granting or updating Drive space or folder membership in a regular unbound space for human confirmation (requires drive:act, excludes secure/gxp/chat-bound/meeting-bound, ProtocolSurface::Agent)")
  stageAgentDriveShare(
    @body body: AgentDriveShareRequest,
  ):
    | AgentConfirmationRequiredAcceptedResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/api/v1/agent/drive/delete")
  @summary("Stage moving a node to Trash or permanently destroying an already-trashed node in a regular unbound Drive space for human confirmation (requires drive:act, excludes secure/gxp/chat-bound/meeting-bound, ProtocolSurface::Agent)")
  stageAgentDriveDelete(
    @body body: AgentDriveDeleteRequest,
  ):
    | AgentConfirmationRequiredAcceptedResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/api/v1/agent/chat/messages")
  @summary("Stage posting, editing, or deleting a Chat message (including Federated DM/room) for human confirmation (requires chat:act, ProtocolSurface::Agent)")
  stageAgentChatMessage(
    @body body: AgentChatPostMessageRequest,
  ):
    | AgentConfirmationRequiredAcceptedResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;
}

@doc("Org-wide Agent Access governance policy including CIMD, TTL caps, and audit retention (#727).")
model AdminAgentOrgPolicy {
  maxScopes: string[];
  allowedClientIds: string[];
  cimdEnabled: boolean;
  cimdAllowedDomains: string[];
  grantDefaultTtlSeconds: int32;
  grantMaxTtlSeconds: int32;
  grantIdleTtlSeconds: int32;
  pendingActionDefaultTtlSeconds: int32;
  pendingActionMaxTtlSeconds: int32;
  auditRetentionDays: int32;
  updatedAt: string;
  updatedBy: int64 | null;
}

@doc("OAuth 2.1 client entry (admin allowlist or cached CIMD metadata).")
model AdminAgentOAuthClient {
  clientId: string;
  clientName: string;
  sourceKind: string;
  redirectUris: string[];
  allowedScopes: string[];
  fetchedAt: string | null;
  expiresAt: string | null;
  revokedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

@doc("Audit policy posture governing agent audit export reason prompts and retention.")
model AdminAgentAuditPolicy {
  level: string;
  reasonRequiredAreas: string[];
  agentAuditRetentionDays: int32;
}

@doc("Overview of organization Agent Access configuration, OAuth clients, and audit posture.")
model AdminAgentOverviewResponse {
  featureEnabled: boolean;
  policy: AdminAgentOrgPolicy;
  clients: AdminAgentOAuthClient[];
  auditPolicy: AdminAgentAuditPolicy;
}

@doc("Request to enable or disable feature.agent_access organization-wide.")
@extension("additionalProperties", false)
model AdminAgentFeatureSetRequest {
  enabled: boolean;
  reason?: string;
}

@doc("Result of toggling feature.agent_access organization-wide.")
model AdminAgentFeatureSetResponse {
  featureEnabled: boolean;
  cancelledPendingActions: int32;
}

@doc("Request to update org-wide Agent Access scopes, CIMD policy, TTL caps, and retention.")
@extension("additionalProperties", false)
model AdminAgentPolicySetRequest {
  maxScopes: string[];
  allowedClientIds?: string[];
  cimdEnabled?: boolean;
  cimdAllowedDomains?: string[];
  grantDefaultTtlSeconds?: int32;
  grantMaxTtlSeconds?: int32;
  grantIdleTtlSeconds?: int32;
  pendingActionDefaultTtlSeconds?: int32;
  pendingActionMaxTtlSeconds?: int32;
  auditRetentionDays?: int32;
  reason?: string;
}

@doc("Result of updating org-wide Agent Access policy.")
model AdminAgentPolicySetResponse {
  policy: AdminAgentOrgPolicy;
  cancelledPendingActions: int32;
}

@doc("Request to add or update an admin-allowlisted OAuth 2.1 client.")
@extension("additionalProperties", false)
model AdminAgentOAuthClientUpsertRequest {
  clientId: string;
  clientName: string;
  redirectUris: string[];
  allowedScopes?: string[];
  reason?: string;
}

@doc("Response containing the updated admin-allowlisted OAuth client.")
model AdminAgentOAuthClientResponse {
  client: AdminAgentOAuthClient;
}

@doc("Request to revoke an OAuth 2.1 client and optionally cascade-revoke its active grants.")
@extension("additionalProperties", false)
model AdminAgentOAuthClientRevokeRequest {
  clientId: string;
  revokeActiveGrants?: boolean;
  reason?: string;
}

@doc("Response summarizing revoked grants and cancelled pending actions for an OAuth client.")
model AdminAgentOAuthClientRevokeResponse {
  clientId: string;
  revokedGrants: int32;
  cancelledPendingActions: int32;
}

@doc("Admin inspection projection of a user AgentGrant within admin reach.")
model AdminAgentGrantItem {
  id: string;
  userId: int64;
  userEmail: string;
  userDisplayName: string;
  name: string;
  clientId: string;
  tokenKind: string;
  tokenPrefix: string | null;
  scopes: string[];
  allowDelegatedMailboxes: boolean;
  pendingActionCount: int32;
  createdAt: string;
  lastUsedAt: string;
  expiresAt: string;
  revokedAt: string | null;
  revokedReason: string | null;
}

@doc("Paginated list of user AgentGrants within admin reach.")
model AdminAgentGrantsResponse {
  grants: AdminAgentGrantItem[];
  total: int64;
  hasMore: boolean;
}

@doc("Optional justification for admin emergency revocation of a user AgentGrant.")
@extension("additionalProperties", false)
model AdminAgentGrantRevokeRequest {
  reason?: string;
}

@doc("Result of admin emergency revocation of a user AgentGrant.")
model AdminAgentGrantRevokeResponse {
  revoked: boolean;
  grantId: string;
  userId: int64;
  cancelledPendingActions: int32;
}

@doc("Metadata-only org-wide agent audit entry within admin reach.")
model AdminAgentAuditEntry {
  id: int64;
  occurredAt: string;
  userId: int64 | null;
  userEmail: string;
  agentGrantId: string | null;
  clientId: string;
  surface: string;
  toolOrAction: string;
  targetType: string | null;
  targetIds: string[];
  outcome: string;
  confirmationId: string | null;
  metadata: Record<unknown>;
}

@doc("Paginated org-wide agent audit query response.")
model AdminAgentAuditResponse {
  entries: AdminAgentAuditEntry[];
  total: int64;
  hasMore: boolean;
  auditPolicy: AdminAgentAuditPolicy;
}

@tag("AdminAgent")
@route("/api/admin/agent")
interface AdminAgentOperations {
  @get
  @route("/overview")
  @summary("Inspect org-wide Agent Access configuration, OAuth client allowlist, and audit retention posture (Http Admin only)")
  getAdminAgentOverview():
    | AdminAgentOverviewResponse
    | UnauthorizedProblem
    | ForbiddenProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @put
  @route("/feature")
  @summary("Toggle feature.agent_access organization-wide; turning OFF immediately cancels open PendingAgentActions")
  setAdminAgentFeature(
    @body body: AdminAgentFeatureSetRequest,
  ):
    | AdminAgentFeatureSetResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @put
  @route("/policy")
  @summary("Update org-wide Agent Access max scopes, CIMD policy, TTL caps, and audit retention; tightening cancels disallowed PendingAgentActions")
  setAdminAgentPolicy(
    @body body: AdminAgentPolicySetRequest,
  ):
    | AdminAgentPolicySetResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/clients")
  @summary("Add or update an admin-allowlisted OAuth 2.1 client for Agent Access")
  upsertAdminAgentOAuthClient(
    @body body: AdminAgentOAuthClientUpsertRequest,
  ):
    | AdminAgentOAuthClientResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/clients/revoke")
  @summary("Revoke an OAuth 2.1 client and optionally revoke all active grants bound to it")
  revokeAdminAgentOAuthClient(
    @body body: AdminAgentOAuthClientRevokeRequest,
  ):
    | AdminAgentOAuthClientRevokeResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @get
  @route("/grants")
  @summary("List user AgentGrants within the caller's admin reach")
  listAdminAgentGrants(
    @query q?: string,
    @query status?: string,
    @query userId?: int64,
    @query limit?: int32,
    @query offset?: int32,
  ):
    | AdminAgentGrantsResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/grants/{grantId}/revoke")
  @summary("Emergency-revoke any user's AgentGrant within admin reach (fails closed immediately and cancels open PendingAgentActions)")
  revokeAdminAgentGrant(
    @path grantId: string,
    @body body?: AdminAgentGrantRevokeRequest,
  ):
    | AdminAgentGrantRevokeResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @get
  @route("/audit")
  @summary("Query org-wide agent_audit_log entries within admin reach and audit_policy retention posture")
  queryAdminAgentAudit(
    @query userId?: int64,
    @query grantId?: string,
    @query clientId?: string,
    @query tool?: string,
    @query outcome?: string,
    @query from?: string,
    @query to?: string,
    @query q?: string,
    @query limit?: int32,
    @query offset?: int32,
  ):
    | AdminAgentAuditResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @get
  @route("/audit/export")
  @summary("Export org-wide agent_audit_log records as JSON or CSV within admin reach and audit_policy posture")
  exportAdminAgentAudit(
    @query userId?: int64,
    @query grantId?: string,
    @query clientId?: string,
    @query tool?: string,
    @query outcome?: string,
    @query from?: string,
    @query to?: string,
    @query q?: string,
    @query format?: string,
    @query reason?: string,
    @query limit?: int32,
    @query offset?: int32,
  ):
    | AdminAgentAuditResponse
    | {
        @statusCode statusCode: 200;
        @header("content-type") contentType: "text/csv";
        @body body: string;
      }
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;
}
