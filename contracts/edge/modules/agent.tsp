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
}
