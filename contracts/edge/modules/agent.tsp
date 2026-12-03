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
  @summary("Inspect the authenticated AgentGrant and live intersected scopes (ProtocolSurface::Agent)")
  getAgentMe():
    | AgentMeOkResponse
    | UnauthorizedProblem
    | ForbiddenProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;
}
