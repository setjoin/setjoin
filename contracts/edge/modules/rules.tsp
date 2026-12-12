import "@typespec/http";
import "@typespec/openapi";
import "../common/problem.tsp";

using TypeSpec.Http;
using TypeSpec.OpenAPI;
using SetjoinEdge.Common;

namespace SetjoinEdge.Rules;

@doc("Where a mail rule executes.")
union RunOn {
  server: "server",
  client: "client",
  both: "both",
}

@doc("How far back a retroactive rule sweep reaches.")
union RetroWindow {
  days90: "90d",
  year1: "1y",
  all: "all",
}

@doc("Accepted retroactive sweep window wire value; empty string defaults server-side to 90d.")
union RetroWindowInput {
  days90: "90d",
  year1: "1y",
  all: "all",
  defaultWindow: "",
}

@doc("Execution status of a retroactive rule sweep job.")
union ApplyJobStatus {
  pending: "pending",
  processing: "processing",
  done: "done",
  failed: "failed",
}

union RuleConditionValue {
  string,
  boolean,
  int64,
  float64,
}

union RuleConditionOperator {
  and: "AND",
  or: "OR",
  not: "NOT",
}

@extension("x-setjoin-strict", true)
@extension("additionalProperties", false)
model RuleConditionLeaf {
  ...Record<never>;
  field: string;
  `op`: string;
  value?: RuleConditionValue;
}

@extension("x-setjoin-strict", true)
@extension("additionalProperties", false)
model RuleConditionGroup {
  ...Record<never>;
  operator?: RuleConditionOperator;
  conditions: RuleConditionNode[];
}

union RuleConditionNode {
  RuleConditionGroup,
  RuleConditionLeaf,
}

union RuleConditionProgram {
  RuleConditionNode[],
  RuleConditionGroup,
  RuleConditionLeaf,
}

@doc("A rule-engine action executed when conditions match.")
@extension("x-setjoin-strict", true)
@extension("additionalProperties", false)
model RuleAction {
  type: string;
  params?: Record<string>;
}

@doc("Only the proposed personal program is required. The primary mailbox comes from the authenticated user.")
@extension("x-setjoin-strict", true)
@extension("additionalProperties", false)
model RuleReplayInput {
  conditions: RuleConditionProgram;
  actions: RuleAction[];
}

model RuleReplayMatch {
  messageId: int64;
  receivedAt: string;
  fromAddr: string;
  subject: string;
}

union RuleProtectionReason {
  replied: "replied",
  marked: "marked",
  trusted: "trusted",
  rescued: "rescued",
}

model ProtectedRuleMatch {
  ...RuleReplayMatch;
  @minItems(1) @maxItems(4) reasons: RuleProtectionReason[];
}

@extension("x-setjoin-strict", true)
@extension("additionalProperties", false)
model RuleReplayResult {
  @minValue(0) @maxValue(1000) totalScanned: int32;
  @minValue(0) @maxValue(1000) matchCount: int32;
  @maxItems(25) sampleMatches: RuleReplayMatch[];
  @minValue(0) @maxValue(1000) hurtCount: int32;
  @maxItems(25) hurtMatches: ProtectedRuleMatch[];
  @doc("Append this NOT group to the top-level conjunction to exclude currently protected mail. Null when no collision was found.")
  suggestedException: RuleConditionGroup | null;
}

@doc("A user-owned personal mail rule.")
model UserRule {
  id: int64;
  mailboxId: int64;
  name: string;
  enabled: boolean;
  priority: int32;
  runOn: RunOn;
  isTransportRule: boolean;
  conditions: RuleConditionProgram | null;
  actions: RuleAction[] | null;
  stopProcessing: boolean;
  createdAt: string;
  updatedAt: string;
}

@doc("Payload to create a personal mail rule.")
@extension("x-setjoin-non-null-optionals", true)
model RuleInput {
  name: string;
  enabled?: boolean;
  @minValue(0) @maxValue(100) priority?: int32;
  runOn?: RunOn;
  conditions: RuleConditionProgram;
  actions: RuleAction[];
  stopProcessing?: boolean;
}

@doc("Omitted fields retain their stored values.")
@extension("x-setjoin-non-null-optionals", true)
model RuleUpdateInput {
  ...OptionalProperties<RuleInput>;
}

@doc("Identifier of a newly created rule.")
model CreateRuleResponse {
  id: int64;
}

@doc("Request body to enqueue a retroactive rule sweep (omitted or empty window defaults to 90d).")
model ApplyRetroRequest {
  window?: RetroWindowInput;
}

@doc("Accepted retroactive rule sweep handle.")
model ApplyRetroResult {
  actionId: string;
  status: string;
}

@doc("Progress and outcome of a retroactive rule sweep.")
model ApplyStatus {
  status: ApplyJobStatus;
  processed?: int64;
  truncated?: boolean;
  totalEstimate?: int64;
}

model RulesListResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: UserRule[];
}

model RuleCreatedResponse {
  @statusCode statusCode: 201;
  @header("content-type") contentType: "application/json";
  @body body: CreateRuleResponse;
}

model RuleNoContentResponse {
  @statusCode statusCode: 204;
}

model ApplyAcceptedResponse {
  @statusCode statusCode: 202;
  @header("content-type") contentType: "application/json";
  @body body: ApplyRetroResult;
}

model ApplyStatusResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: ApplyStatus;
}

@tag("Rules")
interface RulesOperations {
  @get
  @route("/api/settings/rules-list")
  @summary("List personal mail rules for the authenticated user")
  listRules():
    | RulesListResponse
    | UnauthorizedProblem
    | ForbiddenProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/api/settings/rules/replay")
  @summary("Preview a personal rule without changing mail or saving the program")
  @doc("Up to 1,000 newest messages in 90 days, two-second deadline, 64 KiB body. Personal program limits apply.")
  replayRule(@body body: RuleReplayInput): RulesJson<RuleReplayResult> | RulesWriteErrors;

  @post
  @route("/api/settings/rules")
  @summary("Create a personal mail rule")
  createRule(
    @body body: RuleInput,
  ):
    | RuleCreatedResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | PayloadTooLargeProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @put
  @route("/api/settings/rules/{id}")
  @summary("Update a personal mail rule")
  updateRule(
    @path id: int64,
    @body body: RuleUpdateInput,
  ):
    | RuleNoContentResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | PayloadTooLargeProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @delete
  @route("/api/settings/rules/{id}")
  @summary("Delete a personal mail rule")
  deleteRule(
    @path id: int64,
  ):
    | RuleNoContentResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | PayloadTooLargeProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/api/settings/rules/{id}/apply")
  @summary("Enqueue retroactive rule sweep against existing mail")
  applyRuleRetro(
    @path id: int64,
    @body body: ApplyRetroRequest | null,
  ):
    | ApplyAcceptedResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | PayloadTooLargeProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @get
  @route("/api/settings/rules/apply/{actionId}")
  @summary("Poll retroactive rule sweep status (unknown or invalid UUIDs map to 404)")
  getApplyStatus(
    @path @format("uuid") actionId: string,
  ):
    | ApplyStatusResponse
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | ServiceUnavailableProblem;
}

@doc("Lossless update to an already-bound incoming forwarding rule in the authenticated administrator's primary mailbox.")
@extension("x-setjoin-strict", true)
@extension("additionalProperties", false)
model ForwardingEdit {
  address: string;
  keepOriginal: boolean;
  @extension("x-setjoin-opaque-items", true)
  observedActions: RuleAction[];
}

model AdminRule {
  ...OmitProperties<UserRule, "mailboxId">;
  mailboxId?: int64;
  forwardingKeepOriginal?: boolean;
}

@extension("x-setjoin-non-null-optionals", true)
model AdminRuleInput {
  ...RuleInput;
  mailboxId?: int64 | null;
  isTransportRule?: boolean;
}

@extension("x-setjoin-non-null-optionals", true)
model AdminRuleUpdateInput {
  ...RuleUpdateInput;
  mailboxId?: int64 | null;
  isTransportRule?: boolean;
}

@extension("x-setjoin-strict", true)
@extension("additionalProperties", false)
model ForwardingCreate {
  address: string;
  keepOriginal?: boolean;
}

model TemplateBindings is Record<string | null>;

union AdminRuleCreateBody {
  AdminRuleInput,
  ForwardingCreate,
  TemplateBindings,
}

model InstantiatedRuleResponse {
  id: int64;
  name: string;
  category: string;
}

union AdminRuleCreateResult {
  InstantiatedRuleResponse,
  CreateRuleResponse,
}

@doc("Unsaved org-wide transport rule, evaluated without executing any actions.")
@extension("x-setjoin-strict", true)
@extension("additionalProperties", false)
model AdminTransportReplayInput {
  conditions: RuleConditionProgram;
  actions: RuleAction[];
}

model PolicyHurtBreakdown {
  replied: int32;
  marked: int32;
  trusted: int32;
  rescued: int32;
}

model PolicyReplayCounts {
  @maxValue(1000) totalScanned: int32;
  matchCount: int32;
  hurtCount: int32;
  hurtBreakdown: PolicyHurtBreakdown;
}

model AdminRuleMatch {
  messageId: int64;
  receivedAt: string;
  fromAddr: string;
  subject: string;
}

model AdminTransportReplayResult {
  ...PolicyReplayCounts;
  @maxItems(25) sampleMatches: AdminRuleMatch[];
  @maxItems(25) hurtMatches: AdminRuleMatch[];
}

union DlpReplayAction {
  block: "block",
  quarantine: "quarantine",
  warn: "warn",
  notifyAdmin: "notify_admin",
}

@extension("x-setjoin-strict", true)
@extension("additionalProperties", false)
model AdminDlpReplayInput {
  @maxItems(20) regexPatterns: string[];
  @maxItems(100) keywords: string[];
  @minValue(0) @maxValue(1) minConfidence: float64;
  @maxItems(100) blockedFileTypes: string[];
  @minValue(0) maxAttachmentSize: int64;
  action: DlpReplayAction;
}

union DlpReasonKind {
  regex: "regex",
  keywords: "keywords",
  attachmentType: "attachment_type",
  attachmentSize: "attachment_size",
}

model DlpReplayReason {
  reasonKind: DlpReasonKind;
  matchCount: int32;
  hurtCount: int32;
}

@doc("Counts grouped by first matching reason. No samples, text or filenames.")
@extension("x-setjoin-strict", true)
@extension("additionalProperties", false)
model AdminDlpReplayResult {
  ...PolicyReplayCounts;
  @maxItems(4) reasons: DlpReplayReason[];
}

model RuleTemplateParameter {
  key: string;
  label: string;
  type: string;
  required?: boolean;
}

model ResolvedRuleTemplate {
  id: int64;
  name: string;
  category: string;
  conditions: RuleConditionProgram;
  actions: RuleAction[];
  parameters: RuleTemplateParameter[];
}

model RuleTemplate {
  ...ResolvedRuleTemplate;
  description: string;
  isSystem: boolean;
  sortOrder: int32;
  enabled?: boolean;
}

@extension("x-setjoin-non-null-optionals", true)
model RuleTemplateInput {
  name: string;
  description?: string | null;
  category: string;
  conditions: RuleConditionProgram;
  actions: RuleAction[];
  parameters?: RuleTemplateParameter[];
  enabled?: boolean;
  sortOrder?: int32;
}

@extension("x-setjoin-non-null-optionals", true)
model RuleTemplateUpdateInput {
  ...OptionalProperties<RuleTemplateInput>;
}

@extension("x-setjoin-non-null-optionals", true)
model RuleTemplateVisibilityInput {
  userId?: int64 | null;
  hidden?: boolean;
}

model RuleTemplateVisibility {
  userId: int64 | null;
  hidden: boolean;
}

model RulesJson<T> {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: T;
}

model AdminRulesListResponse {
  ...RulesJson<AdminRule[]>;
  @header("x-setjoin-manage-forwarding") manageForwarding?: "true";
}

model AdminRuleCreatedResponse {
  @statusCode statusCode: 201;
  @header("content-type") contentType: "application/json";
  @body body: AdminRuleCreateResult;
}

alias RulesErrors = UnauthorizedProblem | ForbiddenProblem | TooManyRequestsProblem |
  InternalServerProblem | ServiceUnavailableProblem;

alias RulesWriteErrors = RulesErrors | BadRequestProblem | PayloadTooLargeProblem;

@tag("Rules")
interface RuleTemplateOperations {
  @get
  @route("/api/settings/rule-templates")
  listPersonalTemplates(): RulesJson<RuleTemplate[]> | RulesErrors;

  @get
  @route("/api/admin/rule-templates")
  listAdminTemplates(): RulesJson<RuleTemplate[]> | RulesErrors;

  @post
  @route("/api/admin/rule-templates")
  createTemplate(@body body: RuleTemplateInput): RuleCreatedResponse | RulesWriteErrors;

  @get
  @route("/api/admin/rule-templates/{id}")
  getTemplate(@path id: int64): RulesJson<RuleTemplate> | RulesErrors | BadRequestProblem | NotFoundProblem;

  @put
  @route("/api/admin/rule-templates/{id}")
  updateTemplate(@path id: int64, @body body: RuleTemplateUpdateInput):
    RuleNoContentResponse | RulesWriteErrors | NotFoundProblem;

  @delete
  @route("/api/admin/rule-templates/{id}")
  deleteTemplate(@path id: int64): RuleNoContentResponse | RulesWriteErrors;

  @get
  @route("/api/admin/rule-templates/{id}/resolve")
  resolveTemplate(@path id: int64): RulesJson<ResolvedRuleTemplate> | RulesErrors | BadRequestProblem | NotFoundProblem;

  @get
  @route("/api/admin/rule-templates/{id}/visibility")
  listTemplateVisibility(@path id: int64): RulesJson<RuleTemplateVisibility[]> | RulesErrors | BadRequestProblem;

  @post
  @route("/api/admin/rule-templates/{id}/visibility")
  setTemplateVisibility(@path id: int64, @body body: RuleTemplateVisibilityInput | null):
    RuleNoContentResponse | RulesWriteErrors;
}

@tag("Rules")
interface AdminRulesOperations {
  @get
  @route("/api/admin/rules")
  listAdminRules(@query mailboxId?: int64, @query forwarding?: string):
    AdminRulesListResponse | RulesErrors | BadRequestProblem;

  @post
  @route("/api/admin/rules")
  @doc("Select ordinary creation, forwarding=1, or from_template with parameter bindings. The two query modes are mutually exclusive.")
  createAdminRule(@query forwarding?: string, @query from_template?: int64, @body body: AdminRuleCreateBody | null):
    AdminRuleCreatedResponse | RulesWriteErrors | NotFoundProblem;

  @get
  @route("/api/admin/rules/{id}")
  getAdminRule(@path id: int64): RulesJson<AdminRule> | RulesErrors | BadRequestProblem | NotFoundProblem;

  @put
  @route("/api/admin/rules/{id}")
  updateAdminRule(@path id: int64, @body body: AdminRuleUpdateInput):
    RuleNoContentResponse | RulesWriteErrors | NotFoundProblem;

  @delete
  @route("/api/admin/rules/{id}")
  deleteAdminRule(@path id: int64): RuleNoContentResponse | RulesWriteErrors | NotFoundProblem;

  @post
  @route("/api/admin/rules/replay")
  @doc("Global mail.pipeline only. Audit before reading the 1,000 most recent messages in 90 days under a two-second deadline. Maximum request size is 64 KiB.")
  replayAdminTransportRule(@body body: AdminTransportReplayInput):
    RulesJson<AdminTransportReplayResult> | RulesWriteErrors;

  @post
  @route("/api/admin/dlp/replay")
  @doc("Global mail.security only. Audit before reading the same bounded 90-day sample. Maximum request size is 64 KiB. Patterns and terms are limited to 1,000 characters each.")
  replayAdminDlpPolicy(@body body: AdminDlpReplayInput): RulesJson<AdminDlpReplayResult> | RulesWriteErrors;
}

@tag("Rules")
interface AdminForwardingOperations {
  @patch(#{ implicitOptionality: false })
  @route("/api/admin/rules/{id}")
  @summary("Change a forwarding destination or local copy preference")
  editForwarding(@path id: int64, @body body: ForwardingEdit):
    | RuleNoContentResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | PayloadTooLargeProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;
}
