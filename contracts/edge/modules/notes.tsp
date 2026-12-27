import "@typespec/http";
import "../common/problem.tsp";

using TypeSpec.Http;
using SetjoinEdge.Common;

namespace SetjoinEdge.Notes;

enum NoteRole {
  owner,
  editor,
  viewer,
}

model NotePermissions {
  canEdit: boolean;
  canManage: boolean;
  canDownloadAttachments: boolean;
  canAddAttachments: boolean;
}

model NoteAccess {
  role: NoteRole;
  isShared: boolean;
  permissions: NotePermissions;
  memberScopeId: string | null;
  aclVersion: string;
}

model NoteAuthor {
  displayName: string;
  isMe: boolean;
}

model NoteAttribution {
  createdBy: NoteAuthor | null;
  updatedBy: NoteAuthor | null;
}

model NoteMember {
  userId: string;
  displayName: string | null;
  role: "viewer" | "editor";
  canDownloadAttachments: boolean;
}

model NoteMemberList {
  members: NoteMember[];
  aclVersion: string;
  @doc("Strong If-Match value including quotes, acl-N.")
  etag: string;
}

model SetNoteMemberRequest {
  userId: string;
  role: "viewer" | "editor";
  canDownloadAttachments: boolean;
  expectedAclVersion: string;
}

model NoteAttachment {
  id: string;
  filename: string;
  contentType: string;
  sizeBytes: int64;
  uploadedBy: NoteAuthor | null;
  canRemove: boolean;
  @doc("Caller-specific path selector. Every download also requires current authorization.")
  generation: string;
}

model NoteAttachmentList {
  attachments: NoteAttachment[];
  revision: int64;
  @doc("Strong If-Match value including quotes, page-N.")
  etag: string;
}

model NoteShareConfirmation {
  confirmed: true;
  sourceRevision: int64;
  expectedAclVersion: string;
  attachmentIds: string[];
}

model CreateAttachedPageRequest {
  metadata: HttpPart<{ title: string; content: Record<unknown> }>;
  files: HttpPart<bytes>[];
}

model AddNoteAttachmentsRequest {
  metadata: HttpPart<{baseRevision: int64}>;
  files: HttpPart<bytes>[];
}

model NoteDownload {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/octet-stream";
  @header("cache-control") cacheControl: string;
  @header("content-disposition") contentDisposition: string;
  @body body: bytes;
}

@doc("Single octet-stream range or multipart/byteranges with a server-generated boundary.")
model NotePartialDownload {
  @statusCode statusCode: 206;
  @header("content-type") contentType: "*/*";
  @header("cache-control") cacheControl: string;
  @header("content-range") contentRange?: string;
  @body body: bytes;
}

@error
model NoteInvalidRange {
  @statusCode statusCode: 416;
  @header("cache-control") cacheControl: string;
  @header("content-range") contentRange: string;
}

@doc("One standard notebook accessible to the authenticated user.")
model NoteNotebook {
  ...NoteAccess;
  id: string;
  title: string;
  kind: string;
  sectionCount: int64;
}

@doc("Notes notebook list projection (`GET /api/notes/notebooks`). Quick notebooks are hidden.")
model NoteNotebookList {
  notebooks: NoteNotebook[];
}

@doc("Notebook/section/page tree projection. Sections carry pages in server order.")
model NoteTree {
  notebook: { ...NoteAccess; id: string; title: string; kind: string; };
  sections: NoteTreeSection[];
}

model NoteTreeSection {
  id: string;
  title: string;
  treeVersion: int64;
  pages: NoteTreePage[];
}

model NoteTreePage {
  ...NoteAttribution;
  id: string;
  title: string;
  revision: int64;
}

@doc("Search hit summary. Contains no mail source data.")
model NotePageSummary {
  ...NoteAccess;
  pageId: string;
  notebookId: string;
  sectionId: string;
  parentPageId: string | null;
  title: string;
  snippet?: string;
  createdAt: string;
  updatedAt: string;
  revision: int64;
  categories: string[];
  color: string | null;
  conflictOfPageId: string | null;
  containerKind: string;
}

@doc("Authorized live-resolved zero-copy mail reference or tombstone. Both states carry the note-side reference id so tombstones remain detachable.")
model NoteMailRef {
  id: string;
  state: "available" | "inaccessible";
  mailboxId?: int64;
  messageId?: int64;
  receivedAt?: string;
  subject?: string | null;
  fromAddr?: string;
  fromName?: string | null;
  snippet?: string;
}

@doc("Quick-note card projection with live-resolved mail references.")
model NoteQuickItem {
  pageId: string;
  notebookId: string;
  sectionId: string;
  title: string;
  snippet?: string;
  content: Record<unknown>;
  contentSchemaVersion: int32;
  revision: int64;
  categories: string[];
  color: string | null;
  createdAt: string;
  updatedAt: string;
  mailRefs: NoteMailRef[];
  importOrigin?: ImportOrigin;
}

@doc("Quick-notes list result page.")
model NoteQuickList {
  items: NoteQuickItem[];
  nextCursor?: string;
}

@doc("Authorized same-source search result page.")
model NoteSearchResult {
  items: NotePageSummary[];
  nextCursor?: string;
}

@doc("Full page projection including canonical v1 content.")
model NotePage {
  ...NoteAccess;
  ...NoteAttribution;
  id: string;
  notebookId: string;
  sectionId: string;
  parentPageId: string | null;
  position: int64;
  title: string;
  content: Record<unknown>;
  contentSchemaVersion: int32;
  revision: int64;
  treeVersion: int64;
  createdAt: string;
  updatedAt: string;
  categories: string[];
  color: string | null;
  conflictOfPageId: string | null;
  conflictBaseRevision: int64 | null;
  copiedFromPageId: string | null;
  containerKind: string;
  mailRefs: NoteMailRef[];
  importOrigin?: ImportOrigin;
}

@doc("Reducer outcome payload for Notes mutations and conflict copies.")
model NoteMutation {
  aclVersion?: string;
  memberScopeId?: string;
  attachmentIds?: string[];
  outcome: string;
  id?: string;
  pageId?: string;
  refId?: string;
  notebookId?: string;
  sectionId?: string;
  parentPageId?: string | null;
  position?: int64;
  revision?: int64;
  currentRevision?: int64;
  conflictCopyId?: string;
  conflictCopyRevision?: int64;
  conflictOfPageId?: string;
  conflictBaseRevision?: int64;
  deletedCount?: int64;
  sourceTreeVersion?: int64;
  targetTreeVersion?: int64;
  title?: string;
  copiedFromPageId?: string;
  kind?: string;
  isDefault?: boolean;
  treeVersion?: int64;
  updatedAt?: string;
}

model NoteMutationResponse {
  @statusCode statusCode: 200;
  @header("content-type") contentType: "application/json";
  @body body: NoteMutation;
}

model NoteCreatedResponse {
  @statusCode statusCode: 201;
  @header("content-type") contentType: "application/json";
  @body body: NoteMutation;
}

model NoContentResponse {
  @statusCode statusCode: 204;
}

model CreateNotebookRequest {
  isShared?: boolean;
  title: string;
}

model RenameRequest {
  title: string;
}

model CreatePageRequest {
  title?: string;
  content?: Record<unknown>;
  parentPageId?: string | null;
  beforePageId?: string | null;
  afterPageId?: string | null;
}

model SavePageRequest {
  baseRevision: int64;
  title: string;
  content: Record<unknown>;
  categories: string[];
  color: string | null;
}

model MovePageRequest {
  targetSectionId: string;
  targetParentPageId?: string | null;
  beforePageId?: string | null;
  afterPageId?: string | null;
  expectedTreeVersion?: int64;
  expectedSourceTreeVersion?: int64;
  expectedTargetTreeVersion?: int64;
}

model CopyPageRequest {
  share?: NoteShareConfirmation;
  targetSectionId: string;
  targetParentPageId?: string | null;
  title?: string | null;
}

model CreateQuickPageRequest {
  title?: string;
  content?: Record<unknown>;
  categories?: string[];
  color?: string | null;
}

model QuickPageFromMailRequest {
  mailboxId: int64;
  messageId: int64;
  receivedAt: string;
  title?: string;
  content?: Record<unknown>;
  categories?: string[];
  color?: string | null;
}

model AttachMailRefRequest {
  mailboxId: int64;
  messageId: int64;
  receivedAt: string;
}

model ImportOrigin {
  source: "outlook";
  sourceCreatedAt: string | null;
  sourceModifiedAt: string | null;
  lastImportedRevision: int64;
  lastImportBatchId: string | null;
}

@doc("Outlook source identity and canonical Notes v1 content. Missing identity and invalid records are quarantined. Mail references are forbidden.")
model ImportRecord {
  sourceAccountKey?: string;
  sourceItemId?: string;
  sourceCreatedAt?: string | null;
  sourceModifiedAt?: string | null;
  title?: string;
  content?: Record<unknown>;
  categories?: string[];
  color?: string | null;
}

@doc("Up to 2 MiB. A section target requires both IDs. Quick Notes takes neither.")
model ImportPackage {
  targetMode: "quick_notes" | "section";
  targetNotebookId?: string;
  targetSectionId?: string;
  @minItems(1) @maxItems(500) items: ImportRecord[];
}

model ImportCancel { expectedRevision: int64; }
model ImportRun {
  expectedRevision: int64;
  @minValue(1) @maxValue(50) limit?: int32;
}
model ImportCorrection {
  expectedRevision: int64;
  record: ImportRecord;
}
model ImportResolution {
  expectedRevision: int64;
  resolution: "keep_existing" | "apply_update" | "save_as_copy";
  @doc("Required for apply_update. Omit for keep_existing and save_as_copy.")
  @minValue(1)
  expectedPageRevision?: int64;
}

model ImportResult {
  batchId: string;
  revision: int64;
  status: string;
  outcome: string;
  itemId?: string;
  itemRevision?: int64;
  pageId?: string;
}

model ImportCreated {
  @statusCode statusCode: 201;
  @body body: ImportResult;
}

model ImportBatch {
  batchId: string;
  revision: int64;
  status: string;
  targetMode: string;
  targetNotebookId: string | null;
  targetSectionId: string | null;
  packageSha256: string;
  totalItems: int32;
  importedCount: int32;
  duplicateCount: int32;
  conflictCount: int32;
  invalidCount: int32;
  skippedCount: int32;
  resolvedCount: int32;
  pendingCount: int32;
  rawBytesTotal: int32;
  createdAt: string;
  updatedAt: string;
}

model ImportBatchList {
  items: ImportBatch[];
  nextCursor: string | null;
}

model ImportItem {
  itemId: string;
  ordinal: int32;
  revision: int64;
  state: string;
  reason: string | null;
  pageId: string | null;
  pageRevision: int64 | null;
  diffSummary: Record<unknown> | null;
  rawPayload: unknown;
}

model ImportItemList {
  items: ImportItem[];
  nextCursor: int32 | null;
}

@tag("Notes")
@route("/api/notes")
interface NotesOperations {
  @get @route("/notebooks/{id}/members")
  listMembers(@path id: string):
    | NoteMemberList | BadRequestProblem | UnauthorizedProblem | ForbiddenProblem
    | NotFoundProblem | TooManyRequestsProblem | InternalServerProblem | ServiceUnavailableProblem;

  @post @route("/notebooks/{id}/members")
  setMember(
    @path id: string,
    @header("Idempotency-Key") idempotencyKey: string,
    @body body: SetNoteMemberRequest,
  ):
    | NoteMutationResponse | BadRequestProblem | UnauthorizedProblem | ForbiddenProblem
    | NotFoundProblem | ConflictProblem | PreconditionFailedProblem
    | TooManyRequestsProblem | InternalServerProblem | ServiceUnavailableProblem;

  @delete @route("/notebooks/{id}/members/{userId}")
  revokeMember(
    @path id: string, @path userId: string,
    @header("Idempotency-Key") idempotencyKey: string,
    @header("If-Match") ifMatch: string,
  ):
    | NoContentResponse | BadRequestProblem | UnauthorizedProblem | ForbiddenProblem
    | NotFoundProblem | ConflictProblem | PreconditionFailedProblem
    | TooManyRequestsProblem | InternalServerProblem | ServiceUnavailableProblem;

  @get @route("/{pageId}/attachments")
  listAttachments(@path pageId: string):
    | NoteAttachmentList | BadRequestProblem | UnauthorizedProblem | ForbiddenProblem
    | NotFoundProblem | TooManyRequestsProblem | InternalServerProblem | ServiceUnavailableProblem;

  @doc("Add one to eight files, 100 MiB total, in one page revision.")
  @post @route("/{pageId}/attachments")
  addAttachments(
    @path pageId: string,
    @header("Idempotency-Key") idempotencyKey: string,
    @multipartBody body: AddNoteAttachmentsRequest,
  ):
    | NoteMutationResponse | BadRequestProblem | UnauthorizedProblem | ForbiddenProblem
    | NotFoundProblem | ConflictProblem | PreconditionFailedProblem | PayloadTooLargeProblem
    | TooManyRequestsProblem | InternalServerProblem | ServiceUnavailableProblem;

  @delete @route("/{pageId}/attachments/{attachmentId}")
  removeAttachment(
    @path pageId: string, @path attachmentId: string,
    @header("Idempotency-Key") idempotencyKey: string,
    @header("If-Match") ifMatch: string,
  ):
    | NoContentResponse | BadRequestProblem | UnauthorizedProblem | ForbiddenProblem
    | NotFoundProblem | ConflictProblem | PreconditionFailedProblem
    | TooManyRequestsProblem | InternalServerProblem | ServiceUnavailableProblem;

  @get @route("/{pageId}/attachments/{attachmentId}/content/{generation}")
  downloadAttachment(
    @path pageId: string, @path attachmentId: string, @path generation: string,
    @header("Range") range?: string,
  ):
    | NoteDownload | NotePartialDownload | NoteInvalidRange
    | BadRequestProblem | UnauthorizedProblem | ForbiddenProblem | NotFoundProblem
    | TooManyRequestsProblem | InternalServerProblem | ServiceUnavailableProblem;

  @doc("Publish a complete page with one to eight files, 100 MiB total.")
  @post @route("/sections/{id}/pages-with-attachments")
  createAttachedPage(
    @path id: string,
    @header("Idempotency-Key") idempotencyKey: string,
    @multipartBody body: CreateAttachedPageRequest,
  ):
    | NoteCreatedResponse | BadRequestProblem | UnauthorizedProblem | ForbiddenProblem
    | NotFoundProblem | ConflictProblem | PayloadTooLargeProblem
    | TooManyRequestsProblem | InternalServerProblem | ServiceUnavailableProblem;

  @post
  @route("/imports")
  importBatchCreate(
    @header("Idempotency-Key") idempotencyKey: string,
    @body body: ImportPackage,
  ):
    | ImportCreated
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | PayloadTooLargeProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @get
  @route("/imports")
  importBatchesList(
    @query limit?: int32,
    @query cursor?: string,
  ):
    | ImportBatchList
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @get
  @route("/imports/{batchId}")
  importBatchGet(
    @path batchId: string,
  ):
    | ImportBatch
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/imports/{batchId}/run")
  importBatchRun(
    @path batchId: string,
    @header("Idempotency-Key") idempotencyKey: string,
    @body body: ImportRun,
  ):
    | ImportResult
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | PayloadTooLargeProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/imports/{batchId}/cancel")
  importBatchCancel(
    @path batchId: string,
    @header("Idempotency-Key") idempotencyKey: string,
    @body body: ImportCancel,
  ):
    | ImportResult
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | PayloadTooLargeProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @get
  @route("/imports/{batchId}/items")
  importItemsList(
    @path batchId: string,
    @query state?: string,
    @query limit?: int32,
    @query cursor?: int32,
  ):
    | ImportItemList
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @patch
  @route("/imports/{batchId}/items/{itemId}")
  importItemCorrect(
    @path batchId: string,
    @path itemId: string,
    @header("Idempotency-Key") idempotencyKey: string,
    @body body: ImportCorrection,
  ):
    | ImportResult
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | PayloadTooLargeProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @post
  @route("/imports/{batchId}/items/{itemId}/resolve")
  importItemResolve(
    @path batchId: string,
    @path itemId: string,
    @header("Idempotency-Key") idempotencyKey: string,
    @body body: ImportResolution,
  ):
    | ImportResult
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | PayloadTooLargeProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @doc("List the caller's standard notebooks. Quick-notes containers are hidden.")
  @get
  @route("/notebooks")
  listNotebooks():
    | NoteNotebookList
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @doc("Create a standard notebook. Requires Idempotency-Key.")
  @post
  @route("/notebooks")
  createNotebook(
    @header("Idempotency-Key") idempotencyKey: string,
    @body body: CreateNotebookRequest,
  ):
    | NoteCreatedResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @doc("Rename a standard notebook. Requires Idempotency-Key.")
  @patch
  @route("/notebooks/{id}")
  renameNotebook(
    @path id: string,
    @header("Idempotency-Key") idempotencyKey: string,
    @body body: RenameRequest,
  ):
    | NoteMutationResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @doc("Delete an empty standard notebook. Requires Idempotency-Key.")
  @delete
  @route("/notebooks/{id}")
  deleteNotebook(
    @path id: string,
    @header("Idempotency-Key") idempotencyKey: string,
  ):
    | NoContentResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @doc("Create a section in a standard notebook. Requires Idempotency-Key.")
  @post
  @route("/notebooks/{id}/sections")
  createSection(
    @path id: string,
    @header("Idempotency-Key") idempotencyKey: string,
    @body body: RenameRequest,
  ):
    | NoteCreatedResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @doc("Read the standard notebook tree (sections and ordered page summaries).")
  @get
  @route("/notebooks/{id}/tree")
  getTree(
    @path id: string,
  ):
    | NoteTree
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @doc("Rename a standard section. Requires Idempotency-Key.")
  @patch
  @route("/sections/{id}")
  renameSection(
    @path id: string,
    @header("Idempotency-Key") idempotencyKey: string,
    @body body: RenameRequest,
  ):
    | NoteMutationResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @doc("Delete an empty standard section. Requires Idempotency-Key.")
  @delete
  @route("/sections/{id}")
  deleteSection(
    @path id: string,
    @header("Idempotency-Key") idempotencyKey: string,
  ):
    | NoContentResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @doc("Create a page in a standard section. Requires Idempotency-Key.")
  @post
  @route("/sections/{id}/pages")
  createPage(
    @path id: string,
    @header("Idempotency-Key") idempotencyKey: string,
    @body body: CreatePageRequest,
  ):
    | NoteCreatedResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | PayloadTooLargeProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @doc("Search the caller's authorized Notes by title and body-derived text, or by category.")
  @get
  @route("/search")
  searchNotes(
    @query q?: string,
    @query notebookId?: string,
    @query sectionId?: string,
    @query category?: string,
    @query limit?: int32,
    @query cursor?: string,
  ):
    | NoteSearchResult
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @doc("List the caller's quick notes with live-resolved mail references.")
  @get
  @route("/quick")
  listQuickNotes(
    @query category?: string,
    @query limit?: int32,
    @query cursor?: string,
  ):
    | NoteQuickList
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @doc("Create a quick note in the caller's protected quick-notes container. Requires Idempotency-Key.")
  @post
  @route("/quick")
  createQuickPage(
    @header("Idempotency-Key") idempotencyKey: string,
    @body body: CreateQuickPageRequest,
  ):
    | NoteCreatedResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | PayloadTooLargeProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @doc("Create a quick note linked to a live-authorized email, or return the existing linked page (outcome='existing'). Requires Idempotency-Key.")
  @post
  @route("/quick/from-mail")
  createQuickPageFromMail(
    @header("Idempotency-Key") idempotencyKey: string,
    @body body: QuickPageFromMailRequest,
  ):
    | NoteMutationResponse
    | NoteCreatedResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | PayloadTooLargeProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @doc("Look up the caller's note linked to a live-authorized email. Returns 404 when unlinked or unauthorized.")
  @get
  @route("/by-mail")
  getPageByMail(
    @query mailboxId: int64,
    @query messageId: int64,
    @query receivedAt: string,
  ):
    | NotePage
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @doc("Attach a live-authorized zero-copy email reference to a page. Requires Idempotency-Key.")
  @post
  @route("/{pageId}/mail-refs")
  attachMailRef(
    @path pageId: string,
    @header("Idempotency-Key") idempotencyKey: string,
    @body body: AttachMailRefRequest,
  ):
    | NoteMutationResponse
    | NoteCreatedResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @doc("Detach a mail reference (including an inaccessible tombstone) by its note-side reference id. Requires Idempotency-Key.")
  @delete
  @route("/{pageId}/mail-refs/{refId}")
  detachMailRef(
    @path pageId: string,
    @path refId: string,
    @header("Idempotency-Key") idempotencyKey: string,
  ):
    | NoteMutationResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @doc("Read one page with its canonical content and revision.")
  @get
  @route("/{pageId}")
  getPage(
    @path pageId: string,
  ):
    | NotePage
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @doc("Save a full page snapshot. Stale baseRevision returns 409 with a conflict copy.")
  @patch
  @route("/{pageId}")
  savePage(
    @path pageId: string,
    @header("Idempotency-Key") idempotencyKey: string,
    @body body: SavePageRequest,
  ):
    | NoteMutationResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | PayloadTooLargeProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @doc("Move, reorder or reparent a page with expected tree versions. Requires Idempotency-Key.")
  @post
  @route("/{pageId}/move")
  movePage(
    @path pageId: string,
    @header("Idempotency-Key") idempotencyKey: string,
    @body body: MovePageRequest,
  ):
    | NoteMutationResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @doc("Copy one page into a standard section as a new revision-1 page. Requires Idempotency-Key.")
  @post
  @route("/{pageId}/copy")
  copyPage(
    @path pageId: string,
    @header("Idempotency-Key") idempotencyKey: string,
    @body body: CopyPageRequest,
  ):
    | PreconditionFailedProblem
    | NoteCreatedResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;

  @doc("Delete a page and its subtree. Requires Idempotency-Key.")
  @delete
  @route("/{pageId}")
  deletePage(
    @path pageId: string,
    @header("Idempotency-Key") idempotencyKey: string,
  ):
    | NoteMutationResponse
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ConflictProblem
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;
}
