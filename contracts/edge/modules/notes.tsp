import "@typespec/http";
import "../common/problem.tsp";

using TypeSpec.Http;
using SetjoinEdge.Common;

namespace SetjoinEdge.Notes;

@doc("One Notes notebook owned by the authenticated user.")
model NoteNotebook {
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
  notebook: Record<unknown>;
  sections: Record<unknown>[];
}

@doc("Search hit summary. Contains no mail source data.")
model NotePageSummary {
  pageId: string;
  notebookId: string;
  sectionId: string;
  parentPageId: string | null;
  title: string;
  snippet?: string;
  updatedAt: string;
  revision: int64;
  conflictOfPageId: string | null;
  containerKind: string;
}

@doc("Authorized same-source search result page.")
model NoteSearchResult {
  items: NotePageSummary[];
  nextCursor?: string;
}

@doc("Full page projection including canonical v1 content.")
model NotePage {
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
}

@doc("Reducer outcome payload for Notes mutations and conflict copies.")
model NoteMutation {
  outcome: string;
  id?: string;
  pageId?: string;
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
  targetSectionId: string;
  targetParentPageId?: string | null;
  title?: string | null;
}

@tag("Notes")
@route("/api/notes")
interface NotesOperations {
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

  @doc("Search the caller's authorized Notes by title and body-derived text.")
  @get
  @route("/search")
  searchNotes(
    @query q: string,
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
