import "@typespec/http";
import "@typespec/openapi";
import "../common/problem.tsp";

using TypeSpec.Http;
using TypeSpec.OpenAPI;
using SetjoinEdge.Common;

namespace SetjoinEdge.StageB;

alias Denial = UnauthorizedProblem | ForbiddenProblem | NotFoundTextResponse
  | TooManyRequestsProblem | ServiceUnavailableProblem;

@extension("x-setjoin-strict", true)
@extension("additionalProperties", false)
model PdfRender {
  ...Record<never>;
  `op`: "render";
  @minValue(1) @maxValue(10000) page: uint32;
  @minValue(36) @maxValue(600) dpi: uint32;
  @minValue(1) @maxValue(4096) width: uint32;
  @minValue(1) @maxValue(4096) height: uint32;
}

@extension("x-setjoin-strict", true)
@extension("additionalProperties", false)
model PdfRedactedCopy {
  ...Record<never>;
  `op`: "save_redacted_copy";
  @pattern("^[0-9a-f]{64}$") copy_sha256: string;
}

@post
@route("/api/pdfset/{space}/{node}/{version}")
@doc("Render an RGBA8 tile or publish an audited copy of a granted Drive version. Disabled by default.")
op pdfSet(@path space: int64, @path node: int64, @path version: int64,
  @body command: PdfRender | PdfRedactedCopy):
  | { @statusCode statusCode: 200; @header contentType: "application/octet-stream"; @body tile: bytes; }
  | EmptyCreatedResponse | Denial
  | { @statusCode statusCode: 400 | 403 | 408 | 413 | 422 | 502 | 504; };

alias Qualification = "disabled" | "shadow" | "canary" | "enabled";

model SidecarState {
  state: Qualification;
  digest: string | null;
  revision: uint64;
}

model SidecarEntry {
  ...SidecarState;
  app_id: string;
  repo: string;
  license: string;
  tier: string;
  server_eligible: boolean;
  forbidden_dep_classes: string[];
  qualification_status: "qualified" | "unqualified";
}

@extension("x-setjoin-strict", true)
@extension("additionalProperties", false)
model SidecarUpdate {
  ...Record<never>;
  state: Qualification;
  expected_revision: uint64;
  digest?: string | null;
}

@route("/api/admin/domains/{domain}/sidecars")
interface SidecarAdmin {
  @get list(@path domain: int64): SidecarEntry[] | Denial | BadRequestProblem;
  @get @route("/{app}") read(@path domain: int64, @path app: string):
    SidecarEntry | Denial | BadRequestProblem | UnprocessableEntityProblem;
  @put @route("/{app}") update(@path domain: int64, @path app: string,
    @body command: SidecarUpdate, @header("X-Audit-Reason") reason?: string):
    SidecarState | Denial | BadRequestProblem | ConflictProblem | UnprocessableEntityProblem;
}

@extension("x-setjoin-strict", true)
@extension("additionalProperties", false)
model PstBatchOptions {
  ...Record<never>;
  dry_run?: boolean = true;
  @minValue(1) @maxValue(50) batch_size?: int32 = 50;
}

model PstPreview {
  imports: uint64;
  duplicates: uint64;
  corrupt: uint64;
}

model PstBatchReport {
  imported: uint64;
  skipped_duplicate: uint64;
  quarantined_corrupt: uint64;
  pending: uint64;
  preview: PstPreview | null;
}

@post
@route("/api/admin/mailboxes/{id}/pst-import/{job}")
@doc("Preview or apply a batch from an existing server-pinned PST job. Counts exclude preview results.")
op runPstImport(@path id: int64, @path job: int64, @body options: PstBatchOptions):
  PstBatchReport | Denial | BadRequestProblem | ConflictProblem | UnprocessableEntityProblem;
