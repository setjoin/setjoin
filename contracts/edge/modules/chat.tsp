import "@typespec/http";
import "../common/problem.tsp";

using TypeSpec.Http;
using SetjoinEdge.Common;

namespace SetjoinEdge.Chat;

enum ChannelChangeKind {
  created,
  updated,
  destroyed,
  pinned,
  unpinned,
  resync,
}

model ChannelChange {
  seq: int64;
  `op`: ChannelChangeKind;
  messageId: int64 | null;
  @doc("Visible message projection. Absent when the message has been removed.")
  message?: Record<unknown>;
}

model ChannelChanges {
  channelId: int64;
  oldState: string;
  newState: string;
  hasMoreChanges: boolean;
  changes: ChannelChange[];
  tombstoneFloorExceeded: boolean;
}

model ChannelResync {
  type: "cannotCalculateChanges";
}

model ChannelResyncResponse {
  @statusCode statusCode: 409;
  @header("content-type") contentType: "application/json";
  @body body: ChannelResync;
}

@tag("Chat")
@route("/api/chat/channels")
interface ChatApi {
  @doc("Page through visible changes in sequence order. A stale cursor requires a fresh channel snapshot.")
  @get
  @route("/{id}/changes")
  changes(
    @path id: int64,
    @doc("Last seen sequence, default zero.")
    @query @minValue(0) since?: int64,
    @doc("Page size, default 200. The server caps it at 1000.")
    @query @minValue(1) limit?: int32,
  ):
    | ChannelChanges
    | BadRequestProblem
    | UnauthorizedProblem
    | ForbiddenProblem
    | NotFoundProblem
    | ChannelResyncResponse
    | TooManyRequestsProblem
    | InternalServerProblem
    | ServiceUnavailableProblem;
}
