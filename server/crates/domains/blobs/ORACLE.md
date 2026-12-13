# Recovery incident list

The public endpoint is `GET /api/recovery/incidents`. The bare GET belongs to
the SPA. The [recovery adapter](../../http-adapters/src/recovery.rs) checks
the verified user and session before data access. Passing the outer guest
and rate-limit checks never authorizes a write.

Run `recovery_incidents::` in `setjoind` target `suite_recovery` using the
[isolated database lane](../../../DOX.md#parallel-full-lane-550). The
[incident tests](../../../bins/setjoind/tests/recovery_incidents.rs) cover
an empty list, an owned incident, a foreign incident, an ignored invalid
limit, guest refusal and the edge budget. Compare the returned identifiers
and expiry with the fixture and check the database after the request.
See the [Blobs contract](DOX.md) for upload, verification and cleanup.
