# F04 eDiscovery (#289)

The [eDiscovery tests](../../../bins/setjoind/tests/ediscovery/mod.rs) send
real HTTP requests to a local Setjoin host. Use a disposable PostgreSQL schema
with owner, app, direct and worker connections configured as described in
[the verification guide](../../../../docs/guides/VERIFICATION_COMMANDS.md).
From `server/`, run the group with the database test wrapper.

```sh
REQUIRE_DB=1 cargo nextest run --locked --profile lane -p setjoind --test suite_chat ediscovery::
```

Run `sql/tests/rust_compliance.pg` for reducer checks. The `suite_chat` test
`compliance_routes::every_f04_route_has_exactly_one_owner` compares the
compiled edge registrations with the 39 public HTTP fixture routes.
Twelve routes belong to eDiscovery.

| Surface | Public checks |
| --- | --- |
| Case list and detail | Domain-scoped denial, invalid or ignored query, missing case, nullable description, large JSON, search counts, ordering and HEAD |
| Create, update and delete | Verified actor, extra identity field, malformed or ambiguous JSON, empty and cleared fields, closed cases, repeats and associated searches |
| Close and associate | Reason, mandatory audit, repeat, closed or missing case, search association and foreign key rejection |
| Hold and release | Changed flags, duplicate, empty, null and missing IDs, repeated requests, update and audit rollback, unchanged JMAP state and notifications |
| Search start | Keyword, sender, date and mailbox filters, Boolean KQL, grouping, negation, depth, length, quotes, NUL and trailing operators, final asynchronous status and result bindings |
| Search read | Completed, bound results only, nullable fields and results, invalid stored KQL and exact signed 64-bit mailbox IDs |
| Export | Active case, completed coverage, audit failure, canonical ID digest and count, duplicates, malformed IDs, PST 501, raw, binary, large and missing objects, GET and HEAD |

The tests check each request, including the first request of a repeat and the
GET paired with a HEAD. They compare scoped database rows before and after,
verify the audit chain, require unchanged operation receipts and listen for
notifications. A domain-scoped principal gets an audited 403 before dispatch.
Eight tests interrupt COMMIT before delivery or before acknowledgement.
Each requires 503 without an operation ID, then checks the caller's case list
and issues a distinct update on a fresh connection. A 503 for export leaves
storage untouched.

The signed object peer verifies requests against the fixture bytes. The MBOX
check reconstructs custody headers and message content from case, message and
object inputs. An early object failure returns a 500 problem. A later failure,
injected after the HTTP client has received over 2 KiB, must interrupt the body.
WORM checks include timeout, slowdown, two region changes,
terminal denial, release and disabled upload. The local authentication probe
receives no traffic for any of the twelve application routes.
