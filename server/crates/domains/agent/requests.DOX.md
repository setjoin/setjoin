# Agent HTTP requests and confirmation

## Agent request and error contracts

The [Agent HTTP adapter](../../admin-adapters/src/agent.rs) reads at most
1 MiB. REST commands follow the [Edge models](../../../../contracts/edge/modules/agent.tsp).
Use named objects with exact field names, including each address and attendee.
Optional fields may be null. Duplicate decoded names, invalid Unicode, trailing
JSON, malformed form escapes and repeated query filters fail before dispatch
to the command. Numeric filters must fit their declared integer types.

OAuth consent accepts the browser's camelCase names and the OAuth snake_case
names. Send each parameter once across both spellings. OAuth extensions and
MCP metadata remain open. MCP checks the complete JSON document and requires
a named object when `arguments` is supplied. Each tool accepts only its own
fields, once across snake_case, camelCase and shorthand aliases. Omit unused
arguments. Supplied values must match the tool type, including every array
member and each named address or attendee. Integer fields require JSON
integers within the target range. ID fields supporting decimal strings
also check the positive signed 64-bit range. Check pagination, list bounds
and enumerated choices before dispatch. Supplied timestamps, including
calendar aliases, must pass strict RFC 3339 parsing before handler entry. Invalid fields return a tool
`invalid_arguments` error. Non-object arguments return JSON-RPC `-32602`.

REST errors use the shared [HTTP problem response](../../http-wire/DOX.md).
Step-up challenges retain `required_factors`. Keep backend diagnostics out
of public errors. Ordinary grant, consent, stage, rejection and administrative
writes report an uncertain outcome without an operation ID. Keep the HTTP
request ID and the MCP JSON-RPC ID for correlation.

### Confirmation outcomes

The [claim reducer](../../../../sql/reducers/agent_pending_action_claim_and_execute.sql)
records one `agent` / `pending_action.execute` receipt in the same transaction
as the winning effect and its audit. `executed` and `awaiting_org_approval`
are distinct accepted states. A held request still needs organizational
approval. Early denial, conflict, expiry, cancellation and execution failure
leave no receipt. Decode the decision before committing on both app and worker
connections. On an uncertain accepted commit, HTTP 503 carries
`X-Operation-ID` derived from the canonical action UUID and the existing
`confirm-approve` operation salt.

Read the same action using the authenticated human preview or the original
agent grant. The [status reducer](../../../../sql/reducers/agent_pending_action_get.sql)
waits for an in-flight claim and checks current authority before returning
the committed status. The action remains authoritative after receipt pruning.
Only a still-pending action can be claimed again. Never automatically replay
an uncertain execution or treat a missing receipt as proof of rollback.

Verify with the `setjoin-agent` unit tests, the Agent route tests in
`setjoin-admin-adapters`, and `suite_misc` cases under `agent_access`,
`agent_admin_governance` and `agent_oauth21` against disposable PostgreSQL.
