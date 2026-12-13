# HTTP errors and RFC 9457 Problem Details

Application JSON errors use `application/problem+json`. The
[Edge schema](../../contracts/edge/openapi/edge.v1.yaml) defines `ProblemDetails`.
[HTTP wire](../../server/crates/http-wire/DOX.md#errors-and-json-output)
owns the shared [builder](../../server/crates/http-wire/src/problem.rs)
and [response helpers](../../server/crates/http-wire/src/response.rs).

## Building a response

- Use `response::status_problem` for a status-only error. It sets `type` to
  `about:blank`, uses the canonical HTTP title, includes the public `detail`
  and an empty `instance`, and takes the response status from the same problem.
- Use `instance_problem` to include a request path. Use `render_problem` with
  `problem::Problem` for an explicit type URI, localized title or extension.
  Preserve the applicable language, challenge, retry, method and request ID
  headers. HEAD suppresses the body.
- Map known reducer errors to public text and typed fields. Keep `code`,
  `remediation`, `remediation_tou_id`, `holderId` and `retryable` when set,
  including `retryable: false`. Keep database messages, hints and private
  input out of responses. On an uncertain commit, withhold success and omit
  operation IDs for ordinary writes. Expose an ID only when the affected
  operation has a documented recovery contract for its durable effect receipt.
- A route can extend the shared object with documented fields, such as
  `invalid-params` or the [policy promotion preview](../../server/crates/domains/conditional-access/DOX.md#policy-operations-313-760).
  Extensions cannot override standard fields.

## Protocol responses

JMAP request errors carry a registered `urn:ietf:params:jmap:error:*` type,
status and optional detail. JMAP method errors stay inside the response.
OAuth and OIDC, SCIM, DAV, login challenges, MCP JSON-RPC and non-HTTP
protocols retain their own wire contracts. A malformed query on the
matched [Agent OAuth preview](../../server/crates/admin-adapters/DOX.md#agent-requests)
uses the OAuth error response for GET and the corresponding status and
headers for HEAD. Health probes, redirects and explicitly empty responses
keep their endpoint framing.

## Verification

Use the [problem checks](../../server/bins/setjoind/tests/problem_bytes.rs)
and [Edge conformance tests](../../server/bins/setjoind/tests/edge_contract_conformance.rs)
in `setjoind` target `suite_misc`, plus the affected live listener tests.
Assert the status, headers and complete decoded fields. JSON member order
and HTML escaping are outside the contract. Ordinary JSON uses UTF-8.
