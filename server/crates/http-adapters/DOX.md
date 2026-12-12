# HTTP adapters

[setjoind](../../bins/setjoind/DOX.md) owns listeners, route ordering and the compiled Edge dispatch table. This crate defines `Intercept` and the streaming request context. It binds admission, client identity, scoped databases and external stores to [JMAP](../domains/jmap/DOX.md), DAV, collaboration, Drive, Meet, recovery and public HTTP handlers. It contains no executable entry point.

Derive actor and mailbox scope from verified credentials. Retain the host's membership resolver when attaching an administrative worker store. Keep trusted proxy changes behind the configuration publisher. Callers receive a read handle so in-flight connections see reloads. Never grant in-process issuance or construct raw principals here.

Session admission follows the EdgeContract mount. A literal root pattern such as `/api/openapi.full.json` keeps its leading segment. Mounted API patterns receive the inner path.

Drive sharing returns results only after the read transaction commits. Missing ownership and a database failure lead to different outcomes.

Verify listener behavior through `setjoind` integration suites, including `suite_misc`, `suite_serial_mailsec_jmap` and `suite_calendar_mail`. Run the family-isolation guard and the library tests with their assigned database wrappers.
