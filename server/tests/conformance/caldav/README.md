# Live CalDAV tests

From `server`, run `cargo test --locked -p setjoind --test caldav -- --test-threads=1`
with the assigned disposable PostgreSQL database, request, direct and worker pools,
and `REQUIRE_DB=1`. Use the isolated lane setup in CI. The suite temporarily
changes triggers and functions inside each exclusive fixture database.

Set `SETJOIN_DAV_PYTHON` to the Python interpreter with `caldav==3.7.0` on the
test host. The default is `python3`. `live-client.py` opens two sessions against
a loopback relay. `real_client_sessions` uses the in-process gateway and
`executable_client_sessions` boots `setjoind` with the production route table.
The relay supplies fixture admission and passes each request to that server.
The client has no database configuration or signing material.

The nine requests include discovery, the unmounted principal path returning
404, and configured calendar lookup, create, GET, two REPORT queries, update
and delete. Check request order, conditional headers and client results.
Validate each HTTP response and committed changes before letting the client
continue. The dedicated operation tests also cover rejected requests, repeat
calls, scoped timezones, recurrence, body limits and both calendars.

Expectations come from the seeded accounts, request and business contract.
Validate XML properties and status blocks, iCalendar bytes, generated ETags
and timestamps, both accounts' durable rows, receipts, queue, audit and wakes.
Scheduling POST is unsupported and no CalDAV write publishes iMIP mail.

PostgreSQL fault tests independently suppress audit or notifications, double a
state bump, reject individual reducer items and cut the transport on either
side of COMMIT. Rejected items never produce a successful HTTP acknowledgment.
After a lost COMMIT, look up the operation under fresh actor authority. The
access-scope case compares requests by both fixture actors.
