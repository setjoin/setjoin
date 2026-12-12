# Live CardDAV tests

From `server`, run `cargo test --locked -p setjoind --test carddav -- --test-threads=1`
with the assigned disposable PostgreSQL database, request, direct and worker
pools, and `REQUIRE_DB=1`. Use the isolated lane setup in CI. Each fixture
database must be exclusive while the tests install and restore reducer faults.

Set `SETJOIN_DAV_PYTHON` to the Python interpreter containing `vdirsyncer==0.20.0`
and `aiohttp`. The default is `python3`. Keep the environment's `bin` on `PATH`.
`live-client.py` uses vdirsyncer against a loopback relay. `real_client_sessions`
uses the in-process gateway and `executable_client_sessions` starts `setjoind`
with the production route table. Only the Rust relay supplies fixture admission.

Each client run verifies 20 requests covering discovery of two address books,
vCard 3 and 4 CRUD, mounted hrefs, list and multiget results, and read-only
directory enforcement. The harness also submits the principal fallback requests
and three bare-href multigets. A separate executable test covers the disabled
bridge's HTTP 404. Every exchange checks the response and both accounts' state
before proceeding, including the initial request of each repeat case.

Check the full XML property/status tree, byte-exact vCards and folds, contact
IDs and stored ETags, book counters, journal rows, directory visibility,
operation receipts, audit and notifications. Personal contacts are scoped to
the verified mailbox. The global directory exposes visible members across
domains, excluding guests and hidden or disabled colleagues. Photo fixtures
use `blob_upload_account` for the uploader. A contact write or directory read
must leave the blob, charge and user storage totals unchanged.

`fault_*` replaces reducer bodies in the disposable database and restores their
definitions. Failure injection includes malformed or absent item accounting,
missed audit or notifications, and a duplicate state increment. The ownership
case exercises the same resource as both fixture actors. `recovery_*` cuts the
transport on each side of COMMIT for create, update, delete and GAL sync. It
verifies the recovered operation under fresh actor and command authority
without resending the write.
