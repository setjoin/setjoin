# Directory connectors closing audit (#338)

`PUT /auth/password` is the Auth connector call site. See the [current
write-back contract](DOX.md#directory-connector-census-337-338) for
`AD_SYNC_ENABLED` and the post-commit LDAPS path.

## Historical reachability at `96de477ad`

This audit covers the original #337 integration, including all non-test
authserver callers and registrations. The following table describes that
revision.

Paths below are relative to the repository root. Library tests can construct an
AD instance; production startup cannot. A factory registration is not an instance.

| Frozen surface | Production caller and disposition |
| --- | --- |
| `connector.NewManager`, `Register`, `Create` | `authserver/cmd/authserverd/main.go:822–826` registers AD and local factories, but calls `Create` only for local. No other non-test authserver caller creates a connector. |
| `ConnectorManager.CachedGet` | `authserver/internal/handlers/auth.go:1245` reads only `ad`, after the password transaction commits and 204 is written. That cache entry is always empty. The default handler constructor also supplies an empty manager (`auth.go:312–318`). |
| AD `Factory`, `connect`, `HealthCheck` | `authserver/internal/connector/ad/ad.go`: factory registered, never invoked. LDAPS, TLS configuration and service bind have no reachable request or worker seam. No speculative Rust dialer or health endpoint. |
| AD `VerifyPassword` | Same file: empty-credential guard and user bind have no production caller. Password login uses its own credential store, not this connector. |
| AD `ChangePassword` | Same file: guarded user proof bind followed by service bind and RFC3062 modification. Its only production reference is inside the unreachable non-nil AD cache branch at `auth.go:1246`. No directory write occurs, even for an AD-marked user. |
| AD `LookupByAddress` | Same file: local identity resolution with a pool, canonical-address echo without a pool. No production caller. Federation directly uses the shared SQL predicate; that is a separate #339–#341 seam. |
| Local `Factory` | `authserver/internal/connector/local/local.go`: called at startup with the database pool, returns an otherwise unused cached local instance. No startup query or worker is launched. |
| Local `HealthCheck`, `VerifyPassword`, `ChangePassword`, `LookupByAddress` | Same file: no production callers. In particular, its best-effort rehash and standalone password transaction do not describe the HTTP login/password behavior and must not be activated by porting this library. |
| `connector.ResolveIdentitySQL` | Live shared constant used directly by the federated handler (`auth.go:2964`), independently of connector instances. Federation retains #339–#341 ownership; deleting this constant before that port would break Go recording. |

Authserver has no connector CRUD, test, verification, health, reload or sync HTTP
registration. Its `/admin/reload` registration reloads configuration, not connector
instances. F01 directory administration and F02 synchronization/catalog workers
are separately owned (#277–#284, #369–#381, #400/#412); they do not warm this
process's manager. Inbound LDAP is #342. OIDC RP endpoint SSRF is federation
(#339), not a dormant connector endpoint to invent here.

## Current behavior and verification

Change the password for the verified session user. The
`rust_identity_password_write` transaction covers the credential, history
and revocations. Check success, invalid input, cross-tenant attempts and
repeats against both accounts. Verify the audit, notifications, mailbox
state and the effects of losing the COMMIT acknowledgment. Directory
write-back runs after the local transaction and cannot select its target
from request identity fields.

Use the [login fixture](../../../tests/conformance/identity-login/README.md)
and a disposable database. From `server/` run the affected groups.

```sh
cargo test --locked -p setjoin-auth --test suite_auth_catalog -- oracle::password_connector_
cargo test --locked -p setjoin-auth --test suite_serial_auth_2 -- session_faults::password_publish_commit_
cargo test --locked -p setjoin-authz --test suite_misc -- signing_keys:: legacy_jwt::
```
