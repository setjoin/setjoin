# SAML service provider HTTP tests

`suite_auth_catalog` uses the dedicated auth registrations and outer gateway
aliases. Each fixture loads the service provider from the assigned PostgreSQL
lane. Login checks the signed Redirect query or POST form, the complete
AuthnRequest, relay and tracking cookie. The tracked request lasts 90 seconds
and names the actual `/auth/saml/{idp}/acs` path. Metadata advertises that
endpoint and the SP signing certificate. The issuer remains `/saml/metadata`.

The link tests compare the live elevation with the sealed browser cookie and
signed request. Unlink verifies the first command and a second request, the
other account's state, the audit chain and the exact notifications. The
real-time case ties a media eviction intent to the response's event ID.
The worker tests check initial state, exact configuration fields, withdrawal
of an invalid snapshot and recovery through the live listener.

`suite_misc` exercises the existing RSA profile with `legacy-session.jwt`,
real PostgreSQL COMMIT cuts and a complete [ACS](../../../crates/domains/identity/ACS.md)
flow against the repository-pinned SimpleSAMLphp image. That image must be
available locally. The case binds loopback, mounts
`interop/saml20-sp-remote.php` read-only and stops and removes the container by
its successful launch ID. It checks a held link, same-site completion, one-use
assertions, a linked login, an unlinked user and the audit sequence.

All keys, public key encodings, certificates and signed inputs here are
synthetic test fixtures. The tests do not create or rotate production keys.
