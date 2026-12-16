## TLS Protocol Requirements
> **RFC 8446** (TLS 1.3), **RFC 9325** (TLS Recommendations), **RFC 8996** (TLS 1.0/1.1 Deprecation)

### Minimum version and certificate loading

- Require TLS 1.2 or newer for outbound clients, including SMTP and LDAPS.
- Load and validate the certificate and private key before serving implicit TLS
  or offering STARTTLS. Reject an invalid initial pair.
- Use the [Rust TLS policy](../../../server/crates/tls/) and
  [installed PEM settings](../../guides/EDGE_TLS_ACME_MIGRATION.md).
  The earlier Go cipher list and ticket-rotation settings do not configure this server.

### STARTTLS

- Submission port 587 must offer STARTTLS before AUTH and refuse credentials
  before a protected session is established.
- Inbound port 25 should offer STARTTLS for opportunistic encryption.
- Reset SMTP session state after a successful upgrade.

### Verification

Follow the [focused protocol checks](../../guides/VERIFICATION_COMMANDS.md#focused-protocol-checks)
for the exact commands and test prerequisites. Run `setjoin-tls` for listener negotiation, policy and session resumption.
The SMTP and IMAP integration commands exercise STARTTLS and implicit TLS.
These checks do not audit every outbound client configuration or establish
certificate trust on a deployed host. The resumption test uses the Rust
TLS ticket implementation. It does not prove the retired Go server’s
database-backed rotation schedule.
