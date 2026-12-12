# Local TLS listener fixtures

`cert.pem` and `key.pem` form a public, synthetic ECDSA pair for
`localhost`. Anyone can read the key. Use the pair only in isolated tests.

`cargo test --locked -p setjoin-tls --test suite_serial_tls` runs nine
offers under both AES hardware preferences against a live rustls listener.
The client verifies the protocol, cipher, ALPN, alerts and resumption.

`cargo test --locked -p setjoind --test suite_serial_tls -- --test-threads=1`
exercises HTTP/1.1 and HTTP/2 over TLS, cleartext h2c, HSTS, connection limits
and expiry monitoring. Use an isolated PostgreSQL instance for the worker.
The `tls_startup` cases in `suite_misc` and the disposable systemd socket
rehearsal use the same pair.
