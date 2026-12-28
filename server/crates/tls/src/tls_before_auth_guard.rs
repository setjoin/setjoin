//! Stage B (#1552). Check before accepting credentials of any mechanism, including
//! on implicit TLS, after STARTTLS and on resumed connections. Success permits one
//! credential check only. Identity and mechanism authorization remain with the host.
//!
//! Serialize checks with transport events on one guard per connection generation.
//! Resolve tenant, route owner and policy independently of peer input. Retire the
//! generation on policy change, transport failure or state loss. Never use forwarded
//! headers, a STARTTLS offer or a previous successful check as handshake evidence.
#![forbid(unsafe_code)]

pub use crate::alpn_protocol_allow_guard::ListenerRole;
pub use crate::client_reneg_block_guard::Generation;
use crate::{
    cipher_suite_floor_guard::{CipherSuiteFloor, FloorError, Mode},
    client_reneg_block_guard::Binding as Connection,
    sni_hostname_policy_guard::dns_name,
};
use rustls::{CipherSuite, ProtocolVersion, ServerConnection};
use std::fmt;

const MAX_UNIX_SECS: i64 = 253_402_300_799; // End of X.509 GeneralizedTime year 9999.

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    connection: Connection,
    owner_id: i64,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        owner_id: i64,
        connection_id: u64,
        generation: Generation,
    ) -> Result<Self, Error> {
        if owner_id <= 0 {
            return Err(Error::InvalidBinding);
        }
        let connection = Connection::new(tenant_id, connection_id, generation)
            .map_err(|_| Error::InvalidBinding)?;
        Ok(Self {
            connection,
            owner_id,
        })
    }
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Binding([redacted])")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    /// A dedicated route permits missing extensions and rejects conflicting values.
    Standard,
    /// Require both the exact DNS route and the selected application protocol.
    Strict,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub profile: Profile,
    pub minimum_version: ProtocolVersion,
    pub hostname: &'a str,
    pub role: ListenerRole,
    pub alpn: &'a [u8],
}

/// Trusted validity window in Unix seconds for the verified certificate served
/// on this connection, including its route and chain checks. On resumption use
/// the original authenticated evidence. A replacement PEM cannot extend it.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct VerifiedCertificate {
    pub binding: Binding,
    pub valid_from: i64,
    /// Exclusive local cutoff, no later than the certificate's expiry.
    pub expires_at: i64,
}

pub enum Transport<'a> {
    Plaintext,
    Unverified,
    Downgraded,
    Revoked,
    Tls {
        connection: &'a mut ServerConnection,
        certificate: Option<VerifiedCertificate>,
    },
}

/// Fixed internal diagnostics. Send a uniform refusal to the peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidBinding,
    BindingMismatch,
    InvalidPolicy,
    TlsRequired,
    Downgraded,
    Revoked,
    Floor(FloorError),
    InvalidClock,
    InvalidCertificate,
    SniMismatch,
    AlpnMismatch,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Pin {
    // The listener's TLS 1.2 and 1.3 suite sets are disjoint.
    suite: CipherSuite,
    certificate: VerifiedCertificate,
    has_sni: bool,
    has_alpn: bool,
}

pub struct Guard<'a> {
    binding: Binding,
    policy: Policy<'a>,
    floor: CipherSuiteFloor,
    pin: Option<Pin>,
    last_now: i64,
    terminal: Option<Error>,
}

impl fmt::Debug for Guard<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Guard([redacted])")
    }
}

impl<'a> Guard<'a> {
    pub fn new(binding: Binding, policy: Policy<'a>) -> Result<Self, Error> {
        dns_name(policy.hostname).map_err(|_| Error::InvalidPolicy)?;
        if !policy.role.protocols().contains(&policy.alpn) {
            return Err(Error::InvalidPolicy);
        }
        // Strict route binding is independent of the negotiated version floor.
        let floor = CipherSuiteFloor::new(policy.minimum_version, Mode::Standard, 0)
            .map_err(|_| Error::InvalidPolicy)?;
        Ok(Self {
            binding,
            policy,
            floor,
            pin: None,
            last_now: 0,
            terminal: None,
        })
    }

    /// Supply the live owner binding and nondecreasing local Unix seconds on
    /// every attempt. Any in-scope refusal closes AUTH for this generation.
    pub fn authorize(
        &mut self,
        binding: Binding,
        transport: Transport<'_>,
        now: i64,
    ) -> Result<(), Error> {
        if binding != self.binding {
            return Err(Error::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        match self.check(transport, now) {
            Ok(pin) => {
                self.pin = Some(pin);
                self.last_now = now;
                Ok(())
            }
            Err(reason) => {
                self.terminal = Some(reason);
                Err(reason)
            }
        }
    }

    fn check(&self, transport: Transport<'_>, now: i64) -> Result<Pin, Error> {
        let (connection, certificate) = match transport {
            Transport::Plaintext | Transport::Unverified => return Err(Error::TlsRequired),
            Transport::Downgraded => return Err(Error::Downgraded),
            Transport::Revoked => return Err(Error::Revoked),
            Transport::Tls {
                connection,
                certificate,
            } => (connection, certificate.ok_or(Error::InvalidCertificate)?),
        };
        if certificate.binding != self.binding {
            return Err(Error::BindingMismatch);
        }
        self.floor
            .check_connection(connection)
            .map_err(Error::Floor)?;
        if !(self.last_now..=MAX_UNIX_SECS).contains(&now) {
            return Err(Error::InvalidClock);
        }
        if certificate.valid_from < 0
            || certificate.expires_at > MAX_UNIX_SECS
            || !(certificate.valid_from..certificate.expires_at).contains(&now)
        {
            return Err(Error::InvalidCertificate);
        }

        let strict = self.policy.profile == Profile::Strict;
        let sni = connection.server_name();
        let alpn = connection.alpn_protocol();
        if sni.map_or(strict, |name| {
            !name.eq_ignore_ascii_case(self.policy.hostname)
        }) {
            return Err(Error::SniMismatch);
        }
        if alpn.map_or(strict, |protocol| protocol != self.policy.alpn) {
            return Err(Error::AlpnMismatch);
        }
        let pin = Pin {
            suite: connection
                .negotiated_cipher_suite()
                .ok_or(Error::TlsRequired)?
                .suite(),
            certificate,
            has_sni: sni.is_some(),
            has_alpn: alpn.is_some(),
        };
        if self.pin.is_some_and(|prior| prior != pin) {
            return Err(Error::Downgraded);
        }
        Ok(pin)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{
        crypto::aws_lc_rs::cipher_suite::{
            self as cs, TLS13_AES_128_GCM_SHA256 as AES13,
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 as AES12,
        },
        pki_types::PrivatePkcs8KeyDer,
        ClientConfig,
        ProtocolVersion::{TLSv1_1, TLSv1_2, TLSv1_3},
        RootCertStore, ServerConfig, SupportedCipherSuite,
    };
    use std::sync::Arc;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    const HOST: &str = "mail.example.test";
    const POLICY: Policy<'static> = Policy {
        profile: Profile::Strict,
        minimum_version: TLSv1_2,
        hostname: "Mail.Example.Test",
        role: ListenerRole::Https,
        alpn: b"h2",
    };

    fn binding() -> Binding {
        Binding::new(7, 8, 9, Generation(10)).unwrap()
    }

    fn guard(profile: Profile) -> Guard<'static> {
        Guard::new(binding(), Policy { profile, ..POLICY }).unwrap()
    }

    fn certificate() -> VerifiedCertificate {
        VerifiedCertificate {
            binding: binding(),
            valid_from: 10,
            expires_at: 20,
        }
    }

    fn tls(connection: &mut ServerConnection) -> Transport<'_> {
        Transport::Tls {
            connection,
            certificate: Some(certificate()),
        }
    }

    // Force a single suite on both sides, including a suite outside listener policy.
    fn configs(suite: SupportedCipherSuite) -> (ServerConfig, ClientConfig) {
        let pair = rcgen::generate_simple_self_signed([HOST.to_owned()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der());
        let mut roots = RootCertStore::empty();
        roots.add(pair.cert.der().clone()).unwrap();
        let mut provider = crate::classical_client_provider();
        Arc::make_mut(&mut provider).cipher_suites = vec![suite];
        let server = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[suite.version()])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![pair.cert.der().clone()], key.into())
            .unwrap();
        let client = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[suite.version()])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        (server, client)
    }

    async fn negotiate(
        suite: SupportedCipherSuite,
        sni: bool,
        alpn: Option<&[u8]>,
    ) -> ServerConnection {
        let (mut server, mut client) = configs(suite);
        client.enable_sni = sni;
        if let Some(protocol) = alpn {
            server.alpn_protocols.push(protocol.to_vec());
            client.alpn_protocols.push(protocol.to_vec());
        }
        let (a, b) = tokio::io::duplex(65536);
        let connector = TlsConnector::from(Arc::new(client));
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let (peer, accepted) = tokio::join!(
            connector.connect(HOST.try_into().unwrap(), a),
            acceptor.accept(b)
        );
        let _peer = peer.unwrap();
        let connection = accepted.unwrap().into_inner().1;
        assert_eq!(connection.protocol_version(), Some(suite.version().version));
        assert_eq!(
            connection.negotiated_cipher_suite().unwrap().suite(),
            suite.suite()
        );
        assert_eq!(connection.server_name(), sni.then_some(HOST));
        assert_eq!(connection.alpn_protocol(), alpn);
        connection
    }

    #[test]
    fn positive_scopes_only_and_debug_is_redacted() {
        for (tenant, owner, conn, generation) in [
            (0, 8, 9, 10),
            (-1, 8, 9, 10),
            (7, 0, 9, 10),
            (7, i64::MIN, 9, 10),
            (7, 8, 0, 10),
            (7, 8, 9, 0),
        ] {
            assert_eq!(
                Binding::new(tenant, owner, conn, Generation(generation)),
                Err(Error::InvalidBinding)
            );
        }
        assert_eq!(format!("{:?}", binding()), "Binding([redacted])");
        assert_eq!(format!("{:?}", guard(Profile::Strict)), "Guard([redacted])");
    }

    #[tokio::test]
    async fn foreign_authority_cannot_use_or_revoke_another_generation() {
        let mut connection = negotiate(AES13, true, Some(b"h2")).await;
        let mut g = guard(Profile::Strict);
        for other in [
            Binding::new(6, 8, 9, Generation(10)).unwrap(),
            Binding::new(7, 6, 9, Generation(10)).unwrap(),
            Binding::new(7, 8, 6, Generation(10)).unwrap(),
            Binding::new(7, 8, 9, Generation(11)).unwrap(),
        ] {
            assert_eq!(
                g.authorize(other, tls(&mut connection), 10),
                Err(Error::BindingMismatch)
            );
            assert_eq!(
                g.authorize(other, Transport::Revoked, -1),
                Err(Error::BindingMismatch)
            );
            let foreign = Transport::Tls {
                connection: &mut connection,
                certificate: Some(VerifiedCertificate {
                    binding: other,
                    ..certificate()
                }),
            };
            assert_eq!(
                guard(Profile::Strict).authorize(binding(), foreign, 10),
                Err(Error::BindingMismatch)
            );
        }
        assert_eq!(g.authorize(binding(), tls(&mut connection), 10), Ok(()));
    }

    #[test]
    fn malformed_profiles_never_relax_the_floor_or_route() {
        for minimum_version in [
            TLSv1_1,
            ProtocolVersion::from(0),
            ProtocolVersion::from(0x0305),
        ] {
            assert_eq!(
                Guard::new(
                    binding(),
                    Policy {
                        minimum_version,
                        ..POLICY
                    }
                )
                .err(),
                Some(Error::InvalidPolicy)
            );
        }
        for hostname in [
            "",
            " ",
            "*.example.test",
            "mail.example.test.",
            "bad_name.test",
        ] {
            assert_eq!(
                Guard::new(binding(), Policy { hostname, ..POLICY }).err(),
                Some(Error::InvalidPolicy)
            );
        }
        for alpn in [b"".as_slice(), b"H2", b"h2\0", b"smtp", b"http/1.0"] {
            assert_eq!(
                Guard::new(binding(), Policy { alpn, ..POLICY }).err(),
                Some(Error::InvalidPolicy)
            );
        }
    }

    #[tokio::test]
    async fn plaintext_unverified_and_unfinished_tls_never_admit_auth() {
        let mut pending = ServerConnection::new(Arc::new(configs(AES13).0)).unwrap();
        let mut good = negotiate(AES13, true, Some(b"h2")).await;
        for profile in [Profile::Standard, Profile::Strict] {
            for (transport, error) in [
                (Transport::Plaintext, Error::TlsRequired),
                (Transport::Unverified, Error::TlsRequired),
                (
                    tls(&mut pending),
                    Error::Floor(FloorError::IncompleteHandshake),
                ),
                (
                    Transport::Tls {
                        connection: &mut good,
                        certificate: None,
                    },
                    Error::InvalidCertificate,
                ),
            ] {
                assert_eq!(
                    guard(profile).authorize(binding(), transport, 10),
                    Err(error)
                );
            }
        }
    }

    #[tokio::test]
    async fn approved_versions_and_suites_only() {
        for suite in [
            AES12,
            cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            AES13,
            cs::TLS13_AES_256_GCM_SHA384,
            cs::TLS13_CHACHA20_POLY1305_SHA256,
        ] {
            let mut conn = negotiate(suite, true, Some(b"h2")).await;
            let mut g = guard(Profile::Strict);
            assert_eq!(g.authorize(binding(), tls(&mut conn), 10), Ok(()));
            assert_eq!(g.authorize(binding(), tls(&mut conn), 10), Ok(()));
        }
        let mut outside = negotiate(
            cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            true,
            Some(b"h2"),
        )
        .await;
        for profile in [Profile::Standard, Profile::Strict] {
            let mut g = guard(profile);
            assert_eq!(
                g.authorize(binding(), tls(&mut outside), 10),
                Err(Error::Floor(FloorError::SuiteRejected))
            );
            // rustls cannot negotiate these legacy and cross-version pairs.
            for suite in [
                CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
                AES13.suite(),
                CipherSuite::from(0xffff),
            ] {
                assert_eq!(
                    g.floor.check_suite(TLSv1_2, suite),
                    Err(FloorError::SuiteRejected)
                );
            }
            assert_eq!(
                g.floor.check_suite(TLSv1_1, AES12.suite()),
                Err(FloorError::ProtocolRejected)
            );
        }
    }

    #[tokio::test]
    async fn explicit_floor_and_first_negotiation_prevent_fallback() {
        let mut modern = negotiate(AES13, true, Some(b"h2")).await;
        let mut older = negotiate(AES12, true, Some(b"h2")).await;
        let mut higher = Guard::new(
            binding(),
            Policy {
                minimum_version: TLSv1_3,
                ..POLICY
            },
        )
        .unwrap();
        assert_eq!(
            higher.authorize(binding(), tls(&mut older), 10),
            Err(Error::Floor(FloorError::ProtocolRejected))
        );
        let mut g = guard(Profile::Standard);
        assert_eq!(g.authorize(binding(), tls(&mut modern), 10), Ok(()));
        assert_eq!(
            g.authorize(binding(), tls(&mut older), 11),
            Err(Error::Downgraded)
        );
        assert_eq!(
            g.authorize(binding(), tls(&mut modern), 12),
            Err(Error::Downgraded)
        );
        for (event, reason) in [
            (Transport::Plaintext, Error::TlsRequired),
            (Transport::Downgraded, Error::Downgraded),
            (Transport::Revoked, Error::Revoked),
        ] {
            let mut g = guard(Profile::Strict);
            assert_eq!(g.authorize(binding(), tls(&mut modern), 10), Ok(()));
            assert_eq!(g.authorize(binding(), event, -1), Err(reason));
            assert_eq!(g.authorize(binding(), tls(&mut modern), 11), Err(reason));
        }
    }

    #[tokio::test]
    async fn only_standard_allows_absent_extensions_and_neither_accepts_conflicts() {
        for (sni, alpn, error) in [
            (false, Some(b"h2".as_slice()), Error::SniMismatch),
            (true, None, Error::AlpnMismatch),
            (false, None, Error::SniMismatch),
        ] {
            let mut conn = negotiate(AES13, sni, alpn).await;
            assert_eq!(
                guard(Profile::Standard).authorize(binding(), tls(&mut conn), 10),
                Ok(())
            );
            assert_eq!(
                guard(Profile::Strict).authorize(binding(), tls(&mut conn), 10),
                Err(error)
            );
        }
        let mut conn = negotiate(AES13, true, Some(b"h2")).await;
        let mut wrong_protocol = negotiate(AES13, true, Some(b"http/1.1")).await;
        for profile in [Profile::Standard, Profile::Strict] {
            let mut wrong_host = Guard::new(
                binding(),
                Policy {
                    profile,
                    hostname: "other.example.test",
                    ..POLICY
                },
            )
            .unwrap();
            assert_eq!(
                wrong_host.authorize(binding(), tls(&mut conn), 10),
                Err(Error::SniMismatch)
            );
            assert_eq!(
                guard(profile).authorize(binding(), tls(&mut wrong_protocol), 10),
                Err(Error::AlpnMismatch)
            );
        }
        let mut g = guard(Profile::Standard);
        assert_eq!(g.authorize(binding(), tls(&mut conn), 10), Ok(()));
        let mut stripped = negotiate(AES13, true, None).await;
        assert_eq!(
            g.authorize(binding(), tls(&mut stripped), 11),
            Err(Error::Downgraded)
        );
    }

    #[tokio::test]
    async fn mail_routes_require_their_own_negotiated_protocol() {
        for (role, alpn) in [
            (ListenerRole::Smtp, b"smtp".as_slice()),
            (ListenerRole::Imap, b"imap".as_slice()),
        ] {
            let policy = Policy {
                role,
                alpn,
                ..POLICY
            };
            let mut conn = negotiate(AES13, true, Some(alpn)).await;
            let mut g = Guard::new(binding(), policy).unwrap();
            assert_eq!(g.authorize(binding(), tls(&mut conn), 10), Ok(()));
            assert_eq!(
                guard(Profile::Strict).authorize(binding(), tls(&mut conn), 10),
                Err(Error::AlpnMismatch)
            );
            let mut missing = negotiate(AES13, true, None).await;
            assert_eq!(
                g.authorize(binding(), tls(&mut missing), 11),
                Err(Error::AlpnMismatch)
            );
        }
    }

    #[tokio::test]
    async fn recheck_expiry_clock_and_original_certificate_on_every_auth() {
        let mut conn = negotiate(AES13, true, Some(b"h2")).await;
        for profile in [Profile::Standard, Profile::Strict] {
            let mut g = guard(profile);
            for now in [10, 19] {
                assert_eq!(g.authorize(binding(), tls(&mut conn), now), Ok(()));
            }
            for now in [20, 21, 19] {
                assert_eq!(
                    g.authorize(binding(), tls(&mut conn), now),
                    Err(Error::InvalidCertificate)
                );
            }
            for (valid_from, expires_at) in [
                (-1, 20),
                (11, 20),
                (0, 9),
                (10, 10),
                (11, 9),
                (0, MAX_UNIX_SECS + 1),
            ] {
                let transport = Transport::Tls {
                    connection: &mut conn,
                    certificate: Some(VerifiedCertificate {
                        valid_from,
                        expires_at,
                        ..certificate()
                    }),
                };
                assert_eq!(
                    guard(profile).authorize(binding(), transport, 10),
                    Err(Error::InvalidCertificate)
                );
            }
        }
        for now in [0, MAX_UNIX_SECS - 1] {
            let transport = Transport::Tls {
                connection: &mut conn,
                certificate: Some(VerifiedCertificate {
                    valid_from: 0,
                    expires_at: MAX_UNIX_SECS,
                    ..certificate()
                }),
            };
            assert_eq!(
                guard(Profile::Strict).authorize(binding(), transport, now),
                Ok(())
            );
        }
        for now in [-1, 10, MAX_UNIX_SECS + 1, i64::MAX] {
            let mut g = guard(Profile::Strict);
            assert_eq!(g.authorize(binding(), tls(&mut conn), 11), Ok(()));
            assert_eq!(
                g.authorize(binding(), tls(&mut conn), now),
                Err(Error::InvalidClock)
            );
        }
        let mut g = guard(Profile::Strict);
        assert_eq!(g.authorize(binding(), tls(&mut conn), 19), Ok(()));
        let replaced = Transport::Tls {
            connection: &mut conn,
            certificate: Some(VerifiedCertificate {
                expires_at: 30,
                ..certificate()
            }),
        };
        assert_eq!(g.authorize(binding(), replaced, 20), Err(Error::Downgraded));
    }
}
