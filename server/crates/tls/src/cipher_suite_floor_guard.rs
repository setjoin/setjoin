//! Admission checks for a Setjoin TLS listener. Check the final server config
//! before sharing it, then check each completed handshake before application I/O.
//! Neither check changes the provider, filters suites, or enables a fallback.

#![forbid(unsafe_code)]

use rustls::{
    CipherSuite, ProtocolVersion,
    ProtocolVersion::{TLSv1_2, TLSv1_3},
    ServerConfig, ServerConnection,
};

/// RFC 8446 section 4.6.1 limits ticket lifetimes to seven days.
pub const MAX_TICKET_LIFETIME_SECS: u32 = 604_800;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// The four TLS 1.2 and three TLS 1.3 suites in the listener provider.
    Standard,
    /// AES-GCM only, with rustls FIPS checks required at both admission points.
    Fips,
    /// TLS 1.3 AES-GCM only.
    Strict,
    /// Unsupported by the current provider. Never substitute another mode.
    Gm,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FloorError {
    ProtocolRejected,
    UnsupportedMode,
    InvalidSuiteList,
    SuiteRejected,
    FipsRequired,
    EarlyDataEnabled,
    TooManyTickets,
    UnverifiedTicketLifetime,
    InvalidTicketLifetime,
    IncompleteHandshake,
    MissingEphemeralExchange,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CipherSuiteFloor {
    minimum_version: ProtocolVersion,
    mode: Mode,
    max_ticket_lifetime_secs: u32,
}

impl CipherSuiteFloor {
    /// Zero forbids issuing TLS 1.3 tickets. A stricter floor must be explicit.
    pub fn new(
        minimum_version: ProtocolVersion,
        mode: Mode,
        max_ticket_lifetime_secs: u32,
    ) -> Result<Self, FloorError> {
        if mode == Mode::Gm {
            return Err(FloorError::UnsupportedMode);
        }
        if !matches!(minimum_version, TLSv1_2 | TLSv1_3)
            || (mode == Mode::Strict && minimum_version != TLSv1_3)
        {
            return Err(FloorError::ProtocolRejected);
        }
        if max_ticket_lifetime_secs > MAX_TICKET_LIFETIME_SECS {
            return Err(FloorError::InvalidTicketLifetime);
        }
        Ok(Self {
            minimum_version,
            mode,
            max_ticket_lifetime_secs,
        })
    }

    /// Check only the protocol/suite pair. TLS 1.3 suites do not encode
    /// key exchange, and a suite identifier alone cannot attest FIPS status.
    pub fn check_suite(
        &self,
        version: ProtocolVersion,
        suite: CipherSuite,
    ) -> Result<(), FloorError> {
        use CipherSuite::*;
        match version {
            TLSv1_2 if self.minimum_version == TLSv1_2 => match suite {
                TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                | TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                | TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                | TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => Ok(()),
                _ => Err(FloorError::SuiteRejected),
            },
            TLSv1_3 => match suite {
                TLS13_AES_128_GCM_SHA256 | TLS13_AES_256_GCM_SHA384 => Ok(()),
                TLS13_CHACHA20_POLY1305_SHA256 if self.mode == Mode::Standard => Ok(()),
                _ => Err(FloorError::SuiteRejected),
            },
            _ => Err(FloorError::ProtocolRejected),
        }
    }

    /// Validate every configured suite, including lower-version fallback suites.
    /// Use a dedicated TLS 1.3 provider for a TLS 1.3 floor. Keep 0-RTT off
    /// even when a session store claims replay protection (RFC 8446 section 8).
    pub fn check_server_config(&self, config: &ServerConfig) -> Result<(), FloorError> {
        let suites = &config.crypto_provider().cipher_suites;
        if suites.is_empty() || suites.len() > 7 {
            return Err(FloorError::InvalidSuiteList);
        }
        for suite in suites {
            self.check_suite(suite.version().version, suite.suite())?;
        }
        if config.max_early_data_size != 0 {
            return Err(FloorError::EarlyDataEnabled);
        }
        // RFC 9149 requests can trigger issuance even if the default count is zero.
        let count = config.send_tls13_tickets.max(config.max_tls13_tickets);
        if count > 1 {
            return Err(FloorError::TooManyTickets);
        }
        if count != 0 && !config.ticketer.enabled() {
            // Stateful storage exposes no enforceable expiry through rustls.
            return Err(FloorError::UnverifiedTicketLifetime);
        }
        if config.ticketer.enabled() {
            // TLS 1.2 RFC 5077 issues tickets whenever ticketer is enabled,
            // even if both TLS 1.3 ticket counts are zero.
            let lifetime = config.ticketer.lifetime();
            if lifetime == 0 || lifetime > self.max_ticket_lifetime_secs {
                return Err(FloorError::InvalidTicketLifetime);
            }
        }
        if self.mode == Mode::Fips && !config.fips() {
            return Err(FloorError::FipsRequired);
        }
        Ok(())
    }

    /// Require a fresh key exchange even on resumption. This excludes PSK-only
    /// TLS 1.3 and abbreviated TLS 1.2 handshakes without a new key share.
    pub fn check_connection(&self, connection: &mut ServerConnection) -> Result<(), FloorError> {
        if connection.is_handshaking() {
            return Err(FloorError::IncompleteHandshake);
        }
        if connection.early_data().is_some() {
            return Err(FloorError::EarlyDataEnabled);
        }
        let version = connection
            .protocol_version()
            .ok_or(FloorError::IncompleteHandshake)?;
        let suite = connection
            .negotiated_cipher_suite()
            .ok_or(FloorError::IncompleteHandshake)?;
        self.check_suite(version, suite.suite())?;
        if connection.negotiated_key_exchange_group().is_none() {
            return Err(FloorError::MissingEphemeralExchange);
        }
        if self.mode == Mode::Fips && !connection.fips() {
            return Err(FloorError::FipsRequired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{
        crypto::{aws_lc_rs::Ticketer, CryptoProvider},
        pki_types::PrivatePkcs8KeyDer,
        ClientConfig, ClientConnection, RootCertStore,
    };
    use std::sync::Arc;

    fn standard() -> CipherSuiteFloor {
        CipherSuiteFloor::new(TLSv1_2, Mode::Standard, MAX_TICKET_LIFETIME_SECS).unwrap()
    }

    #[test]
    fn only_tls12_and_tls13_are_valid_floors_or_negotiated_versions() {
        let floor = standard();
        for id in 0..=u16::MAX {
            let version = ProtocolVersion::from(id);
            if !matches!(version, TLSv1_2 | TLSv1_3) {
                assert_eq!(
                    CipherSuiteFloor::new(version, Mode::Standard, 0),
                    Err(FloorError::ProtocolRejected)
                );
                assert_eq!(
                    floor.check_suite(version, CipherSuite::TLS13_AES_128_GCM_SHA256),
                    Err(FloorError::ProtocolRejected)
                );
            }
        }
        let tls13 = CipherSuiteFloor::new(TLSv1_3, Mode::Standard, 0).unwrap();
        assert_eq!(
            tls13.check_suite(TLSv1_2, CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256),
            Err(FloorError::ProtocolRejected)
        );
    }

    #[test]
    fn exact_iana_allowlist_excludes_legacy_unknown_and_cross_version_suites() {
        let standard = standard();
        let fips = CipherSuiteFloor::new(TLSv1_2, Mode::Fips, 0).unwrap();
        let strict = CipherSuiteFloor::new(TLSv1_3, Mode::Strict, 0).unwrap();
        for id in 0..=u16::MAX {
            let suite = CipherSuite::from(id);
            let aes12 = matches!(id, 0xc02b | 0xc02c | 0xc02f | 0xc030);
            let aes13 = matches!(id, 0x1301 | 0x1302);
            assert_eq!(standard.check_suite(TLSv1_2, suite).is_ok(), aes12);
            assert_eq!(
                standard.check_suite(TLSv1_3, suite).is_ok(),
                aes13 || id == 0x1303
            );
            assert_eq!(fips.check_suite(TLSv1_2, suite).is_ok(), aes12);
            assert_eq!(fips.check_suite(TLSv1_3, suite).is_ok(), aes13);
            assert_eq!(strict.check_suite(TLSv1_3, suite).is_ok(), aes13);
        }
    }

    fn configs(provider: Arc<CryptoProvider>) -> (ServerConfig, ClientConfig) {
        let cert = rcgen::generate_simple_self_signed(["guard.example.test".to_owned()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let mut roots = RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key.into())
            .unwrap();
        server.send_tls13_tickets = 0;
        let client = ClientConfig::builder_with_provider(crate::classical_client_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        (server, client)
    }

    #[test]
    fn restricted_modes_never_fall_back_to_standard() {
        assert_eq!(
            CipherSuiteFloor::new(TLSv1_3, Mode::Gm, 0),
            Err(FloorError::UnsupportedMode)
        );
        assert_eq!(
            CipherSuiteFloor::new(TLSv1_2, Mode::Strict, 0),
            Err(FloorError::ProtocolRejected)
        );
        let mut provider = crate::federation_provider_with_pqc(false);
        let (mixed, _) = configs(provider.clone());
        let strict = CipherSuiteFloor::new(TLSv1_3, Mode::Strict, 0).unwrap();
        assert_eq!(
            strict.check_server_config(&mixed),
            Err(FloorError::SuiteRejected)
        );
        Arc::make_mut(&mut provider)
            .cipher_suites
            .retain(|s| s.suite() != CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
        let (aes, _) = configs(provider);
        assert_eq!(strict.check_server_config(&aes), Ok(()));
        let fips = CipherSuiteFloor::new(TLSv1_3, Mode::Fips, 0).unwrap();
        assert_eq!(
            fips.check_server_config(&aes),
            Err(FloorError::FipsRequired)
        );
    }

    #[test]
    fn ticket_caps_cover_default_and_client_requested_issuance_and_forbid_early_data() {
        assert_eq!(
            CipherSuiteFloor::new(TLSv1_2, Mode::Standard, MAX_TICKET_LIFETIME_SECS + 1),
            Err(FloorError::InvalidTicketLifetime)
        );
        let (mut server, _) = configs(crate::server_provider_with_pqc(true, true));
        let off = CipherSuiteFloor::new(TLSv1_2, Mode::Standard, 0).unwrap();
        assert_eq!(off.check_server_config(&server), Ok(()));
        server.max_tls13_tickets = 1;
        assert_eq!(
            standard().check_server_config(&server),
            Err(FloorError::UnverifiedTicketLifetime)
        );
        server.ticketer = Ticketer::new().unwrap();
        assert_eq!(
            off.check_server_config(&server),
            Err(FloorError::InvalidTicketLifetime)
        );
        let lifetime = server.ticketer.lifetime();
        let exact = CipherSuiteFloor::new(TLSv1_2, Mode::Standard, lifetime).unwrap();
        let shorter = CipherSuiteFloor::new(TLSv1_2, Mode::Standard, lifetime - 1).unwrap();
        assert_eq!(exact.check_server_config(&server), Ok(()));
        assert_eq!(
            shorter.check_server_config(&server),
            Err(FloorError::InvalidTicketLifetime)
        );
        server.max_tls13_tickets = usize::MAX;
        assert_eq!(
            exact.check_server_config(&server),
            Err(FloorError::TooManyTickets)
        );
        server.max_tls13_tickets = 0;
        server.send_tls13_tickets = 2;
        assert_eq!(
            exact.check_server_config(&server),
            Err(FloorError::TooManyTickets)
        );
        server.send_tls13_tickets = 1;
        assert_eq!(exact.check_server_config(&server), Ok(()));
        server.max_early_data_size = 1;
        assert_eq!(
            exact.check_server_config(&server),
            Err(FloorError::EarlyDataEnabled)
        );
    }

    fn handshake(server: Arc<ServerConfig>, client: Arc<ClientConfig>) -> ServerConnection {
        let mut server = ServerConnection::new(server).unwrap();
        let name = "guard.example.test".try_into().unwrap();
        let mut client = ClientConnection::new(client, name).unwrap();
        assert_eq!(
            standard().check_connection(&mut server),
            Err(FloorError::IncompleteHandshake)
        );
        for _ in 0..8 {
            if client.wants_write() {
                let mut to_server = Vec::new();
                client.write_tls(&mut to_server).unwrap();
                server.read_tls(&mut to_server.as_slice()).unwrap();
                server.process_new_packets().unwrap();
            }
            if server.wants_write() {
                let mut to_client = Vec::new();
                server.write_tls(&mut to_client).unwrap();
                client.read_tls(&mut to_client.as_slice()).unwrap();
                client.process_new_packets().unwrap();
            }
            if !server.is_handshaking() && !client.is_handshaking() {
                break;
            }
        }
        server
    }

    #[test]
    fn full_and_resumed_handshakes_require_a_fresh_key_exchange() {
        for version in [TLSv1_2, TLSv1_3] {
            let mut provider = crate::server_provider_with_pqc(false, false);
            Arc::make_mut(&mut provider)
                .cipher_suites
                .retain(|s| s.version().version == version);
            let (mut server, client) = configs(provider);
            server.ticketer = Ticketer::new().unwrap();
            server.send_tls13_tickets = 1;
            let floor = standard();
            floor.check_server_config(&server).unwrap();
            let (server, client) = (Arc::new(server), Arc::new(client));
            let mut first = handshake(server.clone(), client.clone());
            assert_eq!(first.protocol_version(), Some(version));
            assert_eq!(floor.check_connection(&mut first), Ok(()));
            let mut resumed = handshake(server, client);
            assert_eq!(
                resumed.handshake_kind(),
                Some(rustls::HandshakeKind::Resumed)
            );
            let expected = if version == TLSv1_2 {
                Err(FloorError::MissingEphemeralExchange)
            } else {
                Ok(())
            };
            assert_eq!(floor.check_connection(&mut resumed), expected);
        }
    }

    #[test]
    fn tls12_ticket_lifetime_is_checked_when_tls13_ticket_counts_are_zero() {
        let mut provider = crate::server_provider_with_pqc(false, false);
        Arc::make_mut(&mut provider)
            .cipher_suites
            .retain(|s| s.version().version == TLSv1_2);
        let (mut server, _client) = configs(provider);
        server.ticketer = Ticketer::new().unwrap();
        server.send_tls13_tickets = 0;
        let zero_floor =
            CipherSuiteFloorGuard::new(TLSv1_2, Mode::Standard, 0, &[]).unwrap();
        assert_eq!(
            zero_floor.check_server_config(&server),
            Err(FloorError::InvalidTicketLifetime)
        );
    }
}
