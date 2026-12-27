//! Pure inbound policy for one recipient on one local binding. Check every
//! recipient before committing the envelope. The caller owns authentication,
//! the rate window, negative-reply scheduling and mailbox auto-reply state.

#![forbid(unsafe_code)]

use crate::receive_connector::{self, AuthMechanism, ReceiveConnector};
use std::{net::IpAddr, time::Duration};

#[derive(Clone, Copy, Debug)]
pub struct Request {
    pub peer: IpAddr,
    /// Negotiated on this connection. An advertised STARTTLS is insufficient.
    pub tls_active: bool,
    /// None for anonymous SMTP. Permission never verifies credentials.
    pub mechanism: Option<AuthMechanism>,
    /// Established session state, independent of a requested mechanism.
    pub authenticated: bool,
    pub message_bytes: u64,
    /// Total recipients on this envelope, including the candidate.
    pub recipients: u32,
    /// Accepted messages in the current window before this envelope.
    pub accepted_last_minute: u32,
}

/// Bind the policy inputs to the `smime_policy::evaluate` signature. Supply
/// verified evidence for this recipient and the same live TLS session. The
/// evaluator is mandatory and its typed refusal is preserved verbatim.
pub struct CryptoFloor<'a, Rule, Evidence, Error> {
    pub domain: &'a str,
    pub rules: &'a [Rule],
    pub evidence: Evidence,
    pub evaluate: fn(&str, &[Rule], Evidence) -> Result<(), Error>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportDecision {
    Allow,
    SuppressOof,
    Reject,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Admission {
    pub connector_id: u64,
    /// False still requires the mailbox's own out-of-office checks.
    pub suppress_oof: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection<Error> {
    NoConnector,
    Connector(receive_connector::Rejection),
    NoRecipients,
    Crypto(Error),
    TransportRejected,
    TransportUnavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal<Error> {
    pub connector_id: Option<u64>,
    pub reason: Rejection<Error>,
    pub tarpit_delay: Duration,
}

/// Select once. Refusals never retry a broader connector. Run the crypto
/// floor on the pristine message before consulting the selected connector's
/// transport rules. Neither evaluation should mutate delivery or OOF state.
pub fn admit<Rule, Evidence, Error>(
    connectors: &[ReceiveConnector],
    request: Request,
    crypto: CryptoFloor<'_, Rule, Evidence, Error>,
    transport_rule: impl FnOnce(u64) -> TransportDecision,
) -> Result<Admission, Refusal<Error>> {
    let connector =
        receive_connector::select_connector(connectors, request.peer).ok_or(Refusal {
            connector_id: None,
            reason: Rejection::NoConnector,
            tarpit_delay: Duration::ZERO,
        })?;
    let refuse = |reason| Refusal {
        connector_id: Some(connector.id),
        reason,
        tarpit_delay: connector.tarpit_delay(request.authenticated),
    };
    let connector_error = |reason| refuse(Rejection::Connector(reason));

    if let Some(mechanism) = request.mechanism {
        // Inbound BasicAuth always requires TLS, even without the connector modifier.
        if mechanism == AuthMechanism::BasicAuth && !request.tls_active {
            return Err(connector_error(receive_connector::Rejection::TlsRequired));
        }
        connector
            .auth_mechanisms
            .check(mechanism, request.tls_active)
            .map_err(connector_error)?;
    }
    if request.recipients == 0 {
        return Err(refuse(Rejection::NoRecipients));
    }
    connector
        .check_quotas(
            request.message_bytes,
            request.recipients,
            request.accepted_last_minute,
        )
        .map_err(connector_error)?;
    (crypto.evaluate)(crypto.domain, crypto.rules, crypto.evidence)
        .map_err(|error| refuse(Rejection::Crypto(error)))?;
    let suppress_oof = match transport_rule(connector.id) {
        TransportDecision::Allow => false,
        TransportDecision::SuppressOof => true,
        TransportDecision::Reject => return Err(refuse(Rejection::TransportRejected)),
        TransportDecision::Unavailable => return Err(refuse(Rejection::TransportUnavailable)),
    };
    Ok(Admission {
        connector_id: connector.id,
        suppress_oof,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receive_connector::{AuthMechanisms, Rejection as Denial, MAX_TARPIT_INTERVAL};

    fn connector(id: u64, cidr: &str) -> ReceiveConnector {
        ReceiveConnector {
            id,
            remote_ip_ranges: vec![cidr.parse().unwrap()],
            auth_mechanisms: AuthMechanisms::new(&[AuthMechanism::BasicAuth]),
            max_message_bytes: Some(1024),
            max_recipients: Some(2),
            messages_per_minute: Some(3),
            tarpit_interval: Duration::from_secs(5),
        }
    }

    fn request() -> Request {
        Request {
            peer: "::ffff:192.0.2.7".parse().unwrap(),
            tls_active: true,
            mechanism: None,
            authenticated: false,
            message_bytes: 1024,
            recipients: 2,
            accepted_last_minute: 2,
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum CryptoError {
        MissingSignature,
        WeakTls,
    }

    // Exercise argument forwarding and refusal propagation independently
    // of the evaluator's certificate and cipher tests.
    fn floor(
        evidence: Result<(), CryptoError>,
    ) -> CryptoFloor<'static, u8, Result<(), CryptoError>, CryptoError> {
        CryptoFloor {
            domain: "example.test",
            rules: &[1, 2],
            evidence,
            evaluate: |domain, rules, evidence| {
                assert_eq!(domain, "example.test");
                assert_eq!(rules, &[1, 2]);
                evidence
            },
        }
    }

    #[test]
    fn unmatched_peer_has_no_connector_or_delay() {
        let connectors = [connector(1, "2001:db8::/32")];
        assert_eq!(
            admit(&connectors, request(), floor(Ok(())), |_| unreachable!()),
            Err(Refusal {
                connector_id: None,
                reason: Rejection::NoConnector,
                tarpit_delay: Duration::ZERO,
            })
        );
    }

    #[test]
    fn basic_auth_needs_live_tls_and_explicit_permission_before_quotas() {
        let mut connectors = [connector(1, "192.0.2.0/24")];
        let mut input = Request {
            mechanism: Some(AuthMechanism::BasicAuth),
            tls_active: false,
            message_bytes: u64::MAX,
            ..request()
        };
        let check = |connectors: &[ReceiveConnector], input| {
            admit(connectors, input, floor(Ok(())), |_| {
                TransportDecision::Allow
            })
            .map_err(|e| e.reason)
        };
        assert_eq!(
            check(&connectors, input),
            Err(Rejection::Connector(Denial::TlsRequired))
        );
        input.tls_active = true;
        input.message_bytes = 1024;
        assert!(check(&connectors, input).is_ok());
        connectors[0].auth_mechanisms = AuthMechanisms::new(&[AuthMechanism::BasicAuthRequireTls]);
        assert_eq!(
            check(&connectors, input),
            Err(Rejection::Connector(Denial::MechanismDisabled))
        );
    }

    #[test]
    fn more_specific_refusal_never_falls_back_or_runs_later_checks() {
        let mut specific = connector(9, "192.0.2.7/32");
        specific.messages_per_minute = Some(0);
        specific.tarpit_interval = Duration::MAX;
        let connectors = [connector(1, "192.0.2.0/24"), specific];
        let mut crypto = floor(Ok(()));
        crypto.evaluate = |_, _, _| unreachable!();
        assert_eq!(
            admit(&connectors, request(), crypto, |_| unreachable!()),
            Err(Refusal {
                connector_id: Some(9),
                reason: Rejection::Connector(Denial::RateLimited),
                tarpit_delay: MAX_TARPIT_INTERVAL,
            })
        );
    }

    #[test]
    fn envelope_limits_and_prior_rate_count_are_distinct() {
        let connectors = [connector(1, "192.0.2.0/24")];
        for (message_bytes, recipients, accepted_last_minute, reason) in [
            (1025, 2, 2, Rejection::Connector(Denial::MessageTooLarge)),
            (1024, 3, 2, Rejection::Connector(Denial::TooManyRecipients)),
            (1024, 2, 3, Rejection::Connector(Denial::RateLimited)),
            (1024, 0, 2, Rejection::NoRecipients),
        ] {
            let input = Request {
                message_bytes,
                recipients,
                accepted_last_minute,
                ..request()
            };
            let refusal = admit(&connectors, input, floor(Ok(())), |_| unreachable!()).unwrap_err();
            assert_eq!(refusal.reason, reason);
            assert_eq!(refusal.tarpit_delay, Duration::from_secs(5));
        }
    }

    #[test]
    fn crypto_denials_survive_authentication_without_tarpitting() {
        let connectors = [connector(1, "192.0.2.0/24")];
        let input = Request {
            mechanism: Some(AuthMechanism::BasicAuth),
            authenticated: true,
            ..request()
        };
        for error in [CryptoError::MissingSignature, CryptoError::WeakTls] {
            assert_eq!(
                admit(&connectors, input, floor(Err(error)), |_| unreachable!()),
                Err(Refusal {
                    connector_id: Some(1),
                    reason: Rejection::Crypto(error),
                    tarpit_delay: Duration::ZERO,
                })
            );
        }
    }

    #[test]
    fn transport_rules_can_suppress_replies_without_refusing_delivery() {
        let connectors = [connector(9, "192.0.2.0/24"), connector(3, "192.0.2.0/24")];
        let check = |decision| {
            admit(&connectors, request(), floor(Ok(())), |id| {
                assert_eq!(id, 3);
                decision
            })
            .map(|a| (a.connector_id, a.suppress_oof))
            .map_err(|e| e.reason)
        };
        assert_eq!(check(TransportDecision::Allow), Ok((3, false)));
        assert_eq!(check(TransportDecision::SuppressOof), Ok((3, true)));
        assert_eq!(
            check(TransportDecision::Reject),
            Err(Rejection::TransportRejected)
        );
        assert_eq!(
            check(TransportDecision::Unavailable),
            Err(Rejection::TransportUnavailable)
        );
    }
}
