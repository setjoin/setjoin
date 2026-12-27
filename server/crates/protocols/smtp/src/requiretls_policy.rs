//! RFC 8689 message policy and pre-MAIL checks for one recipient and SMTP hop.
//! Preserve the directive across queue retries. Re-evaluate every candidate MX
//! and pooled session with fresh evidence for that destination and connection.
//! Only a successful receipt permits MAIL. Never retry by dropping REQUIRETLS.
//!
//! Local policy requires authenticated TLS even for ordinary mail and the
//! advisory TLS-Required: No header. Independent connector restrictions apply.
#![forbid(unsafe_code)]

use crate::outbound::connector_policy::TransportEvidence;

const REQUIRETLS: &str = "REQUIRETLS";
const MAX_HEADER_VALUE_BYTES: usize = 998;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inbound {
    Plaintext,
    Tls,
    /// The server advertised REQUIRETLS in this TLS session's EHLO response.
    TlsWithRequireTls,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessagePolicy {
    Unspecified,
    RequireTls,
    /// Preserve the original header when relaying.
    TlsRequiredNo,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidRequireTlsParameter,
    InvalidTlsRequiredHeader,
    ConflictingDirectives,
    EncryptionRequired,
    RequireTlsNotAdvertised,
}

impl MessagePolicy {
    /// Supply every occurrence selected case-insensitively by the envelope and
    /// header parsers, including duplicates. Parameters are whole tokens (keep
    /// any '=value'), header values are unfolded without the name or CRLF.
    /// A malformed or conflicting directive rejects the transaction.
    pub fn from_smtp(
        inbound: Inbound,
        requiretls_parameters: &[&str],
        tls_required_values: &[&str],
    ) -> Result<Self, Rejection> {
        let policy = match requiretls_parameters {
            [] => Self::Unspecified,
            [token] if token.eq_ignore_ascii_case(REQUIRETLS) => match inbound {
                Inbound::Plaintext => return Err(Rejection::EncryptionRequired),
                Inbound::Tls => return Err(Rejection::RequireTlsNotAdvertised),
                Inbound::TlsWithRequireTls => Self::RequireTls,
            },
            _ => return Err(Rejection::InvalidRequireTlsParameter),
        };
        match tls_required_values {
            [] => Ok(policy),
            [value]
                if value.len() <= MAX_HEADER_VALUE_BYTES
                    && value.trim_matches([' ', '\t']).eq_ignore_ascii_case("No") =>
            {
                if policy == Self::RequireTls {
                    Err(Rejection::ConflictingDirectives)
                } else {
                    Ok(Self::TlsRequiredNo)
                }
            }
            _ => Err(Rejection::InvalidTlsRequiredHeader),
        }
    }
}

/// DNSSEC status of the recipient's MX resolution. A secure TLSA lookup
/// alone cannot authenticate an MX selected through insecure DNS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MxLookup {
    Secure,
    Insecure,
    /// Includes bogus, indeterminate and failed lookups.
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayHop {
    pub mx: MxLookup,
    /// Trusted result after all applicable transport checks. Use None on any
    /// lookup, handshake, verification or EHLO failure. Enforced MTA-STS means
    /// a current enforce policy authorized this MX and its PKIX identity was
    /// verified. DANE means a verified association with its current secure TLSA set.
    pub transport: Option<TransportEvidence>,
    /// Exact REQUIRETLS capability from the successful EHLO *after* TLS.
    pub post_tls_requiretls: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authentication {
    MtaSts,
    Dane,
    Both,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deferral {
    MxLookupFailed,
    TransportFailed,
    Plaintext,
    UnauthenticatedMx,
    RequireTlsUnavailable,
}

/// Fixed-size, PII-free evidence. Append the returned parameter verbatim to
/// MAIL FROM as a separate token when present.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub policy: MessagePolicy,
    pub authentication: Authentication,
}

impl Receipt {
    #[must_use]
    pub fn mail_from_parameter(self) -> Option<&'static str> {
        (self.policy == MessagePolicy::RequireTls).then_some(REQUIRETLS)
    }
}

/// A deferral skips this hop. Try another independently verified MX or queue
/// for retry. Neither failure codes nor receipts contain peer-supplied text.
pub fn evaluate(policy: MessagePolicy, hop: RelayHop) -> Result<Receipt, Deferral> {
    if hop.mx == MxLookup::Failed {
        return Err(Deferral::MxLookupFailed);
    }
    let TransportEvidence::Tls {
        dane_verified,
        mta_sts_enforced,
    } = hop.transport.ok_or(Deferral::TransportFailed)?
    else {
        return Err(Deferral::Plaintext);
    };
    let authentication = match (
        mta_sts_enforced,
        dane_verified && hop.mx == MxLookup::Secure,
    ) {
        (true, true) => Authentication::Both,
        (true, false) => Authentication::MtaSts,
        (false, true) => Authentication::Dane,
        (false, false) => return Err(Deferral::UnauthenticatedMx),
    };
    if policy == MessagePolicy::RequireTls && !hop.post_tls_requiretls {
        return Err(Deferral::RequireTlsUnavailable);
    }
    Ok(Receipt {
        policy,
        authentication,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use MessagePolicy::{RequireTls, TlsRequiredNo, Unspecified};

    const POLICIES: [MessagePolicy; 3] = [Unspecified, RequireTls, TlsRequiredNo];

    fn tls(mta_sts_enforced: bool, dane_verified: bool) -> RelayHop {
        RelayHop {
            mx: MxLookup::Secure,
            transport: Some(TransportEvidence::Tls {
                dane_verified,
                mta_sts_enforced,
            }),
            post_tls_requiretls: true,
        }
    }

    #[test]
    fn directives_are_transaction_local_and_conflicts_reject() {
        let inbound = Inbound::TlsWithRequireTls;
        let parse =
            |params: &[&str], headers: &[&str]| MessagePolicy::from_smtp(inbound, params, headers);
        assert_eq!(parse(&["RequireTls"], &[]), Ok(RequireTls));
        assert_eq!(parse(&[], &[" \tnO\t"]), Ok(TlsRequiredNo));
        assert_eq!(
            parse(&["requiretls"], &["No"]),
            Err(Rejection::ConflictingDirectives)
        );
        assert_eq!(parse(&[], &[]), Ok(Unspecified));
    }

    #[test]
    fn requiretls_requires_an_encrypted_and_advertised_submission() {
        for (session, reason) in [
            (Inbound::Plaintext, Rejection::EncryptionRequired),
            (Inbound::Tls, Rejection::RequireTlsNotAdvertised),
        ] {
            for headers in [&[][..], &["No"], &["Yes"], &["No", "No"]] {
                assert_eq!(
                    MessagePolicy::from_smtp(session, &["REQUIRETLS"], headers),
                    Err(reason)
                );
            }
        }
    }

    #[test]
    fn malformed_or_duplicate_directives_never_become_absence() {
        let inbound = Inbound::TlsWithRequireTls;
        for params in [
            &["REQUIRETLS", "requiretls"][..],
            &["REQUIRETLS=No"],
            &["REQUIRETLS "],
            &["REQUIRETLS\r\n"],
            &[""],
        ] {
            assert_eq!(
                MessagePolicy::from_smtp(inbound, params, &[]),
                Err(Rejection::InvalidRequireTlsParameter)
            );
        }
        let limit = format!("{}No", " ".repeat(MAX_HEADER_VALUE_BYTES - 2));
        assert_eq!(
            MessagePolicy::from_smtp(inbound, &[], &[&limit]),
            Ok(TlsRequiredNo)
        );
        let oversized = format!("{limit} ");
        for headers in [
            &["No", "no"][..],
            &[""],
            &["Yes"],
            &["No\0"],
            &["No\r\nBcc: user@example.org"],
            &["\u{a0}No"],
            &[oversized.as_str()],
        ] {
            assert_eq!(
                MessagePolicy::from_smtp(inbound, &[], headers),
                Err(Rejection::InvalidTlsRequiredHeader)
            );
        }
    }

    #[test]
    fn verified_hops_propagate_the_bare_parameter_only_when_required() -> Result<(), Deferral> {
        for (hop, proof) in [
            (tls(true, false), Authentication::MtaSts),
            (tls(false, true), Authentication::Dane),
            (tls(true, true), Authentication::Both),
        ] {
            let receipt = evaluate(RequireTls, hop)?;
            assert_eq!(receipt.authentication, proof);
            assert_eq!(receipt.mail_from_parameter(), Some("REQUIRETLS"));
            let without_extension = RelayHop {
                post_tls_requiretls: false,
                ..hop
            };
            assert_eq!(
                evaluate(RequireTls, without_extension),
                Err(Deferral::RequireTlsUnavailable)
            );
            for policy in [Unspecified, TlsRequiredNo] {
                let receipt = evaluate(policy, without_extension)?;
                assert_eq!(receipt.policy, policy);
                assert_eq!(receipt.mail_from_parameter(), None);
            }
        }
        Ok(())
    }

    #[test]
    fn no_directive_allows_plaintext_failed_or_unverified_transport() {
        for policy in POLICIES {
            for (transport, reason) in [
                (None, Deferral::TransportFailed),
                (Some(TransportEvidence::Plaintext), Deferral::Plaintext),
                (tls(false, false).transport, Deferral::UnauthenticatedMx),
            ] {
                let hop = RelayHop {
                    transport,
                    ..tls(true, true)
                };
                assert_eq!(evaluate(policy, hop), Err(reason));
            }
        }
    }

    #[test]
    fn a_verified_tlsa_for_a_redirected_mx_cannot_authorize_a_retry() {
        let mut hop = tls(false, true);
        assert!(evaluate(RequireTls, hop).is_ok());
        hop.mx = MxLookup::Insecure;
        assert_eq!(evaluate(RequireTls, hop), Err(Deferral::UnauthenticatedMx));

        // Enforced MTA-STS can independently authenticate the MX.
        hop.transport = tls(true, true).transport;
        assert_eq!(
            evaluate(RequireTls, hop).map(|r| r.authentication),
            Ok(Authentication::MtaSts)
        );
        hop.mx = MxLookup::Failed;
        assert_eq!(evaluate(RequireTls, hop), Err(Deferral::MxLookupFailed));
    }
}
