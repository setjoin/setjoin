//! Tenant-scoped LDAP protection checks after authentication and before each
//! directory read. Use the current connection's negotiated layers, never client
//! claims, advertised capabilities or evidence retained across a rebind.
//! The caller still owns credential verification, query classification and ACLs.
#![forbid(unsafe_code)]

pub const MIN_SENSITIVE_SSF: u16 = 128;
const MAX_SSF: u16 = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// May raise the sensitive query floor, never lower it.
    pub min_sensitive_ssf: u16,
    /// Require message signing even inside TLS. Simple Bind cannot supply it.
    pub require_sasl_signing: bool,
    /// Require successful verification against this connection's TLS channel.
    pub require_channel_binding: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            min_sensitive_ssf: MIN_SENSITIVE_SSF,
            require_sasl_signing: true,
            require_channel_binding: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    Bind,
    Query,
    SensitiveQuery,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tls {
    Absent,
    Unverified,
    Verified { ssf: u16 },
}

/// Active protection of LDAP messages. Sealing includes integrity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SaslLayer {
    AuthenticationOnly,
    Signed,
    Sealed { ssf: u16 },
}

/// Supply the resolved inner mechanism, including for SPNEGO.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BindMethod {
    Simple,
    Kerberos(SaslLayer),
    NtlmV2(SaslLayer),
    NtlmV1,
    Anonymous,
    Unsupported,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChannelBinding {
    Missing,
    /// The SASL provider verified the token against this TLS session.
    Verified,
    /// Includes a supplied but unverified token or a verification failure.
    Invalid,
}

/// From the authenticated principal and the transport and SASL providers.
/// Keep credentials, DNs and channel-binding bytes outside the guard.
#[derive(Clone, Copy)]
pub struct Session {
    pub tenant_id: i64,
    pub user_id: i64,
    pub method: BindMethod,
    pub tls: Tls,
    pub channel_binding: ChannelBinding,
}

/// Internal reasons only. Use a generic refusal on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    InvalidPolicy,
    InvalidScope,
    MethodDenied,
    InvalidProtection,
    TlsRequired,
    SigningRequired,
    ChannelBindingRequired,
    InvalidChannelBinding,
    InsufficientSsf,
}

pub struct SaslSsfFloorGuard {
    tenant_id: i64,
    policy: Policy,
}

impl SaslSsfFloorGuard {
    /// Use the target directory's trusted tenant and policy.
    pub fn new(tenant_id: i64, policy: Policy) -> Result<Self, Rejection> {
        if tenant_id <= 0 {
            return Err(Rejection::InvalidScope);
        }
        if !(MIN_SENSITIVE_SSF..=MAX_SSF).contains(&policy.min_sensitive_ssf) {
            return Err(Rejection::InvalidPolicy);
        }
        Ok(Self { tenant_id, policy })
    }

    /// Check Bind before installing the principal. Treat unclassified reads
    /// as sensitive. A successful Bind never exempts a later query.
    pub fn check(&self, session: Session, operation: Operation) -> Result<(), Rejection> {
        if session.tenant_id != self.tenant_id || session.user_id <= 0 {
            return Err(Rejection::InvalidScope);
        }
        let tls_ssf = match session.tls {
            Tls::Absent => 0,
            Tls::Verified { ssf } if (2..=MAX_SSF).contains(&ssf) => ssf,
            _ => return Err(Rejection::InvalidProtection),
        };
        let sasl_ssf = match session.method {
            BindMethod::Simple if tls_ssf < MIN_SENSITIVE_SSF => {
                return Err(Rejection::TlsRequired)
            }
            BindMethod::Simple => 0,
            BindMethod::Kerberos(layer) => layer.ssf(MAX_SSF)?,
            BindMethod::NtlmV2(layer) => layer.ssf(128)?,
            BindMethod::NtlmV1 | BindMethod::Anonymous | BindMethod::Unsupported => {
                return Err(Rejection::MethodDenied);
            }
        };

        match session.channel_binding {
            ChannelBinding::Missing if self.policy.require_channel_binding => {
                return Err(Rejection::ChannelBindingRequired);
            }
            ChannelBinding::Missing => {}
            ChannelBinding::Verified if tls_ssf > 0 && session.method != BindMethod::Simple => {}
            _ => return Err(Rejection::InvalidChannelBinding),
        }
        // Without SASL integrity, only strong TLS can protect the Bind and reads.
        if sasl_ssf == 0 && (self.policy.require_sasl_signing || tls_ssf < MIN_SENSITIVE_SSF) {
            return Err(Rejection::SigningRequired);
        }
        // Nested layers do not add their key strengths.
        if operation == Operation::SensitiveQuery
            && tls_ssf.max(sasl_ssf) < self.policy.min_sensitive_ssf
        {
            return Err(Rejection::InsufficientSsf);
        }
        Ok(())
    }
}

impl SaslLayer {
    fn ssf(self, max: u16) -> Result<u16, Rejection> {
        match self {
            Self::AuthenticationOnly => Ok(0),
            Self::Signed => Ok(1),
            Self::Sealed { ssf } if (2..=max).contains(&ssf) => Ok(ssf),
            Self::Sealed { .. } => Err(Rejection::InvalidProtection),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Operation::{Bind, Query, SensitiveQuery};
    use SaslLayer::{AuthenticationOnly, Sealed, Signed};

    const SESSION: Session = Session {
        tenant_id: 7,
        user_id: 42,
        method: BindMethod::Kerberos(Signed),
        tls: Tls::Verified { ssf: 128 },
        channel_binding: ChannelBinding::Verified,
    };
    const NO_CBT: Policy = Policy {
        min_sensitive_ssf: 128,
        require_sasl_signing: true,
        require_channel_binding: false,
    };
    const ALLOW_TLS_ONLY: Policy = Policy {
        require_sasl_signing: false,
        ..NO_CBT
    };

    fn guard(policy: Policy) -> SaslSsfFloorGuard {
        SaslSsfFloorGuard::new(SESSION.tenant_id, policy).unwrap()
    }

    #[test]
    fn validates_policy_and_target_before_use() {
        for tenant in [i64::MIN, -1, 0] {
            assert!(matches!(
                SaslSsfFloorGuard::new(tenant, Policy::default()),
                Err(Rejection::InvalidScope)
            ));
        }
        for min_sensitive_ssf in [0, 127, 257, u16::MAX] {
            let policy = Policy {
                min_sensitive_ssf,
                ..ALLOW_TLS_ONLY
            };
            assert!(matches!(
                SaslSsfFloorGuard::new(7, policy),
                Err(Rejection::InvalidPolicy)
            ));
        }
    }

    #[test]
    fn scope_is_checked_on_every_operation_before_protection() {
        let guard = guard(Policy::default());
        for (tenant_id, user_id) in [(0, 42), (-1, 42), (8, 42), (7, 0), (7, -1)] {
            let session = Session {
                tenant_id,
                user_id,
                ..SESSION
            };
            for op in [Bind, Query, SensitiveQuery] {
                assert_eq!(guard.check(session, op), Err(Rejection::InvalidScope));
            }
        }
        let invalid = Session {
            tenant_id: 8,
            tls: Tls::Unverified,
            ..SESSION
        };
        assert_eq!(guard.check(invalid, Bind), Err(Rejection::InvalidScope));
    }

    #[test]
    fn signing_and_binding_are_independent_of_tls_strength() {
        let guard = guard(Policy::default());
        let unsigned = Session {
            method: BindMethod::Kerberos(AuthenticationOnly),
            ..SESSION
        };
        let missing = Session {
            channel_binding: ChannelBinding::Missing,
            ..SESSION
        };
        for op in [Bind, Query, SensitiveQuery] {
            assert_eq!(guard.check(SESSION, op), Ok(()));
            assert_eq!(guard.check(unsigned, op), Err(Rejection::SigningRequired));
            assert_eq!(
                guard.check(missing, op),
                Err(Rejection::ChannelBindingRequired)
            );
        }
    }

    #[test]
    fn simple_bind_needs_strong_tls_and_cannot_claim_sasl_protection() {
        let simple = Session {
            method: BindMethod::Simple,
            channel_binding: ChannelBinding::Missing,
            ..SESSION
        };
        let relaxed = guard(ALLOW_TLS_ONLY);
        for tls in [Tls::Absent, Tls::Verified { ssf: 127 }] {
            assert_eq!(
                relaxed.check(Session { tls, ..simple }, Bind),
                Err(Rejection::TlsRequired)
            );
        }
        assert_eq!(relaxed.check(simple, Bind), Ok(()));
        assert_eq!(relaxed.check(simple, SensitiveQuery), Ok(()));
        assert_eq!(
            guard(NO_CBT).check(simple, Bind),
            Err(Rejection::SigningRequired)
        );
        let cbt_only = Policy {
            require_channel_binding: true,
            ..ALLOW_TLS_ONLY
        };
        assert_eq!(
            guard(cbt_only).check(simple, Bind),
            Err(Rejection::ChannelBindingRequired)
        );
        let forged = Session {
            channel_binding: ChannelBinding::Verified,
            ..simple
        };
        assert_eq!(
            relaxed.check(forged, Bind),
            Err(Rejection::InvalidChannelBinding)
        );
    }

    #[test]
    fn optional_binding_never_accepts_invalid_or_impossible_evidence() {
        let guard = guard(ALLOW_TLS_ONLY);
        let invalid = Session {
            channel_binding: ChannelBinding::Invalid,
            ..SESSION
        };
        let no_tls = Session {
            tls: Tls::Absent,
            ..SESSION
        };
        for session in [invalid, no_tls] {
            assert_eq!(
                guard.check(session, Bind),
                Err(Rejection::InvalidChannelBinding)
            );
        }
        let unprotected = Session {
            method: BindMethod::Kerberos(AuthenticationOnly),
            channel_binding: ChannelBinding::Missing,
            ..no_tls
        };
        assert_eq!(
            guard.check(unprotected, Query),
            Err(Rejection::SigningRequired)
        );
    }

    #[test]
    fn sensitive_queries_require_one_layer_to_meet_the_entire_floor() {
        let guard = guard(NO_CBT);
        let signed = Session {
            tls: Tls::Absent,
            channel_binding: ChannelBinding::Missing,
            ..SESSION
        };
        assert_eq!(guard.check(signed, Bind), Ok(()));
        assert_eq!(guard.check(signed, Query), Ok(()));
        assert_eq!(
            guard.check(signed, SensitiveQuery),
            Err(Rejection::InsufficientSsf)
        );
        for (tls, layer) in [
            (Tls::Verified { ssf: 127 }, Signed),
            (Tls::Verified { ssf: 64 }, Sealed { ssf: 64 }),
            (Tls::Absent, Sealed { ssf: 127 }),
        ] {
            let weak = Session {
                tls,
                method: BindMethod::Kerberos(layer),
                ..signed
            };
            assert_eq!(
                guard.check(weak, SensitiveQuery),
                Err(Rejection::InsufficientSsf)
            );
        }
        let sealed = Session {
            method: BindMethod::Kerberos(Sealed { ssf: 128 }),
            ..signed
        };
        assert_eq!(guard.check(sealed, SensitiveQuery), Ok(()));
    }

    #[test]
    fn raised_floor_and_mechanism_limits_are_enforced() {
        let guard = guard(Policy {
            min_sensitive_ssf: 256,
            ..Policy::default()
        });
        let ntlm = Session {
            method: BindMethod::NtlmV2(Sealed { ssf: 128 }),
            ..SESSION
        };
        assert_eq!(guard.check(ntlm, Query), Ok(()));
        assert_eq!(
            guard.check(ntlm, SensitiveQuery),
            Err(Rejection::InsufficientSsf)
        );
        let impossible = Session {
            method: BindMethod::NtlmV2(Sealed { ssf: 256 }),
            ..SESSION
        };
        assert_eq!(
            guard.check(impossible, Bind),
            Err(Rejection::InvalidProtection)
        );
        let strong = Session {
            tls: Tls::Verified { ssf: 256 },
            ..ntlm
        };
        assert_eq!(guard.check(strong, SensitiveQuery), Ok(()));
    }

    #[test]
    fn malformed_protection_is_not_masked_by_a_strong_other_layer() {
        let guard = guard(Policy::default());
        let sealed = Session {
            method: BindMethod::Kerberos(Sealed { ssf: 256 }),
            ..SESSION
        };
        let unverified = Session {
            tls: Tls::Unverified,
            ..sealed
        };
        assert_eq!(
            guard.check(unverified, Bind),
            Err(Rejection::InvalidProtection)
        );
        for ssf in [0, 1, 257, u16::MAX] {
            let bad_tls = Session {
                tls: Tls::Verified { ssf },
                ..sealed
            };
            let bad_sasl = Session {
                method: BindMethod::Kerberos(Sealed { ssf }),
                ..SESSION
            };
            for session in [bad_tls, bad_sasl] {
                assert_eq!(
                    guard.check(session, Query),
                    Err(Rejection::InvalidProtection)
                );
            }
        }
    }

    #[test]
    fn downgrades_have_one_data_free_diagnostic_even_over_verified_tls() {
        let guard = guard(ALLOW_TLS_ONLY);
        for method in [
            BindMethod::NtlmV1,
            BindMethod::Anonymous,
            BindMethod::Unsupported,
        ] {
            for op in [Bind, Query, SensitiveQuery] {
                let denial = guard.check(Session { method, ..SESSION }, op).unwrap_err();
                assert_eq!(format!("{denial:?}"), "MethodDenied");
            }
        }
    }
}
