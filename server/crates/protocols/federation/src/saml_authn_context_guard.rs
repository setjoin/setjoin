//! SAML 2.0 authentication assurance after pinned assertion signature, issuer,
//! audience and request correlation checks. Use the same signed element for
//! this check and the assertion window and recipient guards. The host still
//! owns atomic replay consumption before issuing a session.
//!
//! Serialize checks and authoritative observations per SP generation. Restore
//! terminal evidence and the clock watermark across restarts and replicas.
//! Never log projections or expose internal refusal reasons to the peer.
#![forbid(unsafe_code)]

use super::saml_assertion_window_guard::{SamlProvider, MAX_WINDOW_SECONDS};
use super::saml_recipient_pin_guard::RecipientProvider;
use setjoin_contracts::ids::{ActorId, Generation};

const MAX_ENTITY_BYTES: usize = 1024;
const MAX_ID_BYTES: usize = 512;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

pub const PASSWORD: &str = "urn:oasis:names:tc:SAML:2.0:ac:classes:Password";
pub const PASSWORD_PROTECTED_TRANSPORT: &str =
    "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport";
pub const REFEDS_MFA: &str = "https://refeds.org/profile/mfa";
pub const X509: &str = "urn:oasis:names:tc:SAML:2.0:ac:classes:X509";
/// Private profile agreed with the IdP. SAML 2.0 defines no FIDO2 class.
pub const FIDO2: &str = "urn:setjoin:authn:fido2";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidPolicy,
    InvalidTime,
    Unauthorized,
    InvalidAssertion,
    InsufficientAssurance,
    ReauthenticationRequired,
    Revoked,
    Compromised,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub sp_entity_id: &'a str,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Revoked,
    Compromised,
}

/// Trusted registration evidence, independent of any incoming assertion.
#[derive(Clone, Copy)]
pub struct Observation<'a> {
    pub binding: Binding<'a>,
    pub state: State,
}

/// Ascending floors. Only enroll IdPs whose X.509 and FIDO2 profiles require
/// phishing-resistant, multi-factor user verification. A certificate alone
/// does not establish that contract.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum Assurance {
    Password,
    Mfa,
    PhishingResistant,
}

impl Assurance {
    fn from_class_ref(value: &str) -> Result<Self, Denial> {
        match value {
            PASSWORD | PASSWORD_PROTECTED_TRANSPORT => Ok(Self::Password),
            REFEDS_MFA => Ok(Self::Mfa),
            X509 | FIDO2 => Ok(Self::PhishingResistant),
            _ => Err(Denial::InsufficientAssurance),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub minimum: Assurance,
    /// Inclusive maximum age in seconds, from 1 through MAX_WINDOW_SECONDS.
    pub max_age_seconds: i64,
    pub force_authn: bool,
}

/// Server-side policy and subject for this exact verified assertion. Pin
/// SHA-256 of its XML ID independently of the AuthnStatement projection.
/// Recover ForceAuthn and request time from the original SP transaction.
#[derive(Clone, Copy)]
pub struct Expected<'a> {
    pub live: Observation<'a>,
    pub owner: ActorId,
    pub owner_generation: Generation,
    pub assertion_id_digest: [u8; 32],
    pub policy: Policy,
    pub request_issued_at: Option<i64>,
}

#[derive(Clone, Copy)]
pub struct AuthnStatement<'a> {
    pub class_refs: &'a [&'a str],
    pub authn_instant: i64,
    /// Trusted evidence of new authentication for this correlated request.
    /// Set false for reuse or uncertainty, including same-second SSO. Never
    /// infer this from the assertion IssueInstant or ForceAuthn flag.
    pub fresh_for_request: bool,
}

/// Project every statement and ClassRef from the exact signed assertion.
/// Reject ambiguous XML and missing timestamps before projection. Times are
/// Unix seconds. The binding comes from the verification context.
#[derive(Clone, Copy)]
pub struct VerifiedAssertion<'a> {
    pub binding: Binding<'a>,
    pub assertion_id: &'a str,
    pub issued_at: i64,
    pub statements: &'a [AuthnStatement<'a>],
}

impl VerifiedAssertion<'_> {
    fn statement(
        &self,
        provider: &impl SamlProvider,
        pin: [u8; 32],
        minimum: Assurance,
    ) -> Result<&AuthnStatement<'_>, Denial> {
        let [statement] = self.statements else {
            return Err(Denial::InvalidAssertion);
        };
        let [class_ref] = statement.class_refs else {
            return Err(Denial::InvalidAssertion);
        };
        if !xml_id(self.assertion_id) {
            return Err(Denial::InvalidAssertion);
        }
        let digest = provider.sha256(self.assertion_id);
        if provider.ct_eq(pin, [0; 32])
            | provider.ct_eq(digest, [0; 32])
            | !provider.ct_eq(pin, digest)
        {
            return Err(Denial::InvalidAssertion);
        }
        if Assurance::from_class_ref(class_ref)? < minimum {
            return Err(Denial::InsufficientAssurance);
        }
        Ok(statement)
    }
}

// Pin the registered identifier byte for byte, without URL normalization.
fn valid_entity(entity: &str, provider: &impl SamlProvider) -> bool {
    if !(1..=MAX_ENTITY_BYTES).contains(&entity.len())
        || !entity.bytes().all(|b| b.is_ascii_graphic())
    {
        return false;
    }
    if let Some(urn) = entity.strip_prefix("urn:") {
        return urn.split_once(':').is_some_and(|(namespace, name)| {
            (2..=32).contains(&namespace.len())
                && !namespace.starts_with('-')
                && !namespace.ends_with('-')
                && namespace
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !name.is_empty()
        });
    }
    provider.valid_acs(entity)
}

// Same bounded ASCII NCName profile as the assertion window guard.
fn xml_id(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= MAX_ID_BYTES
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Use the sibling `saml_recipient_pin_provider!` for sealed direct users,
/// canonical HTTPS validation and RustCrypto CtOutput comparisons.
pub struct SamlAuthnContextGuard<'a, P> {
    binding: Binding<'a>,
    provider: P,
    state: State,
    last_now: i64,
}

impl<'a, P: RecipientProvider> SamlAuthnContextGuard<'a, P> {
    pub fn new(binding: Binding<'a>, provider: P) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.generation == Generation(0)
            || !valid_entity(binding.sp_entity_id, &provider)
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            provider,
            state: State::Active,
            last_now: 0,
        })
    }

    /// Import registration state without a clock, policy, assertion or user.
    /// Only a new registration generation can clear a terminal observation.
    pub fn observe(&mut self, live: &Observation<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if matches!(self.state, State::Active) {
            self.state = live.state;
        }
        match self.state {
            State::Active => Ok(()),
            State::Revoked => Err(Denial::Revoked),
            State::Compromised => Err(Denial::Compromised),
        }
    }

    /// Sample trusted Unix seconds under the registration lock. A successful
    /// check establishes assurance only and does not consume the assertion.
    pub fn check(
        &mut self,
        user: &P::User,
        expected: &Expected<'_>,
        assertion: &VerifiedAssertion<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        // Apply matching authority updates even alongside a foreign assertion.
        // Never reveal the resulting state to a mismatched projection.
        let observed = self.observe(&expected.live);
        if assertion.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        observed?;
        let policy = expected.policy;
        if !(1..=MAX_WINDOW_SECONDS).contains(&policy.max_age_seconds) {
            return Err(Denial::InvalidPolicy);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        if expected.owner_generation == Generation(0)
            || !self.provider.require_direct_user(
                user,
                self.binding.tenant_id,
                expected.owner,
                expected.owner_generation,
            )
        {
            return Err(Denial::Unauthorized);
        }
        let statement =
            assertion.statement(&self.provider, expected.assertion_id_digest, policy.minimum)?;
        let instant = statement.authn_instant;
        if !(0..=now).contains(&assertion.issued_at)
            || !(0..=assertion.issued_at).contains(&instant)
            || expected
                .request_issued_at
                .is_some_and(|t| !(0..=assertion.issued_at).contains(&t))
        {
            return Err(Denial::InvalidTime);
        }
        // Fence rollback even when this trusted time establishes staleness.
        let age = now.checked_sub(instant).ok_or(Denial::InvalidTime)?;
        self.last_now = now;
        if age > policy.max_age_seconds {
            return Err(Denial::InvalidTime);
        }
        if policy.force_authn
            && (!statement.fresh_for_request
                || expected.request_issued_at.is_none_or(|t| instant < t))
        {
            return Err(Denial::ReauthenticationRequired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const BINDING: Binding<'static> = Binding {
        tenant_id: 1,
        sp_entity_id: "urn:example:sp",
        generation: Generation(3),
    };
    const LIVE: Observation<'static> = Observation {
        binding: BINDING,
        state: State::Active,
    };
    const STATEMENT: AuthnStatement<'static> = AuthnStatement {
        class_refs: &[REFEDS_MFA],
        authn_instant: 100,
        fresh_for_request: true,
    };
    const ASSERTION: VerifiedAssertion<'static> = VerifiedAssertion {
        binding: BINDING,
        assertion_id: "_signed",
        issued_at: 102,
        statements: &[STATEMENT],
    };
    type User = (Option<i64>, i64, Generation);
    const USER: User = (Some(1), 7, Generation(2));

    #[derive(Default)]
    struct Checks {
        authorizations: Cell<usize>,
        comparisons: Cell<usize>,
    }

    impl SamlProvider for Checks {
        fn sha256(&self, value: &str) -> [u8; 32] {
            if value == "_zero" {
                return [0; 32];
            }
            // The contracts digest hashes these NCName fixtures verbatim.
            let hex = setjoin_contracts::command::request_digest_v1(value);
            setjoin_contracts::ids::Digest::from_hex(&hex).unwrap().0
        }

        fn ct_eq(&self, left: [u8; 32], right: [u8; 32]) -> bool {
            self.comparisons.set(self.comparisons.get() + 1);
            left == right
        }

        fn valid_acs(&self, url: &str) -> bool {
            url == "https://sp.example/metadata"
        }
    }

    impl RecipientProvider for Checks {
        type User = User;

        fn require_direct_user(
            &self,
            user: &User,
            tenant: i64,
            owner: ActorId,
            generation: Generation,
        ) -> bool {
            self.authorizations.set(self.authorizations.get() + 1);
            *user == (Some(tenant), owner.get(), generation)
        }
    }

    fn guard() -> SamlAuthnContextGuard<'static, Checks> {
        SamlAuthnContextGuard::new(BINDING, Checks::default()).unwrap()
    }

    fn expected() -> Expected<'static> {
        Expected {
            live: LIVE,
            owner: ActorId::new(7).unwrap(),
            owner_generation: USER.2,
            assertion_id_digest: Checks::default().sha256(ASSERTION.assertion_id),
            policy: Policy {
                minimum: Assurance::Mfa,
                max_age_seconds: 30,
                force_authn: true,
            },
            request_issued_at: Some(100),
        }
    }

    #[test]
    fn exact_class_hierarchy_never_upgrades_unknown_or_unspecified() {
        use Assurance::{Mfa, Password, PhishingResistant};
        for (class, allowed) in [
            (PASSWORD, [true, false, false]),
            (PASSWORD_PROTECTED_TRANSPORT, [true, false, false]),
            (REFEDS_MFA, [true, true, false]),
            (X509, [true; 3]),
            (FIDO2, [true; 3]),
            (
                "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified",
                [false; 3],
            ),
            ("https://refeds.org/profile/mfa/extra", [false; 3]),
            ("https://refeds.org/profile/MFA", [false; 3]),
            ("urn:setjoin:authn:fido2\u{fe00}", [false; 3]),
            ("X509", [false; 3]),
            ("", [false; 3]),
        ] {
            let assertion = VerifiedAssertion {
                statements: &[AuthnStatement {
                    class_refs: &[class],
                    ..STATEMENT
                }],
                ..ASSERTION
            };
            for (minimum, passes) in [Password, Mfa, PhishingResistant].into_iter().zip(allowed) {
                let mut e = expected();
                e.policy.minimum = minimum;
                let result = guard().check(&USER, &e, &assertion, 105);
                assert_eq!(
                    result,
                    if passes {
                        Ok(())
                    } else {
                        Err(Denial::InsufficientAssurance)
                    }
                );
            }
        }
    }

    #[test]
    fn force_authn_requires_both_request_freshness_and_new_authentication() {
        for (force, request, instant, fresh, allowed) in [
            (true, Some(100), 100, true, true),
            (true, Some(100), 101, true, true),
            (true, Some(100), 99, true, false),
            (true, Some(100), 100, false, false),
            (true, Some(100), 101, false, false),
            (true, None, 101, true, false),
            (false, Some(100), 99, false, true),
            (false, None, 99, false, true),
        ] {
            let mut e = expected();
            e.policy.force_authn = force;
            e.request_issued_at = request;
            let assertion = VerifiedAssertion {
                statements: &[AuthnStatement {
                    authn_instant: instant,
                    fresh_for_request: fresh,
                    ..STATEMENT
                }],
                ..ASSERTION
            };
            let result = guard().check(&USER, &e, &assertion, 105);
            assert_eq!(
                result,
                if allowed {
                    Ok(())
                } else {
                    Err(Denial::ReauthenticationRequired)
                }
            );
        }
    }

    #[test]
    fn inclusive_age_cap_and_rollback_fence_survive_staleness() {
        for force in [true, false] {
            let mut g = guard();
            let mut e = expected();
            e.policy.force_authn = force;
            assert_eq!(g.check(&USER, &e, &ASSERTION, 130), Ok(()));
            assert_eq!(
                g.check(&USER, &e, &ASSERTION, 131),
                Err(Denial::InvalidTime)
            );
            assert_eq!(
                g.check(&USER, &e, &ASSERTION, 130),
                Err(Denial::InvalidTime)
            );
        }
    }

    #[test]
    fn invalid_clocks_or_policy_cannot_move_the_watermark() {
        let mut g = guard();
        let mut e = expected();
        assert_eq!(g.check(&USER, &e, &ASSERTION, 102), Ok(()));
        for now in [i64::MIN, -1, 101, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.check(&USER, &e, &ASSERTION, now),
                Err(Denial::InvalidTime)
            );
            assert_eq!(g.last_now, 102);
        }
        for age in [i64::MIN, -1, 0, MAX_WINDOW_SECONDS + 1, i64::MAX] {
            e.policy.max_age_seconds = age;
            assert_eq!(
                g.check(&USER, &e, &ASSERTION, 999),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(g.last_now, 102);
        }
        e.policy.max_age_seconds = MAX_WINDOW_SECONDS;
        assert_eq!(g.check(&USER, &e, &ASSERTION, 103), Ok(()));
    }

    #[test]
    fn request_authentication_and_issue_times_are_ordered() {
        for (request, instant, issue) in [
            (-1, 100, 102),
            (103, 100, 102),
            (0, i64::MIN, 102),
            (0, 103, 102),
            (0, i64::MAX, 102),
            (0, 100, -1),
            (0, 100, 106),
            (0, 100, i64::MAX),
        ] {
            let e = Expected {
                request_issued_at: Some(request),
                ..expected()
            };
            let assertion = VerifiedAssertion {
                issued_at: issue,
                statements: &[AuthnStatement {
                    authn_instant: instant,
                    ..STATEMENT
                }],
                ..ASSERTION
            };
            assert_eq!(
                guard().check(&USER, &e, &assertion, 105),
                Err(Denial::InvalidTime)
            );
        }
        let e = Expected {
            request_issued_at: Some(0),
            ..expected()
        };
        let assertion = VerifiedAssertion {
            issued_at: 0,
            statements: &[AuthnStatement {
                authn_instant: 0,
                ..STATEMENT
            }],
            ..ASSERTION
        };
        assert_eq!(guard().check(&USER, &e, &assertion, 0), Ok(()));
    }

    #[test]
    fn rejects_missing_and_duplicate_statements_and_class_refs() {
        let weak = AuthnStatement {
            class_refs: &[PASSWORD],
            ..STATEMENT
        };
        for statements in [
            &[][..],
            &[STATEMENT, STATEMENT],
            &[STATEMENT, weak],
            &[weak, STATEMENT],
            &[AuthnStatement {
                class_refs: &[],
                ..STATEMENT
            }],
            &[AuthnStatement {
                class_refs: &[REFEDS_MFA, REFEDS_MFA],
                ..STATEMENT
            }],
        ] {
            let assertion = VerifiedAssertion {
                statements,
                ..ASSERTION
            };
            assert_eq!(
                guard().check(&USER, &expected(), &assertion, 105),
                Err(Denial::InvalidAssertion)
            );
        }
    }

    #[test]
    fn pin_requires_two_nonzero_digests_and_full_comparison() {
        let pin = expected().assertion_id_digest;
        for (assertion_id, assertion_id_digest) in [
            ("_signed", [0; 32]),
            ("_zero", [0; 32]),
            ("_zero", pin),
            ("_signeD", pin),
        ] {
            let mut g = guard();
            let assertion = VerifiedAssertion {
                assertion_id,
                ..ASSERTION
            };
            let e = Expected {
                assertion_id_digest,
                ..expected()
            };
            assert_eq!(
                g.check(&USER, &e, &assertion, 105),
                Err(Denial::InvalidAssertion)
            );
            assert_eq!(g.provider.comparisons.get(), 3);
            assert_eq!(g.last_now, 0);
        }
    }

    #[test]
    fn identifiers_are_bounded_visible_and_unambiguous() {
        for suffix in [
            " ",
            "\t",
            "\u{c}",
            "\u{85}",
            "\u{a0}",
            "\u{34f}",
            "\u{115f}",
            "\u{1160}",
            "\u{202e}",
            "\u{2066}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{fe0f}",
            "\u{e0100}",
            "\u{e01ef}",
            &"a".repeat(MAX_ENTITY_BYTES + 1),
        ] {
            let entity = format!("urn:example:sp{suffix}");
            let binding = Binding {
                sp_entity_id: &entity,
                ..BINDING
            };
            assert!(SamlAuthnContextGuard::new(binding, Checks::default()).is_err());
            let id = format!("_signed{suffix}");
            assert!(!xml_id(&id));
        }
        for id in [
            "",
            "0id",
            "id:other",
            "id/other",
            &"x".repeat(MAX_ID_BYTES + 1),
        ] {
            let assertion = VerifiedAssertion {
                assertion_id: id,
                ..ASSERTION
            };
            let e = Expected {
                assertion_id_digest: Checks::default().sha256(id),
                ..expected()
            };
            assert_eq!(
                guard().check(&USER, &e, &assertion, 105),
                Err(Denial::InvalidAssertion)
            );
        }
        assert!(xml_id(&"x".repeat(MAX_ID_BYTES)));
        let https = Binding {
            sp_entity_id: "https://sp.example/metadata",
            ..BINDING
        };
        assert!(SamlAuthnContextGuard::new(https, Checks::default()).is_ok());
    }

    #[test]
    fn registration_and_direct_owner_must_be_live() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                sp_entity_id: "",
                ..BINDING
            },
            Binding {
                sp_entity_id: "urn:example:",
                ..BINDING
            },
        ] {
            assert!(matches!(
                SamlAuthnContextGuard::new(binding, Checks::default()),
                Err(Denial::InvalidBinding)
            ));
        }
        let mut g = guard();
        let e = Expected {
            owner_generation: Generation(0),
            ..expected()
        };
        assert_eq!(
            g.check(&USER, &e, &ASSERTION, 105),
            Err(Denial::Unauthorized)
        );
        assert_eq!(g.provider.authorizations.get(), 0);
        for user in [
            (None, 7, USER.2),
            (Some(2), 7, USER.2),
            (Some(1), 8, USER.2),
            (Some(1), 7, Generation(1)),
        ] {
            assert_eq!(
                g.check(&user, &expected(), &ASSERTION, 105),
                Err(Denial::Unauthorized)
            );
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn foreign_binding_cannot_set_or_read_a_terminal_fence() {
        for binding in [
            Binding {
                tenant_id: 2,
                ..BINDING
            },
            Binding {
                sp_entity_id: "urn:example:SP",
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Observation {
                binding,
                state: State::Compromised,
            };
            assert_eq!(g.observe(&foreign), Err(Denial::InvalidBinding));
            let assertion = VerifiedAssertion {
                binding,
                ..ASSERTION
            };
            assert_eq!(
                g.check(&USER, &expected(), &assertion, 105),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(g.check(&USER, &expected(), &ASSERTION, 105), Ok(()));
            let revoked = Observation {
                state: State::Revoked,
                ..LIVE
            };
            let update = Expected {
                live: revoked,
                ..expected()
            };
            assert_eq!(
                g.check(&USER, &update, &assertion, -1),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(
                g.check(&USER, &expected(), &assertion, 105),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(g.observe(&foreign), Err(Denial::InvalidBinding));
            assert_eq!(g.observe(&LIVE), Err(Denial::Revoked));
        }
    }

    #[test]
    fn terminal_observation_precedes_user_clock_policy_and_assertion() {
        for (state, reason) in [
            (State::Revoked, Denial::Revoked),
            (State::Compromised, Denial::Compromised),
        ] {
            let mut g = guard();
            let mut e = expected();
            e.live.state = state;
            e.policy.max_age_seconds = 0;
            e.assertion_id_digest = [0; 32];
            let bad_user = (None, 0, Generation(0));
            assert_eq!(g.check(&bad_user, &e, &ASSERTION, -1), Err(reason));
            assert_eq!(
                g.check(&USER, &expected(), &ASSERTION, i64::MAX),
                Err(reason)
            );
            assert_eq!(g.check(&USER, &expected(), &ASSERTION, 105), Err(reason));
            assert_eq!(g.provider.authorizations.get(), 0);
            assert_eq!(g.provider.comparisons.get(), 0);
            assert_eq!(g.last_now, 0);
            let mut direct = guard();
            assert_eq!(direct.observe(&e.live), Err(reason));
            assert_eq!(direct.observe(&LIVE), Err(reason));
        }
    }
}
