//! Stage B (#1552, #1530). Pin one existing OIDC link at the verified callback.
//! This guard never provisions, links or changes accounts. The host owns the
//! single-use flow, session lifetime and fresh, serialized authority reads.
//! Check each directory use under the identity fence, including after a wake.
//! Durable revocation and uniqueness of (tenant, issuer, subject) live there.
//! A successful check grants neither mailbox access nor a directory visibility
//! override. Keep the ordinary app, transport and row visibility checks.
#![forbid(unsafe_code)]

use super::VerifiedClaims;
use serde_json::Value;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::fmt;

/// Internal reasons only. Respond with a uniform refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidAssertion,
    WrongAudience,
    Unavailable,
    WrongOwner,
    WrongIdentity,
    StaleGeneration,
    Revoked,
    Ineligible,
}

/// Original link at issuance or a fresh independent read of that link.
/// The generation is the owner's authorization generation, shared with
/// the admitted user principal. Advance it on unlink or reassignment.
/// Never construct the original from current state when resuming a session.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding<'a> {
    tenant_id: i64,
    owner: ActorId,
    generation: Generation,
    issuer: &'a str,
    subject: &'a str,
}

impl fmt::Debug for Binding<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Binding([redacted])")
    }
}

fn visible(value: &str, limit: usize) -> bool {
    (1..=limit).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

fn valid_issuer(issuer: &str) -> bool {
    let Some(rest) = issuer.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split_once('/').map_or(rest, |(host, _)| host);
    visible(issuer, 2048)
        && !issuer.contains(['?', '#', '\\'])
        && !authority.is_empty()
        && !authority.contains('@')
        && url::Url::parse(issuer).is_ok_and(|url| url.host_str().is_some())
}

impl<'a> Binding<'a> {
    pub fn new(
        tenant_id: i64,
        owner: ActorId,
        generation: Generation,
        issuer: &'a str,
        subject: &'a str,
    ) -> Result<Self, Denial> {
        // OIDC Core 2. Validate the registered HTTPS issuer without ever
        // replacing its original spelling with a URL parser's serialization.
        if tenant_id <= 0
            || generation == Generation(0)
            || !visible(subject, 255)
            || !valid_issuer(issuer)
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            owner,
            generation,
            issuer,
            subject,
        })
    }
}

/// Explicit classification from the directory authority. An absent mailbox
/// alone proves neither membership nor guest status. A mailbox is metadata only.
#[derive(Clone, Copy)]
pub enum AccountClass {
    FormalMember { primary_mailbox: Option<MailboxId> },
    Guest,
    Unclassified,
}

/// Supply None for a failed, ambiguous or incomplete authority read.
#[derive(Clone, Copy)]
pub struct DirectoryEntry<'a> {
    pub binding: Binding<'a>,
    pub class: AccountClass,
    pub enabled: bool,
    pub directory_visible: bool,
    /// Inclusive owner-wide cutoff. None means confirmed absence of revocation.
    pub revoked_through: Option<Generation>,
}

impl fmt::Debug for DirectoryEntry<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DirectoryEntry([redacted])")
    }
}

#[derive(Clone, Copy)]
struct Principal {
    tenant_id: Option<i64>,
    owner: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

/// One guard per verified session. Retain only the original binding, registered
/// audience and terminal revocation state.
pub struct OidcRevocationGuard<'a> {
    binding: Binding<'a>,
    audience: &'a str,
    revoked: bool,
}

impl fmt::Debug for OidcRevocationGuard<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OidcRevocationGuard([redacted])")
    }
}

fn matches_audience(claims: &Value, expected: &str) -> bool {
    if !visible(expected, 256) {
        return false;
    }
    // The RP verified a client. Check that it was this tenant's client,
    // including the authorized party when other audiences were present.
    let party = claims.get("azp");
    if party.is_some_and(|p| p.as_str() != Some(expected)) {
        return false;
    }
    match claims.get("aud") {
        Some(Value::String(value)) => value == expected,
        Some(Value::Array(values)) => {
            (values.len() == 1 || party.is_some())
                && values
                    .iter()
                    .all(|v| v.as_str().is_some_and(|s| visible(s, 256)))
                && values.iter().any(|v| v.as_str() == Some(expected))
        }
        _ => false,
    }
}

impl<'a> OidcRevocationGuard<'a> {
    /// Use the unique stored link and its tenant's configured client ID.
    /// Binding alone authorizes nothing. Never resolve by a profile claim.
    pub fn bind(
        binding: Binding<'a>,
        audience: &'a str,
        claims: &VerifiedClaims,
        nonce: &str,
    ) -> Result<Self, Denial> {
        if !claims.nonce_matches(Some(nonce)) {
            return Err(Denial::InvalidAssertion);
        }
        if !matches_audience(&claims.raw, audience) {
            return Err(Denial::WrongAudience);
        }
        if claims.raw.get("iss").and_then(Value::as_str) != Some(binding.issuer)
            || claims.raw.get("sub").and_then(Value::as_str) != Some(binding.subject)
        {
            return Err(Denial::WrongIdentity);
        }
        Ok(Self {
            binding,
            audience,
            revoked: false,
        })
    }

    /// The trusted route supplies the current tenant and audience. Use the
    /// direct user principal from this session's admission, never a request UID.
    pub fn check_directory(
        &mut self,
        tenant_id: i64,
        audience: &str,
        user: &UserPrincipal,
        live: Option<DirectoryEntry<'_>>,
    ) -> Result<(), Denial> {
        self.check(
            tenant_id,
            audience,
            Principal {
                tenant_id: user.domain_id(),
                owner: user.user(),
                generation: user.generation(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
            },
            live,
        )
    }

    fn check(
        &mut self,
        tenant_id: i64,
        audience: &str,
        user: Principal,
        live: Option<DirectoryEntry<'_>>,
    ) -> Result<(), Denial> {
        let bound = self.binding;
        if self.revoked {
            return Err(Denial::Revoked);
        }
        let entry = live.ok_or(Denial::Unavailable)?;
        let current = entry.binding;
        if current.tenant_id != bound.tenant_id || current.owner != bound.owner {
            return Err(Denial::WrongOwner);
        }
        // Process trusted revocations even when the presenting user fails.
        // A foreign row must never poison this owner's guard.
        if current.generation > bound.generation
            || entry
                .revoked_through
                .is_some_and(|cutoff| bound.generation <= cutoff)
        {
            self.revoked = true;
            return Err(Denial::Revoked);
        }
        if entry.revoked_through == Some(Generation(0)) {
            return Err(Denial::InvalidBinding);
        }
        if tenant_id != bound.tenant_id
            || user.tenant_id != Some(bound.tenant_id)
            || user.owner != bound.owner
        {
            return Err(Denial::WrongOwner);
        }
        if audience != self.audience {
            return Err(Denial::WrongAudience);
        }
        if current.generation != bound.generation || user.generation != bound.generation {
            return Err(Denial::StaleGeneration);
        }
        if current != bound {
            return Err(Denial::WrongIdentity);
        }
        if user.guest
            || user.impersonated
            || user.agent
            || !entry.enabled
            || !entry.directory_visible
            || !matches!(entry.class, AccountClass::FormalMember { .. })
        {
            return Err(Denial::Ineligible);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ISSUER: &str = "https://idp.example.test/team";
    const SUBJECT: &str = "Member-27";
    const AUDIENCE: &str = "directory-client";
    const NONCE: &str = "test-flow";
    const TENANT: i64 = 5;
    const CURRENT: Generation = Generation(8);

    fn binding() -> Binding<'static> {
        Binding::new(TENANT, ActorId::new(27).unwrap(), CURRENT, ISSUER, SUBJECT).unwrap()
    }

    fn claims() -> VerifiedClaims {
        VerifiedClaims {
            raw: json!({
                "iss": ISSUER, "sub": SUBJECT, "aud": AUDIENCE, "nonce": NONCE,
                "email": "member@example.test", "email_verified": true
            }),
            email_verified: true,
        }
    }

    fn bind(claims: &VerifiedClaims) -> Result<OidcRevocationGuard<'static>, Denial> {
        OidcRevocationGuard::bind(binding(), AUDIENCE, claims, NONCE)
    }

    fn member() -> Principal {
        Principal {
            tenant_id: Some(TENANT),
            owner: binding().owner,
            generation: CURRENT,
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn entry() -> DirectoryEntry<'static> {
        DirectoryEntry {
            binding: binding(),
            class: AccountClass::FormalMember {
                primary_mailbox: None,
            },
            enabled: true,
            directory_visible: true,
            revoked_through: None,
        }
    }

    #[test]
    fn only_the_exact_pair_survives_email_changes_and_collisions() {
        let mut verified = claims();
        verified.raw["email"] = json!("renamed@example.test");
        assert!(bind(&verified).is_ok());
        verified.raw.as_object_mut().unwrap().remove("email");
        assert!(bind(&verified).is_ok());

        for field in ["iss", "sub"] {
            let mut incomplete = claims();
            incomplete.raw.as_object_mut().unwrap().remove(field);
            assert_eq!(bind(&incomplete).unwrap_err(), Denial::WrongIdentity);
        }
        for (field, replacement) in [
            ("iss", json!("https://other.example.test/team")),
            ("iss", json!("https://IDP.example.test/team")),
            ("iss", json!("https://idp.example.test/team/")),
            ("iss", Value::Null),
            ("sub", json!("member-27")),
            ("sub", json!("Member-27 ")),
            ("sub", json!("member@example.test")),
            ("sub", json!("")),
            ("sub", json!(27)),
            ("sub", Value::Null),
        ] {
            let mut same_email = claims();
            same_email.raw[field] = replacement;
            assert_eq!(bind(&same_email).unwrap_err(), Denial::WrongIdentity);
        }
    }

    #[test]
    fn validates_nonce_and_client_even_for_otherwise_verified_claims() {
        let mut missing = claims();
        missing.raw.as_object_mut().unwrap().remove("nonce");
        assert_eq!(bind(&missing).unwrap_err(), Denial::InvalidAssertion);
        for nonce in ["", "other-flow"] {
            assert_eq!(
                OidcRevocationGuard::bind(binding(), AUDIENCE, &claims(), nonce).unwrap_err(),
                Denial::InvalidAssertion
            );
        }
        for (aud, azp) in [
            (Value::Null, None),
            (json!(""), None),
            (json!("Directory-client"), None),
            (json!("directory-client "), None),
            (json!([]), None),
            (json!(["other"]), Some(AUDIENCE)),
            (json!([AUDIENCE, "other"]), None),
            (json!([AUDIENCE, "other"]), Some("other")),
            (json!([AUDIENCE, 1]), Some(AUDIENCE)),
            (json!([AUDIENCE, ""]), Some(AUDIENCE)),
            (json!(AUDIENCE), Some("other")),
        ] {
            let mut verified = claims();
            verified.raw["aud"] = aud;
            if let Some(party) = azp {
                verified.raw["azp"] = json!(party);
            }
            assert_eq!(bind(&verified).unwrap_err(), Denial::WrongAudience);
        }
        let mut verified = claims();
        verified.raw["aud"] = json!([AUDIENCE]);
        assert!(bind(&verified).is_ok());
        verified.raw["aud"] = json!(["other", AUDIENCE]);
        verified.raw["azp"] = json!(AUDIENCE);
        assert!(bind(&verified).is_ok());
    }

    #[test]
    fn rejects_nonpositive_and_malformed_bindings() {
        let owner = binding().owner;
        for bad in [i64::MIN, -1, 0] {
            assert!(ActorId::new(bad).is_err());
            assert!(MailboxId::new(bad).is_err());
            assert_eq!(
                Binding::new(bad, owner, CURRENT, ISSUER, SUBJECT),
                Err(Denial::InvalidBinding)
            );
        }
        assert_eq!(
            Binding::new(TENANT, owner, Generation(0), ISSUER, SUBJECT),
            Err(Denial::InvalidBinding)
        );
        for issuer in [
            "",
            " ",
            "https://",
            "https:///path",
            "http://idp.example.test",
            "https://@idp.example.test",
            "https://idp.example.test?query",
            "https://idp.example.test#fragment",
            "https://idp.example.test\n",
        ] {
            assert_eq!(
                Binding::new(TENANT, owner, CURRENT, issuer, SUBJECT),
                Err(Denial::InvalidBinding)
            );
        }
        for sub in ["", " ", " sub", "s\0ub", "sub\n", "ß", &"s".repeat(256)] {
            assert_eq!(
                Binding::new(TENANT, owner, CURRENT, ISSUER, sub),
                Err(Denial::InvalidBinding)
            );
        }
        for aud in ["", " ", "a\0b", "a\n", &"a".repeat(257)] {
            assert!(!matches_audience(&json!({"aud": aud}), aud));
        }
    }

    #[test]
    fn positive_and_length_boundaries_are_inclusive() {
        let issuer = format!("{ISSUER}/{}", "x".repeat(2048 - ISSUER.len() - 1));
        let subject = "s".repeat(255);
        let audience = "a".repeat(256);
        assert!(matches_audience(&json!({"aud": audience}), &audience));
        for (id, generation) in [(1, Generation(1)), (i64::MAX, Generation(u64::MAX))] {
            let owner = ActorId::new(id).unwrap();
            let bound = Binding::new(id, owner, generation, &issuer, &subject).unwrap();
            let mut verified = claims();
            verified.raw["iss"] = json!(issuer);
            verified.raw["sub"] = json!(subject);
            verified.raw["aud"] = json!(audience);
            let mut guard = OidcRevocationGuard::bind(bound, &audience, &verified, NONCE).unwrap();
            let user = Principal {
                tenant_id: Some(id),
                owner,
                generation,
                ..member()
            };
            let mut live = DirectoryEntry {
                binding: bound,
                ..entry()
            };
            assert_eq!(guard.check(id, &audience, user, Some(live)), Ok(()));
            live.revoked_through = Some(generation);
            assert_eq!(
                guard.check(id, &audience, user, Some(live)),
                Err(Denial::Revoked)
            );
        }
        assert!(Binding::new(
            TENANT,
            binding().owner,
            CURRENT,
            &format!("{issuer}x"),
            SUBJECT
        )
        .is_err());
    }

    #[test]
    fn formal_membership_is_explicit_and_independent_of_mailbox_presence() {
        let mut guard = bind(&claims()).unwrap();
        let mut live = entry();
        for primary_mailbox in [None, Some(MailboxId::new(9).unwrap())] {
            live.class = AccountClass::FormalMember { primary_mailbox };
            assert_eq!(guard.check(TENANT, AUDIENCE, member(), Some(live)), Ok(()));
        }
        for denied in [
            DirectoryEntry {
                class: AccountClass::Guest,
                ..entry()
            },
            DirectoryEntry {
                class: AccountClass::Unclassified,
                ..entry()
            },
            DirectoryEntry {
                enabled: false,
                ..entry()
            },
            DirectoryEntry {
                directory_visible: false,
                ..entry()
            },
        ] {
            assert_eq!(
                guard.check(TENANT, AUDIENCE, member(), Some(denied)),
                Err(Denial::Ineligible)
            );
        }
        assert_eq!(
            guard.check(TENANT, AUDIENCE, member(), None),
            Err(Denial::Unavailable)
        );
    }

    #[test]
    fn route_and_session_must_both_belong_to_the_direct_member() {
        let mut guard = bind(&claims()).unwrap();
        let live = Some(entry());
        for tenant in [-1, 0, TENANT + 1] {
            assert_eq!(
                guard.check(tenant, AUDIENCE, member(), live),
                Err(Denial::WrongOwner)
            );
        }
        for audience in ["", "other", "directory-client "] {
            assert_eq!(
                guard.check(TENANT, audience, member(), live),
                Err(Denial::WrongAudience)
            );
        }
        for user in [
            Principal {
                tenant_id: None,
                ..member()
            },
            Principal {
                tenant_id: Some(0),
                ..member()
            },
            Principal {
                tenant_id: Some(TENANT + 1),
                ..member()
            },
            Principal {
                owner: ActorId::new(28).unwrap(),
                ..member()
            },
        ] {
            assert_eq!(
                guard.check(TENANT, AUDIENCE, user, live),
                Err(Denial::WrongOwner)
            );
        }
        for user in [
            Principal {
                guest: true,
                ..member()
            },
            Principal {
                impersonated: true,
                ..member()
            },
            Principal {
                agent: true,
                ..member()
            },
        ] {
            assert_eq!(
                guard.check(TENANT, AUDIENCE, user, live),
                Err(Denial::Ineligible)
            );
        }
        for generation in [
            Generation(0),
            Generation(7),
            Generation(9),
            Generation(u64::MAX),
        ] {
            let user = Principal {
                generation,
                ..member()
            };
            assert_eq!(
                guard.check(TENANT, AUDIENCE, user, live),
                Err(Denial::StaleGeneration)
            );
        }
        assert_eq!(guard.check(TENANT, AUDIENCE, member(), live), Ok(()));
    }

    #[test]
    fn foreign_authority_cannot_revoke_and_a_changed_link_cannot_rebind() {
        let mut guard = bind(&claims()).unwrap();
        for foreign in [
            Binding {
                tenant_id: TENANT + 1,
                ..binding()
            },
            Binding {
                owner: ActorId::new(28).unwrap(),
                ..binding()
            },
        ] {
            let live = DirectoryEntry {
                binding: foreign,
                revoked_through: Some(CURRENT),
                ..entry()
            };
            assert_eq!(
                guard.check(TENANT, AUDIENCE, member(), Some(live)),
                Err(Denial::WrongOwner)
            );
        }
        for changed in [
            Binding {
                issuer: "https://other.example.test",
                ..binding()
            },
            Binding {
                subject: "Member-28",
                ..binding()
            },
        ] {
            let live = DirectoryEntry {
                binding: changed,
                ..entry()
            };
            assert_eq!(
                guard.check(TENANT, AUDIENCE, member(), Some(live)),
                Err(Denial::WrongIdentity)
            );
        }
        assert_eq!(
            guard.check(TENANT, AUDIENCE, member(), Some(entry())),
            Ok(())
        );
    }

    #[test]
    fn rejects_rollback_and_malformed_cutoffs_without_revoking_a_newer_generation() {
        let mut guard = bind(&claims()).unwrap();
        let mut live = entry();
        live.binding.generation = Generation(7);
        assert_eq!(
            guard.check(TENANT, AUDIENCE, member(), Some(live)),
            Err(Denial::StaleGeneration)
        );
        live.binding.generation = CURRENT;
        live.revoked_through = Some(Generation(0));
        assert_eq!(
            guard.check(TENANT, AUDIENCE, member(), Some(live)),
            Err(Denial::InvalidBinding)
        );
        live.revoked_through = Some(Generation(7));
        assert_eq!(guard.check(TENANT, AUDIENCE, member(), Some(live)), Ok(()));
    }

    #[test]
    fn inclusive_revocation_and_generation_advance_survive_old_live_snapshots() {
        for (generation, cutoff) in [
            (CURRENT, Some(CURRENT)),
            (CURRENT, Some(Generation(u64::MAX))),
            (Generation(9), None),
            (Generation(9), Some(Generation(0))),
        ] {
            let mut guard = bind(&claims()).unwrap();
            let mut live = entry();
            live.binding.generation = generation;
            live.revoked_through = cutoff;
            assert_eq!(
                guard.check(TENANT, "other", member(), Some(live)),
                Err(Denial::Revoked)
            );
            assert_eq!(
                guard.check(TENANT, AUDIENCE, member(), Some(entry())),
                Err(Denial::Revoked)
            );
        }
    }

    #[test]
    fn diagnostics_never_disclose_identifiers() {
        let guard = bind(&claims()).unwrap();
        assert_eq!(format!("{guard:?}"), "OidcRevocationGuard([redacted])");
        assert_eq!(format!("{:#?}", binding()), "Binding([redacted])");
        assert_eq!(format!("{:?}", entry()), "DirectoryEntry([redacted])");
    }
}
