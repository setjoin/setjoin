//! Assertion-only XMLDSig admission for authenticated SAML operations.
//! The host must verify the exact response with the registered IdP key,
//! reject parser/canonicalizer disagreement and validate the signed claims
//! (including audience, recipient and correlation). Consume claims only from
//! those verified canonical assertion bytes. Never log inputs or parser errors.
//!
//! Serialize one guard per tenant/SP generation with trusted Unix seconds.
//! Replicas, restarts and rotation require shared atomic replay consumption
//! and restoration of live fences and clock floors before opening admission.
#![forbid(unsafe_code)]

use super::saml_assertion_window_guard::{
    SamlProvider, MAX_IDS_PER_TENANT, MAX_SKEW_SECONDS, MAX_WINDOW_SECONDS,
};
use super::saml_recipient_pin_guard::RecipientProvider;
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::HashSet;

const MAX_IDPS: usize = 128;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_XML_IDS: usize = 256;
const MAX_DEPTH: usize = 32;
pub const MAX_XML_BYTES: usize = 1 << 20;
pub const MAX_NODES: u32 = 20_000;
const PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const TRANSFORMS: [&str; 2] = [
    "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
    "http://www.w3.org/2001/10/xml-exc-c14n#",
];
type Hash = [u8; 32];

/// Internal only. Use a uniform external refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidPolicy,
    InvalidTime,
    InvalidAssertion,
    Unauthorized,
    Revoked,
    Compromised,
    Replay,
    Capacity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub sp_entity_id: &'a str,
    pub generation: Generation,
}

/// A committed consumption, including its original signed validity window.
#[derive(Clone, Copy)]
pub struct ReplayEvidence<'a> {
    pub idp_entity_id: &'a str,
    pub assertion_id_digest: Hash,
    pub issued_at: i64,
    pub not_on_or_after: i64,
}

/// Authoritative registration facts only. Both terminal flags belong to the
/// pinned SP generation. Replay evidence is scoped to its registered issuer.
#[derive(Clone, Copy)]
pub struct Observation<'a> {
    pub binding: Binding<'a>,
    pub revoked: bool,
    pub compromised: bool,
    pub replay: Option<ReplayEvidence<'a>>,
}

#[derive(Clone, Copy)]
pub struct Expected<'a> {
    pub live: Observation<'a>,
    pub idp_entity_id: &'a str,
    pub owner: ActorId,
    pub owner_generation: Generation,
    pub skew_seconds: i64,
}

/// Supply only after strong, pinned assertion signature and digest verification.
/// Use the original full XML, the Reference from verified canonical SignedInfo,
/// and the issuer, SHA-256 of the exact ID and earliest exclusive expiry from
/// the canonical assertion being consumed. Never project from an unsigned tree.
#[derive(Clone, Copy)]
pub struct VerifiedAssertion<'a> {
    pub binding: Binding<'a>,
    pub issuer: &'a str,
    pub response_xml: &'a str,
    pub reference_uri: &'a str,
    pub transforms: &'a [&'a str],
    pub assertion_id_digest: Hash,
    pub issued_at: i64,
    pub not_on_or_after: i64,
}

/// Expand `saml_xml_sig_wrap_provider!(Checks)` in the host with roxmltree 0.21
/// and the recipient adapter's dependencies. It inherits the sealed direct-user
/// check and full-width SHA-256 CtOutput comparisons.
pub trait XmlProvider: RecipientProvider {
    /// Return the digest of the sole enveloping assertion's ID.
    fn inspect_xml(&self, xml: &str, reference_uri: &str) -> Result<Hash, Denial>;
}

#[macro_export]
macro_rules! saml_xml_sig_wrap_provider {
    ($name:ident) => {
        $crate::saml_recipient_pin_provider!($name);

        impl $crate::saml_xml_sig_wrap_guard::XmlProvider for $name {
            fn inspect_xml(
                &self,
                xml: &str,
                reference_uri: &str,
            ) -> Result<[u8; 32], $crate::saml_xml_sig_wrap_guard::Denial> {
                use $crate::saml_xml_sig_wrap_guard as guard;
                let invalid = guard::Denial::InvalidAssertion;
                if xml.len() > guard::MAX_XML_BYTES {
                    return Err(invalid);
                }
                let doc = ::roxmltree::Document::parse_with_options(
                    xml,
                    ::roxmltree::ParsingOptions {
                        allow_dtd: false,
                        nodes_limit: guard::MAX_NODES,
                        entity_resolver: None,
                    },
                )
                .map_err(|_| invalid)?;
                if doc.descendants().any(|n| n.is_comment() || n.is_pi()) {
                    return Err(invalid);
                }
                let elements =
                    doc.descendants()
                        .filter(|n| n.is_element())
                        .map(|n| guard::Element {
                            depth: n.ancestors().filter(|a| a.is_element()).count(),
                            parent: n.parent_element().map(|p| p.tag_name().name()),
                            namespace: n.tag_name().namespace(),
                            name: n.tag_name().name(),
                            attributes: n
                                .attributes()
                                .map(|a| (a.namespace(), a.name(), a.value())),
                        });
                guard::inspect(self, elements, reference_uri)
            }
        }
    };
}

// Public only for the host adapter. Keep the entire structural decision here
// so the same code runs in tests and in the verifier's crate.
#[doc(hidden)]
pub struct Element<'a, A> {
    pub depth: usize,
    pub parent: Option<&'a str>,
    pub namespace: Option<&'a str>,
    pub name: &'a str,
    pub attributes: A,
}

fn xml_id(id: &str) -> bool {
    let mut bytes = id.bytes();
    id.len() <= 512
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

// Each ancestor is globally unique, so checking the exact parent at every
// step proves the whole path. Include lookalike local names in the scan even
// when their namespace is wrong. No descendant or first-match selection.
const PATH: [(&str, &str, Option<&str>); 8] = [
    (PROTOCOL, "Response", None),
    (ASSERTION, "Assertion", Some("Response")),
    (DS, "Signature", Some("Assertion")),
    (DS, "SignedInfo", Some("Signature")),
    (DS, "Reference", Some("SignedInfo")),
    (DS, "Transforms", Some("Reference")),
    (DS, "Transform", Some("Transforms")),
    (DS, "Transform", Some("Transforms")),
];

#[doc(hidden)]
pub fn inspect<'a, A>(
    provider: &impl SamlProvider,
    elements: impl Iterator<Item = Element<'a, A>>,
    reference_uri: &str,
) -> Result<Hash, Denial>
where
    A: IntoIterator<Item = (Option<&'a str>, &'a str, &'a str)>,
{
    let invalid = Denial::InvalidAssertion;
    let target = reference_uri
        .strip_prefix('#')
        .filter(|id| xml_id(id))
        .ok_or(invalid)?;
    let mut required = PATH.into_iter();
    let mut algorithms = TRANSFORMS.into_iter();
    let mut ids = HashSet::new();
    for element in elements {
        let name = element.name;
        if element.depth > MAX_DEPTH
            || matches!(
                name,
                "EncryptedAssertion" | "EncryptedID" | "EncryptedData" | "Object" | "Manifest"
            )
            || element.parent == Some("Transform")
            || (element.parent == Some("Transforms") && name != "Transform")
        {
            return Err(invalid);
        }
        let mut id = None;
        let mut version = None;
        let mut uri = None;
        let mut algorithm = None;
        for (ns, key, value) in element.attributes {
            if key.eq_ignore_ascii_case("id") {
                // Reject qualified ID aliases, including xml:id and wsu:Id.
                if ns.is_some() || id.is_some() || !xml_id(value) || ids.len() >= MAX_XML_IDS {
                    return Err(invalid);
                }
                ids.try_reserve(1).map_err(|_| Denial::Capacity)?;
                if !ids.insert(value) {
                    return Err(invalid);
                }
                id = Some((key, value));
            } else {
                match (ns, key) {
                    (None, "Version") => version = Some(value),
                    (None, "URI") => uri = Some(value),
                    (None, "Algorithm") => algorithm = Some(value),
                    (Some(_), "URI" | "Algorithm" | "Version") => return Err(invalid),
                    _ => {}
                }
            }
        }
        if !PATH.iter().any(|(_, local, _)| name == *local) {
            continue;
        }
        if required.next() != Some((element.namespace.ok_or(invalid)?, name, element.parent)) {
            return Err(invalid);
        }
        match name {
            "Response" if version != Some("2.0") => return Err(invalid),
            "Assertion" if version != Some("2.0") || id != Some(("ID", target)) => {
                return Err(invalid)
            }
            "Reference" if uri != Some(reference_uri) => return Err(invalid),
            "Transform" if algorithm != algorithms.next() => return Err(invalid),
            _ => {}
        }
    }
    if required.len() != 0 {
        return Err(invalid);
    }
    Ok(provider.sha256(target))
}

fn entity_id(raw: &str) -> bool {
    (1..=2048).contains(&raw.len()) && raw.bytes().all(|b| b.is_ascii_graphic())
}

// A later increase in skew must never reopen an already consumed assertion.
fn deadline(issued_at: i64, expiry: i64) -> Result<i64, Denial> {
    let duration = expiry.checked_sub(issued_at).ok_or(Denial::InvalidTime)?;
    if issued_at < 0 || !(1..=MAX_WINDOW_SECONDS).contains(&duration) {
        return Err(Denial::InvalidTime);
    }
    expiry
        .checked_add(MAX_SKEW_SECONDS)
        .filter(|end| *end <= MAX_UNIX_SECONDS)
        .ok_or(Denial::InvalidTime)
}

struct Spent {
    digest: Hash,
    until: i64,
}

struct Idp<'a> {
    entity_id: &'a str,
    spent: Vec<Spent>,
    sealed_until: Option<i64>,
    last_now: i64,
}

impl Idp<'_> {
    fn entry(&mut self, provider: &impl SamlProvider, digest: Hash) -> Option<&mut Spent> {
        let mut found = None;
        for entry in &mut self.spent {
            if provider.ct_eq(entry.digest, digest) {
                found = Some(entry);
            }
        }
        found
    }

    fn observe_replay(
        &mut self,
        provider: &impl SamlProvider,
        evidence: ReplayEvidence<'_>,
        limit: usize,
    ) -> Result<(), Denial> {
        let digest = evidence.assertion_id_digest;
        if provider.ct_eq(digest, [0; 32]) {
            return Err(Denial::InvalidAssertion);
        }
        let until = deadline(evidence.issued_at, evidence.not_on_or_after)?;
        if until <= self.last_now {
            return Err(Denial::Replay);
        }
        if let Some(entry) = self.entry(provider, digest) {
            entry.until = entry.until.max(until);
        } else if self.spent.len() < limit {
            self.spent.push(Spent { digest, until });
        } else {
            // No clock here. Cover every unrecorded spend until its own
            // exclusive deadline, including out-of-order observations.
            self.sealed_until = Some(self.sealed_until.map_or(until, |end| end.max(until)));
            return Err(Denial::Capacity);
        }
        Err(Denial::Replay)
    }

    fn record(&mut self, entry: Spent, now: i64, limit: usize) -> Result<(), Denial> {
        // Commit the rollback fence with reclamation. A refused first use
        // cannot extend a seal or evict an unexpired ID.
        self.last_now = now;
        self.sealed_until = None;
        self.spent.retain(|e| e.until > now);
        if self.spent.len() >= limit {
            return Err(Denial::Capacity);
        }
        self.spent.push(entry);
        Ok(())
    }
}

pub struct SamlXmlSigWrapGuard<'a, P> {
    binding: Binding<'a>,
    revoked: bool,
    compromised: bool,
    idps: Vec<Idp<'a>>,
    capacity_per_idp: usize,
    provider: P,
}

impl<'a, P: XmlProvider> SamlXmlSigWrapGuard<'a, P> {
    /// Reserve disjoint quotas only for issuers from trusted configuration.
    pub fn new(
        binding: Binding<'a>,
        issuers: &[&'a str],
        capacity_per_idp: usize,
        provider: P,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.generation == Generation(0)
            || !entity_id(binding.sp_entity_id)
        {
            return Err(Denial::InvalidBinding);
        }
        if !(1..=MAX_IDPS).contains(&issuers.len())
            || capacity_per_idp == 0
            || issuers
                .len()
                .checked_mul(capacity_per_idp)
                .is_none_or(|n| n > MAX_IDS_PER_TENANT)
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut idps = Vec::<Idp>::new();
        idps.try_reserve_exact(issuers.len())
            .map_err(|_| Denial::Capacity)?;
        for &issuer in issuers {
            if !entity_id(issuer) || idps.iter().any(|idp| idp.entity_id == issuer) {
                return Err(Denial::InvalidPolicy);
            }
            let mut spent = Vec::new();
            spent
                .try_reserve_exact(capacity_per_idp)
                .map_err(|_| Denial::Capacity)?;
            idps.push(Idp {
                entity_id: issuer,
                spent,
                sealed_until: None,
                last_now: 0,
            });
        }
        Ok(Self {
            binding,
            revoked: false,
            compromised: false,
            idps,
            capacity_per_idp,
            provider,
        })
    }

    /// Import committed facts even without a user, clock, policy or XML.
    /// An error may commit a fence. Success alone grants no authorization.
    pub fn observe(&mut self, live: &Observation<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.revoked |= live.revoked;
        self.compromised |= live.compromised;
        if self.compromised {
            return Err(Denial::Compromised);
        }
        if self.revoked {
            return Err(Denial::Revoked);
        }
        if let Some(evidence) = live.replay {
            let idp = self
                .idps
                .iter_mut()
                .find(|idp| idp.entity_id == evidence.idp_entity_id)
                .ok_or(Denial::InvalidBinding)?;
            return idp.observe_replay(&self.provider, evidence, self.capacity_per_idp);
        }
        Ok(())
    }

    /// Pass None for unsigned, response-only or failed verification.
    pub fn consume(
        &mut self,
        user: &P::User,
        expected: &Expected<'_>,
        signed: Option<&VerifiedAssertion<'_>>,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(&expected.live)?;
        let signed = signed.ok_or(Denial::InvalidAssertion)?;
        if signed.binding != self.binding
            || !entity_id(expected.idp_entity_id)
            || signed.issuer != expected.idp_entity_id
        {
            return Err(Denial::InvalidBinding);
        }
        let idp = self
            .idps
            .iter_mut()
            .find(|idp| idp.entity_id == signed.issuer)
            .ok_or(Denial::InvalidBinding)?;
        let provider = &self.provider;
        let digest = signed.assertion_id_digest;
        let valid_clock = (idp.last_now..=MAX_UNIX_SECONDS).contains(&now);
        let active = |until| !valid_clock || now < until;
        if idp.sealed_until.is_some_and(active)
            || idp.entry(provider, digest).is_some_and(|e| active(e.until))
        {
            return Err(Denial::Replay);
        }
        if expected.owner_generation == Generation(0)
            || !provider.require_direct_user(
                user,
                self.binding.tenant_id,
                expected.owner,
                expected.owner_generation,
            )
        {
            return Err(Denial::Unauthorized);
        }
        let skew = expected.skew_seconds;
        if !(0..=MAX_SKEW_SECONDS).contains(&skew) {
            return Err(Denial::InvalidPolicy);
        }
        if !valid_clock {
            return Err(Denial::InvalidTime);
        }
        let until = deadline(signed.issued_at, signed.not_on_or_after)?;
        if signed.issued_at > now.checked_add(skew).ok_or(Denial::InvalidTime)?
            || now
                >= signed
                    .not_on_or_after
                    .checked_add(skew)
                    .ok_or(Denial::InvalidTime)?
        {
            return Err(Denial::InvalidTime);
        }
        let xml = signed.response_xml;
        if provider.ct_eq(digest, [0; 32])
            || signed.transforms != TRANSFORMS
            || !(1..=MAX_XML_BYTES).contains(&xml.len())
            || xml.contains("<!DOCTYPE")
            || xml.contains("<!ENTITY")
            || xml.contains("<!--")
        {
            return Err(Denial::InvalidAssertion);
        }
        let actual = provider.inspect_xml(xml, signed.reference_uri)?;
        if provider.ct_eq(actual, [0; 32]) || !provider.ct_eq(actual, digest) {
            return Err(Denial::InvalidAssertion);
        }
        idp.record(Spent { digest, until }, now, self.capacity_per_idp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding<'static> = Binding {
        tenant_id: 1,
        sp_entity_id: "urn:example:sp",
        generation: Generation(7),
    };
    const FIRST: &str = "urn:example:first";
    const SECOND: &str = "urn:example:second";
    const LIVE: Observation<'static> = Observation {
        binding: BINDING,
        revoked: false,
        compromised: false,
        replay: None,
    };
    const END: i64 = 120 + MAX_SKEW_SECONDS;

    struct Checks;

    impl SamlProvider for Checks {
        fn sha256(&self, value: &str) -> Hash {
            if value == "_zero" {
                return [0; 32];
            }
            // The fixture NCNames contain no characters requiring JSON escaping.
            let hex = setjoin_contracts::command::request_digest_v1(value);
            setjoin_contracts::ids::Digest::from_hex(&hex).unwrap().0
        }

        fn ct_eq(&self, left: Hash, right: Hash) -> bool {
            left == right
        }

        fn valid_acs(&self, _: &str) -> bool {
            false
        }
    }

    impl RecipientProvider for Checks {
        type User = bool;

        fn require_direct_user(
            &self,
            user: &bool,
            tenant: i64,
            owner: ActorId,
            generation: Generation,
        ) -> bool {
            *user && tenant == 1 && owner.get() == 2 && generation == Generation(3)
        }
    }

    type Node<'a> = Element<'a, Vec<(Option<&'a str>, &'a str, &'a str)>>;

    fn node<'a>(
        depth: usize,
        parent: Option<&'a str>,
        ns: &'a str,
        name: &'a str,
        attrs: &[(&'a str, &'a str)],
    ) -> Node<'a> {
        Element {
            depth,
            parent,
            namespace: Some(ns),
            name,
            attributes: attrs
                .iter()
                .map(|&(key, value)| (None, key, value))
                .collect(),
        }
    }

    // The host owns roxmltree. Exercise the same expanded names, attributes
    // and parent relationships its document-order iterator supplies.
    fn document<'a>(id: &'a str, uri: &'a str) -> Vec<Node<'a>> {
        vec![
            node(
                1,
                None,
                PROTOCOL,
                "Response",
                &[("ID", "_r"), ("Version", "2.0")],
            ),
            node(
                2,
                Some("Response"),
                ASSERTION,
                "Assertion",
                &[("ID", id), ("Version", "2.0")],
            ),
            node(3, Some("Assertion"), DS, "Signature", &[]),
            node(4, Some("Signature"), DS, "SignedInfo", &[]),
            node(5, Some("SignedInfo"), DS, "Reference", &[("URI", uri)]),
            node(6, Some("Reference"), DS, "Transforms", &[]),
            node(
                7,
                Some("Transforms"),
                DS,
                "Transform",
                &[("Algorithm", TRANSFORMS[0])],
            ),
            node(
                7,
                Some("Transforms"),
                DS,
                "Transform",
                &[("Algorithm", TRANSFORMS[1])],
            ),
        ]
    }

    impl XmlProvider for Checks {
        fn inspect_xml(&self, _: &str, reference_uri: &str) -> Result<Hash, Denial> {
            let id = reference_uri
                .strip_prefix('#')
                .ok_or(Denial::InvalidAssertion)?;
            inspect(self, document(id, reference_uri).into_iter(), reference_uri)
        }
    }

    fn guard() -> SamlXmlSigWrapGuard<'static, Checks> {
        SamlXmlSigWrapGuard::new(BINDING, &[FIRST, SECOND], 1, Checks).unwrap()
    }

    fn expected(idp_entity_id: &str) -> Expected<'_> {
        Expected {
            live: LIVE,
            idp_entity_id,
            owner: ActorId::new(2).unwrap(),
            owner_generation: Generation(3),
            skew_seconds: 0,
        }
    }

    fn signed<'a>(issuer: &'a str, uri: &'a str) -> VerifiedAssertion<'a> {
        VerifiedAssertion {
            binding: BINDING,
            issuer,
            response_xml: "<fixture/>",
            reference_uri: uri,
            transforms: &TRANSFORMS,
            assertion_id_digest: Checks.sha256(uri.strip_prefix('#').unwrap()),
            issued_at: 100,
            not_on_or_after: 120,
        }
    }

    fn observed(id: &str, expiry: i64) -> Observation<'static> {
        Observation {
            replay: Some(ReplayEvidence {
                idp_entity_id: FIRST,
                assertion_id_digest: Checks.sha256(id),
                issued_at: 100,
                not_on_or_after: expiry,
            }),
            ..LIVE
        }
    }

    #[test]
    fn strict_registration_and_disjoint_bounded_quotas() {
        for binding in [
            Binding {
                tenant_id: 0,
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
                sp_entity_id: "urn:example:\u{3164}",
                ..BINDING
            },
        ] {
            assert_eq!(
                SamlXmlSigWrapGuard::new(binding, &[FIRST], 1, Checks).err(),
                Some(Denial::InvalidBinding)
            );
        }
        for (ids, cap) in [
            (&[][..], 1),
            (&[FIRST, FIRST], 1),
            (&["bad id"], 1),
            (&[FIRST], 0),
            (&[FIRST, SECOND], usize::MAX),
            (&[FIRST, SECOND], MAX_IDS_PER_TENANT / 2 + 1),
        ] {
            assert_eq!(
                SamlXmlSigWrapGuard::new(BINDING, ids, cap, Checks).err(),
                Some(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn requires_complete_unique_enveloped_path_and_order() {
        let valid = || document("_a", "#_a");
        let check = |nodes: Vec<Node<'_>>| inspect(&Checks, nodes.into_iter(), "#_a");
        assert!(check(valid()).is_ok());
        for index in 0..valid().len() {
            let mut nodes = valid();
            nodes.remove(index);
            assert_eq!(check(nodes).err(), Some(Denial::InvalidAssertion));
            let mut nodes = valid();
            nodes.push(valid().remove(index));
            assert_eq!(check(nodes).err(), Some(Denial::InvalidAssertion));
            let mut nodes = valid();
            nodes[index].parent = Some("Advice");
            assert_eq!(check(nodes).err(), Some(Denial::InvalidAssertion));
            let mut nodes = valid();
            nodes[index].namespace = Some("urn:example:foreign");
            assert_eq!(check(nodes).err(), Some(Denial::InvalidAssertion));
        }
        let mut reversed = valid();
        reversed.swap(6, 7);
        let mut xpath = valid();
        xpath[6].attributes = vec![(
            None,
            "Algorithm",
            "http://www.w3.org/TR/1999/REC-xpath-19991116",
        )];
        let mut wrong_version = valid();
        wrong_version[1].attributes.pop();
        for nodes in [
            reversed,
            xpath,
            wrong_version,
            document("_b", "#_a"),
            document("_a", "#_r"),
        ] {
            assert_eq!(check(nodes).err(), Some(Denial::InvalidAssertion));
        }
    }

    #[test]
    fn refuses_twins_aliases_duplicate_ids_and_unsupported_children_anywhere() {
        for extra in [
            node(2, Some("Response"), ASSERTION, "Assertion", &[("ID", "_b")]),
            node(4, Some("Advice"), ASSERTION, "Assertion", &[("ID", "_a")]),
            node(2, Some("Response"), ASSERTION, "EncryptedAssertion", &[]),
            node(3, Some("Assertion"), ASSERTION, "Subject", &[("Id", "_a")]),
            node(3, Some("Assertion"), ASSERTION, "Subject", &[("id", "_r")]),
            node(4, Some("Signature"), DS, "Object", &[]),
            node(7, Some("Transforms"), DS, "XPath", &[]),
            node(8, Some("Transform"), DS, "XPath", &[]),
            node(MAX_DEPTH + 1, Some("Advice"), ASSERTION, "Subject", &[]),
        ] {
            let mut nodes = document("_a", "#_a");
            nodes.push(extra);
            assert_eq!(
                inspect(&Checks, nodes.into_iter(), "#_a").err(),
                Some(Denial::InvalidAssertion)
            );
        }
        for alias in [
            (Some("urn:example:wsu"), "Id", "_a"),
            (None, "Id", "_other"),
        ] {
            let mut nodes = document("_a", "#_a");
            nodes[1].attributes.push(alias);
            assert_eq!(
                inspect(&Checks, nodes.into_iter(), "#_a").err(),
                Some(Denial::InvalidAssertion)
            );
        }
    }

    #[test]
    fn signed_info_pin_and_raw_document_must_agree_before_consumption() {
        let mut g = guard();
        let e = expected(FIRST);
        let good = signed(FIRST, "#_a");
        let bad = Err(Denial::InvalidAssertion);
        assert_eq!(g.consume(&true, &e, None, 100), bad);
        for uri in [
            "",
            "#",
            "_a",
            "##_a",
            "#1",
            "#_a%20",
            "#_a\u{fe0f}",
            "urn:example:#_a",
            "#xpointer(id('_a'))",
            "#_b",
            "#_zero",
        ] {
            assert_eq!(
                g.consume(
                    &true,
                    &e,
                    Some(&VerifiedAssertion {
                        reference_uri: uri,
                        ..good
                    }),
                    100
                ),
                bad
            );
        }
        for xml in [
            "",
            "<!DOCTYPE Response>",
            "<!ENTITY x SYSTEM 'urn:example:x'>",
            "<NameID>ab<!--split-->cd</NameID>",
            &"a".repeat(MAX_XML_BYTES + 1),
        ] {
            assert_eq!(
                g.consume(
                    &true,
                    &e,
                    Some(&VerifiedAssertion {
                        response_xml: xml,
                        ..good
                    }),
                    100
                ),
                bad
            );
        }
        for transforms in [&[][..], &[TRANSFORMS[1]], &[TRANSFORMS[0], "unknown"]] {
            assert_eq!(
                g.consume(
                    &true,
                    &e,
                    Some(&VerifiedAssertion { transforms, ..good }),
                    100
                ),
                bad
            );
        }
        assert_eq!(
            g.consume(
                &true,
                &e,
                Some(&VerifiedAssertion {
                    assertion_id_digest: [0; 32],
                    ..good
                }),
                100
            ),
            bad
        );
        assert_eq!(g.consume(&true, &e, Some(&good), 100), Ok(()));
    }

    #[test]
    fn terminal_facts_precede_user_clock_policy_and_missing_xml_only_for_matching_binding() {
        let mut g = guard();
        for binding in [
            Binding {
                tenant_id: 2,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                generation: Generation(8),
                ..BINDING
            },
            Binding {
                sp_entity_id: "urn:example:SP",
                ..BINDING
            },
        ] {
            assert_eq!(
                g.observe(&Observation {
                    binding,
                    compromised: true,
                    ..LIVE
                }),
                Err(Denial::InvalidBinding)
            );
        }
        assert_eq!(g.observe(&LIVE), Ok(()));
        let mut e = expected(FIRST);
        e.live.revoked = true;
        e.skew_seconds = -1;
        assert_eq!(g.consume(&false, &e, None, -1), Err(Denial::Revoked));
        assert_eq!(g.observe(&LIVE), Err(Denial::Revoked));
        e.live.compromised = true;
        assert_eq!(
            g.consume(&false, &e, None, i64::MAX),
            Err(Denial::Compromised)
        );
        assert_eq!(g.observe(&LIVE), Err(Denial::Compromised));
        let foreign = Binding {
            generation: Generation(9),
            ..BINDING
        };
        assert_eq!(
            g.observe(&Observation {
                binding: foreign,
                ..LIVE
            }),
            Err(Denial::InvalidBinding)
        );
    }

    #[test]
    fn wrong_issuer_generation_user_or_time_does_not_spend_or_poison_clock() {
        let mut g = guard();
        let e = expected(FIRST);
        let a = signed(FIRST, "#_a");
        for bad in [
            signed(SECOND, "#_a"),
            VerifiedAssertion {
                binding: Binding {
                    generation: Generation(0),
                    ..BINDING
                },
                ..a
            },
        ] {
            assert_eq!(
                g.consume(&true, &e, Some(&bad), 100),
                Err(Denial::InvalidBinding)
            );
        }
        assert_eq!(
            g.consume(&false, &e, Some(&a), 100),
            Err(Denial::Unauthorized)
        );
        assert_eq!(
            g.consume(
                &true,
                &Expected {
                    owner_generation: Generation(0),
                    ..e
                },
                Some(&a),
                100
            ),
            Err(Denial::Unauthorized)
        );
        for now in [-1, 99, 120, i64::MAX] {
            assert_eq!(
                g.consume(&true, &e, Some(&a), now),
                Err(Denial::InvalidTime)
            );
        }
        for (issued_at, not_on_or_after) in [
            (-1, 100),
            (100, 100),
            (100, 101 + MAX_WINDOW_SECONDS),
            (i64::MAX - 1, i64::MAX),
            (i64::MIN, i64::MAX),
        ] {
            assert_eq!(
                g.consume(
                    &true,
                    &e,
                    Some(&VerifiedAssertion {
                        issued_at,
                        not_on_or_after,
                        ..a
                    }),
                    100
                ),
                Err(Denial::InvalidTime)
            );
        }
        for skew_seconds in [-1, MAX_SKEW_SECONDS + 1] {
            assert_eq!(
                g.consume(&true, &Expected { skew_seconds, ..e }, Some(&a), END),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(g.idps[0].last_now, 0);
        assert_eq!(g.consume(&true, &e, Some(&a), 100), Ok(()));
    }

    #[test]
    fn replay_survives_skew_change_and_reclaims_at_exclusive_deadline() {
        let mut g = guard();
        let mut e = expected(FIRST);
        let a = signed(FIRST, "#_a");
        assert_eq!(g.consume(&true, &e, Some(&a), 100), Ok(()));
        e.skew_seconds = MAX_SKEW_SECONDS;
        for now in [-1, 101, END - 1, i64::MAX] {
            assert_eq!(g.consume(&true, &e, Some(&a), now), Err(Denial::Replay));
        }
        let other = signed(FIRST, "#_b");
        assert_eq!(
            g.consume(&true, &e, Some(&other), 101),
            Err(Denial::Capacity)
        );
        assert_eq!(g.idps[0].sealed_until, None);
        let fresh = VerifiedAssertion {
            issued_at: END,
            not_on_or_after: END + 10,
            ..other
        };
        assert_eq!(g.consume(&true, &e, Some(&fresh), END), Ok(()));
        assert_eq!(
            g.consume(&true, &e, Some(&a), 100),
            Err(Denial::InvalidTime)
        );
        assert_eq!(
            g.consume(&true, &expected(SECOND), Some(&signed(SECOND, "#_a")), 100),
            Ok(())
        );
    }

    #[test]
    fn reclaim_only_expired_ids_while_preserving_later_replay_evidence() {
        let mut g = SamlXmlSigWrapGuard::new(BINDING, &[FIRST], 2, Checks).unwrap();
        let e = expected(FIRST);
        assert_eq!(g.observe(&observed("_a", 140)), Err(Denial::Replay));
        let b = signed(FIRST, "#_b");
        assert_eq!(g.consume(&true, &e, Some(&b), 100), Ok(()));
        let c = VerifiedAssertion {
            issued_at: END,
            not_on_or_after: END + 30,
            ..signed(FIRST, "#_c")
        };
        assert_eq!(g.consume(&true, &e, Some(&c), END), Ok(()));
        let a = VerifiedAssertion {
            issued_at: END,
            not_on_or_after: END + 30,
            ..signed(FIRST, "#_a")
        };
        assert_eq!(
            g.consume(&true, &e, Some(&a), END + 19),
            Err(Denial::Replay)
        );
        assert_eq!(g.consume(&true, &e, Some(&a), END + 20), Ok(()));
        assert_eq!(
            g.consume(&true, &e, Some(&c), END + 20),
            Err(Denial::Replay)
        );
    }

    #[test]
    fn clockless_replay_overflow_only_seals_one_issuer_and_never_shortens() {
        let mut g = guard();
        let mut e = expected(FIRST);
        e.live = observed("_a", 120);
        assert_eq!(g.consume(&false, &e, None, -1), Err(Denial::Replay));
        assert_eq!(g.observe(&observed("_a", 130)), Err(Denial::Replay));
        assert_eq!(g.observe(&observed("_a", 110)), Err(Denial::Replay));
        assert_eq!(g.idps[0].spent[0].until, END + 10);
        for expiry in [140, 160, 150] {
            assert_eq!(g.observe(&observed("_b", expiry)), Err(Denial::Capacity));
        }
        let until = END + 40;
        assert_eq!(g.idps[0].sealed_until, Some(until));
        e.live = LIVE;
        let fresh = VerifiedAssertion {
            issued_at: until,
            not_on_or_after: until + 10,
            ..signed(FIRST, "#_b")
        };
        for now in [until - 1, i64::MAX] {
            assert_eq!(g.consume(&true, &e, Some(&fresh), now), Err(Denial::Replay));
        }
        e.skew_seconds = -1;
        assert_eq!(
            g.consume(&true, &e, Some(&fresh), until),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(g.idps[0].last_now, 0);
        assert_eq!(g.idps[0].sealed_until, Some(until));
        assert_eq!(
            g.consume(&true, &expected(SECOND), Some(&signed(SECOND, "#_b")), 100),
            Ok(())
        );
        e.skew_seconds = 0;
        assert_eq!(g.consume(&true, &e, Some(&fresh), until), Ok(()));
        assert_eq!(g.idps[0].sealed_until, None);
        assert_eq!(g.observe(&observed("_old", 110)), Err(Denial::Replay));
        assert_eq!(g.idps[0].sealed_until, None);
    }

    #[test]
    fn invalid_replay_evidence_cannot_seal_a_bucket() {
        let mut g = guard();
        assert_eq!(
            g.observe(&observed("_zero", 120)),
            Err(Denial::InvalidAssertion)
        );
        assert_eq!(
            g.observe(&observed("_a", i64::MAX)),
            Err(Denial::InvalidTime)
        );
        let mut foreign = observed("_a", 120);
        foreign.replay.as_mut().unwrap().idp_entity_id = "urn:example:unknown";
        assert_eq!(g.observe(&foreign), Err(Denial::InvalidBinding));
        assert_eq!(
            g.consume(&true, &expected(FIRST), Some(&signed(FIRST, "#_a")), 100),
            Ok(())
        );
    }
}
