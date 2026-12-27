//! Offline From screening for one immutable message generation. Serialize retries
//! and restore durable stops before reuse. Only a successful inspection passes.
//! Supply every unfolded From value in UTF-8, preserving duplicates. The strict
//! profile accepts one dot-atom mailbox, optionally with a plain or quoted name.
//! Encoded words, comments, escapes and lists need separate handling.
//!
//! Match whole names after case conversion and space folding. An organization
//! mailbox requires independent verification, even without a display name.
//! Compare domains without ASCII case and local parts byte for byte.
//! No header, mailbox or policy inventory is retained across calls.
#![forbid(unsafe_code)]

use reqwest::Url;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_DISPLAY_BYTES: usize = 256;
pub const MAX_VIPS: usize = 128;
pub const MAX_ORG_DOMAINS: usize = 64;
const MAX_FROM_BYTES: usize = 992; // 998 including "From: "
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy)]
pub struct Binding {
    pub tenant_id: i64,
    pub message_id: i64,
    pub generation: Generation,
    /// Server-computed over the exact unfolded field value, before trimming.
    pub from_sha256: [u8; 32],
}

impl Binding {
    fn digest(self) -> CtOutput<Sha256> {
        CtOutput::new(self.from_sha256.into())
    }

    fn matches(self, other: Self) -> bool {
        self.tenant_id == other.tenant_id
            && self.message_id == other.message_id
            && self.generation == other.generation
            && self.digest() == other.digest()
    }
}

/// Declaration order defines precedence among permanent stops.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    Active,
    Quarantined,
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy)]
pub struct VipPin<'a> {
    pub display_name: &'a str,
    /// Bare mailbox on an exact member of org_domains.
    pub mailbox: &'a str,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub max_display_bytes: usize,
    pub vip_pins: &'a [VipPin<'a>],
    /// Complete inventory of bare ASCII DNS names.
    pub org_domains: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub policy: Option<Policy<'a>>,
    /// Independently verified From mailbox for this message. Any supplied
    /// evidence must agree with the claim, including for external senders.
    pub verified_sender: Option<&'a str>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub from_fields: &'a [&'a str],
}

/// Internal codes only. Return an opaque refusal to untrusted callers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    InvalidClock,
    InvalidPolicy,
    InvalidFrom,
    TooLong,
    Invisible,
    EmbeddedAddress,
    MixedScript,
    Impersonation,
    Capacity,
}

// The binding fixes the entire From value. Hold just its strongest requirement,
// so removing or remapping a pin cannot clear a previous restriction.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Claim {
    Ordinary,
    NeedsProof,
    Mismatch,
}

pub struct EmailHomoglyphDisplayNameGuard {
    binding: Binding,
    ceiling: usize,
    held_floor: usize,
    held_claim: Claim,
    terminal: State,
    last_now: Option<i64>,
}

impl EmailHomoglyphDisplayNameGuard {
    pub fn new(binding: Binding, max_display_bytes: usize) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.message_id <= 0
            || binding.generation == Generation(0)
            || binding.digest() == CtOutput::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        if !(1..=MAX_DISPLAY_BYTES).contains(&max_display_bytes) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            ceiling: max_display_bytes,
            held_floor: max_display_bytes,
            held_claim: Claim::Ordinary,
            terminal: State::Active,
            last_now: None,
        })
    }

    /// Observe trusted lifecycle evidence even during policy or clock outages.
    /// This only reports permanent stops. Inspection handles reversible quarantine.
    pub fn observe(&mut self, live: &Live<'_>) -> Result<(), Denial> {
        if !self.binding.matches(live.binding) {
            return Err(Denial::InvalidBinding);
        }
        if live.state > State::Quarantined {
            self.terminal = self.terminal.max(live.state);
        }
        match self.terminal {
            State::LegalHold => Err(Denial::LegalHold),
            State::Immutable => Err(Denial::Immutable),
            State::Locked => Err(Denial::Locked),
            State::Compromised => Err(Denial::Compromised),
            State::Revoked => Err(Denial::Revoked),
            State::Disabled => Err(Denial::Disabled),
            State::Active | State::Quarantined => Ok(()),
        }
    }

    /// Use fresh sealed principals from the same admission and trusted UTC seconds.
    pub fn inspect(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, |tenant| {
            Access::from_principals(user, admin).authorize(tenant)
        })
    }

    fn check(
        &mut self,
        live: &Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if !self.binding.matches(request.binding) {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || self.last_now.is_some_and(|last| now < last) {
            return Err(Denial::InvalidClock);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        let pins = policy.validate(self.binding.tenant_id, self.ceiling)?;
        let &[value] = request.from_fields else {
            return Err(Denial::InvalidFrom);
        };
        if value.len() > MAX_FROM_BYTES {
            return Err(Denial::TooLong);
        }
        if CtOutput::<Sha256>::new(Sha256::digest(value.as_bytes())) != self.binding.digest() {
            return Err(Denial::InvalidBinding);
        }
        self.held_floor = self.held_floor.min(policy.max_display_bytes);
        self.last_now = Some(now);
        let (name, sender) = parse_from(value, self.held_floor)?;
        let claim = policy.claim(&pins, name.as_deref(), &sender);
        self.held_claim = self.held_claim.max(claim);
        if self.held_claim == Claim::Mismatch {
            return Err(Denial::Impersonation);
        }
        match live.verified_sender {
            Some(proof) if sender.matches(&Mailbox::parse(proof)?) => Ok(()),
            None if self.held_claim == Claim::Ordinary => Ok(()),
            _ => Err(Denial::Impersonation),
        }
    }
}

struct Pin<'a> {
    name: String,
    mailbox: Mailbox<'a>,
}

impl<'a> Policy<'a> {
    fn validate(self, tenant: i64, ceiling: usize) -> Result<Vec<Pin<'a>>, Denial> {
        if self.tenant_id != tenant
            || !(1..=ceiling).contains(&self.max_display_bytes)
            || !(1..=MAX_VIPS).contains(&self.vip_pins.len())
            || !(1..=MAX_ORG_DOMAINS).contains(&self.org_domains.len())
            || self.org_domains.iter().any(|domain| !valid_domain(domain))
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut pins = Vec::new();
        pins.try_reserve(self.vip_pins.len())
            .map_err(|_| Denial::Capacity)?;
        for vip in self.vip_pins {
            let name =
                name_key(vip.display_name, MAX_DISPLAY_BYTES).map_err(|error| match error {
                    Denial::Capacity => error,
                    _ => Denial::InvalidPolicy,
                })?;
            let mailbox = Mailbox::parse(vip.mailbox).map_err(|_| Denial::InvalidPolicy)?;
            if !self.is_org(mailbox.domain) || pins.iter().any(|p: &Pin<'_>| p.name == name) {
                return Err(Denial::InvalidPolicy);
            }
            pins.push(Pin { name, mailbox });
        }
        Ok(pins)
    }

    fn is_org(self, domain: &str) -> bool {
        self.org_domains
            .iter()
            .any(|org| org.eq_ignore_ascii_case(domain))
    }

    fn claim(self, pins: &[Pin<'_>], name: Option<&str>, sender: &Mailbox<'_>) -> Claim {
        let mut claim = if self.is_org(sender.domain) {
            Claim::NeedsProof
        } else {
            Claim::Ordinary
        };
        if let Some(name) = name {
            if (self.is_org(name) && !sender.domain.eq_ignore_ascii_case(name))
                || pins
                    .iter()
                    .any(|pin| pin.name == name && !pin.mailbox.matches(sender))
            {
                claim = Claim::Mismatch;
            }
        }
        claim
    }
}

struct Mailbox<'a> {
    local: &'a str,
    domain: &'a str,
}

impl<'a> Mailbox<'a> {
    fn parse(address: &'a str) -> Result<Self, Denial> {
        if address.len() > 254 || address.contains("=?") {
            return Err(Denial::InvalidFrom);
        }
        let (local, domain) = address.split_once('@').ok_or(Denial::InvalidFrom)?;
        if local.len() > 64
            || !local.split('.').all(|atom| {
                !atom.is_empty()
                    && atom.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_\x60{|}~".contains(&b)
                    })
            })
            || !valid_domain(domain)
        {
            return Err(Denial::InvalidFrom);
        }
        Ok(Self { local, domain })
    }

    fn matches(&self, other: &Self) -> bool {
        self.local == other.local && self.domain.eq_ignore_ascii_case(other.domain)
    }
}

fn valid_domain(domain: &str) -> bool {
    if domain.len() > 253
        || !domain.contains('.')
        || !domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && (label.get(2..4) != Some("--")
                    || label
                        .get(..4)
                        .is_some_and(|s| s.eq_ignore_ascii_case("xn--")))
        })
    {
        return false;
    }
    // reqwest exposes Url. Its HTTPS set_host uses the url::Host::parse
    // special-host parser. Require a DNS round trip, excluding even legacy IPs.
    let Ok(mut url) = Url::parse("https://invalid.invalid/") else {
        return false;
    };
    url.set_host(Some(domain)).is_ok()
        && url
            .domain()
            .is_some_and(|host| host.eq_ignore_ascii_case(domain))
}

fn parse_from(value: &str, limit: usize) -> Result<(Option<String>, Mailbox<'_>), Denial> {
    if value.chars().any(forbidden) {
        return Err(Denial::Invisible);
    }
    let value = value.trim_matches(' ');
    let Some((phrase, tail)) = value.split_once('<') else {
        return Ok((None, Mailbox::parse(value)?));
    };
    let address = tail.strip_suffix('>').ok_or(Denial::InvalidFrom)?;
    let phrase = phrase.trim_end_matches(' ');
    let name = if phrase.is_empty() {
        None
    } else {
        let quoted = phrase.strip_prefix('"').and_then(|s| s.strip_suffix('"'));
        if quoted.is_none() && phrase.contains(',') {
            return Err(Denial::InvalidFrom);
        }
        Some(name_key(quoted.unwrap_or(phrase), limit)?)
    };
    Ok((name, Mailbox::parse(address)?))
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
            | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

// Check the entire phrase before case conversion. Unsupported alphabets and
// compatibility forms cannot slip through as neutral punctuation.
fn name_key(name: &str, limit: usize) -> Result<String, Denial> {
    if name.len() > limit {
        return Err(Denial::TooLong);
    }
    if name.chars().any(forbidden) {
        return Err(Denial::Invisible);
    }
    if name.contains(['@', '\u{ff20}', '\u{fe6b}']) {
        return Err(Denial::EmbeddedAddress);
    }
    let mut script = None;
    for c in name.chars() {
        let current = match c {
            ' ' | '-' | '.' | ',' | '\'' | '’' | '&' | '0'..='9' => continue,
            _ if !c.is_alphabetic() => return Err(Denial::InvalidFrom),
            'A'..='Z'
            | 'a'..='z'
            | '\u{c0}'..='\u{24f}'
            | '\u{1e00}'..='\u{1eff}'
            | '\u{2c60}'..='\u{2c7f}'
            | '\u{a720}'..='\u{a7ff}'
            | '\u{ab30}'..='\u{ab6f}' => "Latin",
            '\u{370}'..='\u{3e1}' | '\u{3f0}'..='\u{3ff}' | '\u{1f00}'..='\u{1fff}' => "Greek",
            '\u{400}'..='\u{52f}' | '\u{1c80}'..='\u{1c8f}' | '\u{a640}'..='\u{a69f}' => "Cyrillic",
            '\u{5d0}'..='\u{5f2}' => "Hebrew",
            '\u{620}'..='\u{64a}' | '\u{66e}'..='\u{6d3}' => "Arabic",
            '\u{1100}'..='\u{11ff}' | '\u{ac00}'..='\u{d7a3}' => "Hangul",
            '\u{3041}'..='\u{3096}'
            | '\u{30a1}'..='\u{30fa}'
            | '\u{3400}'..='\u{4dbf}'
            | '\u{4e00}'..='\u{9fff}'
            | '\u{20000}'..='\u{323af}' => "Han/Kana",
            _ => return Err(Denial::InvalidFrom),
        };
        if script
            .replace(current)
            .is_some_and(|prior| prior != current)
        {
            return Err(Denial::MixedScript);
        }
    }
    if script.is_none() {
        return Err(Denial::InvalidFrom);
    }
    // Normalize runs of ordinary spaces, including those inside quoted names.
    // Lower first so both forms of sharp S expand alike. Reserve for each
    // resulting scalar before writing.
    let mut key = String::new();
    for word in name.split(' ').filter(|w| !w.is_empty()) {
        if !key.is_empty() {
            key.try_reserve(1).map_err(|_| Denial::Capacity)?;
            key.push(' ');
        }
        for c in word
            .chars()
            .flat_map(char::to_lowercase)
            .flat_map(char::to_uppercase)
        {
            key.try_reserve(c.len_utf8())
                .map_err(|_| Denial::Capacity)?;
            key.push(c);
        }
    }
    Ok(key)
}

// Security column of admin-identity's private PERM_CLASSES, checked for
// parity below. Shared permissions are valid only under the security class.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
    global: bool,
}

impl<'a> Access<'a> {
    fn from_principals(user: &UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
            global: !admin.global_permissions().is_empty(),
        }
    }

    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if self.domain != Some(tenant)
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, tenant: i64) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains("mail.security")
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VIP: VipPin<'static> = VipPin {
        display_name: "Avery Example",
        mailbox: "ceo@corp.test",
    };
    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        max_display_bytes: MAX_DISPLAY_BYTES,
        vip_pins: &[VIP],
        org_domains: &["corp.test", "group.test"],
    };
    const FROM: &str = "Author <a@outside.test>";

    fn binding(value: &str) -> Binding {
        Binding {
            tenant_id: 7,
            message_id: 8,
            generation: Generation(1),
            from_sha256: Sha256::digest(value.as_bytes()).into(),
        }
    }

    fn live(value: &str) -> Live<'static> {
        Live {
            binding: binding(value),
            state: State::Active,
            policy: Some(POLICY),
            verified_sender: None,
        }
    }

    fn guard(value: &str) -> EmailHomoglyphDisplayNameGuard {
        EmailHomoglyphDisplayNameGuard::new(binding(value), MAX_DISPLAY_BYTES).unwrap()
    }

    fn check(
        guard: &mut EmailHomoglyphDisplayNameGuard,
        live: Live<'_>,
        value: &str,
        now: i64,
    ) -> Result<(), Denial> {
        let request = Request {
            binding: binding(value),
            from_fields: &[value],
        };
        guard.check(&live, request, now, |tenant| {
            assert_eq!(tenant, 7);
            Ok(())
        })
    }

    fn scan(value: &str, verified_sender: Option<&str>) -> Result<(), Denial> {
        check(
            &mut guard(value),
            Live {
                verified_sender,
                ..live(value)
            },
            value,
            0,
        )
    }

    #[test]
    fn ordinary_mail_accepts_single_script_names_and_bare_addresses() {
        for value in [
            "a+b@outside.test",
            "<a@outside.test>",
            "  \"Example, André\" <a.b@outside.test> ",
            "O’Neil <a@outside.test>",
            "Αλέξης <a@outside.test>",
            "Мария <a@outside.test>",
            "王小明 <a@outside.test>",
            "ليلى <a@outside.test>",
        ] {
            assert_eq!(scan(value, None), Ok(()));
        }
    }

    #[test]
    fn reject_address_claims_and_ambiguous_header_syntax() {
        for value in [
            "\"ceo@corp.test\" <attacker@evil.test>",
            "ceo@corp.test <a@outside.test>",
            "\"Contact ceo @ corp.test\" <a@outside.test>",
            "A＠B <a@outside.test>",
            "A﹫B <a@outside.test>",
        ] {
            assert_eq!(scan(value, None), Err(Denial::EmbeddedAddress));
        }
        for value in [
            "",
            " ",
            "\"\" <a@outside.test>",
            "\"   \" <a@outside.test>",
            "=?UTF-8?Q?Avery=20Example?= <a@outside.test>",
            "Avery (Example) <a@outside.test>",
            "\"Avery\" \"Example\" <a@outside.test>",
            "\"Avery\\ Example\" <a@outside.test>",
            "A <a@outside.test>, B <b@outside.test>",
            "a@outside.test,b@outside.test",
            "A <a@outside.test> junk",
            "A <<a@outside.test>>",
            "A <a@outside.test",
            "A <a..b@outside.test>",
            "a@b@outside.test",
            "A <a@outside.test:443>",
        ] {
            assert!(scan(value, None).is_err());
        }
        for from_fields in [&[][..], &[FROM, FROM][..]] {
            let request = Request {
                binding: binding(FROM),
                from_fields,
            };
            assert_eq!(
                guard(FROM).check(&live(FROM), request, 0, |_| Ok(())),
                Err(Denial::InvalidFrom)
            );
        }
    }

    #[test]
    fn script_changes_across_words_and_extended_letters_are_rejected() {
        for name in [
            "Аvery",
            "Αvery",
            "Αв",
            "СЕО Finance",
            "Éа",
            "Ω\u{a640}",
            "A\u{1f00}",
        ] {
            assert_eq!(
                scan(&format!("{name} <a@outside.test>"), None),
                Err(Denial::MixedScript)
            );
        }
        for name in ["Ａvery", "𝐀very", "A\u{301}very", "A\u{1e030}"] {
            assert!(scan(&format!("{name} <a@outside.test>"), None).is_err());
        }
    }

    #[test]
    fn reject_controls_bidi_and_invisible_scalars_before_normalization() {
        for code in (0..=31)
            .chain(0x7f..=0x9f)
            .chain(0x2000..=0x200f)
            .chain(0x2028..=0x202f)
            .chain(0x2060..=0x206f)
            .chain(0xfe00..=0xfe0f)
            .chain(0xe0100..=0xe01ef)
            .chain([
                0xa0, 0xad, 0x34f, 0x61c, 0x115f, 0x1160, 0x1680, 0x180e, 0x205f, 0x2800, 0x3000,
                0x3164, 0xfeff, 0xffa0,
            ])
        {
            let c = char::from_u32(code).unwrap();
            let name = format!("A{c}very");
            assert_eq!(
                scan(&format!("\"{name}\" <a@outside.test>"), None),
                Err(Denial::Invisible)
            );
            assert_eq!(scan(&format!("{FROM}{c}"), None), Err(Denial::Invisible));
            let pins = [VipPin {
                display_name: &name,
                ..VIP
            }];
            assert!(matches!(
                Policy {
                    vip_pins: &pins,
                    ..POLICY
                }
                .validate(7, MAX_DISPLAY_BYTES),
                Err(Denial::InvalidPolicy)
            ));
        }
    }

    #[test]
    fn supplied_proof_cannot_contradict_an_ordinary_sender() {
        assert_eq!(scan(FROM, Some("a@OUTSIDE.TEST")), Ok(()));
        assert_eq!(scan(FROM, Some(VIP.mailbox)), Err(Denial::Impersonation));
        assert_eq!(
            scan(FROM, Some("a@outside.test\u{c}")),
            Err(Denial::InvalidFrom)
        );
    }

    #[test]
    fn case_expansion_cannot_bypass_a_whole_name_pin() {
        let policy = Policy {
            vip_pins: &[VipPin {
                display_name: "Weiß",
                ..VIP
            }],
            ..POLICY
        };
        for name in ["WEIẞ", "WEISS", "weiß"] {
            let value = format!("{name} <a@outside.test>");
            let snapshot = Live {
                policy: Some(policy),
                ..live(&value)
            };
            assert_eq!(
                check(&mut guard(&value), snapshot, &value, 0),
                Err(Denial::Impersonation)
            );
        }
    }

    #[test]
    fn exact_pins_require_independent_mailbox_proof() {
        for value in [
            "\" aVeRy  EXAMPLE \" <ceo@CORP.test>",
            "corp.test <ceo@corp.test>",
            "ceo@corp.test",
        ] {
            assert_eq!(scan(value, Some(VIP.mailbox)), Ok(()));
            for proof in [
                None,
                Some("other@corp.test"),
                Some("CEO@corp.test"),
                Some("ceo@corp.test.evil.test"),
            ] {
                assert_eq!(scan(value, proof), Err(Denial::Impersonation));
            }
        }
        for sender in [
            "ceo@outside.test",
            "ceo@sub.corp.test",
            "ceo@corp.test.evil.test",
            "ceo@evilcorp.test",
            "ceo@group.test",
            "other@corp.test",
            "ceo+tag@corp.test",
        ] {
            let value = format!("\" aVeRy   EXAMPLE \" <{sender}>");
            assert_eq!(scan(&value, Some(sender)), Err(Denial::Impersonation));
        }
        for sender in ["a@group.test", "a@sub.corp.test", "a@outside.test"] {
            let value = format!("CORP.TEST <{sender}>");
            assert_eq!(scan(&value, Some(sender)), Err(Denial::Impersonation));
        }
        assert_eq!(scan("Avery Examples <a@outside.test>", None), Ok(()));
        assert_eq!(scan("othercorp.test <a@outside.test>", None), Ok(()));
    }

    #[test]
    fn domain_round_trip_rejects_legacy_ips_and_non_dns_syntax() {
        for domain in [
            "127.1",
            "0x7f.1",
            "192.0.2.1",
            "0300.0.2.1",
            "0xc0000201",
            "[::ffff:192.0.2.1]",
            "xn--a.test",
            "-corp.test",
            "corp-.test",
            "corp..test",
            "corp.test.",
            "corp%2etest",
            "corp.test/path",
            "ｃorp.test",
            "corp.test\u{c}",
            "corp.\u{fe0f}test",
            "corp.\u{3164}test",
        ] {
            assert!(!valid_domain(domain));
            assert!(scan(&format!("Name <a@{domain}>"), None).is_err());
        }
    }

    #[test]
    fn limits_apply_to_whole_utf8_input_and_cannot_relax_on_retry() {
        let name = "é".repeat(MAX_DISPLAY_BYTES / 2);
        let value = format!("{name} <a@outside.test>");
        assert_eq!(scan(&value, None), Ok(()));
        assert_eq!(scan(&format!("A{value}"), None), Err(Denial::TooLong));
        assert_eq!(
            scan(&"a".repeat(MAX_FROM_BYTES + 1), None),
            Err(Denial::TooLong)
        );
        let mut g = guard(&value);
        let tight = Live {
            policy: Some(Policy {
                max_display_bytes: MAX_DISPLAY_BYTES - 1,
                ..POLICY
            }),
            ..live(&value)
        };
        assert_eq!(check(&mut g, tight, &value, 1), Err(Denial::TooLong));
        assert_eq!(check(&mut g, live(&value), &value, 1), Err(Denial::TooLong));
        assert_eq!(check(&mut guard(&value), live(&value), &value, 0), Ok(()));
    }

    #[test]
    fn pin_removal_cannot_clear_a_mismatch_or_proof_requirement() {
        let relaxed = Policy {
            vip_pins: &[VipPin {
                display_name: "Other",
                mailbox: "other@group.test",
            }],
            org_domains: &["group.test"],
            ..POLICY
        };
        for value in [
            "Avery Example <a@outside.test>",
            "corp.test <a@outside.test>",
            "ceo@corp.test",
        ] {
            let mut g = guard(value);
            let changed = Live {
                policy: Some(relaxed),
                ..live(value)
            };
            assert_eq!(
                check(&mut g, live(value), value, 1),
                Err(Denial::Impersonation)
            );
            assert_eq!(check(&mut g, changed, value, 2), Err(Denial::Impersonation));
            assert_eq!(check(&mut guard(value), changed, value, 0), Ok(()));
        }
    }

    #[test]
    fn foreign_bindings_neither_read_nor_set_latches() {
        let key = binding(FROM);
        let mut g = guard(FROM);
        let stop = Live {
            state: State::LegalHold,
            ..live(FROM)
        };
        for foreign in [
            Binding {
                tenant_id: 9,
                ..key
            },
            Binding {
                message_id: 9,
                ..key
            },
            Binding {
                generation: Generation(2),
                ..key
            },
            binding("other@outside.test"),
            Binding {
                from_sha256: [0; 32],
                ..key
            },
        ] {
            let request = Request {
                binding: foreign,
                from_fields: &[FROM],
            };
            assert_eq!(
                g.check(&stop, request, 0, |_| unreachable!()),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(
                g.observe(&Live {
                    binding: foreign,
                    ..stop
                }),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(g.observe(&live(FROM)), Ok(()));
            let mut stopped = guard(FROM);
            assert_eq!(stopped.observe(&stop), Err(Denial::LegalHold));
            assert_eq!(
                stopped.check(&stop, request, 0, |_| unreachable!()),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(
                stopped.observe(&Live {
                    binding: foreign,
                    ..stop
                }),
                Err(Denial::InvalidBinding)
            );
        }
        let swapped = Request {
            binding: key,
            from_fields: &["other@outside.test"],
        };
        assert_eq!(
            g.check(&live(FROM), swapped, 1, |_| Ok(())),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(g.last_now, None);
    }

    #[test]
    fn terminal_severity_only_increases_before_grants_policy_or_clock() {
        let mut g = guard(FROM);
        let request = Request {
            binding: binding(FROM),
            from_fields: &[],
        };
        for (state, reason) in [
            (State::Disabled, Denial::Disabled),
            (State::Revoked, Denial::Revoked),
            (State::Compromised, Denial::Compromised),
            (State::Locked, Denial::Locked),
            (State::Immutable, Denial::Immutable),
            (State::LegalHold, Denial::LegalHold),
        ] {
            let stopped = Live {
                state,
                policy: None,
                ..live(FROM)
            };
            assert_eq!(
                g.check(&stopped, request, i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(
                g.observe(&Live {
                    state: State::Disabled,
                    ..stopped
                }),
                Err(reason)
            );
            assert_eq!(
                g.check(&live(FROM), request, -1, |_| unreachable!()),
                Err(reason)
            );
        }
        assert_eq!(g.last_now, None);
    }

    #[test]
    fn authorization_precedes_quarantine_clock_inventory_and_policy() {
        let mut g = guard(FROM);
        let request = Request {
            binding: binding(FROM),
            from_fields: &[],
        };
        let quarantine = Live {
            state: State::Quarantined,
            policy: None,
            ..live(FROM)
        };
        for snapshot in [
            quarantine,
            Live {
                state: State::Active,
                ..quarantine
            },
            live(FROM),
        ] {
            for now in [0, -1, i64::MAX] {
                assert_eq!(
                    g.check(&snapshot, request, now, |_| Err(Denial::Forbidden)),
                    Err(Denial::Forbidden)
                );
            }
        }
        assert_eq!(
            g.check(&quarantine, request, -1, |_| Ok(())),
            Err(Denial::Quarantined)
        );
        assert_eq!(g.last_now, None);
        assert_eq!(check(&mut g, live(FROM), FROM, 0), Ok(()));
    }

    #[test]
    fn invalid_policy_or_clock_cannot_poison_retries() {
        let key = binding(FROM);
        for invalid in [
            Binding {
                tenant_id: 0,
                ..key
            },
            Binding {
                message_id: -1,
                ..key
            },
            Binding {
                generation: Generation(0),
                ..key
            },
            Binding {
                from_sha256: [0; 32],
                ..key
            },
        ] {
            assert!(matches!(
                EmailHomoglyphDisplayNameGuard::new(invalid, 1),
                Err(Denial::InvalidBinding)
            ));
        }
        for limit in [0, MAX_DISPLAY_BYTES + 1, usize::MAX] {
            assert!(matches!(
                EmailHomoglyphDisplayNameGuard::new(key, limit),
                Err(Denial::InvalidPolicy)
            ));
        }
        let mut g = guard(FROM);
        assert_eq!(check(&mut g, live(FROM), FROM, 1), Ok(()));
        let tight = Policy {
            max_display_bytes: 1,
            ..POLICY
        };
        let snapshot = Live {
            policy: Some(tight),
            ..live(FROM)
        };
        for now in [i64::MIN, -1, 0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                check(&mut g, snapshot, FROM, now),
                Err(Denial::InvalidClock)
            );
        }
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..tight
            }),
            Some(Policy {
                max_display_bytes: 0,
                ..tight
            }),
            Some(Policy {
                max_display_bytes: usize::MAX,
                ..tight
            }),
            Some(Policy {
                org_domains: &[],
                ..tight
            }),
            Some(Policy {
                org_domains: &["corp.test", "127.1"],
                ..tight
            }),
            Some(Policy {
                org_domains: &["corp.test"; MAX_ORG_DOMAINS + 1],
                ..tight
            }),
            Some(Policy {
                vip_pins: &[],
                ..tight
            }),
            Some(Policy {
                vip_pins: &[VIP; MAX_VIPS + 1],
                ..tight
            }),
            Some(Policy {
                vip_pins: &[
                    VIP,
                    VipPin {
                        display_name: "avery   EXAMPLE",
                        ..VIP
                    },
                ],
                ..tight
            }),
            Some(Policy {
                vip_pins: &[
                    VIP,
                    VipPin {
                        display_name: "A\u{202e}B",
                        ..VIP
                    },
                ],
                ..tight
            }),
            Some(Policy {
                vip_pins: &[VipPin {
                    mailbox: "ceo@sub.corp.test",
                    ..VIP
                }],
                ..tight
            }),
        ] {
            assert_eq!(
                check(&mut g, Live { policy, ..snapshot }, FROM, 50),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(g.last_now, Some(1));
        assert_eq!(g.held_floor, MAX_DISPLAY_BYTES);
        assert_eq!(check(&mut g, live(FROM), FROM, 2), Ok(()));
    }

    #[test]
    fn security_subset_matches_the_canonical_permission_table() {
        let (_, source) = include_str!("../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn direct_single_role_and_enforced_security_class_are_mandatory() {
        let actor = ActorId::new(4).unwrap();
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from(["mail.security".to_owned()]);
        let access = Access {
            user: (actor, Generation(2)),
            admin: (actor, Generation(2)),
            domain: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&classes),
            permissions: &permissions,
            global: false,
        };
        assert_eq!(access.authorize(7), Ok(()));
        let all: BTreeSet<_> = SECURITY_PERMISSIONS.iter().map(|s| s.to_string()).collect();
        assert_eq!(
            Access {
                permissions: &all,
                ..access
            }
            .authorize(7),
            Ok(())
        );
        for invalid in [
            Access {
                guest: true,
                ..access
            },
            Access {
                impersonated: true,
                ..access
            },
            Access {
                agent: true,
                ..access
            },
            Access {
                domain: None,
                ..access
            },
            Access {
                domain: Some(8),
                ..access
            },
            Access {
                admin_scope: None,
                ..access
            },
            Access {
                admin_scope: Some(8),
                ..access
            },
            Access { roles: 0, ..access },
            Access { roles: 2, ..access },
            Access {
                global: true,
                ..access
            },
            Access {
                unconfined: false,
                ..access
            },
            Access {
                classes: None,
                ..access
            },
            Access {
                admin: (actor, Generation(1)),
                ..access
            },
            Access {
                admin: (ActorId::new(5).unwrap(), Generation(2)),
                ..access
            },
            Access {
                admin: (actor, Generation(0)),
                user: (actor, Generation(0)),
                ..access
            },
        ] {
            assert_eq!(invalid.authorize(7), Err(Denial::Forbidden));
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["audit".to_owned()]),
            BTreeSet::from(["security".to_owned(), "system".to_owned()]),
        ] {
            assert_eq!(
                Access {
                    classes: Some(&classes),
                    ..access
                }
                .authorize(7),
                Err(Denial::Forbidden)
            );
        }
        for permissions in [
            BTreeSet::from(["security.write".to_owned()]),
            BTreeSet::from(["mail.security".to_owned(), "users.impersonate".to_owned()]),
            BTreeSet::from(["mail.security".to_owned(), "audit.read".to_owned()]),
            BTreeSet::from(["mail.security".to_owned(), "unknown".to_owned()]),
        ] {
            assert_eq!(
                Access {
                    permissions: &permissions,
                    ..access
                }
                .authorize(7),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn diagnostics_contain_no_header_sender_or_vip_material() {
        let refusal = scan("Avery Example <private@outside.test>", None);
        assert_eq!(format!("{refusal:?}"), "Err(Impersonation)");
        let malformed = scan("Private <secret@not-a-domain>", None);
        assert_eq!(format!("{malformed:?}"), "Err(InvalidFrom)");
    }
}
