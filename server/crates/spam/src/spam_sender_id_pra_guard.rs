//! RFC 4407 PRA selection for a deliberately narrow, single-mailbox profile.
//! Supply the complete, wire-ordered, unfolded fields after MIME framing checks.
//! Never deduplicate, repair, or take verifier evidence from incoming headers.
//! The host owns the independent Sender ID check for this exact transaction,
//! fresh authority, and durable serialization per receiving tenant/generation.
//! Stop on any error. Successful selection alone cannot authorize delivery.
#![forbid(unsafe_code)]

pub use crate::spam_spf_helo_align_guard::{Binding, Generation, Status};
use setjoin_mime::header_dup_critical_guard as headers;
use std::{collections::BTreeSet, sync::LazyLock};

pub const MAX_HEADERS: usize = headers::Policy::MAX.max_headers;
pub const MAX_RECEIPTS: usize = 4096;
pub const REPLAY_SECONDS: i64 = 300;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Source {
    From = 1,
    Sender = 2,
    ResentFrom = 4,
    ResentSender = 8,
}

pub const ALL_SOURCES: u8 = Source::From as u8
    | Source::Sender as u8
    | Source::ResentFrom as u8
    | Source::ResentSender as u8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_headers: usize,
    /// Additionally require the PRA domain to equal the visible author's domain.
    pub strict: bool,
    /// Bitwise union of Source values. Never fall back to a weaker field.
    pub allowed_sources: u8,
}

impl Policy {
    fn validate(self) -> Result<Self, Denial> {
        // Every message needs From. Resent-Sender also needs Resent-From.
        let possible = match self.max_headers {
            1 => Source::From as u8,
            2 => ALL_SOURCES & !(Source::ResentSender as u8),
            3..=MAX_HEADERS => ALL_SOURCES,
            _ => return Err(Denial::InvalidPolicy),
        };
        if self.allowed_sources & !ALL_SOURCES != 0 || self.allowed_sources & possible == 0 {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            max_headers: self.max_headers.min(live.max_headers),
            strict: self.strict || live.strict,
            allowed_sources: self.allowed_sources & live.allowed_sources,
        }
        .validate()
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub policy: Policy,
    pub status: Status,
}

type Digest = [u8; 32];

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub headers: &'a [(&'a str, &'a str)],
    /// Local PASS evidence. SHA-256 of local-part@lowercase-domain, no brackets.
    pub verified_pra_sha256: Digest,
    /// Digest of a unique, trusted verifier receipt for this delivery. The
    /// host must expire the receipt within REPLAY_SECONDS of issuance.
    pub receipt_sha256: Digest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Aborted,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    TooManyHeaders,
    InvalidHeaders,
    InvalidMailbox,
    InvalidEvidence,
    Spoof,
    Replay,
    Capacity,
}

// Exact security column of admin-identity's PERM_CLASSES, including shared grants.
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

/// Host projection of sealed principals only.
#[doc(hidden)]
pub struct Access<'a> {
    pub user: (i64, u64),
    pub admin: (i64, u64),
    pub direct: bool,
    pub admin_scope: Option<i64>,
    pub roles: usize,
    pub unconfined: bool,
    pub global_any: bool,
    pub classes: Option<&'a BTreeSet<String>>,
    pub permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(&self, binding: Binding) -> bool {
        self.direct
            && self.user.0 > 0
            && self.user.1 == binding.generation.0
            && self.admin == self.user
    }

    fn authorize(&self, binding: Binding) -> Result<(), Denial> {
        if !self.require_direct_user(binding)
            || self.admin_scope != Some(binding.tenant_id)
            || self.roles != 1
            || !self.unconfined
            || self.global_any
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

/// Construct in the mail-security host with sealed principals, url 2 and
/// sha2 0.10 with digest's mac feature.
#[macro_export]
macro_rules! spam_sender_id_pra_guard {
    ($binding:expr, $policy:expr $(,)?) => {
        $crate::spam_sender_id_pra_guard::SenderIdPraGuard::with_host(
            $binding,
            $policy,
            |user: &::setjoin_authz::principals::UserPrincipal,
             admin: &::setjoin_authz::principals::AdminPrincipal,
             tenant_id| {
                $crate::spam_sender_id_pra_guard::Access {
                    user: (user.user().get(), user.generation().0),
                    admin: (admin.actor().get(), admin.generation().0),
                    direct: user.domain_id() == Some(tenant_id)
                        && !user.is_guest()
                        && user.impersonator().is_none()
                        && user.agent_grant_id().is_none(),
                    admin_scope: admin.enforced_domain_scope(),
                    roles: admin.role_group_ids().len(),
                    unconfined: admin.is_unconfined(),
                    global_any: admin.global_any(&["mail.security"]),
                    classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                    permissions: admin.permissions(),
                }
            },
            |name| matches!(::url::Host::parse(name), Ok(::url::Host::Domain(host)) if host == name),
            |bytes| {
                use ::sha2::{Digest, Sha256};
                Sha256::digest(bytes).into()
            },
            |left, right| {
                use ::sha2::{digest::CtOutput, Sha256};
                CtOutput::<Sha256>::new(left.into()) == CtOutput::new(right.into())
            },
        )
    };
}

type Project<U, A> = for<'a> fn(&'a U, &'a A, i64) -> Access<'a>;

struct Receipt {
    key: Digest,
    expires_at: i64,
}

pub struct SenderIdPraGuard<U, A> {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    receipts: Vec<Receipt>,
    access: Project<U, A>,
    is_domain: fn(&str) -> bool,
    digest: fn(&[u8]) -> Digest,
    same_digest: fn(Digest, Digest) -> bool,
}

impl<U, A> SenderIdPraGuard<U, A> {
    /// Trusted construction hook for the host macro. Never use request-supplied adapters.
    #[doc(hidden)]
    pub fn with_host(
        binding: Binding,
        policy: Policy,
        access: Project<U, A>,
        is_domain: fn(&str) -> bool,
        digest: fn(&[u8]) -> Digest,
        same_digest: fn(Digest, Digest) -> bool,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: policy.validate()?,
            last_now: 0,
            receipts: Vec::new(),
            access,
            is_domain,
            digest,
            same_digest,
        })
    }

    /// Observe trusted terminal evidence even without an actor, policy check or clock.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        let s = live.status;
        self.terminal = [
            (s.legal_hold, Denial::LegalHold),
            (s.immutable, Denial::Immutable),
            (s.locked, Denial::Locked),
            (s.compromised, Denial::Compromised),
            (s.revoked, Denial::Revoked),
            (s.disabled, Denial::Disabled),
            (s.aborted, Denial::Aborted),
        ]
        .into_iter()
        .find_map(|(active, reason)| (active || self.terminal == Some(reason)).then_some(reason));
        self.terminal.map_or(Ok(()), Err)
    }

    /// Valid tightening survives message denial. No mailbox or message text
    /// survives the call. Only a successful verification consumes a receipt.
    pub fn check(
        &mut self,
        user: &U,
        admin: &A,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<Source, Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        (self.access)(user, admin, self.binding.tenant_id).authorize(self.binding)?;
        if live.status.quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = self.held_floor.intersect(live.policy)?;
        let expires_at = now
            .checked_add(REPLAY_SECONDS)
            .filter(|&end| now >= 0 && now >= self.last_now && end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        self.held_floor = policy;
        self.last_now = now;
        self.receipts.retain(|entry| entry.expires_at > now);

        let key = request.receipt_sha256;
        if (self.same_digest)(key, [0; 32])
            || (self.same_digest)(request.verified_pra_sha256, [0; 32])
        {
            return Err(Denial::InvalidEvidence);
        }
        if self
            .receipts
            .iter()
            .any(|entry| (self.same_digest)(entry.key, key))
        {
            return Err(Denial::Replay);
        }
        let (source, address) = select(request.headers, policy, self.is_domain)?;
        let actual = (self.digest)(address.as_bytes());
        if (self.same_digest)(actual, [0; 32]) {
            return Err(Denial::InvalidEvidence);
        }
        if !(self.same_digest)(actual, request.verified_pra_sha256) {
            return Err(Denial::Spoof);
        }
        if self.receipts.len() >= MAX_RECEIPTS {
            return Err(Denial::Capacity);
        }
        self.receipts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.receipts.push(Receipt { key, expires_at });
        Ok(source)
    }
}

// A trace field separates resubmissions. Without a trace boundary, two
// competing originators cannot safely be attributed to distinct resenders.
#[derive(Default)]
struct Resent {
    from: Option<String>,
    sender: Option<String>,
    date: bool,
    message_id: bool,
    to: bool,
    cc: bool,
    bcc: bool,
}

// Only the shape of a modern numeric-zone date is relevant here. Never
// infer block order, freshness or authority from a Resent-Date timestamp.
static RESENT_DATE: LazyLock<Result<regex::Regex, regex::Error>> = LazyLock::new(|| {
    regex::Regex::new(
        r"(?ix-u)\A
        (?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\x20+)?
        (?:0?[1-9]|[12][0-9]|3[01])\x20+
        (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\x20+
        (?:19[0-9]{2}|[2-9][0-9]{3})\x20+
        (?:[01][0-9]|2[0-3]):[0-5][0-9](?::(?:[0-5][0-9]|60))?\x20+
        [+-](?:[01][0-9]|2[0-3])[0-5][0-9]\z",
    )
});

impl Resent {
    fn record(
        &mut self,
        name: &str,
        value: &str,
        is_domain: fn(&str) -> bool,
    ) -> Result<(), Denial> {
        if name.eq_ignore_ascii_case("Resent-From") {
            return record(&mut self.from, value, is_domain);
        }
        if name.eq_ignore_ascii_case("Resent-Sender") {
            return record(&mut self.sender, value, is_domain);
        }
        let seen = if name.eq_ignore_ascii_case("Resent-Date") {
            if !RESENT_DATE
                .as_ref()
                .is_ok_and(|re| re.is_match(value.trim_matches(' ')))
            {
                return Err(Denial::InvalidHeaders);
            }
            &mut self.date
        } else if name.eq_ignore_ascii_case("Resent-Message-ID") {
            if !value.trim_start_matches(' ').starts_with('<') {
                return Err(Denial::InvalidHeaders);
            }
            mailbox(value, is_domain)?;
            &mut self.message_id
        } else {
            let recipient = if name.eq_ignore_ascii_case("Resent-To") {
                &mut self.to
            } else if name.eq_ignore_ascii_case("Resent-Cc") {
                &mut self.cc
            } else if name.eq_ignore_ascii_case("Resent-Bcc") {
                &mut self.bcc
            } else {
                return Err(Denial::InvalidHeaders);
            };
            mailbox(value, is_domain)?;
            recipient
        };
        if std::mem::replace(seen, true) {
            return Err(Denial::InvalidHeaders);
        }
        Ok(())
    }

    fn candidate(self) -> Result<(Source, String), Denial> {
        let from = self.from.ok_or(Denial::InvalidHeaders)?;
        Ok(match self.sender {
            Some(sender) => (Source::ResentSender, sender),
            None => (Source::ResentFrom, from),
        })
    }
}

fn record(
    slot: &mut Option<String>,
    value: &str,
    is_domain: fn(&str) -> bool,
) -> Result<(), Denial> {
    if slot.is_some() {
        return Err(Denial::InvalidHeaders);
    }
    *slot = Some(mailbox(value, is_domain)?);
    Ok(())
}

fn trace(name: &str) -> bool {
    name.eq_ignore_ascii_case("Received") || name.eq_ignore_ascii_case("Return-Path")
}

fn select(
    fields: &[(&str, &str)],
    policy: Policy,
    is_domain: fn(&str) -> bool,
) -> Result<(Source, String), Denial> {
    if fields.len() > policy.max_headers {
        return Err(Denial::TooManyHeaders);
    }
    // MIME reserves the bounded name inventory fallibly, checks aggregate
    // and per-field bytes, singleton duplicates and invisible characters.
    headers::inspect_unfolded(
        fields,
        headers::Policy {
            max_headers: policy.max_headers,
            ..headers::Policy::MAX
        },
    )
    .map_err(|error| match error {
        headers::Error::Allocation => Denial::Capacity,
        _ => Denial::InvalidHeaders,
    })?;
    // MIME permits horizontal tabs. This profile excludes every C0 byte.
    if fields.iter().any(|(name, value)| {
        value.contains('\t') || (trace(name) && value.trim_matches(' ').is_empty())
    }) {
        return Err(Denial::InvalidHeaders);
    }

    let mut from = None;
    let mut sender = None;
    let mut newest = None;
    for group in fields.split(|(name, _)| trace(name)) {
        let mut block = None;
        let mut closed = false;
        for &(name, value) in group {
            if name
                .get(.."Resent-".len())
                .is_some_and(|s| s.eq_ignore_ascii_case("Resent-"))
            {
                if closed || from.is_some() || sender.is_some() {
                    return Err(Denial::InvalidHeaders);
                }
                block
                    .get_or_insert_with(Resent::default)
                    .record(name, value, is_domain)?;
            } else {
                closed |= block.is_some();
                if name.eq_ignore_ascii_case("From") {
                    record(&mut from, value, is_domain)?;
                } else if name.eq_ignore_ascii_case("Sender") {
                    record(&mut sender, value, is_domain)?;
                }
            }
        }
        // Validate every older block even when it cannot win selection.
        if let Some(block) = block {
            newest.get_or_insert(block.candidate()?);
        }
    }

    let author = from.ok_or(Denial::InvalidHeaders)?;
    let selected = newest.or_else(|| sender.map(|s| (Source::Sender, s)));
    if policy.strict {
        if let Some((_, address)) = &selected {
            let (_, domain) = address.split_once('@').ok_or(Denial::InvalidMailbox)?;
            let (_, visible) = author.split_once('@').ok_or(Denial::InvalidMailbox)?;
            if domain != visible {
                return Err(Denial::Spoof);
            }
        }
    }
    let (source, address) = selected.unwrap_or((Source::From, author));
    if policy.allowed_sources & source as u8 == 0 {
        return Err(Denial::Spoof);
    }
    Ok((source, address))
}

// Require name-addr even for a single mailbox. A restricted ASCII phrase
// excludes encoded words, comments, groups, address-like display names and
// parser-dependent quoting. Preserve local-part case and normalize DNS only.
fn mailbox(value: &str, is_domain: fn(&str) -> bool) -> Result<String, Denial> {
    let (display, address) = value
        .trim_matches(' ')
        .strip_suffix('>')
        .and_then(|s| s.split_once('<'))
        .ok_or(Denial::InvalidMailbox)?;
    let phrase = display.trim_end_matches(' ');
    let phrase = if let Some(quoted) = phrase.strip_prefix('"') {
        quoted
            .strip_suffix('"')
            .filter(|s| !s.trim_matches(' ').is_empty())
            .ok_or(Denial::InvalidMailbox)?
    } else {
        phrase
    };
    if !phrase
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b" '-.".contains(&b))
        || address.len() > 254
    {
        return Err(Denial::InvalidMailbox);
    }
    let (local, domain) = address.split_once('@').ok_or(Denial::InvalidMailbox)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        || !domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || !domain.rsplit_once('.').is_some_and(|(_, tld)| {
            tld.len() >= 2 && tld.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        })
    {
        return Err(Denial::InvalidMailbox);
    }
    let mut canonical = String::new();
    canonical
        .try_reserve(address.len())
        .map_err(|_| Denial::Capacity)?;
    canonical.push_str(address);
    let start = local.len().checked_add(1).ok_or(Denial::InvalidMailbox)?;
    let host = canonical.get_mut(start..).ok_or(Denial::InvalidMailbox)?;
    host.make_ascii_lowercase();
    if !is_domain(host) {
        return Err(Denial::InvalidMailbox);
    }
    Ok(canonical)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        generation: Generation(3),
    };
    const POLICY: Policy = Policy {
        max_headers: MAX_HEADERS,
        strict: false,
        allowed_sources: ALL_SOURCES,
    };
    type Field<'a> = (&'a str, &'a str);
    const FROM: Field<'_> = ("FrOm", "Author <A+tag@Example.COM>");
    const SENDER: Field<'_> = ("sender", "<b@example.com>");
    const RESENT: Field<'_> = ("Resent-From", "Forwarder <c@other.org>");
    const AGENT: Field<'_> = ("RESENT-SENDER", "\"Agent\" <d@other.org>");
    const TRACE: Field<'_> = ("Received", "by example.com");

    struct Admin {
        classes: BTreeSet<String>,
        permissions: BTreeSet<String>,
    }

    fn admin() -> Admin {
        Admin {
            classes: BTreeSet::from(["security".into()]),
            permissions: BTreeSet::from(["mail.security".into()]),
        }
    }

    fn project<'a>(direct: &bool, admin: &'a Admin, tenant: i64) -> Access<'a> {
        Access {
            user: (1, 3),
            admin: (1, 3),
            direct: *direct,
            admin_scope: Some(tenant),
            roles: 1,
            unconfined: true,
            global_any: false,
            classes: Some(&admin.classes),
            permissions: &admin.permissions,
        }
    }

    type Guard = SenderIdPraGuard<bool, Admin>;

    fn build(binding: Binding, policy: Policy) -> Result<Guard, Denial> {
        Guard::with_host(
            binding,
            policy,
            project,
            |host| !host.contains("xn--bad"),
            // Exact canonical fixtures. Unknown input simulates a failed digest.
            |address| match address {
                b"A+tag@example.com" => [1; 32],
                b"b@example.com" => [2; 32],
                b"c@other.org" => [3; 32],
                b"d@other.org" => [4; 32],
                _ => [0; 32],
            },
            |a, b| a == b,
        )
    }

    fn live() -> Live {
        Live {
            binding: BINDING,
            policy: POLICY,
            status: Status::default(),
        }
    }

    fn request<'a>(fields: &'a [Field<'a>], pin: u8) -> Request<'a> {
        Request {
            binding: BINDING,
            headers: fields,
            verified_pra_sha256: [pin; 32],
            receipt_sha256: [9; 32],
        }
    }

    fn check(fields: &[Field<'_>], pin: u8) -> Result<Source, Denial> {
        build(BINDING, POLICY)?.check(&true, &admin(), live(), request(fields, pin), 0)
    }

    #[test]
    fn selects_in_wire_order_and_never_crosses_trace_boundaries() {
        assert_eq!(check(&[FROM], 1), Ok(Source::From));
        assert_eq!(check(&[FROM, SENDER], 2), Ok(Source::Sender));
        assert_eq!(check(&[RESENT, SENDER, FROM], 3), Ok(Source::ResentFrom));
        for fields in [[AGENT, RESENT, FROM], [RESENT, AGENT, FROM]] {
            assert_eq!(check(&fields, 4), Ok(Source::ResentSender));
        }
        for boundary in [TRACE, ("return-path", "<>")] {
            let fields = [
                TRACE,
                ("Resent-Date", "Tue, 1 Jul 2025 10:00:00 +0000"),
                ("Resent-Message-ID", "<1.2@example.com>"),
                RESENT,
                ("Resent-To", "<b@example.com>"),
                boundary,
                AGENT,
                ("Resent-From", "<b@example.com>"),
                FROM,
                SENDER,
            ];
            assert_eq!(check(&fields, 3), Ok(Source::ResentFrom));
            assert_eq!(check(&fields, 4), Err(Spoof));
        }
        assert_eq!(check(&[SENDER, FROM], 1), Err(Spoof));
        assert_eq!(check(&[AGENT, RESENT, SENDER, FROM], 2), Err(Spoof));
    }

    #[test]
    fn refuses_missing_duplicate_split_and_shadowed_fields() {
        let cases: &[&[Field<'_>]] = &[
            &[],
            &[SENDER],
            &[RESENT],
            &[FROM, FROM],
            &[SENDER, ("Sender", SENDER.1), FROM],
            &[AGENT, FROM],
            &[RESENT, RESENT, FROM],
            &[AGENT, AGENT, RESENT, FROM],
            &[RESENT, ("Resent-X", "x"), FROM],
            &[("Resent-To", SENDER.1), FROM],
            &[RESENT, ("Subject", "x"), AGENT, FROM],
            &[AGENT, TRACE, RESENT, FROM],
            &[FROM, RESENT],
            &[RESENT, TRACE, AGENT, FROM],
            &[RESENT, ("Resent-Date", ""), FROM],
            &[RESENT, ("Resent-Date", "<b@example.com>"), FROM],
            &[RESENT, ("Resent-Message-ID", "bare"), FROM],
            &[RESENT, ("Resent-Message-ID", "Name <b@example.com>"), FROM],
            &[
                RESENT,
                ("Resent-Cc", SENDER.1),
                ("resent-cc", SENDER.1),
                FROM,
            ],
            &[RESENT, ("Resent-Bcc", "x"), FROM],
            &[RESENT, ("Sender", " "), FROM],
            &[AGENT, RESENT, ("From", "x")],
            &[RESENT, TRACE, ("Resent-From", "broken"), FROM],
            &[("From ", FROM.1), FROM],
            &[("Sender:", SENDER.1), FROM],
            &[("Subject", "x\r\nSender: x"), FROM],
        ];
        for fields in cases {
            assert!(matches!(
                check(fields, 1),
                Err(InvalidHeaders | InvalidMailbox)
            ));
        }
    }

    #[test]
    fn mailbox_profile_rejects_ambiguous_or_disguised_addresses() {
        for text in [
            "",
            " ",
            "a@example.com",
            "Name a@example.com",
            "<a@example.com",
            "a@example.com>",
            "a@b.com <a@example.com>",
            "\"a@b.com\" <a@example.com>",
            "=?utf-8?B?YUBi?= <a@example.com>",
            "Name (x) <a@example.com>",
            "<a@example.com>, <b@example.com>",
            "<a@example.com> <b@example.com>",
            "<a@example.com> tail",
            "<<a@example.com>>",
            "<>",
            "<@example.com>",
            "<a@>",
            "<a@@example.com>",
            "<a..b@example.com>",
            "<a.@example.com>",
            "<a b@example.com>",
            "<a@b..com>",
            "<a@-b.com>",
            "<a@b-.com>",
            "<a@b.com.>",
            "<a@b_com>",
            "<a@xn--bad.com>",
            "<a@127.0.0.1>",
            "<a@[::1]>",
            "<a@localhost>",
            "<a@b%2ecom>",
            "<a@b.com:80>",
            "<a@b.com/x>",
        ] {
            assert_eq!(check(&[("From", text)], 1), Err(InvalidMailbox));
            assert_eq!(check(&[("Sender", text), FROM], 1), Err(InvalidMailbox));
        }
        for oversized in [
            format!("<{}@example.com>", "a".repeat(65)),
            format!("<a@{}.com>", "b".repeat(64)),
            format!("<a@{}com>", format!("{}.", "b".repeat(62)).repeat(4)),
        ] {
            assert_eq!(check(&[("From", &oversized)], 1), Err(InvalidMailbox));
        }
    }

    #[test]
    fn rejects_invisibles_in_all_fields_before_selection() {
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                '\u{a0}', '\u{ad}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{200b}',
                '\u{202e}', '\u{202f}', '\u{2066}', '\u{3000}', '\u{3164}', '\u{feff}', '\u{ffa0}',
            ])
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
        {
            let bad = format!("a{c}b");
            assert_eq!(check(&[("Subject", &bad), FROM], 1), Err(InvalidHeaders));
            let disguised = format!("A{c} <b@example.com>");
            assert_eq!(
                check(&[("Sender", &disguised), FROM], 2),
                Err(InvalidHeaders)
            );
        }
    }

    #[test]
    fn counts_every_field_and_bounds_bytes_before_parsing() {
        let mut fields = vec![("X-Test", "ok"); MAX_HEADERS - 1];
        fields.push(FROM);
        assert_eq!(check(&fields, 1), Ok(Source::From));
        fields.push(TRACE);
        assert_eq!(check(&fields, 1), Err(TooManyHeaders));
        let large = "x".repeat(16384);
        assert_eq!(check(&[("X", &large), FROM], 1), Err(InvalidHeaders));
        let chunk = "x".repeat(16000);
        let mut fields = vec![("X", chunk.as_str()); 17];
        fields.push(FROM);
        assert_eq!(check(&fields, 1), Err(InvalidHeaders));
    }

    #[test]
    fn binding_precedes_latching_and_disclosure() {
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
        ] {
            assert!(matches!(build(binding, POLICY), Err(InvalidBinding)));
        }

        let mut revoked = live();
        revoked.status.revoked = true;
        revoked.status.quarantined = true;
        revoked.policy.max_headers = 0;
        let req = request(&[FROM], 1);
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let mut guard = build(BINDING, POLICY).unwrap();
            let foreign = Live { binding, ..revoked };
            let other = Request { binding, ..req };
            for expected in [Ok(()), Err(Revoked)] {
                assert_eq!(
                    guard.check(&true, &admin(), revoked, other, 0),
                    Err(BindingMismatch)
                );
                assert_eq!(
                    guard.check(&true, &admin(), foreign, req, 0),
                    Err(BindingMismatch)
                );
                assert_eq!(guard.observe(foreign), Err(BindingMismatch));
                assert_eq!(guard.observe(live()), expected);
                assert_eq!(
                    guard.check(&false, &admin(), revoked, req, -1),
                    Err(Revoked)
                );
            }
        }
    }

    #[test]
    fn clockless_evidence_only_escalates() {
        let mut guard = build(BINDING, POLICY).unwrap();
        let mut l = live();
        l.policy.max_headers = 0;
        l.status.aborted = true;
        assert_eq!(guard.observe(l), Err(Aborted));
        l.status.disabled = true;
        assert_eq!(guard.observe(l), Err(Disabled));
        l.status.revoked = true;
        assert_eq!(guard.observe(l), Err(Revoked));
        assert_eq!(guard.observe(live()), Err(Revoked));
        l.status.compromised = true;
        assert_eq!(guard.observe(l), Err(Compromised));
        l.status.locked = true;
        assert_eq!(guard.observe(l), Err(Locked));
        l.status.immutable = true;
        assert_eq!(guard.observe(l), Err(Immutable));
        l.status.legal_hold = true;
        assert_eq!(guard.observe(l), Err(LegalHold));
        assert_eq!(guard.observe(live()), Err(LegalHold));
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_inventory() {
        let mut guard = build(BINDING, POLICY).unwrap();
        let mut l = live();
        l.status.quarantined = true;
        l.policy.max_headers = 0;
        let req = request(&[], 0);
        assert_eq!(guard.check(&false, &admin(), l, req, -1), Err(Forbidden));
        assert_eq!(guard.check(&true, &admin(), l, req, -1), Err(Quarantined));
        l.status.quarantined = false;
        assert_eq!(guard.check(&false, &admin(), l, req, -1), Err(Forbidden));
        assert_eq!(
            guard.check(&true, &admin(), live(), request(&[FROM], 1), 0),
            Ok(Source::From)
        );
    }

    #[test]
    fn requires_one_unconfined_tenant_role_and_exact_security_permissions() {
        let a = admin();
        let valid = || project(&true, &a, 7);
        let mixed = BTreeSet::from(["security".to_string(), "audit".to_string()]);
        let wrong = BTreeSet::from(["system".to_string()]);
        for invalid in [
            Access {
                user: (0, 3),
                admin: (0, 3),
                ..valid()
            },
            Access {
                user: (1, 4),
                admin: (1, 4),
                ..valid()
            },
            Access {
                admin: (2, 3),
                ..valid()
            },
            Access {
                admin: (1, 2),
                ..valid()
            },
            Access {
                direct: false,
                ..valid()
            },
            Access {
                roles: 0,
                ..valid()
            },
            Access {
                roles: 2,
                ..valid()
            },
            Access {
                admin_scope: None,
                ..valid()
            },
            Access {
                admin_scope: Some(8),
                ..valid()
            },
            Access {
                global_any: true,
                ..valid()
            },
            Access {
                unconfined: false,
                ..valid()
            },
            Access {
                classes: None,
                ..valid()
            },
            Access {
                classes: Some(&mixed),
                ..valid()
            },
            Access {
                classes: Some(&wrong),
                ..valid()
            },
            Access {
                permissions: &BTreeSet::new(),
                ..valid()
            },
        ] {
            assert_eq!(invalid.authorize(BINDING), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "audit.read",
            "system.config",
            "mail.security.extra",
        ] {
            let permissions = BTreeSet::from(["mail.security".into(), extra.into()]);
            assert_eq!(
                Access {
                    permissions: &permissions,
                    ..valid()
                }
                .authorize(BINDING),
                Err(Forbidden)
            );
        }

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
        let all = security.into_iter().map(String::from).collect();
        assert_eq!(
            Access {
                permissions: &all,
                ..valid()
            }
            .authorize(BINDING),
            Ok(())
        );
    }

    #[test]
    fn stale_looser_policy_cannot_undo_tightening_even_after_denial() {
        let mut guard = build(BINDING, POLICY).unwrap();
        let mut tight = live();
        tight.policy.max_headers = 2;
        tight.policy.strict = true;
        tight.policy.allowed_sources = ALL_SOURCES & !(Source::Sender as u8);
        let cross = request(&[RESENT, FROM], 3);
        assert_eq!(guard.check(&true, &admin(), tight, cross, 2), Err(Spoof));
        assert_eq!(guard.check(&true, &admin(), live(), cross, 3), Err(Spoof));
        assert_eq!(
            guard.check(
                &true,
                &admin(),
                live(),
                request(&[TRACE, TRACE, FROM], 1),
                3
            ),
            Err(TooManyHeaders)
        );
        assert_eq!(
            guard.check(&true, &admin(), live(), request(&[FROM, SENDER], 2), 3),
            Err(Spoof)
        );
        assert_eq!(
            guard.check(&true, &admin(), live(), request(&[FROM], 1), 3),
            Ok(Source::From)
        );
        assert_eq!(guard.held_floor, tight.policy);
    }

    #[test]
    fn disjoint_or_impossible_intersection_is_atomic() {
        let mut held = POLICY;
        held.allowed_sources = Source::Sender as u8;
        let mut guard = build(BINDING, held).unwrap();
        let req = request(&[SENDER, FROM], 2);
        assert_eq!(
            guard.check(&true, &admin(), live(), req, 1),
            Ok(Source::Sender)
        );
        for policy in [
            Policy {
                allowed_sources: Source::From as u8,
                strict: true,
                ..POLICY
            },
            Policy {
                max_headers: 1,
                ..POLICY
            },
        ] {
            assert!(policy.validate().is_ok());
            let disjoint = Live { policy, ..live() };
            assert_eq!(
                guard.check(&true, &admin(), disjoint, req, REPLAY_SECONDS + 2),
                Err(InvalidPolicy)
            );
            assert_eq!((guard.held_floor, guard.last_now), (held, 1));
            assert_eq!(guard.receipts.len(), 1);
        }
        assert_eq!(guard.check(&true, &admin(), live(), req, 2), Err(Replay));
    }

    #[test]
    fn invalid_policy_or_clock_cannot_pin_limits_or_time() {
        let mut guard = build(BINDING, POLICY).unwrap();
        let req = request(&[RESENT, FROM], 3);
        let strict = Policy {
            strict: true,
            max_headers: 1,
            ..POLICY
        };
        for policy in [
            Policy {
                max_headers: 0,
                ..strict
            },
            Policy {
                max_headers: MAX_HEADERS + 1,
                ..strict
            },
            Policy {
                allowed_sources: 0,
                ..strict
            },
            Policy {
                allowed_sources: u8::MAX,
                ..strict
            },
        ] {
            assert!(matches!(build(BINDING, policy), Err(InvalidPolicy)));
            assert_eq!(
                guard.check(&true, &admin(), Live { policy, ..live() }, req, 100),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX, MAX_UNIX_SECONDS] {
            assert_eq!(
                guard.check(
                    &true,
                    &admin(),
                    Live {
                        policy: strict,
                        ..live()
                    },
                    req,
                    now
                ),
                Err(InvalidClock)
            );
        }
        assert_eq!(
            guard.check(&true, &admin(), live(), req, 0),
            Ok(Source::ResentFrom)
        );
        let another = Request {
            receipt_sha256: [10; 32],
            ..req
        };
        assert_eq!(
            guard.check(&true, &admin(), live(), another, 2),
            Ok(Source::ResentFrom)
        );
        assert_eq!(
            guard.check(&true, &admin(), live(), req, 1),
            Err(InvalidClock)
        );
    }

    #[test]
    fn full_cache_preserves_live_receipts_until_expiry() {
        let mut guard = build(BINDING, POLICY).unwrap();
        let req = request(&[FROM], 1);
        guard.receipts.extend((0..MAX_RECEIPTS).map(|i| {
            let mut key = [1; 32];
            for (dest, byte) in key.iter_mut().zip(i.to_be_bytes()) {
                *dest = byte;
            }
            Receipt {
                key,
                expires_at: REPLAY_SECONDS,
            }
        }));
        assert_eq!(guard.check(&true, &admin(), live(), req, 0), Err(Capacity));
        assert_eq!(guard.receipts.len(), MAX_RECEIPTS);
        assert_eq!(
            guard.check(&true, &admin(), live(), req, REPLAY_SECONDS),
            Ok(Source::From)
        );
        assert_eq!(guard.receipts.len(), 1);
    }

    #[test]
    fn zero_digests_fail_closed_and_distinct_receipts_expire_independently() {
        let mut guard = build(BINDING, POLICY).unwrap();
        let req = request(&[FROM], 1);
        for bad in [
            Request {
                receipt_sha256: [0; 32],
                ..req
            },
            Request {
                verified_pra_sha256: [0; 32],
                ..req
            },
            request(&[("From", "<a+tag@example.com>")], 1),
        ] {
            assert_eq!(
                guard.check(&true, &admin(), live(), bad, 0),
                Err(InvalidEvidence)
            );
        }
        assert_eq!(
            guard.check(&true, &admin(), live(), req, 0),
            Ok(Source::From)
        );
        let second = Request {
            receipt_sha256: [10; 32],
            ..req
        };
        assert_eq!(
            guard.check(&true, &admin(), live(), second, 1),
            Ok(Source::From)
        );
        assert_eq!(
            guard.check(&true, &admin(), live(), req, REPLAY_SECONDS - 1),
            Err(Replay)
        );
        assert_eq!(
            guard.check(&true, &admin(), live(), req, REPLAY_SECONDS),
            Ok(Source::From)
        );
        assert_eq!(
            guard.check(&true, &admin(), live(), second, REPLAY_SECONDS),
            Err(Replay)
        );
        assert_eq!(guard.receipts.len(), 2);
        assert_eq!(
            guard.check(&true, &admin(), live(), second, REPLAY_SECONDS + 1),
            Ok(Source::From)
        );
        assert_eq!(guard.receipts.len(), 2);
    }
}
