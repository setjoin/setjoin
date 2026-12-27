//! Check one message's complete Content-ID inventory against its original
//! inline URLs. Supply every unfolded field (including unused parts) and
//! every reference before URI decoding. Reject repeated singleton fields on
//! a part upstream. The renderer must use the same literal CID matching rules.
//! Media validation and HTML sanitization remain separate checks.
//!
//! Keep one guard per immutable message generation. The host supplies sealed
//! principals, trustworthy policy and scan keys, and persists lifecycle,
//! policy and replay state across processes and restarts.
#![forbid(unsafe_code)]

use crate::header_folding_abuse_guard::MAX_LINE_BYTES;
use crate::inline_cid_ref_cap_guard::Policy as ReferenceLimits;
use crate::inline_image_svg_guard::matches_cid;
pub use crate::mime_cte_smuggle_ban_guard::{Access, State, Terminal};
use std::collections::HashSet;

const SCHEME: &str = "cid:";
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_RECEIPTS: usize = 1024;
const MAX_SCAN_SECONDS: i64 = 86_400;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub message_id: i64,
    pub generation: u64,
}

/// Inclusive limits. Charge declarations and URL occurrences independently
/// against max_cids. Measure each ID without angle brackets or scheme.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_cids: usize,
    pub min_cid_bytes: usize,
    pub max_cid_bytes: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_cids: ReferenceLimits::MAX.max_entries,
        min_cid_bytes: 3, // a@b
        max_cid_bytes: ReferenceLimits::MAX.max_id_bytes,
    };

    fn validated(self) -> Result<Self, Denial> {
        if !(1..=Self::MAX.max_cids).contains(&self.max_cids)
            || self.min_cid_bytes < Self::MAX.min_cid_bytes
            || self.max_cid_bytes > Self::MAX.max_cid_bytes
            || self.min_cid_bytes > self.max_cid_bytes
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validated()?;
        Self {
            max_cids: self.max_cids.min(live.max_cids),
            min_cid_bytes: self.min_cid_bytes.max(live.min_cid_bytes),
            max_cid_bytes: self.max_cid_bytes.min(live.max_cid_bytes),
        }
        .validated()
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    /// A failed policy lookup must still convey matching terminal evidence.
    pub policy: Option<Policy>,
}

pub struct Request<'a> {
    pub binding: Binding,
    /// Digest of a server-issued scan key with a fixed exclusive expiry.
    pub scan_digest: [u8; 32],
    pub expires_at: i64,
    pub content_ids: &'a [&'a [u8]],
    pub references: &'a [&'a str],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    pub cids: usize,
    pub references: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Stopped(Terminal),
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidScan,
    Replay,
    Capacity,
    CidLimit,
    CidLength,
    InvalidContentId,
    DuplicateContentId,
    InvalidReference,
}

impl std::fmt::Display for Denial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MIME inline reference rejected ({self:?})")
    }
}

impl std::error::Error for Denial {}

// Security column of admin-identity's PERM_CLASSES, checked for parity below.
#[doc(hidden)]
pub const SECURITY_PERMISSIONS: &[&str] = &[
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

fn require_direct_user(access: &Access<'_>) -> Result<(), Denial> {
    // The session generation is independent of the message generation.
    if !access.direct || access.user.0 <= 0 || access.user.1 == 0 || access.user != access.admin {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn authorize(access: Access<'_>, tenant: i64) -> Result<(), Denial> {
    require_direct_user(&access)?;
    // A second role could supply unrelated OU reach.
    if access.admin_scope != Some(tenant)
        || access.roles != 1
        || !access.unconfined
        || access.global_any
        || access
            .classes
            .is_none_or(|c| c.len() != 1 || !c.contains("security"))
        || access.permissions.len() > SECURITY_PERMISSIONS.len()
        || !access.permissions.contains("mail.security")
        || access.permissions.contains("users.impersonate")
        || access
            .permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

/// Construct in the trusted host with setjoin-authz and sha2 0.10
/// (digest's mac feature is enabled by the host's hmac dependency).
#[macro_export]
macro_rules! mime_inline_cid_spoof_guard {
    ($binding:expr, $policy:expr $(,)?) => {
        $crate::mime_inline_cid_spoof_guard::Guard::with_host(
            $binding,
            $policy,
            |user: &::setjoin_authz::principals::UserPrincipal,
             admin: &::setjoin_authz::principals::AdminPrincipal,
             tenant_id| {
                $crate::mime_inline_cid_spoof_guard::Access {
                    user: (user.user().get(), user.generation().0),
                    admin: (admin.actor().get(), admin.generation().0),
                    direct: user.domain_id() == Some(tenant_id)
                        && !user.is_guest()
                        && user.impersonator().is_none()
                        && user.agent_grant_id().is_none(),
                    admin_scope: admin.enforced_domain_scope(),
                    roles: admin.role_group_ids().len(),
                    unconfined: admin.is_unconfined(),
                    global_any: admin
                        .global_any($crate::mime_inline_cid_spoof_guard::SECURITY_PERMISSIONS),
                    classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                    permissions: admin.permissions(),
                }
            },
            |bytes| ::sha2::digest::CtOutput::<::sha2::Sha256>::new(bytes.into()),
        )
    };
}

type Project<U, A> = for<'a> fn(&'a U, &'a A, i64) -> Access<'a>;

pub struct Guard<U, A, D> {
    binding: Binding,
    terminal: Option<Terminal>,
    held_floor: Policy,
    last_now: i64,
    receipts: Vec<(D, i64)>,
    project: Project<U, A>,
    digest: fn([u8; 32]) -> D,
}

impl<U, A, D: Eq> Guard<U, A, D> {
    /// Host macro hook. Never accept request-supplied adapters.
    #[doc(hidden)]
    pub fn with_host(
        binding: Binding,
        approved: Policy,
        project: Project<U, A>,
        digest: fn([u8; 32]) -> D,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.message_id <= 0 || binding.generation == 0 {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: approved.validated()?,
            last_now: 0,
            receipts: Vec::new(),
            project,
            digest,
        })
    }

    /// Latch only matching terminal evidence, independently of actor and clock.
    pub fn observe(&mut self, live: &Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if let State::Stopped(reason) = live.state {
            self.terminal = self.terminal.max(Some(reason));
        }
        self.terminal.map_or(Ok(()), |t| Err(Denial::Stopped(t)))
    }

    pub fn inspect(
        &mut self,
        user: &U,
        admin: &A,
        live: &Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<Report, Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        let tenant = self.binding.tenant_id;
        authorize((self.project)(user, admin, tenant), tenant)?;
        let policy = self
            .held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(0..MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        // Valid limits survive quarantine, replay and malformed inventories.
        self.held_floor = policy;
        self.last_now = now;
        self.receipts.retain(|(_, end)| *end > now);
        if matches!(live.state, State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        let key = (self.digest)(request.scan_digest);
        if key == (self.digest)([0; 32])
            || request.expires_at > MAX_UNIX_SECONDS
            || !request
                .expires_at
                .checked_sub(now)
                .is_some_and(|ttl| (1..=MAX_SCAN_SECONDS).contains(&ttl))
        {
            return Err(Denial::InvalidScan);
        }
        if self.receipts.iter().any(|(seen, _)| seen == &key) {
            return Err(Denial::Replay);
        }
        if self.receipts.len() >= MAX_RECEIPTS {
            return Err(Denial::Capacity);
        }
        let report = screen(request.content_ids, request.references, policy)?;
        self.receipts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.receipts.push((key, request.expires_at));
        Ok(report)
    }
}

fn screen(fields: &[&[u8]], references: &[&str], policy: Policy) -> Result<Report, Denial> {
    if fields.len() > policy.max_cids || references.len() > policy.max_cids {
        return Err(Denial::CidLimit);
    }
    let max_url = SCHEME
        .len()
        .checked_add(policy.max_cid_bytes)
        .ok_or(Denial::InvalidPolicy)?;
    let mut urls = HashSet::new();
    urls.try_reserve(fields.len())
        .map_err(|_| Denial::Capacity)?;
    for field in fields {
        if field.len() > MAX_LINE_BYTES {
            return Err(Denial::CidLength);
        }
        // Trim SP only. Even a surrounding HTAB is forbidden in this profile.
        let id = std::str::from_utf8(field)
            .map_err(|_| Denial::InvalidContentId)?
            .trim_matches(' ')
            .strip_prefix('<')
            .and_then(|s| s.strip_suffix('>'))
            .ok_or(Denial::InvalidContentId)?;
        if !(policy.min_cid_bytes..=policy.max_cid_bytes).contains(&id.len()) {
            return Err(Denial::CidLength);
        }
        let mut url = String::new();
        url.try_reserve(
            SCHEME
                .len()
                .checked_add(id.len())
                .ok_or(Denial::CidLength)?,
        )
        .map_err(|_| Denial::Capacity)?;
        url.push_str(SCHEME);
        url.push_str(id);
        // Share the renderer's ASCII atom/label grammar, which also excludes
        // empty dot segments, path separators, URI delimiters and escapes.
        if !matches_cid(field, &url) {
            return Err(Denial::InvalidContentId);
        }
        url.make_ascii_lowercase();
        if !urls.insert(url) {
            return Err(Denial::DuplicateContentId);
        }
    }

    // Full literal membership rejects dangling IDs, external schemes and
    // encoded aliases without ever interpreting a URL as a host or path.
    let mut key = String::new();
    for reference in references {
        if reference.len() > max_url {
            return Err(Denial::CidLength);
        }
        key.clear();
        key.try_reserve(reference.len())
            .map_err(|_| Denial::Capacity)?;
        key.push_str(reference);
        key.make_ascii_lowercase();
        if !urls.contains(&key) {
            return Err(Denial::InvalidReference);
        }
    }
    Ok(Report {
        cids: fields.len(),
        references: references.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::{prelude::*, test_runner::RngSeed};
    use std::collections::BTreeSet;

    const ID: &[u8] = b"<a@b>";
    const URL: &str = "cid:a@b";
    const MAX: Policy = Policy::MAX;
    const BINDING: Binding = Binding {
        tenant_id: 7,
        message_id: 42,
        generation: 9,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: Some(MAX),
    };

    fn request(key: u8) -> Request<'static> {
        Request {
            binding: BINDING,
            scan_digest: [key; 32],
            expires_at: 10,
            content_ids: &[ID],
            references: &[URL],
        }
    }

    struct Grants {
        classes: BTreeSet<String>,
        permissions: BTreeSet<String>,
    }

    fn grants() -> Grants {
        Grants {
            classes: BTreeSet::from(["security".into()]),
            permissions: BTreeSet::from(["mail.security".into()]),
        }
    }

    fn project<'a>(direct: &bool, admin: &'a Grants, tenant: i64) -> Access<'a> {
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

    fn guard() -> Guard<bool, Grants, [u8; 32]> {
        Guard::with_host(BINDING, MAX, project, std::convert::identity).unwrap()
    }

    #[test]
    fn requires_unique_declarations_and_message_local_resolution() {
        let mut guard = guard();
        let admin = grants();
        let logo = b" <Logo.1+blue@Mail.Example> ".as_slice();
        let url = "CiD:logo.1+BLUE@mail.example";
        let first = Request {
            content_ids: &[ID, logo],
            references: &[url, url, URL],
            ..request(1)
        };
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, first, 0),
            Ok(Report {
                cids: 2,
                references: 3
            })
        );
        let next = Request {
            references: &[url],
            ..request(2)
        };
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, next, 0),
            Err(Denial::InvalidReference)
        );
        for other in [logo, b"<logo.1+blue@MAIL.example>"] {
            assert_eq!(
                screen(&[logo, other], &[], MAX),
                Err(Denial::DuplicateContentId)
            );
        }
        assert_eq!(screen(&[], &[URL], MAX), Err(Denial::InvalidReference));
        assert_eq!(
            screen(&[], &[], MAX),
            Ok(Report {
                cids: 0,
                references: 0
            })
        );
    }

    #[test]
    fn rejects_malformed_wrappers_external_urls_and_encoded_aliases() {
        for field in [
            b"".as_slice(),
            b"<>",
            b"a@b",
            b"<a@b",
            b"a@b>",
            b"<<a@b>>",
            b"<a@b><a@c>",
            b"<cid:a@b>",
            b"<a@@b>",
            b"<a@-b>",
            b"<a@b..c>",
            b"<a\xff@b>",
            b"<a@b>\r\nFrom: sender",
            b"\t<a@b>",
            b"<a@b>\x0c",
        ] {
            assert!(screen(&[field], &[], MAX).is_err());
        }
        for reference in [
            "",
            "a@b",
            "cid:",
            "cid:<a@b>",
            "https://a@b",
            "//a@b",
            "data:,cid:a@b",
            "file:a@b",
            "mid:a@b",
            "cid:https://a@b",
            "cid://a@b",
            "cid:cid:a@b",
            "cid:a@b?next=https://c",
            "cid:a@b#x",
            "cid:a%40b",
            "cid:%61@b",
            "cid:a@b ",
            " cid:a@b",
            "cid:a@b\0",
        ] {
            assert_eq!(
                screen(&[ID], &[reference], MAX),
                Err(Denial::InvalidReference)
            );
        }
    }

    fn reject_token(token: &str) {
        let field = format!("<a{token}b@c>");
        let url = format!("cid:a{token}b@c");
        assert_eq!(
            screen(&[field.as_bytes()], &[&url], MAX),
            Err(Denial::InvalidContentId)
        );
        assert_eq!(
            screen(&[b"<ab@c>"], &[&url], MAX),
            Err(Denial::InvalidReference)
        );
    }

    #[test]
    fn traversal_controls_and_invisibles_cannot_bind_even_to_each_other() {
        for token in [
            "..",
            "/",
            "\\",
            "../",
            "..\\",
            "%2e%2E",
            "%5C",
            "%2f",
            "%252f",
            "%00",
            "%0C",
            "%C2%85",
            "%E2%80%AE",
            "%EF%B8%8F",
            "%F3%A0%84%80",
            " ",
            ":",
            "#",
            "?",
        ] {
            reject_token(token);
        }
        for ch in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{202a}'..='\u{202e}')
            .chain('\u{2066}'..='\u{2069}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{2003}', '\u{200b}',
                '\u{200e}', '\u{200f}', '\u{2028}', '\u{2029}', '\u{3164}', '\u{feff}', '\u{ffa0}',
            ])
        {
            reject_token(&ch.to_string());
        }
    }

    #[test]
    fn inclusive_limits_charge_unused_ids_and_repeated_urls() {
        let policy = Policy {
            max_cids: 1,
            max_cid_bytes: 3,
            ..MAX
        };
        assert!(screen(&[ID], &[URL], policy).is_ok());
        assert_eq!(screen(&[ID, b"<b@c>"], &[], policy), Err(Denial::CidLimit));
        assert_eq!(screen(&[ID], &[URL, URL], policy), Err(Denial::CidLimit));
        assert_eq!(screen(&[b"<aa@b>"], &[], policy), Err(Denial::CidLength));
        assert_eq!(screen(&[ID], &["cid:aa@b"], policy), Err(Denial::CidLength));
        let padded = format!("{}<a@b>", " ".repeat(MAX_LINE_BYTES));
        assert_eq!(
            screen(&[padded.as_bytes()], &[], MAX),
            Err(Denial::CidLength)
        );
        let label = "b".repeat(63);
        let id = format!("{}@{label}.{label}.{}", "a".repeat(64), "c".repeat(61));
        assert_eq!(id.len(), MAX.max_cid_bytes);
        assert!(screen(
            &[format!("<{id}>").as_bytes()],
            &[&format!("cid:{id}")],
            MAX
        )
        .is_ok());
        assert_eq!(
            screen(&[format!("<{id}d>").as_bytes()], &[], MAX),
            Err(Denial::CidLength)
        );
    }

    #[test]
    fn diagnostics_carry_only_categories_and_counts() {
        let field = b"<private-marker@sender.test>";
        let ok = screen(&[field], &["cid:private-marker@sender.test"], MAX).unwrap();
        assert_eq!(format!("{ok:?}"), "Report { cids: 1, references: 1 }");
        for err in [
            screen(&[field, field], &[], MAX).unwrap_err(),
            screen(&[field], &["cid:body-marker@sender.test"], MAX).unwrap_err(),
            screen(
                &[b"<a@b>\r\nFrom: sender.test\r\n\r\nbody-marker"],
                &[],
                MAX,
            )
            .unwrap_err(),
        ] {
            let text = format!("{err} {err:?}");
            assert!(!text.contains("marker") && !text.contains("sender.test"));
            assert!(std::error::Error::source(&err).is_none());
        }
    }

    #[test]
    fn security_subset_matches_the_owning_permission_table() {
        let source = include_str!("../../domains/admin-identity/src/roles.rs");
        let (_, tail) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = tail.split_once("];").unwrap();
        let expected: Vec<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected, SECURITY_PERMISSIONS);
        let mut admin = grants();
        admin.permissions = expected.into_iter().map(String::from).collect();
        assert_eq!(authorize(project(&true, &admin, 7), 7), Ok(()));
        for p in ["users.impersonate", "audit.read", "unknown", "mail.*"] {
            admin.permissions = BTreeSet::from(["mail.security".into(), p.into()]);
            assert_eq!(
                authorize(project(&true, &admin, 7), 7),
                Err(Denial::Forbidden)
            );
        }
        admin.permissions = BTreeSet::from(["security.write".into()]);
        assert_eq!(
            authorize(project(&true, &admin, 7), 7),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn one_direct_tenant_role_and_matching_nonzero_sessions_are_required() {
        let admin = grants();
        let valid = || project(&true, &admin, 7);
        let mixed = BTreeSet::from(["security".into(), "system".into()]);
        assert_ne!(valid().user.1, BINDING.generation);
        assert_eq!(authorize(valid(), 7), Ok(()));
        for access in [
            Access {
                direct: false,
                ..valid()
            },
            Access {
                user: (2, 3),
                ..valid()
            },
            Access {
                admin: (1, 4),
                ..valid()
            },
            Access {
                user: (1, 0),
                admin: (1, 0),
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
                roles: 0,
                ..valid()
            },
            Access {
                roles: 2,
                ..valid()
            },
            Access {
                unconfined: false,
                ..valid()
            },
            Access {
                global_any: true,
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
        ] {
            assert_eq!(authorize(access, 7), Err(Denial::Forbidden));
        }
    }

    #[test]
    fn foreign_bindings_neither_latch_nor_disclose_state() {
        let admin = grants();
        let mut guard = guard();
        let stopped = Live {
            state: State::Stopped(Terminal::LegalHold),
            policy: None,
            ..LIVE
        };
        let quarantine = Live {
            state: State::Quarantined,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                message_id: 43,
                ..BINDING
            },
            Binding {
                generation: 10,
                ..BINDING
            },
        ] {
            for live in [stopped, quarantine] {
                let foreign = Request {
                    binding,
                    ..request(1)
                };
                assert_eq!(
                    guard.inspect(&true, &admin, &live, foreign, 0),
                    Err(Denial::InvalidBinding)
                );
                assert_eq!(
                    guard.observe(&Live { binding, ..live }),
                    Err(Denial::InvalidBinding)
                );
            }
        }
        assert_eq!(guard.observe(&LIVE), Ok(()));
        for reason in [
            Terminal::Disabled,
            Terminal::Revoked,
            Terminal::Compromised,
            Terminal::Locked,
            Terminal::Immutable,
            Terminal::LegalHold,
        ] {
            let live = Live {
                state: State::Stopped(reason),
                ..stopped
            };
            assert_eq!(
                guard.inspect(&false, &admin, &live, request(0), -1),
                Err(Denial::Stopped(reason))
            );
            assert_eq!(guard.observe(&quarantine), Err(Denial::Stopped(reason)));
        }
        let weaker = Live {
            state: State::Stopped(Terminal::Disabled),
            ..LIVE
        };
        assert_eq!(
            guard.observe(&weaker),
            Err(Denial::Stopped(Terminal::LegalHold))
        );
        let other = Binding {
            message_id: 43,
            ..BINDING
        };
        let foreign = Request {
            binding: other,
            ..request(1)
        };
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, foreign, 1),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(
            guard.observe(&Live {
                binding: other,
                ..LIVE
            }),
            Err(Denial::InvalidBinding)
        );
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_replay_and_inventory() {
        let admin = grants();
        let mut guard = guard();
        let tight = Policy { max_cids: 1, ..MAX };
        let quarantine = Live {
            state: State::Quarantined,
            policy: Some(tight),
            ..LIVE
        };
        assert!(guard.inspect(&true, &admin, &LIVE, request(1), 0).is_ok());
        for live in [
            quarantine,
            Live {
                policy: None,
                ..LIVE
            },
            LIVE,
        ] {
            for now in [-1, 2, i64::MAX] {
                let bad = Request {
                    references: &[URL, URL],
                    ..request(1)
                };
                assert_eq!(
                    guard.inspect(&false, &admin, &live, bad, now),
                    Err(Denial::Forbidden)
                );
            }
        }
        assert_eq!(
            (guard.held_floor, guard.last_now, guard.receipts.len()),
            (MAX, 0, 1)
        );
        assert_eq!(
            guard.inspect(&true, &admin, &quarantine, request(2), 2),
            Err(Denial::Quarantined)
        );
        assert_eq!(guard.held_floor, tight);
        assert!(guard.inspect(&true, &admin, &LIVE, request(2), 2).is_ok());
    }

    #[test]
    fn stale_looser_snapshots_cannot_undo_tightening_even_on_denial() {
        let admin = grants();
        let mut guard = guard();
        let tight = Policy {
            max_cids: 1,
            min_cid_bytes: 4,
            max_cid_bytes: 4,
        };
        let live = Live {
            policy: Some(tight),
            ..LIVE
        };
        assert_eq!(
            guard.inspect(&true, &admin, &live, request(1), 1),
            Err(Denial::CidLength)
        );
        for (fields, denial) in [
            (&[ID][..], Denial::CidLength),
            (&[b"<abc@b>".as_slice()][..], Denial::CidLength),
            (&[b"<aa@b>".as_slice(), b"<bb@c>"][..], Denial::CidLimit),
        ] {
            let req = Request {
                content_ids: fields,
                references: &[],
                ..request(1)
            };
            assert_eq!(guard.inspect(&true, &admin, &LIVE, req, 2), Err(denial));
        }
        assert_eq!(guard.held_floor, tight);
        let valid = Request {
            content_ids: &[b"<aa@b>"],
            references: &["cid:aa@b"],
            ..request(1)
        };
        assert!(guard.inspect(&true, &admin, &LIVE, valid, 2).is_ok());
    }

    #[test]
    fn disjoint_or_invalid_policy_and_bad_clock_preserve_all_state() {
        let admin = grants();
        let mut guard = guard();
        let held = Policy {
            max_cid_bytes: 5,
            ..MAX
        };
        let live = Live {
            policy: Some(held),
            ..LIVE
        };
        assert!(guard.inspect(&true, &admin, &live, request(1), 2).is_ok());
        let disjoint = Policy {
            min_cid_bytes: 6,
            max_cids: 1,
            ..MAX
        };
        assert!(disjoint.validated().is_ok());
        for policy in [
            None,
            Some(disjoint),
            Some(Policy { max_cids: 0, ..MAX }),
            Some(Policy {
                max_cids: usize::MAX,
                ..MAX
            }),
            Some(Policy {
                max_cid_bytes: usize::MAX,
                ..MAX
            }),
            Some(Policy {
                max_cid_bytes: 0,
                ..MAX
            }),
            Some(Policy {
                min_cid_bytes: 0,
                ..MAX
            }),
        ] {
            let invalid = Live { policy, ..LIVE };
            assert_eq!(
                guard.inspect(&true, &admin, &invalid, request(2), 20),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(
                (guard.held_floor, guard.last_now, guard.receipts.len()),
                (held, 2, 1)
            );
        }
        let tight = Live {
            policy: Some(Policy { max_cids: 1, ..MAX }),
            ..LIVE
        };
        for now in [i64::MIN, -1, 1, MAX_UNIX_SECONDS, i64::MAX] {
            assert_eq!(
                guard.inspect(&true, &admin, &tight, request(2), now),
                Err(Denial::InvalidClock)
            );
            assert_eq!(
                (guard.held_floor, guard.last_now, guard.receipts.len()),
                (held, 2, 1)
            );
        }
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, request(1), 2),
            Err(Denial::Replay)
        );
        assert!(guard.inspect(&true, &admin, &LIVE, request(2), 2).is_ok());
    }

    #[test]
    fn replay_keys_are_independent_bounded_and_expire_exclusively() {
        let admin = grants();
        let mut guard = guard();
        for req in [
            request(0),
            Request {
                expires_at: 0,
                ..request(1)
            },
            Request {
                expires_at: i64::MAX,
                ..request(1)
            },
            Request {
                expires_at: MAX_SCAN_SECONDS + 1,
                ..request(1)
            },
        ] {
            assert_eq!(
                guard.inspect(&true, &admin, &LIVE, req, 0),
                Err(Denial::InvalidScan)
            );
        }
        let later = || Request {
            expires_at: 11,
            ..request(2)
        };
        assert!(guard.inspect(&true, &admin, &LIVE, request(1), 0).is_ok());
        assert!(guard.inspect(&true, &admin, &LIVE, later(), 0).is_ok());
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, request(1), 9),
            Err(Denial::Replay)
        );
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, request(1), 10),
            Err(Denial::InvalidScan)
        );
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, later(), 10),
            Err(Denial::Replay)
        );
        assert_eq!(guard.receipts.len(), 1);
        guard.receipts.resize(MAX_RECEIPTS, ([9; 32], 11));
        let fresh = || Request {
            expires_at: 12,
            ..request(3)
        };
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, fresh(), 10),
            Err(Denial::Capacity)
        );
        assert!(guard.inspect(&true, &admin, &LIVE, fresh(), 11).is_ok());
        assert_eq!(guard.receipts.len(), 1);
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x2392_0000_0000_0098),
            ..ProptestConfig::default()
        })]

        #[test]
        fn only_renderer_matches_pass(local in "[a-z0-9_+-]{1,64}", raw in proptest::collection::vec(any::<u8>(), 0..300)) {
            let field = format!("<{local}@example.test>");
            let alias = field.to_ascii_uppercase();
            let url = format!("CID:{local}@EXAMPLE.TEST");
            prop_assert!(screen(&[field.as_bytes()], &[&url], MAX).is_ok());
            prop_assert_eq!(screen(&[field.as_bytes(), alias.as_bytes()], &[], MAX), Err(Denial::DuplicateContentId));
            prop_assert_eq!(screen(&[&raw], &[&url], MAX).is_ok(), !raw.contains(&b'\t') && matches_cid(&raw, &url));
        }
    }
}
