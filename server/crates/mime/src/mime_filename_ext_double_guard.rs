//! Screen one attachment per scan key. Keep a guard per immutable message
//! generation. The trusted host supplies live evidence and fixed key expiries
//! and owns durable policy, lifecycle and replay state across restarts.
//! Use the checked basename verbatim. This does not inspect attachment bytes.
#![forbid(unsafe_code)]

use crate::attachment_filename_guard as filename;
use crate::header_dup_critical_guard as headers;
use crate::header_param_inject_guard as params;
use crate::mime_filename_spoof_ext_guard as extensions;
pub use crate::mime_inline_cid_spoof_guard::{
    Access, Binding, State, Terminal, SECURITY_PERMISSIONS,
};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_RECEIPTS: usize = 1024;
const MAX_EXTENSIONS: usize = 64;
const MAX_EXTENSION_BYTES: usize = 16;

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// Up to 64 unique, lowercase ASCII alphanumeric suffixes, each 1–16
    /// bytes without a leading dot. At least one must admit a basename.
    /// No entry overrides the shared executable or unsafe basename bans.
    pub allowed_extensions: &'a [&'a str],
    pub allow_compound: bool,
    /// Inclusive UTF-8 byte cap after decoding.
    pub max_filename_bytes: usize,
    /// Maximum remaining validity at admission, at most one day.
    pub max_ttl_seconds: i64,
}

impl Policy<'_> {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=filename::MAX_FILENAME_BYTES).contains(&self.max_filename_bytes)
            || !(1..=86_400).contains(&self.max_ttl_seconds)
            || !(1..=MAX_EXTENSIONS).contains(&self.allowed_extensions.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        for (index, &ext) in self.allowed_extensions.iter().enumerate() {
            if !(1..=MAX_EXTENSION_BYTES).contains(&ext.len())
                || !ext
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                || self
                    .allowed_extensions
                    .iter()
                    .take(index)
                    .any(|&other| other == ext)
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(())
    }
}

// Only approved strings survive a call. Live policy can be short-lived and
// may list additional suffixes, but can never restore one that was removed.
struct Floor<'a> {
    allowed_extensions: Vec<&'a str>,
    allow_compound: bool,
    max_filename_bytes: usize,
    max_ttl_seconds: i64,
}

impl<'a> Floor<'a> {
    fn new(approved: Policy<'a>) -> Result<Self, Denial> {
        approved.validate()?;
        let mut allowed_extensions = Vec::new();
        allowed_extensions
            .try_reserve(approved.allowed_extensions.len())
            .map_err(|_| Denial::Capacity)?;
        // Establish the usable suffixes once. An intrinsically blocked suffix
        // must never count as the sole overlap between two allowlists.
        let mut probe = String::new();
        let capacity = "a."
            .len()
            .checked_add(MAX_EXTENSION_BYTES)
            .ok_or(Denial::Capacity)?;
        probe.try_reserve(capacity).map_err(|_| Denial::Capacity)?;
        for &ext in approved.allowed_extensions {
            probe.clear();
            probe.push_str("a.");
            probe.push_str(ext);
            if probe.len() <= approved.max_filename_bytes
                && extensions::inspect(&probe, extensions::Policy::MAX).is_ok()
            {
                allowed_extensions.push(ext);
            }
        }
        if allowed_extensions.is_empty() {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            allowed_extensions,
            allow_compound: approved.allow_compound,
            max_filename_bytes: approved.max_filename_bytes,
            max_ttl_seconds: approved.max_ttl_seconds,
        })
    }

    fn tighten(&mut self, live: Policy<'_>) -> Result<(), Denial> {
        live.validate()?;
        // A one-byte stem plus the dot must still fit after intersection.
        let max_filename_bytes = self.max_filename_bytes.min(live.max_filename_bytes);
        let room = max_filename_bytes
            .checked_sub("a.".len())
            .ok_or(Denial::InvalidPolicy)?;
        let shared = |ext: &&str| ext.len() <= room && live.allowed_extensions.contains(ext);
        if !self.allowed_extensions.iter().any(shared) {
            return Err(Denial::InvalidPolicy);
        }
        self.allowed_extensions.retain(shared);
        self.allow_compound &= live.allow_compound;
        self.max_filename_bytes = max_filename_bytes;
        self.max_ttl_seconds = self.max_ttl_seconds.min(live.max_ttl_seconds);
        Ok(())
    }

    fn screen(&self, name: &str) -> Result<(), Denial> {
        // This bounds the input before scanning, checks the first device
        // stem, and examines *every* suffix, even under a benign final one.
        extensions::inspect(
            name,
            extensions::Policy {
                max_filename_bytes: self.max_filename_bytes,
            },
        )
        .map_err(Denial::Screening)?;
        let (stem, ext) = name.rsplit_once('.').ok_or(Denial::DisallowedExtension)?;
        if (!self.allow_compound && stem.contains('.'))
            || !self
                .allowed_extensions
                .iter()
                .any(|allowed| ext.eq_ignore_ascii_case(allowed))
        {
            return Err(Denial::DisallowedExtension);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    /// Terminal evidence remains authoritative during a policy lookup failure.
    pub policy: Option<Policy<'a>>,
}

pub enum Filename<'a> {
    /// Exact UTF-8 basename after unambiguous parameter assembly.
    Decoded(&'a str),
    /// All unfolded fields of one part, in order, before first-match lookup.
    Unfolded(&'a [(&'a str, &'a str)]),
}

pub struct Request<'a> {
    pub binding: Binding,
    /// Digest of the host-issued key for this part, never supplied by the sender.
    pub scan_digest: [u8; 32],
    pub expires_at: i64,
    pub filename: Filename<'a>,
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
    Screening(extensions::Error),
    DisallowedExtension,
}

impl std::fmt::Display for Denial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MIME attachment filename rejected ({self:?})")
    }
}

impl std::error::Error for Denial {}

fn require_direct_user(access: &Access<'_>) -> Result<(), Denial> {
    // Match the two session generations independently of the message version.
    if !access.direct || access.user.0 <= 0 || access.user.1 == 0 || access.user != access.admin {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn authorize(access: Access<'_>, tenant: i64) -> Result<(), Denial> {
    require_direct_user(&access)?;
    // Reuse the CID guard's parity-tested security column of PERM_CLASSES.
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

/// Construct in the trusted host with sealed setjoin-authz principals and
/// sha2 0.10 (digest's mac feature enabled by the host's hmac dependency).
#[macro_export]
macro_rules! mime_filename_ext_double_guard {
    ($binding:expr, $policy:expr $(,)?) => {
        $crate::mime_filename_ext_double_guard::Guard::with_host(
            $binding,
            $policy,
            |user: &::setjoin_authz::principals::UserPrincipal,
             admin: &::setjoin_authz::principals::AdminPrincipal,
             tenant_id| {
                $crate::mime_filename_ext_double_guard::Access {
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
                        .global_any($crate::mime_filename_ext_double_guard::SECURITY_PERMISSIONS),
                    classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                    permissions: admin.permissions(),
                }
            },
            |bytes| ::sha2::digest::CtOutput::<::sha2::Sha256>::new(bytes.into()),
        )
    };
}

type Project<U, A> = for<'a> fn(&'a U, &'a A, i64) -> Access<'a>;

pub struct Guard<'a, U, A, D> {
    binding: Binding,
    terminal: Option<Terminal>,
    held_floor: Floor<'a>,
    last_now: i64,
    receipts: Vec<(D, i64)>,
    project: Project<U, A>,
    digest: fn([u8; 32]) -> D,
}

impl<'a, U, A, D: Eq> Guard<'a, U, A, D> {
    /// Host macro hook. Never accept adapters from a request.
    #[doc(hidden)]
    pub fn with_host(
        binding: Binding,
        approved: Policy<'a>,
        project: Project<U, A>,
        digest: fn([u8; 32]) -> D,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.message_id <= 0 || binding.generation == 0 {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: Floor::new(approved)?,
            last_now: 0,
            receipts: Vec::new(),
            project,
            digest,
        })
    }

    /// Record matching terminal evidence without requiring an actor or clock.
    pub fn observe(&mut self, live: &Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if let State::Stopped(reason) = live.state {
            self.terminal = self.terminal.max(Some(reason));
        }
        self.terminal
            .map_or(Ok(()), |reason| Err(Denial::Stopped(reason)))
    }

    pub fn inspect(
        &mut self,
        user: &U,
        admin: &A,
        live: &Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        let tenant = self.binding.tenant_id;
        authorize((self.project)(user, admin, tenant), tenant)?;
        if !(0..MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        // Commit valid tightening even on quarantine, replay or unsafe input.
        self.held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        self.last_now = now;
        self.receipts.retain(|(_, expiry)| *expiry > now);
        if matches!(live.state, State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        let key = (self.digest)(request.scan_digest);
        if key == (self.digest)([0; 32])
            || request.expires_at > MAX_UNIX_SECONDS
            || !request
                .expires_at
                .checked_sub(now)
                .is_some_and(|ttl| (1..=self.held_floor.max_ttl_seconds).contains(&ttl))
        {
            return Err(Denial::InvalidScan);
        }
        if self.receipts.iter().any(|(seen, _)| seen == &key) {
            return Err(Denial::Replay);
        }
        if self.receipts.len() >= MAX_RECEIPTS {
            return Err(Denial::Capacity);
        }
        match request.filename {
            Filename::Decoded(name) => self.held_floor.screen(name)?,
            Filename::Unfolded(fields) => self.held_floor.screen(&assemble(fields)?)?,
        }
        self.receipts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.receipts.push((key, request.expires_at));
        Ok(())
    }
}

// Preserve every alias until the shared extractor has proved exact agreement
// after RFC 2231 assembly. Never select the first filename or decode twice.
fn assemble(fields: &[(&str, &str)]) -> Result<String, Denial> {
    let invalid = Denial::Screening(extensions::Error::InvalidHeader);
    headers::inspect_unfolded(fields, headers::Policy::MAX).map_err(|_| invalid)?;
    let mut disposition = None;
    let mut content_type = None;
    for &(key, value) in fields {
        let wire = value.as_bytes();
        if key.eq_ignore_ascii_case("Content-Disposition") {
            if disposition.replace(wire).is_some() || wire.len() > filename::MAX_HEADER_BYTES {
                return Err(invalid);
            }
            params::inspect_content_disposition(wire, params::Policy::MAX).map_err(|_| invalid)?;
        } else if key.eq_ignore_ascii_case("Content-Type") {
            if content_type.replace(wire).is_some() || wire.len() > filename::MAX_HEADER_BYTES {
                return Err(invalid);
            }
            params::inspect_content_type(wire, params::Policy::MAX).map_err(|_| invalid)?;
        }
    }
    filename::attachment_filename(disposition, content_type)
        .map_err(|error| Denial::Screening(extensions::Error::Filename(error)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::{prelude::*, test_runner::RngSeed};
    use std::collections::BTreeSet;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        message_id: 19,
        generation: 9,
    };
    const POLICY: Policy<'static> = Policy {
        allowed_extensions: &["pdf", "txt", "gz"],
        allow_compound: true,
        max_filename_bytes: filename::MAX_FILENAME_BYTES,
        max_ttl_seconds: 60,
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        state: State::Active,
        policy: Some(POLICY),
    };
    const TIGHT: Policy<'static> = Policy {
        allowed_extensions: &["pdf"],
        allow_compound: false,
        max_filename_bytes: 9,
        max_ttl_seconds: 8,
    };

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

    fn guard() -> Guard<'static, bool, Admin, [u8; 32]> {
        Guard::with_host(BINDING, POLICY, project, std::convert::identity).unwrap()
    }

    fn request(key: u8) -> Request<'static> {
        Request {
            binding: BINDING,
            scan_digest: [key; 32],
            expires_at: 10,
            filename: Filename::Decoded("a.pdf"),
        }
    }

    #[test]
    fn allows_visible_names_and_benign_compounds_with_an_allowed_final_suffix() {
        let floor = Floor::new(POLICY).unwrap();
        for name in [
            "résumé 1.PdF",
            "تقرير.txt",
            "归档.tar.GZ",
            "COM10.pdf",
            "auxiliary.v2.txt",
        ] {
            assert_eq!(floor.screen(name), Ok(()));
        }
        for name in ["a", "a.pdfx", "a.pdf.png", "a. pdf"] {
            assert_eq!(floor.screen(name), Err(Denial::DisallowedExtension));
        }
        let exact = format!("{}ab.pdf", "文".repeat(83));
        assert_eq!(exact.len(), POLICY.max_filename_bytes);
        assert_eq!(floor.screen(&exact), Ok(()));
        assert!(floor.screen(&format!("x{exact}")).is_err());
        assert!(floor.screen(&format!("{}.txt", "x".repeat(125))).is_err());
    }

    #[test]
    fn active_components_are_banned_even_if_explicitly_listed() {
        let floor = Floor::new(Policy {
            allowed_extensions: &["pdf", "txt", "exe", "scr", "cmd", "js", "lnk"],
            ..POLICY
        })
        .unwrap();
        for ext in ["ExE", "sCr", "cmd", "JS", "lnk"] {
            for name in [
                format!("a.{ext}"),
                format!("a.pdf.{ext}"),
                format!("a.txt.{ext}"),
                format!("a.{ext}.pdf"),
                format!("a. {ext} .v2.txt"),
            ] {
                assert!(matches!(floor.screen(&name), Err(Denial::Screening(_))));
            }
        }
    }

    #[test]
    fn rejects_streams_paths_trimming_and_device_stems() {
        let floor = Floor::new(POLICY).unwrap();
        for name in [
            "",
            ".pdf",
            "a..pdf",
            "/a.pdf",
            "a/b.pdf",
            "a\\b.pdf",
            "a:stream.pdf",
            "a.pdf:stream",
            "a.pdf ",
            "a.pdf.",
            "a.pdf. ",
            "a%2fb.pdf",
            "a\u{ff0f}b.pdf",
        ] {
            assert!(matches!(floor.screen(name), Err(Denial::Screening(_))));
        }
        let reserved = Err(Denial::Screening(extensions::Error::Filename(
            filename::FilenameError::ReservedDevice,
        )));
        for suffix in ["", ".pdf", " .v2.txt"] {
            for device in ["cOn", "pRn", "Aux", "NuL", "COM¹", "lpt²"] {
                assert_eq!(floor.screen(&format!("{device}{suffix}")), reserved);
            }
            for prefix in ["cOm", "LpT"] {
                for digit in 1..=9 {
                    assert_eq!(floor.screen(&format!("{prefix}{digit}{suffix}")), reserved);
                }
            }
        }
    }

    #[test]
    fn rejects_controls_bidi_overrides_fillers_whitespace_and_variation_selectors() {
        let floor = Floor::new(POLICY).unwrap();
        for ch in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{200b}'..='\u{200f}')
            .chain('\u{2028}'..='\u{202e}')
            .chain('\u{2066}'..='\u{2069}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{2003}', '\u{3000}',
                '\u{3164}', '\u{ffa0}',
            ])
        {
            assert!(matches!(
                floor.screen(&format!("a{ch}fdp.txt")),
                Err(Denial::Screening(_))
            ));
        }
    }

    #[test]
    fn unfolded_aliases_are_unambiguous_and_diagnostics_are_redacted() {
        let admin = admin();
        let mut guard = guard();
        let mut inspect = |fields| {
            guard.inspect(
                &true,
                &admin,
                &LIVE,
                Request {
                    filename: Filename::Unfolded(fields),
                    ..request(1)
                },
                0,
            )
        };
        let disposition = "Content-Disposition";
        let safe = (disposition, "attachment; filename=name_marker.pdf");
        let alias = (
            "Content-Type",
            "application/pdf; name*=utf-8''name_marker%2Epdf",
        );
        let sender = ("From", "sender_marker@example.test");
        let cases = [
            [sender, safe, safe],
            [
                sender,
                alias,
                (disposition, "attachment; filename=other.txt"),
            ],
            [sender, safe, ("X-Field", "x\r\n\r\nbody_marker")],
            [
                sender,
                (
                    disposition,
                    "attachment; filename*0*=utf-8''name_marker.pdf%2Ee; filename*1*=Xe",
                ),
                ("X", "ok"),
            ],
            [
                sender,
                (
                    disposition,
                    "attachment; filename*0*=utf-8''a%E2%80; filename*1*=%AEfdp.txt",
                ),
                ("X", "ok"),
            ],
            [
                sender,
                (disposition, "attachment; filename*=utf-8''%43ON.pdf"),
                ("X", "ok"),
            ],
        ];
        let valid = [sender, safe, alias];
        for fields in &cases {
            let denial = inspect(fields).unwrap_err();
            assert!(!format!("{denial} {denial:?}").contains("marker"));
            assert!(std::error::Error::source(&denial).is_none());
        }
        assert_eq!(inspect(&valid), Ok(()));
    }

    #[test]
    fn only_direct_same_session_single_role_tenant_security_grants_pass() {
        let mut admin = admin();
        admin.permissions = SECURITY_PERMISSIONS
            .iter()
            .copied()
            .map(String::from)
            .collect();
        let access = || project(&true, &admin, 7);
        assert_ne!(access().user.1, BINDING.generation);
        assert_eq!(authorize(access(), 7), Ok(()));
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        for invalid in [
            Access {
                direct: false,
                ..access()
            },
            Access {
                user: (2, 3),
                ..access()
            },
            Access {
                admin: (1, 4),
                ..access()
            },
            Access {
                user: (1, 0),
                admin: (1, 0),
                ..access()
            },
            Access {
                admin_scope: None,
                ..access()
            },
            Access {
                admin_scope: Some(8),
                ..access()
            },
            Access {
                roles: 2,
                ..access()
            },
            Access {
                unconfined: false,
                ..access()
            },
            Access {
                global_any: true,
                ..access()
            },
            Access {
                classes: None,
                ..access()
            },
            Access {
                classes: Some(&mixed),
                ..access()
            },
        ] {
            assert_eq!(authorize(invalid, 7), Err(Denial::Forbidden));
        }
        for permissions in [
            vec!["users.impersonate", "mail.security"],
            vec!["audit.read", "mail.security"],
            vec!["security.write"],
        ] {
            admin.permissions = permissions.into_iter().map(String::from).collect();
            assert_eq!(
                authorize(project(&true, &admin, 7), 7),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn binding_precedes_latches_and_only_matching_stops_survive() {
        let mut guard = guard();
        let admin = admin();
        let foreign = Binding {
            message_id: 20,
            ..BINDING
        };
        let stopped = Live {
            state: State::Stopped(Terminal::LegalHold),
            policy: None,
            ..LIVE
        };
        let quarantined = Live {
            state: State::Quarantined,
            ..LIVE
        };
        for live in [stopped, quarantined] {
            let other = Request {
                binding: foreign,
                ..request(1)
            };
            assert_eq!(
                guard.inspect(&true, &admin, &live, other, 0),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(
                guard.observe(&Live {
                    binding: foreign,
                    ..live
                }),
                Err(Denial::InvalidBinding)
            );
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
            assert_eq!(guard.observe(&quarantined), Err(Denial::Stopped(reason)));
        }
        let weaker = Live {
            state: State::Stopped(Terminal::Disabled),
            ..LIVE
        };
        assert_eq!(
            guard.observe(&weaker),
            Err(Denial::Stopped(Terminal::LegalHold))
        );
        let other = Request {
            binding: foreign,
            ..request(1)
        };
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, other, 0),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(
            guard.observe(&Live {
                binding: foreign,
                ..LIVE
            }),
            Err(Denial::InvalidBinding)
        );
    }

    #[test]
    fn authorization_precedes_quarantine_limits_clock_replay_and_name() {
        let mut guard = guard();
        let admin = admin();
        assert_eq!(guard.inspect(&true, &admin, &LIVE, request(1), 0), Ok(()));
        let quarantine = Live {
            policy: Some(TIGHT),
            state: State::Quarantined,
            ..LIVE
        };
        for live in [
            quarantine,
            Live {
                policy: None,
                ..LIVE
            },
            LIVE,
        ] {
            for now in [-1, 2, 20, i64::MAX] {
                let bad = Request {
                    filename: Filename::Decoded("a.exe"),
                    ..request(1)
                };
                assert_eq!(
                    guard.inspect(&false, &admin, &live, bad, now),
                    Err(Denial::Forbidden)
                );
            }
        }
        assert_eq!((guard.last_now, guard.receipts.len()), (0, 1));
        assert_eq!(
            guard.held_floor.allowed_extensions,
            POLICY.allowed_extensions
        );
        assert_eq!(
            guard.inspect(&true, &admin, &quarantine, request(2), 2),
            Err(Denial::Quarantined)
        );
        assert_eq!(
            guard.held_floor.allowed_extensions,
            TIGHT.allowed_extensions
        );
        assert_eq!(guard.inspect(&true, &admin, &LIVE, request(2), 2), Ok(()));
    }

    #[test]
    fn stale_looser_updates_never_restore_any_limit_even_after_denial() {
        let mut guard = guard();
        let admin = admin();
        let live = Live {
            policy: Some(TIGHT),
            ..LIVE
        };
        let bad = Request {
            filename: Filename::Decoded("a.pdf.exe"),
            ..request(1)
        };
        assert!(guard.inspect(&true, &admin, &live, bad, 2).is_err());
        for name in ["a.txt", "a.v2.pdf", "123456.pdf"] {
            let req = Request {
                filename: Filename::Decoded(name),
                ..request(1)
            };
            assert!(guard.inspect(&true, &admin, &LIVE, req, 2).is_err());
        }
        let long = Request {
            expires_at: 11,
            ..request(1)
        };
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, long, 2),
            Err(Denial::InvalidScan)
        );
        let exact = Request {
            filename: Filename::Decoded("12345.PDF"),
            ..request(1)
        };
        assert_eq!(guard.inspect(&true, &admin, &LIVE, exact, 2), Ok(()));
    }

    #[test]
    fn a_blocked_or_impossible_suffix_cannot_keep_an_intersection_alive() {
        let approved = Policy {
            allowed_extensions: &["pdf", "exe"],
            ..POLICY
        };
        let mut guard =
            Guard::with_host(BINDING, approved, project, std::convert::identity).unwrap();
        let admin = admin();
        // "a.c" fits in three bytes, but the only shared safe suffix is pdf.
        let tiny = Policy {
            allowed_extensions: &["pdf", "c"],
            max_filename_bytes: 3,
            ..TIGHT
        };
        let blocked = Policy {
            allowed_extensions: &["exe", "txt"],
            ..TIGHT
        };
        for policy in [tiny, blocked] {
            assert!(Floor::new(policy).is_ok());
            let live = Live {
                policy: Some(policy),
                ..LIVE
            };
            assert_eq!(
                guard.inspect(&true, &admin, &live, request(1), 9),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(guard.inspect(&true, &admin, &LIVE, request(1), 0), Ok(()));
        for policy in [
            Policy {
                allowed_extensions: &["exe"],
                ..POLICY
            },
            Policy {
                max_filename_bytes: 3,
                ..POLICY
            },
        ] {
            assert!(matches!(Floor::new(policy), Err(Denial::InvalidPolicy)));
        }
    }

    #[test]
    fn disjoint_or_invalid_policy_and_bad_time_do_not_change_any_state() {
        let mut guard = guard();
        let admin = admin();
        let held = Policy {
            allowed_extensions: &["pdf", "png"],
            ..POLICY
        };
        let live = Live {
            policy: Some(held),
            ..LIVE
        };
        assert_eq!(guard.inspect(&true, &admin, &live, request(1), 2), Ok(()));
        let disjoint = Policy {
            allowed_extensions: &["txt"],
            ..TIGHT
        };
        assert!(disjoint.validate().is_ok());
        for policy in [
            None,
            Some(disjoint),
            Some(Policy {
                allowed_extensions: &[],
                ..TIGHT
            }),
            Some(Policy {
                allowed_extensions: &["pdf", "pdf"],
                ..TIGHT
            }),
            Some(Policy {
                allowed_extensions: &["pdf", ".txt"],
                ..TIGHT
            }),
            Some(Policy {
                allowed_extensions: &["pdf", "a\u{c}"],
                ..TIGHT
            }),
            Some(Policy {
                max_filename_bytes: usize::MAX,
                ..TIGHT
            }),
            Some(Policy {
                max_filename_bytes: 0,
                ..TIGHT
            }),
            Some(Policy {
                max_ttl_seconds: 0,
                ..TIGHT
            }),
            Some(Policy {
                max_ttl_seconds: i64::MAX,
                ..TIGHT
            }),
        ] {
            let invalid = Live { policy, ..LIVE };
            assert_eq!(
                guard.inspect(&true, &admin, &invalid, request(2), 20),
                Err(Denial::InvalidPolicy)
            );
        }
        let tight = Live {
            policy: Some(TIGHT),
            ..LIVE
        };
        for now in [i64::MIN, -1, 1, MAX_UNIX_SECONDS, i64::MAX] {
            assert_eq!(
                guard.inspect(&true, &admin, &tight, request(2), now),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(guard.held_floor.allowed_extensions, ["pdf"]);
        assert!(guard.held_floor.allow_compound);
        assert_eq!(
            guard.held_floor.max_filename_bytes,
            POLICY.max_filename_bytes
        );
        assert_eq!(guard.held_floor.max_ttl_seconds, POLICY.max_ttl_seconds);
        assert_eq!(guard.last_now, 2);
        assert_eq!(guard.receipts, [([1; 32], 10)]);
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, request(1), 2),
            Err(Denial::Replay)
        );
        assert_eq!(guard.inspect(&true, &admin, &LIVE, request(2), 2), Ok(()));
    }

    #[test]
    fn replay_is_bounded_per_key_and_reclaims_exclusive_expiries() {
        let mut guard = guard();
        let admin = admin();
        for bad in [
            request(0),
            Request {
                expires_at: 0,
                ..request(1)
            },
            Request {
                expires_at: i64::MIN,
                ..request(1)
            },
            Request {
                expires_at: i64::MAX,
                ..request(1)
            },
        ] {
            assert_eq!(
                guard.inspect(&true, &admin, &LIVE, bad, 0),
                Err(Denial::InvalidScan)
            );
        }
        let later = || Request {
            expires_at: 11,
            ..request(2)
        };
        assert_eq!(guard.inspect(&true, &admin, &LIVE, request(1), 0), Ok(()));
        assert_eq!(guard.inspect(&true, &admin, &LIVE, later(), 0), Ok(()));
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
        assert_eq!(guard.inspect(&true, &admin, &LIVE, fresh(), 11), Ok(()));
        assert_eq!(guard.receipts.len(), 1);
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0102_000B),
            ..ProptestConfig::default()
        })]

        #[test]
        fn no_decoy_hides_an_active_component(prefix in ".{0,120}", ext in "[eE][xX][eE]|[sS][cC][rR]") {
            let floor = Floor::new(POLICY).unwrap();
            let name = format!("{prefix}.{ext}.pdf");
            prop_assert!(floor.screen(&name).is_err());
        }
    }
}
