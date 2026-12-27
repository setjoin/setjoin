//! Supervisory admission for one non-reusable workspace run. Serialize trusted
//! observations and file operations through one guard. Retire it on state loss.
//! No filesystem I/O or Agent protocol endpoint lives here.
//!
//! The server pins a directory handle at issuance. Supply fresh no-follow
//! evidence from that handle, then use only the inspected file handle under
//! the same lock. Reopening a checked pathname would race a link substitution.
//! Never accept identity, evidence, sizes or attempt keys from tool arguments.
//! Keep denial codes internal and return a uniform refusal to the agent.
#![forbid(unsafe_code)]

pub use crate::agent_egress_header_strip_guard::{Evidence, Stop};
pub use crate::agent_prompt_inj_fence_guard::Binding;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

pub const MAX_PREFIXES: usize = 32;
pub const MAX_DEPTH: usize = 64;
pub const MAX_PATH_BYTES: usize = 4096;
pub const MAX_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_ATTEMPTS: usize = 256;
pub const ATTEMPT_SECONDS: i64 = 300;

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// Exact, slash-delimited component prefixes relative to the pinned root.
    pub allowed_prefixes: &'a [&'a str],
    /// Includes the file itself.
    pub max_depth: usize,
    /// Maximum whole file size, both before and after a replacement.
    pub max_bytes: u64,
    pub read_only: bool,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub evidence: Evidence,
    /// Includes current tool permission, grant and workspace eligibility.
    pub eligible: bool,
    pub policy: Policy<'a>,
}

#[derive(Clone, Copy)]
pub enum Operation {
    Read,
    Replace { bytes: u64 },
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Original spelling, before any decoding, path joining or normalization.
    pub path: &'a str,
    pub operation: Operation,
    /// Server-issued single-use nonce digest and immutable issuance time.
    pub attempt_sha256: [u8; 32],
    pub issued_at: i64,
}

/// Complete, ordered walk from the run's root. Report actual entry spellings.
/// Only plain directories and single-link regular files qualify. Report
/// junctions, reparse points, mount crossings and ambiguous entries as Other.
#[derive(Clone, Copy)]
pub enum Entry<'a> {
    Directory(&'a str),
    File { name: &'a str, bytes: u64 },
    Symlink,
    Other,
}

pub struct Walk<'a> {
    /// Digest of the trusted root handle identity, never a lexical path hash.
    pub root_sha256: [u8; 32],
    pub entries: &'a [Entry<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    Terminal(Stop),
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    InvalidRoot,
    InvalidPath,
    OutsidePrefix,
    UnsafeWalk,
    ReadOnly,
    TooLarge,
    Replay,
    Capacity,
}

// Portable literal names only. This excludes drive and stream colons, UNC,
// backslashes, escapes, short-name tildes, controls and Unicode invisibles.
fn depth(path: &str) -> Result<usize, Denial> {
    if path.len() > MAX_PATH_BYTES || path.contains("..") {
        return Err(Denial::InvalidPath);
    }
    let mut count = 0usize;
    for part in path.split('/') {
        if count >= MAX_DEPTH
            || !(1..=255).contains(&part.len())
            || part.starts_with(['.', ' '])
            || part.ends_with(['.', ' '])
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" -_.()".contains(&b))
            || device(part)
        {
            return Err(Denial::InvalidPath);
        }
        count = count.checked_add(1).ok_or(Denial::InvalidPath)?;
    }
    Ok(count)
}

fn device(part: &str) -> bool {
    let stem = part
        .split_once('.')
        .map_or(part, |(base, _)| base)
        .trim_end();
    ["CON", "PRN", "AUX", "NUL"]
        .iter()
        .any(|s| stem.eq_ignore_ascii_case(s))
        || matches!(stem.as_bytes(), [a, b, c, b'0'..=b'9']
            if [*a, *b, *c].eq_ignore_ascii_case(b"COM")
            || [*a, *b, *c].eq_ignore_ascii_case(b"LPT"))
}

fn under(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

impl Policy<'_> {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=MAX_PREFIXES).contains(&self.allowed_prefixes.len())
            || !(1..=ceiling.max_depth).contains(&self.max_depth)
            || !(1..=ceiling.max_bytes).contains(&self.max_bytes)
            || (ceiling.read_only && !self.read_only)
        {
            return Err(Denial::InvalidPolicy);
        }
        for (i, &prefix) in self.allowed_prefixes.iter().enumerate() {
            if depth(prefix).map_err(|_| Denial::InvalidPolicy)? > self.max_depth
                || !ceiling.allowed_prefixes.iter().any(|p| under(prefix, p))
                || self
                    .allowed_prefixes
                    .iter()
                    .take(i)
                    .any(|p| under(prefix, p) || under(p, prefix))
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(())
    }
}

struct Floor {
    prefixes: Vec<String>,
    max_depth: usize,
    max_bytes: u64,
    read_only: bool,
}

impl Floor {
    // Both lists are disjoint internally. Each overlapping pair contributes
    // exactly its narrower subtree. Build the entire candidate before commit.
    fn intersect(held: Option<&Self>, live: Policy<'_>) -> Result<Self, Denial> {
        let mut next = Self {
            prefixes: Vec::new(),
            max_depth: held.map_or(live.max_depth, |h| h.max_depth.min(live.max_depth)),
            max_bytes: held.map_or(live.max_bytes, |h| h.max_bytes.min(live.max_bytes)),
            read_only: live.read_only || held.is_some_and(|h| h.read_only),
        };
        for &prefix in live.allowed_prefixes {
            if let Some(held) = held {
                for prior in &held.prefixes {
                    if under(prefix, prior) {
                        next.add(prefix)?;
                    } else if under(prior, prefix) {
                        next.add(prior)?;
                    }
                }
            } else {
                next.add(prefix)?;
            }
        }
        if next.prefixes.is_empty() {
            return Err(Denial::InvalidPolicy);
        }
        Ok(next)
    }

    fn add(&mut self, prefix: &str) -> Result<(), Denial> {
        if prefix.split('/').count() > self.max_depth {
            return Ok(());
        }
        if self.prefixes.len() >= MAX_PREFIXES {
            return Err(Denial::InvalidPolicy);
        }
        let mut owned = String::new();
        owned
            .try_reserve_exact(prefix.len())
            .map_err(|_| Denial::Capacity)?;
        owned.push_str(prefix);
        self.prefixes.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.prefixes.push(owned);
        Ok(())
    }

    fn check(&self, request: Request<'_>) -> Result<usize, Denial> {
        let count = depth(request.path)?;
        if count > self.max_depth {
            return Err(Denial::InvalidPath);
        }
        if !self.prefixes.iter().any(|p| under(request.path, p)) {
            return Err(Denial::OutsidePrefix);
        }
        if let Operation::Replace { bytes } = request.operation {
            if self.read_only {
                return Err(Denial::ReadOnly);
            }
            if bytes > self.max_bytes {
                return Err(Denial::TooLarge);
            }
        }
        Ok(count)
    }
}

type Key = CtOutput<Sha256>;

impl Walk<'_> {
    fn verify(&self, root: &Key, path: &str, count: usize, max_bytes: u64) -> Result<(), Denial> {
        if &Key::new(self.root_sha256.into()) != root || self.entries.len() != count {
            return Err(Denial::UnsafeWalk);
        }
        let mut names = path.split('/').peekable();
        for entry in self.entries {
            let part = names.next().ok_or(Denial::UnsafeWalk)?;
            match *entry {
                Entry::Directory(name) if names.peek().is_some() && name == part => {}
                Entry::File { name, bytes } if names.peek().is_none() && name == part => {
                    if bytes > max_bytes {
                        return Err(Denial::TooLarge);
                    }
                }
                _ => return Err(Denial::UnsafeWalk),
            }
        }
        Ok(())
    }
}

// Security column of admin-identity's private PERM_CLASSES, including shared reads.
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

#[derive(Clone, Copy)]
struct Caller<'a> {
    user: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Caller<'_> {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.user != (binding.user_id, binding.generation)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, binding: Binding, eligible: bool) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        // A second assignment could splice OU reach onto a scoped policy grant.
        if !eligible
            || self.admin != self.user
            || self.admin_scope != Some(binding.tenant_id)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains("access.policy_write")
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

struct Spent {
    key: Key,
    expires_at: i64,
}

pub struct AgentFilePathJailGuard<'a> {
    binding: Binding,
    root: Key,
    ceiling: Policy<'a>,
    held_floor: Floor,
    terminal: Option<Stop>,
    last_now: i64,
    spent: Vec<Spent>,
}

impl<'a> AgentFilePathJailGuard<'a> {
    pub fn new(
        binding: Binding,
        root_sha256: [u8; 32],
        ceiling: Policy<'a>,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.run_id == 0 || binding.generation == Generation(0) {
            return Err(Denial::WrongBinding);
        }
        let root = Key::new(root_sha256.into());
        if root == Key::new([0; 32].into()) {
            return Err(Denial::InvalidRoot);
        }
        ceiling.validate(Policy {
            max_depth: MAX_DEPTH,
            max_bytes: MAX_BYTES,
            read_only: false,
            ..ceiling
        })?;
        Ok(Self {
            binding,
            root,
            ceiling,
            held_floor: Floor::intersect(None, ceiling)?,
            terminal: None,
            last_now: 0,
            spent: Vec::new(),
        })
    }

    /// Trusted clockless notifications can upgrade a stop without a caller.
    /// Quarantine is reversible and only reported after authorization.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        let e = live.evidence;
        let stop = [
            (e.legal_hold, Stop::LegalHold),
            (e.immutable, Stop::Immutable),
            (e.locked, Stop::Locked),
            (e.compromised, Stop::Compromised),
            (e.revoked, Stop::Revoked),
            (e.disabled, Stop::Disabled),
        ]
        .into_iter()
        .find_map(|(active, reason)| active.then_some(reason));
        self.terminal = self.terminal.max(stop);
        self.terminal
            .map_or(Ok(()), |reason| Err(Denial::Terminal(reason)))
    }

    /// Inspect lazily under the workspace lock. Missing evidence fails closed.
    /// Each successful admission spends one attempt, even if subsequent I/O fails.
    pub fn admit<'w>(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        inspect: impl FnOnce() -> Option<Walk<'w>>,
    ) -> Result<(), Denial> {
        self.check(
            live,
            request,
            now,
            || Caller {
                user: (user.user(), user.generation()),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                global: admin.global_any(SECURITY_PERMISSIONS),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            },
            inspect,
        )
    }

    fn check<'c, 'w>(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        caller: impl FnOnce() -> Caller<'c>,
        inspect: impl FnOnce() -> Option<Walk<'w>>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.observe(live)?;
        caller().authorize(self.binding, live.eligible)?;
        if live.evidence.quarantined {
            return Err(Denial::Quarantined);
        }
        live.policy.validate(self.ceiling)?;
        let next = Floor::intersect(Some(&self.held_floor), live.policy)?;
        if !(0..=253_402_300_799).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        let expires_at = request
            .issued_at
            .checked_add(ATTEMPT_SECONDS)
            .ok_or(Denial::InvalidTime)?;
        if request.issued_at < 0 || request.issued_at > now || now >= expires_at {
            return Err(Denial::InvalidTime);
        }

        // An authorized tightening survives even a refused path or replay.
        self.held_floor = next;
        self.last_now = now;
        self.spent.retain(|s| now < s.expires_at);
        let key = Key::new(request.attempt_sha256.into());
        if key == Key::new([0; 32].into()) || self.spent.iter().any(|s| s.key == key) {
            return Err(Denial::Replay);
        }
        if self.spent.len() >= MAX_ATTEMPTS {
            return Err(Denial::Capacity);
        }
        let count = self.held_floor.check(request)?;
        self.spent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        inspect().ok_or(Denial::UnsafeWalk)?.verify(
            &self.root,
            request.path,
            count,
            self.held_floor.max_bytes,
        )?;
        self.spent.push(Spent { key, expires_at });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Entry::*;

    const ROOT: [u8; 32] = [9; 32];
    const POLICY: Policy<'static> = Policy {
        allowed_prefixes: &["src", "docs"],
        max_depth: 5,
        max_bytes: 128,
        read_only: false,
    };
    const FILE: Entry<'static> = File {
        name: "lib.rs",
        bytes: 32,
    };
    const ENTRIES: &[Entry<'static>] = &[Directory("src"), FILE];

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            run_id: 17,
            user_id: ActorId::new(5).unwrap(),
            generation: Generation(3),
        }
    }

    fn guard() -> AgentFilePathJailGuard<'static> {
        AgentFilePathJailGuard::new(binding(), ROOT, POLICY).unwrap()
    }

    fn live() -> Live<'static> {
        Live {
            binding: binding(),
            evidence: Evidence::default(),
            eligible: true,
            policy: POLICY,
        }
    }

    fn request() -> Request<'static> {
        Request {
            binding: binding(),
            path: "src/lib.rs",
            operation: Operation::Read,
            attempt_sha256: [1; 32],
            issued_at: 0,
        }
    }

    struct Authority {
        classes: BTreeSet<String>,
        permissions: BTreeSet<String>,
    }

    impl Authority {
        fn new() -> Self {
            Self {
                classes: BTreeSet::from(["security".into()]),
                permissions: BTreeSet::from(["access.policy_write".into()]),
            }
        }

        fn caller(&self) -> Caller<'_> {
            let key = binding();
            Caller {
                user: (key.user_id, key.generation),
                domain: Some(key.tenant_id),
                direct: true,
                admin: (key.user_id, key.generation),
                admin_scope: Some(key.tenant_id),
                roles: 1,
                unconfined: true,
                global: false,
                classes: Some(&self.classes),
                permissions: &self.permissions,
            }
        }
    }

    fn run(
        g: &mut AgentFilePathJailGuard<'_>,
        state: Live<'_>,
        req: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let auth = Authority::new();
        g.check(
            state,
            req,
            now,
            || auth.caller(),
            || {
                Some(Walk {
                    root_sha256: ROOT,
                    entries: ENTRIES,
                })
            },
        )
    }

    #[test]
    fn invalid_issuance_and_foreign_bindings_never_observe_or_disclose_stops() {
        let key = binding();
        for bad in [
            Binding {
                tenant_id: 0,
                ..key
            },
            Binding { run_id: 0, ..key },
            Binding {
                generation: Generation(0),
                ..key
            },
        ] {
            assert!(matches!(
                AgentFilePathJailGuard::new(bad, ROOT, POLICY),
                Err(WrongBinding)
            ));
        }
        assert!(matches!(
            AgentFilePathJailGuard::new(key, [0; 32], POLICY),
            Err(InvalidRoot)
        ));
        let mut state = live();
        state.evidence.compromised = true;
        for other in [
            Binding {
                tenant_id: 8,
                ..key
            },
            Binding { run_id: 18, ..key },
            Binding {
                user_id: ActorId::new(6).unwrap(),
                ..key
            },
            Binding {
                generation: Generation(4),
                ..key
            },
        ] {
            let mut g = guard();
            let foreign = Request {
                binding: other,
                ..request()
            };
            let wrong = Live {
                binding: other,
                ..state
            };
            assert_eq!(run(&mut g, state, foreign, 0), Err(WrongBinding));
            assert_eq!(run(&mut g, wrong, request(), 0), Err(WrongBinding));
            assert_eq!(g.observe(live()), Ok(()));
            let mut quarantine = live();
            quarantine.evidence.quarantined = true;
            assert_eq!(run(&mut g, quarantine, foreign, 0), Err(WrongBinding));
            assert_eq!(g.observe(state), Err(Terminal(Stop::Compromised)));
            assert_eq!(run(&mut g, live(), foreign, 0), Err(WrongBinding));
            assert_eq!(g.observe(wrong), Err(WrongBinding));
        }
    }

    #[test]
    fn clockless_stops_upgrade_even_when_caller_and_policy_are_unavailable() {
        let mut g = guard();
        let mut state = live();
        state.eligible = false;
        state.policy.max_bytes = 0;
        state.evidence.disabled = true;
        assert_eq!(
            g.check(state, request(), -1, || unreachable!(), || unreachable!()),
            Err(Terminal(Stop::Disabled))
        );
        state.evidence.revoked = true;
        assert_eq!(g.observe(state), Err(Terminal(Stop::Revoked)));
        state.evidence.compromised = true;
        assert_eq!(g.observe(state), Err(Terminal(Stop::Compromised)));
        assert_eq!(g.observe(live()), Err(Terminal(Stop::Compromised)));
        state.evidence.locked = true;
        assert_eq!(g.observe(state), Err(Terminal(Stop::Locked)));
        state.evidence.immutable = true;
        assert_eq!(g.observe(state), Err(Terminal(Stop::Immutable)));
        state.evidence.legal_hold = true;
        assert_eq!(g.observe(state), Err(Terminal(Stop::LegalHold)));
        assert_eq!(
            run(&mut g, live(), request(), 0),
            Err(Terminal(Stop::LegalHold))
        );
    }

    #[test]
    fn security_catalog_matches_every_shared_and_exclusive_permission() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (rows, _) = source.split_once("];").unwrap();
        let expected: BTreeSet<_> = rows
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected, SECURITY_PERMISSIONS.iter().copied().collect());
        let auth = Authority::new();
        let all = expected.into_iter().map(String::from).collect();
        assert_eq!(
            Caller {
                permissions: &all,
                ..auth.caller()
            }
            .authorize(binding(), true),
            Ok(())
        );
    }

    #[test]
    fn direct_tenant_and_single_role_sod_precede_quarantine_policy_time_and_walk() {
        let auth = Authority::new();
        let c = auth.caller();
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let mut g = guard();
        let mut state = live();
        state.evidence.quarantined = true;
        state.policy.max_depth = 0;
        for caller in [
            Caller {
                user: (c.user.0, Generation(1)),
                ..c
            },
            Caller { domain: None, ..c },
            Caller {
                domain: Some(8),
                ..c
            },
            Caller { direct: false, ..c },
            Caller {
                admin: (c.user.0, Generation(1)),
                ..c
            },
            Caller {
                admin_scope: None,
                ..c
            },
            Caller {
                admin_scope: Some(8),
                ..c
            },
            Caller { roles: 0, ..c },
            Caller { roles: 2, ..c },
            Caller { global: true, ..c },
            Caller {
                unconfined: false,
                ..c
            },
            Caller { classes: None, ..c },
            Caller {
                classes: Some(&mixed),
                ..c
            },
        ] {
            assert_eq!(
                g.check(state, request(), -1, || caller, || unreachable!()),
                Err(Forbidden)
            );
        }
        for extra in ["users.impersonate", "audit.read", "unknown"] {
            let permissions = BTreeSet::from(["access.policy_write".into(), extra.into()]);
            assert_eq!(
                Caller {
                    permissions: &permissions,
                    ..c
                }
                .authorize(binding(), true),
                Err(Forbidden)
            );
        }
        assert_eq!(
            Caller {
                permissions: &BTreeSet::new(),
                ..c
            }
            .authorize(binding(), true),
            Err(Forbidden)
        );
        assert_eq!(g.observe(state), Ok(()));
        assert_eq!(run(&mut g, state, request(), -1), Err(Quarantined));
        state.eligible = false;
        state.evidence.quarantined = false;
        assert_eq!(run(&mut g, state, request(), -1), Err(Forbidden));
        assert_eq!(run(&mut g, live(), request(), 0), Ok(()));
    }

    #[test]
    fn paths_and_prefixes_reject_traversal_aliases_devices_and_invisibles() {
        let reject = |path: &str| {
            assert_eq!(depth(path), Err(InvalidPath));
            let policy = Policy {
                allowed_prefixes: &[path],
                ..POLICY
            };
            assert!(matches!(
                AgentFilePathJailGuard::new(binding(), ROOT, policy),
                Err(InvalidPolicy)
            ));
        };
        for path in [
            "",
            ".",
            "..",
            "./src",
            "src/../docs",
            "src/./x",
            "src/a..b",
            "/src",
            "src//x",
            "src/",
            "C:/src",
            "C:src",
            r"\\server\share",
            "//host/share",
            r"\\?\C:\src",
            r"src\..\etc",
            "src/a:stream",
            "src/%2e%2e",
            "src/foo.",
            "src/a /x",
            "src/ x",
            ".env",
            "src/.ENV.local",
            "src/.Git/config",
            ".ssh/id",
            "src/.hidden",
            "src/GIT~1",
            "src/CON",
            "src/aux.log",
            "src/cOm1.rs",
            "src/Lpt9.tar.gz",
            "src/nUL .txt",
            "PRN",
            "COM0",
            "LPT0",
            "CONIN$",
            "conout$.txt",
            "src/COM\u{b9}",
            "src/*",
            "src/?",
        ] {
            reject(path);
        }
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                '\u{a0}', '\u{34f}', '\u{115f}', '\u{1160}', '\u{200b}', '\u{202e}', '\u{2066}',
                '\u{3000}', '\u{3164}', '\u{ffa0}', '\u{feff}',
            ])
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
        {
            reject(&format!("src/a{c}b"));
        }
        reject(&"x".repeat(256));
        reject(&("a/".repeat(MAX_DEPTH) + "a"));
        let limit = format!(
            "a/{}/{}",
            vec!["a".repeat(255); 15].join("/"),
            "b".repeat(254)
        );
        assert_eq!(limit.len(), MAX_PATH_BYTES);
        assert_eq!(depth(&limit), Ok(17));
        reject(&format!("{limit}x"));
        assert_eq!(depth("src/Report (2).txt"), Ok(2));
        for path in ["src2/lib.rs", "src-old/lib.rs", "SRC/lib.rs"] {
            assert_eq!(
                run(&mut guard(), live(), Request { path, ..request() }, 0),
                Err(OutsidePrefix)
            );
        }
    }

    #[test]
    fn walk_must_prove_exact_root_every_directory_and_plain_leaf() {
        let mut g = guard();
        let auth = Authority::new();
        let mut check =
            |walk: Option<Walk<'_>>| g.check(live(), request(), 0, || auth.caller(), || walk);
        assert_eq!(check(None), Err(UnsafeWalk));
        for root_sha256 in [[0; 32], [8; 32]] {
            assert_eq!(
                check(Some(Walk {
                    root_sha256,
                    entries: ENTRIES
                })),
                Err(UnsafeWalk)
            );
        }
        for entries in [
            &[][..],
            &[FILE],
            &[Directory("src"), Directory("x"), FILE],
            &[Symlink, FILE],
            &[Directory("src"), Symlink],
            &[Other, FILE],
            &[Directory("src"), Other],
            &[Directory("SRC"), FILE],
            &[Directory("docs"), FILE],
            &[FILE, FILE],
            &[Directory("src"), Directory("lib.rs")],
            &[
                Directory("src"),
                File {
                    name: ".env",
                    bytes: 1,
                },
            ],
        ] {
            assert_eq!(
                check(Some(Walk {
                    root_sha256: ROOT,
                    entries
                })),
                Err(UnsafeWalk)
            );
        }
        assert_eq!(
            check(Some(Walk {
                root_sha256: ROOT,
                entries: ENTRIES
            })),
            Ok(())
        );
    }

    #[test]
    fn refused_operations_still_hold_every_tighter_limit_against_stale_policy() {
        let mut g = guard();
        let mut state = live();
        state.policy = Policy {
            allowed_prefixes: &["src"],
            max_depth: 2,
            max_bytes: 31,
            read_only: true,
        };
        let write = Request {
            operation: Operation::Replace { bytes: 1 },
            ..request()
        };
        assert_eq!(run(&mut g, state, write, 3), Err(ReadOnly));
        assert_eq!(run(&mut g, live(), write, 4), Err(ReadOnly));
        assert_eq!(run(&mut g, live(), request(), 4), Err(TooLarge));
        for (path, denial) in [
            ("docs/lib.rs", OutsidePrefix),
            ("src/a/lib.rs", InvalidPath),
        ] {
            assert_eq!(
                run(&mut g, live(), Request { path, ..request() }, 4),
                Err(denial)
            );
        }
        let auth = Authority::new();
        let entries = [
            Directory("src"),
            File {
                name: "lib.rs",
                bytes: 31,
            },
        ];
        assert_eq!(
            g.check(
                live(),
                request(),
                4,
                || auth.caller(),
                || Some(Walk {
                    root_sha256: ROOT,
                    entries: &entries
                })
            ),
            Ok(())
        );
    }

    #[test]
    fn disjoint_intersection_never_changes_floor_clock_or_spent_keys() {
        let mut g = guard();
        let mut state = live();
        state.policy.allowed_prefixes = &["src/lib.rs"];
        assert_eq!(run(&mut g, state, request(), 1), Ok(()));
        let later = Request {
            issued_at: 301,
            ..request()
        };
        for prefix in ["docs", "src/lib.rs-old"] {
            let policy = Policy {
                allowed_prefixes: &[prefix],
                max_bytes: 1,
                max_depth: 2,
                read_only: true,
            };
            assert_eq!(
                run(&mut g, Live { policy, ..state }, later, 301),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(run(&mut g, live(), request(), 2), Err(Replay));
        let mut next = Request {
            attempt_sha256: [2; 32],
            operation: Operation::Replace { bytes: 128 },
            ..request()
        };
        next.path = "src/other";
        assert_eq!(run(&mut g, live(), next, 2), Err(OutsidePrefix));
        next.path = "src/lib.rs";
        assert_eq!(run(&mut g, live(), next, 2), Ok(()));
        assert_eq!(g.held_floor.max_depth, POLICY.max_depth);
    }

    #[test]
    fn overlapping_subtrees_keep_the_narrower_prefix_on_each_side() {
        let mut g = guard();
        let mut first = live();
        first.policy.allowed_prefixes = &["src/lib.rs", "src/test", "docs"];
        assert_eq!(run(&mut g, first, request(), 0), Ok(()));

        let mut second = live();
        second.policy.allowed_prefixes = &["src", "docs/guide"];
        assert_eq!(run(&mut g, second, request(), 1), Err(Replay));
        let narrower = ["src/lib.rs", "src/test", "docs/guide"];
        assert_eq!(g.held_floor.prefixes, narrower);

        // The subtrees overlap, but no remaining prefix fits this depth.
        let mut shallow = live();
        shallow.policy.max_depth = 1;
        assert_eq!(run(&mut g, shallow, request(), 2), Err(InvalidPolicy));
        assert_eq!(g.last_now, 1);
        assert_eq!(run(&mut g, live(), request(), 1), Err(Replay));
        assert_eq!(g.held_floor.prefixes, narrower);
    }

    #[test]
    fn invalid_policies_and_clocks_cannot_poison_authority() {
        let mut g = guard();
        for policy in [
            Policy {
                max_depth: 0,
                ..POLICY
            },
            Policy {
                max_depth: 6,
                ..POLICY
            },
            Policy {
                max_bytes: 0,
                ..POLICY
            },
            Policy {
                max_bytes: 129,
                ..POLICY
            },
            Policy {
                allowed_prefixes: &[],
                ..POLICY
            },
            Policy {
                allowed_prefixes: &["src", "src"],
                ..POLICY
            },
            Policy {
                allowed_prefixes: &["src", "src/x"],
                ..POLICY
            },
            Policy {
                allowed_prefixes: &["src2"],
                ..POLICY
            },
            Policy {
                allowed_prefixes: &["src/../docs"],
                ..POLICY
            },
        ] {
            assert_eq!(
                run(&mut g, Live { policy, ..live() }, request(), 100),
                Err(InvalidPolicy)
            );
        }
        let mut tight = live();
        tight.policy.read_only = true;
        for (now, issued_at) in [
            (-1, 0),
            (i64::MAX, 0),
            (1, -1),
            (1, 2),
            (1, i64::MAX),
            (300, 0),
        ] {
            assert_eq!(
                run(
                    &mut g,
                    tight,
                    Request {
                        issued_at,
                        ..request()
                    },
                    now
                ),
                Err(InvalidTime)
            );
        }
        let replace = |bytes| Request {
            operation: Operation::Replace { bytes },
            ..request()
        };
        assert_eq!(run(&mut g, live(), replace(129), 0), Err(TooLarge));
        assert_eq!(run(&mut g, live(), replace(128), 1), Ok(()));
        assert_eq!(run(&mut g, tight, request(), 0), Err(InvalidTime));
        assert!(!g.held_floor.read_only);
    }

    #[test]
    fn replay_keys_are_independent_bounded_and_reclaimed_at_expiry() {
        let mut g = guard();
        assert_eq!(
            run(
                &mut g,
                live(),
                Request {
                    attempt_sha256: [0; 32],
                    ..request()
                },
                0
            ),
            Err(Replay)
        );
        for id in 1..=MAX_ATTEMPTS {
            let mut key = [0; 32];
            key[..8].copy_from_slice(&u64::try_from(id).unwrap().to_be_bytes());
            let req = Request {
                attempt_sha256: key,
                issued_at: 1,
                ..request()
            };
            assert_eq!(run(&mut g, live(), req, 1), Ok(()));
            assert_eq!(run(&mut g, live(), req, 1), Err(Replay));
        }
        assert_eq!(run(&mut g, live(), request(), 1), Err(Capacity));
        assert_eq!(
            run(
                &mut g,
                live(),
                Request {
                    issued_at: 301,
                    ..request()
                },
                301
            ),
            Ok(())
        );
        assert_eq!(g.spent.len(), 1);
        assert_eq!(run(&mut g, live(), request(), 301), Err(InvalidTime));
    }
}
