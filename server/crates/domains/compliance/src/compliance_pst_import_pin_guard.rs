//! One admission per server-issued PST/MBOX import job generation. Share the
//! guard across actors and serialize it with the import. Persist the policy
//! floor, clock, fences and consumption with the job across retries and restarts.
//!
//! The caller authenticates the job and inventory independently of the upload,
//! resolves the destination from the directory and imports only these verified
//! bytes. Enforce the admitted bounds again while decoding, stopping on any
//! discrepancy. This preflight neither parses archives nor writes mail.

#![forbid(unsafe_code)]

pub use crate::discovery_scope_cap::Location;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const WRITE: &str = "compliance.write";

// Exact security column of admin-identity's private PERM_CLASSES, including
// shared reads. The catalog parity test below detects drift.
const PERM_CLASSES: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    WRITE,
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

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub job_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Format {
    Pst,
    Mbox,
}

/// Approved together before the upload is presented for admission.
#[derive(Clone, Copy)]
pub struct Job {
    pub binding: Binding,
    pub target: Location,
    pub format: Format,
    pub package_sha256: Digest,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub max_compressed_bytes: u64,
    pub max_expanded_bytes: u64,
    pub max_items: usize,
    pub max_ratio: u64,
    pub allow_pst: bool,
    pub allow_mbox: bool,
}

impl Policy {
    // Follow the mailbox archive expansion, entry count and ratio ceilings.
    pub const MAX: Self = Self {
        max_compressed_bytes: 2 << 30,
        max_expanded_bytes: 2 << 30,
        max_items: 10_000,
        max_ratio: 100,
        allow_pst: true,
        allow_mbox: true,
    };

    fn validate(self) -> Result<Self, Denial> {
        if !(1..=Self::MAX.max_compressed_bytes).contains(&self.max_compressed_bytes)
            || !(1..=Self::MAX.max_expanded_bytes).contains(&self.max_expanded_bytes)
            || !(1..=Self::MAX.max_items).contains(&self.max_items)
            || !(1..=Self::MAX.max_ratio).contains(&self.max_ratio)
            || !(self.allow_pst || self.allow_mbox)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            max_compressed_bytes: self.max_compressed_bytes.min(live.max_compressed_bytes),
            max_expanded_bytes: self.max_expanded_bytes.min(live.max_expanded_bytes),
            max_items: self.max_items.min(live.max_items),
            max_ratio: self.max_ratio.min(live.max_ratio),
            allow_pst: self.allow_pst && live.allow_pst,
            allow_mbox: self.allow_mbox && live.allow_mbox,
        }
        .validate()
    }
}

/// One independently compressed stream of messages. Charge all expanded
/// bytes and items before filtering or deduplication. For uncompressed
/// content use its actual length for both byte counts.
#[derive(Clone, Copy)]
pub struct Entry {
    pub compressed_bytes: u64,
    pub expanded_bytes: u64,
    pub items: usize,
}

/// Trusted, complete inventory of disjoint streams for this exact package.
/// Exclude container padding from the compressed sizes used for ratio checks.
#[derive(Clone, Copy)]
pub struct Inventory<'a> {
    pub source_tenant_id: i64,
    pub package_sha256: Digest,
    pub format: Format,
    pub entries: &'a [Entry],
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Compromised,
    Revoked,
    Disabled,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub state: State,
    pub policy: Option<Policy>,
    pub resolved_target: Option<Location>,
    pub inventory: Option<Inventory<'a>>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub target: Location,
    pub package: &'a [u8],
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct Admission {
    pub package_bytes: u64,
    pub expanded_bytes: u64,
    pub items: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    Replay,
    TargetMismatch,
    PinMismatch,
    FormatDenied,
    InvalidInventory,
    ItemLimit,
    ByteLimit,
    RatioLimit,
}

#[derive(Clone, Copy)]
struct Writer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    direct: bool,
    domain: Option<i64>,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Writer<'_> {
    fn require_direct_user(
        &self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        // With multiple roles, an unrestricted assignment might be unrelated
        // to the tenant's OU-restricted compliance grant.
        if !self.direct
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > PERM_CLASSES.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !PERM_CLASSES.contains(&p.as_str()))
            || global_any(PERM_CLASSES)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn authorize(tenant: i64, user: &UserPrincipal, admin: &AdminPrincipal) -> Result<(), Denial> {
    Writer {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        direct: !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        domain: user.domain_id(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(tenant, |keys| admin.global_any(keys))
}

type Pin = CtOutput<Sha256>;

fn pin(digest: Digest) -> Pin {
    Pin::new(digest.0.into())
}

pub struct CompliancePstImportPinGuard {
    binding: Binding,
    target: Location,
    format: Format,
    package: Pin,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
    consumed: bool,
}

impl CompliancePstImportPinGuard {
    /// Initialize once for an unconsumed job. Changing the package, format
    /// or destination requires a new resource generation.
    pub fn new(job: Job, policy: Policy) -> Result<Self, Denial> {
        let binding = job.binding;
        if binding.tenant_id <= 0 || binding.job_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        if job.target.tenant_id != binding.tenant_id || job.target.mailbox_id <= 0 {
            return Err(Denial::TargetMismatch);
        }
        let package = pin(job.package_sha256);
        if package == pin(Digest([0; 32])) {
            return Err(Denial::PinMismatch);
        }
        Ok(Self {
            binding,
            target: job.target,
            format: job.format,
            package,
            held_floor: policy.validate()?,
            last_now: 0,
            terminal: None,
            consumed: false,
        })
    }

    /// Accept matching terminal evidence even without a clock or inventory.
    /// A later observation can only increase the priority of the denial.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.state == State::Compromised, Denial::Compromised),
            (live.state == State::Revoked, Denial::Revoked),
            (live.state == State::Disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Supply sealed principals from one session and trusted Unix seconds.
    /// The session generation is independent of the import job generation.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        self.check_with(live, request, now, |tenant| authorize(tenant, user, admin))
    }

    fn check_with(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Admission, Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;

        let floor = self
            .held_floor
            .intersect(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        // A valid tightening survives quarantine and failed preflights.
        self.held_floor = floor;
        self.last_now = now;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        if self.consumed {
            return Err(Denial::Replay);
        }
        if request.target != self.target || live.resolved_target != Some(self.target) {
            return Err(Denial::TargetMismatch);
        }
        let inventory = live.inventory.ok_or(Denial::InvalidInventory)?;
        if inventory.source_tenant_id != self.binding.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        let allowed = match self.format {
            Format::Pst => floor.allow_pst,
            Format::Mbox => floor.allow_mbox,
        };
        if inventory.format != self.format || !allowed {
            return Err(Denial::FormatDenied);
        }
        let package_bytes = u64::try_from(request.package.len()).map_err(|_| Denial::ByteLimit)?;
        let admission = inventory.measure(package_bytes, floor)?;
        // Check both pins without disclosing which comparison failed.
        let actual = Pin::new(Sha256::digest(request.package));
        if (pin(inventory.package_sha256) != self.package) | (actual != self.package) {
            return Err(Denial::PinMismatch);
        }
        self.consumed = true;
        Ok(admission)
    }
}

impl Inventory<'_> {
    fn measure(self, package_bytes: u64, policy: Policy) -> Result<Admission, Denial> {
        if !(1..=policy.max_compressed_bytes).contains(&package_bytes) {
            return Err(Denial::ByteLimit);
        }
        if !(1..=policy.max_items).contains(&self.entries.len()) {
            return Err(Denial::ItemLimit);
        }
        let mut compressed = 0u64;
        let mut expanded = 0u64;
        let mut items = 0usize;
        for entry in self.entries {
            if entry.compressed_bytes == 0 || entry.expanded_bytes == 0 || entry.items == 0 {
                return Err(Denial::InvalidInventory);
            }
            items = items
                .checked_add(entry.items)
                .filter(|&n| n <= policy.max_items)
                .ok_or(Denial::ItemLimit)?;
            compressed = compressed
                .checked_add(entry.compressed_bytes)
                .filter(|&n| n <= package_bytes)
                .ok_or(Denial::ByteLimit)?;
            expanded = expanded
                .checked_add(entry.expanded_bytes)
                .filter(|&n| n <= policy.max_expanded_bytes)
                .ok_or(Denial::ByteLimit)?;
            // Bounding every stream also bounds the sum. Other streams and
            // container padding cannot subsidize a single over-limit stream.
            let limit = entry
                .compressed_bytes
                .checked_mul(policy.max_ratio)
                .ok_or(Denial::RatioLimit)?;
            if entry.expanded_bytes > limit {
                return Err(Denial::RatioLimit);
            }
        }
        Ok(Admission {
            package_bytes,
            expanded_bytes: expanded,
            items,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const KEY: Binding = Binding {
        tenant_id: 7,
        job_id: 123,
        generation: Generation(9),
    };
    const TARGET: Location = Location {
        tenant_id: KEY.tenant_id,
        mailbox_id: 9_007_199_254_740_993,
    };
    const LIMITS: Policy = Policy {
        max_compressed_bytes: 5,
        max_expanded_bytes: 15,
        max_items: 3,
        max_ratio: 3,
        allow_pst: true,
        allow_mbox: true,
    };
    const FIRST: Entry = Entry {
        compressed_bytes: 2,
        expanded_bytes: 6,
        items: 1,
    };
    const SECOND: Entry = Entry {
        compressed_bytes: 3,
        expanded_bytes: 9,
        items: 2,
    };
    const REQUEST: Request<'_> = Request {
        binding: KEY,
        target: TARGET,
        package: b"abcde",
    };

    fn job() -> Job {
        Job {
            binding: KEY,
            target: TARGET,
            format: Format::Pst,
            package_sha256: Digest(Sha256::digest(REQUEST.package).into()),
        }
    }

    fn guard() -> CompliancePstImportPinGuard {
        CompliancePstImportPinGuard::new(job(), Policy::MAX).unwrap()
    }

    fn inventory() -> Inventory<'static> {
        Inventory {
            source_tenant_id: KEY.tenant_id,
            package_sha256: job().package_sha256,
            format: Format::Pst,
            entries: &[FIRST, SECOND],
        }
    }

    fn live() -> Live<'static> {
        Live {
            binding: KEY,
            legal_hold: false,
            immutable: false,
            locked: false,
            state: State::Active,
            policy: Some(LIMITS),
            resolved_target: Some(TARGET),
            inventory: Some(inventory()),
        }
    }

    fn check(
        guard: &mut CompliancePstImportPinGuard,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        guard.check_with(live, request, now, |tenant| {
            assert_eq!(tenant, KEY.tenant_id);
            Ok(())
        })
    }

    #[test]
    fn both_formats_admit_once_at_inclusive_limits() {
        for format in [Format::Pst, Format::Mbox] {
            let mut guard =
                CompliancePstImportPinGuard::new(Job { format, ..job() }, LIMITS).unwrap();
            let snapshot = Live {
                inventory: Some(Inventory {
                    format,
                    ..inventory()
                }),
                ..live()
            };
            let admission = check(&mut guard, snapshot, REQUEST, 0).unwrap();
            assert_eq!(
                admission,
                Admission {
                    package_bytes: 5,
                    expanded_bytes: 15,
                    items: 3
                }
            );
            assert_eq!(
                format!("{admission:?}"),
                "Admission { package_bytes: 5, expanded_bytes: 15, items: 3 }"
            );
            assert_eq!(
                check(&mut guard, snapshot, REQUEST, MAX_UNIX_SECONDS),
                Err(Replay)
            );
        }
    }

    #[test]
    fn replay_and_clock_are_local_to_the_job_even_for_identical_packages() {
        let mut first = guard();
        assert_eq!(check(&mut first, live(), REQUEST, -1), Err(InvalidClock));
        assert!(first.held_floor == Policy::MAX && first.last_now == 0);
        assert!(check(&mut first, live(), REQUEST, 10).is_ok());

        let binding = Binding { job_id: 124, ..KEY };
        let mut second =
            CompliancePstImportPinGuard::new(Job { binding, ..job() }, LIMITS).unwrap();
        let snapshot = Live { binding, ..live() };
        let request = Request { binding, ..REQUEST };
        assert!(check(&mut second, snapshot, request, 0).is_ok());
        assert_eq!(check(&mut first, live(), REQUEST, 10), Err(Replay));
        assert_eq!(check(&mut second, snapshot, request, 1), Err(Replay));
    }

    #[test]
    fn invalid_job_identity_target_and_zero_pin_never_initialize() {
        let new = |job| CompliancePstImportPinGuard::new(job, LIMITS).err();
        for binding in [
            Binding {
                tenant_id: 0,
                ..KEY
            },
            Binding { job_id: -1, ..KEY },
            Binding {
                generation: Generation(0),
                ..KEY
            },
        ] {
            assert_eq!(new(Job { binding, ..job() }), Some(BindingMismatch));
        }
        for target in [
            Location {
                tenant_id: 8,
                ..TARGET
            },
            Location {
                mailbox_id: 0,
                ..TARGET
            },
        ] {
            assert_eq!(new(Job { target, ..job() }), Some(TargetMismatch));
        }
        assert_eq!(
            new(Job {
                package_sha256: Digest([0; 32]),
                ..job()
            }),
            Some(PinMismatch)
        );
    }

    #[test]
    fn request_directory_and_source_must_agree_with_job() {
        let mut g = guard();
        for target in [
            Location {
                tenant_id: 8,
                ..TARGET
            },
            Location {
                mailbox_id: 9_007_199_254_740_992,
                ..TARGET
            },
        ] {
            let changed = Request { target, ..REQUEST };
            let resolved = Live {
                resolved_target: Some(target),
                ..live()
            };
            for (snapshot, request) in [(live(), changed), (resolved, REQUEST), (resolved, changed)]
            {
                assert_eq!(check(&mut g, snapshot, request, 1), Err(TargetMismatch));
            }
        }
        assert_eq!(
            check(
                &mut g,
                Live {
                    resolved_target: None,
                    ..live()
                },
                REQUEST,
                1
            ),
            Err(TargetMismatch)
        );
        let foreign = Inventory {
            source_tenant_id: 8,
            ..inventory()
        };
        assert_eq!(
            check(
                &mut g,
                Live {
                    inventory: Some(foreign),
                    ..live()
                },
                REQUEST,
                1
            ),
            Err(BindingMismatch)
        );
        assert!(check(&mut g, live(), REQUEST, 1).is_ok());
    }

    #[test]
    fn pin_covers_exact_bytes_and_independent_inventory() {
        let mut g = guard();
        for package_sha256 in [Digest([0; 32]), Digest(Sha256::digest(b"abcdx").into())] {
            let snapshot = Live {
                inventory: Some(Inventory {
                    package_sha256,
                    ..inventory()
                }),
                ..live()
            };
            assert_eq!(check(&mut g, snapshot, REQUEST, 1), Err(PinMismatch));
        }
        let altered = Request {
            package: b"abcdx",
            ..REQUEST
        };
        assert_eq!(check(&mut g, live(), altered, 1), Err(PinMismatch));
        let wrong_format = Inventory {
            format: Format::Mbox,
            ..inventory()
        };
        assert_eq!(
            check(
                &mut g,
                Live {
                    inventory: Some(wrong_format),
                    ..live()
                },
                REQUEST,
                1
            ),
            Err(FormatDenied)
        );
        assert_eq!(
            check(
                &mut g,
                Live {
                    inventory: None,
                    ..live()
                },
                REQUEST,
                1
            ),
            Err(InvalidInventory)
        );
        assert!(check(&mut g, live(), REQUEST, 1).is_ok());
    }

    #[test]
    fn padding_and_other_streams_cannot_mask_a_fractional_ratio_overrun() {
        let bomb = Entry {
            expanded_bytes: 7,
            ..FIRST
        };
        let small = Entry {
            expanded_bytes: 1,
            ..SECOND
        };
        let entries = [bomb, small];
        for streams in [std::slice::from_ref(&bomb), entries.as_slice()] {
            let snapshot = Live {
                inventory: Some(Inventory {
                    entries: streams,
                    ..inventory()
                }),
                ..live()
            };
            assert_eq!(check(&mut guard(), snapshot, REQUEST, 1), Err(RatioLimit));
        }
    }

    #[test]
    fn malformed_counts_and_checked_totals_fail_closed() {
        let measure = |entries: &[Entry], bytes| {
            Inventory {
                entries,
                ..inventory()
            }
            .measure(bytes, LIMITS)
        };
        assert_eq!(measure(&[], 5), Err(ItemLimit));
        assert_eq!(measure(&[FIRST; 4], 5), Err(ItemLimit));
        assert_eq!(measure(&[FIRST], 0), Err(ByteLimit));
        assert_eq!(measure(&[FIRST], 6), Err(ByteLimit));
        assert_eq!(measure(&[FIRST, SECOND], 4), Err(ByteLimit));
        for invalid in [
            Entry {
                compressed_bytes: 0,
                ..SECOND
            },
            Entry {
                expanded_bytes: 0,
                ..SECOND
            },
            Entry { items: 0, ..SECOND },
        ] {
            assert_eq!(measure(&[FIRST, invalid], 5), Err(InvalidInventory));
        }
        for (invalid, reason) in [
            (
                Entry {
                    items: usize::MAX,
                    ..SECOND
                },
                ItemLimit,
            ),
            (Entry { items: 3, ..SECOND }, ItemLimit),
            (
                Entry {
                    compressed_bytes: u64::MAX,
                    ..SECOND
                },
                ByteLimit,
            ),
            (
                Entry {
                    expanded_bytes: u64::MAX,
                    ..SECOND
                },
                ByteLimit,
            ),
            (
                Entry {
                    expanded_bytes: 10,
                    ..SECOND
                },
                ByteLimit,
            ),
        ] {
            assert_eq!(measure(&[FIRST, invalid], 5), Err(reason));
        }
    }

    #[test]
    fn foreign_bindings_cannot_read_or_set_fences() {
        let mut g = guard();
        let held = Live {
            legal_hold: true,
            ..live()
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..KEY
            },
            Binding { job_id: 124, ..KEY },
            Binding {
                generation: Generation(10),
                ..KEY
            },
        ] {
            let foreign = Request { binding, ..REQUEST };
            assert_eq!(g.observe(Live { binding, ..held }), Err(BindingMismatch));
            assert_eq!(check(&mut g, held, foreign, 1), Err(BindingMismatch));
            assert_eq!(
                check(
                    &mut g,
                    Live {
                        state: State::Quarantined,
                        ..live()
                    },
                    foreign,
                    1
                ),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(live()), Ok(()));
        }
        assert_eq!(g.observe(held), Err(LegalHold));
        let binding = Binding { job_id: 124, ..KEY };
        assert_eq!(
            check(&mut g, live(), Request { binding, ..REQUEST }, 1),
            Err(BindingMismatch)
        );
        assert_eq!(
            check(&mut g, Live { binding, ..live() }, REQUEST, 1),
            Err(BindingMismatch)
        );
    }

    #[test]
    fn clockless_observation_only_upgrades_terminal_evidence() {
        let mut g = guard();
        let mut snapshot = Live {
            policy: None,
            inventory: None,
            ..live()
        };
        for (state, reason) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Compromised, Compromised),
        ] {
            snapshot.state = state;
            assert_eq!(g.observe(snapshot), Err(reason));
            assert_eq!(g.observe(live()), Err(reason));
        }
        snapshot.locked = true;
        assert_eq!(g.observe(snapshot), Err(Locked));
        snapshot.immutable = true;
        assert_eq!(g.observe(snapshot), Err(Immutable));
        snapshot.legal_hold = true;
        assert_eq!(
            g.check_with(snapshot, REQUEST, i64::MAX, |_| unreachable!()),
            Err(LegalHold)
        );
        assert_eq!(g.observe(live()), Err(LegalHold));
        assert_eq!(
            g.observe(Live {
                state: State::Revoked,
                ..live()
            }),
            Err(LegalHold)
        );
    }

    #[test]
    fn authorization_precedes_quarantine_replay_clock_policy_and_inventory() {
        let mut g = guard();
        let quarantine = Live {
            state: State::Quarantined,
            ..live()
        };
        for snapshot in [
            quarantine,
            Live {
                policy: None,
                ..live()
            },
            Live {
                inventory: None,
                ..live()
            },
            live(),
        ] {
            for now in [1, i64::MAX] {
                assert_eq!(
                    g.check_with(snapshot, REQUEST, now, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert!(g.held_floor == Policy::MAX && g.last_now == 0);
        assert_eq!(check(&mut g, quarantine, REQUEST, 0), Err(Quarantined));
        assert!(check(&mut g, live(), REQUEST, 1).is_ok());
        assert_eq!(
            g.check_with(live(), REQUEST, 1, |_| Err(Forbidden)),
            Err(Forbidden)
        );
    }

    #[test]
    fn stale_policy_cannot_restore_any_limit_or_format_after_denial() {
        for (tight, reason) in [
            (
                Policy {
                    max_compressed_bytes: 4,
                    ..LIMITS
                },
                ByteLimit,
            ),
            (
                Policy {
                    max_expanded_bytes: 14,
                    ..LIMITS
                },
                ByteLimit,
            ),
            (
                Policy {
                    max_items: 2,
                    ..LIMITS
                },
                ItemLimit,
            ),
            (
                Policy {
                    max_ratio: 2,
                    ..LIMITS
                },
                RatioLimit,
            ),
            (
                Policy {
                    allow_pst: false,
                    ..LIMITS
                },
                FormatDenied,
            ),
        ] {
            let mut g = guard();
            let snapshot = Live {
                policy: Some(tight),
                ..live()
            };
            assert_eq!(check(&mut g, snapshot, REQUEST, 2), Err(reason));
            assert_eq!(check(&mut g, live(), REQUEST, 3), Err(reason));
            assert!(g.held_floor == tight && !g.consumed);
        }
        let mut g = guard();
        let pst_only = Policy {
            allow_mbox: false,
            ..LIMITS
        };
        let quarantine = Live {
            policy: Some(pst_only),
            state: State::Quarantined,
            ..live()
        };
        assert_eq!(check(&mut g, quarantine, REQUEST, 1), Err(Quarantined));
        assert!(check(&mut g, live(), REQUEST, 2).is_ok());
        assert!(g.held_floor == pst_only);
    }

    #[test]
    fn disjoint_formats_invalid_limits_and_bad_time_leave_state_intact() {
        let mut g = guard();
        let pst = Policy {
            allow_mbox: false,
            ..LIMITS
        };
        let first = Live {
            policy: Some(pst),
            inventory: None,
            ..live()
        };
        assert_eq!(check(&mut g, first, REQUEST, 5), Err(InvalidInventory));
        let tight = Policy {
            max_items: 1,
            ..LIMITS
        };
        for policy in [
            None,
            Some(Policy {
                allow_pst: false,
                ..tight
            }),
            Some(Policy {
                allow_mbox: false,
                allow_pst: false,
                ..tight
            }),
            Some(Policy {
                max_compressed_bytes: 0,
                ..tight
            }),
            Some(Policy {
                max_expanded_bytes: u64::MAX,
                ..tight
            }),
            Some(Policy {
                max_items: 0,
                ..tight
            }),
            Some(Policy {
                max_ratio: u64::MAX,
                ..tight
            }),
        ] {
            assert_eq!(
                check(&mut g, Live { policy, ..live() }, REQUEST, 99),
                Err(InvalidPolicy)
            );
            assert!(g.held_floor == pst && g.last_now == 5 && !g.consumed);
        }
        for now in [-1, 4, i64::MAX] {
            let snapshot = Live {
                policy: Some(tight),
                ..live()
            };
            assert_eq!(check(&mut g, snapshot, REQUEST, now), Err(InvalidClock));
            assert!(g.held_floor == pst && g.last_now == 5 && !g.consumed);
        }
        assert!(check(&mut g, live(), REQUEST, 5).is_ok());
        let mbox = Policy {
            allow_pst: false,
            ..LIMITS
        };
        assert_eq!(
            check(
                &mut g,
                Live {
                    policy: Some(mbox),
                    ..live()
                },
                REQUEST,
                99
            ),
            Err(InvalidPolicy)
        );
        assert!(g.held_floor == pst && g.last_now == 5 && g.consumed);
        assert_eq!(check(&mut g, live(), REQUEST, 5), Err(Replay));
    }

    #[test]
    fn security_grants_match_the_canonical_permission_catalog() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security.len(), PERM_CLASSES.len());
        assert_eq!(security, PERM_CLASSES.iter().copied().collect());
    }

    #[test]
    fn one_direct_scoped_writer_with_an_independent_session_generation() {
        let actor = ActorId::new(19).unwrap();
        let session = (actor, Generation(2));
        let writer = Writer {
            user: session,
            admin: session,
            direct: true,
            domain: Some(KEY.tenant_id),
            admin_scope: Some(KEY.tenant_id),
            roles: 1,
            unconfined: true,
            classes: Some(&BTreeSet::from(["security".into()])),
            permissions: &BTreeSet::from([WRITE.into()]),
        };
        let admit = |w: Writer<'_>| w.require_direct_user(KEY.tenant_id, |_| false);
        assert_ne!(session.1, KEY.generation);
        assert!(guard()
            .check_with(live(), REQUEST, 1, |tenant| writer
                .require_direct_user(tenant, |_| false))
            .is_ok());
        let all = PERM_CLASSES.iter().map(|s| s.to_string()).collect();
        assert_eq!(
            admit(Writer {
                permissions: &all,
                ..writer
            }),
            Ok(())
        );
        assert_eq!(
            writer.require_direct_user(KEY.tenant_id, |keys| keys.contains(&WRITE)),
            Err(Forbidden)
        );
        let zero = (actor, Generation(0));
        for invalid in [
            Writer {
                direct: false,
                ..writer
            },
            Writer {
                user: zero,
                admin: zero,
                ..writer
            },
            Writer {
                admin: (actor, KEY.generation),
                ..writer
            },
            Writer {
                admin: (ActorId::new(20).unwrap(), session.1),
                ..writer
            },
            Writer {
                domain: None,
                ..writer
            },
            Writer {
                domain: Some(8),
                ..writer
            },
            Writer {
                admin_scope: None,
                ..writer
            },
            Writer {
                admin_scope: Some(8),
                ..writer
            },
            Writer { roles: 0, ..writer },
            Writer { roles: 2, ..writer },
            Writer {
                unconfined: false,
                ..writer
            },
            Writer {
                classes: None,
                ..writer
            },
            Writer {
                classes: Some(&BTreeSet::from(["audit".into()])),
                ..writer
            },
            Writer {
                classes: Some(&BTreeSet::from(["security".into(), "audit".into()])),
                ..writer
            },
            Writer {
                permissions: &BTreeSet::from(["compliance.read".into()]),
                ..writer
            },
        ] {
            assert_eq!(admit(invalid), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "audit.export",
            "compliance.write.other",
        ] {
            let permissions = BTreeSet::from([WRITE.into(), extra.into()]);
            assert_eq!(
                admit(Writer {
                    permissions: &permissions,
                    ..writer
                }),
                Err(Forbidden)
            );
        }
    }
}
