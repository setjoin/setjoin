//! Admission for a decoded ActiveSync Settings DeviceInformation Set.
//! Serialize one guard per binding and one window per tenant across connections,
//! including policy changes, device events and persistence of the exact report.
//! Restore the version floor and terminal evidence before reuse. After losing
//! usage history, keep writes closed for a full minute before starting fresh.
//! Reject unknown and duplicate fields at decode time. Never use these
//! self-reported values as identity, provisioning or evidence of compliance.
#![forbid(unsafe_code)]

use crate::client_version_policy::Version;
use crate::exchange_mobile_policy::{Enrollment, State};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use setjoin_http_wire::eas_sync::RemoteWipe;
use std::collections::VecDeque;

pub const MAX_MODEL_BYTES: usize = 256;
pub const MAX_OS_BYTES: usize = 128;
pub const MAX_VERSION_BYTES: usize = 43;
pub const MAX_PHONE_BYTES: usize = 16;
pub const MAX_DEVICE_UPDATES_PER_MINUTE: usize = 60;
pub const MAX_USER_UPDATES_PER_MINUTE: usize = 240;
pub const MAX_TENANT_UPDATES_PER_MINUTE: usize = 4096;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const WINDOW_SECONDS: i64 = 60;

/// Enrollment binds the owner, canonical device ID and enrollment generation.
/// The authorization generation is independent.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub enrollment: Enrollment,
    pub generation: Generation,
}

/// Committed evidence, resolved independently of the request and grant.
#[derive(Clone, Copy)]
pub struct Device {
    pub binding: Binding,
    pub state: Option<State>,
    pub remote_wipe: RemoteWipe,
}

pub struct Access {
    domain_id: Option<i64>,
    actor: ActorId,
    generation: Generation,
    direct: bool,
    grant: Option<Binding>,
}

impl Access {
    /// Supply a fresh DeviceInformation write grant for this request only.
    /// Use None for absent or uncertain authority.
    pub fn for_user(user: &UserPrincipal, grant: Option<Binding>) -> Self {
        Self {
            domain_id: user.domain_id(),
            actor: user.user(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            grant,
        }
    }

    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.domain_id != Some(binding.tenant_id)
            || self.actor != binding.enrollment.owner
            || self.generation == Generation(0)
            || self.generation != binding.generation
            || self.grant != Some(binding)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Positive inclusive limits. Changing policy never resets usage.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_model_bytes: usize,
    pub max_os_bytes: usize,
    pub max_version_bytes: usize,
    pub max_phone_bytes: usize,
    pub device_updates_per_minute: usize,
    pub user_updates_per_minute: usize,
    pub tenant_updates_per_minute: usize,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        for (value, ceiling) in [
            (self.max_model_bytes, MAX_MODEL_BYTES),
            (self.max_os_bytes, MAX_OS_BYTES),
            (self.max_version_bytes, MAX_VERSION_BYTES),
            (self.max_phone_bytes, MAX_PHONE_BYTES),
            (
                self.device_updates_per_minute,
                MAX_DEVICE_UPDATES_PER_MINUTE,
            ),
            (self.user_updates_per_minute, MAX_USER_UPDATES_PER_MINUTE),
            (
                self.tenant_updates_per_minute,
                MAX_TENANT_UPDATES_PER_MINUTE,
            ),
        ] {
            if !(1..=ceiling).contains(&value) {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(())
    }
}

/// Complete report. Preserve the presence of server-owned fields, even false.
/// OS is the platform name. Pass its numeric release separately. An optional
/// phone number contains one to fifteen ASCII digits with an optional '+'.
#[derive(Clone, Copy)]
pub struct DeviceInformation<'a> {
    pub model: &'a str,
    pub os: &'a str,
    pub os_version: &'a str,
    pub phone_number: Option<&'a str>,
    pub managed: Option<bool>,
    pub compliant: Option<bool>,
}

/// Only these fixed codes are suitable for diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipePending,
    Revoked,
    DeviceNotAllowed,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    InvalidField,
    InvalidVersion,
    OsDowngrade,
    ServerOwnedField,
    RateLimited,
    Capacity,
}

pub struct Guard {
    binding: Binding,
    closed: Option<Denial>,
    os_floor: Option<Version>,
}

impl Guard {
    /// None means a confirmed first report. Fail closed on a failed lookup.
    pub fn new(binding: Binding, previous_os_version: Option<&str>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            closed: None,
            os_floor: previous_os_version.map(os_version).transpose()?,
        })
    }

    /// Feed committed events even without a request. Wipe supersedes
    /// revocation. Missing, blocked and quarantined states deny only this call.
    pub fn observe(&mut self, device: Device) -> Result<(), Denial> {
        if device.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if device.remote_wipe != RemoteWipe::None
            || matches!(
                device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            )
        {
            self.closed = Some(Denial::WipePending);
        } else if device.state == Some(State::Revoked) && self.closed.is_none() {
            self.closed = Some(Denial::Revoked);
        }
        if let Some(reason) = self.closed {
            return Err(reason);
        }
        if device.state != Some(State::Allowed) {
            return Err(Denial::DeviceNotAllowed);
        }
        Ok(())
    }

    /// Use nondecreasing server Unix seconds sampled under the tenant lock.
    /// Only successful admission advances usage, time and the version floor.
    pub fn admit(
        &mut self,
        window: &mut TenantWindow,
        device: Device,
        access: Access,
        policy: Policy,
        report: DeviceInformation<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(device)?;
        access.require_direct_user(self.binding)?;
        if window.tenant_id != self.binding.tenant_id || policy.tenant_id != self.binding.tenant_id
        {
            return Err(Denial::BindingMismatch);
        }
        if !(window.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let expires_at = now
            .checked_add(WINDOW_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        policy.validate()?;
        let version = report.validate(policy)?;
        if self.os_floor.is_some_and(|floor| version < floor) {
            return Err(Denial::OsDowngrade);
        }
        window.reserve(self.binding.enrollment, policy, now, expires_at)?;
        self.os_floor = Some(version);
        Ok(())
    }
}

struct Charge {
    device_id: i64,
    owner: ActorId,
    expires_at: i64,
}

/// One bounded queue per tenant. Re-enrollment cannot reset the device
/// budget and switching devices cannot reset the owner's budget.
pub struct TenantWindow {
    tenant_id: i64,
    last_now: i64,
    charges: VecDeque<Charge>,
}

impl TenantWindow {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            tenant_id,
            last_now: 0,
            charges: VecDeque::new(),
        })
    }

    fn reserve(
        &mut self,
        enrollment: Enrollment,
        policy: Policy,
        now: i64,
        expires_at: i64,
    ) -> Result<(), Denial> {
        // Fixed duration and monotonic admission keep expired charges together.
        let expired = self.charges.partition_point(|c| c.expires_at <= now);
        let active = self.charges.iter().skip(expired);
        let device_id = enrollment.device_id();
        let owner = enrollment.owner;
        if active.len() >= policy.tenant_updates_per_minute
            || active.clone().filter(|c| c.owner == owner).count() >= policy.user_updates_per_minute
            || active.filter(|c| c.device_id == device_id).count()
                >= policy.device_updates_per_minute
        {
            return Err(Denial::RateLimited);
        }
        if expired == 0 {
            self.charges.try_reserve(1).map_err(|_| Denial::Capacity)?;
        } else {
            for _ in 0..expired {
                self.charges.pop_front();
            }
        }
        self.charges.push_back(Charge {
            device_id,
            owner,
            expires_at,
        });
        self.last_now = now;
        Ok(())
    }
}

impl DeviceInformation<'_> {
    fn validate(self, policy: Policy) -> Result<Version, Denial> {
        if self.managed.is_some() || self.compliant.is_some() {
            return Err(Denial::ServerOwnedField);
        }
        check_name(self.model, policy.max_model_bytes)?;
        check_name(self.os, policy.max_os_bytes)?;
        if let Some(phone) = self.phone_number {
            if phone.len() > policy.max_phone_bytes {
                return Err(Denial::InvalidField);
            }
            let digits = phone.strip_prefix('+').unwrap_or(phone);
            if !(1..=15).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Denial::InvalidField);
            }
        }
        if self.os_version.len() > policy.max_version_bytes {
            return Err(Denial::InvalidVersion);
        }
        os_version(self.os_version)
    }
}

fn os_version(raw: &str) -> Result<Version, Denial> {
    let version = Version::parse(raw).ok_or(Denial::InvalidVersion)?;
    if version < Version::parse("1").ok_or(Denial::InvalidVersion)? {
        return Err(Denial::InvalidVersion);
    }
    Ok(version)
}

// Keep the exact spelling. Allow internal ASCII spaces and common model
// punctuation. Hangul fillers can pass Unicode alphanumeric checks.
fn check_name(name: &str, limit: usize) -> Result<(), Denial> {
    if name.is_empty()
        || name.len() > limit
        || name.starts_with(' ')
        || name.ends_with(' ')
        || !name.chars().any(char::is_alphanumeric)
        || name.chars().any(|c| {
            matches!(c, '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}')
                || !(c.is_alphanumeric() || " .,_-+/()'".contains(c))
        })
    {
        return Err(Denial::InvalidField);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::WipeLevel;
    use Denial::*;

    const POLICY: Policy = Policy {
        tenant_id: 7,
        max_model_bytes: 8,
        max_os_bytes: 7,
        max_version_bytes: 7,
        max_phone_bytes: 6,
        device_updates_per_minute: 2,
        user_updates_per_minute: 3,
        tenant_updates_per_minute: 4,
    };

    const REPORT: DeviceInformation<'static> = DeviceInformation {
        model: "Pad 2026",
        os: "Test OS",
        os_version: "17.10.0",
        phone_number: Some("+12345"),
        managed: None,
        compliant: None,
    };

    fn binding(owner: i64, device: i64, epoch: u64) -> Binding {
        Binding {
            tenant_id: 7,
            enrollment: Enrollment::new(ActorId::new(owner).unwrap(), device, epoch).unwrap(),
            generation: Generation(5),
        }
    }

    fn device(binding: Binding) -> Device {
        Device {
            binding,
            state: Some(State::Allowed),
            remote_wipe: RemoteWipe::None,
        }
    }

    fn access(binding: Binding) -> Access {
        Access {
            domain_id: Some(binding.tenant_id),
            actor: binding.enrollment.owner,
            generation: binding.generation,
            direct: true,
            grant: Some(binding),
        }
    }

    fn fixture() -> (Guard, TenantWindow) {
        (
            Guard::new(binding(11, 22, 1), Some("17.9")).unwrap(),
            TenantWindow::new(7).unwrap(),
        )
    }

    fn write(
        guard: &mut Guard,
        window: &mut TenantWindow,
        report: DeviceInformation<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let b = guard.binding;
        guard.admit(window, device(b), access(b), POLICY, report, now)
    }

    #[test]
    fn only_exact_evidence_can_set_or_see_a_fence() {
        let (guard, _) = fixture();
        let b = guard.binding;
        assert!(Enrollment::new(b.enrollment.owner, 0, 1).is_none());
        assert!(Enrollment::new(b.enrollment.owner, 22, 0).is_none());
        assert!(TenantWindow::new(0).is_err());
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(Guard::new(bad, None).err(), Some(BindingMismatch));
        }
        for other in [
            Binding { tenant_id: 8, ..b },
            binding(12, 22, 1),
            binding(11, 23, 1),
            binding(11, 22, 2),
            Binding {
                generation: Generation(6),
                ..b
            },
        ] {
            let mut guard = Guard::new(b, None).unwrap();
            let foreign = Device {
                remote_wipe: RemoteWipe::Pending,
                ..device(other)
            };
            assert_eq!(guard.observe(foreign), Err(BindingMismatch));
            assert_eq!(guard.observe(device(b)), Ok(()));
            assert_eq!(
                guard.observe(Device {
                    state: Some(State::Revoked),
                    ..device(b)
                }),
                Err(Revoked)
            );
            assert_eq!(guard.observe(foreign), Err(BindingMismatch));
            assert_eq!(guard.observe(device(b)), Err(Revoked));
        }
    }

    #[test]
    fn observe_precedes_authority_time_policy_and_transient_state() {
        let (mut guard, mut window) = fixture();
        let b = guard.binding;
        let mut stopped = Device {
            state: Some(State::Revoked),
            ..device(b)
        };
        let denied = |guard: &mut Guard, window: &mut TenantWindow, live| {
            guard.admit(
                window,
                live,
                Access {
                    direct: false,
                    grant: None,
                    ..access(b)
                },
                Policy {
                    tenant_id: 0,
                    max_os_bytes: 0,
                    ..POLICY
                },
                REPORT,
                i64::MAX,
            )
        };
        assert_eq!(denied(&mut guard, &mut window, stopped), Err(Revoked));
        stopped.state = Some(State::Quarantined);
        assert_eq!(denied(&mut guard, &mut window, stopped), Err(Revoked));
        stopped.remote_wipe = RemoteWipe::Pending;
        assert_eq!(denied(&mut guard, &mut window, stopped), Err(WipePending));
        assert_eq!(write(&mut guard, &mut window, REPORT, 0), Err(WipePending));
        assert!(window.charges.is_empty());

        for (state, remote_wipe) in [
            (State::Revoked, RemoteWipe::Pending),
            (State::Allowed, RemoteWipe::Acked),
            (State::Blocked, RemoteWipe::Wiped),
            (State::WipeRequested(None), RemoteWipe::None),
            (
                State::WipeAcknowledged(WipeLevel::Account),
                RemoteWipe::None,
            ),
            (State::WipeExecuted(WipeLevel::Device), RemoteWipe::None),
        ] {
            let mut guard = Guard::new(b, None).unwrap();
            let live = Device {
                state: Some(state),
                remote_wipe,
                binding: b,
            };
            assert_eq!(guard.observe(live), Err(WipePending));
            assert_eq!(
                guard.observe(Device {
                    state: Some(State::Revoked),
                    ..device(b)
                }),
                Err(WipePending)
            );
            assert_eq!(guard.observe(device(b)), Err(WipePending));
        }
    }

    #[test]
    fn direct_owner_and_scoped_write_grant_are_required_after_quarantine() {
        let (mut guard, mut window) = fixture();
        let b = guard.binding;
        for state in [None, Some(State::Blocked), Some(State::Quarantined)] {
            let live = Device { state, ..device(b) };
            assert_eq!(
                guard.admit(&mut window, live, access(b), POLICY, REPORT, 7),
                Err(DeviceNotAllowed)
            );
        }
        for invalid in [
            Access {
                domain_id: None,
                ..access(b)
            },
            Access {
                domain_id: Some(9),
                ..access(b)
            },
            Access {
                direct: false,
                ..access(b)
            },
            Access {
                actor: ActorId::new(12).unwrap(),
                ..access(b)
            },
            Access {
                generation: Generation(0),
                ..access(b)
            },
            Access {
                generation: Generation(4),
                ..access(b)
            },
            Access {
                grant: None,
                ..access(b)
            },
            Access {
                grant: Some(binding(11, 23, 1)),
                ..access(b)
            },
        ] {
            assert_eq!(
                guard.admit(&mut window, device(b), invalid, POLICY, REPORT, 7),
                Err(Forbidden)
            );
        }
        let mut foreign = TenantWindow::new(8).unwrap();
        assert_eq!(
            write(&mut guard, &mut foreign, REPORT, 7),
            Err(BindingMismatch)
        );
        assert!(foreign.charges.is_empty());
        assert_eq!(
            guard.admit(
                &mut window,
                device(b),
                access(b),
                Policy {
                    tenant_id: 8,
                    ..POLICY
                },
                REPORT,
                7
            ),
            Err(BindingMismatch)
        );
        assert!(window.charges.is_empty());
        assert_eq!(write(&mut guard, &mut window, REPORT, 0), Ok(()));
    }

    #[test]
    fn invalid_policy_and_clock_never_consume_time_or_usage() {
        let (mut guard, mut window) = fixture();
        let b = guard.binding;
        assert_eq!(write(&mut guard, &mut window, REPORT, 1), Ok(()));
        for now in [-1, 0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                write(&mut guard, &mut window, REPORT, now),
                Err(InvalidClock)
            );
        }
        for n in [0, usize::MAX] {
            for policy in [
                Policy {
                    max_model_bytes: n,
                    ..POLICY
                },
                Policy {
                    max_os_bytes: n,
                    ..POLICY
                },
                Policy {
                    max_version_bytes: n,
                    ..POLICY
                },
                Policy {
                    max_phone_bytes: n,
                    ..POLICY
                },
                Policy {
                    device_updates_per_minute: n,
                    ..POLICY
                },
                Policy {
                    user_updates_per_minute: n,
                    ..POLICY
                },
                Policy {
                    tenant_updates_per_minute: n,
                    ..POLICY
                },
            ] {
                assert_eq!(
                    guard.admit(&mut window, device(b), access(b), policy, REPORT, 500),
                    Err(InvalidPolicy)
                );
            }
        }
        assert_eq!((window.last_now, window.charges.len()), (1, 1));
        assert_eq!(write(&mut guard, &mut window, REPORT, 2), Ok(()));
    }

    #[test]
    fn numeric_version_floor_and_server_owned_flags_are_atomic() {
        let (mut guard, mut window) = fixture();
        let report = |os_version| DeviceInformation {
            os_version,
            ..REPORT
        };
        for invalid in [
            "",
            "0.99",
            "1..2",
            "1.",
            "1.2.3.4.5",
            "4294967296",
            "17.9a",
            "17.\u{fe0f}9",
        ] {
            assert_eq!(
                Guard::new(guard.binding, Some(invalid)).err(),
                Some(InvalidVersion)
            );
            assert_eq!(
                write(&mut guard, &mut window, report(invalid), 3),
                Err(InvalidVersion)
            );
        }
        for flag in [Some(false), Some(true)] {
            for spoof in [
                DeviceInformation {
                    compliant: flag,
                    ..report("99")
                },
                DeviceInformation {
                    managed: flag,
                    ..report("99")
                },
            ] {
                assert_eq!(
                    write(&mut guard, &mut window, spoof, 3),
                    Err(ServerOwnedField)
                );
            }
        }
        assert_eq!(
            write(&mut guard, &mut window, report("17.8"), 3),
            Err(OsDowngrade)
        );
        assert_eq!(write(&mut guard, &mut window, REPORT, 1), Ok(()));
        assert_eq!(
            write(&mut guard, &mut window, report("17.9.99"), 3),
            Err(OsDowngrade)
        );
        assert_eq!(write(&mut guard, &mut window, report("17.10"), 2), Ok(()));
    }

    #[test]
    fn exact_byte_limits_and_single_line_validation() {
        let (mut guard, mut window) = fixture();
        for name in ["", " ", " Model", "Model ", "123456789", "平板电脑"] {
            assert_eq!(
                write(
                    &mut guard,
                    &mut window,
                    DeviceInformation {
                        model: name,
                        ..REPORT
                    },
                    8
                ),
                Err(InvalidField)
            );
        }
        for c in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').chain([
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{180b}',
            '\u{2003}',
            '\u{200b}',
            '\u{200d}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ]) {
            let name = format!("X{c}Y");
            for report in [
                DeviceInformation {
                    model: &name,
                    ..REPORT
                },
                DeviceInformation {
                    os: &name,
                    ..REPORT
                },
            ] {
                assert_eq!(write(&mut guard, &mut window, report, 8), Err(InvalidField));
            }
        }
        for number in ["", "+", "++1", "+123456", "1 2", "1\u{c}2", "1\u{200e}"] {
            let report = DeviceInformation {
                phone_number: Some(number),
                ..REPORT
            };
            assert_eq!(write(&mut guard, &mut window, report, 8), Err(InvalidField));
        }
        let long_os = DeviceInformation {
            os: "Test OS2",
            ..REPORT
        };
        let long_version = DeviceInformation {
            os_version: "17.10.00",
            ..REPORT
        };
        assert_eq!(
            write(&mut guard, &mut window, long_os, 8),
            Err(InvalidField)
        );
        assert_eq!(
            write(&mut guard, &mut window, long_version, 8),
            Err(InvalidVersion)
        );
        assert!(window.charges.is_empty());
        let exact = DeviceInformation {
            model: "平板 2",
            phone_number: None,
            ..REPORT
        };
        assert_eq!(write(&mut guard, &mut window, exact, 0), Ok(()));
    }

    #[test]
    fn inclusive_ceilings_and_policy_changes_preserve_charges() {
        let (mut guard, mut window) = fixture();
        let b = guard.binding;
        let policy = Policy {
            tenant_id: b.tenant_id,
            max_model_bytes: MAX_MODEL_BYTES,
            max_os_bytes: MAX_OS_BYTES,
            max_version_bytes: MAX_VERSION_BYTES,
            max_phone_bytes: MAX_PHONE_BYTES,
            device_updates_per_minute: MAX_DEVICE_UPDATES_PER_MINUTE,
            user_updates_per_minute: MAX_USER_UPDATES_PER_MINUTE,
            tenant_updates_per_minute: MAX_TENANT_UPDATES_PER_MINUTE,
        };
        let model = "M".repeat(MAX_MODEL_BYTES);
        let os = "O".repeat(MAX_OS_BYTES);
        let report = DeviceInformation {
            model: &model,
            os: &os,
            os_version: "0000000017.0000000010.0000000000.0000000000",
            phone_number: Some("+123456789012345"),
            ..REPORT
        };
        assert_eq!(
            guard.admit(&mut window, device(b), access(b), policy, report, 1),
            Ok(())
        );
        assert_eq!(write(&mut guard, &mut window, REPORT, 2), Ok(()));
        assert_eq!(write(&mut guard, &mut window, REPORT, 3), Err(RateLimited));
        assert_eq!(
            guard.admit(&mut window, device(b), access(b), policy, report, 3),
            Ok(())
        );
        assert_eq!(window.charges.len(), 3);
    }

    #[test]
    fn shared_rolling_window_survives_replacement_and_reclaims_expired_slots() {
        let (mut first, mut window) = fixture();
        let mut replacement = Guard::new(binding(11, 22, 2), None).unwrap();
        let mut second = Guard::new(binding(11, 23, 1), None).unwrap();
        let mut other = Guard::new(binding(12, 24, 1), None).unwrap();
        assert_eq!(write(&mut first, &mut window, REPORT, 0), Ok(()));
        assert_eq!(write(&mut first, &mut window, REPORT, 1), Ok(()));
        assert_eq!(
            write(&mut replacement, &mut window, REPORT, 1),
            Err(RateLimited)
        );
        assert_eq!(write(&mut second, &mut window, REPORT, 1), Ok(()));
        assert_eq!(write(&mut second, &mut window, REPORT, 1), Err(RateLimited));
        assert_eq!(write(&mut other, &mut window, REPORT, 1), Ok(()));
        let higher = DeviceInformation {
            os_version: "20",
            ..REPORT
        };
        assert_eq!(write(&mut other, &mut window, higher, 59), Err(RateLimited));
        assert_eq!((window.last_now, window.charges.len()), (1, 4));
        assert_eq!(write(&mut other, &mut window, REPORT, 60), Ok(()));
        assert_eq!(window.charges.len(), 4);
        assert_eq!(write(&mut first, &mut window, REPORT, 61), Ok(()));
        assert_eq!(window.charges.len(), 2);
    }
}
