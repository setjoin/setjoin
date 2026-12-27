//! G22 Stage A. Project one directory lookup from fresh, server-resolved
//! facts. Bind the viewer tenant to the principal and resolve visibility for
//! that viewer. Recheck the enrollment and wipe ledger before publication.
#![forbid(unsafe_code)]

use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_contracts::ids::ActorId;
use setjoin_http_wire::eas_sync::RemoteWipe;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Visibility {
    Hidden,
    BusyFreeOnly,
    MeetingDetails,
}

#[derive(Clone, Copy)]
pub struct DirectoryEntry {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub visibility: Visibility,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum DeviceStatus {
    Online,
    Offline,
    Locked,
    Unmanaged,
}

/// All facts must refer to the same enrollment generation. Missing or
/// stale authorization is represented by `state: None`.
#[derive(Clone, Copy)]
pub struct Device {
    pub binding: Binding,
    pub state: Option<State>,
    pub remote_wipe: RemoteWipe,
    pub status: DeviceStatus,
}

#[derive(Clone, Copy, Eq, PartialEq)]
#[cfg_attr(test, derive(Debug))]
pub struct Meeting<'a> {
    pub title: &'a str,
    pub location: Option<&'a str>,
}

/// A blocking occurrence in UTC Unix seconds. Omit cancelled and free events.
#[derive(Clone, Copy)]
pub struct CalendarSlot<'a> {
    pub tenant_id: i64,
    pub owner: ActorId,
    pub start: i64,
    pub end: i64,
    pub private: bool,
    pub meeting: Meeting<'a>,
}

/// No variant carries the device binding, telemetry or a reason for being offline.
#[derive(Clone, Copy, Eq, PartialEq)]
#[cfg_attr(test, derive(Debug))]
pub enum Presence<'a> {
    Offline,
    Free,
    Busy { details: Option<Meeting<'a>> },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

impl DirectoryEntry {
    /// Supply the current blocking slot or `None` for known free time.
    /// Validate all sources before revealing even the offline state.
    pub fn presence<'a>(
        &self,
        viewer_tenant: i64,
        device: Device,
        slot: Option<CalendarSlot<'a>>,
        now: i64,
    ) -> Result<Presence<'a>, Denied> {
        if viewer_tenant <= 0
            || self.tenant_id != viewer_tenant
            || self.visibility == Visibility::Hidden
            || device.binding.tenant_id != self.tenant_id
            || device.binding.enrollment.owner != self.user_id
            || slot.is_some_and(|s| s.tenant_id != self.tenant_id || s.owner != self.user_id)
        {
            return Err(Denied);
        }

        if device.state != Some(State::Allowed)
            || device.remote_wipe != RemoteWipe::None
            || device.status != DeviceStatus::Online
        {
            return Ok(Presence::Offline);
        }

        let Some(active) = slot.filter(|s| s.start <= now && now < s.end) else {
            return Ok(Presence::Free);
        };
        let disclose = self.visibility == Visibility::MeetingDetails && !active.private;
        Ok(Presence::Busy {
            details: disclose.then_some(active.meeting),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};

    fn fixture() -> (DirectoryEntry, Device, CalendarSlot<'static>) {
        let owner = ActorId::new(7).expect("valid owner");
        let entry = DirectoryEntry {
            tenant_id: 1,
            user_id: owner,
            visibility: Visibility::MeetingDetails,
        };
        let device = Device {
            binding: Binding {
                tenant_id: 1,
                enrollment: Enrollment::new(owner, 12345, 1).expect("valid enrollment"),
            },
            state: Some(State::Allowed),
            remote_wipe: RemoteWipe::None,
            status: DeviceStatus::Online,
        };
        let slot = CalendarSlot {
            tenant_id: 1,
            owner,
            start: 100,
            end: 200,
            private: false,
            meeting: Meeting {
                title: "Medical appointment",
                location: Some("Clinic"),
            },
        };
        (entry, device, slot)
    }

    #[test]
    fn busy_free_and_private_slots_redact_title_and_location() {
        let (mut entry, device, mut slot) = fixture();
        let redacted = Ok(Presence::Busy { details: None });
        entry.visibility = Visibility::BusyFreeOnly;
        assert_eq!(entry.presence(1, device, Some(slot), 150), redacted);

        entry.visibility = Visibility::MeetingDetails;
        slot.private = true;
        assert_eq!(entry.presence(1, device, Some(slot), 150), redacted);
    }

    #[test]
    fn personal_device_ids_are_indistinguishable() {
        let (mut entry, mut device, slot) = fixture();
        entry.visibility = Visibility::BusyFreeOnly;
        let first = entry.presence(1, device, Some(slot), 150);
        device.binding.enrollment =
            Enrollment::new(entry.user_id, 67890, 2).expect("second device");
        assert_eq!(first, Ok(Presence::Busy { details: None }));
        assert_eq!(entry.presence(1, device, Some(slot), 150), first);
    }

    #[test]
    fn revoked_or_wiped_overrides_online_and_busy_immediately() {
        let (entry, mut device, slot) = fixture();
        for state in [
            None,
            Some(State::Revoked),
            Some(State::Blocked),
            Some(State::Quarantined),
            Some(State::WipeRequested(None)),
            Some(State::WipeAcknowledged(WipeLevel::Account)),
            Some(State::WipeExecuted(WipeLevel::Device)),
        ] {
            device.state = state;
            assert_eq!(
                entry.presence(1, device, Some(slot), 150),
                Ok(Presence::Offline)
            );
        }
        device.state = Some(State::Allowed);
        for wipe in [RemoteWipe::Pending, RemoteWipe::Acked, RemoteWipe::Wiped] {
            device.remote_wipe = wipe;
            assert_eq!(
                entry.presence(1, device, Some(slot), 150),
                Ok(Presence::Offline)
            );
        }
    }

    #[test]
    fn only_online_managed_devices_publish_availability() {
        let (entry, mut device, _) = fixture();
        for status in [
            DeviceStatus::Offline,
            DeviceStatus::Locked,
            DeviceStatus::Unmanaged,
        ] {
            device.status = status;
            assert_eq!(entry.presence(1, device, None, 150), Ok(Presence::Offline));
        }
    }

    #[test]
    fn cross_tenant_sources_are_denied_before_offline_override() {
        let (entry, mut device, mut slot) = fixture();
        device.state = Some(State::Revoked);
        assert_eq!(entry.presence(2, device, None, 150), Err(Denied));
        slot.tenant_id = 2;
        assert_eq!(entry.presence(1, device, Some(slot), 150), Err(Denied));
        device.binding.tenant_id = 2;
        assert_eq!(entry.presence(1, device, None, 150), Err(Denied));
    }

    #[test]
    fn hidden_entry_or_wrong_owner_is_denied_within_the_tenant() {
        let (mut entry, mut device, mut slot) = fixture();
        let other = ActorId::new(8).expect("other owner");
        slot.owner = other;
        assert_eq!(entry.presence(1, device, Some(slot), 150), Err(Denied));
        entry.visibility = Visibility::Hidden;
        assert_eq!(entry.presence(1, device, None, 150), Err(Denied));
        entry.visibility = Visibility::MeetingDetails;
        device.binding.enrollment = Enrollment::new(other, 23456, 1).expect("other enrollment");
        assert_eq!(entry.presence(1, device, None, 150), Err(Denied));
    }

    #[test]
    fn healthy_presence_is_busy_only_inside_the_half_open_slot() {
        let (entry, device, slot) = fixture();
        assert_eq!(entry.presence(1, device, None, 150), Ok(Presence::Free));
        assert_eq!(
            entry.presence(1, device, Some(slot), 99),
            Ok(Presence::Free)
        );
        assert_eq!(
            entry.presence(1, device, Some(slot), 100),
            Ok(Presence::Busy {
                details: Some(slot.meeting),
            })
        );
        assert_eq!(
            entry.presence(1, device, Some(slot), 200),
            Ok(Presence::Free)
        );
    }
}
