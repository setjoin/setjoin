//! Guest preflight for a federated DM import (#1192) or one webinar join (#1198).
//! Resolve the target, guest mappings and current consent independently of the
//! import or join request. Recheck under the lifecycle lock at use time.
//! Thread membership, history floors, profile grants, seat allocation and
//! reducer authorization remain with their respective owners.
//!
//! Times are UTC Unix seconds. Acceptance is inclusive and expiry exclusive.

use crate::guest_session_scope_guard::{GuestSession, GuestStatus, Origin, SessionBinding};
use std::collections::{HashMap, HashSet};

const MAX_UTC_SECS: i64 = 253_402_300_799;

/// Uniform refusal so a failed lookup cannot reveal another tenant's guests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

/// Verified mapping from an external identity to a host guest account.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct GuestBinding {
    pub home_tenant_id: i64,
    pub home_user_id: i64,
    pub account: SessionBinding,
    pub invite_id: i64,
}

/// The home tenant owns the source DM. The host owns the destination DM.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct DmMigration {
    pub source_tenant_id: i64,
    pub source_thread_id: i64,
    pub destination_tenant_id: i64,
    pub destination_thread_id: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Webinar {
    pub host_tenant_id: i64,
    pub meeting_id: i64,
    pub generation: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Purpose {
    MigrateDm(DmMigration),
    AttendWebinar(Webinar),
}

/// Recorded affirmative acceptance. Displaying a notice is insufficient.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Consent<'a> {
    pub binding: GuestBinding,
    pub purpose: Purpose,
    pub notice_version: &'a str,
    pub accepted_at_secs: i64,
    pub expires_at_secs: i64,
    pub revoked: bool,
}

/// Current directory and invitation records. Supply None for a missing,
/// withdrawn or ambiguous acceptance, never a value from the proposed copy.
#[derive(Clone, Copy)]
pub struct LiveGuest<'a> {
    pub binding: GuestBinding,
    pub status: GuestStatus,
    pub expires_at_secs: i64,
    pub invite_accepted_at_secs: Option<i64>,
    pub invite_expires_at_secs: i64,
    pub consent: Option<Consent<'a>>,
}

fn live_deadline(now: i64, end: i64) -> bool {
    (0..end).contains(&now) && end <= MAX_UTC_SECS
}

impl LiveGuest<'_> {
    fn check(&self, purpose: Purpose, required_notice: &str, now: i64) -> Result<(), Denied> {
        let binding = self.binding;
        let account = binding.account;
        let consent = self.consent.ok_or(Denied)?;
        let accepted = self.invite_accepted_at_secs.ok_or(Denied)?;
        if binding.home_tenant_id <= 0
            || binding.home_tenant_id == account.host_tenant_id
            || binding.home_user_id <= 0
            || binding.invite_id <= 0
            || account.host_tenant_id <= 0
            || account.guest_id <= 0
            || account.session_generation <= 0
            || self.status != GuestStatus::Active
            || !live_deadline(now, self.expires_at_secs)
            || !live_deadline(now, self.invite_expires_at_secs)
        {
            return Err(Denied);
        }
        if consent.binding != binding
            || consent.purpose != purpose
            || consent.revoked
            || required_notice.is_empty()
            || !required_notice.bytes().all(|b| b.is_ascii_graphic())
            || consent.notice_version != required_notice
            || accepted < 0
            || !(accepted..=now).contains(&consent.accepted_at_secs)
            || !live_deadline(now, consent.expires_at_secs)
        {
            return Err(Denied);
        }
        Ok(())
    }
}

/// Read the actual destination membership separately from its copied receipt.
#[derive(Clone, Copy)]
pub struct MigratedGuest<'a> {
    pub binding: GuestBinding,
    pub consent: Option<Consent<'a>>,
}

/// Compare complete guest rosters for one DM. The trusted source mappings
/// must be one-to-one in both tenants. A failed row rejects the entire copy.
pub fn verify_dm_migration(
    target: DmMigration,
    source: &[LiveGuest<'_>],
    destination: &[MigratedGuest<'_>],
    required_notice: &str,
    now_secs: i64,
) -> Result<(), Denied> {
    if target.source_thread_id <= 0
        || target.destination_thread_id <= 0
        || source.is_empty()
        || source.len() != destination.len()
    {
        return Err(Denied);
    }

    let mut home_users = HashSet::new();
    let mut invitations = HashSet::new();
    let mut expected = HashMap::new();
    home_users.try_reserve(source.len()).map_err(|_| Denied)?;
    invitations.try_reserve(source.len()).map_err(|_| Denied)?;
    expected.try_reserve(source.len()).map_err(|_| Denied)?;
    for guest in source {
        guest.check(Purpose::MigrateDm(target), required_notice, now_secs)?;
        let binding = guest.binding;
        if binding.home_tenant_id != target.source_tenant_id
            || binding.account.host_tenant_id != target.destination_tenant_id
            || !home_users.insert(binding.home_user_id)
            || !invitations.insert(binding.invite_id)
            || expected.insert(binding.account.guest_id, guest).is_some()
        {
            return Err(Denied);
        }
    }
    // Equal lengths and consuming each key once also exclude omissions.
    for row in destination {
        let guest = expected
            .remove(&row.binding.account.guest_id)
            .ok_or(Denied)?;
        if row.binding != guest.binding || row.consent != guest.consent {
            return Err(Denied);
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Role {
    Attendee,
    Presenter,
    Organizer,
}

/// Current host registration, including the assigned role for this meeting.
#[derive(Clone, Copy)]
pub struct Registration {
    pub webinar: Webinar,
    pub binding: GuestBinding,
    pub approved: bool,
    pub role: Role,
    pub lobby_admitted: bool,
}

pub struct WebinarPolicy<'a> {
    pub target: Webinar,
    pub external_attendees_allowed: bool,
    pub lobby_required: bool,
    pub required_notice: &'a str,
}

impl WebinarPolicy<'_> {
    /// Use a verified session and a fresh registration. Success applies to
    /// attendee admission alone and confers no presenter or organizer rights.
    pub fn admit_external_attendee(
        &self,
        session: &GuestSession,
        guest: &LiveGuest<'_>,
        registration: &Registration,
        requested: Role,
        now_secs: i64,
    ) -> Result<(), Denied> {
        if !self.external_attendees_allowed
            || self.target.meeting_id <= 0
            || self.target.generation <= 0
            || self.target.host_tenant_id != guest.binding.account.host_tenant_id
            || session.binding != guest.binding.account
            || session.origin != Origin::DirectGuest
            || session.status != GuestStatus::Active
            || !live_deadline(now_secs, session.expires_at_secs)
            || registration.webinar != self.target
            || registration.binding != guest.binding
            || !registration.approved
            || (self.lobby_required && !registration.lobby_admitted)
            || registration.role != Role::Attendee
            || requested != Role::Attendee
        {
            return Err(Denied);
        }
        guest.check(
            Purpose::AttendWebinar(self.target),
            self.required_notice,
            now_secs,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000;
    const NOTICE: &str = "v2";
    const BINDING: GuestBinding = GuestBinding {
        home_tenant_id: 1,
        home_user_id: 2,
        account: SessionBinding {
            host_tenant_id: 3,
            guest_id: 4,
            session_generation: 5,
        },
        invite_id: 6,
    };
    const DM: DmMigration = DmMigration {
        source_tenant_id: 1,
        source_thread_id: 7,
        destination_tenant_id: 3,
        destination_thread_id: 8,
    };
    const WEBINAR: Webinar = Webinar {
        host_tenant_id: 3,
        meeting_id: 8,
        generation: 9,
    };
    const MIGRATE: Purpose = Purpose::MigrateDm(DM);
    const ATTEND: Purpose = Purpose::AttendWebinar(WEBINAR);

    fn receipt(purpose: Purpose) -> Consent<'static> {
        Consent {
            binding: BINDING,
            purpose,
            notice_version: NOTICE,
            accepted_at_secs: NOW - 2,
            expires_at_secs: NOW + 10,
            revoked: false,
        }
    }

    fn guest(purpose: Purpose) -> LiveGuest<'static> {
        LiveGuest {
            binding: BINDING,
            status: GuestStatus::Active,
            expires_at_secs: NOW + 20,
            invite_accepted_at_secs: Some(NOW - 3),
            invite_expires_at_secs: NOW + 15,
            consent: Some(receipt(purpose)),
        }
    }

    fn copy_of(guest: LiveGuest<'_>) -> MigratedGuest<'_> {
        MigratedGuest {
            binding: guest.binding,
            consent: guest.consent,
        }
    }

    fn migrate(row: LiveGuest<'_>, now: i64) -> Result<(), Denied> {
        verify_dm_migration(DM, &[row], &[copy_of(row)], NOTICE, now)
    }

    fn policy() -> WebinarPolicy<'static> {
        WebinarPolicy {
            target: WEBINAR,
            external_attendees_allowed: true,
            lobby_required: true,
            required_notice: NOTICE,
        }
    }

    fn session() -> GuestSession {
        GuestSession {
            binding: BINDING.account,
            origin: Origin::DirectGuest,
            status: GuestStatus::Active,
            expires_at_secs: NOW + 5,
        }
    }

    fn registration() -> Registration {
        Registration {
            webinar: WEBINAR,
            binding: BINDING,
            approved: true,
            role: Role::Attendee,
            lobby_admitted: true,
        }
    }

    fn join(row: LiveGuest<'_>, now: i64) -> Result<(), Denied> {
        policy().admit_external_attendee(&session(), &row, &registration(), Role::Attendee, now)
    }

    #[test]
    fn complete_dm_copy_is_order_independent_and_repeatable() {
        let a = guest(MIGRATE);
        let mut b = a;
        b.binding.home_user_id = 12;
        b.binding.account.guest_id = 14;
        b.binding.invite_id = 16;
        b.consent = Some(Consent {
            binding: b.binding,
            ..receipt(MIGRATE)
        });
        let source = [a, b];
        for rows in [[copy_of(a), copy_of(b)], [copy_of(b), copy_of(a)]] {
            for _ in 0..2 {
                assert_eq!(verify_dm_migration(DM, &source, &rows, NOTICE, NOW), Ok(()));
            }
        }
        for rows in [[copy_of(a), copy_of(a)], [copy_of(b), copy_of(b)]] {
            assert_eq!(
                verify_dm_migration(DM, &source, &rows, NOTICE, NOW),
                Err(Denied)
            );
        }
        assert_eq!(
            verify_dm_migration(DM, &source, &[copy_of(a)], NOTICE, NOW),
            Err(Denied)
        );
        assert_eq!(verify_dm_migration(DM, &[], &[], NOTICE, NOW), Err(Denied));
    }

    #[test]
    fn one_mapping_per_home_user_host_guest_and_invitation() {
        let a = guest(MIGRATE);
        for (home, host, invite) in [(2, 14, 16), (12, 4, 16), (12, 14, 6), (2, 4, 6)] {
            let mut b = a;
            b.binding.home_user_id = home;
            b.binding.account.guest_id = host;
            b.binding.invite_id = invite;
            b.consent = Some(Consent {
                binding: b.binding,
                ..receipt(MIGRATE)
            });
            assert_eq!(
                verify_dm_migration(DM, &[a, b], &[copy_of(a), copy_of(b)], NOTICE, NOW),
                Err(Denied)
            );
        }
    }

    #[test]
    fn dm_copy_cannot_drop_replace_or_renew_consent() {
        let row = guest(MIGRATE);
        let original = receipt(MIGRATE);
        for consent in [
            None,
            Some(receipt(ATTEND)),
            Some(Consent {
                notice_version: "v3",
                ..original
            }),
            Some(Consent {
                accepted_at_secs: NOW,
                ..original
            }),
            Some(Consent {
                expires_at_secs: NOW + 11,
                ..original
            }),
            Some(Consent {
                revoked: true,
                ..original
            }),
        ] {
            let proposal = MigratedGuest {
                binding: BINDING,
                consent,
            };
            assert_eq!(
                verify_dm_migration(DM, &[row], &[proposal], NOTICE, NOW),
                Err(Denied)
            );
        }
    }

    #[test]
    fn route_and_membership_must_match_even_with_a_genuine_receipt() {
        let row = guest(MIGRATE);
        for other in [
            DmMigration {
                source_tenant_id: 10,
                ..DM
            },
            DmMigration {
                destination_tenant_id: 11,
                ..DM
            },
            DmMigration {
                source_thread_id: 12,
                ..DM
            },
            DmMigration {
                destination_thread_id: 13,
                ..DM
            },
        ] {
            assert_eq!(
                verify_dm_migration(other, &[row], &[copy_of(row)], NOTICE, NOW),
                Err(Denied)
            );
        }
        for binding in other_bindings() {
            let proposal = MigratedGuest {
                binding,
                ..copy_of(row)
            };
            assert_eq!(
                verify_dm_migration(DM, &[row], &[proposal], NOTICE, NOW),
                Err(Denied)
            );
        }
    }

    fn other_bindings() -> [GuestBinding; 6] {
        let mut bindings = [BINDING; 6];
        bindings[0].home_tenant_id = 11;
        bindings[1].home_user_id = 12;
        bindings[2].account.host_tenant_id = 13;
        bindings[3].account.guest_id = 14;
        bindings[4].account.session_generation = 15;
        bindings[5].invite_id = 16;
        bindings
    }

    #[test]
    fn matching_invalid_ids_are_never_proof() {
        let mut invalid = [BINDING; 6];
        invalid[0].home_tenant_id = 0;
        invalid[1].home_user_id = -1;
        invalid[2].account.host_tenant_id = 0;
        invalid[3].account.guest_id = i64::MIN;
        invalid[4].account.session_generation = 0;
        invalid[5].invite_id = -1;
        for binding in invalid {
            let row = LiveGuest {
                binding,
                consent: Some(Consent {
                    binding,
                    ..receipt(MIGRATE)
                }),
                ..guest(MIGRATE)
            };
            assert_eq!(row.check(MIGRATE, NOTICE, NOW), Err(Denied));
        }
    }

    #[test]
    fn agreeing_copies_cannot_make_an_invalid_route_authoritative() {
        for target in [
            DmMigration {
                source_tenant_id: 11,
                ..DM
            },
            DmMigration {
                destination_tenant_id: 13,
                ..DM
            },
            DmMigration {
                source_thread_id: 0,
                ..DM
            },
            DmMigration {
                destination_thread_id: -1,
                ..DM
            },
        ] {
            let row = guest(Purpose::MigrateDm(target));
            assert_eq!(
                verify_dm_migration(target, &[row], &[copy_of(row)], NOTICE, NOW),
                Err(Denied)
            );
        }
        let target = DmMigration {
            source_tenant_id: 3,
            ..DM
        };
        let mut row = guest(Purpose::MigrateDm(target));
        row.binding.home_tenant_id = 3;
        row.consent = row.consent.map(|c| Consent {
            binding: row.binding,
            ..c
        });
        assert_eq!(
            verify_dm_migration(target, &[row], &[copy_of(row)], NOTICE, NOW),
            Err(Denied)
        );
    }

    #[test]
    fn consent_is_specific_to_the_operation_identity_and_current_notice() {
        assert_eq!(migrate(guest(ATTEND), NOW), Err(Denied));
        assert_eq!(join(guest(MIGRATE), NOW), Err(Denied));
        for purpose in [MIGRATE, ATTEND] {
            let row = guest(purpose);
            let original = receipt(purpose);
            for binding in other_bindings() {
                let other = Consent {
                    binding,
                    ..original
                };
                let changed = LiveGuest {
                    consent: Some(other),
                    ..row
                };
                assert_eq!(changed.check(purpose, NOTICE, NOW), Err(Denied));
            }
            for notice in ["", " ", " v2", "v2\n", "v1"] {
                let other = Consent {
                    notice_version: notice,
                    ..original
                };
                let changed = LiveGuest {
                    consent: Some(other),
                    ..row
                };
                assert_eq!(changed.check(purpose, NOTICE, NOW), Err(Denied));
                if notice != "v1" {
                    assert_eq!(changed.check(purpose, notice, NOW), Err(Denied));
                }
            }
        }
    }

    #[test]
    fn both_operations_require_live_guests_and_affirmative_consent() {
        for purpose in [MIGRATE, ATTEND] {
            let check = |row, now| match purpose {
                Purpose::MigrateDm(_) => migrate(row, now),
                Purpose::AttendWebinar(_) => join(row, now),
            };
            let row = guest(purpose);
            let original = receipt(purpose);
            for status in [
                GuestStatus::Invited,
                GuestStatus::Disabled,
                GuestStatus::Revoked,
                GuestStatus::Expired,
            ] {
                assert_eq!(check(LiveGuest { status, ..row }, NOW), Err(Denied));
            }
            for consent in [
                None,
                Some(Consent {
                    revoked: true,
                    ..original
                }),
                Some(Consent {
                    accepted_at_secs: NOW - 4,
                    ..original
                }),
                Some(Consent {
                    accepted_at_secs: NOW + 1,
                    ..original
                }),
            ] {
                assert_eq!(check(LiveGuest { consent, ..row }, NOW), Err(Denied));
            }
            for invite_accepted_at_secs in [None, Some(-1), Some(NOW + 1)] {
                assert_eq!(
                    check(
                        LiveGuest {
                            invite_accepted_at_secs,
                            ..row
                        },
                        NOW
                    ),
                    Err(Denied)
                );
            }
            for end in [i64::MIN, NOW - 1, NOW, MAX_UTC_SECS + 1, i64::MAX] {
                let consent = Some(Consent {
                    expires_at_secs: end,
                    ..original
                });
                for invalid in [
                    LiveGuest {
                        expires_at_secs: end,
                        ..row
                    },
                    LiveGuest {
                        invite_expires_at_secs: end,
                        ..row
                    },
                    LiveGuest { consent, ..row },
                ] {
                    assert_eq!(check(invalid, NOW), Err(Denied));
                }
            }
            for now in [i64::MIN, -1, NOW - 3, MAX_UTC_SECS + 1, i64::MAX] {
                assert_eq!(check(row, now), Err(Denied));
            }
            assert_eq!(check(row, NOW - 2), Ok(()));
        }
    }

    #[test]
    fn deadlines_are_exclusive_and_retries_use_the_supplied_time() {
        for _ in 0..2 {
            assert_eq!(migrate(guest(MIGRATE), NOW + 9), Ok(()));
            assert_eq!(migrate(guest(MIGRATE), NOW + 10), Err(Denied));
            assert_eq!(join(guest(ATTEND), NOW + 4), Ok(()));
            assert_eq!(join(guest(ATTEND), NOW + 5), Err(Denied));
        }
    }

    #[test]
    fn webinar_requires_a_live_direct_session_for_this_guest() {
        let check = |s| {
            policy().admit_external_attendee(
                &s,
                &guest(ATTEND),
                &registration(),
                Role::Attendee,
                NOW,
            )
        };
        for origin in [Origin::Member, Origin::Impersonation, Origin::Agent] {
            assert_eq!(
                check(GuestSession {
                    origin,
                    ..session()
                }),
                Err(Denied)
            );
        }
        for binding in other_bindings() {
            if binding.account != BINDING.account {
                assert_eq!(
                    check(GuestSession {
                        binding: binding.account,
                        ..session()
                    }),
                    Err(Denied)
                );
            }
        }
        assert_eq!(
            check(GuestSession {
                status: GuestStatus::Expired,
                ..session()
            }),
            Err(Denied)
        );
        assert_eq!(
            check(GuestSession {
                expires_at_secs: i64::MAX,
                ..session()
            }),
            Err(Denied)
        );
    }

    #[test]
    fn webinar_registration_cannot_be_transplanted_or_elevated() {
        let check =
            |r, role| policy().admit_external_attendee(&session(), &guest(ATTEND), &r, role, NOW);
        let reg = registration();
        for binding in other_bindings() {
            assert_eq!(
                check(Registration { binding, ..reg }, Role::Attendee),
                Err(Denied)
            );
        }
        for webinar in [
            Webinar {
                host_tenant_id: 13,
                ..WEBINAR
            },
            Webinar {
                meeting_id: 18,
                ..WEBINAR
            },
            Webinar {
                generation: 10,
                ..WEBINAR
            },
        ] {
            assert_eq!(
                check(Registration { webinar, ..reg }, Role::Attendee),
                Err(Denied)
            );
            assert_eq!(
                join(guest(Purpose::AttendWebinar(webinar)), NOW),
                Err(Denied)
            );
        }
        for role in [Role::Presenter, Role::Organizer] {
            assert_eq!(check(reg, role), Err(Denied));
            assert_eq!(
                check(Registration { role, ..reg }, Role::Attendee),
                Err(Denied)
            );
        }
        assert_eq!(
            check(
                Registration {
                    approved: false,
                    ..reg
                },
                Role::Attendee
            ),
            Err(Denied)
        );
    }

    #[test]
    fn matching_registration_and_consent_cannot_override_the_session_host() {
        for target in [
            Webinar {
                host_tenant_id: 13,
                ..WEBINAR
            },
            Webinar {
                meeting_id: 0,
                ..WEBINAR
            },
            Webinar {
                generation: 0,
                ..WEBINAR
            },
        ] {
            let reg = Registration {
                webinar: target,
                ..registration()
            };
            let host = WebinarPolicy { target, ..policy() };
            let row = guest(Purpose::AttendWebinar(target));
            assert_eq!(
                host.admit_external_attendee(&session(), &row, &reg, Role::Attendee, NOW),
                Err(Denied)
            );
        }
    }

    #[test]
    fn host_policy_controls_external_access_and_lobby() {
        let mut reg = registration();
        reg.lobby_admitted = false;
        let check = |p: WebinarPolicy<'_>| {
            p.admit_external_attendee(&session(), &guest(ATTEND), &reg, Role::Attendee, NOW)
        };
        assert_eq!(check(policy()), Err(Denied));
        let direct = WebinarPolicy {
            lobby_required: false,
            ..policy()
        };
        assert_eq!(
            check(WebinarPolicy {
                external_attendees_allowed: false,
                ..direct
            }),
            Err(Denied)
        );
        assert_eq!(check(direct), Ok(()));
    }
}
