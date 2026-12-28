//! G02 (#1043), Stage B. Check one external guest operation against fresh
//! server records. Resolve each binding independently under the lifecycle lock.
//! Never cache success. Pilot approval, resource ACLs, history floors and
//! reducer authorization still apply.
#![forbid(unsafe_code)]

use super::guest_session_scope_guard::GuestStatus;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use std::fmt;

// Last UTC second of year 9999, as in the guest session guard.
const MAX_UTC_SECS: i64 = 253_402_300_799;

/// Uniform refusal, including missing or inaccessible evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    /// Host domain of the guest account.
    pub tenant_id: i64,
    /// Current internal sponsor responsible for this account.
    pub owner_id: ActorId,
    pub guest_id: ActorId,
    pub generation: Generation,
    pub profile_id: i64,
    pub invite_id: i64,
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Binding").finish_non_exhaustive()
    }
}

/// Classify the complete effective role. Guest requires exclusively guest rights.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Role {
    Guest,
    Member,
    Owner,
    Admin,
    Unknown,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Badge {
    External,
    Internal,
    Unknown,
}

#[derive(Clone, Copy)]
pub enum Action {
    ReadChat,
    Post,
    ReadPriorHistory,
    InitiateDm,
    PreviewFile,
    Download,
    JoinMeeting,
    CreateMeeting,
    HostMeeting,
}

/// Current profile assignment, including the three guest application grants.
#[derive(Clone, Copy)]
pub struct Profile {
    pub binding: Binding,
    pub chat: bool,
    pub drive: bool,
    pub meet: bool,
    pub can_post: bool,
    pub history_from_join: bool,
    pub can_initiate_dm: bool,
    pub allow_download: bool,
    pub allow_meet_create: bool,
    pub allow_meet_host: bool,
    pub allow_native_shell: bool,
}

impl Profile {
    fn required_app(&self, request: &Request) -> Result<&'static str, Denied> {
        if request.native_shell && !self.allow_native_shell {
            return Err(Denied);
        }
        match request.action {
            Action::ReadChat if self.chat => Ok("chat"),
            Action::Post if self.chat && self.can_post => Ok("chat"),
            Action::ReadPriorHistory if self.chat && !self.history_from_join => Ok("chat"),
            Action::InitiateDm if self.chat && self.can_initiate_dm => Ok("chat"),
            Action::PreviewFile if self.drive => Ok("drive"),
            Action::Download if self.drive && self.allow_download => Ok("drive"),
            Action::JoinMeeting if self.meet => Ok("meet"),
            Action::CreateMeeting if self.meet && self.allow_meet_create => Ok("meet"),
            Action::HostMeeting if self.meet && self.allow_meet_host => Ok("meet"),
            _ => Err(Denied),
        }
    }
}

/// Committed acceptance of the archival notice on this exact invitation.
/// Merely displaying the notice or stamping a version is insufficient.
#[derive(Clone, Copy)]
pub struct ArchivalAcceptance<'a> {
    pub version: &'a str,
    pub accepted_at_secs: i64,
}

#[derive(Clone, Copy)]
pub struct Invitation<'a> {
    pub binding: Binding,
    pub issued_at_secs: i64,
    pub expires_at_secs: i64,
    /// Only a current invitation with terminal reason accepted qualifies.
    pub accepted: bool,
    pub archival_acceptance: Option<ArchivalAcceptance<'a>>,
}

/// Committed guest state. Supply None for absent or unverifiable records.
/// All times are server UTC Unix seconds with exclusive deadlines.
#[derive(Clone, Copy)]
pub struct LiveAccount<'a> {
    pub binding: Binding,
    pub status: GuestStatus,
    pub role: Role,
    pub expires_at_secs: Option<i64>,
    pub required_disclosure_version: &'a str,
    pub invitation: Option<Invitation<'a>>,
    pub profile: Option<Profile>,
}

impl fmt::Debug for LiveAccount<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveAccount").finish_non_exhaustive()
    }
}

/// Server classification of the actual operation and outgoing presentation.
#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub role: Role,
    pub badge: Option<Badge>,
    pub action: Action,
    pub native_shell: bool,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request").finish_non_exhaustive()
    }
}

// Only the authenticated principal supplies these facts at the public boundary.
#[derive(Clone, Copy)]
struct Actor {
    tenant_id: Option<i64>,
    id: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl Actor {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denied> {
        if !self.guest
            || self.impersonated
            || self.agent
            || self.tenant_id != Some(binding.tenant_id)
            || self.id != binding.guest_id
            || self.generation != binding.generation
            || binding.tenant_id <= 0
            || binding.owner_id == binding.guest_id
            || binding.profile_id <= 0
            || binding.invite_id <= 0
            || binding.generation == Generation(0)
            || i64::try_from(binding.generation.0).is_err()
        {
            return Err(Denied);
        }
        Ok(())
    }
}

impl LiveAccount<'_> {
    pub fn authorize(
        &self,
        user: &UserPrincipal,
        request: &Request,
        now_secs: i64,
    ) -> Result<(), Denied> {
        let actor = Actor {
            tenant_id: user.domain_id(),
            id: user.user(),
            generation: user.generation(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        };
        self.check(actor, request, now_secs, |app| user.has_entitlement(app))
    }

    fn check(
        &self,
        actor: Actor,
        request: &Request,
        now_secs: i64,
        entitled: impl FnOnce(&str) -> bool,
    ) -> Result<(), Denied> {
        actor.require_direct_user(self.binding)?;
        let profile = self.profile.as_ref().ok_or(Denied)?;
        let invite = self.invitation.as_ref().ok_or(Denied)?;
        if request.binding != self.binding
            || profile.binding != self.binding
            || invite.binding != self.binding
            || self.status != GuestStatus::Active
            || self.role != Role::Guest
            || request.role != Role::Guest
            || request.badge != Some(Badge::External)
        {
            return Err(Denied);
        }

        let expiry = self.expires_at_secs.ok_or(Denied)?;
        let notice = invite.archival_acceptance.ok_or(Denied)?;
        if !invite.accepted
            || notice.version.is_empty()
            || !notice.version.bytes().all(|b| b.is_ascii_graphic())
            || notice.version != self.required_disclosure_version
            || invite.issued_at_secs < 0
            || !(invite.issued_at_secs..=now_secs).contains(&notice.accepted_at_secs)
            || now_secs >= invite.expires_at_secs
            || now_secs >= expiry
            || invite.expires_at_secs > MAX_UTC_SECS
            || expiry > MAX_UTC_SECS
        {
            return Err(Denied);
        }

        let app = profile.required_app(request)?;
        entitled(app).then_some(()).ok_or(Denied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000;

    fn id(value: i64) -> ActorId {
        ActorId::new(value).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 11,
            owner_id: id(12),
            guest_id: id(13),
            generation: Generation(14),
            profile_id: 15,
            invite_id: 16,
        }
    }

    #[derive(Clone, Copy)]
    struct Case {
        actor: Actor,
        live: LiveAccount<'static>,
        request: Request,
    }

    impl Case {
        fn new(binding: Binding) -> Self {
            Self {
                actor: Actor {
                    tenant_id: Some(binding.tenant_id),
                    id: binding.guest_id,
                    generation: binding.generation,
                    guest: true,
                    impersonated: false,
                    agent: false,
                },
                live: LiveAccount {
                    binding,
                    status: GuestStatus::Active,
                    role: Role::Guest,
                    expires_at_secs: Some(NOW + 20),
                    required_disclosure_version: "v1",
                    invitation: Some(Invitation {
                        binding,
                        issued_at_secs: NOW - 10,
                        expires_at_secs: NOW + 10,
                        accepted: true,
                        archival_acceptance: Some(ArchivalAcceptance {
                            version: "v1",
                            accepted_at_secs: NOW - 5,
                        }),
                    }),
                    profile: Some(Profile {
                        binding,
                        chat: true,
                        drive: true,
                        meet: true,
                        can_post: true,
                        history_from_join: false,
                        can_initiate_dm: true,
                        allow_download: true,
                        allow_meet_create: true,
                        allow_meet_host: true,
                        allow_native_shell: true,
                    }),
                },
                request: Request {
                    binding,
                    role: Role::Guest,
                    badge: Some(Badge::External),
                    action: Action::ReadChat,
                    native_shell: false,
                },
            }
        }

        fn invite(&mut self) -> &mut Invitation<'static> {
            self.live.invitation.as_mut().unwrap()
        }

        fn profile(&mut self) -> &mut Profile {
            self.live.profile.as_mut().unwrap()
        }

        fn check(&self, now: i64) -> Result<(), Denied> {
            self.live.check(self.actor, &self.request, now, |_| true)
        }
    }

    #[test]
    fn only_the_direct_guest_in_the_authenticated_tenant_and_generation() {
        let case = Case::new(binding());
        let actor = case.actor;
        assert_eq!(case.check(NOW), Ok(()));
        for other in [
            Actor {
                guest: false,
                ..actor
            },
            Actor {
                impersonated: true,
                ..actor
            },
            Actor {
                agent: true,
                ..actor
            },
            Actor {
                tenant_id: None,
                ..actor
            },
            Actor {
                tenant_id: Some(21),
                ..actor
            },
            Actor {
                id: id(23),
                ..actor
            },
            Actor {
                generation: Generation(15),
                ..actor
            },
        ] {
            assert_eq!(
                Case {
                    actor: other,
                    ..case
                }
                .check(NOW),
                Err(Denied)
            );
        }
    }

    #[test]
    fn matching_invalid_identifiers_never_authorize() {
        let b = binding();
        for invalid in [i64::MIN, -1, 0] {
            assert!(ActorId::new(invalid).is_err());
            for bad in [
                Binding {
                    tenant_id: invalid,
                    ..b
                },
                Binding {
                    profile_id: invalid,
                    ..b
                },
                Binding {
                    invite_id: invalid,
                    ..b
                },
            ] {
                assert_eq!(Case::new(bad).check(NOW), Err(Denied));
            }
        }
        let self_owned = Binding {
            owner_id: b.guest_id,
            ..b
        };
        assert_eq!(Case::new(self_owned).check(NOW), Err(Denied));
        for invalid in [0, i64::MAX as u64 + 1, u64::MAX] {
            let bad = Binding {
                generation: Generation(invalid),
                ..b
            };
            assert_eq!(Case::new(bad).check(NOW), Err(Denied));
        }
        for valid in [1, i64::MAX as u64] {
            let good = Binding {
                generation: Generation(valid),
                ..b
            };
            assert_eq!(Case::new(good).check(NOW), Ok(()));
        }
    }

    #[test]
    fn every_record_must_match_the_whole_account_binding() {
        let b = binding();
        let original = Case::new(b);
        for other in [
            Binding { tenant_id: 21, ..b },
            Binding {
                owner_id: id(22),
                ..b
            },
            Binding {
                guest_id: id(23),
                ..b
            },
            Binding {
                generation: Generation(13),
                ..b
            },
            Binding {
                profile_id: 25,
                ..b
            },
            Binding { invite_id: 26, ..b },
        ] {
            let mut case = original;
            case.request.binding = other;
            assert_eq!(case.check(NOW), Err(Denied));
            let mut case = original;
            case.profile().binding = other;
            assert_eq!(case.check(NOW), Err(Denied));
            let mut case = original;
            case.invite().binding = other;
            assert_eq!(case.check(NOW), Err(Denied));
        }
    }

    #[test]
    fn inactive_incomplete_or_unaccepted_records_deny() {
        let original = Case::new(binding());
        for status in [
            GuestStatus::Invited,
            GuestStatus::Disabled,
            GuestStatus::Revoked,
            GuestStatus::Expired,
        ] {
            let mut case = original;
            case.live.status = status;
            assert_eq!(case.check(NOW), Err(Denied));
        }
        let mut case = original;
        case.live.profile = None;
        assert_eq!(case.check(NOW), Err(Denied));
        let mut case = original;
        case.live.invitation = None;
        assert_eq!(case.check(NOW), Err(Denied));
        let mut case = original;
        case.invite().accepted = false;
        assert_eq!(case.check(NOW), Err(Denied));
        let mut case = original;
        case.invite().archival_acceptance = None;
        assert_eq!(case.check(NOW), Err(Denied));
    }

    #[test]
    fn archival_acceptance_matches_the_current_notice_and_issue_window() {
        let mut case = Case::new(binding());
        for version in ["v2", "V1", "", " ", "v1\n", "v1\0", "v１"] {
            case.live.required_disclosure_version = version;
            assert_eq!(case.check(NOW), Err(Denied));
        }
        for version in ["", " ", "v1\n", "v1\0", "v１"] {
            case.live.required_disclosure_version = version;
            case.invite().archival_acceptance.as_mut().unwrap().version = version;
            assert_eq!(case.check(NOW), Err(Denied));
        }
        let mut case = Case::new(binding());
        for (accepted_at_secs, expected) in [
            (i64::MIN, Err(Denied)),
            (NOW - 11, Err(Denied)),
            (NOW - 10, Ok(())),
            (NOW, Ok(())),
            (NOW + 1, Err(Denied)),
            (i64::MAX, Err(Denied)),
        ] {
            case.invite().archival_acceptance = Some(ArchivalAcceptance {
                version: "v1",
                accepted_at_secs,
            });
            assert_eq!(case.check(NOW), expected);
        }
        let mut case = Case::new(binding());
        for issued in [-1, NOW + 1] {
            case.invite().issued_at_secs = issued;
            assert_eq!(case.check(NOW), Err(Denied));
        }
    }

    #[test]
    fn each_deadline_is_required_bounded_and_exclusive() {
        let original = Case::new(binding());
        let mut case = original;
        case.live.expires_at_secs = None;
        assert_eq!(case.check(NOW), Err(Denied));
        for deadline in [i64::MIN, 0, NOW - 1, NOW, MAX_UTC_SECS + 1, i64::MAX] {
            let mut case = original;
            case.live.expires_at_secs = Some(deadline);
            assert_eq!(case.check(NOW), Err(Denied));
            let mut case = original;
            case.invite().expires_at_secs = deadline;
            assert_eq!(case.check(NOW), Err(Denied));
        }
        for (account, invite) in [(NOW + 1, NOW + 2), (NOW + 2, NOW + 1), (NOW + 1, NOW + 1)] {
            case.live.expires_at_secs = Some(account);
            case.invite().expires_at_secs = invite;
            assert_eq!(case.check(NOW), Ok(()));
            assert_eq!(case.check(NOW + 1), Err(Denied));
        }
        case.live.expires_at_secs = Some(MAX_UTC_SECS);
        case.invite().expires_at_secs = MAX_UTC_SECS;
        assert_eq!(case.check(MAX_UTC_SECS - 1), Ok(()));
        for now in [i64::MIN, -1, MAX_UTC_SECS, i64::MAX] {
            assert_eq!(case.check(now), Err(Denied));
        }
    }

    #[test]
    fn neither_live_nor_outgoing_roles_can_widen_and_external_is_mandatory() {
        let original = Case::new(binding());
        for role in [Role::Member, Role::Owner, Role::Admin, Role::Unknown] {
            let mut case = original;
            case.request.role = role;
            assert_eq!(case.check(NOW), Err(Denied));
            case.live.role = role;
            assert_eq!(case.check(NOW), Err(Denied));
            case.request.role = Role::Guest;
            assert_eq!(case.check(NOW), Err(Denied));
        }
        for badge in [None, Some(Badge::Internal), Some(Badge::Unknown)] {
            let mut case = original;
            case.request.badge = badge;
            assert_eq!(case.check(NOW), Err(Denied));
        }
    }

    #[test]
    fn each_operation_needs_its_app_in_both_profile_and_principal() {
        use Action::*;
        for (app, actions) in [
            ("chat", &[ReadChat, Post, ReadPriorHistory, InitiateDm][..]),
            ("drive", &[PreviewFile, Download][..]),
            ("meet", &[JoinMeeting, CreateMeeting, HostMeeting][..]),
        ] {
            for &action in actions {
                let mut case = Case::new(binding());
                case.request.action = action;
                for (entitled, expected) in [(true, Ok(())), (false, Err(Denied))] {
                    let result = case.live.check(case.actor, &case.request, NOW, |name| {
                        assert_eq!(name, app);
                        entitled
                    });
                    assert_eq!(result, expected);
                }
                let profile = case.profile();
                profile.chat = app != "chat";
                profile.drive = app != "drive";
                profile.meet = app != "meet";
                assert_eq!(case.check(NOW), Err(Denied));
            }
        }
    }

    #[test]
    fn individual_profile_limits_apply_even_with_full_app_entitlements() {
        use Action::*;
        for action in [
            Post,
            ReadPriorHistory,
            InitiateDm,
            Download,
            CreateMeeting,
            HostMeeting,
        ] {
            let mut case = Case::new(binding());
            case.request.action = action;
            let profile = case.profile();
            match action {
                Post => profile.can_post = false,
                ReadPriorHistory => profile.history_from_join = true,
                InitiateDm => profile.can_initiate_dm = false,
                Download => profile.allow_download = false,
                CreateMeeting => profile.allow_meet_create = false,
                HostMeeting => profile.allow_meet_host = false,
                _ => unreachable!(),
            }
            assert_eq!(case.check(NOW), Err(Denied));
        }
        let mut case = Case::new(binding());
        case.request.native_shell = true;
        assert_eq!(case.check(NOW), Ok(()));
        case.profile().allow_native_shell = false;
        assert_eq!(case.check(NOW), Err(Denied));
        case.request.native_shell = false;
        assert_eq!(case.check(NOW), Ok(()));
    }

    #[test]
    fn diagnostics_do_not_expose_identifiers_times_or_notice_versions() {
        let case = Case::new(binding());
        assert_eq!(format!("{:?}", case.live.binding), "Binding { .. }");
        assert_eq!(format!("{:?}", case.live), "LiveAccount { .. }");
        assert_eq!(format!("{:?}", case.request), "Request { .. }");
    }
}
