//! Process-local fence for one external guest session. Serialize dispatch and
//! lifecycle changes through the same guard across all its resources. After
//! restart or revocation, require fresh authentication and a new generation.
//! Reducers retain authority over live grants and writes.
#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fmt;

pub const MAX_RESOURCES: usize = 256;
pub const MAX_RESOURCE_ID_BYTES: usize = 256;
// Last UTC second of year 9999.
const MAX_UTC_SECS: i64 = 253_402_300_799;

/// Use the guest account's host domain, independent of the login domain.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SessionBinding {
    pub host_tenant_id: i64,
    pub guest_id: i64,
    pub session_generation: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Origin {
    DirectGuest,
    Member,
    Impersonation,
    Agent,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum GuestStatus {
    Active,
    Invited,
    Disabled,
    Revoked,
    Expired,
}

/// Verified principal and committed guest lifecycle facts for that session.
/// Never accept identity, origin, status or deadlines from the request.
#[derive(Clone, Copy)]
pub struct GuestSession {
    pub binding: SessionBinding,
    pub origin: Origin,
    pub status: GuestStatus,
    /// Earliest account or session deadline, exclusive, in UTC Unix seconds.
    pub expires_at_secs: i64,
}

impl GuestSession {
    fn require_direct_user(self) -> Result<(), Denied> {
        if self.origin != Origin::DirectGuest
            || self.binding.host_tenant_id <= 0
            || self.binding.guest_id <= 0
            || self.binding.session_generation <= 0
        {
            return Err(Denied);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Action {
    Read,
    Comment,
    Admin,
    MemberOnly,
    Billing,
    Directory,
    Compliance,
}

/// Classify the operation at the server dispatch site.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ResourceScope<'a> {
    pub binding: SessionBinding,
    pub resource_id: &'a str,
    pub action: Action,
}

/// Independently resolved live authorization for one exact operation.
pub struct ResourceGrant<'a> {
    pub scope: ResourceScope<'a>,
    pub granted: bool,
}

/// Uniform refusal, including missing grants and unknown resources.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

pub struct GuestSessionScopeGuard {
    binding: SessionBinding,
    issued_at_secs: i64,
    expires_at_secs: i64,
    allowed: HashSet<String>,
    terminal: bool,
}

impl fmt::Debug for GuestSessionScopeGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestSessionScopeGuard")
            .finish_non_exhaustive()
    }
}

fn valid_resource_id(id: &str) -> bool {
    (1..=MAX_RESOURCE_ID_BYTES).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic())
}

impl GuestSessionScopeGuard {
    /// Supply only grants scoped to this authenticated session. A list sets
    /// an upper bound on access and cannot confer a permission on its own.
    pub fn new(
        session: GuestSession,
        allowed_resource_ids: &[&str],
        now_secs: i64,
    ) -> Result<Self, Denied> {
        session.require_direct_user()?;
        if session.status != GuestStatus::Active
            || now_secs < 0
            || now_secs >= session.expires_at_secs
            || session.expires_at_secs > MAX_UTC_SECS
            || !(1..=MAX_RESOURCES).contains(&allowed_resource_ids.len())
            || !allowed_resource_ids.iter().all(|id| valid_resource_id(id))
        {
            return Err(Denied);
        }
        let mut allowed = HashSet::new();
        allowed
            .try_reserve(allowed_resource_ids.len())
            .map_err(|_| Denied)?;
        for id in allowed_resource_ids {
            let mut owned = String::new();
            owned.try_reserve_exact(id.len()).map_err(|_| Denied)?;
            owned.push_str(id);
            if !allowed.insert(owned) {
                return Err(Denied);
            }
        }
        Ok(Self {
            binding: session.binding,
            issued_at_secs: now_secs,
            expires_at_secs: session.expires_at_secs,
            allowed,
            terminal: false,
        })
    }

    /// Use fresh server facts on every dispatch. Return None from the lookup
    /// if the current resource, entitlement or permission cannot be verified.
    pub fn authorize<'a>(
        &mut self,
        current: GuestSession,
        request: ResourceScope<'_>,
        now_secs: i64,
        resolve_grant: impl FnOnce() -> Option<ResourceGrant<'a>>,
    ) -> Result<(), Denied> {
        if self.terminal || current.binding != self.binding {
            return Err(Denied);
        }
        // Lifecycle evidence belongs to the whole session, even on a bad
        // clock, malformed target or forbidden operation. Once the binding
        // matches, the committed status is independent of caller eligibility.
        let valid_deadline = (0..=MAX_UTC_SECS).contains(&current.expires_at_secs);
        if valid_deadline {
            self.expires_at_secs = self.expires_at_secs.min(current.expires_at_secs);
        }
        if matches!(
            current.status,
            GuestStatus::Revoked | GuestStatus::Disabled | GuestStatus::Expired
        ) || now_secs >= self.expires_at_secs
        {
            self.terminal = true;
            return Err(Denied);
        }
        current.require_direct_user()?;
        if now_secs < self.issued_at_secs
            || !valid_deadline
            || current.status != GuestStatus::Active
            || request.binding != self.binding
            || !matches!(request.action, Action::Read | Action::Comment)
            || !valid_resource_id(request.resource_id)
            || !self.allowed.contains(request.resource_id)
        {
            return Err(Denied);
        }
        let grant = resolve_grant().ok_or(Denied)?;
        if !grant.granted || grant.scope != request {
            return Err(Denied);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: SessionBinding = SessionBinding {
        host_tenant_id: 17,
        guest_id: 29,
        session_generation: 3,
    };
    const SESSION: GuestSession = GuestSession {
        binding: BINDING,
        origin: Origin::DirectGuest,
        status: GuestStatus::Active,
        expires_at_secs: 100,
    };
    const READ: ResourceScope<'static> = ResourceScope {
        binding: BINDING,
        resource_id: "doc:A",
        action: Action::Read,
    };
    const COMMENT: ResourceScope<'static> = ResourceScope {
        resource_id: "doc:B",
        action: Action::Comment,
        ..READ
    };

    fn guard() -> GuestSessionScopeGuard {
        GuestSessionScopeGuard::new(SESSION, &["doc:A", "doc:B"], 10).unwrap()
    }

    fn allow(scope: ResourceScope<'_>) -> Option<ResourceGrant<'_>> {
        Some(ResourceGrant {
            scope,
            granted: true,
        })
    }

    fn no_lookup() -> Option<ResourceGrant<'static>> {
        panic!("unexpected grant lookup")
    }

    #[test]
    fn requires_a_fresh_grant_for_the_exact_action_and_resource() {
        let mut guard = guard();
        for request in [READ, COMMENT] {
            assert_eq!(
                guard.authorize(SESSION, request, 10, || allow(request)),
                Ok(())
            );
            assert_eq!(guard.authorize(SESSION, request, 11, || None), Err(Denied));
            assert_eq!(
                guard.authorize(SESSION, request, 12, || Some(ResourceGrant {
                    scope: request,
                    granted: false,
                })),
                Err(Denied)
            );
        }
        for grant in [
            ResourceScope {
                resource_id: "doc:B",
                ..READ
            },
            ResourceScope {
                action: Action::Comment,
                ..READ
            },
        ] {
            assert_eq!(
                guard.authorize(SESSION, READ, 13, || allow(grant)),
                Err(Denied)
            );
        }
        for resource_id in ["doc:a", "doc:", "doc:A/child", "*"] {
            let request = ResourceScope {
                resource_id,
                ..READ
            };
            assert_eq!(
                guard.authorize(SESSION, request, 14, no_lookup),
                Err(Denied)
            );
        }
    }

    #[test]
    fn privileged_operations_cannot_be_granted() {
        let mut guard = guard();
        for action in [
            Action::Admin,
            Action::MemberOnly,
            Action::Billing,
            Action::Directory,
            Action::Compliance,
        ] {
            let request = ResourceScope { action, ..READ };
            assert_eq!(
                guard.authorize(SESSION, request, 11, || allow(request)),
                Err(Denied)
            );
            assert_eq!(
                guard.authorize(SESSION, request, 11, no_lookup),
                Err(Denied)
            );
        }
    }

    #[test]
    fn foreign_sessions_cannot_use_or_revoke_the_guard() {
        let mut guard = guard();
        for binding in [
            SessionBinding {
                host_tenant_id: 18,
                ..BINDING
            },
            SessionBinding {
                guest_id: 30,
                ..BINDING
            },
            SessionBinding {
                session_generation: 2,
                ..BINDING
            },
            SessionBinding {
                session_generation: 4,
                ..BINDING
            },
        ] {
            let other = ResourceScope { binding, ..READ };
            let foreign = GuestSession { binding, ..SESSION };
            assert_eq!(guard.authorize(foreign, READ, 11, no_lookup), Err(Denied));
            assert_eq!(guard.authorize(SESSION, other, 11, no_lookup), Err(Denied));
            assert_eq!(
                guard.authorize(SESSION, READ, 11, || allow(other)),
                Err(Denied)
            );
            let revoked = GuestSession {
                status: GuestStatus::Revoked,
                ..foreign
            };
            assert_eq!(guard.authorize(revoked, other, 100, no_lookup), Err(Denied));
            assert_eq!(guard.authorize(SESSION, READ, 12, || allow(READ)), Ok(()));
        }
    }

    #[test]
    fn terminal_status_survives_invalid_clock_policy_and_active_replay() {
        for status in [
            GuestStatus::Revoked,
            GuestStatus::Expired,
            GuestStatus::Disabled,
        ] {
            let mut guard = guard();
            let terminal = GuestSession {
                status,
                expires_at_secs: i64::MAX,
                ..SESSION
            };
            let invalid = ResourceScope {
                action: Action::Admin,
                resource_id: "",
                ..READ
            };
            assert_eq!(
                guard.authorize(terminal, invalid, -1, no_lookup),
                Err(Denied)
            );
            assert!(guard.terminal);
            assert_eq!(guard.authorize(SESSION, READ, -1, no_lookup), Err(Denied));
            assert_eq!(
                guard.authorize(SESSION, COMMENT, 11, no_lookup),
                Err(Denied)
            );
        }
    }

    #[test]
    fn denied_action_cannot_hide_a_shorter_session_deadline() {
        let mut guard = guard();
        let shortened = GuestSession {
            expires_at_secs: 80,
            ..SESSION
        };
        let forbidden = ResourceScope {
            action: Action::Admin,
            ..READ
        };
        assert_eq!(
            guard.authorize(shortened, forbidden, 78, no_lookup),
            Err(Denied)
        );
        assert_eq!(guard.authorize(SESSION, READ, 79, || allow(READ)), Ok(()));
        assert_eq!(
            guard.authorize(SESSION, COMMENT, 80, no_lookup),
            Err(Denied)
        );
        assert_eq!(guard.authorize(SESSION, READ, 79, no_lookup), Err(Denied));
    }

    #[test]
    fn earlier_deadline_is_exclusive_and_rollback_cannot_reopen_access() {
        for (expires_at_secs, deadline) in [(80, 80), (200, 100)] {
            let mut guard = guard();
            let live = GuestSession {
                expires_at_secs,
                ..SESSION
            };
            assert_eq!(
                guard.authorize(live, READ, deadline - 1, || allow(READ)),
                Ok(())
            );
            assert_eq!(
                guard.authorize(live, READ, deadline, no_lookup),
                Err(Denied)
            );
            assert_eq!(
                guard.authorize(SESSION, COMMENT, 20, no_lookup),
                Err(Denied)
            );
        }
    }

    #[test]
    fn rejects_invalid_sessions_before_issuance_or_grant_lookup() {
        let new = |session, now| GuestSessionScopeGuard::new(session, &["doc:A"], now);
        for binding in [
            SessionBinding {
                host_tenant_id: 0,
                ..BINDING
            },
            SessionBinding {
                guest_id: -1,
                ..BINDING
            },
            SessionBinding {
                session_generation: 0,
                ..BINDING
            },
        ] {
            assert!(new(GuestSession { binding, ..SESSION }, 10).is_err());
        }
        let mut guard = guard();
        for origin in [Origin::Member, Origin::Impersonation, Origin::Agent] {
            let invalid = GuestSession { origin, ..SESSION };
            assert!(new(invalid, 10).is_err());
            assert_eq!(guard.authorize(invalid, READ, 12, no_lookup), Err(Denied));
        }
        for invalid in [
            GuestSession {
                status: GuestStatus::Invited,
                ..SESSION
            },
            GuestSession {
                expires_at_secs: i64::MAX,
                ..SESSION
            },
            GuestSession {
                expires_at_secs: -1,
                ..SESSION
            },
        ] {
            assert!(new(invalid, 10).is_err());
            assert_eq!(guard.authorize(invalid, READ, 12, no_lookup), Err(Denied));
        }
        for now in [-1, 100, i64::MAX] {
            assert!(new(SESSION, now).is_err());
        }
        for now in [i64::MIN, -1, 9] {
            assert_eq!(guard.authorize(SESSION, READ, now, no_lookup), Err(Denied));
        }
        assert_eq!(guard.authorize(SESSION, READ, 12, || allow(READ)), Ok(()));
    }

    #[test]
    fn validates_resource_bytes_on_both_paths() {
        let mut guard = guard();
        let too_long = "x".repeat(MAX_RESOURCE_ID_BYTES + 1);
        for resource_id in [
            "",
            " ",
            "a b",
            "a\t",
            "\0",
            "a\r\n",
            "\x7f",
            "a\u{85}",
            "é",
            "a\u{034f}",
            "a\u{115f}",
            "a\u{1160}",
            "a\u{3164}",
            "a\u{ffa0}",
            "a\u{200b}",
            "a\u{202e}",
            "a\u{2066}",
            "a\u{fe00}",
            "a\u{fe0f}",
            "a\u{e0100}",
            "a\u{e0fff}",
            &too_long,
        ] {
            assert!(GuestSessionScopeGuard::new(SESSION, &["doc:A", resource_id], 10).is_err());
            let request = ResourceScope {
                resource_id,
                ..READ
            };
            assert_eq!(
                guard.authorize(SESSION, request, 10, no_lookup),
                Err(Denied)
            );
        }
    }

    #[test]
    fn capacity_is_exact_and_diagnostics_are_opaque() {
        let new = |ids: &[&str]| GuestSessionScopeGuard::new(SESSION, ids, 10);
        assert!(new(&[]).is_err());
        assert!(new(&["doc:A", "doc:A"]).is_err());
        let longest = "x".repeat(MAX_RESOURCE_ID_BYTES);
        let ids: Vec<_> = (1..MAX_RESOURCES).map(|i| i.to_string()).collect();
        let mut resources: Vec<_> = ids.iter().map(String::as_str).collect();
        resources.push(&longest);
        let mut guard = new(&resources).unwrap();
        let request = ResourceScope {
            resource_id: &longest,
            ..READ
        };
        assert_eq!(
            guard.authorize(SESSION, request, 10, || allow(request)),
            Ok(())
        );
        resources.push("extra");
        assert!(new(&resources).is_err());
        let private = "private-resource@example.invalid";
        let mut guard = new(&[private]).unwrap();
        let request = ResourceScope {
            resource_id: private,
            ..READ
        };
        let denial = guard.authorize(SESSION, request, 10, || None).unwrap_err();
        assert_eq!(
            format!("{guard:?} {denial:?}"),
            "GuestSessionScopeGuard { .. } Denied"
        );
    }
}
