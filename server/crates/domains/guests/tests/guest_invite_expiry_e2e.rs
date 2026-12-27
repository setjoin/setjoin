#![forbid(unsafe_code)]

use setjoin_contracts::ids::Generation;
use setjoin_guests::guest_invite_expiry_guard::MAX_TTL_SECS;
use setjoin_guests::guest_redeem_domain_pin_guard::{
    Binding, Denial, GuestRedeemDomainPinGuard, Invite, Policy,
};
use setjoin_guests::guest_session_scope_guard::{
    Action, Denied, GuestSession, GuestSessionScopeGuard, GuestStatus, Origin, ResourceGrant,
    ResourceScope, SessionBinding,
};
use sha2::{Digest, Sha256};

// Principal minting requires the live authorization service. Compile the
// production guard with a direct administrator fixture for issuance only.
extern crate self as setjoin_authz;
#[path = "../src/guest_invite_expiry_guard.rs"]
mod expiry;

mod principals {
    use setjoin_contracts::ids::{ActorId, Generation};

    pub struct UserPrincipal(pub ActorId);
    pub type AdminPrincipal = UserPrincipal;

    impl UserPrincipal {
        pub fn user(&self) -> ActorId {
            self.0
        }
        pub fn actor(&self) -> ActorId {
            self.0
        }
        pub fn generation(&self) -> Generation {
            Generation(3)
        }
        pub fn is_guest(&self) -> bool {
            false
        }
        pub fn impersonator(&self) -> Option<ActorId> {
            None
        }
        pub fn agent_grant_id(&self) -> Option<&str> {
            None
        }
        pub fn enforced_domain_scope(&self) -> Option<i64> {
            Some(7)
        }
        pub fn require_permission(&self, key: &str) -> Result<(), ()> {
            (key == "guests.manage").then_some(()).ok_or(())
        }
    }
}

#[test]
fn redemption_is_single_use_and_expires_at_the_issued_deadline() {
    use expiry::{GuestInviteExpiryGuard, GuestReach, Inviter, LiveInvite, TenantPolicy};
    use setjoin_contracts::ids::ActorId;

    let principal = principals::UserPrincipal(ActorId::new(9).unwrap());
    let live = LiveInvite {
        binding: expiry::Binding {
            tenant_id: BINDING.tenant_id,
            host_domain_id: 7,
            guest_id: 42,
            invite_id: BINDING.invite_id,
        },
        email: invite().email,
        guest_expires_at: None,
        revoked: false,
    };
    let policy = TenantPolicy {
        tenant_id: BINDING.tenant_id,
        max_ttl_secs: POLICY.max_ttl_secs,
        allowed_domains: POLICY.allowed_domains,
        blocked_domains: POLICY.blocked_domains,
    };
    let token = "Q".repeat(43);
    let issued = || {
        let reach = GuestReach {
            actor: principal.actor(),
            generation: principal.generation(),
            binding: live.binding,
        };
        let inviter = Inviter::authorize(&principal, &principal, reach).unwrap();
        let mut guard = GuestInviteExpiryGuard::new(policy.tenant_id, 1).unwrap();
        let expires_at = guard
            .issue(inviter, live, &policy, 60, &token, 100)
            .unwrap();
        assert_eq!(expires_at, 160);
        (guard, expires_at)
    };

    let (mut guard, end) = issued();
    assert_eq!(guard.redeem(live, &policy, &token, end - 1), Ok(()));
    assert_eq!(
        guard.redeem(live, &policy, &token, end - 1),
        Err(expiry::Denied)
    );
    for offset in [0, 1] {
        let (mut guard, end) = issued();
        assert_eq!(
            guard.redeem(live, &policy, &token, end + offset),
            Err(expiry::Denied)
        );
    }
    let (mut guard, end) = issued();
    let revoked = LiveInvite {
        revoked: true,
        ..live
    };
    assert_eq!(
        guard.redeem(revoked, &policy, &token, end - 1),
        Err(expiry::Denied)
    );
    assert_eq!(
        guard.redeem(live, &policy, &token, end - 1),
        Err(expiry::Denied)
    );
}

const BINDING: Binding = Binding {
    tenant_id: 11,
    invite_id: 23,
    generation: Generation(3),
};
const POLICY: Policy<'static> = Policy {
    binding: BINDING,
    max_ttl_secs: 60,
    allowed_domains: &["partner.example.org"],
    blocked_domains: &[],
};

fn invite() -> Invite<'static> {
    Invite {
        binding: BINDING,
        email: "guest+team@Partner.example.org",
        token_sha256: Sha256::digest([b'Q'; 43]).into(),
        issued_at: 1_800_000_000,
        ttl_secs: 60,
    }
}

#[test]
fn invite_requires_a_valid_mailbox_exact_domain_and_nonzero_digest() {
    assert!(GuestRedeemDomainPinGuard::new(invite(), POLICY).is_ok());
    for email in [
        "guest..team@partner.example.org",
        "guest@@partner.example.org",
        "guest@sub.partner.example.org",
        "guest@partner.example.org.example.com",
    ] {
        let invalid = Invite { email, ..invite() };
        assert_eq!(
            GuestRedeemDomainPinGuard::new(invalid, POLICY).err(),
            Some(Denial::Forbidden),
            "{email}"
        );
    }
    let blocked = Policy {
        blocked_domains: &["example.org"],
        ..POLICY
    };
    assert_eq!(
        GuestRedeemDomainPinGuard::new(invite(), blocked).err(),
        Some(Denial::Forbidden)
    );
    let missing_digest = Invite {
        token_sha256: [0; 32],
        ..invite()
    };
    assert_eq!(
        GuestRedeemDomainPinGuard::new(missing_digest, POLICY).err(),
        Some(Denial::Forbidden)
    );
}

#[test]
fn invite_ttl_must_fit_both_approval_and_seven_day_limit() {
    assert_eq!(MAX_TTL_SECS, 7 * 86_400);
    for ttl_secs in [0, 61] {
        let invalid = Invite {
            ttl_secs,
            ..invite()
        };
        assert_eq!(
            GuestRedeemDomainPinGuard::new(invalid, POLICY).err(),
            Some(Denial::InvalidPolicy)
        );
    }
    let maximum = Policy {
        max_ttl_secs: MAX_TTL_SECS,
        ..POLICY
    };
    let longest = Invite {
        ttl_secs: MAX_TTL_SECS,
        ..invite()
    };
    assert!(GuestRedeemDomainPinGuard::new(longest, maximum).is_ok());
    let excessive = Policy {
        max_ttl_secs: MAX_TTL_SECS + 1,
        ..POLICY
    };
    assert_eq!(
        GuestRedeemDomainPinGuard::new(invite(), excessive).err(),
        Some(Denial::InvalidPolicy)
    );
}

#[test]
fn invite_deadline_must_be_representable_in_utc() {
    const LAST_SECOND: i64 = 253_402_300_799;
    let latest = Invite {
        issued_at: LAST_SECOND - 60,
        ..invite()
    };
    assert!(GuestRedeemDomainPinGuard::new(latest, POLICY).is_ok());
    for issued_at in [-1, LAST_SECOND - 59, i64::MAX] {
        let invalid = Invite {
            issued_at,
            ..invite()
        };
        assert_eq!(
            GuestRedeemDomainPinGuard::new(invalid, POLICY).err(),
            Some(Denial::InvalidTime)
        );
    }
}

#[test]
fn matching_invite_id_and_generation_cannot_reuse_another_tenants_approval() {
    let foreign = Policy {
        binding: Binding {
            tenant_id: 12,
            ..BINDING
        },
        ..POLICY
    };
    assert_eq!(
        GuestRedeemDomainPinGuard::new(invite(), foreign).err(),
        Some(Denial::InvalidPolicy)
    );
    assert!(GuestRedeemDomainPinGuard::new(invite(), POLICY).is_ok());
}

const SESSION: GuestSession = GuestSession {
    binding: SessionBinding {
        host_tenant_id: BINDING.tenant_id,
        guest_id: 42,
        session_generation: 5,
    },
    origin: Origin::DirectGuest,
    status: GuestStatus::Active,
    expires_at_secs: 200,
};
const READ: ResourceScope<'static> = ResourceScope {
    binding: SESSION.binding,
    resource_id: "shared-document",
    action: Action::Read,
};

fn granted(scope: ResourceScope<'static>) -> impl Fn() -> Option<ResourceGrant<'static>> {
    move || {
        Some(ResourceGrant {
            scope,
            granted: true,
        })
    }
}

fn session_guard() -> GuestSessionScopeGuard {
    GuestSessionScopeGuard::new(SESSION, &[READ.resource_id], 100).unwrap()
}

#[test]
fn invited_guest_cannot_start_a_session_and_active_access_ends_at_expiry() {
    let pending = GuestSession {
        status: GuestStatus::Invited,
        ..SESSION
    };
    assert_eq!(
        GuestSessionScopeGuard::new(pending, &[READ.resource_id], 100).err(),
        Some(Denied)
    );
    let mut guard = session_guard();
    assert_eq!(guard.authorize(SESSION, READ, 199, granted(READ)), Ok(()));
    assert_eq!(
        guard.authorize(SESSION, READ, 200, granted(READ)),
        Err(Denied)
    );
    assert_eq!(
        guard.authorize(SESSION, READ, 199, granted(READ)),
        Err(Denied)
    );
}

#[test]
fn a_shortened_guest_deadline_survives_a_stale_session_read() {
    let mut guard = session_guard();
    let shortened = GuestSession {
        expires_at_secs: 150,
        ..SESSION
    };
    assert_eq!(guard.authorize(shortened, READ, 149, granted(READ)), Ok(()));
    assert_eq!(
        guard.authorize(SESSION, READ, 150, granted(READ)),
        Err(Denied)
    );
}

#[test]
fn live_grants_cannot_expand_guest_actions_or_resource_scope() {
    let mut guard = session_guard();
    for action in [
        Action::Admin,
        Action::MemberOnly,
        Action::Billing,
        Action::Directory,
        Action::Compliance,
    ] {
        let scope = ResourceScope { action, ..READ };
        assert_eq!(
            guard.authorize(SESSION, scope, 101, granted(scope)),
            Err(Denied)
        );
    }
    let other = ResourceScope {
        resource_id: "private-document",
        ..READ
    };
    assert_eq!(
        guard.authorize(SESSION, other, 101, granted(other)),
        Err(Denied)
    );
    assert_eq!(guard.authorize(SESSION, READ, 101, || None), Err(Denied));
    for action in [Action::Read, Action::Comment] {
        let scope = ResourceScope { action, ..READ };
        assert_eq!(guard.authorize(SESSION, scope, 101, granted(scope)), Ok(()));
    }
}

#[test]
fn foreign_session_request_or_grant_cannot_authorize_the_same_resource() {
    let mut guard = session_guard();
    let binding = SessionBinding {
        host_tenant_id: 12,
        ..SESSION.binding
    };
    let foreign = GuestSession { binding, ..SESSION };
    let scope = ResourceScope { binding, ..READ };
    assert_eq!(
        guard.authorize(foreign, READ, 101, granted(READ)),
        Err(Denied)
    );
    assert_eq!(
        guard.authorize(SESSION, scope, 101, granted(scope)),
        Err(Denied)
    );
    assert_eq!(
        guard.authorize(SESSION, READ, 101, granted(scope)),
        Err(Denied)
    );
    assert_eq!(guard.authorize(SESSION, READ, 101, granted(READ)), Ok(()));
}
