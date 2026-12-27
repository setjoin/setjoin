#![forbid(unsafe_code)]

//! Public, process-local boundaries from consent registration to grant use.
//! Replay here concerns revoked grant generations and pinned MCP sessions.

use setjoin_agent::{
    agent_grant_scope_cap_guard::{
        Access, Actor, AgentGrantScopeCapGuard, Denied, Origin, Policy, Request,
    },
    agent_oauth_consent_guard as consent, agent_tool_scope_pin_guard as tool, oauth,
};
use setjoin_contracts::ids::{ActorId, Generation};

const OWNER: Actor = Actor {
    tenant_id: 7,
    id: 11,
    origin: Origin::DirectUser,
    eligible: true,
};
const AGENT: Actor = Actor {
    id: 23,
    origin: Origin::Agent,
    ..OWNER
};
const READ: &str = "mail:read";
const ACT: &str = "mail:act";
const REQUESTED: &[&str] = &[READ, ACT];
const APPROVED: Request<'static> = Request {
    scopes: &[READ],
    ttl_seconds: 120,
    depth: 1,
};

fn grants() -> AgentGrantScopeCapGuard {
    let policy = Policy {
        allowed_scopes: REQUESTED,
        max_ttl_seconds: 120,
        max_active_per_user: 1,
        max_active_per_tenant: 1,
    };
    AgentGrantScopeCapGuard::new(OWNER.tenant_id, policy, 0).unwrap()
}

fn issue_read(guard: &mut AgentGrantScopeCapGuard, now: i64) -> Access<'static> {
    let binding = guard.issue(OWNER, AGENT, REQUESTED, APPROVED, now).unwrap();
    Access {
        agent: AGENT,
        binding,
        depth: 1,
        // Even a broader live permission set cannot widen the issued grant.
        effective_scopes: REQUESTED,
    }
}

#[test]
fn oauth_registration_rejects_privileged_scopes_and_pins_revocation_to_one_user() {
    use consent::{AgentOAuthConsentGuard, Binding, Denial, Fence, Live, Registration};

    let binding = Binding {
        tenant_id: OWNER.tenant_id,
        agent_id: "mail-assistant",
        user_id: ActorId::new(OWNER.id).unwrap(),
        generation: Generation(1),
    };
    let other = Binding {
        user_id: ActorId::new(12).unwrap(),
        ..binding
    };
    let ceiling = consent::Policy {
        allowed_scopes: REQUESTED,
        max_ttl_seconds: 120,
    };
    for allowed_scopes in [&[READ, "users.impersonate"], &[READ, "mail:*"]] {
        let invalid = Registration {
            binding,
            ceiling: consent::Policy {
                allowed_scopes,
                ..ceiling
            },
        };
        assert!(matches!(
            AgentOAuthConsentGuard::new(binding.tenant_id, &[invalid]),
            Err(Denial::InvalidPolicy)
        ));
    }

    let roster = [binding, other].map(|binding| Registration { binding, ceiling });
    let mut guard = AgentOAuthConsentGuard::new(binding.tenant_id, &roster).unwrap();
    let live = Live {
        binding,
        eligible: true,
        fence: None,
        policy: ceiling,
    };
    let revoked = Live {
        fence: Some(Fence::Revoked),
        ..live
    };
    let stale = Binding {
        generation: Generation(2),
        ..binding
    };
    assert_eq!(
        guard.observe(Live {
            binding: stale,
            ..revoked
        }),
        Err(Denial::WrongBinding)
    );
    assert_eq!(guard.observe(live), Ok(()));
    assert_eq!(guard.observe(revoked), Err(Denial::Fenced(Fence::Revoked)));
    assert_eq!(guard.observe(live), Err(Denial::Fenced(Fence::Revoked)));
    assert_eq!(
        guard.observe(Live {
            binding: other,
            ..live
        }),
        Ok(())
    );
}

#[test]
fn narrowed_consent_cannot_be_widened_or_replayed_at_session_registration() {
    let mut sessions = tool::AgentToolScopePinGuard::new(OWNER.tenant_id).unwrap();
    let grant = tool::Grant {
        binding: tool::Binding {
            tenant_id: OWNER.tenant_id,
            agent_id: "mail-assistant",
            session_id: 31,
            generation: Generation(1),
        },
        owner: ActorId::new(OWNER.id).unwrap(),
        grant_id: "a10401d3-c221-42ec-a1d5-feb34979c9d1",
        requested_scopes: REQUESTED,
        granted_scopes: APPROVED.scopes,
        policy: tool::Policy {
            window_ms: 1000,
            max_calls: 5,
            max_argument_bytes: 512,
        },
    };
    for granted_scopes in [&[][..], &[READ, "drive:read"], &[READ, READ]] {
        assert_eq!(
            sessions.register(tool::Grant {
                granted_scopes,
                ..grant
            }),
            Err(tool::Denial::Forbidden)
        );
    }
    assert_eq!(sessions.register(grant), Ok(()));
    assert_eq!(
        sessions.register(tool::Grant {
            granted_scopes: REQUESTED,
            ..grant
        }),
        Err(tool::Denial::WrongBinding)
    );
    let live = tool::Live {
        binding: grant.binding,
        eligible: true,
        revoked: true,
        killed: false,
        policy: grant.policy,
    };
    assert_eq!(sessions.observe(live), Err(tool::Denial::Revoked));
    assert_eq!(sessions.register(grant), Err(tool::Denial::WrongBinding));
    assert_eq!(
        sessions.observe(tool::Live {
            revoked: false,
            ..live
        }),
        Err(tool::Denial::Revoked)
    );
}

#[test]
fn tenant_user_and_issued_scope_ceilings_apply_independently() {
    let mut guard = grants();
    let mixed = &[READ, "drive:read"];
    for (delegable, scopes) in [
        (mixed.as_slice(), mixed.as_slice()),
        (APPROVED.scopes, REQUESTED),
    ] {
        assert!(matches!(
            guard.issue(OWNER, AGENT, delegable, Request { scopes, ..APPROVED }, 10),
            Err(Denied)
        ));
    }
    // Neither rejected request consumed the single available grant slot.
    let access = issue_read(&mut guard, 10);
    assert_eq!(guard.authorize(access, READ, 11), Ok(()));
    assert_eq!(guard.authorize(access, ACT, 12), Err(Denied));
    let restricted = Access {
        effective_scopes: &[ACT],
        ..access
    };
    assert_eq!(guard.authorize(restricted, READ, 13), Err(Denied));
}

#[test]
fn revoked_binding_cannot_replay_against_a_replacement_for_the_same_agent() {
    let mut guard = grants();
    let old = issue_read(&mut guard, 10);
    assert_eq!(guard.authorize(old, READ, 11), Ok(()));
    assert_eq!(guard.revoke(OWNER, old.binding), Ok(()));
    assert_eq!(guard.authorize(old, READ, 12), Err(Denied));

    let fresh = issue_read(&mut guard, 13);
    assert!(fresh.binding.generation > old.binding.generation);
    assert_eq!(guard.authorize(old, READ, 14), Err(Denied));
    assert_eq!(guard.revoke(OWNER, old.binding), Ok(()));
    assert_eq!(guard.authorize(fresh, READ, 14), Ok(()));
}

#[test]
fn impersonation_cannot_issue_use_or_revoke_even_with_matching_ids() {
    let mut guard = grants();
    let impersonator = Actor {
        origin: Origin::Impersonation,
        ..OWNER
    };
    assert!(matches!(
        guard.issue(impersonator, AGENT, REQUESTED, APPROVED, 10),
        Err(Denied)
    ));
    let access = issue_read(&mut guard, 10);
    let disguised = Access {
        agent: Actor {
            origin: Origin::Impersonation,
            ..AGENT
        },
        ..access
    };
    assert_eq!(guard.authorize(disguised, READ, 11), Err(Denied));
    assert_eq!(guard.revoke(impersonator, access.binding), Err(Denied));
    assert_eq!(guard.authorize(access, READ, 12), Ok(()));
}

#[test]
fn oauth_rejects_actor_and_subject_token_passthrough() {
    let code = ("grant_type".to_owned(), "authorization_code".to_owned());
    assert!(oauth::check_no_token_passthrough(std::slice::from_ref(&code)).is_ok());
    for key in ["actor_token", "subject_token"] {
        let pairs = [code.clone(), (key.to_owned(), "external".to_owned())];
        let error = oauth::check_no_token_passthrough(&pairs).unwrap_err();
        assert_eq!((error.status, error.error), (400, "invalid_request"));
    }
}
