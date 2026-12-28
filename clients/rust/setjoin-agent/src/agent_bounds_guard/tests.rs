use super::*;

const BINDING: Binding = Binding {
    tenant_id: 11,
    owner_id: 22,
    agent_id: 33,
    run_id: 44,
    generation: 55,
};
const HOST: &str = "review.example";
const LIVE: Live = Live {
    binding: BINDING,
    state: GrantState::Active,
    now: 100,
};

fn policy() -> Policy<'static> {
    Policy {
        binding: BINDING,
        tools: &["mail_search", "mail_send", "drive_share"],
        hosts: &[HOST],
        max_commands: 3,
        max_egress_bytes: 12,
        expires_at: 10_000,
    }
}

fn guard() -> AgentBoundsGuard<'static> {
    start().0
}

fn start() -> (AgentBoundsGuard<'static>, OwnerReview) {
    AgentBoundsGuard::start(policy()).unwrap()
}

fn approved(run: &mut AgentBoundsGuard<'_>, owner: &OwnerReview) -> Pending<'static> {
    owner
        .approve(BINDING, run.prepare(LIVE, external()).unwrap())
        .unwrap()
}

fn external() -> Command<'static> {
    Command {
        binding: BINDING,
        tool: "mail_search",
        destination: Destination::External { host: HOST },
        payload: b"sample",
    }
}

fn local() -> Command<'static> {
    Command {
        destination: Destination::Local,
        ..external()
    }
}

fn variants(value: i64) -> [Binding; 5] {
    [
        Binding {
            tenant_id: value,
            ..BINDING
        },
        Binding {
            owner_id: value,
            ..BINDING
        },
        Binding {
            agent_id: value,
            ..BINDING
        },
        Binding {
            run_id: value,
            ..BINDING
        },
        Binding {
            generation: value,
            ..BINDING
        },
    ]
}

fn invalid(policy: Policy<'_>) {
    assert_eq!(
        AgentBoundsGuard::start(policy).unwrap_err(),
        Denial::InvalidPolicy
    );
}

fn never(_: &Command<'_>, _: &Revocation) {
    panic!("denied command reached the executor");
}

#[test]
fn all_identity_components_are_positive_and_match_at_every_boundary() {
    for value in [i64::MIN, -1, 0, 1, i64::MAX] {
        for binding in variants(value) {
            if value <= 0 {
                invalid(Policy {
                    binding,
                    ..policy()
                });
            }
            let (mut guard, owner) = start();
            let other = Live { binding, ..LIVE };
            let command = Command {
                binding,
                ..external()
            };
            assert_eq!(
                guard.prepare(LIVE, command).unwrap_err(),
                Denial::WrongBinding
            );
            assert_eq!(
                guard.prepare(other, local()).unwrap_err(),
                Denial::WrongBinding
            );
            let pending = guard.prepare(LIVE, external()).unwrap();
            assert_eq!(
                owner.approve(binding, pending).unwrap_err(),
                Denial::WrongBinding
            );
            let pending = approved(&mut guard, &owner);
            assert_eq!(
                guard.dispatch(other, pending, never),
                Err(Denial::WrongBinding)
            );
            assert_eq!(
                guard.revocation().revoke(binding),
                Err(Denial::WrongBinding)
            );
            assert_eq!(guard.observe(LIVE), Ok(()));
        }
    }
}

#[test]
fn require_a_closed_catalog_and_an_exact_policy_subset() {
    invalid(Policy {
        tools: &[],
        ..policy()
    });
    invalid(Policy {
        tools: &["mail_search", "mail_search"],
        ..policy()
    });
    let mut guard = guard();
    for tool in [
        "",
        "*",
        "shell",
        "mail_*",
        "mail search",
        "MAIL_SEARCH",
        "mail_search ",
        "mail_search\n",
        "mail_search\0",
        "mail_search\u{200b}",
        "mail_search;other",
    ] {
        invalid(Policy {
            tools: &[tool],
            ..policy()
        });
        let command = Command { tool, ..external() };
        assert_eq!(
            guard.prepare(LIVE, command).unwrap_err(),
            Denial::ToolDenied
        );
    }
    let valid_but_unlisted = Command {
        tool: "drive_search",
        ..local()
    };
    assert_eq!(
        guard.prepare(LIVE, valid_but_unlisted).unwrap_err(),
        Denial::ToolDenied
    );
}

#[test]
fn catalog_tracks_the_bundled_reference_and_high_impact_tools_cannot_claim_locality() {
    let tools = [LOCAL_TOOLS, REVIEWED_TOOLS].concat();
    assert_eq!(tools.len(), 20);
    let (mut guard, _owner) = AgentBoundsGuard::start(Policy {
        tools: &tools,
        ..policy()
    })
    .unwrap();
    for &tool in &tools {
        assert!(crate::skill::BUNDLED_SKILL_MD.contains(&format!("`{tool}`")));
        let result = guard.prepare(LIVE, Command { tool, ..local() });
        if REVIEWED_TOOLS.contains(&tool) {
            assert_eq!(result.unwrap_err(), Denial::HostDenied);
        } else {
            assert!(result.is_ok());
        }
        let pending = guard.prepare(LIVE, Command { tool, ..external() }).unwrap();
        assert_eq!(
            guard.dispatch(LIVE, pending, never),
            Err(Denial::ApprovalRequired)
        );
    }
}

#[test]
fn deny_ambiguous_hosts_in_policy_and_commands() {
    let mut guard = guard();
    for host in [
        "",
        "*",
        "*.example",
        "localhost",
        "service.localhost",
        "service.internal",
        "service.local",
        "service.lan",
        "service.localdomain",
        "service.home.arpa",
        "Review.example",
        "review.example.",
        ".example",
        "review..example",
        "-review.example",
        "review-.example",
        "review_example.org",
        "review.example ",
        "review.example:443",
        "https://review.example",
        "review.example/other",
        "review.example\\other",
        "review.example?query",
        "review.example#part",
        "review.example@other.example",
        "review%2eexample",
        "review.example\n",
        "review.example\0",
        "review\u{3002}example",
        "192.0.2.1",
        "[2001:db8::1]",
        "0xc0000201",
        "192.0x201",
    ] {
        invalid(Policy {
            hosts: &[HOST, host],
            ..policy()
        });
        let command = Command {
            destination: Destination::External { host },
            ..external()
        };
        assert_eq!(
            guard.prepare(LIVE, command).unwrap_err(),
            Denial::HostDenied
        );
    }
    for host in [
        "sub.review.example",
        "review.example.other",
        "other.example",
    ] {
        let command = Command {
            destination: Destination::External { host },
            ..external()
        };
        assert_eq!(
            guard.prepare(LIVE, command).unwrap_err(),
            Denial::HostDenied
        );
    }
    invalid(Policy {
        hosts: &[HOST, HOST],
        ..policy()
    });
}

#[test]
fn exact_domain_and_host_count_limits() {
    let label = "a".repeat(63);
    let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
    assert_eq!(longest.len(), 253);
    assert!(valid_host(&longest));
    assert!(!valid_host(&format!("{longest}a")));
    assert!(!valid_host(&format!("{label}a.example")));
    let names: Vec<_> = (0..=MAX_HOSTS).map(|i| format!("h{i}.example")).collect();
    let hosts: Vec<_> = names.iter().map(String::as_str).collect();
    invalid(Policy {
        hosts: &hosts,
        ..policy()
    });
    assert!(AgentBoundsGuard::start(Policy {
        hosts: &hosts[..MAX_HOSTS],
        ..policy()
    })
    .is_ok());
}

#[test]
fn zero_egress_is_local_only_and_all_limits_are_bounded() {
    invalid(Policy {
        expires_at: 0,
        ..policy()
    });
    invalid(Policy {
        max_commands: 0,
        ..policy()
    });
    invalid(Policy {
        max_commands: MAX_COMMANDS + 1,
        ..policy()
    });
    invalid(Policy {
        max_egress_bytes: usize::MAX,
        ..policy()
    });
    invalid(Policy {
        max_egress_bytes: 0,
        ..policy()
    });
    invalid(Policy {
        hosts: &[],
        ..policy()
    });
    let (mut guard, _owner) = AgentBoundsGuard::start(Policy {
        hosts: &[],
        max_egress_bytes: 0,
        max_commands: MAX_COMMANDS,
        ..policy()
    })
    .unwrap();
    assert_eq!(
        guard.prepare(LIVE, external()).unwrap_err(),
        Denial::HostDenied
    );
    let pending = guard.prepare(LIVE, local()).unwrap();
    assert_eq!(
        guard.dispatch(LIVE, pending, |cmd, _| cmd.tool == "mail_search"),
        Ok(true)
    );
}

#[test]
fn only_the_exact_reviewed_command_can_be_dispatched_once() {
    let (mut first, owner) = start();
    let (mut other, other_owner) = start();
    let preview = first.prepare(LIVE, external()).unwrap();
    assert_eq!(
        other_owner.approve(BINDING, preview).unwrap_err(),
        Denial::WrongBinding
    );
    let pending = approved(&mut first, &owner);
    assert_eq!(
        other.dispatch(LIVE, pending, never),
        Err(Denial::WrongBinding)
    );
    let pending = first.prepare(LIVE, external()).unwrap();
    assert_eq!(pending.command().payload, b"sample");
    let approved = owner.approve(BINDING, pending).unwrap();
    let result = first.dispatch(LIVE, approved, |command, stop| {
        assert_eq!(stop.check(), Ok(()));
        assert_eq!(command.binding, BINDING);
        assert_eq!(command.tool, "mail_search");
        assert_eq!(command.destination, Destination::External { host: HOST });
        assert_eq!(command.payload, b"sample");
        7
    });
    assert_eq!(result, Ok(7));
    let fresh = first.prepare(LIVE, external()).unwrap();
    assert_eq!(
        first.dispatch(LIVE, fresh, never),
        Err(Denial::ApprovalRequired)
    );
}

#[test]
fn exclusive_review_and_grant_expiry_and_clock_failures() {
    let (mut run, owner) = start();
    let deadline = LIVE.now + REVIEW_SECONDS;
    let expired = approved(&mut run, &owner);
    let current = approved(&mut run, &owner);
    let before = Live {
        now: deadline - 1,
        ..LIVE
    };
    assert_eq!(run.dispatch(before, current, |_, _| ()), Ok(()));
    assert_eq!(
        run.dispatch(
            Live {
                now: deadline,
                ..LIVE
            },
            expired,
            never
        ),
        Err(Denial::Expired)
    );
    let expires = policy().expires_at;
    let pending = run
        .prepare(
            Live {
                now: expires - 1,
                ..LIVE
            },
            local(),
        )
        .unwrap();
    assert_eq!(
        run.dispatch(
            Live {
                now: expires,
                ..LIVE
            },
            pending,
            never
        ),
        Err(Denial::Expired)
    );
    assert_eq!(run.observe(LIVE), Err(Denial::Stopped));

    for now in [-1, 0, LIVE.now - 1] {
        let mut run = guard();
        run.observe(LIVE).unwrap();
        assert_eq!(run.observe(Live { now, ..LIVE }), Err(Denial::InvalidTime));
        assert_eq!(run.observe(LIVE), Err(Denial::Stopped));
    }
    let (mut run, _owner) = AgentBoundsGuard::start(Policy {
        expires_at: i64::MAX,
        ..policy()
    })
    .unwrap();
    let late = Live {
        now: i64::MAX - 1,
        ..LIVE
    };
    assert_eq!(run.prepare(late, local()).unwrap_err(), Denial::InvalidTime);
}

#[test]
fn empty_and_oversized_payloads_do_not_consume_the_last_command() {
    let (mut run, owner) = AgentBoundsGuard::start(Policy {
        max_commands: 1,
        max_egress_bytes: MAX_PAYLOAD_BYTES,
        ..policy()
    })
    .unwrap();
    let bytes = vec![1; MAX_PAYLOAD_BYTES + 1];
    for payload in [&bytes[..0], &bytes[..]] {
        let command = Command {
            payload,
            ..external()
        };
        assert_eq!(
            run.prepare(LIVE, command).unwrap_err(),
            Denial::InvalidPayload
        );
    }
    let command = Command {
        payload: &bytes[..MAX_PAYLOAD_BYTES],
        ..external()
    };
    let pending = owner
        .approve(BINDING, run.prepare(LIVE, command).unwrap())
        .unwrap();
    let queued = run.prepare(LIVE, local()).unwrap();
    assert_eq!(run.dispatch(LIVE, pending, |_, _| ()), Ok(()));
    assert_eq!(
        run.dispatch(LIVE, queued, never),
        Err(Denial::BudgetExceeded)
    );
    assert_eq!(
        run.prepare(LIVE, local()).unwrap_err(),
        Denial::BudgetExceeded
    );
}

#[test]
fn queued_reviews_and_failed_handoffs_cannot_overdraw_egress() {
    let (mut run, owner) = start();
    let queued = approved(&mut run, &owner);
    for _ in 0..2 {
        let pending = approved(&mut run, &owner);
        let failed = run.dispatch(LIVE, pending, |_, _| Err::<(), _>("offline"));
        assert_eq!(failed, Ok(Err("offline")));
    }
    assert_eq!(
        run.dispatch(LIVE, queued, never),
        Err(Denial::BudgetExceeded)
    );
    assert_eq!(
        run.prepare(LIVE, external()).unwrap_err(),
        Denial::BudgetExceeded
    );
    let pending = run.prepare(LIVE, local()).unwrap();
    assert_eq!(run.dispatch(LIVE, pending, |_, _| ()), Ok(()));
}

#[test]
fn terminal_evidence_precedes_command_checks_and_cannot_be_rolled_back() {
    for state in [GrantState::Revoked, GrantState::Disabled] {
        let (mut run, owner) = start();
        let stale = approved(&mut run, &owner);
        let pending = run.prepare(LIVE, external()).unwrap();
        let malformed = Command {
            tool: "",
            ..local()
        };
        let terminal = Live {
            state,
            now: 0,
            ..LIVE
        };
        assert_eq!(
            run.prepare(terminal, malformed).unwrap_err(),
            Denial::Stopped
        );
        assert_eq!(
            owner.approve(BINDING, pending).unwrap_err(),
            Denial::Stopped
        );
        assert_eq!(run.dispatch(LIVE, stale, never), Err(Denial::Stopped));
        assert_eq!(run.prepare(LIVE, local()).unwrap_err(), Denial::Stopped);
    }
}

#[test]
fn revoke_before_or_during_handoff_stops_work_and_discards_late_results() {
    let (mut run, owner) = start();
    let pending = approved(&mut run, &owner);
    let revoked = Live {
        state: GrantState::Revoked,
        ..LIVE
    };
    assert_eq!(run.dispatch(revoked, pending, never), Err(Denial::Stopped));

    let (mut run, owner) = start();
    let listener = run.revocation();
    let queued = run.prepare(LIVE, local()).unwrap();
    let pending = approved(&mut run, &owner);
    let result = run.dispatch(LIVE, pending, |_, stop| {
        listener.revoke(BINDING).unwrap();
        assert_eq!(stop.check(), Err(Denial::Stopped));
        "late result"
    });
    assert_eq!(result, Err(Denial::Stopped));
    assert_eq!(run.dispatch(LIVE, queued, never), Err(Denial::Stopped));
    let retired = guard().revocation();
    assert_eq!(retired.check(), Err(Denial::Stopped));
}

#[test]
fn debug_never_exposes_bound_identifiers_host_tool_or_payload() {
    let (mut run, owner) = start();
    let pending = run.prepare(LIVE, external()).unwrap();
    for value in [
        &BINDING as &dyn fmt::Debug,
        &policy(),
        &LIVE,
        &run,
        &run.revocation(),
        &owner,
        &pending,
        pending.command(),
        &pending.command().destination,
    ] {
        assert_eq!(format!("{value:?}"), "[redacted]");
    }
}
