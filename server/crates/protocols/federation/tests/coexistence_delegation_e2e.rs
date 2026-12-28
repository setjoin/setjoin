//! Hybrid Autodiscover and free/busy delegation across policy snapshots (#1565).

use setjoin_contracts::ids::Generation;
use setjoin_federation::coexistence_delegation::{
    Admission, DelegationGuard, Denial, Operation, Origin, Request, Rule, MAX_HOPS, MAX_RULES,
    MAX_TTL_SECONDS,
};

const TENANT: i64 = 42;
const EPOCH: Generation = Generation(17);
const ISSUED: i64 = 1_800_000_000;
const DISCOVERY: Rule<'static> = Rule {
    domain: "hybrid.example.test",
    operation: Operation::Autodiscover,
    issued_at_utc: ISSUED,
    ttl_seconds: 120,
};
const AVAILABILITY: Rule<'static> = Rule {
    domain: "mail.example.test",
    operation: Operation::FreeBusy,
    ttl_seconds: 30,
    ..DISCOVERY
};

fn snapshot<'a>(rules: &[Rule<'a>]) -> Result<DelegationGuard<'a>, Denial> {
    DelegationGuard::new(TENANT, EPOCH, MAX_HOPS, rules)
}

fn local(rule: Rule<'_>) -> Request<'_> {
    Request {
        tenant_id: TENANT,
        live_revocation_epoch: EPOCH,
        domain: rule.domain,
        operation: rule.operation,
        origin: Origin::Local,
    }
}

#[test]
fn redirects_share_the_hop_budget_and_shortest_deadline() -> Result<(), Denial> {
    let relay = Rule {
        domain: DISCOVERY.domain,
        ttl_seconds: 90,
        ..AVAILABILITY
    };
    let policy = snapshot(&[DISCOVERY, AVAILABILITY, relay])?;
    let mut origin = Origin::Local;
    for (rule, elapsed, hop_count, deadline) in [
        (DISCOVERY, 0, 1, 120),
        (AVAILABILITY, 5, 2, 30),
        (relay, 10, 3, 30),
        (DISCOVERY, 29, 4, 30),
    ] {
        let request = Request {
            origin,
            ..local(rule)
        };
        let admission = policy.authorize(request, ISSUED + elapsed)?;
        assert_eq!(
            admission,
            Admission {
                hop_count,
                expires_at_utc: ISSUED + deadline,
            }
        );
        origin = Origin::Forwarded(admission);
    }

    let loopback = Request {
        origin,
        ..local(relay)
    };
    assert_eq!(
        policy.authorize(loopback, ISSUED + 29),
        Err(Denial::HopLimit)
    );
    // The relay itself is still valid, but the inherited deadline wins over the hop limit.
    assert_eq!(
        policy.authorize(loopback, ISSUED + 30),
        Err(Denial::Expired)
    );
    assert_eq!(policy.authorize(local(relay), ISSUED + 30)?.hop_count, 1);
    Ok(())
}

#[test]
fn discovery_does_not_grant_other_tenants_domains_or_operations() -> Result<(), Denial> {
    let policy = snapshot(&[DISCOVERY, AVAILABILITY])?;
    let first = policy.authorize(local(DISCOVERY), ISSUED)?;
    let query = Request {
        origin: Origin::Forwarded(first),
        ..local(AVAILABILITY)
    };
    let now = ISSUED + 1;
    let foreign = Request {
        tenant_id: TENANT + 1,
        ..query
    };
    assert_eq!(policy.authorize(foreign, now), Err(Denial::WrongTenant));
    let lookup = Request {
        operation: Operation::Autodiscover,
        ..query
    };
    assert_eq!(policy.authorize(lookup, now), Err(Denial::NotAllowed));
    for domain in [
        DISCOVERY.domain,
        "example.test",
        "sub.mail.example.test",
        "mail.example.test.other.test",
    ] {
        assert_eq!(
            policy.authorize(Request { domain, ..query }, now),
            Err(Denial::NotAllowed),
            "{domain}"
        );
    }
    for domain in [
        "Mail.example.test",
        "mail.example.test.",
        "*.example.test",
        "xn--a.test",
    ] {
        assert_eq!(
            policy.authorize(Request { domain, ..query }, now),
            Err(Denial::InvalidDomain),
            "{domain}"
        );
    }
    assert_eq!(
        policy.authorize(query, now)?,
        Admission {
            hop_count: 2,
            expires_at_utc: ISSUED + 30
        }
    );
    Ok(())
}

#[test]
fn withdrawal_blocks_retries_before_and_at_expiry() -> Result<(), Denial> {
    let old = snapshot(&[DISCOVERY, AVAILABILITY])?;
    let first = old.authorize(local(DISCOVERY), ISSUED)?;
    let query = Request {
        origin: Origin::Forwarded(first),
        ..local(AVAILABILITY)
    };
    let admitted = old.authorize(query, ISSUED + 1)?;
    let next = Generation(18);
    let retry = Request {
        live_revocation_epoch: next,
        ..query
    };
    let refreshed = DelegationGuard::new(TENANT, next, MAX_HOPS, &[DISCOVERY])?;

    for now in [admitted.expires_at_utc - 1, admitted.expires_at_utc] {
        let foreign = Request {
            tenant_id: TENANT + 1,
            ..retry
        };
        assert_eq!(old.authorize(foreign, now), Err(Denial::WrongTenant));
        assert_eq!(old.authorize(retry, now), Err(Denial::EpochMismatch));
        assert_eq!(refreshed.authorize(query, now), Err(Denial::EpochMismatch));
        assert_eq!(refreshed.authorize(retry, now), Err(Denial::NotAllowed));
    }
    let lookup = Request {
        live_revocation_epoch: next,
        ..local(DISCOVERY)
    };
    assert_eq!(refreshed.authorize(lookup, admitted.expires_at_utc)?, first);
    Ok(())
}

#[test]
fn a_single_hop_policy_stops_redirects_even_with_time_remaining() -> Result<(), Denial> {
    let rules = [DISCOVERY, AVAILABILITY];
    for limit in [0, MAX_HOPS + 1, usize::MAX] {
        assert_eq!(
            DelegationGuard::new(TENANT, EPOCH, limit, &rules).err(),
            Some(Denial::InvalidPolicy)
        );
    }
    let policy = DelegationGuard::new(TENANT, EPOCH, 1, &rules)?;
    let first = policy.authorize(local(DISCOVERY), ISSUED)?;
    let redirect = Request {
        origin: Origin::Forwarded(first),
        ..local(AVAILABILITY)
    };
    assert_eq!(
        policy.authorize(redirect, ISSUED + 1),
        Err(Denial::HopLimit)
    );
    assert_eq!(
        policy.authorize(local(AVAILABILITY), ISSUED + 1)?.hop_count,
        1
    );
    Ok(())
}

#[test]
fn forwarding_rejects_out_of_range_deadlines_and_counters() -> Result<(), Denial> {
    let policy = snapshot(&[DISCOVERY])?;
    let deadline = ISSUED + MAX_TTL_SECONDS;
    let forward = |hop_count, expires_at_utc| {
        let request = Request {
            origin: Origin::Forwarded(Admission {
                hop_count,
                expires_at_utc,
            }),
            ..local(DISCOVERY)
        };
        policy.authorize(request, ISSUED)
    };
    assert_eq!(
        forward(MAX_HOPS - 1, deadline)?,
        Admission {
            hop_count: MAX_HOPS,
            expires_at_utc: ISSUED + 120
        }
    );
    for hops in [0, MAX_HOPS, usize::MAX] {
        assert_eq!(forward(hops, deadline), Err(Denial::HopLimit));
    }
    for end in [i64::MIN, 0, deadline + 1, i64::MAX] {
        assert_eq!(forward(1, end), Err(Denial::InvalidTime));
    }
    Ok(())
}

#[test]
fn time_windows_are_exact_at_both_utc_extremes() -> Result<(), Denial> {
    const LAST_SECOND: i64 = 253_402_300_799; // 9999-12-31 23:59:59 UTC
    for (start, ttl, end) in [
        (0, 1, 1),
        (LAST_SECOND - MAX_TTL_SECONDS, MAX_TTL_SECONDS, LAST_SECOND),
    ] {
        let rule = Rule {
            issued_at_utc: start,
            ttl_seconds: ttl,
            ..DISCOVERY
        };
        let policy = snapshot(&[rule])?;
        let request = local(rule);
        assert_eq!(
            policy.authorize(request, start - 1),
            Err(Denial::InvalidTime)
        );
        let admission = policy.authorize(request, start)?;
        assert_eq!(admission.expires_at_utc, end);
        assert_eq!(policy.authorize(request, end - 1)?, admission);
        assert_eq!(policy.authorize(request, end), Err(Denial::Expired));
    }
    for (issued_at_utc, ttl_seconds) in [
        (-1, 1),
        (ISSUED, 0),
        (ISSUED, MAX_TTL_SECONDS + 1),
        (LAST_SECOND, 1),
        (i64::MAX, 1),
    ] {
        let invalid = Rule {
            issued_at_utc,
            ttl_seconds,
            ..AVAILABILITY
        };
        assert_eq!(
            snapshot(&[DISCOVERY, invalid]).err(),
            Some(Denial::InvalidTime)
        );
    }
    Ok(())
}

#[test]
fn full_snapshots_preserve_every_route_in_either_order() -> Result<(), Denial> {
    assert_eq!(snapshot(&[]).err(), Some(Denial::InvalidPolicy));
    let domains: Vec<_> = (0..MAX_RULES)
        .map(|i| format!("site-{i}.example.test"))
        .collect();
    let mut rules: Vec<_> = domains
        .iter()
        .zip([DISCOVERY, AVAILABILITY].into_iter().cycle())
        .map(|(domain, service)| Rule { domain, ..service })
        .collect();
    let original = snapshot(&rules)?;
    rules.reverse();
    let reversed = snapshot(&rules)?;
    for elapsed in [0, 29, 30, 120] {
        let now = ISSUED + elapsed;
        for &rule in &rules {
            let request = local(rule);
            let expected = if elapsed < rule.ttl_seconds {
                Ok(Admission {
                    hop_count: 1,
                    expires_at_utc: ISSUED + rule.ttl_seconds,
                })
            } else {
                Err(Denial::Expired)
            };
            let decision = original.authorize(request, now);
            assert_eq!(decision, expected, "{} at {now}", rule.domain);
            assert_eq!(
                reversed.authorize(request, now),
                decision,
                "{}",
                rule.domain
            );
            assert_eq!(
                original.authorize(request, now),
                decision,
                "retry {}",
                rule.domain
            );
        }
    }
    rules.push(DISCOVERY);
    assert_eq!(snapshot(&rules).err(), Some(Denial::InvalidPolicy));
    Ok(())
}

#[test]
fn invalid_final_rule_rejects_the_entire_refresh() -> Result<(), Denial> {
    let previous = snapshot(&[DISCOVERY, AVAILABILITY])?;
    let next = Generation(18);
    let conflicting = Rule {
        ttl_seconds: 1,
        ..DISCOVERY
    };
    let malformed = Rule {
        domain: "mail..example.test",
        ..AVAILABILITY
    };
    for (last, denial) in [
        (conflicting, Denial::DuplicateRule),
        (malformed, Denial::InvalidDomain),
    ] {
        let refresh =
            DelegationGuard::new(TENANT, next, MAX_HOPS, &[DISCOVERY, AVAILABILITY, last]);
        assert_eq!(refresh.err(), Some(denial));
    }
    let request = Request {
        live_revocation_epoch: next,
        ..local(DISCOVERY)
    };
    assert_eq!(
        previous.authorize(request, ISSUED),
        Err(Denial::EpochMismatch)
    );
    Ok(())
}
