use super::*;
use Access::{Offline, Online};
use Denial::*;

const ISSUED: i64 = 100;
const EXPIRES: i64 = 200;

fn binding() -> Binding {
    Binding {
        tenant_id: 11,
        owner: 12,
        user_generation: 13,
        device_id: 14,
        enrollment_id: 15,
        enrollment_generation: 16,
        profile_id: 17,
        profile_generation: 18,
        platform: Platform::Windows,
        session_id: [19; 16],
    }
}

fn guard() -> OfflinePostureGuard {
    OfflinePostureGuard::new(binding(), ISSUED, EXPIRES).unwrap()
}

struct Check {
    actor: Actor,
    live: Live,
    policy: Policy,
    proof: Attestation,
    now: i64,
}

impl Check {
    fn run(self, guard: &mut OfflinePostureGuard, access: Access) -> Result<(), Denial> {
        guard.evaluate(
            self.actor,
            Some(self.live),
            Some(self.policy),
            Some(self.proof),
            access,
            self.now,
        )
    }
}

fn check(now: i64) -> Check {
    let binding = binding();
    Check {
        actor: Actor {
            tenant_id: Some(binding.tenant_id),
            owner: binding.owner,
            generation: binding.user_generation,
            session_id: binding.session_id,
            direct: true,
        },
        live: Live {
            binding,
            checked_at: now,
            account_enabled: true,
            enrollment_active: true,
            profile_enabled: true,
            session_revoked: false,
            revocation_watermark: 0,
            password_changed_at: None,
        },
        policy: Policy {
            binding,
            min_os_version: [12, 1, 0, 0],
            attestation_ttl_secs: 20,
            offline_grace_secs: 10,
        },
        proof: Attestation {
            binding,
            attested_at: now,
            os_version: [12, 1, 0, 0],
            encrypted: true,
            screen_lock_enabled: true,
            compromised: false,
        },
        now,
    }
}

#[test]
fn invalid_identity_or_lifetime_never_creates_a_guard() {
    let b = binding();
    for id in [i64::MIN, -1, 0] {
        for bad in [
            Binding { tenant_id: id, ..b },
            Binding { owner: id, ..b },
            Binding { device_id: id, ..b },
            Binding {
                enrollment_id: id,
                ..b
            },
            Binding {
                profile_id: id,
                ..b
            },
        ] {
            assert!(matches!(
                OfflinePostureGuard::new(bad, ISSUED, EXPIRES),
                Err(BindingMismatch)
            ));
        }
    }
    for bad in [
        Binding {
            user_generation: 0,
            ..b
        },
        Binding {
            enrollment_generation: 0,
            ..b
        },
        Binding {
            profile_generation: 0,
            ..b
        },
        Binding {
            platform: Platform::Unknown,
            ..b
        },
        Binding {
            session_id: [0; 16],
            ..b
        },
    ] {
        assert!(matches!(
            OfflinePostureGuard::new(bad, ISSUED, EXPIRES),
            Err(BindingMismatch)
        ));
    }
    for (start, end) in [(-1, 2), (0, 2), (1, 1), (3, 2), (1, MAX_UNIX_SECONDS + 1)] {
        assert!(matches!(
            OfflinePostureGuard::new(b, start, end),
            Err(InvalidSession)
        ));
    }
}

#[test]
fn diagnostics_redact_identity_and_session_state() {
    assert_eq!(format!("{:?}", binding()), "Binding([redacted])");
    assert_eq!(format!("{:?}", check(100).actor), "Actor([redacted])");
    assert_eq!(format!("{:?}", guard()), "OfflinePostureGuard([redacted])");
}

#[test]
fn every_source_must_match_and_foreign_revocations_cannot_poison_a_session() {
    let b = binding();
    let other = 21;
    for foreign in [
        Binding { tenant_id: 20, ..b },
        Binding { owner: 20, ..b },
        Binding {
            user_generation: other,
            ..b
        },
        Binding { device_id: 20, ..b },
        Binding {
            enrollment_id: 20,
            ..b
        },
        Binding {
            enrollment_generation: other,
            ..b
        },
        Binding {
            profile_id: 20,
            ..b
        },
        Binding {
            profile_generation: other,
            ..b
        },
        Binding {
            platform: Platform::Mobile,
            ..b
        },
        Binding {
            session_id: [20; 16],
            ..b
        },
    ] {
        let mut g = guard();
        assert_eq!(check(100).run(&mut g, Online), Ok(()));
        let mut c = check(101);
        c.live.binding = foreign;
        c.live.session_revoked = true;
        assert_eq!(c.run(&mut g, Offline), Err(BindingMismatch));
        let mut c = check(101);
        c.policy.binding = foreign;
        c.policy.offline_grace_secs = 0;
        assert_eq!(c.run(&mut g, Offline), Err(BindingMismatch));
        for compromised in [false, true] {
            let mut c = check(101);
            c.proof.binding = foreign;
            c.proof.compromised = compromised;
            assert_eq!(c.run(&mut g, Offline), Err(BindingMismatch));
        }
        assert_eq!(check(101).run(&mut g, Offline), Ok(()));
    }
}

#[test]
fn direct_owner_generation_and_presented_session_are_mandatory() {
    for actor in [
        Actor {
            direct: false,
            ..check(100).actor
        },
        Actor {
            tenant_id: None,
            ..check(100).actor
        },
        Actor {
            tenant_id: Some(21),
            ..check(100).actor
        },
        Actor {
            owner: 21,
            ..check(100).actor
        },
        Actor {
            generation: 0,
            ..check(100).actor
        },
        Actor {
            generation: 14,
            ..check(100).actor
        },
        Actor {
            session_id: [22; 16],
            ..check(100).actor
        },
    ] {
        let mut g = guard();
        let c = Check {
            actor,
            ..check(101)
        };
        assert_eq!(c.run(&mut g, Online), Err(Forbidden));
        assert_eq!(check(100).run(&mut g, Offline), Err(OfflineExpired));
        assert_eq!(check(101).run(&mut g, Offline), Err(OfflineExpired));
    }
}

#[test]
fn offline_retries_and_failed_online_checks_never_refresh_grace() {
    let mut g = guard();
    assert_eq!(check(100).run(&mut g, Offline), Err(OfflineExpired));
    assert_eq!(check(100).run(&mut g, Online), Ok(()));
    for now in [100, 101, 109, 109] {
        assert_eq!(check(now).run(&mut g, Offline), Ok(()));
    }
    let c = check(109);
    assert_eq!(
        g.evaluate(c.actor, Some(c.live), Some(c.policy), None, Online, 109),
        Err(InvalidAttestation)
    );
    assert_eq!(check(110).run(&mut g, Offline), Err(OfflineExpired));
    assert_eq!(check(109).run(&mut g, Offline), Err(InvalidClock));
    assert_eq!(check(111).run(&mut g, Online), Ok(()));
    assert_eq!(check(120).run(&mut g, Offline), Ok(()));
    assert_eq!(check(121).run(&mut g, Offline), Err(OfflineExpired));
}

#[test]
fn missing_authority_still_advances_time_past_grace() {
    let mut g = guard();
    assert_eq!(check(100).run(&mut g, Online), Ok(()));
    let c = check(110);
    assert_eq!(
        g.evaluate(c.actor, None, Some(c.policy), Some(c.proof), Online, 110),
        Err(Unavailable)
    );
    for access in [Online, Offline] {
        assert_eq!(check(109).run(&mut g, access), Err(InvalidClock));
    }
    assert_eq!(check(110).run(&mut g, Offline), Err(OfflineExpired));
}

#[test]
fn foreign_authority_cannot_reopen_grace_on_clock_rollback() {
    let mut g = guard();
    assert_eq!(check(100).run(&mut g, Online), Ok(()));
    let mut c = check(110);
    c.live.binding.owner += 1;
    c.live.session_revoked = true;
    assert_eq!(c.run(&mut g, Offline), Err(BindingMismatch));
    assert_eq!(check(109).run(&mut g, Offline), Err(InvalidClock));
    assert_eq!(check(110).run(&mut g, Offline), Err(OfflineExpired));
}

#[test]
fn original_session_expiry_and_clock_bounds_override_grace() {
    let mut g = guard();
    for now in [i64::MIN, -1, 0, 99, i64::MAX] {
        assert_eq!(check(now).run(&mut g, Online), Err(InvalidClock));
    }
    assert_eq!(check(198).run(&mut g, Online), Ok(()));
    assert_eq!(check(199).run(&mut g, Offline), Ok(()));
    assert_eq!(check(200).run(&mut g, Offline), Err(InvalidSession));
    assert_eq!(check(200).run(&mut g, Online), Err(InvalidSession));
    assert_eq!(check(199).run(&mut g, Offline), Err(InvalidClock));
}

#[test]
fn live_revocation_ends_grace_even_in_the_same_second() {
    let mut g = guard();
    assert_eq!(check(100).run(&mut g, Online), Ok(()));
    assert_eq!(check(101).run(&mut g, Offline), Ok(()));
    let mut c = check(101);
    c.live.session_revoked = true;
    assert_eq!(c.run(&mut g, Offline), Err(Revoked));
    assert_eq!(check(101).run(&mut g, Offline), Err(Revoked));

    let mut next = binding();
    next.session_id = [23; 16];
    let mut fresh = OfflinePostureGuard::new(next, 102, EXPIRES).unwrap();
    let mut c = check(102);
    c.actor.session_id = next.session_id;
    c.live.binding = next;
    c.policy.binding = next;
    c.proof.binding = next;
    assert_eq!(c.run(&mut fresh, Offline), Err(OfflineExpired));
}

#[test]
fn known_revocation_precedes_missing_authority_and_leaves_the_clock_unchanged() {
    let mut g = guard();
    assert_eq!(check(101).run(&mut g, Online), Ok(()));
    let mut live = check(102).live;
    live.session_revoked = true;
    assert_eq!(g.observe(live), Err(Revoked));

    for now in [102, 100, EXPIRES] {
        let c = check(now);
        assert_eq!(
            g.evaluate(c.actor, None, Some(c.policy), Some(c.proof), Offline, now),
            Err(Revoked)
        );
        assert_eq!(g.last_now, 101);
    }
}

#[test]
fn revocation_and_inclusive_account_cutoffs_are_terminal_even_without_posture() {
    let live = check(101).live;
    for stop in [
        Live {
            session_revoked: true,
            ..live
        },
        Live {
            enrollment_active: false,
            ..live
        },
        Live {
            profile_enabled: false,
            ..live
        },
        Live {
            account_enabled: false,
            ..live
        },
        Live {
            revocation_watermark: ISSUED,
            ..live
        },
        Live {
            revocation_watermark: ISSUED + 1,
            ..live
        },
        Live {
            password_changed_at: Some(ISSUED),
            ..live
        },
        Live {
            password_changed_at: Some(ISSUED + 1),
            ..live
        },
    ] {
        let mut g = guard();
        assert_eq!(check(100).run(&mut g, Online), Ok(()));
        assert_eq!(
            g.evaluate(check(101).actor, Some(stop), None, None, Offline, -1),
            Err(Revoked)
        );
        assert_eq!(check(102).run(&mut g, Offline), Err(Revoked));
        assert_eq!(check(103).run(&mut g, Online), Err(Revoked));
    }
    let mut c = check(100);
    c.live.revocation_watermark = ISSUED - 1;
    c.live.password_changed_at = Some(ISSUED - 1);
    assert_eq!(c.run(&mut guard(), Online), Ok(()));
}

#[test]
fn missing_stale_or_invalid_authority_cannot_fall_back_to_grace() {
    let mut g = guard();
    assert_eq!(check(100).run(&mut g, Online), Ok(()));
    let c = check(101);
    let (live, policy, proof) = (Some(c.live), Some(c.policy), Some(c.proof));
    for (authority, rules, evidence, denial) in [
        (None, policy, proof, Unavailable),
        (live, None, proof, InvalidPolicy),
        (live, policy, None, InvalidAttestation),
    ] {
        assert_eq!(
            g.evaluate(check(101).actor, authority, rules, evidence, Offline, 101),
            Err(denial)
        );
    }
    for live in [
        Live {
            checked_at: 100,
            ..c.live
        },
        Live {
            checked_at: 102,
            ..c.live
        },
        Live {
            revocation_watermark: -1,
            ..c.live
        },
        Live {
            password_changed_at: Some(-1),
            ..c.live
        },
    ] {
        let request = Check { live, ..check(101) };
        assert_eq!(request.run(&mut g, Offline), Err(Unavailable));
    }
}

#[test]
fn each_known_platform_requires_its_own_current_posture() {
    for platform in [
        Platform::Web,
        Platform::Windows,
        Platform::Mac,
        Platform::Mobile,
        Platform::VirtualDesktop,
        Platform::IsolatedNetwork,
    ] {
        let b = Binding {
            platform,
            ..binding()
        };
        let mut g = OfflinePostureGuard::new(b, ISSUED, EXPIRES).unwrap();
        for (now, access, attested_at, expected) in [
            (119, Online, 100, Ok(())),
            (119, Offline, 100, Ok(())),
            (120, Offline, 100, Err(InvalidAttestation)),
            (120, Offline, 121, Err(InvalidAttestation)),
            (120, Offline, 120, Ok(())),
        ] {
            let mut c = check(now);
            c.live.binding = b;
            c.policy.binding = b;
            c.proof.binding = b;
            c.proof.attested_at = attested_at;
            assert_eq!(c.run(&mut g, access), expected, "{platform:?}");
        }
    }
    for at in [i64::MIN, 99, 101, i64::MAX] {
        let mut c = check(100);
        c.proof.attested_at = at;
        assert_eq!(c.run(&mut guard(), Online), Err(InvalidAttestation));
    }
}

#[test]
fn compromise_revokes_the_session_even_after_a_new_clean_attestation() {
    for access in [Online, Offline] {
        let mut g = guard();
        assert_eq!(check(100).run(&mut g, Online), Ok(()));
        let mut c = check(102);
        c.proof.compromised = true;
        assert_eq!(c.run(&mut g, access), Err(Revoked));
        assert_eq!(check(102).run(&mut g, Offline), Err(Revoked));
        assert_eq!(check(103).run(&mut g, Online), Err(Revoked));
        assert_eq!(check(104).run(&mut g, Offline), Err(Revoked));
        assert_eq!(
            g.evaluate(check(100).actor, None, None, None, Online, 100),
            Err(Revoked)
        );
        assert_eq!(g.last_now, 102);
    }
}

#[test]
fn unavailable_authority_cannot_mask_current_posture_failures() {
    for live in [None, Some(check(100).live)] {
        let mut g = guard();
        assert_eq!(check(100).run(&mut g, Online), Ok(()));
        let mut c = check(101);
        c.proof.compromised = true;
        assert_eq!(
            g.evaluate(c.actor, live, Some(c.policy), Some(c.proof), Offline, 101),
            Err(Revoked)
        );
        assert_eq!(check(102).run(&mut g, Offline), Err(Revoked));
        assert_eq!(check(102).run(&mut g, Online), Err(Revoked));

        let mut g = guard();
        assert_eq!(check(100).run(&mut g, Online), Ok(()));
        let mut c = check(101);
        c.proof.screen_lock_enabled = false;
        assert_eq!(
            g.evaluate(c.actor, live, Some(c.policy), Some(c.proof), Online, 101),
            Err(Noncompliant)
        );
        assert_eq!(check(101).run(&mut g, Online), Err(InvalidAttestation));
        assert_eq!(check(102).run(&mut g, Offline), Err(OfflineExpired));
        assert_eq!(check(102).run(&mut g, Online), Ok(()));
    }
}

#[test]
fn policy_failure_cannot_mask_same_second_posture_failures() {
    let mut c = check(101);
    c.policy.attestation_ttl_secs = 0;
    for policy in [None, Some(c.policy)] {
        let evaluate = |g: &mut OfflinePostureGuard, proof| {
            let c = check(101);
            g.evaluate(c.actor, Some(c.live), policy, Some(proof), Offline, 101)
        };
        let mut g = guard();
        assert_eq!(check(100).run(&mut g, Online), Ok(()));
        assert_eq!(evaluate(&mut g, c.proof), Err(InvalidPolicy));
        let mut proof = c.proof;
        proof.compromised = true;
        proof.attested_at = 100;
        assert_eq!(evaluate(&mut g, proof), Err(InvalidAttestation));
        assert_eq!(check(101).run(&mut g, Offline), Ok(()));
        proof.attested_at = 101;
        assert_eq!(evaluate(&mut g, proof), Err(Revoked));
        assert_eq!(check(102).run(&mut g, Offline), Err(Revoked));
        assert_eq!(check(102).run(&mut g, Online), Err(Revoked));

        let mut g = guard();
        assert_eq!(check(100).run(&mut g, Online), Ok(()));
        proof = c.proof;
        proof.encrypted = false;
        assert_eq!(evaluate(&mut g, proof), Err(Noncompliant));
        assert_eq!(check(101).run(&mut g, Online), Err(InvalidAttestation));
        assert_eq!(check(102).run(&mut g, Offline), Err(OfflineExpired));
        assert_eq!(check(102).run(&mut g, Online), Ok(()));
    }
}

#[test]
fn compromise_wins_even_without_prior_grace_but_requires_current_evidence() {
    let mut g = guard();
    for at in [ISSUED - 1, ISSUED, 121] {
        let mut c = check(120);
        c.proof.attested_at = at;
        c.proof.compromised = true;
        assert_eq!(c.run(&mut g, Offline), Err(InvalidAttestation));
    }
    assert_eq!(check(120).run(&mut g, Offline), Err(OfflineExpired));
    let mut c = check(120);
    c.proof.attested_at = ISSUED + 1;
    c.proof.compromised = true;
    c.proof.encrypted = false;
    assert_eq!(c.run(&mut g, Offline), Err(Revoked));
    assert_eq!(check(121).run(&mut g, Online), Err(Revoked));
}

#[test]
fn failed_posture_ends_grace_and_requires_newer_evidence_and_online_recovery() {
    let proof = check(102).proof;
    for bad in [
        Attestation {
            os_version: [12, 0, 99, 99],
            ..proof
        },
        Attestation {
            encrypted: false,
            ..proof
        },
        Attestation {
            screen_lock_enabled: false,
            ..proof
        },
    ] {
        let mut g = guard();
        assert_eq!(check(100).run(&mut g, Online), Ok(()));
        let c = Check {
            proof: bad,
            ..check(102)
        };
        assert_eq!(c.run(&mut g, Offline), Err(Noncompliant));
        for at in [100, 102] {
            let mut c = check(103);
            c.proof.attested_at = at;
            assert_eq!(c.run(&mut g, Online), Err(InvalidAttestation));
        }
        assert_eq!(check(103).run(&mut g, Offline), Err(OfflineExpired));
        assert_eq!(check(103).run(&mut g, Online), Ok(()));
        assert_eq!(check(104).run(&mut g, Offline), Ok(()));
    }
}

#[test]
fn policy_limits_and_zero_grace_are_enforced() {
    let policy = check(100).policy;
    for bad in [
        Policy {
            min_os_version: [0, 1, 1, 1],
            ..policy
        },
        Policy {
            offline_grace_secs: -1,
            ..policy
        },
        Policy {
            offline_grace_secs: MAX_OFFLINE_GRACE_SECS + 1,
            ..policy
        },
        Policy {
            attestation_ttl_secs: 0,
            ..policy
        },
        Policy {
            attestation_ttl_secs: MAX_ATTESTATION_TTL_SECS + 1,
            ..policy
        },
    ] {
        let c = Check {
            policy: bad,
            ..check(100)
        };
        assert_eq!(c.run(&mut guard(), Online), Err(InvalidPolicy));
    }
    let mut g = guard();
    let mut c = check(100);
    c.policy.offline_grace_secs = 0;
    assert_eq!(c.run(&mut g, Online), Ok(()));
    assert_eq!(check(100).run(&mut g, Offline), Err(OfflineExpired));

    let mut g = OfflinePostureGuard::new(binding(), ISSUED, MAX_UNIX_SECONDS).unwrap();
    let mut c = check(MAX_UNIX_SECONDS - 1);
    c.policy.offline_grace_secs = MAX_OFFLINE_GRACE_SECS;
    c.policy.attestation_ttl_secs = MAX_ATTESTATION_TTL_SECS;
    assert_eq!(c.run(&mut g, Online), Ok(()));
    assert_eq!(
        check(MAX_UNIX_SECONDS).run(&mut g, Offline),
        Err(InvalidSession)
    );
}

#[test]
fn a_tighter_policy_survives_missing_evidence_and_later_relaxation() {
    let mut g = guard();
    assert_eq!(check(100).run(&mut g, Online), Ok(()));
    let mut c = check(101);
    c.policy.offline_grace_secs = 3;
    c.policy.attestation_ttl_secs = 1;
    c.policy.min_os_version = [12, 1, 0, 1];
    assert_eq!(
        g.evaluate(c.actor, Some(c.live), Some(c.policy), None, Offline, 101),
        Err(InvalidAttestation)
    );
    let mut c = check(102);
    c.proof.attested_at = 101;
    assert_eq!(c.run(&mut g, Offline), Err(InvalidAttestation));
    let mut c = check(102);
    c.proof.os_version = [12, 1, 0, 1];
    assert_eq!(c.run(&mut g, Offline), Ok(()));
    let mut c = check(103);
    c.proof.os_version = [12, 1, 0, 1];
    assert_eq!(c.run(&mut g, Offline), Err(OfflineExpired));
    assert_eq!(check(103).run(&mut g, Online), Err(Noncompliant));
}
