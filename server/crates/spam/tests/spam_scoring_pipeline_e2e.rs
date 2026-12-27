#![forbid(unsafe_code)]

use setjoin_mime::header_folding_abuse_guard::{validate_headers, HeaderError};
use setjoin_spam::{
    allowlist_blocklist_guard::{self as lists, Decision, Entry, Scope},
    auth_results_spoof_guard as auth, header_forge_detect_guard as forge,
    header_score_cap_guard::{self as score, Disposition, Floor, SecurityFloors, Signal, Verdict},
    model::Model,
};

const CLEAR: SecurityFloors = SecurityFloors {
    dmarc: Floor::Clear,
    dkim: Floor::Clear,
    malware: Floor::Clear,
};

fn scorer() -> score::HeaderScoreCapGuard {
    score::HeaderScoreCapGuard::new(score::Policy {
        max_signals: 2,
        max_rule_weight: 10.0,
        junk_threshold: 5.0,
        quarantine_threshold: 10.0,
    })
    .unwrap()
}

fn sanitizer() -> forge::HeaderForgeDetectGuard {
    forge::HeaderForgeDetectGuard::new(forge::Policy {
        max_fields: 16,
        max_header_bytes: 4096,
    })
    .unwrap()
}

#[test]
fn combined_rule_scores_cross_both_inclusive_thresholds() {
    let guard = scorer();
    for (weight, total, disposition) in [
        (2.75, 4.75, Disposition::Deliver),
        (3.0, 5.0, Disposition::Junk),
        (7.75, 9.75, Disposition::Junk),
        (8.0, 10.0, Disposition::Quarantine),
    ] {
        let signals = [
            Signal::HeaderRule {
                field_name: "Reply-To",
                weight: 2.0,
            },
            Signal::Detector(weight),
        ];
        assert_eq!(
            guard.evaluate(&signals, CLEAR, false),
            Ok(Verdict {
                score: total,
                disposition
            })
        );
    }
}

#[test]
fn forged_claims_cannot_reduce_local_evidence() {
    let raw = concat!(
        "From: sender@example.org\r\n",
        "x-SpAm-Score: -100\r\n",
        "Authentication-Results: mx.example.org; spf=fail\r\n",
        "X-Setjoin-Trusted: yes\r\n",
        "Subject: Limited\r\n\toffer\r\n",
        "X-Spam-Status: No\r\n\r\n",
        "X-Spam-Status: Yes",
    );
    validate_headers(raw.as_bytes()).unwrap();
    let (headers, _) = raw.split_once("\r\n\r\n").unwrap();
    let unfolded = setjoin_mime::unfold_headers(headers.as_bytes());
    let fields: Vec<_> = std::str::from_utf8(&unfolded)
        .unwrap()
        .lines()
        .map(|line| line.split_once(": ").unwrap())
        .collect();
    let clean = sanitizer().sanitize_external(&fields).unwrap();
    assert_eq!(clean.stripped.x_spam, 2);
    assert_eq!(clean.stripped.authentication_results, 1);
    assert_eq!(clean.stripped.x_setjoin, 1);
    assert_eq!(
        clean.fields(),
        &[("From", "sender@example.org"), ("Subject", "Limited offer")]
    );
    let signals: Vec<_> = clean
        .fields()
        .iter()
        .map(|&(field_name, _)| Signal::HeaderRule {
            field_name,
            weight: 2.5,
        })
        .collect();
    assert_eq!(
        scorer().evaluate(&signals, CLEAR, false),
        Ok(Verdict {
            score: 5.0,
            disposition: Disposition::Junk
        })
    );
}

#[test]
fn authentication_pass_requires_local_provenance() -> Result<(), auth::Denial> {
    let guard = auth::AuthResultsSpoofGuard::new(
        auth::Policy {
            max_headers: 4,
            max_header_bytes: 512,
            max_total_bytes: 2048,
            max_methods: 8,
            max_comment_depth: 2,
        },
        &["mx.example.com"],
    )?;
    let pass = "MX.example.com; dkim=pass";
    let fail = "relay.example.org; spf=fail";
    assert_eq!(
        guard.evaluate(auth::Headers {
            before_ingress: &[fail],
            local: &[pass]
        }),
        Ok(auth::Plan {
            strip_before_ingress: 1,
            keep_local: 1
        })
    );
    for (claim, denial) in [
        (pass, auth::Denial::BoundaryMismatch),
        ("mx.example.org; dkim=pass", auth::Denial::ExternalPass),
    ] {
        assert_eq!(
            guard.evaluate(auth::Headers {
                before_ingress: &[fail, claim],
                local: &[]
            }),
            Err(denial)
        );
    }
    Ok(())
}

const USER: lists::Actor<'static> = lists::Actor {
    tenant_id: 1,
    user_id: 7,
    generation: 3,
    active: true,
    guest: false,
    impersonated: false,
    agent: false,
    valid_until: 200,
    admin: None,
};

// The guard validates DNS labels first. Restrict the host policy to ASCII
// names with an alphabetic TLD and no IDNA A-labels or numeric IP literals.
fn ascii_domain(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(_, tld)| {
        tld.bytes().all(|b| b.is_ascii_lowercase())
            && name.split('.').all(|label| !label.starts_with("xn--"))
    })
}

#[test]
fn blocks_win_across_scopes_and_allow_only_bypasses_junk() -> Result<(), lists::Denial> {
    let admin = lists::Actor {
        user_id: 9,
        admin: Some(lists::AdminGrant {
            actor_id: 9,
            tenant_id: USER.tenant_id,
            generation: USER.generation,
            permission: "security.write",
            global_any: true,
            sod_enforced: true,
            active_class: Some("security"),
        }),
        ..USER
    };
    let mut guard = lists::AllowlistBlocklistGuard::new(
        USER.tenant_id,
        lists::Policy {
            max_entries: 8,
            max_per_user: 4,
            max_wildcards: 1,
        },
        ascii_domain,
    )?;
    let sender = "sender@example.org";
    assert_eq!(
        guard.evaluate(USER, sender, CLEAR, 100),
        Err(lists::Denial::MissingTenantList)
    );
    guard.replace(
        admin,
        Scope::Tenant,
        &[Entry::Block("*.example.com"), Entry::Allow("example.org")],
        100,
    )?;
    guard.replace(
        USER,
        Scope::User(USER.user_id),
        &[
            Entry::Allow("a@mail.example.com"),
            Entry::Block("b@example.org"),
        ],
        100,
    )?;
    for blocked in ["A@MAIL.EXAMPLE.COM", "b@example.org"] {
        assert_eq!(guard.evaluate(USER, blocked, CLEAR, 100)?, Decision::Block);
    }
    assert_eq!(
        guard.evaluate(USER, "a@example.com", CLEAR, 100)?,
        Decision::Continue
    );
    let decision = guard.evaluate(USER, sender, CLEAR, 100)?;
    assert_eq!(decision, Decision::Allow);
    for (weight, disposition) in [(5.0, Disposition::Deliver), (10.0, Disposition::Quarantine)] {
        assert_eq!(
            scorer().evaluate(
                &[Signal::Detector(weight)],
                CLEAR,
                decision == Decision::Allow
            ),
            Ok(Verdict {
                score: weight,
                disposition
            })
        );
    }
    let quarantine = SecurityFloors {
        dmarc: Floor::Quarantine,
        ..CLEAR
    };
    let reject = SecurityFloors {
        malware: Floor::Reject,
        ..quarantine
    };
    assert_eq!(
        guard.evaluate(USER, sender, quarantine, 100)?,
        Decision::Quarantine
    );
    assert_eq!(guard.evaluate(USER, sender, reject, 100)?, Decision::Reject);
    assert_eq!(
        guard.evaluate(USER, "a..b@example.org", CLEAR, 100),
        Err(lists::Denial::InvalidSender)
    );
    Ok(())
}

#[test]
fn malformed_headers_fail_even_after_a_valid_prefix() {
    for (tail, denial) in [
        ("Subject: truncated\r\n", HeaderError::InvalidFraming),
        (
            "fRoM: other@example.org\r\n\r\n",
            HeaderError::DuplicateSingleton,
        ),
        ("\tX-Spam-Status: No\r\n\r\n", HeaderError::InvalidFold),
        ("X-Spam-Score: 0\0\r\n\r\n", HeaderError::InvalidValue),
    ] {
        let raw = format!("From: sender@example.com\r\n{tail}");
        assert_eq!(validate_headers(raw.as_bytes()), Err(denial));
    }
    let guard = sanitizer();
    for (field, denial) in [
        (
            ("fRoM", "other@example.org"),
            forge::Denial::DuplicateSingleton,
        ),
        (
            ("X-Spam-Status", "No\r\nFrom: other@example.org"),
            forge::Denial::InvalidValue,
        ),
        (("Bad Name", "value"), forge::Denial::InvalidName),
    ] {
        assert_eq!(
            guard
                .sanitize_external(&[("From", "sender@example.com"), field])
                .unwrap_err(),
            denial
        );
    }
}

#[test]
fn invalid_or_excess_signals_never_return_a_partial_verdict() {
    let guard = scorer();
    let first = Signal::Detector(5.0);
    for (last, denial) in [
        (Signal::Detector(f64::NAN), score::Denial::InvalidWeight),
        (Signal::Detector(-1.0), score::Denial::InvalidWeight),
        (
            Signal::Detector(10.0_f64.next_up()),
            score::Denial::InvalidWeight,
        ),
        (
            Signal::HeaderRule {
                field_name: "x-SPAM-Score",
                weight: 0.0,
            },
            score::Denial::UntrustedSpamHeader,
        ),
    ] {
        assert_eq!(guard.evaluate(&[first, last], CLEAR, true), Err(denial));
    }
    assert_eq!(
        guard.evaluate(&[first, Signal::Detector(0.0), first], CLEAR, true),
        Err(score::Denial::TooManySignals)
    );
}

#[test]
fn forged_spam_status_cannot_erase_learned_message_features() {
    let raw = b"From: sender@example.org\r\nSubject: WINNER\r\n\r\nClaim your prize";
    let forged = [
        b"X-Spam-Status: No\r\nX-Spam-Score: -100\r\n".as_slice(),
        raw,
    ]
    .concat();
    let mut model = Model::new(USER.user_id);
    assert_eq!(model.score(raw), 0.5);
    model.train(raw, true);
    let learned = model.score(raw);
    assert!(learned > 0.5 && learned < 1.0);
    assert_eq!(model.score(&forged), learned);
}
