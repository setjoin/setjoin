#![forbid(unsafe_code)]

use setjoin_mail_security::{
    arc_chain_validator::{validate_arc_chain, ArcError},
    dkim_body_hash_cap_guard as dkim, dkim_canon_abuse_guard as canon,
    dmarc_align_policy_guard as dmarc, quarantine_ttl_guard as quarantine,
    spf_include_cycle_guard as spf, spf_redirect_loop_guard as redirect,
};

const NOW: i64 = 1_800_000_000;
const BODY: &[u8] = b"Amount: 100\r\n";
const BH: &str = "UtdCRxuWO/fSJh0XYJcH12NE5G3J7toT8o1Gyt6/E2c=";
const SIGNATURE: &str =
    "g5pZjWwYw4/qELwf9xom7c9Skc09JLh/Mj8HfPFZ5VmFG92LdoyQqGJKTAopUtgCWUMkxbi6Z5SBpPNa0TDtAQ==";

fn signed_tags() -> String {
    format!("v=1; a=ed25519-sha256; c=simple/simple; d=example.com; s=mail; h=from:subject; l=13; bh={BH}; b=")
}

#[test]
fn dkim_body_length_guard_rejects_append_and_truncation() {
    let signature = signed_tags() + SIGNATURE;
    let check = |body: &[u8]| {
        let candidates = dkim::preflight(dkim::Policy::default(), NOW, &[&signature], body)?;
        candidates[0].admit_key(dkim::VerificationKey::Ed25519)
    };
    assert_eq!(check(BODY), Ok(dkim::Coverage::Full));
    assert_eq!(
        check(b"Amount: 100\r\nAdded\r\n"),
        Err(dkim::Denial::PartialBody)
    );
    assert_eq!(
        check(b"Amount: 10\r\n"),
        Err(dkim::Denial::InvalidBodyLength)
    );
}

#[test]
fn dkim_guard_rejects_unsigned_duplicate_subject() {
    let tags = signed_tags();
    let signature = format!("{tags}{SIGNATURE}");
    let mut headers = vec![
        ("DKIM-Signature", signature.as_str()),
        ("From", "alice@example.com"),
        ("Subject", "Invoice"),
    ];
    let mut guard = canon::Guard::default();
    let policy = canon::Policy {
        strict: false, // l= signatures may only reach diagnostics.
        require_subject: true,
        ..Default::default()
    };
    assert_eq!(
        guard.check(policy, NOW, &headers, BODY),
        Ok(canon::Admission::DiagnosticOnly)
    );

    headers.insert(2, ("sUbJeCt", "Updated invoice"));
    assert_eq!(
        guard.check(policy, NOW, &headers, BODY),
        Err(canon::Denial::UnsignedHeader)
    );
}

fn evaluate_spf(record: &[u8]) -> Result<spf::Report, spf::GuardError> {
    spf::SpfIncludeCycleGuard::default().evaluate(
        spf::Policy::default(),
        NOW,
        spf::Request {
            root: "example.com",
            record: spf::Record::Txt(record),
            client: [192, 0, 2, 128].into(),
        },
        |_| panic!("literal SPF mechanisms must not query DNS"),
    )
}

#[test]
fn spf_cidr_boundary_and_all_qualifiers_drive_quarantine() {
    use dmarc::Disposition::{None as Deliver, Quarantine};
    use spf::Verdict::{Fail, Pass, SoftFail};

    for (record, expected, action) in [
        ("v=spf1 ip4:192.0.2.128/25 -all", Pass, Deliver),
        ("v=spf1 ip4:192.0.2.0/25 -all", Fail, Quarantine),
        ("v=spf1 ip4:192.0.2.0/25 ~all", SoftFail, Quarantine),
    ] {
        let report = evaluate_spf(record.as_bytes()).unwrap();
        assert_eq!(report.verdict, expected, "{record}");
        let decision = dmarc::evaluate(
            dmarc::Policy::new("example.com", Quarantine),
            dmarc::Request {
                from_headers: &[&["example.com"]],
                spf_pass: (report.verdict == Pass).then_some("example.com"),
                dkim_passes: &["example.net"],
                sample: 99,
            },
            |name| match name {
                "example.com" => Some("com"),
                "example.net" => Some("net"),
                _ => None,
            },
        )
        .unwrap();
        assert!(!decision.dkim_aligned);
        assert_eq!(decision.passed(), expected == Pass);
        assert_eq!(decision.disposition, action, "{record}");
    }
}

#[test]
fn spf_ptr_considers_only_the_first_ten_hosts() {
    let names: [String; 11] = std::array::from_fn(|i| format!("mx{i}.example.org"));
    for (index, expected) in [(9, spf::Verdict::Pass), (10, spf::Verdict::Fail)] {
        let mut hosts = names.each_ref().map(String::as_str);
        hosts[index] = "mail.example.com";
        let request = || spf::Request {
            root: "example.com",
            record: spf::Record::Txt(b"v=spf1 ptr -all"),
            client: [192, 0, 2, 128].into(),
        };
        let lookup = |query: spf::Query<'_>| match query {
            spf::Query::Ptr => spf::Answer::Hosts(&hosts),
            spf::Query::Address { .. } => spf::Answer::Addresses { matched: true },
            _ => spf::Answer::Invalid,
        };
        let include_policy = spf::Policy {
            strict: false,
            ..Default::default()
        };
        let redirect_policy = redirect::Policy {
            strict: false,
            ..Default::default()
        };
        let include =
            spf::SpfIncludeCycleGuard::default().evaluate(include_policy, NOW, request(), lookup);
        let redirect = redirect::SpfRedirectLoopGuard::default().evaluate(
            redirect_policy,
            NOW,
            request(),
            lookup,
        );
        assert_eq!(include.map(|r| r.verdict), Ok(expected));
        assert_eq!(redirect.map(|r| r.verdict), Ok(expected));
    }
}

#[test]
fn spf_invalid_prefix_is_permerror_even_after_matching_mechanism() {
    assert_eq!(
        evaluate_spf(b"v=spf1 ip4:192.0.2.128/32 -all")
            .unwrap()
            .verdict,
        spf::Verdict::Pass
    );
    for record in [
        "v=spf1 ip4:192.0.2.128/33 ~all",
        "v=spf1 ip4:192.0.2.128 ip4:192.0.2.128/33 -all",
    ] {
        let error = evaluate_spf(record.as_bytes()).unwrap_err();
        assert_eq!(error, spf::GuardError::InvalidRecord);
        assert_eq!(error.as_str(), "permerror");
    }
}

#[test]
fn quarantine_owner_cannot_release_unknown_or_high_risk_mail() {
    use quarantine::{Denial, QuarantineGuard, Release, Verdict};

    let item = quarantine::Item {
        tenant_id: 12,
        mailbox_id: 34,
        quarantine_id: 56,
        message_id: 78,
    };
    let policy = quarantine::ReleasePolicy {
        tenant_id: item.tenant_id,
        allow_user_release: true,
        allow_admin_override: true,
    };
    let owner = quarantine::Grant {
        tenant_id: item.tenant_id,
        mailbox_id: item.mailbox_id,
        actor_id: 90,
        role: quarantine::Role::MailboxUser,
    };
    let request = quarantine::ReleaseRequest {
        item,
        operation_id: [1; 16],
    };
    for (verdict, expected) in [
        (Verdict::Unknown, Err(Denial::UnknownVerdict)),
        (
            Verdict::HighConfidencePhish,
            Err(Denial::UserReleaseForbidden),
        ),
        (
            Verdict::HighConfidenceMalware,
            Err(Denial::UserReleaseForbidden),
        ),
        (Verdict::Spam, Ok(Release::Admitted)),
    ] {
        let mut guard = QuarantineGuard::new(item, owner.actor_id, verdict, NOW, 1).unwrap();
        assert_eq!(
            guard.release(policy, owner, request, None, NOW),
            expected,
            "{verdict:?}"
        );
    }
}

#[test]
fn arc_later_pass_cannot_repair_a_failed_or_missing_middle_set() {
    let mut fields = Vec::new();
    for i in 1..=3 {
        let cv = if i == 1 { "none" } else { "pass" };
        fields.push((
            "ARC-Authentication-Results",
            format!("i={i}; mx.example.com; spf=pass"),
        ));
        fields.push((
            "ARC-Message-Signature",
            format!("i={i}; a=rsa-sha256; d=example.com; s=mail; h=From:Subject; bh=Yg==; b=Yw=="),
        ));
        fields.push((
            "ARC-Seal",
            format!("i={i}; a=rsa-sha256; d=example.com; s=mail; cv={cv}; b=YQ=="),
        ));
    }
    let mut chain: Vec<_> = fields
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    assert_eq!(validate_arc_chain(&chain).unwrap().unwrap().instances(), 3);
    let failed = chain[5].1.replace("cv=pass", "cv=fail");
    chain[5].1 = &failed;
    assert_eq!(
        validate_arc_chain(&chain).unwrap_err(),
        ArcError::ChainFailed { instance: 2 }
    );
    chain.drain(3..6);
    assert_eq!(
        validate_arc_chain(&chain).unwrap_err(),
        ArcError::UnexpectedInstance
    );
}
