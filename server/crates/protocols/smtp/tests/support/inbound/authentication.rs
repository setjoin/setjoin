//! DNS and signed-message fixtures exercise the actual inbound listener.
//! Explicit policy outcomes follow docs/ref/protocols/email-auth.md.
use super::{
    mail::{group, Policy, ACCEPT},
    *,
};
const fn spf(result: &'static str) -> Policy {
    Policy {
        spf: result,
        ..ACCEPT
    }
}
const fn dkim(result: &'static str) -> Policy {
    Policy {
        dkim: result,
        ..ACCEPT
    }
}

#[tokio::test]
async fn spf_checks_the_mail_identity() {
    group(
        include_str!("../../../oracle/spf-pass-requests.json"),
        &[("SPF passes from MAIL identity", spf("pass"))],
        false,
    )
    .await;
}

#[tokio::test]
async fn spf_mechanisms_errors_and_limits() {
    const PASS: Policy = spf("pass");
    const FAIL: Policy = spf("fail");
    const PERM: Policy = spf("permerror");
    const TEMP: Policy = spf("temperror");
    group(
        include_str!("../../../oracle/spf-mechanisms-requests.json"),
        &[
            ("fail", FAIL),
            ("softfail", spf("softfail")),
            ("neutral", spf("neutral")),
            ("empty-record", spf("neutral")),
            ("unknown-mechanism", PERM),
            ("mixed-case", PASS),
            ("ip4-miss", FAIL),
            ("malformed-ip", PERM),
            ("prefix-version", ACCEPT),
            ("ip6-miss", FAIL),
            ("a-cidr-no-address", FAIL),
            ("no-spf", ACCEPT),
            ("nxdomain", ACCEPT),
            ("temporary-dns", TEMP),
            ("multiple-records", PERM),
            ("match-a", PASS),
            ("match-a-host.test", PASS),
            ("match-mx", PASS),
            ("mx-address-temporary", TEMP),
            ("match-ptr", PASS),
            ("empty-exists-result", FAIL),
            ("match-exists-%{l}.%{d}", PASS),
            ("match-include-include.test", PASS), // RFC 7208 §6.1 ignores redirect when all is present.
            ("match-redirect=include.test", FAIL),
            ("dns-error-a", TEMP),
            ("dns-error-mx", TEMP),
            // RFC 7208 §5.5 ignores failed PTR resolution.
            ("dns-error-ptr", FAIL),
            ("dns-error-exists-bad.test", TEMP),
            ("include-fail", FAIL),
            ("include-none", PERM),
            ("include-temp", TEMP),
            ("include-perm", PERM),
            ("include-loop", PERM),
            ("a-budget-exceeded", PERM),
            ("redirect-applied-last", PASS),
        ],
        false,
    )
    .await;
}

/// Re-sign the original header/body bytes with OpenSSL and no expiry
/// or body length. Preserve malformed DNS and header/body test inputs.
fn full_message(case: &Value, name: &str) -> Value {
    use crate::dkim::{signed, BODY};
    let mut renewed = case.clone();
    let source = case["steps"][5]["send"].as_str().unwrap();
    let wire = &source[source.find("From:").unwrap()..];
    let alg = match name {
        "ed25519-direct-data" => "ed-direct",
        "ed-algorithm-rsa-key" => "ed25519-sha256",
        _ => "rsa-sha256",
    };
    let mode = if name == "simple-signature" {
        "simple/simple"
    } else {
        "relaxed/relaxed"
    };
    let message = if name == "zero-length-empty-body" {
        signed(wire, "", mode, "l=0; ", alg)
    } else {
        signed(wire, BODY, mode, "", alg)
    };
    renewed["steps"][5]["send"] = json!(match name {
        "bad-signature" => message.replace("; b=", "; b=AAAA"),
        "duplicate-domain" => message.replace("; d=", "; d=victim.test; d="),
        "unsigned-query-identity-tags" =>
            message.replace("; b=", "; q=invalid; i=forged@victim.test; z=other; b="),
        "passing-second-signature" => format!("{}\r\n{message}", source.lines().next().unwrap()),
        _ => message,
    });
    renewed
}

#[tokio::test]
async fn dkim_signature_verdict_reaches_each_delivery() {
    const PASS: Policy = dkim("pass");
    const FAIL: Policy = dkim("fail");
    const PERM: Policy = dkim("permerror");
    // A historical signature may be expired or include nonzero l=.
    // Exercise both the immutable input and the intended full-body check.
    let plans = [
        ("unsigned", ACCEPT, None),
        ("missing-selector", PERM, None),
        ("rsa-pass", PERM, Some(PASS)),
        ("expired-signature", FAIL, None),
        ("simple-signature", FAIL, Some(PASS)),
        ("header-whitespace", FAIL, Some(PASS)),
        ("body-relaxation", FAIL, Some(PASS)),
        ("signed-prefix-with-untrusted-tail", PERM, None),
        // The original b= does not verify against its supplied public key.
        ("zero-length-empty-body", FAIL, Some(PASS)),
        ("tampered-body", PERM, Some(FAIL)),
        ("tampered-header", PERM, Some(FAIL)),
        ("dns-nxdomain", PERM, Some(PERM)),
        ("dns-temporary", PERM, Some(dkim("temperror"))),
        ("no-key-record", PERM, Some(PERM)),
        ("revoked-key", PERM, Some(FAIL)),
        ("bad-base64-key", PERM, Some(PERM)),
        ("not-spki", PERM, Some(FAIL)),
        ("rsa-sha1-forbidden", PERM, None),
        ("unsupported-algorithm", PERM, None),
        ("rsa-algorithm-ed-key", PERM, Some(FAIL)),
        ("ed25519-direct-data", FAIL, Some(FAIL)),
        ("ed-algorithm-rsa-key", FAIL, Some(FAIL)),
        ("bad-signature", PERM, Some(FAIL)),
        ("duplicate-domain", PERM, Some(FAIL)),
        ("unsigned-query-identity-tags", PERM, Some(FAIL)),
        ("passing-second-signature", PERM, Some(PASS)),
        ("unknown-canonicalization", PERM, None),
        ("duplicate-from", FAIL, Some(FAIL)),
    ];
    for (case, (name, original, renewed)) in cases(
        include_str!("../../../oracle/dkim-requests.json"),
        &plans.map(|(name, _, _)| name),
    )
    .iter()
    .zip(plans)
    {
        mail::run(case, original, false).await;
        if let Some(policy) = renewed {
            mail::run(&full_message(case, name), policy, false).await;
        }
    }
}

pub(super) const PASS: Policy = Policy {
    dmarc: "pass",
    report_pct: Some(100),
    ..spf("pass")
};
#[tokio::test]
async fn dmarc_alignment_policy_and_reports() {
    const NO_POLICY: Policy = spf("fail");
    const MONITOR: Policy = Policy {
        dmarc: "fail",
        report_pct: Some(100),
        ..NO_POLICY
    };
    const REJECT: Policy = Policy {
        status: Code(550, "Message rejected per DMARC policy"),
        uploaded: false,
        ..MONITOR
    };
    let plans = [
        ("no-policy", NO_POLICY),
        (
            "temporary-policy",
            Policy {
                dmarc: "temperror",
                ..NO_POLICY
            },
        ),
        ("spf-aligned-pass", PASS),
        ("reject", REJECT),
        (
            "quarantine",
            Policy {
                score: 10.,
                ..MONITOR
            },
        ),
        ("monitor-only", MONITOR),
        ("unknown-policy", NO_POLICY),
        ("strict-default-unaligned", PASS),
        ("explicit-relaxed-aligned", PASS),
        (
            "explicit-strict-unaligned",
            Policy {
                spf: "pass",
                ..REJECT
            },
        ),
        ("pct-zero-sampled-out", NO_POLICY),
        (
            "pct-zero-without-id-still-reject",
            Policy {
                report_pct: Some(0),
                ..REJECT
            },
        ),
        ("pct-negative-sampled-out", NO_POLICY),
        ("pct-over-100", REJECT),
        ("organizational-fallback", REJECT),
        ("subdomain-policy-ignored", REJECT),
        ("lowercase-version-ignored", NO_POLICY),
        ("concatenated-multiple-records", NO_POLICY),
        ("repeated-pass-report", PASS),
        ("two-recipients-two-reports", MONITOR),
        (
            "dkim-aligned-pass",
            Policy {
                dkim: "permerror",
                ..REJECT
            },
        ),
    ];
    for (case, (name, policy)) in cases(
        include_str!("../../../oracle/dmarc-requests.json"),
        &plans.map(|(name, _)| name),
    )
    .iter()
    .zip(plans)
    {
        mail::run(case, policy, false).await;
        if name == "dkim-aligned-pass" {
            mail::run(
                &full_message(case, name),
                Policy {
                    spf: "fail",
                    dkim: "pass",
                    ..PASS
                },
                false,
            )
            .await;
        }
    }
}
