//! Outcomes follow the supplied TLSA records, certificate chains, admin
//! settings and MTA-STS examples. None are inferred from the worker's output.
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Route {
    Plain,
    Encrypted,
    NoPolicyMx,
    NoTlsaAnswer,
    EncryptionRequired,
    UpgradeRefused,
    CertificateMismatch,
}

pub(super) fn route(name: &str, address: &str, tick: usize) -> Route {
    use Route::*;
    match name {
        "dane-live-enable-closes-idle-plaintext" if tick == 0 => Plain,
        "dane-live-enable-closes-idle-plaintext"
        | "dane-lookup-failure"
        | "servfail-is-unreachable"
        | "refused-is-unreachable"
        | "tls-rpt-dane-failure-aggregates" => NoTlsaAnswer,

        // Leaf hashes cannot stand in for CA trust anchors (usages 0 and 2).
        "usage-0"
        | "usage-2"
        | "authenticated-mismatch"
        | "dane-ta-without-linkage-rejected"
        | "dane-pkix-ta-leaf-hash-rejected"
        | "report-dane-mismatch" => CertificateMismatch,
        "pool-session-without-a-matching-record-is-not-reused" if address == "two@dest.test" => {
            CertificateMismatch
        }
        "pool-two-unsigned-before-dane" if address == "three@dest.test" => CertificateMismatch,
        "pool-plaintext-cannot-serve-new-dane" if address == "two@dest.test" => EncryptionRequired,
        "pool-plaintext-cannot-serve-new-dane" => Plain,
        "admin-enforce-no-starttls"
        | "authenticated-record-requires-starttls"
        | "unusable-record-still-requires-starttls"
        | "cached-enforce-no-starttls"
        | "cached-enforce-overrides-admin-skip"
        | "cached-case-and-dot-match"
        | "cached-lowercase-mode-cannot-override"
        | "cached-extra-null-mode"
        | "cached-extra-null-mx"
        | "report-required-tls-absence" => EncryptionRequired,
        "cached-enforce-mx-mismatch"
        | "cached-wildcard-unrelated-mx"
        | "wildcard-unrelated-mx"
        | "mta-skipped-mx-does-not-record-tls-session" => NoPolicyMx,
        "starttls-rejected" | "report-starttls-rejection" => UpgradeRefused,

        "starttls-pooled"
        | "final-line-starttls"
        | "admin-enforce-wins-skip"
        | "dane-overrides-admin-skip"
        | "usage-1"
        | "unusable-usage"
        | "unusable-selector"
        | "unusable-matching"
        | "unusable-empty"
        | "rollover-match-first"
        | "rollover-match-second"
        | "second-lookup-failure"
        | "second-lookup-unsigned"
        | "ad-takes-precedence-over-rcode"
        | "pool-session-without-a-matching-record-is-not-reused"
        | "pool-two-unsigned-before-dane"
        | "dane-ee-self-signed-skips-pkix"
        | "dane-ta-linked-chain-accepted"
        | "dane-pkix-ta-linked-chain-accepted"
        | "cached-enforce-tls-pooled"
        | "fetch-enforce-persist-and-cache"
        | "gzip-policy-is-decoded-before-parsing" => Encrypted,
        n if n.starts_with("dane-ee-selector-") => Encrypted,

        "admin-skip-starttls"
        | "unsigned-mismatch-ignored"
        | "authenticated-nodata"
        | "authenticated-nxdomain"
        | "unsigned-nxdomain"
        | "cached-testing-mx-mismatch-allows-plaintext"
        | "cached-mode-none-does-not-enforce"
        | "cached-unknown-mode-does-not-enforce"
        | "cached-expired-policy-is-ignored"
        | "cached-invalid-version-ignored"
        | "cached-policy-feature-off"
        | "cached-numeric-version"
        | "report-success-even-for-plaintext"
        | "disabled-reporting-does-not-record"
        | "absent-rua-still-records-session"
        | "report-version-prefix-and-trim"
        | "report-first-rua-wins"
        | "report-mx-fallback-records-each-attempt"
        | "report-smtp-rejection-is-validation-failure"
        | "report-write-failure-does-not-block-delivery"
        | "report-storage-unavailable" => Plain,

        // These are plain SMTP deliveries with local, MX or peer failures.
        "all-delivered-repeat"
        | "partial-first-rejected"
        | "oldest-ten-concurrent"
        | "future-backlog-alert"
        | "from-crlf"
        | "recipient-control"
        | "recipient-del"
        | "attempt-log-connection-lost"
        | "delivered-update-connection-lost"
        | "trace-connection-lost"
        | "receipt-commit-refused"
        | "unlinked-legacy"
        | "data-refused"
        | "final-deferred"
        | "rcpt-251-is-accepted"
        | "malformed-reply"
        | "bad-greeting"
        | "mx-fallback"
        | "pooled-failure-retries-fresh"
        | "stored-valid-ciphertext"
        | "timeout-mail"
        | "timeout-rcpt"
        | "timeout-greeting"
        | "timeout-ehlo"
        | "timeout-data"
        | "timeout-final" => Plain,
        n if n.starts_with("deferred-")
            || n.starts_with("permanent-")
            || n.starts_with("unwrap-") =>
        {
            Plain
        }
        n if fetch(n).is_some() => Plain,
        _ => panic!("missing transport decision for {name}"),
    }
}

/// Number of fetches and the policy to persist, from the DNS and HTTP inputs.
/// All these messages have two recipients. A failed fetch or invalid policy
/// must leave the second lookup free to try again.
pub fn fetch(name: &str) -> Option<(usize, Option<Value>)> {
    let policy = |mode: &str, host: &str, age: i64| {
        json!({
            "domain":"dest.test","fresh":true,
            "policy":{"Version":"STSv1","Mode":mode,"MX":[host],"MaxAge":age}
        })
    };
    let testing = |age: i64| Some(policy("testing", "localhost", age));
    Some(match name {
        "missing-dns-is-no-policy"
        | "dns-servfail-is-no-policy"
        | "no-id-does-not-fetch"
        | "id-without-version"
        | "last-empty-id-cancels-fetch" => (0, None),
        "http-error-is-no-policy"
        | "redirect-is-not-followed"
        | "none-is-not-cached"
        | "unknown-mode"
        | "invalid-version-is-not-cached"
        | "missing-mx-is-not-cached"
        | "empty-mx"
        | "policy-fields-beyond-body-limit-ignored"
        | "max-age-default-invalid-and-nonpositive"
        | "max-age-numeric-prefix"
        | "max-age-overflow" => (2, None),
        "failed-persistence-still-caches-in-memory" => (1, None),
        "testing-caches-without-enforcing" => (1, testing(3600)),
        "long-validity-is-cached" => (1, testing(10_000_000_000)),
        "valid-policy-before-body-limit-caches" => (1, testing(86400)),
        "wildcard-unrelated-mx" => (1, Some(policy("enforce", "*.dest.test", 86400))),
        "fetch-enforce-persist-and-cache" | "gzip-policy-is-decoded-before-parsing" => {
            (1, Some(policy("enforce", "localhost", 3600)))
        }
        _ => return None,
    })
}

pub(super) fn report(name: &str, host: &str, reason: &str, count: usize) -> Option<Value> {
    let result = match name {
        "report-starttls-rejection" | "report-required-tls-absence" => "starttls-not-supported",
        "tls-rpt-dane-failure-aggregates" => "dane-required",
        "report-dane-mismatch" => "tlsa-invalid",
        "report-smtp-rejection-is-validation-failure" => "validation-failure",
        "report-mx-fallback-records-each-attempt" if host == "mx.first.test." => {
            "validation-failure"
        }
        "report-mx-fallback-records-each-attempt"
        | "report-success-even-for-plaintext"
        | "absent-rua-still-records-session"
        | "report-version-prefix-and-trim"
        | "report-first-rua-wins" => "success",
        _ => return None,
    };
    let uri = match name {
        "absent-rua-still-records-session" | "report-version-prefix-and-trim" => "",
        "report-first-rua-wins" => "mailto:first@example.test",
        _ => "https://reports.example.test",
    };
    let (kind, lines) = if name == "report-dane-mismatch" {
        (
            "tlsa",
            vec!["3 0 1 8810ad581e59f2bc3928b261707a71308f7e139eb04820366dc4d5c18d980225"],
        )
    } else {
        ("no-policy-found", vec![])
    };
    Some(json!({
        "domain":"dest.test","host":host.trim_end_matches('.'),"ip":"","result":result,
        "failure":reason,"uri":uri,"count":count,"today":true,"type":kind,
        "evidence":{"policy_string":lines,"mx_host":[]}
    }))
}
