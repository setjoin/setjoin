#![forbid(unsafe_code)]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use setjoin_certificates::{
    acme_challenge_token_guard::{Challenge, ChallengeGuard, ChallengeKind, Denial},
    acme_renew_cadence_guard as renewal, certificate, first_certificate_dates, first_pem_bytes,
    hybrid_trust::{
        Binding, CertificatePins, MatchedPin, Purpose, Rollover, TrustError, TrustPolicy,
    },
    parse_chain,
    self_signed::{generate, CertificateParams, GeneratedCertificate, GenerationError},
    validate_chain, ChainError,
};
use x509_parser::extensions::GeneralName;

const START: i64 = 1_800_000_000;
const END: i64 = START + 90 * 86_400;

fn issue() -> GeneratedCertificate {
    let mut params = CertificateParams::new(START, END);
    params.common_name = Some("legacy.example.com");
    params.dns_names = &["mail.example.com"];
    generate(&params).unwrap()
}

#[test]
fn import_accepts_the_last_valid_second_and_checks_the_first_certificate() {
    let leaf = issue();
    let pem = leaf.certificate_pem.as_bytes();
    assert_eq!(first_certificate_dates(pem), Some((START, END)));
    let imported = validate_chain(pem, END).unwrap();
    assert_eq!(imported.len(), 1);
    assert_eq!(imported[0].pem, leaf.certificate_pem);
    assert_eq!(validate_chain(pem, END + 1), Err(ChainError::Expired));

    let mut params = CertificateParams::new(END, END + 86_400);
    params.dns_names = &["mail.example.com"];
    let replacement = generate(&params).unwrap();
    let new_pem = replacement.certificate_pem.as_bytes();
    let old_first = [pem, new_pem].concat();
    let new_first = [new_pem, pem].concat();
    assert_eq!(
        validate_chain(&old_first, END + 1),
        Err(ChainError::Expired)
    );
    assert_eq!(validate_chain(&new_first, END + 1).unwrap().len(), 2);
}

#[test]
fn inline_begin_in_a_pem_header_cannot_hide_an_invalid_first_certificate() {
    let leaf = issue();
    let invalid = "-----BEGIN CERTIFICATE-----\nComment: -----BEGIN OTHER-----\n\n\
                   MAA=\n-----END CERTIFICATE-----\n";
    for prefix in ["", "preamble\r\n"] {
        let bundle = format!("{prefix}{invalid}{}", leaf.certificate_pem);
        assert_eq!(first_pem_bytes(bundle.as_bytes()), Some(vec![0x30, 0x00]));
        assert_eq!(parse_chain(bundle.as_bytes()), Err(ChainError::Invalid));
    }
}

#[test]
fn malformed_tail_invalidates_the_bundle_even_when_metadata_is_readable() {
    let leaf = issue();
    let pem = leaf.certificate_pem.as_bytes();
    for tail in [
        "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n",
        leaf.csr_pem.as_str(),
        "trailing data",
    ] {
        let bundle = [pem, tail.as_bytes()].concat();
        assert_eq!(first_certificate_dates(&bundle), Some((START, END)));
        assert_eq!(parse_chain(&bundle), Err(ChainError::Invalid));
        assert_eq!(validate_chain(&bundle, END), Err(ChainError::Invalid));
    }
}

#[test]
fn retiring_pin_requires_both_grace_and_certificate_validity() {
    let old = issue();
    let new = issue();
    let binding = Binding {
        tenant_id: "example.com",
        issuer: "mail.example.com",
        purpose: Purpose::SmtpTls,
    };
    let policy = TrustPolicy {
        binding,
        current: CertificatePins::from_der(&new.certificate_der).unwrap(),
        rollover: Some(Rollover {
            previous: CertificatePins::from_der(&old.certificate_der).unwrap(),
            not_before: END - 60,
            not_after: END - 1,
        }),
    };
    let previous = |now| policy.verify(binding, &old.certificate_der, now);
    assert_eq!(previous(END - 61), Err(TrustError::OutsideGraceWindow));
    assert_eq!(previous(END - 60), Ok(MatchedPin::Previous));
    assert_eq!(previous(END - 1), Ok(MatchedPin::Previous));
    assert_eq!(previous(END), Err(TrustError::OutsideGraceWindow));
    let extended = TrustPolicy {
        rollover: Some(Rollover {
            not_after: END + 60,
            ..policy.rollover.unwrap()
        }),
        ..policy
    };
    assert_eq!(
        extended.verify(binding, &old.certificate_der, END + 1),
        Err(TrustError::Expired)
    );

    let current = |now| policy.verify(binding, &new.certificate_der, now);
    assert_eq!(current(START - 1), Err(TrustError::NotYetValid));
    assert_eq!(current(START), Ok(MatchedPin::Current));
    assert_eq!(current(END), Ok(MatchedPin::Current));
    assert_eq!(current(END + 1), Err(TrustError::Expired));
}

#[test]
fn http_proof_is_bound_to_the_dns_san_and_consumed_once() {
    let leaf = issue();
    let cert = certificate::parse(&leaf.certificate_der).unwrap();
    let san = cert.subject_alternative_name().unwrap().unwrap();
    let [GeneralName::DNSName(domain)] = san.value.general_names.as_slice() else {
        panic!("expected one DNS SAN");
    };
    let challenge = Challenge {
        tenant_id: 1,
        kind: ChallengeKind::Http01,
        domain,
        token: "DGyRejmCefe7v4NfDGDKfA",
    };
    let thumbprint = [7; 32];
    let proof = format!("{}.{}", challenge.token, URL_SAFE_NO_PAD.encode(thumbprint));
    let mut guard = ChallengeGuard::default();
    assert_eq!(
        guard.register(challenge, &thumbprint, 60, START),
        Ok(START + 60)
    );
    for domain in [
        "legacy.example.com",
        "sub.mail.example.com",
        "mail.example.org",
    ] {
        assert_eq!(
            guard.complete(
                Challenge {
                    domain,
                    ..challenge
                },
                &proof,
                START
            ),
            Err(Denial::InvalidChallenge)
        );
    }
    let same_host = Challenge {
        domain: "MAIL.example.com",
        ..challenge
    };
    assert_eq!(guard.complete(same_host, &proof, START + 59), Ok(()));
    assert_eq!(
        guard.complete(challenge, &proof, START + 59),
        Err(Denial::InvalidChallenge)
    );

    let mut pending = ChallengeGuard::default();
    pending.register(challenge, &thumbprint, 60, START).unwrap();
    assert_eq!(
        pending.complete(challenge, &proof, START + 60),
        Err(Denial::InvalidChallenge)
    );
    assert_eq!(
        pending.complete(challenge, &proof, START + 59),
        Err(Denial::InvalidTime)
    );
}

#[test]
fn wildcard_san_requires_a_whole_leftmost_label_and_dns_challenge() {
    for name in ["m*.example.com", "mail.*.example.com", "*.*.example.com"] {
        let mut params = CertificateParams::new(START, END);
        let names = [name];
        params.dns_names = &names;
        assert_eq!(
            generate(&params).unwrap_err(),
            GenerationError::InvalidDnsName
        );
    }
    let mut params = CertificateParams::new(START, END);
    params.dns_names = &["*.example.com"];
    let leaf = generate(&params).unwrap();
    let cert = certificate::parse(&leaf.certificate_der).unwrap();
    let san = cert.subject_alternative_name().unwrap().unwrap();
    let [GeneralName::DNSName(domain)] = san.value.general_names.as_slice() else {
        panic!("expected one wildcard SAN");
    };
    assert_eq!(*domain, "*.example.com");
    let mut guard = ChallengeGuard::default();
    let challenge = Challenge {
        tenant_id: 1,
        kind: ChallengeKind::Http01,
        domain,
        token: "h2V1M82ATogJt9wLbS7oPg",
    };
    assert_eq!(
        guard.register(challenge, &[8; 32], 1, START),
        Err(Denial::InvalidChallenge)
    );
    let dns = Challenge {
        kind: ChallengeKind::Dns01,
        ..challenge
    };
    assert_eq!(guard.register(dns, &[8; 32], 1, START), Ok(START + 1));
}

#[test]
fn renewal_rejects_shared_keys_and_cannot_reactivate_a_revoked_account() {
    use renewal::{AcmeRenewCadenceGuard, Binding, Denial, Status};

    let leaf = issue();
    let pins = CertificatePins::from_der(&leaf.certificate_der).unwrap();
    let digest = pins.spki_sha256.unwrap();
    let current = Binding::new(1, 2, 3, 1, digest).unwrap();
    let reused = Binding::new(1, 4, 5, 1, digest).unwrap();
    assert!(matches!(
        AcmeRenewCadenceGuard::new(1, &[current.clone(), reused]),
        Err(Denial::KeyReuse)
    ));
    let mut guard = AcmeRenewCadenceGuard::new(1, std::slice::from_ref(&current)).unwrap();
    assert_eq!(
        guard.observe(&current, Status::Unknown),
        Err(Denial::UnknownStatus)
    );
    assert_eq!(guard.observe(&current, Status::Active), Ok(()));
    assert_eq!(
        guard.observe(&current, Status::AccountRevoked),
        Err(Denial::AccountRevoked)
    );
    assert_eq!(
        guard.observe(&current, Status::Active),
        Err(Denial::AccountRevoked)
    );
}
