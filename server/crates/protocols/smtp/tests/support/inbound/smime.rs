//! The source message supplies the expected leaf certificate. Verification,
//! trust, policy disposition and recipient ownership are test decisions.
use super::{
    mail::{group, Policy, ACCEPT},
    warnings, *,
};
use mailparse::ParsedMail;
use openssl::{
    asn1::{Asn1Time, Asn1TimeRef},
    nid::Nid,
    pkcs7::{Pkcs7, Pkcs7Flags},
    stack::Stack,
    x509::X509NameRef,
};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Badge {
    None,
    Unverified,
    Invalid,
    Untrusted,
    Valid,
    ValidNoHarvest,
}
pub(super) const SIGNED: Policy = Policy {
    badge: Badge::Valid,
    ..ACCEPT
};
pub(super) const UNTRUSTED: Policy = Policy {
    badge: Badge::Untrusted,
    ..ACCEPT
};
pub(super) const INVALID: Policy = Policy {
    badge: Badge::Invalid,
    ..ACCEPT
};
pub(super) const UNVERIFIED: Policy = Policy {
    badge: Badge::Unverified,
    ..ACCEPT
};

fn unix(value: &Asn1TimeRef) -> i64 {
    let elapsed = Asn1Time::from_unix(0).unwrap().diff(value).unwrap();
    i64::from(elapsed.days) * 86_400 + i64::from(elapsed.secs)
}
fn common_name(name: &X509NameRef) -> String {
    name.entries_by_nid(Nid::COMMONNAME)
        .next()
        .unwrap()
        .data()
        .to_string()
        .unwrap()
}

pub(super) fn metadata(
    badge: Badge,
    msg: &ParsedMail<'_>,
    from: &str,
    harvest: &mut Value,
) -> Value {
    let mut fields = json!({"smime_status":null,"smime_signer_email":null,"smime_signer_cn":null,"smime_issuer_cn":null});
    fields["smime_status"] = match badge {
        Badge::None | Badge::Unverified => return fields,
        Badge::Invalid => {
            fields["smime_status"] = json!("invalid");
            return fields;
        }
        Badge::Valid | Badge::ValidNoHarvest => json!("valid"),
        Badge::Untrusted => json!("untrusted"),
    };
    let data = msg.subparts[1].get_body_raw().unwrap();
    let cms = Pkcs7::from_der(&data).unwrap();
    let signers = cms
        .signers(&Stack::new().unwrap(), Pkcs7Flags::empty())
        .unwrap();
    assert_eq!(signers.len(), 1);
    let cert = &signers[0];
    let names = cert.subject_alt_names().unwrap();
    let mut emails = names.iter().filter_map(|n| n.email());
    fields["smime_signer_email"] = json!(emails.next().unwrap());
    fields["smime_signer_cn"] = json!(common_name(cert.subject_name()));
    fields["smime_issuer_cn"] = json!(common_name(cert.issuer_name()));
    if badge == Badge::Valid {
        assert!(names
            .iter()
            .filter_map(|n| n.email())
            .any(|mail| mail.eq_ignore_ascii_case(from)));
        // The badge uses the first SAN. The upsert key is the verified
        // author address, including a match against a subsequent SAN.
        let row = json!({
            "owner_user_id":9348011,"email":from.to_lowercase(),
            "cert_pem":String::from_utf8(cert.to_pem().unwrap()).unwrap(),
            "fingerprint":format!("{:x}",Sha256::digest(cert.to_der().unwrap())),
            "not_before":unix(cert.not_before()),"not_after":unix(cert.not_after()),
            "source":"harvested",
        });
        let rows = harvest.as_array_mut().unwrap();
        if !rows.contains(&row) {
            rows.push(row);
        }
    }
    fields
}

#[tokio::test]
async fn detached_signatures_require_integrity_sender_binding_and_local_trust() {
    group(
        include_str!("../../../oracle/security-smime-requests.json"),
        &[
            ("smime-valid-global", SIGNED),
            ("smime-valid-domain", SIGNED),
            ("smime-foreign-domain-untrusted", UNTRUSTED),
            ("smime-no-anchor-untrusted", UNTRUSTED),
            ("smime-wrong-fingerprint-untrusted", UNTRUSTED),
            ("smime-expired-untrusted", UNTRUSTED),
            ("smime-future-untrusted", UNTRUSTED),
            ("smime-wrong-eku-untrusted", UNTRUSTED),
            ("smime-absent-eku", SIGNED),
            ("smime-from-mismatch", UNTRUSTED),
            ("smime-second-san-harvest", SIGNED),
            ("smime-direct-skips-harvest", SIGNED),
            ("smime-tampered-invalid", INVALID),
            ("smime-bad-der-invalid", INVALID),
            ("smime-bad-base64-nil", UNVERIFIED),
            ("smime-opaque-not-verified", UNVERIFIED),
            ("smime-unsigned-nil", ACCEPT),
            ("smime-x-protocol", SIGNED),
            ("smime-revoked-untrusted", UNTRUSTED),
            ("smime-valid-skips-warning", SIGNED),
            ("smime-untrusted-still-warns", UNTRUSTED),
            (
                "smime-valid-policy-reject-harvests",
                Policy {
                    badge: Badge::Valid,
                    ..warnings::REJECT
                },
            ),
        ],
        true,
    )
    .await;
}

#[tokio::test]
async fn harvest_is_best_effort_and_scoped_to_the_owner() {
    group(
        include_str!("../../../oracle/security-smime-bounds-v2-requests.json"),
        &[
            ("smime-stored-bundle-fingerprint-fence", UNTRUSTED),
            ("smime-repeated-harvest-upserts", SIGNED),
            (
                "smime-valid-condemned-still-harvested",
                Policy {
                    quarantine: Some("Smime.Test"),
                    scans: 1,
                    ..SIGNED
                },
            ),
            (
                "smime-harvest-failure-is-best-effort",
                Policy {
                    badge: Badge::ValidNoHarvest,
                    ..SIGNED
                },
            ),
            ("smime-anchor-read-failure-uses-bundle", UNTRUSTED),
            ("smime-revocation-read-failure-is-unknown", UNTRUSTED),
        ],
        true,
    )
    .await;
}

#[tokio::test]
async fn cms_framing_and_warning_exemption() {
    group(
        include_str!("../../../oracle/security-smime-framing-requests.json"),
        &[
            ("smime-cms-trailing-octet-invalid", INVALID),
            ("smime-cms-ber-indefinite-valid", SIGNED),
            ("smime-cms-truncated-invalid", INVALID),
        ],
        true,
    )
    .await;
    group(
        include_str!("../../../oracle/security-smime-mutations-requests.json"),
        &[
            ("smime-valid-exempts-actual-warning", SIGNED),
            (
                "smime-untrusted-injects-actual-warning",
                Policy {
                    warning: Some(warnings::FUZZY),
                    ..UNTRUSTED
                },
            ),
            (
                "smime-invalid-injects-actual-warning",
                Policy {
                    warning: Some(warnings::FUZZY),
                    ..INVALID
                },
            ),
        ],
        true,
    )
    .await;
}

#[test]
fn invalid_content_type_text_has_no_signed_classification() {
    use setjoin_smtp::smime::is_signed_message;
    assert!(is_signed_message(
        b"Content-Type: multipart/signed; boundary=b\r\n\r\n"
    ));
    for raw in [
        b"Content-Type: multipart/signed; boundary=\xff\r\n\r\n".as_slice(),
        b"Content-Type: application/pkcs7-mime; smime-type=signed-data\0\r\n\r\n",
    ] {
        assert!(!is_signed_message(raw));
    }
}

#[tokio::test]
async fn detached_signature_requires_canonical_base64() {
    let data: Vec<Value> =
        serde_json::from_str(include_str!("../../../oracle/security-smime-requests.json")).unwrap();
    let case = data
        .into_iter()
        .find(|s| s["name"] == "smime-valid-global")
        .unwrap();
    let raw = case["steps"][3]["send"].as_str().unwrap();
    let marker = "Content-Transfer-Encoding: base64\r\n\r\n";
    let (head, rest) = raw.split_once(marker).unwrap();
    let (body, tail) = rest.split_once("\r\n--smtp6-signed--").unwrap();
    assert!(body.ends_with("A="));
    let padded = body[..body.len() - 2].to_owned() + "B=";
    for encoding in [
        padded,
        body.replacen("\r\n", "", 1),
        body.replacen("\r\n", " \r\n", 1),
    ] {
        let mut altered = case.clone();
        altered["steps"][3]["send"] = json!(format!(
            "{head}{marker}{encoding}\r\n--smtp6-signed--{tail}"
        ));
        mail::run(&altered, UNVERIFIED, true).await;
    }
}
