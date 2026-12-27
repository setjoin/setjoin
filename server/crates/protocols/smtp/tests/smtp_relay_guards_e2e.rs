#![forbid(unsafe_code)]

use setjoin_contracts::ids::Generation;
use setjoin_smtp::mail_auth::MailAuth;
use setjoin_smtp::{
    envelope_sender_size_guard as mail, rcpt_domain_relay_guard as relay, relay_hop_guard as trace,
    starttls_strip_detect_guard as tls,
};
use std::sync::Arc;
use tls::Transport::{Plaintext, Tls};

#[path = "support/auth_dns.rs"]
mod auth_dns;
#[path = "support/dkim.rs"]
mod dkim;

#[tokio::test]
async fn dkim_rejects_same_length_body_and_signed_subject_substitutions() {
    let auth = MailAuth::new(
        Default::default(),
        Arc::new(auth_dns::FixtureDns(dkim::dns())),
    );
    let signed = dkim::rsa_message();
    let original = auth.verify_dkim(signed.as_bytes()).await;
    assert_eq!(original.result, "pass");
    assert_eq!(original.domains, [dkim::DOMAIN]);

    for (field, changed) in [
        ("body", signed.replace("body line", "body edit")),
        ("subject", signed.replace("DKIM fixture", "Fake invoice")),
    ] {
        assert_eq!(changed.len(), signed.len(), "{field}");
        let verdict = auth.verify_dkim(changed.as_bytes()).await;
        assert_eq!(verdict.result, "fail", "{field}");
        assert!(verdict.domains.is_empty(), "{field}");
    }
}

#[tokio::test]
async fn dkim_verifies_the_last_subject_when_a_duplicate_is_injected() {
    let auth = MailAuth::new(
        Default::default(),
        Arc::new(auth_dns::FixtureDns(dkim::dns())),
    );
    let signed = dkim::rsa_message();
    let subject = "Subject: DKIM fixture";
    let injected = "sUbJeCt: Updated invoice";

    // h= lists Subject once. A prepended duplicate remains unsigned and
    // must be rejected separately by the mail-security header guard.
    let before = signed.replace(subject, &format!("{injected}\r\n{subject}"));
    let verdict = auth.verify_dkim(before.as_bytes()).await;
    assert_eq!(verdict.result, "pass");
    assert_eq!(verdict.domains, [dkim::DOMAIN]);

    let after = signed.replace(subject, &format!("{subject}\r\n{injected}"));
    let verdict = auth.verify_dkim(after.as_bytes()).await;
    assert_eq!(verdict.result, "fail");
    assert!(verdict.domains.is_empty());
}

fn routes() -> relay::RcptDomainRelayGuard {
    relay::RcptDomainRelayGuard::new(relay::Policy {
        tenant_id: 1,
        generation: Generation(2),
        accepted_domains: &[relay::AcceptedDomain {
            tenant_id: 1,
            name: "example.org",
            verified: true,
        }],
        partner: Some(relay::Partner {
            tenant_id: 1,
            connector_id: 7,
            destinations: &["example.net"],
        }),
        allow_ip_literals: false,
        max_recipients: 2,
        max_hops: 8,
    })
    .expect("valid routing policy")
}

fn inbound(tls_active: bool) -> relay::Session<'static> {
    relay::Session {
        tenant_id: 1,
        generation: Generation(2),
        tls_active,
        source: relay::Source::Inbound,
    }
}

#[test]
fn inbound_tls_does_not_grant_relay_even_after_a_local_recipient() {
    let guard = routes();
    for secure in [false, true] {
        let local = guard
            .admit(inbound(secure), 0, 0, "user@example.org")
            .unwrap();
        assert_eq!(local.route(), relay::Route::Local);
        for remote in [
            "user@example.com",
            "user@example.net",
            "user@example.org.example.com",
        ] {
            assert_eq!(
                guard.admit(inbound(secure), 1, 0, remote).err(),
                Some(relay::Rejection::RelayDenied),
                "{remote} with TLS={secure}"
            );
        }
    }
}

#[test]
fn partner_requires_verified_connector_and_encrypted_handoff() {
    let guard = routes();
    let partner = |id| relay::Session {
        source: relay::Source::Partner {
            verified_connector_id: id,
        },
        ..inbound(true)
    };
    let address = "user@example.net";
    for id in [None, Some(8)] {
        assert_eq!(
            guard.admit(partner(id), 0, 0, address).err(),
            Some(relay::Rejection::RelayDenied)
        );
    }
    let accepted = guard.admit(partner(Some(7)), 0, 0, address).unwrap();
    assert_eq!(accepted.route(), relay::Route::Partner);
    assert_eq!(
        accepted.delivery_address(0, false),
        Err(relay::Rejection::TlsRequired)
    );
    assert_eq!(accepted.delivery_address(0, true), Ok(address));
}

#[test]
fn repeated_rcpt_counts_toward_the_envelope_limit() {
    let guard = routes();
    let mut accepted = Vec::new();
    for address in ["a@example.org", "a@example.org"] {
        accepted.push(
            guard
                .admit(inbound(false), accepted.len(), 0, address)
                .unwrap(),
        );
    }
    assert_eq!(
        guard
            .admit(inbound(false), accepted.len(), 0, "b@example.org")
            .err(),
        Some(relay::Rejection::TooManyRecipients)
    );
}

#[test]
fn unfolded_header_injection_is_rejected_before_private_fields_are_stripped() {
    let peer = "192.0.2.10";
    let policy = trace::Policy {
        local_relay: "mx.example.org",
        trusted_relays: &[peer],
        max_hops: 8,
    };
    let clean = policy
        .check(peer, &[("Subject", "hello"), ("X-Internal-Route", "local")])
        .unwrap();
    assert_eq!(clean.headers, [("Subject", "hello")]);
    for name in ["Subject", "X-Internal-Route"] {
        for separator in ["\r\n", "\r", "\n"] {
            let value = format!("hello{separator}Bcc: other@example.net");
            assert_eq!(
                policy.check(peer, &[(name, &value)]).err(),
                Some(trace::Rejection::InvalidHeader)
            );
        }
    }
}

#[test]
fn size_ceiling_applies_to_declarations_and_measured_data() {
    let policy = mail::Policy {
        max_message_bytes: 64,
        require_size: false,
        eight_bit_mime: false,
        smtp_utf8: false,
    };
    let admit = |argument| mail::EnvelopeSenderSizeGuard::admit(policy, argument);
    assert_eq!(
        admit("FROM:<a@example.org> SIZE=65"),
        Err(mail::Error::TooLarge)
    );
    for (argument, declared_size, limit) in [
        ("FROM:<a@example.org>", None, 64),
        ("FROM:<a@example.org> SIZE=64", Some(64), 64),
        ("FROM:<a@example.org> SIZE=32", Some(32), 32),
    ] {
        let transfer = mail::Transfer {
            declared_size,
            message_bytes: limit,
            has_utf8_headers: false,
            has_eight_bit_body: false,
        };
        let guard = admit(argument).unwrap();
        assert_eq!(guard.limit(), limit);
        assert_eq!(guard.finish(transfer), Ok(()));
        assert_eq!(
            admit(argument).unwrap().finish(mail::Transfer {
                message_bytes: limit + 1,
                ..transfer
            }),
            Err(mail::Error::TooLarge)
        );
    }
}

const LIVE: tls::Live = tls::Live {
    binding: tls::Binding {
        tenant_id: 1,
        conn_id: 3,
        generation: Generation(2),
    },
    strip_detected: false,
    aborted: false,
};
const POLICY: tls::Policy = tls::Policy {
    require_tls: false,
    max_extensions: 8,
};
const OFFER: tls::Event<'static> = tls::Event::Ehlo {
    transport: Plaintext,
    extensions: &["SIZE 64", "STARTTLS"],
};

fn command(transport: tls::Transport, wire: &[u8]) -> tls::Event<'_> {
    tls::Event::Command {
        transport,
        wire,
        buffered_bytes: 0,
    }
}

const MAIL: &[u8] = b"MAIL FROM:<a@example.org>\r\n";

#[test]
fn withdrawn_starttls_offer_permanently_blocks_plaintext_fallback() {
    let mut guard = tls::StartTlsStripDetectGuard::new(LIVE.binding).unwrap();
    guard.apply(LIVE, POLICY, OFFER, 1).unwrap();
    assert_eq!(
        guard.apply(LIVE, POLICY, command(Plaintext, MAIL), 2),
        Err(tls::Error::TlsRequired)
    );
    let stripped = tls::Event::Ehlo {
        transport: Plaintext,
        extensions: &["SIZE 64"],
    };
    assert_eq!(
        guard.apply(LIVE, POLICY, stripped, 3),
        Err(tls::Error::StripDetected)
    );
    assert_eq!(
        guard.apply(LIVE, POLICY, command(Plaintext, MAIL), 4),
        Err(tls::Error::StripDetected)
    );
}

#[test]
fn starttls_rejects_buffered_plaintext_even_for_a_partial_command() {
    for buffered_bytes in [1, MAIL.len()] {
        let mut guard = tls::StartTlsStripDetectGuard::new(LIVE.binding).unwrap();
        guard.apply(LIVE, POLICY, OFFER, 1).unwrap();
        let upgrade = tls::Event::Command {
            transport: Plaintext,
            wire: b"STARTTLS\r\n",
            buffered_bytes,
        };
        assert_eq!(
            guard.apply(LIVE, POLICY, upgrade, 2),
            Err(tls::Error::Aborted)
        );
        assert_eq!(
            guard.apply(LIVE, POLICY, tls::Event::VerifiedTls, 3),
            Err(tls::Error::Aborted)
        );
    }
}

#[test]
fn fresh_tls_ehlo_allows_one_mail_command_but_never_a_smuggled_second_line() {
    let mut guard = tls::StartTlsStripDetectGuard::new(LIVE.binding).unwrap();
    guard.apply(LIVE, POLICY, OFFER, 1).unwrap();
    guard
        .apply(LIVE, POLICY, command(Plaintext, b"STARTTLS\r\n"), 2)
        .unwrap();
    guard
        .apply(LIVE, POLICY, tls::Event::VerifiedTls, 3)
        .unwrap();
    assert_eq!(
        guard.apply(LIVE, POLICY, command(Tls, MAIL), 4),
        Err(tls::Error::EhloRequired)
    );
    let fresh = tls::Event::Ehlo {
        transport: Tls,
        extensions: &["SIZE 64"],
    };
    guard.apply(LIVE, POLICY, fresh, 5).unwrap();
    guard.apply(LIVE, POLICY, command(Tls, MAIL), 6).unwrap();
    let injected = b"MAIL FROM:<a@example.org>\r\nRCPT TO:<b@example.net>\r\n";
    assert_eq!(
        guard.apply(LIVE, POLICY, command(Tls, injected), 7),
        Err(tls::Error::Aborted)
    );
    assert_eq!(
        guard.apply(LIVE, POLICY, command(Tls, MAIL), 8),
        Err(tls::Error::Aborted)
    );
}
