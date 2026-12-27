#![forbid(unsafe_code)]

use pipeline::{Event, Verb};
use setjoin_contracts::ids::Generation;
use setjoin_smtp::{
    dmarc_alignment_eval as dmarc, envelope_sender_size_guard as envelope,
    rcpt_domain_relay_guard as relay, relay_hop_guard as hops, requiretls_policy_guard as tls,
    runtime_guard_chain::{Data, Denial, SmtpRuntimeGuardChain},
    size_ext_param_guard as size, smtp_pipelining_sync_ban_guard as pipeline,
    tls_cipher_floor::{KeyExchange, TlsSession, Validity},
};

const LIVE: pipeline::Live = pipeline::Live {
    binding: pipeline::Binding {
        tenant_id: 7,
        conn_id: 3,
        generation: Generation(1),
    },
    revoked: false,
    aborted: false,
};
const POLICY: pipeline::Policy = pipeline::Policy {
    max_queued_commands: 4,
    max_line_bytes: 1024,
};
const TLS: tls::Binding = tls::Binding {
    tenant_id: LIVE.binding.tenant_id,
    conn_id: LIVE.binding.conn_id,
    generation: LIVE.binding.generation,
};
const PEER: &str = "198.51.100.12";
const FROM: &[u8] = b"From: sender@example.org\r\n";

fn data(record: &dmarc::Record) -> Data<'_> {
    Data {
        live: LIVE,
        pipeline_policy: POLICY,
        final_line: b".\r\n",
        buffered_bytes: 0,
        monotonic_seconds: 10,
        unix_seconds: 100,
        peer: PEER,
        transport: tls::Snapshot {
            binding: TLS,
            state: tls::State::Active,
            tls: Some(TlsSession {
                version: 0x0304,
                cipher_suite: 0x1301,
                key_exchange: KeyExchange::Ecdhe,
                compression_method: 0,
                certificate: Some(Validity {
                    not_before: 0,
                    not_after: 500,
                }),
            }),
            certificate_verified: true,
            post_tls_requiretls: false,
        },
        tls_policy: tls::Policy {
            require_tls: true,
            max_hops: 8,
            max_recipients: 4,
        },
        requiretls_parameters: &[],
        headers: &[("From", "sender@example.org")],
        envelope_policy: envelope::Policy {
            max_message_bytes: 1024,
            require_size: false,
            eight_bit_mime: false,
            smtp_utf8: false,
        },
        mail_argument: "FROM:<sender@example.org>",
        transfer: envelope::Transfer {
            declared_size: None,
            message_bytes: FROM.len() + 2,
            has_utf8_headers: false,
            has_eight_bit_body: false,
        },
        recipients: &["recipient@example.test"],
        record,
        authentication: dmarc::Request {
            from_domains: &["example.org"],
            from_status: dmarc::DomainStatus::Exists,
            policy_domain: "example.org",
            spf_pass: Some("example.org"),
            dkim_passes: &[],
            sample_seed: 0,
        },
    }
}

fn stage(input: &Data<'_>) -> pipeline::SmtpPipeliningSyncBanGuard {
    let mut guard = pipeline::SmtpPipeliningSyncBanGuard::new(
        LIVE.binding,
        pipeline::Transport::Tls,
        pipeline::SessionPolicy {
            require_tls: true,
            allow_auth: false,
            max_burst: POLICY.max_queued_commands,
            max_wire_line: POLICY.max_line_bytes,
        },
    )
    .unwrap();
    // The session is live until the final DATA check.
    let mut send = |event: Event<'_>| {
        guard.apply(LIVE, POLICY, event, 9).unwrap();
    };
    send(Event::BannerSent { buffered_bytes: 0 });
    for (line, verb) in [
        ("EHLO mx.example.org\r\n".to_owned(), Verb::Ehlo),
        (format!("MAIL {}\r\n", input.mail_argument), Verb::Mail),
    ]
    .into_iter()
    .chain(
        input
            .recipients
            .iter()
            .map(|path| (format!("RCPT TO:<{path}>\r\n"), Verb::Rcpt)),
    ) {
        send(Event::Command {
            wire: line.as_bytes(),
            buffered_bytes: 0,
        });
        send(Event::FinalReply(verb));
    }
    send(Event::Command {
        wire: b"DATA\r\n",
        buffered_bytes: 0,
    });
    send(Event::DataReady { buffered_bytes: 0 });
    for wire in [FROM, b"\r\n"] {
        send(Event::DataLine {
            wire,
            buffered_bytes: 0,
        });
    }
    guard
}

fn exercise(
    change: impl FnOnce(&mut Data<'_>),
    expected: Result<(), Denial>,
) -> pipeline::SmtpPipeliningSyncBanGuard {
    let record = dmarc::Record::parse("v=DMARC1; p=reject").unwrap();
    let mut input = data(&record);
    change(&mut input);
    let mut pipeline = stage(&input);
    // Even internally consistent TLS evidence must belong to this pipeline.
    let mut transport = tls::RequireTlsPolicyGuard::new(input.transport.binding).unwrap();
    let binding = size::Binding {
        tenant_id: LIVE.binding.tenant_id,
        session_id: LIVE.binding.conn_id,
        generation: LIVE.binding.generation,
    };
    let mut budget = size::SizeExtParamGuard::new(
        binding,
        size::Policy {
            max_message_bytes: 64,
            max_session_bytes: 128,
            max_recipient_bytes: 64,
        },
        size::Source::Inbound,
    )
    .unwrap();
    let routes = relay::RcptDomainRelayGuard::new(relay::Policy {
        tenant_id: LIVE.binding.tenant_id,
        generation: LIVE.binding.generation,
        accepted_domains: &[relay::AcceptedDomain {
            tenant_id: LIVE.binding.tenant_id,
            name: "example.test",
            verified: true,
        }],
        partner: None,
        allow_ip_literals: false,
        max_recipients: 4,
        max_hops: 8,
    })
    .unwrap();
    let mut chain = SmtpRuntimeGuardChain {
        pipeline: &mut pipeline,
        transport: &mut transport,
        budget: &mut budget,
        routes: &routes,
        trace: &hops::Policy {
            max_hops: 8,
            local_relay: "mx.example.test",
            trusted_relays: &[PEER],
        },
    };
    let now = input.unix_seconds;
    let result = chain.evaluate(input);
    assert_eq!(result.map(|_| ()), expected);
    let usage = budget.apply(binding, size::Event::Reset, now).unwrap();
    let bytes = if expected.is_ok() {
        (FROM.len() + 2) as u64
    } else {
        0
    };
    assert_eq!(
        usage,
        size::Usage {
            session_bytes: bytes,
            recipient_bytes: bytes
        }
    );
    pipeline
}

#[test]
fn aligned_local_message_is_charged_once() {
    exercise(|_| {}, Ok(()));
}

#[test]
fn revocation_at_data_completion_is_terminal() {
    let mut guard = exercise(
        |input| input.live.revoked = true,
        Err(Denial::Pipeline(pipeline::Error::Revoked)),
    );
    assert_eq!(guard.observe(LIVE), Err(pipeline::Error::Revoked));
}

#[test]
fn strict_envelope_rejects_a_bare_reverse_path() {
    // The command parser accepts bare paths, but final admission requires brackets.
    exercise(
        |input| input.mail_argument = "FROM:sender@example.org",
        Err(Denial::Envelope(envelope::Error::Syntax)),
    );
}

#[test]
fn listener_rejects_tls_evidence_from_another_connection() {
    exercise(
        |input| input.transport.binding.conn_id += 1,
        Err(Denial::Transport(tls::Rejection::InvalidBinding)),
    );
}

#[test]
fn external_recipient_denies_relay_after_local_recipient() {
    exercise(
        |input| input.recipients = &["recipient@example.test", "external@example.org"],
        Err(Denial::Recipient(relay::Rejection::RelayDenied)),
    );
}

#[test]
fn malformed_terminator_retires_pipeline_even_for_a_valid_retry() {
    let mut guard = exercise(
        |input| input.final_line = b".\n",
        Err(Denial::Pipeline(pipeline::Error::InvalidLine)),
    );
    let retry = Event::DataLine {
        wire: b".\r\n",
        buffered_bytes: 0,
    };
    assert_eq!(
        guard.apply(LIVE, POLICY, retry, 11),
        Err(pipeline::Error::Aborted)
    );
}
