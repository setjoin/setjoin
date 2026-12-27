//! Final DATA admission on a TLS-protected inbound connector requiring
//! aligned SPF or DKIM. The listener drives the pipeline up to (excluding)
//! the terminator, stages the message privately and resolves local recipients.
//! On refusal discard staged work, abort the pipeline and close the socket.
//! Denials are internal diagnostics only.
#![forbid(unsafe_code)]

use crate::{
    dmarc_alignment_eval as dmarc, envelope_sender_size_guard as envelope,
    rcpt_domain_relay_guard as relay, relay_hop_guard as hops, requiretls_policy_guard as tls,
    size_ext_param_guard as size, smtp_pipelining_sync_ban_guard as pipeline,
};

/// Retain the pipeline, TLS guard and inbound SIZE budget across envelopes.
/// Charge this budget here once per staged transaction, never again per chunk.
pub struct SmtpRuntimeGuardChain<'a> {
    pub pipeline: &'a mut pipeline::SmtpPipeliningSyncBanGuard,
    pub transport: &'a mut tls::RequireTlsPolicyGuard,
    pub budget: &'a mut size::SizeExtParamGuard,
    pub routes: &'a relay::RcptDomainRelayGuard,
    pub trace: &'a hops::Policy<'a>,
}

pub struct Data<'a> {
    pub live: pipeline::Live,
    pub pipeline_policy: pipeline::Policy,
    pub final_line: &'a [u8],
    pub buffered_bytes: usize,
    pub monotonic_seconds: i64,
    pub unix_seconds: i64,
    pub peer: &'a str,
    pub transport: tls::Snapshot,
    pub tls_policy: tls::Policy,
    pub requiretls_parameters: &'a [&'a str],
    /// Complete, unfolded fields before adding the local Received field.
    pub headers: &'a [(&'a str, &'a str)],
    pub envelope_policy: envelope::Policy,
    pub mail_argument: &'a str,
    pub transfer: envelope::Transfer,
    /// All accepted bare RCPT paths, including duplicates, in command order.
    pub recipients: &'a [&'a str],
    /// Discovered policy and independent verified identities for this message.
    pub record: &'a dmarc::Record,
    pub authentication: dmarc::Request<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Pipeline(pipeline::Error),
    IncompleteData,
    Trace(hops::Rejection),
    MissingAuthor,
    Transport(tls::Rejection),
    Envelope(envelope::Error),
    Recipient(relay::Rejection),
    Authentication(dmarc::EvaluationError),
    Unaligned(dmarc::Policy),
    Size(size::Error),
}

#[must_use]
pub struct Admission<'a> {
    pub headers: hops::GuardedHeaders<'a>,
    pub transport: tls::Admitted,
    pub authentication: dmarc::Evaluation,
    pub usage: size::Usage,
}

impl SmtpRuntimeGuardChain<'_> {
    /// Require a synchronized DATA terminator, trusted trace, verified TLS,
    /// bounded envelope, local routes and DMARC alignment before accounting.
    pub fn evaluate<'a>(&mut self, data: Data<'a>) -> Result<Admission<'a>, Denial> {
        let outcome = self
            .pipeline
            .apply(
                data.live,
                data.pipeline_policy,
                pipeline::Event::DataLine {
                    wire: data.final_line,
                    buffered_bytes: data.buffered_bytes,
                },
                data.monotonic_seconds,
            )
            .map_err(Denial::Pipeline)?;
        if outcome != pipeline::Outcome::EndOfData {
            return Err(Denial::IncompleteData);
        }

        let binding = data.live.binding;
        let headers = self
            .trace
            .check(data.peer, data.headers)
            .map_err(Denial::Trace)?;
        // An independently supplied alignment result cannot stand in for
        // the message's author field. The host supplies all parsed domains.
        if !data
            .headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case("From") && !value.trim().is_empty())
        {
            return Err(Denial::MissingAuthor);
        }
        let expected = tls::Binding {
            tenant_id: binding.tenant_id,
            conn_id: binding.conn_id,
            generation: binding.generation,
        };
        if data.transport.binding != expected {
            return Err(Denial::Transport(tls::Rejection::InvalidBinding));
        }
        let transport = self
            .transport
            .admit(
                data.transport,
                data.tls_policy,
                data.unix_seconds,
                tls::Source::TrustedRelay,
                tls::Message {
                    requiretls_parameters: data.requiretls_parameters,
                    headers: data.headers,
                    recipient_count: data.recipients.len(),
                },
            )
            .map_err(Denial::Transport)?;

        envelope::EnvelopeSenderSizeGuard::admit(data.envelope_policy, data.mail_argument)
            .and_then(|guard| guard.finish(data.transfer))
            .map_err(Denial::Envelope)?;
        if data.transfer.message_bytes == 0 {
            return Err(Denial::IncompleteData);
        }

        // A trusted peer never gets external relay rights. Check every path
        // against the complete trace, including recipients accepted earlier.
        for (accepted, recipient) in data.recipients.iter().enumerate() {
            let route = self
                .routes
                .admit(
                    relay::Session {
                        tenant_id: binding.tenant_id,
                        generation: binding.generation,
                        tls_active: data.transport.tls.is_some(),
                        source: relay::Source::Inbound,
                    },
                    accepted,
                    headers.receipt.hop_count,
                    recipient,
                )
                .map_err(Denial::Recipient)?;
            route
                .delivery_address(headers.receipt.hop_count, false)
                .map_err(Denial::Recipient)?;
        }

        let authentication =
            dmarc::evaluate(data.record, data.authentication).map_err(Denial::Authentication)?;
        if !authentication.passed() {
            return Err(Denial::Unaligned(authentication.disposition));
        }

        let session = size::Binding {
            tenant_id: binding.tenant_id,
            session_id: binding.conn_id,
            generation: binding.generation,
        };
        let mut charge = |event| {
            self.budget
                .apply(session, event, data.unix_seconds)
                .map_err(Denial::Size)
        };
        charge(size::Event::Mail(data.mail_argument))?;
        for _ in data.recipients {
            charge(size::Event::Recipient)?;
        }
        let usage = charge(size::Event::Payload {
            bytes: data.transfer.message_bytes as u64,
            last: true,
        })?;
        Ok(Admission {
            headers,
            transport,
            authentication,
            usage,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_cipher_floor::{KeyExchange, TlsSession, Validity};
    use pipeline::{Event, Verb};
    use setjoin_contracts::ids::Generation;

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
        tenant_id: 7,
        conn_id: 3,
        generation: Generation(1),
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

    fn pipeline() -> pipeline::SmtpPipeliningSyncBanGuard {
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
        let command = |wire| Event::Command {
            wire,
            buffered_bytes: 0,
        };
        for event in [
            Event::BannerSent { buffered_bytes: 0 },
            command(b"EHLO mx.example.org\r\n"),
            Event::FinalReply(Verb::Ehlo),
            command(b"MAIL FROM:<sender@example.org>\r\n"),
            Event::FinalReply(Verb::Mail),
            command(b"RCPT TO:<recipient@example.test>\r\n"),
            Event::FinalReply(Verb::Rcpt),
            command(b"DATA\r\n"),
            Event::DataReady { buffered_bytes: 0 },
            Event::DataLine {
                wire: FROM,
                buffered_bytes: 0,
            },
            Event::DataLine {
                wire: b"\r\n",
                buffered_bytes: 0,
            },
        ] {
            guard.apply(LIVE, POLICY, event, 10).unwrap();
        }
        guard
    }

    fn run<'a>(
        input: Data<'a>,
        transport: &mut tls::RequireTlsPolicyGuard,
    ) -> Result<Admission<'a>, Denial> {
        let mut budget = size::SizeExtParamGuard::new(
            size::Binding {
                tenant_id: 7,
                session_id: 3,
                generation: Generation(1),
            },
            size::Policy {
                max_message_bytes: 64,
                max_session_bytes: 128,
                max_recipient_bytes: 64,
            },
            size::Source::Inbound,
        )
        .unwrap();
        let routes = relay::RcptDomainRelayGuard::new(relay::Policy {
            tenant_id: 7,
            generation: Generation(1),
            accepted_domains: &[relay::AcceptedDomain {
                tenant_id: 7,
                name: "example.test",
                verified: true,
            }],
            partner: None,
            allow_ip_literals: false,
            max_recipients: 4,
            max_hops: 8,
        })
        .unwrap();
        SmtpRuntimeGuardChain {
            pipeline: &mut pipeline(),
            transport,
            budget: &mut budget,
            routes: &routes,
            trace: &hops::Policy {
                max_hops: 8,
                local_relay: "mx.example.test",
                trusted_relays: &[PEER],
            },
        }
        .evaluate(input)
    }

    fn record() -> dmarc::Record {
        dmarc::Record::parse("v=DMARC1; p=reject").unwrap()
    }

    #[test]
    fn aligned_spf_or_dkim_admits_and_charges_the_message() {
        let policy = record();
        for spf in [true, false] {
            let mut input = data(&policy);
            if !spf {
                input.authentication.spf_pass = None;
                input.authentication.dkim_passes = &["example.org"];
            }
            let admitted = run(input, &mut tls::RequireTlsPolicyGuard::new(TLS).unwrap()).unwrap();
            assert_eq!(admitted.authentication.spf_aligned, spf);
            assert_eq!(admitted.authentication.dkim_aligned, !spf);
            assert_eq!(admitted.usage.recipient_bytes, (FROM.len() + 2) as u64);
        }
    }

    #[test]
    fn revocation_short_circuits_before_tls_can_latch_a_downgrade() {
        let policy = record();
        let mut input = data(&policy);
        input.live.revoked = true;
        input.final_line = b".\n";
        input.transport.tls = None;
        let mut guard = tls::RequireTlsPolicyGuard::new(TLS).unwrap();
        assert_eq!(
            run(input, &mut guard).err(),
            Some(Denial::Pipeline(pipeline::Error::Revoked))
        );
        guard.observe(data(&policy).transport).unwrap();
    }

    #[test]
    fn header_injection_precedes_transport_and_recipient_checks() {
        let policy = record();
        let mut input = data(&policy);
        input.headers = &[("Subject", "hello\r\nBcc: other@example.org")];
        input.transport.tls = None;
        input.recipients = &[];
        assert_eq!(
            run(input, &mut tls::RequireTlsPolicyGuard::new(TLS).unwrap()).err(),
            Some(Denial::Trace(hops::Rejection::InvalidHeader))
        );
    }

    #[test]
    fn missing_tls_recipients_or_alignment_fail_closed() {
        let policy = record();
        let check = |input| run(input, &mut tls::RequireTlsPolicyGuard::new(TLS).unwrap()).err();
        let mut input = data(&policy);
        input.transport.tls = None;
        assert_eq!(
            check(input),
            Some(Denial::Transport(tls::Rejection::Downgraded))
        );
        let mut input = data(&policy);
        input.recipients = &[];
        assert_eq!(
            check(input),
            Some(Denial::Transport(tls::Rejection::InvalidRecipientCount))
        );
        let mut input = data(&policy);
        input.authentication.spf_pass = None;
        assert_eq!(check(input), Some(Denial::Unaligned(dmarc::Policy::Reject)));
    }

    #[test]
    fn missing_author_or_unfinished_data_cannot_use_supplied_alignment() {
        let policy = record();
        let mut input = data(&policy);
        input.headers = &[];
        assert_eq!(
            run(input, &mut tls::RequireTlsPolicyGuard::new(TLS).unwrap()).err(),
            Some(Denial::MissingAuthor)
        );
        let mut input = data(&policy);
        input.final_line = b"still data\r\n";
        assert_eq!(
            run(input, &mut tls::RequireTlsPolicyGuard::new(TLS).unwrap()).err(),
            Some(Denial::IncompleteData)
        );
    }

    #[test]
    fn transfer_mismatch_and_aggregate_recipient_limit_are_distinct() {
        let policy = record();
        let mut input = data(&policy);
        input.transfer.declared_size = Some(input.transfer.message_bytes);
        assert_eq!(
            run(input, &mut tls::RequireTlsPolicyGuard::new(TLS).unwrap()).err(),
            Some(Denial::Envelope(envelope::Error::SizeMismatch))
        );
        let mut input = data(&policy);
        input.recipients = &["a@example.test", "b@example.test", "c@example.test"];
        assert_eq!(
            run(input, &mut tls::RequireTlsPolicyGuard::new(TLS).unwrap()).err(),
            Some(Denial::Size(size::Error::Terminated(
                size::Abuse::RecipientLimit
            )))
        );
    }

    #[test]
    fn a_late_external_recipient_denies_the_whole_envelope() {
        let policy = record();
        let mut input = data(&policy);
        input.recipients = &["recipient@example.test", "external@example.org"];
        assert_eq!(
            run(input, &mut tls::RequireTlsPolicyGuard::new(TLS).unwrap()).err(),
            Some(Denial::Recipient(relay::Rejection::RelayDenied))
        );
    }
}
