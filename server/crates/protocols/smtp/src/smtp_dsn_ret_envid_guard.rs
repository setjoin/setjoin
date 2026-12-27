//! RFC 3461 admission and return-content ceiling for one planned notification.
//! Keep one guard per connection generation and share its tenant budget across
//! reconnects. Call after the planner's loop and replay checks, before rendering.
//! Suppress on any error. Send only to the verified reverse path with MAIL FROM:<>.
//! Never use ENVID or ORCPT for routing or include either in diagnostics.
//! The caller owns coordination across processes and restarts.
#![forbid(unsafe_code)]

use crate::dsn_delivery_status::Action;
pub use crate::dsn_delivery_status::{Return, MAX_FULL_BODY_BYTES};
use crate::dsn_policy_gate::Context;
use crate::dsn_rate_guard::RecipientEvidence;
use crate::inbound::dmarc_align::{Evaluation, Policy as Disposition};
use crate::smtp_dsn_envid_guard::SmtpDsnEnvidGuard;
pub use crate::smtp_dsn_envid_guard::{
    Binding, Error as AdmissionError, Live, Policy, TenantBudget,
};
use std::{fmt, sync::Arc};

/// Trusted evidence for the same accepted message and recipient. The context
/// carries the measured complete message size, never the peer's SIZE claim.
/// Supply recipient verification separately from the peer's opaque ORCPT.
/// No message content or delivery address is needed for this decision.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub context: Context<'a>,
    pub recipients: RecipientEvidence,
    /// Authentication of the submitting connection, independent of alignment.
    pub authenticated: bool,
    pub dmarc: Option<Evaluation>,
    /// Original DSN-only MAIL and RCPT parameter tails without spaces at the
    /// edges or CRLF. Empty means the corresponding options were omitted.
    pub mail: &'a str,
    pub rcpt: &'a str,
}

/// Internal diagnostics only. Never echo authorization or rate state to peers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Admission(AdmissionError),
    Unauthenticated,
    DmarcNotPassed,
    UnverifiedRecipients,
}

pub struct SmtpDsnRetEnvidGuard {
    admission: SmtpDsnEnvidGuard,
    max_full_bytes: usize,
}

impl fmt::Debug for SmtpDsnRetEnvidGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SmtpDsnRetEnvidGuard([redacted])")
    }
}

impl SmtpDsnRetEnvidGuard {
    /// Bind the connection to the tenant's shared sliding window and an
    /// inclusive local ceiling for returning a complete original message.
    pub fn new(
        binding: Binding,
        budget: Arc<TenantBudget>,
        max_full_bytes: usize,
    ) -> Result<Self, Error> {
        let admission = SmtpDsnEnvidGuard::new(binding, budget).map_err(Error::Admission)?;
        if !(1..=MAX_FULL_BODY_BYTES).contains(&max_full_bytes) {
            return Err(Error::Admission(AdmissionError::InvalidPolicy));
        }
        Ok(Self {
            admission,
            max_full_bytes,
        })
    }

    /// Observe disconnects and revocations even between attempts. The shared
    /// guard checks all binding fields before reading or setting its latch.
    pub fn observe(&mut self, live: Live) -> Result<(), Error> {
        self.admission.observe(live).map_err(Error::Admission)
    }

    /// Charge exactly one report. Only `Ok(Return::Full)` permits the body.
    /// Missing authentication or a missing, failed or inconsistent DMARC
    /// verdict suppresses the entire report, including header-only returns.
    /// Supply nondecreasing seconds across the tenant. A suppressed or invalid
    /// request cannot advance time or expire another connection's quota.
    pub fn try_acquire(
        &mut self,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<Return, Error> {
        self.observe(live)?;
        if !request.authenticated {
            return Err(Error::Unauthenticated);
        }
        if !request
            .dmarc
            .is_some_and(|d| d.passed() && d.disposition == Disposition::None)
        {
            return Err(Error::DmarcNotPassed);
        }
        if request.recipients != RecipientEvidence::Verified {
            return Err(Error::UnverifiedRecipients);
        }

        // This gate validates the live policy and checked deadline before
        // touching the ledger. It enforces origin, NOTIFY, the 100/500 wire
        // limits and a single xtext decode into fixed storage. It rejects
        // controls and invisibles and uses try_reserve for ledger growth.
        // Its successful result deliberately omits RET.
        let context = request.context;
        self.admission
            .try_acquire(live, context, request.mail, request.rcpt, now)
            .map_err(Error::Admission)?;

        // Match a whole validated field on the wire. Decoded delimiters in
        // ENVID can never introduce RET. RFC 3461 limits RET to failures.
        let full = context.action == Action::Failed
            && !context.bulk
            && (1..=self.max_full_bytes).contains(&context.message_bytes)
            && request
                .mail
                .split(' ')
                .any(|field| field.eq_ignore_ascii_case("RET=FULL"));
        Ok(if full { Return::Full } else { Return::Headers })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsn_delivery_status::Origin;
    use crate::dsn_policy_gate::Suppression;
    use proptest::{prelude::*, test_runner::RngSeed};
    use setjoin_contracts::ids::Generation;
    use std::fmt::Write;

    const LIVE: Live = Live {
        binding: Binding {
            tenant_id: 8,
            conn_id: 19,
            generation: Generation(1),
        },
        aborted: false,
        revoked: false,
        policy: Policy {
            window_secs: 10,
            per_sender: 2,
            per_tenant: 3,
        },
    };
    const PASS: Evaluation = Evaluation {
        spf_aligned: false,
        dkim_aligned: true,
        sampled: true,
        disposition: Disposition::None,
    };
    const FULL: Request<'static> = Request {
        context: Context {
            origin: Origin::AcceptedVerifiedSender,
            original_sender: "Sender@example.test",
            message_bytes: 1024,
            bulk: false,
            action: Action::Failed,
        },
        recipients: RecipientEvidence::Verified,
        authenticated: true,
        dmarc: Some(PASS),
        mail: "EnViD=Private+20Id+2B+3D rEt=fUlL",
        rcpt: "ORCPT=rfc822;Private+2BTag@example.test NOTIFY=Failure",
    };

    fn budget() -> Arc<TenantBudget> {
        Arc::new(TenantBudget::new(LIVE.binding.tenant_id, LIVE.policy).unwrap())
    }

    fn guard() -> SmtpDsnRetEnvidGuard {
        SmtpDsnRetEnvidGuard::new(LIVE.binding, budget(), 1024).unwrap()
    }

    #[test]
    fn full_requires_a_bounded_non_bulk_failure_and_exact_wire_option() {
        assert_eq!(guard().try_acquire(LIVE, FULL, 0), Ok(Return::Full));
        for mail in ["", "RET=hdrs", "ENVID=RET+3DFULL", "ENVID=x+20RET+3DFULL"] {
            let request = Request { mail, ..FULL };
            assert_eq!(guard().try_acquire(LIVE, request, 0), Ok(Return::Headers));
        }
        for (message_bytes, bulk) in [(0, false), (1025, false), (usize::MAX, false), (1, true)] {
            let context = Context {
                message_bytes,
                bulk,
                ..FULL.context
            };
            let request = Request { context, ..FULL };
            assert_eq!(guard().try_acquire(LIVE, request, 0), Ok(Return::Headers));
        }
        for limit in [0, MAX_FULL_BODY_BYTES + 1, usize::MAX] {
            assert_eq!(
                SmtpDsnRetEnvidGuard::new(LIVE.binding, budget(), limit).unwrap_err(),
                Error::Admission(AdmissionError::InvalidPolicy)
            );
        }
    }

    #[test]
    fn notify_defaults_to_failure_and_other_requested_events_never_return_a_body() {
        for (action, rcpt) in [
            (Action::Delayed, "NOTIFY=Delay"),
            (Action::Expanded, "NOTIFY=success"),
            (Action::Delivered, "NOTIFY=SUCCESS"),
            (Action::Relayed, "notify=delay,SUCCESS,Failure"),
        ] {
            let context = Context {
                action,
                ..FULL.context
            };
            let request = Request {
                context,
                rcpt,
                ..FULL
            };
            assert_eq!(guard().try_acquire(LIVE, request, 0), Ok(Return::Headers));
            for (rcpt, reason) in [
                ("", Suppression::EventNotRequested),
                ("NOTIFY=never", Suppression::Never),
            ] {
                assert_eq!(
                    guard().try_acquire(LIVE, Request { rcpt, ..request }, 0),
                    Err(Error::Admission(AdmissionError::Suppressed(reason)))
                );
            }
        }
        assert_eq!(
            guard().try_acquire(LIVE, Request { rcpt: "", ..FULL }, 0),
            Ok(Return::Full)
        );
    }

    #[test]
    fn no_backscatter_on_missing_or_conflicting_evidence() {
        let mut g = guard();
        for mail in ["RET=FULL", "RET=HDRS", ""] {
            let request = Request { mail, ..FULL };
            let anonymous = Request {
                authenticated: false,
                ..request
            };
            assert_eq!(
                g.try_acquire(LIVE, anonymous, 100),
                Err(Error::Unauthenticated)
            );
            for dmarc in [
                None,
                Some(Evaluation {
                    dkim_aligned: false,
                    sampled: false,
                    ..PASS
                }),
                Some(Evaluation {
                    dkim_aligned: false,
                    disposition: Disposition::Reject,
                    ..PASS
                }),
                Some(Evaluation {
                    disposition: Disposition::Quarantine,
                    ..PASS
                }),
            ] {
                assert_eq!(
                    g.try_acquire(LIVE, Request { dmarc, ..request }, 100),
                    Err(Error::DmarcNotPassed)
                );
            }
            for recipients in [RecipientEvidence::Unverified, RecipientEvidence::Forged] {
                assert_eq!(
                    g.try_acquire(
                        LIVE,
                        Request {
                            recipients,
                            ..request
                        },
                        100
                    ),
                    Err(Error::UnverifiedRecipients)
                );
            }
            for (origin, original_sender) in [
                (Origin::Rejected, FULL.context.original_sender),
                (Origin::Unverified, FULL.context.original_sender),
                (FULL.context.origin, "<>"),
                (FULL.context.origin, ""),
                (FULL.context.origin, "sender@127.1"),
            ] {
                let context = Context {
                    origin,
                    original_sender,
                    ..FULL.context
                };
                assert!(g
                    .try_acquire(LIVE, Request { context, ..request }, 100)
                    .is_err());
            }
        }
        assert_eq!(g.try_acquire(LIVE, FULL, 0), Ok(Return::Full));
    }

    #[test]
    fn strict_parameters_cannot_advance_the_clock_or_use_quota_on_error() {
        let mut g = guard();
        for mail in [
            "RET=",
            "RET=FULL ret=HDRS",
            "RET=HEADERS",
            "RET=FULL  ENVID=a",
            "ENVID=a envid=b",
            "NOTIFY=FAILURE",
            "ORCPT=x;y",
            "RET=FULL\r\n",
        ] {
            assert!(g.try_acquire(LIVE, Request { mail, ..FULL }, 99).is_err());
        }
        for rcpt in [
            "NOTIFY=",
            "NOTIFY=never,FAILURE",
            "NOTIFY=DELAY,delay",
            "NOTIFY=SUCCESS,",
            "NOTIFY=unknown",
            "NOTIFY=FAILURE notify=delay",
            "ORCPT=missing",
            "ORCPT=;x",
            "ORCPT=a@b;x",
            "ORCPT=x;a orcpt=x;b",
            "RET=FULL",
            "ENVID=a",
        ] {
            assert!(g.try_acquire(LIVE, Request { rcpt, ..FULL }, 99).is_err());
        }
        let mut reject = |value: &str| {
            let mail = format!("ENVID={value}");
            let rcpt = format!("ORCPT=rfc822;{value}");
            assert!(g
                .try_acquire(
                    LIVE,
                    Request {
                        mail: &mail,
                        ..FULL
                    },
                    99
                )
                .is_err());
            assert!(g
                .try_acquire(
                    LIVE,
                    Request {
                        rcpt: &rcpt,
                        ..FULL
                    },
                    99
                )
                .is_err());
        };
        for value in [
            "", "a+", "+F", "+GG", "+2b", "a=b", "a b", "+FF", "+C0+AF", "+E2",
        ] {
            reject(value);
        }
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                '\u{a0}',
                '\u{ad}',
                '\u{34f}',
                '\u{61c}',
                '\u{115f}',
                '\u{1160}',
                '\u{180e}',
                '\u{200b}',
                '\u{202e}',
                '\u{2067}',
                '\u{3000}',
                '\u{3164}',
                '\u{feff}',
                '\u{ffa0}',
                '\u{e0001}',
            ])
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
        {
            let raw = format!("a{c}b");
            reject(&raw);
            reject(&escape(raw.as_bytes()));
        }
        let mail = format!("RET=FULL ENVID=a{}", "+2B".repeat(33));
        let rcpt = format!("ORCPT=rfc822;a{}", "+3D".repeat(164));
        assert!(g
            .try_acquire(
                LIVE,
                Request {
                    mail: &format!("{mail}x"),
                    ..FULL
                },
                99
            )
            .is_err());
        assert!(g
            .try_acquire(
                LIVE,
                Request {
                    rcpt: &format!("{rcpt}x"),
                    ..FULL
                },
                99
            )
            .is_err());
        let exact = Request {
            mail: &mail,
            rcpt: &rcpt,
            ..FULL
        };
        assert_eq!(g.try_acquire(LIVE, exact, 0), Ok(Return::Full));
        let once = Request {
            mail: "ENVID=+2B0D+C3+A9",
            ..FULL
        };
        assert_eq!(g.try_acquire(LIVE, once, 0), Ok(Return::Headers));
    }

    #[test]
    fn binding_precedes_first_and_latched_terminal_evidence() {
        let base = LIVE.binding;
        for binding in [
            Binding {
                tenant_id: 0,
                ..base
            },
            Binding {
                tenant_id: 9,
                ..base
            },
            Binding { conn_id: 0, ..base },
            Binding {
                generation: Generation(0),
                ..base
            },
        ] {
            assert_eq!(
                SmtpDsnRetEnvidGuard::new(binding, budget(), 0).unwrap_err(),
                Error::Admission(AdmissionError::InvalidBinding)
            );
        }
        let foreign = [
            Binding {
                tenant_id: 9,
                ..base
            },
            Binding {
                conn_id: 20,
                ..base
            },
            Binding {
                generation: Generation(2),
                ..base
            },
        ];
        for (aborted, revoked, reason) in [
            (true, false, AdmissionError::Aborted),
            (false, true, AdmissionError::Revoked),
            (true, true, AdmissionError::Revoked),
        ] {
            let mut g = guard();
            let terminal = Live {
                aborted,
                revoked,
                policy: Policy {
                    per_sender: 0,
                    ..LIVE.policy
                },
                ..LIVE
            };
            let anonymous = Request {
                authenticated: false,
                ..FULL
            };
            for binding in foreign {
                assert_eq!(
                    g.observe(Live {
                        binding,
                        ..terminal
                    }),
                    Err(Error::Admission(AdmissionError::InvalidBinding))
                );
            }
            assert_eq!(g.observe(LIVE), Ok(()));
            assert_eq!(
                g.try_acquire(terminal, anonymous, i64::MAX),
                Err(Error::Admission(reason))
            );
            for binding in foreign {
                assert_eq!(
                    g.try_acquire(Live { binding, ..LIVE }, FULL, -1),
                    Err(Error::Admission(AdmissionError::InvalidBinding))
                );
            }
            assert_eq!(g.try_acquire(LIVE, FULL, -1), Err(Error::Admission(reason)));
            assert_eq!(g.try_acquire(LIVE, FULL, 0), Err(Error::Admission(reason)));
            let mut idle = guard();
            assert_eq!(idle.observe(terminal), Err(Error::Admission(reason)));
            assert_eq!(idle.observe(LIVE), Err(Error::Admission(reason)));
        }
    }

    #[test]
    fn bad_live_policy_and_overflow_cannot_expire_debt_or_poison_time() {
        let mut g = guard();
        assert_eq!(g.try_acquire(LIVE, FULL, 2), Ok(Return::Full));
        for policy in [
            Policy {
                window_secs: 0,
                ..LIVE.policy
            },
            Policy {
                window_secs: 1,
                ..LIVE.policy
            },
            Policy {
                per_sender: 0,
                ..LIVE.policy
            },
            Policy {
                per_tenant: 4,
                ..LIVE.policy
            },
            Policy {
                per_tenant: usize::MAX,
                ..LIVE.policy
            },
        ] {
            assert_eq!(
                g.try_acquire(Live { policy, ..LIVE }, FULL, 100),
                Err(Error::Admission(AdmissionError::InvalidPolicy))
            );
        }
        for now in [-1, i64::MAX - 9, i64::MAX] {
            assert_eq!(
                g.try_acquire(LIVE, FULL, now),
                Err(Error::Admission(AdmissionError::InvalidTime))
            );
        }
        assert_eq!(
            g.try_acquire(LIVE, FULL, 1),
            Err(Error::Admission(AdmissionError::ClockRegression))
        );
        let tight = Live {
            policy: Policy {
                per_sender: 1,
                ..LIVE.policy
            },
            ..LIVE
        };
        assert_eq!(
            g.try_acquire(tight, FULL, 3),
            Err(Error::Admission(AdmissionError::SenderLimit))
        );
        assert_eq!(g.try_acquire(LIVE, FULL, 3), Ok(Return::Full));
    }

    #[test]
    fn both_return_modes_share_sender_and_tenant_limits_across_generations() {
        let budget = budget();
        let next = Live {
            binding: Binding {
                generation: Generation(2),
                ..LIVE.binding
            },
            ..LIVE
        };
        let mut first = SmtpDsnRetEnvidGuard::new(LIVE.binding, budget.clone(), 1024).unwrap();
        let mut second = SmtpDsnRetEnvidGuard::new(next.binding, budget, 1024).unwrap();
        let from = |original_sender| Request {
            context: Context {
                original_sender,
                ..FULL.context
            },
            mail: "RET=HDRS ENVID=Different",
            ..FULL
        };
        let result = first.try_acquire(LIVE, FULL, 0);
        assert_eq!(format!("{result:?}"), "Ok(Full)");
        assert_eq!(format!("{first:#?}"), "SmtpDsnRetEnvidGuard([redacted])");
        assert_eq!(
            second.try_acquire(next, from("sender@EXAMPLE.test"), 1),
            Ok(Return::Headers)
        );
        let denied = first.try_acquire(LIVE, FULL, 2);
        assert_eq!(format!("{denied:?}"), "Err(Admission(SenderLimit))");
        assert_eq!(
            second.try_acquire(next, from("b@example.test"), 2),
            Ok(Return::Headers)
        );
        let third = from("c@example.test");
        assert_eq!(
            first.try_acquire(LIVE, third, 9),
            Err(Error::Admission(AdmissionError::TenantLimit))
        );
        assert_eq!(second.try_acquire(next, third, 10), Ok(Return::Headers));
    }

    fn escape(bytes: &[u8]) -> String {
        let mut encoded = String::new();
        for b in bytes {
            write!(encoded, "+{b:02X}").unwrap();
        }
        encoded
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x3461_0084),
            ..ProptestConfig::default()
        })]

        #[test]
        fn escaped_metadata_never_promotes_headers_to_full(
            bytes in proptest::collection::vec(32u8..=126, 1..=33)
        ) {
            let encoded = escape(&bytes);
            let mail = format!("ENVID={encoded}");
            let rcpt = format!("ORCPT=rfc822;{encoded}");
            let request = Request { mail: &mail, rcpt: &rcpt, ..FULL };
            prop_assert_eq!(guard().try_acquire(LIVE, request, 0), Ok(Return::Headers));
        }

        #[test]
        fn return_ceiling_agrees_with_the_shared_policy_gate(
            limit in 1..=MAX_FULL_BODY_BYTES,
            extra in 0usize..=1,
            bulk in any::<bool>(),
            requested in any::<bool>(),
        ) {
            use crate::dsn_policy_gate::{DsnPolicyGate, Receipt};
            let context = Context { message_bytes: limit + extra, bulk, ..FULL.context };
            let mail = if requested { FULL.mail } else { "RET=HDRS ENVID=id" };
            let dmarc = Some(Evaluation { spf_aligned: true, dkim_aligned: false, ..PASS });
            let request = Request { context, mail, dmarc, ..FULL };
            let expected = DsnPolicyGate::new(limit).unwrap().evaluate(context, mail, FULL.rcpt).unwrap();
            let mut g = SmtpDsnRetEnvidGuard::new(LIVE.binding, budget(), limit).unwrap();
            let actual = g.try_acquire(LIVE, request, 0).unwrap();
            prop_assert_eq!(actual == Return::Full, expected == Receipt::Full);
        }
    }
}
