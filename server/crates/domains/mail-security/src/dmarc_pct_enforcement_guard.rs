//! Receiver-side RFC 7489 enforcement for one immutable message. Resolve DNS,
//! authentication and temporary errors before evaluation. Hold on any error.
//! Inbound override tags, ARC claims and safe-sender preferences confer no
//! authority. Only a separate, audited local decision can change delivery.
#![forbid(unsafe_code)]

use crate::dmarc_align_policy_guard as alignment;
pub use alignment::{Alignment, Decision, Disposition, Policy, MAX_DKIM_PASSES};
use hmac::{Hmac, Mac};
use setjoin_authz::principals::{AdminPermissionProof, AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId, MessageId, OperationId};
use sha2::Sha256;

/// Live receiver settings. Keep the secret and message identity stable for
/// retries. Neither the DNS publisher nor the sender chooses the sample.
pub struct Receiver<'a> {
    pub tenant_id: i64,
    pub sampling_key: &'a [u8; 32],
    pub aspf_floor: Alignment,
    pub adkim_floor: Alignment,
    pub allow_admin_override: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Delivery {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    /// Tenant-unique receiver identity shared by all recipients of this
    /// message in the tenant, never the RFC 5322 Message-ID.
    pub message_id: MessageId,
}

/// Receiver-verified domains only. Preserve empty and duplicate From fields.
/// No inbound header, reporting reason or extension tag grants an override.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub delivery: Delivery,
    /// One list of parsed author domains per RFC 5322 From field.
    pub from_headers: &'a [&'a [&'a str]],
    /// Passing MAIL FROM domain, or passing HELO for a null reverse path.
    pub spf_pass: Option<&'a str>,
    /// All verified d= domains, without truncation.
    pub dkim_passes: &'a [&'a str],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    OutsideScope,
    InvalidSamplingKey,
    SamplingExhausted,
    InvalidEvidence(alignment::Denial),
    OverrideForbidden,
    InvalidAudit,
}

// Each accepted bucket has exactly two preimages. Discard the short final
// range instead of biasing the first 56 buckets or falling back to a default.
fn bucket(digest: &[u8]) -> Result<u8, Denial> {
    digest
        .iter()
        .copied()
        .find(|&byte| byte < 200)
        .map(|byte| byte % 100)
        .ok_or(Denial::SamplingExhausted)
}

fn sample(key: &[u8; 32], delivery: Delivery) -> Result<u8, Denial> {
    if key == &[0; 32] {
        return Err(Denial::InvalidSamplingKey);
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| Denial::InvalidSamplingKey)?;
    mac.update(b"setjoin/dmarc-pct/v1");
    mac.update(&delivery.tenant_id.to_be_bytes());
    mac.update(&delivery.message_id.get().to_be_bytes());
    bucket(&mac.finalize().into_bytes())
}

fn effective_mode(published: Alignment, floor: Alignment) -> Alignment {
    match (published, floor) {
        (Alignment::Relaxed, Alignment::Relaxed) => Alignment::Relaxed,
        _ => Alignment::Strict,
    }
}

/// Keep scope and the computed verdict together through the ACL check.
#[must_use = "enforce the computed disposition unless an override is authorized"]
pub struct Evaluation {
    delivery: Delivery,
    decision: Decision,
    allow_admin_override: bool,
}

/// Supply one parsed DNS policy and a trusted Public Suffix List lookup
/// including private rules. The shared evaluator validates dotted A-labels
/// with url::Host::parse, selects p or inherited sp, then applies §6.6.4.
pub fn evaluate(
    receiver: &Receiver<'_>,
    mut policy: Policy<'_>,
    request: Request<'_>,
    public_suffix: impl Fn(&str) -> Option<&str>,
) -> Result<Evaluation, Denial> {
    if receiver.tenant_id <= 0 || receiver.tenant_id != request.delivery.tenant_id {
        return Err(Denial::OutsideScope);
    }
    if !(0..=100).contains(&policy.pct) {
        return Err(Denial::InvalidEvidence(alignment::Denial::InvalidPct));
    }
    policy.aspf = effective_mode(policy.aspf, receiver.aspf_floor);
    policy.adkim = effective_mode(policy.adkim, receiver.adkim_floor);
    let decision = alignment::evaluate(
        policy,
        alignment::Request {
            from_headers: request.from_headers,
            spf_pass: request.spf_pass,
            dkim_passes: request.dkim_passes,
            sample: sample(receiver.sampling_key, request.delivery)?,
        },
        public_suffix,
    )
    .map_err(Denial::InvalidEvidence)?;
    Ok(Evaluation {
        delivery: request.delivery,
        decision,
        allow_admin_override: receiver.allow_admin_override,
    })
}

/// Committed approval for a specific local disposition. The original
/// authentication result and sampling decision remain intact for reporting.
pub struct OverrideAudit {
    pub audit_id: i64,
    pub actor: ActorId,
    pub generation: Generation,
    pub operation: OperationId,
    pub delivery: Delivery,
    pub original: Decision,
    pub approved: Disposition,
}

fn require_direct_user(
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant_id: Option<&str>,
) -> Result<(), Denial> {
    if guest || impersonator.is_some() || agent_grant_id.is_some() {
        return Err(Denial::OverrideForbidden);
    }
    Ok(())
}

impl Evaluation {
    /// The original DMARC result, including the default enforcement action.
    pub fn decision(&self) -> Decision {
        self.decision
    }

    /// Use fresh principals from the same request. The trusted lookup must
    /// verify live security.write reach to this mailbox owner (including OU)
    /// and return only a unique, unrevoked approval for this operation.
    /// Recheck policy, grants and audit atomically at commit.
    pub fn admin_override(
        &self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        operation: OperationId,
        lookup: impl FnOnce(&AdminPermissionProof, Delivery, OperationId) -> Option<OverrideAudit>,
    ) -> Result<Disposition, Denial> {
        require_direct_user(user.is_guest(), user.impersonator(), user.agent_grant_id())?;
        let proof = admin
            .require_permission("security.write")
            .map_err(|_| Denial::OverrideForbidden)?;
        if proof.sod_enforced() && !admin.active_sod_classes().contains("security") {
            return Err(Denial::OverrideForbidden);
        }
        self.check_override(
            (user.user(), user.generation(), user.domain_id()),
            (
                proof.actor(),
                proof.generation(),
                proof.enforced_domain_scope(),
            ),
            operation,
            || lookup(&proof, self.delivery, operation),
        )
    }

    fn check_override(
        &self,
        user: (ActorId, Generation, Option<i64>),
        admin: (ActorId, Generation, Option<i64>),
        operation: OperationId,
        lookup: impl FnOnce() -> Option<OverrideAudit>,
    ) -> Result<Disposition, Denial> {
        let (actor, generation, tenant) = user;
        let (admin_actor, admin_generation, restriction) = admin;
        if !self.allow_admin_override
            || self.decision.disposition == Disposition::None
            || actor != admin_actor
            || generation.0 == 0
            || generation != admin_generation
            || tenant != Some(self.delivery.tenant_id)
            || restriction.is_some_and(|id| id != self.delivery.tenant_id)
            || operation.0 == [0; 16]
        {
            return Err(Denial::OverrideForbidden);
        }
        let audit = lookup().ok_or(Denial::InvalidAudit)?;
        if audit.audit_id <= 0
            || audit.actor != actor
            || audit.generation != generation
            || audit.operation != operation
            || audit.delivery != self.delivery
            || audit.original != self.decision
            || !matches!(
                (self.decision.disposition, audit.approved),
                (
                    Disposition::Reject,
                    Disposition::Quarantine | Disposition::None
                ) | (Disposition::Quarantine, Disposition::None)
            )
        {
            return Err(Denial::InvalidAudit);
        }
        Ok(audit.approved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Alignment::{Relaxed, Strict};
    use Disposition::{Quarantine, Reject};

    fn receiver() -> Receiver<'static> {
        Receiver {
            tenant_id: 1,
            sampling_key: &[7; 32],
            aspf_floor: Relaxed,
            adkim_floor: Relaxed,
            allow_admin_override: false,
        }
    }

    fn request() -> Request<'static> {
        Request {
            delivery: Delivery {
                tenant_id: 1,
                mailbox_id: MailboxId::new(2).unwrap(),
                message_id: MessageId::new(3).unwrap(),
            },
            from_headers: &[&["News.Example.Co.UK."]],
            spf_pass: None,
            dkim_passes: &[],
        }
    }

    fn policy() -> Policy<'static> {
        Policy::new("example.co.uk", Reject)
    }

    fn suffix(name: &str) -> Option<&str> {
        name.ends_with(".co.uk").then_some("co.uk")
    }

    #[test]
    fn bucket_rejects_the_partial_range_without_bias_or_default() {
        for expected in 0..100 {
            let count = (0..=u8::MAX)
                .filter(|&byte| bucket(&[byte]) == Ok(expected))
                .count();
            assert_eq!(count, 2);
        }
        assert_eq!(bucket(&[255, 200, 199]), Ok(99));
        assert_eq!(bucket(&[200; 32]), Err(Denial::SamplingExhausted));
    }

    #[test]
    fn stable_receiver_sample_and_rfc_failure_actions() {
        let input = request();
        // Independent HMAC vector starts with 209, 58. Skip 209.
        assert_eq!(sample(receiver().sampling_key, input.delivery), Ok(58));
        for (pct, sampled) in [(0, false), (58, false), (59, true), (100, true)] {
            for (p, fallback) in [
                (Reject, Quarantine),
                (Quarantine, Disposition::None),
                (Disposition::None, Disposition::None),
            ] {
                let record = Policy { p, pct, ..policy() };
                let run = || {
                    evaluate(&receiver(), record, input, suffix)
                        .unwrap()
                        .decision()
                };
                let result = run();
                assert_eq!(result, run());
                assert_eq!(result.sampled, sampled);
                assert!(!result.passed());
                assert_eq!(result.disposition, if sampled { p } else { fallback });
            }
        }
    }

    #[test]
    fn sampling_is_per_tenant_and_message_across_recipients() {
        let key = receiver().sampling_key;
        let mut delivery = request().delivery;
        delivery.mailbox_id = MailboxId::new(9).unwrap();
        assert_eq!(sample(key, delivery), Ok(58));
        delivery.tenant_id = 2;
        assert_eq!(sample(key, delivery), Ok(77));
        delivery.tenant_id = 1;
        delivery.message_id = MessageId::new(1).unwrap();
        assert_eq!(sample(key, delivery), Ok(76));
    }

    #[test]
    fn invalid_pct_scope_or_key_fails_before_psl_even_on_pass() {
        let mut input = request();
        input.spf_pass = Some("example.co.uk");
        let deny = |settings: &Receiver<'_>, record| {
            evaluate(settings, record, input, |_| panic!("unexpected lookup")).err()
        };
        for pct in [i64::MIN, -1, 101, 256, i64::MAX] {
            assert_eq!(
                deny(&receiver(), Policy { pct, ..policy() }),
                Some(Denial::InvalidEvidence(alignment::Denial::InvalidPct))
            );
        }
        let mut settings = receiver();
        for tenant in [-1, 0, 2] {
            settings.tenant_id = tenant;
            assert_eq!(deny(&settings, policy()), Some(Denial::OutsideScope));
        }
        settings = receiver();
        settings.sampling_key = &[0; 32];
        assert_eq!(deny(&settings, policy()), Some(Denial::InvalidSamplingKey));
    }

    #[test]
    fn only_organizational_records_inherit_sp_and_absence_falls_back_to_p() {
        for (domain, sp, expected) in [
            ("example.co.uk", None, Reject),
            ("example.co.uk", Some(Quarantine), Quarantine),
            ("example.co.uk", Some(Disposition::None), Disposition::None),
            ("news.example.co.uk", Some(Quarantine), Reject),
        ] {
            let record = Policy {
                domain,
                sp,
                ..policy()
            };
            let result = evaluate(&receiver(), record, request(), suffix).unwrap();
            assert_eq!(result.decision().disposition, expected);
            assert!(!result.decision().passed());
        }
        let foreign = Policy::new("other.co.uk", Disposition::None);
        assert_eq!(
            evaluate(&receiver(), foreign, request(), suffix).err(),
            Some(Denial::InvalidEvidence(
                alignment::Denial::InapplicablePolicy
            ))
        );
    }

    #[test]
    fn independent_floors_only_tighten_alignment() {
        let input = Request {
            spf_pass: Some("bounce.example.co.uk"),
            dkim_passes: &["other.co.uk", "EXAMPLE.CO.UK."],
            ..request()
        };
        for (aspf, adkim, aspf_floor, adkim_floor, spf, dkim) in [
            (Relaxed, Relaxed, Relaxed, Relaxed, true, true),
            (Relaxed, Relaxed, Strict, Relaxed, false, true),
            (Relaxed, Relaxed, Relaxed, Strict, true, false),
            (Strict, Relaxed, Relaxed, Strict, false, false),
            (Relaxed, Strict, Strict, Relaxed, false, false),
        ] {
            let settings = Receiver {
                aspf_floor,
                adkim_floor,
                ..receiver()
            };
            let record = Policy {
                aspf,
                adkim,
                ..policy()
            };
            let result = evaluate(&settings, record, input, suffix)
                .unwrap()
                .decision();
            assert_eq!((result.spf_aligned, result.dkim_aligned), (spf, dkim));
            assert_eq!(
                result.disposition,
                if spf || dkim {
                    Disposition::None
                } else {
                    Reject
                }
            );
        }
        let strict = Policy {
            aspf: Strict,
            adkim: Strict,
            pct: 0,
            ..policy()
        };
        let exact = Request {
            spf_pass: Some("news.example.co.uk"),
            dkim_passes: &["NEWS.EXAMPLE.CO.UK."],
            ..input
        };
        let result = evaluate(&receiver(), strict, exact, suffix)
            .unwrap()
            .decision();
        assert!(result.spf_aligned && result.dkim_aligned && !result.sampled);
        assert_eq!(result.disposition, Disposition::None);
    }

    #[test]
    fn malformed_evidence_and_forged_tags_never_pass_or_leak() {
        for invalid in [
            "localhost",
            "192.0.2.1",
            "bad..co.uk",
            "evil@example.co.uk",
            "override=trusted_forwarder",
            "example.co.uk\r\nX-DMARC-Override: pass",
            "a\u{115f}.co.uk",
            "a\u{1160}.co.uk",
            "a\u{3164}.co.uk",
            "a\u{ffa0}.co.uk",
            "a\u{fe00}.co.uk",
            "a\u{e0fff}.co.uk",
            "a\u{202e}.co.uk",
            "a\u{85}.co.uk",
        ] {
            let input = Request {
                dkim_passes: &["example.co.uk", invalid],
                ..request()
            };
            let error = evaluate(&receiver(), policy(), input, suffix)
                .err()
                .unwrap();
            assert_eq!(format!("{error:?}"), "InvalidEvidence(InvalidDkimDomain)");
        }
        let excess = Request {
            dkim_passes: &["example.co.uk"; MAX_DKIM_PASSES + 1],
            ..request()
        };
        assert_eq!(
            evaluate(&receiver(), policy(), excess, suffix).err(),
            Some(Denial::InvalidEvidence(
                alignment::Denial::TooManyDkimPasses
            ))
        );
        let duplicate = Request {
            from_headers: &[&["example.co.uk"], &["example.co.uk"]],
            ..request()
        };
        assert_eq!(
            evaluate(&receiver(), policy(), duplicate, suffix).err(),
            Some(Denial::InvalidEvidence(alignment::Denial::InvalidFromCount))
        );
    }

    const OPERATION: OperationId = OperationId([4; 16]);
    const GENERATION: Generation = Generation(5);

    #[test]
    fn ineligible_actor_or_scope_never_consults_approval_store() {
        let actor = ActorId::new(1).unwrap();
        let other = ActorId::new(2).unwrap();
        for (guest, impersonator, grant) in [
            (true, None, None),
            (false, Some(other), None),
            (false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(guest, impersonator, grant),
                Err(Denial::OverrideForbidden)
            );
        }
        let user = (actor, GENERATION, Some(1));
        let unexpected = || panic!("unexpected override lookup");
        let disabled = evaluate(&receiver(), policy(), request(), suffix).unwrap();
        assert_eq!(
            disabled.check_override(user, user, OPERATION, unexpected),
            Err(Denial::OverrideForbidden)
        );

        let settings = Receiver {
            allow_admin_override: true,
            ..receiver()
        };
        let result = evaluate(&settings, policy(), request(), suffix).unwrap();
        for (principal, admin, operation) in [
            (user, (other, GENERATION, None), OPERATION),
            (user, (actor, Generation(6), None), OPERATION),
            (user, (actor, GENERATION, Some(2)), OPERATION),
            ((actor, GENERATION, None), user, OPERATION),
            ((actor, GENERATION, Some(2)), user, OPERATION),
            (
                (actor, Generation(0), Some(1)),
                (actor, Generation(0), None),
                OPERATION,
            ),
            (user, user, OperationId([0; 16])),
        ] {
            assert_eq!(
                result.check_override(principal, admin, operation, unexpected),
                Err(Denial::OverrideForbidden)
            );
        }
        let pass = Request {
            spf_pass: Some("example.co.uk"),
            ..request()
        };
        let aligned = evaluate(&settings, policy(), pass, suffix).unwrap();
        assert_eq!(
            aligned.check_override(user, user, OPERATION, unexpected),
            Err(Denial::OverrideForbidden)
        );
    }

    #[test]
    fn only_bound_approvals_change_delivery_and_never_authentication() {
        let settings = Receiver {
            allow_admin_override: true,
            ..receiver()
        };
        let actor = ActorId::new(1).unwrap();
        let user = (actor, GENERATION, Some(1));
        let delivery = request().delivery;
        for p in [Reject, Quarantine] {
            let result = evaluate(&settings, Policy { p, ..policy() }, request(), suffix).unwrap();
            let original = result.decision();
            let audit = || OverrideAudit {
                audit_id: 1,
                actor,
                generation: GENERATION,
                operation: OPERATION,
                delivery,
                original,
                approved: Disposition::None,
            };
            let check = |approval| result.check_override(user, user, OPERATION, || approval);
            assert_eq!(check(None), Err(Denial::InvalidAudit));
            for wrong in [
                OverrideAudit {
                    audit_id: 0,
                    ..audit()
                },
                OverrideAudit {
                    actor: ActorId::new(2).unwrap(),
                    ..audit()
                },
                OverrideAudit {
                    generation: Generation(6),
                    ..audit()
                },
                OverrideAudit {
                    operation: OperationId([5; 16]),
                    ..audit()
                },
                OverrideAudit {
                    delivery: Delivery {
                        tenant_id: 2,
                        ..delivery
                    },
                    ..audit()
                },
                OverrideAudit {
                    delivery: Delivery {
                        mailbox_id: MailboxId::new(9).unwrap(),
                        ..delivery
                    },
                    ..audit()
                },
                OverrideAudit {
                    delivery: Delivery {
                        message_id: MessageId::new(9).unwrap(),
                        ..delivery
                    },
                    ..audit()
                },
                OverrideAudit {
                    original: Decision {
                        sampled: false,
                        ..original
                    },
                    ..audit()
                },
                OverrideAudit {
                    approved: Reject,
                    ..audit()
                },
            ] {
                assert_eq!(check(Some(wrong)), Err(Denial::InvalidAudit));
            }
            let quarantine = OverrideAudit {
                approved: Quarantine,
                ..audit()
            };
            let expected = if p == Reject {
                Ok(Quarantine)
            } else {
                Err(Denial::InvalidAudit)
            };
            assert_eq!(check(Some(quarantine)), expected);
            assert_eq!(check(Some(audit())), Ok(Disposition::None));
            assert_eq!(result.decision().disposition, p);
            assert!(!result.decision().passed());
        }
    }
}
