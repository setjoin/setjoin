//! Offline preflight for a mandatory-encryption transport branch. Supply trusted
//! rule outcomes and evidence for the same tenant, message and final envelope
//! (including Bcc and redirects). Never infer readiness from message headers.
//! Re-evaluate changes and retries. Success permits only the returned encryption
//! plan. Failure to apply it must stop delivery.
#![forbid(unsafe_code)]

pub const MAX_RULES: usize = 100;
pub const MAX_RECIPIENTS: usize = 1_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OmeRights {
    EncryptOnly,
    DoNotForward,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    Smime,
    Ome(OmeRights),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cipher {
    Aes256Gcm,
    Aes256Cbc,
    /// Includes missing, legacy and unrecognized suites.
    Unapproved,
}

/// Ordered from least to most restrictive.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CipherFloor {
    /// Allow SMTP's AES-256-CBC compatibility mode for S/MIME only.
    Aes256,
    Aes256Gcm,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Protection {
    pub method: Method,
    pub cipher: Cipher,
}

#[derive(Clone, Copy)]
pub enum Effect {
    /// Disabled, unmatched or excluded by this rule's own ExceptIf.
    Inactive,
    RequireEncryption(CipherFloor),
    Require(Method, CipherFloor),
    /// A matched instruction to bypass or remove encryption.
    Exempt,
    /// Includes unsupported actions, unresolved exceptions and skipped checks.
    Indeterminate,
}

#[derive(Clone, Copy)]
pub struct Rule {
    /// Unique within the transport tier, 0 through 100 including inactive rules.
    pub priority: i32,
    pub effect: Effect,
}

/// Authenticated OCSP/CRL evidence bound to the same leaf. All times in this
/// module are non-negative Unix seconds.
#[derive(Clone, Copy)]
pub enum Revocation {
    Good { this_update: i64, next_update: i64 },
    Revoked,
    Unknown,
}

/// From the path verifier for this recipient and the proposed CMS operation.
#[derive(Clone, Copy)]
pub struct Certificate {
    pub trusted_chain: bool,
    pub mailbox_matches: bool,
    /// Includes email protection EKU, key usage, algorithm and strength.
    pub encryption_capable: bool,
    pub not_before: i64,
    pub not_after: i64,
    pub revocation: Revocation,
}

#[derive(Clone, Copy)]
pub enum Readiness {
    Unavailable,
    Smime(Certificate),
    /// Provider confirmation for this recipient and operation, including any
    /// forwarding restrictions. An unavailable or denied policy is Unavailable.
    Ome {
        rights: OmeRights,
        cipher: Cipher,
        valid_from: i64,
        valid_until: i64,
    },
}

#[derive(Clone, Copy)]
pub struct Recipient {
    /// Original zero-based position in the resolved envelope, in order.
    pub envelope_index: usize,
    pub readiness: Readiness,
}

pub struct Request<'a> {
    /// Independent inventory count before matching or stop-processing.
    pub rule_count: usize,
    pub rules: &'a [Rule],
    /// Independent envelope count before resolving certificates or rights.
    pub recipient_count: usize,
    pub recipients: &'a [Recipient],
    /// None includes plaintext, signing alone and missing protection evidence.
    pub proposed: Option<Protection>,
}

/// Closed diagnostic vocabulary without rule, provider or recipient data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidTime,
    InvalidInventory,
    InvalidPriority,
    DuplicatePriority,
    IndeterminateRule,
    NoMandate,
    ExceptionConflict,
    MethodConflict,
    PlaintextDowngrade,
    MethodMismatch,
    CipherRejected,
    InvalidEnvelope,
    CertificateNotReady,
    PolicyNotReady,
}

/// Every mandate must hold simultaneously. Priority or a stop in another
/// action pipeline cannot erase a later obligation. A local ExceptIf affects
/// only its own rule, while a global exemption conflicts with any mandate.
fn resolve(rules: &[Rule]) -> Result<(Option<Method>, CipherFloor), Denial> {
    let mut priorities = [false; 101];
    let mut method = None;
    let mut floor = None;
    let mut exempt = false;
    for rule in rules {
        let seen = usize::try_from(rule.priority)
            .ok()
            .and_then(|index| priorities.get_mut(index))
            .ok_or(Denial::InvalidPriority)?;
        if *seen {
            return Err(Denial::DuplicatePriority);
        }
        *seen = true;
        let required = match rule.effect {
            Effect::Inactive => continue,
            Effect::Indeterminate => return Err(Denial::IndeterminateRule),
            Effect::Exempt => {
                exempt = true;
                continue;
            }
            Effect::RequireEncryption(required) => required,
            Effect::Require(exact, required) => {
                if method.is_some_and(|previous| previous != exact) {
                    return Err(Denial::MethodConflict);
                }
                method = Some(exact);
                required
            }
        };
        floor = floor.max(Some(required));
    }
    let floor = floor.ok_or(Denial::NoMandate)?;
    if exempt {
        return Err(Denial::ExceptionConflict);
    }
    Ok((method, floor))
}

impl Certificate {
    fn ready(self, now: i64) -> bool {
        self.trusted_chain
            && self.mailbox_matches
            && self.encryption_capable
            && self.not_before >= 0
            && self.not_before <= now
            && now <= self.not_after
            && matches!(
                self.revocation,
                Revocation::Good { this_update, next_update }
                    if this_update >= 0 && this_update <= now && now < next_update
            )
    }
}

/// Check one proposed plan at a trusted time. Never negotiate a fallback or
/// return partial approval for a subset of recipients.
pub fn evaluate(request: &Request<'_>, now: i64) -> Result<Protection, Denial> {
    if now < 0 {
        return Err(Denial::InvalidTime);
    }
    if request.rule_count > MAX_RULES || request.rule_count != request.rules.len() {
        return Err(Denial::InvalidInventory);
    }
    if !(1..=MAX_RECIPIENTS).contains(&request.recipient_count)
        || request.recipient_count != request.recipients.len()
    {
        return Err(Denial::InvalidEnvelope);
    }
    let (method, floor) = resolve(request.rules)?;
    let plan = request.proposed.ok_or(Denial::PlaintextDowngrade)?;
    if method.is_some_and(|required| required != plan.method) {
        return Err(Denial::MethodMismatch);
    }
    match (plan.cipher, plan.method, floor) {
        (Cipher::Aes256Gcm, _, _) | (Cipher::Aes256Cbc, Method::Smime, CipherFloor::Aes256) => {}
        _ => return Err(Denial::CipherRejected),
    }
    for (index, recipient) in request.recipients.iter().enumerate() {
        if recipient.envelope_index != index {
            return Err(Denial::InvalidEnvelope);
        }
        match (plan.method, recipient.readiness) {
            (Method::Smime, Readiness::Smime(cert)) if cert.ready(now) => {}
            (Method::Smime, _) => return Err(Denial::CertificateNotReady),
            (
                Method::Ome(required),
                Readiness::Ome {
                    rights,
                    cipher,
                    valid_from,
                    valid_until,
                },
            ) if rights == required
                && cipher == plan.cipher
                && valid_from >= 0
                && valid_from <= now
                && now < valid_until => {}
            (Method::Ome(_), _) => return Err(Denial::PolicyNotReady),
        }
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use CipherFloor::{Aes256, Aes256Gcm};
    use Effect::{Exempt, Inactive, Indeterminate, Require, RequireEncryption};
    use Method::{Ome, Smime};
    use OmeRights::{DoNotForward, EncryptOnly};

    const SMIME: Protection = Protection {
        method: Smime,
        cipher: Cipher::Aes256Gcm,
    };
    const OME: Protection = Protection {
        method: Ome(DoNotForward),
        cipher: Cipher::Aes256Gcm,
    };
    const CERT: Certificate = Certificate {
        trusted_chain: true,
        mailbox_matches: true,
        encryption_capable: true,
        not_before: 10,
        not_after: 20,
        revocation: Revocation::Good {
            this_update: 10,
            next_update: 21,
        },
    };
    const READY: Recipient = Recipient {
        envelope_index: 0,
        readiness: Readiness::Smime(CERT),
    };

    fn rule(priority: i32, effect: Effect) -> Rule {
        Rule { priority, effect }
    }

    fn request<'a>(rules: &'a [Rule], recipients: &'a [Recipient]) -> Request<'a> {
        Request {
            rule_count: rules.len(),
            rules,
            recipient_count: recipients.len(),
            recipients,
            proposed: Some(SMIME),
        }
    }

    fn provider(rights: OmeRights, cipher: Cipher) -> Readiness {
        Readiness::Ome {
            rights,
            cipher,
            valid_from: 10,
            valid_until: 20,
        }
    }

    #[test]
    fn no_plaintext_or_implicit_approval_even_when_excepted() {
        for rules in [vec![], vec![rule(1, Inactive)], vec![rule(2, Exempt)]] {
            assert_eq!(
                evaluate(&request(&rules, &[READY]), 10),
                Err(Denial::NoMandate)
            );
        }
        let rules = [rule(0, Inactive), rule(100, RequireEncryption(Aes256))];
        let mut input = request(&rules, &[READY]);
        assert_eq!(evaluate(&input, 10), Ok(SMIME));
        input.proposed = None;
        assert_eq!(evaluate(&input, 10), Err(Denial::PlaintextDowngrade));
    }

    #[test]
    fn priority_and_order_cannot_hide_conflicts_or_unknowns() {
        for (effect, denial) in [
            (Exempt, Denial::ExceptionConflict),
            (Indeterminate, Denial::IndeterminateRule),
            (Require(Smime, Aes256), Denial::MethodConflict),
            (Require(Ome(EncryptOnly), Aes256Gcm), Denial::MethodConflict),
        ] {
            for priority in [0, 100] {
                let mut rules = [
                    rule(50, Require(OME.method, Aes256Gcm)),
                    rule(priority, effect),
                ];
                assert_eq!(evaluate(&request(&rules, &[READY]), 10), Err(denial));
                rules.reverse();
                assert_eq!(evaluate(&request(&rules, &[READY]), 10), Err(denial));
            }
        }
    }

    #[test]
    fn exact_mandates_forbid_method_or_rights_substitution() {
        for proposed in [
            SMIME,
            Protection {
                method: Ome(EncryptOnly),
                ..OME
            },
        ] {
            let rules = [rule(0, Require(OME.method, Aes256Gcm))];
            let mut input = request(&rules, &[READY]);
            input.proposed = Some(proposed);
            assert_eq!(evaluate(&input, 10), Err(Denial::MethodMismatch));
        }
    }

    #[test]
    fn generic_mandate_cannot_relax_an_exact_one() {
        let generic = rule(0, RequireEncryption(Aes256));
        let exact = rule(1, Require(Smime, Aes256));
        let recipients = [Recipient {
            envelope_index: 0,
            readiness: provider(DoNotForward, OME.cipher),
        }];
        let rules = [generic];
        let mut input = request(&rules, &recipients);
        input.proposed = Some(OME);
        assert_eq!(evaluate(&input, 10), Ok(OME));
        for rules in [[generic, exact], [exact, generic]] {
            let mut input = request(&rules, &recipients);
            input.proposed = Some(OME);
            assert_eq!(evaluate(&input, 10), Err(Denial::MethodMismatch));
        }
    }

    #[test]
    fn strongest_floor_wins_and_only_explicit_smime_compatibility_allows_cbc() {
        let loose = rule(1, Require(Smime, Aes256));
        let strict = rule(2, RequireEncryption(Aes256Gcm));
        let cbc = Protection {
            cipher: Cipher::Aes256Cbc,
            ..SMIME
        };
        let rules = [loose];
        let mut input = request(&rules, &[READY]);
        input.proposed = Some(cbc);
        assert_eq!(evaluate(&input, 10), Ok(cbc));
        input.proposed = Some(Protection {
            cipher: Cipher::Unapproved,
            ..SMIME
        });
        assert_eq!(evaluate(&input, 10), Err(Denial::CipherRejected));
        for rules in [[loose, strict], [strict, loose]] {
            let mut input = request(&rules, &[READY]);
            assert_eq!(evaluate(&input, 10), Ok(SMIME));
            input.proposed = Some(cbc);
            assert_eq!(evaluate(&input, 10), Err(Denial::CipherRejected));
        }
        let rules = [rule(0, RequireEncryption(Aes256))];
        let mut input = request(&rules, &[READY]);
        input.proposed = Some(Protection {
            cipher: Cipher::Aes256Cbc,
            ..OME
        });
        assert_eq!(evaluate(&input, 10), Err(Denial::CipherRejected));
    }

    #[test]
    fn unix_epoch_is_valid_but_negative_times_are_not() {
        let rules = [rule(1, RequireEncryption(Aes256Gcm))];
        let certificate = |not_before, this_update| Recipient {
            readiness: Readiness::Smime(Certificate {
                not_before,
                revocation: Revocation::Good {
                    this_update,
                    next_update: 1,
                },
                ..CERT
            }),
            ..READY
        };
        for (not_before, this_update) in [(-1, 0), (0, -1)] {
            let recipients = [certificate(not_before, this_update)];
            assert_eq!(
                evaluate(&request(&rules, &recipients), 0),
                Err(Denial::CertificateNotReady)
            );
        }
        assert_eq!(
            evaluate(&request(&rules, &[certificate(0, 0)]), 0),
            Ok(SMIME)
        );
        assert_eq!(
            evaluate(&request(&rules, &[certificate(-1, -1)]), -1),
            Err(Denial::InvalidTime)
        );
        for valid_from in [-1, 0] {
            let recipients = [Recipient {
                readiness: Readiness::Ome {
                    rights: DoNotForward,
                    cipher: OME.cipher,
                    valid_from,
                    valid_until: 1,
                },
                ..READY
            }];
            let mut input = request(&rules, &recipients);
            input.proposed = Some(OME);
            let expected = if valid_from == 0 {
                Ok(OME)
            } else {
                Err(Denial::PolicyNotReady)
            };
            assert_eq!(evaluate(&input, 0), expected);
        }
    }

    #[test]
    fn one_unusable_certificate_blocks_the_whole_envelope() {
        let rules = [rule(1, Require(Smime, Aes256Gcm))];
        let second = |readiness| Recipient {
            envelope_index: 1,
            readiness,
        };
        let recipients = [READY, second(READY.readiness)];
        let input = request(&rules, &recipients);
        for now in [10, 20] {
            assert_eq!(evaluate(&input, now), Ok(SMIME));
        }
        let denied = Err(Denial::CertificateNotReady);
        for readiness in [
            Readiness::Unavailable,
            provider(DoNotForward, Cipher::Aes256Gcm),
            Readiness::Smime(Certificate {
                trusted_chain: false,
                ..CERT
            }),
            Readiness::Smime(Certificate {
                mailbox_matches: false,
                ..CERT
            }),
            Readiness::Smime(Certificate {
                encryption_capable: false,
                ..CERT
            }),
            Readiness::Smime(Certificate {
                not_before: 11,
                ..CERT
            }),
            Readiness::Smime(Certificate {
                not_after: 9,
                ..CERT
            }),
            Readiness::Smime(Certificate {
                revocation: Revocation::Revoked,
                ..CERT
            }),
            Readiness::Smime(Certificate {
                revocation: Revocation::Unknown,
                ..CERT
            }),
            Readiness::Smime(Certificate {
                revocation: Revocation::Good {
                    this_update: 11,
                    next_update: 20,
                },
                ..CERT
            }),
            Readiness::Smime(Certificate {
                revocation: Revocation::Good {
                    this_update: 1,
                    next_update: 10,
                },
                ..CERT
            }),
        ] {
            assert_eq!(
                evaluate(&request(&rules, &[READY, second(readiness)]), 10),
                denied
            );
        }
    }

    #[test]
    fn every_ome_confirmation_must_be_current_and_exact() {
        for rights in [EncryptOnly, DoNotForward] {
            let plan = Protection {
                method: Ome(rights),
                ..OME
            };
            let rules = [rule(1, Require(plan.method, Aes256Gcm))];
            let ready = provider(rights, plan.cipher);
            let recipients = [
                Recipient {
                    envelope_index: 0,
                    readiness: ready,
                },
                Recipient {
                    envelope_index: 1,
                    readiness: ready,
                },
            ];
            let mut input = request(&rules, &recipients);
            input.proposed = Some(plan);
            assert_eq!(evaluate(&input, 10), Ok(plan));
            for now in [9, 20, i64::MAX] {
                assert_eq!(evaluate(&input, now), Err(Denial::PolicyNotReady));
            }
        }
        let rules = [rule(1, RequireEncryption(Aes256Gcm))];
        for readiness in [
            Readiness::Unavailable,
            READY.readiness,
            provider(EncryptOnly, OME.cipher),
            provider(DoNotForward, Cipher::Aes256Cbc),
        ] {
            let recipients = [
                Recipient {
                    envelope_index: 0,
                    readiness: provider(DoNotForward, OME.cipher),
                },
                Recipient {
                    envelope_index: 1,
                    readiness,
                },
            ];
            let mut input = request(&rules, &recipients);
            input.proposed = Some(OME);
            assert_eq!(evaluate(&input, 10), Err(Denial::PolicyNotReady));
        }
    }

    #[test]
    fn reject_incomplete_duplicate_and_out_of_range_slots() {
        let mandatory = rule(1, RequireEncryption(Aes256Gcm));
        let rules = [mandatory];
        let mut input = request(&rules, &[READY]);
        input.rule_count = 2;
        assert_eq!(evaluate(&input, 10), Err(Denial::InvalidInventory));
        input.rule_count = 1;
        input.recipient_count = 2;
        assert_eq!(evaluate(&input, 10), Err(Denial::InvalidEnvelope));
        for recipients in [&[][..], &[READY, READY]] {
            assert_eq!(
                evaluate(&request(&rules, recipients), 10),
                Err(Denial::InvalidEnvelope)
            );
        }
        for (priority, denial) in [
            (-1, Denial::InvalidPriority),
            (101, Denial::InvalidPriority),
            (1, Denial::DuplicatePriority),
        ] {
            let rules = [mandatory, rule(priority, Inactive)];
            assert_eq!(evaluate(&request(&rules, &[READY]), 10), Err(denial));
        }
    }

    #[test]
    fn inclusive_budgets_never_truncate() {
        let mut rules: Vec<_> = (0..100)
            .map(|p| rule(p, RequireEncryption(Aes256Gcm)))
            .collect();
        assert_eq!(rules.len(), MAX_RULES);
        let mut recipients: Vec<_> = (0..MAX_RECIPIENTS)
            .map(|envelope_index| Recipient {
                envelope_index,
                ..READY
            })
            .collect();
        assert_eq!(evaluate(&request(&rules, &recipients), 10), Ok(SMIME));
        recipients.push(Recipient {
            envelope_index: MAX_RECIPIENTS,
            ..READY
        });
        assert_eq!(
            evaluate(&request(&rules, &recipients), 10),
            Err(Denial::InvalidEnvelope)
        );
        rules.push(rule(100, Exempt));
        assert_eq!(
            evaluate(&request(&rules, &[READY]), 10),
            Err(Denial::InvalidInventory)
        );
    }
}
