//! Local RFC 8617 policy after signature, body and chain verification. Use one
//! serialized guard per routed tenant. Supply live policy from the receiving
//! service. Never take verifier facts or a digest from sender-supplied headers.
//! On pin failure evaluate without evidence. On evaluation error stop delivery.
//! The resulting DMARC floor still composes with every other scanner floor.
#![forbid(unsafe_code)]

use crate::header_score_cap_guard::Floor;

/// RFC 8617 section 5.2 limits a chain to 50 complete sets.
pub const MAX_ARC_I: u8 = 50;
pub const MAX_FORWARDERS_PER_TENANT: usize = 256;

#[derive(Clone, Copy)]
pub struct Forwarder<'a> {
    /// Exact ARC-Seal d= and s= DNS names in ASCII wire form.
    pub domain: &'a str,
    pub selector: &'a str,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub max_arc_i: u8,
    /// Independent tenant minimum. Tightening persists for this guard's lifetime.
    pub floor: Floor,
    /// One selector per domain. An empty list disables overrides.
    pub trusted: &'a [Forwarder<'a>],
}

#[derive(Clone, Copy)]
pub struct Seal<'a> {
    pub arc_i: u8,
    pub signer: Forwarder<'a>,
}

/// Local chain validation result, distinct from the seal's claim about
/// preceding sets (the first seal carries cv=none).
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Cv {
    None,
    Fail,
    Pass,
}

/// Trusted verifier projection. Reject duplicate tags and incomplete sets
/// during extraction. Only count passes aligned to the original RFC 5322
/// From domain in the authenticated original ARC-Authentication-Results.
#[derive(Clone, Copy)]
pub struct VerifiedChain<'a> {
    pub tenant_id: i64,
    /// SHA-256 of the exact verified message including all ARC fields and body.
    pub message_sha256: [u8; 32],
    pub cv: Cv,
    /// Complete chain in ascending instance order.
    pub seals: &'a [Seal<'a>],
    pub original_dkim_aligned_pass: bool,
    pub original_spf_aligned_pass: bool,
}

/// Only successful original authentication can produce a pin. Keep the
/// immediate signer and its instance inseparable from the signed evidence.
pub struct PinnedEvidence<'a, D> {
    tenant_id: i64,
    message: D,
    immediate: Seal<'a>,
}

#[derive(Clone, Copy)]
pub struct Delivery {
    pub tenant_id: i64,
    /// Independently computed over the same inbound bytes before rewriting.
    pub message_sha256: [u8; 32],
    /// Enforced DMARC outcome for this message, after alignment and sampling.
    pub dmarc: Floor,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongTenant,
    InvalidClock,
    InvalidPolicy,
    InvalidEvidence,
}

#[must_use = "enforce the resulting DMARC floor alongside all independent filters"]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decision {
    pub floor: Floor,
    pub overridden: bool,
}

/// Construct in the mail-security host with url and sha2 (digest's mac
/// feature enabled by hmac). Only DNS names may identify a forwarder.
#[macro_export]
macro_rules! spam_arc_dmarc_override_guard {
    ($tenant:expr $(,)?) => {
        $crate::arc_dmarc_override_guard::ArcDmarcOverrideGuard::with_host(
            $tenant,
            |bytes| ::sha2::digest::CtOutput::<::sha2::Sha256>::new(bytes.into()),
            |name| {
                matches!(::url::Host::parse(name), Ok(::url::Host::Domain(host))
                    if host.eq_ignore_ascii_case(name))
            },
        )
    };
}

pub struct ArcDmarcOverrideGuard<D> {
    tenant_id: i64,
    ct_output: fn([u8; 32]) -> D,
    is_domain: fn(&str) -> bool,
    held_floor: Floor,
    last_now: i64,
}

impl<D: Eq> ArcDmarcOverrideGuard<D> {
    /// Host adapter for [`crate::spam_arc_dmarc_override_guard!`]. Use
    /// full-width RustCrypto CtOutput comparisons, including for zero.
    #[doc(hidden)]
    pub fn with_host(
        tenant_id: i64,
        ct_output: fn([u8; 32]) -> D,
        is_domain: fn(&str) -> bool,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::WrongTenant);
        }
        Ok(Self {
            tenant_id,
            ct_output,
            is_domain,
            held_floor: Floor::Clear,
            last_now: 0,
        })
    }

    fn valid_signer(&self, signer: Forwarder<'_>) -> bool {
        let Forwarder { domain, selector } = signer;
        selector
            .len()
            .checked_add("._domainkey.".len())
            .and_then(|len| len.checked_add(domain.len()))
            .is_some_and(|len| len <= 253)
            && domain.contains('.')
            && valid_labels(domain)
            && valid_labels(selector)
            && (self.is_domain)(domain)
    }

    /// Pin only the highest instance. An earlier trusted signer cannot
    /// vouch for a later forwarder. This operation retains no tenant state.
    pub fn pin<'a>(&self, chain: VerifiedChain<'a>) -> Result<PinnedEvidence<'a, D>, Denial> {
        if chain.tenant_id != self.tenant_id {
            return Err(Denial::WrongTenant);
        }
        if chain.cv != Cv::Pass
            || !(chain.original_dkim_aligned_pass || chain.original_spf_aligned_pass)
            || chain.seals.len() > usize::from(MAX_ARC_I)
        {
            return Err(Denial::InvalidEvidence);
        }
        let message = (self.ct_output)(chain.message_sha256);
        if message == (self.ct_output)([0; 32]) {
            return Err(Denial::InvalidEvidence);
        }
        let immediate = *chain.seals.last().ok_or(Denial::InvalidEvidence)?;
        for (expected, seal) in (1..=MAX_ARC_I).zip(chain.seals) {
            if seal.arc_i != expected || !self.valid_signer(seal.signer) {
                return Err(Denial::InvalidEvidence);
            }
        }
        Ok(PinnedEvidence {
            tenant_id: self.tenant_id,
            message,
            immediate,
        })
    }

    fn validate_policy(&self, policy: Policy<'_>) -> Result<(), Denial> {
        if !(1..=MAX_ARC_I).contains(&policy.max_arc_i)
            || policy.trusted.len() > MAX_FORWARDERS_PER_TENANT
        {
            return Err(Denial::InvalidPolicy);
        }
        for (index, signer) in policy.trusted.iter().enumerate() {
            if !self.valid_signer(*signer)
                || policy
                    .trusted
                    .iter()
                    .take(index)
                    .any(|other| other.domain.eq_ignore_ascii_case(signer.domain))
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(())
    }

    /// Use trusted Unix seconds. Absent or mismatched message proof preserves
    /// DMARC. A successful override can only remove the DMARC contribution.
    pub fn evaluate(
        &mut self,
        delivery: Delivery,
        policy: Policy<'_>,
        evidence: Option<&PinnedEvidence<'_, D>>,
        now: i64,
    ) -> Result<Decision, Denial> {
        if delivery.tenant_id != self.tenant_id
            || policy.tenant_id != self.tenant_id
            || evidence.is_some_and(|pin| pin.tenant_id != self.tenant_id)
        {
            return Err(Denial::WrongTenant);
        }
        // The watermark starts at the Unix epoch and never decreases.
        if now < self.last_now || now == i64::MAX {
            return Err(Denial::InvalidClock);
        }
        self.validate_policy(policy)?;
        self.last_now = now;
        self.held_floor = self.held_floor.max(policy.floor);

        let overridden = delivery.dmarc > self.held_floor
            && evidence.is_some_and(|pin| {
                let seal = pin.immediate;
                seal.arc_i <= policy.max_arc_i
                    // Equality to a nonzero pin also rejects a zero delivery digest.
                    && pin.message == (self.ct_output)(delivery.message_sha256)
                    && policy.trusted.iter().any(|trusted| {
                        trusted.domain.eq_ignore_ascii_case(seal.signer.domain)
                            && trusted.selector.eq_ignore_ascii_case(seal.signer.selector)
                    })
            });
        Ok(Decision {
            floor: if overridden {
                self.held_floor
            } else {
                self.held_floor.max(delivery.dmarc)
            },
            overridden,
        })
    }
}

// Strict local DNS profile. Reject repeated labels and all non-LDH bytes
// before host parsing can strip controls, fold Unicode or map separators.
fn valid_labels(name: &str) -> bool {
    name.split('.').enumerate().all(|(index, label)| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !name
                .split('.')
                .take(index)
                .any(|other| other.eq_ignore_ascii_case(label))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Floor::{Clear, Quarantine, Reject};

    const SIGNER: Forwarder<'static> = Forwarder {
        domain: "relay.example",
        selector: "arc.key-1",
    };
    const SEAL: Seal<'static> = Seal {
        arc_i: 1,
        signer: SIGNER,
    };
    const CHAIN: VerifiedChain<'static> = VerifiedChain {
        tenant_id: 7,
        message_sha256: [23; 32],
        cv: Cv::Pass,
        seals: &[SEAL],
        original_dkim_aligned_pass: true,
        original_spf_aligned_pass: false,
    };
    const MAIL: Delivery = Delivery {
        tenant_id: 7,
        message_sha256: [23; 32],
        dmarc: Reject,
    };
    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        max_arc_i: 2,
        floor: Clear,
        trusted: &[Forwarder {
            domain: "RELAY.example",
            selector: "Arc.KEY-1",
        }],
    };

    // The spam crate has neither host dependency. Substitute fixed test
    // digests and the parser's verdict on the numeric-host fixtures.
    fn guard(tenant_id: i64) -> ArcDmarcOverrideGuard<[u8; 32]> {
        ArcDmarcOverrideGuard::with_host(tenant_id, std::convert::identity, |name| {
            !matches!(name, "127.0.1.2" | "127.1" | "0x7f.1")
        })
        .unwrap()
    }

    fn kept(floor: Floor) -> Result<Decision, Denial> {
        Ok(Decision {
            floor,
            overridden: false,
        })
    }

    fn reduced(floor: Floor) -> Result<Decision, Denial> {
        Ok(Decision {
            floor,
            overridden: true,
        })
    }

    #[test]
    fn either_original_aligned_pass_can_override_both_enforcement_actions() {
        let mut g = guard(7);
        for (dkim, spf) in [(true, false), (false, true), (true, true)] {
            let proof = g
                .pin(VerifiedChain {
                    original_dkim_aligned_pass: dkim,
                    original_spf_aligned_pass: spf,
                    ..CHAIN
                })
                .unwrap();
            for dmarc in [Reject, Quarantine] {
                let mail = Delivery { dmarc, ..MAIL };
                assert_eq!(g.evaluate(mail, POLICY, None, 0), kept(dmarc));
                assert_eq!(g.evaluate(mail, POLICY, Some(&proof), 0), reduced(Clear));
            }
            let clear = Delivery {
                dmarc: Clear,
                ..MAIL
            };
            assert_eq!(g.evaluate(clear, POLICY, Some(&proof), 0), kept(Clear));
        }
    }

    #[test]
    fn only_the_immediate_exact_domain_and_selector_can_match() {
        let mut g = guard(7);
        for signer in [
            Forwarder {
                domain: "sub.relay.example",
                ..SIGNER
            },
            Forwarder {
                domain: "relay.example.invalid",
                ..SIGNER
            },
            Forwarder {
                domain: "badrelay.example",
                ..SIGNER
            },
            Forwarder {
                selector: "other",
                ..SIGNER
            },
            SIGNER,
        ] {
            let seals = [SEAL, Seal { arc_i: 2, signer }];
            let proof = g
                .pin(VerifiedChain {
                    seals: &seals,
                    ..CHAIN
                })
                .unwrap();
            let expected = if signer.domain == SIGNER.domain && signer.selector == SIGNER.selector {
                reduced(Clear)
            } else {
                kept(Reject)
            };
            assert_eq!(g.evaluate(MAIL, POLICY, Some(&proof), 1), expected);
            let disabled = Policy {
                trusted: &[],
                ..POLICY
            };
            assert_eq!(g.evaluate(MAIL, disabled, Some(&proof), 1), kept(Reject));
            let short = Policy {
                max_arc_i: 1,
                ..POLICY
            };
            assert_eq!(g.evaluate(MAIL, short, Some(&proof), 1), kept(Reject));
        }
    }

    #[test]
    fn invalid_or_incomplete_chains_cannot_mint_evidence() {
        let g = guard(7);
        for invalid in [
            VerifiedChain {
                cv: Cv::None,
                ..CHAIN
            },
            VerifiedChain {
                cv: Cv::Fail,
                ..CHAIN
            },
            VerifiedChain {
                original_dkim_aligned_pass: false,
                ..CHAIN
            },
            VerifiedChain {
                message_sha256: [0; 32],
                ..CHAIN
            },
            VerifiedChain {
                seals: &[],
                ..CHAIN
            },
            VerifiedChain {
                seals: &[Seal { arc_i: 0, ..SEAL }],
                ..CHAIN
            },
            VerifiedChain {
                seals: &[SEAL, SEAL],
                ..CHAIN
            },
            VerifiedChain {
                seals: &[SEAL, Seal { arc_i: 3, ..SEAL }],
                ..CHAIN
            },
            VerifiedChain {
                seals: &[Seal { arc_i: 2, ..SEAL }, SEAL],
                ..CHAIN
            },
        ] {
            assert!(matches!(g.pin(invalid), Err(Denial::InvalidEvidence)));
        }
    }

    #[test]
    fn rfc_instance_limit_is_inclusive_and_never_truncates() {
        let mut g = guard(7);
        let mut seals: Vec<_> = (1..=MAX_ARC_I)
            .map(|arc_i| Seal { arc_i, ..SEAL })
            .collect();
        let proof = g
            .pin(VerifiedChain {
                seals: &seals,
                ..CHAIN
            })
            .unwrap();
        let limit = Policy {
            max_arc_i: MAX_ARC_I,
            ..POLICY
        };
        assert_eq!(g.evaluate(MAIL, limit, Some(&proof), 0), reduced(Clear));
        seals.push(Seal { arc_i: 51, ..SEAL });
        assert!(matches!(
            g.pin(VerifiedChain {
                seals: &seals,
                ..CHAIN
            }),
            Err(Denial::InvalidEvidence)
        ));
    }

    #[test]
    fn pins_are_nonzero_and_bound_to_tenant_and_exact_message() {
        let mut g = guard(7);
        let proof = g.pin(CHAIN).unwrap();
        for message_sha256 in [[0; 32], [22; 32]] {
            let mail = Delivery {
                message_sha256,
                ..MAIL
            };
            assert_eq!(g.evaluate(mail, POLICY, Some(&proof), 1), kept(Reject));
        }
        for byte in 0..32 {
            let mut mail = MAIL;
            mail.message_sha256[byte] ^= 1;
            assert_eq!(g.evaluate(mail, POLICY, Some(&proof), 1), kept(Reject));
        }
        let other = VerifiedChain {
            tenant_id: 8,
            ..CHAIN
        };
        assert!(matches!(g.pin(other), Err(Denial::WrongTenant)));
        let foreign = guard(8).pin(other).unwrap();
        let strict = Policy {
            floor: Reject,
            ..POLICY
        };
        assert_eq!(
            g.evaluate(MAIL, strict, Some(&foreign), 90),
            Err(Denial::WrongTenant)
        );
        assert_eq!(g.evaluate(MAIL, POLICY, Some(&proof), 1), reduced(Clear));
    }

    #[test]
    fn stricter_tenant_floors_survive_refresh_without_latching_message_failures() {
        let mut g = guard(7);
        let proof = g.pin(CHAIN).unwrap();
        let quarantine = Policy {
            floor: Quarantine,
            ..POLICY
        };
        assert_eq!(g.evaluate(MAIL, quarantine, None, 1), kept(Reject));
        assert_eq!(
            g.evaluate(MAIL, POLICY, Some(&proof), 2),
            reduced(Quarantine)
        );
        let mail = Delivery {
            dmarc: Quarantine,
            ..MAIL
        };
        assert_eq!(g.evaluate(mail, POLICY, Some(&proof), 3), kept(Quarantine));
        let reject = Policy {
            floor: Reject,
            ..POLICY
        };
        assert_eq!(g.evaluate(mail, reject, Some(&proof), 4), kept(Reject));
        assert_eq!(g.evaluate(MAIL, POLICY, Some(&proof), 5), kept(Reject));
    }

    #[test]
    fn invalid_policy_is_atomic_even_after_a_matching_entry() {
        let mut g = guard(7);
        let proof = g.pin(CHAIN).unwrap();
        let strict = Policy {
            floor: Reject,
            ..POLICY
        };
        for invalid in [
            Policy {
                max_arc_i: 0,
                ..strict
            },
            Policy {
                max_arc_i: 51,
                ..strict
            },
            Policy {
                max_arc_i: u8::MAX,
                ..strict
            },
            Policy {
                trusted: &[
                    SIGNER,
                    Forwarder {
                        domain: "RELAY.example",
                        selector: "alt",
                    },
                ],
                ..strict
            },
            Policy {
                trusted: &[
                    SIGNER,
                    Forwarder {
                        domain: "other.example",
                        selector: "",
                    },
                ],
                ..strict
            },
        ] {
            assert_eq!(
                g.evaluate(MAIL, invalid, Some(&proof), 90),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!((g.last_now, g.held_floor), (0, Clear));
        }
        assert_eq!(g.evaluate(MAIL, POLICY, Some(&proof), 1), reduced(Clear));
    }

    #[test]
    fn forwarder_cap_accepts_the_full_list_and_rejects_one_more_unique_domain() {
        let mut g = guard(7);
        let names: Vec<_> = (0..MAX_FORWARDERS_PER_TENANT)
            .map(|i| format!("f{i}.example"))
            .collect();
        let mut entries: Vec<_> = names
            .iter()
            .map(|domain| Forwarder { domain, ..SIGNER })
            .collect();
        let full = Policy {
            trusted: &entries,
            ..POLICY
        };
        assert_eq!(g.evaluate(MAIL, full, None, 0), kept(Reject));
        entries.push(SIGNER);
        let excessive = Policy {
            trusted: &entries,
            ..POLICY
        };
        assert_eq!(
            g.evaluate(MAIL, excessive, None, 1),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn bad_clock_or_tenant_cannot_change_state() {
        let mut g = guard(7);
        let strict = Policy {
            floor: Reject,
            ..POLICY
        };
        for now in [i64::MIN, -1, i64::MAX] {
            assert_eq!(
                g.evaluate(MAIL, strict, None, now),
                Err(Denial::InvalidClock)
            );
        }
        for tenant_id in [-1, 0, 8] {
            let mail = Delivery { tenant_id, ..MAIL };
            let policy = Policy {
                tenant_id,
                ..strict
            };
            assert_eq!(g.evaluate(mail, strict, None, 50), Err(Denial::WrongTenant));
            assert_eq!(g.evaluate(MAIL, policy, None, 50), Err(Denial::WrongTenant));
        }
        assert_eq!((g.last_now, g.held_floor), (0, Clear));
        assert_eq!(g.evaluate(MAIL, POLICY, None, 10), kept(Reject));
        assert_eq!(g.evaluate(MAIL, strict, None, 9), Err(Denial::InvalidClock));
        assert_eq!((g.last_now, g.held_floor), (10, Clear));
    }

    fn reject_signer(signer: Forwarder<'_>) {
        let mut g = guard(7);
        let seals = [Seal { signer, ..SEAL }];
        assert!(matches!(
            g.pin(VerifiedChain {
                seals: &seals,
                ..CHAIN
            }),
            Err(Denial::InvalidEvidence)
        ));
        let policy = Policy {
            trusted: &[signer],
            ..POLICY
        };
        assert_eq!(
            g.evaluate(MAIL, policy, None, 10),
            Err(Denial::InvalidPolicy)
        );
    }

    #[test]
    fn dns_labels_are_bounded_unambiguous_and_never_cleaned_up() {
        for bad in [
            "",
            ".host",
            "host.",
            "a..b",
            "-a.b",
            "a.b-",
            "a.b.A",
            "*.example",
            "a_b.example",
            "a;b.example",
            "a@b.example",
            "a b.example",
            &"a".repeat(64),
            &"a.".repeat(128),
        ] {
            reject_signer(Forwarder {
                domain: bad,
                ..SIGNER
            });
            reject_signer(Forwarder {
                selector: bad,
                ..SIGNER
            });
        }
        for domain in ["localhost", "127.0.1.2", "127.1", "0x7f.1", "[::1]"] {
            reject_signer(Forwarder { domain, ..SIGNER });
        }
        for ch in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let value = format!("a{ch}b.example");
            reject_signer(Forwarder {
                domain: &value,
                ..SIGNER
            });
            reject_signer(Forwarder {
                selector: &value,
                ..SIGNER
            });
        }
    }

    #[test]
    fn diagnostics_expose_only_fixed_outcomes() {
        let mut g = guard(7);
        let policy = Policy {
            trusted: &[Forwarder {
                domain: "private@example.test",
                ..SIGNER
            }],
            ..POLICY
        };
        assert_eq!(
            format!("{:?}", g.evaluate(MAIL, policy, None, 0)),
            "Err(InvalidPolicy)"
        );
        assert_eq!(
            format!("{:?}", g.evaluate(MAIL, POLICY, None, 0)),
            "Ok(Decision { floor: Reject, overridden: false })"
        );
    }
}
