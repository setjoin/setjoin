//! Read-only ownership check for an external iTIP REQUEST. Local submissions
//! and delegated scheduling need their own authenticated authority.
//!
//! Pass one strictly decoded VEVENT. Preserve every UID and ORGANIZER occurrence
//! after unfolding and case-insensitive property recognition, including repeats
//! with different parameters. Never project first/last values before checking.
//! The caller must still check recipients and revision order, then recheck scope
//! and series ownership atomically with the write.
#![forbid(unsafe_code)]

use crate::ical_uid_dedup::MAX_UID_BYTES;

// RFC 5321 §4.5.3.1.3 allows 256 octets for the path, including '<' and '>'.
const MAX_ORGANIZER_BYTES: usize = 254;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CalendarScope {
    pub tenant_id: i64,
    pub calendar_id: i64,
}

#[derive(Clone, Copy)]
pub struct Organizer<'a> {
    /// Bare ASCII mailbox from a single mailto calendar address.
    pub mailbox: &'a str,
    pub sent_by: Option<&'a str>,
}

#[derive(Clone, Copy)]
pub struct Invite<'a> {
    /// Decoded TEXT, before trimming, normalization or truncation.
    pub uids: &'a [&'a str],
    pub organizers: &'a [Organizer<'a>],
}

/// Server evidence for this delivery only. Never source these fields from
/// calendar properties or sender-supplied Authentication-Results headers.
#[derive(Clone, Copy)]
pub struct Delivery<'a> {
    /// Resolved from the authorized recipient.
    pub target: CalendarScope,
    /// The single signed From mailbox, independently verified as the sender.
    /// Domain authentication alone cannot establish local-part authority.
    pub verified_from: Option<&'a str>,
    /// RFC 5322 From domain on DMARC pass only.
    pub dmarc_pass_domain: Option<&'a str>,
    /// Signing domain (d=) on full-body DKIM pass only.
    pub dkim_pass_domain: Option<&'a str>,
    /// Exact domain confirmed by the directory as external to all hosted
    /// tenants. Supply None for a hosted domain or an inconclusive lookup.
    pub external_domain: Option<&'a str>,
}

#[derive(Clone, Copy)]
pub enum UidOwner<'a> {
    /// Only a complete lookup proving absence can authorize creation.
    Vacant,
    Internal,
    External {
        organizer: &'a str,
    },
    /// Includes incomplete evidence and inconsistent owners across instances.
    Unknown,
}

/// Trusted result for the entire series, including exceptions and retained
/// cancellations. Look up by scope and UID alone, never by claimed organizer.
#[derive(Clone, Copy)]
pub struct UidSnapshot<'a> {
    pub scope: CalendarScope,
    pub uid: &'a str,
    pub owner: UidOwner<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Create,
    Update,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuardError {
    InvalidUid,
    ExpectedOneOrganizer,
    InvalidOrganizer,
    DelegationUnsupported,
    UnverifiedSender,
    DomainMismatch,
    ScopeMismatch,
    UidCollision,
    UnknownOwner,
}

fn valid_uid(uid: &str) -> bool {
    !uid.is_empty()
        && uid.len() <= MAX_UID_BYTES
        && uid.trim() == uid
        && !uid.chars().any(|ch| {
            ch.is_control()
                || matches!(
                    ch,
                    '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}' | '\u{feff}'
                )
        })
}

struct Mailbox<'a> {
    local: &'a str,
    domain: &'a str,
}

impl<'a> Mailbox<'a> {
    fn parse(value: &'a str) -> Option<Self> {
        if value.len() > MAX_ORGANIZER_BYTES {
            return None;
        }
        let (local, domain) = value.split_once('@')?;
        if local.len() > 64
            || !local.split('.').all(|atom| {
                !atom.is_empty()
                    && atom
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
            })
            || setjoin_http_wire::input::domain(domain).is_err()
            || domain.parse::<std::net::IpAddr>().is_ok()
        {
            return None;
        }
        Some(Self { local, domain })
    }

    // Exact comparison to a validated mailbox also validates the other value.
    fn matches(&self, other: &str) -> bool {
        other.len() <= MAX_ORGANIZER_BYTES
            && other.split_once('@').is_some_and(|(local, domain)| {
                self.local == local && self.domain.eq_ignore_ascii_case(domain)
            })
    }

    fn aligned(&self, domain: Option<&str>) -> bool {
        domain.is_some_and(|name| self.domain.eq_ignore_ascii_case(name))
    }
}

/// Authorize creation or an update of the same external organizer's series.
/// A newer revision or a matching domain never grants ownership of a UID.
pub fn check_invite(
    delivery: Delivery<'_>,
    invite: Invite<'_>,
    snapshot: UidSnapshot<'_>,
) -> Result<Decision, GuardError> {
    let [uid] = invite.uids else {
        return Err(GuardError::InvalidUid);
    };
    if !valid_uid(uid) {
        return Err(GuardError::InvalidUid);
    }
    let [organizer] = invite.organizers else {
        return Err(GuardError::ExpectedOneOrganizer);
    };
    if organizer.sent_by.is_some() {
        return Err(GuardError::DelegationUnsupported);
    }
    let mailbox = Mailbox::parse(organizer.mailbox).ok_or(GuardError::InvalidOrganizer)?;
    if !delivery
        .verified_from
        .is_some_and(|from| mailbox.matches(from))
    {
        return Err(GuardError::UnverifiedSender);
    }
    if !mailbox.aligned(delivery.dmarc_pass_domain)
        || !mailbox.aligned(delivery.dkim_pass_domain)
        || !mailbox.aligned(delivery.external_domain)
    {
        return Err(GuardError::DomainMismatch);
    }

    if delivery.target.tenant_id <= 0
        || delivery.target.calendar_id <= 0
        || snapshot.scope != delivery.target
        || snapshot.uid != *uid
    {
        return Err(GuardError::ScopeMismatch);
    }
    match snapshot.owner {
        UidOwner::Vacant => Ok(Decision::Create),
        UidOwner::External { organizer } if mailbox.matches(organizer) => Ok(Decision::Update),
        UidOwner::Internal | UidOwner::External { .. } => Err(GuardError::UidCollision),
        UidOwner::Unknown => Err(GuardError::UnknownOwner),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: CalendarScope = CalendarScope {
        tenant_id: 3,
        calendar_id: 7,
    };
    const DELIVERY: Delivery<'static> = Delivery {
        target: SCOPE,
        verified_from: Some("Alice+team@partner.test"),
        dmarc_pass_domain: Some("PARTNER.test"),
        dkim_pass_domain: Some("partner.TEST"),
        external_domain: Some("partner.test"),
    };
    const ORGANIZER: Organizer<'static> = Organizer {
        mailbox: "Alice+team@Partner.test",
        sent_by: None,
    };
    const UID: &str = "Team-会議@local.test";
    const INVITE: Invite<'static> = Invite {
        uids: &[UID],
        organizers: &[ORGANIZER],
    };
    const VACANT: UidSnapshot<'static> = UidSnapshot {
        scope: SCOPE,
        uid: UID,
        owner: UidOwner::Vacant,
    };
    const EXISTING: UidSnapshot<'static> = UidSnapshot {
        owner: UidOwner::External {
            organizer: "Alice+team@partner.test",
        },
        ..VACANT
    };

    #[test]
    fn exact_alignment_folds_dns_case_only_and_uid_suffix_grants_nothing() {
        assert_eq!(check_invite(DELIVERY, INVITE, VACANT), Ok(Decision::Create));
        assert_eq!(
            check_invite(DELIVERY, INVITE, EXISTING),
            Ok(Decision::Update)
        );
        for verified_from in [
            None,
            Some("alice+team@partner.test"),
            Some("Alice@partner.test"),
        ] {
            let delivery = Delivery {
                verified_from,
                ..DELIVERY
            };
            assert_eq!(
                check_invite(delivery, INVITE, VACANT),
                Err(GuardError::UnverifiedSender)
            );
        }
    }

    #[test]
    fn both_pass_domains_and_external_directory_result_must_align_exactly() {
        for domain in [
            None,
            Some(""),
            Some("test"),
            Some("mail.partner.test"),
            Some("otherpartner.test"),
            Some("partner.test.other"),
            Some("partner.test."),
            Some("partner.test\n"),
            Some("p\u{0430}rtner.test"),
        ] {
            for delivery in [
                Delivery {
                    dmarc_pass_domain: domain,
                    ..DELIVERY
                },
                Delivery {
                    dkim_pass_domain: domain,
                    ..DELIVERY
                },
                Delivery {
                    external_domain: domain,
                    ..DELIVERY
                },
            ] {
                for snapshot in [VACANT, EXISTING] {
                    assert_eq!(
                        check_invite(delivery, INVITE, snapshot),
                        Err(GuardError::DomainMismatch)
                    );
                }
            }
        }
    }

    #[test]
    fn no_external_sender_can_take_an_internal_or_unresolved_uid() {
        let internal = UidSnapshot {
            owner: UidOwner::Internal,
            ..VACANT
        };
        let unsigned = Delivery {
            verified_from: None,
            dmarc_pass_domain: None,
            dkim_pass_domain: None,
            ..DELIVERY
        };
        assert_eq!(
            check_invite(unsigned, INVITE, internal),
            Err(GuardError::UnverifiedSender)
        );
        assert_eq!(
            check_invite(DELIVERY, INVITE, internal),
            Err(GuardError::UidCollision)
        );
        let unknown = UidSnapshot {
            owner: UidOwner::Unknown,
            ..VACANT
        };
        assert_eq!(
            check_invite(DELIVERY, INVITE, unknown),
            Err(GuardError::UnknownOwner)
        );
    }

    #[test]
    fn even_a_verified_peer_cannot_replace_another_mailbox() {
        for organizer in [
            "Bob@partner.test",
            "alice+team@partner.test",
            "Alice+team@elsewhere.test",
            "",
        ] {
            let snapshot = UidSnapshot {
                owner: UidOwner::External { organizer },
                ..VACANT
            };
            assert_eq!(
                check_invite(DELIVERY, INVITE, snapshot),
                Err(GuardError::UidCollision)
            );
        }
    }

    #[test]
    fn lookup_must_match_tenant_calendar_and_opaque_uid_even_on_a_miss() {
        for snapshot in [VACANT, EXISTING] {
            for scope in [
                CalendarScope {
                    tenant_id: 4,
                    ..SCOPE
                },
                CalendarScope {
                    calendar_id: 8,
                    ..SCOPE
                },
            ] {
                assert_eq!(
                    check_invite(DELIVERY, INVITE, UidSnapshot { scope, ..snapshot }),
                    Err(GuardError::ScopeMismatch)
                );
            }
            for uid in ["team-会議@local.test", "other", "Team-会議@local.test "] {
                assert_eq!(
                    check_invite(DELIVERY, INVITE, UidSnapshot { uid, ..snapshot }),
                    Err(GuardError::ScopeMismatch)
                );
            }
        }
        for target in [
            CalendarScope {
                tenant_id: 0,
                ..SCOPE
            },
            CalendarScope {
                calendar_id: -1,
                ..SCOPE
            },
        ] {
            let delivery = Delivery { target, ..DELIVERY };
            let snapshot = UidSnapshot {
                scope: target,
                ..VACANT
            };
            assert_eq!(
                check_invite(delivery, INVITE, snapshot),
                Err(GuardError::ScopeMismatch)
            );
        }
    }

    #[test]
    fn reject_missing_or_repeated_properties_and_delegation() {
        let other = Organizer {
            mailbox: "Bob@partner.test",
            ..ORGANIZER
        };
        for organizers in [
            &[][..],
            &[ORGANIZER, ORGANIZER],
            &[ORGANIZER, other],
            &[other, ORGANIZER],
        ] {
            let invite = Invite {
                organizers,
                ..INVITE
            };
            assert_eq!(
                check_invite(DELIVERY, invite, VACANT),
                Err(GuardError::ExpectedOneOrganizer)
            );
        }
        for uids in [&[][..], &[UID, UID], &[UID, "other"]] {
            let invite = Invite { uids, ..INVITE };
            assert_eq!(
                check_invite(DELIVERY, invite, VACANT),
                Err(GuardError::InvalidUid)
            );
        }
        let proxy = Organizer {
            sent_by: Some(other.mailbox),
            ..ORGANIZER
        };
        let invite = Invite {
            organizers: &[proxy],
            ..INVITE
        };
        assert_eq!(
            check_invite(DELIVERY, invite, VACANT),
            Err(GuardError::DelegationUnsupported)
        );
    }

    #[test]
    fn smtp_path_limit_includes_both_brackets() {
        let label = "a".repeat(63);
        let domain = format!("{label}.{label}.{}", "b".repeat(62));
        for (size, expected) in [
            (254, Ok(Decision::Create)),
            (255, Err(GuardError::InvalidOrganizer)),
        ] {
            let mailbox = format!("{}@{domain}", "x".repeat(size - domain.len() - 1));
            let delivery = Delivery {
                target: SCOPE,
                verified_from: Some(&mailbox),
                dmarc_pass_domain: Some(&domain),
                dkim_pass_domain: Some(&domain),
                external_domain: Some(&domain),
            };
            let invite = Invite {
                organizers: &[Organizer {
                    mailbox: &mailbox,
                    sent_by: None,
                }],
                ..INVITE
            };
            assert_eq!(check_invite(delivery, invite, VACANT), expected);
        }
    }

    #[test]
    fn malformed_organizer_is_never_repaired() {
        let long_local = format!("{}@partner.test", "a".repeat(65));
        let long_label = format!("a@{}.test", "a".repeat(64));
        let oversized = "a".repeat(MAX_ORGANIZER_BYTES + 1);
        for mailbox in [
            "",
            "Alice",
            "Alice <Alice+team@partner.test>",
            "Alice+team@@partner.test",
            "a..b@partner.test",
            "a@partner..test",
            "a@-partner.test",
            "a@partner.test.",
            "a@partner.test\r\n",
            "a@partner.test?cc=x",
            "a@127.0.0.1",
            "a@part\u{202e}ner.test",
            &long_local,
            &long_label,
            &oversized,
        ] {
            let invite = Invite {
                organizers: &[Organizer {
                    mailbox,
                    ..ORGANIZER
                }],
                ..INVITE
            };
            assert_eq!(
                check_invite(DELIVERY, invite, VACANT),
                Err(GuardError::InvalidOrganizer)
            );
        }
    }

    fn check_uid(uid: &str) -> Result<Decision, GuardError> {
        let invite = Invite {
            uids: &[uid],
            ..INVITE
        };
        check_invite(DELIVERY, invite, UidSnapshot { uid, ..VACANT })
    }

    #[test]
    fn uid_limits_apply_to_decoded_utf8_bytes() {
        let limit = "é".repeat(MAX_UID_BYTES / 2);
        assert_eq!(check_uid(&limit), Ok(Decision::Create));
        for uid in ["", " ", " series", "series ", &format!("{limit}a")] {
            assert_eq!(check_uid(uid), Err(GuardError::InvalidUid));
        }
    }

    #[test]
    fn reject_controls_and_bidi_marks_anywhere_in_uid() {
        for ch in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain(['\u{061c}', '\u{feff}'])
            .chain('\u{200b}'..='\u{200f}')
            .chain('\u{2028}'..='\u{202e}')
            .chain('\u{2060}'..='\u{206f}')
        {
            for uid in [format!("{ch}id"), format!("i{ch}d"), format!("id{ch}")] {
                assert_eq!(check_uid(&uid), Err(GuardError::InvalidUid));
            }
        }
    }
}
