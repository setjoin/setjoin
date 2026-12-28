//! EX13-14 (#1562). Check one final mobile submission, including each retry.
//! Pin the server-resolved binding at preparation. Under the handoff lock,
//! refresh principals, device clearance, delegation and signing evidence.
//! Never populate authority from message fields. The reducer owns durable
//! revocation and handoff. This check neither signs nor submits a message.

use crate::dkim_key_length_floor_guard::Owner;
use setjoin_authz::principals::{
    DelegatePermission, MailboxAuthority, MailboxPrincipal, UserPrincipal,
};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum SendMode {
    SendAs,
    SendOnBehalf,
}

/// Pin the exact permission's grant UUID. Rotate it on replacement or regrant.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub company_id: i64,
    pub actor: ActorId,
    pub mailbox: MailboxId,
    pub generation: Generation,
    pub device_id: i64,
    pub enrollment_generation: u64,
    pub mode: SendMode,
    pub grant_instance: [u8; 16],
}

#[derive(Clone, Copy)]
pub enum Status {
    Revoked,
    /// Intersection of device and delegation validity in UTC Unix seconds.
    Active {
        valid_from: i64,
        expires_at: i64,
    },
}

/// Fresh directory join for the enabled shared mailbox and mobile delegate.
/// Supply None for disabled, wiped, ambiguous or unavailable records.
#[derive(Clone, Copy)]
pub struct LiveGrant<'a> {
    pub binding: Binding,
    pub status: Status,
    /// Selected shared address for Send As, primary address for Send on Behalf.
    pub shared_address: &'a str,
    pub delegate_primary: &'a str,
    /// Optional resolved alias on the delegate's enabled primary mailbox.
    pub delegate_alias: Option<&'a str>,
}

/// Current approved outbound signer for this message, never a client header.
/// Supply None if signing failed or the selector is no longer authorized.
#[derive(Clone, Copy)]
pub struct DkimSigner<'a> {
    pub tenant_id: i64,
    pub company_id: i64,
    pub domain: &'a str,
    pub selector: &'a str,
}

/// Preserve every parsed originator occurrence as a bare address. Reject
/// malformed or empty fields before calling. Use the final SMTP reverse path.
#[derive(Clone, Copy)]
pub struct Submission<'a> {
    pub from: &'a [&'a str],
    pub sender: &'a [&'a str],
    pub envelope_from: &'a str,
    pub signer: Option<DkimSigner<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Revoked,
    OutsideValidity,
    Originator,
    Envelope,
    Dkim,
}

impl Binding {
    /// Check only the exact message about to be handed off. Do not cache success.
    pub fn check(
        self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: Option<LiveGrant<'_>>,
        submission: Submission<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        if user.domain_id() != Some(self.tenant_id)
            || user.user() != self.actor
            || mailbox.actor() != self.actor
            || mailbox.mailbox() != self.mailbox
            || user.generation() != self.generation
            || mailbox.generation() != self.generation
            || user.is_guest()
            || user.impersonator().is_some()
            || mailbox.impersonator().is_some()
            || user.agent_grant_id().is_some()
            || mailbox.agent_grant_id().is_some()
        {
            return Err(Denial::Forbidden);
        }
        self.validate(mailbox.authority(), live, submission, now)
    }

    fn validate(
        self,
        authority: &MailboxAuthority,
        live: Option<LiveGrant<'_>>,
        submission: Submission<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let MailboxAuthority::Delegated(rights) = authority else {
            return Err(Denial::Forbidden);
        };
        let required = match self.mode {
            SendMode::SendAs => DelegatePermission::SendAs,
            SendMode::SendOnBehalf => DelegatePermission::SendOnBehalf,
        };
        let grant = live.ok_or(Denial::Forbidden)?;
        if !rights.contains(&required)
            || self.tenant_id <= 0
            || self.company_id <= 0
            || self.device_id <= 0
            || self.enrollment_generation == 0
            || self.generation == Generation(0)
            || self.grant_instance == [0; 16]
            || grant.binding != self
        {
            return Err(Denial::Forbidden);
        }
        let Status::Active {
            valid_from,
            expires_at,
        } = grant.status
        else {
            return Err(Denial::Revoked);
        };
        if valid_from < 0 || !(valid_from..expires_at).contains(&now) {
            return Err(Denial::OutsideValidity);
        }
        let signer = submission.signer.ok_or(Denial::Dkim)?;
        if signer.tenant_id != self.tenant_id || signer.company_id != self.company_id {
            return Err(Denial::Forbidden);
        }
        let domain = grant.check_originators(submission)?;
        if !signer.domain.eq_ignore_ascii_case(domain)
            || Owner::new(signer.domain, signer.selector).is_err()
        {
            return Err(Denial::Dkim);
        }
        Ok(())
    }
}

impl<'a> LiveGrant<'a> {
    fn check_originators(self, submission: Submission<'_>) -> Result<&'a str, Denial> {
        let shared = self.shared_address;
        let delegate = self.delegate_primary;
        let domain = address_domain(shared).ok_or(Denial::Originator)?;
        if address_domain(delegate).is_none()
            || shared.eq_ignore_ascii_case(delegate)
            || !matches!(submission.from, [from] if shared.eq_ignore_ascii_case(from))
        {
            return Err(Denial::Originator);
        }
        let envelope = submission.envelope_from;
        match self.binding.mode {
            SendMode::SendAs => {
                if !submission.sender.is_empty() {
                    return Err(Denial::Originator);
                }
                if !shared.eq_ignore_ascii_case(envelope) {
                    return Err(Denial::Envelope);
                }
            }
            SendMode::SendOnBehalf => {
                if !matches!(submission.sender, [sender] if delegate.eq_ignore_ascii_case(sender)) {
                    return Err(Denial::Originator);
                }
                let personal = delegate.eq_ignore_ascii_case(envelope)
                    || self
                        .delegate_alias
                        .is_some_and(|a| a.eq_ignore_ascii_case(envelope));
                if !personal
                    || shared.eq_ignore_ascii_case(envelope)
                    || !address_domain(envelope).is_some_and(|d| d.eq_ignore_ascii_case(domain))
                {
                    return Err(Denial::Envelope);
                }
            }
        }
        Ok(domain)
    }
}

// ASCII dot-atom only. No display names, address lists, literals or trimming.
fn address_domain(address: &str) -> Option<&str> {
    if address.len() > 254 {
        return None;
    }
    let (local, domain) = address.split_once('@')?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
    {
        return None;
    }
    setjoin_http_wire::input::domain(domain).ok()?;
    match url::Host::parse(domain).ok()? {
        url::Host::Domain(host) if host.eq_ignore_ascii_case(domain) => Some(domain),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::SendMode::*;
    use super::*;

    const SHARED: &str = "team@example.test";
    const DELEGATE: &str = "alex@example.test";
    const ALIAS: &str = "alex+work@example.test";
    const SIGNER: DkimSigner<'static> = DkimSigner {
        tenant_id: 1,
        company_id: 2,
        domain: "EXAMPLE.test",
        selector: "mobile-1",
    };

    fn rights(permissions: &[DelegatePermission]) -> MailboxAuthority {
        MailboxAuthority::Delegated(permissions.iter().copied().collect())
    }

    #[derive(Clone, Copy)]
    struct Attempt<'a> {
        pin: Binding,
        grant: LiveGrant<'a>,
        mail: Submission<'a>,
    }

    fn attempt<'a>(mode: SendMode) -> Attempt<'a> {
        let pin = Binding {
            tenant_id: 1,
            company_id: 2,
            actor: ActorId::new(3).unwrap(),
            mailbox: MailboxId::new(4).unwrap(),
            generation: Generation(5),
            device_id: 6,
            enrollment_generation: 7,
            mode,
            grant_instance: [8; 16],
        };
        let grant = LiveGrant {
            binding: pin,
            status: Status::Active {
                valid_from: 10,
                expires_at: 20,
            },
            shared_address: SHARED,
            delegate_primary: DELEGATE,
            delegate_alias: Some(ALIAS),
        };
        let mail = Submission {
            from: &["Team@Example.Test"],
            sender: if mode == SendAs { &[] } else { &[DELEGATE] },
            envelope_from: if mode == SendAs { SHARED } else { DELEGATE },
            signer: Some(SIGNER),
        };
        Attempt { pin, grant, mail }
    }

    impl Attempt<'_> {
        fn check(self) -> Result<(), Denial> {
            let both = rights(&[DelegatePermission::SendAs, DelegatePermission::SendOnBehalf]);
            self.pin.validate(&both, Some(self.grant), self.mail, 10)
        }
    }

    #[test]
    fn only_the_selected_delegated_right_allows_each_mode() {
        use DelegatePermission as Right;
        for (mode, required, other) in [
            (SendAs, Right::SendAs, Right::SendOnBehalf),
            (SendOnBehalf, Right::SendOnBehalf, Right::SendAs),
        ] {
            let a = attempt(mode);
            let check = |auth| a.pin.validate(&auth, Some(a.grant), a.mail, 10);
            assert_eq!(check(rights(&[required])), Ok(()));
            assert_eq!(a.check(), Ok(()));
            for auth in [
                MailboxAuthority::Owner,
                rights(&[]),
                rights(&[Right::Read, Right::FullAccess]),
                rights(&[other]),
            ] {
                assert_eq!(check(auth), Err(Forbidden));
            }
        }
    }

    #[test]
    fn missing_revoked_and_reissued_grants_stop_retries() {
        for mode in [SendAs, SendOnBehalf] {
            let mut a = attempt(mode);
            assert_eq!(a.check(), Ok(()));
            let both = rights(&[DelegatePermission::SendAs, DelegatePermission::SendOnBehalf]);
            assert_eq!(a.pin.validate(&both, None, a.mail, 10), Err(Forbidden));
            let active = a.grant.status;
            a.grant.status = Status::Revoked;
            assert_eq!(a.check(), Err(Revoked));
            a.grant.binding.grant_instance = [9; 16];
            assert_eq!(a.check(), Err(Forbidden));
            a.grant.status = active;
            assert_eq!(a.check(), Err(Forbidden));
        }
    }

    #[test]
    fn mismatched_bindings_are_indistinguishable() {
        let mut a = attempt(SendAs);
        let b = a.pin;
        for foreign in [
            Binding { tenant_id: 9, ..b },
            Binding { company_id: 9, ..b },
            Binding {
                actor: ActorId::new(9).unwrap(),
                ..b
            },
            Binding {
                mailbox: MailboxId::new(9).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(9),
                ..b
            },
            Binding { device_id: 9, ..b },
            Binding {
                enrollment_generation: 9,
                ..b
            },
            Binding {
                mode: SendOnBehalf,
                ..b
            },
        ] {
            a.grant.binding = foreign;
            assert_eq!(a.check(), Err(Forbidden));
        }
    }

    #[test]
    fn matching_invalid_bindings_still_fail() {
        let mut a = attempt(SendAs);
        let b = a.pin;
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding {
                company_id: -1,
                ..b
            },
            Binding { device_id: 0, ..b },
            Binding {
                enrollment_generation: 0,
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                grant_instance: [0; 16],
                ..b
            },
        ] {
            a.pin = invalid;
            a.grant.binding = invalid;
            assert_eq!(a.check(), Err(Forbidden));
        }
    }

    #[test]
    fn grant_window_includes_start_and_excludes_expiry() {
        let mut a = attempt(SendAs);
        let auth = rights(&[DelegatePermission::SendAs]);
        for now in [i64::MIN, 9, 20, i64::MAX] {
            assert_eq!(
                a.pin.validate(&auth, Some(a.grant), a.mail, now),
                Err(OutsideValidity)
            );
        }
        for now in [10, 19] {
            assert_eq!(a.pin.validate(&auth, Some(a.grant), a.mail, now), Ok(()));
        }
        for (valid_from, expires_at) in [(-1, 20), (10, 10), (20, 10)] {
            a.grant.status = Status::Active {
                valid_from,
                expires_at,
            };
            assert_eq!(a.check(), Err(OutsideValidity));
        }
    }

    #[test]
    fn exact_originators_are_required_even_with_both_rights() {
        for mode in [SendAs, SendOnBehalf] {
            let mut a = attempt(mode);
            for from in [
                &[][..],
                &[SHARED, SHARED],
                &[DELEGATE],
                &["other@example.test"],
            ] {
                a.mail.from = from;
                assert_eq!(a.check(), Err(Originator));
            }
            a.mail.from = &[SHARED];
            for sender in [&[SHARED][..], &[DELEGATE, DELEGATE], &[ALIAS]] {
                a.mail.sender = sender;
                assert_eq!(a.check(), Err(Originator));
            }
            a.mail.sender = if mode == SendAs { &[DELEGATE] } else { &[] };
            assert_eq!(a.check(), Err(Originator));
        }
    }

    #[test]
    fn envelope_requires_the_selected_address_and_exact_domain() {
        let mut send_as = attempt(SendAs);
        let mut behalf = attempt(SendOnBehalf);
        for wrong in ["", "<>", "other@example.test", "team@sub.example.test"] {
            send_as.mail.envelope_from = wrong;
            behalf.mail.envelope_from = wrong;
            assert_eq!(send_as.check(), Err(Envelope));
            assert_eq!(behalf.check(), Err(Envelope));
        }
        send_as.mail.envelope_from = DELEGATE;
        assert_eq!(send_as.check(), Err(Envelope));
        behalf.mail.envelope_from = SHARED;
        behalf.grant.delegate_alias = Some(SHARED);
        assert_eq!(behalf.check(), Err(Envelope));
        behalf.mail.envelope_from = ALIAS;
        behalf.grant.delegate_alias = None;
        assert_eq!(behalf.check(), Err(Envelope));
        behalf.grant.delegate_alias = Some(ALIAS);
        assert_eq!(behalf.check(), Ok(()));
        for address in [
            "alex@sub.example.test",
            "alex@else.test",
            "bad..alias@example.test",
        ] {
            behalf.mail.envelope_from = address;
            behalf.grant.delegate_alias = Some(address);
            assert_eq!(behalf.check(), Err(Envelope));
        }
    }

    #[test]
    fn signing_requires_current_scoped_evidence_and_exact_from_domain() {
        let mut a = attempt(SendAs);
        a.mail.signer = None;
        assert_eq!(a.check(), Err(Dkim));
        for signer in [
            DkimSigner {
                tenant_id: 3,
                ..SIGNER
            },
            DkimSigner {
                company_id: 3,
                ..SIGNER
            },
        ] {
            a.mail.signer = Some(signer);
            assert_eq!(a.check(), Err(Forbidden));
        }
        for domain in [
            "",
            "example.test.",
            "sub.example.test",
            "example.test.other",
            "else.test",
        ] {
            a.mail.signer = Some(DkimSigner { domain, ..SIGNER });
            assert_eq!(a.check(), Err(Dkim));
        }
        for selector in ["", "-bad", "bad..label", "a\r\nb"] {
            a.mail.signer = Some(DkimSigner { selector, ..SIGNER });
            assert_eq!(a.check(), Err(Dkim));
        }
    }

    #[test]
    fn matching_malformed_directory_and_wire_addresses_do_not_authorize() {
        for address in [
            "",
            DELEGATE,
            "team",
            "team@@example.test",
            "team@localhost",
            "team@example..test",
            "team@-example.test",
            "team@example.test.",
            ".team@example.test",
            "team..x@example.test",
            "team.@example.test",
            "team@example.test ",
            "<team@example.test>",
            "tëam@example.test",
            "team@example.test\r\nBcc:x@example.test",
            "team@example.test,x@example.test",
        ] {
            let from = [address];
            let mut a = attempt(SendAs);
            a.grant.shared_address = address;
            a.mail.from = &from;
            a.mail.envelope_from = address;
            assert_eq!(a.check(), Err(Originator));
        }
        assert!(address_domain(&format!("{}@example.test", "a".repeat(64))).is_some());
        assert!(address_domain(&format!("{}@example.test", "a".repeat(65))).is_none());
    }
}
