//! Exchange delegate originators for one submission. The caller supplies the
//! authenticated actor and live directory data under the submission lock.
//! Resolve again at handoff, including retries and scheduled sends. The reducer
//! owns the final authorization, audit write and delivery in one transaction.
#![forbid(unsafe_code)]

pub use crate::sent_copy_policy::SendMode;
use setjoin_contracts::ids::{parse_nonzero_uuid, ActorId, MailboxId};

/// Pin the selected permission's grant instance when preparing the send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DelegateSend<'a> {
    pub actor_id: ActorId,
    pub mailbox_id: MailboxId,
    pub mode: SendMode,
    pub grant_instance: &'a str,
}

/// Current grants for one enabled actor and mailbox. Each send permission
/// carries its own grant UUID. Absence includes revocation. Supply bare ASCII
/// addresses from the directory and never infer either UUID from FullAccess.
#[derive(Clone, Copy)]
pub struct LiveDelegation<'a> {
    pub actor_id: ActorId,
    pub mailbox_id: MailboxId,
    pub actor_address: &'a str,
    pub mailbox_address: &'a str,
    pub send_as: Option<&'a str>,
    pub send_on_behalf: Option<&'a str>,
    pub full_access: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelegateSendError {
    ScopeMismatch,
    MissingGrant,
    InvalidGrantInstance,
    ReplacedGrant,
    InvalidMailboxAddress,
    InvalidActorAddress,
}

/// Only validated directory addresses can reach the header renderer.
pub struct EffectiveSender<'a> {
    from: &'a str,
    sender: Option<&'a str>,
    audit: String,
}

impl<'a> EffectiveSender<'a> {
    pub fn from(&self) -> &'a str {
        self.from
    }

    pub fn sender(&self) -> Option<&'a str> {
        self.sender
    }

    /// Replace all existing From and Sender fields with these RFC 5322 lines.
    /// The wire encoder supplies the line endings.
    pub fn headers(&self) -> impl Iterator<Item = String> + '_ {
        std::iter::once(format!("From: <{}>", self.from))
            .chain(self.sender.map(|address| format!("Sender: <{address}>")))
    }

    /// Stable attribution without addresses or message content.
    pub fn audit_descriptor(&self) -> &str {
        &self.audit
    }
}

/// Require the exact requested mode even when the actor holds both rights.
/// A missing live row, removed permission or reissued grant denies the send.
pub fn resolve_effective_sender<'a>(
    send: DelegateSend<'_>,
    live: Option<LiveDelegation<'a>>,
) -> Result<EffectiveSender<'a>, DelegateSendError> {
    use DelegateSendError::*;

    let live = live.ok_or(MissingGrant)?;
    if live.actor_id != send.actor_id || live.mailbox_id != send.mailbox_id {
        return Err(ScopeMismatch);
    }
    // FullAccess only controls mailbox access. It cannot satisfy either mode.
    let (grant, mode, sender) = match send.mode {
        SendMode::SendAs => (live.send_as, "send_as", None),
        SendMode::SendOnBehalf => (
            live.send_on_behalf,
            "send_on_behalf",
            Some(live.actor_address),
        ),
    };
    let current = parse_nonzero_uuid(grant.ok_or(MissingGrant)?).ok_or(InvalidGrantInstance)?;
    let expected = parse_nonzero_uuid(send.grant_instance).ok_or(InvalidGrantInstance)?;
    if current != expected {
        return Err(ReplacedGrant);
    }
    if !bare_address(live.mailbox_address) {
        return Err(InvalidMailboxAddress);
    }
    if !bare_address(live.actor_address) {
        return Err(InvalidActorAddress);
    }
    Ok(EffectiveSender {
        from: live.mailbox_address,
        sender,
        audit: format!(
            "actor_id={} mailbox_id={} mode={mode} grant_instance={current}",
            send.actor_id.get(),
            send.mailbox_id.get(),
        ),
    })
}

// Bound the SMTP path before parsing. Requiring a byte-for-byte round trip
// excludes display names, comments, groups and parser-normalized whitespace.
fn bare_address(address: &str) -> bool {
    address.len() <= 254
        && address.bytes().all(|byte| byte.is_ascii_graphic())
        && setjoin_mime::parse_address(address.as_bytes())
            .is_ok_and(|parsed| parsed.name.is_empty() && parsed.address == address.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::DelegateSendError::*;
    use super::SendMode::{SendAs, SendOnBehalf};
    use super::*;

    const AS_ID: &str = "aaaaaaaa-1111-4222-8333-444444444444";
    const BEHALF_ID: &str = "bbbbbbbb-1111-4222-8333-444444444444";

    fn fixture(mode: SendMode) -> (DelegateSend<'static>, LiveDelegation<'static>) {
        let actor_id = ActorId::new(17).expect("positive actor ID");
        let mailbox_id = MailboxId::new(23).expect("positive mailbox ID");
        let send = DelegateSend {
            actor_id,
            mailbox_id,
            mode,
            grant_instance: match mode {
                SendAs => AS_ID,
                SendOnBehalf => BEHALF_ID,
            },
        };
        let live = LiveDelegation {
            actor_id,
            mailbox_id,
            actor_address: "delegate+work@example.test",
            mailbox_address: "team@example.test",
            send_as: Some(AS_ID),
            send_on_behalf: Some(BEHALF_ID),
            full_access: false,
        };
        (send, live)
    }

    #[test]
    fn both_grants_preserve_requested_originators() -> Result<(), DelegateSendError> {
        for mode in [SendAs, SendOnBehalf] {
            let (send, live) = fixture(mode);
            let effective = resolve_effective_sender(send, Some(live))?;
            assert_eq!(effective.from(), live.mailbox_address);
            let lines: Vec<_> = effective.headers().collect();
            assert!(lines.iter().all(|line| !line.contains(char::is_control)));
            match mode {
                SendAs => {
                    assert_eq!(effective.sender(), None);
                    assert_eq!(lines, ["From: <team@example.test>"]);
                }
                SendOnBehalf => {
                    assert_eq!(effective.sender(), Some(live.actor_address));
                    assert_eq!(
                        lines,
                        [
                            "From: <team@example.test>",
                            "Sender: <delegate+work@example.test>"
                        ]
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn only_the_explicit_matching_right_authorizes_send() {
        for mode in [SendAs, SendOnBehalf] {
            let (send, mut live) = fixture(mode);
            for full_access in [false, true] {
                live.full_access = full_access;
                for send_as in [None, Some(AS_ID)] {
                    live.send_as = send_as;
                    for behalf in [None, Some(BEHALF_ID)] {
                        live.send_on_behalf = behalf;
                        let allowed = match mode {
                            SendAs => send_as.is_some(),
                            SendOnBehalf => behalf.is_some(),
                        };
                        assert_eq!(
                            resolve_effective_sender(send, Some(live)).err(),
                            (!allowed).then_some(MissingGrant)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn handoff_rechecks_revocation_and_replacement() {
        for mode in [SendAs, SendOnBehalf] {
            let (send, mut live) = fixture(mode);
            live.full_access = true;
            assert!(resolve_effective_sender(send, Some(live)).is_ok());
            assert_eq!(
                resolve_effective_sender(send, None).err(),
                Some(MissingGrant)
            );
            for (grant, error) in [
                (None, MissingGrant),
                (Some("cccccccc-1111-4222-8333-444444444444"), ReplacedGrant),
            ] {
                match mode {
                    SendAs => live.send_as = grant,
                    SendOnBehalf => live.send_on_behalf = grant,
                }
                assert_eq!(
                    resolve_effective_sender(send, Some(live)).err(),
                    Some(error)
                );
            }
        }
    }

    #[test]
    fn grant_is_bound_to_actor_mailbox_and_instance() {
        let (send, live) = fixture(SendAs);
        let mut other = live;
        other.actor_id = ActorId::new(18).expect("positive actor ID");
        assert_eq!(
            resolve_effective_sender(send, Some(other)).err(),
            Some(ScopeMismatch)
        );
        other = live;
        other.mailbox_id = MailboxId::new(24).expect("positive mailbox ID");
        assert_eq!(
            resolve_effective_sender(send, Some(other)).err(),
            Some(ScopeMismatch)
        );
        for invalid in ["", "unknown", "00000000-0000-0000-0000-000000000000"] {
            let bad_send = DelegateSend {
                grant_instance: invalid,
                ..send
            };
            let bad_live = LiveDelegation {
                send_as: Some(invalid),
                ..live
            };
            assert_eq!(
                resolve_effective_sender(bad_send, Some(live)).err(),
                Some(InvalidGrantInstance)
            );
            assert_eq!(
                resolve_effective_sender(send, Some(bad_live)).err(),
                Some(InvalidGrantInstance)
            );
        }
    }

    #[test]
    fn audit_is_canonical_and_excludes_addresses() -> Result<(), DelegateSendError> {
        for (mode, name, grant) in [
            (SendAs, "send_as", AS_ID),
            (SendOnBehalf, "send_on_behalf", BEHALF_ID),
        ] {
            let (send, mut live) = fixture(mode);
            let expected = format!("actor_id=17 mailbox_id=23 mode={name} grant_instance={grant}");
            let first = resolve_effective_sender(send, Some(live))?;
            assert_eq!(first.audit_descriptor(), expected);
            live.actor_address = "new@example.test";
            live.mailbox_address = "renamed@example.test";
            let uppercase = grant.to_ascii_uppercase();
            let retry = DelegateSend {
                grant_instance: &uppercase,
                ..send
            };
            assert_eq!(
                resolve_effective_sender(retry, Some(live))?.audit_descriptor(),
                expected
            );
        }
        Ok(())
    }

    #[test]
    fn bounds_the_address_before_rendering() {
        let label = "a".repeat(63);
        let domain = format!("{label}.{label}.{label}.{}", "b".repeat(60));
        let address = format!("x@{domain}");
        assert_eq!(address.len(), 254);
        assert!(bare_address(&address));
        assert!(!bare_address(&format!("x{address}")));
    }

    #[test]
    fn rejects_injection_and_non_bare_addresses_in_either_identity() {
        let (send, live) = fixture(SendOnBehalf);
        for bad in [
            "",
            "no-domain",
            "a..b@example.test",
            "x@example.test\r\nBcc: other@example.test",
            "a\rb@example.test",
            "a\nb@example.test",
            "a\tb@example.test",
            "a\0b@example.test",
            "a\x7fb@example.test",
            "a\u{85}b@example.test",
            "a\u{2028}b@example.test",
            "a@example.test,b@example.test",
            "Name <a@example.test>",
            "a@example.test(comment)",
            "group:a@example.test;",
            " a@example.test",
            "a@example.test ",
        ] {
            let mailbox = LiveDelegation {
                mailbox_address: bad,
                ..live
            };
            let actor = LiveDelegation {
                actor_address: bad,
                ..live
            };
            assert_eq!(
                resolve_effective_sender(send, Some(mailbox)).err(),
                Some(InvalidMailboxAddress)
            );
            assert_eq!(
                resolve_effective_sender(send, Some(actor)).err(),
                Some(InvalidActorAddress)
            );
        }
    }
}
