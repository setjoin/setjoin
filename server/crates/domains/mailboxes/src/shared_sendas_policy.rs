//! Exchange shared mailbox submission. Re-read the directory, effective grant
//! and Sent policy under the submission lock on every attempt. The reducer
//! owns final authorization and commits delivery, audit and copies together.
#![forbid(unsafe_code)]

use crate::delegate_send_policy::{
    resolve_effective_sender, DelegateSend, DelegateSendError, LiveDelegation,
};
use crate::delegation_drift_diff::{Grantee, Mailbox};
use crate::sent_copy_policy::{DelegatedSend, SentCopyError, SentCopyPlan, SentCopyPolicy};
use setjoin_contracts::ids::{ActorId, MailboxId};

/// Only explicit Exchange send rights can populate the resolver's send slots.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Right {
    SendAs,
    SendOnBehalfOf,
    FullAccess,
}

/// One effective right after resolving membership, inheritance and denies.
/// Each right has an independent grant instance and lifetime.
#[derive(Clone, Copy)]
pub struct LiveGrant<'a> {
    pub tenant_id: i64,
    pub actor_id: ActorId,
    pub mailbox_id: MailboxId,
    pub right: Right,
    pub instance: &'a str,
    pub revoked: bool,
    /// Exclusive Unix seconds. None means an explicitly non-expiring grant.
    pub expires_at: Option<i64>,
}

/// Trusted directory join. Resolve the personal mailbox from the authenticated
/// actor and the Sent policy from the represented mailbox, even for one copy.
#[derive(Clone, Copy)]
pub struct LiveState<'a> {
    pub actor: Grantee,
    pub guest: bool,
    pub personal: Mailbox,
    pub actor_address: &'a str,
    pub shared: Mailbox,
    pub shared_enabled: bool,
    pub shared_address: &'a str,
    pub sent_policy: SentCopyPolicy,
    pub grant: LiveGrant<'a>,
}

/// Pin the authenticated account, target and grant UUID at preparation.
/// The requested From is a bare address selector and conveys no authority.
#[derive(Clone, Copy)]
pub struct Submission<'a> {
    pub tenant_id: i64,
    pub personal_mailbox_id: MailboxId,
    pub send: DelegateSend<'a>,
    pub from: &'a str,
}

/// Replace all From and Sender fields with these values. A missing Sender
/// requires removing any supplied Sender. Use exactly the indicated Sent rows.
#[must_use]
pub struct SendPlan<'a> {
    pub from: String,
    pub sender: Option<String>,
    pub copies: SentCopyPlan<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    MissingSnapshot,
    InvalidScope,
    Guest,
    Revoked,
    Expired,
    Delegation(DelegateSendError),
    FromMismatch,
    Copies(SentCopyError),
}

/// Supply None for missing, incomplete or ambiguous evidence. When the actor
/// has multiple rights, supply the one for the requested mode. Never retry a
/// denial with another right or substitute a newly issued grant instance.
pub fn evaluate<'a>(
    submission: Submission<'_>,
    live: Option<&LiveState<'_>>,
    now: i64,
    content_sha256: &'a [u8; 32],
) -> Result<SendPlan<'a>, Denial> {
    use Denial::*;

    let live = live.ok_or(MissingSnapshot)?;
    let grant = live.grant;
    let send = submission.send;
    let tenant = submission.tenant_id;
    // Bind the grant before reporting any details about its state or instance.
    if now < 0
        || tenant <= 0
        || live.actor.tenant_id != tenant
        || live.personal.tenant_id != tenant
        || live.shared.tenant_id != tenant
        || grant.tenant_id != tenant
        || grant.actor_id != send.actor_id
        || grant.mailbox_id != send.mailbox_id
        || !live.actor.active
        || !live.shared_enabled
        || live.actor.actor_id != send.actor_id
        || live.personal.mailbox_id != submission.personal_mailbox_id
        || live.shared.mailbox_id != send.mailbox_id
        || live.personal.mailbox_id == live.shared.mailbox_id
    {
        return Err(InvalidScope);
    }
    if live.guest {
        return Err(Guest);
    }
    if grant.revoked {
        return Err(Revoked);
    }
    if grant.expires_at.is_some_and(|end| now >= end) {
        return Err(Expired);
    }
    // Bound both UUID spellings before parsing (including the UUID URN form).
    if send.grant_instance.len() > 45 || grant.instance.len() > 45 {
        return Err(Delegation(DelegateSendError::InvalidGrantInstance));
    }

    // FullAccess leaves both slots empty, even for an identical UUID.
    let delegation = LiveDelegation {
        actor_id: grant.actor_id,
        mailbox_id: grant.mailbox_id,
        actor_address: live.actor_address,
        mailbox_address: live.shared_address,
        send_as: (grant.right == Right::SendAs).then_some(grant.instance),
        send_on_behalf: (grant.right == Right::SendOnBehalfOf).then_some(grant.instance),
        full_access: grant.right == Right::FullAccess,
    };
    let effective = resolve_effective_sender(send, Some(delegation)).map_err(Delegation)?;
    if !valid_mailbox_address(effective.from()) {
        return Err(Delegation(DelegateSendError::InvalidMailboxAddress));
    }
    if !valid_mailbox_address(live.actor_address) {
        return Err(Delegation(DelegateSendError::InvalidActorAddress));
    }
    if effective.from().eq_ignore_ascii_case(live.actor_address) {
        return Err(InvalidScope);
    }
    if submission.from.len() > 254 || !effective.from().eq_ignore_ascii_case(submission.from) {
        return Err(FromMismatch);
    }

    let copies = live
        .sent_policy
        .evaluate(
            DelegatedSend {
                sender_mailbox_id: live.personal.mailbox_id.get(),
                shared_mailbox_id: live.shared.mailbox_id.get(),
                mode: send.mode,
                grant_active: true,
            },
            content_sha256,
        )
        .map_err(Copies)?;
    Ok(SendPlan {
        from: effective.from().to_ascii_lowercase(),
        sender: effective.sender().map(str::to_ascii_lowercase),
        copies,
    })
}

// The resolver already enforces a bare, printable ASCII address of at most
// 254 bytes. Exclude numeric final labels, including hexadecimal ones, since
// the URL parser can otherwise accept public IPv4 addresses as hosts.
// The authz URL parser applies the url crate's IDNA checks without DNS I/O.
fn valid_mailbox_address(address: &str) -> bool {
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    let Some((_, last)) = domain.rsplit_once('.') else {
        return false;
    };
    let hex = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"));
    local.len() <= 64
        && setjoin_http_wire::input::domain(domain).is_ok()
        && !last.bytes().all(|b| b.is_ascii_digit())
        && !hex.is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
        && setjoin_authz::ssrf::valid_url(&format!("https://{domain}"))
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::*;
    use crate::sent_copy_policy::SendMode::{self, SendAs, SendOnBehalf};
    use crate::sent_copy_policy::SentCopyLocation::{SenderOnly, SharedMailboxOnly};

    const INSTANCE: &str = "aaaaaaaa-1111-4222-8333-444444444444";
    const DIGEST: [u8; 32] = [42; 32];

    fn fixture(mode: SendMode) -> (Submission<'static>, LiveState<'static>) {
        let actor_id = ActorId::new(17).expect("actor");
        let personal = Mailbox {
            tenant_id: 1,
            mailbox_id: MailboxId::new(11).expect("personal"),
        };
        let shared = Mailbox {
            tenant_id: 1,
            mailbox_id: MailboxId::new(23).expect("shared"),
        };
        let submission = Submission {
            tenant_id: 1,
            personal_mailbox_id: personal.mailbox_id,
            send: DelegateSend {
                actor_id,
                mailbox_id: shared.mailbox_id,
                mode,
                grant_instance: INSTANCE,
            },
            from: "TEAM@example.Test",
        };
        let live = LiveState {
            actor: Grantee {
                tenant_id: 1,
                actor_id,
                active: true,
            },
            guest: false,
            personal,
            actor_address: "Delegate+Work@EXAMPLE.test",
            shared,
            shared_enabled: true,
            shared_address: "Team@Example.TEST",
            sent_policy: SentCopyPolicy::from_exchange_flags(true, true),
            grant: LiveGrant {
                tenant_id: 1,
                actor_id,
                mailbox_id: shared.mailbox_id,
                right: match mode {
                    SendAs => Right::SendAs,
                    SendOnBehalf => Right::SendOnBehalfOf,
                },
                instance: INSTANCE,
                revoked: false,
                expires_at: Some(100),
            },
        };
        (submission, live)
    }

    #[test]
    fn only_the_requested_send_right_can_produce_originators_and_copies() -> Result<(), Denial> {
        let digest = DIGEST;
        for mode in [SendAs, SendOnBehalf] {
            let (submission, mut live) = fixture(mode);
            for right in [Right::SendAs, Right::SendOnBehalfOf, Right::FullAccess] {
                live.grant.right = right;
                let result = evaluate(submission, Some(&live), 99, &digest);
                let expected_sender = match (mode, right) {
                    (SendAs, Right::SendAs) => None,
                    (SendOnBehalf, Right::SendOnBehalfOf) => Some("delegate+work@example.test"),
                    _ => {
                        assert_eq!(
                            result.err(),
                            Some(Delegation(DelegateSendError::MissingGrant))
                        );
                        continue;
                    }
                };
                let plan = result?;
                assert_eq!(plan.from, "team@example.test");
                assert_eq!(plan.sender.as_deref(), expected_sender);
                assert_eq!(plan.copies.mailbox_ids, [11, 23]);
                assert!(std::ptr::eq(plan.copies.content_sha256, &digest));
            }
        }
        Ok(())
    }

    #[test]
    fn only_the_shared_mailbox_policy_selects_sent_destinations() -> Result<(), Denial> {
        for mode in [SendAs, SendOnBehalf] {
            let (submission, mut live) = fixture(mode);
            for enabled in [true, false] {
                live.sent_policy = SentCopyPolicy::from_exchange_flags(enabled, !enabled);
                let plan = evaluate(submission, Some(&live), 0, &DIGEST)?;
                if enabled == (mode == SendAs) {
                    assert_eq!(plan.copies.mailbox_ids, [11, 23]);
                } else {
                    assert_eq!(plan.copies.mailbox_ids, [11]);
                }
            }
            live.sent_policy = SentCopyPolicy {
                send_as: SharedMailboxOnly,
                send_on_behalf: SenderOnly,
            };
            let plan = evaluate(submission, Some(&live), 0, &DIGEST)?;
            assert_eq!(
                plan.copies.mailbox_ids,
                [if mode == SendAs { 23 } else { 11 }]
            );
        }
        Ok(())
    }

    #[test]
    fn handoff_refuses_stale_guest_or_missing_authority() {
        for mode in [SendAs, SendOnBehalf] {
            let (submission, mut live) = fixture(mode);
            let check =
                |state: &LiveState<'_>, now| evaluate(submission, Some(state), now, &DIGEST).err();
            assert_eq!(
                evaluate(submission, None, 99, &DIGEST).err(),
                Some(MissingSnapshot)
            );
            assert_eq!(check(&live, -1), Some(InvalidScope));
            assert_eq!(check(&live, 99), None);
            assert_eq!(check(&live, 100), Some(Expired));
            assert_eq!(check(&live, i64::MAX), Some(Expired));
            live.grant.expires_at = None;
            assert_eq!(check(&live, i64::MAX), None);
            live.guest = true;
            assert_eq!(check(&live, 99), Some(Guest));
            live.guest = false;
            live.grant.revoked = true;
            assert_eq!(check(&live, 99), Some(Revoked));
            live.grant.revoked = false;
            live.grant.instance = "bbbbbbbb-1111-4222-8333-444444444444";
            assert_eq!(
                check(&live, 99),
                Some(Delegation(DelegateSendError::ReplacedGrant))
            );
            live.grant.instance = "00000000-0000-0000-0000-000000000000";
            assert_eq!(
                check(&live, 99),
                Some(Delegation(DelegateSendError::InvalidGrantInstance))
            );
        }
    }

    #[test]
    fn grant_scope_mismatch_hides_revocation_expiry_and_instance_length() {
        let oversized = "a".repeat(46);
        for mode in [SendAs, SendOnBehalf] {
            let (submission, live) = fixture(mode);
            let check =
                |state: &LiveState<'_>, now| evaluate(submission, Some(state), now, &DIGEST).err();
            let other_actor = ActorId::new(18).expect("other delegate");
            for (actor_id, mailbox_id) in [
                (other_actor, live.shared.mailbox_id),
                (live.actor.actor_id, live.personal.mailbox_id),
            ] {
                let mut bad = live;
                bad.grant.actor_id = actor_id;
                bad.grant.mailbox_id = mailbox_id;
                assert_eq!(check(&bad, 99), Some(InvalidScope));
                assert_eq!(check(&bad, 100), Some(InvalidScope));
                bad.grant.revoked = true;
                assert_eq!(check(&bad, 99), Some(InvalidScope));
                bad.grant.revoked = false;
                bad.grant.instance = &oversized;
                assert_eq!(check(&bad, 99), Some(InvalidScope));
            }
        }
    }

    #[test]
    fn binds_every_tenant_actor_and_mailbox_even_for_one_copy() {
        let (submission, mut live) = fixture(SendAs);
        live.sent_policy = SentCopyPolicy::from_exchange_flags(false, false);
        let changes: &[fn(&mut LiveState<'_>)] = &[
            |s| s.actor.tenant_id = 2,
            |s| s.personal.tenant_id = 2,
            |s| s.shared.tenant_id = 2,
            |s| s.grant.tenant_id = 2,
            |s| s.actor.active = false,
            |s| s.shared_enabled = false,
            |s| s.actor.actor_id = ActorId::new(18).expect("other actor"),
            |s| s.grant.actor_id = ActorId::new(18).expect("other delegate"),
            |s| s.grant.mailbox_id = s.personal.mailbox_id,
            |s| s.personal.mailbox_id = MailboxId::new(12).expect("other personal"),
            |s| s.shared.mailbox_id = MailboxId::new(24).expect("other shared"),
            |s| s.actor_address = "TEAM@example.test",
        ];
        for change in changes {
            let mut bad = live;
            change(&mut bad);
            assert!(evaluate(submission, Some(&bad), 99, &DIGEST).is_err());
        }
        live.personal = live.shared;
        let same = Submission {
            personal_mailbox_id: live.shared.mailbox_id,
            ..submission
        };
        assert_eq!(
            evaluate(same, Some(&live), 99, &DIGEST).err(),
            Some(InvalidScope)
        );
    }

    #[test]
    fn matching_invalid_tenants_and_oversized_identifiers_still_fail() {
        let (mut submission, mut live) = fixture(SendOnBehalf);
        let oversized = "a".repeat(46);
        live.grant.instance = &oversized;
        submission.send.grant_instance = &oversized;
        assert_eq!(
            evaluate(submission, Some(&live), 99, &DIGEST).err(),
            Some(Delegation(DelegateSendError::InvalidGrantInstance))
        );
        live.grant.instance = INSTANCE;
        submission.send.grant_instance = INSTANCE;
        for tenant in [0, -1] {
            submission.tenant_id = tenant;
            live.actor.tenant_id = tenant;
            live.personal.tenant_id = tenant;
            live.shared.tenant_id = tenant;
            live.grant.tenant_id = tenant;
            assert_eq!(
                evaluate(submission, Some(&live), 99, &DIGEST).err(),
                Some(InvalidScope)
            );
        }
    }

    #[test]
    fn accepts_a_valid_idna_label_and_a_full_length_local_part() -> Result<(), Denial> {
        let (mut submission, mut live) = fixture(SendOnBehalf);
        let address = format!("{}@XN--BCHER-KVA.test", "A".repeat(64));
        let selector = address.to_ascii_lowercase();
        live.shared_address = &address;
        submission.from = &selector;
        let plan = evaluate(submission, Some(&live), 99, &DIGEST)?;
        assert_eq!(plan.from, selector);
        Ok(())
    }

    #[test]
    fn rejects_spoofed_selectors_and_invalid_directory_addresses_in_either_role() {
        let (submission, live) = fixture(SendAs);
        for from in [
            "other@example.test",
            "team@example.test ",
            "team@example.test\r\nSender: x",
        ] {
            let spoof = Submission { from, ..submission };
            assert_eq!(
                evaluate(spoof, Some(&live), 99, &DIGEST).err(),
                Some(FromMismatch)
            );
        }
        let long_local = format!("{}@example.test", "a".repeat(65));
        for bad in [
            &long_local,
            "a..b@example.test",
            "a\tb@example.test",
            "a\u{200b}@example.test",
            "a@example.test\n",
            "a@bad_label.test",
            "a@xn--a.test",
            "a@0x08080808",
            "a@0x08.0X08.0x08.0x08",
            "a@8.8.8.8",
            "a@[::1]",
        ] {
            let actor = LiveState {
                actor_address: bad,
                ..live
            };
            let shared = LiveState {
                shared_address: bad,
                ..live
            };
            let request = Submission {
                from: bad,
                ..submission
            };
            assert_eq!(
                evaluate(submission, Some(&actor), 99, &DIGEST).err(),
                Some(Delegation(DelegateSendError::InvalidActorAddress))
            );
            assert_eq!(
                evaluate(request, Some(&shared), 99, &DIGEST).err(),
                Some(Delegation(DelegateSendError::InvalidMailboxAddress))
            );
        }
    }
}
