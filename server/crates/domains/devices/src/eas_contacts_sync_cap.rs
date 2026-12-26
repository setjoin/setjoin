//! Admission for one authorized ActiveSync contacts collection. Serialize
//! with the device's shared key issuer and refresh device evidence and tenant
//! policy on every attempt. The caller owns provisioning, bounded vCard
//! decoding, the encoded WBXML budget and durable storage. Restore terminal
//! events before serving requests and commit the cursor with the sync result.
#![forbid(unsafe_code)]

pub use crate::eas_folder_sync_cap::Device;
use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_http_wire::eas_sync::{RemoteWipe, SyncKey, MAX_WINDOW_SIZE};

pub const MAX_CONTACTS: usize = MAX_WINDOW_SIZE as usize;
pub const MAX_EMAILS_PER_CONTACT: usize = 3;
pub const MAX_PHONES_PER_CONTACT: usize = 16;
pub const MAX_PHOTO_BYTES_PER_CONTACT: usize = 1024 * 1024;
pub const MAX_PHOTO_BYTES_PER_BATCH: usize = 8 * 1024 * 1024;
const MAX_NAME_BYTES: usize = 512;
const MAX_EMAIL_BYTES: usize = 254;
const MAX_PHONE_BYTES: usize = 64;

/// Inclusive batch ceilings. Contact, email and phone limits must be
/// positive. Count every occurrence before any deduplication. A zero photo
/// budget permits only contacts without a picture.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_contacts: usize,
    pub max_emails: usize,
    pub max_phones: usize,
    pub max_photo_bytes: usize,
}

/// Decoded single-line fields and the actual vCard PHOTO payload, empty
/// when absent. Names, organization and title allow 512 UTF-8 bytes each,
/// bare ASCII mailboxes 254 bytes and phone numbers 64 bytes.
#[derive(Clone, Copy)]
pub struct Contact<'a> {
    pub display_name: &'a str,
    pub org: Option<&'a str>,
    pub title: Option<&'a str>,
    pub emails: &'a [&'a str],
    pub phones: &'a [&'a str],
    pub photo: &'a [u8],
}

/// Fixed denial codes contain no contact data, identifiers or keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipeFenced,
    Revoked,
    DeviceNotAllowed,
    InvalidPolicy,
    InvalidSyncKey,
    KeyExhausted,
    TooManyContacts,
    TooManyEmails,
    TooManyPhones,
    PhotoTooLarge,
    InvalidDisplayField,
    InvalidEmail,
    InvalidPhone,
}

pub struct Guard {
    binding: Binding,
    current: SyncKey,
    closed: Option<Denial>,
}

impl Guard {
    /// Restore the last committed collection key. Zero initializes a new collection.
    pub fn new(binding: Binding, current: SyncKey) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            current,
            closed: None,
        })
    }

    fn authorize(&mut self, device: Device) -> Result<(), Denial> {
        // Only evidence for this exact tenant, owner, device and enrollment
        // generation may disclose or permanently close the cursor.
        if device.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if device.remote_wipe != RemoteWipe::None
            || matches!(
                device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            )
        {
            self.closed = Some(Denial::WipeFenced);
        } else if device.state == Some(State::Revoked) && self.closed.is_none() {
            self.closed = Some(Denial::Revoked);
        }
        if let Some(reason) = self.closed {
            return Err(reason);
        }
        if device.state != Some(State::Allowed) {
            return Err(Denial::DeviceNotAllowed);
        }
        Ok(())
    }

    /// Only the presented key comes from the client. Other collections can
    /// advance the trusted issuer beyond this collection's expected key.
    /// A denial preserves the key, including when it latches a terminal fence.
    pub fn admit(
        &mut self,
        device: Device,
        policy: Policy,
        presented: SyncKey,
        last_issued: SyncKey,
        contacts: &[Contact<'_>],
    ) -> Result<SyncKey, Denial> {
        self.authorize(device)?;
        policy.validate(self.binding.tenant_id)?;
        if presented != self.current || last_issued.0 < self.current.0 {
            return Err(Denial::InvalidSyncKey);
        }
        let next = SyncKey(last_issued.0.checked_add(1).ok_or(Denial::KeyExhausted)?);
        policy.check_batch(contacts)?;
        self.current = next;
        Ok(next)
    }
}

impl Policy {
    fn validate(self, tenant_id: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant_id {
            return Err(Denial::BindingMismatch);
        }
        if !(1..=MAX_CONTACTS).contains(&self.max_contacts)
            || !(1..=MAX_CONTACTS * MAX_EMAILS_PER_CONTACT).contains(&self.max_emails)
            || !(1..=MAX_CONTACTS * MAX_PHONES_PER_CONTACT).contains(&self.max_phones)
            || self.max_photo_bytes > MAX_PHOTO_BYTES_PER_BATCH
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn check_batch(self, contacts: &[Contact<'_>]) -> Result<(), Denial> {
        if contacts.len() > self.max_contacts {
            return Err(Denial::TooManyContacts);
        }
        let mut emails = self.max_emails;
        let mut phones = self.max_phones;
        let mut photos = self.max_photo_bytes;
        for contact in contacts {
            // Bound nested slices before walking any of their values.
            if contact.emails.len() > MAX_EMAILS_PER_CONTACT {
                return Err(Denial::TooManyEmails);
            }
            if contact.phones.len() > MAX_PHONES_PER_CONTACT {
                return Err(Denial::TooManyPhones);
            }
            if contact.photo.len() > MAX_PHOTO_BYTES_PER_CONTACT {
                return Err(Denial::PhotoTooLarge);
            }
            emails = emails
                .checked_sub(contact.emails.len())
                .ok_or(Denial::TooManyEmails)?;
            phones = phones
                .checked_sub(contact.phones.len())
                .ok_or(Denial::TooManyPhones)?;
            photos = photos
                .checked_sub(contact.photo.len())
                .ok_or(Denial::PhotoTooLarge)?;
            contact.validate()?;
        }
        Ok(())
    }
}

impl Contact<'_> {
    fn validate(&self) -> Result<(), Denial> {
        for field in [Some(self.display_name), self.org, self.title]
            .into_iter()
            .flatten()
        {
            if !single_line(field, MAX_NAME_BYTES) {
                return Err(Denial::InvalidDisplayField);
            }
        }
        if self.emails.iter().any(|email| !valid_email(email)) {
            return Err(Denial::InvalidEmail);
        }
        for phone in self.phones {
            if !single_line(phone, MAX_PHONE_BYTES) || !phone.bytes().any(|b| b.is_ascii_digit()) {
                return Err(Denial::InvalidPhone);
            }
        }
        Ok(())
    }
}

fn single_line(value: &str, limit: usize) -> bool {
    value.len() <= limit
        && !value.trim().is_empty()
        && !value.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
                        | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
                        | '\u{e0000}'..='\u{e007f}'
                )
        })
}

// Bare ASCII dot-atom mailbox. DNS labels exclude whitespace and controls.
fn valid_email(value: &str) -> bool {
    if value.len() > MAX_EMAIL_BYTES {
        return false;
    }
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        || setjoin_http_wire::input::domain(domain).is_err()
    {
        return false;
    }
    // Require an alphabetic or IDNA suffix, excluding even hex IPv4 forms.
    // Use the shared URL parser for A-labels so invalid punycode fails closed.
    let is_alabel = |label: &str| {
        label
            .get(..4)
            .is_some_and(|s| s.eq_ignore_ascii_case("xn--"))
    };
    domain
        .rsplit('.')
        .next()
        .is_some_and(|suffix| suffix.bytes().all(|b| b.is_ascii_alphabetic()) || is_alabel(suffix))
        && (!domain.split('.').any(is_alabel)
            || setjoin_authz::ssrf::valid_url(&format!("https://{domain}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use setjoin_contracts::ids::ActorId;

    const ZERO: SyncKey = SyncKey(0);
    const LAST: SyncKey = SyncKey(u64::MAX);
    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_contacts: 2,
        max_emails: 2,
        max_phones: 2,
        max_photo_bytes: 4,
    };
    const CARD: Contact<'static> = Contact {
        display_name: "林",
        org: Some("Example"),
        title: None,
        emails: &["One@example.test"],
        phones: &["+1 (555) 0100"],
        photo: &[0, 1],
    };

    fn binding(tenant_id: i64, owner: i64, device: i64, generation: u64) -> Binding {
        Binding {
            tenant_id,
            enrollment: Enrollment::new(ActorId::new(owner).unwrap(), device, generation).unwrap(),
        }
    }

    fn fixture(current: SyncKey) -> (Guard, Device) {
        let live = Device {
            binding: binding(1, 2, 3, 4),
            state: Some(State::Allowed),
            remote_wipe: RemoteWipe::None,
        };
        (Guard::new(live.binding, current).unwrap(), live)
    }

    #[test]
    fn terminal_evidence_preempts_bad_policy_key_and_data_and_stays_latched() {
        use Denial::{Revoked, WipeFenced};
        use RemoteWipe::{Acked, Pending, Wiped};
        let clear = RemoteWipe::None;
        for (state, remote_wipe, reason) in [
            (Some(State::Revoked), clear, Revoked),
            (Some(State::WipeRequested(None)), clear, WipeFenced),
            (
                Some(State::WipeAcknowledged(WipeLevel::Account)),
                clear,
                WipeFenced,
            ),
            (
                Some(State::WipeExecuted(WipeLevel::Device)),
                clear,
                WipeFenced,
            ),
            (Some(State::Revoked), Pending, WipeFenced),
            (None, Acked, WipeFenced),
            (Some(State::Allowed), Wiped, WipeFenced),
        ] {
            let (mut guard, live) = fixture(ZERO);
            let stop = Device {
                state,
                remote_wipe,
                ..live
            };
            let bad = Policy {
                max_contacts: 0,
                ..POLICY
            };
            assert_eq!(guard.admit(stop, bad, LAST, LAST, &[CARD; 3]), Err(reason));
            assert_eq!(guard.admit(live, POLICY, ZERO, ZERO, &[]), Err(reason));
            let wipe = Device {
                remote_wipe: Pending,
                ..live
            };
            assert_eq!(guard.admit(wipe, POLICY, ZERO, ZERO, &[]), Err(WipeFenced));
            assert_eq!(guard.current, ZERO);
        }
    }

    #[test]
    fn foreign_evidence_cannot_close_or_advance_this_collection() {
        let (mut guard, live) = fixture(ZERO);
        for id in [-1, 0] {
            assert!(matches!(
                Guard::new(binding(id, 2, 3, 4), ZERO),
                Err(Denial::BindingMismatch)
            ));
        }
        for binding in [
            binding(2, 2, 3, 4),
            binding(1, 1, 3, 4),
            binding(1, 2, 1, 4),
            binding(1, 2, 3, 5),
        ] {
            for remote_wipe in [RemoteWipe::None, RemoteWipe::Pending] {
                let other = Device {
                    binding,
                    remote_wipe,
                    ..live
                };
                assert_eq!(
                    guard.admit(other, POLICY, ZERO, ZERO, &[]),
                    Err(Denial::BindingMismatch)
                );
            }
        }
        let foreign = Policy {
            tenant_id: 2,
            ..POLICY
        };
        assert_eq!(
            guard.admit(live, foreign, ZERO, ZERO, &[]),
            Err(Denial::BindingMismatch)
        );
        assert_eq!(
            guard.admit(live, POLICY, ZERO, ZERO, &[CARD]),
            Ok(SyncKey(1))
        );
    }

    #[test]
    fn empty_batch_requires_live_access_and_bounded_policy() {
        let (mut guard, live) = fixture(ZERO);
        for state in [None, Some(State::Quarantined), Some(State::Blocked)] {
            let denied = Device { state, ..live };
            assert_eq!(
                guard.admit(denied, POLICY, ZERO, ZERO, &[]),
                Err(Denial::DeviceNotAllowed)
            );
        }
        for policy in [
            Policy {
                max_contacts: 0,
                ..POLICY
            },
            Policy {
                max_contacts: MAX_CONTACTS + 1,
                ..POLICY
            },
            Policy {
                max_emails: 0,
                ..POLICY
            },
            Policy {
                max_emails: usize::MAX,
                ..POLICY
            },
            Policy {
                max_phones: 0,
                ..POLICY
            },
            Policy {
                max_phones: usize::MAX,
                ..POLICY
            },
            Policy {
                max_photo_bytes: MAX_PHOTO_BYTES_PER_BATCH + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.admit(live, policy, ZERO, ZERO, &[]),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(guard.admit(live, POLICY, ZERO, ZERO, &[]), Ok(SyncKey(1)));
    }

    #[test]
    fn rejects_reset_replay_future_key_issuer_rollback_and_exhaustion() {
        let (mut guard, live) = fixture(ZERO);
        let current = guard
            .admit(live, POLICY, ZERO, SyncKey(5), &[CARD])
            .unwrap();
        assert_eq!(current, SyncKey(6));
        for (key, issuer) in [
            (ZERO, current),
            (SyncKey(7), SyncKey(7)),
            (current, SyncKey(5)),
        ] {
            assert_eq!(
                guard.admit(live, POLICY, key, issuer, &[]),
                Err(Denial::InvalidSyncKey)
            );
        }
        assert_eq!(
            guard.admit(live, POLICY, current, LAST, &[]),
            Err(Denial::KeyExhausted)
        );
        assert_eq!(
            guard.admit(live, POLICY, current, SyncKey(8), &[]),
            Ok(SyncKey(9))
        );
        assert_eq!(
            guard.admit(live, POLICY, current, SyncKey(9), &[]),
            Err(Denial::InvalidSyncKey)
        );
        let (mut exhausted, live) = fixture(LAST);
        assert_eq!(
            exhausted.admit(live, POLICY, LAST, LAST, &[]),
            Err(Denial::KeyExhausted)
        );
    }

    #[test]
    fn counts_every_occurrence_and_retries_the_whole_batch_on_failure() {
        let (mut guard, live) = fixture(ZERO);
        let emails = &["One@example.test", "one@EXAMPLE.test"];
        let phones = &["123", "123"];
        assert_eq!(
            guard.admit(live, POLICY, ZERO, ZERO, &[CARD; 3]),
            Err(Denial::TooManyContacts)
        );
        for (last, reason) in [
            (Contact { emails, ..CARD }, Denial::TooManyEmails),
            (Contact { phones, ..CARD }, Denial::TooManyPhones),
            (
                Contact {
                    photo: &[0; 3],
                    ..CARD
                },
                Denial::PhotoTooLarge,
            ),
            (
                Contact {
                    title: Some("bad\n"),
                    ..CARD
                },
                Denial::InvalidDisplayField,
            ),
        ] {
            assert_eq!(
                guard.admit(live, POLICY, ZERO, ZERO, &[CARD, last]),
                Err(reason)
            );
        }
        assert_eq!(
            guard.admit(live, POLICY, ZERO, ZERO, &[CARD; 2]),
            Ok(SyncKey(1))
        );
    }

    #[test]
    fn per_contact_limits_apply_even_with_room_in_the_batch() {
        let (mut guard, live) = fixture(ZERO);
        let policy = Policy {
            max_emails: MAX_EMAILS_PER_CONTACT + 1,
            max_phones: MAX_PHONES_PER_CONTACT + 1,
            max_photo_bytes: MAX_PHOTO_BYTES_PER_BATCH,
            ..POLICY
        };
        let mut photo = vec![0; MAX_PHOTO_BYTES_PER_CONTACT + 1];
        for (card, reason) in [
            (
                Contact {
                    emails: &["a@example.test"; MAX_EMAILS_PER_CONTACT + 1],
                    ..CARD
                },
                Denial::TooManyEmails,
            ),
            (
                Contact {
                    phones: &["1"; MAX_PHONES_PER_CONTACT + 1],
                    ..CARD
                },
                Denial::TooManyPhones,
            ),
            (
                Contact {
                    photo: &photo,
                    ..CARD
                },
                Denial::PhotoTooLarge,
            ),
        ] {
            assert_eq!(guard.admit(live, policy, ZERO, ZERO, &[card]), Err(reason));
        }
        photo.pop();
        let exact = Contact {
            emails: &["a@example.test"; MAX_EMAILS_PER_CONTACT],
            phones: &["1"; MAX_PHONES_PER_CONTACT],
            photo: &photo,
            ..CARD
        };
        assert_eq!(
            guard.admit(live, policy, ZERO, ZERO, &[exact]),
            Ok(SyncKey(1))
        );
    }

    #[test]
    fn full_window_accepts_exact_batch_ceilings_but_no_extra_photo_byte() {
        let (mut guard, live) = fixture(ZERO);
        let policy = Policy {
            tenant_id: 1,
            max_contacts: MAX_CONTACTS,
            max_emails: MAX_CONTACTS * MAX_EMAILS_PER_CONTACT,
            max_phones: MAX_CONTACTS * MAX_PHONES_PER_CONTACT,
            max_photo_bytes: MAX_PHOTO_BYTES_PER_BATCH,
        };
        let bytes = MAX_PHOTO_BYTES_PER_BATCH / MAX_CONTACTS;
        let photo = vec![0; bytes];
        let larger = vec![0; bytes + 1];
        let card = Contact {
            emails: &["one@example.test"; MAX_EMAILS_PER_CONTACT],
            phones: &["123"; MAX_PHONES_PER_CONTACT],
            photo: &photo,
            ..CARD
        };
        let mut batch = vec![card; MAX_CONTACTS];
        batch.last_mut().unwrap().photo = &larger;
        assert_eq!(
            guard.admit(live, policy, ZERO, ZERO, &batch),
            Err(Denial::PhotoTooLarge)
        );
        batch.last_mut().unwrap().photo = &photo;
        assert_eq!(
            guard.admit(live, policy, ZERO, ZERO, &batch),
            Ok(SyncKey(1))
        );
    }

    #[test]
    fn zero_photo_budget_disables_pictures() {
        let (mut guard, live) = fixture(ZERO);
        let policy = Policy {
            max_photo_bytes: 0,
            ..POLICY
        };
        assert_eq!(
            guard.admit(live, policy, ZERO, ZERO, &[CARD]),
            Err(Denial::PhotoTooLarge)
        );
        let plain = Contact { photo: &[], ..CARD };
        assert_eq!(
            guard.admit(live, policy, ZERO, ZERO, &[plain]),
            Ok(SyncKey(1))
        );
    }

    #[test]
    fn single_line_fields_refuse_hidden_characters_and_empty_values() {
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            let text = format!("1{c}2");
            for card in [
                Contact {
                    display_name: &text,
                    ..CARD
                },
                Contact {
                    org: Some(&text),
                    ..CARD
                },
                Contact {
                    title: Some(&text),
                    ..CARD
                },
            ] {
                assert_eq!(card.validate(), Err(Denial::InvalidDisplayField));
            }
            assert_eq!(
                Contact {
                    phones: &[&text],
                    ..CARD
                }
                .validate(),
                Err(Denial::InvalidPhone)
            );
            assert!(!valid_email(&format!("{text}@example.test")));
        }
        assert_eq!(
            Contact {
                display_name: "  ",
                ..CARD
            }
            .validate(),
            Err(Denial::InvalidDisplayField)
        );
        assert_eq!(
            Contact {
                phones: &[""],
                ..CARD
            }
            .validate(),
            Err(Denial::InvalidPhone)
        );
    }

    #[test]
    fn field_limits_count_utf8_bytes_and_reject_malformed_mailboxes() {
        let mut name = "é".repeat(MAX_NAME_BYTES / 2);
        let mut phone = "1".repeat(MAX_PHONE_BYTES);
        let mut email = format!(
            "{}@{}.{}.{}.test",
            "x".repeat(64),
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(56)
        );
        assert_eq!(email.len(), MAX_EMAIL_BYTES);
        assert_eq!(
            Contact {
                display_name: &name,
                phones: &[&phone],
                emails: &[&email],
                ..CARD
            }
            .validate(),
            Ok(())
        );
        name.push('x');
        phone.push('1');
        email.push('t');
        assert_eq!(
            Contact {
                display_name: &name,
                ..CARD
            }
            .validate(),
            Err(Denial::InvalidDisplayField)
        );
        assert_eq!(
            Contact {
                phones: &[&phone],
                ..CARD
            }
            .validate(),
            Err(Denial::InvalidPhone)
        );
        for bad in [
            email.as_str(),
            "",
            "@example.test",
            "a..b@example.test",
            "a@b@c.test",
            "a@0x7f.0x1",
            "a@xn--a.test",
            "a@-bad.test",
            "a b@example.test",
        ] {
            assert_eq!(
                Contact {
                    emails: &[bad],
                    ..CARD
                }
                .validate(),
                Err(Denial::InvalidEmail)
            );
        }
        assert!(valid_email("a+b@xn--bcher-kva.test"));
    }
}
