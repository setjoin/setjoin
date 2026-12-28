//! Mobile handoff and retry checks (#1553, #1562). DB_APP_DSN and DB_WORKER_DSN
//! must point to the same disposable Setjoin database with reducers loaded.

use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::Arc;

use setjoin_authz::policy_runtime::{PolicyRuntime, PolicyRuntimeConfig};
use setjoin_authz::principals::{DelegatePermission, MailboxPrincipal, UserPrincipal};
use setjoin_authz::token::{KeySource, VerifyingKey};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_mail_security::mobile_shared_send_guard::{
    Binding, Denial, DkimSigner, LiveGrant, SendMode, Status, Submission,
};
use setjoin_pg::Type;
use tokio::sync::watch;

const START: i64 = 1_800_000_000;
const END: i64 = START + 300;

struct NoKeys;

impl KeySource for NoKeys {
    async fn key(&self, _kid: &str) -> Option<VerifyingKey> {
        None
    }
}

#[derive(Clone, Copy)]
struct Handoff<'a> {
    user: &'a UserPrincipal,
    mailbox: &'a MailboxPrincipal,
    pin: Binding,
    live: LiveGrant<'a>,
    mail: Submission<'a>,
}

impl Handoff<'_> {
    fn check(self, now: i64) -> Result<(), Denial> {
        self.pin
            .check(self.user, self.mailbox, Some(self.live), self.mail, now)
    }
}

// The worker provisions one isolated directory entry. Only the request-side
// factory resolves the two sealed principals, with exactly one delegated right.
async fn with_handoff(mode: SendMode, exercise: impl FnOnce(Handoff<'_>)) {
    let config = PolicyRuntimeConfig::new(
        std::env::var("DB_APP_DSN").expect("requires a disposable request database"),
        std::env::var("DB_WORKER_DSN").expect("requires its worker connection"),
        "mobile.test",
    )
    .with_pool_sizes(2, 1)
    .with_managed_auth_chain(false);
    let (_stop, receiver) = watch::channel(false);
    let runtime = PolicyRuntime::build(config, Arc::new(NoKeys), None, receiver)
        .await
        .expect("start policy runtime");
    let permission = match mode {
        SendMode::SendAs => DelegatePermission::SendAs,
        SendMode::SendOnBehalf => DelegatePermission::SendOnBehalf,
    };
    let rows = runtime
        .admin_pool()
        .run_autocommit_query(
            "WITH tenant AS (
                INSERT INTO domains (name) VALUES ('mobile-' || gen_random_uuid() || '.test')
                RETURNING id, name
             ), member AS (
                INSERT INTO users (username, domain_id, email, display_name)
                SELECT 'alex@' || name, id, 'alex@' || name, 'Alex' FROM tenant
                RETURNING id, domain_id, email
             ), personal AS (
                INSERT INTO mailboxes (user_id, domain_id, email, display_name, is_primary)
                SELECT id, domain_id, email, 'Alex', true FROM member RETURNING id
             ), team AS (
                INSERT INTO mailboxes (domain_id, email, display_name)
                SELECT id, 'desk@' || name, 'Desk' FROM tenant RETURNING id, email
             ), delegation AS (
                INSERT INTO mailbox_delegates (mailbox_id, user_id, permission, granted_by)
                SELECT team.id, member.id, $1, member.id FROM team CROSS JOIN member
                RETURNING grant_instance
             )
             SELECT tenant.id, tenant.name, member.id, member.email, personal.id,
                    team.id, team.email, uuid_send(delegation.grant_instance)
             FROM tenant CROSS JOIN member CROSS JOIN personal CROSS JOIN team CROSS JOIN delegation",
            &[(&permission.as_str(), Type::TEXT)],
        )
        .await
        .expect("create shared mailbox and delegation");
    let [row] = rows.as_slice() else {
        panic!("expected one mobile delegation, got {}", rows.len());
    };
    let tenant_id: i64 = row.get(0);
    let domain: &str = row.get(1);
    let actor_id: i64 = row.get(2);
    let primary: &str = row.get(3);
    let personal_id: i64 = row.get(4);
    let shared_id: i64 = row.get(5);
    let shared: &str = row.get(6);
    let actor = ActorId::new(actor_id).expect("delegate id");
    let target = MailboxId::new(shared_id).expect("shared mailbox id");
    let tx = runtime.tx_factory();
    let user = tx.mint_capability_user(actor, primary, "").await;
    let mailbox = tx.mint_capability_mailbox(actor, target, primary, "").await;

    let result = catch_unwind(AssertUnwindSafe(|| {
        let user = user.expect("resolve delegate");
        let mailbox = mailbox.expect("resolve shared mailbox");
        let pin = Binding {
            tenant_id,
            company_id: 42,
            actor,
            mailbox: target,
            generation: user.generation(),
            device_id: 71,
            enrollment_generation: 3,
            mode,
            grant_instance: row.get::<_, &[u8]>(7).try_into().expect("grant UUID"),
        };
        let alias = format!("alex+work@{domain}");
        let live = LiveGrant {
            binding: pin,
            status: Status::Active {
                valid_from: START,
                expires_at: END,
            },
            shared_address: shared,
            delegate_primary: primary,
            delegate_alias: Some(&alias),
        };
        let from = [shared];
        let sender = [primary];
        let mail = Submission {
            from: &from,
            sender: if mode == SendMode::SendAs {
                &[]
            } else {
                &sender
            },
            envelope_from: if mode == SendMode::SendAs {
                shared
            } else {
                primary
            },
            signer: Some(DkimSigner {
                tenant_id,
                company_id: pin.company_id,
                domain,
                selector: "mobile-1",
            }),
        };
        exercise(Handoff {
            user: &user,
            mailbox: &mailbox,
            pin,
            live,
            mail,
        });
    }));

    // Remove the exact fixture even when an assertion or principal lookup failed.
    let removed = runtime
        .admin_pool()
        .run_autocommit_query(
            "WITH revoked AS (
                DELETE FROM mailbox_delegates WHERE mailbox_id = $1 AND user_id = $2
             ), boxes AS (
                DELETE FROM mailboxes WHERE domain_id = $3 AND
                    ((id = $1 AND user_id IS NULL) OR (id = $4 AND user_id = $2))
             ), member AS (
                DELETE FROM users WHERE id = $2 AND domain_id = $3
             )
             DELETE FROM domains WHERE id = $3 AND name = $5 RETURNING id",
            &[
                (&shared_id, Type::INT8),
                (&actor_id, Type::INT8),
                (&tenant_id, Type::INT8),
                (&personal_id, Type::INT8),
                (&domain, Type::TEXT),
            ],
        )
        .await;
    runtime.shutdown().await;
    assert_eq!(removed.expect("remove mobile fixture").len(), 1);
    if let Err(panic) = result {
        resume_unwind(panic);
    }
}

#[tokio::test]
async fn send_as_rechecks_the_final_message_on_every_retry() {
    with_handoff(SendMode::SendAs, |original| {
        assert_eq!(original.check(START), Ok(()));
        let mixed_case = original.live.shared_address.to_ascii_uppercase();
        let from = [mixed_case.as_str()];
        let mut retry = original;
        retry.mail.from = &from;
        retry.mail.envelope_from = original.live.delegate_primary;
        assert_eq!(retry.check(START + 1), Err(Denial::Envelope));
        retry.mail.envelope_from = &mixed_case;
        assert_eq!(retry.check(START + 1), Ok(()));

        let sender = [original.live.delegate_primary];
        retry.mail.sender = &sender;
        assert_eq!(retry.check(START + 2), Err(Denial::Originator));
        retry.pin.mode = SendMode::SendOnBehalf;
        retry.live.binding = retry.pin;
        retry.mail.envelope_from = original.live.delegate_primary;
        assert_eq!(retry.check(START + 2), Err(Denial::Forbidden));
        assert_eq!(original.check(START + 2), Ok(()));
    })
    .await;
}

#[tokio::test]
async fn send_on_behalf_tracks_alias_removal_and_preserves_all_originators() {
    with_handoff(SendMode::SendOnBehalf, |original| {
        assert_eq!(original.check(START), Ok(()));
        let mut retry = original;
        retry.mail.envelope_from = retry.live.delegate_alias.expect("resolved alias");
        assert_eq!(retry.check(START + 1), Ok(()));
        retry.live.delegate_alias = None;
        assert_eq!(retry.check(START + 2), Err(Denial::Envelope));
        retry.live.delegate_alias = Some("alex@other.test");
        retry.mail.envelope_from = "alex@other.test";
        assert_eq!(retry.check(START + 3), Err(Denial::Envelope));

        let shared = original.live.shared_address;
        let primary = original.live.delegate_primary;
        for extra in [shared, primary, "another@other.test"] {
            let from = [shared, extra];
            let sender = [primary, extra];
            let mut duplicate = original;
            duplicate.mail.from = &from;
            assert_eq!(duplicate.check(START), Err(Denial::Originator));
            duplicate.mail.from = original.mail.from;
            duplicate.mail.sender = &sender;
            assert_eq!(duplicate.check(START), Err(Denial::Originator));
        }
        assert_eq!(original.check(END - 1), Ok(()));
    })
    .await;
}

#[tokio::test]
async fn principal_and_signer_scope_must_match_even_with_consistent_message_fields() {
    with_handoff(SendMode::SendAs, |original| {
        let pin = original.pin;
        let signer = original.mail.signer.expect("approved signer");
        let foreign = pin.tenant_id ^ (1_i64 << 40);
        let mut retry = original;
        retry.mail.signer = Some(DkimSigner {
            tenant_id: foreign,
            ..signer
        });
        assert_eq!(retry.check(START), Err(Denial::Forbidden));
        retry.pin.tenant_id = foreign;
        retry.live.binding = retry.pin;
        assert_eq!(retry.check(START), Err(Denial::Forbidden));

        retry = original;
        retry.mail.signer = Some(DkimSigner {
            company_id: 43,
            ..signer
        });
        assert_eq!(retry.check(START), Err(Denial::Forbidden));
        let subdomain = format!("outbound.{}", signer.domain);
        let mut misaligned = original;
        misaligned.mail.signer = Some(DkimSigner {
            domain: &subdomain,
            ..signer
        });
        assert_eq!(misaligned.check(START), Err(Denial::Dkim));
        for changed in [
            Binding {
                actor: ActorId::new(i64::MAX).unwrap(),
                ..pin
            },
            Binding {
                mailbox: MailboxId::new(i64::MAX).unwrap(),
                ..pin
            },
            Binding {
                generation: Generation(u64::MAX),
                ..pin
            },
        ] {
            let mut stale = original;
            stale.pin = changed;
            stale.live.binding = changed;
            assert_eq!(stale.check(START), Err(Denial::Forbidden));
        }
        assert_eq!(original.check(START), Ok(()));
    })
    .await;
}

#[tokio::test]
async fn revoked_then_reissued_permission_requires_a_new_pin_and_valid_message() {
    with_handoff(SendMode::SendOnBehalf, |mut attempt| {
        let signed = attempt.mail;
        assert_eq!(attempt.check(START - 1), Err(Denial::OutsideValidity));
        assert_eq!(attempt.check(START), Ok(()));
        attempt.mail.signer = None;
        attempt.mail.sender = &[];
        assert_eq!(attempt.check(END - 1), Err(Denial::Dkim));
        assert_eq!(attempt.check(END), Err(Denial::OutsideValidity));
        attempt.live.status = Status::Revoked;
        assert_eq!(attempt.check(END), Err(Denial::Revoked));
        assert_eq!(
            attempt
                .pin
                .check(attempt.user, attempt.mailbox, None, attempt.mail, END),
            Err(Denial::Forbidden)
        );
        attempt.live.binding.grant_instance[15] ^= 1;
        assert_eq!(attempt.check(END), Err(Denial::Forbidden));
        attempt.live.status = Status::Active {
            valid_from: END,
            expires_at: END + 300,
        };
        assert_eq!(attempt.check(END), Err(Denial::Forbidden));
        attempt.pin = attempt.live.binding;
        assert_eq!(attempt.check(END), Err(Denial::Dkim));
        attempt.mail.signer = signed.signer;
        assert_eq!(attempt.check(END), Err(Denial::Originator));
        attempt.mail = signed;
        assert_eq!(attempt.check(END), Ok(()));
    })
    .await;
}

#[tokio::test]
async fn device_and_validity_limits_preserve_full_width_on_replay() {
    with_handoff(SendMode::SendAs, |mut attempt| {
        attempt.pin.device_id = i64::MAX;
        attempt.pin.enrollment_generation = u64::MAX;
        attempt.live.binding = attempt.pin;
        attempt.live.status = Status::Active {
            valid_from: 0,
            expires_at: i64::MAX,
        };
        for _ in 0..2 {
            for (now, expected) in [
                (i64::MIN, Err(Denial::OutsideValidity)),
                (0, Ok(())),
                (i64::MAX - 1, Ok(())),
                (i64::MAX, Err(Denial::OutsideValidity)),
            ] {
                assert_eq!(attempt.check(now), expected, "clock {now}");
            }
            let mut changed = attempt;
            changed.live.binding.enrollment_generation = u64::from(u32::MAX);
            assert_eq!(changed.check(0), Err(Denial::Forbidden));
            changed.live.binding = attempt.pin;
            changed.live.binding.device_id = i64::from(u32::MAX);
            assert_eq!(changed.check(0), Err(Denial::Forbidden));
        }
        for (device_id, enrollment_generation) in [(0, 1), (i64::MIN, 1), (1, 0)] {
            let mut invalid = attempt;
            invalid.pin.device_id = device_id;
            invalid.pin.enrollment_generation = enrollment_generation;
            invalid.live.binding = invalid.pin;
            assert_eq!(invalid.check(0), Err(Denial::Forbidden));
        }
        for (valid_from, expires_at) in [(-1, 1), (0, 0), (i64::MAX, i64::MIN)] {
            attempt.live.status = Status::Active {
                valid_from,
                expires_at,
            };
            assert_eq!(attempt.check(0), Err(Denial::OutsideValidity));
        }
    })
    .await;
}

#[tokio::test]
async fn matching_wire_and_directory_values_cannot_hide_overlong_addresses_or_selectors() {
    with_handoff(SendMode::SendAs, |original| {
        let signer = original.mail.signer.expect("approved signer");
        let check = |local: &str, domain: &str, selector: &str| {
            let address = format!("{local}@{domain}");
            let from = [address.as_str()];
            let mut attempt = original;
            attempt.live.shared_address = &address;
            attempt.mail.from = &from;
            attempt.mail.envelope_from = &address;
            attempt.mail.signer = Some(DkimSigner {
                domain,
                selector,
                ..signer
            });
            attempt.check(START)
        };
        let local = "a".repeat(64);
        let label = "b".repeat(63);
        assert_eq!(check(&local, signer.domain, &label), Ok(()));
        assert_eq!(
            check(&format!("{local}x"), signer.domain, &label),
            Err(Denial::Originator)
        );
        assert_eq!(
            check(&local, signer.domain, &format!("{label}x")),
            Err(Denial::Dkim)
        );

        let domain = format!("{label}.{label}.{}.test", "c".repeat(56));
        let selector = "s".repeat(52);
        assert_eq!(format!("{local}@{domain}").len(), 254);
        assert_eq!(format!("{selector}._domainkey.{domain}").len(), 253);
        assert_eq!(check(&local, &domain, &selector), Ok(()));
        let longer = format!("{domain}x");
        assert_eq!(check(&local, &longer, "s"), Err(Denial::Originator));
        assert_eq!(
            check(&local, &domain, &format!("{selector}x")),
            Err(Denial::Dkim)
        );
        assert_eq!(check(&local, &domain, &selector), Ok(()));
    })
    .await;
}
