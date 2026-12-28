//! EX13-04 (#1552). Synthetic client runs, real scoped PostgreSQL reads and
//! committed revocations. The Exchange guard has no HTTP listener of its own.

use setjoin_auth::exchange_revocation_wiring::{
    Client, Denial, ExchangeRevocationGuard, LiveAuthority, MailboxGrant, RevocationBinding,
    RevocationPolicy,
};
use setjoin_conformance::{
    fixture::{self, Account},
    harness::{BoxError, Db},
};
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_identity::auth_profile_qualification_guard::Live;
use setjoin_identity::exchange_auth_profile::{
    AuthMechanism, AuthProfile, ClientEvidence, EvidenceRef, ExchangeProtocol, LivePrincipal,
    Qualification, Request, Transport, VerifiedSession,
};
use setjoin_pg::{
    AppPool, AuthDb, ColumnSpec, RlsCheck, SqlAuditPosture, SqlContract, SqlScope, Type,
};
use tokio_postgres::Client as Pg;
use uuid::Uuid;
use Client::{AndroidOutlook, IosMailProbe, IosOutlook, Outlook2024Ltsc};
use ExchangeProtocol::{Autodiscover, Eas, Ews, MapiHttp, Nspi, Oab};

const OUTLOOK: &[(Client, ExchangeProtocol)] = &[
    (Outlook2024Ltsc, Autodiscover),
    (Outlook2024Ltsc, MapiHttp),
    (Outlook2024Ltsc, Ews),
    (Outlook2024Ltsc, Nspi),
    (Outlook2024Ltsc, Oab),
    (AndroidOutlook, Autodiscover),
    (AndroidOutlook, Eas),
    (IosOutlook, Autodiscover),
    (IosOutlook, Eas),
];

fn evidence() -> ClientEvidence<'static> {
    let run = |id| Qualification::Qualified(EvidenceRef::new(id).expect("fixture run"));
    ClientEvidence {
        outlook_2024_ltsc: run("desktop"),
        android_outlook: run("android"),
        ios_outlook: run("ios"),
        ios_native_mail: Qualification::Untested,
    }
}

#[derive(Clone, Copy)]
struct Snapshot<'a> {
    grant: MailboxGrant,
    jti: &'a str,
    now: u64,
    enabled: bool,
    revoked: bool,
    cutoff: u64,
}

fn grant(tenant_id: i64, user: i64, mailbox: i64) -> MailboxGrant {
    MailboxGrant {
        tenant_id,
        company_id: 1,
        key: AuthorityKey {
            actor: ActorId::new(user).expect("fixture actor"),
            scope: ResourceScope::Mailbox(MailboxId::new(mailbox).expect("fixture mailbox")),
            generation: Generation(1),
        },
    }
}

struct Channel<'a> {
    guard: ExchangeRevocationGuard<'a>,
    binding: RevocationBinding,
    request: Request,
}

impl<'a> Channel<'a> {
    fn open(
        initial: Snapshot<'a>,
        client: Client,
        protocol: ExchangeProtocol,
    ) -> Result<Self, Denial> {
        let mechanism = AuthMechanism::OAuth2Bearer;
        let session = VerifiedSession {
            tenant_id: initial.grant.tenant_id,
            user_id: initial.grant.key.actor,
            session_id: initial.jti,
            mechanism,
            token_issued_at: initial.now,
            expires_at: initial.now + 900,
        };
        let binding = RevocationBinding {
            client,
            session_handle: *Uuid::new_v4().as_bytes(),
            ad_epoch: 1,
            token_epoch: 1,
        };
        Self {
            guard: ExchangeRevocationGuard::bind(protocol, session, initial.grant, binding)?,
            binding,
            request: Request {
                protocol,
                mechanism,
                transport: Transport::VerifiedTls12OrLater,
            },
        }
        .check(initial, evidence())
    }

    fn check(self, state: Snapshot<'_>, runs: ClientEvidence<'_>) -> Result<Self, Denial> {
        let tenant_id = state.grant.tenant_id;
        let protocol = self.request.protocol;
        let profile = AuthProfile {
            tenant_enabled: true,
            protocol_enabled: true,
            oauth2_bearer: Some(runs),
            ..AuthProfile::disabled(tenant_id, protocol)
        };
        let policy = RevocationPolicy {
            tenant_id,
            client: self.binding.client,
            block_legacy_auth: true,
            watermark_ttl_secs: 30,
        };
        let live = LiveAuthority {
            identity: Live {
                principal: LivePrincipal {
                    tenant_id,
                    user_id: state.grant.key.actor,
                    session_id: state.jti,
                    protocol,
                    account_enabled: state.enabled,
                    protocol_enabled: true,
                    conditional_access_blocked: false,
                    session_revoked_at: None,
                    password_changed_at: None,
                    revocation_watermark: 0,
                },
                grant: state.grant,
                checked_at: state.now,
            },
            binding: self.binding,
            ad_enabled: state.enabled,
            session_revoked: state.revoked,
            revoked_through: state.cutoff,
            ad_watermark_at: state.now,
            token_watermark_at: state.now,
        };
        let guard = self
            .guard
            .check(&profile, &policy, self.request, Some(live), state.now)?;
        Ok(Self { guard, ..self })
    }
}

fn initial_state() -> Snapshot<'static> {
    Snapshot {
        grant: grant(11, 22, 33),
        jti: "qualification",
        now: 1_800_000_000,
        enabled: true,
        revoked: false,
        cutoff: 0,
    }
}

#[test]
fn outlook_requires_its_own_current_run_and_native_mail_is_a_separate_probe() {
    let initial = initial_state();
    let wake = Snapshot {
        now: initial.now + 1,
        ..initial
    };
    for &(client, protocol) in OUTLOOK {
        let channel = Channel::open(initial, client, protocol).expect("qualified sign-in");
        let mut runs = evidence();
        runs.ios_native_mail = runs.ios_outlook;
        match client {
            Outlook2024Ltsc => runs.outlook_2024_ltsc = Qualification::Untested,
            AndroidOutlook => runs.android_outlook = Qualification::Unsupported,
            IosOutlook => runs.ios_outlook = Qualification::Untested,
            IosMailProbe => unreachable!(),
        }
        assert_eq!(
            channel.check(wake, runs).err(),
            Some(Denial::Unqualified),
            "{client:?} {protocol:?}"
        );
    }
    assert_eq!(
        Channel::open(initial, IosMailProbe, Eas).err(),
        Some(Denial::Unqualified)
    );
}

#[test]
fn qualification_cannot_widen_routes_or_survive_a_tls_or_tenant_change() {
    let initial = initial_state();
    for (client, protocol) in [
        (Outlook2024Ltsc, Eas),
        (AndroidOutlook, MapiHttp),
        (IosOutlook, Ews),
        (Outlook2024Ltsc, ExchangeProtocol::SmtpSubmission),
    ] {
        assert_eq!(
            Channel::open(initial, client, protocol).err(),
            Some(Denial::Rejected)
        );
    }
    let mut foreign = initial;
    foreign.grant.tenant_id += 1_i64 << 32;
    for &(client, protocol) in OUTLOOK {
        let open = || Channel::open(initial, client, protocol).expect("qualified sign-in");
        assert_eq!(
            open().check(foreign, evidence()).err(),
            Some(Denial::Rejected)
        );
        for transport in [
            Transport::PlaintextOrUnverified,
            Transport::VerifiedBelowTls12,
        ] {
            let mut channel = open();
            channel.request.transport = transport;
            assert_eq!(
                channel.check(initial, evidence()).err(),
                Some(Denial::Rejected)
            );
        }
    }
}

// One statement supplies both the directory and denylist state on the app
// connection. Use the database clock for issuance and the inclusive cutoff.
static LIVE: SqlContract = SqlContract {
    id: "auth.ex13_04_live",
    domain: "auth",
    sql: "SELECT u.domain_id, u.id AS user_id, m.id AS mailbox_id, u.enabled,
                 floor(extract(epoch FROM statement_timestamp()))::bigint,
                 EXISTS (SELECT 1 FROM session_revocations r
                         WHERE r.user_id = u.id AND r.scope = 'jti' AND r.jti = $4
                           AND r.expires_at > now()),
                 COALESCE((SELECT floor(extract(epoch FROM max(r.not_before)))::bigint
                           FROM session_revocations r
                           WHERE r.user_id = u.id AND r.scope = 'all' AND r.expires_at > now()), 0)
          FROM users u JOIN mailboxes m ON m.user_id = u.id AND m.domain_id = u.domain_id
          WHERE u.id = $1 AND u.domain_id = $2 AND m.id = $3 AND m.is_primary AND m.enabled",
    params: &[Type::INT8, Type::INT8, Type::INT8, Type::TEXT],
    columns: &[
        ColumnSpec::named("domain_id", Type::INT8),
        ColumnSpec::named("user_id", Type::INT8),
        ColumnSpec::named("mailbox_id", Type::INT8),
        ColumnSpec::named("enabled", Type::BOOL),
        ColumnSpec::unnamed(Type::INT8),
        ColumnSpec::unnamed(Type::BOOL),
        ColumnSpec::unnamed(Type::INT8),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

async fn snapshot<'a>(
    db: &AuthDb,
    actor: i64,
    target: &Account,
    jti: &'a str,
) -> Option<Snapshot<'a>> {
    let rows = db
        .read_user_scoped_contract(
            ActorId::new(actor).expect("actor"),
            &LIVE,
            &[
                (&target.user, Type::INT8),
                (&target.domain, Type::INT8),
                (&target.mailbox, Type::INT8),
                (&jti, Type::TEXT),
            ],
        )
        .await
        .expect("scoped authority read");
    match rows.as_slice() {
        [] => None,
        [row] => Some(Snapshot {
            grant: grant(row.get(0), row.get(1), row.get(2)),
            jti,
            now: u64::try_from(row.get::<_, i64>(4)).expect("current time"),
            enabled: row.get(3),
            revoked: row.get(5),
            cutoff: u64::try_from(row.get::<_, i64>(6)).expect("account cutoff"),
        }),
        _ => panic!("ambiguous mailbox authority"),
    }
}

async fn session(owner: &Pg, account: &Account) -> Result<String, BoxError> {
    let rows = owner
        .query_typed(
            "INSERT INTO sessions(user_id, expires_at) VALUES ($1, now() + interval '15 minutes')
             RETURNING id",
            &[(&account.user, Type::INT8)],
        )
        .await?;
    Ok(rows[0].try_get(0)?)
}

async fn remaining(owner: &Pg, account: &Account) -> Result<Vec<String>, BoxError> {
    let rows = owner
        .query_typed(
            "SELECT id FROM sessions WHERE user_id = $1",
            &[(&account.user, Type::INT8)],
        )
        .await?;
    Ok(rows.iter().map(|row| row.get(0)).collect())
}

async fn exercise(db: AuthDb, owner: Pg, a: Account, b: Account) -> Result<(), BoxError> {
    assert_ne!(a.domain, b.domain);
    let jti = session(&owner, &a).await?;
    let other = session(&owner, &a).await?;
    let first = snapshot(&db, a.user, &a, &jti).await.expect("first tenant");
    let second = snapshot(&db, b.user, &b, &jti)
        .await
        .expect("second tenant");
    assert!(snapshot(&db, a.user, &b, &jti).await.is_none());
    assert!(snapshot(&db, b.user, &a, &jti).await.is_none());
    let desktop = Channel::open(first, Outlook2024Ltsc, Ews).expect("first tenant EWS");
    assert_eq!(
        desktop.check(second, evidence()).err(),
        Some(Denial::Rejected)
    );

    // Keep the same token ID in another tenant and a distinct token in the
    // affected account. Neither should be covered by the narrow revocation.
    let control = Channel::open(second, IosOutlook, Eas).expect("second tenant EAS");
    let mut channels = Vec::new();
    for &(client, protocol) in OUTLOOK {
        let primary = snapshot(&db, a.user, &a, &other)
            .await
            .expect("initial state");
        channels.push(Channel::open(primary, client, protocol).expect("initial admission"));
    }
    let ews = Channel::open(first, Outlook2024Ltsc, Ews).expect("first tenant EWS");
    let eas = Channel::open(first, AndroidOutlook, Eas).expect("first tenant EAS");
    owner
        .query_typed(
            "SELECT revoke_user_sessions($1, 'jti', 'exchange session', NULL, $2, NULL)",
            &[(&a.user, Type::INT8), (&jti, Type::TEXT)],
        )
        .await?;
    for channel in [ews, eas] {
        let revoked = snapshot(&db, a.user, &a, &jti)
            .await
            .expect("revoked session");
        assert!(revoked.enabled && revoked.revoked);
        assert_eq!(revoked.cutoff, 0);
        assert_eq!(
            channel.check(revoked, evidence()).err(),
            Some(Denial::Rejected)
        );
    }
    assert_eq!(remaining(&owner, &a).await?, [other.as_str()]);
    let mut admitted = Vec::new();
    for channel in channels {
        let unaffected = snapshot(&db, a.user, &a, &other)
            .await
            .expect("sibling session");
        admitted.push(
            channel
                .check(unaffected, evidence())
                .expect("narrow revocation spared sibling"),
        );
    }
    let foreign = snapshot(&db, b.user, &b, &jti)
        .await
        .expect("same ID, other tenant");
    let control = control
        .check(foreign, evidence())
        .expect("tenant isolation");

    // This continuation will first wake after the directory is enabled again.
    let before = snapshot(&db, a.user, &a, &other)
        .await
        .expect("before disable");
    let suspended = Channel::open(before, Outlook2024Ltsc, MapiHttp).expect("pre-disable MAPI");
    owner
        .query_typed(
            "UPDATE users SET sync_source='ldap' WHERE id=$1 AND domain_id=$2 AND enabled",
            &[(&a.user, Type::INT8), (&a.domain, Type::INT8)],
        )
        .await?;
    owner
        .query_typed(
            "SELECT ldap_sync_disable_user($1, 'exchange directory disable')",
            &[(&a.user, Type::INT8)],
        )
        .await?;
    // No polling, notification delivery or rebinding between commit and wake.
    for channel in admitted {
        let disabled = snapshot(&db, a.user, &a, &other)
            .await
            .expect("disabled account");
        assert!(!disabled.enabled && !disabled.revoked);
        assert!((before.now..=disabled.now).contains(&disabled.cutoff));
        let (client, protocol) = (channel.binding.client, channel.request.protocol);
        assert_eq!(
            channel.check(disabled, evidence()).err(),
            Some(Denial::Rejected),
            "first wake after disable: {client:?} {protocol:?}"
        );
    }
    let foreign = snapshot(&db, b.user, &b, &jti).await.expect("live control");
    control
        .check(foreign, evidence())
        .expect("other tenant still authorized");
    assert!(remaining(&owner, &a).await?.is_empty());

    // Only the durable cutoff can reject this wake once the account is active.
    owner
        .query_typed(
            "UPDATE users SET enabled=true WHERE id=$1 AND domain_id=$2 AND NOT enabled",
            &[(&a.user, Type::INT8), (&a.domain, Type::INT8)],
        )
        .await?;
    let restored = snapshot(&db, a.user, &a, &other)
        .await
        .expect("restored account");
    assert!(restored.enabled && !restored.revoked && restored.cutoff >= before.now);
    assert!(
        restored.now < before.now + 900,
        "session must still be within its lifetime"
    );
    assert_eq!(
        suspended.check(restored, evidence()).err(),
        Some(Denial::Rejected)
    );
    Ok(())
}

async fn cleanup(owner: &mut Pg, account: &Account) -> Result<(), BoxError> {
    let tx = owner.transaction().await?;
    tx.query_typed(
        "DELETE FROM sessions WHERE user_id=$1",
        &[(&account.user, Type::INT8)],
    )
    .await?;
    tx.query_typed(
        "DELETE FROM notify_intents WHERE CASE WHEN channel='session_revoke'
         THEN payload::jsonb->>'user_id' = $1::bigint::text ELSE false END",
        &[(&account.user, Type::INT8)],
    )
    .await?;
    tx.batch_execute("SET LOCAL session_replication_role=replica")
        .await?;
    tx.query_typed(
        "DELETE FROM admin_audit_log WHERE action='revoke_user_sessions'
         AND target_type='user' AND target_id=$1 AND user_id IS NULL",
        &[(&account.user, Type::INT8)],
    )
    .await?;
    tx.commit().await?;
    fixture::remove(owner, account).await
}

#[tokio::test]
async fn live_revocation_stops_only_the_affected_tenants_routes() -> Result<(), BoxError> {
    let db = Db::for_case("ex13_04_live_revocation").expect("PostgreSQL fixture required");
    let app = AuthDb::app_only(AppPool::from_dsn(db.app_dsn(), 1)?);
    let mut owner = db.connect().await?;
    let writer = db.connect().await?;
    let a = fixture::account(&owner, "ex13-primary").await?;
    let b = match fixture::account(&owner, "ex13-control").await {
        Ok(account) => account,
        Err(error) => {
            fixture::remove(&owner, &a).await?;
            return Err(error);
        }
    };
    // Join before propagating assertion failures so both fixtures are removed.
    let outcome = tokio::spawn(exercise(app, writer, a.clone(), b.clone())).await;
    let primary = cleanup(&mut owner, &a).await;
    let control = fixture::remove(&owner, &b).await;
    primary?;
    control?;
    outcome?
}
