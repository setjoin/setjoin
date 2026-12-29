//! Exercise the complete cleanup script, including its real COMMIT boundaries.
use super::{Db, SERIAL};
use std::{
    future::Future,
    time::{Duration, SystemTime},
};
use tokio_postgres::{types::Type, Client, Config, NoTls};

const CLEANUP: &str = include_str!("../../oracle/submission-cleanup.sql");
const SEED: &str = include_str!("../../oracle/submission-seed.sql");
const ALICE: i64 = 9501021;
const BOB: i64 = 9501022;

async fn connect(config: &Config) -> Client {
    let (owner, connection) = config.connect(NoTls).await.unwrap();
    tokio::spawn(connection);
    let database: String = owner
        .query_typed_one("SELECT current_database()::text", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(Some(database.as_str()), config.get_dbname());
    owner
}

// A refusal deliberately leaves committed holds or a blocking FK. Never release
// them to reuse a database, even when libtest runs the whole submission suite.
async fn in_clone<F>(probe: impl FnOnce(Config, Client) -> F + Send + 'static)
where
    F: Future<Output = ()> + Send + 'static,
{
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("smtp5-cleanup").expect("requires a disposable test database");
    let mut config: Config = db.dsn.parse().unwrap();
    let template = std::env::var("LANE_TEMPLATE_DB").expect("requires an idle test template");
    let prefix = std::env::var("LANE_DB_PREFIX").unwrap_or_else(|_| "gofree_e2e_lane_".into());
    let valid = |s: &str| s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_');
    assert!(valid(&prefix) && prefix.contains("_e2e_") && prefix.len() <= 39);
    assert!(valid(&template) && (1..=63).contains(&template.len()));
    assert!(!matches!(
        template.as_str(),
        "postgres" | "template0" | "template1"
    ));

    // Match the lane sweep's 24-hex suffix in case the test process is killed.
    let admin = db.connect().await.unwrap();
    let suffix: String = admin
        .query_typed_one(
            "SELECT left(replace(gen_random_uuid()::text, '-', ''), 24)
             WHERE current_database()::text <> $1",
            &[(&template, Type::TEXT)],
        )
        .await
        .unwrap()
        .get(0);
    let name = format!("{prefix}{suffix}");
    config.dbname(&name);
    eprintln!("Creating disposable SMTP5 database {name}");
    admin
        .batch_execute(&format!(
            "CREATE DATABASE \"{name}\" TEMPLATE \"{template}\""
        ))
        .await
        .unwrap();
    let run = async move {
        let owner = connect(&config).await;
        probe(config, owner).await;
    };
    let result = tokio::spawn(tokio::time::timeout(Duration::from_secs(90), run)).await;
    admin
        .batch_execute(&format!("DROP DATABASE \"{name}\" WITH (FORCE)"))
        .await
        .unwrap();
    result
        .expect("SMTP5 cleanup probe failed")
        .expect("SMTP5 cleanup probe timed out");
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Protection {
    Ordinary,
    HeldOnly,
    Extended,
    HeldWithDefault,
    Litigation,
    Indefinite,
}

struct Message {
    mailbox: i64,
    id: i64,
    received: SystemTime,
    protection: Protection,
}

impl Message {
    fn key(&self) -> [setjoin_pg::Param<'_>; 3] {
        [
            (&self.id, Type::INT8),
            (&self.received, Type::TIMESTAMPTZ),
            (&self.mailbox, Type::INT8),
        ]
    }

    // One message per mailbox, independent of SMTP submission and sender policy.
    async fn seed(owner: &Client, mailbox: i64, protection: Protection) -> Self {
        use Protection::*;
        let held = matches!(protection, HeldOnly | HeldWithDefault);
        let row = owner
            .query_typed_one(
                r#"INSERT INTO messages
                     (mailbox_id, folder_id, imap_uid, message_id, subject, from_addr,
                      to_addrs, cc_addrs, size_bytes, thread_id, raw_ref,
                      received_at, is_read, held)
                   SELECT id, get_tag_id('Inbox', id), 1, 'probe-' || email, 'probe', email,
                          '[{"email":"recipient@outside.test"}]'::jsonb, '[]'::jsonb, 10,
                          'thread-' || email, 'raw-' || email, now(), false, $2
                     FROM mailboxes WHERE id=$1 AND is_primary
                   RETURNING id, received_at"#,
                &[(&mailbox, Type::INT8), (&held, Type::BOOL)],
            )
            .await
            .unwrap();
        let message = Self {
            mailbox,
            id: row.get(0),
            received: row.get(1),
            protection,
        };
        let key = &message.key();
        owner
            .query_typed_one("SELECT tag_message($1,$2,'Inbox',$3,'deliver',true)", key)
            .await
            .unwrap();
        if protection == Indefinite {
            // The companion already has the global tag. Only this delivery
            // should resolve the domain-specific policy through tag_retention.
            owner
                .batch_execute(
                    "INSERT INTO retention_policies(name, domain_id, action, retain_days)
                     VALUES ('smtp5-uid-hold', 9501001, 'hold', NULL)",
                )
                .await
                .unwrap();
        }
        if protection != HeldOnly {
            owner
                .query_typed_one("SELECT tag_retention($1,$2,$3)", key)
                .await
                .unwrap();
        }
        if protection == Extended {
            owner
                .query_typed_one(
                    "UPDATE message_retention_tags r SET expires_at=m.received_at+interval '31 days'
                       FROM messages m
                      WHERE (m.id,m.received_at,m.mailbox_id)=($1,$2,$3)
                        AND (r.message_id,r.received_at)=(m.id,m.received_at)
                        AND r.policy_id=1 AND r.expires_at=m.received_at+interval '30 days'
                     RETURNING r.policy_id",
                    key,
                )
                .await
                .unwrap();
        }
        if protection == Litigation {
            owner
                .query_typed_one(
                    "UPDATE mailboxes SET litigation_hold=true
                      WHERE id=$1 AND user_id=9501011 AND NOT litigation_hold RETURNING id",
                    &[(&mailbox, Type::INT8)],
                )
                .await
                .unwrap();
        }
        message
    }

    async fn snapshot(&self, owner: &Client) -> String {
        use Protection::*;
        let row = owner
            .query_typed_one(
                "SELECT jsonb_build_array(b.id,b.user_id,b.email,b.litigation_hold,
                                          m.id,m.received_at,m.held,m.imap_uid,t,mt,l,r)::text,
                        m.held, b.litigation_hold,
                        CASE WHEN r.message_id IS NULL THEN 'absent'
                             WHEN p.domain_id=9501001 AND p.name='smtp5-uid-hold'
                              AND p.action='hold' AND p.retain_days IS NULL
                              AND r.expires_at IS NULL THEN 'indefinite'
                             WHEN p.id=1 AND p.domain_id IS NULL AND p.is_default
                              AND p.action='delete' AND p.retain_days=30 AND r.expires_at>now()
                             THEN CASE WHEN r.expires_at=m.received_at+interval '30 days' THEN '30d'
                                       WHEN r.expires_at=m.received_at+interval '31 days' THEN '31d'
                                  END
                        END
                   FROM messages m
                   JOIN mailboxes b ON b.id=m.mailbox_id AND b.is_primary
                   JOIN users u ON u.id=b.user_id AND u.domain_id=b.domain_id AND u.email=b.email
                   JOIN tags t ON t.mailbox_id=b.id AND t.id=m.folder_id AND t.name='Inbox'
                   JOIN message_tags mt ON (mt.message_id,mt.received_at,mt.tag_id)
                                          =(m.id,m.received_at,t.id) AND mt.is_primary
                   JOIN imap_membership_uid_ledger l
                     ON (l.message_id,l.received_at,l.tag_id,l.imap_uid)
                       =(m.id,m.received_at,t.id,mt.imap_uid) AND l.active AND l.imap_uid>0
                   LEFT JOIN message_retention_tags r
                     ON (r.message_id,r.received_at)=(m.id,m.received_at)
                   LEFT JOIN retention_policies p ON p.id=r.policy_id
                  WHERE (m.id,m.received_at,m.mailbox_id)=($1,$2,$3)",
                &self.key(),
            )
            .await
            .unwrap();
        assert_eq!(
            row.get::<_, bool>(1),
            matches!(self.protection, HeldOnly | HeldWithDefault)
        );
        assert_eq!(row.get::<_, bool>(2), self.protection == Litigation);
        let deadline = match self.protection {
            HeldOnly => "absent",
            Indefinite => "indefinite",
            Extended => "31d",
            Ordinary | HeldWithDefault | Litigation => "30d",
        };
        assert_eq!(row.get::<_, String>(3), deadline);
        row.get(0)
    }
}

async fn policies(owner: &Client) -> String {
    owner
        .query_typed_one(
            "SELECT jsonb_agg(p ORDER BY p.id)::text FROM retention_policies p",
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
async fn unrelated_account_survives_partial_and_complete_cleanup() {
    in_clone(|_, owner| async move {
        let mailbox: i64 = owner
            .query_typed_one("SELECT mk_account('smtp5-unrelated')", &[])
            .await
            .unwrap()
            .get(0);
        assert!(!(9501021..=9501023).contains(&mailbox));
        let other = Message::seed(&owner, mailbox, Protection::Ordinary).await;
        let before = other.snapshot(&owner).await;
        for full_seed in [false, true] {
            if full_seed {
                owner.batch_execute(SEED).await.unwrap();
                Message::seed(&owner, ALICE, Protection::Ordinary).await;
            } else {
                owner
                    .batch_execute(
                        "INSERT INTO domains(id,name,is_local) VALUES (9501001,'smtp5.test',true)",
                    )
                    .await
                    .unwrap();
            }
            for _ in 0..2 {
                owner.batch_execute(CLEANUP).await.unwrap();
                let gone: bool = owner
                    .query_typed_one(
                        "SELECT NOT EXISTS (SELECT FROM domains WHERE id=9501001)",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
                assert!(gone);
                assert_eq!(other.snapshot(&owner).await, before);
            }
        }
    })
    .await;
}

async fn refused(protection: Protection) {
    in_clone(move |config, owner| async move {
        owner.batch_execute(SEED).await.unwrap();
        let companion = Message::seed(&owner, BOB, Protection::Ordinary).await;
        let target = Message::seed(&owner, ALICE, protection).await;
        let ordinary = companion.snapshot(&owner).await;
        let protected = target.snapshot(&owner).await;
        let before = policies(&owner).await;

        // A sequence survives rollback. Distinguish a real expiry followed by
        // refusal from a DELETE that simply hit Bob's unchanged default tag.
        owner
            .batch_execute(
                "CREATE SEQUENCE public.smtp5_expiries;
                 CREATE FUNCTION public.smtp5_observe_expiry() RETURNS trigger LANGUAGE plpgsql AS $$
                 BEGIN
                   IF NEW.expires_at IS NULL OR NEW.expires_at >= now() OR NOT EXISTS (
                     SELECT FROM public.messages m WHERE m.mailbox_id=9501022
                       AND (m.id,m.received_at)=(NEW.message_id,NEW.received_at)
                   ) THEN
                     RAISE EXCEPTION 'Only the ordinary companion may expire';
                   END IF;
                   PERFORM nextval('public.smtp5_expiries');
                   RETURN NULL;
                 END $$;
                 CREATE TRIGGER smtp5_observe_expiry AFTER UPDATE OF expires_at
                   ON public.message_retention_tags FOR EACH ROW
                   EXECUTE FUNCTION public.smtp5_observe_expiry();",
            )
            .await
            .unwrap();
        let error = owner.batch_execute(CLEANUP).await.unwrap_err();
        assert_eq!(error.as_db_error().unwrap().code().code(), "BZ015");
        owner.batch_execute("ROLLBACK").await.unwrap();
        let observer = connect(&config).await;
        let expired_once: bool = observer
            .query_typed_one(
                "SELECT is_called AND last_value=1 FROM public.smtp5_expiries",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert!(expired_once, "expected one attempted companion expiry");
        assert_eq!(target.snapshot(&observer).await, protected);
        assert_eq!(companion.snapshot(&observer).await, ordinary);
        assert_eq!(policies(&observer).await, before);
    })
    .await;
}

#[tokio::test]
async fn held_message_preserves_primary_mailbox_and_uid() {
    refused(Protection::HeldOnly).await;
}

#[tokio::test]
async fn extended_deadline_rolls_back_default_expiry() {
    refused(Protection::Extended).await;
}

#[tokio::test]
async fn held_message_rolls_back_default_expiry() {
    refused(Protection::HeldWithDefault).await;
}

#[tokio::test]
async fn litigation_hold_rolls_back_default_expiry() {
    refused(Protection::Litigation).await;
}

#[tokio::test]
async fn indefinite_hold_rolls_back_default_expiry() {
    refused(Protection::Indefinite).await;
}

async fn identities(owner: &Client) -> i64 {
    let row = owner
        .query_typed_one(
            "SELECT a.id,
                    ARRAY(SELECT id FROM mailboxes WHERE domain_id=d.id ORDER BY id),
                    ARRAY(SELECT id FROM users WHERE domain_id=d.id ORDER BY id)
               FROM domains d JOIN aliases a ON a.domain_id=d.id
              WHERE d.id=9501001 AND d.name='smtp5.test'
                AND a.mailbox_id=9501021 AND a.email='alias@smtp5.test'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, Vec<i64>>(1), [9501021, 9501022, 9501023]);
    assert_eq!(
        row.get::<_, Vec<i64>>(2),
        [9501011, 9501012, 9501013, 9501014, 9501015]
    );
    row.get(0)
}

#[tokio::test]
async fn domain_fk_rolls_back_identities_after_message_purge() {
    in_clone(|config, owner| async move {
        owner.batch_execute(SEED).await.unwrap();
        let message = Message::seed(&owner, ALICE, Protection::Ordinary).await;
        message.snapshot(&owner).await;
        owner
            .batch_execute(
                "INSERT INTO admin_role_groups(domain_scope,name,permissions)
                 VALUES (9501001,'smtp5-uid-blocker',ARRAY['sharing.manage'])",
            )
            .await
            .unwrap();
        let alias = identities(&owner).await;
        let error = owner.batch_execute(CLEANUP).await.unwrap_err();
        let cause = error.as_db_error().unwrap();
        assert_eq!(cause.code().code(), "23503");
        assert_eq!(
            cause.constraint(),
            Some("admin_role_groups_domain_scope_fkey")
        );
        owner.batch_execute("ROLLBACK").await.unwrap();
        let observer = connect(&config).await;
        assert_eq!(identities(&observer).await, alias);
        let remaining: i64 = observer
            .query_typed_one(
                "SELECT count(*) FROM messages WHERE mailbox_id BETWEEN 9501021 AND 9501023",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            remaining, 0,
            "message purge must commit before identity cleanup"
        );
    })
    .await;
}
