//! Exchange T06 (#16). Synthetic bind and timing observations exercise preflight
//! only. The database cases check the durable boundary in rolled-back
//! transactions. These fixtures do not measure a live directory or client deployment.

use serde_json::json;
use setjoin_authz::{
    kerberos::{validate_principal, KerberosError},
    scope_token_binding_guard::{
        Binding, Denied, GrantStatus, ProofBinding, ScopeToken, ScopeTokenBindingGuard,
    },
};
use setjoin_conformance::harness::{BoxError, Db};
use setjoin_directory_sync::{
    ad::{guid_from_string, guid_to_string, AdClient, SrvResolver},
    ad_diff_planner::{
        plan_ad_diff, AdBatch, AdEntry, Change, Identity, ObjectGuid, SetjoinAccount,
    },
    ldap::{entry_disabled, new_uuid, ClientError},
};
use std::{future::Future, pin::Pin};

const GUID: ObjectGuid = [
    0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
const GRANT: Binding<'static> = Binding {
    tenant_id: 11,
    subject_id: 42,
    generation: 3,
    issuer: "https://issuer.example.org",
    audience: "exchange",
};
const PROOF: ProofBinding = ProofBinding::Dpop([5; 32]);
const READ: &[&str] = &["mail.read"];
const SESSION: ScopeToken<'static> = ScopeToken {
    binding: GRANT,
    confirmation: Some(PROOF),
    scopes: READ,
    nbf: 100,
    exp: 200,
};

// The controller records the authenticated user's objectGUID independently
// of the session owner. Discovery and service binds supply no user proof.
#[derive(Clone, Copy)]
struct Login<'a> {
    user_bind: Option<&'a str>,
    issued_to: Option<ObjectGuid>,
    local_password_attempted: Option<bool>,
}

impl Login<'_> {
    fn preflight(self) -> Result<ScopeTokenBindingGuard<'static>, Denied> {
        if self.local_password_attempted != Some(false)
            || self.user_bind.and_then(guid_from_string) != Some(GUID)
            || self.issued_to != Some(GUID)
        {
            return Err(Denied);
        }
        ScopeTokenBindingGuard::new(GRANT, PROOF, READ, 0)
    }

    // Even an unsuccessful local attempt invalidates outage evidence.
    fn confirms_outage_denial(self, error: &ClientError) -> bool {
        matches!(error, ClientError::Connect(_))
            && self.user_bind.is_none()
            && self.issued_to.is_none()
            && self.local_password_attempted == Some(false)
    }
}

#[test]
fn login_requires_a_matching_user_bind_and_explicit_absence_of_local_fallback() {
    let login = Login {
        user_bind: Some("00112233-4455-6677-8899-aabbccddeeff"),
        issued_to: Some(GUID),
        local_password_attempted: Some(false),
    };
    let mut guard = login.preflight().expect("matching AD login observations");
    assert_eq!(
        guard.authorize(GrantStatus::Active(GRANT), &SESSION, Some(PROOF), READ, 100),
        Ok(())
    );
    let other = guid_to_string(&[8; 16]);
    for invalid in [
        Login {
            user_bind: None,
            ..login
        },
        Login {
            user_bind: Some("invalid"),
            ..login
        },
        Login {
            user_bind: Some(&other),
            ..login
        },
        Login {
            issued_to: None,
            ..login
        },
        Login {
            issued_to: Some([8; 16]),
            ..login
        },
        Login {
            local_password_attempted: Some(true),
            ..login
        },
        Login {
            local_password_attempted: None,
            ..login
        },
    ] {
        assert!(matches!(invalid.preflight(), Err(Denied)));
    }
}

struct Discovery(Result<Vec<String>, String>);

impl SrvResolver for Discovery {
    fn lookup<'a>(
        &'a self,
        domain: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>> {
        assert_eq!(domain, "example.org");
        Box::pin(std::future::ready(self.0.clone()))
    }
}

#[tokio::test]
async fn blank_ad_hosts_are_rejected_before_connecting() {
    for target in ["", " ", "."] {
        let discovery = Discovery(Ok(vec!["dc.example.org.".into(), target.into()]));
        assert!(AdClient::new("example.org", "", "", "", &discovery)
            .await
            .is_err());
    }
    let empty = Discovery(Ok(vec![]));
    assert!(AdClient::new("example.org", "", "", " \t", &empty)
        .await
        .is_err());
}

#[tokio::test]
async fn outage_refuses_new_login_and_unverified_grant_use() {
    let failed = Discovery(Err("unavailable".into()));
    let error = AdClient::new("example.org", "", "", "", &failed)
        .await
        .unwrap_err();
    assert!(error.contains("SRV lookup for _ldap._tcp.example.org: unavailable"));

    let empty = Discovery(Ok(vec![]));
    let client = AdClient::new("example.org", "", "", "", &empty)
        .await
        .unwrap();
    assert!(client.hosts().is_empty());
    let Err(error) = client.connect().await else {
        panic!("empty discovery connected");
    };

    let outage = Login {
        user_bind: None,
        issued_to: None,
        local_password_attempted: Some(false),
    };
    assert!(outage.confirms_outage_denial(&error));
    assert!(outage.preflight().is_err());
    for invalid in [
        Login {
            issued_to: Some(GUID),
            ..outage
        },
        Login {
            local_password_attempted: Some(true),
            ..outage
        },
        Login {
            local_password_attempted: None,
            ..outage
        },
    ] {
        assert!(!invalid.confirms_outage_denial(&error));
    }

    let mut guard = ScopeTokenBindingGuard::new(GRANT, PROOF, READ, 0).unwrap();
    let mut probe = |status, now| guard.authorize(status, &SESSION, Some(PROOF), READ, now);
    assert_eq!(probe(GrantStatus::Active(GRANT), 100), Ok(()));
    assert_eq!(probe(GrantStatus::Unavailable, 101), Err(Denied));
    assert_eq!(probe(GrantStatus::Active(GRANT), 102), Ok(()));
    assert_eq!(probe(GrantStatus::Active(GRANT), SESSION.exp), Err(Denied));
}

fn disable_target(user: i64, guid: ObjectGuid, principal: &str) -> (i64, ObjectGuid) {
    let current = SetjoinAccount {
        user_id: user,
        object_guid: Some(guid),
        identity: Identity {
            upn: Some(principal.into()),
            primary_smtp: principal.into(),
            proxy_addresses: vec![],
        },
        disabled: entry_disabled("", "", "512"),
        local_aliases: vec![],
    };
    let delta = AdEntry {
        object_guid: guid,
        identity: current.identity.clone(),
        disabled: entry_disabled("", "", "514"),
    };
    let batch = AdBatch::Incremental {
        upserts: &[delta],
        deleted: &[],
    };
    let plan = plan_ad_diff(&[current], batch, 100).expect("bounded AD disable");
    let [Change::Disable {
        user_id,
        object_guid,
    }] = plan.as_slice()
    else {
        panic!("expected exactly one AD disable");
    };
    assert_eq!((*user_id, *object_guid), (user, guid));
    (*user_id, *object_guid)
}

// A synthetic observation budget, in seconds from detection through enforcement.
// Natural expiry cannot demonstrate revocation. Check the same still-valid
// grant with an independent control and with stale authority after enforcement.
fn check_propagation(detected: i64, propagated: i64, enforced: i64) -> Result<(), Denied> {
    const BUDGET: i64 = 30;
    if detected < SESSION.nbf
        || propagated < detected
        || enforced < propagated
        || enforced.checked_sub(detected).ok_or(Denied)? > BUDGET
    {
        return Err(Denied);
    }
    let (subject_id, _) = disable_target(GRANT.subject_id, GUID, "member@example.org");
    let revoked = Binding {
        subject_id,
        ..GRANT
    };
    let mut control = ScopeTokenBindingGuard::new(GRANT, PROOF, READ, 0)?;
    let mut target = ScopeTokenBindingGuard::new(GRANT, PROOF, READ, 0)?;
    target.revoke(Binding {
        tenant_id: 12,
        ..revoked
    });
    let mut probe = |status, now| target.authorize(status, &SESSION, Some(PROOF), READ, now);
    probe(GrantStatus::Active(GRANT), SESSION.nbf)?;
    assert_eq!(probe(GrantStatus::Unavailable, detected), Err(Denied));
    assert_eq!(
        probe(GrantStatus::Revoked(revoked), propagated),
        Err(Denied)
    );
    control.authorize(
        GrantStatus::Active(GRANT),
        &SESSION,
        Some(PROOF),
        READ,
        enforced,
    )?;
    assert_eq!(probe(GrantStatus::Active(GRANT), enforced), Err(Denied));
    Ok(())
}

#[test]
fn propagation_budget_includes_both_stages_and_excludes_expiry() {
    assert_eq!(check_propagation(110, 110, 110), Ok(()));
    assert_eq!(check_propagation(110, 125, 140), Ok(()));
    assert_eq!(check_propagation(110, 125, 141), Err(Denied));
    assert_eq!(check_propagation(110, 109, 110), Err(Denied));
    assert_eq!(check_propagation(110, 115, 114), Err(Denied));
    assert_eq!(check_propagation(170, 180, 199), Ok(()));
    assert_eq!(check_propagation(170, 180, 200), Err(Denied));
}

#[path = "exchange_t06_ad_staging.rs"]
mod staging;

const BEGIN: &str = "SELECT (identity_source_batch_begin(
    $1,$2,$3::text::uuid,jsonb_build_object('usn',$4::text),$5::text::jsonb,$6::text::uuid
)->>'entries')::int";
const APPLY: &str = "SELECT result->>'state', (result->>'userId')::bigint,
    (result->>'replayed')::boolean
    FROM identity_source_entry_apply($1,$2,$3::text::uuid,$4) AS result";
const FINISH: &str = "SELECT (identity_source_batch_finish(
    $1,$2,$3::text::uuid,0,$4::text::uuid
)->>'cursorAdvanced')::boolean";
// Request only the refresh proposal. Never rotate or return token material.
const REFRESH: &str = "SELECT rust_identity_refresh(
    user_id,token_hash,family_id::text,NULL,NULL,0,NULL
)->>'status' FROM oauth_tokens WHERE user_id=$1 AND token_type='refresh'";

#[tokio::test]
async fn ad_disable_fences_login_and_refresh_before_cursor_advance() -> Result<(), BoxError> {
    let db = Db::for_case("exchange_t06_ad_revocation").expect("requires conformance database");
    let mut conn = db.connect().await?;
    let tx = conn.transaction().await?;
    let instance = new_uuid();
    let domain = format!("{instance}.example.org");
    let email = format!("member@{domain}");
    let principal = validate_principal(&email, &domain)?;
    assert_eq!(
        validate_principal(&email, "other.example.org"),
        Err(KerberosError::RealmMismatch)
    );
    tx.execute(
        "INSERT INTO domains(name,is_local) VALUES($1,true)",
        &[&domain],
    )
    .await?;
    let source = tx
        .query_one(
            "INSERT INTO identity_sources(source_key,display_name,kind,capabilities,state)
             SELECT $1,'T06 AD',kind,capabilities,'active' FROM identity_sources
             WHERE source_key='legacy:ad' RETURNING id,generation",
            &[&instance],
        )
        .await?;
    let id: i64 = source.get(0);
    let generation: i64 = source.get(1);
    assert!(tx
        .query_one(
            "SELECT identity_source_lease_acquire($1,$2,$3::text::uuid,45)",
            &[&id, &generation, &instance],
        )
        .await?
        .get::<_, bool>(0));

    let subject = new_uuid();
    let guid = guid_from_string(&subject).expect("AD objectGUID");
    let initial = new_uuid();
    let rows = json!([{
        "objectKey": subject, "immutableSubject": subject,
        "payload": {
            "operation":"upsert", "email":email, "upn":principal,
            "enabled":true, "cursorValue":"1"
        }
    }])
    .to_string();
    assert_eq!(
        tx.query_one(BEGIN, &[&id, &generation, &initial, &"1", &rows, &instance])
            .await?
            .get::<_, i32>(0),
        1
    );
    let created = tx
        .query_one(APPLY, &[&id, &generation, &initial, &subject])
        .await?;
    assert_eq!(created.get::<_, String>(0), "applied");
    let user: i64 = created.get(1);
    assert!(tx
        .query_one(FINISH, &[&id, &generation, &initial, &instance])
        .await?
        .get::<_, bool>(0));

    // A provisioned principal alone cannot supply a local password proof.
    let account = tx
        .query_one(
            "SELECT password_hash IS NULL FROM users WHERE id=$1 AND enabled
               AND krb5_principal=$2 AND ad_object_guid=$3::text::uuid AND sync_source='ad'",
            &[&user, &principal, &subject],
        )
        .await?;
    assert!(account.get::<_, bool>(0));
    let local_mint = tx
        .query_one(
            "SELECT rust_identity_login_mint(
                $1,NULL,digest(gen_random_uuid()::text,'sha256'),3600,gen_random_uuid())",
            &[&user],
        )
        .await?;
    assert!(!local_mint.get::<_, bool>(0));

    // Seed a still-live session and refresh anchor independently of login.
    let session = tx
        .query_one(
            "INSERT INTO sessions(user_id,auth_method,expires_at,ad_grace_until)
             VALUES($1,'kerberos',now()+interval '1 hour',now()+interval '5 minutes')
             RETURNING expires_at>now() AND ad_grace_until>now()",
            &[&user],
        )
        .await?;
    assert!(session.get::<_, bool>(0));
    tx.execute(
        "INSERT INTO oauth_tokens(user_id,token_hash,token_type,expires_at,family_id)
         VALUES($1,digest(gen_random_uuid()::text,'sha256'),'refresh',
                now()+interval '1 hour',gen_random_uuid())",
        &[&user],
    )
    .await?;
    assert_eq!(
        tx.query_one(REFRESH, &[&user]).await?.get::<_, String>(0),
        "mint"
    );

    let (_, object_guid) = disable_target(user, guid, &principal);
    let target = guid_to_string(&object_guid);
    let disable = new_uuid();
    let rows = json!([{
        "objectKey": target, "immutableSubject": target,
        "payload": {"operation":"disable","enabled":false,"cursorValue":"2"}
    }])
    .to_string();
    assert_eq!(
        tx.query_one(BEGIN, &[&id, &generation, &disable, &"2", &rows, &instance])
            .await?
            .get::<_, i32>(0),
        1
    );
    let applied = tx
        .query_one(APPLY, &[&id, &generation, &disable, &target])
        .await?;
    assert_eq!(applied.get::<_, String>(0), "applied");
    assert_eq!(applied.get::<_, i64>(1), user);

    // The very next statement must see all effects. Waiting for a worker tick
    // or letting the session expire would hide a gap in the reducer.
    let revocation_id = tx
        .query_one(
            "SELECT r.id FROM users u
             JOIN session_revocations r ON r.user_id=u.id AND r.scope='all'
             JOIN oauth_tokens t ON t.user_id=u.id AND t.token_type='refresh'
             JOIN identity_source_inbox i ON i.source_id=$2 AND i.batch_id=$3::text::uuid
                AND i.immutable_subject=$4 AND i.state='applied'
             WHERE u.id=$1 AND NOT u.enabled AND u.password_hash IS NULL
                AND NOT EXISTS (SELECT 1 FROM sessions WHERE user_id=u.id)
                AND r.reason='identity_source_disable' AND r.expires_at>now()
                AND t.issued_at<=r.not_before AND t.expires_at>now() AND t.revoked_at=i.applied_at",
            &[&user, &id, &disable, &target],
        )
        .await?
        .get::<_, i64>(0);
    assert_eq!(
        tx.query_one(REFRESH, &[&user]).await?.get::<_, String>(0),
        "denied"
    );
    // The durable check includes issuance exactly at the cutoff and refuses
    // missing issuance evidence. Project only the decision from the reducer.
    let probes = tx
        .query_one(
            "SELECT rust_identity_possession_read(user_id,
                    jsonb_build_object('iat',extract(epoch FROM not_before)))->>'status',
                rust_identity_possession_read(user_id,'{}'::jsonb)->>'status'
         FROM session_revocations WHERE user_id=$1 AND id=$2 AND scope='all'",
            &[&user, &revocation_id],
        )
        .await?;
    assert_eq!(probes.get::<_, String>(0), "revoked");
    assert_eq!(probes.get::<_, String>(1), "revoked");
    assert!(tx
        .query_one(FINISH, &[&id, &generation, &disable, &instance])
        .await?
        .get::<_, bool>(0));
    let replay = tx
        .query_one(APPLY, &[&id, &generation, &disable, &target])
        .await?;
    assert!(replay.get::<_, bool>(2));
    let retained = tx
        .query_one(
            "SELECT id FROM session_revocations WHERE user_id=$1 AND scope='all'",
            &[&user],
        )
        .await?;
    assert_eq!(retained.get::<_, i64>(0), revocation_id);
    let refusal = tx
        .query_one("SELECT identity_auth_local_mint_fence($1)", &[&user])
        .await
        .unwrap_err();
    assert_eq!(refusal.code().map(|code| code.code()), Some("BZ235"));
    tx.rollback().await?;
    Ok(())
}
