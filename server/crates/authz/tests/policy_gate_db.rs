//! Wave 1.4 (#542) live DB integration proofs under `setjoin_app` (`NOBYPASSRLS`)
//! + `FORCE RLS`:
//! 1. `GroupResolver` across all 3 namespaces (`user_group_members`,
//!    `directory_groups`/`directory_group_members`, `distribution_groups`/SCIM
//!    admin scope), `LISTEN group_membership_changed` invalidation (per-user &
//!    `user_id IS NULL` -> `all:true`), fail-closed `Unavailable`, bounded LRU
//!    cap, and non-blocking concurrent resolves.
//! 2. `MailboxAuthority` lattice for every `DelegatePermission` cell +
//!    immediate uncached revocation + `AdminPrincipal` mixed `(domain + global)`
//!    narrowest `enforced_domain_scope` + dormant JIT exclusion from BOTH
//!    `AdminPrincipal` AND CA (`policy/store.rs:71` regression!) +
//!    `dengbao.sod_mode` refusal + impersonation `act` refusal.
//! 3. Full 12-surface `ProtocolSurface` matrix (zero-DB stage 0 ordering,
//!    two-phase Kerberos `Negotiate`, constant-time dummy hash, live guest belt,
//!    revocation/CAE, `device_lockdown`, CA `block`/`step_up`, app entitlements,
//!    mailbox lifecycle, and `revalidate_push_session`).

/// Wave 2.1 (#548): `app_notify` writes `notify_intents` unconditionally.
/// Unit tests without a running `NotifyIntentDrain` worker use this macro to
/// flush queued `group_membership_changed` intents with `id > since_id` into
/// `pg_notify` without adding a direct `tokio-postgres` dev-dependency.
macro_rules! flush_group_membership_intents {
    ($owner:expr, $since_id:expr) => {{
        let rows = $owner
            .query(
                "WITH batch AS ( \
                   DELETE FROM public.notify_intents \
                    WHERE id IN ( \
                        SELECT id FROM public.notify_intents \
                         WHERE channel = 'group_membership_changed' AND id > $1 \
                         ORDER BY id \
                         FOR UPDATE SKIP LOCKED \
                    ) \
                    RETURNING id, payload \
                 ) \
                 SELECT id, payload FROM batch ORDER BY id",
                &[&$since_id],
            )
            .await
            .unwrap();
        let mut last_id: i64 = $since_id;
        for row in rows {
            last_id = row.get(0);
            let payload: String = row.get(1);
            $owner
                .execute(
                    "SELECT pg_notify('group_membership_changed', $1)",
                    &[&payload],
                )
                .await
                .unwrap();
        }
        last_id
    }};
}

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use hyper::{
    header::{HeaderName, HeaderValue},
    HeaderMap,
};
use serde_json::{json, Value};
use setjoin_authz::{
    auth_chain::Chain,
    basic::{self, Accept, GuestAppPasswords, PasswordCache, Policy, TotpAccountPassword, Verdict},
    groups::{CaGroupId, DirectoryGroupId, DistributionGroupId, GroupResolveError, GroupResolver},
    kerberos::{KerberosError, KerberosValidator},
    policy::eval::{Context as PolicyContext, Engine},
    policy_gate::{
        BoxFuture, DenylistView, EdgeLimiter, GateCredential, GateDenial, GateRequest,
        GateThreatAction, GateThreatMeta, GuestAllowlist, PolicyGate, ProtocolSurface,
        ThreatAdapter,
    },
    principals::{MailboxAuthority, PrincipalError, TxFactory},
    token::KeySource,
};
use setjoin_conformance::{fixture, harness::Db};
use setjoin_contracts::ids::MailboxId;
use setjoin_pg::AppPool;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const ISSUER: &str = "https://auth.policy-gate-542.test";
const JWT_SECRET: &[u8] = b"policy-gate-542-hs256-test-secret-key-32b!";
const ATT_SECRET: &[u8] = b"policy-gate-542-attachment-secret-key-32b!";

struct StaticKeys {
    profile: setjoin_authz::profile_jwt::ProfileKeys,
    es256_kp: Arc<ring::signature::EcdsaKeyPair>,
    es256_vk: setjoin_authz::es256::VerifyingKey,
}

impl StaticKeys {
    fn new() -> Self {
        use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
        static KEYPAIR: std::sync::OnceLock<(
            Arc<EcdsaKeyPair>,
            setjoin_authz::es256::VerifyingKey,
        )> = std::sync::OnceLock::new();
        let (es256_kp, es256_vk) = KEYPAIR
            .get_or_init(|| {
                let rng = ring::rand::SystemRandom::new();
                let pkcs8 =
                    EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
                let kp = EcdsaKeyPair::from_pkcs8(
                    &ECDSA_P256_SHA256_FIXED_SIGNING,
                    pkcs8.as_ref(),
                    &rng,
                )
                .unwrap();
                let vk = setjoin_authz::es256::VerifyingKey::from_sec1(kp.public_key().as_ref())
                    .unwrap();
                (Arc::new(kp), vk)
            })
            .clone();
        Self {
            profile: setjoin_authz::profile_jwt::ProfileKeys::drive_native(JWT_SECRET),
            es256_kp,
            es256_vk,
        }
    }

    fn sign_es256(&self, claims: &Value) -> String {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"JWT","kid":"es256-test"}"#);
        let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
        let signing_input = format!("{header}.{payload}");
        let rng = ring::rand::SystemRandom::new();
        let sig = self.es256_kp.sign(&rng, signing_input.as_bytes()).unwrap();
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
        format!("{signing_input}.{sig_b64}")
    }
}

impl KeySource for StaticKeys {
    async fn key(&self, kid: &str) -> Option<setjoin_authz::es256::VerifyingKey> {
        (kid == "es256-test").then_some(self.es256_vk)
    }
    fn profile_keys(&self) -> Option<&setjoin_authz::profile_jwt::ProfileKeys> {
        Some(&self.profile)
    }
}

fn sign_hs256(kid: &str, claims: &Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(json!({"alg":"HS256", "typ":"JWT", "kid":kid}).to_string());
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let signing_input = format!("{header}.{payload}");
    let mut mac = Hmac::<Sha256>::new_from_slice(JWT_SECRET).unwrap();
    mac.update(signing_input.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{signing_input}.{sig}")
}

const ATT_HEADER: &str = r#"{"alg":"HS256","typ":"JWT","kid":"mailserver-mail-attachment-1"}"#;

fn sign_attachment_token(secret: &[u8], claims: &Value) -> String {
    sign_attachment_raw(secret, ATT_HEADER, &claims.to_string())
}

fn sign_attachment_raw(secret: &[u8], header: &str, claims: &str) -> String {
    // Exact match with token::attachment: RFC 5869 salt="mailserver-mail-attachment-token-v1", no info
    let mut extract =
        Hmac::<Sha256>::new_from_slice(b"mailserver-mail-attachment-token-v1").unwrap();
    extract.update(secret);
    let prk = extract.finalize().into_bytes();
    let mut expand = Hmac::<Sha256>::new_from_slice(&prk).unwrap();
    expand.update(&[1]);
    let key = expand.finalize().into_bytes();
    let header = URL_SAFE_NO_PAD.encode(header);
    let payload = URL_SAFE_NO_PAD.encode(claims);
    let signing_input = format!("{header}.{payload}");
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).unwrap();
    mac.update(signing_input.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{signing_input}.{sig}")
}

#[test]
fn attachment_rejects_duplicate_header_and_claim_names() {
    let claims = json!({
        "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access",
        "scp": "mail-attachment", "uid": 42, "iat": 100, "exp": 400,
        "attachment": {"mailbox_id": 7}
    })
    .to_string();
    let accepts = |header: &str, payload: &str| {
        let token = sign_attachment_raw(ATT_SECRET, header, payload);
        setjoin_authz::runtime::Proof::attachment(&token, ISSUER, 200.0, &[ATT_SECRET]).is_some()
    };
    assert!(accepts(ATT_HEADER, &claims));
    let header = ATT_HEADER.replacen('{', r#"{"kid":"other","#, 1);
    assert!(!accepts(&header, &claims));
    let duplicate = claims.replacen('{', r#"{"e\u0078p":150,"#, 1);
    assert!(!accepts(ATT_HEADER, &duplicate));
    let nested = claims.replace(r#""mailbox_id":7"#, r#""mailbox_id":8,"mailbox_id":7"#);
    assert!(!accepts(ATT_HEADER, &nested));
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (k, v) in pairs {
        map.insert(
            HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    map
}

fn base_req<'a>(
    surface: ProtocolSurface,
    credential: GateCredential<'a>,
    hdrs: Option<&'a HeaderMap>,
) -> GateRequest<'a> {
    GateRequest {
        surface,
        credential,
        client_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        user_agent: "PolicyGateTest/1.0",
        scheme: "https",
        method: "GET",
        path: "/jmap",
        headers: hdrs,
        body: Some(&[]),
        tls_active: true,
        require_tls: false,
        production: true,
        allowed_origin_host: "",
        required_app: None,
        drive_path: false,
        now_secs: None,
    }
}

struct MockDenylist {
    loaded: AtomicBool,
    revoked_user: i64,
}
impl MockDenylist {
    fn warm() -> Arc<Self> {
        Arc::new(Self {
            loaded: AtomicBool::new(true),
            revoked_user: 0,
        })
    }
}
impl DenylistView for MockDenylist {
    fn loaded(&self) -> bool {
        self.loaded.load(Ordering::SeqCst)
    }
    fn is_revoked(&self, user_id: i64, _jti: &str, _family: &str, _issued_at: i64) -> bool {
        self.revoked_user > 0 && self.revoked_user == user_id
    }
}

struct CountingLimiter {
    allow: bool,
    calls: AtomicUsize,
}
impl EdgeLimiter for CountingLimiter {
    fn allow(&self, _ip: &str, _surface: ProtocolSurface) -> bool {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.allow
    }
}

struct MockAllowlist;
impl GuestAllowlist for MockAllowlist {
    fn allows(&self, method: &str, path: &str) -> bool {
        method == "GET" && path == "/api/guest/ping"
    }
}

struct MockKerberos(String);
impl KerberosValidator for MockKerberos {
    fn validate_spnego<'a>(
        &'a self,
        _token: &'a [u8],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<String, KerberosError>> + Send + 'a>,
    > {
        let p = self.0.clone();
        Box::pin(async move { Ok(p) })
    }
}

struct RecordingThreat {
    intercept_calls: AtomicUsize,
    lockout_calls: AtomicUsize,
    record_calls: AtomicUsize,
    lockout_reject: AtomicBool,
}
impl Default for RecordingThreat {
    fn default() -> Self {
        Self {
            intercept_calls: AtomicUsize::new(0),
            lockout_calls: AtomicUsize::new(0),
            record_calls: AtomicUsize::new(0),
            lockout_reject: AtomicBool::new(false),
        }
    }
}
impl ThreatAdapter for RecordingThreat {
    fn intercept<'a>(
        &'a self,
        meta: &'a GateThreatMeta,
    ) -> BoxFuture<'a, (GateThreatAction, Duration)> {
        self.intercept_calls.fetch_add(1, Ordering::SeqCst);
        assert!(
            meta.username.is_empty(),
            "Phase 1 Negotiate intercept must be IP-only (empty username)"
        );
        Box::pin(async { (GateThreatAction::Allow, Duration::ZERO) })
    }
    fn check_account_lockout<'a>(
        &'a self,
        meta: &'a GateThreatMeta,
    ) -> BoxFuture<'a, (GateThreatAction, Duration)> {
        self.lockout_calls.fetch_add(1, Ordering::SeqCst);
        assert!(
            !meta.username.is_empty(),
            "Phase 2 Negotiate lockout check must carry resolved username"
        );
        let action = if self.lockout_reject.load(Ordering::SeqCst) {
            GateThreatAction::Reject
        } else {
            GateThreatAction::Allow
        };
        Box::pin(async move { (action, Duration::ZERO) })
    }
    fn record_result<'a>(
        &'a self,
        _meta: &'a GateThreatMeta,
        _success: bool,
        _user_id: i64,
    ) -> BoxFuture<'a, ()> {
        self.record_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {})
    }
    fn record_ip_failure<'a>(&'a self, _meta: &'a GateThreatMeta) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
    fn evaluate_post_auth<'a>(
        &'a self,
        _meta: &'a mut GateThreatMeta,
    ) -> BoxFuture<'a, (GateThreatAction, String)> {
        Box::pin(async { (GateThreatAction::Allow, String::new()) })
    }
}

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// Observe the real listener without repopulating the cache while waiting.
// A missing subscription or notification must fail on the first attempt.
async fn wait_for_group_cache(resolver: &GroupResolver, expected: usize, phase: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while resolver.cached_len() != expected && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(resolver.cached_len(), expected, "{phase}");
}

#[tokio::test]
async fn group_resolver_all_three_namespaces_under_force_rls_and_listen_invalidation() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("pg542-group-resolver") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let app_dsn = db.app.as_deref().unwrap_or(&db.dsn);
    let app_pool = AppPool::from_dsn(app_dsn, 4).unwrap();

    let a1 = fixture::account(&owner, "grp542-a1").await.unwrap();
    let a2 = fixture::account(&owner, "grp542-a2").await.unwrap();
    let a3 = fixture::account(&owner, "grp542-a3").await.unwrap();

    let domain_id: i64 = owner
        .query_one("SELECT domain_id FROM users WHERE id = $1", &[&a1.user])
        .await
        .unwrap()
        .get(0);

    // Seed departments for dynamic directory group matching
    let dept_match: i64 = owner
        .query_one(
            "INSERT INTO departments(name, path, ldap_ou) VALUES('Eng542', '/eng542', 'ou=eng542') RETURNING id",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let dept_other: i64 = owner
        .query_one(
            "INSERT INTO departments(name, path, ldap_ou) VALUES('Sales542', '/sales542', 'ou=sales542') RETURNING id",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "UPDATE users SET department_id = $1 WHERE id = $2",
            &[&dept_match, &a1.user],
        )
        .await
        .unwrap();

    // 1. CA user_group_members (V045 FORCE RLS)
    let ca_gid: i64 = 954201;
    owner
        .execute(
            "INSERT INTO user_group_members(user_id, group_id) VALUES($1, $2)",
            &[&a1.user, &ca_gid],
        )
        .await
        .unwrap();

    // 2. Directory groups: static + matching dynamic + non-matching dynamic + active source + inactive source
    let dir_static: i64 = owner
        .query_one(
            "INSERT INTO directory_groups(domain_id, name, kind, state, visibility) \
             VALUES($1, 'static542', 'static', 'active', 'members') RETURNING id",
            &[&domain_id],
        )
        .await
        .unwrap()
        .get(0);
    let dir_dyn_ok: i64 = owner
        .query_one(
            "INSERT INTO directory_groups(domain_id, name, kind, state, visibility, dynamic_filter) \
             VALUES($1, 'dyn_ok_542', 'dynamic', 'active', 'members', $2::text::jsonb) RETURNING id",
            &[&domain_id, &format!(r#"{{"departmentId":{dept_match}}}"#)],
        )
        .await
        .unwrap()
        .get(0);
    let dir_dyn_no: i64 = owner
        .query_one(
            "INSERT INTO directory_groups(domain_id, name, kind, state, visibility, dynamic_filter) \
             VALUES($1, 'dyn_no_542', 'dynamic', 'active', 'members', $2::text::jsonb) RETURNING id",
            &[&domain_id, &format!(r#"{{"departmentId":{dept_other}}}"#)],
        )
        .await
        .unwrap()
        .get(0);
    let src_active: i64 = owner
        .query_one(
            "INSERT INTO identity_sources(source_key, display_name, kind, capabilities, state) \
             VALUES('src542-active', 'Src Active', 'scim', '{\"groups\":true}'::jsonb, 'active') RETURNING id",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let src_disabled: i64 = owner
        .query_one(
            "INSERT INTO identity_sources(source_key, display_name, kind, capabilities, state) \
             VALUES('src542-off', 'Src Off', 'scim', '{\"groups\":true}'::jsonb, 'paused') RETURNING id",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let dir_src_ok: i64 = owner
        .query_one(
            "INSERT INTO directory_groups(domain_id, source_id, external_anchor, name, kind, state, visibility) \
             VALUES($1, $2, 'anc-ok-542', 'src_ok_542', 'source', 'active', 'members') RETURNING id",
            &[&domain_id, &src_active],
        )
        .await
        .unwrap()
        .get(0);
    let dir_src_no: i64 = owner
        .query_one(
            "INSERT INTO directory_groups(domain_id, source_id, external_anchor, name, kind, state, visibility) \
             VALUES($1, $2, 'anc-no-542', 'src_no_542', 'source', 'active', 'members') RETURNING id",
            &[&domain_id, &src_disabled],
        )
        .await
        .unwrap()
        .get(0);
    for (gid, src_kind, anchor) in [
        (dir_static, "static", None),
        (dir_dyn_ok, "dynamic", None),
        (dir_dyn_no, "dynamic", None),
        (dir_src_ok, "source", Some("m-ok-542")),
        (dir_src_no, "source", Some("m-no-542")),
    ] {
        owner
            .execute(
                "INSERT INTO directory_group_members(group_id, user_id, membership_source, source_anchor) \
                 VALUES($1, $2, $3, $4)",
                &[&gid, &a1.user, &src_kind, &anchor],
            )
            .await
            .unwrap();
    }

    // 3. Distribution groups: normal, SCIM admin-scope, usable_as_admin_scope, dynamic-with-scim (NOT admin scope!)
    let mut dg_mailboxes = Vec::new();
    for slug in ["plain", "scim", "flag", "dyn"] {
        let mb: i64 = owner
            .query_one(
                "INSERT INTO mailboxes(user_id, domain_id, email, display_name, type, is_primary, enabled) \
                 VALUES(NULL, $1, $2, $3, 'personal', FALSE, TRUE) RETURNING id",
                &[&domain_id, &format!("dg-{slug}-542@test.example"), &slug],
            )
            .await
            .unwrap()
            .get(0);
        dg_mailboxes.push(mb);
    }
    let dg_plain: i64 = owner
        .query_one(
            "INSERT INTO distribution_groups(mailbox_id, is_dynamic, usable_as_admin_scope) \
             VALUES($1, FALSE, FALSE) RETURNING id",
            &[&dg_mailboxes[0]],
        )
        .await
        .unwrap()
        .get(0);
    let dg_scim: i64 = owner
        .query_one(
            "INSERT INTO distribution_groups(mailbox_id, is_dynamic, scim_external_id, scim_source_id, usable_as_admin_scope) \
             VALUES($1, FALSE, 'scim-ext-542', $2, FALSE) RETURNING id",
            &[&dg_mailboxes[1], &src_active],
        )
        .await
        .unwrap()
        .get(0);
    let dg_flag: i64 = owner
        .query_one(
            "INSERT INTO distribution_groups(mailbox_id, is_dynamic, usable_as_admin_scope) \
             VALUES($1, FALSE, TRUE) RETURNING id",
            &[&dg_mailboxes[2]],
        )
        .await
        .unwrap()
        .get(0);
    let dg_dyn_scim: i64 = owner
        .query_one(
            "INSERT INTO distribution_groups(mailbox_id, is_dynamic, scim_external_id, scim_source_id, usable_as_admin_scope) \
             VALUES($1, TRUE, 'scim-dyn-542', $2, TRUE) RETURNING id",
            &[&dg_mailboxes[3], &src_active],
        )
        .await
        .unwrap()
        .get(0);
    for dg in [dg_plain, dg_scim, dg_flag, dg_dyn_scim] {
        owner
            .execute(
                "INSERT INTO distribution_group_members(group_id, mailbox_id, source) VALUES($1, $2, 'manual')",
                &[&dg, &a1.mailbox],
            )
            .await
            .unwrap();
    }

    let resolver =
        Arc::new(GroupResolver::new(app_pool.clone()).with_limits(2, Duration::from_secs(60)));

    // Verify all 3 namespaces under setjoin_app FORCE RLS!
    let m = resolver.resolve(a1.user).await.unwrap();
    assert_eq!(m.ca_groups, vec![CaGroupId::new(ca_gid).unwrap()]);
    assert_eq!(
        m.directory_groups,
        vec![
            DirectoryGroupId::new(dir_static).unwrap(),
            DirectoryGroupId::new(dir_dyn_ok).unwrap(),
            DirectoryGroupId::new(dir_src_ok).unwrap(),
        ],
        "directory_groups must match directory_group_effective_member exactly"
    );
    assert_eq!(
        m.distribution_groups.len(),
        4,
        "all 4 distribution groups returned"
    );
    assert_eq!(
        m.admin_scope_groups,
        vec![
            DistributionGroupId::new(dg_scim).unwrap(),
            DistributionGroupId::new(dg_flag).unwrap(),
        ],
        "admin_scope_groups must exclude dynamic and plain groups"
    );

    // Regression proof for policy/store.rs:64 FORCE RLS zero-row bug:
    // Group-targeted CA block policy MUST fire under setjoin_app!
    owner
        .execute(
            "INSERT INTO conditional_access_policies(id, priority, name, state, scope_type, scope_target, conditions, actions) \
             VALUES(954290, -542, 'ca-group-rls-542', 'on', 'group', $1, '{}', '{\"action\":\"block\"}')",
            &[&ca_gid.to_string()],
        )
        .await
        .unwrap();
    let engine = Engine::with_group_resolver(app_pool.clone(), resolver.clone());
    let ca_res = engine
        .evaluate(PolicyContext {
            user_id: a1.user,
            ..Default::default()
        })
        .await;
    assert_eq!(
        ca_res.decision, "block",
        "group-targeted CA block policy must fire under setjoin_app FORCE RLS (fixes policy/store.rs:64)"
    );
    owner
        .execute(
            "DELETE FROM conditional_access_policies WHERE id = 954290",
            &[],
        )
        .await
        .unwrap();

    // Bounded LRU cap proof (capacity = 2 with 3 users).
    let _ = resolver.resolve(a2.user).await.unwrap();
    assert_eq!(resolver.cached_len(), 2);
    let _ = resolver.resolve(a3.user).await.unwrap();
    assert_eq!(
        resolver.cached_len(),
        2,
        "LRU cache must stay bounded at capacity=2"
    );

    // Concurrent non-blocking resolve proof (4 parallel tasks).
    resolver.invalidate_all();
    let (r1, r2, r3, r4) = tokio::join!(
        resolver.resolve(a1.user),
        resolver.resolve(a2.user),
        resolver.resolve(a3.user),
        resolver.resolve(a1.user),
    );
    assert!(r1.is_ok() && r2.is_ok() && r3.is_ok() && r4.is_ok());

    // Live LISTEN invalidation proof (per-user AND user_id IS NULL -> all:true).
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    // #887. The completed concurrent reads fill the two-entry LRU. The
    // listener clears it only after LISTEN succeeds (subscribe-before-refresh).
    assert_eq!(resolver.cached_len(), 2, "pre-subscription cache");
    let listen_task = tokio::spawn(resolver.clone().listen(db.direct.clone(), stop_rx));
    wait_for_group_cache(&resolver, 0, "initial LISTEN refresh").await;

    // Populate cache for a1 & a2
    assert_eq!(resolver.resolve(a1.user).await.unwrap().ca_groups.len(), 1);
    let unaffected = resolver.resolve(a2.user).await.unwrap();
    assert_eq!(unaffected.ca_groups.len(), 0);
    assert_eq!(resolver.cached_len(), 2);

    // Wave 2.1 (#548): app_notify unconditionally writes notify_intents; record
    // cursor before mutations and flush the emitted intents for ListenHub/LISTEN.
    let since_intent_id: i64 = owner
        .query_one(
            "SELECT COALESCE(MAX(id), 0)::bigint FROM public.notify_intents \
              WHERE channel = 'group_membership_changed'",
            &[],
        )
        .await
        .unwrap()
        .get(0);

    // Delete CA group membership -> V285 emits {"source":"user_group_members","user_id":a1.user}
    owner
        .execute(
            "DELETE FROM user_group_members WHERE user_id = $1 AND group_id = $2",
            &[&a1.user, &ca_gid],
        )
        .await
        .unwrap();
    let user_intent_id = flush_group_membership_intents!(&owner, since_intent_id);
    assert!(user_intent_id > since_intent_id, "no per-user intent");
    wait_for_group_cache(&resolver, 1, "per-user invalidation").await;
    assert!(
        Arc::ptr_eq(&unaffected, &resolver.resolve(a2.user).await.unwrap()),
        "the unrelated membership must remain cached"
    );
    assert_eq!(
        resolver.resolve(a1.user).await.unwrap().ca_groups.len(),
        0,
        "LISTEN user_id invalidation must clear cached CA group immediately"
    );

    // Group-wide invalidation (user_id IS NULL): soft-delete dir_static -> emits {"all":true} -> invalidate_all()
    assert_eq!(resolver.cached_len(), 2);
    owner
        .execute(
            "UPDATE directory_groups SET state = 'deleted' WHERE id = $1",
            &[&dir_static],
        )
        .await
        .unwrap();
    let global_intent_id = flush_group_membership_intents!(&owner, user_intent_id);
    assert!(global_intent_id > user_intent_id, "no group-wide intent");
    wait_for_group_cache(&resolver, 0, "group-wide invalidation").await;
    assert_eq!(
        resolver.cached_len(),
        0,
        "user_id IS NULL invalidation must call invalidate_all()"
    );
    let m_after = resolver.resolve(a1.user).await.unwrap();
    assert!(!m_after.has_directory_group(DirectoryGroupId::new(dir_static).unwrap()));

    assert!(stop_tx.send(()).is_ok(), "listener exited before shutdown");
    assert!(
        matches!(
            tokio::time::timeout(Duration::from_secs(5), listen_task).await,
            Ok(Ok(()))
        ),
        "group listener failed to stop cleanly"
    );

    // Fail-closed proof: unreachable DB returns Err(GroupResolveError::Unavailable), NEVER empty Vec!
    let bad_pool = AppPool::from_dsn(
        "postgres://mail@127.0.0.1:1/nonexistent?connect_timeout=1",
        1,
    )
    .unwrap();
    let bad_resolver = GroupResolver::new(bad_pool);
    let err = bad_resolver.resolve(a1.user).await.unwrap_err();
    assert!(
        matches!(err, GroupResolveError::Unavailable(_)),
        "DB error must fail closed with Unavailable, got {err:?}"
    );

    // Cleanup
    owner
        .execute(
            "DELETE FROM distribution_groups WHERE id = ANY($1::bigint[])",
            &[&vec![dg_plain, dg_scim, dg_flag, dg_dyn_scim]],
        )
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM mailboxes WHERE id = ANY($1::bigint[])",
            &[&dg_mailboxes],
        )
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM directory_group_members WHERE group_id = ANY($1::bigint[])",
            &[&vec![
                dir_static, dir_dyn_ok, dir_dyn_no, dir_src_ok, dir_src_no,
            ]],
        )
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM directory_groups WHERE id = ANY($1::bigint[])",
            &[&vec![
                dir_static, dir_dyn_ok, dir_dyn_no, dir_src_ok, dir_src_no,
            ]],
        )
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM identity_sources WHERE id = ANY($1::bigint[])",
            &[&vec![src_active, src_disabled]],
        )
        .await
        .unwrap();
    owner
        .execute(
            "UPDATE users SET department_id = NULL WHERE id = $1",
            &[&a1.user],
        )
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM departments WHERE id = ANY($1::bigint[])",
            &[&vec![dept_match, dept_other]],
        )
        .await
        .unwrap();
    for a in [&a1, &a2, &a3] {
        fixture::remove(&owner, a).await.unwrap();
    }
}

#[tokio::test]
async fn principals_mailbox_lattice_revocation_and_admin_narrowest_scope_jit_sod() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("pg542-principals") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let app_dsn = db.app.as_deref().unwrap_or(&db.dsn);
    let app_pool = AppPool::from_dsn(app_dsn, 4).unwrap();
    let factory = TxFactory::new(app_pool.clone());
    let static_keys = Arc::new(StaticKeys::new());
    let gate = PolicyGate::new(app_pool.clone(), static_keys.clone(), ISSUER)
        .with_denylist(MockDenylist::warm());

    let alice = fixture::account(&owner, "pr542-alice").await.unwrap();
    let bob = fixture::account(&owner, "pr542-bob").await.unwrap();
    let admin = fixture::account(&owner, "pr542-admin").await.unwrap();

    let now = now_unix();
    let jwt_for = |uid: i64, act: Option<i64>| {
        let mut c = json!({
            "iss": ISSUER,
            "aud": "mailserver-gateway",
            "typ": "access",
            "uid": uid,
            "email": format!("u{uid}@test.example"),
            "iat": now - 5,
            "exp": now + 300,
        });
        if let Some(a) = act {
            c["act"] = json!(a);
        }
        static_keys.sign_es256(&c)
    };

    // 1. MailboxAuthority lattice for Owner + all 5 DelegatePermission cells
    let alice_tok = jwt_for(alice.user, None);
    let alice_adm = gate
        .admit(&base_req(
            ProtocolSurface::Http,
            GateCredential::Jwt {
                token: &alice_tok,
                from_cookie: false,
            },
            None,
        ))
        .await
        .unwrap();
    let owner_p = alice_adm
        .mint_mailbox(&factory, MailboxId::new(alice.mailbox).unwrap())
        .await
        .unwrap();
    assert_eq!(owner_p.authority(), &MailboxAuthority::Owner);
    assert!(owner_p.require_owner().is_ok());
    assert!(owner_p.require_mutate().is_ok());
    assert!(owner_p.require_collaborate().is_ok());
    // Prove TxFactory actually opens MailboxTx<ReadOnly> from ReadCapability!
    let mut ro_tx = factory
        .begin_mailbox_read(&owner_p.require_read().unwrap())
        .await
        .unwrap();
    let rows = ro_tx
        .query(
            "SELECT current_setting('app.current_mailbox_id', true)",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows[0].get::<_, String>(0), alice.mailbox.to_string());
    ro_tx.finish().await.unwrap();

    let bob_tok = jwt_for(bob.user, None);
    let bob_adm = gate
        .admit(&base_req(
            ProtocolSurface::Http,
            GateCredential::Jwt {
                token: &bob_tok,
                from_cookie: false,
            },
            None,
        ))
        .await
        .unwrap();
    let target_mb = MailboxId::new(alice.mailbox).unwrap();
    // Without delegation -> Forbidden
    assert!(matches!(
        bob_adm.mint_mailbox(&factory, target_mb).await,
        Err(PrincipalError::Forbidden(_))
    ));

    for (perm_str, want_read, want_mutate, want_submit, want_send_as, want_collaborate, want_cal) in [
        ("full_access", true, true, false, false, true, true),
        ("send_as", false, false, true, true, true, false),
        ("send_on_behalf", false, false, true, false, true, false),
        ("read", true, false, false, false, false, false),
        ("manage_calendar", false, false, false, false, false, true),
    ] {
        owner
            .execute(
                "DELETE FROM mailbox_delegates WHERE mailbox_id = $1 AND user_id = $2",
                &[&alice.mailbox, &bob.user],
            )
            .await
            .unwrap();
        owner
            .execute(
                "INSERT INTO mailbox_delegates(mailbox_id, user_id, permission, granted_by) VALUES($1, $2, $3, $4)",
                &[&alice.mailbox, &bob.user, &perm_str, &alice.user],
            )
            .await
            .unwrap();
        let p = bob_adm.mint_mailbox(&factory, target_mb).await.unwrap();
        assert!(p.require_owner().is_err(), "{perm_str} is never owner");
        assert_eq!(p.require_read().is_ok(), want_read, "{perm_str} read");
        assert_eq!(p.require_mutate().is_ok(), want_mutate, "{perm_str} mutate");
        assert_eq!(p.require_submit().is_ok(), want_submit, "{perm_str} submit");
        if want_submit {
            let metadata = p.require_submit().unwrap().metadata_read();
            assert!(factory.begin_mailbox_read(&metadata).await.is_err());
            assert!(factory
                .begin_mailbox_read_repeatable(&metadata)
                .await
                .is_err());
        }
        assert_eq!(
            p.require_send_as().is_ok(),
            want_send_as,
            "{perm_str} send_as"
        );
        assert_eq!(
            p.require_collaborate().is_ok(),
            want_collaborate,
            "{perm_str} collaborate"
        );
        assert_eq!(
            p.require_manage_calendar().is_ok(),
            want_cal,
            "{perm_str} manage_calendar"
        );
    }

    // Immediate uncached revocation proof
    owner
        .execute(
            "DELETE FROM mailbox_delegates WHERE mailbox_id = $1 AND user_id = $2",
            &[&alice.mailbox, &bob.user],
        )
        .await
        .unwrap();
    assert!(matches!(
        bob_adm.mint_mailbox(&factory, target_mb).await,
        Err(PrincipalError::Forbidden(_))
    ));

    // Shared mailbox (mailboxes.user_id IS NULL) delegation proof:
    // Must decode NULL owner cleanly and enforce mailbox_delegates without crashing.
    let shared_domain_id: i64 = owner
        .query_one("SELECT domain_id FROM users WHERE id = $1", &[&alice.user])
        .await
        .unwrap()
        .get(0);
    let shared_mb_id: i64 = owner
        .query_one(
            "INSERT INTO mailboxes(user_id, domain_id, email, display_name, type, is_primary, enabled) \
             VALUES(NULL, $1, 'shared-542@test.example', 'Shared 542', 'personal', FALSE, TRUE) RETURNING id",
            &[&shared_domain_id],
        )
        .await
        .unwrap()
        .get(0);
    let shared_mb = MailboxId::new(shared_mb_id).unwrap();
    assert!(matches!(
        bob_adm.mint_mailbox(&factory, shared_mb).await,
        Err(PrincipalError::Forbidden(_))
    ));
    owner
        .execute(
            "INSERT INTO mailbox_delegates(mailbox_id, user_id, permission, granted_by) VALUES($1, $2, 'full_access', $3)",
            &[&shared_mb_id, &bob.user, &alice.user],
        )
        .await
        .unwrap();
    let shared_p = bob_adm.mint_mailbox(&factory, shared_mb).await.unwrap();
    assert!(shared_p.require_owner().is_err());
    assert!(shared_p.require_read().is_ok());
    assert!(shared_p.require_mutate().is_ok());
    assert!(shared_p.require_collaborate().is_ok());
    assert!(shared_p.require_submit().is_err());
    assert!(shared_p.require_send_as().is_err());
    let mut shared_tx = factory
        .begin_mailbox_read(&shared_p.require_read().unwrap())
        .await
        .unwrap();
    let shared_rows = shared_tx
        .query(
            "SELECT current_setting('app.current_mailbox_id', true)",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(shared_rows[0].get::<_, String>(0), shared_mb_id.to_string());
    shared_tx.finish().await.unwrap();
    owner
        .execute(
            "DELETE FROM mailbox_delegates WHERE mailbox_id = $1",
            &[&shared_mb_id],
        )
        .await
        .unwrap();
    owner
        .execute("DELETE FROM mailboxes WHERE id = $1", &[&shared_mb_id])
        .await
        .unwrap();

    // Mailbox lifecycle blocked proof
    owner
        .execute(
            "UPDATE mailboxes SET enabled = FALSE WHERE id = $1",
            &[&alice.mailbox],
        )
        .await
        .unwrap();
    assert_eq!(
        alice_adm.mint_mailbox(&factory, target_mb).await,
        Err(PrincipalError::MailboxBlocked)
    );
    owner
        .execute(
            "UPDATE mailboxes SET enabled = TRUE WHERE id = $1",
            &[&alice.mailbox],
        )
        .await
        .unwrap();

    // 2. AdminPrincipal: narrowest enforced_domain_scope with mixed (domain + global) roles,
    //    dormant JIT exclusion from BOTH AdminPrincipal AND CA (policy/store.rs:71 regression!),
    //    dengbao.sod_mode refusal, and impersonation `act` refusal.
    let domain_id: i64 = owner
        .query_one("SELECT domain_id FROM users WHERE id = $1", &[&admin.user])
        .await
        .unwrap()
        .get(0);
    let role_dom: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name, permissions, domain_scope, sod_class) \
             VALUES('rg542_dom', ARRAY['users.read','users.create'], $1, 'system') RETURNING id",
            &[&domain_id],
        )
        .await
        .unwrap()
        .get(0);
    let role_glob: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name, permissions, domain_scope, sod_class) \
             VALUES('rg542_glob', ARRAY['domains.read'], NULL, 'system') RETURNING id",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let role_jit: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name, permissions, domain_scope, sod_class) \
             VALUES('rg542_jit', ARRAY['backup.write'], NULL, 'system') RETURNING id",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let role_audit: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name, permissions, domain_scope, sod_class) \
             VALUES('rg542_audit', ARRAY['audit.read'], NULL, 'audit') RETURNING id",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let role_unclass: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name, permissions, domain_scope, sod_class) \
             VALUES('rg542_unclass', ARRAY['users.read'], NULL, NULL) RETURNING id",
            &[],
        )
        .await
        .unwrap()
        .get(0);

    // Save rbac.jit and dengbao.sod_mode toggles
    let saved_jit: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'rbac.jit'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));
    let saved_sod: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'dengbao.sod_mode'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));
    owner
        .execute(
            "INSERT INTO feature_toggles(key, enabled) VALUES('rbac.jit', TRUE) \
             ON CONFLICT(key) DO UPDATE SET enabled = TRUE",
            &[],
        )
        .await
        .unwrap();
    owner
        .execute(
            "INSERT INTO feature_toggles(key, enabled) VALUES('dengbao.sod_mode', FALSE) \
             ON CONFLICT(key) DO UPDATE SET enabled = FALSE",
            &[],
        )
        .await
        .unwrap();

    // Assign mixed (domain-scoped + global) active roles + 1 dormant JIT role
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id, role_group_id, eligible, activated_until) \
             VALUES ($1, $2, FALSE, NULL), ($1, $3, FALSE, NULL), ($1, $4, TRUE, NULL)",
            &[&admin.user, &role_dom, &role_glob, &role_jit],
        )
        .await
        .unwrap();

    // Impersonated token (`act` claim) MUST be refused on AdminPrincipal!
    let imp_tok = jwt_for(admin.user, Some(alice.user));
    let imp_adm = gate
        .admit(&base_req(
            ProtocolSurface::Http,
            GateCredential::Jwt {
                token: &imp_tok,
                from_cookie: false,
            },
            None,
        ))
        .await
        .unwrap();
    assert_eq!(
        imp_adm.mint_admin(&factory).await,
        Err(PrincipalError::ImpersonationRefused)
    );

    // Real admin token
    let adm_tok = jwt_for(admin.user, None);
    let adm = gate
        .admit(&base_req(
            ProtocolSurface::Http,
            GateCredential::Jwt {
                token: &adm_tok,
                from_cookie: false,
            },
            None,
        ))
        .await
        .unwrap();
    let ap = adm.mint_admin(&factory).await.unwrap();
    assert_eq!(
        ap.enforced_domain_scope(),
        Some(domain_id),
        "mixed (domain + global) MUST keep narrowest non-NULL enforced_domain_scope (zero widening!)"
    );
    assert_eq!(
        ap.broadest_scope(),
        None,
        "broadest_scope reflects global reach for target-protection only"
    );
    assert!(ap.has_permission("users.create"));
    assert!(ap.has_permission("domains.read"));
    assert!(ap.global_any(&["domains.read"]));
    assert!(!ap.global_any(&["users.create"]));
    assert!(
        !ap.has_permission("backup.write"),
        "dormant JIT role must be excluded from AdminPrincipal"
    );
    assert!(ap.refused_for_scope(&["audit.read"]));

    // Regression proof for policy/store.rs:71 dormant JIT bug in CA:
    // A role-targeted CA block policy on role_jit MUST NOT fire while role_jit is dormant!
    owner
        .execute(
            "INSERT INTO conditional_access_policies(id, priority, name, state, scope_type, scope_target, conditions, actions) \
             VALUES(954291, -541, 'ca-jit-role-542', 'on', 'role', $1, '{}', '{\"action\":\"block\"}')",
            &[&role_jit.to_string()],
        )
        .await
        .unwrap();
    let ca_engine = Engine::new(factory.app_pool().clone());
    let dormant_res = ca_engine
        .evaluate(PolicyContext {
            user_id: admin.user,
            ..Default::default()
        })
        .await;
    assert_eq!(
        dormant_res.decision, "allow",
        "dormant JIT role must NOT trigger role-scoped CA policy (fixes policy/store.rs:71)"
    );
    // Once activated, CA MUST see the role and block!
    owner
        .execute(
            "UPDATE admin_role_assignments SET activated_until = now() + interval '10 minutes' \
             WHERE user_id = $1 AND role_group_id = $2",
            &[&admin.user, &role_jit],
        )
        .await
        .unwrap();
    ca_engine.invalidate_user_scope(admin.user).await;
    let active_res = ca_engine
        .evaluate(PolicyContext {
            user_id: admin.user,
            ..Default::default()
        })
        .await;
    assert_eq!(
        active_res.decision, "block",
        "activated JIT role must trigger role-scoped CA policy"
    );
    owner
        .execute(
            "DELETE FROM conditional_access_policies WHERE id = 954291",
            &[],
        )
        .await
        .unwrap();

    // dengbao.sod_mode enforcement proof:
    // Clean single-class ('system') roles succeed when sod_mode = true
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key = 'dengbao.sod_mode'",
            &[],
        )
        .await
        .unwrap();
    let ap_sod_ok = adm.mint_admin(&factory).await.unwrap();
    assert!(ap_sod_ok.sod_enforced());
    assert_eq!(
        ap_sod_ok.active_sod_classes(),
        &BTreeSet::from(["system".to_owned()])
    );

    // Adding an unclassified role (sod_class IS NULL) must fail closed!
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id, role_group_id) VALUES($1, $2)",
            &[&admin.user, &role_unclass],
        )
        .await
        .unwrap();
    assert_eq!(
        adm.mint_admin(&factory).await,
        Err(PrincipalError::SodViolation("unclassified_role"))
    );
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id = $1 AND role_group_id = $2",
            &[&admin.user, &role_unclass],
        )
        .await
        .unwrap();

    // Adding a second SoD class ('audit' alongside 'system') must fail closed as cross_class!
    // Insert while sod_mode = FALSE (so DB trg_sod_exclusion permits the seed row),
    // then flip sod_mode = TRUE and assert AdminPrincipal catches cross_class unconditionally.
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = FALSE WHERE key = 'dengbao.sod_mode'",
            &[],
        )
        .await
        .unwrap();
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id, role_group_id) VALUES($1, $2)",
            &[&admin.user, &role_audit],
        )
        .await
        .unwrap();
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key = 'dengbao.sod_mode'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        adm.mint_admin(&factory).await,
        Err(PrincipalError::SodViolation("cross_class"))
    );

    // AdminPrincipal fail-closed Unavailable on unreachable pool (zero JWT fallback):
    let dead_pool = AppPool::from_dsn("postgres://setjoin_app@127.0.0.1:1/nope", 1).unwrap();
    let dead_factory = TxFactory::new(dead_pool);
    assert!(
        matches!(
            adm.mint_admin(&dead_factory).await,
            Err(PrincipalError::Unavailable(_))
        ),
        "AdminPrincipal must fail closed with Unavailable on DB outage"
    );

    // Restore toggles and clean up
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id = $1",
            &[&admin.user],
        )
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM admin_role_groups WHERE id = ANY($1::bigint[])",
            &[&vec![
                role_dom,
                role_glob,
                role_jit,
                role_audit,
                role_unclass,
            ]],
        )
        .await
        .unwrap();
    if let Some(v) = saved_jit {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled = $1 WHERE key = 'rbac.jit'",
                &[&v],
            )
            .await
            .unwrap();
    }
    if let Some(v) = saved_sod {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled = $1 WHERE key = 'dengbao.sod_mode'",
                &[&v],
            )
            .await
            .unwrap();
    }
    for a in [&alice, &bob, &admin] {
        fixture::remove(&owner, a).await.unwrap();
    }
}

#[tokio::test]
async fn websocket_admits_member_without_mail_but_revalidates_mail_subscriptions() {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("ws-mail-entitlement").expect("database fixture required");
    let owner = db.connect().await.unwrap();
    let member = fixture::account(&owner, "ws-mail").await.unwrap();
    owner
        .execute(
            "INSERT INTO user_app_entitlements(user_id, app, enabled) VALUES($1, 'mail', FALSE) \
             ON CONFLICT(user_id, app) DO UPDATE SET enabled = FALSE",
            &[&member.user],
        )
        .await
        .unwrap();
    let keys = Arc::new(StaticKeys::new());
    let now = now_unix();
    let token = keys.sign_es256(&json!({
        "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access",
        "uid": member.user, "email": "member@mail.test", "jti": "ws-mail",
        "iat": now - 5, "exp": now + 300
    }));
    let gate = PolicyGate::new(AppPool::from_dsn(db.app_dsn(), 4).unwrap(), keys, ISSUER)
        .with_denylist(MockDenylist::warm());
    let hdrs = headers(&[("host", "mail.test"), ("origin", "https://mail.test")]);
    let mut req = base_req(
        ProtocolSurface::WebSocket,
        GateCredential::Jwt {
            token: &token,
            from_cookie: true,
        },
        Some(&hdrs),
    );
    req.path = "/jmap/ws";
    assert_eq!(ProtocolSurface::WebSocket.default_app_entitlement(), None);
    let ws_adm = gate.admit(&req).await.expect("member without mail");
    assert!(!ws_adm.is_guest());
    assert_eq!(
        gate.revalidate_push_session(&ws_adm, &[], now).await,
        Ok(())
    );
    assert_eq!(
        gate.revalidate_push_session(&ws_adm, &["mail"], now).await,
        Err(GateDenial::EntitlementDenied("mail".into()))
    );
    req.required_app = Some("mail");
    assert_eq!(
        gate.admit(&req).await.unwrap_err(),
        GateDenial::EntitlementDenied("mail".into())
    );
    req.surface = ProtocolSurface::Jmap;
    req.required_app = None;
    req.method = "POST";
    req.path = "/api/jmap?batch=1";
    gate.admit(&req).await.expect("per-method batch checks");
    req.path = "/api/jmap/upload/1";
    assert_eq!(
        gate.admit(&req).await.unwrap_err(),
        GateDenial::EntitlementDenied("mail".into())
    );
    fixture::remove(&owner, &member).await.unwrap();
}

#[tokio::test]
async fn surface_matrix_enforces_revocation_lockdown_guest_entitlement_and_lifecycle() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("pg542-surface-matrix") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let app_dsn = db.app.as_deref().unwrap_or(&db.dsn);
    let worker_dsn = std::env::var("DB_WORKER_DSN").unwrap_or_else(|_| db.dsn.clone());
    let app_pool = AppPool::from_dsn(app_dsn, 4).unwrap();
    let admin_pool = setjoin_pg::AdminWorkerPool::from_dsn(&worker_dsn, 2).unwrap();
    let factory = TxFactory::with_admin_pool(
        app_pool.clone(),
        admin_pool,
        Arc::new(GroupResolver::new(app_pool.clone())),
    );

    let member = fixture::account(&owner, "mx542-member").await.unwrap();
    let guest = fixture::account(&owner, "mx542-guest").await.unwrap();
    let domain_id: i64 = owner
        .query_one("SELECT domain_id FROM users WHERE id = $1", &[&member.user])
        .await
        .unwrap()
        .get(0);
    let member_email: String = owner
        .query_one("SELECT email FROM users WHERE id = $1", &[&member.user])
        .await
        .unwrap()
        .get(0);
    let guest_email: String = owner
        .query_one("SELECT email FROM users WHERE id = $1", &[&guest.user])
        .await
        .unwrap()
        .get(0);

    // Seed password + app password + Kerberos UPN for member; active guest row + app password for guest
    let pw = "Matrix542-Correct-Password!";
    let pw_hash = bcrypt::hash_with_result(pw, 4)
        .unwrap()
        .format_for_version(bcrypt::Version::TwoA);
    let app_pw = "matrix542-app-secret";
    let app_pw_hash: String = Sha256::digest(app_pw.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    owner
        .execute(
            "UPDATE users SET password_hash = $1, krb5_principal = $2 WHERE id = $3",
            &[&pw_hash, &member_email, &member.user],
        )
        .await
        .unwrap();
    owner
        .execute(
            "INSERT INTO app_passwords(user_id, name, token_hash) VALUES($1, 'mx542', $2)",
            &[&member.user, &app_pw_hash],
        )
        .await
        .unwrap();
    owner
        .execute(
            "INSERT INTO guest_accounts(user_id, invited_email, invited_by_email, host_domain_id, status) \
             VALUES($1, $2, $3, $4, 'active')",
            &[&guest.user, &guest_email, &member_email, &domain_id],
        )
        .await
        .unwrap();
    owner
        .execute(
            "INSERT INTO app_passwords(user_id, name, token_hash) VALUES($1, 'mx542-g', $2)",
            &[&guest.user, &app_pw_hash],
        )
        .await
        .unwrap();

    // Save toggles we mutate in this test
    let toggle_keys = [
        "feature.conditional_access",
        "feature.device_lockdown",
        "feature.guest_accounts",
        "feature.imap",
        "feature.caldav",
        "feature.carddav",
    ];
    let mut saved_toggles = Vec::new();
    for k in toggle_keys {
        let cur: Option<bool> = owner
            .query_opt("SELECT enabled FROM feature_toggles WHERE key = $1", &[&k])
            .await
            .unwrap()
            .map(|r| r.get(0));
        saved_toggles.push((k, cur));
    }
    let saved_bg: Option<String> = owner
        .query_opt(
            "SELECT value::text FROM system_config WHERE key = 'ca_break_glass_user_ids'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));

    let set_toggle = |key: &'static str, val: bool| {
        let owner = &owner;
        async move {
            owner
                .execute(
                    "INSERT INTO feature_toggles(key, enabled) VALUES($1, $2) \
                     ON CONFLICT(key) DO UPDATE SET enabled = $2",
                    &[&key, &val],
                )
                .await
                .unwrap();
        }
    };
    set_toggle("feature.conditional_access", false).await;
    set_toggle("feature.device_lockdown", false).await;
    set_toggle("feature.guest_accounts", true).await;
    set_toggle("feature.imap", true).await;
    set_toggle("feature.caldav", true).await;
    set_toggle("feature.carddav", true).await;

    let now = now_unix();
    let static_keys = Arc::new(StaticKeys::new());
    let member_jwt = static_keys.sign_es256(&json!({
        "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access",
        "uid": member.user, "email": member_email, "jti": "jti-542-m", "fam": "fam-542-m",
        "iat": now - 5, "exp": now + 300
    }));
    let drive_device_jwt = static_keys.sign_es256(&json!({
        "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access", "scp": "drive",
        "uid": member.user, "email": member_email, "device": {"id": "dev-1"},
        "iat": now - 5, "exp": now + 300
    }));
    let guest_jwt = static_keys.sign_es256(&json!({
        "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access", "acct": "guest",
        "uid": guest.user, "email": guest_email,
        "iat": now - 5, "exp": now + 300
    }));
    let att_jwt = sign_attachment_token(
        ATT_SECRET,
        &json!({
            "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access", "scp": "mail-attachment",
            "uid": member.user, "email": member_email, "origin_jti": "jti-542-m", "origin_iat": now - 5,
            "iat": now - 5, "exp": now + 300
        }),
    );

    // 1. Stage 0: CSRF-before-over-budget (#491) + TLS required + DriveNativeToken device-bound refusal
    let limiter = Arc::new(CountingLimiter {
        allow: false,
        calls: AtomicUsize::new(0),
    });
    let gate_stage0 = PolicyGate::new(app_pool.clone(), static_keys.clone(), ISSUER)
        .with_edge_limiter(limiter.clone());
    let evil_hdrs = headers(&[("host", "mail.test"), ("origin", "https://evil.test")]);
    let mut csrf_req = base_req(
        ProtocolSurface::Jmap,
        GateCredential::Jwt {
            token: &member_jwt,
            from_cookie: false,
        },
        Some(&evil_hdrs),
    );
    csrf_req.method = "POST";
    assert_eq!(
        gate_stage0.admit(&csrf_req).await.unwrap_err(),
        GateDenial::CsrfOrOriginRejected
    );
    assert_eq!(
        limiter.calls.load(Ordering::SeqCst),
        0,
        "CSRF must reject BEFORE EdgeLimiter (#491)"
    );
    // Unsafe HTTP/JMAP method with headers: None must also fail closed!
    let mut missing_hdrs_post = base_req(
        ProtocolSurface::Http,
        GateCredential::Jwt {
            token: &member_jwt,
            from_cookie: false,
        },
        None,
    );
    missing_hdrs_post.method = "POST";
    assert_eq!(
        gate_stage0.admit(&missing_hdrs_post).await.unwrap_err(),
        GateDenial::CsrfOrOriginRejected
    );

    // Non-HTTP surfaces bypass HTTP CSRF and enforce TLS when require_tls=true
    let mut imap_tls_req = base_req(
        ProtocolSurface::Imap,
        GateCredential::Password {
            email: &member_email,
            secret: pw,
        },
        None,
    );
    imap_tls_req.require_tls = true;
    imap_tls_req.tls_active = false;
    assert_eq!(
        gate_stage0.admit(&imap_tls_req).await.unwrap_err(),
        GateDenial::TlsRequired
    );

    // DriveNativeToken rejects device-bound JWTs
    let ok_hdrs = headers(&[("host", "mail.test"), ("origin", "https://mail.test")]);
    let warm_denylist = MockDenylist::warm();
    let gate = PolicyGate::from_tx_factory(factory.clone(), static_keys, ISSUER)
        .with_denylist(warm_denylist.clone())
        .with_guest_allowlist(Arc::new(MockAllowlist))
        .with_attachment_secrets(vec![ATT_SECRET.to_vec()]);
    assert_eq!(
        gate.admit(&base_req(
            ProtocolSurface::DriveNativeToken,
            GateCredential::Jwt {
                token: &drive_device_jwt,
                from_cookie: false,
            },
            Some(&ok_hdrs),
        ))
        .await
        .unwrap_err(),
        GateDenial::DeviceBoundRefused
    );

    let drive_token = sign_hs256(
        "mailserver-drive-native-1",
        &json!({
            "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access", "scp": "drive",
            "uid": member.user, "iat": now - 5, "exp": now + 300
        }),
    );
    let mut drive_request = base_req(
        ProtocolSurface::Http,
        GateCredential::Jwt {
            token: &drive_token,
            from_cookie: false,
        },
        None,
    );
    drive_request.drive_path = true;
    drive_request.path = "/api/drive/usage";
    assert_eq!(
        gate.admit(&drive_request).await.unwrap().user_id(),
        member.user
    );
    let public_only = StaticKeys {
        profile: setjoin_authz::profile_jwt::ProfileKeys::empty(),
        ..StaticKeys::new()
    };
    let split_gate = PolicyGate::from_tx_factory(factory.clone(), Arc::new(public_only), ISSUER);
    assert_eq!(
        split_gate.admit(&drive_request).await.unwrap_err(),
        GateDenial::InvalidCredential
    );
    drive_request.drive_path = false;
    drive_request.path = "/api/mail/message";
    assert_eq!(
        gate.admit(&drive_request).await.unwrap_err(),
        GateDenial::InvalidCredential
    );

    // 2. Stage 1 & 2: AttachmentTransfer admits narrow token; WebSocket requires cookie;
    //    Negotiate two-phase ThreatGate burns rate limit ONCE!
    let mut attachment = base_req(
        ProtocolSurface::AttachmentTransfer,
        GateCredential::AttachmentToken(&att_jwt),
        None,
    );
    attachment.path = "/api/mail-attachment/blob-1";
    assert!(gate.admit(&attachment).await.is_ok());
    assert_eq!(
        gate.admit(&base_req(
            ProtocolSurface::WebSocket,
            GateCredential::Jwt {
                token: &member_jwt,
                from_cookie: false,
            },
            Some(&ok_hdrs),
        ))
        .await
        .unwrap_err(),
        GateDenial::InvalidCredential
    );
    assert!(gate
        .admit(&base_req(
            ProtocolSurface::WebSocket,
            GateCredential::Jwt {
                token: &member_jwt,
                from_cookie: true,
            },
            Some(&ok_hdrs),
        ))
        .await
        .is_ok());

    // Two-phase Negotiate test (CalDav) + Phase-2 lockout rejection + CardDav admission/denial
    let threat = Arc::new(RecordingThreat::default());
    let chain = Arc::new(Chain::default());
    // Enable kerberos in auth_methods temporarily so Chain::reload sets kerberos=true
    owner
        .execute(
            "INSERT INTO auth_methods(slug, name, enabled, priority, config_json) \
             VALUES('kerberos', 'Kerberos', TRUE, 10, '{}'::jsonb) \
             ON CONFLICT(slug) DO UPDATE SET enabled = TRUE",
            &[],
        )
        .await
        .unwrap();
    let _ = chain.reload(&app_pool).await;
    let neg_gate =
        PolicyGate::from_tx_factory(factory.clone(), Arc::new(StaticKeys::new()), ISSUER)
            .with_denylist(warm_denylist.clone())
            .with_auth_chain(chain.clone())
            .with_kerberos(Arc::new(MockKerberos(member_email.clone())))
            .with_threat(threat.clone());
    let neg_hdrs = headers(&[("authorization", "Negotiate YII="), ("host", "mail.test")]);
    assert!(neg_gate
        .admit(&base_req(
            ProtocolSurface::CalDav,
            GateCredential::Negotiate { headers: &neg_hdrs },
            Some(&neg_hdrs),
        ))
        .await
        .is_ok());
    assert_eq!(threat.intercept_calls.load(Ordering::SeqCst), 1);
    assert_eq!(threat.lockout_calls.load(Ordering::SeqCst), 1);
    assert_eq!(threat.record_calls.load(Ordering::SeqCst), 1);

    // Phase-2 account lockout rejection on Negotiate: intercept burns once, lockout rejects!
    threat.lockout_reject.store(true, Ordering::SeqCst);
    assert!(matches!(
        neg_gate
            .admit(&base_req(
                ProtocolSurface::CalDav,
                GateCredential::Negotiate { headers: &neg_hdrs },
                Some(&neg_hdrs),
            ))
            .await,
        Err(GateDenial::ThreatRejected { .. })
    ));
    assert_eq!(threat.intercept_calls.load(Ordering::SeqCst), 2);
    assert_eq!(threat.lockout_calls.load(Ordering::SeqCst), 2);
    assert_eq!(threat.record_calls.load(Ordering::SeqCst), 1);
    threat.lockout_reject.store(false, Ordering::SeqCst);

    // CardDav: valid app password admitted, account password / guest app password denied!
    assert!(gate
        .admit(&base_req(
            ProtocolSurface::CardDav,
            GateCredential::Password {
                email: &member_email,
                secret: app_pw,
            },
            None,
        ))
        .await
        .is_ok());
    assert_eq!(
        gate.admit(&base_req(
            ProtocolSurface::CardDav,
            GateCredential::Password {
                email: &member_email,
                secret: pw,
            },
            None,
        ))
        .await
        .unwrap_err(),
        GateDenial::InvalidCredential
    );
    assert_eq!(
        gate.admit(&base_req(
            ProtocolSurface::CardDav,
            GateCredential::Password {
                email: &guest_email,
                secret: app_pw,
            },
            None,
        ))
        .await
        .unwrap_err(),
        GateDenial::InvalidCredential
    );

    // SSE: cookie auth with evil Origin rejected; Bearer auth without Origin admitted!
    assert_eq!(
        gate.admit(&base_req(
            ProtocolSurface::Sse,
            GateCredential::Jwt {
                token: &member_jwt,
                from_cookie: true,
            },
            Some(&evil_hdrs),
        ))
        .await
        .unwrap_err(),
        GateDenial::CsrfOrOriginRejected
    );
    assert!(gate
        .admit(&base_req(
            ProtocolSurface::Sse,
            GateCredential::Jwt {
                token: &member_jwt,
                from_cookie: false,
            },
            None,
        ))
        .await
        .is_ok());

    // 3. Constant-time dummy hash verification in basic::verify
    let pw_cache = PasswordCache::new();
    let p_acct = Policy {
        accept: Accept::AccountPassword,
        guest_app_passwords: GuestAppPasswords::Refuse,
        totp_account_password: TotpAccountPassword::Refuse,
    };
    assert_eq!(
        basic::verify(&factory, &pw_cache, "no-such-542@test.example", "x", p_acct).await,
        Verdict::Refused
    );
    assert_eq!(
        pw_cache.dummy_verifications(),
        1,
        "unknown account must spend one constant-time dummy hash"
    );

    // 4. Guest belt across surfaces: admitted on allowlisted Http & Sse, refused on all 9 other surfaces
    let mut http_guest_req = base_req(
        ProtocolSurface::Http,
        GateCredential::Jwt {
            token: &guest_jwt,
            from_cookie: false,
        },
        None,
    );
    http_guest_req.path = "/api/guest/ping";
    assert!(gate.admit(&http_guest_req).await.unwrap().is_guest());
    assert!(gate
        .admit(&base_req(
            ProtocolSurface::Sse,
            GateCredential::Jwt {
                token: &guest_jwt,
                from_cookie: false,
            },
            None,
        ))
        .await
        .unwrap()
        .is_guest());
    assert_eq!(
        gate.admit(&base_req(
            ProtocolSurface::Jmap,
            GateCredential::Jwt {
                token: &guest_jwt,
                from_cookie: false,
            },
            None,
        ))
        .await
        .unwrap_err(),
        GateDenial::GuestRefused
    );
    assert!(gate
        .admit(&base_req(
            ProtocolSurface::WebSocket,
            GateCredential::Jwt {
                token: &guest_jwt,
                from_cookie: true,
            },
            Some(&ok_hdrs),
        ))
        .await
        .expect("WebSocket admits active guest with primary mailbox")
        .is_guest());
    // Guest app password refused on IMAP & SMTP!
    for surface in [ProtocolSurface::Imap, ProtocolSurface::SmtpSubmission] {
        assert_eq!(
            gate.admit(&base_req(
                surface,
                GateCredential::Password {
                    email: &guest_email,
                    secret: app_pw,
                },
                None,
            ))
            .await
            .unwrap_err(),
            GateDenial::InvalidCredential,
            "{surface:?} must refuse guest app password"
        );
    }

    // 5. Revocation + unconditional CAE cold denylist + org protocol switches
    let cold_gate =
        PolicyGate::from_tx_factory(factory.clone(), Arc::new(StaticKeys::new()), ISSUER);
    assert_eq!(
        cold_gate
            .admit(&base_req(
                ProtocolSurface::Http,
                GateCredential::Jwt {
                    token: &member_jwt,
                    from_cookie: false,
                },
                None,
            ))
            .await
            .unwrap_err(),
        GateDenial::DenylistUnavailable,
        "unconditional CAE with denylist: None must fail closed"
    );
    let cae_gate =
        PolicyGate::from_tx_factory(factory.clone(), Arc::new(StaticKeys::new()), ISSUER)
            .with_denylist(warm_denylist.clone());
    assert!(cae_gate
        .admit(&base_req(
            ProtocolSurface::Http,
            GateCredential::Jwt {
                token: &member_jwt,
                from_cookie: false,
            },
            None,
        ))
        .await
        .is_ok());

    set_toggle("feature.imap", false).await;
    assert_eq!(
        cae_gate
            .admit(&base_req(
                ProtocolSurface::Imap,
                GateCredential::Password {
                    email: &member_email,
                    secret: pw,
                },
                None,
            ))
            .await
            .unwrap_err(),
        GateDenial::ProtocolDisabled("feature.imap"),
        "feature.imap=false must fail closed in PolicyGate::admit"
    );
    assert_eq!(
        setjoin_authz::policy_gate::check_protocol_post_auth(
            &app_pool,
            ProtocolSurface::Imap,
            member.user,
        )
        .await
        .unwrap_err(),
        GateDenial::ProtocolDisabled("feature.imap"),
        "feature.imap=false must fail closed in check_protocol_post_auth"
    );
    set_toggle("feature.imap", true).await;

    set_toggle("feature.carddav", false).await;
    assert_eq!(
        cae_gate
            .admit(&base_req(
                ProtocolSurface::CardDav,
                GateCredential::Password {
                    email: &member_email,
                    secret: app_pw,
                },
                None,
            ))
            .await
            .unwrap_err(),
        GateDenial::ProtocolDisabled("feature.carddav"),
        "feature.carddav=false must enforce CardDav org switch independently of CalDav"
    );
    assert!(
        cae_gate
            .admit(&base_req(
                ProtocolSurface::CalDav,
                GateCredential::Password {
                    email: &member_email,
                    secret: app_pw,
                },
                None,
            ))
            .await
            .is_ok(),
        "feature.caldav=true must remain admitted while feature.carddav=false"
    );
    set_toggle("feature.carddav", true).await;

    set_toggle("feature.smtp_submission", false).await;
    assert_eq!(
        cae_gate
            .admit(&base_req(
                ProtocolSurface::SmtpSubmission,
                GateCredential::Password {
                    email: &member_email,
                    secret: pw,
                },
                None,
            ))
            .await
            .unwrap_err(),
        GateDenial::ProtocolDisabled("feature.smtp_submission"),
        "feature.smtp_submission=false must fail closed in PolicyGate::admit"
    );
    assert_eq!(
        setjoin_authz::policy_gate::check_protocol_post_auth(
            &app_pool,
            ProtocolSurface::SmtpSubmission,
            member.user,
        )
        .await
        .unwrap_err(),
        GateDenial::ProtocolDisabled("feature.smtp_submission"),
        "feature.smtp_submission=false must fail closed in check_protocol_post_auth"
    );
    set_toggle("feature.smtp_submission", true).await;

    set_toggle("feature.ldap_gal", false).await;
    assert_eq!(
        cae_gate
            .admit(&base_req(
                ProtocolSurface::Ldap,
                GateCredential::Password {
                    email: &member_email,
                    secret: pw,
                },
                None,
            ))
            .await
            .unwrap_err(),
        GateDenial::ProtocolDisabled("feature.ldap_gal"),
        "feature.ldap_gal=false must fail closed in PolicyGate::admit"
    );
    assert_eq!(
        setjoin_authz::policy_gate::check_protocol_post_auth(
            &app_pool,
            ProtocolSurface::Ldap,
            member.user,
        )
        .await
        .unwrap_err(),
        GateDenial::ProtocolDisabled("feature.ldap_gal"),
        "feature.ldap_gal=false must fail closed in check_protocol_post_auth"
    );
    set_toggle("feature.ldap_gal", true).await;

    assert!(
        setjoin_authz::policy_gate::check_protocol_post_auth(
            &app_pool,
            ProtocolSurface::Http,
            member.user,
        )
        .await
        .is_ok(),
        "non-protocol Http surface has no org protocol switch"
    );

    // Durable session_revocations revokes BOTH HTTP and IMAP/SMTP/LDAP!
    owner
        .execute(
            "INSERT INTO session_revocations(user_id, scope, not_before, expires_at, reason) \
             VALUES($1, 'all', now() + interval '1 minute', now() + interval '1 hour', 'test542')",
            &[&member.user],
        )
        .await
        .unwrap();
    for surface in [
        ProtocolSurface::Imap,
        ProtocolSurface::SmtpSubmission,
        ProtocolSurface::Ldap,
    ] {
        assert_eq!(
            cae_gate
                .admit(&base_req(
                    surface,
                    GateCredential::Password {
                        email: &member_email,
                        secret: pw,
                    },
                    None,
                ))
                .await
                .unwrap_err(),
            GateDenial::SessionRevoked,
            "{surface:?} must enforce durable session_revocations"
        );
    }
    owner
        .execute(
            "DELETE FROM session_revocations WHERE user_id = $1",
            &[&member.user],
        )
        .await
        .unwrap();

    // 6. Device lockdown refuses non-break-glass across surfaces
    set_toggle("feature.conditional_access", true).await;
    set_toggle("feature.device_lockdown", true).await;
    owner
        .execute(
            "INSERT INTO system_config(key, value) VALUES('ca_break_glass_user_ids', '[9999999]'::jsonb) \
             ON CONFLICT(key) DO UPDATE SET value = '[9999999]'::jsonb",
            &[],
        )
        .await
        .unwrap();
    for surface in [
        ProtocolSurface::Http,
        ProtocolSurface::Imap,
        ProtocolSurface::Ldap,
    ] {
        let cred = if surface == ProtocolSurface::Http {
            GateCredential::Jwt {
                token: &member_jwt,
                from_cookie: false,
            }
        } else {
            GateCredential::Password {
                email: &member_email,
                secret: pw,
            }
        };
        assert_eq!(
            cae_gate
                .admit(&base_req(surface, cred, None))
                .await
                .unwrap_err(),
            GateDenial::DeviceLockdown,
            "{surface:?} must enforce feature.device_lockdown"
        );
    }
    set_toggle("feature.device_lockdown", false).await;

    // 7. CA step_up: StepUpRequired on Http/Jmap/WebSocket vs hard PolicyBlocked on non-HTTP/WS!
    owner
        .execute(
            "INSERT INTO conditional_access_policies(id, priority, name, state, scope_type, scope_target, conditions, actions) \
             VALUES(954292, -540, 'ca-step-up-542', 'on', 'user', $1, '{}', '{\"action\":\"step_up\"}')",
            &[&member.user.to_string()],
        )
        .await
        .unwrap();
    cae_gate.engine().invalidate().await;
    assert!(matches!(
        cae_gate
            .admit(&base_req(
                ProtocolSurface::Http,
                GateCredential::Jwt {
                    token: &member_jwt,
                    from_cookie: false,
                },
                None,
            ))
            .await,
        Err(GateDenial::StepUpRequired { .. })
    ));
    assert!(matches!(
        cae_gate
            .admit(&base_req(
                ProtocolSurface::Imap,
                GateCredential::Password {
                    email: &member_email,
                    secret: pw,
                },
                None,
            ))
            .await,
        Err(GateDenial::PolicyBlocked { .. })
    ));
    owner
        .execute(
            r#"UPDATE conditional_access_policies SET actions = '{"grants":[{"type":"limited_web"}]}' WHERE id = 954292"#,
            &[],
        )
        .await
        .unwrap();
    cae_gate.engine().invalidate().await;
    let restricted = cae_gate
        .admit(&base_req(
            ProtocolSurface::Http,
            GateCredential::Jwt {
                token: &member_jwt,
                from_cookie: false,
            },
            None,
        ))
        .await
        .expect("a limited web grant admits the member with restrictions");
    assert!(restricted.limited_web());
    owner
        .execute(
            "DELETE FROM conditional_access_policies WHERE id = 954292",
            &[],
        )
        .await
        .unwrap();
    cae_gate.engine().invalidate().await;
    let unrestricted = cae_gate
        .admit(&base_req(
            ProtocolSurface::Http,
            GateCredential::Jwt {
                token: &member_jwt,
                from_cookie: false,
            },
            None,
        ))
        .await
        .expect("removing the limited web policy admits the same member");
    assert!(!unrestricted.limited_web());
    set_toggle("feature.conditional_access", false).await;

    // 8. App entitlement denial & mailbox lifecycle + push revalidation
    owner
        .execute(
            "INSERT INTO user_app_entitlements(user_id, app, enabled) VALUES($1, 'mail', FALSE) \
             ON CONFLICT(user_id, app) DO UPDATE SET enabled = FALSE",
            &[&member.user],
        )
        .await
        .unwrap();
    assert_eq!(
        cae_gate
            .admit(&base_req(
                ProtocolSurface::Imap,
                GateCredential::Password {
                    email: &member_email,
                    secret: pw,
                },
                None,
            ))
            .await
            .unwrap_err(),
        GateDenial::EntitlementDenied("mail".into())
    );
    owner
        .execute(
            "DELETE FROM user_app_entitlements WHERE user_id = $1",
            &[&member.user],
        )
        .await
        .unwrap();

    // Push revalidation catches mid-connection mailbox suspension!
    let ws_adm = cae_gate
        .admit(&base_req(
            ProtocolSurface::WebSocket,
            GateCredential::Jwt {
                token: &member_jwt,
                from_cookie: true,
            },
            Some(&ok_hdrs),
        ))
        .await
        .unwrap();
    assert!(cae_gate
        .revalidate_push_session(&ws_adm, &["mail"], now)
        .await
        .is_ok());
    owner
        .execute(
            "UPDATE mailboxes SET enabled = FALSE WHERE id = $1",
            &[&member.mailbox],
        )
        .await
        .unwrap();
    assert_eq!(
        cae_gate
            .revalidate_push_session(&ws_adm, &["mail"], now)
            .await
            .unwrap_err(),
        GateDenial::MailboxBlocked
    );

    // Restore DB state cleanly
    owner
        .execute(
            "UPDATE mailboxes SET enabled = TRUE WHERE id = $1",
            &[&member.mailbox],
        )
        .await
        .unwrap();
    for (k, orig) in saved_toggles {
        if let Some(v) = orig {
            owner
                .execute(
                    "UPDATE feature_toggles SET enabled = $1 WHERE key = $2",
                    &[&v, &k],
                )
                .await
                .unwrap();
        }
    }
    if let Some(bg) = saved_bg {
        owner
            .execute(
                "UPDATE system_config SET value = $1::text::jsonb WHERE key = 'ca_break_glass_user_ids'",
                &[&bg],
            )
            .await
            .unwrap();
    } else {
        owner
            .execute(
                "DELETE FROM system_config WHERE key = 'ca_break_glass_user_ids'",
                &[],
            )
            .await
            .unwrap();
    }
    owner
        .execute(
            "DELETE FROM guest_accounts WHERE user_id = $1",
            &[&guest.user],
        )
        .await
        .unwrap();
    owner
        .execute(
            "UPDATE auth_methods SET enabled = FALSE WHERE slug = 'kerberos'",
            &[],
        )
        .await
        .unwrap();
    for a in [&member, &guest] {
        fixture::remove(&owner, a).await.unwrap();
    }
}

#[tokio::test]
async fn phase546a_tx_factory_pool_separation_rbac_proof_effect_helpers_and_listen_hub() {
    use setjoin_contracts::{
        authority::{AuthorityKey, ResourceScope},
        command::CommandEnvelope,
        ids::{ActorId, Digest, Generation, OperationId},
    };
    use setjoin_pg::{
        AdminWorkerPool, AuditEvent, ColumnSpec, CommandOutcome, ListenHub, OperationLookup,
        RlsCheck, SqlAuditPosture, SqlContract, SqlScope, Type,
    };
    use std::time::Instant;

    let Some(db) = Db::for_case("phase546a_tx_factory") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let has_explicit_app = db.app.is_some();
    let app_dsn = db.app.as_deref().unwrap_or(&db.dsn);
    let explicit_worker_dsn = std::env::var("DB_WORKER_DSN")
        .ok()
        .filter(|v| !v.is_empty());
    let has_explicit_worker = explicit_worker_dsn.is_some();
    let worker_dsn = explicit_worker_dsn.unwrap_or_else(|| db.dsn.clone());

    let enc_key = std::env::var("DB_ENCRYPTION_KEY").unwrap_or_else(|_| "22".repeat(32));
    let hmac_key = std::env::var("AUDIT_HMAC_KEY").unwrap_or_else(|_| "33".repeat(32));
    let app_pool = AppPool::from_dsn(app_dsn, 4)
        .unwrap()
        .with_audit_keys(enc_key.clone(), hmac_key.clone());
    let admin_pool = AdminWorkerPool::from_dsn(&worker_dsn, 2)
        .unwrap()
        .with_audit_keys(enc_key, hmac_key);
    let groups = Arc::new(GroupResolver::new(app_pool.clone()));

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let hub = ListenHub::spawn_with_watch(db.direct.clone(), stop_rx.clone()).unwrap();
    hub.wait_connected().await.unwrap();
    let listener_handle = groups
        .clone()
        .subscribe_listen_hub(&hub, stop_rx)
        .await
        .unwrap();

    let factory = TxFactory::with_admin_pool(app_pool.clone(), admin_pool, groups.clone());
    assert!(factory.has_admin_worker_pool());
    let keys_546 = Arc::new(StaticKeys::new());
    let gate = PolicyGate::from_tx_factory(factory.clone(), keys_546.clone(), ISSUER)
        .with_denylist(MockDenylist::warm());

    let alice = fixture::account(&owner, "p546a-alice").await.unwrap();
    let admin = fixture::account(&owner, "p546a-admin").await.unwrap();
    let domain_admin = fixture::account(&owner, "p546a-dom-admin").await.unwrap();

    // Seed global admin + domain-scoped admin roles.
    let dom_id: i64 = owner
        .query_one(
            "SELECT domain_id FROM users WHERE id = $1",
            &[&domain_admin.user],
        )
        .await
        .unwrap()
        .get(0);
    let global_role: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups (name, permissions, sod_class) \
             VALUES ($1, ARRAY['users.read','audit.read'], 'audit') RETURNING id",
            &[&format!("p546a-global-{}", admin.user)],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments (user_id, role_group_id) VALUES ($1, $2)",
            &[&admin.user, &global_role],
        )
        .await
        .unwrap();

    let scoped_role: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups (name, permissions, domain_scope, sod_class) \
             VALUES ($1, ARRAY['users.read','audit.read'], $2, 'audit') RETURNING id",
            &[&format!("p546a-scoped-{}", domain_admin.user), &dom_id],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments (user_id, role_group_id) VALUES ($1, $2)",
            &[&domain_admin.user, &scoped_role],
        )
        .await
        .unwrap();

    let now = now_unix();
    let jwt_for = |uid: i64| {
        keys_546.sign_es256(&json!({
            "iss": ISSUER,
            "aud": "mailserver-gateway",
            "typ": "access",
            "uid": uid,
            "email": format!("u{uid}@546a.test"),
            "iat": now - 5,
            "exp": now + 300,
        }))
    };

    // 1. Tenant capabilities: effect writes, locked txs, and command lookups run on setjoin_app.
    let alice_tok = jwt_for(alice.user);
    let alice_adm = gate
        .admit(&base_req(
            ProtocolSurface::Http,
            GateCredential::Jwt {
                token: &alice_tok,
                from_cookie: false,
            },
            None,
        ))
        .await
        .unwrap();
    let mb_p = alice_adm
        .mint_mailbox(&factory, MailboxId::new(alice.mailbox).unwrap())
        .await
        .unwrap();
    let user_p = alice_adm.mint_user(&factory).await.unwrap();

    let dl = Instant::now() + Duration::from_secs(5);
    let mb_auth = AuthorityKey {
        actor: ActorId::new(alice.user).unwrap(),
        scope: ResourceScope::Mailbox(MailboxId::new(alice.mailbox).unwrap()),
        generation: Generation(1),
    };
    let user_auth = AuthorityKey {
        actor: ActorId::new(alice.user).unwrap(),
        scope: ResourceScope::User(ActorId::new(alice.user).unwrap()),
        generation: Generation(1),
    };
    let mk_env = |op_byte: u8, authority: AuthorityKey| CommandEnvelope {
        operation: OperationId([op_byte; 16]),
        authority,
        binding: setjoin_contracts::command::ContractBinding {
            major: 1,
            definition: Digest([
                0x33, 0x2b, 0x05, 0xbd, 0x4b, 0xa4, 0x04, 0x7f, 0xdd, 0xe6, 0xaf, 0xc7, 0xe7, 0xaf,
                0x0b, 0x8f, 0xe5, 0xb0, 0xf2, 0xb1, 0xdb, 0xb9, 0x51, 0x21, 0x4e, 0x82, 0xea, 0x1f,
                0x7d, 0xdf, 0x44, 0x68,
            ]),
            fixtures: Digest([
                0x11, 0x40, 0x1b, 0xc5, 0xed, 0xf4, 0x10, 0x25, 0xb2, 0xf9, 0xa8, 0x5d, 0x99, 0x98,
                0x94, 0xdb, 0x79, 0xaf, 0xea, 0x4b, 0xee, 0xfa, 0x2f, 0xd1, 0x48, 0x68, 0x81, 0xd6,
                0x27, 0xf8, 0xe8, 0xbc,
            ]),
        },
        payload_digest: Digest([0x22; 32]),
        command: (),
    };

    let env_mut = mk_env(0xA1, mb_auth);
    let out_mut = factory
        .run_mailbox_effect_write(&mb_p.require_mutate().unwrap(), &env_mut, dl, async |tx| {
            let rows = tx
                .query(
                    "SELECT (NOT r.rolsuper AND NOT r.rolbypassrls), current_user::text \
                           FROM pg_roles r WHERE r.rolname = current_user",
                    &[],
                )
                .await?;
            Ok((rows[0].get::<_, bool>(0), rows[0].get::<_, String>(1)))
        })
        .await;
    match out_mut {
        CommandOutcome::Committed((non_bypass, role)) => {
            if has_explicit_app {
                assert!(non_bypass);
                assert_eq!(role, "setjoin_app");
            }
        }
        other => panic!("expected Committed mailbox effect write, got {other:?}"),
    }
    assert_eq!(
        factory
            .lookup_submission(&mb_p.require_submit().unwrap(), env_mut.operation)
            .await
            .unwrap(),
        OperationLookup::Absent,
    );

    let env_sub = mk_env(0xA2, mb_auth);
    let out_sub = factory
        .run_mailbox_submit_effect_write(
            &mb_p.require_submit().unwrap(),
            &env_sub,
            dl,
            async |tx| {
                let rows = tx
                    .query(
                        "SELECT (NOT r.rolsuper AND NOT r.rolbypassrls), current_user::text \
                           FROM pg_roles r WHERE r.rolname = current_user",
                        &[],
                    )
                    .await?;
                Ok((rows[0].get::<_, bool>(0), rows[0].get::<_, String>(1)))
            },
        )
        .await;
    match out_sub {
        CommandOutcome::Committed((non_bypass, role)) => {
            if has_explicit_app {
                assert!(non_bypass);
                assert_eq!(role, "setjoin_app");
            }
        }
        other => panic!("expected Committed submit effect write, got {other:?}"),
    }

    let env_cal = mk_env(0xA3, mb_auth);
    let out_cal = factory
        .run_calendar_locked_tx(
            &mb_p.require_manage_calendar().unwrap(),
            &env_cal,
            dl,
            async |tx| {
                tx.prelock_mailbox_hierarchy().await?;
                Ok::<_, setjoin_pg::StatementFailure>(tx.mailbox().get())
            },
        )
        .await;
    assert!(matches!(out_cal, CommandOutcome::Committed(id) if id == alice.mailbox));

    let env_lock = mk_env(0xA4, mb_auth);
    let out_lock = factory
        .run_mailbox_locked_tx(&mb_p.require_mutate().unwrap(), &env_lock, dl, async |tx| {
            Ok::<_, setjoin_pg::StatementFailure>(tx.actor().get())
        })
        .await;
    assert!(matches!(out_lock, CommandOutcome::Committed(id) if id == alice.user));

    let env_usr = mk_env(0xA5, user_auth);
    let out_usr = factory
        .run_user_effect_write(&user_p, &env_usr, dl, async |tx| {
            let rows = tx
                .query(
                    "SELECT (NOT r.rolsuper AND NOT r.rolbypassrls), current_user::text \
                       FROM pg_roles r WHERE r.rolname = current_user",
                    &[],
                )
                .await?;
            Ok((rows[0].get::<_, bool>(0), rows[0].get::<_, String>(1)))
        })
        .await;
    match out_usr {
        CommandOutcome::Committed((non_bypass, role)) => {
            if has_explicit_app {
                assert!(non_bypass);
                assert_eq!(role, "setjoin_app");
            }
        }
        other => panic!("expected Committed user effect write, got {other:?}"),
    }
    for op in [env_mut.operation, env_sub.operation, env_usr.operation] {
        let markers: i64 = owner.query_one(
            "SELECT count(*) FROM public.rust_operation_receipts WHERE operation_id = $1::text::uuid",
            &[&setjoin_pg::operation_hex(op)],
        ).await.unwrap().get(0);
        assert_eq!(markers, 0);
    }

    // 2. RBAC permission proofs + AdminWorkerPool execution (`setjoin_worker`).
    let dom_tok = jwt_for(domain_admin.user);
    let dom_adm = gate
        .admit(&base_req(
            ProtocolSurface::Http,
            GateCredential::Jwt {
                token: &dom_tok,
                from_cookie: false,
            },
            None,
        ))
        .await
        .unwrap();
    let dom_p = dom_adm.mint_admin(&factory).await.unwrap();
    assert_eq!(dom_p.enforced_domain_scope(), Some(dom_id));
    // Domain-scoped admin MUST be refused global-only `audit.read`!
    assert!(matches!(
        dom_p.require_permission("audit.read"),
        Err(PrincipalError::Forbidden(_))
    ));
    assert!(matches!(
        dom_p.require_permission("roles.manage"),
        Err(PrincipalError::Forbidden(_))
    ));
    assert!(dom_p.require_permission("users.read").is_ok());

    let admin_tok = jwt_for(admin.user);
    let admin_adm = gate
        .admit(&base_req(
            ProtocolSurface::Http,
            GateCredential::Jwt {
                token: &admin_tok,
                from_cookie: false,
            },
            None,
        ))
        .await
        .unwrap();
    let admin_p = admin_adm.mint_admin(&factory).await.unwrap();
    let audit_proof = admin_p.require_global_permission(&["audit.read"]).unwrap();
    let ev = AuditEvent::new("authz546a.sensitive", "user").unwrap();
    let sens = factory
        .run_admin_sensitive_read(
            &audit_proof,
            &ev,
            "SELECT (r.rolbypassrls OR r.rolsuper), current_user::text \
               FROM pg_roles r WHERE r.rolname = current_user",
            &[],
        )
        .await
        .unwrap();
    assert!(sens[0].get::<_, bool>(0));
    if has_explicit_worker {
        assert_eq!(sens[0].get::<_, String>(1), "setjoin_worker");
    }

    // 3. Private pre-auth credential proof seam on PolicyGate runs on worker/owner.
    static PRE_AUTH_TEST: SqlContract = SqlContract {
        id: "authz546a.pre_auth",
        domain: "authz",
        sql: "SELECT u.id, (r.rolbypassrls OR r.rolsuper), current_user::text \
                FROM users u JOIN pg_roles r ON r.rolname = current_user WHERE u.id = $1",
        params: &[Type::INT8],
        columns: &[
            ColumnSpec::named("id", Type::INT8),
            ColumnSpec::unnamed(Type::BOOL),
            ColumnSpec::unnamed(Type::TEXT),
        ],
        scope: SqlScope::AuthPreScope,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    let pre = gate
        .run_pre_auth_read_contract(&PRE_AUTH_TEST, &[&alice.user])
        .await
        .unwrap();
    assert_eq!(pre[0].get::<_, i64>(0), alice.user);
    assert!(pre[0].get::<_, bool>(1));
    if has_explicit_worker {
        assert_eq!(pre[0].get::<_, String>(2), "setjoin_worker");
    }

    // 4. Fail-closed TxFactory / PolicyGate without AdminWorkerPool refuses admin & pre-auth reads.
    let app_only_factory = TxFactory::new(app_pool);
    assert!(!app_only_factory.has_admin_worker_pool());
    assert!(app_only_factory
        .begin_admin_read(&audit_proof)
        .await
        .is_err());
    let app_only_gate =
        PolicyGate::from_tx_factory(app_only_factory, Arc::new(StaticKeys::new()), ISSUER);
    assert!(app_only_gate.begin_pre_auth_read().await.is_err());

    // 5. ListenHub group_membership_changed per-user invalidation on GroupResolver.
    let grp_id: i64 = 954602;
    let m0 = groups.resolve(alice.user).await.unwrap();
    assert!(!m0.has_ca_group(CaGroupId::new(grp_id).unwrap()));
    let cached_before = groups.cached_len();
    assert!(cached_before >= 1);
    let since_intent_id: i64 = owner
        .query_one(
            "SELECT COALESCE(MAX(id), 0)::bigint FROM public.notify_intents \
              WHERE channel = 'group_membership_changed'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO user_group_members (group_id, user_id) VALUES ($1, $2)",
            &[&grp_id, &alice.user],
        )
        .await
        .unwrap();
    let _ = flush_group_membership_intents!(&owner, since_intent_id);
    let wait_until = Instant::now() + Duration::from_secs(5);
    while Instant::now() < wait_until && groups.cached_len() >= cached_before {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        groups.cached_len(),
        cached_before - 1,
        "targeted per-user notification must evict only alice from GroupResolver cache"
    );
    let m1 = groups.resolve(alice.user).await.unwrap();
    assert!(m1.has_ca_group(CaGroupId::new(grp_id).unwrap()));

    let _ = stop_tx.send(true);
    listener_handle.abort();
    let _ = listener_handle.await;

    // Clean up test fixtures.
    let _ = owner
        .execute(
            "DELETE FROM user_group_members WHERE group_id = $1 AND user_id = $2",
            &[&grp_id, &alice.user],
        )
        .await;
    for r in [global_role, scoped_role] {
        let _ = owner
            .execute(
                "DELETE FROM admin_role_assignments WHERE role_group_id = $1",
                &[&r],
            )
            .await;
        let _ = owner
            .execute("DELETE FROM admin_role_groups WHERE id = $1", &[&r])
            .await;
    }
    for a in [&alice, &admin, &domain_admin] {
        fixture::remove(&owner, a).await.unwrap();
    }
}

#[tokio::test]
async fn agent_access_policy_gate_surface_matrix() {
    use setjoin_authz::principals::TxFactory;
    use setjoin_pg::AdminWorkerPool;

    let _guard = SERIAL.lock().await;

    let Some(db) = Db::for_case("agent_access_gate_719") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let app_dsn = db.app.as_deref().unwrap_or(&db.dsn);
    let worker_dsn = std::env::var("DB_WORKER_DSN")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| db.dsn.clone());
    let app_pool = AppPool::from_dsn(app_dsn, 4).unwrap();
    let admin_pool = AdminWorkerPool::from_dsn(&worker_dsn, 2).unwrap();
    let groups = Arc::new(GroupResolver::new(app_pool.clone()));
    let factory = TxFactory::with_admin_pool(app_pool, admin_pool, groups);
    let gate = PolicyGate::from_tx_factory(factory.clone(), Arc::new(StaticKeys::new()), ISSUER)
        .with_denylist(MockDenylist::warm());

    let alice = fixture::account(&owner, "ag719-alice").await.unwrap();
    let guest = fixture::account(&owner, "ag719-guest").await.unwrap();
    let dom_id: i64 = owner
        .query_one("SELECT domain_id FROM users WHERE id = $1", &[&alice.user])
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO guest_accounts (user_id, invited_email, invited_by_email, status, expires_at, host_domain_id) \
             VALUES ($1, $2, 'admin@ag719.test', 'active', now() + interval '7 days', $3)",
            &[&guest.user, &format!("guest-{}@ag719.test", guest.user), &dom_id],
        )
        .await
        .unwrap();

    let raw_tok = format!("sja_live_test_token_{}", alice.user);
    let tok_hash = format!("{:x}", Sha256::digest(raw_tok.as_bytes()));
    let guest_tok = format!("sja_guest_test_token_{}", guest.user);
    let guest_hash = format!("{:x}", Sha256::digest(guest_tok.as_bytes()));

    let grant_id: String = owner
        .query_one(
            "INSERT INTO agent_grants (user_id, name, token_hash, token_prefix, scopes, expires_at, allow_delegated_mailboxes) \
             VALUES ($1, 'Alice Agent', $2, 'sja_live', ARRAY['mail:read','drive:read']::text[], now() + interval '30 days', FALSE) \
             RETURNING id::text",
            &[&alice.user, &tok_hash],
        )
        .await
        .unwrap()
        .get(0);
    let guest_grant_id: String = owner
        .query_one(
            "INSERT INTO agent_grants (user_id, name, token_hash, token_prefix, scopes, expires_at) \
             VALUES ($1, 'Guest Agent', $2, 'sja_gues', ARRAY['mail:read']::text[], now() + interval '30 days') \
             RETURNING id::text",
            &[&guest.user, &guest_hash],
        )
        .await
        .unwrap()
        .get(0);

    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("host"),
        HeaderValue::from_static("mail.ag719.test"),
    );
    headers.insert(
        HeaderName::from_static("origin"),
        HeaderValue::from_static("https://mail.ag719.test"),
    );
    let req_for = |surface, tok, now_secs: Option<f64>| GateRequest {
        surface,
        credential: GateCredential::AgentToken(tok),
        client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        user_agent: "agent-db-test",
        scheme: "https",
        method: "POST",
        path: "/mcp",
        headers: Some(&headers),
        body: Some(b""),
        tls_active: true,
        require_tls: true,
        production: true,
        allowed_origin_host: "",
        required_app: None,
        drive_path: false,
        now_secs,
    };

    // 1. Dark-by-default: feature.agent_access OFF fails closed even with valid AgentGrant.
    let prev_agent_access: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = FALSE WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .unwrap();
    assert!(matches!(
        gate.admit(&req_for(ProtocolSurface::Agent, &raw_tok, None))
            .await,
        Err(GateDenial::AgentAccessDisabled)
    ));

    // 2. Flip feature.agent_access ON -> valid grant admits and mints AgentPrincipal (and refuses mint_admin).
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .unwrap();
    let adm = gate
        .admit(&req_for(ProtocolSurface::Agent, &raw_tok, None))
        .await
        .unwrap();
    assert_eq!(adm.agent_grant_id(), Some(grant_id.as_str()));
    assert!(matches!(
        adm.mint_admin(&factory).await,
        Err(PrincipalError::Forbidden(_))
    ));
    let agent = adm.mint_agent(&factory).await.unwrap();
    assert_eq!(agent.user().get(), alice.user);
    assert!(agent.has_scope("mail:read"));
    assert!(agent.has_scope("drive:read"));
    let user = adm.mint_user(&factory).await.unwrap();
    assert_eq!(user.agent_grant_id(), Some(grant_id.as_str()));
    assert!(matches!(
        adm.to_authorized(factory.app_pool(), false).await,
        Err(GateDenial::InvalidCredential)
    ));
    assert!(adm
        .to_push_identity()
        .command_authorization(factory.app_pool())
        .await
        .is_none());

    owner
        .execute(
            "INSERT INTO user_app_entitlements(user_id, app, enabled) VALUES($1, 'calendar', FALSE) \
             ON CONFLICT(user_id, app) DO UPDATE SET enabled = FALSE",
            &[&alice.user],
        )
        .await
        .unwrap();
    let mut denied = req_for(ProtocolSurface::Agent, &raw_tok, None);
    denied.required_app = Some("calendar");
    let (reason, audit_user) = gate
        .admit_with_denied_user(&denied, None)
        .await
        .unwrap_err();
    assert_eq!(reason, GateDenial::EntitlementDenied("calendar".into()));
    assert_eq!(
        audit_user.unwrap().agent_grant_id(),
        Some(grant_id.as_str())
    );
    owner
        .execute(
            "DELETE FROM user_app_entitlements WHERE user_id = $1 AND app = 'calendar'",
            &[&alice.user],
        )
        .await
        .unwrap();

    let own = adm.mint_primary_mailbox(&factory).await.unwrap();
    assert!(own.authority().is_owner());
    assert_eq!(own.agent_grant_id(), Some(grant_id.as_str()));
    let bob = fixture::account(&owner, "ag719-bob").await.unwrap();
    let target = MailboxId::new(bob.mailbox).unwrap();
    owner
        .execute(
            "INSERT INTO mailbox_delegates(mailbox_id, user_id, permission, granted_by) \
             VALUES ($1, $2, 'read', $3)",
            &[&bob.mailbox, &alice.user, &bob.user],
        )
        .await
        .unwrap();
    assert!(matches!(
        adm.mint_mailbox(&factory, target).await,
        Err(PrincipalError::Forbidden(_))
    ));
    owner
        .execute(
            "UPDATE agent_grants SET allow_delegated_mailboxes = TRUE \
             WHERE id = $1::text::uuid AND user_id = $2",
            &[&grant_id, &alice.user],
        )
        .await
        .unwrap();
    let opted_in = gate
        .admit(&req_for(ProtocolSurface::Agent, &raw_tok, None))
        .await
        .unwrap();
    let delegated = opted_in.mint_mailbox(&factory, target).await.unwrap();
    assert_eq!(delegated.agent_grant_id(), Some(grant_id.as_str()));
    assert!(delegated.require_read().is_ok());
    assert!(delegated.require_mutate().is_err());
    owner
        .execute(
            "DELETE FROM mailbox_delegates WHERE mailbox_id = $1 AND user_id = $2",
            &[&bob.mailbox, &alice.user],
        )
        .await
        .unwrap();
    assert!(matches!(
        opted_in.mint_mailbox(&factory, target).await,
        Err(PrincipalError::Forbidden(_))
    ));
    fixture::remove(&owner, &bob).await.unwrap();

    // 3. sja_... rejected on all non-Agent surfaces even when feature.agent_access is ON.
    for surface in ProtocolSurface::ALL {
        if surface == ProtocolSurface::Agent {
            continue;
        }
        assert!(matches!(
            gate.admit(&req_for(surface, &raw_tok, None)).await,
            Err(GateDenial::InvalidCredential)
        ));
    }

    // 4. Org max_scopes AND user_permissions intersection shrinks scopes live.
    owner
        .execute(
            "UPDATE agent_org_policies SET max_scopes = ARRAY['mail:read']::text[] WHERE id = 1",
            &[],
        )
        .await
        .unwrap();
    let adm_shrunk = gate
        .admit(&req_for(ProtocolSurface::Agent, &raw_tok, None))
        .await
        .unwrap()
        .mint_agent(&factory)
        .await
        .unwrap();
    assert!(adm_shrunk.has_scope("mail:read"));
    assert!(!adm_shrunk.has_scope("drive:read"));
    owner
        .execute(
            "UPDATE agent_org_policies SET max_scopes = ARRAY['mail:read','mail:write_local','mail:act','calendar:read','calendar:write_local','calendar:act','drive:read','drive:write_local','drive:act','chat:read','chat:act']::text[] WHERE id = 1",
            &[],
        )
        .await
        .unwrap();

    // 5. Guest account refused fail-closed on ProtocolSurface::Agent.
    assert!(matches!(
        gate.admit(&req_for(ProtocolSurface::Agent, &guest_tok, None))
            .await,
        Err(GateDenial::GuestRefused)
    ));

    // 6. 14-day idle expiry fails closed.
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    assert!(matches!(
        gate.admit(&req_for(
            ProtocolSurface::Agent,
            &raw_tok,
            Some(now_ts + 1_209_700.0)
        ))
        .await,
        Err(GateDenial::InvalidCredential)
    ));

    // 7. Disabled user immediately fails closed.
    owner
        .execute(
            "UPDATE users SET enabled = FALSE WHERE id = $1",
            &[&alice.user],
        )
        .await
        .unwrap();
    assert!(matches!(
        gate.admit(&req_for(ProtocolSurface::Agent, &raw_tok, None))
            .await,
        Err(GateDenial::InvalidCredential)
    ));
    owner
        .execute(
            "UPDATE users SET enabled = TRUE WHERE id = $1",
            &[&alice.user],
        )
        .await
        .unwrap();

    // 7b. org_switch_key() and revalidate_agent_grant() cover confirm-time live revalidation.
    assert_eq!(
        ProtocolSurface::Agent.org_switch_key(),
        Some("feature.agent_access")
    );
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = FALSE WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .unwrap();
    assert!(matches!(
        gate.revalidate_agent_grant(alice.user, &grant_id, "mail:read", None)
            .await,
        Err(GateDenial::AgentAccessDisabled)
    ));
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .unwrap();
    let reval = gate
        .revalidate_agent_grant(alice.user, &grant_id, "mail:read", None)
        .await
        .expect("revalidate active agent grant");
    assert_eq!(reval.grant_id, grant_id);
    assert!(reval.scopes.contains("mail:read"));

    // 8. Revoking grant immediately fails closed.
    owner
        .execute(
            "UPDATE agent_grants SET revoked_at = now() WHERE id = $1::text::uuid",
            &[&grant_id],
        )
        .await
        .unwrap();
    assert!(matches!(
        gate.admit(&req_for(ProtocolSurface::Agent, &raw_tok, None))
            .await,
        Err(GateDenial::SessionRevoked)
    ));

    // Cleanup
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = $1 WHERE key = 'feature.agent_access'",
            &[&prev_agent_access],
        )
        .await
        .unwrap();
    let _ = owner
        .execute(
            "DELETE FROM agent_grants WHERE id IN ($1::text::uuid, $2::text::uuid)",
            &[&grant_id, &guest_grant_id],
        )
        .await;
    let _ = owner
        .execute(
            "DELETE FROM guest_accounts WHERE user_id = $1",
            &[&guest.user],
        )
        .await;
    for a in [&alice, &guest] {
        fixture::remove(&owner, a).await.unwrap();
    }
}

#[tokio::test]
async fn agent_oauth_jwt_policy_gate_isolation() {
    use setjoin_authz::principals::TxFactory;
    use setjoin_pg::AdminWorkerPool;

    let _guard = SERIAL.lock().await;

    let Some(db) = Db::for_case("agent_oauth_gate_720") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let app_dsn = db.app.as_deref().unwrap_or(&db.dsn);
    let worker_dsn = std::env::var("DB_WORKER_DSN")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| db.dsn.clone());
    let app_pool = AppPool::from_dsn(app_dsn, 4).unwrap();
    let admin_pool = AdminWorkerPool::from_dsn(&worker_dsn, 2).unwrap();
    let groups = Arc::new(GroupResolver::new(app_pool.clone()));
    let factory = TxFactory::with_admin_pool(app_pool, admin_pool, groups);
    let keys = Arc::new(StaticKeys::new());
    let gate = PolicyGate::from_tx_factory(factory.clone(), keys.clone(), ISSUER)
        .with_denylist(MockDenylist::warm());

    let alice = fixture::account(&owner, "ao720-alice").await.unwrap();
    let grant_id: String = owner
        .query_one(
            "INSERT INTO agent_grants (user_id, name, client_id, token_kind, scopes, expires_at) \
             VALUES ($1, 'Alice OAuth Agent', 'https://client.example/meta.json', 'oauth_client', ARRAY['mail:read','drive:read']::text[], now() + interval '30 days') \
             RETURNING id::text",
            &[&alice.user],
        )
        .await
        .unwrap()
        .get(0);

    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let resource = "https://mail.ag720.test/mcp";

    let valid_claims = json!({
        "iss": ISSUER,
        "sub": alice.user.to_string(),
        "uid": alice.user,
        "email": format!("ao720-alice-{}@example.test", alice.user),
        "typ": "agent_access",
        "aud": [resource],
        "act": {
            "grant_id": grant_id,
            "client_id": "https://client.example/meta.json",
        },
        "scope": "mail:read drive:read",
        "jti": "jti-agent-oauth-720-1",
        "iat": now_ts,
        "nbf": now_ts,
        "exp": now_ts + 900,
    });
    let valid_jwt = keys.sign_es256(&valid_claims);

    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("host"),
        HeaderValue::from_static("mail.ag720.test"),
    );
    headers.insert(
        HeaderName::from_static("origin"),
        HeaderValue::from_static("https://mail.ag720.test"),
    );

    fn make_req<'a>(
        surface: ProtocolSurface,
        tok: &'a str,
        expected_res: &'a str,
        headers: &'a HeaderMap,
        now_ts: i64,
    ) -> GateRequest<'a> {
        GateRequest {
            surface,
            credential: GateCredential::AgentOAuthJwt {
                token: tok,
                expected_resource: expected_res,
            },
            client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            user_agent: "agent-oauth-db-test",
            scheme: "https",
            method: "POST",
            path: "/mcp",
            headers: Some(headers),
            body: Some(b""),
            tls_active: true,
            require_tls: true,
            production: true,
            allowed_origin_host: "",
            required_app: None,
            drive_path: false,
            now_secs: Some(now_ts as f64),
        }
    }

    // 1. Feature OFF fails closed.
    let prev_agent_access: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = FALSE WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .unwrap();
    assert!(matches!(
        gate.admit(&make_req(
            ProtocolSurface::Agent,
            &valid_jwt,
            resource,
            &headers,
            now_ts
        ))
        .await,
        Err(GateDenial::AgentAccessDisabled)
    ));

    // 2. Enable feature -> admits ProtocolSurface::Agent and intersects scopes.
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .unwrap();
    let adm = gate
        .admit(&make_req(
            ProtocolSurface::Agent,
            &valid_jwt,
            resource,
            &headers,
            now_ts,
        ))
        .await
        .unwrap();
    assert_eq!(adm.agent_grant_id(), Some(grant_id.as_str()));
    let agent = adm.mint_agent(&factory).await.unwrap();
    assert_eq!(agent.user().get(), alice.user);
    assert!(agent.has_scope("mail:read"));
    assert!(agent.has_scope("drive:read"));

    for (field, value) in [
        ("iat", json!(i64::MIN)),
        ("iat", json!(now_ts + 900)),
        ("aud", json!([resource, null])),
        ("scope", json!("mail:read\tdrive:read")),
        ("scope", json!("mail:read  drive:read")),
        ("scope", json!("mail:read drive:read ")),
        ("scope", json!("mail:read bad\"scope")),
        ("scope", json!("mail:read bad\\scope")),
        ("scope", json!("mail:read\u{a0}drive:read")),
    ] {
        let mut claims = valid_claims.clone();
        claims[field] = value;
        let jwt = keys.sign_es256(&claims);
        let req = make_req(ProtocolSurface::Agent, &jwt, resource, &headers, now_ts);
        assert_eq!(
            gate.admit(&req).await.unwrap_err(),
            GateDenial::InvalidCredential,
            "invalid {field} = {}",
            claims[field]
        );
    }

    // 3. Rejected on all 11 other surfaces.
    for surface in ProtocolSurface::ALL {
        if surface == ProtocolSurface::Agent {
            continue;
        }
        assert!(matches!(
            gate.admit(&make_req(surface, &valid_jwt, resource, &headers, now_ts))
                .await,
            Err(GateDenial::InvalidCredential)
        ));
    }

    // 4. First-party human JWT cannot be used as AgentOAuthJwt, nor can HS256 agent_access JWT,
    //    nor wrong audience, nor >15m lifetime.
    let human_jwt = keys.sign_es256(&json!({
        "iss": ISSUER,
        "sub": alice.user.to_string(),
        "uid": alice.user,
        "typ": "access",
        "aud": ["mailserver-gateway"],
        "jti": "j-human",
        "fam": "f-human",
        "iat": now_ts,
        "exp": now_ts + 900,
    }));
    assert!(matches!(
        gate.admit(&make_req(
            ProtocolSurface::Agent,
            &human_jwt,
            resource,
            &headers,
            now_ts
        ))
        .await,
        Err(GateDenial::InvalidCredential)
    ));
    let hs_agent_jwt = sign_hs256(
        "hs256-test",
        &json!({
            "iss": ISSUER,
            "sub": alice.user.to_string(),
            "uid": alice.user,
            "typ": "agent_access",
            "aud": [resource],
            "act": { "grant_id": grant_id, "client_id": "https://client.example/meta.json" },
            "scope": "mail:read",
            "jti": "j-hs-forged",
            "iat": now_ts,
            "exp": now_ts + 900,
        }),
    );
    assert!(matches!(
        gate.admit(&make_req(
            ProtocolSurface::Agent,
            &hs_agent_jwt,
            resource,
            &headers,
            now_ts
        ))
        .await,
        Err(GateDenial::InvalidCredential)
    ));
    assert!(matches!(
        gate.admit(&make_req(
            ProtocolSurface::Agent,
            &valid_jwt,
            "https://other.example/mcp",
            &headers,
            now_ts
        ))
        .await,
        Err(GateDenial::InvalidCredential)
    ));
    let too_long_jwt = keys.sign_es256(&json!({
        "iss": ISSUER,
        "sub": alice.user.to_string(),
        "uid": alice.user,
        "typ": "agent_access",
        "aud": [resource],
        "act": { "grant_id": grant_id, "client_id": "https://client.example/meta.json" },
        "scope": "mail:read",
        "jti": "j-long",
        "iat": now_ts,
        "exp": now_ts + 901,
    }));
    assert!(matches!(
        gate.admit(&make_req(
            ProtocolSurface::Agent,
            &too_long_jwt,
            resource,
            &headers,
            now_ts
        ))
        .await,
        Err(GateDenial::InvalidCredential)
    ));

    // 5. Revoking AgentGrant invalidates the already-issued ES256 JWT immediately.
    owner
        .execute(
            "UPDATE agent_grants SET revoked_at = now() WHERE id = $1::text::uuid",
            &[&grant_id],
        )
        .await
        .unwrap();
    assert!(matches!(
        gate.admit(&make_req(
            ProtocolSurface::Agent,
            &valid_jwt,
            resource,
            &headers,
            now_ts
        ))
        .await,
        Err(GateDenial::SessionRevoked)
    ));

    owner
        .execute(
            "UPDATE feature_toggles SET enabled = $1 WHERE key = 'feature.agent_access'",
            &[&prev_agent_access],
        )
        .await
        .unwrap();
    let _ = owner
        .execute(
            "DELETE FROM agent_grants WHERE id = $1::text::uuid",
            &[&grant_id],
        )
        .await;
    fixture::remove(&owner, &alice).await.unwrap();
}

#[tokio::test]
async fn session_denylist_backed_by_admin_worker_pool_loads_listens_via_hub_and_wires_policy_gate()
{
    use setjoin_authz::session_denylist::{
        ProtocolRevocationRow, ProtocolSessionSink, SessionDenylist,
    };
    use setjoin_pg::{AdminWorkerPool, ListenHub};
    use std::sync::Mutex;

    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("t678-session-denylist") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let app_dsn = db.app_dsn();
    let worker_dsn = db
        .worker
        .as_deref()
        .expect("DB_WORKER_DSN required for revocation snapshots");
    let app_pool = AppPool::from_dsn(app_dsn, 4).unwrap();
    let admin_pool = AdminWorkerPool::from_dsn(worker_dsn, 2).unwrap();

    let alice = fixture::account(&owner, "t678-dl-alice").await.unwrap();
    let bob = fixture::account(&owner, "t678-dl-bob").await.unwrap();
    let now = now_unix();

    // Seed a jti revocation for alice and a scope=all revocation for bob.
    owner
        .execute(
            "INSERT INTO session_revocations(user_id, scope, jti, reason, not_before, expires_at) \
             VALUES($1, 'jti', 'revoked-678-jti', 't678', now() - interval '1 minute', now() + interval '1 hour')",
            &[&alice.user],
        )
        .await
        .unwrap();
    owner
        .execute(
            "INSERT INTO session_revocations(user_id, scope, reason, not_before, expires_at) \
             VALUES($1, 'all', 't678', now() - interval '1 minute', now() + interval '1 hour')",
            &[&bob.user],
        )
        .await
        .unwrap();

    struct RecordingSink {
        reconciled: Mutex<Vec<ProtocolRevocationRow>>,
        applied: Mutex<Vec<ProtocolRevocationRow>>,
    }
    impl ProtocolSessionSink for RecordingSink {
        fn reconcile(&self, rows: &[ProtocolRevocationRow]) {
            *self.reconciled.lock().unwrap() = rows.to_vec();
        }
        fn apply(&self, row: &ProtocolRevocationRow) {
            self.applied.lock().unwrap().push(row.clone());
        }
    }
    let sink = Arc::new(RecordingSink {
        reconciled: Mutex::new(Vec::new()),
        applied: Mutex::new(Vec::new()),
    });

    let denylist = Arc::new(SessionDenylist::new(admin_pool));
    denylist.attach_protocol(sink.clone());

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let hub = ListenHub::spawn_with_watch(db.direct.clone(), stop_rx.clone()).unwrap();
    hub.wait_connected().await.unwrap();

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let dl_task = tokio::spawn(denylist.clone().run_with_hub(hub.clone(), async move {
        let _ = shutdown_rx.await;
    }));
    tokio::time::timeout(Duration::from_secs(5), async {
        while !denylist.loaded() || !denylist.listening() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("SessionDenylist loaded and listening via ListenHub");

    let ts = jiff::Timestamp::from_second(now).unwrap();
    assert!(denylist.is_revoked(alice.user, "revoked-678-jti", "", ts));
    assert!(!denylist.is_revoked(alice.user, "other-jti", "", ts));
    assert!(denylist.is_revoked(
        bob.user,
        "",
        "",
        jiff::Timestamp::from_second(now - 120).unwrap()
    ));
    assert!(!denylist.is_revoked(
        bob.user,
        "",
        "",
        jiff::Timestamp::from_second(now + 120).unwrap()
    ));
    assert!(
        sink.reconciled
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.user_id == bob.user && r.scope_all),
        "protocol sink must receive scope=all revocations on reconcile"
    );

    // Register a live session and notify over session_revoke via ListenHub.
    let closed = Arc::new(AtomicBool::new(false));
    let closed_flag = closed.clone();
    let _reg = denylist.register_session(
        alice.user,
        ts,
        "live-678-jti",
        "",
        Arc::new(move || {
            closed_flag.store(true, Ordering::SeqCst);
        }),
    );
    let payload = json!({
        "user_id": alice.user,
        "scope": "jti",
        "jti": "live-678-jti",
        "not_before": jiff::Timestamp::from_second(now).unwrap().to_string(),
        "expires_at": jiff::Timestamp::from_second(now + 3600).unwrap().to_string(),
    })
    .to_string();
    owner
        .execute("SELECT pg_notify('session_revoke', $1)", &[&payload])
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !closed.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("live session closed on session_revoke notification");

    // Verify PolicyGate uses hoisted SessionDenylist via DenylistView.
    let gate = PolicyGate::new(app_pool, Arc::new(StaticKeys::new()), ISSUER)
        .with_denylist(denylist.clone());
    let live_revoked_tok = StaticKeys::new().sign_es256(&json!({
        "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access",
        "uid": alice.user, "email": "alice@678.test", "jti": "live-678-jti",
        "iat": now, "exp": now + 300
    }));
    assert_eq!(
        gate.admit(&base_req(
            ProtocolSurface::Http,
            GateCredential::Jwt {
                token: &live_revoked_tok,
                from_cookie: false,
            },
            None,
        ))
        .await
        .unwrap_err(),
        GateDenial::SessionRevoked
    );

    let _ = shutdown_tx.send(());
    let _ = dl_task.await;
    let _ = stop_tx.send(true);
    let _ = owner
        .execute(
            "DELETE FROM session_revocations WHERE user_id IN ($1, $2)",
            &[&alice.user, &bob.user],
        )
        .await;
    for a in [&alice, &bob] {
        fixture::remove(&owner, a).await.unwrap();
    }
}

#[tokio::test]
async fn device_cache_backed_by_admin_worker_pool_enforces_wipe_and_offline_revocation_in_admit_and_push_revalidate(
) {
    use setjoin_authz::device_cache::DeviceCache;
    use setjoin_pg::AdminWorkerPool;

    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("t678-device-cache") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let app_dsn = db.app_dsn();
    let worker_dsn = db
        .worker
        .as_deref()
        .expect("DB_WORKER_DSN required for revocation snapshots");
    let app_pool = AppPool::from_dsn(app_dsn, 4).unwrap();
    let admin_pool = AdminWorkerPool::from_dsn(worker_dsn, 2).unwrap();

    let alice = fixture::account(&owner, "t678-dc-alice").await.unwrap();
    let saved_dte: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.device_trust_enforcement'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));
    owner
        .execute(
            "INSERT INTO feature_toggles(key, enabled) VALUES('feature.device_trust_enforcement', TRUE) \
             ON CONFLICT(key) DO UPDATE SET enabled = TRUE",
            &[],
        )
        .await
        .unwrap();

    let fp_ok = "dev-678-ok";
    let fp_wiped = "dev-678-wiped";
    let fp_revoked = "dev-678-revoked";
    for (fp, wiped, approval) in [
        (fp_ok, false, "approved"),
        (fp_wiped, true, "approved"),
        (fp_revoked, false, "revoked"),
    ] {
        let hash = Sha256::digest(fp.as_bytes()).to_vec();
        owner
            .execute(
                "INSERT INTO user_devices(user_id, device_name, platform, fingerprint_hash, wipe_requested, offline_approval) \
                 VALUES($1, $2, 'web', $3, $4, $5)",
                &[&alice.user, &fp, &hash, &wiped, &approval],
            )
            .await
            .unwrap();
    }

    let cache = Arc::new(DeviceCache::default());
    assert!(cache.revoked_enabled(None, fp_ok).await);
    assert!(!cache.revoked(&app_pool, Some(&admin_pool), fp_ok).await);
    assert!(cache.revoked(&app_pool, Some(&admin_pool), fp_wiped).await);
    assert!(
        cache
            .revoked(&app_pool, Some(&admin_pool), fp_revoked)
            .await
    );

    let gate = PolicyGate::new(app_pool.clone(), Arc::new(StaticKeys::new()), ISSUER)
        .with_denylist(MockDenylist::warm())
        .with_device_revocation(
            cache
                .clone()
                .into_revocation_view(app_pool.clone(), Some(admin_pool.clone())),
        );
    let now = now_unix();
    let mk_dev_jwt = |dev_id: &str| {
        StaticKeys::new().sign_es256(&json!({
            "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access",
            "uid": alice.user, "email": "alice@dc678.test",
            "device": {"id": dev_id, "trust_tier": "managed", "wipe_requested": false},
            "iat": now - 5, "exp": now + 300
        }))
    };

    assert_eq!(
        gate.admit(&base_req(
            ProtocolSurface::Http,
            GateCredential::Jwt {
                token: &mk_dev_jwt(fp_wiped),
                from_cookie: false,
            },
            None,
        ))
        .await
        .unwrap_err(),
        GateDenial::DeviceRevoked
    );
    assert_eq!(
        gate.admit(&base_req(
            ProtocolSurface::Http,
            GateCredential::Jwt {
                token: &mk_dev_jwt(fp_revoked),
                from_cookie: false,
            },
            None,
        ))
        .await
        .unwrap_err(),
        GateDenial::DeviceRevoked
    );

    let ok_hdrs = headers(&[("host", "mail.test"), ("origin", "https://mail.test")]);
    let ws_adm = gate
        .admit(&base_req(
            ProtocolSurface::WebSocket,
            GateCredential::Jwt {
                token: &mk_dev_jwt(fp_ok),
                from_cookie: true,
            },
            Some(&ok_hdrs),
        ))
        .await
        .expect("clean device admitted");
    assert!(gate
        .revalidate_push_session(&ws_adm, &["mail"], now)
        .await
        .is_ok());

    // Mid-session device wipe -> invalidate cache -> revalidate_push_session catches DeviceRevoked!
    owner
        .execute(
            "UPDATE user_devices SET wipe_requested = TRUE WHERE user_id = $1 AND device_name = $2",
            &[&alice.user, &fp_ok],
        )
        .await
        .unwrap();
    cache.invalidate().await;
    assert_eq!(
        gate.revalidate_push_session(&ws_adm, &["mail"], now)
            .await
            .unwrap_err(),
        GateDenial::DeviceRevoked
    );

    // When feature.device_trust_enforcement is OFF, DeviceCache::revoked returns false.
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = FALSE WHERE key = 'feature.device_trust_enforcement'",
            &[],
        )
        .await
        .unwrap();
    assert!(!cache.revoked(&app_pool, Some(&admin_pool), fp_wiped).await);

    // Cleanup
    owner
        .execute(
            "DELETE FROM user_devices WHERE user_id = $1",
            &[&alice.user],
        )
        .await
        .unwrap();
    if let Some(v) = saved_dte {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled = $1 WHERE key = 'feature.device_trust_enforcement'",
                &[&v],
            )
            .await
            .unwrap();
    }
    fixture::remove(&owner, &alice).await.unwrap();
}

#[tokio::test]
async fn policy_gate_device_bound_external_api_path_terms_acceptance_and_limited_web() {
    use setjoin_authz::device::DeviceResolver;
    use setjoin_config_secret::CryptoProfile;

    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("t678-device-bound-terms-limited-web") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let app_dsn = db.app_dsn();
    let app_pool = AppPool::from_dsn(app_dsn, 4).unwrap();

    let alice = fixture::account(&owner, "t678-ca-alice").await.unwrap();
    let dev_secret = "t678-device-hmac-secret";
    let master = b"t678-master-secret-32-bytes-long!";
    let envelope =
        setjoin_config_secret::seal_column(dev_secret.as_bytes(), master, CryptoProfile::Standard)
            .unwrap();
    let dev_id: i64 = owner
        .query_one(
            "INSERT INTO devices(user_id, fingerprint, hmac_secret_enc, hmac_secret_key_id, enroll_state) \
             VALUES($1, 't678-ca-fp', $2, 'v1', 'approved') RETURNING id",
            &[&alice.user, &envelope],
        )
        .await
        .unwrap()
        .get(0);

    let saved_ca: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.conditional_access'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));
    let saved_dl: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.device_lockdown'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));
    let saved_dte: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.device_trust_enforcement'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));
    owner
        .execute(
            "INSERT INTO feature_toggles(key, enabled) VALUES('feature.conditional_access', TRUE), ('feature.device_lockdown', FALSE), ('feature.device_trust_enforcement', FALSE) \
             ON CONFLICT(key) DO UPDATE SET enabled = EXCLUDED.enabled",
            &[],
        )
        .await
        .unwrap();

    let resolver = Arc::new(DeviceResolver::new(
        app_pool.clone(),
        master.to_vec(),
        CryptoProfile::Standard,
    ));
    let gate = PolicyGate::new(app_pool.clone(), Arc::new(StaticKeys::new()), ISSUER)
        .with_denylist(MockDenylist::warm())
        .with_device_resolver(resolver);

    let now = now_unix();
    let alice_tok = StaticKeys::new().sign_es256(&json!({
        "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access",
        "uid": alice.user, "email": "alice@ca678.test",
        "iat": now - 5, "exp": now + 300
    }));

    // 1. CA policy requiring compliant device (device_bound && enroll_state == 'approved')
    //    even with feature.device_lockdown = FALSE!
    owner
        .execute(
            "INSERT INTO conditional_access_policies(id, priority, name, state, scope_type, scope_target, conditions, actions) \
             VALUES(967801, -678, 't678-require-device-bound', 'on', 'user', $1, '{}', '{\"require_compliant_device\":true}')",
            &[&alice.user.to_string()],
        )
        .await
        .unwrap();
    gate.engine().invalidate().await;

    // Without device proof headers -> blocked (device_bound=false)
    let mut no_dev_req = base_req(
        ProtocolSurface::Http,
        GateCredential::Jwt {
            token: &alice_tok,
            from_cookie: false,
        },
        None,
    );
    no_dev_req.path = "/api/v1/resource?page=2";
    assert!(matches!(
        gate.admit(&no_dev_req).await,
        Err(GateDenial::PolicyBlocked { .. })
    ));

    // Helper to sign device proof headers over a target URI
    let sign_device = |method: &str, uri: &str, body: &[u8], nonce: &str| -> HeaderMap {
        let ts = now.to_string();
        let body_hash = format!("{:x}", Sha256::digest(body));
        let challenge = format!("{dev_id}:{ts}:{method}:{uri}:{body_hash}:{nonce}");
        let mut mac = Hmac::<Sha256>::new_from_slice(dev_secret.as_bytes()).unwrap();
        mac.update(challenge.as_bytes());
        let sig = format!("{:x}", mac.finalize().into_bytes());
        headers(&[
            ("x-device-id", &dev_id.to_string()),
            ("x-device-timestamp", &ts),
            ("x-device-body-sha256", &body_hash),
            ("x-device-nonce", nonce),
            ("x-device-hmac", &sig),
        ])
    };

    // Signing stripped `/v1/resource` (without `/api` or query) MUST fail (#281 item 7)!
    let stripped_hdrs = sign_device("GET", "/v1/resource", b"", "nonce-stripped-678");
    let mut stripped_req = base_req(
        ProtocolSurface::Http,
        GateCredential::Jwt {
            token: &alice_tok,
            from_cookie: false,
        },
        Some(&stripped_hdrs),
    );
    stripped_req.path = "/api/v1/resource?page=2";
    assert!(matches!(
        gate.admit(&stripped_req).await,
        Err(GateDenial::PolicyBlocked { .. })
    ));

    // Signing full external path_and_query `/api/v1/resource?page=2` (WITHOUT stripping `/api`) MUST succeed!
    let full_hdrs = sign_device("GET", "/api/v1/resource?page=2", b"", "nonce-full-678");
    let mut full_req = base_req(
        ProtocolSurface::Http,
        GateCredential::Jwt {
            token: &alice_tok,
            from_cookie: false,
        },
        Some(&full_hdrs),
    );
    full_req.path = "/api/v1/resource?page=2";
    full_req.body = None;
    assert!(matches!(
        gate.admit(&full_req).await,
        Err(GateDenial::PolicyBlocked { .. })
    ));
    full_req.body = Some(b"");
    let adm_dev = gate
        .admit(&full_req)
        .await
        .expect("full external /api path_and_query device proof must satisfy CA device_bound");
    assert!(!adm_dev.limited_web());

    // 2. CA policy with remediation = "terms" and terms_id != 0
    owner
        .execute(
            "DELETE FROM conditional_access_policies WHERE id = 967801",
            &[],
        )
        .await
        .unwrap();
    let tou_id: i64 = owner
        .query_one(
            "INSERT INTO terms_of_use(name, version, body_md, lang, enabled) \
             VALUES('t678-tou', 1, '# Terms', 'en', TRUE) RETURNING id",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO conditional_access_policies(id, priority, name, state, scope_type, scope_target, conditions, actions) \
             VALUES(967802, -677, 't678-require-terms', 'on', 'user', $1, '{}', $2::text::jsonb)",
            &[
                &alice.user.to_string(),
                &json!({"action": "require_terms", "tou_id": tou_id}).to_string(),
            ],
        )
        .await
        .unwrap();
    gate.engine().invalidate().await;

    // Before acceptance -> PolicyBlocked with remediation="terms" & terms_id
    let err = gate
        .admit(&base_req(
            ProtocolSurface::Http,
            GateCredential::Jwt {
                token: &alice_tok,
                from_cookie: false,
            },
            None,
        ))
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        GateDenial::PolicyBlocked {
            ref remediation,
            terms_id,
            ..
        } if remediation == "terms" && terms_id == tou_id
    ));

    // After recording acceptance in terms_of_use_acceptance -> admitted!
    owner
        .execute(
            "INSERT INTO terms_of_use_acceptance(user_id, tou_id, version) VALUES($1, $2, 1)",
            &[&alice.user, &tou_id],
        )
        .await
        .unwrap();
    assert!(gate
        .admit(&base_req(
            ProtocolSurface::Http,
            GateCredential::Jwt {
                token: &alice_tok,
                from_cookie: false,
            },
            None,
        ))
        .await
        .is_ok());

    // 3. CA LimitedWeb grant projection onto GateAdmission::limited_web()
    owner
        .execute(
            "DELETE FROM conditional_access_policies WHERE id = 967802",
            &[],
        )
        .await
        .unwrap();
    owner
        .execute(
            "INSERT INTO conditional_access_policies(id, priority, name, state, scope_type, scope_target, conditions, actions) \
             VALUES(967803, -676, 't678-limited-web', 'on', 'user', $1, '{}', '{\"grants\":[{\"type\":\"limited_web\"}]}')",
            &[&alice.user.to_string()],
        )
        .await
        .unwrap();
    gate.engine().invalidate().await;

    let adm_limited = gate
        .admit(&base_req(
            ProtocolSurface::Http,
            GateCredential::Jwt {
                token: &alice_tok,
                from_cookie: false,
            },
            None,
        ))
        .await
        .expect("limited_web policy admits");
    assert!(adm_limited.limited_web());

    // Cleanup
    owner
        .execute(
            "DELETE FROM conditional_access_policies WHERE id IN (967801, 967802, 967803)",
            &[],
        )
        .await
        .unwrap();
    owner
        .execute("DELETE FROM terms_of_use WHERE id = $1", &[&tou_id])
        .await
        .unwrap();
    owner
        .execute("DELETE FROM devices WHERE id = $1", &[&dev_id])
        .await
        .unwrap();
    if let Some(v) = saved_ca {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled = $1 WHERE key = 'feature.conditional_access'",
                &[&v],
            )
            .await
            .unwrap();
    }
    if let Some(v) = saved_dl {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled = $1 WHERE key = 'feature.device_lockdown'",
                &[&v],
            )
            .await
            .unwrap();
    }
    if let Some(v) = saved_dte {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled = $1 WHERE key = 'feature.device_trust_enforcement'",
                &[&v],
            )
            .await
            .unwrap();
    }
    fixture::remove(&owner, &alice).await.unwrap();
}

#[tokio::test]
async fn policy_gate_attachment_transfer_jwt_first_fallback_previous_secret_and_dpop_sif() {
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use setjoin_authz::policy_gate::AuthKind;

    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("t678-attachment-transfer") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let app_dsn = db.app_dsn();
    let app_pool = AppPool::from_dsn(app_dsn, 4).unwrap();

    let alice = fixture::account(&owner, "t678-att-alice").await.unwrap();

    let saved_tb: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.token_binding'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));
    owner
        .execute(
            "INSERT INTO feature_toggles(key, enabled) VALUES('feature.token_binding', TRUE) \
             ON CONFLICT(key) DO UPDATE SET enabled = EXCLUDED.enabled",
            &[],
        )
        .await
        .unwrap();

    let prev_secret = b"policy-gate-678-previous-attachment-secret!";
    let warm_denylist = MockDenylist::warm();
    let gate = PolicyGate::new(app_pool.clone(), Arc::new(StaticKeys::new()), ISSUER)
        .with_denylist(warm_denylist)
        .with_attachment_secrets(vec![ATT_SECRET.to_vec(), prev_secret.to_vec()]);

    let now = now_unix();
    let member_jwt = StaticKeys::new().sign_es256(&json!({
        "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access",
        "uid": alice.user, "email": "alice@att678.test",
        "iat": now - 5, "exp": now + 300
    }));
    let att_cur = sign_attachment_token(
        ATT_SECRET,
        &json!({
            "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access", "scp": "mail-attachment",
            "uid": alice.user, "email": "alice@att678.test",
            "iat": now - 5, "exp": now + 300
        }),
    );
    let att_prev = sign_attachment_token(
        prev_secret,
        &json!({
            "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access", "scp": "mail-attachment",
            "uid": alice.user, "email": "alice@att678.test",
            "iat": now - 5, "exp": now + 300
        }),
    );

    // 1. JWT-first on AttachmentTransfer GET /api/mail-attachment/* -> AuthKind::JwtBearer
    let mut jwt_req = base_req(
        ProtocolSurface::AttachmentTransfer,
        GateCredential::Jwt {
            token: &member_jwt,
            from_cookie: false,
        },
        None,
    );
    jwt_req.path = "/api/mail-attachment/blob-1?dl=1";
    let adm_jwt = gate.admit(&jwt_req).await.expect("JWT admitted first");
    assert_eq!(adm_jwt.auth_kind(), AuthKind::JwtBearer);

    // 2. Fallback to attachment token (current + previous secret) on GET /api/mail-attachment/* and HEAD /mail-attachment/*
    for (method, path, tok) in [
        ("GET", "/api/mail-attachment/blob-1", att_cur.as_str()),
        ("HEAD", "/mail-attachment/blob-2", att_prev.as_str()),
    ] {
        let mut req = base_req(
            ProtocolSurface::AttachmentTransfer,
            GateCredential::Jwt {
                token: tok,
                from_cookie: false,
            },
            None,
        );
        req.method = method;
        req.path = path;
        let adm = gate.admit(&req).await.expect("attachment fallback admits");
        assert_eq!(adm.auth_kind(), AuthKind::AttachmentToken);
        req.credential = GateCredential::AttachmentToken(tok);
        assert_eq!(
            gate.admit(&req).await.unwrap().auth_kind(),
            AuthKind::AttachmentToken
        );
    }

    // 3. Both credential forms require an attachment download method and path.
    for (method, path) in [
        ("POST", "/api/mail-attachment/blob-1"),
        ("GET", "/api/jmap"),
    ] {
        let mut req = base_req(
            ProtocolSurface::AttachmentTransfer,
            GateCredential::Jwt {
                token: &att_cur,
                from_cookie: false,
            },
            None,
        );
        req.method = method;
        req.path = path;
        assert_eq!(
            gate.admit(&req).await.unwrap_err(),
            GateDenial::InvalidCredential
        );
        req.credential = GateCredential::AttachmentToken(&att_cur);
        assert_eq!(
            gate.admit(&req).await.unwrap_err(),
            GateDenial::InvalidCredential
        );
    }

    // 4. DPoP (`cnf.jkt`) and `sif` enforcement on attachment proofs
    let dpop_key = SigningKey::from_slice(&[7u8; 32]).unwrap();
    let point = dpop_key.verifying_key().to_sec1_point(false);
    let jwk = json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
        "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
    });
    let jkt = setjoin_authz::dpop::thumbprint(&jwk).unwrap();

    let att_dpop = sign_attachment_token(
        ATT_SECRET,
        &json!({
            "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access", "scp": "mail-attachment",
            "uid": alice.user, "email": "alice@att678.test",
            "cnf": {"jkt": jkt},
            "iat": now - 5, "exp": now + 300
        }),
    );
    let mut missing_dpop_req = base_req(
        ProtocolSurface::AttachmentTransfer,
        GateCredential::Jwt {
            token: &att_dpop,
            from_cookie: false,
        },
        None,
    );
    missing_dpop_req.path = "/api/mail-attachment/blob-dpop?dl=1";
    assert_eq!(
        gate.admit(&missing_dpop_req).await.unwrap_err(),
        GateDenial::TokenBindingFailed,
        "attachment proof with cnf.jkt must enforce DPoP"
    );

    // Valid DPoP proof (htu excludes ?dl=1 query string, matching runtime_access.rs:312)
    let member_dpop = StaticKeys::new().sign_es256(&json!({
        "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access",
        "uid": alice.user, "email": "alice@att678.test",
        "cnf": {"jkt": jkt},
        "iat": now - 5, "exp": now + 300
    }));
    let dpop_h =
        URL_SAFE_NO_PAD.encode(json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk}).to_string());
    let valid_dpop_cases: [(&str, ProtocolSurface, &str, &str, bool, &str); 4] = [
        (
            "attachment header",
            ProtocolSurface::AttachmentTransfer,
            &att_dpop,
            "/api/mail-attachment/blob-dpop?dl=1",
            false,
            "dpop-att-678",
        ),
        (
            "attachment cookie",
            ProtocolSurface::AttachmentTransfer,
            &att_dpop,
            "/api/mail-attachment/blob-dpop?dl=1",
            true,
            "dpop-att-678-cookie",
        ),
        (
            "http access jwt header",
            ProtocolSurface::Http,
            &member_dpop,
            "/api/mail/inbox",
            false,
            "dpop-http-678",
        ),
        (
            "http access jwt cookie",
            ProtocolSurface::Http,
            &member_dpop,
            "/api/mail/inbox",
            true,
            "dpop-http-678-cookie",
        ),
    ];
    for (label, surface, token, path, from_cookie, jti) in valid_dpop_cases {
        let htu = format!("https://mail.test{}", path.split('?').next().unwrap());
        let ath = URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()));
        let dpop_p = URL_SAFE_NO_PAD.encode(
            json!({
                "htm": "GET",
                "htu": htu,
                "iat": now,
                "jti": jti,
                "ath": ath,
            })
            .to_string(),
        );
        let dpop_sig: Signature = dpop_key.sign(format!("{dpop_h}.{dpop_p}").as_bytes());
        let dpop_proof = format!(
            "{dpop_h}.{dpop_p}.{}",
            URL_SAFE_NO_PAD.encode(dpop_sig.to_bytes())
        );
        let dpop_hdrs = headers(&[("host", "mail.test"), ("dpop", &dpop_proof)]);
        let mut req = base_req(
            surface,
            GateCredential::Jwt { token, from_cookie },
            Some(&dpop_hdrs),
        );
        req.path = path;
        req.now_secs = Some(now as f64);
        assert!(gate.admit(&req).await.is_ok(), "{label} should be admitted");
    }

    // Expired `sif` on attachment proof -> SignInFrequencyExpired
    let att_sif = sign_attachment_token(
        ATT_SECRET,
        &json!({
            "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access", "scp": "mail-attachment",
            "uid": alice.user, "email": "alice@att678.test",
            "auth_time": now - 600, "sif": 60,
            "iat": now - 5, "exp": now + 300
        }),
    );
    let mut sif_req = base_req(
        ProtocolSurface::AttachmentTransfer,
        GateCredential::AttachmentToken(&att_sif),
        None,
    );
    sif_req.path = "/mail-attachment/blob-sif";
    sif_req.now_secs = Some(now as f64);
    assert_eq!(
        gate.admit(&sif_req).await.unwrap_err(),
        GateDenial::SignInFrequencyExpired,
        "attachment proof with expired sif must be denied"
    );

    // Cleanup
    if let Some(v) = saved_tb {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled = $1 WHERE key = 'feature.token_binding'",
                &[&v],
            )
            .await
            .unwrap();
    }
    fixture::remove(&owner, &alice).await.unwrap();
}

#[tokio::test]
async fn policy_gate_dav_negotiate_protocol_name_tarpit_and_ws_sse_revalidation_all_surfaces() {
    use setjoin_authz::{device_cache::DeviceCache, session_denylist::SessionDenylist};
    use setjoin_pg::AdminWorkerPool;
    use std::sync::Mutex;

    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("t678-dav-ws-sse-surfaces") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let app_dsn = db.app_dsn();
    let worker_dsn = db
        .worker
        .as_deref()
        .expect("DB_WORKER_DSN required for revocation snapshots");
    let app_pool = AppPool::from_dsn(app_dsn, 4).unwrap();
    let admin_pool = AdminWorkerPool::from_dsn(worker_dsn, 2).unwrap();
    let factory = TxFactory::with_admin_pool(
        app_pool.clone(),
        admin_pool.clone(),
        Arc::new(GroupResolver::new(app_pool.clone())),
    );

    let member = fixture::account(&owner, "t678-11s-member").await.unwrap();
    let guest = fixture::account(&owner, "t678-11s-guest").await.unwrap();
    let nomb_slug = format!("t678-nomb-{}", member.user);
    let nomb_email = format!("{nomb_slug}@test.example");
    let nomb_user: i64 = owner
        .query_one(
            "INSERT INTO users(domain_id, username, display_name, email, password_hash, enabled) \
             SELECT domain_id, $2, 'NoMB', $3, 'x', TRUE FROM users WHERE id = $1 RETURNING id",
            &[&member.user, &nomb_slug, &nomb_email],
        )
        .await
        .unwrap()
        .get(0);

    let domain_id: i64 = owner
        .query_one("SELECT domain_id FROM users WHERE id = $1", &[&member.user])
        .await
        .unwrap()
        .get(0);
    let member_email: String = owner
        .query_one("SELECT email FROM users WHERE id = $1", &[&member.user])
        .await
        .unwrap()
        .get(0);
    let guest_email: String = owner
        .query_one("SELECT email FROM users WHERE id = $1", &[&guest.user])
        .await
        .unwrap()
        .get(0);

    let pw = "Surface11-Password-678!";
    let pw_hash = bcrypt::hash_with_result(pw, 4)
        .unwrap()
        .format_for_version(bcrypt::Version::TwoA);
    let app_pw = "surface11-app-pw-678";
    let app_pw_hash: String = Sha256::digest(app_pw.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    owner
        .execute(
            "UPDATE users SET password_hash = $1, krb5_principal = $2 WHERE id = $3",
            &[&pw_hash, &member_email, &member.user],
        )
        .await
        .unwrap();
    owner
        .execute(
            "INSERT INTO app_passwords(user_id, name, token_hash) VALUES($1, 't678-ap', $2)",
            &[&member.user, &app_pw_hash],
        )
        .await
        .unwrap();
    owner
        .execute(
            "INSERT INTO guest_accounts(user_id, invited_email, invited_by_email, host_domain_id, status) \
             VALUES($1, $2, $3, $4, 'active')",
            &[&guest.user, &guest_email, &member_email, &domain_id],
        )
        .await
        .unwrap();
    owner
        .execute(
            "INSERT INTO auth_methods(slug, name, enabled, priority, config_json) \
             VALUES('kerberos', 'Kerberos', TRUE, 10, '{}'::jsonb) \
             ON CONFLICT(slug) DO UPDATE SET enabled = TRUE",
            &[],
        )
        .await
        .unwrap();

    let saved_toggles: Vec<(&'static str, Option<bool>)> = {
        let mut out = Vec::new();
        for k in [
            "feature.conditional_access",
            "feature.device_trust_enforcement",
            "feature.device_lockdown",
            "feature.guest_accounts",
            "feature.chat",
            "feature.agent_access",
        ] {
            let cur = owner
                .query_opt("SELECT enabled FROM feature_toggles WHERE key = $1", &[&k])
                .await
                .unwrap()
                .map(|r| r.get(0));
            out.push((k, cur));
        }
        out
    };
    for (k, val) in [
        ("feature.conditional_access", false),
        ("feature.device_trust_enforcement", false),
        ("feature.device_lockdown", false),
        ("feature.guest_accounts", true),
        ("feature.chat", true),
        ("feature.agent_access", true),
    ] {
        owner
            .execute(
                "INSERT INTO feature_toggles(key, enabled) VALUES($1, $2) \
                 ON CONFLICT(key) DO UPDATE SET enabled = $2",
                &[&k, &val],
            )
            .await
            .unwrap();
    }
    owner
        .execute(
            "INSERT INTO user_app_entitlements(user_id, app, enabled) VALUES($1, 'chat', TRUE) \
             ON CONFLICT(user_id, app) DO UPDATE SET enabled = TRUE",
            &[&guest.user],
        )
        .await
        .unwrap();

    struct ProtocolCapturingThreat {
        protocols: Mutex<Vec<String>>,
        tarpit_delay: Mutex<Option<Duration>>,
    }
    impl ThreatAdapter for ProtocolCapturingThreat {
        fn intercept<'a>(
            &'a self,
            meta: &'a GateThreatMeta,
        ) -> BoxFuture<'a, (GateThreatAction, Duration)> {
            self.protocols.lock().unwrap().push(meta.protocol.clone());
            let delay = *self.tarpit_delay.lock().unwrap();
            Box::pin(async move {
                match delay {
                    Some(d) => (GateThreatAction::Tarpitted, d),
                    None => (GateThreatAction::Allow, Duration::ZERO),
                }
            })
        }
        fn check_account_lockout<'a>(
            &'a self,
            meta: &'a GateThreatMeta,
        ) -> BoxFuture<'a, (GateThreatAction, Duration)> {
            self.protocols.lock().unwrap().push(meta.protocol.clone());
            Box::pin(async { (GateThreatAction::Allow, Duration::ZERO) })
        }
        fn record_result<'a>(
            &'a self,
            meta: &'a GateThreatMeta,
            _success: bool,
            _user_id: i64,
        ) -> BoxFuture<'a, ()> {
            self.protocols.lock().unwrap().push(meta.protocol.clone());
            Box::pin(async {})
        }
        fn record_ip_failure<'a>(&'a self, meta: &'a GateThreatMeta) -> BoxFuture<'a, ()> {
            self.protocols.lock().unwrap().push(meta.protocol.clone());
            Box::pin(async {})
        }
        fn evaluate_post_auth<'a>(
            &'a self,
            _meta: &'a mut GateThreatMeta,
        ) -> BoxFuture<'a, (GateThreatAction, String)> {
            Box::pin(async { (GateThreatAction::Allow, String::new()) })
        }
    }

    let threat = Arc::new(ProtocolCapturingThreat {
        protocols: Mutex::new(Vec::new()),
        tarpit_delay: Mutex::new(None),
    });
    let chain = Arc::new(Chain::default());
    chain.reload(&app_pool).await.unwrap();
    let denylist = Arc::new(SessionDenylist::new(admin_pool.clone()));
    denylist.refresh_once().await.unwrap();
    let devices = Arc::new(DeviceCache::default());

    let gate = PolicyGate::from_tx_factory(factory.clone(), Arc::new(StaticKeys::new()), ISSUER)
        .with_auth_chain(chain)
        .with_kerberos(Arc::new(MockKerberos(member_email.clone())))
        .with_threat(threat.clone())
        .with_denylist(denylist.clone())
        .with_device_revocation(
            devices
                .clone()
                .into_revocation_view(app_pool.clone(), Some(admin_pool.clone())),
        )
        .with_guest_allowlist(Arc::new(MockAllowlist))
        .with_attachment_secrets(vec![ATT_SECRET.to_vec()]);

    // 1. DAV / DriveNativeToken Negotiate uses exact surface.protocol_name() and caller-side tarpit
    let neg_hdrs = headers(&[
        ("authorization", "Negotiate YII="),
        ("host", "mail.test"),
        ("origin", "https://mail.test"),
    ]);
    for (surface, expected_proto) in [
        (ProtocolSurface::CalDav, "caldav"),
        (ProtocolSurface::CardDav, "carddav"),
        (ProtocolSurface::DriveNativeToken, "http"),
    ] {
        threat.protocols.lock().unwrap().clear();
        let mut req = base_req(
            surface,
            GateCredential::Negotiate { headers: &neg_hdrs },
            Some(&neg_hdrs),
        );
        req.method = "POST";
        gate.admit(&req)
            .await
            .unwrap_or_else(|e| panic!("{surface:?} Negotiate failed: {e:?}"));
        let seen = threat.protocols.lock().unwrap().clone();
        assert!(
            !seen.is_empty() && seen.iter().all(|p| p == expected_proto),
            "{surface:?} Negotiate must pass protocol={expected_proto}, saw {seen:?}"
        );
    }

    // Negotiate on non-DAV surface (Imap) must be refused
    assert_eq!(
        gate.admit(&base_req(
            ProtocolSurface::Imap,
            GateCredential::Negotiate { headers: &neg_hdrs },
            Some(&neg_hdrs),
        ))
        .await
        .unwrap_err(),
        GateDenial::InvalidCredential
    );

    // Tarpit delay returns ThreatRejected { delay } without sleeping inside PolicyGate::admit
    *threat.tarpit_delay.lock().unwrap() = Some(Duration::from_millis(500));
    let started = std::time::Instant::now();
    let tarpit_err = gate
        .admit(&base_req(
            ProtocolSurface::CalDav,
            GateCredential::Negotiate { headers: &neg_hdrs },
            Some(&neg_hdrs),
        ))
        .await
        .unwrap_err();
    assert_eq!(
        tarpit_err,
        GateDenial::ThreatRejected {
            delay: Duration::from_millis(500)
        }
    );
    assert!(
        started.elapsed() < Duration::from_millis(250),
        "PolicyGate::admit must return ThreatRejected {{ delay }} without sleeping inline"
    );
    *threat.tarpit_delay.lock().unwrap() = None;

    // 2. SSE non-guest requires primary mailbox; guest allowed when feature.guest_accounts=true + entitlement
    let now = now_unix();
    let nomb_jwt = StaticKeys::new().sign_es256(&json!({
        "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access",
        "uid": nomb_user, "email": nomb_email,
        "iat": now - 5, "exp": now + 300
    }));
    let member_jwt = StaticKeys::new().sign_es256(&json!({
        "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access",
        "uid": member.user, "email": member_email,
        "jti": "t678-ws-jti", "fam": "t678-ws-fam",
        "iat": now - 5, "exp": now + 300
    }));
    let guest_jwt = StaticKeys::new().sign_es256(&json!({
        "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access", "acct": "guest",
        "uid": guest.user, "email": guest_email,
        "iat": now - 5, "exp": now + 300
    }));

    assert_eq!(
        gate.admit(&base_req(
            ProtocolSurface::Sse,
            GateCredential::Jwt {
                token: &nomb_jwt,
                from_cookie: false,
            },
            None,
        ))
        .await
        .unwrap_err(),
        GateDenial::NoPrimaryMailbox,
        "SSE non-guest without primary mailbox must fail with NoPrimaryMailbox"
    );

    // 3. revalidate_push_session enforces expires_at, non-guest app entitlement, and guest deactivation
    let ok_hdrs = headers(&[("host", "mail.test"), ("origin", "https://mail.test")]);
    let ws_adm = gate
        .admit(&base_req(
            ProtocolSurface::WebSocket,
            GateCredential::Jwt {
                token: &member_jwt,
                from_cookie: true,
            },
            Some(&ok_hdrs),
        ))
        .await
        .unwrap();
    assert!(gate
        .revalidate_push_session(&ws_adm, &["mail", "chat"], now)
        .await
        .is_ok());
    // Expired token -> SessionRevoked
    assert_eq!(
        gate.revalidate_push_session(&ws_adm, &["mail"], now + 300)
            .await
            .unwrap_err(),
        GateDenial::SessionRevoked
    );

    // Non-guest app entitlement denial (proving NO `!is_guest` short-circuit!)
    owner
        .execute(
            "INSERT INTO user_app_entitlements(user_id, app, enabled) VALUES($1, 'chat', FALSE) \
             ON CONFLICT(user_id, app) DO UPDATE SET enabled = FALSE",
            &[&member.user],
        )
        .await
        .unwrap();
    assert_eq!(
        gate.revalidate_push_session(&ws_adm, &["mail", "chat"], now)
            .await
            .unwrap_err(),
        GateDenial::EntitlementDenied("chat".into()),
        "revalidate_push_session must check app entitlement for non-guests too"
    );
    owner
        .execute(
            "DELETE FROM user_app_entitlements WHERE user_id = $1",
            &[&member.user],
        )
        .await
        .unwrap();

    // SSE guest admission + revalidation
    let sse_guest_adm = gate
        .admit(&base_req(
            ProtocolSurface::Sse,
            GateCredential::Jwt {
                token: &guest_jwt,
                from_cookie: false,
            },
            None,
        ))
        .await
        .expect("SSE guest admitted when feature.guest_accounts=true");
    assert!(sse_guest_adm.is_guest());
    assert!(gate
        .revalidate_push_session(&sse_guest_adm, &["chat"], now)
        .await
        .is_ok());

    // Guest deactivated mid-SSE -> revalidate_push_session catches GuestInactive!
    owner
        .execute(
            "UPDATE guest_accounts SET status = 'disabled' WHERE user_id = $1",
            &[&guest.user],
        )
        .await
        .unwrap();
    assert_eq!(
        gate.revalidate_push_session(&sse_guest_adm, &["chat"], now)
            .await
            .unwrap_err(),
        GateDenial::GuestInactive
    );
    owner
        .execute(
            "UPDATE guest_accounts SET status = 'active' WHERE user_id = $1",
            &[&guest.user],
        )
        .await
        .unwrap();

    // The ordinary service grant uses the same actor as the other credentials.
    let agent_token = format!("sja_matrix_{}", member.user);
    let agent_hash = format!("{:x}", Sha256::digest(agent_token.as_bytes()));
    owner.execute(
        "INSERT INTO agent_grants(user_id, name, token_hash, token_prefix, scopes, expires_at) \
         VALUES ($1, 'protocol matrix', $2, 'sja_matr', ARRAY['mail:read']::text[], now() + interval '1 hour')",
        &[&member.user, &agent_hash],
    ).await.unwrap();
    let att_tok = sign_attachment_token(
        ATT_SECRET,
        &json!({
            "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access", "scp": "mail-attachment",
            "uid": member.user, "email": member_email,
            "iat": now - 5, "exp": now + 300
        }),
    );
    let mut admitted = Vec::new();
    for surface in ProtocolSurface::ALL {
        let mut req = match surface {
            ProtocolSurface::Agent => base_req(
                surface,
                GateCredential::AgentToken(&agent_token),
                Some(&ok_hdrs),
            ),
            ProtocolSurface::Http | ProtocolSurface::Jmap | ProtocolSurface::Sse => base_req(
                surface,
                GateCredential::Jwt {
                    token: &member_jwt,
                    from_cookie: false,
                },
                Some(&ok_hdrs),
            ),
            ProtocolSurface::WebSocket => base_req(
                surface,
                GateCredential::Jwt {
                    token: &member_jwt,
                    from_cookie: true,
                },
                Some(&ok_hdrs),
            ),
            ProtocolSurface::AttachmentTransfer => {
                let mut r = base_req(
                    surface,
                    GateCredential::Jwt {
                        token: &att_tok,
                        from_cookie: false,
                    },
                    None,
                );
                r.path = "/api/mail-attachment/blob-11s";
                r
            }
            ProtocolSurface::CalDav | ProtocolSurface::CardDav => base_req(
                surface,
                GateCredential::Password {
                    email: &member_email,
                    secret: app_pw,
                },
                None,
            ),
            ProtocolSurface::DriveNativeToken => {
                let mut r = base_req(
                    surface,
                    GateCredential::Password {
                        email: &member_email,
                        secret: app_pw,
                    },
                    Some(&ok_hdrs),
                );
                r.method = "POST";
                r
            }
            ProtocolSurface::Imap | ProtocolSurface::SmtpSubmission | ProtocolSurface::Ldap => {
                base_req(
                    surface,
                    GateCredential::Password {
                        email: &member_email,
                        secret: pw,
                    },
                    None,
                )
            }
        };
        if surface == ProtocolSurface::DriveNativeToken {
            req.path = "/api/drive/native-token";
        }
        let adm = gate
            .admit(&req)
            .await
            .unwrap_or_else(|e| panic!("surface {surface:?} admission failed: {e:?}"));
        assert_eq!(adm.user_id(), member.user);
        assert_eq!(adm.surface(), surface);
        admitted.push(req);
    }

    owner.execute(
        "INSERT INTO session_revocations(user_id, scope, not_before, expires_at, reason) \
         VALUES($1, 'all', now() + interval '1 minute', now() + interval '1 hour', 't678-surface-matrix')",
        &[&member.user],
    ).await.unwrap();
    for req in admitted {
        assert_eq!(
            gate.admit(&req).await.unwrap_err(),
            GateDenial::SessionRevoked,
            "{:?}",
            req.surface
        );
    }
    owner
        .execute(
            "DELETE FROM session_revocations WHERE user_id=$1 AND reason='t678-surface-matrix'",
            &[&member.user],
        )
        .await
        .unwrap();

    // Cleanup
    for (k, orig) in saved_toggles {
        if let Some(v) = orig {
            owner
                .execute(
                    "UPDATE feature_toggles SET enabled = $1 WHERE key = $2",
                    &[&v, &k],
                )
                .await
                .unwrap();
        }
    }
    owner
        .execute(
            "UPDATE auth_methods SET enabled = FALSE WHERE slug = 'kerberos'",
            &[],
        )
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM user_app_entitlements WHERE user_id = $1",
            &[&guest.user],
        )
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM guest_accounts WHERE user_id = $1",
            &[&guest.user],
        )
        .await
        .unwrap();
    owner
        .execute("DELETE FROM users WHERE id = $1", &[&nomb_user])
        .await
        .unwrap();
    for a in [&member, &guest] {
        fixture::remove(&owner, a).await.unwrap();
    }
}

#[tokio::test]
async fn policy_runtime_in_authz_builds_without_worker_pool_wires_denylist_devices_attachment_secrets_and_listen_hub(
) {
    use setjoin_authz::policy_runtime::{PolicyRuntime, PolicyRuntimeConfig};
    use setjoin_config_secret::CryptoProfile;

    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("t678-policy-runtime") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let app_dsn = db.app_dsn();
    let worker_dsn = db
        .worker
        .as_deref()
        .expect("DB_WORKER_DSN required for revocation snapshots");

    let alice = fixture::account(&owner, "t678-rt-alice").await.unwrap();
    let dev_secret = "t678-rt-device-hmac";
    let master = b"t678-rt-master-secret-32-bytes!!";
    let envelope =
        setjoin_config_secret::seal_column(dev_secret.as_bytes(), master, CryptoProfile::Standard)
            .unwrap();
    let dev_id: i64 = owner
        .query_one(
            "INSERT INTO devices(user_id, fingerprint, hmac_secret_enc, hmac_secret_key_id, enroll_state) \
             VALUES($1, 't678-rt-fp', $2, 'v1', 'approved') RETURNING id",
            &[&alice.user, &envelope],
        )
        .await
        .unwrap()
        .get(0);
    let dev_fp = "t678-rt-user-dev";
    let dev_hash = Sha256::digest(dev_fp.as_bytes()).to_vec();
    owner
        .execute(
            "INSERT INTO user_devices(user_id, device_name, platform, fingerprint_hash, wipe_requested, offline_approval) \
             VALUES($1, $2, 'web', $3, FALSE, 'approved')",
            &[&alice.user, &dev_fp, &dev_hash],
        )
        .await
        .unwrap();

    let saved_toggles: Vec<(&'static str, Option<bool>)> = {
        let mut out = Vec::new();
        for k in [
            "feature.conditional_access",
            "feature.device_trust_enforcement",
            "feature.device_lockdown",
        ] {
            let cur = owner
                .query_opt("SELECT enabled FROM feature_toggles WHERE key = $1", &[&k])
                .await
                .unwrap()
                .map(|r| r.get(0));
            out.push((k, cur));
        }
        out
    };
    for (k, val) in [
        ("feature.conditional_access", true),
        ("feature.device_trust_enforcement", true),
        ("feature.device_lockdown", false),
    ] {
        owner
            .execute(
                "INSERT INTO feature_toggles(key, enabled) VALUES($1, $2) \
                 ON CONFLICT(key) DO UPDATE SET enabled = $2",
                &[&k, &val],
            )
            .await
            .unwrap();
    }
    owner
        .execute(
            "INSERT INTO conditional_access_policies(id, priority, name, state, scope_type, scope_target, conditions, actions) \
             VALUES(967810, -678, 't678-rt-dev-bound', 'on', 'user', $1, '{}', '{\"require_compliant_device\":true}')",
            &[&alice.user.to_string()],
        )
        .await
        .unwrap();

    let prev_att_secret = b"policy-gate-678-rt-previous-attachment-secret!";
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let runtime = PolicyRuntime::build(
        PolicyRuntimeConfig::new(app_dsn, worker_dsn, ISSUER)
            .with_direct_dsn(&db.direct)
            .with_pool_sizes(4, 2)
            .with_attachment_secrets(ATT_SECRET.to_vec(), Some(prev_att_secret.to_vec()))
            .with_device_secret(master.to_vec(), CryptoProfile::Standard),
        Arc::new(StaticKeys::new()),
        None,
        stop_rx,
    )
    .await
    .expect("PolicyRuntime::build");

    runtime
        .listen_hub()
        .expect("ListenHub active")
        .wait_connected()
        .await
        .expect("ListenHub connected");
    assert!(
        runtime.denylist().loaded(),
        "SessionDenylist must be warm after build"
    );

    let now = now_unix();
    let tok = StaticKeys::new().sign_es256(&json!({
        "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access",
        "uid": alice.user, "email": "alice@rt678.test",
        "jti": "rt-678-jti",
        "device": {"id": dev_fp, "trust_tier": "managed", "wipe_requested": false},
        "iat": now - 5, "exp": now + 300
    }));

    // 1. Device HMAC proof over `/api/v1/rt?k=v` satisfies CA `device_bound` via PolicyRuntime's PolicyGate
    let ts = now.to_string();
    let body_hash = format!("{:x}", Sha256::digest(b""));
    let challenge = format!("{dev_id}:{ts}:GET:/api/v1/rt?k=v:{body_hash}:rt-nonce-678");
    let mut mac = Hmac::<Sha256>::new_from_slice(dev_secret.as_bytes()).unwrap();
    mac.update(challenge.as_bytes());
    let sig = format!("{:x}", mac.finalize().into_bytes());
    let dev_hdrs = headers(&[
        ("x-device-id", &dev_id.to_string()),
        ("x-device-timestamp", &ts),
        ("x-device-body-sha256", &body_hash),
        ("x-device-nonce", "rt-nonce-678"),
        ("x-device-hmac", &sig),
        ("host", "mail.test"),
        ("origin", "https://mail.test"),
    ]);
    let mut http_req = base_req(
        ProtocolSurface::Http,
        GateCredential::Jwt {
            token: &tok,
            from_cookie: false,
        },
        Some(&dev_hdrs),
    );
    http_req.path = "/api/v1/rt?k=v";
    let adm = runtime
        .policy_gate()
        .admit(&http_req)
        .await
        .expect("PolicyRuntime gate admits with device proof");
    assert_eq!(adm.user_id(), alice.user);

    // 2. AttachmentTransfer with retiring previous secret works via PolicyRuntime
    let att_tok = sign_attachment_token(
        prev_att_secret,
        &json!({
            "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access", "scp": "mail-attachment",
            "uid": alice.user, "email": "alice@rt678.test",
            "device": {"id": dev_fp, "trust_tier": "managed", "wipe_requested": false},
            "iat": now - 5, "exp": now + 300
        }),
    );
    let mut att_req = base_req(
        ProtocolSurface::AttachmentTransfer,
        GateCredential::Jwt {
            token: &att_tok,
            from_cookie: false,
        },
        Some(&dev_hdrs),
    );
    att_req.path = "/api/mail-attachment/rt-blob";
    // Reuse fresh nonce for attachment device proof
    let challenge2 =
        format!("{dev_id}:{ts}:GET:/api/mail-attachment/rt-blob:{body_hash}:rt-nonce-678-att");
    let mut mac2 = Hmac::<Sha256>::new_from_slice(dev_secret.as_bytes()).unwrap();
    mac2.update(challenge2.as_bytes());
    let sig2 = format!("{:x}", mac2.finalize().into_bytes());
    let dev_hdrs2 = headers(&[
        ("x-device-id", &dev_id.to_string()),
        ("x-device-timestamp", &ts),
        ("x-device-body-sha256", &body_hash),
        ("x-device-nonce", "rt-nonce-678-att"),
        ("x-device-hmac", &sig2),
    ]);
    att_req.headers = Some(&dev_hdrs2);
    assert!(runtime.policy_gate().admit(&att_req).await.is_ok());

    // A subscriber observes both policy changes while reusing the same runtime and session.
    let request = base_req(
        ProtocolSurface::Http,
        GateCredential::Jwt {
            token: &tok,
            from_cookie: false,
        },
        None,
    );
    for restricted in [true, false] {
        if restricted {
            owner.execute(
                r#"UPDATE conditional_access_policies SET actions = '{"grants":[{"type":"limited_web"}]}' WHERE id = 967810"#,
                &[],
            ).await.unwrap();
        } else {
            owner
                .execute(
                    "DELETE FROM conditional_access_policies WHERE id = 967810",
                    &[],
                )
                .await
                .unwrap();
        }
        owner
            .execute("SELECT pg_notify('conditional_access', '{}')", &[])
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                match runtime.policy_gate().admit(&request).await {
                    Ok(admission) if admission.limited_web() == restricted => break,
                    Ok(_) | Err(GateDenial::PolicyBlocked { .. }) => {
                        tokio::time::sleep(Duration::from_millis(20)).await
                    }
                    Err(error) => {
                        panic!("admitting member after conditional_access notification: {error}")
                    }
                }
            }
        })
        .await
        .expect("conditional_access invalidation changes the policy for the next admission");
    }

    // 3. ListenHub device_policy invalidates DeviceCache immediately
    owner
        .execute(
            "UPDATE user_devices SET wipe_requested = TRUE WHERE user_id = $1 AND device_name = $2",
            &[&alice.user, &dev_fp],
        )
        .await
        .unwrap();
    owner
        .execute(
            "SELECT pg_notify('device_policy', '{\"action\":\"wipe_armed\"}')",
            &[],
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !runtime
            .device_cache()
            .revoked(runtime.app_pool(), Some(runtime.admin_pool()), dev_fp)
            .await
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("device_policy notification must invalidate DeviceCache via ListenHub");
    assert_eq!(
        runtime
            .policy_gate()
            .revalidate_push_session(&adm, &["mail"], now)
            .await
            .unwrap_err(),
        GateDenial::DeviceRevoked
    );

    let hub = runtime.listen_hub().unwrap().clone();
    runtime.shutdown().await;
    assert!(hub.subscribe("session_revoke").await.is_err());
    drop(stop_tx);

    // Cleanup
    owner
        .execute(
            "DELETE FROM user_devices WHERE user_id = $1",
            &[&alice.user],
        )
        .await
        .unwrap();
    owner
        .execute("DELETE FROM devices WHERE id = $1", &[&dev_id])
        .await
        .unwrap();
    for (k, orig) in saved_toggles {
        if let Some(v) = orig {
            owner
                .execute(
                    "UPDATE feature_toggles SET enabled = $1 WHERE key = $2",
                    &[&v, &k],
                )
                .await
                .unwrap();
        }
    }
    fixture::remove(&owner, &alice).await.unwrap();
}

#[tokio::test]
async fn slice1_t679_optional_guest_belt_dav_device_bound_and_ws_guest_mailbox() {
    use setjoin_authz::policy_runtime::{PolicyRuntime, PolicyRuntimeConfig};
    use setjoin_config_secret::CryptoProfile;

    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("t679-slice1-policy-gate") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let app_dsn = db.app_dsn();
    let worker_dsn = db.worker_dsn();
    let app_pool = AppPool::from_dsn(app_dsn, 4).unwrap();
    let admin_pool = setjoin_pg::AdminWorkerPool::from_dsn(worker_dsn, 2).unwrap();

    let alice = fixture::account(&owner, "t679-s1-alice").await.unwrap();
    let alice_email = format!("t679-s1-alice-{}@test.example", alice.user);
    owner
        .execute(
            "UPDATE users SET email = $2 WHERE id = $1",
            &[&alice.user, &alice_email],
        )
        .await
        .unwrap();
    let app_pw = "s1-caldav-app-pw-1234";
    let app_pw_hash: String = Sha256::digest(app_pw.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    owner
        .execute(
            "INSERT INTO app_passwords(user_id, name, token_hash) VALUES($1, 's1-dav', $2)",
            &[&alice.user, &app_pw_hash],
        )
        .await
        .unwrap();

    // Active guest with a primary mailbox + chat entitlement (no mail entitlement)
    let guest = fixture::account(&owner, "t679-s1-guest").await.unwrap();
    let guest_email = format!("t679-s1-guest-{}@test.example", guest.user);
    let domain_id: i64 = owner
        .query_one(
            "SELECT domain_id FROM mailboxes WHERE id = $1",
            &[&guest.mailbox],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO guest_accounts(user_id, invited_email, invited_by_email, host_domain_id, status) \
             VALUES($1, $2, $3, $4, 'active')",
            &[&guest.user, &guest_email, &alice_email, &domain_id],
        )
        .await
        .unwrap();
    owner
        .execute(
            "INSERT INTO user_app_entitlements(user_id, app, enabled) VALUES($1, 'chat', TRUE) \
             ON CONFLICT(user_id, app) DO UPDATE SET enabled = TRUE",
            &[&guest.user],
        )
        .await
        .unwrap();

    // Active guest WITHOUT a primary mailbox
    let guest_no_mb_email = format!("t679-s1-guest-nomb-{}@test.example", guest.user);
    let guest_no_mb_slug = format!("t679-s1-gnm-{}", guest.user);
    let guest_no_mb: i64 = owner
        .query_one(
            "INSERT INTO users(domain_id, username, display_name, email, password_hash, enabled) \
             SELECT domain_id, $2, 'GuestNoMB', $3, 'x', TRUE FROM users WHERE id = $1 RETURNING id",
            &[&guest.user, &guest_no_mb_slug, &guest_no_mb_email],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO guest_accounts(user_id, invited_email, invited_by_email, host_domain_id, status) \
             VALUES($1, $2, $3, $4, 'active')",
            &[&guest_no_mb, &guest_no_mb_email, &alice_email, &domain_id],
        )
        .await
        .unwrap();

    let dev_secret = "t679-s1-device-hmac-secret";
    let master = b"t679-master-secret-32-bytes-long!";
    let envelope =
        setjoin_config_secret::seal_column(dev_secret.as_bytes(), master, CryptoProfile::Standard)
            .unwrap();
    let dev_id: i64 = owner
        .query_one(
            "INSERT INTO devices(user_id, fingerprint, hmac_secret_enc, hmac_secret_key_id, enroll_state) \
             VALUES($1, 't679-s1-fp', $2, 'v1', 'approved') RETURNING id",
            &[&alice.user, &envelope],
        )
        .await
        .unwrap()
        .get(0);

    let toggle_keys = [
        "feature.conditional_access",
        "feature.device_trust_enforcement",
        "feature.device_lockdown",
        "feature.token_binding",
        "feature.guest_accounts",
        "feature.chat",
    ];
    let mut saved_toggles = Vec::new();
    for k in toggle_keys {
        let cur: Option<bool> = owner
            .query_opt("SELECT enabled FROM feature_toggles WHERE key = $1", &[&k])
            .await
            .unwrap()
            .map(|r| r.get(0));
        saved_toggles.push((k, cur));
        owner
            .execute(
                "INSERT INTO feature_toggles(key, enabled) VALUES($1, $2) \
                 ON CONFLICT(key) DO UPDATE SET enabled = $2",
                &[&k, &(k == "feature.chat")],
            )
            .await
            .unwrap();
    }

    struct AllowThreat;
    impl ThreatAdapter for AllowThreat {
        fn intercept<'a>(
            &'a self,
            _meta: &'a GateThreatMeta,
        ) -> BoxFuture<'a, (GateThreatAction, Duration)> {
            Box::pin(async { (GateThreatAction::Allow, Duration::ZERO) })
        }
        fn check_account_lockout<'a>(
            &'a self,
            _meta: &'a GateThreatMeta,
        ) -> BoxFuture<'a, (GateThreatAction, Duration)> {
            Box::pin(async { (GateThreatAction::Allow, Duration::ZERO) })
        }
        fn record_result<'a>(
            &'a self,
            _meta: &'a GateThreatMeta,
            _success: bool,
            _user_id: i64,
        ) -> BoxFuture<'a, ()> {
            Box::pin(async {})
        }
        fn record_ip_failure<'a>(&'a self, _meta: &'a GateThreatMeta) -> BoxFuture<'a, ()> {
            Box::pin(async {})
        }
        fn evaluate_post_auth<'a>(
            &'a self,
            _meta: &'a mut GateThreatMeta,
        ) -> BoxFuture<'a, (GateThreatAction, String)> {
            Box::pin(async { (GateThreatAction::Allow, String::new()) })
        }
    }

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let mut cfg = PolicyRuntimeConfig::new(app_dsn, worker_dsn, ISSUER);
    cfg.app_pool_size = 4;
    cfg.worker_pool_size = 2;
    cfg.device_hmac_key = master.to_vec();
    cfg.crypto_profile = CryptoProfile::Standard;
    cfg.guest_allowlist = Some(Arc::new(MockAllowlist));
    cfg.threat = Some(Arc::new(AllowThreat));
    let runtime = PolicyRuntime::build_with_pools(
        cfg,
        app_pool.clone(),
        admin_pool,
        Arc::new(StaticKeys::new()),
        None,
        stop_rx,
    )
    .await
    .unwrap();
    let gate = runtime.policy_gate();

    // 1. any_runtime_gate_flag_on reflects the 5 runtime flags
    assert!(!gate.any_runtime_gate_flag_on().await.unwrap());
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key = 'feature.conditional_access'",
            &[],
        )
        .await
        .unwrap();
    assert!(gate.any_runtime_gate_flag_on().await.unwrap());
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key = 'feature.device_lockdown'",
            &[],
        )
        .await
        .unwrap();

    // 2. check_optional_guest_belt: missing/invalid -> Ok; guest on allowlist vs off allowlist
    let now = now_unix();
    let guest_jwt = StaticKeys::new().sign_es256(&json!({
        "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access",
        "uid": guest.user, "email": guest_email, "guest": true,
        "iat": now - 5, "exp": now + 300
    }));
    let empty = HeaderMap::new();
    assert!(gate
        .check_optional_guest_belt(&empty, "GET", "/any", ProtocolSurface::Http)
        .await
        .is_ok());
    let bad_hdrs = headers(&[("authorization", "Bearer not-a-jwt")]);
    assert!(gate
        .check_optional_guest_belt(&bad_hdrs, "GET", "/any", ProtocolSurface::Http)
        .await
        .is_ok());
    let guest_hdrs = headers(&[("authorization", &format!("Bearer {guest_jwt}"))]);
    assert_eq!(
        gate.check_optional_guest_belt(
            &guest_hdrs,
            "GET",
            "/api/guest/ping",
            ProtocolSurface::Http
        )
        .await
        .unwrap_err(),
        GateDenial::GuestNotFound,
        "feature.guest_accounts=false must return GuestNotFound"
    );
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key = 'feature.guest_accounts'",
            &[],
        )
        .await
        .unwrap();
    assert!(gate
        .check_optional_guest_belt(&guest_hdrs, "GET", "/api/guest/ping", ProtocolSurface::Http)
        .await
        .is_ok());
    assert_eq!(
        gate.check_optional_guest_belt(
            &guest_hdrs,
            "GET",
            "/api/mail/folders",
            ProtocolSurface::Http
        )
        .await
        .unwrap_err(),
        GateDenial::GuestNotFound
    );

    // 3. WebSocket enforces feature.guest_accounts=false, primary mailbox on active guests,
    //    and admits active guests with a primary mailbox without "mail" entitlement.
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = FALSE WHERE key = 'feature.guest_accounts'",
            &[],
        )
        .await
        .unwrap();
    let ws_hdrs = headers(&[("host", "mail.test"), ("origin", "https://mail.test")]);
    assert_eq!(
        gate.admit(&base_req(
            ProtocolSurface::WebSocket,
            GateCredential::Jwt {
                token: &guest_jwt,
                from_cookie: true,
            },
            Some(&ws_hdrs),
        ))
        .await
        .unwrap_err(),
        GateDenial::GuestNotFound,
        "WebSocket must refuse guests when feature.guest_accounts is disabled"
    );
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key = 'feature.guest_accounts'",
            &[],
        )
        .await
        .unwrap();
    let guest_no_mb_jwt = StaticKeys::new().sign_es256(&json!({
        "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access",
        "uid": guest_no_mb, "email": guest_no_mb_email, "acct": "guest",
        "iat": now - 5, "exp": now + 300
    }));
    assert_eq!(
        gate.admit(&base_req(
            ProtocolSurface::WebSocket,
            GateCredential::Jwt {
                token: &guest_no_mb_jwt,
                from_cookie: true,
            },
            Some(&ws_hdrs),
        ))
        .await
        .unwrap_err(),
        GateDenial::NoPrimaryMailbox,
        "WebSocket must require a primary mailbox for active guests"
    );
    let ws_adm = gate
        .admit(&base_req(
            ProtocolSurface::WebSocket,
            GateCredential::Jwt {
                token: &guest_jwt,
                from_cookie: true,
            },
            Some(&ws_hdrs),
        ))
        .await
        .expect("active guest with primary mailbox must be admitted on WebSocket");
    assert!(ws_adm.is_guest());
    assert!(ws_adm.primary_mailbox().is_some());
    gate.revalidate_push_session(&ws_adm, &["chat"], now)
        .await
        .expect("guest with chat entitlement must pass revalidate_push_session");
    assert_eq!(
        gate.revalidate_push_session(&ws_adm, &["drive"], now)
            .await
            .unwrap_err(),
        GateDenial::EntitlementDenied("drive".into())
    );

    // 4. CalDAV Basic with X-Device-* HMAC headers passes device_lockdown + CA require_compliant_device
    owner
        .execute(
            "INSERT INTO conditional_access_policies(id, priority, name, state, scope_type, scope_target, conditions, actions) \
             VALUES(967901, -679, 't679-caldav-dev', 'on', 'user', $1, '{}', '{\"require_compliant_device\":true}') \
             ON CONFLICT(id) DO UPDATE SET scope_target = EXCLUDED.scope_target, state = 'on', conditions = '{}', actions = '{\"require_compliant_device\":true}'",
            &[&alice.user.to_string()],
        )
        .await
        .unwrap();
    gate.engine().invalidate().await;
    let ts = now.to_string();
    let body_hash = format!("{:x}", Sha256::digest(b""));
    let nonce = "t679-s1-dav-nonce";
    let challenge = format!("{dev_id}:{ts}:PROPFIND:/caldav/:{body_hash}:{nonce}");
    let mut mac = Hmac::<Sha256>::new_from_slice(dev_secret.as_bytes()).unwrap();
    mac.update(challenge.as_bytes());
    let sig = format!("{:x}", mac.finalize().into_bytes());
    let dav_dev_hdrs = headers(&[
        ("x-device-id", &dev_id.to_string()),
        ("x-device-timestamp", &ts),
        ("x-device-body-sha256", &body_hash),
        ("x-device-nonce", nonce),
        ("x-device-hmac", &sig),
    ]);
    let mut dav_req = base_req(
        ProtocolSurface::CalDav,
        GateCredential::Password {
            email: &alice_email,
            secret: app_pw,
        },
        Some(&dav_dev_hdrs),
    );
    dav_req.method = "PROPFIND";
    dav_req.path = "/caldav/";
    assert!(gate.admit(&dav_req).await.is_ok());

    // 5. admit_with_denied_user returns UserPrincipal on EntitlementDenied
    owner
        .execute(
            "INSERT INTO user_app_entitlements(user_id, app, enabled) VALUES($1, 'calendar', FALSE) \
             ON CONFLICT(user_id, app) DO UPDATE SET enabled = FALSE",
            &[&alice.user],
        )
        .await
        .unwrap();
    let empty_hdrs = HeaderMap::new();
    let mut dav_no_dev = base_req(
        ProtocolSurface::CalDav,
        GateCredential::Password {
            email: &alice_email,
            secret: app_pw,
        },
        Some(&empty_hdrs),
    );
    dav_no_dev.method = "PROPFIND";
    dav_no_dev.path = "/caldav/";
    // Remove lockdown/CA so Stage 8 triggers
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = FALSE WHERE key IN ('feature.conditional_access','feature.device_lockdown')",
            &[],
        )
        .await
        .unwrap();
    let (err, denied_user) = gate
        .admit_with_denied_user(&dav_no_dev, None)
        .await
        .unwrap_err();
    assert_eq!(err, GateDenial::EntitlementDenied("calendar".into()));
    assert_eq!(
        denied_user.expect("UserPrincipal returned").user().get(),
        alice.user
    );
    assert!(gate.has_threat());

    // 6. DriveNativeToken admits drive-scoped JWT without `iat` (matches push::authenticate_drive)
    let drive_no_iat_jwt = sign_hs256(
        "mailserver-drive-native-1",
        &json!({
            "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access", "scp": "drive",
            "uid": alice.user, "email": alice_email, "exp": now + 300
        }),
    );
    let drive_adm = gate
        .admit(&base_req(
            ProtocolSurface::DriveNativeToken,
            GateCredential::Jwt {
                token: &drive_no_iat_jwt,
                from_cookie: false,
            },
            None,
        ))
        .await
        .expect("DriveNativeToken must admit source JWT without iat");
    assert!(!drive_adm.to_push_identity().has_issued_at());

    let _ = stop_tx.send(true);
    runtime.shutdown().await;
    owner
        .execute(
            "DELETE FROM conditional_access_policies WHERE id = 967901",
            &[],
        )
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM user_app_entitlements WHERE user_id IN ($1,$2)",
            &[&alice.user, &guest.user],
        )
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM guest_accounts WHERE user_id IN ($1,$2)",
            &[&guest.user, &guest_no_mb],
        )
        .await
        .unwrap();
    owner
        .execute("DELETE FROM users WHERE id = $1", &[&guest_no_mb])
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM user_devices WHERE user_id = $1",
            &[&alice.user],
        )
        .await
        .unwrap();
    owner
        .execute("DELETE FROM devices WHERE id = $1", &[&dev_id])
        .await
        .unwrap();
    for (k, orig) in saved_toggles {
        if let Some(v) = orig {
            owner
                .execute(
                    "UPDATE feature_toggles SET enabled = $1 WHERE key = $2",
                    &[&v, &k],
                )
                .await
                .unwrap();
        } else {
            owner
                .execute("DELETE FROM feature_toggles WHERE key = $1", &[&k])
                .await
                .unwrap();
        }
    }
    fixture::remove(&owner, &guest).await.unwrap();
    fixture::remove(&owner, &alice).await.unwrap();
}

#[tokio::test]
async fn shared_policy_runtime_reads_current_groups_after_membership_listener_stops() {
    use setjoin_authz::policy_runtime::{PolicyRuntime, PolicyRuntimeConfig};
    use setjoin_pg::ListenHub;

    let Some(db) = Db::for_case("675-membership-listener-lifetime") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let account = fixture::account(&owner, "675-group-listener-lifetime")
        .await
        .unwrap();
    let group_id = 967509_i64;
    let config =
        PolicyRuntimeConfig::new(db.app_dsn(), db.worker_dsn(), ISSUER).with_pool_sizes(2, 2);
    for stop_hub in [true, false] {
        let (_hub_stop, hub_shutdown) = tokio::sync::watch::channel(false);
        let hub = ListenHub::spawn_with_watch(&db.direct, hub_shutdown).unwrap();
        hub.wait_connected().await.unwrap();
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        let runtime = PolicyRuntime::build(
            config.clone(),
            Arc::new(StaticKeys::new()),
            Some(hub.clone()),
            shutdown,
        )
        .await
        .unwrap();
        let groups = runtime.group_resolver().clone();
        let before = groups.resolve(account.user).await.unwrap();
        assert!(Arc::ptr_eq(
            &before,
            &groups.resolve(account.user).await.unwrap()
        ));
        if stop_hub {
            hub.shutdown().await;
        } else {
            stop.send(true).unwrap();
        }
        owner
            .execute(
                "INSERT INTO user_group_members(user_id, group_id) VALUES ($1, $2)",
                &[&account.user, &group_id],
            )
            .await
            .unwrap();
        assert!(
            groups
                .resolve(account.user)
                .await
                .unwrap()
                .has_ca_group(CaGroupId::new(group_id).unwrap()),
            "a group added after listener shutdown must be visible on the next read"
        );
        owner
            .execute(
                "DELETE FROM user_group_members WHERE user_id = $1 AND group_id = $2",
                &[&account.user, &group_id],
            )
            .await
            .unwrap();
        assert!(
            !groups
                .resolve(account.user)
                .await
                .unwrap()
                .has_ca_group(CaGroupId::new(group_id).unwrap()),
            "subsequent reads must remain uncached"
        );
        assert_eq!(groups.cached_len(), 0);
        runtime.shutdown().await;
        hub.shutdown().await;
    }
    // Register the subscription while the hub has never connected. The fixture
    // uses an absent local socket so the initial offline state is deterministic.
    let (_hub_stop, shutdown) = tokio::sync::watch::channel(false);
    let hub = ListenHub::spawn_with_watch(
        "host=/nonexistent/setjoin-675-member-socket dbname=setjoin",
        shutdown,
    )
    .unwrap();
    let (_stop, shutdown) = tokio::sync::watch::channel(false);
    let runtime = PolicyRuntime::build(
        config,
        Arc::new(StaticKeys::new()),
        Some(hub.clone()),
        shutdown,
    )
    .await
    .unwrap();
    let groups = runtime.group_resolver();
    let first = groups.resolve(account.user).await.unwrap();
    assert!(!Arc::ptr_eq(
        &first,
        &groups.resolve(account.user).await.unwrap()
    ));
    assert_eq!(groups.cached_len(), 0);
    runtime.shutdown().await;
    hub.shutdown().await;
    fixture::remove(&owner, &account).await.unwrap();
}

#[tokio::test]
async fn policy_runtime_full_builder_and_optional_guest_belt_db() {
    use setjoin_authz::policy_runtime::{pre_auth_read, PolicyRuntime, PolicyRuntimeConfig};

    let _serial = SERIAL.lock().await;
    let db = Db::for_case("policy_runtime_full_builder_and_optional_guest_belt_db")
        .expect("database fixture required (set TEST_DB_DSN or DB_DSN)");
    let owner = db.connect().await.unwrap();
    let alice = fixture::account(&owner, "prt-alice").await.unwrap();
    let app_dsn = db.app_dsn();
    let worker_dsn = db.worker_dsn();

    struct StubLimiter;
    impl EdgeLimiter for StubLimiter {
        fn allow(&self, _client_ip: &str, _surface: ProtocolSurface) -> bool {
            true
        }
    }
    struct StubAllowlist;
    impl GuestAllowlist for StubAllowlist {
        fn allows(&self, _method: &str, _path: &str) -> bool {
            false
        }
    }

    let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let mut cfg = PolicyRuntimeConfig::new(app_dsn, worker_dsn, ISSUER)
        .with_audit_keys("enc-key-test", "hmac-key-test")
        .with_effect_concurrency(2)
        .with_edge_limiter(Arc::new(StubLimiter))
        .with_guest_allowlist(Arc::new(StubAllowlist));
    cfg.manage_auth_chain = true;
    cfg.direct_dsn = Some(db.direct.clone());

    let runtime = PolicyRuntime::build(cfg, Arc::new(StaticKeys::new()), None, stop_rx)
        .await
        .expect("PolicyRuntime::build");
    assert!(runtime.auth_chain().is_some());
    assert!(runtime.listen_hub().is_some());
    assert!(runtime.tx_factory().app_pool().has_audit_keys());

    let rows = pre_auth_read(Some(runtime.admin_pool()), "SELECT 1::int4", &[])
        .await
        .expect("pre_auth_read");
    assert_eq!(rows[0].get::<_, i32>(0), 1);

    // check_optional_guest_belt with valid active member JWT returns Ok(())
    let keys = StaticKeys::new();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let tok = keys.sign_es256(&json!({
        "iss": ISSUER,
        "sub": alice.user.to_string(),
        "uid": alice.user,
        "email": "prt-alice@example.test",
        "typ": "access",
        "aud": ["mailserver-gateway"],
        "jti": "jti-prt-1",
        "fam": "fam-prt-1",
        "iat": now,
        "nbf": now,
        "exp": now + 300,
    }));
    let mut h = HeaderMap::new();
    h.insert(
        hyper::header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {tok}")).unwrap(),
    );
    runtime
        .policy_gate()
        .check_optional_guest_belt(&h, "GET", "/api/v1/mail", ProtocolSurface::Http)
        .await
        .expect("active member passes check_optional_guest_belt");

    runtime.shutdown().await;
    fixture::remove(&owner, &alice).await.unwrap();
}

#[tokio::test]
async fn policy_gate_tls_csrf_protocol_switch_and_device_cache_db() {
    use setjoin_authz::device_cache::DeviceCache;
    use setjoin_authz::policy_runtime::{PolicyRuntime, PolicyRuntimeConfig};

    let _serial = SERIAL.lock().await;
    let db = Db::for_case("policy_gate_tls_csrf_protocol_switch_and_device_cache_db")
        .expect("database fixture required (set TEST_DB_DSN or DB_DSN)");
    let owner = db.connect().await.unwrap();
    let alice = fixture::account(&owner, "pg-edge-alice").await.unwrap();
    let keys = Arc::new(StaticKeys::new());
    let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let cfg = PolicyRuntimeConfig::new(db.app_dsn(), db.worker_dsn(), ISSUER);
    let runtime = PolicyRuntime::build(cfg, keys.clone(), None, stop_rx)
        .await
        .expect("PolicyRuntime::build");
    let gate = runtime.policy_gate();

    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let mut h = HeaderMap::new();
    h.insert(hyper::header::HOST, HeaderValue::from_static("mail.test"));
    // 1. TlsRequired
    let req_tls = GateRequest {
        surface: ProtocolSurface::Http,
        credential: GateCredential::Jwt {
            token: "bad",
            from_cookie: false,
        },
        client_ip: ip,
        user_agent: "ua",
        scheme: "https",
        method: "GET",
        path: "/api/v1/mail",
        headers: Some(&h),
        body: Some(b""),
        tls_active: false,
        require_tls: true,
        production: true,
        allowed_origin_host: "mail.test",
        required_app: None,
        drive_path: false,
        now_secs: None,
    };
    assert!(matches!(
        gate.admit(&req_tls).await,
        Err(GateDenial::TlsRequired)
    ));

    // 2. CsrfOrOriginRejected on Agent POST with bad origin
    let mut bad_origin_h = HeaderMap::new();
    bad_origin_h.insert(hyper::header::HOST, HeaderValue::from_static("mail.test"));
    bad_origin_h.insert("origin", HeaderValue::from_static("https://evil.test"));
    let req_csrf = GateRequest {
        surface: ProtocolSurface::Agent,
        credential: GateCredential::AgentToken("sja_invalid"),
        headers: Some(&bad_origin_h),
        method: "POST",
        path: "/mcp",
        tls_active: true,
        ..req_tls
    };
    assert!(matches!(
        gate.admit(&req_csrf).await,
        Err(GateDenial::CsrfOrOriginRejected)
    ));

    // 3. AgentAccessDisabled when feature.agent_access = false
    let orig_agent: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));
    owner
        .execute(
            "INSERT INTO feature_toggles (key, enabled) VALUES ('feature.agent_access', false)              ON CONFLICT (key) DO UPDATE SET enabled = false",
            &[],
        )
        .await
        .unwrap();
    let mut ok_h = HeaderMap::new();
    ok_h.insert(hyper::header::HOST, HeaderValue::from_static("mail.test"));
    ok_h.insert("origin", HeaderValue::from_static("https://mail.test"));
    let req_agent = GateRequest {
        headers: Some(&ok_h),
        ..req_csrf
    };
    assert!(matches!(
        gate.admit(&req_agent).await,
        Err(GateDenial::AgentAccessDisabled)
    ));
    if let Some(v) = orig_agent {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled = $1 WHERE key = 'feature.agent_access'",
                &[&v],
            )
            .await
            .unwrap();
    } else {
        owner
            .execute(
                "DELETE FROM feature_toggles WHERE key = 'feature.agent_access'",
                &[],
            )
            .await
            .unwrap();
    }

    // 4. DeviceCache::revoked_enabled against real AdminWorkerPool
    let dc = DeviceCache::new();
    assert!(
        !dc.revoked_enabled(Some(runtime.admin_pool()), "nonexistent-fp")
            .await
    );

    // 5. ProtocolDisabled("feature.caldav") when feature.caldav = false
    let orig_caldav: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.caldav'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));
    owner
        .execute(
            "INSERT INTO feature_toggles (key, enabled) VALUES ('feature.caldav', false)              ON CONFLICT (key) DO UPDATE SET enabled = false",
            &[],
        )
        .await
        .unwrap();
    let now = now_unix();
    let tok = keys.sign_es256(&json!({
        "iss": ISSUER,
        "sub": alice.user.to_string(),
        "uid": alice.user,
        "email": "pg-edge-alice@example.test",
        "typ": "access",
        "aud": ["mailserver-gateway"],
        "jti": "jti-caldav-off",
        "fam": "fam-caldav-off",
        "iat": now,
        "nbf": now,
        "exp": now + 300,
    }));
    let mut cal_h = HeaderMap::new();
    cal_h.insert(hyper::header::HOST, HeaderValue::from_static("mail.test"));
    let req_cal = GateRequest {
        surface: ProtocolSurface::CalDav,
        credential: GateCredential::Jwt {
            token: &tok,
            from_cookie: false,
        },
        method: "PROPFIND",
        path: "/dav/cal",
        headers: Some(&cal_h),
        tls_active: true,
        ..req_tls
    };
    assert!(matches!(
        gate.admit(&req_cal).await,
        Err(GateDenial::ProtocolDisabled("feature.caldav"))
    ));
    if let Some(v) = orig_caldav {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled = $1 WHERE key = 'feature.caldav'",
                &[&v],
            )
            .await
            .unwrap();
    } else {
        owner
            .execute(
                "DELETE FROM feature_toggles WHERE key = 'feature.caldav'",
                &[],
            )
            .await
            .unwrap();
    }

    runtime.shutdown().await;
    fixture::remove(&owner, &alice).await.unwrap();
}

#[tokio::test]
async fn policy_gate_denylist_subscription_and_edge_branches_db() {
    use setjoin_authz::session_denylist::SessionDenylist;
    use setjoin_pg::{AdminWorkerPool, AppPool, ListenHub, Timeouts};
    use tokio::sync::watch;

    let _serial = SERIAL.lock().await;
    let db = Db::for_case("policy_gate_denylist_edge_branches_db")
        .expect("database fixture required (set TEST_DB_DSN or DB_DSN)");
    let owner = db.connect().await.unwrap();
    let alice = fixture::account(&owner, "pg-edge2-alice").await.unwrap();
    let app = AppPool::from_dsn(db.app_dsn(), 4).unwrap();
    let admin = AdminWorkerPool::from_dsn(db.worker_dsn(), 2).unwrap();

    // 1. Live SessionDenylist ListenHub subscription + valid & malformed NOTIFY
    let (stop_tx, _stop_rx) = watch::channel(false);
    let hub = ListenHub::spawn_with_watch(&db.direct, stop_tx.subscribe()).unwrap();
    hub.wait_connected().await.unwrap();
    let dl = Arc::new(SessionDenylist::new(admin.clone()));
    let (dl_stop_tx, dl_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let dl_task = tokio::spawn({
        let dl = dl.clone();
        let hub = hub.clone();
        async move {
            let _ = dl
                .run_with_hub(hub, async {
                    let _ = dl_stop_rx.await;
                })
                .await;
        }
    });
    tokio::time::timeout(Duration::from_secs(3), async {
        while !dl.listening() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("SessionDenylist listening");
    owner
        .execute("SELECT pg_notify('session_revoke', 'not-valid-json')", &[])
        .await
        .unwrap();
    owner
        .execute(
            "SELECT pg_notify('session_revoke', $1)",
            &[&serde_json::json!({
                "user_id": alice.user,
                "scope": "all",
                "not_before": jiff::Timestamp::now().to_string(),
            })
            .to_string()],
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    let _ = dl_stop_tx.send(());

    // 2. Top-level authorize_* / admit_attachment convenience wrappers in authz::lib
    let keys = Arc::new(StaticKeys::new());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let tok = keys.sign_es256(&json!({
        "iss": ISSUER,
        "sub": alice.user.to_string(),
        "uid": alice.user,
        "email": format!("pg-edge2-alice-{}@test.example", alice.user),
        "typ": "access",
        "aud": ["mailserver-gateway"],
        "jti": "jti-edge2-1",
        "fam": "fam-edge2-1",
        "iat": now,
        "nbf": now,
        "exp": now + 300,
    }));
    let h = headers(&[("authorization", &format!("Bearer {tok}"))]);
    let _ = setjoin_authz::authorize_drive_request(
        &app,
        keys.as_ref(),
        ISSUER,
        &h,
        "https",
        "/drive/files",
    )
    .await;
    let _ =
        setjoin_authz::authorize_console_request(&app, keys.as_ref(), ISSUER, &h, "https").await;
    let _ = setjoin_authz::admit_attachment(&app, &h, ISSUER, &[b"secret"]).await;
    let _ = setjoin_authz::authorize_drive_user_request(
        &app,
        keys.as_ref(),
        ISSUER,
        &h,
        "https",
        "/drive/files",
    )
    .await;
    let _ = setjoin_authz::authorize_drive_user_request(
        &app,
        keys.as_ref(),
        ISSUER,
        &h,
        "https",
        "/api/v1/mail",
    )
    .await;

    // 3. PolicyGate::admit Negotiate non-negotiate & DriveNativeToken CSRF & Guest branches
    let (_rt_stop_tx, rt_stop_rx) = watch::channel(false);
    let runtime = setjoin_authz::policy_runtime::PolicyRuntime::build(
        setjoin_authz::policy_runtime::PolicyRuntimeConfig::new(
            db.app_dsn(),
            db.worker_dsn(),
            ISSUER,
        ),
        keys.clone(),
        None,
        rt_stop_rx,
    )
    .await
    .expect("PolicyRuntime::build");
    let gate = runtime.policy_gate();
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let req_base = GateRequest {
        surface: ProtocolSurface::WebSocket,
        credential: GateCredential::Negotiate { headers: &h },
        client_ip: ip,
        user_agent: "ua",
        scheme: "https",
        method: "GET",
        path: "/jmap",
        headers: Some(&h),
        body: Some(b""),
        tls_active: true,
        require_tls: false,
        production: true,
        allowed_origin_host: "mail.test",
        required_app: None,
        drive_path: false,
        now_secs: Some(now as f64),
    };
    assert!(matches!(
        gate.admit(&req_base).await,
        Err(GateDenial::InvalidCredential)
    ));

    let mut bad_ori = HeaderMap::new();
    bad_ori.insert(hyper::header::HOST, HeaderValue::from_static("mail.test"));
    bad_ori.insert("origin", HeaderValue::from_static("https://evil.test"));
    let req_drive_no_hdrs = GateRequest {
        surface: ProtocolSurface::DriveNativeToken,
        credential: GateCredential::Jwt {
            token: "bad",
            from_cookie: false,
        },
        method: "POST",
        headers: None,
        ..req_base
    };
    assert!(matches!(
        gate.admit(&req_drive_no_hdrs).await,
        Err(GateDenial::CsrfOrOriginRejected)
    ));
    let req_drive_bad_ori = GateRequest {
        headers: Some(&bad_ori),
        ..req_drive_no_hdrs
    };
    assert!(matches!(
        gate.admit(&req_drive_bad_ori).await,
        Err(GateDenial::CsrfOrOriginRejected)
    ));

    // 4. runtime_tx_factory(..., None, ...) + hub shutdown cleanup
    let (tx_stop_tx, tx_stop_rx) = watch::channel(false);
    let (_txf, handle) = setjoin_authz::policy_runtime::runtime_tx_factory(
        app.clone(),
        None,
        Some(&hub),
        tx_stop_rx,
    )
    .await
    .unwrap();
    assert!(handle.is_some());
    let _ = tx_stop_tx.send(true);
    let _ = stop_tx.send(true);
    hub.shutdown().await;
    let _ = dl_task.await;
    if let Some(h_task) = handle {
        let _ = h_task.await;
    }

    // 5. revalidate_push_session disabled protocol toggle branch
    let orig_caldav: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.caldav'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));
    owner
        .execute(
            "INSERT INTO feature_toggles(key, enabled) VALUES('feature.caldav', true)              ON CONFLICT (key) DO UPDATE SET enabled = true",
            &[],
        )
        .await
        .unwrap();
    let req_caldav = GateRequest {
        surface: ProtocolSurface::CalDav,
        credential: GateCredential::Jwt {
            token: &tok,
            from_cookie: false,
        },
        headers: Some(&h),
        path: "/dav/cal",
        ..req_base
    };
    let adm = gate
        .admit(&req_caldav)
        .await
        .expect("admit valid CalDAV JWT");
    owner
        .execute(
            "INSERT INTO feature_toggles(key, enabled) VALUES('feature.caldav', false)              ON CONFLICT (key) DO UPDATE SET enabled = false",
            &[],
        )
        .await
        .unwrap();
    assert!(matches!(
        gate.revalidate_push_session(&adm, &[], now).await,
        Err(GateDenial::ProtocolDisabled("feature.caldav"))
    ));
    match orig_caldav {
        Some(v) => {
            owner
                .execute(
                    "UPDATE feature_toggles SET enabled = $1 WHERE key = 'feature.caldav'",
                    &[&v],
                )
                .await
                .unwrap();
        }
        None => {
            owner
                .execute(
                    "DELETE FROM feature_toggles WHERE key = 'feature.caldav'",
                    &[],
                )
                .await
                .unwrap();
        }
    }

    // 6. PolicyGate on closed pool to exercise timeout/unavailable paths in revalidate
    let bad_app = AppPool::from_dsn_with(
        "postgres://postgres@127.0.0.1:1/setjoin",
        1,
        Timeouts {
            pool_wait: Duration::from_millis(20),
            create: Duration::from_millis(20),
            statement: Duration::from_millis(20),
        },
    )
    .unwrap();
    let bad_gate = PolicyGate::new(bad_app, keys, ISSUER);
    assert!(bad_gate
        .revalidate_push_session(&adm, &["mail"], now)
        .await
        .is_err());

    runtime.shutdown().await;
    fixture::remove(&owner, &alice).await.unwrap();
}

#[tokio::test]
async fn policy_gate_guest_threat_and_kerberos_branches_db() {
    use setjoin_authz::policy_runtime::{PolicyRuntime, PolicyRuntimeConfig};
    use tokio::sync::watch;

    struct RejectPostThreat;
    impl ThreatAdapter for RejectPostThreat {
        fn intercept<'a>(
            &'a self,
            _meta: &'a GateThreatMeta,
        ) -> BoxFuture<'a, (GateThreatAction, Duration)> {
            Box::pin(async { (GateThreatAction::Allow, Duration::ZERO) })
        }
        fn check_account_lockout<'a>(
            &'a self,
            _meta: &'a GateThreatMeta,
        ) -> BoxFuture<'a, (GateThreatAction, Duration)> {
            Box::pin(async { (GateThreatAction::Allow, Duration::ZERO) })
        }
        fn record_result<'a>(
            &'a self,
            _meta: &'a GateThreatMeta,
            _success: bool,
            _user_id: i64,
        ) -> BoxFuture<'a, ()> {
            Box::pin(async {})
        }
        fn record_ip_failure<'a>(&'a self, _meta: &'a GateThreatMeta) -> BoxFuture<'a, ()> {
            Box::pin(async {})
        }
        fn evaluate_post_auth<'a>(
            &'a self,
            _meta: &'a mut GateThreatMeta,
        ) -> BoxFuture<'a, (GateThreatAction, String)> {
            Box::pin(async { (GateThreatAction::Reject, "threat-blocked".into()) })
        }
    }

    let _serial = SERIAL.lock().await;
    let db = Db::for_case("policy_gate_guest_threat_kerb_db")
        .expect("database fixture required (set TEST_DB_DSN or DB_DSN)");
    let owner = db.connect().await.unwrap();
    let alice = fixture::account(&owner, "pg-edge3-alice").await.unwrap();
    let guest = fixture::account(&owner, "pg-edge3-guest").await.unwrap();
    let domain_id: i64 = owner
        .query_one("SELECT domain_id FROM users WHERE id = $1", &[&alice.user])
        .await
        .unwrap()
        .get(0);
    let alice_email: String = owner
        .query_one("SELECT email FROM users WHERE id = $1", &[&alice.user])
        .await
        .unwrap()
        .get(0);
    let guest_email: String = owner
        .query_one("SELECT email FROM users WHERE id = $1", &[&guest.user])
        .await
        .unwrap()
        .get(0);
    let pw = "TestPass123!";
    let pw_hash = bcrypt::hash_with_result(pw, 4)
        .unwrap()
        .format_for_version(bcrypt::Version::TwoA);
    owner
        .execute(
            "UPDATE users SET password_hash = $1, krb5_principal = $2 WHERE id = $3",
            &[&pw_hash, &alice_email, &alice.user],
        )
        .await
        .unwrap();
    owner
        .execute(
            "UPDATE users SET krb5_principal = $1 WHERE id = $2",
            &[&guest_email, &guest.user],
        )
        .await
        .unwrap();
    owner
        .execute(
            "INSERT INTO guest_accounts(user_id, invited_email, invited_by_email, host_domain_id, status) \
             VALUES($1, $2, $3, $4, 'active') \
             ON CONFLICT (user_id) DO UPDATE SET status = 'active'",
            &[&guest.user, &guest_email, &alice_email, &domain_id],
        )
        .await
        .unwrap();

    let orig_imap: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.imap'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));
    let orig_caldav: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.caldav'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));
    owner
        .execute(
            "INSERT INTO feature_toggles(key, enabled) VALUES ('feature.imap', true), ('feature.caldav', true) \
             ON CONFLICT (key) DO UPDATE SET enabled = true",
            &[],
        )
        .await
        .unwrap();

    let keys = Arc::new(StaticKeys::new());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let alice_tok = keys.sign_es256(&json!({
        "iss": ISSUER,
        "sub": alice.user.to_string(),
        "uid": alice.user,
        "email": alice_email,
        "typ": "access",
        "adm": true,
        "aud": ["mailserver-gateway"],
        "jti": "jti-p3-a",
        "fam": "fam-p3-a",
        "iat": now,
        "nbf": now,
        "exp": now + 300,
    }));
    let guest_tok = keys.sign_es256(&json!({
        "iss": ISSUER,
        "sub": guest.user.to_string(),
        "uid": guest.user,
        "email": guest_email,
        "acct": "guest",
        "typ": "access",
        "aud": ["mailserver-gateway"],
        "jti": "jti-p3-g",
        "fam": "fam-p3-g",
        "iat": now,
        "nbf": now,
        "exp": now + 300,
    }));

    // 1. PolicyRuntime with RejectPostThreat: Password auth with headers=None triggers PolicyBlocked (L1987-1992)
    let (_tx1, rx1) = watch::channel(false);
    let cfg1 = PolicyRuntimeConfig::new(db.app_dsn(), db.worker_dsn(), ISSUER)
        .with_kerberos(Arc::new(MockKerberos(alice_email.clone())))
        .with_threat(Arc::new(RejectPostThreat));
    let rt1 = PolicyRuntime::build(cfg1, keys.clone(), None, rx1)
        .await
        .expect("rt1");
    let gate1 = rt1.policy_gate();

    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let h_alice = headers(&[("authorization", &format!("Bearer {alice_tok}"))]);
    let req_alice = GateRequest {
        surface: ProtocolSurface::Http,
        credential: GateCredential::Jwt {
            token: &alice_tok,
            from_cookie: false,
        },
        client_ip: ip,
        user_agent: "ua",
        scheme: "https",
        method: "GET",
        path: "/api/v1/mail",
        headers: Some(&h_alice),
        body: Some(b""),
        tls_active: true,
        require_tls: false,
        production: true,
        allowed_origin_host: "mail.test",
        required_app: None,
        drive_path: false,
        now_secs: Some(now as f64),
    };
    let req_imap_pw = GateRequest {
        surface: ProtocolSurface::Imap,
        credential: GateCredential::Password {
            email: &alice_email,
            secret: pw,
        },
        headers: None,
        path: "/imap",
        ..req_alice
    };
    assert!(matches!(
        gate1.admit(&req_imap_pw).await,
        Err(GateDenial::PolicyBlocked { .. })
    ));

    // Guest on IMAP hits GuestRefused
    let req_guest_imap = GateRequest {
        surface: ProtocolSurface::Imap,
        credential: GateCredential::Jwt {
            token: &guest_tok,
            from_cookie: false,
        },
        path: "/imap",
        ..req_alice
    };
    assert!(matches!(
        gate1.admit(&req_guest_imap).await,
        Err(GateDenial::GuestRefused)
    ));
    rt1.shutdown().await;

    // 2. PolicyRuntime with MockKerberos(guest_email): CalDav Negotiate hits GuestRefused (L2112); admin JWT hits to_authorized(true)
    let (_tx2, rx2) = watch::channel(false);
    let cfg2 = PolicyRuntimeConfig::new(db.app_dsn(), db.worker_dsn(), ISSUER)
        .with_kerberos(Arc::new(MockKerberos(guest_email.clone())))
        .with_guest_allowlist(Arc::new(MockAllowlist));
    let rt2 = PolicyRuntime::build(cfg2, keys.clone(), None, rx2)
        .await
        .expect("rt2");
    let gate2 = rt2.policy_gate();

    let adm_alice = gate2.admit(&req_alice).await.expect("admit admin alice");
    let _ = adm_alice.to_authorized(rt2.app_pool(), true).await;

    let neg_hdrs = headers(&[("authorization", "Negotiate YII="), ("host", "mail.test")]);
    let req_caldav_krb_guest = GateRequest {
        surface: ProtocolSurface::CalDav,
        credential: GateCredential::Negotiate { headers: &neg_hdrs },
        headers: Some(&neg_hdrs),
        path: "/dav/cal",
        ..req_alice
    };
    let orig_krb_method: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM auth_methods WHERE slug = 'kerberos'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));
    owner
        .execute(
            "INSERT INTO auth_methods(slug, name, enabled, priority, config_json)              VALUES('kerberos', 'Kerberos', TRUE, 10, '{}'::jsonb)              ON CONFLICT(slug) DO UPDATE SET enabled = TRUE",
            &[],
        )
        .await
        .unwrap();
    let chain = Arc::new(Chain::default());
    let _ = chain.reload(rt2.app_pool()).await;

    assert!(matches!(
        gate2.admit(&req_caldav_krb_guest).await,
        Err(GateDenial::AuthMethodDisabled("kerberos"))
    ));
    let krb_gate = PolicyGate::from_tx_factory(rt2.tx_factory().clone(), keys.clone(), ISSUER)
        .with_denylist(rt2.denylist().clone())
        .with_auth_chain(chain.clone())
        .with_threat(Arc::new(RecordingThreat::default()))
        .with_kerberos(Arc::new(MockKerberos(guest_email.clone())));
    let krb_res = krb_gate.admit(&req_caldav_krb_guest).await;
    assert!(
        matches!(krb_res, Err(GateDenial::GuestRefused)),
        "expected GuestRefused for CalDAV guest Negotiate, got {krb_res:?}"
    );

    let krb_missing_gate =
        PolicyGate::from_tx_factory(rt2.tx_factory().clone(), keys.clone(), ISSUER)
            .with_denylist(rt2.denylist().clone())
            .with_auth_chain(chain)
            .with_threat(Arc::new(RecordingThreat::default()))
            .with_kerberos(Arc::new(MockKerberos(
                "missing-krb-user@example.test".into(),
            )));
    assert!(matches!(
        krb_missing_gate.admit(&req_caldav_krb_guest).await,
        Err(GateDenial::InvalidCredential)
    ));
    match orig_krb_method {
        Some(v) => {
            owner
                .execute(
                    "UPDATE auth_methods SET enabled = $1 WHERE slug = 'kerberos'",
                    &[&v],
                )
                .await
                .unwrap();
        }
        None => {
            owner
                .execute("DELETE FROM auth_methods WHERE slug = 'kerberos'", &[])
                .await
                .unwrap();
        }
    }

    // Guest HTTP admission while active, then DELETE -> revalidate_push_session hits GuestInactive (L1653), then GuestNotFound (L1631)
    let orig_guest: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.guest_accounts'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));
    owner
        .execute(
            "INSERT INTO feature_toggles(key, enabled) VALUES('feature.guest_accounts', true) \
             ON CONFLICT (key) DO UPDATE SET enabled = true",
            &[],
        )
        .await
        .unwrap();
    let h_guest = headers(&[("authorization", &format!("Bearer {guest_tok}"))]);
    let req_guest_http = GateRequest {
        surface: ProtocolSurface::Http,
        credential: GateCredential::Jwt {
            token: &guest_tok,
            from_cookie: false,
        },
        headers: Some(&h_guest),
        path: "/api/guest/ping",
        ..req_alice
    };
    let adm_guest = gate2
        .admit(&req_guest_http)
        .await
        .expect("active guest HTTP admission on allowlisted path must succeed");
    owner
        .execute(
            "DELETE FROM guest_accounts WHERE user_id = $1",
            &[&guest.user],
        )
        .await
        .unwrap();
    assert!(matches!(
        gate2.revalidate_push_session(&adm_guest, &[], now).await,
        Err(GateDenial::GuestInactive)
    ));
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = false WHERE key = 'feature.guest_accounts'",
            &[],
        )
        .await
        .unwrap();
    assert!(matches!(
        gate2.revalidate_push_session(&adm_guest, &[], now).await,
        Err(GateDenial::GuestNotFound)
    ));
    let _ = adm_guest.to_authorized(rt2.app_pool(), false).await;

    rt2.shutdown().await;
    for (k, orig) in [
        ("feature.guest_accounts", orig_guest),
        ("feature.imap", orig_imap),
        ("feature.caldav", orig_caldav),
    ] {
        match orig {
            Some(v) => {
                owner
                    .execute(
                        "UPDATE feature_toggles SET enabled = $1 WHERE key = $2",
                        &[&v, &k],
                    )
                    .await
                    .unwrap();
            }
            None => {
                owner
                    .execute("DELETE FROM feature_toggles WHERE key = $1", &[&k])
                    .await
                    .unwrap();
            }
        }
    }
    owner
        .execute(
            "DELETE FROM guest_accounts WHERE user_id = $1",
            &[&guest.user],
        )
        .await
        .unwrap();
    fixture::remove(&owner, &guest).await.unwrap();
    fixture::remove(&owner, &alice).await.unwrap();
}

#[tokio::test]
async fn p4_authz_critical_branches_db() {
    use hmac::{Hmac, Mac};
    use setjoin_authz::device::DeviceResolver;
    use setjoin_authz::policy_gate::{
        BoxFuture, DeviceRevocationView, GateCredential, GateDenial, GateRequest, PolicyGate,
        ProtocolSurface,
    };
    use setjoin_authz::policy_runtime::{PolicyRuntime, PolicyRuntimeConfig};
    use setjoin_config_secret::CryptoProfile;
    use sha2::{Digest, Sha256};
    use tokio::sync::watch;

    struct DummyRevView;
    impl DeviceRevocationView for DummyRevView {
        fn is_device_revoked<'a>(&'a self, device_id: &'a str) -> BoxFuture<'a, bool> {
            Box::pin(async move { device_id == "revoked-dev" })
        }
    }

    let _serial = SERIAL.lock().await;
    let db = Db::for_case("p4_authz_critical")
        .expect("database fixture required (set TEST_DB_DSN or DB_DSN)");
    let owner = db.connect().await.unwrap();
    let app_pool = AppPool::from_dsn(db.app_dsn(), 4).unwrap();

    let alice = fixture::account(&owner, "p4-az-alice").await.unwrap();
    let bob = fixture::account(&owner, "p4-az-bob").await.unwrap();
    let guest = fixture::account(&owner, "p4-az-guest").await.unwrap();
    let dom_id: i64 = owner
        .query_one("SELECT domain_id FROM users WHERE id = $1", &[&alice.user])
        .await
        .unwrap()
        .get(0);
    let alice_email: String = owner
        .query_one("SELECT email FROM users WHERE id = $1", &[&alice.user])
        .await
        .unwrap()
        .get(0);
    let guest_email: String = owner
        .query_one("SELECT email FROM users WHERE id = $1", &[&guest.user])
        .await
        .unwrap()
        .get(0);

    // Activate guest + ensure guest_accounts & feature toggles
    owner
        .execute(
            "INSERT INTO guest_accounts(user_id, invited_email, invited_by_email, host_domain_id, status)              VALUES($1, $2, $3, $4, 'active')              ON CONFLICT (user_id) DO UPDATE SET status = 'active'",
            &[&guest.user, &guest_email, &alice_email, &dom_id],
        )
        .await
        .unwrap();
    let orig_ga: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.guest_accounts'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));
    let orig_agent: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));
    let orig_ca: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.conditional_access'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));
    owner
        .execute(
            "INSERT INTO feature_toggles(key, enabled)              VALUES('feature.guest_accounts', true), ('feature.agent_access', true), ('feature.conditional_access', true)              ON CONFLICT (key) DO UPDATE SET enabled = EXCLUDED.enabled",
            &[],
        )
        .await
        .unwrap();

    // Remove drive entitlement from alice so drive:read yields empty effective_scopes
    owner
        .execute(
            "INSERT INTO user_app_entitlements(user_id, app, enabled) VALUES($1, 'drive', FALSE)              ON CONFLICT (user_id, app) DO UPDATE SET enabled = FALSE",
            &[&alice.user],
        )
        .await
        .unwrap();

    // User without primary mailbox (member)
    let nomb_email = format!("p4-nomb-{}@test.example", bob.user);
    let nomb_user: i64 = owner
        .query_one(
            "INSERT INTO users(domain_id, username, display_name, email, password_hash, enabled)              VALUES($1, $2, 'NoMB', $3, 'x', TRUE) RETURNING id",
            &[&dom_id, &format!("p4-nomb-{}", bob.user), &nomb_email],
        )
        .await
        .unwrap()
        .get(0);

    let keys = Arc::new(StaticKeys::new());
    let now = now_unix();

    // 1. authorize_attachment (authz/src/lib.rs:742, 748, 761)
    let att_secret: &[u8] = b"p4-att-sec-32-bytes-minimum-key!";
    let att_hdr = URL_SAFE_NO_PAD
        .encode(r#"{"alg":"HS256","typ":"JWT","kid":"mailserver-mail-attachment-1"}"#);
    let att_pay = URL_SAFE_NO_PAD.encode(
        json!({
            "iss": ISSUER,
            "aud": "mailserver-gateway",
            "typ": "access",
            "scp": "mail-attachment",
            "uid": alice.user,
            "email": alice_email,
            "jti": "p4-att-jti",
            "fam": "p4-att-fam",
            "iat": now - 5,
            "exp": now + 300
        })
        .to_string(),
    );
    let mut extract =
        Hmac::<Sha256>::new_from_slice(b"mailserver-mail-attachment-token-v1").unwrap();
    extract.update(att_secret);
    let prk = extract.finalize().into_bytes();
    let mut expand = Hmac::<Sha256>::new_from_slice(&prk).unwrap();
    expand.update(&[1]);
    let att_key = expand.finalize().into_bytes();
    let att_input = format!("{att_hdr}.{att_pay}");
    let mut mac = Hmac::<Sha256>::new_from_slice(&att_key).unwrap();
    mac.update(att_input.as_bytes());
    let att_tok = format!(
        "{att_input}.{}",
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    );
    let h_att = headers(&[("authorization", &format!("Bearer {att_tok}"))]);
    let att_res =
        setjoin_authz::authorize_attachment(&app_pool, &h_att, "https", ISSUER, &[att_secret])
            .await;
    assert!(att_res.is_some());

    // 2. authorize_user_request & authorize_drive_user_request with guest JWT (authz/src/lib.rs:881,884,920,923)
    let guest_tok = keys.sign_es256(&json!({
        "iss": ISSUER,
        "sub": guest.user.to_string(),
        "uid": guest.user,
        "email": guest_email,
        "acct": "guest",
        "typ": "access",
        "aud": ["mailserver-gateway"],
        "jti": "p4-guest-jti",
        "fam": "p4-guest-fam",
        "iat": now - 5,
        "exp": now + 300
    }));
    let h_guest = headers(&[("authorization", &format!("Bearer {guest_tok}"))]);
    assert!(setjoin_authz::authorize_user_request(
        &app_pool,
        keys.as_ref(),
        ISSUER,
        &h_guest,
        "https"
    )
    .await
    .is_some());
    assert!(setjoin_authz::authorize_drive_user_request(
        &app_pool,
        keys.as_ref(),
        ISSUER,
        &h_guest,
        "https",
        "/drive/files"
    )
    .await
    .is_some());

    // 3. PolicyRuntimeConfig::with_attachment_secrets(..., Some(...)) + DeviceResolver
    let master = b"p4-master-secret-32-bytes-long!!";
    let resolver = Arc::new(DeviceResolver::new(
        app_pool.clone(),
        master.to_vec(),
        CryptoProfile::Standard,
    ));
    let (_tx, rx) = watch::channel(false);
    let cfg = PolicyRuntimeConfig::new(db.app_dsn(), db.worker_dsn(), ISSUER)
        .with_attachment_secrets(att_secret.to_vec(), Some(b"p4-prev-secret".to_vec()));
    let rt = PolicyRuntime::build(cfg, keys.clone(), None, rx)
        .await
        .unwrap();

    // Default trait method on DeviceRevocationView (L326-328)
    assert!(
        DummyRevView
            .is_device_revoked_when_enabled("revoked-dev")
            .await
    );
    assert!(
        !DummyRevView
            .is_device_revoked_when_enabled("other-dev")
            .await
    );

    // 4. PolicyGate::new without tx_factory -> pre-authentication pool unavailable on AgentToken (L2393-2397)
    let raw_agent = format!("sja_p4_agent_tok_{}", alice.user);
    let agent_hash = format!("{:x}", Sha256::digest(raw_agent.as_bytes()));
    owner
        .execute(
            "INSERT INTO agent_grants (user_id, name, token_hash, token_prefix, scopes, expires_at)              VALUES ($1, 'P4 Drive Agent', $2, 'sja_p4_a', ARRAY['drive:read']::text[], now() + interval '1 day')",
            &[&alice.user, &agent_hash],
        )
        .await
        .unwrap();
    let gate_no_factory = PolicyGate::new(app_pool.clone(), keys.clone(), ISSUER)
        .with_denylist(rt.denylist().clone())
        .with_device_resolver(resolver);
    let alice_tok = keys.sign_es256(&json!({
        "iss": ISSUER,
        "sub": alice.user.to_string(),
        "uid": alice.user,
        "email": alice_email,
        "typ": "access",
        "aud": ["mailserver-gateway"],
        "jti": "p4-alice-jti",
        "fam": "p4-alice-fam",
        "iat": now - 5,
        "exp": now + 300
    }));
    let req_agent_no_factory = GateRequest {
        surface: ProtocolSurface::Agent,
        credential: GateCredential::AgentToken(&raw_agent),
        client_ip: "127.0.0.1".parse().unwrap(),
        user_agent: "p4-ua",
        scheme: "https",
        method: "POST",
        path: "/mcp",
        headers: Some(&h_att),
        body: Some(b"{}"),
        tls_active: true,
        require_tls: true,
        production: true,
        allowed_origin_host: "localhost",
        required_app: None,
        drive_path: false,
        now_secs: Some(now as f64),
    };
    assert!(matches!(
        gate_no_factory.admit(&req_agent_no_factory).await,
        Err(GateDenial::Unavailable(_))
    ));

    // With partial device headers on PolicyGate with resolver -> has_all_device_proof_headers false (L2824)
    let partial_dev_h = headers(&[
        ("authorization", &format!("Bearer {alice_tok}")),
        ("x-device-id", "1"),
    ]);
    let req_partial_dev = GateRequest {
        surface: ProtocolSurface::Http,
        credential: GateCredential::Jwt {
            token: &alice_tok,
            from_cookie: false,
        },
        headers: Some(&partial_dev_h),
        method: "GET",
        path: "/api/v1/mail",
        ..req_agent_no_factory
    };
    let _ = gate_no_factory.admit(&req_partial_dev).await;

    // 5. AgentToken empty effective_scopes -> EntitlementDenied("agent_scopes") (L1433)
    let gate = rt.policy_gate();
    assert!(matches!(
        gate.admit(&req_agent_no_factory).await,
        Err(GateDenial::EntitlementDenied(ref a)) if a == "agent_scopes"
    ));

    // 6. Member NoPrimaryMailbox on WebSocket (L1494) & MailboxBlocked on Http/WebSocket + revalidate_push_session (L1488, L1660, L1670)
    let nomb_tok = keys.sign_es256(&json!({
        "iss": ISSUER, "sub": nomb_user.to_string(), "uid": nomb_user, "email": nomb_email,
        "typ": "access", "aud": ["mailserver-gateway"], "jti": "p4-nomb", "fam": "p4-nomb",
        "iat": now - 5, "exp": now + 300
    }));
    let h_nomb = headers(&[
        ("authorization", &format!("Bearer {nomb_tok}")),
        ("origin", "https://localhost"),
    ]);
    let req_nomb_ws = GateRequest {
        surface: ProtocolSurface::WebSocket,
        credential: GateCredential::Jwt {
            token: &nomb_tok,
            from_cookie: true,
        },
        headers: Some(&h_nomb),
        method: "GET",
        path: "/jmap/ws",
        ..req_agent_no_factory
    };
    let r_nomb = gate.admit(&req_nomb_ws).await;
    assert!(
        matches!(r_nomb, Err(GateDenial::NoPrimaryMailbox)),
        "r_nomb = {r_nomb:?}"
    );

    let bob_email: String = owner
        .query_one("SELECT email FROM users WHERE id = $1", &[&bob.user])
        .await
        .unwrap()
        .get(0);
    let bob_tok = keys.sign_es256(&json!({
        "iss": ISSUER, "sub": bob.user.to_string(), "uid": bob.user, "email": bob_email,
        "typ": "access", "aud": ["mailserver-gateway"], "jti": "p4-bob", "fam": "p4-bob",
        "iat": now - 5, "exp": now + 300
    }));
    let h_bob = headers(&[
        ("authorization", &format!("Bearer {bob_tok}")),
        ("origin", "https://localhost"),
    ]);
    let req_bob_ws = GateRequest {
        surface: ProtocolSurface::WebSocket,
        credential: GateCredential::Jwt {
            token: &bob_tok,
            from_cookie: true,
        },
        headers: Some(&h_bob),
        method: "GET",
        path: "/jmap/ws",
        ..req_agent_no_factory
    };
    let adm_bob_ws = gate.admit(&req_bob_ws).await.expect("bob ws");

    let h_guest_ws = headers(&[
        ("authorization", &format!("Bearer {guest_tok}")),
        ("origin", "https://localhost"),
    ]);
    let req_guest_ws = GateRequest {
        surface: ProtocolSurface::WebSocket,
        credential: GateCredential::Jwt {
            token: &guest_tok,
            from_cookie: true,
        },
        headers: Some(&h_guest_ws),
        method: "GET",
        path: "/jmap/ws",
        ..req_agent_no_factory
    };
    let adm_guest_ws = gate.admit(&req_guest_ws).await.expect("guest ws");

    // Suspend bob and guest mailboxes -> MailboxBlocked
    owner
        .execute(
            "UPDATE mailboxes SET enabled = FALSE WHERE id IN ($1, $2)",
            &[&bob.mailbox, &guest.mailbox],
        )
        .await
        .unwrap();
    let _ = owner
        .execute(
            "UPDATE mailbox_lifecycle SET access_state = 'suspended' WHERE mailbox_id IN ($1, $2)",
            &[&bob.mailbox, &guest.mailbox],
        )
        .await;

    assert!(matches!(
        gate.admit(&req_bob_ws).await,
        Err(GateDenial::MailboxBlocked)
    ));
    assert!(matches!(
        gate.revalidate_push_session(&adm_bob_ws, &[], now).await,
        Err(GateDenial::MailboxBlocked)
    ));
    assert!(matches!(
        gate.revalidate_push_session(&adm_guest_ws, &[], now).await,
        Err(GateDenial::MailboxBlocked)
    ));

    // 7. check_optional_guest_belt when guest row deleted on disallowed non-JMAP surface -> GuestRefused (L1219)
    owner
        .execute(
            "DELETE FROM guest_accounts WHERE user_id = $1",
            &[&guest.user],
        )
        .await
        .unwrap();
    assert!(matches!(
        gate.check_optional_guest_belt(&h_guest, "GET", "/api/v1/mail", ProtocolSurface::Imap)
            .await,
        Err(GateDenial::GuestRefused)
    ));

    let req_nomb_http = GateRequest {
        surface: ProtocolSurface::Http,
        credential: GateCredential::Jwt {
            token: &nomb_tok,
            from_cookie: false,
        },
        headers: Some(&h_nomb),
        path: "/api/v1/user",
        ..req_agent_no_factory
    };
    if let Ok(adm_nomb_http) = gate.admit(&req_nomb_http).await {
        let _ = adm_nomb_http.to_authorized(&app_pool, true).await;
    }

    rt.shutdown().await;
    // Cleanup
    owner
        .execute(
            "DELETE FROM agent_grants WHERE user_id = $1",
            &[&alice.user],
        )
        .await
        .unwrap();
    owner
        .execute("DELETE FROM users WHERE id = $1", &[&nomb_user])
        .await
        .unwrap();
    for (k, orig) in [
        ("feature.guest_accounts", orig_ga),
        ("feature.agent_access", orig_agent),
        ("feature.conditional_access", orig_ca),
    ] {
        match orig {
            Some(v) => {
                owner
                    .execute(
                        "UPDATE feature_toggles SET enabled = $1 WHERE key = $2",
                        &[&v, &k],
                    )
                    .await
                    .unwrap();
            }
            None => {
                owner
                    .execute("DELETE FROM feature_toggles WHERE key = $1", &[&k])
                    .await
                    .unwrap();
            }
        }
    }
    fixture::remove(&owner, &guest).await.unwrap();
    fixture::remove(&owner, &bob).await.unwrap();
    fixture::remove(&owner, &alice).await.unwrap();
}

// #727 and sql/reducers/CONTRACTS.md: a scoped read needs live reach and committed core audit.
#[tokio::test]
async fn agent_audit_rechecks_scope_and_policy_after_mint() {
    use setjoin_authz::principals::agent_audit::{
        AgentAuditAction, AgentAuditFailure, AuditQueryFilter,
    };
    use setjoin_pg::AdminWorkerPool;

    let _serial = SERIAL.lock().await;
    let db = Db::for_case("agent_audit_ou").expect("agent audit requires a disposable database");
    let owner = db.connect().await.unwrap();
    let app = AppPool::from_dsn(db.app_dsn(), 2).unwrap();
    let worker = db.worker.as_deref().expect("DB_WORKER_DSN is required");
    assert!(
        worker != db.app_dsn(),
        "separate app and worker roles required"
    );
    let pool = AdminWorkerPool::from_dsn(worker, 2)
        .unwrap()
        .with_audit_keys("22".repeat(32), "33".repeat(32));
    let factory = TxFactory::without_listener(app, Some(pool));
    let actor = fixture::account(&owner, "agent-auditor").await.unwrap();
    let target = fixture::account(&owner, "agent-target").await.unwrap();

    let department = async |label: &str| -> i64 {
        owner
            .query_one(
                "INSERT INTO departments(name, path, ldap_ou)
                 VALUES ($1, '/' || $1, 'ou=' || $1 || ',dc=test') RETURNING id",
                &[&format!("audit-{}{label}", actor.user)],
            )
            .await
            .unwrap()
            .get(0)
    };
    let home = department("").await;
    let child = department("/child").await;
    let other = department("-sibling").await;
    let move_target = async |ou: i64| {
        owner
            .query_one(
                "UPDATE users SET department_id = $1 WHERE id = $2 RETURNING id",
                &[&ou, &target.user],
            )
            .await
            .unwrap();
    };
    move_target(home).await;
    let client = format!("audit-{}", actor.user);
    let entry: i64 = owner
        .query_one(
            "INSERT INTO agent_audit_log(user_id, client_id, tool_or_action, outcome)
             VALUES ($1, $2, 'mail_search', 'ok') RETURNING id",
            &[&target.user, &client],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO agent_audit_log(user_id, client_id, tool_or_action, outcome, occurred_at)
             VALUES ($1, $2, 'mail_search', 'ok', now() - interval '4000 days')",
            &[&target.user, &client],
        )
        .await
        .unwrap();
    let role = async |label: &str| -> i64 {
        owner
            .query_one(
                "INSERT INTO admin_role_groups(name, permissions, sod_class)
                 VALUES ($1, ARRAY['audit.export'], 'audit') RETURNING id",
                &[&format!("audit-{label}-{}", actor.user)],
            )
            .await
            .unwrap()
            .get(0)
    };
    let original = role("original").await;
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id, role_group_id, scope_type, scope_id)
             VALUES ($1, $2, 'ou', $3)",
            &[&actor.user, &original, &home],
        )
        .await
        .unwrap();

    let keys = Arc::new(StaticKeys::new());
    let gate = PolicyGate::from_tx_factory(factory.clone(), keys.clone(), ISSUER)
        .with_denylist(MockDenylist::warm());
    let now = now_unix();
    let token = keys.sign_es256(&json!({
        "iss": ISSUER, "aud": "mailserver-gateway", "typ": "access", "admin": true,
        "uid": actor.user, "iat": now - 5, "exp": now + 300,
    }));
    let admission = gate
        .admit(&base_req(
            ProtocolSurface::Http,
            GateCredential::Jwt {
                token: &token,
                from_cookie: false,
            },
            None,
        ))
        .await
        .unwrap();
    let auth = admission
        .to_authorized(factory.app_pool(), true)
        .await
        .unwrap();
    assert!(auth.context().signed_admin());
    let admin = factory
        .mint_admin_from_authorized(&auth, "127.0.0.1")
        .await
        .unwrap();
    assert!(matches!(
        admin.require_permission("audit.export"),
        Err(PrincipalError::Forbidden(_))
    ));
    let query = admin.require_agent_audit(AgentAuditAction::Query).unwrap();
    let export = admin.require_agent_audit(AgentAuditAction::Export).unwrap();
    let filter = AuditQueryFilter {
        user_id: Some(target.user),
        ..Default::default()
    };
    let audit_count = async |action: &str| -> i64 {
        owner
            .query_one(
                "SELECT count(*) FROM admin_audit_log
                 WHERE user_id = $1 AND action = $2 AND target_type = 'agent_audit_log'
                   AND ip = '127.0.0.1'::inet",
                &[&actor.user, &action],
            )
            .await
            .unwrap()
            .get(0)
    };
    let check_entry = |rows: Vec<setjoin_pg::Row>| {
        assert_eq!(rows.len(), 1);
        let raw: &str = rows[0].get(0);
        let data: Value = setjoin_contracts::json::parse_json(raw.as_bytes()).unwrap();
        assert_eq!(data["total"], json!(1));
        assert_eq!(data["hasMore"], json!(false));
        assert_eq!(data["entries"].as_array().unwrap().len(), 1);
        assert_eq!(data["entries"][0]["id"], json!(entry));
        assert_eq!(data["entries"][0]["userId"], json!(target.user));
    };
    check_entry(
        factory
            .run_agent_audit(&query, &filter, None)
            .await
            .unwrap(),
    );
    assert_eq!(audit_count("agent_audit.query").await, 1);

    // The inet cast fails in the audit write. The same filter otherwise returns data.
    let bad_ip = factory
        .mint_admin_from_authorized(&auth, "invalid-ip")
        .await
        .unwrap()
        .require_agent_audit(AgentAuditAction::Query)
        .unwrap();
    assert!(matches!(
        factory.run_agent_audit(&bad_ip, &filter, None).await,
        Err(AgentAuditFailure::Database(e)) if e.sqlstate.as_deref() == Some("22P02")
    ));
    assert_eq!(audit_count("agent_audit.query").await, 1);
    move_target(other).await;
    assert!(matches!(
        factory.run_agent_audit(&query, &filter, None).await,
        Err(AgentAuditFailure::Forbidden)
    ));
    assert_eq!(audit_count("agent_audit.query").await, 2);
    owner
        .execute(
            "UPDATE users SET department_id=NULL WHERE id=$1",
            &[&target.user],
        )
        .await
        .unwrap();
    assert!(matches!(
        factory.run_agent_audit(&query, &filter, None).await,
        Err(AgentAuditFailure::Forbidden)
    ));
    move_target(child).await;
    check_entry(
        factory
            .run_agent_audit(&query, &filter, None)
            .await
            .unwrap(),
    );
    move_target(home).await;

    let policy = owner
        .query_one(
            "SELECT level, reason_required_areas FROM audit_policy WHERE id = 1",
            &[],
        )
        .await
        .unwrap();
    owner
        .execute(
            "UPDATE audit_policy SET level = 'lean', reason_required_areas = '{}' WHERE id = 1",
            &[],
        )
        .await
        .unwrap();
    let first = factory.run_agent_audit(&export, &filter, None).await;
    // Commit the new policy between the export preflight and the sensitive SELECT.
    let change_policy = async |area: &str| {
        owner
            .batch_execute("BEGIN; LOCK TABLE admin_audit_log IN SHARE MODE")
            .await
            .unwrap();
        owner
            .execute(
                "UPDATE audit_policy SET reason_required_areas = ARRAY[$1::text] WHERE id = 1",
                &[&area],
            )
            .await
            .unwrap();
        let tighten = async {
            let observed = tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    let waiting: bool = owner
                        .query_one(
                            "SELECT EXISTS (SELECT FROM pg_locks
                               WHERE relation = 'admin_audit_log'::regclass
                                 AND mode = 'RowExclusiveLock' AND NOT granted
                                 AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))",
                            &[],
                        )
                        .await
                        .unwrap()
                        .get(0);
                    if waiting {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await;
            owner.batch_execute("COMMIT").await.unwrap();
            observed
        };
        let (result, observed) =
            tokio::join!(factory.run_agent_audit(&export, &filter, None), tighten);
        observed.expect("export never reached the audit insert");
        result
    };
    let unrelated = change_policy("office").await;
    let raced = change_policy(" Audit.Export ").await;
    let missing = factory.run_agent_audit(&export, &filter, Some(" ")).await;
    let allowed = factory
        .run_agent_audit(&export, &filter, Some("review"))
        .await;
    owner
        .query_one(
            "UPDATE audit_policy SET level = $1, reason_required_areas = $2
             WHERE id = 1 AND level = 'lean' AND reason_required_areas = ARRAY[' Audit.Export ']
             RETURNING id",
            &[
                &policy.get::<_, String>(0),
                &policy.get::<_, Vec<String>>(1),
            ],
        )
        .await
        .unwrap();
    check_entry(first.unwrap());
    check_entry(unrelated.expect("an unrelated change must not require an export reason"));
    assert!(matches!(raced, Err(AgentAuditFailure::ReasonRequired)));
    assert!(matches!(missing, Err(AgentAuditFailure::ReasonRequired)));
    check_entry(allowed.unwrap());
    assert_eq!(audit_count("agent_audit.export").await, 4);

    let second: i64 = owner
        .query_one(
            "INSERT INTO agent_audit_log(user_id, client_id, tool_or_action, outcome)
             VALUES ($1, $2, 'mail_search', 'ok') RETURNING id",
            &[&target.user, &client],
        )
        .await
        .unwrap()
        .get(0);
    for (offset, expected) in [(0, second), (1, entry)] {
        let page = AuditQueryFilter {
            client_id: Some(client.clone()),
            limit: Some(1),
            offset: Some(offset),
            ..Default::default()
        };
        let data = factory.run_agent_audit(&query, &page, None).await.unwrap();
        let data: Value = serde_json::from_str(data[0].get(0)).unwrap();
        assert_eq!(data["total"], 2);
        assert_eq!(data["hasMore"], offset == 0);
        assert_eq!(data["entries"].as_array().unwrap().len(), 1);
        assert_eq!(data["entries"][0]["id"], expected);
    }

    let extra = role("extra").await;
    let set_id: i64 = owner
        .query_one(
            "INSERT INTO admin_scope_sets(name) VALUES ($1) RETURNING id",
            &[&format!("audit-set-{}", actor.user)],
        )
        .await
        .unwrap()
        .get(0);
    let check_after_narrowing = async || {
        let data = factory
            .run_agent_audit(&query, &filter, None)
            .await
            .unwrap();
        let data: Value = serde_json::from_str(data[0].get(0)).unwrap();
        assert_eq!(data["total"], 2);
        assert_eq!(data["entries"][0]["id"], second);
        assert_eq!(data["entries"][1]["id"], entry);
        assert_eq!(data["hasMore"], false);
    };
    let by_client = AuditQueryFilter {
        client_id: Some(client),
        ..Default::default()
    };
    let expect_denied = async |case: &str| {
        for proof in [&query, &export] {
            assert!(
                matches!(
                    factory
                        .run_agent_audit(proof, &by_client, Some("review"))
                        .await,
                    Err(AgentAuditFailure::Forbidden)
                ),
                "stale proof after {case}"
            );
        }
    };
    for (case, kind, id) in [
        ("new global assignment", None, None),
        ("new set assignment", Some("set"), Some(set_id)),
        ("new OU assignment", Some("ou"), Some(other)),
        ("unresolved OU assignment", Some("ou"), Some(-other)),
    ] {
        owner
            .execute(
                "INSERT INTO admin_role_assignments(user_id, role_group_id, scope_type, scope_id)
                 VALUES ($1, $2, $3, $4)",
                &[&actor.user, &extra, &kind, &id],
            )
            .await
            .unwrap();
        expect_denied(case).await;
        owner
            .execute(
                "DELETE FROM admin_role_assignments WHERE user_id = $1 AND role_group_id = $2",
                &[&actor.user, &extra],
            )
            .await
            .unwrap();
    }
    check_after_narrowing().await;
    owner
        .query_one(
            "UPDATE admin_role_assignments SET scope_id = $3
             WHERE user_id = $1 AND role_group_id = $2 RETURNING id",
            &[&actor.user, &original, &other],
        )
        .await
        .unwrap();
    expect_denied("changed OU").await;
    owner
        .query_one(
            "UPDATE admin_role_assignments SET scope_id = $3, expires_at = now() - interval '1 day'
             WHERE user_id = $1 AND role_group_id = $2 RETURNING id",
            &[&actor.user, &original, &home],
        )
        .await
        .unwrap();
    expect_denied("expiry").await;
    owner
        .query_one(
            "UPDATE admin_role_assignments SET expires_at = NULL
             WHERE user_id = $1 AND role_group_id = $2 RETURNING id",
            &[&actor.user, &original],
        )
        .await
        .unwrap();
    check_after_narrowing().await;
    owner
        .query_one(
            "DELETE FROM admin_role_assignments
             WHERE user_id = $1 AND role_group_id = $2 RETURNING id",
            &[&actor.user, &original],
        )
        .await
        .unwrap();
    expect_denied("revocation").await;

    owner
        .execute("DELETE FROM admin_scope_sets WHERE id = $1", &[&set_id])
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM admin_role_groups WHERE id IN ($1, $2)",
            &[&original, &extra],
        )
        .await
        .unwrap();
    fixture::remove(&owner, &target).await.unwrap();
    fixture::remove(&owner, &actor).await.unwrap();
    owner
        .execute(
            "DELETE FROM departments WHERE id IN ($1, $2, $3)",
            &[&home, &child, &other],
        )
        .await
        .unwrap();
}
