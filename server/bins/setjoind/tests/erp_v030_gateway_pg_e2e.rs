//! Live V030 membership resolution under the gateway's admitted identity.
//! The authz projections to VerifiedUser and VerifiedAdmin are crate-private.
//! Exercise the host lookup and the router's missing-binding response separately
//! from committed changes. A failed HTTP lookup must never perform a write.

use crate::{
    common,
    workers_standalone::{in_fixture_child, run_fixture_child},
};
use futures_util::FutureExt;
use hyper::{header, Request, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use setjoin_authz::{
    policy_gate::{GateAdmission, PolicyGate},
    principals::{TxFactory, UserPrincipal},
    session_denylist::SessionDenylist,
};
use setjoin_conformance::harness::{BoxError, Db};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    ids::{ActorId, Digest, OperationId},
};
use setjoin_edge_contract::erp_api_contract::{
    CompanyCreateRequest, CompanyGrantMembershipRequest, CompanyRevokeMembershipRequest,
    CompanyTxEnterRequest, CurrentCompanyRolesRequest, GroupConsolidationAssertReadonlyRequest,
    ReducerContract, ReducerRequest,
};
use setjoin_http_adapters::{
    configuration::{Runtime, Settings},
    erp_http_router::{Binding, ErpHttpRouter},
    http_gate::{GatewayGuestAllowlist, PolicyGateHttpAdapter},
    proxy, TrustedProxies,
};
use setjoin_pg::{
    accepted_contract, erp_v030_company_tx as pg, AppPool, CommandOutcome, ReadOnly,
    StatementFailure, Type, UserTx, WorkerPool,
};
use setjoin_worker_adapters::webhook::Dispatcher;
use setjoind::{
    runtime::routes::{self, RouteDeps},
    stage_b::{ErpHost, Services},
    Config, Gateway,
};
use sha2::{Digest as _, Sha256};
use std::{
    net::SocketAddr,
    panic::AssertUnwindSafe,
    sync::{Arc, Weak},
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, sync::mpsc};
use tokio_postgres::Client;
use tokio_util::sync::CancellationToken;

const GROUP: &str = "group_consolidation_readonly";
const ADMIN: &str = "company_admin";

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Tenant {
    id: i64,
    creator: i64,
    admin: i64,
    member: i64,
    group: i64,
}

impl Tenant {
    async fn seed(owner: &mut Client) -> Result<Self, BoxError> {
        let tx = owner.transaction().await?;
        let domain = tx
            .query_one(
                "INSERT INTO public.domains(name)
                 VALUES (format('gateway30-%s.test', pg_current_xact_id())) RETURNING id, name",
                &[],
            )
            .await?;
        let id: i64 = domain.get(0);
        let name: String = domain.get(1);
        let mut users = [0_i64; 3];
        for (user, label) in users.iter_mut().zip(["creator", "admin", "member"]) {
            let email = format!("{label}@{name}");
            *user = tx
                .query_one(
                    "INSERT INTO public.users(username, domain_id, email, display_name)
                     VALUES ($1, $2, $1, $3) RETURNING id",
                    &[&email, &id, &label],
                )
                .await?
                .get(0);
        }
        let [creator, admin, member] = users;
        tx.execute(
            "INSERT INTO public.session_revocations(user_id, scope, jti, not_before, reason, expires_at)
             VALUES ($1, 'jti', $2, now(), 'ERP admission test', now() + interval '1 hour')",
            &[&member, &format!("revoked-{member}")],
        )
        .await?;
        let group = tx
            .query_one(
                "INSERT INTO public.admin_role_groups(name, permissions)
                 VALUES ($1, ARRAY['domains.write']) RETURNING id",
                &[&name],
            )
            .await?
            .get(0);
        tx.execute(
            "INSERT INTO public.admin_role_assignments(role_group_id, user_id, granted_by)
             VALUES ($1, $2, $3)",
            &[&group, &creator, &admin],
        )
        .await?;
        tx.execute(
            "INSERT INTO public.erp_tenant_settings(tenant_id, erp_enabled) VALUES ($1, true)",
            &[&id],
        )
        .await?;
        tx.commit().await?;
        Ok(Self {
            id,
            creator,
            admin,
            member,
            group,
        })
    }

    async fn companies(self, db: &Db) -> Result<[i64; 2], BoxError> {
        let mut app = db.connect_command().await?;
        let row = app
            .query_one(
                "SELECT current_setting('server_version_num')::int, current_user = 'setjoin_app'
                    AND session_user = current_user AND NOT rolsuper AND NOT rolbypassrls
                 FROM pg_catalog.pg_roles WHERE rolname = current_user",
                &[],
            )
            .await?;
        assert!(row.get::<_, i32>(0) >= 170000);
        assert!(row.get::<_, bool>(1));
        let mut ids = [0_i64; 2];
        for (id, code) in ids.iter_mut().zip(["Alpha", "Beta"]) {
            // Bootstrap precedes company entry. Only fixture identities set these local values.
            let tx = app.transaction().await?;
            tx.query_one(
                "SELECT set_config('app.current_user_id', $1, true),
                        set_config('app.current_tenant_id', $2, true)",
                &[&self.creator.to_string(), &self.id.to_string()],
            )
            .await?;
            *id = tx
                .query_one(
                    "SELECT public.erp_company_create($1, $2, $2, 'CNY', $3, 'CN')",
                    &[&self.id, &code, &self.admin],
                )
                .await?
                .get(0);
            tx.commit().await?;
        }
        assert_ne!(ids[0], ids[1]);
        Ok(ids)
    }

    async fn cleanup(self, owner: &mut Client) -> Result<(), BoxError> {
        let tx = owner.transaction().await?;
        let users = [self.creator, self.admin, self.member];
        tx.execute(
            "DELETE FROM public.admin_role_assignments WHERE role_group_id=$1 AND user_id=$2",
            &[&self.group, &self.creator],
        )
        .await?;
        tx.execute(
            "DELETE FROM public.admin_role_groups WHERE id=$1",
            &[&self.group],
        )
        .await?;
        // As in the V030 PG suite, remove only the fixture's suffix of the audit chain.
        tx.batch_execute(
            "SELECT pg_advisory_xact_lock('public.admin_audit_log'::regclass::int, 0);
             SET LOCAL session_replication_role = replica",
        )
        .await?;
        tx.execute(
            "DELETE FROM public.admin_audit_log WHERE user_id = ANY($1) AND action LIKE 'erp.%'
             AND id > COALESCE((SELECT max(id) FROM public.admin_audit_log
                 WHERE (user_id = ANY($1) AND action LIKE 'erp.%') IS NOT TRUE), 0)",
            &[&&users[..]],
        )
        .await?;
        tx.batch_execute("SET LOCAL session_replication_role = origin")
            .await?;
        tx.execute(
            "DELETE FROM public.notify_intents WHERE channel=$1 OR channel LIKE $1 || ':%'",
            &[&format!("erp:{}", self.id)],
        )
        .await?;
        for sql in [
            "DELETE FROM public.erp_company_memberships WHERE tenant_id=$1",
            "DELETE FROM public.erp_companies WHERE tenant_id=$1",
            "DELETE FROM public.erp_tenant_settings WHERE tenant_id=$1",
        ] {
            tx.execute(sql, &[&self.id]).await?;
        }
        tx.execute(
            "DELETE FROM public.session_revocations WHERE user_id=$1 AND scope='jti' AND jti=$2",
            &[&self.member, &format!("revoked-{}", self.member)],
        )
        .await?;
        tx.execute(
            "DELETE FROM public.users WHERE domain_id=$1 AND id=ANY($2)",
            &[&self.id, &&users[..]],
        )
        .await?;
        tx.execute("DELETE FROM public.domains WHERE id=$1", &[&self.id])
            .await?;
        tx.commit().await?;
        Ok(())
    }
}

// Deliberately filter only by tenant. Filtering by company or actor here would
// hide a broken policy when the same user belongs to both companies.
async fn assert_visible(
    tx: &mut UserTx<ReadOnly>,
    tenant: i64,
    companies: &[i64],
    roles: &[String],
) {
    let params: &[setjoin_pg::Param<'_>] = &[(&tenant, Type::INT8)];
    let rows = tx
        .query(
            "SELECT company_id FROM public.erp_companies WHERE tenant_id=$1 ORDER BY company_id",
            params,
        )
        .await
        .unwrap();
    assert_eq!(
        rows.iter().map(|r| r.get::<_, i64>(0)).collect::<Vec<_>>(),
        companies
    );
    let rows = tx
        .query(
            "SELECT company_id, user_id, role_key FROM public.erp_company_memberships
             WHERE tenant_id=$1 ORDER BY role_key",
            params,
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), roles.len());
    for (row, role) in rows.iter().zip(roles) {
        assert_eq!(row.get::<_, i64>(0), companies[0]);
        assert_eq!(row.get::<_, i64>(1), tx.actor().get());
        assert_eq!(row.get::<_, &str>(2), role);
    }
}

struct Lookup {
    actor: i64,
    contract: ReducerContract,
    principal: Weak<UserPrincipal>,
    roles: Result<Vec<String>, StatementFailure>,
}

struct Host {
    tenant: Tenant,
    company: i64,
    lookups: mpsc::UnboundedSender<Lookup>,
}

impl Host {
    async fn roles(
        &self,
        factory: &TxFactory,
        user: &UserPrincipal,
        contract: ReducerContract,
    ) -> Result<Vec<String>, StatementFailure> {
        let tenant = self.tenant.id;
        let mut tx = factory.begin_user_read(user).await.unwrap();
        assert_visible(&mut tx, tenant, &[], &[]).await;
        let selected = if user.user().get() == self.tenant.admin {
            ADMIN
        } else {
            GROUP
        };
        let roles = pg::erp_company_tx_enter(&mut tx, tenant, self.company, selected).await?;
        if contract == GroupConsolidationAssertReadonlyRequest::CONTRACT {
            pg::erp_group_consolidation_assert_readonly(&mut tx, tenant, self.company).await?;
        }
        assert_visible(&mut tx, tenant, &[self.company], &roles).await;
        tx.finish().await.unwrap();
        Ok(roles)
    }
}

impl ErpHost for Host {
    type Lease = Arc<UserPrincipal>;

    async fn resolve<'a>(
        &'a self,
        factory: &'a TxFactory,
        admission: &'a GateAdmission,
        contract: ReducerContract,
        lease: &'a mut Option<Self::Lease>,
    ) -> Option<Binding<'a>> {
        assert!(lease.is_none());
        assert_eq!(contract.migration, 30);
        let user = lease.insert(Arc::new(admission.mint_user(factory).await.unwrap()));
        assert_eq!(user.user(), admission.actor());
        assert_eq!(user.domain_id(), Some(self.tenant.id));
        let roles = if contract == CompanyCreateRequest::CONTRACT {
            let creator = admission.mint_admin(factory).await.unwrap();
            assert_eq!(creator.actor(), user.user());
            creator.require_permission("domains.write").unwrap();
            Ok(Vec::new())
        } else {
            self.roles(factory, user, contract).await
        };
        self.lookups
            .send(Lookup {
                actor: admission.user_id(),
                contract,
                principal: Arc::downgrade(user),
                roles,
            })
            .unwrap();
        // No public authz conversion for Binding::Database. Fail closed before decoding.
        None
    }
}

async fn gateway(factory: TxFactory, worker: WorkerPool, host: Host) -> Result<Gateway, BoxError> {
    setjoin_tls::install_default_provider();
    let settings = Settings::load_ordered(&[])?;
    let denylist = Arc::new(SessionDenylist::new(worker.admin_pool()));
    denylist.refresh_once().await?;
    let gate = Arc::new(
        PolicyGate::from_tx_factory(
            factory.clone(),
            Arc::new(common::recovery_keys()),
            "mailserver",
        )
        .with_guest_allowlist(Arc::new(GatewayGuestAllowlist))
        .with_denylist(denylist),
    );
    gate.engine().initialize().await;
    let deps = RouteDeps {
        stage_b: Services::default().with_erp(ErpHttpRouter { erp_enabled: true }, host),
        configuration: Arc::new(Runtime::new_ordered(vec![], settings.clone())?),
        tx_factory: Some(factory),
        webhook: Some(Dispatcher::new(worker.clone(), None)),
        worker_pool: Some(worker),
        boot_posture: Arc::new(setjoin_boot::BootPosture::bare()),
        allow_private_keys: false,
        approval_key: None,
        chain: None,
        threat: None,
        lifecycle: None,
        ldap: None,
        ad: None,
        subscription_sync: None,
        migration_runner: None,
        federation: None,
        platform_storage: None,
        auth_authority: None,
        listen_hub: None,
        search_facade: None,
        search_work_queue: None,
        http_listen_addr: None,
    };
    let (routes, edge_limit) = routes::build(&settings, deps).await?;
    Ok(Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit,
        },
        routes.with_policy_gate(PolicyGateHttpAdapter::new(gate)),
    )?)
}

struct Probe {
    addr: SocketAddr,
    tenant: Tenant,
    company: i64,
    lookups: mpsc::UnboundedReceiver<Lookup>,
}

impl Probe {
    async fn post<R: ReducerRequest>(
        &mut self,
        actor: i64,
        token: &str,
        dto: R,
        expected: Option<&[&str]>,
    ) {
        let contract = R::CONTRACT;
        let mut request = Request::post(format!("/erp/{}", contract.reducer))
            .header(header::HOST, "setjoin.test")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-request-id", "erp-v030")
            .header("x-tenant-id", self.tenant.id.to_string());
        if contract != CompanyCreateRequest::CONTRACT {
            request = request.header("x-company-id", self.company.to_string());
        }
        let req = request
            .body(common::full(serde_json::to_vec(&dto).unwrap()))
            .unwrap();
        let reply = common::send(self.addr, req).await;
        assert_eq!(
            reply.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{contract:?}"
        );
        assert_eq!(reply.headers()["x-request-id"], "erp-v030");
        assert_eq!(
            reply.headers()[header::CONTENT_TYPE],
            "application/problem+json"
        );
        let problem: Value = serde_json::from_slice(&common::body_bytes(reply).await).unwrap();
        assert_eq!(
            problem,
            setjoin_conformance::check::problem(503, "", "service unavailable")
        );
        let lookup = self
            .lookups
            .try_recv()
            .expect("router must call the ERP host");
        assert_eq!((lookup.actor, lookup.contract), (actor, contract));
        assert!(
            lookup.principal.upgrade().is_none(),
            "request lease retained"
        );
        assert!(self.lookups.is_empty());
        match expected {
            Some(roles) => assert_eq!(lookup.roles.unwrap(), roles),
            None => {
                let error = lookup.roles.unwrap_err();
                assert_eq!(error.sqlstate.as_deref(), Some("42501"));
                assert_eq!(error.message, "ERP access denied");
            }
        }
    }
}

// A separate application transaction changes live membership between HTTP requests.
async fn membership(
    factory: &TxFactory,
    admin: &UserPrincipal,
    company: i64,
    member: i64,
    role: &str,
    grant: bool,
) {
    let tenant = admin.domain_id().unwrap();
    let actor = admin.user();
    let command = (tenant, company, member, role, grant);
    let envelope = CommandEnvelope {
        operation: OperationId(setjoin_http_wire::response::random_operation().unwrap()),
        authority: AuthorityKey {
            actor,
            scope: ResourceScope::User(actor),
            generation: admin.generation(),
        },
        binding: accepted_contract(),
        payload_digest: Digest(Sha256::digest(serde_json::to_vec(&command).unwrap()).into()),
        command,
    };
    let outcome = factory
        .run_user_write(
            admin,
            &envelope,
            Instant::now() + Duration::from_secs(10),
            async |tx| {
                if grant {
                    pg::erp_company_grant_membership(tx, tenant, company, member, role).await
                } else {
                    pg::erp_company_revoke_membership(tx, tenant, company, member, role).await
                }
            },
        )
        .await;
    assert!(
        matches!(outcome, CommandOutcome::Committed(())),
        "{outcome:?}"
    );
}

async fn exercise(tenant: Tenant, [company, other]: [i64; 2]) -> Result<(), BoxError> {
    let app = AppPool::from_dsn(&std::env::var("DB_DSN")?, 4)?;
    let worker = WorkerPool::from_dsn(&std::env::var("DB_WORKER_DSN")?, 4)?;
    let factory = TxFactory::without_listener(app, Some(worker.admin_pool()));
    let admin = factory
        .mint_capability_user(ActorId::new(tenant.admin).unwrap(), "", "")
        .await?;
    assert_eq!(admin.domain_id(), Some(tenant.id));
    let (send, lookups) = mpsc::unbounded_channel();
    let host = Host {
        tenant,
        company,
        lookups: send,
    };
    let gateway = gateway(factory.clone(), worker, host).await?;
    let listener = TcpListener::bind(("localhost", 0)).await?;
    let mut probe = Probe {
        addr: listener.local_addr()?,
        tenant,
        company,
        lookups,
    };
    let stop = CancellationToken::new();
    let server = tokio::spawn(gateway.serve_until(listener, stop.clone().cancelled_owned()));
    let result = AssertUnwindSafe(async {
        let req = Request::post("/erp/erp_current_company_roles")
            .header(header::HOST, "setjoin.test")
            .body(common::full("{}"))
            .unwrap();
        let reply = common::send(probe.addr, req).await;
        assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
        let _ = common::body_bytes(reply).await;
        assert!(probe.lookups.is_empty());

        let Tenant {
            id: tenant_id,
            creator,
            admin: manager,
            member,
            ..
        } = tenant;
        let token = |actor| {
            common::recovery_token_with(
                actor,
                json!({
                    "jti": format!("erp30-{actor}"), "fam": format!("erp30-{actor}"),
                }),
            )
        };
        let reader = token(member);
        let manager_token = token(manager);
        let current = CurrentCompanyRolesRequest {};
        let enter = CompanyTxEnterRequest {
            tenant_id,
            company_id: company,
        };
        let consolidate = GroupConsolidationAssertReadonlyRequest { tenant_id };
        probe
            .post(
                creator,
                &token(creator),
                CompanyCreateRequest {
                    tenant_id,
                    code: "Gamma".into(),
                    name: "Gamma".into(),
                    currency_code: "CNY".into(),
                    admin_user_id: manager,
                    jurisdiction_code: "CN".into(),
                },
                Some(&[]),
            )
            .await;
        probe
            .post(manager, &manager_token, enter.clone(), Some(&[ADMIN]))
            .await;
        probe
            .post(
                manager,
                &manager_token,
                CompanyGrantMembershipRequest {
                    tenant_id,
                    company_id: company,
                    user_id: member,
                    role_key: GROUP.into(),
                },
                Some(&[ADMIN]),
            )
            .await;
        probe.post(member, &reader, enter.clone(), None).await;

        membership(&factory, &admin, company, member, GROUP, true).await;
        // A revoked session for a live member stops before host resolution.
        let revoked =
            common::recovery_token_with(member, json!({"jti": format!("revoked-{member}")}));
        let req = Request::post("/erp/erp_current_company_roles")
            .header(header::HOST, "setjoin.test")
            .header(header::AUTHORIZATION, format!("Bearer {revoked}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-tenant-id", tenant_id.to_string())
            .header("x-company-id", company.to_string())
            .body(common::full("{}"))
            .unwrap();
        let reply = common::send(probe.addr, req).await;
        assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
        let problem: Value = serde_json::from_slice(&common::body_bytes(reply).await).unwrap();
        assert_eq!(
            problem,
            json!({
                "type": "about:blank",
                "title": "session_revoked",
                "status": 401,
                "detail": "Session has been revoked. Sign in again.",
                "instance": ""
            })
        );
        assert!(probe.lookups.is_empty());
        probe
            .post(member, &reader, enter.clone(), Some(&[GROUP]))
            .await;
        probe.post(member, &reader, consolidate.clone(), None).await;
        membership(&factory, &admin, other, member, GROUP, true).await;
        probe
            .post(member, &reader, consolidate, Some(&[GROUP]))
            .await;

        membership(&factory, &admin, company, member, "viewer", true).await;
        probe
            .post(member, &reader, current.clone(), Some(&[GROUP, "viewer"]))
            .await;
        membership(&factory, &admin, company, member, "viewer", false).await;
        probe
            .post(
                manager,
                &manager_token,
                CompanyRevokeMembershipRequest {
                    tenant_id,
                    company_id: company,
                    user_id: member,
                    role_key: GROUP.into(),
                },
                Some(&[ADMIN]),
            )
            .await;
        probe
            .post(member, &reader, current.clone(), Some(&[GROUP]))
            .await;

        // Revoking the last role must hide rows even in an already-bound read.
        let principal = factory
            .mint_capability_user(ActorId::new(member).unwrap(), "", "")
            .await
            .unwrap();
        let mut held = factory.begin_user_read(&principal).await.unwrap();
        let roles = pg::erp_company_tx_enter(&mut held, tenant_id, company, GROUP)
            .await
            .unwrap();
        assert_visible(&mut held, tenant_id, &[company], &roles).await;
        membership(&factory, &admin, company, member, GROUP, false).await;
        assert_visible(&mut held, tenant_id, &[], &[]).await;
        held.finish().await.unwrap();
        probe.post(member, &reader, current, None).await;
        probe.post(member, &reader, enter, None).await;
        let mut sibling = factory.begin_user_read(&principal).await.unwrap();
        let roles = pg::erp_company_tx_enter(&mut sibling, tenant_id, other, GROUP)
            .await
            .unwrap();
        assert_eq!(roles, [GROUP]);
        assert_visible(&mut sibling, tenant_id, &[other], &roles).await;
        sibling.finish().await.unwrap();
    })
    .catch_unwind()
    .await;
    stop.cancel();
    common::within(server).await?;
    if let Err(error) = result {
        std::panic::resume_unwind(error);
    }
    Ok(())
}

#[tokio::test]
async fn gateway_rechecks_v030_membership_on_every_request() -> Result<(), BoxError> {
    // The route builder reads process-wide configuration. The parent retains
    // the conformance lock and ownership of cleanup, including on child failure.
    let module = module_path!().split_once("::").unwrap().1;
    let case = format!("{module}::gateway_rechecks_v030_membership_on_every_request");
    if in_fixture_child(&case) {
        let (tenant, companies) = serde_json::from_str(&std::env::var("ERP_V030_FIXTURE")?)?;
        return exercise(tenant, companies).await;
    }
    let Some(db) = Db::for_case(&case) else {
        return Ok(());
    };
    let app = db.app_dsn();
    let worker = db.worker.as_deref().ok_or("worker fixture required")?;
    let mut owner = db.connect().await?;
    let tenant = Tenant::seed(&mut owner).await?;
    let result = AssertUnwindSafe(async {
        let companies = tenant.companies(&db).await?;
        let fixture = serde_json::to_string(&(tenant, companies))?;
        run_fixture_child(&case, |cmd| {
            cmd.env("DB_DSN", app)
                .env("DB_WORKER_DSN", worker)
                .env("DB_DIRECT_DSN", &db.direct)
                .env(
                    "SETJOIN_PG_DEADLINE_MS",
                    std::env::var("SETJOIN_PG_DEADLINE_MS").unwrap(),
                )
                .env(
                    "SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS",
                    std::env::var("SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS").unwrap(),
                )
                .env("ERP_V030_FIXTURE", fixture);
        });
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    tenant.cleanup(&mut owner).await?;
    result.unwrap_or_else(|error| std::panic::resume_unwind(error))
}
