//! V034 through the runtime route table and an ephemeral HTTP listener.
//! The successful dispatch case takes the sealed user projection from authz.
//! The independent admission case exercises a host without that projection.

mod common;

use futures_util::FutureExt;
use hyper::{header, Request};
use serde_json::{json, Value};
use setjoin_authz::{
    policy_gate::{GateAdmission, PolicyGate},
    principals::{TxFactory, UserPrincipal},
    session_denylist::SessionDenylist,
};
use setjoin_conformance::{
    check,
    harness::{BoxError, Db, Listener},
};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    erp_contracts::CompanyTxScope,
    ids::{ActorId, Digest, OperationId},
};
use setjoin_edge_contract::{
    erp_api_contract::ReducerContract,
    erp_sidecar_gate::{CompanyScope, ErpSession},
};
use setjoin_http_adapters::{
    configuration::{Runtime, Settings},
    erp_company_context_adapter::{AuthenticatedSession, LiveSession},
    erp_http_router::{Binding, ErpHttpRouter},
    erp_v030_http::{Execution, Principal, Session},
    http_gate::PolicyGateHttpAdapter,
    proxy, TrustedProxies,
};
use setjoin_pg::{
    accepted_contract, erp_v030_company_tx::erp_company_tx_enter, CommandOutcome, Param, ReadWrite,
    StatementFailure, UserTx, VerifiedUser,
};
use setjoin_worker_adapters::webhook::Dispatcher;
use setjoind::{
    runtime::routes::{self, RouteDeps},
    stage_b::{ErpHost, Services},
    Config, Gateway,
};
use std::{
    net::SocketAddr,
    panic::AssertUnwindSafe,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};
use tokio::{net::TcpListener, sync::mpsc};
use tokio_postgres::{types::Type, Client};
use tokio_util::sync::CancellationToken;

const CREATE: &str = "erp_migration_batch_create";
const MAP: &str = "erp_migration_mapping_add";
const TRANSITION: &str = "erp_migration_batch_transition";
const GROUP: &str = "erp_consolidation_group_create";
const POST: &str = "erp_intercompany_elimination_post";
const TOTALS: &str = "erp_group_consolidation_totals";
const PARTY_ID: i64 = 9_007_199_254_740_993;
const LATE_PARTY_ID: i64 = 8;

#[derive(Clone, Copy)]
struct Fixture {
    tenant: i64,
    a: i64,
    b: i64,
    admin_a: i64,
    admin_b: i64,
    reader: i64,
}

impl Fixture {
    async fn seed(owner: &mut Client) -> Result<Self, BoxError> {
        let tx = owner.transaction().await?;
        let tenant: i64 = tx
            .query_typed(
                "INSERT INTO public.domains (name)
                 VALUES ('erp34-' || gen_random_uuid()::text || '.test') RETURNING id",
                &[],
            )
            .await?[0]
            .try_get(0)?;
        let scope: [Param<'_>; 1] = [(&tenant, Type::INT8)];
        tx.query_typed(
            "INSERT INTO public.erp_tenant_settings (tenant_id, erp_enabled) VALUES ($1, true)",
            &scope,
        )
        .await?;
        let companies = tx
            .query_typed(
                "WITH created AS (
                   INSERT INTO public.erp_companies (tenant_id, code, name, currency_code)
                   VALUES ($1,'A','Alpha','CNY'), ($1,'B','Beta','CNY') RETURNING company_id, code
                 ) SELECT company_id FROM created ORDER BY code",
                &scope,
            )
            .await?;
        let users = tx
            .query_typed(
                "WITH created AS (
                   INSERT INTO public.users (username, domain_id, email, display_name)
                   SELECT label, d.id, label || '@' || d.name, label FROM public.domains d
                   CROSS JOIN (VALUES ('alpha'),('beta'),('reader')) AS names(label)
                   WHERE d.id=$1 RETURNING id, username
                 ) SELECT id FROM created ORDER BY username",
                &scope,
            )
            .await?;
        let f = Self {
            tenant,
            a: companies[0].try_get(0)?,
            b: companies[1].try_get(0)?,
            admin_a: users[0].try_get(0)?,
            admin_b: users[1].try_get(0)?,
            reader: users[2].try_get(0)?,
        };
        tx.query_typed(
            "INSERT INTO public.erp_company_memberships
               (tenant_id, company_id, user_id, role_key, granted_by)
             VALUES ($1,$2,$4,'company_admin',$5), ($1,$3,$5,'company_admin',$4),
                    ($1,$2,$6,'group_consolidation_readonly',$4),
                    ($1,$3,$6,'group_consolidation_readonly',$5), ($1,$2,$6,'accountant',$4)",
            &[
                (&tenant, Type::INT8),
                (&f.a, Type::INT8),
                (&f.b, Type::INT8),
                (&f.admin_a, Type::INT8),
                (&f.admin_b, Type::INT8),
                (&f.reader, Type::INT8),
            ],
        )
        .await?;
        // Both mappings target real local parties, including the fenced write.
        tx.query_typed(
            "INSERT INTO public.erp_parties
               (tenant_id,company_id,party_id,code,legal_name,is_customer,is_vendor,currency_code)
             VALUES ($1,$2,$3,'P','Alpha One',true,false,'CNY'),
                    ($1,$2,$4,'Q','Alpha Two',true,false,'CNY')",
            &[
                (&tenant, Type::INT8),
                (&f.a, Type::INT8),
                (&PARTY_ID, Type::INT8),
                (&LATE_PARTY_ID, Type::INT8),
            ],
        )
        .await?;
        // The 503 control posts from A. B must already report in the same
        // group and currency. The HTTP success case creates its own G pair.
        tx.query_typed(
            "INSERT INTO public.erp_consolidation_groups
               (tenant_id,company_id,group_code,currency_code,owner_user_id)
             VALUES ($1,$2,'control','CNY',$3)",
            &[
                (&tenant, Type::INT8),
                (&f.b, Type::INT8),
                (&f.admin_b, Type::INT8),
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(f)
    }

    fn channel(self, company: i64) -> String {
        format!("erp:{}:{company}", self.tenant)
    }

    async fn seed_control(
        self,
        tx: &mut UserTx<ReadWrite>,
    ) -> Result<(i64, i64, i64, i64), StatementFailure> {
        let scope: [Param<'_>; 2] = [(&self.tenant, Type::INT8), (&self.a, Type::INT8)];
        tx.query("SELECT public.erp_company_tx_enter($1,$2)", &scope)
            .await?;
        let batch: i64 = tx
            .query(
                "SELECT public.erp_migration_batch_create($1,$2,'control')",
                &scope,
            )
            .await?[0]
            .get(0);
        let batch_scope: [Param<'_>; 3] =
            [scope[0].clone(), scope[1].clone(), (&batch, Type::INT8)];
        let mapping = tx
            .query(
                "SELECT public.erp_migration_mapping_add($1,$2,$3,'party','original',$4)",
                &[
                    scope[0].clone(),
                    scope[1].clone(),
                    (&batch, Type::INT8),
                    (&PARTY_ID, Type::INT8),
                ],
            )
            .await?[0]
            .get(0);
        tx.query(
            "SELECT public.erp_migration_batch_transition($1,$2,$3,'frozen')",
            &batch_scope,
        )
        .await?;
        let group: i64 = tx
            .query(
                "SELECT public.erp_consolidation_group_create($1,$2,'control','CNY')",
                &scope,
            )
            .await?[0]
            .get(0);
        let [tenant, company] = scope;
        let elimination = tx
            .query(
                "SELECT public.erp_intercompany_elimination_post($1,$2,$3,$4,'original',7,7)",
                &[tenant, company, (&group, Type::INT8), (&self.b, Type::INT8)],
            )
            .await?[0]
            .get(0);
        Ok((batch, mapping, group, elimination))
    }

    async fn cleanup(self, owner: &mut Client) -> Result<(), BoxError> {
        let tx = owner.transaction().await?;
        let users = vec![self.admin_a, self.admin_b, self.reader];
        let scope: [Param<'_>; 2] = [(&self.tenant, Type::INT8), (&users, Type::INT8_ARRAY)];
        // Preserve the audit chain if an unrelated writer appended during the case.
        tx.batch_execute(
            "SELECT pg_advisory_xact_lock('public.admin_audit_log'::regclass::int, 0);
             SET LOCAL session_replication_role = replica",
        )
        .await?;
        tx.query_typed(
            "DELETE FROM public.admin_audit_log
             WHERE user_id=ANY($2) AND action LIKE 'erp.%' AND after_state->>'tenant_id'=$1::text
               AND id > COALESCE((SELECT max(id) FROM public.admin_audit_log
                 WHERE (user_id=ANY($2) AND action LIKE 'erp.%'
                   AND after_state->>'tenant_id'=$1::text) IS NOT TRUE), 0)",
            &scope,
        )
        .await?;
        tx.query_typed(
            "DELETE FROM public.erp_intercompany_eliminations
             WHERE tenant_id=$1 AND created_by=ANY($2)",
            &scope,
        )
        .await?;
        tx.batch_execute("SET LOCAL session_replication_role = origin")
            .await?;
        let channels = vec![self.channel(self.a), self.channel(self.b)];
        tx.query_typed(
            "DELETE FROM public.notify_intents WHERE channel=ANY($1)",
            &[(&channels, Type::TEXT_ARRAY)],
        )
        .await?;
        for sql in [
            "DELETE FROM public.erp_migration_mappings WHERE tenant_id=$1",
            "DELETE FROM public.erp_migration_batches WHERE tenant_id=$1",
        ] {
            tx.query_typed(sql, &scope[..1]).await?;
        }
        tx.query_typed(
            "DELETE FROM public.erp_parties
             WHERE tenant_id=$1 AND company_id=$2 AND party_id IN ($3,$4)",
            &[
                (&self.tenant, Type::INT8),
                (&self.a, Type::INT8),
                (&PARTY_ID, Type::INT8),
                (&LATE_PARTY_ID, Type::INT8),
            ],
        )
        .await?;
        tx.query_typed(
            "DELETE FROM public.erp_consolidation_groups
             WHERE tenant_id=$1 AND group_code IN ('control','G')
               AND ((company_id=$2 AND owner_user_id=$3) OR (company_id=$4 AND owner_user_id=$5))",
            &[
                (&self.tenant, Type::INT8),
                (&self.a, Type::INT8),
                (&self.admin_a, Type::INT8),
                (&self.b, Type::INT8),
                (&self.admin_b, Type::INT8),
            ],
        )
        .await?;
        for sql in [
            "DELETE FROM public.erp_company_memberships WHERE tenant_id=$1",
            "DELETE FROM public.erp_companies WHERE tenant_id=$1",
            "DELETE FROM public.erp_tenant_settings WHERE tenant_id=$1",
        ] {
            tx.query_typed(sql, &scope[..1]).await?;
        }
        tx.query_typed(
            "DELETE FROM public.users WHERE domain_id=$1 AND id=ANY($2)",
            &scope,
        )
        .await?;
        tx.query_typed("DELETE FROM public.domains WHERE id=$1", &scope[..1])
            .await?;
        tx.commit().await?;
        Ok(())
    }
}

type Project = fn(&UserPrincipal) -> VerifiedUser;
type Observation = (&'static str, i64, i64);

struct Host {
    fixture: Fixture,
    project: Option<Project>,
    released: mpsc::UnboundedSender<Observation>,
}

struct Lease {
    principal: UserPrincipal,
    user: Option<VerifiedUser>,
    role: String,
    reducer: &'static str,
    company: i64,
    released: mpsc::UnboundedSender<Observation>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        let _ = self
            .released
            .send((self.reducer, self.principal.user().get(), self.company));
    }
}

impl ErpHost for Host {
    type Lease = Lease;

    async fn resolve<'a>(
        &'a self,
        factory: &'a TxFactory,
        admission: &'a GateAdmission,
        contract: ReducerContract,
        lease: &'a mut Option<Lease>,
    ) -> Option<Binding<'a>> {
        assert!(lease.is_none());
        assert_eq!(contract.migration, 34);
        let principal = admission.mint_user(factory).await.ok()?;
        let actor = principal.user().get();
        let tenant = principal.domain_id()?;
        let f = self.fixture;
        if tenant != f.tenant || principal.user() != admission.actor() {
            return None;
        }
        // Active company comes from the session fixture, independently of the wire IDs.
        let (company, selected) = match actor {
            id if id == f.admin_a => (f.a, "company_admin"),
            id if id == f.admin_b => (f.b, "company_admin"),
            id if id == f.reader => (f.a, "group_consolidation_readonly"),
            _ => return None,
        };
        let mut tx = factory.begin_user_read(&principal).await.ok()?;
        let roles = erp_company_tx_enter(&mut tx, tenant, company, selected)
            .await
            .ok()?;
        tx.finish().await.ok()?;
        let role = roles.into_iter().find(|role| role == selected)?;
        let state = lease.insert(Lease {
            user: self.project.map(|project| project(&principal)),
            principal,
            role,
            reducer: contract.reducer,
            company,
            released: self.released.clone(),
        });
        let user = state.user.as_ref()?;
        let generation = state.principal.generation();
        if user.actor() != admission.actor()
            || user.generation() != generation
            || user.agent_grant_id().is_some()
        {
            return None;
        }
        let session = ErpSession {
            scope: CompanyScope {
                tenant_id: tenant,
                company_id: company,
                subject_id: actor,
            },
            guest: admission.is_guest(),
            issued_at_utc_ms: admission.issued_at().checked_mul(1000)?,
            expires_at_utc_ms: admission.expires_at()?.checked_mul(1000)?,
        };
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()?;
        Some(Binding::Database {
            session: Session::Company {
                authenticated: Some(AuthenticatedSession {
                    session,
                    generation,
                }),
                live: Some(LiveSession {
                    scope: CompanyTxScope::new(tenant, company, actor).ok()?,
                    generation,
                    revoked: false,
                }),
                now_utc_ms: now.as_millis().try_into().ok()?,
            },
            execution: Execution {
                pool: factory.app_pool(),
                principal: Principal::Company {
                    user,
                    selected_role: &state.role,
                },
                deadline: Instant::now() + Duration::from_secs(30),
            },
        })
    }
}

async fn gateway(db: &Db, host: Host) -> Result<Gateway, BoxError> {
    setjoin_tls::install_default_provider();
    let settings = Settings::load_ordered(&[])?;
    let app = common::patient_exec(db.app_dsn(), 2)?;
    let worker = common::patient_worker(db.worker.as_deref().ok_or("missing worker pool")?, 2)?;
    let factory = common::tx_factory(&app, Some(&worker));
    let denylist = Arc::new(SessionDenylist::new(worker.admin_pool()));
    denylist.refresh_once().await?;
    let gate = PolicyGate::from_tx_factory(
        factory.clone(),
        Arc::new(common::recovery_keys()),
        "mailserver",
    )
    .with_denylist(denylist);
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
    let (table, edge_limit) = routes::build(&settings, deps).await?;
    Ok(Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit,
        },
        table.with_policy_gate(PolicyGateHttpAdapter::new(Arc::new(gate))),
    )?)
}

struct Api {
    addr: SocketAddr,
    f: Fixture,
    released: mpsc::UnboundedReceiver<Observation>,
}

impl Api {
    async fn post(
        &mut self,
        actor: i64,
        reducer: &str,
        mut body: Value,
        expected: u16,
    ) -> Result<Value, BoxError> {
        let company = if actor == self.f.admin_b {
            self.f.b
        } else {
            self.f.a
        };
        body["tenantId"] = json!(self.f.tenant.to_string());
        if body.get("companyId").is_none() {
            body["companyId"] = json!(company.to_string());
        }
        let request = Request::post(format!("/erp/{reducer}"))
            .header(header::HOST, "setjoin.test")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", common::recovery_token(actor)),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-request-id", reducer)
            .header("x-tenant-id", self.f.tenant.to_string())
            .header("x-company-id", company.to_string())
            .body(common::full(body.to_string()))?;
        let reply = common::send(self.addr, request).await;
        let status = reply.status().as_u16();
        let headers = reply.headers().clone();
        let bytes = common::body_bytes(reply).await;
        assert_eq!(status, expected, "{reducer}: {bytes:?}");
        assert_eq!(self.released.try_recv()?, (reducer, actor, company));
        let media = if expected == 200 {
            "application/json"
        } else {
            "application/problem+json"
        };
        check::reply(status, &headers, &bytes, expected, Some(media))?;
        check::api_headers(&headers, reducer, &[])?;
        let value = serde_json::from_slice(&bytes)?;
        if expected != 200 {
            let detail = match expected {
                400 => "invalid request",
                403 => "forbidden",
                409 => "conflict",
                503 => "service unavailable",
                _ => return Err("unexpected problem status".into()),
            };
            check::same(reducer, &check::problem(expected, "", detail), &value)?;
        }
        Ok(value)
    }

    async fn create(&mut self, actor: i64, reducer: &str, body: Value) -> Result<i64, BoxError> {
        let value = self.post(actor, reducer, body, 200).await?;
        let id = value
            .as_str()
            .ok_or("expected decimal string ID")?
            .parse::<i64>()?;
        assert!(id > 0);
        assert_eq!(value, json!(id.to_string()));
        Ok(id)
    }

    async fn migration(&mut self, owner: &Client) -> Result<Vec<Value>, BoxError> {
        let f = self.f;
        let source = json!({"sourceRef":"ledger-import"});
        let batch = self.create(f.admin_a, CREATE, source.clone()).await?;
        self.post(f.admin_a, CREATE, source, 409).await?;
        let mapping = |legacy: &str, target: i64| {
            json!({
                "batchId":batch.to_string(), "entityKind":"party", "legacyId":legacy, "targetId":target.to_string()
            })
        };
        let id = self
            .create(f.admin_a, MAP, mapping("0007", PARTY_ID))
            .await?;
        let change = |state: &str| json!({"batchId":batch.to_string(), "state":state});
        self.post(f.admin_b, TRANSITION, change("frozen"), 403)
            .await?;
        self.post(f.admin_a, TRANSITION, change("cutover"), 403)
            .await?;
        let mut events = vec![
            json!({"event":"migration_batch.create","id":batch}),
            json!({"event":"migration_mapping.add","id":id}),
        ];
        for state in ["frozen", "cutover", "rolled_back"] {
            assert_eq!(
                self.post(f.admin_a, TRANSITION, change(state), 200).await?,
                Value::Null
            );
            events.push(json!({"event":"migration_batch.transition","id":batch}));
            self.post(f.admin_a, MAP, mapping("0008", LATE_PARTY_ID), 403)
                .await?;
            let rows = owner
                .query_typed(
                    "SELECT b.state, b.write_fenced, m.mapping_id, m.legacy_id, m.target_id
                 FROM public.erp_migration_batches b JOIN public.erp_migration_mappings m
                 USING (tenant_id, company_id, batch_id)
                 WHERE b.tenant_id=$1 AND b.company_id=$2 AND b.created_by=$3 AND b.batch_id=$4",
                    &[
                        (&f.tenant, Type::INT8),
                        (&f.a, Type::INT8),
                        (&f.admin_a, Type::INT8),
                        (&batch, Type::INT8),
                    ],
                )
                .await?;
            assert_eq!(rows.len(), 1);
            let row = &rows[0];
            assert_eq!(row.get::<_, &str>(0), state);
            assert!(row.get::<_, bool>(1));
            assert_eq!(row.get::<_, i64>(2), id);
            assert_eq!(row.get::<_, &str>(3), "0007");
            assert_eq!(row.get::<_, i64>(4), 9_007_199_254_740_993);
        }
        self.post(f.admin_a, TRANSITION, change("staging"), 403)
            .await?;
        Ok(events)
    }

    async fn consolidation(
        &mut self,
        owner: &Client,
        events: &mut Vec<Value>,
    ) -> Result<Vec<Value>, BoxError> {
        let f = self.f;
        let group = json!({"groupCode":"G","currencyCode":"CNY"});
        let mut mismatched = group.clone();
        mismatched["companyId"] = json!(f.b.to_string());
        self.post(f.admin_a, GROUP, mismatched, 403).await?;
        let a = self.create(f.admin_a, GROUP, group.clone()).await?;
        let b = self.create(f.admin_b, GROUP, group).await?;
        assert_ne!(a, b);
        let totals = |group: i64| json!({"groupId":group.to_string()});
        self.post(f.admin_a, TOTALS, totals(a), 403).await?;
        assert_eq!(
            self.post(f.reader, TOTALS, totals(b), 200).await?,
            json!([])
        );
        let amounts =
            |amount: &str| json!([{"currencyCode":"CNY","debitMinor":amount,"creditMinor":amount}]);
        assert_eq!(
            self.post(f.reader, TOTALS, totals(a), 200).await?,
            amounts("0")
        );
        let elimination = |group: i64, other: i64, debit: i64, credit: i64| {
            json!({
                "groupId":group.to_string(), "counterpartyCompanyId":other.to_string(),
                "referenceKey":"transfer", "debitMinor":debit, "creditMinor":credit
            })
        };
        self.post(f.admin_a, POST, elimination(a, f.a, 30, 30), 403)
            .await?;
        self.post(f.admin_a, POST, elimination(a, f.b, 30, 29), 400)
            .await?;
        let first = elimination(a, f.b, 30, 30);
        self.post(f.reader, POST, first.clone(), 403).await?;
        let left = self.create(f.admin_a, POST, first.clone()).await?;
        self.post(f.admin_a, POST, first, 409).await?;
        let right = self
            .create(f.admin_b, POST, elimination(b, f.a, i64::MAX, i64::MAX))
            .await?;
        assert_ne!(left, right);
        assert_eq!(
            self.post(f.reader, TOTALS, totals(a), 200).await?,
            amounts("9223372036854775837")
        );
        // Losing B coverage must invalidate the next aggregate anchored in A.
        let revoked = owner
            .query_typed(
                "UPDATE public.erp_company_memberships SET revoked_at=clock_timestamp()
             WHERE tenant_id=$1 AND company_id=$2 AND user_id=$3
               AND role_key='group_consolidation_readonly' RETURNING user_id",
                &[
                    (&f.tenant, Type::INT8),
                    (&f.b, Type::INT8),
                    (&f.reader, Type::INT8),
                ],
            )
            .await?;
        assert_eq!(revoked.len(), 1);
        self.post(f.reader, TOTALS, totals(a), 403).await?;
        let created = |id: i64| json!({"event":"consolidation_group.create","id":id});
        let posted = |id: i64| json!({"event":"intercompany_elimination.post","id":id});
        events.extend([created(a), posted(left)]);
        Ok(vec![created(b), posted(right)])
    }

    async fn unavailable(&mut self, db: &Db) -> Result<Vec<Value>, BoxError> {
        let f = self.f;
        // Independent positive control. Seed real V034 objects through the app
        // pool so a missing batch or group cannot explain a refused request.
        let factory = setjoin_conformance::harness::request_tx(db.app_dsn(), 1)?;
        let actor = ActorId::new(f.admin_a).map_err(|_| "invalid fixture actor")?;
        let admin = factory.mint_capability_user(actor, "", "").await?;
        let envelope = CommandEnvelope {
            operation: OperationId(
                setjoin_http_wire::response::random_operation().ok_or("operation ID")?,
            ),
            authority: AuthorityKey {
                actor,
                scope: ResourceScope::User(actor),
                generation: admin.generation(),
            },
            binding: accepted_contract(),
            payload_digest: Digest([34; 32]),
            command: (),
        };
        let scope: [Param<'_>; 2] = [(&f.tenant, Type::INT8), (&f.a, Type::INT8)];
        let result = factory
            .run_user_write(
                &admin,
                &envelope,
                Instant::now() + Duration::from_secs(30),
                async |tx| f.seed_control(tx).await,
            )
            .await;
        let (batch, mapping, group, elimination) = match result {
            CommandOutcome::Committed(ids) => ids,
            CommandOutcome::RolledBack(reason) => return Err(reason.log_summary().into()),
            CommandOutcome::Unknown { .. } => return Err("unknown fixture commit".into()),
        };

        // Company membership alone cannot authorize the HTTP binding.
        for (actor, reducer, fields) in [
            (f.admin_a, CREATE, json!({"sourceRef":"denied"})),
            (
                f.admin_a,
                MAP,
                json!({"batchId":batch.to_string(),"entityKind":"party","legacyId":"P","targetId":LATE_PARTY_ID.to_string()}),
            ),
            (
                f.admin_a,
                TRANSITION,
                json!({"batchId":batch.to_string(),"state":"cutover"}),
            ),
            (
                f.admin_b,
                GROUP,
                json!({"groupCode":"G","currencyCode":"CNY"}),
            ),
            (
                f.admin_a,
                POST,
                json!({"groupId":group.to_string(),"counterpartyCompanyId":f.b.to_string(),
                "referenceKey":"transfer","debitMinor":30,"creditMinor":30}),
            ),
            (f.reader, TOTALS, json!({"groupId":group.to_string()})),
        ] {
            self.post(actor, reducer, fields, 503).await?;
        }
        let reader = ActorId::new(f.reader).map_err(|_| "invalid reader")?;
        let reader = factory.mint_capability_user(reader, "", "").await?;
        let mut tx = factory
            .begin_user_read(&reader)
            .await
            .map_err(|e| e.message)?;
        erp_company_tx_enter(&mut tx, f.tenant, f.a, "group_consolidation_readonly")
            .await
            .map_err(|e| e.message)?;
        let batches = tx
            .query(
                "SELECT b.batch_id, b.state, b.write_fenced, m.mapping_id, m.legacy_id, m.target_id
             FROM public.erp_migration_batches b LEFT JOIN public.erp_migration_mappings m
             USING (tenant_id, company_id, batch_id)
             WHERE b.tenant_id=$1 AND b.company_id=$2 AND b.created_by=$3",
                &[scope[0].clone(), scope[1].clone(), (&f.admin_a, Type::INT8)],
            )
            .await
            .map_err(|e| e.message)?;
        let totals = tx
            .query(
                "SELECT currency_code, debit_minor::text, credit_minor::text
             FROM public.erp_group_consolidation_totals($1,$2,$3)",
                &[scope[0].clone(), scope[1].clone(), (&group, Type::INT8)],
            )
            .await
            .map_err(|e| e.message)?;
        tx.finish().await.map_err(|e| e.message)?;
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].get::<_, i64>(0), batch);
        assert_eq!(batches[0].get::<_, &str>(1), "frozen");
        assert!(batches[0].get::<_, bool>(2));
        assert_eq!(batches[0].get::<_, i64>(3), mapping);
        assert_eq!(batches[0].get::<_, &str>(4), "original");
        assert_eq!(batches[0].get::<_, i64>(5), 9_007_199_254_740_993);
        assert_eq!(totals.len(), 1);
        assert_eq!(totals[0].get::<_, &str>(0), "CNY");
        assert_eq!(totals[0].get::<_, &str>(1), "7");
        assert_eq!(totals[0].get::<_, &str>(2), "7");
        Ok(vec![
            json!({"event":"migration_batch.create","id":batch}),
            json!({"event":"migration_mapping.add","id":mapping}),
            json!({"event":"migration_batch.transition","id":batch}),
            json!({"event":"consolidation_group.create","id":group}),
            json!({"event":"intercompany_elimination.post","id":elimination}),
        ])
    }
}

async fn check_events(
    owner: &Client,
    listener: &mut Listener,
    f: Fixture,
    company: i64,
    actor: i64,
    expected: &[Value],
) -> Result<(), BoxError> {
    let notifications = listener.drain(owner).await?;
    let users = vec![f.admin_a, f.admin_b, f.reader];
    let audit = owner
        .query_typed(
            "SELECT user_id, action, target_id FROM public.admin_audit_log
         WHERE after_state->>'tenant_id'=$1::text AND after_state->>'company_id'=$2::text
           AND user_id=ANY($3) AND action LIKE 'erp.%' ORDER BY id",
            &[
                (&f.tenant, Type::INT8),
                (&company, Type::INT8),
                (&users, Type::INT8_ARRAY),
            ],
        )
        .await?;
    assert_eq!(notifications.len(), expected.len());
    assert_eq!(audit.len(), expected.len());
    for ((payload, row), event) in notifications.iter().zip(audit).zip(expected) {
        check::same("ERP notification", event, &serde_json::from_str(payload)?)?;
        assert_eq!(row.get::<_, i64>(0), actor);
        assert_eq!(
            row.get::<_, &str>(1),
            format!("erp.{}", event["event"].as_str().unwrap())
        );
        assert_eq!(row.get::<_, i64>(2), event["id"].as_i64().unwrap());
    }
    Ok(())
}

async fn run(
    db: &Db,
    owner: &Client,
    f: Fixture,
    project: Option<Project>,
) -> Result<(), BoxError> {
    let mut a = db.listen(&f.channel(f.a)).await?;
    let mut b = db.listen(&f.channel(f.b)).await?;
    let (released, observed) = mpsc::unbounded_channel();
    let gateway = gateway(
        db,
        Host {
            fixture: f,
            project,
            released,
        },
    )
    .await?;
    let socket = TcpListener::bind(("localhost", 0)).await?;
    let mut api = Api {
        addr: socket.local_addr()?,
        f,
        released: observed,
    };
    let stop = CancellationToken::new();
    let server = tokio::spawn(gateway.serve_until(socket, stop.clone().cancelled_owned()));
    let outcome = AssertUnwindSafe(async {
        let (left, right) = if project.is_some() {
            let mut left = api.migration(owner).await?;
            let right = api.consolidation(owner, &mut left).await?;
            (left, right)
        } else {
            (api.unavailable(db).await?, vec![])
        };
        assert!(api.released.is_empty());
        check_events(owner, &mut a, f, f.a, f.admin_a, &left).await?;
        check_events(owner, &mut b, f, f.b, f.admin_b, &right).await
    })
    .catch_unwind()
    .await;
    stop.cancel();
    common::within(server).await?;
    match outcome {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

// routes::build reads DB_DSN. Keep that override local to a child and hold
// the harness's exclusive database lock in the parent, even under nextest.
async fn with_fixture(case: &str, project: Option<Project>) -> Result<(), BoxError> {
    const CHILD: &str = "SETJOIN_ERP_V034_CHILD";
    if std::env::var(CHILD).as_deref() != Ok(case) {
        let Some(db) = Db::for_case(case) else {
            return Ok(());
        };
        let output = tokio::process::Command::new(std::env::current_exe()?)
            .args(["--exact", case, "--nocapture", "--test-threads=1"])
            .env_clear()
            .envs(setjoin_conformance::coverage_env())
            .env(CHILD, case)
            .env("TEST_DB_DSN", &db.dsn)
            .env("DB_DIRECT_DSN", &db.direct)
            .env("DB_DSN", db.app_dsn())
            .env(
                "DB_WORKER_DSN",
                db.worker.as_ref().ok_or("missing worker pool")?,
            )
            .env(
                "SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS",
                std::env::var("SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS")?,
            )
            .env(
                "SETJOIN_PG_DEADLINE_MS",
                std::env::var("SETJOIN_PG_DEADLINE_MS")?,
            )
            .kill_on_drop(true)
            .output()
            .await?;
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{case} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        return Ok(());
    }
    let db = Db {
        dsn: std::env::var("TEST_DB_DSN")?,
        direct: std::env::var("DB_DIRECT_DSN")?,
        app: Some(std::env::var("DB_DSN")?),
        worker: Some(std::env::var("DB_WORKER_DSN")?),
    };
    let mut owner = db.connect().await?;
    let f = Fixture::seed(&mut owner).await?;
    let outcome = AssertUnwindSafe(run(&db, &owner, f, project))
        .catch_unwind()
        .await;
    f.cleanup(&mut owner).await?;
    match outcome {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

#[tokio::test]
async fn v034_gateway_requires_pg_authority_after_live_company_admission() -> Result<(), BoxError> {
    let full = concat!(
        module_path!(),
        "::v034_gateway_requires_pg_authority_after_live_company_admission"
    );
    let (_, case) = full.split_once("::").ok_or("missing test case name")?;
    with_fixture(case, None).await
}

/// Pass the registering test's full libtest name for the isolated child.
/// UserPrincipal::verified_user is currently private to authz, so the
/// registering harness must also supply the authorized projection.
pub async fn v034_gateway_migration_and_consolidation(
    case: &str,
    project: fn(&UserPrincipal) -> VerifiedUser,
) -> Result<(), BoxError> {
    with_fixture(case, Some(project)).await
}
