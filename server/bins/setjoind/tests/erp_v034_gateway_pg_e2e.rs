//! ARCH-049 and sql/erp.DOX.md require fresh CompanyTx membership and atomic
//! audit and notification effects. The mounted host receives UserPrincipal.
//! Only authz can project it to the VerifiedUser required by Binding::Database.
//! Exercise that refusal over HTTP and the V034 reducers separately on the app pool.

use crate::common;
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
    harness::{request_tx, BoxError, Db, Listener},
};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    ids::{ActorId, Digest, OperationId},
};
use setjoin_edge_contract::erp_api_contract::{Id, ReducerContract};
use setjoin_http_adapters::{
    configuration::{Runtime, Settings},
    erp_http_router::{Binding, ErpHttpRouter},
    http_gate::PolicyGateHttpAdapter,
    proxy, TrustedProxies,
};
use setjoin_pg::{
    accepted_contract, erp_v030_company_tx::erp_company_tx_enter, CommandOutcome, Param, ReadWrite,
    Rejection, Row, StatementFailure, UserTx,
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
    sync::Arc,
    time::{Duration, Instant},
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
const ADMIN: &str = "company_admin";
const READER: &str = "group_consolidation_readonly";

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
        // group and currency. The separate PG case creates its own G pair.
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

    // Active company and role come from the fixture, independently of wire IDs.
    fn company_role(self, actor: i64) -> (i64, &'static str) {
        match actor {
            id if id == self.admin_a => (self.a, ADMIN),
            id if id == self.admin_b => (self.b, ADMIN),
            id if id == self.reader => (self.a, READER),
            _ => panic!("unknown V034 fixture actor"),
        }
    }

    async fn seed_control(
        self,
        tx: &mut UserTx<ReadWrite>,
    ) -> Result<(i64, i64, i64, i64), StatementFailure> {
        let scope: [Param<'_>; 2] = [(&self.tenant, Type::INT8), (&self.a, Type::INT8)];
        assert_eq!(tx.actor().get(), self.admin_a);
        enter_write(tx, &scope, ADMIN).await?;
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

fn assert_roles(selected: &str, roles: &[String]) {
    if selected == READER {
        assert_eq!(roles, ["accountant", READER]);
    } else {
        assert_eq!(selected, ADMIN);
        assert_eq!(roles, [ADMIN]);
    }
}

async fn enter_write(
    tx: &mut UserTx<ReadWrite>,
    scope: &[Param<'_>],
    selected: &str,
) -> Result<(), StatementFailure> {
    let rows = tx
        .query("SELECT public.erp_company_tx_enter($1, $2)", scope)
        .await?;
    assert_eq!(rows.len(), 1);
    assert_roles(selected, &rows[0].get::<_, Vec<String>>(0));
    Ok(())
}

type Observation = (&'static str, i64, i64);

struct Host {
    fixture: Fixture,
    released: mpsc::UnboundedSender<Observation>,
}

struct Lease {
    principal: UserPrincipal,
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
        assert!(!admission.is_guest());
        assert!(admission.agent_grant_id().is_none());
        assert!(admission.impersonator().is_none());
        assert_eq!(principal.user(), admission.actor());
        assert_eq!(principal.domain_id(), Some(self.fixture.tenant));
        let (company, selected) = self.fixture.company_role(principal.user().get());
        let mut tx = factory.begin_user_read(&principal).await.ok()?;
        assert_eq!(tx.actor(), admission.actor());
        let roles = erp_company_tx_enter(&mut tx, self.fixture.tenant, company, selected).await;
        tx.finish().await.ok()?;
        assert_roles(selected, &roles.ok()?);
        *lease = Some(Lease {
            principal,
            reducer: contract.reducer,
            company,
            released: self.released.clone(),
        });
        // Membership alone cannot supply the sealed database binding.
        None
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
    async fn assert_unavailable(
        &mut self,
        actor: i64,
        reducer: &str,
        mut body: Value,
    ) -> Result<(), BoxError> {
        let company = if actor == self.f.admin_b {
            self.f.b
        } else {
            self.f.a
        };
        body["tenantId"] = json!(self.f.tenant.to_string());
        body["companyId"] = json!(company.to_string());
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
        assert_eq!(status, 503, "{reducer}: {bytes:?}");
        assert_eq!(self.released.try_recv()?, (reducer, actor, company));
        check::reply(
            status,
            &headers,
            &bytes,
            503,
            Some("application/problem+json"),
        )?;
        check::api_headers(&headers, reducer, &[])?;
        check::same(
            reducer,
            &check::problem(503, "", "service unavailable"),
            &serde_json::from_slice(&bytes)?,
        )?;
        Ok(())
    }

    async fn unavailable(&mut self, db: &Db) -> Result<Vec<Value>, BoxError> {
        let f = self.f;
        // Independent positive control. Seed real V034 objects through the app
        // pool so a missing batch or group cannot explain a refused request.
        let factory = request_tx(db.app_dsn(), 1)?;
        let admin = Member::new(&factory, f, f.admin_a).await?;
        let envelope = admin.envelope("V034 control")?;
        let result = factory
            .run_user_write(
                &admin.user,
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
                json!({
                    "batchId":batch.to_string(), "entityKind":"party",
                    "legacyId":"P", "targetId":LATE_PARTY_ID.to_string()
                }),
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
            self.assert_unavailable(actor, reducer, fields).await?;
        }
        let reader = Member::new(&factory, f, f.reader).await?;
        reader
            .assert_batch(f.admin_a, batch, "frozen", mapping, "original")
            .await?;
        assert_totals(&reader.totals(group).await?, "7");
        let postings = reader
            .read(
                "SELECT g.group_id, g.group_code, g.currency_code, e.elimination_id,
                        e.counterparty_company_id, e.reference_key, e.debit_minor, e.credit_minor
                 FROM public.erp_consolidation_groups g
                 JOIN public.erp_intercompany_eliminations e USING (tenant_id, company_id, group_id)
                 WHERE g.tenant_id=$1 AND g.company_id=$2 AND g.owner_user_id=$3 AND e.created_by=$3",
                &[(&f.admin_a, Type::INT8)],
            )
            .await?;
        assert_eq!(postings.len(), 1);
        let row = &postings[0];
        assert_eq!(row.get::<_, i64>(0), group);
        assert_eq!(row.get::<_, &str>(1), "control");
        assert_eq!(row.get::<_, &str>(2), "CNY");
        assert_eq!(row.get::<_, i64>(3), elimination);
        assert_eq!(row.get::<_, i64>(4), f.b);
        assert_eq!(row.get::<_, &str>(5), "original");
        assert_eq!(row.get::<_, i64>(6), 7);
        assert_eq!(row.get::<_, i64>(7), 7);
        let beta = Member::new(&factory, f, f.admin_b).await?;
        let groups = beta
            .read(
                "SELECT group_code, currency_code FROM public.erp_consolidation_groups
                 WHERE tenant_id=$1 AND company_id=$2 AND owner_user_id=$3",
                &[(&f.admin_b, Type::INT8)],
            )
            .await?;
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].get::<_, &str>(0), "control");
        assert_eq!(groups[0].get::<_, &str>(1), "CNY");
        Ok(vec![
            json!({"event":"migration_batch.create","id":batch}),
            json!({"event":"migration_mapping.add","id":mapping}),
            json!({"event":"migration_batch.transition","id":batch}),
            json!({"event":"consolidation_group.create","id":group}),
            json!({"event":"intercompany_elimination.post","id":elimination}),
        ])
    }
}

// These calls exercise application transactions independently of HTTP.
// TxFactory owns the verified PG projection for the seeded fixture user.
struct Member<'a> {
    factory: &'a TxFactory,
    user: UserPrincipal,
    tenant: i64,
    company: i64,
    role: &'static str,
}

impl<'a> Member<'a> {
    async fn new(factory: &'a TxFactory, f: Fixture, actor: i64) -> Result<Self, BoxError> {
        let (company, role) = f.company_role(actor);
        let actor = ActorId::new(actor).map_err(|_| "invalid fixture actor")?;
        let user = factory.mint_capability_user(actor, "", "").await?;
        assert_eq!(user.user(), actor);
        assert_eq!(user.domain_id(), Some(f.tenant));
        assert!(!user.is_guest());
        assert!(user.agent_grant_id().is_none());
        assert!(user.impersonator().is_none());
        Ok(Self {
            factory,
            user,
            tenant: f.tenant,
            company,
            role,
        })
    }

    fn envelope(&self, command: &str) -> Result<CommandEnvelope<()>, String> {
        let actor = self.user.user();
        Ok(CommandEnvelope {
            operation: OperationId(
                setjoin_http_wire::response::random_operation().ok_or("operation ID")?,
            ),
            authority: AuthorityKey {
                actor,
                scope: ResourceScope::User(actor),
                generation: self.user.generation(),
            },
            binding: accepted_contract(),
            payload_digest: Digest(Sha256::digest(command.as_bytes()).into()),
            command: (),
        })
    }

    fn scope(&self) -> [Param<'_>; 2] {
        [(&self.tenant, Type::INT8), (&self.company, Type::INT8)]
    }

    async fn write(
        &self,
        target_company: i64,
        sql: &'static str,
        args: &[Param<'_>],
    ) -> Result<Row, String> {
        let envelope = self.envelope(sql)?;
        let deadline = Instant::now() + Duration::from_secs(30);
        // Entry and reducer failures both surface as Rejection::Statement.
        // A denial only counts after the live role check succeeded.
        let mut entered = false;
        let outcome = self
            .factory
            .run_user_write(&self.user, &envelope, deadline, async |tx| {
                assert_eq!(tx.actor(), self.user.user());
                enter_write(tx, &self.scope(), self.role).await?;
                entered = true;
                let mut params: Vec<Param<'_>> =
                    vec![(&self.tenant, Type::INT8), (&target_company, Type::INT8)];
                params.extend_from_slice(args);
                tx.query(sql, &params).await
            })
            .await;
        match outcome {
            CommandOutcome::Committed(mut rows) => {
                assert_eq!(rows.len(), 1, "{sql}");
                assert_eq!(rows[0].len(), 1, "{sql}");
                Ok(rows.remove(0))
            }
            CommandOutcome::RolledBack(Rejection::Statement(error)) if entered => {
                Err(error.sqlstate.expect("reducer SQLSTATE"))
            }
            CommandOutcome::RolledBack(reason) => panic!("{}", reason.log_summary()),
            CommandOutcome::Unknown { .. } => panic!("unknown V034 commit"),
        }
    }

    async fn read(&self, sql: &'static str, args: &[Param<'_>]) -> Result<Vec<Row>, String> {
        let mut tx = self
            .factory
            .begin_user_read(&self.user)
            .await
            .expect("begin user read");
        assert_eq!(tx.actor(), self.user.user());
        let mut entered = false;
        let result = async {
            let roles = erp_company_tx_enter(&mut tx, self.tenant, self.company, self.role).await?;
            assert_roles(self.role, &roles);
            entered = true;
            let mut params = self.scope().to_vec();
            params.extend_from_slice(args);
            tx.query(sql, &params).await
        }
        .await;
        let finish = tx.finish().await;
        if matches!(&result, Err(e) if entered && e.sqlstate.as_deref() == Some("42501")) {
            assert_eq!(
                finish,
                Err(StatementFailure {
                    sqlstate: None,
                    message: "refused by executor: incomplete read statement".into(),
                    hint: None,
                })
            );
        } else {
            finish.expect("finish user read");
        }
        assert!(entered, "failed to enter CompanyTx before read");
        result.map_err(|error| error.sqlstate.expect("read SQLSTATE"))
    }

    async fn assert_batch(
        &self,
        creator: i64,
        batch: i64,
        state: &str,
        mapping: i64,
        legacy: &str,
    ) -> Result<(), BoxError> {
        let rows = self
            .read(
                "SELECT b.batch_id, b.state, b.write_fenced, m.mapping_id, m.legacy_id, m.target_id
                 FROM public.erp_migration_batches b LEFT JOIN public.erp_migration_mappings m
                 USING (tenant_id, company_id, batch_id)
                 WHERE b.tenant_id=$1 AND b.company_id=$2 AND b.created_by=$3",
                &[(&creator, Type::INT8)],
            )
            .await?;
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.get::<_, i64>(0), batch);
        assert_eq!(row.get::<_, &str>(1), state);
        assert!(row.get::<_, bool>(2));
        assert_eq!(row.get::<_, i64>(3), mapping);
        assert_eq!(row.get::<_, &str>(4), legacy);
        assert_eq!(row.get::<_, i64>(5), 9_007_199_254_740_993);
        Ok(())
    }

    async fn mapping(&self, batch: i64, legacy: &str, target: i64) -> Result<i64, String> {
        self.write(
            self.company,
            "SELECT public.erp_migration_mapping_add($1,$2,$3,'party',$4,$5)",
            &[
                (&batch, Type::INT8),
                (&legacy, Type::TEXT),
                (&target, Type::INT8),
            ],
        )
        .await
        .map(created_id)
    }

    async fn transition(&self, batch: i64, state: &str) -> Result<(), String> {
        let row = self
            .write(
                self.company,
                "SELECT public.erp_migration_batch_transition($1,$2,$3,$4)",
                &[(&batch, Type::INT8), (&state, Type::TEXT)],
            )
            .await?;
        assert_eq!(row.columns()[0].type_(), &Type::VOID);
        Ok(())
    }

    async fn group(&self, company: i64) -> Result<i64, String> {
        self.write(
            company,
            "SELECT public.erp_consolidation_group_create($1,$2,'G','CNY')",
            &[],
        )
        .await
        .map(created_id)
    }

    async fn post(&self, group: i64, other: i64, debit: i64, credit: i64) -> Result<i64, String> {
        self.write(
            self.company,
            "SELECT public.erp_intercompany_elimination_post($1,$2,$3,$4,'transfer',$5,$6)",
            &[
                (&group, Type::INT8),
                (&other, Type::INT8),
                (&debit, Type::INT8),
                (&credit, Type::INT8),
            ],
        )
        .await
        .map(created_id)
    }

    async fn totals(&self, group: i64) -> Result<Vec<Row>, String> {
        self.read(
            "SELECT currency_code, debit_minor::text, credit_minor::text
             FROM public.erp_group_consolidation_totals($1,$2,$3)",
            &[(&group, Type::INT8)],
        )
        .await
    }
}

fn created_id(row: Row) -> i64 {
    let id = row.get::<_, i64>(0);
    assert!(id > 0);
    assert_eq!(json!(Id(id)), json!(id.to_string()));
    id
}

fn assert_totals(rows: &[Row], amount: &str) {
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get::<_, &str>(0), "CNY");
    assert_eq!(rows[0].get::<_, &str>(1), amount);
    assert_eq!(rows[0].get::<_, &str>(2), amount);
}

async fn check_reducers(
    db: &Db,
    owner: &Client,
    f: Fixture,
) -> Result<(Vec<Value>, Vec<Value>), BoxError> {
    let factory = request_tx(db.app_dsn(), 1)?;
    let alpha = Member::new(&factory, f, f.admin_a).await?;
    let beta = Member::new(&factory, f, f.admin_b).await?;
    let reader = Member::new(&factory, f, f.reader).await?;

    const BATCH: &str = "SELECT public.erp_migration_batch_create($1,$2,'ledger-import')";
    let batch = created_id(alpha.write(f.a, BATCH, &[]).await?);
    assert_eq!(alpha.write(f.a, BATCH, &[]).await.unwrap_err(), "23505");
    let mapping = alpha.mapping(batch, "0007", PARTY_ID).await?;
    assert_eq!(beta.transition(batch, "frozen").await.unwrap_err(), "42501");
    assert_eq!(
        alpha.transition(batch, "cutover").await.unwrap_err(),
        "42501"
    );
    let mut events = vec![
        json!({"event":"migration_batch.create","id":batch}),
        json!({"event":"migration_mapping.add","id":mapping}),
    ];
    for state in ["frozen", "cutover", "rolled_back"] {
        alpha.transition(batch, state).await?;
        events.push(json!({"event":"migration_batch.transition","id":batch}));
        assert_eq!(
            alpha
                .mapping(batch, "0008", LATE_PARTY_ID)
                .await
                .unwrap_err(),
            "42501"
        );
        alpha
            .assert_batch(f.admin_a, batch, state, mapping, "0007")
            .await?;
    }
    assert_eq!(
        alpha.transition(batch, "staging").await.unwrap_err(),
        "42501"
    );

    // The command targets B while the transaction is bound to A.
    assert_eq!(alpha.group(f.b).await.unwrap_err(), "42501");
    let a = alpha.group(f.a).await?;
    let b = beta.group(f.b).await?;
    assert_ne!(a, b);
    assert_eq!(alpha.totals(a).await.unwrap_err(), "42501");
    assert!(reader.totals(b).await?.is_empty());
    assert_totals(&reader.totals(a).await?, "0");
    assert_eq!(alpha.post(a, f.a, 30, 30).await.unwrap_err(), "42501");
    assert_eq!(alpha.post(a, f.b, 30, 29).await.unwrap_err(), "23514");
    assert_eq!(reader.post(a, f.b, 30, 30).await.unwrap_err(), "42501");
    let left = alpha.post(a, f.b, 30, 30).await?;
    assert_eq!(alpha.post(a, f.b, 30, 30).await.unwrap_err(), "23505");
    let right = beta.post(b, f.a, i64::MAX, i64::MAX).await?;
    assert_ne!(left, right);
    assert_totals(&reader.totals(a).await?, "9223372036854775837");

    // Losing B coverage must invalidate the next aggregate anchored in A.
    let revoked = owner
        .query_typed(
            "UPDATE public.erp_company_memberships SET revoked_at=clock_timestamp()
             WHERE tenant_id=$1 AND company_id=$2 AND user_id=$3
               AND role_key='group_consolidation_readonly' AND revoked_at IS NULL
             RETURNING user_id",
            &[
                (&f.tenant, Type::INT8),
                (&f.b, Type::INT8),
                (&f.reader, Type::INT8),
            ],
        )
        .await?;
    assert_eq!(revoked.len(), 1);
    assert_eq!(revoked[0].get::<_, i64>(0), f.reader);
    assert_eq!(reader.totals(a).await.unwrap_err(), "42501");
    let created = |id: i64| json!({"event":"consolidation_group.create","id":id});
    let posted = |id: i64| json!({"event":"intercompany_elimination.post","id":id});
    events.extend([created(a), posted(left)]);
    Ok((events, vec![created(b), posted(right)]))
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

async fn check_gateway(
    db: &Db,
    _owner: &Client,
    f: Fixture,
) -> Result<(Vec<Value>, Vec<Value>), BoxError> {
    let (released, observed) = mpsc::unbounded_channel();
    let gateway = gateway(
        db,
        Host {
            fixture: f,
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
    let outcome = AssertUnwindSafe(api.unavailable(db)).catch_unwind().await;
    stop.cancel();
    common::within(server).await?;
    let events = outcome.unwrap_or_else(|panic| std::panic::resume_unwind(panic))?;
    assert!(matches!(
        api.released.try_recv(),
        Err(mpsc::error::TryRecvError::Disconnected)
    ));
    Ok((events, vec![]))
}

async fn with_fixture(
    db: &Db,
    exercise: impl AsyncFnOnce(&Db, &Client, Fixture) -> Result<(Vec<Value>, Vec<Value>), BoxError>,
) -> Result<(), BoxError> {
    let mut owner = db.connect().await?;
    let f = Fixture::seed(&mut owner).await?;
    let outcome = AssertUnwindSafe(async {
        let mut a = db.listen(&f.channel(f.a)).await?;
        let mut b = db.listen(&f.channel(f.b)).await?;
        let (left, right) = exercise(db, &owner, f).await?;
        check_events(&owner, &mut a, f, f.a, f.admin_a, &left).await?;
        check_events(&owner, &mut b, f, f.b, f.admin_b, &right).await
    })
    .catch_unwind()
    .await;
    f.cleanup(&mut owner).await?;
    match outcome {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

#[tokio::test]
async fn v034_pg_migration_and_consolidation() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("v034_pg_migration_and_consolidation") else {
        return Ok(());
    };
    with_fixture(&db, check_reducers).await
}

// routes::build reads DB_DSN. Keep that override local to a child and hold
// the harness's exclusive database lock in the parent, even under nextest.
#[tokio::test]
async fn v034_gateway_requires_pg_authority_after_live_company_admission() -> Result<(), BoxError> {
    let full = concat!(
        module_path!(),
        "::v034_gateway_requires_pg_authority_after_live_company_admission"
    );
    let (_, case) = full.split_once("::").ok_or("missing test case name")?;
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
    with_fixture(&db, check_gateway).await
}
