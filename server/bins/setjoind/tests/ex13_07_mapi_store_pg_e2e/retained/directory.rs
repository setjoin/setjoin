//! P05 E2E tests for decoupled NSPI directory sessions, both-endpoint PING,
//! deterministic lease/rollback clocks, and auth-vs-infra error separation.

use super::{execute, payload, refused, request, run, Ticket, DENIED, MAX_OUT};
use bytes::Bytes;
use futures_util::future::BoxFuture;
use http_body_util::{BodyExt, Full};
use hyper::{header, Method, Request, Response, StatusCode};
use setjoin_authz::policy_gate::{GateAdmission, ProtocolSurface};
use setjoin_conformance::harness::BoxError;
use setjoin_contracts::ids::{ActorId, MailboxId};
use setjoin_http_adapters::{http_gate::HttpPolicyGate, Body, ClientIdentity, RequestContext};
use setjoin_http_wire::{mapi_http as http, mapi_nspi as nspi, mapi_rop::EMPTY_HANDLE};
use setjoind::{MapiClock, RetainedMapiStore};
use std::{
    future::ready,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio_postgres::Client;

fn body(bytes: impl Into<Bytes>) -> Body {
    Full::new(bytes.into()).map_err(|n| match n {}).boxed()
}

struct Peer {
    user: i64,
    mailbox: i64,
}

const PR_DISPLAY_NAME_W: u32 = 0x3001_001f;
const PR_SMTP_ADDRESS_W: u32 = 0x39fe_001f;
const PR_OBJECT_TYPE: u32 = 0x0ffe_0003;
const IDLE_MS: u64 = 15 * 60 * 1000;

struct FakeClock {
    mono: Mutex<Instant>,
    wall: Mutex<SystemTime>,
}

impl FakeClock {
    fn new(wall: SystemTime) -> Arc<Self> {
        Arc::new(Self {
            mono: Mutex::new(Instant::now()),
            wall: Mutex::new(wall),
        })
    }

    fn advance(&self, delta: Duration) {
        *self.mono.lock().unwrap() += delta;
        *self.wall.lock().unwrap() += delta;
    }

    fn advance_mono(&self, delta: Duration) {
        *self.mono.lock().unwrap() += delta;
    }

    fn rollback_wall(&self, delta: Duration) {
        *self.wall.lock().unwrap() -= delta;
    }

    fn set_wall(&self, wall: SystemTime) {
        *self.wall.lock().unwrap() = wall;
    }
}

impl MapiClock for FakeClock {
    fn mono_now(&self) -> Instant {
        *self.mono.lock().unwrap()
    }

    fn wall_now(&self) -> SystemTime {
        *self.wall.lock().unwrap()
    }
}

struct Gate503;

impl HttpPolicyGate for Gate503 {
    fn check_optional_guest_belt<'a>(
        &'a self,
        _: &'a header::HeaderMap,
        _: &'a str,
        _: &'a str,
        _: ProtocolSurface,
        _: &'a ClientIdentity,
    ) -> BoxFuture<'a, Option<Response<Body>>> {
        Box::pin(ready(None))
    }

    fn admit_http<'a>(
        &'a self,
        _: &'a mut Request<Body>,
        _: &'a RequestContext,
        _: ProtocolSurface,
        _: bool,
    ) -> BoxFuture<'a, Result<Option<GateAdmission>, Response<Body>>> {
        let mut resp = Response::new(Full::new(Bytes::new()).map_err(|n| match n {}).boxed());
        *resp.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
        Box::pin(ready(Err(resp)))
    }
}

struct GateDenied;

impl HttpPolicyGate for GateDenied {
    fn check_optional_guest_belt<'a>(
        &'a self,
        _: &'a header::HeaderMap,
        _: &'a str,
        _: &'a str,
        _: ProtocolSurface,
        _: &'a ClientIdentity,
    ) -> BoxFuture<'a, Option<Response<Body>>> {
        Box::pin(ready(None))
    }

    fn admit_http<'a>(
        &'a self,
        _: &'a mut Request<Body>,
        _: &'a RequestContext,
        _: ProtocolSurface,
        _: bool,
    ) -> BoxFuture<'a, Result<Option<GateAdmission>, Response<Body>>> {
        let mut resp = Response::new(Full::new(Bytes::new()).map_err(|n| match n {}).boxed());
        *resp.status_mut() = StatusCode::FORBIDDEN;
        Box::pin(ready(Err(resp)))
    }
}

struct GateDenylistUnavailable;

impl HttpPolicyGate for GateDenylistUnavailable {
    fn check_optional_guest_belt<'a>(
        &'a self,
        _: &'a header::HeaderMap,
        _: &'a str,
        _: &'a str,
        _: ProtocolSurface,
        _: &'a ClientIdentity,
    ) -> BoxFuture<'a, Option<Response<Body>>> {
        Box::pin(ready(None))
    }

    fn admit_http<'a>(
        &'a self,
        _: &'a mut Request<Body>,
        _: &'a RequestContext,
        _: ProtocolSurface,
        _: bool,
    ) -> BoxFuture<'a, Result<Option<GateAdmission>, Response<Body>>> {
        let mut resp = Response::new(Full::new(Bytes::new()).map_err(|n| match n {}).boxed());
        *resp.status_mut() = StatusCode::UNAUTHORIZED;
        resp.extensions_mut()
            .insert(setjoin_http_adapters::http_gate::DenylistUnavailableMarker);
        Box::pin(ready(Err(resp)))
    }
}

struct DecodedResolve {
    mids: Option<Vec<u32>>,
    rows: Option<(Vec<u32>, Vec<Vec<nspi::Value>>)>,
}

fn decode_resolve_wire(
    tenant_id: i64,
    bind_bytes: &[u8],
    names: &[&str],
    columns: &[u32],
    res_bytes: &[u8],
) -> DecodedResolve {
    let ctx = nspi::SessionContext::new(tenant_id, "abp-1", [1; 16]).unwrap();
    let mut h = nspi::SessionHandle::new(ctx);
    let _ = h
        .encode_request(
            ctx,
            &http::Frame {
                body: nspi::Request::Bind {
                    flags: 0,
                    state: None,
                },
                auxiliary: Vec::new(),
            },
        )
        .unwrap();
    let _ = h.parse_response(ctx, bind_bytes).unwrap();
    let _ = h
        .encode_request(
            ctx,
            &http::Frame {
                body: nspi::Request::ResolveNames {
                    reserved: 0,
                    state: None,
                    columns: Some(columns.to_vec()),
                    names: names.iter().map(|s| (*s).to_owned()).collect(),
                },
                auxiliary: Vec::new(),
            },
        )
        .unwrap();
    match h.parse_response(ctx, res_bytes).unwrap().body {
        nspi::Response::ResolveNames {
            error_code: 0,
            minimal_ids,
            rows,
            ..
        } => {
            let owned_rows = rows.map(|set| {
                let cols = set.columns;
                let vals = set.rows.into_iter().map(|r| r.values).collect();
                (cols, vals)
            });
            DecodedResolve {
                mids: minimal_ids,
                rows: owned_rows,
            }
        }
        other => panic!("unexpected ResolveNames response: {other:?}"),
    }
}

fn nspi_req(ticket: &Ticket, kind: &str, payload_bytes: Vec<u8>) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri("/mapi/nspi/")
        .header(header::AUTHORIZATION, format!("Bearer {}", ticket.bearer))
        .header(header::CONTENT_TYPE, http::CONTENT_TYPE)
        .header("x-requesttype", kind)
        .header("x-clientinfo", "{00112233-4455-6677-8899-aabbccddeeff}:1")
        .header("x-requestid", "{00112233-4455-6677-8899-aabbccddeeff}:2")
        .header("x-clientapplication", "Outlook/16.0.0.1")
        .body(body(payload_bytes))
        .unwrap()
}

fn ping_req(ticket: &Ticket, path: &str, payload_bytes: Vec<u8>) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {}", ticket.bearer))
        .header(header::CONTENT_TYPE, http::CONTENT_TYPE)
        .header("x-requesttype", "PING")
        .header("x-clientinfo", "{00112233-4455-6677-8899-aabbccddeeff}:1")
        .header("x-requestid", "{00112233-4455-6677-8899-aabbccddeeff}:2")
        .header("x-clientapplication", "Outlook/16.0.0.1")
        .body(body(payload_bytes))
        .unwrap()
}

fn encode_bind() -> Vec<u8> {
    let ctx = nspi::SessionContext::new(1, "abp-1", [1; 16]).unwrap();
    let mut h = nspi::SessionHandle::new(ctx);
    h.encode_request(
        ctx,
        &http::Frame {
            body: nspi::Request::Bind {
                flags: 0,
                state: None,
            },
            auxiliary: Vec::new(),
        },
    )
    .unwrap()
}

fn encode_unbind() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved
    out.extend_from_slice(&0u32.to_le_bytes()); // aux len
    out
}

fn encode_resolve(names: &[&str], columns: Option<&[u32]>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved
    out.push(0); // HasState = false
    match columns {
        None => out.push(0),
        Some(cols) => {
            out.push(0xff);
            out.extend_from_slice(&(cols.len() as u32).to_le_bytes());
            for &tag in cols {
                out.extend_from_slice(&tag.to_le_bytes());
            }
        }
    }
    out.extend_from_slice(&(names.len() as u32).to_le_bytes());
    for name in names {
        let units: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        for u in units {
            out.extend_from_slice(&u.to_le_bytes());
        }
    }
    out.extend_from_slice(&0u32.to_le_bytes()); // aux len
    out
}

async fn assert_ping_ok(reply: Response<Body>) -> u64 {
    assert_eq!(reply.status(), StatusCode::OK);
    assert_eq!(reply.headers()["x-responsecode"], "0");
    let exp: u64 = reply.headers()["x-expirationinfo"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(exp <= IDLE_MS);
    let bytes = reply.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(bytes.as_ref(), b"DONE\r\n\r\n");
    exp
}

async fn assert_ping_ctx_not_found(reply: Response<Body>) {
    assert_eq!(reply.status(), StatusCode::OK);
    assert_eq!(reply.headers()["x-responsecode"], "10");
    assert!(!reply.headers().contains_key("x-expirationinfo"));
    let bytes = reply.into_body().collect().await.unwrap().to_bytes();
    assert!(bytes.is_empty());
}

async fn assert_unauthorized(reply: Response<Body>) {
    assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(reply.headers()["x-responsecode"], "1");
    assert!(reply.headers().contains_key(header::WWW_AUTHENTICATE));
    assert!(reply
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .is_empty());
}

fn long_ticket(base: &Ticket, ttl_secs: u64) -> Ticket {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let bearer = crate::common::recovery_token_with(
        base.actor,
        serde_json::json!({
            "email": base.email,
            "fam": base.family,
            "jti": base.jti,
            "exp": now + ttl_secs,
        }),
    );
    Ticket {
        actor: base.actor,
        email: base.email.clone(),
        family: base.family.clone(),
        jti: base.jti.clone(),
        bearer,
    }
}

async fn extend_oauth_token(pg: &Client, ticket: &Ticket) -> Result<(), BoxError> {
    pg.execute(
        "UPDATE public.oauth_tokens SET expires_at = now() + interval '12 hours'
          WHERE user_id = $1 AND family_id::text = $2",
        &[&ticket.actor, &ticket.family],
    )
    .await?;
    Ok(())
}

async fn cleanup_p05(pg: &Client, tenant: i64) -> Result<(), BoxError> {
    pg.batch_execute(&format!(
        "DELETE FROM public.address_book_list_members WHERE tenant_id = {tenant};
         DELETE FROM public.address_book_policy_assignments WHERE tenant_id = {tenant};
         DELETE FROM public.address_book_policies WHERE tenant_id = {tenant};
         DELETE FROM public.address_book_lists WHERE tenant_id = {tenant};
         DELETE FROM public.admin_role_assignments
          WHERE role_group_id IN (SELECT id FROM public.admin_role_groups WHERE name LIKE 'P05 Admin {tenant}-%');
         DELETE FROM public.admin_role_groups WHERE name LIKE 'P05 Admin {tenant}-%';
         DELETE FROM public.aliases
          WHERE domain_id = {tenant}
            AND mailbox_id IN (
              SELECT m.id FROM public.mailboxes m JOIN public.users u ON u.id = m.user_id
               WHERE m.domain_id = {tenant}
                 AND (u.username LIKE 'p05-%' OR u.username LIKE 'p05ovf-%')
            );
         DELETE FROM public.mailboxes
          WHERE domain_id = {tenant}
            AND user_id IN (
              SELECT id FROM public.users
               WHERE domain_id = {tenant}
                 AND (username LIKE 'p05-%' OR username LIKE 'p05ovf-%')
            );
         DELETE FROM public.users
          WHERE domain_id = {tenant}
            AND (username LIKE 'p05-%' OR username LIKE 'p05ovf-%');"
    ))
    .await?;
    Ok(())
}

async fn seed_abp(
    pg: &Client,
    tenant: i64,
    mailbox: i64,
    user: i64,
    gal_id: i64,
    abp_id: i64,
    name: &str,
) -> Result<(), BoxError> {
    let room = gal_id + 1000;
    let oab = gal_id + 2000;
    let al = gal_id + 3000;
    let grp_name = format!("P05 Admin {tenant}-{abp_id}");
    pg.batch_execute(&format!(
        "BEGIN;
         INSERT INTO public.address_book_lists(tenant_id, list_id, kind, enabled) VALUES
          ({tenant}, {gal_id}, 'GlobalAddressList', true),
          ({tenant}, {room}, 'RoomList', true),
          ({tenant}, {oab}, 'OfflineAddressBook', true),
          ({tenant}, {al}, 'AddressList', true)
         ON CONFLICT (tenant_id, list_id) DO NOTHING;
         INSERT INTO public.admin_role_groups(name, permissions)
           VALUES ('{grp_name}', ARRAY['identity.write'])
         ON CONFLICT (name) DO NOTHING;
         INSERT INTO public.admin_role_assignments(user_id, role_group_id, granted_by)
           SELECT {user}, g.id, NULL FROM public.admin_role_groups g
            WHERE g.name = '{grp_name}'
              AND NOT EXISTS (
                SELECT 1 FROM public.admin_role_assignments a
                 WHERE a.user_id = {user} AND a.role_group_id = g.id
              );
         SELECT set_config('app.current_tenant_id', '{tenant}', true),
                set_config('app.current_user_id', '{user}', true),
                set_config('app.current_mailbox_id', '{mailbox}', true);
         INSERT INTO public.address_book_policies(
           tenant_id, policy_id, name, global_address_list_id, room_list_id,
           offline_address_book_id, address_list_ids, enabled
         ) VALUES ({tenant}, {abp_id}, '{name}', {gal_id}, {room}, {oab}, ARRAY[{al}]::bigint[], true)
         ON CONFLICT (tenant_id, policy_id) DO NOTHING;
         INSERT INTO public.address_book_policy_assignments(tenant_id, mailbox_id, user_id, policy_id)
         VALUES ({tenant}, {mailbox}, {user}, {abp_id})
         ON CONFLICT (tenant_id, mailbox_id) DO UPDATE
           SET user_id = EXCLUDED.user_id, policy_id = EXCLUDED.policy_id,
               revoked_at = NULL, generation = public.address_book_policy_assignments.generation + 1;
         COMMIT;"
    ))
    .await?;
    Ok(())
}

async fn add_member(pg: &Client, tenant: i64, gal_id: i64, peer: &Peer) -> Result<(), BoxError> {
    pg.execute(
        "INSERT INTO public.address_book_list_members(tenant_id, list_id, mailbox_id, user_id)
         VALUES ($1, $2, $3, $4) ON CONFLICT (tenant_id, list_id, mailbox_id) DO NOTHING",
        &[&tenant, &gal_id, &peer.mailbox, &peer.user],
    )
    .await?;
    Ok(())
}

async fn same_tenant_peer(
    pg: &Client,
    tenant: i64,
    tag: &str,
    display: &str,
) -> Result<Peer, BoxError> {
    let row = pg
        .query_one(
            "WITH u AS (
               INSERT INTO public.users(id, username, email, display_name, domain_id, enabled)
               VALUES (nextval('mk_account_user_seq'), $2, $2 || '@mk.test', $3, $1, true)
               RETURNING id, email
             ), m AS (
               INSERT INTO public.mailboxes(id, user_id, email, display_name, domain_id, is_primary, enabled)
               SELECT nextval('mk_account_mb_seq'), u.id, u.email, $3, $1, true, true FROM u
               RETURNING id, user_id
             )
             SELECT m.user_id, m.id FROM m",
            &[&tenant, &tag, &display],
        )
        .await?;
    Ok(Peer {
        user: row.try_get(0)?,
        mailbox: row.try_get(1)?,
    })
}

async fn revoke_assignment(
    pg: &Client,
    tenant: i64,
    mailbox: i64,
    user: i64,
) -> Result<(), BoxError> {
    pg.batch_execute(&format!(
        "BEGIN;
         SELECT set_config('app.current_tenant_id', '{tenant}', true),
                set_config('app.current_user_id', '{user}', true),
                set_config('app.current_mailbox_id', '{mailbox}', true);
         UPDATE public.address_book_policy_assignments
            SET revoked_at = now(), generation = generation + 1
          WHERE tenant_id = {tenant} AND mailbox_id = {mailbox};
         COMMIT;"
    ))
    .await?;
    Ok(())
}

async fn bump_policy(
    pg: &Client,
    tenant: i64,
    mailbox: i64,
    user: i64,
    policy_id: i64,
) -> Result<(), BoxError> {
    pg.batch_execute(&format!(
        "BEGIN;
         SELECT set_config('app.current_tenant_id', '{tenant}', true),
                set_config('app.current_user_id', '{user}', true),
                set_config('app.current_mailbox_id', '{mailbox}', true);
         UPDATE public.address_book_policies
            SET generation = generation + 1
          WHERE tenant_id = {tenant} AND policy_id = {policy_id};
         COMMIT;"
    ))
    .await?;
    Ok(())
}

#[tokio::test]
async fn p05_decoupled_lifecycle_and_strict_ping() -> Result<(), BoxError> {
    run("p05_decoupled_lifecycle", async |fx| {
        seed_abp(
            fx.pg,
            fx.own.domain,
            fx.own.mailbox,
            fx.own.user,
            7101,
            710,
            "P05-ABP-1",
        )
        .await?;
        let store = fx.store();
        let clock = FakeClock::new(SystemTime::now());
        let mut t = store.transport_with_clock(clock.clone());

        // PING before Connect/Bind returns 200 / X-ResponseCode: 10.
        assert_ping_ctx_not_found(
            fx.post(&mut t, ping_req(fx.ticket(), "/mapi/emsmdb/", vec![]))
                .await,
        )
        .await;
        assert_ping_ctx_not_found(
            fx.post(&mut t, ping_req(fx.ticket(), "/mapi/nspi/", vec![]))
                .await,
        )
        .await;

        // Malformed / non-empty PING returns 400 / 1.
        refused(
            fx.post(&mut t, ping_req(fx.ticket(), "/mapi/nspi/", b"x".to_vec()))
                .await,
            StatusCode::BAD_REQUEST,
        )
        .await;
        let mut bad_case = ping_req(fx.ticket(), "/mapi/nspi/", vec![]);
        bad_case
            .headers_mut()
            .insert("x-requesttype", "Ping".parse().unwrap());
        refused(fx.post(&mut t, bad_case).await, StatusCode::BAD_REQUEST).await;
        let mut bad_cl = ping_req(fx.ticket(), "/mapi/nspi/", vec![]);
        bad_cl
            .headers_mut()
            .insert(header::CONTENT_LENGTH, "1".parse().unwrap());
        refused(fx.post(&mut t, bad_cl).await, StatusCode::BAD_REQUEST).await;

        // Failed initial Bind leaves transport in New state and retryable.
        let mut t_retry = store.transport_with_clock(clock.clone());
        refused(
            fx.post(&mut t_retry, nspi_req(fx.ticket(), "Bind", vec![0; 2]))
                .await,
            StatusCode::BAD_REQUEST,
        )
        .await;
        let bind_retry = payload(
            fx.post(&mut t_retry, nspi_req(fx.ticket(), "Bind", encode_bind()))
                .await,
        )
        .await;
        assert!(!bind_retry.is_empty());
        assert_ping_ok(
            fx.post(&mut t_retry, ping_req(fx.ticket(), "/mapi/nspi/", vec![]))
                .await,
        )
        .await;

        // Failed initial Connect (malformed body) leaves transport in New state and retryable.
        let mut t_cretry = store.transport_with_clock(clock.clone());
        let mut bad_conn = super::connect(fx.ticket(), fx.own);
        *bad_conn.body_mut() = body(vec![0; 2]);
        refused(
            fx.post(&mut t_cretry, bad_conn).await,
            StatusCode::BAD_REQUEST,
        )
        .await;
        fx.connect(&mut t_cretry).await;
        assert_ping_ok(
            fx.post(
                &mut t_cretry,
                ping_req(fx.ticket(), "/mapi/emsmdb/", vec![]),
            )
            .await,
        )
        .await;

        // Independent endpoint lifecycle: Connect -> Disconnect -> first Bind succeeds.
        let mut t_cd_b = store.transport_with_clock(clock.clone());
        fx.connect(&mut t_cd_b).await;
        let _ = payload(
            fx.post(&mut t_cd_b, request(fx.ticket(), http::Request::Disconnect))
                .await,
        )
        .await;
        let _ = payload(
            fx.post(&mut t_cd_b, nspi_req(fx.ticket(), "Bind", encode_bind()))
                .await,
        )
        .await;
        assert_ping_ok(
            fx.post(&mut t_cd_b, ping_req(fx.ticket(), "/mapi/nspi/", vec![]))
                .await,
        )
        .await;
        let _ = payload(
            fx.post(
                &mut t_cd_b,
                nspi_req(fx.ticket(), "Unbind", encode_unbind()),
            )
            .await,
        )
        .await;
        // Now Closed + Unbound is terminal: Bind fails with 403/1.
        refused(
            fx.post(&mut t_cd_b, nspi_req(fx.ticket(), "Bind", encode_bind()))
                .await,
            DENIED,
        )
        .await;

        // Independent endpoint lifecycle: Bind -> Unbind -> first Connect succeeds.
        let mut t_bu_c = store.transport_with_clock(clock.clone());
        let _ = payload(
            fx.post(&mut t_bu_c, nspi_req(fx.ticket(), "Bind", encode_bind()))
                .await,
        )
        .await;
        let _ = payload(
            fx.post(
                &mut t_bu_c,
                nspi_req(fx.ticket(), "Unbind", encode_unbind()),
            )
            .await,
        )
        .await;
        fx.connect(&mut t_bu_c).await;
        assert_ping_ok(
            fx.post(&mut t_bu_c, ping_req(fx.ticket(), "/mapi/emsmdb/", vec![]))
                .await,
        )
        .await;

        // NSPI Content-Length mismatch (CL: 0 on non-empty Bind) returns 400/1.
        let mut t_cl = store.transport_with_clock(clock.clone());
        let mut bad_nspi_cl = nspi_req(fx.ticket(), "Bind", encode_bind());
        bad_nspi_cl
            .headers_mut()
            .insert(header::CONTENT_LENGTH, "0".parse().unwrap());
        refused(
            fx.post(&mut t_cl, bad_nspi_cl).await,
            StatusCode::BAD_REQUEST,
        )
        .await;

        // Same-account different token sending malformed PING destroys BOTH slots (403/1).
        let mut t_id = store.transport_with_clock(clock.clone());
        fx.connect(&mut t_id).await;
        let _ = payload(
            fx.post(&mut t_id, nspi_req(fx.ticket(), "Bind", encode_bind()))
                .await,
        )
        .await;
        let other_tok = &fx.tickets.0[1];
        refused(
            fx.post(
                &mut t_id,
                ping_req(other_tok, "/mapi/nspi/", b"bad".to_vec()),
            )
            .await,
            DENIED,
        )
        .await;
        assert_ping_ctx_not_found(
            fx.post(&mut t_id, ping_req(fx.ticket(), "/mapi/nspi/", vec![]))
                .await,
        )
        .await;
        assert_ping_ctx_not_found(
            fx.post(&mut t_id, ping_req(fx.ticket(), "/mapi/emsmdb/", vec![]))
                .await,
        )
        .await;

        // Duplicate Connect returns 403/1 while preserving live sibling NSPI (and EMSMDB).
        let mut t_dup = store.transport_with_clock(clock.clone());
        let _ = payload(
            fx.post(&mut t_dup, nspi_req(fx.ticket(), "Bind", encode_bind()))
                .await,
        )
        .await;
        fx.connect(&mut t_dup).await;
        refused(
            fx.post(&mut t_dup, super::connect(fx.ticket(), fx.own))
                .await,
            DENIED,
        )
        .await;
        assert_ping_ok(
            fx.post(&mut t_dup, ping_req(fx.ticket(), "/mapi/nspi/", vec![]))
                .await,
        )
        .await;
        assert_ping_ok(
            fx.post(&mut t_dup, ping_req(fx.ticket(), "/mapi/emsmdb/", vec![]))
                .await,
        )
        .await;

        // Duplicate X-RequestType header returns 400/1 without closing live sessions.
        let mut dup_rt = ping_req(fx.ticket(), "/mapi/nspi/", vec![]);
        dup_rt
            .headers_mut()
            .append("x-requesttype", "PING".parse().unwrap());
        refused(fx.post(&mut t_dup, dup_rt).await, StatusCode::BAD_REQUEST).await;
        assert_ping_ok(
            fx.post(&mut t_dup, ping_req(fx.ticket(), "/mapi/nspi/", vec![]))
                .await,
        )
        .await;

        // Connect EMSMDB and Bind NSPI independently.
        fx.connect(&mut t).await;
        let bind_bytes = payload(
            fx.post(&mut t, nspi_req(fx.ticket(), "Bind", encode_bind()))
                .await,
        )
        .await;
        assert!(!bind_bytes.is_empty());
        assert_ping_ok(
            fx.post(&mut t, ping_req(fx.ticket(), "/mapi/emsmdb/", vec![]))
                .await,
        )
        .await;
        assert_ping_ok(
            fx.post(&mut t, ping_req(fx.ticket(), "/mapi/nspi/", vec![]))
                .await,
        )
        .await;

        // Disconnect EMSMDB keeps NSPI live; post-Disconnect Execute stays 403/1 while PING returns 200/10.
        let disc = payload(
            fx.post(&mut t, request(fx.ticket(), http::Request::Disconnect))
                .await,
        )
        .await;
        assert_eq!(
            http::parse_response(http::RequestType::Disconnect, &disc)
                .unwrap()
                .body,
            http::Response::Disconnect { error_code: 0 }
        );
        refused(
            fx.post(&mut t, execute(fx.ticket(), &[], &[EMPTY_HANDLE], MAX_OUT))
                .await,
            DENIED,
        )
        .await;
        assert_ping_ctx_not_found(
            fx.post(&mut t, ping_req(fx.ticket(), "/mapi/emsmdb/", vec![]))
                .await,
        )
        .await;
        assert_ping_ok(
            fx.post(&mut t, ping_req(fx.ticket(), "/mapi/nspi/", vec![]))
                .await,
        )
        .await;

        // Unbind closes NSPI cleanly.
        let ub = payload(
            fx.post(&mut t, nspi_req(fx.ticket(), "Unbind", encode_unbind()))
                .await,
        )
        .await;
        assert!(!ub.is_empty());
        assert_ping_ctx_not_found(
            fx.post(&mut t, ping_req(fx.ticket(), "/mapi/nspi/", vec![]))
                .await,
        )
        .await;

        // Reverse order: Bind first, Connect, Unbind keeps EMSMDB live.
        let mut t2 = store.transport_with_clock(clock.clone());
        let _ = payload(
            fx.post(&mut t2, nspi_req(fx.ticket(), "Bind", encode_bind()))
                .await,
        )
        .await;
        fx.connect(&mut t2).await;
        let _ = payload(
            fx.post(&mut t2, nspi_req(fx.ticket(), "Unbind", encode_unbind()))
                .await,
        )
        .await;
        assert_ping_ctx_not_found(
            fx.post(&mut t2, ping_req(fx.ticket(), "/mapi/nspi/", vec![]))
                .await,
        )
        .await;
        assert_ping_ok(
            fx.post(&mut t2, ping_req(fx.ticket(), "/mapi/emsmdb/", vec![]))
                .await,
        )
        .await;
        let _ = payload(
            fx.post(&mut t2, request(fx.ticket(), http::Request::Disconnect))
                .await,
        )
        .await;
        cleanup_p05(fx.pg, fx.own.domain).await?;
        Ok(())
    })
    .await
}
#[tokio::test]
async fn p05_resolve_names_isolation_shared_gal_and_overflow() -> Result<(), BoxError> {
    run("p05_resolve_names_isolation", async |fx| {
        let gal_a = 7201i64;
        let gal_b = 7202i64;
        seed_abp(fx.pg, fx.own.domain, fx.own.mailbox, fx.own.user, gal_a, 720, "P05-R-1").await?;
        let shared = same_tenant_peer(fx.pg, fx.own.domain, "p05-shared-peer", "Shared Peer").await?;
        let absent = same_tenant_peer(fx.pg, fx.own.domain, "p05-absent-peer", "Absent Peer").await?;
        let hidden = same_tenant_peer(fx.pg, fx.own.domain, "p05-hidden-peer", "Hidden Peer").await?;
        let other_gal = same_tenant_peer(fx.pg, fx.own.domain, "p05-othergal-peer", "OtherGal Peer").await?;
        seed_abp(fx.pg, fx.own.domain, shared.mailbox, shared.user, gal_a, 721, "P05-R-2").await?;
        seed_abp(fx.pg, fx.own.domain, absent.mailbox, absent.user, gal_a, 720, "P05-R-1").await?;
        seed_abp(fx.pg, fx.own.domain, hidden.mailbox, hidden.user, gal_a, 720, "P05-R-1").await?;
        seed_abp(fx.pg, fx.own.domain, other_gal.mailbox, other_gal.user, gal_b, 722, "P05-R-3").await?;
        add_member(fx.pg, fx.own.domain, gal_a, &shared).await?;
        add_member(fx.pg, fx.own.domain, gal_a, &hidden).await?;
        add_member(fx.pg, fx.own.domain, gal_b, &other_gal).await?;
        fx.pg.execute("UPDATE public.mailboxes SET hidden_from_gal = true WHERE id = $1", &[&hidden.mailbox]).await?;
        fx.pg.execute("INSERT INTO public.aliases(mailbox_id, email, domain_id) VALUES ($1, 'shared-a@mk.test', $2), ($1, 'shared-b@mk.test', $2)", &[&shared.mailbox, &fx.own.domain]).await?;

        let store = fx.store();
        let mut t = store.transport();
        let bind_wire = payload(fx.post(&mut t, nspi_req(fx.ticket(), "Bind", encode_bind())).await).await;

        let cols = [PR_DISPLAY_NAME_W, PR_SMTP_ADDRESS_W, PR_OBJECT_TYPE];
        // Shared GAL across different ABPs resolves; alias prefixes dedup to 1.
        let res = payload(fx.post(&mut t, nspi_req(fx.ticket(), "ResolveNames", encode_resolve(&["shared-"], Some(&cols)))).await).await;
        let DecodedResolve { mids, rows } =
            decode_resolve_wire(fx.own.domain, &bind_wire, &["shared-"], &cols, &res);
        assert_eq!(mids, Some(vec![2]));
        let (ret_cols, ret_rows) = rows.expect("resolved row must be present");
        assert_eq!(ret_cols, cols);
        assert_eq!(ret_rows.len(), 1);
        assert_eq!(
            ret_rows[0],
            vec![
                nspi::Value::Unicode("Shared Peer".into()),
                nspi::Value::Unicode("p05-shared-peer@mk.test".into()),
                nspi::Value::Integer32(6),
            ]
        );

        // Hidden, absent-from-GAL, and foreign-tenant collisions are byte-identical to a miss (MID_UNRESOLVED = 0).
        let miss = payload(fx.post(&mut t, nspi_req(fx.ticket(), "ResolveNames", encode_resolve(&["does-not-exist-p05"], Some(&cols)))).await).await;
        let DecodedResolve {
            mids: miss_mids,
            rows: miss_rows,
        } = decode_resolve_wire(fx.own.domain, &bind_wire, &["does-not-exist-p05"], &cols, &miss);
        assert_eq!(miss_mids, Some(vec![0]));
        assert!(miss_rows.is_none_or(|(_, r)| r.is_empty()));
        for probe in ["p05-absent-peer", "p05-hidden-peer", "p05-othergal-peer", &fx.tickets.0[2].email] {
            let got = payload(fx.post(&mut t, nspi_req(fx.ticket(), "ResolveNames", encode_resolve(&[probe], Some(&cols)))).await).await;
            assert_eq!(got, miss, "probe {probe} leaked existence");
        }

        // 129 names rejected by wire codec MAX_NAMES limit with 400 (BAD_REQUEST).
        let too_many: Vec<&str> = vec!["a"; 129];
        refused(fx.post(&mut t, nspi_req(fx.ticket(), "ResolveNames", encode_resolve(&too_many, Some(&cols)))).await, StatusCode::BAD_REQUEST).await;

        // 257 best-ranked candidates return HTTP 413 (SQLSTATE 54000).
        fx.pg.batch_execute(&format!(
            "DO $$
             DECLARE v_u bigint; v_m bigint; i int;
             BEGIN
               FOR i IN 1..257 LOOP
                 INSERT INTO public.users(id, username, email, display_name, domain_id)
                   VALUES (nextval('mk_account_user_seq'), 'p05ovf-' || i, 'p05ovf-' || i || '@mk.test', 'Overflow Same', {0})
                   RETURNING id INTO v_u;
                 INSERT INTO public.mailboxes(id, user_id, email, display_name, domain_id, is_primary)
                   VALUES (nextval('mk_account_mb_seq'), v_u, 'p05ovf-' || i || '@mk.test', 'Overflow Same', {0}, true)
                   RETURNING id INTO v_m;
                 INSERT INTO public.address_book_list_members(tenant_id, list_id, mailbox_id, user_id)
                   VALUES ({0}, {gal_a}, v_m, v_u);
               END LOOP;
             END $$;",
            fx.own.domain
        )).await?;
        refused(fx.post(&mut t, nspi_req(fx.ticket(), "ResolveNames", encode_resolve(&["Overflow Same"], Some(&cols)))).await, StatusCode::PAYLOAD_TOO_LARGE).await;
        cleanup_p05(fx.pg, fx.own.domain).await?;
        Ok(())
    })
    .await
}
#[tokio::test]
async fn p05_barriers_rollback_expiry_and_gate_503() -> Result<(), BoxError> {
    run("p05_barriers_and_leases", async |fx| {
        seed_abp(
            fx.pg,
            fx.own.domain,
            fx.own.mailbox,
            fx.own.user,
            7301,
            730,
            "P05-B-1",
        )
        .await?;
        let long = long_ticket(fx.ticket(), 10 * 3600);
        extend_oauth_token(fx.pg, &long).await?;
        let store = fx.store();

        // 1. Revocation during Bind (proposed snapshot check) returns 403 and destroys transport.
        let mut t_bind = store.transport();
        let res = t_bind
            .dispatch(nspi_req(&long, "Bind", encode_bind()), &fx.ctx, async {
                revoke_assignment(fx.pg, fx.own.domain, fx.own.mailbox, fx.own.user)
                    .await
                    .unwrap();
            })
            .await;
        refused(res, DENIED).await;

        // Restore assignment with bumped generation.
        seed_abp(
            fx.pg,
            fx.own.domain,
            fx.own.mailbox,
            fx.own.user,
            7301,
            730,
            "P05-B-1",
        )
        .await?;

        // 2. Monotonic endpoint expiry closes only NSPI (200/10 on PING) while EMSMDB stays live.
        let clock = FakeClock::new(SystemTime::now());
        let mut t_exp = store.transport_with_clock(clock.clone());
        let conn = super::connect(&long, fx.own);
        let _ = payload(fx.post(&mut t_exp, conn).await).await;
        let _ = payload(
            fx.post(&mut t_exp, nspi_req(&long, "Bind", encode_bind()))
                .await,
        )
        .await;
        clock.advance_mono(Duration::from_millis(IDLE_MS - 1));
        assert_ping_ok(
            fx.post(&mut t_exp, ping_req(&long, "/mapi/emsmdb/", vec![]))
                .await,
        )
        .await;
        clock.advance_mono(Duration::from_millis(2));
        assert_ping_ctx_not_found(
            fx.post(&mut t_exp, ping_req(&long, "/mapi/nspi/", vec![]))
                .await,
        )
        .await;
        assert_ping_ok(
            fx.post(&mut t_exp, ping_req(&long, "/mapi/emsmdb/", vec![]))
                .await,
        )
        .await;

        // 3. Cross-endpoint wall-clock rollback during async recheck (even after a
        // forward advance past last_wall) destroys both slots with 403.
        let mut t_rb = store.transport_with_clock(clock.clone());
        let conn_rb = super::connect(&long, fx.own);
        let _ = payload(fx.post(&mut t_rb, conn_rb).await).await;
        let _ = payload(
            fx.post(&mut t_rb, nspi_req(&long, "Bind", encode_bind()))
                .await,
        )
        .await;
        clock.advance(Duration::from_secs(60));
        let rb_reply = t_rb
            .dispatch(ping_req(&long, "/mapi/nspi/", vec![]), &fx.ctx, async {
                clock.rollback_wall(Duration::from_secs(1));
            })
            .await;
        refused(rb_reply, DENIED).await;
        clock.advance(Duration::from_secs(2));
        assert_ping_ctx_not_found(
            fx.post(&mut t_rb, ping_req(&long, "/mapi/nspi/", vec![]))
                .await,
        )
        .await;
        assert_ping_ctx_not_found(
            fx.post(&mut t_rb, ping_req(&long, "/mapi/emsmdb/", vec![]))
                .await,
        )
        .await;

        // 4. Shared bearer expiry (wall_now >= live_auth_cap) returns 401 and destroys both slots.
        let mut t_auth = store.transport_with_clock(clock.clone());
        let conn_auth = super::connect(&long, fx.own);
        let _ = payload(fx.post(&mut t_auth, conn_auth).await).await;
        let _ = payload(
            fx.post(&mut t_auth, nspi_req(&long, "Bind", encode_bind()))
                .await,
        )
        .await;
        let prev_wall = *clock.wall.lock().unwrap();
        clock.set_wall(UNIX_EPOCH + Duration::from_secs(u64::MAX / 4));
        assert_unauthorized(
            fx.post(&mut t_auth, ping_req(&long, "/mapi/nspi/", vec![]))
                .await,
        )
        .await;
        clock.set_wall(prev_wall);
        assert_ping_ctx_not_found(
            fx.post(&mut t_auth, ping_req(&long, "/mapi/nspi/", vec![]))
                .await,
        )
        .await;
        assert_ping_ctx_not_found(
            fx.post(&mut t_auth, ping_req(&long, "/mapi/emsmdb/", vec![]))
                .await,
        )
        .await;

        // 5. Gate 503 preserves HTTP 503 / X-ResponseCode: 1 (never flattened to 401).
        let store_503 = RetainedMapiStore::new(
            &fx.factory,
            Arc::new(Gate503),
            fx.own.domain,
            ActorId::new(fx.own.user).unwrap(),
            MailboxId::new(fx.own.mailbox).unwrap(),
            fx.replica,
        )
        .unwrap();
        let mut t_503 = store_503.transport();
        refused(
            fx.post(&mut t_503, ping_req(&long, "/mapi/nspi/", vec![]))
                .await,
            StatusCode::SERVICE_UNAVAILABLE,
        )
        .await;

        // 5b. Gate 403 preserves HTTP 403 / X-ResponseCode: 1 without WWW-Authenticate.
        let store_403 = RetainedMapiStore::new(
            &fx.factory,
            Arc::new(GateDenied),
            fx.own.domain,
            ActorId::new(fx.own.user).unwrap(),
            MailboxId::new(fx.own.mailbox).unwrap(),
            fx.replica,
        )
        .unwrap();
        let mut t_403 = store_403.transport();
        let r403 = fx
            .post(&mut t_403, ping_req(&long, "/mapi/nspi/", vec![]))
            .await;
        assert!(!r403.headers().contains_key(header::WWW_AUTHENTICATE));
        refused(r403, DENIED).await;

        // 5c. Gate DenylistUnavailable (401 with detail) maps to HTTP 503 / X-ResponseCode: 1.
        let store_du = RetainedMapiStore::new(
            &fx.factory,
            Arc::new(GateDenylistUnavailable),
            fx.own.domain,
            ActorId::new(fx.own.user).unwrap(),
            MailboxId::new(fx.own.mailbox).unwrap(),
            fx.replica,
        )
        .unwrap();
        let mut t_du = store_du.transport();
        refused(
            fx.post(&mut t_du, ping_req(&long, "/mapi/nspi/", vec![]))
                .await,
            StatusCode::SERVICE_UNAVAILABLE,
        )
        .await;

        // 5d. Late EMSMDB 503 on a real table read closes only mailbox slot while preserving live sibling NSPI.
        let user_principal = fx
            .gate
            .admit_http(
                &mut super::connect(fx.ticket(), fx.own),
                &fx.ctx,
                ProtocolSurface::Http,
                true,
            )
            .await
            .map_err(|_| "fixture admission denied")?
            .ok_or("missing fixture admission")?
            .mint_user(&fx.factory)
            .await?;
        let mut t_late = store.transport();
        let (_, folder) = fx.inbox(&mut t_late).await;
        let tbl = super::contents::table(fx, &mut t_late, folder, 2).await;
        super::contents::columns(fx, &mut t_late, tbl, super::contents::COLUMNS).await;
        let _ = payload(
            fx.post(&mut t_late, nspi_req(fx.ticket(), "Bind", encode_bind()))
                .await,
        )
        .await;
        let late_reply = super::contents::dispatch_without_pool(
            fx,
            &mut t_late,
            &user_principal,
            execute(fx.ticket(), super::contents::ONE, &[tbl], 41),
        )
        .await?;
        refused(late_reply, StatusCode::SERVICE_UNAVAILABLE).await;
        assert_ping_ctx_not_found(
            fx.post(&mut t_late, ping_req(fx.ticket(), "/mapi/emsmdb/", vec![]))
                .await,
        )
        .await;
        assert_ping_ok(
            fx.post(&mut t_late, ping_req(fx.ticket(), "/mapi/nspi/", vec![]))
                .await,
        )
        .await;

        // 5e. ecBufferTooSmall (0x47d) Execute does NOT renew the mailbox idle lease.
        let wall_s = SystemTime::now();
        let c_small = FakeClock::new(wall_s);
        let mut t_small = store.transport_with_clock(c_small.clone());
        let (_, s_folder) = fx.inbox(&mut t_small).await;
        let s_tbl = super::contents::table(fx, &mut t_small, s_folder, 2).await;
        super::contents::columns(fx, &mut t_small, s_tbl, super::contents::COLUMNS).await;
        let auth_rem_s = (UNIX_EPOCH
            + Duration::from_secs(
                u64::try_from(
                    fx.gate
                        .admit_http(
                            &mut super::connect(fx.ticket(), fx.own),
                            &fx.ctx,
                            ProtocolSurface::Http,
                            true,
                        )
                        .await
                        .unwrap()
                        .unwrap()
                        .expires_at()
                        .unwrap(),
                )
                .unwrap(),
            ))
        .duration_since(wall_s)
        .unwrap()
        .min(Duration::from_millis(IDLE_MS));
        c_small.advance_mono(Duration::from_secs(10));
        let short_reply = payload(
            fx.post(
                &mut t_small,
                execute(fx.ticket(), super::contents::ONE, &[s_tbl], 10),
            )
            .await,
        )
        .await;
        assert!(matches!(
            http::parse_response(http::RequestType::Execute, &short_reply)
                .unwrap()
                .body,
            http::Response::Execute {
                error_code: 0x47d,
                flags: 0,
                rop_buffer: [],
            }
        ));
        c_small.advance_mono(auth_rem_s - Duration::from_secs(10));
        assert_ping_ctx_not_found(
            fx.post(&mut t_small, ping_req(fx.ticket(), "/mapi/emsmdb/", vec![]))
                .await,
        )
        .await;

        // 6. Revocation during Unbind returns 403.
        let mut t_ub = store.transport();
        let _ = payload(
            fx.post(&mut t_ub, nspi_req(&long, "Bind", encode_bind()))
                .await,
        )
        .await;
        let ub_revoked = t_ub
            .dispatch(nspi_req(&long, "Unbind", encode_unbind()), &fx.ctx, async {
                bump_policy(fx.pg, fx.own.domain, fx.own.mailbox, fx.own.user, 730)
                    .await
                    .unwrap();
            })
            .await;
        refused(ub_revoked, DENIED).await;
        cleanup_p05(fx.pg, fx.own.domain).await?;
        Ok(())
    })
    .await
}
#[tokio::test]
async fn p05_resolve_mutations_ping_revocation_cancellation_and_boundaries() -> Result<(), BoxError>
{
    run("p05_resolve_mutations_and_bounds", async |fx| {
        let gal = 7401i64;
        seed_abp(fx.pg, fx.own.domain, fx.own.mailbox, fx.own.user, gal, 740, "P05-M-1").await?;
        let peer = same_tenant_peer(fx.pg, fx.own.domain, "p05-mut-peer", "Mutation Peer").await?;
        add_member(fx.pg, fx.own.domain, gal, &peer).await?;
        let cols = [PR_DISPLAY_NAME_W, PR_SMTP_ADDRESS_W, PR_OBJECT_TYPE];
        let store = fx.store();

        // 1. Target hidden_from_gal flip during ResolveNames before_delivery kills transport.
        let mut t_hide = store.transport();
        let _ = payload(fx.post(&mut t_hide, nspi_req(fx.ticket(), "Bind", encode_bind())).await).await;
        let hide_reply = t_hide
            .dispatch(
                nspi_req(fx.ticket(), "ResolveNames", encode_resolve(&["p05-mut-peer"], Some(&cols))),
                &fx.ctx,
                async {
                    fx.pg
                        .execute("UPDATE public.mailboxes SET hidden_from_gal = true WHERE id = $1", &[&peer.mailbox])
                        .await
                        .unwrap();
                },
            )
            .await;
        refused(hide_reply, DENIED).await;
        fx.pg.execute("UPDATE public.mailboxes SET hidden_from_gal = false WHERE id = $1", &[&peer.mailbox]).await?;

        // 2. Target ownership transfer during ResolveNames before_delivery kills transport.
        let xfer_user: i64 = fx
            .pg
            .query_one(
                "INSERT INTO public.users(id, username, email, display_name, domain_id)
                 VALUES (nextval('mk_account_user_seq'), 'p05-mut-xfer', 'p05-mut-xfer@mk.test', 'Xfer', $1)
                 RETURNING id",
                &[&fx.own.domain],
            )
            .await?
            .try_get(0)?;
        let mut t_xfer = store.transport();
        let _ = payload(fx.post(&mut t_xfer, nspi_req(fx.ticket(), "Bind", encode_bind())).await).await;
        let xfer_reply = t_xfer
            .dispatch(
                nspi_req(fx.ticket(), "ResolveNames", encode_resolve(&["p05-mut-peer"], Some(&cols))),
                &fx.ctx,
                async {
                    fx.pg
                        .execute("UPDATE public.mailboxes SET user_id = $1 WHERE id = $2", &[&xfer_user, &peer.mailbox])
                        .await
                        .unwrap();
                },
            )
            .await;
        refused(xfer_reply, DENIED).await;
        fx.pg.execute("UPDATE public.mailboxes SET user_id = $1 WHERE id = $2", &[&peer.user, &peer.mailbox]).await?;

        // 3. Viewer revoke & reassign to same policy with newer generation kills transport.
        let mut t_gen = store.transport();
        let _ = payload(fx.post(&mut t_gen, nspi_req(fx.ticket(), "Bind", encode_bind())).await).await;
        revoke_assignment(fx.pg, fx.own.domain, fx.own.mailbox, fx.own.user).await?;
        seed_abp(fx.pg, fx.own.domain, fx.own.mailbox, fx.own.user, gal, 740, "P05-M-1").await?;
        refused(fx.post(&mut t_gen, ping_req(fx.ticket(), "/mapi/nspi/", vec![])).await, DENIED).await;

        // 4. Revocation during EMSMDB PING and NSPI PING kills transport.
        let mut t_mping = store.transport();
        fx.connect(&mut t_mping).await;
        let _ = payload(fx.post(&mut t_mping, nspi_req(fx.ticket(), "Bind", encode_bind())).await).await;
        let mping = t_mping
            .dispatch(ping_req(fx.ticket(), "/mapi/emsmdb/", vec![]), &fx.ctx, async {
                bump_policy(fx.pg, fx.own.domain, fx.own.mailbox, fx.own.user, 740)
                    .await
                    .unwrap();
            })
            .await;
        refused(mping, DENIED).await;

        let mut t_nping = store.transport();
        let _ = payload(fx.post(&mut t_nping, nspi_req(fx.ticket(), "Bind", encode_bind())).await).await;
        let nping = t_nping
            .dispatch(ping_req(fx.ticket(), "/mapi/nspi/", vec![]), &fx.ctx, async {
                bump_policy(fx.pg, fx.own.domain, fx.own.mailbox, fx.own.user, 740)
                    .await
                    .unwrap();
            })
            .await;
        refused(nping, DENIED).await;

        // 5. Cancellation after entering before_delivery on an already-open transport destroys BOTH slots (State::Closed).
        let mut t_cancel = store.transport();
        fx.connect(&mut t_cancel).await;
        let _ = payload(fx.post(&mut t_cancel, nspi_req(fx.ticket(), "Bind", encode_bind())).await).await;
        let entered = Arc::new(tokio::sync::Notify::new());
        let entered_tx = entered.clone();
        tokio::select! {
            _ = entered.notified() => {}
            _ = t_cancel.dispatch(nspi_req(fx.ticket(), "ResolveNames", encode_resolve(&["p05-mut-peer"], Some(&cols))), &fx.ctx, async move {
                entered_tx.notify_one();
                std::future::pending::<()>().await;
            }) => panic!("delivered a cancelled ResolveNames"),
        }
        assert_ping_ctx_not_found(fx.post(&mut t_cancel, ping_req(fx.ticket(), "/mapi/nspi/", vec![])).await).await;
        assert_ping_ctx_not_found(fx.post(&mut t_cancel, ping_req(fx.ticket(), "/mapi/emsmdb/", vec![])).await).await;

        // 6. Exact 15m boundary, 8h absolute lifetime, and failed-request nonrenewal.
        let long = long_ticket(fx.ticket(), 10 * 3600);
        extend_oauth_token(fx.pg, &long).await?;
        let wall0 = SystemTime::now();
        let c1 = FakeClock::new(wall0);
        let mut t_idle_ok = store.transport_with_clock(c1.clone());
        let _ = payload(fx.post(&mut t_idle_ok, nspi_req(&long, "Bind", encode_bind())).await).await;
        c1.advance_mono(Duration::from_millis(IDLE_MS - 1));
        assert_ping_ok(fx.post(&mut t_idle_ok, ping_req(&long, "/mapi/nspi/", vec![])).await).await;

        let c2 = FakeClock::new(wall0);
        let mut t_idle_exp = store.transport_with_clock(c2.clone());
        let _ = payload(fx.post(&mut t_idle_exp, nspi_req(&long, "Bind", encode_bind())).await).await;
        c2.advance_mono(Duration::from_millis(IDLE_MS));
        assert_ping_ctx_not_found(fx.post(&mut t_idle_exp, ping_req(&long, "/mapi/nspi/", vec![])).await).await;

        let c3 = FakeClock::new(wall0);
        let mut t_abs = store.transport_with_clock(c3.clone());
        let _ = payload(fx.post(&mut t_abs, nspi_req(&long, "Bind", encode_bind())).await).await;
        // Non-POST (GET) PING returns 405/1 and must NOT renew idle lease.
        let mut get_ping = ping_req(&long, "/mapi/nspi/", vec![]);
        *get_ping.method_mut() = Method::GET;
        c3.advance_mono(Duration::from_secs(10));
        refused(fx.post(&mut t_abs, get_ping).await, StatusCode::METHOD_NOT_ALLOWED).await;
        // Malformed PING must NOT renew idle lease.
        refused(fx.post(&mut t_abs, ping_req(&long, "/mapi/nspi/", b"bad".to_vec())).await, StatusCode::BAD_REQUEST).await;
        c3.advance_mono(Duration::from_millis(IDLE_MS - 10_000));
        assert_ping_ctx_not_found(fx.post(&mut t_abs, ping_req(&long, "/mapi/nspi/", vec![])).await).await;

        let c4 = FakeClock::new(wall0);
        let mut t_abs_cap = store.transport_with_clock(c4.clone());
        let _ = payload(fx.post(&mut t_abs_cap, nspi_req(&long, "Bind", encode_bind())).await).await;
        for _ in 0..34 {
            c4.advance_mono(Duration::from_secs(14 * 60));
            assert_ping_ok(fx.post(&mut t_abs_cap, ping_req(&long, "/mapi/nspi/", vec![])).await).await;
        }
        // 34 * 14m = 476m (live); +4m = 480m = exact 8h absolute lifetime (inside 15m idle).
        c4.advance_mono(Duration::from_secs(4 * 60));
        assert_ping_ctx_not_found(fx.post(&mut t_abs_cap, ping_req(&long, "/mapi/nspi/", vec![])).await).await;

        // 7. Fractional-second auth_exp cap: exp - 250ms stays live with <= 250ms,
        // advancing 250ms hits exact shared bearer expiry (401/1 + WWW-Authenticate).
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let exp_secs = now_secs + 600;
        let frac_bearer = crate::common::recovery_token_with(
            fx.ticket().actor,
            serde_json::json!({
                "email": fx.ticket().email,
                "fam": fx.ticket().family,
                "jti": fx.ticket().jti,
                "exp": exp_secs,
            }),
        );
        let frac_ticket = Ticket {
            actor: fx.ticket().actor,
            email: fx.ticket().email.clone(),
            family: fx.ticket().family.clone(),
            jti: fx.ticket().jti.clone(),
            bearer: frac_bearer,
        };
        let c5 = FakeClock::new(UNIX_EPOCH + Duration::from_secs(exp_secs) - Duration::from_millis(250));
        let mut t_frac = store.transport_with_clock(c5.clone());
        let _ = payload(fx.post(&mut t_frac, nspi_req(&frac_ticket, "Bind", encode_bind())).await).await;
        let rem_exp = assert_ping_ok(fx.post(&mut t_frac, ping_req(&frac_ticket, "/mapi/nspi/", vec![])).await).await;
        assert!(rem_exp <= 250, "expected fractional cap <= 250ms, got {rem_exp}ms");
        c5.advance(Duration::from_millis(250));
        assert_unauthorized(fx.post(&mut t_frac, ping_req(&frac_ticket, "/mapi/nspi/", vec![])).await).await;

        // 8. Stock mailbox header validator keeps refusing PING.
        assert_eq!(
            http::validate_mailbox_headers(&[
                ("X-RequestType", "PING"),
                ("X-ClientInfo", "{00112233-4455-6677-8899-aabbccddeeff}:1"),
                ("X-RequestId", "{00112233-4455-6677-8899-aabbccddeeff}:2"),
                ("X-ClientApplication", "Outlook/16.0.0.1"),
                ("Content-Type", http::CONTENT_TYPE),
            ]),
            Err(http::Error::UnsupportedRequestType)
        );

        cleanup_p05(fx.pg, fx.own.domain).await?;
        Ok(())
    })
    .await
}

struct GateCustom(Option<StatusCode>);

impl HttpPolicyGate for GateCustom {
    fn check_optional_guest_belt<'a>(
        &'a self,
        _: &'a header::HeaderMap,
        _: &'a str,
        _: &'a str,
        _: ProtocolSurface,
        _: &'a ClientIdentity,
    ) -> BoxFuture<'a, Option<Response<Body>>> {
        Box::pin(ready(None))
    }

    fn admit_http<'a>(
        &'a self,
        _: &'a mut Request<Body>,
        _: &'a RequestContext,
        _: ProtocolSurface,
        _: bool,
    ) -> BoxFuture<'a, Result<Option<GateAdmission>, Response<Body>>> {
        let out = match self.0 {
            None => Ok(None),
            Some(status) => {
                let mut r = Response::new(body(vec![]));
                *r.status_mut() = status;
                Err(r)
            }
        };
        Box::pin(ready(out))
    }
}

#[tokio::test]
async fn p05_envelope_state_and_expiry_coverage_matrix() -> Result<(), BoxError> {
    run("p05_envelope_coverage", async |fx| {
        seed_abp(
            fx.pg,
            fx.own.domain,
            fx.own.mailbox,
            fx.own.user,
            7501,
            750,
            "P05-C-1",
        )
        .await?;
        let store = fx.store();
        let cols = [PR_DISPLAY_NAME_W, PR_SMTP_ADDRESS_W, PR_OBJECT_TYPE];

        // Unknown path -> 404; custom gate Ok(None)->401, Err(401)->401, Err(400)->403.
        let mut t0 = store.transport();
        refused(
            fx.post(&mut t0, ping_req(fx.ticket(), "/mapi/other/", vec![]))
                .await,
            StatusCode::NOT_FOUND,
        )
        .await;
        for (mode, expected) in [
            (None, StatusCode::UNAUTHORIZED),
            (Some(StatusCode::UNAUTHORIZED), StatusCode::UNAUTHORIZED),
            (Some(StatusCode::BAD_REQUEST), DENIED),
        ] {
            let st = RetainedMapiStore::new(
                &fx.factory,
                Arc::new(GateCustom(mode)),
                fx.own.domain,
                ActorId::new(fx.own.user).unwrap(),
                MailboxId::new(fx.own.mailbox).unwrap(),
                fx.replica,
            )
            .unwrap();
            refused(
                fx.post(
                    &mut st.transport(),
                    ping_req(fx.ticket(), "/mapi/nspi/", vec![]),
                )
                .await,
                expected,
            )
            .await;
        }

        // New & Closed PING error arms (expired auth & rollback during recheck).
        let clock = FakeClock::new(SystemTime::now());
        let mut t_new_exp = store.transport_with_clock(clock.clone());
        let prev = *clock.wall.lock().unwrap();
        clock.set_wall(UNIX_EPOCH + Duration::from_secs(u64::MAX / 4));
        assert_unauthorized(
            fx.post(&mut t_new_exp, ping_req(fx.ticket(), "/mapi/nspi/", vec![]))
                .await,
        )
        .await;
        clock.set_wall(prev);
        let mut t_new_rb = store.transport_with_clock(clock.clone());
        refused(
            t_new_rb
                .dispatch(
                    ping_req(fx.ticket(), "/mapi/nspi/", vec![]),
                    &fx.ctx,
                    async {
                        clock.rollback_wall(Duration::from_secs(1));
                    },
                )
                .await,
            DENIED,
        )
        .await;
        clock.advance(Duration::from_secs(2));
        // t_new_rb is now State::Closed: test Closed PING expiry & rollback.
        let prev2 = *clock.wall.lock().unwrap();
        clock.set_wall(UNIX_EPOCH + Duration::from_secs(u64::MAX / 4));
        assert_unauthorized(
            fx.post(&mut t_new_rb, ping_req(fx.ticket(), "/mapi/nspi/", vec![]))
                .await,
        )
        .await;
        clock.set_wall(prev2);
        refused(
            t_new_rb
                .dispatch(
                    ping_req(fx.ticket(), "/mapi/nspi/", vec![]),
                    &fx.ctx,
                    async {
                        clock.rollback_wall(Duration::from_secs(1));
                    },
                )
                .await,
            DENIED,
        )
        .await;
        clock.advance(Duration::from_secs(2));

        // NSPI envelope errors on New keep transport New & retryable.
        let mut t_env = store.transport_with_clock(clock.clone());
        let mut bad_ci = nspi_req(fx.ticket(), "Bind", encode_bind());
        bad_ci.headers_mut().remove("x-clientinfo");
        refused(fx.post(&mut t_env, bad_ci).await, StatusCode::BAD_REQUEST).await;
        refused(
            fx.post(&mut t_env, nspi_req(fx.ticket(), "Bogus", vec![]))
                .await,
            StatusCode::BAD_REQUEST,
        )
        .await;
        let mut bad_bind_flags = encode_bind();
        bad_bind_flags[0] = 1;
        refused(
            fx.post(&mut t_env, nspi_req(fx.ticket(), "Bind", bad_bind_flags))
                .await,
            StatusCode::BAD_REQUEST,
        )
        .await;
        // Valid Bind still works, then cover Bound negative arms.
        let _ = payload(
            fx.post(&mut t_env, nspi_req(fx.ticket(), "Bind", encode_bind()))
                .await,
        )
        .await;
        refused(
            fx.post(&mut t_env, nspi_req(fx.ticket(), "GetMatches", vec![]))
                .await,
            DENIED,
        )
        .await;
        // Malformed / bad reserved / bad column / duplicate column ResolveNames.
        refused(
            fx.post(
                &mut t_env,
                nspi_req(fx.ticket(), "ResolveNames", vec![0; 2]),
            )
            .await,
            StatusCode::BAD_REQUEST,
        )
        .await;
        let mut bad_res = encode_resolve(&["x"], Some(&cols));
        bad_res[0] = 1;
        refused(
            fx.post(&mut t_env, nspi_req(fx.ticket(), "ResolveNames", bad_res))
                .await,
            StatusCode::BAD_REQUEST,
        )
        .await;
        refused(
            fx.post(
                &mut t_env,
                nspi_req(
                    fx.ticket(),
                    "ResolveNames",
                    encode_resolve(&["x"], Some(&[0xdead_beef])),
                ),
            )
            .await,
            DENIED,
        )
        .await;
        refused(
            fx.post(
                &mut t_env,
                nspi_req(
                    fx.ticket(),
                    "ResolveNames",
                    encode_resolve(&["x"], Some(&[PR_OBJECT_TYPE, PR_OBJECT_TYPE])),
                ),
            )
            .await,
            StatusCode::BAD_REQUEST,
        )
        .await;
        // Malformed & bad reserved Unbind.
        refused(
            fx.post(&mut t_env, nspi_req(fx.ticket(), "Unbind", vec![0; 2]))
                .await,
            StatusCode::BAD_REQUEST,
        )
        .await;
        let mut bad_ub = encode_unbind();
        bad_ub[0] = 1;
        refused(
            fx.post(&mut t_env, nspi_req(fx.ticket(), "Unbind", bad_ub))
                .await,
            StatusCode::BAD_REQUEST,
        )
        .await;
        // Valid Unbind, then post-Unbind ResolveNames/Unbind fail with 403.
        let _ = payload(
            fx.post(&mut t_env, nspi_req(fx.ticket(), "Unbind", encode_unbind()))
                .await,
        )
        .await;
        refused(
            fx.post(
                &mut t_env,
                nspi_req(
                    fx.ticket(),
                    "ResolveNames",
                    encode_resolve(&["x"], Some(&cols)),
                ),
            )
            .await,
            DENIED,
        )
        .await;
        refused(
            fx.post(&mut t_env, nspi_req(fx.ticket(), "Unbind", encode_unbind()))
                .await,
            DENIED,
        )
        .await;

        // Idle-expired ResolveNames, Unbind, and EMSMDB Execute return 403.
        let long = long_ticket(fx.ticket(), 10 * 3600);
        extend_oauth_token(fx.pg, &long).await?;
        let c_r = FakeClock::new(SystemTime::now());
        let mut t_r = store.transport_with_clock(c_r.clone());
        let _ = payload(
            fx.post(&mut t_r, nspi_req(&long, "Bind", encode_bind()))
                .await,
        )
        .await;
        c_r.advance_mono(Duration::from_millis(IDLE_MS));
        refused(
            fx.post(
                &mut t_r,
                nspi_req(&long, "ResolveNames", encode_resolve(&["x"], Some(&cols))),
            )
            .await,
            DENIED,
        )
        .await;

        let c_u = FakeClock::new(SystemTime::now());
        let mut t_u = store.transport_with_clock(c_u.clone());
        let _ = payload(
            fx.post(&mut t_u, nspi_req(&long, "Bind", encode_bind()))
                .await,
        )
        .await;
        c_u.advance_mono(Duration::from_millis(IDLE_MS));
        refused(
            fx.post(&mut t_u, nspi_req(&long, "Unbind", encode_unbind()))
                .await,
            DENIED,
        )
        .await;

        let c_m = FakeClock::new(SystemTime::now());
        let mut t_m = store.transport_with_clock(c_m.clone());
        let _ = payload(fx.post(&mut t_m, super::connect(&long, fx.own)).await).await;
        c_m.advance_mono(Duration::from_millis(IDLE_MS));
        refused(
            fx.post(&mut t_m, execute(&long, &[], &[EMPTY_HANDLE], MAX_OUT))
                .await,
            DENIED,
        )
        .await;

        // Pre-call expired auth on Bind returns 401.
        let mut t_a = store.transport_with_clock(clock.clone());
        let prev3 = *clock.wall.lock().unwrap();
        clock.set_wall(UNIX_EPOCH + Duration::from_secs(u64::MAX / 4));
        assert_unauthorized(
            fx.post(&mut t_a, nspi_req(&long, "Bind", encode_bind()))
                .await,
        )
        .await;
        clock.set_wall(prev3);

        // Bind rollback during before_delivery destroys transport with 403.
        let mut t_brb = store.transport_with_clock(clock.clone());
        refused(
            t_brb
                .dispatch(nspi_req(&long, "Bind", encode_bind()), &fx.ctx, async {
                    clock.rollback_wall(Duration::from_secs(1));
                })
                .await,
            DENIED,
        )
        .await;
        clock.advance(Duration::from_secs(2));

        // ResolveNames rollback & Unbind rollback during before_delivery destroy with 403.
        let mut t_rrb = store.transport_with_clock(clock.clone());
        let _ = payload(
            fx.post(&mut t_rrb, nspi_req(&long, "Bind", encode_bind()))
                .await,
        )
        .await;
        refused(
            t_rrb
                .dispatch(
                    nspi_req(&long, "ResolveNames", encode_resolve(&["x"], Some(&cols))),
                    &fx.ctx,
                    async {
                        clock.rollback_wall(Duration::from_secs(1));
                    },
                )
                .await,
            DENIED,
        )
        .await;
        clock.advance(Duration::from_secs(2));

        let mut t_urb = store.transport_with_clock(clock.clone());
        let _ = payload(
            fx.post(&mut t_urb, nspi_req(&long, "Bind", encode_bind()))
                .await,
        )
        .await;
        refused(
            t_urb
                .dispatch(nspi_req(&long, "Unbind", encode_unbind()), &fx.ctx, async {
                    clock.rollback_wall(Duration::from_secs(1));
                })
                .await,
            DENIED,
        )
        .await;
        clock.advance(Duration::from_secs(2));

        // R5 #1: Open PING rejects pre_wall < last_wall even if clock recovers during before_delivery.
        let mut t_prb = store.transport_with_clock(clock.clone());
        let _ = payload(fx.post(&mut t_prb, super::connect(&long, fx.own)).await).await;
        let _ = payload(
            fx.post(&mut t_prb, nspi_req(&long, "Bind", encode_bind()))
                .await,
        )
        .await;
        clock.rollback_wall(Duration::from_secs(1));
        refused(
            t_prb
                .dispatch(ping_req(&long, "/mapi/nspi/", vec![]), &fx.ctx, async {
                    clock.advance(Duration::from_secs(2));
                })
                .await,
            DENIED,
        )
        .await;
        assert_ping_ctx_not_found(
            fx.post(&mut t_prb, ping_req(&long, "/mapi/nspi/", vec![]))
                .await,
        )
        .await;
        assert_ping_ctx_not_found(
            fx.post(&mut t_prb, ping_req(&long, "/mapi/emsmdb/", vec![]))
                .await,
        )
        .await;

        // R5 #2: Delivery-time lease expiry on staged initial Connect closes only
        // mailbox slot terminally (preserving sibling DirectorySlot::New, no adapter desync).
        let c_cexp = FakeClock::new(*clock.wall.lock().unwrap());
        let mut t_cexp = store.transport_with_clock(c_cexp.clone());
        refused(
            t_cexp
                .dispatch(super::connect(&long, fx.own), &fx.ctx, async {
                    c_cexp.advance_mono(Duration::from_millis(IDLE_MS));
                })
                .await,
            DENIED,
        )
        .await;
        refused(
            fx.post(&mut t_cexp, super::connect(&long, fx.own)).await,
            DENIED,
        )
        .await;
        let _ = payload(
            fx.post(&mut t_cexp, nspi_req(&long, "Bind", encode_bind()))
                .await,
        )
        .await;
        assert_ping_ok(
            fx.post(&mut t_cexp, ping_req(&long, "/mapi/nspi/", vec![]))
                .await,
        )
        .await;

        // With NSPI bound first, delivery-time staged Connect expiry also refuses retry.
        let c_cexp2 = FakeClock::new(*clock.wall.lock().unwrap());
        let mut t_cexp2 = store.transport_with_clock(c_cexp2.clone());
        let _ = payload(
            fx.post(&mut t_cexp2, nspi_req(&long, "Bind", encode_bind()))
                .await,
        )
        .await;
        refused(
            t_cexp2
                .dispatch(super::connect(&long, fx.own), &fx.ctx, async {
                    c_cexp2.advance_mono(Duration::from_millis(IDLE_MS));
                })
                .await,
            DENIED,
        )
        .await;
        assert_ping_ctx_not_found(
            fx.post(&mut t_cexp2, ping_req(&long, "/mapi/nspi/", vec![]))
                .await,
        )
        .await;
        // Retry body must never be polled (outer MailboxSlot::Closed rejects before adapter).
        let polled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let polled_flag = polled.clone();
        let retry_req = super::connect(&long, fx.own).map(|_| {
            http_body_util::StreamBody::new(futures_util::stream::once(async move {
                polled_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(hyper::body::Frame::data(
                    Bytes::new(),
                ))
            }))
            .boxed()
        });
        refused(fx.post(&mut t_cexp2, retry_req).await, DENIED).await;
        assert!(
            !polled.load(std::sync::atomic::Ordering::SeqCst),
            "closed mailbox slot must reject before polling retry Connect body"
        );

        // R6: Delivery-time expiry preserves last_wall = T + IDLE_MS for sibling rollback guard.
        let c_lw = FakeClock::new(*clock.wall.lock().unwrap());
        let mut t_lw = store.transport_with_clock(c_lw.clone());
        refused(
            t_lw.dispatch(super::connect(&long, fx.own), &fx.ctx, async {
                c_lw.advance(Duration::from_millis(IDLE_MS));
            })
            .await,
            DENIED,
        )
        .await;
        c_lw.rollback_wall(Duration::from_secs(1));
        refused(
            fx.post(&mut t_lw, nspi_req(&long, "Bind", encode_bind()))
                .await,
            DENIED,
        )
        .await;

        // R7 #1: Reverse-endpoint counterpart — initial Bind expiry preserves
        // last_wall = T + IDLE_MS (rejects Connect after rollback) while remaining
        // retryable when wall time does not roll back.
        let c_lwb = FakeClock::new(*clock.wall.lock().unwrap());
        let mut t_lwb = store.transport_with_clock(c_lwb.clone());
        refused(
            t_lwb
                .dispatch(nspi_req(&long, "Bind", encode_bind()), &fx.ctx, async {
                    c_lwb.advance(Duration::from_millis(IDLE_MS));
                })
                .await,
            DENIED,
        )
        .await;
        c_lwb.rollback_wall(Duration::from_secs(1));
        refused(
            fx.post(&mut t_lwb, super::connect(&long, fx.own)).await,
            DENIED,
        )
        .await;

        let c_lwb_ok = FakeClock::new(*clock.wall.lock().unwrap());
        let mut t_lwb_ok = store.transport_with_clock(c_lwb_ok.clone());
        refused(
            t_lwb_ok
                .dispatch(nspi_req(&long, "Bind", encode_bind()), &fx.ctx, async {
                    c_lwb_ok.advance(Duration::from_millis(IDLE_MS));
                })
                .await,
            DENIED,
        )
        .await;
        let _ = payload(
            fx.post(&mut t_lwb_ok, nspi_req(&long, "Bind", encode_bind()))
                .await,
        )
        .await;

        // R7 #2: Request-entry expiry on Execute records pre_wall for live NSPI rollback guard.
        let c_lwe = FakeClock::new(*clock.wall.lock().unwrap());
        let mut t_lwe = store.transport_with_clock(c_lwe.clone());
        let _ = payload(fx.post(&mut t_lwe, super::connect(&long, fx.own)).await).await;
        c_lwe.advance(Duration::from_secs(60));
        let _ = payload(
            fx.post(&mut t_lwe, nspi_req(&long, "Bind", encode_bind()))
                .await,
        )
        .await;
        c_lwe.advance(Duration::from_millis(IDLE_MS - 60_000));
        refused(
            fx.post(&mut t_lwe, execute(&long, &[], &[EMPTY_HANDLE], MAX_OUT))
                .await,
            DENIED,
        )
        .await;
        c_lwe.rollback_wall(Duration::from_secs(1));
        refused(
            fx.post(&mut t_lwe, ping_req(&long, "/mapi/nspi/", vec![]))
                .await,
            DENIED,
        )
        .await;

        // Async-barrier expiry & revocation on New, Closed, and Open PING (lines 541-616).
        let mut t_np_exp = store.transport_with_clock(clock.clone());
        let saved_wall = *clock.wall.lock().unwrap();
        assert_unauthorized(
            t_np_exp
                .dispatch(ping_req(&long, "/mapi/nspi/", vec![]), &fx.ctx, async {
                    clock.set_wall(UNIX_EPOCH + Duration::from_secs(u64::MAX / 4));
                })
                .await,
        )
        .await;
        clock.set_wall(saved_wall);
        // t_np_exp is now Closed; expire during async recheck on Closed PING.
        assert_unauthorized(
            t_np_exp
                .dispatch(ping_req(&long, "/mapi/nspi/", vec![]), &fx.ctx, async {
                    clock.set_wall(UNIX_EPOCH + Duration::from_secs(u64::MAX / 4));
                })
                .await,
        )
        .await;
        clock.set_wall(saved_wall);

        // Open PING: auth expiry in before_delivery -> 401; mailbox disabled -> 403.
        let mut t_op = store.transport_with_clock(clock.clone());
        let _ = payload(fx.post(&mut t_op, super::connect(&long, fx.own)).await).await;
        let _ = payload(
            fx.post(&mut t_op, nspi_req(&long, "Bind", encode_bind()))
                .await,
        )
        .await;
        let mut t_op_exp = store.transport_with_clock(clock.clone());
        let _ = payload(fx.post(&mut t_op_exp, super::connect(&long, fx.own)).await).await;
        assert_unauthorized(
            t_op_exp
                .dispatch(ping_req(&long, "/mapi/emsmdb/", vec![]), &fx.ctx, async {
                    clock.set_wall(UNIX_EPOCH + Duration::from_secs(u64::MAX / 4));
                })
                .await,
        )
        .await;
        clock.set_wall(saved_wall);

        // Revoke refresh token during New PING -> 401 and terminal closure (subsequent Connect & Bind denied).
        let mut t_np_rev = store.transport_with_clock(clock.clone());
        assert_unauthorized(
            t_np_rev
                .dispatch(ping_req(&long, "/mapi/nspi/", vec![]), &fx.ctx, async {
                    fx.pg
                        .execute(
                            "UPDATE public.oauth_tokens SET revoked_at = now()
                              WHERE user_id = $1 AND family_id::text = $2",
                            &[&fx.own.user, &long.family],
                        )
                        .await
                        .unwrap();
                })
                .await,
        )
        .await;
        fx.pg
            .execute(
                "UPDATE public.oauth_tokens SET revoked_at = NULL
                  WHERE user_id = $1 AND family_id::text = $2",
                &[&fx.own.user, &long.family],
            )
            .await?;
        refused(
            fx.post(&mut t_np_rev, super::connect(&long, fx.own)).await,
            DENIED,
        )
        .await;
        refused(
            fx.post(&mut t_np_rev, nspi_req(&long, "Bind", encode_bind()))
                .await,
            DENIED,
        )
        .await;

        // Helper: trigger a deterministic late 503 during live_key_checked after before_delivery.
        let user_p = fx
            .gate
            .admit_http(
                &mut super::connect(&long, fx.own),
                &fx.ctx,
                ProtocolSurface::Http,
                true,
            )
            .await
            .map_err(|_| "fixture admission denied")?
            .ok_or("missing fixture admission")?
            .mint_user(&fx.factory)
            .await?;
        let late_503 = async |t: &mut setjoind::RetainedMapiTransport<'_>,
                              req: Request<Body>|
               -> Response<Body> {
            use futures_util::future::join_all;
            let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
            let (held_tx, held_rx) = tokio::sync::oneshot::channel();
            let (reply, reads) = tokio::join!(
                t.dispatch(req, &fx.ctx, async move {
                    entered_tx.send(()).unwrap();
                    held_rx.await.unwrap();
                }),
                async {
                    entered_rx.await.unwrap();
                    let reads = join_all((0..4).map(|_| fx.factory.begin_user_read(&user_p))).await;
                    held_tx.send(()).unwrap();
                    reads
                }
            );
            for r in join_all(
                reads
                    .into_iter()
                    .map(|read| async move { read.unwrap().finish().await }),
            )
            .await
            {
                r.unwrap();
            }
            reply
        };

        // R4 #1: late 503 on initial Connect (both New transport and existing NSPI sibling) remains retryable.
        let mut t_lc1 = store.transport_with_clock(clock.clone());
        refused(
            late_503(&mut t_lc1, super::connect(&long, fx.own)).await,
            StatusCode::SERVICE_UNAVAILABLE,
        )
        .await;
        let _ = payload(fx.post(&mut t_lc1, super::connect(&long, fx.own)).await).await;
        assert_ping_ok(
            fx.post(&mut t_lc1, ping_req(&long, "/mapi/emsmdb/", vec![]))
                .await,
        )
        .await;

        let mut t_lc2 = store.transport_with_clock(clock.clone());
        let _ = payload(
            fx.post(&mut t_lc2, nspi_req(&long, "Bind", encode_bind()))
                .await,
        )
        .await;
        refused(
            late_503(&mut t_lc2, super::connect(&long, fx.own)).await,
            StatusCode::SERVICE_UNAVAILABLE,
        )
        .await;
        assert_ping_ok(
            fx.post(&mut t_lc2, ping_req(&long, "/mapi/nspi/", vec![]))
                .await,
        )
        .await;
        let _ = payload(fx.post(&mut t_lc2, super::connect(&long, fx.own)).await).await;
        assert_ping_ok(
            fx.post(&mut t_lc2, ping_req(&long, "/mapi/emsmdb/", vec![]))
                .await,
        )
        .await;

        // Late 503 during Bind, ResolveNames, Unbind, and Open PING preserves recoverable state.
        let mut t_lb = store.transport_with_clock(clock.clone());
        refused(
            late_503(&mut t_lb, nspi_req(&long, "Bind", encode_bind())).await,
            StatusCode::SERVICE_UNAVAILABLE,
        )
        .await;
        let _ = payload(
            fx.post(&mut t_lb, nspi_req(&long, "Bind", encode_bind()))
                .await,
        )
        .await;
        refused(
            late_503(
                &mut t_lb,
                nspi_req(&long, "ResolveNames", encode_resolve(&["x"], Some(&cols))),
            )
            .await,
            StatusCode::SERVICE_UNAVAILABLE,
        )
        .await;
        refused(
            late_503(&mut t_lb, ping_req(&long, "/mapi/nspi/", vec![])).await,
            StatusCode::SERVICE_UNAVAILABLE,
        )
        .await;
        refused(
            late_503(&mut t_lb, nspi_req(&long, "Unbind", encode_unbind())).await,
            StatusCode::SERVICE_UNAVAILABLE,
        )
        .await;
        assert_ping_ok(
            fx.post(&mut t_lb, ping_req(&long, "/mapi/nspi/", vec![]))
                .await,
        )
        .await;

        // Non-UTF-8 header value on PING & NSPI -> 400; EMSMDB Open PING late 503 -> 503.
        let mut bad_utf_ping = ping_req(&long, "/mapi/nspi/", vec![]);
        bad_utf_ping.headers_mut().insert(
            "x-clientinfo",
            header::HeaderValue::from_bytes(&[0xff]).unwrap(),
        );
        refused(
            fx.post(&mut t_lb, bad_utf_ping).await,
            StatusCode::BAD_REQUEST,
        )
        .await;
        let mut bad_utf_nspi = nspi_req(&long, "Bind", encode_bind());
        bad_utf_nspi.headers_mut().insert(
            "x-clientinfo",
            header::HeaderValue::from_bytes(&[0xff]).unwrap(),
        );
        refused(
            fx.post(&mut t_lb, bad_utf_nspi).await,
            StatusCode::BAD_REQUEST,
        )
        .await;
        refused(
            late_503(&mut t_lc1, ping_req(&long, "/mapi/emsmdb/", vec![])).await,
            StatusCode::SERVICE_UNAVAILABLE,
        )
        .await;

        // Connect pre-call expiry (401), post-Bind rollback (403), in-flight rollback (403), in-flight expiry (401).
        let mut t_ce = store.transport_with_clock(clock.clone());
        let sw = *clock.wall.lock().unwrap();
        clock.set_wall(UNIX_EPOCH + Duration::from_secs(u64::MAX / 4));
        assert_unauthorized(fx.post(&mut t_ce, super::connect(&long, fx.own)).await).await;
        clock.set_wall(sw);

        let mut t_cr = store.transport_with_clock(clock.clone());
        let _ = payload(
            fx.post(&mut t_cr, nspi_req(&long, "Bind", encode_bind()))
                .await,
        )
        .await;
        clock.rollback_wall(Duration::from_secs(1));
        refused(
            fx.post(&mut t_cr, super::connect(&long, fx.own)).await,
            DENIED,
        )
        .await;
        clock.advance(Duration::from_secs(2));

        let mut t_cf = store.transport_with_clock(clock.clone());
        refused(
            t_cf.dispatch(super::connect(&long, fx.own), &fx.ctx, async {
                clock.rollback_wall(Duration::from_secs(1));
            })
            .await,
            DENIED,
        )
        .await;
        clock.advance(Duration::from_secs(2));

        let mut t_ce2 = store.transport_with_clock(clock.clone());
        let sw2 = *clock.wall.lock().unwrap();
        assert_unauthorized(
            t_ce2
                .dispatch(super::connect(&long, fx.own), &fx.ctx, async {
                    clock.set_wall(UNIX_EPOCH + Duration::from_secs(u64::MAX / 4));
                })
                .await,
        )
        .await;
        clock.set_wall(sw2);

        // Pre-call rollback on Bind/ResolveNames/Unbind -> 403.
        let mut t_br = store.transport_with_clock(clock.clone());
        let _ = payload(fx.post(&mut t_br, super::connect(&long, fx.own)).await).await;
        clock.rollback_wall(Duration::from_secs(1));
        refused(
            fx.post(&mut t_br, nspi_req(&long, "Bind", encode_bind()))
                .await,
            DENIED,
        )
        .await;
        clock.advance(Duration::from_secs(2));

        // In-flight ResolveNames rollback after forward advance catches pre_wall regression.
        clock.advance(Duration::from_secs(60));
        refused(
            t_lb.dispatch(
                nspi_req(&long, "ResolveNames", encode_resolve(&["x"], Some(&cols))),
                &fx.ctx,
                async {
                    clock.rollback_wall(Duration::from_secs(1));
                },
            )
            .await,
            DENIED,
        )
        .await;
        clock.advance(Duration::from_secs(2));
        assert_ping_ctx_not_found(
            fx.post(&mut t_lb, ping_req(&long, "/mapi/nspi/", vec![]))
                .await,
        )
        .await;

        // Revoke refresh token during Open PING -> 401, then restore.
        assert_unauthorized(
            t_op.dispatch(ping_req(&long, "/mapi/nspi/", vec![]), &fx.ctx, async {
                fx.pg
                    .execute(
                        "UPDATE public.oauth_tokens SET revoked_at = now()
                          WHERE user_id = $1 AND family_id::text = $2",
                        &[&fx.own.user, &long.family],
                    )
                    .await
                    .unwrap();
            })
            .await,
        )
        .await;
        fx.pg
            .execute(
                "UPDATE public.oauth_tokens SET revoked_at = NULL
                  WHERE user_id = $1 AND family_id::text = $2",
                &[&fx.own.user, &long.family],
            )
            .await?;

        // Bind, ResolveNames, Unbind auth expiry during before_delivery -> 401.
        let mut t_be = store.transport_with_clock(clock.clone());
        assert_unauthorized(
            t_be.dispatch(nspi_req(&long, "Bind", encode_bind()), &fx.ctx, async {
                clock.set_wall(UNIX_EPOCH + Duration::from_secs(u64::MAX / 4));
            })
            .await,
        )
        .await;
        clock.set_wall(saved_wall);

        let mut t_re = store.transport_with_clock(clock.clone());
        let _ = payload(
            fx.post(&mut t_re, nspi_req(&long, "Bind", encode_bind()))
                .await,
        )
        .await;
        assert_unauthorized(
            t_re.dispatch(
                nspi_req(&long, "ResolveNames", encode_resolve(&["x"], Some(&cols))),
                &fx.ctx,
                async {
                    clock.set_wall(UNIX_EPOCH + Duration::from_secs(u64::MAX / 4));
                },
            )
            .await,
        )
        .await;
        clock.set_wall(saved_wall);

        let mut t_ue = store.transport_with_clock(clock.clone());
        let _ = payload(
            fx.post(&mut t_ue, nspi_req(&long, "Bind", encode_bind()))
                .await,
        )
        .await;
        assert_unauthorized(
            t_ue.dispatch(nspi_req(&long, "Unbind", encode_unbind()), &fx.ctx, async {
                clock.set_wall(UNIX_EPOCH + Duration::from_secs(u64::MAX / 4));
            })
            .await,
        )
        .await;
        clock.set_wall(saved_wall);

        cleanup_p05(fx.pg, fx.own.domain).await?;
        Ok(())
    })
    .await
}
