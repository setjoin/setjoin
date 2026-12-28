// EX13-10 (#1558). The mailbox and ABP come from PostgreSQL. The HTTP
// adapters run in process with synthetic directory rows and OAB envelopes.
#[path = "exchange_nspi.rs"]
mod vectors;

use bytes::Bytes;
use futures_util::FutureExt;
use http_body_util::{BodyExt, Empty, Full};
use hyper::{header, Request, StatusCode};
use setjoin_authz::principals::MailboxPrincipal;
use setjoin_boot::gated_services_boot::{Bindings, Flags};
use setjoin_conformance::{fixture, harness};
use setjoin_contracts::ids::ActorId;
use setjoin_http_adapters::{
    autodiscover_oab_dispatch::{AutodiscoverOabService, MailboxSettings, PublishedBook},
    autodiscover_scp_adapter as scp, mapi_emsmdb_adapter as mapi,
    mapi_nspi_oab_admission::{
        Admission, Binding, DirectoryPlan, Error, Nspi, OabCache, OabFallback, StoreScope,
    },
    oab_manifest_adapter::{DeltaChain, LiveDirectory, Publication, VerifiedUpdate},
    Body, ClientIdentity, RequestContext,
};
use setjoin_http_wire::{
    autodiscover,
    mapi_nspi::{self as nspi, DirectoryPrincipal},
    oab_binpatch::{Error as BookError, Revision, Scope},
    oab_manifest_verifier::{BinPatch, CachedBook},
};
use setjoin_mailboxes::oab_v4::{apply_diff, generate_revision, AddressList, Download};
use setjoind::exchange_service_wiring::{ExchangeServiceWiring, HostBindings};
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    net::Ipv4Addr,
    panic::{resume_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio_postgres::{error::SqlState, Transaction};

struct Directory {
    principal: MailboxPrincipal,
    scope: Scope,
    store: StoreScope,
    bound: Binding,
    wiring: ExchangeServiceWiring,
}

const SESSION: [u8; 16] = [7; 16];

async fn resolve(tx: &Transaction<'_>, mailbox: i64) -> DirectoryPrincipal {
    match tx
        .query_one(
            "SELECT (policy).tenant_id, (policy).policy_id, (policy).offline_address_book_id,
                    (policy).generation, assignment_generation
               FROM address_book_policy_resolve($1)",
            &[&mailbox],
        )
        .await
    {
        Ok(row) => {
            assert_eq!(row.get::<_, i64>(2), 3);
            assert_eq!(row.get::<_, i64>(3), 1);
            assert_eq!(row.get::<_, i64>(4), 1);
            DirectoryPrincipal::Active(Scope {
                tenant_id: row.get(0),
                abp_id: row.get(1),
            })
        }
        Err(error) => {
            assert_eq!(error.code(), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
            assert_eq!(
                error.as_db_error().unwrap().message(),
                "No unique address book policy"
            );
            DirectoryPrincipal::Revoked
        }
    }
}

async fn with_directory(label: &str, check: impl AsyncFnOnce(&Transaction<'_>, &Directory)) {
    let Some(db) = harness::Db::for_case(label) else {
        return;
    };
    let factory = harness::request_tx(db.app_dsn(), 2).unwrap();
    let owner = db.connect().await.unwrap();
    let mut app = db.connect_command().await.unwrap();
    let account = fixture::account(&owner, label).await.unwrap();
    let group = format!("ex13-nspi-{}", account.domain);

    // Import typed lists and grant only the fixture writer permission on the owner connection.
    // Roll back policy, assignment, audit and notification together on every path.
    let result = AssertUnwindSafe(async {
        let email: String = owner
            .query_one(
                "SELECT email::text FROM mailboxes WHERE id=$1 AND user_id=$2 AND domain_id=$3",
                &[&account.mailbox, &account.user, &account.domain],
            )
            .await
            .unwrap()
            .get(0);
        let principal = factory
            .mint_capability_primary_mailbox(
                ActorId::new(account.user).unwrap(),
                &email,
                &Ipv4Addr::LOCALHOST.to_string(),
            )
            .await
            .unwrap();
        let mailbox = principal.mailbox().get();
        assert_eq!(mailbox, account.mailbox);
        let actor = principal.actor().get();
        owner
            .execute(
                "WITH admin_group AS (
                INSERT INTO admin_role_groups(name, permissions)
                VALUES ($1, ARRAY['identity.write']) RETURNING id
             ), fixture_admin AS (
                INSERT INTO admin_role_assignments(user_id, role_group_id)
                SELECT $2::bigint, id FROM admin_group
             )
             INSERT INTO address_book_lists(tenant_id, list_id, kind, enabled) VALUES
                ($3,1,'GlobalAddressList',true), ($3,2,'RoomList',true),
                ($3,3,'OfflineAddressBook',true), ($3,4,'AddressList',true)",
                &[&group, &actor, &account.domain],
            )
            .await
            .unwrap();
        let tx = app.transaction().await.unwrap();
        tx.query_one(
            "SELECT set_config('app.current_user_id',$1::bigint::text,true),
                    set_config('app.current_mailbox_id',$2::bigint::text,true),
                    set_config('app.current_tenant_id',$3::bigint::text,true)",
            &[&actor, &mailbox, &account.domain],
        )
        .await
        .unwrap();
        let policy = tx
            .query_one(
                "SELECT address_book_policy_apply(7,0,'Team',1,2,3,ARRAY[4]::bigint[],true)",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(policy.get::<_, i64>(0), 1);
        let assigned = tx
            .query_one("SELECT address_book_policy_assign($1,0,7)", &[&mailbox])
            .await
            .unwrap();
        assert_eq!(assigned.get::<_, i64>(0), 1);
        let scope = resolve(&tx, mailbox).await.scope().unwrap();
        assert_eq!(
            scope,
            Scope {
                tenant_id: account.domain,
                abp_id: 7
            }
        );
        let store = StoreScope {
            tenant_id: scope.tenant_id,
            company_id: 11,
            mailbox: principal.mailbox(),
        };
        let bound = Binding::new(&principal, store, SESSION, scope.abp_id).unwrap();
        let wiring = ExchangeServiceWiring::prepare(
            Flags {
                exchange_protocols: Some("mapi_http,oab"),
                allow_qualification_oab: Some("1"),
                ..Default::default()
            },
            Bindings {
                http_enabled: true,
                request_pool_configured: true,
                tls_key_bound: true,
                ..Default::default()
            },
            HostBindings {
                https_ready: true,
                auth_authority: true,
                production_backend: true,
                policy_gate: true,
            },
        )
        .unwrap();
        check(
            &tx,
            &Directory {
                principal,
                scope,
                store,
                bound,
                wiring,
            },
        )
        .await;
        tx.rollback().await.unwrap();
    })
    .catch_unwind()
    .await;

    // A dropped transaction queues a rollback on the application connection.
    drop(app);
    owner
        .execute(
            "DELETE FROM admin_role_groups g USING admin_role_assignments a
              WHERE g.name=$1 AND a.role_group_id=g.id AND a.user_id=$2",
            &[&group, &account.user],
        )
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM address_book_lists WHERE tenant_id=$1 AND list_id IN (1,2,3,4)",
            &[&account.domain],
        )
        .await
        .unwrap();
    fixture::remove(&owner, &account).await.unwrap();
    if let Err(panic) = result {
        resume_unwind(panic);
    }
}

impl Directory {
    fn plan(&self, grant: DirectoryPrincipal, status: Nspi<'_>) -> Result<DirectoryPlan, Error> {
        let live = grant
            .scope()
            .map(|scope| Binding::new(&self.principal, self.store, SESSION, scope.abp_id).unwrap());
        self.wiring.admit_directory(
            &Admission {
                bound: &self.bound,
                live: live.as_ref(),
            },
            self.store,
            grant,
            status,
        )
    }
}

fn nspi_request(builder: reqwest::RequestBuilder) -> Request<Body> {
    let request = builder.build().unwrap();
    let bytes = request.body().unwrap().as_bytes().unwrap();
    let mut post = Request::post(request.url().path())
        .body(
            Full::new(Bytes::copy_from_slice(bytes))
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap();
    *post.headers_mut() = request.headers().clone();
    post
}

#[tokio::test]
async fn nspi_bind_query_unbind_uses_the_current_mailbox_policy() {
    setjoin_tls::install_default_provider();
    let client = reqwest::Client::new();
    with_directory("ex13-nspi", async |tx, directory| {
        let principal = &directory.principal;
        let scope = mapi::Scope {
            context: nspi::SessionContext::new(
                directory.scope.tenant_id,
                vectors::scope().context.abp_segment(),
                SESSION,
            )
            .unwrap(),
            abp_id: directory.scope.abp_id,
        };
        let mut session = mapi::Session::new(principal, scope).unwrap();
        let steps = || {
            vectors::handshake(|| client.post(format!("https://mail.example.org{}", vectors::PATH)))
        };
        let adapter = mapi::MapiEmsmdbAdapter { enabled: true };
        for (request, expected) in steps() {
            let grant = resolve(tx, principal.mailbox().get()).await;
            assert_eq!(
                directory.plan(grant, Nspi::Available),
                Ok(DirectoryPlan::Nspi)
            );
            let response = adapter
                .handle(
                    nspi_request(request),
                    Some(mapi::Admission {
                        principal,
                        current: scope,
                        session: &mut session,
                    }),
                    async |_, operation| {
                        let mapi::Operation::Directory(input) = operation else {
                            panic!("unexpected mailbox operation");
                        };
                        let mut reply = vectors::reply(input)?;
                        // The independent byte vectors use tenant 1. Supply the fixture's
                        // original row ownership, which is absent from the wire.
                        if let mapi::Reply::Directory(nspi::Response::QueryRows {
                            rows: Some(rows),
                            ..
                        }) = &mut reply
                        {
                            rows.rows[0].tenant_id = directory.scope.tenant_id;
                        }
                        Ok(reply)
                    },
                )
                .await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()["x-responsecode"], "0");
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(bytes.strip_prefix(b"DONE\r\n\r\n"), Some(expected));
        }
        let [_, (query, _), _] = steps();
        let response = adapter
            .handle(
                nspi_request(query),
                Some(mapi::Admission {
                    principal,
                    current: scope,
                    session: &mut session,
                }),
                async |_, _| panic!("unbound lookup reached the directory"),
            )
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(response.headers()["x-responsecode"], "1");
        assert!(response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
    })
    .await;
}

struct Downloads<'a> {
    directory: &'a Directory,
    book: &'a PublishedBook<'a>,
    pin: &'a Publication,
}

impl Downloads<'_> {
    async fn get(
        &self,
        tx: &Transaction<'_>,
        path: &str,
        live: Option<LiveDirectory>,
        expected: StatusCode,
    ) -> Bytes {
        let principal = &self.directory.principal;
        let grant = resolve(tx, principal.mailbox().get()).await;
        let email = principal.audit_meta().email.as_str();
        let endpoints = autodiscover::Endpoints {
            server: "mail.example.org",
            ews_url: "https://mail.example.org/EWS/Exchange.asmx",
            oab_url: "https://mail.example.org/OAB/",
            mapi_mail_store_url: "https://mail.example.org/mapi/emsmdb/",
            mapi_address_book_url: "https://mail.example.org/mapi/nspi/",
        };
        let ctx = RequestContext {
            identity: ClientIdentity {
                client_ip: Ipv4Addr::LOCALHOST.into(),
                proto: "https",
            },
        };
        let mut request = Request::get(path).body(Empty::<Bytes>::new()).unwrap();
        if let Some(live) = live {
            request.extensions_mut().insert(live);
        }
        let response = AutodiscoverOabService { enabled: true }
            .handle(request, Some(principal), &ctx, "ex13-oab", |viewer| {
                let scope = grant.scope()?;
                Some(MailboxSettings {
                    scope: scp::Scope {
                        mailbox: viewer.mailbox(),
                        tenant_id: scope.tenant_id,
                        email,
                        site: None,
                    },
                    discovery: autodiscover::Settings {
                        email,
                        display_name: "Viewer",
                        internal: endpoints,
                        external: endpoints,
                    },
                    scp: None,
                    srv: None,
                    mobile: None,
                    abp_id: Some(scope.abp_id),
                    book: Some(self.book),
                    manifest: Some(self.pin),
                })
            })
            .await;
        assert_eq!(response.status(), expected, "{path}");
        let (parts, body) = response.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        if expected == StatusCode::OK {
            assert_eq!(
                parts.headers[header::ETAG].to_str().unwrap(),
                format!("\"{:x}\"", Sha256::digest(&bytes))
            );
        } else {
            assert!(!parts.headers.contains_key(header::ETAG));
            assert!(bytes.is_empty());
        }
        bytes
    }
}

fn words(input: &[u32]) -> Vec<u8> {
    input.iter().flat_map(|word| word.to_le_bytes()).collect()
}

fn decoded_target() -> Vec<u8> {
    words(&[32, 3, 1, 8, 42])
}

fn envelopes(scope: Scope) -> (Vec<u8>, Vec<u8>) {
    let base = words(&[32, 2, 0]);
    let target = decoded_target();
    let next = generate_revision(
        DirectoryPrincipal::Active(scope),
        "team",
        3,
        &target,
        Some(cached(scope, &base)),
    )
    .unwrap();
    assert_eq!(next.revision, LATEST);
    let diff = next.diff.unwrap();
    // Three stored blocks keep the literal patch strictly cheaper than Full.
    let mut full = words(&[3, 1, 8, LATEST.size]);
    for block in target.chunks(8) {
        let size = block.len() as u32;
        let mut crc = flate2::Crc::new();
        crc.update(block);
        full.extend(words(&[0, size, size, !crc.sum()]));
        full.extend_from_slice(block);
    }
    assert!(diff.len() < full.len());
    (full, diff)
}

fn cached(scope: Scope, bytes: &[u8]) -> CachedBook<'_> {
    CachedBook {
        scope,
        oal_id: "team",
        bytes,
        revision: Revision {
            seq: 2,
            size: 12,
            crc: 0xde3e_e515,
        },
    }
}

const LATEST: Revision = Revision {
    seq: 3,
    size: 20,
    crc: 0x44d1_980b,
};

// Pin the scoped XML independently of the HTTP response.
fn manifest(scope: Scope, full: &[u8], diff: Option<&[u8]>) -> (Publication, Vec<u8>) {
    let mut xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<OAB>
  <OAL id="team" dn="/o=Team" name="Team">
    <Full seq="3" ver="32" size="84" uncompressedsize="20" SHA="{:x}">full.lzx</Full>
"#,
        Sha256::digest(full),
    );
    if let Some(diff) = diff {
        xml.push_str(&format!(
            r#"    <Diff seq="3" ver="32" size="82" uncompressedsize="20" SHA="{:x}">3.binpatch</Diff>
"#,
            Sha256::digest(diff),
        ));
    }
    xml.push_str("  </OAL>\n</OAB>\n");
    let pin = Publication {
        scope,
        sha256: Sha256::digest(xml.as_bytes()).into(),
    };
    (pin, xml.into_bytes())
}

fn verify_downloads(
    publication: &Publication,
    xml: &[u8],
    downloaded: &[u8],
    diff_url: &str,
    patch: &[u8],
    deadline: SystemTime,
) {
    let base = words(&[32, 2, 0]);
    let active = DirectoryPrincipal::Active(publication.scope);
    let cache = cached(publication.scope, &base);
    let target = decoded_target();
    let patches = [BinPatch {
        base_seq: 2,
        target_seq: 3,
        url: diff_url,
        bytes: patch,
        parent_sha256: Sha256::digest(&base).into(),
        patched_sha256: Sha256::digest(&target).into(),
    }];
    let chain = |expires_at| DeltaChain {
        cache,
        patches: &patches,
        expires_at,
    };
    // The host supplies the decoder. Accept only this fixture's parent and delta.
    let decode = |parent: &[u8], bytes: &[u8], output: &mut [u8]| {
        assert_eq!(parent, base.as_slice());
        assert_eq!(bytes, patch);
        apply_diff(parent, bytes, output)
    };
    assert_eq!(
        publication.verify_or_full(xml, || active, chain(deadline), &[], decode),
        Ok(VerifiedUpdate::Incremental(LATEST, target.clone()))
    );
    let current = CachedBook {
        revision: LATEST,
        bytes: &target,
        ..cache
    };
    assert_eq!(
        publication.verify_or_full(
            xml,
            || active,
            DeltaChain {
                cache: current,
                ..chain(UNIX_EPOCH)
            },
            &[],
            decode
        ),
        Ok(VerifiedUpdate::Current)
    );
    let mut damaged = patch.to_vec();
    damaged[44] ^= 1;
    let bad = [BinPatch {
        bytes: &damaged,
        ..patches[0]
    }];
    for candidate in [
        chain(UNIX_EPOCH),
        DeltaChain {
            patches: &bad,
            ..chain(deadline)
        },
    ] {
        assert_eq!(
            publication.verify_or_full(
                xml,
                || active,
                candidate,
                downloaded,
                |_, _, _| panic!("unusable delta reached decoder")
            ),
            Ok(VerifiedUpdate::Full(downloaded))
        );
    }
    let mut invalid = downloaded.to_vec();
    *invalid.last_mut().unwrap() ^= 1;
    assert_eq!(
        publication.verify_or_full(xml, || active, chain(UNIX_EPOCH), &invalid, decode),
        Err(BookError::DigestMismatch.into())
    );
    let live = Cell::new(active);
    assert_eq!(
        publication.verify_or_full(
            xml,
            || live.get(),
            chain(deadline),
            downloaded,
            |parent, bytes, out| {
                let decoded = decode(parent, bytes, out);
                live.set(DirectoryPrincipal::Revoked);
                decoded
            }
        ),
        Err(BookError::WrongScope.into())
    );
}

#[tokio::test]
async fn scoped_publication_verifies_full_incremental_and_expired_downloads() {
    with_directory("ex13-oab", async |tx, directory| {
        let scope = directory.scope;
        let Scope { tenant_id, abp_id } = scope;
        let active = DirectoryPrincipal::Active(scope);
        let deadline = SystemTime::now() + Duration::from_secs(3600);
        let (full, diff) = envelopes(scope);
        let diffs = [Download {
            abp_id,
            seq: 3,
            filename: "3.binpatch",
            bytes: &diff,
        }];
        let list = AddressList {
            abp_id,
            id: "team",
            dn: "/o=Team",
            name: "Team",
            full: Download {
                abp_id,
                seq: 3,
                filename: "full.lzx",
                bytes: &full,
            },
            diffs: &diffs,
        };
        let published = PublishedBook::with_diff_expiry(tenant_id, &list, deadline);
        let (publication, expected_xml) = manifest(scope, &full, Some(&diff));
        let site = Downloads {
            directory,
            book: &published,
            pin: &publication,
        };
        let prefix = format!("/OAB/{tenant_id}/{abp_id}");
        let manifest_url = format!("{prefix}/oab.xml");
        let full_url = format!("{prefix}/full.lzx");
        let diff_url = format!("{prefix}/3.binpatch");
        let xml = site.get(tx, &manifest_url, None, StatusCode::OK).await;
        assert_eq!(xml.as_ref(), expected_xml.as_slice());
        let downloaded = site.get(tx, &full_url, None, StatusCode::OK).await;
        let patch = site.get(tx, &diff_url, None, StatusCode::OK).await;
        assert_eq!(downloaded.as_ref(), full.as_slice());
        assert_eq!(patch.as_ref(), diff.as_slice());

        for path in [
            format!("/OAB/{}/{abp_id}/oab.xml", tenant_id + 1),
            format!("/OAB/{tenant_id}/{}/full.lzx", abp_id + 1),
            format!("/OAB/{tenant_id}/0{abp_id}/3.binpatch"),
            format!("{diff_url}?seq=3"),
        ] {
            site.get(tx, &path, None, StatusCode::NOT_FOUND).await;
        }

        verify_downloads(&publication, &xml, &downloaded, &diff_url, &patch, deadline);

        let retired = PublishedBook::with_diff_expiry(tenant_id, &list, UNIX_EPOCH);
        let stale = Downloads {
            book: &retired,
            ..site
        };
        stale
            .get(tx, &manifest_url, None, StatusCode::NOT_FOUND)
            .await;
        let (full_pin, full_xml) = manifest(scope, &full, None);
        let retired_site = Downloads {
            pin: &full_pin,
            ..stale
        };
        let retired_xml = retired_site
            .get(tx, &manifest_url, None, StatusCode::OK)
            .await;
        assert_eq!(retired_xml.as_ref(), full_xml.as_slice());
        assert_eq!(
            retired_site.get(tx, &full_url, None, StatusCode::OK).await,
            downloaded
        );
        retired_site
            .get(tx, &diff_url, None, StatusCode::NOT_FOUND)
            .await;

        for path in [&manifest_url, &full_url, &diff_url] {
            let checked = AtomicBool::new(false);
            let live = LiveDirectory(Arc::new(move || {
                if checked.swap(true, Ordering::SeqCst) {
                    DirectoryPrincipal::Revoked
                } else {
                    active
                }
            }));
            site.get(tx, path, Some(live), StatusCode::NOT_FOUND).await;
        }
    })
    .await;
}

#[tokio::test]
async fn nspi_fallback_honors_the_exclusive_deadline_and_live_policy_revocation() {
    with_directory("ex13-fallback", async |tx, directory| {
        let scope = directory.scope;
        let active = DirectoryPrincipal::Active(scope);
        let (full, diff) = envelopes(scope);
        let (publication, xml) = manifest(scope, &full, Some(&diff));
        let base = words(&[32, 2, 0]);
        let cache = cached(scope, &base);
        let target = decoded_target();
        let current = CachedBook {
            revision: LATEST,
            bytes: &target,
            ..cache
        };
        let deadline = UNIX_EPOCH + Duration::from_secs(3600);
        let owner = directory.store;
        let mut book = OabFallback {
            owner,
            grant: active,
            publication: &publication,
            xml: &xml,
            cache: None,
            now: deadline - Duration::from_millis(1),
            diffs_until: Some(deadline),
        };
        let offline = |book: &OabFallback<'_>| directory.plan(active, Nspi::Unavailable(book));
        assert_eq!(directory.plan(active, Nspi::Denied), Err(Error::Denied));
        assert_eq!(offline(&book), Ok(DirectoryPlan::Full));
        book.cache = Some(OabCache { owner, book: cache });
        assert_eq!(offline(&book), Ok(DirectoryPlan::Incremental));
        let other = Scope {
            abp_id: scope.abp_id + 1,
            ..scope
        };
        assert_eq!(
            directory.plan(DirectoryPrincipal::Active(other), Nspi::Available),
            Err(Error::Denied)
        );
        let foreign_cache = OabCache {
            owner,
            book: CachedBook {
                scope: other,
                ..cache
            },
        };
        assert_eq!(
            offline(&OabFallback {
                cache: Some(foreign_cache),
                ..book
            }),
            Err(Error::Denied)
        );
        book.now = deadline;
        assert_eq!(offline(&book), Ok(DirectoryPlan::Full));
        book.now = deadline + Duration::from_millis(1);
        assert_eq!(offline(&book), Ok(DirectoryPlan::Full));
        book.diffs_until = None;
        book.now = UNIX_EPOCH;
        assert_eq!(offline(&book), Ok(DirectoryPlan::Full));
        book.cache = Some(OabCache {
            owner,
            book: current,
        });
        assert_eq!(offline(&book), Ok(DirectoryPlan::Current));
        book.cache.as_mut().unwrap().book.revision.seq = 4;
        assert_eq!(offline(&book), Err(Error::InvalidPublication));
        book.cache = Some(OabCache { owner, book: cache });
        assert_eq!(
            offline(&OabFallback {
                xml: &xml[1..],
                ..book
            }),
            Err(Error::InvalidPublication)
        );
        assert_eq!(
            offline(&OabFallback {
                grant: DirectoryPrincipal::Revoked,
                ..book
            }),
            Err(Error::Denied)
        );

        // Revoke between accepting QueryRows and encoding the response.
        let context = nspi::SessionContext::new(scope.tenant_id, "team", SESSION)
            .unwrap()
            .with_principal(active);
        let mut handle = nspi::SessionHandle::new(context);
        handle
            .parse_request(context, nspi::RequestType::Bind, &[0; 9])
            .unwrap();
        handle
            .encode_response(
                context,
                &setjoin_http_wire::mapi_http::Frame {
                    body: nspi::Response::Bind {
                        error_code: 0,
                        server_guid: [1; 16],
                    },
                    auxiliary: vec![],
                },
            )
            .unwrap();
        let query = [
            0, 0, 0, 0, 0, 0, // flags and optional fields
            1, 0, 0, 0, 0, // one row, default columns
            0, 0, 0, 0, // auxiliary size
        ];
        handle
            .parse_request(context, nspi::RequestType::QueryRows, &query)
            .unwrap();
        let mailbox = owner.mailbox.get();
        assert_eq!(resolve(tx, mailbox).await, active);
        let revoked = tx
            .query_one("SELECT address_book_policy_assign($1,1,NULL)", &[&mailbox])
            .await
            .unwrap();
        assert_eq!(revoked.get::<_, i64>(0), 2);
        let grant = resolve(tx, mailbox).await;
        assert_eq!(grant, DirectoryPrincipal::Revoked);
        assert_eq!(
            handle.encode_lookup(context.with_principal(grant), vec![], vec![], 0),
            Err(nspi::Error::InvalidSession),
        );
        assert_eq!(
            handle.encode_lookup(context, vec![], vec![], 0),
            Err(nspi::Error::InvalidSession),
            "a stale grant cannot revive the handle"
        );
        assert_eq!(directory.plan(grant, Nspi::Available), Err(Error::Denied));
        assert_eq!(
            directory.plan(grant, Nspi::Unavailable(&book)),
            Err(Error::Denied)
        );
    })
    .await;
}
