//! Exchange preflight through operation selection and mailbox admission (#1549, #1550).

use setjoin_authz::principals::TxFactory;
use setjoin_boot::gated_services_boot::{Bindings, Flags};
use setjoin_contracts::ids::{ActorId, MailboxId};
use setjoin_http_adapters::{
    exchange_protocol_router::ProtocolSurfaceFlags, mapi_nspi_oab_admission as mapi,
    oab_manifest_adapter::Publication,
};
use setjoin_http_wire::{
    ews_dispatch,
    exchange_gateway_dispatch_codec::{
        Binding, EasCommand, Error, Grant, Operation, Request, Service,
    },
    mapi_ics_sync_state::{CounterRange, SyncScope, SyncState, MAX_GLOBCNT},
    mapi_nspi::DirectoryPrincipal,
    mapi_rop::MAX_ROPS,
    oab_binpatch as oab,
    oab_manifest_verifier::CachedBook,
};
use setjoind::exchange_service_wiring::{ExchangeServiceWiring, HostBindings};
use sha2::{Digest, Sha256};
use std::time::{Duration, UNIX_EPOCH};

const HOST: HostBindings = HostBindings {
    https_ready: true,
    auth_authority: true,
    production_backend: true,
    policy_gate: true,
};
const SESSION: Binding = Binding {
    tenant_id: 11,
    company_id: 22,
    mailbox_id: 33,
    actor_id: 44,
    generation: 1,
};
const POLICY: oab::Scope = oab::Scope {
    tenant_id: SESSION.tenant_id,
    abp_id: 55,
};
const EWS: Request<'static> = Request {
    method: "POST",
    path: "/EWS/Exchange.asmx",
    query: None,
    body: br#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"
        xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages">
        <s:Body><m:GetItem/></s:Body></s:Envelope>"#,
};

fn bindings() -> Bindings {
    Bindings {
        http_enabled: true,
        request_pool_configured: true,
        tls_key_bound: true,
        ..Default::default()
    }
}

fn flags(protocols: &str) -> Flags<'_> {
    Flags {
        exchange_protocols: Some(protocols),
        allow_qualification_eas: Some("1"),
        allow_qualification_oab: Some("1"),
        ..Default::default()
    }
}

fn prepare(protocols: &str) -> ExchangeServiceWiring {
    ExchangeServiceWiring::prepare(flags(protocols), bindings(), HOST).unwrap()
}

fn grant(service: Service<'_>) -> Grant<'_> {
    Grant {
        binding: SESSION,
        service,
        revoked: false,
    }
}

#[test]
fn mixed_boot_is_atomic_and_selection_is_independent_of_order() {
    let live = Some(grant(Service::Ews));
    let off = ExchangeServiceWiring::prepare(Flags::default(), bindings(), HOST).unwrap();
    assert_eq!(off.protocols(), ProtocolSurfaceFlags::default());
    assert_eq!(off.dispatch(EWS, SESSION, live), Err(Error::Denied));

    let selection = "autodiscover,ews,eas,mapi_http,oab";
    let requested = flags(selection);
    for incomplete in [
        Flags {
            allow_qualification_eas: None,
            ..requested
        },
        Flags {
            allow_qualification_oab: Some("01"),
            ..requested
        },
        flags("ews,eas,oab,mapi_http,ews"),
    ] {
        assert!(ExchangeServiceWiring::prepare(incomplete, bindings(), HOST).is_err());
    }
    let unbound = HostBindings {
        policy_gate: false,
        ..HOST
    };
    assert_eq!(
        ExchangeServiceWiring::prepare(requested, bindings(), unbound),
        Err("incomplete Exchange HTTPS service bindings")
    );
    let all = prepare(selection);
    assert_eq!(all, prepare(" oab, mapi_http, eas, ews, autodiscover "));
    assert_eq!(
        all.protocols(),
        ProtocolSurfaceFlags {
            drive_git: false,
            ..ProtocolSurfaceFlags::ALL
        }
    );
    assert_eq!(
        all.dispatch(EWS, SESSION, live),
        Ok(Operation::Ews(ews_dispatch::Operation::GetItem))
    );
    assert_eq!(off.dispatch(EWS, SESSION, live), Err(Error::Denied));
}

#[test]
fn ews_rechecks_each_binding_before_parsing_the_complete_envelope() {
    let wiring = prepare("ews,eas");
    let live = grant(Service::Ews);
    let dispatch =
        |body: &[u8], current| wiring.dispatch(Request { body, ..EWS }, SESSION, current);
    let item = Ok(Operation::Ews(ews_dispatch::Operation::GetItem));
    assert_eq!(dispatch(EWS.body, Some(live)), item);

    let mut body = EWS.body.to_vec();
    body.resize(ews_dispatch::MAX_BODY_BYTES, b' ');
    assert_eq!(dispatch(&body, Some(live)), item);
    body.push(b' ');
    assert_eq!(dispatch(&body, Some(live)), Err(Error::InvalidRequest));
    for binding in [
        Binding {
            tenant_id: 12,
            ..SESSION
        },
        Binding {
            company_id: 23,
            ..SESSION
        },
        Binding {
            mailbox_id: 34,
            ..SESSION
        },
        Binding {
            actor_id: 45,
            ..SESSION
        },
        Binding {
            generation: u64::MAX,
            ..SESSION
        },
    ] {
        let changed = Some(Grant { binding, ..live });
        assert_eq!(dispatch(EWS.body, changed), Err(Error::Denied));
        assert_eq!(dispatch(&body, changed), Err(Error::Denied));
    }
    for missing in [
        None,
        Some(Grant {
            revoked: true,
            ..live
        }),
    ] {
        assert_eq!(dispatch(EWS.body, missing), Err(Error::Denied));
        assert_eq!(dispatch(&body, missing), Err(Error::Denied));
    }
    assert_eq!(
        dispatch(&EWS.body.repeat(2), Some(live)),
        Err(Error::InvalidRequest)
    );
    assert_eq!(dispatch(EWS.body, Some(live)), item);
}

#[test]
fn active_sync_negotiates_then_checks_the_entire_device_query_and_wbxml() {
    let wiring = prepare("ews,eas");
    let device = "D".repeat(32);
    let live = Some(grant(Service::Eas { device_id: &device }));
    let options = Request {
        path: "/Microsoft-Server-ActiveSync",
        method: "OPTIONS",
        query: None,
        body: &[],
    };
    assert_eq!(
        wiring.dispatch(options, SESSION, live),
        Ok(Operation::Eas(EasCommand::Options))
    );
    let ping = |query: &str, body: &[u8]| {
        wiring.dispatch(
            Request {
                method: "POST",
                query: Some(query),
                body,
                ..options
            },
            SESSION,
            live,
        )
    };
    let wbxml = [3, 1, 106, 0, 0, 13, 5];
    let query = format!("Cmd=Ping&DeviceId={device}");
    let mut exact = format!("{query}&User=");
    exact.push_str(&"x".repeat(4096 - exact.len()));
    for raw in [&query, &exact] {
        assert_eq!(ping(raw, &wbxml), Ok(Operation::Eas(EasCommand::Ping)));
    }
    assert_eq!(
        ping(&format!("{exact}x"), &wbxml),
        Err(Error::InvalidRequest)
    );
    assert_eq!(ping(&format!("{query}X"), &wbxml), Err(Error::Denied));
    assert_eq!(
        ping(&format!("{query}&%43md=Ping"), &wbxml),
        Err(Error::InvalidRequest)
    );
    assert_eq!(ping(&query, &wbxml.repeat(2)), Err(Error::InvalidRequest));
    assert_eq!(
        ping(&query.replace("Ping", "Sync"), &wbxml),
        Err(Error::InvalidRequest)
    );
    assert_eq!(wiring.dispatch(EWS, SESSION, live), Err(Error::Denied));
    assert_eq!(
        prepare("ews").dispatch(options, SESSION, live),
        Err(Error::Denied)
    );
}

#[test]
fn oab_checks_the_whole_publication_even_when_only_the_manifest_is_requested() {
    let wiring = prepare("oab");
    let full = oab::File {
        filename: "Team.lzx",
        seq: u32::MAX,
        ver: oab::VERSION,
        size: oab::MAX_FILE_BYTES,
        uncompressed_size: oab::MAX_FILE_BYTES,
        sha: oab::Digest::Sha256([1; 32]),
    };
    let patch = oab::File {
        filename: "Latest.binpatch",
        sha: oab::Digest::Sha256([2; 32]),
        ..full
    };
    let book = oab::Manifest {
        scope: POLICY,
        id: "team",
        dn: "/o=Team",
        name: "Team",
        full,
        diffs: &[patch],
    };
    let manifest = Request {
        method: "GET",
        path: "/OAB/oab.xml",
        query: None,
        body: &[],
    };
    let live = Some(grant(Service::Oab {
        abp_id: POLICY.abp_id,
        publication: &book,
    }));
    for (path, expected) in [
        (manifest.path, Operation::OabManifest),
        ("/OAB/Team.lzx", Operation::OabFull(full)),
        ("/OAB/Latest.binpatch", Operation::OabDiff(patch)),
    ] {
        let request = Request { path, ..manifest };
        assert_eq!(wiring.dispatch(request, SESSION, live), Ok(expected));
    }
    for path in ["/OAB/team.lzx", "/OAB/Latest.binpatch.old"] {
        assert_eq!(
            wiring.dispatch(Request { path, ..manifest }, SESSION, live),
            Err(Error::Denied)
        );
    }

    // Full and the latest patch exactly exhaust the aggregate download budget.
    let older = oab::File {
        filename: "Older.binpatch",
        seq: full.seq - 1,
        size: 48,
        uncompressed_size: 16,
        ..patch
    };
    let overflow = oab::Manifest {
        diffs: &[older, patch],
        ..book
    };
    let foreign = oab::Manifest {
        scope: oab::Scope {
            tenant_id: 12,
            ..POLICY
        },
        ..book
    };
    for (publication, abp_id) in [
        (&overflow, POLICY.abp_id),
        (&foreign, POLICY.abp_id),
        (&book, 56),
    ] {
        let current = Some(grant(Service::Oab {
            abp_id,
            publication,
        }));
        assert_eq!(
            wiring.dispatch(manifest, SESSION, current),
            Err(Error::Denied)
        );
    }
}

fn range(first: u64, last: u64) -> CounterRange {
    CounterRange {
        replica: [7; 16],
        first,
        last,
    }
}

#[tokio::test]
async fn store_sync_retries_the_entire_page_and_advances_only_after_delivery() {
    use mapi::{
        Error::{Denied, InvalidWatermark, ResetRequired},
        StoreAccess, Stream, Watermark,
    };

    let (store, bound, live) = mailbox().await;
    let current = mapi::Admission {
        bound: &bound,
        live: Some(&live),
    };
    let revoked = mapi::Admission {
        bound: &bound,
        live: None,
    };
    let wiring = prepare("mapi_http");
    assert_eq!(
        wiring.admit_store(&current, store, StoreAccess::Read),
        Ok(())
    );
    assert_eq!(
        wiring.admit_store(&revoked, store, StoreAccess::Read),
        Err(Denied)
    );
    assert_eq!(
        prepare("oab").admit_store(&current, store, StoreAccess::Read),
        Err(Denied)
    );
    for other in [
        mapi::StoreScope {
            tenant_id: 12,
            ..store
        },
        mapi::StoreScope {
            company_id: 23,
            ..store
        },
        mapi::StoreScope {
            mailbox: MailboxId::new(34).unwrap(),
            ..store
        },
    ] {
        assert_eq!(
            wiring.admit_store(&current, other, StoreAccess::Read),
            Err(Denied)
        );
    }
    let scope = SyncScope {
        tenant_id: store.tenant_id,
        mailbox_id: store.mailbox.get(),
        folder_id: 66,
    };
    let stream = Stream {
        store,
        actor: ActorId::new(SESSION.actor_id).unwrap(),
        folder_id: scope.folder_id,
        configuration_id: 77,
    };
    let saved = SyncState::new(scope, &[range(1, 1)], &[range(1, 2)], &[]).unwrap();
    let floor = Watermark {
        stream,
        state: &saved,
    };
    let bytes = saved.checkpoint().unwrap();
    let limit = MAX_ROPS as u64;
    // One removal and limit - 1 additions share the ID budget. Changes have their own.
    let snapshot =
        |cn, id| SyncState::new(scope, &[range(1, cn)], &[range(2, id)], &[range(1, 1)]).unwrap();
    let next = snapshot(limit + 1, limit + 1);
    let page = Watermark {
        stream,
        state: &next,
    };
    let preview = || wiring.admit_ics(&current, floor, &bytes, page, true);
    let delta = preview().unwrap().unwrap();
    assert_eq!(delta.unseen_changes.ranges(), &[range(2, limit + 1)]);
    assert_eq!(delta.added_ids.ranges(), &[range(3, limit + 1)]);
    assert_eq!(delta.removed_ids.ranges(), &[range(1, 1)]);

    for oversized in [
        snapshot(limit + 2, limit + 1),
        snapshot(limit + 1, limit + 2),
        snapshot(MAX_GLOBCNT, 2),
    ] {
        let excess = Watermark {
            stream,
            state: &oversized,
        };
        assert_eq!(
            wiring.admit_ics(&current, floor, &bytes, excess, true),
            Err(InvalidWatermark)
        );
    }
    let switched = Watermark {
        stream: Stream {
            configuration_id: 78,
            ..stream
        },
        ..page
    };
    assert_eq!(
        wiring.admit_ics(&current, floor, &bytes, switched, true),
        Err(Denied)
    );
    let short = &bytes[..bytes.len() - 1];
    assert_eq!(
        wiring.admit_ics(&current, floor, short, page, true),
        Err(ResetRequired)
    );
    assert_eq!(
        wiring.admit_ics(&revoked, floor, short, page, true),
        Err(Denied)
    );
    assert_eq!(
        wiring.admit_ics(&revoked, floor, &bytes, page, true),
        Err(Denied)
    );
    assert_eq!(
        prepare("oab").admit_ics(&current, floor, &bytes, page, true),
        Err(Denied)
    );
    assert_eq!(saved.checkpoint().unwrap(), bytes);
    assert_eq!(preview(), Ok(Some(delta)));

    // Once delivered, the host retains the successor as its independent floor.
    let delivered = next.checkpoint().unwrap();
    assert_eq!(
        wiring.admit_ics(&current, page, &bytes, page, false),
        Err(InvalidWatermark)
    );
    assert_eq!(
        wiring.admit_ics(&current, page, &delivered, page, false),
        Ok(None)
    );
    assert_eq!(
        wiring.admit_ics(&current, page, &delivered, page, true),
        Err(InvalidWatermark)
    );
}

#[tokio::test]
async fn directory_outage_respects_the_exclusive_patch_deadline_and_live_authority() {
    use mapi::{
        DirectoryPlan,
        Error::{Denied, InvalidPublication},
        Nspi, OabCache, OabFallback,
    };

    let (store, bound, live) = mailbox().await;
    let current = mapi::Admission {
        bound: &bound,
        live: Some(&live),
    };
    let revoked = mapi::Admission {
        bound: &bound,
        live: None,
    };
    let wiring = prepare("mapi_http,oab");
    let active = DirectoryPrincipal::Active(POLICY);
    assert_eq!(
        wiring.admit_directory(&current, store, active, Nspi::Available),
        Ok(DirectoryPlan::Nspi)
    );
    assert_eq!(
        wiring.admit_directory(&current, store, active, Nspi::Denied),
        Err(Denied)
    );

    let xml = br#"<OAB><OAL id="team" dn="/o=Team" name="Team">
        <Full seq="8" ver="32" size="128" uncompressedsize="16"
        SHA="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">Team.lzx</Full>
        <Diff seq="8" ver="32" size="48" uncompressedsize="16"
        SHA="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb">Latest.binpatch</Diff>
        </OAL></OAB>"#;
    let publication = Publication {
        scope: POLICY,
        sha256: Sha256::digest(xml).into(),
    };
    let deadline = UNIX_EPOCH + Duration::from_secs(3600);
    let mut book = OabFallback {
        owner: store,
        grant: active,
        publication: &publication,
        xml,
        cache: Some(OabCache {
            owner: store,
            book: CachedBook {
                scope: POLICY,
                oal_id: "team",
                revision: oab::Revision {
                    seq: 7,
                    size: 16,
                    crc: 1,
                },
                bytes: &[1; 16],
            },
        }),
        now: deadline - Duration::from_secs(1),
        diffs_until: Some(deadline),
    };
    let offline = |fallback: &OabFallback<'_>| {
        wiring.admit_directory(&current, store, active, Nspi::Unavailable(fallback))
    };
    for partial in [prepare("mapi_http"), prepare("oab")] {
        assert_eq!(
            partial.admit_directory(&current, store, active, Nspi::Unavailable(&book)),
            Err(Denied)
        );
    }
    assert_eq!(offline(&book), Ok(DirectoryPlan::Incremental));
    book.now = deadline;
    assert_eq!(offline(&book), Ok(DirectoryPlan::Full));
    assert_eq!(
        offline(&OabFallback {
            xml: &xml[..xml.len() - 1],
            ..book
        }),
        Err(InvalidPublication)
    );
    let other = mapi::StoreScope {
        tenant_id: 12,
        ..store
    };
    assert_eq!(
        offline(&OabFallback {
            owner: other,
            ..book
        }),
        Err(Denied)
    );
    book.cache.as_mut().unwrap().book.revision.seq = 8;
    assert_eq!(offline(&book), Ok(DirectoryPlan::Current));
    book.cache.as_mut().unwrap().book.revision.seq = 9;
    assert_eq!(offline(&book), Err(InvalidPublication));

    // Neither expired patches nor an invalid publication can mask revoked access.
    assert_eq!(
        wiring.admit_directory(&revoked, store, active, Nspi::Unavailable(&book)),
        Err(Denied)
    );
    assert_eq!(
        wiring.admit_directory(
            &current,
            store,
            DirectoryPrincipal::Revoked,
            Nspi::Unavailable(&book)
        ),
        Err(Denied)
    );
    book.grant = DirectoryPrincipal::Revoked;
    assert_eq!(offline(&book), Err(Denied));
}

// Obtain a sealed principal through the same two read transactions as the gateway.
// The local peer supplies one enabled owner and no group memberships.
async fn mailbox() -> (mapi::StoreScope, mapi::Binding, mapi::Binding) {
    use tokio::net::TcpListener;

    let listener = TcpListener::bind(("localhost", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let dsn = format!("host=localhost port={port} user=fixture sslmode=disable");
    let factory = TxFactory::new(setjoin_pg::AppPool::from_dsn(&dsn, 1).unwrap());
    let actor = ActorId::new(SESSION.actor_id).unwrap();
    let store = mapi::StoreScope {
        tenant_id: SESSION.tenant_id,
        company_id: SESSION.company_id,
        mailbox: MailboxId::new(SESSION.mailbox_id).unwrap(),
    };
    let mint =
        factory.mint_capability_mailbox(actor, store.mailbox, "owner@example.test", "localhost");
    let principal = tokio::time::timeout(Duration::from_secs(5), async {
        let (principal, ()) = tokio::join!(mint, serve_owner(listener));
        principal.unwrap()
    })
    .await
    .unwrap();
    let bind = || mapi::Binding::new(&principal, store, [1; 16], POLICY.abp_id).unwrap();
    (store, bind(), bind())
}

async fn serve_owner(listener: tokio::net::TcpListener) {
    use bytes::BufMut;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn frame(out: &mut Vec<u8>, tag: u8, payload: &[u8]) {
        out.push(tag);
        out.put_u32(u32::try_from(payload.len() + 4).unwrap());
        out.extend_from_slice(payload);
    }

    fn owner_row(out: &mut Vec<u8>) {
        let mut columns = Vec::new();
        columns.put_u16(2);
        for (name, oid, width) in [("user_id", 20, 8), ("enabled", 16, 1)] {
            columns.extend_from_slice(name.as_bytes());
            columns.extend_from_slice(&[0; 7]); // Terminator, table and column IDs.
            columns.put_u32(oid);
            columns.put_u16(width);
            columns.put_i32(-1);
            columns.put_u16(1); // Binary format.
        }
        frame(out, b'T', &columns);
        let mut row = Vec::new();
        row.put_u16(2);
        row.put_u32(8);
        row.put_i64(SESSION.actor_id);
        row.put_u32(1);
        row.push(1);
        frame(out, b'D', &row);
    }

    async fn read_payload(socket: &mut tokio::net::TcpStream) -> Vec<u8> {
        let len = socket.read_u32().await.unwrap();
        assert!((4..=65_536).contains(&len));
        let mut payload = vec![0; len as usize - 4];
        socket.read_exact(&mut payload).await.unwrap();
        payload
    }

    let (mut socket, _) = listener.accept().await.unwrap();
    let _startup = read_payload(&mut socket).await;
    let mut out = Vec::new();
    frame(&mut out, b'R', &[0; 4]);
    frame(&mut out, b'Z', b"I");
    socket.write_all(&out).await.unwrap();

    let mut commits = 0;
    let mut owner = false;
    while commits < 2 {
        let tag = socket.read_u8().await.unwrap();
        let payload = read_payload(&mut socket).await;
        out.clear();
        match tag {
            b'Q' if payload == b"COMMIT\0" => {
                commits += 1;
                frame(&mut out, b'C', b"COMMIT\0");
                frame(&mut out, b'Z', b"I");
            }
            b'Q' => {
                frame(&mut out, b'C', b"BEGIN\0");
                frame(&mut out, b'Z', b"T");
            }
            b'P' => {
                owner =
                    String::from_utf8_lossy(&payload).contains("mailbox_lifecycle_access_allowed");
                continue;
            }
            b'B' | b'D' | b'E' => continue,
            b'S' => {
                frame(&mut out, b'1', b"");
                frame(&mut out, b'2', b"");
                if owner {
                    owner_row(&mut out);
                    frame(&mut out, b'C', b"SELECT 1\0");
                } else {
                    frame(&mut out, b'n', b"");
                    frame(&mut out, b'C', b"SELECT 0\0");
                }
                frame(&mut out, b'Z', b"T");
            }
            _ => panic!("unexpected fixture message {tag}"),
        }
        socket.write_all(&out).await.unwrap();
    }
}
