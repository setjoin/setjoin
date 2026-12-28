//! Exchange gateway routing across successive requests and changes in live authority.

use setjoin_http_wire::exchange_gateway_dispatch_codec::{
    classify, dispatch, Binding, EasCommand, Endpoint, Error, Grant, Operation, Request, Service,
};
use setjoin_http_wire::{ews_dispatch, oab_binpatch as oab};

const AUTH: Binding = Binding {
    tenant_id: 11,
    company_id: 22,
    mailbox_id: 33,
    actor_id: 44,
    generation: 5,
};

fn grant(service: Service<'_>) -> Grant<'_> {
    Grant {
        binding: AUTH,
        revoked: false,
        service,
    }
}

fn soap(operation: &str) -> String {
    format!(
        "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
         xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
         xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
         <s:Body>{operation}</s:Body></s:Envelope>"
    )
}

fn ews(body: &[u8]) -> Request<'_> {
    Request {
        method: "POST",
        path: "/ews/Exchange.asmx",
        query: None,
        body,
    }
}

#[test]
fn ews_find_then_fetch_stays_in_the_authenticated_mailbox() {
    let live = Some(grant(Service::Ews));
    let find = soap(
        "<m:FindItem Traversal='Shallow'>\
         <m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>\
         <m:ParentFolderIds><t:DistinguishedFolderId Id='inbox'/></m:ParentFolderIds>\
         </m:FindItem>",
    );
    let get = soap(
        "<m:GetItem><m:ItemShape><t:BaseShape>Default</t:BaseShape></m:ItemShape>\
         <m:ItemIds><t:ItemId Id='item42'/></m:ItemIds></m:GetItem>",
    );
    assert_eq!(classify(ews(find.as_bytes()).path), Ok(Endpoint::Ews));
    assert_eq!(
        dispatch(ews(find.as_bytes()), AUTH, live),
        Ok(Operation::Ews(ews_dispatch::Operation::FindItem))
    );
    let fetch = ews(get.as_bytes());
    let expected = Ok(Operation::Ews(ews_dispatch::Operation::GetItem));
    assert_eq!(dispatch(fetch, AUTH, live), expected);
    for other in [
        Binding {
            tenant_id: 12,
            ..AUTH
        },
        Binding {
            company_id: 23,
            ..AUTH
        },
        Binding {
            mailbox_id: 34,
            ..AUTH
        },
        Binding {
            actor_id: 45,
            ..AUTH
        },
    ] {
        assert_eq!(dispatch(fetch, other, live), Err(Error::Denied));
    }
    let redirect = get.replace("<t:ItemId ", "<t:ItemId MailboxId='34' ");
    assert_eq!(
        dispatch(ews(redirect.as_bytes()), AUTH, live),
        Err(Error::Denied)
    );
    assert_eq!(dispatch(fetch, AUTH, live), expected);
}

#[test]
fn ews_requires_one_complete_envelope_within_the_byte_limit() {
    let route = |body: &[u8]| dispatch(ews(body), AUTH, Some(grant(Service::Ews)));
    let mut body = soap("<m:GetFolder/>").into_bytes();
    let expected = Ok(Operation::Ews(ews_dispatch::Operation::GetFolder));
    assert_eq!(route(&body), expected);
    assert_eq!(route(&body[..body.len() - 1]), Err(Error::InvalidRequest));
    assert_eq!(route(&body.repeat(2)), Err(Error::InvalidRequest));

    body.resize(ews_dispatch::MAX_BODY_BYTES, b' ');
    assert_eq!(route(&body), expected);
    body.push(b' ');
    assert_eq!(route(&body), Err(Error::InvalidRequest));
}

const OPTIONS: Request<'static> = Request {
    method: "OPTIONS",
    path: "/Microsoft-Server-ActiveSync",
    query: None,
    body: &[],
};
const PHONE: Service<'static> = Service::Eas {
    device_id: "Phone7",
};
const FOLDERS: Request<'static> = Request {
    method: "POST",
    query: Some("Cmd=FolderSync&DeviceId=Phone7&DeviceType=Phone"),
    // FolderHierarchy page, FolderSync with initial SyncKey 0.
    body: b"\x03\x01\x6a\0\0\x07\x56\x52\x030\0\x01\x01",
    ..OPTIONS
};
const SYNC: Request<'static> = Request {
    query: Some("Cmd=Sync&DeviceId=Phone7&DeviceType=Phone"),
    // AirSync page, one collection with SyncKey 0 and CollectionId inbox.
    body: b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x030\0\x01\x52\x03inbox\0\x01\x01\x01\x01",
    ..FOLDERS
};

#[test]
fn active_sync_discovery_and_sync_recheck_the_device_and_command_each_time() {
    let route = |request| dispatch(request, AUTH, Some(grant(PHONE)));
    assert_eq!(classify(OPTIONS.path), Ok(Endpoint::Eas));
    assert_eq!(route(OPTIONS), Ok(Operation::Eas(EasCommand::Options)));
    assert_eq!(route(FOLDERS), Ok(Operation::Eas(EasCommand::FolderSync)));
    let expected = Ok(Operation::Eas(EasCommand::Sync));
    assert_eq!(route(SYNC), expected);
    assert_eq!(
        dispatch(SYNC, AUTH, Some(grant(Service::Ews))),
        Err(Error::Denied)
    );
    assert_eq!(
        route(Request {
            body: FOLDERS.body,
            ..SYNC
        }),
        Err(Error::InvalidRequest)
    );
    for (query, error) in [
        ("Cmd=Sync&DeviceId=Phone8", Error::Denied),
        (
            "Cmd=Sync&DeviceId=Phone7&%44eviceId=Phone7",
            Error::InvalidRequest,
        ),
        ("Cmd=Sync&DeviceId=Phone7&User=%", Error::InvalidRequest),
    ] {
        assert_eq!(
            route(Request {
                query: Some(query),
                ..SYNC
            }),
            Err(error)
        );
    }
    let reordered = Request {
        query: Some("DeviceType=Phone&DeviceId=Phone%37&Cmd=S%79nc"),
        ..SYNC
    };
    assert_eq!(route(reordered), expected);
    assert_eq!(route(SYNC), expected);
}

#[test]
fn revoked_expired_and_stale_grants_take_precedence_over_routing_errors() {
    let live = grant(PHONE);
    let renewed = Binding {
        generation: AUTH.generation + 1,
        ..AUTH
    };
    let rotated = Grant {
        binding: renewed,
        ..live
    };
    let revoked = Grant {
        revoked: true,
        ..live
    };
    let expected = Ok(Operation::Eas(EasCommand::Sync));
    for (request, current) in [
        (SYNC, expected),
        (
            Request {
                path: "/missing",
                ..SYNC
            },
            Err(Error::UnknownEndpoint),
        ),
        (Request { body: &[], ..SYNC }, Err(Error::InvalidRequest)),
        (
            Request {
                query: Some("Cmd=Unknown&DeviceId=Phone7"),
                ..SYNC
            },
            Err(Error::UnsupportedOperation),
        ),
    ] {
        assert_eq!(dispatch(request, AUTH, Some(live)), current);
        // The host withholds the live grant on expiry. The codec has no clock.
        for unavailable in [Some(revoked), None, Some(rotated)] {
            assert_eq!(dispatch(request, AUTH, unavailable), Err(Error::Denied));
        }
    }
    assert_eq!(dispatch(SYNC, renewed, Some(rotated)), expected);
}

#[test]
fn active_sync_never_accepts_partial_or_concatenated_frames() {
    let route = |body: &[u8]| dispatch(Request { body, ..SYNC }, AUTH, Some(grant(PHONE)));
    assert_eq!(route(SYNC.body), Ok(Operation::Eas(EasCommand::Sync)));
    for end in 0..SYNC.body.len() {
        assert_eq!(
            route(&SYNC.body[..end]),
            Err(Error::InvalidRequest),
            "prefix {end}"
        );
    }
    assert_eq!(
        route(&[SYNC.body, FOLDERS.body].concat()),
        Err(Error::InvalidRequest)
    );
    // A string table length of 2^32 would wrap to zero if narrowed unchecked.
    let mut overflow = b"\x03\x01\x6a\x90\x80\x80\x80\x00".to_vec();
    overflow.extend_from_slice(&SYNC.body[4..]);
    assert_eq!(route(&overflow), Err(Error::InvalidRequest));
}

#[test]
fn active_sync_bounds_raw_query_and_device_without_matching_a_prefix() {
    fn route<'a>(query: &str, device_id: &'a str) -> Result<Operation<'a>, Error> {
        dispatch(
            Request {
                query: Some(query),
                ..SYNC
            },
            AUTH,
            Some(grant(Service::Eas { device_id })),
        )
    }

    let device = "A".repeat(32);
    let mut query = format!("Cmd=S%79nc&DeviceId={device}&User=");
    query.push_str(&"u".repeat(4096 - query.len()));
    assert_eq!(route(&query, &device), Ok(Operation::Eas(EasCommand::Sync)));
    query.push('u');
    assert_eq!(route(&query, &device), Err(Error::InvalidRequest));

    let longer = format!("{device}B");
    let query = format!("Cmd=Sync&DeviceId={longer}");
    assert_eq!(route(&query, &device), Err(Error::Denied));
    assert_eq!(route(&query, &longer), Err(Error::Denied));
}

const FULL: oab::File<'static> = oab::File {
    filename: "Team8.lzx",
    seq: 8,
    ver: oab::VERSION,
    size: 512,
    uncompressed_size: 1024,
    sha: oab::Digest::Sha256([8; 32]),
};
const PATCHES: [oab::File<'static>; 2] = [
    oab::File {
        filename: "Team7.binpatch",
        seq: 7,
        size: 96,
        sha: oab::Digest::Sha256([7; 32]),
        ..FULL
    },
    oab::File {
        filename: "Team8.binpatch",
        size: 64,
        sha: oab::Digest::Sha256([9; 32]),
        ..FULL
    },
];
const BOOK: oab::Manifest<'static> = oab::Manifest {
    scope: oab::Scope {
        tenant_id: AUTH.tenant_id,
        abp_id: 17,
    },
    id: "team",
    dn: "/o=Team",
    name: "Team",
    full: FULL,
    diffs: &PATCHES,
};

fn download<'a>(path: &str, publication: &'a oab::Manifest<'a>) -> Result<Operation<'a>, Error> {
    let request = Request {
        method: "GET",
        path,
        query: None,
        body: &[],
    };
    let service = Service::Oab {
        abp_id: 17,
        publication,
    };
    dispatch(request, AUTH, Some(grant(service)))
}

#[test]
fn oab_rechecks_publication_scope_for_every_download_after_discovery() {
    let foreign = oab::Manifest {
        scope: oab::Scope {
            tenant_id: 12,
            ..BOOK.scope
        },
        ..BOOK
    };
    let other_policy = oab::Manifest {
        scope: oab::Scope {
            abp_id: 18,
            ..BOOK.scope
        },
        ..BOOK
    };
    for (path, expected) in [
        ("/OAB/oab.xml", Operation::OabManifest),
        ("/oab/Team8.lzx", Operation::OabFull(FULL)),
        ("/OAB/Team7.binpatch", Operation::OabDiff(PATCHES[0])),
        ("/OAB/Team8.binpatch", Operation::OabDiff(PATCHES[1])),
    ] {
        assert_eq!(download(path, &BOOK), Ok(expected));
        assert_eq!(download(path, &foreign), Err(Error::Denied));
        assert_eq!(download(path, &other_policy), Err(Error::Denied));
        assert_eq!(download(path, &BOOK), Ok(expected));
    }
    assert_eq!(download("/OAB/team8.lzx", &BOOK), Err(Error::Denied));
    assert_eq!(download("/OAB/Team9.binpatch", &BOOK), Err(Error::Denied));
}

#[test]
fn oab_keeps_the_entire_published_basename_and_rejects_overlong_paths() {
    let name = format!("{}.lzx", "A".repeat(251));
    let full = oab::File {
        filename: &name,
        ..FULL
    };
    let book = oab::Manifest { full, ..BOOK };
    let mut path = format!("/oAb/{name}");
    assert_eq!(classify(&path), Ok(Endpoint::Oab(&name)));
    let selected = download(&path, &book);
    path.push('x');
    assert_eq!(classify(&path), Err(Error::UnknownEndpoint));
    assert_eq!(download(&path, &book), Err(Error::UnknownEndpoint));
    drop(path);
    // The operation borrows the publication even after the request is gone.
    assert_eq!(selected, Ok(Operation::OabFull(full)));
}

#[test]
fn oab_rejects_the_whole_publication_if_the_last_patch_exceeds_the_budget() {
    let mut patches = PATCHES;
    let full = oab::File {
        size: oab::MAX_FILE_BYTES,
        ..FULL
    };
    // Full and both patches together consume exactly the 256 MiB download budget.
    patches[0].size = oab::MAX_FILE_BYTES - patches[1].size;
    let book = oab::Manifest {
        full,
        diffs: &patches,
        ..BOOK
    };
    assert_eq!(download("/OAB/oab.xml", &book), Ok(Operation::OabManifest));
    assert_eq!(
        download("/OAB/Team8.binpatch", &book),
        Ok(Operation::OabDiff(patches[1]))
    );

    for size in [PATCHES[1].size + 1, u32::MAX] {
        patches[1].size = size;
        let over = oab::Manifest {
            full,
            diffs: &patches,
            ..BOOK
        };
        for path in ["/OAB/oab.xml", "/OAB/Team8.lzx", "/OAB/Team7.binpatch"] {
            assert_eq!(
                download(path, &over),
                Err(Error::Denied),
                "{path} at {size}"
            );
        }
    }
}
