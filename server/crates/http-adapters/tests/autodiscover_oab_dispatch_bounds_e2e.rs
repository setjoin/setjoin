//! #1558 through the opt-in dispatcher, including the scoped OAB routes.

use std::net::{IpAddr, Ipv4Addr};
use std::panic::{resume_unwind, AssertUnwindSafe};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::SystemTime;

use bytes::Bytes;
use futures_util::{stream, FutureExt};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::{body::Frame, header, Request, Response, StatusCode};
use serde_json::{json, Value};
use setjoin_authz::principals::MailboxPrincipal;
use setjoin_conformance::{fixture, harness};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{ActorId, Generation, MailboxId},
};
use setjoin_http_adapters::{
    autodiscover_oab_dispatch::{AutodiscoverOabService, MailboxSettings, PublishedBook},
    autodiscover_scp_adapter as scp, autodiscover_srv_adapter as srv,
    oab_manifest_adapter::{LiveDirectory, Publication},
    Body, ClientIdentity, RequestContext,
};
use setjoin_http_wire::{
    autodiscover::{Endpoints, Settings, MAX_BODY_BYTES},
    autodiscover_conformance::MAX_JSON_BYTES,
    autodiscover_mobile_config as profile,
    autodiscover_scp_plan::Scp,
    autodiscover_srv_lookup::SrvRecord,
    mapi_nspi::DirectoryPrincipal,
    oab_binpatch::Scope,
    oab_manifest_verifier::{BinPatch, CachedBook, MAX_MANIFEST_BYTES},
};
use setjoin_mailboxes::oab_v4::{apply_diff, generate_revision, AddressList, Download};
use sha2::{Digest, Sha256};

const SERVICE: AutodiscoverOabService = AutodiscoverOabService { enabled: true };
const REQUEST_ID: &str = "discovery-bounds";
const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const CONTEXT: RequestContext = RequestContext {
    identity: ClientIdentity {
        client_ip: PUBLIC,
        proto: "https",
    },
};
const EMAIL: &str = "alex@example.org";
const JSON: &str = "application/json";
const ADDRESS: &str = r#"{"email":"alex@EXAMPLE.ORG"}"#;
const POX: &str = "<Autodiscover><Request><EMailAddress>alex@example.org</EMailAddress>\
    <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a\
    </AcceptableResponseSchema></Request></Autodiscover>";
const SCP: &str = "/Autodiscover/scp";
const SRV: &str = "/Autodiscover/srv";
const MOBILE: &str = "/Autodiscover/mobileconfig";
const VERIFY: &str = "/OAB/manifest/verify";
const PRIMARY: &str = "https://mail.example.org/autodiscover/autodiscover.xml";
const BACKUP: &str = "https://backup.example.org/autodiscover/autodiscover.xml";
const ABP: i64 = 7;

struct Mailbox {
    principal: MailboxPrincipal,
    scope: Scope,
}

async fn with_mailbox(label: &str, check: impl AsyncFnOnce(&Mailbox)) {
    let db = harness::Db::for_case(label).expect("disposable conformance database required");
    let tx = harness::request_tx(db.app_dsn(), 2).unwrap();
    let owner = db.connect().await.unwrap();
    let account = fixture::account(&owner, label).await.unwrap();
    let result = AssertUnwindSafe(async {
        // Use a synthetic public mail alias for discovery. The fixture's
        // reserved .test suffix is deliberately ineligible for SRV lookup.
        let principal = tx
            .mint_capability_mailbox(
                ActorId::new(account.user).unwrap(),
                MailboxId::new(account.mailbox).unwrap(),
                EMAIL,
                &PUBLIC.to_string(),
            )
            .await
            .unwrap();
        check(&Mailbox {
            principal,
            scope: Scope {
                tenant_id: account.domain,
                abp_id: ABP,
            },
        })
        .await;
    })
    .catch_unwind()
    .await;
    fixture::remove(&owner, &account).await.unwrap();
    if let Err(panic) = result {
        resume_unwind(panic);
    }
}

impl Mailbox {
    fn settings(&self) -> MailboxSettings<'_> {
        let endpoints = Endpoints {
            server: "mail.example.org",
            ews_url: "https://mail.example.org/EWS/Exchange.asmx",
            oab_url: "https://mail.example.org/OAB/",
            mapi_mail_store_url: "https://mail.example.org/mapi/emsmdb/",
            mapi_address_book_url: "https://mail.example.org/mapi/nspi/",
        };
        const MAIL: SrvRecord<'static> = SrvRecord {
            owner: "_autodiscover._tcp.example.org",
            priority: 1,
            weight: 1,
            port: 443,
            target: "mail.example.org",
        };
        let tenant_id = self.scope.tenant_id;
        MailboxSettings {
            scope: scp::Scope {
                mailbox: self.principal.mailbox(),
                tenant_id,
                email: EMAIL,
                site: Some("West"),
            },
            discovery: Settings {
                email: EMAIL,
                display_name: "Alex",
                internal: endpoints,
                external: endpoints,
            },
            scp: Some(scp::Snapshot {
                tenant_id,
                root: "forest",
                allowed_hosts: &["mail.example.org", "backup.example.org"],
                records: &[
                    Scp {
                        directory: "forest",
                        keywords: &[],
                        endpoint: Some(BACKUP),
                    },
                    Scp {
                        directory: "forest",
                        keywords: &["Site=West"],
                        endpoint: Some(PRIMARY),
                    },
                ],
            }),
            srv: Some(srv::Snapshot {
                tenant_id,
                records: &[
                    SrvRecord {
                        target: "backup.example.org",
                        priority: 2,
                        ..MAIL
                    },
                    MAIL,
                ],
                approved_targets: &[],
                addresses: &|_| &[PUBLIC],
            }),
            mobile: Some(profile::Settings {
                profile_uuid: 1,
                account_uuid: 2,
                email: EMAIL,
                display_name: "Alex",
                account: profile::Account::ActiveSync {
                    url: "https://mail.example.org/Microsoft-Server-ActiveSync",
                },
            }),
            abp_id: Some(ABP),
            book: None,
            manifest: None,
        }
    }

    async fn send(
        &self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        settings: MailboxSettings<'_>,
    ) -> Response<Body> {
        SERVICE
            .handle(
                request,
                Some(&self.principal),
                &CONTEXT,
                REQUEST_ID,
                |principal| {
                    assert_eq!(principal, &self.principal);
                    Some(settings)
                },
            )
            .await
    }
}

fn get(path: &str) -> Request<Full<Bytes>> {
    Request::get(path).body(Full::new(Bytes::new())).unwrap()
}

fn post(path: &str, mime: &str, body: impl Into<Bytes>) -> Request<Full<Bytes>> {
    Request::post(path)
        .header(header::HOST, "other.example.net")
        .header(header::CONTENT_TYPE, mime)
        .body(Full::new(body.into()))
        .unwrap()
}

async fn empty(reply: Response<Body>, status: StatusCode) {
    assert_eq!(reply.status(), status);
    let headers = reply.headers();
    assert!(headers[header::CACHE_CONTROL]
        .to_str()
        .unwrap()
        .contains("no-store"));
    for name in [
        header::ALLOW,
        header::ETAG,
        header::LOCATION,
        header::CONTENT_TYPE,
    ] {
        assert!(!headers.contains_key(name));
    }
    assert_eq!(
        headers.contains_key(header::WWW_AUTHENTICATE),
        status == StatusCode::UNAUTHORIZED
    );
    assert!(reply
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .is_empty());
}

async fn success(reply: Response<Body>, mime: &str) -> Bytes {
    assert_eq!(reply.status(), StatusCode::OK);
    assert_eq!(reply.headers()[header::CONTENT_TYPE], mime);
    assert!(!reply.headers().contains_key(header::LOCATION));
    let (parts, body) = reply.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    if mime == JSON || mime == profile::CONTENT_TYPE {
        assert_eq!(parts.headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(parts.headers["x-request-id"], REQUEST_ID);
    } else {
        assert_eq!(parts.headers[header::CACHE_CONTROL], "private, no-store");
        assert_eq!(
            parts.headers[header::ETAG],
            format!("\"{:x}\"", Sha256::digest(&bytes))
        );
    }
    bytes
}

#[tokio::test]
async fn scoped_path_bounds_decide_route_ownership_before_challenge() {
    let longest = "x".repeat(255);
    let max = i64::MAX;
    for (leaf, owned) in [
        (format!("{max}/{max}/{longest}"), true),
        (format!("1/7/{longest}x"), false),
        ("9223372036854775808/7/oab.xml".into(), false),
        ("1/9223372036854775808/oab.xml".into(), false),
        ("01/7/oab.xml".into(), false),
        ("1/0/oab.xml".into(), false),
        ("1/7/%2e%2e%2ffull.lzx".into(), false),
        ("1/7/sub/full.lzx".into(), false),
    ] {
        let request = get(&format!("/OAB/{leaf}"));
        let reply = SERVICE
            .handle(request, None, &CONTEXT, REQUEST_ID, |_| {
                panic!("anonymous request resolved a mailbox")
            })
            .await;
        if owned {
            assert_eq!(reply.headers()[header::WWW_AUTHENTICATE], "NTLM");
            empty(reply, StatusCode::UNAUTHORIZED).await;
        } else {
            empty(reply, StatusCode::NOT_FOUND).await;
        }
    }
}

#[tokio::test]
async fn stale_authority_precedes_resolution_and_body_reads() {
    with_mailbox("stalediscovery", async |user| {
        let current = AuthorityKey {
            actor: user.principal.actor(),
            scope: ResourceScope::Mailbox(user.principal.mailbox()),
            generation: user.principal.generation(),
        };
        let mut accepted = post(MOBILE, JSON, "{}");
        accepted.extensions_mut().insert(current);
        let profile = success(
            user.send(accepted, user.settings()).await,
            profile::CONTENT_TYPE,
        )
        .await;
        assert!(!profile.is_empty());
        for path in [
            SCP,
            SRV,
            MOBILE,
            VERIFY,
            "/OAB/full.lzx",
            "/Autodiscover/Autodiscover.xml",
        ] {
            let unread = stream::poll_fn::<Result<Frame<Bytes>, ()>, _>(|_| panic!("body read"));
            let mut request = post(path, JSON, "{}").map(|_| StreamBody::new(unread));
            request.extensions_mut().insert(AuthorityKey {
                generation: Generation(current.generation.0 + 1),
                ..current
            });
            let reply = SERVICE
                .handle(request, Some(&user.principal), &CONTEXT, REQUEST_ID, |_| {
                    panic!("stale request resolved settings for {path}")
                })
                .await;
            empty(reply, StatusCode::NOT_FOUND).await;
        }
    })
    .await;
}

#[tokio::test]
async fn discovery_ranks_trusted_fallbacks_and_rejects_incomplete_snapshots() {
    with_mailbox("fallbacks", async |user| {
        for path in [SCP, SRV] {
            let request = post(
                &format!("{path}?site=East&domain=other.example.net"),
                JSON,
                ADDRESS,
            );
            let bytes = success(user.send(request, user.settings()).await, JSON).await;
            assert_eq!(
                serde_json::from_slice::<Value>(&bytes).unwrap(),
                json!({"urls": [PRIMARY, BACKUP]})
            );

            let mut settings = user.settings();
            if path == SCP {
                settings.scp.as_mut().unwrap().allowed_hosts = &["mail.example.org"];
            } else {
                settings.srv.as_mut().unwrap().addresses = &|name| match name {
                    "mail.example.org" => &[PUBLIC],
                    _ => &[],
                };
            }
            let reply = user.send(post(path, JSON, ADDRESS), settings).await;
            empty(reply, StatusCode::SERVICE_UNAVAILABLE).await;

            let mut settings = user.settings();
            if path == SCP {
                settings.scp = None;
            } else {
                settings.srv = None;
            }
            let reply = user.send(post(path, JSON, ADDRESS), settings).await;
            empty(reply, StatusCode::NOT_FOUND).await;
        }
        let mut settings = user.settings();
        settings.mobile.as_mut().unwrap().email = "other@example.org";
        let reply = user.send(post(MOBILE, JSON, "{}"), settings).await;
        empty(reply, StatusCode::NOT_FOUND).await;
    })
    .await;
}

// Pin the expected publisher output independently of anything returned by GET.
fn manifest(include_diff: bool) -> String {
    let mut xml = String::from(concat!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<OAB>\n",
        "  <OAL id=\"team\" dn=\"/o=Team\" name=\"Team\">\n",
        "    <Full seq=\"3\" ver=\"32\" size=\"48\" uncompressedsize=\"16\" ",
        "SHA=\"21964b634359ad4d058d0bd4323f1f132d3d0a08a1e0913013562ea0b031cf59\">full.lzx</Full>\n",
    ));
    if include_diff {
        xml.push_str(concat!(
            "    <Diff seq=\"3\" ver=\"32\" size=\"78\" uncompressedsize=\"16\" ",
            "SHA=\"2e0a1ba211c6e646a74747c75dff0fcf2c589f4d0328e9eaea008dd528364179\">3.binpatch</Diff>\n",
        ));
    }
    xml.push_str("  </OAL>\n</OAB>\n");
    xml
}

fn pin(scope: Scope, xml: &str) -> Publication {
    Publication {
        scope,
        sha256: Sha256::digest(xml.as_bytes()).into(),
    }
}

#[tokio::test]
async fn complete_stream_limits_include_late_frames_and_transport_errors() {
    with_mailbox("discoverylimits", async |user| {
        let xml = manifest(true);
        for (path, mime, document, limit) in [
            (SCP, JSON, ADDRESS, MAX_JSON_BYTES),
            (SRV, JSON, ADDRESS, MAX_JSON_BYTES),
            (SCP, "text/xml", POX, MAX_BODY_BYTES),
            (SRV, "text/xml", POX, MAX_BODY_BYTES),
            (MOBILE, JSON, "{}", 1024),
            (VERIFY, "application/xml", xml.as_str(), MAX_MANIFEST_BYTES),
        ] {
            let padded = format!("{document}{}", " ".repeat(limit - document.len()));
            let publication = pin(user.scope, &padded);
            let exact = Bytes::from(padded);
            // Spaces around the separator are legal, so only length changes.
            let header_limit = if path == SCP || path == SRV { 128 } else { 64 };
            let charset = "; charset=utf-8";
            let spaces = " ".repeat(header_limit - mime.len() - charset.len());
            let at_limit = format!("{mime}{spaces}{charset}");
            let too_long = format!("{mime}{spaces} {charset}");
            let mut settings = user.settings();
            settings.manifest = Some(&publication);
            let request = post(path, &too_long, exact.clone());
            empty(
                user.send(request, settings).await,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            )
            .await;
            for (last, expected) in [
                (Ok(Frame::data(Bytes::new())), None),
                (
                    Ok(Frame::data(Bytes::from_static(b" "))),
                    Some(StatusCode::PAYLOAD_TOO_LARGE),
                ),
                (Err("interrupted"), Some(StatusCode::BAD_REQUEST)),
            ] {
                let frames = stream::iter([Ok(Frame::data(exact.clone())), last]);
                let request = post(path, &at_limit, "").map(|_| StreamBody::new(frames));
                let mut settings = user.settings();
                settings.manifest = Some(&publication);
                let reply = user.send(request, settings).await;
                if let Some(status) = expected {
                    empty(reply, status).await;
                } else if path == VERIFY {
                    empty(reply, StatusCode::NO_CONTENT).await;
                } else if path == MOBILE {
                    let bytes = success(reply, profile::CONTENT_TYPE).await;
                    let plist = std::str::from_utf8(&bytes).unwrap();
                    assert!(plist.contains("<key>Host</key><string>mail.example.org</string>"));
                    assert!(plist.contains("<key>UserName</key><string>alex@example.org</string>"));
                    assert!(!plist.contains("other.example.net"));
                } else {
                    let bytes = success(reply, JSON).await;
                    assert_eq!(
                        serde_json::from_slice::<Value>(&bytes).unwrap(),
                        json!({"urls": [PRIMARY, BACKUP]})
                    );
                }
            }
        }
    })
    .await;
}

#[tokio::test]
async fn manifest_verification_rechecks_the_grant_after_reading_the_body() {
    with_mailbox("verifygrant", async |user| {
        let xml = manifest(true);
        let publication = pin(user.scope, &xml);
        for revoked in [false, true] {
            let read = Arc::new(AtomicBool::new(false));
            let observed = Arc::clone(&read);
            let mut request = post(VERIFY, "application/xml", xml.clone()).map(|body| {
                body.map_frame(|frame| {
                    read.store(true, Ordering::SeqCst);
                    frame
                })
            });
            let scope = user.scope;
            request
                .extensions_mut()
                .insert(LiveDirectory(Arc::new(move || {
                    if revoked && observed.load(Ordering::SeqCst) {
                        DirectoryPrincipal::Revoked
                    } else {
                        DirectoryPrincipal::Active(scope)
                    }
                })));
            let mut settings = user.settings();
            settings.manifest = Some(&publication);
            let reply = user.send(request, settings).await;
            assert!(read.load(Ordering::SeqCst));
            let expected = if revoked {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::NO_CONTENT
            };
            empty(reply, expected).await;
        }
        // Still well-formed XML, but outside the pinned publication.
        let mut settings = user.settings();
        settings.manifest = Some(&publication);
        let reply = user
            .send(post(VERIFY, "application/xml", xml + " "), settings)
            .await;
        empty(reply, StatusCode::BAD_REQUEST).await;
    })
    .await;
}

async fn download(
    user: &Mailbox,
    request: Request<Full<Bytes>>,
    book: &PublishedBook<'_>,
    publication: &Publication,
) -> Response<Body> {
    let mut settings = user.settings();
    settings.book = Some(book);
    settings.manifest = Some(publication);
    user.send(request, settings).await
}

const XML: &str = "application/xml; charset=utf-8";
const BINARY: &str = "application/octet-stream";

async fn check_live_downloads(
    user: &Mailbox,
    list: &AddressList<'_>,
    book: &PublishedBook<'_>,
    xml: &str,
) {
    let scope = user.scope;
    let publication = pin(scope, xml);
    for (name, mime, expected) in [
        ("oab.xml", XML, xml.as_bytes()),
        ("full.lzx", BINARY, list.full.bytes),
        ("3.binpatch", BINARY, list.diffs[0].bytes),
    ] {
        let path = format!("/OAB/{}/{ABP}/{name}", scope.tenant_id);
        let mut active = get(&path);
        active
            .extensions_mut()
            .insert(LiveDirectory(Arc::new(move || {
                DirectoryPrincipal::Active(scope)
            })));
        let reply = download(user, active, book, &publication).await;
        assert_eq!(success(reply, mime).await.as_ref(), expected);

        let mut stale = get(&path);
        stale.extensions_mut().insert(AuthorityKey {
            actor: user.principal.actor(),
            scope: ResourceScope::Mailbox(user.principal.mailbox()),
            generation: Generation(user.principal.generation().0 + 1),
        });
        let reply = download(user, stale, book, &publication).await;
        empty(reply, StatusCode::NOT_FOUND).await;

        let mut changing = get(&path);
        let checked = AtomicBool::new(false);
        changing
            .extensions_mut()
            .insert(LiveDirectory(Arc::new(move || {
                if checked.swap(true, Ordering::SeqCst) {
                    DirectoryPrincipal::Revoked
                } else {
                    DirectoryPrincipal::Active(scope)
                }
            })));
        let reply = download(user, changing, book, &publication).await;
        empty(reply, StatusCode::NOT_FOUND).await;

        let legacy = format!("/OAB/{name}");
        let reply = download(user, get(&legacy), book, &publication).await;
        assert_eq!(success(reply, mime).await.as_ref(), expected);
        let mut disabled = get(&legacy);
        disabled
            .extensions_mut()
            .insert(DirectoryPrincipal::Disabled);
        let reply = download(user, disabled, book, &publication).await;
        empty(reply, StatusCode::NOT_FOUND).await;
        for invalid in [
            format!("{path}?abp={ABP}"),
            format!("/OAB/{}/{ABP}/{name}", scope.tenant_id + 1),
            format!("/OAB/{}/{}/{name}", scope.tenant_id, ABP + 1),
        ] {
            let reply = download(user, get(&invalid), book, &publication).await;
            empty(reply, StatusCode::NOT_FOUND).await;
        }
    }
}

// Pin both views independently of the publication and the GET responses.
fn reference_manifests(full: &[u8], patch: &[u8]) -> (String, String) {
    let prefix = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<OAB>
  <OAL id="team" dn="/o=Team" name="Team">
    <Full seq="3" ver="32" size="65584" uncompressedsize="65536" SHA="{:x}">full.lzx</Full>
"#,
        Sha256::digest(full)
    );
    let diff = format!(
        r#"    <Diff seq="3" ver="32" size="{}" uncompressedsize="65536" SHA="{:x}">3.binpatch</Diff>
"#,
        patch.len(),
        Sha256::digest(patch)
    );
    let suffix = "  </OAL>\n</OAB>\n";
    (
        format!("{prefix}{diff}{suffix}"),
        format!("{prefix}{suffix}"),
    )
}

async fn check_full_only_downloads(
    user: &Mailbox,
    book: &PublishedBook<'_>,
    stale: &Publication,
    xml: &str,
    full: &[u8],
) {
    let current = pin(user.scope, xml);
    let scoped = format!("/OAB/{}/{ABP}", user.scope.tenant_id);
    for prefix in ["/OAB", &scoped] {
        for (name, mime, expected) in [("oab.xml", XML, xml.as_bytes()), ("full.lzx", BINARY, full)]
        {
            let path = format!("{prefix}/{name}");
            let reply = download(user, get(&path), book, stale).await;
            empty(reply, StatusCode::NOT_FOUND).await;
            let reply = download(user, get(&path), book, &current).await;
            assert_eq!(success(reply, mime).await.as_ref(), expected);
        }
        let path = format!("{prefix}/3.binpatch");
        let reply = download(user, get(&path), book, &current).await;
        empty(reply, StatusCode::NOT_FOUND).await;
    }
}

#[tokio::test]
async fn scoped_reference_patch_requires_the_verified_parent_and_current_pin() {
    with_mailbox("oabreference", async |user| {
        let scope = user.scope;
        let tenant = scope.tenant_id;
        let active = DirectoryPrincipal::Active(scope);
        // Update the first 32 KiB frame and copy the unchanged second frame.
        let mut source = [32_u32, 6, 0].map(u32::to_le_bytes).as_flattened().to_vec();
        source.resize(65536, 17);
        let mut target = source.clone();
        target[4] = 7;
        let base = CachedBook {
            scope,
            oal_id: "team",
            revision: generate_revision(active, "team", 2, &source, None)
                .unwrap()
                .revision,
            bytes: &source,
        };
        let next = generate_revision(active, "team", 3, &target, Some(base)).unwrap();
        let patch = next.diff.as_deref().unwrap();
        assert!(patch.len() < next.full.len());
        let full = Download {
            abp_id: ABP,
            seq: 3,
            filename: "full.lzx",
            bytes: &next.full,
        };
        let list = AddressList {
            abp_id: ABP,
            id: "team",
            dn: "/o=Team",
            name: "Team",
            full,
            diffs: &[Download {
                filename: "3.binpatch",
                bytes: patch,
                ..full
            }],
        };
        let (xml, full_xml) = reference_manifests(full.bytes, patch);
        let current = pin(scope, &xml);
        let retired = pin(scope, &full_xml);
        let book = PublishedBook::with_retained_parent(tenant, &list, base, None);
        check_live_downloads(user, &list, &book, &xml).await;

        let path = |name| format!("/OAB/{tenant}/{ABP}/{name}");
        let url = path("3.binpatch");
        let reply = download(user, get(&url), &book, &current).await;
        let bytes = success(reply, BINARY).await;
        let staged = BinPatch {
            base_seq: 2,
            target_seq: 3,
            parent_sha256: Sha256::digest(&source).into(),
            patched_sha256: Sha256::digest(&target).into(),
            url: &url,
            bytes: &bytes,
        };
        assert_eq!(
            current.verify_incremental(xml.as_bytes(), || active, base, &[staged], apply_diff),
            Ok((next.revision, target))
        );
        let reply = download(user, get(&url), &book, &retired).await;
        empty(reply, StatusCode::NOT_FOUND).await;

        let mut other = source.clone();
        other[32768] ^= 1;
        let wrong = CachedBook {
            revision: generate_revision(active, "team", 2, &other, None)
                .unwrap()
                .revision,
            bytes: &other,
            ..base
        };
        let mut stale = base;
        stale.revision.seq = 1;
        let mut corrupt = patch.to_vec();
        corrupt[24] ^= 1; // Target CRC, leaving the frame lengths intact.
        let broken = AddressList {
            diffs: &[Download {
                bytes: &corrupt,
                ..list.diffs[0]
            }],
            ..list
        };
        for fallback in [
            PublishedBook::new(tenant, &list),
            PublishedBook::with_retained_parent(tenant, &list, wrong, None),
            PublishedBook::with_retained_parent(tenant, &list, stale, None),
            PublishedBook::with_retained_parent(tenant, &broken, base, None),
            PublishedBook::with_retained_parent(tenant, &list, base, Some(SystemTime::UNIX_EPOCH)),
        ] {
            check_full_only_downloads(user, &fallback, &current, &full_xml, full.bytes).await;
        }

        for foreign in [
            CachedBook {
                scope: Scope {
                    tenant_id: tenant + 1,
                    ..scope
                },
                ..base
            },
            CachedBook {
                scope: Scope {
                    abp_id: ABP + 1,
                    ..scope
                },
                ..base
            },
            CachedBook {
                oal_id: "other",
                ..base
            },
        ] {
            let hidden = PublishedBook::with_retained_parent(tenant, &list, foreign, None);
            for name in ["oab.xml", "full.lzx", "3.binpatch"] {
                let mut settings = user.settings();
                settings.book = Some(&hidden);
                let reply = user.send(get(&path(name)), settings).await;
                empty(reply, StatusCode::NOT_FOUND).await;
            }
        }
    })
    .await;
}

#[tokio::test]
async fn expired_or_broken_chains_require_a_new_pin_and_never_serve_full_as_diff() {
    with_mailbox("oabfallback", async |user| {
        // Stored 3.1 Full and one 3.2 differential block targeting revision 3.
        let active = DirectoryPrincipal::Active(user.scope);
        let source = [32_u32, 6, 0].map(u32::to_le_bytes);
        let target = [32_u32, 7, 1, 4].map(u32::to_le_bytes);
        let parent = generate_revision(active, "team", 2, source.as_flattened(), None).unwrap();
        let base = CachedBook {
            scope: user.scope,
            oal_id: "team",
            revision: parent.revision,
            bytes: source.as_flattened(),
        };
        let next = generate_revision(active, "team", 3, target.as_flattened(), Some(base)).unwrap();
        let diff = Download {
            abp_id: ABP,
            seq: 3,
            filename: "3.binpatch",
            bytes: next.diff.as_deref().unwrap(),
        };
        let list = AddressList {
            abp_id: ABP,
            id: "team",
            dn: "/o=Team",
            name: "Team",
            full: Download {
                abp_id: ABP,
                seq: 3,
                filename: "full.lzx",
                bytes: &next.full,
            },
            diffs: &[diff],
        };
        let tenant = user.scope.tenant_id;
        let book = PublishedBook::new(tenant, &list);
        check_live_downloads(user, &list, &book, &manifest(true)).await;

        let broken = AddressList {
            diffs: &[Download { seq: 2, ..diff }],
            ..list
        };
        let old = pin(user.scope, &manifest(true));
        let xml = manifest(false);
        let current = pin(user.scope, &xml);
        for book in [
            PublishedBook::with_diff_expiry(tenant, &list, SystemTime::UNIX_EPOCH),
            PublishedBook::new(tenant, &broken),
        ] {
            check_full_only_downloads(user, &book, &old, &xml, list.full.bytes).await;
        }

        // A policy mismatch must hide the entire book, even with a valid Full pin.
        let mixed = AddressList {
            diffs: &[Download {
                abp_id: ABP + 1,
                ..diff
            }],
            ..list
        };
        let book = PublishedBook::new(tenant, &mixed);
        for path in ["/OAB/oab.xml", "/OAB/full.lzx", "/OAB/3.binpatch"] {
            let reply = download(user, get(path), &book, &current).await;
            empty(reply, StatusCode::NOT_FOUND).await;
        }
    })
    .await;
}
