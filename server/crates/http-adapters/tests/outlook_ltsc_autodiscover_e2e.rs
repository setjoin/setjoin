//! Outlook LTSC requests through the opt-in Autodiscover/OAB dispatcher.
//! Authenticated cases require the conformance database and DB_APP_DSN.
#![forbid(unsafe_code)]

use std::panic::{resume_unwind, AssertUnwindSafe};

use bytes::Bytes;
use futures_util::FutureExt;
use http_body_util::{BodyExt, Full};
use hyper::{header, HeaderMap, Request, Response, StatusCode};
use setjoin_authz::{auth_authority::AuthFuture, principals::MailboxPrincipal};
use setjoin_conformance::{fixture, harness};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{ActorId, Generation, MailboxId},
};
use setjoin_http_adapters::{
    autodiscover_handler::{AliasDirectory, DiscoveryPolicy},
    autodiscover_oab_dispatch::{AutodiscoverOabService, MailboxSettings, PublishedBook},
    autodiscover_scp_adapter::{Scope, Snapshot},
    Body, ClientIdentity, RequestContext,
};
use setjoin_http_wire::{
    autodiscover::{
        build_get_user_settings_request, build_get_user_settings_response, Endpoints,
        PublishedProtocols, Settings, MAX_BODY_BYTES,
    },
    autodiscover_scp_plan::Scp,
    mapi_nspi::DirectoryPrincipal,
    oab_binpatch::{Digest, Scope as OabScope},
    oab_manifest_verifier::CachedBook,
};
use setjoin_mailboxes::oab_v4::{generate_revision, AddressList, Download};
use sha2::{Digest as _, Sha256};

const IP: &str = "192.0.2.12";
const REQUEST_ID: &str = "outlook-ltsc";
const POX: &str = "/Autodiscover/Autodiscover.xml";
const SOAP: &str = "/Autodiscover/Autodiscover.svc";
const SCP: &str = "/Autodiscover/scp";
const DISCOVERY_URL: &str = "https://mail.example.org/autodiscover/autodiscover.xml";
const ABP: i64 = 7;
const SERVICE: AutodiscoverOabService = AutodiscoverOabService { enabled: true };

fn context() -> RequestContext {
    RequestContext {
        identity: ClientIdentity {
            client_ip: IP.parse().unwrap(),
            proto: "https",
        },
    }
}

struct Mailbox {
    principal: MailboxPrincipal,
    tenant: i64,
    email: String,
}

// Each fixture has its own domain. Keep both the mailbox and its live grant
// in place through dispatch, including when testing another tenant's address.
async fn with_mailbox(label: &str, check: impl AsyncFnOnce(&Mailbox)) {
    let db = harness::Db::for_case(label).expect("a disposable conformance database is required");
    let tx = harness::request_tx(db.app_dsn(), 2).unwrap();
    let owner = db.connect().await.unwrap();
    let account = fixture::account(&owner, label).await.unwrap();
    let result = AssertUnwindSafe(async {
        let email: String = owner
            .query_one(
                "SELECT email::text FROM mailboxes WHERE id = $1 AND user_id = $2",
                &[&account.mailbox, &account.user],
            )
            .await
            .unwrap()
            .get(0);
        let principal = tx
            .mint_capability_mailbox(
                ActorId::new(account.user).unwrap(),
                MailboxId::new(account.mailbox).unwrap(),
                &email,
                IP,
            )
            .await
            .unwrap();
        check(&Mailbox {
            principal,
            tenant: account.domain,
            email,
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
        MailboxSettings {
            scope: Scope {
                mailbox: self.principal.mailbox(),
                tenant_id: self.tenant,
                email: &self.email,
                site: None,
            },
            discovery: Settings {
                email: &self.email,
                display_name: "Alex & Co",
                internal: Endpoints {
                    server: "office.example.org",
                    ews_url: "https://office.example.org/EWS/Exchange.asmx",
                    oab_url: "https://office.example.org/OAB/",
                    mapi_mail_store_url: "https://office.example.org/mapi/emsmdb/",
                    mapi_address_book_url: "https://office.example.org/mapi/nspi/",
                },
                external: Endpoints {
                    server: "mail.example.org",
                    ews_url: "https://mail.example.org/EWS/Exchange.asmx",
                    oab_url: "https://mail.example.org/OAB/",
                    mapi_mail_store_url: "https://mail.example.org/mapi/emsmdb/",
                    mapi_address_book_url: "https://mail.example.org/mapi/nspi/",
                },
            },
            scp: Some(Snapshot {
                tenant_id: self.tenant,
                root: "directory",
                allowed_hosts: &["mail.example.org"],
                records: &[Scp {
                    directory: "directory",
                    keywords: &[],
                    endpoint: Some(DISCOVERY_URL),
                }],
            }),
            srv: None,
            mobile: None,
            abp_id: Some(ABP),
            book: None,
            manifest: None,
        }
    }

    async fn send(
        &self,
        request: Request<Full<Bytes>>,
        settings: MailboxSettings<'_>,
    ) -> Response<Body> {
        SERVICE
            .handle(
                request,
                Some(&self.principal),
                &context(),
                REQUEST_ID,
                |principal| {
                    assert_eq!(principal, &self.principal);
                    Some(settings)
                },
            )
            .await
    }
}

fn pox(email: &str) -> String {
    format!(
        r#"<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006">
<Request><EMailAddress>{email}</EMailAddress>
<AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>
</Request></Autodiscover>"#
    )
}

fn soap(email: &str) -> String {
    build_get_user_settings_request(
        email,
        "https://other.example.net/Autodiscover/Autodiscover.svc",
    )
    .unwrap()
}

fn post(path: &str, xml: String) -> Request<Full<Bytes>> {
    Request::post(path)
        .header(header::HOST, "other.example.net")
        .header(header::CONTENT_TYPE, "text/xml; charset=utf-8")
        .body(Full::new(Bytes::from(xml)))
        .unwrap()
}

fn get(path: &str) -> Request<Full<Bytes>> {
    Request::get(path).body(Full::new(Bytes::new())).unwrap()
}

async fn refused(reply: Response<Body>, status: StatusCode) -> HeaderMap {
    assert_eq!(reply.status(), status);
    let (parts, body) = reply.into_parts();
    let headers = parts.headers;
    assert!(headers[header::CACHE_CONTROL]
        .to_str()
        .unwrap()
        .contains("no-store"));
    for name in [
        header::ALLOW,
        header::LOCATION,
        header::ETAG,
        header::CONTENT_TYPE,
    ] {
        assert!(!headers.contains_key(name));
    }
    if status != StatusCode::UNAUTHORIZED {
        assert!(!headers.contains_key(header::WWW_AUTHENTICATE));
    }
    for value in headers.values() {
        assert!(!value.as_bytes().contains(&b'@'));
    }
    assert!(body.collect().await.unwrap().to_bytes().is_empty());
    headers
}

async fn success(reply: Response<Body>, media_type: &str) -> Bytes {
    assert_eq!(reply.status(), StatusCode::OK);
    assert_eq!(reply.headers()[header::CONTENT_TYPE], media_type);
    let cache = match media_type {
        "application/xml; charset=utf-8" | "application/octet-stream" => "private, no-store",
        _ => "no-store",
    };
    assert_eq!(reply.headers()[header::CACHE_CONTROL], cache);
    assert!(!reply.headers().contains_key(header::WWW_AUTHENTICATE));
    reply.into_body().collect().await.unwrap().to_bytes()
}

const INVALID_USER: &str = "<UserResponse><ErrorCode>InvalidUser</ErrorCode>\
    <ErrorMessage>The e-mail address cannot be found.</ErrorMessage>\
    <UserSettingErrors/><UserSettings/></UserResponse>";

async fn unavailable(path: &str, reply: Response<Body>) -> HeaderMap {
    if path == SCP {
        return refused(reply, StatusCode::NOT_FOUND).await;
    }
    let headers = reply.headers().clone();
    let body = success(reply, "text/xml; charset=utf-8").await;
    assert_eq!(headers.len(), 2); // Only Content-Type and Cache-Control.
    let xml = std::str::from_utf8(&body).unwrap();
    assert!(!xml.contains('@'));
    if path == POX {
        // Only the UTC clock may vary between otherwise identical POX errors.
        let time = xml
            .strip_prefix(
                r#"<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
<Response><Error Time=""#,
            )
            .unwrap()
            .strip_suffix(
                r#"" Id="0"><ErrorCode>500</ErrorCode><Message>The e-mail address cannot be found.</Message><DebugData/></Error></Response>
</Autodiscover>"#,
            )
            .unwrap();
        let parsed = jiff::civil::Time::strptime("%H:%M:%S", time).unwrap();
        assert_eq!(time, parsed.strftime("%H:%M:%S").to_string());
    } else {
        assert_eq!(path, SOAP);
        assert_eq!(
            xml,
            format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:i="http://www.w3.org/2001/XMLSchema-instance" xmlns="http://schemas.microsoft.com/exchange/2010/Autodiscover">
<s:Header><a:Action s:mustUnderstand="1">http://schemas.microsoft.com/exchange/2010/Autodiscover/Autodiscover/GetUserSettingsResponse</a:Action></s:Header>
<s:Body><GetUserSettingsResponseMessage><Response>
<ErrorCode>NoError</ErrorCode><ErrorMessage/>
<UserResponses>{INVALID_USER}</UserResponses></Response></GetUserSettingsResponseMessage></s:Body></s:Envelope>"#
            )
        );
    }
    headers
}

#[tokio::test]
async fn anonymous_challenges_precede_payload_validation_and_mailbox_resolution() {
    let basic = r#"Basic realm="mailserver""#;
    for (path, challenge) in [
        (POX, basic),
        (SOAP, basic),
        (SCP, r#"Negotiate, Bearer realm="mailserver""#),
        ("/OAB/oab.xml", "NTLM"),
        ("/OAB/missing.lzx", "NTLM"),
    ] {
        let mut baseline = None;
        for email in ["alex@example.org", "absent@example.net", ""] {
            let request = match path {
                "/OAB/oab.xml" | "/OAB/missing.lzx" => get(&format!("{path}?email={email}")),
                _ if email.is_empty() => post(path, String::new()),
                SOAP => post(path, soap(email)),
                _ => post(path, pox(email)),
            };
            let reply = SERVICE
                .handle(request, None, &context(), REQUEST_ID, |_| {
                    panic!("anonymous mailbox lookup")
                })
                .await;
            let headers = refused(reply, StatusCode::UNAUTHORIZED).await;
            assert_eq!(headers[header::WWW_AUTHENTICATE], challenge);
            assert_eq!(headers.get_all(header::WWW_AUTHENTICATE).iter().count(), 1);
            assert_eq!(baseline.get_or_insert_with(|| headers.clone()), &headers);
        }
    }
}

#[tokio::test]
async fn scp_pox_and_soap_advertise_only_the_verified_mailbox_and_trusted_services() {
    with_mailbox("discovery", async |user| {
        let reply = user
            .send(post(SCP, pox(&user.email)), user.settings())
            .await;
        let json = success(reply, "application/json").await;
        let directory: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(directory, serde_json::json!({"urls": [DISCOVERY_URL]}));

        let endpoint = directory["urls"][0].as_str().unwrap();
        let reply = user
            .send(post(endpoint, pox(&user.email)), user.settings())
            .await;
        let xml = success(reply, "text/xml; charset=utf-8").await;
        let xml = std::str::from_utf8(&xml).unwrap();
        assert!(xml.contains(&format!(
            "<AutoDiscoverSMTPAddress>{}</AutoDiscoverSMTPAddress>",
            user.email
        )));
        assert!(xml.contains("<DisplayName>Alex &amp; Co</DisplayName>"));
        assert!(xml.contains("<Type>EXCH</Type><Server>office.example.org</Server>"));
        assert!(xml.contains("<Type>EXPR</Type><Server>mail.example.org</Server>"));
        assert!(xml.contains(r#"<Protocol Type="mapiHttp" Version="1">"#));
        assert!(xml.contains("<EwsUrl>https://mail.example.org/EWS/Exchange.asmx</EwsUrl>"));
        assert!(xml.contains("<OABUrl>https://mail.example.org/OAB/</OABUrl>"));
        assert!(!xml.contains("other.example.net"));

        let reply = user
            .send(post(SOAP, soap(&user.email)), user.settings())
            .await;
        let xml = success(reply, "text/xml; charset=utf-8").await;
        let xml = std::str::from_utf8(&xml).unwrap();
        assert!(xml.contains("<GetUserSettingsResponseMessage>"));
        assert_eq!(xml.matches("<ErrorCode>NoError</ErrorCode>").count(), 2);
        assert_eq!(xml.matches("<UserResponse>").count(), 1);
        for (key, value) in [
            ("AutoDiscoverSMTPAddress", user.email.as_str()),
            ("UserDisplayName", "Alex &amp; Co"),
            (
                "InternalEwsUrl",
                "https://office.example.org/EWS/Exchange.asmx",
            ),
            (
                "ExternalEwsUrl",
                "https://mail.example.org/EWS/Exchange.asmx",
            ),
            ("InternalOABUrl", "https://office.example.org/OAB/"),
            ("ExternalOABUrl", "https://mail.example.org/OAB/"),
        ] {
            assert!(xml.contains(&format!("<Name>{key}</Name><Value>{value}</Value>")));
        }
        assert!(!xml.contains("other.example.net"));
    })
    .await;
}

#[tokio::test]
async fn invalid_documents_never_return_partial_settings() {
    with_mailbox("malformed", async |user| {
        let xml = pox(&user.email);
        let envelope = soap(&user.email);
        for path in [POX, SOAP, SCP] {
            for body in [
                String::new(),
                "<broken>".into(),
                format!("<!DOCTYPE x>{xml}"),
            ] {
                refused(
                    user.send(post(path, body), user.settings()).await,
                    StatusCode::BAD_REQUEST,
                )
                .await;
            }
            let oversized = " ".repeat(MAX_BODY_BYTES + 1);
            refused(
                user.send(post(path, oversized), user.settings()).await,
                StatusCode::PAYLOAD_TOO_LARGE,
            )
            .await;
        }
        for (path, body) in [
            (POX, xml.replace("2006a", "2006b")),
            (POX, format!("{xml}{xml}")),
            (SOAP, envelope.replace("</s:Envelope>", "")),
            (SOAP, envelope.replace("</Users>", "<User></User></Users>")),
        ] {
            refused(
                user.send(post(path, body), user.settings()).await,
                StatusCode::BAD_REQUEST,
            )
            .await;
        }

        // A well-formed second user gets a separate result, even when unavailable.
        let mixed = envelope.replace(
            "</Users>",
            "<User><Mailbox>second@example.org</Mailbox></User></Users>",
        );
        let reply = user.send(post(SOAP, mixed), user.settings()).await;
        let expected = build_get_user_settings_response(&user.settings().discovery)
            .unwrap()
            .replace(
                "</UserResponses>",
                &format!("{INVALID_USER}</UserResponses>"),
            );
        assert_eq!(success(reply, "text/xml; charset=utf-8").await, expected);
    })
    .await;
}

struct UnexpectedLookup;

impl AliasDirectory for UnexpectedLookup {
    fn lookup<'a>(&'a self, _: &'a [String]) -> AuthFuture<'a, Option<Vec<String>>> {
        panic!("a mismatched policy must not reach the alias directory")
    }
}

#[tokio::test]
async fn foreign_and_unknown_mailboxes_are_indistinguishable() {
    with_mailbox("reader", async |reader| {
        with_mailbox("foreign", async |foreign| {
            assert_ne!(reader.tenant, foreign.tenant);
            let key = AuthorityKey {
                actor: reader.principal.actor(),
                scope: ResourceScope::Mailbox(reader.principal.mailbox()),
                generation: reader.principal.generation(),
            };
            for authority in [
                AuthorityKey {
                    actor: foreign.principal.actor(),
                    ..key
                },
                AuthorityKey {
                    scope: ResourceScope::Mailbox(foreign.principal.mailbox()),
                    ..key
                },
                AuthorityKey {
                    generation: Generation(key.generation.0 ^ 1),
                    ..key
                },
            ] {
                let mut request = post(SOAP, soap(&foreign.email));
                request.extensions_mut().insert(DiscoveryPolicy {
                    authority,
                    published: PublishedProtocols::ALL,
                    aliases: std::sync::Arc::new(UnexpectedLookup),
                });
                refused(
                    reader.send(request, reader.settings()).await,
                    StatusCode::UNAUTHORIZED,
                )
                .await;
            }
            let unknown = |email: &str| format!("missing@{}", email.split_once('@').unwrap().1);
            for path in [POX, SOAP, SCP] {
                let request = |email: &str| {
                    post(
                        path,
                        if path == SOAP {
                            soap(email)
                        } else {
                            pox(email)
                        },
                    )
                };
                let known = reader
                    .send(request(&foreign.email), reader.settings())
                    .await;
                let hidden = unavailable(path, known).await;
                for email in [unknown(&foreign.email), unknown(&reader.email)] {
                    let absent = reader.send(request(&email), reader.settings()).await;
                    assert_eq!(hidden, unavailable(path, absent).await);
                }
                // Even a valid target must be hidden if the resolver mixes mailboxes.
                let wrong = reader
                    .send(request(&foreign.email), foreign.settings())
                    .await;
                refused(wrong, StatusCode::NOT_FOUND).await;
            }
            let mut settings = reader.settings();
            settings.scp = foreign.settings().scp;
            let reply = reader.send(post(SCP, pox(&reader.email)), settings).await;
            refused(reply, StatusCode::NOT_FOUND).await;
        })
        .await;
    })
    .await;
}

// Read the publisher's XML as a download client. Digest::from_hex accepts
// the uppercase SHA attributes emitted by the v4 publisher.
#[derive(serde::Deserialize)]
struct Oab {
    #[serde(rename = "OAL")]
    list: PublishedList,
}

#[derive(serde::Deserialize)]
struct PublishedList {
    #[serde(rename = "@id")]
    id: String,
    #[serde(rename = "Full")]
    full: Entry,
    #[serde(rename = "Diff")]
    diff: Entry,
}

#[derive(serde::Deserialize)]
struct Entry {
    #[serde(rename = "@SHA")]
    sha: String,
    #[serde(rename = "$text")]
    filename: String,
}

#[tokio::test]
async fn oab_manifest_full_and_diff_require_both_tenant_and_current_policy() {
    with_mailbox("book", async |user| {
        // Stored full block (3.1) and a single differential block (3.2).
        let scope = OabScope {
            tenant_id: user.tenant,
            abp_id: ABP,
        };
        let active = DirectoryPrincipal::Active(scope);
        let source = [32_u32, 6, 0].map(u32::to_le_bytes);
        let target = [32_u32, 7, 1, 4].map(u32::to_le_bytes);
        let parent = generate_revision(active, "staff", 2, source.as_flattened(), None).unwrap();
        let base = CachedBook {
            scope,
            oal_id: "staff",
            revision: parent.revision,
            bytes: source.as_flattened(),
        };
        let next =
            generate_revision(active, "staff", 3, target.as_flattened(), Some(base)).unwrap();
        let list = AddressList {
            abp_id: ABP,
            id: "staff",
            dn: "/o=Staff",
            name: "Staff",
            full: Download {
                abp_id: ABP,
                seq: 3,
                filename: "full.lzx",
                bytes: &next.full,
            },
            diffs: &[Download {
                abp_id: ABP,
                seq: 3,
                filename: "3.binpatch",
                bytes: next.diff.as_deref().unwrap(),
            }],
        };
        let book = PublishedBook::new(user.tenant, &list);
        let foreign = PublishedBook::new(user.tenant + 1, &list);
        let reply = user
            .send(post(POX, pox(&user.email)), user.settings())
            .await;
        let discovery = success(reply, "text/xml; charset=utf-8").await;
        let external = std::str::from_utf8(&discovery)
            .unwrap()
            .split_once("<Type>EXPR</Type>")
            .unwrap()
            .1;
        let base = external
            .split_once("<OABUrl>")
            .unwrap()
            .1
            .split_once("</OABUrl>")
            .unwrap()
            .0;
        assert_eq!(base, "https://mail.example.org/OAB/");
        let download = async |name: &str, publication: &PublishedBook<'_>, policy| {
            let mut settings = user.settings();
            settings.book = Some(publication);
            settings.abp_id = policy;
            let path = format!("{base}{name}?tenant={}&abp={ABP}", user.tenant);
            user.send(get(&path), settings).await
        };
        let reply = download("oab.xml", &book, Some(ABP)).await;
        let xml = success(reply, "application/xml; charset=utf-8").await;
        let manifest: Oab = quick_xml::de::from_reader(xml.as_ref()).unwrap();
        assert_eq!(manifest.list.id, list.id);
        for (entry, expected) in [
            (manifest.list.full, list.full),
            (manifest.list.diff, list.diffs[0]),
        ] {
            assert_eq!(entry.filename, expected.filename);
            let reply = download(&entry.filename, &book, Some(ABP)).await;
            let bytes = success(reply, "application/octet-stream").await;
            assert_eq!(bytes.as_ref(), expected.bytes);
            let sha = Digest::from_hex(&entry.sha).unwrap();
            assert_eq!(sha, Digest::Sha256(Sha256::digest(&bytes).into()));
        }
        let missing = refused(
            download("missing.lzx", &book, Some(ABP)).await,
            StatusCode::NOT_FOUND,
        )
        .await;
        for name in ["oab.xml", list.full.filename, list.diffs[0].filename] {
            for (publication, policy) in [(&foreign, ABP), (&book, ABP + 1)] {
                let denied = download(name, publication, Some(policy)).await;
                assert_eq!(refused(denied, StatusCode::NOT_FOUND).await, missing);
            }
            refused(download(name, &book, None).await, StatusCode::NOT_FOUND).await;
        }
    })
    .await;
}
