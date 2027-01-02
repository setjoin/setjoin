//! PG17, the real HTTPS boot path, and a live setjoin_app PolicyGate.
#![forbid(unsafe_code)]

mod common;

use std::{net::SocketAddr, panic::AssertUnwindSafe, sync::Arc, time::Duration};

use common::BoxError;
use futures_util::FutureExt;
use reqwest::{Client, RequestBuilder, StatusCode};
use serde_json::{json, Value};
use setjoin_authz::{
    auth_authority::{AuthKeySource, RemoteAuthAuthority},
    policy_gate::PolicyGate,
    principals::TxFactory,
};
use setjoin_boot::{BootPosture, Subsystems};
use setjoin_conformance::{
    fixture::{self, Account},
    harness::Db,
};
use setjoin_http_adapters::{http_gate::PolicyGateHttpAdapter, TrustedProxies};
use setjoin_http_wire::{autodiscover, ews_soap, mapi_http};
use setjoind::{
    activation::{Activated, SdNotify},
    exchange_runtime_boot::ExchangeRuntimeBoot,
    runtime::RuntimeOptions,
    AuthAuthorityProtocolHost, Config, Gateway, RouteTable,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};
use tokio_postgres::Client as Pg;
use tokio_rustls::{rustls, TlsConnector};
use tokio_util::sync::CancellationToken;

async fn email(owner: &Pg, account: &Account) -> Result<String, BoxError> {
    Ok(owner
        .query_one(
            "SELECT email FROM mailboxes WHERE id = $1 AND user_id = $2 AND domain_id = $3",
            &[&account.mailbox, &account.user, &account.domain],
        )
        .await?
        .try_get(0)?)
}

async fn denied(request: RequestBuilder, status: StatusCode) -> Result<(), BoxError> {
    let reply = request.send().await?;
    assert_eq!(reply.status(), status);
    let path = reply.url().path();
    if status == StatusCode::UNAUTHORIZED {
        assert_eq!(
            reply.headers().get_all("www-authenticate").iter().count(),
            1
        );
        assert_eq!(
            reply.headers()["www-authenticate"],
            "Bearer realm=\"mailserver\""
        );
    } else {
        assert!(!reply.headers().contains_key("www-authenticate"));
    }
    if path.to_ascii_lowercase().starts_with("/mapi/") {
        assert_eq!(reply.headers()["x-responsecode"], "1");
    }
    assert!(reply.bytes().await?.is_empty());
    Ok(())
}

async fn denied_session(client: &Client, base: &str, token: &str) -> Result<(), BoxError> {
    for path in [
        "/autodiscover/autodiscover.xml",
        "/EWS/Exchange.asmx",
        "/mapi/emsmdb/",
        "/mapi/nspi/",
        "/Microsoft-Server-ActiveSync",
        "/OAB/oab.xml",
    ] {
        let request = client.post(format!("{base}{path}")).bearer_auth(token);
        denied(request, StatusCode::UNAUTHORIZED).await?;
    }
    Ok(())
}

// Hyper sends 100 Continue when the handler starts reading the entity. With
// no device proof headers this is after mailbox admission, so no sleeps
// or scheduling assumptions are needed to revoke between admission and reply.
async fn revoke_during_request<T>(
    addr: SocketAddr,
    cert: &rustls::pki_types::CertificateDer<'static>,
    token: &str,
    path: &str,
    xml: &str,
    revoke: impl std::future::Future<Output = Result<T, tokio_postgres::Error>>,
) -> Result<T, BoxError> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone())?;
    let mut config = rustls::ClientConfig::builder_with_provider(setjoin_tls::client_provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls = TlsConnector::from(Arc::new(config))
        .connect("localhost".try_into()?, TcpStream::connect(addr).await?)
        .await?;
    let mut stream = BufReader::new(tls);
    let headers = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\n\
         Authorization: Bearer {token}\r\nContent-Type: text/xml\r\n\
         Expect: 100-continue\r\nContent-Length: {}\r\n\r\n",
        xml.len()
    );
    stream.get_mut().write_all(headers.as_bytes()).await?;
    stream.get_mut().flush().await?;
    let mut line = String::new();
    stream.read_line(&mut line).await?;
    assert!(line.starts_with("HTTP/1.1 100 "));
    while line != "\r\n" {
        line.clear();
        assert_ne!(stream.read_line(&mut line).await?, 0);
    }
    let revoked = revoke.await?;
    stream.get_mut().write_all(xml.as_bytes()).await?;
    stream.get_mut().flush().await?;
    line.clear();
    stream.read_line(&mut line).await?;
    assert!(line.starts_with("HTTP/1.1 401 "));
    Ok(revoked)
}

async fn check_discovery(
    client: &Client,
    base: &str,
    token: &str,
    primary: &str,
    foreign: &str,
    ews: bool,
) -> Result<(), BoxError> {
    let (local, domain) = primary.split_once('@').ok_or("invalid fixture address")?;
    let upper = domain.to_ascii_uppercase();
    let root = format!("{base}/autodiscover/autodiscover");
    let ews_url = "https://mail.exchange.test/EWS/Exchange.asmx";
    for uri in [
        format!("{root}.json?Email=sales+uk%40{upper}&Protocol="),
        format!("{root}.json/v1.0/sales%2Buk%40{domain}?Protocol="),
    ] {
        let get = |protocol: &str| client.get(format!("{uri}{protocol}")).bearer_auth(token);
        if ews {
            let reply = get("EWS").send().await?;
            assert_eq!(reply.status(), StatusCode::OK);
            assert_eq!(
                serde_json::from_slice::<Value>(&reply.bytes().await?)?,
                json!({"Protocol":"EWS", "Url":ews_url})
            );
        } else {
            denied(get("EWS"), StatusCode::NOT_FOUND).await?;
        }
        let reply = get("AutodiscoverV1").send().await?;
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&reply.bytes().await?)?,
            json!({"Protocol":"Autodiscoverv1", "Url":"https://mail.exchange.test/autodiscover/autodiscover.xml"})
        );
    }
    let get = |address: &str, protocol: &str| {
        client
            .get(format!("{root}.json?Email={address}&Protocol={protocol}"))
            .bearer_auth(token)
    };
    for protocol in ["MapiHttp", "OAB", "ActiveSync"] {
        denied(get(primary, protocol), StatusCode::NOT_FOUND).await?;
    }
    if !ews {
        denied(get(primary, "EWS"), StatusCode::NOT_FOUND).await?;
    }
    for address in [
        format!("Sales+uk@{domain}"),
        format!("{}@{domain}", local.to_ascii_uppercase()),
    ] {
        denied(get(&address, "AutodiscoverV1"), StatusCode::NOT_FOUND).await?;
    }
    let post = |extension: &str, xml: String| {
        client
            .post(format!("{root}.{extension}"))
            .bearer_auth(token)
            .header("content-type", "text/xml")
            .body(xml)
    };
    let pox = format!(
        "<Autodiscover><Request><EMailAddress>sales&#43;uk@{upper}</EMailAddress>\
         <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>\
         </Request></Autodiscover>"
    );
    let reply = post("xml", pox.clone()).send().await?;
    assert_eq!(reply.status(), StatusCode::OK);
    let body = reply.text().await?;
    assert!(body.contains(&format!(
        "<AutoDiscoverSMTPAddress>{primary}</AutoDiscoverSMTPAddress>"
    )));
    assert!(!body.contains("/mapi/") && !body.contains("/OAB/"));
    assert_eq!(body.contains("<Protocol"), ews);
    for field in ["ASUrl", "EwsUrl"] {
        assert_eq!(
            body.matches(&format!("<{field}>{ews_url}</{field}>"))
                .count(),
            if ews { 2 } else { 0 }
        );
    }
    let reply = post("xml", pox.replace("sales", "Sales")).send().await?;
    assert_eq!(reply.status(), StatusCode::OK);
    let body = reply.text().await?;
    assert!(body.contains("<ErrorCode>500</ErrorCode>") && !body.contains('@'));

    let request = autodiscover::build_get_user_settings_request(
        &format!("sales+uk@{upper}"),
        "https://mail.exchange.test/autodiscover/autodiscover.svc",
    )
    .unwrap();
    let users = format!(
        "<User><Mailbox>{foreign}</Mailbox></User>\
         <User><Mailbox>{local}@{upper}</Mailbox></User>\
         <User><Mailbox>Sales+uk@{domain}</Mailbox></User>\
         <User><Mailbox>team@{domain}</Mailbox></User>\
         <User><Mailbox>sales+uk@{domain}</Mailbox></User>"
    );
    let batch = request.replace("</Users>", &format!("{users}</Users>"));
    let reply = post("svc", batch).send().await?;
    assert_eq!(reply.status(), StatusCode::OK);
    let body = reply.text().await?;
    let responses: Vec<_> = body.split("<UserResponse>").skip(1).collect();
    assert_eq!(responses.len(), 6);
    assert!(!body.contains(foreign) && !body.contains("sales+uk") && !body.contains("team@"));
    for (user, valid) in responses.iter().zip([true, false, true, false, true, true]) {
        if !valid {
            assert!(user.starts_with("<ErrorCode>InvalidUser</ErrorCode>"));
            assert!(!user.contains("<Value>") && !user.contains("<SettingName>"));
            continue;
        }
        assert!(user.starts_with("<ErrorCode>NoError</ErrorCode>"));
        assert!(user.contains(&format!(
            "<Name>AutoDiscoverSMTPAddress</Name><Value>{primary}</Value>"
        )));
        assert_eq!(
            user.matches("<ErrorCode>InvalidSetting</ErrorCode>")
                .count(),
            if ews { 2 } else { 4 }
        );
        for side in ["Internal", "External"] {
            assert_eq!(
                user.contains(&format!(
                    "<Name>{side}EwsUrl</Name><Value>{ews_url}</Value>"
                )),
                ews
            );
            assert_eq!(
                user.contains(&format!("<SettingName>{side}EwsUrl</SettingName>")),
                !ews
            );
            assert!(user.contains(&format!("<SettingName>{side}OABUrl</SettingName>")));
        }
    }
    assert_eq!(body.contains("/EWS/"), ews);
    assert!(!body.contains("/OAB/") && !body.contains("/mapi/"));
    Ok(())
}

const EWS_PATH: &str = "/EWS/Exchange.asmx";
const SUBJECT: &str =
    "<t:AdditionalProperties><t:FieldURI FieldURI='item:Subject'/></t:AdditionalProperties>";

fn ews_xml(operation: &str) -> String {
    format!(
        "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
         xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
         xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
         <s:Body>{operation}</s:Body></s:Envelope>"
    )
}

fn get_item(ids: &str, extra: &str) -> String {
    ews_xml(&format!(
        "<m:GetItem><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape>{extra}</m:ItemShape>\
         <m:ItemIds>{ids}</m:ItemIds></m:GetItem>"
    ))
}

fn ews_post(client: &Client, base: &str, token: &str, xml: &str) -> RequestBuilder {
    client
        .post(format!("{base}{EWS_PATH}"))
        .bearer_auth(token)
        .header("content-type", "text/xml")
        .body(xml.to_owned())
}

async fn ews_reply(request: RequestBuilder, status: StatusCode) -> Result<String, BoxError> {
    operation_reply(request, status, ews_soap::Operation::GetItem).await
}

async fn operation_reply(
    request: RequestBuilder,
    status: StatusCode,
    operation: ews_soap::Operation,
) -> Result<String, BoxError> {
    let reply = request.send().await?;
    assert_eq!(reply.status(), status);
    assert_eq!(reply.headers()["content-type"], "text/xml; charset=utf-8");
    assert_eq!(reply.headers()["cache-control"], "no-store");
    let xml = reply.text().await?;
    assert!(!xml.contains("private-body") && !xml.contains("oracle@example.test"));
    if status == StatusCode::OK {
        ews_soap::validate_response(xml.as_bytes(), operation).unwrap();
    } else {
        assert!(xml.contains("<s:Fault>"));
        assert!(!xml.contains("NoError") && !xml.contains("<t:Subject>"));
    }
    Ok(xml)
}

async fn get_audits(owner: &Pg, account: &Account) -> Result<i64, BoxError> {
    let row = owner.query_one(
        "SELECT count(*), count(*) FILTER (WHERE actor_user_id = $2 AND message_id IS NULL AND details IS NULL)
           FROM mailbox_audit_log WHERE mailbox_id = $1 AND action = 'email_get'",
        &[&account.mailbox, &account.user],
    ).await?;
    let total: i64 = row.try_get(0)?;
    assert_eq!(total, row.try_get::<_, i64>(1)?);
    Ok(total)
}

async fn check_get_item(
    client: &Client,
    base: &str,
    token: &str,
    owner: &Pg,
    own: &Account,
    foreign: &Account,
) -> Result<String, BoxError> {
    let id = own.two_labels;
    let special = " \u{00e9} <t:Body> & \"'";
    let prefix = "x".repeat(998 - special.len());
    for (target, value) in [
        (id, format!("{prefix}{special}")),
        (own.inbox_only, format!("{prefix}{special}x")),
    ] {
        assert_eq!(owner.execute(
            "UPDATE messages SET subject = $3, body_text = 'private-body' WHERE mailbox_id = $1 AND id = $2",
            &[&own.mailbox, &target, &value],
        ).await?, 1);
    }
    let before = fixture::snapshot(owner, own.mailbox).await?;
    let revision = before.email_state;
    let own_id = format!("<t:ItemId Id='{id}'/>");
    let foreign_id = format!("<t:ItemId Id='{}'/>", foreign.two_labels);
    let pair = format!("{own_id}{foreign_id}");
    let projected = get_item(&own_id, SUBJECT);
    let post = |xml: &str| ews_post(client, base, token, xml);
    let audits = get_audits(owner, own).await?;

    // A bad trailing selector must not even audit the valid prefix. Opaque
    // wire IDs are additionally checked as canonical integers by this host.
    for (xml, status, code) in [
        (
            get_item(&format!("{own_id}<t:ItemId Id='0'/>"), ""),
            StatusCode::NOT_IMPLEMENTED,
            "ErrorUnsupported",
        ),
        (
            get_item(&format!("{own_id}<t:ItemId Id='01'/>"), ""),
            StatusCode::NOT_IMPLEMENTED,
            "ErrorUnsupported",
        ),
        (
            get_item(&format!("{own_id}<t:ItemId Id='9223372036854775808'/>"), ""),
            StatusCode::NOT_IMPLEMENTED,
            "ErrorUnsupported",
        ),
        (
            get_item(&format!("{own_id}<t:ItemId Id='é'/>"), ""),
            StatusCode::NOT_IMPLEMENTED,
            "ErrorUnsupported",
        ),
        (
            get_item(
                &format!("{own_id}<t:ItemId Id='1' ChangeKey='{}'/>", "é".repeat(513)),
                "",
            ),
            StatusCode::BAD_REQUEST,
            "ErrorSchemaValidation",
        ),
        (
            get_item(
                &format!("{own_id}<t:ItemId Id='1' ChangeKey='x&#32;y'/>"),
                "",
            ),
            StatusCode::BAD_REQUEST,
            "ErrorSchemaValidation",
        ),
        (
            get_item(&format!("{own_id}<t:ItemId Id='1' Other='x'/>"), ""),
            StatusCode::BAD_REQUEST,
            "ErrorSchemaValidation",
        ),
        (
            get_item(&own_id.repeat(101), ""),
            StatusCode::BAD_REQUEST,
            "ErrorSchemaValidation",
        ),
        (
            get_item("", SUBJECT),
            StatusCode::BAD_REQUEST,
            "ErrorSchemaValidation",
        ),
        (
            get_item(&own_id.repeat(101), SUBJECT),
            StatusCode::BAD_REQUEST,
            "ErrorSchemaValidation",
        ),
        (
            get_item(&pair, SUBJECT),
            StatusCode::BAD_REQUEST,
            "ErrorSchemaValidation",
        ),
        (
            get_item("<t:ItemId Id='0'/>", SUBJECT),
            StatusCode::NOT_IMPLEMENTED,
            "ErrorUnsupported",
        ),
        (
            projected.replace("item:Subject", "item:Body"),
            StatusCode::NOT_IMPLEMENTED,
            "ErrorUnsupported",
        ),
        (
            get_item(&own_id, &SUBJECT.repeat(2)),
            StatusCode::NOT_IMPLEMENTED,
            "ErrorUnsupported",
        ),
        (
            ews_xml(
                "<m:ResolveNames><m:UnresolvedEntry>somebody</m:UnresolvedEntry></m:ResolveNames>",
            ),
            StatusCode::NOT_IMPLEMENTED,
            "ErrorUnsupported",
        ),
        (
            ews_xml(
                "<m:GetFolder><m:FolderShape><t:BaseShape>IdOnly</t:BaseShape></m:FolderShape>\
            <m:FolderIds><t:DistinguishedFolderId Id='inbox'/></m:FolderIds></m:GetFolder>",
            ),
            StatusCode::SERVICE_UNAVAILABLE,
            "ErrorInternalServerError",
        ),
    ] {
        let fault = ews_reply(post(&xml), status).await?;
        assert!(fault.contains(&format!("<e:ResponseCode>{code}</e:ResponseCode>")));
        assert!(!fault.contains("GetItemResponseMessage"));
        assert_eq!(get_audits(owner, own).await?, audits);
    }
    assert_eq!(get_audits(owner, own).await?, audits);
    let item = format!(r#"<t:ItemId Id="{id}" ChangeKey="{id}-{revision}"/>"#);
    let subject =
        format!("<t:Subject>{prefix} \u{00e9} &lt;t:Body&gt; &amp; &#34;&#39;</t:Subject>");
    let keyed = format!("<t:ItemId Id='{id}' ChangeKey='{id}-{revision}'/>");
    for xml in [&projected, &get_item(&keyed, SUBJECT)] {
        let result = ews_reply(post(xml), StatusCode::OK).await?;
        assert!(result.contains(&format!(
            "<m:ResponseCode>NoError</m:ResponseCode><m:Items>\
            <t:Message>{item}{subject}</t:Message></m:Items></m:GetItemResponseMessage>"
        )));
        assert_eq!(result.matches("<t:").count(), 3);
    }
    assert_eq!(get_audits(owner, own).await?, audits + 2);
    let plain = ews_reply(post(&get_item(&own_id, "")), StatusCode::OK).await?;
    assert!(plain.contains(&format!("<t:Message>{item}</t:Message>")));
    assert!(!plain.contains("Subject"));
    let stale = format!("<t:ItemId Id='{id}' ChangeKey='{id}-{}'/>", revision + 1);
    for (ids, code) in [
        (&stale[..], "ErrorInvalidChangeKey"),
        (&foreign_id, "ErrorItemNotFound"),
        ("<t:ItemId Id='9223372036854775807'/>", "ErrorItemNotFound"),
    ] {
        let result = ews_reply(post(&get_item(ids, SUBJECT)), StatusCode::OK).await?;
        assert!(result.contains(&format!("<m:ResponseCode>{code}</m:ResponseCode>")));
        assert!(!result.contains("<m:Items>") && !result.contains("Subject"));
    }
    let batch = get_item(&format!("{pair}{stale}"), "");
    assert_eq!(get_audits(owner, own).await?, audits + 6);
    let xml = ews_reply(post(&batch), StatusCode::OK).await?;
    assert_eq!(get_audits(owner, own).await?, audits + 7);
    let messages: Vec<_> = xml.split("<m:GetItemResponseMessage ").skip(1).collect();
    assert_eq!(messages.len(), 3);
    assert!(messages[0].contains(&format!("<t:Message>{item}</t:Message>")));
    assert!(messages[1].contains("ErrorItemNotFound"));
    assert!(messages[2].contains("ErrorInvalidChangeKey"));
    assert!(!xml.contains("Subject"));
    let large_id = format!("<t:ItemId Id='{}'/>", own.inbox_only);
    let fault = ews_reply(
        post(&get_item(&large_id, SUBJECT)),
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await?;
    assert!(fault.contains("ErrorInternalServerError") && !fault.contains(&prefix));
    // Two projected, one IdOnly, three per-item errors, one batch read
    // and the audited read whose stored subject exceeded the line limit.
    assert_eq!(get_audits(owner, own).await?, audits + 8);

    let second = own.inbox_only;
    let other_item = format!(r#"<t:ItemId Id="{second}" ChangeKey="{second}-{revision}"/>"#);
    let boundary = format!("<t:ItemId Id='{id}' ChangeKey='{}'/>", "é".repeat(512));
    for (delta, ids, expected) in [
        (
            9,
            format!("{large_id}{own_id}"),
            vec![other_item.as_str(), item.as_str()],
        ),
        (10, pair.clone(), vec![item.as_str(), "ErrorItemNotFound"]),
        (
            11,
            format!("{stale}{foreign_id}{keyed}{foreign_id}{own_id}{boundary}"),
            vec![
                "ErrorInvalidChangeKey",
                "ErrorItemNotFound",
                item.as_str(),
                "ErrorItemNotFound",
                item.as_str(),
                "ErrorInvalidChangeKey",
            ],
        ),
        (12, own_id.repeat(100), vec![item.as_str(); 100]),
    ] {
        let xml = ews_reply(post(&get_item(&ids, "")), StatusCode::OK).await?;
        let messages: Vec<_> = xml.split("<m:GetItemResponseMessage ").skip(1).collect();
        assert_eq!(messages.len(), expected.len());
        for (message, expected) in messages.iter().zip(expected) {
            if expected.starts_with("Error") {
                assert!(message.contains(&format!("<m:ResponseCode>{expected}</m:ResponseCode>")));
                assert!(!message.contains("<m:Items>"));
            } else {
                assert!(message.contains("<m:ResponseCode>NoError</m:ResponseCode>"));
                assert!(message.contains(&format!("<t:Message>{expected}</t:Message>")));
            }
        }
        assert!(!xml.contains("Subject"));
        assert_eq!(get_audits(owner, own).await?, audits + delta);
    }
    assert_eq!(get_audits(owner, foreign).await?, 0);
    assert_eq!(fixture::snapshot(owner, own.mailbox).await?, before);
    Ok(projected)
}

// #1548 US1. Use a new synthetic inbox message and check the observed SOAP
// content independently of the parser. This does not exercise a Mac client.
async fn check_text_body(
    client: &Client,
    base: &str,
    token: &str,
    owner: &Pg,
    own: &Account,
    foreign: &Account,
) -> Result<String, BoxError> {
    const TEXT: &str = "<t:BodyType>Text</t:BodyType>\
        <t:AdditionalProperties><t:FieldURI FieldURI='item:Body'/></t:AdditionalProperties>";
    let id = fixture::message(owner, own.mailbox, own.inbox, &[own.inbox], false).await?;
    let body = "body-canary 中文\r\n\t<&>\"' </t:Body><t:Subject>literal";
    assert_eq!(
        owner
            .execute(
                "UPDATE messages SET body_text = $3, body_html = '<p>html-canary</p>',
                    crypto_type = 'none' WHERE mailbox_id = $1 AND id = $2",
                &[&own.mailbox, &id, &body],
            )
            .await?,
        1
    );
    let before = fixture::snapshot(owner, own.mailbox).await?;
    let other = fixture::snapshot(owner, foreign.mailbox).await?;
    let revision = before.email_state;
    let item = format!("<t:ItemId Id='{id}'/>");
    let keyed = format!(r#"<t:ItemId Id="{id}" ChangeKey="{id}-{revision}"/>"#);
    let request = get_item(&item, TEXT);
    let post = |xml: &str| ews_post(client, base, token, xml);
    let mut audits = get_audits(owner, own).await?;
    let unsupported = (StatusCode::NOT_IMPLEMENTED, "ErrorUnsupported");
    for (xml, (status, code)) in [
        (request.replace("Text", "HTML"), unsupported),
        (request.replace("Text", "Best"), unsupported),
        (request.replace("item:Body", "item:TextBody"), unsupported),
        (request.replace("item:Body", "item:Subject"), unsupported),
        (
            request.replace(
                "</t:AdditionalProperties>",
                "<t:FieldURI FieldURI='item:Subject'/></t:AdditionalProperties>",
            ),
            unsupported,
        ),
        (
            get_item(&item.repeat(2), TEXT),
            (StatusCode::BAD_REQUEST, "ErrorSchemaValidation"),
        ),
        (
            format!("{request}trailing"),
            (StatusCode::BAD_REQUEST, "ErrorInvalidRequest"),
        ),
    ] {
        let fault = ews_reply(post(&xml), status).await?;
        assert!(fault.contains(&format!("<e:ResponseCode>{code}</e:ResponseCode>")));
        assert!(!fault.contains("<t:Body") && !fault.contains("body-canary"));
        assert_eq!(get_audits(owner, own).await?, audits);
    }

    for xml in [&request, &get_item(&keyed, TEXT), &request] {
        let reply = ews_reply(post(xml), StatusCode::OK).await?;
        let expected = format!(
            "<m:GetItemResponseMessage ResponseClass=\"Success\">\
             <m:ResponseCode>NoError</m:ResponseCode><m:Items><t:Message>{keyed}\
             <t:Body BodyType=\"Text\">body-canary 中文&#xD;&#xA;&#x9;&lt;&amp;&gt;&#34;&#39; \
             &lt;/t:Body&gt;&lt;t:Subject&gt;literal</t:Body></t:Message></m:Items>\
             </m:GetItemResponseMessage>"
        );
        assert!(reply.contains(&expected));
        assert_eq!(reply.matches("<m:GetItemResponseMessage ").count(), 1);
        assert_eq!(reply.matches("<t:").count(), 3);
        assert!(!reply.contains("html-canary") && !reply.contains("cryptoType"));
        audits += 1;
        assert_eq!(get_audits(owner, own).await?, audits);
    }
    for extra in ["", SUBJECT] {
        let reply = ews_reply(post(&get_item(&item, extra)), StatusCode::OK).await?;
        assert!(reply.contains(&keyed));
        assert!(!reply.contains("<t:Body") && !reply.contains("body-canary"));
        assert!(!reply.contains("html-canary"));
        audits += 1;
        assert_eq!(get_audits(owner, own).await?, audits);
    }
    for (selector, code) in [
        (
            format!("<t:ItemId Id='{id}' ChangeKey='{id}-{}'/>", revision + 1),
            "ErrorInvalidChangeKey",
        ),
        (
            format!("<t:ItemId Id='{}'/>", foreign.two_labels),
            "ErrorItemNotFound",
        ),
        (
            "<t:ItemId Id='9223372036854775807'/>".to_owned(),
            "ErrorItemNotFound",
        ),
    ] {
        let reply = ews_reply(post(&get_item(&selector, TEXT)), StatusCode::OK).await?;
        assert!(reply.contains(&format!("<m:ResponseCode>{code}</m:ResponseCode>")));
        assert!(!reply.contains("<m:Items>") && !reply.contains("body-canary"));
        assert!(!reply.contains("<t:Body") && !reply.contains("html-canary"));
        audits += 1;
        assert_eq!(get_audits(owner, own).await?, audits);
    }
    assert_eq!(fixture::snapshot(owner, own.mailbox).await?, before);

    // Even a committed read with unusable stored data must withhold the
    // entire response. The audit still counts once per attempt.
    let other_id = fixture::message(owner, own.mailbox, own.inbox, &[own.inbox], false).await?;
    let invalid = get_item(&format!("<t:ItemId Id='{other_id}'/>"), TEXT);
    let oversized = "x".repeat(131_073);
    for (text, marker) in [
        (None, None),
        (Some(""), Some("none")),
        (Some("private-body"), Some("smime-encrypted")),
        (Some(oversized.as_str()), None),
    ] {
        assert_eq!(
            owner
                .execute(
                    "UPDATE messages SET body_text = $3, body_html = '<p>html-canary</p>',
                         crypto_type = $4 WHERE mailbox_id = $1 AND id = $2",
                    &[&own.mailbox, &other_id, &text, &marker],
                )
                .await?,
            1
        );
        let unchanged = fixture::snapshot(owner, own.mailbox).await?;
        let fault = ews_reply(post(&invalid), StatusCode::SERVICE_UNAVAILABLE).await?;
        assert!(fault.contains("<e:ResponseCode>ErrorInternalServerError</e:ResponseCode>"));
        assert!(!fault.contains("<t:Body") && !fault.contains("html-canary"));
        assert!(!fault.contains("<m:Items>") && !fault.contains("xxxxxxxx"));
        audits += 1;
        assert_eq!(get_audits(owner, own).await?, audits);
        assert_eq!(fixture::snapshot(owner, own.mailbox).await?, unchanged);
    }
    assert_eq!(
        owner
            .execute(
                "UPDATE messages SET body_text = 'private-body', is_deleted = true, deleted_at = now()
                  WHERE mailbox_id = $1 AND id = $2",
                &[&own.mailbox, &other_id],
            )
            .await?,
        1
    );
    let unchanged = fixture::snapshot(owner, own.mailbox).await?;
    let deleted = ews_reply(post(&invalid), StatusCode::OK).await?;
    assert!(deleted.contains("<m:ResponseCode>ErrorItemNotFound</m:ResponseCode>"));
    assert!(!deleted.contains("<m:Items>") && !deleted.contains("<t:Body"));
    assert_eq!(get_audits(owner, own).await?, audits + 1);
    assert_eq!(get_audits(owner, foreign).await?, 0);
    assert_eq!(fixture::snapshot(owner, own.mailbox).await?, unchanged);
    assert_eq!(fixture::snapshot(owner, foreign.mailbox).await?, other);
    Ok(request)
}

async fn unsent_draft(owner: &Pg, own: &Account, recipient: &str) -> Result<i64, BoxError> {
    let row = owner
        .query_one(
            "SELECT m.id, m.to_addrs::text,
                    (SELECT count(*) FROM mailbox_audit_log a
                      WHERE a.mailbox_id = mb.id AND a.actor_user_id = mb.user_id
                        AND a.action = 'email_set' AND a.details ? 'operation'),
                    EXISTS (SELECT FROM outbound_queue_hot WHERE mailbox_id = mb.id)
                    OR EXISTS (SELECT FROM outbound_queue WHERE mailbox_id = mb.id)
                    OR EXISTS (SELECT FROM scheduled_actions
                                WHERE mailbox_id = mb.id AND action_kind = 'send')
                    OR EXISTS (SELECT FROM approval_requests
                                WHERE requester_user_id = mb.user_id AND consumer_type = 'mail.external_send')
               FROM mailboxes mb JOIN messages m ON m.mailbox_id = mb.id
               JOIN tags t ON t.mailbox_id = mb.id AND t.id = m.folder_id
               JOIN message_tags mt ON (mt.message_id, mt.received_at) = (m.id, m.received_at)
                                   AND mt.tag_id = t.id AND mt.is_primary
              WHERE mb.id = $1 AND mb.user_id = $2 AND mb.domain_id = $3
                AND t.name = 'Drafts' AND t.tag_type = 'system' AND t.exclusive_group = 'location'
                AND m.is_draft AND NOT m.is_deleted AND m.submission_handed_off IS FALSE
                AND m.from_addr = mb.email AND m.subject = 'EWS draft' AND m.body_text = 'private-body'
                AND m.cc_addrs = '[]'::jsonb AND m.bcc_addrs = '[]'::jsonb",
            &[&own.mailbox, &own.user, &own.domain],
        )
        .await?;
    assert_eq!(
        serde_json::from_str::<Value>(row.try_get(1)?)?,
        json!([{"name": "Local recipient", "email": recipient}])
    );
    assert_eq!(row.try_get::<_, i64>(2)?, 1, "expected one draft audit");
    assert!(!row.try_get::<_, bool>(3)?, "unexpected submission work");
    Ok(row.try_get(0)?)
}

// #1548 and V025 distinguish draft mutation from submission. This HTTPS
// host has only the request pool. Direct CreateItem sends must fail closed,
// as must SendItem until submission binds the draft version and replay receipt.
async fn check_save_only_and_send_item(
    client: &Client,
    base: &str,
    token: &str,
    db: &Db,
    owner: &Pg,
    own: &Account,
    foreign: &Account,
) -> Result<(String, i64), BoxError> {
    use ews_soap::Operation::{CreateItem, SendItem};
    let post = |xml: &str| ews_post(client, base, token, xml);
    // Both accounts are local disposable fixtures in distinct tenants.
    let recipient = email(owner, foreign).await?;
    let recipient_before = fixture::snapshot(owner, foreign.mailbox).await?;
    let before = fixture::snapshot(owner, own.mailbox).await?;
    let recipients = format!(
        "<t:ToRecipients><t:Mailbox><t:Name>Local recipient</t:Name>\
         <t:EmailAddress>{recipient}</t:EmailAddress></t:Mailbox></t:ToRecipients>"
    );
    let create_item = |disposition: &str, to: &str| {
        ews_xml(&format!(
            "<m:CreateItem MessageDisposition='{disposition}'><m:Items><t:Message>\
             <t:Subject>EWS draft</t:Subject><t:Body BodyType='Text'>private-body</t:Body>\
             {to}</t:Message></m:Items></m:CreateItem>"
        ))
    };
    let create = create_item("SaveOnly", &recipients);
    let foreign_from = create.replace(
        "<t:ToRecipients>",
        &format!(
            "<t:From><t:Mailbox><t:EmailAddress>{recipient}</t:EmailAddress></t:Mailbox></t:From>\
             <t:ToRecipients>"
        ),
    );
    let fault = operation_reply(post(&foreign_from), StatusCode::FORBIDDEN, CreateItem).await?;
    assert!(fault.contains("<e:ResponseCode>ErrorAccessDenied</e:ResponseCode>"));
    assert_eq!(fixture::snapshot(owner, own.mailbox).await?, before);

    let saved = operation_reply(post(&create), StatusCode::OK, CreateItem).await?;
    let id = unsent_draft(owner, own, &recipient).await?;
    let committed = fixture::snapshot(owner, own.mailbox).await?;
    let revision = committed.email_state;
    assert_eq!(revision, before.email_state + 1);
    assert_eq!(committed.is_read.len(), before.is_read.len() + 1);
    assert!(committed.journal.contains(&fixture::JournalRow {
        datatype: "email".into(),
        state_seq: revision,
        entity_id: id,
        op: "created".into(),
    }));
    let item = format!(r#"<t:ItemId Id="{id}" ChangeKey="{id}-{revision}"/>"#);
    assert_eq!(saved.matches("<m:CreateItemResponseMessage ").count(), 1);
    assert!(saved.contains(&format!(
        "<m:ResponseCode>NoError</m:ResponseCode><m:Items><t:Message>{item}</t:Message></m:Items>"
    )));
    let old_item = format!(
        "<t:ItemId Id='{id}' ChangeKey='{id}-{}'/>",
        before.email_state
    );
    // Verify the keys independently using the mounted read path.
    let current = ews_reply(post(&get_item(&item, SUBJECT)), StatusCode::OK).await?;
    assert!(current.contains(&format!("{item}<t:Subject>EWS draft</t:Subject>")));
    let old = ews_reply(post(&get_item(&old_item, SUBJECT)), StatusCode::OK).await?;
    assert!(old.contains("<m:ResponseCode>ErrorInvalidChangeKey</m:ResponseCode>"));
    assert!(!old.contains("<m:Items>"));

    let check_unsent = async || -> Result<(), BoxError> {
        assert_eq!(unsent_draft(owner, own, &recipient).await?, id);
        assert_eq!(fixture::snapshot(owner, own.mailbox).await?, committed);
        assert_eq!(
            fixture::snapshot(owner, foreign.mailbox).await?,
            recipient_before
        );
        Ok(())
    };
    // Start after the draft notification and the two audited reads.
    let mut sender_events = db.listen(&format!("tag:{}", own.mailbox)).await?;
    let mut recipient_events = db.listen(&format!("tag:{}", foreign.mailbox)).await?;
    let audit_and_push_counts = async || -> Result<(i64, i64), BoxError> {
        let row = owner
            .query_one(
                "SELECT (SELECT count(*) FROM mailbox_audit_log WHERE mailbox_id IN ($1, $2)),
                        (SELECT count(*) FROM push_intents WHERE mailbox_id IN ($1, $2))",
                &[&own.mailbox, &foreign.mailbox],
            )
            .await?;
        Ok((row.try_get(0)?, row.try_get(1)?))
    };
    let counts = audit_and_push_counts().await?;
    let unavailable = (StatusCode::SERVICE_UNAVAILABLE, "ErrorInternalServerError");
    let schema_error = (StatusCode::BAD_REQUEST, "ErrorSchemaValidation");
    for disposition in ["SendOnly", "SendAndSaveCopy"] {
        let direct = create_item(disposition, &recipients);
        let missing = create_item(disposition, "");
        for (xml, (status, code)) in [
            (&direct, unavailable),
            (&direct, unavailable), // Replay the identical request.
            (&missing, schema_error),
        ] {
            let fault = operation_reply(post(xml), status, CreateItem).await?;
            assert_eq!(fault.matches("<s:Fault").count(), 1, "{disposition}");
            assert_eq!(fault.matches("</s:Fault>").count(), 1);
            assert_eq!(fault.matches("<e:ResponseCode").count(), 1);
            assert!(fault.contains(&format!("<e:ResponseCode>{code}</e:ResponseCode>")));
            assert!(!fault.contains("CreateItemResponseMessage"));
            assert!(!fault.contains("ItemId") && !fault.contains("ChangeKey"));
            check_unsent().await?;
            assert_eq!(audit_and_push_counts().await?, counts);
            assert!(sender_events.drain(owner).await?.is_empty());
            assert!(recipient_events.drain(owner).await?.is_empty());
        }
    }

    let send = |ids: &str| {
        ews_xml(&format!(
            "<m:SendItem SaveItemToFolder='true'><m:ItemIds>{ids}</m:ItemIds></m:SendItem>"
        ))
    };
    let valid = send(&item);
    denied(
        post(&valid).header("x-anchormailbox", &recipient),
        StatusCode::FORBIDDEN,
    )
    .await?;
    // Malformed batches fail at the codec. Valid, stale and missing keys
    // currently reach the same unsupported host operation, even on replay.
    let malformed = send(&format!("{item}<t:ItemId/>"));
    let stale = send(&old_item);
    let unkeyed = send(&format!("<t:ItemId Id='{id}'/>"));
    let no_copy = valid.replace("SaveItemToFolder='true'", "SaveItemToFolder='false'");
    for (xml, (status, code)) in [
        (&malformed, schema_error),
        (&valid, unavailable),
        (&valid, unavailable),
        (&stale, unavailable),
        (&unkeyed, unavailable),
        (&no_copy, unavailable),
    ] {
        let fault = operation_reply(post(xml), status, SendItem).await?;
        assert!(fault.contains(&format!("<e:ResponseCode>{code}</e:ResponseCode>")));
        assert!(!fault.contains("SendItemResponseMessage") && !fault.contains("ChangeKey="));
        check_unsent().await?;
    }
    Ok((valid, id))
}

async fn vacation_snapshot(owner: &Pg, own: &Account) -> Result<(Option<String>, i64), BoxError> {
    let row = owner
        .query_one(
            "SELECT to_jsonb(v)::text,
                (SELECT count(*) FROM mailbox_audit_log a
                 WHERE a.mailbox_id = mb.id AND a.action = 'ews_oof_set')
           FROM mailboxes mb LEFT JOIN vacation_settings v ON v.mailbox_id = mb.id
          WHERE mb.id = $1 AND mb.user_id = $2",
            &[&own.mailbox, &own.user],
        )
        .await?;
    Ok((row.try_get(0)?, row.try_get(1)?))
}

async fn check_oof_headers(
    client: &Client,
    base: &str,
    token: &str,
    owner: &Pg,
    own: &Account,
    address: &str,
) -> Result<(), BoxError> {
    use ews_soap::Operation::{GetUserOofSettings, SetUserOofSettings};
    let post = |op: ews_soap::Operation, suffix: &str, block: &str, text: &str| {
        let name = format!("{}{suffix}", op.name());
        let fields = if op == SetUserOofSettings {
            format!("<t:UserOofSettings><t:OofState>Enabled</t:OofState>\
                <t:ExternalAudience>None</t:ExternalAudience>\
                <t:InternalReply><t:Message>{text}</t:Message></t:InternalReply></t:UserOofSettings>")
        } else {
            String::new()
        };
        let xml = ews_xml(&format!(
            "<m:{name}><t:Mailbox><t:Address>{address}</t:Address></t:Mailbox>{fields}</m:{name}>"
        ))
        .replace(
            "<s:Body>",
            &format!("<s:Header xmlns:x='urn:ext'>{block}</s:Header><s:Body>"),
        );
        ews_post(client, base, token, &xml)
    };
    let (_, mut audits) = vacation_snapshot(owner, own).await?;
    for (suffix, text, header) in [
        (
            "Request",
            "First reply",
            "<t:RequestServerVersion s:mustUnderstand='1' Version='Exchange2016'/>",
        ),
        (
            "",
            "Second reply",
            "<x:Remote s:actor='urn:other' s:mustUnderstand='1'/><x:Optional s:mustUnderstand='0'/>",
        ),
    ] {
        let set = operation_reply(
            post(SetUserOofSettings, suffix, header, text),
            StatusCode::OK,
            SetUserOofSettings,
        )
        .await?;
        assert!(set.contains("<m:ResponseCode>NoError</m:ResponseCode>"));
        assert!(!set.contains(text));
        audits += 1;
        let before = vacation_snapshot(owner, own).await?;
        assert_eq!(before.1, audits);
        assert!(before.0.as_deref().is_some_and(|row| row.contains(text)));
        for op in [SetUserOofSettings, GetUserOofSettings] {
            for invalid in [
                "<x:Unknown s:mustUnderstand='1'/>",
                "<x:Unknown s:mustUnderstand='1' s:actor='http://schemas.xmlsoap.org/soap/actor/next'/>",
                "<x:Unknown s:mustUnderstand='true'/>",
                "<x:Unknown x:mustUnderstand='1'/>",
                "<x:Unknown s:actor='https://[broken]/' s:mustUnderstand='1'/>",
                "<x:Optional s:actor='https://relay.test:65536/' s:mustUnderstand='0'/>",
                "<x:Remote s:actor='urn:other' s:mustUnderstand='1'/><x:Late s:actor='urn:bad%2'/>",
            ] {
                let fault = operation_reply(
                    post(op, suffix, invalid, "Rejected reply"),
                    StatusCode::BAD_REQUEST,
                    op,
                )
                .await?;
                assert!(fault.contains("<e:ResponseCode>ErrorSchemaValidation</e:ResponseCode>"));
                assert!(!fault.contains("Rejected reply") && !fault.contains(text));
                assert_eq!(vacation_snapshot(owner, own).await?, before);
            }
        }
        let get = operation_reply(
            post(GetUserOofSettings, suffix, header, ""),
            StatusCode::OK,
            GetUserOofSettings,
        )
        .await?;
        assert!(get.contains(&format!("<t:Message>{text}</t:Message>")));
        assert_eq!(vacation_snapshot(owner, own).await?, before);
    }
    // A refused suffix leaves the same session able to commit a valid SET.
    let remote =
        "<x:Remote s:actor='https://[2001:db8::1]:8443/relay%2Fblue' s:mustUnderstand='1'/>";
    let set = operation_reply(
        post(SetUserOofSettings, "Request", remote, "Final reply"),
        StatusCode::OK,
        SetUserOofSettings,
    )
    .await?;
    assert!(set.contains("<m:ResponseCode>NoError</m:ResponseCode>"));
    let after = vacation_snapshot(owner, own).await?;
    assert_eq!(after.1, audits + 1);
    assert!(after
        .0
        .as_deref()
        .is_some_and(|row| row.contains("Final reply")));
    let get = operation_reply(
        post(GetUserOofSettings, "", remote, ""),
        StatusCode::OK,
        GetUserOofSettings,
    )
    .await?;
    assert!(get.contains("<t:Message>Final reply</t:Message>"));
    assert_eq!(vacation_snapshot(owner, own).await?, after);
    Ok(())
}

async fn check_scheduled_oof(
    client: &Client,
    base: &str,
    token: &str,
    owner: &Pg,
    (own, address): (&Account, &str),
    (foreign, other): (&Account, &str),
) -> Result<(), BoxError> {
    use ews_soap::Operation::{GetUserOofSettings, SetUserOofSettings};
    let post = |op: ews_soap::Operation, target: &str, fields: &str| {
        let name = op.name();
        let xml = ews_xml(&format!(
            "<m:{name}Request><t:Mailbox><t:Address>{target}</t:Address></t:Mailbox>\
             {fields}</m:{name}Request>"
        ));
        ews_post(client, base, token, &xml)
    };
    let schedule = |start: &str, end: &str, replies: (&str, &str, &str)| {
        let (audience, internal, external) = replies;
        format!(
            "<t:UserOofSettings><t:OofState>Scheduled</t:OofState>\
             <t:ExternalAudience>{audience}</t:ExternalAudience>\
             <t:Duration><t:StartTime>{start}</t:StartTime>\
             <t:EndTime>{end}</t:EndTime></t:Duration>\
             <t:InternalReply><t:Message>{internal}</t:Message></t:InternalReply>\
             <t:ExternalReply><t:Message>{external}</t:Message></t:ExternalReply></t:UserOofSettings>"
        )
    };
    let (_, audits) = vacation_snapshot(owner, own).await?;
    let untouched = vacation_snapshot(owner, foreign).await?;
    let start = "2024-02-28T00:00:00.000Z";
    let end = "2024-03-01T00:00:00.0000000Z";
    let settings = schedule(start, end, ("Known", "Back on Friday", "Away"));
    let set = operation_reply(
        post(SetUserOofSettings, address, &settings),
        StatusCode::OK,
        SetUserOofSettings,
    )
    .await?;
    assert!(set.contains("<m:ResponseCode>NoError</m:ResponseCode>"));
    assert!(!set.contains(address) && !set.contains("Back on Friday") && !set.contains("Away"));
    let saved = vacation_snapshot(owner, own).await?;
    assert_eq!(saved.1, audits + 1);
    let row: Value = serde_json::from_str(saved.0.as_deref().ok_or("missing OOF row")?)?;
    assert_eq!(row["enabled"], true);
    // mail_vacation_reply.sql includes end_date. EWS ends at the next midnight.
    assert_eq!(row["start_date"], "2024-02-28");
    assert_eq!(row["end_date"], "2024-02-29");
    assert_eq!(row["external_audience"], "contacts");
    assert_eq!(row["body_text"], "Back on Friday");
    assert_eq!(row["body_external"], "Away");

    let get = operation_reply(
        post(GetUserOofSettings, address, ""),
        StatusCode::OK,
        GetUserOofSettings,
    )
    .await?;
    assert!(get.contains("<m:ResponseCode>NoError</m:ResponseCode>"));
    assert_eq!(get.matches("<t:OofSettings>").count(), 1);
    assert!(get.contains(
        "<t:OofSettings><t:OofState>Scheduled</t:OofState>\
         <t:ExternalAudience>Known</t:ExternalAudience>\
         <t:Duration><t:StartTime>2024-02-28T00:00:00Z</t:StartTime>\
         <t:EndTime>2024-03-01T00:00:00Z</t:EndTime></t:Duration>\
         <t:InternalReply><t:Message>Back on Friday</t:Message></t:InternalReply>\
         <t:ExternalReply><t:Message>Away</t:Message></t:ExternalReply></t:OofSettings>"
    ));
    assert_eq!(vacation_snapshot(owner, own).await?, saved);
    assert_eq!(vacation_snapshot(owner, foreign).await?, untouched);

    let invalid = (StatusCode::BAD_REQUEST, "ErrorInvalidRequest");
    let partial = (StatusCode::SERVICE_UNAVAILABLE, "ErrorInternalServerError");
    let rejected = ("All", "Back on Monday", "On leave");
    for (first, last, (status, code)) in [
        ("2024-02-28T00:00:00.000000001Z", end, partial),
        (start, "2024-03-01T00:00:00.000000001Z", partial),
        ("2024-02-28T12:00:00Z", end, partial),
        (start, "2024-02-29T23:59:59Z", partial),
        ("2024-02-28T00:00:00.Z", end, invalid),
        ("2024-02-28T00:00:00+00:00", end, invalid),
        (start, "2024-03-01T00:00:00.0000000000Z", invalid),
        (start, "2024-02-30T00:00:00Z", invalid),
        (start, "2024-02-28T00:00:00Z", invalid),
        (end, start, invalid),
    ] {
        let request = post(
            SetUserOofSettings,
            address,
            &schedule(first, last, rejected),
        );
        let fault = operation_reply(request, status, SetUserOofSettings).await?;
        assert!(fault.contains(&format!("<e:ResponseCode>{code}</e:ResponseCode>")));
        assert!(!fault.contains("Back on Friday") && !fault.contains("Away"));
        assert!(!fault.contains("Back on Monday") && !fault.contains("On leave"));
        assert_eq!(vacation_snapshot(owner, own).await?, saved);
    }
    let foreign_settings = schedule(start, end, rejected);
    for (op, fields) in [
        (SetUserOofSettings, foreign_settings.as_str()),
        (GetUserOofSettings, ""),
    ] {
        let fault = operation_reply(post(op, other, fields), StatusCode::FORBIDDEN, op).await?;
        assert!(fault.contains("<e:ResponseCode>ErrorAccessDenied</e:ResponseCode>"));
        assert!(!fault.contains("Back on Friday") && !fault.contains("Away"));
        assert!(!fault.contains("Back on Monday") && !fault.contains("On leave"));
        assert_eq!(vacation_snapshot(owner, own).await?, saved);
        assert_eq!(vacation_snapshot(owner, foreign).await?, untouched);
    }
    Ok(())
}

const REPORT: &str = "/api/admin/exchange-protocols";

async fn report_denied(request: RequestBuilder, status: StatusCode) -> Result<(), BoxError> {
    let reply = request.send().await?;
    assert_eq!(reply.status(), status);
    assert_eq!(reply.headers()["cache-control"], "no-store");
    assert_eq!(reply.headers()["content-type"], "application/problem+json");
    if status == StatusCode::UNAUTHORIZED {
        assert_eq!(
            reply.headers()["www-authenticate"],
            "Negotiate, Bearer realm=\"mailserver\""
        );
    }
    if status == StatusCode::METHOD_NOT_ALLOWED {
        assert_eq!(reply.headers()["allow"], "GET");
    }
    let problem: Value = serde_json::from_slice(&reply.bytes().await?)?;
    assert_eq!(problem["status"].as_u64(), Some(u64::from(status.as_u16())));
    let body = problem.to_string();
    for detail in [
        "surfaces",
        "implementation",
        "discovery-only",
        "discovery-with-ews",
        "ews-subset",
        "qualification-only",
        "mapi-no-support",
    ] {
        assert!(!body.contains(detail), "report denial disclosed {detail}");
    }
    Ok(())
}

// The two boots in this test publish different discovery answers. Compare
// their wire reports to the Exchange HTTP contract in setjoind/DOX.md.
async fn check_protocol_reports(
    client: &Client,
    base: &str,
    discovery_only: &str,
    owner: &Pg,
    own: &Account,
    role: i64,
    admin: &str,
) -> Result<(), BoxError> {
    let url = format!("{base}{REPORT}");
    report_denied(client.get(&url), StatusCode::UNAUTHORIZED).await?;
    let read = || client.get(&url).bearer_auth(admin);
    report_denied(read(), StatusCode::FORBIDDEN).await?;
    assert_eq!(
        owner
            .execute(
                "INSERT INTO admin_role_assignments(user_id, role_group_id, granted_by, domain_override)
                 VALUES ($1, $2, $1, $3)",
                &[&own.user, &role, &own.domain],
            )
            .await?,
        1
    );
    report_denied(read(), StatusCode::FORBIDDEN).await?;
    assert_eq!(
        owner
            .execute(
                "UPDATE admin_role_assignments SET domain_override = NULL
                  WHERE user_id = $1 AND role_group_id = $2",
                &[&own.user, &role],
            )
            .await?,
        1
    );
    report_denied(
        client.post(&url).bearer_auth(admin),
        StatusCode::METHOD_NOT_ALLOWED,
    )
    .await?;
    let full = json!({"surfaces": [
        {"id":"autodiscover","enabled":true,"health":"unknown","implementation":"discovery-with-ews"},
        {"id":"ews","enabled":true,"health":"unknown","implementation":"ews-subset"},
        {"id":"activesync","enabled":true,"health":"unknown","implementation":"qualification-only"},
        {"id":"mapi-http","enabled":true,"health":"unknown","implementation":"mapi-no-support"},
        {"id":"oab-v4","enabled":true,"health":"unknown","implementation":"qualification-only"},
        {"id":"drive-git","enabled":false,"health":"disabled"}
    ]});
    let discovery = json!({"surfaces": [
        {"id":"autodiscover","enabled":true,"health":"unknown","implementation":"discovery-only"},
        {"id":"ews","enabled":false,"health":"disabled"},
        {"id":"activesync","enabled":false,"health":"disabled"},
        {"id":"mapi-http","enabled":false,"health":"disabled"},
        {"id":"oab-v4","enabled":false,"health":"disabled"},
        {"id":"drive-git","enabled":false,"health":"disabled"}
    ]});
    for (listener, expected) in [(base, &full), (discovery_only, &discovery), (base, &full)] {
        let reply = client
            .get(format!("{listener}{REPORT}"))
            .bearer_auth(admin)
            .send()
            .await?;
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(reply.headers()["cache-control"], "no-store");
        assert_eq!(reply.headers()["content-type"], "application/json");
        let body: Value = serde_json::from_slice(&reply.bytes().await?)?;
        assert!(&body == expected, "wrong protocol report on {listener}");
    }
    Ok(())
}

async fn exercise(
    client: &Client,
    base: &str,
    listeners: (SocketAddr, SocketAddr),
    cert: &rustls::pki_types::CertificateDer<'static>,
    (db, owner, report_role): (&Db, &Pg, i64),
    own: &Account,
    foreign: &Account,
) -> Result<(), BoxError> {
    let (addr, discovery_only) = listeners;
    let address = email(owner, own).await?;
    let other = email(owner, foreign).await?;
    assert_ne!(own.domain, foreign.domain);
    assert_ne!(own.mailbox, own.user);
    let row = owner.query_one(
        "INSERT INTO oauth_tokens (user_id, token_type, token_hash, family_id, expires_at)
         VALUES ($1, 'refresh', sha256(uuid_send(gen_random_uuid())), gen_random_uuid(), now()+interval '1 hour')
         RETURNING family_id::text, left(encode(sha256(token_hash), 'hex'), 32)",
        &[&own.user],
    ).await?;
    let family: String = row.try_get(0)?;
    let jti: String = row.try_get(1)?;
    let issue = |user, email: &str, id: &str| {
        common::recovery_token_with(user, json!({"email":email, "fam":family, "jti":id}))
    };
    let token = issue(own.user, &address, &jti);
    let discover = |target: &str| {
        client.get(format!(
            "{base}/autodiscover/autodiscover.json?Email={target}&Protocol=EWS"
        ))
    };
    let authorized = || discover(&address).bearer_auth(&token);
    let (local, domain) = address.split_once('@').ok_or("invalid fixture address")?;
    let mixed = format!("{local}@{}", domain.to_ascii_uppercase());
    let alias = format!("sales+uk@{domain}");
    let team = format!("team@{domain}");
    assert_eq!(
        owner.execute(
            "INSERT INTO aliases(mailbox_id, domain_id, email) VALUES ($1, $2, $3), ($1, $2, $4)",
            &[&own.mailbox, &own.domain, &alias, &team],
        ).await?, 2
    );
    let disabled = format!("https://localhost:{}", discovery_only.port());
    check_discovery(client, &disabled, &token, &address, &other, false).await?;
    check_discovery(client, base, &token, &address, &other, true).await?;
    let projected = check_get_item(client, base, &token, owner, own, foreign).await?;
    let text_request = check_text_body(client, base, &token, owner, own, foreign).await?;
    check_oof_headers(client, base, &token, owner, own, &address).await?;
    check_scheduled_oof(
        client,
        base,
        &token,
        owner,
        (own, &address),
        (foreign, &other),
    )
    .await?;
    let (send_item, draft_id) =
        check_save_only_and_send_item(client, base, &token, db, owner, own, foreign).await?;
    let submit = || ews_post(client, base, &token, &send_item);
    let read_subject = || ews_post(client, base, &token, &projected);
    let read_text = || ews_post(client, base, &token, &text_request);
    let audits = get_audits(owner, own).await?;
    // The disabled mount is handled by the gateway's plain 404 before
    // Exchange admission. It must reveal neither SOAP data nor a challenge.
    let hidden = ews_post(client, &disabled, &token, &projected)
        .header("x-request-id", "ews-disabled")
        .send()
        .await?;
    assert_eq!(hidden.status(), StatusCode::NOT_FOUND);
    assert_eq!(hidden.headers()["x-request-id"], "ews-disabled");
    assert_eq!(
        hidden.headers()["content-type"],
        "text/plain; charset=utf-8"
    );
    assert!(!hidden.headers().contains_key("www-authenticate"));
    assert!(!hidden.headers().contains_key("allow"));
    assert_eq!(hidden.bytes().await?.as_ref(), b"404 page not found\n");
    let hidden_body = ews_post(client, &disabled, &token, &text_request)
        .send()
        .await?;
    assert_eq!(hidden_body.status(), StatusCode::NOT_FOUND);
    assert_eq!(hidden_body.bytes().await?.as_ref(), b"404 page not found\n");
    denied(
        read_text().header("x-anchormailbox", &other),
        StatusCode::FORBIDDEN,
    )
    .await?;
    assert_eq!(get_audits(owner, own).await?, audits);
    denied(
        read_subject().header("x-anchormailbox", &other),
        StatusCode::FORBIDDEN,
    )
    .await?;
    assert_eq!(
        owner
            .execute(
                "DELETE FROM aliases WHERE mailbox_id = $1 AND domain_id = $2 AND email = $3",
                &[&own.mailbox, &own.domain, &team],
            )
            .await?,
        1
    );
    denied(discover(&team).bearer_auth(&token), StatusCode::NOT_FOUND).await?;
    assert_eq!(
        discover(&alias).bearer_auth(&token).send().await?.status(),
        StatusCode::OK
    );
    let reply = authorized()
        .header("x-request-id", "discovery-case")
        .header("x-anchormailbox", &mixed)
        .send()
        .await?;
    assert_eq!(reply.status(), StatusCode::OK);
    assert_eq!(reply.headers()["x-request-id"], "discovery-case");
    assert_eq!(
        serde_json::from_slice::<Value>(&reply.bytes().await?)?,
        json!({"Protocol":"EWS", "Url":"https://mail.exchange.test/EWS/Exchange.asmx"})
    );
    for target in [&address[..], &other, "absent@unknown.test"] {
        denied(discover(target), StatusCode::UNAUTHORIZED).await?;
    }
    denied(
        discover(&address).header("cookie", format!("access_token={token}")),
        StatusCode::UNAUTHORIZED,
    )
    .await?;
    denied(authorized().bearer_auth(&token), StatusCode::UNAUTHORIZED).await?;
    denied(
        discover(&address).header("authorization", "Bearer malformed"),
        StatusCode::UNAUTHORIZED,
    )
    .await?;
    let same_domain = format!("different-{local}@{domain}");
    for target in [&other[..], &same_domain, "absent@unknown.test"] {
        denied(discover(target).bearer_auth(&token), StatusCode::NOT_FOUND).await?;
        denied(
            client
                .post(format!("{base}/Microsoft-Server-ActiveSync?User={target}"))
                .bearer_auth(&token),
            StatusCode::FORBIDDEN,
        )
        .await?;
        denied(
            client
                .post(format!("{base}/mapi/emsmdb/?MailboxId={target}"))
                .bearer_auth(&token),
            StatusCode::FORBIDDEN,
        )
        .await?;
        denied(
            client
                .post(format!("{base}/EWS/Exchange.asmx"))
                .header("X-AnchorMailbox", target)
                .bearer_auth(&token),
            StatusCode::FORBIDDEN,
        )
        .await?;
    }
    denied_session(client, base, &issue(foreign.user, &other, &jti)).await?;
    let mut stale = jti.clone();
    stale.replace_range(..1, if jti.starts_with('0') { "1" } else { "0" });
    for invalid in [
        issue(own.user, &other, &jti),
        issue(foreign.user, &other, &jti),
        issue(foreign.user, &address, &jti),
        issue(own.user, &address, &stale),
        issue(own.user, &address, "stale"),
        common::recovery_token_with(own.user, json!({"email":address, "fam":"", "jti":jti})),
        common::recovery_token_with(
            own.user,
            json!({"email":address, "fam":family, "jti":jti, "exp":1}),
        ),
        common::recovery_token_with(
            own.user,
            json!({
                "email":address, "fam":family, "jti":jti, "scp":"drive"
            }),
        ),
    ] {
        denied(
            ews_post(client, base, &invalid, &projected),
            StatusCode::UNAUTHORIZED,
        )
        .await?;
        denied(
            discover(&address).bearer_auth(invalid),
            StatusCode::UNAUTHORIZED,
        )
        .await?;
    }
    for (method, path) in [
        (
            reqwest::Method::POST,
            "/Microsoft-Server-ActiveSync?Cmd=Provision&DeviceId=Phone7",
        ),
        (reqwest::Method::GET, "/OAB/oab.xml"),
    ] {
        let request = || {
            client
                .request(method.clone(), format!("{base}{path}"))
                .header("x-request-id", "qualification")
        };
        denied(request(), StatusCode::UNAUTHORIZED).await?;
        denied(
            request()
                .bearer_auth(&token)
                .header("x-anchormailbox", &other),
            StatusCode::FORBIDDEN,
        )
        .await?;
        let reply = request().bearer_auth(&token).send().await?;
        assert_eq!(reply.status(), StatusCode::NOT_IMPLEMENTED);
        assert_eq!(reply.headers()["x-request-id"], "qualification");
        assert!(reply.bytes().await?.is_empty());
    }
    let ews = client.post(format!("{base}/EWS/Exchange.asmx"))
        .bearer_auth(&token)
        .header("x-request-id", "ews-read")
        .header("content-type", "text/xml")
        .body(r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages"><s:Body><m:FindFolder/></s:Body></s:Envelope>"#)
        .send().await?;
    assert_eq!(ews.status(), StatusCode::NOT_IMPLEMENTED);
    assert_eq!(ews.headers()["x-request-id"], "ews-read");
    let body = ews.text().await?;
    assert!(body.contains("<s:Fault>"));
    assert!(body.contains("<e:ResponseCode>ErrorUnsupported</e:ResponseCode>"));

    // Only the authenticated mailbox DN should reach the protocol failure.
    let connect = |account: &Account| {
        let dn = format!(
            "/o=Setjoin/ou={}/cn=Recipients/cn={}",
            account.domain, account.mailbox
        );
        let frame = mapi_http::encode_request(&mapi_http::Frame {
            body: mapi_http::Request::Connect {
                user_dn: &dn,
                flags: 0,
                default_code_page: 1252,
                lcid_string: 1033,
                lcid_sort: 1033,
            },
            auxiliary: vec![],
        })
        .unwrap();
        client
            .post(format!("{base}/MaPi/EmSmDb?MailboxId={mixed}"))
            .bearer_auth(&token)
            .header("x-anchormailbox", &address)
            .header("x-request-id", "mapi-connect")
            .header("content-type", mapi_http::CONTENT_TYPE)
            .header("x-requesttype", "Connect")
            .header("x-clientinfo", "{00112233-4455-6677-8899-aabbccddeeff}:1")
            .header("x-requestid", "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23")
            .header("x-clientapplication", "Outlook/16.0.1234.5678")
            .body(frame)
    };
    let reply = connect(own).send().await?;
    assert_eq!(reply.status(), StatusCode::OK);
    assert_eq!(reply.headers()["x-request-id"], "mapi-connect");
    assert_eq!(reply.headers()["content-type"], mapi_http::CONTENT_TYPE);
    let bytes = reply.bytes().await?;
    let payload = bytes
        .strip_prefix(b"DONE\r\n\r\n")
        .ok_or("missing MAPI response")?;
    assert!(matches!(
        mapi_http::parse_response(mapi_http::RequestType::Connect, payload)
            .unwrap()
            .body,
        mapi_http::Response::Failure {
            status_code: 0x8004_0102
        }
    ));
    // Full request dispatch preserves the adapter's DN denial.
    denied(connect(foreign), StatusCode::FORBIDDEN).await?;

    // A matching JTI cannot select one of two active refresh rows. Once the
    // other generation rotates away, the very same bearer works again.
    let duplicate: i64 = owner
        .query_one(
            "INSERT INTO oauth_tokens (user_id, token_type, token_hash, family_id, expires_at)
             VALUES ($1, 'refresh', sha256(uuid_send(gen_random_uuid())), $2::text::uuid,
                     now() + interval '1 hour') RETURNING id",
            &[&own.user, &family],
        )
        .await?
        .try_get(0)?;
    denied(authorized(), StatusCode::UNAUTHORIZED).await?;
    assert_eq!(
        owner
            .execute(
                "UPDATE oauth_tokens SET rotated_at = now() WHERE id = $1 AND user_id = $2",
                &[&duplicate, &own.user],
            )
            .await?,
        1
    );
    assert_eq!(authorized().send().await?.status(), StatusCode::OK);

    for enabled in [false, true] {
        assert_eq!(
            owner
                .execute(
                    "UPDATE users SET enabled = $2 WHERE id = $1 AND domain_id = $3",
                    &[&own.user, &enabled, &own.domain]
                )
                .await?,
            1
        );
        if enabled {
            assert_eq!(authorized().send().await?.status(), StatusCode::OK);
        } else {
            denied(authorized(), StatusCode::UNAUTHORIZED).await?;
            denied(read_text(), StatusCode::UNAUTHORIZED).await?;
            denied_session(client, base, &token).await?;
        }
    }
    for enabled in [false, true] {
        assert_eq!(
            owner
                .execute(
                    "UPDATE mailboxes SET enabled = $3 WHERE user_id = $1 AND id = $2",
                    &[&own.user, &own.mailbox, &enabled],
                )
                .await?,
            1
        );
        if enabled {
            assert_eq!(authorized().send().await?.status(), StatusCode::OK);
        } else {
            denied(authorized(), StatusCode::UNAUTHORIZED).await?;
            denied(read_text(), StatusCode::UNAUTHORIZED).await?;
            denied(connect(own), StatusCode::UNAUTHORIZED).await?;
        }
    }
    owner
        .execute(
            "INSERT INTO user_app_entitlements (user_id, app, enabled) VALUES ($1, 'mail', false)
         ON CONFLICT (user_id, app) DO UPDATE SET enabled = false",
            &[&own.user],
        )
        .await?;
    denied(authorized(), StatusCode::UNAUTHORIZED).await?;
    denied(read_subject(), StatusCode::UNAUTHORIZED).await?;
    denied(read_text(), StatusCode::UNAUTHORIZED).await?;
    denied(submit(), StatusCode::UNAUTHORIZED).await?;
    owner
        .execute(
            "UPDATE user_app_entitlements SET enabled = true WHERE user_id = $1 AND app = 'mail'",
            &[&own.user],
        )
        .await?;
    assert_eq!(authorized().send().await?.status(), StatusCode::OK);
    for scope in ["jti", "family", "all"] {
        let revoke = async {
            owner
            .query_one(
                "INSERT INTO session_revocations(user_id, scope, jti, family_id, reason, expires_at)
                 VALUES ($1, $2, CASE WHEN $2 = 'jti' THEN $3::text END,
                         CASE WHEN $2 = 'family' THEN $4::text END,
                         'exchange integration', now() + interval '1 hour') RETURNING id",
                &[&own.user, &scope, &jti, &family],
            )
            .await
        };
        let row = if matches!(scope, "family" | "jti") {
            let upload = if scope == "family" {
                &projected
            } else {
                &text_request
            };
            tokio::time::timeout(
                Duration::from_secs(20),
                revoke_during_request(addr, cert, &token, EWS_PATH, upload, revoke),
            )
            .await??
        } else {
            revoke.await?
        };
        let id: i64 = row.try_get(0)?;
        denied(authorized(), StatusCode::UNAUTHORIZED).await?;
        denied(read_subject(), StatusCode::UNAUTHORIZED).await?;
        denied(read_text(), StatusCode::UNAUTHORIZED).await?;
        denied(submit(), StatusCode::UNAUTHORIZED).await?;
        assert_eq!(get_audits(owner, own).await?, audits);
        assert_eq!(
            owner
                .execute(
                    "DELETE FROM session_revocations WHERE user_id = $1 AND id = $2",
                    &[&own.user, &id],
                )
                .await?,
            1
        );
        assert_eq!(authorized().send().await?.status(), StatusCode::OK);
    }
    let sign_admin = |email: &str| {
        common::recovery_token_with(
            own.user,
            json!({
                "email": email, "admin": true, "perms": ["reports.read"], "fam": family, "jti": jti
            }),
        )
    };
    let admin = sign_admin(&address);
    check_protocol_reports(client, base, &disabled, owner, own, report_role, &admin).await?;
    let report = |bearer: &str| client.get(format!("{base}{REPORT}")).bearer_auth(bearer);
    report_denied(report(&token), StatusCode::FORBIDDEN).await?;
    report_denied(report(&sign_admin(&other)), StatusCode::FORBIDDEN).await?;

    let xml = autodiscover::build_get_user_settings_request(
        &address,
        "https://mail.exchange.test/autodiscover/autodiscover.svc",
    )
    .unwrap();
    let soap = client
        .post(format!("{base}/autodiscover/autodiscover.svc"))
        .bearer_auth(&token)
        .header("content-type", "text/xml")
        .body(xml.clone())
        .send()
        .await?;
    assert_eq!(soap.status(), StatusCode::OK);
    let batch = xml.replace(
        "</Users>",
        &format!("<User><Mailbox>{alias}</Mailbox></User></Users>"),
    );
    let revoked = tokio::time::timeout(
        Duration::from_secs(20),
        revoke_during_request(
            addr,
            cert,
            &token,
            "/autodiscover/autodiscover.svc",
            &batch,
            owner.execute(
                "UPDATE oauth_tokens SET revoked_at = now()
                  WHERE user_id = $1 AND family_id = $2::text::uuid AND rotated_at IS NULL",
                &[&own.user, &family],
            ),
        ),
    )
    .await??;
    assert_eq!(revoked, 1);
    report_denied(report(&admin), StatusCode::FORBIDDEN).await?;
    denied(authorized(), StatusCode::UNAUTHORIZED).await?;
    denied(read_subject(), StatusCode::UNAUTHORIZED).await?;
    denied(read_text(), StatusCode::UNAUTHORIZED).await?;
    denied(submit(), StatusCode::UNAUTHORIZED).await?;
    assert_eq!(unsent_draft(owner, own, &other).await?, draft_id);
    assert_eq!(get_audits(owner, own).await?, audits);
    denied(connect(own), StatusCode::UNAUTHORIZED).await?;
    denied_session(client, base, &token).await?;
    Ok(())
}

#[tokio::test]
async fn production_https_mailbox_binding_pg17() -> Result<(), BoxError> {
    // Dedicated test binary. Db::for_case fails on missing DSNs under REQUIRE_DB=1.
    let Some(db) = Db::for_case("exchange-prod-backend") else {
        return Ok(());
    };
    std::env::set_var("HOSTNAME", "mail.exchange.test");
    std::env::set_var(
        "SETJOIN_EXCHANGE_PROTOCOLS",
        "autodiscover,ews,mapi_http,eas,oab",
    );
    std::env::set_var("SETJOIN_EXCHANGE_ALLOW_QUALIFICATION_EAS", "1");
    std::env::set_var("SETJOIN_EXCHANGE_ALLOW_QUALIFICATION_OAB", "1");
    let owner = db.connect().await?;
    let pool = common::patient_exec(db.app_dsn(), 4)?;
    let roles = pool
        .run_public_read_pipelined(
            "SELECT session_user::text, current_user::text, rolsuper OR rolbypassrls,
                    row_security_active('public.users') AND row_security_active('public.mailboxes')
                    AND row_security_active('public.messages')
                    AND row_security_active('public.mailbox_audit_log')
                    AND row_security_active('public.oauth_tokens')
                    AND row_security_active('public.session_revocations'),
                    has_function_privilege(current_user,
                        'public.jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb)', 'EXECUTE')
               FROM pg_catalog.pg_roles WHERE rolname = current_user",
            &[],
        )
        .await
        .map_err(|e| e.message)?;
    let [role] = roles.as_slice() else {
        return Err("missing or ambiguous Exchange request role".into());
    };
    assert_eq!(role.try_get::<_, &str>(0)?, "setjoin_app");
    assert_eq!(role.try_get::<_, &str>(1)?, "setjoin_app");
    assert!(!role.try_get::<_, bool>(2)?);
    assert!(role.try_get::<_, bool>(3)?);
    assert!(
        !role.try_get::<_, bool>(4)?,
        "submission must remain worker-only"
    );
    let factory = TxFactory::new(pool);
    let keys = common::fake_upstream(|request| async move {
        assert_eq!(request.uri().path(), "/.well-known/jwks.json");
        hyper::Response::new(common::full(include_str!(
            "../../../tests/conformance/jmap/test-jwks.json"
        )))
    })
    .await;
    let authority = Arc::new(RemoteAuthAuthority::new(
        &format!("http://{keys}"),
        None,
        "",
        None,
    )?);
    db.worker
        .as_ref()
        .ok_or("DB_WORKER_DSN required for the denylist")?;
    let gate = Arc::new(
        PolicyGate::from_tx_factory(
            factory.clone(),
            Arc::new(AuthKeySource::new(authority.clone())),
            "mailserver",
        )
        .with_denylist(common::loaded_denylist(&db).await?),
    );
    gate.engine().initialize().await;
    let routes = RouteTable::default().with_policy_gate(PolicyGateHttpAdapter::new(gate));
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            edge_limit: None,
            upstream_header_timeout: Duration::from_secs(5),
        },
        routes,
    )?;
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("TLS_CERT"), pair.cert.pem())?;
    std::fs::write(dir.path().join("TLS_KEY"), pair.signing_key.serialize_pem())?;
    let frontend = setjoin_tls::Frontend::from_env(&|name| match name {
        "TLS_CERT" | "TLS_KEY" => Some(dir.path().join(name).display().to_string()),
        _ => None,
    })?
    .ok_or("missing frontend")?;
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let client = Client::builder()
        .no_proxy()
        .resolve("localhost", addr)
        .timeout(Duration::from_secs(20))
        .add_root_certificate(reqwest::Certificate::from_der(pair.cert.der().as_ref())?)
        .build()?;
    let stop = CancellationToken::new();
    let mut options = RuntimeOptions::new(
        Subsystems::parse("http")?,
        Activated {
            https: Some(listener),
            ..Default::default()
        },
        SdNotify::from_socket(None),
        stop.clone(),
        Arc::new(BootPosture::bare()),
    );
    // Missing dependencies and provider-only stubs must fail before the
    // activated listener is consumed. Exercise the same selection as below.
    assert!(matches!(
        ExchangeRuntimeBoot::prepare(&mut options, Some(&frontend), None),
        Err(reason) if reason.contains("auth authority")
    ));
    options.auth_authority = Some(authority);
    assert!(matches!(
        ExchangeRuntimeBoot::prepare(&mut options, Some(&frontend), None),
        Err(reason) if reason.contains("service backend")
    ));
    options.tx_factory = Some(factory);
    options.exchange_host_provider = Some(Arc::new(AuthAuthorityProtocolHost::new(None)));
    assert!(matches!(
        ExchangeRuntimeBoot::prepare(&mut options, Some(&frontend), None),
        Err(reason) if reason.contains("header-only provider")
    ));
    assert!(options.exchange_host_provider.is_some());
    options.exchange_host_provider = None;
    assert_eq!(
        options.activated.https.as_ref().unwrap().local_addr()?,
        addr
    );
    assert!(options.exchange_backend.is_none() && options.exchange_host_provider.is_none());
    let boot = ExchangeRuntimeBoot::prepare(&mut options, Some(&frontend), None)?
        .ok_or("production Exchange boot disabled")?;
    assert!(options.activated.https.is_none());
    // The effective environment overrides the configured ews flag. Starting
    // a second listener must leave the first listener's snapshot intact.
    std::env::set_var("SETJOIN_EXCHANGE_PROTOCOLS", "autodiscover");
    options.exchange_protocols.ews = true;
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let discovery_only = listener.local_addr()?;
    options.activated.https = Some(listener);
    let discovery = ExchangeRuntimeBoot::prepare(&mut options, Some(&frontend), None)?
        .ok_or("Autodiscover boot disabled")?;
    let discovery_task =
        tokio::spawn(discovery.serve_until(gateway.clone(), stop.clone().cancelled_owned()));
    let task = tokio::spawn(boot.serve_until(gateway, stop.clone().cancelled_owned()));
    let own = fixture::account(&owner, "exchange-owner").await?;
    let foreign = fixture::account(&owner, "exchange-foreign").await?;
    let report_role: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name, permissions)
             VALUES ('exchange-https-' || gen_random_uuid()::text, ARRAY['reports.read'])
             RETURNING id",
            &[],
        )
        .await?
        .try_get(0)?;
    let base = format!("https://localhost:{}", addr.port());
    let result = AssertUnwindSafe(exercise(
        &client,
        &base,
        (addr, discovery_only),
        pair.cert.der(),
        (&db, &owner, report_role),
        &own,
        &foreign,
    ))
    .catch_unwind()
    .await;
    drop(client);
    stop.cancel();
    task.await?;
    discovery_task.await?;
    owner
        .execute(
            "DELETE FROM admin_role_groups WHERE id = $1",
            &[&report_role],
        )
        .await?;
    fixture::remove(&owner, &foreign).await?;
    fixture::remove(&owner, &own).await?;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}
