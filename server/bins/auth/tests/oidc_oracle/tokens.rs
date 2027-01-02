//! Issuance and rotation through the real provider, with independent signature,
//! lifetime and state checks for each HTTP exchange.
use super::grants::{self, session, Env, Exchange, AUTH_TIME, CLIENT, OTHER, SCOPES};
use super::*;
use crate::common::http::{digest, timestamp};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use sha2::{Digest, Sha256};
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
pub(crate) async fn code(env: &Env) -> Result<(String, String), Err> {
    code_method(env, "S256").await
}
pub(crate) async fn code_method(env: &Env, method: &str) -> Result<(String, String), Err> {
    let id = grants::pending_method(env, method).await?;
    let auth = session(env, false).await?;
    grants::complete_flow(env, &id, &auth).await?;
    let code = grants::publish_code(env, &id, &auth).await?;
    Ok((id, code))
}

fn jwt(token: &str) -> Result<Value, Err> {
    let key = public_key()?;
    let p: Vec<_> = token.split('.').collect();
    if p.len() != 3 {
        return Err("not a signed OP JWT".into());
    }
    let header: Value = serde_json::from_slice(&B64.decode(p[0])?)?;
    check::same(
        "provider signing profile",
        &json!({"alg":"RS256","kid":key["kid"],"typ":"JWT"}),
        &header,
    )?;
    ring::signature::RsaPublicKeyComponents {
        n: B64.decode(key["n"].as_str().unwrap())?,
        e: B64.decode(key["e"].as_str().unwrap())?,
    }
    .verify(
        &ring::signature::RSA_PKCS1_2048_8192_SHA256,
        format!("{}.{}", p[0], p[1]).as_bytes(),
        &B64.decode(p[2])?,
    )
    .map_err(|_| "OP JWT signature differs from the fixture public key")?;
    Ok(serde_json::from_slice(&B64.decode(p[1])?)?)
}

pub(crate) struct Issued {
    pub(crate) access: String,
    pub(crate) id: String,
    pub(crate) refresh: String,
    pub(crate) jti: String,
}

const FORM: (&str, &str) = ("content-type", "application/x-www-form-urlencoded");
fn json_headers(token: bool) -> Value {
    let mut h = json!({"vary":"Origin","content-type":"application/json"});
    if token {
        h["cache-control"] = json!("no-store");
        h["pragma"] = json!("no-cache");
    }
    h
}
pub(crate) fn oauth_error(token: bool, kind: &str, description: &str) -> Expected {
    let status = match kind {
        "invalid_client" => 401,
        "server_error" => 500,
        _ => 400,
    };
    let mut error = json!({"error":kind});
    if !description.is_empty() {
        error["error_description"] = json!(description)
    }
    let mut headers = json_headers(token);
    if kind == "invalid_client" {
        headers["www-authenticate"] = json!("Basic realm=\"authserver\"");
    }
    (status, headers, json!(format!("{error}\n")))
}

pub(crate) fn challenge(scheme: &str, message: &str) -> Expected {
    let mut expected = grants::plain(401, message);
    expected.1["www-authenticate"] = json!(format!("{scheme} realm=\"authserver\""));
    expected
}

fn within(value: &Value, started: i64) -> Result<i64, Err> {
    let n = value.as_i64().ok_or("missing issuance time")?;
    if !(started..=jiff::Timestamp::now().as_second()).contains(&n) {
        return Err("issuance time outside request".into());
    }
    Ok(n)
}
fn expiry(row: &Value, name: &str, start: i64, seconds: i64) -> Result<i64, Err> {
    let n = row[name]
        .as_str()
        .ok_or("missing credential expiry")?
        .parse::<jiff::Timestamp>()?
        .as_second();
    within(&json!(n - seconds), start)?;
    Ok(n)
}
fn hex_id(field: &Value, n: usize) -> Result<String, Err> {
    Ok(field
        .as_str()
        .filter(|s| {
            s.len() == n
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
        .ok_or("invalid provider identifier")?
        .to_owned())
}

fn identity(state: &Value, user: i64) -> Result<(&str, &str), Err> {
    let actor = state["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == user)
        .ok_or("fixture account missing")?;
    let email = actor["email"].as_str().ok_or("missing account email")?;
    Ok((
        email,
        actor["display_name"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(email),
    ))
}

fn revoke_row(x: &mut Exchange, id: &str) -> Result<(), Err> {
    let key = json!(id);
    let actual = check::row_mut(&mut x.after["tokens"], "id", &key)?;
    let expected = check::row_mut(&mut x.wanted["tokens"], "id", &key)?;
    if !expected["revoked_at"].is_null() {
        return Err("fixture token already revoked".into());
    }
    timestamp(&actual["revoked_at"], x.started)?;
    expected["revoked_at"] = actual["revoked_at"].clone();
    Ok(())
}

fn consume(x: &mut Exchange, id: &str) -> Result<(), Err> {
    let rows = x.wanted["requests"].as_array_mut().unwrap();
    let i = rows
        .iter()
        .position(|r| r["id"] == id)
        .ok_or("pending authorization missing")?;
    rows.remove(i);
    Ok(())
}

/// A fresh grant first commits its access row and then attaches the refresh
/// secret. A rotation writes the successor and retirement in one transaction.
fn anchor(
    x: &mut Exchange,
    owner: i64,
    scopes: &[&str],
    previous: Option<&Issued>,
    refresh: Option<&str>,
) -> Result<(String, i64), Err> {
    let predecessor = if let Some(token) = previous {
        let row = check::row_mut(&mut x.wanted["tokens"], "id", &json!(token.jti))?.clone();
        revoke_row(x, &token.jti)?;
        Some(row)
    } else {
        None
    };
    let rows = x.wanted["tokens"].as_array_mut().unwrap();
    let row = &x.after["tokens"][rows.len()];
    let id = hex_id(&row["id"], 32)?;
    if rows.iter().any(|r| r["id"] == id) {
        return Err("access row ID reused".into());
    }
    timestamp(&row["created_at"], x.started)?;
    let exp = expiry(row, "expires_at", x.started, 300)?;
    let mut expected = json!({"id":id,"client_id":CLIENT,"user_id":owner,"subject":owner.to_string(),
        "scopes":scopes,"created_at":row["created_at"],"expires_at":row["expires_at"],"revoked_at":null,
        "refresh_token_hash":null,"refresh_expires_at":null,"refresh_family":null,"refresh_family_expires_at":null,
        "auth_time":AUTH_TIME,"acr":"aal2","amr":["pwd","user","swk"]});
    if let Some(secret) = refresh {
        let hash = digest(secret);
        if rows.iter().any(|r| r["refresh_token_hash"] == hash) {
            return Err("refresh secret reused".into());
        }
        expected["refresh_token_hash"] = json!(hash);
        expiry(row, "refresh_expires_at", x.started, 30 * 86400)?;
        expected["refresh_expires_at"] = row["refresh_expires_at"].clone();
        if let Some(old) = predecessor {
            expected["refresh_family"] = old["refresh_family"].clone();
            expected["refresh_family_expires_at"] = old["refresh_family_expires_at"].clone();
        } else {
            expiry(row, "refresh_family_expires_at", x.started, 90 * 86400)?;
            expected["refresh_family"] = json!(id);
            expected["refresh_family_expires_at"] = row["refresh_family_expires_at"].clone();
        }
    }
    rows.push(expected);
    Ok((id, exp))
}

fn half_hash(s: &str) -> String {
    B64.encode(&Sha256::digest(s.as_bytes())[..16])
}

fn issued(
    mut x: Exchange,
    owner: i64,
    code: Option<&str>,
    previous: Option<&Issued>,
    scopes: &[&str],
) -> Result<Issued, Err> {
    let body: Value = serde_json::from_str(&x.reply.2)?;
    let access = body["access_token"]
        .as_str()
        .ok_or("missing access token")?
        .to_owned();
    let refresh = if previous.is_some() || scopes.contains(&"offline_access") {
        Some(hex_id(&body["refresh_token"], 64)?)
    } else {
        None
    };
    let (jti, exp) = anchor(&mut x, owner, scopes, previous, refresh.as_deref())?;
    let ac = jwt(&access)?;
    let sub = owner.to_string();
    let iat = within(&ac["iat"], x.started)?;
    check::same(
        "provider access claims",
        &json!({"iss":ISSUER,"sub":sub,"aud":[CLIENT],"exp":exp,
        "iat":iat,"nbf":iat,"client_id":CLIENT,"jti":jti}),
        &ac,
    )?;
    let id = if scopes.contains(&"openid") {
        let id = body["id_token"].as_str().ok_or("missing ID token")?;
        let ic = jwt(id)?;
        let signed = within(&ic["iat"], iat)?;
        let mut expected = json!({"iss":ISSUER,"sub":sub,"aud":[CLIENT],"exp":signed+300,"iat":signed,
            "azp":CLIENT,"client_id":CLIENT,"acr":"aal2","amr":["pwd","user","swk"],"auth_time":1700000000,
            "at_hash":half_hash(&access)});
        let (email, name) = identity(&x.wanted, owner)?;
        if scopes.contains(&"email") {
            expected["email"] = json!(email);
            expected["email_verified"] = json!(true);
        }
        if scopes.contains(&"profile") {
            expected["name"] = json!(name);
        }
        if let Some(code) = code {
            expected["nonce"] = json!("nonce-339");
            expected["c_hash"] = json!(half_hash(code));
        }
        check::same("provider ID claims", &expected, &ic)?;
        id.to_owned()
    } else {
        if body.get("id_token").is_some() {
            return Err("ID token returned without the openid scope".into());
        }
        String::new()
    };
    let seconds = body["expires_in"]
        .as_i64()
        .ok_or("missing token validity")?;
    if !(exp - jiff::Timestamp::now().as_second() - 1..=300).contains(&seconds) {
        return Err("wire validity disagrees with expiry".into());
    }
    let mut wire = format!(r#"{{"access_token":"{access}","token_type":"Bearer""#);
    if let Some(secret) = &refresh {
        wire.push_str(&format!(r#","refresh_token":"{secret}""#));
    }
    wire.push_str(&format!(r#","expires_in":{seconds}"#));
    if !id.is_empty() {
        wire.push_str(&format!(r#","id_token":"{id}""#));
    }
    if !scopes.is_empty() {
        wire.push_str(&format!(r#","scope":"{}""#, scopes.join(" ")));
    }
    wire.push_str("}\n");
    x.verify((200, json_headers(true), json!(wire)))?;
    Ok(Issued {
        access,
        id,
        refresh: refresh.unwrap_or_default(),
        jti,
    })
}

fn payload(code: &str) -> String {
    format!("grant_type=authorization_code&client_id={CLIENT}&code={code}&redirect_uri=https%3A%2F%2Frp.idfed1.test%2Fcallback&code_verifier={VERIFIER}")
}
async fn issue_code(env: &Env, id: &str, code: &str) -> Result<Issued, Err> {
    let mut x = env
        .send("POST", "/oauth/token", payload(code), &[FORM])
        .await?;
    consume(&mut x, id)?;
    issued(x, env.a.user, Some(code), None, &SCOPES)
}
pub(crate) async fn fresh(env: &Env) -> Result<Issued, Err> {
    let (id, code) = code(env).await?;
    issue_code(env, &id, &code).await
}
pub(crate) async fn exchange(kind: &str) -> Result<(), Err> {
    grants::both(kind, code_exchange).await
}
async fn code_exchange(env: &Env, kind: &str) -> Result<(), Err> {
    let scoped: Option<&[&str]> = match kind {
        "empty-scope" => Some(&[]),
        "oauth-only" => Some(&SCOPES[1..]),
        "openid-only" => Some(&["openid"]),
        _ => None,
    };
    if let Some(scopes) = scoped {
        let id = grants::pending_scopes(env, "S256", scopes).await?;
        let auth = session(env, false).await?;
        grants::complete_flow(env, &id, &auth).await?;
        let code = grants::publish_code(env, &id, &auth).await?;
        let mut x = env
            .send("POST", "/oauth/token", payload(&code), &[FORM])
            .await?;
        consume(&mut x, &id)?;
        let first = issued(x, env.a.user, Some(&code), None, scopes)?;
        env.send("POST", "/oauth/token", payload(&code), &[FORM])
            .await?
            .verify(oauth_error(true, "invalid_grant", "invalid code"))?;
        if kind == "oauth-only" {
            let request = format!(
                "grant_type=refresh_token&client_id={CLIENT}&refresh_token={}",
                first.refresh
            );
            let next = env.send("POST", "/oauth/token", request, &[FORM]).await?;
            issued(next, env.a.user, None, Some(&first), scopes)?;
        }
        return Ok(());
    }
    if matches!(
        kind,
        "confidential" | "wrong-secret" | "confidential-basic" | "mixed-auth"
    ) {
        env.c
            .execute(
                "UPDATE oidc_clients SET client_type='confidential' WHERE id=$1",
                &[&CLIENT],
            )
            .await?;
    }
    let (id, code) = code_method(
        env,
        match kind {
            "pkce-plain" => "plain",
            "pkce-absent" => "none",
            _ => "S256",
        },
    )
    .await?;
    if kind == "access-statement" {
        env.fail_writes("insert").await?;
    }
    if kind == "attach-statement" {
        env.fail_writes("attach").await?;
    }
    if kind == "repeat" {
        issue_code(env, &id, &code).await?;
    }
    let mut payload = payload(&code);
    match kind {
        "cross-tenant" => {
            payload = payload.replace(
                &format!("client_id={CLIENT}"),
                &format!("client_id={OTHER}"),
            )
        }
        "malformed-form" => payload = payload.replace(&format!("code={code}"), "code=%ZZ"),
        "invalid-input" => payload = payload.replace(&format!("code={code}"), "code=missing-code"),
        "pkce-wrong" => payload = payload.replace(VERIFIER, "wrong-verifier"),
        "pkce-missing" | "pkce-absent" => {
            payload = payload.replace(&format!("&code_verifier={VERIFIER}"), "")
        }
        "redirect-mismatch" => payload = payload.replace("rp.idfed1.test", "foreign.idfed1.test"),
        "confidential" | "mixed-auth" => payload.push_str("&client_secret=client-secret-339"),
        "wrong-secret" => payload.push_str("&client_secret=wrong"),
        _ => {}
    }
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(if kind == "invalid-basic" {
            format!("{CLIENT}:%ZZ")
        } else {
            format!("{CLIENT}:client-secret-339")
        })
    );
    let mut headers = vec![("content-type", "application/x-www-form-urlencoded")];
    if matches!(kind, "confidential-basic" | "mixed-auth" | "invalid-basic") {
        headers.push(("authorization", basic.as_str()));
    }
    let mut x = env.send("POST", "/oauth/token", payload, &headers).await?;
    let (kind, description, consumed) = match kind {
        "success" | "confidential" | "confidential-basic" => {
            consume(&mut x, &id)?;
            issued(x, env.a.user, Some(&code), None, &SCOPES)?;
            return Ok(());
        }
        "cross-tenant" | "invalid-input" | "repeat" => ("invalid_grant", "invalid code", false),
        "invalid-basic" => ("invalid_client", "invalid basic auth header", false),
        "malformed-form" => ("invalid_request", "error parsing form", false),
        "wrong-secret" => ("invalid_client", "invalid client_id / client_secret", false),
        "mixed-auth" => (
            "invalid_request",
            "client authentication must not use more than one method",
            false,
        ),
        "pkce-plain" => ("invalid_grant", "unsupported code_challenge_method", true),
        "pkce-wrong" => ("invalid_grant", "invalid code_verifier", true),
        "pkce-missing" => ("invalid_request", "code_verifier required", true),
        "pkce-absent" => ("invalid_request", "PKCE required", true),
        "redirect-mismatch" => ("invalid_grant", "redirect_uri does not correspond", true),
        "access-statement" => (
            "server_error",
            "create access token: database unavailable",
            true,
        ),
        "attach-statement" => {
            consume(&mut x, &id)?;
            anchor(&mut x, env.a.user, &SCOPES, None, None)?;
            return x.verify(oauth_error(
                true,
                "server_error",
                "set refresh hash: database unavailable",
            ));
        }
        _ => return Err("unknown code exchange scenario".into()),
    };
    if consumed {
        consume(&mut x, &id)?;
    }
    x.verify(oauth_error(true, kind, description))
}
pub(crate) async fn refresh(kind: &str) -> Result<(), Err> {
    grants::both(kind, rotate).await
}
async fn rotate(env: &Env, kind: &str) -> Result<(), Err> {
    let first = fresh(env).await?;
    if kind == "attach-statement" {
        env.fail_writes("attach").await?;
    }
    let mut payload = format!(
        "grant_type=refresh_token&client_id={CLIENT}&refresh_token={}",
        first.refresh
    );
    if kind == "cross-tenant" {
        payload = payload.replace(CLIENT, OTHER);
    }
    if kind == "invalid-input" {
        payload = payload.replace(&first.refresh, "bad-refresh");
    }
    if kind == "scope-widen" {
        payload.push_str("&scope=openid+admin");
    }
    if kind == "scope-narrow" {
        payload.push_str("&scope=openid+email");
    }
    if kind == "drop-openid" {
        let request = format!("{payload}&scope=email");
        let rotation = env.send("POST", "/oauth/token", request, &[FORM]).await?;
        let narrowed = issued(rotation, env.a.user, None, Some(&first), &["email"])?;
        let successor = format!(
            "grant_type=refresh_token&client_id={CLIENT}&refresh_token={}",
            narrowed.refresh
        );
        env.send(
            "POST",
            "/oauth/token",
            format!("{successor}&scope=openid"),
            &[FORM],
        )
        .await?
        .verify(oauth_error(true, "invalid_scope", ""))?;
        let inherited = env.send("POST", "/oauth/token", successor, &[FORM]).await?;
        let last = issued(inherited, env.a.user, None, Some(&narrowed), &["email"])?;
        let mut replay = env.send("POST", "/oauth/token", payload, &[FORM]).await?;
        revoke_row(&mut replay, &last.jti)?;
        return replay.verify(oauth_error(true, "invalid_grant", ""));
    }
    let prior = if kind == "repeat" {
        let x = env
            .send("POST", "/oauth/token", payload.clone(), &[FORM])
            .await?;
        Some(issued(x, env.a.user, None, Some(&first), &SCOPES)?)
    } else {
        None
    };
    let mut x = env.send("POST", "/oauth/token", payload, &[FORM]).await?;
    match kind {
        "success" | "scope-narrow" => {
            let scopes = if kind == "scope-narrow" {
                &SCOPES[..2]
            } else {
                &SCOPES
            };
            issued(x, env.a.user, None, Some(&first), scopes)?;
            Ok(())
        }
        "cross-tenant" | "invalid-input" => x.verify(oauth_error(true, "invalid_grant", "")),
        "scope-widen" => x.verify(oauth_error(true, "invalid_scope", "")),
        "attach-statement" => x.verify(oauth_error(
            true,
            "server_error",
            "refresh rotation: database unavailable",
        )),
        "repeat" => {
            revoke_row(&mut x, &prior.ok_or("missing prior rotation")?.jti)?;
            x.verify(oauth_error(true, "invalid_grant", ""))
        }
        _ => Err("unknown refresh scenario".into()),
    }
}

fn profile_reply(x: &Exchange, owner: i64) -> Result<Expected, Err> {
    let (email, name) = identity(&x.wanted, owner)?;
    let wire = format!(
        "{{\"sub\":\"{owner}\",\"name\":{},\"email\":{},\"email_verified\":true}}\n",
        json!(name),
        json!(email)
    );
    Ok((200, json_headers(false), json!(wire)))
}

pub(crate) async fn profile(env: &Env, issued: &Issued, active: bool) -> Result<(), Err> {
    let x = env
        .send(
            "GET",
            "/userinfo",
            String::new(),
            &[("authorization", &format!("Bearer {}", issued.access))],
        )
        .await?;
    let expected = if active {
        profile_reply(&x, env.a.user)?
    } else {
        (403, json_headers(false), json!("{}\n"))
    };
    x.verify(expected)
}

pub(crate) async fn revoke(env: &Env, issued: &Issued) -> Result<(), Err> {
    let mut x = env
        .send(
            "POST",
            "/revoke",
            format!("client_id={CLIENT}&token={}", issued.access),
            &[FORM],
        )
        .await?;
    revoke_row(&mut x, &issued.jti)?;
    x.verify((200, json_headers(false), json!("")))
}

pub(crate) async fn consumer(route: &str, kind: &str) -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    for public in [false, true] {
        let env = Env::start(public).await?;
        let result = async {
            let first = fresh(&env).await?;
            if kind == "repeat" {
                consume_case(&env, &first, route, "success").await?;
            }
            consume_case(&env, &first, route, kind).await
        }
        .await;
        env.close().await?;
        result?;
    }
    Ok(())
}

async fn consume_case(env: &Env, first: &Issued, route: &str, kind: &str) -> Result<(), Err> {
    let legacy = if kind == "legacy" {
        use cfb_mode::cipher::{AsyncStreamCipher, KeyIvInit};
        struct KeyLen;
        impl ring::hkdf::KeyType for KeyLen {
            fn len(&self) -> usize {
                32
            }
        }
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../tests/conformance/identity-login/keys.json"
        ))?;
        let mut key = [0; 32];
        ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, b"mailserver-oidc-cryptokey-v1")
            .extract(fixture["secret"].as_str().unwrap().as_bytes())
            .expand(&[b""], KeyLen)
            .map_err(|_| "fixture HKDF")?
            .fill(&mut key)
            .map_err(|_| "fixture key")?;
        let iv = [7; 16];
        let mut encrypted = format!("{}:{}", first.jti, env.a.user).into_bytes();
        cfb_mode::Encryptor::<aes::Aes256>::new_from_slices(&key, &iv)
            .map_err(|_| "fixture CFB")?
            .encrypt(&mut encrypted);
        let mut raw = iv.to_vec();
        raw.extend(encrypted);
        Some(B64.encode(raw))
    } else {
        None
    };
    if kind == "statement-failure" {
        env.fail_writes("revoke").await?;
    }
    if kind == "invalid-statement" {
        env.fail_writes("statement").await?;
    }
    let other = kind == "cross-tenant";
    let bad = matches!(kind, "invalid-input" | "invalid-statement");
    let token = if bad {
        "invalid-token"
    } else {
        legacy.as_deref().unwrap_or(&first.access)
    };
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!(
            "{}:client-secret-339",
            if other { OTHER } else { CLIENT }
        ))
    );
    let bearer = if other {
        session(env, true).await?
    } else {
        format!("Bearer {token}")
    };
    let path = if route == "introspect" {
        "/oauth/introspect".to_owned()
    } else {
        format!("/{route}")
    };
    let mut payload = match route {
        "userinfo" => String::new(),
        "end_session" => format!(
            "id_token_hint={}&client_id={}",
            if bad { "invalid-token" } else { &first.id },
            if other { OTHER } else { CLIENT }
        ),
        _ => format!(
            "token={token}&client_id={}",
            if other { OTHER } else { CLIENT }
        ),
    };
    if kind == "post-secret" {
        payload.push_str("&client_secret=client-secret-339");
    }
    let method = if route == "userinfo" { "GET" } else { "POST" };
    let mut headers = vec![("content-type", "application/x-www-form-urlencoded")];
    if route == "userinfo" {
        headers.push(("authorization", bearer.as_str()));
    }
    if route == "introspect" && kind != "post-secret" {
        headers.push(("authorization", basic.as_str()));
    }
    let mut x = env.send(method, &path, payload, &headers).await?;
    let expected = match (route, kind) {
        ("userinfo", "success") => profile_reply(&x, env.a.user)?,
        ("userinfo", "legacy" | "invalid-input" | "cross-tenant") => {
            challenge("Bearer", "access token invalid")
        }
        ("introspect", "success") => {
            let wire = format!(
                "{{\"active\":true,\"scope\":\"{}\",\"client_id\":\"{CLIENT}\",\"sub\":\"{}\"}}\n",
                SCOPES.join(" "),
                env.a.user
            );
            (200, json_headers(false), json!(wire))
        }
        ("introspect", "post-secret") => challenge(
            "Basic",
            "ErrorType=invalid_client Parent=no client credentials provided",
        ),
        ("introspect", "legacy" | "cross-tenant" | "invalid-input") => {
            (200, json_headers(false), json!("{\"active\":false}\n"))
        }
        ("revoke", "success") => {
            revoke_row(&mut x, &first.jti)?;
            (200, json_headers(false), json!(""))
        }
        ("revoke", "legacy" | "invalid-input" | "cross-tenant" | "repeat") => {
            (200, json_headers(false), json!(""))
        }
        ("revoke", "statement-failure" | "invalid-statement") => {
            oauth_error(false, "server_error", "token revocation failed")
        }
        ("end_session", "success" | "repeat") => {
            if kind == "success" {
                revoke_row(&mut x, &first.jti)?;
            }
            (302, json!({"location":"/","vary":"Origin"}), json!(""))
        }
        ("end_session", "cross-tenant") => oauth_error(
            false,
            "invalid_request",
            "client_id does not match azp of id_token_hint",
        ),
        ("end_session", "invalid-input") => {
            oauth_error(false, "invalid_request", "id_token_hint invalid")
        }
        ("end_session", "statement-failure") => {
            oauth_error(false, "server_error", "error terminating session")
        }
        _ => return Err("unknown token consumer scenario".into()),
    };
    x.verify(expected)
}
