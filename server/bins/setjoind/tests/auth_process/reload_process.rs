//! SIGHUP and HTTP must agree on one live internal-key generation.
use super::{run_case, AuthFixture};
use serde_json::{json, Value};
use setjoin_conformance::{check, fixture};
use sha2::{Digest, Sha256};

fn start(fx: &AuthFixture, command: &mut Command) -> super::OwnedChild {
    if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
        command.env("LLVM_PROFILE_FILE", profile);
    }
    fx.start(command)
}
use std::process::Command;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn status(addr: std::net::SocketAddr, key: &str) -> Result<u16, String> {
    status_at(addr, key, "/auth/introspect").await
}
async fn status_at(addr: std::net::SocketAddr, key: &str, path: &str) -> Result<u16, String> {
    Ok(response_at(addr, key, path).await?["status"]
        .as_u64()
        .unwrap() as u16)
}
async fn response_at(
    addr: std::net::SocketAddr,
    key: &str,
    path: &str,
) -> Result<serde_json::Value, String> {
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| e.to_string())?;
    let body = r#"{"token":"unknown"}"#;
    stream.write_all(format!("POST {path} HTTP/1.1\r\nHost: auth.test\r\nAuthorization: Bearer {key}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.map_err(|e|e.to_string())?;
    let mut raw = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        stream.read_to_end(&mut raw),
    )
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;
    let raw = String::from_utf8(raw).map_err(|e| e.to_string())?;
    let (head, body) = raw.split_once("\r\n\r\n").ok_or("missing response body")?;
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .ok_or("no status")?
        .parse()
        .map_err(|_| "bad status")?;
    let mut headers = serde_json::Map::new();
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.to_ascii_lowercase();
            if k == "content-length" && v.trim().parse::<usize>() != Ok(body.len()) {
                return Err(format!("{path} length mismatch"));
            }
            if !matches!(k.as_str(), "date" | "connection" | "content-length")
                && headers.insert(k.clone(), json!(v.trim())).is_some()
            {
                return Err(format!("{path} duplicate header {k}"));
            }
        }
    }
    Ok(serde_json::json!({"status":status,"headers":headers,"body":body}))
}
#[tokio::test]
async fn sighup_rearms_the_internal_key_without_rotating_signing_keys() {
    run(false).await;
}
#[tokio::test]
async fn sighup_does_not_mount_boot_disabled_internal_routes() {
    run(true).await;
}
async fn run(empty: bool) {
    run_case("IDLOGIN3-SIGHUP", async |fx| {
        let file = fx.dir.path().join("config.yaml");
        std::fs::write(
            &file,
            if empty {
                "internal:\n  api_key: \"\"\n"
            } else {
                "internal:\n  api_key: old-internal-key\n"
            },
        )
        .unwrap();
        let mut child = start(fx, fx.command().env("SETJOIN_CONFIG", &file));
        let result = check_reload(fx, &mut child, &file, empty).await;
        fx.stop(&mut child);
        assert!(result.is_ok(), "{result:?}");
    })
    .await;
}

async fn assert_private_routes_unmounted(addr: std::net::SocketAddr) -> Result<(), String> {
    for path in ["/auth/scim/disable", "/admin/reload"] {
        let response = response_at(addr, "new-internal-key", path).await?;
        check::same(
            path,
            &json!({"status":404,"body":"404 page not found\n",
                "headers":{"content-type":"text/plain; charset=utf-8","x-content-type-options":"nosniff"}}),
            &response,
        )?;
    }
    Ok(())
}

async fn check_reload(
    fx: &super::AuthFixture,
    child: &mut super::OwnedChild,
    file: &std::path::Path,
    empty: bool,
) -> Result<(), String> {
    let addr = fx.addr;
    let mut ready = false;
    for _ in 0..500 {
        if status(addr, "old-internal-key").await == Ok(if empty { 401 } else { 200 }) {
            ready = true;
            break;
        }
        if child.child.try_wait().map_err(|e| e.to_string())?.is_some() {
            return Err("auth exited before readiness".to_owned());
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    if !ready {
        return Err("auth readiness deadline".to_owned());
    }
    if empty {
        assert_private_routes_unmounted(addr).await?;
    }
    std::fs::write(file, "internal:\n  api_key: new-internal-key\n").map_err(|e| e.to_string())?;
    if !Command::new("kill")
        .args(["-HUP", &child.child.id().to_string()])
        .status()
        .map_err(|e| e.to_string())?
        .success()
    {
        return Err("could not signal owned auth child".to_owned());
    }
    let mut rearmed = false;
    for _ in 0..250 {
        if status(addr, "new-internal-key").await == Ok(200) {
            rearmed = true;
            break;
        }
        if child.child.try_wait().map_err(|e| e.to_string())?.is_some() {
            return Err("auth exited on SIGHUP".to_owned());
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    if !rearmed {
        return Err("SIGHUP never rearmed new key".to_owned());
    }
    if status(addr, "old-internal-key").await != Ok(401) {
        return Err("old internal key remains accepted".to_owned());
    }
    if empty {
        assert_private_routes_unmounted(addr).await?;
    }
    let kid: String = fx
        .owner
        .query_one("SELECT kid FROM signing_keys WHERE status='active'", &[])
        .await
        .map_err(|e| e.to_string())?
        .get(0);
    if kid != fx.keys["kid"].as_str().unwrap() {
        return Err("SIGHUP rotated signing keys".to_owned());
    }
    Ok(())
}

// A user who signed in before maintenance can keep working after a graceful
// restart. Each child gets its own pools, key cache and HTTP listener.
#[tokio::test]
async fn login_and_refresh_survive_graceful_restarts() {
    run_case("IDLOGIN2-restart", async |fx| {
        let c=&fx.owner;
        let a=fixture::account(c,"restart").await.unwrap();
        let email:String=c.query_one(
            "UPDATE users SET password_hash=$1,mfa_exempt=true WHERE id=$2 RETURNING email",
            &[&bcrypt::hash("Password1!",4).unwrap(), &a.user]
        ).await.unwrap().get(0);
        let receipts:Vec<String>=c.query("SELECT operation_id::text FROM rust_operation_receipts WHERE family='F21'", &[])
            .await.unwrap().iter().map(|r|r.get(0)).collect();
        let mut child=start(fx,&mut fx.command());
        let mut tokens=post(fx,"login",json!({"email":email,"password":"Password1!"})).await;
        fx.stop(&mut child);

        let mut family=None;
        let mut previous:Option<Vec<u8>>=None;
        for generation in 0..=2 {
            let hash=Sha256::digest(tokens["refresh_token"].as_str().unwrap().as_bytes()).to_vec();
            let row=c.query_one("SELECT family_id::text,previous_token_hash FROM oauth_tokens
                WHERE user_id=$1 AND token_hash=$2 AND revoked_at IS NULL AND rotated_at IS NULL",
                &[&a.user,&hash]).await.unwrap();
            let id:String=row.get(0);
            assert_eq!(&id,family.get_or_insert(id.clone()));
            assert!(row.get::<_,Option<Vec<u8>>>(1)==previous);
            let rotated:i64=c.query_one("SELECT count(*) FROM oauth_tokens WHERE user_id=$1 AND family_id::text=$2
                AND revoked_at IS NULL AND rotated_at IS NOT NULL",&[&a.user,&id]).await.unwrap().get(0);
            assert_eq!(rotated,generation);

            let mut child=start(fx,&mut fx.command());
            let session=fx.client.get(format!("http://{}/auth/session/token",fx.addr))
                .bearer_auth(tokens["access_token"].as_str().unwrap()).send().await.unwrap();
            assert_eq!(session.status(),200);
            check::same("session after restart",&json!({"access_token":tokens["access_token"]}),
                &session.json::<Value>().await.unwrap()).unwrap();
            if generation<2 {
                previous=Some(hash);
                tokens=post(fx,"refresh",json!({"refresh_token":tokens["refresh_token"]})).await;
            }
            fx.stop(&mut child);
        }
        c.execute("DELETE FROM rust_operation_receipts WHERE family='F21' AND operation_id::text<>ALL($1::text[])",&[&receipts]).await.unwrap();
        c.execute("DELETE FROM auth_event_log WHERE user_id=$1",&[&a.user]).await.unwrap();
        c.execute("DELETE FROM login_events WHERE user_id=$1",&[&a.user]).await.unwrap();
        fixture::remove(c,&a).await.unwrap();
    }).await;
}

async fn post(fx: &AuthFixture, operation: &str, input: Value) -> Value {
    let response = fx
        .client
        .post(format!("http://{}/auth/{operation}", fx.addr))
        .json(&input)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert!(!response.headers().contains_key("cache-control"));
    assert_eq!(response.headers()["content-type"], "application/json");
    let cookies = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .cloned()
        .collect::<Vec<_>>();
    let body: Value = response.json().await.unwrap();
    assert!(body["refresh_token"].is_string());
    let access = body["access_token"].as_str().expect("access token");
    check::same(
        operation,
        &json!({"access_token":access,"refresh_token":body["refresh_token"],"expires_in":3600}),
        &body,
    )
    .unwrap();
    if operation == "login" {
        assert_eq!(cookies.len(), 1);
        assert!(
            cookies[0]
                == format!(
                    "access_token={access}; Path=/; Max-Age=3600; HttpOnly; SameSite=Strict"
                )
        );
    } else {
        assert!(cookies.is_empty());
    }
    body
}
