//! Mixed WS/SSE presence and the default shared 1000 connection budget.
use super::super::{
    expect_frame, initial_state,
    push::{self, Failure, REQUEST_ID},
    stream_headers, wire, BoxError, Frames,
};
use crate::common;
use futures_util::{SinkExt, StreamExt};
use hyper::{body::Incoming, Request, Response};
use serde_json::{json, Value};
use setjoin_conformance::check;
use setjoin_conformance::fixture;
use std::{net::SocketAddr, time::Duration};
use tokio_tungstenite::{
    tungstenite::{client::IntoClientRequest, Message},
    MaybeTlsStream, WebSocketStream,
};
type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

pub async fn presence(address: SocketAddr, user: i64) -> Result<bool, BoxError> {
    presence_of(address, user, user).await
}

pub async fn presence_of(address: SocketAddr, viewer: i64, user: i64) -> Result<bool, BoxError> {
    let response = common::send(
        address,
        Request::builder()
            .header("x-request-id", REQUEST_ID)
            .uri(format!("http://{address}/api/chat/presence?userIds={user}"))
            .header(
                "authorization",
                format!("Bearer {}", common::recovery_token(viewer)),
            )
            .body(common::full(""))?,
    )
    .await;
    let (head, body) = response.into_parts();
    let bytes = http_body_util::BodyExt::collect(body).await?.to_bytes();
    wire::framed(
        head.status.as_u16(),
        &head.headers,
        &bytes,
        200,
        "application/json",
        REQUEST_ID,
        &[],
    )?;
    let value: Value = serde_json::from_slice(&bytes)?;
    let online = value[user.to_string()]
        .as_bool()
        .ok_or("presence value missing")?;
    check::same("presence", &json!({user.to_string():online}), &value)?;
    Ok(online)
}
async fn ws(address: SocketAddr, user: i64) -> Result<Socket, BoxError> {
    let mut request = format!("ws://{address}/jmap/ws").into_client_request()?;
    request.headers_mut().insert(
        "cookie",
        format!("access_token={}", common::recovery_token(user)).parse()?,
    );

    let (mut socket, response) = tokio_tungstenite::connect_async(request).await?;
    push::upgrade(&response)?;
    push::ready(&mut socket).await?;
    Ok(socket)
}
async fn sse(address: SocketAddr, user: i64, query: &str) -> Result<Response<Incoming>, BoxError> {
    Ok(common::send(
        address,
        Request::builder()
            .header("x-request-id", REQUEST_ID)
            .uri(format!("http://{address}/jmap/eventsource?{query}"))
            .header(
                "authorization",
                format!("Bearer {}", common::recovery_token(user)),
            )
            .body(common::full(""))?,
    )
    .await)
}
async fn close(socket: &mut Socket) -> Result<(), BoxError> {
    socket.close(None).await?;
    tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(frame) = socket.next().await {
            match frame {
                Ok(Message::Ping(_)) => socket.flush().await?,
                Ok(_) => {}
                Err(_) => break,
            }
        }
        Ok::<_, BoxError>(())
    })
    .await??;
    Ok(())
}

pub async fn observe(
    case: &str,
    address: SocketAddr,
    a: &fixture::Account,
    first: Frames,
    before: Option<bool>,
) -> Result<(), BoxError> {
    let body = initial_state(a);
    if case == "resource-presence" {
        let mut states = vec![
            before.ok_or("missing before presence")?,
            presence(address, a.user).await?,
        ];
        let mut socket = ws(address, a.user).await?;
        drop(first);
        states.push(presence(address, a.user).await?);
        close(&mut socket).await?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while presence(address, a.user).await? {
            if tokio::time::Instant::now() >= deadline {
                return Err("last push connection stayed present".into());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        states.push(false);

        if states != [false, true, true, false] {
            return Err(
                "SSE and WebSocket presence did not follow the last active connection".into(),
            );
        }
        return Ok(());
    }
    let (stop, receive) = tokio::sync::watch::channel(false);
    let mut clients = tokio::task::JoinSet::new();
    let mut controls = Vec::new();
    for _ in 0..998 {
        let mut socket = ws(address, a.user).await?;
        let (release, released) = tokio::sync::oneshot::channel();
        controls.push(release);
        let mut receive = receive.clone();
        clients.spawn(async move {
   tokio::pin!(released);
   loop {tokio::select!{
    _=&mut released=>return close(&mut socket).await,
    _=receive.changed()=>return close(&mut socket).await,
    frame=socket.next()=>match frame {Some(Ok(Message::Ping(_)))=>socket.flush().await?,Some(Ok(_))=>{},Some(Err(error))=>return Err(error.into()),None=>return Err("WS closed before budget test finished".into())},
   }}
  });
    }
    let response = sse(address, a.user, "closeafter=no").await?;
    stream_headers(&response, false)?;
    let mut last = Frames {
        body: response.into_body(),
        buffer: Vec::new(),
    };
    if last.next().await? != body {
        return Err("connection1000 state changed".into());
    }
    let mut request = format!("ws://{address}/jmap/ws").into_client_request()?;
    request.headers_mut().insert(
        "cookie",
        format!("access_token={}", common::recovery_token(a.user)).parse()?,
    );

    request
        .headers_mut()
        .insert("x-request-id", REQUEST_ID.parse()?);
    let Err(tokio_tungstenite::tungstenite::Error::Http(response)) =
        tokio_tungstenite::connect_async(request).await
    else {
        return Err("expected rejection of WebSocket connection 1001".into());
    };
    let over = Failure::Plain(503, "too many connections\n");
    over.check(
        response.status().as_u16(),
        response.headers(),
        response.body().as_deref().unwrap_or_default(),
    )?;
    let denied = sse(address, a.user, "closeafter=state").await?;
    let (head, body_bytes) = denied.into_parts();
    let bytes = http_body_util::BodyExt::collect(body_bytes)
        .await?
        .to_bytes();
    over.check(head.status.as_u16(), &head.headers, &bytes)?;
    controls
        .remove(0)
        .send(())
        .map_err(|_| "budget client ended before release")?;
    clients
        .join_next()
        .await
        .ok_or("missing released client")???;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);

    loop {
        let response = sse(address, a.user, "closeafter=state").await?;
        if response.status() == 200 {
            stream_headers(&response, false)?;
            expect_frame(
                &body,
                std::str::from_utf8(&common::body_bytes(response).await)?,
            )?;
            break;
        }
        let (head, payload) = response.into_parts();
        let bytes = http_body_util::BodyExt::collect(payload).await?.to_bytes();
        over.check(head.status.as_u16(), &head.headers, &bytes)?;
        if tokio::time::Instant::now() >= deadline {
            return Err("released push budget did not recover".into());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let _ = stop.send(true);
    while let Some(client) = clients.join_next().await {
        client??;
    }
    drop(last);
    drop(first);
    Ok(())
}
