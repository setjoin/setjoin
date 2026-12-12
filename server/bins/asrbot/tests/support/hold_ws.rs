//! Keep the actual LiveKit handshake pending until the test releases it. This
//! distinguishes an admitted room from one whose runner has already failed.

use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

pub struct HoldWs {
    addr: SocketAddr,
    opened: mpsc::UnboundedReceiver<oneshot::Sender<()>>,
    held: Vec<oneshot::Sender<()>>,
}

impl HoldWs {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hold");
        let addr = listener.local_addr().expect("addr");
        let (tx, opened) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    if let Ok(ws) = tokio_tungstenite::accept_async(stream).await {
                        let (close, rx) = oneshot::channel();
                        if tx.send(close).is_ok() {
                            let _ = rx.await;
                        }
                        drop(ws);
                    }
                });
            }
        });
        Self {
            addr,
            opened,
            held: vec![],
        }
    }

    pub async fn wait_for_join(&mut self) {
        let close = tokio::time::timeout(Duration::from_secs(4), self.opened.recv())
            .await
            .expect("admitted room must connect")
            .expect("listener");
        self.held.push(close);
    }

    pub fn release(&mut self) {
        assert!(self.opened.is_empty(), "unexpected extra join");
        for close in self.held.drain(..) {
            close.send(()).expect("admission still held");
        }
    }

    pub fn url(&self) -> String {
        format!("ws://{}", self.addr)
    }
}
