//! clamd framing, serialized connection reuse and fail-closed scan errors.
use crate::BoxStream;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UnixStream},
    sync::Mutex,
    time::Instant,
};
const TIMEOUT: Duration = Duration::from_secs(30);
struct Cached {
    stream: BoxStream,
    at: Instant,
}
pub(crate) struct ClamAv {
    addr: String,
    cached: Mutex<Option<Cached>>,
}
impl ClamAv {
    pub fn new(addr: String) -> Arc<Self> {
        Arc::new(Self {
            addr,
            cached: Mutex::new(None),
        })
    }
    async fn dial(&self) -> Result<Cached, ()> {
        let stream: BoxStream = tokio::time::timeout(TIMEOUT, async {
            if self.addr.starts_with(['/', '.']) {
                Ok::<BoxStream, std::io::Error>(Box::new(UnixStream::connect(&self.addr).await?))
            } else {
                Ok::<BoxStream, std::io::Error>(Box::new(TcpStream::connect(&self.addr).await?))
            }
        })
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
        Ok(Cached {
            stream,
            at: Instant::now(),
        })
    }
    async fn round_trip(stream: &mut BoxStream, data: Option<&[u8]>) -> Result<Vec<u8>, ()> {
        tokio::time::timeout(TIMEOUT, async {
            if let Some(data) = data {
                stream.write_all(b"nINSTREAM\n").await?;
                for chunk in data.chunks(4096) {
                    stream.write_u32(chunk.len() as u32).await?;
                    stream.write_all(chunk).await?;
                }
                stream.write_u32(0).await?;
            } else {
                stream.write_all(b"nPING\n").await?;
            }
            stream.flush().await?;
            let mut reply = Vec::new();
            loop {
                let byte = stream.read_u8().await?;
                reply.push(byte);
                if byte == b'\n' {
                    break;
                }
            }
            Ok::<_, std::io::Error>(reply)
        })
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
    }
    async fn exchange(&self, data: Option<&[u8]>) -> Result<Vec<u8>, ()> {
        let mut cache = self.cached.lock().await;
        let stale = cache.take().filter(|c| c.at.elapsed() < TIMEOUT);
        let (mut cached, from_cache) = match stale {
            Some(c) => (c, true),
            None => (self.dial().await?, false),
        };
        let reply = match Self::round_trip(&mut cached.stream, data).await {
            Ok(reply) => reply,
            // #325: a cached connection remotely closed after PING must not
            // condemn the next clean message; retry once on a fresh dial.
            Err(()) if from_cache => {
                cached = self.dial().await?;
                Self::round_trip(&mut cached.stream, data).await?
            }
            Err(()) => return Err(()),
        };
        // A cancellation/error drops the taken connection; only an entire valid
        // exchange can put it back.
        let valid = if data.is_none() {
            ping_reply(&reply)
        } else {
            scan_reply(&reply).is_ok()
        };
        if valid {
            *cache = Some(cached);
            Ok(reply)
        } else {
            Err(())
        }
    }
    pub async fn ping(&self) {
        let _ = self.exchange(None).await;
    }
    pub async fn scan(&self, data: &[u8]) -> Result<Vec<u8>, ()> {
        scan_reply(&self.exchange(Some(data)).await?)
    }
}
fn ping_reply(reply: &[u8]) -> bool {
    matches!(reply, b"PONG\n" | b"PONG\r\n")
}
fn scan_reply(reply: &[u8]) -> Result<Vec<u8>, ()> {
    let line = reply
        .strip_suffix(b"\r\n")
        .or_else(|| reply.strip_suffix(b"\n"))
        .ok_or(())?;
    let status = line.strip_prefix(b"stream: ").ok_or(())?;
    if status == b"OK" {
        return Ok(Vec::new());
    }
    // An empty detection name is indistinguishable from a clean result.
    let name = status.strip_suffix(b" FOUND").ok_or(())?;
    if name.is_empty() || name.trim_ascii() != name || name.iter().any(u8::is_ascii_control) {
        return Err(());
    }
    Ok(name.to_vec())
}

#[cfg(test)]
mod tests {
    use super::{ping_reply, scan_reply};

    #[test]
    fn ping_requires_a_complete_pong_before_reuse() {
        assert!(ping_reply(b"PONG\n"));
        assert!(ping_reply(b"PONG\r\n"));
        assert!(!ping_reply(b"PONG ERROR\n"));
        assert!(!ping_reply(b"NOT PONG\n"));
    }

    #[test]
    fn instream_accepts_only_complete_scan_results() {
        assert_eq!(scan_reply(b"stream: OK\n"), Ok(Vec::new()));
        assert_eq!(scan_reply(b"stream: OK\r\n"), Ok(Vec::new()));
        assert_eq!(
            scan_reply(b"stream: Test.Signature FOUND\n"),
            Ok(b"Test.Signature".to_vec())
        );
        for reply in [
            "stream: NOT OK\n",
            "stream: OK",
            "other: OK\n",
            "stream:  FOUND\n",
            "stream: Test.Signature FOUND ERROR\n",
            "stream: Test.Signature FOUND\0\n",
        ] {
            assert_eq!(scan_reply(reply.as_bytes()), Err(()), "{reply:?}");
        }
    }
}
