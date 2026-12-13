//! Target the named settlement on a single-connection worker pool. Forward
//! earlier commits (including admission), cut the selected one, then allow
//! a fresh worker connection to resolve the ambiguous outcome.
use std::{
    io,
    sync::atomic::{AtomicBool, Ordering},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cut {
    BeforeCommit,
    AfterCommit,
}

pub struct Proxy {
    pub dsn: String,
    fired: oneshot::Receiver<Cut>,
    resumed: oneshot::Receiver<()>,
    task: JoinHandle<io::Result<()>>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Proxy {
    pub async fn start(dsn: &str, statement: &'static str, cut: Cut) -> Self {
        let config: tokio_postgres::Config = dsn.parse().unwrap();
        let host = match config.get_hosts().first() {
            Some(tokio_postgres::config::Host::Tcp(host)) => host.clone(),
            _ => panic!("a TCP worker DSN is required"),
        };
        let port = *config.get_ports().first().unwrap_or(&5432);
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let mut proxied = format!(
            "host=127.0.0.1 port={}",
            listener.local_addr().unwrap().port()
        );
        // As in common/commit, accept URI and keyword DSNs. Never log credentials.
        let mut add = |key: &str, value: &str| {
            let escaped = value.replace('\\', "\\\\").replace('\'', "\\'");
            proxied.push_str(&format!(" {key}='{escaped}'"));
        };
        if let Some(user) = config.get_user() {
            add("user", user);
        }
        if let Some(password) = config.get_password() {
            add("password", std::str::from_utf8(password).unwrap());
        }
        if let Some(database) = config.get_dbname() {
            add("dbname", database);
        }
        if let Some(options) = config.get_options() {
            add("options", options);
        }
        let (tx, fired) = oneshot::channel();
        let (resume, resumed) = oneshot::channel();
        let task = tokio::spawn(async move {
            let (client, _) = listener.accept().await?;
            let server = TcpStream::connect((host.as_str(), port)).await?;
            client.set_nodelay(true)?;
            server.set_nodelay(true)?;
            intercept(client, server, statement.as_bytes(), cut).await?;
            let _ = tx.send(cut);
            let mut first = Some(resume);
            loop {
                let (mut client, _) = listener.accept().await?;
                let mut server = TcpStream::connect((host.as_str(), port)).await?;
                if let Some(connected) = first.take() {
                    let _ = connected.send(());
                }
                tokio::io::copy_bidirectional(&mut client, &mut server).await?;
            }
        });
        Self {
            dsn: proxied,
            fired,
            resumed,
            task,
        }
    }

    pub async fn assert_reconnected(&mut self) {
        tokio::time::timeout(std::time::Duration::from_secs(5), &mut self.resumed)
            .await
            .expect("no fresh worker connection after COMMIT loss")
            .expect("proxy exited before recovery");
    }

    pub async fn assert_cut(&mut self, expected: Cut) {
        let observed = tokio::time::timeout(std::time::Duration::from_secs(5), &mut self.fired)
            .await
            .expect("the settlement COMMIT was never reached")
            .expect("proxy exited before the selected COMMIT");
        assert_eq!(observed, expected);
    }
}

async fn packet(reader: &mut tokio::net::tcp::OwnedReadHalf) -> io::Result<Vec<u8>> {
    let len = reader.read_u32().await?;
    if !(4..=1_048_576).contains(&len) {
        return Err(io::Error::other("invalid PostgreSQL packet"));
    }
    let mut packet = vec![0; len as usize];
    packet[..4].copy_from_slice(&len.to_be_bytes());
    reader.read_exact(&mut packet[4..]).await?;
    Ok(packet)
}

async fn intercept(
    client: TcpStream,
    server: TcpStream,
    statement: &[u8],
    cut: Cut,
) -> io::Result<()> {
    let (mut client_read, mut client_write) = client.into_split();
    let (mut server_read, mut server_write) = server.into_split();
    server_write
        .write_all(&packet(&mut client_read).await?)
        .await?;
    let committing = AtomicBool::new(false);
    let requests = async {
        let mut selected = false;
        loop {
            let tag = client_read.read_u8().await?;
            let frame = packet(&mut client_read).await?;
            let body = &frame[4..];
            if tag == b'P' && body.windows(statement.len()).any(|s| s == statement) {
                selected = true;
            }
            if tag == b'Q' && body == b"ROLLBACK\0" {
                selected = false;
            }
            if selected && tag == b'Q' && body == b"COMMIT\0" {
                if cut == Cut::BeforeCommit {
                    return Ok(());
                }
                committing.store(true, Ordering::Release);
            }
            server_write.write_u8(tag).await?;
            server_write.write_all(&frame).await?;
        }
    };
    let responses = async {
        loop {
            let tag = server_read.read_u8().await?;
            let frame = packet(&mut server_read).await?;
            if tag == b'C' && &frame[4..] == b"COMMIT\0" && committing.load(Ordering::Acquire) {
                return Ok(());
            }
            client_write.write_u8(tag).await?;
            client_write.write_all(&frame).await?;
        }
    };
    tokio::select! { result=requests => result, result=responses=>result }
}
