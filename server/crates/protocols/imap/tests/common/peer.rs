//! A loopback IMAP client. Bound responses by CRLF and literal byte count,
//! then compare complete frames, including their correlation tag.
use super::tls_client;
use std::{io, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::timeout,
};

pub const BEFORE_AUTH: &str = "IMAP4rev1 IMAP4rev2 LOGIN-REFERRALS ID ENABLE ESEARCH";
pub const AFTER_AUTH: &str =
    "IMAP4rev1 IMAP4rev2 LOGIN-REFERRALS ID ENABLE ESEARCH CONDSTORE QRESYNC";
pub const BEFORE_TLS: &str =
    "IMAP4rev1 IMAP4rev2 LOGIN-REFERRALS ID ENABLE ESEARCH STARTTLS LOGINDISABLED";
pub const CLOSED: &str = "* OK [CLOSED] Previous mailbox closed";
pub const NO_MAILBOX: &str = "NO No such mailbox";
pub const NO_AUTH: &str = "NO Authentication required";
pub const BAD_CREDENTIALS: &str = "NO Authentication failed";

pub fn success(tag: &str, command: &str) -> String {
    format!("{tag} OK {command} completed")
}

pub fn login(tag: &str) -> String {
    format!("{tag} OK [CAPABILITY {AFTER_AUTH}] LOGIN completed")
}

pub fn selected(tag: &str, read_only: bool, total: i64, validity: i64, next: i64) -> Vec<String> {
    let flags = r"(\Answered \Flagged \Draft \Deleted \Seen)";
    let (mode, command) = if read_only {
        ("READ-ONLY", "EXAMINE")
    } else {
        ("READ-WRITE", "SELECT")
    };
    vec![
        format!("* FLAGS {flags}"),
        format!("* {total} EXISTS"),
        format!("* OK [UIDVALIDITY {validity}] UIDs valid"),
        format!("* OK [UIDNEXT {next}] Predicted next UID"),
        format!("* OK [PERMANENTFLAGS {flags}] Flags permitted"),
        format!("{tag} OK [{mode}] {command} completed"),
    ]
}

pub enum Peer {
    Plain(BufReader<TcpStream>),
    Tls(BufReader<Box<tokio_rustls::client::TlsStream<TcpStream>>>),
}

async fn frame<R: AsyncBufRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    loop {
        let start = data.len();
        let n = reader.read_until(b'\n', &mut data).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        assert!(data.ends_with(b"\r\n"), "response lacks CRLF");
        let part = &data[start..data.len() - 2];
        let Some(part) = part.strip_suffix(b"}") else {
            return Ok(data);
        };
        let Some(open) = part.iter().rposition(|b| *b == b'{') else {
            return Ok(data);
        };
        let len = std::str::from_utf8(&part[open + 1..])
            .unwrap()
            .parse::<usize>()
            .expect("invalid literal length");
        assert!(len <= 16 << 20);
        let start = data.len();
        data.resize(start + len, 0);
        reader.read_exact(&mut data[start..]).await?;
    }
}

impl Peer {
    pub async fn connect(addr: SocketAddr, transport: &str) -> Self {
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut peer = match transport {
            "tls" => Peer::Tls(BufReader::new(Box::new(tls_client(stream).await))),
            "plain" | "starttls" => Peer::Plain(BufReader::new(stream)),
            _ => panic!("unrecognized transport {transport}"),
        };
        let caps = if transport == "starttls" {
            BEFORE_TLS
        } else {
            BEFORE_AUTH
        };
        peer.expect(
            "greeting",
            &format!("* OK [CAPABILITY {caps}] mailserver ready"),
        )
        .await;
        peer
    }

    pub async fn upgrade(self) -> Self {
        let Peer::Plain(stream) = self else {
            panic!("already using TLS")
        };
        assert!(stream.buffer().is_empty(), "unexpected bytes before TLS");
        Peer::Tls(BufReader::new(Box::new(
            tls_client(stream.into_inner()).await,
        )))
    }

    pub async fn send(&mut self, request: impl AsRef<[u8]>) {
        let data = request.as_ref();
        match self {
            Peer::Plain(s) => s.write_all(data).await,
            Peer::Tls(s) => s.write_all(data).await,
        }
        .unwrap();
    }

    pub async fn shutdown(&mut self) {
        match self {
            Peer::Plain(s) => s.shutdown().await,
            Peer::Tls(s) => s.shutdown().await,
        }
        .unwrap();
    }

    async fn byte(&mut self) -> io::Result<u8> {
        match self {
            Peer::Plain(s) => s.read_u8().await,
            Peer::Tls(s) => s.read_u8().await,
        }
    }

    async fn response(&mut self, at: &str) -> String {
        let actual = timeout(Duration::from_secs(15), async {
            match self {
                Peer::Plain(s) => frame(s).await,
                Peer::Tls(s) => frame(s).await,
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{at} response timeout"))
        .unwrap_or_else(|e| panic!("{at} read error {e}"));
        let text = String::from_utf8(actual).expect("invalid response encoding");
        text.strip_suffix("\r\n").unwrap().to_owned()
    }

    pub async fn expect(&mut self, at: &str, line: &str) {
        assert_eq!(self.response(at).await, line, "{at}");
    }

    /// LIST order for ties in sort_order depends on database collation.
    /// Require the exact multiset of entries before the tagged completion.
    pub async fn expect_list(&mut self, at: &str, mut lines: Vec<String>) {
        let completion = lines.pop().unwrap();
        let mut actual = Vec::new();
        for _ in &lines {
            actual.push(self.response(at).await);
        }
        actual.sort_unstable();
        lines.sort_unstable();
        assert_eq!(actual, lines, "{at}");
        self.expect(at, &completion).await;
    }

    pub async fn expect_all(&mut self, at: &str, lines: Vec<String>) {
        assert!(!lines.is_empty(), "{at} missing expected response");
        for line in lines {
            self.expect(at, &line).await;
        }
    }

    pub async fn quiet(&mut self, at: &str) {
        assert!(
            timeout(Duration::from_millis(200), self.byte())
                .await
                .is_err(),
            "{at} expected a silent open stream"
        );
    }

    pub async fn eof(&mut self, at: &str) {
        let result = timeout(Duration::from_secs(3), self.byte()).await;
        assert!(
            matches!(result,Ok(Err(ref e)) if matches!(e.kind(),io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset)),
            "{at} expected EOF"
        );
    }
}

pub fn script(raw: &str, name: &str, count: usize) -> serde_json::Value {
    let items: Vec<serde_json::Value> = serde_json::from_str(raw).unwrap();
    let mut matching = items.into_iter().filter(|s| s["name"] == name);
    let script = matching
        .next()
        .unwrap_or_else(|| panic!("missing IMAP script {name}"));
    assert!(matching.next().is_none(), "{name} appears twice");
    assert_eq!(
        script["steps"].as_array().unwrap().len(),
        count,
        "{name} step count"
    );
    script
}

/// Each client script gets a separately runnable test and its own DB clone.
macro_rules! client_sessions {
    ($($name:ident => $steps:literal;)+) => {
        #[test]
        fn every_script_has_one_client_test() {
            let scripts:Vec<serde_json::Value>=serde_json::from_str(REQUESTS).unwrap();
            let mut ids=vec![$(stringify!($name).replace('_',"-"),)+];
            ids.sort();
            let mut found=scripts.iter().map(|s|s["name"].as_str().unwrap()).collect::<Vec<_>>();
            found.sort_unstable();
            assert_eq!(found,ids);
        }
        $(
            #[tokio::test]
            async fn $name(){
                let name=stringify!($name).replace('_',"-");
                let session=crate::common::peer::script(REQUESTS,&name,$steps);
                run(&name,session).await;
            }
        )+
    }
}
pub(crate) use client_sessions;
