//! The IMAP swap's activation contract (#345): sockets handed over by systemd,
//! Go's listener off, the threat gate required, TLS and limits wired, and a real
//! login through the gateway's wiring on the constrained database role.
use crate::common;
use crate::common::boot::CommandBootExt;

use futures_util::{future::BoxFuture, FutureExt};
use setjoin_conformance::harness::Db;
use setjoin_imap::{ConnectionMeta, ThreatAction, ThreatGate};
use setjoind::imap_runtime;
use std::{
    collections::HashMap,
    net::SocketAddr,
    os::unix::process::CommandExt,
    panic::AssertUnwindSafe,
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::watch,
};
use tokio_postgres::Client;

/// A test double standing in for the #420 gate: it admits everything, which is
/// exactly why it exists only in this test file.
struct TestGate;
impl ThreatGate for TestGate {
    fn intercept<'a>(&'a self, _: &'a ConnectionMeta) -> BoxFuture<'a, (ThreatAction, Duration)> {
        Box::pin(async { (ThreatAction::Allow, Duration::ZERO) })
    }
    fn record_result<'a>(&'a self, _: &'a ConnectionMeta, _: bool, _: i64) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
    fn evaluate_post_auth<'a>(
        &'a self,
        _: &'a mut ConnectionMeta,
    ) -> BoxFuture<'a, (ThreatAction, String)> {
        Box::pin(async { (ThreatAction::Allow, String::new()) })
    }
}

/// The shared webhook dispatcher the daemon builds; nothing here delivers.
fn hooks() -> Option<setjoin_worker_adapters::webhook::Dispatcher> {
    Some(setjoin_worker_adapters::webhook::Dispatcher::new(
        setjoin_pg::WorkerPool::from_dsn("postgres://nobody@127.0.0.1:9/none", 1).unwrap(),
        None,
    ))
}

fn gate() -> Option<Arc<dyn ThreatGate>> {
    Some(Arc::new(TestGate))
}

fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    move |name| map.get(name).cloned()
}

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

/// The cases seed and clean the same fixed IMAP fixture ids on one database: libtest's
/// parallel threads must take turns.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn activation_is_refused_without_the_threat_gate() {
    let _serial = SERIAL.lock().await;
    let dsn = "postgres://nobody@127.0.0.1:9/none";
    let worker_dsn = "postgres://worker@127.0.0.1:9/none";
    let base = [("DB_DSN", dsn), ("DB_WORKER_DSN", worker_dsn)];
    // No sockets handed over: nothing starts.
    assert!(imap_runtime::start(None, None, &env(&base), None, hooks())
        .unwrap()
        .is_none());
    // No threat gate (#420 is absent): refused, never an allow-all fallback.
    let err = imap_runtime::start(Some(listener().await), None, &env(&base), None, hooks())
        .err()
        .unwrap();
    assert!(err.contains("#420"), "{err}");
    // No webhook dispatcher: Rust IMAP would drop auth.login events, so it is refused.
    let err = imap_runtime::start(Some(listener().await), None, &env(&base), gate(), None)
        .err()
        .unwrap();
    assert!(err.contains("webhook dispatcher"), "{err}");
    // imaps needs TLS material; a public plain socket needs it too.
    let err = imap_runtime::start(None, Some(listener().await), &env(&base), gate(), hooks())
        .err()
        .unwrap();
    assert!(err.contains("certificate"), "{err}");
    let public = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let err = imap_runtime::start(Some(public), None, &env(&base), gate(), hooks())
        .err()
        .unwrap();
    assert!(err.contains("beyond loopback"), "{err}");
    let err = imap_runtime::start(Some(listener().await), None, &env(&[]), gate(), hooks())
        .err()
        .unwrap();
    assert!(err.contains("DB_DSN"), "{err}");
    let err = imap_runtime::start(
        Some(listener().await),
        None,
        &env(&[
            ("DB_DSN", dsn),
            ("DB_WORKER_DSN", worker_dsn),
            ("IMAP_TLS_CERT_FILE", "/x"),
        ]),
        gate(),
        hooks(),
    )
    .err()
    .unwrap();
    assert!(err.contains("both a certificate and a key"), "{err}");
}

/// Check independent preflight failures for live notifications and TLS.
#[tokio::test]
async fn executable_refuses_imap_sockets_without_live_admission() {
    use std::os::fd::AsRawFd;
    let direct = std::env::var("DB_DIRECT_DSN").expect("disposable direct database");
    for (names, direct, needle) in [
        (
            "http:imap",
            "postgres://nobody@127.0.0.1:9/none",
            "IMAP requires a live DB_DIRECT_DSN",
        ),
        (
            "http:imap:imaps",
            direct.as_str(),
            "imaps socket is activated but no TLS certificate pair is configured",
        ),
    ] {
        let count = names.split(':').count() as i32;
        let sockets: Vec<std::net::TcpListener> = (0..count)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let fds: Vec<i32> = sockets.iter().map(|s| s.as_raw_fd()).collect();
        let mut command = Command::new("bash");
        command
            .env_clear()
            .env(
                "DB_DSN",
                std::env::var("DB_APP_DSN").expect("disposable app boot database"),
            )
            .env("WORM_MODE", "")
            // BOOT needs a live request database. The independent direct
            // connection must still refuse IMAP without policy notifications.
            .env("DB_DIRECT_DSN", direct)
            .env("LISTEN_FDNAMES", names)
            .env("LISTEN_FDS", count.to_string())
            .arg("-c")
            .arg("export LISTEN_PID=$$; exec -a gofree-authrt-gateway \"$1\" --subsystems=http,protocols,workers")
            .arg("gofree-authrt-launcher")
            .arg(env!("CARGO_BIN_EXE_setjoind"))
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        unsafe {
            command.pre_exec(move || {
                unsafe extern "C" {
                    fn dup2(oldfd: i32, newfd: i32) -> i32;
                }
                // Stage descriptors 3, 4 and 5 as systemd does (descriptors above
                // 5 are never in the way: the sources are numbered later).
                for (i, fd) in fds.iter().enumerate() {
                    let target = 100 + i as i32;
                    if dup2(*fd, target) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                for i in 0..count {
                    if dup2(100 + i, 3 + i) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let mut process = command.spawn_boot().unwrap();
        let stderr = process.expect_refusal(needle).await.unwrap();
        assert!(stderr.contains("server boot checks completed"), "{stderr}");
    }
}

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/../../crates/protocols/imap/oracle/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

const REPLY_LIMIT: usize = 64 * 1024;

async fn read_reply(socket: impl AsyncRead + Unpin, tag: &str) -> Result<String, &'static str> {
    let mut reader = BufReader::new(socket.take(REPLY_LIMIT as u64));
    let mut out = Vec::new();
    let mut continuation = false;
    loop {
        let start = out.len();
        let n = reader
            .read_until(b'\n', &mut out)
            .await
            .map_err(|_| "read failed")?;
        if n == 0 || !out[start..].ends_with(b"\r\n") {
            return Err("incomplete reply or 64 KiB limit reached");
        }
        let line = &out[start..out.len() - 2];
        if !continuation && line.starts_with(tag.as_bytes()) {
            return String::from_utf8(out).map_err(|_| "non-UTF-8 fixture reply");
        }
        // A quoted message body can itself contain a complete tagged line.
        continuation = false;
        if let Some(head) = line.strip_suffix(b"}") {
            if let Some(open) = head.iter().rposition(|&b| b == b'{') {
                let size = std::str::from_utf8(&head[open + 1..])
                    .ok()
                    .and_then(|s| s.parse::<usize>().ok())
                    .filter(|&n| n <= REPLY_LIMIT - out.len())
                    .ok_or("invalid or oversized literal")?;
                let offset = out.len();
                out.resize(offset + size, 0);
                reader
                    .read_exact(&mut out[offset..])
                    .await
                    .map_err(|_| "incomplete literal")?;
                continuation = true;
            }
        }
    }
}

async fn exchange(
    socket: &mut TcpStream,
    text: &str,
    tag: &str,
    phase: &str,
    deadline: Duration,
) -> String {
    let start = tokio::time::Instant::now();
    let result = tokio::time::timeout(deadline, async {
        socket
            .write_all(text.as_bytes())
            .await
            .map_err(|_| "write failed")?;
        read_reply(socket, tag).await
    })
    .await;
    // Never report command arguments, particularly the LOGIN credential.
    eprintln!("IMAP {phase} elapsed {:?}", start.elapsed());
    result
        .unwrap_or_else(|_| panic!("IMAP {phase} exceeded {deadline:?}"))
        .unwrap_or_else(|reason| panic!("IMAP {phase} {reason}"))
}

async fn say(socket: &mut TcpStream, text: &str, tag: &str) -> String {
    exchange(socket, text, tag, tag.trim(), Duration::from_secs(5)).await
}

async fn large_command(socket: &mut TcpStream, phase: &'static str, text: &str) -> String {
    let (tag, _) = text.split_once(' ').expect("tagged fixture command");
    let prefix = format!("{tag} ");
    // The DB harness grants each statement 30 s. Allow one bounded command
    // (including the write) to receive the gateway's own failure response.
    let reply = exchange(socket, text, &prefix, phase, Duration::from_secs(35)).await;
    assert!(
        reply
            .lines()
            .next_back()
            .is_some_and(|line| line.starts_with(&format!("{tag} OK "))),
        "IMAP {phase} did not complete with tagged OK"
    );
    reply
}

#[tokio::test]
async fn tagged_replies_require_crlf_and_respect_literal_and_total_byte_limits() {
    for partial in [
        "t OK",
        "t OK partial\r",
        "t OK bare LF\n",
        "tt OK wrong tag\r\n",
    ] {
        assert!(read_reply(partial.as_bytes(), "t ").await.is_err());
    }
    let literal = "* 1 FETCH (BODY[] {11}\r\nt OK fake\r\n)\r\nt OK done\r\n";
    assert_eq!(read_reply(literal.as_bytes(), "t ").await.unwrap(), literal);
    let mut full = format!("t OK {}\r\n", "x".repeat(REPLY_LIMIT - 7));
    assert_eq!(read_reply(full.as_bytes(), "t ").await.unwrap(), full);
    full.insert(5, 'x');
    assert!(read_reply(full.as_bytes(), "t ").await.is_err());
    assert!(read_reply(&b"* 1 FETCH (BODY[] {65536}\r\n"[..], "t ")
        .await
        .is_err());
}

#[derive(Default)]
struct FetchStore {
    objects: std::sync::Mutex<HashMap<String, Vec<u8>>>,
    reads: std::sync::Mutex<Vec<String>>,
}

impl setjoin_worker_adapters::blob_store::ObjectStore for FetchStore {
    fn read<'a>(&'a self, key: &'a str, max: usize) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            self.reads.lock().unwrap().push(key.to_owned());
            self.objects
                .lock()
                .unwrap()
                .get(key)
                .filter(|object| object.len() <= max)
                .cloned()
                .ok_or_else(|| "object unavailable".to_owned())
        })
    }

    fn remove<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Err("read-only fixture".to_owned()) })
    }
}

async fn assert_selected_read_denied(peer: &mut TcpStream, store: &FetchStore, phase: &str) {
    let denied = say(peer, "x FETCH 1 (BODY.PEEK[] ENVELOPE)\r\n", "x ").await;
    assert_eq!(denied, "x NO Server error\r\n", "{phase}");
    let search = say(peer, "y UID SEARCH ALL\r\n", "y ").await;
    assert_eq!(search, "y NO Server error\r\n", "{phase}");
    let headers = say(peer, "h UID SEARCH HEADER Reply-To \"\"\r\n", "h ").await;
    assert_eq!(headers, "h NO Server error\r\n", "{phase}");
    assert!(store.reads.lock().unwrap().is_empty(), "{phase}");
}

#[tokio::test]
async fn gateway_fetch_preserves_originals_and_reassembles_jmap_attachments_atomically() {
    use sha2::{Digest as _, Sha256};
    let _serial = SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("imap-activation-fetch") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    for sql in [fixture("session-cleanup.sql"), fixture("session-seed.sql")] {
        owner.batch_execute(&sql).await.unwrap();
    }

    let store = Arc::new(FetchStore::default());
    let signed = concat!(
        "From: Team <team@example.org>\r\n",
        "Sender: \"Last, First\"\r\n <ACTOR@Example.Org>\r\n",
        "Content-Type: multipart/signed; boundary=sig\r\n\r\n",
        "--sig\r\nContent-Type: text/plain\r\n\r\noriginal signed content\r\n",
        "--sig\r\nContent-Type: application/pkcs7-signature\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\nAAEC\r\n--sig--\r\n"
    );
    let key = format!("inbound/{:x}", Sha256::digest(signed.as_bytes()));
    store
        .objects
        .lock()
        .unwrap()
        .insert(key.clone(), signed.as_bytes().to_vec());
    owner
        .execute(
            "UPDATE messages SET raw_ref=$1, crypto_type='smime-signed', \
             from_addr='team@example.org', sender_addr='actor@example.org', is_read=false \
             WHERE mailbox_id=9345021 AND id=9345101",
            &[&key],
        )
        .await
        .unwrap();
    let other = format!("blobs/{:x}", Sha256::digest(b"unavailable"));
    owner
        .execute(
            "UPDATE messages SET raw_ref=$1 WHERE mailbox_id=9345021 AND id=9345102",
            &[&other],
        )
        .await
        .unwrap();

    owner
        .execute(
            "UPDATE messages SET crypto_type='smime-encrypted', body_text='never a wire fallback' \
             WHERE mailbox_id=9345021 AND id=9345105",
            &[],
        )
        .await
        .unwrap();
    let first = format!("{:x}", Sha256::digest(b"one"));
    let last = format!("{:x}", Sha256::digest(b"two"));
    owner
        .execute(
            "INSERT INTO blobs(sha256,minio_ref,size_bytes) VALUES ($1,$1,3),($2,$2,3)",
            &[&first, &last],
        )
        .await
        .unwrap();
    let draft: i64 = owner
        .query_one(
            "SELECT (jmap_email_set_create(9345021,jsonb_build_object('d',jsonb_build_object( \
              'mailboxIds',jsonb_build_object(get_tag_id('Empty',9345021)::text,true), \
              'to','[{\"email\":\"reader@example.org\"}]'::jsonb, 'subject','Detached', \
              'bodyValues','{\"text\":{\"value\":\"draft text\"},\"html\":{\"value\":\"<b>rich</b>\"}}'::jsonb, \
              'attachments',jsonb_build_array( \
                jsonb_build_object('blobId',$1::text,'size',3,'name','first.bin'), \
                jsonb_build_object('blobId',$2::text,'size',3,'name','last.bin', \
                                   'cid','part2','disposition','inline')) \
             )))#>>'{created,d,id}')::bigint",
            &[&first, &last],
        )
        .await
        .unwrap()
        .get(0);
    store
        .objects
        .lock()
        .unwrap()
        .insert(first.clone(), b"one".to_vec());

    let plain = listener().await;
    let addr = plain.local_addr().unwrap();
    let runtime = imap_runtime::start_with_store(
        Some(plain),
        None,
        &env(&[("DB_DSN", db.app_dsn()), ("DB_WORKER_DSN", db.worker_dsn())]),
        gate(),
        hooks(),
        None,
        Some(store.clone()),
    )
    .unwrap()
    .unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(runtime.run(rx));
    let mut peer = TcpStream::connect(addr).await.unwrap();
    let deny = say(&mut peer, "u FETCH 1 BODY[]\r\n", "u ").await;
    assert!(!deny.contains("u OK"), "{deny}");
    let login = say(
        &mut peer,
        "l LOGIN alice@imap3.test imap3-app-token-alice\r\n",
        "l ",
    )
    .await;
    assert!(login.contains("l OK"), "{login}");
    let inbox = say(&mut peer, "s SELECT Inbox\r\n", "s ").await;
    assert!(inbox.contains("s OK"), "{inbox}");
    // The destination with one internal space must remain untouched.
    owner
        .batch_execute(
            "INSERT INTO tags(mailbox_id,name,imap_uid_validity) VALUES
         (9345021,'Two Words',4431),(9345021,'Two  Words',4432)",
        )
        .await
        .unwrap();
    let moved = say(&mut peer, "m UID MOVE 20 \"Two  Words\"\r\n", "m ").await;
    assert!(
        moved.contains("[COPYUID 4432 20 1]") && moved.contains("m OK MOVE"),
        "{moved}"
    );
    let location: String = owner
        .query_one(
            "SELECT t.name FROM messages m JOIN message_tags mt ON \
         (mt.message_id,mt.received_at)=(m.id,m.received_at) \
         JOIN tags t ON t.id=mt.tag_id AND t.mailbox_id=m.mailbox_id \
         WHERE m.mailbox_id=9345021 AND m.id=9345108 AND mt.is_primary",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(location, "Two  Words");
    let envelope = say(&mut peer, "e UID FETCH 3 ENVELOPE\r\n", "e ").await;
    assert!(
        envelope.contains(concat!(
            "((NIL NIL \"team\" \"example.org\")) ",
            "((NIL NIL \"actor\" \"example.org\")) ",
            "((NIL NIL \"team\" \"example.org\"))"
        )),
        "{envelope}"
    );
    assert!(store.reads.lock().unwrap().is_empty());

    let protected = say(&mut peer, "z UID FETCH 11 (BODY[] MODSEQ)\r\n", "z ").await;
    assert_eq!(protected, "z NO Server error\r\n");
    let plain = say(&mut peer, "t UID FETCH 14 BODY.PEEK[TEXT]\r\n", "t ").await;
    assert!(plain.contains("BODY[TEXT] {10}\r\nfifth body"), "{plain}");
    let repeated = format!("x UID FETCH 3 ({})\r\n", "BODY[] ".repeat(257));
    let refused = say(&mut peer, &repeated, "x ").await;
    assert_eq!(refused, "x BAD Too many FETCH items\r\n");
    assert!(store.reads.lock().unwrap().is_empty());

    let headers = say(
        &mut peer,
        "h UID SEARCH UID 3,5 NOT HEADER Reply-To \"\"\r\n",
        "h ",
    )
    .await;
    assert_eq!(headers, "h NO Server error\r\n");
    assert_eq!(
        std::mem::take(&mut *store.reads.lock().unwrap()),
        [key.clone(), other.clone()]
    );
    let failed = say(&mut peer, "f UID FETCH 3,5 (BODY[] MODSEQ)\r\n", "f ").await;
    assert_eq!(failed, "f NO Server error\r\n");
    assert_eq!(*store.reads.lock().unwrap(), [key.clone(), other]);
    let seen: i64 = owner.query_one(
        "SELECT count(*) FROM messages WHERE mailbox_id=9345021 AND id IN (9345101,9345102) AND is_read",
        &[],
    ).await.unwrap().get(0);
    assert_eq!(seen, 0);
    let reply = say(
        &mut peer,
        "p UID FETCH 3 (BODY.PEEK[] RFC822.SIZE)\r\n",
        "p ",
    )
    .await;
    assert!(
        reply.contains(&format!(
            "BODY[] {{{}}}\r\n{signed} RFC822.SIZE {}",
            signed.len(),
            signed.len()
        )),
        "{reply}"
    );

    let selected = say(&mut peer, "d SELECT Empty\r\n", "d ").await;
    assert!(selected.contains("* 1 EXISTS"), "{selected}");
    for corrupt in [false, true] {
        if corrupt {
            store
                .objects
                .lock()
                .unwrap()
                .insert(last.clone(), b"bad".to_vec());
        }
        store.reads.lock().unwrap().clear();
        let failed = say(&mut peer, "b FETCH 1 (BODY[] MODSEQ)\r\n", "b ").await;
        assert_eq!(failed, "b NO Server error\r\n");
        assert_eq!(*store.reads.lock().unwrap(), [first.clone(), last.clone()]);
        let is_read: bool = owner
            .query_one(
                "SELECT is_read FROM messages WHERE mailbox_id=9345021 AND id=$1",
                &[&draft],
            )
            .await
            .unwrap()
            .get(0);
        assert!(!is_read);
    }
    store
        .objects
        .lock()
        .unwrap()
        .insert(last.clone(), b"two".to_vec());
    // Same mailbox and message ID, different partition key. An id-only
    // attachment join would add a third part to the selected JMAP draft.
    owner
        .execute(
            "INSERT INTO messages(id,mailbox_id,folder_id,message_id,from_addr,thread_id,raw_ref,received_at) \
             SELECT m.id,m.mailbox_id,get_tag_id('Trash',m.mailbox_id),'<decoy@imap3.test>', \
                    'decoy@example.org','decoy','decoy',m.received_at - interval '1 day' \
               FROM messages m WHERE m.mailbox_id=9345021 AND m.id=$1",
            &[&draft],
        )
        .await
        .unwrap();
    let added = owner
        .execute(
            "INSERT INTO message_attachments(message_id,received_at,blob_sha256,filename,content_type,size_bytes) \
             SELECT id,received_at,$2,'decoy.bin','application/octet-stream',3 FROM messages \
             WHERE mailbox_id=9345021 AND id=$1 AND message_id='<decoy@imap3.test>'",
            &[&draft, &first],
        )
        .await
        .unwrap();
    assert_eq!(added, 1);
    let peek = "v FETCH 1 (BODY.PEEK[] BODY.PEEK[1.1] BODY.PEEK[2] BODY.PEEK[3] ENVELOPE)\r\n";
    let wire = say(&mut peer, peek, "v ").await;
    assert_eq!(wire, say(&mut peer, peek, "v ").await);
    assert!(wire.contains("Content-Type: multipart/mixed;"), "{wire}");
    assert!(wire.contains("filename=\"first.bin\""), "{wire}");
    assert!(
        wire.contains("inline; filename=\"last.bin\"\r\nContent-ID: <part2>"),
        "{wire}"
    );
    assert!(
        wire.contains("BODY[1.1] {10}\r\ndraft text BODY[2] {4}\r\nb25l BODY[3] {4}\r\ndHdv"),
        "{wire}"
    );
    assert!(
        wire.contains("((NIL NIL \"reader\" \"example.org\"))"),
        "{wire}"
    );
    assert!(!wire.contains("decoy.bin"), "{wire}");
    owner
        .execute(
            "DELETE FROM messages WHERE mailbox_id=9345021 AND id=$1 AND message_id='<decoy@imap3.test>'",
            &[&draft],
        )
        .await
        .unwrap();
    let reply = say(&mut peer, "w FETCH 1 (BODY[3] MODSEQ)\r\n", "w ").await;
    assert!(reply.contains("BODY[3] {4}\r\ndHdv MODSEQ ("), "{reply}");
    assert!(
        reply.contains("\\Seen") && reply.ends_with("w OK FETCH completed\r\n"),
        "{reply}"
    );
    let checks = AssertUnwindSafe(async {
        // The preceding non-PEEK FETCH set Seen. Reset it to make an
        // accidental write by a delegate observable on this same selection.
        assert_eq!(owner.execute(
            "UPDATE messages SET is_read=false
             WHERE mailbox_id=9345021 AND id=$1 AND is_read AND NOT is_deleted", &[&draft]
        ).await.unwrap(), 1);
        owner.batch_execute(
            "UPDATE mailboxes SET is_primary=false,user_id=9345012 WHERE id=9345021 AND user_id=9345011;
             INSERT INTO mailbox_delegates(mailbox_id,user_id,permission,granted_by)
             VALUES (9345021,9345011,'send_as',9345012),(9345021,9345011,'send_on_behalf',9345012),
                    (9345022,9345011,'read',9345012)"
        ).await.unwrap();
        let before = owner.query_one(
            "SELECT jmap_email_state,jmap_tag_state,used_bytes FROM mailboxes
             WHERE id=9345021 AND user_id=9345012", &[]
        ).await.unwrap();
        store.reads.lock().unwrap().clear();
        assert_selected_read_denied(&mut peer, &store, "send grants and read on a different mailbox").await;

        owner.execute(
            "INSERT INTO mailbox_delegates(mailbox_id,user_id,permission,granted_by)
             VALUES (9345021,9345011,'read',9345012)", &[]
        ).await.unwrap();
        let allowed = say(&mut peer, "r FETCH 1 BODY.PEEK[2]\r\n", "r ").await;
        assert!(allowed.contains("BODY[2] {4}\r\nb25l") && allowed.ends_with("r OK FETCH completed\r\n"), "{allowed}");
        assert_eq!(std::mem::take(&mut *store.reads.lock().unwrap()), [first.clone(), last.clone()]);
        // The original draft received message UID 1 and membership UID 2.
        let search = say(&mut peer, "u UID SEARCH UNSEEN\r\n", "u ").await;
        assert_eq!(search, "* SEARCH 2\r\nu OK SEARCH completed\r\n");
        let refused = say(&mut peer, "n STORE 1 +FLAGS (\\Deleted)\r\n", "n ").await;
        assert_eq!(refused, "n NO Store failed\r\n");

        // A grant for an already bound selection cannot authorize discovery
        // or target APPEND, even while the attachment remains readable.
        assert_eq!(say(&mut peer, "l LIST \"\" \"*\"\r\n", "l ").await, "l NO Server error\r\n");
        owner.batch_execute(
            "INSERT INTO mailboxes(id,user_id,domain_id,email,display_name,type,is_primary,enabled)
             VALUES (9345025,9345011,9345001,'replacement@imap3.test','Replacement','personal',true,true);
             UPDATE tags SET imap_expose=false WHERE mailbox_id=9345025"
        ).await.unwrap();
        assert_eq!(say(&mut peer, "l LIST \"\" \"*\"\r\n", "l ").await, "l OK LIST completed\r\n");
        assert_eq!(say(&mut peer, "t STATUS Empty (MESSAGES)\r\n", "t ").await, "t NO No such mailbox\r\n");
        assert_eq!(say(&mut peer, "a APPEND Empty {4}\r\n", "+ ").await, "+ Ready for literal data\r\n");
        assert_eq!(say(&mut peer, "test\r\n", "a ").await, "a NO No such mailbox\r\n");

        owner.batch_execute(
            "UPDATE tags SET parent_id=get_tag_id('Project',9345021)
              WHERE mailbox_id=9345021 AND name='Empty';
             UPDATE tags SET imap_expose=false WHERE mailbox_id=9345021 AND name='Project'"
        ).await.unwrap();
        assert_selected_read_denied(&mut peer, &store, "hidden ancestor").await;
        owner.batch_execute(
            "UPDATE tags SET imap_expose=true WHERE mailbox_id=9345021 AND name='Project';
             INSERT INTO user_imap_settings(user_id,exposed_tag_ids)
             VALUES (9345011,ARRAY[get_tag_id('Empty',9345021)])"
        ).await.unwrap();
        assert_selected_read_denied(&mut peer, &store, "actor did not subscribe to parent").await;
        owner.batch_execute(
            "UPDATE user_imap_settings SET exposed_tag_ids=ARRAY(
                 SELECT id FROM tags WHERE mailbox_id=9345021 AND name IN ('Project','Empty','Dup'))
              WHERE user_id=9345011;
             UPDATE tags SET imap_name='Project' WHERE mailbox_id=9345021 AND name='Dup'"
        ).await.unwrap();
        assert_selected_read_denied(&mut peer, &store, "ambiguous ancestor").await;
        owner.execute(
            "UPDATE tags SET imap_name=NULL WHERE mailbox_id=9345021 AND name='Dup'", &[]
        ).await.unwrap();
        assert_eq!(say(&mut peer, "u UID SEARCH ALL\r\n", "u ").await,
                   "* SEARCH 2\r\nu OK SEARCH completed\r\n");
        assert_eq!(owner.execute(
            "DELETE FROM mailbox_delegates WHERE mailbox_id=9345021 AND user_id=9345011 AND permission='read'", &[]
        ).await.unwrap(), 1);
        assert_selected_read_denied(&mut peer, &store, "revoked read on the bound mailbox").await;

        owner.execute(
            "INSERT INTO mailbox_delegates(mailbox_id,user_id,permission,granted_by)
             VALUES (9345021,9345011,'full_access',9345012)", &[]
        ).await.unwrap();
        assert_eq!(say(&mut peer, "u UID SEARCH UNSEEN\r\n", "u ").await,
                   "* SEARCH 2\r\nu OK SEARCH completed\r\n");
        assert_eq!(say(&mut peer, "s SELECT Project/Empty\r\n", "s ").await,
                   "* OK [CLOSED] Previous mailbox closed\r\ns NO No such mailbox\r\n");
        assert_eq!(say(&mut peer, "f FETCH 1 BODY.PEEK[2]\r\n", "f ").await,
                   "f NO No mailbox selected\r\n");
        assert!(store.reads.lock().unwrap().is_empty());
        let after = owner.query_one(
            "SELECT mb.jmap_email_state,mb.jmap_tag_state,mb.used_bytes,
                    NOT m.is_read AND NOT m.is_deleted AND m.deleted_at IS NULL
               FROM mailboxes mb JOIN messages m ON m.mailbox_id=mb.id
              WHERE mb.id=9345021 AND mb.user_id=9345012 AND m.id=$1", &[&draft]
        ).await.unwrap();
        for field in 0..3 {
            assert_eq!(before.get::<_, i64>(field), after.get::<_, i64>(field));
        }
        assert!(after.get::<_, bool>(3), "delegate PEEK and refused STORE changed flags");
    }).catch_unwind().await;
    drop(peer);
    stop.send(true).unwrap();
    task.await.unwrap();
    owner
        .batch_execute(&fixture("session-cleanup.sql"))
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM blobs WHERE sha256 IN ($1,$2)",
            &[&first, &last],
        )
        .await
        .unwrap();
    if let Err(error) = checks {
        std::panic::resume_unwind(error);
    }
}

// Prefix rows have no per-message side effects. The final UID uses the real
// membership allocator and counters in the same owner transaction.
async fn seed_projection(owner: &mut Client, prefix_rows: i32) {
    let tx = owner.transaction().await.unwrap();
    tx.batch_execute("SET LOCAL session_replication_role=replica")
        .await
        .unwrap();
    // The composite keys must not all share a transaction-stable now().
    let inserted = tx
        .execute(
            "WITH seeded AS (
           INSERT INTO messages(id,mailbox_id,folder_id,message_id,from_addr,thread_id,
                                raw_ref,imap_uid,imap_modseq,received_at)
           SELECT 9346000000+n,9345021,t.id,'<bulk-'||n||'@imap3.test>',
                  'from@example.org','bulk','bulk/'||n,2*n,1,
                  TIMESTAMPTZ '2025-03-01 00:00:00+00' + n * INTERVAL '26 seconds'
             FROM generate_series(1,$1::integer) n
             CROSS JOIN tags t WHERE t.mailbox_id=9345021 AND t.name='Empty'
           RETURNING id,received_at,folder_id,imap_uid
         ), memberships AS (
           INSERT INTO message_tags(message_id,received_at,tag_id,imap_uid,is_primary)
             SELECT id,received_at,folder_id,imap_uid,true FROM seeded
           RETURNING tag_id,imap_uid,message_id,received_at
         )
         INSERT INTO imap_membership_uid_ledger(tag_id,imap_uid,message_id,received_at)
           SELECT tag_id,imap_uid,message_id,received_at FROM memberships",
            &[&prefix_rows],
        )
        .await
        .unwrap();
    assert_eq!(inserted, u64::try_from(prefix_rows).unwrap());
    tx.execute(
        "UPDATE tags SET imap_uid_next=200002,total_count=$1,unread_count=$1
          WHERE mailbox_id=9345021 AND name='Empty'",
        &[&prefix_rows],
    )
    .await
    .unwrap();
    tx.batch_execute(
        "SET LOCAL session_replication_role=origin;
         INSERT INTO messages(id,mailbox_id,folder_id,message_id,from_addr,thread_id,
                              raw_ref,imap_uid,imap_modseq,body_text,received_at)
           VALUES (9346100001,9345021,get_tag_id('Empty',9345021),'<last@imap3.test>',
                   'from@example.org','last','bulk/last',200002,1,'last',
                   TIMESTAMPTZ '2025-03-01 00:00:00+00' + 100001 * INTERVAL '26 seconds');
         INSERT INTO message_tags(message_id,received_at,tag_id,imap_uid,is_primary)
           SELECT id,received_at,folder_id,imap_uid,true FROM messages
            WHERE mailbox_id=9345021 AND id=9346100001;",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn with_projection_gateway(db: &Db, exercise: impl AsyncFnOnce(&mut Client, SocketAddr)) {
    let mut owner = db.connect().await.unwrap();
    let cleanup = fixture("session-cleanup.sql");
    owner
        .batch_execute(&cleanup)
        .await
        .expect("IMAP projection preflight");
    let plain = listener().await;
    let addr = plain.local_addr().unwrap();
    let runtime = imap_runtime::start_with_store(
        Some(plain),
        None,
        &env(&[("DB_DSN", db.app_dsn()), ("DB_WORKER_DSN", db.worker_dsn())]),
        gate(),
        hooks(),
        None,
        None,
    )
    .unwrap()
    .unwrap();
    let (stop, rx) = watch::channel(false);
    let mut task = tokio::spawn(runtime.run(rx));
    let outcome = AssertUnwindSafe(async {
        owner
            .batch_execute(&fixture("session-seed.sql"))
            .await
            .unwrap();
        exercise(&mut owner, addr).await;
    })
    .catch_unwind()
    .await;

    let stopped = stop.send(true);
    let shutdown = tokio::time::timeout(Duration::from_secs(5), &mut task).await;
    if shutdown.is_err() {
        task.abort();
        let _ = task.await;
    }
    let start = tokio::time::Instant::now();
    owner
        .batch_execute(&cleanup)
        .await
        .expect("IMAP projection cleanup");
    eprintln!("IMAP projection cleanup elapsed {:?}", start.elapsed());
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
    stopped.unwrap();
    shutdown.expect("IMAP projection shutdown").unwrap();
}

fn assert_large_selection(reply: &str) {
    let counts: Vec<_> = reply
        .lines()
        .filter(|line| line.ends_with(" EXISTS"))
        .collect();
    assert_eq!(counts, ["* 100001 EXISTS"], "{reply}");
    assert!(reply.contains("* OK [UIDNEXT 200003]"), "{reply}");
}

fn changed_modseq(reply: &str) -> i64 {
    let mut fetches = reply.lines().filter(|line| line.contains(" FETCH ("));
    let seq = fetches
        .next()
        .and_then(|line| line.strip_prefix("* 100001 FETCH (UID 200002 FLAGS (\\Flagged) MODSEQ ("))
        .and_then(|line| line.strip_suffix("))"))
        .and_then(|s| s.parse::<i64>().ok())
        .expect("changed final UID with a numeric MODSEQ");
    assert!(seq > 1 && fetches.next().is_none(), "{reply}");
    assert!(!reply.contains("VANISHED"), "{reply}");
    seq
}

#[tokio::test]
async fn gateway_projects_sparse_fetch_store_and_qresync_beyond_100000_rows() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("imap-large-projection") else {
        return;
    };
    with_projection_gateway(&db, async |owner, addr| {
        let start = tokio::time::Instant::now();
        seed_projection(owner, 100_000).await;
        owner
            .batch_execute("ANALYZE messages, message_tags, imap_membership_uid_ledger, tags")
            .await
            .expect("IMAP projection statistics");
        eprintln!(
            "IMAP projection seed and ANALYZE elapsed {:?}",
            start.elapsed()
        );
        let mut peer = TcpStream::connect(addr).await.unwrap();
        large_command(
            &mut peer,
            "LOGIN",
            "l LOGIN alice@imap3.test imap3-app-token-alice\r\n",
        )
        .await;
        let selected = large_command(&mut peer, "SELECT", "s SELECT Empty\r\n").await;
        assert_large_selection(&selected);
        let body = large_command(
            &mut peer,
            "UID FETCH BODY",
            "b UID FETCH 200002 (UID BODY.PEEK[TEXT])\r\n",
        )
        .await;
        assert_eq!(
            body,
            "* 100001 FETCH (UID 200002 BODY[TEXT] {4}\r\nlast)\r\nb OK FETCH completed\r\n"
        );
        let flags = large_command(&mut peer, "FETCH FLAGS", "f FETCH * (UID FLAGS)\r\n").await;
        assert_eq!(
            flags,
            "* 100001 FETCH (UID 200002 FLAGS ())\r\nf OK FETCH completed\r\n"
        );
        let store = large_command(
            &mut peer,
            "UID STORE",
            "t UID STORE 200002 +FLAGS (\\Flagged)\r\n",
        )
        .await;
        assert_eq!(
            store,
            "* 100001 FETCH (UID 200002 FLAGS (\\Flagged))\r\nt OK STORE completed\r\n"
        );
        let changed = large_command(
            &mut peer,
            "UID FETCH CHANGEDSINCE",
            "c UID FETCH 1:* (FLAGS) (CHANGEDSINCE 1)\r\n",
        )
        .await;
        let modseq = changed_modseq(&changed);
        let enabled = large_command(&mut peer, "ENABLE QRESYNC", "e ENABLE QRESYNC\r\n").await;
        assert_eq!(
            enabled,
            "* ENABLED QRESYNC CONDSTORE\r\ne OK ENABLE completed\r\n"
        );
        let resumed = large_command(
            &mut peer,
            "SELECT QRESYNC",
            "q SELECT Empty (QRESYNC (6666 1 200002 (100001 200002)))\r\n",
        )
        .await;
        assert_large_selection(&resumed);
        assert_eq!(changed_modseq(&resumed), modseq);
        let changed = large_command(
            &mut peer,
            "UID FETCH VANISHED",
            "v UID FETCH 200002 (FLAGS) (CHANGEDSINCE 1 VANISHED)\r\n",
        )
        .await;
        assert_eq!(changed_modseq(&changed), modseq);
        let flagged = owner
            .query(
                "SELECT id FROM messages WHERE mailbox_id=9345021 AND is_flagged
               AND folder_id=get_tag_id('Empty',9345021)",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(flagged.len(), 1);
        assert_eq!(flagged[0].get::<_, i64>(0), 9346100001);

        // The final original is beyond FETCH's projected-row ceiling. The
        // UID filter must preserve its sequence position across all rows.
        let count = owner
            .execute(
                "UPDATE messages SET raw_ref=E'Reply-To: last@example.org\\r\\n\\r\\nlast'
                  WHERE mailbox_id=9345021 AND id=9346100001 AND imap_uid=200002",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(count, 1);
        let sparse = large_command(
            &mut peer,
            "SEARCH sparse reply header",
            "h SEARCH UID 200002 HEADER Reply-To last@example.org\r\n",
        )
        .await;
        assert_eq!(sparse, "* SEARCH 100001\r\nh OK SEARCH completed\r\n");
    })
    .await;
}

#[tokio::test]
async fn interrupted_projection_recovers_before_retry_and_after_panic() {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("imap-projection-retry").expect("disposable PostgreSQL");
    let mut owner = db.connect().await.unwrap();
    let cleanup = fixture("session-cleanup.sql");
    owner.batch_execute(&cleanup).await.unwrap();
    owner
        .batch_execute(&fixture("session-seed.sql"))
        .await
        .unwrap();
    // Simulate a process lost after commit. Two prefix rows exercise the
    // same membership and ledger paths without repeating the scale test.
    seed_projection(&mut owner, 2).await;
    let interruption = AssertUnwindSafe(with_projection_gateway(&db, async |owner, _| {
        seed_projection(owner, 2).await;
        // A real final row under hold must still veto the generic deletion.
        // Roll back this probe, then interrupt the ordinary test body.
        let probe = owner.transaction().await.unwrap();
        assert_eq!(
            probe
                .execute(
                    "UPDATE messages SET held=true WHERE mailbox_id=9345021 AND id=9346100001",
                    &[],
                )
                .await
                .unwrap(),
            1
        );
        let error = probe
            .batch_execute(&cleanup)
            .await
            .expect_err("held final message");
        probe.rollback().await.unwrap();
        assert_eq!(error.code().map(|code| code.code()), Some("BZ015"));
        std::panic::resume_unwind(Box::new("projection interruption"));
    }))
    .catch_unwind()
    .await
    .expect_err("fixture must propagate the original panic");
    assert_eq!(
        interruption.downcast_ref::<&str>(),
        Some(&"projection interruption")
    );
    let remaining: i64 = owner
        .query_one(
            "SELECT count(*) FROM messages WHERE mailbox_id=9345021",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(remaining, 0, "panic teardown left fixture messages");

    with_projection_gateway(&db, async |_, addr| {
        let mut peer = TcpStream::connect(addr).await.unwrap();
        let login = say(
            &mut peer,
            "l LOGIN alice@imap3.test imap3-app-token-alice\r\n",
            "l ",
        )
        .await;
        assert!(login
            .lines()
            .next_back()
            .is_some_and(|line| line.starts_with("l OK ")));
        let selected = say(&mut peer, "s SELECT Empty\r\n", "s ").await;
        assert!(
            selected.lines().any(|line| line == "* 0 EXISTS"),
            "{selected}"
        );
        assert!(
            selected.ends_with("s OK [READ-WRITE] SELECT completed\r\n"),
            "{selected}"
        );
    })
    .await;
}

#[tokio::test]
async fn gateway_wiring_serves_logins_on_the_request_role_and_enforces_limits() {
    let _serial = SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("imap-activation-wiring") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    for sql in [fixture("session-cleanup.sql"), fixture("session-seed.sql")] {
        owner.batch_execute(&sql).await.unwrap();
    }
    let dsn = db.app_dsn().to_owned();
    let plain = listener().await;
    let addr = plain.local_addr().unwrap();
    let runtime = imap_runtime::start(
        Some(plain),
        None,
        &env(&[
            ("DB_DSN", &dsn),
            ("DB_WORKER_DSN", db.worker_dsn()),
            ("IMAP_MAX_CONNS", "2"),
            ("IMAP_PER_USER_MAX_CONNS", "1"),
        ]),
        gate(),
        hooks(),
    )
    .unwrap()
    .unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(runtime.run(rx));

    let login = "l1 LOGIN \"alice@imap3.test\" \"imap3-app-token-alice\"\r\n";
    let mut first = TcpStream::connect(addr).await.unwrap();
    let reply = say(&mut first, login, "l1 ").await;
    assert!(reply.contains("l1 OK [CAPABILITY"), "{reply}");
    let reply = say(&mut first, "s1 SELECT Inbox\r\n", "s1 ").await;
    assert!(reply.contains("* 6 EXISTS"), "{reply}");
    // Per-user cap 1: the same account on a second connection is refused.
    let mut second = TcpStream::connect(addr).await.unwrap();
    let reply = say(&mut second, login, "l1 ").await;
    assert!(
        reply.contains("l1 NO Too many connections from this account"),
        "{reply}"
    );
    // Listener cap 2: a third connection is accepted by the OS but queued unserved.
    let mut third = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 64];
    assert!(
        tokio::time::timeout(Duration::from_millis(400), third.read(&mut buf))
            .await
            .is_err(),
        "a connection beyond IMAP_MAX_CONNS was served"
    );
    drop(second);
    let n = tokio::time::timeout(Duration::from_secs(5), third.read(&mut buf))
        .await
        .expect("queued connection is served once a slot frees")
        .unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("* OK [CAPABILITY"));
    drop((first, third));
    stop.send(true).unwrap();
    task.await.unwrap();
    owner
        .batch_execute(&fixture("session-cleanup.sql"))
        .await
        .unwrap();
}

/// systemd names an unnamed socket after its unit: the existing HTTP socket must
/// keep working now that `LISTEN_FDNAMES` is read.
#[tokio::test]
async fn http_descriptor_named_after_its_unit_is_still_served() {
    let _serial = SERIAL.lock().await;
    use common::{body_bytes, full, send};
    use hyper::Request;
    use std::os::fd::AsRawFd;
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let fd = socket.as_raw_fd();
    let mut command = Command::new("bash");
    command
        .env_clear()
        .env("LISTEN_FDNAMES", "setjoind")
        .arg("-c")
        .arg("export LISTEN_PID=$$ LISTEN_FDS=1; exec -a gofree-authrt-gateway \"$1\" --subsystems=http,protocols,workers")
        .arg("gofree-authrt-launcher")
        .arg(env!("CARGO_BIN_EXE_setjoind"))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        command.pre_exec(move || {
            unsafe extern "C" {
                fn dup2(oldfd: i32, newfd: i32) -> i32;
            }
            if dup2(fd, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    struct Reaped(crate::common::boot::Child);
    impl Drop for Reaped {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _child = Reaped(command.spawn_boot().unwrap());
    let response = tokio::time::timeout(
        Duration::from_secs(10),
        send(
            addr,
            Request::get("/_gateway/healthz").body(full("")).unwrap(),
        ),
    )
    .await
    .expect("named HTTP descriptor was not served");
    assert_eq!(body_bytes(response).await, "ok\n");
}

#[tokio::test]
async fn runtime_revocation_feed_closes_only_the_revoked_imap_principal() {
    let _serial = SERIAL.lock().await;
    use futures_util::FutureExt;
    let db = setjoin_conformance::harness::Db::for_case("AUTHRT-IMAP-revocations").unwrap();
    let owner = db.connect().await.unwrap();
    let root = format!(
        "{}/../../crates/protocols/imap/oracle",
        env!("CARGO_MANIFEST_DIR")
    );
    let cleanup = std::fs::read_to_string(format!("{root}/session-cleanup.sql")).unwrap();
    owner.batch_execute(&cleanup).await.unwrap();
    owner
        .batch_execute(&std::fs::read_to_string(format!("{root}/session-seed.sql")).unwrap())
        .await
        .unwrap();
    let direct = format!(
        "{}{}application_name=gofree-authrt-imap-revocations",
        db.direct,
        if db.direct.contains('?') { "&" } else { "?" }
    );
    let listener = listener().await;
    let addr = listener.local_addr().unwrap();
    let runtime = imap_runtime::start(
        Some(listener),
        None,
        &env(&[
            ("DB_DSN", db.app_dsn()),
            ("DB_WORKER_DSN", db.worker_dsn()),
            ("DB_DIRECT_DSN", &direct),
        ]),
        gate(),
        hooks(),
    )
    .unwrap()
    .unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(runtime.run(rx));
    let outcome=std::panic::AssertUnwindSafe(async{
  async fn login(addr:std::net::SocketAddr,who:&str)->tokio::io::BufReader<TcpStream>{
   use tokio::io::AsyncBufReadExt;
   let mut socket=tokio::io::BufReader::new(TcpStream::connect(addr).await.unwrap());let mut greeting=String::new();socket.read_line(&mut greeting).await.unwrap();
   socket.write_all(format!("a LOGIN {who}@imap3.test imap3-app-token-{who}\r\n").as_bytes()).await.unwrap();let mut response=String::new();socket.read_line(&mut response).await.unwrap();assert!(response.starts_with("a OK"),"{response}");socket
  }
  let mut alice=login(addr,"alice").await;let mut bob=login(addr,"bob").await;
  tokio::time::timeout(Duration::from_secs(5),async{loop{
   let ready:bool=owner.query_one("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND application_name='gofree-authrt-imap-revocations' AND query LIKE 'LISTEN%')",&[]).await.unwrap().get(0);
   if ready{break}tokio::time::sleep(Duration::from_millis(10)).await;
  }}).await.unwrap();
  owner.batch_execute("INSERT INTO session_revocations(user_id,scope,not_before,reason,expires_at) VALUES(9345011,'all',now()+interval '1 second','authrt',now()+interval '1 hour'); SELECT pg_notify('session_revoke',jsonb_build_object('user_id',9345011,'scope','all','not_before',now()+interval '1 second','expires_at',now()+interval '1 hour')::text)").await.unwrap();
  let mut byte=[0];let count=tokio::time::timeout(Duration::from_secs(5),alice.read(&mut byte)).await.unwrap().unwrap();assert_eq!(count,0,"revoked IMAP connection stayed usable");
  use tokio::io::AsyncBufReadExt;
  bob.write_all(b"b NOOP\r\n").await.unwrap();let mut reply=String::new();tokio::time::timeout(Duration::from_secs(5),bob.read_line(&mut reply)).await.unwrap().unwrap();assert!(reply.starts_with("b OK"),"foreign principal was revoked: {reply}");
 }).catch_unwind().await;
    stop.send(true).unwrap();
    task.await.unwrap();
    owner.batch_execute(&cleanup).await.unwrap();
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic)
    }
}

#[tokio::test]
async fn runtime_waits_for_first_successful_revocation_snapshot() {
    let _serial = SERIAL.lock().await;
    let db = setjoin_conformance::harness::Db::for_case("AUTHRT-IMAP-cold").unwrap();
    let owner = db.connect().await.unwrap();
    // Force the first worker snapshot to fail, then allow a later retry.
    owner
        .batch_execute("BEGIN; LOCK TABLE session_revocations IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let worker = format!(
        "{}{}options=-c%20statement_timeout%3D100",
        db.worker_dsn(),
        if db.worker_dsn().contains('?') {
            "&"
        } else {
            "?"
        }
    );
    let listener = listener().await;
    let addr = listener.local_addr().unwrap();
    let runtime = imap_runtime::start(
        Some(listener),
        None,
        &env(&[
            ("DB_DSN", db.app_dsn()),
            ("DB_WORKER_DSN", &worker),
            ("DB_DIRECT_DSN", &db.direct),
        ]),
        gate(),
        hooks(),
    )
    .unwrap()
    .unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(runtime.run(rx));
    let mut socket = TcpStream::connect(addr).await.unwrap();
    let mut byte = [0];
    let cold = tokio::time::timeout(Duration::from_millis(500), socket.read_exact(&mut byte)).await;
    owner.batch_execute("ROLLBACK").await.unwrap();
    let warm = tokio::time::timeout(Duration::from_secs(5), socket.read_exact(&mut byte)).await;
    stop.send(true).unwrap();
    task.await.unwrap();
    assert!(
        cold.is_err(),
        "IMAP served before loading its revocation snapshot: {cold:?}"
    );
    assert!(
        warm.is_ok_and(|r| r.is_ok()),
        "IMAP did not start after snapshot recovery"
    );
}

#[tokio::test]
async fn cold_snapshot_retries_and_shutdown_leave_no_blocked_database_drivers() {
    let _serial = SERIAL.lock().await;
    let db = setjoin_conformance::harness::Db::for_case("AUTHRT-IMAP-cancel-snapshot").unwrap();
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute("BEGIN; LOCK TABLE session_revocations IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let worker = format!(
        "{}{}application_name=gofree-authrt-cold-snapshot",
        db.worker_dsn(),
        if db.worker_dsn().contains('?') {
            "&"
        } else {
            "?"
        }
    );
    let runtime = imap_runtime::start(
        Some(listener().await),
        None,
        &env(&[
            ("DB_DSN", db.app_dsn()),
            ("DB_WORKER_DSN", &worker),
            ("DB_DIRECT_DSN", &db.direct),
        ]),
        gate(),
        hooks(),
    )
    .unwrap()
    .unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(runtime.run(rx));
    let count = || async {
        owner
            .batch_execute("SELECT pg_stat_clear_snapshot()")
            .await
            .unwrap();
        owner.query_one("SELECT count(*)::bigint FROM pg_stat_activity WHERE datname=current_database() AND application_name='gofree-authrt-cold-snapshot'", &[]).await.unwrap().get::<_,i64>(0)
    };
    let reached = tokio::time::timeout(Duration::from_secs(3), async {
        while count().await == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    // Allow one client timeout and a second attempt while the table stays locked.
    tokio::time::sleep(Duration::from_millis(4500)).await;
    let retry_count = count().await;
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap();
    let cleaned = tokio::time::timeout(Duration::from_secs(5), async {
        while count().await != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .is_ok();
    owner.batch_execute("ROLLBACK").await.unwrap();
    assert!(reached.is_ok(), "snapshot fault was never reached");
    assert!(
        retry_count <= 1,
        "timed-out snapshots leaked database drivers: {retry_count}"
    );
    assert!(cleaned, "runtime shutdown left a blocked snapshot driver");
}

#[tokio::test]
async fn live_config_changed_reloads_feature_imap_and_evicts() {
    use futures_util::FutureExt;
    use tokio::io::{AsyncBufReadExt, BufReader};

    let _serial = SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("imap-live-switch-762") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let prev_imap: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.imap'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let cleanup = include_str!("../../../crates/protocols/imap/oracle/session-cleanup.sql");
    owner.batch_execute(cleanup).await.unwrap();
    owner
        .batch_execute(include_str!(
            "../../../crates/protocols/imap/oracle/session-seed.sql"
        ))
        .await
        .unwrap();
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key = 'feature.imap'",
            &[],
        )
        .await
        .unwrap();

    let direct = format!(
        "{}{}application_name=imap-live-switch-762",
        db.direct,
        if db.direct.contains('?') { "&" } else { "?" }
    );
    let plain = listener().await;
    let addr = plain.local_addr().unwrap();
    let runtime = imap_runtime::start(
        Some(plain),
        None,
        &env(&[
            ("DB_DSN", db.app_dsn()),
            ("DB_WORKER_DSN", db.worker_dsn()),
            ("DB_DIRECT_DSN", &direct),
        ]),
        gate(),
        hooks(),
    )
    .unwrap()
    .unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(runtime.run(rx));

    let outcome = std::panic::AssertUnwindSafe(async {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let ready: bool = owner
                    .query_one(
                        "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                         WHERE datname = current_database() AND application_name = 'imap-live-switch-762'
                         AND state = 'idle' AND query = 'LISTEN \"config_changed\"')",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if ready {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("IMAP config_changed subscription");

        let mut peer = BufReader::new(TcpStream::connect(addr).await.unwrap());
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut reply = String::new();
            peer.read_line(&mut reply).await.unwrap();
            assert!(reply.starts_with("* OK "), "{reply}");
            peer.write_all(b"a LOGIN alice@imap3.test imap3-app-token-alice\r\n")
                .await
                .unwrap();
            reply.clear();
            peer.read_line(&mut reply).await.unwrap();
            assert!(reply.starts_with("a OK"), "{reply}");
        })
        .await
        .expect("IMAP login before disabling the switch");

        owner
            .batch_execute(
                "UPDATE feature_toggles SET enabled = FALSE WHERE key = 'feature.imap'; \
                 SELECT pg_notify('config_changed', 'feature.imap')",
            )
            .await
            .unwrap();

        let mut byte = [0];
        let n = tokio::time::timeout(Duration::from_secs(5), peer.read(&mut byte))
            .await
            .expect("disabling IMAP must evict an authenticated session")
            .unwrap();
        assert_eq!(n, 0);

        let mut new_peer = TcpStream::connect(addr).await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(5), new_peer.read(&mut byte))
            .await
            .expect("disabled IMAP must close new connections")
            .unwrap();
        assert_eq!(n, 0);
    })
    .catch_unwind()
    .await;

    stop.send(true).unwrap();
    let shutdown = tokio::time::timeout(Duration::from_secs(5), task).await;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = $1 WHERE key = 'feature.imap'",
            &[&prev_imap],
        )
        .await
        .unwrap();
    owner.batch_execute(cleanup).await.unwrap();
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
    shutdown.unwrap().unwrap();
}
