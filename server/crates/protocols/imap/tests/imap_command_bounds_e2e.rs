#![forbid(unsafe_code)]

use setjoin_authz::principals::TxFactory;
use setjoin_imap::{
    acl_rights_matrix::evaluate,
    appendlimit_guard as append,
    expunge_batch_guard::{plan_uid_expunge, Error as ExpungeError, Message},
    expunge_vanished_plan::{LiveMessage, Selection, Snapshot, UidRow},
    idle_notify::FolderKey,
    namespace_acl_guard::{Error as NamespaceError, Guard, Mailbox, Namespace, Prefixes},
    notify_event_guard::{Acl, Folder},
    qresync_plan::{Checkpoint, UidModSeq},
    shared_namespace::{Grant, Permission},
    special_use_mapper::{Error as NameError, NameEncoding::ModifiedUtf7},
    Server, ThreatPolicy, WebhookPolicy,
};
use std::{net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::watch,
    time::timeout,
};

const FOLDER: Folder = Folder {
    tenant_id: 11,
    key: FolderKey {
        user_id: 22,
        mailbox_id: 33,
        tag_id: 44,
    },
};

async fn reply(peer: &mut BufReader<TcpStream>) -> String {
    let mut line = String::new();
    peer.read_line(&mut line).await.unwrap();
    line
}

#[tokio::test]
async fn pre_auth_refuses_mailbox_commands_and_closes_on_line_overflow() {
    timeout(Duration::from_secs(10), async {
        // The pool is lazy. No command in this session may need a database.
        let pool = setjoin_pg::AppPool::from_dsn("postgres://db.example.org/imap", 1).unwrap();
        let server = Arc::new(Server::new(
            TxFactory::new(pool),
            ThreatPolicy::Unwired,
            WebhookPolicy::Unwired,
        ));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(server.serve(listener, shutdown));
        let mut peer = BufReader::new(TcpStream::connect(address).await.unwrap());
        assert!(reply(&mut peer).await.starts_with("* OK [CAPABILITY "));

        for (index, command) in [
            "SELECT INBOX",
            "EXAMINE INBOX",
            "LIST \"\" \"*\"",
            "STATUS INBOX (MESSAGES)",
            "CREATE Projects",
            "DELETE Projects",
            "RENAME Projects Archive",
            "APPEND INBOX {1}",
        ]
        .iter()
        .enumerate()
        {
            let request = format!("a{index} {command}\r\n");
            peer.get_mut().write_all(request.as_bytes()).await.unwrap();
            assert_eq!(
                reply(&mut peer).await,
                format!("a{index} NO Authentication required\r\n"),
                "{command}"
            );
        }

        for command in ["NOOP", "CAPABILITY", "NAMESPACE"] {
            let request = format!("x {command} extra\r\n");
            peer.get_mut().write_all(request.as_bytes()).await.unwrap();
            assert_eq!(reply(&mut peer).await, "x BAD Invalid arguments\r\n");
        }

        let mut frame = b"b NOOP".to_vec();
        frame.resize(64 * 1024 - 2, b' ');
        frame.extend_from_slice(b"\r\n");
        peer.get_mut().write_all(&frame).await.unwrap();
        assert_eq!(reply(&mut peer).await, "b OK NOOP completed\r\n");

        // At the same length with CR but no LF, no legal terminator can fit.
        // The server must reject immediately, without waiting for another byte.
        frame[0] = b'c';
        frame.truncate(64 * 1024 - 2);
        frame.extend_from_slice(b" \r");
        peer.get_mut().write_all(&frame).await.unwrap();
        assert_eq!(reply(&mut peer).await, "* BAD line too long\r\n");
        assert_eq!(reply(&mut peer).await, "");
        stop.send(true).unwrap();
        task.await.unwrap().unwrap();
    })
    .await
    .expect("IMAP session stalled");
}

#[test]
fn append_limits_declarations_and_aborts_partial_batches() {
    use append::Error::{Aborted, IncompleteLiteral, InvalidChunk, InvalidLiteral, TooBig};
    let rights = evaluate(
        Grant::Active(&[Permission::Lookup, Permission::Read, Permission::Insert]),
        "",
    );
    let start = |limit| {
        append::Policy {
            tenant_id: FOLDER.tenant_id,
            server_bytes: 50_000_000,
            tenant_bytes: 50_000_000,
            per_mailbox: true,
        }
        .start(
            FOLDER,
            append::Snapshot {
                folder: FOLDER,
                rights: &rights,
                read_only: false,
                mailbox_bytes: Some(limit),
            },
        )
        .unwrap()
    };
    let mut large = start(50_000_000);
    assert_eq!(large.begin_literal("50000000"), Ok(4096));
    assert_eq!(large.finish(), Err(IncompleteLiteral));
    assert_eq!(start(50_000_000).begin_literal("50000001"), Err(TooBig));

    for (digits, error) in [
        ("4098", TooBig),
        ("0", InvalidLiteral),
        ("1+", InvalidLiteral),
        ("4294967296", InvalidLiteral),
        ("00000000001", InvalidLiteral),
    ] {
        let mut batch = start(4097);
        assert_eq!(batch.begin_literal("1"), Ok(1));
        assert_eq!(batch.charge(1), Ok(0));
        assert_eq!(batch.begin_literal(digits), Err(error), "{digits}");
        assert_eq!(batch.finish(), Err(Aborted));
    }
    let almost_done = || {
        let mut batch = start(4097);
        assert_eq!(batch.begin_literal("4097"), Ok(4096));
        assert_eq!(batch.charge(4096), Ok(1));
        batch
    };
    let mut exact = almost_done();
    assert_eq!(exact.charge(1), Ok(0));
    assert_eq!(
        exact.finish(),
        Ok(append::Totals {
            messages: 1,
            bytes: 4097
        })
    );
    let mut overrun = almost_done();
    assert_eq!(overrun.charge(2), Err(InvalidChunk));
    assert_eq!(overrun.finish(), Err(Aborted));
}

#[test]
fn uid_expunge_rejects_the_whole_set_before_returning_any_targets() {
    let key = FOLDER.key;
    let checkpoint = Checkpoint {
        uid_validity: 3,
        highest_modseq: 8,
    };
    let selected = Selection {
        key,
        checkpoint,
        read_only: false,
        qresync_enabled: false,
    };
    let current = Snapshot {
        key,
        checkpoint,
        grant: Grant::Active(&[Permission::Read, Permission::Expunge]),
    };
    let rows = [Message {
        live: LiveMessage {
            row: UidRow {
                key,
                uid_validity: checkpoint.uid_validity,
                value: UidModSeq { uid: 7, modseq: 6 },
            },
            deleted: true,
        },
        sequence: 1,
        legal_hold: false,
        compliance_locked: false,
    }];
    let plan = |set: &str| plan_uid_expunge(selected, current, &rows, set, 4);
    let batch = plan("6:8,7").unwrap();
    assert_eq!(batch.targets().len(), 1);
    assert_eq!(batch.targets()[0].uid, 7);
    for set in [
        "",
        "7,",
        "7,,8",
        "7,0",
        "7,01",
        "7,8:",
        "7,8:9:10",
        "7,4294967296",
    ] {
        assert_eq!(plan(set), Err(ExpungeError::InvalidUidSet), "{set}");
    }
    for set in ["6:8,7,7", "1:4294967295"] {
        assert_eq!(plan(set), Err(ExpungeError::LimitExceeded), "{set}");
    }
}

#[test]
fn modified_utf7_rejects_malformed_shifts_and_aliases() {
    assert_eq!(
        ModifiedUtf7.decode(b"R&-D/&U,BTFw-").unwrap(),
        "R&D/\u{53f0}\u{5317}"
    );
    for name in [
        "R&D",
        "Team/&AA-",
        "Team/&2AA-",
        "Team/&AEE-",
        "Team/&U/BTFw-",
        "Team/&U,BTFw==-",
        "Team/&U,A-&Uxc-",
        "Team/\u{53f0}",
    ] {
        assert_eq!(
            ModifiedUtf7.decode(name.as_bytes()),
            Err(NameError::InvalidName),
            "{name}"
        );
    }
}

#[test]
fn namespace_requires_lookup_for_the_exact_recipient_tenant_and_folder() {
    let session = || {
        Guard::new(
            FOLDER.tenant_id,
            FOLDER.key.user_id,
            '/',
            Prefixes::default(),
        )
        .unwrap()
    };
    let shared = |folder, granted, negative_rights| Mailbox {
        folder,
        owner_user_id: None,
        path: "Shared/Projects",
        acl: Some(Acl {
            folder: granted,
            grant: Grant::Active(&[Permission::Lookup]),
            negative_rights,
        }),
    };
    let tenant = Folder {
        tenant_id: 12,
        ..FOLDER
    };
    let recipient = Folder {
        key: FolderKey {
            user_id: 23,
            ..FOLDER.key
        },
        ..FOLDER
    };
    let sibling = Folder {
        key: FolderKey {
            mailbox_id: 34,
            ..FOLDER.key
        },
        ..FOLDER
    };
    let mut guard = session();
    for hidden in [
        shared(tenant, tenant, ""),
        shared(recipient, recipient, ""),
        shared(FOLDER, sibling, ""),
        shared(FOLDER, FOLDER, "-l"),
    ] {
        assert_eq!(guard.lookup(&hidden), Err(NamespaceError::AccessDenied));
        guard = guard.consider(&hidden).unwrap();
    }
    assert_eq!(
        guard.finish().unwrap(),
        "* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n"
    );
    let mut visible = shared(FOLDER, FOLDER, "");
    assert_eq!(session().lookup(&visible), Ok(Namespace::Shared));
    assert_eq!(
        session().consider(&visible).unwrap().finish().unwrap(),
        "* NAMESPACE ((\"\" \"/\")) NIL ((\"Shared/\" \"/\"))\r\n"
    );
    visible.owner_user_id = Some(FOLDER.key.user_id);
    visible.path = "sHaReD.Projects";
    assert_eq!(session().lookup(&visible), Err(NamespaceError::InvalidPath));
}
