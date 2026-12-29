//! #14 requires a Mac's own discovery, authentication and body read. These
//! fixture observations are independent of T04 and never establish lab support.
//! The two cached controls must be opened offline before any network refill.

use setjoin_http_wire::autodiscover_conformance::{
    verify_chain, Hop, Network, Protocol, Reply, Source,
};
use setjoin_http_wire::ews_dispatch::{Error, GetItemBatch, GetItemResult, Operation};
use setjoin_http_wire::ews_soap::validate_response;
use setjoin_mailboxes::exchange_claim::{Assessment, Claim, Decision, Evidence, Mapping};
use std::net::{IpAddr, Ipv4Addr};
use std::time::UNIX_EPOCH;

// Pin the supplied input package independently of both captures. All IDs and
// digests are synthetic. None of these values is a supported-build allowlist.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Inputs {
    source_bundle_sha256: [u8; 32],
    app_bundle_id: &'static str,
    client: &'static str,
    build: &'static str,
    channel: &'static str,
    candidate: &'static str,
    endpoint: &'static str,
    account: &'static str,
    auth: &'static str,
}

const PINNED: Inputs = Inputs {
    source_bundle_sha256: [14; 32],
    app_bundle_id: "org.example.mac-outlook",
    client: "mac-classic",
    build: "16.90",
    channel: "fixture-channel",
    candidate: "fixture-server-1",
    endpoint: "https://mail.example.org/EWS/Exchange.asmx",
    account: "mac@example.org",
    auth: "fixture-auth-1",
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Local {
    profile: u64,
    cache: u64,
}

const ORIGINAL: Local = Local {
    profile: 11,
    cache: 42,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Read {
    NotRun,
    Absent,
    IdOnly,
    Body {
        item: &'static str,
        sha256: [u8; 32],
    },
}

// The online control was absent from the old cache. Reading a cached message
// cannot stand in for fetching the candidate's new message.
const NEW: Read = Read::Body {
    item: "bmV3",
    sha256: [1; 32],
};
const FIRST: Read = Read::Body {
    item: "b2xkMQ==",
    sha256: [2; 32],
};
const SECOND: Read = Read::Body {
    item: "b2xkMg==",
    sha256: [3; 32],
};

#[derive(Clone, Copy)]
enum Probe {
    NotRun,
    Unsupported,
    FullDownload,
    AfterRefill,
    // Slots correspond to the two fixed original messages, in order.
    Offline([Read; 2]),
}

#[derive(Clone, Copy)]
struct Reopen {
    original: Local,
    current: Local,
    probe: Probe,
}

const REOPEN: Reopen = Reopen {
    original: ORIGINAL,
    current: ORIGINAL,
    probe: Probe::Offline([FIRST, SECOND]),
};

// One authenticated session owns the read. A challenge alone supplies none.
#[derive(Clone, Copy)]
struct Session {
    account: &'static str,
    method: &'static str,
    endpoint: &'static str,
    read: Read,
}

const SESSION: Session = Session {
    account: "mac@example.org",
    method: "fixture-auth-1",
    endpoint: "https://mail.example.org/EWS/Exchange.asmx",
    read: NEW,
};

#[derive(Clone, Copy)]
struct Trial {
    start: Inputs,
    finish: Inputs,
    discovery: &'static [u8],
    session: Option<Session>,
    // A fresh configuration is an access control only.
    reopen: Option<Reopen>,
}

const TRIAL: Trial = Trial {
    start: PINNED,
    finish: PINNED,
    discovery: br#"{"Protocol":"Ews","Url":"https://mail.example.org/EWS/Exchange.asmx"}"#,
    session: Some(SESSION),
    reopen: Some(REOPEN),
};

#[derive(Debug, Eq, PartialEq)]
enum Gap {
    NotRun,
    Stale,
    Discovery,
    Authentication,
    Message,
    InvalidCache,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Profile {
    NotRun,
    Preserved,
    Rebuilt,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Cache {
    NotRun,
    Unsupported,
    SurvivedOffline,
    PartialReuse,
    Empty,
    Rebuilt,
}

fn cache_result(reopen: Reopen) -> Result<Cache, Gap> {
    let reads = match reopen.probe {
        // A changed cache ID still proves replacement without usable offline reads.
        Probe::NotRun | Probe::AfterRefill => [Read::NotRun; 2],
        Probe::Unsupported => return Ok(Cache::Unsupported),
        Probe::FullDownload => return Ok(Cache::Rebuilt),
        Probe::Offline(reads) => reads,
    };
    let mut retained = 0;
    let mut incomplete = false;
    for (actual, expected) in reads.into_iter().zip([FIRST, SECOND]) {
        match actual {
            Read::NotRun | Read::IdOnly => incomplete = true,
            Read::Absent => {}
            body if body == expected => retained += 1,
            _ => return Err(Gap::InvalidCache),
        }
    }
    if reopen.current.cache == 0 {
        return Ok(Cache::NotRun);
    }
    if reopen.current.cache != ORIGINAL.cache {
        return Ok(Cache::Rebuilt);
    }
    Ok(match retained {
        _ if incomplete => Cache::NotRun,
        0 => Cache::Empty,
        1 => Cache::PartialReuse,
        _ => Cache::SurvivedOffline,
    })
}

fn evaluate(run: Option<&Trial>) -> Result<(Profile, Cache), Gap> {
    let run = run.ok_or(Gap::NotRun)?;
    if run.start != PINNED
        || run.finish != PINNED
        || run.reopen.is_some_and(|r| r.original != ORIGINAL)
    {
        return Err(Gap::Stale);
    }

    // The resolver supplies a synthetic answer in memory. No network I/O.
    const URL: &str =
        "https://example.org/autodiscover/autodiscover.json/v1.0/mac%40example.org?Protocol=EWS";
    const ANSWERS: &[IpAddr] = &[IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))];
    let found = verify_chain(
        PINNED.account,
        Protocol::Ews,
        Network::External,
        Source::Direct(URL),
        &[Hop {
            url: URL,
            reply: Reply::Json(run.discovery),
        }],
        |_| ANSWERS,
    )
    .map_err(|_| Gap::Discovery)?;
    if found.url != PINNED.endpoint || found.mailbox != PINNED.account {
        return Err(Gap::Stale);
    }
    let session = run.session.ok_or(Gap::Authentication)?;
    if session.endpoint != found.url {
        return Err(Gap::Stale);
    }
    if session.account != PINNED.account || session.method != PINNED.auth {
        return Err(Gap::Authentication);
    }
    if session.read != NEW {
        return Err(Gap::Message);
    }

    let Some(reopen) = run.reopen else {
        return Ok((Profile::NotRun, Cache::NotRun));
    };
    let profile = if reopen.current.profile == 0 {
        Profile::NotRun
    } else if reopen.current.profile == ORIGINAL.profile {
        Profile::Preserved
    } else {
        Profile::Rebuilt
    };
    Ok((profile, cache_result(reopen)?))
}

#[test]
fn missing_mac_fresh_setup_and_original_reopen_have_distinct_results_on_replay() {
    let fresh = Trial {
        reopen: None,
        ..TRIAL
    };
    for _ in 0..2 {
        assert_eq!(evaluate(None), Err(Gap::NotRun));
        assert_eq!(evaluate(Some(&fresh)), Ok((Profile::NotRun, Cache::NotRun)));
        assert_eq!(
            evaluate(Some(&TRIAL)),
            Ok((Profile::Preserved, Cache::SurvivedOffline))
        );
    }
}

#[test]
fn profile_identity_is_independent_of_offline_bodies_and_cache_replacement() {
    for (profile, expected) in [
        (0, Profile::NotRun),
        (ORIGINAL.profile, Profile::Preserved),
        (12, Profile::Rebuilt),
    ] {
        let check = |cache, probe, result| {
            let reopen = Reopen {
                current: Local { profile, cache },
                probe,
                ..REOPEN
            };
            let trial = Trial {
                reopen: Some(reopen),
                ..TRIAL
            };
            assert_eq!(evaluate(Some(&trial)), Ok((expected, result)));
        };
        for (probe, result) in [
            (REOPEN.probe, Cache::SurvivedOffline),
            (Probe::Offline([FIRST, Read::Absent]), Cache::PartialReuse),
            (Probe::Offline([Read::Absent, SECOND]), Cache::PartialReuse),
            (Probe::Offline([Read::Absent; 2]), Cache::Empty),
            (Probe::Offline([Read::NotRun, SECOND]), Cache::NotRun),
            (Probe::Offline([FIRST, Read::IdOnly]), Cache::NotRun),
            (Probe::AfterRefill, Cache::NotRun),
            (Probe::NotRun, Cache::NotRun),
            (Probe::Unsupported, Cache::Unsupported),
            (Probe::FullDownload, Cache::Rebuilt),
        ] {
            check(ORIGINAL.cache, probe, result);
        }
        // Even identical bodies in a replacement cache do not prove reuse.
        check(43, REOPEN.probe, Cache::Rebuilt);
        check(0, REOPEN.probe, Cache::NotRun);
        check(43, Probe::Unsupported, Cache::Unsupported);
        for probe in [Probe::NotRun, Probe::AfterRefill] {
            check(0, probe, Cache::NotRun);
            check(43, probe, Cache::Rebuilt);
        }
    }
}

#[test]
fn a_replayed_or_changed_body_cannot_count_as_a_surviving_sample() {
    let changed = Read::Body {
        item: "b2xkMQ==",
        sha256: [9; 32],
    };
    for reads in [
        [FIRST, FIRST],
        [SECOND, FIRST],
        [changed, SECOND],
        [Read::NotRun, NEW],
    ] {
        let reopen = Reopen {
            probe: Probe::Offline(reads),
            ..REOPEN
        };
        let trial = Trial {
            reopen: Some(reopen),
            ..TRIAL
        };
        assert_eq!(evaluate(Some(&trial)), Err(Gap::InvalidCache));
    }
}

#[test]
fn drift_against_the_frozen_package_is_stale_even_if_both_captures_match() {
    for other in [
        Inputs {
            source_bundle_sha256: [15; 32],
            ..PINNED
        },
        Inputs {
            app_bundle_id: "org.example.other",
            ..PINNED
        },
        Inputs {
            client: "windows-classic",
            ..PINNED
        },
        Inputs {
            build: "16.91",
            ..PINNED
        },
        Inputs {
            channel: "different-channel",
            ..PINNED
        },
        Inputs {
            candidate: "fixture-server-2",
            ..PINNED
        },
        Inputs {
            endpoint: "https://other.example.org/EWS/Exchange.asmx",
            ..PINNED
        },
        Inputs {
            account: "other@example.org",
            ..PINNED
        },
        Inputs {
            auth: "fixture-auth-2",
            ..PINNED
        },
    ] {
        for (start, finish) in [(other, PINNED), (PINNED, other), (other, other)] {
            let trial = Trial {
                start,
                finish,
                ..TRIAL
            };
            assert_eq!(evaluate(Some(&trial)), Err(Gap::Stale), "{other:?}");
        }
    }
    for original in [
        Local {
            profile: 12,
            ..ORIGINAL
        },
        Local {
            cache: 43,
            ..ORIGINAL
        },
    ] {
        let reopen = Reopen {
            original,
            current: original,
            probe: Probe::Unsupported,
        };
        let trial = Trial {
            reopen: Some(reopen),
            ..TRIAL
        };
        assert_eq!(evaluate(Some(&trial)), Err(Gap::Stale));
    }
}

#[test]
fn a_known_cache_never_substitutes_for_discovery_authentication_or_reading_new_mail() {
    let wrong_service = Trial {
        discovery: br#"{"Protocol":"MapiHttp","Url":"https://mail.example.org/mapi/emsmdb/"}"#,
        ..TRIAL
    };
    let moved = Trial {
        discovery: br#"{"Protocol":"Ews","Url":"https://other.example.org/EWS/Exchange.asmx"}"#,
        ..TRIAL
    };
    let redirected = Trial {
        session: Some(Session {
            endpoint: "https://other.example.org/EWS/Exchange.asmx",
            ..SESSION
        }),
        ..TRIAL
    };
    assert_eq!(evaluate(Some(&wrong_service)), Err(Gap::Discovery));
    assert_eq!(evaluate(Some(&moved)), Err(Gap::Stale));
    assert_eq!(evaluate(Some(&redirected)), Err(Gap::Stale));
    for session in [
        None,
        Some(Session {
            account: "other@example.org",
            ..SESSION
        }),
        Some(Session {
            method: "fixture-auth-2",
            ..SESSION
        }),
    ] {
        let trial = Trial { session, ..TRIAL };
        assert_eq!(evaluate(Some(&trial)), Err(Gap::Authentication));
    }
    for read in [
        Read::NotRun,
        Read::Absent,
        FIRST,
        Read::Body {
            item: "bmV3",
            sha256: [2; 32],
        },
    ] {
        let trial = Trial {
            session: Some(Session { read, ..SESSION }),
            ..TRIAL
        };
        assert_eq!(evaluate(Some(&trial)), Err(Gap::Message));
    }
}

#[test]
fn a_successful_ews_id_only_response_is_insufficient_for_a_mac_body_read() {
    let xml = "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
        xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
        xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
        <s:Body><m:GetItem><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>\
        <m:ItemIds><t:ItemId Id='bmV3'/></m:ItemIds></m:GetItem></s:Body></s:Envelope>";
    let batch = GetItemBatch::decode(xml.as_bytes()).unwrap();
    let reply = batch
        .encode_response(&[GetItemResult::Message(&batch.ids()[0])])
        .unwrap();
    validate_response(reply.as_bytes(), Operation::GetItem).unwrap();
    assert!(reply.contains("<m:ResponseCode>NoError</m:ResponseCode>"));
    assert!(reply.contains(r#"<t:Message><t:ItemId Id="bmV3"/>"#));
    assert!(!reply.contains("<t:Body"));
    let trial = Trial {
        session: Some(Session {
            read: Read::IdOnly,
            ..SESSION
        }),
        ..TRIAL
    };
    assert_eq!(evaluate(Some(&trial)), Err(Gap::Message));
    assert_eq!(
        GetItemBatch::decode(xml.replace("IdOnly", "AllProperties").as_bytes()).err(),
        Some(Error::InvalidReadRequest)
    );
}

#[test]
fn unsupported_cache_is_explicit_and_preflight_cannot_raise_its_claim_ceiling() {
    let reopen = Reopen {
        probe: Probe::Unsupported,
        ..REOPEN
    };
    let trial = Trial {
        reopen: Some(reopen),
        ..TRIAL
    };
    assert_eq!(
        evaluate(Some(&trial)),
        Ok((Profile::Preserved, Cache::Unsupported))
    );
    let assessment = Assessment {
        mapping: Mapping::Native,
        decision: Decision::Accepted,
        waiver_expires_at: None,
    };
    assert_eq!(
        assessment.resolve(
            Mapping::Native,
            Claim::Unsupported,
            Evidence::T0,
            UNIX_EPOCH
        ),
        Ok(Claim::Unsupported)
    );
}
