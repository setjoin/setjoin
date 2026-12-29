//! #980 A09 automated preflight for a fresh Classic Outlook profile.
//! All wire data and observations are synthetic. No client or server is contacted.

use setjoin_http_wire::autodiscover::{
    build_pox_response, parse_pox_request, AutodiscoverError, Endpoints, Settings, MAX_BODY_BYTES,
};
use setjoin_http_wire::outlook_ltsc_interop::{
    verify_direct, Auth, AuthEvidence, DirectTrial, Error, Observation, Scope, Status, Transport,
    EXCHANGE_SE_CU, OUTLOOK_BUILD,
};

const MAILBOX: &str = "Ari+Desk@example.test";
const SCHEMA: &str =
    "http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a";
const REQUEST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<a:Autodiscover xmlns:a="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006">
  <a:Request>
    <a:EMailAddress> Ari&#x2B;Desk&#64;EXAMPLE.TEST </a:EMailAddress>
    <a:AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</a:AcceptableResponseSchema>
  </a:Request>
</a:Autodiscover>"#;

const SETTINGS: Settings<'static> = Settings {
    email: MAILBOX,
    display_name: "Ari & <Desk>",
    internal: Endpoints {
        server: "office.example.test",
        ews_url: "https://office.example.test/EWS/Exchange.asmx",
        oab_url: "https://office.example.test/OAB/",
        mapi_mail_store_url: "https://office.example.test/mapi/emsmdb/",
        mapi_address_book_url: "https://office.example.test/mapi/nspi/",
    },
    external: Endpoints {
        server: "mail.example.test",
        ews_url: "https://mail.example.test/EWS/Exchange.asmx",
        oab_url: "https://mail.example.test/OAB/",
        mapi_mail_store_url: "https://mail.example.test/mapi/emsmdb/?a=1&b=2",
        mapi_address_book_url: "https://mail.example.test/mapi/nspi/",
    },
};

#[test]
fn pox_requires_one_complete_request_in_the_bound_namespace() {
    use AutodiscoverError::{ForbiddenMarkup, InvalidEmail, InvalidXml, UnsupportedSchema};

    let parsed = parse_pox_request(REQUEST.as_bytes()).unwrap();
    assert_eq!(parsed.email, "Ari+Desk@EXAMPLE.TEST");
    assert_eq!(parsed.acceptable_response_schema, SCHEMA);
    for (body, error) in [
        (
            REQUEST.replace("requestschema/2006", "requestschema/2007"),
            InvalidXml,
        ),
        (
            REQUEST.replace("a:EMailAddress", "EMailAddress"),
            InvalidXml,
        ),
        (REQUEST.replace(SCHEMA, "urn:other"), UnsupportedSchema),
        (REQUEST.replace("&#64;", "&amp;#64;"), InvalidEmail),
        (REQUEST.replace("&#x2B;", "&#0;"), InvalidXml),
        (REQUEST.replace("&#x2B;", "<![CDATA[+]]>"), ForbiddenMarkup),
        (
            REQUEST.replace(
                "</a:EMailAddress>",
                "</a:EMailAddress><a:EMailAddress>other@example.test</a:EMailAddress>",
            ),
            InvalidXml,
        ),
        (format!("{REQUEST}{REQUEST}"), InvalidXml),
    ] {
        assert_eq!(parse_pox_request(body.as_bytes()), Err(error), "{body}");
    }
    for end in 0..REQUEST.len() {
        assert_eq!(
            parse_pox_request(&REQUEST.as_bytes()[..end]),
            Err(InvalidXml),
            "cut at {end}"
        );
    }
}

#[test]
fn pox_caps_the_complete_request_and_the_escaped_response_in_bytes() {
    assert_eq!(MAX_BODY_BYTES, 16 * 1024);
    let mut body = REQUEST.as_bytes().to_vec();
    body.resize(MAX_BODY_BYTES, b' ');
    assert_eq!(
        parse_pox_request(&body).unwrap().email,
        "Ari+Desk@EXAMPLE.TEST"
    );
    body.push(b' ');
    assert_eq!(parse_pox_request(&body), Err(AutodiscoverError::TooLarge));

    let mut name = String::from("é&");
    let render = |display_name: &str| {
        build_pox_response(&Settings {
            display_name,
            ..SETTINGS
        })
    };
    let base = render(&name).unwrap();
    assert!(base.contains("<DisplayName>é&amp;</DisplayName>"));
    name.push_str(&"x".repeat(MAX_BODY_BYTES - base.len()));
    assert_eq!(render(&name).unwrap().len(), MAX_BODY_BYTES);
    name.push('x');
    assert_eq!(render(&name), Err(AutodiscoverError::TooLarge));
}

#[test]
fn publishing_requires_valid_endpoints_on_both_networks() {
    for url in [
        "http://mail.example.test/mapi/nspi/",
        "https://mail.example.test:0/mapi/nspi/",
        "https://mail.example.test/mapi/nspi/?q=%0D",
    ] {
        let mut settings = SETTINGS;
        settings.external.mapi_address_book_url = url;
        assert_eq!(
            build_pox_response(&settings),
            Err(AutodiscoverError::InvalidEndpoint)
        );
        let mut settings = SETTINGS;
        settings.internal.mapi_address_book_url = url;
        assert_eq!(
            build_pox_response(&settings),
            Err(AutodiscoverError::InvalidEndpoint)
        );
    }
}

#[cfg(feature = "wire")]
mod transcript {
    use super::*;
    use setjoin_http_wire::autodiscover_conformance::{
        verify_chain, Error as ChainError, Hop, Network, Protocol, Reply, Source, Verified,
        MAX_JSON_BYTES,
    };
    use std::net::{IpAddr, Ipv6Addr};

    const V2: &str = "https://example.test/autodiscover/autodiscover.json/v1.0/Ari%2BDesk%40example.test?Protocol=AutodiscoverV1";
    const POX: &str = "https://autodiscover.example.test/autodiscover/autodiscover.xml";
    const NEXT: &[u8] = br#"{"Protocol":"AutodiscoverV1","Url":"https://autodiscover.example.test/autodiscover/autodiscover.xml"}"#;
    // Synthetic global-unicast answer for the offline resolver.
    const ANSWERS: &[IpAddr] = &[IpAddr::V6(Ipv6Addr::new(0x3000, 0, 0, 0, 0, 0, 0, 1))];

    fn discover(email: &str, network: Network, xml: &str) -> Result<Verified, ChainError> {
        verify_chain(
            email,
            Protocol::MapiHttp,
            network,
            Source::Direct(V2),
            &[
                Hop {
                    url: V2,
                    reply: Reply::Json(NEXT),
                },
                Hop {
                    url: POX,
                    reply: Reply::Pox(xml.as_bytes()),
                },
            ],
            |_| ANSWERS,
        )
    }

    #[test]
    fn v2_to_pox_pairs_emsmdb_and_nspi_without_implying_a_session() {
        let request = parse_pox_request(REQUEST.as_bytes()).unwrap();
        // The response identity comes from the independently supplied settings.
        let xml = build_pox_response(&SETTINGS).unwrap();
        assert!(xml.contains("<DisplayName>Ari &amp; &lt;Desk&gt;</DisplayName>"));
        assert!(xml.contains("/mapi/emsmdb/?a=1&amp;b=2"));
        for (network, endpoints) in [
            (Network::Internal, SETTINGS.internal),
            (Network::External, SETTINGS.external),
        ] {
            let found = discover(&request.email, network, &xml).unwrap();
            assert_eq!(found.mailbox, MAILBOX);
            assert_eq!(found.protocol, Protocol::MapiHttp);
            assert_eq!(found.redirects, 1);
            assert_eq!(found.url, endpoints.mapi_mail_store_url);
            assert_eq!(
                found.address_book_url.as_deref(),
                Some(endpoints.mapi_address_book_url)
            );
        }

        let matrix = verify_direct(
            SCOPE,
            DirectTrial {
                fresh_isolated_profile: true,
                transport: Transport::NoSession,
                autodiscover: Observation::Success(SCOPE),
                mailbox: Observation::NotRun,
                directory: Observation::NotRun,
            },
        )
        .unwrap();
        assert_eq!(matrix.autodiscover, Status::Passed);
        assert_eq!(matrix.mailbox, Status::NotRun);
        assert_eq!(matrix.directory, Status::NotRun);
        assert!(!matrix.passed());
    }

    #[test]
    fn v2_store_only_reply_cannot_supply_the_pox_address_book() {
        let url = "https://example.test/autodiscover/autodiscover.json?Email=Ari+Desk%40EXAMPLE.TEST&Protocol=MapiHttp";
        let verify = |body: &[u8]| {
            verify_chain(
                MAILBOX,
                Protocol::MapiHttp,
                Network::External,
                Source::Direct(url),
                &[Hop {
                    url,
                    reply: Reply::Json(body),
                }],
                |_| ANSWERS,
            )
        };
        let mut json =
            br#"{"Protocol":"MapiHttp","Url":"https://mail.example.test/mapi/emsmdb/?a=1&b=2"}"#
                .to_vec();
        json.resize(MAX_JSON_BYTES, b' ');
        let found = verify(&json).unwrap();
        assert_eq!(found.mailbox, MAILBOX);
        assert_eq!(found.url, SETTINGS.external.mapi_mail_store_url);
        assert_eq!(found.address_book_url, None);
        assert_eq!(found.redirects, 0);
        json.push(b' ');
        assert_eq!(verify(&json), Err(ChainError::TooLarge));
        assert_eq!(verify(NEXT), Err(ChainError::ProtocolMismatch));
    }

    #[test]
    fn a_valid_store_cannot_mask_an_incomplete_or_unbound_reply() {
        use ChainError::{InvalidXml, OutOfScope, ProtocolMismatch};

        let xml = build_pox_response(&SETTINGS).unwrap();
        let external_book = format!(
            "<ExternalUrl>{}</ExternalUrl>",
            SETTINGS.external.mapi_address_book_url
        );
        for (bad, error) in [
            (xml.replace(MAILBOX, "ari+Desk@example.test"), OutOfScope),
            (xml.replace(&external_book, ""), ProtocolMismatch),
            (
                xml.replace(
                    "mail.example.test/mapi/nspi/",
                    "mail.example.test/mapi/emsmdb/",
                ),
                ProtocolMismatch,
            ),
            (
                xml.replace(
                    "office.example.test/mapi/nspi/",
                    "office.other.test/mapi/nspi/",
                ),
                OutOfScope,
            ),
            (xml.replace("Version=\"1\"", "Version=\"2\""), InvalidXml),
            (
                xml.replacen("<SSL>On</SSL>", "<SSL>Off</SSL>", 1),
                InvalidXml,
            ),
            (format!("{xml}<extra/>"), InvalidXml),
        ] {
            assert_ne!(bad, xml);
            assert_eq!(
                discover(MAILBOX, Network::External, &bad),
                Err(error),
                "{bad}"
            );
        }
        assert_eq!(
            discover("ari+Desk@example.test", Network::External, &xml),
            Err(OutOfScope)
        );
    }

    #[test]
    fn pox_reply_limit_includes_trailing_whitespace() {
        let mut padded = build_pox_response(&SETTINGS).unwrap();
        padded.push_str(&" ".repeat(MAX_BODY_BYTES - padded.len()));
        assert_eq!(
            discover(MAILBOX, Network::External, &padded).unwrap().url,
            SETTINGS.external.mapi_mail_store_url
        );
        padded.push(' ');
        assert_eq!(
            discover(MAILBOX, Network::External, &padded),
            Err(ChainError::TooLarge)
        );
    }
}

const AUTH: AuthEvidence = AuthEvidence {
    autodiscover: Auth::Basic,
    emsmdb: Auth::Ntlm,
    nspi: Auth::Ntlm,
};
const SCOPE: Scope<'static> = Scope {
    outlook_build: OUTLOOK_BUILD,
    exchange_cu: EXCHANGE_SE_CU,
    auth: Some(AUTH),
    account: [1; 16],
    store: [2; 16],
};

#[test]
fn only_a_fresh_mapi_profile_with_three_matching_successes_qualifies() {
    let observations = [
        (Observation::Success(SCOPE), Status::Passed),
        (Observation::Failed, Status::Failed),
        (Observation::NotRun, Status::NotRun),
    ];
    for (fresh_isolated_profile, transport, eligible) in [
        (true, Transport::MapiHttp, true),
        (false, Transport::MapiHttp, false),
        (true, Transport::ImapFallback, false),
        (true, Transport::NoSession, false),
    ] {
        for (autodiscover, discovery_status) in observations {
            for (mailbox, mailbox_status) in observations {
                for (directory, directory_status) in observations {
                    let trial = DirectTrial {
                        fresh_isolated_profile,
                        transport,
                        autodiscover,
                        mailbox,
                        directory,
                    };
                    let matrix = verify_direct(SCOPE, trial).unwrap();
                    let expected = [discovery_status, mailbox_status, directory_status];
                    assert_eq!(
                        [matrix.autodiscover, matrix.mailbox, matrix.directory],
                        expected
                    );
                    assert_eq!(
                        matrix.passed(),
                        eligible && expected == [Status::Passed; 3],
                        "{matrix:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn mixed_evidence_aborts_even_when_another_operation_failed() {
    let incomplete = DirectTrial {
        fresh_isolated_profile: true,
        transport: Transport::MapiHttp,
        autodiscover: Observation::Failed,
        mailbox: Observation::Failed,
        directory: Observation::Failed,
    };
    for (scope, error) in [
        (
            Scope {
                outlook_build: "unknown",
                ..SCOPE
            },
            Error::UnsupportedBuild,
        ),
        (
            Scope {
                exchange_cu: "unknown",
                ..SCOPE
            },
            Error::UnsupportedCu,
        ),
        (
            Scope {
                auth: None,
                ..SCOPE
            },
            Error::MissingEvidence,
        ),
        (
            Scope {
                account: [0; 16],
                ..SCOPE
            },
            Error::MissingEvidence,
        ),
        (
            Scope {
                store: [0; 16],
                ..SCOPE
            },
            Error::MissingEvidence,
        ),
    ] {
        assert_eq!(verify_direct(scope, incomplete), Err(error));
        let trial = DirectTrial {
            autodiscover: Observation::Success(scope),
            ..incomplete
        };
        assert_eq!(verify_direct(SCOPE, trial), Err(error));
    }

    for (scope, error) in [
        (
            Scope {
                account: [3; 16],
                ..SCOPE
            },
            Error::IdentityMismatch,
        ),
        (
            Scope {
                store: [3; 16],
                ..SCOPE
            },
            Error::StoreMismatch,
        ),
        (
            Scope {
                auth: Some(AuthEvidence {
                    nspi: Auth::Negotiate,
                    ..AUTH
                }),
                ..SCOPE
            },
            Error::AuthMismatch,
        ),
    ] {
        let observed = Observation::Success(scope);
        for trial in [
            DirectTrial {
                autodiscover: observed,
                ..incomplete
            },
            DirectTrial {
                mailbox: observed,
                ..incomplete
            },
            DirectTrial {
                directory: observed,
                ..incomplete
            },
        ] {
            assert_eq!(verify_direct(SCOPE, trial), Err(error));
        }
    }
}

// #980 requires two independent fresh profiles and direct business I/O.
// Profile retention and full OST downloads remain separate observations.
mod rehearsal {
    use super::{Auth, AuthEvidence, Error, Observation, Scope, Status, Transport, AUTH, SCOPE};
    use setjoin_http_wire::outlook_ltsc_interop::{
        rehearsal::{
            compare, ComparisonError, Delivery, Download, Probe, Profile, Report, Route, Run,
            Sample, Start,
        },
        CacheContinuity as Cache, ProfileContinuity as ProfileResult,
    };

    const SAMPLE: Sample = Sample {
        id: 41,
        settings_sha256: [4; 32],
        body_sha256: [5; 32],
        body_bytes: 2071,
    };

    // The isolated copies intentionally reuse local identifiers, as two
    // clones of the same synthetic mailbox might.
    fn run(copy: u64) -> Run<'static> {
        let active = Profile {
            copy,
            scope: SCOPE,
            id: 71,
            ost: Some(72),
        };
        let probe = Probe {
            route: Route::Native {
                copy,
                profile: active.id,
            },
            result: Observation::Success(SCOPE),
        };
        Run {
            server_build: 100 + copy,
            sample: SAMPLE,
            active,
            start: Start::Fresh,
            transport: Transport::MapiHttp,
            autodiscover: probe,
            mailbox: probe,
            directory: probe,
            send: probe,
            delivery: Some(Delivery {
                copy,
                sample: SAMPLE.id,
                submissions: 1,
                deliveries: 1,
                inbox_message: 81,
                body_sha256: SAMPLE.body_sha256,
            }),
            fetch: probe,
            download: Some(Download {
                copy,
                inbox_message: 81,
                body_sha256: SAMPLE.body_sha256,
                body_bytes: SAMPLE.body_bytes,
                cache_miss: Some(true),
            }),
        }
    }

    fn incomplete(changed: &Run<'_>) -> Report {
        let clean = run(1);
        let result = compare(&clean, changed).unwrap();
        assert!(!result.matches_fresh_script());
        let reversed = compare(changed, &clean).unwrap();
        assert!(!reversed.matches_fresh_script());
        assert_eq!(reversed.reference, result.candidate);
        result.candidate
    }

    #[test]
    fn fresh_self_delivery_and_uncached_download_are_repeatable_without_ost_history() {
        let reference = run(1);
        let candidate = run(2);
        let initial = compare(&reference, &candidate).unwrap();
        assert!(initial.matches_fresh_script());
        for report in [initial.reference, initial.candidate] {
            assert!(report.protocols.passed());
            assert_eq!(report.send, Status::Passed);
            assert_eq!(report.uncached_read, Status::Passed);
            assert_eq!(report.continuity.profile_continuity, ProfileResult::NotRun);
            assert_eq!(report.continuity.cache_continuity, Cache::NotRun);
        }
        let mut relayed = candidate;
        relayed.send.route = Route::ViaSource;
        let report = incomplete(&relayed);
        assert!(report.protocols.passed());
        assert_eq!(report.send, Status::Failed);
        assert_eq!(report.uncached_read, Status::Passed);
        assert_eq!(compare(&reference, &candidate), Ok(initial));
    }

    #[test]
    fn every_stage_needs_native_evidence_for_the_active_copy_and_profile() {
        let clean = run(2);
        let success = Observation::Success(SCOPE);
        for (route, result, expected) in [
            (Route::ViaSource, success, Status::Failed),
            (Route::Proxy, success, Status::Failed),
            (Route::EwsOnly, success, Status::Failed),
            (Route::Imap, success, Status::Failed),
            (Route::LocalCache, success, Status::Failed),
            (run(1).send.route, success, Status::Failed),
            (
                Route::Native {
                    copy: 2,
                    profile: 99,
                },
                success,
                Status::Failed,
            ),
            (Route::Unobserved, success, Status::NotRun),
            (Route::Unobserved, Observation::Failed, Status::Failed),
            (Route::ViaSource, Observation::NotRun, Status::Failed),
            (clean.send.route, Observation::NotRun, Status::NotRun),
            (clean.send.route, Observation::Failed, Status::Failed),
        ] {
            for index in 0..5 {
                let mut probes = [clean.send; 5];
                probes[index] = Probe { route, result };
                let [autodiscover, mailbox, directory, send, fetch] = probes;
                let report = incomplete(&Run {
                    autodiscover,
                    mailbox,
                    directory,
                    send,
                    fetch,
                    ..clean
                });
                let mut statuses = [Status::Passed; 5];
                statuses[index] = expected;
                assert_eq!(
                    [
                        report.protocols.autodiscover,
                        report.protocols.mailbox,
                        report.protocols.directory,
                        report.send,
                        report.uncached_read,
                    ],
                    statuses,
                );
            }
        }
        for transport in [Transport::NoSession, Transport::ImapFallback] {
            let report = incomplete(&Run { transport, ..clean });
            assert!(!report.protocols.passed());
        }
    }

    #[test]
    fn target_delivery_must_commit_exactly_once_even_if_the_inbox_looks_correct() {
        let clean = run(2);
        let d = clean.delivery.unwrap();
        let wrong_copy = incomplete(&Run {
            delivery: run(1).delivery,
            ..clean
        });
        assert_eq!(wrong_copy.send, Status::Failed);
        assert_eq!(wrong_copy.uncached_read, Status::Failed);
        for delivery in [
            Delivery { sample: 42, ..d },
            Delivery {
                submissions: 0,
                ..d
            },
            Delivery {
                submissions: 2,
                ..d
            },
            Delivery { deliveries: 0, ..d },
            Delivery { deliveries: 2, ..d },
            Delivery {
                inbox_message: 0,
                ..d
            },
            Delivery {
                body_sha256: [9; 32],
                ..d
            },
        ] {
            let report = incomplete(&Run {
                delivery: Some(delivery),
                ..clean
            });
            assert_eq!(report.send, Status::Failed);
        }
        let missing = incomplete(&Run {
            delivery: None,
            ..clean
        });
        assert_eq!(missing.send, Status::NotRun);
        assert_eq!(missing.uncached_read, Status::NotRun);
    }

    #[test]
    fn a_cached_body_or_a_different_message_cannot_prove_a_download() {
        let clean = run(2);
        let d = clean.download.unwrap();
        for download in [
            run(1).download.unwrap(),
            Download {
                inbox_message: 0,
                ..d
            },
            Download {
                inbox_message: 82,
                ..d
            },
            Download {
                body_bytes: SAMPLE.body_bytes - 1,
                ..d
            },
            Download {
                body_sha256: [9; 32],
                ..d
            },
            Download {
                cache_miss: Some(false),
                ..d
            },
        ] {
            let report = incomplete(&Run {
                download: Some(download),
                ..clean
            });
            assert_eq!(report.send, Status::Passed);
            assert_eq!(report.uncached_read, Status::Failed);
        }
        for download in [
            None,
            Some(Download {
                cache_miss: None,
                ..d
            }),
        ] {
            let report = incomplete(&Run { download, ..clean });
            assert_eq!(report.uncached_read, Status::NotRun);
        }
    }

    fn reopened(before: Profile<'static>, adjusted: bool, full: bool) -> Start<'static> {
        Start::Reopened {
            before,
            admin_adjusted: adjusted,
            cache_unsupported: false,
            delta_sync_completed: true,
            full_redownload: full,
        }
    }

    #[test]
    fn profile_and_ost_identities_are_independent_and_neither_can_make_a_fresh_run() {
        let clean = run(2);
        let before = clean.active;
        for (prior_id, adjusted, profile) in [
            (71, false, ProfileResult::Preserved),
            (71, true, ProfileResult::AdminAdjusted),
            (70, false, ProfileResult::Rebuilt),
            (70, true, ProfileResult::Rebuilt),
        ] {
            for (prior_ost, current_ost, full, cache) in [
                (Some(72), Some(72), false, Cache::Incremental),
                (Some(72), Some(73), false, Cache::NotRun),
                (None, None, false, Cache::NotRun),
                (Some(72), Some(72), true, Cache::FullRedownload),
                (Some(72), Some(73), true, Cache::FullRedownload),
            ] {
                let report = incomplete(&Run {
                    start: reopened(
                        Profile {
                            id: prior_id,
                            ost: prior_ost,
                            ..before
                        },
                        adjusted,
                        full,
                    ),
                    active: Profile {
                        ost: current_ost,
                        ..before
                    },
                    ..clean
                });
                assert!(!report.protocols.fresh_isolated_profile);
                assert_eq!(report.continuity.profile_continuity, profile);
                assert_eq!(report.continuity.cache_continuity, cache);
                assert_eq!(report.uncached_read, Status::Passed);
            }
        }
        let unobserved = incomplete(&Run {
            start: Start::Unobserved,
            ..clean
        });
        assert_eq!(
            unobserved.continuity.profile_continuity,
            ProfileResult::NotRun
        );
    }

    #[test]
    fn scope_drift_aborts_even_after_a_failed_protocol_or_full_transfer() {
        for (scope, error) in [
            (
                Scope {
                    account: [8; 16],
                    ..SCOPE
                },
                Error::IdentityMismatch,
            ),
            (
                Scope {
                    store: [8; 16],
                    ..SCOPE
                },
                Error::StoreMismatch,
            ),
            (
                Scope {
                    auth: Some(AuthEvidence {
                        emsmdb: Auth::OAuth,
                        ..AUTH
                    }),
                    ..SCOPE
                },
                Error::AuthMismatch,
            ),
            (
                Scope {
                    auth: None,
                    ..SCOPE
                },
                Error::MissingEvidence,
            ),
            (
                Scope {
                    outlook_build: "unverified",
                    ..SCOPE
                },
                Error::UnsupportedBuild,
            ),
            (
                Scope {
                    exchange_cu: "unverified",
                    ..SCOPE
                },
                Error::UnsupportedCu,
            ),
        ] {
            let mut clean = run(2);
            clean.mailbox.result = Observation::Failed;
            clean.send.route = Route::ViaSource;
            let mut send = clean;
            send.send.result = Observation::Success(scope);
            let mut fetch = clean;
            fetch.fetch.result = Observation::Success(scope);
            let mut legacy = clean;
            legacy.start = reopened(
                Profile {
                    scope,
                    ..clean.active
                },
                false,
                true,
            );
            for changed in [send, fetch, legacy] {
                assert_eq!(
                    compare(&run(1), &changed),
                    Err(ComparisonError::Candidate(error))
                );
                assert_eq!(
                    compare(&changed, &run(1)),
                    Err(ComparisonError::Reference(error))
                );
            }
        }
    }

    #[test]
    fn shared_copies_altered_inputs_and_placeholder_ids_are_rejected() {
        let clean = run(2);
        assert_eq!(
            compare(&clean, &clean),
            Err(ComparisonError::IncomparableCopies)
        );
        let mut altered = clean;
        altered.sample.settings_sha256 = [6; 32];
        assert_eq!(
            compare(&run(1), &altered),
            Err(ComparisonError::IncomparableCopies)
        );
        let active = clean.active;
        let recycled = Run {
            start: reopened(run(1).active, false, false),
            ..clean
        };
        assert_eq!(
            compare(&run(1), &recycled),
            Err(ComparisonError::Candidate(Error::IdentityMismatch))
        );
        for changed in [
            Run {
                active: Profile { copy: 0, ..active },
                ..clean
            },
            Run {
                server_build: 0,
                ..clean
            },
            Run {
                active: Profile { id: 0, ..active },
                ..clean
            },
            Run {
                active: Profile {
                    ost: Some(0),
                    ..active
                },
                ..clean
            },
            Run {
                start: reopened(Profile { id: 0, ..active }, false, false),
                ..clean
            },
        ] {
            assert_eq!(
                compare(&run(1), &changed),
                Err(ComparisonError::Candidate(Error::MissingEvidence))
            );
        }
        for sample in [
            Sample { id: 0, ..SAMPLE },
            Sample {
                settings_sha256: [0; 32],
                ..SAMPLE
            },
            Sample {
                body_sha256: [0; 32],
                ..SAMPLE
            },
            Sample {
                body_bytes: 0,
                ..SAMPLE
            },
        ] {
            assert_eq!(
                compare(&Run { sample, ..run(1) }, &Run { sample, ..clean }),
                Err(ComparisonError::Reference(Error::MissingEvidence)),
            );
        }
    }
}
