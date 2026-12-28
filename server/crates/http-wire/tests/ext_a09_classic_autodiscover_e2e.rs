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
