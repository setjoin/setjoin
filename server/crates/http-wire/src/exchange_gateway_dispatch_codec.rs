//! Pure Exchange routing after transport, header and credential verification.
//! The host selects an enabled service and loads its live target independently
//! of request selectors. Recheck grants and operation-specific permissions at
//! use time. Classification alone grants no access.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use crate::eas_wbxml_vectors::{Tag, FOLDER_SYNC, SYNC};
use crate::{ews_dispatch, ews_soap, oab_binpatch as oab, query, wbxml};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Denied,
    UnknownEndpoint,
    InvalidRequest,
    UnsupportedOperation,
}

/// The original credential binding and the host's current target must agree.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub company_id: i64,
    pub mailbox_id: i64,
    pub actor_id: i64,
    pub generation: u64,
}

#[derive(Clone, Copy)]
pub struct Grant<'a> {
    pub binding: Binding,
    pub revoked: bool,
    pub service: Service<'a>,
}

#[derive(Clone, Copy)]
pub enum Service<'a> {
    Ews,
    Eas {
        device_id: &'a str,
    },
    Oab {
        abp_id: i64,
        publication: &'a oab::Manifest<'a>,
    },
}

/// Pass the raw URI path and query separately, and the complete bounded entity.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub body: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Endpoint<'a> {
    Ews,
    Eas,
    Oab(&'a str),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation<'a> {
    Ews(ews_dispatch::Operation),
    Eas(EasCommand),
    OabManifest,
    OabFull(oab::File<'a>),
    OabDiff(oab::File<'a>),
}

/// Match the gateway mounts without decoding or normalizing path segments.
/// OAB basenames retain their original case for publication lookup.
pub fn classify(path: &str) -> Result<Endpoint<'_>, Error> {
    if path.eq_ignore_ascii_case("/EWS/Exchange.asmx") {
        return Ok(Endpoint::Ews);
    }
    if path.eq_ignore_ascii_case("/Microsoft-Server-ActiveSync") {
        return Ok(Endpoint::Eas);
    }
    let (mount, name) = path
        .strip_prefix('/')
        .and_then(|raw| raw.split_once('/'))
        .ok_or(Error::UnknownEndpoint)?;
    if !mount.eq_ignore_ascii_case("OAB")
        || !(1..=255).contains(&name.len())
        || name.starts_with('.')
        || name.ends_with('.')
        || name.contains("..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.&'".contains(&b))
    {
        return Err(Error::UnknownEndpoint);
    }
    Ok(Endpoint::Oab(name))
}

/// Supply no grant for a disabled service or missing live authority. Returned
/// filenames borrow from the authorized publication, never the request path.
pub fn dispatch<'a>(
    request: Request<'_>,
    authenticated: Binding,
    live: Option<Grant<'a>>,
) -> Result<Operation<'a>, Error> {
    let grant = live.ok_or(Error::Denied)?;
    if grant.revoked
        || authenticated != grant.binding
        || authenticated.tenant_id <= 0
        || authenticated.company_id <= 0
        || authenticated.mailbox_id <= 0
        || authenticated.actor_id <= 0
        || authenticated.generation == 0
    {
        return Err(Error::Denied);
    }
    match (classify(request.path)?, grant.service) {
        (Endpoint::Ews, Service::Ews) => {
            if request.method != "POST" || request.query.is_some() {
                return Err(Error::InvalidRequest);
            }
            ews_dispatch::classify(request.body)
                .map(Operation::Ews)
                .map_err(|error| match error {
                    ews_dispatch::Error::MailboxScope => Error::Denied,
                    ews_dispatch::Error::Soap(ews_soap::SoapError::UnsupportedOperation) => {
                        Error::UnsupportedOperation
                    }
                    _ => Error::InvalidRequest,
                })
        }
        (Endpoint::Eas, Service::Eas { device_id }) => eas(request, device_id).map(Operation::Eas),
        (
            Endpoint::Oab(name),
            Service::Oab {
                abp_id,
                publication,
            },
        ) => {
            if request.method != "GET" || request.query.is_some() || !request.body.is_empty() {
                return Err(Error::InvalidRequest);
            }
            publication
                .validate(oab::Scope {
                    tenant_id: authenticated.tenant_id,
                    abp_id,
                })
                .map_err(|_| Error::Denied)?;
            if name == "oab.xml" {
                return Ok(Operation::OabManifest);
            }
            if name == publication.full.filename {
                return Ok(Operation::OabFull(publication.full));
            }
            publication
                .diffs
                .iter()
                .find(|file| file.filename == name)
                .copied()
                .map(Operation::OabDiff)
                .ok_or(Error::Denied)
        }
        _ => Err(Error::Denied),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EasCommand {
    Options,
    Sync,
    FolderSync,
    FolderCreate,
    FolderUpdate,
    FolderDelete,
    Ping,
    Provision,
    ItemOperations,
    Search,
    MeetingResponse,
    SendMail,
    SmartReply,
    SmartForward,
    Settings,
}

// Modern MS-ASCMD POSTs only. The legacy 2.5 attachment profile has no WBXML root.
const COMMANDS: &[(&str, EasCommand, Tag)] = &[
    ("Sync", EasCommand::Sync, SYNC),
    ("FolderSync", EasCommand::FolderSync, FOLDER_SYNC),
    ("FolderCreate", EasCommand::FolderCreate, (7, 0x13)),
    ("FolderUpdate", EasCommand::FolderUpdate, (7, 0x15)),
    ("FolderDelete", EasCommand::FolderDelete, (7, 0x14)),
    ("Ping", EasCommand::Ping, (13, 5)),
    ("Provision", EasCommand::Provision, (14, 5)),
    ("ItemOperations", EasCommand::ItemOperations, (20, 5)),
    ("Search", EasCommand::Search, (15, 5)),
    ("MeetingResponse", EasCommand::MeetingResponse, (8, 7)),
    ("SendMail", EasCommand::SendMail, (21, 5)),
    ("SmartReply", EasCommand::SmartReply, (21, 7)),
    ("SmartForward", EasCommand::SmartForward, (21, 6)),
    ("Settings", EasCommand::Settings, (18, 5)),
];

fn eas(request: Request<'_>, device_id: &str) -> Result<EasCommand, Error> {
    if !(1..=32).contains(&device_id.len()) || !device_id.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(Error::Denied);
    }
    if !matches!(request.method, "POST" | "OPTIONS")
        || request.query.is_some_and(|raw| {
            raw.len() > 4096 || raw.contains('#') || raw.split('&').any(str::is_empty)
        })
    {
        return Err(Error::InvalidRequest);
    }
    let (pairs, malformed) = query::parse_query(request.query);
    if malformed {
        return Err(Error::InvalidRequest);
    }
    let mut fields = BTreeMap::new();
    for (name, value) in &pairs {
        if !matches!(name.as_str(), "Cmd" | "DeviceId" | "DeviceType" | "User")
            || value.is_empty()
            || value.chars().any(char::is_control)
            || fields.insert(name.as_str(), value.as_str()).is_some()
        {
            return Err(Error::InvalidRequest);
        }
    }
    let device = fields.get("DeviceId").copied();
    if device.is_some_and(|id| id != device_id) {
        return Err(Error::Denied);
    }
    if request.method == "OPTIONS" {
        if fields.contains_key("Cmd") || !request.body.is_empty() {
            return Err(Error::InvalidRequest);
        }
        return Ok(EasCommand::Options);
    }
    if device.is_none() {
        return Err(Error::Denied);
    }
    let cmd = fields.get("Cmd").ok_or(Error::InvalidRequest)?;
    let &(_, command, root) = COMMANDS
        .iter()
        .find(|(name, _, _)| name == cmd)
        .ok_or(Error::UnsupportedOperation)?;
    let doc = wbxml::decode(request.body).map_err(|_| Error::InvalidRequest)?;
    if (doc.root.page, doc.root.tag) != root {
        return Err(Error::InvalidRequest);
    }
    Ok(command)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 1,
        company_id: 2,
        mailbox_id: 3,
        actor_id: 4,
        generation: 5,
    };
    const EWS: Request<'static> = Request {
        method: "POST",
        path: "/EWS/Exchange.asmx",
        query: None,
        body: &[],
    };
    const EAS: Request<'static> = Request {
        path: "/Microsoft-Server-ActiveSync",
        query: Some("Cmd=Ping&DeviceId=Phone1"),
        body: &[3, 1, 106, 0, 0, 13, 5],
        ..EWS
    };
    const DEVICE: Service<'static> = Service::Eas {
        device_id: "Phone1",
    };
    const OAB: Request<'static> = Request {
        method: "GET",
        path: "/OAB/oab.xml",
        ..EWS
    };

    fn grant(service: Service<'_>) -> Grant<'_> {
        Grant {
            binding: BINDING,
            revoked: false,
            service,
        }
    }

    fn route<'a>(request: Request<'_>, service: Service<'a>) -> Result<Operation<'a>, Error> {
        dispatch(request, BINDING, Some(grant(service)))
    }

    #[test]
    fn exact_mounts_preserve_download_case_and_reject_ambiguous_paths() {
        assert_eq!(classify("/ews/EXCHANGE.asmx"), Ok(Endpoint::Ews));
        assert_eq!(classify("/microsoft-server-activesync"), Ok(Endpoint::Eas));
        assert_eq!(classify("/oAb/A&b.lzx"), Ok(Endpoint::Oab("A&b.lzx")));
        for path in [
            "",
            "EWS/Exchange.asmx",
            "/EWS/Exchange.asmx/",
            "/EWS/Exchange.asmx?op=GetItem",
            "/EWS/%45xchange.asmx",
            "/Microsoft-Server-ActiveSync/",
            "/OAB/",
            "/OAB//oab.xml",
            "/OAB/../oab.xml",
            "/OAB/..",
            "/OAB/a\\b",
            "/OAB/a%2fb",
            "/OAB/file#fragment",
            "/OAB/file\0",
            "/mapi/emsmdb",
        ] {
            assert_eq!(classify(path), Err(Error::UnknownEndpoint), "{path:?}");
        }
        let path = format!("/OAB/{}", "a".repeat(255));
        assert!(classify(&path).is_ok());
        assert_eq!(classify(&format!("{path}a")), Err(Error::UnknownEndpoint));
    }

    #[test]
    fn isolation_and_revocation_precede_body_decoding() {
        let live = grant(DEVICE);
        for binding in [
            Binding {
                tenant_id: 9,
                ..BINDING
            },
            Binding {
                company_id: 9,
                ..BINDING
            },
            Binding {
                mailbox_id: 9,
                ..BINDING
            },
            Binding {
                actor_id: 9,
                ..BINDING
            },
            Binding {
                generation: 4,
                ..BINDING
            },
            Binding {
                generation: 6,
                ..BINDING
            },
        ] {
            assert_eq!(dispatch(EAS, binding, Some(live)), Err(Error::Denied));
        }
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                company_id: -1,
                ..BINDING
            },
            Binding {
                mailbox_id: 0,
                ..BINDING
            },
            Binding {
                actor_id: -1,
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
        ] {
            let invalid = Grant { binding, ..live };
            assert_eq!(dispatch(EAS, binding, Some(invalid)), Err(Error::Denied));
        }
        let revoked = Grant {
            revoked: true,
            ..live
        };
        for request in [EAS, Request { body: &[], ..EAS }] {
            assert_eq!(dispatch(request, BINDING, None), Err(Error::Denied));
            assert_eq!(
                dispatch(request, BINDING, Some(revoked)),
                Err(Error::Denied)
            );
        }
        assert_eq!(route(EWS, DEVICE), Err(Error::Denied));
        assert_eq!(route(EAS, Service::Ews), Err(Error::Denied));
        assert_eq!(route(OAB, Service::Ews), Err(Error::Denied));
    }

    fn soap(inner: &str) -> String {
        format!(
            "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
             xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages'>\
             <s:Body>{inner}</s:Body></s:Envelope>"
        )
    }

    #[test]
    fn ews_uses_the_shared_operation_table_including_aliases() {
        for &(name, expected) in ews_dispatch::Operation::ELEMENTS {
            let xml = soap(&format!("<m:{name}/>"));
            let request = Request {
                body: xml.as_bytes(),
                ..EWS
            };
            assert_eq!(route(request, Service::Ews), Ok(Operation::Ews(expected)));
        }
    }

    #[test]
    fn ews_rejects_unknown_ambiguous_and_identity_changing_requests() {
        for (inner, error) in [
            ("<m:Unknown/>", Error::UnsupportedOperation),
            ("<m:getitem/>", Error::UnsupportedOperation),
            ("<GetItem/>", Error::InvalidRequest),
            ("<m:GetItem/><m:SendItem/>", Error::InvalidRequest),
            ("<m:GetItem><m:MailboxId/></m:GetItem>", Error::Denied),
        ] {
            let xml = soap(inner);
            let request = Request {
                body: xml.as_bytes(),
                ..EWS
            };
            assert_eq!(route(request, Service::Ews), Err(error));
        }
        let xml = soap("<m:GetItem/>");
        let request = Request {
            body: xml.as_bytes(),
            ..EWS
        };
        for invalid in [
            Request {
                method: "GET",
                ..request
            },
            Request {
                query: Some("Cmd=Ping"),
                ..request
            },
        ] {
            assert_eq!(route(invalid, Service::Ews), Err(Error::InvalidRequest));
        }
    }

    #[test]
    fn modern_eas_commands_require_their_exact_page_and_token() {
        use EasCommand::*;
        for (command, page, tag) in [
            (Sync, 0, 5),
            (FolderSync, 7, 22),
            (FolderCreate, 7, 19),
            (FolderUpdate, 7, 21),
            (FolderDelete, 7, 20),
            (Ping, 13, 5),
            (Provision, 14, 5),
            (ItemOperations, 20, 5),
            (Search, 15, 5),
            (MeetingResponse, 8, 7),
            (SendMail, 21, 5),
            (SmartReply, 21, 7),
            (SmartForward, 21, 6),
            (Settings, 18, 5),
        ] {
            let query = format!("DeviceId=Phone1&Cmd={command:?}&User=ignored");
            let body = [3, 1, 106, 0, 0, page, tag];
            let request = Request {
                query: Some(&query),
                body: &body,
                ..EAS
            };
            assert_eq!(route(request, DEVICE), Ok(Operation::Eas(command)));
        }
        for body in [
            &[3, 1, 106, 0, 0, 14, 5][..],
            &[3, 1, 106, 0, 0, 13, 6],
            &[3, 1, 106, 0, 0, 13, 5, 1],
            &[3, 1, 106, 0, 0, 13, 0x45],
            &[],
        ] {
            assert_eq!(
                route(Request { body, ..EAS }, DEVICE),
                Err(Error::InvalidRequest)
            );
        }
    }

    #[test]
    fn eas_refuses_ambiguous_queries_and_unbound_devices() {
        for query in [
            "DeviceId=Phone1&Cmd=Ping&%43md=Sync",
            "DeviceId=Phone1&DeviceId=Phone1&Cmd=Ping",
            "DeviceId=Phone1&Cmd=Ping&User=%ff",
            "DeviceId=Phone1&Cmd=Ping&User=%00",
            "DeviceId=Phone1&Cmd=Ping&User=%",
            "DeviceId=Phone1&Cmd=Ping&Other=value",
            "DeviceId=Phone1&&Cmd=Ping",
            "DeviceId=Phone1&Cmd=",
            "DeviceId=Phone1",
        ] {
            let request = Request {
                query: Some(query),
                ..EAS
            };
            assert_eq!(route(request, DEVICE), Err(Error::InvalidRequest));
        }
        for query in ["Cmd=Ping", "DeviceId=phone1&Cmd=Ping"] {
            let request = Request {
                query: Some(query),
                ..EAS
            };
            assert_eq!(route(request, DEVICE), Err(Error::Denied));
        }
        for cmd in ["Other", "ping", "GetAttachment", "Options"] {
            let query = format!("Cmd={cmd}&DeviceId=Phone1");
            let request = Request {
                query: Some(&query),
                ..EAS
            };
            assert_eq!(route(request, DEVICE), Err(Error::UnsupportedOperation));
        }
    }

    #[test]
    fn eas_bounds_the_raw_query_before_percent_decoding() {
        let mut query = String::from("Cmd=P%69ng&DeviceId=Phone1&User=");
        query.push_str(&"a".repeat(4096 - query.len()));
        let ping = |raw: &str| {
            let request = Request {
                query: Some(raw),
                ..EAS
            };
            route(request, DEVICE)
        };
        assert_eq!(ping(&query), Ok(Operation::Eas(EasCommand::Ping)));
        query.push('a');
        assert_eq!(ping(&query), Err(Error::InvalidRequest));
    }

    #[test]
    fn options_cannot_carry_a_command_or_body() {
        let request = Request {
            method: "OPTIONS",
            query: None,
            body: &[],
            ..EAS
        };
        assert_eq!(
            route(request, DEVICE),
            Ok(Operation::Eas(EasCommand::Options))
        );
        for invalid in [
            Request {
                query: EAS.query,
                ..request
            },
            Request {
                body: EAS.body,
                ..request
            },
            Request {
                method: "GET",
                ..EAS
            },
        ] {
            assert_eq!(route(invalid, DEVICE), Err(Error::InvalidRequest));
        }
        assert_eq!(
            route(request, Service::Eas { device_id: "" }),
            Err(Error::Denied)
        );
    }

    const FULL: oab::File<'static> = oab::File {
        filename: "Full.lzx",
        seq: 3,
        ver: oab::VERSION,
        size: 48,
        uncompressed_size: 16,
        sha: oab::Digest::Sha256([1; 32]),
    };
    const DIFF: oab::File<'static> = oab::File {
        filename: "3.binpatch",
        ..FULL
    };

    fn publication() -> oab::Manifest<'static> {
        oab::Manifest {
            scope: oab::Scope {
                tenant_id: BINDING.tenant_id,
                abp_id: 7,
            },
            id: "team",
            dn: "/o=Team",
            name: "Team",
            full: FULL,
            diffs: &[DIFF],
        }
    }

    #[test]
    fn oab_only_returns_exact_published_files() {
        let book = publication();
        let service = Service::Oab {
            abp_id: 7,
            publication: &book,
        };
        for (path, operation) in [
            ("/OAB/oab.xml", Operation::OabManifest),
            ("/oab/Full.lzx", Operation::OabFull(FULL)),
            ("/OAB/3.binpatch", Operation::OabDiff(DIFF)),
        ] {
            assert_eq!(route(Request { path, ..OAB }, service), Ok(operation));
        }
        for path in ["/OAB/OAB.XML", "/OAB/full.lzx", "/OAB/4.binpatch"] {
            assert_eq!(route(Request { path, ..OAB }, service), Err(Error::Denied));
        }
        for invalid in [
            Request {
                method: "POST",
                ..OAB
            },
            Request {
                query: Some("name=Full.lzx"),
                ..OAB
            },
            Request { body: b"x", ..OAB },
        ] {
            assert_eq!(route(invalid, service), Err(Error::InvalidRequest));
        }
    }

    #[test]
    fn oab_validates_the_entire_publication_before_manifest_access() {
        let mut foreign = publication();
        foreign.scope.tenant_id += 1;
        let mut invalid = publication();
        invalid.full.filename = DIFF.filename;
        for (book, abp_id) in [(foreign, 7), (publication(), 8), (invalid, 7)] {
            let service = Service::Oab {
                abp_id,
                publication: &book,
            };
            assert_eq!(route(OAB, service), Err(Error::Denied));
        }
    }
}
