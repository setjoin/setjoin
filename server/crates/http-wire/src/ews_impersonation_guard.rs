//! Admission for single-mailbox EWS impersonation. Call before dispatch on the
//! original entity. A denial (including a missing header) must never fall back
//! to the caller's mailbox. Dispatch only the returned operation, validate its
//! fields and constrain every lookup to the returned tenant and mailbox.
//!
//! The host supplies current, verified identities and effective RBAC grants.
//! Neither delegate ACLs nor SOAP claims establish ApplicationImpersonation.
//! SerializedSecurityContext needs its own explicit grant and accepts only a
//! UserSid selector. Group memberships and privileges always come from the host.
//! ExchangeImpersonation accepts one ConnectingSID with a domain account SID
//! or a literal primary SMTP address (PrimarySmtpAddress or SmtpAddress).
//! The only other admitted header is one optional RequestServerVersion.
#![forbid(unsafe_code)]

use crate::ews_soap::{classify_request, Operation, SoapError};

const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const TYPES: &str = "http://schemas.microsoft.com/exchange/services/2006/types";
pub const MAX_TARGETS: usize = 4096;
pub const MAX_SCOPES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Soap(SoapError),
    MissingHeader,
    ConflictingHeaders,
    InvalidHeader,
    LimitExceeded,
    /// Includes unknown, ambiguous, excluded and out-of-scope targets.
    AccessDenied,
}

use Error::{AccessDenied, InvalidHeader};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Principal {
    pub tenant_id: i64,
    pub user_id: i64,
}

/// One canonical directory row per mailbox. Include all candidate matches
/// before applying grants, including excluded mailboxes.
#[derive(Clone, Copy)]
pub struct Mailbox<'a> {
    pub owner: Principal,
    pub mailbox_id: i64,
    pub admin_only: bool,
    pub primary_smtp: &'a str,
    pub sid: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeaderKind {
    ExchangeImpersonation,
    SerializedSecurityContext,
}

/// A single effective permission in the grantee's tenant, after exclusions.
/// Only supply live ApplicationImpersonation assignments from server state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApplicationImpersonationScope {
    pub grantee: Principal,
    pub mailbox_id: i64,
    pub header: HeaderKind,
    pub operation: Operation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorizedRequest {
    pub caller: Principal,
    pub target: Principal,
    pub mailbox_id: i64,
    pub header: HeaderKind,
    pub operation: Operation,
}

/// Validate one complete SOAP 1.1 entity. The SOAP body determines the
/// operation, independently of HTTP routing hints or SOAPAction.
pub fn authorize(
    body: &[u8],
    caller: Principal,
    directory: &[Mailbox<'_>],
    scopes: &[ApplicationImpersonationScope],
) -> Result<AuthorizedRequest, Error> {
    if directory.len() > MAX_TARGETS || scopes.len() > MAX_SCOPES {
        return Err(Error::LimitExceeded);
    }
    if caller.tenant_id <= 0 || caller.user_id <= 0 || scopes.is_empty() {
        return Err(AccessDenied);
    }
    let operation = classify_request(body).map_err(Error::Soap)?;
    // Availability needs separate authority for every attendee. New operations
    // must also be explicitly admitted to this single-mailbox profile.
    if !matches!(
        operation,
        Operation::FindFolder
            | Operation::FindItem
            | Operation::GetItem
            | Operation::SyncFolderHierarchy
            | Operation::SyncFolderItems
    ) {
        return Err(AccessDenied);
    }
    let xml = std::str::from_utf8(body).map_err(|_| InvalidHeader)?;
    let (header, selector) = read_header(xml)?;
    let target = resolve(selector, directory)?;
    if target.owner.tenant_id != caller.tenant_id
        || target.owner.user_id <= 0
        || target.owner == caller
        || target.mailbox_id <= 0
        || target.admin_only
    {
        return Err(AccessDenied);
    }
    // Match a whole assignment. Separate assignments cannot contribute a
    // mailbox from one scope and an operation or header from another.
    if !scopes.contains(&ApplicationImpersonationScope {
        grantee: caller,
        mailbox_id: target.mailbox_id,
        header,
        operation,
    }) {
        return Err(AccessDenied);
    }
    Ok(AuthorizedRequest {
        caller,
        target: target.owner,
        mailbox_id: target.mailbox_id,
        header,
        operation,
    })
}

enum Selector<'a> {
    Smtp(&'a str),
    Sid(&'a str),
}

fn resolve<'a>(selector: Selector<'_>, directory: &[Mailbox<'a>]) -> Result<Mailbox<'a>, Error> {
    let mut matches = directory.iter().filter(|row| match selector {
        Selector::Sid(sid) => row.sid == sid,
        Selector::Smtp(address) => row.primary_smtp.eq_ignore_ascii_case(address),
    });
    let target = matches.next().ok_or(AccessDenied)?;
    // Reject both ambiguous selectors and inconsistent metadata for one mailbox.
    let same_mailbox = directory.iter().filter(|row| {
        row.owner.tenant_id == target.owner.tenant_id && row.mailbox_id == target.mailbox_id
    });
    if matches.next().is_some() || same_mailbox.count() != 1 {
        return Err(AccessDenied);
    }
    Ok(*target)
}

// Literal ASCII dot-atom and DNS labels only. No display names, routing
// prefixes, quoted strings, XML references or whitespace normalization.
fn valid_smtp(value: &str) -> bool {
    if value.len() > 254 {
        return false;
    }
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    local.len() <= 64
        && local.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%'+-^_{}~".contains(&b))
        })
        && domain.contains('.')
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

// Canonical Windows domain account SID with three domain components and a RID.
fn valid_sid(value: &str) -> bool {
    if value.len() > 64 {
        return false;
    }
    let Some(account) = value.strip_prefix("S-1-5-21-") else {
        return false;
    };
    let mut parts = account.split('-');
    for _ in 0..4 {
        let Some(part) = parts.next() else {
            return false;
        };
        if !part.bytes().all(|b| b.is_ascii_digit())
            || (part.starts_with('0') && part.len() > 1)
            || part.parse::<u32>().is_err()
        {
            return false;
        }
    }
    parts.next().is_none()
}

fn xml_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

fn name_end(c: char) -> bool {
    xml_space(c) || matches!(c, '/' | '>')
}

// classify_request has already checked the complete XML grammar, matching
// closing tags, namespace declarations, attribute counts, depth and size.
// This cursor only walks the fixed header grammar, borrowing from the input.
struct Reader<'a> {
    rest: &'a str,
    bindings: Vec<(&'a str, &'a str)>,
}

struct Tag<'a> {
    local: &'a str,
    attr: Option<(&'a str, &'a str)>,
    empty: bool,
    scope: usize,
}

impl<'a> Reader<'a> {
    fn namespace(&self, prefix: &str) -> Option<&'a str> {
        self.bindings
            .iter()
            .rev()
            .find_map(|&(key, uri)| (key == prefix).then_some(uri))
    }

    fn open(&mut self, namespace: &str) -> Result<Tag<'a>, Error> {
        let scope = self.bindings.len();
        let raw = self
            .rest
            .trim_start_matches(xml_space)
            .strip_prefix('<')
            .ok_or(InvalidHeader)?;
        let end = raw.find(name_end).ok_or(InvalidHeader)?;
        let (name, mut tail) = raw.split_at_checked(end).ok_or(InvalidHeader)?;
        if name.is_empty() {
            return Err(InvalidHeader);
        }
        let (prefix, local) = name.split_once(':').unwrap_or(("", name));
        let mut attr = None;
        let empty = loop {
            tail = tail.trim_start_matches(xml_space);
            if let Some(rest) = tail.strip_prefix("/>") {
                self.rest = rest;
                break true;
            }
            if let Some(rest) = tail.strip_prefix('>') {
                self.rest = rest;
                break false;
            }
            let (key, quoted) = tail.split_once('=').ok_or(InvalidHeader)?;
            let quoted = quoted.trim_start_matches(xml_space);
            let quote = quoted.chars().next().ok_or(InvalidHeader)?;
            let (value, rest) = quoted
                .strip_prefix(quote)
                .and_then(|s| s.split_once(quote))
                .ok_or(InvalidHeader)?;
            tail = rest;
            let key = key.trim_end_matches(xml_space);
            if key == "xmlns" {
                self.bindings.push(("", value));
            } else if let Some(prefix) = key.strip_prefix("xmlns:") {
                self.bindings.push((prefix, value));
            } else if attr.replace((key, value)).is_some() {
                return Err(InvalidHeader);
            }
        };
        if self.namespace(prefix) != Some(namespace) {
            return Err(InvalidHeader);
        }
        Ok(Tag {
            local,
            attr,
            empty,
            scope,
        })
    }

    fn container(&mut self, namespace: &str, name: &str) -> Result<Tag<'a>, Error> {
        let tag = self.open(namespace)?;
        if tag.local != name || tag.attr.is_some() || tag.empty {
            return Err(InvalidHeader);
        }
        Ok(tag)
    }

    fn close(&mut self, tag: Tag<'a>) -> Result<(), Error> {
        if !tag.empty {
            let closing = self
                .rest
                .trim_start_matches(xml_space)
                .strip_prefix("</")
                .ok_or(InvalidHeader)?;
            self.rest = closing.split_once('>').ok_or(InvalidHeader)?.1;
        }
        self.bindings.truncate(tag.scope);
        Ok(())
    }

    fn selector(&mut self, kind: HeaderKind) -> Result<Selector<'a>, Error> {
        let connecting = match kind {
            HeaderKind::ExchangeImpersonation => Some(self.container(TYPES, "ConnectingSID")?),
            HeaderKind::SerializedSecurityContext => None,
        };
        let leaf = self.open(TYPES)?;
        if leaf.empty || leaf.attr.is_some() {
            return Err(InvalidHeader);
        }
        let end = self.rest.find('<').ok_or(InvalidHeader)?;
        let (value, tail) = self.rest.split_at_checked(end).ok_or(InvalidHeader)?;
        self.rest = tail;
        let selector = match (kind, leaf.local) {
            (HeaderKind::ExchangeImpersonation, "PrimarySmtpAddress" | "SmtpAddress")
                if valid_smtp(value) =>
            {
                Selector::Smtp(value)
            }
            (HeaderKind::ExchangeImpersonation, "SID")
            | (HeaderKind::SerializedSecurityContext, "UserSid")
                if valid_sid(value) =>
            {
                Selector::Sid(value)
            }
            _ => return Err(InvalidHeader),
        };
        self.close(leaf)?;
        if let Some(tag) = connecting {
            self.close(tag)?;
        }
        Ok(selector)
    }
}

fn read_header(xml: &str) -> Result<(HeaderKind, Selector<'_>), Error> {
    let xml = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    let rest = if xml.starts_with("<?xml") {
        xml.split_once("?>").ok_or(InvalidHeader)?.1
    } else {
        xml
    };
    let mut reader = Reader {
        rest,
        bindings: Vec::new(),
    };
    reader.container(SOAP, "Envelope")?;
    let header = reader.open(SOAP)?;
    if header.local != "Header" || header.empty {
        return Err(Error::MissingHeader);
    }
    if header.attr.is_some() {
        return Err(InvalidHeader);
    }
    let mut version = false;
    let mut result = None;
    while !reader.rest.trim_start_matches(xml_space).starts_with("</") {
        let tag = reader.open(TYPES)?;
        if tag.local == "RequestServerVersion" {
            let Some(("Version", value)) = tag.attr else {
                return Err(InvalidHeader);
            };
            if version
                || !(1..=64).contains(&value.len())
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                return Err(InvalidHeader);
            }
            version = true;
        } else {
            let kind = match tag.local {
                "ExchangeImpersonation" => HeaderKind::ExchangeImpersonation,
                "SerializedSecurityContext" => HeaderKind::SerializedSecurityContext,
                _ => return Err(InvalidHeader),
            };
            if result.is_some() {
                return Err(Error::ConflictingHeaders);
            }
            if let Some((key, value)) = tag.attr {
                let prefix = key.strip_suffix(":mustUnderstand").ok_or(InvalidHeader)?;
                if reader.namespace(prefix) != Some(SOAP) || value != "1" {
                    return Err(InvalidHeader);
                }
            }
            if tag.empty {
                return Err(InvalidHeader);
            }
            result = Some((kind, reader.selector(kind)?));
        }
        reader.close(tag)?;
    }
    reader.close(header)?;
    reader.container(SOAP, "Body")?;
    check_body(reader.rest)?;
    result.ok_or(Error::MissingHeader)
}

fn check_body(body: &str) -> Result<(), Error> {
    // Literal '<' cannot occur in attributes or text in the classified
    // subset. Reject misplaced security elements regardless of prefix, and
    // explicit delegate mailbox overrides under the admitted operation.
    for element in body.split('<').skip(1) {
        let name = element.split(name_end).next().ok_or(InvalidHeader)?;
        let local = name.rsplit(':').next().ok_or(InvalidHeader)?;
        if matches!(
            local,
            "Header"
                | "ExchangeImpersonation"
                | "SerializedSecurityContext"
                | "ManagementRole"
                | "PrivilegedLogon"
                | "ConnectingSID"
                | "UserSid"
                | "Mailbox"
        ) {
            return Err(InvalidHeader);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use HeaderKind::{ExchangeImpersonation, SerializedSecurityContext};

    const MESSAGES: &str = "http://schemas.microsoft.com/exchange/services/2006/messages";
    const CALLER: Principal = Principal {
        tenant_id: 1,
        user_id: 7,
    };
    const TARGET: Mailbox<'static> = Mailbox {
        owner: Principal {
            tenant_id: 1,
            user_id: 8,
        },
        mailbox_id: 42,
        admin_only: false,
        primary_smtp: "alice@example.org",
        sid: "S-1-5-21-10-20-30-1001",
    };
    const GRANT: ApplicationImpersonationScope = ApplicationImpersonationScope {
        grantee: CALLER,
        mailbox_id: TARGET.mailbox_id,
        header: ExchangeImpersonation,
        operation: Operation::GetItem,
    };
    const VERSION: &str = "<t:RequestServerVersion Version='Exchange2016'/>";
    const SMTP: &str = "<t:PrimarySmtpAddress>alice@example.org</t:PrimarySmtpAddress>";
    const CONTEXT: &str = "<t:SerializedSecurityContext><t:UserSid>S-1-5-21-10-20-30-1001</t:UserSid></t:SerializedSecurityContext>";

    fn exchange(selector: &str) -> String {
        format!("<t:ExchangeImpersonation><t:ConnectingSID>{selector}</t:ConnectingSID></t:ExchangeImpersonation>")
    }

    fn request(header: &str, body: &str) -> String {
        format!(
            "<s:Envelope xmlns:s='{SOAP}' xmlns:t='{TYPES}' xmlns:m='{MESSAGES}'>
            <s:Header>{header}</s:Header><s:Body>{body}</s:Body></s:Envelope>"
        )
    }

    fn get(header: &str) -> String {
        request(header, "<m:GetItem/>")
    }

    fn check(xml: &str) -> Result<AuthorizedRequest, Error> {
        authorize(xml.as_bytes(), CALLER, &[TARGET], &[GRANT])
    }

    #[test]
    fn returns_verified_ids_for_each_connecting_sid_form() {
        for selector in [
            SMTP,
            "<t:SmtpAddress>ALICE@Example.ORG</t:SmtpAddress>",
            "<t:SID>S-1-5-21-10-20-30-1001</t:SID>",
        ] {
            let header = format!("{VERSION}{}", exchange(selector));
            let xml = request(
                &header,
                "<m:GetItem><m:ItemIds><t:ItemId Id='a>b'/></m:ItemIds></m:GetItem>",
            );
            assert_eq!(
                check(&xml),
                Ok(AuthorizedRequest {
                    caller: CALLER,
                    target: TARGET.owner,
                    mailbox_id: 42,
                    header: ExchangeImpersonation,
                    operation: Operation::GetItem,
                })
            );
        }
    }

    #[test]
    fn resolves_scoped_prefixes_default_namespaces_and_attributes() {
        let xml = format!(
            "\u{feff}<?xml version='1.0' encoding='utf-8'?>
            <Envelope xmlns='{SOAP}' xmlns:x='urn:other'>
             <Header>
               <x:RequestServerVersion Version=\"Exchange2013_SP1\" xmlns:x='{TYPES}'/>
               <ExchangeImpersonation p:mustUnderstand='1' xmlns:p='{SOAP}' xmlns='{TYPES}'>
                 <ConnectingSID><x:SID xmlns:x='{TYPES}'>{}</x:SID></ConnectingSID>
               </ExchangeImpersonation>
             </Header>
             <Body><GetItem xmlns='{MESSAGES}'/></Body>
            </Envelope>",
            TARGET.sid
        );
        assert!(check(&xml).is_ok());
        assert_eq!(
            check(
                &xml.replace("xmlns:p=", "xmlns:p = ")
                    .replace(&format!("xmlns:p = '{SOAP}'"), "xmlns:p = 'urn:foreign'")
            ),
            Err(InvalidHeader)
        );
        assert_eq!(
            check(&xml.replace(
                &format!(" xmlns:x='{TYPES}'>{}", TARGET.sid),
                &format!(">{}", TARGET.sid)
            )),
            Err(InvalidHeader)
        );
    }

    #[test]
    fn serialized_context_requires_its_own_grant_and_cannot_assert_groups() {
        let grant = ApplicationImpersonationScope {
            header: SerializedSecurityContext,
            ..GRANT
        };
        let verify = |header: &str| authorize(get(header).as_bytes(), CALLER, &[TARGET], &[grant]);
        assert_eq!(check(&get(CONTEXT)), Err(AccessDenied));
        assert_eq!(verify(&exchange(SMTP)), Err(AccessDenied));
        assert_eq!(
            verify(CONTEXT).map(|r| r.header),
            Ok(SerializedSecurityContext)
        );
        assert_eq!(verify(&CONTEXT.replace("1001", "1002")), Err(AccessDenied));
        for extra in [
            "<t:GroupSids/>",
            "<t:RestrictedGroupSids/>",
            "<t:UserSid>S-1-5-21-10-20-30-1001</t:UserSid>",
            "<t:PrimarySmtpAddress>alice@example.org</t:PrimarySmtpAddress>",
            "<t:ApplicationImpersonation/>",
        ] {
            let header = CONTEXT.replace("</t:Serialized", &format!("{extra}</t:Serialized"));
            assert_eq!(verify(&header), Err(InvalidHeader));
        }
    }

    #[test]
    fn serialized_context_obeys_the_same_target_exclusions() {
        let grant = ApplicationImpersonationScope {
            header: SerializedSecurityContext,
            ..GRANT
        };
        let xml = get(CONTEXT);
        for row in [
            Mailbox {
                owner: CALLER,
                ..TARGET
            },
            Mailbox {
                owner: Principal {
                    tenant_id: 2,
                    ..TARGET.owner
                },
                ..TARGET
            },
            Mailbox {
                admin_only: true,
                ..TARGET
            },
        ] {
            assert_eq!(
                authorize(xml.as_bytes(), CALLER, &[row], &[grant]),
                Err(AccessDenied)
            );
        }
    }

    #[test]
    fn missing_duplicate_and_conflicting_headers_never_fall_back() {
        let imp = exchange(SMTP);
        let xml = get(&imp);
        for missing in [
            get(""),
            get(VERSION),
            xml.replace(&format!("<s:Header>{imp}</s:Header>"), ""),
            xml.replace(&format!("<s:Header>{imp}</s:Header>"), "<s:Header/>"),
        ] {
            assert_eq!(check(&missing), Err(Error::MissingHeader));
        }
        for headers in [
            format!("{imp}{imp}"),
            format!("{imp}{VERSION}{CONTEXT}"),
            format!("{CONTEXT}{imp}"),
            format!("{CONTEXT}{CONTEXT}"),
            format!(
                "{imp}{}",
                imp.replace("t:", "x:").replace(
                    "<x:ExchangeImpersonation>",
                    &format!("<x:ExchangeImpersonation xmlns:x='{TYPES}'>")
                )
            ),
        ] {
            assert_eq!(check(&get(&headers)), Err(Error::ConflictingHeaders));
        }
        assert!(check(&xml.replace("</s:Header>", "</s:Header><s:Header/>")).is_err());
        assert_eq!(
            check(&get(&format!("{VERSION}{imp}{VERSION}"))),
            Err(InvalidHeader)
        );
    }

    #[test]
    fn rejects_wrapping_rebinding_mixed_content_and_header_attributes() {
        let imp = exchange(SMTP);
        for header in [
            format!("<t:Wrapper>{imp}</t:Wrapper>"),
            format!(
                "<t:RequestServerVersion Version='Exchange2016'>{imp}</t:RequestServerVersion>"
            ),
            format!("{imp}<t:ManagementRole/>"),
            format!("{imp}<t:ExchangeImpersonation/>"),
            imp.replace("t:ExchangeImpersonation", "m:ExchangeImpersonation"),
            imp.replace("<t:ConnectingSID>", "<t:ConnectingSID xmlns:t='urn:other'>"),
            imp.replace(
                "<t:PrimarySmtpAddress>",
                "<t:PrimarySmtpAddress xmlns:t='urn:other'>",
            ),
            imp.replace(
                "<t:ExchangeImpersonation>",
                "<t:ExchangeImpersonation s:actor='urn:other'>",
            ),
            imp.replace(
                "<t:ExchangeImpersonation>",
                "<t:ExchangeImpersonation s:mustUnderstand='0'>",
            ),
            imp.replace("<t:ConnectingSID>", "<t:ConnectingSID SID='other'>"),
            imp.replace("<t:ConnectingSID>", "ignored<t:ConnectingSID>"),
            imp.replace("</t:ConnectingSID>", "</t:ConnectingSID>ignored"),
            imp.replace("</t:ConnectingSID>", "</t:ConnectingSID><t:ConnectingSID/>"),
            exchange(&format!("{SMTP}{SMTP}")),
            exchange(&format!("{SMTP}<t:SID>{}</t:SID>", TARGET.sid)),
            exchange("<t:PrimarySmtpAddress>alice<child/>@example.org</t:PrimarySmtpAddress>"),
            exchange("<t:PrincipalName>alice@example.org</t:PrincipalName>"),
            exchange("<t:SID/>"),
            exchange(""),
            "<t:ExchangeImpersonation/>".into(),
        ] {
            assert!(check(&get(&header)).is_err(), "{header}");
        }
    }

    #[test]
    fn rejects_misplaced_headers_and_mailbox_overrides_in_body() {
        let imp = exchange(SMTP);
        for extra in [
            imp.as_str(),
            CONTEXT,
            "<Header/>",
            "<m:ExchangeImpersonation/>",
            "<t:ConnectingSID/>",
            "<t:UserSid/>",
            "<t:ManagementRole/>",
            "<t:PrivilegedLogon/>",
            "<t:Mailbox><t:EmailAddress>other@example.org</t:EmailAddress></t:Mailbox>",
        ] {
            let xml = request(
                &imp,
                &format!("<m:GetItem><m:ItemIds>{extra}</m:ItemIds></m:GetItem>"),
            );
            assert_eq!(check(&xml), Err(InvalidHeader));
        }
    }

    #[test]
    fn rejects_unknown_ambiguous_or_excluded_targets_even_with_matching_grant() {
        let xml = get(&exchange(SMTP));
        let verify = |rows: &[Mailbox<'_>]| authorize(xml.as_bytes(), CALLER, rows, &[GRANT]);
        let foreign = Principal {
            tenant_id: 2,
            ..TARGET.owner
        };
        let admin = Mailbox {
            admin_only: true,
            ..TARGET
        };
        for row in [
            admin,
            Mailbox {
                owner: CALLER,
                ..TARGET
            },
            Mailbox {
                owner: foreign,
                ..TARGET
            },
            Mailbox {
                owner: Principal {
                    user_id: 0,
                    ..TARGET.owner
                },
                ..TARGET
            },
            Mailbox {
                primary_smtp: "unknown@example.org",
                ..TARGET
            },
            Mailbox {
                mailbox_id: 43,
                ..TARGET
            },
        ] {
            assert_eq!(verify(&[row]), Err(AccessDenied));
        }
        assert_eq!(verify(&[]), Err(AccessDenied));
        let duplicate = Mailbox {
            mailbox_id: 43,
            primary_smtp: "ALICE@EXAMPLE.ORG",
            ..TARGET
        };
        assert_eq!(verify(&[TARGET, duplicate]), Err(AccessDenied));
        assert_eq!(verify(&[duplicate, TARGET]), Err(AccessDenied));
        assert_eq!(
            verify(&[
                TARGET,
                Mailbox {
                    primary_smtp: "admin@example.org",
                    ..admin
                }
            ]),
            Err(AccessDenied)
        );
        let sid = get(&exchange(&format!("<t:SID>{}</t:SID>", TARGET.sid)));
        assert_eq!(
            authorize(sid.as_bytes(), CALLER, &[TARGET, duplicate], &[GRANT]),
            Err(AccessDenied)
        );
        assert_eq!(check(&sid.replace("1001", "1002")), Err(AccessDenied));
        assert_eq!(
            authorize(sid.as_bytes(), CALLER, &[admin], &[GRANT]),
            Err(AccessDenied)
        );
    }

    #[test]
    fn requires_one_complete_verified_assignment() {
        let xml = get(&exchange(SMTP));
        let verify = |grants: &[ApplicationImpersonationScope]| {
            authorize(xml.as_bytes(), CALLER, &[TARGET], grants)
        };
        assert_eq!(verify(&[]), Err(AccessDenied));
        let grants = [
            ApplicationImpersonationScope {
                grantee: TARGET.owner,
                ..GRANT
            },
            ApplicationImpersonationScope {
                grantee: Principal {
                    tenant_id: 2,
                    ..CALLER
                },
                ..GRANT
            },
            ApplicationImpersonationScope {
                mailbox_id: 43,
                ..GRANT
            },
            ApplicationImpersonationScope {
                operation: Operation::FindItem,
                ..GRANT
            },
            ApplicationImpersonationScope {
                header: SerializedSecurityContext,
                ..GRANT
            },
        ];
        assert_eq!(verify(&grants), Err(AccessDenied));
        for caller in [
            Principal {
                user_id: 0,
                ..CALLER
            },
            Principal {
                tenant_id: 0,
                ..CALLER
            },
        ] {
            let grant = ApplicationImpersonationScope {
                grantee: caller,
                ..GRANT
            };
            assert_eq!(
                authorize(xml.as_bytes(), caller, &[TARGET], &[grant]),
                Err(AccessDenied)
            );
        }
    }

    #[test]
    fn binds_authority_to_actual_operation_and_denies_multi_mailbox_requests() {
        let imp = exchange(SMTP);
        for operation in [
            Operation::FindFolder,
            Operation::FindItem,
            Operation::GetItem,
            Operation::SyncFolderHierarchy,
            Operation::SyncFolderItems,
        ] {
            let xml = request(&imp, &format!("<m:{}/>", operation.name()));
            let grant = ApplicationImpersonationScope { operation, ..GRANT };
            assert_eq!(
                authorize(xml.as_bytes(), CALLER, &[TARGET], &[grant]).map(|r| r.operation),
                Ok(operation)
            );
            if operation != GRANT.operation {
                assert_eq!(check(&xml), Err(AccessDenied));
            }
        }
        let grant = ApplicationImpersonationScope {
            operation: Operation::GetUserAvailability,
            ..GRANT
        };
        for name in ["GetUserAvailability", "GetUserAvailabilityRequest"] {
            let xml = request(&imp, &format!("<m:{name}/>"));
            assert_eq!(
                authorize(xml.as_bytes(), CALLER, &[TARGET], &[grant]),
                Err(AccessDenied)
            );
        }
        for operation in [
            "CreateItem",
            "DeleteItem",
            "SendItem",
            "UpdateDelegate",
            "AddDelegate",
        ] {
            assert_eq!(
                check(&request(&imp, &format!("<m:{operation}/>"))),
                Err(Error::Soap(SoapError::UnsupportedOperation))
            );
        }
        assert!(check(&request(&imp, "<m:GetItem/><m:FindItem/>")).is_err());
    }

    #[test]
    fn refuses_invalid_identifiers_even_when_directory_text_matches() {
        for value in [
            "",
            "a",
            "@example.org",
            "a@b@c.org",
            "a..b@example.org",
            "a@b..org",
            "a@-b.org",
            "a@b-.org",
            " a@example.org",
            "a@example.org\n",
            "a&#64;example.org",
            "a@example.org,other@example.org",
            "á@example.org",
            &"x".repeat(255),
        ] {
            let row = Mailbox {
                primary_smtp: value,
                ..TARGET
            };
            let xml = get(&exchange(&format!(
                "<t:SmtpAddress>{value}</t:SmtpAddress>"
            )));
            assert_eq!(
                authorize(xml.as_bytes(), CALLER, &[row], &[GRANT]),
                Err(InvalidHeader)
            );
        }
        for value in [
            "",
            "S-1-5-18",
            "s-1-5-21-10-20-30-1",
            "S-1-5-21-10-20-30-001",
            "S-1-5-21-10-20-30-4294967296",
            "S-1-5-21-10-20-30-+1",
            "S-1-5-21-10-20-30-1-2",
        ] {
            let row = Mailbox {
                sid: value,
                ..TARGET
            };
            let xml = get(&exchange(&format!("<t:SID>{value}</t:SID>")));
            assert_eq!(
                authorize(xml.as_bytes(), CALLER, &[row], &[GRANT]),
                Err(InvalidHeader)
            );
        }
    }

    #[test]
    fn complete_document_and_input_bounds_are_enforced() {
        use crate::ews_soap::MAX_BODY_BYTES;
        let xml = get(&exchange(SMTP));
        for end in 0..xml.len() {
            assert!(check(&xml[..end]).is_err());
        }
        for bad in [
            format!("{xml}{xml}"),
            format!("<!DOCTYPE e>{xml}"),
            xml.replace(SMTP, "<!--comment-->"),
        ] {
            assert!(matches!(check(&bad), Err(Error::Soap(_))));
        }
        let verify = |raw: &[u8]| authorize(raw, CALLER, &[TARGET], &[GRANT]);
        assert_eq!(verify(&[0xff]), Err(Error::Soap(SoapError::InvalidXml)));
        let mut bytes = xml.into_bytes();
        bytes.resize(MAX_BODY_BYTES, b' ');
        assert!(verify(&bytes).is_ok());
        bytes.push(b' ');
        assert_eq!(verify(&bytes), Err(Error::Soap(SoapError::TooLarge)));
    }

    #[test]
    fn bounds_directory_and_grants_without_truncating_either() {
        let xml = get(&exchange(SMTP));
        let mut rows = vec![
            Mailbox {
                mailbox_id: 43,
                primary_smtp: "other@example.org",
                ..TARGET
            };
            MAX_TARGETS - 1
        ];
        rows.push(TARGET);
        let mut grants = vec![
            ApplicationImpersonationScope {
                mailbox_id: 43,
                ..GRANT
            };
            MAX_SCOPES - 1
        ];
        grants.push(GRANT);
        assert!(authorize(xml.as_bytes(), CALLER, &rows, &grants).is_ok());
        rows.push(TARGET);
        assert_eq!(
            authorize(xml.as_bytes(), CALLER, &rows, &[GRANT]),
            Err(Error::LimitExceeded)
        );
        grants.push(GRANT);
        assert_eq!(
            authorize(xml.as_bytes(), CALLER, &[TARGET], &grants),
            Err(Error::LimitExceeded)
        );
    }
}
