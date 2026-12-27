//! Structural admission for a single-protocol Autodiscover POX document.
//! Limit the HTTP reader too. Pass the same bytes to the schema decoder and
//! check mailbox and endpoint authority separately. Never log the document.
//! Serialize one guard per enrollment with device changes and replay committed
//! terminal events before serving traffic after recovery.
#![forbid(unsafe_code)]

pub use crate::eas_folder_sync_cap::Device;
use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
pub use setjoin_http_wire::autodiscover::MAX_BODY_BYTES;
use setjoin_http_wire::eas_sync::RemoteWipe;

pub const MAX_DEPTH: usize = 32;
pub const MAX_ELEMENTS: usize = 1024;
pub const MAX_ATTRIBUTES: usize = 64;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Positive inclusive limits. Count the root at depth one, including empty
/// elements at their full depth. Both counts span the entire document.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_bytes: usize,
    pub max_depth: usize,
    pub max_elements: usize,
    pub max_attributes: usize,
}

/// Fresh server evidence. Construction cannot discard a terminal event
/// just because the accompanying principal is ineligible.
pub struct Access {
    device: Device,
    tenant_id: Option<i64>,
    actor: ActorId,
    generation: Generation,
    direct: bool,
}

impl Access {
    pub fn for_user(user: &UserPrincipal, device: Device) -> Self {
        Self {
            device,
            tenant_id: user.domain_id(),
            actor: user.user(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }

    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.tenant_id != Some(binding.tenant_id)
            || self.actor != binding.enrollment.owner
            || self.generation == Generation(0)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Only fixed reasons escape the parser, including on allocation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Revoked,
    WipeFenced,
    DeviceNotAllowed,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    BodyTooLarge,
    TooDeep,
    TooManyElements,
    TooManyAttributes,
    ForbiddenMarkup,
    DuplicateCriticalElement,
    InvalidXml,
    Capacity,
}

pub struct Guard {
    binding: Binding,
    closed: Option<Denial>,
    last_now: i64,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            closed: None,
            last_now: 0,
        })
    }

    /// Observe committed state even without a request. A wipe supersedes
    /// revocation. Blocked, quarantined and missing state deny only this call.
    pub fn observe(&mut self, device: Device) -> Result<(), Denial> {
        if device.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if device.remote_wipe != RemoteWipe::None
            || matches!(
                device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            )
        {
            self.closed = Some(Denial::WipeFenced);
        } else if self.closed.is_none() && device.state == Some(State::Revoked) {
            self.closed = Some(Denial::Revoked);
        }
        if let Some(reason) = self.closed {
            return Err(reason);
        }
        if device.state != Some(State::Allowed) {
            return Err(Denial::DeviceNotAllowed);
        }
        Ok(())
    }

    /// Use nondecreasing server Unix seconds. Only success advances the floor.
    pub fn admit(
        &mut self,
        access: Access,
        policy: Policy,
        bytes: &[u8],
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(access.device)?;
        access.require_direct_user(self.binding)?;
        if policy.tenant_id != self.binding.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        if !(1..=MAX_BODY_BYTES).contains(&policy.max_bytes)
            || !(1..=MAX_DEPTH).contains(&policy.max_depth)
            || !(1..=MAX_ELEMENTS).contains(&policy.max_elements)
            || !(1..=MAX_ATTRIBUTES).contains(&policy.max_attributes)
        {
            return Err(Denial::InvalidPolicy);
        }
        if now < 0 || now < self.last_now || now > MAX_UNIX_SECONDS {
            return Err(Denial::InvalidClock);
        }
        validate(bytes, policy)?;
        self.last_now = now;
        Ok(())
    }
}

fn space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

// Allow XML formatting whitespace between tags, never within field values.
fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{fffe}' | '\u{ffff}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

// Inspect references exactly once. No entity table, expansion or external I/O.
fn check_value(value: &str) -> Result<(), Denial> {
    if value.contains('<') || value.contains(forbidden) {
        return Err(Denial::InvalidXml);
    }
    for part in value.split('&').skip(1) {
        let (reference, _) = part.split_once(';').ok_or(Denial::InvalidXml)?;
        if matches!(reference, "amp" | "lt" | "gt" | "quot" | "apos") {
            continue;
        }
        let number = reference.strip_prefix('#').ok_or(Denial::InvalidXml)?;
        let (digits, radix) = number.strip_prefix('x').map_or((number, 10), |s| (s, 16));
        if digits.starts_with('+')
            || u32::from_str_radix(digits, radix)
                .ok()
                .and_then(char::from_u32)
                .is_none_or(forbidden)
        {
            return Err(Denial::InvalidXml);
        }
    }
    Ok(())
}

fn valid_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

struct Reader<'a> {
    rest: &'a str,
}

impl<'a> Reader<'a> {
    fn consume(&mut self, token: &str) -> bool {
        if let Some(rest) = self.rest.strip_prefix(token) {
            self.rest = rest;
            return true;
        }
        false
    }

    fn whitespace(&mut self) -> bool {
        let before = self.rest.len();
        self.rest = self.rest.trim_start_matches(space);
        self.rest.len() != before
    }

    // POX fields contain a single value or child elements. Only containers
    // can have indentation, even if a leaf consists entirely of whitespace.
    fn content(&mut self) -> Result<(), Denial> {
        let end = self.rest.find('<').ok_or(Denial::InvalidXml)?;
        let (text, rest) = self.rest.split_at_checked(end).ok_or(Denial::InvalidXml)?;
        if rest.starts_with("</") {
            if text.contains("]]>") {
                return Err(Denial::InvalidXml);
            }
            check_value(text)?;
        } else if !text.chars().all(space) {
            return Err(Denial::InvalidXml);
        }
        self.rest = rest;
        Ok(())
    }

    fn name(&mut self) -> Result<&'a str, Denial> {
        let end = self
            .rest
            .find(|c| space(c) || matches!(c, '/' | '>' | '='))
            .ok_or(Denial::InvalidXml)?;
        let (name, rest) = self.rest.split_at_checked(end).ok_or(Denial::InvalidXml)?;
        let valid = match name.split_once(':') {
            Some((prefix, local)) => valid_name(prefix) && valid_name(local),
            None => valid_name(name),
        };
        if !valid {
            return Err(Denial::InvalidXml);
        }
        self.rest = rest;
        Ok(name)
    }

    fn attribute(&mut self) -> Result<(&'a str, &'a str), Denial> {
        let name = self.name()?;
        self.whitespace();
        self.rest = self.rest.strip_prefix('=').ok_or(Denial::InvalidXml)?;
        self.whitespace();
        let mut chars = self.rest.chars();
        let quote = chars
            .next()
            .filter(|c| matches!(c, '"' | '\''))
            .ok_or(Denial::InvalidXml)?;
        let (value, rest) = chars.as_str().split_once(quote).ok_or(Denial::InvalidXml)?;
        self.rest = rest;
        check_value(value)?;
        Ok((name, value))
    }

    // The compact marker and an XML 1.0 UTF-8 declaration are the only
    // exceptions to the processing instruction ban, both at byte zero.
    fn declaration(&mut self) -> Result<(), Denial> {
        if self.consume("<?xml?>") || !self.consume("<?xml") {
            return Ok(());
        }
        if !self.whitespace() || self.attribute()? != ("version", "1.0") {
            return Err(Denial::ForbiddenMarkup);
        }
        let mut separated = self.whitespace();
        if separated && self.rest.starts_with("encoding") {
            let (key, encoding) = self.attribute()?;
            if key != "encoding" || !encoding.eq_ignore_ascii_case("utf-8") {
                return Err(Denial::ForbiddenMarkup);
            }
            separated = self.whitespace();
        }
        if separated && self.rest.starts_with("standalone") {
            if !matches!(self.attribute()?, ("standalone", "yes" | "no")) {
                return Err(Denial::ForbiddenMarkup);
            }
            self.whitespace();
        }
        if !self.consume("?>") {
            return Err(Denial::ForbiddenMarkup);
        }
        Ok(())
    }

    // Keep only borrowed names. The caller drops this tag's attributes on
    // close, so namespace bindings cannot leak from siblings or empty tags.
    fn attributes(
        &mut self,
        names: &mut Vec<&'a str>,
        remaining: &mut usize,
    ) -> Result<bool, Denial> {
        let start = names.len();
        loop {
            let separated = self.whitespace();
            if self.consume("/>") {
                return Ok(true);
            }
            if self.consume(">") {
                return Ok(false);
            }
            if !separated {
                return Err(Denial::InvalidXml);
            }
            *remaining = remaining.checked_sub(1).ok_or(Denial::TooManyAttributes)?;
            let (name, value) = self.attribute()?;
            if names
                .get(start..)
                .ok_or(Denial::InvalidXml)?
                .contains(&name)
            {
                return Err(Denial::InvalidXml);
            }
            // POX needs only unqualified attributes and literal namespaces.
            if name == "xmlns" || name.starts_with("xmlns:") {
                if matches!(name, "xmlns:xml" | "xmlns:xmlns")
                    || value.is_empty()
                    || value.contains([' ', '&'])
                    || matches!(
                        value,
                        "http://www.w3.org/XML/1998/namespace" | "http://www.w3.org/2000/xmlns/"
                    )
                {
                    return Err(Denial::InvalidXml);
                }
            } else if name.contains(':') {
                return Err(Denial::InvalidXml);
            }
            names.try_reserve(1).map_err(|_| Denial::Capacity)?;
            names.push(name);
        }
    }
}

fn validate(bytes: &[u8], policy: Policy) -> Result<(), Denial> {
    if bytes.len() > policy.max_bytes {
        return Err(Denial::BodyTooLarge);
    }
    let mut xml = Reader {
        rest: std::str::from_utf8(bytes).map_err(|_| Denial::InvalidXml)?,
    };
    xml.declaration()?;
    // Refuse every markup declaration, including comments and all CDATA,
    // before any content could be interpreted as ordinary text.
    if xml.rest.contains("<!") || xml.rest.contains("<?") {
        return Err(Denial::ForbiddenMarkup);
    }
    xml.whitespace();
    let mut stack = Vec::new();
    let mut names = Vec::new();
    let mut elements = policy.max_elements;
    let mut attributes = policy.max_attributes;
    let mut protocol = false;
    let mut server = false;
    loop {
        if xml.consume("</") {
            let (open, start) = stack.pop().ok_or(Denial::InvalidXml)?;
            if xml.name()? != open {
                return Err(Denial::InvalidXml);
            }
            xml.whitespace();
            if !xml.consume(">") {
                return Err(Denial::InvalidXml);
            }
            names.truncate(start);
        } else {
            if !xml.consume("<") {
                return Err(Denial::InvalidXml);
            }
            if stack.len() >= policy.max_depth {
                return Err(Denial::TooDeep);
            }
            elements = elements.checked_sub(1).ok_or(Denial::TooManyElements)?;
            let name = xml.name()?;
            let start = names.len();
            let empty = xml.attributes(&mut names, &mut attributes)?;
            let local = if let Some((prefix, local)) = name.split_once(':') {
                if !names
                    .iter()
                    .any(|n| n.strip_prefix("xmlns:") == Some(prefix))
                {
                    return Err(Denial::InvalidXml);
                }
                local
            } else {
                name
            };
            if stack.is_empty() != (local == "Autodiscover") {
                return Err(Denial::InvalidXml);
            }
            if (local.eq_ignore_ascii_case("Protocol") && std::mem::replace(&mut protocol, true))
                || (local.eq_ignore_ascii_case("Server") && std::mem::replace(&mut server, true))
            {
                return Err(Denial::DuplicateCriticalElement);
            }
            if empty {
                names.truncate(start);
            } else {
                stack.try_reserve(1).map_err(|_| Denial::Capacity)?;
                stack.push((name, start));
                xml.content()?;
                continue;
            }
        }
        // After a child, only another tag or the end of the document can follow.
        xml.whitespace();
        if stack.is_empty() {
            return if xml.rest.is_empty() {
                Ok(())
            } else {
                Err(Denial::InvalidXml)
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};

    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_bytes: MAX_BODY_BYTES,
        max_depth: MAX_DEPTH,
        max_elements: MAX_ELEMENTS,
        max_attributes: MAX_ATTRIBUTES,
    };
    const RESPONSE: &[u8] = br#"<Autodiscover><Response><Account><Protocol Type="EXCH"><Server>mail.example.org</Server></Protocol></Account></Response></Autodiscover>"#;

    fn access() -> Access {
        let actor = ActorId::new(2).unwrap();
        Access {
            device: Device {
                binding: Binding {
                    tenant_id: 1,
                    enrollment: Enrollment::new(actor, 3, 4).unwrap(),
                },
                state: Some(State::Allowed),
                remote_wipe: RemoteWipe::None,
            },
            actor,
            tenant_id: Some(1),
            generation: Generation(5),
            direct: true,
        }
    }

    fn guard() -> Guard {
        Guard::new(access().device.binding).unwrap()
    }

    #[test]
    fn wire_request_and_single_protocol_response() {
        let request = br#"<?xml version='1.0' encoding="UTF-8" standalone="yes"?>
            <p:Autodiscover xmlns:p = 'http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006'>
            <p:Request><p:EMailAddress>a&amp;b&#x2b;c&#64;example.org</p:EMailAddress>
            <p:AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</p:AcceptableResponseSchema>
            </p:Request></p:Autodiscover>"#;
        assert!(setjoin_http_wire::autodiscover::parse_pox_request(request).is_ok());
        let mut g = guard();
        assert_eq!(g.admit(access(), POLICY, request, 0), Ok(()));
        assert_eq!(g.admit(access(), POLICY, RESPONSE, 0), Ok(()));
        assert_eq!(
            validate(
                b"<?xml?>\r\n<Autodiscover a='>'>\t<Request/></Autodiscover>",
                POLICY
            ),
            Ok(())
        );
        for xml in [request.as_slice(), RESPONSE] {
            for end in 0..xml.len() {
                assert!(validate(&xml[..end], POLICY).is_err(), "prefix {end}");
            }
        }
    }

    #[test]
    fn byte_cap_includes_declaration_utf8_and_padding_before_decoding() {
        let mut xml = "<?xml?><Autodiscover><Name>猫</Name></Autodiscover>"
            .as_bytes()
            .to_vec();
        let mut policy = Policy {
            max_bytes: xml.len(),
            ..POLICY
        };
        assert_eq!(validate(&xml, policy), Ok(()));
        policy.max_bytes -= 1;
        assert_eq!(validate(&xml, policy), Err(Denial::BodyTooLarge));
        xml.resize(MAX_BODY_BYTES, b' ');
        assert_eq!(validate(&xml, POLICY), Ok(()));
        xml.push(0xff);
        assert_eq!(validate(&xml, POLICY), Err(Denial::BodyTooLarge));
        assert_eq!(
            validate(b"<Autodiscover>\xff</Autodiscover>", POLICY),
            Err(Denial::InvalidXml)
        );
    }

    #[test]
    fn budgets_charge_empty_leaves_and_siblings_including_namespaces() {
        let xml = b"<Autodiscover xmlns='urn:test'><A n='1'/><B n='2'>value</B></Autodiscover>";
        let exact = Policy {
            max_depth: 2,
            max_elements: 3,
            max_attributes: 3,
            ..POLICY
        };
        assert_eq!(validate(xml, exact), Ok(()));
        assert_eq!(
            validate(
                xml,
                Policy {
                    max_depth: 1,
                    ..exact
                }
            ),
            Err(Denial::TooDeep)
        );
        assert_eq!(
            validate(
                xml,
                Policy {
                    max_elements: 2,
                    ..exact
                }
            ),
            Err(Denial::TooManyElements)
        );
        assert_eq!(
            validate(
                xml,
                Policy {
                    max_attributes: 2,
                    ..exact
                }
            ),
            Err(Denial::TooManyAttributes)
        );
        let nested = format!(
            "<Autodiscover>{}<B/>{}</Autodiscover>",
            "<A>".repeat(MAX_DEPTH - 2),
            "</A>".repeat(MAX_DEPTH - 2)
        );
        assert_eq!(validate(nested.as_bytes(), POLICY), Ok(()));
        for leaf in ["<B><C/></B>", "<B><C></C></B>"] {
            assert_eq!(
                validate(nested.replace("<B/>", leaf).as_bytes(), POLICY),
                Err(Denial::TooDeep)
            );
        }
    }

    #[test]
    fn hard_count_ceilings_are_inclusive() {
        let children = "<A/>".repeat(MAX_ELEMENTS - 1);
        let attrs: String = (0..MAX_ATTRIBUTES).map(|n| format!(" n{n}=''")).collect();
        for (extra_attr, extra_child, expected) in [
            ("", "", Ok(())),
            ("", "<B/>", Err(Denial::TooManyElements)),
            (" extra=''", "", Err(Denial::TooManyAttributes)),
        ] {
            let xml =
                format!("<Autodiscover{attrs}{extra_attr}>{children}{extra_child}</Autodiscover>");
            assert_eq!(guard().admit(access(), POLICY, xml.as_bytes(), 0), expected);
        }
    }

    #[test]
    fn no_dtd_entities_processing_instructions_or_cdata() {
        for markup in [
            "<!DOCTYPE Autodiscover SYSTEM 'urn:external'>",
            "<!DOCTYPE Autodiscover [<!ENTITY x SYSTEM 'urn:external'>]>",
            "<!ENTITY % x 'value'>",
            "<!ATTLIST Server a CDATA #IMPLIED>",
            "<!dOcTyPe x>",
            "<!-- comment -->",
            "<![CDATA[<script>alert(1)</script>]]>",
            "<![CDATA[</Server><Server>]]>",
            "<?target data?>",
            "<?xml-stylesheet href='urn:external'?>",
        ] {
            for xml in [
                format!("{markup}<Autodiscover/>"),
                format!("<Autodiscover><Server>{markup}</Server></Autodiscover>"),
                format!("<Autodiscover/>{markup}"),
            ] {
                assert_eq!(
                    validate(xml.as_bytes(), POLICY),
                    Err(Denial::ForbiddenMarkup)
                );
            }
        }
        for lead in [
            " <?xml?>",
            "<?xml?><?xml?>",
            "<?XML?>",
            "<?xml version='1.1'?>",
            "<?xml version='1.0' encoding='UTF-16'?>",
            "<?xml version='1.0' href='x'?>",
            "<?xml version='1.0'version='1.0'?>",
            "<?xml version='1.0'?><?next?>",
        ] {
            assert!(validate(format!("{lead}<Autodiscover/>").as_bytes(), POLICY).is_err());
        }
    }

    #[test]
    fn rejects_malformed_structure_attributes_and_references() {
        for xml in [
            "",
            " ",
            "<Other/>",
            "</Autodiscover>",
            "<Autodiscover/>tail",
            "<Autodiscover/><Autodiscover/>",
            "<Autodiscover><a></b></Autodiscover>",
            "<Autodiscover><a></Autodiscover></a>",
            "<Autodiscover><a/></Autodiscover x>",
            "<Autodiscover>a<Request/></Autodiscover>",
            "<Autodiscover><Request/>b</Autodiscover>",
            "<Autodiscover><Server>\t</Server></Autodiscover>",
            "<Autodiscover><Server>\r\n</Server></Autodiscover>",
            "<Autodiscover><1/></Autodiscover>",
            "<Autodiscover a='1' a='2'/>",
            "<Autodiscover a='1'b='2'/>",
            "<Autodiscover a='<'/>",
            "<Autodiscover a=x/>",
            "<Autodiscover a='unterminated/>",
            "<Autodiscover>]]></Autodiscover>",
            "<p:Autodiscover/>",
            "<Autodiscover><x xmlns:p='urn:p'/><p:y/></Autodiscover>",
            "<Autodiscover><x xmlns:p='urn:p'></x><p:y/></Autodiscover>",
            "<Autodiscover xmlns:p='urn:p'><p:a:b/></Autodiscover>",
            "<Autodiscover xmlns:p='urn:p'><p:A></A></Autodiscover>",
        ] {
            assert_eq!(validate(xml.as_bytes(), POLICY), Err(Denial::InvalidXml));
        }
        for value in [
            "&",
            "&unknown;",
            "&amp",
            "&;",
            "&#;",
            "&#x;",
            "&#+1;",
            "&#xD800;",
            "&#x110000;",
            "&#4294967296;",
        ] {
            reject_value(value);
        }
    }

    fn reject_value(value: &str) {
        for xml in [
            format!("<Autodiscover a='a{value}b'/>"),
            format!("<Autodiscover><Server>a{value}b</Server></Autodiscover>"),
        ] {
            assert_eq!(validate(xml.as_bytes(), POLICY), Err(Denial::InvalidXml));
        }
    }

    #[test]
    fn controls_and_invisibles_fail_in_literal_and_referenced_fields() {
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{c}',
            '\u{1f}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{200f}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{ffff}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            reject_value(&c.to_string());
            reject_value(&format!("&#{};", u32::from(c)));
            reject_value(&format!("&#x{:x};", u32::from(c)));
        }
    }

    #[test]
    fn critical_local_names_are_unique_across_the_document() {
        for body in [
            "<Protocol/><Protocol/>",
            "<Server><Server/></Server>",
            "<Response><Protocol/></Response><p:protocol xmlns:p='urn:p'/>",
            "<p:Server xmlns:p='urn:p'/><q:Server xmlns:q='urn:q'/>",
        ] {
            let xml = format!("<Autodiscover>{body}</Autodiscover>");
            assert_eq!(
                validate(xml.as_bytes(), POLICY),
                Err(Denial::DuplicateCriticalElement)
            );
        }
        let private = b"<Autodiscover><EMailAddress>a@example.org</EMailAddress><Server>mail.example.org</Server><Server/></Autodiscover>";
        assert_eq!(
            format!("{:?}", guard().admit(access(), POLICY, private, 1)),
            "Err(DuplicateCriticalElement)"
        );
        assert_eq!(
            format!("{:?}", guard().admit(access(), POLICY, RESPONSE, 1)),
            "Ok(())"
        );
    }

    #[test]
    fn limits_never_clamp_and_denials_never_advance_time() {
        let mut g = guard();
        assert_eq!(g.admit(access(), POLICY, RESPONSE, 10), Ok(()));
        for now in [-1, 9, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.admit(access(), POLICY, RESPONSE, now),
                Err(Denial::InvalidClock)
            );
        }
        for policy in [
            Policy {
                max_bytes: 0,
                ..POLICY
            },
            Policy {
                max_bytes: MAX_BODY_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_depth: 0,
                ..POLICY
            },
            Policy {
                max_depth: MAX_DEPTH + 1,
                ..POLICY
            },
            Policy {
                max_elements: 0,
                ..POLICY
            },
            Policy {
                max_elements: MAX_ELEMENTS + 1,
                ..POLICY
            },
            Policy {
                max_attributes: 0,
                ..POLICY
            },
            Policy {
                max_attributes: MAX_ATTRIBUTES + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.admit(access(), policy, RESPONSE, 50),
                Err(Denial::InvalidPolicy)
            );
        }
        let other = Policy {
            tenant_id: 2,
            ..POLICY
        };
        assert_eq!(
            g.admit(access(), other, RESPONSE, 50),
            Err(Denial::BindingMismatch)
        );
        assert_eq!(g.admit(access(), POLICY, b"<", 50), Err(Denial::InvalidXml));
        assert_eq!(g.admit(access(), POLICY, RESPONSE, 10), Ok(()));
        assert_eq!(
            g.admit(access(), POLICY, RESPONSE, MAX_UNIX_SECONDS),
            Ok(())
        );
    }

    #[test]
    fn only_direct_owner_and_current_allowed_state_admit() {
        let mut g = guard();
        for denied in [
            Access {
                tenant_id: None,
                ..access()
            },
            Access {
                tenant_id: Some(2),
                ..access()
            },
            Access {
                actor: ActorId::new(8).unwrap(),
                ..access()
            },
            Access {
                generation: Generation(0),
                ..access()
            },
            Access {
                direct: false,
                ..access()
            },
        ] {
            assert_eq!(
                g.admit(denied, POLICY, RESPONSE, 99),
                Err(Denial::Forbidden)
            );
        }
        for state in [None, Some(State::Quarantined), Some(State::Blocked)] {
            let mut a = access();
            a.device.state = state;
            assert_eq!(
                g.admit(a, POLICY, RESPONSE, 99),
                Err(Denial::DeviceNotAllowed)
            );
            assert_eq!(g.admit(access(), POLICY, RESPONSE, 0), Ok(()));
        }
    }

    #[test]
    fn foreign_evidence_cannot_set_read_or_upgrade_a_fence() {
        let mut g = guard();
        let mut foreign = access().device;
        foreign.remote_wipe = RemoteWipe::Wiped;
        foreign.binding.tenant_id = 0;
        assert!(matches!(
            Guard::new(foreign.binding),
            Err(Denial::BindingMismatch)
        ));
        for (tenant, owner, id, generation) in
            [(9, 2, 3, 4), (1, 9, 3, 4), (1, 2, 9, 4), (1, 2, 3, 9)]
        {
            foreign.binding = Binding {
                tenant_id: tenant,
                enrollment: Enrollment::new(ActorId::new(owner).unwrap(), id, generation).unwrap(),
            };
            assert_eq!(g.observe(foreign), Err(Denial::BindingMismatch));
        }
        assert_eq!(g.admit(access(), POLICY, RESPONSE, 0), Ok(()));
        let mut revoked = access().device;
        revoked.state = Some(State::Revoked);
        assert_eq!(g.observe(revoked), Err(Denial::Revoked));
        assert_eq!(g.observe(foreign), Err(Denial::BindingMismatch));
        assert_eq!(g.observe(access().device), Err(Denial::Revoked));
    }

    #[test]
    fn terminal_events_precede_auth_policy_clock_and_transient_state() {
        let mut g = guard();
        let mut a = access();
        a.device.state = Some(State::Revoked);
        a.direct = false;
        let invalid = Policy {
            max_bytes: usize::MAX,
            ..POLICY
        };
        assert_eq!(g.admit(a, invalid, b"", -1), Err(Denial::Revoked));
        let mut quarantined = access();
        quarantined.device.state = Some(State::Quarantined);
        assert_eq!(
            g.admit(quarantined, POLICY, RESPONSE, i64::MAX),
            Err(Denial::Revoked)
        );
        let mut wipe = access().device;
        wipe.remote_wipe = RemoteWipe::Pending;
        assert_eq!(g.observe(wipe), Err(Denial::WipeFenced));
        assert_eq!(
            g.admit(access(), POLICY, RESPONSE, -1),
            Err(Denial::WipeFenced)
        );
        assert_eq!(
            g.admit(access(), POLICY, RESPONSE, 1),
            Err(Denial::WipeFenced)
        );
    }

    #[test]
    fn every_wipe_signal_wins_over_revocation() {
        for (state, remote) in [
            (State::Revoked, RemoteWipe::Pending),
            (State::Revoked, RemoteWipe::Acked),
            (State::Revoked, RemoteWipe::Wiped),
            (State::WipeRequested(None), RemoteWipe::None),
            (
                State::WipeAcknowledged(WipeLevel::Account),
                RemoteWipe::None,
            ),
            (State::WipeExecuted(WipeLevel::Device), RemoteWipe::None),
        ] {
            let mut g = guard();
            let mut a = access();
            a.device.state = Some(state);
            a.device.remote_wipe = remote;
            a.tenant_id = None;
            assert_eq!(g.admit(a, POLICY, b"", -1), Err(Denial::WipeFenced));
            let mut revoked = access().device;
            revoked.state = Some(State::Revoked);
            assert_eq!(g.observe(revoked), Err(Denial::WipeFenced));
            assert_eq!(g.observe(access().device), Err(Denial::WipeFenced));
        }
    }
}
