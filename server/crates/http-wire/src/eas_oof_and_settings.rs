//! Server-side ActiveSync Settings, one Oof Get/Set, DeviceInformation Set
//! or UserInformation Get per request.
//! Serialize access with the authenticated mailbox's device partnership and
//! persist denial/wipe transitions even on error. The host owns mailbox access,
//! reply sanitization and committing Set before acknowledging it.
//!
//! A scheduled interval is [StartTime, EndTime) in UTC. Global OofState is
//! independent of the per-message Enabled flags, including while disabled.
#![forbid(unsafe_code)]

use crate::autodiscover::validate_email;
use crate::eas_policy::DeviceState;
use crate::eas_provision::{self, PolicyKey, Provisioner};
use crate::ews_oof_settings::OofSettings;
pub use crate::ews_oof_settings::{Duration, ExternalAudience, OofState, MAX_REPLY_BYTES};
use crate::wbxml::{self, Document, Element, Node};

/// Three full replies plus WBXML framing and scalar fields, including any table.
pub const MAX_SETTINGS_BYTES: usize = 3 * MAX_REPLY_BYTES + 1024;
pub const MAX_MODEL_BYTES: usize = 256;
pub const MAX_OS_BYTES: usize = 128;
pub const MAX_PHONE_BYTES: usize = 16;
pub const MAX_USER_ADDRESSES: usize = 32;

// MS-ASWBXML Settings code page, without the content bit.
const PAGE: u8 = 0x12;
const SETTINGS: u8 = 0x05;
const STATUS: u8 = 0x06;
const GET: u8 = 0x07;
const SET: u8 = 0x08;
const OOF: u8 = 0x09;
const OOF_STATE: u8 = 0x0a;
const START_TIME: u8 = 0x0b;
const END_TIME: u8 = 0x0c;
const OOF_MESSAGE: u8 = 0x0d;
const APPLIES_TO_INTERNAL: u8 = 0x0e;
const APPLIES_TO_EXTERNAL_KNOWN: u8 = 0x0f;
const APPLIES_TO_EXTERNAL_UNKNOWN: u8 = 0x10;
const ENABLED: u8 = 0x11;
const REPLY_MESSAGE: u8 = 0x12;
const BODY_TYPE: u8 = 0x13;
const DEVICE_INFORMATION: u8 = 0x16;
const MODEL: u8 = 0x17;
const IMEI: u8 = 0x18;
const FRIENDLY_NAME: u8 = 0x19;
const OS: u8 = 0x1a;
const OS_LANGUAGE: u8 = 0x1b;
const PHONE_NUMBER: u8 = 0x1c;
const USER_INFORMATION: u8 = 0x1d;
const EMAIL_ADDRESSES: u8 = 0x1e;
const SMTP_ADDRESS: u8 = 0x1f;
const USER_AGENT: u8 = 0x20;
const MOBILE_OPERATOR: u8 = 0x22;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Provision(eas_provision::Error),
    Wire(wbxml::Error),
    TooLarge,
    Malformed,
    InvalidState,
    InvalidDuration,
    InvalidAudience,
    ExternalReplyDenied,
    InvalidDeviceInformation,
    InvalidUserInformation,
    InvalidBodyType,
    InvalidReply,
    ReplyTooLarge,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BodyType {
    Text,
    Html,
}

/// Untrusted Set input. Render text literally and sanitize HTML before use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reply<'a> {
    Text(&'a str),
    HtmlNeedsSanitization(&'a str),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Message<'a> {
    pub enabled: bool,
    /// A disabled message can omit its body or carry a saved draft.
    pub reply: Option<Reply<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Set<'a> {
    pub state: OofState,
    pub duration: Option<Duration<'a>>,
    pub internal: Option<Message<'a>>,
    pub external_known: Option<Message<'a>>,
    pub external_unknown: Option<Message<'a>>,
}

impl Set<'_> {
    /// Validate the complete replacement against the live tenant ceiling.
    /// Even when Oof is off, enabled external slots could be activated later.
    pub fn validate(&self, max_external: ExternalAudience) -> Result<(), Error> {
        check_duration(self.state, self.duration)?;
        for message in [self.internal, self.external_known, self.external_unknown]
            .into_iter()
            .flatten()
        {
            match message.reply {
                Some(Reply::Text(text) | Reply::HtmlNeedsSanitization(text)) => check_reply(text)?,
                None if message.enabled => return Err(Error::InvalidReply),
                None => {}
            }
        }
        match (max_external, self.external_audience()?) {
            (_, ExternalAudience::None)
            | (ExternalAudience::All, _)
            | (ExternalAudience::Known, ExternalAudience::Known) => Ok(()),
            _ => Err(Error::ExternalReplyDenied),
        }
    }

    /// EWS has one external body. Never widen unknown-only to All or silently
    /// discard a distinct enabled message. Disabled drafts do not grant access.
    pub fn external_audience(&self) -> Result<ExternalAudience, Error> {
        let known = self.external_known.filter(|m| m.enabled);
        let unknown = self.external_unknown.filter(|m| m.enabled);
        match (known, unknown) {
            (None, None) => Ok(ExternalAudience::None),
            (Some(_), None) => Ok(ExternalAudience::Known),
            (Some(k), Some(u)) if k == u => Ok(ExternalAudience::All),
            _ => Err(Error::InvalidAudience),
        }
    }
}

/// Self-reported inventory only. Never use it to establish device identity,
/// provisioning compliance or authority to send SMS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceInformation<'a> {
    pub model: &'a str,
    pub os: &'a str,
    pub imei: Option<&'a str>,
    pub friendly_name: Option<&'a str>,
    pub os_language: Option<&'a str>,
    pub phone_number: Option<&'a str>,
    pub user_agent: Option<&'a str>,
    pub mobile_operator: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation<'a> {
    Get(BodyType),
    Set(Set<'a>),
    DeviceInformationSet(DeviceInformation<'a>),
    UserInformationGet,
}

/// Only a verified request can produce a success response.
#[derive(Debug, Eq, PartialEq)]
pub struct Request<'a> {
    key: PolicyKey,
    operation: Operation<'a>,
}

/// The host supplies both replies in the requested representation. An HTML
/// response requires an explicit assertion that the content was sanitized.
pub enum GetResponse<'a> {
    Text(OofSettings<'a>),
    SanitizedHtml(OofSettings<'a>),
    /// Server-resolved SMTP addresses of the authenticated mailbox only.
    UserInformation(&'a [&'a str]),
}

// Match the EWS UTC profile, including equivalent fractional spellings.
// Fixed-width whole seconds and zero-trimmed fractions sort chronologically.
fn utc_key(value: &str) -> Result<(&str, &str), Error> {
    use Error::InvalidDuration;
    if !(20..=30).contains(&value.len()) {
        return Err(InvalidDuration);
    }
    let utc = value.strip_suffix('Z').ok_or(InvalidDuration)?;
    let (whole, fraction) = match utc.split_once('.') {
        None => (utc, ""),
        Some((whole, digits))
            if (1..=9).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()) =>
        {
            (whole, digits.trim_end_matches('0'))
        }
        _ => return Err(InvalidDuration),
    };
    let (date, time) = whole.split_once('T').ok_or(InvalidDuration)?;
    if date.len() != 10 || time.len() != 8 {
        return Err(InvalidDuration);
    }
    let mut fields = date.split('-').chain(time.split(':'));
    let mut number = |width| {
        let field = fields.next().ok_or(InvalidDuration)?;
        if field.len() != width || !field.bytes().all(|b| b.is_ascii_digit()) {
            return Err(InvalidDuration);
        }
        field.parse::<u16>().map_err(|_| InvalidDuration)
    };
    let (year, month, day) = (number(4)?, number(2)?, number(2)?);
    let (hour, minute, second) = (number(2)?, number(2)?, number(2)?);
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return Err(InvalidDuration),
    };
    if year == 0 || !(1..=days).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return Err(InvalidDuration);
    }
    Ok((whole, fraction))
}

fn check_duration(state: OofState, duration: Option<Duration<'_>>) -> Result<(), Error> {
    match duration {
        Some(d) if utc_key(d.start)? >= utc_key(d.end)? => Err(Error::InvalidDuration),
        None if state == OofState::Scheduled => Err(Error::InvalidDuration),
        _ => Ok(()),
    }
}

fn check_reply(text: &str) -> Result<(), Error> {
    if text.len() > MAX_REPLY_BYTES {
        return Err(Error::ReplyTooLarge);
    }
    if text.chars().any(|c| {
        (c.is_control() && !matches!(c, '\t' | '\r' | '\n')) || matches!(c, '\u{fffe}' | '\u{ffff}')
    }) {
        return Err(Error::InvalidReply);
    }
    Ok(())
}

fn children<'d, 'a>(node: &'d Node<'a>, tag: u8) -> Result<&'d [Node<'a>], Error> {
    match node {
        Node::Element(e) if (e.page, e.tag) == (PAGE, tag) => Ok(&e.children),
        _ => Err(Error::Malformed),
    }
}

fn scalar<'a>(doc: &Document<'a>, node: &Node<'a>, tag: u8) -> Result<&'a str, Error> {
    match children(node, tag)? {
        [Node::Text(s)] => Ok(s),
        [Node::TableString(offset)] => doc.table_string(*offset).map_err(Error::Wire),
        [] if tag == REPLY_MESSAGE => Ok(""),
        _ => Err(Error::Malformed),
    }
}

fn body_type(doc: &Document<'_>, node: &Node<'_>) -> Result<BodyType, Error> {
    match scalar(doc, node, BODY_TYPE)? {
        "TEXT" => Ok(BodyType::Text),
        "HTML" => Ok(BodyType::Html),
        _ => Err(Error::InvalidBodyType),
    }
}

fn marker(node: &Node<'_>) -> Result<u8, Error> {
    match node {
        Node::Element(e) if e.page == PAGE && e.children.is_empty() => Ok(e.tag),
        _ => Err(Error::InvalidAudience),
    }
}

fn parse_message<'a>(doc: &Document<'a>, node: &Node<'a>, set: &mut Set<'a>) -> Result<(), Error> {
    let fields = children(node, OOF_MESSAGE)?;
    let [scope, rest @ ..] = fields else {
        return Err(Error::InvalidAudience);
    };
    let audience = marker(scope)?;
    let (both, rest) = match rest {
        [next, tail @ ..]
            if audience == APPLIES_TO_EXTERNAL_KNOWN
                && marker(next) == Ok(APPLIES_TO_EXTERNAL_UNKNOWN) =>
        {
            (true, tail)
        }
        _ => (false, rest),
    };
    let [flag, body @ ..] = rest else {
        return Err(Error::Malformed);
    };
    let enabled = match scalar(doc, flag, ENABLED)? {
        "0" => false,
        "1" => true,
        _ => return Err(Error::Malformed),
    };
    let reply = match body {
        [] if !enabled => None,
        [text, kind] => {
            let text = scalar(doc, text, REPLY_MESSAGE)?;
            Some(match body_type(doc, kind)? {
                BodyType::Text => Reply::Text(text),
                BodyType::Html => Reply::HtmlNeedsSanitization(text),
            })
        }
        _ => return Err(Error::InvalidReply),
    };
    let message = Message { enabled, reply };
    let slot = match audience {
        APPLIES_TO_INTERNAL => &mut set.internal,
        APPLIES_TO_EXTERNAL_KNOWN => &mut set.external_known,
        APPLIES_TO_EXTERNAL_UNKNOWN => &mut set.external_unknown,
        _ => return Err(Error::InvalidAudience),
    };
    if slot.replace(message).is_some() || (both && set.external_unknown.replace(message).is_some())
    {
        return Err(Error::InvalidAudience);
    }
    Ok(())
}

fn parse_set<'a>(
    doc: &Document<'a>,
    fields: &[Node<'a>],
    max_external: ExternalAudience,
) -> Result<Set<'a>, Error> {
    let [state, rest @ ..] = fields else {
        return Err(Error::InvalidState);
    };
    let state = match scalar(doc, state, OOF_STATE)? {
        "0" => OofState::Disabled,
        "1" => OofState::Enabled,
        "2" => OofState::Scheduled,
        _ => return Err(Error::InvalidState),
    };
    let (duration, messages) = match rest {
        [start, end, tail @ ..] if children(start, START_TIME).is_ok() => {
            let duration = Duration {
                start: scalar(doc, start, START_TIME)?,
                end: scalar(doc, end, END_TIME)?,
            };
            (Some(duration), tail)
        }
        _ => (None, rest),
    };
    if messages.len() > 3 {
        return Err(Error::InvalidAudience);
    }
    let mut set = Set {
        state,
        duration,
        internal: None,
        external_known: None,
        external_unknown: None,
    };
    for message in messages {
        parse_message(doc, message, &mut set)?;
    }
    set.validate(max_external)?;
    Ok(set)
}

fn parse_device<'a>(
    doc: &Document<'a>,
    fields: &[Node<'a>],
) -> Result<DeviceInformation<'a>, Error> {
    use Error::InvalidDeviceInformation;
    let (mut model, mut os, mut imei, mut friendly_name) = (None, None, None, None);
    let (mut os_language, mut phone_number, mut user_agent, mut mobile_operator) =
        (None, None, None, None);
    for field in fields {
        let Node::Element(element) = field else {
            return Err(InvalidDeviceInformation);
        };
        let (slot, limit) = match element.tag {
            MODEL => (&mut model, MAX_MODEL_BYTES),
            OS => (&mut os, MAX_OS_BYTES),
            IMEI => (&mut imei, 15),
            FRIENDLY_NAME => (&mut friendly_name, 256),
            OS_LANGUAGE => (&mut os_language, 35),
            PHONE_NUMBER => (&mut phone_number, MAX_PHONE_BYTES),
            USER_AGENT => (&mut user_agent, 256),
            MOBILE_OPERATOR => (&mut mobile_operator, 128),
            _ => return Err(InvalidDeviceInformation),
        };
        let text = scalar(doc, field, element.tag)?;
        if text.is_empty()
            || text.len() > limit
            || text.trim() != text
            || text.contains(|c: char| {
                c.is_control()
                    || matches!(
                        c,
                        '\u{2028}' | '\u{2029}' | '\u{fffe}' | '\u{ffff}'
                            | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                    )
            })
            || slot.replace(text).is_some()
        {
            return Err(InvalidDeviceInformation);
        }
    }
    if let Some(phone) = phone_number {
        let digits = phone.strip_prefix('+').unwrap_or(phone);
        if !(1..=15).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(InvalidDeviceInformation);
        }
    }
    if imei.is_some_and(|id| id.len() != 15 || !id.bytes().all(|b| b.is_ascii_digit())) {
        return Err(InvalidDeviceInformation);
    }
    Ok(DeviceInformation {
        model: model.ok_or(InvalidDeviceInformation)?,
        os: os.ok_or(InvalidDeviceInformation)?,
        imei,
        friendly_name,
        os_language,
        phone_number,
        user_agent,
        mobile_operator,
    })
}

/// Without an explicit tenant policy, never enable external replies.
pub fn decode_request<'a>(
    bytes: &'a [u8],
    provisioner: &mut Provisioner<'_>,
    key: PolicyKey,
    device: &DeviceState<'_>,
) -> Result<Request<'a>, Error> {
    decode_request_with_policy(bytes, provisioner, key, device, ExternalAudience::None)
}

/// Verify fresh trusted device evidence and the final X-MS-PolicyKey before
/// reading any WBXML. Serialize the tenant policy check with the Set commit.
pub fn decode_request_with_policy<'a>(
    bytes: &'a [u8],
    provisioner: &mut Provisioner<'_>,
    key: PolicyKey,
    device: &DeviceState<'_>,
    max_external: ExternalAudience,
) -> Result<Request<'a>, Error> {
    provisioner.verify(key, device).map_err(Error::Provision)?;
    if bytes.len() > MAX_SETTINGS_BYTES {
        return Err(Error::TooLarge);
    }
    let doc = wbxml::decode(bytes).map_err(Error::Wire)?;
    if (doc.root.page, doc.root.tag) != (PAGE, SETTINGS) {
        return Err(Error::Malformed);
    }
    let [Node::Element(section)] = doc.root.children.as_slice() else {
        return Err(Error::Malformed);
    };
    let [Node::Element(command)] = section.children.as_slice() else {
        return Err(Error::Malformed);
    };
    if section.page != PAGE || command.page != PAGE {
        return Err(Error::Malformed);
    }
    let operation = match (section.tag, command.tag, command.children.as_slice()) {
        (OOF, GET, [kind]) => Operation::Get(body_type(&doc, kind)?),
        (OOF, SET, fields) => Operation::Set(parse_set(&doc, fields, max_external)?),
        (DEVICE_INFORMATION, SET, fields) => {
            Operation::DeviceInformationSet(parse_device(&doc, fields)?)
        }
        (USER_INFORMATION, GET, []) => Operation::UserInformationGet,
        _ => return Err(Error::Malformed),
    };
    Ok(Request { key, operation })
}

fn node(tag: u8, children: Vec<Node<'_>>) -> Node<'_> {
    Node::Element(Element {
        page: PAGE,
        tag,
        children,
    })
}

fn value(tag: u8, text: &str) -> Node<'_> {
    node(tag, vec![Node::Text(text)])
}

fn success(section: u8, get: Option<Node<'_>>) -> Result<Vec<u8>, Error> {
    let mut result = vec![value(STATUS, "1")];
    result.extend(get);
    let bytes = wbxml::encode(&Document {
        string_table: "",
        root: Element {
            page: PAGE,
            tag: SETTINGS,
            children: vec![value(STATUS, "1"), node(section, result)],
        },
    })
    .map_err(Error::Wire)?;
    if bytes.len() > MAX_SETTINGS_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(bytes)
}

fn get_fields<'a>(settings: OofSettings<'a>, kind: &'static str) -> Result<Node<'a>, Error> {
    check_duration(settings.state, settings.duration)?;
    let state = match settings.state {
        OofState::Disabled => "0",
        OofState::Enabled => "1",
        OofState::Scheduled => "2",
    };
    let mut fields = vec![value(OOF_STATE, state)];
    if let Some(duration) = settings.duration {
        fields.push(value(START_TIME, duration.start));
        fields.push(value(END_TIME, duration.end));
    }
    // Never copy the internal message to an external slot. Known and All
    // use the same EWS external reply, with Unknown enabled only for All.
    let all = settings.external_audience == ExternalAudience::All;
    for (scope, enabled, reply) in [
        (
            APPLIES_TO_INTERNAL,
            settings.internal_reply.is_some(),
            settings.internal_reply,
        ),
        (
            APPLIES_TO_EXTERNAL_KNOWN,
            settings.external_audience != ExternalAudience::None,
            settings.external_reply,
        ),
        (
            APPLIES_TO_EXTERNAL_UNKNOWN,
            all,
            settings.external_reply.filter(|_| all),
        ),
    ] {
        let mut message = vec![
            node(scope, vec![]),
            value(ENABLED, if enabled { "1" } else { "0" }),
        ];
        if enabled || reply.is_some() {
            // An empty EWS reply suppresses delivery but preserves the audience.
            let text = reply.map_or("", |r| r.message);
            check_reply(text)?;
            message.push(value(REPLY_MESSAGE, text));
            message.push(value(BODY_TYPE, kind));
        }
        fields.push(node(OOF_MESSAGE, message));
    }
    Ok(node(GET, fields))
}

impl<'a> Request<'a> {
    pub fn operation(&self) -> Operation<'a> {
        self.operation
    }

    /// Recheck the original key against the same partnership before disclosure.
    pub fn encode_get_response(
        self,
        provisioner: &mut Provisioner<'_>,
        device: &DeviceState<'_>,
        response: GetResponse<'_>,
    ) -> Result<Vec<u8>, Error> {
        provisioner
            .verify(self.key, device)
            .map_err(Error::Provision)?;
        let (settings, kind) = match (self.operation, response) {
            (Operation::UserInformationGet, GetResponse::UserInformation(addresses)) => {
                if !(1..=MAX_USER_ADDRESSES).contains(&addresses.len()) {
                    return Err(Error::InvalidUserInformation);
                }
                let mut fields = Vec::with_capacity(addresses.len());
                for &address in addresses {
                    if address.len() > 254 || validate_email(address).is_err() {
                        return Err(Error::InvalidUserInformation);
                    }
                    fields.push(value(SMTP_ADDRESS, address));
                }
                return success(
                    USER_INFORMATION,
                    Some(node(GET, vec![node(EMAIL_ADDRESSES, fields)])),
                );
            }
            (Operation::Get(BodyType::Text), GetResponse::Text(s)) => (s, "TEXT"),
            (Operation::Get(BodyType::Html), GetResponse::SanitizedHtml(s)) => (s, "HTML"),
            (Operation::Get(_), _) => return Err(Error::InvalidBodyType),
            _ => return Err(Error::Malformed),
        };
        success(OOF, Some(get_fields(settings, kind)?))
    }

    /// A successful Set returns only the command and section status codes.
    pub fn encode_set_response(
        self,
        provisioner: &mut Provisioner<'_>,
        device: &DeviceState<'_>,
    ) -> Result<Vec<u8>, Error> {
        provisioner
            .verify(self.key, device)
            .map_err(Error::Provision)?;
        match self.operation {
            Operation::Set(_) => success(OOF, None),
            Operation::DeviceInformationSet(_) => success(DEVICE_INFORMATION, None),
            _ => Err(Error::Malformed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eas_policy::{
        DevicePolicy, PinEvidence, ProvisionDoc, Software, Version, VersionRule,
    };
    use crate::eas_provision::{
        Error as PolicyError, PolicyStatus, Request as Provision, Response,
    };
    use crate::ews_oof_settings::{self as ews, Reply as EwsReply};

    // Independent Settings page vectors, including both levels of Status.
    const GET_TEXT: &[u8] = b"\x03\x01\x6a\0\0\x12\x45\x49\x47\x53\x03TEXT\0\x01\x01\x01\x01";
    const GET_HTML: &[u8] = b"\x03\x01\x6a\0\0\x12\x45\x49\x47\x53\x03HTML\0\x01\x01\x01\x01";
    const SET_OFF: &[u8] = b"\x03\x01\x6a\0\0\x12\x45\x49\x48\x4a\x030\0\x01\x01\x01\x01";
    const SET_OK: &[u8] = b"\x03\x01\x6a\0\0\x12\x45\x46\x031\0\x01\x49\x46\x031\0\x01\x01\x01";
    const ACTIVE: PolicyKey = PolicyKey(2);
    const RULE: VersionRule<'static> = VersionRule {
        id: "client",
        minimum: Version([1, 0, 0, 0]),
        allowed_versions: None,
    };
    const SOFTWARE: Software<'static> = Software {
        id: "client",
        version: "1",
    };
    const DEVICE: DeviceState<'static> = DeviceState {
        pin: Some(PinEvidence {
            length: 6,
            simple: false,
            alphanumeric: false,
            character_groups: 1,
            age_days: 1,
        }),
        failed_attempts: Some(0),
        encrypted: Some(true),
        inactivity_lock_seconds: Some(300),
        os: SOFTWARE,
        app: SOFTWARE,
    };
    const SETTINGS_KNOWN: OofSettings<'static> = OofSettings {
        state: OofState::Enabled,
        external_audience: ExternalAudience::Known,
        duration: None,
        internal_reply: Some(EwsReply {
            language: None,
            message: "staff",
        }),
        external_reply: Some(EwsReply {
            language: None,
            message: "away",
        }),
    };

    fn active() -> Provisioner<'static> {
        let mut p = Provisioner::new(DevicePolicy {
            provision: ProvisionDoc {
                min_pin_length: 6,
                allow_simple_pin: false,
                alphanumeric_min_groups: None,
                pin_expiration_days: 90,
                max_failed_attempts: 8,
                require_device_encryption: true,
                max_inactivity_seconds: 300,
            },
            operating_systems: &[RULE],
            applications: &[RULE],
        })
        .unwrap();
        let Response::PolicyOffer(key, _) = p.handle(Provision::RequestPolicy, &DEVICE).unwrap()
        else {
            panic!("missing offer");
        };
        assert_eq!(
            p.handle(Provision::AckPolicy(key, PolicyStatus::Applied), &DEVICE),
            Ok(Response::Provisioned(ACTIVE))
        );
        p
    }

    fn parse(bytes: &[u8]) -> Result<Operation<'_>, Error> {
        Ok(decode_request_with_policy(
            bytes,
            &mut active(),
            ACTIVE,
            &DEVICE,
            ExternalAudience::All,
        )?
        .operation())
    }

    fn get(settings: OofSettings<'_>) -> Result<Vec<u8>, Error> {
        let mut p = active();
        decode_request(GET_TEXT, &mut p, ACTIVE, &DEVICE)?.encode_get_response(
            &mut p,
            &DEVICE,
            GetResponse::Text(settings),
        )
    }

    fn section_request(section: u8, commands: Vec<Node<'_>>) -> Vec<u8> {
        wbxml::encode(&Document {
            root: Element {
                page: PAGE,
                tag: SETTINGS,
                children: vec![node(section, commands)],
            },
            string_table: "",
        })
        .unwrap()
    }

    fn request(commands: Vec<Node<'_>>) -> Vec<u8> {
        section_request(OOF, commands)
    }

    fn set(fields: Vec<Node<'_>>) -> Vec<u8> {
        request(vec![node(SET, fields)])
    }

    fn message<'a>(scope: u8, enabled: &'a str, body: &'a str, kind: &'a str) -> Node<'a> {
        node(
            OOF_MESSAGE,
            vec![
                node(scope, vec![]),
                value(ENABLED, enabled),
                value(REPLY_MESSAGE, body),
                value(BODY_TYPE, kind),
            ],
        )
    }

    #[test]
    fn get_and_set_wire_vectors_and_representation_binding() {
        let mut p = active();
        let off = decode_request(SET_OFF, &mut p, ACTIVE, &DEVICE).unwrap();
        assert!(matches!(
            off.operation(),
            Operation::Set(Set {
                state: OofState::Disabled,
                ..
            })
        ));
        assert_eq!(off.encode_set_response(&mut p, &DEVICE).unwrap(), SET_OK);
        assert_eq!(parse(GET_TEXT), Ok(Operation::Get(BodyType::Text)));
        let expected = b"\x03\x01\x6a\0\0\x12\x45\x46\x031\0\x01\x49\x46\x031\0\x01\x47\
            \x4a\x031\0\x01\
            \x4d\x0e\x51\x031\0\x01\x52\x03staff\0\x01\x53\x03TEXT\0\x01\x01\
            \x4d\x0f\x51\x031\0\x01\x52\x03away\0\x01\x53\x03TEXT\0\x01\x01\
            \x4d\x10\x51\x030\0\x01\x01\x01\x01\x01";
        assert_eq!(get(SETTINGS_KNOWN).unwrap(), expected);
        let html = decode_request(GET_HTML, &mut p, ACTIVE, &DEVICE).unwrap();
        assert_eq!(html.operation(), Operation::Get(BodyType::Html));
        assert_eq!(
            html.encode_get_response(&mut p, &DEVICE, GetResponse::Text(SETTINGS_KNOWN)),
            Err(Error::InvalidBodyType)
        );
        let html = decode_request(GET_HTML, &mut p, ACTIVE, &DEVICE).unwrap();
        let bytes = html
            .encode_get_response(&mut p, &DEVICE, GetResponse::SanitizedHtml(SETTINGS_KNOWN))
            .unwrap();
        assert_eq!(bytes.windows(4).filter(|w| *w == b"HTML").count(), 2);
        assert_eq!(
            decode_request(GET_TEXT, &mut p, ACTIVE, &DEVICE)
                .unwrap()
                .encode_set_response(&mut p, &DEVICE),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn enabled_flags_keep_drafts_and_mark_untrusted_html() {
        let bytes = set(vec![
            value(OOF_STATE, "1"),
            message(APPLIES_TO_INTERNAL, "1", "  <b>team</b>\r\n", "HTML"),
            message(APPLIES_TO_EXTERNAL_KNOWN, "1", "A & B", "TEXT"),
            message(APPLIES_TO_EXTERNAL_UNKNOWN, "0", "draft", "TEXT"),
        ]);
        let mut p = active();
        let request =
            decode_request_with_policy(&bytes, &mut p, ACTIVE, &DEVICE, ExternalAudience::Known)
                .unwrap();
        let Operation::Set(s) = request.operation() else {
            panic!("expected Set")
        };
        assert_eq!(s.state, OofState::Enabled);
        assert_eq!(s.external_audience(), Ok(ExternalAudience::Known));
        assert_eq!(
            s.internal.unwrap().reply,
            Some(Reply::HtmlNeedsSanitization("  <b>team</b>\r\n"))
        );
        assert_eq!(s.external_known.unwrap().reply, Some(Reply::Text("A & B")));
        assert_eq!(
            s.external_unknown,
            Some(Message {
                enabled: false,
                reply: Some(Reply::Text("draft"))
            })
        );
        assert_eq!(
            request.encode_set_response(&mut p, &DEVICE).unwrap(),
            SET_OK
        );
    }

    fn read_get(bytes: &[u8]) -> Set<'_> {
        let doc = wbxml::decode(bytes).unwrap();
        let [_, oof] = doc.root.children.as_slice() else {
            panic!("missing Oof")
        };
        let [_, result] = children(oof, OOF).unwrap() else {
            panic!("missing Get")
        };
        parse_set(&doc, children(result, GET).unwrap(), ExternalAudience::All).unwrap()
    }

    #[test]
    fn external_replies_require_explicit_tenant_permission_even_while_off() {
        let known = message(APPLIES_TO_EXTERNAL_KNOWN, "1", "away", "TEXT");
        let unknown = message(APPLIES_TO_EXTERNAL_UNKNOWN, "1", "away", "TEXT");
        let mut p = active();
        for state in ["0", "1", "2"] {
            let mut fields = vec![value(OOF_STATE, state)];
            if state == "2" {
                fields.push(value(START_TIME, "2026-01-01T00:00:00Z"));
                fields.push(value(END_TIME, "2026-01-01T00:00:01Z"));
            }
            fields.push(known.clone());
            let known_only = set(fields.clone());
            fields.push(unknown.clone());
            let all = set(fields);
            for bytes in [&known_only, &all] {
                assert_eq!(
                    decode_request(bytes, &mut p, ACTIVE, &DEVICE),
                    Err(Error::ExternalReplyDenied)
                );
                assert!(parse(bytes).is_ok());
            }
            assert!(decode_request_with_policy(
                &known_only,
                &mut p,
                ACTIVE,
                &DEVICE,
                ExternalAudience::Known
            )
            .is_ok());
            assert_eq!(
                decode_request_with_policy(&all, &mut p, ACTIVE, &DEVICE, ExternalAudience::Known),
                Err(Error::ExternalReplyDenied)
            );
        }
        let internal = set(vec![
            value(OOF_STATE, "1"),
            message(APPLIES_TO_INTERNAL, "1", "staff", "TEXT"),
            message(APPLIES_TO_EXTERNAL_KNOWN, "0", "draft", "HTML"),
        ]);
        assert!(decode_request(&internal, &mut p, ACTIVE, &DEVICE).is_ok());
    }

    #[test]
    fn direct_set_validation_checks_utc_order_and_saved_drafts() {
        let start = "2028-02-29T00:00:00.01Z";
        let mut settings = Set {
            state: OofState::Scheduled,
            duration: None,
            internal: None,
            external_known: None,
            external_unknown: None,
        };
        let check = |s: Set<'_>| s.validate(ExternalAudience::None);
        assert_eq!(check(settings), Err(Error::InvalidDuration));
        for end in [
            start,
            "2028-02-29T00:00:00.0100Z",
            "2028-02-29T00:00:00Z",
            "2028-03-01T00:00:00+00:00",
            "2028-02-30T00:00:00Z",
        ] {
            settings.duration = Some(Duration { start, end });
            assert_eq!(check(settings), Err(Error::InvalidDuration));
        }
        settings.duration = Some(Duration {
            start,
            end: "2028-02-29T00:00:00.010000001Z",
        });
        assert_eq!(check(settings), Ok(()));
        settings.internal = Some(Message {
            enabled: true,
            reply: None,
        });
        assert_eq!(check(settings), Err(Error::InvalidReply));
        settings.internal = None;
        let over = "é".repeat(MAX_REPLY_BYTES / 2 + 1);
        settings.external_unknown = Some(Message {
            enabled: false,
            reply: Some(Reply::HtmlNeedsSanitization(&over)),
        });
        assert_eq!(check(settings), Err(Error::ReplyTooLarge));
    }

    #[test]
    fn device_information_has_bounded_unique_inventory_fields() {
        fn report(fields: Vec<Node<'_>>) -> Vec<u8> {
            section_request(DEVICE_INFORMATION, vec![node(SET, fields)])
        }
        let model = "é".repeat(MAX_MODEL_BYTES / 2);
        let os = "x".repeat(MAX_OS_BYTES);
        let fields = vec![value(MODEL, &model), value(OS, &os)];
        let mut good = fields.clone();
        good.push(value(PHONE_NUMBER, "+123456789012345"));
        good.push(value(IMEI, "123456789012345"));
        let bytes = report(good);
        let mut p = active();
        let command = decode_request(&bytes, &mut p, ACTIVE, &DEVICE).unwrap();
        let Operation::DeviceInformationSet(info) = command.operation() else {
            panic!("expected device report")
        };
        assert_eq!(info.model, model);
        assert_eq!(info.os, os);
        assert_eq!(info.phone_number, Some("+123456789012345"));
        assert_eq!(
            command
                .encode_set_response(&mut p, &DEVICE)
                .unwrap()
                .as_slice(),
            b"\x03\x01\x6a\0\0\x12\x45\x46\x031\0\x01\x56\x46\x031\0\x01\x01\x01"
        );
        for bad in [
            vec![],
            vec![value(MODEL, "phone")],
            vec![value(OS, "os")],
            vec![value(MODEL, ""), value(OS, "os")],
            vec![value(MODEL, &format!("{model}x")), value(OS, "os")],
            vec![value(MODEL, "phone"), value(OS, &format!("{os}x"))],
        ] {
            assert!(parse(&report(bad)).is_err());
        }
        for (tag, text) in [
            (MODEL, "duplicate"),
            (IMEI, "12345678901234a"),
            (PHONE_NUMBER, "1234567890123456"),
            (PHONE_NUMBER, "+"),
            (USER_AGENT, "a\r\nb"),
            (FRIENDLY_NAME, "   "),
            (OS_LANGUAGE, &"a".repeat(36)),
            (MOBILE_OPERATOR, &"a".repeat(129)),
            (SMTP_ADDRESS, "other@example.org"),
            (0x21, "1"), // EnableOutboundSMS is outside the inventory profile.
        ] {
            let mut bad = fields.clone();
            bad.push(value(tag, text));
            assert!(parse(&report(bad)).is_err());
        }
        assert!(parse(&section_request(
            DEVICE_INFORMATION,
            vec![node(GET, vec![])]
        ))
        .is_err());
    }

    #[test]
    fn device_information_rejects_noncharacters_and_directional_controls() {
        for c in [
            '\u{fffe}', '\u{ffff}', '\u{2028}', '\u{2029}', '\u{202a}', '\u{202b}', '\u{202c}',
            '\u{202d}', '\u{202e}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
        ] {
            let name = format!("a{c}b");
            let fields = vec![
                value(MODEL, "phone"),
                value(OS, "os"),
                value(FRIENDLY_NAME, &name),
            ];
            let bytes = section_request(DEVICE_INFORMATION, vec![node(SET, fields)]);
            assert_eq!(parse(&bytes), Err(Error::InvalidDeviceInformation), "{c:?}");
        }
    }

    #[test]
    fn user_information_only_accepts_empty_get_and_bounded_server_addresses() {
        const GET_USER: &[u8] = b"\x03\x01\x6a\0\0\x12\x45\x5d\x07\x01\x01";
        assert_eq!(parse(GET_USER), Ok(Operation::UserInformationGet));
        for command in [
            node(SET, vec![]),
            node(GET, vec![value(SMTP_ADDRESS, "other@example.org")]),
        ] {
            assert!(parse(&section_request(USER_INFORMATION, vec![command])).is_err());
        }
        let encode = |addresses: &[&str]| {
            let mut p = active();
            decode_request(GET_USER, &mut p, ACTIVE, &DEVICE)?.encode_get_response(
                &mut p,
                &DEVICE,
                GetResponse::UserInformation(addresses),
            )
        };
        let address = "u@example.org";
        let bytes = encode(&[address; MAX_USER_ADDRESSES]).unwrap();
        let doc = wbxml::decode(&bytes).unwrap();
        let [_, section] = doc.root.children.as_slice() else {
            panic!()
        };
        let [_, result] = children(section, USER_INFORMATION).unwrap() else {
            panic!()
        };
        let [list] = children(result, GET).unwrap() else {
            panic!()
        };
        let values = children(list, EMAIL_ADDRESSES).unwrap();
        assert_eq!(values.len(), MAX_USER_ADDRESSES);
        assert!(values
            .iter()
            .all(|v| scalar(&doc, v, SMTP_ADDRESS) == Ok(address)));
        let invalid = Err(Error::InvalidUserInformation);
        assert_eq!(encode(&[]), invalid);
        assert_eq!(encode(&[address; MAX_USER_ADDRESSES + 1]), invalid);
        let exact = format!(
            "{}@{}.{}.{}.org",
            "a".repeat(64),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(57)
        );
        assert_eq!(exact.len(), 254);
        assert!(encode(&[&exact]).is_ok());
        assert_eq!(encode(&[&format!("{exact}x")]), invalid);
        for bad in ["", "a\r\n@example.org", "x", &"a".repeat(255)] {
            assert_eq!(encode(&[address, bad]), invalid);
        }
        let mut p = active();
        let request = decode_request(GET_USER, &mut p, ACTIVE, &DEVICE).unwrap();
        assert_eq!(
            request.encode_set_response(&mut p, &DEVICE),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn omitted_bodies_preserve_audience_and_never_fall_back_to_internal() {
        let bytes = get(OofSettings {
            external_audience: ExternalAudience::All,
            external_reply: None,
            ..SETTINGS_KNOWN
        })
        .unwrap();
        let settings = read_get(&bytes);
        assert_eq!(settings.external_audience(), Ok(ExternalAudience::All));
        assert_eq!(
            settings.external_known.unwrap().reply,
            Some(Reply::Text(""))
        );
        assert_eq!(settings.external_unknown, settings.external_known);
        let bytes = get(OofSettings {
            internal_reply: None,
            ..SETTINGS_KNOWN
        })
        .unwrap();
        assert_eq!(
            read_get(&bytes).internal,
            Some(Message {
                enabled: false,
                reply: None
            })
        );
    }

    #[test]
    fn get_fields_round_trip_every_ews_audience_without_copying_internal_text() {
        for audience in [
            ExternalAudience::None,
            ExternalAudience::Known,
            ExternalAudience::All,
        ] {
            let bytes = get(OofSettings {
                external_audience: audience,
                ..SETTINGS_KNOWN
            })
            .unwrap();
            let s = read_get(&bytes);
            assert_eq!(s.external_audience(), Ok(audience));
            assert_eq!(s.internal.unwrap().reply, Some(Reply::Text("staff")));
            assert_eq!(s.external_known.unwrap().reply, Some(Reply::Text("away")));
            assert_eq!(
                s.external_unknown.unwrap().reply,
                (audience == ExternalAudience::All).then_some(Reply::Text("away"))
            );
        }
        let both = node(
            OOF_MESSAGE,
            vec![
                node(APPLIES_TO_EXTERNAL_KNOWN, vec![]),
                node(APPLIES_TO_EXTERNAL_UNKNOWN, vec![]),
                value(ENABLED, "1"),
                value(REPLY_MESSAGE, "away"),
                value(BODY_TYPE, "TEXT"),
            ],
        );
        let bytes = set(vec![value(OOF_STATE, "0"), both]);
        assert_eq!(
            decode_request_with_policy(
                &bytes,
                &mut active(),
                ACTIVE,
                &DEVICE,
                ExternalAudience::Known
            ),
            Err(Error::ExternalReplyDenied)
        );
        let Operation::Set(s) = parse(&bytes).unwrap() else {
            panic!()
        };
        assert_eq!(s.external_audience(), Ok(ExternalAudience::All));
        assert_eq!(s.state, OofState::Disabled);
    }

    #[test]
    fn rejects_ambiguous_or_unrepresentable_messages() {
        let known = message(APPLIES_TO_EXTERNAL_KNOWN, "1", "away", "TEXT");
        let unknown = message(APPLIES_TO_EXTERNAL_UNKNOWN, "1", "away", "TEXT");
        for messages in [
            vec![unknown.clone()],
            vec![known.clone(), known.clone()],
            vec![
                known.clone(),
                message(APPLIES_TO_EXTERNAL_UNKNOWN, "1", "other", "TEXT"),
            ],
            vec![
                known,
                message(APPLIES_TO_EXTERNAL_UNKNOWN, "1", "away", "HTML"),
            ],
            vec![
                message(APPLIES_TO_EXTERNAL_KNOWN, "0", "away", "TEXT"),
                unknown,
            ],
            vec![message(APPLIES_TO_INTERNAL, "true", "away", "TEXT")],
            vec![message(APPLIES_TO_INTERNAL, "1", "away", "RTF")],
            vec![message(APPLIES_TO_INTERNAL, "0", "bad\u{b}", "TEXT")],
            vec![node(
                OOF_MESSAGE,
                vec![value(APPLIES_TO_INTERNAL, "1"), value(ENABLED, "0")],
            )],
            vec![node(
                OOF_MESSAGE,
                vec![node(APPLIES_TO_INTERNAL, vec![]), value(ENABLED, "1")],
            )],
        ] {
            let mut fields = vec![value(OOF_STATE, "1")];
            fields.extend(messages);
            assert!(parse(&set(fields)).is_err());
        }
    }

    #[test]
    fn scheduled_windows_match_ews_on_input_and_output() {
        let end = "2024-02-29T00:00:00.1Z";
        for start in [
            "2000-02-29T23:59:59Z",
            "2024-02-29T00:00:00.099999999Z",
            "2024-02-29T00:00:00.100Z",
            "2024-02-29T00:00:00.100000001Z",
            "2025-01-01T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2023-04-31T00:00:00Z",
            "0000-01-01T00:00:00Z",
            "2023-01-01T24:00:00Z",
            "2023-01-01T00:60:00Z",
            "2023-01-01T00:00:60Z",
            "2023-01-01T00:00:00+00:00",
            "2023-01-01T00:00:00.Z",
            "2023-01-01T00:00:00.1234567890Z",
            "2023-1-01T00:00:00Z",
            "2023-01-01T00:00:00z",
        ] {
            let settings = OofSettings {
                state: OofState::Scheduled,
                duration: Some(Duration { start, end }),
                ..SETTINGS_KNOWN
            };
            let valid = ews::encode_get_response(&settings, ExternalAudience::All).is_ok();
            let bytes = set(vec![
                value(OOF_STATE, "2"),
                value(START_TIME, start),
                value(END_TIME, end),
            ]);
            assert_eq!(parse(&bytes).is_ok(), valid, "{start}");
            let encoded = get(settings);
            assert_eq!(encoded.is_ok(), valid, "{start}");
            if let Ok(bytes) = encoded {
                let result = read_get(&bytes);
                assert_eq!(result.state, OofState::Scheduled);
                assert_eq!(result.duration, settings.duration);
            }
        }
        for fields in [
            vec![value(OOF_STATE, "2")],
            vec![value(OOF_STATE, "2"), value(START_TIME, end)],
            vec![value(OOF_STATE, "0"), value(END_TIME, end)],
            vec![
                value(OOF_STATE, "1"),
                value(START_TIME, end),
                value(END_TIME, end),
            ],
        ] {
            assert!(parse(&set(fields)).is_err());
        }
    }

    #[test]
    fn byte_limits_apply_before_parsing_and_to_each_resolved_reply() {
        let limit = "é".repeat(MAX_REPLY_BYTES / 2);
        let over = format!("{limit}x");
        for (text, valid) in [(limit.as_str(), true), (&over, false), ("bad\u{7f}", false)] {
            for scope in [
                APPLIES_TO_INTERNAL,
                APPLIES_TO_EXTERNAL_KNOWN,
                APPLIES_TO_EXTERNAL_UNKNOWN,
            ] {
                let bytes = set(vec![
                    value(OOF_STATE, "1"),
                    message(scope, "0", text, "TEXT"),
                ]);
                assert_eq!(parse(&bytes).is_ok(), valid);
            }
            let reply = Some(EwsReply {
                language: None,
                message: text,
            });
            let settings = OofSettings {
                internal_reply: reply,
                external_reply: reply,
                external_audience: ExternalAudience::All,
                ..SETTINGS_KNOWN
            };
            assert_eq!(get(settings).is_ok(), valid);
            assert_eq!(
                get(OofSettings {
                    internal_reply: None,
                    ..settings
                })
                .is_ok(),
                valid
            );
        }
        assert_eq!(
            parse(&vec![0; MAX_SETTINGS_BYTES + 1]),
            Err(Error::TooLarge)
        );
        let mut full = GET_TEXT.to_vec();
        let padding = [0, PAGE].repeat((MAX_SETTINGS_BYTES - full.len()) / 2);
        full.splice(6..6, padding);
        assert!(parse(&full).is_ok());
    }

    #[test]
    fn exact_shape_and_wbxml_framing_are_required() {
        let table_get = b"\x03\x01\x6a\x05TEXT\0\0\x12\x45\x49\x47\x53\x83\0\x01\x01\x01\x01";
        assert_eq!(parse(table_get), Ok(Operation::Get(BodyType::Text)));
        for bytes in [GET_TEXT, SET_OFF, table_get] {
            for n in 0..bytes.len() {
                assert!(parse(&bytes[..n]).is_err());
            }
            assert!(parse(&[bytes, &[1]].concat()).is_err());
        }
        let wrong_page = Node::Element(Element {
            page: 0,
            tag: BODY_TYPE,
            children: vec![Node::Text("TEXT")],
        });
        for fields in [
            vec![],
            vec![wrong_page],
            vec![node(BODY_TYPE, vec![Node::Opaque(b"TEXT")])],
            vec![node(BODY_TYPE, vec![Node::Text("TE"), Node::Text("XT")])],
            vec![value(BODY_TYPE, "HTML"), value(BODY_TYPE, "TEXT")],
            vec![value(BODY_TYPE, "1")],
        ] {
            assert!(parse(&request(vec![node(GET, fields)])).is_err());
        }
        assert!(parse(&request(vec![
            node(GET, vec![value(BODY_TYPE, "TEXT")]),
            node(SET, vec![value(OOF_STATE, "0")])
        ]))
        .is_err());
        assert!(parse(&set(vec![value(OOF_STATE, "1"), value(OOF_STATE, "0")])).is_err());
        assert_eq!(
            parse(&set(vec![value(OOF_STATE, "3")])),
            Err(Error::InvalidState)
        );
    }

    #[test]
    fn policy_and_wipe_take_precedence_and_are_rechecked_before_success() {
        let mut p = active();
        let stale = Error::Provision(PolicyError::InvalidPolicyKey);
        for key in [PolicyKey(0), PolicyKey(1), PolicyKey(3)] {
            for bytes in [GET_TEXT, SET_OFF, &[]] {
                assert_eq!(decode_request(bytes, &mut p, key, &DEVICE), Err(stale));
            }
        }
        let get = decode_request(GET_TEXT, &mut p, ACTIVE, &DEVICE).unwrap();
        p.handle(Provision::RequestPolicy, &DEVICE).unwrap();
        assert_eq!(
            get.encode_get_response(&mut p, &DEVICE, GetResponse::Text(SETTINGS_KNOWN)),
            Err(stale)
        );
        let mut p = active();
        let set = decode_request(SET_OFF, &mut p, ACTIVE, &DEVICE).unwrap();
        let get = decode_request(GET_TEXT, &mut p, ACTIVE, &DEVICE).unwrap();
        let lockout = DeviceState {
            failed_attempts: Some(8),
            ..DEVICE
        };
        let pending = Error::Provision(PolicyError::WipePending);
        assert_eq!(
            decode_request(&[], &mut p, PolicyKey(0), &lockout),
            Err(pending)
        );
        assert_eq!(set.encode_set_response(&mut p, &DEVICE), Err(pending));
        assert_eq!(
            get.encode_get_response(&mut p, &DEVICE, GetResponse::Text(SETTINGS_KNOWN)),
            Err(pending)
        );
        assert_eq!(
            p.handle(Provision::RequestPolicy, &DEVICE),
            Ok(Response::RemoteWipe)
        );
        assert_eq!(
            p.handle(Provision::AckRemoteWipe { success: true }, &DEVICE),
            Ok(Response::WipeAcked)
        );
        for bytes in [GET_TEXT, SET_OFF] {
            assert_eq!(
                decode_request(bytes, &mut p, ACTIVE, &DEVICE),
                Err(Error::Provision(PolicyError::WipeAcked))
            );
        }
    }
}
