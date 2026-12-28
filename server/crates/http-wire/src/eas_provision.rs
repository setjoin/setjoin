//! MS-ASPROV, single MS-EAS-Provisioning-WBXML policy per authenticated device
//! and mailbox. The host serializes transitions and supplies trusted evidence.
//! Persist denials and wipe transitions even when authorization returns an error.
//! A wipe acknowledgement records receipt only. It never restores access.
#![forbid(unsafe_code)]

use crate::eas_policy::{DevicePolicy, DeviceState, Disposition, PolicyError, ProvisionDoc};
pub use crate::eas_sync::PolicyKey;
use crate::wbxml::{self, Document, Element, Node};
use std::sync::atomic::{AtomicU32, Ordering};

/// Includes the header, string table and any nested policy. The inner
/// EASProvisionDoc has its own stricter limit in eas_policy.
pub const MAX_PROVISION_BYTES: usize = 512;

const PAGE: u8 = 0x0e;
const PROVISION: u8 = 0x05;
const POLICIES: u8 = 0x06;
const POLICY: u8 = 0x07;
const POLICY_TYPE: u8 = 0x08;
const POLICY_KEY: u8 = 0x09;
const DATA: u8 = 0x0a;
const STATUS: u8 = 0x0b;
const REMOTE_WIPE: u8 = 0x0c;
const EAS_PROVISION_DOC: u8 = 0x0d;
const TYPE: &str = "MS-EAS-Provisioning-WBXML";

// MS-ASWBXML Settings tokens used by the initial Provision request.
const SETTINGS_PAGE: u8 = 0x12;
const SET: u8 = 0x08;
const DEVICE_INFORMATION: u8 = 0x16;
const MODEL: u8 = 0x17;
const IMEI: u8 = 0x18;
const FRIENDLY_NAME: u8 = 0x19;
const OS: u8 = 0x1a;
const OS_LANGUAGE: u8 = 0x1b;
const PHONE_NUMBER: u8 = 0x1c;
const USER_AGENT: u8 = 0x20;
const MOBILE_OPERATOR: u8 = 0x22;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TooLarge,
    Wire(wbxml::Error),
    Malformed,
    InvalidPolicy(PolicyError),
    InvalidPolicyKey,
    KeyExhausted,
    InvalidTransition,
    UnexpectedWipeAck,
    WipePending,
    WipeAcked,
    Denied,
}

/// The initial HTTP sentinel zero is never an issued key. Require the exact
/// decimal spelling for both PolicyKey elements and X-MS-PolicyKey headers.
pub fn parse_policy_key(text: &str) -> Result<PolicyKey, Error> {
    if !(1..=10).contains(&text.len())
        || text.starts_with('0')
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::InvalidPolicyKey);
    }
    text.parse()
        .map(PolicyKey)
        .map_err(|_| Error::InvalidPolicyKey)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyStatus {
    Applied,
    PartiallyApplied,
    NotApplied,
    ExternallyManaged,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request {
    RequestPolicy,
    AckPolicy(PolicyKey, PolicyStatus),
    AckRemoteWipe { success: bool },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Response {
    PolicyOffer(PolicyKey, ProvisionDoc),
    Provisioned(PolicyKey),
    RemoteWipe,
    WipeAcked,
}

fn decode(bytes: &[u8]) -> Result<Document<'_>, Error> {
    if bytes.len() > MAX_PROVISION_BYTES {
        return Err(Error::TooLarge);
    }
    let doc = wbxml::decode(bytes).map_err(Error::Wire)?;
    if (doc.root.page, doc.root.tag) != (PAGE, PROVISION) {
        return Err(Error::Malformed);
    }
    Ok(doc)
}

fn element<'a>(node: &'a Node<'a>, tag: u8) -> Result<&'a Element<'a>, Error> {
    match node {
        Node::Element(e) if (e.page, e.tag) == (PAGE, tag) => Ok(e),
        _ => Err(Error::Malformed),
    }
}

fn text<'a>(doc: &Document<'a>, node: &'a Node<'a>, tag: u8) -> Result<&'a str, Error> {
    scalar(doc, element(node, tag)?)
}

fn scalar<'a>(doc: &Document<'a>, field: &Element<'a>) -> Result<&'a str, Error> {
    match field.children.as_slice() {
        [Node::Text(s)] => Ok(s),
        [Node::TableString(offset)] => doc.table_string(*offset).map_err(Error::Wire),
        _ => Err(Error::Malformed),
    }
}

// The Settings command requires an active key. Apply its inventory limits
// here before enrollment, without treating client claims as trusted evidence.
fn validate_device_information(doc: &Document<'_>, info: &Element<'_>) -> Result<(), Error> {
    use crate::eas_oof_and_settings::{MAX_MODEL_BYTES, MAX_OS_BYTES, MAX_PHONE_BYTES};

    let [Node::Element(set)] = info.children.as_slice() else {
        return Err(Error::Malformed);
    };
    if (set.page, set.tag) != (SETTINGS_PAGE, SET) {
        return Err(Error::Malformed);
    }
    let mut seen = std::collections::BTreeSet::new();
    for node in &set.children {
        let Node::Element(field) = node else {
            return Err(Error::Malformed);
        };
        if field.page != SETTINGS_PAGE || !seen.insert(field.tag) {
            return Err(Error::Malformed);
        }
        let limit = match field.tag {
            MODEL => MAX_MODEL_BYTES,
            OS => MAX_OS_BYTES,
            IMEI => 15,
            FRIENDLY_NAME | USER_AGENT => 256,
            OS_LANGUAGE => 35,
            PHONE_NUMBER => MAX_PHONE_BYTES,
            MOBILE_OPERATOR => 128,
            _ => return Err(Error::Malformed),
        };
        let value = scalar(doc, field)?;
        if value.is_empty()
            || value.len() > limit
            || value.trim() != value
            || value.contains(|c: char| {
                c.is_control()
                    || matches!(
                        c,
                        '\u{2028}' | '\u{2029}' | '\u{fffe}' | '\u{ffff}'
                            | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                    )
            })
        {
            return Err(Error::Malformed);
        }
        if field.tag == IMEI && (value.len() != 15 || !value.bytes().all(|b| b.is_ascii_digit())) {
            return Err(Error::Malformed);
        }
        if field.tag == PHONE_NUMBER {
            let digits = value.strip_prefix('+').unwrap_or(value);
            if !(1..=15).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::Malformed);
            }
        }
    }
    if !seen.contains(&MODEL) || !seen.contains(&OS) {
        return Err(Error::Malformed);
    }
    Ok(())
}

fn policy_fields<'a>(doc: &Document<'a>, policies: &'a Node<'a>) -> Result<&'a [Node<'a>], Error> {
    let [policy] = element(policies, POLICIES)?.children.as_slice() else {
        return Err(Error::Malformed);
    };
    let [kind, fields @ ..] = element(policy, POLICY)?.children.as_slice() else {
        return Err(Error::Malformed);
    };
    if text(doc, kind, POLICY_TYPE)? != TYPE {
        return Err(Error::Malformed);
    }
    Ok(fields)
}

impl Request {
    /// Only the initial policy request may include DeviceInformation.
    /// Policy and wipe acknowledgements must each stand alone.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let doc = decode(bytes)?;
        let command = match doc.root.children.as_slice() {
            [command] => command,
            [Node::Element(info), command] | [command, Node::Element(info)]
                if (info.page, info.tag) == (SETTINGS_PAGE, DEVICE_INFORMATION) =>
            {
                if !policy_fields(&doc, command)?.is_empty() {
                    return Err(Error::Malformed);
                }
                validate_device_information(&doc, info)?;
                return Ok(Self::RequestPolicy);
            }
            _ => return Err(Error::Malformed),
        };
        if let Ok(wipe) = element(command, REMOTE_WIPE) {
            let [status] = wipe.children.as_slice() else {
                return Err(Error::Malformed);
            };
            let success = match text(&doc, status, STATUS)? {
                "1" => true,
                "2" => false,
                _ => return Err(Error::Malformed),
            };
            return Ok(Self::AckRemoteWipe { success });
        }
        match policy_fields(&doc, command)? {
            [] => Ok(Self::RequestPolicy),
            [key, status] => {
                let key = parse_policy_key(text(&doc, key, POLICY_KEY)?)?;
                let status = match text(&doc, status, STATUS)? {
                    "1" => PolicyStatus::Applied,
                    "2" => PolicyStatus::PartiallyApplied,
                    "3" => PolicyStatus::NotApplied,
                    "4" => PolicyStatus::ExternallyManaged,
                    _ => return Err(Error::Malformed),
                };
                Ok(Self::AckPolicy(key, status))
            }
            _ => Err(Error::Malformed),
        }
    }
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

fn policies(fields: Vec<Node<'_>>) -> Node<'_> {
    node(POLICIES, vec![node(POLICY, fields)])
}

fn encode(children: Vec<Node<'_>>) -> Result<Vec<u8>, Error> {
    let bytes = wbxml::encode(&Document {
        string_table: "",
        root: Element {
            page: PAGE,
            tag: PROVISION,
            children,
        },
    })
    .map_err(Error::Wire)?;
    if bytes.len() > MAX_PROVISION_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(bytes)
}

fn key_text(key: PolicyKey) -> Result<String, Error> {
    if key.0 == 0 {
        return Err(Error::InvalidPolicyKey);
    }
    Ok(key.0.to_string())
}

impl Request {
    pub fn encode(self) -> Result<Vec<u8>, Error> {
        let kind = value(POLICY_TYPE, TYPE);
        let key;
        let command = match self {
            Self::RequestPolicy => policies(vec![kind]),
            Self::AckPolicy(k, status) => {
                key = key_text(k)?;
                let code = match status {
                    PolicyStatus::Applied => "1",
                    PolicyStatus::PartiallyApplied => "2",
                    PolicyStatus::NotApplied => "3",
                    PolicyStatus::ExternallyManaged => "4",
                };
                policies(vec![kind, value(POLICY_KEY, &key), value(STATUS, code)])
            }
            Self::AckRemoteWipe { success } => node(
                REMOTE_WIPE,
                vec![value(STATUS, if success { "1" } else { "2" })],
            ),
        };
        encode(vec![command])
    }
}

// ProvisionDoc owns the page-local inline fragment. Add/remove only the
// WBXML 1.3 header, empty string table and page switch at that boundary.
const FRAGMENT_HEADER: &[u8] = &[3, 1, 106, 0, 0, PAGE];

impl Response {
    pub fn encode(self) -> Result<Vec<u8>, Error> {
        let mut children = vec![value(STATUS, "1")];
        let key;
        let fragment;
        match self {
            Self::RemoteWipe => children.push(node(REMOTE_WIPE, vec![])),
            Self::WipeAcked => {}
            Self::PolicyOffer(k, _) | Self::Provisioned(k) => {
                key = key_text(k)?;
                let mut fields = vec![
                    value(POLICY_TYPE, TYPE),
                    value(STATUS, "1"),
                    value(POLICY_KEY, &key),
                ];
                if let Self::PolicyOffer(_, doc) = self {
                    fragment = [
                        FRAGMENT_HEADER,
                        &doc.encode().map_err(Error::InvalidPolicy)?,
                    ]
                    .concat();
                    let inner = wbxml::decode(&fragment).map_err(Error::Wire)?;
                    fields.push(node(DATA, vec![Node::Element(inner.root)]));
                }
                children.push(policies(fields));
            }
        }
        encode(children)
    }

    /// Decode successful server envelopes in the same strict policy profile.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let doc = decode(bytes)?;
        let [status, rest @ ..] = doc.root.children.as_slice() else {
            return Err(Error::Malformed);
        };
        if text(&doc, status, STATUS)? != "1" {
            return Err(Error::Malformed);
        }
        let command = match rest {
            [] => return Ok(Self::WipeAcked),
            [command] => command,
            _ => return Err(Error::Malformed),
        };
        if let Ok(wipe) = element(command, REMOTE_WIPE) {
            return wipe
                .children
                .is_empty()
                .then_some(Self::RemoteWipe)
                .ok_or(Error::Malformed);
        }
        let [status, key, data @ ..] = policy_fields(&doc, command)? else {
            return Err(Error::Malformed);
        };
        if text(&doc, status, STATUS)? != "1" {
            return Err(Error::Malformed);
        }
        let key = parse_policy_key(text(&doc, key, POLICY_KEY)?)?;
        match data {
            [] => Ok(Self::Provisioned(key)),
            [data] => {
                let [inner] = element(data, DATA)?.children.as_slice() else {
                    return Err(Error::Malformed);
                };
                let fragment = wbxml::encode(&Document {
                    string_table: "",
                    root: element(inner, EAS_PROVISION_DOC)?.clone(),
                })
                .map_err(Error::Wire)?;
                let bytes = fragment
                    .strip_prefix(FRAGMENT_HEADER)
                    .ok_or(Error::Malformed)?;
                let policy = ProvisionDoc::decode(bytes).map_err(Error::InvalidPolicy)?;
                Ok(Self::PolicyOffer(key, policy))
            }
            _ => Err(Error::Malformed),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Initial,
    TempPolicyKey,
    Active,
    WipePending,
    WipeAcked,
    Denied,
}

/// Authoritative partnership state. The adapter-facing State groups both
/// denial modes and keeps completed wipes closed as WipeAcked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PartnershipState {
    Unprovisioned,
    ProvisionPending,
    Active,
    Quarantined,
    Blocked,
    WipePending,
    WipeAcknowledged,
    Wiped,
}

// Reserve the offer and final key together. Discard both on revocation.
// Only uniqueness within this process is provided here. Hosts sharing or
// restoring sessions must coordinate a durable issuance floor.
static LAST_RESERVED: AtomicU32 = AtomicU32::new(0);

fn reserve_pair(issuer: &AtomicU32) -> Result<PolicyKey, Error> {
    issuer
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |last| {
            last.checked_add(2)
        })
        .map(|last| PolicyKey(last + 1))
        .map_err(|_| Error::KeyExhausted)
}

/// Keep one instance for the lifetime of a device partnership. Keys are
/// opaque equality tokens to the client, never proof of device identity.
/// Only the issuer advances the counter, including across policy changes.
pub struct Provisioner<'a> {
    policy: DevicePolicy<'a>,
    state: PartnershipState,
    shared_issuer: bool,
    last_issued: PolicyKey,
    // RemoteWipe has no key. Do not consume an unsolicited ACK before
    // returning the command at least once for this partnership.
    wipe_issued: bool,
}

impl<'a> Provisioner<'a> {
    /// Standalone adapters own the authenticated binding and local key
    /// namespace. Use the session engine for multi-partnership admission.
    pub fn new(policy: DevicePolicy<'a>) -> Result<Self, Error> {
        policy.validate().map_err(Error::InvalidPolicy)?;
        Ok(Self {
            policy,
            state: PartnershipState::Unprovisioned,
            shared_issuer: false,
            last_issued: PolicyKey(0),
            wipe_issued: false,
        })
    }

    pub(crate) fn for_session(policy: DevicePolicy<'a>) -> Result<Self, Error> {
        Ok(Self {
            shared_issuer: true,
            ..Self::new(policy)?
        })
    }

    pub fn partnership_state(&self) -> PartnershipState {
        self.state
    }

    pub fn state(&self) -> State {
        use PartnershipState::*;
        match self.state {
            Unprovisioned => State::Initial,
            ProvisionPending => State::TempPolicyKey,
            Active => State::Active,
            Quarantined | Blocked => State::Denied,
            WipePending => State::WipePending,
            WipeAcknowledged | Wiped => State::WipeAcked,
        }
    }

    /// A trusted policy change revokes outstanding offers and active keys.
    /// Invalid replacements leave the partnership denied. Only this server
    /// action can reopen a denied negotiation.
    pub fn replace_policy(&mut self, policy: DevicePolicy<'a>) -> Result<(), Error> {
        match self.state() {
            State::WipePending => return Err(Error::WipePending),
            State::WipeAcked => return Err(Error::WipeAcked),
            _ => {}
        }
        self.policy = policy;
        self.state = PartnershipState::Blocked;
        policy.validate().map_err(Error::InvalidPolicy)?;
        self.state = PartnershipState::Unprovisioned;
        Ok(())
    }

    /// Trusted server event. Repeated requests cannot roll back an ACK.
    pub fn request_wipe(&mut self) {
        if self.state() != State::WipeAcked {
            self.state = PartnershipState::WipePending;
        }
    }

    /// Only an independent trusted confirmation can complete a received wipe.
    pub fn complete_wipe(&mut self) -> Result<(), Error> {
        if self.state != PartnershipState::WipeAcknowledged {
            return Err(Error::InvalidTransition);
        }
        self.state = PartnershipState::Wiped;
        Ok(())
    }

    fn next_key(&self) -> Result<PolicyKey, Error> {
        self.last_issued
            .0
            .checked_add(1)
            .map(PolicyKey)
            .ok_or(Error::KeyExhausted)
    }

    fn offer(&mut self) -> Result<Response, Error> {
        if self.state != PartnershipState::ProvisionPending {
            // A session can only restart negotiation on a trusted replacement.
            // Standalone adapters also support client-initiated renewal.
            let key = if self.shared_issuer {
                if self.state != PartnershipState::Unprovisioned {
                    return Err(Error::InvalidTransition);
                }
                reserve_pair(&LAST_RESERVED)?
            } else {
                self.next_key()?
            };
            if key.0 == u32::MAX {
                return Err(Error::KeyExhausted);
            }
            self.last_issued = key;
            self.state = PartnershipState::ProvisionPending;
        }
        Ok(Response::PolicyOffer(
            self.last_issued,
            self.policy.provision,
        ))
    }

    /// Check trusted telemetry before considering client assertions. Ordinary
    /// noncompliance is enforced on ACK and access, so a device can first
    /// obtain the policy needed to become compliant.
    fn evaluate(&mut self, device: &DeviceState<'_>) -> Result<Disposition, Error> {
        match self.state() {
            State::WipePending => return Err(Error::WipePending),
            State::WipeAcked => return Err(Error::WipeAcked),
            _ => {}
        }
        let disposition = self.policy.evaluate(device).disposition;
        if disposition == Disposition::RemoteWipe {
            self.request_wipe();
            return Err(Error::WipePending);
        }
        if self.state() == State::Denied {
            return Err(Error::Denied);
        }
        Ok(disposition)
    }

    fn require_key(&self, state: PartnershipState, key: PolicyKey) -> Result<(), Error> {
        if self.state != state || key.0 == 0 || self.last_issued != key {
            return Err(Error::InvalidPolicyKey);
        }
        Ok(())
    }

    fn enforce(&mut self, disposition: Disposition) -> Result<(), Error> {
        self.state = match disposition {
            Disposition::Allow => return Ok(()),
            Disposition::Quarantine => PartnershipState::Quarantined,
            Disposition::Block => PartnershipState::Blocked,
            Disposition::RemoteWipe => {
                self.request_wipe();
                return Err(Error::WipePending);
            }
        };
        Err(Error::Denied)
    }

    /// Authorize a non-Provision command only with the current final key
    /// and fresh evidence. Never accept a larger, guessed key as a renewal.
    pub fn verify(&mut self, key: PolicyKey, device: &DeviceState<'_>) -> Result<(), Error> {
        let disposition = self.evaluate(device)?;
        self.require_key(PartnershipState::Active, key)?;
        self.enforce(disposition)
    }

    pub fn handle(
        &mut self,
        request: Request,
        device: &DeviceState<'_>,
    ) -> Result<Response, Error> {
        let disposition = match self.evaluate(device) {
            Err(Error::WipePending) => {
                if self.wipe_issued && matches!(request, Request::AckRemoteWipe { success: true }) {
                    self.state = PartnershipState::WipeAcknowledged;
                    return Ok(Response::WipeAcked);
                }
                self.wipe_issued = true;
                return Ok(Response::RemoteWipe);
            }
            result => result?,
        };
        match request {
            Request::RequestPolicy => self.offer(),
            Request::AckRemoteWipe { .. } => Err(Error::UnexpectedWipeAck),
            Request::AckPolicy(key, status) => {
                self.require_key(PartnershipState::ProvisionPending, key)?;
                self.enforce(if status == PolicyStatus::Applied {
                    disposition
                } else {
                    Disposition::Block
                })?;
                self.last_issued = self.next_key()?;
                self.state = PartnershipState::Active;
                Ok(Response::Provisioned(self.last_issued))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eas_policy::{PinEvidence, Software, Version, VersionRule};
    use PolicyStatus::*;
    use Request::*;
    use Response::*;

    const DOC: ProvisionDoc = ProvisionDoc {
        min_pin_length: 6,
        allow_simple_pin: false,
        alphanumeric_min_groups: Some(3),
        pin_expiration_days: 90,
        max_failed_attempts: 10,
        require_device_encryption: true,
        max_inactivity_seconds: 300,
    };
    const RULE: VersionRule<'static> = VersionRule {
        id: "test",
        minimum: Version([1, 0, 0, 0]),
        allowed_versions: None,
    };
    const POLICY_CONFIG: DevicePolicy<'static> = DevicePolicy {
        provision: DOC,
        operating_systems: &[RULE],
        applications: &[RULE],
    };
    const PIN: PinEvidence = PinEvidence {
        length: 6,
        simple: false,
        alphanumeric: true,
        character_groups: 3,
        age_days: 89,
    };
    const SOFTWARE: Software<'static> = Software {
        id: "test",
        version: "1",
    };
    const DEVICE: DeviceState<'static> = DeviceState {
        pin: Some(PIN),
        failed_attempts: Some(9),
        encrypted: Some(true),
        inactivity_lock_seconds: Some(300),
        os: SOFTWARE,
        app: SOFTWARE,
    };
    const ACK: Request = AckPolicy(PolicyKey(1), Applied);
    const WIPE_ACK: Request = AckRemoteWipe { success: true };
    const WIPE_FAILED: Request = AckRemoteWipe { success: false };

    fn offered() -> Provisioner<'static> {
        let mut p = Provisioner::new(POLICY_CONFIG).unwrap();
        assert_eq!(p.state(), State::Initial);
        assert_eq!(
            p.handle(RequestPolicy, &DEVICE),
            Ok(PolicyOffer(PolicyKey(1), DOC))
        );
        assert_eq!(p.state(), State::TempPolicyKey);
        p
    }

    fn active() -> Provisioner<'static> {
        let mut p = offered();
        assert_eq!(p.handle(ACK, &DEVICE), Ok(Provisioned(PolicyKey(2))));
        assert_eq!(p.state(), State::Active);
        p
    }

    #[test]
    fn independent_wire_vectors_and_round_trips() {
        let ack = b"\x03\x01\x6a\0\0\x0e\x45\x46\x47\x48\x03MS-EAS-Provisioning-WBXML\0\x01\
                    \x49\x031\0\x01\x4b\x031\0\x01\x01\x01\x01";
        assert_eq!(Request::decode(ack), Ok(ACK));
        assert_eq!(ACK.encode().unwrap(), ack);
        let wipe = b"\x03\x01\x6a\0\0\x0e\x45\x4b\x031\0\x01\x0c\x01";
        assert_eq!(Response::decode(wipe), Ok(RemoteWipe));
        assert_eq!(RemoteWipe.encode().unwrap(), wipe);
        let offer = b"\x03\x01\x6a\0\0\x0e\x45\x4b\x031\0\x01\x46\x47\x48\x03MS-EAS-Provisioning-WBXML\0\x01\
                      \x4b\x031\0\x01\x49\x031\0\x01\x4a\x4d\x4e\x031\0\x01\x4f\x031\0\x01\
                      \x54\x036\0\x01\x55\x03300\0\x01\x56\x0310\0\x01\x58\x030\0\x01\
                      \x59\x0390\0\x01\x5d\x031\0\x01\x60\x033\0\x01\x01\x01\x01\x01\x01";
        let response = PolicyOffer(PolicyKey(1), DOC);
        assert_eq!(response.encode().unwrap(), offer);
        assert_eq!(Response::decode(offer), Ok(response));
        for end in 0..offer.len() {
            assert!(Response::decode(offer.get(..end).unwrap()).is_err());
        }
        for request in [RequestPolicy, ACK, WIPE_ACK, WIPE_FAILED] {
            let bytes = request.encode().unwrap();
            assert_eq!(Request::decode(&bytes), Ok(request));
            assert!(Response::decode(&bytes).is_err());
            for end in 0..bytes.len() {
                assert!(Request::decode(bytes.get(..end).unwrap()).is_err());
            }
            assert!(Request::decode(&[bytes.as_slice(), &[1]].concat()).is_err());
        }
        for response in [
            response,
            Provisioned(PolicyKey(u32::MAX)),
            RemoteWipe,
            WipeAcked,
        ] {
            let bytes = response.encode().unwrap();
            assert_eq!(Response::decode(&bytes), Ok(response));
            assert!(Request::decode(&bytes).is_err());
        }
    }

    #[test]
    fn enrollment_with_device_information_negotiates_only_a_temporary_key() {
        // Switch from Provision to Settings for DeviceInformation/Set, then back for Policies.
        let bytes = b"\x03\x01\x6a\0\0\x0e\x45\0\x12\x56\x48\x57\x03phone\0\x01\
                      \x5a\x03test\0\x01\x01\x01\0\x0e\x46\x47\x48\
                      \x03MS-EAS-Provisioning-WBXML\0\x01\x01\x01\x01";
        let request = Request::decode(bytes).unwrap();
        assert_eq!(request, RequestPolicy);
        let mut p = Provisioner::new(POLICY_CONFIG).unwrap();
        let evidence = DeviceState {
            os: Software {
                id: "unknown",
                ..SOFTWARE
            },
            ..DEVICE
        };
        assert_eq!(
            p.handle(request, &evidence),
            Ok(PolicyOffer(PolicyKey(1), DOC))
        );
        assert_eq!(p.state(), State::TempPolicyKey);
        assert_eq!(p.handle(ACK, &evidence), Err(Error::Denied));
    }

    #[test]
    fn device_information_requires_a_valid_report_and_an_initial_policy_request() {
        fn setting(tag: u8, children: Vec<Node<'_>>) -> Node<'_> {
            Node::Element(Element {
                page: SETTINGS_PAGE,
                tag,
                children,
            })
        }
        fn report(fields: Vec<Node<'_>>) -> Node<'_> {
            setting(DEVICE_INFORMATION, vec![setting(SET, fields)])
        }
        let model = setting(MODEL, vec![Node::Text("phone")]);
        let os = setting(OS, vec![Node::Text("test")]);
        let info = report(vec![
            model.clone(),
            os.clone(),
            setting(USER_AGENT, vec![Node::Text("agent")]),
        ]);
        let policy = policies(vec![value(POLICY_TYPE, TYPE)]);
        let ack = policies(vec![
            value(POLICY_TYPE, TYPE),
            value(POLICY_KEY, "1"),
            value(STATUS, "1"),
        ]);
        let wipe = node(REMOTE_WIPE, vec![value(STATUS, "1")]);
        let long_os = "x".repeat(crate::eas_oof_and_settings::MAX_OS_BYTES + 1);
        let oversized = setting(OS, vec![Node::Text(&long_os)]);
        assert_eq!(
            Request::decode(&encode(vec![policy.clone(), info.clone()]).unwrap()),
            Ok(RequestPolicy)
        );
        for children in [
            vec![info.clone()],
            vec![info.clone(), info.clone(), policy.clone()],
            vec![info.clone(), ack],
            vec![wipe, info],
            vec![setting(DEVICE_INFORMATION, vec![]), policy.clone()],
            vec![report(vec![model.clone()]), policy.clone()],
            vec![report(vec![os.clone()]), policy.clone()],
            vec![report(vec![model.clone(), oversized]), policy.clone()],
        ] {
            assert_eq!(
                Request::decode(&encode(children).unwrap()),
                Err(Error::Malformed)
            );
        }
        for bad in [
            model.clone(),
            value(USER_AGENT, "wrong page"),
            setting(USER_AGENT, vec![Node::Opaque(b"agent")]),
            setting(FRIENDLY_NAME, vec![Node::Text("a\u{202e}b")]),
            setting(IMEI, vec![Node::Text("short")]),
            setting(PHONE_NUMBER, vec![Node::Text("+")]),
            setting(0x21, vec![Node::Text("1")]),
        ] {
            let info = report(vec![model.clone(), os.clone(), bad]);
            let bytes = encode(vec![info, policy.clone()]).unwrap();
            assert_eq!(Request::decode(&bytes), Err(Error::Malformed));
        }
    }

    #[test]
    fn reject_ambiguous_commands_and_noncanonical_keys() {
        assert_eq!(parse_policy_key("4294967295"), Ok(PolicyKey(u32::MAX)));
        for bad in [
            "",
            "0",
            "01",
            "+1",
            "-2",
            "1 ",
            " 1",
            "4294967296",
            "99999999999",
        ] {
            assert_eq!(parse_policy_key(bad), Err(Error::InvalidPolicyKey));
            let message = encode(vec![policies(vec![
                value(POLICY_TYPE, TYPE),
                value(POLICY_KEY, bad),
                value(STATUS, "1"),
            ])])
            .unwrap();
            assert_eq!(Request::decode(&message), Err(Error::InvalidPolicyKey));
        }
        assert_eq!(
            Provisioned(PolicyKey(0)).encode(),
            Err(Error::InvalidPolicyKey)
        );
        let kind = value(POLICY_TYPE, TYPE);
        let key = value(POLICY_KEY, "1");
        let ok = value(STATUS, "1");
        let wipe = node(REMOTE_WIPE, vec![ok.clone()]);
        let wrong_page = Node::Element(Element {
            page: 0,
            tag: STATUS,
            children: vec![Node::Text("1")],
        });
        for children in [
            vec![policies(vec![value(POLICY_TYPE, "other")])],
            vec![policies(vec![kind.clone(), key.clone()])],
            vec![policies(vec![
                kind.clone(),
                key.clone(),
                key.clone(),
                ok.clone(),
            ])],
            vec![policies(vec![kind.clone(), key, value(STATUS, "5")])],
            vec![policies(vec![kind]), wipe.clone()],
            vec![wipe.clone(), wipe],
            vec![node(REMOTE_WIPE, vec![wrong_page])],
            vec![node(REMOTE_WIPE, vec![ok.clone(), ok])],
            vec![node(REMOTE_WIPE, vec![value(STATUS, "01")])],
            vec![node(
                REMOTE_WIPE,
                vec![node(STATUS, vec![Node::Opaque(b"1")])],
            )],
        ] {
            assert_eq!(
                Request::decode(&encode(children).unwrap()),
                Err(Error::Malformed)
            );
        }
    }

    #[test]
    fn enforce_envelope_and_inner_document_limits() {
        let oversized = [0; MAX_PROVISION_BYTES + 1];
        assert_eq!(Request::decode(&oversized), Err(Error::TooLarge));
        assert_eq!(Response::decode(&oversized), Err(Error::TooLarge));
        let long = "1".repeat(128);
        let inner = node(EAS_PROVISION_DOC, vec![value(0x0e, &long)]);
        let bytes = encode(vec![
            value(STATUS, "1"),
            policies(vec![
                value(POLICY_TYPE, TYPE),
                value(STATUS, "1"),
                value(POLICY_KEY, "1"),
                node(DATA, vec![inner]),
            ]),
        ])
        .unwrap();
        assert_eq!(
            Response::decode(&bytes),
            Err(Error::InvalidPolicy(PolicyError::TooLarge))
        );
        let invalid = ProvisionDoc {
            min_pin_length: 0,
            ..DOC
        };
        assert!(matches!(
            PolicyOffer(PolicyKey(1), invalid).encode(),
            Err(Error::InvalidPolicy(_))
        ));
    }

    #[test]
    fn only_exact_keys_in_the_right_phase_can_advance() {
        let mut p = offered();
        assert_eq!(
            p.handle(RequestPolicy, &DEVICE),
            Ok(PolicyOffer(PolicyKey(1), DOC))
        );
        for key in [0, 1, 2, u32::MAX] {
            assert_eq!(
                p.verify(PolicyKey(key), &DEVICE),
                Err(Error::InvalidPolicyKey)
            );
            if key != 1 {
                assert_eq!(
                    p.handle(AckPolicy(PolicyKey(key), Applied), &DEVICE),
                    Err(Error::InvalidPolicyKey)
                );
            }
        }
        assert_eq!(p.handle(ACK, &DEVICE), Ok(Provisioned(PolicyKey(2))));
        assert_eq!(p.handle(ACK, &DEVICE), Err(Error::InvalidPolicyKey));
        assert_eq!(
            p.verify(PolicyKey(1), &DEVICE),
            Err(Error::InvalidPolicyKey)
        );
        assert_eq!(
            p.verify(PolicyKey(3), &DEVICE),
            Err(Error::InvalidPolicyKey)
        );
        assert_eq!(p.verify(PolicyKey(2), &DEVICE), Ok(()));
        assert_eq!(
            p.handle(RequestPolicy, &DEVICE),
            Ok(PolicyOffer(PolicyKey(3), DOC))
        );
        assert_eq!(
            p.verify(PolicyKey(2), &DEVICE),
            Err(Error::InvalidPolicyKey)
        );
        let updated = ProvisionDoc {
            min_pin_length: 5,
            ..DOC
        };
        p.replace_policy(DevicePolicy {
            provision: updated,
            ..POLICY_CONFIG
        })
        .unwrap();
        assert_eq!(
            p.handle(RequestPolicy, &DEVICE),
            Ok(PolicyOffer(PolicyKey(4), updated))
        );
        assert_eq!(
            p.handle(AckPolicy(PolicyKey(3), Applied), &DEVICE),
            Err(Error::InvalidPolicyKey)
        );
        assert_eq!(
            p.handle(AckPolicy(PolicyKey(4), Applied), &DEVICE),
            Ok(Provisioned(PolicyKey(5)))
        );
    }

    #[test]
    fn shared_issuer_reserves_both_keys_or_neither() {
        let issuer = AtomicU32::new(u32::MAX - 3);
        assert_eq!(reserve_pair(&issuer), Ok(PolicyKey(u32::MAX - 2)));
        assert_eq!(reserve_pair(&issuer), Err(Error::KeyExhausted));
        assert_eq!(issuer.load(Ordering::Relaxed), u32::MAX - 1);
    }

    #[test]
    fn exhausted_issuer_never_wraps_or_revokes_the_live_key() {
        let mut p = active();
        for last in [u32::MAX - 1, u32::MAX] {
            p.last_issued = PolicyKey(last);
            assert_eq!(p.handle(RequestPolicy, &DEVICE), Err(Error::KeyExhausted));
            assert_eq!(p.verify(PolicyKey(last), &DEVICE), Ok(()));
        }
    }

    #[test]
    fn invalid_replacement_revokes_access_without_triggering_a_wipe() {
        let invalid = DevicePolicy {
            provision: ProvisionDoc {
                max_failed_attempts: 0,
                ..DOC
            },
            ..POLICY_CONFIG
        };
        assert!(matches!(
            Provisioner::new(invalid),
            Err(Error::InvalidPolicy(_))
        ));
        let mut p = active();
        assert!(matches!(
            p.replace_policy(invalid),
            Err(Error::InvalidPolicy(_))
        ));
        assert_eq!(p.verify(PolicyKey(2), &DEVICE), Err(Error::Denied));
        assert_eq!(p.handle(RequestPolicy, &DEVICE), Err(Error::Denied));
        p.replace_policy(POLICY_CONFIG).unwrap();
        assert_eq!(
            p.handle(RequestPolicy, &DEVICE),
            Ok(PolicyOffer(PolicyKey(3), DOC))
        );
    }

    #[test]
    fn client_success_never_substitutes_for_trusted_compliance() {
        for pin in [
            None,
            Some(PinEvidence { length: 5, ..PIN }),
            Some(PinEvidence {
                alphanumeric: false,
                ..PIN
            }),
            Some(PinEvidence {
                character_groups: 2,
                ..PIN
            }),
            Some(PinEvidence {
                simple: true,
                ..PIN
            }),
            Some(PinEvidence {
                age_days: 90,
                ..PIN
            }),
        ] {
            let mut p = offered();
            assert_eq!(
                p.handle(ACK, &DeviceState { pin, ..DEVICE }),
                Err(Error::Denied)
            );
            assert_eq!(p.state(), State::Denied);
            assert_eq!(p.partnership_state(), PartnershipState::Quarantined);
            assert_eq!(p.handle(ACK, &DEVICE), Err(Error::Denied));
        }
        for device in [
            DeviceState {
                encrypted: Some(false),
                ..DEVICE
            },
            DeviceState {
                encrypted: None,
                ..DEVICE
            },
            DeviceState {
                inactivity_lock_seconds: None,
                ..DEVICE
            },
            DeviceState {
                inactivity_lock_seconds: Some(0),
                ..DEVICE
            },
            DeviceState {
                inactivity_lock_seconds: Some(301),
                ..DEVICE
            },
            DeviceState {
                failed_attempts: None,
                ..DEVICE
            },
        ] {
            let mut p = active();
            assert_eq!(p.verify(PolicyKey(2), &device), Err(Error::Denied));
            assert_eq!(p.verify(PolicyKey(2), &DEVICE), Err(Error::Denied));
        }
    }

    #[test]
    fn only_full_application_can_activate_the_policy() {
        for status in [PartiallyApplied, NotApplied, ExternallyManaged] {
            let mut p = offered();
            let request = AckPolicy(PolicyKey(1), status);
            assert_eq!(Request::decode(&request.encode().unwrap()), Ok(request));
            assert_eq!(p.handle(request, &DEVICE), Err(Error::Denied));
            assert_eq!(p.partnership_state(), PartnershipState::Blocked);
            assert_eq!(p.handle(RequestPolicy, &DEVICE), Err(Error::Denied));
            p.replace_policy(POLICY_CONFIG).unwrap();
            assert_eq!(
                p.handle(RequestPolicy, &DEVICE),
                Ok(PolicyOffer(PolicyKey(2), DOC))
            );
            assert_eq!(p.handle(ACK, &DEVICE), Err(Error::InvalidPolicyKey));
        }
    }

    #[test]
    fn wipe_preempts_all_phases_and_never_reopens() {
        let mut denied = offered();
        assert_eq!(
            denied.handle(AckPolicy(PolicyKey(1), NotApplied), &DEVICE),
            Err(Error::Denied)
        );
        for mut p in [
            Provisioner::new(POLICY_CONFIG).unwrap(),
            offered(),
            active(),
            denied,
        ] {
            p.request_wipe();
            assert_eq!(p.replace_policy(POLICY_CONFIG), Err(Error::WipePending));
            assert_eq!(p.handle(WIPE_ACK, &DEVICE), Ok(RemoteWipe));
            for request in [ACK, RequestPolicy, WIPE_FAILED] {
                assert_eq!(p.handle(request, &DEVICE), Ok(RemoteWipe));
                assert_eq!(p.state(), State::WipePending);
                assert_eq!(p.verify(PolicyKey(2), &DEVICE), Err(Error::WipePending));
            }
            assert_eq!(p.handle(WIPE_ACK, &DEVICE), Ok(WipeAcked));
            p.request_wipe();
            assert_eq!(p.replace_policy(POLICY_CONFIG), Err(Error::WipeAcked));
            for request in [ACK, RequestPolicy, WIPE_FAILED, WIPE_ACK] {
                assert_eq!(p.handle(request, &DEVICE), Err(Error::WipeAcked));
                assert_eq!(p.state(), State::WipeAcked);
                assert_eq!(p.verify(PolicyKey(2), &DEVICE), Err(Error::WipeAcked));
            }
        }
    }

    #[test]
    fn trusted_retry_limit_outranks_denial_and_unsolicited_ack() {
        let failed = DeviceState {
            failed_attempts: Some(10),
            pin: None,
            encrypted: Some(false),
            ..DEVICE
        };
        let mut p = offered();
        assert_eq!(p.handle(WIPE_ACK, &DEVICE), Err(Error::UnexpectedWipeAck));
        assert_eq!(p.handle(ACK, &failed), Ok(RemoteWipe));
        assert_eq!(p.handle(ACK, &DEVICE), Ok(RemoteWipe));
        let mut p = active();
        assert_eq!(p.handle(WIPE_ACK, &failed), Ok(RemoteWipe));
        assert_eq!(p.state(), State::WipePending);
        let mut p = active();
        assert_eq!(p.verify(PolicyKey(2), &failed), Err(Error::WipePending));
        assert_eq!(p.handle(WIPE_ACK, &DEVICE), Ok(RemoteWipe));
        assert_eq!(p.handle(WIPE_ACK, &DEVICE), Ok(WipeAcked));
    }
}
