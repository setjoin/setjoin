//! Preflight a store OOF switch or one complete standard MS-OXORULE row.
//! The host authenticates each call, resolves the target store, and supplies
//! the session that owns it. Pass every property in order, with its complete
//! MS-OXCDATA value (including terminators and length prefixes). No extended
//! rules, opaque actions or partial updates. Merge patches before validation.
//!
//! A pass grants no write or send rights. The host still enforces mailbox
//! permissions, quota and delivery-time policy, including OOF reply history.
#![forbid(unsafe_code)]

use crate::mapi_rop_codec::{
    PropertyTag, MAX_PAYLOAD_BYTES, MAX_STRING_BYTES, PTYP_BINARY, PTYP_BOOLEAN, PTYP_INTEGER32,
    PTYP_STRING,
};
use crate::mapi_session_engine::SessionScope;

pub const MAX_PRIORITY: i32 = 100;
pub const MAX_NAME_BYTES: usize = 200; // UTF-8, as for personal rules
pub const MAX_PROGRAM_BYTES: usize = 16 * 1024;
pub const MAX_ACTIONS: usize = 20;
pub const MAX_RECIPIENTS: usize = 20;
const MAX_CONDITION_NODES: usize = 20;
const MAX_CONDITION_DEPTH: usize = 8;
const MAX_HOPS: usize = 10;
const MAX_DOMAINS: usize = 64;
const MAX_ALIASES: usize = 256;

const fn tag(property_id: u16, property_type: u16) -> PropertyTag {
    PropertyTag {
        property_id,
        property_type,
    }
}

pub const OUT_OF_OFFICE_STATE: PropertyTag = tag(0x661d, PTYP_BOOLEAN);
pub const RULE_ID: PropertyTag = tag(0x6674, 0x0014); // PtypInteger64
pub const RULE_SEQUENCE: PropertyTag = tag(0x6676, PTYP_INTEGER32);
pub const RULE_STATE: PropertyTag = tag(0x6677, PTYP_INTEGER32);
pub const RULE_USER_FLAGS: PropertyTag = tag(0x6678, PTYP_INTEGER32);
pub const RULE_CONDITION: PropertyTag = tag(0x6679, 0x00fd); // PtypRestriction
pub const RULE_ACTIONS: PropertyTag = tag(0x6680, 0x00fe); // PtypRuleAction
pub const RULE_PROVIDER: PropertyTag = tag(0x6681, PTYP_STRING);
pub const RULE_NAME: PropertyTag = tag(0x6682, PTYP_STRING);
pub const RULE_LEVEL: PropertyTag = tag(0x6683, PTYP_INTEGER32);
pub const RULE_PROVIDER_DATA: PropertyTag = tag(0x6684, PTYP_BINARY);

// MS-OXOABK SMTP recipient profile. No competing EntryID or EX address.
pub const ADDRESS_TYPE: PropertyTag = tag(0x3002, PTYP_STRING);
pub const EMAIL_ADDRESS: PropertyTag = tag(0x3003, PTYP_STRING);
pub const SMTP_ADDRESS: PropertyTag = tag(0x39fe, PTYP_STRING);
pub const RECIPIENT_TYPE: PropertyTag = tag(0x0c15, PTYP_INTEGER32);

const RULE_TAGS: &[PropertyTag] = &[
    RULE_ID,
    RULE_SEQUENCE,
    RULE_STATE,
    RULE_USER_FLAGS,
    RULE_CONDITION,
    RULE_ACTIONS,
    RULE_PROVIDER,
    RULE_NAME,
    RULE_LEVEL,
    RULE_PROVIDER_DATA,
];
const RECIPIENT_TAGS: &[PropertyTag] = &[ADDRESS_TYPE, EMAIL_ADDRESS, SMTP_ADDRESS, RECIPIENT_TYPE];

pub const ST_ENABLED: u32 = 1;
pub const ST_ONLY_WHEN_OOF: u32 = 4;
pub const ST_KEEP_OOF_HIST: u32 = 8;
pub const ST_EXIT_LEVEL: u32 = 0x10;
const OOF_REPLY_FLAGS: u32 = ST_ONLY_WHEN_OOF | ST_KEEP_OOF_HIST;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    WrongSession,
    InvalidPolicy,
    LimitExceeded,
    UnknownProperty,
    WrongType,
    DuplicateProperty,
    MissingProperty,
    ReadOnly,
    InvalidValue,
    InvalidName,
    InvalidPriority,
    InvalidState,
    InvalidCondition,
    InvalidAction,
    InvalidRecipient,
    ForwardingBlocked,
    ForwardingLoop,
    InvalidTemplate,
}

/// Check the ID and the complete low word, including multivalue flags.
fn check_tag(actual: PropertyTag, allowed: &[PropertyTag]) -> Result<(), Error> {
    match allowed.iter().find(|t| t.property_id == actual.property_id) {
        None => Err(Error::UnknownProperty),
        Some(expected) if *expected != actual => Err(Error::WrongType),
        Some(_) => Ok(()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropertySet {
    Store,
    Rules,
    Recipient,
}

impl PropertySet {
    fn allowed(self) -> &'static [PropertyTag] {
        match self {
            Self::Store => &[OUT_OF_OFFICE_STATE],
            Self::Rules => RULE_TAGS,
            Self::Recipient => RECIPIENT_TAGS,
        }
    }

    fn check(self, column: PropertyTag, seen: &[PropertyTag]) -> Result<(), Error> {
        check_tag(column, self.allowed())?;
        if seen.contains(&column) {
            return Err(Error::DuplicateProperty);
        }
        Ok(())
    }
}

/// Validate a column selection. This does not authorize reading the object.
pub fn validate_tags(set: PropertySet, mut tags: &[PropertyTag]) -> Result<(), Error> {
    if tags.is_empty() {
        return Err(Error::MissingProperty);
    }
    if tags.len() > set.allowed().len() {
        return Err(Error::LimitExceeded);
    }
    while let Some((&column, rest)) = tags.split_last() {
        set.check(column, rest)?;
        tags = rest;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Forwarding {
    #[default]
    Disabled,
    InternalOnly,
    AllowExternal,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OofTemplate {
    pub folder_id: u64,
    pub message_id: u64,
    pub guid: [u8; 16],
}

/// Trusted snapshot for the target session. Supply exact accepted domains
/// and all alias edges for the proposed recipients, including self aliases.
/// Rebuild on policy/directory changes. Supply only a template authorized
/// for this mailbox, with its ReplyTemplateGUID in wire byte order.
pub struct Policy<'a> {
    pub mailbox: &'a str,
    pub internal_domains: &'a [&'a str],
    pub aliases: &'a [(&'a str, &'a str)],
    pub forwarding: Forwarding,
    pub oof_template: Option<OofTemplate>,
}

pub struct Validator<'a> {
    owner: SessionScope<'a>,
    policy: Policy<'a>,
}

impl<'a> Validator<'a> {
    pub fn new(owner: SessionScope<'a>, policy: Policy<'a>) -> Result<Self, Error> {
        if policy.internal_domains.len() > MAX_DOMAINS || policy.aliases.len() > MAX_ALIASES {
            return Err(Error::LimitExceeded);
        }
        if address_domain(policy.mailbox).is_none()
            || !policy.internal_domains.iter().all(|d| valid_domain(d))
            || policy
                .oof_template
                .is_some_and(|id| id.folder_id == 0 || id.message_id == 0 || id.guid == [0; 16])
        {
            return Err(Error::InvalidPolicy);
        }
        for (i, &(alias, target)) in policy.aliases.iter().enumerate() {
            if address_domain(alias).is_none()
                || address_domain(target).is_none()
                || policy
                    .aliases
                    .iter()
                    .take(i)
                    .any(|(a, _)| a.eq_ignore_ascii_case(alias))
            {
                return Err(Error::InvalidPolicy);
            }
        }
        Ok(Self { owner, policy })
    }

    fn check_session(&self, current: SessionScope<'_>) -> Result<(), Error> {
        if self.owner != current {
            return Err(Error::WrongSession);
        }
        Ok(())
    }

    /// PtypBoolean is exactly one byte in an MS-OXCDATA property value.
    pub fn validate_oof(
        &self,
        current: SessionScope<'_>,
        property: PropertyTag,
        value: &[u8],
    ) -> Result<bool, Error> {
        self.check_session(current)?;
        check_tag(property, PropertySet::Store.allowed())?;
        match value {
            [0] => Ok(false),
            [1] => Ok(true),
            _ => Err(Error::InvalidValue),
        }
    }

    /// Validate the complete proposed row, even when disabled. Rule IDs
    /// are store-assigned. Authorize existing IDs before merging updates.
    pub fn validate_rule(
        &self,
        current: SessionScope<'_>,
        properties: &[(PropertyTag, &[u8])],
    ) -> Result<(), Error> {
        self.check_session(current)?;
        if properties.len() > RULE_TAGS.len() {
            return Err(Error::LimitExceeded);
        }
        let tags: Vec<_> = properties.iter().map(|&(t, _)| t).collect();
        validate_tags(PropertySet::Rules, &tags)?;
        let mut bytes = 2usize; // PropertyValueCount
        let mut state = None;
        let mut actions = None;
        for &(column, value) in properties {
            bytes = bytes
                .checked_add(4)
                .and_then(|n| n.checked_add(value.len()))
                .filter(|&n| n <= MAX_PAYLOAD_BYTES)
                .ok_or(Error::LimitExceeded)?;
            match column {
                RULE_ID => return Err(Error::ReadOnly),
                RULE_NAME | RULE_PROVIDER => {
                    let mut input = Reader(value);
                    let name = input.string(MAX_NAME_BYTES)?;
                    input.finish()?;
                    if name.trim().is_empty() || name.chars().any(char::is_control) {
                        return Err(Error::InvalidName);
                    }
                }
                RULE_SEQUENCE => {
                    let priority =
                        i32::from_le_bytes(value.try_into().map_err(|_| Error::InvalidValue)?);
                    if !(0..=MAX_PRIORITY).contains(&priority) {
                        return Err(Error::InvalidPriority);
                    }
                }
                RULE_LEVEL if value == [0; 4] => {}
                RULE_USER_FLAGS if value.len() == 4 => {} // Client metadata only
                RULE_STATE => {
                    let bits =
                        u32::from_le_bytes(value.try_into().map_err(|_| Error::InvalidValue)?);
                    if bits & !(ST_ENABLED | ST_ONLY_WHEN_OOF | ST_KEEP_OOF_HIST | ST_EXIT_LEVEL)
                        != 0
                        || bits & ST_KEEP_OOF_HIST != 0 && bits & ST_ONLY_WHEN_OOF == 0
                    {
                        return Err(Error::InvalidState);
                    }
                    state = Some(bits);
                }
                RULE_PROVIDER_DATA => {
                    let mut data = Reader(value);
                    let count = data.count(8 * 1024)?;
                    data.take(count)?;
                    data.finish()?;
                }
                RULE_CONDITION | RULE_ACTIONS if value.len() > MAX_PROGRAM_BYTES => {
                    return Err(Error::LimitExceeded);
                }
                RULE_CONDITION => {
                    let mut input = Reader(value);
                    let mut remaining = MAX_CONDITION_NODES;
                    input.condition(MAX_CONDITION_DEPTH, &mut remaining)?;
                    input.finish()?;
                }
                RULE_ACTIONS => actions = Some(value),
                _ => return Err(Error::InvalidValue),
            }
        }
        if !tags.contains(&RULE_NAME) || !tags.contains(&RULE_SEQUENCE) {
            return Err(Error::MissingProperty);
        }
        self.actions(
            state.ok_or(Error::MissingProperty)?,
            actions.ok_or(Error::MissingProperty)?,
        )
    }

    fn actions(&self, state: u32, bytes: &[u8]) -> Result<(), Error> {
        let mut input = Reader(bytes);
        let count = input.count(MAX_ACTIONS)?;
        if count == 0 {
            return Err(Error::InvalidAction);
        }
        let mut destinations = Vec::new();
        for _ in 0..count {
            // ActionLength excludes its own two bytes. Never consume another
            // block to finish a truncated header, string or recipient list.
            let len = input.count(MAX_PROGRAM_BYTES)?;
            let mut block = Reader(input.take(len)?);
            let [kind] = block.array()?;
            let flavor = u32::from_le_bytes(block.array()?);
            let flags = u32::from_le_bytes(block.array()?);
            if flags != 0 {
                return Err(Error::InvalidAction);
            }
            match (kind, flavor) {
                (0x0a | 0x0b, 0) => {} // OP_DELETE, OP_MARK_AS_READ
                (0x04, 0) if count == 1 && state & OOF_REPLY_FLAGS == OOF_REPLY_FLAGS => {
                    // OP_OOF_REPLY must reference this mailbox's approved template.
                    let template = OofTemplate {
                        folder_id: u64::from_le_bytes(block.array()?),
                        message_id: u64::from_le_bytes(block.array()?),
                        guid: block.array()?,
                    };
                    if Some(template) != self.policy.oof_template {
                        return Err(Error::InvalidTemplate);
                    }
                }
                // OP_FORWARD, including preserve-sender redirects and attachments.
                (0x07, 0 | 1 | 3 | 4) => {
                    if self.policy.forwarding == Forwarding::Disabled {
                        return Err(Error::ForwardingBlocked);
                    }
                    let remaining = MAX_RECIPIENTS
                        .checked_sub(destinations.len())
                        .ok_or(Error::LimitExceeded)?;
                    let recipients = block.count(remaining)?;
                    if recipients == 0 {
                        return Err(Error::InvalidRecipient);
                    }
                    for _ in 0..recipients {
                        let address = block.recipient()?;
                        let target = self.destination(&address)?;
                        if destinations
                            .iter()
                            .any(|s: &String| s.eq_ignore_ascii_case(target))
                        {
                            return Err(Error::InvalidRecipient);
                        }
                        destinations.push(target.to_owned());
                    }
                }
                // Includes OP_DELEGATE, client-deferred actions and unknown flavors.
                _ => return Err(Error::InvalidAction),
            }
            block.finish()?;
        }
        input.finish()
    }

    fn destination<'b>(&'b self, mut address: &'b str) -> Result<&'b str, Error> {
        let mut visited = Vec::new();
        loop {
            let domain = address_domain(address).ok_or(Error::InvalidRecipient)?;
            if address.eq_ignore_ascii_case(self.policy.mailbox)
                || visited
                    .iter()
                    .any(|s: &&str| s.eq_ignore_ascii_case(address))
            {
                return Err(Error::ForwardingLoop);
            }
            if self.policy.forwarding == Forwarding::InternalOnly
                && !self
                    .policy
                    .internal_domains
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(domain))
            {
                return Err(Error::ForwardingBlocked);
            }
            let Some(&(_, target)) = self
                .policy
                .aliases
                .iter()
                .find(|(a, _)| a.eq_ignore_ascii_case(address))
            else {
                return Ok(address);
            };
            if visited.len() >= MAX_HOPS {
                return Err(Error::LimitExceeded);
            }
            visited.push(address);
            address = target;
        }
    }
}

fn valid_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn address_domain(address: &str) -> Option<&str> {
    if address.len() > 254 {
        return None;
    }
    let (local, domain) = address.split_once('@')?;
    if local.len() > 64
        || !valid_domain(domain)
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
    {
        return None;
    }
    Some(domain)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let (field, rest) = self.0.split_at_checked(len).ok_or(Error::InvalidValue)?;
        self.0 = rest;
        Ok(field)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error::InvalidValue)
    }

    fn count(&mut self, limit: usize) -> Result<usize, Error> {
        let count = usize::from(u16::from_le_bytes(self.array()?));
        if count > limit {
            return Err(Error::LimitExceeded);
        }
        Ok(count)
    }

    fn tag(&mut self) -> Result<PropertyTag, Error> {
        Ok(PropertyTag {
            property_type: u16::from_le_bytes(self.array()?),
            property_id: u16::from_le_bytes(self.array()?),
        })
    }

    fn finish(self) -> Result<(), Error> {
        if !self.0.is_empty() {
            return Err(Error::InvalidValue);
        }
        Ok(())
    }

    fn string(&mut self, max_utf8: usize) -> Result<String, Error> {
        let mut units = Vec::new();
        loop {
            let unit = u16::from_le_bytes(self.array()?);
            if unit == 0 {
                let text = String::from_utf16(&units).map_err(|_| Error::InvalidValue)?;
                if text.len() > max_utf8 {
                    return Err(Error::LimitExceeded);
                }
                return Ok(text);
            }
            if units.len() >= max_utf8.min(MAX_STRING_BYTES / 2) {
                return Err(Error::LimitExceeded);
            }
            units.push(unit);
        }
    }

    // Standard (16-bit counts) AND, OR, NOT and Exist on message columns.
    fn condition(&mut self, depth: usize, remaining: &mut usize) -> Result<(), Error> {
        let next = depth.checked_sub(1).ok_or(Error::LimitExceeded)?;
        *remaining = remaining.checked_sub(1).ok_or(Error::LimitExceeded)?;
        match self.array()? {
            [0x00 | 0x01] => {
                let count = self.count(*remaining)?;
                if count == 0 {
                    return Err(Error::InvalidCondition);
                }
                for _ in 0..count {
                    self.condition(next, remaining)?;
                }
                Ok(())
            }
            [0x02] => self.condition(next, remaining),
            [0x08] => check_tag(
                self.tag()?,
                &[
                    tag(0x001a, PTYP_STRING), // MessageClass
                    tag(0x0037, PTYP_STRING), // Subject
                    tag(0x1000, PTYP_STRING), // Body
                ],
            ),
            _ => Err(Error::InvalidCondition),
        }
    }

    fn recipient(&mut self) -> Result<String, Error> {
        if self.array()? != [0] {
            // Reserved
            return Err(Error::InvalidRecipient);
        }
        let count = self.count(RECIPIENT_TAGS.len())?;
        let mut seen = Vec::with_capacity(count);
        let mut address = None;
        for _ in 0..count {
            let column = self.tag()?;
            PropertySet::Recipient.check(column, &seen)?;
            seen.push(column);
            match column {
                ADDRESS_TYPE if self.string(4)?.eq_ignore_ascii_case("SMTP") => {}
                RECIPIENT_TYPE if matches!(u32::from_le_bytes(self.array()?), 1..=3) => {}
                EMAIL_ADDRESS | SMTP_ADDRESS => {
                    let value = self.string(254)?;
                    if address
                        .as_ref()
                        .is_some_and(|a: &String| !a.eq_ignore_ascii_case(&value))
                    {
                        return Err(Error::InvalidRecipient);
                    }
                    address = Some(value);
                }
                _ => return Err(Error::InvalidRecipient),
            }
        }
        if seen.contains(&EMAIL_ADDRESS) && !seen.contains(&ADDRESS_TYPE) {
            return Err(Error::InvalidRecipient);
        }
        address.ok_or(Error::InvalidRecipient)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapi_notification::Session;
    use crate::mapi_nspi::SessionContext;

    const MARK_READ: &[u8] = &[1, 0, 9, 0, 0x0b, 0, 0, 0, 0, 0, 0, 0, 0];
    const NAME: &[u8] = &[b'R', 0, 0, 0];

    fn scope(mailbox_id: i64, session_id: u64, directory: u8) -> SessionScope<'static> {
        SessionScope::new(
            SessionContext::new(1, "Sales", [directory; 16]).unwrap(),
            Session {
                mailbox_id,
                session_id,
            },
            "/o=Example/cn=Alice",
            [2; 16],
        )
        .unwrap()
    }

    fn owner() -> SessionScope<'static> {
        scope(1, 2, 3)
    }

    fn policy(forwarding: Forwarding) -> Policy<'static> {
        Policy {
            mailbox: "alice@example.org",
            internal_domains: &["Example.org"],
            aliases: &[
                ("Me@example.org", "ALICE@example.org"),
                ("a@example.org", "b@example.org"),
                ("b@example.org", "A@example.org"),
                ("out@example.org", "bob@example.net"),
                ("bob@example.net", "bob@example.org"),
            ],
            forwarding,
            oof_template: None,
        }
    }

    fn validator(forwarding: Forwarding) -> Validator<'static> {
        Validator::new(owner(), policy(forwarding)).unwrap()
    }

    fn rule<'a>(actions: &'a [u8], state: &'a [u8]) -> [(PropertyTag, &'a [u8]); 4] {
        [
            (RULE_ACTIONS, actions),
            (RULE_STATE, state),
            (RULE_SEQUENCE, &[0; 4]),
            (RULE_NAME, NAME),
        ]
    }

    fn check(v: &Validator<'_>, actions: &[u8]) -> Result<(), Error> {
        v.validate_rule(owner(), &rule(actions, &ST_ENABLED.to_le_bytes()))
    }

    fn unicode(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn action(kind: u8, flavor: u32, data: &[u8]) -> Vec<u8> {
        let mut bytes = vec![1, 0];
        bytes.extend(u16::try_from(data.len() + 9).unwrap().to_le_bytes());
        bytes.push(kind);
        bytes.extend(flavor.to_le_bytes());
        bytes.extend([0; 4]);
        bytes.extend(data);
        bytes
    }

    fn forward(flavor: u32, recipients: &[&str]) -> Vec<u8> {
        let mut data = u16::try_from(recipients.len())
            .unwrap()
            .to_le_bytes()
            .to_vec();
        for address in recipients {
            data.extend([0, 1, 0, 0x1f, 0, 0xfe, 0x39]);
            data.extend(unicode(address));
        }
        action(7, flavor, &data)
    }

    #[test]
    fn exact_tags_only_in_their_object_set() {
        for (set, tags) in [
            (PropertySet::Rules, RULE_TAGS),
            (PropertySet::Store, &[OUT_OF_OFFICE_STATE][..]),
            (PropertySet::Recipient, RECIPIENT_TAGS),
        ] {
            assert_eq!(validate_tags(set, tags), Ok(()));
            for &column in tags {
                for ty in [0, 0x000a, 0x001e, column.property_type | 0x1000] {
                    assert_eq!(
                        validate_tags(set, &[tag(column.property_id, ty)]),
                        Err(Error::WrongType)
                    );
                }
            }
        }
        assert_eq!(
            validate_tags(PropertySet::Rules, &[OUT_OF_OFFICE_STATE]),
            Err(Error::UnknownProperty)
        );
        assert_eq!(
            validate_tags(PropertySet::Rules, &[RULE_NAME; 2]),
            Err(Error::DuplicateProperty)
        );
        let v = validator(Forwarding::Disabled);
        for column in [tag(0x6680, PTYP_BINARY), tag(0x6680, PTYP_STRING)] {
            let mut row = rule(MARK_READ, &[0; 4]);
            row[0].0 = column;
            assert_eq!(v.validate_rule(owner(), &row), Err(Error::WrongType));
        }
    }

    #[test]
    fn store_boolean_and_both_operations_bind_to_full_session() {
        let v = validator(Forwarding::Disabled);
        let oof = tag(0x661d, 0x000b);
        assert_eq!(v.validate_oof(owner(), oof, &[1]), Ok(true));
        assert_eq!(v.validate_oof(owner(), oof, &[0]), Ok(false));
        for bytes in [&[][..], &[2], &[1, 0]] {
            assert_eq!(
                v.validate_oof(owner(), oof, bytes),
                Err(Error::InvalidValue)
            );
        }
        assert_eq!(
            v.validate_oof(owner(), tag(0x661d, 3), &[1]),
            Err(Error::WrongType)
        );
        for other in [scope(2, 2, 3), scope(1, 1, 3), scope(1, 2, 4)] {
            assert_eq!(v.validate_oof(other, oof, &[1]), Err(Error::WrongSession));
            assert_eq!(
                v.validate_rule(other, &rule(MARK_READ, &[0; 4])),
                Err(Error::WrongSession)
            );
        }
    }

    #[test]
    fn full_rows_require_unique_writable_fields_and_safe_state() {
        let v = validator(Forwarding::Disabled);
        let row = rule(MARK_READ, &[0; 4]);
        assert_eq!(v.validate_rule(owner(), &row), Ok(()));
        for i in 0..row.len() {
            let mut partial = row.to_vec();
            partial.remove(i);
            assert_eq!(
                v.validate_rule(owner(), &partial),
                Err(Error::MissingProperty)
            );
            let mut duplicate = row.to_vec();
            duplicate.push(row[i]);
            assert_eq!(
                v.validate_rule(owner(), &duplicate),
                Err(Error::DuplicateProperty)
            );
        }
        for bits in [2, ST_KEEP_OOF_HIST, 0x8000_0001, u32::MAX] {
            assert_eq!(
                v.validate_rule(owner(), &rule(MARK_READ, &bits.to_le_bytes())),
                Err(Error::InvalidState)
            );
        }
        let mut with_id = row.to_vec();
        with_id.push((RULE_ID, &[1; 8]));
        assert_eq!(v.validate_rule(owner(), &with_id), Err(Error::ReadOnly));
    }

    #[test]
    fn priority_and_decoded_name_bytes_are_inclusive() {
        let v = validator(Forwarding::Disabled);
        let validate = |priority: i32, name: &[u8]| {
            let priority = priority.to_le_bytes();
            let mut row = rule(MARK_READ, &[0; 4]);
            row[2].1 = &priority;
            row[3].1 = name;
            v.validate_rule(owner(), &row)
        };
        for number in [0, 100] {
            assert_eq!(validate(number, &unicode(&"é".repeat(100))), Ok(()));
        }
        for number in [-1, 101, i32::MAX] {
            assert_eq!(validate(number, NAME), Err(Error::InvalidPriority));
        }
        assert_eq!(
            validate(1, &unicode(&"é".repeat(101))),
            Err(Error::LimitExceeded)
        );
        for name in ["", " \t", "a\nb", "a\0b"] {
            assert!(validate(1, &unicode(name)).is_err());
        }
        for bytes in [&[0, 0xd8, 0, 0][..], &[1, 0], &[1]] {
            assert_eq!(validate(1, bytes), Err(Error::InvalidValue));
        }
    }

    #[test]
    fn bounded_programs_condition_depth_and_binary_lengths() {
        let v = validator(Forwarding::Disabled);
        let extra = |column, data: &[u8]| {
            let mut row = rule(MARK_READ, &[0; 4]).to_vec();
            row.push((column, data));
            v.validate_rule(owner(), &row)
        };
        let mut condition = vec![2; 7];
        condition.extend([8, 0x1f, 0, 0x37, 0]);
        assert_eq!(extra(RULE_CONDITION, &condition), Ok(()));
        condition.insert(0, 2);
        assert_eq!(extra(RULE_CONDITION, &condition), Err(Error::LimitExceeded));
        let mut wide = vec![0, 2, 0]; // AND of two OR groups
        for _ in 0..2 {
            wide.extend([1, 9, 0]);
            wide.extend([8, 0x1f, 0, 0x37, 0].repeat(9));
        }
        assert_eq!(extra(RULE_CONDITION, &wide), Err(Error::LimitExceeded));
        assert_eq!(
            extra(RULE_CONDITION, &[8, 3, 0, 0x37, 0]),
            Err(Error::WrongType)
        );
        assert_eq!(
            extra(RULE_CONDITION, &[0; MAX_PROGRAM_BYTES + 1]),
            Err(Error::LimitExceeded)
        );
        assert_eq!(extra(RULE_PROVIDER_DATA, &[1, 0, 5]), Ok(()));
        assert_eq!(extra(RULE_PROVIDER_DATA, &[1, 0]), Err(Error::InvalidValue));
        assert_eq!(
            extra(RULE_PROVIDER_DATA, &[0, 0, 5]),
            Err(Error::InvalidValue)
        );
        assert_eq!(
            check(&v, &[0; MAX_PROGRAM_BYTES + 1]),
            Err(Error::LimitExceeded)
        );
        assert_eq!(
            check(&v, &[0; MAX_PAYLOAD_BYTES]),
            Err(Error::LimitExceeded)
        );
    }

    #[test]
    fn reject_truncation_trailing_data_and_unsupported_actions() {
        let v = validator(Forwarding::InternalOnly);
        let mut good = forward(0, &["bob@example.org"]);
        assert_eq!(check(&v, &good), Ok(()));
        for end in 0..good.len() {
            assert!(check(&v, &good[..end]).is_err());
        }
        good.push(0);
        assert!(check(&v, &good).is_err());
        for kind in [0, 3, 5, 6, 8, 9, 0xff] {
            assert_eq!(check(&v, &action(kind, 0, &[])), Err(Error::InvalidAction));
        }
        assert_eq!(check(&v, &action(0x0a, 0, &[])), Ok(()));
        for (offset, value) in [(0, 0), (0, 21), (2, 8), (2, 10), (5, 1), (9, 1)] {
            let mut bad = MARK_READ.to_vec();
            bad[offset] = value;
            assert!(check(&v, &bad).is_err());
        }
        assert!(check(&v, &forward(8, &["bob@example.org"])).is_err());
        assert!(check(&v, &forward(0, &[])).is_err());
        assert_eq!(
            check(&v, &forward(0, &["a@example.org"; 21])),
            Err(Error::LimitExceeded)
        );
    }

    #[test]
    fn action_boundaries_cannot_hide_a_second_destination() {
        let v = validator(Forwarding::InternalOnly);
        let mut actions = MARK_READ.to_vec();
        actions[0] = 2;
        actions.extend(&forward(0, &["outside@example.net"])[2..]);
        assert_eq!(check(&v, &actions), Err(Error::ForwardingBlocked));
        actions[2] = 10;
        assert_eq!(check(&v, &actions), Err(Error::InvalidValue));

        let mut repeated = forward(0, &["bob@example.org"]);
        repeated[0] = 2;
        repeated.extend(&forward(4, &["BOB@example.org"])[2..]);
        assert_eq!(check(&v, &repeated), Err(Error::InvalidRecipient));
    }

    #[test]
    fn reject_ambiguous_or_oversize_directory_snapshots() {
        let mut p = policy(Forwarding::InternalOnly);
        p.aliases = &[
            ("bob@example.org", "one@example.org"),
            ("BOB@example.org", "two@example.org"),
        ];
        assert!(matches!(
            Validator::new(owner(), p),
            Err(Error::InvalidPolicy)
        ));
        let mut p = policy(Forwarding::InternalOnly);
        p.internal_domains = &["*.example.org"];
        assert!(matches!(
            Validator::new(owner(), p),
            Err(Error::InvalidPolicy)
        ));
        let mut p = policy(Forwarding::InternalOnly);
        p.aliases = &[("a@example.org", "b@example.org"); MAX_ALIASES + 1];
        assert!(matches!(
            Validator::new(owner(), p),
            Err(Error::LimitExceeded)
        ));
    }

    #[test]
    fn lock_covers_each_flavor_recipient_and_alias_hop_even_when_disabled() {
        let locked = validator(Forwarding::InternalOnly);
        let open = validator(Forwarding::AllowExternal);
        let local = forward(0, &["Bob@EXAMPLE.ORG"]);
        assert_eq!(check(&locked, &local), Ok(()));
        assert_eq!(
            check(&validator(Forwarding::default()), &local),
            Err(Error::ForwardingBlocked)
        );
        for flavor in [0, 1, 3, 4] {
            for to in [
                "user@example.org.evil",
                "out@example.org",
                "bob@example.net",
            ] {
                let actions = forward(flavor, &["one@example.org", to]);
                assert_eq!(check(&locked, &actions), Err(Error::ForwardingBlocked));
                assert_eq!(
                    locked.validate_rule(owner(), &rule(&actions, &[0; 4])),
                    Err(Error::ForwardingBlocked)
                );
                assert_eq!(check(&open, &actions), Ok(()));
            }
        }
    }

    #[test]
    fn loops_and_ambiguous_recipients_fail_even_with_external_permission() {
        let v = validator(Forwarding::AllowExternal);
        for to in ["ALICE@EXAMPLE.ORG", "me@example.org", "A@example.org"] {
            assert_eq!(check(&v, &forward(0, &[to])), Err(Error::ForwardingLoop));
        }
        for to in [
            "",
            "a@@example.org",
            "a..b@example.org",
            "a@-org",
            "a@b\r\n",
            "a@b,c@d",
        ] {
            assert_eq!(check(&v, &forward(0, &[to])), Err(Error::InvalidRecipient));
        }
        assert_eq!(
            check(&v, &forward(0, &["OUT@example.org", "bob@example.org"])),
            Err(Error::InvalidRecipient)
        );
        let mut data = vec![1, 0, 0, 3, 0, 0x1f, 0, 2, 0x30];
        data.extend(unicode("SMTP"));
        data.extend([0x1f, 0, 3, 0x30]);
        data.extend(unicode("user@example.org"));
        data.extend([0x1f, 0, 0xfe, 0x39]);
        data.extend(unicode("other@example.org"));
        assert_eq!(
            check(&v, &action(7, 0, &data)),
            Err(Error::InvalidRecipient)
        );
        data[5] = 0x1e;
        assert_eq!(check(&v, &action(7, 0, &data)), Err(Error::WrongType));
    }

    #[test]
    fn oof_reply_requires_oof_state_history_and_the_authorized_template() {
        let mut p = policy(Forwarding::Disabled);
        p.oof_template = Some(OofTemplate {
            folder_id: 1,
            message_id: 2,
            guid: [3; 16],
        });
        let v = Validator::new(owner(), p).unwrap();
        let mut template = 1u64.to_le_bytes().to_vec();
        template.extend(2u64.to_le_bytes());
        template.extend([3; 16]);
        let flags = (ST_ENABLED | ST_ONLY_WHEN_OOF | ST_KEEP_OOF_HIST).to_le_bytes();
        let actions = action(4, 0, &template);
        assert_eq!(v.validate_rule(owner(), &rule(&actions, &flags)), Ok(()));
        assert_eq!(check(&v, &actions), Err(Error::InvalidAction));
        for state in [ST_ONLY_WHEN_OOF, ST_ENABLED | ST_ONLY_WHEN_OOF] {
            assert_eq!(
                v.validate_rule(owner(), &rule(&actions, &state.to_le_bytes())),
                Err(Error::InvalidAction)
            );
        }
        template[8] = 5;
        assert_eq!(
            v.validate_rule(owner(), &rule(&action(4, 0, &template), &flags)),
            Err(Error::InvalidTemplate)
        );
    }
}
