//! Strict MS-ASPROV password-enabled profile for ActiveSync 12.1 and later.
//! The codec handles exactly one EASProvisionDoc WBXML element inside Data.
//! The enclosing Provision message selects code page 0x0e and owns framing.
//! OS and application restrictions are server policy and never go on the wire.
//! Evaluation is side-effect free. Only trusted evidence may inform a wipe.
//!
//! This profile requires 4–16 characters, 1–730 days to expiry, 4–16 failed
//! attempts and a lock timeout of 1–3600 seconds. Each software allowlist
//! admits 1–32 identifiers with at most 32 exact versions per identifier.
//! A decode error must deny access. Never fall back to a weaker document.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

const CONTENT: u8 = 0x40;
const DOCUMENT: u8 = CONTENT | 0x0d;
const END: u8 = 0x01;
const STR_I: u8 = 0x03;
const MAX_DOCUMENT_BYTES: usize = 128;
const MAX_RULES: usize = 32;
const MAX_VERSIONS: usize = 32;

/// MS-ASWBXML Provision code page tokens, without the content bit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Field {
    DevicePasswordEnabled = 0x0e,
    AlphanumericDevicePasswordRequired = 0x0f,
    MinDevicePasswordLength = 0x14,
    MaxInactivityTimeDeviceLock = 0x15,
    MaxDevicePasswordFailedAttempts = 0x16,
    AllowSimpleDevicePassword = 0x18,
    DevicePasswordExpiration = 0x19,
    RequireDeviceEncryption = 0x1d,
    MinDevicePasswordComplexCharacters = 0x20,
}

use Field::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyError {
    TooLarge,
    MalformedDocument,
    UnsupportedToken(u8),
    DuplicateToken(u8),
    Missing(Field),
    InvalidValue(Field),
    InvalidAllowlist(SoftwareKind),
    InvalidFloor(SoftwareKind),
    InvalidVersionList(SoftwareKind),
}

/// All limits are explicit. Disabled passwords, unlimited retries and
/// non-expiring passwords are outside this provisioning profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProvisionDoc {
    pub min_pin_length: u32,
    pub allow_simple_pin: bool,
    /// Some requires letters and digits plus a minimum of 1–4 character
    /// groups. None permits numeric PINs.
    pub alphanumeric_min_groups: Option<u32>,
    pub pin_expiration_days: u32,
    pub max_failed_attempts: u32,
    pub require_device_encryption: bool,
    pub max_inactivity_seconds: u32,
}

impl ProvisionDoc {
    pub fn validate(&self) -> Result<(), PolicyError> {
        for (field, value, bounds) in [
            (MinDevicePasswordLength, self.min_pin_length, 4..=16),
            (DevicePasswordExpiration, self.pin_expiration_days, 1..=730),
            (
                MaxDevicePasswordFailedAttempts,
                self.max_failed_attempts,
                4..=16,
            ),
            (
                MaxInactivityTimeDeviceLock,
                self.max_inactivity_seconds,
                1..=3600,
            ),
        ] {
            if !bounds.contains(&value) {
                return Err(PolicyError::InvalidValue(field));
            }
        }
        if self
            .alphanumeric_min_groups
            .is_some_and(|n| !(1..=4).contains(&n))
        {
            return Err(PolicyError::InvalidValue(
                MinDevicePasswordComplexCharacters,
            ));
        }
        Ok(())
    }

    /// Canonical tag order and inline decimal strings.
    pub fn encode(&self) -> Result<Vec<u8>, PolicyError> {
        self.validate()?;
        let mut out = vec![DOCUMENT];
        let mut put = |field: Field, value: u32| {
            out.extend([CONTENT | field as u8, STR_I]);
            out.extend(value.to_string().bytes());
            out.extend([0, END]);
        };
        put(DevicePasswordEnabled, 1);
        put(
            AlphanumericDevicePasswordRequired,
            self.alphanumeric_min_groups.is_some().into(),
        );
        put(MinDevicePasswordLength, self.min_pin_length);
        put(MaxInactivityTimeDeviceLock, self.max_inactivity_seconds);
        put(MaxDevicePasswordFailedAttempts, self.max_failed_attempts);
        put(AllowSimpleDevicePassword, self.allow_simple_pin.into());
        put(DevicePasswordExpiration, self.pin_expiration_days);
        put(
            RequireDeviceEncryption,
            self.require_device_encryption.into(),
        );
        if let Some(groups) = self.alphanumeric_min_groups {
            put(MinDevicePasswordComplexCharacters, groups);
        }
        out.push(END);
        Ok(out)
    }

    /// Accept fields in any order. Reject unsupported controls, duplicate
    /// fields, nested elements, noncanonical numbers and trailing input.
    pub fn decode(input: &[u8]) -> Result<Self, PolicyError> {
        use PolicyError::MalformedDocument;
        if input.len() > MAX_DOCUMENT_BYTES {
            return Err(PolicyError::TooLarge);
        }
        let [DOCUMENT, body @ .., END] = input else {
            return Err(MalformedDocument);
        };
        // In this flat numeric profile END cannot occur inside a value.
        let mut fields = BTreeMap::new();
        for element in body.split_inclusive(|byte| *byte == END) {
            let [token, STR_I, digits @ .., 0, END] = element else {
                return Err(MalformedDocument);
            };
            if token & 0xc0 != CONTENT
                || (digits.len() > 1 && digits.starts_with(b"0"))
                || !digits.iter().all(u8::is_ascii_digit)
            {
                return Err(MalformedDocument);
            }
            let value = std::str::from_utf8(digits)
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
                .ok_or(MalformedDocument)?;
            let tag = token & !CONTENT;
            if fields.insert(tag, value).is_some() {
                return Err(PolicyError::DuplicateToken(tag));
            }
        }
        let mut take = |field: Field| {
            fields
                .remove(&(field as u8))
                .ok_or(PolicyError::Missing(field))
        };
        let mut boolean = |field| match take(field)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(PolicyError::InvalidValue(field)),
        };
        if !boolean(DevicePasswordEnabled)? {
            return Err(PolicyError::InvalidValue(DevicePasswordEnabled));
        }
        let alpha = boolean(AlphanumericDevicePasswordRequired)?;
        let doc = Self {
            allow_simple_pin: boolean(AllowSimpleDevicePassword)?,
            require_device_encryption: boolean(RequireDeviceEncryption)?,
            min_pin_length: take(MinDevicePasswordLength)?,
            alphanumeric_min_groups: alpha
                .then(|| take(MinDevicePasswordComplexCharacters))
                .transpose()?,
            pin_expiration_days: take(DevicePasswordExpiration)?,
            max_failed_attempts: take(MaxDevicePasswordFailedAttempts)?,
            max_inactivity_seconds: take(MaxInactivityTimeDeviceLock)?,
        };
        if let Some((&tag, _)) = fields.first_key_value() {
            return Err(PolicyError::UnsupportedToken(tag));
        }
        doc.validate()?;
        Ok(doc)
    }
}

/// Matches the device domain's numeric comparison. Missing trailing parts
/// are zero and decimal padding does not change the value.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Version(pub [u32; 4]);

impl Version {
    pub fn parse(text: &str) -> Option<Self> {
        if text.len() > 43 {
            return None;
        }
        let mut parts = [0; 4];
        for (index, part) in text.split('.').enumerate() {
            if !(1..=10).contains(&part.len()) || !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            *parts.get_mut(index)? = part.parse().ok()?;
        }
        Some(Self(parts))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SoftwareKind {
    Os,
    App,
}

/// Exact, case-sensitive identifier and an inclusive version floor.
/// Optional version pins further restrict the versions admitted by the floor.
#[derive(Clone, Copy, Debug)]
pub struct VersionRule<'a> {
    pub id: &'a str,
    pub minimum: Version,
    pub allowed_versions: Option<&'a [Version]>,
}

fn valid_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn validate_rules(kind: SoftwareKind, rules: &[VersionRule<'_>]) -> Result<(), PolicyError> {
    if !(1..=MAX_RULES).contains(&rules.len()) {
        return Err(PolicyError::InvalidAllowlist(kind));
    }
    let mut ids = BTreeSet::new();
    for rule in rules {
        if !valid_id(rule.id) || !ids.insert(rule.id) {
            return Err(PolicyError::InvalidAllowlist(kind));
        }
        if rule.minimum == Version([0; 4]) {
            return Err(PolicyError::InvalidFloor(kind));
        }
        if let Some(versions) = rule.allowed_versions {
            let mut seen = BTreeSet::new();
            if !(1..=MAX_VERSIONS).contains(&versions.len())
                || versions
                    .iter()
                    .any(|v| *v < rule.minimum || !seen.insert(v))
            {
                return Err(PolicyError::InvalidVersionList(kind));
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
pub struct Software<'a> {
    pub id: &'a str,
    pub version: &'a str,
}

/// Trusted PIN metadata only. Character groups are lower case, upper case,
/// digits and symbols. Alphanumeric indicates both a letter and a digit.
#[derive(Clone, Copy, Debug)]
pub struct PinEvidence {
    pub length: u32,
    pub simple: bool,
    pub alphanumeric: bool,
    pub character_groups: u32,
    pub age_days: u32,
}

/// Canonical identifiers from the authenticated enrollment. A request's
/// DeviceId or User parameter alone cannot establish a partnership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Partnership<'a> {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub device_id: &'a str,
}

impl Partnership<'_> {
    pub(crate) fn valid(self) -> bool {
        self.tenant_id > 0 && self.mailbox_id > 0 && valid_id(self.device_id)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct DeviceState<'a> {
    pub pin: Option<PinEvidence>,
    /// Consecutive failures from a trusted counter, never a request parameter.
    pub failed_attempts: Option<u32>,
    pub encrypted: Option<bool>,
    /// Zero means disabled. None means the setting is unknown.
    pub inactivity_lock_seconds: Option<u32>,
    pub os: Software<'a>,
    pub app: Software<'a>,
}

/// In increasing order of precedence. No disposition executes a command.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Disposition {
    Allow,
    Quarantine,
    Block,
    RemoteWipe,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    InvalidPolicy(PolicyError),
    PinMissing,
    InvalidPinEvidence,
    PinTooShort,
    SimplePin,
    AlphanumericRequired,
    TooFewCharacterGroups,
    PinExpired,
    FailedAttemptsUnknown,
    FailedAttemptsLimitReached,
    EncryptionUnknown,
    EncryptionRequired,
    LockUnknown,
    LockDisabled,
    LockTimeoutTooLong,
    InvalidIdentifier(SoftwareKind),
    IdentifierNotAllowed(SoftwareKind),
    InvalidVersion(SoftwareKind),
    BelowVersionFloor(SoftwareKind),
    VersionNotAllowed(SoftwareKind),
}

impl Reason {
    fn disposition(self) -> Disposition {
        use Reason::*;
        match self {
            FailedAttemptsLimitReached => Disposition::RemoteWipe,
            PinMissing
            | PinTooShort
            | SimplePin
            | AlphanumericRequired
            | TooFewCharacterGroups
            | PinExpired
            | LockDisabled
            | LockTimeoutTooLong => Disposition::Quarantine,
            _ => Disposition::Block,
        }
    }
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct Decision {
    pub disposition: Disposition,
    pub reasons: Vec<Reason>,
}

#[derive(Clone, Copy, Debug)]
pub struct DevicePolicy<'a> {
    pub provision: ProvisionDoc,
    pub operating_systems: &'a [VersionRule<'a>],
    pub applications: &'a [VersionRule<'a>],
}

impl DevicePolicy<'_> {
    pub fn validate(&self) -> Result<(), PolicyError> {
        self.provision.validate()?;
        validate_rules(SoftwareKind::Os, self.operating_systems)?;
        validate_rules(SoftwareKind::App, self.applications)
    }

    /// Invalid policy always blocks, even if its retry limit would trigger a
    /// wipe. For valid policy, collect every applicable reason in stable order.
    /// A trusted retry count at or above the limit takes precedence. PIN and
    /// lock violations quarantine the device. Missing telemetry, inconsistent
    /// metadata, encryption failures and software violations block access.
    pub fn evaluate(&self, device: &DeviceState<'_>) -> Decision {
        use Reason::*;
        if let Err(error) = self.validate() {
            return Decision {
                disposition: Disposition::Block,
                reasons: vec![InvalidPolicy(error)],
            };
        }
        let doc = self.provision;
        let mut reasons = Vec::new();
        if let Some(pin) = device.pin {
            if !(1..=4).contains(&pin.character_groups)
                || pin.character_groups > pin.length
                || (pin.alphanumeric && pin.character_groups < 2)
                || (!pin.alphanumeric && pin.character_groups == 4)
            {
                reasons.push(InvalidPinEvidence);
            }
            if pin.length < doc.min_pin_length {
                reasons.push(PinTooShort);
            }
            if !doc.allow_simple_pin && pin.simple {
                reasons.push(SimplePin);
            }
            if let Some(groups) = doc.alphanumeric_min_groups {
                if !pin.alphanumeric {
                    reasons.push(AlphanumericRequired);
                }
                if pin.character_groups < groups {
                    reasons.push(TooFewCharacterGroups);
                }
            }
            if pin.age_days >= doc.pin_expiration_days {
                reasons.push(PinExpired);
            }
        } else {
            reasons.push(PinMissing);
        }
        match device.failed_attempts {
            None => reasons.push(FailedAttemptsUnknown),
            Some(n) if n >= doc.max_failed_attempts => reasons.push(FailedAttemptsLimitReached),
            Some(_) => {}
        }
        if doc.require_device_encryption {
            match device.encrypted {
                None => reasons.push(EncryptionUnknown),
                Some(false) => reasons.push(EncryptionRequired),
                Some(true) => {}
            }
        }
        match device.inactivity_lock_seconds {
            None => reasons.push(LockUnknown),
            Some(0) => reasons.push(LockDisabled),
            Some(n) if n > doc.max_inactivity_seconds => reasons.push(LockTimeoutTooLong),
            Some(_) => {}
        }
        check_software(
            SoftwareKind::Os,
            self.operating_systems,
            device.os,
            &mut reasons,
        );
        check_software(
            SoftwareKind::App,
            self.applications,
            device.app,
            &mut reasons,
        );
        let disposition = reasons
            .iter()
            .map(|r| r.disposition())
            .max()
            .unwrap_or(Disposition::Allow);
        Decision {
            disposition,
            reasons,
        }
    }
}

fn check_software(
    kind: SoftwareKind,
    rules: &[VersionRule<'_>],
    software: Software<'_>,
    reasons: &mut Vec<Reason>,
) {
    use Reason::*;
    let rule = if valid_id(software.id) {
        let found = rules.iter().find(|r| r.id == software.id);
        if found.is_none() {
            reasons.push(IdentifierNotAllowed(kind));
        }
        found
    } else {
        reasons.push(InvalidIdentifier(kind));
        None
    };
    let Some(version) = Version::parse(software.version) else {
        reasons.push(InvalidVersion(kind));
        return;
    };
    if let Some(rule) = rule {
        if version < rule.minimum {
            reasons.push(BelowVersionFloor(kind));
        }
        if rule
            .allowed_versions
            .is_some_and(|versions| !versions.contains(&version))
        {
            reasons.push(VersionNotAllowed(kind));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Disposition::*;
    use Reason::*;
    use SoftwareKind::*;

    const DOC: ProvisionDoc = ProvisionDoc {
        min_pin_length: 6,
        allow_simple_pin: false,
        alphanumeric_min_groups: Some(3),
        pin_expiration_days: 90,
        max_failed_attempts: 10,
        require_device_encryption: true,
        max_inactivity_seconds: 300,
    };
    // Provision page, EASProvisionDoc, nine inline values and END.
    const WIRE: &[u8] = b"\x4d\x4e\x031\0\x01\x4f\x031\0\x01\x54\x036\0\x01\
        \x55\x03300\0\x01\x56\x0310\0\x01\x58\x030\0\x01\x59\x0390\0\x01\
        \x5d\x031\0\x01\x60\x033\0\x01\x01";
    const OS: VersionRule<'static> = VersionRule {
        id: "ios",
        minimum: Version([16, 10, 0, 0]),
        allowed_versions: None,
    };
    const APP: VersionRule<'static> = VersionRule {
        id: "mail",
        minimum: Version([1, 2, 0, 0]),
        allowed_versions: Some(&[Version([1, 2, 0, 0]), Version([2, 0, 0, 0])]),
    };
    const POLICY: DevicePolicy<'static> = DevicePolicy {
        provision: DOC,
        operating_systems: &[OS],
        applications: &[APP],
    };
    const PIN: PinEvidence = PinEvidence {
        length: 6,
        simple: false,
        alphanumeric: true,
        character_groups: 3,
        age_days: 89,
    };
    const DEVICE: DeviceState<'static> = DeviceState {
        pin: Some(PIN),
        failed_attempts: Some(9),
        encrypted: Some(true),
        inactivity_lock_seconds: Some(300),
        os: Software {
            id: "ios",
            version: "16.10",
        },
        app: Software {
            id: "mail",
            version: "01.2.0",
        },
    };

    #[test]
    fn provision_wire_vector_and_round_trip() {
        assert_eq!(DOC.encode().as_deref(), Ok(WIRE));
        assert_eq!(ProvisionDoc::decode(WIRE), Ok(DOC));
        let mut reordered = WIRE.to_vec();
        reordered[1..11].rotate_left(5);
        assert_eq!(ProvisionDoc::decode(&reordered), Ok(DOC));

        let numeric = ProvisionDoc {
            alphanumeric_min_groups: None,
            allow_simple_pin: true,
            require_device_encryption: false,
            ..DOC
        };
        assert_eq!(
            numeric.encode().and_then(|v| ProvisionDoc::decode(&v)),
            Ok(numeric)
        );
        let device = DeviceState {
            pin: Some(PinEvidence {
                simple: true,
                alphanumeric: false,
                character_groups: 1,
                ..PIN
            }),
            encrypted: None,
            ..DEVICE
        };
        let policy = DevicePolicy {
            provision: numeric,
            ..POLICY
        };
        assert_eq!(policy.evaluate(&device).disposition, Allow);
    }

    #[test]
    fn requires_one_complete_bounded_document() {
        for end in 0..WIRE.len() {
            assert!(ProvisionDoc::decode(&WIRE[..end]).is_err());
        }
        assert_eq!(
            ProvisionDoc::decode(&[0; MAX_DOCUMENT_BYTES + 1]),
            Err(PolicyError::TooLarge)
        );
        for extra in [&[END][..], WIRE, &[0]] {
            assert!(ProvisionDoc::decode(&[WIRE, extra].concat()).is_err());
        }
        for invalid in ["", "0", "1", "06", "17", "+6", "-6", " 6", "4294967302"] {
            let bytes = [&WIRE[..13], invalid.as_bytes(), &WIRE[14..]].concat();
            assert!(ProvisionDoc::decode(&bytes).is_err(), "{invalid}");
        }
        for (index, byte) in [
            (0, 0x0d),
            (1, 0xce),
            (2, 0x83),
            (3, b'0'),
            (8, b'2'),
            (8, b'0'),
            (13, 0xff),
            (15, 0x4d),
        ] {
            let mut bad = WIRE.to_vec();
            bad[index] = byte;
            assert!(ProvisionDoc::decode(&bad).is_err());
        }
    }

    #[test]
    fn single_byte_changes_cannot_silently_drop_or_coerce_a_field() {
        let mut input = WIRE.to_vec();
        for (index, &original) in WIRE.iter().enumerate() {
            for byte in u8::MIN..=u8::MAX {
                input[index] = byte;
                if let Ok(doc) = ProvisionDoc::decode(&input) {
                    assert_eq!(doc.encode().as_deref(), Ok(input.as_slice()));
                }
            }
            input[index] = original;
        }
    }

    #[test]
    fn cannot_ignore_or_replace_controls() {
        let duplicate = [&WIRE[..6], &WIRE[1..]].concat();
        assert_eq!(
            ProvisionDoc::decode(&duplicate),
            Err(PolicyError::DuplicateToken(0x0e))
        );
        let missing = [&WIRE[..11], &WIRE[16..]].concat();
        assert_eq!(
            ProvisionDoc::decode(&missing),
            Err(PolicyError::Missing(MinDevicePasswordLength))
        );
        // RequireStorageCardEncryption cannot substitute for device encryption.
        let mut wrong = WIRE.to_vec();
        let index = wrong.len() - 11;
        wrong[index] = 0x50;
        assert_eq!(
            ProvisionDoc::decode(&wrong),
            Err(PolicyError::Missing(RequireDeviceEncryption))
        );
        let unknown = [&WIRE[..1], b"\x50\x031\0\x01", &WIRE[1..]].concat();
        assert_eq!(
            ProvisionDoc::decode(&unknown),
            Err(PolicyError::UnsupportedToken(0x10))
        );
    }

    #[test]
    fn validates_each_limit_before_encoding_or_considering_wipe() {
        for (field, low, high) in [
            (MinDevicePasswordLength, 4, 16),
            (MaxInactivityTimeDeviceLock, 1, 3600),
            (MaxDevicePasswordFailedAttempts, 4, 16),
            (DevicePasswordExpiration, 1, 730),
            (MinDevicePasswordComplexCharacters, 1, 4),
        ] {
            for n in [0, low - 1, low, high, high + 1, u32::MAX] {
                let mut policy = POLICY;
                let doc = &mut policy.provision;
                match field {
                    MinDevicePasswordLength => doc.min_pin_length = n,
                    MaxInactivityTimeDeviceLock => doc.max_inactivity_seconds = n,
                    MaxDevicePasswordFailedAttempts => doc.max_failed_attempts = n,
                    DevicePasswordExpiration => doc.pin_expiration_days = n,
                    MinDevicePasswordComplexCharacters => doc.alphanumeric_min_groups = Some(n),
                    _ => unreachable!(),
                }
                if (low..=high).contains(&n) {
                    assert_eq!(
                        doc.encode().and_then(|v| ProvisionDoc::decode(&v)),
                        Ok(*doc)
                    );
                } else {
                    let error = PolicyError::InvalidValue(field);
                    assert_eq!(doc.encode(), Err(error));
                    let decision = policy.evaluate(&DeviceState {
                        failed_attempts: Some(100),
                        ..DEVICE
                    });
                    assert_eq!(decision.disposition, Block);
                    assert_eq!(decision.reasons, [InvalidPolicy(error)]);
                }
            }
        }
    }

    #[test]
    fn exact_thresholds_and_all_remediable_failures() {
        assert_eq!(
            POLICY.evaluate(&DEVICE),
            Decision {
                disposition: Allow,
                reasons: vec![]
            }
        );
        let device = DeviceState {
            pin: Some(PinEvidence {
                length: 5,
                simple: true,
                alphanumeric: false,
                character_groups: 1,
                age_days: 90,
            }),
            inactivity_lock_seconds: Some(301),
            ..DEVICE
        };
        let decision = POLICY.evaluate(&device);
        assert_eq!(decision.disposition, Quarantine);
        assert_eq!(
            decision.reasons,
            [
                PinTooShort,
                SimplePin,
                AlphanumericRequired,
                TooFewCharacterGroups,
                PinExpired,
                LockTimeoutTooLong
            ]
        );
    }

    #[test]
    fn wipe_outranks_block_and_quarantine_without_losing_reasons() {
        let mut device = DeviceState {
            pin: None,
            encrypted: Some(false),
            inactivity_lock_seconds: Some(0),
            ..DEVICE
        };
        let decision = POLICY.evaluate(&device);
        assert_eq!(decision.disposition, Block);
        assert_eq!(
            decision.reasons,
            [PinMissing, EncryptionRequired, LockDisabled]
        );
        for attempts in [10, 11, u32::MAX] {
            device.failed_attempts = Some(attempts);
            let decision = POLICY.evaluate(&device);
            assert_eq!(decision.disposition, RemoteWipe);
            assert_eq!(
                decision.reasons,
                [
                    PinMissing,
                    FailedAttemptsLimitReached,
                    EncryptionRequired,
                    LockDisabled
                ]
            );
        }
    }

    #[test]
    fn missing_or_inconsistent_evidence_cannot_allow_or_request_wipe() {
        let device = DeviceState {
            pin: Some(PinEvidence {
                character_groups: 5,
                ..PIN
            }),
            failed_attempts: None,
            encrypted: None,
            inactivity_lock_seconds: None,
            ..DEVICE
        };
        let decision = POLICY.evaluate(&device);
        assert_eq!(decision.disposition, Block);
        assert_eq!(
            decision.reasons,
            [
                InvalidPinEvidence,
                FailedAttemptsUnknown,
                EncryptionUnknown,
                LockUnknown
            ]
        );
    }

    #[test]
    fn floors_are_numeric_and_version_pins_are_exact() {
        let mut device = DEVICE;
        device.os.version = "16.9.99";
        device.app.version = "1.1";
        let decision = POLICY.evaluate(&device);
        assert_eq!(decision.disposition, Block);
        assert_eq!(
            decision.reasons,
            [
                BelowVersionFloor(Os),
                BelowVersionFloor(App),
                VersionNotAllowed(App)
            ]
        );
        device.os.version = "17";
        device.app.version = "2.0.0.1";
        assert_eq!(POLICY.evaluate(&device).reasons, [VersionNotAllowed(App)]);
        device.app.version = "2";
        assert_eq!(POLICY.evaluate(&device).disposition, Allow);
        device.os.id = "ios-other";
        device.app.id = "Mail";
        assert_eq!(
            POLICY.evaluate(&device).reasons,
            [IdentifierNotAllowed(Os), IdentifierNotAllowed(App)]
        );
    }

    #[test]
    fn invalid_ids_and_versions_block() {
        let mut device = DEVICE;
        device.os.id = "ios ";
        let long_id = "a".repeat(129);
        device.app.id = &long_id;
        for bad in [
            "",
            "1.",
            "1..2",
            "+1",
            "1.2-beta",
            "1.2.3.4.5",
            "4294967296",
            "00000000001",
            &"0".repeat(44),
        ] {
            device.os.version = bad;
            device.app.version = bad;
            let decision = POLICY.evaluate(&device);
            assert_eq!(decision.disposition, Block);
            assert_eq!(
                decision.reasons,
                [
                    InvalidIdentifier(Os),
                    InvalidVersion(Os),
                    InvalidIdentifier(App),
                    InvalidVersion(App)
                ]
            );
        }
    }

    #[test]
    fn entire_allowlist_must_be_valid_even_after_a_match() {
        let mut policy = POLICY;
        for rules in [&[][..], &[APP, APP], &[APP; MAX_RULES + 1]] {
            policy.applications = rules;
            assert_eq!(policy.validate(), Err(PolicyError::InvalidAllowlist(App)));
        }
        let zero = VersionRule {
            minimum: Version([0; 4]),
            ..OS
        };
        assert_eq!(
            validate_rules(Os, &[zero]),
            Err(PolicyError::InvalidFloor(Os))
        );
        for pins in [
            &[][..],
            &[OS.minimum; 2],
            &[APP.minimum],
            &[OS.minimum; MAX_VERSIONS + 1],
        ] {
            let other = VersionRule {
                id: "other",
                allowed_versions: Some(pins),
                ..OS
            };
            let policy = DevicePolicy {
                operating_systems: &[OS, other],
                ..POLICY
            };
            let decision = policy.evaluate(&DeviceState {
                failed_attempts: Some(10),
                ..DEVICE
            });
            assert_eq!(decision.disposition, Block);
            assert_eq!(
                decision.reasons,
                [InvalidPolicy(PolicyError::InvalidVersionList(Os))]
            );
        }
    }
}
