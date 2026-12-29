//! EK01 system configuration records with authenticated source and version bindings.
//!
//! A sealed value is a JSON record
//! `{"format":"setjoin-config-secret","version":1,"keyVersion":N,"sourceKey":S,
//! "ciphertext":base64url-nopad(EK01 envelope)}` stored in `system_config.value`.
//! The envelope is authenticated with the AAD
//! `setjoin-system-config-v1 \0 deployment \0 source \0 configKey \0 keyVersion`.
//! Key material is never logged, formatted or placed in an error.
//!
//! See [`pdf_envelope`] for the standalone PdfSet outer envelope and
//! [`secret_material`] for scoped secret access and rotation. For bank and
//! journal key epochs and EK01 metadata, see [`bank_journal_secret_policy`].

#![forbid(unsafe_code)]

pub mod bank_journal_secret_policy;
mod envelope;
pub mod pdf_envelope;
pub mod secret_material;
mod sm4;

pub use envelope::{CryptoProfile, EnvelopeError};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as RAW_URL, Engine};
use serde_json::Value;
use setjoin_contracts::json::{parse_json, Object};
use std::collections::BTreeMap;
use std::env::VarError;
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// Stored record format discriminator.
pub const ENVELOPE_FORMAT: &str = "setjoin-config-secret";
/// Current record version.
pub const ENVELOPE_VERSION: i64 = 1;
const AAD_DOMAIN: &str = "setjoin-system-config-v1";

/// Error classes omit key material and input documents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigSecretError {
    /// Invalid keyring or configuration, checked when the codec is built.
    Keyring(String),
    /// The record is not a JSON object of the envelope shape.
    NotEnvelope { config_key: String, detail: String },
    /// `format` or `version` is not the supported one.
    UnsupportedFormat { config_key: String },
    /// `sourceKey` does not match the source derived from the config key.
    SourceMismatch { config_key: String },
    /// The record names a key version that is neither active nor retiring.
    UnavailableKeyVersion { config_key: String, version: u32 },
    /// `ciphertext` is not base64url.
    InvalidCiphertextEncoding { config_key: String, detail: String },
    /// Authentication or envelope parsing failed (wrong key, AAD, truncation, tamper).
    Decrypt {
        config_key: String,
        cause: EnvelopeError,
    },
    /// Decryption succeeded but the plaintext is not JSON.
    InvalidPlaintext { config_key: String },
    /// Sealing failed.
    Encrypt {
        config_key: String,
        cause: EnvelopeError,
    },
}

fn quoted(s: &str) -> String {
    Value::String(s.to_owned()).to_string()
}

impl fmt::Display for ConfigSecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Keyring(msg) => f.write_str(msg),
            Self::NotEnvelope { config_key, detail } => {
                write!(
                    f,
                    "config secret {} is not an envelope: {detail}",
                    quoted(config_key)
                )
            }
            Self::UnsupportedFormat { config_key } => write!(
                f,
                "config secret {} has unsupported envelope format/version",
                quoted(config_key)
            ),
            Self::SourceMismatch { config_key } => {
                write!(
                    f,
                    "config secret {} source binding mismatch",
                    quoted(config_key)
                )
            }
            Self::UnavailableKeyVersion {
                config_key,
                version,
            } => write!(
                f,
                "config secret {} requires unavailable key version {version}",
                quoted(config_key)
            ),
            Self::InvalidCiphertextEncoding { config_key, detail } => write!(
                f,
                "config secret {} has invalid ciphertext encoding: {detail}",
                quoted(config_key)
            ),
            Self::Decrypt { config_key, cause } => {
                write!(f, "decrypt config secret {}: {cause}", quoted(config_key))
            }
            Self::InvalidPlaintext { config_key } => write!(
                f,
                "config secret {} decrypted to invalid JSON",
                quoted(config_key)
            ),
            Self::Encrypt { config_key, cause } => {
                write!(f, "encrypt config secret {}: {cause}", quoted(config_key))
            }
        }
    }
}

impl std::error::Error for ConfigSecretError {}

fn keyring_err<T>(msg: impl Into<String>) -> Result<T, ConfigSecretError> {
    Err(ConfigSecretError::Keyring(msg.into()))
}

/// Raw key material for [`ConfigSecretCodec::new`]. Keys are the configured strings'
/// bytes from configuration without hex decoding. `Debug` redacts them.
pub struct ConfigSecretKeyring {
    pub deployment_id: String,
    pub active_version: u32,
    pub active_key: Vec<u8>,
    pub active_profile: CryptoProfile,
    pub retiring_keys: BTreeMap<u32, Vec<u8>>,
}

impl fmt::Debug for ConfigSecretKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigSecretKeyring")
            .field("deployment_id", &self.deployment_id)
            .field("active_version", &self.active_version)
            .field("active_profile", &self.active_profile)
            .field(
                "retiring_versions",
                &self.retiring_keys.keys().collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl Drop for ConfigSecretKeyring {
    fn drop(&mut self) {
        self.active_key.zeroize();
        for key in self.retiring_keys.values_mut() {
            key.zeroize();
        }
    }
}

/// Seals and opens `system_config` secrets for one deployment.
pub struct ConfigSecretCodec {
    deployment_id: String,
    active_version: u32,
    active_key: Zeroizing<Vec<u8>>,
    active_profile: CryptoProfile,
    retiring: BTreeMap<u32, Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for ConfigSecretCodec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigSecretCodec")
            .field("deployment_id", &self.deployment_id)
            .field("active_version", &self.active_version)
            .finish_non_exhaustive()
    }
}

/// Parses `IDENTITY_CONFIG_SECRET_RETIRING_KEYS`: a JSON object of version to key.
/// Blank configuration means no retiring keys. An explicit map requires unique,
/// canonical positive decimal versions and string values.
pub fn parse_retiring_keys(raw: &str) -> Result<BTreeMap<u32, Vec<u8>>, ConfigSecretError> {
    if raw.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    let object: BTreeMap<String, String> = parse_json(raw.as_bytes()).map_err(|_| {
        ConfigSecretError::Keyring(
            "identity config secret retiring keys must be a JSON object".into(),
        )
    })?;
    let mut out = BTreeMap::new();
    for (raw_version, key) in object {
        let Some(version) = raw_version
            .parse::<u32>()
            .ok()
            .filter(|&n| n != 0 && n.to_string() == raw_version)
        else {
            return keyring_err("identity config secret retiring key version is invalid");
        };
        out.insert(version, key.into_bytes());
    }
    Ok(out)
}

/// Build the keyring for the stored deployment ID from the configured profile,
/// key version, active key (falling back to the database key) and retiring keys.
pub fn keyring_from_lookup(
    deployment_id: &str,
    get: impl Fn(&str) -> Option<String>,
) -> Result<ConfigSecretKeyring, ConfigSecretError> {
    load_keyring(deployment_id, |name| get(name).ok_or(VarError::NotPresent))
}

fn load_keyring(
    deployment_id: &str,
    lookup: impl Fn(&str) -> Result<String, VarError>,
) -> Result<ConfigSecretKeyring, ConfigSecretError> {
    let get = |name: &str| match lookup(name) {
        Ok(value) => Ok(Some(value)),
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(_)) => keyring_err(format!("{name} must be valid Unicode")),
    };
    let profile = match get("CRYPTO_ALGORITHM_PROFILE")?.as_deref() {
        None | Some("") | Some("standard") => CryptoProfile::Standard,
        Some("smx") => CryptoProfile::Smx,
        Some("hybrid") => CryptoProfile::Hybrid,
        Some(_) => return keyring_err("CRYPTO_ALGORITHM_PROFILE must be standard, smx, or hybrid"),
    };
    let version = match get("IDENTITY_CONFIG_SECRET_KEY_VERSION")? {
        None => Some(1),
        Some(raw) => {
            let digits = raw.strip_prefix('+').unwrap_or(&raw);
            let plain = digits == "0" || (!digits.starts_with('0') && !digits.is_empty());
            (plain && digits.bytes().all(|b| b.is_ascii_digit()))
                .then(|| digits.parse::<u32>().ok())
                .flatten()
        }
    };
    let Some(version) = version.filter(|v| *v != 0) else {
        return keyring_err("identity connector secret key version must be positive");
    };
    let mut active = get("IDENTITY_CONFIG_SECRET_KEY")?.unwrap_or_default();
    if active.is_empty() {
        active = get("DB_ENCRYPTION_KEY")?.unwrap_or_default();
    }
    let retiring =
        parse_retiring_keys(&get("IDENTITY_CONFIG_SECRET_RETIRING_KEYS")?.unwrap_or_default())
            .map_err(|e| {
                ConfigSecretError::Keyring(format!(
                    "parse identity connector retiring keyring: {e}"
                ))
            })?;
    Ok(ConfigSecretKeyring {
        deployment_id: deployment_id.to_owned(),
        active_version: version,
        active_key: active.into_bytes(),
        active_profile: profile,
        retiring_keys: retiring,
    })
}

/// [`keyring_from_lookup`] over the process environment.
pub fn keyring_from_env(deployment_id: &str) -> Result<ConfigSecretKeyring, ConfigSecretError> {
    load_keyring(deployment_id, |name| std::env::var(name))
}

/// Seal an EK01 column value without associated data. The caller stores its key version.
pub fn seal_column(
    plaintext: &[u8],
    master: &[u8],
    profile: CryptoProfile,
) -> Result<Vec<u8>, EnvelopeError> {
    envelope::seal(profile, master, plaintext, &[])
}

/// Open a column envelope sealed without associated data.
pub fn open_column(envelope: &[u8], master: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
    envelope::open(envelope, master, &[])
}

/// Identify the record before decoding it. A malformed payload with the correct
/// discriminator must still go through decryption, never the plain-value path.
pub fn is_config_secret_envelope(value: &[u8]) -> bool {
    use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

    // Skip wrong-shaped candidates without building a recursive JSON value.
    // A later occurrence of the same field may still match.
    enum Field {
        Format,
        Version,
    }

    impl<'de> DeserializeSeed<'de> for Field {
        type Value = bool;

        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<bool, D::Error> {
            deserializer.deserialize_any(self)
        }
    }

    impl<'de> Visitor<'de> for Field {
        type Value = bool;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a configuration discriminator")
        }

        fn visit_str<E>(self, value: &str) -> Result<bool, E> {
            Ok(matches!(self, Self::Format) && value == ENVELOPE_FORMAT)
        }

        fn visit_u64<E>(self, value: u64) -> Result<bool, E> {
            Ok(matches!(self, Self::Version) && value == ENVELOPE_VERSION as u64)
        }

        fn visit_i64<E>(self, value: i64) -> Result<bool, E> {
            Ok(matches!(self, Self::Version) && value == ENVELOPE_VERSION)
        }

        fn visit_f64<E>(self, _: f64) -> Result<bool, E> {
            Ok(false)
        }

        fn visit_bool<E>(self, _: bool) -> Result<bool, E> {
            Ok(false)
        }

        fn visit_unit<E>(self) -> Result<bool, E> {
            Ok(false)
        }

        fn visit_seq<S: SeqAccess<'de>>(self, seq: S) -> Result<bool, S::Error> {
            IgnoredAny.visit_seq(seq).map(|_| false)
        }

        fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<bool, M::Error> {
            IgnoredAny.visit_map(map).map(|_| false)
        }
    }

    struct Discriminator;

    impl<'de> Visitor<'de> for Discriminator {
        type Value = bool;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a configuration object")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<bool, M::Error> {
            // A later duplicate must not mask a match before strict decoding.
            let mut format = false;
            let mut version = false;
            while let Some(name) = map.next_key::<String>()? {
                match name.as_str() {
                    "format" if !format => format = map.next_value_seed(Field::Format)?,
                    "version" if !version => version = map.next_value_seed(Field::Version)?,
                    _ => {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
            }
            Ok(format && version)
        }
    }

    let mut json = serde_json::Deserializer::from_slice(value);
    json.deserialize_map(Discriminator)
        .is_ok_and(|matched| matched && json.end().is_ok())
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Record {
    format: String,
    version: i64,
    key_version: u32,
    source_key: String,
    ciphertext: String,
}

/// Return the configuration family bound to a stored value.
pub fn source_key(config_key: &str) -> String {
    if config_key.starts_with("ad_sync_") {
        "legacy:ad".into()
    } else if config_key.starts_with("ldap_sync_") {
        "legacy:ldap".into()
    } else if config_key.starts_with("tls_") {
        "legacy:tls".into()
    } else if let Some(rest) = config_key.strip_prefix("identity_source.") {
        rest.into()
    } else {
        "legacy:system".into()
    }
}

impl ConfigSecretCodec {
    /// Validate the deployment and key versions before sealing or opening records.
    pub fn new(keyring: ConfigSecretKeyring) -> Result<Self, ConfigSecretError> {
        let deployment_id = keyring.deployment_id.trim().to_owned();
        if deployment_id.is_empty() || deployment_id.len() > 255 {
            return keyring_err("config secret deployment ID must be 1..255 characters");
        }
        if keyring.active_version == 0 {
            return keyring_err("config secret active key version must be non-zero");
        }
        let min = keyring.active_profile.key_len();
        if keyring.active_key.len() < min {
            return keyring_err(format!(
                "config secret active key must be at least {min} bytes"
            ));
        }
        let mut retiring = BTreeMap::new();
        for (version, key) in &keyring.retiring_keys {
            if *version == 0 || *version == keyring.active_version {
                return keyring_err(format!(
                    "invalid retiring config secret key version {version}"
                ));
            }
            if key.len() < 16 {
                return keyring_err(format!(
                    "retiring config secret key version {version} is too short"
                ));
            }
            retiring.insert(*version, Zeroizing::new(key.clone()));
        }
        Ok(Self {
            deployment_id,
            active_version: keyring.active_version,
            active_key: Zeroizing::new(keyring.active_key.clone()),
            active_profile: keyring.active_profile,
            retiring,
        })
    }

    /// Non-secret identifier stamped beside newly sealed values.
    pub fn active_version(&self) -> u32 {
        self.active_version
    }

    fn aad(&self, source: &str, config_key: &str, key_version: u32) -> Vec<u8> {
        [
            AAD_DOMAIN,
            &self.deployment_id,
            source,
            config_key,
            &key_version.to_string(),
        ]
        .join("\0")
        .into_bytes()
    }

    /// Seals one raw JSON value with the active key; the result is the JSON record
    /// to store in `system_config.value`. The reader validates the plaintext as JSON.
    pub fn encrypt(
        &self,
        config_key: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, ConfigSecretError> {
        let source = source_key(config_key);
        let aad = self.aad(&source, config_key, self.active_version);
        let sealed = envelope::seal(self.active_profile, &self.active_key, plaintext, &aad)
            .map_err(|cause| ConfigSecretError::Encrypt {
                config_key: config_key.into(),
                cause,
            })?;
        Ok(self.record(&source, &sealed))
    }

    fn record(&self, source: &str, sealed: &[u8]) -> Vec<u8> {
        serde_json::json!({
            "format":ENVELOPE_FORMAT,
            "version":ENVELOPE_VERSION,
            "keyVersion":self.active_version,
            "sourceKey":source,
            "ciphertext":RAW_URL.encode(sealed),
        })
        .to_string()
        .into_bytes()
    }

    pub fn decrypt(&self, config_key: &str, stored: &[u8]) -> Result<Vec<u8>, ConfigSecretError> {
        let owned = || config_key.to_owned();
        let Object(record) =
            parse_json::<Object<Record>>(stored).map_err(|_| ConfigSecretError::NotEnvelope {
                config_key: owned(),
                detail: "expected a configuration record with named, typed fields".into(),
            })?;
        if record.format != ENVELOPE_FORMAT || record.version != ENVELOPE_VERSION {
            return Err(ConfigSecretError::UnsupportedFormat {
                config_key: owned(),
            });
        }
        if record.source_key != source_key(config_key) {
            return Err(ConfigSecretError::SourceMismatch {
                config_key: owned(),
            });
        }
        let key: &[u8] = if record.key_version == self.active_version {
            &self.active_key[..]
        } else if let Some(key) = self.retiring.get(&record.key_version) {
            key
        } else {
            return Err(ConfigSecretError::UnavailableKeyVersion {
                config_key: owned(),
                version: record.key_version,
            });
        };
        let sealed = RAW_URL.decode(record.ciphertext.as_bytes()).map_err(|_| {
            ConfigSecretError::InvalidCiphertextEncoding {
                config_key: owned(),
                detail: "expected unpadded base64url".into(),
            }
        })?;
        let aad = self.aad(&record.source_key, config_key, record.key_version);
        let plaintext =
            envelope::open(&sealed, key, &aad).map_err(|cause| ConfigSecretError::Decrypt {
                config_key: owned(),
                cause,
            })?;
        if parse_json::<Value>(&plaintext).is_err() {
            return Err(ConfigSecretError::InvalidPlaintext {
                config_key: owned(),
            });
        }
        Ok(plaintext)
    }
}

#[cfg(test)]
mod tests;
