# EK01 config-secret codec (#379)

Foundation crate `setjoin-config-secret`, no database, HTTP or domain dependency.
The codec seals and opens `system_config` values for directory synchronization,
TLS and Assist. Its record format and associated data bind the value to one
deployment, source, version and configuration key.

## Format

Stored value: `{"format":"setjoin-config-secret","version":1,"keyVersion":N,
"sourceKey":S,"ciphertext":base64url-no-padding(EK01 envelope)}`. Envelope:
`EK01`, algo (0 AES-256-GCM, 1 SM4-GCM), key length u32 BE, two zero bytes, nonce
length u16 BE (12), nonce, ciphertext+tag. Column key = HKDF-SHA256(secret = master,
salt = `mailserver-db-encryption-v1`, info empty) at the header's key length (32 AES, 16
SM4); the master is the configured string's raw bytes (not hex-decoded). AAD =
`setjoin-system-config-v1 \0 deployment \0 sourceKey \0 configKey \0 keyVersion`.
Source key: `ad_sync_*` legacy:ad, `ldap_sync_*` legacy:ldap, `tls_*` legacy:tls,
`identity_source.<id>` is `<id>`, anything else legacy:system. The profile only
picks the algorithm when sealing (`smx` SM4, `standard`/`hybrid` AES); opening is
self-describing, so a standard codec opens an SM4 envelope and the reverse.

## API

`ConfigSecretCodec::new(ConfigSecretKeyring)`, `encrypt(config_key, json_bytes)`,
`decrypt(config_key, stored_bytes)`, `active_version()`, `is_config_secret_envelope`,
`parse_retiring_keys`, `keyring_from_lookup`/`keyring_from_env`. Provide `IDENTITY_CONFIG_SECRET_KEY`
or its `DB_ENCRYPTION_KEY` fallback, `IDENTITY_CONFIG_SECRET_KEY_VERSION` (default 1),
`IDENTITY_CONFIG_SECRET_RETIRING_KEYS` (decrypt-only) and `CRYPTO_ALGORITHM_PROFILE`.
The deployment ID comes from `identity.deployment_id`. Retiring versions are unique,
positive decimal u32 keys with string values in a JSON object. Omit the setting or
supply an empty object to configure none.

## Failure contract

The format and version discriminator routes a stored value to the codec even if
other required fields are missing. Decryption checks a complete JSON object with
exact typed names, unique keys and canonical unpadded base64url. The writer emits
literal Unicode and ordinary JSON escaping. Cross-profile reads use the EK01
header. A missing key, bad header, binding mismatch, failed authentication or
invalid plaintext JSON returns a typed `ConfigSecretError`. Debug output and errors
omit key material. The keyring and codec zeroize their keys on drop.

## Verification

Run `cargo test --locked -p setjoin-config-secret`. Tests cover the binary header,
associated data, cross-profile reads, key rotation, field types, byte truncation and
the public column API. SM4 uses RustCrypto `sm4` with the generic `aes-gcm`
implementation. The GB/T 32907-2016 block test pins the primitive.
