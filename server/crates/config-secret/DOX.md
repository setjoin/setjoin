# Configuration secrets and PdfSet envelopes

Foundation crate `setjoin-config-secret`, no database, HTTP or domain dependency.
The EK01 codec (#379) seals and opens `system_config` values for directory synchronization,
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

## PdfSet envelope encryption (#1532)

[`pdf_envelope`](src/pdf_envelope.rs) implements the standalone Stage A
[outer envelope](../../../docs/adr/ARCH-048-ten-app-suite-sidecar-engines-and-exchange-clean-room.md).
`seal_pdf_envelope` accepts 1 byte through 64 MiB and treats every byte as
opaque. It performs no PDF parsing, signature validation or Drive operations.
The caller supplies a dedicated 32-byte KEK, its public ID and trusted tenant
and document IDs. Each ID is nonblank and at most 255 UTF-8 bytes.

V1 fixes AES-256-GCM for both layers. All integers are big-endian.

| Frame part | Fields in wire order |
| --- | --- |
| Prefix | `SJPDFENV` (8 bytes), version (u8 = 1), header byte count (u16, 113–367) |
| Header | Plaintext SHA-256 (32), plaintext byte count (u64), wrap nonce (12), content nonce (12), encrypted DEK (32), wrap tag (16), key ID (remaining 1–255 bytes) |
| Body | Ciphertext (plaintext byte count), content tag (16), end of input |

Both AADs bind the tenant ID, document ID and key ID in order, each encoded
as a u8 byte count followed by the exact UTF-8 bytes, then the raw SHA-256
and u64 payload length. Prefix this sequence with `sjpdfenv-v1-wrap\0` for
the KEK wrap. For the body, prefix it with `sjpdfenv-v1-body\0` and append
the wrap nonce. Each `\0` denotes one NUL byte.

Each seal draws a fresh 256-bit DEK and two independent 96-bit nonces from
`SystemRandom`. Random nonce uniqueness is probabilistic. The key manager
must rotate the KEK before 2^32 wraps across all writers using that key.
Changing the ID alone does not rotate the key.

`PdfEnvelope::parse` and `peek_envelope_key_id` check framing only. Treat
the visible key ID as an untrusted hint for a scoped active/retired keyring.
The header also reveals payload length and digest. `open_pdf_envelope` checks
the expected key ID, authenticates both layers and verifies length and digest
before returning `Zeroizing<Vec<u8>>`. The module zeroizes raw DEK and
plaintext scratch on drop. Callers own the input plaintext and KEK buffers.

## Verification

Run `cargo test --locked -p setjoin-config-secret`. Tests cover the binary header,
associated data, cross-profile reads, key rotation, field types, byte truncation and
the public column API. SM4 uses RustCrypto `sm4` with the generic `aes-gcm`
implementation. The GB/T 32907-2016 block test pins the primitive.

PdfSet tests cover signed bytes, fresh keys and nonces, key lookup, tenant
and document binding, every truncation and single-byte mutation position,
identifier and size limits, and an independently encoded frame with valid
tags and an incorrect digest.
