# PUSH_ECIES_CONTRACT — ECDH push-challenge encryption (cross-end)

**Status: enforced.** This is the single source of truth for the ECIES scheme that
protects native push-MFA challenges (and security-alert payloads) in transit
between the auth server and a registered device. Two **independent**
implementations encrypt and decrypt it, and they MUST agree byte-for-byte.
A committed golden vector pins the decoders against the archived Go ciphertext,
and the authentication tests exercise the Rust sender in process.

| End | Role | Code |
|-----|------|------|
| Server (Rust) | **encrypt** | [`server/crates/domains/identity/src/push_delivery.rs`](../../server/crates/domains/identity/src/push_delivery.rs) (`encrypt_native`, using `ring`) |
| Device (Rust) | **decrypt** | [`clients/rust/guard-core/src/ecdh/mod.rs`](../../clients/rust/guard-core/src/ecdh/mod.rs) (`decrypt_ecies`) |

Authentication is served by `setjoind` using the Rust `setjoin-auth` library.
The server validates registered device keys with `native_key` in
[`server/crates/domains/identity/src/push.rs`](../../server/crates/domains/identity/src/push.rs)
and encrypts native payloads with `encrypt_native` in
[`server/crates/domains/identity/src/push_delivery.rs`](../../server/crates/domains/identity/src/push_delivery.rs).
`GuardCore` in
[`clients/rust/guard-core/src/lib.rs`](../../clients/rust/guard-core/src/lib.rs)
exposes `GuardCore::decrypt_push_challenge` over `decrypt_ecies`. Current client
shells do not call `decrypt_push_challenge` and do not ship APNs, FCM, or HMS
push registration.

## Algorithm

ECIES over NIST **P-256** (secp256r1), single-pass:

1. **Ephemeral key** — the sender (server) generates a fresh P-256 keypair **per
   message**. The scheme is therefore non-deterministic: the same plaintext encrypts
   to different bytes each time. Never reuse an ephemeral key.
2. **ECDH** — `Z = ECDH(ephemeral_private, recipient_public)`. The shared secret is
   the **32-byte big-endian X-coordinate** of the shared point (server
   `ring::agreement::agree_ephemeral` and device
   `p256::ecdh::diffie_hellman(...).raw_secret_bytes()` both yield the raw X
   coordinate with no cofactor or KDF baked in).
3. **KDF** — `key = HKDF-SHA256(ikm = Z, salt = <empty>, info = "push-challenge", L = 32)`.
   - `salt` is **empty/absent** (server `ring::hkdf::Salt::new(hkdf::HKDF_SHA256, &[])`
     and device `Hkdf::<Sha256>::new(None, Z)`). HKDF treats an empty salt as a
     zero-filled block of the hash length so both ends derive the same key.
   - `info` is the **exact ASCII bytes** `push-challenge` (no NUL terminator).
   - Output length `L = 32` bytes → the AES-256 key.
4. **AEAD** — `AES-256-GCM`, 12-byte nonce, 16-byte tag, **no associated data**.
   `ciphertext = AES-256-GCM-Seal(key, nonce, plaintext, aad = <empty>)`. The
   12-byte nonce is sampled fresh per message from a CSPRNG.

## Wire format

A single opaque byte string, concatenated in this order:

```
┌───────────────────────────────┬──────────────┬───────────────────────────┐
│ ephemeral public key          │ nonce        │ ciphertext ‖ GCM tag      │
│ 65 bytes                      │ 12 bytes     │ len(plaintext) + 16 bytes │
│ uncompressed SEC1 (0x04‖X‖Y)  │              │                           │
└───────────────────────────────┴──────────────┴───────────────────────────┘
  offset 0..65                     65..77         77..end
```

- **Minimum length** = 65 + 12 + 16 = **93 bytes** (empty plaintext). The decryptor
  MUST reject anything shorter.
- The ephemeral public key is **uncompressed SEC1** — 65 bytes, first byte `0x04`,
  then the 32-byte X then the 32-byte Y coordinate. Compressed points (`0x02`/`0x03`)
  are **not** accepted on this wire.

## Key encodings (the subtle part — do not get these wrong)

The two ends use **different encodings for the long-lived recipient key**, even
though they agree on everything on the wire:

| Value | Encoding | Where |
|-------|----------|-------|
| Recipient **public** key (input to encrypt **and** the registration wire form) | **raw 65-byte uncompressed SEC1** | `encrypt_native(recipient, …)` in [`server/crates/domains/identity/src/push_delivery.rs`](../../server/crates/domains/identity/src/push_delivery.rs), matching `p256::PublicKey::to_encoded_point(false)`. Registration accepts **this raw-65 form** hex-encoded, validated by `native_key` in [`server/crates/domains/identity/src/push.rs`](../../server/crates/domains/identity/src/push.rs), stored verbatim and passed straight to `encrypt_native` with **no** DER→raw65 conversion. |
| Recipient **private** key (input to decrypt) | **PKCS#8 DER** | `decrypt_ecies(private_key_der, …)`; matches Rust `SecretKey::to_pkcs8_der()` / `generate_keypair()`'s `sk_der`. |
| **Ephemeral** public key (on the wire) | **raw 65-byte uncompressed SEC1** | both ends — see wire format above. |
| ECDH shared secret | raw 32-byte X-coordinate | both ends |

> Note on key format. `guard-core`'s `get_or_create_ecdh_public_key` returns the
> device public key as **SPKI/DER** (`to_public_key_der()`, ~91 bytes). The
> server rejects DER at registration because
> [`native_key`](../../server/crates/domains/identity/src/push.rs) validates raw
> 65-byte uncompressed SEC1 hex and
> [`encrypt_native`](../../server/crates/domains/identity/src/push_delivery.rs)
> expects raw-65 bytes with no conversion. `GuardCore` exposes
> `GuardCore::push_registration_public_key_hex()` to return raw-65 uncompressed
> SEC1 hex. In [`clients/desktop/electron/src/bridge.ts`](../../clients/desktop/electron/src/bridge.ts),
> `pushDevicePublicKey()` currently returns `null`. The archived golden vector
> locks the raw-65 form.

## Parameters at a glance

| Parameter | Value |
|-----------|-------|
| Curve | NIST P-256 / secp256r1 |
| Point encoding (wire) | uncompressed SEC1, 65 bytes, `0x04` prefix |
| KDF | HKDF-SHA256 |
| HKDF salt | empty (absent) |
| HKDF info | ASCII `push-challenge` (14 bytes, no NUL) |
| Derived key length | 32 bytes (AES-256) |
| AEAD | AES-256-GCM |
| Nonce | 12 bytes, random per message |
| Tag | 16 bytes |
| Associated data | none |

## Golden vector (the enforcement)

Only the server test decoder and the native client consume the archived Go
golden vector below. The current sender uses fresh randomness for each message.

- **Server tests** ([`server/bins/auth/tests/push_delivery.rs`](../../server/bins/auth/tests/push_delivery.rs))
  run `device_decoder_accepts_existing_go_ecies_golden` using a test-only
  independent decoder against the archived Go vector, and
  `native_device_completes_login_only_after_signed_approval`, which invokes
  `AuthServer::load` and `server.handle` in process with a fixture
  `NativeDelivery` device and a disposable database to exercise real
  `encrypt_native`, signed approval, and login polling without a `setjoind`
  deployment or push-provider traffic.
- **Native client tests** ([`clients/rust/guard-core/tests/ecdh_golden.rs`](../../clients/rust/guard-core/tests/ecdh_golden.rs))
  run `ecies_cross_end_golden_vector` to decrypt the archived vector
  (`decrypt_ecies(recipPrivDer, GOLDEN_PAYLOAD) == "42"`) and
  `ecies_golden_vector_rejects_tamper` to verify GCM tag rejection.

The retired Go test used a reproducible fixture.

- A fixed recipient P-256 keypair (private as PKCS#8 DER, public as raw-65) and a
  fixed plaintext (`"42"`).
- The archived ciphertext below was originally produced by the removed Go server
  (`authserver/internal/authn/push_ecies_golden_test.go`, `TestECIESGoldenVector`)
  using a fixed ephemeral private scalar and fixed nonce via its retired test-only
  helper `encryptECIESDeterministic(recipPub, "42", fixedEph, fixedNonce)`.

Both decoder tests use this committed payload.

```
0484d4083d3cce31d97122787043abdff18a900a421e471747e0aa0cad7ba4c00b
78422c16286d6f57ddd9d2cbaa429ee04efce4ffb5d944a3571bb7c38f9670b1
a4ff6b6dfd563c638179f6fa93db6bc2399d727d12c0f9c07916870c5a44
```
(95 bytes = 65 eph pub ‖ 12 nonce ‖ 2 ct ‖ 16 tag; recipient pub raw-65 =
`043ffa8457…09b8fc75`.) The Rust test additionally flips a tag bit to prove the GCM
tag is verified.

This mirrors the RFC-6238 discipline of guard-core's `tests/totp_vectors.rs`.

### Changing the contract

If you intend to change the curve, point encoding, KDF, `info` string, AEAD, or
wire layout, you MUST change BOTH ends in the same change and **deliberately
re-derive** the golden vector.

1. Update [`encrypt_native`](../../server/crates/domains/identity/src/push_delivery.rs)
   and [`decrypt_ecies`](../../clients/rust/guard-core/src/ecdh/mod.rs) together,
   keeping [`native_key`](../../server/crates/domains/identity/src/push.rs) aligned
   if the recipient key encoding changes.
2. Derive the new vector hex from a fixed recipient keypair, fixed ephemeral scalar
   and fixed nonce using the updated algorithm. Because `encrypt_native` always
   samples fresh randomness and has no deterministic test entry point, any
   re-derivation requires an explicit fixture generator.
3. Update the vector in BOTH
   [`server/bins/auth/tests/push_delivery.rs`](../../server/bins/auth/tests/push_delivery.rs)
   and [`clients/rust/guard-core/tests/ecdh_golden.rs`](../../clients/rust/guard-core/tests/ecdh_golden.rs),
   along with the test-only independent decoder in `push_delivery.rs`.
4. Confirm both the `setjoin-auth` push delivery tests and the `guard-core` golden
   vector tests linked under Verify below pass.

Do **not** edit the constants on one end to make a test pass, because that would
ship a silent interoperability break to users.

## Verify

Run the `guard-core` golden vector tests and the `setjoin-auth` in-process push
delivery tests using the commands and disposable database prerequisites in the
[verification catalog](../guides/VERIFICATION_COMMANDS.md#push-ecies-and-worm-retention-checks).
