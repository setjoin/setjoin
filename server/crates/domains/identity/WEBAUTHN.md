# WebAuthn (#335)

The Auth and gateway listeners expose seven routes under `/auth/webauthn/`.
Possession proof issuers belong to #336. Completion uses the shared
threat, device, conditional-access, DPoP and guest gates.

Store raw COSE bytes, attestation type and sign count.
Handles remain opaque bytes: persisted random handles and legacy decimal ASCII
must survive unchanged. The #330 facts receipt selects unmodified
`webauthn-rs-core`0.6 plus a Setjoin ceremony/profile implementation and
stored-key signature compatibility layer. This is broader than algorithm
adaptation: Setjoin owns the assertion ceremony and parts of registration.
Cryptographic primitives remain delegated to libraries, as detailed below.

## Profile and library boundaries

`src/webauthn.rs` implements Go's request/session profile: cookie and session
binding, expiry, credential allow-list and user-handle checks, clientData type,
challenge, origin/topOrigin, authenticator RP hash, presence/UV and backup flags,
and counter handling. It constructs the signed assertion message and invokes
the stored-key verifier; it does not use core's authentication ceremony API.
Registration likewise parses the envelope, extracts credential data and checks
the session, advertised algorithms and authenticator flags in Setjoin code.
The custom Serde CBOR visitor enforces Go's definite lengths, unique keys,
no tags and a 16-container depth limit (raised from 4 for WebAuthn Level 3
`compound` attestations, #286); Serde supplies decoding, not that policy.

Core supplies the assertion authenticator-data framing parser and supported
COSE import/signature verification (ES256, ES384 and RS256 when importable).
For packed attestation with x5c, TPM, Android Key, FIDO U2F and Apple,
Setjoin calls core's `register_credential` and requires success. `compound`
attestation verifies each sub-statement recursively (≥2 non-none, non-compound
sub-statements, #286). `none` attestation validates COSE key parameters and
curve/RSA-size invariants (`validate_cose_key`, #286) rather than accepting
unusable keys.
Packed self-attestation is implemented in Setjoin, including its algorithm match
and signed-message construction, using the same stored-key signature verifier.

The signature fallback delegates Ed25519 to ring, P-521 to p521, and RSA
PKCS#1 v1.5/PSS to rsa with library SHA-2 hashing. Setjoin chooses algorithms,
enforces Go's 1024-bit RSA minimum and permits Go's automatic PSS salt length;
it implements no signature primitive. SafetyNet is a Setjoin JWT/profile
verifier: x509-parser parses the leaf, webpki checks its hostname, and rsa
verifies RS256 after the same RSA minimum check. Setjoin checks JWT time claims,
nonce, CTS and timestamp, retaining Go's metadata-disabled trust/age behavior.
Ring also supplies cookie HKDF/AES-GCM and randomness; subtle supplies
constant-time comparisons where used.

Setjoin owns the ceremony and profile, including raw COSE storage,
opaque and decimal handles and UV-preferred policy. Core handles
supported verification operations. Use the [WebAuthn inputs](../../../tests/conformance/identity-webauthn/README.md)
with `setjoin-auth` target `suite_auth_catalog` group `webauthn_oracle`.
Check both listeners, browser cookies, committed credentials, ceremonies,
grants, audit and signed claims for two independent accounts. Use
`suite_misc` group `webauthn_faults` for statement and commit failures.

For a login assertion, recheck the live owned public key and
advancing counter under the canonical identity fence, then atomically record
the SHA-256 challenge claim and counter update. Counterless authenticators
remain supported but cannot replay the same challenge. Login and registration session cookies carry a 300s RFC3339 `expires` timestamp
enforced server-side (missing/zero/past expiries are refused, #286). Backup
eligibility (`backup_eligible`, V302) is persisted at registration and enforced at
login (`BS=1` requires `BE=1`, and `BE` cannot change on credentials with a
stored flag, #286). `webauthn_login_replays` rows carry `created_at` (V302) and
are pruned by the worker-only reducer `rust_identity_webauthn_replays_prune`
from `setjoin-threat::RuntimeTasks::cleanup_tick` with an audit entry (#299).
Passkey-first push challenges bind `session_id` to the initiating `mfa_token`,
and `rust_identity_push_approval_finish` checks `FOUND` on `accepted` (#299).
`list` fails closed on row-iteration/decode errors (#286).

## Verification-only RSA dependency

Core0.6.2 imports `crypto-glue`0.2.2 and `rsa`0.10.0-rc.19. The recorded
fallback also needs public PSS verification with automatic salt length (Go
accepts non-digest-sized salts; ring's profile cannot express this). The scoped
RustSec advisory exception in `server/deny.toml` concerns
RUSTSEC-2023-0071, whose Marvin attack requires private-key operations.
This WebAuthn path uses only `RsaPublicKey::verify`, `COSEKey::verify_signature`
and core attestation verification. WebAuthn loads/generates no RSA private key
and performs no private-key signing/decryption. Core's crypto.rs imports only public RSA
key/signature/verifier types; crypto-glue's x509 modules verify certificate
signatures. Its private-key helpers are not called by these paths. First-party
JWT signing remains in the existing ring/SM2 infrastructure. Reassess this
exception before adding any request-driven RSA signing/decryption. #339 re-evaluated
startup key generation/decoding separately in [OIDC.md](OIDC.md); OP signatures
remain in ring and never use RustCrypto private-key operations.
Licences and source checks still cover all dependencies; MPL code is unmodified.

Login begin canonicalizes the address and creates a missing handle lazily.
Unknown and credential-less principals receive a stable process-keyed
decoy with fresh challenges and encrypted uid 0. Login finish takes the
principal from the authenticated uid cookie. Verify the session, handle,
allow-list, origin, RP, presence, UV and signature before claiming the
challenge and updating the owned counter. A repeated assertion cannot
mint another family. Check the refresh anchor, login and session tail
and anonymous refusal events independently.

Registration begin runs the person/users/durable-revocation fence, full grant
peek, one-time target binding, handle initialization and ceremony replacement in
one reducer. A live prior binding returns status=bound without a second cookie;
a dead target is409. Proof issuers belong to#336; all effects consume sealed
Session identity and retain same-statement ownership.

Registration finish retains the person/users fence while Rust verifies the
attestation, then calls one reducer for ceremony/grant consumption, owned-key
upsert, one generation advance and checked audit. A dead proving factor rolls
back both consumes; an owned tuple mismatch preserves Go's committed ceremony
consumption and grant cleanup. A foreign credential-ID collision rolls everything
back. Revocation consumes the full target-bound tuple and commits revocation,
generation, proving-grant cleanup and audit together. Neither path changes
mailbox state or emits notifications. Error-body replay includes scoped statement
failures at the grant, key, generation and audit seams.

The low-level core verifies its supported attestation formats. Packed self
attestation uses the stored-key verifier. Reject Android SafetyNet
registration with `Invalid attestation format` (#504). Authenticator
extension bytes remain opaque. The CBOR visitor requires definite lengths,
unique map keys, no tags and at most four nested containers. The compound
envelope exceeds this depth and is refused. Check backup eligibility at
registration and on subsequent assertions.

`Operation` selects a code-owned receipt category. Fresh session verification,
enabled identity, transition admission, credential fence and durable revocation
precede actor-bound lookup. Lookup returns only whether the transaction committed;
it cannot recover tokens/cookies or authorize a replay. The wire fault harness
arms on the specific receipt marker, skipping preceding scoped-read transactions,
and cuts before COMMIT or after PostgreSQL's commit response.
