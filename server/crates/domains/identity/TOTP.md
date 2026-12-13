# TOTP (#334)

The [HTTP adapter](../../../bins/auth/src/totp.rs) admits a verified
session or a signed pending challenge for the requested operation.
Derive user and mailbox authority from that principal. The threat
interceptor bounds setup, confirmation and completion bodies at 1 MiB
before possession checks. Oversize requests return 413 without staging a
factor. A verify request with trailing bytes returns 400.

## Verification cycle

Hold `FOR NO KEY UPDATE` on the user through HMAC verification and the
constant-time three-window comparison. The [cycle reducer](../../../../sql/reducers/rust_identity_totp_cycle.sql)
commits the replay claim, failure budget and lock together.

- Require more than 30 seconds since the last acceptance. V278 also binds
  `totp_counter_claims.last_counter` to the decoded secret. An equal or
  older counter for the same secret stays spent after that interval.
- For a legacy timestamp without a claim, reject counters through the
  timestamp's 30-second step plus one. A successful cycle records the
  factor hash and counter, advances the timestamp and clears failures.
- Wrong and replayed codes count as failures. The fifth returns `invalid`
  and starts a 15-minute lock. The next attempt during the lock returns
  `locked`. A missing enabled secret is a bookkeeping failure and leaves
  the counter unchanged.

## Removal and enrollment

Removal begin reads state and password, commits the shared cycle and
allows recovery bcrypt fallback without spending a recovery code. Deleting
an earlier step-up, inserting the replacement and recording a best-effort
audit commit separately. Store only SHA-256 of the random 32-byte token,
bound to the verified session for 300 seconds.

`rust_identity_totp_remove` serializes the person fence, owned unexpired
session step-up, user lock, factor and recovery wipe, one generation
advance and success audit. Refusal preserves the proof and uses a separate
best-effort audit. Removal has no state bump or notification. An uncertain
commit cannot return success.

Session setup uses the canonical person/users fences, durable token revocation
recheck and the full possession tuple (user/JTI/operation/scope/family/generation).
First bind stages a 15-minute encrypted pending secret and binds the grant
in one transaction. Resume returns that same row and secret. A dead bound
target returns 409. A live tuple mismatch burns the owned proof before
403. First-bind success and refusal audits are separate and best effort.

Session confirmation validates the staged code under the retained person/users
fences, then consumes the full grant tuple, checks the proving factor, promotes
and audits in one reducer transaction. Wrong codes leave the proof/target intact;
dead target mismatches burn and audit together before refusal.

Bootstrap setup/confirmation use the signed normalized-identity and local
credential-version fence, durable revocation, current mandatory-enrollment state,
and the mfa_pending grant tuple. Password hash digests use pgcrypto as an opaque
credential-version comparison (as login compares its proved stored hash); TOTP
MAC and code comparisons remain ring/subtle. Bootstrap confirmation owns grant
consumption, activation, generation, audit and refresh anchor in one transaction.
The independent auth, sign-in and session tail runs before COMMIT. Its
effects can survive an uncertain commit, which never returns credentials.

## Completion

Ordinary verification commits the cycle before completion. Reload the
enabled principal, derive live scope and admission, then store the signed
refresh anchor under the original identity and credential fence. Recheck
pending-token revocation in the mint transaction. Refusal leaves the
accepted cycle spent and returns no credentials or login tail. Check AMR,
sorted distinct factors, expiry, cookie, signatures and persisted links.

Password login handles the TOTP challenge and mandatory enrollment.
The pending token carries pwd AMR, a random JTI, a 300-second expiry
and the digest of the exact password hash verified by `PasswordProof`.
C2/C3 bootstrap commits its token-bound pending grant under the current
credential and person fence before 403. C1 UV-capable accounts receive
no password grant and use the TOTP possession issuer. WebAuthn possession
uses the management ceremony. Push selection and fallback use the challenge
helper.

## Recovery and tests

Every TOTP user transaction attaches an actor-bound foundation commit receipt.
`lookup_operation` accepts a newly verified Session, the returned opaque ID and
a code-owned operation category; it rechecks enabled identity, credential fence,
durable revocation and transition admission under the same operation lock.
Another user's valid credential cannot recover the result. The receipt reveals
only whether the transaction committed; recovery never returns bearer tokens or
repeats an uncertain write. `mfa_faults` cuts the PostgreSQL connection
before and after removal COMMIT. Check a fresh `/auth/me` response,
generation and audit counts, proof
consumption, lookup and foreign or disabled authority. Independent audit
tails do not acquire these receipts.

Public password recovery uses `cycle_for` with its sealed credential lookup
principal. Both consumers serialize on the same user row, counter claim,
timestamp and failure state.

Use a disposable database with the [authenticator cases](../../../tests/conformance/identity-mfa/README.md).
Run `cargo test -p setjoin-auth --test suite_auth_catalog -- mfa_oracle::`
for live HTTP and persisted effects and `cargo test -p setjoin-auth --test suite_misc -- mfa_faults::`
for transaction failures. Keep the fixed-time and base32 vectors independent
of listener output. Include elapsed replay, legacy timestamps, pending
revocation, malformed and oversize bodies, and statement failures.
