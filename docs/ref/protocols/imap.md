## IMAP4rev1 and IMAP4rev2 protocol requirements
> **RFC 9051** (IMAP4rev2), **RFC 7162** (CONDSTORE)

### MANDATORY — Capability
- Advertise `IMAP4rev1`, `IMAP4rev2` and `ESEARCH` for client compatibility (#224).
- MUST NOT advertise capabilities the server cannot fulfill (e.g., LITERAL+, IDLE if broken)
- Use the [listener capability contract](../../../server/crates/protocols/imap/DOX.md) for TLS and authenticated extensions.
- Before TLS, a configured listener also advertises `STARTTLS LOGINDISABLED`; `LOGIN` and `AUTHENTICATE` return `PRIVACYREQUIRED` until the upgrade succeeds
- A non-loopback `IMAP_ADDR` is invalid unless both `TLS_CERT` and `TLS_KEY` are configured; loopback-only plaintext is reserved for explicit local development

### MANDATORY — SELECT/EXAMINE
- SELECT and EXAMINE check `imap_membership_uid_readiness` for the selected
  tag. A ready folder uses `message_tags.imap_uid` for message addressing.
  A folder that fails readiness uses `messages.imap_uid`.
- UIDVALIDITY MUST use the selected tag's `imap_uid_validity`, never a mailbox
  or tag internal ID (§4.1).
- UIDNEXT MUST be the selected tag's monotonic `imap_uid_next`, strictly greater
  than every live membership UID; deletions never reuse UIDs (§4.1).
- SELECT MUST emit required LIST response (§6.3.2)
- MUST emit [CLOSED] response code on mailbox deselection
- MUST NOT emit deprecated RECENT response

### MANDATORY — Required Commands (13 missing, all must be implemented)
- MOVE (§6.4.8), CLOSE (§6.4.2), UNSELECT (§6.4.2)
- COPY (§6.4.7), NAMESPACE (§6.3.8)
- CREATE, DELETE, RENAME (§6.3.3-6.3.5)
- STARTTLS (§6.2.1), AUTHENTICATE (§6.2.2)
- ENABLE (§6.3.1)

### MANDATORY — Existing Command Fixes (all done)
- Use plain SEARCH responses until authenticated `ENABLE IMAP4rev2`. An explicit `RETURN (...)` requests ESEARCH for one command only.
- SEARCH returns sequence numbers. UID SEARCH returns UIDs. An extended UID response includes the UID marker.
- ✅ FETCH MUST honor sequence set argument (currently fetches ALL messages)
- ✅ FETCH envelope structure MUST match RFC 9051 §7.4.2 format
- ✅ STORE MUST support range (e.g., `1:5`), not just single seq numbers (§6.4.6)
- ✅ EXPUNGE response sequence numbers MUST be correct (§7.5.1)
- ✅ IDLE MUST send actual unsolicited responses (§7.5.1)

### DO NOT
- Never carry negotiated extensions across connections.
- Do NOT advertise `LITERAL+` unless non-synchronizing literals are fully supported
- Do NOT advertise `IDLE` unless server sends unsolicited responses
- Do NOT use mailbox internal ID for UIDVALIDITY
- Do NOT change UID interpretation while a folder remains selected.
  Each new SELECT or EXAMINE checks the target folder's readiness again.
- Do NOT report mailbox/tag IDs in COPYUID or MOVE response codes. The first
  value is the destination tag's UIDVALIDITY and the source/destination UID sets
  are paired in command order.

### Membership UID repair and cutover

`imap_membership_uid_backfill_batch` repairs missing membership UIDs in
bounded, restart-safe batches. Stop and investigate if a batch makes no
progress while missing UIDs remain. Check `imap_membership_uid_readiness`
for each tag. Membership UIDs must be present, positive and unique, active
ledger entries must match memberships, and UIDNEXT must exceed the largest
membership UID. A failed check leaves that folder on message UIDs at the
next selection. Keep the ledger for diagnosis.

### Verification

Follow the [focused protocol checks](../../guides/VERIFICATION_COMMANDS.md#focused-protocol-checks)
for the exact commands and test prerequisites. Use the `setjoin-imap` library tests for message and command parsing.
Run the integration command for CONDSTORE, QRESYNC, JMAP changes and TLS.
Run the separate `imap_membership_uid.pg` TAP check on a disposable clone
for membership UID allocation and repair.
