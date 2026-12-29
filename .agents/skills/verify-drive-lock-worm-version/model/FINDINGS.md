# A protection change can precede a main-version replacement

**Suspected contract gap.** This is a source-derived counterexample for
`NoProtectedVersionMutation`. TLC has not been run here. The ticket counts
replacing a protected version as current as a violation even when its
original bytes survive.

1. Two editors open the same unprotected document. One refreshes the head
   and version flags and submits a replacement with the opening ID and token
   (`webmail/src/routes/office/word/+page.svelte:249-261,328-345`).
2. Before the write takes the Drive tree lock, an authorized manager tags
   that exact version. The tag updates protection metadata without advancing
   the head (`sql/reducers/drive_version_delete_protection_write.sql:51-75,94-111`).
3. Consider a fresh main save with that base, correct permissions, valid
   content, no peer checkout and no immutable attachment. Drive takes the
   tree and file locks and sees the same ID. Its conflict decision compares
   the base and checkout. It inserts a new row and moves main without
   checking the original's protection
   (`sql/reducers/drive_file_put_version.sql:47-73,98-130,258-270,325-330`).
   Users now see the replacement as current.

The Word refresh cannot cover a later transaction. The version trigger
allows a fresh untagged insert and separately checks deletion of the old
row (`sql/reducers/trg_drive_version_worm_fn.sql:7-36`). This trace shows
neither deletion nor an in-place edit of retained bytes. Drive may intend
append-only history to remain writable under a deletion tag.

## What still needs confirmation

The native Word POST is provisional
(`webmail/src/lib/office/nativeOfficeApi.ts:55-69,198-213`). The reviewed
Office path passes an expected base ID to Drive
(`server/crates/domains/office/src/docx_handoff.rs:411-443`,
`sql/reducers/office_save_accept.sql:116-121`). Its launch credential and
the Word version token have different roles. No binding of that POST to
this path or server-side comparison of the Word token was established.
The sequence is conditional at that boundary.

For a product regression, pause after the clear refresh, commit a tag on
the same version, then resume the save. Under the ticket's rule, require
refusal and an unchanged main version and manifest. Check the actual native
handler for a transactional protection check before concluding that the
client can trigger the sequence. Repeat with retention activated, then
with two unprotected saves from the same base and require only one main win.
