# Mail preferences

## Quick commands

[U13 Stage A (#991)](src/quick_commands.rs) runs in memory as
[`setjoin_user_settings::quick_commands`](../user-settings/src/lib.rs).
Supply the saved tenant, user and primary mailbox separately from current
personal member access. The [Webmail catalog](../../../../webmail/src/lib/stores/quickCommands.svelte.ts)
allows ten distinct pins. Missing preferences and reset use Compose then
Calendar. An empty order stays empty.

Moves swap visible neighbors and preserve hidden slots. The editor covers
overflow and returns a focus target. Refresh stale editors before editing.
Recheck current pins and grants on every activation, including overflow.
Compose requires Mail and a writable personal mailbox.

The module has no route, persistence or dispatch. Browser keyboard, narrow
screen and zoom behavior, sign-in persistence and Outlook Classic comparison
remain unverified.

## Account switch isolation

[U10 Stage A (#989)](../mailboxes/src/account_switch_guard.rs) runs in memory
in `setjoin-mailboxes`. A switch immediately retires the previous view. Only
the latest selection can activate with matching tenant, owner, generation,
mailbox, primary or alias sender, and folder. Check the original ticket and
fresh evidence together before showing results, reading or writing cache,
applying autocomplete, or sending. Logout permanently closes the guard.

Synthetic unit cases cover colliding IDs, late replies and logout. Client
integration, persistent cache removal and Outlook Classic comparison remain
unverified. This models session switching and imports no Outlook profiles.

## Organization templates (U02 Stage A #986)

[`setjoin_jmap::org_templates`](src/org_templates.rs) plans saves for a verified
organization editor. Insert and reply previews require live membership, a matching
draft owner and the current approved template revision from the caller's catalog.
Only generic fonts at 12–36 pt and solid black/white pairs are admitted.
Render the blocks as literal text in reading order. Plain text preserves their
contents with one LF between blocks and fails above 128 KiB.

The module performs no I/O, HTML rendering or stationery import. Existing
`EmailTemplate/*` handlers are unchanged. Synthetic unit tests cover the planner.
Outlook Classic comparison and assistive technology checks remain pending.
