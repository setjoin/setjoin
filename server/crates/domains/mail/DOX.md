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
