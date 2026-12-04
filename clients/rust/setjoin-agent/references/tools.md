# Setjoin Agent CLI & MCP Tool Parameter Reference

All CLI commands support `--json`, `--config <path>`, `--server <url>`, and `--token <sja_...>`.

## Mail

- `mail search [--query <q>] [--from <email>] [--subject <s>] [--folder <name>] [--unread-only] [--has-attachment] [--after <iso>] [--before <iso>] [--mailbox-id <id>] [--limit <1..25>] [--offset <n>]`
- `mail thread <threadId> [--mailbox-id <id>]`
- `mail upsert-draft [--draft-id <id>] [--mailbox-id <id>] [--to <addr>...] [--cc <addr>...] [--bcc <addr>...] [--subject <s>] [--body-text <text>] [--in-reply-to <msgId>] [--references <refs>]`
- `mail organize --message-id <id>... [--mailbox-id <id>] [--mark-read <bool>] [--flagged <bool>] [--add-tag <tag>...] [--remove-tag <tag>...] [--move-to-folder <name>] [--archive] [--snooze-until <iso>]`
- `mail send [--draft-id <id>] [--mailbox-id <id>] [--from-email <email>] [--to <addr>...] [--cc <addr>...] [--bcc <addr>...] [--subject <s>] [--body-text <text>] [--ttl-seconds <n>]` (`202` confirmation)
- `mail trash --message-id <id>... [--mailbox-id <id>] [--ttl-seconds <n>]` (`202` confirmation)

Address format: `"alice@example.com"` or `"Alice <alice@example.com>"`.

## Calendar

- `calendar list [--calendar-id <id>] [--owner-email <email>] [--mailbox-id <id>] [--after <iso>] [--before <iso>] [--query <q>] [--limit <1..25>] [--offset <n>]`
- `calendar get <eventId> [--owner-email <email>] [--mailbox-id <id>]`
- `calendar freebusy --start <iso> --end <iso> [--email <email>...] [--calendar-id <id>...] [--mailbox-id <id>]`
- `calendar propose-mutate --action <create|update|delete|cancel> [--event-id <id>] [--calendar-id <id>] [--mailbox-id <id>] [--delegated-from <email>] [--title <s>] [--description <s>] [--location <s>] [--start <iso>] [--end <iso>] [--all-day <bool>] [--timezone <tz>] [--status <s>] [--free-busy-status <s>] [--privacy <s>] [--recurrence-rule <rrule>] [--attendee <addr>...] [--ttl-seconds <n>]` (`200` local or `202` confirmation)

## Drive

- `drive search [--query <q>] [--space-id <id>] [--limit <1..25>] [--offset <n>]`
- `drive read-text <nodeId> [--version-id <id>]`
- `drive write-draft [--space-id <id>] [--parent-id <id>] [--node-id <id>] [--name <filename>] [--content-type <mime>] (--content <text> | --content-file <path>) [--base-version-id <id>] [--note <s>]`
- `drive share --space-id <id> [--folder-node-id <id>] [--grantee-email <email> | --grantee-user-id <id>] --role <manager|editor|viewer> [--ttl-seconds <n>]` (`202` confirmation)
- `drive delete <nodeId> [--space-id <id>] [--permanent] [--ttl-seconds <n>]` (`202` confirmation)

## Chat

- `chat channels [--query <q>] [--limit <1..25>] [--offset <n>]`
- `chat messages <channelId> [--before-seq <n>] [--around-seq <n>] [--limit <1..25>]`
- `chat post-message [--action <post|edit|delete>] [--channel-id <id>] [--message-id <id>] [--parent-message-id <id>] [--body <text>] [--ttl-seconds <n>]` (`202` confirmation)

## Confirmation Polling & Skill Install

- `action-status <actionId> --json`
- `skill [print]`
- `skill install [--dir <path>]`
