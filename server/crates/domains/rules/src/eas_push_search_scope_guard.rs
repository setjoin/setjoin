//! EX13-13 (#1561) scope checks for decoded ActiveSync commands.
//!
//! Keep one guard per authenticated partnership. Supply fresh, server-resolved
//! grants independently of request fields. Recheck before submission, Ping
//! delivery and Search disclosure. The host owns provisioning, wire and MIME
//! validation, wait cancellation, literal lookups and transactional effects.

use setjoin_authz::principals::{MailboxAuthority, MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};

// Match the EAS wire and Direct Push profiles without importing HTTP code.
pub const MIN_HEARTBEAT_SECONDS: u32 = 60;
pub const MAX_HEARTBEAT_SECONDS: u32 = 3540;
pub const MAX_FOLDERS: usize = 100;
pub const MAX_RESULTS: usize = 100;
const MAX_ID_BYTES: usize = 256;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub company_id: i64,
    pub mailbox_id: MailboxId,
    pub actor: ActorId,
    pub device_id: i64,
    pub enrollment: Generation,
    pub authorization: Generation,
}

/// Current server evidence for this partnership. Include loss of the
/// revocation signal, quarantine and pending wipe in the denied state.
#[derive(Clone, Copy)]
pub enum Partnership {
    Active(Binding),
    Revoked,
}

/// Only sealed principals can supply mailbox permissions.
pub struct Access<'a> {
    tenant_id: i64,
    actor: ActorId,
    mailbox_id: MailboxId,
    generation: Generation,
    authority: &'a MailboxAuthority,
}

impl<'a> Access<'a> {
    pub fn for_user(user: &UserPrincipal, mailbox: &'a MailboxPrincipal) -> Result<Self, Denial> {
        if user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
            || mailbox.impersonator().is_some()
            || mailbox.agent_grant_id().is_some()
            || user.user() != mailbox.actor()
            || user.generation() != mailbox.generation()
        {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            tenant_id: user.domain_id().ok_or(Denial::Forbidden)?,
            actor: mailbox.actor(),
            mailbox_id: mailbox.mailbox(),
            generation: mailbox.generation(),
            authority: mailbox.authority(),
        })
    }
}

/// Server evidence for a specific watch, sender, readable source or search hit.
/// A missing or revoked grant has no resource.
#[derive(Clone, Copy)]
pub struct Grant<T> {
    pub binding: Binding,
    pub resource: Option<T>,
}

impl<T: Copy> Grant<T> {
    fn resolve(self, binding: Binding) -> Result<T, Denial> {
        if self.binding != binding {
            return Err(Denial::Forbidden);
        }
        self.resource.ok_or(Denial::Forbidden)
    }
}

#[derive(Clone, Copy)]
pub struct Target<T> {
    pub requested: T,
    pub grant: Grant<T>,
}

impl<T: Copy + Eq> Target<T> {
    fn check(self, binding: Binding) -> Result<(), Denial> {
        if self.grant.resolve(binding)? != self.requested {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Source<'a> {
    pub folder_id: &'a str,
    pub item_id: &'a str,
}

fn valid_id(id: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&id.len())
        && id != "0"
        && !id.contains(|c: char| c.is_whitespace() || c.is_control())
}

impl Source<'_> {
    fn valid(self) -> bool {
        valid_id(self.folder_id) && valid_id(self.item_id)
    }
}

/// Even ReplaceMime requires a readable, exact source for both smart commands.
#[derive(Clone, Copy)]
pub enum MailCommand<'a> {
    SendMail,
    SmartReply(Target<Source<'a>>),
    SmartForward(Target<Source<'a>>),
}

#[derive(Clone, Copy)]
pub enum SearchScope<'a> {
    Mailbox,
    Collection(Target<&'a str>),
}

#[derive(Clone, Copy)]
pub enum Command<'a> {
    Ping {
        heartbeat_seconds: u32,
        /// Raw, authorized subscriptions before deduplication.
        folders: &'a [Target<&'a str>],
    },
    Mail {
        /// Effective From after wire address validation and defaulting.
        sender: Target<&'a str>,
        command: MailCommand<'a>,
    },
    /// One literal FreeText, optionally restricted to one collection.
    /// Check with no rows before lookup and with every authorized match
    /// before counting or paging. Fetch up to the 101st row to detect overflow.
    MailboxSearch {
        scope: SearchScope<'a>,
        text: &'a str,
        start: u32,
        end: u32,
        rows: &'a [Grant<Source<'a>>],
    },
}

/// No identities, addresses, terms, result counts or lookup details.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidHeartbeat { retry_seconds: u32 },
    InvalidFolders,
    InvalidSearch,
    TooManyResults,
}

pub struct Guard {
    binding: Binding,
    revoked: bool,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.company_id <= 0
            || binding.device_id <= 0
            || binding.enrollment == Generation(0)
            || binding.authorization == Generation(0)
        {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            revoked: false,
        })
    }

    /// Feed committed changes even while idle. Reenrollment or a change in
    /// authorization requires a fresh guard. Never use request data here.
    pub fn observe(&mut self, live: Partnership) -> Result<(), Denial> {
        if !matches!(live, Partnership::Active(current) if current == self.binding) {
            self.revoked = true;
        }
        if self.revoked {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    pub fn check(
        &mut self,
        live: Partnership,
        access: &Access<'_>,
        command: Command<'_>,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        let binding = self.binding;
        if access.tenant_id != binding.tenant_id
            || access.actor != binding.actor
            || access.mailbox_id != binding.mailbox_id
            || access.generation != binding.authorization
        {
            return Err(Denial::Forbidden);
        }

        match command {
            Command::Ping {
                heartbeat_seconds,
                folders,
            } => {
                if !access.authority.is_owner() {
                    return Err(Denial::Forbidden);
                }
                check_ping(binding, heartbeat_seconds, folders)
            }
            Command::Mail { sender, command } => {
                if !access.authority.can_submit()
                    || !access.authority.can_send_as()
                    || !valid_sender(sender.requested)
                {
                    return Err(Denial::Forbidden);
                }
                sender.check(binding)?;
                match command {
                    MailCommand::SendMail => Ok(()),
                    MailCommand::SmartReply(source) | MailCommand::SmartForward(source) => {
                        if !source.requested.valid() {
                            return Err(Denial::Forbidden);
                        }
                        source.check(binding)
                    }
                }
            }
            Command::MailboxSearch {
                scope,
                text,
                start,
                end,
                rows,
            } => {
                if !access.authority.is_owner() {
                    return Err(Denial::Forbidden);
                }
                if start > end || end - start >= MAX_RESULTS as u32 || !valid_text(text) {
                    return Err(Denial::InvalidSearch);
                }
                check_rows(binding, scope, rows)
            }
        }
    }
}

fn check_ping(
    binding: Binding,
    heartbeat_seconds: u32,
    folders: &[Target<&str>],
) -> Result<(), Denial> {
    if !(MIN_HEARTBEAT_SECONDS..=MAX_HEARTBEAT_SECONDS).contains(&heartbeat_seconds) {
        return Err(Denial::InvalidHeartbeat {
            retry_seconds: heartbeat_seconds.clamp(MIN_HEARTBEAT_SECONDS, MAX_HEARTBEAT_SECONDS),
        });
    }
    if !(1..=MAX_FOLDERS).contains(&folders.len()) {
        return Err(Denial::InvalidFolders);
    }
    for folder in folders {
        if !valid_id(folder.requested) {
            return Err(Denial::InvalidFolders);
        }
        folder.check(binding)?;
    }
    Ok(())
}

// Match the bare ASCII From profile of the EAS smart mail adapter.
fn valid_sender(value: &str) -> bool {
    if value.len() > 254 || value.contains("=?") {
        return false;
    }
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~`{|}".contains(&b))
        })
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn check_rows(
    binding: Binding,
    scope: SearchScope<'_>,
    rows: &[Grant<Source<'_>>],
) -> Result<(), Denial> {
    let collection = match scope {
        SearchScope::Mailbox => None,
        SearchScope::Collection(folder) => {
            if !valid_id(folder.requested) {
                return Err(Denial::InvalidSearch);
            }
            folder.check(binding)?;
            Some(folder.requested)
        }
    };
    for row in rows.iter().take(MAX_RESULTS + 1) {
        let source = row.resolve(binding)?;
        if !source.valid() || collection.is_some_and(|id| id != source.folder_id) {
            return Err(Denial::Forbidden);
        }
    }
    if rows.len() > MAX_RESULTS {
        return Err(Denial::TooManyResults);
    }
    Ok(())
}

fn valid_text(text: &str) -> bool {
    text.len() <= 1024
        && !text.contains(char::is_control)
        && !text.contains([
            '*', '?', '%', '_', '\\', '[', ']', '(', ')', '{', '}', '^', '$', '|', '+', '\u{2028}',
            '\u{2029}',
        ])
        && text.chars().any(char::is_alphanumeric)
        && text.split_whitespace().count() <= 32
        && !text
            .split_whitespace()
            .any(|word| word.trim_matches('.').is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_authz::principals::DelegatePermission;

    const SOURCE: Source<'static> = Source {
        folder_id: "inbox",
        item_id: "item",
    };
    const FROM: &str = "a@example.org";
    const FORBIDDEN: Result<(), Denial> = Err(Denial::Forbidden);

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            company_id: 2,
            mailbox_id: MailboxId::new(3).unwrap(),
            actor: ActorId::new(4).unwrap(),
            device_id: 5,
            enrollment: Generation(6),
            authorization: Generation(7),
        }
    }

    fn mismatches() -> [Binding; 7] {
        let b = binding();
        [
            Binding { tenant_id: 9, ..b },
            Binding { company_id: 9, ..b },
            Binding {
                mailbox_id: MailboxId::new(9).unwrap(),
                ..b
            },
            Binding {
                actor: ActorId::new(9).unwrap(),
                ..b
            },
            Binding { device_id: 9, ..b },
            Binding {
                enrollment: Generation(9),
                ..b
            },
            Binding {
                authorization: Generation(9),
                ..b
            },
        ]
    }

    fn access(b: Binding, authority: &MailboxAuthority) -> Access<'_> {
        Access {
            tenant_id: b.tenant_id,
            actor: b.actor,
            mailbox_id: b.mailbox_id,
            generation: b.authorization,
            authority,
        }
    }

    fn target<T: Copy>(requested: T) -> Target<T> {
        Target {
            requested,
            grant: Grant {
                binding: binding(),
                resource: Some(requested),
            },
        }
    }

    fn ping<'a>(heartbeat_seconds: u32, folders: &'a [Target<&'a str>]) -> Command<'a> {
        Command::Ping {
            heartbeat_seconds,
            folders,
        }
    }

    fn mail(command: MailCommand<'_>) -> Command<'_> {
        Command::Mail {
            sender: target(FROM),
            command,
        }
    }

    fn search<'a>(rows: &'a [Grant<Source<'a>>]) -> Command<'a> {
        Command::MailboxSearch {
            scope: SearchScope::Collection(target("inbox")),
            text: "project",
            start: 0,
            end: 0,
            rows,
        }
    }

    fn check(command: Command<'_>) -> Result<(), Denial> {
        let b = binding();
        Guard::new(b)?.check(
            Partnership::Active(b),
            &access(b, &MailboxAuthority::Owner),
            command,
        )
    }

    #[test]
    fn invalid_partnerships_cannot_open() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding {
                company_id: -1,
                ..b
            },
            Binding { device_id: 0, ..b },
            Binding {
                enrollment: Generation(0),
                ..b
            },
            Binding {
                authorization: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(Guard::new(invalid), Err(Denial::Forbidden)));
        }
    }

    #[test]
    fn revocation_or_replacement_ends_pending_work_even_after_restoring_old_evidence() {
        let b = binding();
        let live = Partnership::Active(b);
        let authority = MailboxAuthority::Owner;
        let owner = access(b, &authority);
        let folders = [target("inbox")];
        let pending = ping(60, &folders);
        for change in mismatches()
            .map(Partnership::Active)
            .into_iter()
            .chain([Partnership::Revoked])
        {
            let mut guard = Guard::new(b).unwrap();
            assert_eq!(guard.check(live, &owner, pending), Ok(()));
            assert_eq!(guard.check(change, &owner, ping(0, &[])), FORBIDDEN);
            assert_eq!(guard.check(live, &owner, pending), FORBIDDEN);
            assert_eq!(
                guard.check(live, &owner, mail(MailCommand::SendMail)),
                FORBIDDEN
            );
            assert_eq!(guard.check(live, &owner, search(&[])), FORBIDDEN);
        }
    }

    #[test]
    fn principal_must_match_tenant_actor_mailbox_and_generation() {
        let b = binding();
        let mut guard = Guard::new(b).unwrap();
        let live = Partnership::Active(b);
        let command = mail(MailCommand::SendMail);
        let authority = MailboxAuthority::Owner;
        let owner = access(b, &authority);
        for other in [
            Access {
                tenant_id: 9,
                ..owner
            },
            Access {
                actor: ActorId::new(9).unwrap(),
                ..owner
            },
            Access {
                mailbox_id: MailboxId::new(9).unwrap(),
                ..owner
            },
            Access {
                generation: Generation(8),
                ..owner
            },
        ] {
            assert_eq!(guard.check(live, &other, command), FORBIDDEN);
        }
        assert_eq!(guard.check(live, &owner, command), Ok(()));
    }

    #[test]
    fn only_send_as_delegation_allows_mail_and_never_owner_operations() {
        use DelegatePermission::{FullAccess, Read, SendAs, SendOnBehalf};
        let b = binding();
        let mut guard = Guard::new(b).unwrap();
        let live = Partnership::Active(b);
        for permission in [FullAccess, Read, SendOnBehalf, SendAs] {
            let authority = MailboxAuthority::Delegated([permission].into());
            let delegate = access(b, &authority);
            for command in [
                MailCommand::SendMail,
                MailCommand::SmartReply(target(SOURCE)),
                MailCommand::SmartForward(target(SOURCE)),
            ] {
                let expected = if permission == SendAs {
                    Ok(())
                } else {
                    FORBIDDEN
                };
                assert_eq!(guard.check(live, &delegate, mail(command)), expected);
            }
            assert_eq!(
                guard.check(live, &delegate, ping(60, &[target("inbox")])),
                FORBIDDEN
            );
            assert_eq!(guard.check(live, &delegate, search(&[])), FORBIDDEN);
        }
    }

    #[test]
    fn heartbeat_is_inclusive_and_retries_use_the_nearest_bound() {
        let folders = [target("inbox")];
        for seconds in [60, 61, 3540] {
            assert_eq!(check(ping(seconds, &folders)), Ok(()));
        }
        for (seconds, retry_seconds) in [(0, 60), (59, 60), (3541, 3540), (u32::MAX, 3540)] {
            assert_eq!(
                check(ping(seconds, &folders)),
                Err(Denial::InvalidHeartbeat { retry_seconds })
            );
        }
    }

    #[test]
    fn ping_counts_and_checks_raw_entries_even_when_repeated() {
        let folder = target("inbox");
        assert_eq!(check(ping(60, &[])), Err(Denial::InvalidFolders));
        assert_eq!(check(ping(60, &[folder; 100])), Ok(()));
        assert_eq!(check(ping(60, &[folder; 101])), Err(Denial::InvalidFolders));
        let mut duplicate = folder;
        for resource in [None, Some("Inbox")] {
            duplicate.grant.resource = resource;
            assert_eq!(check(ping(60, &[folder, duplicate])), FORBIDDEN);
        }
    }

    #[test]
    fn all_grants_require_the_entire_binding_without_disclosing_mismatches() {
        for other in mismatches() {
            let mut folder = target("inbox");
            let mut source = target(SOURCE);
            let mut sender = target(FROM);
            folder.grant.binding = other;
            source.grant.binding = other;
            sender.grant.binding = other;
            assert_eq!(check(ping(60, &[target("inbox"), folder])), FORBIDDEN);
            assert_eq!(
                check(Command::Mail {
                    sender,
                    command: MailCommand::SendMail
                }),
                FORBIDDEN
            );
            assert_eq!(check(mail(MailCommand::SmartReply(source))), FORBIDDEN);
            assert_eq!(check(mail(MailCommand::SmartForward(source))), FORBIDDEN);
            // The second row is outside the requested page.
            assert_eq!(
                check(search(&[target(SOURCE).grant, source.grant])),
                FORBIDDEN
            );
            assert_eq!(
                check(Command::MailboxSearch {
                    scope: SearchScope::Collection(folder),
                    text: "project",
                    start: 0,
                    end: 99,
                    rows: &[],
                }),
                FORBIDDEN
            );
        }
    }

    #[test]
    fn mail_binds_effective_sender_and_exact_smart_source() {
        for command in [
            MailCommand::SendMail,
            MailCommand::SmartReply(target(SOURCE)),
            MailCommand::SmartForward(target(SOURCE)),
        ] {
            assert_eq!(check(mail(command)), Ok(()));
            let mut sender = target(FROM);
            for resource in [None, Some("b@example.org")] {
                sender.grant.resource = resource;
                assert_eq!(check(Command::Mail { sender, command }), FORBIDDEN);
            }
        }
        let mut source = target(SOURCE);
        for resource in [
            None,
            Some(Source {
                folder_id: "sent",
                ..SOURCE
            }),
            Some(Source {
                item_id: "other",
                ..SOURCE
            }),
        ] {
            source.grant.resource = resource;
            assert_eq!(check(mail(MailCommand::SmartReply(source))), FORBIDDEN);
            assert_eq!(check(mail(MailCommand::SmartForward(source))), FORBIDDEN);
        }
    }

    #[test]
    fn even_matching_sender_evidence_requires_a_single_bare_address() {
        assert!(valid_sender("a~b@example.org"));
        for address in [
            "",
            "missing-domain",
            "a..b@example.org",
            "a@-example.org",
            "a@example.org\r\nBcc:b@example.org",
            "a@example.org,b@example.org",
            "=?x@example.org",
        ] {
            assert_eq!(
                check(Command::Mail {
                    sender: target(address),
                    command: MailCommand::SendMail,
                }),
                FORBIDDEN
            );
        }
    }

    #[test]
    fn identifiers_are_bounded_and_never_trimmed() {
        let max = "a".repeat(256);
        assert_eq!(check(ping(60, &[target(max.as_str())])), Ok(()));
        for id in ["", "0", " x", "x y", "x\u{0}", &"a".repeat(257)] {
            assert_eq!(check(ping(60, &[target(id)])), Err(Denial::InvalidFolders));
            let source = Source {
                item_id: id,
                ..SOURCE
            };
            assert_eq!(
                check(mail(MailCommand::SmartReply(target(source)))),
                FORBIDDEN
            );
            assert_eq!(check(search(&[target(source).grant])), FORBIDDEN);
        }
    }

    #[test]
    fn search_rejects_disallowed_rows_before_paging_and_never_truncates() {
        let row = target(SOURCE).grant;
        assert_eq!(check(search(&[])), Ok(()));
        assert_eq!(check(search(&[row; 100])), Ok(()));
        assert_eq!(check(search(&[row; 101])), Err(Denial::TooManyResults));
        for resource in [
            None,
            Some(Source {
                folder_id: "sent",
                ..SOURCE
            }),
        ] {
            assert_eq!(check(search(&[row, Grant { resource, ..row }])), FORBIDDEN);
        }
    }

    #[test]
    fn search_validates_the_overflow_row_before_reporting_too_many_results() {
        let row = target(SOURCE).grant;
        let mut rows = [row; MAX_RESULTS + 1];
        rows[MAX_RESULTS].resource = None;
        assert_eq!(check(search(&rows)), FORBIDDEN);

        rows[MAX_RESULTS].resource = Some(Source {
            item_id: "0",
            ..SOURCE
        });
        assert_eq!(check(search(&rows)), FORBIDDEN);

        for binding in mismatches() {
            rows[MAX_RESULTS] = Grant { binding, ..row };
            assert_eq!(check(search(&rows)), FORBIDDEN);
        }
    }

    #[test]
    fn search_rejects_other_collections_even_when_results_overflow() {
        let mut rows = [target(SOURCE).grant; MAX_RESULTS + 1];
        rows[1].resource = Some(Source {
            folder_id: "sent",
            ..SOURCE
        });
        assert_eq!(check(search(&rows)), FORBIDDEN);
    }

    #[test]
    fn mailbox_search_requires_bounded_literal_text_and_an_inclusive_range() {
        let query = |text: &str, start, end| {
            check(Command::MailboxSearch {
                scope: SearchScope::Mailbox,
                text,
                start,
                end,
                rows: &[],
            })
        };
        let invalid = Err(Denial::InvalidSearch);
        assert_eq!(query(&"é".repeat(512), 0, 99), Ok(()));
        assert_eq!(query(&"a ".repeat(32), 99, 99), Ok(()));
        assert_eq!(query("a", u32::MAX - 99, u32::MAX), Ok(()));
        assert_eq!(query(&"é".repeat(513), 0, 0), invalid);
        assert_eq!(query(&"a ".repeat(33), 0, 0), invalid);
        for text in [
            "",
            " ",
            "!",
            "a ...",
            "a*",
            "a%b",
            "a_b",
            "a\nb",
            "a\u{2028}b",
        ] {
            assert_eq!(query(text, 0, 0), invalid);
        }
        for (start, end) in [(1, 0), (0, 100), (100, 200), (0, u32::MAX)] {
            assert_eq!(query("a", start, end), invalid);
        }
    }
}
