use super::{unique, Node, Text};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub id: i64,
    pub email: Text,
    pub display_name: Text,
}

pub(super) fn valid_members(rows: &[Member]) -> bool {
    unique(rows, |member| member.id)
        && unique(rows, |member| member.email.as_str().to_ascii_lowercase())
        && rows.iter().all(|member| {
            let email = member.email.as_str();
            member.id > 0
                && email.len() <= 254
                && !email.chars().any(char::is_whitespace)
                && email.split_once('@').is_some_and(|(local, domain)| {
                    !local.is_empty() && !domain.is_empty() && !domain.contains('@')
                })
        })
}

#[derive(Debug)]
pub struct AuditRow {
    pub id: i64,
    pub user_id: i64,
    pub action: Text,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lock {
    pub node: Node,
    pub holder: i64,
    pub acquired_ms: i64,
    pub expires_ms: i64,
}

impl Lock {
    pub(super) fn active(self, now_ms: i64) -> bool {
        self.acquired_ms <= now_ms && now_ms < self.expires_ms
    }
}

// Unlock addresses a node, so multiple checkouts for one node are ambiguous.
pub(super) fn valid_locks(space: i64, rows: &[Lock]) -> bool {
    unique(rows, |lock| lock.node)
        && rows.iter().all(|lock| {
            lock.node.valid()
                && lock.node.space == space
                && lock.holder > 0
                && lock.acquired_ms >= 0
                && lock.acquired_ms < lock.expires_ms
        })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    Org(i64),
    User(i64),
    Group(i64),
    Ou(i64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Audience {
    Everyone(i64),
    Group(i64),
    Ou(i64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    None,
    FreeBusy,
    Read,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub id: i64,
    pub resource: Text,
    pub owner: Owner,
    pub audience: Audience,
    pub level: Level,
}

impl Rule {
    pub(super) fn valid_target(&self) -> bool {
        self.id > 0
            && matches!(self.owner, Owner::Org(id) | Owner::User(id) if id > 0)
            && matches!(self.audience, Audience::Everyone(id) | Audience::Group(id) | Audience::Ou(id) if id > 0)
    }
}

/// Supplied by the domain baseline or the user's oversight projection.
/// NoRule is a verified absence, never a lookup failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fallback {
    NoRule,
    Rule(Rule),
}

impl Fallback {
    pub(super) fn valid(&self, removed: &Rule) -> bool {
        let Self::Rule(next) = self else { return true };
        next.id > 0
            && next.id != removed.id
            && next.resource == removed.resource
            && next.audience == removed.audience
            && matches!(removed.owner, Owner::User(_))
            && matches!(next.owner, Owner::Org(id) | Owner::Ou(id) | Owner::Group(id) if id > 0)
    }
}
