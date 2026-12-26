//! Drive Git trailer admission for one complete commit. Supply the same
//! unmodified headers and message used for signature and identity checks.
//! A textual sign-off grants no authority. Recheck the live repository
//! policy and write grant at the ref update.
#![forbid(unsafe_code)]

use crate::git_commit_sig_guard::{
    CommitMetadata, Identity, MAX_EMAIL_BYTES, MAX_MESSAGE_BYTES, MAX_NAME_BYTES,
};
use crate::git_pack_delta_guard::RepoScope;
use setjoin_authz::ssrf;

pub const MAX_TRAILERS: usize = 64;
pub const MAX_SIGN_OFFS: usize = 16;
pub const MAX_CO_AUTHORS: usize = 16;

const SIGN_OFF: &str = "Signed-off-by";
const CO_AUTHOR: &str = "Co-authored-by";

pub struct TrailerPolicy {
    /// From the live policy lookup. The Drive space ID identifies the repo.
    pub repo: RepoScope,
    /// Require a sign-off for each distinct author and committer mailbox.
    pub require_dco: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrailerSummary {
    pub trailers: usize,
    pub sign_offs: usize,
    pub co_authors: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrailerError {
    InvalidScope,
    InvalidAuthor,
    InvalidCommitter,
    MessageTooLarge,
    InvalidMessage,
    InvalidTrailer,
    DuplicateMailbox,
    TooManyTrailers,
    TooManySignOffs,
    TooManyCoAuthors,
    MissingSignOff,
}

impl TrailerPolicy {
    /// Bind the authenticated destination independently of the policy.
    /// Only the final blank-separated paragraph can supply trailers. Check
    /// every identity even when the repository does not require DCO.
    pub fn evaluate(
        &self,
        destination: RepoScope,
        commit: &CommitMetadata<'_>,
    ) -> Result<TrailerSummary, TrailerError> {
        if destination.tenant_id <= 0 || destination != self.repo {
            return Err(TrailerError::InvalidScope);
        }
        let message = commit.message;
        if message.len() > MAX_MESSAGE_BYTES {
            return Err(TrailerError::MessageTooLarge);
        }
        if !valid_identity(commit.author) {
            return Err(TrailerError::InvalidAuthor);
        }
        if !valid_identity(commit.committer) {
            return Err(TrailerError::InvalidCommitter);
        }
        if message.trim().is_empty()
            || message
                .chars()
                .any(|c| !matches!(c, '\n' | '\t') && unsafe_char(c))
        {
            return Err(TrailerError::InvalidMessage);
        }

        let mut sign_offs = [""; MAX_SIGN_OFFS];
        let mut co_authors = [""; MAX_CO_AUTHORS];
        let mut summary = TrailerSummary {
            trailers: 0,
            sign_offs: 0,
            co_authors: 0,
        };
        for line in trailer_lines(message)? {
            summary.trailers = summary
                .trailers
                .checked_add(1)
                .filter(|&n| n <= MAX_TRAILERS)
                .ok_or(TrailerError::TooManyTrailers)?;
            let (key, value) = line.split_once(':').ok_or(TrailerError::InvalidTrailer)?;
            let value = value.trim_start_matches(' ');
            if value.is_empty() || value.trim() != value || value.contains('\t') {
                return Err(TrailerError::InvalidTrailer);
            }
            if key.eq_ignore_ascii_case(SIGN_OFF) {
                summary.sign_offs = record_identity(
                    &mut sign_offs,
                    summary.sign_offs,
                    value,
                    TrailerError::TooManySignOffs,
                )?;
            } else if key.eq_ignore_ascii_case(CO_AUTHOR) {
                summary.co_authors = record_identity(
                    &mut co_authors,
                    summary.co_authors,
                    value,
                    TrailerError::TooManyCoAuthors,
                )?;
            }
        }
        if self.require_dco
            && [commit.author, commit.committer]
                .iter()
                .any(|id| !contains_mailbox(&sign_offs, id.email))
        {
            return Err(TrailerError::MissingSignOff);
        }
        Ok(summary)
    }
}

// A body paragraph may contain colons. Once a reserved key appears in the
// last paragraph, reject mixed prose, continuation lines and malformed keys
// instead of accepting the well-formed subset or silently ignoring the block.
fn trailer_lines(message: &str) -> Result<impl Iterator<Item = &str>, TrailerError> {
    let blank = |line: &&str| line.trim_matches([' ', '\t']).is_empty();
    let mut lines = message.lines().rev().skip_while(blank);
    let paragraph = lines.clone().take_while(move |line| !blank(line));
    let mut reserved = false;
    let mut headers = true;
    for line in lines.by_ref().take_while(|line| !blank(line)) {
        let token = line
            .trim_start()
            .split(|c: char| matches!(c, ':' | '=') || c.is_whitespace())
            .next()
            .unwrap_or_default();
        reserved |= token.eq_ignore_ascii_case(SIGN_OFF) || token.eq_ignore_ascii_case(CO_AUTHOR);
        headers &= line.split_once(':').is_some_and(|(key, _)| {
            !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    }
    let footer = headers && lines.any(|line| !line.trim().is_empty());
    if reserved && !footer {
        return Err(TrailerError::InvalidTrailer);
    }
    Ok(paragraph.take_while(move |_| footer))
}

fn contains_mailbox(addresses: &[&str], email: &str) -> bool {
    addresses
        .iter()
        .any(|address| address.eq_ignore_ascii_case(email))
}

// Each role has its own fixed-size slots. Borrow addresses from the message.
fn record_identity<'a>(
    addresses: &mut [&'a str],
    count: usize,
    value: &'a str,
    limit: TrailerError,
) -> Result<usize, TrailerError> {
    let (name, email) = value
        .strip_suffix('>')
        .and_then(|v| v.split_once(" <"))
        .ok_or(TrailerError::InvalidTrailer)?;
    if !valid_identity(Identity { name, email }) {
        return Err(TrailerError::InvalidTrailer);
    }
    if contains_mailbox(addresses, email) {
        return Err(TrailerError::DuplicateMailbox);
    }
    let next = count.checked_add(1).ok_or(limit)?;
    *addresses.get_mut(count).ok_or(limit)? = email;
    Ok(next)
}

fn valid_identity(id: Identity<'_>) -> bool {
    if id.name.is_empty()
        || id.name.len() > MAX_NAME_BYTES
        || id.email.len() > MAX_EMAIL_BYTES
        || id.name.trim() != id.name
        || id.name.contains(['<', '>'])
        || id.name.chars().any(unsafe_char)
    {
        return false;
    }
    let Some((local, domain)) = id.email.split_once('@') else {
        return false;
    };
    // A single ASCII dot-atom and DNS host. Exclude all IP spellings,
    // including hexadecimal IPv4, before Authz's URL host and IDNA check.
    local.len() <= 64
        && local.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_{|}~\x60".contains(&b))
        })
        && domain.rsplit_once('.').is_some_and(|(_, suffix)| {
            suffix.bytes().all(|b| b.is_ascii_alphabetic())
                || suffix
                    .get(..4)
                    .is_some_and(|s| s.eq_ignore_ascii_case("xn--"))
        })
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && ssrf::valid_url(&format!("https://{domain}"))
}

fn unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{180e}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_version_graph::Oid;
    use setjoin_contracts::ids::SpaceId;
    use TrailerError::*;

    const AUTHOR: Identity<'static> = Identity {
        name: "李 明",
        email: "First.Last+Dev@Example.invalid",
    };
    const COMMITTER: Identity<'static> = Identity {
        name: "Renée",
        email: "Integrator@Example.invalid",
    };
    const SIGNED: &str = "Signed-off-by: 李 明 <first.last+DEV@EXAMPLE.invalid>";

    fn policy(require_dco: bool) -> TrailerPolicy {
        TrailerPolicy {
            repo: RepoScope {
                tenant_id: 7,
                space_id: SpaceId::new(11).unwrap(),
            },
            require_dco,
        }
    }

    fn commit(message: &str) -> CommitMetadata<'_> {
        CommitMetadata {
            oid: Oid([1; 32]),
            author: AUTHOR,
            committer: COMMITTER,
            authored_at_unix_secs: 1,
            committed_at_unix_secs: 2,
            message,
        }
    }

    fn check(message: &str, require_dco: bool) -> Result<TrailerSummary, TrailerError> {
        let p = policy(require_dco);
        p.evaluate(p.repo, &commit(message))
    }

    #[test]
    fn scope_is_required_even_for_optional_unsigned_messages() {
        let mut p = policy(false);
        let repo = p.repo;
        let c = commit("Subject");
        for other in [
            RepoScope {
                tenant_id: 8,
                ..repo
            },
            RepoScope {
                space_id: SpaceId::new(12).unwrap(),
                ..repo
            },
        ] {
            assert_eq!(p.evaluate(other, &c), Err(InvalidScope));
        }
        for id in [-1, 0] {
            p.repo.tenant_id = id;
            assert_eq!(p.evaluate(p.repo, &c), Err(InvalidScope));
        }
    }

    #[test]
    fn dco_matches_both_mailboxes_including_local_part_without_using_coauthors() {
        let message = format!(
            "Subject\n\nBody:\n\tcode\n \t\n{SIGNED}\n\
            co-AUTHORED-by: Renée <INTEGRATOR@example.invalid>\nReviewed-by: QA\n"
        );
        assert_eq!(check(&message, true), Err(MissingSignOff));
        let complete = format!("{message}sIgNeD-Off-By: Renée <integrator@EXAMPLE.invalid>\n\n");
        assert_eq!(
            check(&complete, true),
            Ok(TrailerSummary {
                trailers: 4,
                sign_offs: 2,
                co_authors: 1
            })
        );
        assert_eq!(
            check(&complete.replace("+DEV", ""), true),
            Err(MissingSignOff)
        );
        let p = policy(true);
        let single = format!("Subject\n\n{SIGNED}");
        let mut c = commit(&single);
        c.committer = Identity {
            email: "FIRST.LAST+dev@example.invalid",
            ..AUTHOR
        };
        assert_eq!(p.evaluate(p.repo, &c).unwrap().sign_offs, 1);
    }

    #[test]
    fn body_text_and_partial_blocks_cannot_supply_sign_offs() {
        let p = policy(true);
        for message in [
            SIGNED.to_owned(),
            format!("Subject\n{SIGNED}"),
            format!("Subject\n\n{SIGNED}\n\nMore body"),
            format!("Subject\n\n{SIGNED}\nprose"),
            format!("Subject\n\n {SIGNED}"),
            format!("Subject\n\n{SIGNED}\n \tcontinued"),
            format!("Subject\n\nReviewed-by: {SIGNED}"),
        ] {
            let mut c = commit(&message);
            c.committer = AUTHOR;
            assert!(p.evaluate(p.repo, &c).is_err());
        }
        assert_eq!(
            check("Subject\n\nBody:\n\tquoted text\n", false)
                .unwrap()
                .trailers,
            0
        );
    }

    #[test]
    fn optional_dco_still_rejects_malformed_and_duplicate_identities() {
        for line in [
            "Signed-off-by: Name",
            "Signed-off-by: <a@example.invalid>",
            "Signed-off-by : Name <a@example.invalid>",
            "Signed-off-by=Name <a@example.invalid>",
            "Signed-off-by:\tName <a@example.invalid>",
            "Co-authored-by: Name <a@example.invalid> extra",
            "Co-authored-by: Name <a@example.invalid> <b@example.invalid>",
            "Co-authored-by: Name <a@example.invalid> ",
            "Co-authored-by: Name <a@exa\tmple.invalid>",
            "Co-authored-by: Name\tX <a@example.invalid>",
        ] {
            assert_eq!(
                check(&format!("Subject\n\n{line}"), false),
                Err(InvalidTrailer)
            );
        }
        for key in ["Signed-off-by", "Co-authored-by"] {
            let msg = format!(
                "Subject\n\n{key}: One <A@example.invalid>\n{key}: Two <a@EXAMPLE.invalid>"
            );
            assert_eq!(check(&msg, false), Err(DuplicateMailbox));
        }
    }

    #[test]
    fn a_match_does_not_excuse_a_bad_trailer_elsewhere_in_the_block() {
        let p = policy(true);
        for bad in [
            "Co-authored-by: A <broken>",
            "Signed-off-by: A <x@xn--a.invalid>",
            "Signed-off-by\u{a0}: X <x@example.invalid>",
            "Reviewed-by:\tX",
            "Invalid Key: X",
            "Key:",
        ] {
            for block in [format!("{bad}\n{SIGNED}"), format!("{SIGNED}\n{bad}")] {
                let message = format!("Subject\n\n{block}");
                let mut c = commit(&message);
                c.committer = AUTHOR;
                assert_eq!(p.evaluate(p.repo, &c), Err(InvalidTrailer));
            }
        }
    }

    #[test]
    fn email_limit_applies_to_headers_and_trailers_before_matching() {
        let p = policy(false);
        let email = format!(
            "{}@{}.{}.{}",
            "x".repeat(64),
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(61)
        );
        assert_eq!(email.len(), MAX_EMAIL_BYTES);
        let mut c = commit("Subject");
        c.committer.email = &email;
        assert!(p.evaluate(p.repo, &c).is_ok());
        assert!(check(&format!("Subject\n\nSigned-off-by: Name <{email}>"), false).is_ok());
        let over = format!("{email}d");
        c.committer.email = &over;
        assert_eq!(p.evaluate(p.repo, &c), Err(InvalidCommitter));
        assert_eq!(
            check(&format!("Subject\n\nSigned-off-by: Name <{over}>"), false),
            Err(InvalidTrailer)
        );
    }

    #[test]
    fn raw_message_bytes_and_all_trailer_limits_are_inclusive() {
        let mut msg = "é".repeat(MAX_MESSAGE_BYTES / 2);
        assert!(check(&msg, false).is_ok());
        msg.push('\n');
        assert_eq!(check(&msg, false), Err(MessageTooLarge));
        for (key, cap, error) in [
            ("Reviewed-by", MAX_TRAILERS, TooManyTrailers),
            ("SIGNED-OFF-BY", MAX_SIGN_OFFS, TooManySignOffs),
            ("Co-authored-By", MAX_CO_AUTHORS, TooManyCoAuthors),
        ] {
            let mut msg = String::from("Subject\n\n");
            for i in 0..cap {
                msg.push_str(&format!("{key}: Name <u{i}@example.invalid>\n"));
            }
            assert_eq!(check(&msg, false).unwrap().trailers, cap);
            msg.push_str(&format!("{key}: Extra <extra@example.invalid>"));
            assert_eq!(check(&msg, false), Err(error));
        }
    }

    #[test]
    fn forbidden_characters_in_body_headers_and_trailer_names() {
        let p = policy(false);
        for ch in [
            '\0',
            '\r',
            '\u{1b}',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
            '\n',
            '\t',
        ] {
            let name = format!("A{ch}B");
            if !matches!(ch, '\n' | '\t') {
                assert_eq!(check(&name, false), Err(InvalidMessage));
            }
            let mut c = commit("Subject");
            c.author.name = &name;
            assert_eq!(p.evaluate(p.repo, &c), Err(InvalidAuthor));
            assert!(check(
                &format!("Subject\n\n{SIGNED}\nCo-authored-by: {name} <x@example.invalid>"),
                false
            )
            .is_err());
        }
        for message in ["", "\n\t "] {
            assert_eq!(check(message, false), Err(InvalidMessage));
        }
    }

    #[test]
    fn mailbox_and_name_validation_is_shared_and_errors_are_redacted() {
        let p = policy(false);
        for email in [
            "",
            "a",
            "a@@example.invalid",
            ".x@example.invalid",
            "x..y@example.invalid",
            "x y@example.invalid",
            "x@example..invalid",
            "x@-a.invalid",
            "x@xn--a.invalid",
            "x@0x08080808",
            "x@0x8.0x8.0x8.0x8",
            "x@8.8.8.8",
            "x@host.invalid\n",
            &format!("{}@example.invalid", "x".repeat(65)),
            &format!("x@{}.invalid", "a".repeat(64)),
        ] {
            let mut c = commit("private subject");
            c.committer.email = email;
            assert_eq!(p.evaluate(p.repo, &c), Err(InvalidCommitter));
        }
        let name = "é".repeat(MAX_NAME_BYTES / 2);
        let mut c = commit("private subject");
        c.author.name = &name;
        c.author.email = "x@xn--bcher-kva.invalid";
        assert!(p.evaluate(p.repo, &c).is_ok());
        let long = format!("{name}x");
        c.author.name = &long;
        assert_eq!(p.evaluate(p.repo, &c), Err(InvalidAuthor));
        let err = check(
            "private subject\n\nSigned-off-by: Secret <private@example.invalid>!",
            false,
        )
        .unwrap_err();
        assert_eq!(format!("{err:?}"), "InvalidTrailer");
    }
}
