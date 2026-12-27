//! Atomic X-header edits for authorized transport rules. Bind one guard to the
//! complete decoded, unfolded message for all rules. The caller supplies live
//! authorization and trusted tenant bindings, then serializes and signs the result.
#![forbid(unsafe_code)]

pub use crate::header_mod_allowlist::MAX_NAME_BYTES;
pub use crate::header_size_cap_guard::MAX_ADDED_BYTES;
pub use crate::header_stamp_guard::{
    HeaderAction, MAX_ACTIONS, MAX_ALLOWLIST_NAMES, MAX_HEADERS, MAX_HEADER_BYTES, MAX_LINE_BYTES,
};
pub use crate::rule_action_throttle::Trigger;

/// Exact, ASCII case-insensitive names from trusted tenant configuration.
/// Each grant must be an unreserved X- name with nonempty alphanumeric
/// segments separated by hyphens. An empty list grants no edits.
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub allowlist: &'a [&'a str],
}

/// Fixed reasons only. Never include a tenant, rule, field or matched value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Limit,
    InvalidName,
    ProtectedHeader,
    NotAllowed,
    InvalidValue,
    UnsupportedAction,
    Capacity,
}

pub struct Guard<'a> {
    tenant_id: i64,
    headers: &'a mut Vec<(String, String)>,
    added_bytes: usize,
}

impl<'a> Guard<'a> {
    /// Use the authenticated delivery tenant, never a value from a header.
    pub fn new(tenant_id: i64, headers: &'a mut Vec<(String, String)>) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::InvalidScope);
        }
        Ok(Self {
            tenant_id,
            headers,
            added_bytes: 0,
        })
    }

    /// Apply one rule in order. Set replaces the first match and drops all
    /// duplicates, or appends if absent. Remove drops every match. Charge each
    /// write in full across rules, with no refund for overwrites or removals.
    /// New values must be nonblank. Preserve horizontal tabs in unfolded
    /// values. A denial leaves both the block and the charge unchanged.
    pub fn apply(
        &mut self,
        trigger: Trigger,
        policy: &Policy<'_>,
        actions: &[HeaderAction<'_>],
    ) -> Result<(), Denial> {
        if trigger.tenant_id != self.tenant_id
            || trigger.rule_id <= 0
            || policy.tenant_id != self.tenant_id
        {
            return Err(Denial::InvalidScope);
        }
        if actions.len() > MAX_ACTIONS
            || policy.allowlist.len() > MAX_ALLOWLIST_NAMES
            || self.headers.len() > MAX_HEADERS
        {
            return Err(Denial::Limit);
        }
        for name in policy.allowlist {
            check_target(name)?;
        }
        // Even a later removal cannot sanitize an invalid input block.
        check_block(self.headers)?;
        for (name, value) in self.headers.iter() {
            check_name(name)?;
            check_value(value)?;
        }
        if actions.is_empty() {
            return Ok(());
        }

        let mut staged = Vec::new();
        staged
            .try_reserve_exact(MAX_HEADERS)
            .map_err(|_| Denial::Capacity)?;
        for (name, value) in self.headers.iter() {
            staged.push(copy_field(name, value)?);
        }
        let mut added = self.added_bytes;
        for &action in actions {
            let (name, value) = match action {
                HeaderAction::SetHeader { name, value } => (name, Some(value)),
                HeaderAction::RemoveHeader { name } => (name, None),
                HeaderAction::PrependHeader { .. } => return Err(Denial::UnsupportedAction),
            };
            check_target(name)?;
            if !policy
                .allowlist
                .iter()
                .any(|key| key.eq_ignore_ascii_case(name))
            {
                return Err(Denial::NotAllowed);
            }
            let Some(value) = value else {
                staged.retain(|(key, _)| !key.eq_ignore_ascii_case(name));
                continue;
            };
            let bytes = wire_bytes(name, value)?;
            added = added
                .checked_add(bytes)
                .filter(|&n| n <= MAX_ADDED_BYTES)
                .ok_or(Denial::Limit)?;
            check_value(value)?;
            if value.trim().is_empty() {
                return Err(Denial::InvalidValue);
            }
            overwrite(&mut staged, name, value)?;
            check_block(&staged)?;
        }
        *self.headers = staged;
        self.added_bytes = added;
        Ok(())
    }
}

fn overwrite(headers: &mut Vec<(String, String)>, name: &str, value: &str) -> Result<(), Denial> {
    let mut replacement = Some(copy_field(name, value)?);
    headers.retain_mut(|field| {
        if !field.0.eq_ignore_ascii_case(name) {
            return true;
        }
        let Some(first) = replacement.take() else {
            return false;
        };
        *field = first;
        true
    });
    if let Some(new) = replacement {
        if headers.len() >= MAX_HEADERS {
            return Err(Denial::Limit);
        }
        headers.push(new);
    }
    Ok(())
}

fn copy_field(name: &str, value: &str) -> Result<(String, String), Denial> {
    fn copy(text: &str) -> Result<String, Denial> {
        let mut result = String::new();
        result
            .try_reserve_exact(text.len())
            .map_err(|_| Denial::Capacity)?;
        result.push_str(text);
        Ok(result)
    }
    Ok((copy(name)?, copy(value)?))
}

// The line cap includes ": " but excludes CRLF. Both byte budgets include it.
fn wire_bytes(name: &str, value: &str) -> Result<usize, Denial> {
    name.len()
        .checked_add(2)
        .and_then(|n| n.checked_add(value.len()))
        .filter(|&n| n <= MAX_LINE_BYTES)
        .and_then(|n| n.checked_add(2))
        .ok_or(Denial::Limit)
}

fn check_block(headers: &[(String, String)]) -> Result<(), Denial> {
    let mut remaining = MAX_HEADER_BYTES;
    for (name, value) in headers {
        remaining = remaining
            .checked_sub(wire_bytes(name, value)?)
            .ok_or(Denial::Limit)?;
    }
    Ok(())
}

fn check_name(name: &str) -> Result<(), Denial> {
    if name.len() > MAX_NAME_BYTES {
        return Err(Denial::Limit);
    }
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':') {
        return Err(Denial::InvalidName);
    }
    Ok(())
}

fn check_target(name: &str) -> Result<(), Denial> {
    check_name(name)?;
    // Exclude every standard field, including all present and future ARC-*.
    let Some(suffix) = name.strip_prefix("X-").or_else(|| name.strip_prefix("x-")) else {
        return Err(Denial::ProtectedHeader);
    };
    if suffix
        .split('-')
        .any(|part| part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric()))
    {
        return Err(Denial::InvalidName);
    }
    // Reserve the same X- families as header_mod_allowlist, including bare
    // markers such as X-Loop as well as their descendants.
    const RESERVED: &[&str] = &[
        "antiphish",
        "arc",
        "auth",
        "authentication",
        "auto",
        "content",
        "delivered",
        "dkim",
        "dmarc",
        "domainkey",
        "envelope",
        "failed",
        "forefront",
        "forwarded",
        "from",
        "journal",
        "linkprotect",
        "loop",
        "mailing",
        "mailserver",
        "microsoft",
        "mime",
        "ms",
        "original",
        "originating",
        "received",
        "return",
        "sender",
        "setjoin",
        "spam",
        "spf",
        "virus",
    ];
    let root = suffix.split_once('-').map_or(suffix, |(root, _)| root);
    if RESERVED.iter().any(|key| root.eq_ignore_ascii_case(key)) {
        return Err(Denial::ProtectedHeader);
    }
    Ok(())
}

fn check_value(value: &str) -> Result<(), Denial> {
    // Exclude format controls and default-ignorable code points even inside
    // otherwise visible text. Never strip them and accept a different value.
    if value.chars().any(|c| {
        (c.is_control() && c != '\t')
            || matches!(c,
                '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}'
                | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
                | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
    }) {
        return Err(Denial::InvalidValue);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use HeaderAction::{PrependHeader, RemoveHeader, SetHeader};

    const RULE: Trigger = Trigger {
        tenant_id: 7,
        rule_id: 3,
    };
    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        allowlist: &["X-Tag", "X-Temp"],
    };
    const SET: HeaderAction<'static> = SetHeader {
        name: "x-TAG",
        value: "a\tb",
    };
    const REMOVE: HeaderAction<'static> = RemoveHeader { name: "X-tag" };

    fn field(name: &str, value: &str) -> (String, String) {
        (name.into(), value.into())
    }

    fn denied(
        guard: &mut Guard<'_>,
        policy: &Policy<'_>,
        actions: &[HeaderAction<'_>],
        reason: Denial,
    ) {
        let before = guard.headers.clone();
        let charge = guard.added_bytes;
        assert_eq!(guard.apply(RULE, policy, actions), Err(reason));
        assert_eq!(*guard.headers, before);
        assert_eq!(guard.added_bytes, charge);
    }

    #[test]
    fn scope_precedes_policy_message_and_action_checks() {
        let mut headers = vec![field("From", "bad\ninput"); MAX_HEADERS + 1];
        for tenant in [-1, 0] {
            assert_eq!(Guard::new(tenant, &mut headers).err(), Some(InvalidScope));
        }
        let mut guard = Guard::new(7, &mut headers).unwrap();
        let bad = Policy {
            tenant_id: 7,
            allowlist: &["*"],
        };
        for trigger in [
            Trigger {
                tenant_id: 8,
                ..RULE
            },
            Trigger { rule_id: 0, ..RULE },
            Trigger {
                rule_id: -1,
                ..RULE
            },
        ] {
            assert_eq!(
                guard.apply(trigger, &bad, &[SET; MAX_ACTIONS + 1]),
                Err(InvalidScope)
            );
        }
        denied(
            &mut guard,
            &Policy {
                tenant_id: 8,
                ..bad
            },
            &[SET],
            InvalidScope,
        );
        assert_eq!(guard.added_bytes, 0);
    }

    #[test]
    fn ordered_overwrite_and_remove_preserve_unrelated_fields_and_tabs() {
        let mut headers = vec![
            field("Received", "\tfirst"),
            field("X-tag", "old"),
            field("X-Temp", "one"),
            field("Received", "second\t"),
            field("X-Tag", "shadow"),
            field("x-temp", "two"),
            field("Subject", ""),
        ];
        let mut guard = Guard::new(7, &mut headers).unwrap();
        let actions = [
            SET,
            RemoveHeader { name: "X-TEMP" },
            SetHeader {
                name: "x-temp",
                value: "\trévisé\t",
            },
        ];
        assert_eq!(guard.apply(RULE, &POLICY, &actions), Ok(()));
        assert_eq!(
            *guard.headers,
            [
                field("Received", "\tfirst"),
                field("x-TAG", "a\tb"),
                field("Received", "second\t"),
                field("Subject", ""),
                field("x-temp", "\trévisé\t"),
            ]
        );
        assert_eq!(guard.apply(RULE, &POLICY, &[REMOVE, REMOVE]), Ok(()));
        assert_eq!(guard.headers.len(), 4);
    }

    #[test]
    fn no_grant_can_modify_or_remove_protected_fields() {
        for name in [
            "fRoM",
            "DKIM-Signature",
            "ARC-Seal",
            "aRc-Future-Field",
            "Authentication-Results",
            "rEcEiVeD",
            "Message-ID",
            "Return-Path",
            "Subject",
            "Content-Type",
            "X-Received",
            "x-SeTjoIn-Trace",
            "X-MS-Exchange-Organization-AuthAs",
            "X-Authentication-Results",
            "X-Original-To",
            "X-Loop",
        ] {
            let mut headers = vec![field(name, "original")];
            let mut guard = Guard::new(7, &mut headers).unwrap();
            let malicious = Policy {
                tenant_id: 7,
                allowlist: &["X-Tag", name],
            };
            denied(&mut guard, &malicious, &[], ProtectedHeader);
            for action in [SetHeader { name, value: "new" }, RemoveHeader { name }] {
                denied(&mut guard, &POLICY, &[SET, action], ProtectedHeader);
                denied(&mut guard, &malicious, &[action], ProtectedHeader);
            }
        }
    }

    #[test]
    fn only_literal_x_names_and_supported_actions_pass() {
        let mut headers = vec![field("X-Tag", "original")];
        let mut guard = Guard::new(7, &mut headers).unwrap();
        for allowlist in [&[][..], &["X-Ta", "X-Tag-Other"]] {
            for action in [SET, REMOVE] {
                denied(
                    &mut guard,
                    &Policy {
                        tenant_id: 7,
                        allowlist,
                    },
                    &[action],
                    NotAllowed,
                );
            }
        }
        for name in [
            "",
            "X-",
            "X--Tag",
            "X-*",
            "X-Tag:",
            " X-Tag",
            "X-Tág",
            "X-\tTag",
            "X-Tag\r\nBcc",
            "X-\u{200b}Tag",
            "X-Tag\u{e0001}",
        ] {
            let policy = Policy {
                tenant_id: 7,
                allowlist: &["X-Tag", name],
            };
            denied(&mut guard, &policy, &[SET], InvalidName);
            for edit in [SetHeader { name, value: "ok" }, RemoveHeader { name }] {
                denied(&mut guard, &POLICY, &[REMOVE, edit], InvalidName);
            }
        }
        let prepend = PrependHeader {
            name: "X-Tag",
            value: "new",
        };
        denied(&mut guard, &POLICY, &[REMOVE, prepend], UnsupportedAction);
    }

    #[test]
    fn bad_original_fields_cannot_be_removed_or_overwritten_to_pass() {
        let mut headers = vec![field("X-Tag\r\nBcc", "bad")];
        let mut guard = Guard::new(7, &mut headers).unwrap();
        denied(&mut guard, &POLICY, &[], InvalidName);
        for value in ["a\r\n\tb", "a\u{0085}b", "a\u{202e}b", "a\u{034f}b"] {
            let mut headers = vec![field("X-Tag", value)];
            let mut guard = Guard::new(7, &mut headers).unwrap();
            denied(&mut guard, &POLICY, &[REMOVE], InvalidValue);
            denied(&mut guard, &POLICY, &[SET], InvalidValue);
        }
    }

    #[test]
    fn rejects_injection_controls_and_invisibles_without_echoing_data() {
        let mut headers = Vec::new();
        let mut guard = Guard::new(7, &mut headers).unwrap();
        let set = |value| SetHeader {
            name: "X-Tag",
            value,
        };
        for value in [
            "",
            "  ",
            "a\r\n b",
            "a\r\n\tb",
            "a\r\nBcc: private@example.test",
            "a\nBcc: private@example.test",
        ] {
            denied(&mut guard, &POLICY, &[SET, set(value)], InvalidValue);
        }
        let result = guard.apply(RULE, &POLICY, &[set("private@example.test\r")]);
        assert_eq!(format!("{result:?}"), "Err(InvalidValue)");
        for c in ('\0'..='\u{1f}')
            .filter(|&c| c != '\t')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                '\u{00ad}',
                '\u{034f}',
                '\u{061c}',
                '\u{06dd}',
                '\u{180e}',
                '\u{200b}',
                '\u{200d}',
                '\u{200f}',
                '\u{2028}',
                '\u{2029}',
                '\u{202e}',
                '\u{2060}',
                '\u{2066}',
                '\u{2069}',
                '\u{feff}',
                '\u{e0001}',
                '\u{e007f}',
                '\u{e0100}',
            ])
        {
            let value = format!("a{c}b");
            let edit = SetHeader {
                name: "X-Tag",
                value: &value,
            };
            denied(&mut guard, &POLICY, &[SET, edit], InvalidValue);
        }
    }

    #[test]
    fn exact_name_and_count_limits_include_intermediate_states() {
        let name = format!("X-{}", "a".repeat(MAX_NAME_BYTES - 2));
        let over = format!("{name}a");
        let mut headers = vec![field("Other", "ok"); MAX_HEADERS];
        let mut guard = Guard::new(7, &mut headers).unwrap();
        let policy = Policy {
            tenant_id: 7,
            allowlist: &[name.as_str(); MAX_ALLOWLIST_NAMES],
        };
        let remove = RemoveHeader { name: &name };
        assert_eq!(guard.apply(RULE, &policy, &[remove; MAX_ACTIONS]), Ok(()));
        denied(&mut guard, &policy, &[remove; MAX_ACTIONS + 1], Limit);
        denied(&mut guard, &policy, &[RemoveHeader { name: &over }], Limit);
        denied(
            &mut guard,
            &Policy {
                tenant_id: 7,
                allowlist: &[&over],
            },
            &[],
            Limit,
        );
        let too_many = Policy {
            tenant_id: 7,
            allowlist: &["X-Tag"; MAX_ALLOWLIST_NAMES + 1],
        };
        denied(&mut guard, &too_many, &[], Limit);
        denied(&mut guard, &POLICY, &[SET, REMOVE], Limit);
        headers.push(field("X-Tag", "old"));
        let mut guard = Guard::new(7, &mut headers).unwrap();
        denied(&mut guard, &POLICY, &[REMOVE], Limit);
    }

    #[test]
    fn utf8_line_limit_and_gross_budget_include_every_replacement_across_rules() {
        let mut headers = Vec::new();
        let mut guard = Guard::new(7, &mut headers).unwrap();
        let policy = Policy {
            tenant_id: 7,
            allowlist: &["X-Ok"],
        };
        let full = "é".repeat(496);
        let over = format!("{full}!");
        let exact = "a".repeat(376);
        let set = |value| SetHeader {
            name: "X-Ok",
            value,
        };
        denied(&mut guard, &policy, &[set(&over)], Limit);
        assert_eq!(guard.apply(RULE, &policy, &[set(&full); 16]), Ok(()));
        assert_eq!(guard.added_bytes, 16_000);
        let other = Trigger { rule_id: 4, ..RULE };
        assert_eq!(guard.apply(other, &policy, &[set(&exact)]), Ok(()));
        assert_eq!(guard.added_bytes, MAX_ADDED_BYTES);
        let remove = RemoveHeader { name: "x-ok" };
        denied(&mut guard, &policy, &[remove, set("a")], Limit);
        assert_eq!(guard.apply(other, &policy, &[remove]), Ok(()));
        denied(&mut guard, &policy, &[set("a")], Limit);
    }

    #[test]
    fn block_cap_counts_crlf_before_and_after_each_set() {
        // 65 full fields plus a 536-byte field.
        let mut headers = vec![field("X", &"a".repeat(995)); 65];
        headers.push(field("X-Tag", &"b".repeat(527)));
        let mut guard = Guard::new(7, &mut headers).unwrap();
        assert_eq!(guard.apply(RULE, &POLICY, &[]), Ok(()));
        let larger = SetHeader {
            name: "X-Tag",
            value: &"b".repeat(528),
        };
        denied(&mut guard, &POLICY, &[larger, REMOVE], Limit);
        headers.push(field("X", ""));
        let mut guard = Guard::new(7, &mut headers).unwrap();
        denied(&mut guard, &POLICY, &[REMOVE], Limit);
    }
}
