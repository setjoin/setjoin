//! Admit bounded LDAP filters and hex-escape assertion bytes for RFC 4515.

// Bound recursive parsing, rendering and destruction of the filter tree.
const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    And(Vec<Node>),
    Or(Vec<Node>),
    Not(Box<Node>),
    Item {
        attr: String,
        op: &'static str,
        value: Vec<u8>,
    },
    Present(String),
    Substrings {
        attr: String,
        parts: Vec<(char, Vec<u8>)>,
    },
    Extensible {
        rule: String,
        attr: String,
        value: Vec<u8>,
        dn: bool,
    },
}

/// go-ldap `EscapeFilter`: hex-escape `( ) \ *`, NUL and every non-ASCII byte.
pub fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte > 0x7f || matches!(byte, b'(' | b')' | b'\\' | b'*' | 0) {
            out.push_str(&format!("\\{byte:02x}"));
        } else {
            out.push(byte as char);
        }
    }
    out
}

fn hex_all(value: &[u8]) -> String {
    value.iter().map(|b| format!("\\{b:02x}")).collect()
}

fn render(node: &Node) -> String {
    match node {
        Node::And(c) => format!("(&{})", c.iter().map(render).collect::<String>()),
        Node::Or(c) => format!("(|{})", c.iter().map(render).collect::<String>()),
        Node::Not(c) => format!("(!{})", render(c)),
        Node::Item { attr, op, value } => format!("({attr}{op}{})", hex_all(value)),
        Node::Present(attr) => format!("({attr}=*)"),
        Node::Substrings { attr, parts } => format!("({attr}={})", substring_text(parts)),
        Node::Extensible {
            rule,
            attr,
            value,
            dn,
        } => format!(
            "({attr}{}{}:={})",
            if *dn { ":dn" } else { "" },
            if rule.is_empty() {
                String::new()
            } else {
                format!(":{rule}")
            },
            hex_all(value)
        ),
    }
}

fn substring_text(parts: &[(char, Vec<u8>)]) -> String {
    // Go skips empty pieces, so the first element is `initial` only when the
    // value did not start with '*', and `final` only when it did not end with
    // '*'. Re-emit with explicit stars around every piece.
    let mut out = String::new();
    let has_initial = parts.first().is_some_and(|(k, _)| *k == 'i');
    if !has_initial {
        out.push('*');
    }
    for (kind, value) in parts {
        out += &hex_all(value);
        if *kind != 'f' {
            out.push('*');
        }
    }
    out
}

/// Escape decoding as go-ldap `decodeEscapedSymbols`; `None` is a compile error.
fn unescape(src: &[u8]) -> Option<Vec<u8>> {
    std::str::from_utf8(src).ok()?;
    let mut out = Vec::with_capacity(src.len());
    let mut i = 0;
    while i < src.len() {
        if src[i] == b'\\' {
            let pair = src.get(i + 1..i + 3)?;
            let hex = std::str::from_utf8(pair).ok()?;
            if !pair.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(src[i]);
            i += 1;
        }
    }
    Some(out)
}

fn rune_at(filter: &str, pos: usize) -> Option<char> {
    filter.get(pos..)?.chars().next()
}

fn set(filter: &str, mut pos: usize, children: &mut Vec<Node>, depth: usize) -> Option<usize> {
    while pos < filter.len() && filter.as_bytes()[pos] == b'(' {
        let (child, next) = node(filter, pos + 1, depth + 1)?;
        pos = next;
        children.push(child);
    }
    if children.is_empty() || filter.as_bytes().get(pos) != Some(&b')') {
        return None;
    }
    Some(pos + 1)
}

fn node(filter: &str, pos: usize, depth: usize) -> Option<(Node, usize)> {
    if depth > MAX_DEPTH {
        return None;
    }
    let c = rune_at(filter, pos)?;
    match c {
        '(' => None,
        '&' | '|' => {
            let mut children = vec![];
            let next = set(filter, pos + 1, &mut children, depth)?;
            Some((
                if c == '&' {
                    Node::And(children)
                } else {
                    Node::Or(children)
                },
                next,
            ))
        }
        '!' => {
            if filter.as_bytes().get(pos + 1) != Some(&b'(') {
                return None;
            }
            let (child, next) = node(filter, pos + 2, depth + 1)?;
            if filter.as_bytes().get(next) != Some(&b')') {
                return None;
            }
            Some((Node::Not(Box::new(child)), next + 1))
        }
        _ => leaf(filter, pos),
    }
}

fn key_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-'
}

// RFC 4512 allows a descriptor or a dotted numeric OID in both positions.
fn valid_oid(value: &str) -> bool {
    if value
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
    {
        return value.bytes().all(key_char);
    }
    value.contains('.')
        && value.split('.').all(|part| {
            !part.is_empty()
                && (part.len() == 1 || !part.starts_with('0'))
                && part.bytes().all(|b| b.is_ascii_digit())
        })
}

fn valid_attribute(value: &str) -> bool {
    let mut parts = value.split(';');
    parts.next().is_some_and(valid_oid)
        && parts.all(|option| !option.is_empty() && option.bytes().all(key_char))
}

fn leaf(filter: &str, start: usize) -> Option<(Node, usize)> {
    #[derive(PartialEq)]
    enum State {
        Attr,
        Rule,
        Condition,
    }
    #[derive(Clone, Copy, PartialEq)]
    enum Kind {
        Eq,
        Ge,
        Le,
        Approx,
        Ext,
    }
    let mut state = State::Attr;
    let mut kind: Option<Kind> = None;
    let (mut attribute, mut rule, mut condition) = (String::new(), String::new(), Vec::<u8>::new());
    let mut dn = false;
    let mut pos = start;
    while pos < filter.len() {
        let rest = &filter[pos..];
        let c = rest.chars().next()?;
        if c == ')' {
            break;
        }
        if matches!(c, '(' | '\0') || (c == '*' && !matches!(kind, Some(Kind::Eq))) {
            return None;
        }
        match state {
            State::Attr => {
                if rest
                    .get(..4)
                    .is_some_and(|s| s.eq_ignore_ascii_case(":dn:"))
                {
                    kind = Some(Kind::Ext);
                    dn = true;
                    pos += 4;
                    if rest.as_bytes().get(4) == Some(&b'=') {
                        state = State::Condition;
                        pos += 1;
                    } else {
                        state = State::Rule;
                    }
                } else if c == ':' && rest.starts_with(":=") {
                    (kind, state, pos) = (Some(Kind::Ext), State::Condition, pos + 2);
                } else if c == ':' {
                    (kind, state, pos) = (Some(Kind::Ext), State::Rule, pos + 1);
                } else if c == '=' {
                    (kind, state, pos) = (Some(Kind::Eq), State::Condition, pos + 1);
                } else if rest.starts_with(">=") {
                    (kind, state, pos) = (Some(Kind::Ge), State::Condition, pos + 2);
                } else if rest.starts_with("<=") {
                    (kind, state, pos) = (Some(Kind::Le), State::Condition, pos + 2);
                } else if rest.starts_with("~=") {
                    (kind, state, pos) = (Some(Kind::Approx), State::Condition, pos + 2);
                } else {
                    attribute.push(c);
                    pos += c.len_utf8();
                }
            }
            State::Rule => {
                if c == ':' {
                    if rule.is_empty() || !rest.starts_with(":=") {
                        return None;
                    }
                    (state, pos) = (State::Condition, pos + 2);
                } else {
                    rule.push(c);
                    pos += c.len_utf8();
                }
            }
            State::Condition => {
                let mut buf = [0u8; 4];
                condition.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                pos += c.len_utf8();
            }
        }
    }
    if pos == filter.len()
        || state != State::Condition
        || (attribute.is_empty() && rule.is_empty())
        || (!attribute.is_empty() && !valid_attribute(&attribute))
        || (!rule.is_empty() && !valid_oid(&rule))
    {
        return None;
    }
    let kind = kind?;
    let built = match kind {
        Kind::Ext => Node::Extensible {
            rule,
            attr: attribute,
            value: unescape(&condition)?,
            dn,
        },
        Kind::Eq if condition == b"*" => Node::Present(attribute),
        Kind::Eq if condition.contains(&b'*') => {
            let pieces: Vec<&[u8]> = condition.split(|b| *b == b'*').collect();
            let last = pieces.len() - 1;
            let mut parts = vec![];
            for (i, piece) in pieces.iter().enumerate() {
                if piece.is_empty() {
                    continue;
                }
                let tag = if i == 0 {
                    'i'
                } else if i == last {
                    'f'
                } else {
                    'a'
                };
                parts.push((tag, unescape(piece)?));
            }
            Node::Substrings {
                attr: attribute,
                parts,
            }
        }
        _ => Node::Item {
            attr: attribute,
            op: match kind {
                Kind::Ge => ">=",
                Kind::Le => "<=",
                Kind::Approx => "~=",
                _ => "=",
            },
            value: unescape(&condition)?,
        },
    };
    let width = rune_at(filter, pos)?.len_utf8();
    Some((built, pos + width))
}

fn parse(filter: &str, depth: usize) -> Option<Node> {
    if !filter.starts_with('(') {
        return None;
    }
    let (n, pos) = node(filter, 1, depth)?;
    (pos == filter.len()).then_some(n)
}

/// Reserve the outer AND added by both delta search clients.
pub(super) fn valid_sync_base(filter: &str) -> bool {
    parse(filter, 2).is_some()
}

/// Return the canonical spelling of a complete filter.
pub fn compile(filter: &str) -> Option<String> {
    Some(render(&parse(filter, 1)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_what_go_accepts() {
        for f in [
            "(objectClass=person)",
            "(&(objectClass=person)(modifyTimestamp>=20260101000000Z))",
            "(|(a=1)(b=2))",
            "(!(a=1))",
            "(cn=a*b*c)",
            "(cn=*)",
            "(cn=abc\\5c\\2a)",
            "(cn:dn:2.5.13.5:=x)",
        ] {
            assert!(compile(f).is_some(), "{f}");
        }
    }

    #[test]
    fn rejects_what_go_rejects() {
        for f in [
            "",
            "objectClass=person",
            "(a=1",
            "(a=1))",
            "(a)",
            "(a=\\zz)",
            "(a=\\4)",
            "(&(a=1)",
            "(=)x",
        ] {
            assert!(compile(f).is_none(), "{f}");
        }
    }

    #[test]
    fn filter_leaves_require_a_complete_assertion() {
        for invalid in [
            "(cn:caseExactMatch)",
            "(cn:dn:)",
            "(cn::=x)",
            "(cn:rule:other:=x)",
            "(:=x)",
            "(:dn:=x)",
            "(=*)",
            "(cn=a(b)",
            "(cn=a\0b)",
            "(cn:caseExactMatch:=*)",
            "(cn>=*)",
        ] {
            assert!(crate::ldap::admit_filter(invalid).is_err(), "{invalid:?}");
            assert_eq!(compile(invalid), None, "{invalid:?}");
        }
        for valid in [
            "(cn=)",
            "(cn:dn:=)",
            "(:caseExactMatch:=x)",
            "(userAccountControl:1.2.840.113556.1.4.803:=2)",
            r"(cn>=\2a)",
            r"(cn=a\28\00b)",
        ] {
            assert!(crate::ldap::admit_filter(valid).is_ok(), "{valid}");
            assert!(compile(valid).is_some(), "{valid}");
        }
    }

    #[test]
    fn extensible_dn_flag_is_case_insensitive() {
        for (input, canonical) in [
            ("(cn:DN:=x)", r"(cn:dn:=\78)"),
            ("(cn:Dn:2.5.13.5:=x)", r"(cn:dn:2.5.13.5:=\78)"),
            ("(:dN:caseExactMatch:=x)", r"(:dn:caseExactMatch:=\78)"),
        ] {
            assert!(crate::ldap::admit_filter(input).is_ok());
            assert_eq!(compile(input).as_deref(), Some(canonical));
        }
        assert!(crate::ldap::admit_filter("(:DN:=x)").is_err());
        assert_eq!(compile("(:DN:=x)"), None);
    }

    #[test]
    fn filter_descriptions_and_matching_rules_follow_ldap_syntax() {
        for invalid in [
            "(cn =Alice)",
            "(cn!=Alice)",
            "(cn;=*)",
            "(cn;lang_en=Alice)",
            "(1..2=*)",
            "(cn:1.02.3:=Alice)",
            "(:case ExactMatch:=Alice)",
            "(cn:dn:rule;option:=Alice)",
        ] {
            assert!(crate::ldap::admit_filter(invalid).is_err(), "{invalid}");
            assert_eq!(compile(invalid), None, "{invalid}");
        }
        for valid in [
            "(cn;lang-en=Alice)",
            "(2.5.4.3;binary=*)",
            "(:dn:caseExactMatch:=Alice)",
            "(memberOf:1.2.840.113556.1.4.1941:=cn=team,dc=example)",
        ] {
            assert!(crate::ldap::admit_filter(valid).is_ok(), "{valid}");
            assert!(compile(valid).is_some(), "{valid}");
        }
    }

    #[test]
    fn logical_filters_require_complete_bounded_children() {
        for invalid in [
            "(&(a=1)x", "(|(a=1)x", "(!(a=1)x", "(!a=1)", "(&)", "(|)", "((a=1))",
        ] {
            assert_eq!(compile(invalid), None, "{invalid}");
        }
        for op in ["(!", "(&", "(|"] {
            let nested = |n| format!("{}(cn=*){}", op.repeat(n), ")".repeat(n));
            let limit = nested(MAX_DEPTH - 1);
            assert_eq!(compile(&limit).as_ref(), Some(&limit));
            assert_eq!(compile(&nested(MAX_DEPTH)), None);
            assert!(crate::ldap::admit_filter(&limit).is_err());
            let base = nested(MAX_DEPTH - 2);
            assert!(crate::ldap::admit_filter(&base).is_ok());
            let delta = crate::ldap::build_sync_filter(&base, "20260101000000Z");
            assert!(compile(&delta).is_some());
        }
    }

    #[test]
    fn escape_matches_go() {
        assert_eq!(escape("a(b)*\\\u{0}é"), "a\\28b\\29\\2a\\5c\\00\\c3\\a9");
    }
}
