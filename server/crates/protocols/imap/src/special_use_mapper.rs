//! RFC 6154 SPECIAL-USE and RFC 5819 LIST-STATUS for one authenticated
//! mailbox snapshot. Resolve roles from authoritative tag identities before
//! applying LIST filters. Localized paths are presentation data only.
//! The caller supplies fresh ACLs, owns pattern matching and the tagged reply.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::EffectiveRights;
use crate::idle_notify::FolderKey;
use crate::shared_namespace::Permission;
use base64::{
    alphabet::IMAP_MUTF7,
    engine::general_purpose::{GeneralPurpose, NO_PAD},
    Engine,
};

/// Applies to both decoded UTF-8 and unquoted wire names. Even two fully
/// escaped names plus the fixed fields fit comfortably within 64 KiB.
pub const MAX_NAME_BYTES: usize = 4096;
const MODIFIED_BASE64: GeneralPurpose = GeneralPurpose::new(&IMAP_MUTF7, NO_PAD);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Sent,
    Drafts,
    Trash,
    Junk,
    Archive,
}

impl Role {
    pub const fn attribute(self) -> &'static str {
        match self {
            Self::Sent => "\\Sent",
            Self::Drafts => "\\Drafts",
            Self::Trash => "\\Trash",
            Self::Junk => "\\Junk",
            Self::Archive => "\\Archive",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    pub key: FolderKey,
    pub role: Role,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NameEncoding {
    ModifiedUtf7,
    Utf8,
}

#[derive(Clone, Copy, Debug)]
pub struct ListOptions {
    pub encoding: NameEncoding,
    pub delimiter: char,
    /// LIST (SPECIAL-USE) selects only folders carrying an attribute.
    /// RETURN (SPECIAL-USE) by itself leaves this false.
    pub special_use_only: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Counts {
    pub key: FolderKey,
    pub messages: u32,
    pub unseen: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    ConflictingBindings,
    InvalidName,
    InvalidDelimiter,
    InvalidCounts,
}

pub struct SpecialUseMap<'a> {
    user_id: i64,
    mailbox_id: i64,
    bindings: &'a [Binding],
}

impl<'a> SpecialUseMap<'a> {
    /// Validate the complete mapping independently of any LIST request.
    /// Neither a role nor a folder can occur twice, even in identical rows.
    pub fn new(user_id: i64, mailbox_id: i64, bindings: &'a [Binding]) -> Result<Self, Error> {
        if user_id <= 0 || mailbox_id <= 0 {
            return Err(Error::InvalidScope);
        }
        if bindings.len() > 5 {
            return Err(Error::ConflictingBindings);
        }
        let map = Self {
            user_id,
            mailbox_id,
            bindings,
        };
        let mut remaining = bindings;
        while let Some((binding, rest)) = remaining.split_first() {
            if !map.in_scope(binding.key) {
                return Err(Error::InvalidScope);
            }
            if rest
                .iter()
                .any(|other| other.role == binding.role || other.key.tag_id == binding.key.tag_id)
            {
                return Err(Error::ConflictingBindings);
            }
            remaining = rest;
        }
        Ok(map)
    }

    fn in_scope(&self, key: FolderKey) -> bool {
        key.user_id == self.user_id && key.mailbox_id == self.mailbox_id && key.tag_id > 0
    }

    /// Project one decoded path using the effective rights for this exact key.
    /// Missing, foreign and unlistable folders all produce no bytes. For
    /// ordinary LIST pass `|_| None`. For RETURN (STATUS (MESSAGES UNSEEN))
    /// read counts from the same snapshot only when the callback runs.
    pub fn list_response(
        &self,
        key: FolderKey,
        name: &str,
        rights: &EffectiveRights,
        options: ListOptions,
        counts_for: impl FnOnce(FolderKey) -> Option<Counts>,
    ) -> Result<Option<String>, Error> {
        if !self.in_scope(key) || !rights.allows(Permission::Lookup) {
            return Ok(None);
        }
        let binding = self.bindings.iter().find(|binding| binding.key == key);
        if options.special_use_only && binding.is_none() {
            return Ok(None);
        }
        let attribute = binding.map_or("", |binding| binding.role.attribute());
        if !options.delimiter.is_ascii_graphic() || matches!(options.delimiter, '*' | '%') {
            return Err(Error::InvalidDelimiter);
        }
        let delimiter = quote(&options.delimiter.to_string());
        let quoted = quote(&options.encoding.encode(name)?);
        let mut response = format!("* LIST ({attribute}) {delimiter} {quoted}\r\n");
        // RFC 4314 distinguishes lookup from read. Never probe counters
        // (even for validity) for a lookup-only grant.
        if rights.allows(Permission::Read) {
            if let Some(counts) = counts_for(key) {
                if counts.key != key || counts.unseen > counts.messages {
                    return Err(Error::InvalidCounts);
                }
                response.push_str(&format!(
                    "* STATUS {quoted} (MESSAGES {} UNSEEN {})\r\n",
                    counts.messages, counts.unseen
                ));
            }
        }
        Ok(Some(response))
    }
}

fn quote(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

// As in shared_namespace, accept concrete paths only. Also reject Unicode
// line separators and bidi controls that could disguise the displayed path.
fn validate_name(name: &str) -> Result<(), Error> {
    if name.is_empty()
        || name.len() > MAX_NAME_BYTES
        || name.chars().any(|ch| {
            ch.is_control()
                || matches!(
                    ch,
                    '*' | '%' | '\u{061c}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
                        | '\u{2028}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{feff}'
                )
        })
    {
        return Err(Error::InvalidName);
    }
    Ok(())
}

impl NameEncoding {
    /// Encode a decoded path, without IMAP quoted-string escaping.
    pub fn encode(self, name: &str) -> Result<String, Error> {
        validate_name(name)?;
        if self == Self::Utf8 {
            return Ok(name.to_owned());
        }
        // RFC 3501 §5.1.3 shifts a maximal non-ASCII run as UTF-16BE.
        let mut out = String::new();
        let mut run = Vec::new();
        for ch in name.chars() {
            if ch.is_ascii() {
                flush_run(&mut run, &mut out);
                out.push(ch);
                if ch == '&' {
                    out.push('-');
                }
            } else {
                for unit in ch.encode_utf16(&mut [0; 2]) {
                    run.extend_from_slice(&unit.to_be_bytes());
                }
            }
        }
        flush_run(&mut run, &mut out);
        if out.len() > MAX_NAME_BYTES {
            return Err(Error::InvalidName);
        }
        Ok(out)
    }

    /// Decode an already unquoted wire name. Reject invalid UTF-8, malformed
    /// shifts and noncanonical spellings instead of aliasing another path.
    pub fn decode(self, wire: &[u8]) -> Result<String, Error> {
        if wire.len() > MAX_NAME_BYTES {
            return Err(Error::InvalidName);
        }
        let text = std::str::from_utf8(wire).map_err(|_| Error::InvalidName)?;
        if self == Self::Utf8 {
            validate_name(text)?;
            return Ok(text.to_owned());
        }
        if !text.is_ascii() {
            return Err(Error::InvalidName);
        }
        let mut rest = text;
        let mut name = String::new();
        while let Some((plain, shifted)) = rest.split_once('&') {
            name.push_str(plain);
            let (encoded, tail) = shifted.split_once('-').ok_or(Error::InvalidName)?;
            rest = tail;
            if encoded.is_empty() {
                name.push('&');
                continue;
            }
            let mut bytes = MODIFIED_BASE64
                .decode(encoded)
                .map_err(|_| Error::InvalidName)?
                .into_iter();
            let mut units = Vec::new();
            while let Some(high) = bytes.next() {
                let low = bytes.next().ok_or(Error::InvalidName)?;
                units.push(u16::from_be_bytes([high, low]));
            }
            name.push_str(&String::from_utf16(&units).map_err(|_| Error::InvalidName)?);
        }
        name.push_str(rest);
        // Re-encoding also validates decoded controls, shifted ASCII and
        // adjacent shifts that should have been a single run.
        if self.encode(&name)? != text {
            return Err(Error::InvalidName);
        }
        Ok(name)
    }
}

fn flush_run(run: &mut Vec<u8>, out: &mut String) {
    if !run.is_empty() {
        out.push('&');
        MODIFIED_BASE64.encode_string(run.as_slice(), out);
        out.push('-');
        run.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, DelegateRole};
    use crate::shared_namespace::Grant;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;
    use NameEncoding::{ModifiedUtf7, Utf8};

    const KEY: FolderKey = FolderKey {
        user_id: 7,
        mailbox_id: 11,
        tag_id: 13,
    };
    const OTHER: FolderKey = FolderKey { tag_id: 14, ..KEY };
    const SENT: Binding = Binding {
        key: KEY,
        role: Role::Sent,
    };
    const LIST: ListOptions = ListOptions {
        encoding: Utf8,
        delimiter: '/',
        special_use_only: false,
    };

    fn reviewer(removed: &str) -> EffectiveRights {
        evaluate(DelegateRole::Reviewer.grant(), removed)
    }

    #[test]
    fn localized_paths_and_renames_follow_the_tag_only() {
        let bindings = [
            SENT,
            Binding {
                key: OTHER,
                role: Role::Drafts,
            },
            Binding {
                key: FolderKey { tag_id: 15, ..KEY },
                role: Role::Trash,
            },
            Binding {
                key: FolderKey { tag_id: 16, ..KEY },
                role: Role::Junk,
            },
            Binding {
                key: FolderKey { tag_id: 17, ..KEY },
                role: Role::Archive,
            },
        ];
        let map = SpecialUseMap::new(7, 11, &bindings).unwrap();
        let rights = reviewer("");
        for (binding, (name, flag)) in bindings.iter().zip([
            ("已发送", "\\Sent"),
            ("Entwürfe", "\\Drafts"),
            ("Papierkorb", "\\Trash"),
            ("垃圾邮件", "\\Junk"),
            ("Archiv", "\\Archive"),
        ]) {
            let line = map.list_response(binding.key, name, &rights, LIST, |_| None);
            assert_eq!(
                line,
                Ok(Some(format!("* LIST ({flag}) \"/\" \"{name}\"\r\n")))
            );
        }
        let renamed = map.list_response(KEY, "Shared/Gesendet", &rights, LIST, |_| None);
        assert_eq!(
            renamed.unwrap().as_deref(),
            Some("* LIST (\\Sent) \"/\" \"Shared/Gesendet\"\r\n")
        );
        let unbound = FolderKey { tag_id: 18, ..KEY };
        let plain = map.list_response(unbound, "Sent", &rights, LIST, |_| None);
        assert_eq!(
            plain.unwrap().as_deref(),
            Some("* LIST () \"/\" \"Sent\"\r\n")
        );
        let only = ListOptions {
            special_use_only: true,
            ..LIST
        };
        assert_eq!(
            map.list_response(unbound, "Sent", &rights, only, |_| panic!()),
            Ok(None)
        );
        assert_eq!(
            map.list_response(KEY, "已发送", &rights, only, |_| None),
            map.list_response(KEY, "已发送", &rights, LIST, |_| None)
        );
    }

    #[test]
    fn conflicts_fail_the_whole_map_in_either_order() {
        for other in [
            SENT,
            Binding { key: OTHER, ..SENT },
            Binding {
                role: Role::Junk,
                ..SENT
            },
        ] {
            for bindings in [[SENT, other], [other, SENT]] {
                assert!(matches!(
                    SpecialUseMap::new(7, 11, &bindings),
                    Err(Error::ConflictingBindings)
                ));
            }
        }
        assert!(matches!(
            SpecialUseMap::new(7, 11, &[SENT; 6]),
            Err(Error::ConflictingBindings)
        ));
        assert!(matches!(
            SpecialUseMap::new(0, 11, &[]),
            Err(Error::InvalidScope)
        ));
        assert!(matches!(
            SpecialUseMap::new(7, -1, &[]),
            Err(Error::InvalidScope)
        ));
    }

    #[test]
    fn identities_are_scoped_for_both_bindings_and_projection() {
        let map = SpecialUseMap::new(7, 11, &[SENT]).unwrap();
        let rights = reviewer("");
        for key in [
            FolderKey { user_id: 8, ..KEY },
            FolderKey {
                mailbox_id: 12,
                ..KEY
            },
            FolderKey { tag_id: 0, ..KEY },
        ] {
            assert!(matches!(
                SpecialUseMap::new(7, 11, &[Binding { key, ..SENT }]),
                Err(Error::InvalidScope)
            ));
            assert_eq!(
                map.list_response(key, "\r", &rights, LIST, |_| panic!()),
                Ok(None)
            );
        }
        let second = [Binding {
            key: FolderKey {
                mailbox_id: 12,
                ..KEY
            },
            ..SENT
        }];
        assert!(SpecialUseMap::new(7, 12, &second).is_ok());
    }

    #[test]
    fn no_lookup_is_indistinguishable_from_absence_even_for_bad_names() {
        let map = SpecialUseMap::new(7, 11, &[SENT]).unwrap();
        for rights in [
            EffectiveRights::default(),
            evaluate(Grant::Revoked, ""),
            reviewer("-l"),
            reviewer("-?"),
            evaluate(DelegateRole::Owner.grant(), "-l"),
        ] {
            for key in [KEY, OTHER] {
                for name in ["Sent", "", "bad\r\n* STATUS"] {
                    assert_eq!(
                        map.list_response(key, name, &rights, LIST, |_| panic!()),
                        Ok(None)
                    );
                }
            }
        }
        let visible = map.list_response(KEY, "Sent", &reviewer("-r"), LIST, |_| panic!());
        assert_eq!(
            visible.unwrap().as_deref(),
            Some("* LIST (\\Sent) \"/\" \"Sent\"\r\n")
        );
    }

    #[test]
    fn list_and_status_share_exact_quoted_path_and_only_fixed_fields() {
        let map = SpecialUseMap::new(7, 11, &[SENT]).unwrap();
        for (encoding, wire) in [
            (Utf8, "Team.\\\"A\\\"\\\\&已发送"),
            (ModifiedUtf7, "Team.\\\"A\\\"\\\\&-&XfJT0ZAB-"),
        ] {
            let options = ListOptions {
                encoding,
                delimiter: '.',
                ..LIST
            };
            let result = map.list_response(
                KEY,
                "Team.\"A\"\\&已发送",
                &reviewer(""),
                options,
                |key| {
                    Some(Counts {
                        key,
                        messages: u32::MAX,
                        unseen: 0,
                    })
                },
            );
            assert_eq!(result, Ok(Some(format!(
                "* LIST (\\Sent) \".\" \"{wire}\"\r\n* STATUS \"{wire}\" (MESSAGES 4294967295 UNSEEN 0)\r\n"
            ))));
        }
    }

    #[test]
    fn invalid_counts_and_delimiters_never_return_partial_lines() {
        let map = SpecialUseMap::new(7, 11, &[]).unwrap();
        let rights = reviewer("");
        for counts in [
            Counts {
                key: KEY,
                messages: 1,
                unseen: 2,
            },
            Counts {
                key: OTHER,
                messages: 1,
                unseen: 1,
            },
        ] {
            assert_eq!(
                map.list_response(KEY, "A", &rights, LIST, |_| Some(counts)),
                Err(Error::InvalidCounts)
            );
        }
        for delimiter in ['\r', '\n', '\0', '\u{7f}', '*', '%', '你'] {
            let opts = ListOptions { delimiter, ..LIST };
            assert_eq!(
                map.list_response(KEY, "A", &rights, opts, |_| panic!()),
                Err(Error::InvalidDelimiter)
            );
        }
    }

    #[test]
    fn modified_utf7_matches_rfc_example_and_preserves_surrogate_pairs() {
        for (name, wire) in [
            ("~peter/mail/台北/日本語", "~peter/mail/&U,BTFw-/&ZeVnLIqe-"),
            ("&发送📩&", "&-&U9GQAdg93Ok-&-"),
            ("A & B", "A &- B"),
        ] {
            assert_eq!(ModifiedUtf7.encode(name).as_deref(), Ok(wire));
            assert_eq!(ModifiedUtf7.decode(wire.as_bytes()).as_deref(), Ok(name));
            assert_eq!(Utf8.decode(wire.as_bytes()).as_deref(), Ok(wire));
        }
    }

    #[test]
    fn reject_malformed_noncanonical_and_control_shifts() {
        for wire in [
            "台北",
            "&",
            "&AOQ",
            "&AOQ=-",
            "&A/Q-",
            "&AA-",
            "&2AA-",
            "&AEE-",
            "&ACY-",
            "&AOQ-&AOQ-",
            "&AOX-",
            "&AA0ACg-",
            "&AAA-",
            "&AH8-",
            "&AIA-",
            "a&IAs-b",
            "a&,v8-b",
            "&IC4-",
        ] {
            assert_eq!(
                ModifiedUtf7.decode(wire.as_bytes()),
                Err(Error::InvalidName),
                "{wire}"
            );
        }
    }

    #[test]
    fn reject_unsafe_or_oversized_names_before_emitting_or_reading_counts() {
        let map = SpecialUseMap::new(7, 11, &[]).unwrap();
        let rights = reviewer("");
        for encoding in [Utf8, ModifiedUtf7] {
            let opts = ListOptions { encoding, ..LIST };
            for name in [
                "",
                "a\r",
                "a\n",
                "x\r\n* OK",
                "a\0",
                "a\t",
                "a\u{7f}",
                "a\u{85}",
                "a\u{200b}b",
                "a\u{feff}b",
                "a\u{2028}",
                "a\u{202e}",
                "a\u{2066}",
                "a*",
                "a%",
            ] {
                assert_eq!(
                    map.list_response(KEY, name, &rights, opts, |_| panic!()),
                    Err(Error::InvalidName)
                );
                assert_eq!(encoding.decode(name.as_bytes()), Err(Error::InvalidName));
            }
            assert_eq!(encoding.decode(b"\xff"), Err(Error::InvalidName));
            let limit = "a".repeat(MAX_NAME_BYTES);
            assert_eq!(encoding.encode(&limit), Ok(limit.clone()));
            let over = limit + "b";
            assert_eq!(encoding.encode(&over), Err(Error::InvalidName));
            assert_eq!(encoding.decode(over.as_bytes()), Err(Error::InvalidName));
        }
        assert_eq!(
            ModifiedUtf7.encode(&"&".repeat(MAX_NAME_BYTES)),
            Err(Error::InvalidName)
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x6154_5819),
            ..ProptestConfig::default()
        })]

        #[test]
        fn accepted_names_round_trip_without_wire_controls(name in ".{0,128}") {
            for encoding in [ModifiedUtf7, Utf8] {
                if let Ok(wire) = encoding.encode(&name) {
                    prop_assert!(!wire.chars().any(char::is_control));
                    prop_assert!(encoding == Utf8 || wire.is_ascii());
                    prop_assert_eq!(encoding.decode(wire.as_bytes()), Ok(name.clone()));
                }
            }
        }

        #[test]
        fn accepted_wire_names_have_one_spelling(
            wire in prop_oneof![
                proptest::collection::vec(any::<u8>(), 0..256),
                "[ -~]{0,128}".prop_map(String::into_bytes),
                "&[A-Za-z0-9+,]{0,64}-".prop_map(String::into_bytes),
            ]
        ) {
            for encoding in [ModifiedUtf7, Utf8] {
                if let Ok(name) = encoding.decode(&wire) {
                    prop_assert!(!name.chars().any(char::is_control));
                    prop_assert_eq!(encoding.encode(&name).map(String::into_bytes), Ok(wire.clone()));
                }
            }
        }
    }
}
