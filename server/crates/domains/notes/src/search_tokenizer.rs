//! In-memory Notes search projections. Callers supply canonical page text and
//! check current access separately for each owner-only source. Never pass a
//! serialized page or a concatenation of page and metadata fields as page text.
//!
//! Tokens retain source order and repetitions. Each projection has its own
//! byte and token budgets. A field boundary always ends a word or CJK run.
#![forbid(unsafe_code)]

use crate::canonical::SEARCH_TEXT_BYTES_MAX;
use unicode_normalization::UnicodeNormalization;

/// Read at most this many original UTF-8 bytes across both fields, stopping
/// before any incomplete scalar. Normalization happens after this limit.
pub const MAX_INPUT_BYTES: usize = SEARCH_TEXT_BYTES_MAX;
/// Keep the first tokens in document order, including overlapping bigrams.
pub const MAX_TOKENS: usize = 4096;

/// Only visible page fields can contribute to this projection. Shared index
/// writers should require this type so private projections cannot be supplied.
///
/// ```compile_fail,E0308
/// use setjoin_notes::search_tokenizer::{OwnerPrivateIndexDoc, SharedIndexDoc};
/// fn index_shared(_: &SharedIndexDoc) {}
/// let private = OwnerPrivateIndexDoc::from_metadata(Some("mail"), None);
/// index_shared(&private);
/// ```
pub struct SharedIndexDoc(Vec<String>);

impl SharedIndexDoc {
    /// Supply the page title and the output of `canonical::search_text`.
    pub fn from_page(title: &str, search_text: &str) -> Self {
        Self(tokenize([title, search_text]))
    }

    pub fn tokens(&self) -> &[String] {
        &self.0
    }
}

/// A separate owner-only supplement. No conversion to `SharedIndexDoc`.
/// Omit unavailable sources, including mail without a current read grant.
pub struct OwnerPrivateIndexDoc(Vec<String>);

impl OwnerPrivateIndexDoc {
    pub fn from_metadata(mail_ref: Option<&str>, import_origin: Option<&str>) -> Self {
        Self(tokenize([
            mail_ref.unwrap_or_default(),
            import_origin.unwrap_or_default(),
        ]))
    }

    pub fn owner_tokens(&self) -> &[String] {
        &self.0
    }
}

fn tokenize(fields: [&str; 2]) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut remaining = MAX_INPUT_BYTES;
    for field in fields {
        let Some(prefix) = field.get(..field.floor_char_boundary(remaining)) else {
            break;
        };
        let mut chars = prefix.nfc().peekable();
        let mut previous_cjk = false;
        while let Some(ch) = chars.next() {
            if is_cjk(ch) {
                if let Some(&next) = chars.peek().filter(|&&c| is_cjk(c)) {
                    tokens.push(String::from_iter([ch, next]));
                } else if !previous_cjk {
                    // Preserve isolated characters without adding a trailing unigram.
                    tokens.push(ch.to_string());
                }
                previous_cjk = true;
            } else {
                // Anything outside the word allowlist (including controls,
                // BiDi formatting and punctuation) breaks both kinds of runs.
                previous_cjk = false;
                if is_word_char(ch) {
                    let mut word = String::new();
                    let mut letter = ch;
                    loop {
                        fold_into(letter, &mut word);
                        // NFC leaves lowercase i followed by a combining dot decomposed.
                        if letter == 'i' {
                            chars.next_if_eq(&'\u{0307}');
                        }
                        let Some(next) = chars.next_if(|&c| is_word_char(c)) else {
                            break;
                        };
                        letter = next;
                    }
                    tokens.push(word);
                }
            }
            if tokens.len() >= MAX_TOKENS {
                return tokens;
            }
        }
        // Do not skip a split scalar to spend leftover bytes on the next field.
        let Some(left) = remaining.checked_sub(field.len()) else {
            break;
        };
        remaining = left;
    }
    tokens
}

fn is_word_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric()
        || matches!(ch, '０'..='９' | 'Ａ'..='Ｚ' | 'ａ'..='ｚ')
        || (matches!(ch,
            '\u{00c0}'..='\u{02af}' | '\u{1e00}'..='\u{1eff}' | '\u{2c60}'..='\u{2c7f}'
            | '\u{a720}'..='\u{a7ff}' | '\u{ab30}'..='\u{ab6f}' | '\u{fb00}'..='\u{fb06}'
        ) && ch.is_alphabetic())
}

fn fold_into(ch: char, word: &mut String) {
    match ch {
        '\u{0130}' => word.push('i'),
        'ß' | 'ẞ' => word.push_str("ss"),
        'ſ' => word.push('s'),
        // Restrict compatibility expansion to ligatures and fullwidth
        // alphanumerics. Expanding arbitrary letters can insert punctuation.
        '\u{fb00}'..='\u{fb06}' | '０'..='９' | 'Ａ'..='Ｚ' | 'ａ'..='ｚ' => {
            word.extend(std::iter::once(ch).nfkc().flat_map(char::to_lowercase));
        }
        _ => word.extend(ch.to_lowercase()),
    }
}

fn is_cjk(ch: char) -> bool {
    // Han (including supplementary planes), Kana and Hangul. Exclude
    // punctuation within these blocks, e.g. the Katakana middle dot.
    matches!(ch,
        '々' | '〇' | '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}' | '\u{f900}'..='\u{faff}'
        | '\u{20000}'..='\u{2ee5f}' | '\u{2f800}'..='\u{2fa1f}' | '\u{30000}'..='\u{3347f}'
        | '\u{3040}'..='\u{30ff}' | '\u{31f0}'..='\u{31ff}' | '\u{ff66}'..='\u{ff9f}'
        | '\u{1aff0}'..='\u{1afff}' | '\u{1b000}'..='\u{1b16f}'
        | '\u{1100}'..='\u{11ff}' | '\u{3130}'..='\u{318f}' | '\u{a960}'..='\u{a97f}'
        | '\u{ac00}'..='\u{d7ff}'
    ) && ch.is_alphabetic()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_runs_preserve_order_repetitions_and_singletons() {
        let text = "Rust42中文搜索API猫Go 한국어 かなカナ 𠀀字 Go";
        let expected = [
            "rust42", "中文", "文搜", "搜索", "api", "猫", "go", "한국", "국어", "かな", "なカ",
            "カナ", "𠀀字", "go",
        ];
        assert_eq!(SharedIndexDoc::from_page("", text).tokens(), expected);
        assert_eq!(SharedIndexDoc::from_page(text, "").tokens(), expected);
    }

    #[test]
    fn folds_latin_including_decomposed_accents_and_expansions() {
        let page = SharedIndexDoc::from_page("CAFÉ Cafe\u{301}", "Straße STRAẞE oﬃce ſet");
        assert_eq!(
            page.tokens(),
            ["café", "café", "strasse", "strasse", "office", "set"]
        );
    }

    #[test]
    fn dotted_i_folds_to_a_single_stable_word() {
        for input in ["İSTANBUL", "i\u{0307}stanbul", "I\u{0307}STANBUL"] {
            let page = SharedIndexDoc::from_page("", input);
            assert_eq!(page.tokens(), ["istanbul"]);
            let again = SharedIndexDoc::from_page("", &page.tokens().join(" "));
            assert_eq!(again.tokens(), page.tokens());
        }
        assert_eq!(tokenize(["q\u{0307}b", ""]), ["q", "b"]);
    }

    #[test]
    fn fullwidth_words_fold_without_expanding_symbols_or_inserting_punctuation() {
        let page = SharedIndexDoc::from_page("Ａpi４２東京２０２６", "Ŀ™Ｘ");
        assert_eq!(page.tokens(), ["api42", "東京", "2026", "ŀ", "x"]);
    }

    #[test]
    fn separators_never_join_words_or_form_bigrams() {
        let page = SharedIndexDoc::from_page(
            "A\0B\u{7f}C\u{202e}D\u{2066}E\u{2069}F",
            "中\u{200f}文、日・本！a×b÷c—d_e™",
        );
        assert_eq!(
            page.tokens(),
            ["a", "b", "c", "d", "e", "f", "中", "文", "日", "本", "a", "b", "c", "d", "e"]
        );
        assert!(SharedIndexDoc::from_page("", "\t…\u{061c}\u{202c}\n")
            .tokens()
            .is_empty());
    }

    #[test]
    fn page_and_owner_metadata_have_independent_projections() {
        let page = SharedIndexDoc::from_page("Public中", "文Body");
        let owner = OwnerPrivateIndexDoc::from_metadata(Some("MailOnly"), Some("OriginOnly"));
        assert_eq!(page.tokens(), ["public", "中", "文", "body"]);
        assert_eq!(owner.owner_tokens(), ["mailonly", "originonly"]);
        assert_eq!(
            OwnerPrivateIndexDoc::from_metadata(None, Some("OriginOnly")).owner_tokens(),
            ["originonly"]
        );
        assert!(OwnerPrivateIndexDoc::from_metadata(None, None)
            .owner_tokens()
            .is_empty());
    }

    #[test]
    fn byte_limit_counts_original_bytes_across_fields_without_splitting_utf8() {
        let padding = " ".repeat(MAX_INPUT_BYTES.saturating_sub("中".len()));
        let page = SharedIndexDoc::from_page(&padding, "中文tail");
        assert_eq!(page.tokens(), ["中"]);
        let split = format!("{padding}𠀀");
        assert!(SharedIndexDoc::from_page(&split, "x").tokens().is_empty());
        let exact = "A".repeat(MAX_INPUT_BYTES);
        assert_eq!(
            SharedIndexDoc::from_page(&exact, "tail").tokens(),
            ["a".repeat(MAX_INPUT_BYTES)]
        );
    }

    #[test]
    fn token_limit_applies_across_fields_to_both_kinds_of_runs() {
        let text = "中文".repeat(MAX_TOKENS);
        let page = SharedIndexDoc::from_page("First", &text);
        assert_eq!(page.tokens().len(), MAX_TOKENS);
        assert_eq!(page.tokens().first().map(String::as_str), Some("first"));
        assert_eq!(page.tokens().last().map(String::as_str), Some("中文"));
        let mail = "a ".repeat(MAX_TOKENS);
        let owner = OwnerPrivateIndexDoc::from_metadata(Some(&mail), Some("tail"));
        assert_eq!(owner.owner_tokens().len(), MAX_TOKENS);
        assert!(owner.owner_tokens().iter().all(|token| token == "a"));
    }
}
