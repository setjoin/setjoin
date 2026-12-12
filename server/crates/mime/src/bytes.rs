//! Byte-safe operations shared by MIME, the archive writer and spam tokenizer.

/// First Unicode scalar and byte count. Consumers distinguish malformed input
/// (error marker, one byte) from a literal replacement character (three bytes).
pub fn decode_rune(bytes: &[u8]) -> (u32, usize) {
    const INVALID: u32 = char::REPLACEMENT_CHARACTER as u32;
    let Some(&first) = bytes.first() else {
        return (INVALID, 0);
    };
    if first.is_ascii() {
        return (u32::from(first), 1);
    }
    let width = first.leading_ones() as usize;
    if !(2..=4).contains(&width) {
        return (INVALID, 1);
    }
    bytes
        .get(..width)
        .and_then(|word| std::str::from_utf8(word).ok())
        .and_then(|word| word.chars().next())
        .map_or((INVALID, 1), |c| (u32::from(c), width))
}

/// Fold ASCII protocol names without changing opaque bytes or their offsets.
pub fn to_lower(bytes: &[u8]) -> Vec<u8> {
    bytes.to_ascii_lowercase()
}
pub fn trim_space(bytes: &[u8]) -> &[u8] {
    std::str::from_utf8(bytes).map_or_else(|_| bytes.trim_ascii(), |text| text.trim().as_bytes())
}
pub fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}
