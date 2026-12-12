//! Go's `ssrf.ValidateURL`: the cheap fail-fast check at subscribe time. A host
//! name that later resolves to an internal address is the fetcher's dial-time
//! guard to refuse; this rejects bad schemes, missing hosts, literal internal
//! addresses, ASCII control bytes, and malformed percent-escapes in path/fragment
//! (matching Go's `net/url.Parse`, which validates path/fragment escapes while
//! retaining `RawQuery`; #295).
pub use setjoin_authz::ssrf::{blocked, valid_url};

#[cfg(test)]
mod tests {
    use super::valid_url;

    #[test]
    fn valid_url_rejects_malformed_path_and_fragment_escapes_295() {
        assert!(valid_url("https://example.com/a%20b/c%2Fd?q=%zz#frag%20ok"));
        assert!(!valid_url("https://example.com/bad%zz"));
        assert!(!valid_url("https://example.com/bad%2"));
        assert!(!valid_url("https://example.com/bad%"));
        assert!(!valid_url("https://example.com/ok#bad%zz"));
        assert!(!valid_url("https://example.com/ctrl\x01path"));
        assert!(!valid_url("http://127.0.0.1/ok"));
        assert!(!valid_url("ftp://example.com/ok"));
    }
}
