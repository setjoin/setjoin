//! One decoded OAL from the OAB v4 publisher's `oab.xml` (MS-OXWOAB).
//! The Full and Diff sequence numbers identify MS-OXOAB revisions, independent
//! of the serial in the decoded OAB_HDR. The caller authenticates the manifest,
//! decodes XML, and supplies a digest implementation for the raw downloads.
//!
//! This checks 3.2 differential framing before LZX processing. A decoder must
//! also enforce the verified sizes while writing and check the resulting CRCs.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

pub const VERSION: u32 = 32;
pub const MAX_DIFFS: usize = 64;
pub const MAX_FILE_BYTES: u32 = 128 << 20;
pub const MAX_EXPANSION_RATIO: u64 = 100;
const MAX_DOWNLOAD_BYTES: u32 = 256 << 20;
const MAX_BLOCK_BYTES: u32 = 32 << 20;
const MAX_BLOCKS: usize = 65_536;
const OAB_HEADER_BYTES: u32 = 12;
// Envelope, one block header and at least one payload byte.
const MIN_FULL_BYTES: u32 = 16 + 16 + 1;
const MIN_DIFF_BYTES: u32 = 28 + 16 + 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    WrongScope,
    InvalidAddressList,
    InvalidFilename,
    InvalidSequence,
    InvalidVersion,
    InvalidDigest,
    DigestUnavailable,
    DigestMismatch,
    InvalidSize,
    LimitExceeded,
    ExpansionLimit,
    WrongSource,
    InvalidBlock,
    Truncated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Digest {
    Sha1([u8; 20]),
    Sha256([u8; 32]),
}

/// Use a trusted hash implementation. Return None for a disabled algorithm.
/// SHA-1 is for legacy manifests only. Never fall back to it after a mismatch.
pub trait DigestProvider {
    fn sha1(&self, bytes: &[u8]) -> Option<[u8; 20]>;
    fn sha256(&self, bytes: &[u8]) -> Option<[u8; 32]>;
}

impl Digest {
    /// Decode the SHA attribute. Its exact hex width selects the algorithm.
    pub fn from_hex(value: &str) -> Result<Self, Error> {
        fn decode<const N: usize>(mut value: &str) -> Result<[u8; N], Error> {
            let mut bytes = [0; N];
            for byte in &mut bytes {
                let (pair, rest) = value.split_at_checked(2).ok_or(Error::InvalidDigest)?;
                if !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(Error::InvalidDigest);
                }
                *byte = u8::from_str_radix(pair, 16).map_err(|_| Error::InvalidDigest)?;
                value = rest;
            }
            Ok(bytes)
        }

        match value.len() {
            40 => decode(value).map(Self::Sha1),
            64 => decode(value).map(Self::Sha256),
            _ => Err(Error::InvalidDigest),
        }
    }

    pub fn verify(&self, bytes: &[u8], provider: &impl DigestProvider) -> Result<(), Error> {
        let actual = match self {
            Self::Sha1(_) => provider.sha1(bytes).map(Self::Sha1),
            Self::Sha256(_) => provider.sha256(bytes).map(Self::Sha256),
        }
        .ok_or(Error::DigestUnavailable)?;
        if actual != *self {
            return Err(Error::DigestMismatch);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub abp_id: i64,
}

/// Full or Diff element. The element text is a decoded basename.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct File<'a> {
    pub filename: &'a str,
    pub seq: u32,
    pub ver: u32,
    pub size: u32,
    pub uncompressed_size: u32,
    pub sha: Digest,
}

#[derive(Debug)]
pub struct Manifest<'a> {
    /// Trusted publication binding, obtained independently of the patch URL.
    pub scope: Scope,
    pub id: &'a str,
    pub dn: &'a str,
    pub name: &'a str,
    pub full: File<'a>,
    /// Oldest first, ending at the current Full revision.
    pub diffs: &'a [File<'a>],
}

/// Size and CRC refer to the uncompressed address book.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Revision {
    pub seq: u32,
    pub size: u32,
    pub crc: u32,
}

impl Revision {
    // The oldest parent can predate the retained Diffs. Otherwise the Diff
    // that produced this revision also specifies its decoded size.
    pub(crate) fn valid_source_size<'a>(self, mut diffs: impl Iterator<Item = File<'a>>) -> bool {
        (OAB_HEADER_BYTES..=MAX_FILE_BYTES).contains(&self.size)
            && !diffs.any(|file| file.seq == self.seq && file.uncompressed_size != self.size)
    }
}

fn check_expansion(encoded: u32, decoded: u32) -> Result<(), Error> {
    if encoded == 0 || decoded == 0 {
        return Err(Error::InvalidSize);
    }
    if encoded > MAX_FILE_BYTES || decoded > MAX_FILE_BYTES {
        return Err(Error::LimitExceeded);
    }
    let limit = u64::from(encoded)
        .checked_mul(MAX_EXPANSION_RATIO)
        .ok_or(Error::LimitExceeded)?;
    if u64::from(decoded) > limit {
        return Err(Error::ExpansionLimit);
    }
    Ok(())
}

impl File<'_> {
    fn validate(&self) -> Result<(), Error> {
        let name = self.filename;
        if name.is_empty()
            || name.len() > 255
            || name.starts_with('.')
            || name.ends_with('.')
            || name.contains("..")
            || name.eq_ignore_ascii_case("oab.xml")
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.&'".contains(&b))
        {
            return Err(Error::InvalidFilename);
        }
        if self.ver != VERSION {
            return Err(Error::InvalidVersion);
        }
        if self.seq == 0 {
            return Err(Error::InvalidSequence);
        }
        if self.uncompressed_size < OAB_HEADER_BYTES {
            return Err(Error::InvalidSize);
        }
        check_expansion(self.size, self.uncompressed_size)
    }

    /// Check the exact wire length and SHA before handing bytes to a decoder.
    pub fn verify_download(
        &self,
        bytes: &[u8],
        provider: &impl DigestProvider,
    ) -> Result<(), Error> {
        self.validate()?;
        if u32::try_from(bytes.len()) != Ok(self.size) {
            return Err(Error::InvalidSize);
        }
        self.sha.verify(bytes, provider)
    }
}

impl Manifest<'_> {
    pub fn validate(&self, authorized: Scope) -> Result<(), Error> {
        if authorized.tenant_id <= 0 || authorized.abp_id <= 0 || self.scope != authorized {
            return Err(Error::WrongScope);
        }
        if self.diffs.len() > MAX_DIFFS {
            return Err(Error::LimitExceeded);
        }
        for value in [self.id, self.dn, self.name] {
            if value.len() > 1024 || value.trim().is_empty() || !value.chars().all(xml_char) {
                return Err(Error::InvalidAddressList);
            }
        }
        if self.full.size < MIN_FULL_BYTES
            || self.diffs.iter().any(|file| file.size < MIN_DIFF_BYTES)
        {
            return Err(Error::InvalidSize);
        }
        let mut budget = MAX_DOWNLOAD_BYTES;
        let mut names = BTreeSet::new();
        for file in std::iter::once(&self.full).chain(self.diffs) {
            file.validate()?;
            if !names.insert(file.filename.to_ascii_lowercase()) {
                return Err(Error::InvalidFilename);
            }
            budget = budget.checked_sub(file.size).ok_or(Error::LimitExceeded)?;
        }

        let mut expected = self.full.seq;
        for diff in self.diffs.iter().rev() {
            if diff.seq != expected || diff.seq <= 1 {
                return Err(Error::InvalidSequence);
            }
            expected = expected.checked_sub(1).ok_or(Error::InvalidSequence)?;
        }
        if self
            .diffs
            .last()
            .is_some_and(|diff| diff.uncompressed_size != self.full.uncompressed_size)
        {
            return Err(Error::InvalidSize);
        }
        Ok(())
    }

    /// Check before fetching. The local path convention is /OAB/{tenant}/{abp}/{filename}
    /// on the trusted origin. Do not normalize, decode or follow unchecked redirects.
    pub fn next_patch(
        &self,
        authorized: Scope,
        base: Revision,
        url: &str,
    ) -> Result<&File<'_>, Error> {
        self.validate(authorized)?;
        let seq = base.seq.checked_add(1).ok_or(Error::InvalidSequence)?;
        let diff = self
            .diffs
            .iter()
            .find(|file| file.seq == seq)
            .ok_or(Error::InvalidSequence)?;
        let Scope { tenant_id, abp_id } = authorized;
        if url != format!("/OAB/{tenant_id}/{abp_id}/{}", diff.filename) {
            return Err(Error::WrongScope);
        }
        if !base.valid_source_size(self.diffs.iter().copied()) {
            return Err(Error::WrongSource);
        }
        Ok(diff)
    }

    /// Use the cached revision for this authenticated OAL. The result describes
    /// the expected target. Only advance the cache after successful decoding.
    pub fn verify_patch(
        &self,
        authorized: Scope,
        base: Revision,
        url: &str,
        bytes: &[u8],
        provider: &impl DigestProvider,
    ) -> Result<Revision, Error> {
        let diff = self.next_patch(authorized, base, url)?;
        diff.verify_download(bytes, provider)?;
        verify_envelope(diff, base, bytes)
    }
}

fn xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r') || (c >= ' ' && !matches!(c, '\u{fffe}' | '\u{ffff}'))
}

fn word(input: &mut &[u8]) -> Result<u32, Error> {
    let (bytes, rest) = input.split_first_chunk().ok_or(Error::Truncated)?;
    *input = rest;
    Ok(u32::from_le_bytes(*bytes))
}

fn verify_envelope(file: &File<'_>, base: Revision, mut input: &[u8]) -> Result<Revision, Error> {
    if word(&mut input)? != 3 || word(&mut input)? != 2 {
        return Err(Error::InvalidVersion);
    }
    let block_max = word(&mut input)?;
    if !(1..=MAX_BLOCK_BYTES).contains(&block_max) {
        return Err(Error::InvalidBlock);
    }
    let source_size = word(&mut input)?;
    let target_size = word(&mut input)?;
    let source_crc = word(&mut input)?;
    let target_crc = word(&mut input)?;
    if source_size != base.size || source_crc != base.crc {
        return Err(Error::WrongSource);
    }
    if target_size != file.uncompressed_size {
        return Err(Error::InvalidSize);
    }

    let mut source_left = source_size;
    let mut target_left = target_size;
    for _ in 0..MAX_BLOCKS {
        let encoded = word(&mut input)?;
        let decoded = word(&mut input)?;
        let source = word(&mut input)?;
        let _target_block_crc = word(&mut input)?;
        if encoded > MAX_BLOCK_BYTES || decoded > block_max || source > block_max {
            return Err(Error::InvalidBlock);
        }
        // Charge only patch payload, never header, padding or reference data.
        check_expansion(encoded, decoded)?;
        source_left = source_left.checked_sub(source).ok_or(Error::InvalidSize)?;
        target_left = target_left.checked_sub(decoded).ok_or(Error::InvalidSize)?;
        let len = usize::try_from(encoded).map_err(|_| Error::LimitExceeded)?;
        input = input.get(len..).ok_or(Error::Truncated)?;
        if target_left == 0 {
            if !input.is_empty() {
                return Err(Error::InvalidSize);
            }
            return Ok(Revision {
                seq: file.seq,
                size: target_size,
                crc: target_crc,
            });
        }
    }
    Err(Error::LimitExceeded)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 12,
        abp_id: 7,
    };
    const URL: &str = "/OAB/12/7/3.binpatch";
    const BASE: Revision = Revision {
        seq: 2,
        size: 12,
        crc: 11,
    };
    const PATCH: [u32; 12] = [3, 2, 32, 12, 16, 11, 22, 4, 16, 12, 0, 42];
    const SHA1: &str = "6258b2c249859a9e6e5225b5f506d526e084f104";
    const SHA256: &str = "A54CBCFE9EFB7832AA9BF78378951E1D6FEAE890BA1F14CF7502BCFD691B1545";

    fn words(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    // Independently computed hashes of the publisher's complete 3.2 fixture.
    struct FixtureHashes;

    impl DigestProvider for FixtureHashes {
        fn sha1(&self, bytes: &[u8]) -> Option<[u8; 20]> {
            (bytes == words(&PATCH)).then_some([
                0x62, 0x58, 0xb2, 0xc2, 0x49, 0x85, 0x9a, 0x9e, 0x6e, 0x52, 0x25, 0xb5, 0xf5, 0x06,
                0xd5, 0x26, 0xe0, 0x84, 0xf1, 0x04,
            ])
        }

        fn sha256(&self, bytes: &[u8]) -> Option<[u8; 32]> {
            (bytes == words(&PATCH)).then_some([
                0xa5, 0x4c, 0xbc, 0xfe, 0x9e, 0xfb, 0x78, 0x32, 0xaa, 0x9b, 0xf7, 0x83, 0x78, 0x95,
                0x1e, 0x1d, 0x6f, 0xea, 0xe8, 0x90, 0xba, 0x1f, 0x14, 0xcf, 0x75, 0x02, 0xbc, 0xfd,
                0x69, 0x1b, 0x15, 0x45,
            ])
        }
    }

    fn diff() -> File<'static> {
        File {
            filename: "3.binpatch",
            seq: 3,
            ver: VERSION,
            size: 48,
            uncompressed_size: 16,
            sha: Digest::from_hex(SHA256).unwrap(),
        }
    }

    fn manifest<'a>(diffs: &'a [File<'a>]) -> Manifest<'a> {
        Manifest {
            scope: SCOPE,
            id: "team",
            dn: "/o=Team",
            name: "Team & Partners",
            full: File {
                filename: "full.lzx",
                ..diff()
            },
            diffs,
        }
    }

    #[test]
    fn both_digest_widths_verify_the_complete_download() {
        let bytes = words(&PATCH);
        for hex in [SHA1, SHA256] {
            let mut file = diff();
            file.sha = Digest::from_hex(hex).unwrap();
            let files = [file];
            let book = manifest(&files);
            assert_eq!(
                book.verify_patch(SCOPE, BASE, URL, &bytes, &FixtureHashes),
                Ok(Revision {
                    seq: 3,
                    size: 16,
                    crc: 22
                })
            );
            let bad = hex.replacen('5', "0", 1);
            file.sha = Digest::from_hex(&bad).unwrap();
            assert_eq!(
                manifest(&[file]).verify_patch(SCOPE, BASE, URL, &bytes, &FixtureHashes),
                Err(Error::DigestMismatch)
            );
        }
        let mut changed = bytes;
        changed[47] ^= 1;
        assert_eq!(
            diff().verify_download(&changed, &FixtureHashes),
            Err(Error::DigestUnavailable)
        );
        changed.pop();
        assert_eq!(
            diff().verify_download(&changed, &FixtureHashes),
            Err(Error::InvalidSize)
        );
    }

    #[test]
    fn rejects_invalid_hex_and_noncanonical_lengths() {
        for bad in [
            "",
            "abcd",
            &"f".repeat(39),
            &"0".repeat(41),
            &"0".repeat(65),
            &"+1".repeat(20),
            &"zz".repeat(32),
            &"a€".repeat(10),
        ] {
            assert_eq!(Digest::from_hex(bad), Err(Error::InvalidDigest));
        }
    }

    #[test]
    fn chain_is_positive_contiguous_and_ends_at_full() {
        let first = File {
            filename: "2.binpatch",
            seq: 2,
            uncompressed_size: 12,
            ..diff()
        };
        let files = [first, diff()];
        let book = manifest(&files);
        assert_eq!(book.next_patch(SCOPE, BASE, URL), Ok(&diff()));
        assert_eq!(
            book.next_patch(SCOPE, Revision { size: 16, ..BASE }, URL),
            Err(Error::WrongSource)
        );
        for seq in [0, 3, u32::MAX] {
            assert_eq!(
                book.next_patch(SCOPE, Revision { seq, ..BASE }, URL),
                Err(Error::InvalidSequence)
            );
        }
        for seq in [0, 1, 3, 4, u32::MAX] {
            assert_eq!(
                manifest(&[File { seq, ..first }, diff()]).validate(SCOPE),
                Err(Error::InvalidSequence)
            );
        }
        assert_eq!(
            manifest(&[first]).validate(SCOPE),
            Err(Error::InvalidSequence)
        );
        let mut full_only = manifest(&[]);
        full_only.full.seq = u32::MAX;
        assert_eq!(full_only.validate(SCOPE), Ok(()));
        full_only.full.seq = 0;
        assert_eq!(full_only.validate(SCOPE), Err(Error::InvalidSequence));
        let mut mismatch = manifest(&files);
        mismatch.full.uncompressed_size = 17;
        assert_eq!(mismatch.validate(SCOPE), Err(Error::InvalidSize));
    }

    #[test]
    fn checks_scope_and_raw_segments_before_fetch() {
        let files = [diff()];
        let book = manifest(&files);
        for scope in [
            Scope {
                tenant_id: 1,
                ..SCOPE
            },
            Scope { abp_id: 8, ..SCOPE },
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                abp_id: -1,
                ..SCOPE
            },
        ] {
            assert_eq!(book.next_patch(scope, BASE, URL), Err(Error::WrongScope));
        }
        for url in [
            "/OAB/123/7/3.binpatch",
            "/OAB/12/70/3.binpatch",
            "/OAB/012/7/3.binpatch",
            "/OAB/12/7/../3.binpatch",
            "/OAB/12/7/%2e%2e%2f3.binpatch",
            "/OAB/12%2F7/3.binpatch",
            "/OAB/12/7/3.binpatch#x",
            "/OAB/12/7/3.binpatch?x",
            "/OAB/12/7/3.binpatch/extra",
            "/OAB/12/7/full.lzx",
            "/OAB/12/7/3.BINPATCH",
            "/OAB/12\\7/3.binpatch",
            "//other.example/OAB/12/7/3.binpatch",
            "https://other.example/OAB/12/7/3.binpatch",
        ] {
            assert_eq!(
                book.next_patch(SCOPE, BASE, url),
                Err(Error::WrongScope),
                "{url}"
            );
        }
    }

    #[test]
    fn manifest_rejects_aliases_wrong_versions_and_excess_work() {
        for filename in [
            "", "../a", "x%2fy", "x\\y", "a?b", "a#b", "oab.XML", "FULL.LZX", "a..b",
        ] {
            assert_eq!(
                manifest(&[File { filename, ..diff() }]).validate(SCOPE),
                Err(Error::InvalidFilename)
            );
        }
        assert_eq!(
            manifest(&[File { ver: 4, ..diff() }]).validate(SCOPE),
            Err(Error::InvalidVersion)
        );
        assert_eq!(
            manifest(&[diff(); MAX_DIFFS + 1]).validate(SCOPE),
            Err(Error::LimitExceeded)
        );
        let mut book = manifest(&[]);
        book.id = "x\0y";
        assert_eq!(book.validate(SCOPE), Err(Error::InvalidAddressList));
    }

    #[test]
    fn checks_declared_lengths_before_download() {
        let mut file = diff();
        file.size = MIN_DIFF_BYTES - 1;
        assert_eq!(manifest(&[file]).validate(SCOPE), Err(Error::InvalidSize));
        file.size = MAX_FILE_BYTES;
        file.uncompressed_size = MAX_FILE_BYTES + 1;
        assert_eq!(manifest(&[file]).validate(SCOPE), Err(Error::LimitExceeded));
        file.uncompressed_size = 16;
        let files = [
            File {
                filename: "2.binpatch",
                seq: 2,
                ..file
            },
            file,
        ];
        assert_eq!(manifest(&files).validate(SCOPE), Err(Error::LimitExceeded));
        let mut book = manifest(&[]);
        book.full.size = MIN_FULL_BYTES;
        book.full.uncompressed_size = 3301;
        assert_eq!(book.validate(SCOPE), Err(Error::ExpansionLimit));
        book.full.size = MIN_FULL_BYTES - 1;
        assert_eq!(book.validate(SCOPE), Err(Error::InvalidSize));
    }

    #[test]
    fn expansion_limits_apply_to_files_and_to_each_payload_without_framing() {
        assert_eq!(check_expansion(MAX_FILE_BYTES, MAX_FILE_BYTES), Ok(()));
        assert_eq!(
            check_expansion(MAX_FILE_BYTES, MAX_FILE_BYTES + 1),
            Err(Error::LimitExceeded)
        );
        assert_eq!(check_expansion(u32::MAX, 12), Err(Error::LimitExceeded));
        assert_eq!(check_expansion(0, 12), Err(Error::InvalidSize));
        assert_eq!(check_expansion(2, 201), Err(Error::ExpansionLimit));
        for size in [400, 401] {
            let file = File {
                uncompressed_size: size,
                ..diff()
            };
            let bytes = words(&[3, 2, 512, 12, size, 11, 22, 4, size, 12, 0, 42]);
            assert_eq!(file.validate(), Ok(()));
            let result = verify_envelope(&file, BASE, &bytes);
            if size == 400 {
                assert_eq!(
                    result,
                    Ok(Revision {
                        seq: 3,
                        size,
                        crc: 22
                    })
                );
            } else {
                assert_eq!(result, Err(Error::ExpansionLimit));
            }
        }
    }

    #[test]
    fn rejects_truncation_trailing_data_and_inconsistent_headers() {
        let mut bytes = words(&PATCH);
        for end in 0..bytes.len() {
            assert_eq!(
                verify_envelope(&diff(), BASE, &bytes[..end]),
                Err(Error::Truncated)
            );
        }
        bytes.push(0);
        assert_eq!(
            verify_envelope(&diff(), BASE, &bytes),
            Err(Error::InvalidSize)
        );
        for (word, value, expected) in [
            (0, 4, Error::InvalidVersion),
            (1, 1, Error::InvalidVersion),
            (2, 0, Error::InvalidBlock),
            (3, 13, Error::WrongSource),
            (4, 15, Error::InvalidSize),
            (5, 0, Error::WrongSource),
            (7, 0, Error::InvalidSize),
            (8, 0, Error::InvalidSize),
            (8, 33, Error::InvalidBlock),
            (9, 13, Error::InvalidSize),
        ] {
            let mut bad = PATCH;
            bad[word] = value;
            assert_eq!(verify_envelope(&diff(), BASE, &words(&bad)), Err(expected));
        }
    }

    #[test]
    fn source_must_fit_each_declared_block_even_when_totals_match() {
        let exact = words(&[3, 2, 8, 12, 16, 11, 22, 4, 8, 4, 0, 1, 4, 8, 8, 0, 2]);
        assert!(verify_envelope(&diff(), BASE, &exact).is_ok());
        let oversized = words(&[3, 2, 8, 12, 16, 11, 22, 4, 8, 3, 0, 1, 4, 8, 9, 0, 2]);
        assert_eq!(
            verify_envelope(&diff(), BASE, &oversized),
            Err(Error::InvalidBlock)
        );
    }

    #[test]
    fn accounts_for_source_and_target_across_blocks() {
        let mut patch = [3, 2, 8, 12, 16, 11, 22, 4, 8, 6, 0, 1, 4, 8, 6, 0, 2];
        assert_eq!(
            verify_envelope(&diff(), BASE, &words(&patch)),
            Ok(Revision {
                seq: 3,
                size: 16,
                crc: 22
            })
        );
        patch[14] = 7;
        assert_eq!(
            verify_envelope(&diff(), BASE, &words(&patch)),
            Err(Error::InvalidSize)
        );
        patch[14] = 6;
        patch[2] = 9;
        patch[13] = 9;
        assert_eq!(
            verify_envelope(&diff(), BASE, &words(&patch)),
            Err(Error::InvalidSize)
        );
    }
}
