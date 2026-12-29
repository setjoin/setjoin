//! Strict SHA-256 profile of the single-OAL OAB v4 publisher's oab.xml.
//! Authenticate the document and its publication scope independently. A hash in
//! an untrusted XML document cannot authenticate the publisher.
//!
//! Check the chosen Full with `File::verify_download`. For Diffs use
//! `VerifiedManifest::verify_incremental` and commit only the complete result.
//! On FallbackToFullOab discard all deltas and fetch a fresh authenticated
//! Full for the same scope. Never treat authorization failure as fallback.
#![forbid(unsafe_code)]

use crate::mapi_nspi::DirectoryPrincipal;
use crate::oab_binpatch::{
    self, Digest, DigestProvider, File, Manifest, Revision, Scope, MAX_DIFFS, MAX_FILE_BYTES,
    VERSION,
};

/// Also enforce this limit while reading the HTTP body.
pub const MAX_MANIFEST_BYTES: usize = 128 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidXml,
    ForbiddenMarkup,
    InvalidNumber,
    InvalidManifest(oab_binpatch::Error),
    FallbackToFullOab,
}

impl From<oab_binpatch::Error> for Error {
    fn from(error: oab_binpatch::Error) -> Self {
        Self::InvalidManifest(error)
    }
}

// Own decoded basenames so the patch verifier sees exactly the same segments
// as the planner, including the publisher's escaped ampersands.
#[derive(Debug)]
struct Download {
    filename: String,
    seq: u32,
    size: u32,
    uncompressed_size: u32,
    sha: Digest,
}

impl Download {
    fn file(&self) -> File<'_> {
        File {
            filename: &self.filename,
            seq: self.seq,
            ver: VERSION,
            size: self.size,
            uncompressed_size: self.uncompressed_size,
            sha: self.sha,
        }
    }
}

/// All entries have been validated together, including unused patches.
#[derive(Debug)]
pub struct VerifiedManifest {
    scope: Scope,
    id: String,
    dn: String,
    name: String,
    full: Download,
    diffs: Vec<Download>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Plan<'a> {
    Current,
    Full(File<'a>),
    /// Download candidates only. No revision is approved for publication yet.
    Incremental(Vec<File<'a>>),
}

/// A previously verified, uncompressed revision and its original cache key.
#[derive(Clone, Copy)]
pub struct CachedBook<'a> {
    pub scope: Scope,
    pub oal_id: &'a str,
    pub revision: Revision,
    pub bytes: &'a [u8],
}

/// Pin both sequence numbers and decoded SHA-256 values independently from
/// trusted publication metadata. The Diff SHA in XML covers the wire bytes.
#[derive(Clone, Copy)]
pub struct BinPatch<'a> {
    pub base_seq: u32,
    pub target_seq: u32,
    pub parent_sha256: [u8; 32],
    pub patched_sha256: [u8; 32],
    pub url: &'a str,
    pub bytes: &'a [u8],
}

fn authorize(principal: DirectoryPrincipal, publication: Scope) -> Result<(), Error> {
    if principal.scope() != Some(publication) {
        return Err(oab_binpatch::Error::WrongScope.into());
    }
    Ok(())
}

impl VerifiedManifest {
    /// Borrow the decoded OAL for cache identity checks and patch verification.
    /// The temporary file table has at most MAX_DIFFS entries.
    fn with_manifest<T>(&self, use_book: impl FnOnce(&Manifest<'_>) -> T) -> T {
        let diffs: Vec<_> = self.diffs.iter().map(Download::file).collect();
        use_book(&Manifest {
            scope: self.scope,
            id: &self.id,
            dn: &self.dn,
            name: &self.name,
            full: self.full.file(),
            diffs: &diffs,
        })
    }

    /// Reauthorize before revealing even a basename or cache hit. Prefer Full
    /// on a byte tie, and reject rollback even without published patches.
    pub fn plan(
        &self,
        principal: DirectoryPrincipal,
        cached: Option<CachedBook<'_>>,
    ) -> Result<Plan<'_>, Error> {
        use Error::FallbackToFullOab;

        authorize(principal, self.scope)?;
        let full = self.full.file();
        let Some(cache) = cached else {
            return Ok(Plan::Full(full));
        };
        if cache.scope != self.scope || cache.oal_id != self.id {
            return Err(oab_binpatch::Error::WrongScope.into());
        }
        let seq = cache.revision.seq;
        if seq == 0 || seq > full.seq {
            return Err(oab_binpatch::Error::InvalidSequence.into());
        }
        let diffs = self.diffs.iter().map(Download::file);
        if !cache.revision.valid_source_size(diffs)
            || u32::try_from(cache.bytes.len()) != Ok(cache.revision.size)
        {
            return Err(FallbackToFullOab);
        }
        if seq == full.seq {
            if cache.revision.size != full.uncompressed_size {
                return Err(FallbackToFullOab);
            }
            return Ok(Plan::Current);
        }
        let next = seq.checked_add(1).ok_or(FallbackToFullOab)?;
        // Validation proves every suffix is contiguous through Full.seq.
        let mut chain = self
            .diffs
            .iter()
            .skip_while(|diff| diff.seq < next)
            .peekable();
        if chain.peek().is_none_or(|diff| diff.seq != next) {
            return Err(FallbackToFullOab);
        }
        let mut bytes = 0_u32;
        let mut decoded_budget = MAX_FILE_BYTES;
        let mut patches = Vec::new();
        for diff in chain {
            bytes = bytes.checked_add(diff.size).ok_or(FallbackToFullOab)?;
            if bytes >= full.size {
                return Ok(Plan::Full(full));
            }
            decoded_budget = decoded_budget
                .checked_sub(diff.uncompressed_size)
                .ok_or(FallbackToFullOab)?;
            patches.push(diff.file());
        }
        Ok(Plan::Incremental(patches))
    }

    /// Decode into the bounded output slice, checking block CRCs and returning
    /// the actual bytes written and computed whole-book CRC. None means failure.
    /// Keep intermediate books private until the entire suffix has verified.
    pub fn verify_incremental(
        &self,
        principal: DirectoryPrincipal,
        cache: CachedBook<'_>,
        patches: &[BinPatch<'_>],
        hashes: &impl DigestProvider,
        mut decode: impl FnMut(&[u8], &[u8], &mut [u8]) -> Option<(usize, u32)>,
    ) -> Result<(Revision, Vec<u8>), Error> {
        use Error::FallbackToFullOab;

        let plan = self
            .plan(principal, Some(cache))
            .map_err(|error| match error {
                Error::InvalidManifest(oab_binpatch::Error::InvalidSequence) => FallbackToFullOab,
                other => other,
            })?;
        let Plan::Incremental(files) = plan else {
            return Err(FallbackToFullOab);
        };
        if patches.len() != files.len() {
            return Err(FallbackToFullOab);
        }
        self.with_manifest(|manifest| {
            let mut revision = cache.revision;
            let mut staged: Option<Vec<u8>> = None;
            let prefix = format!("/OAB/{}/{}/", self.scope.tenant_id, self.scope.abp_id);
            let mut digest = hashes.sha256(cache.bytes).ok_or(FallbackToFullOab)?;
            for (file, patch) in files.iter().zip(patches) {
                if !patch.url.starts_with(&prefix) {
                    return Err(oab_binpatch::Error::WrongScope.into());
                }
                if patch.base_seq != revision.seq
                    || patch.base_seq.checked_add(1) != Some(patch.target_seq)
                    || patch.target_seq != file.seq
                    || patch.parent_sha256 != digest
                    || u32::try_from(patch.bytes.len()) != Ok(file.size)
                {
                    return Err(FallbackToFullOab);
                }
                let target = manifest
                    .verify_patch(self.scope, revision, patch.url, patch.bytes, hashes)
                    .map_err(|_| FallbackToFullOab)?;
                let size = usize::try_from(target.size).map_err(|_| FallbackToFullOab)?;
                let mut output = Vec::new();
                output
                    .try_reserve_exact(size)
                    .map_err(|_| FallbackToFullOab)?;
                output.resize(size, 0);
                let parent = staged.as_deref().unwrap_or(cache.bytes);
                if decode(parent, patch.bytes, &mut output) != Some((size, target.crc)) {
                    return Err(FallbackToFullOab);
                }
                digest = hashes.sha256(&output).ok_or(FallbackToFullOab)?;
                if digest != patch.patched_sha256 {
                    return Err(FallbackToFullOab);
                }
                revision = target;
                staged = Some(output);
            }
            Ok((revision, staged.ok_or(FallbackToFullOab)?))
        })
    }
}

/// Parse the complete UTF-8 document. Both scopes must come from trusted
/// context, independently of XML attributes and request paths.
pub fn verify_manifest(
    xml: &[u8],
    publication: Scope,
    principal: DirectoryPrincipal,
) -> Result<VerifiedManifest, Error> {
    authorize(principal, publication)?;
    if xml.len() > MAX_MANIFEST_BYTES {
        return Err(oab_binpatch::Error::LimitExceeded.into());
    }
    let text = std::str::from_utf8(xml).map_err(|_| Error::InvalidXml)?;
    // No DTD, entity declaration, comment or CDATA. The only processing
    // instruction accepted by the grammar is the initial XML declaration.
    if text.contains("<!") {
        return Err(Error::ForbiddenMarkup);
    }
    let mut reader = Xml(text.strip_prefix('\u{feff}').unwrap_or(text));
    reader.declaration()?;
    reader.space();
    reader.take("<OAB")?;
    reader.space();
    reader.take(">")?;
    reader.space();
    reader.take("<OAL")?;
    let [id, dn, name] = reader.fields(["id", "dn", "name"])?;
    let full = reader.download("Full")?;
    let mut diffs = Vec::new();
    reader.space();
    while reader.0.starts_with("<Diff") {
        if diffs.len() >= MAX_DIFFS {
            return Err(oab_binpatch::Error::LimitExceeded.into());
        }
        diffs.push(reader.download("Diff")?);
        reader.space();
    }
    reader.close("OAL")?;
    reader.space();
    reader.close("OAB")?;
    reader.space();
    if !reader.0.is_empty() {
        return Err(Error::InvalidXml);
    }
    let book = VerifiedManifest {
        scope: publication,
        id: unescape(id)?,
        dn: unescape(dn)?,
        name: unescape(name)?,
        full,
        diffs,
    };
    book.with_manifest(|manifest| match manifest.validate(publication) {
        Err(oab_binpatch::Error::InvalidSequence) if manifest.full.seq != 0 => {
            Err(Error::FallbackToFullOab)
        }
        result => result.map_err(Error::from),
    })?;
    Ok(book)
}

// Fixed, non-recursive grammar. Never search past unknown nodes or accept
// attributes from descendants. All slices are bounded by MAX_MANIFEST_BYTES.
struct Xml<'a>(&'a str);

fn xml_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

impl<'a> Xml<'a> {
    fn space(&mut self) {
        self.0 = self.0.trim_start_matches(xml_space);
    }

    fn take(&mut self, token: &str) -> Result<(), Error> {
        self.0 = self.0.strip_prefix(token).ok_or(Error::InvalidXml)?;
        Ok(())
    }

    fn close(&mut self, tag: &str) -> Result<(), Error> {
        self.take("</")?;
        self.take(tag)?;
        self.space();
        self.take(">")
    }

    fn attributes(&mut self, end: &str) -> Result<Vec<(&'a str, &'a str)>, Error> {
        let mut attrs = Vec::new();
        loop {
            let before = self.0.len();
            self.space();
            if let Some(rest) = self.0.strip_prefix(end) {
                self.0 = rest;
                return Ok(attrs);
            }
            if self.0.len() == before || attrs.len() >= 5 {
                return Err(Error::InvalidXml);
            }
            let (key, rest) = self.0.split_once('=').ok_or(Error::InvalidXml)?;
            let key = key.trim_end_matches(xml_space);
            let mut chars = rest.trim_start_matches(xml_space).chars();
            let quote = chars
                .next()
                .filter(|c| matches!(c, '"' | '\''))
                .ok_or(Error::InvalidXml)?;
            let (value, rest) = chars.as_str().split_once(quote).ok_or(Error::InvalidXml)?;
            if value.contains('<') || attrs.iter().any(|&(k, _)| k == key) {
                return Err(Error::InvalidXml);
            }
            attrs.push((key, value));
            self.0 = rest;
        }
    }

    fn declaration(&mut self) -> Result<(), Error> {
        let Some(rest) = self.0.strip_prefix("<?xml") else {
            return Ok(());
        };
        self.0 = rest;
        let attrs = self.attributes("?>")?;
        let [("version", "1.0"), tail @ ..] = attrs.as_slice() else {
            return Err(Error::InvalidXml);
        };
        let tail = if let [("encoding", encoding), rest @ ..] = tail {
            if !encoding.eq_ignore_ascii_case("utf-8") {
                return Err(Error::InvalidXml);
            }
            rest
        } else {
            tail
        };
        if !matches!(tail, [] | [("standalone", "yes" | "no")]) {
            return Err(Error::InvalidXml);
        }
        Ok(())
    }

    fn fields<const N: usize>(&mut self, names: [&str; N]) -> Result<[&'a str; N], Error> {
        let attrs = self.attributes(">")?;
        if attrs.len() != N {
            return Err(Error::InvalidXml);
        }
        let mut values = [""; N];
        for (slot, name) in values.iter_mut().zip(names) {
            let (_, value) = attrs
                .iter()
                .find(|(key, _)| *key == name)
                .ok_or(Error::InvalidXml)?;
            *slot = value;
        }
        Ok(values)
    }

    fn download(&mut self, tag: &str) -> Result<Download, Error> {
        self.space();
        self.take("<")?;
        self.take(tag)?;
        let [seq, ver, size, expanded, sha] =
            self.fields(["seq", "ver", "size", "uncompressedsize", "SHA"])?;
        if number(ver)? != VERSION {
            return Err(oab_binpatch::Error::InvalidVersion.into());
        }
        // Require SHA-256 here. The shared hex decoder also accepts legacy SHA-1.
        if sha.len() != 64 {
            return Err(oab_binpatch::Error::InvalidDigest.into());
        }
        let sha = Digest::from_hex(sha)?;
        let end = self.0.find('<').ok_or(Error::InvalidXml)?;
        let (text, rest) = self.0.split_at_checked(end).ok_or(Error::InvalidXml)?;
        self.0 = rest;
        self.close(tag)?;
        let filename = unescape(text)?;
        // Disallow Windows device names even with an extension.
        let stem = filename
            .split_once('.')
            .map_or(filename.as_str(), |(stem, _)| stem);
        match stem.to_ascii_uppercase().as_bytes() {
            b"CON"
            | b"PRN"
            | b"AUX"
            | b"NUL"
            | [b'C', b'O', b'M', b'0'..=b'9']
            | [b'L', b'P', b'T', b'0'..=b'9'] => {
                return Err(oab_binpatch::Error::InvalidFilename.into())
            }
            _ => {}
        }
        Ok(Download {
            filename,
            seq: number(seq)?,
            size: number(size)?,
            uncompressed_size: number(expanded)?,
            sha,
        })
    }
}

fn number(raw: &str) -> Result<u32, Error> {
    if !(1..=10).contains(&raw.len())
        || (raw.len() > 1 && raw.starts_with('0'))
        || !raw.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::InvalidNumber);
    }
    raw.parse().map_err(|_| Error::InvalidNumber)
}

// Decode only the publisher's escapes, exactly once. Raw XML whitespace in
// identity attributes is ambiguous under attribute normalization.
fn unescape(mut text: &str) -> Result<String, Error> {
    if text.contains(['\t', '\n', '\r']) {
        return Err(Error::InvalidXml);
    }
    let mut out = String::with_capacity(text.len());
    while let Some((plain, rest)) = text.split_once('&') {
        out.push_str(plain);
        let (entity, tail) = rest.split_once(';').ok_or(Error::InvalidXml)?;
        out.push(match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "apos" => '\'',
            "quot" => '"',
            "#x9" => '\t',
            "#xA" => '\n',
            "#xD" => '\r',
            _ => return Err(Error::ForbiddenMarkup),
        });
        text = tail;
    }
    out.push_str(text);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use oab_binpatch::Error as PatchError;

    const SCOPE: Scope = Scope {
        tenant_id: 12,
        abp_id: 7,
    };
    const ACTIVE: DirectoryPrincipal = DirectoryPrincipal::Active(SCOPE);
    const SHA: &str = "a54cbcfe9efb7832aa9bf78378951e1d6feae890ba1f14cf7502bcfd691b1545";

    fn xml(full_seq: u32, full_size: u32, diffs: &[u32]) -> String {
        let mut doc = format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<OAB>
  <OAL id="abc" dn="/o=A&amp;B" name="Team &lt;&apos;&quot;研发&quot;&gt;&#x9;&#xA;&#xD;">
    <Full seq="{full_seq}" ver="32" size="{full_size}" uncompressedsize="16" SHA="{SHA}">full.lzx</Full>"#
        );
        for seq in diffs {
            doc.push_str(&format!(
                r#"<Diff SHA='{SHA}' size='48' uncompressedsize='16' ver='32' seq='{seq}'>{seq}.binpatch</Diff>"#
            ));
        }
        doc.push_str("</OAL></OAB>");
        doc
    }

    fn verify(doc: &str) -> Result<VerifiedManifest, Error> {
        verify_manifest(doc.as_bytes(), SCOPE, ACTIVE)
    }

    fn cache(seq: u32) -> CachedBook<'static> {
        CachedBook {
            scope: SCOPE,
            oal_id: "abc",
            revision: Revision {
                seq,
                size: 16,
                crc: 11,
            },
            bytes: &[0; 16],
        }
    }

    #[test]
    fn chooses_only_the_needed_suffix_and_prefers_full_on_ties() {
        for size in [95, 96, 97] {
            let book = verify(&xml(5, size, &[4, 5])).unwrap();
            let full = book.plan(ACTIVE, None).unwrap();
            assert!(
                matches!(full, Plan::Full(file) if file.seq == 5 && file.filename == "full.lzx")
            );
            for seq in [1, 2] {
                assert_eq!(
                    book.plan(ACTIVE, Some(cache(seq))),
                    Err(Error::FallbackToFullOab)
                );
            }
            let both = book.plan(ACTIVE, Some(cache(3))).unwrap();
            if size <= 96 {
                assert_eq!(both, full);
            } else {
                assert!(matches!(both, Plan::Incremental(files)
                    if files.iter().map(|f| f.seq).eq([4, 5])));
            }
            assert!(
                matches!(book.plan(ACTIVE, Some(cache(4))), Ok(Plan::Incremental(files))
                if files.iter().map(|f| f.filename).eq(["5.binpatch"]))
            );
            assert_eq!(book.plan(ACTIVE, Some(cache(5))), Ok(Plan::Current));
            for invalid in [0, 6, u32::MAX] {
                assert_eq!(
                    book.plan(ACTIVE, Some(cache(invalid))),
                    Err(PatchError::InvalidSequence.into())
                );
            }
        }
        let book = verify(&xml(u32::MAX, 48, &[])).unwrap();
        assert_eq!(book.plan(ACTIVE, Some(cache(u32::MAX))), Ok(Plan::Current));
        assert_eq!(
            book.plan(ACTIVE, Some(cache(u32::MAX - 1))),
            Err(Error::FallbackToFullOab)
        );
    }

    #[test]
    fn invalid_cache_size_requires_fallback_even_when_full_wins() {
        let book = verify(&xml(5, 48, &[4, 5])).unwrap();
        for (seq, size) in [(3, 11), (4, 12)] {
            let mut cached = cache(seq);
            cached.bytes = &cached.bytes[..size];
            cached.revision.size = u32::try_from(size).unwrap();
            assert_eq!(
                book.plan(ACTIVE, Some(cached)),
                Err(Error::FallbackToFullOab)
            );
        }
    }

    #[test]
    fn refuses_malformed_history_even_when_full_would_win() {
        for diffs in [&[1, 2, 3, 4][..], &[2, 4], &[4, 3], &[3], &[5]] {
            assert_eq!(
                verify(&xml(4, 40, diffs)).unwrap_err(),
                Error::FallbackToFullOab
            );
        }
        // Keep the basenames distinct so the sequence check is reached.
        let duplicate = xml(4, 40, &[3, 4]).replace("seq='3'", "seq='4'");
        assert_eq!(verify(&duplicate).unwrap_err(), Error::FallbackToFullOab);
        assert!(verify(&xml(0, 48, &[])).is_err());
        let doc = xml(3, 48, &[3]);
        assert_eq!(
            verify(&doc.replace("uncompressedsize='16'", "uncompressedsize='17'")).unwrap_err(),
            PatchError::InvalidSize.into()
        );
    }

    #[test]
    fn refuses_foreign_or_invalid_bindings() {
        let doc = xml(3, 48, &[]);
        for (publication, authorized) in [
            (
                SCOPE,
                Scope {
                    tenant_id: 13,
                    ..SCOPE
                },
            ),
            (Scope { abp_id: 6, ..SCOPE }, SCOPE),
            (Scope { abp_id: 0, ..SCOPE }, Scope { abp_id: 0, ..SCOPE }),
        ] {
            assert_eq!(
                verify_manifest(
                    doc.as_bytes(),
                    publication,
                    DirectoryPrincipal::Active(authorized)
                )
                .unwrap_err(),
                PatchError::WrongScope.into()
            );
        }
    }

    #[test]
    fn verify_and_plan_deny_inactive_principals_and_foreign_cache_keys() {
        let book = verify(&xml(3, 100, &[3])).unwrap();
        let denied = Error::from(PatchError::WrongScope);
        for principal in [
            DirectoryPrincipal::Revoked,
            DirectoryPrincipal::Disabled,
            DirectoryPrincipal::Active(Scope { abp_id: 8, ..SCOPE }),
            DirectoryPrincipal::Active(Scope {
                tenant_id: 13,
                ..SCOPE
            }),
        ] {
            assert_eq!(
                verify_manifest(b"invalid", SCOPE, principal).unwrap_err(),
                denied
            );
            for cached in [None, Some(cache(2)), Some(cache(3))] {
                assert_eq!(book.plan(principal, cached), Err(denied));
            }
        }
        for cached in [
            CachedBook {
                scope: Scope { abp_id: 8, ..SCOPE },
                ..cache(3)
            },
            CachedBook {
                scope: Scope {
                    tenant_id: 13,
                    ..SCOPE
                },
                ..cache(2)
            },
            CachedBook {
                oal_id: "other",
                ..cache(2)
            },
        ] {
            assert_eq!(book.plan(ACTIVE, Some(cached)), Err(denied));
        }
    }

    #[test]
    fn individual_and_aggregate_patch_limits_apply_before_decode() {
        let oversized =
            xml(3, 100, &[3]).replace("size='48'", &format!("size='{}'", MAX_FILE_BYTES + 1));
        assert_eq!(
            verify(&oversized).unwrap_err(),
            PatchError::LimitExceeded.into()
        );
        // Two individually valid 70 MiB revisions exceed the decoded budget.
        let doc = xml(4, 2_000_000, &[3, 4])
            .replace("size='48'", "size='800000'")
            .replace("uncompressedsize='16'", "uncompressedsize='73400320'")
            .replace("uncompressedsize=\"16\"", "uncompressedsize=\"73400320\"");
        let book = verify(&doc).unwrap();
        assert_eq!(
            book.plan(ACTIVE, Some(cache(2))),
            Err(Error::FallbackToFullOab)
        );
    }

    #[test]
    fn rejects_external_entities_ambiguous_xml_and_all_truncated_prefixes() {
        let doc = xml(3, 48, &[3]);
        for end in 0..doc.len() {
            assert!(verify_manifest(&doc.as_bytes()[..end], SCOPE, ACTIVE).is_err());
        }
        for (from, to) in [
            (
                "<OAB>",
                "<!DOCTYPE OAB [<!ENTITY e SYSTEM 'urn:external'>]><OAB>",
            ),
            ("<OAL", "<?other?><OAL"),
            ("<Full", "<!--comment--><Full"),
            ("abc", "&e;"),
            ("abc", "\0"),
            ("abc", "  "),
            ("utf-8", "utf-16"),
            ("id=", "id='x' id="),
            ("dn=", "extra="),
            ("<Full", "<Full seq='3'"),
            (" ver=", "ver="),
            ("<Diff", "<Full"),
            ("full.lzx", "<![CDATA[full.lzx]]>"),
            ("full.lzx", "<name>full.lzx</name>"),
            ("</OAL>", "</OAL><OAL/>"),
            ("</OAB>", "</OAB><OAB/>"),
        ] {
            assert!(verify(&doc.replace(from, to)).is_err(), "{to}");
        }
        assert!(verify(&doc.repeat(2)).is_err());
        assert!(verify_manifest(&[0xff], SCOPE, ACTIVE).is_err());
    }

    #[test]
    fn decodes_full_and_diff_sha256_independently_of_hex_case() {
        let doc = xml(3, 48, &[3]);
        let lowercase = verify(&doc).unwrap();
        for hex in [SHA.to_ascii_uppercase(), SHA.replacen('a', "A", 1)] {
            let book = verify(&doc.replace(SHA, &hex)).unwrap();
            assert_eq!(book.full.sha, lowercase.full.sha);
            assert_eq!(book.diffs[0].sha, lowercase.diffs[0].sha);
        }
    }

    #[test]
    fn requires_literal_sha256_on_every_entry() {
        let doc = xml(3, 48, &[3]);
        for bad in [
            SHA.replacen('a', "G", 1),
            SHA.replacen('a', "g", 1),
            "a".repeat(40),
            "a".repeat(63),
            "a".repeat(65),
            format!(" {SHA}"),
            SHA.replacen('a', "&#97;", 1),
        ] {
            for candidate in [
                doc.replacen(SHA, &bad, 1),
                doc.replace(&format!("SHA='{SHA}'"), &format!("SHA='{bad}'")),
            ] {
                assert_eq!(
                    verify(&candidate).unwrap_err(),
                    PatchError::InvalidDigest.into()
                );
            }
        }
    }

    #[test]
    fn rejects_unsafe_or_aliased_segments() {
        let doc = xml(3, 100, &[3]);
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "x.",
            "x..y",
            "../full",
            r"..\full",
            "/full",
            r"C:\full",
            "//other",
            "x:stream",
            "x%2fy",
            "%252e%252e",
            "&#46;&#46;/x",
            "x?y",
            "x#y",
            "full.lzx ",
            "NUL.lzx",
            "com1.patch",
            "LPT3",
            "OAB.xml",
            "3.BINPATCH",
            &"a".repeat(256),
        ] {
            assert!(verify(&doc.replace("full.lzx", bad)).is_err(), "{bad}");
        }
        assert!(verify(&doc.replace("3.binpatch", "FULL.LZX")).is_err());
    }

    #[test]
    fn rejects_zero_padded_manifest_numbers() {
        let doc = xml(3, 48, &[3]);
        for (field, padded) in [
            (r#"ver="32""#, r#"ver="032""#),
            (r#"seq="3""#, r#"seq="03""#),
            ("size='48'", "size='048'"),
            ("uncompressedsize='16'", "uncompressedsize='016'"),
        ] {
            assert_eq!(
                verify(&doc.replace(field, padded)).unwrap_err(),
                Error::InvalidNumber
            );
        }
        assert_eq!(number("0"), Ok(0));
        assert_eq!(number("00"), Err(Error::InvalidNumber));
    }

    #[test]
    fn bounds_numbers_wire_bytes_expansion_and_entry_counts() {
        let doc = xml(3, 48, &[]);
        for bad in ["", "+48", "-48", " 48", "4.8", "4294967296", "00000000048"] {
            assert_eq!(
                verify(&doc.replace("48", bad)).unwrap_err(),
                Error::InvalidNumber
            );
        }
        assert!(verify(&doc.replace("ver=\"32\"", "ver=\"4\"")).is_err());
        for size in [0, 32, oab_binpatch::MAX_FILE_BYTES + 1, u32::MAX] {
            assert!(verify(&xml(3, size, &[])).is_err());
        }
        let at_limit = doc.replace("uncompressedsize=\"16\"", "uncompressedsize=\"4800\"");
        assert!(verify(&at_limit).is_ok());
        assert_eq!(
            verify(&at_limit.replace("4800", "4801")).unwrap_err(),
            PatchError::ExpansionLimit.into()
        );
        let diff_bomb =
            xml(4, 48, &[3, 4]).replacen("uncompressedsize='16'", "uncompressedsize='4801'", 1);
        assert_eq!(
            verify(&diff_bomb).unwrap_err(),
            PatchError::ExpansionLimit.into()
        );
        let diffs: Vec<_> = (2..=66).collect();
        assert!(verify(&xml(66, 48, &diffs[1..])).is_ok());
        assert_eq!(
            verify(&xml(66, 48, &diffs)).unwrap_err(),
            PatchError::LimitExceeded.into()
        );
        let padded = doc.clone() + &" ".repeat(MAX_MANIFEST_BYTES - doc.len());
        assert!(verify(&padded).is_ok());
        assert_eq!(
            verify(&(padded + " ")).unwrap_err(),
            PatchError::LimitExceeded.into()
        );
    }

    #[test]
    fn passes_decoded_names_and_wire_hashes_to_the_patch_verifier() {
        // SHA is the independently computed digest of the sibling 3.2 fixture.
        struct Fixture(Vec<u8>);
        impl DigestProvider for Fixture {
            fn sha1(&self, _: &[u8]) -> Option<[u8; 20]> {
                panic!("SHA-1 is never permitted")
            }

            fn sha256(&self, bytes: &[u8]) -> Option<[u8; 32]> {
                if bytes != self.0 {
                    return Some([0; 32]);
                }
                Some([
                    0xa5, 0x4c, 0xbc, 0xfe, 0x9e, 0xfb, 0x78, 0x32, 0xaa, 0x9b, 0xf7, 0x83, 0x78,
                    0x95, 0x1e, 0x1d, 0x6f, 0xea, 0xe8, 0x90, 0xba, 0x1f, 0x14, 0xcf, 0x75, 0x02,
                    0xbc, 0xfd, 0x69, 0x1b, 0x15, 0x45,
                ])
            }
        }

        let provider = Fixture(
            [3_u32, 2, 32, 12, 16, 11, 22, 4, 16, 12, 0, 42]
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect(),
        );
        let book = verify(&xml(3, 100, &[3]).replace("3.binpatch", "a&amp;b.binpatch")).unwrap();
        book.with_manifest(|manifest| {
            assert_eq!(manifest.id, "abc");
            assert_eq!(manifest.dn, "/o=A&B");
            assert_eq!(manifest.name, "Team <'\"研发\">\t\n\r");
            let base = Revision {
                seq: 2,
                size: 12,
                crc: 11,
            };
            let check = |bytes: &[u8]| {
                manifest.verify_patch(SCOPE, base, "/OAB/12/7/a&b.binpatch", bytes, &provider)
            };
            assert_eq!(
                check(&provider.0),
                Ok(Revision {
                    seq: 3,
                    size: 16,
                    crc: 22
                })
            );
            assert_eq!(check(&[0; 48]), Err(PatchError::DigestMismatch));
            assert_eq!(check(&[0; 47]), Err(PatchError::InvalidSize));
        });
    }
}
