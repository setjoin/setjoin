//! Strict multipart framing with bounded nesting and byte-preserving rewrites.
use super::bytes::find;
use super::media::parse_media_type;
use super::multipart_boundary_cap_guard::validate_boundary;
use super::{
    checked_fields, content_id, entity_content_type, header_split, is_multipart, strip_eol,
    MimeLimits,
};
use std::collections::HashSet;

pub const MAX_NESTING: usize = 20;

/// Invalid header, nesting or boundary structure.
#[derive(Debug, PartialEq, Eq)]
pub struct WalkError;

type Res<T> = Result<T, WalkError>;

struct Walk {
    parts_left: usize,
    ids: HashSet<Vec<u8>>,
}

impl Walk {
    fn register(&mut self, id: Option<&[u8]>) -> Res<()> {
        if let Some(id) = id {
            // Match the inline renderer's ASCII folding.
            if !self.ids.insert(id.to_ascii_lowercase()) {
                return Err(WalkError);
            }
        }
        Ok(())
    }
}

#[derive(PartialEq, Eq)]
enum Delim {
    None,
    Open,
    Close,
    DecoyClose,
}

fn skip_lwsp(b: &[u8]) -> usize {
    b.iter().take_while(|c| **c == b' ' || **c == b'\t').count()
}

fn match_eol(b: &[u8]) -> (&'static str, usize) {
    if b.starts_with(b"\r\n") {
        ("\r\n", 2)
    } else if b.starts_with(b"\n") {
        ("\n", 1)
    } else {
        ("", 0)
    }
}

fn classify(rest: &[u8]) -> (Delim, &'static str) {
    let Some(&c) = rest.first() else {
        return (Delim::None, "");
    };
    match c {
        b'-' if rest.len() >= 2 && rest[1] == b'-' => {
            let tail = &rest[2..];
            let k = skip_lwsp(tail);
            let (eol, n) = match_eol(&tail[k..]);
            if n > 0 {
                (Delim::Close, eol)
            } else if tail.len() == k {
                (Delim::Close, "")
            } else {
                (Delim::DecoyClose, "")
            }
        }
        b' ' | b'\t' => {
            let j = skip_lwsp(rest);
            let (eol, n) = match_eol(&rest[j..]);
            if n > 0 {
                (Delim::Open, eol)
            } else {
                (Delim::DecoyClose, "")
            }
        }
        b'\r' => {
            let (eol, n) = match_eol(rest);
            if n > 0 {
                (Delim::Open, eol)
            } else {
                (Delim::DecoyClose, "")
            }
        }
        b'\n' => (Delim::Open, "\n"),
        _ => (Delim::None, ""),
    }
}

fn anchored(body: &[u8], i: usize, eol: &str) -> bool {
    if i == 0 {
        return true;
    }
    if body[i - 1] != b'\n' {
        return false;
    }
    if eol == "\r\n" {
        return i >= 2 && body[i - 2] == b'\r';
    }
    true
}

fn split_multipart<'a>(
    body: &'a [u8],
    boundary: &[u8],
    parts_left: &mut usize,
) -> Res<Vec<&'a [u8]>> {
    let mut delim = b"--".to_vec();
    delim.extend_from_slice(boundary);
    let mut segs = Vec::new();
    let mut start = None;
    let mut search = 0;
    let mut eol = "";
    while let Some(found) = find(&body[search..], &delim) {
        let i = found + search;
        if !anchored(body, i, eol) {
            search = i + delim.len();
            continue;
        }
        let (kind, conv) = classify(&body[i + delim.len()..]);
        if matches!(kind, Delim::Open | Delim::Close) {
            if eol.is_empty() {
                eol = conv;
            }
            if (!conv.is_empty() && conv != eol)
                || (i != 0 && body[..i].ends_with(b"\r\n") != (eol == "\r\n"))
            {
                return Err(WalkError);
            }
        }
        match kind {
            Delim::Open => {
                // Charge the opening before retaining a segment. Nested
                // containers draw from the same budget as their siblings.
                *parts_left = parts_left.checked_sub(1).ok_or(WalkError)?;
                if let Some(begin) = start {
                    segs.push(&body[begin..i]);
                }
                search = i + delim.len();
                search += skip_lwsp(&body[search..]) + conv.len();
                start = Some(search);
            }
            Delim::Close => {
                let begin = start.ok_or(WalkError)?;
                segs.push(&body[begin..i]);
                return Ok(segs);
            }
            Delim::DecoyClose => {
                if start.is_some() {
                    return Err(WalkError);
                }
                search = i + delim.len();
            }
            Delim::None => search = i + delim.len(),
        }
    }
    Err(WalkError)
}

struct Multipart {
    boundary: Vec<u8>,
    default_type: &'static [u8],
}

fn boundary_strict(content_type: &[u8]) -> Res<Multipart> {
    if content_type.len() > crate::header_folding_abuse_guard::MAX_FIELD_BYTES {
        return Err(WalkError);
    }
    let (media, mut params) = parse_media_type(content_type).map_err(|_| WalkError)?;
    if !media.starts_with(b"multipart/") {
        return Err(WalkError);
    }
    let boundary = params.remove(b"boundary".as_slice()).ok_or(WalkError)?;
    validate_boundary(&boundary).map_err(|_| WalkError)?;
    // RFC 2046 §5.1.5 changes the default only for direct digest children.
    let default_type = if media == b"multipart/digest" {
        b"message/rfc822".as_slice()
    } else {
        b"text/plain"
    };
    Ok(Multipart {
        boundary,
        default_type,
    })
}

/// Walk a multipart body, calling the visitor for each leaf part.
/// Callbacks can run before a later framing error. Commit the result only on success.
pub fn walk_parts(content_type: &[u8], body: &[u8], leaf: &mut dyn FnMut(&[u8], &[u8])) -> Res<()> {
    walk_with_id(None, content_type, body, &mut |headers, bytes, _| {
        leaf(headers, bytes)
    })
}

pub(super) fn walk_with_id(
    root_id: Option<&[u8]>,
    content_type: &[u8],
    body: &[u8],
    leaf: &mut dyn FnMut(&[u8], &[u8], &[u8]),
) -> Res<()> {
    if body.len() > MimeLimits::MAX.max_wire_bytes {
        return Err(WalkError);
    }
    let boundary = boundary_strict(content_type)?;
    let mut state = Walk {
        parts_left: MimeLimits::MAX.max_parts - 1, // root
        ids: HashSet::new(),
    };
    state.register(root_id)?;
    walk(&boundary, body, leaf, 0, &mut state)
}

/// Rewrite validated MIME leaves, preserving every header, delimiter and framing
/// newline. The walker supplies subslices of `body`; replacements apply only
/// after the complete framing walk succeeds.
pub fn rewrite_parts(
    content_type: &[u8],
    body: &[u8],
    leaf: &mut impl FnMut(&[u8], &[u8]) -> Option<Vec<u8>>,
) -> Res<Vec<u8>> {
    rewrite_with_id(None, content_type, body, &mut |headers, bytes, _| {
        leaf(headers, bytes)
    })
}

pub(super) fn rewrite_with_id(
    root_id: Option<&[u8]>,
    content_type: &[u8],
    body: &[u8],
    leaf: &mut impl FnMut(&[u8], &[u8], &[u8]) -> Option<Vec<u8>>,
) -> Res<Vec<u8>> {
    let mut replacements = Vec::new();
    let mut replacement_bytes = Some(0usize);
    walk_with_id(
        root_id,
        content_type,
        body,
        &mut |headers, bytes, content| {
            let Some(total) = replacement_bytes else {
                return;
            };
            if let Some(replacement) = leaf(headers, bytes, content) {
                let start = bytes.as_ptr() as usize - body.as_ptr() as usize;
                // An empty leaf can share its header separator's newline with
                // the next delimiter. Inserting content needs a separate newline.
                let framing = if bytes.is_empty()
                    && !replacement.is_empty()
                    && body[start..].starts_with(b"--")
                {
                    let prefix = &body[..start];
                    &prefix[strip_eol(prefix).len()..]
                } else {
                    &[]
                };
                replacement_bytes = total
                    .checked_add(replacement.len())
                    .and_then(|n| n.checked_add(framing.len()))
                    .filter(|&n| n <= MimeLimits::MAX.max_wire_bytes);
                if replacement_bytes.is_none() {
                    return;
                }
                replacements.push((start, start + bytes.len(), replacement, framing));
            }
        },
    )?;
    let retained = replacements
        .iter()
        .try_fold(body.len(), |len, (start, end, _, _)| {
            len.checked_sub(end - start)
        })
        .ok_or(WalkError)?;
    let size = retained
        .checked_add(replacement_bytes.ok_or(WalkError)?)
        .filter(|&n| n <= MimeLimits::MAX.max_wire_bytes)
        .ok_or(WalkError)?;
    let mut output = Vec::new();
    output.try_reserve_exact(size).map_err(|_| WalkError)?;
    let mut check = Vec::new();
    let mut previous = 0;
    for (start, end, replacement, framing) in replacements {
        if start < previous || end > body.len() {
            return Err(WalkError);
        }
        output.extend_from_slice(&body[previous..start]);
        if replacement.ends_with(b"\r")
            || replacement
                .split(|&b| b == b'\n')
                .any(|line| line.starts_with(b"--"))
        {
            check.push((output.len(), replacement.len()));
        }
        output.extend(replacement);
        output.extend_from_slice(framing);
        previous = end;
    }
    output.extend_from_slice(&body[previous..]);
    // A replacement can introduce a valid opening or close at any ancestor.
    // Each affected range must still be one complete leaf on the wire.
    if !check.is_empty() {
        let mut expected = check.into_iter().peekable();
        walk_parts(content_type, &output, &mut |_, bytes| {
            let start = bytes.as_ptr() as usize - output.as_ptr() as usize;
            let _ = expected.next_if_eq(&(start, bytes.len()));
        })?;
        if expected.next().is_some() {
            return Err(WalkError);
        }
    }
    Ok(output)
}

fn walk(
    multipart: &Multipart,
    body: &[u8],
    leaf: &mut dyn FnMut(&[u8], &[u8], &[u8]),
    depth: usize,
    state: &mut Walk,
) -> Res<()> {
    if depth >= MAX_NESTING {
        return Err(WalkError);
    }
    for seg in split_multipart(body, &multipart.boundary, &mut state.parts_left)? {
        let (end, sep) = header_split(seg).ok_or(WalkError)?;
        let (headers, part_body) = (&seg[..end], &seg[end + sep..]);
        let fields = checked_fields(headers).map_err(|_| WalkError)?;
        state.register(content_id(&fields).map_err(|_| WalkError)?)?;
        let content = entity_content_type(&fields).map_err(|_| WalkError)?;
        if is_multipart(content) {
            let inner = boundary_strict(content)?;
            walk(&inner, part_body, leaf, depth + 1, state)?;
            continue;
        }
        let effective = if content.is_empty() {
            multipart.default_type
        } else {
            content
        };
        leaf(headers, strip_eol(part_body), effective);
    }
    Ok(())
}
