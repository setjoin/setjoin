//! Resolve reply fields missing from the message projections. PostgreSQL
//! decides each ordinary predicate on the live selected snapshot. A reply
//! field in an original contributes UNKNOWN until we can read that original
//! after releasing the database lease. FALSE AND UNKNOWN and TRUE OR UNKNOWN
//! are already decisive, even when the original would be unreadable.

use super::{header_end, read_raw_blob, BlobReader, MAX_HEADER};
use crate::search_ast_planner::{MAX_RANGES, MAX_TERMS};
use setjoin_pg::Row;

#[derive(Debug, PartialEq, Eq)]
enum Op {
    Sql,
    Header(String, String),
    And(usize),
    Or,
    Not,
}

/// Record the parser's operators in postfix order. Each ordinary leaf
/// consumes one Boolean from the snapshot, in the original parse order.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Plan {
    ops: Vec<Op>,
    sql: Vec<String>,
    headers: usize,
    pub(super) ranges: usize,
}

impl Plan {
    pub(super) fn len(&self) -> usize {
        self.ops.len()
    }

    pub(super) fn sql(&mut self, clause: &str) {
        self.sql.push(clause.to_owned());
        self.ops.push(Op::Sql);
    }

    pub(super) fn header(&mut self, field: String, value: &str) {
        self.headers += 1;
        self.ops.push(Op::Header(field, value.to_lowercase()));
    }

    pub(super) fn and(&mut self, n: usize) {
        self.ops.push(Op::And(n));
    }

    pub(super) fn or(&mut self) {
        self.ops.push(Op::Or);
    }

    pub(super) fn not(&mut self) {
        self.ops.push(Op::Not);
    }

    pub(super) fn finish(self) -> Result<Option<Self>, &'static str> {
        if self.headers == 0 {
            return Ok(None);
        }
        if self.headers + self.sql.len() > MAX_TERMS || self.ranges > MAX_RANGES {
            return Err("BAD Too many SEARCH terms or ranges");
        }
        Ok(Some(self))
    }

    pub(super) fn query(
        &self,
        folder: &str,
        clause: &str,
        uid_only: bool,
        budget: usize,
    ) -> String {
        let eligible = if uid_only {
            "m.effective_uid > 0"
        } else {
            "TRUE"
        };
        let leaves = self.sql.join(", ");
        // The folder is numbered before any filtering. Source 1 is a blob
        // key, 2 is inline MIME, 3 is the preserved APPEND literal. A short
        // invalid prefixed key must still reach read_raw_blob for rejection.
        // Bound by octets including any split UTF-8 character at the edge.
        // Charge the binary array header plus a length and byte per bool.
        // Suppress all variable inputs on overflow but keep the source tag
        // so the caller refuses the command instead of dropping rows.
        format!(
            "SELECT effective_uid, seq_num, modseq, source, \
                    CASE WHEN fits THEN \
                      substring(convert_to(left(payload,{MAX_HEADER}), 'UTF8') FOR {MAX_HEADER}) \
                    END, CASE WHEN fits THEN predicates END \
             FROM ( \
               WITH candidates AS MATERIALIZED ( \
                 SELECT m.effective_uid, m.seq_num, COALESCE(m.imap_modseq, 1)::bigint AS modseq, \
                        ({clause}) AS matched, m.original, m.raw_ref, m.body_text, \
                        CASE WHEN m.original IS NOT NULL THEN ARRAY[{leaves}]::boolean[] END AS checks \
                 FROM ( \
                   SELECT m.*, CASE \
                     WHEN starts_with(m.raw_ref,'inbound/') OR starts_with(m.raw_ref,'blobs/') \
                       OR (octet_length(m.raw_ref)=64 AND translate(m.raw_ref,'0123456789abcdef','')='') THEN 1 \
                     WHEN strpos(left(m.raw_ref,{MAX_HEADER}),chr(10)) > 0 THEN 2 \
                     WHEN m.from_addr='' AND starts_with(m.raw_ref,'append-') THEN 3 \
                   END AS original \
                   FROM ({folder}) m WHERE {eligible} \
                 ) m \
               ), inputs AS MATERIALIZED ( \
                 SELECT effective_uid, seq_num, modseq, \
                        CASE WHEN matched IS NULL THEN COALESCE(original,0) END AS source, \
                        CASE WHEN matched IS NULL THEN checks END AS predicates, \
                        CASE WHEN matched IS NULL THEN \
                          CASE WHEN original=3 THEN body_text ELSE raw_ref END \
                        END AS payload \
                 FROM candidates WHERE matched IS NOT FALSE \
               ) \
               SELECT *, sum(least(COALESCE(octet_length(payload),0), {MAX_HEADER}) \
                             + COALESCE(20 + 5 * cardinality(predicates),0)) OVER () <= {budget} AS fits \
               FROM inputs \
             ) AS bounded ORDER BY seq_num"
        )
    }

    pub(super) async fn matches(
        &self,
        row: &Row,
        reader: Option<&BlobReader>,
        remaining: &mut usize,
    ) -> Option<bool> {
        let Some(source) = row.try_get::<_, Option<i32>>(3).ok()? else {
            return Some(true);
        };
        // Inline originals perform no object I/O. Give the enclosing
        // timeout a chance to stop even a wholly CPU-bound command.
        tokio::task::yield_now().await;
        let input = row.try_get::<_, &[u8]>(4).ok()?;
        let predicates = row.try_get::<_, Vec<bool>>(5).ok()?;
        *remaining = remaining.checked_sub(input.len() + 20 + 5 * predicates.len())?;
        let blob;
        let wire = match source {
            1 => {
                let key = std::str::from_utf8(input).ok()?;
                blob = read_raw_blob(reader, key, *remaining).await.ok()??;
                *remaining = remaining.checked_sub(blob.len())?;
                &blob[..]
            }
            2 | 3 => input,
            _ => return None,
        };
        let headers = match header_end(wire) {
            Ok(end) => &wire[..end],
            // FETCH synthesizes headers for a bare APPEND text body.
            Err(_) if source == 3 && wire.len() < MAX_HEADER => &[],
            Err(_) => return None,
        };
        self.evaluate(headers, &predicates)
    }

    fn evaluate(&self, headers: &[u8], predicates: &[bool]) -> Option<bool> {
        let fields = setjoin_mime::unfold_headers(headers);
        let mut values = Vec::new();
        for line in fields.split(|&c| c == b'\n') {
            let Some(colon) = line.iter().position(|&c| c == b':') else {
                continue;
            };
            let name = &line[..colon];
            if [b"Reply-To".as_slice(), b"In-Reply-To", b"References"]
                .iter()
                .any(|field| field.eq_ignore_ascii_case(name))
            {
                let raw = std::str::from_utf8(line[colon + 1..].trim_ascii()).ok()?;
                values.push((name, decoded_value(raw).to_lowercase()));
            }
        }

        let mut sql = predicates.iter();
        let mut stack: Vec<bool> = Vec::new();
        for op in &self.ops {
            let value = match op {
                Op::Sql => *sql.next()?,
                Op::Header(field, needle) => values.iter().any(|(name, value)| {
                    name.eq_ignore_ascii_case(field.as_bytes()) && value.contains(needle)
                }),
                Op::Not => !stack.pop()?,
                Op::Or => {
                    let right = stack.pop()?;
                    stack.pop()? || right
                }
                Op::And(n) => {
                    let start = stack.len().checked_sub(*n)?;
                    let all = stack[start..].iter().all(|&value| value);
                    stack.truncate(start);
                    all
                }
            };
            stack.push(value);
        }
        match stack.as_slice() {
            [value] if sql.next().is_none() => Some(*value),
            _ => None,
        }
    }
}

// RFC 2047 §6.2. Retain literal whitespace except between consecutive
// encoded words. Unrecognized words keep their original spelling.
fn decoded_value(mut rest: &str) -> String {
    let mut text = String::with_capacity(rest.len());
    let mut previous_encoded = false;
    while !rest.is_empty() {
        let token = rest.trim_start_matches([' ', '\t']);
        let (word, tail) = token.split_at(token.find([' ', '\t']).unwrap_or(token.len()));
        let decoded = setjoin_mime::decode_word(word.as_bytes())
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok());
        if !previous_encoded || decoded.is_none() {
            text.push_str(&rest[..rest.len() - token.len()]);
        }
        previous_encoded = decoded.is_some();
        text.push_str(decoded.as_deref().unwrap_or(word));
        rest = tail;
    }
    text
}

#[cfg(test)]
mod tests {
    use super::super::parse_search_query;
    use super::*;

    #[test]
    fn search_reply_headers_replays_the_parser_order_and_empty_presence() {
        let plan = parse_search_query(
            r#"OR (SEEN HEADER In-Reply-To "") NOT (FLAGGED HEADER References abc)"#,
            3,
        )
        .unwrap()
        .headers
        .unwrap();
        let present = b"In-Reply-To:\r\nReferences: <ABC@example.org>\r\n\r\n";
        for (seen, flagged, expected) in [
            (false, false, true),
            (false, true, false),
            (true, false, true),
            (true, true, true),
        ] {
            assert_eq!(plan.evaluate(present, &[seen, flagged]), Some(expected));
        }
        assert_eq!(plan.evaluate(present, &[true]), None);
        assert_eq!(plan.evaluate(present, &[true, false, true]), None);
        let absent = b"References: abc\r\n X-In-Reply-To: decoy\r\n\r\n";
        assert_eq!(plan.evaluate(absent, &[true, true]), Some(false));
        assert_eq!(
            plan.evaluate(b"References: \xff\r\n\r\n", &[true, true]),
            None
        );
    }

    #[test]
    fn search_reply_headers_bounds_terms_and_expanded_range_members() {
        let query = |n: usize| format!("{}HEADER Reply-To any", "ALL ".repeat(n));
        assert!(parse_search_query(&query(MAX_TERMS - 1), 3).is_ok());
        assert!(parse_search_query(&query(MAX_TERMS), 3).is_err());
        let ranges = |n: usize| {
            let set = vec!["1"; n].join(",");
            format!("HEADER References any UID {set} 1")
        };
        assert!(parse_search_query(&ranges(MAX_RANGES - 1), 3).is_ok());
        assert!(parse_search_query(&ranges(MAX_RANGES), 3).is_err());
        let ordinary = parse_search_query("HEADER Message-ID id NOT FLAGGED", 3).unwrap();
        assert!(ordinary.headers.is_none());
        assert_eq!(
            decoded_value("=?utf-8?Q?not=ZZ?=   =?unknown?Q?test?="),
            "=?utf-8?Q?not=ZZ?=   =?unknown?Q?test?="
        );
    }
}
