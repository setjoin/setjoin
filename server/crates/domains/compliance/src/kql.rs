//! Bounded KQL grammar. The generated SQL uses fixed columns and operators.
//! Each term is a bound text-array value.

#[derive(Debug)]
pub struct Predicate {
    pub sql: String,
    pub values: Vec<String>,
}

impl Predicate {
    /// Extract the allowlisted SQL template and bound parameter array.
    #[must_use]
    pub fn into_parts(self) -> (String, Vec<String>) {
        (self.sql, self.values)
    }
}
struct Expr {
    or: bool,
    terms: Vec<Term>,
}
struct Term {
    field: String,
    text: String,
    negate: bool,
    group: Option<Expr>,
    from: Option<String>,
    to: Option<String>,
}
struct Parser {
    input: Vec<char>,
    pos: usize,
    depth: usize,
    terms: usize,
}

pub fn parse(query: &str) -> Result<Predicate, String> {
    if query.chars().nth(4096).is_some() {
        return Err("query exceeds maximum length of 4096 characters".into());
    }
    let query = query.trim();
    if query.is_empty() {
        return Err("empty query".into());
    }
    // NUL is reserved for end of input, including inside quoted strings (#436).
    if query.contains('\0') {
        return Err("query contains a NUL character".into());
    }
    let mut p = Parser {
        input: query.chars().collect(),
        pos: 0,
        depth: 0,
        terms: 0,
    };
    let expr = p.expression()?;
    p.space();
    if p.pos < p.input.len() {
        return Err(format!("unexpected token at position {}", p.pos));
    }
    let mut values = Vec::new();
    let sql = compile(&expr, &mut values);
    Ok(Predicate { sql, values })
}
impl Parser {
    fn peek(&self) -> char {
        self.input.get(self.pos).copied().unwrap_or('\0')
    }
    fn advance(&mut self) -> char {
        let c = self.peek();
        if self.pos < self.input.len() {
            self.pos += 1;
        }
        c
    }
    fn space(&mut self) {
        while self.pos < self.input.len() && self.input[self.pos].is_whitespace() {
            self.pos += 1;
        }
    }
    fn word(&self) -> String {
        self.input[self.pos..]
            .iter()
            .skip_while(|c| c.is_whitespace())
            .take_while(|c| c.is_ascii_alphabetic())
            .collect()
    }
    fn delimiter(c: char) -> bool {
        c.is_whitespace() || matches!(c, '(' | ')' | '"')
    }
    fn operator(&self) -> Option<&'static str> {
        let word = self.word();
        let next = self.input.get(self.pos + word.len());
        if next.is_some_and(|&c| !Self::delimiter(c)) {
            return None;
        }
        ["AND", "OR", "NOT"]
            .into_iter()
            .find(|op| word.eq_ignore_ascii_case(op))
    }
    fn consume(&mut self, word: &str) {
        self.space();
        self.pos += word.len();
    }
    fn add(&mut self) -> Result<(), String> {
        self.terms += 1;
        if self.terms > 128 {
            Err("query exceeds maximum of 128 terms".into())
        } else {
            Ok(())
        }
    }
    fn expression(&mut self) -> Result<Expr, String> {
        let mut terms = vec![self.term()?];
        self.add()?;
        let mut or = false;
        loop {
            self.space();
            if self.pos == self.input.len() || self.peek() == ')' {
                break;
            }
            let explicit_op = match self.operator() {
                Some("AND") => {
                    if or {
                        return Err(
                            "cannot mix AND and OR at the same level; use parentheses".into()
                        );
                    }
                    self.consume("AND");
                    Some("AND")
                }
                Some("OR") => {
                    if !or && terms.len() > 1 {
                        return Err(
                            "cannot mix AND and OR at the same level; use parentheses".into()
                        );
                    }
                    or = true;
                    self.consume("OR");
                    Some("OR")
                }
                _ => {
                    if or {
                        return Err(
                            "cannot mix AND and OR at the same level; use parentheses".into()
                        );
                    }
                    None
                }
            };
            self.space();
            if self.pos == self.input.len() || self.peek() == ')' {
                if let Some(op) = explicit_op {
                    return Err(format!("expected term after {op}"));
                }
                break;
            }
            terms.push(self.term()?);
            self.add()?;
        }
        Ok(Expr { or, terms })
    }
    fn term(&mut self) -> Result<Term, String> {
        self.space();
        if self.pos == self.input.len() {
            return Err("unexpected end of input".into());
        }
        let mut term = Term {
            field: String::new(),
            text: String::new(),
            negate: false,
            group: None,
            from: None,
            to: None,
        };
        if self.operator() == Some("NOT") {
            term.negate = true;
            self.consume("NOT");
            self.space();
            if self.pos == self.input.len() || self.peek() == ')' {
                return Err("expected term after NOT".into());
            }
        }
        if self.peek() == '(' {
            self.depth += 1;
            if self.depth > 32 {
                return Err("query exceeds maximum nesting depth of 32".into());
            }
            self.advance();
            term.group = Some(self.expression()?);
            self.space();
            if self.pos == self.input.len() || self.advance() != ')' {
                return Err(format!("expected ')' at position {}", self.pos));
            }
            self.depth -= 1;
            return Ok(term);
        }
        if self.peek() == '"' {
            let start = self.pos;
            term.text = self.quoted()?;
            if term.text.trim().is_empty() {
                return Err(format!("expected term at position {start}"));
            }
            return Ok(term);
        }
        let word = self.word();
        let end = self.pos + word.len();
        if !word.is_empty() && self.input.get(end) == Some(&':') {
            self.consume(&word);
            self.advance();
            term.field = word.to_ascii_lowercase();
            self.space();
            term.text = if self.peek() == '"' {
                self.quoted()?
            } else {
                self.bare()
            };
            if term.text.trim().is_empty() {
                return Err(format!("expected value for {}", term.field));
            }
            if term.field == "date" {
                (term.from, term.to) = date_range(&term.text);
            }
            return Ok(term);
        }
        term.text = self.bare();
        if term.text.is_empty() {
            return Err(format!("expected term at position {}", self.pos));
        }
        Ok(term)
    }
    fn quoted(&mut self) -> Result<String, String> {
        self.advance();
        let mut out = String::new();
        while self.pos < self.input.len() {
            let c = self.advance();
            if c == '"' {
                return Ok(out);
            }
            if c == '\\' {
                if self.pos >= self.input.len() {
                    return Err("unterminated quoted string".into());
                }
                out.push(self.advance());
            } else {
                out.push(c);
            }
        }
        Err("unterminated quoted string".into())
    }
    fn bare(&mut self) -> String {
        self.space();
        // Only whole tokens are operators. A suffix such as the "or" in
        // "director" must never change an implicit conjunction to OR.
        if self.operator().is_some() {
            return String::new();
        }
        let start = self.pos;
        while self.pos < self.input.len() && !Self::delimiter(self.peek()) {
            self.pos += 1;
        }
        self.input[start..self.pos].iter().collect()
    }
}
fn date_range(value: &str) -> (Option<String>, Option<String>) {
    let (mut from, mut to) = (None, None);
    if let Some((a, b)) = value.split_once("..") {
        if !a.trim().is_empty() {
            from = Some(a.trim().into());
        }
        if !b.trim().is_empty() {
            to = Some(b.trim().into());
        }
    }
    if from.is_none() && to.is_none() && !value.is_empty() {
        from = Some(value.into());
    }
    (from, to)
}
fn parameter(values: &mut Vec<String>, value: &str) -> String {
    values.push(value.into());
    format!("($1::text[])[{}]", values.len())
}

pub(crate) fn address_literal(value: &str) -> String {
    let mut literal = String::with_capacity(value.len());
    for c in value.chars() {
        if matches!(c, '\\' | '%' | '_') {
            literal.push('\\');
        }
        literal.push(c);
    }
    literal
}

fn compile(expr: &Expr, values: &mut Vec<String>) -> String {
    let mut parts = Vec::new();
    for t in &expr.terms {
        let clause = if let Some(group) = &t.group {
            let inner = compile(group, values);
            if t.negate {
                format!("NOT {inner}")
            } else {
                inner
            }
        } else {
            match t.field.as_str() {
                "from" | "mailbox" => {
                    let column = if t.field == "from" {
                        "m.from_addr"
                    } else {
                        "mb.email"
                    };
                    let op = if t.negate { "NOT ILIKE" } else { "ILIKE" };
                    let arg = parameter(values, &address_literal(&t.text));
                    format!("{column} {op} '%' || {arg} || '%'")
                }
                "subject" | "body" => {
                    let column = if t.field == "subject" {
                        "m.subject_tsv"
                    } else {
                        "m.body_tsv"
                    };
                    let arg = parameter(values, &t.text);
                    if t.negate {
                        format!("NOT ({column} @@ plainto_tsquery('simple',{arg}))")
                    } else {
                        format!("{column} @@ plainto_tsquery('simple',{arg})")
                    }
                }
                "date" => {
                    let mut clauses = Vec::new();
                    if let Some(from) = &t.from {
                        clauses.push(format!(
                            "m.received_at >= ({})::timestamptz",
                            parameter(values, from)
                        ));
                    }
                    if let Some(to) = &t.to {
                        clauses.push(format!(
                            "m.received_at <= ({})::timestamptz",
                            parameter(values, to)
                        ));
                    }
                    if clauses.is_empty() {
                        String::new()
                    } else {
                        format!(
                            "{}({})",
                            if t.negate { "NOT " } else { "" },
                            clauses.join(" AND ")
                        )
                    }
                }
                _ => {
                    let arg = parameter(values, &t.text);
                    format!("{}(m.body_tsv @@ plainto_tsquery('simple',{arg}) OR m.subject_tsv @@ plainto_tsquery('simple',{arg}) OR m.from_tsv @@ plainto_tsquery('simple',{arg}))",if t.negate{"NOT "}else{""})
                }
            }
        };
        if !clause.is_empty() {
            parts.push(clause);
        }
    }
    if parts.is_empty() {
        "FALSE".into()
    } else {
        format!("({})", parts.join(if expr.or { " OR " } else { " AND " }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negated_subject_and_body_emit_valid_sql() {
        let p = parse("NOT subject:oracle").unwrap();
        assert_eq!(
            p.sql,
            "(NOT (m.subject_tsv @@ plainto_tsquery('simple',($1::text[])[1])))"
        );
        assert_eq!(p.values, vec!["oracle"]);

        let p = parse("NOT body:secret").unwrap();
        assert_eq!(
            p.sql,
            "(NOT (m.body_tsv @@ plainto_tsquery('simple',($1::text[])[1])))"
        );
        assert_eq!(p.values, vec!["secret"]);
    }

    #[test]
    fn rejects_trailing_operators_and_unclosed_quotes() {
        assert_eq!(parse("oracle AND").unwrap_err(), "expected term after AND");
        assert_eq!(parse("oracle OR").unwrap_err(), "expected term after OR");
        assert_eq!(
            parse("(oracle AND)").unwrap_err(),
            "expected term after AND"
        );
        assert_eq!(parse("\"oracle").unwrap_err(), "unterminated quoted string");
        assert_eq!(
            parse("\"oracle\\").unwrap_err(),
            "unterminated quoted string"
        );
        assert_eq!(
            parse("subject:\"unclosed").unwrap_err(),
            "unterminated quoted string"
        );
    }

    #[test]
    fn operator_fragments_preserve_literal_values_and_conjunctions() {
        let p = parse("mailbox:director subject:budget").unwrap();
        assert_eq!(p.values, ["director", "budget"]);
        assert_eq!(
            p.sql,
            "(mb.email ILIKE '%' || ($1::text[])[1] || '%' AND m.subject_tsv @@ plainto_tsquery('simple',($1::text[])[2]))"
        );
        for literal in ["OR2", "not-for-sale", "AND9", "vendor", "CANNOT", "BRAND"] {
            let p = parse(&format!("subject:budget {literal}")).unwrap();
            let quoted = parse(&format!("subject:budget AND \"{literal}\"")).unwrap();
            assert_eq!(p.values, ["budget", literal]);
            assert_eq!(p.sql, quoted.sql);
        }
    }

    #[test]
    fn character_limit_includes_padding_before_trimming() {
        let query = format!(" {} ", "猫".repeat(4094));
        assert!(parse(&query).is_ok());
        assert_eq!(
            parse(&format!("{query} ")).unwrap_err(),
            "query exceeds maximum length of 4096 characters"
        );
    }

    #[test]
    fn blank_quoted_terms_cannot_broaden_a_search() {
        for query in [r#""""#, r#"NOT " ""#, r#"mailbox:finance OR NOT ("  ")"#] {
            assert!(parse(query).is_err());
        }
        let p = parse(r#"mailbox:finance OR NOT (" a ")"#).unwrap();
        assert_eq!(p.values, ["finance", " a "]);
    }

    #[test]
    fn missing_field_values_cannot_drop_a_filter() {
        for (query, field) in [
            (r#"subject:budget AND date:"""#, "date"),
            (r#"mailbox:"   ""#, "mailbox"),
            ("from: and subject:budget", "from"),
            ("(subject:OR)", "subject"),
        ] {
            assert_eq!(
                parse(query).unwrap_err(),
                format!("expected value for {field}")
            );
        }
        let p = parse(r#"from:"or" oR NOT(mailbox:finance)"#).unwrap();
        assert_eq!(p.values, ["or", "finance"]);
        assert_eq!(
            p.sql,
            "(m.from_addr ILIKE '%' || ($1::text[])[1] || '%' OR NOT (mb.email ILIKE '%' || ($1::text[])[2] || '%'))"
        );
    }

    #[test]
    fn address_filters_treat_like_metacharacters_as_literals() {
        let p = parse(r#"mailbox:a_b@example.test NOT from:"a%\\_b" subject:a_b"#).unwrap();
        assert_eq!(p.values, [r"a\_b@example.test", r"a\%\\\_b", "a_b"]);
        let plain = parse("mailbox:alice NOT from:bob subject:notes").unwrap();
        assert_eq!(p.sql, plain.sql);
    }

    #[test]
    fn mailbox_field_targets_mb_email() {
        let p = parse("mailbox:alice@example.test").unwrap();
        assert_eq!(p.sql, "(mb.email ILIKE '%' || ($1::text[])[1] || '%')");
        assert_eq!(p.values, vec!["alice@example.test"]);
    }
}
