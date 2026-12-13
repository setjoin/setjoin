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
    let query = query.trim();
    if query.is_empty() {
        return Err("empty query".into());
    }
    if query.chars().count() > 4096 {
        return Err("query exceeds maximum length of 4096 characters".into());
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
            let word = self.word();
            let explicit_op = match word.to_ascii_uppercase().as_str() {
                "AND" => {
                    if or {
                        return Err(
                            "cannot mix AND and OR at the same level; use parentheses".into()
                        );
                    }
                    self.consume(&word);
                    Some("AND")
                }
                "OR" => {
                    if !or && terms.len() > 1 {
                        return Err(
                            "cannot mix AND and OR at the same level; use parentheses".into()
                        );
                    }
                    or = true;
                    self.consume(&word);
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
        let word = self.word();
        if word.eq_ignore_ascii_case("NOT") {
            term.negate = true;
            self.consume(&word);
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
            term.text = self.quoted()?;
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
                let value = self.bare();
                if value.is_empty() {
                    return Err(format!("expected value for {}", term.field));
                }
                value
            };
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
        let start = self.pos;
        while self.pos < self.input.len() {
            let c = self.peek();
            if c.is_whitespace() || matches!(c, '(' | ')' | '"') {
                break;
            }
            let remaining = &self.input[self.pos..];
            let prefix = remaining
                .iter()
                .take(4)
                .map(char::to_ascii_uppercase)
                .collect::<String>();
            let exact = remaining.iter().collect::<String>();
            if prefix.starts_with("AND ")
                || exact == "AND"
                || prefix.starts_with("OR ")
                || exact == "OR"
                || prefix.starts_with("NOT ")
                || exact == "NOT"
            {
                let after = self.pos + 3;
                if after >= self.input.len()
                    || self.pos + 2 >= self.input.len()
                    || self.input[after - 1].is_whitespace()
                    || matches!(self.input[after - 1], '(' | ')')
                {
                    break;
                }
            }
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
                    format!("{column} {op} '%' || {} || '%'", parameter(values, &t.text))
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
    fn mailbox_field_targets_mb_email() {
        let p = parse("mailbox:alice@example.test").unwrap();
        assert_eq!(p.sql, "(mb.email ILIKE '%' || ($1::text[])[1] || '%')");
        assert_eq!(p.values, vec!["alice@example.test"]);
    }
}
