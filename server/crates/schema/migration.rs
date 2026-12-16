//! Build-time framing for immutable PostgreSQL migrations. Tokenize once so
//! that dollar-quoted function bodies, literals and nested comments cannot
//! introduce statement boundaries. Slice the original SQL, never reprint it.
use sqlparser::{
    dialect::PostgreSqlDialect,
    tokenizer::{Location, Token, TokenWithSpan, Tokenizer},
};

fn offset(sql: &str, location: Location) -> Result<usize, &'static str> {
    let mut line = 1;
    let mut column = 1;
    for (i, c) in sql.char_indices() {
        if line == location.line && column == location.column {
            return Ok(i);
        }
        if c == '\n' {
            line += 1;
            column = 1;
        } else {
            column += 1;
        }
    }
    Err("invalid transaction delimiter location")
}

fn keyword(token: &TokenWithSpan) -> Option<String> {
    match &token.token {
        Token::Word(w) if w.quote_style.is_none() => Some(w.value.to_ascii_uppercase()),
        _ => None,
    }
}

fn bare(statement: &[TokenWithSpan], word: &str) -> bool {
    statement.len() == 1 && keyword(&statement[0]).as_deref() == Some(word)
}

fn validate(statement: &[TokenWithSpan]) -> Result<(), &'static str> {
    let words: Vec<_> = statement.iter().filter_map(keyword).collect();
    let first = words
        .first()
        .map(String::as_str)
        .ok_or("missing statement")?;
    let second = words.get(1).map(String::as_str).unwrap_or_default();
    if matches!(
        first,
        "BEGIN"
            | "START"
            | "COMMIT"
            | "END"
            | "ABORT"
            | "ROLLBACK"
            | "SAVEPOINT"
            | "RELEASE"
            | "PREPARE"
            | "VACUUM"
            | "REINDEX"
            | "CLUSTER"
            | "CALL"
            | "COPY"
            | "DISCARD"
    ) || matches!(
        (first, second),
        ("ALTER", "SYSTEM")
            | (
                "CREATE" | "DROP" | "ALTER",
                "DATABASE" | "TABLESPACE" | "SUBSCRIPTION"
            )
            | ("SET", "TRANSACTION" | "SESSION")
    ) || (first == "ALTER" && second == "TYPE" && words.iter().any(|w| w == "ADD"))
        || words.iter().any(|w| w == "CONCURRENTLY")
    {
        return Err("unsupported transaction control or nontransactional statement");
    }
    Ok(())
}

pub(crate) fn execution_range(sql: &str) -> Result<(usize, usize), &'static str> {
    let mut tokens = Tokenizer::new(&PostgreSqlDialect {}, sql)
        .tokenize_with_location()
        .map_err(|_| "could not tokenize migration SQL")?;
    tokens.retain(|t| !matches!(t.token, Token::Whitespace(_)));
    let statements: Vec<_> = tokens
        .split(|t| t.token == Token::SemiColon)
        .filter(|s| !s.is_empty())
        .collect();
    let (statements, range) = match statements.as_slice() {
        [first, middle @ .., last] if bare(first, "BEGIN") && bare(last, "COMMIT") => {
            // Empty leading statements must not move the cut before BEGIN.
            if !bare(&tokens[..1], "BEGIN")
                || tokens.last().is_none_or(|t| t.token != Token::SemiColon)
            {
                return Err("expected an exact BEGIN; ... COMMIT; wrapper");
            }
            let delimiter = &tokens[1];
            let start = offset(sql, delimiter.span.end)?;
            let end = offset(sql, last[0].span.start)?;
            (middle, (start, end))
        }
        other => (other, (0, sql.len())),
    };
    if statements.is_empty() {
        return Err("empty migration");
    }
    for statement in statements {
        validate(statement)?;
    }
    Ok(range)
}
