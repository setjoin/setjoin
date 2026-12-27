//! X01 SUMIF/SUMIFS criteria and positional lookups for conditional aggregates.
//! Keep implicit blanks sparse, including on full rows and columns.

use super::{parse_number_text, CellAddr, EvalContext, RangeOrigin, Value, ERR_VALUE};
use std::cmp::Ordering;

pub(super) struct Grid<'a> {
    pub(super) shape: (u32, u32),
    sparse: Option<(RangeOrigin, &'a [CellAddr])>,
    pub(super) items: &'a [Value],
}

impl<'a> Grid<'a> {
    pub(super) fn reference(value: &'a Value) -> Result<Self, Value> {
        match value {
            Value::RangeRef {
                origin,
                addresses,
                items,
            } => Ok(Self {
                shape: (
                    origin.row_end - origin.row_start + 1,
                    origin.column_end - origin.column_start + 1,
                ),
                sparse: Some((*origin, addresses)),
                items,
            }),
            Value::Reference(inner, ..) => Ok(Self {
                shape: (1, 1),
                sparse: None,
                items: std::slice::from_ref(inner.as_ref()),
            }),
            Value::Array {
                rows,
                cols,
                values,
                origin: Some(_),
            } => Ok(Self {
                shape: (*rows as u32, *cols as u32),
                sparse: None,
                items: values,
            }),
            Value::Error(_) => Err(value.clone()),
            _ => Err(Value::error(ERR_VALUE)),
        }
    }

    pub(super) fn area(&self) -> u64 {
        u64::from(self.shape.0) * u64::from(self.shape.1)
    }

    pub(super) fn offset(&self, index: usize) -> (u32, u32) {
        if let Some((origin, addresses)) = self.sparse {
            let addr = addresses[index];
            (
                addr.row() - origin.row_start,
                addr.column() - origin.column_start,
            )
        } else {
            (index as u32 / self.shape.1, index as u32 % self.shape.1)
        }
    }

    pub(super) fn at(&self, (row, col): (u32, u32)) -> &Value {
        if let Some((origin, addresses)) = self.sparse {
            let key = (row + origin.row_start, col + origin.column_start);
            match addresses.binary_search_by_key(&key, |a| (a.row(), a.column())) {
                Ok(i) => &self.items[i],
                Err(_) => &Value::Empty,
            }
        } else {
            &self.items[(row * self.shape.1 + col) as usize]
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl Op {
    fn accepts(self, order: Ordering) -> bool {
        match self {
            Self::Eq => order.is_eq(),
            Self::Ne => !order.is_eq(),
            Self::Lt => order.is_lt(),
            Self::Le => order.is_le(),
            Self::Gt => order.is_gt(),
            Self::Ge => order.is_ge(),
        }
    }
}

enum Token {
    Star,
    Any,
    Literal(char),
}

fn pattern(text: &str) -> Vec<Token> {
    let mut chars = text.chars().peekable();
    let mut tokens = Vec::new();
    while let Some(c) = chars.next() {
        tokens.push(match c {
            '*' => Token::Star,
            '?' => Token::Any,
            '~' if matches!(chars.peek(), Some('*' | '?' | '~')) => {
                Token::Literal(chars.next().unwrap_or('~'))
            }
            c => Token::Literal(c),
        });
    }
    tokens
}

// Greedy wildcard matching with one restart point. Charge retries as well
// as successful advances, so long near-matches cannot evade the work cap.
fn wildcard(tokens: &[Token], text: &str, ctx: &mut EvalContext<'_>) -> bool {
    let chars: Vec<_> = text.chars().collect();
    let (mut i, mut j) = (0, 0);
    let mut restart = None;
    while j < chars.len() {
        if !ctx.charge(1) {
            return false;
        }
        match tokens.get(i) {
            Some(Token::Star) => {
                i += 1;
                restart = Some((i, j));
                continue;
            }
            Some(Token::Any) => {}
            Some(Token::Literal(c)) if *c == chars[j] => {}
            _ => {
                let Some((next, prev)) = restart else {
                    return false;
                };
                i = next;
                j = prev + 1;
                restart = Some((next, j));
                continue;
            }
        }
        i += 1;
        j += 1;
    }
    ctx.charge(tokens.len() - i) && tokens[i..].iter().all(|t| matches!(t, Token::Star))
}

pub(super) struct Criterion {
    op: Op,
    target: Value,
    tokens: Option<Vec<Token>>,
}

impl Criterion {
    pub(super) fn new(input: &Value) -> Result<Self, Value> {
        let mut op = Op::Eq;
        let mut tokens = None;
        let target = match input.clone().scalar().map_err(Value::Error)? {
            Value::Empty => Value::Number(0.0),
            Value::Text(text) => {
                let mut rest = text.as_str();
                for (prefix, operator) in [
                    ("<>", Op::Ne),
                    ("<=", Op::Le),
                    (">=", Op::Ge),
                    ("<", Op::Lt),
                    (">", Op::Gt),
                    ("=", Op::Eq),
                ] {
                    if let Some(tail) = text.strip_prefix(prefix) {
                        op = operator;
                        rest = tail;
                        break;
                    }
                }
                if let Some(n) = parse_number_text(rest) {
                    Value::Number(n)
                } else if rest.eq_ignore_ascii_case("TRUE") || rest.eq_ignore_ascii_case("FALSE") {
                    Value::Bool(rest.eq_ignore_ascii_case("TRUE"))
                } else if super::is_supported_error(&rest.to_ascii_uppercase()) {
                    Value::Error(rest.to_ascii_uppercase())
                } else {
                    let lower = rest.to_lowercase();
                    if matches!(op, Op::Eq | Op::Ne) && lower.contains(['*', '?', '~']) {
                        tokens = Some(pattern(&lower));
                    }
                    Value::Text(lower)
                }
            }
            other => other,
        };
        Ok(Self { op, target, tokens })
    }

    pub(super) fn matches(&self, item: &Value, ctx: &mut EvalContext<'_>) -> bool {
        let order = match (&self.target, item) {
            (Value::Number(n), Value::Number(x)) => x.partial_cmp(n),
            (Value::Number(n), Value::Text(text)) if matches!(self.op, Op::Eq | Op::Ne) => {
                parse_number_text(text).and_then(|x| x.partial_cmp(n))
            }
            (Value::Bool(b), Value::Bool(x)) => Some(x.cmp(b)),
            (Value::Error(e), Value::Error(x)) => Some(x.cmp(e)),
            (Value::Text(t), Value::Empty)
                if t.is_empty() && matches!(self.op, Op::Eq | Op::Ne) =>
            {
                Some(Ordering::Equal)
            }
            (Value::Text(t), Value::Text(x)) => {
                if !ctx.charge_text(x) {
                    return false;
                }
                let x = x.to_lowercase();
                if let Some(tokens) = &self.tokens {
                    return wildcard(tokens, &x, ctx) == (self.op == Op::Eq);
                }
                Some(x.cmp(t))
            }
            _ => None,
        };
        order.map_or(self.op == Op::Ne, |o| self.op.accepts(o))
    }
}
