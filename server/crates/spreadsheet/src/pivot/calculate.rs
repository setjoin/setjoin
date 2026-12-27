//! Compile the bounded arithmetic subset of pivot formulas once per refresh.
//! Resolve names up front, including references in unused calculated fields.

use super::*;
use crate::eval::{parse_formula, BinaryOp, Expr};

pub(super) struct Plan {
    steps: Vec<(String, Expr)>,
    pub inputs: BTreeSet<String>,
    pub work: usize,
}

impl Plan {
    pub fn compile(base: &BTreeSet<String>, formulas: &BTreeMap<String, String>) -> Result<Self> {
        bound(formulas.len(), 32, "calculated fields or items")?;
        let mut known = base.clone();
        let mut inputs = BTreeSet::new();
        let mut work = 0;
        let mut pending = vec![];
        for (name, text) in formulas {
            label(name)?;
            if known.contains(name) {
                return Err(invalid("calculation shadows a source"));
            }
            bound(text.len(), 512, "formula bytes")?;
            // Bound nesting before entering the general recursive-descent parser.
            bound(
                text.bytes()
                    .filter(|b| matches!(*b, b'(' | b'{' | b'+' | b'-' | b'@' | b'^'))
                    .count(),
                32,
                "calculation nesting",
            )?;
            let expr =
                parse_formula(text).map_err(|_| invalid("malformed calculated expression"))?;
            let mut refs = BTreeSet::new();
            validate(&expr, 1, &mut refs, &mut work)?;
            inputs.extend(refs.intersection(base).cloned());
            pending.push((name.clone(), expr, refs));
        }
        let mut steps = vec![];
        while !pending.is_empty() {
            let Some(i) = pending
                .iter()
                .position(|(_, _, refs)| refs.is_subset(&known))
            else {
                return Err(invalid("missing or cyclic calculated reference"));
            };
            let (name, expr, _) = pending.remove(i);
            known.insert(name.clone());
            steps.push((name, expr));
        }
        Ok(Self {
            steps,
            inputs,
            work,
        })
    }

    pub fn run(&self, values: &mut BTreeMap<String, CellValue>) -> Result<()> {
        for (name, expr) in &self.steps {
            let result = match evaluate(expr, values) {
                Ok(n) => CellValue::Number(n),
                Err(error) => CellValue::Error(error),
            };
            result.validate()?;
            values.insert(name.clone(), result);
        }
        Ok(())
    }
}

fn validate(
    expr: &Expr,
    depth: usize,
    refs: &mut BTreeSet<String>,
    work: &mut usize,
) -> Result<()> {
    bound(depth, 32, "calculation depth")?;
    *work += 1;
    match expr {
        Expr::Name(name) => {
            refs.insert(name.clone());
        }
        Expr::Number(n) if n.is_finite() => {}
        Expr::Unary { operand, .. } | Expr::Percent(operand) => {
            validate(operand, depth + 1, refs, work)?
        }
        Expr::Binary {
            op: BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div,
            left,
            right,
        } => {
            validate(left, depth + 1, refs, work)?;
            validate(right, depth + 1, refs, work)?;
        }
        _ => {
            return Err(Error::Unsupported(
                "pivot calculation requires arithmetic and field or item names".into(),
            ))
        }
    }
    Ok(())
}

fn evaluate(expr: &Expr, values: &BTreeMap<String, CellValue>) -> std::result::Result<f64, String> {
    let n = match expr {
        Expr::Name(name) => match values.get(name) {
            Some(CellValue::Number(n)) => *n,
            Some(CellValue::Error(e)) => return Err(e.clone()),
            Some(CellValue::Empty) => 0.0,
            _ => return Err("#REF!".into()),
        },
        Expr::Number(n) => *n,
        Expr::Unary { negate, operand } => {
            evaluate(operand, values)? * if *negate { -1.0 } else { 1.0 }
        }
        Expr::Percent(operand) => evaluate(operand, values)? / 100.0,
        Expr::Binary { op, left, right } => {
            let a = evaluate(left, values)?;
            let b = evaluate(right, values)?;
            match op {
                BinaryOp::Add => a + b,
                BinaryOp::Sub => a - b,
                BinaryOp::Mul => a * b,
                BinaryOp::Div if b == 0.0 => return Err("#DIV/0!".into()),
                BinaryOp::Div => a / b,
                _ => return Err("#VALUE!".into()),
            }
        }
        _ => return Err("#VALUE!".into()),
    };
    if n.is_finite() {
        Ok(n)
    } else {
        Err("#NUM!".into())
    }
}
