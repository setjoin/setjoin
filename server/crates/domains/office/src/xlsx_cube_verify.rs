//! X29 Stage A. Verify a single literal CUBE formula without resolving cells,
//! trusting cached values, executing MDX or contacting a provider.
#![forbid(unsafe_code)]

use CubeError::Value;

pub const MAX_EXPRESSION_BYTES: usize = 8192;
pub const MAX_MDX_BYTES: usize = 4096;
pub const MAX_MEMBER_BYTES: usize = 256;
pub const MAX_MEMBERS: usize = 254;
pub const MAX_SET_ITEMS: usize = 128;
const MAX_DEPTH: usize = 4;
const MAX_CONNECTION_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CubeFunction {
    Value,
    Member,
    Set,
    SetCount,
    RankedMember,
    MemberProperty,
    KpiMember,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CubeError {
    NotAvailable,
    GettingData,
    Value,
}

impl CubeError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotAvailable => "#N/A",
            Self::GettingData => "#GETTING_DATA",
            Self::Value => "#VALUE!",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CubeAvailability {
    Offline,
    /// The host has confirmed an outstanding retrieval for this connection.
    Pending,
    Available,
}

/// Host-supplied grant. Never populate the allowlist from workbook metadata.
#[derive(Debug, Clone, Copy)]
pub struct CubeConnection<'a> {
    pub tenant_id: u64,
    pub name: &'a str,
    pub availability: CubeAvailability,
}

/// Use the authenticated tenant and its effective grants for this workbook.
/// Success identifies the verified function only. No result or authority to
/// execute a query is produced. Malformed input precedes availability checks.
pub fn verify_cube_formula(
    formula: &str,
    tenant_id: u64,
    allowlist: &[CubeConnection<'_>],
) -> Result<CubeFunction, CubeError> {
    if formula.len() > MAX_EXPRESSION_BYTES || formula.chars().any(char::is_control) {
        return Err(Value);
    }
    let mut parser = Parser {
        input: Cursor(formula),
        connection: None,
        members_left: MAX_MEMBERS,
        items_left: MAX_SET_ITEMS,
    };
    parser.input.eat('=');
    let function = parser.call(1)?;
    parser.input.finish()?;
    let name = parser.connection.ok_or(Value)?;

    // No fallback across tenants, case folding, wildcard matching or ambiguous grants.
    if tenant_id == 0 {
        return Err(CubeError::NotAvailable);
    }
    let mut grants = allowlist
        .iter()
        .filter(|grant| grant.tenant_id == tenant_id && grant.name == name);
    let grant = grants.next().ok_or(CubeError::NotAvailable)?;
    if grants.next().is_some() {
        return Err(CubeError::NotAvailable);
    }
    match grant.availability {
        CubeAvailability::Offline => Err(CubeError::NotAvailable),
        CubeAvailability::Pending => Err(CubeError::GettingData),
        CubeAvailability::Available => Ok(function),
    }
}

struct Cursor<'a>(&'a str);

impl<'a> Cursor<'a> {
    fn eat(&mut self, token: char) -> bool {
        self.0 = self.0.trim_start_matches(' ');
        if let Some(rest) = self.0.strip_prefix(token) {
            self.0 = rest;
            true
        } else {
            false
        }
    }

    fn require(&mut self, token: char) -> Result<(), CubeError> {
        self.eat(token).then_some(()).ok_or(Value)
    }

    fn until(&mut self, end: char) -> Result<&'a str, CubeError> {
        let (text, rest) = self.0.split_once(end).ok_or(Value)?;
        self.0 = rest;
        Ok(text)
    }

    fn finish(self) -> Result<(), CubeError> {
        self.0
            .trim_matches(' ')
            .is_empty()
            .then_some(())
            .ok_or(Value)
    }

    fn text(&mut self) -> Result<&'a str, CubeError> {
        self.require('"')?;
        self.until('"')
    }

    fn omitted(&self) -> bool {
        self.0.trim_start_matches(' ').starts_with([',', ')'])
    }

    fn caption(&mut self) -> Result<(), CubeError> {
        if self.eat(',') && !self.omitted() {
            self.text()?;
            // Only captions admit Excel's doubled quote escape.
            while self.0.starts_with('"') {
                self.text()?;
            }
        }
        Ok(())
    }

    fn integer(&mut self, min: usize, max: usize) -> Result<usize, CubeError> {
        let rest = self.0.trim_start_matches(' ');
        let digits = rest.split([' ', ',', ')']).next().ok_or(Value)?;
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Value);
        }
        let n = digits.parse::<usize>().map_err(|_| Value)?;
        self.0 = rest.strip_prefix(digits).ok_or(Value)?;
        (min..=max).contains(&n).then_some(n).ok_or(Value)
    }
}

// Names are data within a single token. Operators, comments, quoting, paths
// and statement delimiters cannot be introduced through a name.
fn check_name(name: &str, max: usize) -> Result<(), CubeError> {
    if name.is_empty()
        || name.len() > max
        || name.trim() != name
        || name.contains("--")
        || !name.chars().any(char::is_alphanumeric)
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '_' | '-' | '.'))
    {
        return Err(Value);
    }
    Ok(())
}

struct Parser<'a> {
    input: Cursor<'a>,
    // One binding and one budget across all nested calls, including sort keys.
    connection: Option<&'a str>,
    members_left: usize,
    items_left: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Expression {
    Member,
    Set,
    MemberOrSet,
}

impl Parser<'_> {
    fn call(&mut self, depth: usize) -> Result<CubeFunction, CubeError> {
        if depth > MAX_DEPTH {
            return Err(Value);
        }
        let name = self
            .input
            .until('(')?
            .trim_matches(' ')
            .to_ascii_uppercase();
        let function = match name.strip_prefix("_XLFN.").unwrap_or(&name) {
            "CUBEVALUE" => CubeFunction::Value,
            "CUBEMEMBER" => CubeFunction::Member,
            "CUBESET" => CubeFunction::Set,
            "CUBESETCOUNT" => CubeFunction::SetCount,
            "CUBERANKEDMEMBER" => CubeFunction::RankedMember,
            "CUBEMEMBERPROPERTY" => CubeFunction::MemberProperty,
            "CUBEKPIMEMBER" => CubeFunction::KpiMember,
            _ => return Err(Value),
        };
        if function != CubeFunction::SetCount {
            let connection = self.input.text()?;
            check_name(connection, MAX_CONNECTION_BYTES)?;
            if self.connection.is_some_and(|bound| bound != connection) {
                return Err(CubeError::NotAvailable);
            }
            self.connection = Some(connection);
        }

        match function {
            CubeFunction::Value => {
                while self.input.eat(',') {
                    self.expression(depth, Expression::MemberOrSet)?;
                }
            }
            CubeFunction::Member | CubeFunction::MemberProperty => {
                self.input.require(',')?;
                self.expression(depth, Expression::Member)?;
                if function == CubeFunction::Member {
                    self.input.caption()?;
                } else {
                    self.input.require(',')?;
                    check_name(self.input.text()?, MAX_MEMBER_BYTES)?;
                }
            }
            CubeFunction::Set => {
                self.input.require(',')?;
                self.mdx(Expression::Set)?;
                self.input.caption()?;
                self.sort()?;
            }
            CubeFunction::SetCount => {
                // A caption or raw set string has no connection binding.
                if self.call(depth + 1)? != CubeFunction::Set {
                    return Err(Value);
                }
            }
            CubeFunction::RankedMember => {
                self.input.require(',')?;
                self.expression(depth, Expression::Set)?;
                self.input.require(',')?;
                self.input.integer(1, MAX_SET_ITEMS)?;
                self.input.caption()?;
            }
            CubeFunction::KpiMember => {
                self.input.require(',')?;
                self.members_left = self.members_left.checked_sub(1).ok_or(Value)?;
                check_name(self.input.text()?, MAX_MEMBER_BYTES)?;
                self.input.require(',')?;
                self.input.integer(1, 6)?;
                self.input.caption()?;
            }
        }
        self.input.require(')')?;
        Ok(function)
    }

    fn sort(&mut self) -> Result<(), CubeError> {
        if !self.input.eat(',') {
            return Ok(());
        }
        let order = if self.input.omitted() {
            0
        } else {
            self.input.integer(0, 6)?
        };
        if self.input.eat(',') && !self.input.omitted() {
            self.mdx(Expression::Member)?;
        } else if matches!(order, 1 | 2) {
            return Err(Value);
        }
        Ok(())
    }

    fn expression(&mut self, depth: usize, kind: Expression) -> Result<(), CubeError> {
        if self.input.0.trim_start_matches(' ').starts_with('"') {
            return self.mdx(kind);
        }
        match self.call(depth + 1)? {
            CubeFunction::Set if kind != Expression::Member => Ok(()),
            CubeFunction::Member | CubeFunction::RankedMember | CubeFunction::KpiMember
                if kind != Expression::Set =>
            {
                Ok(())
            }
            _ => Err(Value),
        }
    }

    // Closed MDX subset: bracketed names, keyed paths, tuples and finite
    // set literals. No functions, ranges, .Children or .Members expansion.
    fn mdx(&mut self, kind: Expression) -> Result<(), CubeError> {
        let text = self.input.text()?;
        if text.len() > MAX_MDX_BYTES {
            return Err(Value);
        }
        let mut mdx = Cursor(text);
        if kind != Expression::Member && mdx.eat('{') {
            loop {
                self.items_left = self.items_left.checked_sub(1).ok_or(Value)?;
                self.tuple_or_member(&mut mdx)?;
                if !mdx.eat(',') {
                    break;
                }
            }
            mdx.require('}')?;
        } else if kind == Expression::Set {
            self.items_left = self.items_left.checked_sub(1).ok_or(Value)?;
            self.member(&mut mdx)?;
        } else {
            self.tuple_or_member(&mut mdx)?;
        }
        mdx.finish()
    }

    fn tuple_or_member(&mut self, mdx: &mut Cursor<'_>) -> Result<(), CubeError> {
        if !mdx.eat('(') {
            return self.member(mdx);
        }
        self.member(mdx)?;
        while mdx.eat(',') {
            self.member(mdx)?;
        }
        mdx.require(')')
    }

    fn member(&mut self, mdx: &mut Cursor<'_>) -> Result<(), CubeError> {
        self.members_left = self.members_left.checked_sub(1).ok_or(Value)?;
        let start = mdx.0.trim_start_matches(' ').len();
        loop {
            mdx.require('[')?;
            check_name(mdx.until(']')?, MAX_MEMBER_BYTES)?;
            if start.checked_sub(mdx.0.len()).ok_or(Value)? > MAX_MEMBER_BYTES {
                return Err(Value);
            }
            if !mdx.eat('.') {
                return Ok(());
            }
            mdx.eat('&');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use CubeAvailability::{Available, Offline, Pending};
    use CubeError::{GettingData, NotAvailable};

    const SALES: CubeConnection<'static> = CubeConnection {
        tenant_id: 7,
        name: "Sales",
        availability: Available,
    };

    fn verify(formula: &str) -> Result<CubeFunction, CubeError> {
        verify_cube_formula(formula, 7, &[SALES])
    }

    #[test]
    fn every_function_checks_availability_without_returning_cell_data() {
        for (formula, function) in [
            (r#"=_xlfn.CubeValue("Sales")"#, CubeFunction::Value),
            (
                r#"CUBEVALUE("Sales","[Measures].[Revenue]","[Year].&[2025]")"#,
                CubeFunction::Value,
            ),
            (
                r#"CUBEMEMBER("Sales","([地区].[北京], [Year].&[2025])","A, ""B""")"#,
                CubeFunction::Member,
            ),
            (
                r#"CUBESET("Sales","{[A], [B]}",,2,"[Measures].[Sales]")"#,
                CubeFunction::Set,
            ),
            (
                r#"CUBESETCOUNT(CUBESET("Sales","[Regions]"))"#,
                CubeFunction::SetCount,
            ),
            (
                r#"CUBERANKEDMEMBER("Sales",CUBESET("Sales","{[A],[B]}"),2,"B")"#,
                CubeFunction::RankedMember,
            ),
            (
                r#"CUBEMEMBERPROPERTY("Sales","[A]","MEMBER_CAPTION")"#,
                CubeFunction::MemberProperty,
            ),
            (
                r#"CUBEKPIMEMBER("Sales","Gross Profit",6,"goal")"#,
                CubeFunction::KpiMember,
            ),
        ] {
            assert_eq!(verify(formula), Ok(function), "{formula}");
            for (availability, error) in [(Offline, NotAvailable), (Pending, GettingData)] {
                let grant = CubeConnection {
                    availability,
                    ..SALES
                };
                assert_eq!(
                    verify_cube_formula(formula, 7, &[grant]),
                    Err(error),
                    "{formula}"
                );
            }
            assert_eq!(verify_cube_formula(formula, 7, &[]), Err(NotAvailable));
        }
        assert_eq!(NotAvailable.as_str(), "#N/A");
        assert_eq!(GettingData.as_str(), "#GETTING_DATA");
        assert_eq!(Value.as_str(), "#VALUE!");
    }

    #[test]
    fn only_one_exact_tenant_and_name_binding_can_expose_availability() {
        let formula = r#"CUBEVALUE("Sales")"#;
        let other = CubeConnection {
            tenant_id: 8,
            availability: Pending,
            ..SALES
        };
        assert_eq!(verify_cube_formula(formula, 7, &[other]), Err(NotAvailable));
        assert_eq!(
            verify_cube_formula(formula, 7, &[other, SALES]),
            Ok(CubeFunction::Value)
        );
        assert_eq!(
            verify_cube_formula(formula, 8, &[SALES, other]),
            Err(GettingData)
        );
        assert_eq!(
            verify_cube_formula(formula, 7, &[SALES, SALES]),
            Err(NotAvailable)
        );
        let zero = CubeConnection {
            tenant_id: 0,
            ..SALES
        };
        assert_eq!(verify_cube_formula(formula, 0, &[zero]), Err(NotAvailable));
        for name in ["sales", "Sale", "Sales 2", "ThisWorkbookDataModel"] {
            assert_eq!(
                verify(&format!(r#"CUBEVALUE("{name}")"#)),
                Err(NotAvailable)
            );
        }
        let alias = CubeConnection {
            name: "Other",
            ..SALES
        };
        for formula in [
            r#"CUBEVALUE("Sales",CUBEMEMBER("Other","[A]"))"#,
            r#"CUBERANKEDMEMBER("Sales",CUBESET("Other","[A]"),1)"#,
        ] {
            assert_eq!(
                verify_cube_formula(formula, 7, &[SALES, alias]),
                Err(NotAvailable)
            );
        }
    }

    #[test]
    fn invalid_calls_fail_before_offline_fallback() {
        let offline = CubeConnection {
            availability: Offline,
            ..SALES
        };
        for formula in [
            "",
            "CUBEUNKNOWN()",
            "CUBEVALUE()",
            "CUBEVALUE(A1)",
            r#"CUBEVALUE("Sales",)"#,
            r#"CUBEVALUE("Sales","[A]",TRUE)"#,
            r#"CUBEMEMBER("Sales")"#,
            r#"CUBEMEMBER("Sales","[A]",42)"#,
            r#"CUBEMEMBER("Sales","[A]","a","b")"#,
            r#"CUBEMEMBERPROPERTY("Sales","[A]")"#,
            r#"CUBEMEMBERPROPERTY("Sales","[A]"," ")"#,
            r#"CUBEKPIMEMBER("Sales","k",0)"#,
            r#"CUBEKPIMEMBER("Sales","k",7)"#,
            r#"CUBEKPIMEMBER("Sales","k","1")"#,
            r#"CUBERANKEDMEMBER("Sales","[S]",0)"#,
            r#"CUBERANKEDMEMBER("Sales","[S]",1.5)"#,
            r#"CUBERANKEDMEMBER("Sales","[S]",99999999999999999999999999)"#,
            r#"CUBESET("Sales","[S]",,1)"#,
            r#"CUBESET("Sales","[S]",,2,)"#,
            r#"CUBESET("Sales","[S]",,7)"#,
            r#"CUBESET("Sales","[S]",,"0")"#,
            r#"CUBESET("Sales","[S]",,6,"[A]",1)"#,
            "CUBESETCOUNT()",
            "CUBESETCOUNT(A1)",
            r#"CUBESETCOUNT("[S]")"#,
            r#"CUBESETCOUNT(CUBEMEMBER("Sales","[S]"))"#,
            r#"CUBESETCOUNT(CUBESET("Sales","[S]"),1)"#,
            r#"CUBEVALUE("Sales",CUBEVALUE("Sales"))"#,
        ] {
            assert_eq!(
                verify_cube_formula(formula, 7, &[offline]),
                Err(Value),
                "{formula}"
            );
        }
    }

    #[test]
    fn rejects_injection_and_open_ended_mdx_in_every_expression_slot() {
        for mdx in [
            "",
            "[]",
            "[ ]",
            "[A",
            "[A]]",
            "[A]..[B]",
            "[A].&",
            "[A]\0",
            "[A]\n",
            "[A];SELECT 1",
            "[A]--",
            "[A--B]",
            "[A]/*comment*/",
            "[A]//",
            "[A] ON 0 FROM [B]",
            "[A].Members",
            "[A].Children",
            "[A]:[Z]",
            "StrToMember([A])",
            "CrossJoin([A],[B])",
            "{}",
            "{[A],}",
            "{[A]:[B]}",
            "{[A],{[B]}}",
            "([A],)",
            "([A]",
            "[A]*[B]",
            r#"[A]"&A1&""#,
        ] {
            for formula in [
                format!(r#"CUBEVALUE("Sales","[A]","{mdx}")"#),
                format!(r#"CUBESET("Sales","{mdx}")"#),
                format!(r#"CUBESET("Sales","[S]",,1,"{mdx}")"#),
                format!(r#"CUBEMEMBER("Sales","{mdx}")"#),
            ] {
                assert_eq!(verify(&formula), Err(Value), "{formula:?}");
            }
        }
        for formula in [
            r#"CUBEVALUE("")"#,
            r#"CUBEVALUE(" Sales")"#,
            r#"CUBEVALUE("Sales*")"#,
            r#"CUBEVALUE("Provider=MSOLAP;Data Source=remote")"#,
            r#"CUBEVALUE("https://example.invalid")"#,
            r#"CUBEVALUE("Sales") + 1"#,
            r#"CUBEVALUE("Sales"&A1)"#,
            r#"CUBEMEMBERPROPERTY("Sales","[A]","p;DROP")"#,
            r#"CUBEKPIMEMBER("Sales","k/*",1)"#,
            r#"CUBEMEMBER("Sales","[A]","unterminated)"#,
        ] {
            assert_eq!(verify(formula), Err(Value), "{formula}");
        }
    }

    #[test]
    fn inclusive_byte_limits_apply_before_trimming_or_expansion() {
        let call = r#"CUBEVALUE("Sales")"#;
        let padded = format!("{call:MAX_EXPRESSION_BYTES$}");
        assert_eq!(verify(&padded), Ok(CubeFunction::Value));
        assert_eq!(verify(&format!("{padded} ")), Err(Value));

        let member = |mdx: &str| verify(&format!(r#"CUBEMEMBER("Sales","{mdx}")"#));
        let padded_mdx = format!("{:MAX_MDX_BYTES$}", "[A]");
        assert_eq!(member(&padded_mdx), Ok(CubeFunction::Member));
        assert_eq!(member(&format!("{padded_mdx} ")), Err(Value));

        let key = "x".repeat(MAX_MEMBER_BYTES - "[A].&[]".len());
        assert_eq!(member(&format!("[A].&[{key}]")), Ok(CubeFunction::Member));
        assert_eq!(member(&format!("[A].&[{key}x]")), Err(Value));
        let alias = "c".repeat(MAX_CONNECTION_BYTES);
        assert_eq!(
            verify(&format!(r#"CUBEVALUE("{alias}")"#)),
            Err(NotAvailable)
        );
        assert_eq!(verify(&format!(r#"CUBEVALUE("{alias}c")"#)), Err(Value));
    }

    #[test]
    fn budgets_are_shared_by_nested_calls_tuples_and_sort_keys() {
        let members = r#","[A]""#.repeat(MAX_MEMBERS);
        assert_eq!(
            verify(&format!(r#"CUBEVALUE("Sales"{members})"#)),
            Ok(CubeFunction::Value)
        );
        assert_eq!(
            verify(&format!(
                r#"CUBEVALUE("Sales"{members},CUBEKPIMEMBER("Sales","k",1))"#
            )),
            Err(Value)
        );

        let items = vec!["[A]"; MAX_SET_ITEMS].join(",");
        let set = format!(r#"CUBESET("Sales","{{{items}}}")"#);
        assert_eq!(verify(&set), Ok(CubeFunction::Set));
        assert_eq!(
            verify(&format!(r#"CUBESET("Sales","{{{items},[B]}}")"#)),
            Err(Value)
        );
        assert_eq!(
            verify(&format!(r#"CUBEVALUE("Sales",{set})"#)),
            Ok(CubeFunction::Value)
        );
        assert_eq!(
            verify(&format!(r#"CUBEVALUE("Sales",{set},"{{[B]}}")"#)),
            Err(Value)
        );

        let rank = |n| verify(&format!(r#"CUBERANKEDMEMBER("Sales","[S]",{n})"#));
        assert_eq!(rank(MAX_SET_ITEMS), Ok(CubeFunction::RankedMember));
        assert_eq!(rank(MAX_SET_ITEMS + 1), Err(Value));

        let tuples = vec!["([A],[B])"; MAX_MEMBERS / 2].join(",");
        assert_eq!(
            verify(&format!(r#"CUBESET("Sales","{{{tuples}}}")"#)),
            Ok(CubeFunction::Set)
        );
        assert_eq!(
            verify(&format!(r#"CUBESET("Sales","{{{tuples}}}",,1,"[C]")"#)),
            Err(Value)
        );

        let mut call = r#"CUBEMEMBER("Sales","[A]")"#.to_owned();
        for _ in 1..MAX_DEPTH {
            call = format!(r#"CUBEMEMBER("Sales",{call})"#);
        }
        assert_eq!(verify(&call), Ok(CubeFunction::Member));
        assert_eq!(verify(&format!(r#"CUBEVALUE("Sales",{call})"#)), Err(Value));
    }
}
