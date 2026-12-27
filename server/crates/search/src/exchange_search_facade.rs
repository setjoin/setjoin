#![forbid(unsafe_code)]
//! Pure Exchange search planning. Supply scope from verified server state and
//! surface selection from the authorized request. A job ID alone grants nothing.
//! Bind the plan's scope in every backend read, including counts and pagination.
//! Recheck live ACLs in PostgreSQL before supplying row facts to the plan.

use crate::ediscovery::{KqlCompiler, SearchEdiscoveryPayload};
use crate::kql_exchange::{self as kql, Expr, Term, Text};
use crate::model::{DocCorpus, SearchVisibility, MAX_SCOPE_IDS};

/// A single query may target multiple stores. Office content uses DriveFile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Surface {
    Indexed(DocCorpus),
    Calendar,
    Contacts,
    Tasks,
    Notes,
    Meet,
    Directory,
}

impl Surface {
    fn is_mail(self) -> bool {
        matches!(
            self,
            Self::Indexed(DocCorpus::Mail | DocCorpus::MailAttachment)
        )
    }

    fn needs_mailbox(self) -> bool {
        match self {
            Self::Indexed(DocCorpus::Mail | DocCorpus::MailAttachment)
            | Self::Calendar
            | Self::Contacts
            | Self::Tasks => true,
            Self::Indexed(DocCorpus::Chat | DocCorpus::Drive | DocCorpus::DriveFile)
            | Self::Notes
            | Self::Meet
            | Self::Directory => false,
        }
    }
}

/// Supply both IDs for mixed user and mailbox searches. When both are
/// present, the user is the authorized viewer, including on shared mailboxes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access<'a> {
    Personal {
        user_id: Option<i64>,
        mailbox_id: Option<i64>,
    },
    /// The admin gate must bind this job, tenant and exact mailbox grant
    /// together. Never derive the grant from the job's saved query.
    AuthorizedEdiscovery {
        job: &'a SearchEdiscoveryPayload,
        mailbox_ids: &'a [i64],
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope<'a> {
    pub tenant_id: i64,
    /// None means no policy applies. An unresolved policy must fail upstream.
    pub abp_id: Option<i64>,
    pub access: Access<'a>,
}

/// Facts from a live scoped lookup. For shared data, user_id identifies
/// the viewer whose membership or read grant was verified.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RowScope {
    pub surface: Surface,
    pub tenant_id: i64,
    pub abp_id: Option<i64>,
    pub user_id: Option<i64>,
    /// Required on mailbox stores. Omit on purely user-scoped rows.
    pub mailbox_id: Option<i64>,
    pub visibility: SearchVisibility,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    InvalidScope,
    InvalidSurfaces,
    InvalidKql(kql::ParseError),
    WildcardLimit,
    UnsupportedPredicate,
    CompilationFailed,
}

const MAX_SURFACES: usize = 11;
pub const MAX_PREFIXES: usize = 4;

impl Scope<'_> {
    fn validate(self, surfaces: &[Surface]) -> Result<(), PlanError> {
        if self.tenant_id <= 0 || self.abp_id.is_some_and(|id| id <= 0) {
            return Err(PlanError::InvalidScope);
        }
        if surfaces.is_empty() || surfaces.len() > MAX_SURFACES {
            return Err(PlanError::InvalidSurfaces);
        }
        let mut remaining = surfaces;
        while let Some((surface, rest)) = remaining.split_first() {
            if rest.contains(surface) {
                return Err(PlanError::InvalidSurfaces);
            }
            remaining = rest;
        }
        match self.access {
            Access::Personal {
                user_id,
                mailbox_id,
            } => {
                if user_id.is_some_and(|id| id <= 0)
                    || mailbox_id.is_some_and(|id| id <= 0)
                    || surfaces.iter().any(|s| {
                        if s.needs_mailbox() {
                            mailbox_id.is_none()
                        } else {
                            user_id.is_none() || (*s == Surface::Directory && self.abp_id.is_none())
                        }
                    })
                {
                    return Err(PlanError::InvalidScope);
                }
            }
            Access::AuthorizedEdiscovery { job, mailbox_ids } => {
                if job.actor_id <= 0
                    || job.search_id <= 0
                    || mailbox_ids.is_empty()
                    || mailbox_ids.len() > MAX_SCOPE_IDS
                    || mailbox_ids.iter().any(|&id| id <= 0)
                    || surfaces.iter().any(|s| !s.is_mail())
                {
                    return Err(PlanError::InvalidScope);
                }
            }
        }
        Ok(())
    }

    fn allows(self, row: RowScope) -> bool {
        if self.tenant_id != row.tenant_id || (self.abp_id.is_some() && self.abp_id != row.abp_id) {
            return false;
        }
        match self.access {
            Access::Personal {
                user_id,
                mailbox_id,
            } => {
                row.visibility == SearchVisibility::Live
                    && (user_id.is_none() || user_id == row.user_id)
                    && match row.mailbox_id {
                        Some(id) => mailbox_id == Some(id),
                        None => !row.surface.needs_mailbox(),
                    }
            }
            Access::AuthorizedEdiscovery { mailbox_ids, .. } => {
                row.mailbox_id.is_some_and(|id| mailbox_ids.contains(&id))
            }
        }
    }
}

/// Only the planner constructs this conjunction. Scope is outside the KQL tree
/// so no user operator can negate it or add an alternative to it.
#[derive(Debug)]
pub struct Plan<'a> {
    scope: Scope<'a>,
    surfaces: &'a [Surface],
    expression: Expr,
}

/// Validate the whole selection atomically. Only free text is common to
/// non-mail stores. A filter unsupported by any target rejects the request.
pub fn plan<'a>(
    scope: Scope<'a>,
    surfaces: &'a [Surface],
    query: &str,
) -> Result<Plan<'a>, PlanError> {
    scope.validate(surfaces)?;
    // The parser bounds raw bytes, syntactic nesting and total terms.
    // AND/OR precedence can add further levels to the actual AST.
    let expression = kql::parse(query).map_err(PlanError::InvalidKql)?;
    let mut prefixes = MAX_PREFIXES;
    validate_expr(
        &expression,
        kql::MAX_DEPTH,
        &mut prefixes,
        surfaces.iter().all(|s| s.is_mail()),
    )?;
    Ok(Plan {
        scope,
        surfaces,
        expression,
    })
}

fn validate_expr(
    expr: &Expr,
    depth: usize,
    prefixes: &mut usize,
    mail_only: bool,
) -> Result<(), PlanError> {
    let descend = || {
        depth
            .checked_sub(1)
            .ok_or(PlanError::InvalidKql(kql::ParseError::TooDeep))
    };
    match expr {
        Expr::Not(child) => validate_expr(child, descend()?, prefixes, mail_only)?,
        Expr::And(children) | Expr::Or(children) => {
            let remaining = descend()?;
            for child in children {
                validate_expr(child, remaining, prefixes, mail_only)?;
            }
        }
        Expr::Term(term) => {
            if !mail_only && !matches!(term, Term::Text(_)) {
                return Err(PlanError::UnsupportedPredicate);
            }
            match term {
                Term::Text(t)
                | Term::From(t)
                | Term::To(t)
                | Term::Subject(t)
                | Term::Category(t) => {
                    validate_text(t, prefixes)?;
                }
                Term::HasAttachment(_)
                | Term::IsRead(_)
                | Term::IsFlagged(_)
                | Term::Received(_)
                | Term::Size(_) => {}
            }
        }
    }
    Ok(())
}

/// Only a bare word with at least three literal alphanumeric characters
/// followed by one '*' can request prefix matching.
fn validate_text(text: &Text, prefixes: &mut usize) -> Result<(), PlanError> {
    let (Text::Word(value) | Text::Phrase(value)) = text;
    if !value.contains(['*', '?']) {
        return Ok(());
    }
    let prefix = value.strip_suffix('*').ok_or(PlanError::WildcardLimit)?;
    if !matches!(text, Text::Word(_))
        || prefix.chars().nth(2).is_none()
        || !prefix.chars().all(char::is_alphanumeric)
    {
        return Err(PlanError::WildcardLimit);
    }
    *prefixes = prefixes.checked_sub(1).ok_or(PlanError::WildcardLimit)?;
    Ok(())
}

impl<'a> Plan<'a> {
    pub fn scope(&self) -> Scope<'a> {
        self.scope
    }

    pub fn surfaces(&self) -> &[Surface] {
        self.surfaces
    }

    /// Resolve typed terms only for in-scope rows. Missing evidence (None)
    /// fails the entire predicate, including underneath NOT.
    pub fn matches(&self, row: RowScope, mut test: impl FnMut(&Term) -> Option<bool>) -> bool {
        self.surfaces.contains(&row.surface)
            && self.scope.allows(row)
            && evaluate(&self.expression, &mut test) == Some(true)
    }

    /// Lower the shared mail KQL subset through the trusted compliance compiler.
    /// The compiler handles only the content predicate. Its output must stay
    /// conjoined with the scope in the admin read transaction.
    pub fn compile_ediscovery(
        &self,
        compiler: &KqlCompiler,
    ) -> Result<EdiscoveryFilter<'a>, PlanError> {
        let Access::AuthorizedEdiscovery { .. } = self.scope.access else {
            return Err(PlanError::InvalidScope);
        };
        if self.surfaces != [Surface::Indexed(DocCorpus::Mail)] {
            return Err(PlanError::InvalidSurfaces);
        }
        let mut query = String::new();
        let mut expected = Vec::new();
        write_compliance(&self.expression, &mut query, &mut expected)?;
        if query.len() > kql::MAX_QUERY_BYTES {
            return Err(PlanError::InvalidKql(kql::ParseError::TooLong));
        }
        let (predicate, values) = compiler(&query).map_err(|_| PlanError::CompilationFailed)?;
        if predicate.len() > 64 * 1024
            || predicate.trim().is_empty()
            || predicate.contains('\0')
            || values != expected
        {
            return Err(PlanError::CompilationFailed);
        }
        Ok(EdiscoveryFilter {
            scope: self.scope,
            predicate,
            values,
        })
    }
}

/// Mail only. The predicate and bound values never supply authority.
#[derive(Debug)]
pub struct EdiscoveryFilter<'a> {
    scope: Scope<'a>,
    predicate: String,
    values: Vec<String>,
}

impl<'a> EdiscoveryFilter<'a> {
    /// Bind the scope independently and AND it with the entire predicate.
    pub fn parts(&self) -> (Scope<'a>, &str, &[String]) {
        (self.scope, &self.predicate, &self.values)
    }
}

fn evaluate(expr: &Expr, test: &mut impl FnMut(&Term) -> Option<bool>) -> Option<bool> {
    match expr {
        Expr::Term(term) => test(term),
        Expr::Not(child) => Some(!evaluate(child, test)?),
        // Evaluate both sides even after a decisive boolean so that missing
        // evidence on any branch propagates to the root.
        Expr::And(children) => children
            .iter()
            .try_fold(true, |acc, child| Some(acc & evaluate(child, test)?)),
        Expr::Or(children) => children
            .iter()
            .try_fold(false, |acc, child| Some(acc | evaluate(child, test)?)),
    }
}

// The compliance grammar has different precedence, treats unknown fields as
// free text and uses ILIKE for From. Preserve groups and quote every leaf.
fn write_compliance<'a>(
    expr: &'a Expr,
    out: &mut String,
    expected: &mut Vec<&'a str>,
) -> Result<(), PlanError> {
    match expr {
        Expr::Not(child) => {
            out.push_str("NOT (");
            write_compliance(child, out, expected)?;
            out.push(')');
        }
        Expr::And(children) | Expr::Or(children) => {
            let separator = if matches!(expr, Expr::And(_)) {
                " AND "
            } else {
                " OR "
            };
            out.push('(');
            for (i, child) in children.iter().enumerate() {
                if i != 0 {
                    out.push_str(separator);
                }
                write_compliance(child, out, expected)?;
            }
            out.push(')');
        }
        Expr::Term(term) => {
            let (field, text) = match term {
                Term::Text(t) => ("", t),
                Term::From(t) => ("from:", t),
                Term::Subject(t) => ("subject:", t),
                _ => return Err(PlanError::UnsupportedPredicate),
            };
            let (Text::Word(value) | Text::Phrase(value)) = text;
            if value.contains('*')
                || (matches!(term, Term::From(_)) && value.contains(['%', '_', '\\']))
            {
                return Err(PlanError::UnsupportedPredicate);
            }
            expected.push(value);
            out.push_str(field);
            out.push('"');
            for c in value.chars() {
                if matches!(c, '"' | '\\') {
                    out.push('\\');
                }
                out.push(c);
            }
            out.push('"');
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const MAIL: Surface = Surface::Indexed(DocCorpus::Mail);
    const CHAT: Surface = Surface::Indexed(DocCorpus::Chat);
    const PERSONAL: Scope<'static> = Scope {
        tenant_id: 1,
        abp_id: Some(2),
        access: Access::Personal {
            user_id: Some(3),
            mailbox_id: Some(41),
        },
    };
    const ROW: RowScope = RowScope {
        surface: MAIL,
        tenant_id: 1,
        abp_id: Some(2),
        user_id: Some(3),
        mailbox_id: Some(41),
        visibility: SearchVisibility::Live,
    };
    const JOB: SearchEdiscoveryPayload = SearchEdiscoveryPayload {
        search_id: 12,
        actor_id: 8,
    };

    fn discovery(mailbox_ids: &[i64]) -> Scope<'_> {
        Scope {
            access: Access::AuthorizedEdiscovery {
                job: &JOB,
                mailbox_ids,
            },
            ..PERSONAL
        }
    }

    #[test]
    fn scope_is_required_before_parsing_or_selecting_any_store() {
        let personal = |user_id, mailbox_id| Scope {
            access: Access::Personal {
                user_id,
                mailbox_id,
            },
            ..PERSONAL
        };
        for scope in [
            Scope {
                tenant_id: 0,
                ..PERSONAL
            },
            Scope {
                abp_id: Some(-1),
                ..PERSONAL
            },
            personal(None, None),
            personal(Some(3), None),
            personal(Some(0), Some(41)),
            personal(None, Some(-1)),
            discovery(&[]),
            discovery(&[41, 0]),
            discovery(&[41; MAX_SCOPE_IDS + 1]),
            Scope {
                access: Access::AuthorizedEdiscovery {
                    job: &SearchEdiscoveryPayload { actor_id: 0, ..JOB },
                    mailbox_ids: &[41],
                },
                ..PERSONAL
            },
        ] {
            assert_eq!(
                plan(scope, &[MAIL], "").unwrap_err(),
                PlanError::InvalidScope
            );
        }
        let mail = plan(personal(None, Some(41)), &[MAIL], "ok").unwrap();
        assert!(mail.matches(
            RowScope {
                user_id: None,
                ..ROW
            },
            |_| Some(true)
        ));
        let chat = plan(personal(Some(3), None), &[CHAT], "ok").unwrap();
        let chat_row = RowScope {
            surface: CHAT,
            mailbox_id: None,
            ..ROW
        };
        assert!(chat.matches(chat_row, |_| Some(true)));
        assert!(!chat.matches(
            RowScope {
                user_id: Some(4),
                ..chat_row
            },
            |_| Some(true)
        ));
        assert!(plan(personal(None, Some(41)), &[MAIL, CHAT], "ok").is_err());
        assert!(plan(PERSONAL, &[], "ok").is_err());
        assert!(plan(PERSONAL, &[MAIL, MAIL], "ok").is_err());
        let no_policy = Scope {
            abp_id: None,
            ..PERSONAL
        };
        assert!(plan(no_policy, &[MAIL], "ok").is_ok());
        assert!(plan(no_policy, &[Surface::Directory], "ok").is_err());
    }

    #[test]
    fn every_selected_surface_checks_scope_before_evaluating_boolean_terms() {
        let surfaces = [
            MAIL,
            Surface::Indexed(DocCorpus::MailAttachment),
            Surface::Calendar,
            Surface::Contacts,
            Surface::Tasks,
            CHAT,
            Surface::Notes,
            Surface::Meet,
            Surface::Indexed(DocCorpus::Drive),
            Surface::Indexed(DocCorpus::DriveFile),
            Surface::Directory,
        ];
        let search = plan(PERSONAL, &surfaces, "x OR NOT x").unwrap();
        for &surface in search.surfaces() {
            let row = RowScope { surface, ..ROW };
            assert!(search.matches(row, |_| Some(false)));
            for denied in [
                RowScope {
                    tenant_id: 99,
                    ..row
                },
                RowScope {
                    user_id: Some(41),
                    ..row
                },
                RowScope {
                    user_id: None,
                    ..row
                },
                RowScope {
                    mailbox_id: Some(99),
                    ..row
                },
                RowScope {
                    abp_id: Some(99),
                    ..row
                },
                RowScope {
                    abp_id: None,
                    ..row
                },
                RowScope {
                    visibility: SearchVisibility::ComplianceOnly,
                    ..row
                },
            ] {
                assert!(!search.matches(denied, |_| panic!("out-of-scope evaluation")));
            }
        }
        assert!(plan(PERSONAL, &surfaces, "x OR NOT from:a").is_err());
    }

    #[test]
    fn mailbox_and_user_are_distinct_and_never_part_of_kql() {
        for query in [
            "x OR mailbox_id:77",
            "NOT tenant:2",
            "user_id:3",
            "abp:3",
            "mailbox:77",
            "from:x) OR (y",
            "NOT",
            "",
        ] {
            assert!(matches!(
                plan(PERSONAL, &[MAIL], query),
                Err(PlanError::InvalidKql(_))
            ));
        }
        let search = plan(
            PERSONAL,
            &[MAIL],
            r#"subject:"mailbox:77 OR x" OR NOT (isread:true AND isflagged:true)"#,
        )
        .unwrap();
        assert!(search.matches(ROW, |term| Some(matches!(term, Term::IsRead(true)))));
        assert!(!search.matches(ROW, |term| Some(!matches!(term, Term::Subject(_)))));
        assert!(!search.matches(ROW, |term| match term {
            Term::IsRead(_) => None,
            _ => Some(true),
        }));
        for denied in [
            RowScope {
                mailbox_id: Some(3),
                ..ROW
            },
            RowScope {
                mailbox_id: None,
                ..ROW
            },
            RowScope {
                surface: CHAT,
                ..ROW
            },
        ] {
            assert!(!search.matches(denied, |_| Some(false)));
        }
    }

    #[test]
    fn discovery_never_widens_a_mailbox_list_to_global_compliance() {
        let scope = discovery(&[41, 52]);
        assert!(plan(scope, &[MAIL, CHAT], "x").is_err());
        let search = plan(scope, &[MAIL], "NOT (x OR y)").unwrap();
        let held = RowScope {
            mailbox_id: Some(52),
            visibility: SearchVisibility::ComplianceOnly,
            ..ROW
        };
        assert!(search.matches(held, |_| Some(false)));
        for denied in [
            RowScope {
                mailbox_id: Some(53),
                ..held
            },
            RowScope {
                mailbox_id: None,
                ..held
            },
            RowScope {
                tenant_id: 2,
                ..held
            },
            RowScope {
                abp_id: None,
                ..held
            },
        ] {
            assert!(!search.matches(denied, |_| Some(false)));
        }
    }

    #[test]
    fn compliance_preserves_scope_precedence_and_literal_values() {
        let scope = discovery(&[41, 52]);
        let search = plan(
            scope,
            &[MAIL],
            r#"a OR from:b NOT subject:"c\" OR mailbox:77""#,
        )
        .unwrap();
        let compiler: KqlCompiler = Arc::new(|query| {
            assert_eq!(
                query,
                r#"("a" OR (from:"b" AND NOT (subject:"c\" OR mailbox:77")))"#
            );
            Ok((
                "compiled".into(),
                vec!["a".into(), "b".into(), "c\" OR mailbox:77".into()],
            ))
        });
        let filter = search.compile_ediscovery(&compiler).unwrap();
        let (bound, predicate, values) = filter.parts();
        assert_eq!(bound, scope);
        assert_eq!(predicate, "compiled");
        assert_eq!(values, ["a", "b", "c\" OR mailbox:77"]);
        for query in [
            "to:unknown",
            "NOT category:red",
            "isread:true",
            "from:%",
            "abc*",
        ] {
            let plan = plan(scope, &[MAIL], query).unwrap();
            assert_eq!(
                plan.compile_ediscovery(&compiler).unwrap_err(),
                PlanError::UnsupportedPredicate
            );
        }
        assert!(plan(PERSONAL, &[MAIL], "x")
            .unwrap()
            .compile_ediscovery(&compiler)
            .is_err());
        let failed: KqlCompiler = Arc::new(|_| Err("unavailable".into()));
        let incomplete: KqlCompiler = Arc::new(|_| Ok(("compiled".into(), vec!["a".into()])));
        for compiler in [failed, incomplete] {
            assert_eq!(
                search.compile_ediscovery(&compiler).unwrap_err(),
                PlanError::CompilationFailed
            );
        }
    }

    #[test]
    fn limits_cover_boolean_branches_fields_and_phrases() {
        let check = |query: &str| plan(PERSONAL, &[MAIL], query);
        for query in [
            "*",
            "?abc",
            "a*",
            "ab*",
            "a*b",
            "abc.b*",
            "abc**",
            "to:abc?",
            r#"NOT subject:"abc*""#,
        ] {
            assert_eq!(check(query).unwrap_err(), PlanError::WildcardLimit);
        }
        let prefixes = ["abc*"; MAX_PREFIXES].join(" OR ");
        assert!(check(&prefixes).is_ok());
        assert_eq!(
            check(&format!("{prefixes} OR NOT from:abcd*")).unwrap_err(),
            PlanError::WildcardLimit
        );
        let terms = ["x"; kql::MAX_TERMS].join(" OR ");
        assert!(check(&terms).is_ok());
        assert_eq!(
            check(&format!("{terms} x")).unwrap_err(),
            PlanError::InvalidKql(kql::ParseError::TooManyTerms)
        );
        let nested = format!("{}x", "NOT ".repeat(kql::MAX_DEPTH));
        assert!(check(&nested).is_ok());
        assert_eq!(
            check(&format!("y OR {nested}")).unwrap_err(),
            PlanError::InvalidKql(kql::ParseError::TooDeep)
        );
        assert_eq!(
            check(&"x".repeat(kql::MAX_QUERY_BYTES + 1)).unwrap_err(),
            PlanError::InvalidKql(kql::ParseError::TooLong)
        );
    }
}
