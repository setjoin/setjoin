//! Compare a trusted ownership manifest with a decoded snapshot of public reducers.
//! No SQL is parsed or executed here. The caller supplies the authorized scope
//! independently of both inputs.

use crate::Type;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use tokio_postgres::types::Kind;

/// A single tenant's catalog for one owner at one generation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CatalogScope {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub generation: i64,
}

impl fmt::Debug for CatalogScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CatalogScope").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParameterMode {
    In,
    InOut,
    Out,
    /// Last input, declared as an array, "any", anyarray or anycompatiblearray.
    Variadic,
}

/// A declared argument, excluding RETURNS TABLE columns.
#[derive(Clone, PartialEq, Eq)]
pub struct Parameter<'a> {
    pub name: &'a str,
    pub ty: Type,
    pub mode: ParameterMode,
}

impl fmt::Debug for Parameter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Parameter")
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

/// One ownership declaration or observed function, using decoded catalog names.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Reducer<'a> {
    pub scope: CatalogScope,
    /// Bare, canonical name in the public schema.
    pub name: &'a str,
    pub parameters: &'a [Parameter<'a>],
    pub security_definer: bool,
    /// Ordered schemas from the function's own SET search_path, never session defaults.
    pub search_path: Option<&'a [&'a str]>,
}

impl fmt::Debug for Reducer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reducer")
            .field("parameter_count", &self.parameters.len())
            .finish_non_exhaustive()
    }
}

/// Row indices are zero-based. Diagnostics never include identifiers or settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogError {
    InvalidScope,
    EmptyCatalog,
    Ownership { index: usize, reason: Violation },
    Catalog { index: usize, reason: Violation },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Violation {
    ScopeMismatch,
    InvalidIdentifier,
    DuplicateParameter,
    RetiredAccountId,
    InvalidIdentityType,
    UnsupportedType,
    InvalidVariadic,
    TooManyInputs,
    InvalidSearchPath,
    DuplicateSignature,
    MissingOwnership,
    MissingReducer,
    ParameterMismatch,
    SecurityMismatch,
}

/// Require exact coverage in both directions for a single authorized scope.
/// An empty ownership manifest cannot authorize any catalog row.
pub fn validate_reducer_catalog(
    authorized: CatalogScope,
    ownership: &[Reducer<'_>],
    catalog: &[Reducer<'_>],
) -> Result<(), CatalogError> {
    if authorized.tenant_id <= 0 || authorized.owner_id <= 0 || authorized.generation <= 0 {
        return Err(CatalogError::InvalidScope);
    }
    if catalog.is_empty() && ownership.is_empty() {
        return Err(CatalogError::EmptyCatalog);
    }

    let mut expected = BTreeMap::new();
    for (index, row) in ownership.iter().enumerate() {
        let signature = row
            .signature(authorized)
            .map_err(|reason| CatalogError::Ownership { index, reason })?;
        if expected.insert(signature, (index, row, false)).is_some() {
            return Err(CatalogError::Ownership {
                index,
                reason: Violation::DuplicateSignature,
            });
        }
    }

    for (index, row) in catalog.iter().enumerate() {
        let error = |reason| CatalogError::Catalog { index, reason };
        let signature = row.signature(authorized).map_err(error)?;
        let (_, owner, seen) = expected
            .get_mut(&signature)
            .ok_or_else(|| error(Violation::MissingOwnership))?;
        if *seen {
            return Err(error(Violation::DuplicateSignature));
        }
        if owner.parameters != row.parameters {
            return Err(error(Violation::ParameterMismatch));
        }
        if owner.security_definer != row.security_definer || owner.search_path != row.search_path {
            return Err(error(Violation::SecurityMismatch));
        }
        *seen = true;
    }

    for (index, _, seen) in expected.into_values() {
        if !seen {
            return Err(CatalogError::Ownership {
                index,
                reason: Violation::MissingReducer,
            });
        }
    }
    Ok(())
}

impl Reducer<'_> {
    // PostgreSQL overload identity uses ordered input OIDs. Argument names and
    // OUT-only arguments are still checked against the ownership declaration.
    fn signature(&self, authorized: CatalogScope) -> Result<(&str, Vec<u32>), Violation> {
        if self.scope != authorized {
            return Err(Violation::ScopeMismatch);
        }
        if !valid_identifier(self.name) {
            return Err(Violation::InvalidIdentifier);
        }
        match self.search_path {
            None if !self.security_definer => {}
            Some(
                ["pg_catalog"]
                | ["pg_catalog", "public"]
                | ["pg_catalog", "pg_temp"]
                | ["pg_catalog", "public", "pg_temp"]
                | ["public"]
                | ["public", "pg_temp"],
            ) => {}
            _ => return Err(Violation::InvalidSearchPath),
        }

        let mut names = BTreeSet::new();
        let mut inputs = Vec::new();
        let mut seen_variadic = false;
        for parameter in self.parameters {
            if parameter.name.eq_ignore_ascii_case("p_account_id") {
                return Err(Violation::RetiredAccountId);
            }
            if !valid_identifier(parameter.name) {
                return Err(Violation::InvalidIdentifier);
            }
            if !names.insert(parameter.name) {
                return Err(Violation::DuplicateParameter);
            }
            let oid = parameter.ty.oid();
            if oid >= 16384 || Type::from_oid(oid).as_ref() != Some(&parameter.ty) {
                return Err(Violation::UnsupportedType);
            }
            if matches!(parameter.name, "p_user_id" | "p_mailbox_id") && parameter.ty != Type::INT8
            {
                return Err(Violation::InvalidIdentityType);
            }
            if parameter.mode != ParameterMode::Out {
                // PostgreSQL allows only OUT parameters after a VARIADIC input.
                if seen_variadic {
                    return Err(Violation::InvalidVariadic);
                }
                if parameter.mode == ParameterMode::Variadic {
                    if !matches!(parameter.ty.kind(), Kind::Array(_))
                        && parameter.ty != Type::ANY
                        && parameter.ty != Type::ANYARRAY
                        && parameter.ty != Type::ANYCOMPATIBLEARRAY
                    {
                        return Err(Violation::InvalidVariadic);
                    }
                    seen_variadic = true;
                }
                inputs.push(oid);
                if inputs.len() > 100 {
                    return Err(Violation::TooManyInputs);
                }
            }
        }
        Ok((self.name, inputs))
    }
}

// Reject ambiguous spellings and names PostgreSQL would silently truncate.
fn valid_identifier(name: &str) -> bool {
    name.len() <= 63
        && matches!(name.as_bytes().first(), Some(b'a'..=b'z' | b'_'))
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'$')
        })
}

#[cfg(test)]
mod tests;
