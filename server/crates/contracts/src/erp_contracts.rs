//! ERP projection keys for ARCH-049. The executor owns the feature gate,
//! live membership and both sides of a suite link. These values grant no access.

use crate::error::ContractError;
use crate::ids::{ActorId, CompanyId, InvalidId, TenantId};
use std::{fmt, str::FromStr};

/// One authenticated CompanyTx binding. Supply all three IDs from trusted
/// session and store state, never from a request's identity fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompanyTxScope {
    pub tenant_id: TenantId,
    pub company_id: CompanyId,
    pub actor: ActorId,
}

impl CompanyTxScope {
    pub fn new(tenant_id: i64, company_id: i64, actor_id: i64) -> Result<Self, InvalidId> {
        Ok(Self {
            tenant_id: TenantId::new(tenant_id)?,
            company_id: CompanyId::new(company_id)?,
            actor: ActorId::new(actor_id)?,
        })
    }
}

/// Built-in pack codes. Provisioning owns the CN default. Parsing is exact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JurisdictionPackCode {
    CN,
    US,
    EU,
}

impl JurisdictionPackCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CN => "CN",
            Self::US => "US",
            Self::EU => "EU",
        }
    }
}

impl FromStr for JurisdictionPackCode {
    type Err = ContractError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "CN" => Ok(Self::CN),
            "US" => Ok(Self::US),
            "EU" => Ok(Self::EU),
            _ => Err(ContractError::InvalidState),
        }
    }
}

/// The native application owns the item ID namespace and its access checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuiteApp {
    MailSet,
    DriveSet,
    Calendar,
    PdfSet,
    Approvals,
    Chat,
    NoteSet,
}

impl SuiteApp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MailSet => "MailSet",
            Self::DriveSet => "DriveSet",
            Self::Calendar => "Calendar",
            Self::PdfSet => "PdfSet",
            Self::Approvals => "Approvals",
            Self::Chat => "Chat",
            Self::NoteSet => "NoteSet",
        }
    }
}

impl FromStr for SuiteApp {
    type Err = ContractError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "MailSet" => Ok(Self::MailSet),
            "DriveSet" => Ok(Self::DriveSet),
            "Calendar" => Ok(Self::Calendar),
            "PdfSet" => Ok(Self::PdfSet),
            "Approvals" => Ok(Self::Approvals),
            "Chat" => Ok(Self::Chat),
            "NoteSet" => Ok(Self::NoteSet),
            _ => Err(ContractError::InvalidState),
        }
    }
}

/// Maximum byte length of each opaque record or item key.
pub const MAX_SUITE_ID_BYTES: usize = 128;

/// An ERP record and a native item as seen by one actor in one company.
/// Keep display metadata out of the key, including its debug representation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SuiteRef<'a> {
    scope: CompanyTxScope,
    record_id: &'a str,
    app: SuiteApp,
    item_id: &'a str,
}

impl fmt::Debug for SuiteRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SuiteRef").finish_non_exhaustive()
    }
}

impl<'a> SuiteRef<'a> {
    /// Keys are case-sensitive ASCII tokens of 1–128 letters, digits, '-' or '_'.
    /// The owning application checks the native meaning of each key.
    pub fn new(
        scope: CompanyTxScope,
        record_id: &'a str,
        app: SuiteApp,
        item_id: &'a str,
    ) -> Result<Self, InvalidId> {
        for id in [record_id, item_id] {
            if !(1..=MAX_SUITE_ID_BYTES).contains(&id.len())
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(InvalidId);
            }
        }
        Ok(Self {
            scope,
            record_id,
            app,
            item_id,
        })
    }

    pub const fn scope(self) -> CompanyTxScope {
        self.scope
    }

    pub const fn record_id(self) -> &'a str {
        self.record_id
    }

    pub const fn app(self) -> SuiteApp {
        self.app
    }

    pub const fn item_id(self) -> &'a str {
        self.item_id
    }

    /// Compare with the complete live lookup for this single link in the
    /// current CompanyTx. Supply no rows if either side is revoked or the
    /// lookup failed. Render only an opaque tombstone on any error.
    pub fn validate(self, current: &[Self]) -> Result<(), ContractError> {
        match current {
            [only] if *only == self => Ok(()),
            _ => Err(ContractError::StaleReference),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_preserves_positive_bigints_in_each_position() -> Result<(), InvalidId> {
        let scope = CompanyTxScope::new(1, i64::MAX, 9_007_199_254_740_993)?;
        assert_eq!(scope.tenant_id.get(), 1);
        assert_eq!(scope.company_id.get(), i64::MAX);
        assert_eq!(scope.actor.get(), 9_007_199_254_740_993);
        for bad in [i64::MIN, -1, 0] {
            assert_eq!(CompanyTxScope::new(bad, 2, 3), Err(InvalidId));
            assert_eq!(CompanyTxScope::new(1, bad, 3), Err(InvalidId));
            assert_eq!(CompanyTxScope::new(1, 2, bad), Err(InvalidId));
        }
        Ok(())
    }

    #[test]
    fn pack_codes_round_trip_without_fallback() {
        for (text, code) in [
            ("CN", JurisdictionPackCode::CN),
            ("US", JurisdictionPackCode::US),
            ("EU", JurisdictionPackCode::EU),
        ] {
            assert_eq!(text.parse::<JurisdictionPackCode>(), Ok(code));
            assert_eq!(code.as_str(), text);
        }
        for bad in [
            "", " ", "cn", "Us", " EU", "CN\n", "US\0", "UK", "CN,US", "ＣＮ",
        ] {
            assert_eq!(
                bad.parse::<JurisdictionPackCode>(),
                Err(ContractError::InvalidState)
            );
        }
    }

    #[test]
    fn suite_names_are_exact_and_case_sensitive() {
        for (text, app) in [
            ("MailSet", SuiteApp::MailSet),
            ("DriveSet", SuiteApp::DriveSet),
            ("Calendar", SuiteApp::Calendar),
            ("PdfSet", SuiteApp::PdfSet),
            ("Approvals", SuiteApp::Approvals),
            ("Chat", SuiteApp::Chat),
            ("NoteSet", SuiteApp::NoteSet),
        ] {
            assert_eq!(text.parse::<SuiteApp>(), Ok(app));
            assert_eq!(app.as_str(), text);
        }
        for bad in [
            "",
            "chat",
            "Mail",
            "Calendar ",
            " PdfSet",
            "NoteSet\0",
            "DriveSet/Chat",
            "Other",
        ] {
            assert_eq!(bad.parse::<SuiteApp>(), Err(ContractError::InvalidState));
        }
    }

    #[test]
    fn record_and_item_keys_are_bounded_and_lossless() -> Result<(), InvalidId> {
        let scope = CompanyTxScope::new(1, 2, 3)?;
        let limit = "Z".repeat(128);
        for key in ["1", "a_B-9", limit.as_str()] {
            let link = SuiteRef::new(scope, key, SuiteApp::DriveSet, "file-7")?;
            assert_eq!(link.scope(), scope);
            assert_eq!(link.record_id(), key);
            assert_eq!(link.app(), SuiteApp::DriveSet);
            assert_eq!(link.item_id(), "file-7");
            let other = SuiteRef::new(scope, "invoice-1", SuiteApp::DriveSet, key)?;
            assert_eq!(other.item_id(), key);
        }
        let over = "Z".repeat(129);
        for bad in [
            "",
            " ",
            " a",
            "a ",
            "a\tb",
            "a\nb",
            "a\0b",
            "a\u{200b}b",
            "a:b",
            "a/b",
            "..",
            "%2f",
            "é",
            over.as_str(),
        ] {
            assert_eq!(
                SuiteRef::new(scope, bad, SuiteApp::Chat, "x"),
                Err(InvalidId)
            );
            assert_eq!(
                SuiteRef::new(scope, "x", SuiteApp::Chat, bad),
                Err(InvalidId)
            );
        }
        Ok(())
    }

    #[test]
    fn live_lookup_must_match_every_component() -> Result<(), InvalidId> {
        let scope = CompanyTxScope::new(1, 2, 3)?;
        let link = SuiteRef::new(scope, "inv-4", SuiteApp::PdfSet, "doc-5")?;
        for other in [
            CompanyTxScope::new(9, 2, 3)?,
            CompanyTxScope::new(1, 9, 3)?,
            CompanyTxScope::new(1, 2, 9)?,
        ] {
            let current = SuiteRef::new(other, "inv-4", SuiteApp::PdfSet, "doc-5")?;
            assert_eq!(
                link.validate(&[current]),
                Err(ContractError::StaleReference)
            );
        }
        for other in [
            SuiteRef::new(scope, "INV-4", SuiteApp::PdfSet, "doc-5")?,
            SuiteRef::new(scope, "inv-4", SuiteApp::DriveSet, "doc-5")?,
            SuiteRef::new(scope, "inv-4", SuiteApp::PdfSet, "Doc-5")?,
        ] {
            assert_eq!(link.validate(&[other]), Err(ContractError::StaleReference));
        }
        Ok(())
    }

    #[test]
    fn revocation_and_duplicates_override_prior_success() -> Result<(), InvalidId> {
        let scope = CompanyTxScope::new(1, 2, 3)?;
        let link = SuiteRef::new(scope, "order-4", SuiteApp::Approvals, "request-5")?;
        let current = SuiteRef::new(scope, "order-4", SuiteApp::Approvals, "request-5")?;
        let other = SuiteRef::new(scope, "order-4", SuiteApp::Approvals, "request-6")?;
        for _ in 0..2 {
            assert_eq!(link.validate(&[current]), Ok(()));
            assert_eq!(link.validate(&[]), Err(ContractError::StaleReference));
            for rows in [[current, current], [current, other], [other, current]] {
                assert_eq!(link.validate(&rows), Err(ContractError::StaleReference));
            }
        }
        assert_eq!(format!("{link:?}"), "SuiteRef { .. }");
        Ok(())
    }
}
