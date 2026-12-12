//! SCIM service, user and group contracts.
use crate::common;
use crate::scim_oracle;
macro_rules! case {
    ($name:ident, $action:literal, $kind:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            scim_oracle::run($action, $kind).await
        }
    };
}
include!("scim_oracle/cases.rs");
