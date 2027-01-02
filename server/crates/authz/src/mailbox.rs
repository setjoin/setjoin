//! Live shared-mailbox content authority.
use setjoin_pg::{AppPool, MailboxAuthContext, StatementFailure, Type};

/// A verified member can read its primary account or an account with a live
/// read or full access grant. Send permissions are separate. Never cache this
/// answer: revocation must affect the next request. The target is a selector;
/// the actor and primary mailbox come exclusively from verified admission.
pub async fn can_read(
    pool: &AppPool,
    auth: &MailboxAuthContext,
    target: i64,
) -> Result<bool, StatementFailure> {
    if auth.mailbox_optional().is_some_and(|m| m.get() == target) {
        return Ok(true);
    }
    if target <= 0 {
        return Ok(false);
    }
    let actor = auth.actor();
    let user = actor.get();
    let verified = setjoin_pg::mint::user(
        setjoin_pg_mint::AUTHORITY,
        actor,
        auth.authority().generation,
    );
    // mailbox_delegates is FORCE-RLS. Go's RunUserScoped sets this same GUC;
    // the authenticated user predicate remains mandatory on every credential.
    let rows = pool
        .run_user_read_pipelined(
            &verified,
            "SELECT EXISTS(SELECT 1 FROM mailbox_delegates WHERE mailbox_id=$1 AND user_id=$2 AND permission IN ('read','full_access'))",
            &[(&target, Type::INT8), (&user, Type::INT8)],
        )
        .await?;
    Ok(matches!(rows.as_slice(), [row] if matches!(row.try_get::<_, bool>(0), Ok(true))))
}
