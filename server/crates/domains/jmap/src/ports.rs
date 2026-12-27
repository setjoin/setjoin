//! Host services injected into the JMAP protocol. Domain callers select the
//! operation and populate every argument before crossing a credential boundary.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use hyper::header::HeaderMap;
use hyper::{Request, Response};
use setjoin_authz::clientip::ClientIdentity;
use setjoin_authz::principals::{MailboxPrincipal, PrincipalError, TxFactory, UserPrincipal};
use setjoin_authz::Authorized;
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId, OperationId};
pub use setjoin_http_wire::response::{Body, BoxError, BoxFuture};
use setjoin_pg::{CommandOutcome, Param, Row, SqlContract, StatementFailure, ToSql};

/// Request metadata extracted at the HTTP front door.
#[derive(Clone, Debug)]
pub struct RequestContext {
    pub identity: ClientIdentity,
}

/// Envelope metadata only. Database access always requires the concrete
/// principal or capability admitted for the operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JmapScope(AuthorityKey);

impl JmapScope {
    /// Primary scope of an already authenticated HTTP session.
    pub fn from_authorized(auth: &Authorized) -> Self {
        Self::from_session(auth.context().database_scope())
    }

    /// Derive envelope metadata from a verified owner, never from request IDs.
    pub fn from_owner(principal: &MailboxPrincipal) -> Result<Self, PrincipalError> {
        principal.require_owner()?;
        Ok(Self::for_mailbox(
            principal.actor(),
            principal.mailbox(),
            principal.generation(),
        ))
    }

    /// Preserve the actor, account and generation of an already resolved mailbox.
    pub fn from_principal(principal: &setjoin_authz::principals::MailboxPrincipal) -> Self {
        Self::for_mailbox(
            principal.actor(),
            principal.mailbox(),
            principal.generation(),
        )
    }

    pub(crate) fn for_mailbox(actor: ActorId, mailbox: MailboxId, generation: Generation) -> Self {
        Self(AuthorityKey {
            actor,
            scope: ResourceScope::Mailbox(mailbox),
            generation,
        })
    }
    pub(crate) fn for_user(actor: ActorId, generation: Generation) -> Self {
        Self(AuthorityKey {
            actor,
            scope: ResourceScope::User(actor),
            generation,
        })
    }
    pub(crate) fn from_session(scope: setjoin_pg::MailboxAuthContext) -> Self {
        Self(scope.authority())
    }
    pub fn authority(&self) -> AuthorityKey {
        self.0
    }
    pub fn actor(&self) -> ActorId {
        self.0.actor
    }
    pub fn mailbox_optional(&self) -> Option<MailboxId> {
        match self.0.scope {
            ResourceScope::Mailbox(m) => Some(m),
            _ => None,
        }
    }
    pub(crate) fn require_mailbox(
        &self,
    ) -> Result<MailboxId, setjoin_authz::principals::PrincipalError> {
        self.mailbox_optional()
            .ok_or(setjoin_authz::principals::PrincipalError::InvalidTarget)
    }
}

pub type Values<'a> = &'a [&'a (dyn ToSql + Sync)];
pub type Rows = Result<Vec<Row>, StatementFailure>;
pub type DecodeText = fn(&[Row]) -> Result<String, StatementFailure>;

/// Only a domain handler can bind arguments to a reviewed contract.
/// No public constructor or arbitrary statement API is exposed.
pub struct BoundContract<'a>(pub(crate) &'static SqlContract, pub(crate) Values<'a>);
impl<'a> BoundContract<'a> {
    pub fn into_parts(self) -> (&'static SqlContract, Values<'a>) {
        (self.0, self.1)
    }
}

/// A named family operation or S/MIME read under authenticated actor GUCs.
pub struct ScopedStatement<'a> {
    pub(crate) actor: ActorId,
    pub(crate) mailbox: Option<MailboxId>,
    pub(crate) sql: &'static str,
    pub(crate) params: &'a [Param<'a>],
}
impl<'a> ScopedStatement<'a> {
    pub fn into_parts(self) -> (ActorId, Option<MailboxId>, &'static str, &'a [Param<'a>]) {
        (self.actor, self.mailbox, self.sql, self.params)
    }
}

/// The host owns the connection. Only JMAP's submission handler can produce
/// the individual statements, including the parent locks and rollback paths.
pub trait SubmissionTransaction: Send {
    fn query<'a>(&'a mut self, query: BoundContract<'a>) -> BoxFuture<'a, Rows>;
    fn execute<'a>(
        &'a mut self,
        query: BoundContract<'a>,
    ) -> BoxFuture<'a, Result<u64, StatementFailure>>;
    fn lock_submission(
        &mut self,
        submit: &setjoin_authz::principals::SubmitCapability,
        operation: OperationId,
    ) -> BoxFuture<'_, Result<(), StatementFailure>>;
    fn record_submission(&mut self) -> BoxFuture<'_, Result<(), StatementFailure>>;
    fn commit(self: Box<Self>) -> BoxFuture<'static, Result<(), StatementFailure>>;
    fn rollback(self: Box<Self>) -> BoxFuture<'static, Result<(), StatementFailure>>;
}

pub trait JmapWorker: Send + Sync {
    fn read<'a>(&'a self, query: BoundContract<'a>) -> BoxFuture<'a, Rows>;
    fn scoped_read<'a>(&'a self, query: ScopedStatement<'a>) -> BoxFuture<'a, Rows>;
    fn family_write<'a>(
        &'a self,
        query: ScopedStatement<'a>,
        operation: OperationId,
        deadline: std::time::Instant,
        decode: DecodeText,
    ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>>;
    fn begin_submission(
        &self,
    ) -> BoxFuture<'_, Result<Box<dyn SubmissionTransaction>, StatementFailure>>;
    fn reactivate_blob<'a>(
        &'a self,
        sha256: &'a str,
    ) -> BoxFuture<'a, Result<(), StatementFailure>>;
}

pub type Worker = Arc<dyn JmapWorker>;

impl crate::http::blob::OwnedBlobs for Worker {
    fn owned<'a>(
        &'a self,
        actor: ActorId,
        ids: &'a [String],
    ) -> BoxFuture<'a, Result<std::collections::BTreeMap<String, crate::blob::Blob>, ()>> {
        Box::pin(async move {
            let uid = actor.get();
            let rows = self
                .read(BoundContract(&crate::sql::BLOB_OWNED, &[&ids, &uid]))
                .await
                .map_err(|_| ())?;
            Ok(crate::blob::decode_owned(&rows))
        })
    }
}
/// Result of push/presence bearer authentication + revocation + guest checks.
#[derive(Clone)]
pub enum PushAuthOutcome {
    Admitted(setjoin_authz::push::PushIdentity),
    Invalid,
    RevokedOrInactive,
    Unavailable,
}

/// HTTP admission scope required by a JMAP endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionScope {
    Member,
    User,
}

/// Calendar owns construction, sender validation, object upload and queueing.
pub struct Invitation {
    /// SQL-produced identifiers for post-commit authorization and deduplication.
    pub queue_context: String,
    pub message_id: String,
    pub from: String,
    pub recipients: Vec<String>,
    pub mime: String,
}
pub trait CalendarEgress: Send + Sync {
    fn prepare(&self, payload: &str, counter: bool) -> Option<Invitation>;
    fn send(&self, tx: TxFactory, actor: ActorId, method: &'static str, mail: Invitation);
}

pub trait JmapObjectStore: Send + Sync {
    fn stat_size<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<u64>, String>>;
    fn read<'a>(&'a self, key: &'a str, max_bytes: usize)
        -> BoxFuture<'a, Result<Vec<u8>, String>>;
    fn stream_blob<'a>(
        &'a self,
        key: &'a str,
        len: u64,
        range: Option<(u64, u64)>,
    ) -> BoxFuture<'a, Result<Body, String>>;
    fn blob_object<'a>(&'a self, sha: &'a str) -> BoxFuture<'a, Result<reqwest::Response, String>>;
    fn put<'a>(
        &'a self,
        key: &'a str,
        body: &'a [u8],
        content_type: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn put_file<'a>(
        &'a self,
        key: &'a str,
        path: &'a Path,
        size: u64,
        content_type: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn promote<'a>(
        &'a self,
        temp_key: &'a str,
        final_key: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn delete_blob_checked<'a>(
        &'a self,
        key: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<(), ()>>;
    fn blob_reference(&self, hash: &str) -> String;
    fn staging_prefix(&self) -> &'static str;
    fn default_http_timeout(&self) -> Duration;
    fn complete_promote_recover<'a>(
        &'a self,
        tx: &'a TxFactory,
        user: &'a UserPrincipal,
        work_item_id: i64,
        hash: &'a str,
        temp_key: &'a str,
        operation: [u8; 16],
    ) -> BoxFuture<'a, Result<bool, ()>>;
}

/// Narrow port for `Email/query` search facade delegation.
pub trait JmapSearchPort: Send + Sync {
    fn try_mail_query<'a>(
        &'a self,
        scope: &'a JmapScope,
        filter: Option<&'a str>,
        sort: Option<&'a str>,
        position: i32,
        limit: i32,
    ) -> BoxFuture<'a, Option<String>>;
}

pub type HttpAdmission = Result<(Request<Body>, Authorized), Response<Body>>;

/// Shared front-door authorization and presentation policies.
pub trait JmapAdmissionPort: Send + Sync {
    fn admit_http<'a>(
        &'a self,
        req: Request<Body>,
        ctx: &'a RequestContext,
        scope: AdmissionScope,
    ) -> BoxFuture<'a, HttpAdmission>;

    fn gate_problem(
        &self,
        headers: &HeaderMap,
        identity: &ClientIdentity,
        status: u16,
        detail: &str,
    ) -> Response<Body>;

    fn unauthorized(&self, headers: &HeaderMap, ctx: &RequestContext) -> Response<Body>;

    fn check_push_app_entitlement<'a>(
        &'a self,
        user_id: i64,
        is_guest: bool,
        app: &'a str,
    ) -> BoxFuture<'a, Result<bool, ()>>;

    fn push_http_admission_allowed<'a>(&'a self) -> BoxFuture<'a, bool>;

    fn push_authenticate_and_check_revoked<'a>(
        &'a self,
        token: &'a str,
    ) -> BoxFuture<'a, PushAuthOutcome>;

    fn capture_device_proof_body<'a>(
        &'a self,
        req: &'a mut Request<Body>,
    ) -> BoxFuture<'a, Option<Vec<u8>>>;
    fn allows_native_prefetch(&self, policy: &serde_json::Value) -> bool;
    fn command_authorization<'a>(
        &'a self,
        identity: &'a setjoin_authz::push::PushIdentity,
    ) -> BoxFuture<'a, Option<setjoin_authz::Authorized>>;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn user_only_scope_cannot_authorize_mailbox_work() {
        let actor = ActorId::new(4).unwrap();
        let user = JmapScope::for_user(actor, Generation(7));
        assert!(user.require_mailbox().is_err());
        assert_eq!(user.authority().scope, ResourceScope::User(actor));
        let mailbox = MailboxId::new(91).unwrap();
        let delegated = JmapScope::for_mailbox(actor, mailbox, Generation(7));
        assert_eq!(delegated.require_mailbox().unwrap(), mailbox);
        assert_eq!(delegated.actor(), actor);
    }
}
