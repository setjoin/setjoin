//! Connection-bound adapters. All statement selection, scope verification,
//! decoding and commit classification live in the JMAP domain.
use setjoin_contracts::ids::OperationId;
use setjoin_jmap::ports::{
    BoundContract, BoxFuture, DecodeText, JmapWorker, Rows, ScopedStatement, SubmissionTransaction,
    Worker,
};
use setjoin_pg::{CommandOutcome, StatementFailure, WorkerPool, WorkerTx};

pub(super) fn worker(pool: WorkerPool) -> Worker {
    std::sync::Arc::new(Executor(pool))
}

struct Executor(WorkerPool);

impl JmapWorker for Executor {
    fn read<'a>(&'a self, query: BoundContract<'a>) -> BoxFuture<'a, Rows> {
        Box::pin(async move {
            let (contract, values) = query.into_parts();
            let mut tx = self.0.begin_repeatable_read_only().await?;
            let rows = tx.query_contract(contract, values).await;
            let _ = tx.rollback().await;
            rows
        })
    }

    fn scoped_read<'a>(&'a self, query: ScopedStatement<'a>) -> BoxFuture<'a, Rows> {
        let (actor, mailbox, sql, params) = query.into_parts();
        Box::pin(
            self.0
                .run_read_only_pipelined(Some(actor), mailbox, sql, params),
        )
    }

    fn family_write<'a>(
        &'a self,
        query: ScopedStatement<'a>,
        operation: OperationId,
        deadline: std::time::Instant,
        decode: DecodeText,
    ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
        let (actor, mailbox, sql, params) = query.into_parts();
        debug_assert!(mailbox.is_none());
        Box::pin(
            self.0
                .run_user_write(actor, operation, deadline, sql, params, decode),
        )
    }

    fn begin_submission(
        &self,
    ) -> BoxFuture<'_, Result<Box<dyn SubmissionTransaction>, StatementFailure>> {
        Box::pin(async move {
            let tx = self.0.begin_read_write().await?;
            Ok(Box::new(Submission(tx)) as Box<dyn SubmissionTransaction>)
        })
    }

    fn reactivate_blob<'a>(
        &'a self,
        sha256: &'a str,
    ) -> BoxFuture<'a, Result<(), StatementFailure>> {
        Box::pin(async move {
            self.0
                .run_autocommit_statement(
                    "SELECT public.blob_gc_reactivate($1)",
                    &[(&sha256, setjoin_pg::Type::TEXT)],
                )
                .await
        })
    }
}

struct Submission(WorkerTx);
impl SubmissionTransaction for Submission {
    fn query<'a>(&'a mut self, query: BoundContract<'a>) -> BoxFuture<'a, Rows> {
        let (contract, values) = query.into_parts();
        Box::pin(self.0.query_contract(contract, values))
    }
    fn execute<'a>(
        &'a mut self,
        query: BoundContract<'a>,
    ) -> BoxFuture<'a, Result<u64, StatementFailure>> {
        let (contract, values) = query.into_parts();
        Box::pin(self.0.execute_contract(contract, values))
    }
    fn lock_submission(
        &mut self,
        submit: &setjoin_authz::principals::SubmitCapability,
        operation: OperationId,
    ) -> BoxFuture<'_, Result<(), StatementFailure>> {
        Box::pin(
            self.0
                .lock_submission(submit.mailbox(), submit.actor(), operation),
        )
    }
    fn record_submission(&mut self) -> BoxFuture<'_, Result<(), StatementFailure>> {
        Box::pin(self.0.record_submission())
    }
    fn commit(self: Box<Self>) -> BoxFuture<'static, Result<(), StatementFailure>> {
        Box::pin(self.0.commit())
    }
    fn rollback(self: Box<Self>) -> BoxFuture<'static, Result<(), StatementFailure>> {
        Box::pin(self.0.rollback())
    }
}
