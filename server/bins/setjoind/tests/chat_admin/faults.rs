//! Query and write faults scoped to the disposable chat console fixture.
use super::{BoxError, Client};

pub(super) async fn install(
    owner: &Client,
    worker: &mut String,
    route: &str,
    case: &str,
    user: i64,
) -> Result<Option<String>, BoxError> {
    let schema = format!("test_chat1_query_{user}");
    let ddl = match case {
        "query-fault" | "csv-fault" | "verify-fault" => {
            let signature = if case == "query-fault" {
                "chat_effective_retention(bigint) RETURNS integer"
            } else {
                "verify_chat_audit_chain(bigint) RETURNS TABLE(
                    row_id bigint,valid boolean,occurred_at timestamptz,action text)"
            };
            format!(
                "CREATE FUNCTION {schema}.{signature} LANGUAGE plpgsql AS $$
                 BEGIN RAISE EXCEPTION 'chat1 query fault'; END $$;"
            )
        }
        "parse-fault" | "live-fault" => {
            let table = if route == "list" {
                "chat_channels"
            } else {
                "chat_audit_log"
            };
            format!("CREATE TABLE {schema}.{table}(id bigint);")
        }
        "notary-fault" => format!("CREATE TABLE {schema}.admin_audit_log(id bigint);"),
        "anchor-parse-fault" => format!(
            "CREATE FUNCTION {schema}.chat_chain_anchor_verify(bigint)
             RETURNS integer LANGUAGE sql AS 'SELECT 1';"
        ),
        "anchor-fault" => format!(
            "CREATE FUNCTION {schema}.chat_chain_anchor_verify(bigint)
             RETURNS TABLE(anchor_id bigint,id_from bigint,id_to bigint,valid boolean,
                           reconciled_from_purge integer,revisions_unchained integer)
             LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'chat1 anchor fault'; END $$;"
        ),
        "read-fault" | "notary-row-fault" => {
            // Allow the first chain-head read for the notary path. Fail when the
            // worker consumes a selected row after parsing the normal query.
            let (column, ty, allowed) = if case == "read-fault" {
                ("notes", "text", 0)
            } else {
                ("after_state", "jsonb", 1)
            };
            let projection: String = owner
                .query_one(
                    "SELECT string_agg(CASE WHEN attname=$1 THEN $2::text
                                       ELSE quote_ident(attname) END,',' ORDER BY attnum)
                     FROM pg_attribute WHERE attrelid='public.chat_audit_log'::regclass
                        AND attnum>0 AND NOT attisdropped",
                    &[&column, &format!("{schema}.fail({column}) AS {column}")],
                )
                .await?
                .get(0);
            format!(
                "CREATE SEQUENCE {schema}.reads;
                 CREATE FUNCTION {schema}.fail({ty}) RETURNS {ty} LANGUAGE plpgsql VOLATILE AS $$
                 BEGIN
                     IF nextval('{schema}.reads')>{allowed} THEN
                         RAISE EXCEPTION 'chat1 read fault';
                     END IF;
                     RETURN $1;
                 END $$;
                 CREATE VIEW {schema}.chat_audit_log AS SELECT {projection} FROM public.chat_audit_log;
                 GRANT SELECT ON {schema}.chat_audit_log TO setjoin_worker;
                 GRANT USAGE ON {schema}.reads TO setjoin_worker;"
            )
        }
        _ => return Ok(None),
    };
    let script = format!(
        "BEGIN;
         CREATE SCHEMA {schema};
         GRANT USAGE ON SCHEMA {schema} TO PUBLIC;
         {ddl}
         COMMIT;"
    );
    if let Err(error) = owner.batch_execute(&script).await {
        let _ = owner.batch_execute("ROLLBACK").await;
        return Err(error.into());
    }
    let separator = if worker.contains('?') { "&" } else { "?" };
    worker.push_str(&format!(
        "{separator}options=-csearch_path%3D{schema}%2Cpublic"
    ));
    Ok(Some(schema))
}

pub(super) struct WriteFault {
    name: String,
    table: &'static str,
    existing_receipt: Option<String>,
}

impl WriteFault {
    pub(super) async fn install(
        owner: &mut Client,
        case: &str,
        actor: i64,
        channel: i64,
    ) -> Result<Option<Self>, BoxError> {
        let (table, predicate) = match case {
            "audit-fault" => (
                "admin_audit_log",
                format!("NEW.user_id={actor} AND NEW.action='chat_channel_admin_list'"),
            ),
            "rollback" | "deferred-fault" => {
                ("chat_audit_log", format!("NEW.channel_id={channel}"))
            }
            "receipt-fault" => ("rust_operation_receipts", "true".into()),
            _ => return Ok(None),
        };
        let name = format!("test_chat1_fault_{actor}");
        let trigger = if case == "deferred-fault" {
            format!("CREATE CONSTRAINT TRIGGER {name} AFTER INSERT ON public.{table} DEFERRABLE INITIALLY DEFERRED")
        } else {
            format!("CREATE TRIGGER {name} BEFORE INSERT ON public.{table}")
        };
        let tx = owner.transaction().await?;
        let existing_receipt = if case == "receipt-fault" {
            let row = tx
                .query_one(
                    "INSERT INTO rust_operation_receipts(operation_id, family, command)
                     VALUES (gen_random_uuid(), 'smtp', 'submission') RETURNING operation_id::text",
                    &[],
                )
                .await?;
            Some(row.try_get(0)?)
        } else {
            None
        };
        // Sequence increments survive a statement or deferred COMMIT refusal.
        tx.batch_execute(&format!(
            "CREATE SEQUENCE public.{name}_attempt;
             GRANT USAGE ON SEQUENCE public.{name}_attempt TO setjoin_app, setjoin_worker;
             CREATE FUNCTION public.{name}() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                 IF {predicate} THEN
                     PERFORM nextval('public.{name}_attempt');
                     RAISE EXCEPTION 'chat console fault' USING ERRCODE='23514';
                 END IF;
                 RETURN NEW;
             END $$;
             {trigger} FOR EACH ROW EXECUTE FUNCTION public.{name}();"
        ))
        .await?;
        tx.commit().await?;
        Ok(Some(Self {
            name,
            table,
            existing_receipt,
        }))
    }

    pub(super) async fn finish(self, owner: &Client) -> Result<(), BoxError> {
        let Self {
            name,
            table,
            existing_receipt,
        } = self;
        if existing_receipt.is_some() {
            // The only rejected insertion must be this positive control.
            let probe = owner
                .execute(
                    "INSERT INTO rust_operation_receipts(operation_id, family, command)
                     VALUES (gen_random_uuid(), 'smtp', 'submission')",
                    &[],
                )
                .await
                .expect_err("receipt fault was not armed");
            assert_eq!(probe.code().map(|s| s.code()), Some("23514"));
        }
        let fired: bool = owner
            .query_one(
                &format!("SELECT is_called AND last_value=1 FROM public.{name}_attempt"),
                &[],
            )
            .await?
            .try_get(0)?;
        owner
            .batch_execute(&format!(
                "DROP TRIGGER {name} ON public.{table};
             DROP FUNCTION public.{name}();
             DROP SEQUENCE public.{name}_attempt;"
            ))
            .await?;
        if let Some(id) = existing_receipt {
            assert_eq!(
                owner
                    .execute(
                        "DELETE FROM rust_operation_receipts WHERE operation_id=$1::text::uuid
                         AND family='smtp' AND command='submission'",
                        &[&id]
                    )
                    .await?,
                1
            );
        }
        assert!(fired, "{table} fault must fire exactly once");
        Ok(())
    }
}
