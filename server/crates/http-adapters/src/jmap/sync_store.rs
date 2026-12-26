//! JMAP sync projections. Select the app or worker credential per operation.
use setjoin_authz::policy_gate::BoxFuture;
use setjoin_authz::principals::TxFactory;
use setjoin_jmap::sync_hub::{SyncRead, SyncStore};
use setjoin_pg::{Row, StatementFailure, Type, WorkerPool};
use std::sync::Arc;

pub fn sync_store(worker: Option<WorkerPool>) -> Arc<dyn SyncStore> {
    Arc::new(GatewaySyncStore(worker))
}

struct GatewaySyncStore(Option<WorkerPool>);

impl SyncStore for GatewaySyncStore {
    fn read<'a>(
        &'a self,
        tx: &'a TxFactory,
        query: SyncRead<'a>,
    ) -> BoxFuture<'a, Result<Vec<Row>, StatementFailure>> {
        Box::pin(async move {
            let worker = || {
                self.0.as_ref().ok_or_else(|| StatementFailure {
                    sqlstate: None,
                    hint: None,
                    message: "sync authorization requires a worker pool".to_owned(),
                })
            };
            match query {
                SyncRead::GuestChannels(principal, limit) => tx.run_user_read_pipelined(principal,
                    "SELECT cm.channel_id \
                   FROM public.chat_channel_members cm \
                  WHERE cm.user_id = $1 \
                    AND public.check_user_app_entitlement($1, 'chat') \
                  ORDER BY cm.channel_id \
                  LIMIT $2",
                    &[(&principal.user().get(), Type::INT8), (&limit, Type::INT8)],
                ).await,
                SyncRead::GuestSpaces(principal, remaining) => tx.run_user_read_pipelined(principal,
                    "SELECT s.id \
                       FROM public.drive_spaces s \
                      WHERE public.check_user_app_entitlement($1, 'drive') \
                        AND public.drive_user_has_space_access($1, s.id) \
                      ORDER BY s.id \
                      LIMIT $2",
                    &[(&principal.user().get(), Type::INT8), (&remaining, Type::INT8)],
                ).await,
                SyncRead::Mailboxes(actor, ids) => worker()?.run_read_only_pipelined(None, None,
                    "SELECT m.id, \
                            (m.user_id = $1) AS is_owner, \
                            COALESCE(m.enabled, false) \
                              AND COALESCE(public.mailbox_lifecycle_access_allowed(m.id), true) AS active, \
                            COALESCE(( \
                              SELECT array_agg(DISTINCT md.permission::text) \
                                FROM public.mailbox_delegates md \
                               WHERE md.mailbox_id = m.id \
                                 AND md.user_id = $1 \
                            ), ARRAY[]::text[]) AS delegate_perms, \
                            EXISTS ( \
                              SELECT 1 \
                                FROM public.calendars c \
                                JOIN public.calendar_acls ca ON ca.calendar_id = c.id \
                               WHERE c.mailbox_id = m.id \
                                 AND ca.user_id = $1 \
                                 AND ca.permission <> 'freebusy' \
                            ) AS has_calendar_acl, \
                            public.check_user_app_entitlement($1, 'mail') AS mail_entitled, \
                            public.check_user_app_entitlement($1, 'calendar') AS cal_entitled, \
                            public.check_user_app_entitlement($1, 'contacts') AS contacts_entitled, \
                            public.check_user_app_entitlement($1, 'tasks') AS tasks_entitled \
                       FROM public.mailboxes m \
                      WHERE m.id = ANY($2::bigint[])",
                    &[(&actor.get(), Type::INT8), (&ids, Type::INT8_ARRAY)],
                ).await,
                SyncRead::Channels(principal, ids) => tx.run_user_read_pipelined(principal,
                    "SELECT cm.channel_id \
                       FROM public.chat_channel_members cm \
                       JOIN public.chat_channels c ON c.id = cm.channel_id \
                      WHERE cm.user_id = $1 \
                        AND cm.channel_id = ANY($2::bigint[]) \
                        AND public.check_user_app_entitlement($1, 'chat') \
                        AND (NOT public.is_guest_account($1) OR EXISTS ( \
                          SELECT 1 FROM public.guest_accounts ga \
                           WHERE ga.user_id = $1 \
                             AND ga.status = 'active' \
                             AND (ga.expires_at IS NULL OR ga.expires_at >= now()) \
                        ))",
                    &[(&principal.user().get(), Type::INT8), (&ids, Type::INT8_ARRAY)],
                ).await,
                SyncRead::Spaces(principal, ids) => tx.run_user_read_pipelined(principal,
                    "SELECT s.id \
                       FROM public.drive_spaces s \
                      WHERE s.id = ANY($2::bigint[]) \
                        AND public.check_user_app_entitlement($1, 'drive') \
                        AND public.drive_user_has_space_access($1, s.id)",
                    &[(&principal.user().get(), Type::INT8), (&ids, Type::INT8_ARRAY)],
                ).await,
                SyncRead::Watermarks => worker()?.run_read_only_pipelined(None, None,
                    "SELECT COALESCE((SELECT MAX(id) FROM public.scope_revocations), 0)::bigint, \
                            COALESCE((SELECT MAX(cursor) FROM public.drive_access_invalidations), 0)::bigint",
                    &[],
                ).await,
                SyncRead::NotesSnapshot(actor) => worker()?.run_read_only_pipelined(None, None,
                    "SELECT public.notes_sync_snapshot($1)::text",
                    &[(&actor.get(), Type::INT8)],
                ).await,
                SyncRead::NotesJournal { actor, after, through, floor, missing } => worker()?.run_read_only_pipelined(None, None,
                    "SELECT id, user_id, scope_kind, scope_id, subtree_anchor_id, reason, notes_acl_version \
                       FROM public.scope_revocations \
                      WHERE user_id = $1 AND scope_kind = 'notes' \
                        AND id > $2 AND id <= $3 \
                        AND (id > $4 OR scope_id = ANY($5::bigint[])) \
                      ORDER BY id ASC LIMIT 256",
                    &[(&actor.get(), Type::INT8), (&after, Type::INT8), (&through, Type::INT8),
                      (&floor, Type::INT8), (&missing, Type::INT8_ARRAY)],
                ).await,
                SyncRead::Revocation(rev_id) => worker()?.run_read_only_pipelined(None, None,
                    "SELECT id, user_id, scope_kind, scope_id, subtree_anchor_id, reason, notes_acl_version \
                   FROM public.scope_revocations \
                  WHERE id = $1",
                    &[(&rev_id, Type::INT8)],
                ).await,
                SyncRead::DriveInvalidation(cursor) => worker()?.run_read_only_pipelined(None, None,
                    "SELECT space_id, principal_kind, principal_id, anchor_node_id, reason \
                   FROM public.drive_access_invalidations \
                  WHERE cursor = $1",
                    &[(&cursor, Type::INT8)],
                ).await,
                SyncRead::RevocationsAfter(cursor) => worker()?.run_read_only_pipelined(None, None,
                    "SELECT id, user_id, scope_kind, scope_id, subtree_anchor_id, reason, notes_acl_version \
                       FROM public.scope_revocations \
                      WHERE id > $1 \
                      ORDER BY id ASC \
                      LIMIT 1000",
                    &[(&cursor, Type::INT8)],
                ).await,
                SyncRead::DriveInvalidationsAfter { floor: drive_cursor_floor, after: drive_page_after } => worker()?.run_read_only_pipelined(None, None,
                    "SELECT cursor, space_id, principal_kind, principal_id, anchor_node_id, reason \
                       FROM public.drive_access_invalidations \
                      WHERE cursor > $2 \
                        AND (cursor > $1 OR created_at >= now() - interval '15 minutes') \
                        AND reason NOT IN ( \
                            'member_grant', 'grant', 'folder_admin_grant', \
                            'inheritance_resume', 'tree_move' \
                        ) \
                      ORDER BY cursor ASC \
                      LIMIT 1000",
                    &[(&drive_cursor_floor, Type::INT8), (&drive_page_after, Type::INT8)],
                ).await,
                SyncRead::ChannelAccess(actor, id) => worker()?.run_read_only_pipelined(None, None,
                    "SELECT EXISTS ( \
                           SELECT 1 \
                             FROM public.chat_channel_members cm \
                            WHERE cm.channel_id = $2 \
                              AND cm.user_id = $1 \
                         ) AND public.check_user_app_entitlement($1, 'chat') \
                           AND (NOT public.is_guest_account($1) OR EXISTS ( \
                             SELECT 1 FROM public.guest_accounts ga \
                              WHERE ga.user_id = $1 \
                                AND ga.status = 'active' \
                                AND (ga.expires_at IS NULL OR ga.expires_at >= now()) \
                           ))",
                    &[(&actor.get(), Type::INT8), (&id, Type::INT8)],
                ).await,
                SyncRead::SpaceAccess(actor, id) => worker()?.run_read_only_pipelined(None, None,
                    "SELECT public.check_user_app_entitlement($1, 'drive') \
                            AND public.drive_user_has_space_access($1, $2)",
                    &[(&actor.get(), Type::INT8), (&id, Type::INT8)],
                ).await,
            }
        })
    }
}
