//! Each table borrows its authority from the transport. Move the affected
//! cursor out of circulation until the final snapshot check succeeds.

use super::{
    mapi, mapi_rop, response, wire_guid, wire_id, AccountHost, Execution, MailboxId,
    MailboxPrincipal, Reader, Result, RopCode, ServiceHost, StoreData, StoreReply, TableRequest,
    Type, DENIED, UNAVAILABLE,
};
use setjoin_http_adapters::{
    mapi_emsmdb_adapter::{FlatTable, InboxRow},
    mapi_rop_table_adapter::ContentsBinding,
};
use setjoin_http_wire::{mapi_notification, mapi_session_engine::SessionScope};

pub(super) const SET_COLUMNS: u8 = 0x12;
pub(super) const QUERY_ROWS: u8 = 0x15;
const MAX_TABLES: usize = 4;
const MAX_ROWS: usize = 16;

pub(super) fn new_session(mailbox: MailboxId) -> Result<mapi_notification::Session> {
    let random = response::random_operation().ok_or(UNAVAILABLE)?;
    let session_id = u64::from_le_bytes(*random.first_chunk().ok_or(UNAVAILABLE)?);
    if session_id == 0 {
        return Err(UNAVAILABLE);
    }
    Ok(mapi_notification::Session {
        mailbox_id: mailbox.get(),
        session_id,
    })
}

#[derive(Default)]
pub(super) struct Tables {
    live: Vec<Cursor>,
    pending: Option<Cursor>,
}

struct Cursor {
    table: FlatTable,
    source: Source,
}

#[derive(PartialEq, Eq)]
struct Source {
    tenant: i64,
    mailbox: MailboxId,
    folder: i64,
    version: i64,
    items: Vec<Item>,
}

#[derive(PartialEq, Eq)]
struct Item {
    mid: i64,
    received_at: [u8; 8],
    version: i64,
    is_read: bool,
}

impl Source {
    fn rows(&self) -> Result<Vec<InboxRow>> {
        let folder_id = wire_id(self.folder)?;
        let mut previous = 0;
        self.items
            .iter()
            .map(|item| {
                if item.mid <= previous {
                    return Err(DENIED);
                }
                previous = item.mid;
                Ok(InboxRow {
                    tenant_id: self.tenant,
                    mailbox_id: self.mailbox.get(),
                    folder_id,
                    message_id: wire_id(item.mid)?,
                    is_read: item.is_read,
                })
            })
            .collect()
    }
}

// The left join returns one null item for an authorized empty Inbox. A
// seventeenth item invalidates the whole snapshot. Keep the exact binary
// timestamp so a change in the connection's time zone cannot move a row.
pub(super) const CONTENTS_SQL: &str = concat!(
    "SELECT c.domain_id, c.id, t.id, t.xmin::text::bigint, msg.id,
            pg_catalog.timestamptz_send(msg.received_at), msg.xmin::text::bigint, msg.is_read
       FROM (SELECT candidate.*, count(*) OVER () AS matches
               FROM (",
    live_account_sql!(),
    ") candidate) c
       JOIN public.mailboxes m ON m.id = c.id AND m.user_id = c.user_id
       JOIN public.tags t ON t.mailbox_id = m.id AND t.name = 'Inbox'
            AND t.tag_type = 'system' AND t.exclusive_group = 'location' AND t.is_default
       LEFT JOIN public.messages msg ON msg.mailbox_id = m.id AND msg.folder_id = t.id
            AND NOT msg.is_deleted AND msg.deleted_at IS NULL
            AND EXISTS (SELECT 1 FROM public.message_tags mt
                         WHERE mt.message_id = msg.id AND mt.received_at = msg.received_at
                           AND mt.tag_id = t.id AND mt.is_primary)
      WHERE m.id = $8 AND m.domain_id = $7 AND m.user_id = $1
        AND m.type = 'personal' AND c.display_name = $10
        AND c.matches = 1 AND c.access_jti = $5 AND t.id = $9
      ORDER BY msg.id, msg.received_at
      LIMIT 17"
);

impl Reader {
    fn table_scope<'a>(
        &self,
        host: &'a AccountHost,
        scope: mapi::Scope<'a>,
    ) -> Result<SessionScope<'a>> {
        let dn = host.transport().ok_or(DENIED)?.mailbox_dn;
        let guid = super::super::mailbox_guid_bytes(host.account.tenant, host.principal.mailbox());
        SessionScope::new(scope.context, self.session, dn, wire_guid(guid)).map_err(|_| DENIED)
    }

    async fn contents(&self, host: &AccountHost, folder: i64) -> Result<Source> {
        if self.inbox.get() != Some(&folder) {
            return Err(DENIED);
        }
        let auth = &host.session.evidence;
        let principal = &host.principal;
        let rows = host
            .mailbox_rows(
                CONTENTS_SQL,
                &[
                    (&principal.actor().get(), Type::INT8),
                    (&auth.email(), Type::TEXT),
                    (&auth.token_family(), Type::TEXT),
                    (&auth.issued_at(), Type::INT8),
                    (&auth.token_id(), Type::TEXT),
                    (&auth.expires_at().ok_or(DENIED)?, Type::INT8),
                    (&host.account.tenant, Type::INT8),
                    (&principal.mailbox().get(), Type::INT8),
                    (&folder, Type::INT8),
                    (&host.account.display_name, Type::TEXT),
                ],
            )
            .await
            .map_err(|_| UNAVAILABLE)?;
        let first = rows
            .first()
            .filter(|_| rows.len() <= MAX_ROWS)
            .ok_or(DENIED)?;
        let mut source = Source {
            tenant: host.account.tenant,
            mailbox: principal.mailbox(),
            folder,
            version: first.try_get(3).map_err(|_| DENIED)?,
            items: Vec::with_capacity(rows.len()),
        };
        for row in &rows {
            if row.try_get::<_, i64>(0).map_err(|_| DENIED)? != source.tenant
                || row.try_get::<_, i64>(1).map_err(|_| DENIED)? != source.mailbox.get()
                || row.try_get::<_, i64>(2).map_err(|_| DENIED)? != folder
                || row.try_get::<_, i64>(3).map_err(|_| DENIED)? != source.version
            {
                return Err(DENIED);
            }
            let mid: Option<i64> = row.try_get(4).map_err(|_| DENIED)?;
            let receipt: Option<&[u8]> = row.try_get(5).map_err(|_| DENIED)?;
            let version: Option<i64> = row.try_get(6).map_err(|_| DENIED)?;
            let is_read: Option<bool> = row.try_get(7).map_err(|_| DENIED)?;
            match (mid, receipt, version, is_read) {
                (None, None, None, None) if rows.len() == 1 => {}
                (Some(mid), Some(receipt), Some(version), Some(is_read)) => {
                    source.items.push(Item {
                        mid,
                        received_at: receipt.try_into().map_err(|_| DENIED)?,
                        version,
                        is_read,
                    });
                }
                _ => return Err(DENIED),
            }
        }
        Ok(source)
    }

    pub(super) fn check_table_capacity(&self) -> Result<()> {
        if self.tables.lock().map_err(|_| UNAVAILABLE)?.live.len() >= MAX_TABLES {
            return Err(DENIED);
        }
        Ok(())
    }

    pub(super) async fn open_table(
        &self,
        principal: &MailboxPrincipal,
        scope: mapi::Scope<'_>,
        folder: i64,
        binding: ContentsBinding<'_>,
    ) -> Result<StoreReply> {
        let host = self.host(principal, scope)?;
        let current = self.table_scope(&host, scope)?;
        let source = self.contents(&host, folder).await?;
        let (table, proof) = FlatTable::open(binding, current, &source.rows()?)?;
        let reply = StoreReply {
            tenant_id: source.tenant,
            mailbox: source.mailbox,
            folder_id: wire_id(folder)?,
            data: StoreData::Contents(proof),
        };
        self.tables.lock().map_err(|_| UNAVAILABLE)?.pending = Some(Cursor { table, source });
        Ok(reply)
    }

    pub(super) async fn continue_table(
        &self,
        principal: &MailboxPrincipal,
        scope: mapi::Scope<'_>,
        request: TableRequest<'_>,
    ) -> std::result::Result<(), mapi::DispatchError> {
        use mapi::DispatchError::{Forbidden, Unavailable};
        let host = self.host(principal, scope).map_err(|_| Forbidden)?;
        let current = self.table_scope(&host, scope).map_err(|_| Forbidden)?;
        let mut cursor = {
            let mut tables = self.tables.lock().map_err(|_| Unavailable)?;
            let index = tables
                .live
                .iter()
                .position(|entry| entry.table.handle() == request.handle())
                .ok_or(Forbidden)?;
            tables.live.swap_remove(index)
        };
        let source = self
            .contents(&host, cursor.source.folder)
            .await
            .map_err(|status| {
                if status == DENIED {
                    Forbidden
                } else {
                    Unavailable
                }
            })?;
        if source != cursor.source {
            return Err(Forbidden);
        }
        let rows = source.rows().map_err(|_| Forbidden)?;
        request
            .execute_flat(current, &mut cursor.table, &rows)
            .await?;
        self.tables.lock().map_err(|_| Unavailable)?.pending = Some(cursor);
        Ok(())
    }

    pub(super) fn check_table_reply(&self, op: Execution, rgb: Option<&[u8]>) -> Result<()> {
        let mut tables = self.tables.lock().map_err(|_| UNAVAILABLE)?;
        // The session has now committed any Release, including unlisted children.
        tables.live.retain(|cursor| cursor.table.is_live());
        match op {
            Execution::OpenTable {
                output,
                mut handles,
            } => {
                let Some(rgb) = rgb else {
                    // The adapter preflights the entire open before calling us.
                    return tables.pending.is_none().then_some(()).ok_or(DENIED);
                };
                let cursor = tables.pending.as_ref().ok_or(DENIED)?;
                let slot = handles.get_mut(usize::from(output)).ok_or(DENIED)?;
                if *slot != mapi_rop::EMPTY_HANDLE {
                    return Err(DENIED);
                }
                *slot = cursor.table.handle();
                let reply = mapi_rop::decode_rgb_out(rgb).map_err(|_| DENIED)?;
                let [rop] = reply.rops.as_slice() else {
                    return Err(DENIED);
                };
                let count = u32::try_from(cursor.source.items.len()).map_err(|_| DENIED)?;
                if reply.handles != handles
                    || rop.opcode != RopCode::GetContentsTable
                    || rop.handle_index != output
                    || rop.return_value != 0
                    || rop.payload != count.to_le_bytes()
                {
                    return Err(DENIED);
                }
            }
            Execution::Table { opcode, handle } => {
                let cursor = tables.pending.as_ref().ok_or(DENIED)?;
                if cursor.table.handle() != handle {
                    return Err(DENIED);
                }
                if let Some(rgb) = rgb {
                    check_page(rgb, opcode, handle, cursor.source.items.len())?;
                }
            }
            _ if tables.pending.is_some() => return Err(DENIED),
            _ => {}
        }
        Ok(())
    }

    pub(super) async fn verify_table_delivery(
        &self,
        principal: &MailboxPrincipal,
        scope: mapi::Scope<'_>,
    ) -> Result<bool> {
        let pending = self.tables.lock().map_err(|_| UNAVAILABLE)?.pending.take();
        let Some(cursor) = pending else {
            return Ok(false);
        };
        let host = self.host(principal, scope)?;
        let live = self.contents(&host, cursor.source.folder).await?;
        if !cursor.table.is_live() || live != cursor.source {
            return Err(DENIED);
        }
        self.tables
            .lock()
            .map_err(|_| UNAVAILABLE)?
            .live
            .push(cursor);
        Ok(true)
    }
}

fn check_page(rgb: &[u8], opcode: u8, handle: u32, available: usize) -> Result<()> {
    let (list, handles) = mapi_rop::split_rgb(rgb).map_err(|_| DENIED)?;
    if handles != [handle] {
        return Err(DENIED);
    }
    match (opcode, list) {
        (SET_COLUMNS, [SET_COLUMNS, 0, 0, 0, 0, 0, 0]) => Ok(()),
        (QUERY_ROWS, [QUERY_ROWS, 0, 0, 0, 0, 0, 2, 0, 0]) => Ok(()),
        (QUERY_ROWS, [QUERY_ROWS, 0, 0, 0, 0, 0, 1 | 2, lo, hi, bytes @ ..]) => {
            let count = usize::from(u16::from_le_bytes([*lo, *hi]));
            // One unflagged row contains one or two eight-byte IDs, a
            // Boolean, or a combination of those columns.
            if count == 0
                || count > available
                || ![2, 9, 10, 17, 18]
                    .iter()
                    .any(|width| count * width == bytes.len())
            {
                return Err(DENIED);
            }
            Ok(())
        }
        _ => Err(DENIED),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inbox_contents_is_one_read_only_statement() {
        assert_eq!(setjoin_pg::statement::admit_select(CONTENTS_SQL), Ok(()));
    }

    #[test]
    fn inbox_rejects_ambiguous_or_unrepresentable_last_mid() -> Result<()> {
        let item = |mid| Item {
            mid,
            received_at: mid.to_be_bytes(),
            version: 1,
            is_read: false,
        };
        let mut source = Source {
            tenant: 5,
            mailbox: MailboxId::new(9).map_err(|_| DENIED)?,
            folder: 3,
            version: 1,
            items: vec![item(7), item(8)],
        };
        let rows = source.rows()?;
        assert_eq!(rows[1].message_id.to_le_bytes(), [1, 0, 0, 0, 0, 0, 0, 8]);
        for mid in [0, 6, 7, 0x1_0000_0000_0000] {
            source.items[1] = item(mid);
            assert!(matches!(source.rows(), Err(DENIED)));
        }
        Ok(())
    }

    #[test]
    fn query_reply_requires_exact_handle_and_complete_rows() {
        // MS-OXCROPS QueryRows with one unflagged Boolean, then EOF.
        let mut page = [
            0, 0, 4, 0, 17, 0, 17, 0, 13, 0, 0x15, 0, 0, 0, 0, 0, 2, 1, 0, 0, 1, 42, 0, 0, 0,
        ];
        assert_eq!(check_page(&page, QUERY_ROWS, 42, 1), Ok(()));
        assert_eq!(check_page(&page, SET_COLUMNS, 42, 1), Err(DENIED));
        assert_eq!(check_page(&page, QUERY_ROWS, 41, 1), Err(DENIED));
        assert_eq!(check_page(&page, QUERY_ROWS, 42, 0), Err(DENIED));
        page[17] = 2;
        assert_eq!(check_page(&page, QUERY_ROWS, 42, 2), Err(DENIED));
        page[17] = 0;
        assert_eq!(check_page(&page, QUERY_ROWS, 42, 1), Err(DENIED));
    }
}
