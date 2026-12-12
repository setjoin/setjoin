//! Transaction state observed independently of the HTTP response.
use super::{BoxError, Fx};
use crate::calendar_mail_checks::scoped;
use serde_json::{json, Value};
use tokio_postgres::Client;

pub(super) async fn snapshot(c: &Client, fx: &Fx) -> Result<Value, BoxError> {
    let domains = [fx.a.domain, fx.b.domain];
    let mailboxes=scoped(c,
        "SELECT (to_jsonb(m) || jsonb_build_object('user_email',u.email,'domain_name',d.name))::text
           FROM mailboxes m JOIN domains d ON d.id=m.domain_id LEFT JOIN users u ON u.id=m.user_id
           WHERE m.domain_id=ANY($1) ORDER BY m.id",&domains).await?;
    let mut ids = mailboxes
        .iter()
        .map(|m| m["id"].as_i64().ok_or("mailbox id"))
        .collect::<Result<Vec<_>, _>>()?;
    // Include a mailbox after deletion to catch orphaned rows and check tombstones.
    ids.extend([fx.a.mailbox, fx.b.mailbox, fx.tm, fx.s, fx.rm]);
    let actors = [fx.a.user, fx.req, fx.reqb];
    let mut state = json!({"mailboxes":mailboxes});
    for (name,sql) in [
        ("folders","SELECT jsonb_build_object('id',id,'mailbox_id',mailbox_id,'name',name,'path',path,'role',role,'parent_id',parent_id)::text FROM folders WHERE mailbox_id=ANY($1) ORDER BY id"),
        ("tags","SELECT jsonb_build_object('id',id,'mailbox_id',mailbox_id,'name',name,'tag_type',tag_type,'sort_order',sort_order,'imap_expose',imap_expose,'parent_id',parent_id,'total_count',total_count,'unread_count',unread_count)::text FROM tags WHERE mailbox_id=ANY($1) ORDER BY id"),
        ("aliases","SELECT to_jsonb(a)::text FROM aliases a WHERE mailbox_id=ANY($1) ORDER BY id"),
        ("messages","SELECT jsonb_build_object('id',id,'mailbox_id',mailbox_id,'size',size_bytes,'received_at',received_at)::text FROM messages WHERE mailbox_id=ANY($1) ORDER BY id"),
        ("claims","SELECT to_jsonb(a)::text FROM mailbox_address_claims a WHERE mailbox_id=ANY($1) ORDER BY mailbox_id,normalized_address"),
        ("lifecycle","SELECT to_jsonb(l)::text FROM mailbox_lifecycle l WHERE mailbox_id=ANY($1) ORDER BY mailbox_id"),
        ("operations","SELECT to_jsonb(o)::text FROM mailbox_lifecycle_operations o WHERE mailbox_id=ANY($1) ORDER BY created_at,operation_id"),
        ("history","SELECT to_jsonb(h)::text FROM mailbox_binding_history h WHERE mailbox_id=ANY($1) ORDER BY id"),
        ("effects","SELECT (to_jsonb(e)-'id')::text FROM mailbox_lifecycle_effects e WHERE mailbox_id=ANY($1) ORDER BY id"),
        ("outbox","SELECT (to_jsonb(x)-'id')::text FROM mailbox_lifecycle_outbox x JOIN mailbox_lifecycle_operations o USING(operation_id) WHERE o.mailbox_id=ANY($1) ORDER BY x.id"),
        ("targets","SELECT to_jsonb(t)::text FROM mailbox_lifecycle_effect_targets t JOIN mailbox_lifecycle_operations o USING(operation_id) WHERE o.mailbox_id=ANY($1) ORDER BY t.operation_id,t.room_name,t.identity"),
        ("purges","SELECT to_jsonb(p)::text FROM mailbox_purge_requests p WHERE mailbox_id=ANY($1) ORDER BY requested_at,id"),
        ("revocations","SELECT to_jsonb(r)::text FROM scope_revocations r WHERE scope_kind='mailbox' AND scope_id=ANY($1) ORDER BY id"),
        ("tombstones","SELECT to_jsonb(t)::text FROM mailbox_tombstones t WHERE mailbox_id=ANY($1) ORDER BY mailbox_id"),
    ]{
        state[name]=Value::Array(scoped(c,sql,&ids).await?);
    }
    state["approvals"]=Value::Array(scoped(c,"SELECT to_jsonb(a)::text FROM approval_requests a WHERE consumer_type='mailbox.purge' AND requester_user_id=ANY($1) ORDER BY id",&actors).await?);
    Ok(state)
}
