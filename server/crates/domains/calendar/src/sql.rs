//! Static typed SQL contract catalog for `setjoin-calendar` (F17).
use setjoin_sql_catalog::{ColumnSpec, RlsCheck, SqlAuditPosture, SqlContract, SqlScope, Type};

macro_rules! contact_columns {
    () => {
        "c.vcard_uid, c.display_name, c.first_name, c.last_name, c.company, \
         c.job_title, c.department, c.emails::text, c.phones::text, c.addresses::text, c.urls::text, \
         c.instant_msgs::text, c.notes, to_char(c.birthday,'YYYYMMDD'), to_char(c.anniversary,'YYYYMMDD'), \
         c.avatar_sha256, to_jsonb(c.categories)::text, \
         to_char(c.updated_at AT TIME ZONE 'UTC','YYYYMMDD\"T\"HH24MISS\"Z\"')"
    };
}

const CONTACT_ROW_COLUMNS: &[ColumnSpec] = &[
    ColumnSpec::named("vcard_uid", Type::TEXT),
    ColumnSpec::named("display_name", Type::TEXT),
    ColumnSpec::named("first_name", Type::TEXT),
    ColumnSpec::named("last_name", Type::TEXT),
    ColumnSpec::named("company", Type::TEXT),
    ColumnSpec::named("job_title", Type::TEXT),
    ColumnSpec::named("department", Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::named("notes", Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::named("avatar_sha256", Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
];

const CARDDAV_CONTACT_COLUMNS: &[ColumnSpec] = &[
    ColumnSpec::named("vcard_uid", Type::TEXT),
    ColumnSpec::named("display_name", Type::TEXT),
    ColumnSpec::named("first_name", Type::TEXT),
    ColumnSpec::named("last_name", Type::TEXT),
    ColumnSpec::named("company", Type::TEXT),
    ColumnSpec::named("job_title", Type::TEXT),
    ColumnSpec::named("department", Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::named("notes", Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::named("avatar_sha256", Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::named("id", Type::INT8),
    ColumnSpec::named("etag", Type::TEXT),
    ColumnSpec::named("addressbook_id", Type::INT8),
];

pub const FLAG: SqlContract = SqlContract {
    id: "calendar.flag",
    domain: "calendar",
    sql: "SELECT enabled FROM feature_toggles WHERE key = $1",
    params: &[Type::TEXT],
    columns: &[ColumnSpec::named("enabled", Type::BOOL)],
    scope: SqlScope::AuthPreScope,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const ENTITLED_APP: SqlContract = SqlContract {
    id: "calendar.entitled_app",
    domain: "calendar",
    sql: "SELECT check_user_app_entitlement($1,$2)",
    params: &[Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::BOOL)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PAGE_LIST: SqlContract = SqlContract {
    id: "calendar.page_list",
    domain: "calendar",
    sql: "SELECT booking_page_list($1)::text",
    params: &[Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PAGE_UPSERT: SqlContract = SqlContract {
    id: "calendar.page_upsert",
    domain: "calendar",
    sql: "SELECT booking_page_upsert($1, $2::text::jsonb)::text",
    params: &[Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PAGE_DELETE: SqlContract = SqlContract {
    id: "calendar.page_delete",
    domain: "calendar",
    sql: "SELECT booking_page_delete($1, $2)::text",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const BOOKING_PUBLIC_GET: SqlContract = SqlContract {
    id: "calendar.booking_public_get",
    domain: "calendar",
    sql: "SELECT COALESCE(booking_page_public_get($1), 'null'::jsonb)::text",
    params: &[Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const BOOKING_SLOTS: SqlContract = SqlContract {
    id: "calendar.booking_slots",
    domain: "calendar",
    sql: "SELECT booking_slots($1, $2::text::date, $3::text::date)::text",
    params: &[Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const BOOKING_CREATE: SqlContract = SqlContract {
    id: "calendar.booking_create",
    domain: "calendar",
    sql: "SELECT booking_create($1, $2::text::timestamptz, $3, $4, $5::text::jsonb, $6, $7::text::inet)::text",
    params: &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const BOOKING_CONFIRM: SqlContract = SqlContract {
    id: "calendar.booking_confirm",
    domain: "calendar",
    sql: "SELECT booking_confirm($1, $2)::text",
    params: &[Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const BOOKING_CANCEL: SqlContract = SqlContract {
    id: "calendar.booking_cancel",
    domain: "calendar",
    sql: "SELECT booking_cancel($1)::text",
    params: &[Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const BOOKING_EXPIRE_DUE: SqlContract = SqlContract {
    id: "calendar.booking_expire_due",
    domain: "calendar",
    sql: "SELECT booking_expire_due()",
    params: &[],
    columns: &[ColumnSpec::unnamed(Type::INT4)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FREE_BUSY_MULTI: SqlContract = SqlContract {
    id: "calendar.free_busy_multi",
    domain: "calendar",
    sql: "SELECT calendar_free_busy_multi($1, $2, $3::text::timestamptz, $4::text::timestamptz)::text",
    params: &[Type::INT8, Type::INT8_ARRAY, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SUBSCRIPTIONS_LIST: SqlContract = SqlContract {
    id: "calendar.subscriptions_list",
    domain: "calendar",
    sql: "SELECT s.id, s.calendar_id::text, c.name, s.url, \
                 to_char(s.last_fetch_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), \
                 s.last_status, s.last_error, s.refresh_interval_minutes \
            FROM calendar_subscriptions s \
            JOIN calendars c ON c.id = s.calendar_id \
           WHERE s.user_id = $1 \
           ORDER BY s.created_at",
    params: &[Type::INT8],
    columns: &[
        ColumnSpec::named("id", Type::INT8),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::named("name", Type::TEXT),
        ColumnSpec::named("url", Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::named("last_status", Type::TEXT),
        ColumnSpec::named("last_error", Type::TEXT),
        ColumnSpec::named("refresh_interval_minutes", Type::INT4),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareExplainAndRlsDenyProbe,
    audit: SqlAuditPosture::Standard,
};

pub const SUBSCRIPTION_COUNT: SqlContract = SqlContract {
    id: "calendar.subscription_count",
    domain: "calendar",
    sql: "SELECT count(*) FROM calendar_subscriptions WHERE user_id = $1",
    params: &[Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::INT8)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareExplainAndRlsDenyProbe,
    audit: SqlAuditPosture::Standard,
};

pub const SUBSCRIBE: SqlContract = SqlContract {
    id: "calendar.subscribe",
    domain: "calendar",
    sql: "SELECT sub_id, calendar_id FROM calendar_subscription_create($1, $2, $3, $4)",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[
        ColumnSpec::named("sub_id", Type::INT8),
        ColumnSpec::named("calendar_id", Type::INT8),
    ],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const UNSUBSCRIBE: SqlContract = SqlContract {
    id: "calendar.unsubscribe",
    domain: "calendar",
    sql: "SELECT calendar_subscription_delete(0::bigint, $1, $2)",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::INT8)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const OWNED_MAILBOX_FOR_BOOK: SqlContract = SqlContract {
    id: "calendar.contacts.owned_mailbox_for_book",
    domain: "calendar",
    sql: "SELECT mb.id FROM addressbooks ab \
            JOIN mailboxes mb ON mb.id = ab.mailbox_id \
           WHERE ab.id = $1 AND mb.user_id = $2",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::named("id", Type::INT8)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const OWNS_CONTACT: SqlContract = SqlContract {
    id: "calendar.contacts.owns_contact",
    domain: "calendar",
    sql: "SELECT true FROM contacts c \
            JOIN addressbooks ab ON ab.id = c.addressbook_id \
            JOIN mailboxes mb ON mb.id = ab.mailbox_id \
           WHERE c.id = $1 AND mb.user_id = $2",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::BOOL)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CONTACT_EXISTS: SqlContract = SqlContract {
    id: "calendar.contacts.exists",
    domain: "calendar",
    sql: "SELECT EXISTS(\
            SELECT 1 FROM contacts c \
              JOIN addressbooks ab ON ab.id = c.addressbook_id \
             WHERE c.addressbook_id = $1 AND c.vcard_uid = $2 AND ab.mailbox_id = $3)",
    params: &[Type::INT8, Type::TEXT, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::BOOL)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const WRITE_CONTACT: SqlContract = SqlContract {
    id: "calendar.contacts.write_contact",
    domain: "calendar",
    sql: "SELECT rust_contacts_import_write($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)",
    params: &[
        Type::INT8,
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::BOOL,
        Type::BOOL,
    ],
    columns: &[ColumnSpec::unnamed(Type::INT8)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const NOTIFY_IMPORT: SqlContract = SqlContract {
    id: "calendar.contacts.notify_import",
    domain: "calendar",
    sql: "SELECT notify_contact_state($1, 'contact_created', NULL)",
    params: &[Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::INT8)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const EXPORT_CSV_ROWS: SqlContract = SqlContract {
    id: "calendar.contacts.export_csv_rows",
    domain: "calendar",
    sql: "SELECT COALESCE(first_name,''), COALESCE(last_name,''), COALESCE(display_name,''), \
                 COALESCE(company,''), COALESCE(job_title,''), \
                 COALESCE(emails,'[]'::jsonb)::text, COALESCE(phones,'[]'::jsonb)::text, \
                 COALESCE(notes,'') \
            FROM contacts \
           WHERE addressbook_id = $1 \
             AND EXISTS (SELECT 1 FROM addressbooks ab JOIN mailboxes mb ON mb.id = ab.mailbox_id \
                          WHERE ab.id = $1 AND mb.user_id = $2) \
           ORDER BY display_name",
    params: &[Type::INT8, Type::INT8],
    columns: &[
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const EXPORT_VCARD_ROWS: SqlContract = SqlContract {
    id: "calendar.contacts.export_vcard_rows",
    domain: "calendar",
    sql: concat!(
        "SELECT ",
        contact_columns!(),
        " FROM contacts c \
           JOIN addressbooks ab ON ab.id = c.addressbook_id \
           JOIN mailboxes mb ON mb.id = ab.mailbox_id \
          WHERE c.addressbook_id = $1 AND mb.user_id = $2 \
          ORDER BY c.display_name"
    ),
    params: &[Type::INT8, Type::INT8],
    columns: CONTACT_ROW_COLUMNS,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const EXPORT_VCARD_ROW: SqlContract = SqlContract {
    id: "calendar.contacts.export_vcard_row",
    domain: "calendar",
    sql: concat!(
        "SELECT ",
        contact_columns!(),
        " FROM contacts c \
           JOIN addressbooks ab ON ab.id = c.addressbook_id \
           JOIN mailboxes mb ON mb.id = ab.mailbox_id \
          WHERE c.id = $1 AND mb.user_id = $2"
    ),
    params: &[Type::INT8, Type::INT8],
    columns: CONTACT_ROW_COLUMNS,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DAV_CALENDARS: SqlContract = SqlContract {
    id: "calendar.dav.calendars",
    domain: "calendar",
    sql: "SELECT c.id,c.mailbox_id,c.name,c.timezone FROM calendars c JOIN mailboxes mb ON mb.id=c.mailbox_id WHERE mb.user_id=$1 ORDER BY c.name",
    params: &[Type::INT8],
    columns: &[
        ColumnSpec::named("id", Type::INT8),
        ColumnSpec::named("mailbox_id", Type::INT8),
        ColumnSpec::named("name", Type::TEXT),
        ColumnSpec::named("timezone", Type::TEXT),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DAV_CALENDAR: SqlContract = SqlContract {
    id: "calendar.dav.calendar",
    domain: "calendar",
    sql: "SELECT c.id,c.mailbox_id,c.name,c.timezone FROM calendars c JOIN mailboxes mb ON mb.id=c.mailbox_id WHERE c.id=$1 AND mb.user_id=$2",
    params: &[Type::INT8, Type::INT8],
    columns: &[
        ColumnSpec::named("id", Type::INT8),
        ColumnSpec::named("mailbox_id", Type::INT8),
        ColumnSpec::named("name", Type::TEXT),
        ColumnSpec::named("timezone", Type::TEXT),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DAV_EVENT: SqlContract = SqlContract {
    id: "calendar.dav.event",
    domain: "calendar",
    sql: "SELECT to_jsonb(ce)::text FROM calendar_events ce JOIN calendars c ON c.id=ce.calendar_id JOIN mailboxes mb ON mb.id=c.mailbox_id WHERE ce.calendar_id=$1 AND ce.uid=$2 AND mb.user_id=$3 AND ce.recurrence_override IS NULL",
    params: &[Type::INT8, Type::TEXT, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DAV_TIMEZONE_CATALOG: SqlContract = SqlContract {
    id: "calendar.dav.timezone_catalog",
    domain: "calendar",
    sql: "SELECT calendar_id,tzid,standard::text FROM vt_timezone",
    params: &[],
    columns: &[
        ColumnSpec::named("calendar_id", Type::INT8),
        ColumnSpec::named("tzid", Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DAV_OWNED_TIMEZONE: SqlContract = SqlContract {
    id: "calendar.dav.owned_timezone",
    domain: "calendar",
    sql: "SELECT v.standard::text FROM vt_timezone v JOIN calendars c ON c.id=v.calendar_id JOIN mailboxes mb ON mb.id=c.mailbox_id WHERE v.calendar_id=$1 AND v.tzid=$2 AND mb.user_id=$3",
    params: &[Type::INT8, Type::TEXT, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DAV_OVERRIDES: SqlContract = SqlContract {
    id: "calendar.dav.overrides",
    domain: "calendar",
    sql: "SELECT to_jsonb(ce)::text FROM calendar_events ce JOIN calendars c ON c.id=ce.calendar_id JOIN mailboxes mb ON mb.id=c.mailbox_id WHERE ce.calendar_id=$1 AND ce.uid=$2 AND mb.user_id=$3 AND ce.recurrence_override IS NOT NULL ORDER BY ce.recurrence_override",
    params: &[Type::INT8, Type::TEXT, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// A bounded REPORT matches effective occurrences, but the resource and ETag
// belong to the master. Expand the owned calendar once, even for many series.
// Keep the ownership CTE inside the SELECT admitted by the scoped read pool.
pub const DAV_EVENTS: SqlContract = SqlContract {
    id: "calendar.dav.events",
    domain: "calendar",
    sql: "SELECT to_jsonb(resource)::text FROM ( \
          WITH owned AS ( \
              SELECT c.id, NULLIF($3,'')::timestamptz AS range_start, \
                     NULLIF($4,'')::timestamptz AS range_end \
                FROM calendars c JOIN mailboxes mb ON mb.id = c.mailbox_id \
               WHERE c.id = $1 AND mb.user_id = $2 \
          ) \
          SELECT ce.* \
            FROM owned c JOIN calendar_events ce ON ce.calendar_id = c.id \
           WHERE ce.recurrence_override IS NULL \
             AND CASE WHEN c.range_start IS NULL AND c.range_end IS NULL THEN TRUE \
                      WHEN c.range_start IS NULL OR c.range_end IS NULL \
                        OR c.range_start >= c.range_end THEN FALSE \
                      WHEN ce.component_type = 'VEVENT' \
                       AND (ce.rrule IS NOT NULL OR ce.rdate IS NOT NULL OR ce.exdate IS NOT NULL) \
                 THEN ce.uid IN ( \
                     SELECT COALESCE(e.parent_event_uid, e.uid) \
                       FROM owned cal \
                       CROSS JOIN LATERAL public.calendar_event_occurrences( \
                           cal.id, cal.range_start, cal.range_end) o \
                       JOIN calendar_events e ON e.calendar_id = cal.id AND e.id = o.event_id \
                 ) \
                 WHEN ce.component_type = 'VEVENT' AND NOT ce.all_day AND ce.end_at = ce.start_at \
                 THEN ce.start_at >= c.range_start AND ce.start_at < c.range_end \
                 ELSE ce.end_at > c.range_start AND ce.start_at < c.range_end \
                 END \
          ) AS resource ORDER BY resource.start_at LIMIT $5",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DAV_SYNC: SqlContract = SqlContract {
    id: "calendar.dav.sync",
    domain: "calendar",
    sql: "SELECT caldav_changes($1,'CalendarEvent',$2,$3)::text WHERE EXISTS(SELECT 1 FROM calendars c JOIN mailboxes mb ON mb.id=c.mailbox_id WHERE c.id=$2 AND c.mailbox_id=$1 AND mb.user_id=$4)",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DAV_FREE_BUSY: SqlContract = SqlContract {
    id: "calendar.dav.free_busy",
    domain: "calendar",
    sql: "SELECT calendar_free_busy($1,ARRAY[c.mailbox_id],$4::text::timestamptz,$5::text::timestamptz)::text FROM calendars c JOIN mailboxes mb ON mb.id=c.mailbox_id WHERE c.id=$2 AND mb.user_id=$3",
    params: &[Type::INT8, Type::INT8, Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// Match reducer lock order with separate statements for mailbox, collection
// and resource. At READ COMMITTED the last sees creates committed while waiting.
pub const DAV_LOCK_MAILBOX: SqlContract = SqlContract {
    id: "calendar.dav.lock_mailbox",
    domain: "calendar",
    sql: "SELECT id FROM mailboxes WHERE id = $1 AND user_id = $2 FOR KEY SHARE",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::named("id", Type::INT8)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DAV_LOCK_CALENDAR: SqlContract = SqlContract {
    id: "calendar.dav.lock_calendar",
    domain: "calendar",
    sql: "SELECT c.id FROM calendars c JOIN mailboxes mb ON mb.id = c.mailbox_id \
          WHERE c.id = $1 AND mb.user_id = $2 AND c.mailbox_id = $3 \
          FOR NO KEY UPDATE OF c",
    params: &[Type::INT8, Type::INT8, Type::INT8],
    columns: &[ColumnSpec::named("id", Type::INT8)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DAV_LOCK_VERSION: SqlContract = SqlContract {
    id: "calendar.dav.lock_version",
    domain: "calendar",
    sql: "SELECT ce.id, ce.etag FROM calendar_events ce \
          JOIN calendars c ON c.id = ce.calendar_id JOIN mailboxes mb ON mb.id = c.mailbox_id \
          WHERE ce.calendar_id = $1 AND ce.uid = $2 AND mb.user_id = $3 \
            AND ce.recurrence_override IS NULL FOR UPDATE OF ce",
    params: &[Type::INT8, Type::TEXT, Type::INT8],
    columns: &[
        ColumnSpec::named("id", Type::INT8),
        ColumnSpec::named("etag", Type::TEXT),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DAV_CREATE: SqlContract = SqlContract {
    id: "calendar.dav.create",
    domain: "calendar",
    sql: "SELECT jmap_calendar_event_set_create(c.mailbox_id,$1,$3,$4::text::jsonb)::text FROM calendars c JOIN mailboxes mb ON mb.id=c.mailbox_id WHERE c.id=$2 AND mb.user_id=$1",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DAV_EVENT_ETAG: SqlContract = SqlContract {
    id: "calendar.dav.event_etag",
    domain: "calendar",
    sql: "SELECT ce.etag FROM calendar_events ce JOIN calendars c ON c.id=ce.calendar_id JOIN mailboxes mb ON mb.id=c.mailbox_id WHERE ce.id=$1 AND mb.user_id=$2",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::named("etag", Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DAV_UPDATE: SqlContract = SqlContract {
    id: "calendar.dav.update",
    domain: "calendar",
    sql: "SELECT jmap_calendar_event_set_update(c.mailbox_id,$4::text::jsonb)::text FROM calendar_events ce JOIN calendars c ON c.id=ce.calendar_id JOIN mailboxes mb ON mb.id=c.mailbox_id WHERE c.id=$2 AND ce.id=$3 AND mb.user_id=$1 AND ce.recurrence_override IS NULL",
    params: &[Type::INT8, Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// Acknowledgement alone does not prove the reducer consumed all DAV fields.
// Check the owned, locked master before applying any occurrence patches.
pub const DAV_VERIFY_MASTER: SqlContract = SqlContract {
    id: "calendar.dav.verify_master",
    domain: "calendar",
    sql: "SELECT ce.component_type = p.obj->>'componentType' \
             AND (ce.component_type <> 'VTODO' OR ( \
                 ce.start_at IS NOT DISTINCT FROM (p.obj->>'start')::timestamptz \
                 AND ce.end_at IS NOT DISTINCT FROM (p.obj->>'end')::timestamptz \
                 AND ce.due_at IS NOT DISTINCT FROM (p.obj->>'dueAt')::timestamptz \
                 AND ce.completed_at IS NOT DISTINCT FROM (p.obj->>'completedAt')::timestamptz \
                 AND ce.percent_complete IS NOT DISTINCT FROM (p.obj->>'percentComplete')::int \
                 AND ce.priority IS NOT DISTINCT FROM (p.obj->>'priority')::int)) \
             AND COALESCE(ce.rdate, '{}'::timestamptz[]) = ARRAY( \
                 SELECT d::timestamptz FROM jsonb_array_elements_text(NULLIF(p.obj->'rdate','null'::jsonb)) d) \
             AND ce.is_meeting = (ce.meeting_url IS NOT NULL OR jsonb_array_length(p.obj->'attendees') > 0) \
             AND (SELECT jsonb_agg(jsonb_build_object( \
                     'email', a.email, 'name', COALESCE(a.name,''), 'role', a.role, \
                     'participationStatus', a.status, 'expectReply', a.rsvp) ORDER BY a.email) \
                    FROM event_attendees a WHERE a.event_id = ce.id) \
                 IS NOT DISTINCT FROM (SELECT jsonb_agg(v ORDER BY v->>'email') \
                                         FROM jsonb_array_elements(p.obj->'attendees') v) AS matches \
          FROM calendar_events ce JOIN calendars c ON c.id = ce.calendar_id \
          JOIN mailboxes mb ON mb.id = c.mailbox_id \
          CROSS JOIN jsonb_each($4::text::jsonb) p(key, obj) \
          WHERE mb.user_id = $1 AND c.id = $2 AND ce.id = $3 \
            AND ce.uid = p.obj->>'uid' AND ce.recurrence_override IS NULL",
    params: &[Type::INT8, Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::named("matches", Type::BOOL)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DAV_OCCURRENCE: SqlContract = SqlContract {
    id: "calendar.dav.occurrence",
    domain: "calendar",
    sql: "SELECT jmap_calendar_event_set_occurrence(c.mailbox_id,ce.id,$4::text::timestamptz,'this',$5::text::jsonb)::text FROM calendar_events ce JOIN calendars c ON c.id=ce.calendar_id JOIN mailboxes mb ON mb.id=c.mailbox_id WHERE c.id=$2 AND ce.id=$3 AND mb.user_id=$1 AND ce.recurrence_override IS NULL",
    params: &[Type::INT8, Type::INT8, Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DAV_DESTROY: SqlContract = SqlContract {
    id: "calendar.dav.destroy",
    domain: "calendar",
    sql: "SELECT jmap_calendar_event_set_destroy(c.mailbox_id,ARRAY[ce.id])::text FROM calendar_events ce JOIN calendars c ON c.id=ce.calendar_id JOIN mailboxes mb ON mb.id=c.mailbox_id WHERE c.id=$2 AND ce.id=$3 AND mb.user_id=$1 AND ce.recurrence_override IS NULL",
    params: &[Type::INT8, Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DAV_BLOCKED_AUDIT: SqlContract = SqlContract {
    id: "calendar.dav.blocked_audit",
    domain: "calendar",
    sql: "SELECT audit_write($1,'app_blocked','app',NULL,NULL,NULL,$2::text::inet,'calendar','routine')",
    params: &[Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::VOID)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CARDDAV_BLOCKED_AUDIT: SqlContract = SqlContract {
    id: "calendar.carddav.blocked_audit",
    domain: "calendar",
    sql: "SELECT audit_write($1,'app_blocked','app',NULL,NULL,NULL,$2::text::inet,'contacts','routine')",
    params: &[Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::VOID)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CARDDAV_BOOKS: SqlContract = SqlContract {
    id: "calendar.carddav.books",
    domain: "calendar",
    sql: "SELECT ab.id,ab.mailbox_id,ab.name,coalesce(ab.description,'') FROM addressbooks ab JOIN mailboxes mb ON mb.id=ab.mailbox_id WHERE mb.user_id=$1 ORDER BY ab.name",
    params: &[Type::INT8],
    columns: &[
        ColumnSpec::named("id", Type::INT8),
        ColumnSpec::named("mailbox_id", Type::INT8),
        ColumnSpec::named("name", Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// jmap_contact_set_* locks all books in the mailbox in ascending ID order.
// Finish that step before looking up even an absent UID for conditional creation.
pub const CARDDAV_LOCK_BOOKS: SqlContract = SqlContract {
    id: "calendar.carddav.lock_books",
    domain: "calendar",
    sql: "SELECT COALESCE(bool_or(locked.id = $3), false) AS owned FROM ( \
              SELECT ab.id FROM addressbooks ab JOIN mailboxes mb ON mb.id = ab.mailbox_id \
              WHERE ab.mailbox_id = $1 AND mb.user_id = $2 \
              ORDER BY ab.id FOR NO KEY UPDATE OF ab) locked",
    params: &[Type::INT8, Type::INT8, Type::INT8],
    columns: &[ColumnSpec::named("owned", Type::BOOL)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

macro_rules! contact_by_uid {
    () => {
        concat!(
            "SELECT ",
            contact_columns!(),
            ",c.id,c.etag,c.addressbook_id FROM contacts c JOIN addressbooks ab ON ab.id=c.addressbook_id JOIN mailboxes mb ON mb.id=ab.mailbox_id WHERE c.addressbook_id=$1 AND c.vcard_uid=$2 AND mb.user_id=$3"
        )
    };
}

pub const CARDDAV_LOCK_CONTACT: SqlContract = SqlContract {
    id: "calendar.carddav.lock_contact",
    domain: "calendar",
    sql: concat!(contact_by_uid!(), " FOR UPDATE OF c"),
    params: &[Type::INT8, Type::TEXT, Type::INT8],
    columns: CARDDAV_CONTACT_COLUMNS,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CARDDAV_GET_CONTACT: SqlContract = SqlContract {
    id: "calendar.carddav.get_contact",
    domain: "calendar",
    sql: contact_by_uid!(),
    params: &[Type::INT8, Type::TEXT, Type::INT8],
    columns: CARDDAV_CONTACT_COLUMNS,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CARDDAV_BOOK: SqlContract = SqlContract {
    id: "calendar.carddav.book",
    domain: "calendar",
    sql: "SELECT ab.id,ab.mailbox_id,ab.name,coalesce(ab.description,'') FROM addressbooks ab JOIN mailboxes mb ON mb.id=ab.mailbox_id WHERE ab.id=$1 AND mb.user_id=$2",
    params: &[Type::INT8, Type::INT8],
    columns: &[
        ColumnSpec::named("id", Type::INT8),
        ColumnSpec::named("mailbox_id", Type::INT8),
        ColumnSpec::named("name", Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CARDDAV_LIST_CONTACTS: SqlContract = SqlContract {
    id: "calendar.carddav.list_contacts",
    domain: "calendar",
    sql: concat!(
        "SELECT ",
        contact_columns!(),
        ",c.id,c.etag,c.addressbook_id FROM contacts c JOIN addressbooks ab ON ab.id=c.addressbook_id JOIN mailboxes mb ON mb.id=ab.mailbox_id WHERE c.addressbook_id=$1 AND mb.user_id=$2 ORDER BY c.display_name"
    ),
    params: &[Type::INT8, Type::INT8],
    columns: CARDDAV_CONTACT_COLUMNS,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// Apply the complete filter to each owned contact before ordering/limiting.
// Typed arrays use the same canonical-then-legacy preference as vCard GET.
// Negation inverts the match across the property's values, never its presence.
pub const CARDDAV_SEARCH_CONTACTS: SqlContract = SqlContract {
    id: "calendar.carddav.search_contacts",
    domain: "calendar",
    sql: concat!(
        "SELECT ",
        contact_columns!(),
        r#",c.id,c.etag,c.addressbook_id
        FROM contacts c
        JOIN addressbooks ab ON ab.id=c.addressbook_id
        JOIN mailboxes mb ON mb.id=ab.mailbox_id
        WHERE mb.user_id=$1 AND ($2=0 OR c.addressbook_id=$2)
          AND ($3='[]' OR (
            SELECT CASE WHEN $4 THEN bool_and(test.hit) ELSE bool_or(test.hit) END
            FROM jsonb_to_recordset($3::text::jsonb)
                AS f(property text, mode text, needle text, negate boolean, mapping text)
            CROSS JOIN LATERAL (
                SELECT CASE f.mode
                    WHEN 'absent' THEN count(*)=0
                    WHEN 'present' THEN count(*)>0
                    ELSE count(*)>0 AND f.negate <> bool_or(CASE f.mode
                        WHEN 'equals' THEN t.haystack=t.needle
                        WHEN 'contains' THEN strpos(t.haystack,t.needle)>0
                        WHEN 'starts-with' THEN starts_with(t.haystack,t.needle)
                        WHEN 'ends-with' THEN right(t.haystack,length(t.needle))=t.needle
                        ELSE false END)
                    END AS hit
                FROM unnest(CASE f.property
                    WHEN 'FN' THEN ARRAY[c.display_name]
                    WHEN 'UID' THEN ARRAY[c.vcard_uid]
                    WHEN 'ORG' THEN ARRAY[nullif(c.company,'')]
                    WHEN 'TITLE' THEN ARRAY[nullif(c.job_title,'')]
                    WHEN 'ROLE' THEN ARRAY[nullif(c.department,'')]
                    WHEN 'NOTE' THEN ARRAY[nullif(c.notes,'')]
                    WHEN 'CATEGORIES' THEN c.categories
                    WHEN 'EMAIL' THEN ARRAY(
                        SELECT coalesce(nullif(item->>'address',''),item->>'value','')
                        FROM jsonb_array_elements(nullif(c.emails,'null'::jsonb)) item)
                    WHEN 'TEL' THEN ARRAY(
                        SELECT coalesce(nullif(item->>'number',''),item->>'value','')
                        FROM jsonb_array_elements(nullif(c.phones,'null'::jsonb)) item)
                    WHEN 'URL' THEN ARRAY(
                        SELECT coalesce(nullif(item->>'url',''),item->>'value','')
                        FROM jsonb_array_elements(nullif(c.urls,'null'::jsonb)) item)
                    END) AS v(content)
                CROSS JOIN LATERAL (
                    SELECT CASE f.mapping
                        WHEN 'ascii' THEN lower(v.content COLLATE "C")
                        WHEN 'octet' THEN v.content
                        ELSE lower(normalize(v.content)) END AS haystack,
                        CASE f.mapping
                        WHEN 'ascii' THEN lower(f.needle COLLATE "C")
                        WHEN 'octet' THEN f.needle
                        ELSE lower(normalize(f.needle)) END AS needle
                ) t
                WHERE v.content IS NOT NULL
            ) test
          ))
        ORDER BY c.display_name,c.id LIMIT LEAST(1000,$5)"#
    ),
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::BOOL, Type::INT8],
    columns: CARDDAV_CONTACT_COLUMNS,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CARDDAV_CONTACTS_BY_UIDS: SqlContract = SqlContract {
    id: "calendar.carddav.contacts_by_uids",
    domain: "calendar",
    sql: concat!(
        "SELECT ",
        contact_columns!(),
        ",c.id,c.etag,c.addressbook_id FROM contacts c JOIN addressbooks ab ON ab.id=c.addressbook_id JOIN mailboxes mb ON mb.id=ab.mailbox_id WHERE c.vcard_uid=ANY($1) AND mb.user_id=$2"
    ),
    params: &[Type::TEXT_ARRAY, Type::INT8],
    columns: CARDDAV_CONTACT_COLUMNS,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CARDDAV_SYNC: SqlContract = SqlContract {
    id: "calendar.carddav.sync",
    domain: "calendar",
    sql: "SELECT caldav_changes($1,'ContactCard',$2,$3)::text WHERE EXISTS(SELECT 1 FROM addressbooks ab JOIN mailboxes mb ON mb.id=ab.mailbox_id WHERE ab.id=$2 AND ab.mailbox_id=$1 AND mb.user_id=$4)",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CARDDAV_CREATE: SqlContract = SqlContract {
    id: "calendar.carddav.create",
    domain: "calendar",
    sql: "SELECT jmap_contact_set_create(ab.mailbox_id,$3::text::jsonb)::text FROM addressbooks ab JOIN mailboxes mb ON mb.id=ab.mailbox_id WHERE ab.id=$2 AND mb.user_id=$1",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CARDDAV_UPDATE: SqlContract = SqlContract {
    id: "calendar.carddav.update",
    domain: "calendar",
    sql: "SELECT jmap_contact_set_update(ab.mailbox_id,$4::text::jsonb)::text FROM addressbooks ab JOIN mailboxes mb ON mb.id=ab.mailbox_id WHERE ab.id=$2 AND mb.user_id=$1 AND $3::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CARDDAV_DELETE: SqlContract = SqlContract {
    id: "calendar.carddav.delete",
    domain: "calendar",
    sql: "SELECT jmap_contact_set_destroy(ab.mailbox_id,ARRAY[$3::bigint])::text FROM addressbooks ab JOIN mailboxes mb ON mb.id=ab.mailbox_id WHERE ab.id=$2 AND mb.user_id=$1 AND $3::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CARDDAV_GAL_USERS: SqlContract = SqlContract {
    id: "calendar.carddav.gal_users",
    domain: "calendar",
    sql: "SELECT (to_jsonb(v)||jsonb_build_object('manager_name',mgr.display_name,'updated_micros',(extract(epoch FROM u.updated_at)*1000000)::bigint,'rev',to_char(u.updated_at AT TIME ZONE 'UTC','YYYYMMDD\"T\"HH24MISS\"Z\"')))::text FROM mailboxes caller CROSS JOIN LATERAL directory_visible_users(caller.id) v JOIN users u ON u.id=v.id LEFT JOIN users mgr ON mgr.id=u.manager_id AND mgr.enabled AND EXISTS (SELECT 1 FROM directory_visible_users(caller.id) mv WHERE mv.id=mgr.id) WHERE caller.user_id=$1 AND caller.is_primary AND ($2::bigint IS NULL OR v.id=$2) AND ($3='' OR v.display_name ILIKE $4 OR v.address_blob ILIKE $4) ORDER BY v.display_name LIMIT $5",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CARDDAV_GAL_RECORD: SqlContract = SqlContract {
    id: "calendar.carddav.gal_record",
    domain: "calendar",
    sql: "SELECT gal_visibility_record(mb.id,$2) FROM mailboxes mb WHERE mb.user_id=$1 AND mb.is_primary",
    params: &[Type::INT8, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::JSONB)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CARDDAV_GAL_SYNC: SqlContract = SqlContract {
    id: "calendar.carddav.gal_sync",
    domain: "calendar",
    sql: "SELECT gal_changes(mb.id,$2,$3)::text FROM mailboxes mb WHERE mb.user_id=$1 AND mb.is_primary",
    params: &[Type::INT8, Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CARDDAV_PRIMARY_MAILBOX: SqlContract = SqlContract {
    id: "calendar.carddav.primary_mailbox",
    domain: "calendar",
    sql: "SELECT id FROM mailboxes WHERE user_id=$1 AND is_primary",
    params: &[Type::INT8],
    columns: &[ColumnSpec::named("id", Type::INT8)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DAV_EVENT_ATTENDEES: SqlContract = SqlContract {
    id: "calendar.dav.event_attendees",
    domain: "calendar",
    sql: "SELECT ea.email, COALESCE(ea.name, ''), ea.role, ea.status, ea.rsvp FROM event_attendees ea JOIN calendar_events ce ON ce.id = ea.event_id JOIN calendars c ON c.id = ce.calendar_id JOIN mailboxes mb ON mb.id = c.mailbox_id WHERE ea.event_id = $1 AND mb.user_id = $2 ORDER BY ea.id",
    params: &[Type::INT8, Type::INT8],
    columns: &[
        ColumnSpec::named("email", Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::named("role", Type::TEXT),
        ColumnSpec::named("status", Type::TEXT),
        ColumnSpec::named("rsvp", Type::BOOL),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DAV_OWNER_EMAIL: SqlContract = SqlContract {
    id: "calendar.dav.owner_email",
    domain: "calendar",
    sql: "SELECT u.email FROM users u JOIN mailboxes m ON m.user_id = u.id WHERE m.id = $1 AND m.user_id = $2",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::named("email", Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DAV_PRIMARY_MAILBOX: SqlContract = SqlContract {
    id: "calendar.dav.primary_mailbox",
    domain: "calendar",
    sql: "SELECT id FROM mailboxes WHERE user_id = $1 ORDER BY is_primary DESC, id ASC LIMIT 1",
    params: &[Type::INT8],
    columns: &[ColumnSpec::named("id", Type::INT8)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CALDAV_CREATE_CALENDAR: SqlContract = SqlContract {
    id: "calendar.dav.create_calendar",
    domain: "calendar",
    sql: "SELECT caldav_create_calendar($1, $2, $3, $4, $5)",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::INT8)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SQL_CONTRACTS: &[SqlContract] = &[
    FLAG,
    ENTITLED_APP,
    PAGE_LIST,
    PAGE_UPSERT,
    PAGE_DELETE,
    BOOKING_PUBLIC_GET,
    BOOKING_SLOTS,
    BOOKING_CREATE,
    BOOKING_CONFIRM,
    BOOKING_CANCEL,
    BOOKING_EXPIRE_DUE,
    FREE_BUSY_MULTI,
    SUBSCRIPTIONS_LIST,
    SUBSCRIPTION_COUNT,
    SUBSCRIBE,
    UNSUBSCRIBE,
    OWNED_MAILBOX_FOR_BOOK,
    OWNS_CONTACT,
    CONTACT_EXISTS,
    WRITE_CONTACT,
    NOTIFY_IMPORT,
    EXPORT_CSV_ROWS,
    EXPORT_VCARD_ROWS,
    EXPORT_VCARD_ROW,
    DAV_CALENDARS,
    DAV_CALENDAR,
    DAV_EVENT,
    DAV_TIMEZONE_CATALOG,
    DAV_OWNED_TIMEZONE,
    DAV_OVERRIDES,
    DAV_EVENTS,
    DAV_SYNC,
    DAV_FREE_BUSY,
    DAV_LOCK_MAILBOX,
    DAV_LOCK_CALENDAR,
    DAV_LOCK_VERSION,
    DAV_CREATE,
    DAV_EVENT_ETAG,
    DAV_UPDATE,
    DAV_VERIFY_MASTER,
    DAV_OCCURRENCE,
    DAV_DESTROY,
    DAV_BLOCKED_AUDIT,
    CARDDAV_BLOCKED_AUDIT,
    CARDDAV_BOOKS,
    CARDDAV_LOCK_BOOKS,
    CARDDAV_LOCK_CONTACT,
    CARDDAV_GET_CONTACT,
    CARDDAV_BOOK,
    CARDDAV_LIST_CONTACTS,
    CARDDAV_SEARCH_CONTACTS,
    CARDDAV_CONTACTS_BY_UIDS,
    CARDDAV_SYNC,
    CARDDAV_CREATE,
    CARDDAV_UPDATE,
    CARDDAV_DELETE,
    CARDDAV_GAL_USERS,
    CARDDAV_GAL_RECORD,
    CARDDAV_GAL_SYNC,
    CARDDAV_PRIMARY_MAILBOX,
    DAV_EVENT_ATTENDEES,
    DAV_OWNER_EMAIL,
    DAV_PRIMARY_MAILBOX,
    CALDAV_CREATE_CALENDAR,
];

#[cfg(test)]
mod tests {
    use super::{
        CARDDAV_LOCK_BOOKS, CARDDAV_LOCK_CONTACT, CARDDAV_SEARCH_CONTACTS, DAV_CREATE, DAV_EVENTS,
        DAV_LOCK_CALENDAR, DAV_LOCK_MAILBOX, DAV_LOCK_VERSION, DAV_UPDATE, DAV_VERIFY_MASTER,
    };
    use serde_json::json;
    use tokio_postgres::{Client, Error, Transaction};

    async fn client(case: &str) -> Result<Option<Client>, Error> {
        let Some(dsn) = std::env::var("TEST_DB_DSN").ok().filter(|s| !s.is_empty()) else {
            assert!(
                !std::env::var("REQUIRE_DB")
                    .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true")),
                "REQUIRE_DB needs TEST_DB_DSN"
            );
            eprintln!("SETJOIN-CALENDAR-DB-SKIP (reason=no-dsn case={case})");
            return Ok(None);
        };
        let (client, connection) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls).await?;
        tokio::spawn(connection);
        Ok(Some(client))
    }

    async fn fixture(client: &mut Client) -> Result<(Transaction<'_>, i64, i64, i64), Error> {
        let tx = client.transaction().await?;
        tx.batch_execute("SELECT set_config('app.audit_hmac_key', gen_random_uuid()::text, true)")
            .await?;
        let account = tx
            .query_one(
                "SELECT (a->>'user_id')::bigint, (a->>'mailbox_id')::bigint \
                 FROM provision_account('owner@dav-' || gen_random_uuid()::text || '.test') a",
                &[],
            )
            .await?;
        let user: i64 = account.get(0);
        let mailbox: i64 = account.get(1);
        let calendar: i64 = tx
            .query_one(
                "INSERT INTO calendars (mailbox_id, name) VALUES ($1, 'Range') RETURNING id",
                &[&mailbox],
            )
            .await?
            .get(0);
        Ok((tx, user, mailbox, calendar))
    }

    #[tokio::test]
    async fn carddav_locks_only_the_owned_book_and_resource() -> Result<(), Error> {
        let Some(mut client) = client("carddav_write").await? else {
            return Ok(());
        };
        let (tx, user, mailbox, _) = fixture(&mut client).await?;
        let book: i64 = tx
            .query_one(
                "INSERT INTO addressbooks (mailbox_id, name) VALUES ($1, 'Cards') RETURNING id",
                &[&mailbox],
            )
            .await?
            .get(0);
        let books = tx
            .prepare_typed(CARDDAV_LOCK_BOOKS.sql, CARDDAV_LOCK_BOOKS.params)
            .await?;
        let contact = tx
            .prepare_typed(CARDDAV_LOCK_CONTACT.sql, CARDDAV_LOCK_CONTACT.params)
            .await?;
        tx.query_one(DAV_LOCK_MAILBOX.sql, &[&mailbox, &user])
            .await?;
        let foreign = user + 1;
        for (actor, expected) in [(foreign, false), (user, true)] {
            let row = tx.query_one(&books, &[&mailbox, &actor, &book]).await?;
            assert_eq!(row.get::<_, bool>("owned"), expected);
        }
        assert!(tx
            .query(&contact, &[&book, &"card", &user])
            .await?
            .is_empty());
        tx.execute(
            "INSERT INTO contacts (addressbook_id, vcard_uid, display_name, etag) \
             VALUES ($1, 'card', 'Owner', 'current')",
            &[&book],
        )
        .await?;
        assert!(tx
            .query(&contact, &[&book, &"card", &foreign])
            .await?
            .is_empty());
        let row = tx.query_one(&contact, &[&book, &"card", &user]).await?;
        assert_eq!(row.get::<_, &str>("etag"), "current");
        tx.rollback().await
    }

    #[tokio::test]
    async fn carddav_search_binds_the_actor_even_for_home_queries() -> Result<(), Error> {
        let Some(mut client) = client("carddav_search").await? else {
            return Ok(());
        };
        let (tx, user, mailbox, _) = fixture(&mut client).await?;
        let book: i64 = tx
            .query_one(
                "INSERT INTO addressbooks (mailbox_id, name) VALUES ($1, 'Scoped') RETURNING id",
                &[&mailbox],
            )
            .await?
            .get(0);
        tx.execute(
            "INSERT INTO contacts (addressbook_id, vcard_uid, display_name) \
             SELECT id,'scoped-card','Scoped contact' FROM addressbooks WHERE id=$1 AND mailbox_id=$2",
            &[&book, &mailbox]
        ).await?;
        let foreign: i64 = tx
            .query_one(
                "SELECT (a->>'user_id')::bigint FROM provision_account( \
                 'other@dav-' || gen_random_uuid()::text || '.test') a",
                &[],
            )
            .await?
            .get(0);
        let query = tx
            .prepare_typed(CARDDAV_SEARCH_CONTACTS.sql, CARDDAV_SEARCH_CONTACTS.params)
            .await?;
        let predicate = json!([{
            "property":"FN", "mode":"contains", "needle":"scoped", "mapping":"unicode", "negate":false
        }]).to_string();
        for scope in [0, book] {
            for filters in ["[]", predicate.as_str()] {
                let rows = tx
                    .query(&query, &[&user, &scope, &filters, &false, &1000_i64])
                    .await?;
                assert!(rows
                    .iter()
                    .any(|row| row.get::<_, i64>("addressbook_id") == book));
                let rows = tx
                    .query(&query, &[&foreign, &scope, &filters, &false, &1000_i64])
                    .await?;
                assert!(rows.is_empty());
            }
        }
        tx.rollback().await
    }

    #[tokio::test]
    async fn dav_locks_and_verifies_only_the_owned_master() -> Result<(), Error> {
        let Some(mut client) = client("dav_write").await? else {
            return Ok(());
        };
        let (tx, user, mailbox, calendar) = fixture(&mut client).await?;
        let parent = tx
            .prepare_typed(DAV_LOCK_MAILBOX.sql, DAV_LOCK_MAILBOX.params)
            .await?;
        let lock = tx
            .prepare_typed(DAV_LOCK_CALENDAR.sql, DAV_LOCK_CALENDAR.params)
            .await?;
        let version = tx
            .prepare_typed(DAV_LOCK_VERSION.sql, DAV_LOCK_VERSION.params)
            .await?;
        let verify = tx
            .prepare_typed(DAV_VERIFY_MASTER.sql, DAV_VERIFY_MASTER.params)
            .await?;
        let task = json!({
            "calendarId":calendar, "start":null, "end":null, "status":"completed",
            "uid":"item", "componentType":"VTODO", "dueAt":"2026-12-03T00:00:00Z",
            "completedAt":"2026-12-02T13:20:00Z", "priority":2, "percentComplete":100,
            "rdate":["2026-12-05T09:00:00Z"],
            "attendees":[{"email":"guest@example.test", "name":"", "role":"required",
                          "participationStatus":"needs-action", "expectReply":true}]
        });
        let payload = json!({"k1":task}).to_string();
        let foreign = user + 1;
        assert!(tx.query(&parent, &[&mailbox, &foreign]).await?.is_empty());
        assert!(tx
            .query(&lock, &[&calendar, &foreign, &mailbox])
            .await?
            .is_empty());
        tx.query_one(&parent, &[&mailbox, &user]).await?;
        tx.query_one(&lock, &[&calendar, &user, &mailbox]).await?;
        let email: String = tx
            .query_one(
                "SELECT email FROM mailboxes WHERE id = $1 AND user_id = $2",
                &[&mailbox, &user],
            )
            .await?
            .get(0);
        let created = tx
            .query_one(DAV_CREATE.sql, &[&user, &calendar, &email, &payload])
            .await?;
        let result: serde_json::Value = serde_json::from_str(created.get(0)).unwrap();
        assert_eq!(result["notCreated"], json!({}));
        let id: i64 = result["created"]["k1"].as_str().unwrap().parse().unwrap();
        assert!(tx
            .query(&version, &[&calendar, &"item", &foreign])
            .await?
            .is_empty());
        assert!(tx
            .query(&verify, &[&foreign, &calendar, &id, &payload])
            .await?
            .is_empty());
        let row = tx.query_one(&version, &[&calendar, &"item", &user]).await?;
        assert_eq!(row.get::<_, i64>(0), id);
        assert!(!row.get::<_, &str>(1).is_empty());
        let saved = tx
            .query_one(&verify, &[&user, &calendar, &id, &payload])
            .await?;
        assert!(saved.get::<_, bool>(0));
        for (key, replacement) in [
            ("componentType", json!("VEVENT")),
            ("dueAt", json!(null)),
            ("completedAt", json!(null)),
            ("priority", json!(1)),
            ("percentComplete", json!(50)),
            ("rdate", json!([])),
            ("attendees", json!([])),
            ("attendees", json!([{"email":"other@example.test"}])),
        ] {
            let mut changed = task.clone();
            changed[key] = replacement;
            let payload = json!({id.to_string(): changed}).to_string();
            let saved = tx
                .query_one(&verify, &[&user, &calendar, &id, &payload])
                .await?;
            assert!(!saved.get::<_, bool>(0), "{key}");
        }
        let mut replacement = task;
        replacement["attendees"] = json!([]);
        replacement["rdate"] = json!(null);
        replacement["priority"] = json!(null);
        let payload = json!({id.to_string(): replacement}).to_string();
        let updated = tx
            .query_one(DAV_UPDATE.sql, &[&user, &calendar, &id, &payload])
            .await?;
        let result: serde_json::Value = serde_json::from_str(updated.get(0)).unwrap();
        assert_eq!(result["updated"], json!([id]));
        let saved = tx
            .query_one(&verify, &[&user, &calendar, &id, &payload])
            .await?;
        assert!(saved.get::<_, bool>(0));
        tx.rollback().await
    }

    #[test]
    fn dav_events_is_admitted_by_the_user_read_pipeline() {
        assert_eq!(setjoin_pg::statement::admit_select(DAV_EVENTS.sql), Ok(()));
    }

    #[tokio::test]
    async fn dav_range_is_half_open_for_zero_duration_events() -> Result<(), Error> {
        let Some(mut client) = client("dav_point").await? else {
            return Ok(());
        };
        let (tx, user, mailbox, calendar) = fixture(&mut client).await?;
        tx.execute(
            "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at) \
             SELECT id, 'point', 'Point', '2026-12-07 09:00Z', '2026-12-07 09:00Z' \
             FROM calendars WHERE id = $1 AND mailbox_id = $2",
            &[&calendar, &mailbox],
        )
        .await?;
        let query = tx.prepare_typed(DAV_EVENTS.sql, DAV_EVENTS.params).await?;
        for (actor, start, end, expected) in [
            (user, "2026-12-07T09:00Z", "2026-12-07T10:00Z", 1),
            (user, "2026-12-07T08:00Z", "2026-12-07T10:00Z", 1),
            (user, "2026-12-07T08:00Z", "2026-12-07T09:00Z", 0),
            (user, "2026-12-07T09:01Z", "2026-12-07T10:00Z", 0),
            (user + 1, "2026-12-07T09:00Z", "2026-12-07T10:00Z", 0),
        ] {
            let rows = tx
                .query(&query, &[&calendar, &actor, &start, &end, &None::<i64>])
                .await?;
            assert_eq!(rows.len(), expected, "{actor} {start}..{end}");
        }
        tx.rollback().await
    }

    #[tokio::test]
    async fn dav_range_matches_effective_occurrences() -> Result<(), Error> {
        let Some(mut client) = client("dav_range").await? else {
            return Ok(());
        };
        let (tx, user, _, calendar) = fixture(&mut client).await?;
        tx.execute(
            "INSERT INTO calendar_events \
                (calendar_id, uid, title, start_at, end_at, rrule, exdate, recurrence_override) \
             VALUES ($1, 'weekly', 'Master', '2026-12-07 09:00Z', '2026-12-07 10:00Z', \
                     'FREQ=WEEKLY;COUNT=4', ARRAY['2026-12-28 09:00Z'::timestamptz], NULL), \
                    ($1, 'weekly', 'Moved', '2026-12-23 09:00Z', '2026-12-23 10:00Z', \
                     NULL, NULL, '2026-12-14 09:00Z')",
            &[&calendar],
        )
        .await?;
        let query = tx.prepare_typed(DAV_EVENTS.sql, DAV_EVENTS.params).await?;
        for (actor, start, end, expected) in [
            (user, "2026-12-21T00:00Z", "2026-12-22T00:00Z", 1),
            (user, "2026-12-23T00:00Z", "2026-12-24T00:00Z", 1),
            (user, "2026-12-21T10:00Z", "2026-12-23T09:00Z", 0),
            (user, "2026-12-14T00:00Z", "2026-12-15T00:00Z", 0),
            (user, "2026-12-28T00:00Z", "2026-12-29T00:00Z", 0),
            (user, "2027-01-04T00:00Z", "2027-01-05T00:00Z", 0),
            (user, "2026-12-07T00:00Z", "2027-01-01T00:00Z", 1),
            (user + 1, "2026-12-21T00:00Z", "2026-12-22T00:00Z", 0),
            (user, "2026-12-06T00:00Z", "", 0),
            (user, "", "2026-12-08T00:00Z", 0),
            (user, "2026-12-07T09:30Z", "2026-12-07T09:30Z", 0),
            (user, "2026-12-07T09:40Z", "2026-12-07T09:30Z", 0),
            (user, "", "", 1),
        ] {
            let rows = tx
                .query(&query, &[&calendar, &actor, &start, &end, &None::<i64>])
                .await?;
            assert_eq!(rows.len(), expected, "{start}..{end}");
            for row in rows {
                let event: serde_json::Value = serde_json::from_str(row.get(0)).unwrap();
                assert_eq!(event["title"], "Master");
                assert!(event["recurrence_override"].is_null());
            }
        }
        tx.rollback().await
    }
}
