//! The public first-boot probe counts the real users table unless this clone
//! stages an empty or failing view. Each case restores the table before teardown.
use super::terms::Case;
use super::terms::RequestCheck;
use crate::common::{admin_cases::REQUEST, BoxError};
use serde_json::json;
use setjoin_conformance::check;

const NONE: &str = "SELECT NULL::text WHERE false";
const EMPTY: &str = "BEGIN; ALTER TABLE public.users RENAME TO test_setup_users; CREATE TABLE public.users (id bigint); GRANT SELECT ON public.users TO PUBLIC; COMMIT;";
/// `users` replaced by a view whose function raises: the count fails for every role.
const FAILING: &str = "BEGIN; CREATE FUNCTION public.test_setup_fault() RETURNS SETOF bigint LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'test setup count fault'; END $f$; ALTER TABLE public.users RENAME TO test_setup_users; CREATE VIEW public.users AS SELECT f.id FROM public.test_setup_fault() AS f(id); GRANT SELECT ON public.users TO PUBLIC; COMMIT;";
/// `users` replaced by a view over an advisory-lock-coordinated function: the first scan
/// acquires a per-database session advisory lock (allowed in `READ ONLY` transactions) and
/// returns empty. The second scan observes that lock across sessions and
/// simulates either a completed initialization or a failed database read.
const SECOND_USER: &str = "BEGIN; CREATE FUNCTION public.test_setup_flip() RETURNS SETOF bigint LANGUAGE plpgsql SET search_path = public, pg_catalog AS $f$ DECLARE k oid := 'public.test_setup_flip()'::regprocedure::oid; BEGIN IF EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) AND classid = 1734764097::oid AND objid = k AND objsubid = 2 AND granted) THEN RETURN NEXT 1::bigint; ELSE PERFORM pg_try_advisory_lock(1734764097, k::int); END IF; END $f$; ALTER TABLE public.users RENAME TO test_setup_users; CREATE VIEW public.users AS SELECT f.id FROM public.test_setup_flip() AS f(id); GRANT SELECT ON public.users TO PUBLIC; COMMIT;";
const SECOND_FAILS: &str = "BEGIN; CREATE FUNCTION public.test_setup_flip() RETURNS SETOF bigint LANGUAGE plpgsql SET search_path = public, pg_catalog AS $f$ DECLARE k oid := 'public.test_setup_flip()'::regprocedure::oid; BEGIN IF EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) AND classid = 1734764097::oid AND objid = k AND objsubid = 2 AND granted) THEN RAISE EXCEPTION 'test setup second count fault'; ELSE PERFORM pg_try_advisory_lock(1734764097, k::int); END IF; END $f$; ALTER TABLE public.users RENAME TO test_setup_users; CREATE VIEW public.users AS SELECT f.id FROM public.test_setup_flip() AS f(id); GRANT SELECT ON public.users TO PUBLIC; COMMIT;";
/// Restores the real table only when this case moved it.
const RESTORE: &str = "DO $r$ BEGIN IF to_regclass('public.test_setup_users') IS NOT NULL THEN IF EXISTS (SELECT 1 FROM pg_class WHERE oid = to_regclass('public.users') AND relkind = 'v') THEN DROP VIEW public.users; ELSE DROP TABLE IF EXISTS public.users; END IF; ALTER TABLE public.test_setup_users RENAME TO users; END IF; DROP FUNCTION IF EXISTS public.test_setup_fault(); DROP FUNCTION IF EXISTS public.test_setup_flip(); END $r$";

pub fn specs(action: &str, label: &str) -> Option<Case> {
    if action != "setup-status" {
        return None;
    }
    let mut c = Case {
        method: "GET",
        pattern: "/setup/status",
        fill: vec![],
        query: String::new(),
        perm: "users.read",
        body: String::new(),
        headers: vec![("authorization", String::new())],
        seed: vec![],
        cleanup: vec![RESTORE.into()],
        effects: NONE,
        table: "none",
        channels: vec![],
    };
    match label {
        "initialized" | "api-alias" => {}
        "empty-db" | "api-alias-empty-db" => {
            c.seed.push(EMPTY.into());
        }
        "head" => c.method = "HEAD",
        "head-empty-db" => {
            c.method = "HEAD";
            c.seed.push(EMPTY.into());
        }
        "count-fails" => c.seed.push(FAILING.into()),
        "second-count-user" | "second-count-fails" => {
            let sql = if label == "second-count-user" {
                SECOND_USER
            } else {
                SECOND_FAILS
            };
            c.seed.push(sql.into());
        }
        "escaped" => c.fill = vec!["!/s%65tup/status".into()],
        "escaped-empty-db" => {
            c.fill = vec!["!/s%65tup/status".into()];
            c.seed.push(EMPTY.into());
        }
        // StripPrefix refuses the escaped mount: never the public answer, even on an empty table.
        "escaped-api-empty-db" => {
            c.fill = vec!["!/a%70i/setup/status".into()];
            c.seed.push(EMPTY.into());
        }
        "ignored-query" => {
            c.query = "?initialized=true&x=%zz".into();
            c.seed.push(EMPTY.into());
        }
        // A signed session changes nothing: the probe never authenticates.
        "with-session" => c.headers = vec![],
        "post" | "post-empty-db" => {
            c.method = "POST";
            if label == "post-empty-db" {
                c.seed.push(EMPTY.into());
            }
        }
        "trailing-slash" => {
            c.fill = vec!["!/setup/status/".into()];
        }
        "rate-limit" => {}
        _ => return None,
    }
    Some(c)
}

impl RequestCheck<'_> {
    pub(super) fn setup(&self) -> Result<(), BoxError> {
        let r = self.reply;
        let head = self.case.method == "HEAD";
        let (status, media, body) = match self.label {
            "rate-limit" => return self.fail(429, "rate limit exceeded"),
            "empty-db" | "api-alias-empty-db" | "escaped-empty-db" => {
                return r.expect(200, &json!({"initialized":false}))
            }
            "second-count-user" => return r.expect(200, &json!({"initialized":true})),
            "head-empty-db" => (200, "application/json", "{\"initialized\":false}\n"),
            "post"
            | "post-empty-db"
            | "initialized"
            | "api-alias"
            | "escaped"
            | "count-fails"
            | "second-count-fails"
            | "head"
            | "escaped-api-empty-db"
            | "with-session"
            | "trailing-slash" => (404, "text/plain; charset=utf-8", "404 page not found\n"),
            _ => return Err("unknown first-boot check".into()),
        };
        check::reply(r.status, &r.headers, body.as_bytes(), status, Some(media))?;
        check::api_headers(&r.headers, REQUEST, &[])?;
        if r.bytes.as_slice()
            != if head {
                b"".as_slice()
            } else {
                body.as_bytes()
            }
        {
            return Err("unexpected first-boot response".into());
        }
        Ok(())
    }
}
