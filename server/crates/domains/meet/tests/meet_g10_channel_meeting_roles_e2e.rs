//! G10 (#1179). Channel ownership and meeting moderation are separate grants.

use hyper::Method;
use serde_json::{json, Value};
use setjoin_meet::{
    http::{kind, requires_session, Kind},
    livekit::GrantSpec,
    participant_role_cap::{
        Action::{Kick, SetRole},
        Denial, Participant, ParticipantRoleCap, Policy, Role, Scope,
    },
    rtc_session_policy::{Identity, Role as Admission},
    sql,
};
use setjoin_pg::{rls_preflight::percent_decode, SqlScope};
use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn scheduling_and_participant_controls_require_a_session_and_post() {
    for (path, action) in [
        ("/api/meet", Kind::Create),
        ("/api/meet/17/join", Kind::Join),
        ("/api/meet/17/role", Kind::Role),
        ("/api/meet/17/lock", Kind::Lock),
        ("/api/meet/17/kick", Kind::Kick),
        ("/api/meet/17/end", Kind::End),
    ] {
        assert_eq!(kind(&Method::POST, path), Some(action));
        assert!(requires_session(&Method::POST, path));
        assert_ne!(kind(&Method::GET, path), Some(action));
    }
}

#[test]
fn delegation_and_removal_are_local_to_one_meeting_even_with_the_same_roster() {
    let participant = |meeting_id, id, admission| Participant {
        scope: Scope {
            tenant_id: 3,
            meeting_id,
        },
        identity: Identity::User(id),
        admission,
    };
    let meeting = |id| {
        ParticipantRoleCap::new(
            participant(id, 1, Admission::Host),
            Policy {
                max_cohosts: 1,
                max_presenters: 1,
            },
        )
        .unwrap()
    };
    let (mut first, host) = meeting(17);
    let (mut next, next_host) = meeting(18);
    let peer = first.join(participant(17, 2, Admission::Member)).unwrap();
    let next_peer = next.join(participant(18, 2, Admission::Member)).unwrap();
    let attendee = participant(17, 3, Admission::Member);
    let target = first.join(attendee).unwrap();
    let next_target = next.join(participant(18, 3, Admission::Member)).unwrap();

    assert_eq!(
        first.change(&peer, &peer, SetRole(Role::CoHost)),
        Err(Denial::SelfEscalation)
    );
    first.change(&host, &peer, SetRole(Role::CoHost)).unwrap();
    assert_eq!(next.role(&next_peer), Ok(Role::Attendee));
    assert_eq!(
        next.change(&peer, &next_target, Kick),
        Err(Denial::InvalidScope)
    );
    assert_eq!(
        first.change(&peer, &next_target, Kick),
        Err(Denial::InvalidScope)
    );
    assert_eq!(
        next.change(&next_peer, &next_target, Kick),
        Err(Denial::Forbidden)
    );
    first.change(&peer, &target, Kick).unwrap();
    assert_eq!(first.role(&target), Err(Denial::Inactive));
    assert_eq!(first.join(attendee).err(), Some(Denial::Kicked));
    assert_eq!(next.role(&next_target), Ok(Role::Attendee));
    next.change(&next_host, &next_target, SetRole(Role::Presenter))
        .unwrap();
    assert_eq!(next.role(&next_target), Ok(Role::Presenter));
}

// Use the disposable lane's single-host URI. Keep connection details out of
// process arguments and diagnostics. All fixture writes share one rollback.
fn test_database(dsn: &str) -> Command {
    let url = reqwest::Url::parse(dsn).expect("invalid test database URI");
    assert!(matches!(url.scheme(), "postgres" | "postgresql"));
    let host = url.host_str().expect("test database host");
    let database = url.path().strip_prefix('/').expect("test database name");
    assert!(!database.is_empty() && !database.contains('/'));
    let mut cmd = Command::new("psql");
    cmd.args(["-X", "-qAtw", "-v", "ON_ERROR_STOP=on", "-f", "-"])
        .env_remove("TEST_DB_DSN")
        .env_remove("PGHOSTADDR")
        .env_remove("PGSERVICE")
        .env_remove("PGOPTIONS")
        .env("PGCONNECT_TIMEOUT", "15")
        .env("PGHOST", host.trim_matches(['[', ']']))
        .env("PGPORT", url.port().unwrap_or(5432).to_string())
        .env("PGDATABASE", percent_decode(database));
    if !url.username().is_empty() {
        cmd.env("PGUSER", percent_decode(url.username()));
    }
    if let Some(value) = url.password() {
        cmd.env("PGPASSWORD", percent_decode(value));
    }
    for (key, value) in url.query_pairs() {
        let variable = match key.as_ref() {
            "sslmode" => "PGSSLMODE",
            "sslrootcert" => "PGSSLROOTCERT",
            "connect_timeout" => "PGCONNECT_TIMEOUT",
            "application_name" => "PGAPPNAME",
            _ => panic!("unsupported test database option"),
        };
        cmd.env(variable, value.as_ref());
    }
    cmd
}

#[test]
fn channel_member_schedules_and_controls_the_channel_owners_meeting_role() {
    let dsn = std::env::var("TEST_DB_DSN").unwrap_or_default();
    if dsn.trim().is_empty() {
        assert!(
            std::env::var_os("REQUIRE_DB").is_none(),
            "TEST_DB_DSN required"
        );
        eprintln!("CONFORMANCE-SKIP (reason=no-db case=meet_g10_channel_meeting_roles)");
        return;
    }

    // Prepare the actual catalog statements with their declared wire types.
    let mut script = Vec::new();
    for (name, contract) in [
        ("schedule", sql::CREATE),
        ("detail", sql::GET),
        ("admit_member", sql::JOIN),
        ("assign", sql::SET_ROLE),
        ("set_lock", sql::LOCK),
        ("remove_member", sql::KICK),
        ("finish_meeting", sql::END),
    ] {
        assert_eq!(contract.scope, SqlScope::UserScoped);
        let types: Vec<_> = contract.params.iter().map(|ty| ty.name()).collect();
        writeln!(
            script,
            "PREPARE {name} ({}) AS {};",
            types.join(","),
            contract.sql
        )
        .unwrap();
    }
    // Automatic savepoints keep expected refusals from aborting the fixture.
    // Record each SQLSTATE immediately, with fail-fast restored for successes.
    script.extend_from_slice(br#"
\set ON_ERROR_ROLLBACK on
BEGIN;
SET LOCAL statement_timeout = '30s';
SET LOCAL TIME ZONE 'UTC';
INSERT INTO domains(name, is_local) VALUES ('g10-' || gen_random_uuid() || '.test', true)
RETURNING id AS tenant, name AS domain_name \gset
WITH actors AS (
    INSERT INTO users(username, domain_id, email, display_name, enabled)
    SELECT label || '@' || :'domain_name', :tenant, label || '@' || :'domain_name', label, true
    FROM (VALUES ('host'), ('owner'), ('other')) AS names(label)
    RETURNING id, display_name
)
SELECT max(id) FILTER (WHERE display_name = 'host') AS host,
       max(id) FILTER (WHERE display_name = 'owner') AS owner,
       max(id) FILTER (WHERE display_name = 'other') AS other FROM actors \gset
SELECT chat_channel_create(:owner, 'Planning', NULL, 'private', true) AS channel \gset
SELECT chat_member_add(:owner, :channel, :host);
SELECT json_build_object('host', :host, 'owner', :owner, 'channel', :channel);
\set starts '2035-04-05T11:30:00+02:00'
\set ends '2035-04-05T12:15:00+02:00'
\set ON_ERROR_STOP off
EXECUTE schedule(:other, 'Planning', :'starts', :'ends', :channel, NULL, false);
\echo outsider :SQLSTATE
EXECUTE schedule(:host, 'Planning', :'ends', :'starts', :channel, NULL, false);
\echo window :SQLSTATE
\set ON_ERROR_STOP on
EXECUTE schedule(:host, 'Planning', :'starts', :'ends', :channel, NULL, false);
SELECT id AS meeting FROM meetings WHERE owner_user_id = :host AND chat_channel_id = :channel \gset
SELECT payload FROM chat_messages WHERE channel_id = :channel AND author_id = :host AND msg_type = 'call';
EXECUTE detail(:host, :meeting);
EXECUTE admit_member(:host, :meeting);
EXECUTE admit_member(:owner, :meeting);
\set ON_ERROR_STOP off
EXECUTE assign(:owner, :meeting, 'u:' || :owner, 'cohost');
\echo self_promotion :SQLSTATE
EXECUTE set_lock(:owner, :meeting, true);
\echo member_lock :SQLSTATE
EXECUTE assign(:host, :meeting, 'u:' || :owner, 'host');
\echo transfer :SQLSTATE
\set ON_ERROR_STOP on
EXECUTE assign(:host, :meeting, 'u:' || :owner, 'cohost');
EXECUTE set_lock(:owner, :meeting, true);
EXECUTE admit_member(:owner, :meeting);
\set ON_ERROR_STOP off
EXECUTE admit_member(:other, :meeting);
\echo locked :SQLSTATE
EXECUTE assign(:owner, :meeting, 'u:' || :owner, 'member');
\echo cohost_assign :SQLSTATE
EXECUTE finish_meeting(:owner, :meeting);
\echo cohost_end :SQLSTATE
\set ON_ERROR_STOP on
EXECUTE assign(:host, :meeting, 'u:' || :owner, 'member');
EXECUTE admit_member(:owner, :meeting);
\set ON_ERROR_STOP off
EXECUTE set_lock(:owner, :meeting, false);
\echo demoted_unlock :SQLSTATE
\set ON_ERROR_STOP on
EXECUTE remove_member(:host, :meeting, 'u:' || :owner);
\set ON_ERROR_STOP off
EXECUTE admit_member(:owner, :meeting);
\echo banned :SQLSTATE
\set ON_ERROR_STOP on
EXECUTE detail(:owner, :meeting);
EXECUTE finish_meeting(:host, :meeting);
EXECUTE detail(:host, :meeting);
ROLLBACK;
"#);
    let mut child = test_database(&dsn)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start psql");
    child.stdin.take().unwrap().write_all(&script).unwrap();
    let output = child.wait_with_output().unwrap();
    if !output.status.success() {
        // Only report the failing line of our static script. Connection errors
        // can include environment-specific information.
        let line = String::from_utf8_lossy(&output.stderr)
            .lines()
            .rev()
            .find_map(|s| {
                s.strip_prefix("psql:<stdin>:")?
                    .split(':')
                    .next()?
                    .parse::<usize>()
                    .ok()
            });
        let source = std::str::from_utf8(&script).unwrap();
        let step = line.and_then(|n| source.lines().nth(n.checked_sub(1)?));
        panic!("G10 transaction failed at {}", step.unwrap_or("psql setup"));
    }
    let stdout = String::from_utf8(output.stdout).unwrap();
    let mut rows = stdout.lines().filter(|line| !line.is_empty());
    let parse =
        |line: Option<&str>| serde_json::from_str::<Value>(line.expect("missing row")).unwrap();
    let actors = parse(rows.next());
    assert_eq!(rows.next(), Some("outsider BZ186"));
    assert_eq!(rows.next(), Some("window BZ188"));
    let created = parse(rows.next());
    assert_eq!(created["chatChannelId"], actors["channel"]);
    assert!(created["meetingId"].as_i64().unwrap() > 0);
    assert!(!created["slug"].as_str().unwrap().is_empty());
    assert_eq!(
        parse(rows.next()),
        json!({"meetingId": created["meetingId"], "slug": created["slug"], "title": "Planning"})
    );
    let detail = parse(rows.next());
    assert_eq!(detail["meetingId"], created["meetingId"]);
    assert_eq!(detail["ownerUserId"], actors["host"]);
    assert_eq!(detail["myRole"], "host");
    assert_eq!(detail["state"], "scheduled");
    assert_eq!(detail["scheduledStart"], "2035-04-05T09:30:00+00:00");
    assert_eq!(detail["scheduledEnd"], "2035-04-05T10:15:00+00:00");
    let check_grant = |grant: Value, actor: &str, role: &str, admin: bool| {
        assert_eq!(grant["role"], role);
        assert_eq!(grant["roomAdmin"], admin);
        let spec: GrantSpec = serde_json::from_value(grant).unwrap();
        assert_eq!(spec.room, created["roomName"].as_str().unwrap());
        assert_eq!(spec.identity, format!("u:{}", actors[actor]));
        assert_eq!(spec.room_admin, admin);
    };
    check_grant(parse(rows.next()), "host", "host", true);
    check_grant(parse(rows.next()), "owner", "member", false);
    assert_eq!(rows.next(), Some("self_promotion BZ186"));
    assert_eq!(rows.next(), Some("member_lock BZ186"));
    assert_eq!(rows.next(), Some("transfer BZ188"));
    check_grant(parse(rows.next()), "owner", "cohost", true);
    assert_eq!(rows.next(), Some("locked BZ187"));
    assert_eq!(rows.next(), Some("cohost_assign BZ186"));
    assert_eq!(rows.next(), Some("cohost_end BZ186"));
    check_grant(parse(rows.next()), "owner", "member", false);
    assert_eq!(rows.next(), Some("demoted_unlock BZ186"));
    assert_eq!(rows.next(), created["roomName"].as_str());
    assert_eq!(rows.next(), Some("banned BZ186"));
    let removed = parse(rows.next());
    assert_eq!(removed.get("myRole"), Some(&Value::Null));
    assert_eq!(removed["locked"], true);
    assert_eq!(removed["chatChannelMember"], true);
    assert_eq!(removed["chatChannelId"], actors["channel"]);
    assert_eq!(rows.next(), created["roomName"].as_str());
    let ended = parse(rows.next());
    assert_eq!(ended["state"], "ended");
    assert_eq!(ended.get("myRole"), Some(&Value::Null));
    assert_eq!(rows.next(), None);
}
