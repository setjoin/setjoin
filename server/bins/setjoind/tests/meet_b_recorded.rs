//! Recording, caption, presentation and annotation routes on the mounted gateway.
use crate::common;
use crate::meet_checks::*;
use setjoin_conformance::check;
use sha2::{Digest, Sha256};
#[path = "common/meet_fixture.rs"]
mod meet_fixture;
use crate::peripherals;
use common::BoxError;
use futures_util::FutureExt;
use hyper::Request;
use meet_fixture::{audit_rows, cleanup, events, ledger, snapshot, token};
use peripherals::{Asr, Fake, ASR_TOKEN, FAKE_EGRESS, KEY, SECRET};
use serde_json::{json, Value};
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};

macro_rules! cases {
    ($($name:ident = $route:literal, $case:literal;)*) => {$(
        #[tokio::test]
        async fn $name() -> Result<(), BoxError> {
            run($route, $case).await
        }
    )*};
}
cases! {
    rec_start_success = "rec_start", "success";
    rec_start_member = "rec_start", "member";
    rec_start_stranger = "rec_start", "stranger";
    rec_start_invalid_id = "rec_start", "invalid_id";
    rec_start_missing = "rec_start", "missing";
    rec_start_disabled = "rec_start", "disabled";
    rec_start_drive_off = "rec_start", "drive_off";
    rec_start_no_egress = "rec_start", "no_egress";
    rec_start_not_live = "rec_start", "not_live";
    rec_start_repeat = "rec_start", "repeat";
    rec_start_busy = "rec_start", "busy";
    rec_start_egress_fail = "rec_start", "egress_fail";
    rec_start_missing_egress_id = "rec_start", "missing_egress_id";
    rec_start_blank_egress_id = "rec_start", "blank_egress_id";
    rec_start_partial_egress_reply = "rec_start", "partial_egress";
    rec_start_guest = "rec_start", "guest";
    rec_start_commit_before = "rec_start", "commit_before";
    rec_start_commit_after = "rec_start", "commit_after";
    rec_stop_success = "rec_stop", "success";
    rec_stop_member = "rec_stop", "member";
    rec_stop_stranger = "rec_stop", "stranger";
    rec_stop_invalid_id = "rec_stop", "invalid_id";
    rec_stop_none = "rec_stop", "none";
    rec_stop_no_egress = "rec_stop", "no_egress";
    rec_stop_egress_fail = "rec_stop", "egress_fail";
    rec_stop_flag_off = "rec_stop", "flag_off";
    rec_stop_repeat = "rec_stop", "repeat";
    rec_stop_commit_before = "rec_stop", "commit_before";
    rec_stop_commit_after = "rec_stop", "commit_after";
    cap_start_repeat = "cap_start", "repeat";
    cap_start_success = "cap_start", "success";
    cap_start_already_on = "cap_start", "already_on";
    cap_start_member = "cap_start", "member";
    cap_start_stranger = "cap_start", "stranger";
    cap_start_invalid_id = "cap_start", "invalid_id";
    cap_start_missing = "cap_start", "missing";
    cap_start_disabled = "cap_start", "disabled";
    cap_start_no_asr = "cap_start", "no_asr";
    cap_start_busy = "cap_start", "busy";
    cap_start_asr_fail = "cap_start", "asr_fail";
    cap_start_commit_before = "cap_start", "commit_before";
    cap_start_commit_after = "cap_start", "commit_after";
    cap_stop_repeat = "cap_stop", "repeat";
    cap_stop_success = "cap_stop", "success";
    cap_stop_already_off = "cap_stop", "already_off";
    cap_stop_member = "cap_stop", "member";
    cap_stop_stranger = "cap_stop", "stranger";
    cap_stop_invalid_id = "cap_stop", "invalid_id";
    cap_stop_no_asr = "cap_stop", "no_asr";
    cap_stop_asr_fail = "cap_stop", "asr_fail";
    cap_stop_flag_off = "cap_stop", "flag_off";
    cap_stop_commit_before = "cap_stop", "commit_before";
    cap_stop_commit_after = "cap_stop", "commit_after";
    prepare_repeat = "prepare", "repeat";
    prepare_success = "prepare", "success";
    prepare_member = "prepare", "member";
    prepare_stranger = "prepare", "stranger";
    prepare_invalid_id = "prepare", "invalid_id";
    prepare_bad_json = "prepare", "bad_json";
    prepare_bad_type = "prepare", "bad_type";
    prepare_bad_digest = "prepare", "bad_digest";
    prepare_gone = "prepare", "gone";
    prepare_no_rights = "prepare", "no_rights";
    prepare_duplicate = "prepare", "duplicate";
    prepare_not_live = "prepare", "not_live";
    prepare_ended = "prepare", "ended";
    prepare_missing = "prepare", "missing";
    prepare_disabled = "prepare", "disabled";
    prepare_drive_off = "prepare", "drive_off";
    prepare_commit_before = "prepare", "commit_before";
    prepare_commit_after = "prepare", "commit_after";
    ready_repeat = "ready", "repeat";
    ready_success = "ready", "success";
    ready_null_digest = "ready", "null_digest";
    ready_member = "ready", "member";
    ready_stranger = "ready", "stranger";
    ready_invalid_id = "ready", "invalid_id";
    ready_invalid_pid = "ready", "invalid_pid";
    ready_bad_json = "ready", "bad_json";
    ready_bad_digest = "ready", "bad_digest";
    ready_wrong_state = "ready", "wrong_state";
    ready_missing_pres = "ready", "missing_pres";
    ready_disabled = "ready", "disabled";
    ready_drive_off = "ready", "drive_off";
    start_repeat = "start", "repeat";
    start_success = "start", "success";
    start_stale = "start", "stale";
    start_member = "start", "member";
    start_stranger = "start", "stranger";
    start_wrong_state = "start", "wrong_state";
    start_invalid_id = "start", "invalid_id";
    start_bad_json = "start", "bad_json";
    start_missing_pres = "start", "missing_pres";
    start_disabled = "start", "disabled";
    page_repeat = "page", "repeat";
    page_success = "page", "success";
    page_as_presenter = "page", "as_presenter";
    page_missing_field = "page", "missing_field";
    page_stale_seq = "page", "stale_seq";
    page_stale_gen = "page", "stale_gen";
    page_out_of_range = "page", "out_of_range";
    page_huge = "page", "huge";
    page_member = "page", "member";
    page_stranger = "page", "stranger";
    page_wrong_state = "page", "wrong_state";
    page_invalid_pid = "page", "invalid_pid";
    page_bad_json = "page", "bad_json";
    page_disabled = "page", "disabled";
    presenter_repeat = "presenter", "repeat";
    presenter_grant = "presenter", "grant";
    presenter_takeover = "presenter", "takeover";
    presenter_member = "presenter", "member";
    presenter_stranger = "presenter", "stranger";
    presenter_bad_target = "presenter", "bad_target";
    presenter_stale_gen = "presenter", "stale_gen";
    presenter_bad_json = "presenter", "bad_json";
    presenter_wrong_state = "presenter", "wrong_state";
    presenter_disabled = "presenter", "disabled";
    source_repeat = "source", "repeat";
    source_success = "source", "success";
    source_same_version = "source", "same_version";
    source_no_rights = "source", "no_rights";
    source_gone = "source", "gone";
    source_stale_gen = "source", "stale_gen";
    source_stale_seq = "source", "stale_seq";
    source_member = "source", "member";
    source_stranger = "source", "stranger";
    source_bad_digest = "source", "bad_digest";
    source_bad_json = "source", "bad_json";
    source_disabled = "source", "disabled";
    degrade_repeat = "degrade", "repeat";
    degrade_success = "degrade", "success";
    degrade_no_reason = "degrade", "no_reason";
    degrade_wrong_state = "degrade", "wrong_state";
    degrade_stale_gen = "degrade", "stale_gen";
    degrade_stale_presenter = "degrade", "stale_presenter";
    degrade_member = "degrade", "member";
    degrade_stranger = "degrade", "stranger";
    degrade_bad_json = "degrade", "bad_json";
    degrade_disabled = "degrade", "disabled";
    recover_repeat = "recover", "repeat";
    recover_success = "recover", "success";
    recover_wrong_state = "recover", "wrong_state";
    recover_stale_gen = "recover", "stale_gen";
    recover_member = "recover", "member";
    recover_stranger = "recover", "stranger";
    recover_bad_json = "recover", "bad_json";
    recover_disabled = "recover", "disabled";
    pres_end_repeat = "pres_end", "repeat";
    pres_end_success = "pres_end", "success";
    pres_end_cancel = "pres_end", "cancel";
    pres_end_flag_off = "pres_end", "flag_off";
    pres_end_member = "pres_end", "member";
    pres_end_stranger = "pres_end", "stranger";
    pres_end_stale_gen = "pres_end", "stale_gen";
    pres_end_stale_presenter = "pres_end", "stale_presenter";
    pres_end_already_ended = "pres_end", "already_ended";
    pres_end_degraded = "pres_end", "degraded";
    pres_end_invalid_id = "pres_end", "invalid_id";
    pres_end_bad_json = "pres_end", "bad_json";
    pres_end_missing_pres = "pres_end", "missing_pres";
    revoke_repeat = "revoke", "repeat";
    revoke_success = "revoke", "success";
    revoke_no_reason = "revoke", "no_reason";
    revoke_member = "revoke", "member";
    revoke_stranger = "revoke", "stranger";
    revoke_already_ended = "revoke", "already_ended";
    revoke_flag_off = "revoke", "flag_off";
    revoke_invalid_id = "revoke", "invalid_id";
    revoke_bad_json = "revoke", "bad_json";
    checkpoint_success = "checkpoint", "success";
    checkpoint_ended = "checkpoint", "ended";
    checkpoint_annotated = "checkpoint", "annotated";
    checkpoint_member = "checkpoint", "member";
    checkpoint_stranger = "checkpoint", "stranger";
    checkpoint_invalid_id = "checkpoint", "invalid_id";
    checkpoint_invalid_pid = "checkpoint", "invalid_pid";
    checkpoint_missing_pres = "checkpoint", "missing_pres";
    checkpoint_flag_off = "checkpoint", "flag_off";
    checkpoint_throttled = "checkpoint", "throttled";
    ann_commit_repeat = "ann_commit", "repeat";
    ann_commit_snapshot = "ann_commit", "snapshot";
    ann_commit_unicode = "ann_commit", "unicode";
    ann_commit_clear = "ann_commit", "clear";
    ann_commit_both = "ann_commit", "both";
    ann_commit_neither = "ann_commit", "neither";
    ann_commit_missing_field = "ann_commit", "missing_field";
    ann_commit_empty = "ann_commit", "empty";
    ann_commit_oversize = "ann_commit", "oversize";
    ann_commit_stale_gen = "ann_commit", "stale_gen";
    ann_commit_stale_seq = "ann_commit", "stale_seq";
    ann_commit_member = "ann_commit", "member";
    ann_commit_stranger = "ann_commit", "stranger";
    ann_commit_wrong_state = "ann_commit", "wrong_state";
    ann_commit_bad_json = "ann_commit", "bad_json";
    ann_commit_disabled = "ann_commit", "disabled";
    ann_read_none = "ann_read", "none";
    ann_read_snapshot = "ann_read", "snapshot";
    ann_read_member = "ann_read", "member";
    ann_read_stranger = "ann_read", "stranger";
    ann_read_invalid_id = "ann_read", "invalid_id";
    ann_read_missing_pres = "ann_read", "missing_pres";
    ann_read_flag_off = "ann_read", "flag_off";
}

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn route_spec(route: &str) -> (&'static str, &'static str) {
    match route {
        "rec_start" => ("POST", "/meet/{id}/recording"),
        "rec_stop" => ("DELETE", "/meet/{id}/recording"),
        "cap_start" => ("POST", "/meet/{id}/captions"),
        "cap_stop" => ("DELETE", "/meet/{id}/captions"),
        "prepare" => ("POST", "/meet/{id}/presentation"),
        "ready" => ("POST", "/meet/{id}/presentation/{pid}/ready"),
        "start" => ("POST", "/meet/{id}/presentation/{pid}/start"),
        "page" => ("POST", "/meet/{id}/presentation/{pid}/page"),
        "presenter" => ("POST", "/meet/{id}/presentation/{pid}/presenter"),
        "source" => ("POST", "/meet/{id}/presentation/{pid}/source"),
        "degrade" => ("POST", "/meet/{id}/presentation/{pid}/degrade"),
        "recover" => ("POST", "/meet/{id}/presentation/{pid}/recover"),
        "pres_end" => ("POST", "/meet/{id}/presentation/{pid}/end"),
        "revoke" => ("POST", "/meet/{id}/presentation/{pid}/revoke"),
        "checkpoint" => ("GET", "/meet/{id}/presentation/{pid}/checkpoint"),
        "ann_commit" => ("POST", "/meet/{id}/presentation/{pid}/annotation"),
        "ann_read" => ("GET", "/meet/{id}/presentation/{pid}/annotation"),
        _ => unreachable!("unknown meet route"),
    }
}

/// Where a presentation is when the request arrives.
#[derive(Clone, Copy, PartialEq, PartialOrd)]
enum Stage {
    /// No session at all.
    None,
    Prepared,
    Ready,
    Active,
    Degraded,
    Ended,
    /// Active with a committed annotation snapshot.
    Annotated,
    /// Active, with the plain member holding the presenter role.
    MemberPresents,
}

fn is_presentation(route: &str) -> bool {
    !matches!(route, "rec_start" | "rec_stop" | "cap_start" | "cap_stop")
}

fn stage(route: &str, case: &str) -> Stage {
    use Stage::*;
    match (route, case) {
        ("prepare", "duplicate") => Prepared,
        ("prepare", _) => None,
        ("ready", "wrong_state") => Active,
        ("ready", _) => Prepared,
        ("start", "wrong_state") => Prepared,
        ("start", _) => Ready,
        ("page", "wrong_state") | ("degrade", "wrong_state") | ("ann_commit", "wrong_state") => {
            Ready
        }
        ("page", "as_presenter") => MemberPresents,
        ("presenter", "wrong_state") | ("pres_end" | "revoke", "already_ended") => Ended,
        ("recover", "wrong_state") => Active,
        ("recover", _) | ("pres_end", "degraded") => Degraded,
        ("pres_end", "cancel") => Prepared,
        ("degrade" | "pres_end", "stale_presenter") => MemberPresents,
        ("checkpoint", "ended") => Ended,
        ("checkpoint" | "ann_read", "annotated" | "snapshot") => Annotated,
        (route, _) if is_presentation(route) => Active,
        _ => None,
    }
}

fn expected_status(route: &str, case: &str) -> u16 {
    let ok = match route {
        "rec_start" | "prepare" => 201,
        "rec_stop" | "cap_start" | "cap_stop" => 204,
        _ => 200,
    };
    match (route, case) {
        (_, "commit_before" | "commit_after") => 503,
        (_, "disabled" | "drive_off") => 404,
        (_, "invalid_id" | "invalid_pid" | "bad_json" | "bad_type") => 400,
        (_, "member" | "stranger") => match route {
            // A non-participant cannot see the meeting or its presentation at all.
            _ if case == "stranger" && (is_presentation(route) || route == "rec_start") => 404,
            // The meeting row lock is invisible to a plain member (row-level security).
            "prepare" | "rec_start" if case == "member" => 404,
            "checkpoint" | "ann_read" => 200,
            _ => 403,
        },
        (_, "missing_pres") => 404,
        // Host and cohost bypass the generation fence on the authority verbs.
        ("degrade" | "pres_end" | "presenter" | "recover", "stale_gen") => 200,
        (_, "stale" | "stale_gen" | "stale_seq" | "stale_presenter") => 409,
        ("rec_start", "missing") | ("prepare", "missing") => 404,
        ("cap_start", "missing") => 403,
        ("rec_start", "no_egress") | ("rec_stop", "no_egress") | ("cap_start", "no_asr") => 503,
        ("cap_stop", "no_asr") => 204,
        ("rec_start", "not_live" | "repeat") | ("rec_stop", "none" | "repeat") => 409,
        ("rec_start", "busy") => 503,
        (
            "rec_start",
            "egress_fail" | "missing_egress_id" | "blank_egress_id" | "partial_egress",
        )
        | ("rec_stop", "egress_fail") => 502,
        ("rec_start", "guest") => 403,
        ("cap_start", "busy") => 503,
        ("cap_start", "asr_fail") | ("cap_stop", "asr_fail") => 502,
        ("prepare", "bad_digest" | "gone") => match case {
            "gone" => 404,
            _ => 422,
        },
        ("prepare", "no_rights") => 404,
        ("prepare", "duplicate" | "not_live" | "ended") => 409,
        ("ready", "bad_digest") => 422,
        ("source", "bad_digest" | "same_version") => 422,
        ("source", "no_rights") => 404,
        ("source", "gone") => 404,
        ("page", "missing_field") => 400,
        ("page", "out_of_range" | "huge") => 422,
        ("presenter", "bad_target") => 403,
        ("cap_start" | "cap_stop", "repeat") => 204,
        ("presenter", "repeat") => 200,
        (_, "repeat" | "wrong_state" | "already_ended" | "degraded") => 409,
        ("ann_commit", "both" | "neither" | "missing_field") => 400,
        ("ann_commit", "empty" | "oversize") => 403,
        ("checkpoint", "throttled") => 429,
        _ => ok,
    }
}

fn patient(dsn: &str) -> Result<setjoin_pg::AppPool, BoxError> {
    let wait = std::time::Duration::from_secs(30);
    Ok(setjoin_pg::AppPool::from_dsn_with(
        dsn,
        2,
        setjoin_pg::Timeouts {
            pool_wait: wait,
            create: wait,
            statement: wait,
        },
    )
    .map_err(|e| e.0)?
    .with_audit_keys("22".repeat(32), String::new()))
}

/// What a case seeds through the canonical reducers and plain fixture rows.
struct Seed {
    own: i64,
    pres: i64,
    generation: i64,
    seq: i64,
    node: i64,
    version: i64,
    other_version: i64,
    member_node: i64,
    member_version: i64,
    member_participant: i64,
}

async fn scalar(c: &tokio_postgres::Client, sql: &str) -> Result<Value, BoxError> {
    let raw: String = c.query_one(sql, &[]).await?.get(0);
    Ok(serde_json::from_str(&raw)?)
}

async fn number(c: &tokio_postgres::Client, sql: &str) -> Result<i64, BoxError> {
    Ok(c.query_one(sql, &[]).await?.get(0))
}

const DIGEST: &str = "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef";

async fn seed(
    c: &tokio_postgres::Client,
    a: &fixture::Account,
    b: &fixture::Account,
    route: &str,
    case: &str,
) -> Result<Seed, BoxError> {
    let mut out = Seed {
        own: 0,
        pres: 0,
        generation: 0,
        seq: 0,
        node: 0,
        version: 0,
        other_version: 0,
        member_node: 0,
        member_version: 0,
        member_participant: 0,
    };
    let guests = if (route, case) == ("rec_start", "guest") {
        ",NULL,NULL,NULL,NULL,true"
    } else {
        ""
    };
    let own = scalar(
        c,
        &format!(
            "SELECT meeting_create({},'Meet3 seed owner'{guests})::text",
            a.user
        ),
    )
    .await?;
    out.own = own["meetingId"].as_i64().unwrap();
    let slug = own["slug"].as_str().unwrap().to_owned();
    let live = !matches!(
        (route, case),
        ("rec_start", "not_live") | ("prepare", "not_live")
    );
    if live {
        c.execute(&format!("SELECT meeting_join({},{})", a.user, out.own), &[])
            .await?;
        // The SFU's room_started fact is what makes a meeting live.
        c.execute(
            &format!(
                "SELECT meeting_participant_event(room_name,'room_started',NULL) FROM meetings WHERE id={}",
                out.own
            ),
            &[],
        )
        .await?;
    }
    if (route, case) == ("prepare", "ended") {
        c.execute(
            "UPDATE meetings SET state='ended', ended_at=now() WHERE id=$1",
            &[&out.own],
        )
        .await?;
    }
    let stranger = case == "stranger";
    let presentation = is_presentation(route);
    let b_member = !stranger
        && (presentation
            || matches!(case, "member")
            || matches!(route, "rec_stop" | "cap_stop") && case == "member");
    if b_member {
        c.execute(
            "INSERT INTO meeting_participants(meeting_id,user_id,identity,role,joined_at) VALUES($1,$2,'u:'||$2::bigint::text,'member',now())",
            &[&out.own, &b.user],
        )
        .await?;
        out.member_participant = number(
            c,
            &format!(
                "SELECT id FROM meeting_participants WHERE meeting_id={} AND user_id={}",
                out.own, b.user
            ),
        )
        .await?;
    }
    if presentation {
        // Drive: a file with two versions for the host, one for the member.
        let space = number(
            c,
            &format!(
                "SELECT drive_space_create({},'meet3-space','regular')",
                a.user
            ),
        )
        .await?;
        out.node = number(
            c,
            &format!(
                "SELECT drive_node_create({},{space},NULL,'file','deck.pdf')",
                a.user
            ),
        )
        .await?;
        out.version = number(
            c,
            &format!(
                "INSERT INTO drive_file_versions (file_node_id, space_id, content_sha256, size_bytes, author_user_id) VALUES ({},{space},repeat('ab',32),1,{}) RETURNING id",
                out.node, a.user
            ),
        )
        .await?;
        out.other_version = number(
            c,
            &format!(
                "INSERT INTO drive_file_versions (file_node_id, space_id, content_sha256, size_bytes, author_user_id) VALUES ({},{space},repeat('cd',32),1,{}) RETURNING id",
                out.node, a.user
            ),
        )
        .await?;
        c.execute(
            &format!(
                "UPDATE drive_files SET head_version_id = {} WHERE node_id = {}",
                out.version, out.node
            ),
            &[],
        )
        .await?;
        let mspace = number(
            c,
            &format!(
                "SELECT drive_space_create({},'meet3-member-space','regular')",
                b.user
            ),
        )
        .await?;
        out.member_node = number(
            c,
            &format!(
                "SELECT drive_node_create({},{mspace},NULL,'file','member.pdf')",
                b.user
            ),
        )
        .await?;
        out.member_version = number(
            c,
            &format!(
                "INSERT INTO drive_file_versions (file_node_id, space_id, content_sha256, size_bytes, author_user_id) VALUES ({},{mspace},repeat('12',32),1,{}) RETURNING id",
                out.member_node, b.user
            ),
        )
        .await?;
        let st = stage(route, case);
        let host = a.user;
        let m = out.own;
        if st >= Stage::Prepared {
            out.pres = number(
                c,
                &format!(
                    "SELECT meeting_presentation_prepare({host},{m},{},{},'{DIGEST}')",
                    out.node, out.version
                ),
            )
            .await?;
        }
        let pid = out.pres;
        let step = |sql: String| {
            let c = &c;
            async move { c.execute(&sql, &[]).await.map(|_| ()) }
        };
        if st >= Stage::Ready {
            step(format!(
                "SELECT meeting_presentation_ready({host},{m},{pid},NULL)"
            ))
            .await?;
        }
        if matches!(
            st,
            Stage::Active
                | Stage::Degraded
                | Stage::Annotated
                | Stage::MemberPresents
                | Stage::Ended
        ) {
            step(format!(
                "SELECT meeting_presentation_start({host},{m},{pid},NULL)"
            ))
            .await?;
        }
        if st == Stage::Degraded {
            step(format!(
                "SELECT meeting_presentation_degrade({host},{m},{pid},NULL,'seed')"
            ))
            .await?;
        }
        if st == Stage::MemberPresents {
            step(format!(
                "SELECT meeting_presentation_presenter({host},{m},{pid},{},false,NULL)",
                out.member_participant
            ))
            .await?;
        }
        if st == Stage::Annotated {
            let (generation, seq) = (
                number(
                    c,
                    &format!(
                        "SELECT presenter_generation FROM meeting_presentations WHERE id={pid}"
                    ),
                )
                .await?,
                number(
                    c,
                    &format!("SELECT checkpoint_seq FROM meeting_presentations WHERE id={pid}"),
                )
                .await?,
            );
            step(format!(
                "SELECT meeting_presentation_annotation_commit({host},{m},{pid},{generation},{seq},false,'{{\"strokes\":[]}}',14)"
            ))
            .await?;
        }
        if st == Stage::Ended {
            step(format!(
                "SELECT meeting_presentation_end({host},{m},{pid},NULL)"
            ))
            .await?;
        }
        if st >= Stage::Prepared {
            out.generation = number(
                c,
                &format!("SELECT presenter_generation FROM meeting_presentations WHERE id={pid}"),
            )
            .await?;
            out.seq = number(
                c,
                &format!("SELECT checkpoint_seq FROM meeting_presentations WHERE id={pid}"),
            )
            .await?;
        }
    }
    match (route, case) {
        ("rec_stop", "success" | "egress_fail" | "flag_off" | "repeat" | "member" | "stranger")
        | ("rec_stop", "commit_before" | "commit_after") => {
            c.execute(
                "INSERT INTO meeting_recordings(meeting_id,egress_id,state,started_by,staging_key) VALUES($1,'EG_meet3_seed','active',$2,'meet-egress/seed.mp4')",
                &[&out.own, &a.user],
            )
            .await?;
        }
        ("cap_start", "already_on")
        | (
            "cap_stop",
            "success" | "asr_fail" | "flag_off" | "repeat" | "commit_before" | "commit_after",
        ) => {
            c.execute(
                "UPDATE meetings SET settings = settings || '{\"captionsOn\":true}'::jsonb WHERE id=$1",
                &[&out.own],
            )
            .await?;
        }
        ("rec_start", "guest") => {
            // An admitted guest: the lobby admits the request.
            let made = scalar(
                c,
                &format!("SELECT meeting_join_request_create('{slug}','Meet3 guest')::text"),
            )
            .await?;
            let id = made["requestId"].as_i64().unwrap();
            c.execute(&format!("SELECT meeting_admit({},{id})", a.user), &[])
                .await?;
        }
        _ => {}
    }
    Ok(out)
}

/// What one case sends. The body is a final byte string.
struct Plan {
    path: String,
    body: Vec<u8>,
    actor_b: bool,
    /// How many times the request is sent; the first is kept apart.
    times: usize,
}

fn build(route: &str, case: &str, s: &Seed) -> Plan {
    let meeting = if case == "missing" { i64::MAX } else { s.own };
    let mut id = meeting.to_string();
    let mut pid = if case == "missing_pres" {
        i64::MAX.to_string()
    } else {
        s.pres.to_string()
    };
    if case == "invalid_id" {
        id = "bad".into();
    }
    if case == "invalid_pid" {
        pid = "bad".into();
    }
    let (_, canonical) = route_spec(route);
    let path = canonical.replace("{id}", &id).replace("{pid}", &pid);
    let path = format!("/api{path}");
    let (generation, seq) = (s.generation, s.seq);
    let stale = |v: i64| v + 41;
    let mut body = Value::Null;
    match route {
        "prepare" => {
            body = json!({"nodeId": s.node, "versionId": s.version, "manifestDigest": DIGEST});
            match case {
                "bad_type" => {
                    body = json!({"nodeId": "x", "versionId": 1, "manifestDigest": DIGEST})
                }
                "bad_digest" => body["manifestDigest"] = json!("nothex"),
                "gone" => body["versionId"] = json!(s.member_version),
                "no_rights" => {
                    body = json!({"nodeId": s.member_node, "versionId": s.member_version, "manifestDigest": DIGEST})
                }
                _ => {}
            }
        }
        "ready" => {
            body = json!({"manifestDigest": DIGEST});
            match case {
                "null_digest" => body = json!({"manifestDigest": null}),
                "bad_digest" => body = json!({"manifestDigest": "nothex"}),
                _ => {}
            }
        }
        "start" => {
            body = json!({"presenterGeneration": generation});
            if case == "stale" {
                body = json!({"presenterGeneration": stale(generation)});
            }
        }
        "page" => {
            body = json!({"presenterGeneration": generation, "checkpointSeq": seq, "pageIndex": 3});
            match case {
                "missing_field" => {
                    body = json!({"presenterGeneration": generation, "pageIndex": 3})
                }
                "stale_seq" => body["checkpointSeq"] = json!(stale(seq)),
                "stale_gen" => body["presenterGeneration"] = json!(stale(generation)),
                "out_of_range" => body["pageIndex"] = json!(500),
                "huge" => body["pageIndex"] = json!(3_000_000_000i64),
                _ => {}
            }
        }
        "presenter" => {
            body = json!({"targetParticipantId": s.member_participant, "takeover": false, "presenterGeneration": generation});
            match case {
                "takeover" => {
                    body = json!({"targetParticipantId": s.member_participant, "takeover": true})
                }
                "bad_target" => body["targetParticipantId"] = json!(0),
                "stale_gen" => body["presenterGeneration"] = json!(stale(generation)),
                _ => {}
            }
        }
        "source" => {
            body = json!({"nodeId": s.node, "versionId": s.other_version, "manifestDigest": DIGEST,
                "presenterGeneration": generation, "checkpointSeq": seq});
            match case {
                "same_version" => body["versionId"] = json!(s.version),
                "no_rights" => {
                    body["nodeId"] = json!(s.member_node);
                    body["versionId"] = json!(s.member_version);
                }
                "gone" => body["versionId"] = json!(s.member_version),
                "stale_gen" => body["presenterGeneration"] = json!(stale(generation)),
                "stale_seq" => body["checkpointSeq"] = json!(stale(seq)),
                "bad_digest" => body["manifestDigest"] = json!("nothex"),
                _ => {}
            }
        }
        "degrade" => {
            body = json!({"presenterGeneration": generation, "reason": "renderer lost <b>"});
            match case {
                "no_reason" => body = json!({"presenterGeneration": generation}),
                "stale_gen" | "stale_presenter" => {
                    body["presenterGeneration"] = json!(stale(generation))
                }
                _ => {}
            }
        }
        "recover" | "pres_end" => {
            body = json!({"presenterGeneration": generation});
            if matches!(case, "stale_gen" | "stale_presenter") {
                body = json!({"presenterGeneration": stale(generation)});
            }
        }
        "revoke" => {
            body = json!({"reason": "policy"});
            if case == "no_reason" {
                body = json!({});
            }
        }
        "ann_commit" => {
            body = json!({"presenterGeneration": generation, "checkpointSeq": seq, "snapshot": "{\"strokes\":[1,2,3]}"});
            match case {
                "unicode" => body["snapshot"] = json!("{\"label\":\"\u{4e2d}\u{6587} \u{1f600}\"}"),
                "clear" => {
                    body = json!({"presenterGeneration": generation, "checkpointSeq": seq, "clear": true})
                }
                "both" => body["clear"] = json!(true),
                "neither" => {
                    body = json!({"presenterGeneration": generation, "checkpointSeq": seq})
                }
                "missing_field" => body = json!({"snapshot": "{}"}),
                "empty" => body["snapshot"] = json!(""),
                "oversize" => body["snapshot"] = json!("x".repeat(16 * 1024 + 1)),
                "stale_gen" => body["presenterGeneration"] = json!(stale(generation)),
                "stale_seq" => body["checkpointSeq"] = json!(stale(seq)),
                _ => {}
            }
        }
        _ => {}
    }
    let mut bytes = if body.is_null() {
        Vec::new()
    } else {
        body.to_string().into_bytes()
    };
    if case == "bad_json" {
        bytes = b"{".to_vec();
    }
    let actor_b = matches!(
        case,
        "member" | "stranger" | "as_presenter" | "stale_presenter"
    );
    Plan {
        path,
        body: bytes,
        actor_b,
        times: if case == "throttled" {
            3
        } else if case == "repeat" {
            2
        } else {
            1
        },
    }
}

/// Base snapshot plus every table the sub-router-b routes can write.
async fn snapshot_b(
    c: &tokio_postgres::Client,
    a: &fixture::Account,
    b: &fixture::Account,
) -> Result<Value, BoxError> {
    let mut out = snapshot(c, a, b).await?;
    let users = vec![a.user, b.user];
    for (name, sql) in [
        ("meeting_recordings", "SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY id),'[]')::text FROM meeting_recordings t WHERE meeting_id IN (SELECT id FROM meetings WHERE owner_user_id = ANY($1))"),
        ("meeting_presentations", "SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY id),'[]')::text FROM meeting_presentations t WHERE meeting_id IN (SELECT id FROM meetings WHERE owner_user_id = ANY($1))"),
        (
            "meeting_presentation_events",
            "SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY presentation_id,checkpoint_seq),'[]')::text FROM meeting_presentation_events t WHERE meeting_id IN (SELECT id FROM meetings WHERE owner_user_id = ANY($1))",
        ),
        (
            "meeting_presentation_annotations",
            "SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY presentation_id,checkpoint_seq),'[]')::text FROM meeting_presentation_annotations t WHERE meeting_id IN (SELECT id FROM meetings WHERE owner_user_id = ANY($1))",
        ),
    ] {
        let raw: String = c.query_one(sql, &[&users]).await?.get(0);
        out[name] = serde_json::from_str(&raw)?;
    }
    Ok(out)
}

/// Drive objects the presentation cases seed, then the shared meet cleanup.
async fn clean(
    c: &tokio_postgres::Client,
    a: &fixture::Account,
    b: &fixture::Account,
) -> Result<(), BoxError> {
    let users = vec![a.user, b.user];
    c.execute(
        "DELETE FROM meeting_presentations WHERE meeting_id IN (SELECT id FROM meetings WHERE owner_user_id = ANY($1))",
        &[&users],
    )
    .await?;
    c.execute(
        "DELETE FROM drive_nodes WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id = ANY($1))",
        &[&users],
    )
    .await?;
    c.execute(
        "DELETE FROM drive_audit_log WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id = ANY($1))",
        &[&users],
    )
    .await
    .ok();
    c.batch_execute(&format!(
        "BEGIN; SET LOCAL session_replication_role=replica; \
         DELETE FROM drive_audit_log WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id IN ({0},{1})); COMMIT;",
        a.user, b.user
    ))
    .await?;
    c.execute(
        "DELETE FROM drive_spaces WHERE owner_user_id = ANY($1)",
        &[&users],
    )
    .await?;
    cleanup(c, &[a, b]).await
}

async fn run(route: &str, case: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("meet3") else {
        return Ok(());
    };
    let c = db.connect().await?;
    let a = fixture::account(&c, "meet3-owner").await?;
    let b = fixture::account(&c, "meet3-foreign").await?;
    let toggles = [
        "feature.meet",
        "meet.guest_access",
        "feature.drive",
        "feature.meet_recording",
        "feature.meet_captions",
        "feature.meet_document_presentation",
    ];
    let mut saved = Vec::new();
    for key in toggles {
        let v: Option<bool> = c
            .query_opt("SELECT enabled FROM feature_toggles WHERE key=$1", &[&key])
            .await?
            .map(|r| r.get(0));
        saved.push((key, v));
    }
    let mut commit_wire = None;
    let fake = Fake::start().await;
    let asr = Asr::start().await;
    let result = std::panic::AssertUnwindSafe(async {
        let (method, _) = route_spec(route);
        let gate = match route {
            "rec_start" | "rec_stop" => "feature.meet_recording",
            "cap_start" | "cap_stop" => "feature.meet_captions",
            _ => "feature.meet_document_presentation",
        };
        let gate_off = matches!(case, "disabled" | "flag_off");
        for (key, on) in [
            ("feature.meet", true),
            ("meet.guest_access", true),
            ("feature.drive", case != "drive_off"),
            ("feature.meet_recording", !(gate == "feature.meet_recording" && gate_off)),
            ("feature.meet_captions", !(gate == "feature.meet_captions" && gate_off)),
            (
                "feature.meet_document_presentation",
                !(gate == "feature.meet_document_presentation" && gate_off),
            ),
        ] {
            c.execute(
                "INSERT INTO feature_toggles(key,enabled) VALUES($1,$2) ON CONFLICT (key) DO UPDATE SET enabled=EXCLUDED.enabled",
                &[&key, &on],
            )
            .await?;
        }
        let seeded = seed(&c, &a, &b, route, case).await?;
        let mut worker_app = db.app.clone();
        if let Some(cut) = match case {
            "commit_before" => Some(common::commit::CommitCut::BeforeCommit),
            "commit_after" => Some(common::commit::CommitCut::AfterCommit),
            _ => None,
        } {
            ledger("Plan meet3 COMMIT-loss proxy on the assigned application DB")?;
            let (dsn, task) = common::commit::commit_cut_proxy(db.app.as_deref().unwrap_or(&db.dsn), cut).await;
            worker_app = Some(dsn);
            commit_wire = Some(task);
        }
        let egress = case != "no_egress";
        let asr_on = case != "no_asr";
        let livekit_url = format!("ws://{}", fake.addr);
        let asr_url = format!("http://{}", asr.addr);
        match (route, case) {
            ("rec_start", "busy") => fake.fail_with("StartRoomCompositeEgress", 429, "resource_exhausted"),
            ("rec_start", "egress_fail") => fake.fail_with("StartRoomCompositeEgress", 500, "internal"),
            ("rec_start", "missing_egress_id") => fake.reply_with("StartRoomCompositeEgress", 200, json!({})),
            ("rec_start", "blank_egress_id") => fake.reply_with("StartRoomCompositeEgress", 200, json!({"egressId":" \t"})),
            ("rec_start", "partial_egress") => fake.reply_with("StartRoomCompositeEgress", 206, json!({"egressId":FAKE_EGRESS})),
            ("rec_stop", "egress_fail") => fake.fail_with("StopEgress", 500, "internal"),
            _ => {}
        }
        asr.answer(match case {
            "busy" => 409,
            "asr_fail" => 500,
            _ => 200,
        });
        let audit_start: i64 = c.query_one("SELECT coalesce(max(id),0) FROM admin_audit_log", &[]).await?.get(0);
        let mut listeners = Vec::new();
        for channel in [
            format!("meet:{}", a.user),
            format!("meet:{}", b.user),
            format!("chat:{}", a.user),
            format!("chat:{}", b.user),
        ] {
            listeners.push((channel.clone(), db.listen(&channel).await?));
        }
        let mut baseline = snapshot_b(&c, &a, &b).await?;
        let mut livekit = setjoin_http_adapters::meet_livekit::LiveKit::new(KEY, SECRET, &livekit_url, egress, asr_on).with_s3(
            setjoin_http_adapters::meet_livekit::EgressS3::from_values("http://127.0.0.1:9", false, "test-access", "test-secret", "mailblobs"),
        );
        if asr_on {
            livekit = livekit.with_asr(&asr_url, ASR_TOKEN);
        }
        let adapter = setjoin_http_adapters::meet::MeetRoute::new(
            patient(worker_app.as_deref().unwrap_or(&db.dsn))?,
            std::sync::Arc::new(common::recovery_keys()),
            "mailserver".into(),
            livekit,
        )
        // Three back-to-back checkpoints must exhaust the burst however slowly the host runs.
        .with_pinned_checkpoint_throttle();
        let routes = RouteTable::default().with(adapter);
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            routes,
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let plan = build(route, case, &seeded);
        let send = |plan: &Plan| {
            let user = if plan.actor_b { b.user } else { a.user };
            let request = Request::builder()
                .method(method)
                .uri(plan.path.clone())
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("content-type", "application/json")
                .header("x-request-id", "meet3-native")
                .header("authorization", format!("Bearer {}", token(user, "meet3-native")));
            let body = plan.body.clone();
            async move { common::send(addr, request.body(common::full(body)).unwrap()).await }
        };
        let path = api_path(&plan.path)?;
        let mut cursor = audit_start;
        for turn in 0..plan.times {
            let attempt = if turn + 1 < plan.times { "success" } else { case };
            let status = expected_status(route, attempt);
            let lang = if status < 400 || status == 502 || matches!(case, "disabled" | "drive_off") {
                None
            } else {
                Some("en")
            };
            let start = clock(&c).await?;
            let receipts = crate::common::operation_receipts(&c).await?;
            let reply = reply(send(&plan).await, status, "meet3-native", lang, case.starts_with("commit_")).await?;
            let window = Window {
                start,
                end: clock(&c).await?,
            };
            if case.starts_with("commit_") {
                let cut = tokio::time::timeout(std::time::Duration::from_secs(5), commit_wire.take().ok_or("COMMIT proxy")?).await???;
                let changed = case == "commit_after";
                assert_eq!(cut == common::commit::CommitCut::AfterCommit, changed);
                ledger("Reaped meet3 COMMIT-loss proxy")?;
            }
            assert_eq!(crate::common::operation_receipts(&c).await?, receipts);
            let after = snapshot_b(&c, &a, &b).await?;
            let pushes = events(&mut listeners, &c).await?;
            let audit = audit_rows(&c, cursor, &a, &b).await?;
            let action = Action {
                route,
                case: attempt,
                status,
                path,
                window,
                seed: &seeded,
                host: a.user,
                member: b.user,
                actor: if plan.actor_b { b.user } else { a.user },
            };
            let mut expect = Expect {
                state: baseline.clone(),
                pushes: vec![],
                calls: vec![],
                asr: vec![],
                body: Value::Null,
            };
            if status < 300 || status == 502 || matches!(attempt, "busy" | "commit_after") {
                action.apply(&mut expect, &after, &reply.body)?;
            }
            if status >= 400 {
                expect.body = action.error();
            }
            check::same("meeting response", &expect.body, &reply.body)?;
            check::same("meeting state", &expect.state, &after)?;
            check::same("meeting audit", &json!([]), &audit)?;
            check::same("meeting notifications", &json!(expect.pushes), &pushes)?;
            check::same("egress calls", &json!(expect.calls), &json!(fake.drain()))?;
            check::same("caption calls", &json!(expect.asr), &json!(asr.drain()))?;
            baseline = after;
            cursor = audit_cursor(&c).await?;
        }
        active(addr).await?;
        server.abort();
        let _ = server.await;
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    if let Some(task) = commit_wire {
        task.abort();
        let _ = task.await;
        ledger("Reaped failed meet3 COMMIT proxy")?;
    }
    clean(&c, &a, &b).await?;
    for (key, value) in saved {
        match value {
            Some(v) => {
                c.execute(
                    "UPDATE feature_toggles SET enabled=$2 WHERE key=$1",
                    &[&key, &v],
                )
                .await?;
            }
            None => {
                c.execute("DELETE FROM feature_toggles WHERE key=$1", &[&key])
                    .await?;
            }
        }
    }
    match result {
        Ok(r) => r,
        Err(p) => std::panic::resume_unwind(p),
    }
}

struct Action<'a> {
    route: &'a str,
    case: &'a str,
    status: u16,
    path: &'a str,
    window: Window,
    seed: &'a Seed,
    host: i64,
    member: i64,
    actor: i64,
}
struct Expect {
    state: Value,
    pushes: Vec<Value>,
    calls: Vec<Value>,
    asr: Vec<Value>,
    body: Value,
}

impl Action<'_> {
    fn error(&self) -> Value {
        let path = self.path;
        let plain = |detail| check::problem(self.status, "", detail);
        let invalid = |detail| check::problem(400, path, detail);
        let problem = |detail, slug, code| custom_problem(self.status, path, detail, slug, code);
        let code = match (self.route, self.case) {
            (_, "commit_before" | "commit_after") => return unknown(path),
            (_, "disabled" | "drive_off") => return plain("not found"),
            (_, "invalid_id") => return invalid("invalid meeting id"),
            (_, "invalid_pid") => return invalid("invalid presentation id"),
            (_, "bad_json" | "bad_type") => return invalid("invalid JSON"),
            (_, "no_egress") => return unavailable(path, "recording is not configured (egress runtime missing)"),
            (_, "no_asr") => return unavailable(path, "captions is not configured (ASR runtime missing)"),
            ("rec_start", "busy") => return problem("recording capacity is in use; try again shortly", "egress-busy", "egressBusy"),
            ("cap_start", "busy") => return problem("caption capacity is in use; try again shortly", "captions-busy", "captionsBusy"),
            ("rec_start", "egress_fail" | "missing_egress_id" | "blank_egress_id" | "partial_egress") => return plain("could not start the recording"),
            ("rec_stop", "egress_fail") => return plain("stopping, but the egress stop call failed; will be retried"),
            ("cap_start", "asr_fail") => return plain("could not start captions"),
            ("cap_stop", "asr_fail") => return plain("stopping, but the captions stop call failed; will be retried"),
            ("checkpoint", "throttled") => {
                return problem(
                    "checkpoint refresh throttled; retry after the Retry-After window",
                    "checkpoint-refresh-throttled",
                    "checkpointRefreshThrottled",
                )
            }
            ("ann_commit", "empty" | "oversize") => {
                return problem(
                    "annotation snapshot is not an admissible committed shape (empty, or over the stored-object bound)",
                    "annotation-not-admitted",
                    "annotation-not-admitted",
                )
            }
            ("ann_commit", "both" | "neither") => return invalid("exactly one of clear or snapshot is required"),
            ("ann_commit", "missing_field") => return invalid("presenterGeneration and checkpointSeq are required"),
            ("page", "missing_field") => return invalid("presenterGeneration, checkpointSeq and pageIndex are required"),
            ("prepare" | "rec_start", "member" | "stranger" | "missing") => "BZ185",
            ("rec_stop" | "cap_start" | "cap_stop", "member" | "stranger" | "missing") | ("ready" | "revoke", "member") => "BZ186",
            ("rec_start", "guest") => "BZ199",
            ("rec_start" | "rec_stop", "repeat" | "none" | "not_live") => "BZ200",
            ("prepare", "ended") => "BZ190",
            (_, "stranger" | "missing_pres" | "gone" | "no_rights") => "BZ272",
            (_, "member" | "bad_target") => "BZ273",
            (_, "stale" | "stale_gen" | "stale_seq" | "stale_presenter") | ("page" | "source" | "ann_commit", "repeat") => "BZ274",
            (_, "not_live" | "repeat" | "duplicate" | "wrong_state" | "already_ended" | "degraded") => "BZ275",
            (_, "out_of_range" | "huge" | "bad_digest" | "same_version") => "BZ276",
            _ => unreachable!("unaccounted meeting failure {} {}", self.route, self.case),
        };
        meet_error(path, code)
    }

    fn apply(&self, exp: &mut Expect, after: &Value, body: &Value) -> Result<(), BoxError> {
        match self.route {
            "rec_start" | "rec_stop" => self.recording(exp, after),
            "cap_start" | "cap_stop" => self.captions(exp, after),
            "checkpoint" | "ann_read" => self.read(exp),
            "prepare" => self.prepare(exp, after),
            _ => self.transition(exp, after, body),
        }
    }

    fn recording(&self, exp: &mut Expect, after: &Value) -> Result<(), BoxError> {
        let meeting = self.seed.own;
        let push = |id: i64, state: &str| {
            notice(
                self.host,
                meeting,
                "recording_state",
                json!({"recordingId":id,"state":state}),
            )
        };
        if self.route == "rec_stop" {
            let rec = &mut exp.state["meeting_recordings"][0];
            exp.pushes.push(push(fresh_id(rec)?, "stopping"));
            rec["state"] = json!("stopping");
            if self.case != "commit_after" {
                exp.calls.push(stop_egress("EG_meet3_seed"));
            }
            return Ok(());
        }
        let rec = one_added(&exp.state, after, "meeting_recordings")?;
        let id = fresh_id(rec)?;
        let start = self.window.time(rec, "started_at")?;
        let mut r = json!({"id":id,"meeting_id":meeting,"egress_id":null,"state":"requested","started_by":self.host,"started_at":start,"stopped_at":null,"staging_key":null,"size_bytes":null,"duration_ms":null,"file_node_id":null,"version_id":null,"ingest_attempts":0,"error":null});
        exp.pushes.push(push(id, "requested"));
        if self.case != "commit_after" {
            let room = row(&exp.state["meetings"], "id", meeting)?["room_name"]
                .as_str()
                .ok_or("room")?;
            let key = format!("meet-egress/{id}-{room}.mp4");
            exp.calls.push(
                json!({"service":"livekit.Egress","method":"StartRoomCompositeEgress","grant":{"roomRecord":true},"body":{"roomName":room,"layout":"grid","fileOutputs":[{"fileType":"MP4","filepath":key,"s3":{"endpoint":"http://127.0.0.1:9","bucket":"mailblobs","accessKey":"test-access","secret":"test-secret","region":"us-east-1","forcePathStyle":true}}]}}),
            );
            if self.status == 201 {
                r["state"] = json!("active");
                r["egress_id"] = json!(FAKE_EGRESS);
                r["staging_key"] = json!(key);
                exp.pushes.push(push(id, "active"));
                exp.body = json!({"recordingId":id});
            } else {
                let error = if self.case == "busy" {
                    "egress_busy"
                } else {
                    "egress start failed"
                };
                r["state"] = json!("failed");
                r["stopped_at"] = timestamp(
                    rec,
                    "stopped_at",
                    start.as_str().unwrap().parse()?,
                    self.window.end,
                )?;
                r["error"] = json!(error);
                exp.pushes.push(notice(
                    self.host,
                    meeting,
                    "recording_state",
                    json!({"recordingId":id,"state":"failed","error":error}),
                ));
            }
        }
        append(&mut exp.state, "meeting_recordings", r)
    }

    fn captions(&self, exp: &mut Expect, after: &Value) -> Result<(), BoxError> {
        let meeting = self.seed.own;
        let m = expected_row(&mut exp.state, "meetings", meeting)?;
        let start = self.route == "cap_start";
        let changed = m["settings"]["captionsOn"].as_bool().unwrap_or(false) != start;
        let bot = format!("cc:{meeting}");
        let push = |on: bool| {
            notice(
                self.host,
                meeting,
                "captions_state",
                json!({"on":on,"botIdentity":bot}),
            )
        };
        if changed {
            m["settings"]["captionsOn"] = json!(start);
            if start {
                m["settings"]["captionsSince"] = self.window.time(
                    &row(&after["meetings"], "id", meeting)?["settings"],
                    "captionsSince",
                )?;
            }
            exp.pushes.push(push(start));
        }
        if (start && !changed) || matches!(self.case, "commit_after" | "no_asr") {
            return Ok(());
        }
        let room = &m["room_name"];
        let mut body = json!({"room":room});
        if start {
            body["token"] = json!({"header":{"alg":"HS256","typ":"JWT"},"claims":{"iss":KEY,"sub":bot,"identity":bot,"name":"Captions","video":{"room":room,"roomJoin":true,"canPublish":false,"canSubscribe":true,"canPublishData":true,"canUpdateOwnMetadata":false},"ttl":14400,"iat_equals_nbf":true}});
        }
        exp.asr
            .push(json!({"method":"POST","path":if start{"/start"}else{"/stop"},"authorization":"Bearer <asr-token>","body":body}));
        if start && self.status >= 400 {
            m["settings"]["captionsOn"] = json!(false);
            exp.pushes.push(push(false));
        }
        Ok(())
    }

    fn read(&self, exp: &mut Expect) -> Result<(), BoxError> {
        let id = self.seed.pres;
        if self.route == "ann_read" {
            let snapshot = exp.state["meeting_presentation_annotations"].as_array().unwrap().last().map(|a| {
                json!({
                    "snapshotRef":a["snapshot_path"],"sha256":a["content_sha256"],"byteSize":a["byte_size"],
                    "checkpointSeq":a["checkpoint_seq"],"presenterGeneration":a["presenter_generation"],"content":a["content"],"createdAt":a["created_at"]
                })
            });
            exp.body = json!({"presentationId":id,"snapshot":snapshot});
            return Ok(());
        }
        let p = row(&exp.state["meeting_presentations"], "id", id)?;
        let actor = row(&exp.state["meeting_participants"], "user_id", self.actor)?;
        let history: Vec<_> = exp.state["meeting_presentation_events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                json!({
                    "checkpointSeq":e["checkpoint_seq"],"presenterGeneration":e["presenter_generation"],"kind":e["kind"],"payload":e["payload"],"createdAt":e["created_at"]
                })
            })
            .collect();
        exp.body = fact(p);
        exp.body.as_object_mut().unwrap().extend(
            json!({
                "meetingId":self.seed.own,"presenterParticipantId":p["presenter_participant_id"],"manifestDigest":p["manifest_digest"],"driveNodeId":p["drive_node_id"],
                "driveVersionId":p["drive_version_id"],"sourceSha256":p["source_sha256"],"annotationSnapshotRef":p["annotation_snapshot_ref"],"startedAt":p["started_at"],
                "endedAt":p["ended_at"],"myParticipantId":actor["id"],"amPresenter":actor["id"]==p["presenter_participant_id"],"events":history
            })
            .as_object()
            .unwrap()
            .clone(),
        );
        Ok(())
    }

    fn prepare(&self, exp: &mut Expect, after: &Value) -> Result<(), BoxError> {
        let p = one_added(&exp.state, after, "meeting_presentations")?;
        let id = fresh_id(p)?;
        let at = self.window.time(p, "created_at")?;
        let presenter = fresh_id(row(
            &exp.state["meeting_participants"],
            "user_id",
            self.host,
        )?)?;
        let state = json!({"id":id,"meeting_id":self.seed.own,"drive_node_id":self.seed.node,"drive_version_id":self.seed.version,
            "source_sha256":"ab".repeat(32),"manifest_digest":DIGEST,"manifest_generation":1,"status":"PREPARING","presenter_participant_id":presenter,
            "presenter_generation":1,"page_index":0,"checkpoint_seq":0,"annotation_snapshot_ref":null,"recording_capture_mode":null,"initiated_by":self.host,
            "last_actor_user_id":self.host,"started_at":null,"ended_at":null,"created_at":at,"updated_at":at,"reducer_state_version":1});
        let mut push = fact(&state);
        push["driveNodeId"] = json!(self.seed.node);
        push["driveVersionId"] = json!(self.seed.version);
        for uid in [self.host, self.member] {
            exp.pushes.push(notice(
                uid,
                self.seed.own,
                "presentation_state",
                push.clone(),
            ));
        }
        append(&mut exp.state, "meeting_presentations", state)?;
        exp.body = json!({"checkpointSeq":0,"presentationId":id,"status":"PREPARING"});
        Ok(())
    }

    fn transition(&self, exp: &mut Expect, after: &Value, body: &Value) -> Result<(), BoxError> {
        let meeting = self.seed.own;
        let id = self.seed.pres;
        let actor = fresh_id(row(
            &exp.state["meeting_participants"],
            "user_id",
            self.actor,
        )?)?;
        let event = one_added(&exp.state, after, "meeting_presentation_events")?;
        let at = self.window.time(event, "created_at")?;
        let mut p = row(&exp.state["meeting_presentations"], "id", id)?.clone();
        let seq = p["checkpoint_seq"].as_i64().unwrap() + 1;
        p["checkpoint_seq"] = json!(seq);
        p["updated_at"] = at.clone();
        p["last_actor_user_id"] = json!(self.actor);
        let mut frame_payload = None;
        let (kind, payload) = match self.route {
            "ready" => {
                p["status"] = json!("READY");
                ("ready", json!({"manifestDigest":DIGEST}))
            }
            "start" => {
                p["status"] = json!("ACTIVE");
                p["started_at"] = at.clone();
                ("start", json!({"pageIndex":0}))
            }
            "page" => {
                p["page_index"] = json!(3);
                frame_payload = Some(json!({"pageIndex":3}));
                ("page.changed", json!({"pageIndex":3}))
            }
            "presenter" => {
                p["presenter_participant_id"] = json!(self.seed.member_participant);
                p["presenter_generation"] = json!(p["presenter_generation"].as_i64().unwrap() + 1);
                (
                    if self.case == "takeover" {
                        "presenter.takeover"
                    } else {
                        "presenter.granted"
                    },
                    json!({"targetParticipantId":self.seed.member_participant,"targetRole":"member"}),
                )
            }
            "source" => {
                p["drive_version_id"] = json!(self.seed.other_version);
                p["source_sha256"] = json!("cd".repeat(32));
                p["manifest_generation"] = json!(2);
                p["page_index"] = json!(0);
                frame_payload = Some(json!({"manifestGeneration":2,"pageIndex":0}));
                (
                    "source.switched",
                    json!({"driveNodeId":self.seed.node,"driveVersionId":self.seed.other_version,"manifestDigest":DIGEST,"manifestGeneration":2}),
                )
            }
            "degrade" => {
                p["status"] = json!("DEGRADED");
                (
                    "fallback.changed",
                    json!({"degraded":true,"reason":if self.case=="no_reason"{"renderer lost"}else{"renderer lost <b>"}}),
                )
            }
            "recover" => {
                p["status"] = json!("ACTIVE");
                ("fallback.changed", json!({"degraded":false}))
            }
            "pres_end" => {
                p["status"] = json!(if self.case == "cancel" {
                    "CANCELLED"
                } else {
                    "ENDED"
                });
                p["ended_at"] = at.clone();
                ("end", json!({"status":p["status"]}))
            }
            "revoke" => {
                p["status"] = json!("REVOKED");
                p["ended_at"] = at.clone();
                (
                    "end",
                    json!({"status":"REVOKED","reason":if self.case=="no_reason"{"presentationAccessRevoked"}else{"policy"}}),
                )
            }
            "ann_commit" if self.case == "clear" => {
                p["annotation_snapshot_ref"] = Value::Null;
                ("annotation.cleared", Value::Null)
            }
            "ann_commit" => {
                let text = if self.case == "unicode" {
                    r#"{"label":"中文 😀"}"#
                } else {
                    r#"{"strokes":[1,2,3]}"#
                };
                let digest = format!("{:x}", Sha256::digest(text.as_bytes()));
                let path = format!("annotations/p{id}-s{seq}.json");
                p["annotation_snapshot_ref"] = json!(path);
                let aid = fresh_id(one_added(
                    &exp.state,
                    after,
                    "meeting_presentation_annotations",
                )?)?;
                append(
                    &mut exp.state,
                    "meeting_presentation_annotations",
                    json!({"id":aid,"presentation_id":id,"meeting_id":meeting,"checkpoint_seq":seq,"presenter_generation":p["presenter_generation"],
                    "actor_user_id":self.actor,"actor_participant_id":actor,"snapshot_path":path,"content":text,"content_sha256":digest,"byte_size":text.len(),"created_at":at}),
                )?;
                let annotation = json!({"snapshotRef":path,"sha256":digest,"byteSize":text.len()});
                frame_payload = Some(annotation.clone());
                ("annotation.committed", annotation)
            }
            _ => unreachable!("unknown presentation verb"),
        };
        let state = fact(&p);
        for uid in [self.host, self.member] {
            exp.pushes
                .push(notice(uid, meeting, "presentation_state", state.clone()));
        }
        append(
            &mut exp.state,
            "meeting_presentation_events",
            json!({"id":fresh_id(event)?,"presentation_id":id,"meeting_id":meeting,"checkpoint_seq":seq,
            "presenter_generation":p["presenter_generation"],"kind":kind,"actor_user_id":self.actor,"actor_participant_id":actor,"payload":payload,"created_at":at}),
        )?;
        let sent = self.window.second(&body["frame"], "sentAt")?;
        let mut frame = json!({"t":"presentation","v":1,"presentationId":id.to_string(),"checkpointSeq":seq,"presenterGeneration":p["presenter_generation"],"kind":kind,"sentAt":sent});
        if let Some(value) = frame_payload {
            frame["payload"] = value;
        }
        *expected_row(&mut exp.state, "meeting_presentations", id)? = p;
        exp.body = state;
        exp.body["frame"] = frame;
        if kind == "annotation.committed" {
            exp.body["annotation"] = payload;
        }
        Ok(())
    }
}

fn fact(p: &Value) -> Value {
    json!({"presentationId":p["id"],"status":p["status"],"checkpointSeq":p["checkpoint_seq"],"presenterGeneration":p["presenter_generation"],"pageIndex":p["page_index"],"manifestGeneration":p["manifest_generation"]})
}
