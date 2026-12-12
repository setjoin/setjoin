//! Local capture, semantic package and replay reads, and the admin recording registry.
use crate::common;
use crate::meet_checks::*;
use jiff::Timestamp;
use setjoin_conformance::check;
#[path = "common/meet_fixture.rs"]
mod meet_fixture;
use common::BoxError;
use futures_util::FutureExt;
use hyper::Request;
use meet_fixture::{audit_rows, cleanup, events, ledger, snapshot, token};
use serde_json::{json, Value};
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use sha2::{Digest, Sha256};

macro_rules! cases {
    ($($name:ident = $route:literal, $case:literal;)*) => {$(
        #[tokio::test]
        async fn $name() -> Result<(), BoxError> {
            run($route, $case).await
        }
    )*};
}
cases! {
    lease_success = "lease", "success";
    lease_repeat = "lease", "repeat";
    lease_min_seconds = "lease", "min_seconds";
    lease_max_seconds = "lease", "max_seconds";
    lease_null_seconds = "lease", "null_seconds";
    lease_both_surfaces = "lease", "both_surfaces";
    lease_unicode_device = "lease", "unicode_device";
    lease_cohost = "lease", "cohost";
    lease_other_device = "lease", "other_device";
    lease_member = "lease", "member";
    lease_stranger = "lease", "stranger";
    lease_invalid_id = "lease", "invalid_id";
    lease_missing = "lease", "missing";
    lease_not_live = "lease", "not_live";
    lease_ended = "lease", "ended";
    lease_guest = "lease", "guest";
    lease_flag_off = "lease", "flag_off";
    lease_bad_json = "lease", "bad_json";
    lease_bad_type = "lease", "bad_type";
    lease_no_device = "lease", "no_device";
    lease_long_device = "lease", "long_device";
    lease_no_surfaces = "lease", "no_surfaces";
    lease_bad_surface = "lease", "bad_surface";
    lease_dup_surface = "lease", "dup_surface";
    lease_no_producer = "lease", "no_producer";
    lease_no_api = "lease", "no_api";
    lease_low_seconds = "lease", "low_seconds";
    lease_high_seconds = "lease", "high_seconds";
    lease_commit_before = "lease", "commit_before";
    lease_commit_after = "lease", "commit_after";
    heartbeat_success = "heartbeat", "success";
    heartbeat_repeat = "heartbeat", "repeat";
    heartbeat_disk = "heartbeat", "disk";
    heartbeat_default_state = "heartbeat", "default_state";
    heartbeat_stopping = "heartbeat", "stopping";
    heartbeat_stopped_frame = "heartbeat", "stopped_frame";
    heartbeat_regress = "heartbeat", "regress";
    heartbeat_stale_gen = "heartbeat", "stale_gen";
    heartbeat_after_stop = "heartbeat", "after_stop";
    heartbeat_expired = "heartbeat", "expired";
    heartbeat_ended = "heartbeat", "ended";
    heartbeat_member = "heartbeat", "member";
    heartbeat_stranger = "heartbeat", "stranger";
    heartbeat_missing_rec = "heartbeat", "missing_rec";
    heartbeat_invalid_id = "heartbeat", "invalid_id";
    heartbeat_invalid_rid = "heartbeat", "invalid_rid";
    heartbeat_flag_off = "heartbeat", "flag_off";
    heartbeat_bad_json = "heartbeat", "bad_json";
    heartbeat_bad_type = "heartbeat", "bad_type";
    heartbeat_bad_state = "heartbeat", "bad_state";
    heartbeat_zero_seq = "heartbeat", "zero_seq";
    heartbeat_commit_before = "heartbeat", "commit_before";
    heartbeat_commit_after = "heartbeat", "commit_after";
    lstop_success = "lstop", "success";
    lstop_revoked = "lstop", "revoked";
    lstop_gen_match = "lstop", "gen_match";
    lstop_stale_gen = "lstop", "stale_gen";
    lstop_bad_reason = "lstop", "bad_reason";
    lstop_already = "lstop", "already";
    lstop_repeat = "lstop", "repeat";
    lstop_cohost = "lstop", "cohost";
    lstop_member = "lstop", "member";
    lstop_stranger = "lstop", "stranger";
    lstop_missing_rec = "lstop", "missing_rec";
    lstop_invalid_id = "lstop", "invalid_id";
    lstop_invalid_rid = "lstop", "invalid_rid";
    lstop_flag_off = "lstop", "flag_off";
    lstop_bad_json = "lstop", "bad_json";
    lstop_bad_type = "lstop", "bad_type";
    lstop_commit_before = "lstop", "commit_before";
    lstop_commit_after = "lstop", "commit_after";
    register_success = "register", "success";
    register_repeat = "register", "repeat";
    register_reregister = "register", "reregister";
    register_interrupted = "register", "interrupted";
    register_failed_segment = "register", "failed_segment";
    register_registered_state = "register", "registered_state";
    register_no_recording_id = "register", "no_recording_id";
    register_member = "register", "member";
    register_stranger = "register", "stranger";
    register_not_stopped = "register", "not_stopped";
    register_missing_rec = "register", "missing_rec";
    register_invalid_id = "register", "invalid_id";
    register_invalid_rid = "register", "invalid_rid";
    register_flag_off = "register", "flag_off";
    register_bad_json = "register", "bad_json";
    register_bad_type = "register", "bad_type";
    register_array_body = "register", "array_body";
    register_null_body = "register", "null_body";
    register_oversize = "register", "oversize";
    register_schema = "register", "schema";
    register_mode = "register", "mode";
    register_uploaded = "register", "uploaded";
    register_uploaded_absent = "register", "uploaded_absent";
    register_policy = "register", "policy";
    register_meeting_mismatch = "register", "meeting_mismatch";
    register_recording_mismatch = "register", "recording_mismatch";
    register_state_bad = "register", "state_bad";
    register_no_end = "register", "no_end";
    register_no_start = "register", "no_start";
    register_ends_early = "register", "ends_early";
    register_registered_no_time = "register", "registered_no_time";
    register_no_platform = "register", "no_platform";
    register_no_surfaces = "register", "no_surfaces";
    register_bad_surface = "register", "bad_surface";
    register_dup_surface = "register", "dup_surface";
    register_no_segments = "register", "no_segments";
    register_capturing_segment = "register", "capturing_segment";
    register_seq_zero = "register", "seq_zero";
    register_flat_interval = "register", "flat_interval";
    register_wall_backwards = "register", "wall_backwards";
    register_short_sha = "register", "short_sha";
    register_nonhex_sha = "register", "nonhex_sha";
    register_no_size = "register", "no_size";
    register_no_mime = "register", "no_mime";
    register_no_reason = "register", "no_reason";
    register_bad_observed_sha = "register", "bad_observed_sha";
    register_unknown_segment_state = "register", "unknown_segment_state";
    register_fabricated_coverage = "register", "fabricated_coverage";
    register_gap_drift = "register", "gap_drift";
    register_overlap = "register", "overlap";
    register_digest_wrong = "register", "digest_wrong";
    register_digest_absent = "register", "digest_absent";
    register_digest_null = "register", "digest_null";
    register_number_literal = "register", "number_literal";
    register_unicode_text = "register", "unicode_text";
    register_commit_before = "register", "commit_before";
    register_commit_after = "register", "commit_after";
    sem_package_active = "sem_package", "active";
    sem_package_stopped = "sem_package", "stopped";
    sem_package_registered = "sem_package", "registered";
    sem_package_member = "sem_package", "member";
    sem_package_stranger = "sem_package", "stranger";
    sem_package_missing_rec = "sem_package", "missing_rec";
    sem_package_invalid_id = "sem_package", "invalid_id";
    sem_package_invalid_rid = "sem_package", "invalid_rid";
    sem_package_flag_off = "sem_package", "flag_off";
    sem_replay_active = "sem_replay", "active";
    sem_replay_stopped = "sem_replay", "stopped";
    sem_replay_registered = "sem_replay", "registered";
    sem_replay_member = "sem_replay", "member";
    sem_replay_stranger = "sem_replay", "stranger";
    sem_replay_missing_rec = "sem_replay", "missing_rec";
    sem_replay_invalid_id = "sem_replay", "invalid_id";
    sem_replay_invalid_rid = "sem_replay", "invalid_rid";
    sem_replay_flag_off = "sem_replay", "flag_off";
    registry_success = "registry", "success";
    registry_repeat = "registry", "repeat";
    registry_state = "registry", "state";
    registry_meeting = "registry", "meeting";
    registry_both = "registry", "both";
    registry_empty_params = "registry", "empty_params";
    registry_no_match = "registry", "no_match";
    registry_unknown_meeting = "registry", "unknown_meeting";
    registry_semicolon = "registry", "semicolon";
    registry_encoded = "registry", "encoded";
    registry_encoded_filter = "registry", "encoded_filter";
    registry_scoped = "registry", "scoped";
    registry_features_off = "registry", "features_off";
    registry_denied = "registry", "denied";
    registry_non_admin = "registry", "non_admin";
    registry_bad_meeting = "registry", "bad_meeting";
}

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const KEY: &str = "meet4-key";
const SECRET: &str = "meet4-secret-meet4-secret-meet4-secret";

fn route_spec(route: &str) -> (&'static str, &'static str) {
    match route {
        "lease" => ("POST", "/meet/{id}/local/lease"),
        "heartbeat" => ("POST", "/meet/{id}/local/{rid}/heartbeat"),
        "lstop" => ("POST", "/meet/{id}/local/{rid}/stop"),
        "register" => ("POST", "/meet/{id}/local/{rid}/register"),
        "sem_package" => ("GET", "/meet/{id}/semantic/{rid}/package"),
        "sem_replay" => ("GET", "/meet/{id}/semantic/{rid}/replay"),
        "registry" => ("GET", "/admin/meet/recordings"),
        _ => unreachable!("unknown meet route"),
    }
}

fn expected_status(route: &str, case: &str) -> u16 {
    if case.starts_with("commit_") {
        return 503;
    }
    match (route, case) {
        ("heartbeat", "after_stop")
        | ("heartbeat", "default_state")
        | ("heartbeat", "disk")
        | ("heartbeat", "ended")
        | ("heartbeat", "expired")
        | ("heartbeat", "repeat")
        | ("heartbeat", "stopped_frame")
        | ("heartbeat", "stopping")
        | ("heartbeat", "success")
        | ("lstop", "already")
        | ("lstop", "cohost")
        | ("lstop", "gen_match")
        | ("lstop", "repeat")
        | ("lstop", "revoked")
        | ("lstop", "success")
        | ("register", "failed_segment")
        | ("register", "interrupted")
        | ("register", "no_recording_id")
        | ("register", "number_literal")
        | ("register", "registered_state")
        | ("register", "repeat")
        | ("register", "success")
        | ("register", "unicode_text")
        | ("registry", "both")
        | ("registry", "empty_params")
        | ("registry", "encoded_filter")
        | ("registry", "features_off")
        | ("registry", "meeting")
        | ("registry", "no_match")
        | ("registry", "repeat")
        | ("registry", "scoped")
        | ("registry", "semicolon")
        | ("registry", "state")
        | ("registry", "success")
        | ("registry", "unknown_meeting")
        | ("sem_package", "active")
        | ("sem_package", "flag_off")
        | ("sem_package", "member")
        | ("sem_package", "registered")
        | ("sem_package", "stopped")
        | ("sem_replay", "active")
        | ("sem_replay", "flag_off")
        | ("sem_replay", "member")
        | ("sem_replay", "registered")
        | ("sem_replay", "stopped") => 200,
        ("lease", "both_surfaces")
        | ("lease", "cohost")
        | ("lease", "max_seconds")
        | ("lease", "min_seconds")
        | ("lease", "null_seconds")
        | ("lease", "repeat")
        | ("lease", "success")
        | ("lease", "unicode_device") => 201,
        ("heartbeat", "bad_json")
        | ("heartbeat", "bad_type")
        | ("heartbeat", "invalid_id")
        | ("heartbeat", "invalid_rid")
        | ("lease", "bad_json")
        | ("lease", "bad_type")
        | ("lease", "invalid_id")
        | ("lstop", "bad_json")
        | ("lstop", "bad_type")
        | ("lstop", "invalid_id")
        | ("lstop", "invalid_rid")
        | ("register", "array_body")
        | ("register", "bad_json")
        | ("register", "bad_type")
        | ("register", "invalid_id")
        | ("register", "invalid_rid")
        | ("registry", "encoded")
        | ("registry", "bad_meeting")
        | ("sem_package", "invalid_id")
        | ("sem_package", "invalid_rid")
        | ("sem_replay", "invalid_id")
        | ("sem_replay", "invalid_rid") => 400,
        ("lease", "guest")
        | ("lstop", "member")
        | ("register", "bad_observed_sha")
        | ("register", "bad_surface")
        | ("register", "capturing_segment")
        | ("register", "digest_absent")
        | ("register", "digest_null")
        | ("register", "digest_wrong")
        | ("register", "dup_surface")
        | ("register", "ends_early")
        | ("register", "fabricated_coverage")
        | ("register", "flat_interval")
        | ("register", "gap_drift")
        | ("register", "meeting_mismatch")
        | ("register", "member")
        | ("register", "mode")
        | ("register", "no_end")
        | ("register", "no_mime")
        | ("register", "no_platform")
        | ("register", "no_reason")
        | ("register", "no_segments")
        | ("register", "no_size")
        | ("register", "no_start")
        | ("register", "no_surfaces")
        | ("register", "nonhex_sha")
        | ("register", "null_body")
        | ("register", "overlap")
        | ("register", "policy")
        | ("register", "recording_mismatch")
        | ("register", "registered_no_time")
        | ("register", "reregister")
        | ("register", "schema")
        | ("register", "seq_zero")
        | ("register", "short_sha")
        | ("register", "state_bad")
        | ("register", "unknown_segment_state")
        | ("register", "uploaded")
        | ("register", "uploaded_absent")
        | ("register", "wall_backwards")
        | ("registry", "denied")
        | ("registry", "non_admin") => 403,
        ("heartbeat", "flag_off")
        | ("lease", "flag_off")
        | ("lease", "member")
        | ("lease", "missing")
        | ("lease", "stranger")
        | ("lstop", "flag_off")
        | ("register", "flag_off") => 404,
        ("heartbeat", "member")
        | ("heartbeat", "missing_rec")
        | ("heartbeat", "stale_gen")
        | ("heartbeat", "stranger")
        | ("lease", "ended")
        | ("lease", "not_live")
        | ("lease", "other_device")
        | ("lstop", "missing_rec")
        | ("lstop", "stale_gen")
        | ("lstop", "stranger")
        | ("register", "missing_rec")
        | ("register", "stranger")
        | ("sem_package", "missing_rec")
        | ("sem_package", "stranger")
        | ("sem_replay", "missing_rec")
        | ("sem_replay", "stranger") => 409,
        ("register", "oversize") => 413,
        ("heartbeat", "bad_state")
        | ("heartbeat", "regress")
        | ("heartbeat", "zero_seq")
        | ("lease", "bad_surface")
        | ("lease", "dup_surface")
        | ("lease", "high_seconds")
        | ("lease", "long_device")
        | ("lease", "low_seconds")
        | ("lease", "no_api")
        | ("lease", "no_device")
        | ("lease", "no_producer")
        | ("lease", "no_surfaces")
        | ("lstop", "bad_reason")
        | ("register", "not_stopped") => 422,
        other => panic!("unaccounted case {other:?}"),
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

fn admin_token(user: i64, jti: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let source = token(user, jti);
    let fields = source.split('.').collect::<Vec<_>>();
    let mut claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(fields[1]).unwrap()).unwrap();
    claims["admin"] = json!(true);
    claims["perms"] = json!(["forged.permission"]);
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let key = SigningKey::from_slice(&[0x11; 32]).unwrap();
    let signature: p256::ecdsa::Signature = key.sign(format!("{}.{payload}", fields[0]).as_bytes());
    format!(
        "{}.{payload}.{}",
        fields[0],
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

async fn scalar(c: &tokio_postgres::Client, sql: &str) -> Result<Value, BoxError> {
    let raw: String = c.query_one(sql, &[]).await?.get(0);
    Ok(serde_json::from_str(&raw)?)
}

const DEVICE: &str = "meet4-device";
const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn needs_lease(route: &str, case: &str) -> bool {
    match route {
        "heartbeat" | "lstop" | "register" | "sem_package" | "sem_replay" => true,
        "lease" => case == "other_device",
        _ => false,
    }
}

/// Whether the seeded lease is already stopped when the request arrives.
fn stopped(route: &str, case: &str) -> bool {
    match route {
        "register" => case != "not_stopped",
        "sem_package" | "sem_replay" => matches!(
            case,
            "stopped"
                | "registered"
                | "member"
                | "stranger"
                | "missing_rec"
                | "invalid_id"
                | "invalid_rid"
                | "flag_off"
        ),
        "heartbeat" => case == "after_stop",
        "lstop" => case == "already",
        _ => false,
    }
}

struct Seed {
    own: i64,
    rec: i64,
    generation: i64,
}

fn descriptor(meeting: i64, rec: i64, variant: &str) -> Vec<u8> {
    let seg = |seq: i64, start: i64, end: i64, sha: &str| {
        json!({"seq":seq,"state":"verified","contentSha256":sha,"byteSize":1000+seq,
            "mimeType":"audio/webm","codec":"opus","container":"webm",
            "interval":{"startMs":start,"endMs":end},
            "wallStartUnixMs":1700000000000i64+start,"wallEndUnixMs":1700000000000i64+end,
            "interruptReason":null})
    };
    let mut d = json!({
        "schema":"sjrec-local-v1","meetingId":meeting,"recordingId":rec,
        "packageState":"finalized","captureMode":"local_registered","policyMode":"local_only",
        "surfaces":["microphone"],
        "producer":{"platform":"electron","platformVersion":"33","captureApiVersion":"1"},
        "startedAtUnixMs":1700000000000i64,"endedAtUnixMs":1700000060000i64,
        "registeredAtUnixMs":null,
        "segments":[seg(1,0,30000,SHA_A),seg(2,30000,60000,SHA_B)],
        "uploadedToDrive":false,
        "coverage":{"available":[{"startMs":0,"endMs":60000}],"gaps":[]},
        "integrityDigest":null
    });
    let mut seal = true;
    match variant {
        "interrupted" => {
            d["packageState"] = json!("interrupted");
            let mut cut = seg(2, 30000, 45000, SHA_B);
            cut["state"] = json!("interrupted");
            cut["interruptReason"] = json!("device sleep");
            d["segments"] = json!([seg(1, 0, 30000, SHA_A), cut]);
            d["coverage"] = json!({"available":[{"startMs":0,"endMs":30000}],"gaps":[{"startMs":30000,"endMs":45000}]});
        }
        "failed_segment" => {
            let mut cut = seg(2, 30000, 60000, SHA_B);
            cut["state"] = json!("failed");
            cut["contentSha256"] = json!(null);
            cut["byteSize"] = json!(null);
            cut["interruptReason"] = json!("digest mismatch");
            d["segments"] = json!([seg(1, 0, 30000, SHA_A), cut]);
            d["coverage"] = json!({"available":[{"startMs":0,"endMs":30000}],"gaps":[{"startMs":30000,"endMs":60000}]});
        }
        "registered_state" => {
            d["packageState"] = json!("registered");
            d["registeredAtUnixMs"] = json!(1700000070000i64);
        }
        "registered_no_time" => d["packageState"] = json!("registered"),
        "reregister" => d["policyMode"] = json!("server_only"),
        "no_recording_id" => d["recordingId"] = json!(null),
        "schema" => d["schema"] = json!("sjrec-local-v2"),
        "mode" => d["captureMode"] = json!("server_audio"),
        "uploaded" => d["uploadedToDrive"] = json!(true),
        "uploaded_absent" => {
            d.as_object_mut().unwrap().remove("uploadedToDrive");
        }
        "policy" => d["policyMode"] = json!("anything"),
        "meeting_mismatch" => d["meetingId"] = json!(424242),
        "recording_mismatch" => d["recordingId"] = json!(424242),
        "state_bad" => d["packageState"] = json!("open"),
        "no_end" => d["endedAtUnixMs"] = json!(null),
        "no_start" => d["startedAtUnixMs"] = json!(0),
        "ends_early" => d["endedAtUnixMs"] = json!(1600000000000i64),
        "no_platform" => d["producer"]["platform"] = json!(""),
        "no_surfaces" => d["surfaces"] = json!([]),
        "bad_surface" => d["surfaces"] = json!(["camera"]),
        "dup_surface" => d["surfaces"] = json!(["microphone", "microphone"]),
        "no_segments" => {
            d["segments"] = json!([]);
            d["coverage"] = json!({"available":[],"gaps":[]});
        }
        "capturing_segment" => d["segments"][1]["state"] = json!("capturing"),
        "seq_zero" => d["segments"][0]["seq"] = json!(0),
        "flat_interval" => d["segments"][0]["interval"]["endMs"] = json!(0),
        "wall_backwards" => d["segments"][0]["wallEndUnixMs"] = json!(1),
        "short_sha" => d["segments"][0]["contentSha256"] = json!("abc"),
        "nonhex_sha" => d["segments"][0]["contentSha256"] = json!(format!("{}g", &SHA_A[..63])),
        "no_size" => d["segments"][0]["byteSize"] = json!(0),
        "no_mime" => d["segments"][0]["mimeType"] = json!(""),
        "no_reason" => {
            d["segments"][1]["state"] = json!("interrupted");
            d["segments"][1]["interruptReason"] = json!(null);
        }
        "bad_observed_sha" => {
            d["segments"][1]["state"] = json!("failed");
            d["segments"][1]["contentSha256"] = json!("zz");
            d["segments"][1]["interruptReason"] = json!("lost");
        }
        "unknown_segment_state" => d["segments"][1]["state"] = json!("weird"),
        "fabricated_coverage" => d["coverage"]["available"][0]["endMs"] = json!(50000),
        "gap_drift" => d["coverage"]["gaps"] = json!([{"startMs":1,"endMs":2}]),
        "overlap" => {
            d["segments"][1]["interval"]["startMs"] = json!(20000);
            d["coverage"] = json!({"available":[{"startMs":0,"endMs":60000}],"gaps":[]});
        }
        "unicode_text" => {
            d["producer"]["platformVersion"] = json!("33 <&> \u{4e2d}\u{6587} \u{1f600} \u{2028}");
        }
        "digest_absent" => {
            d.as_object_mut().unwrap().remove("integrityDigest");
            seal = false;
        }
        "digest_null" => seal = false,
        "digest_wrong" => {
            seal = false;
            d["integrityDigest"] = json!(SHA_A);
        }
        // A number literal is sealed verbatim: a parser that re-renders -0.0 as -0 breaks the digest.
        "number_literal" => d["extra"] = json!(-0.0),
        _ => {}
    }
    if seal {
        d["integrityDigest"] = json!(null);
        let sum = Sha256::digest(d.to_string().as_bytes());
        d["integrityDigest"] = json!(sum.iter().map(|b| format!("{b:02x}")).collect::<String>());
    }
    d.to_string().into_bytes()
}

async fn seed(
    c: &tokio_postgres::Client,
    a: &fixture::Account,
    b: &fixture::Account,
    route: &str,
    case: &str,
) -> Result<Seed, BoxError> {
    let mut out = Seed {
        own: 0,
        rec: 0,
        generation: 0,
    };
    if route == "registry" {
        let title = "Meet4 <registry> & 'q'";
        let m1 = scalar(
            c,
            &format!("SELECT meeting_create({},$q${title}$q$)::text", a.user),
        )
        .await?;
        let m2 = scalar(
            c,
            &format!("SELECT meeting_create({},'Meet4 other')::text", b.user),
        )
        .await?;
        out.own = m1["meetingId"].as_i64().unwrap();
        let other = m2["meetingId"].as_i64().unwrap();
        for (meeting, user, state, size, duration, error) in [
            (
                out.own,
                a.user,
                "active",
                None::<i64>,
                None::<i64>,
                None::<&str>,
            ),
            (out.own, a.user, "ready", Some(123456), Some(5000), None),
            (other, b.user, "failed", None, None, Some("<boom> & \"x\"")),
        ] {
            let who = if user == a.user { "owner" } else { "foreign" };
            let egress = format!("EG_meet4_{who}_{state}");
            c.execute(
                "INSERT INTO meeting_recordings(meeting_id,egress_id,state,started_by,staging_key,size_bytes,duration_ms,error,stopped_at) \
                 VALUES($1,$2,$3,$4,'meet-egress/seed.mp4',$5,$6,$7, CASE WHEN $3 IN ('ready','failed') THEN now() END)",
                &[&meeting, &egress, &state, &user, &size, &duration, &error],
            )
            .await?;
        }
        return Ok(out);
    }
    let own = scalar(
        c,
        &format!(
            "SELECT meeting_create({},'Meet4 seed owner'{})::text",
            a.user,
            if (route, case) == ("lease", "guest") {
                ",NULL,NULL,NULL,NULL,true"
            } else {
                ""
            }
        ),
    )
    .await?;
    out.own = own["meetingId"].as_i64().unwrap();
    let slug = own["slug"].as_str().unwrap().to_owned();
    if !matches!((route, case), ("lease", "not_live")) {
        c.execute(&format!("SELECT meeting_join({},{})", a.user, out.own), &[])
            .await?;
        c.execute(
            &format!(
                "SELECT meeting_participant_event(room_name,'room_started',NULL) FROM meetings WHERE id={}",
                out.own
            ),
            &[],
        )
        .await?;
    }
    if (route, case) == ("lease", "ended") {
        c.execute(
            "UPDATE meetings SET state='ended', ended_at=now() WHERE id=$1",
            &[&out.own],
        )
        .await?;
    }
    let role = match case {
        "cohost" => Some("cohost"),
        "member" => Some("member"),
        _ => None,
    };
    if let Some(role) = role {
        c.execute(
            "INSERT INTO meeting_participants(meeting_id,user_id,identity,role,joined_at) VALUES($1,$2,'u:'||$2::bigint::text,$3,now())",
            &[&out.own, &b.user, &role],
        )
        .await?;
    }
    if (route, case) == ("lease", "guest") {
        let made = scalar(
            c,
            &format!("SELECT meeting_join_request_create('{slug}','Meet4 guest')::text"),
        )
        .await?;
        let id = made["requestId"].as_i64().unwrap();
        c.execute(&format!("SELECT meeting_admit({},{id})", a.user), &[])
            .await?;
    }
    if needs_lease(route, case) {
        let device = if (route, case) == ("lease", "other_device") {
            "meet4-first"
        } else {
            DEVICE
        };
        let lease = scalar(
            c,
            &format!(
                "SELECT meeting_local_capture_lease_acquire({},{},'{device}','[\"microphone\"]','{{\"platform\":\"electron\",\"platformVersion\":\"33\",\"captureApiVersion\":\"1\"}}',10)::text",
                a.user, out.own
            ),
        )
        .await?;
        out.rec = lease["recordingId"].as_i64().unwrap();
        out.generation = lease["leaseGeneration"].as_i64().unwrap();
    }
    if route == "heartbeat" && case == "regress" {
        c.execute(
            &format!(
                "SELECT meeting_local_capture_lease_heartbeat({},{},{},{},5,'capturing',NULL)",
                a.user, out.own, out.rec, out.generation
            ),
            &[],
        )
        .await?;
    }
    if stopped(route, case) {
        c.execute(
            &format!(
                "SELECT meeting_local_capture_lease_stop({},{},{},NULL,'user_stop')",
                a.user, out.own, out.rec
            ),
            &[],
        )
        .await?;
    }
    if case == "registered" && route.starts_with("sem_") {
        let text = String::from_utf8(descriptor(out.own, out.rec, "success"))?;
        c.execute(
            &format!(
                "SELECT meeting_local_capture_register({},{},{},$d${text}$d$::jsonb)",
                a.user, out.own, out.rec
            ),
            &[],
        )
        .await?;
    }
    if (route, case) == ("heartbeat", "expired") {
        c.execute(
            "UPDATE meeting_local_capture_leases SET expires_at = now() - interval '1 minute' WHERE recording_id=$1",
            &[&out.rec],
        )
        .await?;
    }
    if (route, case) == ("heartbeat", "ended") {
        c.execute(
            "UPDATE meetings SET state='ended', ended_at=now() WHERE id=$1",
            &[&out.own],
        )
        .await?;
    }
    Ok(out)
}

struct Plan {
    path: String,
    bodies: Vec<Vec<u8>>,
    actor_b: bool,
    admin: bool,
}

fn build(route: &str, case: &str, s: &Seed) -> Plan {
    let meeting = if case == "missing" { i64::MAX } else { s.own };
    let mut id = meeting.to_string();
    let mut rid = if case == "missing_rec" {
        i64::MAX.to_string()
    } else {
        s.rec.to_string()
    };
    if case == "invalid_id" {
        id = "bad".into();
    }
    if case == "invalid_rid" {
        rid = "bad".into();
    }
    let (_, canonical) = route_spec(route);
    let mut path = format!(
        "/api{}",
        canonical.replace("{id}", &id).replace("{rid}", &rid)
    );
    let generation = s.generation;
    let producer = json!({"platform":"electron","platformVersion":"33","captureApiVersion":"1"});
    let mut body = Value::Null;
    match route {
        "lease" => {
            body = json!({"deviceId":DEVICE,"surfaces":["microphone"],"producer":producer});
            match case {
                "min_seconds" => body["heartbeatSeconds"] = json!(5),
                "max_seconds" => body["heartbeatSeconds"] = json!(60),
                "null_seconds" => body["heartbeatSeconds"] = json!(null),
                "both_surfaces" => body["surfaces"] = json!(["microphone", "systemAudio"]),
                "unicode_device" => body["deviceId"] = json!("d\u{e9}v <i>&ce \u{4e2d}"),
                "other_device" => body["deviceId"] = json!("meet4-second"),
                "bad_type" => body["deviceId"] = json!(5),
                "no_device" => body["deviceId"] = json!(""),
                "long_device" => body["deviceId"] = json!("d".repeat(257)),
                "no_surfaces" => body["surfaces"] = json!([]),
                "bad_surface" => body["surfaces"] = json!(["camera"]),
                "dup_surface" => body["surfaces"] = json!(["microphone", "microphone"]),
                "no_producer" => body["producer"] = json!({"platform":"","captureApiVersion":"1"}),
                "no_api" => body["producer"] = json!({"platform":"electron"}),
                "low_seconds" => body["heartbeatSeconds"] = json!(4),
                "high_seconds" => body["heartbeatSeconds"] = json!(61),
                _ => {}
            }
        }
        "heartbeat" => {
            body = json!({"leaseGeneration":generation,"seq":1,"captureState":"capturing"});
            match case {
                "disk" => body["diskFreeBytes"] = json!(123456789),
                "default_state" => body = json!({"leaseGeneration":generation,"seq":1}),
                "stopping" => body["captureState"] = json!("stopping"),
                "stopped_frame" => body["captureState"] = json!("stopped"),
                "regress" => body["seq"] = json!(2),
                "stale_gen" => body["leaseGeneration"] = json!(generation + 41),
                "bad_type" => body["seq"] = json!("x"),
                "bad_state" => body["captureState"] = json!("paused"),
                "zero_seq" => body["seq"] = json!(0),
                _ => {}
            }
        }
        "lstop" => {
            body = json!({});
            match case {
                "revoked" => body = json!({"reason":"revoked"}),
                "gen_match" => body = json!({"leaseGeneration":generation}),
                "stale_gen" => body = json!({"leaseGeneration":generation + 41}),
                "bad_reason" => body = json!({"reason":"because"}),
                "bad_type" => body = json!({"reason":5}),
                _ => {}
            }
        }
        "register" => {
            let variant = match case {
                "repeat" | "member" | "stranger" | "not_stopped" | "invalid_id" | "invalid_rid"
                | "flag_off" | "commit_before" | "commit_after" | "bad_type" | "array_body"
                | "null_body" | "oversize" | "bad_json" => "success",
                "missing_rec" => "no_recording_id",
                other => other,
            };
            let bytes = descriptor(meeting, s.rec, variant);
            let mut text = String::from_utf8(bytes).unwrap();
            match case {
                "bad_type" => text = text.replace("\"seq\":1", "\"seq\":\"1\""),
                "array_body" => text = "[]".into(),
                "null_body" => text = "null".into(),
                "oversize" => text = format!("{{\"padding\":\"{}\"}}", "x".repeat(1 << 20)),
                _ => {}
            }
            body = Value::String(text);
        }
        _ => {}
    }
    let mut bytes = match &body {
        Value::Null => Vec::new(),
        Value::String(text) if route == "register" => text.clone().into_bytes(),
        other => other.to_string().into_bytes(),
    };
    if case == "bad_json" {
        bytes = b"{".to_vec();
    }
    let mut bodies = vec![bytes.clone()];
    if matches!(case, "repeat") {
        bodies.push(bytes.clone());
    }
    if route == "register" && case == "reregister" {
        bodies = vec![descriptor(meeting, s.rec, "success"), bytes];
    }
    if route == "registry" {
        let q = match case {
            "state" => "?state=active",
            "meeting" => &format!("?meetingId={}", s.own),
            "both" => &format!("?state=ready&meetingId={}", s.own),
            "empty_params" => "?state=&meetingId=",
            "no_match" => "?state=pending_ingest",
            "unknown_meeting" => "?meetingId=987654321",
            "semicolon" => "?state=active;ready",
            "encoded" => "?state=%61ctive&x=%zz",
            "encoded_filter" => "?state=%61ctive",
            "bad_meeting" => "?meetingId=abc",
            _ => "",
        };
        path.push_str(q);
        bodies = vec![Vec::new(); if case == "repeat" { 2 } else { 1 }];
    }
    Plan {
        path,
        bodies,
        actor_b: matches!(case, "member" | "stranger" | "cohost"),
        admin: route == "registry" && !matches!(case, "denied" | "non_admin"),
    }
}

/// Every table the sub-router-c routes can write.
async fn snapshot_c(
    c: &tokio_postgres::Client,
    a: &fixture::Account,
    b: &fixture::Account,
) -> Result<Value, BoxError> {
    let mut out = snapshot(c, a, b).await?;
    let users = vec![a.user, b.user];
    for (name, sql) in [
        ("meeting_recordings", "SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY id),'[]')::text FROM meeting_recordings t WHERE meeting_id IN (SELECT id FROM meetings WHERE owner_user_id = ANY($1))"),
        ("meeting_semantic_recordings", "SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY id),'[]')::text FROM meeting_semantic_recordings t WHERE meeting_id IN (SELECT id FROM meetings WHERE owner_user_id = ANY($1))"),
        (
            "meeting_semantic_children",
            "SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY id),'[]')::text FROM meeting_semantic_children t WHERE recording_id IN (SELECT id FROM meeting_semantic_recordings WHERE meeting_id IN (SELECT id FROM meetings WHERE owner_user_id = ANY($1)))",
        ),
        (
            "meeting_semantic_exports",
            "SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY id),'[]')::text FROM meeting_semantic_exports t WHERE recording_id IN (SELECT id FROM meeting_semantic_recordings WHERE meeting_id IN (SELECT id FROM meetings WHERE owner_user_id = ANY($1)))",
        ),
        (
            "meeting_semantic_segments",
            "SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY recording_id,seq),'[]')::text FROM meeting_semantic_segments t WHERE recording_id IN (SELECT id FROM meeting_semantic_recordings WHERE meeting_id IN (SELECT id FROM meetings WHERE owner_user_id = ANY($1)))",
        ),
        ("meeting_local_capture_leases", "SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY id),'[]')::text FROM meeting_local_capture_leases t WHERE meeting_id IN (SELECT id FROM meetings WHERE owner_user_id = ANY($1))"),
    ] {
        let raw: String = c.query_one(sql, &[&users]).await?.get(0);
        out[name] = serde_json::from_str(&raw)?;
    }
    Ok(out)
}

async fn clean(
    c: &tokio_postgres::Client,
    a: &fixture::Account,
    b: &fixture::Account,
) -> Result<(), BoxError> {
    let users = vec![a.user, b.user];
    c.execute(
        "DELETE FROM meeting_local_capture_leases WHERE meeting_id IN (SELECT id FROM meetings WHERE owner_user_id = ANY($1))",
        &[&users],
    )
    .await?;
    c.execute(
        "DELETE FROM meeting_semantic_recordings WHERE meeting_id IN (SELECT id FROM meetings WHERE owner_user_id = ANY($1))",
        &[&users],
    )
    .await?;
    c.execute(
        "DELETE FROM admin_role_assignments WHERE user_id = ANY($1)",
        &[&users],
    )
    .await?;
    c.execute(
        "DELETE FROM admin_role_groups WHERE name LIKE 'meet4-%'",
        &[],
    )
    .await?;
    cleanup(c, &[a, b]).await
}

async fn run(route: &str, case: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("meet4") else {
        return Ok(());
    };
    let c = db.connect().await?;
    let a = fixture::account(&c, "meet4-owner").await?;
    let b = fixture::account(&c, "meet4-foreign").await?;
    let toggles = [
        "feature.meet",
        "meet.guest_access",
        "feature.meet_local_recording",
        "feature.meet_recording",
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
    let result = std::panic::AssertUnwindSafe(async {
        let (method, _) = route_spec(route);
        let off = matches!(case, "flag_off");
        let features_off = case == "features_off";
        for (key, on) in [
            ("feature.meet", !features_off),
            ("meet.guest_access", !features_off),
            ("feature.meet_local_recording", !off),
            ("feature.meet_recording", !features_off),
        ] {
            c.execute("INSERT INTO feature_toggles(key,enabled) VALUES($1,$2) ON CONFLICT (key) DO UPDATE SET enabled=EXCLUDED.enabled", &[&key, &on])
                .await?;
        }
        if route == "registry" {
            // The admin holds drive.view through a governed role (or only users.read).
            let (permissions, scope): (Vec<&str>, Option<i64>) = match case {
                "denied" => (vec!["users.read"], None),
                "scoped" => (vec!["drive.view"], Some(b.domain)),
                _ => (vec!["drive.view"], None),
            };
            let role: i64 = c
                .query_one(
                    "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,$3) RETURNING id",
                    &[&format!("meet4-{}", a.user), &permissions, &scope],
                )
                .await?
                .get(0);
            c.execute("INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)", &[&a.user, &role]).await?;
        }
        let seeded = seed(&c, &a, &b, route, case).await?;
        let mut app = db.app.clone();
        if let Some(cut) = match case {
            "commit_before" => Some(common::commit::CommitCut::BeforeCommit),
            "commit_after" => Some(common::commit::CommitCut::AfterCommit),
            _ => None,
        } {
            ledger("Plan meet4 COMMIT-loss proxy on the assigned application DB")?;
            let (dsn, task) = common::commit::commit_cut_proxy(db.app.as_deref().unwrap_or(&db.dsn), cut).await;
            app = Some(dsn);
            commit_wire = Some(task);
        }
        let audit_start: i64 = c.query_one("SELECT coalesce(max(id),0) FROM admin_audit_log", &[]).await?.get(0);
        let mut listeners = Vec::new();
        for channel in [format!("meet:{}", a.user), format!("meet:{}", b.user), format!("chat:{}", a.user), format!("chat:{}", b.user)] {
            listeners.push((channel.clone(), db.listen(&channel).await?));
        }
        let mut baseline = snapshot_c(&c, &a, &b).await?;
        let peer = crate::peripherals::Fake::start().await;
        let livekit = setjoin_http_adapters::meet_livekit::LiveKit::new(KEY, SECRET, &format!("ws://{}", peer.addr), false, false);
        let adapter = setjoin_http_adapters::meet::MeetRoute::new(patient(app.as_deref().unwrap_or(&db.dsn))?, std::sync::Arc::new(common::recovery_keys()), "mailserver".into(), livekit)
            .with_worker(common::patient_worker(db.worker_dsn(), 4)?);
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
        let send = |plan: &Plan, body: Vec<u8>| {
            let user = if plan.actor_b { b.user } else { a.user };
            let bearer = if plan.admin { admin_token(user, "meet4-native") } else { token(user, "meet4-native") };
            let request = Request::builder()
                .method(method)
                .uri(plan.path.clone())
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("content-type", "application/json")
                .header("x-request-id", "meet4-native")
                .header("authorization", format!("Bearer {bearer}"));
            async move { common::send(addr, request.body(common::full(body)).unwrap()).await }
        };
        let path = api_path(&plan.path)?;
        let mut cursor = audit_start;
        let email = "meet1@test"; // Fixture identity used by meet_fixture::token.
        for (turn, bytes) in plan.bodies.iter().enumerate() {
            let attempt = if turn + 1 < plan.bodies.len() { "success" } else { case };
            let status = expected_status(route, attempt);
            let lang = if status < 400 || matches!(attempt, "denied" | "non_admin" | "flag_off" | "encoded") {
                None
            } else {
                Some("en")
            };
            let start = clock(&c).await?;
            let reply = reply(send(&plan, bytes.clone()).await, status, "meet4-native", lang, case.starts_with("commit_")).await?;
            let window = Window { start, end: clock(&c).await? };
            if case.starts_with("commit_") {
                let cut = tokio::time::timeout(std::time::Duration::from_secs(5), commit_wire.take().ok_or("COMMIT proxy")?).await???;
                let changed = case == "commit_after";
                assert_eq!(cut == common::commit::CommitCut::AfterCommit, changed);
                let command = match route {
                    "lease" => "meeting_local_capture_lease_acquire",
                    "heartbeat" => "meeting_local_capture_lease_heartbeat",
                    "lstop" => "meeting_local_capture_lease_stop",
                    "register" => "meeting_local_capture_register",
                    _ => unreachable!(),
                };
                receipt(&c, &reply, command, changed).await?;
                ledger("Reaped meet4 COMMIT-loss proxy")?;
            }
            let after = snapshot_c(&c, &a, &b).await?;
            let pushes = events(&mut listeners, &c).await?;
            let audit = audit_rows(&c, cursor, &a, &b).await?;
            let denied: String = c
                .query_one(
                    "SELECT coalesce(jsonb_agg(to_jsonb(t)-'id'-'checksum'-'occurred_at' ORDER BY id),'[]')::text FROM admin_audit_log t WHERE id>$1 AND user_id IS NULL AND before_state->>'actor'=$2",
                    &[&cursor, &email],
                )
                .await?
                .get(0);
            let denied: Value = serde_json::from_str(&denied)?;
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
                audit: vec![],
                denied: vec![],
                body: Value::Null,
            };
            if status < 300 || attempt == "commit_after" {
                action.apply(&mut expect, &after, bytes)?;
            }
            if status >= 400 {
                expect.body = action.error(&mut expect, email);
            }
            check::same("capture response", &expect.body, &reply.body)?;
            check::same("capture state", &expect.state, &after)?;
            check::same("capture audit", &json!(expect.audit), &audit)?;
            check::same("console denial", &json!(expect.denied), &denied)?;
            check::same("capture notifications", &json!(expect.pushes), &pushes)?;
            check::same("unexpected SFU calls", &json!([]), &json!(peer.drain()))?;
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
        ledger("Reaped failed meet4 COMMIT proxy")?;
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
    audit: Vec<Value>,
    denied: Vec<Value>,
    body: Value,
}

const RECORDINGS: &str = "meeting_semantic_recordings";
const CHILDREN: &str = "meeting_semantic_children";
const SEGMENTS: &str = "meeting_semantic_segments";
const LEASES: &str = "meeting_local_capture_leases";

fn millis(at: &Value) -> Result<i64, BoxError> {
    let micros = at
        .as_str()
        .ok_or("timestamp")?
        .parse::<Timestamp>()?
        .as_microsecond();
    // EXTRACT(EPOCH) is numeric and the cast to bigint rounds to nearest.
    Ok((micros + 500) / 1000)
}

fn utc(at: &Value) -> Result<String, BoxError> {
    Ok(at
        .as_str()
        .ok_or("timestamp")?
        .parse::<Timestamp>()?
        .to_zoned(jiff::tz::TimeZone::UTC)
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string())
}

impl Action<'_> {
    fn error(&self, exp: &mut Expect, email: &str) -> Value {
        let path = self.path;
        let plain = |detail| check::problem(self.status, "", detail);
        let problem = |detail| check::problem(self.status, path, detail);
        let code = match (self.route, self.case) {
            (_, "commit_before" | "commit_after") => return unknown(path),
            (_, "flag_off") => return plain("not found"),
            (_, "invalid_id") => return problem("invalid meeting id"),
            (_, "invalid_rid") => return problem("invalid semantic recording id"),
            (_, "bad_type" | "bad_json" | "array_body") => return problem("invalid JSON"),
            ("registry", "encoded") => return plain("invalid URL encoding"),
            ("registry", "bad_meeting") => return problem("invalid meetingId"),
            ("registry", "denied" | "non_admin") => {
                exp.denied.push(
                    json!({"user_id":null,"ip":null,"action":"console.denied","target_type":"console","target_id":null,
                    "before_state":{"actor":email,"target":path,"missingPermission":"drive.view"},"after_state":null,"notes":path}),
                );
                return plain("Forbidden");
            }
            ("lease", "no_device" | "long_device") => {
                return problem("deviceId must be 1..256 characters")
            }
            ("lease", "no_surfaces") => {
                return problem("surfaces must cover at least one capture surface")
            }
            ("lease", "bad_surface") => {
                return problem("surfaces must be microphone/systemAudio only")
            }
            ("lease", "dup_surface") => return problem("surfaces must not repeat a surface"),
            ("lease", "no_producer" | "no_api") => {
                return problem("producer must pin platform and captureApiVersion")
            }
            ("lease", "low_seconds" | "high_seconds") => {
                return problem("heartbeatSeconds must be 5..60")
            }
            ("lease", "missing" | "stranger" | "member") => "BZ185",
            ("lease", "guest") => "BZ199",
            ("lease", "ended") => "BZ190",
            ("lease", "not_live") => "BZ200",
            ("lease", "other_device")
            | ("register" | "sem_package" | "sem_replay", "stranger" | "missing_rec") => "BZ278",
            ("heartbeat", "bad_state") => {
                return problem("captureState must be capturing/stopping/stopped")
            }
            ("heartbeat", "zero_seq") => return problem("seq numbers from 1"),
            ("lstop", "bad_reason") => return problem("a lease stop names user_stop or revoked"),
            ("register" | "lstop", "member") => "BZ186",
            ("heartbeat", "member")
            | ("lstop" | "heartbeat", "stranger" | "missing_rec" | "stale_gen") => "BZ282",
            ("heartbeat", "regress") | ("register", "not_stopped") => "BZ283",
            ("register", "reregister") => "BZ284",
            ("register", "oversize") => return problem("request body exceeds the allowed size"),
            ("register", _) => {
                return custom_problem(
                    403,
                    path,
                    &self.descriptor_error(),
                    "local-package-not-admitted",
                    "local-package-not-admitted",
                )
            }
            _ => unreachable!("unaccounted capture failure {} {}", self.route, self.case),
        };
        meet_error(path, code)
    }

    fn descriptor_error(&self) -> String {
        match self.case {
            "null_body" => r#"descriptor schema "" is not sjrec-local-v1"#,
            "schema" => r#"descriptor schema "sjrec-local-v2" is not sjrec-local-v1"#,
            "mode" => r#"descriptor captureMode "server_audio" is not local_registered"#,
            "uploaded" | "uploaded_absent" => "descriptor claims an upload path that does not exist",
            "policy" => "unknown policy mode fails closed",
            "meeting_mismatch" => return format!("descriptor binds meeting 424242, not {}", self.seed.own),
            "recording_mismatch" => return format!("descriptor binds recording 424242, not {}", self.seed.rec),
            "state_bad" => r#"a "open" descriptor is not a sealed package"#,
            "no_end" => "a finalized descriptor must carry its end time",
            "no_start" => "descriptor missing start time",
            "ends_early" => "descriptor ends before it starts",
            "registered_no_time" => "a registered descriptor must carry its registration time",
            "no_platform" => "descriptor producer must pin platform and captureApiVersion",
            "no_surfaces" => "descriptor covers no capture surface",
            "bad_surface" => r#"descriptor surface "camera" is not a capture surface"#,
            "dup_surface" => r#"descriptor surface "microphone" is duplicated"#,
            "no_segments" => "descriptor segments must number 1..10000",
            "capturing_segment" => "sealed descriptor segment 2 carries state capturing",
            "seq_zero" => "segment sequence numbers from 1",
            "flat_interval" => "segment 1 interval [0,0) is not a positive interval",
            "wall_backwards" => "segment wall-clock anchors run backwards",
            "short_sha" => r#"verified segment 1 digest: sha256 "abc" is not 64 hex chars"#,
            "nonhex_sha" => {
                return format!(
                    r#"verified segment 1 digest: sha256 "{}g" is not hex: encoding/hex: invalid byte: U+0067 'g'"#,
                    &SHA_A[..63]
                )
            }
            "no_size" => "verified segment 1 carries no byte size",
            "no_mime" => "verified segment 1 missing actual MIME/codec/container",
            "no_reason" => "interrupted segment 2 must name why it stopped (truthful partial result)",
            "bad_observed_sha" => r#"segment 2 observed digest: sha256 "zz" is not 64 hex chars"#,
            "unknown_segment_state" => r#"unknown segment state "weird" fails closed"#,
            "fabricated_coverage" | "gap_drift" => "descriptor coverage does not match its segments (fabricated coverage)",
            "overlap" => "verified segments 1 and 2 overlap — duplicate media fails closed",
            "digest_wrong" => "descriptor integrity digest does not seal its own bytes",
            "digest_absent" => "descriptor carries no integrityDigest field",
            "digest_null" => "descriptor carries no sealed integrity digest",
            _ => unreachable!("unknown descriptor case"),
        }
        .to_owned()
    }

    fn apply(&self, exp: &mut Expect, after: &Value, bytes: &[u8]) -> Result<(), BoxError> {
        match self.route {
            "lease" => self.lease(exp, after, &serde_json::from_slice(bytes)?),
            "heartbeat" | "lstop" => self.heartbeat_or_stop(exp, after),
            "register" => self.register(exp, after, &serde_json::from_slice(bytes)?),
            "sem_package" | "sem_replay" => self.semantic(exp),
            "registry" => self.registry(exp),
            _ => unreachable!(),
        }
    }

    fn push(&self, exp: &mut Expect, kind: &str, payload: Value) {
        exp.pushes
            .push(notice(self.host, self.seed.own, kind, payload.clone()));
        if self.case == "cohost" {
            exp.pushes
                .push(notice(self.member, self.seed.own, kind, payload));
        }
    }

    fn lease(&self, exp: &mut Expect, after: &Value, input: &Value) -> Result<(), BoxError> {
        let reattached = self.case == "repeat";
        let meeting = self.seed.own;
        let seconds = input["heartbeatSeconds"].as_i64().unwrap_or(10);
        if !reattached {
            let rec = one_added(&exp.state, after, RECORDINGS)?;
            let recording = fresh_id(rec)?;
            let start = self.window.time(rec, "started_at")?;
            let lease = one_added(&exp.state, after, LEASES)?;
            let expires = self.window.deadline(lease, "expires_at", seconds * 3)?;
            assert_eq!(millis(&expires)? - millis(&start)?, 3000 * seconds);
            append(
                &mut exp.state,
                RECORDINGS,
                json!({
                    "id":recording,"meeting_id":meeting,"capture_mode":"local_registered","rec_state":"active","package_state":"ACTIVE",
                    "profile_class":"evidence_pending","producer_id":"electron","producer_version":"1","container":"","codec":"","profile_evidence":"",
                    "policy_mode":"server_only","local_only":true,"manifest_digest":null,"timeline_sha256":null,"timeline_records":null,"deletion_generation":0,"holds":0,
                    "started_by":self.actor,"started_at":start,"stopped_at":null,"created_at":start,"updated_at":start,"local_descriptor_digest":null,"registered_at":null
                }),
            )?;
            append(
                &mut exp.state,
                LEASES,
                json!({
                    "id":fresh_id(lease)?,"meeting_id":meeting,"recording_id":recording,"device_id":input["deviceId"],"lease_state":"live","generation":1,
                    "surfaces":input["surfaces"],"producer":input["producer"],"heartbeat_seconds":seconds,"expires_at":expires,"last_seq":null,"last_seen_at":null,
                    "last_disk_free_bytes":null,"stop_reason":null,"started_by":self.actor,"started_at":start,"stopped_at":null,"created_at":start,"updated_at":start
                }),
            )?;
            let mut previous = 0;
            for (index, child) in ["manifest.json", "timeline.ndjson", "integrity/sha256.json"]
                .iter()
                .enumerate()
            {
                let id = fresh_id(&after[CHILDREN][index])?;
                assert!(id > previous);
                previous = id;
                append(
                    &mut exp.state,
                    CHILDREN,
                    json!({"id":id,"recording_id":recording,"child":child,"child_state":"absent","required":true,"released":false,"release_generation":null,"created_at":start}),
                )?;
            }
            self.push(
                exp,
                "recording_state",
                json!({"recordingId":recording,"state":"requested","mode":"semantic","captureMode":"local_registered"}),
            );
        }
        let l = &exp.state[LEASES][0];
        exp.body = json!({"recordingId":l["recording_id"],"meetingId":meeting,"leaseGeneration":1,"expiresAtUnixMs":millis(&l["expires_at"])?,"heartbeatSeconds":seconds,"reattached":reattached});
        Ok(())
    }

    fn heartbeat_or_stop(&self, exp: &mut Expect, after: &Value) -> Result<(), BoxError> {
        let recording = self.seed.rec;
        let generation = self.seed.generation;
        let heartbeat = self.route == "heartbeat";
        let actual = row(&after[LEASES], "recording_id", recording)?;
        let (already, reason) = {
            let l = &mut exp.state[LEASES][0];
            assert_eq!(l["recording_id"], recording);
            let already = l["lease_state"] != "live";
            let reason = match self.case {
                "expired" => "expired",
                "ended" => "meeting_ended",
                "stopped_frame" => "device_stopped",
                "revoked" => "revoked",
                _ => "user_stop",
            };
            if heartbeat && !already && !matches!(self.case, "ended" | "expired") {
                let at = self.window.time(actual, "last_seen_at")?;
                let expires = self.window.deadline(actual, "expires_at", 30)?;
                assert_eq!(millis(&expires)? - millis(&at)?, 30000);
                l["last_seq"] = json!(1);
                l["last_seen_at"] = at.clone();
                l["updated_at"] = at;
                l["expires_at"] = expires.clone();
                if self.case == "disk" {
                    l["last_disk_free_bytes"] = json!(123456789);
                }
                if self.case != "stopped_frame" {
                    exp.body = json!({"stop":false,"leaseGeneration":generation,"seq":1,"expiresAtUnixMs":millis(&expires)?});
                    return Ok(());
                }
            }
            (already, reason)
        };
        if !already {
            let at = self.window.time(actual, "stopped_at")?;
            let l = &mut exp.state[LEASES][0];
            if self.case == "stopped_frame" {
                check::same("last heartbeat time", &at, &l["last_seen_at"])?;
            }
            l["stopped_at"] = at.clone();
            l["updated_at"] = at.clone();
            if reason == "expired" {
                l["lease_state"] = json!("expired");
            } else {
                l["lease_state"] = json!("stopped");
                l["stop_reason"] = json!(reason);
            }
            let rec = expected_row(&mut exp.state, RECORDINGS, recording)?;
            rec["rec_state"] = json!("stopped");
            rec["stopped_at"] = at.clone();
            rec["updated_at"] = at;
            self.push(
                exp,
                "recording_state",
                json!({"recordingId":recording,"state":"stopped","mode":"semantic","lease":{"generation":generation,"stopReason":reason}}),
            );
        }
        exp.body = if heartbeat {
            json!({"stop":true,"stopReason":reason,"leaseGeneration":generation,"recordingState":"stopped"})
        } else {
            json!({"recordingId":recording,"leaseGeneration":generation,"leaseState":"stopped","stopReason":reason,"alreadyStopped":already})
        };
        Ok(())
    }

    fn register(&self, exp: &mut Expect, after: &Value, input: &Value) -> Result<(), BoxError> {
        let id = self.seed.rec;
        let digest = &input["integrityDigest"];
        let rec = expected_row(&mut exp.state, RECORDINGS, id)?;
        if self.case == "repeat" {
            check::same(
                "original descriptor",
                digest,
                &rec["local_descriptor_digest"],
            )?;
            exp.body = json!({"recordingId":id,"alreadyRegistered":true});
            return Ok(());
        }
        let at = self
            .window
            .time(row(&after[RECORDINGS], "id", id)?, "registered_at")?;
        rec["local_descriptor_digest"] = digest.clone();
        rec["registered_at"] = at.clone();
        rec["updated_at"] = at.clone();
        let segments = input["segments"].as_array().ok_or("missing segments")?;
        let mut previous = 0;
        for (index, s) in segments.iter().enumerate() {
            let sid = fresh_id(&after[SEGMENTS][index])?;
            assert!(sid > previous);
            previous = sid;
            append(
                &mut exp.state,
                SEGMENTS,
                json!({"id":sid,"recording_id":id,"seq":s["seq"],"state":s["state"],"ack_state":if s["state"]=="verified"{"acknowledged"}else{"none"},
                "content_sha256":s["contentSha256"],"byte_size":s["byteSize"],"mime_type":s["mimeType"],"codec":s["codec"],"container":s["container"],
                "start_ms":s["interval"]["startMs"],"end_ms":s["interval"]["endMs"],"wall_start_unix_ms":s["wallStartUnixMs"],"wall_end_unix_ms":s["wallEndUnixMs"],
                "interrupt_reason":s["interruptReason"],"created_at":at,"updated_at":at}),
            )?;
        }
        self.push(
            exp,
            "semantic_package_state",
            json!({"recordingId":id,"packageState":"ACTIVE","localRegistered":true,"descriptorDigest":digest}),
        );
        exp.body = json!({"recordingId":id,"registeredAt":millis(&at)?,"descriptorDigest":digest,"segmentCount":segments.len(),"alreadyRegistered":false});
        Ok(())
    }

    fn semantic(&self, exp: &mut Expect) -> Result<(), BoxError> {
        let id = self.seed.rec;
        let r = row(&exp.state[RECORDINGS], "id", id)?;
        let segments: Vec<_> = exp.state[SEGMENTS]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                json!({
                    "seq":s["seq"],"state":s["state"],"ack":s["ack_state"],"contentSha256":s["content_sha256"],"byteSize":s["byte_size"],"mimeType":s["mime_type"],
                    "codec":s["codec"],"container":s["container"],"startMs":s["start_ms"],"endMs":s["end_ms"],"wallStartUnixMs":s["wall_start_unix_ms"],
                    "wallEndUnixMs":s["wall_end_unix_ms"],"interruptReason":s["interrupt_reason"]
                })
            })
            .collect();
        let mut children: Vec<_> = exp.state[CHILDREN]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                json!({
                    "child":c["child"],"childState":c["child_state"],"required":c["required"],"released":c["released"],"releaseGeneration":c["release_generation"]
                })
            })
            .collect();
        children.sort_by_key(|c| c["child"].to_string());
        exp.body = json!({"recordingId":id,"meetingId":self.seed.own,"captureMode":"local_registered","recState":r["rec_state"],"packageState":"ACTIVE","localOnly":true,
            "policyMode":"server_only","manifestDigest":null,"timelineSha256":null,"timelineRecords":null,"deletionGeneration":0,"holds":0,"startedAt":r["started_at"],
            "stoppedAt":r["stopped_at"],"segments":segments,"children":children,"exports":[]});
        if self.route == "sem_replay" {
            for key in ["presentationLinks", "annotations", "facts", "captions"] {
                exp.body[key] = json!([]);
            }
        }
        Ok(())
    }

    fn registry(&self, exp: &mut Expect) -> Result<(), BoxError> {
        let mut out = Vec::new();
        for r in exp.state["meeting_recordings"]
            .as_array()
            .unwrap()
            .iter()
            .rev()
        {
            if matches!(self.case, "no_match" | "unknown_meeting") {
                continue;
            }
            if matches!(self.case, "state" | "encoded_filter") && r["state"] != "active" {
                continue;
            }
            if matches!(self.case, "both" | "meeting") && r["meeting_id"] != self.seed.own {
                continue;
            }
            if self.case == "both" && r["state"] != "ready" {
                continue;
            }
            let m = row(
                &exp.state["meetings"],
                "id",
                r["meeting_id"].as_i64().unwrap(),
            )?;
            let mut item = json!({"id":r["id"],"meetingId":r["meeting_id"],"meetingTitle":m["title"],"state":r["state"],"startedBy":r["started_by"],"startedAt":utc(&r["started_at"])?});
            if !r["stopped_at"].is_null() {
                item["stoppedAt"] = json!(utc(&r["stopped_at"])?);
            }
            for (api, column) in [
                ("sizeBytes", "size_bytes"),
                ("durationMs", "duration_ms"),
                ("fileNodeId", "file_node_id"),
                ("versionId", "version_id"),
                ("error", "error"),
            ] {
                if !r[column].is_null() {
                    item[api] = r[column].clone();
                }
            }
            out.push(item);
        }
        exp.body = json!(out);
        exp.audit
            .push(json!({"user_id":self.host,"ip":"127.0.0.1","action":"meet_recordings_list","target_type":"meeting_recording","target_id":null,"before_state":null,"after_state":null,"notes":""}));
        Ok(())
    }
}
