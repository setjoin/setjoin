//! Verify the audience and the grants alongside actual room, user and recording IDs.
use super::{
    peers::SfuState,
    rows::{State, UNBOUND},
};
use serde_json::{json, Value};

pub(super) fn notifications(case: &str, before: &State, events: Value) {
    let id = &before.meeting["id"];
    let owner = before.meeting["owner_user_id"].as_i64().unwrap();
    let rec = || &before.recordings[0]["id"];
    let package = || &before.semantic[0]["id"];
    let mut wanted = Vec::new();
    let mut emit = |event: &str, payload: Value| {
        wanted.push(json!({"channel":format!("meet:{owner}"),
            "payload":{"event":event,"meetingId":id,"payload":payload}}));
    };
    match case {
        "captions-crashed" => emit(
            "captions_state",
            json!({"on":false,"botIdentity":format!("cc:{id}")}),
        ),
        "local-lease-expire" => emit(
            "recording_state",
            json!({"recordingId":package(),"mode":"semantic","state":"stopped",
            "lease":{"generation":1,"stopReason":"expired"}}),
        ),
        "recording-stale-requested" => emit(
            "recording_state",
            json!({"recordingId":rec(),"state":"failed","error":UNBOUND}),
        ),
        "recording-vanished-failed" => emit(
            "recording_state",
            json!({"recordingId":rec(),"state":"failed"}),
        ),
        "recording-vanished-complete" | "ingest-success" => {
            if case == "recording-vanished-complete" {
                emit(
                    "recording_state",
                    json!({"recordingId":rec(),"state":"stopped"}),
                );
            }
            emit("recording_ready", json!({"recordingId":rec()}));
        }
        "semantic-export" => emit(
            "semantic_export_state",
            json!({"recordingId":package(),"generation":1,"state":"failed"}),
        ),
        "semantic-sweep" => emit(
            "semantic_package_state",
            json!({"recordingId":package(),"packageState":"DELETED"}),
        ),
        _ => {}
    }
    assert_eq!(events, json!(wanted), "owner and member events in {case}");
}

fn room_call(method: &str, room: &Value) -> Value {
    json!({"method":method,"grant":{"roomAdmin":true,"room":room},"body":{"room":room}})
}

pub(super) fn services(case: &str, before: &State, member: i64, peers: &SfuState) {
    let mut calls = Vec::new();
    let mut asr = Vec::new();
    if case != "unconfigured" {
        calls.push(json!({"method":"ListEgress","grant":{"roomRecord":true},"body":{}}));
    }
    let stop = match case {
        "egress-belt" => Some("EG_stray"),
        "recording-ended-residue" | "recording-stop-retry" => Some("EG_one"),
        _ => None,
    };
    if let Some(egress) = stop {
        calls.push(
            json!({"method":"StopEgress","grant":{"roomRecord":true},"body":{"egressId":egress}}),
        );
    }
    if !matches!(case, "feature-off" | "unconfigured") {
        calls.push(json!({"method":"ListRooms","grant":{"roomList":true},"body":{}}));
        if case != "list-rooms-fails" {
            asr.push(json!({"method":"GET","path":"/status","body":null}));
        }
    }
    let room = &before.meeting["room_name"];
    let breakout = || &before.breakouts[0]["room_name"];
    match case {
        "ended-room-delete" | "recording-ended-residue" => {
            calls.push(room_call("DeleteRoom", room))
        }
        "captions-orphan" => {
            // Ended-room cleanup and the orphaned-caption backstop both evict the room.
            calls.push(room_call("DeleteRoom", room));
            asr.push(json!({"method":"POST","path":"/stop","body":{"room":room}}));
            calls.push(room_call("DeleteRoom", room));
        }
        "breakout-room-gc" => calls.push(room_call("DeleteRoom", breakout())),
        "breakout-presence-heal" | "breakout-absent-first-tick" => {
            calls.push(room_call("ListParticipants", room));
            calls.push(room_call("ListParticipants", breakout()));
            if case == "breakout-presence-heal" {
                let mut kick = room_call("RemoveParticipant", room);
                kick["body"]["identity"] = json!(format!("u:{member}"));
                calls.push(kick);
            }
        }
        _ => {}
    }
    assert_eq!(
        peers.calls, calls,
        "Twirp services, signed grants and arguments in {case}"
    );
    assert_eq!(peers.asr_calls, asr, "ASR status and stop in {case}");
    assert!(
        peers.errors.is_empty(),
        "peer failures in {case}: {:?}",
        peers.errors
    );
}
