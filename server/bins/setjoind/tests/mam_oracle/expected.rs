//! Each rejection is tied to a specific message and HTTP status.
use serde_json::{json, Value};
use setjoin_conformance::check;
pub fn status(action: &str, label: &str) -> u16 {
    if matches!(label, "scope-error" | "evidence-scope-error") {
        return if action == "events" { 200 } else { 404 };
    }
    if label.ends_with("error") {
        return 500;
    }
    if matches!(label, "denied" | "wrong-perm") {
        return 403;
    }
    if label == "invalid" {
        return if matches!(action, "policies" | "devices") {
            200
        } else {
            400
        };
    }
    if label == "foreign"
        && matches!(
            action,
            "events" | "lock" | "unlock" | "device-set" | "device-delete"
        )
    {
        return 404;
    }
    if label == "repeat" && matches!(action, "group-delete" | "device-delete") {
        return 404;
    }
    if matches!(label, "registry-only" | "no-fingerprint") {
        return if action == "events" { 200 } else { 404 };
    }
    if label == "missing"
        || label == "missing-key"
        || (label == "bad-type" && action == "group-delete")
    {
        return 404;
    }
    if matches!(label, "zero-id" | "negative-id") && action != "group" {
        return 404;
    }
    if matches!(
        label,
        "typed-map"
            | "typed-value"
            | "typed-id"
            | "no-type"
            | "bad-type"
            | "bad-json"
            | "over-limit"
            | "null"
            | "null-map"
            | "null-value"
            | "case-keys"
            | "duplicate-fields"
            | "duplicate-exact"
            | "duplicate-null"
            | "nested-duplicate"
            | "trailing"
            | "unicode-field"
            | "missing-map"
            | "spoofed-owner"
    ) {
        return 400;
    }
    200
}

pub fn failure(action: &str, label: &str, status: u16) -> Value {
    let detail = match (action, label, status) {
        ("group", "bad-type", 400) => "group_type must be department, role, or domain",
        ("group-delete", "invalid", 400) => "invalid group_id",
        ("device-set" | "device-delete" | "events" | "lock" | "unlock", "invalid", 400) => {
            "invalid device_id"
        }
        (_, _, 400) => "invalid JSON",
        (_, _, 403) => "Forbidden",
        ("group-delete", _, 404) => "group policy not found",
        ("device-delete", "scope-error" | "missing-key" | "repeat", 404) => "policy not found",
        (_, _, 404) => "device not found",
        (_, "notify-error", 500) => "policy-change notification failed",
        (_, _, 500) => "database error",
        (_, _, 503) => "operation outcome unknown",
        _ => panic!("unknown rejection {action} {label} {status}"),
    };
    check::problem(status, "", detail)
}
pub fn applied(action: &str, label: &str) -> Value {
    let target = if label == "plus-id" {
        "+983001"
    } else {
        "983001"
    };
    match action {
        "global" | "group" => json!({"status":"ok"}),
        "group-delete" => json!({"status":"removed"}),
        "device-delete" => json!({"status":"removed","device_id":target,"key":policy_key(label)}),
        "lock" | "unlock" | "device-set" => {
            json!({"status":match action{"lock"=>"locked","unlock"=>"unlocked",_=>"ok"},"device_id":target})
        }
        _ => panic!("no write for {action}"),
    }
}
pub fn policy_key(label: &str) -> &'static str {
    if label == "escaped-key" {
        "pin/a+b <&>"
    } else {
        "require_pin"
    }
}
pub fn keys(label: &str) -> Value {
    match label {
        "empty-map" => json!({}),
        "html" => json!({"require_pin":"<b>&é</b>\u{2028}"}),
        _ => json!({"require_pin":"false","pin_length":"6"}),
    }
}
