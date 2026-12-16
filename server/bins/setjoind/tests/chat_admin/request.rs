//! Wire fixtures for all six administrative routes.
pub(super) fn path(route: &str, case: &str, channel: i64, owner: i64) -> String {
    let base = "/api/admin/chat-channels";
    match (route, case) {
        (_, "encoded-mount") => format!("/%61pi/%61dmin/%63hat-channels/{channel}/hold"),
        (_, "invalid-query-utf8") => format!("{base}?userId={owner}&q=%FF"),
        (_, "encoded-bad-id") => format!("{base}/%5C/hold"),
        (_, "bad-id") => format!("{base}/bad/{route}"),
        (_, "encoded-id") => format!("{base}/%2F/hold"),
        ("list", "invalid") => format!("{base}?userId=bad"),
        ("list", "offset-overflow") => {
            format!("{base}?userId={owner}&offset=999999999999999999999999")
        }
        ("list", _) => format!("{base}?userId={owner}"),
        ("verify", "invalid") => format!("{base}/bad/audit/verify"),
        ("verify", _) => format!("{base}/{channel}/audit/verify"),
        ("audit", "csv" | "csv-fault") => format!("{base}/{channel}/audit?format=csv"),
        ("audit", "invalid") => format!("{base}/{channel}/audit?beforeId=bad"),
        ("audit" | "classification" | "hold" | "retention", _) => {
            format!("{base}/{channel}/{route}")
        }
        _ => unreachable!("unknown admin route"),
    }
}

pub(super) fn body(route: &str, case: &str) -> Vec<u8> {
    let payload = match (route, case) {
        (_, "invalid-utf8") => {
            let mut bytes = br#"{"on":true,"reason":""#.to_vec();
            bytes.extend_from_slice(&[0xe1, 0x80]);
            bytes.extend_from_slice(br#""}"#);
            return bytes;
        }
        (_, "bad-json") => "{",
        ("retention", "missing-key") => "{}",
        ("retention", "clear") => r#"{"retentionDays":null}"#,
        ("retention", "gxp-floor") => r#"{"retentionDays":5}"#,
        ("hold", "unknown-number") => r#"{"on":true,"reason":"chat1-matter","future":1e400}"#,
        ("hold", "surrogate") => r#"{"on":true,"reason":"\ud800"}"#,
        ("hold", "ambiguous-keys") => {
            r#"{"ON":true,"on":null,"rea\u017fon":"chat1-matter","userId":0}"#
        }
        ("hold", "null-on") => r#"{"on":null,"reason":"chat1-matter"}"#,
        ("hold", "invalid") => r#"{"on":false}"#,
        ("hold", _) => r#"{"on":true,"reason":"chat1-matter"}"#,
        ("classification", "different") => {
            r#"{"classification":"gxp","retentionDays":90,"wormMode":"compliance"}"#
        }
        ("classification", "identity") => {
            r#"{"classification":"gxp","retentionDays":30,"wormMode":"governance","actorId":7}"#
        }
        ("classification", "duplicate") => {
            r#"{"classification":"gxp","retentionDays":30,"retention\u0044ays":90,"wormMode":"governance"}"#
        }
        ("classification", "null-days") => {
            r#"{"classification":"gxp","retentionDays":null,"wormMode":"governance"}"#
        }
        ("classification", "trailing") => {
            r#"{"classification":"gxp","retentionDays":30,"wormMode":"governance"} {}"#
        }
        ("classification", "pg-range") => {
            r#"{"classification":"gxp","retentionDays":2147483648,"wormMode":"governance"}"#
        }
        ("classification", "bad-worm") => {
            r#"{"classification":"gxp","retentionDays":30,"wormMode":"unsupported"}"#
        }
        ("classification", "bad-days") => {
            r#"{"classification":"gxp","retentionDays":0,"wormMode":"governance"}"#
        }
        ("classification", "invalid") => {
            r#"{"classification":"regular","retentionDays":30,"wormMode":"governance"}"#
        }
        ("classification", _) => {
            r#"{"classification":"gxp","retentionDays":30,"wormMode":"governance"}"#
        }
        ("retention", "pg-range") => r#"{"retentionDays":2147483648}"#,
        ("retention", "invalid") => r#"{"retentionDays":0}"#,
        ("retention", _) => r#"{"retentionDays":30}"#,
        ("list" | "audit" | "verify", _) => "",
        _ => unreachable!("unknown admin route"),
    };
    payload.as_bytes().to_vec()
}
