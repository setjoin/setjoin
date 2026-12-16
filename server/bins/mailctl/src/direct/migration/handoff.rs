use serde::Deserialize;
use serde_json::Value;
use std::io::{BufRead, Write};
const LIMIT: u64 = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Ack {
    event: String,
    manifest_sha256: String,
}

fn receive(input: impl BufRead) -> Result<Ack, String> {
    let mut line = Vec::new();
    let size = input
        .take(LIMIT + 1)
        .read_until(b'\n', &mut line)
        .map_err(|_| "cannot read handoff")?;
    if size as u64 > LIMIT || !line.ends_with(b"\n") {
        return Err("incomplete or oversized handoff".into());
    }
    crate::offline::strict(&line)
}
pub(super) fn exchange(request: Value, event: &str, digest: &str) -> Result<(), String> {
    let line = format!("{request}\n");
    if line.len() as u64 > LIMIT {
        return Err("oversized handoff".into());
    }
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(line.as_bytes())
        .and_then(|_| stdout.flush())
        .map_err(|_| "failed to publish handoff")?;
    let (send, recv) = std::sync::mpsc::sync_channel(1);
    // A blocking stdin reader must not prevent the owner runtime from
    // dropping the session on timeout. mailctl exits after any failed phase.
    std::thread::Builder::new()
        .spawn(move || {
            let _ = send.send(receive(std::io::stdin().lock()));
        })
        .map_err(|_| "cannot start handoff reader")?;
    let seconds = if event == "continue" { 120 } else { 300 };
    let ack = recv
        .recv_timeout(std::time::Duration::from_secs(seconds))
        .map_err(|_| "handoff deadline expired")??;
    validate(ack, event, digest)
}
fn validate(ack: Ack, event: &str, digest: &str) -> Result<(), String> {
    if ack.event != event || ack.manifest_sha256 != digest {
        return Err("unexpected handoff event or manifest digest".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_bounded_lines() {
        let line = br#"{"event":"continue","manifestSha256":"hash"}
"#;
        validate(receive(&line[..]).unwrap(), "continue", "hash").unwrap();
        assert!(validate(receive(&line[..]).unwrap(), "activated", "hash").is_err());
        assert!(validate(receive(&line[..]).unwrap(), "continue", "other").is_err());
        assert!(receive(&line[..line.len() - 1]).is_err());
        assert!(receive(
            &b"{\"event\":\"continue\",\"event\":\"activated\",\"manifestSha256\":\"hash\"}\n"[..]
        )
        .is_err());
        assert!(
            receive(&b"{\"event\":\"continue\",\"manifestSha256\":\"hash\",\"run\":1}\n"[..])
                .is_err()
        );
        let mut full = vec![b' '; LIMIT as usize - line.len()];
        full.extend_from_slice(line);
        assert!(receive(full.as_slice()).is_ok());
        full.insert(0, b' ');
        assert!(receive(full.as_slice()).is_err());
    }

    #[test]
    fn oversized_outbound_request_is_refused_before_publication() {
        // The serialized line is already over 16 KiB before its final newline.
        let request =
            serde_json::json!({"event":"prepared", "recoverySetId":"a".repeat(16 * 1024)});
        let result = exchange(request, "continue", "fixture");
        assert_eq!(result.unwrap_err(), "oversized handoff");
    }
}
