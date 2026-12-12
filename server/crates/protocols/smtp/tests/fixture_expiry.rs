//! A valid pre-signed mail fixture must stay valid throughout the supported
//! test horizon (#472). Explicit synthetic expiry tests use t=1, x=2.
#[test]
fn dkim_fixture_validity_exceeds_a_decade() {
    let horizon = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 10 * 365 * 86_400;
    let mut checked = 0;
    for data in [
        include_str!("../oracle/dkim-requests.json"),
        include_str!("../oracle/dmarc-requests.json"),
        include_str!("../oracle/security-imip-dkim-requests.json"),
    ] {
        let cases: Vec<serde_json::Value> = serde_json::from_str(data).unwrap();
        for case in cases {
            for step in case["steps"].as_array().unwrap() {
                let text = step["send"].as_str().unwrap_or_default();
                for line in text
                    .lines()
                    .filter_map(|line| line.strip_prefix("DKIM-Signature:"))
                {
                    let tag = |key: &str| {
                        line.split(';')
                            .find_map(|part| part.trim().strip_prefix(key))
                    };
                    if let Some(value) = tag("x=") {
                        if value == "2" && tag("t=") == Some("1") {
                            continue;
                        }
                        assert!(
                            value.parse::<u64>().unwrap() > horizon,
                            "{}: renew the synthetic signature",
                            case["name"]
                        );
                        checked += 1;
                    }
                }
            }
        }
    }
    assert!(
        checked >= 23,
        "expected all long-lived signatures, found {checked}"
    );
}
