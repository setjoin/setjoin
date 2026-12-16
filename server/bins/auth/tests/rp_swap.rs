//! First-party signatures remain consumable by the ordinary RP profile endpoint.
use crate::rp::*;

#[tokio::test]
async fn first_party_signatures_and_live_profile(){
    let vector:Value=serde_json::from_slice(&std::fs::read(corpus().join("interop-go-tokens.json")).unwrap()).unwrap();
    let keys=common::fixture_keyset();
    for kind in ["access","refresh"]{
        use base64::Engine;
        let token=vector[kind].as_str().expect("missing interop credential");
        let raw:Value=serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(token.split('.').nth(1).unwrap()).unwrap()).unwrap();
        let when=raw["iat"].as_f64().unwrap()+0.5;
        let claims=keys.validate(token,"mailserver",when).expect("first-party fixture signature");
        assert_eq!(claims.get("typ").and_then(Value::as_str),Some(kind));
    }
    settlement::run("profile").await.unwrap();
}
