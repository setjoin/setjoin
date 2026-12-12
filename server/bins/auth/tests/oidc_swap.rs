//! Continuity of the provider signing key across service restarts.
use crate::provider::{grants,tokens,SERIAL,request,corpus,Err};
use serde_json::Value;
#[tokio::test]
async fn provider_signatures_survive_restart() {
        let _serial = SERIAL.lock().await;
        let mut env = grants::Env::start(false).await.unwrap();
        let result = async {
            let vector: Value =
                serde_json::from_slice(&std::fs::read(corpus().join("interop-go-tokens.json"))?)?;
            let key = setjoin_identity::oidc::SigningKey::load(
                corpus().join("op-private.pem").to_str().unwrap(),
                corpus().join("op-public.pem").to_str().unwrap(),
            )?;
            for kind in ["access", "id"] {
                let claims = key
                    .verify(vector[kind].as_str().ok_or("missing signed input")?)
                    .ok_or("interop signature no longer verifies")?;
                if claims["iss"] != vector["issuer"] {
                    return Err("interop issuer changed".into());
                }
            }
            let native = tokens::fresh(&env).await?;
            env.restart().await?;
            let r = request(
                env.gw.addr,
                "GET",
                "/userinfo",
                String::new(),
                &[("authorization", &format!("Bearer {}", native.access))],
            )
            .await?;
            if r.0 != 200 {
                return Err("profile unavailable after restart".into());
            }
            Ok::<(), Err>(())
        }
        .await;
        env.close().await.unwrap();
        result.unwrap();
}
