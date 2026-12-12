//! Exercise the SAML registry listener from the served auth process.
use crate::saml::*;
use flows::{wait,ENTITY};

#[tokio::test]
async fn saml_sp_seed_and_tick() {
    let _serial=SERIAL.lock().await;
    let env=flows::Env::start(false).await.unwrap();
    let result=async{
        wait(&env,ENTITY,true).await?;
        env.c.execute("UPDATE saml_sp_registrations SET enabled=false WHERE id=34101",&[]).await?;
        env.c.execute("SELECT pg_notify('config_changed','{\"key\":\"saml_sp\"}')",&[]).await?;
        wait(&env,ENTITY,false).await
    }.await;
    env.close().await.unwrap();
    result.unwrap();
}

#[tokio::test]
async fn saml_sp_requires_exact_config_fields() {
    let _serial=SERIAL.lock().await;
    let env=flows::Env::start(false).await.unwrap();
    let result=async{
        wait(&env,ENTITY,true).await?;
        env.c.batch_execute("BEGIN; SET LOCAL session_replication_role=replica; UPDATE saml_sp_registrations SET enabled=false WHERE id=34101; COMMIT").await?;
        env.c.execute("SELECT pg_notify('config_changed','{\"KeY\":\"saml_sp\"}')",&[]).await?;
        // A mixed-case key does not signal a reload. Keep serving the initial
        // signed request until the canonical notification is delivered.
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let watch=observation::Watch::start(&env,&[]).await?;
        let reply=request(env.gw.addr,"GET",flows::LOGIN,String::new(),&[]).await?;
        tracking::login(reply,watch.started,ENTITY,flows::LOGIN,false,false)?;
        watch.unchanged(&env).await?;
        env.c.execute("SELECT pg_notify('config_changed','{\"key\":\"saml_sp\"}')",&[]).await?;
        wait(&env,ENTITY,false).await?;

        // Prove the normal mapping is served before committing the uppercase
        // field. An invalid mapping with no idp_group withdraws the snapshot.
        for (field,available) in [("idp_group",true),("IDP_GROUP",false),("idp_group",true)]{
            let mapping=json!([{(field):"team"}]).to_string();
            env.c.execute("UPDATE saml_sp_registrations SET enabled=true,group_mappings=$1::text::jsonb WHERE id=34101",&[&mapping]).await?;
            env.c.execute("SELECT pg_notify('config_changed','{\"key\":\"auth_methods\"}')",&[]).await?;
            wait(&env,ENTITY,available).await?;
        }
        Ok::<(),Err>(())
    }.await;
    env.close().await.unwrap();
    result.unwrap();
}
