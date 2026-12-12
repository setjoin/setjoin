//! The metadata listener rejects a local endpoint without dialing it and
//! does not partially publish a failed snapshot.
use crate::saml::*;
use tokio::sync::oneshot;
use flows::{wait,ENTITY};
pub async fn run() {
    for host in ["127.0.0.1", "localhost"] {
        let _serial = SERIAL.lock().await;
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = count.clone();
        let (stop, mut rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {_=&mut rx=>break,accepted=tcp.accept()=>{let (_stream,_)=accepted.unwrap();counter.fetch_add(1,std::sync::atomic::Ordering::SeqCst);}}
            }
        });
    for outer in [false,true]{
        let env=flows::Env::start(outer).await.unwrap();
        let result=async{
            wait(&env,ENTITY,true).await?;
            // Commit both entries together so the listener reconciles one snapshot.
            env.c.execute(
                "WITH changed AS (
                     UPDATE saml_sp_registrations SET idp_metadata_url=$1 WHERE id=34101
                     RETURNING idp_sso_url,idp_cert_enc,sp_entity_id,sp_acs_url,group_mappings
                 )
                 INSERT INTO saml_sp_registrations(id,idp_entity_id,idp_metadata_url,idp_sso_url,idp_cert_enc,sp_entity_id,sp_acs_url,group_mappings)
                 SELECT 34102,'idfed3-sentinel',$2,idp_sso_url,idp_cert_enc,sp_entity_id,sp_acs_url,group_mappings FROM changed",
                &[&format!("https://{host}:{port}/metadata"), &setjoin_conformance::identity::metadata("Redirect")],
            ).await?;
            wait(&env,ENTITY,false).await?;
            let path="/auth/saml/idfed3-sentinel/login";
            let watch=observation::Watch::start(&env,&[]).await?;
            let reply=request(env.gw.addr,"GET",path,String::new(),&[]).await?;
            verify(path,reply,not_found())?;
            watch.unchanged(&env).await?;
            env.c.execute("DELETE FROM saml_sp_registrations WHERE id=34101", &[]).await?;
            wait(&env,"idfed3-sentinel",true).await
        }.await;
        env.close().await.unwrap();
        result.unwrap();
    }
    let _=stop.send(());
    task.await.unwrap();
    assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst),0);
    }
}
