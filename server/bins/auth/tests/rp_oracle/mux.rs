//! The gateway GET link alias refuses the method. Unknown paths have no handler.
use super::*;
pub(crate) async fn run(group:&str,kind:&str)->Result<(),Err>{
    let _serial=SERIAL.lock().await;
    let env=flows::Env::start(true).await?;
    let result=async{
        let watch=observation::Watch::public(&env).await?;
        let (path,method,allow)=match(group,kind){
            ("alias","head")=>("/auth/oidc/link","HEAD",Some("POST")),
            ("alias","success"|"cross-tenant"|"invalid-input")=>("/auth/oidc/link","GET",Some("POST")),
            ("mux","invalid-input")=>("/auth/oidc/login","POST",Some("GET, HEAD")),
            ("mux","success"|"cross-tenant")=>("/auth/oidc/missing","GET",None),
            _=>return Err("unknown RP dispatch case".into())
        };
        let query=if kind=="invalid-input"{"?provider=missing"}else{""};
        let hs=if kind=="cross-tenant"{vec![("authorization","Bearer foreign"),("x-user-id","99999")]}else{vec![]};
        let reply=request(env.gw.addr,method,&format!("{path}{query}"),"{".into(),&hs).await?;
        let mut headers=json!({"content-type":"text/plain; charset=utf-8","x-content-type-options":"nosniff"});
        let (status,mut text)=if let Some(allow)=allow{
            headers["allow"]=json!(allow);
            (405,"Method Not Allowed\n")
        }else{(404,"404 page not found\n")};
        if method=="HEAD"{headers["content-length"]=json!(text.len().to_string());text="";}
        common::factors::verify(path,reply,(status,headers,json!(text)))?;
        watch.unchanged(&env).await
    }.await;
    env.close().await?;
    result
}
