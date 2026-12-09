//! Process-local chain configuration for Basic and Kerberos admission (#420, #355b).
//! This cache has no shared effects and runs alongside Go's copy until deletion.
use setjoin_pg::{workers::DirectListener, AppPool};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
#[derive(Default)]
pub struct Chain {
    basic: AtomicBool,
    kerberos: AtomicBool,
}
impl Chain {
    pub fn basic_allowed(&self) -> bool {
        self.basic.load(Ordering::Acquire)
    }
    pub fn kerberos_allowed(&self) -> bool {
        self.kerberos.load(Ordering::Acquire)
    }
    /// Read the same two authoritative configuration statements as Go. JWT stays
    /// installed independently of this snapshot, including query and scan failures.
    pub async fn reload(&self, db: &AppPool) -> Result<(), String> {
        let loaded = async {
            let method_rows = db
                .run_public_read_pipelined(
                    "SELECT slug,priority,config_json::text FROM auth_methods WHERE enabled=TRUE ORDER BY priority ASC",
                    &[],
                )
                .await
                .map_err(|e| format!("auth methods: {}", e.message))?;
            let kerberos = method_rows.iter().any(|row| {
                row.try_get::<_, String>(0)
                    .is_ok_and(|slug| slug == "kerberos")
            });
            let rows = db
                .run_public_read_pipelined(
                    "SELECT enabled FROM feature_toggles WHERE key='feature.disable_basic_auth'",
                    &[],
                )
                .await
                .map_err(|e| format!("basic toggle: {}", e.message))?;
            let basic = rows.first().is_some_and(|r| !r.get::<_, bool>(0));
            Ok::<_, String>((basic, kerberos))
        }
        .await;
        // Publish a complete generation; a successful refresh has no deny window,
        // and any error clears both Basic and Kerberos (fail-closed).
        let (basic, kerberos) = loaded.as_ref().copied().unwrap_or((false, false));
        self.basic.store(basic, Ordering::Release);
        self.kerberos.store(kerberos, Ordering::Release);
        loaded?;
        Ok(())
    }
    /// Every connection subscribes before refreshing, repairing notifications lost
    /// during connection loss. A socket loss retains the last snapshot as Go does;
    /// a failed authoritative refresh removes password and Kerberos admission until recovery.
    pub async fn listen(
        self: Arc<Self>,
        db: AppPool,
        direct: String,
        mut stop: tokio::sync::oneshot::Receiver<()>,
    ) {
        let mut subscribed = false;
        loop {
            let connected = tokio::select! {_=&mut stop=>return,r=tokio::time::timeout(std::time::Duration::from_secs(5),DirectListener::connect(&direct,"config_changed"))=>r};
            if let Ok(Ok(mut listener)) = connected {
                subscribed = true;
                if let Err(error) = self.reload(&db).await {
                    eprintln!("auth-chain reload: {error}");
                }
                loop {
                    tokio::select! {
                     _=&mut stop=>{drop(listener);return;},
                     message=listener.recv()=>{
                         if message.is_none(){break;}
                         if let Err(error)=self.reload(&db).await{eprintln!("auth-chain reload: {error}");}
                     }
                    }
                }
            } else if !subscribed {
                self.basic.store(false, Ordering::Release);
                self.kerberos.store(false, Ordering::Release);
            }
            tokio::select! {_=&mut stop=>return,_=tokio::time::sleep(std::time::Duration::from_secs(1))=>{}}
        }
    }

    /// Multiplex `config_changed` over a shared [`setjoin_pg::ListenHub`] (#543).
    pub async fn listen_with_hub(
        self: Arc<Self>,
        db: AppPool,
        hub: setjoin_pg::ListenHub,
        mut stop: tokio::sync::oneshot::Receiver<()>,
    ) {
        let mut sub = match hub.subscribe("config_changed").await {
            Ok(sub) => sub,
            Err(_) => {
                self.basic.store(false, Ordering::Release);
                self.kerberos.store(false, Ordering::Release);
                let _ = stop.await;
                return;
            }
        };
        if let Err(error) = self.reload(&db).await {
            eprintln!("auth-chain reload: {error}");
        }
        loop {
            tokio::select! {
                _ = &mut stop => return,
                event = sub.recv() => {
                    if event.is_none() {
                        return;
                    }
                    if let Err(error) = self.reload(&db).await {
                        eprintln!("auth-chain reload: {error}");
                    }
                }
            }
        }
    }
}
