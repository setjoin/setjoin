//! Process-local chain configuration for Basic and Kerberos admission (#420, #355b).
//! This cache has no shared effects and runs alongside Go's copy until deletion.
use setjoin_pg::{workers::DirectListener, AppPool};
use std::sync::{
    atomic::{AtomicU8, Ordering},
    Arc,
};
const BASIC: u8 = 1;
const KERBEROS: u8 = 2;

#[derive(Default)]
pub struct Chain {
    methods: AtomicU8,
}
impl Chain {
    pub fn basic_allowed(&self) -> bool {
        self.methods.load(Ordering::Acquire) & BASIC != 0
    }
    pub fn kerberos_allowed(&self) -> bool {
        self.methods.load(Ordering::Acquire) & KERBEROS != 0
    }
    fn publish(&self, disable_basic: Option<bool>, kerberos: bool) {
        let mut methods = 0;
        if let Some(disabled) = disable_basic {
            if !disabled {
                methods |= BASIC;
            }
            if kerberos {
                methods |= KERBEROS;
            }
        }
        self.methods.store(methods, Ordering::Release);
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
            let mut kerberos = false;
            for row in &method_rows {
                let slug = row
                    .try_get::<_, String>(0)
                    .map_err(|_| "invalid auth method slug")?;
                kerberos |= slug == "kerberos";
            }
            let rows = db
                .run_public_read_pipelined(
                    "SELECT enabled FROM feature_toggles WHERE key='feature.disable_basic_auth'",
                    &[],
                )
                .await
                .map_err(|e| format!("basic toggle: {}", e.message))?;
            let disable_basic = rows
                .first()
                .map(|row| row.try_get::<_, bool>(0))
                .transpose()
                .map_err(|_| "invalid basic toggle")?;
            Ok::<_, String>((disable_basic, kerberos))
        }
        .await;
        // Publish a complete generation; a successful refresh has no deny window,
        // and any error clears both Basic and Kerberos (fail-closed).
        let (disable_basic, kerberos) = loaded.as_ref().copied().unwrap_or_default();
        self.publish(disable_basic, kerberos);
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
                self.publish(None, false);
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
                self.publish(None, false);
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

#[cfg(test)]
mod tests {
    use super::Chain;

    #[test]
    fn missing_toggle_clears_both_methods_until_a_complete_refresh() {
        let chain = Chain::default();
        for (disable_basic, kerberos, expected) in [
            (Some(false), true, (true, true)),
            (None, true, (false, false)),
            (Some(true), true, (false, true)),
            (Some(false), false, (true, false)),
            (None, false, (false, false)),
        ] {
            chain.publish(disable_basic, kerberos);
            assert_eq!((chain.basic_allowed(), chain.kerberos_allowed()), expected);
        }
    }
}
