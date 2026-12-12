//! Runs only Cargo's compiled process, with an explicit loopback fixture environment.

use serde_json::Value;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};

pub struct Proc {
    child: Child,
}

pub fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("free port");
    listener.local_addr().expect("addr").port()
}

pub fn spawn(env: &[(String, String)]) -> Proc {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_asrbotd"));
    cmd.env_clear()
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
        cmd.env("LLVM_PROFILE_FILE", profile);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    Proc {
        child: cmd.spawn().expect("spawn asrbotd"),
    }
}

impl Proc {
    pub fn terminate(&self) {
        self.send_signal(libc::SIGTERM);
    }

    pub fn interrupt(&self) {
        self.send_signal(libc::SIGINT);
    }

    fn send_signal(&self, sig: libc::c_int) {
        let pid = self.child.id().expect("live process");
        // SAFETY: kill(2) targets only the uncollected child we just launched.
        #[allow(unsafe_code)]
        let rc = unsafe { libc::kill(pid as i32, sig) };
        assert_eq!(rc, 0, "failed to signal asrbotd");
    }

    pub async fn finish(mut self) -> (i32, Vec<Value>) {
        let mut stdout = self.child.stdout.take().expect("stdout");
        let mut text = String::new();
        let status = tokio::time::timeout(Duration::from_secs(15), async {
            stdout
                .read_to_string(&mut text)
                .await
                .expect("read process log");
            self.child.wait().await
        })
        .await
        .expect("process exit timed out")
        .expect("wait");
        let lines = text
            .lines()
            .map(|line| {
                let mut event: Value = serde_json::from_str(line).expect("structured log");
                let time = event
                    .as_object_mut()
                    .expect("log object")
                    .remove("time")
                    .expect("log timestamp");
                assert!(time.as_str().is_some_and(|t| !t.is_empty()));
                event
            })
            .collect();
        (status.code().expect("normal exit"), lines)
    }
}

pub async fn wait_ready(port: u16) {
    for _ in 0..400 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("asrbotd did not listen on {port}");
}
