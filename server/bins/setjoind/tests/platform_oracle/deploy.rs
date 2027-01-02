//! Real SSH protocol peer: authenticate the fixture key, capture commands, never execute.
use crate::common::BoxError;
use russh::{
    keys::{Algorithm, PrivateKey, PublicKey},
    server::{self, Server as _, VerifiedPublicKey},
    Channel, ChannelId,
};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
#[derive(Clone)]
struct Handler {
    node: usize,
    client: PublicKey,
    commands: Arc<Mutex<Vec<(usize, String)>>>,
    hold: bool,
    signal: bool,
    output: Option<Vec<u8>>,
}
impl server::Server for Handler {
    type Handler = Self;
    fn new_client(&mut self, _: Option<SocketAddr>) -> Self {
        self.clone()
    }
}
impl server::Handler for Handler {
    type Error = russh::Error;
    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<server::Auth, Self::Error> {
        Ok(
            if user == "root" && key.public_key.key_data() == self.client.key_data() {
                server::Auth::Accept
            } else {
                server::Auth::reject()
            },
        )
    }
    async fn channel_open_session(
        &mut self,
        _: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }
    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.commands.lock().unwrap().push((
            self.node,
            String::from_utf8(data.to_vec()).expect("fixture commands UTF8"),
        ));
        session.channel_success(channel)?;
        if !self.hold {
            let cmd = String::from_utf8_lossy(data);
            let default_output = if cmd.contains("pg_stat_replication") {
                b" replicator | streaming \n(1 row)\n".to_vec()
            } else if cmd.contains("pg_is_in_recovery") {
                b" t \n(1 row)\n".to_vec()
            } else {
                b"ok\n".to_vec()
            };
            session.data(channel, self.output.clone().unwrap_or(default_output))?;
            if self.signal {
                session.exit_signal_request(
                    channel,
                    russh::Sig::TERM,
                    false,
                    "gofree-plat2b signal",
                    "en",
                )?;
            } else {
                session.exit_status_request(channel, if self.output.is_some() { 1 } else { 0 })?;
            }
            session.eof(channel)?;
            session.close(channel)?;
        }
        Ok(())
    }
}
pub struct Peer {
    pub addresses: Vec<String>,
    pub private_key: String,
    pub host_key: String,
    commands: Arc<Mutex<Vec<(usize, String)>>>,
    stops: Vec<server::RunningServerHandle>,
    tasks: Vec<tokio::task::JoinHandle<std::io::Result<()>>>,
}
impl Peer {
    pub async fn start(mode: &str) -> Result<Self, BoxError> {
        use std::io::Write;
        if let Ok(ledger) = std::env::var("GOFREE_RESOURCE_LEDGER") {
            writeln!(
                std::fs::OpenOptions::new().append(true).open(ledger)?,
                "Owned gofree-plat2b fake SSH listeners (in-process, stopped by Drop)"
            )?;
        }
        let host = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)?;
        let client = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)?;
        let certificates = if mode == "host-cert" {
            let mut builder = ssh_key::certificate::Builder::new_with_random_nonce(
                &mut rand::rng(),
                host.public_key(),
                0,
                u64::MAX,
            )?;
            builder.serial(455)?;
            builder.key_id("gofree-plat2b-peer")?;
            builder.cert_type(ssh_key::certificate::CertType::Host)?;
            builder.valid_principal("mail.test")?;
            vec![builder.sign(&host)?]
        } else {
            vec![]
        };
        let pinned = match certificates.first() {
            Some(cert) => cert.to_openssh()?,
            None => host.public_key().to_openssh()?,
        };
        let private_key = if mode == "rsa" {
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../tests/conformance/platform/ssh/client-rsa.pem"
            ))
            .to_owned()
        } else {
            client
                .to_openssh(russh::keys::ssh_key::LineEnding::LF)?
                .to_string()
        };
        let client_public = if mode == "rsa" {
            PublicKey::from_openssh(include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../tests/conformance/platform/ssh/client-rsa.pub"
            )))?
        } else {
            client.public_key().clone()
        };
        let mut peer = Self {
            addresses: vec![],
            private_key,
            host_key: pinned,
            commands: Arc::new(Mutex::new(vec![])),
            stops: vec![],
            tasks: vec![],
        };
        let config = Arc::new(server::Config {
            keys: vec![host],
            certificates,
            auth_rejection_time: std::time::Duration::ZERO,
            auth_rejection_time_initial: Some(std::time::Duration::ZERO),
            ..Default::default()
        });
        for node in 0..3 {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            peer.addresses.push(listener.local_addr()?.to_string());
            let mut handler=Handler{node,client:client_public.clone(),commands:peer.commands.clone(),hold:mode=="hold",signal:mode=="signal",output:match mode {"invalid-utf8"=>Some(vec![0xff,0xfe]),"truncated-utf8"=>Some("界".repeat(1400).into_bytes()),"redact"=>Some(format!("{}\ngofree-plat2b-node-password\nhealth_check_password = 'unshared-secret'\n",peer.private_key).into_bytes()),_=>None}};
            let config = config.clone();
            let (starter, ready) = tokio::sync::oneshot::channel();
            peer.tasks.push(tokio::spawn(async move {
                let server = handler.run_on_socket(config, &listener);
                let _ = starter.send(server.handle());
                server.await
            }));
            peer.stops.push(ready.await?);
        }
        Ok(peer)
    }
    pub fn command_count(&self) -> usize {
        self.commands.lock().unwrap().len()
    }
    pub fn body(&self, body: &str) -> Result<String, BoxError> {
        let mut out = body.replace(
            "\"{{ssh-inline-key}}\"",
            &serde_json::to_string(&self.private_key)?,
        );
        for (i, address) in self.addresses.iter().enumerate() {
            out = out.replace(&format!("{{{{ssh-node-{}}}}}", i + 1), address);
        }
        Ok(out)
    }
    /// Only the in-process peer receives this data. Failure diagnostics report
    /// the operation and node, never the original command or its substitutions.
    pub(super) fn check_trace(&self, completed: usize, first_only: bool) -> Result<(), BoxError> {
        let commands = self.commands.lock().unwrap();
        let mut trace = commands.iter();
        let mut previous = None;
        let pass = regex::Regex::new(r"health_check_password\s*=\s*'([0-9a-f]{32})'")?;
        let mut hosts = Vec::new();
        let mut masters = Vec::new();
        for address in &self.addresses {
            let ip = address.parse::<SocketAddr>()?.ip();
            hosts.push(ip.to_string());
            masters.push(SocketAddr::new(ip, 9333).to_string());
        }
        let peers = masters.join(",");
        for _ in 0..completed {
            for node in 0..3 {
                expect(&mut trace, node, "echo ok && hostname")?;
            }
            let mut install = None;
            for node in 0..3 {
                let cmd = command(&mut trace, node)?;
                if install.is_some_and(|prior| prior != cmd) {
                    return Err("package installers disagree".into());
                }
                install = Some(cmd);
                check_install(cmd)?;
            }
            let primary = &hosts[0];
            for standby in [1, 2] {
                for cmd in [
                    "systemctl stop postgresql".to_owned(),
                    "rm -rf /var/lib/postgresql/18/main".into(),
                    format!("pg_basebackup -h {primary} -D /var/lib/postgresql/18/main -U replicator -P -X stream"),
                    "touch /var/lib/postgresql/18/main/standby.signal".into(),
                    format!("echo 'primary_conninfo = host={primary} port=5432 user=replicator' >> /var/lib/postgresql/18/main/postgresql.auto.conf"),
                    "systemctl start postgresql".into()
                ] { expect(&mut trace,standby,&cmd)?; }
            }
            let mut shared = None;
            for node in 0..3 {
                let cmd = command(&mut trace, node)?;
                let password = pass
                    .captures(cmd)
                    .and_then(|m| m.get(1))
                    .ok_or("missing generated Pgpool password")?
                    .as_str();
                if shared.is_some_and(|value| value != password) || previous == Some(password) {
                    return Err("Pgpool password must be shared only within a run".into());
                }
                shared = Some(password);
                self.pgpool(node, &hosts, password, cmd)?;
            }
            previous = shared;
            for (node, host) in hosts.iter().enumerate() {
                Self::seaweed(host, &peers, command(&mut trace, node)?)?;
            }
            let master = &masters[0];
            for cmd in [
                format!("weed shell -master={master} volume.configure.replication 001"),
                format!("weed shell -master={master} volume.balance"),
                format!("curl -s http://{master}/cluster/status"),
            ] {
                expect(&mut trace, 0, &cmd)?;
            }
            for node in 0..3 {
                expect(&mut trace,node,"systemctl start postgresql && systemctl start pgpool2 && systemctl start seaweedfs-master")?;
            }
            for node in 0..3 {
                let query = if node == 0 {
                    "SELECT usename, application_name, state, sync_state, sync_priority FROM pg_stat_replication;"
                } else {
                    "SELECT pg_is_in_recovery();"
                };
                expect(
                    &mut trace,
                    node,
                    &format!("psql -U mail -d mailserver -c \"{query}\""),
                )?;
            }
        }
        if first_only {
            expect(&mut trace, 0, "echo ok && hostname")?;
        }
        if trace.next().is_some() {
            return Err("unexpected additional SSH request".into());
        }
        Ok(())
    }

    fn pgpool(
        &self,
        node: usize,
        hosts: &[String],
        password: &str,
        cmd: &str,
    ) -> Result<(), BoxError> {
        let mut lines = cmd;
        take(
            &mut lines,
            "set -e\ninstall -d -o root -g root -m 0755 /etc/pgpool2\n",
        )?;
        let failover = here(&mut lines, "/etc/pgpool2/failover.sh", "ENDOFFAILOVER")?;
        if failover
            != include_str!("../../../../crates/domains/platform/src/deploy/assets/failover.sh")
        {
            return Err("incorrect failover content".into());
        }
        take(
            &mut lines,
            "chown root:root /etc/pgpool2/failover.sh\nchmod 0700 /etc/pgpool2/failover.sh\n",
        )?;
        let known = here(&mut lines, "/etc/pgpool2/known_hosts", "ENDOFKNOWNHOSTS")?;
        // The three SSH listeners share one loopback host and one failover pin.
        if known != format!("{} {}", hosts[0], self.host_key.trim()) {
            return Err("incorrect peer inventory".into());
        }
        take(
            &mut lines,
            "chown root:root /etc/pgpool2/known_hosts\nchmod 0644 /etc/pgpool2/known_hosts\n",
        )?;
        let config = here(&mut lines, "/etc/pgpool2/pgpool.conf", "ENDOFCONFIG")?;
        let mut template =
            include_str!("../../../../crates/domains/platform/src/deploy/assets/pgpool.conf")
                .replace("{{.MyHost}}", &hosts[node])
                .replace("{{.PgpoolPass}}", password);
        let mut peer = 1;
        for (index, host) in hosts.iter().enumerate() {
            template = template.replace(&format!("{{{{.Node{}}}}}", index + 1), host);
            if index != node {
                template = template.replace(&format!("{{{{.Peer{peer}}}}}"), host);
                peer += 1;
            }
        }
        if config != template {
            return Err("Pgpool configuration mismatch".into());
        }
        take(
            &mut lines,
            "chown root:postgres /etc/pgpool2/pgpool.conf\nchmod 0640 /etc/pgpool2/pgpool.conf\n",
        )?;
        if lines != "systemctl restart pgpool2 2>/dev/null || systemctl restart pgpool 2>/dev/null"
        {
            return Err("unexpected Pgpool activation".into());
        }
        Ok(())
    }

    fn seaweed(host: &str, peers: &str, cmd: &str) -> Result<(), BoxError> {
        let mut lines = cmd;
        take(
            &mut lines,
            "set -e\ninstall -d -o root -g mail -m 0750 /etc/mail\n",
        )?;
        let config = here(&mut lines, "/etc/mail/seaweedfs-s3.json", "ENDOFS3CONFIG")?;
        let expected = json!({"identities":[{
            "name":"admin","credentials":[{"accessKey":"test-access","secretKey":"test-secret"}],
            "actions":["Admin","Read","Write","List","Tagging"]
        }]});
        if setjoin_http_wire::input::parse_json::<Value>(config.as_bytes()).ok() != Some(expected) {
            return Err("unexpected loopback storage identity".into());
        }
        take(
            &mut lines,
            "chown root:mail /etc/mail/seaweedfs-s3.json\nchmod 0640 /etc/mail/seaweedfs-s3.json\n",
        )?;
        let unit = here(
            &mut lines,
            "/etc/systemd/system/seaweedfs.service",
            "ENDOFUNIT",
        )?;
        let expected =
            include_str!("../../../../crates/domains/platform/src/deploy/assets/seaweedfs.service")
                .replacen("%s", "/data/seaweedfs", 1)
                .replacen("%s", &format!("  -master.peers={peers} \\\n"), 1)
                .replacen("%d", "9000", 1)
                .replacen("%d", "100", 1)
                .replacen("%s", &format!("rack1-{host}"), 1);
        if unit!=expected || lines!="systemctl daemon-reload\nsystemctl enable seaweedfs\nsystemctl restart seaweedfs"{
            return Err("storage unit or activation order mismatch".into());
        }
        Ok(())
    }
}

type Commands<'a> = std::slice::Iter<'a, (usize, String)>;

fn command<'a>(trace: &mut Commands<'a>, node: usize) -> Result<&'a str, BoxError> {
    let (recipient, cmd) = trace
        .next()
        .ok_or_else(|| format!("missing SSH request on node {node}"))?;
    if node != *recipient {
        return Err(format!("expected SSH request on {node}, got {recipient}").into());
    }
    Ok(cmd)
}

fn expect(trace: &mut Commands<'_>, node: usize, cmd: &str) -> Result<(), BoxError> {
    if command(trace, node)? != cmd {
        return Err(format!("unexpected SSH request on node {node}").into());
    }
    Ok(())
}

fn take(input: &mut &str, prefix: &str) -> Result<(), BoxError> {
    *input = input
        .strip_prefix(prefix)
        .ok_or("incorrect deployment file operation")?;
    Ok(())
}

fn here<'a>(input: &mut &'a str, file: &str, end: &str) -> Result<&'a str, BoxError> {
    take(input, &format!("cat > {file} << '{end}'\n"))?;
    let (data, rest) = input
        .split_once(&format!("\n{end}\n"))
        .ok_or("unterminated file contents")?;
    *input = rest;
    Ok(data)
}

fn check_install(cmd: &str) -> Result<(), BoxError> {
    let digest = "a".repeat(64);
    let prelude =
        "apt-get update && apt-get install -y postgresql-18 pgpool2 && weedTmp=$(mktemp -d)";
    let archive =
        "https://github.com/seaweedfs/seaweedfs/releases/download/v3.80/linux_amd64.tar.gz";
    let mut rest = cmd;
    take(&mut rest, prelude)?;
    take(
        &mut rest,
        " && trap 'rm -rf \"$weedTmp\"' EXIT && curl -fsSL -o $weedTmp/linux_amd64.tar.gz ",
    )?;
    take(&mut rest, archive)?;
    take(&mut rest," && if command -v sha256sum >/dev/null 2>&1; then weedGot=$(sha256sum $weedTmp/linux_amd64.tar.gz | cut -d' ' -f1); else weedGot=$(shasum -a 256 $weedTmp/linux_amd64.tar.gz | cut -d' ' -f1); fi")?;
    take(&mut rest,&format!(" && if [ \"$weedGot\" != \"{digest}\" ]; then echo \"seaweedfs v3.80 checksum mismatch: expected {digest}, got $weedGot — refusing to install\" >&2; exit 1; fi"))?;
    if rest!=" && tar -xzf $weedTmp/linux_amd64.tar.gz -C \"$weedTmp\" weed && install -m 0755 \"$weedTmp/weed\" /usr/local/bin/weed"{
        return Err("unexpected storage package extraction".into());
    }
    Ok(())
}
impl Drop for Peer {
    fn drop(&mut self) {
        for stop in &self.stops {
            stop.shutdown("owned gofree-plat2b fixture ended".into());
        }
        for task in &self.tasks {
            task.abort();
        }
    }
}
