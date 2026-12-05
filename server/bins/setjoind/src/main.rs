//! `setjoind` — unified Setjoin server executable (#543).

use std::process::ExitCode;

fn main() -> ExitCode {
    setjoin_tls::install_default_provider();
    setjoind::run_cli()
}
