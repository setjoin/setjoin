fn main() {
    setjoin_tls::install_default_provider();
    std::process::exit(setjoin_mailctl::run(std::env::args().skip(1).collect()));
}
