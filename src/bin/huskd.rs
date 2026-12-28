fn main() {
    if let Err(message) = husk::service::huskd_main() {
        eprintln!("huskd: {message}");
        std::process::exit(1);
    }
}
