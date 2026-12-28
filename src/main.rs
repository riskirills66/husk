fn main() {
    if let Err(message) = husk::run() {
        eprintln!("husk: {message}");
        std::process::exit(1);
    }
}
