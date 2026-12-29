#![windows_subsystem = "windows"]

fn main() {
    if let Err(message) = husk::session::run_session_host() {
        eprintln!("husk-session: {message}");
        std::process::exit(1);
    }
}
