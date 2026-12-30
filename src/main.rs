#![windows_subsystem = "windows"]

fn main() {
    if let Err(message) = husk::run() {
        if std::env::args().nth(1).as_deref() == Some("--uac-approve") {
            std::process::exit(1);
        }
        husk::show_error_dialog(&message);
        std::process::exit(1);
    }
}
