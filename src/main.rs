#![windows_subsystem = "windows"]

fn main() {
    if let Err(message) = husk::run() {
        husk::show_error_dialog(&message);
        std::process::exit(1);
    }
}
