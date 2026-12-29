include!("assets/version-resource.rs");

fn main() {
    println!("cargo:rerun-if-changed=assets/husk.ico");
    println!("cargo:rerun-if-changed=assets/version-resource.rc");
    println!("cargo:rerun-if-changed=assets/version-resource.rs");
    for (bin, description, internal_name, original_filename) in [
        ("husk", "Husk Sandbox Launcher", "husk", "husk.exe"),
        ("huskd", "Husk Sandbox Service", "huskd", "huskd.exe"),
        (
            "husk-session",
            "Husk Session Host",
            "husk-session",
            "husk-session.exe",
        ),
    ] {
        let rc = write_version_resource(
            "assets/version-resource.rc",
            "assets/husk.ico",
            bin,
            description,
            internal_name,
            original_filename,
        );
        embed_resource::compile_for(&rc, [bin], embed_resource::NONE);
    }
}
