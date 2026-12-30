include!("../assets/version-resource.rs");

fn main() {
    println!("cargo:rerun-if-changed=../assets/husk.ico");
    println!("cargo:rerun-if-changed=../assets/husk.manifest");
    println!("cargo:rerun-if-changed=../assets/version-resource.rc");
    println!("cargo:rerun-if-changed=../assets/version-resource.rs");
    let rc = write_version_resource(
        "../assets/version-resource.rc",
        "../assets/husk.ico",
        "HuskSetup",
        "Husk Sandbox Launcher Setup",
        "HuskSetup",
        "HuskSetup.exe",
        Some("../assets/husk.manifest"),
    );
    embed_resource::compile_for(&rc, ["HuskSetup"], embed_resource::NONE);
}
