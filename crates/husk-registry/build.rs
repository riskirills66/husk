include!("../../assets/version-resource.rs");

fn main() {
    println!("cargo:rerun-if-changed=../../assets/husk.ico");
    println!("cargo:rerun-if-changed=../../assets/version-resource.rc");
    println!("cargo:rerun-if-changed=../../assets/version-resource.rs");
    let rc = write_version_resource(
        "../../assets/version-resource.rc",
        "../../assets/husk.ico",
        "husk_registry",
        "Husk Registry Shim",
        "husk_registry",
        "husk_registry.dll",
        None,
    );
    embed_resource::compile_for_everything(&rc, embed_resource::NONE);
}
