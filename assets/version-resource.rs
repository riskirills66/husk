use std::env;
use std::fs;
use std::path::PathBuf;

fn version_numeric(version: &str) -> String {
    let mut numbers = version
        .split(|character: char| !character.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .map(|part| part.parse::<u32>().unwrap_or(0));
    format!(
        "{},{},{},0",
        numbers.next().unwrap_or(0),
        numbers.next().unwrap_or(0),
        numbers.next().unwrap_or(0)
    )
}

#[allow(clippy::too_many_arguments)]
fn write_version_resource(
    template_path: &str,
    icon: &str,
    name: &str,
    description: &str,
    internal_name: &str,
    original_filename: &str,
    manifest: Option<&str>,
) -> PathBuf {
    let template = fs::read_to_string(template_path)
        .unwrap_or_else(|error| panic!("cannot read {template_path}: {error}"));
    let version = env::var("CARGO_PKG_VERSION").expect("CARGO_PKG_VERSION");
    let numeric = version_numeric(&version);
    let dotted = numeric.replace(',', ".");
    let content = template
        .replace("@ICON@", icon)
        .replace("@FILEVERSION@", &numeric)
        .replace("@FILEDOTTED@", &dotted)
        .replace("@VERSION@", &version)
        .replace("@DESCRIPTION@", description)
        .replace("@INTERNALNAME@", internal_name)
        .replace("@ORIGINALFILENAME@", original_filename)
        .replace(
            "@MANIFEST@",
            manifest
                .map(|path| format!("1 24 \"{path}\""))
                .unwrap_or_default()
                .as_str(),
        );
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let rc_path = out_dir.join(format!("{name}.rc"));
    fs::write(&rc_path, content)
        .unwrap_or_else(|error| panic!("cannot write {}: {error}", rc_path.display()));
    rc_path
}
