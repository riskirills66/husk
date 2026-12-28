//! Elevated Windows acceptance tests.
//!
//! They are compiled on every build and ignored unless run explicitly with
//! `HUSK_ACCEPTANCE=1 cargo test --test acceptance -- --ignored --test-threads=1`
//! on an elevated Windows test host. Each test also checks the run guard itself.

use std::env;
use std::path::Path;

const ACCEPTANCE_IGNORE: &str = "requires elevated Windows test host; set HUSK_ACCEPTANCE=1";

fn acceptance_enabled() -> bool {
    let enabled = env::var("HUSK_ACCEPTANCE").ok().as_deref() == Some("1");
    if !enabled {
        eprintln!("acceptance test skipped: {ACCEPTANCE_IGNORE}");
    }
    enabled
}

fn isolated_profile() -> husk::model::Profile {
    husk::model::Profile {
        id: "acceptance-profile".into(),
        name: "Acceptance".into(),
        executable: r"C:\Windows\System32\notepad.exe".into(),
        app_id: "acceptance.app".into(),
        process_names: vec!["notepad.exe".into()],
        helper_rules: vec![],
        launch_mode: husk::model::LaunchMode::Isolated,
        identity_mode: Some(husk::model::IdentityMode::ExistingUser),
        permitted_paths: vec![],
        network_policy: husk::model::NetworkPolicy::Block,
        network_endpoints: vec![],
        applock: husk::model::AppLockConfig::default(),
        sandbox_guid: Some("acceptance-guid".into()),
        dedicated_user_name: None,
        dedicated_user_sid: None,
        cleanup_required: false,
    }
}

#[test]
#[ignore = "requires elevated Windows test host; set HUSK_ACCEPTANCE=1"]
fn acceptance_wfp_block_filters_install_and_remove() {
    if !acceptance_enabled() {
        return;
    }
    let profile = isolated_profile();
    let package_sid = "S-1-15-2-99-1-2-3-4-5-6-7";
    let filters = husk::network::apply_profile_network_policy(&profile, package_sid)
        .expect("elevated host must allow WFP filter installation");
    assert_eq!(filters.len(), 4);
    husk::network::remove_profile_filters(&filters);
    // Reconciliation must also succeed and remove stale provider filters.
    let removed = husk::network::reconcile_service_startup()
        .expect("elevated host must allow WFP reconciliation");
    assert_eq!(removed, 0);
}

#[test]
#[ignore = "requires elevated Windows test host; set HUSK_ACCEPTANCE=1"]
fn acceptance_definition_has_no_virtual_machine_dependency() {
    if !acceptance_enabled() {
        return;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for name in ["Cargo.toml", "Cargo.lock"] {
        let text = std::fs::read_to_string(root.join(name)).unwrap_or_default();
        let lower = text.to_ascii_lowercase();
        for forbidden in [
            "qemu",
            "virtualbox",
            "hypervisor",
            "libvirt",
            "whp",
            "vmware",
        ] {
            assert!(
                !lower.contains(forbidden),
                "{name} must not depend on {forbidden}"
            );
        }
    }
    let mut stack = vec![root.to_path_buf()];
    let forbidden_extensions = ["vhd", "vhdx", "vmdk", "ova", "qcow2", "vdi"];
    while let Some(directory) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let file_name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if file_name == "target" || file_name == ".git" {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
            } else if let Some(extension) = path.extension().and_then(|value| value.to_str()) {
                assert!(
                    !forbidden_extensions.contains(&extension.to_ascii_lowercase().as_str()),
                    "virtual machine image found: {}",
                    path.display()
                );
            }
        }
    }
}

#[test]
#[ignore = "requires elevated Windows test host; set HUSK_ACCEPTANCE=1"]
fn acceptance_launcher_only_never_creates_filters_or_appcontainer() {
    if !acceptance_enabled() {
        return;
    }
    let mut profile = isolated_profile();
    profile.launch_mode = husk::model::LaunchMode::LauncherOnly;
    profile.identity_mode = None;
    profile.network_policy = husk::model::NetworkPolicy::Block;
    let context = husk::launcher::LaunchContext {
        owner_sid: "S-1-5-21-1".into(),
        session_id: 1,
        user_profile: Some(r"C:\Users\acceptance".into()),
        instance_id: "instance-acceptance".into(),
        instance_number: 1,
        start_time: "2026-12-28T00:00:00Z".into(),
    };
    let plan = husk::launcher::plan_launch(&profile, &context).expect("plan launcher-only launch");
    assert_eq!(plan.desktop_name, r"WinSta0\Default");
    assert!(plan.appcontainer_package_sid.is_none());
    assert!(plan.job.kill_on_job_close);
    assert!(!plan.job.silent_breakaway_ok);
    assert!(
        husk::network::plan_filters(&profile, "S-1-15-2-1")
            .expect("launcher-only planning")
            .is_empty()
    );
}
