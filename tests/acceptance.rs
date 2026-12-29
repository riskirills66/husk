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
        runtime_dlls: vec![],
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

#[test]
#[ignore = "requires elevated Windows test host; set HUSK_ACCEPTANCE=1"]
fn acceptance_token_and_session_binding_checks() {
    if !acceptance_enabled() {
        return;
    }
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenSessionId, TokenUser,
    };
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, OpenProcessToken,
    };

    let mut token = std::ptr::null_mut();
    // SAFETY: current process pseudo-handle and valid out pointer.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    assert_ne!(opened, 0, "OpenProcessToken failed");
    let mut session: u32 = u32::MAX;
    let mut returned = 0u32;
    // SAFETY: token is open and session is valid out pointer.
    let session_ok = unsafe {
        GetTokenInformation(
            token,
            TokenSessionId,
            &mut session as *mut u32 as *mut core::ffi::c_void,
            4,
            &mut returned,
        )
    };
    assert_ne!(session_ok, 0, "GetTokenInformation(TokenSessionId) failed");
    let mut needed = 0u32;
    // SAFETY: sizing call with null buffer.
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    assert!(needed > 0);
    let mut buffer = vec![0u8; needed as usize];
    // SAFETY: buffer sized from prior call.
    let user_ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr() as *mut core::ffi::c_void,
            needed,
            &mut returned,
        )
    };
    assert_ne!(user_ok, 0);
    let token_user = unsafe { std::ptr::read_unaligned(buffer.as_ptr() as *const TOKEN_USER) };
    let mut sid_string = std::ptr::null_mut();
    // SAFETY: SID pointer from token buffer.
    let sid_ok = unsafe {
        windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW(
            token_user.User.Sid,
            &mut sid_string,
        )
    };
    assert_ne!(sid_ok, 0);
    let sid = unsafe {
        let mut length = 0usize;
        while *sid_string.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(sid_string, length))
    };
    // SAFETY: token opened above.
    unsafe {
        windows_sys::Win32::Foundation::CloseHandle(token);
        windows_sys::Win32::Foundation::LocalFree(sid_string as *mut core::ffi::c_void);
    }
    let mut process_session = u32::MAX;
    // SAFETY: valid process id and out pointer.
    let mapped = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut process_session) };
    assert_ne!(mapped, 0);
    assert_eq!(process_session, session);
    husk::identity::validate_existing_user_token(&sid, session, &sid, session)
        .expect("current token must match owner and session");
    assert!(
        husk::identity::validate_existing_user_token(&sid, session, &sid, session + 1).is_err()
    );
    assert!(
        husk::identity::validate_existing_user_token("S-1-5-21-0-0-0-9999", session, &sid, session)
            .is_err()
    );
    assert!(
        !husk::session::active_session_ids().is_empty(),
        "interactive session enumeration must find the current session"
    );
}

#[test]
#[ignore = "requires elevated Windows test host; set HUSK_ACCEPTANCE=1"]
fn acceptance_registry_broker_isolates_sandbox_writes_from_host_hkcu() {
    if !acceptance_enabled() {
        return;
    }
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_ALL_ACCESS, KEY_READ, REG_SZ, RegCloseKey, RegCreateKeyExW,
        RegDeleteKeyW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    };
    let root = env::temp_dir().join(format!(
        "husk-acceptance-registry-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let store = husk::config::Store::new(&root);
    store.ensure_layout().unwrap();
    let mut profile = isolated_profile();
    profile.sandbox_guid = Some("acceptance-registry-guid".into());
    profile.identity_mode = Some(husk::model::IdentityMode::ExistingUser);

    // Host sentinel under HKCU must remain untouched.
    let host_subkey = husk::wide(r"Software\HuskAcceptanceHostSentinel");
    let host_name = husk::wide("sentinel");
    let host_value = husk::wide("host-original");
    let mut host_key: HKEY = std::ptr::null_mut();
    // SAFETY: valid HKCU hive and NUL-terminated strings.
    let mut disposition = 0u32;
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            host_subkey.as_ptr(),
            0,
            std::ptr::null(),
            0,
            KEY_ALL_ACCESS,
            std::ptr::null(),
            &mut host_key,
            &mut disposition,
        )
    };
    assert_eq!(status, 0, "cannot create host sentinel key");
    let bytes: Vec<u8> = host_value
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    // SAFETY: host key is open and bytes is valid UTF-16.
    let status = unsafe {
        RegSetValueExW(
            host_key,
            host_name.as_ptr(),
            0,
            REG_SZ,
            bytes.as_ptr(),
            bytes.len() as u32,
        )
    };
    assert_eq!(status, 0);

    let mut broker = husk::session::RegistryBroker::open(&store, &profile)
        .expect("elevated host must be able to load a sandbox hive");
    let create = broker.handle_request(&husk::ipc::Request::new(
        1,
        "reg_create",
        serde_json::json!({"token": 0u64, "subkey": r"Software\HuskAcceptanceSandbox"}),
    ));
    assert!(create.ok, "sandbox reg_create failed: {:?}", create.error);
    let token = create
        .result
        .as_ref()
        .and_then(|value| value.get("token"))
        .and_then(serde_json::Value::as_u64)
        .expect("reg_create must return a handle token");
    let value_bytes = "sandbox-secret"
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect::<Vec<u8>>();
    let set = broker.handle_request(&husk::ipc::Request::new(
        2,
        "reg_set_value",
        serde_json::json!({
            "token": token,
            "name": "sentinel",
            "kind": 1u32,
            "data_hex": value_bytes.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        }),
    ));
    assert!(set.ok, "sandbox reg_set_value failed: {:?}", set.error);
    let query = broker.handle_request(&husk::ipc::Request::new(
        3,
        "reg_query_value",
        serde_json::json!({"token": token, "name": "sentinel"}),
    ));
    assert!(query.ok);
    assert_eq!(
        query
            .result
            .as_ref()
            .and_then(|v| v.get("found"))
            .and_then(serde_json::Value::as_bool),
        Some(true)
    );
    let close = broker.handle_request(&husk::ipc::Request::new(
        4,
        "reg_close",
        serde_json::json!({"token": token}),
    ));
    assert!(close.ok);
    drop(broker);

    // Verify the host sentinel still contains the original value.
    let mut read_key: HKEY = std::ptr::null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            host_subkey.as_ptr(),
            0,
            KEY_READ,
            &mut read_key,
        )
    };
    assert_eq!(status, 0);
    let mut buffer = [0u16; 64];
    let mut size = (buffer.len() * 2) as u32;
    let status = unsafe {
        RegQueryValueExW(
            read_key,
            host_name.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            buffer.as_mut_ptr() as *mut u8,
            &mut size,
        )
    };
    assert_eq!(status, 0, "host sentinel value disappeared");
    let len = (size as usize / 2).saturating_sub(1);
    assert_eq!(String::from_utf16_lossy(&buffer[..len]), "host-original");
    unsafe {
        RegCloseKey(read_key);
        RegCloseKey(host_key);
        RegDeleteKeyW(HKEY_CURRENT_USER, host_subkey.as_ptr());
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
#[ignore = "requires elevated Windows test host; set HUSK_ACCEPTANCE=1"]
fn acceptance_restricted_paths_reject_restricted_roots_and_junctions() {
    if !acceptance_enabled() {
        return;
    }
    let root = env::temp_dir().join(format!(
        "husk-acceptance-permitted-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let secret = root.join("secret-documents");
    let allowed = root.join("allowed");
    std::fs::create_dir_all(&secret).unwrap();
    std::fs::create_dir_all(&allowed).unwrap();
    let restricted = vec![secret.to_string_lossy().into_owned()];
    assert!(
        husk::sandbox::validate_permitted_path(&secret.to_string_lossy(), &restricted).is_err(),
        "restricted root itself must be denied"
    );
    husk::sandbox::validate_permitted_path(&allowed.to_string_lossy(), &restricted)
        .expect("unrestricted existing directory must be accepted");
    let junction = allowed.join("link-to-secret");
    let status = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&secret)
        .status()
        .expect("cmd mklink /J must run");
    assert!(status.success(), "junction creation must succeed elevated");
    assert!(
        husk::sandbox::validate_permitted_path(&junction.to_string_lossy(), &restricted).is_err(),
        "junction pointing at restricted data must be denied"
    );
    assert!(
        husk::sandbox::validate_no_restricted_grants(
            &[junction.to_string_lossy().into_owned()],
            &restricted
        )
        .is_err()
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
#[ignore = "requires elevated Windows test host; set HUSK_ACCEPTANCE=1"]
fn acceptance_desktop_acl_and_switch_rules() {
    if !acceptance_enabled() {
        return;
    }
    assert_eq!(
        husk::session::normalize_desktop_name(r"WinSta0\HuskSandbox-guid-1"),
        Some("HuskSandbox-guid-1".into())
    );
    assert!(husk::session::normalize_desktop_name(r"WinSta0\Default").is_none());
    assert_eq!(
        husk::session::normalize_desktop_name("HuskSandbox-guid-1"),
        Some("HuskSandbox-guid-1".into())
    );
    let sddl_a = husk::session::sandbox_desktop_sddl("S-1-15-2-1", "S-1-5-5-0-1458560").unwrap();
    let sddl_b = husk::session::sandbox_desktop_sddl("S-1-15-2-2", "S-1-5-5-0-1458560").unwrap();
    assert_ne!(
        sddl_a, sddl_b,
        "sibling package SIDs must have distinct desktop DACLs"
    );
    assert!(
        !sddl_a.contains("GA"),
        "sandbox desktop must not grant Generic All"
    );
    assert_eq!(
        husk::sandbox::appcontainer_profile_name("sandbox-a"),
        husk::sandbox::appcontainer_profile_name("sandbox-a")
    );
    assert_ne!(
        husk::sandbox::appcontainer_profile_name("sandbox-a"),
        husk::sandbox::appcontainer_profile_name("sandbox-b")
    );
}

#[test]
#[ignore = "requires elevated Windows test host; set HUSK_ACCEPTANCE=1"]
fn acceptance_store_acl_hardening_applies() {
    if !acceptance_enabled() {
        return;
    }
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };

    let root = env::temp_dir().join(format!(
        "husk-acceptance-store-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let store = husk::config::Store::new(&root);
    store.ensure_layout().unwrap();
    std::fs::write(root.join("config.json"), b"{}").unwrap();
    husk::sandbox::secure_store_directories(&store)
        .expect("elevated host must be able to apply the protected store DACL");

    let path_wide = husk::wide(&root.to_string_lossy());
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: valid path, out descriptor, and no optional SID/DACL outputs requested.
    let status = unsafe {
        GetNamedSecurityInfoW(
            path_wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    assert_eq!(status, 0, "cannot read secured store ACL");
    let mut sddl_pointer: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: descriptor came from GetNamedSecurityInfoW and sddl_pointer is an out pointer.
    let converted = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut sddl_pointer,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(converted, 0, "cannot format secured store SDDL");
    // SAFETY: sddl_pointer is NUL-terminated UTF-16 returned by Win32.
    let sddl = unsafe {
        let mut length = 0usize;
        while *sddl_pointer.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(sddl_pointer, length))
    };
    // SAFETY: both allocations came from Win32 LocalAlloc paths.
    unsafe {
        LocalFree(sddl_pointer as *mut core::ffi::c_void);
        LocalFree(descriptor);
    }
    assert!(sddl.contains("D:P"), "store DACL must be protected: {sddl}");
    assert!(
        sddl.contains("O:SY") || sddl.contains("O:S-1-5-18"),
        "store owner must be SYSTEM: {sddl}"
    );
    assert!(
        !sddl.contains(";BU)") && !sddl.contains(";S-1-5-32-545)"),
        "Users must not retain access to the store: {sddl}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
#[ignore = "requires elevated Windows test host; set HUSK_ACCEPTANCE=1"]
fn acceptance_lock_unlock_and_cleanup_fail_closed() {
    if !acceptance_enabled() {
        return;
    }
    let mut machine = husk::applock::AppLockMachine::new("profile-a", true, 60_000);
    assert_eq!(machine.lock_manual(), husk::applock::LockOutcome::Locked);
    assert!(machine.is_locked());
    assert!(machine.tick(200_000, 0) == husk::applock::TickOutcome::Paused);
    assert!(
        husk::applock::unlock_with_password(
            &mut husk::auth::RateLimiter::new(),
            "wrong-password",
            10,
            |candidate| candidate == "correct-password"
        )
        .is_err()
    );
    husk::applock::unlock_with_password(
        &mut husk::auth::RateLimiter::new(),
        "correct-password",
        20,
        |candidate| candidate == "correct-password",
    )
    .unwrap();
    machine.unlock(true, 1_000).unwrap();
    machine.on_desktop_activated(1_000);
    assert_eq!(
        machine.tick(61_000, 1_000),
        husk::applock::TickOutcome::AutoLocked { idle_ms: 60_000 }
    );
    let steps = husk::sandbox::cleanup_steps(
        husk::sandbox::CleanupMode::Delete,
        Some(husk::model::IdentityMode::DedicatedUser),
        true,
        false,
    );
    assert!(!steps.contains(&husk::sandbox::CleanupStep::DeleteWindowsUser));
    let report = husk::sandbox::execute_cleanup(&steps, |step| {
        if step == husk::sandbox::CleanupStep::DeletePackageFolder {
            Err("folder in use".into())
        } else {
            Ok(())
        }
    });
    assert!(!report.success);
    assert!(report.cleanup_required);
}
