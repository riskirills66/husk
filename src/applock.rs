use serde_json::{Value, json};

use crate::audit::{AuditEvent, AuditEventKind};
use crate::auth::{AuthPurpose, RateLimiter};
use crate::model::{Instance, InstanceState};

pub const DEFAULT_APPLOCK_TIMEOUT_MS: u64 = 300_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockState {
    Unlocked,
    Locked,
}

impl LockState {
    pub fn label(self) -> &'static str {
        match self {
            LockState::Unlocked => "Unlocked",
            LockState::Locked => "Locked",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockOutcome {
    Locked,
    AlreadyLocked,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TickOutcome {
    Paused,
    Running { idle_ms: u64 },
    AutoLocked { idle_ms: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockError {
    WrongPassword,
    RateLimited(u64),
}

/// Per-sandbox AppLock state machine: lock/unlock state plus its own idle timer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppLockMachine {
    pub profile_id: String,
    pub state: LockState,
    pub enabled: bool,
    pub timeout_ms: u64,
    pub active: bool,
    pub session_available: bool,
    baseline_tick_ms: Option<u64>,
}

impl AppLockMachine {
    pub fn new(profile_id: impl Into<String>, enabled: bool, timeout_ms: u64) -> Self {
        Self {
            profile_id: profile_id.into(),
            state: LockState::Unlocked,
            enabled,
            timeout_ms,
            active: false,
            session_available: true,
            baseline_tick_ms: None,
        }
    }

    pub fn is_locked(&self) -> bool {
        self.state == LockState::Locked
    }

    pub fn baseline_tick_ms(&self) -> Option<u64> {
        self.baseline_tick_ms
    }

    /// Manual lock never requires a password and never terminates the process tree.
    pub fn lock_manual(&mut self) -> LockOutcome {
        if self.state == LockState::Locked {
            return LockOutcome::AlreadyLocked;
        }
        if !self.enabled {
            return LockOutcome::Disabled;
        }
        self.state = LockState::Locked;
        self.active = false;
        self.baseline_tick_ms = None;
        LockOutcome::Locked
    }

    /// Unlocking always requires a verified password and resets the idle baseline.
    pub fn unlock(&mut self, password_ok: bool, now_tick_ms: u64) -> Result<(), UnlockError> {
        if !password_ok {
            return Err(UnlockError::WrongPassword);
        }
        self.state = LockState::Unlocked;
        self.baseline_tick_ms = Some(now_tick_ms);
        Ok(())
    }

    /// Desktop activation resets the baseline so earlier input never counts as sandbox idle.
    pub fn on_desktop_activated(&mut self, now_tick_ms: u64) {
        self.active = true;
        self.baseline_tick_ms = Some(now_tick_ms);
    }

    pub fn on_desktop_deactivated(&mut self) {
        self.active = false;
    }

    /// Session lock, disconnect, or logoff locks the sandbox immediately and pauses its timer.
    pub fn on_session_locked(&mut self) {
        self.session_available = false;
        self.active = false;
        self.state = LockState::Locked;
        self.baseline_tick_ms = None;
    }

    pub fn on_session_returned(&mut self) {
        self.session_available = true;
    }

    /// Synchronizes the machine with an externally recorded Locked state (lock/terminate/UI).
    pub fn force_locked(&mut self) {
        self.state = LockState::Locked;
        self.active = false;
        self.baseline_tick_ms = None;
    }

    /// Samples the idle timer once per second while that sandbox desktop is active and unlocked.
    pub fn tick(&mut self, now_tick_ms: u64, last_input_tick_ms: u64) -> TickOutcome {
        if self.state == LockState::Locked
            || !self.enabled
            || !self.active
            || !self.session_available
        {
            return TickOutcome::Paused;
        }
        let baseline = *self.baseline_tick_ms.get_or_insert(now_tick_ms);
        let reference = baseline.max(last_input_tick_ms.min(now_tick_ms));
        let idle_ms = now_tick_ms.saturating_sub(reference);
        if self.timeout_ms > 0 && idle_ms >= self.timeout_ms {
            self.state = LockState::Locked;
            self.active = false;
            self.baseline_tick_ms = None;
            TickOutcome::AutoLocked { idle_ms }
        } else {
            TickOutcome::Running { idle_ms }
        }
    }
}

/// Shared unlock verification with rate limiting; no admin grant is created on success.
pub fn unlock_with_password<F>(
    limiter: &mut RateLimiter,
    password: &str,
    now_ms: u64,
    verify: F,
) -> Result<(), UnlockError>
where
    F: FnOnce(&str) -> bool,
{
    if let Err(remaining) = limiter.check(AuthPurpose::Unlock, now_ms) {
        return Err(UnlockError::RateLimited(remaining));
    }
    if verify(password) {
        limiter.record_success(AuthPurpose::Unlock);
        Ok(())
    } else {
        match limiter.record_failure(AuthPurpose::Unlock, now_ms) {
            Ok(()) => Err(UnlockError::WrongPassword),
            Err(remaining) => Err(UnlockError::RateLimited(remaining)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedSandbox {
    pub profile_id: String,
    pub profile_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockScreenSelection {
    Hidden,
    Show {
        profile_id: String,
        profile_name: String,
        state: LockState,
        can_unlock: bool,
        can_terminate: bool,
    },
}

/// Chooses which locked sandbox the full-screen lock screen renders (active sandbox first).
pub fn select_lock_screen(
    locked: &[LockedSandbox],
    active_profile: Option<&str>,
) -> LockScreenSelection {
    if locked.is_empty() {
        return LockScreenSelection::Hidden;
    }
    let selected = active_profile
        .and_then(|active| locked.iter().find(|sandbox| sandbox.profile_id == active))
        .unwrap_or(&locked[0]);
    LockScreenSelection::Show {
        profile_id: selected.profile_id.clone(),
        profile_name: selected.profile_name.clone(),
        state: LockState::Locked,
        can_unlock: true,
        can_terminate: true,
    }
}

pub fn lock_changed_payload(profile_id: &str, state: LockState) -> Value {
    json!({
        "profile_id": profile_id,
        "state": match state {
            LockState::Locked => "locked",
            LockState::Unlocked => "unlocked",
        },
    })
}

/// Audit fields for lock/unlock events (R45/R52): timestamp, actor, profile, session, pid, result.
pub fn lock_audit_event(
    actor: &str,
    profile_id: &str,
    session_id: u32,
    pid: u32,
    idle_ms: Option<u64>,
    result: &str,
) -> AuditEvent {
    let mut event = AuditEvent::new(AuditEventKind::Lock, actor, result)
        .profile(profile_id)
        .session(session_id)
        .pid(pid);
    if let Some(idle_ms) = idle_ms {
        event = event.idle_ms(idle_ms);
    }
    event
}

pub fn unlock_audit_event(
    actor: &str,
    profile_id: &str,
    session_id: u32,
    pid: u32,
    result: &str,
) -> AuditEvent {
    AuditEvent::new(AuditEventKind::Unlock, actor, result)
        .profile(profile_id)
        .session(session_id)
        .pid(pid)
}

/// Session lock/disconnect/logoff marks every running isolated instance Locked.
pub fn apply_session_lock(instances: &mut [Instance]) -> usize {
    let mut locked = 0;
    for instance in instances {
        if instance.record.launch_mode.is_isolated()
            && instance.record.state == InstanceState::Running
        {
            instance.record.state = InstanceState::Locked;
            locked += 1;
        }
    }
    locked
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RecoverySummary {
    pub locked: usize,
    pub stopped: usize,
}

/// Crash recovery: dead trees are marked stopped; every live isolated sandbox is Locked.
pub fn apply_crash_recovery(
    instances: &mut [Instance],
    process_alive: impl Fn(u32) -> bool,
) -> RecoverySummary {
    let mut summary = RecoverySummary::default();
    for instance in instances {
        if instance.record.state == InstanceState::Stopped
            || instance.record.state == InstanceState::TerminatedUnauthorized
        {
            continue;
        }
        if !process_alive(instance.record.pid) {
            instance.record.state = InstanceState::Stopped;
            instance.record.terminal_status = Some("process exited".into());
            summary.stopped += 1;
        } else if instance.record.launch_mode.is_isolated() {
            instance.record.state = InstanceState::Locked;
            summary.locked += 1;
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditEventKind;
    use crate::model::{IdentityMode, LaunchMode, LaunchRecord};

    fn instance(profile_id: &str, launch_mode: LaunchMode, state: InstanceState) -> Instance {
        Instance {
            record: LaunchRecord {
                instance_id: format!("i-{profile_id}"),
                profile_id: profile_id.into(),
                owner_sid: "S-1-5-21-1".into(),
                session_id: 1,
                pid: 4242,
                start_time: "2026-12-28T00:00:00Z".into(),
                launch_mode,
                identity_mode: if launch_mode.is_isolated() {
                    Some(IdentityMode::ExistingUser)
                } else {
                    None
                },
                identity_sid: Some("S-1-5-21-1".into()),
                identity_name: None,
                appcontainer_sid: None,
                desktop_name: "HuskSandbox-g-1".into(),
                applock_idle_timeout_ms: 300_000,
                applock_enabled: true,
                state,
                terminal_status: None,
            },
            instance_number: 1,
            restart_required: false,
        }
    }

    #[test]
    fn lock_and_unlock_state_transitions() {
        let mut machine = AppLockMachine::new("p1", true, 5_000);
        assert_eq!(machine.state, LockState::Unlocked);
        assert_eq!(LockState::Locked.label(), "Locked");
        assert_eq!(LockState::Unlocked.label(), "Unlocked");

        // Lock has no password argument and does not terminate the instance.
        assert_eq!(machine.lock_manual(), LockOutcome::Locked);
        assert_eq!(machine.state, LockState::Locked);
        assert!(machine.is_locked());
        assert_eq!(machine.lock_manual(), LockOutcome::AlreadyLocked);

        // Unlock requires a verified password; a failure leaves it locked.
        assert_eq!(
            machine.unlock(false, 10_000),
            Err(UnlockError::WrongPassword)
        );
        assert_eq!(machine.state, LockState::Locked);
        machine.unlock(true, 10_000).unwrap();
        assert_eq!(machine.state, LockState::Unlocked);
        assert_eq!(machine.baseline_tick_ms(), Some(10_000));

        // Disabled AppLock has no manual/auto lock control.
        let mut disabled = AppLockMachine::new("p2", false, 5_000);
        assert_eq!(disabled.lock_manual(), LockOutcome::Disabled);
        assert_eq!(disabled.state, LockState::Unlocked);
        disabled.on_desktop_activated(0);
        assert_eq!(disabled.tick(1_000_000, 0), TickOutcome::Paused);
    }

    #[test]
    fn idle_baseline_reset_pause_and_per_instance_isolation() {
        let mut machine = AppLockMachine::new("p1", true, 5_000);
        // Inactive (desktop not active) timer is paused.
        assert_eq!(machine.tick(100, 0), TickOutcome::Paused);

        machine.on_desktop_activated(1_000);
        // Input before activation does not extend the new baseline.
        assert_eq!(
            machine.tick(1_500, 900),
            TickOutcome::Running { idle_ms: 500 }
        );
        // Input delivered on the sandbox desktop refreshes idle duration.
        assert_eq!(
            machine.tick(2_000, 1_800),
            TickOutcome::Running { idle_ms: 200 }
        );
        // Reaching the timeout auto-locks with the measured idle duration.
        assert_eq!(
            machine.tick(6_800, 1_800),
            TickOutcome::AutoLocked { idle_ms: 5_000 }
        );
        assert!(machine.is_locked());
        // While locked the timer stays paused even as lock-screen input advances.
        assert_eq!(machine.tick(20_000, 19_500), TickOutcome::Paused);

        // Unlock resets the baseline; input during the lock screen is not sandbox activity.
        machine.unlock(true, 20_000).unwrap();
        machine.on_desktop_activated(20_000);
        assert_eq!(
            machine.tick(20_500, 19_800),
            TickOutcome::Running { idle_ms: 500 }
        );

        // Deactivating (another desktop active) pauses the timer and resets on re-activation.
        machine.on_desktop_deactivated();
        assert_eq!(machine.tick(50_000, 20_500), TickOutcome::Paused);
        machine.on_desktop_activated(60_000);
        assert_eq!(
            machine.tick(61_000, 50_000),
            TickOutcome::Running { idle_ms: 1_000 }
        );

        // A second sandbox has its own independent timer; locking one does not lock the other.
        let mut first = AppLockMachine::new("p1", true, 2_000);
        let mut second = AppLockMachine::new("p2", true, 5_000);
        first.on_desktop_activated(0);
        second.on_desktop_activated(0);
        assert_eq!(
            first.tick(2_000, 0),
            TickOutcome::AutoLocked { idle_ms: 2_000 }
        );
        assert!(first.is_locked());
        assert_eq!(
            second.tick(2_000, 0),
            TickOutcome::Running { idle_ms: 2_000 }
        );
        assert!(!second.is_locked());
        assert_eq!(
            second.tick(5_000, 0),
            TickOutcome::AutoLocked { idle_ms: 5_000 }
        );
    }

    #[test]
    fn unlock_rate_limit_cooldown_and_success_clears() {
        let mut limiter = RateLimiter::new();
        let now = 1_000_000u64;
        let verify_wrong = |_password: &str| false;
        for attempt in 0..4 {
            assert_eq!(
                unlock_with_password(&mut limiter, "wrong", now + attempt, verify_wrong),
                Err(UnlockError::WrongPassword)
            );
        }
        // Fifth failure starts a 30-second cooldown.
        assert_eq!(
            unlock_with_password(&mut limiter, "wrong", now + 4, verify_wrong),
            Err(UnlockError::RateLimited(30))
        );
        // Correct password is refused while the cooldown is active.
        assert_eq!(
            unlock_with_password(&mut limiter, "right password", now + 100, |password| {
                password == "right password"
            }),
            Err(UnlockError::RateLimited(30))
        );
        // After 30 seconds the correct password succeeds and clears the counter.
        assert_eq!(
            unlock_with_password(
                &mut limiter,
                "right password",
                now + 30_004,
                |password| password == "right password"
            ),
            Ok(())
        );
        // Management authentication has an independent counter/purpose.
        assert!(limiter.check(AuthPurpose::Management, now + 30_004).is_ok());
        assert!(limiter.check(AuthPurpose::Unlock, now + 30_004).is_ok());

        // Success cleared the counter: four new failures still do not cooldown.
        for attempt in 0..4 {
            assert_eq!(
                unlock_with_password(&mut limiter, "wrong", now + 40_000 + attempt, verify_wrong),
                Err(UnlockError::WrongPassword)
            );
        }
    }

    #[test]
    fn lock_screen_rendering_selection() {
        let locked = vec![
            LockedSandbox {
                profile_id: "p1".into(),
                profile_name: "Alpha".into(),
            },
            LockedSandbox {
                profile_id: "p2".into(),
                profile_name: "Beta".into(),
            },
        ];
        assert_eq!(select_lock_screen(&[], None), LockScreenSelection::Hidden);

        // Active locked sandbox is preferred.
        let selection = select_lock_screen(&locked, Some("p2"));
        assert_eq!(
            selection,
            LockScreenSelection::Show {
                profile_id: "p2".into(),
                profile_name: "Beta".into(),
                state: LockState::Locked,
                can_unlock: true,
                can_terminate: true,
            }
        );
        // Non-active or missing active selection falls back to the first locked sandbox.
        match select_lock_screen(&locked, Some("not-locked")) {
            LockScreenSelection::Show {
                profile_id,
                can_unlock,
                can_terminate,
                ..
            } => {
                assert_eq!(profile_id, "p1");
                assert!(can_unlock);
                assert!(can_terminate);
            }
            other => panic!("expected lock screen, got {other:?}"),
        }
        let single = vec![locked[1].clone()];
        assert!(matches!(
            select_lock_screen(&single, None),
            LockScreenSelection::Show { profile_id, .. } if profile_id == "p2"
        ));
    }

    #[test]
    fn session_lock_and_crash_recovery_lock_all_instances() {
        let mut instances = vec![
            instance("p1", LaunchMode::Isolated, InstanceState::Running),
            instance("p2", LaunchMode::Isolated, InstanceState::Running),
            instance("p3", LaunchMode::LauncherOnly, InstanceState::Running),
        ];
        let locked = apply_session_lock(&mut instances);
        assert_eq!(locked, 2);
        assert_eq!(instances[0].record.state, InstanceState::Locked);
        assert_eq!(instances[1].record.state, InstanceState::Locked);
        // Launcher-only has no AppLock state.
        assert_eq!(instances[2].record.state, InstanceState::Running);

        // Crash recovery: dead tree is marked stopped, live isolated instance is forced Locked.
        let mut recovered = vec![
            instance("live", LaunchMode::Isolated, InstanceState::Running),
            instance("dead", LaunchMode::Isolated, InstanceState::Running),
            instance(
                "already-locked",
                LaunchMode::Isolated,
                InstanceState::Locked,
            ),
            instance(
                "launcher-live",
                LaunchMode::LauncherOnly,
                InstanceState::Running,
            ),
        ];
        recovered[1].record.pid = 5000;
        recovered[3].record.pid = 6000;
        let summary = apply_crash_recovery(&mut recovered, |pid| pid == 4242 || pid == 6000);
        assert_eq!(summary.locked, 2);
        assert_eq!(summary.stopped, 1);
        assert_eq!(recovered[0].record.state, InstanceState::Locked);
        assert_eq!(recovered[1].record.state, InstanceState::Stopped);
        assert_eq!(
            recovered[1].record.terminal_status.as_deref(),
            Some("process exited")
        );
        assert_eq!(recovered[2].record.state, InstanceState::Locked);
        assert_eq!(recovered[3].record.state, InstanceState::Running);
    }

    #[test]
    fn locked_terminate_is_permitted_and_logging_fields_are_complete() {
        // Termination is allowed from the locked state without touching a password flow.
        let http = instance("p1", LaunchMode::Isolated, InstanceState::Locked);
        assert_eq!(http.record.state, InstanceState::Locked);

        let event = lock_audit_event("S-1-5-21-1", "p1", 1, 4242, Some(300_000), "ok");
        assert_eq!(event.event, AuditEventKind::Lock);
        assert_eq!(event.actor, "S-1-5-21-1");
        assert_eq!(event.profile_id.as_deref(), Some("p1"));
        assert_eq!(event.session_id, Some(1));
        assert_eq!(event.pid, Some(4242));
        assert_eq!(event.idle_ms, Some(300_000));
        assert_eq!(event.result, "ok");
        assert!(!event.timestamp.is_empty());
        let value = serde_json::to_value(&event).unwrap();
        for field in [
            "timestamp",
            "actor",
            "event",
            "profile_id",
            "session_id",
            "pid",
            "result",
            "idle_ms",
        ] {
            assert!(value.get(field).is_some(), "missing audit field {field}");
        }
        assert_eq!(value["event"], "lock");

        let manual = lock_audit_event("S-1-5-21-1", "p1", 1, 4242, None, "ok");
        assert!(manual.idle_ms.is_none());
        let unlock = unlock_audit_event("S-1-5-21-1", "p1", 1, 4242, "ok");
        assert_eq!(unlock.event, AuditEventKind::Unlock);
        assert_eq!(unlock.result, "ok");

        let payload = lock_changed_payload("p1", LockState::Locked);
        assert_eq!(payload["profile_id"], "p1");
        assert_eq!(payload["state"], "locked");
        assert_eq!(
            lock_changed_payload("p1", LockState::Unlocked)["state"],
            "unlocked"
        );
    }
}
