use super::*;

/// A fake instance record and sandbox process; the returned file holds the
/// `.ref` lock as bwrap does while the sandbox runs.
#[allow(unsafe_code, reason = "Linux syscall ABI (fcntl, getuid).")]
fn sandbox(root: &Path, instance: &str, pid: u32, app: &str, info_instance: &str) -> std::fs::File {
    let dir = root.join("run/.flatpak").join(instance);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("info"), format!("[Application]\nname={app}\n")).unwrap();
    std::fs::write(
        dir.join("bwrapinfo.json"),
        format!("{{\n    \"child-pid\": {pid},\n    \"pid-namespace\": 4026534445\n}}\n"),
    )
    .unwrap();
    let process = root.join("proc").join(pid.to_string());
    std::fs::create_dir_all(process.join("root")).unwrap();
    let uid = unsafe { libc::getuid() };
    std::fs::write(
        process.join("status"),
        format!("Name:\tbwrap\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
    )
    .unwrap();
    std::fs::write(
        process.join("root/.flatpak-info"),
        format!("[Application]\nname={app}\n\n[Instance]\ninstance-id={info_instance}\n"),
    )
    .unwrap();
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join(".ref"))
        .unwrap();
    let mut l: libc::flock = unsafe { std::mem::zeroed() };
    (l.l_type, l.l_whence) = (libc::F_RDLCK as _, libc::SEEK_SET as _);
    // An OFD lock conflicts with the POSIX lock query even in this process.
    assert_eq!(
        unsafe { libc::fcntl(lock.as_raw_fd(), libc::F_OFD_SETLK, &l) },
        0
    );
    lock
}

#[test]
#[allow(unsafe_code, reason = "Linux syscall ABI (getuid).")]
fn portal_rows_are_cross_checked_against_the_live_instance() {
    let root = private_root();
    let (run, proc, uid) = (root.path().join("run"), root.path().join("proc"), unsafe {
        libc::getuid()
    });
    let state = |app: &str, instance: &str| instance_state(&run, &proc, uid, app, instance);
    let lock = sandbox(
        root.path(),
        "3383539412",
        4242,
        "org.example.Music",
        "3383539412",
    );
    assert_eq!(
        state("org.example.Music", "3383539412"),
        InstanceState::Running(4242)
    );
    assert_eq!(
        state("org.example.Music", "3383539412").value(),
        json!(true)
    );
    assert_eq!(
        state("org.example.Other", "3383539412"),
        InstanceState::Gone
    );
    let _mismatched_instance_lock = sandbox(root.path(), "77", 4343, "org.example.Music", "78");
    assert_eq!(state("org.example.Music", "77"), InstanceState::Gone);
    std::fs::write(
        proc.join("4242/status"),
        format!("Uid:\t{0}\t{0}\t{0}\t{0}\n", uid + 1),
    )
    .unwrap();
    assert_eq!(
        state("org.example.Music", "3383539412"),
        InstanceState::Gone
    );
    std::fs::remove_dir_all(proc.join("4242")).unwrap();
    assert_eq!(
        state("org.example.Music", "3383539412").value(),
        json!(false)
    );
    std::fs::remove_file(run.join(".flatpak/3383539412/bwrapinfo.json")).unwrap();
    assert_eq!(
        state("org.example.Music", "3383539412").value(),
        Value::Null
    );
    // Unlock explicitly because a forked test may retain the file description until exec.
    // SAFETY: `flock` is plain data; all-zero is a valid value.
    let mut l: libc::flock = unsafe { std::mem::zeroed() };
    (l.l_type, l.l_whence) = (libc::F_UNLCK as _, libc::SEEK_SET as _);
    assert_eq!(
        // SAFETY: `lock` is an open descriptor and `l` outlives the call.
        unsafe { libc::fcntl(lock.as_raw_fd(), libc::F_OFD_SETLK, &l) },
        0
    );
    drop(lock);
    assert_eq!(
        state("org.example.Music", "3383539412"),
        InstanceState::Gone
    );
    assert_eq!(state("org.example.Music", "1"), InstanceState::Gone);
    assert_eq!(state("org.example.Music", "../77"), InstanceState::Gone);
}

#[tokio::test]
#[allow(unsafe_code, reason = "Linux syscall ABI (getuid).")]
async fn portal_stop_signals_only_the_verified_sandbox_process() {
    let root = private_root();
    let (run, proc, uid) = (root.path().join("run"), root.path().join("proc"), unsafe {
        libc::getuid()
    });
    let mut child = std::process::Command::new("/usr/bin/sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let _lock = sandbox(root.path(), "12", child.id(), "org.example.Music", "12");
    assert_eq!(
        instance_app(&run, "12").as_deref(),
        Some("org.example.Music")
    );
    assert_eq!(instance_app(&run, "../12"), None);
    struct Caller(bool);
    impl crate::Check for Caller {
        async fn check(&self) -> Result<()> {
            if self.0 {
                Ok(())
            } else {
                Err(refused("caller-session-changed"))
            }
        }
    }
    assert_eq!(
        kill_checked(&run, &proc, uid, "org.example.Music", "12", &Caller(false))
            .await
            .unwrap_err()
            .0,
        "caller-session-changed"
    );
    assert!(child.try_wait().unwrap().is_none());

    assert_eq!(
        kill_instance(&run, &proc, uid, "org.example.Other", "12")
            .unwrap_err()
            .0,
        "portal-app-instance-not-running"
    );
    assert_eq!(
        kill_checked(&run, &proc, uid, "org.example.Music", "12", &Caller(true))
            .await
            .unwrap()["state"],
        "stop-requested"
    );
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
    std::fs::remove_dir_all(proc.join(child.id().to_string())).unwrap();
    assert_eq!(
        kill_instance(&run, &proc, uid, "org.example.Music", "12")
            .unwrap_err()
            .0,
        "portal-app-instance-not-running"
    );
}

/// Writes refuse world-writable ancestors such as /tmp; stay in the checkout.
fn private_root() -> tempfile::TempDir {
    tempfile::tempdir_in(
        std::env::var_os("ENZIMOS_TEST_TMPDIR")
            .unwrap_or_else(|| env!("CARGO_MANIFEST_DIR").into()),
    )
    .unwrap()
}

fn dirs() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let root = private_root();
    let (user, system) = (root.path().join("user"), root.path().join("system"));
    std::fs::create_dir(&system).unwrap();
    (root, user, system)
}

#[test]
#[allow(unsafe_code, reason = "Linux syscall ABI (getuid).")]
fn disabling_writes_the_spec_override_and_enabling_restores_the_system_entry() {
    let (_root, user, system) = dirs();
    let uid = unsafe { libc::getuid() };
    std::fs::write(
        system.join("a.desktop"),
        "[Desktop Entry]\nName=A\nExec=a\n[Desktop Action x]\nName=X\n",
    )
    .unwrap();
    let off = set_autostart(&user, &system, uid, "a.desktop", false).unwrap();
    assert_eq!(off["changed"], true);
    let written = std::fs::read_to_string(user.join("a.desktop")).unwrap();
    assert!(
        written.contains("Hidden=true\nX-enzimOS-Autostart-Override=true\n[Desktop Action x]"),
        "{written}"
    );
    assert_eq!(
        set_autostart(&user, &system, uid, "a.desktop", false).unwrap()["changed"],
        false
    );
    set_autostart(&user, &system, uid, "a.desktop", true).unwrap();
    assert!(!user.join("a.desktop").exists());
    assert_eq!(
        set_autostart(&user, &system, uid, "../x.desktop", true)
            .unwrap_err()
            .0,
        "autostart-entry-unknown"
    );
}

#[test]
#[allow(unsafe_code, reason = "Linux syscall ABI (getuid).")]
fn a_users_own_entry_is_edited_in_place() {
    let (_root, user, system) = dirs();
    let uid = unsafe { libc::getuid() };
    std::fs::create_dir(&user).unwrap();
    std::fs::write(
        user.join("sync.desktop"),
        "[Desktop Entry]\nName=Sync\nExec=sync --tray\nX-GNOME-Autostart-enabled=true\n",
    )
    .unwrap();
    set_autostart(&user, &system, uid, "sync.desktop", false).unwrap();
    let text = std::fs::read_to_string(user.join("sync.desktop")).unwrap();
    assert_eq!(
        text,
        "[Desktop Entry]\nName=Sync\nExec=sync --tray\nHidden=true\n"
    );
    set_autostart(&user, &system, uid, "sync.desktop", true).unwrap();
    assert!(enabled(
        &std::fs::read_to_string(user.join("sync.desktop")).unwrap()
    ));
}

#[test]
#[allow(unsafe_code, reason = "Linux syscall ABI (getuid).")]
fn a_linked_user_entry_becomes_a_standalone_copy() {
    let (root, user, system) = dirs();
    let uid = unsafe { libc::getuid() };
    std::fs::create_dir(&user).unwrap();
    let source = root.path().join("sync.source");
    std::fs::write(&source, "[Desktop Entry]\nName=Sync\nExec=sync\n").unwrap();
    std::os::unix::fs::symlink(&source, user.join("sync.desktop")).unwrap();
    assert_eq!(
        set_autostart(&user, &system, uid, "sync.desktop", false).unwrap()["changed"],
        true
    );
    assert!(
        !std::fs::symlink_metadata(user.join("sync.desktop"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        std::fs::read_to_string(user.join("sync.desktop")).unwrap(),
        "[Desktop Entry]\nName=Sync\nExec=sync\nHidden=true\n"
    );
    assert_eq!(
        std::fs::read_to_string(&source).unwrap(),
        "[Desktop Entry]\nName=Sync\nExec=sync\n"
    );
}
