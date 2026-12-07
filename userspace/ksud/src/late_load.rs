use anyhow::{Context, Result};
use log::{info, warn};
use rustix::cstr;
use std::os::unix::fs::symlink;
use std::{process::Command, time::Instant};

use crate::module::{ScriptWait, handle_updated_modules, prune_modules};
use crate::{assets, defs, init_event, metamodule, restorecon, utils};

fn dump_process_info(label: &str) {
    use rustix::process::{getgid, getgroups, getpid, getuid};

    let pid = getpid().as_raw_nonzero();
    let uid = getuid().as_raw();
    let gid = getgid().as_raw();
    let groups: Vec<String> = getgroups()
        .unwrap_or_default()
        .iter()
        .map(|g| g.as_raw().to_string())
        .collect();
    let selinux = std::fs::read_to_string("/proc/self/attr/current")
        .unwrap_or_else(|_| "unknown".to_string());
    let seccomp = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Seccomp:"))
                .map(|l| l.trim().to_string())
        })
        .unwrap_or_else(|| "unknown".to_string());

    info!(
        "[{label}] pid={pid}, uid={uid}, gid={gid}, groups=[{}], selinux={}, {seccomp}",
        groups.join(","),
        selinux.trim(),
    );
}

/// Print the previous boot's kernel panic (if any) to stdout. late-load's
/// stdout is redirected into the root-script log, so a module-load crash on
/// this kernel becomes visible on the next attempt.
fn dump_last_panic() {
    let Ok(dir) = std::fs::read_dir("/sys/fs/pstore") else { return };
    for entry in dir.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with("console-ramoops") && !name.starts_with("dmesg-ramoops") {
            continue;
        }
        let Ok(data) = std::fs::read_to_string(entry.path()) else { continue };
        println!("--- previous panic ({name}) ---");
        let mut printed = 0u32;
        for line in data.lines() {
            if line.contains("Kernel panic")
                || line.contains("kernelsu")
                || line.contains("Call trace")
                || line.contains("pc :")
                || line.contains("lr :")
                || line.contains("Unable to handle")
                || line.contains("BUG:")
                || line.contains("Oops")
            {
                println!("{line}");
                printed += 1;
                if printed >= 60 {
                    break;
                }
            }
        }
        println!("--- end previous panic ---");
    }
}

/// Enable the kernel features that keep a root session out of sight.
///
/// selinux_hide: a late load always reloads the policy, so the status counters
/// (sequence/policyload/avd seqno) are no longer stock; the hook serves the
/// pre-reload values to app UIDs.
///
/// kernel_umount: module mounts are otherwise visible in an unprivileged
/// process' /proc/self/mountinfo, which mount scanners treat as a root token.
///
/// Both only exist while this module is loaded, so they are re-enabled on every
/// late load, and persisted to the feature config for the Manager switch.
fn enable_hide_features() {
    use crate::feature_id::FeatureId;

    for (feature, why) in [
        (FeatureId::SelinuxHide, "policy reload counters hidden"),
        (FeatureId::KernelUmount, "module mounts hidden from app UIDs"),
    ] {
        let id = feature as u32;

        let mut config = crate::feature::load_binary_config().unwrap_or_default();
        if config.get(&id).copied().unwrap_or(0) != 1 {
            config.insert(id, 1);
            if let Err(e) = crate::feature::save_binary_config(&config) {
                warn!("{}: persist feature config failed: {e:#}", feature.name());
            }
        }

        match crate::ksucalls::set_feature(id, 1) {
            Ok(()) => info!("{}: enabled ({why})", feature.name()),
            Err(e) => warn!("{}: enable failed: {e:#}", feature.name()),
        }
    }
}

/// Move the contents of a real legacy directory into the private one, then drop
/// the legacy directory so it can be replaced by a symlink.
fn migrate_dir(legacy: &str, private: &str) {
    let Ok(meta) = std::fs::symlink_metadata(legacy) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let _ = std::fs::create_dir_all(private);
    if let Ok(entries) = std::fs::read_dir(legacy) {
        for entry in entries.flatten() {
            let target = std::path::Path::new(private).join(entry.file_name());
            if target.exists() {
                continue;
            }
            if let Err(e) = std::fs::rename(entry.path(), &target) {
                warn!("legacy {} migrate failed: {e}", entry.path().display());
            }
        }
    }
    if std::fs::remove_dir(legacy).is_err() {
        let _ = std::fs::remove_dir_all(legacy);
    }
}

fn link_path(link: &str, target: &str) {
    if let Ok(meta) = std::fs::symlink_metadata(link) {
        if meta.file_type().is_symlink() {
            return;
        }
        if meta.is_dir() {
            let _ = std::fs::remove_dir_all(link);
        } else {
            let _ = std::fs::remove_file(link);
        }
    }
    if let Err(e) = symlink(target, link) {
        warn!("cannot link {link} -> {target}: {e}");
    }
}

/// Modules (Zygisk Next, Vector, ...) hardcode the stock KernelSU paths:
/// /data/adb/modules/<id>, /data/adb/ksu/bin, /data/adb/ksud. Our real data
/// lives in the private dirs, so expose the stock names as symlinks - modules
/// keep working, and app scanners cannot read /data/adb anyway (it is root
/// only), while SUSFS hides the paths from anything that could.
fn link_legacy_paths() {
    for (legacy, private) in [
        ("/data/adb/modules", "/data/adb/pmods"),
        ("/data/adb/modules_update", "/data/adb/pmods_update"),
        ("/data/adb/ksu", "/data/adb/dusk"),
    ] {
        migrate_dir(legacy, private);
        link_path(legacy, private);
    }

    // A stale copy of the daemon used to live here; point it at the private one.
    if let Ok(meta) = std::fs::symlink_metadata("/data/adb/ksud")
        && !meta.file_type().is_symlink()
    {
        let _ = std::fs::remove_file("/data/adb/ksud");
    }
    link_path("/data/adb/ksud", "/data/adb/.dusk");
}

/// Locate a staged SUSFS addon LKM (susfs_guard_lkm-*.ko).
fn find_susfs_ko() -> Option<std::path::PathBuf> {
    for dir in [
        "/data/adb/loader",
        "/data/local/tmp",
        "/data/adb/dusk/bin",
        "/data/adb/pmods",
    ] {
        let Ok(rd) = std::fs::read_dir(dir) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let named_susfs = p
                .file_name()
                .map(|n| n.to_string_lossy().contains("susfs"))
                .unwrap_or(false);
            if named_susfs && p.extension().is_some_and(|x| x == "ko") {
                return Some(p);
            }
            if !named_susfs || !p.is_dir() {
                continue;
            }
            if let Ok(sub) = std::fs::read_dir(&p) {
                for s in sub.flatten() {
                    let sp = s.path();
                    if sp.extension().is_some_and(|x| x == "ko") {
                        return Some(sp);
                    }
                }
            }
        }
    }
    None
}

fn susfs_write(node: &str, cmd: &str) {
    let _ = std::fs::write(node, cmd.as_bytes());
}

/// Conservative default hide profile for the SUSFS LKM (/proc/susfs_*).
fn apply_susfs_defaults() {
    susfs_write("/proc/susfs_hide_modules", "add kernelsu\n");
    susfs_write("/proc/susfs_hide_modules", "add susfs_guard_lkm\n");
    susfs_write("/proc/susfs_hide_mounts", "set /data/adb/ /data/local/tmp/\n");
    susfs_write("/proc/susfs_avc_spoof", "1\n");
    susfs_write("/proc/susfs_enable_log", "0\n");
    for path in [
        "/data/adb/dusk",
        "/data/adb/.dusk",
        "/data/adb/pmods",
        "/data/adb/pmods_update",
        "/data/local/tmp/ksud",
        "/data/user_de/0/build.bytes.temproot",
    ] {
        susfs_write("/proc/susfs_path", &format!("add {path}\n"));
    }
    if let Ok(apps) = std::fs::read_dir("/data/app") {
        for a in apps.flatten() {
            if !a.file_name().to_string_lossy().starts_with("~~") {
                continue;
            }
            if let Ok(sub) = std::fs::read_dir(a.path()) {
                for s in sub.flatten() {
                    if s.file_name().to_string_lossy().starts_with("com.acme.tileblitz") {
                        susfs_write(
                            "/proc/susfs_path",
                            &format!("add {}\n", s.path().to_string_lossy()),
                        );
                    }
                }
            }
        }
    }
}

/// Best-effort: load SUSFS LKM -- staged on disk, else embedded inside ksud --
/// then apply the default hide profile. Any failure leaves root untouched.
fn try_load_susfs() {
    if std::path::Path::new("/proc/susfs_path").exists() {
        info!("susfs: already active");
        apply_susfs_defaults();
        return;
    }
    if let Some(ko) = find_susfs_ko() {
        match crate::debug::insmod(&ko, &["expose_proc=1".to_string()]) {
            Ok(()) => {
                info!("susfs: loaded staged {}", ko.display());
                apply_susfs_defaults();
            }
            Err(e) => warn!("susfs: staged load {} failed: {e:#}", ko.display()),
        }
        return;
    }
    // Fallback: the SUSFS LKM embedded in ksud assets (no external file needed).
    match assets::get_asset_data("susfs_guard_lkm-android14-6.1.ko") {
        Ok(bytes) => {
            let tmp = "/dev/.susfs_lkm.ko";
            if let Err(e) = std::fs::write(tmp, &bytes) {
                warn!("susfs: write embedded LKM failed: {e}");
                return;
            }
            let res = crate::debug::insmod(
                std::path::Path::new(tmp),
                &["expose_proc=1".to_string()],
            );
            let _ = std::fs::remove_file(tmp);
            match res {
                Ok(()) => {
                    info!("susfs: loaded embedded LKM");
                    apply_susfs_defaults();
                }
                Err(e) => warn!("susfs: embedded load failed: {e:#}"),
            }
        }
        Err(_) => info!("susfs: no staged or embedded LKM"),
    }
}

pub fn run(package_name: &String, kmi: Option<String>, allow_shell: bool) -> Result<()> {
    utils::daemonize(false)?;
    info!("late-load command triggered!");
    dump_process_info("late-load start");
    dump_last_panic();

    // 1. Check if KernelSU is already loaded
    if ksuinit::has_kernelsu() {
        info!("KernelSU already loaded, skip loading ko");
    } else {
        // 2. Detect current KMI version
        let kmi = kmi.map_or_else(
            || crate::boot_patch::get_current_kmi().context("Failed to detect current KMI version"),
            Ok,
        )?;
        info!("Detected KMI: {kmi}");

        // 3. Get kernelsu.ko from embedded assets
        let ko_name = format!("{kmi}_kernelsu.ko");
        let ko_data = assets::get_asset_data(&ko_name)
            .with_context(|| format!("Failed to get {ko_name} from assets"))?;

        // 4. Load kernelsu.ko from memory with manual relocation
        info!("Loading kernelsu.ko for KMI {kmi}...");
        // bundled flag is meaningless in jailbreak mode since we can't flash boot to update it.
        let params = if allow_shell {
            cstr!("allow_shell=1")
        } else {
            cstr!("")
        };
        ksuinit::load_module(&ko_data, params).context("Failed to load kernelsu.ko")?;
        info!("kernelsu.ko loaded successfully!");
        dump_process_info("after load_module");
    }

    // We need to reset stdin/stdout/stderr; otherwise, sending file descriptors via cmd transactions
    // will be blocked by SELinux because its fsec->sid is still u:r:su:s0 instead of u:r:dusk:s0.
    utils::reset_std()?;

    // Late-load inherits the caller's mount namespace, so switch to init's.
    utils::switch_mnt_ns(1).context("Failed to switch to init mount namespace")?;

    utils::umask(0);

    if let Err(e) = crate::module_config::clear_all_temp_configs() {
        warn!("clear temp configs failed: {e}");
    }

    utils::install(None, None).context("Failed to install ksud")?;

    crate::hot_install::clean_trash();

    // Compat: modules resolve /data/adb/modules, /data/adb/ksu and /data/adb/ksud
    // by name, so expose the private dirs under those names before any script runs.
    link_legacy_paths();

    // 5. Handle module updates
    if let Err(e) = handle_updated_modules() {
        warn!("handle updated modules failed: {e}");
    }

    if let Err(e) = prune_modules() {
        warn!("prune modules failed: {e}");
    }

    if let Err(e) = restorecon::restorecon() {
        warn!("restorecon failed: {e}");
    }

    // 6. Load SELinux rules
    if crate::module::load_sepolicy_rule().is_err() {
        warn!("load sepolicy.rule failed");
    }

    if let Err(e) = crate::profile::apply_sepolies() {
        warn!("apply root profile sepolicy failed: {e}");
    }

    // 7. Initialize features
    crate::feature::init_forced_features();
    if let Err(e) = crate::feature::init_features() {
        warn!("init features failed: {e}");
    }

    // The policy was reloaded by this late load and the modules are mounted;
    // hide both from app UIDs.
    enable_hide_features();

    // 8. Run the real post-fs-data stage. Module daemons such as zygiskd are
    // started there, and this late load is the only chance to run it this boot;
    // it also runs the metamodule post-fs-data script and post-mount stage.
    let wait = ScriptWait::Until(Instant::now() + defs::BOOT_STAGE_TIMEOUT);
    if let Err(e) = init_event::on_post_fs_data() {
        warn!("post-fs-data stage failed: {e}");
    }

    // Re-apply: enabling kernel_umount before the mounts exist would leave it
    // with nothing to hide.
    enable_hide_features();

    // 9. Execute late-load stage scripts with a shared boot deadline
    init_event::run_stage("late-load", wait);

    // 10. Load system.prop
    if let Err(e) = crate::module::load_system_prop() {
        warn!("load system.prop failed: {e}");
    }

    // 11. Execute metamodule mount script (OverlayFS)
    if let Err(e) = metamodule::exec_mount_script(defs::MODULE_DIR) {
        warn!("execute metamodule mount failed: {e}");
    }

    // 12. Execute service stage scripts (non-blocking)
    init_event::run_stage("service", ScriptWait::NoWait);

    // 13. Execute boot-completed stage scripts (non-blocking)
    init_event::run_stage("boot-completed", ScriptWait::NoWait);

    // SUSFS addon (optional): load if staged, then apply default hide rules
    try_load_susfs();

    // Mounts created above (overlay) are hidden for app UIDs only after the
    // feature observes them.
    enable_hide_features();

    // 14. Restart Manager so it gets a fresh ksu fd from the newly loaded kernel module
    info!("Restarting KernelSU Manager {package_name}...");
    let _ = Command::new("am")
        .args(["force-stop", package_name])
        .status();
    let _ = Command::new("am")
        .args([
            "start",
            "-n",
            &format!("{package_name}/com.acme.tileblitz.ui.MainActivity"),
        ])
        .status();

    Ok(())
}
