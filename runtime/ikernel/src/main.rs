// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/main.cpp. ikernel: runs one iOS program from the firmware root with this process as its kernel.
//!
//!   ikernel --root DIR [--log trap,missing,load,vm,path] [-e KEY=VALUE]... /guest/path [args...]
//!   ikernel --root DIR --check-root
//!
//! Rust port of iDroid's kernel/ (tiann/iDroid 2340844). See PORTING.md. One module per kernel/ file.
//! Every module is ported and main() is built by default.

#![allow(dead_code, non_upper_case_globals, non_camel_case_types, non_snake_case)]
#![allow(clippy::missing_safety_doc)]
#![cfg_attr(not(test), no_main)]

#[macro_use]
mod log;
mod appleid;
mod baseband;
mod battery;
mod brightness;
mod bsd;
mod bsd_aio;
mod bsd_fd;
mod bsd_fs;
mod bsd_if;
mod bsd_lock;
mod bsd_misc;
mod bsd_net;
mod bsd_proc;
mod bsd_sysctl;
mod bt;
mod carplay;
mod codec;
mod codesign;
mod commpage;
mod darwin;
mod exec_target;
mod features;
mod fsevents;
mod gen;
mod global;
mod gnss;
mod gpu;
mod home_cores;
mod hostlink;
mod identity;
mod iokit;
mod iosurface;
mod ipc;
mod isa_compat;
mod jailbreak;
mod kevent;
mod loader;
mod lock;
mod lse_stub;
mod mach;
mod macho;
mod memobj;
mod mig;
mod pacga;
mod path;
mod plain_forms;
mod proc;
mod qos;
mod shm;
mod signals;
mod sys;
mod sysv_sem;
mod threads;
mod torch;
mod trap;
mod usb_mux;
mod vm;
mod wifi;

/// namespace idroid { char g_exe_path[1024]; }
pub static g_exe_path: global::Global<[u8; 1024]> = global::Global::new([0; 1024]);

/// Records the active panel shape and artwork variant in `<parent-of-root>/display-mode`
/// and drops MobileGestalt's screen-geometry caches whenever the shape changes (iDroid #3501).
///
/// Leaves `Managed Preferences/mobile/com.apple.springboard.plist` untouched (Dynamic Island
/// idle-fill preference lives in `oneios-fwprep` per #3627, and S24/S25/S26 Ultra keeps OneiOS's
/// own island tweak). Returns `true` if the display mode changed and cache invalidation ran.
pub(crate) fn sync_display_mode_cache(
    root: &std::path::Path,
    width: u32,
    height: u32,
    scale: u32,
    notch: bool,
) -> bool {
    if width == 0 || height == 0 || scale == 0 {
        return false;
    }
    let shape = if !notch {
        ""
    } else if iokit::compact_notch(width, height, scale) {
        "-notch-2340"
    } else {
        "-notch"
    };
    let mode = format!("{width}x{height}@{scale}{shape}\n");
    let marker_dir = match root.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => std::path::Path::new("."),
    };
    let marker = marker_dir.join("display-mode");
    if let Ok(meta) = std::fs::symlink_metadata(&marker) {
        if meta.file_type().is_symlink() {
            return false;
        }
        if std::fs::read_to_string(&marker).ok().as_deref() == Some(mode.as_str()) {
            return false;
        }
    }

    let remove_regular_file = |p: &std::path::Path| -> bool {
        match std::fs::symlink_metadata(p) {
            Ok(meta) if meta.file_type().is_file() => std::fs::remove_file(p).is_ok(),
            Ok(_) => false, // refuse symlinks and directories
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
        }
    };

    let sysgroup = root.join("private/var/containers/Shared/SystemGroup");
    let fixed_cache =
        sysgroup.join("systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist");
    let mut ok = remove_regular_file(&fixed_cache);

    // Also clear any UUID-named Shared/SystemGroup container holding MobileGestalt's plist.
    if let Ok(meta) = std::fs::symlink_metadata(&sysgroup) {
        if meta.file_type().is_dir() {
            if let Ok(entries) = std::fs::read_dir(&sysgroup) {
                for entry in entries.flatten() {
                    if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                        let candidate = entry.path().join("Library/Caches/com.apple.MobileGestalt.plist");
                        if candidate != fixed_cache {
                            ok &= remove_regular_file(&candidate);
                        }
                    }
                }
            }
        }
    }

    ok && std::fs::write(&marker, mode.as_bytes()).is_ok()
}

#[cfg(not(test))]
pub use main_cpp::main;

#[cfg(not(test))]
mod main_cpp {
    use core::ffi::{c_char, c_int, c_uint, c_void, CStr};
    use core::ptr::null;
    use core::sync::atomic::Ordering;

    use crate::global::Global;
    use crate::log::{g_log_mask, g_log_only, log_init, Log};
    use crate::signals::{install_seccomp, install_signal_handlers, poke_add, probe_add};
    use crate::{
        battery, darwin, gpu, hostlink, identity, iokit, iosurface, ipc, memobj, path, proc, shm, signals, torch, vm,
    };

    fn usage() -> ! {
        let msg = b"usage: ikernel --root DIR [--log trap,missing,load,vm,path] [-e KEY=VALUE]... \
[--phone-display WxH@SCALE] [--panel-port N] [--panel WxH[@PPI]] [--touch-rotate DEG] [--refresh HZ] [--gpu SOCKET | --gpu-record FILE] [--gpu-not PROGRAM]... \
[--scratch DIR] [--battery-socket PATH] [--torch-socket PATH] \
/guest/program [args...]\n       ikernel --root DIR --check-root\n";
        // SAFETY: plain system calls.
        unsafe {
            libc::write(2, msg.as_ptr().cast(), msg.len());
            libc::exit(2)
        }
    }

    fn parse_log(s: &CStr) -> u32 {
        let mut m = 0u32;
        let kNames: [(&[u8], Log); 8] = [
            (b"trap", Log::kTrap),
            (b"missing", Log::kMissing),
            (b"load", Log::kLoad),
            (b"vm", Log::kVm),
            (b"path", Log::kPath),
            (b"enter", Log::kEnter),
            (b"caller", Log::kCaller),
            (b"frames", Log::kFrames),
        ];
        // snprintf(buf, sizeof buf, "%s", s) into char buf[256], then strtok(buf, ","): empty tokens are skipped.
        let s = s.to_bytes();
        let s = &s[..s.len().min(255)];
        for tok in s.split(|&b| b == b',').filter(|t| !t.is_empty()) {
            for (n, l) in &kNames {
                if tok == *n {
                    m |= l.0;
                }
            }
        }
        m
    }

    /// Until the guest's handlers are in place: a system call the host's own seccomp filter rejects (an Android app's
    /// processes run under one) would end the process silently.
    extern "C" fn host_rejects_syscall(_: c_int, si: *mut libc::siginfo_t, _: *mut c_void) {
        let mut line = [0u8; 96];
        // SAFETY: a SIGSYS siginfo; snprintf into line; write and _exit are async-signal-safe.
        unsafe {
            let n = libc::snprintf(
                line.as_mut_ptr().cast(),
                line.len(),
                c"ikernel: the host's seccomp filter rejects system call %d\n".as_ptr(),
                crate::sys::si_syscall(si),
            );
            if libc::write(2, line.as_ptr().cast(), n as usize) < 0 {}
            libc::_exit(126);
        }
    }

    fn eq(a: *const c_char, b: &CStr) -> bool {
        // SAFETY: a is an argv string.
        unsafe { libc::strcmp(a, b.as_ptr()) == 0 }
    }

    fn atoi(s: *const c_char) -> c_int {
        // SAFETY: an argv string.
        unsafe { libc::atoi(s) }
    }

    fn cstr<'a>(s: *const c_char) -> &'a CStr {
        // SAFETY: an argv string, alive for the whole process.
        unsafe { CStr::from_ptr(s) }
    }

    /// `static char beat[40];` of the --refresh branch.
    static beat: Global<[u8; 40]> = Global::new([0; 40]);

    /// # Safety
    /// The C runtime supplies argc valid, NUL-terminated strings in argv for the life of the process.
    #[no_mangle]
    pub unsafe extern "C" fn main(argc: c_int, argv: *mut *mut c_char) -> c_int {
        // SAFETY: start-up, one thread: the C++ main's plain system calls and argv reads.
        unsafe {
            let arg = |k: c_int| -> *const c_char { *argv.add(k as usize) };
            // A separate invocation, before any session setup (including clearing .ikernel-shm).
            if argc == 4 && eq(arg(1), c"--root") && eq(arg(3), c"--check-root") {
                let root = cstr(arg(2));
                if let Err(error) = crate::loader::preflight::check_root(root) {
                    eprintln!(
                        "ikernel: unusable root {}: {error}. Prepare the iKernel root with matching firmware.",
                        root.to_string_lossy()
                    );
                    return 1;
                }
                return 0;
            }
            {
                let mut sa: libc::sigaction = core::mem::zeroed();
                sa.sa_sigaction = host_rejects_syscall as *const () as usize;
                sa.sa_flags = libc::SA_SIGINFO;
                libc::sigaction(libc::SIGSYS, &sa, core::ptr::null_mut());
            }
            let mut root: *const c_char = null();
            let mut display: *const c_char = null();
            let mut gpu_record: *const c_char = null();
            let mut gpu_host: *const c_char = null();
            let mut scratch: *const c_char = null();
            let mut battery_socket: *const c_char = null();
            let mut torch_socket: *const c_char = null();
            let mut carplay_socket: *const c_char = null();
            let mut avc_socket: *const c_char = null();
            let mut first_pid: c_int = -1;
            let mut envs: [*const c_char; 64] = [null(); 64];
            let mut nenv = 0usize;
            envs[nenv] = c"PATH=/usr/bin:/bin:/usr/sbin:/sbin".as_ptr();
            nenv += 1;
            envs[nenv] = c"HOME=/var/root".as_ptr();
            nenv += 1;
            envs[nenv] = c"TMPDIR=/tmp/".as_ptr();
            nenv += 1;
            let mut i: c_int = 1;
            while i < argc && *arg(i) == b'-' as c_char {
                let a = arg(i);
                let has = i + 1 < argc;
                if eq(a, c"--root") && has {
                    i += 1;
                    root = arg(i);
                } else if eq(a, c"--log") && has {
                    i += 1;
                    g_log_mask.fetch_or(parse_log(cstr(arg(i))), Ordering::Relaxed);
                } else if eq(a, c"-e") && has && nenv < 62 {
                    i += 1;
                    envs[nenv] = arg(i);
                    nenv += 1;
                } else if eq(a, c"--guest-env") && has && proc::g_nguest_env.load(Ordering::Relaxed) < 16 {
                    i += 1;
                    let n = proc::g_nguest_env.fetch_add(1, Ordering::Relaxed);
                    (*proc::g_guest_env.get())[n as usize] = arg(i);
                } else if eq(a, c"--probe-after") && has {
                    i += 1;
                    signals::g_probe_after.store(atoi(arg(i)) as u32, Ordering::Relaxed);
                } else if eq(a, c"--poke") && has {
                    i += 1;
                    let mut end: *mut c_char = core::ptr::null_mut();
                    let addr = libc::strtoull(arg(i), &mut end, 16);
                    if *end == b'=' as c_char {
                        poke_add(addr, libc::strtoul(end.add(1), core::ptr::null_mut(), 16) as u32);
                    }
                } else if eq(a, c"--probe") && has {
                    i += 1;
                    let mut end: *mut c_char = core::ptr::null_mut();
                    let addr = libc::strtoull(arg(i), &mut end, 16);
                    let mut hits: c_int = 1;
                    let mut reg: c_int = -1;
                    let mut off: i64 = 0;
                    let mut off2: i64 = i64::MIN;
                    if *end == b':' as c_char {
                        hits = libc::strtol(end.add(1), &mut end, 10) as c_int;
                    }
                    if *end == b':' as c_char {
                        reg = libc::strtol(end.add(1), &mut end, 10) as c_int;
                    }
                    if *end == b':' as c_char {
                        off = libc::strtoll(end.add(1), &mut end, 16);
                    }
                    if *end == b':' as c_char {
                        off2 = libc::strtoll(end.add(1), &mut end, 16);
                    }
                    probe_add(addr, hits, reg, off, off2);
                } else if eq(a, c"--pid") && has {
                    i += 1;
                    first_pid = atoi(arg(i));
                } else if eq(a, c"--phone-display") && has {
                    i += 1;
                    display = arg(i);
                } else if eq(a, c"--panel-port") && has {
                    i += 1;
                    hostlink::g_port.store(atoi(arg(i)), Ordering::Relaxed);
                } else if eq(a, c"--panel") && has {
                    i += 1;
                    let (mut pw, mut ph, mut ppi): (c_uint, c_uint, c_uint) = (0, 0, 0);
                    let n = libc::sscanf(
                        arg(i),
                        c"%ux%u@%u".as_ptr(),
                        &mut pw as *mut c_uint,
                        &mut ph as *mut c_uint,
                        &mut ppi as *mut c_uint,
                    );
                    if n >= 2 && (320..=4096).contains(&pw) && (320..=4096).contains(&ph) {
                        iokit::g_panel_width.store(pw, Ordering::Relaxed);
                        iokit::g_panel_height.store(ph, Ordering::Relaxed);
                        if n == 3 && (120..=1000).contains(&ppi) {
                            iokit::g_panel_ppi.store(ppi, Ordering::Relaxed);
                        }
                    }
                } else if eq(a, c"--battery-socket") && has {
                    i += 1;
                    battery_socket = arg(i);
                } else if eq(a, c"--touch-rotate") && has {
                    i += 1;
                    let deg = atoi(arg(i));
                    if deg == 0 || deg == 90 || deg == 180 || deg == 270 {
                        iokit::g_touch_rotate.store(deg, Ordering::Relaxed);
                    }
                } else if eq(a, c"--torch-socket") && has {
                    i += 1;
                    torch_socket = arg(i);
                } else if eq(a, c"--bt-socket") && has {
                    i += 1;
                    crate::bt::set_socket(cstr(arg(i)));
                } else if eq(a, c"--brightness-socket") && has {
                    i += 1;
                    crate::brightness::set_socket(cstr(arg(i)));
                } else if eq(a, c"--gnss-socket") && has {
                    i += 1;
                    crate::gnss::set_socket(cstr(arg(i)));
                } else if eq(a, c"--baseband-socket") && has {
                    i += 1;
                    crate::baseband::set_socket(cstr(arg(i)));
                } else if eq(a, c"--codec-socket") && has {
                    i += 1;
                    crate::codec::set_socket(cstr(arg(i)));
                } else if eq(a, c"--carplay-socket") && has {
                    i += 1;
                    carplay_socket = arg(i);
                } else if eq(a, c"--avc-socket") && has {
                    i += 1;
                    avc_socket = arg(i);
                } else if eq(a, c"--jailbreak") {
                    crate::jailbreak::set_jailbreak_enabled(true);
                } else if eq(a, c"--tweaks") {
                    crate::jailbreak::set_tweaks_enabled(true);
                } else if eq(a, c"--refresh") && has {
                    // The panel's refresh rate. The framebuffer here reports no timing, so Core Animation takes its
                    // display's beat from its default (60 a second) or from this variable of its render server's
                    // environment; its clients learn the rate from the server.
                    i += 1;
                    let hz = atoi(arg(i));
                    if (10..=240).contains(&hz) {
                        hostlink::g_refresh_hz.store(hz, Ordering::Relaxed);
                        let b = &mut *beat.get();
                        libc::snprintf(b.as_mut_ptr().cast(), b.len(), c"CA_HEARTBEAT_RATE=%d".as_ptr(), hz);
                        proc::g_panel_env.store(b.as_mut_ptr().cast(), Ordering::Relaxed);
                    }
                } else if eq(a, c"--gpu-record") && has {
                    i += 1;
                    gpu_record = arg(i);
                } else if eq(a, c"--gpu") && has {
                    i += 1;
                    gpu_host = arg(i);
                } else if eq(a, c"--gpu-not") && has {
                    i += 1;
                    gpu::keep_from(cstr(arg(i)));
                } else if eq(a, c"--scratch") && has {
                    i += 1;
                    scratch = arg(i);
                } else if eq(a, c"--only") && has {
                    i += 1;
                    let o = &mut *g_log_only.get();
                    libc::snprintf(o.as_mut_ptr().cast(), o.len(), c"%s".as_ptr(), arg(i));
                } else {
                    usage();
                }
                i += 1;
            }
            if root.is_null() || i >= argc {
                usage();
            }
            envs[nenv] = null();
            let program = arg(i);
            let exe = &mut *crate::g_exe_path.get();
            libc::snprintf(exe.as_mut_ptr().cast(), exe.len(), c"%s".as_ptr(), program);

            log_init();
            if !scratch.is_null() {
                path::set_shm_parent(cstr(scratch));
            }
            path::set_root(cstr(root));
            crate::carplay::init_from_env();
            if !carplay_socket.is_null() || !avc_socket.is_null() {
                crate::carplay::set_enabled(true);
                crate::carplay::set_sockets(
                    (!carplay_socket.is_null()).then(|| cstr(carplay_socket).to_str().unwrap_or("")),
                    (!avc_socket.is_null()).then(|| cstr(avc_socket).to_str().unwrap_or("")),
                );
            }
            let root_path = std::path::Path::new(cstr(root).to_str().unwrap_or(""));
            if crate::jailbreak::JailbreakGates::resolve_current(root_path).jailbreak_enabled {
                envs[0] =
                    c"PATH=/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:/usr/bin:/bin:/usr/sbin:/sbin"
                        .as_ptr();
            }
            if !display.is_null() {
                if !identity::configure_display(cstr(display)) {
                    usage();
                }
                // Shares the display timing update with --panel, so a scaled display does not still report the
                // firmware's own size.
                let phone = identity::get();
                iokit::g_panel_width.store(phone.panel_width, Ordering::Relaxed);
                iokit::g_panel_height.store(phone.panel_height, Ordering::Relaxed);
                // A physical --panel density (including an explicit ikernel-ppi)
                // takes precedence over the layout's estimated density.
                if iokit::g_panel_ppi.load(Ordering::Relaxed) == 0 {
                    iokit::g_panel_ppi.store(phone.panel_ppi, Ordering::Relaxed);
                }
            }
            let notch = identity::phone()
                && std::env::var_os("ONEIOS_PHONE_NOTCH").as_deref() == Some(std::ffi::OsStr::new("1"));
            iokit::set_phone_notch(notch);
            crate::threads::set_ui_nice_floor(
                std::env::var_os("ONEIOS_UI_NICE_FLOOR").as_deref() == Some(std::ffi::OsStr::new("1")),
            );
            if identity::phone() && eq(program, c"/sbin/launchd") {
                let phone = identity::get();
                let width = match iokit::g_panel_width.load(Ordering::Relaxed) {
                    0 => phone.panel_width,
                    v => v,
                };
                let height = match iokit::g_panel_height.load(Ordering::Relaxed) {
                    0 => phone.panel_height,
                    v => v,
                };
                let scale = identity::display_scale();
                if notch {
                    logf!("ikernel: display: conventional notch, Dynamic Island off");
                }
                if crate::sync_display_mode_cache(root_path, width, height, scale, notch) {
                    logf!(
                        "ikernel: display: cleared MobileGestalt cache for display mode %ux%u@%u",
                        width,
                        height,
                        scale
                    );
                }
            }
            // Determine System-volume seal policy once from the host-selected guest root and preserve it across all
            // guest fork/exec calls (never derived from guest Mach-O metadata).
            darwin::g_macos_ssv.store(identity::mac(), Ordering::Relaxed);
            {
                // The volume link's socket, beside the root (the app's files directory): a filesystem socket there
                // is this app's alone, its directory being 0700.
                let mut d = cstr(root).to_bytes().to_vec();
                if let Some(slash) = d.iter().rposition(|&b| b == b'/') {
                    d.truncate(slash);
                }
                d.extend_from_slice(b"/volume.sock\0");
                hostlink::g_volume_socket.store(libc::strdup(d.as_ptr().cast()), Ordering::Relaxed);
            }
            {
                // A boot starts with no POSIX shared memory objects.
                let cmd = path::shm_dir();
                let d = libc::opendir(cmd.as_ptr());
                if !d.is_null() {
                    loop {
                        let e = libc::readdir(d);
                        if e.is_null() {
                            break;
                        }
                        if (*e).d_name[0] == b'.' as c_char {
                            continue;
                        }
                        let mut f = [0u8; path::kMax + 300];
                        libc::snprintf(
                            f.as_mut_ptr().cast(),
                            f.len(),
                            c"%s/%s".as_ptr(),
                            cmd.as_ptr(),
                            (*e).d_name.as_ptr(),
                        );
                        libc::unlink(f.as_ptr().cast());
                    }
                    libc::closedir(d);
                }
            }
            // Set the boot epoch and session ID once, before any guest process is forked.
            crate::commpage::init_session();
            crate::features::init();
            shm::init();
            crate::home_cores::init();
            iokit::init_panel_power();
            battery::init(); // before the first fork: every guest process reads the same report
            crate::baseband::init();
            crate::brightness::init();
            iokit::init();
            hostlink::init(); // before the first fork: any process sets a sensor's rate, one has the panel link
            if !battery_socket.is_null() && hostlink::serve_battery(cstr(battery_socket)) && !battery::wait_for_report()
            {
                logf!("ikernel: battery link: no initial reading");
            }
            torch::init(); // before the first fork: shared torch state and requests
            if !torch_socket.is_null() {
                hostlink::serve_torch(cstr(torch_socket));
            }
            // launchd is pid 1; other first programs (tests) get an ordinary pid, since pid 1 makes dyld point
            // stdin/stdout/stderr at /dev/null.
            if first_pid < 0 {
                first_pid = if eq(program, c"/sbin/launchd") { 1 } else { 100 };
            }
            ipc::init(first_pid);
            proc::init_first(first_pid);
            crate::sysv_sem::init();
            memobj::init();
            iosurface::init();
            iokit::init_input();
            // A GPU device recorded on a host: the accelerator Metal finds answers for it.
            if if !gpu_host.is_null() {
                !gpu::use_host(cstr(gpu_host))
            } else {
                !gpu_record.is_null() && !gpu::use_record(cstr(gpu_record))
            } {
                libc::exit(2);
            }
            if !gpu_host.is_null() && identity::phone() && eq(program, c"/sbin/launchd") {
                gpu::seed_corevideo_alignment(path::root());
            }
            vm::reserve_all();
            install_signal_handlers();
            install_seccomp();
            if first_pid == 1 && identity::phone() {
                memobj::start_collector();
            }
            let mut gargv: [*const c_char; 64] = [null(); 64];
            let mut gargc = 0usize;
            let mut k = i;
            while k < argc && gargc < 63 {
                gargv[gargc] = arg(k);
                gargc += 1;
                k += 1;
            }
            gargv[gargc] = null();
            proc::exec_image(cstr(program), gargv.as_ptr(), envs.as_ptr());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::sync_display_mode_cache;
    use std::path::{Path, PathBuf};

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!("ikernel-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn ultra_steady_state_leaves_mobilegestalt_and_springboard_prefs_untouched() {
        let dir = TempDir::new("ultra-steady");
        let root = dir.path().join("rootfs");
        let fixed = root.join(
            "private/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist",
        );
        let springboard = root.join("Library/Managed Preferences/mobile/com.apple.springboard.plist");
        std::fs::create_dir_all(fixed.parent().unwrap()).unwrap();
        std::fs::create_dir_all(springboard.parent().unwrap()).unwrap();
        std::fs::write(&fixed, b"cached-ultra-gestalt").unwrap();
        std::fs::write(&springboard, b"existing-managed-pref").unwrap();
        // S24/S25/S26 Ultra steady-state marker already recorded.
        std::fs::write(dir.path().join("display-mode"), b"1440x3120@3\n").unwrap();

        assert!(!sync_display_mode_cache(&root, 1440, 3120, 3, false));
        assert_eq!(std::fs::read(&fixed).unwrap(), b"cached-ultra-gestalt");
        assert_eq!(std::fs::read(&springboard).unwrap(), b"existing-managed-pref");
    }

    #[test]
    fn panel_shape_change_drops_fixed_and_uuid_mobilegestalt_caches_without_touching_springboard() {
        let dir = TempDir::new("shape-change");
        let root = dir.path().join("rootfs");
        let fixed = root.join(
            "private/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist",
        );
        let uuid = root.join(
            "private/var/containers/Shared/SystemGroup/11111111-2222-3333-4444-555555555555/Library/Caches/com.apple.MobileGestalt.plist",
        );
        let springboard = root.join("Library/Managed Preferences/mobile/com.apple.springboard.plist");
        std::fs::create_dir_all(fixed.parent().unwrap()).unwrap();
        std::fs::create_dir_all(uuid.parent().unwrap()).unwrap();
        std::fs::create_dir_all(springboard.parent().unwrap()).unwrap();
        std::fs::write(&fixed, b"old-fixed").unwrap();
        std::fs::write(&uuid, b"old-uuid").unwrap();
        std::fs::write(&springboard, b"keep-me").unwrap();
        std::fs::write(dir.path().join("display-mode"), b"1440x3120@3\n").unwrap();

        // Shape change (e.g. Fold cover -> inner, or --panel override): drops both caches and updates marker.
        assert!(sync_display_mode_cache(&root, 1812, 2176, 3, false));
        assert!(!fixed.exists());
        assert!(!uuid.exists());
        assert_eq!(std::fs::read_to_string(dir.path().join("display-mode")).unwrap(), "1812x2176@3\n");
        assert_eq!(std::fs::read(&springboard).unwrap(), b"keep-me");

        // Subsequent boot with the same shape does not touch a newly generated cache.
        std::fs::write(&fixed, b"fresh-cache").unwrap();
        assert!(!sync_display_mode_cache(&root, 1812, 2176, 3, false));
        assert_eq!(std::fs::read(&fixed).unwrap(), b"fresh-cache");

        // Scale change also invalidates.
        assert!(sync_display_mode_cache(&root, 1812, 2176, 2, false));
        assert!(!fixed.exists());
        assert_eq!(std::fs::read_to_string(dir.path().join("display-mode")).unwrap(), "1812x2176@2\n");
    }

    #[test]
    fn display_mode_cache_refuses_symlinks() {
        let dir = TempDir::new("symlink-guard");
        let root = dir.path().join("rootfs");
        let victim = dir.path().join("outside-file");
        std::fs::write(&victim, b"do-not-delete").unwrap();
        let fixed = root.join(
            "private/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist",
        );
        std::fs::create_dir_all(fixed.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&victim, &fixed).unwrap();

        assert!(!sync_display_mode_cache(&root, 1080, 2340, 3, false));
        assert!(victim.exists(), "symlink target outside root must never be unlinked");
        assert!(!dir.path().join("display-mode").exists());
    }

    #[test]
    fn notch_change_refreshes_gestalt_once_in_either_direction() {
        let dir = TempDir::new("notch");
        let root = dir.path().join("rootfs");
        assert!(sync_display_mode_cache(&root, 720, 1560, 2, false));
        std::fs::write(dir.path().join("display-mode"), "720x1560@2-notch\n").unwrap();
        assert!(sync_display_mode_cache(&root, 720, 1560, 2, true));
        assert_eq!(std::fs::read_to_string(dir.path().join("display-mode")).unwrap(), "720x1560@2-notch-2340\n");
        assert!(!sync_display_mode_cache(&root, 720, 1560, 2, true));
        assert!(sync_display_mode_cache(&root, 720, 1560, 2, false));
    }
}
