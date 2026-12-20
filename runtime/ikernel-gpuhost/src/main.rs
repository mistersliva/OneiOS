// SPDX-License-Identifier: GPL-3.0-or-later

//! `ikernel-gpuhost`: one-to-one Rust port of iDroid's `gpu/host/gpu-host.cpp` `main`, extended with OneiOS's
//! zero-copy `--scanout` backend (`PROTOCOL.md`).

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::fmt::Write as _;
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, OnceLock, Weak};

use gpuhost::display_out::DisplayOut;
use gpuhost::host::{say, Host, HostConfig};
use gpuhost::rvg;
use gpuhost::scanout;

#[cfg(any(target_os = "android", test))]
mod pressure;

/// Move the accepted socket into the job. If the OS refuses the thread, dropping the job closes the peer.
fn gpu_peer_job(peer: OwnedFd, serve: impl FnOnce(OwnedFd) + Send) -> impl FnOnce() + Send {
    move || serve(peer)
}

/// Before the host has started (its device made, `STARTED`), a SIGTERM ends it at once, as the signal's default action
/// did; after it has started, SIGTERM quiesces `libreims_vgpu` so its pipeline cache is flushed before exiting.
static STARTED: AtomicBool = AtomicBool::new(false);
/// The live host, so the signal thread can close its Power HAL frame hint sessions on SIGHUP (return to One UI) and
/// SIGTERM (clean shutdown).
static LIVE_HOST: OnceLock<Weak<Host>> = OnceLock::new();
/// Set if SIGHUP or SIGTERM arrived before `LIVE_HOST` was published, so `main` closes hints immediately.
static HINTS_CLOSED: AtomicBool = AtomicBool::new(false);

fn close_live_frame_hints() {
    HINTS_CLOSED.store(true, Ordering::Release);
    if let Some(host) = LIVE_HOST.get().and_then(Weak::upgrade) {
        host.close_frame_hint();
    }
}

// ---- SIGUSR2: every thread's frames (module + offset) -----------------------------------------------------------

mod threads {
    use super::*;

    const FUTEX_WAIT_PRIVATE: c_int = libc::FUTEX_WAIT | libc::FUTEX_PRIVATE_FLAG;
    const FUTEX_WAKE_PRIVATE: c_int = libc::FUTEX_WAKE | libc::FUTEX_PRIVATE_FLAG;

    static G_PENDING: AtomicI32 = AtomicI32::new(0);

    type UnwindReasonCode = c_int;
    const URC_NO_REASON: UnwindReasonCode = 0;
    const URC_END_OF_STACK: UnwindReasonCode = 5;
    type UnwindTraceFn = unsafe extern "C" fn(ctx: *mut c_void, arg: *mut c_void) -> UnwindReasonCode;

    extern "C" {
        fn _Unwind_Backtrace(trace: UnwindTraceFn, arg: *mut c_void) -> UnwindReasonCode;
        fn _Unwind_GetIP(ctx: *mut c_void) -> usize;
    }

    fn rt_signal() -> c_int {
        libc::SIGRTMIN() + 7
    }

    struct Frames {
        pc: [usize; 48],
        n: usize,
    }

    unsafe extern "C" fn step(c: *mut c_void, arg: *mut c_void) -> UnwindReasonCode {
        let f = &mut *(arg as *mut Frames);
        if f.n >= f.pc.len() {
            return URC_END_OF_STACK;
        }
        f.pc[f.n] = _Unwind_GetIP(c);
        f.n += 1;
        URC_NO_REASON
    }

    struct StackBuf<'a> {
        buf: &'a mut [u8],
        pos: usize,
    }

    impl core::fmt::Write for StackBuf<'_> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let avail = self.buf.len().saturating_sub(self.pos);
            let n = s.len().min(avail);
            self.buf[self.pos..self.pos + n].copy_from_slice(&s.as_bytes()[..n]);
            self.pos += n;
            Ok(())
        }
    }

    extern "C" fn on_signal(_sig: c_int) {
        let saved = scanout::errno();
        let mut f = Frames { pc: [0; 48], n: 0 };
        unsafe { _Unwind_Backtrace(step, &mut f as *mut Frames as *mut c_void) };

        let mut name = [0u8; 32];
        let mut name_len = 1usize;
        name[0] = b'?';
        unsafe {
            let fd = libc::open(c"/proc/thread-self/comm".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
            if fd >= 0 {
                let n = libc::read(fd, name.as_mut_ptr() as *mut c_void, name.len() - 1);
                if n > 0 {
                    let mut len = n as usize;
                    if name[len - 1] == b'\n' {
                        len -= 1;
                    }
                    name_len = len;
                }
                libc::close(fd);
            }
        }
        let comm = core::str::from_utf8(&name[..name_len]).unwrap_or("?");
        let tid = unsafe { libc::syscall(libc::SYS_gettid) as c_int };

        let mut line = [0u8; 8192];
        let mut out = StackBuf { buf: &mut line, pos: 0 };
        let _ = writeln!(out, "gpu-host: thread {tid} ({comm}):");
        for &pc in f.pc.iter().take(f.n).skip(2) {
            if out.pos + 200 >= out.buf.len() {
                break;
            }
            let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
            let ok = unsafe { libc::dladdr(pc as *const c_void, &mut info) != 0 && !info.dli_fname.is_null() };
            if ok {
                let fname = unsafe { CStr::from_ptr(info.dli_fname) }.to_str().unwrap_or("?");
                let base = fname.rsplit('/').next().unwrap_or(fname);
                let sname = if info.dli_sname.is_null() {
                    ""
                } else {
                    unsafe { CStr::from_ptr(info.dli_sname) }.to_str().unwrap_or("")
                };
                let off = pc.wrapping_sub(info.dli_fbase as usize);
                let _ = writeln!(out, "  {base}+{off:#x} {sname}");
            } else {
                let _ = writeln!(out, "  {pc:#x}");
            }
        }
        let len = out.pos;
        unsafe {
            let _ = libc::write(2, line.as_ptr() as *const c_void, len);
        }
        G_PENDING.store(0, Ordering::Release);
        unsafe {
            libc::syscall(
                libc::SYS_futex,
                &G_PENDING as *const AtomicI32,
                FUTEX_WAKE_PRIVATE,
                1,
                std::ptr::null::<libc::timespec>(),
                std::ptr::null::<c_int>(),
                0,
            );
            set_errno(saved);
        }
    }

    unsafe fn set_errno(val: c_int) {
        #[cfg(target_os = "android")]
        {
            *libc::__errno() = val;
        }
        #[cfg(not(target_os = "android"))]
        {
            *libc::__errno_location() = val;
        }
    }

    pub fn dump_all() {
        let Ok(entries) = std::fs::read_dir("/proc/self/task") else { return };
        let self_tid = unsafe { libc::syscall(libc::SYS_gettid) as c_int };
        let pid = unsafe { libc::getpid() };
        let sig = rt_signal();
        let ts = libc::timespec { tv_sec: 0, tv_nsec: 500_000_000 };
        for e in entries.flatten() {
            let name = e.file_name();
            let Ok(tid) = name.to_string_lossy().parse::<c_int>() else { continue };
            if tid <= 0 || tid == self_tid {
                continue;
            }
            G_PENDING.store(1, Ordering::Release);
            if unsafe { libc::syscall(libc::SYS_tgkill, pid, tid, sig) } != 0 {
                continue;
            }
            while G_PENDING.load(Ordering::Acquire) != 0 {
                let r = unsafe {
                    libc::syscall(
                        libc::SYS_futex,
                        &G_PENDING as *const AtomicI32,
                        FUTEX_WAIT_PRIVATE,
                        1,
                        &ts as *const libc::timespec,
                        std::ptr::null::<c_int>(),
                        0,
                    )
                };
                if r < 0 && scanout::errno() == libc::ETIMEDOUT {
                    break;
                }
            }
        }
    }

    pub fn install() {
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_signal as *const () as usize;
            sa.sa_flags = libc::SA_RESTART;
            libc::sigaction(rt_signal(), &sa, std::ptr::null_mut());
        }
    }
}

// ---- Signal handling & driver shim ------------------------------------------------------------------------------

fn exit_on_sigterm() {
    unsafe {
        let mut blocked: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut blocked);
        libc::sigaddset(&mut blocked, libc::SIGTERM);
        libc::sigaddset(&mut blocked, libc::SIGHUP);
        libc::sigaddset(&mut blocked, libc::SIGUSR1);
        libc::sigaddset(&mut blocked, libc::SIGUSR2);
        libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, std::ptr::null_mut());

        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGHUP);
        let _ = std::thread::Builder::new().name("sigterm-wait".into()).spawn(move || loop {
            let mut sig: c_int = 0;
            if libc::sigwait(&set, &mut sig) != 0 {
                continue;
            }
            if sig == libc::SIGHUP {
                close_live_frame_hints();
                continue;
            }
            if sig == libc::SIGTERM {
                close_live_frame_hints();
                if !STARTED.load(Ordering::Acquire) {
                    eprintln!("gpu-host: SIGTERM before the host started: exiting");
                    libc::_exit(0);
                }
                eprintln!("gpu-host: SIGTERM: quiescing, then exiting");
                let clean = rvg::loaded().and_then(|r| r.quiesce_for_exit).is_some_and(|f| f(2500));
                eprintln!("gpu-host: quiesced ({})", if clean { "clean" } else { "not clean" });
                libc::_exit(0);
            }
        });
    }
}

/// KGSL's device node and model file: Turnip (`libvulkan_freedreno.so`) drives only Qualcomm Adreno GPUs through KGSL.
const KGSL_DEVICE: &str = "/dev/kgsl-3d0";
const KGSL_GPU_MODEL: &str = "/sys/class/kgsl/kgsl-3d0/gpu_model";

/// Returns `true` when `driver_name` (from `IDROID_VULKAN_DRIVER_NAME`, defaulting to `libvulkan_freedreno.so` as in
/// `vulkan_shim.c`) refers to Mesa Turnip. PanVK (`libvulkan_panfrost.so`) and other non-Turnip drivers return `false`
/// so they are never rejected for lacking Qualcomm's `/dev/kgsl-3d0`.
fn is_turnip_driver(driver_name: Option<&str>) -> bool {
    let name = driver_name.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("libvulkan_freedreno.so");
    let base = name.rsplit('/').next().unwrap_or(name).to_ascii_lowercase();
    base.contains("freedreno") || base.contains("turnip")
}

/// Why `--driver DIR` is not used on this phone, or `None` when the requested custom driver can run.
/// Scoped strictly to Mesa Turnip (`libvulkan_freedreno.so` / `freedreno` / `turnip`): PanVK (`libvulkan_panfrost.so`)
/// and other non-KGSL drivers are never rejected for lacking `/dev/kgsl-3d0`. Turnip knows Adreno 6xx, 7xx and 8xx
/// (A830 SM8750, A840 SM8850 included); a phone without KGSL (Exynos Xclipse, MediaTek or Tensor Mali, issue #279) or
/// with an older Adreno keeps the device's own Vulkan driver instead of a session that cannot draw.
fn turnip_unsupported(driver_name: Option<&str>, kgsl_present: bool, gpu_model: Option<&str>) -> Option<String> {
    if !is_turnip_driver(driver_name) {
        return None;
    }
    if !kgsl_present {
        return Some(format!("no {KGSL_DEVICE} (not a Qualcomm Adreno GPU)"));
    }
    let model = gpu_model.map(str::trim).unwrap_or("");
    let digits: String = model
        .to_ascii_lowercase()
        .strip_prefix("adreno")
        .map(|rest| {
            rest.trim_start_matches(|c: char| !c.is_ascii_digit()).chars().take_while(char::is_ascii_digit).collect()
        })
        .unwrap_or_default();
    match digits.parse::<u32>() {
        Ok(n) if n < 600 => Some(format!("{model} is older than the Adreno 6xx Turnip drives")),
        _ => None,
    }
}

/// True when an extension-filter override (`IDROID_VULKAN_HIDE_EXTENSIONS` or `IDROID_VULKAN_HIDE_FEEDBACK_LOOP=1`)
/// is explicitly requested, so `libidroid_vulkan.so` is loaded even without `--driver` or `--adapt`.
fn extension_filter_requested_in(hide_extensions: Option<&str>, hide_feedback_loop: Option<&str>) -> bool {
    if let Some(list) = hide_extensions {
        if list.bytes().any(|b| !matches!(b, b',' | b' ' | b'\t')) {
            return true;
        }
    }
    if let Some(feedback) = hide_feedback_loop {
        if !feedback.is_empty() && feedback != "0" {
            return true;
        }
    }
    false
}

fn extension_filter_requested() -> bool {
    let list = std::env::var("IDROID_VULKAN_HIDE_EXTENSIONS").ok();
    let feedback = std::env::var("IDROID_VULKAN_HIDE_FEEDBACK_LOOP").ok();
    extension_filter_requested_in(list.as_deref(), feedback.as_deref())
}

/// Clears what a failed `use_driver` set, so this process and its children load the device's own Vulkan driver.
fn clear_driver_env() {
    unsafe {
        libc::unsetenv(c"IDROID_VULKAN_DRIVER_DIR".as_ptr());
        libc::unsetenv(c"IDROID_VULKAN_HOOK_DIR".as_ptr());
        libc::unsetenv(c"IDROID_VULKAN_ADAPT".as_ptr());
        libc::unsetenv(c"LD_PRELOAD".as_ptr());
    }
}

/// Match xnuhost's staged layouts. Prefer the packaged shim beside the executable.
/// Hooks normally live in bin even if the shim was staged in lib.
fn shim_paths(bin: &std::path::Path, exists: impl Fn(&std::path::Path) -> bool) -> (String, String) {
    let mut dirs = vec![bin.to_owned()];
    if let Some(rt) = bin.parent() {
        dirs.push(rt.join("lib"));
        dirs.push(rt.join("lib/ikernel-gpu"));
    }
    let find = |file: &str| dirs.iter().find(|dir| exists(&dir.join(file))).unwrap_or(&dirs[0]);
    let shim = find("libidroid_vulkan.so").join("libidroid_vulkan.so");
    let hooks = find("libmain_hook.so");
    (shim.to_string_lossy().into_owned(), format!("{}/", hooks.display()))
}

/// `--driver DIR`, `--adapt`, or extension filtering: loads `libidroid_vulkan.so` beside this program (matching
/// upstream `gpu-host.cpp::use_driver`).
fn use_driver(dir: Option<&str>, adapt: bool) -> bool {
    let Ok(exe) = std::fs::read_link("/proc/self/exe") else { return false };
    let Some(parent) = exe.parent() else { return false };
    let (shim, here) = shim_paths(parent, |p| p.is_file());
    let Ok(c_shim) = CString::new(shim.as_str()) else { return false };
    let mut driver = String::new();
    if let Some(d) = dir {
        driver.push_str(d);
        if driver.is_empty() || !driver.ends_with('/') {
            driver.push('/');
        }
        let Ok(c_driver) = CString::new(driver.as_str()) else { return false };
        let Ok(c_here) = CString::new(here.as_str()) else { return false };
        unsafe {
            libc::setenv(c"IDROID_VULKAN_DRIVER_DIR".as_ptr(), c_driver.as_ptr(), 1);
            libc::setenv(c"IDROID_VULKAN_HOOK_DIR".as_ptr(), c_here.as_ptr(), 1);
        }
    }
    if adapt {
        unsafe {
            libc::setenv(c"IDROID_VULKAN_ADAPT".as_ptr(), c"1".as_ptr(), 1);
        }
    }
    unsafe {
        libc::setenv(c"LD_PRELOAD".as_ptr(), c_shim.as_ptr(), 1);
        if libc::dlopen(c_shim.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL).is_null() {
            let err = libc::dlerror();
            let msg = if err.is_null() {
                "unknown dlerror".to_string()
            } else {
                CStr::from_ptr(err).to_string_lossy().into_owned()
            };
            let label = if dir.is_some() {
                "--driver"
            } else if adapt {
                "--adapt"
            } else {
                "extension filter"
            };
            eprintln!("gpu-host: {label}: {msg}");
            return false;
        }
    }
    if dir.is_some() {
        eprintln!("gpu-host: Vulkan through the driver in {driver}");
    }
    if adapt {
        eprintln!("gpu-host: Vulkan through the 1.3 adapter");
    }
    true
}

// ---- CLI parsing ------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum DisplayMode {
    None,
    Relay(String),
    Scanout(scanout::Address),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CliArgs {
    host: HostConfig,
    display: DisplayMode,
    mode_width: u32,
    mode_height: u32,
    /// Degrees clockwise the guest's picture is turned on the panel (0, 90, 270).
    scanout_turn: u32,
    scanout_images: usize,
    scanout_modifier: Option<u64>,
    surface_ram_mib: u64,
    driver: Option<String>,
    adapt: bool,
    envs: Vec<(String, String)>,
    socket: String,
}

#[derive(Debug, PartialEq, Eq)]
enum ParseError {
    Usage,
    Message(String),
}

fn parse_mode(s: &str) -> Option<(u32, u32)> {
    let (w, h) = s.split_once('x')?;
    let w: u32 = w.parse().ok()?;
    let h: u32 = h.parse().ok()?;
    (w > 0 && h > 0).then_some((w, h))
}

fn parse_u64_auto(s: &str) -> Option<u64> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else if let Some(oct) = s.strip_prefix('0').filter(|rest| !rest.is_empty()) {
        u64::from_str_radix(oct, 8).ok()
    } else {
        s.parse().ok()
    }
}

fn parse_hex_u64(s: &str) -> Option<u64> {
    let hex = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if hex.is_empty() {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

fn parse_args(args: &[String]) -> Result<CliArgs, ParseError> {
    let mut host = HostConfig::default();
    let mut relay: Option<String> = None;
    let mut scanout_addr: Option<scanout::Address> = None;
    let mut scanout_images = scanout::DEFAULT_IMAGES;
    let mut scanout_modifier: Option<u64> = None;
    let mut mode_width = 1170u32;
    let mut mode_height = 2532u32;
    let mut scanout_turn = 0u32;
    let mut surface_ram_mib = 1024u64;
    let mut driver: Option<String> = None;
    let mut adapt = false;
    let mut envs = Vec::new();

    let mut i = 0;
    while i < args.len() && args[i].starts_with('-') {
        match args[i].as_str() {
            "-v" => {
                host.verbose = true;
            }
            "--display" if i + 1 < args.len() => {
                i += 1;
                relay = Some(args[i].clone());
            }
            "--scanout" if i + 1 < args.len() => {
                i += 1;
                let Some(addr) = scanout::Address::parse(&args[i]) else {
                    return Err(ParseError::Message(format!("invalid --scanout address: {}", args[i])));
                };
                scanout_addr = Some(addr);
            }
            "--scanout-images" if i + 1 < args.len() => {
                i += 1;
                let Ok(n) = args[i].parse::<usize>() else {
                    return Err(ParseError::Message("--scanout-images takes an integer from 2 to 8".into()));
                };
                if !(2..=8).contains(&n) {
                    return Err(ParseError::Message("--scanout-images takes an integer from 2 to 8".into()));
                }
                scanout_images = n;
            }
            "--scanout-modifier" if i + 1 < args.len() => {
                i += 1;
                let Some(m) = parse_hex_u64(&args[i]) else {
                    return Err(ParseError::Message(format!("invalid --scanout-modifier hex: {}", args[i])));
                };
                scanout_modifier = Some(m);
            }
            "--scanout-turn" if i + 1 < args.len() => {
                i += 1;
                scanout_turn = match args[i].as_str() {
                    "0" => 0,
                    "90" => 90,
                    "270" => 270,
                    _ => return Err(ParseError::Message("--scanout-turn takes 0, 90 or 270".into())),
                };
            }
            "--mode" if i + 1 < args.len() => {
                let Some((w, h)) = parse_mode(&args[i + 1]) else {
                    break;
                };
                mode_width = w;
                mode_height = h;
                i += 1;
            }
            "--surface-ram" if i + 1 < args.len() => {
                i += 1;
                surface_ram_mib = parse_u64_auto(&args[i]).unwrap_or(0);
            }
            "--trace" => {
                host.trace = true;
                host.verbose = true;
            }
            "--trace-draws" => {
                host.trace_draws = true;
                host.trace = true;
                host.verbose = true;
            }
            "--env" if i + 1 < args.len() => {
                i += 1;
                let Some((k, v)) = args[i].split_once('=') else {
                    return Err(ParseError::Message("--env takes NAME=VALUE".into()));
                };
                if k.is_empty() {
                    return Err(ParseError::Message("--env takes NAME=VALUE".into()));
                }
                envs.push((k.to_string(), v.to_string()));
            }
            "--driver" if i + 1 < args.len() => {
                i += 1;
                driver = Some(args[i].clone());
            }
            "--adapt" => {
                adapt = true;
            }
            "--no-batch" => {
                host.batch = false;
            }
            "--no-frame-hint" => {
                host.frame_hint = false;
            }
            _ => break,
        }
        i += 1;
    }

    if args.len().saturating_sub(i) != 1 {
        return Err(ParseError::Usage);
    }
    if relay.is_some() && scanout_addr.is_some() {
        return Err(ParseError::Message("--scanout and --display are exclusive".into()));
    }
    let display = match (relay, scanout_addr) {
        (Some(r), None) => DisplayMode::Relay(r),
        (None, Some(a)) => DisplayMode::Scanout(a),
        (None, None) => DisplayMode::None,
        (Some(_), Some(_)) => unreachable!(),
    };
    Ok(CliArgs {
        host,
        display,
        mode_width,
        mode_height,
        scanout_turn,
        scanout_images,
        scanout_modifier,
        surface_ram_mib,
        driver,
        adapt,
        envs,
        socket: args[i].clone(),
    })
}

fn print_usage() {
    eprint!(
        "usage: gpu-host [-v] [--trace|--trace-draws] [--scanout SOCKET [--scanout-images N] [--scanout-modifier HEX] | --display RELAY]\n\
         \x20               [--mode WxH] [--surface-ram MiB] [--no-batch] [--no-frame-hint] [--driver DIR] [--adapt] SOCKET\n\
         \x20 SOCKET                 \"@name\" is a socket in the abstract namespace\n\
         \x20 --surface-ram N        the IOSurfaces' memory, which the GPU uses in place: N MiB (1024; 0: none,\n\
         \x20                        every surface is copied)\n\
         \x20 --trace                -v, and a line for each command buffer the GPU completed: when it ran, how\n\
         \x20                        long, its encoders, each render pass's first colour, load, store and draws\n\
         \x20 --trace-draws          --trace, and in each render pass the fragment function of every pipeline\n\
         \x20                        it sets, with the draws made with it, its scissors and its fragment\n\
         \x20                        textures; every texture with the low bits of its object\n\
         \x20 --env NAME=VALUE       the environment variable, set before the library is loaded\n\
         \x20 --no-batch             the bundle's creates and destroys one a call, not held and sent together\n\
         \x20 --no-frame-hint        no performance hint session of this process's threads, which each frame's\n\
         \x20                        time from its swap to the window's picture is reported to (frame_hint.rs)\n\
         \x20 --driver DIR           Vulkan through the driver in DIR (libvulkan_freedreno.so) in place of the\n\
         \x20                        device's own, by libidroid_vulkan.so beside this program\n\
         \x20 --adapt                show Vulkan 1.1 and 1.2 drivers to the runtime as 1.3\n\
         \x20 --scanout SOCKET       the panel's pictures go to xnuhost as dma-bufs (PROTOCOL.md); SOCKET is a\n\
         \x20                        path, \"@name\" (default @oneios-scanout) or \"fd:N\"\n\
         \x20 --scanout-images N     dma-buf ring depth for --scanout (2 to 8, default 4)\n\
         \x20 --scanout-modifier HEX DRM format modifier override for --scanout\n\
         \x20 --display RELAY        the panel's pictures go to the app as the GPU's buffers; RELAY is the\n\
         \x20                        command that runs the display link's relay as the app's user\n"
    );
}

fn bind_listener(path: &str) -> Result<c_int, i32> {
    let bytes = path.as_bytes();
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if bytes.is_empty() || bytes.len() >= addr.sun_path.len() {
        say(&format!("a socket name of {} bytes", bytes.len()));
        return Err(2);
    }
    for (dst, &src) in addr.sun_path.iter_mut().zip(bytes.iter()) {
        *dst = src as c_char;
    }
    let addr_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len()) as libc::socklen_t;
    if bytes[0] == b'@' {
        addr.sun_path[0] = 0;
    } else if let Ok(c_path) = CString::new(path) {
        unsafe { libc::unlink(c_path.as_ptr()) };
    }
    let listener = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    if listener < 0
        || unsafe { libc::bind(listener, &addr as *const _ as *const libc::sockaddr, addr_len) } != 0
        || unsafe { libc::listen(listener, 64) } != 0
    {
        say(&format!("cannot listen on {path}: {}", std::io::Error::last_os_error()));
        if listener >= 0 {
            unsafe { libc::close(listener) };
        }
        return Err(1);
    }
    Ok(listener)
}

fn main() {
    exit_on_sigterm();
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let cli = match parse_args(&raw_args) {
        Ok(c) => c,
        Err(ParseError::Usage) => {
            print_usage();
            std::process::exit(2);
        }
        Err(ParseError::Message(msg)) => {
            say(&msg);
            std::process::exit(2);
        }
    };

    for (k, v) in &cli.envs {
        if let (Ok(ck), Ok(cv)) = (CString::new(k.as_str()), CString::new(v.as_str())) {
            unsafe { libc::setenv(ck.as_ptr(), cv.as_ptr(), 1) };
        }
    }
    let mut active_driver = cli.driver.as_deref();
    if let Some(driver) = active_driver {
        let driver_name = std::env::var("IDROID_VULKAN_DRIVER_NAME").ok();
        let model = std::fs::read_to_string(KGSL_GPU_MODEL).ok();
        let kgsl = std::path::Path::new(KGSL_DEVICE).exists();
        if let Some(why) = turnip_unsupported(driver_name.as_deref(), kgsl, model.as_deref()) {
            eprintln!("gpu-host: --driver {driver} not used: {why}; Vulkan through the device's own driver");
            active_driver = None;
        }
    }
    if (active_driver.is_some() || cli.adapt || extension_filter_requested()) && !use_driver(active_driver, cli.adapt) {
        // A shim that does not load used to end the GPU host (and so the session's display); the device's own
        // Vulkan driver still draws.
        clear_driver_env();
        eprintln!("gpu-host: Vulkan shim failed to load; Vulkan through the device's own driver");
    }
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };

    let listener = match bind_listener(&cli.socket) {
        Ok(fd) => fd,
        Err(code) => std::process::exit(code),
    };

    // SIGUSR1 (the rings) and SIGUSR2 (the threads) are taken by one thread that waits for them (blocked in every
    // other since exit_on_sigterm; one sent before then waits for it).
    let mut dump_set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut dump_set);
        libc::sigaddset(&mut dump_set, libc::SIGUSR1);
        libc::sigaddset(&mut dump_set, libc::SIGUSR2);
        libc::pthread_sigmask(libc::SIG_BLOCK, &dump_set, std::ptr::null_mut());
    }
    threads::install();

    // The scanout's buffers are the panel's mode. Its sides are the guest's exchanged where the picture is turned.
    let (panel_width, panel_height) =
        if cli.scanout_turn == 0 { (cli.mode_width, cli.mode_height) } else { (cli.mode_height, cli.mode_width) };
    let display: Option<Arc<DisplayOut>> = match cli.display {
        DisplayMode::None => None,
        DisplayMode::Relay(relay) => DisplayOut::start_relay(cli.mode_width, cli.mode_height, relay, say),
        DisplayMode::Scanout(address) => DisplayOut::start_scanout(
            scanout::Config {
                address,
                width: panel_width,
                height: panel_height,
                refresh_mhz: 0,
                images: cli.scanout_images,
                modifier: cli.scanout_modifier,
            },
            say,
        ),
    };

    let diagnostic_display = display.as_ref().map(Arc::downgrade);
    let host = Host::new(HostConfig { scanout_turn: cli.scanout_turn, ..cli.host }, say);
    let _ = LIVE_HOST.set(Arc::downgrade(&host));
    if HINTS_CLOSED.load(Ordering::Acquire) {
        host.close_frame_hint();
    }
    if !host.start(display, cli.surface_ram_mib << 20) {
        std::process::exit(1);
    }
    STARTED.store(true, Ordering::Release);
    #[cfg(target_os = "android")]
    pressure::start();

    let dump_host = Arc::clone(&host);
    let _ = std::thread::Builder::new().name("signal-dump".into()).spawn(move || {
        let mut sig: c_int = 0;
        loop {
            if unsafe { libc::sigwait(&dump_set, &mut sig) } == 0 {
                if sig == libc::SIGUSR2 {
                    threads::dump_all();
                } else {
                    dump_host.dump();
                    if let Some(display) = diagnostic_display.as_ref().and_then(|d| d.upgrade()) {
                        display.compare_frames();
                    }
                }
            }
        }
    });

    say(&format!("listening on {}", cli.socket));
    let mut spawn_failed = false;
    loop {
        let fd = unsafe { libc::accept4(listener, std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_CLOEXEC) };
        if fd < 0 {
            if scanout::errno() == libc::EINTR {
                continue;
            }
            say(&format!("accept: {}", std::io::Error::last_os_error()));
            std::process::exit(1);
        }
        // SAFETY: accept4 returned a new descriptor owned by this loop. Host::serve takes ownership on success.
        let peer = unsafe { OwnedFd::from_raw_fd(fd) };
        let conn_host = Arc::clone(&host);
        let job = gpu_peer_job(peer, move |peer| conn_host.serve(peer.into_raw_fd()));
        match std::thread::Builder::new().spawn(job) {
            Ok(_) => spawn_failed = false,
            Err(err) => {
                // No formatted heap allocation here: the failure can happen under severe memory pressure.
                if !spawn_failed {
                    eprintln!("gpu-host: rejected new connection: cannot start worker ({err})");
                    spawn_failed = true;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejected_peer_job_closes_socket_without_running() {
        use std::io::Read;
        use std::os::unix::net::UnixStream;

        let (mut client, peer) = UnixStream::pair().unwrap();
        client.set_read_timeout(Some(std::time::Duration::from_secs(1))).unwrap();
        let job = gpu_peer_job(peer.into(), |_| panic!("refused worker ran"));
        // Builder::spawn consumes and drops the job when thread creation fails.
        drop(job);
        assert_eq!(client.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn accepted_peer_job_hands_socket_to_the_worker() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        let (mut client, peer) = UnixStream::pair().unwrap();
        client.set_read_timeout(Some(std::time::Duration::from_secs(1))).unwrap();
        let job = gpu_peer_job(peer.into(), |peer| UnixStream::from(peer).write_all(b"ok").unwrap());
        std::thread::Builder::new().spawn(job).unwrap().join().unwrap();
        let mut buf = [0; 2];
        client.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ok");
    }

    #[test]
    fn staged_shim_and_hook_locations() {
        let bin = std::path::Path::new("/rt/bin");
        let paths =
            shim_paths(bin, |p| matches!(p.to_str(), Some("/rt/lib/libidroid_vulkan.so" | "/rt/bin/libmain_hook.so")));
        assert_eq!(paths, ("/rt/lib/libidroid_vulkan.so".into(), "/rt/bin/".into()));
        assert_eq!(shim_paths(bin, |_| true), ("/rt/bin/libidroid_vulkan.so".into(), "/rt/bin/".into()));
        assert_eq!(
            shim_paths(bin, |p| p.starts_with("/rt/lib/ikernel-gpu")),
            ("/rt/lib/ikernel-gpu/libidroid_vulkan.so".into(), "/rt/lib/ikernel-gpu/".into())
        );
    }

    #[test]
    fn turnip_only_on_kgsl_adreno_6xx_and_newer_while_panvk_is_allowed_without_kgsl() {
        // S24 Ultra (A750), S25 (A830), S26 (A840): Turnip (default driver name or explicit freedreno).
        assert_eq!(turnip_unsupported(None, true, Some("Adreno750v2\n")), None);
        assert_eq!(turnip_unsupported(Some("libvulkan_freedreno.so"), true, Some("Adreno830v2")), None);
        assert_eq!(turnip_unsupported(Some("libvulkan_freedreno.so"), true, Some("Adreno840v1")), None);
        // KGSL with an unreadable or unknown model keeps Turnip (it reports what it cannot drive itself).
        assert_eq!(turnip_unsupported(None, true, None), None);
        assert_eq!(turnip_unsupported(None, true, Some("")), None);
        // Exynos Xclipse / Mali (no KGSL) and pre-A6xx Adreno: Turnip is rejected.
        assert!(turnip_unsupported(None, false, None).is_some());
        assert!(turnip_unsupported(Some("libvulkan_freedreno.so"), false, None).is_some());
        assert!(turnip_unsupported(Some("/rt/lib/libvulkan_turnip.so"), false, None).is_some());
        assert!(turnip_unsupported(None, true, Some("Adreno540v2")).is_some());
        // PanVK (`libvulkan_panfrost.so`) and other non-Turnip drivers are NOT rejected for lacking /dev/kgsl-3d0.
        assert_eq!(turnip_unsupported(Some("libvulkan_panfrost.so"), false, None), None);
        assert_eq!(turnip_unsupported(Some("/data/lib/libvulkan_panfrost.so"), false, None), None);
        assert_eq!(turnip_unsupported(Some("libvulkan_mali.so"), false, None), None);
    }

    #[test]
    fn parses_adapt_flag_and_extension_filter_env() {
        let cli = parse_args(&s(&["--scanout", "@oneios-scanout", "--adapt", "@oneios-ikernel-gpu"])).unwrap();
        assert!(cli.adapt);
        assert_eq!(cli.driver, None);

        let cli_both = parse_args(&s(&["--driver", "/rt/lib", "--adapt", "@gpu"])).unwrap();
        assert!(cli_both.adapt);
        assert_eq!(cli_both.driver.as_deref(), Some("/rt/lib"));

        let cli_default = parse_args(&s(&["@gpu"])).unwrap();
        assert!(!cli_default.adapt);

        assert!(!extension_filter_requested_in(None, None));
        assert!(!extension_filter_requested_in(Some(" , \t "), Some("0")));
        assert!(extension_filter_requested_in(Some("VK_KHR_foo"), None));
        assert!(extension_filter_requested_in(None, Some("1")));
    }

    fn s(args: &[&str]) -> Vec<String> {
        args.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn parses_xnuhost_scanout_invocation() {
        let cli = parse_args(&s(&[
            "--scanout",
            "@oneios-scanout",
            "--mode",
            "1440x3120",
            "--scanout-images",
            "6",
            "--scanout-modifier",
            "0x0500000000000001",
            "@oneios-ikernel-gpu",
        ]))
        .unwrap();
        assert_eq!(cli.display, DisplayMode::Scanout(scanout::Address::Abstract("oneios-scanout".into())));
        assert_eq!((cli.mode_width, cli.mode_height), (1440, 3120));
        assert_eq!(cli.scanout_images, 6);
        assert_eq!(cli.scanout_modifier, Some(0x0500_0000_0000_0001));
        assert_eq!(cli.surface_ram_mib, 1024);
        assert!(cli.host.batch);
        assert!(cli.host.frame_hint);
        assert_eq!(cli.socket, "@oneios-ikernel-gpu");
    }

    #[test]
    fn parses_scanout_fd_and_bare_hex_modifier() {
        let cli = parse_args(&s(&[
            "-v",
            "--scanout",
            "fd:7",
            "--scanout-modifier",
            "0",
            "--surface-ram",
            "0",
            "--no-batch",
            "--no-frame-hint",
            "--driver",
            "/data/local/tmp/turnip",
            "--env",
            "FOO=bar=baz",
            "/tmp/gpu.sock",
        ]))
        .unwrap();
        assert!(cli.host.verbose);
        assert!(!cli.host.trace);
        assert!(!cli.host.batch);
        assert!(!cli.host.frame_hint);
        assert_eq!(cli.display, DisplayMode::Scanout(scanout::Address::Fd(7)));
        assert_eq!(cli.scanout_modifier, Some(0));
        assert_eq!(cli.surface_ram_mib, 0);
        assert_eq!(cli.driver.as_deref(), Some("/data/local/tmp/turnip"));
        assert_eq!(cli.envs, vec![("FOO".into(), "bar=baz".into())]);
        assert_eq!(cli.socket, "/tmp/gpu.sock");
    }

    #[test]
    fn parses_display_relay_and_trace_flags() {
        let cli = parse_args(&s(&["--trace-draws", "--display", "run-as com.ex relay", "@gpu"])).unwrap();
        assert!(cli.host.verbose);
        assert!(cli.host.trace);
        assert!(cli.host.trace_draws);
        assert_eq!(cli.display, DisplayMode::Relay("run-as com.ex relay".into()));
        assert_eq!(cli.socket, "@gpu");
    }

    #[test]
    fn rejects_invalid_and_conflicting_flags() {
        assert!(matches!(
            parse_args(&s(&["--scanout", "@a", "--display", "cmd", "@gpu"])),
            Err(ParseError::Message(_))
        ));
        assert!(matches!(
            parse_args(&s(&["--scanout", "@a", "--scanout-images", "1", "@gpu"])),
            Err(ParseError::Message(_))
        ));
        assert!(matches!(
            parse_args(&s(&["--scanout", "@a", "--scanout-images", "9", "@gpu"])),
            Err(ParseError::Message(_))
        ));
        assert!(matches!(
            parse_args(&s(&["--scanout", "@a", "--scanout-modifier", "not_hex", "@gpu"])),
            Err(ParseError::Message(_))
        ));
        assert!(matches!(parse_args(&s(&["--env", "NO_EQUALS", "@gpu"])), Err(ParseError::Message(_))));
        assert_eq!(parse_args(&s(&["--unknown", "@gpu"])), Err(ParseError::Usage));
        assert_eq!(parse_args(&s(&[])), Err(ParseError::Usage));
    }
}
