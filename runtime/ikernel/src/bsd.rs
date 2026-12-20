// SPDX-License-Identifier: GPL-3.0-or-later

//! Darwin BSD syscall dispatch and host translation (iDroid kernel/bsd.cpp).

use core::cell::UnsafeCell;
use core::ffi::{c_char, c_int, c_long, c_void, CStr};
use core::mem::{size_of, zeroed};
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicI64, AtomicU32, AtomicU64, Ordering};

use libc::*;

use crate::darwin as d;
use crate::features::{self, Feature};
use crate::gen::*;
use crate::global::{cbuf, Global};
use crate::log::{log_on, Log};
use crate::sys::{self, errno, FUTEX_WAIT_PRIVATE, FUTEX_WAKE_PRIVATE};
use crate::trap::{bsd_name, Ctx, Sys};
use crate::{
    bsd_fs, bsd_if, bsd_lock, bsd_misc, bsd_net, bsd_proc, bsd_sysctl, codesign, commpage, fsevents, hostlink, iokit,
    ipc, kevent, loader, log, memobj, path, proc, qos, signals, threads, torch, vm,
};

fn gp<T>(addr: u64) -> *mut T {
    addr as *mut T
}

unsafe fn gstr<'a>(addr: u64) -> &'a CStr {
    unsafe { CStr::from_ptr(gp(addr)) }
}

trait HostRet {
    fn into_i64(self) -> i64;
}

impl HostRet for i32 {
    fn into_i64(self) -> i64 {
        i64::from(self)
    }
}

impl HostRet for i64 {
    fn into_i64(self) -> i64 {
        self
    }
}

impl HostRet for isize {
    fn into_i64(self) -> i64 {
        self as i64
    }
}

fn host(r: impl HostRet) -> Sys {
    let r = r.into_i64();
    if r < 0 {
        Sys::fail(d::err(errno()))
    } else {
        Sys::ok(r as u64)
    }
}

#[inline]
fn written(fd: c_int, bytes: isize) -> Sys {
    if bytes > 0 {
        bsd_fs::revision::changed(fd);
    }
    host(bytes)
}

fn fd_guest_path(fd: c_int, out: &mut [u8; path::kMax]) -> bool {
    let mut name = [0; 64];
    let mut host = [0u8; path::kMax];
    unsafe {
        snprintf(name.as_mut_ptr(), name.len(), c"/proc/self/fd/%d".as_ptr(), fd);
        if readlink(name.as_ptr(), host.as_mut_ptr().cast(), host.len() - 1) <= 0 {
            return false;
        }
    }
    let Some(guest) = cbuf(&host).to_bytes().strip_prefix(path::root().to_bytes()) else {
        return false;
    };
    crate::global::copy_cstr(out, if guest.is_empty() { b"/" } else { guest });
    true
}

fn disk_node(host_path: &CStr, raw: &mut bool, rdev: &mut u32, image: Option<&mut [u8; path::kMax]>) -> bool {
    if !host_path.to_bytes().starts_with(b"/dev/") {
        return false;
    }
    let name = unsafe { CStr::from_ptr(host_path.as_ptr().add(5)) };
    if !iokit::disk_node(name, raw, rdev) {
        return false;
    }
    if let Some(image) = image {
        unsafe {
            snprintf(
                image.as_mut_ptr().cast(),
                image.len(),
                c"%s/../disks/%s".as_ptr(),
                path::root().as_ptr(),
                name.as_ptr().add(usize::from(*raw)),
            );
        }
    }
    true
}

fn host_path_is_disk(host: &CStr, rdev: Option<&mut u32>) -> bool {
    let mut dir = [0u8; path::kMax];
    crate::global::copy_cstr(&mut dir, path::root().to_bytes());
    let Some(slash) = cbuf(&dir).to_bytes().iter().rposition(|&b| b == b'/') else {
        return false;
    };
    crate::global::copy_cstr(&mut dir[slash..], b"/disks/");
    let prefix = cbuf(&dir).to_bytes();
    if !host.to_bytes().starts_with(prefix) {
        return false;
    }
    let name = unsafe { CStr::from_ptr(host.as_ptr().add(prefix.len())) };
    let mut dev = 0;
    iokit::disk_node(name, &mut false, &mut dev);
    if let Some(rdev) = rdev {
        *rdev = dev;
    }
    true
}

fn fd_is_disk(fd: c_int, st: &mut libc::stat, rdev: Option<&mut u32>) -> bool {
    let mut name = [0; 64];
    let mut host = [0u8; path::kMax];
    unsafe {
        snprintf(name.as_mut_ptr(), name.len(), c"/proc/self/fd/%d".as_ptr(), fd);
        readlink(name.as_ptr(), host.as_mut_ptr().cast(), host.len() - 1) > 0
            && host_path_is_disk(cbuf(&host), rdev)
            && fstat(fd, st) == 0
    }
}

fn disk_stat(st: &mut libc::stat, raw: bool, rdev: u32) {
    *st = unsafe { zeroed() };
    st.st_mode = (if raw { S_IFCHR } else { S_IFBLK }) | 0o640;
    st.st_nlink = 1;
    st.st_gid = 5;
    st.st_ino = (0x300 + (rdev & 0xff) * 2 + u32::from(raw)).into();
    st.st_blksize = 4096;
}

unsafe fn at_path(dirfd: i64, p: u64, follow: bool, host_out: &mut [u8; path::kMax]) -> c_int {
    unsafe { resolve_at(dirfd, p, follow, host_out, None, false) }
}

/// A terminal separator in a metadata query names a directory, as if followed
/// by ".". Resolve links inside the guest even for lstat and FSOPT_NOFOLLOW.
/// Do not redirect operations on a directory entry (unlink, rename) this way.
pub(crate) unsafe fn metadata_path(
    dirfd: i64,
    p: u64,
    follow: bool,
    host_out: &mut [u8; path::kMax],
    resolved: Option<&mut [u8; path::kMax]>,
) -> c_int {
    unsafe { resolve_at(dirfd, p, follow, host_out, resolved, true) }
}

unsafe fn resolve_at(
    dirfd: i64,
    p: u64,
    follow: bool,
    host_out: &mut [u8; path::kMax],
    resolved: Option<&mut [u8; path::kMax]>,
    metadata: bool,
) -> c_int {
    if p == 0 {
        return d::EFAULT_;
    }
    let guest = unsafe { gstr(p) };
    let directory = metadata && guest.to_bytes().len() > 1 && guest.to_bytes().ends_with(b"/");
    let mut base = [0; path::kMax];
    let base = if guest.to_bytes().starts_with(b"/") || dirfd as c_int == d::AT_FDCWD_ {
        None
    } else {
        if !fd_guest_path(dirfd as c_int, &mut base) {
            return d::EBADF_;
        }
        Some(cbuf(&base))
    };
    let e = path::resolve(guest, follow || directory, host_out, resolved, base);
    if e != 0 || !directory {
        return e;
    }
    let mut st = unsafe { zeroed::<libc::stat>() };
    if unsafe { lstat(cbuf(host_out).as_ptr(), &mut st) } != 0 {
        return d::err(errno());
    }
    if st.st_mode & S_IFMT != S_IFDIR {
        return d::ENOTDIR_;
    }
    0
}

fn open_camera(flags: c_int, stream: u8) -> Sys {
    unsafe {
        if cbuf(&*crate::g_exe_path.get()) != c"/usr/libexec/cameracaptured" || flags & O_ACCMODE != O_RDWR {
            return Sys::fail(d::EACCES_);
        }
        let mut address: sockaddr_un = zeroed();
        address.sun_family = AF_UNIX as sa_family_t;
        if snprintf(
            address.sun_path.as_mut_ptr(),
            address.sun_path.len(),
            c"%s/../camera.sock".as_ptr(),
            path::root().as_ptr(),
        ) >= address.sun_path.len() as c_int
        {
            return Sys::fail(d::ENAMETOOLONG_);
        }
        let fd = socket(AF_UNIX, SOCK_STREAM | (flags & O_CLOEXEC), 0);
        if fd < 0 {
            return host(fd);
        }
        if connect(fd, ptr::from_ref(&address).cast(), size_of::<sockaddr_un>() as socklen_t) != 0 {
            let err = errno();
            close(fd);
            return Sys::fail(d::err(err));
        }
        let mut peer: ucred = zeroed();
        let mut peer_len = size_of::<ucred>() as socklen_t;
        if getsockopt(fd, SOL_SOCKET, SO_PEERCRED, ptr::from_mut(&mut peer).cast(), &mut peer_len) != 0
            || peer.uid != getuid()
        {
            close(fd);
            return Sys::fail(d::EACCES_);
        }
        let sent = send(fd, ptr::from_ref(&stream).cast(), size_of::<u8>(), MSG_NOSIGNAL);
        if sent != size_of::<u8>() as isize {
            let err = if sent < 0 { errno() } else { EIO };
            close(fd);
            return Sys::fail(d::err(err));
        }
        if flags & O_NONBLOCK != 0 && fcntl(fd, F_SETFL, O_NONBLOCK) != 0 {
            let err = errno();
            close(fd);
            return Sys::fail(d::err(err));
        }
        host(fd)
    }
}

fn open_haptic(flags: c_int) -> Sys {
    unsafe {
        if cbuf(&*crate::g_exe_path.get()) != c"/usr/libexec/audiomxd" || flags & O_ACCMODE != O_WRONLY {
            return Sys::fail(d::EACCES_);
        }
        let mut address: sockaddr_un = zeroed();
        address.sun_family = AF_UNIX as sa_family_t;
        if snprintf(
            address.sun_path.as_mut_ptr(),
            address.sun_path.len(),
            c"%s/../haptic.sock".as_ptr(),
            path::root().as_ptr(),
        ) >= address.sun_path.len() as c_int
        {
            return Sys::fail(d::ENAMETOOLONG_);
        }
        let fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | (flags & O_CLOEXEC), 0);
        if fd < 0 {
            return host(fd);
        }
        let mut peer: ucred = zeroed();
        let mut peer_len = size_of::<ucred>() as socklen_t;
        let err = if connect(fd, ptr::from_ref(&address).cast(), size_of::<sockaddr_un>() as socklen_t) != 0 {
            errno()
        } else if getsockopt(fd, SOL_SOCKET, SO_PEERCRED, ptr::from_mut(&mut peer).cast(), &mut peer_len) != 0
            || peer.uid != getuid()
        {
            EACCES
        } else {
            0
        };
        if err != 0 {
            close(fd);
            return Sys::fail(d::err(err));
        }
        signal(SIGPIPE, SIG_IGN);
        host(fd)
    }
}

/// The microphone FIFOs beside the root (kernel/bsd.cpp open_microphone): `mic-pcm.fifo` carries 48 kHz stereo S16LE
/// from xnuhost's mic link (ikernel_host/mic_link.rs) and `mic-demand.fifo` the driver's one-byte requests, one per
/// input cycle. xnuhost makes both (0600, its own uid) before ikernel starts; iDroidAudio.driver opens them once, at
/// its Initialize, and publishes the `DigitalMic` input device only when both opened. Guest processes share the host
/// uid, so only the audio server (audiomxd) of an iPhone gets them, read-only PCM and read-write demand, non-blocking.
fn open_microphone(flags: c_int, demand: bool) -> Sys {
    let r = open_microphone_fifo(flags, demand);
    // The driver looks once per boot and only says so in iOS's own log: one line here for each end.
    let exe = unsafe { cbuf(&*crate::g_exe_path.get()) };
    if exe == c"/usr/libexec/audiomxd" {
        let end = if demand { c"demand" } else { c"pcm" };
        let state = if r.err == 0 { c"opened" } else { c"REFUSED: iOS has no microphone" };
        logf!("ikernel: mic: audiomxd: %s %s (errno %d)", end.as_ptr(), state.as_ptr(), r.err as c_int);
    }
    r
}

fn open_microphone_fifo(flags: c_int, demand: bool) -> Sys {
    let mode = if demand { O_RDWR } else { O_RDONLY };
    unsafe {
        if !crate::identity::phone()
            || cbuf(&*crate::g_exe_path.get()) != c"/usr/libexec/audiomxd"
            || flags & O_ACCMODE != mode
            || flags & O_NONBLOCK == 0
        {
            return Sys::fail(d::EACCES_);
        }
        let mut fifo = [0 as c_char; path::kMax];
        let name = if demand { c"mic-demand.fifo" } else { c"mic-pcm.fifo" };
        if snprintf(fifo.as_mut_ptr(), fifo.len(), c"%s/../%s".as_ptr(), path::root().as_ptr(), name.as_ptr())
            >= fifo.len() as c_int
        {
            return Sys::fail(d::ENAMETOOLONG_);
        }
        let fd = open(fifo.as_ptr(), mode | O_NONBLOCK | O_NOFOLLOW | (flags & O_CLOEXEC));
        if fd < 0 {
            // No FIFO: xnuhost's mic link is off (ONEIOS_IKERNEL_MIC=0) or failed. The driver then publishes no input.
            return host(fd);
        }
        let mut st = zeroed::<libc::stat>();
        if fstat(fd, &mut st) != 0
            || st.st_mode & S_IFMT != S_IFIFO
            || st.st_uid != getuid()
            || st.st_mode & 0o7777 != 0o600
            || st.st_nlink != 1
        {
            close(fd);
            return Sys::fail(d::EACCES_);
        }
        host(fd)
    }
}

unsafe fn do_open(dirfd: i64, p: u64, dflags: c_int, mode: c_int) -> Sys {
    let mut host_path = [0; path::kMax];
    let follow = dflags & (d::O_NOFOLLOW_ | d::O_SYMLINK_) == 0;
    let e = unsafe { at_path(dirfd, p, follow, &mut host_path) };
    if e != 0 {
        return Sys::fail(e);
    }
    let host_path = cbuf(&host_path);
    let mut lflags = d::open_flags_to_linux_at(dflags, Some(host_path));
    if (lflags & O_ACCMODE != O_RDONLY || lflags & (O_CREAT | O_TRUNC | O_APPEND) != 0)
        && d::is_macos_sealed_host_path(host_path)
    {
        return Sys::fail(d::EROFS_);
    }
    unsafe {
        let exe = cbuf(&*crate::g_exe_path.get());
        if lflags & O_TRUNC != 0 && log::is_log_file(-1, Some(host_path)) {
            logf!(
                "ikernel: pid %d (%s) opens the kernel log with O_TRUNC (%s): not truncated",
                proc::self_pid(),
                exe.as_ptr(),
                host_path.as_ptr()
            );
            lflags &= !O_TRUNC;
        }
        let want = mode as u32 & 0o7777;
        let narrow = lflags & O_CREAT != 0 && want & 0o600 != 0o600;
        let creating = lflags & O_CREAT != 0 && access(host_path.as_ptr(), F_OK) != 0;
        let mut image = [0; path::kMax];
        if disk_node(host_path, &mut false, &mut 0, Some(&mut image)) {
            let image = cbuf(&image);
            let fd = open(image.as_ptr(), (lflags & O_ACCMODE) | O_CLOEXEC);
            ilog!(kPath, "open %s (disk image %s) -> %d", host_path.as_ptr(), image.as_ptr(), fd);
            return if fd < 0 && errno() == ENOENT { Sys::fail(d::ENXIO_) } else { host(fd) };
        }
        match host_path.to_bytes() {
            b"/dev/idroid-quick-actions" => {
                if exe != c"/usr/libexec/idroid-installd" || lflags & O_ACCMODE != O_RDONLY {
                    return Sys::fail(d::EACCES_);
                }
                let mut fifo = [0 as c_char; path::kMax];
                if snprintf(fifo.as_mut_ptr(), fifo.len(), c"%s/../quick-actions.fifo".as_ptr(), path::root().as_ptr())
                    >= fifo.len() as c_int
                {
                    return Sys::fail(d::ENAMETOOLONG_);
                }
                if mkfifo(fifo.as_ptr(), 0o600) != 0 && errno() != EEXIST {
                    return Sys::fail(d::err(errno()));
                }
                let mut st = zeroed::<libc::stat>();
                if lstat(fifo.as_ptr(), &mut st) != 0
                    || st.st_mode & S_IFMT != S_IFIFO
                    || st.st_uid != getuid()
                    || st.st_mode & 0o077 != 0
                {
                    return Sys::fail(d::EACCES_);
                }
                return host(open(fifo.as_ptr(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | (lflags & O_NONBLOCK)));
            }
            b"/dev/idroid-mic-pcm" => return open_microphone(dflags, false),
            b"/dev/idroid-mic-demand" => return open_microphone(dflags, true),
            b"/dev/idroid-camera-stream" => return open_camera(lflags, 5),
            b"/dev/idroid-camera-front-stream" => return open_camera(lflags, 7),
            b"/dev/idroid-haptic" => return open_haptic(lflags),
            b"/dev/idroid-mic-pcm" => return open_microphone(lflags, false),
            b"/dev/idroid-mic-demand" => return open_microphone(lflags, true),
            b"/dev/btwake" if crate::bt::is_available() => return crate::bt::open_wake(lflags),
            b"/dev/cu.bluetooth" | b"/dev/uart.bluetooth" | b"/dev/bt-hci" if crate::bt::is_available() => {
                return crate::bt::open_device(lflags)
            }
            b"/dev/cu.gps" | b"/dev/uart.gps" | b"/dev/tty.gps" | b"/dev/gnss" if crate::gnss::is_available() => {
                return crate::gnss::open_device(host_path, lflags)
            }
            b"/dev/baseband" | b"/dev/qmux1" | b"/dev/qmux2" if crate::baseband::is_available() => {
                return crate::baseband::handle_device_open(host_path, lflags)
            }
            b"/dev/fsevents" => return host(open(c"/dev/null".as_ptr(), O_RDONLY | (lflags & O_CLOEXEC))),
            _ => {}
        }
        if host_path == hostlink::kAudioDevice {
            if exe != c"/usr/libexec/audiomxd" {
                return Sys::fail(d::EPERM_);
            }
            return host(hostlink::audio_open(lflags & O_CLOEXEC != 0));
        }
        if host_path == hostlink::kVolumeDevice {
            return host(hostlink::volume_open(lflags & O_CLOEXEC != 0));
        }
        if host_path == crate::torch::kDevice {
            return host(crate::torch::open_device(
                lflags & O_ACCMODE,
                lflags & O_CLOEXEC != 0,
                lflags & O_NONBLOCK != 0,
            ));
        }
        let fd = open(host_path.as_ptr(), lflags, if narrow { want | 0o600 } else { want });
        if fd >= 0 {
            bsd_fs::revision::opened(fd, host_path, lflags);
        }
        if fd >= 0 && narrow {
            d::set_guest_mode(None, fd, want, true);
        }
        if fd >= 0 && creating {
            let cred = &*proc::cred();
            d::set_owner(Some(host_path), fd, cred.euid, cred.egid, true, true);
        }
        ilog!(kPath, "open %s -> %d", host_path.as_ptr(), fd);
        host(fd)
    }
}

unsafe fn do_stat(host_path: &CStr, follow: bool, out: u64) -> Sys {
    unsafe {
        let mut st = zeroed::<libc::stat>();
        let r = if follow { stat(host_path.as_ptr(), &mut st) } else { lstat(host_path.as_ptr(), &mut st) };
        let mut raw = false;
        let mut rdev = 0;
        if r != 0 && errno() == ENOENT && disk_node(host_path, &mut raw, &mut rdev, None) {
            disk_stat(&mut st, raw, rdev);
            let out = &mut *gp::<d::stat64_>(out);
            d::stat_from_linux(&st, out);
            out.rdev = rdev as i32;
            return Sys::ok(0);
        }
        if r != 0 && errno() == ENOENT && crate::bt::is_available() && crate::bt::stat_device(host_path, &mut st) {
            d::stat_from_linux(&st, &mut *gp(out));
            return Sys::ok(0);
        }
        if r != 0 && errno() == ENOENT && crate::gnss::is_available() && crate::gnss::stat_device(host_path, &mut st) {
            d::stat_from_linux(&st, &mut *gp(out));
            return Sys::ok(0);
        }
        if r != 0
            && errno() == ENOENT
            && crate::baseband::is_available()
            && crate::baseband::stat_device(host_path, &mut st)
        {
            d::stat_from_linux(&st, &mut *gp(out));
            return Sys::ok(0);
        }
        if r != 0 && errno() == ENOENT && host_path == crate::torch::kDevice {
            st.st_mode = S_IFCHR | 0o666;
            st.st_nlink = 1;
            st.st_ino = 0x3fe;
            st.st_rdev = 0x0f01;
            st.st_blksize = 4096;
            d::stat_from_linux(&st, &mut *gp(out));
            return Sys::ok(0);
        }
        if r != 0 {
            return Sys::fail(d::err(errno()));
        }
        let out = &mut *gp::<d::stat64_>(out);
        d::apply_guest_mode(&mut st, Some(host_path), -1, follow, true, true);
        d::stat_from_linux(&st, out);
        out.flags = d::get_guest_flags(Some(host_path), -1, follow);
        let dev = bsd_fs::volume_dev(host_path);
        if dev >= 0 {
            out.dev = dev;
        }
        Sys::ok(0)
    }
}

fn linux_prot(p: u64) -> c_int {
    (p & 7) as c_int
}

fn do_mmap(a: &[u64]) -> Sys {
    let mut addr = a[0];
    let len = vm::round_up(a[1]);
    let prot = linux_prot(a[2]);
    let flags = a[3] as c_int;
    let fd = a[4] as c_int;
    let off = a[5] as i64;
    if len == 0 {
        return Sys::fail(d::EINVAL_);
    }
    let anon = flags & d::MAP_ANON_ != 0;
    let fixed = flags & d::MAP_FIXED_ != 0;
    if fixed {
        if addr & (vm::kPage - 1) != 0 || !vm::range_in_guest(addr, len) {
            return Sys::fail(d::EINVAL_);
        }
        vm::note_ro_cache_write(addr, len);
    } else if addr == 0 || !vm::claim_if_free(addr, len) {
        addr = if anon && vm::is_heap_tag(fd as u32 >> 24) {
            vm::allocate_heap(len)
        } else {
            vm::allocate(len, if addr != 0 { addr } else { vm::kAllocHint }, vm::kPage)
        };
        if addr == 0 {
            return Sys::fail(d::ENOMEM_);
        }
    }
    // JavaScriptCore remaps MAP_JIT pages into a writable alias.
    let shared = flags & d::MAP_SHARED_ != 0 || anon && flags & d::MAP_JIT_ != 0;
    let mut lflags = MAP_FIXED | if shared { MAP_SHARED } else { MAP_PRIVATE };
    if anon {
        lflags |= MAP_ANONYMOUS;
    }
    if flags & d::MAP_NORESERVE_ != 0 {
        lflags |= MAP_NORESERVE;
    }
    memobj::on_unmap(addr, len);
    // Rewrite TPIDRRO reads in dylibs mapped by dyld, scanning only the file's own bytes.
    let code = !anon && flags & d::MAP_SHARED_ == 0 && prot & PROT_EXEC != 0;
    unsafe {
        let r = mmap(
            gp(addr),
            len as usize,
            if code { prot | PROT_WRITE } else { prot },
            lflags,
            if anon { -1 } else { fd },
            if anon { 0 } else { off },
        );
        if r == MAP_FAILED {
            let e = errno();
            if !fixed {
                vm::release(addr, len);
            }
            return Sys::fail(d::err(e));
        }
        // The file's bytes from `off` on, for a private mapping of a regular file.
        let mut in_file = 0;
        if !anon && !shared && off >= 0 {
            let mut st = zeroed::<libc::stat>();
            if fstat(fd, &mut st) == 0 && st.st_mode & S_IFMT == S_IFREG && st.st_size > off {
                in_file = (st.st_size - off) as u64;
            }
        }
        if code {
            if in_file != 0 {
                let bytes = in_file.min(len) & !3;
                loader::rewrite_tpidrro(addr, bytes);
                if prot == (PROT_READ | PROT_EXEC) {
                    crate::isa_compat::note_image(addr, bytes);
                }
            }
            mprotect(r, len as usize, prot);
        }
        // searchd reads its index files to the end of the page they end in.
        if let Some((lo, hi)) = vm::private_file_tail(in_file, len, vm::host_page()) {
            let zero = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED;
            if mmap(gp(addr + lo), (hi - lo) as usize, prot, zero, -1, 0) == MAP_FAILED {
                let e = errno();
                vm::release(addr, len);
                return Sys::fail(d::err(e));
            }
        }
    }
    if fixed {
        vm::mark(addr, len, true);
    }
    ilog!(kVm, "mmap %#llx+%#llx prot %d flags %#x fd %d off %#llx", addr, len, prot, flags, fd, off as u64);
    Sys::ok(addr)
}

#[cfg(target_env = "gnu")]
type RlimitResource = __rlimit_resource_t;
#[cfg(not(target_env = "gnu"))]
type RlimitResource = c_int;

const _: () = assert!(size_of::<rlimit>() == 16);

/// Darwin's resource number, whose bit 12 is _RLIMIT_POSIX_FLAG: the rest is one of RLIM_NLIMITS.
fn rlimit_resource(r: u64) -> Option<RlimitResource> {
    Some(match r as u32 & !0x1000 {
        0 => RLIMIT_CPU,
        1 => RLIMIT_FSIZE,
        2 => RLIMIT_DATA,
        3 => RLIMIT_STACK,
        4 => RLIMIT_CORE,
        5 => RLIMIT_AS,
        6 => RLIMIT_MEMLOCK,
        7 => RLIMIT_NPROC,
        8 => RLIMIT_NOFILE,
        _ => return None,
    })
}

/// No limit is RLIM_INFINITY on both sides, which Darwin spells INT64_MAX and Linux ~0. A
/// guest must read Darwin's value: V8 checks that RLIMIT_DATA's is not -1 (iDroid #3328).
const DARWIN_RLIM_INFINITY: u64 = i64::MAX as u64;

/// A Darwin limit as the host's: Darwin's infinity, and anything above it, is unlimited. The stack's stays finite
/// (INT64_MAX, no limit in practice): Linux gives every program started under an unlimited stack the legacy bottom-up
/// mmap layout, so each guest process's host mappings would move.
fn rlimit_to_host(r: RlimitResource, v: u64) -> u64 {
    if r == RLIMIT_STACK {
        v.min(DARWIN_RLIM_INFINITY)
    } else if v >= DARWIN_RLIM_INFINITY {
        libc::RLIM_INFINITY
    } else {
        v
    }
}

/// A host limit as Darwin's: the host's infinity is Darwin's INT64_MAX.
fn rlimit_to_darwin(v: u64) -> u64 {
    v.min(DARWIN_RLIM_INFINITY)
}

/// XNU's dosetrlimit checks: the soft limit may not exceed the hard one, and only the superuser may raise the hard
/// one, or the soft one above it. 0 or a Darwin errno.
fn check_set_rlimit(new: &rlimit, old_max: u64, superuser: bool) -> c_int {
    if new.rlim_cur > new.rlim_max {
        d::EINVAL_
    } else if new.rlim_max > old_max && !superuser {
        d::EPERM_
    } else {
        0
    }
}

unsafe fn do_rlimit(n: c_int, a: &[u64]) -> Sys {
    static NOFILE_CUR: AtomicU64 = AtomicU64::new(u64::MAX);
    static NOFILE_MAX: AtomicU64 = AtomicU64::new(u64::MAX);
    let Some(r) = rlimit_resource(a[0]) else {
        return Sys::fail(d::EINVAL_);
    };
    unsafe {
        if n == B_setrlimit {
            let mut rl = ptr::read_unaligned(gp::<rlimit>(a[1]));
            let mut old = zeroed::<rlimit>();
            let shown = NOFILE_MAX.load(Ordering::Relaxed);
            if r == RLIMIT_NOFILE && shown != u64::MAX {
                old.rlim_max = shown;
            } else if getrlimit(r, &mut old) != 0 {
                return Sys::fail(d::err(errno()));
            }
            let asked = rlimit { rlim_cur: rlimit_to_darwin(rl.rlim_cur), rlim_max: rlimit_to_darwin(rl.rlim_max) };
            let e = check_set_rlimit(&asked, rlimit_to_darwin(old.rlim_max), proc::cred_copy().euid == 0);
            if e != 0 {
                return Sys::fail(e);
            }
            // Keep the host's RLIMIT_NOFILE intact: ikernel places internal descriptors (log,
            // inert control sockets, fileports) at high numbers (>= 900, 2000+), and lowering
            // the hard limit in an unprivileged process would permanently break them.
            if r == RLIMIT_NOFILE {
                // Kept as the guest gave them, so they read back unchanged.
                NOFILE_CUR.store(rl.rlim_cur, Ordering::Relaxed);
                NOFILE_MAX.store(rl.rlim_max, Ordering::Relaxed);
            } else {
                rl.rlim_cur = rlimit_to_host(r, rl.rlim_cur);
                rl.rlim_max = rlimit_to_host(r, rl.rlim_max);
                setrlimit(r, &rl); // best effort
            }
            return Sys::ok(0);
        }
        let mut rl = zeroed::<rlimit>();
        let cur = NOFILE_CUR.load(Ordering::Relaxed);
        if r == RLIMIT_NOFILE && cur != u64::MAX {
            rl.rlim_cur = cur;
            rl.rlim_max = NOFILE_MAX.load(Ordering::Relaxed);
        } else if getrlimit(r, &mut rl) != 0 {
            return Sys::fail(d::err(errno()));
        } else {
            rl.rlim_cur = rlimit_to_darwin(rl.rlim_cur);
            rl.rlim_max = rlimit_to_darwin(rl.rlim_max);
        }
        ptr::write_unaligned(gp(a[1]), rl);
    }
    Sys::ok(0)
}

fn fcntl_flags_from_linux(l: c_int) -> c_int {
    let mut r = l & 3;
    if l & O_NONBLOCK != 0 {
        r |= d::O_NONBLOCK_;
    }
    if l & O_APPEND != 0 {
        r |= d::O_APPEND_;
    }
    r
}

fn duplicated(from: c_int, to: c_int, clofork: bool) -> Sys {
    if to >= 0 {
        kevent::socket_duplicated(from, to);
        bsd_fs::revision::duplicated(from, to);
        bsd_net::necp_duplicated(from, to, clofork);
        fsevents::fd_duplicated(from, to);
    }
    host(to)
}

/// pipe(2)'s, not a named pipe's.
fn is_anonymous_pipe(fd: c_int) -> bool {
    const PIPEFS_MAGIC: i64 = 0x5049_5045;
    // SAFETY: a plain fstatfs into a local.
    unsafe {
        let mut fs = zeroed::<libc::statfs>();
        fstatfs(fd, &mut fs) == 0 && fs.f_type as i64 == PIPEFS_MAGIC
    }
}

/// Whether fd, whose fstat is st, is a socket or an anonymous pipe: a descriptor with no file behind it.
pub(crate) fn is_pipe_or_socket(fd: c_int, st: &libc::stat) -> bool {
    match st.st_mode & S_IFMT {
        S_IFSOCK => true,
        S_IFIFO => is_anonymous_pipe(fd),
        _ => false,
    }
}

unsafe fn do_fcntl(a: &[u64]) -> Sys {
    let fd = a[0] as c_int;
    let cmd = a[1] as c_int;
    let arg = a[2];
    unsafe {
        match cmd {
            0 => duplicated(fd, fcntl(fd, F_DUPFD, arg as c_int), false),
            67 => duplicated(fd, fcntl(fd, F_DUPFD_CLOEXEC, arg as c_int), false),
            1 => {
                let flags = fcntl(fd, F_GETFD);
                if flags < 0 {
                    host(flags)
                } else {
                    Sys::ok((flags | bsd_net::necp_clofork(fd, -1)) as u64)
                }
            }
            2 => {
                let r = fcntl(fd, F_SETFD, arg as c_int);
                if r == 0 {
                    bsd_net::necp_clofork(fd, (arg & 2) as c_int);
                }
                host(r)
            }
            3 => {
                let r = fcntl(fd, F_GETFL);
                if r < 0 {
                    host(r)
                } else {
                    Sys::ok(fcntl_flags_from_linux(r) as u64)
                }
            }
            4 => {
                let cur = fcntl(fd, F_GETFL);
                if cur < 0 {
                    return host(cur);
                }
                let mut next = d::open_flags_to_linux(arg as c_int) & (O_NONBLOCK | O_APPEND);
                // Keep Linux packet mode on pipes.
                if cur & O_DIRECT != 0 {
                    let mut st = zeroed::<libc::stat>();
                    if fstat(fd, &mut st) == 0 && st.st_mode & S_IFMT == S_IFIFO {
                        next |= O_DIRECT;
                    }
                }
                host(fcntl(fd, F_SETFL, next))
            }
            50 | 102 => {
                let mut guest = [0; path::kMax];
                if !fd_guest_path(fd, &mut guest) {
                    return Sys::fail(d::EBADF_);
                }
                let len = cbuf(&guest).to_bytes().len().min(1023);
                ptr::copy_nonoverlapping(guest.as_ptr(), gp::<u8>(arg), len);
                gp::<u8>(arg).add(len).write(0);
                Sys::ok(0)
            }
            // F_NOCACHE, F_RDADVISE, F_RDAHEAD, F_FULLFSYNC, F_BARRIERFSYNC and
            // F_SPECULATIVE_READ: hints about a file's own reading and writing, accepted and not
            // acted on. XNU answers EBADF for a descriptor that is closed, a pipe or a socket,
            // and EINVAL for the two read-ahead ranges of a directory.
            48 | 44 | 45 | 51 | 85 | 101 => {
                let mut st = zeroed::<libc::stat>();
                if fstat(fd, &mut st) != 0 || is_pipe_or_socket(fd, &st) {
                    Sys::fail(d::EBADF_)
                } else if matches!(cmd, 44 | 101) && st.st_mode & S_IFMT == S_IFDIR {
                    Sys::fail(d::EINVAL_)
                } else {
                    Sys::ok(0)
                }
            }
            95 | 96 | 64 | 53 | 54 => Sys::ok(0),
            59 | 61 | 97 | 98 | 83 | 104 => {
                if cmd == 97 && arg != 0 {
                    let mut st = zeroed::<libc::stat>();
                    if fstat(fd, &mut st) == 0 {
                        ptr::write_unaligned(gp(arg), st.st_size);
                    }
                }
                Sys::ok(0)
            }
            7..=10 | 90..=93 => bsd_lock::do_fcntl_lock(fd, cmd, arg),
            63 => Sys::ok(4),
            _ => {
                ilog!(kMissing, "fcntl cmd %d", cmd);
                Sys::fail(d::EINVAL_)
            }
        }
    }
}

unsafe fn do_getdirentries64(a: &[u64]) -> Sys {
    let mut base = 0i64;
    let mut err = 0;
    let mut empty = [];
    let out =
        if a[2] == 0 { &mut empty[..] } else { unsafe { core::slice::from_raw_parts_mut(gp(a[1]), a[2] as usize) } };
    let n = crate::bsd_fd::getdirentries64(a[0] as c_int, out, (a[3] != 0).then_some(&mut base), &mut err);
    if n < 0 {
        return Sys::fail(err);
    }
    if a[3] != 0 {
        unsafe { ptr::write_unaligned(gp(a[3]), base) };
    }
    Sys::ok(n as u64)
}

unsafe fn do_fstat(fd: c_int, out: u64) -> Sys {
    unsafe {
        let mut st = zeroed::<libc::stat>();
        if fstat(fd, &mut st) != 0 {
            return Sys::fail(d::err(errno()));
        }
        let mut hp_buf = [0; path::kMax];
        let file_type = st.st_mode & S_IFMT;
        let hp = if matches!(file_type, S_IFREG | S_IFDIR | S_IFLNK) {
            let mut name = [0; 64];
            snprintf(name.as_mut_ptr(), name.len(), c"/proc/self/fd/%d".as_ptr(), fd);
            (readlink(name.as_ptr(), hp_buf.as_mut_ptr().cast(), hp_buf.len() - 1) > 0).then(|| cbuf(&hp_buf))
        } else {
            None
        };
        let out = &mut *gp::<d::stat64_>(out);
        let mut rdev = 0;
        if file_type == S_IFREG && hp.is_some_and(|hp| host_path_is_disk(hp, Some(&mut rdev))) {
            disk_stat(&mut st, true, rdev);
            d::stat_from_linux(&st, out);
            out.rdev = rdev as i32;
            return Sys::ok(0);
        }
        d::apply_guest_mode(&mut st, hp, fd, true, true, true);
        d::stat_from_linux(&st, out);
        out.flags = d::get_guest_flags(hp, fd, true);
        if matches!(st.st_mode & S_IFMT, S_IFREG | S_IFDIR) {
            let dev = hp.map_or_else(|| bsd_fs::volume_dev_fd(fd), bsd_fs::volume_dev);
            if dev >= 0 {
                out.dev = dev;
            }
        }
        Sys::ok(0)
    }
}

#[repr(C)]
#[derive(Default)]
struct DarwinTermios {
    iflag: u64,
    oflag: u64,
    cflag: u64,
    lflag: u64,
    cc: [u8; 20],
    pad: [u8; 4],
    ispeed: u64,
    ospeed: u64,
}

const _: () = assert!(size_of::<DarwinTermios>() == 72);

const kTermIflags: &[(u64, tcflag_t)] = &[
    (0x00000001, IGNBRK),
    (0x00000002, BRKINT),
    (0x00000004, IGNPAR),
    (0x00000008, PARMRK),
    (0x00000010, INPCK),
    (0x00000020, ISTRIP),
    (0x00000040, INLCR),
    (0x00000080, IGNCR),
    (0x00000100, ICRNL),
    (0x00000200, IXON),
    (0x00000400, IXOFF),
    (0x00000800, IXANY),
    (0x00002000, IMAXBEL),
    (0x00004000, IUTF8),
];

const kTermOflags: &[(u64, tcflag_t)] =
    &[(0x00000001, OPOST), (0x00000002, ONLCR), (0x00000004, XTABS), (0x00000020, ONOCR), (0x00000040, ONLRET)];

const kTermCflags: &[(u64, tcflag_t)] = &[
    (0x00000400, CSTOPB),
    (0x00000800, CREAD),
    (0x00001000, PARENB),
    (0x00002000, PARODD),
    (0x00004000, HUPCL),
    (0x00008000, CLOCAL),
    (0x00030000, CRTSCTS),
];

const kTermLflags: &[(u64, tcflag_t)] = &[
    (0x00000001, ECHOKE),
    (0x00000002, ECHOE),
    (0x00000004, ECHOK),
    (0x00000008, ECHO),
    (0x00000010, ECHONL),
    (0x00000020, ECHOPRT),
    (0x00000040, ECHOCTL),
    (0x00000080, ISIG),
    (0x00000100, ICANON),
    (0x00000400, IEXTEN),
    (0x00000800, EXTPROC),
    (0x00400000, TOSTOP),
    (0x00800000, FLUSHO),
    (0x20000000, PENDIN),
    (0x80000000, NOFLSH),
];

const kTermCc: &[(usize, usize, bool)] = &[
    (0, VEOF, false),
    (1, VEOL, false),
    (2, VEOL2, false),
    (3, VERASE, false),
    (4, VWERASE, false),
    (5, VKILL, false),
    (6, VREPRINT, false),
    (8, VINTR, false),
    (9, VQUIT, false),
    (10, VSUSP, false),
    (12, VSTART, false),
    (13, VSTOP, false),
    (14, VLNEXT, false),
    (15, VDISCARD, false),
    (16, VMIN, true),
    (17, VTIME, true),
];

const kTermBauds: &[(speed_t, u64)] = &[
    (B0, 0),
    (B50, 50),
    (B75, 75),
    (B110, 110),
    (B134, 134),
    (B150, 150),
    (B200, 200),
    (B300, 300),
    (B600, 600),
    (B1200, 1200),
    (B1800, 1800),
    (B2400, 2400),
    (B4800, 4800),
    (B9600, 9600),
    (B19200, 19200),
    (B38400, 38400),
    (B57600, 57600),
    (B115200, 115200),
    (B230400, 230400),
];

fn baud_to_darwin(b: speed_t) -> u64 {
    kTermBauds.iter().find(|&&(linux, _)| linux == b).map_or(38400, |&(_, rate)| rate)
}

fn baud_to_linux(rate: u64) -> speed_t {
    kTermBauds.iter().find(|&&(_, darwin)| darwin == rate).map_or(B38400, |&(linux, _)| linux)
}

fn flags_to_darwin(flags: tcflag_t, map: &[(u64, tcflag_t)], all: bool) -> u64 {
    map.iter()
        .filter(|&&(_, linux)| if all { flags & linux == linux } else { flags & linux != 0 })
        .fold(0, |result, &(darwin, _)| result | darwin)
}

fn flags_to_linux(flags: u64, prev: tcflag_t, map: &[(u64, tcflag_t)]) -> tcflag_t {
    let mask = map.iter().fold(0, |mask, &(_, linux)| mask | linux);
    map.iter().filter(|&&(darwin, _)| flags & darwin != 0).fold(prev & !mask, |result, &(_, linux)| result | linux)
}

fn termios_to_darwin(lt: &termios2) -> DarwinTermios {
    let size = match lt.c_cflag & CSIZE {
        CS5 => 0,
        CS6 => 0x100,
        CS7 => 0x200,
        _ => 0x300,
    };
    let output = lt.c_cflag & CBAUD;
    let input = (lt.c_cflag & CIBAUD) >> IBSHIFT;
    let mut dt = DarwinTermios {
        iflag: flags_to_darwin(lt.c_iflag, kTermIflags, false),
        oflag: flags_to_darwin(lt.c_oflag, kTermOflags, true),
        cflag: size | flags_to_darwin(lt.c_cflag, kTermCflags, false),
        lflag: flags_to_darwin(lt.c_lflag, kTermLflags, false),
        cc: [0xff; 20],
        pad: [0; 4],
        ispeed: baud_to_darwin(if input == B0 { output } else { input }),
        ospeed: baud_to_darwin(output),
    };
    for &(darwin, linux, raw) in kTermCc {
        let v = lt.c_cc[linux];
        dt.cc[darwin] = if !raw && v == 0 { 0xff } else { v };
    }
    dt
}

fn termios_to_linux(dt: &DarwinTermios, lt: &mut termios2) {
    let size = match dt.cflag & 0x300 {
        0x000 => CS5,
        0x100 => CS6,
        0x200 => CS7,
        _ => CS8,
    };
    lt.c_iflag = flags_to_linux(dt.iflag, lt.c_iflag, kTermIflags);
    lt.c_oflag = flags_to_linux(dt.oflag, lt.c_oflag, kTermOflags);
    lt.c_cflag = size | flags_to_linux(dt.cflag, lt.c_cflag & !CSIZE, kTermCflags);
    lt.c_lflag = flags_to_linux(dt.lflag, lt.c_lflag, kTermLflags);
    for &(darwin, linux, raw) in kTermCc {
        let v = dt.cc[darwin];
        lt.c_cc[linux] = if !raw && v == 0xff { 0 } else { v };
    }
    let input = baud_to_linux(dt.ispeed);
    let output = baud_to_linux(dt.ospeed);
    lt.c_cflag = (lt.c_cflag & !(CIBAUD | CBAUD)) | (input << IBSHIFT) | output;
    lt.c_ispeed = baud_to_darwin(if input == B0 { output } else { input }) as speed_t;
    lt.c_ospeed = baud_to_darwin(output) as speed_t;
}

unsafe fn do_ioctl_termios(fd: c_int, req: u32, arg: u64) -> Sys {
    if arg == 0 || !vm::range_in_guest(arg, size_of::<DarwinTermios>() as u64) {
        return Sys::fail(d::EFAULT_);
    }
    unsafe {
        // The kernel stores independent input/output rates. Older libc termios accessors collapse the two.
        let mut lt = zeroed::<termios2>();
        if ioctl(fd, TCGETS2, &mut lt) != 0 {
            return Sys::fail(d::err(errno()));
        }
        if req == 0x40487413 {
            ptr::write_unaligned(gp(arg), termios_to_darwin(&lt));
            return Sys::ok(0);
        }
        termios_to_linux(&ptr::read_unaligned(gp(arg)), &mut lt);
        let linux_req = match req {
            0x80487415 => TCSETSW2,
            0x80487416 => TCSETSF2,
            _ => TCSETS2,
        };
        host(ioctl(fd, linux_req, &lt))
    }
}

unsafe fn do_ioctl(a: &[u64]) -> Sys {
    let req = a[1] as u32;
    let fd = a[0] as c_int;
    let arg = a[2];
    if let Some(res) = crate::bt::ioctl(fd, req, arg) {
        return res;
    }
    if let Some(res) = crate::gnss::ioctl(fd, req, arg) {
        return res;
    }
    unsafe {
        match req {
            0x40487413 | 0x80487414 | 0x80487415 | 0x80487416 => return do_ioctl_termios(fd, req, arg),
            0x40087468 => return host(ioctl(fd, 0x5413, gp::<c_void>(arg))),
            0x80087467 => return host(ioctl(fd, 0x5414, gp::<c_void>(arg))),
            0x20007454 => {
                // TIOCPTYGRANT: a pty master's alone, the only descriptor that answers TIOCGPTN.
                // The host's refusal varies, so anything else open is ENOTTY.
                let mut ptn = 0u32;
                if ioctl(fd, 0x80045430u32 as _, &mut ptn as *mut u32) == 0 {
                    return Sys::ok(0);
                }
                return Sys::fail(if fcntl(fd, F_GETFD) < 0 { d::EBADF_ } else { d::ENOTTY_ });
            }
            0x20007452 => {
                let mut unlock = 0;
                return host(ioctl(fd, 0x40045431, &mut unlock as *mut c_int));
            }
            0x40807453 => {
                let mut ptn = 0u32;
                if ioctl(fd, 0x80045430u32 as _, &mut ptn as *mut u32) != 0 {
                    return Sys::fail(d::err(errno()));
                }
                let mut pty = [0 as c_char; 128];
                snprintf(pty.as_mut_ptr(), pty.len(), c"/dev/pts/%u".as_ptr(), ptn);
                if arg != 0 {
                    ptr::copy_nonoverlapping(pty.as_ptr(), gp(arg), pty.len());
                }
                return Sys::ok(0);
            }
            0x20007461 => return host(ioctl(fd, 0x540e, 0)),
            0x40047477 => {
                if arg == 0 {
                    return Sys::fail(d::EFAULT_);
                }
                let mut hpgrp = 0;
                if ioctl(fd, 0x540f, &mut hpgrp as *mut pid_t) != 0 {
                    return Sys::fail(d::err(errno()));
                }
                ptr::write_unaligned(gp(arg), proc::guest_pgid_of_host(hpgrp));
                return Sys::ok(0);
            }
            0x80047476 => {
                if arg == 0 {
                    return Sys::fail(d::EFAULT_);
                }
                let gpgrp = ptr::read_unaligned(gp::<i32>(arg));
                if gpgrp <= 0 {
                    return Sys::fail(d::EINVAL_);
                }
                let hpgrp = proc::host_pgid_of_guest(gpgrp);
                if hpgrp <= 0 {
                    return Sys::fail(d::EPERM_);
                }
                return host(ioctl(fd, 0x5410, &hpgrp as *const pid_t));
            }
            _ => {}
        }
        let mut net_res = Sys::default();
        if bsd_if::net_ioctl(fd, req, arg, &mut net_res) {
            return net_res;
        }
        match req {
            0x800c6502 => return Sys::ok(0), // SIOCSKEVFILT
            0xc0644e03 => {
                if arg != 0 {
                    // struct ctl_info { u32 ctl_id; char ctl_name[96]; }
                    let name = core::slice::from_raw_parts(gp::<u8>(arg + 4), 96);
                    let nul = name.iter().position(|&b| b == 0).unwrap_or(96);
                    if &name[..nul] == crate::bt::kCtlUartName && crate::bt::is_available() {
                        ptr::write_unaligned(gp(arg), crate::bt::kCtlUartId);
                    } else if &name[..nul] == crate::bt::kCtlSkName {
                        if crate::bt::is_available() {
                            ptr::write_unaligned(gp(arg), crate::bt::kCtlSkId);
                        } else {
                            return Sys::fail(d::ENOENT_);
                        }
                    } else {
                        ptr::write_unaligned(gp(arg), 1u32);
                    }
                }
                return Sys::ok(0);
            }
            0x80187301 => {
                if arg == 0 {
                    return Sys::fail(d::EFAULT_);
                }
                let out_fd = ptr::read_unaligned(gp::<u64>(arg + 16));
                if out_fd == 0 {
                    return Sys::fail(d::EINVAL_);
                }
                let mut pfd = [0; 2];
                if pipe2(pfd.as_mut_ptr(), O_CLOEXEC) != 0 {
                    return Sys::fail(d::err(errno()));
                }
                // Keep the write endpoint open so guest readers block idle.
                use core::sync::atomic::{AtomicI32, Ordering::Relaxed};
                static FSEVENTS_WR: [AtomicI32; 8] = [const { AtomicI32::new(-1) }; 8];
                for writer in &FSEVENTS_WR {
                    if writer.compare_exchange(-1, pfd[1], Relaxed, Relaxed).is_ok() {
                        break;
                    }
                }
                ptr::write_unaligned(gp(out_fd), pfd[0]);
                fsevents::note(pfd[0]);
                return Sys::ok(0);
            }
            fsevents::kGetCurrentId => {
                let e = fsevents::current_id(fd, arg);
                return if e != 0 { Sys::fail(e) } else { Sys::ok(0) };
            }
            0x8004667e => {
                let on = ptr::read_unaligned(gp::<i32>(arg));
                let fl = fcntl(fd, F_GETFL);
                if fl < 0 {
                    return Sys::fail(d::err(errno()));
                }
                return host(fcntl(fd, F_SETFL, if on != 0 { fl | O_NONBLOCK } else { fl & !O_NONBLOCK }));
            }
            0x4004667f => return host(ioctl(fd, 0x541b, gp::<c_void>(arg))),
            0x20006601 => return host(fcntl(fd, F_SETFD, FD_CLOEXEC)),
            0x20006602 => return host(fcntl(fd, F_SETFD, 0)),
            0x40046501 => {
                if arg != 0 {
                    ptr::write_unaligned(gp(arg), 0u32);
                }
                return Sys::ok(0);
            }
            _ => {}
        }
        let mut img = zeroed::<libc::stat>();
        if req & 0xff00 == u32::from(b'd') << 8 && fd_is_disk(fd, &mut img, None) {
            const BLOCK: u32 = 4096;
            match req {
                0x40046418 | 0x4004644d => ptr::write_unaligned(gp(arg), BLOCK),
                0x40086419 => ptr::write_unaligned(gp(arg), img.st_size as u64 / u64::from(BLOCK)),
                0x20006416 => return host(fsync(fd)),
                0x4004644c => ptr::write_unaligned(gp(arg), 0x10u32),
                0x4004644f => ptr::write_unaligned(gp(arg), 1u32),
                0x8010641f => {
                    let extents = ptr::read_unaligned(gp::<u64>(arg));
                    let count = ptr::read_unaligned(gp::<u32>(arg + 8));
                    for k in 0..u64::from(count) {
                        let [offset, len] = ptr::read_unaligned(gp::<[u64; 2]>(extents + 16 * k));
                        if fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, offset as i64, len as i64) != 0 {
                            return Sys::fail(d::err(errno()));
                        }
                    }
                }
                _ => {
                    ilog!(kMissing, "ioctl %#llx", a[1]);
                    return Sys::fail(d::ENOTTY_);
                }
            }
            return Sys::ok(0);
        }
        // A closed descriptor is EBADF whatever is asked of it, and is nothing missing.
        if fcntl(fd, F_GETFD) < 0 {
            return Sys::fail(d::EBADF_);
        }
        ilog!(kMissing, "ioctl %#llx", a[1]);
        Sys::fail(d::ENOTTY_)
    }
}

// ulock: the low byte of op is the type (XNU: 1 COMPARE_AND_WAIT, 2 UNFAIR_LOCK,
// 3 COMPARE_AND_WAIT_SHARED, 4 UNFAIR_LOCK64_SHARED, 5 COMPARE_AND_WAIT64,
// 6 COMPARE_AND_WAIT64_SHARED); ULF_* flags above it. With ULF_NO_ERRNO (0x01000000) an
// error is the negative return value, not errno.
fn ulock_shared(kind: u32) -> bool {
    matches!(kind, 3 | 4 | 6)
}

fn ulock_64(kind: u32) -> bool {
    matches!(kind, 4 | 5 | 6)
}

fn ulock_result(op: u32, err: c_int, value: u64) -> Sys {
    if err == 0 {
        return Sys::ok(value);
    }
    if op & 0x0100_0000 != 0 {
        return Sys::ok((-(err as i64)) as u64);
    }
    Sys::fail(err)
}

#[cfg(target_arch = "aarch64")]
unsafe fn guest_cas32(addr: *mut u32, expected: *mut u32, desired: u32) -> c_int {
    unsafe { signals::idroid_guest_cas32(addr, expected, desired) }
}

#[cfg(not(target_arch = "aarch64"))]
unsafe fn guest_cas32(addr: *mut u32, expected: *mut u32, desired: u32) -> c_int {
    let atomic = unsafe { &*(addr as *const AtomicU32) };
    let exp = unsafe { *expected };
    match atomic.compare_exchange(exp, desired, Ordering::SeqCst, Ordering::SeqCst) {
        Ok(_) => 1,
        Err(cur) => {
            unsafe { *expected = cur };
            0
        }
    }
}

// psynch condition variables (pthread condvars over non-ulock mutexes). The userspace
// side keeps the L/S/U sequence words; an ordinary signaller advances U before calling in. A
// waiter sleeps on U (a shared futex: process-shared condvars live in shared memory)
// for the value it saw, so a signal that came first is never lost, and returns EINTR:
// libpthread treats that as a wakeup and settles S itself (one waiter fewer).
unsafe fn cv_useq(cv: u64) -> *mut u32 {
    let bits = unsafe { ptr::read_unaligned(gp::<u32>(cv + 12)) };
    let misalign = (bits >> 29) & 1 != 0;
    gp::<u32>(cv + if misalign { 24 } else { 32 })
}

unsafe fn psynch_cvwait(a: &[u64]) -> Sys {
    // (cv, cvlsgen, cvugen, mutex, mugen, flags, sec, nsec)
    unsafe {
        let u = cv_useq(a[0]);
        let seen = a[2] as u32;
        let sec = a[6] as i64;
        let nsec = a[7] as i32;
        let ts = timespec { tv_sec: sec as time_t, tv_nsec: nsec as c_long };
        let tp = if sec != 0 || nsec != 0 { &ts as *const timespec } else { ptr::null() };
        // A mutex passed in had waiters when libpthread released it: the kernel hands it on
        // (XNU's mutexdrop) before the waiter sleeps.
        if a[3] != 0 {
            psynch_mutexdrop(a[3]);
        }
        let r = syscall(SYS_futex, u, FUTEX_WAIT, seen, tp, ptr::null::<c_void>(), 0);
        if r != 0 && errno() == ETIMEDOUT {
            return Sys::fail(d::ETIMEDOUT_);
        }
        Sys::fail(d::EINTR_)
    }
}

unsafe fn psynch_cvwake(cv: u64, all: bool) -> Sys {
    unsafe {
        syscall(
            SYS_futex,
            cv_useq(cv),
            FUTEX_WAKE,
            if all { i32::MAX } else { 1 },
            ptr::null::<c_void>(),
            ptr::null::<c_void>(),
            0,
        );
    }
    Sys::ok(0)
}

unsafe fn psynch_cvsignal(a: &[u64]) -> Sys {
    unsafe {
        if a[3] == 0 {
            return psynch_cvwake(a[0], false);
        }

        // We deliver directed signals as broadcasts. Unlike pthread_cond_broadcast,
        // pthread_cond_signal_thread_np does not advance U before entering the kernel.
        // Publish the signaller's L before waking: a waiter may have released its
        // mutex and sampled U without having reached FUTEX_WAIT yet.
        if !vm::range_in_guest(a[0], 48) {
            return Sys::fail(d::EFAULT_);
        }
        let mut bits = 0u32;
        let local = iovec { iov_base: ptr::from_mut(&mut bits).cast(), iov_len: size_of::<u32>() };
        let remote = iovec { iov_base: gp::<c_void>(a[0] + 12), iov_len: size_of::<u32>() };
        if process_vm_readv(getpid(), &local, 1, &remote, 1, 0) != size_of::<u32>() as isize {
            return Sys::fail(d::EFAULT_);
        }
        let u_addr = a[0] + if (bits >> 29) & 1 != 0 { 24 } else { 32 };
        if (u_addr & 3) != 0 || !vm::range_in_guest(u_addr, 4) {
            return Sys::fail(d::EFAULT_);
        }
        let u = gp::<u32>(u_addr);

        let mut seen = a[2] as u32;
        let limit = (a[1] as u32) & !0xff;
        let mut faults = 0;
        while (limit.wrapping_sub(seen) as i32) > 0 {
            let r = guest_cas32(u, &mut seen, limit);
            if r > 0 {
                break;
            }
            if r < 0 {
                // Retry briefly in case another thread concurrently restored a CoW snapshot page
                // right before our fault reached memobj::on_write_fault().
                faults += 1;
                if faults >= 3 {
                    return Sys::fail(d::EFAULT_);
                }
                sched_yield();
            }
        }
        syscall(SYS_futex, u, FUTEX_WAKE, i32::MAX, ptr::null::<c_void>(), ptr::null::<c_void>(), 0);
        Sys::ok(0)
    }
}

// psynch mutexes (fairshare and firstfit policies, chosen per mutex). The userspace side
// keeps the sequence words; the kernel only parks lockers and hands the lock on. Here a
// mutex's handoffs are counted (a drop that comes before its waiter is not lost): a
// waiter takes one and returns, and libpthread then takes the lock or, if another
// thread got it first (firstfit), waits again.
struct MutexGrant {
    addr: AtomicU64,
    grants: AtomicU32,
}

const kMutexSlots: usize = 4096;
static g_mutex_grants: [MutexGrant; kMutexSlots] =
    [const { MutexGrant { addr: AtomicU64::new(0), grants: AtomicU32::new(0) } }; kMutexSlots];

fn mutex_slot(m: u64) -> Option<&'static MutexGrant> {
    let h = ((m >> 3).wrapping_mul(2654435761) as u32) as usize % kMutexSlots;
    for i in 0..kMutexSlots {
        let g = &g_mutex_grants[(h + i) % kMutexSlots];
        let cur = g.addr.load(Ordering::SeqCst);
        if cur == m {
            return Some(g);
        }
        if cur == 0 {
            match g.addr.compare_exchange(0, m, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return Some(g),
                Err(prev) if prev == m => return Some(g),
                Err(_) => {}
            }
        }
    }
    None
}

// psynch read-write locks. libpthread keeps the lock's L/S/U sequence words and comes here
// only when a locker has to wait (psynch_rw_rdlock, psynch_rw_wrlock) or when the last
// holder leaves a lock that has waiters (psynch_rw_unlock: U has reached S and L carries
// K, E or W). What XNU's kern_synch.c does is done here: lockers queue by their sequence
// number; an unlock that finds all of them (L - U) queued grants the lowest, one writer or
// every reader below the lowest writer, and answers the bits libpthread folds into L and S;
// an unlock that came before its lockers is kept (a prepost) and granted by the locker
// that completes the count. After readers were granted with no writer behind them, a reader
// that still saw the K bit is let through at once (the overlap).
//
// A lock is known by its address in this process: one that processes share is not carried
// across them.
const kRwInc: u32 = 0x100;
const kRwCount: u32 = !0xff;
const kRwlK: u32 = 0x01;
const kRwlE: u32 = 0x02;
const kRwlW: u32 = 0x04;
const kRwlM: u32 = 0x40;
const kRwlI: u32 = 0x80;
const kRwsS: u32 = 0x01;
const kRwsSave: u32 = 0x04;

fn rw_lower(x: u32, y: u32) -> bool {
    let (x, y) = (x & kRwCount, y & kRwCount);
    if x < y {
        (y - x) < (kRwCount / 2)
    } else {
        (x - y) > (kRwCount / 2)
    }
}

fn rw_higher(x: u32, y: u32) -> bool {
    let (x, y) = (x & kRwCount, y & kRwCount);
    if x > y {
        (x - y) < (kRwCount / 2)
    } else {
        (y - x) > (kRwCount / 2)
    }
}

fn rw_same(x: u32, y: u32) -> bool {
    (x & kRwCount) == (y & kRwCount)
}

// How many lockers lie between two sequence words.
fn rw_diff(upto: u32, lowest: u32) -> u32 {
    let (mut upto, mut lowest) = (upto & kRwCount, lowest & kRwCount);
    if upto == lowest {
        return 0;
    }
    if rw_lower(upto, lowest) {
        core::mem::swap(&mut upto, &mut lowest);
    }
    let d = if upto > lowest { upto - lowest } else { (kRwCount - lowest).wrapping_add(upto).wrapping_add(kRwInc) };
    d >> 8
}

struct RwWaiter {
    next: *mut RwWaiter,
    seq: u32,
    bits: u32, // what its call answers
    granted: AtomicU32,
}

impl RwWaiter {
    const fn new(seq: u32) -> Self {
        Self { next: ptr::null_mut(), seq, bits: 0, granted: AtomicU32::new(0) }
    }
}

#[derive(Clone, Copy)]
struct RwQueue {
    addr: u64,
    first: [*mut RwWaiter; 2], // readers, writers: by sequence number
    count: [u32; 2],
    init_cleared: bool,  // the lock was seen reset (I bit) and what was kept is dropped
    overlap_guard: bool, // readers were granted and no writer waits
    next_seq: u32,
    last_seq: u32,
    last_unlock_seq: u32,
    prepost_count: u32,
    prepost_lseq: u32,
    prepost_sseq: u32,
    used_at: i64, // seconds
}

impl RwQueue {
    const fn new() -> Self {
        Self {
            addr: 0,
            first: [ptr::null_mut(), ptr::null_mut()],
            count: [0, 0],
            init_cleared: false,
            overlap_guard: false,
            next_seq: kRwsS,
            last_seq: kRwsS,
            last_unlock_seq: kRwlI,
            prepost_count: 0,
            prepost_lseq: 0,
            prepost_sseq: kRwsS,
            used_at: 0,
        }
    }

    fn in_use(&self) -> bool {
        self.count[0] != 0 || self.count[1] != 0 || self.prepost_count != 0
    }

    fn clear(&mut self) {
        self.next_seq = kRwsS;
        self.overlap_guard = false;
        self.prepost_count = 0;
        self.prepost_lseq = 0;
        self.prepost_sseq = kRwsS;
        self.last_unlock_seq = kRwlI;
        self.last_seq = kRwsS;
    }
}

const kRwQueues: usize = 512;
const kRwIdleSeconds: i64 = 10; // XNU frees a queue nobody used for this long
static g_rw_queues: Global<[RwQueue; kRwQueues]> = Global::new([RwQueue::new(); kRwQueues]);
static g_rw_lock: AtomicI32 = AtomicI32::new(0);

fn rw_table_lock() {
    while g_rw_lock.swap(1, Ordering::Acquire) != 0 {
        unsafe { sched_yield() };
    }
}

fn rw_table_unlock() {
    g_rw_lock.store(0, Ordering::Release);
}

// The lock's queue, made if it has none. Null when every queue has waiters.
unsafe fn rw_queue(addr: u64) -> *mut RwQueue {
    let mut now = unsafe { zeroed::<timespec>() };
    unsafe { clock_gettime(CLOCK_MONOTONIC, &mut now) };
    let now_sec = now.tv_sec as i64;
    let queues = unsafe { &mut *g_rw_queues.get() };
    let mut spare: *mut RwQueue = ptr::null_mut();
    for q in queues.iter_mut() {
        if q.addr == addr {
            // Left alone this long, it is the kernel's freed one: the lock starts over.
            if !q.in_use() && now_sec - q.used_at >= kRwIdleSeconds {
                q.clear();
                q.init_cleared = false;
            }
            q.used_at = now_sec;
            return q;
        }
        if q.in_use() {
            continue;
        }
        // One never used, or else the one left alone the longest.
        if spare.is_null() || unsafe { (*spare).addr != 0 && (q.addr == 0 || q.used_at < (*spare).used_at) } {
            spare = q;
        }
    }
    if spare.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        (*spare).clear();
        (*spare).init_cleared = false;
        (*spare).addr = addr;
        (*spare).used_at = now_sec;
    }
    spare
}

unsafe fn rw_enqueue(q: &mut RwQueue, kind: usize, w: *mut RwWaiter) {
    unsafe {
        let mut at: *mut *mut RwWaiter = &mut q.first[kind];
        while !(*at).is_null() && !rw_higher((**at).seq, (*w).seq) {
            at = &mut (**at).next;
        }
        (*w).next = *at;
        *at = w;
        q.count[kind] += 1;
    }
}

// A waiter that gives up leaves the queue. False: it is no longer in it (granted).
unsafe fn rw_remove(q: &mut RwQueue, kind: usize, w: *mut RwWaiter) -> bool {
    unsafe {
        let mut at: *mut *mut RwWaiter = &mut q.first[kind];
        while !(*at).is_null() {
            if *at == w {
                *at = (*w).next;
                q.count[kind] -= 1;
                return true;
            }
            at = &mut (**at).next;
        }
        false
    }
}

// The first waiter of a kind leaves with `bits`.
unsafe fn rw_wake_first(q: &mut RwQueue, kind: usize, bits: u32) {
    unsafe {
        let w = q.first[kind];
        q.first[kind] = (*w).next;
        q.count[kind] -= 1;
        (*w).bits = bits;
        (*w).granted.store(1, Ordering::Release);
        syscall(
            SYS_futex,
            (*w).granted.as_ptr(),
            FUTEX_WAKE_PRIVATE,
            1,
            ptr::null::<c_void>(),
            ptr::null::<c_void>(),
            0,
        );
    }
}

// Waiters of a kind up to a sequence number.
unsafe fn rw_count_to(q: &RwQueue, kind: usize, upto: u32) -> u32 {
    unsafe {
        if q.count[kind] == 0 || rw_higher((*q.first[kind]).seq, upto) {
            return 0;
        }
        let mut n = 0;
        let mut w = q.first[kind];
        while !w.is_null() {
            if rw_higher((*w).seq, upto) {
                break;
            }
            n += 1;
            if rw_same((*w).seq, upto) {
                break;
            }
            w = (*w).next;
        }
        n
    }
}

// The lock was reset in userspace (I bit): the first call to notice drops what was kept.
fn rw_check_init(q: &mut RwQueue, lgen: u32) -> bool {
    if lgen & kRwlI == 0 {
        return false;
    }
    if !q.init_cleared {
        q.clear();
        q.init_cleared = true;
    }
    true
}

// An unlock's grants (XNU: kwq_handle_unlock). `self_kind` is -1 for an unlock; for a locker
// that completes a prepost it is its kind (0 reader, 1 writer) and `self_seq` its sequence
// number, and `self_granted` says whether it is among those granted. The update bits.
unsafe fn rw_grant(
    q: &mut RwQueue,
    rw_wc: u32,
    self_kind: c_int,
    self_seq: u32,
    self_granted: Option<&mut bool>,
) -> u32 {
    q.last_seq = rw_wc;
    q.last_unlock_seq = rw_wc & kRwCount;
    q.overlap_guard = false;
    let mut granted = false;

    let mut present = [false; 2];
    let mut low = [0u32; 2];
    for k in 0..2 {
        present[k] = q.count[k] != 0 || self_kind == k as c_int;
        if !present[k] {
            continue;
        }
        low[k] = if q.count[k] != 0 { unsafe { (*q.first[k]).seq } } else { self_seq };
        if q.count[k] != 0 && self_kind == k as c_int && rw_lower(self_seq, low[k]) {
            low[k] = self_seq;
        }
    }
    if !present[0] && !present[1] {
        if let Some(sg) = self_granted {
            *sg = false;
        }
        return 0;
    }

    let mut bits = 0u32;
    if present[0] && !(present[1] && rw_lower(low[1], low[0])) {
        // Readers: all of them, or those below the lowest writer.
        let mut n;
        let mine;
        if present[1] {
            bits |= kRwlW | kRwlK;
            n = unsafe { rw_count_to(q, 0, low[1]) };
            mine = self_kind == 0 && rw_lower(self_seq, low[1]);
        } else {
            q.overlap_guard = true;
            n = q.count[0];
            mine = self_kind == 0;
        }
        if mine {
            n += 1;
        }
        bits = bits.wrapping_add(n << 8);
        q.next_seq = (rw_wc & kRwCount).wrapping_add(bits);
        if mine {
            granted = true;
        }
        while q.count[0] != 0 && (!present[1] || rw_lower(unsafe { (*q.first[0]).seq }, low[1])) {
            unsafe { rw_wake_first(q, 0, bits) };
        }
    } else {
        // One writer.
        bits = kRwInc | kRwlK | kRwlE;
        if self_kind == 1 && low[1] == (self_seq & kRwCount) {
            if q.count[1] != 0 {
                bits |= kRwlW;
            }
            granted = true;
        } else {
            if q.count[1] > 1 || self_kind == 1 {
                bits |= kRwlW;
            }
            unsafe { rw_wake_first(q, 1, bits) };
        }
        q.next_seq = (rw_wc & kRwCount).wrapping_add(bits);
    }
    if let Some(sg) = self_granted {
        *sg = granted;
    }
    bits
}

fn psynch_rw_lock(kind: usize, a: &[u64]) -> Sys {
    // (rwlock, lgenval, ugenval, rw_wc, flags)
    let lgen = a[1] as u32;
    let rw_wc = a[3] as u32;
    let seq = lgen & kRwCount;
    let waiter = UnsafeCell::new(RwWaiter::new(seq));
    let wp = waiter.get();

    rw_table_lock();
    let qp = unsafe { rw_queue(a[0]) };
    if qp.is_null() {
        rw_table_unlock();
        logf!("psynch rwlock %#llx: every queue is in use", a[0]);
        return Sys::fail(d::ENOMEM_);
    }
    let q = unsafe { &mut *qp };
    rw_check_init(q, lgen);

    // A reader after readers were granted with no writer behind them: through at once.
    if kind == 0
        && q.overlap_guard
        && (rw_wc & kRwsSave) == 0
        && (lgen & kRwlW) == 0
        && (rw_lower(rw_wc, q.next_seq)
            || rw_same(rw_wc, q.next_seq)
            || rw_higher(q.last_seq, rw_wc)
            || rw_same(q.last_seq, rw_wc))
    {
        q.next_seq = q.next_seq.wrapping_add(kRwInc);
        let bits = kRwInc | (q.next_seq & 0xff) | kRwlM;
        rw_table_unlock();
        return Sys::ok(u64::from(bits));
    }

    // An unlock came before its lockers: the one that completes their count grants.
    if q.prepost_count != 0 && (rw_lower(seq, q.prepost_lseq) || rw_same(seq, q.prepost_lseq)) {
        q.prepost_count -= 1;
        if q.prepost_count == 0 {
            let sseq = q.prepost_sseq;
            q.prepost_lseq = 0;
            q.prepost_sseq = kRwsS;
            q.init_cleared = false;
            let mut mine = false;
            let bits = unsafe { rw_grant(q, sseq, kind as c_int, seq, Some(&mut mine)) };
            if mine {
                rw_table_unlock();
                return Sys::ok(u64::from(bits));
            }
        }
    }

    unsafe { rw_enqueue(q, kind, wp) };
    rw_table_unlock();
    unsafe {
        while (*wp).granted.load(Ordering::Acquire) == 0 {
            if crate::signals::thread_ending() {
                // The waiter is on this stack: it leaves the queue first (unless it was granted just now).
                rw_table_lock();
                let here = rw_remove(q, kind, wp);
                rw_table_unlock();
                if here {
                    return Sys::fail(d::EINTR_);
                }
                continue;
            }
            syscall(
                SYS_futex,
                (*wp).granted.as_ptr(),
                FUTEX_WAIT_PRIVATE,
                0,
                ptr::null::<c_void>(),
                ptr::null::<c_void>(),
                0,
            );
        }
        Sys::ok(u64::from((*wp).bits))
    }
}

fn psynch_rw_unlock(a: &[u64]) -> Sys {
    // (rwlock, lgenval, ugenval, rw_wc, flags)
    let lgen = a[1] as u32;
    let ugen = a[2] as u32;
    let rw_wc = a[3] as u32;
    let seq = lgen & kRwCount;

    rw_table_lock();
    let qp = unsafe { rw_queue(a[0]) };
    if qp.is_null() {
        rw_table_unlock();
        logf!("psynch rwlock %#llx: every queue is in use", a[0]);
        return Sys::fail(d::ENOMEM_);
    }
    let q = unsafe { &mut *qp };
    let init = rw_check_init(q, lgen);
    let mut bits = 0u32;
    // Older than the last unlock handled: a spurious one.
    if q.last_unlock_seq == kRwlI || !rw_lower(ugen, q.last_unlock_seq) {
        let want = rw_diff(lgen, ugen);
        let mut have = unsafe { rw_count_to(q, 0, seq) };
        if have < want {
            have += unsafe { rw_count_to(q, 1, seq) };
        }
        if have == 0 || have < want {
            // Lockers still on their way in: kept for them.
            if (q.prepost_sseq & kRwsS) != 0 || rw_higher(rw_wc, q.prepost_sseq) || rw_same(rw_wc, q.prepost_sseq) {
                q.prepost_count = want - have;
                q.prepost_lseq = seq;
                q.prepost_sseq = rw_wc;
                bits = lgen;
            }
        } else {
            if init {
                q.init_cleared = false;
            }
            q.prepost_count = 0;
            q.prepost_lseq = 0;
            q.prepost_sseq = kRwsS;
            bits = unsafe { rw_grant(q, rw_wc, -1, 0, None) };
        }
    }
    rw_table_unlock();
    Sys::ok(u64::from(bits))
}

// Waiters per unfair-lock address in this process. XNU returns how many waiters remain
// after this one leaves: libplatform keeps the lock's "waiters" bit from it (its unlock
// then wakes the next one), and pthread_dependency_wait_np accepts only 0.
#[derive(Clone, Copy)]
struct UlockWaiters {
    addr: u64,
    n: i32,
}

const kUlockSlots: usize = 512;
static g_ulock_waiters: Global<[UlockWaiters; kUlockSlots]> =
    Global::new([UlockWaiters { addr: 0, n: 0 }; kUlockSlots]);
static g_ulock_waiters_lock: AtomicI32 = AtomicI32::new(0);

pub fn reset_sync_after_fork() {
    memobj::reset_lock_after_fork();
    unsafe {
        for w in (*g_ulock_waiters.get()).iter_mut() {
            *w = UlockWaiters { addr: 0, n: 0 };
        }
    }
    g_ulock_waiters_lock.store(0, Ordering::SeqCst);
    for g in &g_mutex_grants {
        g.addr.store(0, Ordering::SeqCst);
        g.grants.store(0, Ordering::SeqCst);
    }
    unsafe {
        for q in (*g_rw_queues.get()).iter_mut() {
            *q = RwQueue::new();
        }
    }
    g_rw_lock.store(0, Ordering::SeqCst);
}

fn psynch_mutexwait(m: u64) -> Sys {
    let Some(g) = mutex_slot(m) else {
        return Sys::fail(d::ENOMEM_);
    };
    loop {
        let v = g.grants.load(Ordering::SeqCst);
        if v > 0 {
            if g.grants.compare_exchange_weak(v, v - 1, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                return Sys::ok(0);
            }
            continue;
        }
        if crate::signals::thread_ending() {
            return Sys::fail(d::EINTR_);
        }
        unsafe {
            syscall(
                SYS_futex,
                g.grants.as_ptr(),
                FUTEX_WAIT_PRIVATE,
                0,
                ptr::null::<c_void>(),
                ptr::null::<c_void>(),
                0,
            );
        }
    }
}

fn psynch_mutexdrop(m: u64) -> Sys {
    let Some(g) = mutex_slot(m) else {
        return Sys::fail(d::ENOMEM_);
    };
    g.grants.fetch_add(1, Ordering::SeqCst);
    unsafe {
        syscall(SYS_futex, g.grants.as_ptr(), FUTEX_WAKE_PRIVATE, 1, ptr::null::<c_void>(), ptr::null::<c_void>(), 0);
    }
    Sys::ok(0)
}

fn ulock_waiters_lock() {
    while g_ulock_waiters_lock.swap(1, Ordering::Acquire) != 0 {
        unsafe { sched_yield() };
    }
}

fn ulock_waiters_unlock() {
    g_ulock_waiters_lock.store(0, Ordering::Release);
}

fn ulock_waiter_enter(addr: u64) {
    ulock_waiters_lock();
    let waiters = unsafe { &mut *g_ulock_waiters.get() };
    let mut free_slot = None;
    for (i, w) in waiters.iter_mut().enumerate() {
        if w.n > 0 && w.addr == addr {
            w.n += 1;
            ulock_waiters_unlock();
            return;
        }
        if free_slot.is_none() && w.n == 0 {
            free_slot = Some(i);
        }
    }
    if let Some(i) = free_slot {
        waiters[i] = UlockWaiters { addr, n: 1 };
    }
    ulock_waiters_unlock();
}

// Leaves and returns the waiters that remain.
fn ulock_waiter_leave(addr: u64) -> c_int {
    ulock_waiters_lock();
    let waiters = unsafe { &mut *g_ulock_waiters.get() };
    let mut left = 0;
    for w in waiters.iter_mut() {
        if w.n > 0 && w.addr == addr {
            w.n -= 1;
            left = w.n;
            break;
        }
    }
    ulock_waiters_unlock();
    left
}

unsafe fn do_ulock_wait(op: u32, addr: u64, value: u64, timeout_ns: u64) -> Sys {
    let kind = op & 0xff;
    let shared = ulock_shared(kind);
    if !vm::range_in_guest(addr, if ulock_64(kind) { 8 } else { 4 }) {
        return ulock_result(op, d::EFAULT_, 0);
    }
    if ulock_64(kind) {
        let cur = unsafe { ptr::read_unaligned(gp::<u64>(addr)) };
        if cur != value {
            return ulock_result(op, 0, 0);
        }
    }
    let ts =
        timespec { tv_sec: (timeout_ns / 1_000_000_000) as time_t, tv_nsec: (timeout_ns % 1_000_000_000) as c_long };
    let tp = if timeout_ns != 0 { &ts as *const timespec } else { ptr::null() };
    // Unfair locks report the waiters that remain (process-private ones are counted here;
    // a shared one across processes reports one, which costs at most a needless wake).
    let unfair = kind == 2 || kind == 4;
    if kind == 2 {
        ulock_waiter_enter(addr);
    }
    let r = unsafe {
        syscall(
            SYS_futex,
            addr as usize,
            if shared { FUTEX_WAIT } else { FUTEX_WAIT_PRIVATE },
            value as u32,
            tp,
            0usize,
            0usize,
        )
    };
    let err = if r < 0 { errno() } else { 0 };
    let left = if kind == 2 { ulock_waiter_leave(addr) as u64 } else { 1 };
    if err == ETIMEDOUT {
        return ulock_result(op, d::ETIMEDOUT_, 0);
    }
    if err == EINTR {
        return ulock_result(op, d::EINTR_, 0);
    }
    if err != 0 && err != EAGAIN {
        return ulock_result(op, d::err(err), 0);
    }
    if unfair {
        Sys::ok(left)
    } else {
        ulock_result(op, 0, 0)
    }
}

unsafe fn do_ulock_wake(op: u32, addr: u64) -> Sys {
    let kind = op & 0xff;
    let shared = ulock_shared(kind);
    let all = op & 0x100 != 0; // ULF_WAKE_ALL
    let r = unsafe {
        syscall(
            SYS_futex,
            addr as usize,
            if shared { FUTEX_WAKE } else { FUTEX_WAKE_PRIVATE },
            if all { 0x7fff_ffff } else { 1 },
            0usize,
            0usize,
            0usize,
        )
    };
    if r < 0 {
        return ulock_result(op, d::err(errno()), 0);
    }
    if r == 0 {
        return ulock_result(op, d::ENOENT_, 0);
    }
    ulock_result(op, 0, 0)
}

fn do_exit(status: c_int) -> ! {
    ilog!(kTrap, "exit(%d)", status);
    crate::appleid::note_exit(status);
    proc::on_exit(status << 8);
    unsafe { _exit(status) }
}

// The eventlink traps answer as libsystem_kernel unpacks them: the count in the low 56
// bits, the kern_return_t in the high 8 (and never an errno).
fn eventlink_result(kr: u64, count: u64) -> Sys {
    Sys::ok((kr << 56) | (count & 0x00ff_ffff_ffff_ffff))
}

// (port, wait count, [signal count,] deadline, clock id, option): a deadline in mach
// absolute time, 0 for none; MELSW_OPTION_NO_WAIT (1) does not wait at all.
fn eventlink_wait_trap(a: &[u64], signal: bool) -> Sys {
    let deadline = a[if signal { 3 } else { 2 }];
    let option = a[if signal { 5 } else { 4 }];
    let deadline = if option & 1 != 0 { Some(0) } else { (deadline != 0).then_some(deadline) };
    let mut count = a[1];
    let kr = ipc::eventlink_wait(a[0] as u32, &mut count, signal, deadline);
    eventlink_result(kr, count)
}

// The token format is ikernel's own, shared by issue and consume below.
const SANDBOX_TOKEN_PREFIX: &[u8] = b"0000000000000000000000000000000000000000000000000000000000000000;\
00;00000000;00000000;00000000;000000000000001a;";
const SANDBOX_CONTAINER_CLASS: &[u8] = b"com.apple.sandbox.container";
const SANDBOX_TOKEN_SUFFIX: &[u8] = b";01;0;";

fn parse_container_extension_token(tok: &[u8]) -> Option<&CStr> {
    const OFF: usize = SANDBOX_TOKEN_PREFIX.len() + SANDBOX_CONTAINER_CLASS.len() + SANDBOX_TOKEN_SUFFIX.len();
    if tok.len() <= OFF {
        return None;
    }
    if !tok.starts_with(SANDBOX_TOKEN_PREFIX) {
        return None;
    }
    let after_prefix = &tok[SANDBOX_TOKEN_PREFIX.len()..];
    if !after_prefix.starts_with(SANDBOX_CONTAINER_CLASS) {
        return None;
    }
    let after_class = &after_prefix[SANDBOX_CONTAINER_CLASS.len()..];
    if !after_class.starts_with(SANDBOX_TOKEN_SUFFIX) {
        return None;
    }
    CStr::from_bytes_with_nul(&tok[OFF..]).ok()
}

fn qos_max_parallelism(qos: u64, flags: u64, reserved: u64) -> Sys {
    const LOGICAL: u64 = 1;
    const REALTIME: u64 = 2;
    const CLUSTER_SHARED: u64 = 4;
    if reserved != 0 || flags & !(LOGICAL | REALTIME | CLUSTER_SHARED) != 0 {
        return Sys::fail(d::EINVAL_);
    }
    if flags & CLUSTER_SHARED != 0 {
        return Sys::fail(d::ENOTSUP_);
    }
    if flags & REALTIME != 0 && qos != 0 || flags & REALTIME == 0 && !(1..=6).contains(&qos) {
        return Sys::fail(d::EINVAL_);
    }
    // OneiOS exposes one performance level, with all cores available at
    // each QoS. Keep workgroup sizes consistent with hw.perflevel0.*.
    Sys::ok(bsd_sysctl::ncpu() as u64)
}

pub fn bsd(c: &mut Ctx, num: c_int, a: &[u64]) -> Sys {
    match num {
        crate::carplay::VT_BRIDGE_SYSCALL => {
            let exe = cbuf(unsafe { &*crate::g_exe_path.get() }).to_str().unwrap_or("");
            if !crate::carplay::bsd_vt_bridge_allowed(exe) {
                return Sys::ok(1);
            }
            Sys::ok(1)
        }
        B_exit => do_exit(a[0] as c_int),
        B_aio_read
        | B_aio_write
        | B_aio_fsync
        | B_aio_suspend
        | B_aio_suspend_nocancel
        | B_aio_error
        | B_aio_return
        | B_aio_cancel => crate::bsd_aio::call(num, a),
        B_read | B_read_nocancel => unsafe {
            let mut r = read(a[0] as c_int, gp(a[1]), a[2] as usize);
            if r < 0 && errno() == EFAULT && memobj::prepare_write(a[1], a[2]) {
                r = read(a[0] as c_int, gp(a[1]), a[2] as usize);
            }
            host(r)
        },
        B_write | B_write_nocancel => unsafe {
            let fd = a[0] as c_int;
            if torch::is_inherited_writable(fd) {
                return Sys::fail(d::EPERM_);
            }
            if bsd_net::net_route_fd(fd) {
                return bsd_if::net_route_write(fd, a[1], a[2] as usize);
            }
            if log_on(Log::kTrap) && a[2] < 1024 {
                let mut t = [0u8; 200];
                let m = (a[2] as usize).min(t.len() - 1);
                ptr::copy_nonoverlapping(gp::<u8>(a[1]), t.as_mut_ptr(), m);
                for b in &mut t[..m] {
                    if !(0x20..=0x7e).contains(b) {
                        *b = b'.';
                    }
                }
                t[m] = 0;
                logf!("  write fd %d: %s", fd, t.as_ptr().cast::<c_char>());
            }
            let mut r = write(fd, gp(a[1]), a[2] as usize);
            if r < 0 && bsd_net::net_lo_reconnect(fd) {
                r = write(fd, gp(a[1]), a[2] as usize);
            }
            if r < 0 && errno() == EBADF && (a[0] == 1 || a[0] == 2) {
                // stdout/stderr closed by the guest's setup: keep the text in the kernel log.
                logf!("[pid %d fd %d] %.*s", proc::self_pid(), fd, a[2].min(900) as c_int, gp::<c_char>(a[1]));
            }
            written(fd, r)
        },
        B_pread | B_pread_nocancel => unsafe {
            let mut r = pread(a[0] as c_int, gp(a[1]), a[2] as usize, a[3] as off_t);
            if r < 0 && errno() == EFAULT && memobj::prepare_write(a[1], a[2]) {
                r = pread(a[0] as c_int, gp(a[1]), a[2] as usize, a[3] as off_t);
            }
            host(r)
        },
        B_pwrite | B_pwrite_nocancel => unsafe {
            written(a[0] as c_int, pwrite(a[0] as c_int, gp(a[1]), a[2] as usize, a[3] as off_t))
        },
        B_pwritev | B_pwritev_nocancel => unsafe {
            written(a[0] as c_int, pwritev(a[0] as c_int, gp::<iovec>(a[1]), a[2] as c_int, a[3] as off_t))
        },
        // Guarded variants (fd, guard*, ...): the guard only makes misuse of the fd fatal.
        B_guarded_write_np => unsafe {
            let fd = a[0] as c_int;
            if torch::is_inherited_writable(fd) {
                return Sys::fail(d::EPERM_);
            }
            written(fd, write(fd, gp(a[2]), a[3] as usize))
        },
        B_guarded_pwrite_np => unsafe {
            written(a[0] as c_int, pwrite(a[0] as c_int, gp(a[2]), a[3] as usize, a[4] as off_t))
        },
        B_guarded_writev_np => unsafe {
            let fd = a[0] as c_int;
            if torch::is_inherited_writable(fd) {
                return Sys::fail(d::EPERM_);
            }
            written(fd, writev(fd, gp::<iovec>(a[2]), a[3] as c_int))
        },
        B_readv | B_readv_nocancel => unsafe {
            let iov = gp::<iovec>(a[1]);
            let cnt = a[2] as c_int;
            let mut r = readv(a[0] as c_int, iov, cnt);
            if r < 0 && errno() == EFAULT && cnt > 0 && cnt <= 1024 {
                let mut hit = false;
                for i in 0..cnt as usize {
                    let v = ptr::read_unaligned(iov.add(i));
                    hit |= memobj::prepare_write(v.iov_base as u64, v.iov_len as u64);
                }
                if hit {
                    r = readv(a[0] as c_int, iov, cnt);
                }
            }
            host(r)
        },
        B_writev | B_writev_nocancel => unsafe {
            let fd = a[0] as c_int;
            if torch::is_inherited_writable(fd) {
                return Sys::fail(d::EPERM_);
            }
            if log_on(Log::kTrap) && (a[0] == 1 || a[0] == 2) {
                let v = gp::<iovec>(a[1]);
                let cnt = (a[2] as c_int).min(8);
                for k in 0..cnt.max(0) as usize {
                    let iov = ptr::read_unaligned(v.add(k));
                    let mut t = [0u8; 600];
                    let m = iov.iov_len.min(t.len() - 1);
                    ptr::copy_nonoverlapping(iov.iov_base.cast::<u8>(), t.as_mut_ptr(), m);
                    for b in &mut t[..m] {
                        if !(0x20..=0x7e).contains(b) {
                            *b = b'.';
                        }
                    }
                    t[m] = 0;
                    logf!("  writev fd %d: %s", fd, t.as_ptr().cast::<c_char>());
                }
            }
            let mut r = writev(fd, gp::<iovec>(a[1]), a[2] as c_int);
            if r < 0 && bsd_net::net_lo_reconnect(fd) {
                r = writev(fd, gp::<iovec>(a[1]), a[2] as c_int);
            }
            written(fd, r)
        },
        B_guarded_close_np | B_close | B_close_nocancel => unsafe {
            let fd = a[0] as c_int;
            if fd == log::kLogFd {
                return Sys::fail(d::EBADF_);
            }
            if fd >= 0 {
                let err = kevent::fd_closed(fd);
                if err != 0 {
                    return Sys::fail(err);
                }
                bsd_net::net_fd_closed(fd);
                crate::bt::close_fd(fd);
                crate::gnss::close_fd(fd);
                crate::baseband::close_device_fd(fd);
                fsevents::forget(fd);
            }
            let lo = if fd >= 0 { bsd_net::net_lo_closing(fd) } else { -1 };
            let r = {
                let _aio = crate::bsd_aio::replacing(fd);
                if fd >= 0 {
                    bsd_fs::revision::closed(fd);
                }
                host(close(fd))
            };
            bsd_net::net_lo_closed(lo);
            r
        },
        B_lseek => unsafe { host(lseek(a[0] as c_int, a[1] as off_t, a[2] as c_int)) },
        // Guarded descriptors (path, guard*, guardflags, flags, mode): the guard only makes
        // misuse of the fd fatal, so they are plain descriptors here.
        B_change_fdguard_np => unsafe {
            // (fd, guard*, guardflags, nguard*, nguardflags, fdflagsp*): guards are not enforced
            // here, but preserve XNU's FD_CLOEXEC transition and return the previous fd flags.
            let fd = a[0] as c_int;
            if a[5] != 0 && !vm::range_in_guest(a[5], size_of::<c_int>() as u64) {
                return Sys::fail(d::EFAULT_);
            }
            let old_flags = fcntl(fd, F_GETFD);
            if old_flags < 0 {
                return Sys::fail(d::err(errno()));
            }
            let mut new_flags = old_flags;
            if a[3] != 0 && (a[4] & 2/* GUARD_DUP */) != 0 {
                new_flags = FD_CLOEXEC;
            } else if a[3] == 0 {
                new_flags = if a[5] != 0 { ptr::read_unaligned(gp::<c_int>(a[5])) & FD_CLOEXEC } else { 0 };
            }
            if new_flags != old_flags && fcntl(fd, F_SETFD, new_flags) < 0 {
                return Sys::fail(d::err(errno()));
            }
            if a[5] != 0 {
                ptr::write_unaligned(gp::<c_int>(a[5]), old_flags);
            }
            Sys::ok(0)
        },
        B_guarded_open_np => unsafe { do_open(d::AT_FDCWD_.into(), a[0], a[3] as c_int, a[4] as c_int) },
        B_guarded_open_dprotected_np => unsafe { do_open(d::AT_FDCWD_.into(), a[0], a[3] as c_int, a[6] as c_int) },
        B_open | B_open_nocancel => unsafe { do_open(d::AT_FDCWD_.into(), a[0], a[1] as c_int, a[2] as c_int) },
        B_open_dprotected_np => unsafe { do_open(d::AT_FDCWD_.into(), a[0], a[1] as c_int, a[4] as c_int) },
        B_openat_dprotected_np => unsafe { do_open(a[0] as i64, a[1], a[2] as c_int, a[5] as c_int) },
        B_openat | B_openat_nocancel => unsafe { do_open(a[0] as i64, a[1], a[2] as c_int, a[3] as c_int) },
        B_dup => unsafe { duplicated(a[0] as c_int, dup(a[0] as c_int), false) },
        B_dup2 => unsafe {
            let (from, to) = (a[0] as c_int, a[1] as c_int);
            let mut lo = -1;
            if to == log::kLogFd {
                return Sys::fail(d::EBADF_);
            }
            let replacing = from != to && to >= 0 && fcntl(from, F_GETFD) >= 0;
            if replacing {
                let err = kevent::fd_closed(to);
                if err != 0 {
                    return Sys::fail(err);
                }
                bsd_net::net_fd_closed(to);
                lo = bsd_net::net_lo_closing(to);
            }
            let result = {
                let _aio = replacing.then(|| crate::bsd_aio::replacing(to));
                dup2(from, to)
            };
            let r = duplicated(from, result, false);
            bsd_net::net_lo_closed(lo);
            r
        },
        B_dup3 => unsafe {
            let (from, to, flags) = (a[0] as c_int, a[1] as c_int, a[2] as c_int);
            let mut lo = -1;
            if flags & !(d::O_CLOEXEC_ | d::O_CLOFORK_) != 0 {
                return Sys::fail(d::EINVAL_);
            }
            if from == to {
                return Sys::fail(d::EINVAL_);
            }
            if to == log::kLogFd {
                return Sys::fail(d::EBADF_);
            }
            let replacing = to >= 0 && fcntl(from, F_GETFD) >= 0;
            if replacing {
                let err = kevent::fd_closed(to);
                if err != 0 {
                    return Sys::fail(err);
                }
                bsd_net::net_fd_closed(to);
                lo = bsd_net::net_lo_closing(to);
            }
            let result = {
                let _aio = replacing.then(|| crate::bsd_aio::replacing(to));
                sys::dup3(from, to, if flags & d::O_CLOEXEC_ != 0 { O_CLOEXEC } else { 0 })
            };
            let r = duplicated(from, result, flags & d::O_CLOFORK_ != 0);
            bsd_net::net_lo_closed(lo);
            r
        },
        B_fstat64 | B_fstat64_extended => unsafe {
            let r = do_fstat(a[0] as c_int, a[1]);
            if r.err == 0 && num == B_fstat64_extended && a[3] != 0 {
                ptr::write_unaligned(gp(a[3]), 0u64);
            }
            r
        },
        B_stat64 | B_lstat64 | B_stat64_extended | B_lstat64_extended => unsafe {
            let mut hp = [0; path::kMax];
            let follow = matches!(num, B_stat64 | B_stat64_extended);
            let e = metadata_path(d::AT_FDCWD_ as i64, a[0], follow, &mut hp, None);
            if e != 0 {
                return Sys::fail(e);
            }
            let r = do_stat(cbuf(&hp), follow, a[1]);
            if r.err == 0 && matches!(num, B_stat64_extended | B_lstat64_extended) && a[3] != 0 {
                ptr::write_unaligned(gp(a[3]), 0u64);
            }
            r
        },
        B_fstatat64 => unsafe {
            if a[3] as u32 & !d::AT_STAT_FLAGS_ != 0 {
                return Sys::fail(d::EINVAL_);
            }
            let mut hp = [0; path::kMax];
            let follow = a[3] as c_int & d::AT_SYMLINK_NOFOLLOW_ == 0;
            let e = metadata_path(a[0] as i64, a[1], follow, &mut hp, None);
            if e != 0 {
                Sys::fail(e)
            } else {
                do_stat(cbuf(&hp), follow, a[2])
            }
        },
        B_access | B_faccessat => unsafe {
            // faccessat takes AT_EACCESS, AT_SYMLINK_NOFOLLOW (asks about a link itself),
            // AT_SYMLINK_NOFOLLOW_ANY, AT_RESOLVE_BENEATH and AT_UNIQUE. XNU refuses any other
            // bit before it looks at the path.
            let flags = if num == B_faccessat { a[3] as u32 } else { 0 };
            if flags & !(d::AT_EACCESS_ as u32 | d::AT_ATTR_FLAGS_) != 0 {
                return Sys::fail(d::EINVAL_);
            }
            let name = a[usize::from(num == B_faccessat)];
            // A NULL guest path faults, as XNU answers it (iDroid #3291).
            if name == 0 {
                return Sys::fail(d::EFAULT_);
            }
            // A name that ends in a slash asks for the directory it names, whatever the flags
            // say. The resolver drops the slash.
            let as_dir = matches!(gstr(name).to_bytes(), [_, .., b'/']);
            let link_itself = flags & d::AT_SYMLINK_NOFOLLOW_ as u32 != 0 && !as_dir;
            let mut hp = [0u8; path::kMax];
            let e = if num == B_access {
                path::resolve(gstr(name), true, &mut hp, None, None)
            } else {
                at_path(a[0] as i64, name, !link_itself, &mut hp)
            };
            if e != 0 {
                return Sys::fail(e);
            }
            let hp = cbuf(&hp);
            let mut st = zeroed::<libc::stat>();
            if as_dir && stat(hp.as_ptr(), &mut st) == 0 && st.st_mode & S_IFMT != S_IFDIR {
                return Sys::fail(d::ENOTDIR_);
            }
            if disk_node(hp, &mut false, &mut 0, None) {
                return Sys::ok(0);
            }
            let amode = (if num == B_access { a[1] } else { a[2] } as c_int) & 7;
            if hp == torch::kDevice {
                return if amode & X_OK != 0 { Sys::fail(d::EACCES_) } else { Sys::ok(0) };
            }
            if crate::bt::is_available() && crate::bt::is_device_path(hp) {
                return if amode & X_OK != 0 { Sys::fail(d::EACCES_) } else { Sys::ok(0) };
            }
            if crate::gnss::is_available() && crate::gnss::is_device_path(hp) {
                return if amode & X_OK != 0 { Sys::fail(d::EACCES_) } else { Sys::ok(0) };
            }
            if crate::baseband::is_available() && crate::baseband::is_device_path(hp) {
                return if amode & X_OK != 0 { Sys::fail(d::EACCES_) } else { Sys::ok(0) };
            }
            if amode & W_OK != 0 && d::is_macos_sealed_host_path(hp) {
                return Sys::fail(d::EROFS_);
            }
            // The link itself was asked about: it is there, and a link's own mode refuses nobody.
            if link_itself && lstat(hp.as_ptr(), &mut st) == 0 && st.st_mode & S_IFMT == S_IFLNK {
                return Sys::ok(0);
            }
            host(access(hp.as_ptr(), amode))
        },
        B_access_extended => unsafe {
            // (accessx_descriptor* entries, size, int* results, uid): descriptors {name offset,
            // flags, pad[2]} then the names; an offset of 0 reuses the previous name. Each
            // result is an errno. The extended rights (delete, append, ...) map onto W_OK.
            let base = gp::<u8>(a[0]);
            let first = ptr::read_unaligned(base.cast::<u32>());
            let count = first / 16;
            if count == 0 || u64::from(first) > a[1] {
                return Sys::fail(d::EINVAL_);
            }
            let mut name: Option<&CStr> = None;
            for i in 0..count as usize {
                let off = ptr::read_unaligned(base.add(i * 16).cast::<u32>());
                let flags = ptr::read_unaligned(base.add(i * 16 + 4).cast::<i32>());
                if off != 0 {
                    name = Some(CStr::from_ptr(base.add(off as usize).cast()));
                }
                let mut res = d::EINVAL_;
                let mut hp = [0u8; path::kMax];
                if let Some(n) = name {
                    res = path::resolve(n, true, &mut hp, None, None);
                    if res == 0 {
                        let hp = cbuf(&hp);
                        let mut mode = 0;
                        if flags & ((1 << 9) | 4) != 0 {
                            mode |= R_OK;
                        }
                        if flags & ((1 << 11) | 1) != 0 {
                            mode |= X_OK;
                        }
                        if flags & (0x1ff400 | 2) & !(1 << 11) != 0 {
                            mode |= W_OK;
                        }
                        res = if mode & W_OK != 0 && d::is_macos_sealed_host_path(hp) {
                            d::EROFS_
                        } else if access(hp.as_ptr(), mode) == 0 {
                            0
                        } else {
                            d::err(errno())
                        };
                    }
                }
                if a[2] != 0 {
                    ptr::write_unaligned(gp::<u8>(a[2]).add(i * 4).cast::<i32>(), res);
                }
            }
            Sys::ok(0)
        },
        B_readlink | B_readlinkat => unsafe {
            let mut hp = [0u8; path::kMax];
            let e = if num == B_readlink {
                // A NULL guest path faults, as XNU answers it (iDroid #3291).
                if a[0] == 0 {
                    d::EFAULT_
                } else {
                    path::resolve(gstr(a[0]), false, &mut hp, None, None)
                }
            } else {
                at_path(a[0] as i64, a[1], false, &mut hp)
            };
            if e != 0 {
                return Sys::fail(e);
            }
            let hp = cbuf(&hp);
            if num == B_readlink {
                host(readlink(hp.as_ptr(), gp(a[1]), a[2] as usize))
            } else {
                host(readlink(hp.as_ptr(), gp(a[2]), a[3] as usize))
            }
        },
        B_getdirentries64 => unsafe { do_getdirentries64(a) },
        B_fcntl | B_fcntl_nocancel => unsafe { do_fcntl(a) },
        B_ioctl => unsafe { do_ioctl(a) },
        B_mmap => do_mmap(a),
        B_munmap => {
            let (addr, len) = (a[0], vm::round_up(a[1]));
            // XNU unmaps no empty range.
            if a[1] == 0 || addr & (vm::kPage - 1) != 0 || !vm::range_in_guest(addr, len) {
                return Sys::fail(d::EINVAL_);
            }
            vm::release(addr, len);
            Sys::ok(0)
        }
        B_mprotect => {
            let addr = a[0];
            let Some(len) = vm::mprotect_range(addr, a[1]) else {
                return Sys::fail(d::EINVAL_);
            };
            let prot = linux_prot(a[2]);
            if prot & PROT_WRITE != 0 {
                vm::note_ro_cache_write(addr, len);
            }
            memobj::on_protect(addr, len, prot);
            host(unsafe { mprotect(gp(addr), len as usize, prot) })
        }
        B_mincore => {
            // mincore(addr, len, vec): a byte per (16 KiB) page: MINCORE_INCORE (1) when the page
            // is in memory (any of the host's pages in it: touching one faults the guest's page).
            // As XNU (tests/abi/mincore.c): no address is refused, not even one no process can
            // have; a page nothing is mapped at reads as MINCORE_ANONYMOUS (0x80) alone.
            // (libsqlite3 checks callers' function pointers this way before it calls them.)
            // A range whose end wraps, by its length or by the end's rounding to a page, is
            // EINVAL; a vector that cannot be written is EFAULT, wherever the range is.
            if a[1] == 0 {
                return Sys::ok(0);
            }
            let end = a[0].wrapping_add(a[1]);
            let lo = vm::round_down(a[0]);
            let hi = vm::round_up(end);
            if end < a[0] || hi < end {
                return Sys::fail(d::EINVAL_);
            }
            let pages = (hi - lo) / vm::kPage;
            let mut out = [0u8; 256];
            let mut filled = 0usize;
            let mut written = 0u64;
            let host_page = unsafe { sysconf(_SC_PAGESIZE) } as u64;
            let per = vm::kPage / host_page; // host pages in a guest page
            for i in 0..pages {
                let mut hv = [0u8; 16];
                let mut in_core = false;
                let mut mapped = false;
                // The allocator says whether the guest has anything there (the host has the whole of
                // the guest's address space reserved, so it knows no hole).
                // Each page by itself: a range may begin inside the guest's space and end past it.
                let page = lo + i * vm::kPage;
                if (per as usize) <= hv.len() && vm::range_in_guest(page, vm::kPage) && !vm::is_free(page, vm::kPage) {
                    // The host refuses a range with a hole in it: one of its pages at a time.
                    for k in 0..per {
                        let at = gp::<c_void>(page + k * host_page);
                        if unsafe { mincore(at, host_page as usize, hv.as_mut_ptr().add(k as usize).cast()) } == 0 {
                            mapped = true;
                            in_core |= (hv[k as usize] & 1) != 0;
                        }
                    }
                }
                out[filled] = if mapped { u8::from(in_core) } else { 0x80 };
                filled += 1;
                if filled == out.len() || i + 1 == pages {
                    if !bsd_sysctl::copy_out(a[2] + written, out.as_ptr().cast(), filled) {
                        return Sys::fail(d::EFAULT_);
                    }
                    written += filled as u64;
                    filled = 0;
                }
            }
            Sys::ok(0)
        }
        B_madvise => {
            // MADV_ZERO (11): every guest page the range touches reads as zeroes afterwards, or the
            // call fails and malloc and WebKit clear the memory themselves. WebKit asks whether the
            // kernel knows this advice by giving it for a page it mapped PROT_NONE.
            if a[2] == 11 && a[1] != 0 {
                if !vm::range_in_guest(a[0], a[1]) {
                    return Sys::fail(d::EINVAL_);
                }
                let lo = vm::round_down(a[0]);
                match memobj::zero(lo, vm::round_up(a[0].wrapping_add(a[1])).wrapping_sub(lo)) {
                    0 => {}
                    2 => return Sys::fail(d::EPERM_),   // KERN_PROTECTION_FAILURE
                    6 => return Sys::fail(d::ENOMEM_),  // KERN_RESOURCE_SHORTAGE
                    8 => return Sys::fail(d::ENOTSUP_), // KERN_NO_ACCESS
                    _ => return Sys::fail(d::EINVAL_),  // KERN_INVALID_ADDRESS
                }
            }
            // MADV_FREE (5), MADV_FREE_REUSABLE (7): the contents are not needed any more (how
            // malloc gives freed pages back). Linux's MADV_FREE is the same promise: the pages
            // are dropped when memory is short, and a write before that keeps them. It takes
            // private anonymous memory only, which is the only kind this is safe for.
            if (a[2] == 5 || a[2] == 7) && a[1] != 0 && vm::range_in_guest(a[0], a[1]) {
                let plo = (a[0].wrapping_add(4095)) & !4095u64;
                let phi = (a[0].wrapping_add(a[1])) & !4095u64;
                if plo < phi {
                    unsafe {
                        madvise(gp(plo), (phi - plo) as usize, 8 /* MADV_FREE */)
                    };
                }
            }
            Sys::ok(0)
        }
        B_minherit | B_mlock | B_munlock => Sys::ok(0),
        B_msync => unsafe { host(msync(gp(a[0]), a[1] as usize, MS_SYNC)) },

        B_semget => crate::sysv_sem::get(a[0] as i32, a[1] as i32, a[2] as i32),
        B_semctl => crate::sysv_sem::control(a[0] as i32, a[1] as i32, a[2] as i32, a[3]),
        B_semop => crate::sysv_sem::operate(a[0] as i32, a[1], u64::from(a[2] as u32)),
        B_getpid => Sys::ok(proc::self_pid() as u64),
        B_getppid => proc::getppid(),
        B_posix_spawn => proc::posix_spawn(c, a),
        B_execve => proc::execve(c, a),
        B_fork => proc::fork(),
        B_wait4 | B_wait4_nocancel => proc::wait4(c, a),
        B_waitid | B_waitid_nocancel => proc::wait_id(c, a),
        B_pid_suspend => proc::suspend_resume(a[0] as i32, true),
        B_pid_resume => proc::suspend_resume(a[0] as i32, false),
        B_getuid => Sys::ok(unsafe { (*proc::cred()).ruid } as u64),
        B_geteuid => Sys::ok(unsafe { (*proc::cred()).euid } as u64),
        B_getgid => Sys::ok(unsafe { (*proc::cred()).rgid } as u64),
        B_getegid => Sys::ok(unsafe { (*proc::cred()).egid } as u64),
        B_issetugid => Sys::ok(unsafe { (*proc::cred()).sugid } as u64),
        B_thread_selfid => Sys::ok(unsafe { gettid() } as u64),
        B_getentropy => unsafe {
            // At most 256 bytes a call, checked before the buffer. The copy answers EFAULT for a
            // buffer that is not the guest's.
            let len = a[1] as usize;
            if len > 256 {
                return Sys::fail(d::EINVAL_);
            }
            if len == 0 {
                return Sys::ok(0);
            }
            let mut bytes = [0u8; 256];
            if getrandom(bytes.as_mut_ptr().cast(), len, 0) != len as isize {
                Sys::fail(d::EIO_)
            } else if bsd_sysctl::copy_out(a[0], bytes.as_ptr().cast(), len) {
                Sys::ok(0)
            } else {
                Sys::fail(d::EFAULT_)
            }
        },
        B_gettimeofday => unsafe {
            if (a[0] != 0 && !vm::range_in_guest(a[0], 16)) || (a[2] != 0 && !vm::range_in_guest(a[2], 8)) {
                return Sys::fail(d::EFAULT_);
            }
            let Some((tv, ticks)) = commpage::wall_sample() else {
                return Sys::fail(d::EIO_);
            };
            if a[0] != 0 {
                let v = [tv.tv_sec as i64, (tv.tv_nsec / 1_000) as i64];
                ptr::write_unaligned(gp::<[i64; 2]>(a[0]), v);
            }
            if a[2] != 0 {
                ptr::write_unaligned(gp::<u64>(a[2]), ticks);
            }
            Sys::ok2(0, 0)
        },
        B_getrlimit | B_setrlimit => unsafe { do_rlimit(num, a) },
        B_sigsuspend | B_sigsuspend_nocancel => {
            let err = signals::guest_sigsuspend(c.th, a[0] as u32);
            if err != 0 {
                Sys::fail(err)
            } else {
                Sys::ok(0)
            }
        }
        B_sigaction => {
            let err = signals::guest_sigaction(a[0] as c_int, a[1], a[2]);
            if err != 0 {
                Sys::fail(err)
            } else {
                Sys::ok(0)
            }
        }
        B_sigprocmask | B___pthread_sigmask => {
            let err = signals::guest_sigprocmask(c.th, a[0] as c_int, a[1], a[2]);
            if err != 0 {
                Sys::fail(err)
            } else {
                Sys::ok(0)
            }
        }
        B_sigaltstack => {
            let err = signals::guest_sigaltstack(c.th, a[0], a[1]);
            if err != 0 {
                Sys::fail(err)
            } else {
                Sys::ok(0)
            }
        }
        B___sigwait => Sys::ok(0),
        B_kill => proc::kill(c, a),
        B___pthread_kill => {
            ilog!(kMissing, "%s(%llu, %llu)", bsd_name(num).as_ptr(), a[0], a[1]);
            Sys::ok(0)
        }

        B_shared_region_check_np => {
            // -1 (DYLD_VM_END_MWL): dyld is done with map_with_linking_np.
            if a[0] == u64::MAX {
                return Sys::ok(0);
            }
            if !vm::range_in_guest(a[0], 8) {
                return Sys::fail(d::EFAULT_);
            }
            unsafe { ptr::write_unaligned(gp::<u64>(a[0]), (*loader::g_cache.get()).base) };
            Sys::ok(0)
        }
        B_csops | B_csops_audittoken => codesign::csops(c, a),
        B_ptrace => {
            // PT_DENY_ATTACH (31): no debugger is attached; accept cleanly.
            if a[0] == 31 {
                Sys::ok(0)
            } else {
                Sys::fail(d::EPERM_)
            }
        }
        B___mac_syscall => unsafe {
            let policy = if a[0] != 0 { Some(gstr(a[0])) } else { None };
            let policy_bytes = policy.map(CStr::to_bytes);
            let call = a[1] as u32;
            if policy_bytes == Some(b"AMFI") && call == 90 {
                // amfi_check_dyld_policy_self: allow everything (paths, interposing, printing).
                let args = ptr::read_unaligned(gp::<[u64; 2]>(a[2]));
                if args[1] != 0 {
                    ptr::write_unaligned(gp::<u64>(args[1]), 0x3ffu64);
                }
                return Sys::ok(0);
            }
            if policy_bytes == Some(b"AMFI") && call == 102 {
                // amfi_launch_constraint_matches_process(audit token, lwcr, size, result): every
                // process satisfies every constraint. The result (0x404 bytes) starts with the code,
                // 0 for a match.
                let result = ptr::read_unaligned(gp::<u64>(a[2] + 0x30));
                if !vm::range_in_guest(result, 4) {
                    return Sys::fail(d::EFAULT_);
                }
                ptr::write_unaligned(gp::<u32>(result), 0);
                return Sys::ok(0);
            }
            if policy_bytes == Some(b"Sandbox") && call == 4 {
                // sandbox_container_path_for_pid / _for_audit_token: {pid, pidversion, buffer, size,
                // is_audit_token}. Real XNU returns ENOTSUP when the process has no container, and
                // writes the container path + returns 0 when it does.
                if !vm::range_in_guest(a[2], 32) {
                    return Sys::fail(d::EFAULT_);
                }
                let args = ptr::read_unaligned(gp::<[u64; 4]>(a[2]));
                if args[3] != 0 && !vm::range_in_guest(args[2], args[3]) {
                    return Sys::fail(d::EFAULT_);
                }
                let mut cpath = [0u8; 512];
                if !proc::container_of_pid(args[0] as i32, &mut cpath) {
                    return Sys::fail(d::ENOTSUP_);
                }
                let need = cbuf(&cpath).to_bytes().len() + 1;
                if (args[3] as usize) < need {
                    return Sys::fail(d::ENOMEM_);
                }
                ptr::copy_nonoverlapping(cpath.as_ptr(), gp::<u8>(args[2]), need);
                return Sys::ok(0);
            }
            if policy_bytes == Some(b"Sandbox") && call == 0x42 {
                // sandbox_set_container_path_for_audit_token: {pid, pidversion, path_ptr}.
                if !vm::range_in_guest(a[2], 24) {
                    return Sys::fail(d::EFAULT_);
                }
                let args = ptr::read_unaligned(gp::<[u64; 3]>(a[2]));
                if args[2] != 0 && vm::range_in_guest(args[2], 1) {
                    proc::set_container(args[0] as i32, gstr(args[2]));
                }
                return Sys::ok(0);
            }
            if policy_bytes == Some(b"Sandbox") && matches!(call, 0 | 1 | 0x1e) {
                // sandbox_apply_bytecode, sandbox_init_with_parameters, sandbox_init_from_pid: the
                // process enters a sandbox. The profile is not evaluated (nothing is denied).
                proc::set_sandboxed();
                return Sys::ok(0);
            }
            if policy_bytes == Some(b"Sandbox") && call == 2 {
                // sandbox_check: {result*, pid, operation, type, ...}. The answer goes to result
                // (the caller presets 0): nonzero for "denied", or, with no operation, for "is
                // sandboxed".
                if !vm::range_in_guest(a[2], 24) {
                    return Sys::fail(d::EFAULT_);
                }
                let args = ptr::read_unaligned(gp::<[u64; 3]>(a[2]));
                if !vm::range_in_guest(args[0], 8) {
                    return Sys::fail(d::EFAULT_);
                }
                let result = u64::from(args[2] == 0 && proc::sandboxed(args[1] as i32));
                ptr::write_unaligned(gp::<u64>(args[0]), result);
                return Sys::ok(0);
            }
            if policy_bytes == Some(b"Sandbox") && call == 0x105 {
                // rootless_set_storage_class: {int64_t fd, const char* storage_class}. Writes the
                // com.apple.rootless extended attribute checked by rootless_check_datavault_flag.
                if !vm::range_in_guest(a[2], 16) {
                    return Sys::fail(d::EFAULT_);
                }
                let args = ptr::read_unaligned(gp::<[u64; 2]>(a[2]));
                let fd = args[0] as c_int;
                if args[1] == 0 {
                    return Sys::fail(d::EINVAL_);
                }
                let sc = gstr(args[1]);
                let r = fsetxattr(fd, c"user.com.apple.rootless".as_ptr(), sc.as_ptr().cast(), sc.to_bytes().len(), 0);
                if r < 0 && errno() != ENOTSUP && errno() != EOPNOTSUPP {
                    return Sys::fail(d::err(errno()));
                }
                return Sys::ok(0);
            }
            if policy_bytes == Some(b"Sandbox") && call == 5 {
                // SYSCALL_EXTENSION_ISSUE: {ext_class, type, subject, flags, out_buf, pid, pidversion}.
                // Callers (notably secinitd via sandbox_extension_issue_file_to_process) expect a
                // non-empty NUL-terminated token written into out_buf (libsystem_sandbox allocates 0x3ff0).
                if !vm::range_in_guest(a[2], 56) {
                    return Sys::fail(d::EFAULT_);
                }
                let args = ptr::read_unaligned(gp::<[u64; 7]>(a[2]));
                let cls = if args[0] != 0 { gstr(args[0]) } else { c"com.apple.app-sandbox.read-write" };
                let subj = if args[2] != 0 { gstr(args[2]) } else { c"" };
                let mut tok = [0u8; 2048];
                let n = snprintf(
                    tok.as_mut_ptr().cast(),
                    tok.len(),
                    c"%.*s%s;01;0;%s".as_ptr(),
                    SANDBOX_TOKEN_PREFIX.len() as c_int,
                    SANDBOX_TOKEN_PREFIX.as_ptr().cast::<c_char>(),
                    cls.as_ptr(),
                    subj.as_ptr(),
                );
                let len = if n > 0 && (n as usize) < tok.len() { n as usize + 1 } else { tok.len() };
                tok[len - 1] = 0;
                if !bsd_sysctl::copy_out(args[4], tok.as_ptr().cast(), len) {
                    return Sys::fail(d::EFAULT_);
                }
                // macOS secinitd issues this class to a specific pid after spawn. Its HOME is
                // still the user's home. A file extension alone does not make a container.
                if n > 0 && (n as usize) < tok.len() && cls.to_bytes() == SANDBOX_CONTAINER_CLASS {
                    proc::issue_container(args[5] as i32, subj);
                }
                return Sys::ok(0);
            }
            if policy_bytes == Some(b"Sandbox") && call == 6 {
                // SYSCALL_EXTENSION_CONSUME: {token, token_len, int64_t* handle_out}.
                if !vm::range_in_guest(a[2], 24) {
                    return Sys::fail(d::EFAULT_);
                }
                let args = ptr::read_unaligned(gp::<[u64; 3]>(a[2]));
                if args[2] != 0 {
                    static NEXT_EXT_HANDLE: AtomicI64 = AtomicI64::new(1);
                    let h = NEXT_EXT_HANDLE.fetch_add(1, Ordering::Relaxed);
                    if !bsd_sysctl::copy_out(args[2], ptr::from_ref(&h).cast(), size_of::<i64>()) {
                        return Sys::fail(d::EFAULT_);
                    }
                }
                // The length includes the trailing NUL. Match the exact class and the path
                // previously issued to this process before publishing it to call 4.
                let mut tok = [0u8; 2048];
                if args[1] <= tok.len() as u64
                    && bsd_sysctl::copy_in(tok.as_mut_ptr().cast(), args[0], args[1] as usize)
                {
                    if let Some(path) = parse_container_extension_token(&tok[..args[1] as usize]) {
                        proc::consume_container(path);
                    }
                }
                return Sys::ok(0);
            }
            if policy_bytes == Some(b"Sandbox") {
                return Sys::ok(0);
            }
            if policy_bytes == Some(b"Quarantine") {
                if call == 87 {
                    return Sys::ok(0); // qtn_proc_apply_to_self
                }
                // macOS xpcproxy sets up process responsibility here. Like call 87 this
                // is a setter, not a query for an existing quarantine attribute.
                if call == 181 {
                    return Sys::ok(0);
                }
                return Sys::fail(d::ENOATTR_); // no quarantine attribute on proc/file
            }
            ilog!(kMissing, "__mac_syscall %s %u", policy.unwrap_or(c"?").as_ptr(), call);
            Sys::fail(d::ENOSYS_)
        },
        B_sysctl => bsd_sysctl::sysctl(c, a),
        B_sysctlbyname => bsd_sysctl::sysctlbyname(c, a),
        B_bsdthread_register => unsafe {
            let reg = &mut *threads::g_reg.get();
            reg.thread_start = a[0];
            reg.wqthread = a[1];
            reg.pthread_size = a[2];
            if a[3] != 0 && a[4] >= 56 {
                let data = gp::<u8>(a[3]);
                reg.tsd_offset = ptr::read_unaligned(data.add(24).cast::<u32>());
                reg.mach_thread_self_offset = ptr::read_unaligned(data.add(32).cast::<u32>());
                // main_qos: the main thread's QoS as a pthread priority. A thread without one is
                // given the legacy class when it registers (qos_class_main() is then
                // QOS_CLASS_DEFAULT, never unspecified). XNU starts an app's main thread at
                // user-interactive instead; spawn's process type is not kept here to tell.
                let main_qos: u64 = (1u64 << (8 + 4 - 1)) | 0xff;
                let hint: u64 = 0x16f00_0000;
                ptr::write_unaligned(data.add(16).cast::<u64>(), main_qos);
                ptr::write_unaligned(data.add(40).cast::<u64>(), hint); // stack_addr_hint
                let policy: u32 = 0x100; // ulock-based mutexes, first-fit
                ptr::write_unaligned(data.add(48).cast::<u32>(), policy);
            }
            threads::registered();
            // FINEPRIO | BSDTHREADCTL | SETSELF | QOS_MAINTENANCE | DISPATCHFUNC | KEVENT |
            // QOS_DEFAULT (no WORKLOOP: libdispatch then delivers events with kevent threads)
            Sys::ok(0x4000_00df) // + WORKLOOP
        },
        B_kqueue | B_guarded_kqueue_np => kevent::kqueue_create(),
        B_kevent => kevent::kevent(c, 363, a),
        B_kevent64 => kevent::kevent(c, 369, a),
        B_kevent_qos => kevent::kevent(c, 374, a),
        B_kevent_id => kevent::kevent(c, 375, a),
        B_kqueue_workloop_ctl => kevent::workloop_ctl(a),
        B_bsdthread_create => threads::bsdthread_create(c, a),
        B_bsdthread_terminate => threads::bsdthread_terminate(c, a),
        B_workq_open => Sys::ok(0),
        B_workq_kernreturn => threads::workq_kernreturn(c, a),
        B_bsdthread_ctl if a[0] == 0x800 => qos_max_parallelism(a[1], a[2], a[3]),
        B_bsdthread_ctl => {
            // BSDTHREAD_CTL_SET_SELF (0x100) / BSDTHREAD_CTL_SET_QOS (0x10): sync Linux nice tier to Darwin QoS.
            let cmd = a[0];
            if features::on(Feature::QosPolicy) {
                // SET_SELF (priority, voucher, flags); the override commands and the retired ones do nothing.
                if cmd == 0x100 {
                    match qos::decode_set_self(a[1], a[3]) {
                        Ok(Some(change)) => threads::change_own_state(change),
                        Ok(None) => {}
                        Err(()) => return Sys::fail(d::EINVAL_),
                    }
                }
            } else if cmd == 0x100 {
                threads::apply_qos_nice_for_priority(a[1]);
            } else if cmd == 0x10 {
                threads::apply_qos_nice_for_priority(a[2]);
            }
            Sys::ok(0)
        }
        B___semwait_signal | B___semwait_signal_nocancel => {
            // (cond_sem, mutex_sem, timeout, relative, tv_sec, tv_nsec): nanosleep and the
            // legacy condition variables.
            let cond = a[0] as u32;
            let mutex = a[1] as u32;
            if mutex != 0 {
                ipc::semaphore_signal(mutex, false);
            }
            let mut ns: i64 = -1;
            if a[2] != 0 {
                let mut sec = a[4] as i64;
                let mut nsec = a[5] as i64;
                if sec < 0 {
                    sec = 0;
                }
                if nsec < 0 {
                    nsec = 0;
                }
                if sec > i64::MAX / 1_000_000_000 - 1 {
                    ns = i64::MAX;
                } else {
                    let s = sec * 1_000_000_000;
                    ns = if nsec > i64::MAX - s { i64::MAX } else { s + nsec };
                }
            }
            if cond != 0 {
                let kr = ipc::semaphore_wait(cond, ns);
                if kr == 0 {
                    return Sys::ok(0);
                }
                if kr == 49 {
                    return Sys::fail(d::ETIMEDOUT_);
                }
                // KERN_ABORTED: a signal ended the wait, which XNU reports as EINTR; a
                // destroyed semaphore is EINVAL.
                return Sys::fail(if kr == 14 { d::EINTR_ } else { d::EINVAL_ });
            }
            if ns > 0 {
                let ts = timespec { tv_sec: (ns / 1_000_000_000) as time_t, tv_nsec: (ns % 1_000_000_000) as c_long };
                if unsafe { nanosleep(&ts, ptr::null_mut()) } < 0 && errno() == EINTR {
                    return Sys::fail(d::EINTR_);
                }
            }
            Sys::fail(d::ETIMEDOUT_)
        }
        B_gettid => {
            // gettid(uid*, gid*): the real ids of the identity the calling thread assumed (settid).
            // A thread that assumed none has none to give: ESRCH, and neither pointer is written, as
            // XNU's gettid (bsd/kern/kern_prot.c). Otherwise each id is copied out. An address that
            // is not the guest's is EFAULT here, on purpose: XNU's suword fails with -1, which its
            // arm64 dispatch takes as ERESTART and runs the call again, so the caller never gets
            // past it; EFAULT lets it go on.
            if !proc::assumed_identity() {
                return Sys::fail(d::ESRCH_);
            }
            let cr = unsafe { &*proc::cred() };
            if !bsd_sysctl::copy_out(a[0], ptr::from_ref(&cr.ruid).cast(), size_of::<u32>())
                || !bsd_sysctl::copy_out(a[1], ptr::from_ref(&cr.rgid).cast(), size_of::<u32>())
            {
                return Sys::fail(d::EFAULT_);
            }
            Sys::ok(0)
        }
        B_psynch_mutexwait => psynch_mutexwait(a[0]),
        B_psynch_mutexdrop => psynch_mutexdrop(a[0]),
        B_psynch_cvwait => unsafe { psynch_cvwait(a) },
        B_psynch_cvsignal => unsafe { psynch_cvsignal(a) },
        B_psynch_cvbroad => unsafe { psynch_cvwake(a[0], true) },
        B_psynch_cvclrprepost => Sys::ok(0),
        B_psynch_rw_rdlock => psynch_rw_lock(0, a),
        B_psynch_rw_wrlock => psynch_rw_lock(1, a),
        B_psynch_rw_unlock => psynch_rw_unlock(a),
        B_ulock_wait => unsafe { do_ulock_wait(a[0] as u32, a[1], a[2], a[3].wrapping_mul(1000)) },
        B_ulock_wait2 => unsafe { do_ulock_wait(a[0] as u32, a[1], a[2], a[3]) },
        B_ulock_wake => unsafe { do_ulock_wake(a[0] as u32, a[1]) },
        B_mach_eventlink_signal => eventlink_result(ipc::eventlink_signal(a[0] as u32), 0),
        B_mach_eventlink_wait_until => eventlink_wait_trap(a, false),
        B_mach_eventlink_signal_wait_until => eventlink_wait_trap(a, true),
        B_kdebug_trace64 | B_kdebug_trace | B_kdebug_trace_string => Sys::ok(0),
        B_kdebug_typefilter => Sys::fail(d::EINVAL_),
        B_terminate_with_payload if a[0] as i32 != proc::self_pid() => {
            let reason = if a[5] != 0 { unsafe { gstr(a[5]) } } else { c"" };
            proc::terminate_with_payload(a[0] as i32, a[1] as u32, a[2], a[6], reason)
        }
        B_terminate_with_payload | B_abort_with_payload => unsafe {
            // abort_with_payload(reason_namespace, reason_code, payload, size, reason_string, flags)
            let str_addr = if num == B_abort_with_payload { a[4] } else { a[5] };
            let reason = if str_addr != 0 { gstr(str_addr) } else { c"" };
            let exe = cbuf(&*crate::g_exe_path.get());
            logf!(
                "ikernel: %s (pid %d %s) namespace %llu code %#llx: %s",
                bsd_name(num).as_ptr(),
                proc::self_pid(),
                exe.as_ptr(),
                a[if num == B_abort_with_payload { 0 } else { 1 }],
                a[if num == B_abort_with_payload { 1 } else { 2 }],
                reason.as_ptr()
            );
            signals::log_guest_frames(*c.x().add(29));
            signals::log_crash_messages();
            proc::on_exit(6);
            _exit(134)
        },
        B_fsgetpath | B_fsgetpath_ext => unsafe {
            // fsgetpath(buf, size, fsid_t*, objid) / fsgetpath_ext(buf, size, fsid_t*, objid, flags)
            let fsid = ptr::read_unaligned(gp::<[u32; 2]>(a[2]));
            let mut cached = [0u8; path::kMax];
            let mut known = loader::known_path(u64::from(fsid[0]), a[3]);
            if known.is_none() && bsd_fs::lookup_inode_path(fsid[0] as i32, a[3], &mut cached) {
                let mut hp = [0u8; path::kMax];
                let mut st = zeroed::<libc::stat>();
                if path::resolve(cbuf(&cached), false, &mut hp, None, None) == 0
                    && lstat(cbuf(&hp).as_ptr(), &mut st) == 0
                    && bsd_fs::volume_dev(cbuf(&hp)) == fsid[0] as i32
                    && st.st_ino as u64 == a[3]
                {
                    known = Some(cbuf(&cached));
                }
            }
            // Object 2 is a volume's root directory (Foundation finds the volume of a file
            // this way before replacing it atomically).
            if known.is_none() && a[3] == 2 {
                known = bsd_fs::mount_point(fsid[0] as i32);
            }
            let Some(known) = known else {
                ilog!(kMissing, "fsgetpath dev %#x ino %llu", fsid[0], a[3]);
                return Sys::fail(d::ENOENT_);
            };
            let len = known.to_bytes().len() + 1;
            if (len as u64) > a[1] {
                return Sys::fail(d::ENOSPC_);
            }
            ptr::copy_nonoverlapping(known.as_ptr().cast::<u8>(), gp::<u8>(a[0]), len);
            Sys::ok(len as u64)
        },
        B_crossarch_trap => Sys::fail(d::ENOTSUP_),
        B_fsctl | B_ffsctl => {
            // (path or fd, request, data, options): file-system private requests (APFS 'J'
            // group, ...). Unhandled reads return zeroed status.
            let req = a[1] as u32;
            if req == bsd_fs::storage::APFSIOC_ENTITLED_RESERVE && bsd_fs::storage::capacity().is_some() {
                return bsd_fs::storage::reserve_query(num == B_ffsctl, a[0], a[2]);
            }
            if let Some(result) = bsd_fs::attribution::request(req, num == B_ffsctl, a[0], a[2]) {
                return result;
            }
            let len = (req >> 16) & 0x1fff;
            ilog!(
                kMissing,
                "%s request %#x ('%c' %u, %u bytes): zeroes",
                bsd_name(num).as_ptr(),
                req,
                ((req >> 8) & 0xff) as c_int,
                req & 0xff,
                len
            );
            if req & 0x4000_0000 != 0 && a[2] != 0 && len != 0 {
                unsafe { ptr::write_bytes(gp::<u8>(a[2]), 0, len as usize) };
            }
            Sys::ok(0)
        }
        B_proc_info => bsd_proc::proc_info(c, a),
        B_proc_info_extended_id => bsd_proc::proc_info_extended_id(c, a),
        B___channel_open => crate::bt::channel_open(a),
        B___channel_get_info => crate::bt::channel_get_info(a),
        B___channel_sync => crate::bt::channel_sync(a),
        B___channel_get_opt => crate::bt::channel_get_opt(a),
        B___channel_set_opt => crate::bt::channel_set_opt(a),
        B_connect | B_connect_nocancel => {
            if let Some(res) = crate::bt::connect(a[0] as c_int, a[1], a[2]) {
                return res;
            }
            let mut r = Sys::default();
            if bsd_net::net_call(num, a, &mut r) {
                return r;
            }
            Sys::fail(d::ENOSYS_)
        }
        B_getsockopt | B_setsockopt => {
            if let Some(res) = crate::bt::sockopt(a[0] as c_int, a, num == B_getsockopt) {
                return res;
            }
            let mut r = Sys::default();
            if bsd_net::net_call(num, a, &mut r) {
                return r;
            }
            Sys::fail(d::ENOSYS_)
        }
        _ => {
            let mut r = Sys::default();
            if bsd_net::net_call(num, a, &mut r) {
                return r;
            }
            if bsd_fs::fs_call(c, num, a, &mut r) {
                return r;
            }
            if bsd_misc::misc_call(c, num, a, &mut r) {
                return r;
            }
            ilog!(kMissing, "bsd %s (%d)", bsd_name(num).as_ptr(), num);
            Sys::fail(d::ENOSYS_)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rlimit_infinity_converts_between_darwin_and_the_host() {
        assert_eq!(rlimit_to_host(RLIMIT_DATA, DARWIN_RLIM_INFINITY), libc::RLIM_INFINITY);
        assert_eq!(rlimit_to_host(RLIMIT_DATA, u64::MAX), libc::RLIM_INFINITY);
        assert_eq!(rlimit_to_host(RLIMIT_DATA, 4096), 4096);
        // An unlimited stack would move every later program to the legacy mmap layout.
        assert_eq!(rlimit_to_host(RLIMIT_STACK, u64::MAX), DARWIN_RLIM_INFINITY);
        assert_eq!(rlimit_to_host(RLIMIT_STACK, 8 << 20), 8 << 20);
        assert_eq!(rlimit_to_darwin(libc::RLIM_INFINITY), DARWIN_RLIM_INFINITY);
        assert_eq!(rlimit_to_darwin(4096), 4096);
    }

    #[test]
    fn audio_workgroups_and_qos_agree_with_the_advertised_cpu_count() {
        let cores = Sys::ok(bsd_sysctl::ncpu() as u64);
        for logical in 0..=1 {
            assert_eq!(qos_max_parallelism(0, 2 | logical, 0), cores);
            for qos in 1..=6 {
                assert_eq!(qos_max_parallelism(qos, logical, 0), cores);
            }
        }
        for (qos, flags, reserved) in [(0, 0, 0), (7, 0, 0), (1, 2, 0), (1, 8, 0), (1, 1, 1)] {
            assert_eq!(qos_max_parallelism(qos, flags, reserved), Sys::fail(d::EINVAL_));
        }
        assert_eq!(qos_max_parallelism(1, 4, 0), Sys::fail(d::ENOTSUP_));
    }

    #[test]
    fn termios_round_trip() {
        let mut lt: termios2 = unsafe { zeroed() };
        lt.c_iflag = IGNBRK | ICRNL | IXON | IUTF8;
        lt.c_oflag = OPOST | ONLCR | XTABS;
        lt.c_cflag = CS7 | CREAD | PARENB | CLOCAL | (B115200 << IBSHIFT) | B57600;
        lt.c_lflag = ECHO | ECHOE | ISIG | ICANON | NOFLSH;
        lt.c_cc[VINTR] = 3;
        lt.c_cc[VEOF] = 0; // Linux disabled -> Darwin 0xff
        lt.c_cc[VMIN] = 0; // raw -> stays 0
        lt.c_cc[VTIME] = 5;

        let dt = termios_to_darwin(&lt);
        assert_eq!(dt.iflag, 0x0001 | 0x0100 | 0x0200 | 0x4000);
        assert_eq!(dt.oflag, 0x0001 | 0x0002 | 0x0004);
        assert_eq!(dt.cflag, 0x0200 | 0x0800 | 0x1000 | 0x8000);
        assert_eq!(dt.lflag, 0x0008 | 0x0002 | 0x0080 | 0x0100 | 0x8000_0000);
        assert_eq!(dt.cc[8], 3);
        assert_eq!(dt.cc[0], 0xff);
        assert_eq!(dt.cc[16], 0);
        assert_eq!(dt.cc[17], 5);
        assert_eq!(dt.ispeed, 115200);
        assert_eq!(dt.ospeed, 57600);

        let mut rt: termios2 = unsafe { zeroed() };
        termios_to_linux(&dt, &mut rt);
        assert_eq!(rt.c_iflag, lt.c_iflag);
        assert_eq!(rt.c_oflag, lt.c_oflag);
        assert_eq!(rt.c_cflag, lt.c_cflag);
        assert_eq!(rt.c_lflag, lt.c_lflag);
        assert_eq!(rt.c_cc[VINTR], 3);
        assert_eq!(rt.c_cc[VEOF], 0);
        assert_eq!(rt.c_cc[VMIN], 0);
        assert_eq!(rt.c_cc[VTIME], 5);
        assert_eq!((rt.c_ispeed, rt.c_ospeed), (115200, 57600));

        let follows_output = DarwinTermios { ispeed: 0, ..dt };
        termios_to_linux(&follows_output, &mut rt);
        assert_eq!(rt.c_cflag & CIBAUD, 0);
        assert_eq!((rt.c_ispeed, rt.c_ospeed), (57600, 57600));
        assert_eq!(termios_to_darwin(&rt).ispeed, 57600);
    }

    #[test]
    fn rlimit_set_checks() {
        let limit = |cur, max| rlimit { rlim_cur: cur, rlim_max: max };
        for superuser in [false, true] {
            assert_eq!(check_set_rlimit(&limit(5, 4), 9, superuser), d::EINVAL_);
            assert_eq!(check_set_rlimit(&limit(4, 9), 9, superuser), 0);
            assert_eq!(check_set_rlimit(&limit(1, 2), 9, superuser), 0);
        }
        assert_eq!(check_set_rlimit(&limit(4, 10), 9, false), d::EPERM_);
        assert_eq!(check_set_rlimit(&limit(10, 10), 9, false), d::EPERM_);
        assert_eq!(check_set_rlimit(&limit(10, 10), 9, true), 0);
        assert_eq!(check_set_rlimit(&limit(4, DARWIN_RLIM_INFINITY), DARWIN_RLIM_INFINITY, false), 0);
        assert_eq!(rlimit_resource(0x2000), None);
    }

    #[test]
    fn rlimit_mapping() {
        assert_eq!(rlimit_resource(0), Some(RLIMIT_CPU));
        assert_eq!(rlimit_resource(8), Some(RLIMIT_NOFILE));
        assert_eq!(rlimit_resource(0x1008), Some(RLIMIT_NOFILE));
        assert_eq!(rlimit_resource(9), None);
    }

    #[test]
    fn ulock_and_eventlink_helpers() {
        assert!(!ulock_shared(1));
        assert!(!ulock_shared(2));
        assert!(ulock_shared(3));
        assert!(ulock_shared(4));
        assert!(!ulock_shared(5));
        assert!(ulock_shared(6));

        assert!(!ulock_64(1));
        assert!(!ulock_64(2));
        assert!(!ulock_64(3));
        assert!(ulock_64(4));
        assert!(ulock_64(5));
        assert!(ulock_64(6));

        assert_eq!(ulock_result(1, 0, 42), Sys::ok(42));
        assert_eq!(ulock_result(1, d::ETIMEDOUT_, 0), Sys::fail(d::ETIMEDOUT_));
        assert_eq!(ulock_result(0x0100_0001, d::ETIMEDOUT_, 0), Sys::ok((-(d::ETIMEDOUT_ as i64)) as u64));

        assert_eq!(eventlink_result(0x12, 0x00ab_cdef_1234_5678), Sys::ok(0x12ab_cdef_1234_5678));
        assert_eq!(eventlink_result(0x31, u64::MAX), Sys::ok(0x31ff_ffff_ffff_ffff));
    }

    #[test]
    fn rw_seq_arithmetic() {
        assert!(rw_lower(0x100, 0x200));
        assert!(rw_higher(0x200, 0x100));
        assert!(rw_same(0x201, 0x2ff));
        assert_eq!(rw_diff(0x500, 0x200), 3);
        // Wrap-around across 32-bit sequence boundary.
        assert!(rw_lower(0xffff_ff00, 0x0000_0100));
        assert!(rw_higher(0x0000_0100, 0xffff_ff00));
        assert_eq!(rw_diff(0x0000_0100, 0xffff_ff00), 2);
    }

    #[test]
    fn container_extension_token_parsing() {
        let mut valid = Vec::new();
        valid.extend_from_slice(SANDBOX_TOKEN_PREFIX);
        valid.extend_from_slice(SANDBOX_CONTAINER_CLASS);
        valid.extend_from_slice(SANDBOX_TOKEN_SUFFIX);
        valid.extend_from_slice(b"/Users/mobile/Library/Containers/app\0");
        assert_eq!(parse_container_extension_token(&valid), Some(c"/Users/mobile/Library/Containers/app"));

        // Missing trailing NUL is rejected.
        assert_eq!(parse_container_extension_token(&valid[..valid.len() - 1]), None);

        // Embedded NUL before final byte is rejected.
        let mut embedded = valid.clone();
        embedded.push(0);
        assert_eq!(parse_container_extension_token(&embedded), None);

        // Non-container extension class is rejected.
        let mut other = Vec::new();
        other.extend_from_slice(SANDBOX_TOKEN_PREFIX);
        other.extend_from_slice(b"com.apple.app-sandbox.read-write");
        other.extend_from_slice(SANDBOX_TOKEN_SUFFIX);
        other.extend_from_slice(b"/Users/mobile/file\0");
        assert_eq!(parse_container_extension_token(&other), None);
    }
}
