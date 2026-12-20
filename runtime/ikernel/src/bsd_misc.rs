// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/bsd_misc.cpp (G1): policy, accounting, and diagnostics calls.

use core::cell::Cell;
use core::ffi::c_int;
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicPtr, AtomicU32, AtomicU64, Ordering};
use std::collections::BTreeMap;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::sync::OnceLock;

use crate::bsd_net;
use crate::darwin as d;
use crate::gen::*;
use crate::identity;
use crate::ipc;
use crate::kevent;
use crate::mig::Kobj;
use crate::proc;
use crate::shm::{Hold, Lock};
use crate::sys::errno;
use crate::trap::{Ctx, Sys};

fn gp<T>(addr: u64) -> *mut T {
    addr as usize as *mut T
}

// The reference uses memcpy for these guest buffers, which need not be aligned.
unsafe fn read_guest<T: Copy>(addr: u64) -> T {
    unsafe { gp::<T>(addr).read_unaligned() }
}

unsafe fn write_guest<T: Copy>(addr: u64, value: T) {
    unsafe { gp::<T>(addr).write_unaligned(value) }
}

static NEXT_COALITION: AtomicU64 = AtomicU64::new(100);

#[repr(C)]
struct PersonaTable {
    lock: Lock,
    next_id: u32,
    n: c_int,
    info: [[u8; 348]; 64], // struct kpersona_info
}

#[repr(C)]
struct AuditSession {
    used: bool,
    asid: i32,
    auid: i32,
    mask_s: u32,
    mask_f: u32,
    termid: [u8; 24],
    flags: u64,
}

#[repr(C)]
struct AuditTable {
    lock: Lock,
    next_asid: i32,
    sessions: [AuditSession; 128],
}

static PERSONAS: AtomicPtr<PersonaTable> = AtomicPtr::new(ptr::null_mut());
static AUDIT: AtomicPtr<AuditTable> = AtomicPtr::new(ptr::null_mut());

fn audit_table() -> *mut AuditTable {
    let mut t = AUDIT.load(Ordering::Acquire);
    if t.is_null() {
        t = proc::shared_slot(c"audit", size_of::<AuditTable>()).cast();
        // SAFETY: shared_slot returns the shared audit table, initialized under its lock.
        unsafe {
            let _hold = Hold::new(&(*t).lock);
            if (*t).next_asid == 0 {
                (*t).next_asid = 100001;
                let s = &mut (*t).sessions[0];
                s.used = true;
                s.asid = 100000;
                s.auid = -1;
                s.flags = 0x1; // AU_SESSION_FLAG_IS_INITIAL
            }
        }
        AUDIT.store(t, Ordering::Release);
    }
    t
}

fn audit_find_locked(sessions: &mut [AuditSession; 128], asid: i32) -> Option<&mut AuditSession> {
    sessions.iter_mut().find(|s| s.used && s.asid == asid)
}

fn audit_alloc_locked(sessions: &mut [AuditSession; 128], asid: i32) -> Option<&mut AuditSession> {
    if let Some(i) = sessions.iter().position(|s| s.used && s.asid == asid) {
        return Some(&mut sessions[i]);
    }
    let s = sessions.iter_mut().find(|s| !s.used)?;
    // SAFETY: all-zero is valid for this integer/bool record, and matches memset in the reference.
    unsafe { ptr::write_bytes(s, 0, 1) };
    s.used = true;
    s.asid = asid;
    s.auid = -1;
    Some(s)
}

unsafe fn audit_write_addr(s: &AuditSession, dst: u64, len: usize) {
    // SAFETY: caller supplies len writable guest bytes.
    unsafe {
        gp::<u8>(dst).write_bytes(0, len);
        if len >= 4 {
            write_guest(dst, s.auid);
        }
        if len >= 12 {
            write_guest(dst + 4, s.mask_s);
            write_guest(dst + 8, s.mask_f);
        }
        if len >= 36 {
            write_guest(dst + 12, s.termid);
        }
        if len >= 40 {
            write_guest(dst + 36, s.asid);
        }
        if len >= 48 {
            write_guest(dst + 40, s.flags);
        }
    }
}

fn persona_fill(info: &mut [u8; 348], id: u32, kind: i32, uid: u32, name: &[u8]) {
    info.fill(0);
    info[..4].copy_from_slice(&2u32.to_ne_bytes()); // PERSONA_INFO_V2
    info[4..8].copy_from_slice(&id.to_ne_bytes());
    info[8..12].copy_from_slice(&kind.to_ne_bytes());
    info[12..16].copy_from_slice(&uid.to_ne_bytes()); // gid
    info[84..88].copy_from_slice(&uid.to_ne_bytes()); // gmuid
    let n = name.len().min(255);
    info[88..88 + n].copy_from_slice(&name[..n]);
    info[344..348].copy_from_slice(&uid.to_ne_bytes());
}

fn personas() -> *mut PersonaTable {
    let mut t = PERSONAS.load(Ordering::Acquire);
    if t.is_null() {
        t = proc::shared_slot(c"personas", size_of::<PersonaTable>()).cast();
        if t.is_null() {
            return t;
        }
        // SAFETY: shared_slot returns the shared persona table, initialized under its lock.
        unsafe {
            let _hold = Hold::new(&(*t).lock);
            if (*t).n == 0 {
                persona_fill(&mut (*t).info[0], 1000, 5, 501, b"mobile");
                persona_fill(&mut (*t).info[1], 1001, 6, 0, b"systemproxy");
                (*t).n = 2;
                (*t).next_id = 2;
                if identity::watch() {
                    persona_fill(&mut (*t).info[2], proc::kSystemPersona, 4, 0, b"system");
                    (*t).n = 3;
                }
            }
        }
        PERSONAS.store(t, Ordering::Release);
    }
    t
}

// A Mach fileport retains an open file description, even after its creating
// process exits. A private descriptor table in the first ikernel process
// owns those references. Children inherit only the request socket. SCM_RIGHTS
// preserves offsets, pipes and sockets without looking up another PID's fd.
static FILEPORTS: OnceLock<Result<FileportSocket, c_int>> = OnceLock::new();
const FILEPORT_LIMIT: usize = 4096;
const FILEPORT_MIN_FD: c_int = 2000;
const PUT: u64 = 1;
const GET: u64 = 2;
const RELEASE: u64 = 3;

#[repr(C)]
struct FileportChannel {
    lock: Lock,
    serial: AtomicU64,
}

#[derive(Debug)]
struct FileportSocket {
    fd: OwnedFd,
    inode: libc::ino_t,
}

impl FileportSocket {
    fn inode(fd: c_int) -> Result<libc::ino_t, c_int> {
        // SAFETY: fstat writes to the local stat record.
        unsafe {
            let mut st: libc::stat = core::mem::zeroed();
            if libc::fstat(fd, &mut st) != 0 || st.st_mode & libc::S_IFMT != libc::S_IFSOCK {
                return Err(libc::EBADF);
            }
            Ok(st.st_ino)
        }
    }

    fn checked(&self) -> Result<c_int, c_int> {
        // A guest spawn action can explicitly replace even a high descriptor.
        // Never direct a later request to an unrelated socket at that number.
        let fd = self.fd.as_raw_fd();
        (Self::inode(fd)? == self.inode).then_some(fd).ok_or(libc::EBADF)
    }
}

// SOCK_SEQPACKET preserves a header and its optional descriptor as a unit.
// Requests carry [operation, generation key, serial], replies [errno, key, serial].
type Packet = [u64; 3];

fn send_packet(socket: c_int, mut packet: Packet, fd: Option<c_int>) -> Result<(), c_int> {
    // SAFETY: the iovec and aligned ancillary storage stay live for sendmsg.
    unsafe {
        let mut control = [0u64; 3];
        let mut io = libc::iovec { iov_base: packet.as_mut_ptr().cast(), iov_len: size_of::<Packet>() };
        let mut msg: libc::msghdr = core::mem::zeroed();
        msg.msg_iov = &mut io;
        msg.msg_iovlen = 1;
        if let Some(fd) = fd {
            let bytes = size_of::<c_int>() as u32;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(bytes) as _;
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(bytes) as _;
            libc::CMSG_DATA(c).cast::<c_int>().write(fd);
        }
        loop {
            let n = libc::sendmsg(socket, &msg, libc::MSG_NOSIGNAL);
            if n >= 0 {
                return if n as usize == size_of::<Packet>() { Ok(()) } else { Err(libc::EIO) };
            }
            if errno() != libc::EINTR {
                return Err(errno());
            }
        }
    }
}

fn recv_packet(socket: c_int, flags: c_int) -> Result<(Packet, Option<OwnedFd>), c_int> {
    // SAFETY: aligned storage for one header plus one fd. Take ownership of
    // received descriptors immediately, including those in abandoned replies.
    unsafe {
        let mut packet = [0u64; 3];
        let mut control = [0u64; 3];
        let mut io = libc::iovec { iov_base: packet.as_mut_ptr().cast(), iov_len: size_of::<Packet>() };
        let mut msg: libc::msghdr = core::mem::zeroed();
        msg.msg_iov = &mut io;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_LEN(size_of::<c_int>() as u32) as _;
        let n = loop {
            let n = libc::recvmsg(socket, &mut msg, flags);
            if n >= 0 {
                break n as usize;
            }
            if errno() != libc::EINTR {
                return Err(errno());
            }
        };
        let c = libc::CMSG_FIRSTHDR(&msg);
        let fd = (!c.is_null()
            && (*c).cmsg_type == libc::SCM_RIGHTS
            && (*c).cmsg_level == libc::SOL_SOCKET
            && (*c).cmsg_len == libc::CMSG_LEN(size_of::<c_int>() as u32) as _)
            .then(|| OwnedFd::from_raw_fd(libc::CMSG_DATA(c).cast::<c_int>().read()));
        if n != size_of::<Packet>() || msg.msg_flags & libc::MSG_TRUNC != 0 {
            return Err(libc::EIO);
        }
        Ok((packet, fd))
    }
}

extern "C" fn fileport_keeper(arg: *mut libc::c_void) -> *mut libc::c_void {
    serve_fileports(arg as c_int, FILEPORT_LIMIT)
}

/// Close every fd `>= 3` except `keep` in the calling thread's private fd table.
/// Used as a Linux < 5.9 fallback when `SYS_close_range` returns `ENOSYS` (e.g. Android 4.14 kernels).
unsafe fn close_other_fds_fallback(keep: c_int) -> c_int {
    // SAFETY: unsharing the thread's fd table isolates subsequent closes from sibling threads.
    if unsafe { libc::unshare(libc::CLONE_FILES) } != 0 {
        return errno();
    }
    let dir = unsafe { libc::opendir(c"/proc/self/fd".as_ptr()) };
    if !dir.is_null() {
        let dir_fd = unsafe { libc::dirfd(dir) };
        let mut to_close = Vec::new();
        loop {
            let ent = unsafe { libc::readdir(dir) };
            if ent.is_null() {
                break;
            }
            let name = unsafe { core::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
            if let Ok(s) = name.to_str() {
                if let Ok(fd) = s.parse::<c_int>() {
                    if fd >= 3 && fd != keep && fd != dir_fd {
                        to_close.push(fd);
                    }
                }
            }
        }
        unsafe { libc::closedir(dir) };
        for fd in to_close {
            unsafe { libc::close(fd) };
        }
        return 0;
    }
    let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    let max_fd = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } == 0 {
        (lim.rlim_cur as c_int).clamp(3, 4096)
    } else {
        1024
    };
    for fd in 3..max_fd {
        if fd != keep {
            unsafe { libc::close(fd) };
        }
    }
    0
}

fn serve_fileports(socket: c_int, capacity: usize) -> *mut libc::c_void {
    // Make a private fd table before accepting any rights. Even launchd's
    // children and concurrent spawn file actions cannot inherit or close them.
    const CLOSE_RANGE_UNSHARE: u32 = 2;
    // SAFETY: close_range with UNSHARE atomically separates this thread. The
    // second call can only close entries in the private copy, never the channel.
    // On Linux < 5.9 (e.g. 4.14 Treble kernels), fall back to unshare(CLONE_FILES) + /proc/self/fd.
    let status = unsafe {
        if libc::syscall(libc::SYS_close_range, socket as u32 + 1, u32::MAX, CLOSE_RANGE_UNSHARE) != 0 {
            let err = errno();
            if err == libc::ENOSYS || err == libc::EINVAL {
                close_other_fds_fallback(socket)
            } else {
                err
            }
        } else if socket > 3 && libc::syscall(libc::SYS_close_range, 3u32, socket as u32 - 1, 0u32) != 0 {
            errno()
        } else {
            0
        }
    };
    if send_packet(socket, [status as u64, 0, 0], None).is_err() || status != 0 {
        return ptr::null_mut();
    }
    let mut files = BTreeMap::<u64, OwnedFd>::new();
    while let Ok(([op, key, serial], fd)) = recv_packet(socket, libc::MSG_CMSG_CLOEXEC) {
        if op == RELEASE {
            files.remove(&key);
            continue;
        }
        if op == PUT && files.len() >= capacity {
            for old in ipc::retired_fileports(files.keys()) {
                files.remove(&old);
            }
        }
        let result = match op {
            PUT if !ipc::fileport_live(key) || files.contains_key(&key) => Err(libc::EINVAL),
            PUT if files.len() >= capacity => Err(libc::ENFILE),
            PUT => fd.ok_or(libc::EMFILE).map(|fd| {
                files.insert(key, fd);
                None
            }),
            GET => files.get(&key).map(|fd| Some(fd.as_raw_fd())).ok_or(libc::EINVAL),
            _ => Err(libc::EINVAL),
        };
        let (error, reply) = match result {
            Ok(fd) => (0, fd),
            Err(error) => (error, None),
        };
        if send_packet(socket, [error as u64, key, serial], reply).is_err() {
            break;
        }
    }
    ptr::null_mut()
}

fn start_fileports() -> Result<FileportSocket, c_int> {
    start_keeper(FILEPORT_MIN_FD, fileport_keeper)
}

fn start_keeper(
    min_fd: c_int,
    keeper: extern "C" fn(*mut libc::c_void) -> *mut libc::c_void,
) -> Result<FileportSocket, c_int> {
    // SAFETY: socketpair creates two fresh descriptors. Only the high client
    // endpoint lives past initialization in the guest-visible descriptor table.
    let (client, server) = unsafe {
        let mut pair = [-1; 2];
        if libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, pair.as_mut_ptr()) != 0 {
            return Err(errno());
        }
        let low = OwnedFd::from_raw_fd(pair[0]);
        let server = OwnedFd::from_raw_fd(pair[1]);
        let client = libc::fcntl(low.as_raw_fd(), libc::F_DUPFD_CLOEXEC, min_fd);
        if client < 0 {
            return Err(errno());
        }
        (OwnedFd::from_raw_fd(client), server)
    };
    let mut th = 0;
    let rc = crate::signals::create_host_thread(&mut th, ptr::null(), keeper, server.as_raw_fd() as *mut _);
    if rc != 0 {
        return Err(rc);
    }
    // SAFETY: the new thread is joinable and runs for the session's lifetime.
    unsafe { libc::pthread_detach(th) };
    // Keep server open here until the worker has its own descriptor table.
    let ([error, _, _], _) = recv_packet(client.as_raw_fd(), 0)?;
    if error == 0 {
        Ok(FileportSocket { inode: FileportSocket::inode(client.as_raw_fd())?, fd: client })
    } else {
        Err(error as c_int)
    }
}

pub fn init_fileports() {
    if let Err(err) = FILEPORTS.get_or_init(start_fileports) {
        logf!("ikernel: fileport keeper unavailable: errno %d", *err);
    }
}

fn fileport_request(op: u64, key: u64, fd: Option<c_int>) -> Result<Option<OwnedFd>, c_int> {
    let socket = FILEPORTS.get_or_init(start_fileports).as_ref().map_err(|e| *e)?;
    let channel = proc::shared_slot(c"fileports", size_of::<FileportChannel>()).cast::<FileportChannel>();
    // SAFETY: proc::init_first allocated the zeroed slot before any fork.
    let channel = unsafe { channel.as_ref() }.ok_or(libc::ENOMEM)?;
    // Only requests expecting a reply take this robust process-shared lock.
    // A killed client may leave a reply behind. Never deliver it to another.
    let _hold = Hold::new(&channel.lock);
    let socket = socket.checked()?;
    if fd == Some(socket) {
        return Err(libc::EBADF);
    }
    let serial = channel.serial.fetch_add(1, Ordering::Relaxed);
    send_packet(socket, [op, key, serial], fd)?;
    loop {
        let ([error, reply_key, reply_serial], fd) = recv_packet(socket, 0)?;
        if reply_serial == serial && reply_key == key {
            return if error == 0 { Ok(fd) } else { Err(error as c_int) };
        }
    }
}

pub fn fileport_gone(key: u64) {
    // Called after releasing the global IPC lock, including during task reap.
    if let Some(Ok(socket)) = FILEPORTS.get().map(|s| s.as_ref().map_err(|e| *e).and_then(FileportSocket::checked)) {
        let _ = send_packet(socket, [RELEASE, key, 0], None);
    }
}

pub fn fileport_local_gone(key: u64) {
    kevent::socket_fileport_gone(key);
    bsd_net::necp_fileport_gone(key);
}

fn fileport_makeport(fd: c_int, name_out: u64) -> Sys {
    if name_out == 0 {
        return Sys::fail(d::EFAULT_);
    }
    if kevent::is_kqueue(fd) {
        return Sys::fail(d::EINVAL_);
    }
    let (name, key) = ipc::fileport_create();
    // Snapshot local aliases before the round trip. The source fd may be
    // closed and reused by the time the keeper acknowledges the transfer.
    let socket = kevent::socket_to_fileport(fd, key);
    let necp = bsd_net::necp_to_fileport(fd, key);
    if (socket || necp) && !ipc::fileport_track_local(key) {
        fileport_local_gone(key);
        ipc::fileport_abort(name, key);
        return Sys::fail(d::EINVAL_);
    }
    if let Err(e) = fileport_request(PUT, key, Some(fd)) {
        ipc::fileport_abort(name, key);
        return Sys::fail(d::err(e));
    }
    // SAFETY: the guest supplies the result address.
    unsafe { write_guest(name_out, name) };
    Sys::ok(0)
}

fn fileport_makefd(name: u32) -> Sys {
    let Some(key) = ipc::fileport_key(name) else { return Sys::fail(d::EINVAL_) };
    let fd = match fileport_request(GET, key, None) {
        Ok(Some(fd)) => fd,
        Ok(None) => return Sys::fail(d::err(libc::EMFILE)), // SCM_RIGHTS truncated at RLIMIT_NOFILE
        Err(e) => return Sys::fail(d::err(e)),
    };
    kevent::socket_from_fileport(key, fd.as_raw_fd());
    bsd_net::necp_from_fileport(key, fd.as_raw_fd());
    Sys::ok(fd.into_raw_fd() as u64)
}

fn persona_call(a: &[u64]) -> Sys {
    // (operation, flags, kpersona_info* info, uid_t* id, size_t* idlen, char* path)
    let op = a[0] as u32;
    let t = personas();
    if t.is_null() {
        return Sys::fail(d::ENOMEM_);
    }
    let mut about = proc::self_pid();
    // SAFETY: guest input pointers follow the persona syscall ABI.
    unsafe {
        if op == 6 && a[3] != 0 {
            about = read_guest(a[3]);
        }
        if op == 10 && a[3] != 0 {
            about = read_guest(a[3] + 20);
        }
    }
    let current = proc::persona_of_pid(about);
    // SAFETY: t is the shared PersonaTable; fields are accessed only while _hold holds its lock.
    let _hold = unsafe { Hold::new(&(*t).lock) };
    let id_of = |info: &[u8; 348]| u32::from_ne_bytes(info[4..8].try_into().unwrap());
    let type_of = |info: &[u8; 348]| i32::from_ne_bytes(info[8..12].try_into().unwrap());
    let n = unsafe { (*t).n as usize };
    let info = unsafe { &mut (*t).info };
    match op {
        1 | 2 => {
            // ALLOC, PALLOC
            if a[2] == 0 || n >= 64 {
                return Sys::fail(d::EINVAL_);
            }
            // SAFETY: guest supplies 348-byte kpersona_info and optional id_out; lock is held.
            let (id, kind) = unsafe {
                let mut entry: [u8; 348] = read_guest(a[2]);
                let mut id = id_of(&entry);
                if id == 0 || id == u32::MAX {
                    id = 1000u32.wrapping_add((*t).next_id);
                    (*t).next_id = (*t).next_id.wrapping_add(1);
                }
                entry[4..8].copy_from_slice(&id.to_ne_bytes());
                info[n] = entry;
                (*t).n += 1;
                if a[3] != 0 {
                    write_guest(a[3], id);
                }
                (id, type_of(&entry))
            };
            ilog!(kLoad, "persona alloc id %u type %d", id, kind);
            Sys::ok(0)
        }
        3 => {
            // DEALLOC
            // SAFETY: optional guest id pointer; lock is held.
            let id: u32 = if a[3] != 0 { unsafe { read_guest(a[3]) } } else { 0 };
            if let Some(i) = info[..n].iter().position(|entry| id_of(entry) == id) {
                info.copy_within(i + 1..n, i);
                unsafe { (*t).n -= 1 };
                return Sys::ok(0);
            }
            Sys::fail(d::ESRCH_)
        }
        4 | 6 | 10 => {
            // GET, PIDINFO, PIDINFO by audit token
            for entry in &info[..n] {
                if id_of(entry) != current {
                    continue;
                }
                // SAFETY: guest output buffers follow the persona syscall ABI.
                unsafe {
                    if op == 4 && a[3] != 0 {
                        write_guest(a[3], current);
                    }
                    if op != 4 && a[2] != 0 {
                        write_guest(a[2], *entry);
                    }
                }
                return Sys::ok(0);
            }
            Sys::fail(d::ESRCH_)
        }
        5 => {
            // INFO (id 0 means the caller)
            // SAFETY: optional guest id input and info output pointers.
            let mut id: u32 = if a[3] != 0 { unsafe { read_guest(a[3]) } } else { 0 };
            if id == 0 {
                id = current;
            }
            for entry in &info[..n] {
                if id_of(entry) == id {
                    if a[2] != 0 {
                        unsafe { write_guest(a[2], *entry) };
                    }
                    return Sys::ok(0);
                }
            }
            Sys::fail(d::ESRCH_)
        }
        7 | 9 => {
            // FIND, FIND_BY_TYPE
            // SAFETY: guest pointers follow the persona FIND/FIND_BY_TYPE ABI.
            unsafe {
                let want_type: i32 = if op == 9 && a[2] != 0 { read_guest(a[2] + 8) } else { -1 };
                let cap: u64 = if a[4] != 0 { read_guest(a[4]) } else { 0 };
                let mut found = 0u64;
                for entry in &info[..n] {
                    if op == 9 && type_of(entry) != want_type {
                        continue;
                    }
                    if a[3] != 0 && found < cap {
                        write_guest(a[3] + 4 * found, id_of(entry));
                    }
                    found += 1;
                }
                if a[4] != 0 {
                    write_guest(a[4], found);
                }
            }
            Sys::ok(0)
        }
        _ => {
            ilog!(kMissing, "persona op %u", op);
            Sys::fail(d::ENOTSUP_)
        }
    }
}

/// The audit user id (auid) for an audit session id, or -1 (AU_DEFAUDITID).
pub fn audit_auid_of(asid: i32) -> i32 {
    let t = audit_table();
    let asid = if asid == 0 { 100000 } else { asid };
    // SAFETY: the audit table is shared and accessed only under its lock.
    unsafe {
        let _hold = Hold::new(&(*t).lock);
        audit_find_locked(&mut (*t).sessions, asid).map_or(-1, |s| s.auid)
    }
}

fn auditon(cmd: i32, addr: u64, len: usize) -> Sys {
    // SAFETY: the guest buffer follows the command ABI; the shared table is used under its lock.
    unsafe {
        match cmd {
            32 => {
                // A_GETSINFO_ADDR
                if addr == 0 || len < 48 {
                    return Sys::fail(d::EINVAL_);
                }
                let req: i32 = read_guest(addr + 36);
                let t = audit_table();
                let _hold = Hold::new(&(*t).lock);
                let asid = if req == 0 { proc::asid() } else { req };
                let Some(s) = audit_find_locked(&mut (*t).sessions, asid) else {
                    return Sys::fail(d::EINVAL_);
                };
                audit_write_addr(s, addr, len);
            }
            39 => {
                // A_GETSFLAGS
                if addr == 0 || len < 8 {
                    return Sys::fail(d::EINVAL_);
                }
                let t = audit_table();
                let _hold = Hold::new(&(*t).lock);
                let flags = audit_find_locked(&mut (*t).sessions, proc::asid()).map_or(0, |s| s.flags);
                write_guest(addr, flags);
            }
            40 => {
                // A_SETSFLAGS
                if addr == 0 || len < 8 {
                    return Sys::fail(d::EINVAL_);
                }
                let flags: u64 = read_guest(addr);
                let t = audit_table();
                let _hold = Hold::new(&(*t).lock);
                if let Some(s) = audit_alloc_locked(&mut (*t).sessions, proc::asid()) {
                    s.flags = flags;
                }
            }
            28 => {
                // A_GETPINFO_ADDR
                if addr == 0 || len < 44 {
                    return Sys::fail(d::EINVAL_);
                }
                let pid = read_guest(addr);
                let asid = proc::asid_of_pid(pid);
                let t = audit_table();
                let _hold = Hold::new(&(*t).lock);
                let Some(s) = audit_find_locked(&mut (*t).sessions, asid) else {
                    return Sys::fail(d::EINVAL_);
                };
                audit_write_addr(s, addr + 4, len - 4);
            }
            _ => {}
        }
    }
    Sys::ok(0)
}

fn setaudit_addr(addr: u64, len: u64) -> Sys {
    if addr == 0 || len < 48 {
        return Sys::fail(d::EINVAL_);
    }
    // SAFETY: the guest supplies at least 48 bytes; session records are updated under their lock.
    let new_asid = unsafe {
        let auid = read_guest(addr);
        let mask_s = read_guest(addr + 4);
        let mask_f = read_guest(addr + 8);
        let req_asid: i32 = read_guest(addr + 36);
        let flags = read_guest(addr + 40);
        let t = audit_table();
        let _hold = Hold::new(&(*t).lock);
        let new_asid = match req_asid {
            -1 => {
                // AU_ASSIGN_ASID
                let id = (*t).next_asid;
                (*t).next_asid = id.wrapping_add(1);
                id
            }
            0 => proc::asid(),
            id => id,
        };
        let Some(s) = audit_alloc_locked(&mut (*t).sessions, new_asid) else {
            return Sys::fail(d::ENOMEM_);
        };
        s.auid = auid;
        s.mask_s = mask_s;
        s.mask_f = mask_f;
        s.termid = read_guest(addr + 12);
        s.flags = flags;
        new_asid
    };
    proc::set_asid(new_asid);
    Sys::ok(0)
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CreateParams {
    id: u64,
    port: u32,
    flags: u32,
}

fn work_interval_ctl(a: &[u64]) -> Sys {
    // Joinable work intervals retain their flags in the port's data.
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let addr = a[2];
    let size_ok = addr != 0 && a[3] >= size_of::<CreateParams>() as u64;
    match a[0] as u32 {
        4 => {
            // CREATE2
            if !size_ok {
                return Sys::fail(d::EINVAL_);
            }
            // SAFETY: CREATE2 supplies an in/out CreateParams buffer.
            let mut p: CreateParams = unsafe { read_guest(addr) };
            p.id = (unsafe { libc::getpid() } as u64) << 32 | u64::from(NEXT.fetch_add(1, Ordering::SeqCst));
            p.port = if p.flags & 0x1 != 0 { ipc::kobject_port(Kobj::kWorkInterval, p.flags.into()) } else { 0 };
            unsafe { write_guest(addr, p) };
            Sys::ok(0)
        }
        9 => {
            // GET_FLAGS
            let mut flags = 0u64;
            let name = a[1] as u32;
            if !size_ok || ipc::kobject_of(name, Some(&mut flags)) != Kobj::kWorkInterval {
                return Sys::fail(d::EINVAL_);
            }
            // SAFETY: GET_FLAGS supplies an output CreateParams buffer.
            unsafe { write_guest(addr, CreateParams { id: 0, port: name, flags: flags as u32 }) };
            Sys::ok(0)
        }
        1 => Sys::fail(d::ENOTSUP_), // CREATE: removed from XNU
        _ => Sys::ok(0),
    }
}

fn iopolicysys(cmd: u64, addr: u64) -> Sys {
    static PROCESS: [[AtomicI32; 32]; 3] = [const { [const { AtomicI32::new(0) }; 32] }; 3];
    thread_local! {
        static THREAD: [Cell<i32>; 32] = const { [const { Cell::new(0) }; 32] };
    }
    if addr == 0 {
        return Sys::fail(d::EFAULT_);
    }
    // SAFETY: the guest supplies a struct _iopol_param_t of three int32_t values.
    let [scope, kind, policy]: [i32; 3] = unsafe { read_guest(addr) };
    if !(0..=2).contains(&scope) || !(0..32).contains(&kind) {
        return Sys::fail(d::EINVAL_);
    }
    let scope = scope as usize;
    let kind = kind as usize;
    match (cmd, scope) {
        (2, 1) => THREAD.with(|p| p[kind].set(policy)),
        (2, _) => PROCESS[scope][kind].store(policy, Ordering::Relaxed),
        (1, _) => {
            let value =
                if scope == 1 { THREAD.with(|p| p[kind].get()) } else { PROCESS[scope][kind].load(Ordering::Relaxed) };
            // SAFETY: the result field is the third int32_t in the guest buffer.
            unsafe { write_guest(addr + 8, value) };
        }
        _ => return Sys::fail(d::EINVAL_),
    }
    Sys::ok(0)
}

const MEMORYSTATUS_CMD_CONVERT_MEMLIMIT_MB: u32 = 28;

/// Returns true if n is one of the calls here, with its result in *out (declared in bsd.cpp).
pub fn misc_call(_c: &mut Ctx, n: c_int, a: &[u64], out: &mut Sys) -> bool {
    *out = match n {
        B_memorystatus_available_memory => Sys::ok(crate::mig::self_limit_bytes_remaining()),
        B_memorystatus_control if a[0] as u32 == MEMORYSTATUS_CMD_CONVERT_MEMLIMIT_MB => {
            // RunningBoard passes the signed MiB limit in flags. Non-positive
            // values request the task default, even when the task is idle.
            let limit = a[2] as i32;
            if proc::task_of_pid(a[1] as i32) < 0 {
                Sys::fail(d::ESRCH_)
            } else {
                Sys::ok(if limit > 0 { limit as u64 } else { crate::mig::default_task_limit_mb() })
            }
        }
        B_memorystatus_control => {
            let cmd = a[0] as u32;
            if cmd != 1 && cmd != 3 {
                ilog!(kTrap, "  memorystatus_control cmd %u pid %d", cmd, a[1] as c_int);
            }
            Sys::ok(0)
        }
        B_memorystatus_get_level => {
            if a[0] != 0 {
                // SAFETY: guest supplies a writable int32_t pointer.
                unsafe { write_guest(a[0], proc::memorystatus_level()) };
            }
            Sys::ok(0)
        }
        B_proc_rlimit_control
        | B_process_policy
        | B_proc_uuid_policy
        | B_usrctl
        | B_ledger
        | B_vfs_purge
        | B_sfi_ctl
        | B_sfi_pidctl
        | B_system_override
        | B_telemetry
        | B_log_data
        | B_debug_syscall_reject
        | B_debug_syscall_reject_config
        | B_coalition_ledger
        | B_objc_bp_assist_cfg_np
        | B_pid_shutdown_sockets => Sys::ok(0),
        B_auditon => auditon(a[0] as i32, a[1], a[2] as u32 as usize),
        B_setaudit_addr => setaudit_addr(a[0], a[1]),
        B_identitysvc => {
            // KAUTH_EXTLOOKUP_WORKER blocks waiting for identity requests.
            if a[0] == 2 {
                let mut never = 0u32;
                // SAFETY: futex(FUTEX_WAIT_PRIVATE) on a local stack word.
                unsafe {
                    libc::syscall(libc::SYS_futex, &mut never as *mut u32, 128, 0, ptr::null::<libc::timespec>());
                }
                Sys::fail(d::EINTR_)
            } else {
                Sys::ok(0)
            }
        }
        B_audit_session_join => {
            let mut asid = 0;
            if ipc::kobject_of(a[0] as u32, Some(&mut asid)) == Kobj::kAuditSession && asid != 0 {
                proc::set_asid(asid as i32);
                Sys::ok(asid)
            } else {
                Sys::ok(proc::asid() as u64)
            }
        }
        B_work_interval_ctl => work_interval_ctl(a),
        B_iopolicysys => iopolicysys(a[0], a[1]),
        B_coalition => {
            if a[0] == 1 && a[1] != 0 {
                // SAFETY: guest supplies a writable uint64_t pointer.
                unsafe { write_guest(a[1], NEXT_COALITION.fetch_add(1, Ordering::SeqCst)) };
            }
            Sys::ok(0)
        }
        B_coalition_info => Sys::fail(d::ENOTSUP_),
        B_persona => persona_call(a),
        B_fileport_makeport => fileport_makeport(a[0] as c_int, a[1]),
        B_fileport_makefd => fileport_makefd(a[0] as u32),
        B_csrctl => {
            if a[0] == 1 && a[1] != 0 && a[2] >= 4 {
                // SAFETY: guest supplies at least 4 writable bytes.
                unsafe { write_guest(a[1], 0u32) };
                Sys::ok(0)
            } else {
                Sys::fail(d::EPERM_)
            }
        }
        B_audit_session_self => Sys::ok(ipc::kobject_port(Kobj::kAuditSession, proc::asid() as u64).into()),
        B_audit_session_port => {
            if a[1] == 0 {
                Sys::fail(d::EFAULT_)
            } else {
                let req = a[0] as i32;
                let asid = if req > 0 { req } else { proc::asid() };
                // SAFETY: guest supplies a writable mach_port_name_t pointer.
                unsafe { write_guest(a[1], ipc::kobject_port(Kobj::kAuditSession, asid as u64)) };
                Sys::ok(0)
            }
        }
        B_getaudit_addr => {
            if a[0] != 0 && a[1] != 0 {
                let t = audit_table();
                // SAFETY: audit table is accessed under its lock; guest supplies a[1] writable bytes.
                unsafe {
                    let _hold = Hold::new(&(*t).lock);
                    if let Some(s) = audit_find_locked(&mut (*t).sessions, proc::asid()) {
                        audit_write_addr(s, a[0], a[1] as usize);
                    } else {
                        gp::<u8>(a[0]).write_bytes(0, a[1] as usize);
                        if a[1] >= 40 {
                            write_guest(a[0] + 36, proc::asid());
                        }
                    }
                }
            }
            Sys::ok(0)
        }
        B_kas_info | B_stack_snapshot_with_config | B_microstackshot | B_grab_pgo_data => Sys::fail(d::ENOTSUP_),
        B_thread_selfusage => Sys::ok(0),
        B_thread_selfcounts => {
            if a[1] != 0 && a[2] != 0 {
                // SAFETY: guest supplies a[2] writable bytes.
                unsafe { gp::<u8>(a[1]).write_bytes(0, a[2] as usize) };
            }
            Sys::ok(0)
        }
        B_os_fault_with_payload => {
            let text = if a[4] != 0 { gp::<libc::c_char>(a[4]).cast_const() } else { c"".as_ptr() };
            logf!("ikernel: os_fault_with_payload ns %llu code %#llx: %s", a[0], a[1], text);
            Sys::ok(0)
        }
        B_gethostuuid => {
            const UUID: [u8; 16] =
                [0x6B, 0x0E, 0x3C, 0x9A, 0x1D, 0x27, 0x4F, 0x2A, 0x9C, 0x11, 0xD2, 0x7A, 0x00, 0x00, 0x00, 0x01];
            // SAFETY: guest supplies a 16-byte uuid_t buffer.
            unsafe { write_guest(a[0], UUID) };
            Sys::ok(0)
        }
        B_getrusage => {
            // RUSAGE_SELF (0) and RUSAGE_CHILDREN (-1), as Linux numbers them. A guest process is a host process:
            // its own usage is Linux's. Its children's is what its wait4 and waitid collected of its guest
            // children, not Linux's, which also counts ikernel's own helper processes.
            let ru = match a[0] as libc::c_int {
                libc::RUSAGE_CHILDREN => proc::children_usage(),
                libc::RUSAGE_SELF => {
                    // SAFETY: an all-zero rusage is valid, and getrusage fills it.
                    let mut ru: libc::rusage = unsafe { core::mem::zeroed() };
                    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) } != 0 {
                        *out = Sys::fail(d::err(errno()));
                        return true;
                    }
                    ru
                }
                _ => {
                    *out = Sys::fail(d::EINVAL_);
                    return true;
                }
            };
            if a[1] != 0 {
                // SAFETY: guest supplies a 144-byte struct rusage buffer.
                unsafe { write_guest(a[1], d::rusage_from_linux(ru)) };
            }
            Sys::ok(0)
        }
        B_setrlimit => Sys::ok(0),
        B_sigpending => {
            if a[0] != 0 {
                // SAFETY: guest supplies a writable 4-byte sigset_t pointer.
                unsafe { write_guest(a[0], 0u32) };
            }
            Sys::ok(0)
        }
        B_task_read_for_pid | B_task_inspect_for_pid => Sys::fail(d::EPERM_),
        _ => return false,
    };
    true
}

const _: () = {
    assert!(size_of::<PersonaTable>() == 22284);
    assert!(size_of::<AuditSession>() == 56);
    assert!(size_of::<AuditTable>() == 7176);
    assert!(size_of::<FileportChannel>() <= 64 * 1024);
    assert!(size_of::<CreateParams>() == 16);
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shm;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    #[test]
    fn runningboard_converts_signed_memory_limits_for_live_tasks() {
        let _guard = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        proc::init_first(27);
        let query = |pid, flags| {
            let mut ctx = Ctx { uc: ptr::null_mut(), th: ptr::null_mut() };
            let mut out = Sys::default();
            assert!(misc_call(&mut ctx, B_memorystatus_control, &[28, pid, flags, 0, 0], &mut out));
            out
        };
        let default = (crate::bsd_sysctl::memsize().max(0) as u64 >> 21).max(1536);
        assert_eq!(query(27, u32::MAX as u64), Sys::ok(default));
        assert_eq!(query(27, 0), Sys::ok(default));
        assert_eq!(query(27, 512), Sys::ok(512));
        assert_eq!(query(28, 0), Sys::fail(d::ESRCH_));
    }

    // Only used when even the inherited hard limit cannot fit the production table.
    static FIXTURE_CAPACITY: OnceLock<usize> = OnceLock::new();

    extern "C" fn constrained_keeper(arg: *mut libc::c_void) -> *mut libc::c_void {
        serve_fileports(arg as c_int, *FIXTURE_CAPACITY.get().unwrap())
    }

    fn in_fileport_child(check: impl FnOnce()) {
        // RLIMIT_NOFILE is process-wide. The keeper and its OnceLock also live
        // until exit, including after an assertion fails with live rights.
        const CHILD: &str = "IKERNEL_TEST_FILEPORT_CHILD";
        let current = std::thread::current();
        let name = current.name().unwrap();
        if std::env::var_os(CHILD).is_none() {
            // Three concurrent Command::output calls can exhaust a 16-fd
            // parent just creating the stdout/stderr pipes for these tests.
            static CHILD_SLOT: std::sync::Mutex<()> = std::sync::Mutex::new(());
            let _slot = CHILD_SLOT.lock().unwrap_or_else(|err| err.into_inner());
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name, "--nocapture"])
                .env(CHILD, name)
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success() && stderr.lines().any(|line| line == format!("checked {name}")),
                "{}\n{stderr}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }
        assert_eq!(std::env::var(CHILD).unwrap(), name);
        check();
        eprintln!("checked {name}");
    }

    fn with_keeper(check: impl FnOnce(usize)) {
        in_fileport_child(|| check(init_keeper()));
    }

    fn init_keeper() -> usize {
        // close_range leaves stdio and the private endpoint in the keeper.
        const OVERHEAD: usize = 4;
        let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: getrlimit fills a live local, and setrlimit only raises this
        // isolated child's soft limit, bounded by its original hard limit.
        unsafe {
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
            let needed = limit.rlim_max.min((FILEPORT_LIMIT + OVERHEAD) as libc::rlim_t);
            if limit.rlim_cur < needed {
                limit.rlim_cur = needed;
                assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0, "{}", std::io::Error::last_os_error());
            }
        }
        shm::init();
        ipc::init(1);
        proc::init_first(1);
        let (min_fd, capacity) = if limit.rlim_cur >= (FILEPORT_LIMIT + OVERHEAD) as libc::rlim_t {
            init_fileports();
            (FILEPORT_MIN_FD, FILEPORT_LIMIT)
        } else {
            // Exercise the real full/reject/reuse path with every slot that
            // can fit. Never change the native keeper's reserved FD or size.
            let available = limit.rlim_cur as usize;
            assert!(available >= 16, "fileport fixture needs at least 16 descriptors");
            let capacity = available - OVERHEAD;
            let min_fd = FILEPORT_MIN_FD.min(available as c_int - 1);
            FIXTURE_CAPACITY.set(capacity).unwrap();
            FILEPORTS.set(start_keeper(min_fd, constrained_keeper)).unwrap();
            (min_fd, capacity)
        };
        let socket = FILEPORTS.get().unwrap().as_ref().unwrap();
        assert!(socket.checked().unwrap() >= min_fd);
        capacity
    }

    fn make(fd: c_int) -> u32 {
        let mut name = 0u32;
        assert_eq!(fileport_makeport(fd, ptr::from_mut(&mut name) as u64), Sys::ok(0));
        assert_ne!(name, 0);
        name
    }

    fn get(name: u32) -> OwnedFd {
        let fd = fileport_makefd(name);
        assert_eq!(fd.err, 0);
        // SAFETY: fileport_makefd transfers a fresh descriptor to the caller.
        unsafe { OwnedFd::from_raw_fd(fd.v0 as c_int) }
    }

    #[test]
    fn fileport_low_limit_is_reported_without_starting_keeper() {
        in_fileport_child(|| {
            let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            // SAFETY: only this dedicated child process changes its soft limit.
            unsafe {
                assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
                limit.rlim_cur = limit.rlim_cur.min(1024);
                assert!(limit.rlim_cur >= 16);
                assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
            }
            assert_eq!(start_fileports().unwrap_err(), libc::EINVAL);
        });
    }

    #[test]
    fn fileport_outlives_its_creator_and_closes_only_the_keepers_copy() {
        with_keeper(|_| check_lifetime());
    }

    fn check_lifetime() {
        let parent = ipc::current_task();
        let child = ipc::task_create_for_spawn(2, parent);
        assert!(child >= 0);
        let mut pipe = [-1; 2];
        // SAFETY: both ends are fresh. The child transfers the write end to a
        // registered Mach port and exits without cleaning up its own name.
        unsafe {
            assert_eq!(libc::pipe2(pipe.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC), 0);
            let pid = libc::fork();
            assert!(pid >= 0);
            if pid == 0 {
                ipc::become_task(child);
                let (name, key) = ipc::fileport_create();
                let ok = fileport_request(PUT, key, Some(pipe[1])).is_ok() && ipc::registered_set(parent, 0, name) == 0;
                libc::_exit(if ok { 0 } else { 1 });
            }
            libc::close(pipe[1]);
            let mut reader = std::fs::File::from_raw_fd(pipe[0]);
            let mut status = 0;
            assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
            assert_eq!(status, 0);
            ipc::task_destroy(child, 2);
            let mut name = 0;
            assert_eq!(ipc::registered_get(parent, 0, &mut name), 0);
            assert_eq!(ipc::registered_set(parent, 0, 0), 0);
            let key = ipc::fileport_key(name).unwrap();
            let mut writer = std::fs::File::from(get(name));
            assert_eq!(ipc::port_deallocate(name), 0);
            assert_eq!(fileport_request(GET, key, None).unwrap_err(), libc::EINVAL);
            writer.write_all(b"x").unwrap();
            let mut byte = [0];
            reader.read_exact(&mut byte).unwrap();
            assert_eq!(byte, *b"x");
            drop(writer);
            assert_eq!(reader.read(&mut byte).unwrap(), 0, "last send must release the retained writer");
        }
    }

    #[test]
    fn fileport_full_table_rejects_an_install_without_replacing_any_live_description() {
        with_keeper(check_full_table);
    }

    fn check_full_table(capacity: usize) {
        let (original, mut peer) = UnixStream::pair().unwrap();
        let first = make(original.as_raw_fd());
        let key = ipc::fileport_key(first).unwrap();
        drop(original);
        let filler = std::fs::File::open("/dev/null").unwrap();
        let mut names: Vec<_> = (1..capacity).map(|_| make(filler.as_raw_fd())).collect();
        let mut failed = 0u32;
        assert_eq!(
            fileport_makeport(filler.as_raw_fd(), ptr::from_mut(&mut failed) as u64),
            Sys::fail(d::err(libc::ENFILE))
        );
        assert_eq!(failed, 0);
        assert_eq!(ipc::port_deallocate(names.pop().unwrap()), 0);
        names.push(make(filler.as_raw_fd()));
        // A killed client can leave a reply for the next client to drain.
        let channel = FILEPORTS.get().unwrap().as_ref().unwrap().checked().unwrap();
        send_packet(channel, [GET, key, u64::MAX], None).unwrap();
        assert_eq!(fileport_request(GET, 0, None).unwrap_err(), libc::EINVAL);
        let mut alias = UnixStream::from(get(first));
        alias.write_all(b"y").unwrap();
        let mut byte = [0];
        peer.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"y");
        drop(alias);
        for name in names {
            assert_eq!(ipc::port_deallocate(name), 0);
        }
        assert_eq!(ipc::port_mod_refs(first, 0, -1), 0);
        assert_eq!(fileport_makefd(first), Sys::fail(d::EINVAL_));
        assert_eq!(fileport_request(GET, key, None).unwrap_err(), libc::EINVAL);
        peer.set_nonblocking(true).unwrap();
        assert_eq!(peer.read(&mut byte).unwrap(), 0, "no stale reply may retain a descriptor");
        assert_eq!(fileport_makeport(-1, ptr::from_mut(&mut failed) as u64), Sys::fail(d::EBADF_));
        assert_eq!(fileport_makeport(filler.as_raw_fd(), 0), Sys::fail(d::EFAULT_));
    }
}
