// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/mig.h, kernel/mig.cpp (G3). Kernel-object MIG services: messages sent to the task, host and thread ports are
//! requests to the kernel. P1 answers them synchronously inside mach_msg (the reply is
//! written into the caller's receive buffer).

use core::ffi::{c_int, c_void, CStr};
use core::ptr;

use crate::bsd_sysctl::{memsize, ncpu};
use crate::features::{self, Feature};
use crate::gen::*;
use crate::global::cbuf;
use crate::signals::{thread_get_state_port, thread_resume_port, thread_suspend_port, thread_terminate_port};
use crate::trap::Ctx;
use crate::{ipc, memobj, proc, qos, threads, trap, vm};

mod memory;
pub(crate) use memory::{default_task_limit_mb, self_limit_bytes_remaining};

/// enum class Kobj : uint8_t. A newtype, not a Rust enum: the byte is read back from shared memory.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Kobj(pub u8);

impl Kobj {
    pub const kNone: Kobj = Kobj(0);
    pub const kTask: Kobj = Kobj(1);
    pub const kHost: Kobj = Kobj(2);
    pub const kHostPriv: Kobj = Kobj(3);
    pub const kThread: Kobj = Kobj(4);
    pub const kClock: Kobj = Kobj(5);
    pub const kSemaphore: Kobj = Kobj(6);
    pub const kIoMain: Kobj = Kobj(7);
    pub const kMemEntry: Kobj = Kobj(8);
    pub const kIoObject: Kobj = Kobj(9);
    pub const kIoIterator: Kobj = Kobj(10);
    pub const kIoConnect: Kobj = Kobj(11);
    pub const kFileport: Kobj = Kobj(12);
    pub const kIoSurface: Kobj = Kobj(13);
    pub const kVoucher: Kobj = Kobj(14);
    pub const kWorkInterval: Kobj = Kobj(15);
    pub const kIoInterest: Kobj = Kobj(16);
    pub const kEventlink: Kobj = Kobj(17);
    pub const kTaskIdentityToken: Kobj = Kobj(18);
    pub const kAuditSession: Kobj = Kobj(19);
}

#[derive(Clone, Copy, Debug)]
pub struct Request {
    pub bits: u32,
    pub size: u32,
    pub remote: u32,
    pub local: u32,
    pub voucher: u32,
    pub id: u32,
    pub body: *const u8, // after the 24-byte header
    // Filled by parse(): inline data after the descriptors and the NDR record, and the
    // port names carried by port descriptors (in order).
    pub kobj_data: u64, // the destination kernel object's data (task index, ...)
    pub data: *const u8,
    pub data_size: u32,
    pub nports: u32,
    pub ports: [u32; 8],
}

impl Default for Request {
    fn default() -> Self {
        Self {
            bits: 0,
            size: 0,
            remote: 0,
            local: 0,
            voucher: 0,
            id: 0,
            body: core::ptr::null(),
            kobj_data: 0,
            data: core::ptr::null(),
            data_size: 0,
            nports: 0,
            ports: [0; 8],
        }
    }
}

/// A reply other modules describe: simple (ret + payload) when ret != 0 or there are no
/// descriptors; otherwise complex (port descriptors, then an OOL descriptor, then NDR +
/// payload when the payload is not empty).
#[derive(Debug)]
pub struct ReplySpec {
    pub ret: i32,
    pub ports: Vec<u32>,       // names in the caller's space
    pub port_disposition: u32, // MOVE_SEND
    pub reply_notifier: u64,   // initial notifier right for the reply's first port descriptor
    pub ool: *const c_void,
    pub ool_len: u32,
    pub has_ool: bool,
    pub payload: Vec<u8>,
}

impl Default for ReplySpec {
    fn default() -> Self {
        Self {
            ret: 0,
            ports: Vec::new(),
            port_disposition: 17,
            reply_notifier: 0,
            ool: core::ptr::null(),
            ool_len: 0,
            has_ool: false,
            payload: Vec::new(),
        }
    }
}

impl ReplySpec {
    pub fn u32(&mut self, v: u32) {
        self.append(&v.to_ne_bytes());
    }
    pub fn u64(&mut self, v: u64) {
        self.append(&v.to_ne_bytes());
    }
    pub fn append(&mut self, p: &[u8]) {
        self.payload.extend_from_slice(p);
    }
    pub fn pad(&mut self) {
        while self.payload.len() & 3 != 0 {
            self.payload.push(0);
        }
    }
    /// MIG c_string[*:N] / array[*:N] of char outputs: s is the n bytes sent.
    pub fn cstr(&mut self, s: &[u8]) {
        self.u32(0);
        self.u32(s.len() as u32);
        self.append(s);
        self.pad();
    }
    pub fn inband(&mut self, p: &[u8]) {
        self.u32(p.len() as u32);
        self.append(p);
        self.pad();
    }
    /// What io_connect_method and io_connect_async_method return: swaps and GPU calls come here every frame, so the
    /// payload is allocated once, at its size, instead of growing a field at a time.
    pub fn method_output(&mut self, inband: &[u8], scalars: &[u64], ool_written: u64) {
        self.payload.reserve_exact(16 + inband.len().next_multiple_of(4) + size_of_val(scalars));
        self.inband(inband);
        self.u32(scalars.len() as u32);
        for &v in scalars {
            self.u64(v);
        }
        self.u64(ool_written);
    }
}

const KERN_SUCCESS: i32 = 0;
const KERN_INVALID_ARGUMENT: i32 = 4;
const KERN_FAILURE: i32 = 5;
const KERN_NOT_SUPPORTED: i32 = 46;
const MIG_BAD_ID: i32 = -303;

const MACH_MSGH_BITS_COMPLEX: u32 = 0x80000000;
const MACH_MSG_TYPE_MOVE_SEND: u32 = 17;
const MACH_MSG_TYPE_MOVE_SEND_ONCE: u32 = 18;
const MACH_MSG_TYPE_COPY_SEND: u32 = 19;
const MACH_MSG_PORT_DESCRIPTOR: u32 = 0;

fn routine_name(id: u32) -> &'static CStr {
    for m in kMigNames.iter() {
        if m.id == id {
            return m.name;
        }
    }
    c"?"
}

/// Offset into the inline data (after NDR).
fn arg<T: Copy>(rq: &Request, off: u32) -> T {
    // A request too short for the field reads as zero: never a byte past what was sent.
    if off as usize + size_of::<T>() > rq.data_size as usize {
        // SAFETY: the fields of a request are plain integers.
        return unsafe { core::mem::zeroed() };
    }
    // SAFETY: rq.data has data_size readable bytes.
    unsafe { ptr::read_unaligned(rq.data.add(off as usize).cast::<T>()) }
}

fn bytes_of<T>(v: &T) -> &[u8] {
    // SAFETY: a plain-data value viewed as its bytes.
    unsafe { core::slice::from_raw_parts((v as *const T).cast::<u8>(), core::mem::size_of::<T>()) }
}

/// Reply writer. Simple: header, NDR, RetCode, data. Complex: header, descriptor count,
/// descriptors, NDR, data (no RetCode).
struct Reply<'a> {
    rq_: &'a Request,
    out_: *mut u8,
    cap_: u32,
    size_: u32,
    complex_: bool,
}

impl<'a> Reply<'a> {
    fn new(rq: &'a Request, out: *mut u8, cap: u32) -> Self {
        Self { rq_: rq, out_: out, cap_: cap, size_: 0, complex_: false }
    }

    /// Simple reply carrying ret and the given payload.
    fn simple(&mut self, ret: i32, data: &[u8]) -> u32 {
        self.header(false);
        self.put_ndr();
        self.put(&ret.to_ne_bytes());
        if !data.is_empty() {
            self.put(data);
        }
        self.finish()
    }

    /// Complex reply with one OOL ports descriptor (names in this task, disposition) and
    /// payload after the NDR record.
    fn ool_ports(&mut self, names: *const u32, count: u32, disposition: u32, data: &[u8]) -> u32 {
        self.header(true);
        self.put(&1u32.to_ne_bytes());
        let addr = names as u64;
        let mut d = [0u8; 16];
        d[..8].copy_from_slice(&addr.to_ne_bytes());
        d[8] = 0; // deallocate
        d[9] = 1; // copy: virtual copy
        d[10] = disposition as u8;
        d[11] = 2; // MACH_MSG_OOL_PORTS_DESCRIPTOR
        d[12..16].copy_from_slice(&count.to_ne_bytes());
        self.put(&d);
        self.put_ndr();
        if !data.is_empty() {
            self.put(data);
        }
        self.finish()
    }

    fn spec(&mut self, sp: &ReplySpec) -> u32 {
        let complex = sp.ret == 0 && (!sp.ports.is_empty() || sp.has_ool);
        if !complex {
            return self.simple(sp.ret, &sp.payload);
        }
        self.header(true);
        let count = sp.ports.len() as u32 + u32::from(sp.has_ool);
        self.put(&count.to_ne_bytes());
        for &name in &sp.ports {
            let pad1 = 0u32;
            let bits = sp.port_disposition << 16;
            self.put(&name.to_ne_bytes());
            self.put(&pad1.to_ne_bytes());
            self.put(&bits.to_ne_bytes());
        }
        if sp.has_ool {
            let addr = sp.ool as u64;
            let mut d = [0u8; 16];
            d[..8].copy_from_slice(&addr.to_ne_bytes());
            d[9] = 0; // physical copy
            d[11] = 1; // MACH_MSG_OOL_DESCRIPTOR
            d[12..16].copy_from_slice(&sp.ool_len.to_ne_bytes());
            self.put(&d);
        }
        if !sp.payload.is_empty() {
            self.put_ndr();
            self.put(&sp.payload);
        }
        self.finish()
    }

    /// Complex reply with port descriptors, then payload.
    fn ports(&mut self, names: &[u32], dispositions: &[u32], n: u32, data: &[u8]) -> u32 {
        self.header(true);
        self.put(&n.to_ne_bytes());
        for i in 0..n as usize {
            let name = names[i];
            let pad1 = 0u32;
            let bits = (dispositions[i] << 16) | (MACH_MSG_PORT_DESCRIPTOR << 24);
            self.put(&name.to_ne_bytes());
            self.put(&pad1.to_ne_bytes());
            self.put(&bits.to_ne_bytes());
        }
        // MIG puts an NDR record after the descriptors only when inline data follows.
        if !data.is_empty() {
            self.put_ndr();
            self.put(data);
        }
        self.finish()
    }

    fn header(&mut self, complex: bool) {
        self.size_ = 24;
        self.complex_ = complex;
    }
    fn put(&mut self, p: &[u8]) {
        let n = p.len() as u32;
        if self.size_ + n <= self.cap_ {
            // SAFETY: [size_, size_ + n) lies within the out buffer of cap_ bytes.
            unsafe { ptr::copy_nonoverlapping(p.as_ptr(), self.out_.add(self.size_ as usize), n as usize) };
        }
        self.size_ += n;
    }
    fn put_ndr(&mut self) {
        const kNdr: [u8; 8] = [0, 0, 0, 0, 1, 0, 0, 0];
        self.put(&kNdr);
    }
    fn finish(&mut self) -> u32 {
        // Received header: remote = null, local = the reply port, id = request + 100.
        let bits = (MACH_MSG_TYPE_MOVE_SEND_ONCE << 8) | if self.complex_ { MACH_MSGH_BITS_COMPLEX } else { 0 };
        let h: [u32; 6] = [bits, self.size_, 0, self.rq_.local, 0, self.rq_.id.wrapping_add(100)];
        // SAFETY: the writes stay within the out buffer of cap_ bytes.
        unsafe {
            if self.cap_ >= 24 {
                ptr::copy_nonoverlapping(h.as_ptr().cast::<u8>(), self.out_, 24);
            }
            // Minimal trailer (format 0, size 8) after the message.
            let trailer: [u32; 2] = [0, 8];
            if self.size_ + 8 <= self.cap_ {
                ptr::copy_nonoverlapping(trailer.as_ptr().cast::<u8>(), self.out_.add(self.size_ as usize), 8);
            }
        }
        self.size_
    }
}

/// host_info / host_statistics flavors, as integer_t arrays.
fn host_info(flavor: i32, out: &mut [i32], cap: u32) -> u32 {
    match flavor {
        1 => {
            // HOST_BASIC_INFO
            let mut v: [i32; 12] = [
                ncpu(),
                ncpu(),
                memsize().min(0x80000000) as u32 as i32,
                0x0100000C,
                2,
                0,
                ncpu(),
                ncpu(),
                ncpu(),
                ncpu(),
                0,
                0,
            ];
            let mm = memsize() as u64;
            v[10] = mm as u32 as i32;
            v[11] = (mm >> 32) as u32 as i32;
            let n = if cap < 12 { cap } else { 12 };
            out[..n as usize].copy_from_slice(&v[..n as usize]);
            n
        }
        3 => {
            // HOST_SCHED_INFO: min_timeout, min_quantum (ms)
            out[0] = 1;
            out[1] = 1;
            2
        }
        5 => {
            // HOST_PRIORITY_INFO
            let v: [i32; 8] = [31, 47, 31, 0, 4, 63, 80, 127];
            let n = if cap < 8 { cap } else { 8 };
            out[..n as usize].copy_from_slice(&v[..n as usize]);
            n
        }
        11 => {
            // HOST_CAN_HAS_DEBUGGER
            out[0] = 0;
            1
        }
        12 => {
            // HOST_PREFERRED_USER_ARCH
            out[0] = 0x0100000C;
            out[1] = 2;
            2
        }
        _ => {
            // Statistics flavors: zeroes of the requested size.
            let n = if cap > 64 { 64 } else { cap };
            out[..n as usize].fill(0);
            ilog!(kMissing, "host_info flavor %d: zeroes", flavor);
            n
        }
    }
}

fn task_info(task: c_int, flavor: i32, out: &mut [i32], cap: u32) -> u32 {
    let cap = cap.min(out.len() as u32);
    out[..cap as usize].fill(0);
    match flavor {
        4 | 5 | 18 | 20 | 22 | 23 => memory::task_info(task, flavor, &mut out[..cap as usize]),
        15 => {
            // TASK_AUDIT_TOKEN: auid euid egid ruid rgid pid asid pidversion
            if cap < 8 {
                return 0;
            }
            let pid = ipc::pid_of_task(task);
            let mut cr = proc::Cred::default();
            if pid < 0 || !proc::cred_of_pid(pid, &mut cr) {
                return 0;
            }
            let v: [i32; 8] =
                [-1, cr.euid as i32, cr.egid as i32, cr.ruid as i32, cr.rgid as i32, pid, proc::asid_of_pid(pid), 1];
            out[..8].copy_from_slice(&v);
            8
        }
        17 => {
            // TASK_DYLD_INFO: all_image_info_addr, size, format (none registered)
            if cap < 5 {
                cap
            } else {
                5
            }
        }
        _ => {
            ilog!(kMissing, "task_info flavor %d: zeroes", flavor);
            if cap > 128 {
                128
            } else {
                cap
            }
        }
    }
}

/// thread_info flavors (mach/thread_info.h, mach/policy.h), as integer_t arrays (max THREAD_INFO_MAX = 32).
/// Returns the count of 32-bit words written, or 0 on invalid flavor / undersized output buffer.
fn thread_info(port: u32, flavor: i32, out: &mut [i32], cap: u32) -> u32 {
    let cap = cap.min(32);
    out[..cap as usize].fill(0);
    match flavor {
        3 => {
            // THREAD_BASIC_INFO (10 words): user_time(2), system_time(2), cpu_usage, policy, run_state, flags,
            // suspend_count, sleep_time. H264SW.videocodec checks policy (word 5) against POLICY_TIMESHARE (1),
            // POLICY_RR (2), or POLICY_FIFO (4).
            if cap < 10 {
                return 0;
            }
            out[5] = 1; // POLICY_TIMESHARE
            out[6] = 1; // TH_STATE_RUNNING
            10
        }
        4 => {
            // THREAD_IDENTIFIER_INFO (6 words): thread_id(u64), thread_handle(u64), dispatch_qaddr(u64).
            if cap < 6 {
                return 0;
            }
            // SAFETY: getpid has no precondition.
            let pid = unsafe { libc::getpid() }.max(1) as u64;
            let tid = (pid << 32) | u64::from(port.max(1));
            out[0] = tid as u32 as i32;
            out[1] = (tid >> 32) as u32 as i32;
            out[2] = port as i32;
            6
        }
        5 => {
            // THREAD_EXTENDED_INFO (28 words): pth_user_time(2), pth_system_time(2), cpu_usage, policy, run_state,
            // flags, sleep_time, curpri, priority, maxpriority, pth_name[64](16 words).
            if cap < 28 {
                return 0;
            }
            out[5] = 1; // POLICY_TIMESHARE
            out[6] = 1; // TH_STATE_RUNNING
            out[9] = 31; // BASEPRI_DEFAULT
            out[10] = 31; // BASEPRI_DEFAULT
            out[11] = 63; // MAXPRI_USER
            28
        }
        10 => {
            // THREAD_SCHED_TIMESHARE_INFO / policy_timeshare_info (5 words):
            // max_priority, base_priority, cur_priority, depressed, depress_priority.
            if cap < 5 {
                return 0;
            }
            out[0] = 63; // MAXPRI_USER
            out[1] = 31; // BASEPRI_DEFAULT (read by H264SW.videocodec)
            out[2] = 31; // cur_priority
            5
        }
        11 => {
            // THREAD_SCHED_RR_INFO / policy_rr_info (5 words):
            // max_priority, base_priority, quantum, depressed, depress_priority.
            if cap < 5 {
                return 0;
            }
            out[0] = 63;
            out[1] = 31;
            out[2] = 10; // 10 ms quantum
            5
        }
        12 => {
            // THREAD_SCHED_FIFO_INFO / policy_fifo_info (4 words):
            // max_priority, base_priority, depressed, depress_priority.
            if cap < 4 {
                return 0;
            }
            out[0] = 63;
            out[1] = 31;
            4
        }
        _ => {
            ilog!(kMissing, "thread_info flavor %d", flavor);
            0
        }
    }
}

fn iokit_serve(kind: Kobj, rq: &Request, sp: &mut ReplySpec) -> bool {
    crate::iokit::serve(kind, rq, sp)
}

/// Locates the inline data and the port descriptors of a request.
pub fn parse(rq: &mut Request) -> bool {
    if rq.size < 24 {
        return false;
    }
    let mut p = rq.body;
    // SAFETY: body points at the request's bytes after its 24-byte header, size - 24 of them.
    unsafe {
        let end = p.add((rq.size - 24) as usize);
        if rq.bits & MACH_MSGH_BITS_COMPLEX != 0 {
            if end.offset_from(p) < 4 {
                return false;
            }
            let count = ptr::read_unaligned(p.cast::<u32>());
            p = p.add(4);
            if count > 64 {
                return false;
            }
            for _ in 0..count {
                if end.offset_from(p) < 12 {
                    return false;
                }
                let type_ = *p.add(11);
                if type_ == 0
                /*port*/
                {
                    if rq.nports < 8 {
                        rq.ports[rq.nports as usize] = ptr::read_unaligned(p.cast::<u32>());
                        rq.nports += 1;
                    }
                    p = p.add(12);
                } else {
                    if end.offset_from(p) < 16 {
                        return false;
                    }
                    p = p.add(16); // OOL, OOL ports, guarded port
                }
            }
        }
        rq.data = if end.offset_from(p) >= 8 { p.add(8) } else { end }; // Skip NDR when the request has inline data.
        rq.data_size = end.offset_from(rq.data) as u32;
    }
    true
}

/// Identifies a port name as a kernel object of this process (0: not one).
pub fn kobject(name: u32) -> Kobj {
    ipc::kobject_of(name, None)
}

thread_local! {
    // mach_vm_read's static thread_local buffer: the reply's OOL data stays valid until the reply is copied out.
    static g_vm_read_buf: core::cell::UnsafeCell<Vec<u8>> = const { core::cell::UnsafeCell::new(Vec::new()) };
}

/// Builds the reply for a kernel-object request into out (capacity cap). Returns
/// the MACH_MSG return code for the receive side (0 on success) and the reply size.
pub fn serve(
    c: &mut Ctx,
    kind: Kobj,
    rq: &Request,
    out: *mut u8,
    cap: u32,
    out_size: &mut u32,
    reply_notifier: &mut u64,
) -> u64 {
    let mut r = Reply::new(rq, out, cap);
    let n = out_size;
    let mut buf = [0i32; 128];
    match rq.id {
        MIG_host_info | MIG_host_statistics64_from_user | MIG_host_statistics_from_user => {
            let flavor: i32 = arg(rq, 0);
            let mut cnt: u32 = arg(rq, 4);
            if cnt > 128 {
                cnt = 128;
            }
            let got = host_info(flavor, &mut buf, cnt);
            // reply: NDR, RetCode, count, data
            let mut payload = [0u8; 4 + 128 * 4];
            payload[..4].copy_from_slice(&got.to_ne_bytes());
            for i in 0..got as usize {
                payload[4 + 4 * i..8 + 4 * i].copy_from_slice(&buf[i].to_ne_bytes());
            }
            *n = r.simple(KERN_SUCCESS, &payload[..(4 + got * 4) as usize]);
            return 0;
        }
        MIG_host_page_size => {
            let ps: u64 = 16384;
            *n = r.simple(KERN_SUCCESS, &ps.to_ne_bytes());
            return 0;
        }
        MIG_host_get_clock_service => {
            let service = if matches!(kind, Kobj::kHost | Kobj::kHostPriv) && rq.data_size == 4 && rq.nports == 0 {
                match arg::<i32>(rq, 0) {
                    0 => Some(ipc::kClockName),
                    1 => Some(ipc::kCalendarClockName),
                    _ => None,
                }
            } else {
                None
            };
            *n = match service {
                Some(name) => r.ports(&[name], &[MACH_MSG_TYPE_COPY_SEND], 1, &[]),
                None => r.simple(KERN_INVALID_ARGUMENT, &[]),
            };
            return 0;
        }
        MIG_host_get_special_port_from_user => {
            // (node, which): a send right moved into the reply
            let mut name: u32 = 0;
            let disp = MACH_MSG_TYPE_MOVE_SEND;
            let which: i32 = arg(rq, 4);
            let mut kr = 0;
            if which == 3 {
                name = ipc::kobject_port(Kobj::kIoMain, 0); // HOST_IO_MAIN_PORT
            } else {
                kr = ipc::host_special_get(which, &mut name);
            }
            *n = if kr != 0 { r.simple(kr, &[]) } else { r.ports(&[name], &[disp], 1, &[]) };
            return 0;
        }
        MIG_task_get_special_port_from_user => {
            // A send right is inserted into the caller's space and moved into the reply.
            let mut name: u32 = 0;
            let disp = MACH_MSG_TYPE_MOVE_SEND;
            let kr = ipc::special_port_get(rq.kobj_data as c_int, arg::<i32>(rq, 0), &mut name);
            ilog!(
                kTrap,
                "  task_get_special_port task %llu which %d -> kr %d name %#x",
                rq.kobj_data,
                arg::<i32>(rq, 0),
                kr,
                name
            );
            *n = if kr != 0 { r.simple(kr, &[]) } else { r.ports(&[name], &[disp], 1, &[]) };
            return 0;
        }
        MIG_task_set_special_port_from_user => {
            // (which, special_port: port descriptor, COPY_SEND)
            let name = if rq.nports != 0 { rq.ports[0] } else { 0 };
            ilog!(kLoad, "task_set_special_port task %llu which %d name %#x", rq.kobj_data, arg::<i32>(rq, 0), name);
            *n = r.simple(ipc::special_port_set(rq.kobj_data as c_int, arg::<i32>(rq, 0), name), &[]);
            return 0;
        }
        MIG_task_info_from_user => {
            let flavor: i32 = arg(rq, 0);
            let mut cnt: u32 = arg(rq, 4);
            if cnt > 128 {
                cnt = 128;
            }
            let got = task_info(rq.kobj_data as c_int, flavor, &mut buf, cnt);
            if got == 0 {
                // the task is gone
                *n = r.simple(KERN_INVALID_ARGUMENT, &[]);
                return 0;
            }
            let mut payload = [0u8; 4 + 128 * 4];
            payload[..4].copy_from_slice(&got.to_ne_bytes());
            for i in 0..got as usize {
                payload[4 + 4 * i..8 + 4 * i].copy_from_slice(&buf[i].to_ne_bytes());
            }
            *n = r.simple(KERN_SUCCESS, &payload[..(4 + got * 4) as usize]);
            return 0;
        }
        MIG_mach_voucher_attr_command if kind == Kobj::kVoucher => {
            // (voucher) key, command, in_content[*], out_content size -> out_content[*].
            // The bank attribute's BANK_PERSONA_ID (3) returns the voucher's persona;
            // BANK_PERSONA_ADOPT_ANY (4) reports whether the caller may adopt arbitrary personas.
            let key: u32 = arg(rq, 0);
            let command: u32 = arg(rq, 4);
            let in_count: u32 = arg(rq, 8);
            let out_cap: u32 = if in_count <= 4096 { arg(rq, 12 + ((in_count + 3) & !3u32)) } else { 0 };
            if key != 3 || (command != 3 && command != 4) || out_cap < 4 {
                *n = r.simple(KERN_INVALID_ARGUMENT, &[]);
                return 0;
            }
            let val: u32 = if command == 3 { rq.kobj_data as u32 } else { 1 };
            let payload: [u32; 2] = [4, val];
            *n = r.simple(KERN_SUCCESS, bytes_of(&payload));
            return 0;
        }
        MIG_semaphore_destroy => {
            // (task) semaphore: a port descriptor
            *n = r.simple(
                if rq.nports != 0 { ipc::semaphore_destroy(rq.ports[0]) as c_int } else { KERN_INVALID_ARGUMENT },
                &[],
            );
            return 0;
        }
        MIG_semaphore_create => {
            // policy, value
            // The new right is the caller's only one: hand it over (MOVE_SEND).
            // The policies are FIFO (0), LIFO (2), prepost (4) and the two together.
            let policy: i32 = arg(rq, 0);
            let value: i32 = arg(rq, 4);
            if value < 0 || (policy & !6) != 0 {
                *n = r.simple(KERN_INVALID_ARGUMENT, &[]);
                return 0;
            }
            let name = ipc::semaphore_create(value);
            let disp = MACH_MSG_TYPE_MOVE_SEND;
            *n = r.ports(&[name], &[disp], 1, &[]);
            return 0;
        }
        MIG_mach_eventlink_create => {
            // (task) option -> the two ends, two port descriptors. MELC_OPTION_WITH_COPYIN (2),
            // counts kept at addresses in the caller, is not supported (by XNU either).
            if kind != Kobj::kTask || (arg::<u32>(rq, 0) & 2) != 0 {
                *n = r.simple(KERN_NOT_SUPPORTED, &[]);
                return 0;
            }
            let mut names = [0u32; 2];
            let disp = [MACH_MSG_TYPE_MOVE_SEND, MACH_MSG_TYPE_MOVE_SEND];
            ipc::eventlink_create(&mut names);
            *n = r.ports(&names, &disp, 2, &[]);
            return 0;
        }
        MIG_task_create_identity_token => {
            // (task) -> a token naming the task, which another process can pass back for a port
            // of it (Core Audio's converters bill shared memory to their client this way). The
            // pid with the task's index: a token outlives its task, whose slot is reused.
            let t = rq.kobj_data as c_int;
            let pid = ipc::pid_of_task(t);
            if kind != Kobj::kTask || pid < 0 {
                *n = r.simple(KERN_INVALID_ARGUMENT, &[]);
                return 0;
            }
            let name = ipc::kobject_port(Kobj::kTaskIdentityToken, ((pid as u64) << 32) | (t as u32 as u64));
            let disp = MACH_MSG_TYPE_MOVE_SEND;
            *n = r.ports(&[name], &[disp], 1, &[]);
            return 0;
        }
        MIG_task_identity_token_get_task_port if kind == Kobj::kTaskIdentityToken => {
            // (token) flavor -> the task's port: every flavor is the task port here, as
            // task_get_special_port has it.
            let t = rq.kobj_data as u32 as c_int;
            let name = ipc::task_port_name(t, (rq.kobj_data >> 32) as i32);
            let disp = MACH_MSG_TYPE_MOVE_SEND;
            *n = if name != 0 { r.ports(&[name], &[disp], 1, &[]) } else { r.simple(KERN_INVALID_ARGUMENT, &[]) };
            return 0;
        }
        MIG_mach_eventlink_destroy if kind == Kobj::kEventlink => {
            *n = r.simple(ipc::eventlink_destroy(rq.remote) as c_int, &[]);
            return 0;
        }
        MIG_mach_eventlink_associate if kind == Kobj::kEventlink => {
            // (eventlink) thread, the copyin addresses and masks (unsupported, as above), option:
            // MELA_OPTION_ASSOCIATE_ON_WAIT (1) associates whichever thread waits. Which thread
            // was named is not kept (a thread's port here can be made again), only that one was.
            let mode = if rq.size >= 84 && (arg::<u32>(rq, 32) & 1) != 0 {
                ipc::kEventlinkOnWait
            } else {
                ipc::kEventlinkThread
            };
            *n = r.simple(ipc::eventlink_associate(rq.remote, mode) as c_int, &[]);
            return 0;
        }
        MIG_mach_eventlink_disassociate if kind == Kobj::kEventlink => {
            *n = r.simple(ipc::eventlink_associate(rq.remote, ipc::kEventlinkNoThread) as c_int, &[]);
            return 0;
        }
        MIG_mach_vm_allocate => {
            // address, size, flags
            let mut addr: u64 = arg(rq, 0);
            let kr = vm::map_anon(&mut addr, arg(rq, 8), 0, arg(rq, 16), 3);
            *n = if kr != 0 { r.simple(kr, &[]) } else { r.simple(KERN_SUCCESS, &addr.to_ne_bytes()) };
            return 0;
        }
        MIG_mach_vm_deallocate => {
            *n = r.simple(vm::deallocate(arg(rq, 0), arg(rq, 8)), &[]);
            return 0;
        }
        MIG_mach_vm_protect => {
            // address, size, set_maximum, new_protection
            let kr = if arg::<i32>(rq, 16) != 0 {
                KERN_SUCCESS
            } else {
                vm::protect(arg(rq, 0), arg(rq, 8), arg::<i32>(rq, 20) & 7)
            };
            *n = r.simple(kr, &[]);
            return 0;
        }
        MIG_mach_ports_lookup => {
            // _kernelrpc_mach_ports_lookup3 (same id): three port descriptors
            let mut names = [0u32; 3];
            let disp = [MACH_MSG_TYPE_MOVE_SEND, MACH_MSG_TYPE_MOVE_SEND, MACH_MSG_TYPE_MOVE_SEND];
            for (k, name) in names.iter_mut().enumerate() {
                ipc::registered_get(rq.kobj_data as c_int, k as c_int, name);
            }
            *n = r.ports(&names, &disp, 3, &[]);
            return 0;
        }
        MIG_host_get_io_main => {
            // A new send right each time (names cached across fork would be stale).
            let name = ipc::kobject_port(Kobj::kIoMain, 0);
            let disp = MACH_MSG_TYPE_MOVE_SEND;
            *n = r.ports(&[name], &[disp], 1, &[]);
            return 0;
        }
        MIG_host_get_exception_ports
        | MIG_task_get_exception_ports_from_user
        | MIG_thread_get_exception_ports_from_user
        | MIG_host_set_exception_ports
        | MIG_task_set_exception_ports
        | MIG_thread_set_exception_ports
        | MIG_host_swap_exception_ports
        | MIG_task_swap_exception_ports
        | MIG_thread_swap_exception_ports => {
            *n = exception_ports(&mut r, kind, rq);
            return 0;
        }
        MIG_host_set_special_port_from_user => {
            // (which, port descriptor)
            *n = r.simple(ipc::host_special_set(arg(rq, 0), if rq.nports != 0 { rq.ports[0] } else { 0 }), &[]);
            return 0;
        }

        MIG_mach_ports_register => {
            // _kernelrpc_mach_ports_register3: three ports
            let mut k = 0u32;
            while k < 3 && k < rq.nports {
                ipc::registered_set(rq.kobj_data as c_int, k as c_int, rq.ports[k as usize]);
                k += 1;
            }
            *n = r.simple(KERN_SUCCESS, &[]);
            return 0;
        }
        MIG_host_set_atm_diagnostic_flag => {
            *n = r.simple(KERN_SUCCESS, &[]);
            return 0;
        }
        // task_restartable_ranges_register (objc_msgSend's ranges), task_restartable_ranges_synchronize
        8000 | 8001 => {
            *n = r.simple(KERN_SUCCESS, &[]);
            return 0;
        }
        MIG_mach_port_is_connection_for_service => {
            // (connection_port, service_port) -> filter_policy_id: an XPC listener checks that
            // a new peer's port belongs to its service. Every connection does; no filter policy.
            let policy: u64 = 0;
            *n = r.simple(KERN_SUCCESS, &policy.to_ne_bytes());
            return 0;
        }
        MIG_task_suspend | MIG_task_resume => {
            *n = r.simple(proc::task_suspend_resume(rq.kobj_data as c_int, rq.id == MIG_task_suspend), &[]);
            return 0;
        }
        MIG__mach_make_memory_entry | MIG_mach_make_memory_entry_64 => {
            // [parent port] size, offset, permission -> object_handle, size
            let mut size: u64 = arg(rq, 0);
            let offset: u64 = arg(rq, 8);
            let perm: u32 = arg(rq, 16);
            let mut name: u32 = 0;
            let kr =
                memobj::make_entry(&mut size, offset, perm, if rq.nports != 0 { rq.ports[0] } else { 0 }, &mut name);
            if kr != 0 {
                *n = r.simple(kr, &[]);
            } else {
                let disp = MACH_MSG_TYPE_MOVE_SEND;
                *n = r.ports(&[name], &[disp], 1, &size.to_ne_bytes());
            }
            return 0;
        }
        _ => {}
    }
    if rq.id >= 2800 && rq.id < 2900 {
        let mut sp = ReplySpec::default();
        if iokit_serve(kind, rq, &mut sp) {
            *reply_notifier = sp.reply_notifier;
            *n = r.spec(&sp);
            return 0;
        }
    }
    match rq.id {
        MIG_mach_vm_range_create => {
            // malloc's own ranges in the right hole: nothing to reserve in a flat allocator,
            // fixed mappings into them succeed as long as they are free.
            *n = r.simple(KERN_SUCCESS, &[]);
            return 0;
        }
        MIG_mach_vm_inherit | MIG_mach_vm_behavior_set => {
            *n = r.simple(KERN_SUCCESS, &[]);
            return 0;
        }
        MIG_mach_vm_map => {
            *n = mach_vm_map(&mut r, rq);
            return 0;
        }
        MIG_vm_remap | MIG_mach_vm_remap | MIG_vm_remap_new | MIG_mach_vm_remap_new => {
            let is_new = matches!(rq.id, MIG_vm_remap_new | MIG_mach_vm_remap_new);
            *n = match vm_remap(kind, rq, is_new) {
                Ok((addr, cur, max)) => {
                    let mut out8 = [0u8; 16];
                    out8[..8].copy_from_slice(&addr.to_ne_bytes());
                    out8[8..12].copy_from_slice(&cur.to_ne_bytes());
                    out8[12..16].copy_from_slice(&max.to_ne_bytes());
                    r.simple(KERN_SUCCESS, &out8)
                }
                Err(kr) => r.simple(kr, &[]),
            };
            return 0;
        }
        MIG_mach_vm_region => {
            *n = mach_vm_region(&mut r, rq);
            return 0;
        }
        MIG_mach_vm_copy => {
            // (source_address, size, dest_address), in the caller's own address space
            let src: u64 = arg(rq, 0);
            let size: u64 = arg(rq, 8);
            let dst: u64 = arg(rq, 16);
            if rq.kobj_data as c_int != ipc::current_task()
                || !vm::range_in_guest(src, size)
                || !vm::range_in_guest(dst, size)
            {
                ilog!(
                    kMissing,
                    "mach_vm_copy task %llu %#llx+%#llx -> %#llx: not this task's memory",
                    rq.kobj_data,
                    src,
                    size,
                    dst
                );
                *n = r.simple(1, &[]); // KERN_INVALID_ADDRESS
                return 0;
            }
            let kr = memobj::vm_copy(src, size, dst);
            *n = r.simple(kr, &[]);
            return 0;
        }
        MIG_mach_port_get_refs => {
            if kind != Kobj::kTask {
                *n = r.simple(KERN_INVALID_ARGUMENT, &[]);
                return 0;
            }
            let mut refs: u32 = 0;
            let kr = ipc::port_get_refs(rq.kobj_data as c_int, arg(rq, 0), arg(rq, 4), &mut refs);
            *n = if kr != 0 { r.simple(kr, &[]) } else { r.simple(KERN_SUCCESS, &refs.to_ne_bytes()) };
            return 0;
        }
        MIG_mach_port_extract_right => {
            // (name, msgt_name) -> the right, taken from the caller's space as a message would
            // (MOVE_RECEIVE, MAKE_SEND, COPY_SEND, ...) and handed back in the reply.
            let name: u32 = arg(rq, 0);
            let disp: u32 = arg(rq, 4);
            if rq.kobj_data as c_int != ipc::current_task() {
                *n = r.simple(KERN_INVALID_ARGUMENT, &[]);
                return 0;
            }
            *n = r.ports(&[name], &[disp], 1, &[]);
            return 0;
        }
        MIG_mach_vm_read => {
            // (address, size) -> data (out-of-line copy), dataCnt; the target task's memory
            let addr: u64 = arg(rq, 0);
            let size: u64 = arg(rq, 8);
            let hp = proc::host_pid_of(ipc::pid_of_task(rq.kobj_data as c_int));
            if hp < 0 || size == 0 || size > (64u64 << 20) {
                *n = r.simple(KERN_INVALID_ARGUMENT, &[]);
                return 0;
            }
            // SAFETY: this thread's own buffer; it is not touched again until the next mach_vm_read on this thread.
            let buf = unsafe { &mut *g_vm_read_buf.with(|b| b.get()) };
            buf.clear();
            buf.resize(size as usize, 0);
            let l = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: size as usize };
            let rm = libc::iovec { iov_base: addr as *mut c_void, iov_len: size as usize };
            // SAFETY: process_vm_readv writes at most size bytes into buf.
            if unsafe { libc::process_vm_readv(hp, &l, 1, &rm, 1, 0) } != size as isize {
                *n = r.simple(1, &[]); // KERN_INVALID_ADDRESS
                return 0;
            }
            let mut sp =
                ReplySpec { has_ool: true, ool: buf.as_ptr().cast(), ool_len: size as u32, ..Default::default() };
            let cnt = size as u32;
            sp.payload = cnt.to_ne_bytes().to_vec();
            *n = r.spec(&sp);
            return 0;
        }
        MIG_mach_port_peek => {
            // (name, trailer_type, request_seqnop, trailer_infopCnt) -> request_seqnop, msg_sizep, msg_idp,
            // trailer_infopCnt, trailer_infop[cnt]: what a receive would get, left queued. Chromium's WaitableEvent
            // asks whether its port has a message this way.
            *n = if rq.bits & 0x80000000 != 0 || rq.data_size != 16 {
                r.simple(-304, &[]) // MIG_BAD_ARGUMENTS
            } else if kind != Kobj::kTask {
                r.simple(16, &[]) // KERN_INVALID_TASK
            } else {
                match ipc::port_peek(rq.kobj_data as c_int, arg(rq, 0), arg(rq, 4), arg(rq, 8), arg(rq, 12)) {
                    Ok(p) => {
                        let mut out = [0u8; 16 + 68];
                        for (field, v) in out.chunks_exact_mut(4).zip([p.seqno, p.size, p.id as u32, p.trailer_bytes]) {
                            field.copy_from_slice(&v.to_ne_bytes());
                        }
                        out[16..].copy_from_slice(&p.trailer);
                        r.simple(KERN_SUCCESS, &out[..16 + p.trailer_bytes as usize])
                    }
                    Err(kr) => r.simple(kr, &[]),
                }
            };
            return 0;
        }
        MIG_mach_port_get_context_from_user => {
            // (name) -> context (this task's own ports)
            let mut ctx: u64 = 0;
            let kr = ipc::port_get_context(arg(rq, 0), &mut ctx);
            *n = if kr != 0 { r.simple(kr, &[]) } else { r.simple(KERN_SUCCESS, &ctx.to_ne_bytes()) };
            return 0;
        }
        MIG_mach_port_set_context => {
            // (name: u32, context: u64 at offset 4 after NDR)
            *n = r.simple(ipc::port_set_context(arg(rq, 0), arg(rq, 4)), &[]);
            return 0;
        }
        MIG_host_request_notification => {
            // calendar changes: never sent here
            *n = r.simple(KERN_SUCCESS, &[]);
            return 0;
        }
        MIG_clock_get_time => {
            let ts = match (kind, rq.kobj_data) {
                (Kobj::kClock, 0) => crate::commpage::tick_time(crate::commpage::absolute_time(), false),
                (Kobj::kClock, 1) => {
                    let Some(ts) = crate::commpage::calendar_time() else {
                        *n = r.simple(KERN_FAILURE, &[]);
                        return 0;
                    };
                    ts
                }
                _ => {
                    *n = r.simple(KERN_INVALID_ARGUMENT, &[]);
                    return 0;
                }
            };
            let v: [u32; 2] = [ts.tv_sec as u32, ts.tv_nsec as u32];
            *n = r.simple(KERN_SUCCESS, bytes_of(&v));
            return 0;
        }
        // A garbage collector stopping the world (Boehm GC in Unity's IL2CPP): the thread is the
        // one the message was sent to, named by the port in the sender's space (this process's).
        MIG_thread_suspend => {
            *n = r.simple(thread_suspend_port(rq.remote), &[]);
            return 0;
        }
        MIG_thread_resume => {
            *n = r.simple(thread_resume_port(rq.remote), &[]);
            return 0;
        }
        MIG_thread_terminate => {
            let kr = if kind == Kobj::kThread { thread_terminate_port(rq.remote) } else { KERN_INVALID_ARGUMENT };
            *n = r.simple(kr, &[]);
            // The libsystem stub moves the send right in (thread_act_consume_ref_t): XNU's copyin takes it from the
            // caller's space, whatever the answer. A stub that copies it keeps it, a dead name once the thread ended.
            if rq.bits & 0x1f == 17 {
                ipc::port_deallocate(rq.remote);
            }
            return 0;
        }
        MIG_thread_get_state_to_user => {
            // (flavor, old_stateCnt) -> old_stateCnt, old_state[old_stateCnt]
            let flavor: u32 = arg(rq, 0);
            let mut count: u32 = arg(rq, 4);
            let mut reply = [0u32; 1 + 70];
            if count > 70 {
                count = 70;
            }
            let kr = thread_get_state_port(rq.remote, flavor, reply[1..].as_mut_ptr(), &mut count);
            reply[0] = count;
            *n = if kr != 0 {
                r.simple(kr, &[])
            } else {
                r.simple(KERN_SUCCESS, &bytes_of(&reply)[..(4 * (1 + count)) as usize])
            };
            return 0;
        }
        MIG_thread_info => {
            if kind != Kobj::kThread || rq.data_size < 8 {
                *n = r.simple(KERN_INVALID_ARGUMENT, &[]);
                return 0;
            }
            let flavor: i32 = arg(rq, 0);
            let cnt: u32 = arg(rq, 4);
            let mut buf = [0i32; 32];
            let got = thread_info(rq.remote, flavor, &mut buf, cnt);
            if got == 0 {
                *n = r.simple(KERN_INVALID_ARGUMENT, &[]);
                return 0;
            }
            let mut payload = [0u8; 4 + 32 * 4];
            payload[..4].copy_from_slice(&got.to_ne_bytes());
            for i in 0..got as usize {
                payload[4 + 4 * i..8 + 4 * i].copy_from_slice(&buf[i].to_ne_bytes());
            }
            *n = r.simple(KERN_SUCCESS, &payload[..(4 + got * 4) as usize]);
            return 0;
        }
        MIG_thread_policy_get => {
            // (flavor, count, get_default) -> policy_info[count], get_default. Policies set
            // are not kept (thread_policy_set is a hint here), so every thread is a timeshare
            // thread with nothing set. get_default comes back true where XNU sets it: for a
            // policy the thread does not have (CoreAudio reads "this is a real-time thread"
            // from THREAD_EXTENDED_POLICY coming back as a default).
            let flavor: u32 = arg(rq, 0);
            let want: u32 = arg(rq, 4);
            let mut get_default: u32 = arg(rq, 8);
            let mut info = [0u32; 5];
            let mut cnt: u32;
            match flavor {
                1 => {
                    // THREAD_EXTENDED_POLICY: timeshare
                    cnt = 1;
                    info[0] = 1;
                }
                2 | 10 => {
                    // THREAD_TIME_CONSTRAINT(_WITH_PRIORITY)_POLICY: not real-time, the defaults
                    cnt = if flavor == 2 { 4 } else { 5 };
                    get_default = 1;
                    info[1] = 120000; // half a quantum (10 ms) of computation, in timebase units
                    info[2] = 240000;
                    info[3] = 1; // preemptible
                    info[4] = 97; // BASEPRI_RTQUEUES
                }
                // PRECEDENCE, AFFINITY, BACKGROUND, LATENCY_QOS, THROUGHPUT_QOS
                3 | 4 | 5 | 7 | 8 => cnt = 1,
                9 => cnt = 2, // THREAD_QOS_POLICY: unspecified
                _ => cnt = 0,
            }
            if cnt == 0 || (want < cnt && flavor != 1) {
                *n = r.simple(4 /*KERN_INVALID_ARGUMENT*/, &[]);
                return 0;
            }
            if want < cnt {
                cnt = want;
            }
            let mut reply = [0u32; 7];
            reply[0] = cnt;
            reply[1..1 + cnt as usize].copy_from_slice(&info[..cnt as usize]);
            reply[1 + cnt as usize] = get_default;
            *n = r.simple(KERN_SUCCESS, &bytes_of(&reply)[..(4 * (cnt + 2)) as usize]);
            return 0;
        }
        MIG_task_policy_get => {
            // (flavor, count, get_default) -> policy_info[count], get_default
            if rq.bits & MACH_MSGH_BITS_COMPLEX != 0 || rq.data_size != 12 {
                *n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/, &[]);
                return 0;
            }
            let (flavor, want, get_default): (u32, u32, u32) = (arg(rq, 0), arg(rq, 4), arg(rq, 8));
            let role =
                (kind == Kobj::kTask).then(|| proc::task_role(ipc::pid_of_task(rq.kobj_data as c_int), None)).flatten();
            let answer = role.and_then(|role| task_policy(flavor, want, get_default != 0, role));
            *n = match answer {
                None => r.simple(KERN_INVALID_ARGUMENT, &[]),
                Some((cnt, info)) => {
                    let mut reply = [0u32; 18];
                    reply[0] = cnt as u32;
                    reply[1..=cnt].copy_from_slice(&info[..cnt]);
                    reply[1 + cnt] = get_default;
                    r.simple(KERN_SUCCESS, &bytes_of(&reply)[..4 * (cnt + 2)])
                }
            };
            return 0;
        }
        MIG_task_policy_set => {
            // (flavor, count, policy_info[count]): the role is kept
            let cnt: u32 = if rq.data_size >= 8 { arg(rq, 4) } else { 0 };
            if rq.bits & MACH_MSGH_BITS_COMPLEX != 0 || rq.data_size < 8 || cnt > 16 || rq.data_size != 8 + 4 * cnt {
                *n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/, &[]);
                return 0;
            }
            let flavor: u32 = arg(rq, 0);
            let mut kr = KERN_SUCCESS;
            if flavor == 1 && cnt >= 1 && kind == Kobj::kTask {
                // TASK_CATEGORY_POLICY: no task sets its own outside macOS
                let role: i32 = arg(rq, 8);
                let pid = ipc::pid_of_task(rq.kobj_data as c_int);
                if pid == proc::self_pid() || !(1..=7).contains(&role) {
                    kr = KERN_INVALID_ARGUMENT;
                } else if matches!(role, 1 | 2 | 7) {
                    // FOREGROUND, BACKGROUND, DEFAULT: the roles any task may be given
                    proc::task_role(pid, Some(role));
                }
            } else if flavor == 3 {
                kr = KERN_INVALID_ARGUMENT; // TASK_SUPPRESSION_POLICY: XNU takes it on macOS only
            }
            *n = r.simple(kr, &[]);
            return 0;
        }
        MIG_thread_policy_set if features::on(Feature::QosPolicy) => {
            // (flavor, policy_infoCnt, policy_info[policy_infoCnt])
            let mut words = [0i32; 16]; // THREAD_POLICY_STATE_COUNT at most
            let count = if rq.data_size >= 8 { arg::<u32>(rq, 4) as usize } else { usize::MAX };
            let well_formed = kind == Kobj::kThread
                && rq.bits & MACH_MSGH_BITS_COMPLEX == 0
                && count <= words.len()
                && rq.data_size as usize >= 8 + 4 * count;
            let mut kr = KERN_INVALID_ARGUMENT;
            if well_formed {
                for (i, w) in words[..count].iter_mut().enumerate() {
                    *w = arg(rq, 8 + 4 * i as u32);
                }
                if let Ok(change) = qos::decode_policy(arg(rq, 0), &words[..count]) {
                    kr = KERN_SUCCESS;
                    if let Some(change) = change {
                        threads::change_thread_state(rq.remote, change);
                    }
                }
            }
            *n = r.simple(kr, &[]);
            return 0;
        }
        MIG_mach_memory_entry_ownership_from_user => {
            // (memory entry) [owner] ledger_tag, ledger_flags: whose footprint the entry's pages count
            // in. Core Audio's MemorySample gives a client's sound (a system sound, the keyboard's
            // click) to the client's identity token this way before it maps it, and drops the sound
            // where the call fails. Keep XNU's check order: flags other than
            // VM_LEDGER_FLAGS_USER are refused; giving the pages to another task, the network tag
            // and the no-footprint flags need com.apple.private.memory.ownership_transfer (audiomxd
            // has it); then refused are tags outside VM_LEDGER_TAG_UNCHANGED..VM_LEDGER_TAG_MAX and
            // what is no entry or has no object of its own to give, and VM_LEDGER_TAG_NONE for one
            // that is not purgeable. A null owner leaves the existing charge in place.
            if rq.nports != 1 || rq.data_size != 8 || rq.data.is_null() {
                *n = r.simple(KERN_INVALID_ARGUMENT, &[]);
                return 0;
            }
            let tag: i32 = arg(rq, 0);
            let flags: i32 = arg(rq, 4);
            if (flags & !3) != 0 {
                *n = r.simple(KERN_INVALID_ARGUMENT, &[]);
                return 0;
            }
            let me = ipc::current_task();
            let mut od: u64 = 0;
            let target = if rq.ports[0] == 0 {
                None
            } else {
                let owner = ipc::kobject_of(rq.ports[0], Some(&mut od));
                let task = od as c_int;
                let pid = ipc::pid_of_task(task);
                if pid < 0
                    || !matches!(owner, Kobj::kTask | Kobj::kTaskIdentityToken)
                    || (owner == Kobj::kTaskIdentityToken && (od >> 32) as i32 != pid)
                {
                    *n = r.simple(KERN_INVALID_ARGUMENT, &[]);
                    return 0;
                }
                Some((task, pid))
            };
            let other = target.is_some_and(|(task, _)| task != me);
            let mut value = [0u8; 16];
            // SAFETY: g_exe_path is set at exec before guest threads run.
            let exe = cbuf(unsafe { &*crate::g_exe_path.get() });
            if (other || tag == 2 /*VM_LEDGER_TAG_NETWORK*/ || flags != 0)
                && !trap::entitlement(exe, c"com.apple.private.memory.ownership_transfer", &mut value)
            {
                *n = r.simple(8 /*KERN_NO_ACCESS*/, &[]);
                return 0;
            }
            let ok = kind == Kobj::kMemEntry
                && memobj::assign_ownership(rq.kobj_data, target.map(|(_, pid)| pid), tag, flags);
            *n = r.simple(if ok { KERN_SUCCESS } else { KERN_INVALID_ARGUMENT }, &[]);
            return 0;
        }
        _ => {}
    }
    // Routines that only need success: set-calls and policy hints.
    match rq.id {
        MIG_mach_port_set_attributes => {
            // (name, flavor, port_infoCnt, port_info[port_infoCnt])
            let count: u32 = arg(rq, 8);
            let well_formed = rq.bits & MACH_MSGH_BITS_COMPLEX == 0 && count <= 10 && rq.data_size == 12 + 4 * count;
            let kr = if !well_formed {
                -304 // MIG_BAD_ARGUMENTS
            } else if kind != Kobj::kTask {
                16 // KERN_INVALID_TASK
            } else if rq.kobj_data as c_int != ipc::current_task() {
                KERN_INVALID_ARGUMENT
            } else {
                let mut info = [0i32; 10];
                for (i, v) in info[..count as usize].iter_mut().enumerate() {
                    *v = arg(rq, 12 + 4 * i as u32);
                }
                ipc::port_set_attributes(arg(rq, 0), arg(rq, 4), &info[..count as usize])
            };
            *n = r.simple(kr, &[]);
            return 0;
        }
        // launchd checks its service ports' attributes
        MIG_mach_port_assert_attributes | MIG_thread_policy_set | MIG_thread_policy | MIG_thread_set_policy => {
            *n = r.simple(KERN_SUCCESS, &[]);
            return 0;
        }
        _ => {}
    }
    ilog!(kMissing, "MIG %u %s on kobject %d", rq.id, routine_name(rq.id).as_ptr(), kind.0 as c_int);
    *n = r.simple(MIG_BAD_ID, &[]);
    let _ = c;
    0
}

/// host, task and thread _{get,set,swap}_exception_ports. (mask) or (mask, port, behavior, flavor) -> 32 port
/// descriptors, then a count and that many masks, behaviors and flavors.
fn exception_ports(r: &mut Reply, kind: Kobj, rq: &Request) -> u32 {
    let get = matches!(
        rq.id,
        MIG_host_get_exception_ports
            | MIG_task_get_exception_ports_from_user
            | MIG_thread_get_exception_ports_from_user
    );
    let swap = matches!(
        rq.id,
        MIG_host_swap_exception_ports | MIG_task_swap_exception_ports | MIG_thread_swap_exception_ports
    );
    let complex = rq.bits & 0x80000000 != 0;
    let well_formed = if get {
        !complex && rq.size == 36 && rq.data_size == 4
    } else {
        // SAFETY: parse() has read the descriptor count of a complex message from the body.
        let one = complex && rq.size == 60 && unsafe { rq.body.cast::<u32>().read_unaligned() } == 1;
        one && rq.nports == 1 && rq.data_size == 12
    };
    if !well_formed {
        return r.simple(-304 /*MIG_BAD_ARGUMENTS*/, &[]);
    }
    let target = match rq.id {
        MIG_host_get_exception_ports | MIG_host_set_exception_ports | MIG_host_swap_exception_ports => {
            if (kind != Kobj::kHost && kind != Kobj::kHostPriv) || proc::cred_copy().euid != 0 {
                return r.simple(KERN_INVALID_ARGUMENT, &[]);
            }
            ipc::ExcTarget::Host
        }
        MIG_task_get_exception_ports_from_user | MIG_task_set_exception_ports | MIG_task_swap_exception_ports => {
            if kind != Kobj::kTask {
                return r.simple(16 /*KERN_INVALID_TASK*/, &[]);
            }
            ipc::ExcTarget::Task(rq.kobj_data)
        }
        _ if kind != Kobj::kThread => return r.simple(KERN_INVALID_ARGUMENT, &[]),
        _ => ipc::ExcTarget::Thread(rq.remote),
    };
    let mask = arg(rq, 0);
    let result = if get {
        ipc::exception_ports_get(target, mask)
    } else {
        ipc::exception_ports_set(target, mask, rq.ports[0], arg(rq, 4), arg(rq, 8), swap)
    };
    let old = match result {
        Ok(old) => old,
        Err(kr) => return r.simple(kr, &[]),
    };
    if !get && !swap {
        return r.simple(KERN_SUCCESS, &[]);
    }
    let mut names = [0u32; 32];
    names[..old.ports.len()].copy_from_slice(&old.ports);
    let mut data = (old.count as u32).to_ne_bytes().to_vec();
    data.extend(old.masks[..old.count].iter().flat_map(|v| v.to_ne_bytes()));
    for array in [&old.behaviors, &old.flavors] {
        data.extend(array[..old.count].iter().flat_map(|v| v.to_ne_bytes()));
    }
    r.ports(&names, &[MACH_MSG_TYPE_MOVE_SEND; 32], 32, &data)
}

/// The protection to map a memory entry with, which gives `given`, or None where more than that is asked, now or at
/// most. In XNU's order (vm_sanitize_cur_and_max_prots, then vm_map_enter_mem_object): a current protection beyond the
/// maximum is cut to it; an executable one is readable too; each marked VM_PROT_IS_MASK is cut to what the entry gives;
/// then both are checked. A mask can leave nothing, which must not become the mapping helpers' default.
fn entry_map_prot(cur: i32, max: i32, given: c_int) -> Option<c_int> {
    const IS_MASK: i32 = memobj::VM_PROT_IS_MASK as i32;
    let mut want_max = max & 7;
    let mut want = cur & 7 & want_max;
    if want & libc::PROT_EXEC != 0 {
        want |= libc::PROT_READ;
    }
    if max & IS_MASK != 0 {
        want_max &= given;
    }
    if cur & IS_MASK != 0 {
        want &= given;
    }
    ((want | want_max) & !given == 0).then_some(want | memobj::kExactProt)
}

/// mach_vm_remap and mach_vm_remap_new (osfmk/mach/mach_vm.defs): [src_task port] target_address, size, mask, flags,
/// src_address, copy, [cur_protection, max_protection,] inheritance. Answers the address and both protections, which
/// the new call is given.
fn vm_remap(kind: Kobj, rq: &Request, is_new: bool) -> Result<(u64, c_int, c_int), i32> {
    let (mut addr, size, mask): (u64, u64, u64) = (arg(rq, 0), arg(rq, 8), arg(rq, 16));
    let (flags, src, copy): (u32, u64, bool) = (arg(rq, 24), arg(rq, 28), arg::<i32>(rq, 36) != 0);
    let target_task = rq.kobj_data as c_int;
    let here = ipc::current_task();
    let want = if is_new {
        if rq.bits & MACH_MSGH_BITS_COMPLEX == 0 || rq.size != 100 || rq.nports != 1 || rq.data_size != 52 {
            return Err(-304); // MIG_BAD_ARGUMENTS
        }
        if kind != Kobj::kTask || ipc::pid_of_task(target_task) <= 0 {
            return Err(16); // KERN_INVALID_TASK
        }
        // VM_FLAGS_USER_REMAP: ANYWHERE, RANDOM_ADDR, RESILIENT_CODESIGN, RESILIENT_MEDIA, OVERWRITE, RETURN_DATA_ADDR
        let (cur, max, inherit): (c_int, c_int, u32) = (arg(rq, 40), arg(rq, 44), arg(rq, 48));
        if flags & !0x0010_4069 != 0 || inherit > 2 {
            return Err(KERN_INVALID_ARGUMENT);
        }
        // Only this task's own memory can be mapped again.
        let mut data = 0u64;
        if ipc::kobject_of(rq.ports[0], Some(&mut data)) != Kobj::kTask || data as c_int != here {
            return Err(KERN_INVALID_ARGUMENT);
        }
        Some((cur, max))
    } else {
        None
    };
    let (mut cur, mut max) = (0, 0);
    let kr = if target_task != here {
        memobj::remap_remote(target_task, &mut addr, size, mask, flags, src, copy, want, &mut cur, &mut max)
    } else {
        memobj::remap(&mut addr, size, mask, flags, src, copy, want, &mut cur, &mut max)
    };
    if kr == 0 {
        if target_task == here {
            crate::isa_compat::note_copy(src, addr, size);
        }
        Ok((addr, cur, max))
    } else {
        Err(kr)
    }
}

/// The MIG_mach_vm_map case of serve().
fn mach_vm_map(r: &mut Reply, rq: &Request) -> u32 {
    // [object port] address, size, mask, flags, offset, copy, cur, max, inheritance
    let mut addr: u64 = arg(rq, 0);
    let size: u64 = arg(rq, 8);
    let mask: u64 = arg(rq, 16);
    let flags: u32 = arg(rq, 24);
    let cur: i32 = arg(rq, 40);
    let target_task = rq.kobj_data as c_int;
    if rq.nports != 0 && rq.ports[0] != 0 {
        let mut idx: u64 = 0;
        if ipc::kobject_of(rq.ports[0], Some(&mut idx)) != Kobj::kMemEntry {
            ilog!(kMissing, "mach_vm_map of object %#x (not a memory entry)", rq.ports[0]);
            return r.simple(KERN_INVALID_ARGUMENT, &[]);
        }
        let Some(prot) = entry_map_prot(cur, arg(rq, 44), memobj::entry_prot(idx)) else {
            return r.simple(17 /*KERN_INVALID_RIGHT*/, &[]);
        };
        let kr = if target_task != ipc::current_task() {
            memobj::map_entry_remote(
                target_task,
                idx,
                &mut addr,
                size,
                mask,
                flags,
                arg(rq, 28),
                arg::<i32>(rq, 36) != 0,
                prot,
            )
        } else {
            memobj::map_entry(idx, &mut addr, size, mask, flags, arg(rq, 28), arg::<i32>(rq, 36) != 0, prot)
        };
        return if kr != 0 { r.simple(kr, &[]) } else { r.simple(KERN_SUCCESS, &addr.to_ne_bytes()) };
    }
    if target_task != ipc::current_task() {
        let mut msz = size;
        let mut mport: u32 = 0;
        let mut kr = memobj::make_entry(&mut msz, 0, (cur & 7) as u32 | 0x020000 /*NAMED_CREATE*/, 0, &mut mport);
        if kr == 0 {
            let mut idx: u64 = 0;
            if ipc::kobject_of(mport, Some(&mut idx)) == Kobj::kMemEntry {
                kr = memobj::map_entry_remote(target_task, idx, &mut addr, size, mask, flags, 0, false, cur & 7);
            } else {
                kr = KERN_INVALID_ARGUMENT;
            }
            ipc::port_deallocate(mport);
        }
        return if kr != 0 { r.simple(kr, &[]) } else { r.simple(KERN_SUCCESS, &addr.to_ne_bytes()) };
    }
    let kr = vm::map_anon(&mut addr, size, mask, flags, cur & 7);
    if kr != 0 {
        r.simple(kr, &[])
    } else {
        r.simple(KERN_SUCCESS, &addr.to_ne_bytes())
    }
}

// Visit only the first accessible VMA at or above the requested address.
// The host also maps the unused part of the guest reservation as PROT_NONE.
fn next_region(want: u64, start: u64, end: u64) -> Option<(u64, u64, u64, c_int, bool)> {
    if want >= end {
        return None;
    }
    let region = memobj::guest_region(c"/proc/self/maps", want.max(start), |r| r.prot != libc::PROT_NONE)??;
    (region.lo < end).then_some((region.lo.max(start), region.hi, region.offset, region.prot, region.shared))
}

/// The MIG_mach_vm_region case of serve().
fn mach_vm_region(r: &mut Reply, rq: &Request) -> u32 {
    // (address, flavor, infoCnt) -> address, size, info, object_name: the first mapped
    // region at or above address in the caller's space, from the host's map (a region
    // here is one host mapping; the PROT_NONE reservation counts as unmapped).
    let want: u64 = arg(rq, 0);
    let flavor: i32 = arg(rq, 8);
    let cnt: u32 = arg(rq, 12);
    if rq.kobj_data as c_int != ipc::current_task() || (flavor != 9 && flavor != 10) {
        ilog!(kMissing, "mach_vm_region task %llu flavor %d", rq.kobj_data, flavor);
        return r.simple(KERN_INVALID_ARGUMENT, &[]);
    }
    let Some((lo, hi, off, host_prot, shared)) = next_region(want, vm::kGuestLo, vm::kGuestHi) else {
        return r.simple(1, &[]); // KERN_INVALID_ADDRESS: nothing above
    };
    let prot = memobj::logical_prot(lo, host_prot);
    let mut sp = ReplySpec::default();
    sp.ports.push(0); // object_name: always null
    sp.u64(lo);
    sp.u64(hi - lo);
    // vm_region_basic_info_64 (packed, 36 bytes): protection, max_protection, inheritance,
    // shared, reserved, offset, behavior, user_wired_count. Flavor 10 is the 32-bit form.
    let mut words: u32 = if flavor == 9 { 9 } else { 8 };
    if cnt < words {
        words = cnt;
    }
    let mut info = [0u8; 36];
    let v32: [i32; 5] = [prot, 7, 1 /*VM_INHERIT_COPY*/, shared as i32, 0];
    info[..20].copy_from_slice(bytes_of(&v32));
    if flavor == 9 {
        info[20..28].copy_from_slice(&off.to_ne_bytes());
    } else {
        let o32 = off as u32;
        info[20..24].copy_from_slice(&o32.to_ne_bytes());
    }
    sp.u32(words);
    sp.append(&info[..(words * 4) as usize]);
    r.spec(&sp)
}

/// task_policy_get's answer for a task of `role`: the words and how many, None for a flavor that cannot be read or a
/// caller with less room. Only the role is ever set here: the QoS tiers and the suppression policy (which iOS lets
/// nobody set) read as unset.
fn task_policy(flavor: u32, want: u32, get_default: bool, role: i32) -> Option<(usize, [u32; 16])> {
    let mut info = [0u32; 16];
    let cnt = match flavor {
        1 => {
            // TASK_CATEGORY_POLICY
            info[0] = if get_default { 0 } else { role as u32 };
            1
        }
        3 => 16,    // TASK_SUPPRESSION_POLICY
        8 | 9 => 2, // TASK_BASE_QOS_POLICY, TASK_OVERRIDE_QOS_POLICY
        _ => return None,
    };
    (want as usize >= cnt).then_some((cnt, info))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_task_policy_reads_the_role_and_unset_tiers() {
        assert_eq!(task_policy(1, 1, false, 7), Some((1, [7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])));
        assert_eq!(task_policy(1, 4, true, 7), Some((1, [0; 16])), "the default is no role");
        assert_eq!(task_policy(3, 16, false, 1), Some((16, [0; 16])));
        assert_eq!(task_policy(3, 15, false, 1), None);
        assert_eq!(task_policy(8, 2, false, 1), Some((2, [0; 16])));
        assert_eq!(task_policy(10, 16, false, 1), None, "setter only");
    }

    #[test]
    fn region_lookup_skips_reservations_and_observes_protection_changes() {
        // SAFETY: reserve three pages for this test alone and split them with mprotect.
        unsafe {
            let page = libc::sysconf(libc::_SC_PAGESIZE) as usize;
            let p = libc::mmap(
                core::ptr::null_mut(),
                3 * page,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(p, libc::MAP_FAILED);
            let start = p as u64;
            let mid = start + page as u64;
            let end = start + 3 * page as u64;
            assert_eq!(libc::mprotect(p.add(page), page, libc::PROT_READ), 0);
            let r = (mid, mid + page as u64, 0, libc::PROT_READ, false);
            assert_eq!(next_region(start, start, end), Some(r));
            assert_eq!(next_region(mid + 1, start, end), Some(r));
            assert_eq!(next_region(mid + page as u64, start, end), None);
            assert_eq!(libc::mprotect(p.add(page), page, libc::PROT_NONE), 0);
            assert_eq!(next_region(start, start, end), None);
            assert_eq!(libc::munmap(p, 3 * page), 0);
        }
    }

    #[test]
    fn reply_spec_payload() {
        let mut r = ReplySpec::default();
        assert_eq!(r.port_disposition, 17);
        r.cstr(b"abcde");
        assert_eq!(r.payload, [0, 0, 0, 0, 5, 0, 0, 0, b'a', b'b', b'c', b'd', b'e', 0, 0, 0]);
        r.payload.clear();
        r.inband(&[1, 2]);
        r.u64(0x0102030405060708);
        assert_eq!(r.payload, [2, 0, 0, 0, 1, 2, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1]);
    }

    fn clock_reply(kind: Kobj, id: u32, kobj_data: u64, input: &[u8]) -> [u32; 16] {
        let mut body = vec![0, 0, 0, 0, 1, 0, 0, 0];
        body.extend_from_slice(input);
        let mut rq = Request { id, body: body.as_ptr(), size: 24 + body.len() as u32, kobj_data, ..Default::default() };
        assert!(parse(&mut rq));
        let mut out = [0u8; 64];
        let mut c = Ctx { uc: ptr::null_mut(), th: ptr::null_mut() };
        let mut size = 0;
        assert_eq!(serve(&mut c, kind, &rq, out.as_mut_ptr(), out.len() as u32, &mut size, &mut 0), 0);
        assert!(size >= 36);
        std::array::from_fn(|i| u32::from_ne_bytes(out[4 * i..4 * i + 4].try_into().unwrap()))
    }

    #[test]
    fn mach_clock_services_distinguish_calendar_and_system() {
        let service = |id: i32| clock_reply(Kobj::kHost, MIG_host_get_clock_service, 0, &id.to_ne_bytes());
        let system = service(0);
        let calendar = service(1);
        assert_eq!(system[7], ipc::kClockName);
        assert_ne!(calendar[7], system[7]);
        assert_eq!(service(2)[8], KERN_INVALID_ARGUMENT as u32);
        assert_eq!(clock_reply(Kobj::kHost, MIG_host_get_clock_service, 0, &[])[8], KERN_INVALID_ARGUMENT as u32);
        assert_eq!(clock_reply(Kobj::kTask, MIG_clock_get_time, 0, &[])[8], KERN_INVALID_ARGUMENT as u32);
    }

    #[test]
    fn mach_clock_system_matches_absolute_ticks() {
        let ns = || crate::commpage::absolute_time() as u128 * 125 / 3;
        let before = ns();
        let out = clock_reply(Kobj::kClock, MIG_clock_get_time, 0, &[]);
        let after = ns();
        assert_eq!(out[8], 0);
        assert!(out[10] < 1_000_000_000);
        assert!((before..=after).contains(&(u128::from(out[9]) * 1_000_000_000 + u128::from(out[10]))));
    }

    #[test]
    fn mach_clock_calendar_matches_realtime() {
        let ns = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let before = ns();
        let out = clock_reply(Kobj::kClock, MIG_clock_get_time, 1, &[]);
        let after = ns();
        assert_eq!(out[8], 0);
        assert!(out[10] < 1_000_000_000);
        assert!((before..=after).contains(&(u128::from(out[9]) * 1_000_000_000 + u128::from(out[10]))));
    }

    fn take_ownership(kind: Kobj, kobj_data: u64, owner: u32, tag: i32, flags: i32) -> i32 {
        // One port descriptor, an NDR record and two inline integers.
        let mut body = [0u8; 32];
        body[..4].copy_from_slice(&1u32.to_ne_bytes());
        body[4..8].copy_from_slice(&owner.to_ne_bytes());
        body[14] = MACH_MSG_TYPE_COPY_SEND as u8;
        body[20] = 1;
        body[24..28].copy_from_slice(&tag.to_ne_bytes());
        body[28..32].copy_from_slice(&flags.to_ne_bytes());
        let mut rq = Request {
            bits: MACH_MSGH_BITS_COMPLEX,
            body: body.as_ptr(),
            size: 24 + body.len() as u32,
            id: MIG_mach_memory_entry_ownership_from_user,
            kobj_data,
            ..Default::default()
        };
        assert!(parse(&mut rq));
        let mut out = [0u8; 64];
        let mut n = 0u32;
        let mut notifier = 0u64;
        let mut c = Ctx { uc: ptr::null_mut(), th: ptr::null_mut() };
        assert_eq!(serve(&mut c, kind, &rq, out.as_mut_ptr(), out.len() as u32, &mut n, &mut notifier), 0);
        assert!(n >= 36);
        // Simple reply layout: 24-byte header + 8-byte NDR + 4-byte RetCode.
        i32::from_ne_bytes(out[32..36].try_into().unwrap())
    }

    #[test]
    fn webkit_purgeable_shared_entry_ownership() {
        // The guest mapping and scratch directory are process-wide. Keep them
        // separate from other memory-entry and filesystem tests.
        const CHILD: &str = "IKERNEL_TEST_WEBKIT_MEMORY";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "mig::tests::webkit_purgeable_shared_entry_ownership"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            return;
        }
        let scratch = std::env::temp_dir().join(format!("ikernel-webkit-memory-{}", std::process::id()));
        std::fs::create_dir(&scratch).unwrap();
        crate::path::set_shm_parent(&std::ffi::CString::new(scratch.as_os_str().as_encoded_bytes()).unwrap());
        crate::shm::init();
        ipc::init(1);
        memobj::init();
        let len = 2 * vm::kPage;
        // SAFETY: use a hint with no MAP_FIXED and check the reservation before map_anon replaces it.
        let reservation = unsafe {
            libc::mmap(
                vm::kAllocHint as *mut _,
                len as usize,
                libc::PROT_NONE,
                libc::MAP_ANONYMOUS | libc::MAP_PRIVATE,
                -1,
                0,
            )
        };
        assert_eq!(reservation as u64, vm::kAllocHint);
        let me = ipc::current_task();
        let owner = ipc::task_port_name(me, 1);
        assert_ne!(owner, 0);
        let mut addr = vm::kAllocHint;
        // WebCore SharedMemory::allocate and ::createSendRight on 24B156.
        assert_eq!(vm::map_anon(&mut addr, len, 0, 3, 3), KERN_SUCCESS);
        assert_eq!(addr, vm::kAllocHint);
        // SAFETY: the test has just mapped this page read/write.
        unsafe { (addr as *mut u32).write(0x2468) };
        let mut size = len;
        let mut name = 0;
        assert_eq!(memobj::make_entry(&mut size, addr, 0x500041, 0, &mut name), KERN_SUCCESS);
        let mut object = 0;
        assert_eq!(ipc::kobject_of(name, Some(&mut object)), Kobj::kMemEntry);
        // SAFETY: extracting a shared handle leaves the source mapped.
        assert_eq!(unsafe { (addr as *const u32).read() }, 0x2468);
        assert_eq!(memobj::charge_for_test(object), (1, 0, 0, len));
        let receiver = ipc::task_create_for_spawn(2, me);
        let other = ipc::task_port_name(receiver, 2);
        assert_eq!(take_ownership(Kobj::kMemEntry, object, other, 4, 0), 8);
        assert_eq!(take_ownership(Kobj::kMemEntry, object, name, 4, 0), KERN_INVALID_ARGUMENT);
        let stale = ipc::kobject_port(Kobj::kTaskIdentityToken, (9u64 << 32) | me as u64);
        assert_eq!(take_ownership(Kobj::kMemEntry, object, stale, 4, 0), KERN_INVALID_ARGUMENT);
        assert_eq!(memobj::charge_for_test(object), (1, 0, 0, len));
        ipc::become_task(receiver);
        let receiver_self = ipc::task_port_name(receiver, 2);
        assert_eq!(take_ownership(Kobj::kMemEntry, object, receiver_self, 4, 0), KERN_SUCCESS);
        assert_eq!(take_ownership(Kobj::kMemEntry, object, receiver_self, -1, 0), KERN_SUCCESS);
        assert_eq!(memobj::charge_for_test(object), (2, 4, 0, len));
        ipc::become_task(me);

        // A prefix or sub-entry may still be mapped, but it cannot move
        // another process's charge for the entire backing object.
        let mut prefix = vm::kPage;
        let mut view = 0;
        assert_eq!(memobj::make_entry(&mut prefix, addr, 0x500043, 0, &mut view), KERN_SUCCESS);
        let mut partial = 0;
        assert_eq!(ipc::kobject_of(view, Some(&mut partial)), Kobj::kMemEntry);
        assert_eq!(take_ownership(Kobj::kMemEntry, partial, owner, 3, 0), KERN_INVALID_ARGUMENT);
        assert_eq!(memobj::charge_for_test(object), (2, 4, 0, len));
        assert_eq!(ipc::port_deallocate(view), 0);
        assert_eq!(ipc::port_deallocate(name), 0);
        assert_eq!(take_ownership(Kobj::kMemEntry, object, owner, 4, 0), KERN_INVALID_ARGUMENT);
        assert_eq!(vm::deallocate(addr, len), 0);

        // An entry's protection is its own (#3325): a view cannot have more than its parent, and a map cannot ask for
        // more than the entry gives, now or at most.
        assert_eq!(vm::map_anon(&mut addr, len, 0, 3, 3), KERN_SUCCESS);
        assert_eq!(memobj::make_entry(&mut size, addr, 0x500041, 0, &mut name), KERN_SUCCESS);
        assert_eq!(ipc::kobject_of(name, Some(&mut object)), Kobj::kMemEntry);
        assert_eq!(memobj::entry_prot(object), 1);
        assert_eq!(memobj::make_entry(&mut prefix, 0, 3, name, &mut view), 2);
        assert_eq!(memobj::make_entry(&mut prefix, 0, 0x43, name, &mut view), KERN_SUCCESS);
        assert_eq!(ipc::kobject_of(view, Some(&mut partial)), Kobj::kMemEntry);
        assert_eq!(memobj::entry_prot(partial), 1);
        let mut mapped = 0;
        let prot = entry_map_prot(0x43, 0x47, memobj::entry_prot(partial)).unwrap();
        assert_eq!(memobj::map_entry(partial, &mut mapped, vm::kPage, 0, 1, 0, false, prot), KERN_SUCCESS);
        let mut host = -1;
        memobj::visit_maps(mapped, |lo, _, _, prot, _, _| {
            host = if lo <= mapped { prot } else { -1 };
            false
        });
        assert_eq!(host & 3, 1);
        assert_eq!(vm::deallocate(mapped, vm::kPage), 0);
        assert_eq!((ipc::port_deallocate(view), ipc::port_deallocate(name)), (0, 0));
        assert_eq!(vm::deallocate(addr, len), 0);

        // Plain, copied and partially overwritten ranges cannot gain
        // ownership from an arbitrary request flag or a stale address.
        for (allocation, extract, overwrite) in [(0, 0x540043, false), (2, 0x200003, false), (2, 0x500043, true)] {
            assert_eq!(vm::map_anon(&mut addr, len, 0, allocation, 3), KERN_SUCCESS);
            if overwrite {
                let mut tail = addr + vm::kPage;
                assert_eq!(vm::map_anon(&mut tail, vm::kPage, 0, 0x4000, 3), KERN_SUCCESS);
            }
            assert_eq!(memobj::make_entry(&mut size, addr, extract, 0, &mut name), KERN_SUCCESS);
            assert_eq!(ipc::kobject_of(name, Some(&mut object)), Kobj::kMemEntry);
            assert_eq!(take_ownership(Kobj::kMemEntry, object, owner, 4, 0), KERN_INVALID_ARGUMENT);
            assert_eq!(ipc::port_deallocate(name), 0);
            assert_eq!(vm::deallocate(addr, len), 0);
        }
        assert_eq!(vm::map_anon(&mut addr, len, 0, 2, 1), KERN_SUCCESS);
        assert_eq!(memobj::make_entry(&mut size, addr, 0x500043, 0, &mut name), 2);
        assert_eq!(vm::deallocate(addr, len), 0);
        // SAFETY: deallocate reinstated the reservation.
        unsafe { libc::munmap(reservation, len as usize) };
        std::fs::remove_dir_all(&scratch).unwrap();
    }

    #[test]
    fn a_method_reply_is_laid_out_in_one_allocation() {
        let mut sp = ReplySpec::default();
        sp.method_output(&[1, 2, 3, 4, 5], &[7, 8], 9);
        let words: Vec<u32> = sp.payload.chunks_exact(4).map(|b| u32::from_ne_bytes(b.try_into().unwrap())).collect();
        assert_eq!(words, [5, 0x0403_0201, 5, 2, 7, 0, 8, 0, 9, 0]);
        assert_eq!(sp.payload.capacity(), sp.payload.len());
    }

    #[test]
    fn a_memory_entry_is_mapped_with_no_more_than_it_gives() {
        let exact = |p| Some(p | memobj::kExactProt);
        assert_eq!(entry_map_prot(3, 3, 3), exact(3));
        assert_eq!(entry_map_prot(1, 3, 1), None); // the maximum counts too
        assert_eq!(entry_map_prot(3, 1, 1), exact(1)); // cut to the maximum first
        assert_eq!(entry_map_prot(0x43, 0x47, 1), exact(1));
        assert_eq!(entry_map_prot(0x42, 0x47, 1), exact(0)); // nothing left is nothing, not a default
        assert_eq!(entry_map_prot(4, 7, 7), exact(5));
        assert_eq!(entry_map_prot(0, 0, 0), exact(0));
    }

    #[test]
    fn memory_entry_ownership_rules() {
        let _shm_guard = crate::shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        crate::shm::init();
        ipc::init(1);
        memobj::init();
        let call_own = |kind, index, tag, flags| take_ownership(kind, index, 0, tag, flags);

        memobj::set_entry_ledger_for_test(1, true, memobj::Ledger::kNone);
        memobj::set_entry_ledger_for_test(2, true, memobj::Ledger::kTagged);
        memobj::set_entry_ledger_for_test(3, true, memobj::Ledger::kPurgeable);

        // Flags outside VM_LEDGER_FLAGS_USER (bits 0..=1) are refused before entitlement check.
        assert_eq!(call_own(Kobj::kMemEntry, 2, 3, 4), KERN_INVALID_ARGUMENT);
        assert_eq!(call_own(Kobj::kMemEntry, 2, 3, i32::MIN), KERN_INVALID_ARGUMENT);
        // Network tag (2) and user flags (1, 2) require entitlement -> KERN_NO_ACCESS (8).
        assert_eq!(call_own(Kobj::kMemEntry, 2, 2, 0), 8);
        assert_eq!(call_own(Kobj::kMemEntry, 2, 3, 1), 8);
        assert_eq!(call_own(Kobj::kMemEntry, 2, 3, 2), 8);
        // Entitlement check runs before tag range.
        assert_eq!(call_own(Kobj::kMemEntry, 2, 6, 1), 8);
        // Tagged entry accepts UNCHANGED(-1), DEFAULT(1), MEDIA(3), GRAPHICS(4), MAX(5), rejects NONE(0) and out-of-range.
        assert_eq!(call_own(Kobj::kMemEntry, 2, -1, 0), KERN_SUCCESS);
        assert_eq!(call_own(Kobj::kMemEntry, 2, 1, 0), KERN_SUCCESS);
        assert_eq!(call_own(Kobj::kMemEntry, 2, 3, 0), KERN_SUCCESS);
        assert_eq!(call_own(Kobj::kMemEntry, 2, 5, 0), KERN_SUCCESS);
        assert_eq!(call_own(Kobj::kMemEntry, 2, 0, 0), KERN_INVALID_ARGUMENT);
        assert_eq!(call_own(Kobj::kMemEntry, 2, -2, 0), KERN_INVALID_ARGUMENT);
        assert_eq!(call_own(Kobj::kMemEntry, 2, 6, 0), KERN_INVALID_ARGUMENT);
        // Purgeable entry accepts NONE(0) and MEDIA(3).
        assert_eq!(call_own(Kobj::kMemEntry, 3, 0, 0), KERN_SUCCESS);
        assert_eq!(call_own(Kobj::kMemEntry, 3, 3, 0), KERN_SUCCESS);
        // Plain entry (kNone), non-entry kobject, or unused entry -> KERN_INVALID_ARGUMENT.
        assert_eq!(call_own(Kobj::kMemEntry, 1, 3, 0), KERN_INVALID_ARGUMENT);
        assert_eq!(call_own(Kobj::kTask, 2, 3, 0), KERN_INVALID_ARGUMENT);
        assert_eq!(call_own(Kobj::kMemEntry, 0, 3, 0), KERN_INVALID_ARGUMENT);
        assert_eq!(call_own(Kobj::kMemEntry, 9999, 3, 0), KERN_INVALID_ARGUMENT);

        memobj::set_entry_ledger_for_test(1, false, memobj::Ledger::kNone);
        memobj::set_entry_ledger_for_test(2, false, memobj::Ledger::kNone);
        memobj::set_entry_ledger_for_test(3, false, memobj::Ledger::kNone);
    }

    #[test]
    fn a_new_remap_is_checked_before_it_maps() {
        let mut data = [0u8; 52];
        let ask = |kind, size, data: &[u8; 52]| {
            let rq = Request {
                id: MIG_mach_vm_remap_new,
                bits: MACH_MSGH_BITS_COMPLEX,
                size,
                data: data.as_ptr(),
                data_size: 52,
                nports: 1,
                ..Default::default()
            };
            vm_remap(kind, &rq, true).unwrap_err()
        };
        assert_eq!(ask(Kobj::kTask, 92, &data), -304);
        assert_eq!(ask(Kobj::kHost, 100, &data), 16);
        // (the old call has no such flags to refuse, and the same layout up to the protections)
        data[24..28].copy_from_slice(&2u32.to_ne_bytes());
        assert!(matches!(ask(Kobj::kTask, 100, &data), 16 | KERN_INVALID_ARGUMENT));
    }

    #[test]
    fn thread_info_serves_h264sw_and_standard_flavors() {
        let call_ti = |kind: Kobj, remote: u32, flavor: i32, cap: u32| -> (i32, u32, u32, Vec<i32>) {
            let mut data = [0u8; 8];
            data[0..4].copy_from_slice(&flavor.to_ne_bytes());
            data[4..8].copy_from_slice(&cap.to_ne_bytes());
            let rq = Request {
                id: MIG_thread_info,
                remote,
                data: data.as_ptr(),
                data_size: data.len() as u32,
                ..Default::default()
            };
            let mut out = [0u8; 256];
            let mut n = 0u32;
            let mut notifier = 0u64;
            let mut c = Ctx { uc: ptr::null_mut(), th: ptr::null_mut() };
            assert_eq!(serve(&mut c, kind, &rq, out.as_mut_ptr(), out.len() as u32, &mut n, &mut notifier), 0);
            let reply_id = u32::from_ne_bytes(out[20..24].try_into().unwrap());
            assert_eq!(reply_id, MIG_thread_info + 100);
            let ret = i32::from_ne_bytes(out[32..36].try_into().unwrap());
            if ret != KERN_SUCCESS {
                assert_eq!(n, 36);
                return (ret, n, 0, Vec::new());
            }
            let cnt = u32::from_ne_bytes(out[36..40].try_into().unwrap());
            assert_eq!(n, 40 + cnt * 4);
            let words = (0..cnt as usize)
                .map(|i| i32::from_ne_bytes(out[40 + 4 * i..44 + 4 * i].try_into().unwrap()))
                .collect();
            (ret, n, cnt, words)
        };

        // THREAD_BASIC_INFO (3): 10 words, policy = POLICY_TIMESHARE (1) at word 5, run_state = TH_STATE_RUNNING (1).
        let (ret, n, cnt, w) = call_ti(Kobj::kThread, 0x1203, 3, 10);
        assert_eq!((ret, n, cnt), (KERN_SUCCESS, 80, 10));
        assert_eq!((w[5], w[6]), (1, 1));

        // THREAD_SCHED_TIMESHARE_INFO (10): 5 words, max_priority = 63, base_priority = 31 (read by H264SW.videocodec).
        let (ret, n, cnt, w) = call_ti(Kobj::kThread, 0x1203, 10, 5);
        assert_eq!((ret, n, cnt), (KERN_SUCCESS, 60, 5));
        assert_eq!((w[0], w[1], w[2]), (63, 31, 31));

        // THREAD_SCHED_RR_INFO (11) and THREAD_SCHED_FIFO_INFO (12).
        let (ret, _, cnt, w) = call_ti(Kobj::kThread, 0x1203, 11, 5);
        assert_eq!((ret, cnt, w[1], w[2]), (KERN_SUCCESS, 5, 31, 10));
        let (ret, _, cnt, w) = call_ti(Kobj::kThread, 0x1203, 12, 4);
        assert_eq!((ret, cnt, w[0], w[1]), (KERN_SUCCESS, 4, 63, 31));

        // THREAD_IDENTIFIER_INFO (4) and THREAD_EXTENDED_INFO (5).
        let (ret, _, cnt, w) = call_ti(Kobj::kThread, 0x1203, 4, 6);
        assert_eq!((ret, cnt), (KERN_SUCCESS, 6));
        assert_ne!((w[0], w[1]), (0, 0));
        let (ret, _, cnt, w) = call_ti(Kobj::kThread, 0x1203, 5, 28);
        assert_eq!((ret, cnt, w[5], w[6], w[9], w[11]), (KERN_SUCCESS, 28, 1, 1, 31, 63));

        // Undersized buffer, unknown flavor, or non-thread kobject -> KERN_INVALID_ARGUMENT (4), 36-byte reply.
        assert_eq!(call_ti(Kobj::kThread, 0x1203, 3, 9).0, KERN_INVALID_ARGUMENT);
        assert_eq!(call_ti(Kobj::kThread, 0x1203, 99, 32).0, KERN_INVALID_ARGUMENT);
        assert_eq!(call_ti(Kobj::kTask, 0x1203, 3, 10).0, KERN_INVALID_ARGUMENT);
    }
}
