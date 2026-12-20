// SPDX-License-Identifier: GPL-3.0-or-later
//! Port of kernel/commpage.cpp and kernel/commpage.h from iDroid commit 2340844.

use core::ffi::{c_int, c_void};
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
use std::ffi::{CStr, CString};
use std::io::Read;
use std::sync::OnceLock;

use crate::{sys::*, vm};

// mach_timebase_info: ticks * numer / denom = nanoseconds.
pub const kTimebaseNumer: u64 = 125;
pub const kTimebaseDenom: u64 = 3;
pub const kFrequency: u64 = 24_000_000;

unsafe fn put<T: Copy>(page: *mut u8, off: usize, value: T) {
    // SAFETY: the caller supplies a mapped writable field of size T.
    unsafe { page.add(off).cast::<T>().write_unaligned(value) };
}

#[cfg(target_arch = "aarch64")]
fn cntfrq() -> u64 {
    let frequency: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) frequency, options(nomem, nostack)) };
    frequency
}

#[cfg(target_arch = "aarch64")]
fn cntvct() -> u64 {
    let counter: u64;
    unsafe { core::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) counter, options(nomem, nostack)) };
    counter
}

// Allow the crate's Linux host tests to build without the ARM counter registers.
#[cfg(not(target_arch = "aarch64"))]
fn cntfrq() -> u64 {
    1_000_000_000
}

#[cfg(not(target_arch = "aarch64"))]
fn cntvct() -> u64 {
    let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
    now.tv_sec as u64 * cntfrq() + now.tv_nsec as u64
}

static HOST_FREQUENCY: AtomicU64 = AtomicU64::new(0);
static BOOT_COUNTER: AtomicU64 = AtomicU64::new(0);

extern "C" fn init_counters() {
    HOST_FREQUENCY.store(cntfrq(), Ordering::Relaxed);
    BOOT_COUNTER.store(cntvct(), Ordering::Relaxed);
}

// Match the C++ static initialization before main.
#[used]
#[link_section = ".init_array"]
static INIT_COUNTERS: extern "C" fn() = init_counters;

/// Host HWCAPs to Darwin cpu_capabilities64.
fn capabilities(ncpu: c_int) -> u64 {
    let hw = unsafe { libc::getauxval(libc::AT_HWCAP) } as u64;
    let hw2 = unsafe { libc::getauxval(libc::AT_HWCAP2) } as u64;
    let mut caps = 0x100 /* AdvSIMD */ | 0x400 /* Vfp */ | 0x1000 /* Event */ | 0x2000 /* FMA */ |
        0x20 /* Cache64 */ | 0x80 /* FastThreadLocalStorage */ | 0x800 /* UCNormalMemory */;
    caps |= ((ncpu & 0xFF) as u64) << 16;
    if ncpu == 1 {
        caps |= 0x8000;
    }
    for (host_bit, guest_bit) in [
        (HWCAP_FPHP, 0x8),
        (HWCAP_ASIMDHP, 0x200),
        (HWCAP_ASIMDFHM, 0x4000),
        (HWCAP_AES, 0x01000000),
        (HWCAP_ATOMICS, 0x02000000),
        (HWCAP_CRC32, 0x04000000),
        (HWCAP_SHA512, 0x80000000),
        (HWCAP_SHA3, 0x100000000),
        (HWCAP_FCMA, 0x200000000),
        (HWCAP_FLAGM, 0x10000000000),
        (HWCAP_ASIMDDP, 0x40000000000),
        (HWCAP_ASIMDRDM, 0x80000000000),
        (HWCAP_SB, 0x200000000000),
        (HWCAP_LRCPC, 0x1000000000000),
        (HWCAP_ILRCPC, 0x2000000000000),
        (HWCAP_JSCVT, 0x4000000000000),
        (HWCAP_PACA, 0x8000000000000),
        (HWCAP_DCPOP, 0x10000000000000),
        (HWCAP_USCAT, 0x40000000000000),
        (HWCAP_DIT, 0x200000000000000),
    ] {
        if hw & host_bit != 0 {
            caps |= guest_bit;
        }
    }
    for (host_bit, guest_bit) in
        [(HWCAP2_FLAGM2, 0x20000000000), (HWCAP2_FRINT, 0x400000000000), (HWCAP2_DCPODP, 0x20000000000000)]
    {
        if hw2 & host_bit != 0 {
            caps |= guest_bit;
        }
    }
    caps
}

/// Keep the guest's 24 MHz clock contract at the counter boundary. In
/// particular the audio and haptics libraries keep their original constants.
pub fn absolute_time() -> u64 {
    let host_frequency = HOST_FREQUENCY.load(Ordering::Relaxed);
    let elapsed = cntvct().wrapping_sub(BOOT_COUNTER.load(Ordering::Relaxed));
    guest_ticks(elapsed, host_frequency)
}

fn guest_ticks(elapsed: u64, host_frequency: u64) -> u64 {
    // Reduce common counter ratios before multiplying. Keep the fractional
    // ticks and the same modulo-2^64 result even after a counter wrap.
    match host_frequency {
        kFrequency => return elapsed,
        19_200_000 => return elapsed.wrapping_add(elapsed >> 2),
        38_400_000 => return (elapsed >> 3) * 5 + (((elapsed & 7) * 5) >> 3),
        _ => {}
    }
    (elapsed / host_frequency)
        .wrapping_mul(kFrequency)
        .wrapping_add((elapsed % host_frequency).wrapping_mul(kFrequency) / host_frequency)
}

/// The fractional part fits in 32 bits after conversion, even for a distant deadline.
/// Read clocks round down. A relative wait must not expire before the last tick.
pub fn tick_time(ticks: u64, round_up: bool) -> libc::timespec {
    let numerator = (ticks % kFrequency) * kTimebaseNumer;
    let nanos = if round_up { numerator.div_ceil(kTimebaseDenom) } else { numerator / kTimebaseDenom };
    libc::timespec { tv_sec: (ticks / kFrequency) as _, tv_nsec: nanos as _ }
}

pub fn calendar_time() -> Option<libc::timespec> {
    let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: now is a writable timespec. CLOCK_REALTIME includes host wall-clock corrections.
    (unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut now) } == 0).then_some(now)
}

/// Bound the wall sample by two reads of the same counter used by mach_absolute_time.
fn bracket() -> Option<(libc::timespec, u64, u64)> {
    let start = absolute_time();
    let wall = calendar_time()?;
    let span = absolute_time().checked_sub(start)?;
    Some((wall, start + span / 2, span))
}

pub fn wall_sample() -> Option<(libc::timespec, u64)> {
    bracket().map(|(wall, ticks, _)| (wall, ticks))
}

struct BootSession {
    wall_us: u64,
    uuid: CString,
}

static SESSION: OnceLock<BootSession> = OnceLock::new();

fn new_session() -> Option<BootSession> {
    let mut id = [0u8; 16];
    std::fs::File::open("/dev/urandom").ok()?.read_exact(&mut id).ok()?;
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    let uuid = u128::from_be_bytes(id);
    let uuid = CString::new(format!(
        "{:08X}-{:04X}-{:04X}-{:04X}-{:012X}",
        uuid >> 96,
        (uuid >> 80) as u16,
        (uuid >> 64) as u16,
        (uuid >> 48) as u16,
        uuid & 0xffff_ffff_ffff
    ))
    .ok()?;
    // Pick the tightest correlation once, before the first fork. A slow startup
    // or a preemption in one sample must not shift every process's boot epoch.
    let (wall, ticks, _) = (0..3).filter_map(|_| bracket()).min_by_key(|sample| sample.2)?;
    let elapsed = tick_time(ticks, false);
    let ns = (i128::from(wall.tv_sec) - i128::from(elapsed.tv_sec)) * 1_000_000_000 + i128::from(wall.tv_nsec)
        - i128::from(elapsed.tv_nsec);
    Some(BootSession { wall_us: u64::try_from(ns.div_euclid(1_000)).ok()?, uuid })
}

fn session() -> &'static BootSession {
    SESSION.get_or_init(|| new_session().unwrap_or_else(|| fatal!("cannot initialize boot session clock")))
}

pub fn init_session() {
    let _ = session();
}

pub fn boot_wall_us() -> u64 {
    session().wall_us
}

pub fn boot_session_uuid() -> &'static CStr {
    &session().uuid
}

// dispatch_once promotes a completed token after four quiescent steps. Keep
// the pace in a second, host-only page so forks share the same rate limit.
const QUIESCENT: usize = 0x180;
static SHARED: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
thread_local! {
    static SAMPLE: core::cell::Cell<u8> = const { core::cell::Cell::new(0) };
}

fn advance(counter: &AtomicU64, pace: &AtomicU64, now: u64, hz: u64, published: impl FnOnce() -> u64) {
    let last = pace.load(Ordering::Acquire);
    // A stopped publisher gets a second to finish. Normally leave 4 ms
    // between visible steps. A delayed clock sample must not move time back.
    let wait = if last & 1 == 0 { hz / 250 } else { hz };
    if (now.wrapping_sub(last & !1) as i64) < wait as i64 {
        return;
    }
    let value = counter.load(Ordering::Relaxed);
    let claim = now | 1;
    if pace.compare_exchange(last, claim, Ordering::Acquire, Ordering::Relaxed).is_ok() {
        let _ = counter.compare_exchange(value, value.wrapping_add(1), Ordering::SeqCst, Ordering::Relaxed);
        let _ = pace.compare_exchange(claim, published() & !1, Ordering::Release, Ordering::Relaxed);
    }
}

#[inline]
pub fn quiescent_tick() {
    if SAMPLE.with(|s| {
        s.set(s.get().wrapping_add(1));
        s.get() & 15 != 0
    }) {
        return;
    }
    let base = SHARED.load(Ordering::Acquire);
    if !base.is_null() {
        // SAFETY: install keeps this alias mapped at the same address across exec.
        let (counter, pace) =
            unsafe { (&*base.add(QUIESCENT).cast::<AtomicU64>(), &*base.add(vm::kPage as usize).cast::<AtomicU64>()) };
        advance(counter, pace, cntvct(), HOST_FREQUENCY.load(Ordering::Relaxed), cntvct);
    }
}

/// Maps and fills both commpages. Call after vm::reserve_all().
pub fn install() {
    let page = vm::kPage as usize;
    let old = SHARED.load(Ordering::Acquire);
    // SAFETY: vm::reserve_all reserves both guest addresses. The writer
    // mapping is kernel-private and never moves once published.
    let fd = unsafe { libc::syscall(libc::SYS_memfd_create, c"ikernel-commpage".as_ptr(), libc::MFD_CLOEXEC) as c_int };
    if fd < 0 || unsafe { libc::ftruncate(fd, (2 * page) as _) } != 0 {
        fatal!("commpage backing failed");
    }
    let (writable, guest, ro) = unsafe {
        let flags = libc::MAP_SHARED | if old.is_null() { 0 } else { libc::MAP_FIXED };
        let writable = libc::mmap(old.cast(), 2 * page, libc::PROT_READ | libc::PROT_WRITE, flags, fd, 0);
        let guest =
            libc::mmap(vm::kCommpage as *mut c_void, page, libc::PROT_READ, libc::MAP_SHARED | libc::MAP_FIXED, fd, 0);
        libc::close(fd);
        let ro = libc::mmap(
            vm::kCommpageRo as *mut c_void,
            page,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
            -1,
            0,
        );
        (writable, guest, ro)
    };
    if writable == libc::MAP_FAILED || guest == libc::MAP_FAILED || ro == libc::MAP_FAILED {
        fatal!("commpage map failed");
    }
    let rw = writable.cast::<u8>();
    SHARED.store(rw, Ordering::Release);
    vm::mark(vm::kCommpage, vm::kPage, true);
    vm::mark(vm::kCommpageRo, vm::kPage, true);
    let ro = vm::kCommpageRo as *mut u8;
    // Seed hw.ncpu before guest forks. Bionic sysconf opens cpu/possible
    // through stdio, whose lock can be inherited from a vanished sibling.
    let ncpu = crate::bsd_sysctl::ncpu();
    let caps = capabilities(ncpu);
    let mut si: libc::sysinfo = unsafe { core::mem::zeroed() };
    unsafe { libc::sysinfo(&mut si) };
    let mem = (si.totalram as u64).wrapping_mul(si.mem_unit as u64);

    // SAFETY: both pages are mapped writable and all fields are within their bounds.
    unsafe {
        for page in [rw, ro] {
            let signature = b"commpage 64-bit\0\0";
            core::ptr::copy_nonoverlapping(signature.as_ptr(), page, signature.len());
            put::<u64>(page, 0x010, caps);
            put::<u16>(page, 0x01E, 3); // _COMM_PAGE_THIS_VERSION
            put::<u32>(page, 0x020, caps as u32);
            put::<u8>(page, 0x022, ncpu as u8);
            put::<u8>(page, 0x024, 14); // user page shift 32
            put::<u8>(page, 0x025, 14); // user page shift 64
            put::<u16>(page, 0x026, 64); // cache line
            put::<u8>(page, 0x02F, 1); // clusters
            put::<u8>(page, 0x034, ncpu as u8);
            put::<u8>(page, 0x035, ncpu as u8);
            put::<u8>(page, 0x036, ncpu as u8);
            put::<u8>(page, 0x037, 14); // kernel page shift
            put::<u64>(page, 0x038, mem);
            put::<u32>(page, 0x080, 0xda33d83d); // CPUFAMILY_ARM_BLIZZARD_AVALANCHE (A15)
            put::<u32>(page, 0x084, 0); // dev firmware
        }

        // The guest can read the hardware counter directly when its frequency matches the A15 timebase.
        let direct = HOST_FREQUENCY.load(Ordering::Relaxed) == kFrequency;
        put::<u64>(rw, 0x088, if direct { BOOT_COUNTER.load(Ordering::Relaxed).wrapping_neg() } else { 0 });
        put::<u8>(rw, 0x090, direct as u8); // USER_TIMEBASE_SPEC or USER_TIMEBASE_NONE
        put::<u8>(rw, 0x091, 0); // no continuous hw clock
        put::<u64>(rw, 0x098, 0); // continuous == absolute (no sleep)
        put::<u64>(rw, 0x0A0, boot_wall_us());
        put::<u8>(rw, 0x0C8, 0); // no approximate time
        libc::mprotect(ro.cast(), vm::kPage as usize, libc::PROT_READ);
    }

    ilog!(
        kLoad,
        "commpage caps %#llx ncpu %d mem %llu timebase %llu/%llu",
        caps as libc::c_ulonglong,
        ncpu,
        mem as libc::c_ulonglong,
        kTimebaseNumer as libc::c_ulonglong,
        kTimebaseDenom as libc::c_ulonglong,
    );
}
#[cfg(test)]
mod clock_tests {
    use super::*;

    #[test]
    fn quiescent_publication_is_paced_across_threads_and_stalled_claims() {
        let count = AtomicU64::new(0);
        let pace = AtomicU64::new(0);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| advance(&count, &pace, 10, 1000, || 20));
            }
        });
        assert_eq!(count.load(Ordering::Relaxed), 1);
        advance(&count, &pace, 8, 1000, || unreachable!());
        advance(&count, &pace, 23, 1000, || unreachable!());
        advance(&count, &pace, 24, 1000, || 24);
        pace.store(29, Ordering::Release);
        advance(&count, &pace, 1027, 1000, || unreachable!());
        advance(&count, &pace, 1028, 1000, || 1030);
        assert_eq!(count.load(Ordering::Relaxed), 3);
        assert_eq!(pace.load(Ordering::Acquire), 1030);
    }

    #[test]
    fn reduced_counter_ratios_match_wide_arithmetic() {
        for freq in [19_200_000, 38_400_000] {
            for offset in 0..32 {
                for cycles in [offset, u64::MAX / 5 + offset, u64::MAX - offset] {
                    let expected = u128::from(cycles) * u128::from(kFrequency) / u128::from(freq);
                    assert_eq!(guest_ticks(cycles, freq), expected as u64);
                }
            }
        }
    }

    #[test]
    fn counter_scaling_and_direct_page_have_one_zero_point() {
        for freq in [13_000_000, 19_200_000, kFrequency, 38_400_000, 1_000_000_000] {
            for cycles in [0, 1, freq - 1, freq, freq + 1, freq * 86_400 * 90 + 401] {
                assert_eq!(
                    u128::from(guest_ticks(cycles, freq)),
                    u128::from(cycles) * u128::from(kFrequency) / u128::from(freq)
                );
            }
        }
        let origin = 145_233_119_900_u64;
        let elapsed = 89_240;
        assert_eq!((origin + elapsed).wrapping_add(origin.wrapping_neg()), guest_ticks(elapsed, kFrequency));
    }

    #[test]
    fn clock_and_wait_rounding_never_wrap() {
        for ticks in [0, 1, 2, 3, kFrequency - 1, kFrequency, kFrequency + 1, u64::MAX] {
            for up in [false, true] {
                let time = tick_time(ticks, up);
                assert!((0..1_000_000_000).contains(&time.tv_nsec));
                let ns = time.tv_sec as u128 * 1_000_000_000 + time.tv_nsec as u128;
                let numer = u128::from(ticks) * 125;
                assert_eq!(ns, if up { numer.div_ceil(3) } else { numer / 3 });
            }
        }
    }

    #[test]
    fn one_wall_anchor_and_identifier_per_session() {
        init_session();
        let id = boot_session_uuid();
        let us = boot_wall_us();
        assert_eq!(id.to_bytes().len(), 36);
        assert_eq!(id.to_bytes()[14], b'4');
        assert!(b"89AB".contains(&id.to_bytes()[19]));
        assert_ne!(new_session().unwrap().uuid.as_c_str(), id);
        let before = absolute_time();
        let (wall, ticks) = wall_sample().unwrap();
        assert!((before..=absolute_time()).contains(&ticks));
        let wall_us = wall.tv_sec as u64 * 1_000_000 + wall.tv_nsec as u64 / 1_000;
        assert!(wall_us.abs_diff(us + ticks / 24) < 100_000);
        assert_eq!(boot_wall_us(), us);
        assert_eq!(boot_session_uuid(), id);
    }
}
