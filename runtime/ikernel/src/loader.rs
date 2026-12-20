// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/loader.h, kernel/loader.cpp (G7). Builds a guest process image: the shared cache, the commpages, the main
//! executable and the initial stack dyld expects (KernelArgs).

use core::ffi::{c_char, c_int, c_ulonglong, c_void, CStr};
use core::mem::{offset_of, size_of};
use core::ptr::{self, null_mut};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::global::{cbuf, copy_cstr, Global};
use crate::signals::ThreadHost;
use crate::sys::{errno, mcontext_t, ucontext_t};
use crate::{darwin, gpu, identity, macho, pacga, path, trap, vm};

pub(crate) mod preflight;
pub(crate) mod radio;
pub(crate) mod tsd;

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct SharedCache {
    pub base: u64, // mapped address of the first subcache header
    pub size: u64, // shared region size (end of the last mapping - base)
    pub uuid: [u8; 16],
    pub dyld_entry: u64, // dyldInCacheEntry
    pub dyld_mh: u64,    // dyldInCacheMH
    pub dev: u64,
    pub ino: u64,
    pub dynamic_offset: u64,
    pub dynamic_size: u64,
}

impl SharedCache {
    pub const fn new() -> Self {
        Self {
            base: 0,
            size: 0,
            uuid: [0; 16],
            dyld_entry: 0,
            dyld_mh: 0,
            dev: 0,
            ino: 0,
            dynamic_offset: 0,
            dynamic_size: 0,
        }
    }
}

pub static g_cache: Global<SharedCache> = Global::new(SharedCache::new());
/// LC_BUILD_VERSION platform: 1 macOS, 2 iOS (PLATFORM_IOS by default; updated from LC_BUILD_VERSION).
pub static g_platform: AtomicU32 = AtomicU32::new(2);

#[inline]
pub fn is_macos() -> bool {
    g_platform.load(Ordering::Relaxed) == 1
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Image {
    pub mh: u64,    // address of the image's mach_header_64
    pub entry: u64, // LC_UNIXTHREAD pc (dyld), slid
    pub dev: u64,
    pub ino: u64,
    pub platform: u32,  // LC_BUILD_VERSION platform (default PLATFORM_IOS)
    pub uuid: [u8; 16], // LC_UUID of the selected Mach-O slice, zero if absent
}

impl Default for Image {
    fn default() -> Self {
        Self { mh: 0, entry: 0, dev: 0, ino: 0, platform: 2, uuid: [0; 16] }
    }
}

impl Image {
    /// The caller bounds the slice to this command's declared cmdsize.
    fn read_metadata(&mut self, cmd: u32, command: &[u8]) {
        match cmd {
            0x1b if command.len() == 24 => self.uuid.copy_from_slice(&command[8..]), // LC_UUID
            0x32 if command.len() >= 12 => self.platform = rd_u32(&command[8..]),    // LC_BUILD_VERSION
            _ => {}
        }
    }
}

// ---- internal state ------------------------------------------------------------------------------------------------

struct CacheMapping {
    addr: u64,
    size: u64,
    file_off: u64,
    max_prot: u32,
    init_prot: u32,
}

impl CacheMapping {
    fn parse(m: &[u8; 32]) -> Self {
        Self {
            addr: rd_u64(m),
            size: rd_u64(&m[8..]),
            file_off: rd_u64(&m[16..]),
            max_prot: rd_u32(&m[24..]),
            init_prot: rd_u32(&m[28..]),
        }
    }
}

// Pre-parsed shared cache layout captured during the first full map_shared_cache() and
// inherited across fork(). Read-only/RX subcache segments + the read-only dynamic region
// stay mapped across exec_image(); only the writable segments (3 .dylddata files on iOS
// 27) are remapped fresh per process.
const kMaxWrFiles: usize = 64;
const kMaxWrMaps: usize = 256;
const kMaxRoRanges: usize = 512;
const kMaxExecMaps: usize = 128;
const kMaxPacgaRegions: usize = 128;
const kPacgaRegionBytes: u64 = 0x80000; // 512 KiB: ~7,400 PACGA stubs per pool
const kLseRegionBytes: u64 = 0x200000; // 2 MiB virtual (demand-paged): ~20,000 LSE+PACGA stubs per pool

#[inline]
fn stub_region_bytes() -> u64 {
    if crate::isa_compat::lse_stubs() {
        kLseRegionBytes
    } else {
        kPacgaRegionBytes
    }
}
const kCoreCrypto: &[u8] = b"/usr/lib/system/libcorecrypto.dylib";
// Main stack reservation shared between standalone PACGA pool placement and build_stack.
const kMainStackSize: u64 = 8 << 20;
const kMainStackTop: u64 = 0x170000000;
const kMainStackGuard: u64 = kMainStackTop - kMainStackSize - vm::kPage;

#[derive(Clone, Copy)]
struct WrMap {
    addr: u64,
    size: u64,
    file_off: u64,
    init_prot: u32,
    file_idx: usize,
}

impl WrMap {
    const ZERO: Self = Self { addr: 0, size: 0, file_off: 0, init_prot: 0, file_idx: 0 };
}

static g_cache_dir: Global<[u8; 256]> = Global::new([0; 256]);
static g_cache_guest_path: Global<[u8; 320]> = Global::new([0; 320]);
const kCacheFile: &CStr = c"dyld_shared_cache_arm64e";
const kCacheHeaderSize: usize = 0x200;

// The cache's main file as the guest names it: in g_cache_dir, wherever that is.
fn cache_guest_path() -> &'static CStr {
    // SAFETY: called during single-threaded exec/loader setup, matching C++'s static buffer.
    unsafe {
        let p = &mut *g_cache_guest_path.get();
        let dir = &*g_cache_dir.get();
        libc::snprintf(
            p.as_mut_ptr().cast(),
            p.len(),
            c"%s/%s".as_ptr(),
            dir.as_ptr().cast::<c_char>(),
            kCacheFile.as_ptr(),
        );
        cbuf(p)
    }
}

static g_wr_files: Global<[[u8; path::kMax]; kMaxWrFiles]> = Global::new([[0; path::kMax]; kMaxWrFiles]);
static g_nwr_files: Global<usize> = Global::new(0);
static g_wr_maps: Global<[WrMap; kMaxWrMaps]> = Global::new([WrMap::ZERO; kMaxWrMaps]);
static g_nwr_maps: Global<usize> = Global::new(0);
static g_ro_ranges: Global<[vm::Range; kMaxRoRanges]> = Global::new([vm::Range { lo: 0, hi: 0 }; kMaxRoRanges]);
static g_nro_ranges: Global<usize> = Global::new(0);
static g_exec_maps: Global<[vm::Range; kMaxExecMaps]> = Global::new([vm::Range { lo: 0, hi: 0 }; kMaxExecMaps]);
static g_nexec_maps: AtomicUsize = AtomicUsize::new(0);
static g_corecrypto_lo: AtomicU64 = AtomicU64::new(0);
static g_corecrypto_hi: AtomicU64 = AtomicU64::new(0);
static g_pacga_regions: Global<[pacga::Region; kMaxPacgaRegions]> =
    Global::new([const { pacga::Region::ZERO }; kMaxPacgaRegions]);
static g_npacga_regions: AtomicUsize = AtomicUsize::new(0);
static g_cache_pacga_regions: AtomicUsize = AtomicUsize::new(0);
static g_pacga_sites: AtomicU64 = AtomicU64::new(0);
static g_pacga_lock: AtomicBool = AtomicBool::new(false);
static g_cache_ready: Global<bool> = Global::new(false);
static g_cache_overflow: Global<bool> = Global::new(false);

#[inline]
fn errstr() -> *const c_char {
    // SAFETY: strerror returns a static string for the current thread's errno.
    unsafe { libc::strerror(errno()) }
}

#[inline]
fn rd_u32(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

#[inline]
fn rd_u64(p: &[u8]) -> u64 {
    u64::from_le_bytes([p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]])
}

#[inline]
fn be32(p: &[u8]) -> u32 {
    u32::from_be_bytes([p[0], p[1], p[2], p[3]])
}

#[inline]
fn be64(p: &[u8]) -> u64 {
    u64::from_be_bytes([p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]])
}

// TODO(base): share clear_cache from vm.rs when exported.
/// __builtin___clear_cache on arm64: cleans the data cache to the point of unification and invalidates the
/// instruction cache over [beg, end).
#[cfg(target_arch = "aarch64")]
fn clear_cache(beg: u64, end: u64) {
    let ctr: u64;
    // SAFETY: CTR_EL0 is readable at EL0 on Linux; dc cvau / ic ivau on mapped user addresses.
    unsafe {
        core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack));
        let dline = 4u64 << ((ctr >> 16) & 15);
        let iline = 4u64 << (ctr & 15);
        if (ctr >> 28) & 1 == 0 {
            let mut a = beg & !(dline - 1);
            while a < end {
                core::arch::asm!("dc cvau, {}", in(reg) a, options(nostack));
                a += dline;
            }
        }
        core::arch::asm!("dsb ish", options(nostack));
        if (ctr >> 29) & 1 == 0 {
            let mut a = beg & !(iline - 1);
            while a < end {
                core::arch::asm!("ic ivau, {}", in(reg) a, options(nostack));
                a += iline;
            }
            core::arch::asm!("dsb ish", options(nostack));
        }
        core::arch::asm!("isb", options(nostack));
    }
}

#[cfg(not(target_arch = "aarch64"))]
fn clear_cache(_beg: u64, _end: u64) {}

#[cfg(target_arch = "aarch64")]
fn fast_svc_entry_addr() -> u64 {
    crate::signals::idroid_fast_svc_entry as *const () as usize as u64
}

#[cfg(not(target_arch = "aarch64"))]
fn fast_svc_entry_addr() -> u64 {
    0
}

fn is_cache_file(name: &[u8]) -> bool {
    if !name.starts_with(kCacheFile.to_bytes()) {
        return false;
    }
    let Some(dot) = name.iter().rposition(|&b| b == b'.') else {
        return true;
    };
    let ext = &name[dot..];
    ext != b".atlas" && ext != b".symbols" && ext != b".map" && ext != b".json"
}

fn to_host_prot(p: u32) -> c_int {
    let mut r: c_int = 0;
    if (p & 1) != 0 {
        r |= libc::PROT_READ;
    }
    if (p & 2) != 0 {
        r |= libc::PROT_WRITE;
    }
    if (p & 4) != 0 {
        r |= libc::PROT_EXEC;
    }
    r
}

fn map_cache_file(host_path: &CStr, first: bool) {
    // SAFETY: host_path is a valid NUL-terminated path.
    let fd = unsafe { libc::open(host_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        fatal!("open %s: %s", host_path.as_ptr(), errstr());
    }
    let mut hdr = [0u8; kCacheHeaderSize];
    // SAFETY: reads 0x200 bytes from open fd into hdr.
    let n = unsafe { libc::pread(fd, hdr.as_mut_ptr().cast(), hdr.len(), 0) };
    if n != hdr.len() as isize || &hdr[..7] != b"dyld_v1" {
        // SAFETY: closes fd owned by this function.
        unsafe { libc::close(fd) };
        return;
    }
    let mut wr_file_idx: isize = -1;
    let moff = rd_u32(&hdr[0x10..]);
    let mcount = rd_u32(&hdr[0x14..]);
    let bytes = host_path.to_bytes_with_nul();
    let base_name = match bytes.iter().rposition(|&b| b == b'/') {
        Some(i) => bytes[i + 1..].as_ptr().cast::<c_char>(),
        None => host_path.as_ptr(),
    };
    for i in 0..mcount {
        let mut m = [0u8; 32];
        // SAFETY: reads 32-byte mapping record from open fd.
        let rn =
            unsafe { libc::pread(fd, m.as_mut_ptr().cast(), m.len(), (moff as u64 + i as u64 * 32) as libc::off_t) };
        if rn != m.len() as isize {
            fatal!("short read %s", host_path.as_ptr());
        }
        let cm = CacheMapping::parse(&m);
        if !vm::range_in_guest(cm.addr, cm.size) {
            fatal!("cache mapping %#llx outside the guest", cm.addr as c_ulonglong);
        }
        // __TPRO_CONST and __DATA_CONST start read-only; dyld makes them writable with
        // mprotect when it must. TPRO hardware is not there: dyld is told so (no
        // dyld_hw_tpro in apple[]).
        // SAFETY: cm.addr..cm.addr+cm.size was verified to lie within the reserved guest range.
        let r = unsafe {
            libc::mmap(
                cm.addr as *mut c_void,
                cm.size as usize,
                to_host_prot(cm.init_prot),
                libc::MAP_PRIVATE | libc::MAP_FIXED,
                fd,
                cm.file_off as libc::off_t,
            )
        };
        if r == libc::MAP_FAILED {
            fatal!("map %s @%#llx: %s", host_path.as_ptr(), cm.addr as c_ulonglong, errstr());
        }
        vm::mark(cm.addr, cm.size, true);
        if (cm.init_prot & 6) == 4 {
            let nexec = g_nexec_maps.load(Ordering::Relaxed);
            if nexec < kMaxExecMaps {
                // SAFETY: single-threaded cache setup populates g_exec_maps before publishing g_nexec_maps.
                unsafe {
                    (&mut *g_exec_maps.get())[nexec] = vm::Range { lo: cm.addr, hi: cm.addr + cm.size };
                }
                g_nexec_maps.store(nexec + 1, Ordering::Release);
            }
            tsd::add_map(tsd::ExecMap {
                lo: cm.addr,
                hi: cm.addr + cm.size,
                file_off: cm.file_off,
                uuid: hdr[0x58..0x68].try_into().unwrap(),
                path: host_path.to_owned(),
            });
        }
        // SAFETY: single-threaded cache setup updates process-wide cache globals.
        unsafe {
            let cache = &mut *g_cache.get();
            if first && (cache.base == 0 || cm.addr < cache.base) {
                cache.base = cm.addr;
            }
            if (cm.addr & (vm::kPage - 1)) != 0 || (cm.size & (vm::kPage - 1)) != 0 {
                *g_cache_overflow.get() = true;
            } else if (cm.max_prot & 2) != 0 || (cm.init_prot & 2) != 0 {
                if wr_file_idx < 0 {
                    let nwr_files = &mut *g_nwr_files.get();
                    if *nwr_files < kMaxWrFiles {
                        wr_file_idx = *nwr_files as isize;
                        *nwr_files += 1;
                        copy_cstr(&mut (&mut *g_wr_files.get())[wr_file_idx as usize], host_path.to_bytes());
                    } else {
                        *g_cache_overflow.get() = true;
                    }
                }
                let nwr_maps = &mut *g_nwr_maps.get();
                if wr_file_idx >= 0 && *nwr_maps < kMaxWrMaps {
                    (&mut *g_wr_maps.get())[*nwr_maps] = WrMap {
                        addr: cm.addr,
                        size: cm.size,
                        file_off: cm.file_off,
                        init_prot: cm.init_prot,
                        file_idx: wr_file_idx as usize,
                    };
                    *nwr_maps += 1;
                } else {
                    *g_cache_overflow.get() = true;
                }
            } else {
                let nro_ranges = &mut *g_nro_ranges.get();
                if *nro_ranges < kMaxRoRanges {
                    (&mut *g_ro_ranges.get())[*nro_ranges] =
                        vm::Range { lo: cm.addr, hi: cm.addr + vm::round_up(cm.size) };
                    *nro_ranges += 1;
                } else {
                    *g_cache_overflow.get() = true;
                }
            }
        }
        ilog!(
            kLoad,
            "cache %s: %#llx+%#llx prot %u",
            base_name,
            cm.addr as c_ulonglong,
            cm.size as c_ulonglong,
            cm.init_prot
        );
    }
    if first {
        // SAFETY: single-threaded cache setup populates g_cache from the main header and fstat.
        unsafe {
            let cache = &mut *g_cache.get();
            cache.uuid.copy_from_slice(&hdr[0x58..0x68]);
            // dyldInCacheMH / dyldInCacheEntry (dyld_cache_header offsets 0x78/0x80, dyld-1378)
            cache.dyld_mh = rd_u64(&hdr[0x78..]);
            cache.dyld_entry = rd_u64(&hdr[0x80..]);
            cache.size = rd_u64(&hdr[0xE8..]); // sharedRegionSize
            cache.dynamic_offset = rd_u64(&hdr[0x1F0..]);
            cache.dynamic_size = rd_u64(&hdr[0x1F8..]);
            let mut st: libc::stat = core::mem::zeroed();
            libc::fstat(fd, &mut st);
            // As the guest's stat reports it: dyld compares the two.
            cache.dev = u64::from(trap::volume_dev(host_path) as u32);
            cache.ino = st.st_ino as u64;
        }
    }
    // SAFETY: closes fd owned by this function.
    unsafe { libc::close(fd) };
}

// The cache's dynamic region: on iOS launchd's dyld builds it and the kernel copies it
// next to the cache. Layout (dyld-1378 DynamicRegion, v3): magic[16], FileIdTuple
// {fsid_t, fsobj_id_t}, u32 osCryptexPathOffset, u32 cachePathOffset, u64 pad,
// u128 systemWideFunctionVariantFlags, u128 processorFunctionVariantFlags; strings after.
fn make_dynamic_region(guest_dir: &CStr) {
    // SAFETY: g_cache is populated by map_cache_file before make_dynamic_region runs.
    let cache = unsafe { *g_cache.get() };
    if cache.dynamic_offset == 0 || cache.dynamic_size == 0 {
        return;
    }
    let addr = cache.base + cache.dynamic_offset;
    let len = vm::round_up(cache.dynamic_size);
    // SAFETY: maps anonymous memory at the dynamic region address within the reserved guest range.
    let mapped = unsafe {
        libc::mmap(
            addr as *mut c_void,
            len as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
            -1,
            0,
        )
    };
    if mapped == libc::MAP_FAILED {
        fatal!("dynamic region: %s", errstr());
    }
    vm::mark(addr, len, true);
    let p = addr as *mut u8;
    let cgp = cache_guest_path();
    // SAFETY: p points to the freshly mapped writable dynamic region of `len` bytes.
    unsafe {
        ptr::copy_nonoverlapping(c"dyld_data    v3".to_bytes_with_nul().as_ptr(), p, 16);
        let fsid: [u32; 2] = [cache.dev as u32, 0];
        let objid: [u32; 2] = [cache.ino as u32, (cache.ino >> 32) as u32];
        ptr::copy_nonoverlapping(fsid.as_ptr().cast::<u8>(), p.add(16), 8);
        ptr::copy_nonoverlapping(objid.as_ptr().cast::<u8>(), p.add(24), 8);
        // The OS cryptex's path is empty where the cache is on the System volume (watchOS).
        const kCryptex: &CStr = c"/System/Cryptexes/OS";
        let cryptex = guest_dir.to_bytes().starts_with(kCryptex.to_bytes());
        let cryptex_off: u32 = 80;
        ptr::copy_nonoverlapping((&raw const cryptex_off).cast::<u8>(), p.add(32), 4);
        if cryptex {
            let b = kCryptex.to_bytes_with_nul();
            ptr::copy_nonoverlapping(b.as_ptr(), p.add(cryptex_off as usize), b.len());
        } else {
            *p.add(cryptex_off as usize) = 0;
        }
        let cache_off: u32 = 256;
        ptr::copy_nonoverlapping((&raw const cache_off).cast::<u8>(), p.add(36), 4);
        let cgp_bytes = cgp.to_bytes_with_nul();
        ptr::copy_nonoverlapping(cgp_bytes.as_ptr(), p.add(cache_off as usize), cgp_bytes.len());
        libc::mprotect(p.cast(), len as usize, libc::PROT_READ);
    }
    register_file(cache.dev, cache.ino, cgp);
}

// Match fwprep's cache::patch_installed_cache. A newer cache starts with
// the stock compositor and may not even map the old addresses.
fn needs_compositor_restore(uuid: [u8; 16], machine: &CStr, build: &CStr) -> bool {
    uuid == 0x78b55cff20f43a3981afb6530b7e9789_u128.to_be_bytes()
        || ((machine == c"iPhone14,7" || machine == c"iPad14,1") && build == c"24B156")
}

// Where there is a GPU, the window server composites with Metal as it does on a phone:
// the two functions of QuartzCore that fwprep turned to the CPU renderer in the cache's
// file get their first instructions back, in this
// process's copy of the pages. A word that is neither the patch's nor the original's is
// another cache: left alone.
fn restore_metal_compositor(ro: &[vm::Range]) {
    struct Word {
        addr: u64,
        patched: u32,
        original: u32,
    }
    const kWords: [Word; 3] = [
        Word { addr: 0x184301BB4, patched: 0x140DBE09, original: 0xD503237F }, // AccelServer::renderer: b sw_renderer / pacibsp
        Word { addr: 0x1846BA540, patched: 0xD2800000, original: 0xD503237F }, // CAMetalContextCreate: mov x0, #0 / pacibsp
        Word { addr: 0x1846BA544, patched: 0xD65F03C0, original: 0xA9BE4FF4 }, //   ret / stp x20, x19, [sp, #-0x20]!
    ];
    for w in &kWords {
        if !ro.iter().any(|r| r.lo <= w.addr && r.hi >= w.addr + 4) {
            logf!("ikernel: the cache's QuartzCore is not the one known: the window server stays on the CPU");
            return;
        }
        // SAFETY: w.addr is an aligned address in the mapped shared cache.
        let cur = unsafe { *(w.addr as *const u32) };
        if cur != w.patched && cur != w.original {
            logf!("ikernel: the cache's QuartzCore is not the one known: the window server stays on the CPU");
            return;
        }
    }
    for w in &kWords {
        // SAFETY: as above.
        let cur = unsafe { *(w.addr as *const u32) };
        if cur != w.original && !vm::write_code(w.addr, (&raw const w.original).cast(), 4) {
            fatal!("cache code at %#llx: %s", w.addr as c_ulonglong, errstr());
        }
    }
}

// The same for a cache whose patches fwprep keeps a list of its own for (a watch's: the
// window server's two, and the face gallery left empty): fwprep wrote what its patches
// replaced into a file beside the cache when it prepared this firmware (restoreFile in
// tools/fwprep/cache.go: "uuid HEX", then "ADDRESS WORD" a line), and those words go back, in
// this process's copy of the pages. Nothing of the firmware is in ikernel for it. The file
// must be this cache's, by the UUID in the cache's header; a root without one (prepared
// before fwprep kept it) stays as it is, drawn on the CPU. Where the window server is kept
// from the GPU (--gpu-not backboardd: a GPU that draws for the apps alone), the words are
// those of fwprep's second file, which has all but the window server's (appsRestoreFile).
fn restore_replaced_words(host_dir: &CStr) {
    let mut p = [0u8; path::kMax];
    let fname = if gpu::kept_from(c"backboardd") { c"idroid-restore-apps" } else { c"idroid-restore" };
    // SAFETY: formats NUL-terminated path into p and opens the file.
    let fd = unsafe {
        libc::snprintf(p.as_mut_ptr().cast(), p.len(), c"%s/%s".as_ptr(), host_dir.as_ptr(), fname.as_ptr());
        libc::open(p.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC)
    };
    if fd < 0 {
        logf!("ikernel: no %s: the window server stays on the CPU", p.as_ptr().cast::<c_char>());
        return;
    }
    let mut text = [0u8; 4096];
    // SAFETY: reads up to text.len() - 1 bytes and closes fd.
    let n = unsafe {
        let n = libc::read(fd, text.as_mut_ptr().cast(), text.len() - 1);
        libc::close(fd);
        n
    };
    if n <= 0 {
        return;
    }
    text[n as usize] = 0;
    const kHex: &[u8; 16] = b"0123456789abcdef";
    let mut uuid = [0u8; 40];
    uuid[..5].copy_from_slice(b"uuid ");
    // SAFETY: g_cache.uuid was set by map_cache_file.
    let cache_uuid = unsafe { (*g_cache.get()).uuid };
    for i in 0..16 {
        uuid[5 + 2 * i] = kHex[(cache_uuid[i] >> 4) as usize];
        uuid[6 + 2 * i] = kHex[(cache_uuid[i] & 15) as usize];
    }
    uuid[37] = b'\n';
    uuid[38] = 0;
    if (n as usize) < 38 || text[..38] != uuid[..38] {
        logf!("ikernel: %s is another cache's: the window server stays on the CPU", p.as_ptr().cast::<c_char>());
        return;
    }
    #[derive(Clone, Copy)]
    struct Word {
        addr: u64,
        word: u32,
    }
    let mut words = [Word { addr: 0, word: 0 }; 64];
    let mut count = 0usize;
    // SAFETY: text is NUL-terminated at n >= 38; strtoull stays within text.
    let mut line = unsafe { text.as_ptr().add(38).cast::<c_char>() };
    while unsafe { *line } != 0 && count < 64 {
        let mut end: *mut c_char = null_mut();
        // SAFETY: line points into NUL-terminated text.
        let addr = unsafe { libc::strtoull(line, &mut end, 16) } as u64;
        if end == line.cast_mut() || unsafe { *end } != b' ' as c_char {
            break;
        }
        // SAFETY: *end == ' ', so end.add(1) is within text.
        let word = unsafe { end.add(1) };
        let w = unsafe { libc::strtoull(word, &mut end, 16) } as u64;
        let ch = unsafe { *end };
        if end == word || (ch != b'\n' as c_char && ch != 0) || w > 0xFFFF_FFFF {
            break;
        }
        if !vm::range_in_guest(addr, 4) || (addr & 3) != 0 {
            logf!(
                "ikernel: %s names %#llx, which is not the cache's code: nothing restored",
                p.as_ptr().cast::<c_char>(),
                addr as c_ulonglong
            );
            return;
        }
        words[count] = Word { addr, word: w as u32 };
        count += 1;
        // SAFETY: advances past '\n' if present, staying within text.
        line = if ch != 0 { unsafe { end.add(1) } } else { end };
    }
    for w in &words[..count] {
        // SAFETY: w.addr is an aligned guest address verified above.
        let cur = unsafe { *(w.addr as *const u32) };
        if cur != w.word && !vm::write_code(w.addr, (&raw const w.word).cast(), 4) {
            fatal!("cache code at %#llx: %s", w.addr as c_ulonglong, errstr());
        }
    }
    logf!("ikernel: %d words of the cache restored for the GPU (%s)", count as c_int, p.as_ptr().cast::<c_char>());
}

const kSvcInsn: u32 = 0xD4001001; // svc #0x80
const kMrsTpidrMask: u32 = 0xFFFFFFE0;
const kMrsTpidrEl0: u32 = 0xD53BD040; // mrs xN, tpidr_el0
const kMovFromXzr: u32 = 0xAA1F03E0; // mov xN, xzr

fn encode_b(from: u64, to: u64, out: &mut u32) -> bool {
    let delta = to.wrapping_sub(from) as i64;
    if (delta & 3) != 0 {
        return false;
    }
    let rel = delta >> 2;
    if !(-(1i64 << 25)..(1i64 << 25)).contains(&rel) {
        return false;
    }
    *out = 0x14000000u32 | ((rel as u32) & 0x03FFFFFFu32);
    true
}

fn is_safe_svc_next(next: u32) -> bool {
    next == 0xD65F03C0 // ret
        || next == 0xD65F0FFF // retab
        || next == 0xD65F0BFF // retaa
        || (next & 0xFF00001F) == 0x54000003 // b.lo
        || (next & 0xFF00001F) == 0x54000002 // b.hs
}

// Finds a free guest range of `len` bytes in `[min_addr, max_addr)` within ARM64 `b` range
// (±120 MiB) of every address in `[lo, hi)`, skipping the main stack and heap reservations.
// When `claim` is true, atomically marks the range used via `vm::claim_if_free`.
fn alloc_region_near(lo: u64, hi: u64, len: u64, min_addr: u64, max_addr: u64, claim: bool) -> u64 {
    const kMaxSpan: u64 = 0x07800000; // 120 MiB (< 128 MiB B limit)
    let overlaps_reserved = |a: u64, end: u64| {
        (a < kMainStackTop && end > kMainStackGuard) || (a < vm::kHeapRangeHi && end > vm::kHeapRangeLo)
    };
    let try_take = |a: u64| {
        let Some(end) = a.checked_add(len) else { return false };
        if a < min_addr || end > max_addr || overlaps_reserved(a, end) {
            return false;
        }
        if claim {
            vm::claim_if_free(a, len)
        } else {
            vm::is_free(a, len)
        }
    };
    let up_start = vm::round_up(hi).max(min_addr);
    let up_end = lo.saturating_add(kMaxSpan).min(max_addr);
    let mut a = up_start;
    while a.checked_add(len).is_some_and(|e| e <= up_end) {
        if try_take(a) {
            return a;
        }
        a += vm::kPage;
    }
    let dn_end = hi.saturating_sub(kMaxSpan).max(min_addr);
    let dn_start = vm::round_down(lo).min(max_addr);
    if dn_start >= len.saturating_add(dn_end) {
        let mut a = dn_start - len;
        while a >= dn_end {
            if try_take(a) {
                return a;
            }
            if a < dn_end + vm::kPage {
                break;
            }
            a -= vm::kPage;
        }
    }
    0
}

// Finds a free guest range of `len` bytes in the shared region within ARM64 `b` range
// (±120 MiB) of every address in [lo, hi).
fn alloc_trampoline_near(lo: u64, hi: u64, len: u64) -> u64 {
    alloc_region_near(lo, hi, len, vm::kSharedRegionBase, vm::kNestingStart, false)
}

// Builds a userspace fast-svc trampoline page at `tramp` (size `tramp_len`) for `sites`.
// Layout:
//   +0x00..+0x17: shared 6-insn dispatcher (saves x15, loads pc_table[i] into fast_uc.pc, br host)
//   +0x18..+0x1F: .quad &idroid_fast_svc_entry
//   +0x20..      : N * 16-byte per-site thunks (mrs x17,tpidr_el0; str x16,[x17,#72]; movz x16,#i; b +0)
//   +pc_table_off: N * 8-byte return PCs (sites[i] + 4)
fn emit_svc_trampoline(tramp: u64, tramp_len: u64, sites: &[u64]) -> bool {
    if sites.is_empty() || sites.len() > 65535 {
        return false;
    }
    let pc_table_off = 0x20 + sites.len() as u64 * 16;
    let need = pc_table_off + sites.len() as u64 * 8;
    if need > tramp_len || pc_table_off - 4 >= (1u64 << 20) {
        return false;
    }

    // SAFETY: maps an anonymous trampoline page at a free guest address, writes ARM64 instructions, flushes icache,
    // and marks it RX.
    unsafe {
        let mem = libc::mmap(
            tramp as *mut c_void,
            tramp_len as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
            -1,
            0,
        );
        if mem == libc::MAP_FAILED {
            return false;
        }

        let w = tramp as *mut u32;
        const kOffTmp15: u32 = offset_of!(ThreadHost, tmp_x15) as u32;
        const kOffTmp16: u32 = offset_of!(ThreadHost, tmp_x16) as u32;
        const kOffFastPc: u32 =
            (offset_of!(ThreadHost, fast_uc) + offset_of!(ucontext_t, uc_mcontext) + offset_of!(mcontext_t, pc)) as u32;
        let imm_adr = (pc_table_off - 4) as u32;
        *w.add(0) = 0xF9000000 | ((kOffTmp15 / 8) << 10) | (17 << 5) | 15; // str x15, [x17, #TH_TMP15]
        *w.add(1) = 0x10000000 | ((imm_adr & 3) << 29) | (((imm_adr >> 2) & 0x7FFFF) << 5) | 15; // adr x15, pc_table
        *w.add(2) = 0xF87079F0; // ldr x16, [x15, x16, lsl #3]
        *w.add(3) = 0xF9000000 | ((kOffFastPc / 8) << 10) | (17 << 5) | 16; // str x16, [x17, #TH_FAST_PC]
        *w.add(4) = 0x58000000 | (2 << 5) | 16; // ldr x16, [pc, #8] (+0x18)
        *w.add(5) = 0xD61F0200; // br x16
        let host_entry = fast_svc_entry_addr();
        ptr::copy_nonoverlapping((&raw const host_entry).cast::<u8>(), (tramp + 0x18) as *mut u8, 8);

        for (i, &site) in sites.iter().enumerate() {
            let t_addr = tramp + 0x20 + i as u64 * 16;
            let tw = t_addr as *mut u32;
            *tw.add(0) = kMrsTpidrEl0 | 17; // mrs x17, tpidr_el0
            *tw.add(1) = 0xF9000000 | ((kOffTmp16 / 8) << 10) | (17 << 5) | 16; // str x16, [x17, #TH_TMP16]
            *tw.add(2) = 0xD2800000 | ((i as u32) << 5) | 16; // movz x16, #i
            let mut b_insn = 0u32;
            if !encode_b(t_addr + 12, tramp, &mut b_insn) {
                libc::munmap(mem, tramp_len as usize);
                return false;
            }
            *tw.add(3) = b_insn;
            let ret_pc = site + 4;
            ptr::copy_nonoverlapping(
                (&raw const ret_pc).cast::<u8>(),
                (tramp + pc_table_off + i as u64 * 8) as *mut u8,
                8,
            );
        }

        clear_cache(tramp, tramp + tramp_len);
        if libc::mprotect(mem, tramp_len as usize, libc::PROT_READ | libc::PROT_EXEC) != 0 {
            libc::munmap(mem, tramp_len as usize);
            return false;
        }
        vm::mark(tramp, tramp_len, true);
        true
    }
}

fn patch_pages_words(patches: &mut [(u64, u32)]) {
    if patches.is_empty() {
        return;
    }
    patches.sort_unstable();
    let mut page_buf = [0u8; vm::kPage as usize];
    let mut i = 0usize;
    while i < patches.len() {
        let page = vm::round_down(patches[i].0);
        // SAFETY: page is a mapped guest code page from the shared cache.
        unsafe {
            ptr::copy_nonoverlapping(page as *const u8, page_buf.as_mut_ptr(), vm::kPage as usize);
        }
        let mut j = i;
        while j < patches.len() && vm::round_down(patches[j].0) == page {
            let off = (patches[j].0 - page) as usize;
            page_buf[off..off + 4].copy_from_slice(&patches[j].1.to_ne_bytes());
            j += 1;
        }
        if !vm::write_code(page, page_buf.as_ptr().cast(), vm::kPage as usize) {
            fatal!("fast-svc patch page %#llx: %s", page as c_ulonglong, errstr());
        }
        i = j;
    }
}

// An image of the shared cache: its Mach-O header's address and its path.
fn cache_images() -> Vec<(u64, &'static [u8])> {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ImageInfo {
        address: u64,
        mod_time: u64,
        inode: u64,
        path_offset: u32,
        pad: u32,
    }

    // SAFETY: g_cache.base is set by map_cache_file.
    let base = unsafe { (*g_cache.get()).base };
    if base == 0 {
        return Vec::new();
    }
    // SAFETY: base + 0x1c0 is inside the mapped dyld_cache_header.
    let images: [u32; 2] = unsafe { ptr::read_unaligned((base + 0x1c0) as *const [u32; 2]) }; // imagesOffset, imagesCount
    if images[1] > 20000 {
        return Vec::new();
    }
    let table = base + u64::from(images[0]);
    (0..u64::from(images[1]))
        .map(|i| {
            // SAFETY: reads image table entry and its path from the mapped shared cache.
            unsafe {
                let info = ptr::read_unaligned((table + i * size_of::<ImageInfo>() as u64) as *const ImageInfo);
                (info.address, CStr::from_ptr((base + u64::from(info.path_offset)) as *const c_char).to_bytes())
            }
        })
        .collect()
}

// The instructions of a cache image, by its sections that hold nothing else.
fn code_sections(address: u64) -> Vec<(u64, &'static [u32])> {
    let mut out = Vec::new();
    // SAFETY: address points to a mapped Mach-O header in the shared cache.
    let mh: [u32; 8] = unsafe { ptr::read_unaligned(address as *const [u32; 8]) };
    if mh[0] != 0xFEEDFACF || mh[5] > (1u32 << 20) {
        return out;
    }
    // SAFETY: load commands follow the 32-byte mach_header_64 and are bounded by mh[5].
    let cmds = unsafe { core::slice::from_raw_parts((address + 32) as *const u8, mh[5] as usize) };
    let mut at: u32 = 0;
    let mut k: u32 = 0;
    while k < mh[4] && at + 8 <= mh[5] {
        let cmd = rd_u32(&cmds[at as usize..]);
        let len = rd_u32(&cmds[at as usize + 4..]);
        if len < 8 || len > mh[5] - at {
            break;
        }
        if cmd == 0x19 && len >= 72 {
            // LC_SEGMENT_64
            let initprot = rd_u32(&cmds[at as usize + 60..]);
            let nsects = rd_u32(&cmds[at as usize + 64..]);
            if (initprot & 4) != 0 {
                let mut s: u32 = 0;
                while s < nsects && 72 + (u64::from(s) + 1) * 80 <= u64::from(len) {
                    let sect = &cmds[at as usize + 72 + s as usize * 80..];
                    let saddr = rd_u64(&sect[32..]);
                    let ssize = rd_u64(&sect[40..]);
                    let sflags = rd_u32(&sect[64..]);
                    if (sflags & 0x80000400) != 0 && ssize >= 4 {
                        // SAFETY: saddr..saddr+ssize is a mapped code section in the shared cache.
                        out.push((saddr, unsafe {
                            core::slice::from_raw_parts(saddr as *const u32, (ssize / 4) as usize)
                        }));
                    }
                    s += 1;
                }
            }
        }
        at += len;
        k += 1;
    }
    out
}

// Code of ours beside the cache's is kept across exec with it.
fn keep_with_cache(lo: u64, len: u64) {
    // SAFETY: single-threaded cache setup updates g_ro_ranges / g_cache_overflow.
    unsafe {
        let nro_ranges = &mut *g_nro_ranges.get();
        if *nro_ranges < kMaxRoRanges {
            (&mut *g_ro_ranges.get())[*nro_ranges] = vm::Range { lo, hi: lo + len };
            *nro_ranges += 1;
        } else {
            *g_cache_overflow.get() = true;
        }
    }
}

// Rewrites `mrs xN, tpidr_el0` -> `mov xN, xzr` (so TPIDR_EL0 can hold ThreadHost* in
// guest mode) and redirects `svc #0x80` in libsystem_kernel.dylib and in-cache dyld to
// userspace trampolines, bypassing seccomp/SIGSYS on >99% of guest traps.
fn patch_shared_cache_fast_svc(images: &[(u64, &[u8])]) {
    let mut word_patches: Vec<(u64, u32)> = Vec::new();
    let mut total_svc: usize = 0;
    let mut total_tpidr: usize = 0;

    for &(address, name) in images {
        let do_svc = name == b"/usr/lib/system/libsystem_kernel.dylib" || name == b"/usr/lib/dyld";
        let do_tpidr = do_svc
            || name == b"/usr/lib/system/libsystem_malloc.dylib"
            || name == b"/usr/lib/system/libdispatch.dylib"
            || name == b"/usr/lib/system/libsystem_pthread.dylib";
        if !do_tpidr {
            continue;
        }

        let mut svc_sites: Vec<u64> = Vec::new();
        for (saddr, words) in code_sections(address) {
            for (i, &insn) in words.iter().enumerate() {
                let site = saddr + i as u64 * 4;
                if (insn & kMrsTpidrMask) == kMrsTpidrEl0 {
                    word_patches.push((site, kMovFromXzr | (insn & 31)));
                    total_tpidr += 1;
                } else if do_svc && insn == kSvcInsn && words.get(i + 1).is_some_and(|&next| is_safe_svc_next(next)) {
                    // Keep sigreturn (184) and indirect syscall (0) on the SIGSYS path so Linux's
                    // rt_sigreturn restores all 31 GPRs (including live x17), FPCR/FPSR, and uc_sigmask.
                    let prev = if i > 0 { words[i - 1] } else { 0 };
                    let skip_fast = prev == 0xD2801710
                        || prev == 0x52801710 // movz x16/w16, #184
                        || prev == 0xD2800010
                        || prev == 0x52800010; // movz x16/w16, #0
                    if !skip_fast {
                        svc_sites.push(site);
                    }
                }
            }
        }

        if !svc_sites.is_empty() {
            let tramp_len = vm::round_up(0x20 + svc_sites.len() as u64 * 24);
            let tramp = alloc_trampoline_near(svc_sites[0], *svc_sites.last().unwrap() + 4, tramp_len);
            if tramp != 0 && emit_svc_trampoline(tramp, tramp_len, &svc_sites) {
                keep_with_cache(tramp, tramp_len);
                for (i, &site) in svc_sites.iter().enumerate() {
                    let mut b_insn = 0u32;
                    if encode_b(site, tramp + 0x20 + i as u64 * 16, &mut b_insn) {
                        word_patches.push((site, b_insn));
                        total_svc += 1;
                    }
                }
            }
        }
    }

    patch_pages_words(&mut word_patches);
    ilog!(kLoad, "fast-svc: patched %zu svc + %zu tpidr_el0 sites in shared cache", total_svc, total_tpidr);
}

// The images that have PACGA (iOS 27.2.1's: 732 of them). Not corecrypto's, which checks its own code.
const kPacgaImages: [&[u8]; 6] = [
    b"/usr/lib/libobjc.A.dylib",
    b"/usr/lib/system/libsystem_trace.dylib",
    b"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
    b"/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics",
    b"/System/Library/Frameworks/Foundation.framework/Foundation",
    b"/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore",
];

// A code page of ours beside the cache's. False: nothing is mapped there.
fn map_code(at: u64, code: &[u8], len: u64) -> bool {
    // SAFETY: the caller found at..at + len free in the guest's range; code is at most len bytes.
    unsafe {
        let prot = libc::PROT_READ | libc::PROT_WRITE;
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED;
        let mem = libc::mmap(at as *mut c_void, len as usize, prot, flags, -1, 0);
        if mem == libc::MAP_FAILED {
            return false;
        }
        ptr::copy_nonoverlapping(code.as_ptr(), mem.cast::<u8>(), code.len());
        clear_cache(at, at + len);
        if libc::mprotect(mem, len as usize, libc::PROT_READ | libc::PROT_EXEC) != 0 {
            libc::munmap(mem, len as usize);
            return false;
        }
    }
    vm::mark(at, len, true);
    true
}

// What replaces the PACGA at `sites` (address, instruction) with their stubs in a region at `region`: the region's
// code, and the words for the sites. A site no branch reaches gets the UDF that ikernel answers.
fn pacga_region(region: u64, key: u64, sites: &[(u64, u32)]) -> (Vec<u8>, Vec<(u64, u32)>) {
    let mut code = pacga::emit_routine(key);
    code.resize(pacga::ROUTINE_BYTES, 0);
    let words = sites
        .iter()
        .map(|&(site, insn)| {
            let at = region + code.len() as u64;
            let stub = pacga::emit_stub(at, region + pacga::ROUTINE_ENTRY as u64, site, insn);
            let Some((stub, branch)) = stub.zip(pacga::branch_to(site, at)) else {
                return (site, pacga::udf_of(insn));
            };
            code.extend(stub.iter().flat_map(|w| w.to_le_bytes()));
            (site, branch)
        })
        .collect();
    (code, words)
}

// Where the phone's cores have no PACGA, or not the same, the cache's becomes ikernel's (pacga.rs).
fn patch_shared_cache_pacga(images: &[(u64, &[u8])]) {
    if !pacga::needed(crate::isa_compat::lacks_pacga()) {
        return;
    }
    crate::isa_compat::set_soft_pacga(true);
    let mut words: Vec<(u64, u32)> = Vec::new();
    let mut regions = 0usize;
    for &(address, _) in images.iter().filter(|(_, name)| kPacgaImages.contains(name)) {
        let sites: Vec<(u64, u32)> = code_sections(address)
            .into_iter()
            .flat_map(|(at, words)| words.iter().enumerate().map(move |(i, &insn)| (at + i as u64 * 4, insn)))
            .filter(|&(_, insn)| pacga::is_pacga(insn))
            .collect();
        let (Some(lo), Some(hi)) = (sites.iter().map(|s| s.0).min(), sites.iter().map(|s| s.0).max()) else {
            continue;
        };
        let len = vm::round_up((pacga::ROUTINE_BYTES + sites.len() * pacga::STUB_BYTES) as u64);
        let region = alloc_trampoline_near(lo, hi + 4, len);
        let (code, patches) = pacga_region(region, crate::isa_compat::generic_key_address(), &sites);
        if region != 0 && map_code(region, &code, len) {
            keep_with_cache(region, len);
            regions += 1;
            words.extend(patches);
        } else {
            words.extend(sites.iter().map(|&(site, insn)| (site, pacga::udf_of(insn))));
        }
    }
    let count = words.len();
    patch_pages_words(&mut words);
    ilog!(kLoad, "pacga: %zu sites in software, %zu stub regions", count, regions);
}

// The `__TEXT` segment of a named image in the shared cache (used to keep libcorecrypto untouched).
fn image_text(images: &[(u64, &[u8])], target_name: &[u8]) -> vm::Range {
    let Some(&(address, _)) = images.iter().find(|(_, name)| *name == target_name) else {
        return vm::Range { lo: 0, hi: 0 };
    };
    // SAFETY: `address` points to a mapped Mach-O header in the shared cache.
    let mh: [u32; 8] = unsafe { ptr::read_unaligned(address as *const [u32; 8]) };
    if mh[0] != 0xFEEDFACF || mh[5] > (1u32 << 20) {
        return vm::Range { lo: 0, hi: 0 };
    }
    // SAFETY: load commands follow the 32-byte mach_header_64 and are bounded by mh[5].
    let cmds = unsafe { core::slice::from_raw_parts((address + 32) as *const u8, mh[5] as usize) };
    let mut at: u32 = 0;
    let mut k: u32 = 0;
    while k < mh[4] && at + 8 <= mh[5] {
        let cmd = rd_u32(&cmds[at as usize..]);
        let len = rd_u32(&cmds[at as usize + 4..]);
        if len < 8 || len > mh[5] - at {
            break;
        }
        if cmd == 0x19 && len >= 72 && &cmds[at as usize + 8..at as usize + 15] == b"__TEXT\0" {
            let vmaddr = rd_u64(&cmds[at as usize + 24..]);
            let vmsize = rd_u64(&cmds[at as usize + 32..]);
            return vm::Range { lo: vmaddr, hi: vmaddr.saturating_add(vmsize) };
        }
        at += len;
        k += 1;
    }
    vm::Range { lo: 0, hi: 0 }
}

pub(crate) struct PacgaLockGuard;
impl PacgaLockGuard {
    fn try_lock() -> Option<Self> {
        // An eagerly constructed guard would run Drop on a failed acquisition,
        // letting a third thread overwrite a stub that is still being published.
        g_pacga_lock.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).ok().map(|_| Self)
    }

    pub(crate) fn lock() -> Self {
        while g_pacga_lock.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
        Self
    }
}
impl Drop for PacgaLockGuard {
    fn drop(&mut self) {
        g_pacga_lock.store(false, Ordering::Release);
    }
}

#[inline]
fn in_corecrypto(site: u64) -> bool {
    let lo = g_corecrypto_lo.load(Ordering::Relaxed);
    let hi = g_corecrypto_hi.load(Ordering::Relaxed);
    lo < hi && site >= lo && site < hi
}

#[inline]
pub(crate) fn in_shared_exec(site: u64) -> bool {
    let n = g_nexec_maps.load(Ordering::Acquire);
    // SAFETY: slots `[0..n)` are initialized before `g_nexec_maps` is Release-stored.
    let maps = unsafe { &(&*g_exec_maps.get())[..n] };
    maps.iter().any(|r| site >= r.lo && site.saturating_add(4) <= r.hi)
}

/// Maps and initializes a stub pool at `lo` (already claimed in `vm` with size `region_bytes`).
/// Caller holds `g_pacga_lock` or runs single-threaded during `map_shared_cache`.
fn reserve_pacga_region_at_claimed(lo: u64, region_bytes: u64, keep: bool) -> Option<usize> {
    let idx = g_npacga_regions.load(Ordering::Relaxed);
    if idx >= kMaxPacgaRegions {
        vm::mark(lo, region_bytes, false);
        return None;
    }
    if keep && unsafe { *g_nro_ranges.get() } >= kMaxRoRanges {
        vm::mark(lo, region_bytes, false);
        return None;
    }
    // SAFETY: `lo..lo+region_bytes` was atomically claimed via `vm::claim_if_free`.
    unsafe {
        let mem = libc::mmap(
            lo as *mut c_void,
            region_bytes as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
            -1,
            0,
        );
        if mem == libc::MAP_FAILED {
            vm::mark(lo, region_bytes, false);
            return None;
        }
        let mut routine = [0u8; pacga::ROUTINE_BYTES];
        let used = pacga::emit_routine_into(&mut routine, crate::isa_compat::generic_key_address());
        ptr::copy_nonoverlapping(routine.as_ptr(), mem.cast::<u8>(), used);
        clear_cache(lo, lo + used as u64);
        if libc::mprotect(mem, region_bytes as usize, libc::PROT_READ | libc::PROT_EXEC) != 0 {
            libc::munmap(mem, region_bytes as usize);
            vm::mark(lo, region_bytes, false);
            return None;
        }
        if keep {
            keep_with_cache(lo, region_bytes);
        }
        let r = &mut (&mut *g_pacga_regions.get())[idx];
        r.lo = lo;
        r.hi = lo + region_bytes;
        r.used.store(pacga::ROUTINE_BYTES as u64, Ordering::Release);
    }
    g_npacga_regions.store(idx + 1, Ordering::Release);
    Some(idx)
}

/// Reserves a stub pool beside each shared-cache exec mapping so any trapping `PACGA`, LSE atomic,
/// or RCpc2 load/store anywhere in the shared cache can be patched on first trap without taking
/// another `SIGILL`. Kept across `exec()` with the shared cache.
fn reserve_pacga_regions() {
    g_npacga_regions.store(0, Ordering::Release);
    g_cache_pacga_regions.store(0, Ordering::Release);
    g_pacga_sites.store(0, Ordering::Relaxed);
    if !crate::isa_compat::needs_stub_pools() {
        return;
    }
    let region_bytes = stub_region_bytes();
    let nexec = g_nexec_maps.load(Ordering::Acquire);
    // SAFETY: single-threaded cache setup reads `g_exec_maps[..nexec]`.
    let maps = unsafe { &(&*g_exec_maps.get())[..nexec] };
    for map in maps {
        if g_npacga_regions.load(Ordering::Relaxed) >= kMaxPacgaRegions {
            break;
        }
        let ideal = vm::round_up(map.hi);
        let lo = if ideal >= vm::kSharedRegionBase
            && ideal.checked_add(region_bytes).is_some_and(|e| e <= vm::kNestingStart)
            && vm::claim_if_free(ideal, region_bytes)
        {
            ideal
        } else {
            alloc_region_near(map.lo, map.hi, region_bytes, vm::kSharedRegionBase, vm::kNestingStart, true)
        };
        if lo != 0 {
            let _ = reserve_pacga_region_at_claimed(lo, region_bytes, true);
            // If a single subcache exec mapping exceeds ±128 MiB from `lo`, reserve a second
            // pool near `map.lo` so sites at the low end stay within branch range.
            if pacga::branch_to(map.lo, lo + region_bytes - 4).is_none()
                && g_npacga_regions.load(Ordering::Relaxed) < kMaxPacgaRegions
            {
                let lo2 = alloc_region_near(
                    map.lo,
                    map.lo.saturating_add(4),
                    region_bytes,
                    vm::kSharedRegionBase,
                    vm::kNestingStart,
                    true,
                );
                if lo2 != 0 {
                    let _ = reserve_pacga_region_at_claimed(lo2, region_bytes, true);
                }
            }
        }
    }
    let count = g_npacga_regions.load(Ordering::Relaxed);
    g_cache_pacga_regions.store(count, Ordering::Release);
    ilog!(
        kLoad,
        "pacga: %zu stub regions (%llu KiB each) beside %zu code mappings",
        count,
        (region_bytes / 1024) as c_ulonglong,
        nexec
    );
}

/// Ensures a stub pool exists within ±128 MiB of `[lo, hi)` (for standalone executables and
/// dynamically loaded Mach-O binaries). Caller holds `g_pacga_lock`.
fn ensure_standalone_pacga_region_locked(lo: u64, hi: u64, min_bytes: usize) -> Option<usize> {
    let n = g_npacga_regions.load(Ordering::Acquire);
    let last = hi.saturating_sub(4).max(lo);
    // SAFETY: slots `[0..n)` are initialized and caller holds `g_pacga_lock`.
    let regions = unsafe { &(&*g_pacga_regions.get())[..n] };
    for (idx, r) in regions.iter().enumerate() {
        if let Some(used) = r.has_room(min_bytes) {
            let at = r.lo + used;
            if pacga::branch_to(lo, at).is_some() && pacga::branch_to(last, at).is_some() {
                return Some(idx);
            }
        }
    }
    if n >= kMaxPacgaRegions {
        return None;
    }
    let region_bytes = stub_region_bytes();
    let addr = alloc_region_near(lo, hi, region_bytes, vm::kGuestLo, vm::kNestingStart, true);
    if addr == 0 {
        return None;
    }
    reserve_pacga_region_at_claimed(addr, region_bytes, false)
}

/// Computes the stub bytes and `B` replacement word for `stub_insn` at `site` using `r`.
fn prepare_pacga_stub(
    r: &pacga::Region,
    site: u64,
    stub_insn: u32,
) -> Option<(u64, u64, [u32; pacga::STUB_BYTES / 4], usize, u32)> {
    let used = r.has_room(pacga::STUB_BYTES)?;
    let at = r.lo + used;
    let mut stub = [0u32; pacga::STUB_BYTES / 4];
    let words = pacga::emit_stub_into(&mut stub, at, r.lo + pacga::ROUTINE_ENTRY as u64, site, stub_insn)?;
    let bytes = words * 4;
    r.has_room(bytes)?;
    let branch = pacga::branch_to(site, at)?;
    Some((used, at, stub, bytes, branch))
}

fn emit_and_install_pacga(r: &pacga::Region, site: u64, stub_insn: u32) -> bool {
    let Some((used, at, stub, bytes, branch)) = prepare_pacga_stub(r, site, stub_insn) else {
        return false;
    };
    // Write the stub first, then Release-publish `used`, then write the branch at `site`: any
    // thread observing `branch` at `site` is guaranteed to see the stub in `[lo + ROUTINE_BYTES, lo + used)`.
    if !vm::write_compat_code(at, stub.as_ptr().cast(), bytes) {
        return false;
    }
    r.used.store(used + bytes as u64, Ordering::Release);
    if !vm::write_compat_code(site, (&raw const branch).cast(), 4) {
        return false;
    }
    let sites = g_pacga_sites.fetch_add(1, Ordering::Relaxed) + 1;
    ilog!(
        kLoad,
        "pacga: %#llx -> stub %#llx (%llu sites)",
        site as c_ulonglong,
        at as c_ulonglong,
        sites as c_ulonglong
    );
    true
}

/// Patches a trapping `PACGA` (or SoftPacga `UDF`) at `site` to a `B` into a reserved stub pool.
/// Returns `true` when `site` was rewritten to a stub branch.
pub fn patch_pacga(site: u64, insn: u32) -> bool {
    if (site & 3) != 0 || in_corecrypto(site) {
        return false;
    }
    let stub_insn = pacga::decode_soft_pacga(insn);
    if !pacga::is_pacga(stub_insn) {
        return false;
    }
    // A thread that finds another patching skips patching and returns; a later trap can patch it.
    let Some(_guard) = PacgaLockGuard::try_lock() else {
        return false;
    };
    let in_shared = in_shared_exec(site);
    let in_standalone = !in_shared && crate::isa_compat::is_tracked_code(site);
    if !in_shared && !in_standalone {
        return false;
    }
    // Another thread may have already rewritten `site` since this thread trapped.
    // SAFETY: `site` is an aligned address in a mapped guest executable region.
    if unsafe { (site as *const u32).read_unaligned() } != insn {
        return false;
    }
    let n = if in_shared {
        g_cache_pacga_regions.load(Ordering::Acquire)
    } else {
        g_npacga_regions.load(Ordering::Acquire)
    };
    // SAFETY: slots `[0..n)` are initialized and `g_pacga_lock` serializes writes.
    let regions = unsafe { &(&*g_pacga_regions.get())[..n] };
    for r in regions {
        if emit_and_install_pacga(r, site, stub_insn) {
            return true;
        }
    }
    if in_standalone {
        if let Some(idx) = ensure_standalone_pacga_region_locked(site, site.saturating_add(4), pacga::STUB_BYTES) {
            // SAFETY: `idx` was just initialized above while holding `g_pacga_lock`.
            let r = unsafe { &(&*g_pacga_regions.get())[idx] };
            return emit_and_install_pacga(r, site, stub_insn);
        }
    }
    false
}

fn emit_and_install_lse(r: &pacga::Region, site: u64, insn: u32) -> bool {
    let Some(used) = r.has_room(crate::lse_stub::MAX_STUB_BYTES) else {
        return false;
    };
    let at = r.lo + used;
    let mut stub = [0u32; crate::lse_stub::MAX_STUB_BYTES / 4];
    let Some(words) = crate::lse_stub::emit_stub_into(&mut stub, at, site, insn) else {
        return false;
    };
    let bytes = words * 4;
    if r.has_room(bytes).is_none() {
        return false;
    }
    let Some(branch) = pacga::branch_to(site, at) else {
        return false;
    };
    if !vm::write_compat_code(at, stub.as_ptr().cast(), bytes) {
        return false;
    }
    r.used.store(used + bytes as u64, Ordering::Release);
    vm::write_compat_code(site, (&raw const branch).cast(), 4)
}

/// Patches a trapping ARMv8.1 LSE atomic or ARMv8.4 RCpc2 load/store at `site` to a `B` into a
/// reserved executable stub pool. Shared-cache sites only target `keep_with_cache` pools so `exec()`
/// never unmaps a branch target.
pub fn patch_lse_or_ilrcpc(site: u64, insn: u32) -> bool {
    if (site & 3) != 0 || in_corecrypto(site) {
        return false;
    }
    if !crate::lse_stub::is_lse(insn) && !crate::lse_stub::is_ilrcpc(insn) {
        return false;
    }
    let Some(_guard) = PacgaLockGuard::try_lock() else {
        return false;
    };
    let in_shared = in_shared_exec(site);
    let in_standalone = !in_shared && crate::isa_compat::is_tracked_code(site);
    if !in_shared && !in_standalone {
        return false;
    }
    // SAFETY: `site` is an aligned address in a mapped guest executable region.
    if unsafe { (site as *const u32).read_unaligned() } != insn {
        return false;
    }
    let n = if in_shared {
        g_cache_pacga_regions.load(Ordering::Acquire)
    } else {
        g_npacga_regions.load(Ordering::Acquire)
    };
    // SAFETY: slots `[0..n)` are initialized and `g_pacga_lock` serializes writes.
    let regions = unsafe { &(&*g_pacga_regions.get())[..n] };
    for r in regions {
        if emit_and_install_lse(r, site, insn) {
            return true;
        }
    }
    if in_standalone {
        if let Some(idx) =
            ensure_standalone_pacga_region_locked(site, site.saturating_add(4), crate::lse_stub::MAX_STUB_BYTES)
        {
            // SAFETY: `idx` was just initialized above while holding `g_pacga_lock`.
            let r = unsafe { &(&*g_pacga_regions.get())[idx] };
            return emit_and_install_lse(r, site, insn);
        }
    }
    false
}

/// Rewrites a single 1:1 plain-form instruction (`SB -> DSB SY`, `DIT`, `DC CVAP`, `CNTPCT_EL0 ->
/// CNTVCT_EL0`, etc.) in place inside a shared-cache exec page (outside `libcorecrypto.dylib`).
pub fn patch_shared_plain(site: u64, insn: u32, plain: u32) -> bool {
    if (site & 3) != 0 || plain == 0 || in_corecrypto(site) || !in_shared_exec(site) {
        return false;
    }
    let Some(_guard) = PacgaLockGuard::try_lock() else {
        return false;
    };
    // SAFETY: `site` is an aligned address in a mapped shared-cache exec region.
    if unsafe { (site as *const u32).read_unaligned() } != insn {
        return false;
    }
    vm::write_compat_code(site, (&raw const plain).cast(), 4)
}

/// True when `insn` at `site` is a `B` targeting a published PACGA stub in one of the reserved pools.
pub fn is_pacga_branch(site: u64, insn: u32) -> bool {
    let n = g_npacga_regions.load(Ordering::Acquire);
    if n == 0 || in_corecrypto(site) {
        return false;
    }
    // SAFETY: slots `[0..n)` are initialized before `g_npacga_regions` is Release-stored.
    let regions = unsafe { &(&*g_pacga_regions.get())[..n] };
    if !pacga::is_stub_branch(site, insn, regions) {
        return false;
    }
    in_shared_exec(site) || crate::isa_compat::is_tracked_code(site)
}

/// Clears the PACGA spinlock in a forked child (a sibling thread in the parent may have held it).
pub fn reset_pacga_after_fork() {
    g_pacga_lock.store(false, Ordering::Relaxed);
}

/// Drops standalone-process PACGA stub pools on `exec()`, keeping shared-cache pools intact.
pub fn forget_standalone_pacga() {
    g_pacga_lock.store(false, Ordering::Relaxed);
    let keep = g_cache_pacga_regions.load(Ordering::Acquire);
    g_npacga_regions.store(keep, Ordering::Release);
}

// ---- known files (fsgetpath) ---------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct KnownFile {
    dev: u64,
    ino: u64,
    path: [u8; 512],
}

impl KnownFile {
    const ZERO: Self = Self { dev: 0, ino: 0, path: [0; 512] };
}

static g_known: Global<[KnownFile; 16]> = Global::new([KnownFile::ZERO; 16]);
static g_nknown: Global<usize> = Global::new(0);

/// (device, inode) -> guest path for the files the kernel opened itself (fsgetpath).
pub fn register_file(dev: u64, ino: u64, guest_path: &CStr) {
    // SAFETY: called during single-threaded image/cache loading before guest threads run.
    unsafe {
        let n = &mut *g_nknown.get();
        if *n < 16 {
            let entry = &mut (&mut *g_known.get())[*n];
            entry.dev = dev;
            entry.ino = ino;
            entry.path = [0; 512];
            copy_cstr(&mut entry.path, guest_path.to_bytes());
            *n += 1;
        }
    }
}

/// Null when unknown.
pub fn known_path(dev: u64, ino: u64) -> Option<&'static CStr> {
    // SAFETY: g_known is populated at exec and only read afterwards.
    unsafe {
        let n = *g_nknown.get();
        let known = &*g_known.get();
        for entry in &known[..n] {
            if (entry.dev as u32) == (dev as u32) && entry.ino == ino {
                return Some(cbuf(&entry.path));
            }
        }
    }
    None
}

// ---- shared cache mapping ------------------------------------------------------------------------------------------

static g_found_cache_dir: Global<Option<&'static CStr>> = Global::new(None);

// Resolve the directory once. Keep the guest path for resolving individual
// files so an absolute link never gets interpreted relative to the host's /.
struct CacheDir {
    host: [u8; path::kMax],
    guest: [u8; path::kMax],
}

impl CacheDir {
    fn resolve(dir: &CStr) -> Option<Self> {
        let mut d = Self { host: [0; path::kMax], guest: [0; path::kMax] };
        (path::resolve(dir, true, &mut d.host, Some(&mut d.guest), None) == 0).then_some(d)
    }

    fn resolve_file(&self, name: &CStr, host: &mut [u8; path::kMax]) -> bool {
        path::resolve(name, true, host, None, Some(cbuf(&self.guest))) == 0
    }
}

/// The guest directory of the firmware's shared cache (the OS cryptex's, or the System
/// volume's where the firmware has no cryptex).
pub fn shared_cache_dir() -> &'static CStr {
    // iOS keeps the cache in the OS cryptex; watchOS keeps it on System; macOS uses System/Library/dyld.
    const kDirs: [&CStr; 4] = [
        c"/System/Cryptexes/OS/System/Library/Caches/com.apple.dyld",
        c"/System/Cryptexes/OS/System/Library/dyld",
        c"/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld",
        c"/System/Library/Caches/com.apple.dyld",
    ];
    // SAFETY: cached once at start-up/first exec, matching C++ static local.
    unsafe {
        if let Some(found) = *g_found_cache_dir.get() {
            return found;
        }
        for d in kDirs {
            let Some(dir) = CacheDir::resolve(d) else { continue };
            let mut host = [0u8; path::kMax];
            if dir.resolve_file(kCacheFile, &mut host) && libc::access(host.as_ptr().cast(), libc::R_OK) == 0 {
                *g_found_cache_dir.get() = Some(d);
                return d;
            }
        }
        *g_found_cache_dir.get() = Some(kDirs[0]);
        kDirs[0]
    }
}

/// Maps every subcache found in the guest directory with the cache (resolved under the
/// root). Fatal on failure.
pub fn map_shared_cache(guest_dir: &CStr) {
    // SAFETY: single-threaded exec/startup cache reset.
    unsafe {
        *g_nknown.get() = 0;
        *g_cache.get() = SharedCache::new();
        *g_nwr_files.get() = 0;
        *g_nwr_maps.get() = 0;
        *g_nro_ranges.get() = 0;
        *g_cache_ready.get() = false;
        *g_cache_overflow.get() = false;
        copy_cstr(&mut *g_cache_dir.get(), guest_dir.to_bytes());
    }
    g_nexec_maps.store(0, Ordering::Release);
    g_corecrypto_lo.store(0, Ordering::Relaxed);
    g_corecrypto_hi.store(0, Ordering::Relaxed);
    g_npacga_regions.store(0, Ordering::Release);
    g_cache_pacga_regions.store(0, Ordering::Release);
    g_pacga_sites.store(0, Ordering::Relaxed);
    tsd::forget_maps();
    let Some(dir) = CacheDir::resolve(guest_dir) else {
        fatal!("cache dir %s", guest_dir.as_ptr());
    };
    let host = cbuf(&dir.host);
    // SAFETY: host is NUL-terminated by path::resolve.
    let d = unsafe { libc::opendir(host.as_ptr()) };
    if d.is_null() {
        fatal!("cache dir %s: %s", host.as_ptr(), errstr());
    }
    let mut main_path = [0u8; path::kMax];
    if !dir.resolve_file(kCacheFile, &mut main_path) {
        fatal!("cannot resolve %s/%s", guest_dir.as_ptr(), kCacheFile.as_ptr());
    }
    map_cache_file(cbuf(&main_path), true);
    // SAFETY: single-threaded read after map_cache_file.
    if unsafe { (*g_cache.get()).base } == 0 {
        fatal!("no shared cache at %s", main_path.as_ptr().cast::<c_char>());
    }
    loop {
        // SAFETY: d is an open DIR* owned by this function.
        let e = unsafe { libc::readdir(d) };
        if e.is_null() {
            break;
        }
        // SAFETY: d_name is NUL-terminated inside dirent.
        let d_name = unsafe { CStr::from_ptr((*e).d_name.as_ptr()) };
        if !is_cache_file(d_name.to_bytes()) || d_name == kCacheFile {
            continue;
        }
        let mut p = [0u8; path::kMax];
        if !dir.resolve_file(d_name, &mut p) {
            fatal!("cannot resolve %s/%s", guest_dir.as_ptr(), d_name.as_ptr());
        }
        map_cache_file(cbuf(&p), false);
    }
    // SAFETY: closes DIR* owned by this function.
    unsafe { libc::closedir(d) };
    if gpu::present() {
        // macOS has no CPU-only QuartzCore patches to undo.
        if identity::ios() {
            let id = identity::get();
            // SAFETY: the header and mapped ranges were populated above, before guest threads start.
            let uuid = unsafe { (*g_cache.get()).uuid };
            if needs_compositor_restore(uuid, id.machine(), id.os_build()) {
                // SAFETY: the ranges remain immutable until cache finalization below.
                let ro = unsafe { &(&*g_ro_ranges.get())[..*g_nro_ranges.get()] };
                restore_metal_compositor(ro);
            }
        } else if !identity::mac() {
            restore_replaced_words(host);
        }
    }
    let images = cache_images();
    patch_shared_cache_fast_svc(&images);
    patch_shared_cache_pacga(&images);
    tsd::patch_shared_cache(&images);
    make_dynamic_region(guest_dir);
    {
        let mut soft_stamp = [0u8; path::kMax];
        if path::resolve(c"/System/Library/Caches/idroid/soft-pacga.version", true, &mut soft_stamp, None, None) == 0
            // SAFETY: soft_stamp is NUL-terminated by path::resolve.
            && unsafe { libc::access(soft_stamp.as_ptr().cast(), libc::R_OK) } == 0
        {
            crate::isa_compat::set_soft_pacga(true);
        }
    }
    // corecrypto's FIPS self-test hashes its own __TEXT (tools/fwprep/cache.go: codeKeep).
    let corecrypto = image_text(&images, kCoreCrypto);
    g_corecrypto_lo.store(corecrypto.lo, Ordering::Relaxed);
    g_corecrypto_hi.store(corecrypto.hi, Ordering::Relaxed);
    reserve_pacga_regions();
    // SAFETY: single-threaded cache finalization sorts and merges RO ranges.
    let (cache, nro, nwr_maps, nwr_files) = unsafe {
        let cache = *g_cache.get();
        if cache.dynamic_offset != 0 && cache.dynamic_size != 0 {
            let daddr = cache.base + cache.dynamic_offset;
            let dlen = vm::round_up(cache.dynamic_size);
            let nro_ranges = &mut *g_nro_ranges.get();
            if (daddr & (vm::kPage - 1)) == 0 && *nro_ranges < kMaxRoRanges {
                (&mut *g_ro_ranges.get())[*nro_ranges] = vm::Range { lo: daddr, hi: daddr + dlen };
                *nro_ranges += 1;
            } else {
                *g_cache_overflow.get() = true;
            }
        }
        if !*g_cache_overflow.get() && *g_nro_ranges.get() > 0 {
            let ro_ranges = &mut *g_ro_ranges.get();
            let nro = *g_nro_ranges.get();
            ro_ranges[..nro].sort_unstable_by_key(|r| r.lo);
            let mut merged = 0usize;
            for i in 0..nro {
                if merged > 0 && ro_ranges[i].lo <= ro_ranges[merged - 1].hi {
                    if ro_ranges[i].hi > ro_ranges[merged - 1].hi {
                        ro_ranges[merged - 1].hi = ro_ranges[i].hi;
                    }
                } else {
                    ro_ranges[merged] = ro_ranges[i];
                    merged += 1;
                }
            }
            *g_nro_ranges.get() = merged;
            let nwr_maps = *g_nwr_maps.get();
            let wr_maps = &*g_wr_maps.get();
            let mut overlap = false;
            'outer: for m in &wr_maps[..nwr_maps] {
                let mlo = m.addr;
                let mhi = mlo + vm::round_up(m.size);
                for r in &ro_ranges[..merged] {
                    if mlo < r.hi && r.lo < mhi {
                        overlap = true;
                        break 'outer;
                    }
                }
            }
            if !overlap {
                vm::set_ro_cache_ranges(&ro_ranges[..merged]);
                *g_cache_ready.get() = true;
            }
        }
        (cache, *g_nro_ranges.get(), *g_nwr_maps.get(), *g_nwr_files.get())
    };
    ilog!(
        kLoad,
        "shared cache base %#llx size %#llx dyld %#llx entry %#llx (ro %d ranges, wr %d maps/%d files)",
        cache.base as c_ulonglong,
        cache.size as c_ulonglong,
        cache.dyld_mh as c_ulonglong,
        cache.dyld_entry as c_ulonglong,
        nro as c_int,
        nwr_maps as c_int,
        nwr_files as c_int
    );
}

/// Resets guest VM and prepares the shared cache for a fresh exec: when this process
/// inherited pristine read-only/RX shared cache mappings, keeps them intact and only
/// remaps the writable subcache data segments; otherwise performs a full vm::reset +
/// map_shared_cache.
pub fn reset_and_map_shared_cache(guest_dir: &CStr) {
    // One thread now: a lock another thread held at fork is no one's.
    g_pacga_lock.store(false, Ordering::Relaxed);
    // SAFETY: single-threaded exec path reads cache reuse metadata.
    let can_reuse = unsafe { *g_cache_ready.get() && !vm::ro_cache_dirty() && guest_dir == cbuf(&*g_cache_dir.get()) };
    if can_reuse {
        // SAFETY: single-threaded exec path keeps RO ranges and remaps writable subcache segments.
        let (nro, nwr_maps, nwr_files, cache) =
            unsafe { (*g_nro_ranges.get(), *g_nwr_maps.get(), *g_nwr_files.get(), *g_cache.get()) };
        let ro_ranges = unsafe { &(&*g_ro_ranges.get())[..nro] };
        vm::reset_keeping(ro_ranges);
        unsafe { *g_nknown.get() = 0 };
        register_file(cache.dev, cache.ino, cache_guest_path());
        let wr_files = unsafe { &*g_wr_files.get() };
        let wr_maps = unsafe { &*g_wr_maps.get() };
        for (f, wr_file) in wr_files[..nwr_files].iter().enumerate() {
            // SAFETY: wr_file is a NUL-terminated host path saved by map_cache_file.
            let fd = unsafe { libc::open(wr_file.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if fd < 0 {
                fatal!("open %s: %s", wr_file.as_ptr().cast::<c_char>(), errstr());
            }
            for wm in &wr_maps[..nwr_maps] {
                if wm.file_idx != f {
                    continue;
                }
                // SAFETY: wm.addr..wm.addr+wm.size was verified in map_cache_file.
                let r = unsafe {
                    libc::mmap(
                        wm.addr as *mut c_void,
                        wm.size as usize,
                        to_host_prot(wm.init_prot),
                        libc::MAP_PRIVATE | libc::MAP_FIXED,
                        fd,
                        wm.file_off as libc::off_t,
                    )
                };
                if r == libc::MAP_FAILED {
                    fatal!("remap %s @%#llx: %s", wr_file.as_ptr().cast::<c_char>(), wm.addr as c_ulonglong, errstr());
                }
                vm::mark(wm.addr, wm.size, true);
            }
            // SAFETY: closes fd owned by this loop iteration.
            unsafe { libc::close(fd) };
        }
        ilog!(
            kLoad,
            "shared cache reused (%d ro ranges kept, %d wr maps from %d files)",
            nro as c_int,
            nwr_maps as c_int,
            nwr_files as c_int
        );
        return;
    }
    vm::reset();
    vm::clear_ro_cache_dirty();
    map_shared_cache(guest_dir);
}

// ---- instruction rewriting & Mach-O loading ------------------------------------------------------------------------

/// Rewrites `mrs xN, tpidrro_el0` to `mov xN, x18` in a writable code range.
pub fn rewrite_tpidrro(addr: u64, len: u64) {
    // mrs xN, tpidrro_el0 -> mov xN, x18 (guest thread pointer lives in x18);
    // mrs xN, tpidr_el0   -> mov xN, xzr (guest CPU 0; TPIDR_EL0 holds ThreadHost*).
    let w = addr as *mut u32;
    let n = (len / 4) as usize;
    let mut hits = 0u64;
    // SAFETY: caller supplies a writable code range [addr, addr + len) aligned for 32-bit ARM64 instructions.
    unsafe {
        for i in 0..n {
            let insn = *w.add(i);
            if (insn & 0xFFFFFFE0) == 0xD53BD060 {
                *w.add(i) = 0xAA1203E0 | (insn & 31);
                hits += 1;
            } else if (insn & kMrsTpidrMask) == kMrsTpidrEl0 {
                *w.add(i) = kMovFromXzr | (insn & 31);
                hits += 1;
            }
        }
    }
    if hits != 0 {
        clear_cache(addr, addr + len);
        ilog!(kLoad, "rewrote %llu tpidr reads at %#llx", hits as c_ulonglong, addr as c_ulonglong);
    }
}

// Read the same thin or universal Mach-O slice for preflight and exec, without mapping it.
fn macho_header(fd: c_int, guest_path: &CStr, filetype: u32, file_size: u64) -> Option<(u64, u64, macho::Header)> {
    let mut base: u64 = 0;
    let mut limit = file_size;
    let mut fat = [0u8; 8];
    // SAFETY: reads up to 8 bytes from open fd.
    if unsafe { libc::pread(fd, fat.as_mut_ptr().cast(), 8, 0) } == 8 {
        let magic = be32(&fat);
        if magic == 0xCAFEBABE || magic == 0xCAFEBABF {
            let wide = magic == 0xCAFEBABF;
            let n = be32(&fat[4..]);
            let entsize: usize = if wide { 32 } else { 20 };
            let mut arch = [0u8; 32];
            let mut found = false;
            // Universal Mac binaries can carry both arm64 and arm64e. Keep the first
            // usable arm64 slice as a fallback while looking for the native arm64e one.
            for i in 0..n {
                // SAFETY: reads fat_arch/fat_arch_64 entry into arch (entsize <= 32).
                let rn = unsafe {
                    libc::pread(fd, arch.as_mut_ptr().cast(), entsize, 8 + (i as i64 * entsize as i64) as libc::off_t)
                };
                if rn != entsize as isize {
                    break;
                }
                if be32(&arch[0..]) != 0x0100000C {
                    continue;
                }
                let off = if wide { be64(&arch[8..]) } else { u64::from(be32(&arch[8..])) };
                let size = if wide { be64(&arch[16..]) } else { u64::from(be32(&arch[12..])) };
                let arm64e = (be32(&arch[4..]) & 0x00ffffff) == 2;
                if (!found || arm64e) && off <= file_size && size <= file_size - off {
                    base = off;
                    limit = size;
                    found = true;
                    if arm64e || !identity::mac() {
                        break;
                    }
                }
            }
            if !found {
                return None;
            }
            ilog!(
                kLoad,
                "fat %s: slice at %#llx+%#llx",
                guest_path.as_ptr(),
                base as c_ulonglong,
                limit as c_ulonglong
            );
        }
    }
    let mut hdr = [0u8; macho::kHeaderSize as usize];
    if limit < u64::from(macho::kHeaderSize)
        || unsafe { libc::pread(fd, hdr.as_mut_ptr().cast(), hdr.len(), base as libc::off_t) } != hdr.len() as isize
    {
        return None;
    }
    let header = macho::parse_header(&hdr);
    if header.magic != macho::kMagic64 || header.cputype != macho::kCpuTypeArm64 || header.filetype != filetype {
        return None;
    }
    macho::commands_in_file(header.sizeofcmds, limit).then_some((base, limit, header))
}

fn map_macho(guest_path: &CStr, filetype: u32, out: &mut Image) -> c_int {
    let mut host = [0u8; path::kMax];
    let e = path::resolve(guest_path, true, &mut host, None, None);
    if e != 0 {
        return e;
    }
    // SAFETY: host is NUL-terminated by path::resolve.
    let fd = unsafe { libc::open(host.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return darwin::err(errno());
    }
    // SAFETY: plain fstat on open fd.
    let st = unsafe {
        let mut st: libc::stat = core::mem::zeroed();
        libc::fstat(fd, &mut st);
        st
    };
    let Some((base, limit, header)) = macho_header(fd, guest_path, filetype, st.st_size.max(0) as u64) else {
        unsafe { libc::close(fd) };
        return 8; // ENOEXEC
    };
    // The header states the command table's size; it has to be in the slice, and the
    // commands inside it (XNU checks both before it reads any command).
    let ncmds = header.ncmds;
    let sizeofcmds = header.sizeofcmds;
    let mut cmds = vec![0u8; sizeofcmds as usize];
    // SAFETY: reads sizeofcmds bytes into cmds.
    let rn = unsafe {
        libc::pread(
            fd,
            cmds.as_mut_ptr().cast(),
            sizeofcmds as usize,
            (base + u64::from(macho::kHeaderSize)) as libc::off_t,
        )
    };
    if rn != sizeofcmds as isize {
        unsafe { libc::close(fd) };
        return 8;
    }
    let mut mh: u64 = 0;
    let mut entry: u64 = 0;
    let mut image = Image::default();
    // SAFETY: plain sysconf query.
    let host_page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
    // dyld is linked at 0: slide it to a free range above the executable, as XNU does.
    let mut slide: u64 = 0;
    let mut dyld_tramp: u64 = 0;
    if filetype == 7 {
        let mut total: u64 = 0;
        let mut off: u32 = 0;
        for _ in 0..ncmds {
            let mut cmd = 0u32;
            let size = macho::command_at(&cmds, sizeofcmds, off, &mut cmd);
            if size == 0 {
                unsafe { libc::close(fd) };
                return 8;
            }
            if cmd == 0x19 {
                // LC_SEGMENT_64
                if size < 72 {
                    // sizeof(segment_command_64)
                    unsafe { libc::close(fd) };
                    return 8;
                }
                let c = &cmds[off as usize..];
                let end = rd_u64(&c[24..]).wrapping_add(rd_u64(&c[32..]));
                if end > total {
                    total = end;
                }
            }
            off += size;
        }
        let aligned_total = vm::round_up(total);
        slide = vm::allocate(aligned_total + vm::kPage, 0x104000000, vm::kPage);
        if slide == 0 {
            unsafe { libc::close(fd) };
            return 12;
        }
        dyld_tramp = slide + aligned_total;
    }
    let mut off: u32 = 0;
    let mut exec_ranges: Vec<(u64, u64)> = Vec::new();
    for _ in 0..ncmds {
        let mut cmd = 0u32;
        let size = macho::command_at(&cmds, sizeofcmds, off, &mut cmd);
        if size == 0 {
            unsafe { libc::close(fd) };
            return 8;
        }
        let c = &cmds[off as usize..(off + size) as usize];
        image.read_metadata(cmd, c);
        if cmd == 0x5 && size >= 16 + 34 * 8 && rd_u32(&c[8..]) == 6 {
            // LC_UNIXTHREAD: flavor, count, ARM_THREAD_STATE64
            entry = rd_u64(&c[16 + 32 * 8..]).wrapping_add(slide); // pc after x0..x28, fp, lr, sp
        }
        if cmd == 0x19 {
            // LC_SEGMENT_64
            if size < 72 {
                // sizeof(segment_command_64)
                unsafe { libc::close(fd) };
                return 8;
            }
            let mut name = [0u8; 17];
            name[..16].copy_from_slice(&c[8..24]);
            let vmaddr = rd_u64(&c[24..]).wrapping_add(slide);
            let vmsize = rd_u64(&c[32..]);
            let fileoff = rd_u64(&c[40..]);
            let filesize = rd_u64(&c[48..]);
            let initprot = rd_u32(&c[60..]);
            if vmsize != 0 && vmaddr >= vm::kGuestLo {
                if !vm::range_in_guest(vmaddr, vmsize) {
                    unsafe { libc::close(fd) };
                    return 8;
                }
                let mut mapped: u64 = 0;
                if filesize != 0 {
                    if base != 0 && (fileoff > limit || filesize > limit - fileoff) {
                        unsafe { libc::close(fd) };
                        return 8;
                    }
                    mapped = (filesize.wrapping_add(host_page - 1)) & !(host_page - 1);
                    let prot = to_host_prot(initprot) | if initprot != 0 { libc::PROT_READ } else { 0 };
                    // SAFETY: vmaddr..vmaddr+vmsize is verified inside the reserved guest range.
                    let r = unsafe {
                        libc::mmap(
                            vmaddr as *mut c_void,
                            mapped as usize,
                            prot | libc::PROT_WRITE,
                            libc::MAP_PRIVATE | libc::MAP_FIXED,
                            fd,
                            (base + fileoff) as libc::off_t,
                        )
                    };
                    if r == libc::MAP_FAILED {
                        let err = darwin::err(errno());
                        unsafe { libc::close(fd) };
                        return err;
                    }
                    if mapped > filesize {
                        // SAFETY: tail of the final host page mapped writable above.
                        unsafe {
                            ptr::write_bytes((vmaddr + filesize) as *mut u8, 0, (mapped - filesize) as usize);
                        }
                    }
                    if (initprot & 4) != 0 {
                        rewrite_tpidrro(vmaddr, filesize);
                        if filetype == 7 && dyld_tramp != 0 {
                            // Rewrite standalone /usr/lib/dyld's svc #0x80 sites to the adjacent trampoline page.
                            let w = vmaddr as *mut u32;
                            let nw = filesize / 4;
                            let mut sites: Vec<u64> = Vec::new();
                            for k in 0..nw.saturating_sub(1) {
                                // SAFETY: vmaddr..vmaddr+filesize is mapped writable above.
                                if unsafe { *w.add(k as usize) == kSvcInsn && is_safe_svc_next(*w.add(k as usize + 1)) }
                                {
                                    sites.push(vmaddr + k * 4);
                                }
                            }
                            const kMaxOnePage: usize = ((vm::kPage - 0x20) / 24) as usize;
                            if !sites.is_empty()
                                && sites.len() <= kMaxOnePage
                                && emit_svc_trampoline(dyld_tramp, vm::kPage, &sites)
                            {
                                for (k, &site) in sites.iter().enumerate() {
                                    let mut b_insn = 0u32;
                                    if encode_b(site, dyld_tramp + 0x20 + k as u64 * 16, &mut b_insn) {
                                        // SAFETY: site is an aligned instruction in the writable text mapping.
                                        unsafe { *(site as *mut u32) = b_insn };
                                    }
                                }
                                clear_cache(vmaddr, vmaddr + filesize);
                                ilog!(
                                    kLoad,
                                    "fast-svc: patched %zu svc sites in dyld @%#llx",
                                    sites.len(),
                                    dyld_tramp as c_ulonglong
                                );
                                dyld_tramp = 0; // consumed
                            }
                        }
                    }
                    // SAFETY: restores the segment's target protection.
                    unsafe { libc::mprotect(r, mapped as usize, prot) };
                    if fileoff == 0 {
                        mh = vmaddr;
                        if prot == (libc::PROT_READ | libc::PROT_EXEC) {
                            // write_code restores permissions a whole guest page at a time.
                            let note_len =
                                if mapped == vm::round_down(mapped) { filesize } else { vm::round_down(mapped) };
                            crate::isa_compat::note_image(vmaddr, note_len);
                        }
                    }
                    if (initprot & 4) != 0 && crate::isa_compat::needs_stub_pools() {
                        exec_ranges.push((vmaddr, vmaddr.saturating_add(vmsize)));
                    }
                }
                if vmsize > mapped {
                    // SAFETY: maps zero-fill tail of the segment within the verified guest range.
                    let r = unsafe {
                        libc::mmap(
                            (vmaddr + mapped) as *mut c_void,
                            (vmsize - mapped) as usize,
                            to_host_prot(initprot),
                            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                            -1,
                            0,
                        )
                    };
                    if r == libc::MAP_FAILED {
                        let err = darwin::err(errno());
                        unsafe { libc::close(fd) };
                        return err;
                    }
                }
                vm::mark(vmaddr, vmsize, true);
                ilog!(
                    kLoad,
                    "exe %s %#llx+%#llx prot %u",
                    name.as_ptr().cast::<c_char>(),
                    vmaddr as c_ulonglong,
                    vmsize as c_ulonglong,
                    initprot
                );
            }
        }
        off += size;
    }
    // SAFETY: closes fd owned by this function.
    unsafe { libc::close(fd) };
    if !exec_ranges.is_empty() {
        let min_bytes = pacga::STUB_BYTES.max(crate::lse_stub::MAX_STUB_BYTES);
        let _guard = PacgaLockGuard::lock();
        for (lo, hi) in exec_ranges {
            let _ = ensure_standalone_pacga_region_locked(lo, hi, min_bytes);
        }
    }
    if mh == 0 {
        return 8;
    }
    if filetype == 2 && image.platform != 0 {
        g_platform.store(image.platform, Ordering::Relaxed);
    }
    let dev = trap::volume_dev(cbuf(&host)) as u32;
    register_file(u64::from(dev), st.st_ino as u64, guest_path);
    *out = Image { mh, entry, dev: u64::from(dev), ino: st.st_ino as u64, ..image };
    0
}

/// Maps a thin or fat arm64/arm64e MH_EXECUTE. Returns 0 or a Darwin errno.
pub fn map_executable(guest_path: &CStr, out: &mut Image) -> c_int {
    map_macho(guest_path, 2, out)
}

/// Maps /usr/lib/dyld (MH_DYLINKER) at a slide. Returns 0 or a Darwin errno.
pub fn map_dylinker(guest_path: &CStr, out: &mut Image) -> c_int {
    map_macho(guest_path, 7, out)
}

// ---- initial stack (KernelArgs) ------------------------------------------------------------------------------------

/// Writes KernelArgs and its strings at the top of the stack [lo, hi) and returns the initial sp, or None if they do
/// not fit. The strings are in the order XNU's exec_copyout_strings puts them in, each group from a multiple of 8:
/// executable_path, then argv and envp, then the rest of apple[]. What follows a string is so what Darwin programs
/// expect behind it, and the 16 zero bytes below hi stop a scan that reads past the last string a word at a time,
/// before the page above the stack.
///
/// SAFETY: [lo, hi) is mapped writable.
unsafe fn layout_stack_args(
    lo: u64,
    hi: u64,
    exe_mh: u64,
    exec_apple: &CStr,
    argv: &[&CStr],
    envp: &[&CStr],
    apple: &[&CStr],
) -> Option<u64> {
    const ZERO_PAD: usize = 16;
    let bytes = |strings: &[&CStr]| strings.iter().map(|s| s.to_bytes_with_nul().len()).sum::<usize>();
    let argv_at = bytes(&[exec_apple]).next_multiple_of(8);
    let apple_at = (argv_at + bytes(argv) + bytes(envp)).next_multiple_of(8);
    let strings = (apple_at + bytes(apple)).next_multiple_of(8);
    // mh, argc, argv[], 0, envp[], 0, executable_path, apple[], 0
    let pointers = 6 + argv.len() + envp.len() + apple.len();
    let string_area = hi.checked_sub((strings + ZERO_PAD) as u64)?;
    let sp = string_area.checked_sub(pointers as u64 * 8)? & !15;
    if sp < lo {
        return None;
    }
    // SAFETY: [sp, hi) is inside the range the caller vouches for, and the strings and pointers were measured above.
    unsafe {
        ptr::write_bytes(sp as *mut u8, 0, (hi - sp) as usize);
        let mut at = sp as *mut u64;
        let mut put = |v: u64| {
            at.write(v);
            at = at.add(1);
        };
        let copy = |cursor: &mut u64, s: &CStr| {
            let (here, s) = (*cursor, s.to_bytes_with_nul());
            ptr::copy_nonoverlapping(s.as_ptr(), here as *mut u8, s.len());
            *cursor += s.len() as u64;
            here
        };
        put(exe_mh);
        put(argv.len() as u64);
        let mut cursor = string_area + argv_at as u64;
        for group in [argv, envp] {
            for s in group {
                put(copy(&mut cursor, s));
            }
            put(0);
        }
        put(copy(&mut { string_area }, exec_apple));
        cursor = string_area + apple_at as u64;
        for s in apple {
            put(copy(&mut cursor, s));
        }
        put(0);
    }
    Some(sp)
}

/// Allocates the main thread's stack and writes KernelArgs:
///   [mh] [argc] argv... 0 envp... 0 apple... 0
/// Returns the initial sp. argv and envp are null-terminated arrays of C strings.
#[allow(clippy::too_many_arguments)]
pub fn build_stack(
    exe: &Image,
    guest_path: &CStr,
    argc: c_int,
    argv: *const *const c_char,
    envp: *const *const c_char,
    stack_lo: &mut u64,
    stack_hi: &mut u64,
    main_thread_port: u32,
) -> u64 {
    // iOS: a 1 MiB main stack just below the shared region's neighbourhood; we take 8 MiB.
    let lo = kMainStackTop - kMainStackSize;
    if !vm::is_free(kMainStackGuard, kMainStackSize + vm::kPage) {
        fatal!("stack range taken");
    }
    vm::mark(kMainStackGuard, kMainStackSize + vm::kPage, true); // guard page stays PROT_NONE
                                                                 // SAFETY: maps the reserved guest stack range.
    let mapped = unsafe {
        libc::mmap(
            lo as *mut c_void,
            kMainStackSize as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
            -1,
            0,
        )
    };
    if mapped == libc::MAP_FAILED {
        fatal!("stack: %s", errstr());
    }
    *stack_lo = lo;
    *stack_hi = kMainStackTop;

    // SAFETY: fills random entropy, formats apple[] strings, and writes KernelArgs into the mapped stack.
    unsafe {
        let mut rnd = [0u64; 6];
        libc::syscall(libc::SYS_getrandom, rnd.as_mut_ptr(), core::mem::size_of_val(&rnd), 0u32);
        let mut exec_apple = [0u8; path::kMax + 32];
        libc::snprintf(
            exec_apple.as_mut_ptr().cast(),
            exec_apple.len(),
            c"executable_path=%s".as_ptr(),
            guest_path.as_ptr(),
        );
        let cache = *g_cache.get();
        let mut apple = [[0u8; 160]; 12];
        let mut napple = 0usize;
        libc::snprintf(apple[napple].as_mut_ptr().cast(), 160, c"ptr_munge=0x%llx".as_ptr(), rnd[0] as c_ulonglong);
        napple += 1;
        libc::snprintf(
            apple[napple].as_mut_ptr().cast(),
            160,
            c"main_stack=0x%llx,0x%llx,0x%llx,0x%llx".as_ptr(),
            kMainStackTop as c_ulonglong,
            kMainStackSize as c_ulonglong,
            lo as c_ulonglong,
            0u64 as c_ulonglong,
        );
        napple += 1;
        libc::snprintf(
            apple[napple].as_mut_ptr().cast(),
            160,
            c"executable_file=0x%llx,0x%llx".as_ptr(),
            exe.dev as c_ulonglong,
            exe.ino as c_ulonglong,
        );
        napple += 1;
        libc::snprintf(
            apple[napple].as_mut_ptr().cast(),
            160,
            c"dyld_file=0x%llx,0x%llx".as_ptr(),
            cache.dev as c_ulonglong,
            cache.ino as c_ulonglong,
        );
        napple += 1;
        libc::snprintf(
            apple[napple].as_mut_ptr().cast(),
            160,
            c"executable_cdhash=%040llx".as_ptr(),
            0u64 as c_ulonglong,
        );
        napple += 1;
        libc::snprintf(
            apple[napple].as_mut_ptr().cast(),
            160,
            c"executable_boothash=%040llx".as_ptr(),
            0u64 as c_ulonglong,
        );
        napple += 1;
        libc::snprintf(apple[napple].as_mut_ptr().cast(), 160, c"arm64e_abi=os".as_ptr());
        napple += 1;
        libc::snprintf(apple[napple].as_mut_ptr().cast(), 160, c"th_port=0x%x".as_ptr(), main_thread_port);
        napple += 1;
        libc::snprintf(
            apple[napple].as_mut_ptr().cast(),
            160,
            c"stack_guard=0x%llx".as_ptr(),
            (rnd[1] & !0xFFu64) as c_ulonglong,
        );
        napple += 1;
        libc::snprintf(
            apple[napple].as_mut_ptr().cast(),
            160,
            c"malloc_entropy=0x%llx,0x%llx".as_ptr(),
            rnd[2] as c_ulonglong,
            rnd[3] as c_ulonglong,
        );
        napple += 1;

        let strings = |list: *const *const c_char, most: usize| -> Vec<&CStr> {
            let each = (0..most).map(|i| *list.add(i)).take_while(|s| !s.is_null());
            each.map(|s| CStr::from_ptr(s)).collect()
        };
        let argv = strings(argv, argc.max(0) as usize);
        let envp = strings(envp, if envp.is_null() { 0 } else { usize::MAX });
        let apple = apple[..napple].iter().map(|s| cbuf(s)).collect::<Vec<_>>();
        layout_stack_args(lo, kMainStackTop, exe.mh, cbuf(&exec_apple), &argv, &envp, &apple)
            .unwrap_or_else(|| fatal!("the arguments do not fit on the stack"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_pacga_site_gets_a_branch_to_its_own_stub() {
        let region = 0x1_8400_0000u64;
        let near = [(0x1_8000_0000, 0x9ac23020), (0x1_8000_0100, 0x9ad133fe)];
        let far = (region + (1 << 28), 0x9ac23020);
        let (code, words) = pacga_region(region, 0x5000, &[near[0], far, near[1]]);
        assert_eq!(words[1], (far.0, 0x8820), "out of a branch's reach: ikernel answers the trap");
        let mut at = region + pacga::ROUTINE_BYTES as u64;
        for (&(site, insn), &(patched, word)) in near.iter().zip([&words[0], &words[2]]) {
            assert_eq!((patched, Some(word)), (site, pacga::branch_to(site, at)));
            let stub = pacga::emit_stub(at, region + pacga::ROUTINE_ENTRY as u64, site, insn).unwrap();
            let from = (at - region) as usize;
            let bytes: Vec<u8> = stub.iter().flat_map(|w| w.to_le_bytes()).collect();
            assert_eq!(code[from..from + bytes.len()], bytes);
            at += bytes.len() as u64;
        }
        assert_eq!(code.len() as u64, at - region);
    }

    #[test]
    fn stack_strings_are_in_xnu_order_below_a_zero_pad() {
        let mut stack = [0xaau128; 64];
        let lo = stack.as_mut_ptr() as u64;
        let hi = lo + 1024;
        let (argv, envp, apple) = ([c"prog", c"-x"], [c"A=1", c"LONGER=value"], [c"ptr_munge=0x1", c"th_port=0x2"]);
        // SAFETY: the array above.
        let sp = unsafe { layout_stack_args(lo, hi, 0x1234, c"executable_path=/bin/p", &argv, &envp, &apple) }.unwrap();
        assert_eq!(sp % 16, 0);
        // SAFETY: written by the call, inside the array.
        let word = |i: u64| unsafe { *((sp + i * 8) as *const u64) };
        let string = |i: u64| unsafe { CStr::from_ptr(word(i) as *const c_char) };
        assert_eq!([word(0), word(1), word(4), word(7), word(11)], [0x1234, 2, 0, 0, 0]);
        assert_eq!([string(2), string(3)], argv);
        assert_eq!([string(5), string(6)], envp);
        assert_eq!([string(8), string(9), string(10)], [c"executable_path=/bin/p", apple[0], apple[1]]);
        // Ascending: the path, argv, envp, apple[], each next to the one before but for the groups' alignment.
        let order = [8, 2, 3, 5, 6, 9, 10].map(word);
        assert!(order.is_sorted());
        assert_eq!((word(3) - word(2), word(5) - word(3), word(6) - word(5)), (5, 3, 4));
        assert_eq!((word(8) % 8, word(2) % 8, word(9) % 8), (0, 0, 0));
        assert!(word(10) + 12 <= hi - 16);
        assert_eq!(stack[63], 0);
        // SAFETY: refused before anything is written.
        assert_eq!(unsafe { layout_stack_args(hi - 64, hi, 0, c"executable_path=/bin/p", &argv, &envp, &apple) }, None);
    }

    #[test]
    fn compositor_restore_matches_only_the_layouts_patched_by_fwprep() {
        let known = 0x78b55cff20f43a3981afb6530b7e9789_u128.to_be_bytes();
        let unknown = [0x99; 16];
        assert!(needs_compositor_restore(known, c"iPhone18,2", c"24B156"));
        assert!(!needs_compositor_restore(unknown, c"iPhone18,2", c"24B156"));
        assert!(!needs_compositor_restore(unknown, c"iPhone18,2", c"99Z123"));
        for legacy in [c"iPhone14,7", c"iPad14,1"] {
            assert!(needs_compositor_restore(unknown, legacy, c"24B156"));
            assert!(!needs_compositor_restore(unknown, legacy, c"99Z123"));
        }
    }

    #[test]
    fn executable_uuid_respects_command_bounds_and_byte_order() {
        let mut image = Image::default();
        let mut cmds = [0u8; 32];
        cmds[..4].copy_from_slice(&0x1bu32.to_le_bytes());
        cmds[8..24].copy_from_slice(b"0123456789abcdef");
        for size in [8u32, 16, 32, 24] {
            cmds[4..8].copy_from_slice(&size.to_le_bytes());
            let mut cmd = 0;
            let len = macho::command_at(&cmds, cmds.len() as u32, 0, &mut cmd);
            image.read_metadata(cmd, &cmds[..len as usize]);
            assert_eq!(image.uuid, if size == 24 { *b"0123456789abcdef" } else { [0; 16] });
        }
        let mut next = Image::default();
        next.read_metadata(0x32, &[0; 24]);
        assert_eq!(next.uuid, [0; 16]);
    }

    #[test]
    fn cache_file_filter() {
        assert!(is_cache_file(b"dyld_shared_cache_arm64e"));
        assert!(is_cache_file(b"dyld_shared_cache_arm64e.01"));
        assert!(is_cache_file(b"dyld_shared_cache_arm64e.01.dylddata"));
        assert!(!is_cache_file(b"dyld_shared_cache_arm64e.atlas"));
        assert!(!is_cache_file(b"dyld_shared_cache_arm64e.symbols"));
        assert!(!is_cache_file(b"dyld_shared_cache_arm64e.map"));
        assert!(!is_cache_file(b"dyld_shared_cache_arm64e.json"));
        assert!(!is_cache_file(b"other_file"));
    }

    #[test]
    fn branch_and_svc_helpers() {
        let mut insn = 0u32;
        assert!(encode_b(0x180000000, 0x180000010, &mut insn));
        assert_eq!(insn, 0x14000004);
        assert!(encode_b(0x180000010, 0x180000000, &mut insn));
        assert_eq!(insn, 0x17FFFFFC);
        assert!(!encode_b(0x180000000, 0x180000002, &mut insn));
        assert!(!encode_b(0x180000000, 0x188000000, &mut insn));
        assert!(is_safe_svc_next(0xD65F03C0));
        assert!(is_safe_svc_next(0xD65F0FFF));
        assert!(is_safe_svc_next(0xD65F0BFF));
        assert!(is_safe_svc_next(0x54000043));
        assert!(is_safe_svc_next(0x54000042));
        assert!(!is_safe_svc_next(0xD503201F));
    }

    #[test]
    fn rewrite_tpidr_instructions() {
        let mut code = [
            0xD53BD060u32 | 8, // mrs x8, tpidrro_el0 -> mov x8, x18
            0xD53BD040u32 | 9, // mrs x9, tpidr_el0   -> mov x9, xzr
            0xD503201Fu32,     // nop
        ];
        rewrite_tpidrro(code.as_mut_ptr() as u64, core::mem::size_of_val(&code) as u64);
        assert_eq!(code[0], 0xAA1203E0 | 8);
        assert_eq!(code[1], 0xAA1F03E0 | 9);
        assert_eq!(code[2], 0xD503201F);
    }

    #[test]
    fn known_files_roundtrip() {
        unsafe { *g_nknown.get() = 0 };
        register_file(0x1_0000_0001, 42, c"/usr/lib/dyld");
        assert_eq!(known_path(0x0000_0001, 42), Some(c"/usr/lib/dyld"));
        assert_eq!(known_path(0x0000_0001, 43), None);
    }

    #[test]
    fn on_demand_pacga_stub_preparation_and_range_limits() {
        let region =
            pacga::Region { lo: 0x1_8400_0000, hi: 0x1_8408_0000, used: AtomicU64::new(pacga::ROUTINE_BYTES as u64) };
        let site = 0x1_8000_1000u64;
        let pacga_insn = 0x9ac2_3020u32; // pacga x0, x1, x2
        let (used, at, stub, bytes, branch) = prepare_pacga_stub(&region, site, pacga_insn).unwrap();
        assert_eq!(used, pacga::ROUTINE_BYTES as u64);
        assert_eq!(at, region.lo + pacga::ROUTINE_BYTES as u64);
        assert_eq!(branch, pacga::branch_to(site, at).unwrap());
        assert_eq!(pacga::decode_b(site, branch), Some(at));
        assert_eq!(
            &stub[..bytes / 4],
            &pacga::emit_stub(at, region.lo + pacga::ROUTINE_ENTRY as u64, site, pacga_insn).unwrap()[..]
        );

        // Out of ±128 MiB branch range must return None.
        assert!(prepare_pacga_stub(&region, region.lo + (1u64 << 28), pacga_insn).is_none());

        // Pool without enough room for a stub must return None.
        let full = pacga::Region {
            lo: region.lo,
            hi: region.lo + pacga::ROUTINE_BYTES as u64 + 16,
            used: AtomicU64::new(pacga::ROUTINE_BYTES as u64),
        };
        assert!(prepare_pacga_stub(&full, site, pacga_insn).is_none());
    }

    #[test]
    fn on_demand_patch_pacga_and_is_pacga_branch() {
        // Allocate two adjacent guest pages inside the guest range: one as an executable code
        // page and one as a reserved PACGA stub pool within ±128 MiB of it.
        let code_page = vm::test_guest_page();
        let pool_page = vm::test_guest_page();
        let pacga_insn = 0x9ac2_3020u32; // pacga x0, x1, x2
        let udf_insn = pacga::udf_of(0x9ad1_33fe); // SoftPacga UDF for pacga x30, x31, x17
        let site0 = code_page + 0x10;
        let site1 = code_page + 0x20;
        let site_cc = code_page + 0x100;
        // SAFETY: `code_page` and `pool_page` are freshly mapped RW guest pages from `vm::test_guest_page`.
        unsafe {
            *(site0 as *mut u32) = pacga_insn;
            *(site1 as *mut u32) = udf_insn;
            *(site_cc as *mut u32) = pacga_insn;
            let mut routine = [0u8; pacga::ROUTINE_BYTES];
            let rlen = pacga::emit_routine_into(&mut routine, crate::isa_compat::generic_key_address());
            ptr::copy_nonoverlapping(routine.as_ptr(), pool_page as *mut u8, rlen);
            assert_eq!(
                libc::mprotect(code_page as *mut c_void, vm::kPage as usize, libc::PROT_READ | libc::PROT_EXEC),
                0
            );
            assert_eq!(
                libc::mprotect(pool_page as *mut c_void, vm::kPage as usize, libc::PROT_READ | libc::PROT_EXEC),
                0
            );
            (&mut *g_exec_maps.get())[0] = vm::Range { lo: code_page, hi: code_page + vm::kPage };
            let r = &mut (&mut *g_pacga_regions.get())[0];
            r.lo = pool_page;
            r.hi = pool_page + vm::kPage;
            r.used.store(pacga::ROUTINE_BYTES as u64, Ordering::Release);
        }
        g_nexec_maps.store(1, Ordering::Release);
        g_npacga_regions.store(1, Ordering::Release);
        g_cache_pacga_regions.store(1, Ordering::Release);
        g_corecrypto_lo.store(site_cc, Ordering::Relaxed);
        g_corecrypto_hi.store(site_cc + 0x100, Ordering::Relaxed);
        g_pacga_lock.store(false, Ordering::Relaxed);

        let owner = PacgaLockGuard::try_lock().unwrap();
        assert!(PacgaLockGuard::try_lock().is_none());
        assert!(PacgaLockGuard::try_lock().is_none(), "failed contender must not release the owner's lock");
        drop(owner);

        // Before patching, the original instructions are not stub branches.
        assert!(!is_pacga_branch(site0, pacga_insn));
        assert!(!is_pacga_branch(site1, udf_insn));

        // Patch a raw PACGA site on demand and verify `is_pacga_branch` recognizes the installed `B`.
        assert!(patch_pacga(site0, pacga_insn));
        let patched0 = unsafe { *(site0 as *const u32) };
        let expected_stub0 = pool_page + pacga::ROUTINE_BYTES as u64;
        assert_eq!(pacga::decode_b(site0, patched0), Some(expected_stub0));
        assert!(is_pacga_branch(site0, patched0));
        // A racing thread trying to patch the already-patched site with the old insn is a safe no-op.
        assert!(!patch_pacga(site0, pacga_insn));

        // Patch a SoftPacga UDF site on demand as well.
        assert!(patch_pacga(site1, udf_insn));
        let patched1 = unsafe { *(site1 as *const u32) };
        let stub1 = pacga::decode_b(site1, patched1).unwrap();
        assert!(stub1 > expected_stub0 && stub1 < pool_page + vm::kPage);
        assert!(is_pacga_branch(site1, patched1));

        // CoreCrypto sites are never patched and never treated as stub branches.
        assert!(!patch_pacga(site_cc, pacga_insn));
        assert_eq!(unsafe { *(site_cc as *const u32) }, pacga_insn);
        assert!(!is_pacga_branch(site_cc, pacga::branch_to(site_cc, expected_stub0).unwrap()));

        // Standalone region count is dropped by `forget_standalone_pacga`, keeping shared-cache pools.
        g_npacga_regions.store(2, Ordering::Release);
        forget_standalone_pacga();
        assert_eq!(g_npacga_regions.load(Ordering::Acquire), 1);

        // Restore globals cleanly.
        g_npacga_regions.store(0, Ordering::Release);
        g_cache_pacga_regions.store(0, Ordering::Release);
        g_nexec_maps.store(0, Ordering::Release);
        g_corecrypto_lo.store(0, Ordering::Relaxed);
        g_corecrypto_hi.store(0, Ordering::Relaxed);
    }
}
