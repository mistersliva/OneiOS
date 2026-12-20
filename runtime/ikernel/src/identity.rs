// SPDX-License-Identifier: GPL-3.0-or-later
//! Port of kernel/identity.cpp and kernel/identity.h from iDroid commit 2340844.

use core::ffi::{c_char, CStr};
use core::sync::atomic::{AtomicU32, Ordering};
use std::sync::Once;

use crate::global::{cbuf, copy_cstr, Global};
use crate::path;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Identity {
    pub machine: [u8; 32],     // hw.machine, hw.product
    pub board: [u8; 32],       // hw.model, hw.target
    pub target_type: [u8; 32], // hw.targettype
    pub hostname: [u8; 32],
    pub os_build: [u8; 32],   // kern.osversion
    pub os_version: [u8; 32], // kern.osproductversion
    pub kern_version: [u8; 192],
    pub panel_width: u32,
    pub panel_height: u32,
    pub panel_ppi: u32,
}

const _: () = assert!(core::mem::size_of::<Identity>() == 396);
const _: () = assert!(core::mem::offset_of!(Identity, panel_width) == 384);

const fn c_array<const N: usize>(text: &[u8]) -> [u8; N] {
    let mut result = [0; N];
    let mut i = 0;
    while i < text.len() {
        result[i] = text[i];
        i += 1;
    }
    result
}

impl Identity {
    pub const fn new() -> Self {
        Self {
            machine: c_array(b"iPhone14,7"),
            board: c_array(b"D27AP"),
            target_type: c_array(b"D27"),
            hostname: c_array(b"iPhone"),
            os_build: c_array(b"24B156"),
            os_version: c_array(b"27.2.1"),
            kern_version: c_array(
                b"Darwin Kernel Version 27.2.0: Tue Oct 13 21:26:30 PDT 2026; root:xnu-13432.42.3~28/RELEASE_ARM64_T8110",
            ),
            panel_width: 1170,
            panel_height: 2532,
            panel_ppi: 460,
        }
    }

    pub fn machine(&self) -> &CStr {
        cbuf(&self.machine)
    }

    pub fn board(&self) -> &CStr {
        cbuf(&self.board)
    }

    pub fn target_type(&self) -> &CStr {
        cbuf(&self.target_type)
    }

    pub fn hostname(&self) -> &CStr {
        cbuf(&self.hostname)
    }

    pub fn os_build(&self) -> &CStr {
        cbuf(&self.os_build)
    }

    pub fn os_version(&self) -> &CStr {
        cbuf(&self.os_version)
    }

    pub fn kern_version(&self) -> &CStr {
        cbuf(&self.kern_version)
    }
}

static IDENTITY: Global<Identity> = Global::new(Identity::new());
static LOADED: Once = Once::new();
static SCALE: AtomicU32 = AtomicU32::new(3);

fn set(dst: &mut [u8], value: &CStr) {
    copy_cstr(dst, value.to_bytes());
}

fn apply(id: &mut Identity, key: &[u8], value: &CStr) {
    if value.is_empty() {
        return;
    }
    match key {
        b"machine" => set(&mut id.machine, value),
        b"board" => set(&mut id.board, value),
        b"target_type" => set(&mut id.target_type, value),
        b"hostname" => set(&mut id.hostname, value),
        b"os_build" => set(&mut id.os_build, value),
        b"os_version" => set(&mut id.os_version, value),
        b"kern_version" => set(&mut id.kern_version, value),
        // SAFETY: value is a NUL-terminated C string.
        b"panel_width" => id.panel_width = unsafe { libc::atoi(value.as_ptr()) } as u32,
        b"panel_height" => id.panel_height = unsafe { libc::atoi(value.as_ptr()) } as u32,
        b"panel_ppi" => id.panel_ppi = unsafe { libc::atoi(value.as_ptr()) } as u32,
        _ => {}
    }
}

/// Reads once per process from the root set at startup.
pub fn get() -> &'static Identity {
    LOADED.call_once(|| {
        // SAFETY: the first load completes before get returns a shared reference.
        let id = unsafe { &mut *IDENTITY.get() };
        let mut host_path = [0; path::kMax];
        if path::resolve(c"/System/Library/Caches/idroid/identity", true, &mut host_path, None, None) != 0 {
            return;
        }

        // SAFETY: resolve supplies the terminated path and read stays inside the buffer.
        let fd = unsafe { libc::open(host_path.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if fd < 0 {
            return;
        }
        let mut buf = [0u8; 2048];
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len() - 1) };
        unsafe { libc::close(fd) };
        if n <= 0 {
            return;
        }

        let mut line = buf.as_mut_ptr().cast::<c_char>();
        // SAFETY: read leaves a trailing NUL. Each strchr and CStr stays in the buffer.
        unsafe {
            while !line.is_null() && *line != 0 {
                let next = libc::strchr(line, b'\n' as libc::c_int);
                if !next.is_null() {
                    *next = 0;
                }
                let eq = libc::strchr(line, b'=' as libc::c_int);
                if !eq.is_null() {
                    *eq = 0;
                    apply(id, CStr::from_ptr(line).to_bytes(), CStr::from_ptr(eq.add(1)));
                }
                line = if next.is_null() { next } else { next.add(1) };
            }
        }

        if id.panel_width == 0 || id.panel_height == 0 || id.panel_ppi == 0 {
            let phone = Identity::new();
            id.panel_width = phone.panel_width;
            id.panel_height = phone.panel_height;
            id.panel_ppi = phone.panel_ppi;
        }
    });
    // SAFETY: loading completed, and configure_display requires exclusive startup access.
    unsafe { &*IDENTITY.get() }
}

pub fn display_scale() -> u32 {
    SCALE.load(Ordering::Relaxed)
}

// iDroid PhoneDisplay and kernel/identity.cpp: canonical even-point heights
// from the stock iPhone aspect ratio to 21:9, including exact panel fits.
fn phone_mode(spec: &CStr) -> Option<(u32, u32, u32)> {
    let text = spec.to_str().ok()?;
    let (size, scale) = text.split_once('@')?;
    let scale = match scale {
        "2" => 2,
        "3" => 3,
        _ => return None,
    };
    let (width, height) = size.split_once('x')?;
    let dimension = |s: &str| {
        if s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<u32>().ok()
    };
    let w = dimension(width)?;
    let h = dimension(height)?;
    let points = w / scale;
    if !matches!(points, 320 | 346 | 360 | 390 | 406 | 460 | 520) || w != points * scale {
        return None;
    }
    let min = 2 * ((points * 422 + 195) / 390) * scale;
    let max = 2 * ((points * 7 + 3) / 6) * scale;
    ((min..=max).contains(&h) && h % (2 * scale) == 0).then_some((w, h, scale))
}

#[test]
fn idroid_phone_layouts_use_even_points_and_native_fit() {
    assert_eq!(phone_mode(c"720x1560@2"), Some((720, 1560, 2)));
    assert_eq!(phone_mode(c"1080x2340@3"), Some((1080, 2340, 3)));
    assert_eq!(phone_mode(c"812x1760@2"), Some((812, 1760, 2)));
    assert_eq!(phone_mode(c"1170x2532@3"), Some((1170, 2532, 3)));
    assert!(phone_mode(c"720x1680@2").is_some());
    for bad in
        [c"720x1560@3", c"720x1562@2", c"720x1684@2", c"720x1552@2", c"0720x1560@2", c"720x1560@2x", c"720x1560@0"]
    {
        assert_eq!(phone_mode(bad), None);
    }
}

/// Applies one of the app's phone display layouts for this boot.
///
/// # Safety
/// Call during startup with no live references from get and no concurrent identity access.
pub unsafe fn configure_display(spec: &CStr) -> bool {
    if !phone() {
        return false;
    }
    let Some((w, h, scale)) = phone_mode(spec) else { return false };
    // SAFETY: the caller guarantees exclusive access.
    let id = unsafe { &mut *IDENTITY.get() };
    id.panel_width = w;
    id.panel_height = h;
    id.panel_ppi = (460 * w + 585) / 1170;
    SCALE.store(scale, Ordering::Relaxed);
    true
}

pub fn phone() -> bool {
    get().machine.starts_with(b"iPhone")
}

pub fn watch() -> bool {
    get().machine.starts_with(b"Watch")
}

pub fn mac() -> bool {
    get().machine.starts_with(b"Mac")
}

pub fn ios() -> bool {
    phone() || get().machine.starts_with(b"iPad")
}
