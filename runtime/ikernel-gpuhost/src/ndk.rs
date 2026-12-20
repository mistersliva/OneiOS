// SPDX-License-Identifier: GPL-3.0-or-later

//! Dynamic loader (`dlopen`) for Android's `libmediandk.so` (`AImageReader`, `AImage`) and `libnativewindow.so`
//! (`AHardwareBuffer`, `AHardwareBuffer_getNativeHandle`).

use std::ffi::{c_char, c_int, c_void, CStr};
use std::os::fd::RawFd;
use std::sync::OnceLock;

pub type MediaStatus = i32;

pub const AMEDIA_OK: MediaStatus = 0;
pub const AIMAGE_FORMAT_RGBA_8888: i32 = 0x1;
pub const AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM: u32 = 0x1;
pub const AHARDWAREBUFFER_FORMAT_R8G8B8X8_UNORM: u32 = 0x2;

pub const AHARDWAREBUFFER_USAGE_CPU_READ_OFTEN: u64 = 3;
pub const AHARDWAREBUFFER_USAGE_GPU_SAMPLED_IMAGE: u64 = 1 << 8;
pub const AHARDWAREBUFFER_USAGE_GPU_COLOR_OUTPUT: u64 = 1 << 9;
pub const AHARDWAREBUFFER_USAGE_COMPOSER_OVERLAY: u64 = 1 << 11;

/// Opaque Android `AImageReader`.
#[repr(C)]
pub struct AImageReader {
    _private: [u8; 0],
}

/// Opaque Android `AImage`.
#[repr(C)]
pub struct AImage {
    _private: [u8; 0],
}

/// Opaque Android `ANativeWindow`.
#[repr(C)]
pub struct ANativeWindow {
    _private: [u8; 0],
}

/// Opaque Android `AHardwareBuffer`.
#[repr(C)]
pub struct AHardwareBuffer {
    _private: [u8; 0],
}

/// `AHardwareBuffer_Desc` from `<android/hardware_buffer.h>`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AHardwareBufferDesc {
    pub width: u32,
    pub height: u32,
    pub layers: u32,
    pub format: u32,
    pub usage: u64,
    pub stride: u32,
    pub rfu0: u32,
    pub rfu1: u64,
}

/// `native_handle_t` from `<cutils/native_handle.h>`: `num_fds` file descriptors at `data[0..num_fds]`, then
/// `num_ints` ints.
#[repr(C)]
pub struct NativeHandle {
    pub version: c_int,
    pub num_fds: c_int,
    pub num_ints: c_int,
    pub data: [c_int; 0],
}

pub type AImageReaderImageCallback = unsafe extern "C" fn(context: *mut c_void, reader: *mut AImageReader);

/// `AImageReader_ImageListener` from `<media/NdkImageReader.h>`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AImageReaderImageListener {
    pub context: *mut c_void,
    pub on_image_available: Option<AImageReaderImageCallback>,
}

pub type NewWithUsageFn = unsafe extern "C" fn(
    width: i32,
    height: i32,
    format: i32,
    usage: u64,
    max_images: i32,
    reader: *mut *mut AImageReader,
) -> MediaStatus;
pub type ReaderDeleteFn = unsafe extern "C" fn(reader: *mut AImageReader);
pub type ReaderGetWindowFn =
    unsafe extern "C" fn(reader: *mut AImageReader, window: *mut *mut ANativeWindow) -> MediaStatus;
pub type ReaderSetImageListenerFn =
    unsafe extern "C" fn(reader: *mut AImageReader, listener: *mut AImageReaderImageListener) -> MediaStatus;
pub type ReaderAcquireNextImageAsyncFn = unsafe extern "C" fn(
    reader: *mut AImageReader,
    image: *mut *mut AImage,
    acquire_fence_fd: *mut c_int,
) -> MediaStatus;
pub type ImageDeleteAsyncFn = unsafe extern "C" fn(image: *mut AImage, release_fence_fd: c_int);
pub type ImageGetHardwareBufferFn =
    unsafe extern "C" fn(image: *const AImage, buffer: *mut *mut AHardwareBuffer) -> MediaStatus;

pub type AhbDescribeFn = unsafe extern "C" fn(buffer: *const AHardwareBuffer, out_desc: *mut AHardwareBufferDesc);
pub type AhbGetIdFn = unsafe extern "C" fn(buffer: *const AHardwareBuffer, out_id: *mut u64) -> c_int;
pub type AhbSendHandleFn = unsafe extern "C" fn(buffer: *const AHardwareBuffer, socket_fd: c_int) -> c_int;
pub type AhbGetNativeHandleFn = unsafe extern "C" fn(buffer: *const AHardwareBuffer) -> *const NativeHandle;
pub type AhbAllocateFn =
    unsafe extern "C" fn(desc: *const AHardwareBufferDesc, out_buffer: *mut *mut AHardwareBuffer) -> c_int;
pub type AhbReleaseFn = unsafe extern "C" fn(buffer: *mut AHardwareBuffer);
pub type AhbToAnwbFn = unsafe extern "C" fn(buffer: *mut AHardwareBuffer) -> *mut c_void;

/// Optional `libmediandk.so` symbols (`AImageReader`, `AImage`), only required for `--display RELAY` or the
/// `AImageReader` fallback when direct gralloc `ScanoutWindow` cannot be used.
pub struct ImageReaderApi {
    pub image_reader_new_with_usage: NewWithUsageFn,
    pub image_reader_delete: ReaderDeleteFn,
    pub image_reader_get_window: ReaderGetWindowFn,
    pub image_reader_set_image_listener: ReaderSetImageListenerFn,
    pub image_reader_acquire_next_image_async: ReaderAcquireNextImageAsyncFn,
    pub image_delete_async: ImageDeleteAsyncFn,
    pub image_get_hardware_buffer: ImageGetHardwareBufferFn,
}

/// Resolved NDK display/buffer symbols from `libnativewindow.so` (required) and `libmediandk.so` (optional).
pub struct Ndk {
    /// `AImageReader_*` / `AImage_*` symbols from `libmediandk.so`, or the reason they could not be loaded.
    /// Stripped Treble GSIs without `libmediandk.so` still succeed in [`get()`] so zero-copy `ScanoutWindow` works.
    pub image_reader: Result<ImageReaderApi, String>,
    pub ahb_describe: AhbDescribeFn,
    pub ahb_get_id: AhbGetIdFn,
    pub ahb_send_handle_to_unix_socket: AhbSendHandleFn,
    /// Platform/VNDK symbol in `libnativewindow.so`, used by `--scanout` to extract the buffer's dma-buf fd.
    pub ahb_get_native_handle: Option<AhbGetNativeHandleFn>,
    /// Direct gralloc allocation (`libnativewindow.so`), used by `--scanout` without `libgui.so` / SurfaceFlinger.
    pub ahb_allocate: Option<AhbAllocateFn>,
    pub ahb_release: Option<AhbReleaseFn>,
    /// Converts `AHardwareBuffer*` to its underlying `ANativeWindowBuffer*` (`libnativewindow.so`).
    pub ahb_to_anwb: Option<AhbToAnwbFn>,
}

impl Ndk {
    /// Returns the resolved `AImageReader` symbol table, or an error string if `libmediandk.so` was unavailable.
    pub fn image_reader(&self) -> Result<&ImageReaderApi, &str> {
        self.image_reader.as_ref().map_err(|s| s.as_str())
    }
}

static NDK: OnceLock<Result<Ndk, String>> = OnceLock::new();

fn dlerror_string() -> String {
    unsafe {
        let p = libc::dlerror();
        if p.is_null() {
            "unknown dlerror".to_string()
        } else {
            CStr::from_ptr(p).to_string_lossy().into_owned()
        }
    }
}

unsafe fn dlsym_any(libs: &[*mut c_void], name: &CStr) -> *mut c_void {
    for &lib in libs {
        if lib.is_null() {
            continue;
        }
        let p = libc::dlsym(lib, name.as_ptr() as *const c_char);
        if !p.is_null() {
            return p;
        }
    }
    std::ptr::null_mut()
}

unsafe fn resolve_table(
    media_err: Option<String>,
    mut lookup_media: impl FnMut(&CStr) -> *mut c_void,
    mut lookup_ahb: impl FnMut(&CStr) -> *mut c_void,
) -> Result<Ndk, String> {
    macro_rules! req_ahb {
        ($name:expr, $t:ty) => {{
            let p = lookup_ahb($name);
            if p.is_null() {
                return Err(format!("missing NDK symbol {}", $name.to_string_lossy()));
            }
            std::mem::transmute::<*mut c_void, $t>(p)
        }};
    }
    macro_rules! opt_ahb {
        ($name:expr, $t:ty) => {{
            let p = lookup_ahb($name);
            if p.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut c_void, $t>(p))
            }
        }};
    }

    let image_reader = match media_err {
        Some(err) => Err(err),
        None => (|| -> Result<ImageReaderApi, String> {
            macro_rules! req_media {
                ($name:expr, $t:ty) => {{
                    let p = lookup_media($name);
                    if p.is_null() {
                        return Err(format!("missing NDK symbol {}", $name.to_string_lossy()));
                    }
                    std::mem::transmute::<*mut c_void, $t>(p)
                }};
            }
            Ok(ImageReaderApi {
                image_reader_new_with_usage: req_media!(c"AImageReader_newWithUsage", NewWithUsageFn),
                image_reader_delete: req_media!(c"AImageReader_delete", ReaderDeleteFn),
                image_reader_get_window: req_media!(c"AImageReader_getWindow", ReaderGetWindowFn),
                image_reader_set_image_listener: req_media!(c"AImageReader_setImageListener", ReaderSetImageListenerFn),
                image_reader_acquire_next_image_async: req_media!(
                    c"AImageReader_acquireNextImageAsync",
                    ReaderAcquireNextImageAsyncFn
                ),
                image_delete_async: req_media!(c"AImage_deleteAsync", ImageDeleteAsyncFn),
                image_get_hardware_buffer: req_media!(c"AImage_getHardwareBuffer", ImageGetHardwareBufferFn),
            })
        })(),
    };

    Ok(Ndk {
        image_reader,
        ahb_describe: req_ahb!(c"AHardwareBuffer_describe", AhbDescribeFn),
        ahb_get_id: req_ahb!(c"AHardwareBuffer_getId", AhbGetIdFn),
        ahb_send_handle_to_unix_socket: req_ahb!(c"AHardwareBuffer_sendHandleToUnixSocket", AhbSendHandleFn),
        ahb_get_native_handle: opt_ahb!(c"AHardwareBuffer_getNativeHandle", AhbGetNativeHandleFn),
        ahb_allocate: opt_ahb!(c"AHardwareBuffer_allocate", AhbAllocateFn),
        ahb_release: opt_ahb!(c"AHardwareBuffer_release", AhbReleaseFn),
        ahb_to_anwb: opt_ahb!(c"_ZN7android38AHardwareBuffer_to_ANativeWindowBufferEP15AHardwareBuffer", AhbToAnwbFn),
    })
}

fn load_table() -> Result<Ndk, String> {
    unsafe {
        let nativewindow = libc::dlopen(c"libnativewindow.so".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        let android = libc::dlopen(c"libandroid.so".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        if nativewindow.is_null() && android.is_null() {
            return Err(format!("cannot open libnativewindow.so or libandroid.so: {}", dlerror_string()));
        }
        let ahb_libs = [nativewindow, android];
        let media = libc::dlopen(c"libmediandk.so".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        let media_err = media.is_null().then(|| format!("cannot open libmediandk.so: {}", dlerror_string()));
        resolve_table(media_err, |name| dlsym_any(&[media], name), |name| dlsym_any(&ahb_libs, name))
    }
}

/// Loads `libmediandk.so` and `libnativewindow.so` once and returns their resolved symbols.
pub fn get() -> Result<&'static Ndk, &'static str> {
    NDK.get_or_init(load_table).as_ref().map_err(|s| s.as_str())
}

/// Extracts the buffer's first file descriptor (the gralloc dma-buf) from a `native_handle_t`.
///
/// # Safety
/// `handle` must be null or point to a valid `native_handle_t` with at least `num_fds` ints in `data`.
pub unsafe fn native_handle_dmabuf(handle: *const NativeHandle) -> Option<RawFd> {
    if handle.is_null() {
        return None;
    }
    if (*handle).num_fds < 1 {
        return None;
    }
    let fd = (*handle).data.as_ptr().read();
    (fd >= 0).then_some(fd)
}

/// Inspects a Qualcomm gralloc `private_handle_t` (`magic == 'gmsm'`) for `PRIV_FLAGS_UBWC_ALIGNED` (bit 27).
/// Matches Mesa `u_gralloc_fallback.c` so KMS gets the same UBWC/linear modifier that Turnip rendered with.
/// Returns `None` if the handle is null or not a Qualcomm `gmsm` private handle.
///
/// # Safety
/// `handle` must be null or point to a valid `native_handle_t` with at least `num_fds + num_ints` ints in `data`.
pub unsafe fn native_handle_qcom_ubwc(handle: *const NativeHandle) -> Option<bool> {
    const QCOM_GRALLOC_MAGIC: u32 = 0x676d_736d; // "gmsm"
    const PRIV_FLAGS_UBWC_ALIGNED: u32 = 0x0800_0000;
    if handle.is_null() {
        return None;
    }
    let num_fds = (*handle).num_fds;
    let num_ints = (*handle).num_ints;
    if num_fds < 0 || num_ints < 2 {
        return None;
    }
    let ints = (*handle).data.as_ptr().add(num_fds as usize);
    let magic = ints.read() as u32;
    if magic != QCOM_GRALLOC_MAGIC {
        return None;
    }
    let flags = ints.add(1).read() as u32;
    Some((flags & PRIV_FLAGS_UBWC_ALIGNED) != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn ahb_desc_layout() {
        assert_eq!(size_of::<AHardwareBufferDesc>(), 40);
        assert_eq!(offset_of!(AHardwareBufferDesc, width), 0);
        assert_eq!(offset_of!(AHardwareBufferDesc, height), 4);
        assert_eq!(offset_of!(AHardwareBufferDesc, layers), 8);
        assert_eq!(offset_of!(AHardwareBufferDesc, format), 12);
        assert_eq!(offset_of!(AHardwareBufferDesc, usage), 16);
        assert_eq!(offset_of!(AHardwareBufferDesc, stride), 24);
        assert_eq!(offset_of!(AHardwareBufferDesc, rfu0), 28);
        assert_eq!(offset_of!(AHardwareBufferDesc, rfu1), 32);
    }

    #[test]
    fn native_handle_extracts_first_fd() {
        #[repr(C)]
        struct FakeHandle {
            hdr: NativeHandle,
            fds: [c_int; 2],
        }
        let h = FakeHandle { hdr: NativeHandle { version: 12, num_fds: 2, num_ints: 0, data: [] }, fds: [17, 19] };
        let empty = FakeHandle { hdr: NativeHandle { version: 12, num_fds: 0, num_ints: 0, data: [] }, fds: [17, 19] };
        let bad = FakeHandle { hdr: NativeHandle { version: 12, num_fds: 1, num_ints: 0, data: [] }, fds: [-1, 19] };
        unsafe {
            assert_eq!(native_handle_dmabuf(std::ptr::null()), None);
            assert_eq!(native_handle_dmabuf(&h.hdr), Some(17));
            assert_eq!(native_handle_dmabuf(&empty.hdr), None);
            assert_eq!(native_handle_dmabuf(&bad.hdr), None);
        }
    }

    #[test]
    fn native_handle_detects_qcom_ubwc_flag() {
        #[repr(C)]
        struct FakeQcomHandle {
            hdr: NativeHandle,
            data: [c_int; 4],
        }
        const GMSM: c_int = 0x676d_736d_u32 as c_int;
        const UBWC: c_int = 0x0800_0000_u32 as c_int;
        let ubwc = FakeQcomHandle {
            hdr: NativeHandle { version: 12, num_fds: 2, num_ints: 2, data: [] },
            data: [17, 19, GMSM, UBWC | 0x4],
        };
        let linear = FakeQcomHandle {
            hdr: NativeHandle { version: 12, num_fds: 2, num_ints: 2, data: [] },
            data: [17, 19, GMSM, 0x4],
        };
        let other = FakeQcomHandle {
            hdr: NativeHandle { version: 12, num_fds: 1, num_ints: 2, data: [] },
            data: [17, 0x1234_5678, UBWC, 0],
        };
        let short = FakeQcomHandle {
            hdr: NativeHandle { version: 12, num_fds: 2, num_ints: 1, data: [] },
            data: [17, 19, GMSM, UBWC],
        };
        unsafe {
            assert_eq!(native_handle_qcom_ubwc(std::ptr::null()), None);
            assert_eq!(native_handle_qcom_ubwc(&ubwc.hdr), Some(true));
            assert_eq!(native_handle_qcom_ubwc(&linear.hdr), Some(false));
            assert_eq!(native_handle_qcom_ubwc(&other.hdr), None);
            assert_eq!(native_handle_qcom_ubwc(&short.hdr), None);
        }
    }

    #[test]
    fn libmediandk_is_optional_when_libnativewindow_loads() {
        extern "C" fn stub() {}
        let ptr = stub as *const () as *mut c_void;

        // Stripped Treble GSI without libmediandk.so: table still loads for ScanoutWindow,
        // and only image_reader() reports the missing library error.
        let ndk = unsafe {
            resolve_table(Some("cannot open libmediandk.so: missing".to_owned()), |_| std::ptr::null_mut(), |_| ptr)
        }
        .expect("Ndk should load without libmediandk.so when AHardwareBuffer symbols exist");
        assert!(ndk.ahb_allocate.is_some() && ndk.ahb_release.is_some() && ndk.ahb_get_native_handle.is_some());
        let err = ndk.image_reader().err().expect("image_reader() must report missing libmediandk.so");
        assert!(err.contains("libmediandk.so"), "{err}");

        // Partial libmediandk.so missing one AImageReader symbol also leaves ScanoutWindow working.
        let partial = unsafe {
            resolve_table(None, |name| if name == c"AImage_deleteAsync" { std::ptr::null_mut() } else { ptr }, |_| ptr)
        }
        .expect("Ndk should still load when only an AImageReader symbol is missing");
        let err = partial.image_reader().err().expect("missing symbol must fail image_reader()");
        assert!(err.contains("AImage_deleteAsync"), "{err}");

        // Full symbols populate image_reader().
        let full = unsafe { resolve_table(None, |_| ptr, |_| ptr) }.expect("full Ndk should load");
        assert!(full.image_reader().is_ok());

        // Missing required AHardwareBuffer symbol still fails table load.
        let bad = unsafe {
            resolve_table(
                None,
                |_| ptr,
                |name| if name == c"AHardwareBuffer_describe" { std::ptr::null_mut() } else { ptr },
            )
        };
        assert!(bad.is_err());
    }
}
