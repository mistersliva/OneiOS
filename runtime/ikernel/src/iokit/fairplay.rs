// SPDX-License-Identifier: GPL-3.0-or-later
//! Software `FairPlayIOKit` device-identity service for native `iKernel` iOS boots.
//!
//! Mirrors the pure software device-identity and Anisette (`adid`) provisioning selectors of
//! `OneiOSFairPlay.cpp` (`0..=5`, `7`, `8`, `21`, `22`, `23`, `26`, `100`) keyed to the guest's
//! persistent OneiOS device identity. Content-key and Apple hardware-DRM frames (such as
//! `fairplayd.H2`'s 552-byte obfuscated RPC on selector `21`) are never faked and return
//! `kIOReturnUnsupported` (`0xe00002c7`).

use core::ffi::{c_char, c_int, c_uint};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};
use sha2::{Digest, Sha256};

use super::{
    chain, conforms, kIOReturnBadArgument, kIOReturnNoSpace, kIOReturnUnsupported, program_name, set_prop, vstr, Node,
    PlatformIdentity, Reader, ReplySpec,
};
use crate::global::Global;
use crate::shm;

const CLASS: &[u8] = b"com_apple_driver_FairPlayIOKit";
const SHORT_CLASS: &[u8] = b"FairPlayIOKit";
const USER_CLIENT_CLASS: &[u8] = b"com_apple_driver_FairPlayIOKitUserClient";

const IDENTITY_MAGIC: u32 = 0x4f46_5031; // 'OFP1'
const IDENTITY_VERSION: u32 = 1;
const IDENTITY_SIZE: usize = 104;

const SCOPED_MAGIC: u32 = 0x4f46_5331; // 'OFS1'
const SCOPED_VERSION: u32 = 1;
const SCOPED_SIZE: usize = 140;
const SCOPED_MAX_MODE: u32 = 1;
const SCOPED_MAX_SCOPE: usize = 64;
const MAX_INPUT: usize = 552;

const HWINFO_MAGIC: u32 = 0x4f48_5731; // 'OHW1'
const HWINFO_SIZE: usize = 24;
const HWINFO_KIND_MIN: u32 = 1;
const HWINFO_KIND_MAX: u32 = 20;
const HWINFO_FLAGS_STORE_ROOTED: u32 = 1 << 0;
const HWINFO_FLAGS_SELF_TESTED: u32 = 1 << 1;

const ONEIOS_DEVICE_TYPE: u32 = 1;
const DEVICE_TYPE_CODE_SIZE: usize = 4;
const DEVICE_TYPE_WIRE_SIZE: usize = 16;
const DEVICE_TYPE_MODEL_CAP: usize = 32;
const STATUS_WORD_SIZE: usize = 4;
const MAX_LABEL: usize = 64;

const PROVISIONING_HEAD: usize = 32;
const PROVISIONING_TAIL: usize = 8;
const PROVISIONING_MIN_FRAME: usize = PROVISIONING_HEAD + PROVISIONING_TAIL;
const PROVISIONING_MAX_FRAME: usize = 144;

const SEL_KEY_SEED: u32 = 7;
const SEL_VERIFY_IDENTITY: u32 = 8;
const SEL_SCOPED_SIGN: u32 = 21;
const SEL_DEVICE_IDENTITY: u32 = 22;
const SEL_HW_INFO: u32 = 23;
const SEL_DEVICE_TYPE: u32 = 26;
const SEL_PROVISIONING: u32 = 100;

const MAX_LOW_SELECTOR: usize = 48;
const MAX_HIGH_LOGS: u32 = 16;
const FIXED_METHOD_BYTES: usize = 5 * 4 + 4 * 8;

const CONSTANT_ROOT: [u8; 32] = [
    0x6f, 0x6e, 0x65, 0x69, 0x6f, 0x73, 0x2d, 0x66, 0x61, 0x69, 0x72, 0x70, 0x6c, 0x61, 0x79, 0x2d, 0x73, 0x6f, 0x66,
    0x74, 0x77, 0x61, 0x72, 0x65, 0x2d, 0x72, 0x6f, 0x6f, 0x74, 0x2d, 0x76, 0x31,
];

#[derive(Clone, Copy)]
struct DeviceState {
    root: [u8; 32],
    identity_key: [u8; 32],
    device_id: [u8; 32],
    pub_key: [u8; 32],
    model: [u8; DEVICE_TYPE_MODEL_CAP],
    model_len: usize,
    store_keyed: bool,
    self_tested: bool,
}

impl Default for DeviceState {
    fn default() -> Self {
        Self {
            root: CONSTANT_ROOT,
            identity_key: [0; 32],
            device_id: [0; 32],
            pub_key: [0; 32],
            model: [0; DEVICE_TYPE_MODEL_CAP],
            model_len: 0,
            store_keyed: false,
            self_tested: false,
        }
    }
}

#[repr(C)]
struct FairPlayStats {
    opens: AtomicU32,
    refused_opens: AtomicU32,
    calls: AtomicU32,
    identity: AtomicU32,
    keys: AtomicU32,
    verifies: AtomicU32,
    types: AtomicU32,
    scoped: AtomicU32,
    hwinfo: AtomicU32,
    provisions: AtomicU32,
    high_logged: AtomicU32,
    low_logged: [AtomicU32; MAX_LOW_SELECTOR],
}

impl FairPlayStats {
    const fn new() -> Self {
        Self {
            opens: AtomicU32::new(0),
            refused_opens: AtomicU32::new(0),
            calls: AtomicU32::new(0),
            identity: AtomicU32::new(0),
            keys: AtomicU32::new(0),
            verifies: AtomicU32::new(0),
            types: AtomicU32::new(0),
            scoped: AtomicU32::new(0),
            hwinfo: AtomicU32::new(0),
            provisions: AtomicU32::new(0),
            high_logged: AtomicU32::new(0),
            low_logged: [const { AtomicU32::new(0) }; MAX_LOW_SELECTOR],
        }
    }
}

static STATE: Global<DeviceState> = Global::new(DeviceState {
    root: CONSTANT_ROOT,
    identity_key: [0; 32],
    device_id: [0; 32],
    pub_key: [0; 32],
    model: [0; DEVICE_TYPE_MODEL_CAP],
    model_len: 0,
    store_keyed: false,
    self_tested: false,
});
static READY: AtomicBool = AtomicBool::new(false);
static FALLBACK_STATS: FairPlayStats = FairPlayStats::new();
static SHARED_STATS: AtomicPtr<FairPlayStats> = AtomicPtr::new(core::ptr::null_mut());

fn stats() -> &'static FairPlayStats {
    // SAFETY: either null (uses static FALLBACK_STATS) or allocated once in shared memory before fork.
    unsafe { SHARED_STATS.load(Ordering::Acquire).as_ref() }.unwrap_or(&FALLBACK_STATS)
}

fn sha256_bytes(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256_bytes(&[key]);
        block[..32].copy_from_slice(&hashed);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }
    let inner = sha256_bytes(&[&ipad, data]);
    sha256_bytes(&[&opad, &inner])
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn derive_key(root: &[u8; 32], slot: u32, label: &[u8]) -> Option<[u8; 32]> {
    if label.len() > MAX_LABEL {
        return None;
    }
    let slot_le = slot.to_le_bytes();
    let len_le = (label.len() as u32).to_le_bytes();
    let mut msg = Vec::with_capacity(17 + 8 + label.len());
    msg.extend_from_slice(b"OneiOSFairPlay.v1");
    msg.extend_from_slice(&slot_le);
    msg.extend_from_slice(&len_le);
    msg.extend_from_slice(label);
    Some(hmac_sha256(root, &msg))
}

fn build_device_state(platform_id: Option<&PlatformIdentity>, model: &[u8]) -> DeviceState {
    let mut st = DeviceState::default();
    if let Some(id) = platform_id.filter(|i| !i.serial.is_empty() && !i.uuid.is_empty()) {
        let ecid_le = id.ecid.to_le_bytes();
        st.root =
            sha256_bytes(&[b"OneiOSFairPlayDeviceRoot", &id.serial, &[0], &id.uuid, &[0], &id.mlb, &[0], &ecid_le]);
        st.store_keyed = true;
    }
    st.identity_key = derive_key(&st.root, 0, b"device").expect("static label fits");
    st.device_id = sha256_bytes(&[b"device.id", &st.identity_key]);
    st.pub_key = sha256_bytes(&[b"device.pub", &st.identity_key]);
    let clean_len = model.iter().position(|&b| b == 0).unwrap_or(model.len()).min(DEVICE_TYPE_MODEL_CAP - 1);
    st.model[..clean_len].copy_from_slice(&model[..clean_len]);
    st.model_len = clean_len;
    st.self_tested = self_test(&st);
    st
}

fn sign_identity_blob(dev: &DeviceState) -> [u8; IDENTITY_SIZE] {
    let mut out = [0u8; IDENTITY_SIZE];
    out[0..4].copy_from_slice(&IDENTITY_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&IDENTITY_VERSION.to_le_bytes());
    out[8..40].copy_from_slice(&dev.device_id);
    out[40..72].copy_from_slice(&dev.pub_key);
    let sig = hmac_sha256(&dev.identity_key, &out[..72]);
    out[72..104].copy_from_slice(&sig);
    out
}

fn verify_identity_blob(dev: &DeviceState, bytes: &[u8]) -> bool {
    if bytes.len() != IDENTITY_SIZE {
        return false;
    }
    let magic = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    if magic != IDENTITY_MAGIC || version != IDENTITY_VERSION {
        return false;
    }
    let dev_id: &[u8; 32] = bytes[8..40].try_into().unwrap();
    if !ct_eq_32(dev_id, &dev.device_id) {
        return false;
    }
    let expect = hmac_sha256(&dev.identity_key, &bytes[..72]);
    let sig: &[u8; 32] = bytes[72..104].try_into().unwrap();
    ct_eq_32(&expect, sig)
}

fn sign_scoped_blob(dev: &DeviceState, mode: u32, label: &[u8], req: &[u8]) -> [u8; SCOPED_SIZE] {
    let mut out = [0u8; SCOPED_SIZE];
    out[0..4].copy_from_slice(&SCOPED_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&SCOPED_VERSION.to_le_bytes());
    out[8..12].copy_from_slice(&mode.to_le_bytes());
    out[12..44].copy_from_slice(&dev.device_id);
    let scope_hash = sha256_bytes(&[b"scope", label]);
    out[44..76].copy_from_slice(&scope_hash);
    if !req.is_empty() {
        let req_hash = sha256_bytes(&[req]);
        out[76..108].copy_from_slice(&req_hash);
    }
    let sig = hmac_sha256(&dev.identity_key, &out[..108]);
    out[108..140].copy_from_slice(&sig);
    out
}

fn verify_scoped_blob(dev: &DeviceState, bytes: &[u8]) -> bool {
    if bytes.len() != SCOPED_SIZE {
        return false;
    }
    let magic = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    let mode = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if magic != SCOPED_MAGIC || version != SCOPED_VERSION || mode > SCOPED_MAX_MODE {
        return false;
    }
    let dev_id: &[u8; 32] = bytes[12..44].try_into().unwrap();
    if !ct_eq_32(dev_id, &dev.device_id) {
        return false;
    }
    let expect = hmac_sha256(&dev.identity_key, &bytes[..108]);
    let sig: &[u8; 32] = bytes[108..140].try_into().unwrap();
    ct_eq_32(&expect, sig)
}

fn fill_hwinfo_kind(dev: &DeviceState, kind: u32) -> ([u8; HWINFO_SIZE], u64) {
    let st = stats();
    let mut flags = 0u32;
    let value: u64 = match kind {
        1 => {
            if dev.store_keyed {
                flags |= HWINFO_FLAGS_STORE_ROOTED;
            }
            if dev.self_tested {
                flags |= HWINFO_FLAGS_SELF_TESTED;
            }
            u64::from(ONEIOS_DEVICE_TYPE)
        }
        2 => u64::from(ONEIOS_DEVICE_TYPE),
        3 => (1 << 0) | (1 << 1),
        4 => MAX_LABEL as u64,
        5 => IDENTITY_SIZE as u64,
        6 => SCOPED_SIZE as u64,
        7 => (1 << 0) | (1 << 1),
        8 => {
            if dev.self_tested {
                3
            } else {
                0
            }
        }
        9 => u64::from(st.opens.load(Ordering::Relaxed)),
        10 => u64::from(st.calls.load(Ordering::Relaxed)),
        11 => u64::from(st.identity.load(Ordering::Relaxed)),
        12 => u64::from(st.keys.load(Ordering::Relaxed)),
        13 => u64::from(st.verifies.load(Ordering::Relaxed)),
        14 => u64::from(st.types.load(Ordering::Relaxed)),
        15 => u64::from(st.scoped.load(Ordering::Relaxed)),
        16 => u64::from(st.hwinfo.load(Ordering::Relaxed)),
        17 => u64::from(st.refused_opens.load(Ordering::Relaxed)),
        18 => u64::from(dev.model_len > 0),
        19 => u64::from(dev.store_keyed),
        _ => 0,
    };
    let mut out = [0u8; HWINFO_SIZE];
    out[0..4].copy_from_slice(&HWINFO_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&kind.to_le_bytes());
    out[8..16].copy_from_slice(&value.to_le_bytes());
    out[16..20].copy_from_slice(&flags.to_le_bytes());
    (out, value)
}

fn self_test(dev: &DeviceState) -> bool {
    const RFC4231_EXPECT: [u8; 32] = [
        0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b, 0x88, 0x1d,
        0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7,
    ];
    if !ct_eq_32(&hmac_sha256(&[0x0bu8; 20], b"Hi There"), &RFC4231_EXPECT) {
        return false;
    }
    let (Some(a1), Some(a2), Some(b_slot), Some(b_lbl)) = (
        derive_key(&dev.root, 2, b"alpha"),
        derive_key(&dev.root, 2, b"alpha"),
        derive_key(&dev.root, 3, b"alpha"),
        derive_key(&dev.root, 2, b"beta"),
    ) else {
        return false;
    };
    if !ct_eq_32(&a1, &a2) || ct_eq_32(&a1, &b_slot) || ct_eq_32(&a1, &b_lbl) {
        return false;
    }
    let blob = sign_identity_blob(dev);
    if !verify_identity_blob(dev, &blob) {
        return false;
    }
    let mut tampered = blob;
    tampered[40] ^= 1;
    if verify_identity_blob(dev, &tampered) {
        return false;
    }
    let mut other = *dev;
    other.identity_key[0] ^= 1;
    if verify_identity_blob(dev, &sign_identity_blob(&other)) {
        return false;
    }
    let sb = sign_scoped_blob(dev, 0, b"com.apple.oneios/sign", b"request-bytes");
    if !verify_scoped_blob(dev, &sb) {
        return false;
    }
    let mut sb_bad = sb;
    sb_bad[44] ^= 1;
    if verify_scoped_blob(dev, &sb_bad) {
        return false;
    }
    let mut sb_mode = sb;
    sb_mode[8..12].copy_from_slice(&2u32.to_le_bytes());
    if verify_scoped_blob(dev, &sb_mode) {
        return false;
    }
    if verify_scoped_blob(dev, &sign_scoped_blob(&other, 0, b"com.apple.oneios/sign", b"request-bytes")) {
        return false;
    }
    if !verify_scoped_blob(dev, &sign_scoped_blob(dev, 1, b"", b"")) {
        return false;
    }
    let sba = sign_scoped_blob(dev, 0, b"a", b"");
    let sbb = sign_scoped_blob(dev, 0, b"b", b"");
    if sba[44..76] == sbb[44..76] {
        return false;
    }
    for kind in HWINFO_KIND_MIN..=HWINFO_KIND_MAX {
        let (hw, val) = fill_hwinfo_kind(dev, kind);
        let magic = u32::from_le_bytes(hw[0..4].try_into().unwrap());
        let echoed = u32::from_le_bytes(hw[4..8].try_into().unwrap());
        let reserved = u32::from_le_bytes(hw[20..24].try_into().unwrap());
        if magic != HWINFO_MAGIC
            || echoed != kind
            || reserved != 0
            || (kind == 1 && val != u64::from(ONEIOS_DEVICE_TYPE))
        {
            return false;
        }
    }
    true
}

fn enabled_from_env() -> bool {
    std::env::var("ONEIOS_IKERNEL_FAIRPLAY").map(|v| v != "0").unwrap_or(true)
}

pub(super) fn handles(node: &Node) -> bool {
    node.cls == CLASS || conforms(node, CLASS) || conforms(node, SHORT_CLASS)
}

pub(super) fn init_shm() {
    SHARED_STATS.store(shm::make::<FairPlayStats>(1), Ordering::Release);
}

pub(super) fn publish(nodes: &mut Vec<Node>, platform_id: Option<&PlatformIdentity>, model: &[u8]) {
    if !enabled_from_env() {
        logf!("ikernel: oneios-fairplay: disabled (oneios-fairplay=0)");
        return;
    }
    if nodes.iter().any(handles) {
        return;
    }
    let Some(parent) = nodes.iter().position(|n| n.cls == b"IOResources") else { return };
    let Some(id) = nodes.iter().map(|n| n.id).max().and_then(|top| top.checked_add(1)) else { return };

    let state = build_device_state(platform_id, model);
    if !state.self_tested {
        logf!("ikernel: oneios-fairplay: self-test failed; refusing to publish FairPlayIOKit");
        return;
    }
    let store_keyed = state.store_keyed;
    let mut model_c = [0u8; DEVICE_TYPE_MODEL_CAP];
    model_c[..state.model_len].copy_from_slice(&state.model[..state.model_len]);
    // SAFETY: publish runs during single-threaded registry setup (or under REGISTRY_LOCK in tests).
    unsafe { *STATE.get() = state };
    READY.store(true, Ordering::Release);

    let mut node = Node {
        name: SHORT_CLASS.to_vec(),
        cls: CLASS.to_vec(),
        chain: chain(&[CLASS, SHORT_CLASS, b"IOService", b"IORegistryEntry", b"OSObject"]),
        id,
        planes: 1,
        parent: parent as c_int,
        ..Default::default()
    };
    set_prop(&mut node.props, b"IOClass", vstr(CLASS));
    set_prop(&mut node.props, b"CFBundleIdentifier", vstr(b"com.apple.driver.FairPlayIOKit"));
    set_prop(&mut node.props, b"IOProviderClass", vstr(b"IOResources"));
    set_prop(&mut node.props, b"IOUserClientClass", vstr(USER_CLIENT_CLASS));
    set_prop(&mut node.props, b"OneiOSFairPlayMode", vstr(b"software-device-identity"));
    let index = nodes.len() as c_int;
    nodes[parent].children.push(index);
    nodes.push(node);

    let root_kind = if store_keyed { c"device-identity root" } else { c"constant fallback root" };
    let model_ptr = if model_c[0] != 0 { model_c.as_ptr().cast::<c_char>() } else { c"unknown".as_ptr() };
    logf!("ikernel: oneios-fairplay: FairPlayIOKit started in software (%s, model=%s)", root_kind.as_ptr(), model_ptr);
}

pub(super) fn open(type_: u32) -> Result<(), i32> {
    if !READY.load(Ordering::Acquire) {
        return Err(kIOReturnUnsupported);
    }
    if type_ != 0 {
        stats().refused_opens.fetch_add(1, Ordering::Relaxed);
        return Err(kIOReturnUnsupported);
    }
    stats().opens.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

fn selector_name(selector: u32) -> &'static [u8] {
    if selector <= 5 {
        return b"open/init handshake\0";
    }
    match selector {
        SEL_KEY_SEED => b"keyseed\0",
        SEL_VERIFY_IDENTITY => b"verify identity\0",
        SEL_SCOPED_SIGN => b"scoped identity sign\0",
        SEL_DEVICE_IDENTITY => b"device identity\0",
        SEL_HW_INFO => b"hardware info\0",
        SEL_DEVICE_TYPE => b"device type\0",
        SEL_PROVISIONING => b"provisioning (adid)\0",
        _ => b"unimplemented\0",
    }
}

fn log_call(selector: u32, in_len: usize, out_cap: usize, result: i32) {
    let st = stats();
    st.calls.fetch_add(1, Ordering::Relaxed);
    let name = selector_name(selector);
    let who = program_name();
    let suffix =
        if result == kIOReturnUnsupported { c" (not answered by this service)".as_ptr() } else { c"".as_ptr() };
    if (selector as usize) >= MAX_LOW_SELECTOR {
        let n = st.high_logged.fetch_add(1, Ordering::Relaxed);
        if n < MAX_HIGH_LOGS {
            logf!(
                "ikernel: oneios-fairplay: selector %u (%s) from %s (in=%u out=%u): 0x%x%s",
                selector as c_uint,
                name.as_ptr().cast::<c_char>(),
                who.as_ptr().cast::<c_char>(),
                in_len as c_uint,
                out_cap as c_uint,
                result as c_uint,
                suffix
            );
        } else if n == MAX_HIGH_LOGS {
            logf!("ikernel: oneios-fairplay: further selector >= %u logs suppressed", MAX_LOW_SELECTOR as c_uint);
        }
        return;
    }
    let bit = if result == 0 { 1u32 } else { 2u32 };
    let prev = st.low_logged[selector as usize].fetch_or(bit, Ordering::Relaxed);
    if (prev & bit) != 0 {
        return;
    }
    logf!(
        "ikernel: oneios-fairplay: selector %u (%s) from %s (in=%u out=%u): 0x%x%s",
        selector as c_uint,
        name.as_ptr().cast::<c_char>(),
        who.as_ptr().cast::<c_char>(),
        in_len as c_uint,
        out_cap as c_uint,
        result as c_uint,
        suffix
    );
}

fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Result<&'a [u8], i32> {
    let (value, rest) = bytes.split_at_checked(n).ok_or(kIOReturnBadArgument)?;
    *bytes = rest;
    Ok(value)
}

fn word_u32(bytes: &mut &[u8]) -> Result<u32, i32> {
    Ok(u32::from_le_bytes(take(bytes, 4)?.try_into().unwrap()))
}

fn word_u64(bytes: &mut &[u8]) -> Result<u64, i32> {
    Ok(u64::from_le_bytes(take(bytes, 8)?.try_into().unwrap()))
}

fn dispatch_selector(dev: &DeviceState, selector: u32, input: &[u8], out_cap: usize) -> Result<Vec<u8>, i32> {
    if !dev.self_tested {
        return Err(kIOReturnUnsupported);
    }
    if selector <= 5 {
        return Ok(Vec::new());
    }
    match selector {
        SEL_DEVICE_IDENTITY => {
            if out_cap < STATUS_WORD_SIZE {
                return Err(kIOReturnNoSpace);
            }
            let reply = if out_cap >= IDENTITY_SIZE {
                sign_identity_blob(dev).to_vec()
            } else {
                let word = (IDENTITY_VERSION << 24) | u32::from(dev.store_keyed);
                word.to_le_bytes().to_vec()
            };
            stats().identity.fetch_add(1, Ordering::Relaxed);
            Ok(reply)
        }
        SEL_KEY_SEED => {
            if input.len() > MAX_LABEL {
                return Err(kIOReturnBadArgument);
            }
            if out_cap < 32 {
                return Err(kIOReturnNoSpace);
            }
            let label = if input.is_empty() { b"keyseed".as_slice() } else { input };
            let key = derive_key(&dev.root, 2, label).ok_or(kIOReturnUnsupported)?;
            stats().keys.fetch_add(1, Ordering::Relaxed);
            Ok(key.to_vec())
        }
        SEL_VERIFY_IDENTITY => {
            let ok = match input.len() {
                IDENTITY_SIZE => verify_identity_blob(dev, input),
                SCOPED_SIZE => verify_scoped_blob(dev, input),
                _ => false,
            };
            if !ok {
                return Err(kIOReturnUnsupported);
            }
            stats().verifies.fetch_add(1, Ordering::Relaxed);
            Ok(Vec::new())
        }
        SEL_DEVICE_TYPE => {
            if input.len() > DEVICE_TYPE_WIRE_SIZE {
                return Err(kIOReturnBadArgument);
            }
            if out_cap < DEVICE_TYPE_CODE_SIZE {
                return Err(kIOReturnNoSpace);
            }
            let out_len = if out_cap >= DEVICE_TYPE_WIRE_SIZE { DEVICE_TYPE_WIRE_SIZE } else { DEVICE_TYPE_CODE_SIZE };
            let mut reply = vec![0u8; out_len];
            reply[0..4].copy_from_slice(&ONEIOS_DEVICE_TYPE.to_le_bytes());
            if out_len == DEVICE_TYPE_WIRE_SIZE && dev.model_len > 0 {
                let copy_n = dev.model_len.min(DEVICE_TYPE_WIRE_SIZE - DEVICE_TYPE_CODE_SIZE);
                reply[DEVICE_TYPE_CODE_SIZE..DEVICE_TYPE_CODE_SIZE + copy_n].copy_from_slice(&dev.model[..copy_n]);
            }
            stats().types.fetch_add(1, Ordering::Relaxed);
            Ok(reply)
        }
        SEL_HW_INFO => {
            let kind = match input.len() {
                0 => 1,
                4 => u32::from_le_bytes(input.try_into().unwrap()),
                _ => return Err(kIOReturnBadArgument),
            };
            if !(HWINFO_KIND_MIN..=HWINFO_KIND_MAX).contains(&kind) {
                return Err(kIOReturnBadArgument);
            }
            if out_cap < STATUS_WORD_SIZE {
                return Err(kIOReturnNoSpace);
            }
            stats().hwinfo.fetch_add(1, Ordering::Relaxed);
            let (blob, val) = fill_hwinfo_kind(dev, kind);
            if out_cap >= HWINFO_SIZE {
                Ok(blob.to_vec())
            } else {
                Ok((val as u32).to_le_bytes().to_vec())
            }
        }
        SEL_PROVISIONING => {
            if input.len() > PROVISIONING_MAX_FRAME {
                return Err(kIOReturnBadArgument);
            }
            if out_cap < STATUS_WORD_SIZE {
                return Err(kIOReturnNoSpace);
            }
            if input.len() < PROVISIONING_MIN_FRAME {
                let word = (IDENTITY_VERSION << 24) | u32::from(dev.store_keyed);
                return Ok(word.to_le_bytes().to_vec());
            }
            if input.len() > out_cap {
                return Err(kIOReturnNoSpace);
            }
            let blob = sign_identity_blob(dev);
            let mut frame = input.to_vec();
            let room = frame.len() - PROVISIONING_MIN_FRAME;
            let wrote = room.min(IDENTITY_SIZE);
            frame[PROVISIONING_HEAD..PROVISIONING_HEAD + wrote].copy_from_slice(&blob[..wrote]);
            let len = frame.len();
            frame[len - 8..len - 4].copy_from_slice(&(wrote as u32).to_le_bytes());
            frame[len - 4..len].copy_from_slice(&0i32.to_le_bytes());
            stats().provisions.fetch_add(1, Ordering::Relaxed);
            Ok(frame)
        }
        SEL_SCOPED_SIGN => {
            if input.len() > MAX_INPUT {
                return Err(kIOReturnBadArgument);
            }
            let is_oneios_scoped = if input.is_empty() || input[0] > SCOPED_MAX_MODE as u8 {
                false
            } else if input.len() >= 2 {
                let scope_len = input[1] as usize;
                scope_len <= SCOPED_MAX_SCOPE && scope_len <= input.len() - 2
            } else {
                true
            };
            if !is_oneios_scoped {
                // Real Apple 552-byte FairPlay DRM/keybag RPC frame: refuse cleanly without faking DRM keys.
                return Err(kIOReturnUnsupported);
            }
            if out_cap < SCOPED_SIZE {
                return Err(kIOReturnNoSpace);
            }
            let mode = u32::from(input[0]);
            let (label, req) = if input.len() >= 2 {
                let n = input[1] as usize;
                (&input[2..2 + n], &input[2 + n..])
            } else {
                (&[][..], &[][..])
            };
            let blob = sign_scoped_blob(dev, mode, label, req);
            stats().scoped.fetch_add(1, Ordering::Relaxed);
            Ok(blob.to_vec())
        }
        _ => Err(kIOReturnUnsupported),
    }
}

pub(super) fn call(rd: &Reader, out: &mut ReplySpec) -> Result<(), i32> {
    if !READY.load(Ordering::Acquire) {
        return Err(kIOReturnUnsupported);
    }
    let len = rd.left();
    if !(FIXED_METHOD_BYTES..=FIXED_METHOD_BYTES + 4096 + 16 * 8).contains(&len) {
        return Err(kIOReturnBadArgument);
    }
    let mut raw = vec![0u8; len];
    if !crate::bsd_sysctl::copy_in(raw.as_mut_ptr().cast(), rd.p_ as u64, len) {
        return Err(kIOReturnBadArgument);
    }
    respond(&raw, out)
}

fn respond(mut data: &[u8], out: &mut ReplySpec) -> Result<(), i32> {
    let selector = word_u32(&mut data)?;
    let scalar_in = word_u32(&mut data)? as usize;
    if scalar_in > 16 {
        return Err(kIOReturnBadArgument);
    }
    take(&mut data, scalar_in * 8)?;
    let inband_len = word_u32(&mut data)? as usize;
    if inband_len > 4096 {
        return Err(kIOReturnBadArgument);
    }
    let inband = take(&mut data, inband_len)?;
    take(&mut data, inband_len.next_multiple_of(4) - inband_len)?;
    let ool_in = word_u64(&mut data)?;
    let ool_in_size = word_u64(&mut data)?;
    let inband_out = word_u32(&mut data)? as usize;
    let scalar_out = word_u32(&mut data)? as usize;
    let ool_out_addr = word_u64(&mut data)?;
    let ool_out_size = word_u64(&mut data)?;
    if !data.is_empty() || inband_out > 4096 || scalar_out > 16 {
        return Err(kIOReturnBadArgument);
    }

    let mut ool_buf = Vec::new();
    let input: &[u8] = if ool_in != 0 || ool_in_size != 0 {
        if ool_in == 0 || ool_in_size == 0 || ool_in_size > MAX_INPUT as u64 {
            return Err(kIOReturnBadArgument);
        }
        ool_buf.resize(ool_in_size as usize, 0);
        if !crate::bsd_sysctl::copy_in(ool_buf.as_mut_ptr().cast(), ool_in, ool_buf.len()) {
            return Err(kIOReturnBadArgument);
        }
        &ool_buf
    } else {
        inband
    };

    let use_ool_out = ool_out_addr != 0 && ool_out_size != 0;
    let out_cap = if use_ool_out { ool_out_size.min(4096) as usize } else { inband_out };

    // SAFETY: STATE is initialized once in publish() before guest forks.
    let dev = unsafe { *STATE.get() };
    let result = dispatch_selector(&dev, selector, input, out_cap);
    let rc = match &result {
        Ok(_) => 0,
        Err(e) => *e,
    };
    log_call(selector, input.len(), out_cap, rc);
    let reply = result?;

    let oscal = vec![0u64; scalar_out];
    if use_ool_out {
        if !crate::bsd_sysctl::copy_out(ool_out_addr, reply.as_ptr().cast(), reply.len()) {
            return Err(kIOReturnBadArgument);
        }
        out.method_output(&[], &oscal, reply.len() as u64);
    } else {
        out.method_output(&reply, &oscal, 0);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mig::Request;

    fn build_method_req(selector: u32, input: &[u8], out_cap: u32) -> Vec<u8> {
        let mut req = ReplySpec::default();
        req.u32(selector);
        req.u32(0); // scalar_in
        req.inband(input);
        req.u64(0); // ool_in
        req.u64(0); // ool_in_size
        req.u32(out_cap);
        req.u32(0); // scalar_out
        req.u64(0); // ool_out_addr
        req.u64(0); // ool_out_size
        req.payload
    }

    fn decode_inband_reply(payload: &[u8]) -> &[u8] {
        let len = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
        &payload[4..4 + len]
    }

    #[test]
    fn self_test_and_per_device_keying_hold() {
        let id_a = PlatformIdentity {
            serial: b"ONEIOSTESTA1".to_vec(),
            uuid: b"11111111-2222-3333-4444-555555555555".to_vec(),
            mlb: b"C02TESTMLB0000001".to_vec(),
            ecid: 0x0123_4567_89ab_cdef,
        };
        let id_b = PlatformIdentity { serial: b"ONEIOSTESTB2".to_vec(), ..id_a.clone() };
        let dev_a = build_device_state(Some(&id_a), b"iPhone18,2");
        let dev_b = build_device_state(Some(&id_b), b"iPhone18,2");
        let fallback = build_device_state(None, b"iPhone18,2");

        assert!(dev_a.self_tested && dev_a.store_keyed);
        assert!(dev_b.self_tested && dev_b.store_keyed);
        assert!(fallback.self_tested && !fallback.store_keyed);
        assert_ne!(dev_a.device_id, dev_b.device_id);
        assert_ne!(dev_a.device_id, fallback.device_id);
    }

    #[test]
    fn selectors_cover_identity_provisioning_hwinfo_and_honest_drm_refusal() {
        let id = PlatformIdentity {
            serial: b"ONEIOSFP24B1".to_vec(),
            uuid: b"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_vec(),
            mlb: b"C02FP24B100000001".to_vec(),
            ecid: 0x1122_3344_5566_7788,
        };
        let dev = build_device_state(Some(&id), b"iPhone18,2");
        // SAFETY: serialized within test state setup.
        unsafe { *STATE.get() = dev };
        READY.store(true, Ordering::Release);

        // Handshake 0..=5 succeeds with empty output.
        for sel in 0..=5 {
            let mut out = ReplySpec::default();
            assert_eq!(respond(&build_method_req(sel, &[], 0), &mut out), Ok(()));
            assert!(decode_inband_reply(&out.payload).is_empty());
        }

        // Selector 22: 4-byte query vs 104-byte OFP1 certificate, verified by selector 8.
        let mut out4 = ReplySpec::default();
        assert_eq!(respond(&build_method_req(SEL_DEVICE_IDENTITY, &[], 4), &mut out4), Ok(()));
        assert_eq!(
            u32::from_le_bytes(decode_inband_reply(&out4.payload).try_into().unwrap()),
            (IDENTITY_VERSION << 24) | 1
        );

        let mut out104 = ReplySpec::default();
        assert_eq!(respond(&build_method_req(SEL_DEVICE_IDENTITY, &[], 104), &mut out104), Ok(()));
        let cert = decode_inband_reply(&out104.payload);
        assert_eq!(cert.len(), IDENTITY_SIZE);
        let mut verify_out = ReplySpec::default();
        assert_eq!(respond(&build_method_req(SEL_VERIFY_IDENTITY, cert, 0), &mut verify_out), Ok(()));

        // Selector 100 (adid 144-byte in-place Anisette provisioning frame): preserves 32-byte header,
        // embeds 104-byte OFP1 at offset 32, and writes [wrote=104, status=0] in tail.
        let mut prov_in = [0x5au8; 144];
        prov_in[0..4].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        let mut prov_out = ReplySpec::default();
        assert_eq!(respond(&build_method_req(SEL_PROVISIONING, &prov_in, 144), &mut prov_out), Ok(()));
        let prov_reply = decode_inband_reply(&prov_out.payload);
        assert_eq!(prov_reply.len(), 144);
        assert_eq!(&prov_reply[..32], &prov_in[..32]);
        assert_eq!(&prov_reply[32..136], cert);
        assert_eq!(u32::from_le_bytes(prov_reply[136..140].try_into().unwrap()), 104);
        assert_eq!(i32::from_le_bytes(prov_reply[140..144].try_into().unwrap()), 0);

        // Selector 21: OneiOS scoped sign succeeds (140B OFP1/OFS1), 552-byte Apple DRM frame refuses with 0xe00002c7.
        let mut scoped_in = vec![0u8, 6];
        scoped_in.extend_from_slice(b"bagkey");
        scoped_in.extend_from_slice(b"payload");
        let mut scoped_out = ReplySpec::default();
        assert_eq!(respond(&build_method_req(SEL_SCOPED_SIGN, &scoped_in, 140), &mut scoped_out), Ok(()));
        let scoped_blob = decode_inband_reply(&scoped_out.payload);
        assert_eq!(scoped_blob.len(), SCOPED_SIZE);
        let mut verify_scoped = ReplySpec::default();
        assert_eq!(respond(&build_method_req(SEL_VERIFY_IDENTITY, scoped_blob, 0), &mut verify_scoped), Ok(()));

        let mut drm_frame = vec![0xffu8; 552];
        drm_frame[0] = 9; // non-OneiOS multiplexed opcode
        let mut drm_out = ReplySpec::default();
        assert_eq!(
            respond(&build_method_req(SEL_SCOPED_SIGN, &drm_frame, 552), &mut drm_out),
            Err(kIOReturnUnsupported)
        );

        // Selector 23 (OHW1) and Selector 26 (device type + model prefix).
        let mut hw_out = ReplySpec::default();
        assert_eq!(respond(&build_method_req(SEL_HW_INFO, &1u32.to_le_bytes(), 24), &mut hw_out), Ok(()));
        assert_eq!(decode_inband_reply(&hw_out.payload).len(), HWINFO_SIZE);

        let mut dt_out = ReplySpec::default();
        assert_eq!(respond(&build_method_req(SEL_DEVICE_TYPE, &[0u8; 16], 16), &mut dt_out), Ok(()));
        let dt_bytes = decode_inband_reply(&dt_out.payload);
        assert_eq!(u32::from_le_bytes(dt_bytes[0..4].try_into().unwrap()), ONEIOS_DEVICE_TYPE);
        assert_eq!(&dt_bytes[4..14], b"iPhone18,2");
    }

    #[test]
    fn iokit_mig_open_and_call_round_trip() {
        use crate::iokit::{
            building_registry, g_conns, serve, tests::REGISTRY_TEST_LOCK, Kobj, ObjectList, Registry, REGISTRY_READY,
        };
        use crate::{bsd_sysctl, ipc, shm, vm};

        let _registry = REGISTRY_TEST_LOCK.lock().unwrap();
        let _ipc = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        ipc::init(1);
        let loaded = REGISTRY_READY.swap(true, Ordering::AcqRel);
        let mut tree = Registry::empty();
        tree.g_nodes.push(Node { cls: b"IOResources".to_vec(), id: 20, ..Default::default() });
        let id = PlatformIdentity {
            serial: b"ONEIOSMIGFP1".to_vec(),
            uuid: b"12345678-1234-4321-8765-1234567890ab".to_vec(),
            mlb: b"C02MIGFP100000001".to_vec(),
            ecid: 0xfeed_face_cafe_beef,
        };
        publish(&mut tree.g_nodes, Some(&id), b"iPhone18,2");
        let fp_idx = tree.g_nodes.iter().position(handles).expect("FairPlayIOKit published") as u64;
        let saved = std::mem::replace(building_registry(), tree);
        // SAFETY: serialized under REGISTRY_TEST_LOCK + shm::TEST_LOCK.
        let conns = unsafe { g_conns.get().replace(ObjectList::new()) };
        let page = vm::test_guest_page();
        let dispatch = |kind, id, kobj_data, bytes: &[u8]| {
            assert!(bsd_sysctl::copy_out(page, bytes.as_ptr().cast(), bytes.len()));
            let rq =
                Request { id, kobj_data, data: page as *const u8, data_size: bytes.len() as u32, ..Default::default() };
            let mut out = ReplySpec::default();
            assert!(serve(kind, &rq, &mut out));
            out
        };

        // Relay user-client type (0x4f4e45) refuses cleanly with kIOReturnUnsupported.
        let refused = dispatch(Kobj::kIoObject, 2862, fp_idx, &0x004f_4e45u32.to_le_bytes());
        assert_eq!(refused.ret, kIOReturnUnsupported);

        // Standard user-client type 0 opens and answers selector 100.
        let opened = dispatch(Kobj::kIoObject, 2862, fp_idx, &0u32.to_le_bytes());
        assert_eq!(opened.ret, 0);
        let mut slot = 0;
        assert_eq!(ipc::kobject_of(opened.ports[0], Some(&mut slot)), Kobj::kIoConnect);

        let call_bytes = build_method_req(SEL_PROVISIONING, &[0u8; 144], 144);
        let ans = dispatch(Kobj::kIoConnect, 2865, slot, &call_bytes);
        assert_eq!(ans.ret, 0);
        assert_eq!(decode_inband_reply(&ans.payload).len(), 144);
        assert_eq!(ipc::port_deallocate(opened.ports[0]), 0);

        // SAFETY: restoring fixture state under locks.
        unsafe { *g_conns.get() = conns };
        *building_registry() = saved;
        REGISTRY_READY.store(loaded, Ordering::Release);
    }
}
