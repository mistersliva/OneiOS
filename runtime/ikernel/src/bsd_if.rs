// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/bsd_if.cpp (G2): network interfaces, routes, the net sysctls (namespace idroid::trap).
//!
//! Interface and routing queries for configd and getifaddrs. Layouts and numbers are
//! Darwin arm64's, from XNU bsd/net/{if,if_var,if_mib,if_media,if_dl,route}.h and
//! bsd/sys/sockio.h. The Wi-Fi and AWDL interfaces have the indices NECP reports.

use core::ffi::{c_int, CStr};
use core::mem::{size_of, zeroed};
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::baseband::PdpAddress;
use crate::bsd_sysctl::read_blob;
use crate::commpage;
use crate::darwin as d;
use crate::path;
use crate::proc;
use crate::sys::errno;
use crate::trap::{copy_in, copy_out, Sys};
use crate::wifi;

pub const IFINDEX_LO: u32 = 1;
pub const IFINDEX_WIFI: u32 = 4;
pub const IFINDEX_CELL: u32 = 5;
pub const IFINDEX_AWDL: u32 = 6;
pub const IFNAME_AWDL: &CStr = c"awdl0";

const IFT_ETHER: u8 = 0x06;
const IFT_LOOP: u8 = 0x18;
const IFT_CELLULAR: u8 = 0xff;
const IFM_IEEE80211_AUTO: i32 = 0x80; // IFM_IEEE80211 (0x80) | IFM_AUTO (0)
const DEFAULT_EN0_MAC: [u8; 6] = [0x02, 0xd2, 0x7a, 0x00, 0x00, 0x01];
const FALLBACK_AP_BSSID: [u8; 6] = [0x02, 0xd2, 0x7a, 0x00, 0x00, 0xfe];
const DEFAULT_WIFI_FREQ_MHZ: u32 = 5180;
const DEFAULT_WIFI_RSSI_DBM: i32 = -50;
const DEFAULT_WIFI_NOISE_DBM: i32 = -95;
const DEFAULT_WIFI_RATE_MBPS: u32 = 866;
const ND6_IFF_PERFORMNUD: u32 = 0x1;
const IFEF_AWDL_MASK: u64 = 0x001e_0000;
const MASK_IPV6_64: [u8; 16] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0];

/// Per-interface IPv6 ND6 flags (`ND6_IFF_*`, updated by `SIOCSIFINFO_FLAGS`, read by `SIOCGIFINFO_IN6`).
static ND6_FLAGS_LO: AtomicU32 = AtomicU32::new(ND6_IFF_PERFORMNUD);
static ND6_FLAGS_WIFI: AtomicU32 = AtomicU32::new(ND6_IFF_PERFORMNUD);
static ND6_FLAGS_CELL: AtomicU32 = AtomicU32::new(ND6_IFF_PERFORMNUD);
static ND6_FLAGS_AWDL: AtomicU32 = AtomicU32::new(0);

const fn iow(group: u8, num: u32, len: usize) -> u32 {
    0x8000_0000 | (((len as u32) & 0x1fff) << 16) | ((group as u32) << 8) | num
}

const fn iowr(group: u8, num: u32, len: usize) -> u32 {
    0xc000_0000 | (((len as u32) & 0x1fff) << 16) | ((group as u32) << 8) | num
}

// Darwin arm64 <sys/sockio.h> and <netinet6/in6_var.h> ioctl numbers.
const SIOCSIFFLAGS: u32 = iow(b'i', 16, 32);
const SIOCDIFADDR: u32 = iow(b'i', 25, 32);
const SIOCAIFADDR: u32 = iow(b'i', 26, 64);
const SIOCADDMULTI: u32 = iow(b'i', 49, 32);
const SIOCDELMULTI: u32 = iow(b'i', 50, 32);
const SIOCSIFLLADDR: u32 = iow(b'i', 60, 32);
const SIOCPROTODETACH: u32 = iowr(b'i', 81, 32);
const SIOCSIFXFLAGS: u32 = iow(b'i', 156, 32);
const SIOCGIFXFLAGS: u32 = iowr(b'i', 157, 32);
const SIOCGIFLLADDR: u32 = iowr(b'i', 158, 32);
const SIOCGIFADDR_IN6: u32 = iowr(b'i', 33, 288);
const SIOCGIFNETMASK_IN6: u32 = iowr(b'i', 37, 288);
const SIOCGIFAFLAG_IN6: u32 = iowr(b'i', 73, 288);
const SIOCGIFINFO_IN6: u32 = iowr(b'i', 76, 48);
const SIOCGIFINFO_IN6_NDI: u32 = iowr(b'i', 76, 72);
const SIOCSNDFLUSH_IN6: u32 = iowr(b'i', 77, 288);
const SIOCSPFXFLUSH_IN6: u32 = iowr(b'i', 79, 288);
const SIOCSRTRFLUSH_IN6: u32 = iowr(b'i', 80, 288);
const SIOCGIFALIFETIME_IN6: u32 = iowr(b'i', 81, 288);
// Note: Apple IPConfiguration logs `SIOCSIFINFO_FLAGS` with the typo `"SIOCGIFINFO_FLAGS"` (bootp ifutil.c:908).
const SIOCSIFINFO_FLAGS: u32 = iowr(b'i', 87, 72);
const SIOCSIFINFO_FLAGS_ONDI: u32 = iowr(b'i', 87, 48);
const OSIOCGIFINFO_IN6: u32 = iowr(b'i', 108, 48);
const OSIOCGIFINFO_IN6_NDI: u32 = iowr(b'i', 108, 72);
const SIOCPROTODETACH_IN6: u32 = iowr(b'i', 111, 288);
const SIOCLL_STOP: u32 = iowr(b'i', 131, 288);
const SIOCAUTOCONF_START: u32 = iowr(b'i', 132, 288);
const SIOCAUTOCONF_STOP: u32 = iowr(b'i', 133, 288);
const SIOCSETROUTERMODE_IN6: u32 = iowr(b'i', 136, 288);
const SIOCGETROUTERMODE_IN6: u32 = iowr(b'i', 137, 288);
// Apple80211 ioctls (`kernel/patches/oneios-hosted/net/OneiOSWifi.cpp`): both 40-byte
// `struct apple80211req` and its 44-byte size variant seen on some callers.
const SIOCSA80211: u32 = iow(b'i', 200, 40);
const SIOCGA80211: u32 = iowr(b'i', 201, 40);
const SIOCSA80211_44: u32 = iow(b'i', 200, 44);
const SIOCGA80211_44: u32 = iowr(b'i', 201, 44);

const _: () = {
    assert!(SIOCGIFINFO_IN6 == 0xc030694c);
    assert!(SIOCSIFINFO_FLAGS == 0xc0486957);
    assert!(SIOCGIFAFLAG_IN6 == 0xc1206949);
    assert!(SIOCSPFXFLUSH_IN6 == 0xc120694f);
    assert!(SIOCSRTRFLUSH_IN6 == 0xc1206950);
    assert!(SIOCGIFALIFETIME_IN6 == 0xc1206951);
    assert!(SIOCAUTOCONF_START == 0xc1206984);
    assert!(SIOCAUTOCONF_STOP == 0xc1206985);
    assert!(SIOCAIFADDR == 0x8040691a);
    assert!(SIOCADDMULTI == 0x80206931);
    assert!(SIOCDELMULTI == 0x80206932);
    assert!(SIOCSIFXFLAGS == 0x8020699c);
    assert!(SIOCGIFXFLAGS == 0xc020699d);
    assert!(SIOCGIFLLADDR == 0xc020699e);
    assert!(SIOCSA80211 == 0x802869c8);
    assert!(SIOCGA80211 == 0xc02869c9);
    assert!(SIOCSA80211_44 == 0x802c69c8);
    assert!(SIOCGA80211_44 == 0xc02c69c9);
};

const fn htonl(v: u32) -> u32 {
    v.to_be()
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NetIfInfo {
    addr: u32, // network byte order
    mask: u32,
    gateway: u32,
    has_default: bool,
    mtu: u32,
    mac: [u8; 6],
    linux_name: [u8; 16],
    ipv6_ll: [u8; 16],
    has_ipv6_ll: bool,
}

impl Default for NetIfInfo {
    fn default() -> Self {
        Self {
            addr: 0,
            mask: 0,
            gateway: 0,
            has_default: false,
            mtu: 1500,
            mac: DEFAULT_EN0_MAC,
            linux_name: [0; 16],
            ipv6_ll: [0; 16],
            has_ipv6_ll: false,
        }
    }
}

impl NetIfInfo {
    fn wifi_link_local(&self) -> Option<([u8; 16], [u8; 16])> {
        (self.addr != 0 && self.has_ipv6_ll).then_some((self.ipv6_ll, MASK_IPV6_64))
    }

    fn flags(&self) -> c_int {
        if self.addr != 0 {
            0x8863
        } else {
            0x8822
        }
    }

    fn cell_flags(&self) -> c_int {
        if self.addr != 0 {
            0x8051 // IFF_UP | IFF_POINTOPOINT | IFF_RUNNING | IFF_MULTICAST
        } else {
            0x8010 // IFF_POINTOPOINT | IFF_MULTICAST
        }
    }
}

#[derive(Clone, Copy, Default)]
struct WifiLinkMeta {
    ssid: [u8; 32],
    ssid_len: u8,
    bssid: [u8; 6],
    has_bssid: bool,
    freq_mhz: u32,
    rssi_dbm: i32,
    rate_mbps: u32,
}

#[derive(Clone, Copy)]
struct AwdlIfInfo {
    mac: [u8; 6],
    mtu: u32,
    flags: c_int,
    ipv6_ll: Option<([u8; 16], [u8; 16])>,
}

type AddressV6 = ([u8; 16], [u8; 16]);

#[derive(Clone, Default)]
struct NetInterfaces {
    wifi: NetIfInfo,
    wifi_unicast: Vec<AddressV6>,
    wifi_meta: WifiLinkMeta,
    cell: NetIfInfo,
    awdl: Option<AwdlIfInfo>,
    primary_index: u32, // 0 offline, 4 en0 (Wi-Fi), 5 pdp_ip0 (Cellular)
}

#[derive(Clone, Copy, Default)]
struct UplinkHint {
    wifi_ip: u32,
    wifi_mask: u32,
    wifi_gateway: u32,
    wifi_mtu: u32,
    wifi_meta: WifiLinkMeta,
    cell_ip: u32,
    cell_mask: u32,
    cell_gateway: u32,
    cell_mtu: u32,
    primary_cell: bool,
}

pub(crate) fn is_wifi_linux_name(name: &[u8]) -> bool {
    name.starts_with(b"wlan") || name.starts_with(b"swlan")
}

pub(crate) fn is_cell_linux_name(name: &[u8]) -> bool {
    name.starts_with(b"rmnet")
        || name.starts_with(b"v4-rmnet")
        || name.starts_with(b"ccmni")
        || name.starts_with(b"v4-ccmni")
        || name.starts_with(b"seth_")
}

fn parse_ipv4_be(text: &[u8]) -> Option<u32> {
    let s = core::str::from_utf8(text).ok()?.trim();
    let v4 = s.parse::<std::net::Ipv4Addr>().ok()?;
    Some(u32::from_ne_bytes(v4.octets()))
}

fn parse_mac_bytes(text: &[u8]) -> Option<[u8; 6]> {
    let s = core::str::from_utf8(text).ok()?.trim();
    let mut out = [0u8; 6];
    let mut count = 0usize;
    for part in s.split(':') {
        if count >= 6 {
            return None;
        }
        out[count] = u8::from_str_radix(part, 16).ok()?;
        count += 1;
    }
    (count == 6).then_some(out)
}

fn parse_uplink_state(text: &[u8]) -> UplinkHint {
    let mut h = UplinkHint::default();
    for line in text.split(|&b| b == b'\n') {
        let Some(eq) = line.iter().position(|&b| b == b'=') else { continue };
        let key = &line[..eq];
        let mut val = &line[eq + 1..];
        if let Some(s) = val.strip_suffix(b"\r") {
            val = s;
        }
        match key {
            b"wifi_ip" => h.wifi_ip = parse_ipv4_be(val).unwrap_or(h.wifi_ip),
            b"wifi_mask" => h.wifi_mask = parse_ipv4_be(val).unwrap_or(h.wifi_mask),
            b"wifi_gateway" => h.wifi_gateway = parse_ipv4_be(val).unwrap_or(h.wifi_gateway),
            b"wifi_mtu" => {
                if let Some(v) = core::str::from_utf8(val).ok().and_then(|s| s.trim().parse::<u32>().ok()) {
                    h.wifi_mtu = v;
                }
            }
            b"wifi_ssid" => {
                let n = val.len().min(32);
                h.wifi_meta.ssid.fill(0);
                h.wifi_meta.ssid[..n].copy_from_slice(&val[..n]);
                h.wifi_meta.ssid_len = n as u8;
            }
            b"wifi_bssid" => {
                if let Some(mac) = parse_mac_bytes(val) {
                    h.wifi_meta.bssid = mac;
                    h.wifi_meta.has_bssid = true;
                }
            }
            b"wifi_freq_mhz" => {
                if let Some(v) = core::str::from_utf8(val).ok().and_then(|s| s.trim().parse::<u32>().ok()) {
                    h.wifi_meta.freq_mhz = v;
                }
            }
            b"wifi_rssi" => {
                if let Some(v) = core::str::from_utf8(val).ok().and_then(|s| s.trim().parse::<i32>().ok()) {
                    h.wifi_meta.rssi_dbm = v;
                }
            }
            b"wifi_rate_mbps" => {
                if let Some(v) = core::str::from_utf8(val).ok().and_then(|s| s.trim().parse::<u32>().ok()) {
                    h.wifi_meta.rate_mbps = v;
                }
            }
            b"cell_ip" => h.cell_ip = parse_ipv4_be(val).unwrap_or(h.cell_ip),
            b"cell_mask" => h.cell_mask = parse_ipv4_be(val).unwrap_or(h.cell_mask),
            b"cell_gateway" => h.cell_gateway = parse_ipv4_be(val).unwrap_or(h.cell_gateway),
            b"cell_mtu" => {
                if let Some(v) = core::str::from_utf8(val).ok().and_then(|s| s.trim().parse::<u32>().ok()) {
                    h.cell_mtu = v;
                }
            }
            b"primary" => h.primary_cell = is_cell_linux_name(val),
            _ => {}
        }
    }
    h
}

fn read_uplink_hint() -> UplinkHint {
    let shm = path::shm_dir().to_bytes();
    if !shm.is_empty() {
        let mut p = Vec::with_capacity(shm.len() + 20);
        p.extend_from_slice(shm);
        p.extend_from_slice(b"/../uplink.state");
        if let Ok(s) = core::str::from_utf8(&p) {
            if let Ok(bytes) = std::fs::read(s) {
                return parse_uplink_state(&bytes);
            }
        }
    }
    UplinkHint::default()
}

fn read_sysfs_mac(linux_name: &[u8]) -> Option<[u8; 6]> {
    let name = core::str::from_utf8(linux_name).ok()?;
    if name.is_empty() || name.contains('/') {
        return None;
    }
    let bytes = std::fs::read(format!("/sys/class/net/{name}/address")).ok()?;
    parse_mac_bytes(&bytes)
}

fn read_sysfs_mtu(linux_name: &[u8]) -> Option<u32> {
    let name = core::str::from_utf8(linux_name).ok()?;
    if name.is_empty() || name.contains('/') {
        return None;
    }
    let text = std::fs::read_to_string(format!("/sys/class/net/{name}/mtu")).ok()?;
    text.trim().parse::<u32>().ok().filter(|&m| (576..=9000).contains(&m))
}

fn copy_linux_name(dst: &mut [u8; 16], src: &[u8]) {
    dst.fill(0);
    let n = src.len().min(15);
    dst[..n].copy_from_slice(&src[..n]);
}

// <linux/netlink.h>, <linux/rtnetlink.h>.
const NETLINK_ROUTE: c_int = 0;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const NLM_F_REQUEST: u16 = 1;
const RTA_DST: u16 = 1;
const RTA_SRC: u16 = 2;
const RTA_GATEWAY: u16 = 5;
const RTN_UNICAST: u8 = 1;
const NLMSG_HDRLEN: usize = 16;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct nlmsghdr {
    nlmsg_len: u32,
    nlmsg_type: u16,
    nlmsg_flags: u16,
    nlmsg_seq: u32,
    nlmsg_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct rtmsg {
    rtm_family: u8,
    rtm_dst_len: u8,
    rtm_src_len: u8,
    rtm_tos: u8,
    rtm_table: u8,
    rtm_protocol: u8,
    rtm_scope: u8,
    rtm_type: u8,
    rtm_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct rtattr {
    rta_len: u16,
    rta_type: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RtAddr {
    attr: rtattr,
    addr: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Request {
    hdr: nlmsghdr,
    rt: rtmsg,
    dst: RtAddr,
    from: RtAddr,
}

const _: () = {
    assert!(size_of::<nlmsghdr>() == NLMSG_HDRLEN);
    assert!(size_of::<rtmsg>() == 12);
    assert!(size_of::<rtattr>() == 4);
    assert!(size_of::<RtAddr>() == 8);
    assert!(size_of::<Request>() == 44);
};

const fn nlmsg_length(len: usize) -> usize {
    len + NLMSG_HDRLEN
}

const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

#[repr(C, align(4))]
struct NlBuf([u8; 4096]);

// Without a panel (shell and local targets), ask Linux for this route. A direct
// route, e.g. a cellular link, need not have a gateway. Never guess one from the IP.
fn gateway_to(dest: u32, src: u32, routed: &mut bool) -> u32 {
    // SAFETY: plain socket calls on local buffers of the stated sizes.
    unsafe {
        let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, NETLINK_ROUTE);
        if fd < 0 {
            return 0;
        }
        let mut req = Request::default();
        req.hdr.nlmsg_len = size_of::<Request>() as u32;
        req.hdr.nlmsg_type = RTM_GETROUTE;
        req.hdr.nlmsg_flags = NLM_F_REQUEST;
        req.rt.rtm_family = libc::AF_INET as u8;
        req.rt.rtm_src_len = 32;
        req.rt.rtm_dst_len = 32;
        req.dst = RtAddr { attr: rtattr { rta_len: size_of::<RtAddr>() as u16, rta_type: RTA_DST }, addr: dest };
        req.from = RtAddr { attr: rtattr { rta_len: size_of::<RtAddr>() as u16, rta_type: RTA_SRC }, addr: src };
        let mut kernel: libc::sockaddr_nl = zeroed();
        kernel.nl_family = libc::AF_NETLINK as u16;
        let timeout = libc::timeval { tv_sec: 0, tv_usec: 50000 };
        let mut buf = NlBuf([0; 4096]);
        let mut n: isize = -1;
        if libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            addr_of!(timeout).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        ) == 0
            && libc::sendto(
                fd,
                addr_of!(req).cast(),
                size_of::<Request>(),
                0,
                addr_of!(kernel).cast(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            ) == size_of::<Request>() as isize
        {
            n = libc::recv(fd, buf.0.as_mut_ptr().cast(), buf.0.len(), 0);
        }
        libc::close(fd);
        let h = &*(buf.0.as_ptr() as *const nlmsghdr);
        let min = nlmsg_length(size_of::<rtmsg>());
        if n < min as isize || h.nlmsg_type != RTM_NEWROUTE || h.nlmsg_len as isize > n || (h.nlmsg_len as usize) < min
        {
            return 0;
        }
        let rt = &*(buf.0.as_ptr().add(NLMSG_HDRLEN) as *const rtmsg);
        if rt.rtm_type != RTN_UNICAST {
            return 0;
        }
        *routed = true;
        // RTM_PAYLOAD(h), RTM_RTA(NLMSG_DATA(h)), RTA_OK / RTA_NEXT.
        let mut len = h.nlmsg_len as isize - align4(NLMSG_HDRLEN + size_of::<rtmsg>()) as isize;
        let mut off = NLMSG_HDRLEN + align4(size_of::<rtmsg>());
        while len >= size_of::<rtattr>() as isize && off + size_of::<rtattr>() <= buf.0.len() {
            let a = &*(buf.0.as_ptr().add(off) as *const rtattr);
            if (a.rta_len as usize) < size_of::<rtattr>() || a.rta_len as isize > len {
                break;
            }
            if a.rta_type == RTA_GATEWAY && a.rta_len as usize - size_of::<rtattr>() == 4 {
                let mut gw = [0u8; 4];
                gw.copy_from_slice(&buf.0[off + 4..off + 8]);
                return u32::from_ne_bytes(gw);
            }
            let step = align4(a.rta_len as usize);
            len -= step as isize;
            off += step;
        }
        0
    }
}

// The same effective route as Network.framework's NECP path, including CLAT
// and VPNs. The UDP connect sends no packet.
fn ipv4_source(destination: u32) -> u32 {
    // SAFETY: plain socket calls on local buffers of the stated sizes.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return 0;
        }
        let mut dest: libc::sockaddr_in = zeroed();
        let mut src: libc::sockaddr_in = zeroed();
        dest.sin_family = libc::AF_INET as libc::sa_family_t;
        dest.sin_port = 80u16.to_be();
        dest.sin_addr.s_addr = destination;
        let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let ok = libc::connect(fd, addr_of!(dest).cast(), size_of::<libc::sockaddr_in>() as libc::socklen_t) == 0
            && libc::getsockname(fd, addr_of_mut!(src).cast(), &mut len) == 0;
        libc::close(fd);
        if ok {
            src.sin_addr.s_addr
        } else {
            0
        }
    }
}

fn read_network_v4_entry(target_addr: u32) -> Option<(u32, u32, bool)> {
    use std::os::unix::ffi::OsStrExt;
    let root = std::path::Path::new(std::ffi::OsStr::from_bytes(path::root().to_bytes()));
    let data = std::fs::read(root.join("../network-v4")).ok()?;
    for record in data.chunks_exact(16) {
        // Preserve network byte order without holding the C FILE lock across fork.
        let word = |i: usize| u32::from_ne_bytes(record[i..i + 4].try_into().unwrap());
        if word(0) == target_addr {
            return Some((word(4), word(8), word(12) != 0));
        }
    }
    None
}

fn is_non_loopback_unicast(addr_be: u32) -> bool {
    let ip = u32::from_be(addr_be);
    ip != 0 && (ip >> 24) != 127 && (ip >> 16) != 0xa9fe
}

impl NetInterfaces {
    // AirPlay compares a connected TCP socket's local address to getifaddrs().
    // A Wi-Fi link can have multiple stable and temporary source addresses.
    fn add_wifi_v6(&mut self, name: &[u8], addr: [u8; 16], mask: [u8; 16]) {
        if self.wifi.addr == 0 || name.is_empty() || name != crate::global::cbuf(&self.wifi.linux_name).to_bytes() {
            return;
        }
        let ip = std::net::Ipv6Addr::from(addr);
        if ip.is_unicast_link_local() {
            self.wifi.ipv6_ll = addr;
            self.wifi.has_ipv6_ll = true;
        } else if !ip.is_loopback()
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && ip.to_ipv4_mapped().is_none()
            && !self.wifi_unicast.iter().any(|(current, _)| *current == addr)
        {
            self.wifi_unicast.push((addr, mask));
        }
    }
}

fn net_interfaces() -> NetInterfaces {
    interface_snapshot(false)
}

// Darwin puts the IPv4 sockaddr at offset 16 in both ifreq (delete) and in_aliasreq (add).
// The latter carries the netmask after the destination address. Ignore other address families.
fn pdp_update(cmd: u32, request: &[u8]) -> Option<(u32, Option<u32>)> {
    let inet = |offset: usize| {
        let sa = request.get(offset..offset + 16)?;
        (sa[..2] == [16, 2]).then(|| u32::from_ne_bytes(sa[4..8].try_into().unwrap()))
    };
    let addr = inet(16)?;
    if addr == 0 {
        return None;
    }
    match cmd {
        SIOCAIFADDR => Some((addr, Some(inet(48)?))),
        SIOCDIFADDR => Some((addr, None)),
        _ => None,
    }
}

// Unit 0 is bound to mux 8. A host-selected rmnet or CLAT link can belong to a different SIM.
// Construct the entire interface afresh to avoid inheriting that link's mask, MTU or gateway.
const PDP_DEVICE: &[u8] = b"rmnet_data7";
fn guest_pdp(addr: u32, mask: u32, primary_ip: u32, mtu: Option<u32>) -> NetIfInfo {
    let mut info = NetIfInfo {
        addr,
        mask,
        mtu: mtu.unwrap_or(1500),
        mac: [0; 6],
        has_default: primary_ip == addr,
        ..NetIfInfo::default()
    };
    copy_linux_name(&mut info.linux_name, PDP_DEVICE);
    info
}

// Only interface enumeration and address-specific ioctls need all aliases.
// Normal route and data lookups keep their allocation-free address selection.
fn interface_snapshot(include_aliases: bool) -> NetInterfaces {
    let mut out = NetInterfaces::default();
    let dest = htonl(0xc0000201);
    let primary_ip = ipv4_source(dest);
    let hint = read_uplink_hint();
    let pdp = crate::baseband::pdp_address();

    let mut primary_non_cell: Option<NetIfInfo> = None;
    let mut wifi_ipv6_ll: Option<([u8; 16], [u8; 16])> = None; // (linux_name, fe80:: addr)
    let mut aliases = Vec::new();
    let mut awdl_ipv6_ll = None;
    let mut wifi_found = false;
    let mut cell_found = false;
    let mut cell_is_clat = false;

    // SAFETY: single getifaddrs walk on local pointers, freed unconditionally before return.
    unsafe {
        let mut list: *mut libc::ifaddrs = core::ptr::null_mut();
        if libc::getifaddrs(&mut list) == 0 {
            let mut i = list;
            while !i.is_null() {
                let ia = &*i;
                i = ia.ifa_next;
                if ia.ifa_name.is_null() || ia.ifa_addr.is_null() {
                    continue;
                }
                let family = (*ia.ifa_addr).sa_family as c_int;
                let name = core::ffi::CStr::from_ptr(ia.ifa_name).to_bytes();
                let up = (ia.ifa_flags & libc::IFF_UP as u32) != 0;

                // The TAP terminates AWDL link-local traffic. Never infer an infrastructure or default route from it.
                if name == IFNAME_AWDL.to_bytes() {
                    if family == libc::AF_PACKET {
                        let link = &*ia.ifa_addr.cast::<libc::sockaddr_ll>();
                        if link.sll_halen == 6 {
                            out.awdl = Some(AwdlIfInfo {
                                mac: link.sll_addr[..6].try_into().unwrap(),
                                mtu: read_sysfs_mtu(name).unwrap_or(1500),
                                // Darwin IFF_BROADCAST | IFF_SIMPLEX | IFF_MULTICAST, plus live UP/RUNNING.
                                flags: 0x8802 | (ia.ifa_flags as c_int & (libc::IFF_UP | libc::IFF_RUNNING)),
                                ipv6_ll: None,
                            });
                        }
                    } else if family == libc::AF_INET6 && up {
                        let addr = (*ia.ifa_addr.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr;
                        if std::net::Ipv6Addr::from(addr).is_unicast_link_local() {
                            let mask = if ia.ifa_netmask.is_null() {
                                MASK_IPV6_64
                            } else {
                                (*ia.ifa_netmask.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr
                            };
                            awdl_ipv6_ll = Some((addr, mask));
                        }
                    }
                    continue;
                }

                if family == libc::AF_INET6 && up && name != b"lo" && !is_cell_linux_name(name) {
                    let addr6 = (*(ia.ifa_addr as *const libc::sockaddr_in6)).sin6_addr.s6_addr;
                    if include_aliases {
                        // getifaddrs need not list IPv4 first. Keep owned copies until
                        // we know which Linux interface backs en0, including on roam.
                        let mut lname = [0u8; 16];
                        copy_linux_name(&mut lname, name);
                        let mask = if ia.ifa_netmask.is_null() {
                            [0xff; 16]
                        } else {
                            (*ia.ifa_netmask.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr
                        };
                        aliases.push((lname, addr6, mask));
                    } else if addr6[0] == 0xfe && (addr6[1] & 0xc0) == 0x80 {
                        let prefer = is_wifi_linux_name(name);
                        if wifi_ipv6_ll.is_none() || prefer {
                            let mut lname = [0u8; 16];
                            copy_linux_name(&mut lname, name);
                            wifi_ipv6_ll = Some((lname, addr6));
                        }
                    }
                    continue;
                }
                if family != libc::AF_INET || ia.ifa_netmask.is_null() {
                    continue;
                }
                let addr = (*(ia.ifa_addr as *const libc::sockaddr_in)).sin_addr.s_addr;
                if !is_non_loopback_unicast(addr) {
                    continue;
                }
                let mask = (*(ia.ifa_netmask as *const libc::sockaddr_in)).sin_addr.s_addr;

                if is_wifi_linux_name(name) && up {
                    if !wifi_found || addr == primary_ip {
                        let mut info = NetIfInfo {
                            addr,
                            mask,
                            mtu: read_sysfs_mtu(name).unwrap_or(1500),
                            mac: read_sysfs_mac(name).unwrap_or(DEFAULT_EN0_MAC),
                            ..NetIfInfo::default()
                        };
                        copy_linux_name(&mut info.linux_name, name);
                        out.wifi = info;
                        wifi_found = true;
                    }
                } else if pdp != PdpAddress::Host && is_cell_linux_name(name) {
                    continue;
                } else if is_cell_linux_name(name) && up {
                    let clat = name.starts_with(b"v4-");
                    let better = !cell_found || addr == primary_ip || (clat && !cell_is_clat);
                    if better {
                        let mut info = NetIfInfo {
                            addr,
                            mask,
                            mtu: read_sysfs_mtu(name).unwrap_or(1500),
                            mac: [0; 6],
                            ..NetIfInfo::default()
                        };
                        copy_linux_name(&mut info.linux_name, name);
                        out.cell = info;
                        cell_found = true;
                        cell_is_clat = clat;
                    }
                } else if addr == primary_ip && name != b"lo" {
                    let mut info = NetIfInfo {
                        addr,
                        mask,
                        mtu: read_sysfs_mtu(name).unwrap_or(1500),
                        mac: read_sysfs_mac(name).unwrap_or(DEFAULT_EN0_MAC),
                        ..NetIfInfo::default()
                    };
                    copy_linux_name(&mut info.linux_name, name);
                    primary_non_cell = Some(info);
                }
            }
            libc::freeifaddrs(list);
        }
    }

    if let Some(awdl) = &mut out.awdl {
        awdl.ipv6_ll = awdl_ipv6_ll;
    }

    // On non-Android Linux hosts (eth0/enp*) or VPNs without wlan0, expose the active non-cellular interface as en0.
    // When wlan0 exists but is unassociated (no IPv4 yet), still report its real MAC and MTU so en0 stays consistent
    // before and after iOS joins a Wi-Fi network.
    if !wifi_found {
        if let Some(info) = primary_non_cell {
            out.wifi = info;
            wifi_found = true;
        } else if let Some(mac) = read_sysfs_mac(b"wlan0") {
            out.wifi.mac = mac;
            if let Some(mtu) = read_sysfs_mtu(b"wlan0") {
                out.wifi.mtu = mtu;
            }
            copy_linux_name(&mut out.wifi.linux_name, b"wlan0");
        }
    }

    // Fill gateway & default-route status for Wi-Fi (en0).
    if wifi_found {
        if let Some((mask, gw, has_def)) = read_network_v4_entry(out.wifi.addr) {
            if mask != 0 {
                out.wifi.mask = mask;
            }
            out.wifi.gateway = gw;
            out.wifi.has_default = has_def;
        } else {
            out.wifi.gateway = gateway_to(dest, out.wifi.addr, &mut out.wifi.has_default);
        }
        if hint.wifi_ip == out.wifi.addr {
            if out.wifi.gateway == 0 && hint.wifi_gateway != 0 {
                out.wifi.gateway = hint.wifi_gateway;
            }
            if hint.wifi_mtu != 0 {
                out.wifi.mtu = hint.wifi_mtu;
            }
            out.wifi.has_default = true;
        }
        if let Some((lname, addr6)) = wifi_ipv6_ll {
            if out.wifi.linux_name == lname {
                out.wifi.ipv6_ll = addr6;
                out.wifi.has_ipv6_ll = true;
            }
        }
        for (name, addr6, mask) in aliases {
            out.add_wifi_v6(crate::global::cbuf(&name).to_bytes(), addr6, mask);
        }
        out.wifi_meta = hint.wifi_meta;
    }

    // network-v4 and uplink.state describe host-owned addresses only.
    if let PdpAddress::Guest { addr, mask } = pdp {
        out.cell = guest_pdp(addr, mask, primary_ip, read_sysfs_mtu(PDP_DEVICE));
        cell_found = true;
    } else if cell_found {
        if let Some((mask, gw, has_def)) = read_network_v4_entry(out.cell.addr) {
            if mask != 0 {
                out.cell.mask = mask;
            }
            out.cell.gateway = gw;
            out.cell.has_default = has_def;
        } else {
            out.cell.gateway = gateway_to(dest, out.cell.addr, &mut out.cell.has_default);
        }
        if hint.cell_ip == out.cell.addr {
            if out.cell.gateway == 0 && hint.cell_gateway != 0 {
                out.cell.gateway = hint.cell_gateway;
            }
            if hint.cell_mtu != 0 {
                out.cell.mtu = hint.cell_mtu;
            }
            out.cell.has_default = true;
        }
        // An active cellular interface with an IPv4 address is routable even if Wi-Fi is currently primary.
        if primary_ip == out.cell.addr {
            out.cell.has_default = true;
        }
    }

    // Decide primary interface index matching the kernel's actual effective route.
    out.primary_index = if primary_ip != 0 && wifi_found && out.wifi.addr == primary_ip {
        IFINDEX_WIFI
    } else if primary_ip != 0 && cell_found && out.cell.addr == primary_ip {
        IFINDEX_CELL
    } else if wifi_found && out.wifi.has_default && !hint.primary_cell {
        IFINDEX_WIFI
    } else if cell_found && out.cell.has_default {
        IFINDEX_CELL
    } else if wifi_found && out.wifi.addr != 0 {
        IFINDEX_WIFI
    } else if cell_found && out.cell.addr != 0 {
        IFINDEX_CELL
    } else {
        0
    };

    out
}

fn net_if_info() -> NetIfInfo {
    net_interfaces().wifi
}

fn put_sin(dst: &mut [u8], ip: u32) {
    dst[..16].fill(0);
    dst[0] = 16;
    dst[1] = 2; // Darwin AF_INET
    dst[4..8].copy_from_slice(&ip.to_ne_bytes());
}

/// Encodes a 28-byte Darwin arm64 `struct sockaddr_in6` for routing/iflist messages.
/// For link-local addresses (`fe80::/10`), embeds `scope_index` in KAME form (`sin6_addr[2..4]` big-endian) so
/// Darwin `getifaddrs()` (`in6_recoverscope`) recovers `sin6_scope_id == scope_index` and zeroes bytes 2..4.
fn put_sin6(dst: &mut [u8], mut ip6: [u8; 16], scope_index: u16) {
    dst[..28].fill(0);
    dst[0] = 28;
    dst[1] = 30; // Darwin AF_INET6
    if scope_index != 0 && ip6[0] == 0xfe && (ip6[1] & 0xc0) == 0x80 {
        ip6[2..4].copy_from_slice(&scope_index.to_be_bytes());
    }
    dst[8..24].copy_from_slice(&ip6);
}

// NET_RT_IFLIST (op == 3) and NET_RT_IFLIST2 (op == 6): Darwin arm64 interface
// enumeration for getifaddrs(), if_nameindex(), mDNSResponder, and configd.
fn net_rt_iflist(af: c_int, op: c_int, idx_filter: c_int, oldp: u64, oldlenp: u64) -> Sys {
    if oldlenp == 0 {
        return if oldp != 0 { Sys::fail(d::EFAULT_) } else { Sys::ok(0) };
    }
    let ifaces = interface_snapshot(matches!(af, 0 | 30) && (idx_filter == 0 || idx_filter == IFINDEX_WIFI as c_int));
    let en0_powered = wifi::state(|| fallback_wifi_state(&ifaces)).powered;
    let out = encode_rt_iflist(&ifaces, en0_powered, af, op, idx_filter);
    read_blob(out.as_ptr().cast(), out.len() as u64, oldp, oldlenp)
}

fn encode_rt_iflist(ifaces: &NetInterfaces, en0_powered: bool, af: c_int, op: c_int, idx_filter: c_int) -> Vec<u8> {
    encode_interfaces(ifaces, InterfaceList::Route { en0_powered, af, op, idx_filter })
}

enum InterfaceList {
    Route { en0_powered: bool, af: c_int, op: c_int, idx_filter: c_int },
    Ifconf { capacity: usize },
}

/// Darwin ifconf advances by IFNAMSIZ + max(sizeof(sockaddr), sa_len).
/// A short buffer must end at a whole record, including for AF_LINK and AF_INET6.
fn append_ifreq(out: &mut Vec<u8>, capacity: usize, name: &[u8], address: &[u8]) -> bool {
    let start = out.len();
    let end = start + 16 + address.len().max(16);
    if end > capacity {
        return false;
    }
    out.resize(end, 0);
    out[start..start + name.len()].copy_from_slice(name);
    out[start + 16..start + 16 + address.len()].copy_from_slice(address);
    true
}

// SIOCGIFLLADDR packs just the address bytes into ifr_addr.sa_data.
// sa_len is the MAC length, unlike the sockaddr_dl in an interface list.
fn link_sockaddr(ifaces: &NetInterfaces, name: &[u8]) -> Option<[u8; 16]> {
    let mac = match name {
        b"awdl0" => ifaces.awdl?.mac,
        b"en0" => ifaces.wifi.mac,
        _ => return None,
    };
    let mut addr = [0u8; 16];
    addr[0] = mac.len() as u8;
    addr[1] = 18; // AF_LINK
    addr[2..2 + mac.len()].copy_from_slice(&mac);
    Some(addr)
}

// Keep ifconf and the routing sysctls on the same roster and address encoders.
// In particular awdl0 has a link address and scoped IPv6, never an IPv4 entry.
fn encode_interfaces(ifaces: &NetInterfaces, format: InterfaceList) -> Vec<u8> {
    encode_interfaces_with_baseband(ifaces, format, crate::baseband::is_available)
}

fn encode_interfaces_with_baseband(
    ifaces: &NetInterfaces,
    format: InterfaceList,
    baseband_available: impl FnOnce() -> bool,
) -> Vec<u8> {
    let info = ifaces.wifi;
    let cell = ifaces.cell;
    let en0_powered = matches!(format, InterfaceList::Route { en0_powered: true, .. });

    let mut out: Vec<u8> = Vec::with_capacity(768);
    let mut full = false;
    #[allow(clippy::too_many_arguments)]
    let mut append_if = |index: u16,
                         ifname: &[u8],
                         iftype: u8,
                         flags: i32,
                         mtu: u32,
                         mac: &[u8],
                         has_ipv4: bool,
                         ip_be: u32,
                         mask_be: u32,
                         has_brd: bool,
                         ipv6: Option<([u8; 16], [u8; 16])>| {
        if full
            || matches!(format, InterfaceList::Route { idx_filter, .. } if idx_filter != 0 && idx_filter != index as c_int)
        {
            return;
        }
        let mut sdl = [0u8; 24];
        let mac_len = mac.len() as u8;
        let nlen = ifname.len();
        sdl[0] = sdl.len() as u8;
        sdl[1] = 18; // AF_LINK
        sdl[2..4].copy_from_slice(&index.to_ne_bytes());
        sdl[4] = iftype;
        sdl[5] = nlen as u8;
        sdl[6] = mac_len;
        sdl[8..8 + nlen].copy_from_slice(ifname);
        sdl[8 + nlen..8 + nlen + mac.len()].copy_from_slice(mac);
        let aliases: &[AddressV6] = if index as u32 == IFINDEX_WIFI && has_ipv4 { &ifaces.wifi_unicast } else { &[] };
        let v6 = ipv6.into_iter().chain(aliases.iter().copied());

        let (af, op) = match format {
            InterfaceList::Route { af, op, .. } => (af, op),
            InterfaceList::Ifconf { capacity } => {
                // XNU dlil_alloc_lladdr uses sizeof(sockaddr_dl) as the minimum
                // and rounds up to four bytes. The route list reserves 24 bytes.
                let len = (8 + nlen + mac.len()).max(20).next_multiple_of(4);
                sdl[0] = len as u8;
                full = !append_ifreq(&mut out, capacity, ifname, &sdl[..len]);
                if !full && has_ipv4 {
                    let mut addr = [0; 16];
                    put_sin(&mut addr, ip_be);
                    full = !append_ifreq(&mut out, capacity, ifname, &addr);
                }
                for (addr6, _) in v6 {
                    if full {
                        break;
                    }
                    let mut addr = [0; 28];
                    put_sin6(&mut addr, addr6, index);
                    full = !append_ifreq(&mut out, capacity, ifname, &addr);
                }
                return;
            }
        };
        // Darwin arm64 ABI: if_msghdr (112B) or if_msghdr2 (160B) followed by 24B sockaddr_dl.
        let v2 = op == 6;
        let hdr_len = if v2 { 160 } else { 112 };
        let msg_len = hdr_len + sdl.len();
        let base = out.len();
        out.resize(base + msg_len, 0);
        let m = &mut out[base..];
        m[0..2].copy_from_slice(&(msg_len as u16).to_ne_bytes());
        m[2] = 5; // RTM_VERSION
        m[3] = if v2 { 0x12 } else { 0x0e }; // RTM_IFINFO2 / RTM_IFINFO
        let addrs: i32 = 0x10; // RTA_IFP
        m[4..8].copy_from_slice(&addrs.to_ne_bytes());
        m[8..12].copy_from_slice(&flags.to_ne_bytes());
        m[12..14].copy_from_slice(&index.to_ne_bytes());
        // if_data sits at offset 16 (RTM_IFINFO) or offset 32 (RTM_IFINFO2).
        {
            let id = &mut m[if v2 { 32 } else { 16 }..];
            id[0] = iftype; // ifi_type
            id[3] = mac_len; // ifi_addrlen
            id[4] = if mac_len != 0 { 14 } else { 0 }; // ifi_hdrlen
            id[8..12].copy_from_slice(&mtu.to_ne_bytes()); // ifi_mtu
        }
        m[hdr_len..].copy_from_slice(&sdl);

        if has_ipv4 && (af == 0 || af == 2) {
            // AF_UNSPEC or AF_INET
            // RTM_NEWADDR: ifa_msghdr then its sockaddrs in RTA bit order.
            // configd reads the destination on loopback/cellular as well as the broadcast
            // address on Ethernet. Both occupy the RTA_BRD slot in RTM_NEWADDR.
            const amsg_len: usize = 20 + 3 * 16;
            let abase = out.len();
            out.resize(abase + amsg_len, 0);
            let a = &mut out[abase..];
            a[0..2].copy_from_slice(&(amsg_len as u16).to_ne_bytes());
            a[2] = 5; // RTM_VERSION
            a[3] = 0x0c; // RTM_NEWADDR
            let aaddrs: i32 = 0x04 | 0x20 | 0x80; // RTA_NETMASK | RTA_IFA | RTA_BRD
            a[4..8].copy_from_slice(&aaddrs.to_ne_bytes());
            let aflags: i32 = 0;
            a[8..12].copy_from_slice(&aflags.to_ne_bytes());
            a[12..14].copy_from_slice(&index.to_ne_bytes());
            put_sin(&mut a[20..], mask_be);
            put_sin(&mut a[36..], ip_be);
            put_sin(&mut a[52..], if has_brd { ip_be | !mask_be } else { ip_be });
        }

        if af == 0 || af == 30 {
            for (ip6, mask6) in v6 {
                // AF_UNSPEC or Darwin AF_INET6: RTM_NEWADDR with RTA_NETMASK | RTA_IFA (20 + 2 * 28 = 76 B).
                const amsg6_len: usize = 20 + 2 * 28;
                let abase = out.len();
                out.resize(abase + amsg6_len, 0);
                let a = &mut out[abase..];
                a[0..2].copy_from_slice(&(amsg6_len as u16).to_ne_bytes());
                a[2] = 5; // RTM_VERSION
                a[3] = 0x0c; // RTM_NEWADDR
                let aaddrs: i32 = 0x04 | 0x20; // RTA_NETMASK | RTA_IFA
                a[4..8].copy_from_slice(&aaddrs.to_ne_bytes());
                a[12..14].copy_from_slice(&index.to_ne_bytes());
                put_sin6(&mut a[20..], mask6, 0);
                put_sin6(&mut a[48..], ip6, index);
            }
        }
    };

    const LO_IPV6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const MASK_128: [u8; 16] = [0xff; 16];

    append_if(
        IFINDEX_LO as u16,
        b"lo0",
        IFT_LOOP,
        0x8049,
        16384,
        &[],
        true,
        htonl(0x7f000001),
        htonl(0xff000000),
        false,
        Some((LO_IPV6, MASK_128)),
    );
    append_if(
        IFINDEX_WIFI as u16,
        b"en0",
        IFT_ETHER,
        en0_flags(ifaces, en0_powered),
        info.mtu,
        &info.mac,
        info.addr != 0,
        info.addr,
        info.mask,
        info.mask != u32::MAX,
        info.wifi_link_local(),
    );
    if cell.addr != 0 || baseband_available() {
        append_if(
            IFINDEX_CELL as u16,
            b"pdp_ip0",
            IFT_CELLULAR,
            cell.cell_flags(),
            cell.mtu,
            &[],
            cell.addr != 0,
            cell.addr,
            cell.mask,
            false,
            None,
        );
    }

    if let Some(awdl) = ifaces.awdl {
        append_if(
            IFINDEX_AWDL as u16,
            IFNAME_AWDL.to_bytes(),
            IFT_ETHER,
            awdl.flags,
            awdl.mtu,
            &awdl.mac,
            false,
            0,
            0,
            false,
            awdl.ipv6_ll,
        );
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn append_rt_v4(
    out: &mut Vec<u8>,
    op: c_int,
    flags_arg: c_int,
    idx: u16,
    iftype: u8,
    dst_be: u32,
    gw_be: u32,
    mask_be: u32,
    flags: i32,
) {
    let want_flags = (op != 2 && op != 10) || (flags & flags_arg) != 0;
    if !want_flags {
        return;
    }
    let v2 = op == 7;
    const kHdrLen: usize = 92;
    let gwlen: usize = if gw_be != 0 { 16 } else { 20 }; // sockaddr_in or sockaddr_dl
    let msg_len = kHdrLen + 16 + gwlen + 16;
    let base = out.len();
    out.resize(base + msg_len, 0);
    let m = &mut out[base..];
    m[0..2].copy_from_slice(&(msg_len as u16).to_ne_bytes());
    m[2] = 5; // RTM_VERSION
    m[3] = if v2 { 0x14 } else { 0x04 }; // RTM_GET2 / RTM_GET
    m[4..6].copy_from_slice(&idx.to_ne_bytes());
    m[8..12].copy_from_slice(&flags.to_ne_bytes());
    let addrs: i32 = 0x1 | 0x2 | 0x4; // RTA_DST | RTA_GATEWAY | RTA_NETMASK
    m[12..16].copy_from_slice(&addrs.to_ne_bytes());
    if v2 {
        let refcnt: i32 = 1;
        m[16..20].copy_from_slice(&refcnt.to_ne_bytes());
    }
    put_sin(&mut m[kHdrLen..], dst_be);
    let gw = &mut m[kHdrLen + 16..];
    if gw_be != 0 {
        put_sin(gw, gw_be);
    } else {
        // A direct route names the link in RTA_GATEWAY without RTF_GATEWAY.
        gw[0] = gwlen as u8;
        gw[1] = 18; // AF_LINK
        gw[2..4].copy_from_slice(&idx.to_ne_bytes());
        gw[4] = iftype;
    }
    put_sin(&mut gw[gwlen..], mask_be);
}

fn encode_rt_dump_v4(ifaces: &NetInterfaces, af: c_int, op: c_int, flags_arg: c_int) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    if af != 0 && af != 2 {
        return out;
    }
    let append_default = |out: &mut Vec<u8>, idx: u16, iftype: u8, info: &NetIfInfo| {
        if info.addr == 0 || !info.has_default {
            return;
        }
        let flags: i32 = 0x1 | 0x40 | 0x800 | if info.gateway != 0 { 0x2 } else { 0 }; // UP, DONE, STATIC, [GATEWAY]
        append_rt_v4(out, op, flags_arg, idx, iftype, 0, info.gateway, 0, flags);
    };
    if ifaces.primary_index == IFINDEX_CELL {
        append_default(&mut out, IFINDEX_CELL as u16, IFT_CELLULAR, &ifaces.cell);
        append_default(&mut out, IFINDEX_WIFI as u16, IFT_ETHER, &ifaces.wifi);
    } else {
        append_default(&mut out, IFINDEX_WIFI as u16, IFT_ETHER, &ifaces.wifi);
        append_default(&mut out, IFINDEX_CELL as u16, IFT_CELLULAR, &ifaces.cell);
    }
    // Emit direct LAN subnet and IPv4 multicast (224.0.0.0/4) link routes on active Wi-Fi en0 so Bonjour/mDNS
    // and AirPlay route discovery see en0 as multicast-routable without affecting RTF_GATEWAY default-route queries.
    if ifaces.wifi.addr != 0 {
        if ifaces.wifi.mask != 0 && ifaces.wifi.mask != u32::MAX {
            let subnet = ifaces.wifi.addr & ifaces.wifi.mask;
            append_rt_v4(&mut out, op, flags_arg, IFINDEX_WIFI as u16, IFT_ETHER, subnet, 0, ifaces.wifi.mask, 0x141);
        }
        append_rt_v4(
            &mut out,
            op,
            flags_arg,
            IFINDEX_WIFI as u16,
            IFT_ETHER,
            htonl(0xe000_0000),
            0,
            htonl(0xf000_0000),
            0x841,
        );
    }
    out
}

// NET_RT_DUMP (op == 1), NET_RT_DUMP2 (op == 7), and NET_RT_FLAGS[_PRIV] (op == 2, 10):
// Darwin arm64 routing table dump (XNU bsd/net/route.h rt_msghdr / rt_msghdr2, 92 bytes).
// Emits default IPv4 routes via en0 (index 4) and pdp_ip0 (index 5) when online, plus en0's
// connected LAN subnet and 224.0.0.0/4 multicast link routes for mDNS/Bonjour/AirPlay.
fn net_rt_dump(af: c_int, op: c_int, flags_arg: c_int, oldp: u64, oldlenp: u64) -> Sys {
    if oldlenp == 0 {
        return if oldp != 0 { Sys::fail(d::EFAULT_) } else { Sys::ok(0) };
    }
    let ifaces = net_interfaces();
    let out = encode_rt_dump_v4(&ifaces, af, op, flags_arg);
    read_blob(out.as_ptr().cast(), out.len() as u64, oldp, oldlenp)
}

// CTL_NET (4) / PF_LINK (18) / NETLINK_GENERIC (0): Darwin arm64 IFMIB
// (XNU bsd/net/if_mib.h struct ifmibdata with #pragma pack(4) struct if_data64, 180 bytes).
fn net_if_mib(name: &[c_int], oldp: u64, oldlenp: u64) -> Sys {
    let n = name.len();
    if oldlenp == 0 {
        return if oldp != 0 { Sys::fail(d::EFAULT_) } else { Sys::ok(0) };
    }
    if n < 5 || name[2] != 0 {
        return Sys::fail(d::ENOENT_);
    }
    let ifaces = net_interfaces();
    let has_cell = ifaces.cell.addr != 0;
    // net.link.generic.system.ifcount (IFMIB_SYSTEM=1, IFMIB_IFCOUNT=1): highest if_index.
    if n == 5 && name[3] == 1 && name[4] == 1 {
        let ifcount = if ifaces.awdl.is_some() {
            IFINDEX_AWDL
        } else if has_cell {
            IFINDEX_CELL
        } else {
            IFINDEX_WIFI
        } as i32;
        return read_blob(addr_of!(ifcount).cast(), size_of::<i32>() as u64, oldp, oldlenp);
    }
    let en0_mib_flags = en0_flags(&ifaces, wifi::state(|| fallback_wifi_state(&ifaces)).powered) as u32;
    let append_mib = |dst: &mut Vec<u8>, idx: c_int| {
        // ifmibdata: 52B header + 128B pack(4) if_data64 = 180B.
        const kSize: usize = 180;
        let base = dst.len();
        dst.resize(base + kSize, 0);
        let p = &mut dst[base..];
        let (ifn, flags, iftype, addrlen, hdrlen, mtu): (&[u8], u32, u8, u8, u8, u32) = match idx as u32 {
            IFINDEX_LO => (b"lo0", 0x8049, IFT_LOOP, 0, 0, 16384),
            IFINDEX_CELL => (b"pdp_ip0", ifaces.cell.cell_flags() as u32, IFT_CELLULAR, 0, 0, ifaces.cell.mtu),
            IFINDEX_AWDL => {
                let awdl = ifaces.awdl.unwrap();
                (IFNAME_AWDL.to_bytes(), awdl.flags as u32, IFT_ETHER, 6, 14, awdl.mtu)
            }
            _ => (b"en0", en0_mib_flags, IFT_ETHER, 6, 14, ifaces.wifi.mtu),
        };
        p[..ifn.len()].copy_from_slice(ifn);
        p[20..24].copy_from_slice(&flags.to_ne_bytes());
        let d = &mut p[52..];
        d[0] = iftype;
        d[3] = addrlen;
        d[4] = hdrlen;
        d[8..12].copy_from_slice(&mtu.to_ne_bytes());
    };
    if n == 6 && name[3] == 2 && name[5] == 1 {
        // IFMIB_IFDATA, idx, IFDATA_GENERAL
        let idx = name[4] as u32;
        let ok = matches!(idx, IFINDEX_LO | IFINDEX_WIFI)
            || (has_cell && idx == IFINDEX_CELL)
            || (ifaces.awdl.is_some() && idx == IFINDEX_AWDL);
        if !ok {
            return Sys::fail(d::ENOENT_);
        }
        let mut out = Vec::new();
        append_mib(&mut out, name[4]);
        return read_blob(out.as_ptr().cast(), out.len() as u64, oldp, oldlenp);
    }
    if n == 6 && name[3] == 3 && name[4] == 0 && name[5] == 1 {
        // IFMIB_IFALLDATA, 0, IFDATA_GENERAL
        let mut out = Vec::new();
        append_mib(&mut out, 1);
        append_mib(&mut out, 4);
        if has_cell {
            append_mib(&mut out, 5);
        }
        if ifaces.awdl.is_some() {
            append_mib(&mut out, IFINDEX_AWDL as c_int);
        }
        return read_blob(out.as_ptr().cast(), out.len() as u64, oldp, oldlenp);
    }
    Sys::fail(d::ENOENT_)
}

pub fn net_ipv4_route() -> bool {
    net_primary_ifindex() != 0
}

/// Active primary Darwin interface index (`4` = `en0` Wi-Fi, `5` = `pdp_ip0` Cellular, `0` = offline).
pub fn net_primary_ifindex() -> u32 {
    net_interfaces().primary_index
}

/// Whether a native Cellular interface (`pdp_ip0` -> `rmnet_data*`) is currently active.
pub fn net_cell_active() -> bool {
    net_interfaces().cell.addr != 0
}

/// One interface walk per refresh, including Wi-Fi when cellular owns the default route.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct NecpRoutes {
    pub primary: u32,
    pub wifi_addr: u32,
    pub wifi_mask: u32,
    pub wifi_ipv6_ll: [u8; 16],
    pub awdl_ready: bool,
}

pub fn net_necp_interfaces() -> NecpRoutes {
    let ifaces = net_interfaces();
    NecpRoutes {
        primary: ifaces.primary_index,
        wifi_addr: ifaces.wifi.addr,
        wifi_mask: ifaces.wifi.mask,
        // Match the addresses published by NET_RT_IFLIST, including late link-local assignment.
        wifi_ipv6_ll: ifaces.wifi.ipv6_ll,
        awdl_ready: ifaces.awdl.is_some_and(|info| info.ipv6_ll.is_some()),
    }
}

pub fn awdl_mac() -> Option<[u8; 6]> {
    let _ = linux_awdl_index()?;
    read_sysfs_mac(IFNAME_AWDL.to_bytes())
}

/// Effective MTU for a Darwin interface index.
pub fn net_if_mtu(index: u32) -> u32 {
    match index {
        IFINDEX_LO => 16384,
        IFINDEX_CELL => net_interfaces().cell.mtu,
        IFINDEX_AWDL => read_sysfs_mtu(IFNAME_AWDL.to_bytes()).unwrap_or(1500),
        _ => net_interfaces().wifi.mtu,
    }
}

/// Underlying Linux interface name (`wlan0`, `rmnet_data0`, `lo`) for a Darwin interface index.
pub fn net_if_linux_name(index: u32) -> Option<[u8; 16]> {
    match index {
        IFINDEX_LO => {
            let mut n = [0u8; 16];
            n[..2].copy_from_slice(b"lo");
            Some(n)
        }
        IFINDEX_WIFI => {
            let n = net_interfaces().wifi.linux_name;
            (n[0] != 0).then_some(n)
        }
        IFINDEX_CELL => {
            let n = net_interfaces().cell.linux_name;
            (n[0] != 0).then_some(n)
        }
        IFINDEX_AWDL if linux_awdl_index().is_some() => {
            let mut n = [0; 16];
            copy_linux_name(&mut n, IFNAME_AWDL.to_bytes());
            Some(n)
        }
        _ => None,
    }
}

fn linux_awdl_index() -> Option<u32> {
    let idx = unsafe { libc::if_nametoindex(IFNAME_AWDL.as_ptr()) };
    (idx != 0).then_some(idx)
}

/// Underlying Linux `ifindex` (`if_nametoindex`) for a Darwin interface index.
/// Used by multicast socket options (`IP_MULTICAST_IFINDEX`, `IPV6_MULTICAST_IF`, `IPV6_JOIN_GROUP`).
#[allow(dead_code)]
pub fn net_if_linux_index(darwin_index: u32) -> Option<u32> {
    if darwin_index == IFINDEX_AWDL {
        return linux_awdl_index();
    }
    let name = net_if_linux_name(darwin_index)?;
    // SAFETY: `name` is always NUL-terminated (copy_linux_name writes at most 15 bytes into a zeroed 16-byte array).
    let idx = unsafe { libc::if_nametoindex(name.as_ptr().cast()) };
    (idx != 0).then_some(idx)
}

/// Reverse lookup from a Linux `ifindex` to its Darwin interface index.
/// Used when translating Linux `IP_PKTINFO` / `IPV6_PKTINFO` / `IP_RECVIF` ancillary messages back to Darwin.
#[allow(dead_code)]
pub fn net_if_darwin_index_for_linux(linux_index: u32) -> Option<u32> {
    if linux_index == 0 {
        return None;
    }
    let mut name = [0u8; libc::IF_NAMESIZE];
    if unsafe { libc::if_indextoname(linux_index, name.as_mut_ptr().cast()) }.is_null() {
        return None;
    }
    match crate::global::cbuf(&name).to_bytes() {
        b"lo" => Some(IFINDEX_LO),
        b"awdl0" => Some(IFINDEX_AWDL),
        name => {
            let ifaces = net_interfaces();
            if name == crate::global::cbuf(&ifaces.wifi.linux_name).to_bytes() {
                Some(IFINDEX_WIFI)
            } else if name == crate::global::cbuf(&ifaces.cell.linux_name).to_bytes() {
                Some(IFINDEX_CELL)
            } else {
                None
            }
        }
    }
}

// IP_PKTINFO and TCP_INFO can ask for the same interface for every packet in a burst. Avoid another
// getifaddrs, route and sysfs walk for up to 4 ms. These samples are for returned metadata only.
// Binds, outgoing scopes, membership, listener admission and NECP always resolve against the live links.
struct SocketInterfaces {
    wifi: AtomicU64,
    cell: AtomicU64,
}

impl SocketInterfaces {
    const fn new() -> Self {
        Self { wifi: AtomicU64::new(0), cell: AtomicU64::new(0) }
    }

    fn clear(&self) {
        self.wifi.store(0, Ordering::Relaxed);
        self.cell.store(0, Ordering::Relaxed);
    }

    fn lookup(&self, key: u32, ticks: u64, resolve: impl FnOnce() -> Option<u32>) -> Option<u32> {
        // One atomic word per link keeps the sample coherent without holding a lock across a syscall or fork.
        // Stop caching on overflow rather than reusing a bucket from a previous cycle.
        let epoch = ticks / (commpage::kFrequency / 250);
        if key == 0 || epoch > u64::from(u32::MAX) {
            return resolve();
        }
        let sample = (epoch << 32) | u64::from(key);
        if self.wifi.load(Ordering::Relaxed) == sample {
            return Some(IFINDEX_WIFI);
        }
        if self.cell.load(Ordering::Relaxed) == sample {
            return Some(IFINDEX_CELL);
        }
        let index = resolve()?;
        match index {
            IFINDEX_WIFI => self.wifi.store(sample, Ordering::Relaxed),
            IFINDEX_CELL => self.cell.store(sample, Ordering::Relaxed),
            _ => {}
        }
        Some(index)
    }
}

static RX_INTERFACES: SocketInterfaces = SocketInterfaces::new();
static LOCAL_ADDRESSES: SocketInterfaces = SocketInterfaces::new();

pub(crate) fn invalidate_socket_interfaces() {
    RX_INTERFACES.clear();
    LOCAL_ADDRESSES.clear();
}

pub(crate) fn received_ifindex(linux_index: u32) -> u32 {
    RX_INTERFACES
        .lookup(linux_index, commpage::absolute_time(), || net_if_darwin_index_for_linux(linux_index))
        .unwrap_or(0)
}

/// Primary IPv4 address (network byte order) of a Darwin interface (`1` lo0, `4` en0, `5` pdp_ip0).
#[allow(dead_code)]
pub fn net_if_ipv4(darwin_index: u32) -> Option<u32> {
    match darwin_index {
        IFINDEX_LO => Some(htonl(0x7f00_0001)),
        IFINDEX_WIFI => {
            let ip = net_interfaces().wifi.addr;
            (ip != 0).then_some(ip)
        }
        IFINDEX_CELL => {
            let ip = net_interfaces().cell.addr;
            (ip != 0).then_some(ip)
        }
        _ => None,
    }
}

/// Maps a local IPv4 address (network byte order) to its Darwin interface index (`1`, `4`, or `5`).
pub fn net_ifindex_for_ipv4(addr_be: u32) -> u32 {
    if (u32::from_be(addr_be) >> 24) == 127 {
        return IFINDEX_LO;
    }
    let mut primary = 0;
    let matched = LOCAL_ADDRESSES.lookup(addr_be, commpage::absolute_time(), || {
        let ifaces = net_interfaces();
        primary = ifaces.primary_index;
        if addr_be != 0 && ifaces.cell.addr == addr_be {
            Some(IFINDEX_CELL)
        } else if addr_be != 0 && ifaces.wifi.addr == addr_be {
            Some(IFINDEX_WIFI)
        } else {
            None // Never remember a fallback for an unknown source.
        }
    });
    matched.unwrap_or(if primary != 0 { primary } else { IFINDEX_WIFI })
}

/// Declared in bsd_sysctl.cpp. name.len() is the C++ n.
pub fn net_mib(name: &[c_int], oldp: u64, oldlenp: u64) -> Sys {
    let n = name.len();
    if n == 6 && name[1] == 17 && name[2] == 0 {
        // PF_ROUTE
        let (af, op, arg) = (name[3], name[4], name[5]);
        if op == 3 || op == 6 {
            return net_rt_iflist(af, op, arg, oldp, oldlenp);
        }
        if op == 1 || op == 2 || op == 7 || op == 10 {
            return net_rt_dump(af, op, arg, oldp, oldlenp);
        }
    }
    if n >= 5 && name[1] == 18 {
        return net_if_mib(name, oldp, oldlenp);
    }
    Sys::fail(d::ENOENT_)
}

/// Declared in bsd.cpp.
// configd listens for its own route acknowledgements. As the actual route belongs
// to Android, requests don't change it. Return an error if no reply could be queued.
pub fn net_route_write(fd: c_int, buf: u64, len: usize) -> Sys {
    if len < 92 || len > u16::MAX as usize {
        return Sys::fail(d::EINVAL_);
    }
    let mut packet = vec![0u8; len];
    if !copy_in(packet.as_mut_ptr().cast(), buf, len) {
        return Sys::fail(d::EFAULT_);
    }
    let size = u16::from_ne_bytes([packet[0], packet[1]]);
    if size as usize != len || packet[2] != 5 {
        return Sys::fail(d::EINVAL_);
    }
    packet[8] |= 0x40; // RTF_DONE
    let pid: i32 = proc::self_pid();
    packet[16..20].copy_from_slice(&pid.to_ne_bytes());
    packet[24..28].fill(0);
    // SAFETY: send from a buffer of len bytes.
    let n = unsafe { libc::send(fd, packet.as_ptr().cast(), len, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) };
    if n < 0 {
        Sys::fail(d::err(errno()))
    } else {
        Sys::ok(n as u64)
    }
}

/// SIOCGIFCONF on Darwin arm64 uses 4-byte packing, including the user pointer.
pub fn interface_list(arg: u64) -> Sys {
    #[repr(C, packed)]
    #[derive(Clone, Copy, Default)]
    struct IfConf {
        size: i32,
        buf: u64,
    }
    const _: () = {
        assert!(size_of::<IfConf>() == 12);
        assert!(core::mem::offset_of!(IfConf, buf) == 4);
    };
    let mut conf = IfConf::default();
    if !copy_in(addr_of_mut!(conf).cast(), arg, size_of::<IfConf>()) {
        return Sys::fail(d::EFAULT_);
    }
    let (size, cbuf) = (conf.size, conf.buf);
    if size < 0 {
        return Sys::fail(d::EINVAL_);
    }
    let capacity = if cbuf == 0 { i32::MAX as usize } else { size as usize };
    let entries = encode_interfaces(&interface_snapshot(true), InterfaceList::Ifconf { capacity });
    let len = entries.len() as i32;
    if cbuf != 0 && len != 0 && !copy_out(cbuf, entries.as_ptr().cast(), entries.len()) {
        return Sys::fail(d::EFAULT_);
    }
    if copy_out(arg, addr_of!(len).cast(), size_of::<i32>()) {
        Sys::ok(0)
    } else {
        Sys::fail(d::EFAULT_)
    }
}

/// SIOCGCONNINFO64 (XNU bsd/sys/socket_private.h, so_cinforeq64). Only
/// describe established Internet peers. Linux exposes a pending error through
/// SO_ERROR just once. Leave it to the guest, even on a failed async connect.
pub fn connection_info(fd: c_int, arg: u64) -> Sys {
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Request {
        cid: u32,
        flags: u32,
        index: u32,
        error: i32,
        src: u64,
        src_len: u32,
        pad: u32,
        dst: u64,
        dst_len: u32,
        aux_type: u32,
        aux: u64,
        aux_len: u32,
        pad2: u32,
    }
    const _: () = {
        assert!(size_of::<Request>() == 64);
        assert!(core::mem::offset_of!(Request, src) == 16);
        assert!(core::mem::offset_of!(Request, dst) == 32);
        assert!(core::mem::offset_of!(Request, aux) == 48);
    };
    let mut req = Request::default();
    if !copy_in(addr_of_mut!(req).cast(), arg, size_of::<Request>()) {
        return Sys::fail(d::EFAULT_);
    }
    // SAFETY: plain socket calls into zeroed local buffers of the stated sizes.
    unsafe {
        let mut src: libc::sockaddr_storage = zeroed();
        let mut dst: libc::sockaddr_storage = zeroed();
        let mut slen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        let mut dlen = slen;
        if libc::getsockname(fd, addr_of_mut!(src).cast(), &mut slen) != 0 {
            return Sys::fail(d::err(errno()));
        }
        if src.ss_family as c_int != libc::AF_INET && src.ss_family as c_int != libc::AF_INET6 {
            return Sys::fail(d::ENOTSUP_);
        }
        if libc::getpeername(fd, addr_of_mut!(dst).cast(), &mut dlen) != 0 {
            return Sys::fail(d::err(errno()));
        }
        let mut pending = libc::pollfd { fd, events: 0, revents: 0 };
        if libc::poll(&mut pending, 1, 0) < 0 {
            return Sys::fail(d::err(errno()));
        }
        if pending.revents & libc::POLLERR != 0 {
            return Sys::fail(d::ENOTSUP_);
        }
        crate::bsd_net::unmap_multipath(fd, &mut src, &mut slen);
        crate::bsd_net::unmap_multipath(fd, &mut dst, &mut dlen);
        req.flags = 0x2 | 0x80; // CIF_CONNECTED | CIF_PREFERRED
        req.index = match crate::bsd_net::connection_interface(fd, &src, &dst) {
            Ok(index) => index,
            Err(e) => return Sys::fail(e),
        };
        req.error = 0;
        req.aux_type = 0;
        req.aux_len = 0;
        let address = |sa: &mut libc::sockaddr_storage, size: libc::socklen_t, ptr: u64, len: &mut u32| -> bool {
            let family: u8 = if sa.ss_family as c_int == libc::AF_INET { 2 } else { 30 };
            if let Some(index) = crate::bsd_net::darwin_interface_scope(sa) {
                (*addr_of_mut!(*sa).cast::<libc::sockaddr_in6>()).sin6_scope_id = index;
            }
            let bytes = (sa as *mut libc::sockaddr_storage).cast::<u8>();
            *bytes = size as u8;
            *bytes.add(1) = family;
            if ptr != 0 && *len != 0 && !copy_out(ptr, bytes.cast(), size.min(*len) as usize) {
                return false;
            }
            *len = size;
            true
        };
        let (mut src_len, mut dst_len) = (req.src_len, req.dst_len);
        let ok = address(&mut src, slen, req.src, &mut src_len) && address(&mut dst, dlen, req.dst, &mut dst_len);
        req.src_len = src_len;
        req.dst_len = dst_len;
        if !ok || !copy_out(arg, addr_of!(req).cast(), size_of::<Request>()) {
            return Sys::fail(d::EFAULT_);
        }
    }
    Sys::ok(0)
}

/// The C++ lambda `answer`: copies v out after the 16-byte interface name.
fn answer<T>(out: &mut Sys, arg: u64, v: &T) -> bool {
    *out = if copy_out(arg + 16, (v as *const T).cast(), size_of::<T>()) { Sys::ok(0) } else { Sys::fail(d::EFAULT_) };
    true
}

/// The radio's state from `<scratch>/uplink.state` and the interface walk, for an xnuhost without the Wi-Fi control
/// socket (`wifi::state` asks the control first): powered as this process last set it, up when wlan0 has an address.
fn fallback_wifi_state(ifaces: &NetInterfaces) -> wifi::WifiState {
    let powered = wifi::local_power();
    let up = powered && ifaces.wifi.addr != 0;
    let meta = &ifaces.wifi_meta;
    let ssid: &[u8] = if meta.ssid_len > 0 { &meta.ssid[..meta.ssid_len as usize] } else { b"Wi-Fi" };
    wifi::WifiState {
        powered,
        link: if up {
            wifi::LINK_UP
        } else if powered {
            wifi::LINK_IDLE
        } else {
            wifi::LINK_OFF
        },
        assoc_result: if up { wifi::ASSOC_OK } else { 0 },
        keyed: up,
        ssid: if up { ssid.to_vec() } else { Vec::new() },
        bssid: if meta.has_bssid { meta.bssid } else { FALLBACK_AP_BSSID },
        freq_mhz: if meta.freq_mhz != 0 { meta.freq_mhz } else { DEFAULT_WIFI_FREQ_MHZ },
        rssi_dbm: if (-126..0).contains(&meta.rssi_dbm) { meta.rssi_dbm } else { DEFAULT_WIFI_RSSI_DBM },
        noise_dbm: DEFAULT_WIFI_NOISE_DBM,
        tx_rate_mbps: if meta.rate_mbps != 0 { meta.rate_mbps } else { DEFAULT_WIFI_RATE_MBPS },
        ipv4: ifaces.wifi.addr.to_ne_bytes(),
        mac: ifaces.wifi.mac,
        country: *b"US",
        ..wifi::WifiState::default()
    }
}

/// Snapshot of the fallback Wi-Fi state for callers outside `bsd_if` (such as `IO80211Interface`'s
/// UserClient handler in `iokit.rs`).
pub(crate) fn fallback_wifi_state_now() -> wifi::WifiState {
    let ifaces = net_interfaces();
    fallback_wifi_state(&ifaces)
}

/// Hardware MAC address reported for `en0` (`wlan0`'s sysfs address when visible, else `DEFAULT_EN0_MAC`).
pub(crate) fn en0_mac() -> [u8; 6] {
    net_interfaces().wifi.mac
}

/// Decodes whether `cmd` is an Apple80211 ioctl (`Some(true)` for `SIOCSA80211`, `Some(false)` for `SIOCGA80211`).
fn apple80211_ioctl_is_set(cmd: u32) -> Option<bool> {
    match cmd {
        SIOCSA80211 | SIOCSA80211_44 => Some(true),
        SIOCGA80211 | SIOCGA80211_44 => Some(false),
        _ => None,
    }
}

/// `SIOCGIFTYPE` (`0xc020699f`): `[IFT_*, IFNET_FAMILY_*, IFNET_SUBFAMILY_*]`.
fn if_type_words(lo: bool, cell: bool) -> [u32; 3] {
    if lo {
        [u32::from(IFT_LOOP), 1, 0]
    } else if cell {
        [u32::from(IFT_CELLULAR), 15, 0] // IFNET_FAMILY_CELLULAR = 15
    } else {
        [u32::from(IFT_ETHER), 2, 3] // IFNET_FAMILY_ETHERNET = 2, IFNET_SUBFAMILY_WIFI = 3
    }
}

/// `SIOCGIFMEDIA` (`0xc02c6938`) / `SIOCGIFXMEDIA`: keep `ifm_current` and `ifm_active` at
/// `IFM_IEEE80211_AUTO` (`0x80`) even while unassociated (`OneiOSWifi.cpp:1215`); `ifm_status` carries link state.
fn wifi_media_words(up: bool) -> [i32; 5] {
    let media: i32 = IFM_IEEE80211_AUTO;
    [media, 0, if up { 3 } else { 1 }, media, 1]
}

/// en0's SIOCGIFFLAGS: up and running with an address; up (the radio on, no network) without; down with the radio
/// off (IFF_UP 0x1, IFF_RUNNING 0x40 over BROADCAST | NOTRAILERS | SIMPLEX | MULTICAST).
fn en0_flags(ifaces: &NetInterfaces, powered: bool) -> c_int {
    if ifaces.wifi.addr != 0 && powered {
        ifaces.wifi.flags()
    } else if powered {
        0x8823
    } else {
        0x8822
    }
}

/// Declared in bsd.cpp.
pub fn net_ioctl(fd: c_int, cmd: u32, arg: u64, out: &mut Sys) -> bool {
    if cmd == 0xc0407398 {
        *out = connection_info(fd, arg);
        return true;
    }
    // SIOCSKEVFILT and the other 'e' requests of a kernel-event socket (PF_SYSTEM/SYSPROTO_EVENT).
    if let Some(r) = wifi::kev_ioctl(fd, cmd, arg) {
        *out = r;
        return true;
    }
    if (cmd & 0xff00) != ((b'i' as u32) << 8) {
        return false;
    }
    let mut ty: c_int = 0;
    let mut size = size_of::<c_int>() as libc::socklen_t;
    // SAFETY: getsockopt into a local int.
    if unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_TYPE, addr_of_mut!(ty).cast(), &mut size) } != 0 {
        *out = Sys::fail(d::err(errno()));
        return true;
    }
    if cmd == 0xc00c6924 {
        *out = interface_list(arg);
        return true;
    }
    // A single ifreq (or the same name prefix in the larger requests).
    let mut name = [0u8; 17];
    if !copy_in(name.as_mut_ptr().cast(), arg, 16) {
        *out = Sys::fail(d::EFAULT_);
        return true;
    }
    let name = crate::global::cbuf(&name).to_bytes();
    let ifaces = interface_snapshot(name == b"en0" && matches!(cmd, SIOCGIFADDR_IN6 | SIOCGIFNETMASK_IN6));
    let (lo, cell, awdl) = match name {
        b"lo0" => (true, false, None),
        b"en0" => (false, false, None),
        b"pdp_ip0" if ifaces.cell.addr != 0 || crate::baseband::is_available() => (false, true, None),
        b"awdl0" if ifaces.awdl.is_some() => (false, false, ifaces.awdl),
        _ => {
            *out = Sys::fail(d::ENXIO_);
            return true;
        }
    };
    let mtu: i32 = if lo {
        16384
    } else if cell {
        ifaces.cell.mtu as i32
    } else if let Some(info) = awdl {
        info.mtu as i32
    } else {
        ifaces.wifi.mtu as i32
    };
    let nd6_flags_slot: &AtomicU32 = if lo {
        &ND6_FLAGS_LO
    } else if cell {
        &ND6_FLAGS_CELL
    } else if awdl.is_some() {
        &ND6_FLAGS_AWDL
    } else {
        &ND6_FLAGS_WIFI
    };
    // The radio's live state (xnuhost's control, cached for a burst of requests) for en0's flags and media only.
    let en0_live = || wifi::state(|| fallback_wifi_state(&ifaces));
    match cmd {
        0xc0206911 => {
            // SIOCGIFFLAGS
            let v = (if lo {
                0x8049
            } else if cell {
                ifaces.cell.cell_flags()
            } else if let Some(info) = awdl {
                info.flags
            } else {
                en0_flags(&ifaces, en0_live().powered)
            }) as i16;
            answer(out, arg, &v)
        }
        0xc0206922 => {
            // SIOCGIFDSTADDR: Ethernet is not point-to-point; loopback and cellular PDP are.
            if !lo && !cell {
                *out = Sys::fail(d::EADDRNOTAVAIL_);
                return true;
            }
            let dst_ip = if lo {
                htonl(0x7f000001)
            } else if ifaces.cell.gateway != 0 {
                ifaces.cell.gateway
            } else {
                ifaces.cell.addr
            };
            if cell && dst_ip == 0 {
                *out = Sys::fail(d::EADDRNOTAVAIL_);
                return true;
            }
            let mut sa = [0u8; 16];
            put_sin(&mut sa, dst_ip);
            answer(out, arg, &sa)
        }
        SIOCGIFINFO_IN6 | OSIOCGIFINFO_IN6 => {
            // SIOCGIFINFO_IN6 / OSIOCGIFINFO_IN6, in6_ondireq (bsd/netinet6/nd6.h, 16 + 32 = 48 B)
            #[repr(C)]
            struct NdInfo {
                link_mtu: u32,
                max_mtu: u32,
                base_reachable: u32,
                reachable: u32,
                retrans: u32,
                flags: u32,
                recalc: i32,
                hop_limit: u8,
                received_ra: u8,
                collisions: u8,
                pad: u8,
            }
            const _: () = assert!(size_of::<NdInfo>() == 32);
            let link = mtu as u32;
            let v = NdInfo {
                link_mtu: link,
                max_mtu: link,
                base_reachable: 30000,
                reachable: 30000,
                retrans: 1000,
                flags: nd6_flags_slot.load(Ordering::Relaxed),
                recalc: 0,
                hop_limit: 64,
                received_ra: 0,
                collisions: 0,
                pad: 0,
            };
            answer(out, arg, &v)
        }
        SIOCGIFINFO_IN6_NDI | OSIOCGIFINFO_IN6_NDI => {
            // in6_ndireq (bsd/netinet6/nd6.h, 16 + 56 = 72 B)
            #[repr(C)]
            struct NdIfInfo {
                link_mtu: u32,
                max_mtu: u32,
                base_reachable: u32,
                reachable: u32,
                retrans: u32,
                flags: u32,
                recalc: i32,
                hop_limit: u8,
                received_ra: u8,
                randomseed0: [u8; 8],
                randomseed1: [u8; 8],
                randomid: [u8; 8],
                pad: [u8; 2],
            }
            const _: () = assert!(size_of::<NdIfInfo>() == 56);
            let link = mtu as u32;
            let v = NdIfInfo {
                link_mtu: link,
                max_mtu: link,
                base_reachable: 30000,
                reachable: 30000,
                retrans: 1000,
                flags: nd6_flags_slot.load(Ordering::Relaxed),
                recalc: 0,
                hop_limit: 64,
                received_ra: 0,
                randomseed0: [0; 8],
                randomseed1: [0; 8],
                randomid: [0; 8],
                pad: [0; 2],
            };
            answer(out, arg, &v)
        }
        SIOCSIFINFO_FLAGS | SIOCSIFINFO_FLAGS_ONDI => {
            // SIOCSIFINFO_FLAGS (logged by Apple IPConfiguration as "SIOCGIFINFO_FLAGS"):
            // `flags` sits at offset 16 + 20 = 36 in both `in6_ndireq` (72 B) and `in6_ondireq` (48 B).
            let mut flags: u32 = ND6_IFF_PERFORMNUD;
            if !copy_in(addr_of_mut!(flags).cast(), arg + 36, size_of::<u32>()) {
                *out = Sys::fail(d::EFAULT_);
                return true;
            }
            nd6_flags_slot.store(flags, Ordering::Relaxed);
            *out = if copy_out(arg + 36, addr_of!(flags).cast(), size_of::<u32>()) {
                Sys::ok(0)
            } else {
                Sys::fail(d::EFAULT_)
            };
            true
        }
        SIOCGIFAFLAG_IN6 | SIOCGETROUTERMODE_IN6 => {
            // Valid non-tentative IPv6 address flags (0) / IPV6_ROUTER_MODE_DISABLED (0).
            let zero: i32 = 0;
            answer(out, arg, &zero)
        }
        SIOCGIFALIFETIME_IN6 => {
            // struct in6_addrlifetime { time_t expire, preferred; u32 vltime, pltime; } (24 B)
            #[repr(C)]
            struct In6AddrLifetime {
                expire: i64,
                preferred: i64,
                vltime: u32,
                pltime: u32,
            }
            const _: () = assert!(size_of::<In6AddrLifetime>() == 24);
            let lt = In6AddrLifetime { expire: 0, preferred: 0, vltime: u32::MAX, pltime: u32::MAX };
            answer(out, arg, &lt)
        }
        SIOCGIFADDR_IN6 | SIOCGIFNETMASK_IN6 if !lo && !cell => {
            let mut requested = [0u8; 28];
            if !copy_in(requested.as_mut_ptr().cast(), arg + 16, requested.len()) {
                *out = Sys::fail(d::EFAULT_);
                return true;
            }
            let (index, mut selected) = match awdl {
                Some(info) => (IFINDEX_AWDL, info.ipv6_ll),
                None => (IFINDEX_WIFI, ifaces.wifi.wifi_link_local()),
            };
            if requested[1] == 30 && requested[8..24] != [0;16] {
                let mut ip: [u8;16] = requested[8..24].try_into().unwrap();
                let scope = u32::from_ne_bytes(requested[24..].try_into().unwrap());
                if std::net::Ipv6Addr::from(ip).is_unicast_link_local() {
                    let embedded = u16::from_be_bytes([ip[2],ip[3]]) as u32;
                    if (embedded != 0 && embedded != index) || (scope != 0 && scope != index) {
                        *out = Sys::fail(d::EADDRNOTAVAIL_);
                        return true;
                    }
                    ip[2..4].fill(0);
                    selected = selected.filter(|(addr,_)| *addr == ip);
                } else {
                    selected = ifaces.wifi_unicast.iter().find(|(addr,_)| *addr == ip).copied();
                }
            }
            let Some((addr, mask)) = selected else {
                *out = Sys::fail(d::EADDRNOTAVAIL_);
                return true;
            };
            let mut sa = [0u8; 28];
            if cmd == SIOCGIFADDR_IN6 {
                put_sin6(&mut sa, addr, 0);
                if std::net::Ipv6Addr::from(addr).is_unicast_link_local() {
                    sa[24..].copy_from_slice(&index.to_ne_bytes());
                }
            } else {
                put_sin6(&mut sa, mask, 0);
            }
            answer(out, arg, &sa)
        }
        SIOCSIFLLADDR if awdl.is_some() => {
            let mut sa = [0u8; 16];
            *out = if !copy_in(sa.as_mut_ptr().cast(), arg + 16, sa.len()) {
                Sys::fail(d::EFAULT_)
            } else if sa[0] == 6 && sa[2..8] == awdl.unwrap().mac {
                // The transport and IPv6 address use this MAC. A repeated set is harmless.
                Sys::ok(0)
            } else {
                Sys::fail(d::ENOTSUP_)
            };
            true
        }
        // Acknowledge host-owned setup and teardown. For the native S25 Ultra session only,
        // retain the guest's own pdp_ip0 address even when the host link has no IPv4 address.
        SIOCSIFFLAGS
        | SIOCDIFADDR
        | SIOCAIFADDR
        | SIOCADDMULTI
        | SIOCDELMULTI
        | SIOCSIFXFLAGS
        | SIOCPROTODETACH
        | 0xc0206950 /* SIOCPROTOATTACH */
        | 0xc0206926 /* SIOCAUTOADDR */
        | 0xc0206928 /* SIOCARPIPLL */
        | 0xc080696e /* SIOCPROTOATTACH_IN6_64 */
        | 0xc0806982 /* SIOCLL_START_64 */
        | SIOCSNDFLUSH_IN6
        | SIOCSPFXFLUSH_IN6
        | SIOCSRTRFLUSH_IN6
        | SIOCPROTODETACH_IN6
        | SIOCLL_STOP
        | SIOCAUTOCONF_START
        | SIOCAUTOCONF_STOP
        | SIOCSETROUTERMODE_IN6 => {
            let len = ((cmd >> 16) & 0x1fff) as usize;
            let mut request = [0u8; 288];
            *out = if len <= request.len() && copy_in(request.as_mut_ptr().cast(), arg, len) {
                if cell && matches!(cmd, SIOCAIFADDR | SIOCDIFADDR) {
                    if let Some((addr, mask)) = pdp_update(cmd, &request[..len]) {
                        crate::baseband::update_pdp_address(addr, mask);
                    }
                }
                Sys::ok(0)
            } else {
                Sys::fail(d::EFAULT_)
            };
            true
        }
        SIOCGA80211 | SIOCGA80211_44 | SIOCSA80211 | SIOCSA80211_44 => {
            if lo || cell {
                *out = Sys::fail(d::ENXIO_);
                return true;
            }
            let is_set = apple80211_ioctl_is_set(cmd).unwrap_or(false);
            *out = wifi::ioctl(is_set, arg, || fallback_wifi_state(&ifaces));
            true
        }
        0xc0206921 /* SIOCGIFADDR */ | 0xc0206923 /* SIOCGIFBRDADDR */ | 0xc0206925 /* SIOCGIFNETMASK */ => {
            let info = if lo {
                NetIfInfo { addr: htonl(0x7f000001), mask: htonl(0xff000000), ..NetIfInfo::default() }
            } else if cell {
                ifaces.cell
            } else if awdl.is_some() {
                NetIfInfo::default() // AWDL carries only link-local IPv6.
            } else {
                ifaces.wifi
            };
            if info.addr == 0 || ((lo || cell) && cmd == 0xc0206923) {
                *out = Sys::fail(d::EADDRNOTAVAIL_);
                return true;
            }
            let mut sa = [0u8; 16];
            put_sin(
                &mut sa,
                if cmd == 0xc0206925 {
                    info.mask
                } else if cmd == 0xc0206923 {
                    info.addr | !info.mask
                } else {
                    info.addr
                },
            );
            answer(out, arg, &sa)
        }
        SIOCGIFLLADDR => match link_sockaddr(&ifaces, name) {
            Some(addr) => answer(out, arg, &addr),
            None => {
                *out = Sys::fail(d::EADDRNOTAVAIL_);
                true
            }
        },
        0xc0206933 => answer(out, arg, &mtu), // SIOCGIFMTU
        0xc0206944 => {
            // SIOCGIFDEVMTU
            let devmtu: [i32; 3] = [mtu, 68, mtu];
            answer(out, arg, &devmtu)
        }
        0xc020698e /* SIOCGIFEFLAGS */ if awdl.is_some() => answer(out, arg, &IFEF_AWDL_MASK),
        0xc020695b /* SIOCGIFCAP */ | 0xc020698e /* SIOCGIFEFLAGS */ | SIOCGIFXFLAGS => answer(out, arg, &0u64),
        0xc020698a => {
            // SIOCGIFLINKQUALITYMETRIC
            let up = lo
                || if cell {
                    ifaces.cell.addr != 0
                } else if let Some(info) = awdl {
                    info.ipv6_ll.is_some()
                } else {
                    ifaces.wifi.addr != 0
                };
            let v: c_int = if up { 100 } else { -2 };
            answer(out, arg, &v)
        }
        0xc02069d9 => answer(out, arg, &1u64), // SIOCGIFGENERATIONID
        0xc02069a0 => {
            // SIOCGIFEXPENSIVE: cellular is expensive (1), Wi-Fi and loopback are not (0).
            let v: u32 = u32::from(cell);
            answer(out, arg, &v)
        }
        0xc020699f => {
            // SIOCGIFTYPE: [IFT_*, IFNET_FAMILY_*, IFNET_SUBFAMILY_*]
            let kind = if_type_words(lo, cell);
            answer(out, arg, &kind)
        }
        // The functional classification is the one Network.framework gets from NECP COPY_INTERFACE:
        // IFRTYPE_FUNCTIONAL_LOOPBACK=1, WIFI_INFRA=3, WIFI_AWDL=4, CELLULAR=5.
        0xc02069ad => {
            // SIOCGIFFUNCTIONALTYPE
            let v: u32 = if lo {
                1
            } else if cell {
                5
            } else if awdl.is_some() {
                4
            } else {
                3
            };
            answer(out, arg, &v)
        }
        0xc02c6938 /* SIOCGIFMEDIA */ | 0xc02c6948 /* SIOCGIFXMEDIA */ => {
            if lo || cell {
                *out = Sys::fail(d::ENXIO_);
                return true;
            }
            let mut count: i32 = 0;
            let mut list: u64 = 0;
            if !copy_in(addr_of_mut!(count).cast(), arg + 32, 4) || !copy_in(addr_of_mut!(list).cast(), arg + 36, 8) {
                *out = Sys::fail(d::EFAULT_);
                return true;
            }
            let media: i32 = IFM_IEEE80211_AUTO; // IFM_IEEE80211 | IFM_AUTO
            if count > 0 && list != 0 && !copy_out(list, addr_of!(media).cast(), size_of::<i32>()) {
                *out = Sys::fail(d::EFAULT_);
                return true;
            }
            let up = if let Some(info) = awdl { info.ipv6_ll.is_some() } else { ifaces.wifi.addr != 0 && en0_live().powered };
            let result = wifi_media_words(up);
            answer(out, arg, &result)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_rt_iflist(
        ifaces: &NetInterfaces,
        en0_powered: bool,
        af: c_int,
        op: c_int,
        idx_filter: c_int,
    ) -> Vec<u8> {
        let format = InterfaceList::Route { en0_powered, af, op, idx_filter };
        encode_interfaces_with_baseband(ifaces, format, || false)
    }

    #[test]
    fn socket_metadata_reuses_only_exact_live_matches_within_a_burst() {
        let samples = SocketInterfaces::new();
        let tick = commpage::kFrequency;
        let wifi = 0x01200caa;
        let cell = 0x01200cab;
        assert_eq!(samples.lookup(wifi, tick, || Some(IFINDEX_WIFI)), Some(IFINDEX_WIFI));
        assert_eq!(samples.lookup(cell, tick, || Some(IFINDEX_CELL)), Some(IFINDEX_CELL));
        assert_eq!(samples.lookup(wifi, tick + 1, || unreachable!()), Some(IFINDEX_WIFI));
        assert_eq!(samples.lookup(cell, tick + 2, || unreachable!()), Some(IFINDEX_CELL));
        assert_eq!(samples.lookup(3, tick, || None), None);
        assert_eq!(samples.lookup(3, tick, || Some(IFINDEX_AWDL)), Some(IFINDEX_AWDL));
        assert_eq!(samples.lookup(3, tick, || None), None);
        assert_eq!(samples.lookup(wifi, tick + tick / 250, || Some(IFINDEX_CELL)), Some(IFINDEX_CELL));
        samples.clear();
        assert_eq!(samples.lookup(wifi, tick + tick / 250, || None), None);
        assert_eq!(samples.lookup(0, 0, || None), None);
    }

    #[test]
    fn airplay_local_socket_can_match_every_en0_address_in_both_route_lists() {
        let mut ifaces = NetInterfaces::default();
        ifaces.wifi.addr = u32::from_ne_bytes([192, 0, 2, 3]);
        ifaces.wifi.mask = u32::from_ne_bytes([255, 255, 255, 0]);
        copy_linux_name(&mut ifaces.wifi.linux_name, b"wlan0");
        let ip = |s: &str| s.parse::<std::net::Ipv6Addr>().unwrap().octets();
        let stable = ip("2001:db8:88::17");
        let temporary = ip("2001:db8:88::24:3");
        let local = ip("fd10::43");
        let mask = ip("ffff:ffff:ffff:ffff:ff00::");
        for bad in [b"wlan1".as_slice(), b"rmnet2", b"awdl0", b"lo"] {
            ifaces.add_wifi_v6(bad, ip("2001:db8:89::7"), mask);
        }
        for bad in ["::", "::1", "::ffff:192.0.2.33", "ff02::fb"] {
            ifaces.add_wifi_v6(b"wlan0", ip(bad), mask);
        }
        ifaces.add_wifi_v6(b"wlan0", ip("fe80::3"), MASK_IPV6_64);
        for addr in [stable, temporary, local, stable] {
            ifaces.add_wifi_v6(b"wlan0", addr, mask);
        }
        for (op, hdr) in [(3, 136), (6, 184)] {
            let idx = IFINDEX_WIFI as c_int;
            for af in [0, 30] {
                let list = fixture_rt_iflist(&ifaces, true, af, op, idx);
                let start = hdr + if af == 0 { 68 } else { 0 };
                let mut entries = list[start..].chunks_exact(76);
                assert_eq!(entries.len(), 4);
                assert_eq!(&entries.next().unwrap()[56..60], &[0xfe, 0x80, 0, 4]);
                for addr in [stable, temporary, local] {
                    let a = entries.next().unwrap();
                    assert_eq!(a[3], 0x0c);
                    assert_eq!(&a[12..14], &(IFINDEX_WIFI as u16).to_ne_bytes());
                    assert_eq!(&a[28..44], &mask);
                    assert_eq!(&a[56..72], &addr);
                    assert_eq!(&a[72..], &[0; 4]);
                }
            }
            assert_eq!(fixture_rt_iflist(&ifaces, true, 2, op, idx).len(), hdr + 68);
            assert!(fixture_rt_iflist(&ifaces, true, 30, op, IFINDEX_AWDL as c_int).is_empty());
        }
        ifaces.wifi.addr = 0;
        assert_eq!(fixture_rt_iflist(&ifaces, false, 30, 3, IFINDEX_WIFI as c_int).len(), 136);
    }

    #[test]
    fn awdl_iflist_contains_ethernet_identity_and_only_scoped_ipv6() {
        let idx = IFINDEX_AWDL as c_int;
        let mut ifaces = NetInterfaces::default();
        assert!(fixture_rt_iflist(&ifaces, false, 0, 6, idx).is_empty());
        let link_local = "fe80::1".parse::<std::net::Ipv6Addr>().unwrap().octets();
        ifaces.awdl = Some(AwdlIfInfo {
            mac: [2, 3, 4, 5, 6, 7],
            mtu: 1420,
            flags: 0x8843,
            ipv6_ll: Some((link_local, MASK_IPV6_64)),
        });
        let list = fixture_rt_iflist(&ifaces, false, 0, 6, idx);
        assert_eq!(list.len(), 184 + 76);
        assert_eq!(list[3], 0x12); // RTM_IFINFO2
        assert_eq!(&list[12..14], &(IFINDEX_AWDL as u16).to_ne_bytes());
        assert_eq!(&list[40..44], &1420u32.to_ne_bytes());
        assert_eq!(&list[168..179], b"awdl0\x02\x03\x04\x05\x06\x07");
        assert_eq!(list[184 + 3], 0x0c); // RTM_NEWADDR
        assert_eq!(&list[184 + 56..184 + 60], &[0xfe, 0x80, 0, 6]); // Embedded KAME scope.
        assert_eq!(fixture_rt_iflist(&ifaces, false, 2, 6, idx).len(), 184);
        assert!(encode_rt_dump_v4(&ifaces, 0, 1, 0).is_empty());
    }

    #[test]
    fn route_cellular_availability_is_explicit() {
        let mut ifaces = NetInterfaces::default();
        let route = || InterfaceList::Route { en0_powered: false, af: 0, op: 3, idx_filter: IFINDEX_CELL as c_int };
        assert!(encode_interfaces_with_baseband(&ifaces, route(), || false).is_empty());
        assert_eq!(encode_interfaces_with_baseband(&ifaces, route(), || true).len(), 136);
        ifaces.cell.addr = htonl(0xc0000201);
        let numbered = encode_interfaces_with_baseband(&ifaces, route(), || {
            panic!("numbered cellular interface must not query baseband")
        });
        assert_eq!(numbered.len(), 136 + 68);
    }

    #[test]
    fn ifconf_cellular_availability_is_explicit() {
        let mut ifaces = NetInterfaces::default();
        let listing = |ifaces: &NetInterfaces, available| {
            encode_interfaces_with_baseband(ifaces, InterfaceList::Ifconf { capacity: usize::MAX }, || available)
        };
        let absent = listing(&ifaces, false);
        let present = listing(&ifaces, true);
        assert!(!absent.windows(7).any(|name| name == b"pdp_ip0"));
        assert!(present.windows(7).any(|name| name == b"pdp_ip0"));
        assert_eq!(present.len(), absent.len() + 36);

        ifaces.cell.addr = htonl(0xc0000202);
        let numbered = encode_interfaces_with_baseband(&ifaces, InterfaceList::Ifconf { capacity: usize::MAX }, || {
            panic!("numbered cellular interface must not query baseband")
        });
        assert!(numbered.windows(7).any(|name| name == b"pdp_ip0"));
    }

    #[test]
    fn ifconf_exposes_only_complete_awdl_records_for_the_live_tap() {
        let mut ifaces = NetInterfaces::default();
        ifaces.wifi.addr = htonl(0xc0000201);
        let listing = |ifaces: &NetInterfaces, capacity| {
            encode_interfaces_with_baseband(ifaces, InterfaceList::Ifconf { capacity }, || false)
        };
        let before = listing(&ifaces, usize::MAX);
        assert!(!before.windows(5).any(|name| name == b"awdl0"));
        assert_eq!(link_sockaddr(&ifaces, b"awdl0"), None);
        assert_eq!(link_sockaddr(&ifaces, b"pdp_ip0"), None);
        let mut tap = AwdlIfInfo { mac: [2, 3, 4, 5, 6, 7], mtu: 1560, flags: 0x8843, ipv6_ll: None };
        ifaces.awdl = Some(tap);
        let unnumbered = listing(&ifaces, usize::MAX);
        assert_eq!(unnumbered.len(), before.len() + 36);
        assert_eq!(&unnumbered[before.len()..before.len() + 6], b"awdl0\0");
        assert_eq!(link_sockaddr(&ifaces, b"awdl0"), Some([6, 18, 2, 3, 4, 5, 6, 7, 0, 0, 0, 0, 0, 0, 0, 0]));
        let ip6 = "fe80::42".parse::<std::net::Ipv6Addr>().unwrap().octets();
        tap.ipv6_ll = Some((ip6, MASK_IPV6_64));
        ifaces.awdl = Some(tap);
        let full = listing(&ifaces, usize::MAX);
        assert_eq!(full.len(), unnumbered.len() + 44);
        let route = fixture_rt_iflist(&ifaces, true, 0, 3, IFINDEX_AWDL as c_int);
        assert_eq!(full[before.len() + 16], 20);
        assert_eq!(&full[before.len() + 17..unnumbered.len()], &route[113..132]); // same AF_LINK payload
        assert_eq!(&full[unnumbered.len() + 16..], &route[136 + 48..]); // scoped sockaddr_in6
        assert_eq!(&full[unnumbered.len() + 24..unnumbered.len() + 28], &[0xfe, 0x80, 0, 6]);
        assert_eq!(listing(&ifaces, full.len() - 1), unnumbered);
        assert_eq!(listing(&ifaces, unnumbered.len() - 1), before);
        assert_eq!(listing(&ifaces, full.len()), full);
        assert!(listing(&ifaces, 35).is_empty());
        assert_eq!(listing(&ifaces, 36), before[..36]);
        ifaces.awdl = None;
        assert_eq!(listing(&ifaces, usize::MAX), before);
    }

    #[test]
    fn interface_ioctls_report_link_addresses() {
        use crate::vm;
        use std::os::fd::AsRawFd;

        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let fd = socket.as_raw_fd();
        // SAFETY: mmap chooses a free page near the guest hint. Only the packed
        // request and its separate output region are accessed before munmap.
        let (link_handled, link_result, list_handled, list_result, first) = unsafe {
            let page = libc::mmap(
                (vm::kGuestLo + 0xa50000) as *mut _,
                vm::kPage as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            let arg = page as u64;
            assert!(vm::range_in_guest(arg, vm::kPage));
            let req = page.cast::<u8>();
            req.copy_from_nonoverlapping(b"lo0".as_ptr(), 3);
            let mut link = Sys::default();
            let link_handled = net_ioctl(fd, 0xc020699e, arg, &mut link); // SIOCGIFLLADDR
            req.cast::<i32>().write(256);
            req.add(4).cast::<u64>().write_unaligned(arg + 32);
            let mut list = Sys::default();
            let list_handled = net_ioctl(fd, 0xc00c6924, arg, &mut list); // SIOCGIFCONF
            let first = req.add(32 + 16).cast::<[u8; 2]>().read();
            libc::munmap(page, vm::kPage as usize);
            (link_handled, link, list_handled, list, first)
        };
        assert!(list_handled);
        assert_eq!(list_result, Sys::ok(0));
        assert_eq!((link_handled, first), (true, [20, 18]));
        assert_eq!(link_result, Sys::fail(d::EADDRNOTAVAIL_)); // lo0 has no MAC
    }

    #[test]
    fn layouts_match_linux_and_darwin() {
        assert_eq!(size_of::<nlmsghdr>(), 16);
        assert_eq!(size_of::<rtmsg>(), 12);
        assert_eq!(size_of::<Request>(), 44);
        assert_eq!(nlmsg_length(size_of::<rtmsg>()), 28);
        let mut sa = [0xffu8; 16];
        put_sin(&mut sa, htonl(0x7f000001));
        assert_eq!(sa, [16, 2, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        let info = NetIfInfo::default();
        assert_eq!(info.flags(), 0x8822);
        assert_eq!(NetIfInfo { addr: 1, ..info }.flags(), 0x8863);
    }

    #[test]
    fn sysctl_paths_that_touch_no_guest_memory() {
        // No length pointer: a size query with no buffer succeeds, a buffer without one is EFAULT.
        assert_eq!(read_blob(core::ptr::null(), 4, 0, 0), Sys::ok(0));
        assert_eq!(read_blob(core::ptr::null(), 4, 0x1000, 0), Sys::fail(d::EFAULT_));
        assert_eq!(net_mib(&[4, 17, 0, 0, 3, 0], 0, 0), Sys::ok(0)); // NET_RT_IFLIST
        assert_eq!(net_mib(&[4, 17, 0, 0, 99, 0], 0, 0), Sys::fail(d::ENOENT_));
        assert_eq!(net_mib(&[4, 18, 1, 1, 1], 0, 8), Sys::fail(d::ENOENT_)); // not NETLINK_GENERIC
        assert_eq!(net_mib(&[4, 2, 0], 0, 0), Sys::fail(d::ENOENT_));
        assert_eq!(net_route_write(-1, 0, 91), Sys::fail(d::EINVAL_));
        assert_eq!(net_route_write(-1, 0, 65536), Sys::fail(d::EINVAL_));
        let mut out = Sys::default();
        assert!(!net_ioctl(-1, 0x4004667f, 0, &mut out)); // FIONREAD: not an interface ioctl
        assert!(net_ioctl(-1, 0xc0206933, 0, &mut out)); // SIOCGIFMTU on a bad descriptor
        assert_eq!(out, Sys::fail(d::err(libc::EBADF)));
    }

    #[test]
    fn wifi_and_cellular_name_classification_and_uplink_state_parser() {
        assert!(is_wifi_linux_name(b"wlan0"));
        assert!(is_wifi_linux_name(b"swlan0"));
        assert!(!is_wifi_linux_name(b"rmnet_data0"));

        assert!(is_cell_linux_name(b"rmnet_data0"));
        assert!(is_cell_linux_name(b"v4-rmnet_data2"));
        assert!(is_cell_linux_name(b"ccmni0"));
        assert!(is_cell_linux_name(b"seth_lte0"));
        assert!(!is_cell_linux_name(b"wlan0"));
        assert!(!is_cell_linux_name(b"eth0"));

        assert_eq!(parse_mac_bytes(b"aa:bb:cc:dd:ee:ff\n"), Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]));
        assert_eq!(parse_mac_bytes(b"bad"), None);

        let state = b"primary=rmnet_data0\nwifi_ip=192.168.1.103\nwifi_mask=255.255.255.0\nwifi_gateway=192.168.1.1\nwifi_mtu=1500\nwifi_ssid=MyHome6E\nwifi_bssid=aa:bb:cc:dd:ee:01\nwifi_freq_mhz=5745\nwifi_rssi=-47\nwifi_rate_mbps=1200\ncell_ip=10.42.0.5\ncell_mask=255.255.255.252\ncell_mtu=1420\n";
        let hint = parse_uplink_state(state);
        assert!(hint.primary_cell);
        assert_eq!(hint.wifi_ip, u32::from_ne_bytes([192, 168, 1, 103]));
        assert_eq!(hint.wifi_gateway, u32::from_ne_bytes([192, 168, 1, 1]));
        assert_eq!(hint.wifi_mtu, 1500);
        assert_eq!(&hint.wifi_meta.ssid[..hint.wifi_meta.ssid_len as usize], b"MyHome6E");
        assert!(hint.wifi_meta.has_bssid);
        assert_eq!(hint.wifi_meta.bssid, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
        assert_eq!(hint.wifi_meta.freq_mhz, 5745);
        assert_eq!(hint.wifi_meta.rssi_dbm, -47);
        assert_eq!(hint.wifi_meta.rate_mbps, 1200);
        assert_eq!(hint.cell_ip, u32::from_ne_bytes([10, 42, 0, 5]));
        assert_eq!(hint.cell_mtu, 1420);

        let cell = NetIfInfo { addr: hint.cell_ip, ..NetIfInfo::default() };
        assert_eq!(cell.cell_flags(), 0x8051);
        assert_eq!(NetIfInfo::default().cell_flags(), 0x8010);
        assert_eq!(IFM_IEEE80211_AUTO, 0x80);
    }

    #[test]
    fn cellular_guest_add_and_delete_use_the_requested_ipv4_address() {
        let addr = htonl(0x0a2a0005);
        let mask = htonl(0xfffffffc);
        let mut req = [0u8; 64];
        req[..7].copy_from_slice(b"pdp_ip0");
        put_sin(&mut req[16..], addr);
        put_sin(&mut req[48..], mask);
        assert_eq!(pdp_update(SIOCAIFADDR, &req), Some((addr, Some(mask))));
        assert_eq!(pdp_update(SIOCAIFADDR, &req[..32]), None);
        assert_eq!(pdp_update(SIOCDIFADDR, &req[..32]), Some((addr, None)));
        req[17] = 30;
        assert_eq!(pdp_update(SIOCDIFADDR, &req[..32]), None);
        assert_eq!(pdp_update(SIOCAIFADDR, &req), None);
        put_sin(&mut req[16..], 0);
        assert_eq!(pdp_update(SIOCDIFADDR, &req[..32]), None);
        assert_eq!(pdp_update(SIOCAIFADDR, &req), None);
    }

    #[test]
    fn guest_pdp_unit_zero_has_its_own_link_and_no_foreign_route() {
        let addr = htonl(0x0a2a0005);
        let mask = htonl(0xfffffffc);
        let info = guest_pdp(addr, mask, htonl(0x0a000001), None);
        assert_eq!(crate::global::cbuf(&info.linux_name).to_bytes(), b"rmnet_data7");
        assert_eq!((info.addr, info.mask, info.gateway, info.mtu), (addr, mask, 0, 1500));
        assert_eq!(info.cell_flags(), 0x8051);
        assert!(!info.has_default);
        let primary = guest_pdp(addr, mask, addr, Some(1420));
        assert!(primary.has_default);
        assert_eq!(primary.mtu, 1420);
    }

    #[test]
    fn en0_flags_and_the_fallback_wifi_state_follow_the_radio() {
        assert_eq!(wifi::channel_of(2437), [1, 6, 0x0a]);
        assert_eq!(wifi::channel_of(5180), [1, 36, 0x12]);
        assert_eq!(wifi::channel_of(6175), [1, 45, 0x2012]);
        let caps = wifi::card_caps();
        assert_eq!(caps[0] & (1 << 2), 1 << 2); // AES
        assert_eq!(caps[1] & (1 << 6), 1 << 6); // WPA2 (bit 14)
        assert!(wifi::local_power(), "Wi-Fi power must default ON");

        let mut ifaces = NetInterfaces::default();
        ifaces.wifi_meta = WifiLinkMeta {
            ssid: {
                let mut s = [0u8; 32];
                s[..8].copy_from_slice(b"MyHome6E");
                s
            },
            ssid_len: 8,
            bssid: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            has_bssid: true,
            freq_mhz: 5745,
            rssi_dbm: -48,
            rate_mbps: 1200,
        };
        // No address: powered but not associated (IFF_UP without IFF_RUNNING); off: down.
        assert_eq!(en0_flags(&ifaces, true), 0x8823);
        assert_eq!(en0_flags(&ifaces, false), 0x8822);
        let st = fallback_wifi_state(&ifaces);
        assert_eq!((st.powered, st.link, st.ssid.len()), (true, wifi::LINK_IDLE, 0));
        assert_eq!(wifi::answer_get(wifi::IOC_SSID, &st), wifi::Answer::Err(d::ENOENT_));

        ifaces.wifi.addr = u32::from_ne_bytes([192, 168, 1, 103]);
        assert_eq!(en0_flags(&ifaces, true), 0x8863);
        assert_eq!(en0_flags(&ifaces, false), 0x8822, "radio off: down even while the address lingers");
        let st = fallback_wifi_state(&ifaces);
        assert_eq!(
            (st.link, st.ssid.as_slice(), st.bssid, st.freq_mhz),
            (wifi::LINK_UP, &b"MyHome6E"[..], [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01], 5745)
        );
        assert_eq!(wifi::answer_get(wifi::IOC_STATE, &st), wifi::Answer::Value(4));
        assert_eq!(wifi::answer_get(wifi::IOC_RATE, &st), wifi::Answer::Value(1200));
        let rec = wifi::current_network_record(&st, None, 123_456_789);
        assert_eq!((rec.len(), rec[0x60], &rec[0x61..0x69], &rec[28..34]), (2280, 8, &b"MyHome6E"[..], &st.bssid[..]));
        assert_eq!(u64::from_ne_bytes(rec[0x8d0..0x8d8].try_into().unwrap()), 123_456_789);
    }

    #[test]
    fn wifi_if_type_media_and_apple80211_ioctls_match_24b156_io80211() {
        // 24B156 IO80211 __getIfListCopy inspects SIOCGIFTYPE (IFT_ETHER=6, family=2, subfamily=3=WIFI)
        // and SIOCGIFMEDIA (IFM_TYPE(ifm_current/ifm_active) == IFM_IEEE80211 = 0x80 even while idle).
        assert_eq!(if_type_words(false, false), [6, 2, 3]);
        assert_eq!(if_type_words(true, false), [24, 1, 0]);
        assert_eq!(if_type_words(false, true), [255, 15, 0]);

        let idle_media = wifi_media_words(false);
        assert_eq!(idle_media, [IFM_IEEE80211_AUTO, 0, 1, IFM_IEEE80211_AUTO, 1]);
        assert_eq!(idle_media[0] & 0xe0, 0x80, "ifm_current must report IFM_IEEE80211 while idle");
        assert_eq!(idle_media[3] & 0xe0, 0x80, "ifm_active must stay IFM_IEEE80211 while idle");
        assert_eq!(wifi_media_words(true), [IFM_IEEE80211_AUTO, 0, 3, IFM_IEEE80211_AUTO, 1]);

        assert_eq!(apple80211_ioctl_is_set(0xc02869c9), Some(false));
        assert_eq!(apple80211_ioctl_is_set(0xc02c69c9), Some(false));
        assert_eq!(apple80211_ioctl_is_set(0x802869c8), Some(true));
        assert_eq!(apple80211_ioctl_is_set(0x802c69c8), Some(true));
        assert_eq!(apple80211_ioctl_is_set(0xc0206933), None);
    }

    #[test]
    fn multicast_flags_ioctls_ipv6_link_local_and_multicast_routes_match_darwin() {
        const IFF_BROADCAST: c_int = 0x0002;
        const IFF_MULTICAST: c_int = 0x8000;
        let mut ifaces = NetInterfaces::default();
        ifaces.wifi.addr = u32::from_ne_bytes([192, 168, 1, 103]);
        ifaces.wifi.mask = u32::from_ne_bytes([255, 255, 255, 0]);
        ifaces.wifi.gateway = u32::from_ne_bytes([192, 168, 1, 1]);
        ifaces.wifi.has_default = true;
        ifaces.primary_index = IFINDEX_WIFI;

        // en0 always advertises IFF_MULTICAST | IFF_BROADCAST across off, idle, and running states.
        for f in [en0_flags(&ifaces, true), en0_flags(&ifaces, false), NetIfInfo::default().flags()] {
            assert_eq!(f & (IFF_MULTICAST | IFF_BROADCAST), IFF_MULTICAST | IFF_BROADCAST);
        }

        // Darwin sockaddr_in6 KAME scope embedding for fe80::/10 link-local vs ::1 loopback.
        let mut sa6 = [0u8; 28];
        let ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0xd2, 0x7a, 0xff, 0xfe, 0x00, 0x00, 0x01];
        assert_eq!(ifaces.wifi.wifi_link_local(), None);
        ifaces.wifi.ipv6_ll = ll;
        ifaces.wifi.has_ipv6_ll = true;
        assert_eq!(ifaces.wifi.wifi_link_local(), Some((ll, MASK_IPV6_64)));
        put_sin6(&mut sa6, ll, IFINDEX_WIFI as u16);
        assert_eq!((sa6[0], sa6[1]), (28, 30));
        assert_eq!(&sa6[8..12], &[0xfe, 0x80, 0x00, IFINDEX_WIFI as u8], "KAME embedded scope id");
        let lo6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        put_sin6(&mut sa6, lo6, IFINDEX_LO as u16);
        assert_eq!(&sa6[8..24], &lo6, "non-link-local IPv6 must not embed scope id");

        // NET_RT_DUMP emits default + LAN subnet (192.168.1.0/24) + multicast (224.0.0.0/4) routes on en0,
        // while NET_RT_FLAGS with RTF_GATEWAY (0x2, idroid-dns's query) emits ONLY the gatewayed default route.
        let dump = encode_rt_dump_v4(&ifaces, 2, 1, 0);
        let mut dsts = Vec::new();
        let mut at = 0;
        while at + 92 <= dump.len() {
            let len = u16::from_ne_bytes([dump[at], dump[at + 1]]) as usize;
            let idx = u16::from_ne_bytes([dump[at + 4], dump[at + 5]]);
            let dst = [dump[at + 96], dump[at + 97], dump[at + 98], dump[at + 99]];
            dsts.push((idx, dst));
            at += len;
        }
        assert_eq!(at, dump.len());
        assert_eq!(
            dsts,
            vec![
                (IFINDEX_WIFI as u16, [0, 0, 0, 0]),
                (IFINDEX_WIFI as u16, [192, 168, 1, 0]),
                (IFINDEX_WIFI as u16, [224, 0, 0, 0]),
            ]
        );

        let gw_only = encode_rt_dump_v4(&ifaces, 2, 2, 0x2);
        let first_len = u16::from_ne_bytes([gw_only[0], gw_only[1]]) as usize;
        assert_eq!(gw_only.len(), first_len, "RTF_GATEWAY filter must return only the default gateway route");
        assert_eq!(&gw_only[96..100], &[0, 0, 0, 0]);

        // Loopback Linux<->Darwin index translation round-trips cleanly on any Linux host.
        let lo_linux = net_if_linux_index(IFINDEX_LO).expect("lo must exist on Linux");
        assert_eq!(net_if_darwin_index_for_linux(lo_linux), Some(IFINDEX_LO));
        assert_eq!(net_if_ipv4(IFINDEX_LO), Some(htonl(0x7f00_0001)));
        assert_eq!(net_if_darwin_index_for_linux(0), None);
    }
}
