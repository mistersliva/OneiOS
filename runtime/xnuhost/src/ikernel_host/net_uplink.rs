// SPDX-License-Identifier: MIT
//! Native Wi-Fi + Cellular uplink manager for `xnuhost --mode ikernel` takeover sessions.
//!
//! During `ikernel` takeover on Galaxy S24 Ultra, OneOS stops Android `zygote`/`system_server`, which brings `wlan0`
//! DOWN and stops `wpa_supplicant` while `vendor.wifi_hal_legacy`/`ext` and `netd` remain alive. Because `ikernel`
//! processes use direct Linux sockets (zero VM-exit/virtio-net overhead), and iOS is a separate OS that must NOT
//! inherit or auto-join Android/One UI's saved Wi-Fi networks, this module:
//!
//! 1. Ensures `wlan0` exists (via [`onebridges::wifi::chip`]) and is UP, opens the vendor AIDL
//!    [`onebridges::wifi::supplicant::Supplicant`] to disconnect/clear any leftover Android networks, and flushes any
//!    stale Android IPv4 address so `wlan0` starts clean and unassociated (`LINK_IDLE`, powered ON).
//! 2. Discovers any active cellular data interface (`rmnet_data*` via [`onecell::uplink::kind_of`]) and installs
//!    policy routing in a dedicated routing table ([`TABLE_IKERNEL`] = 208, [`RULE_PRIORITY`] = 16015) with Wi-Fi at
//!    metric 100 (once iOS joins) and Cellular at metric 200 (automatic failover / primary while Wi-Fi is idle),
//!    never touching `netd`'s own rules or tables.
//! 3. Disables 802.11 power-save via nl80211 (`NL80211_CMD_SET_POWER_SAVE`, `NL80211_ATTR_PS_STATE = 93`), raises
//!    TCP/socket buffer ceilings (`rmem_max`/`wmem_max`/`tcp_rmem`/`tcp_wmem` to >= 16 MiB, default buffers >= 1 MiB,
//!    `netdev_max_backlog` >= 4096), and pins the WLAN PCIe device's runtime PM `on` for 300-400+ Mbps Wi-Fi 6/6E/7
//!    throughput, saving every prior value to restore cleanly in [`NetUplink::stop`].
//! 4. Atomically writes `<scratch>/resolv.conf`, `<scratch>/uplink.state`, and `<root_parent>/network-v4` so
//!    `ikernel` (`bsd_net.rs`, `bsd_if.rs`) and `idroid-dns` immediately see live Wi-Fi, Cellular, and DNS state.
//! 5. Immediately serves iOS's live Wi-Fi control on `<scratch>/wifi.sock` ([`WifiControl`], client
//!    `runtime/ikernel/src/wifi.rs`) so iOS (`wifid` + Settings -> Wi-Fi) has 100% exclusive control over power,
//!    scanning, joining (open, WPA2-PSK, WPA3-SAE, transition), RFC 2131 DHCPv4 acquisition and renewal, table 208 routing,
//!    disconnecting, and Darwin kernel events (`KEV_IEEE80211_CLASS`, `KEV_DL_LINK_ON/OFF`,
//!    `KEV_INET_NEW_ADDR/ADDR_DELETED`).
//!
//! Way back to One UI: never grabs side keys, never runs realtime threads, never writes `/sys/power`, and restores
//! every route, `ip rule`, power-save state, sysctl, PCIe runtime PM, and supplicant handle on `stop()` / `Drop`.

use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError, Weak};

use super::awdl_link::{self, AwdlLink};
use super::bt_link::RadioCoex;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use onebridges::wifi::nl;
use onebridges::wifi::proto::{OwJoin, OW_SECURITY_AUTO, OW_SECURITY_OPEN};
use onebridges::wifi::supplicant::{security_parse, Event as SupEvent, Supplicant};
use onebridges::wifi::{chip, wlan};
use onecell::uplink::{kind_of, Kind as UplinkKind};
use xh_core::{loge, logi};

/// Dedicated Linux routing table owned exclusively by `ikernel` takeover sessions.
pub const TABLE_IKERNEL: u32 = 208;
/// Policy-routing rule priority: above Android `netd`'s default rules (19000/22000/32000), below `local` (0) and
/// explicit per-netId fwmark rules (10000..15000).
pub const RULE_PRIORITY: u32 = 16015;
/// Route metric for Wi-Fi (`wlan0`): preferred whenever Wi-Fi is up.
pub const WIFI_ROUTE_METRIC: u32 = 100;
/// Route metric for Cellular (`rmnet_data*`): failover behind Wi-Fi, or primary when Wi-Fi is down.
pub const CELL_ROUTE_METRIC: u32 = 200;
/// Minimum socket/TCP buffer ceiling (16 MiB) for 300-400+ Mbps Wi-Fi 6/6E/7 throughput across 30-80 ms WAN RTTs
/// (400 Mb/s x 80 ms = 4 MB in flight, with headroom for the receive window's overhead).
pub const HIGH_THROUGHPUT_BUF_BYTES: u64 = 16 * 1024 * 1024;
/// Minimum default socket buffer (1 MiB): sockets that never set SO_RCVBUF/SO_SNDBUF (UDP, QUIC).
pub const DEFAULT_SOCKET_BUF_BYTES: u64 = 1024 * 1024;
/// Minimum `netdev_max_backlog` (packets queued per CPU before the stack takes them).
pub const NETDEV_BACKLOG_MIN: u64 = 4096;

/// Copied host Wi-Fi files that older switch scripts may stage into `<scratch>/`;
/// unlinked immediately on start and again on `NetUplink::stop` / `Drop` without ever reading them.
const SCRATCH_CRED_FILES: [&str; 4] =
    ["WifiConfigStore.xml", "WifiConfigStore-legacy.xml", "wpa_supplicant.conf", "host-wifi-snapshot"];

// Generic netlink / nl80211 constants (<linux/netlink.h>, <linux/genetlink.h>, <linux/nl80211.h>).
const NETLINK_GENERIC: i32 = 16;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_MULTI: u16 = 2;
const NLM_F_ACK: u16 = 4;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLMSG_HDRLEN: usize = 16;
const GENL_HDRLEN: usize = 4;
const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const CTRL_ATTR_MCAST_GROUPS: u16 = 7;
const CTRL_ATTR_MCAST_GRP_NAME: u16 = 1;
const CTRL_ATTR_MCAST_GRP_ID: u16 = 2;
const SOL_NETLINK: i32 = 270;
const NETLINK_ADD_MEMBERSHIP: i32 = 1;

const NL80211_CMD_GET_INTERFACE: u8 = 5;
const NL80211_CMD_GET_STATION: u8 = 17;
const NL80211_CMD_GET_SCAN: u8 = 32;
const NL80211_CMD_TRIGGER_SCAN: u8 = 33;
const NL80211_CMD_NEW_SCAN_RESULTS: u8 = 34;
const NL80211_CMD_SCAN_ABORTED: u8 = 35;
const NL80211_CMD_SET_POWER_SAVE: u8 = 61;
const NL80211_CMD_GET_POWER_SAVE: u8 = 62;
const NL80211_ATTR_IFINDEX: u16 = 3;
const NL80211_ATTR_MAC: u16 = 6;
const NL80211_ATTR_STA_INFO: u16 = 21;
const NL80211_ATTR_WIPHY_FREQ: u16 = 38;
const NL80211_ATTR_SCAN_SSIDS: u16 = 45;
const NL80211_ATTR_BSS: u16 = 47;
const NL80211_ATTR_SSID: u16 = 52;
const NL80211_ATTR_PS_STATE: u16 = 93;
const NL80211_BSS_BSSID: u16 = 1;
const NL80211_BSS_FREQUENCY: u16 = 2;
const NL80211_BSS_BEACON_INTERVAL: u16 = 4;
const NL80211_BSS_CAPABILITY: u16 = 5;
const NL80211_BSS_INFORMATION_ELEMENTS: u16 = 6;
const NL80211_BSS_SIGNAL_MBM: u16 = 7;
const NL80211_BSS_SEEN_MS_AGO: u16 = 10;
const NL80211_STA_INFO_SIGNAL: u16 = 7;
const NL80211_STA_INFO_TX_BITRATE: u16 = 8;
const NL80211_RATE_INFO_BITRATE: u16 = 1;
const NL80211_RATE_INFO_BITRATE32: u16 = 5;
const NL80211_PS_DISABLED: u32 = 0;
const NL80211_PS_ENABLED: u32 = 1;

/// Maximum wait for one active nl80211 scan to emit `NEW_SCAN_RESULTS` / `SCAN_ABORTED`.
const ACTIVE_SCAN_TIMEOUT: Duration = Duration::from_secs(6);

// AF_PACKET / DHCPv4 constants.
const ETH_P_IP: u16 = 0x0800;
const DHCP_MAGIC: [u8; 4] = [0x63, 0x82, 0x53, 0x63];
const DHCP_DISCOVER: u8 = 1;
const DHCP_OFFER: u8 = 2;
const DHCP_REQUEST: u8 = 3;
const DHCP_ACK: u8 = 5;
const DHCP_NAK: u8 = 6;

const SIOCGIFFLAGS: u32 = 0x8913;
const SIOCSIFFLAGS: u32 = 0x8914;

/// Active IPv4 link parameters of one Linux network interface (`wlan0` or `rmnet_data*`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceLink {
    pub ifname: String,
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub netmask: Ipv4Addr,
    pub gateway: Option<Ipv4Addr>,
    pub mac: Option<[u8; 6]>,
    pub mtu: u32,
    pub dns: Vec<Ipv4Addr>,
    pub ssid: Option<String>,
    pub bssid: Option<[u8; 6]>,
    pub freq_mhz: Option<u32>,
    pub rssi_dbm: Option<i32>,
    pub rate_mbps: Option<u32>,
}

/// One visible Wi-Fi BSS returned by an nl80211 scan (`NL80211_CMD_GET_SCAN`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScannedBss {
    pub ssid: String,
    pub bssid: [u8; 6],
    pub rssi_dbm: i32,
    pub freq_mhz: u32,
    pub age_ms: u32,
    pub ies: Vec<u8>,
    /// Beacon interval (TU) and capability field (ESS, privacy, short slot ...) of the BSS.
    pub beacon_interval: u16,
    pub capability: u16,
}

/// Chosen uplink routing and DNS plan for the session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutePlan {
    pub wifi: Option<InterfaceLink>,
    pub cell: Option<InterfaceLink>,
    pub primary_ifname: Option<String>,
    pub dns: Vec<Ipv4Addr>,
}

/// Snapshot of the live session uplink written to `<scratch>/uplink.state` and exposed to `xnuhost`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UplinkInfo {
    pub wifi: Option<InterfaceLink>,
    pub cell: Option<InterfaceLink>,
    pub primary_ifname: Option<String>,
    pub dns: Vec<Ipv4Addr>,
    pub resolv_conf: String,
    pub uplink_state: String,
}

/// What [`NetUplink::stop`] must undo to leave One UI's networking completely clean.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestorePlan {
    pub scratch: String,
    pub installed_rule_v4: bool,
    pub installed_rule_v6: bool,
    pub assigned_wlan_ip: Option<(String, Ipv4Addr, u8)>,
    pub saved_allmulti: Option<(String, bool)>,
    pub saved_ps: Option<(String, u32)>,
    pub saved_sysctls: Vec<(String, String)>,
    /// The Wi-Fi PCIe device's runtime power management (`power/control`) before the session pinned it `on`.
    pub saved_runtime_pm: Vec<(String, String)>,
    pub started_chip: bool,
    pub wrote_network_v4: Option<String>,
    pub resolv_conf: String,
    pub uplink_state: String,
}
/// Active `ikernel` takeover network uplink handle. Stops and restores host state on [`NetUplink::stop`] or `Drop`.
///
/// It starts unassociated and serves iOS's live Wi-Fi control (power, scan, join, leave and the IEEE 802.11
/// kernel events) on `<scratch>/wifi.sock` ([`WifiControl`]); the radio itself ([`RealRadio`]) lives on the control's
/// worker thread and comes back to [`NetUplink::stop`] for the restore.
pub struct NetUplink {
    resolv_conf: String,
    uplink_state: String,
    control: Option<WifiControl>,
    awdl: Option<AwdlLink>,
    radio: Option<Box<dyn Radio>>,
    stopped: AtomicBool,
}

impl NetUplink {
    /// Starts the takeover uplink manager using the discovered primary Wi-Fi STA interface (falling back to `"wlan0"`),
    /// writing `<scratch>/resolv.conf` and `<scratch>/uplink.state` (and `<root_parent>/network-v4` when
    /// `root_parent` is given).
    pub fn start(scratch: &str, root_parent: Option<&str>, s24_ultra: bool) -> Option<Self> {
        let iface = onebridges::hw::treble::discover_wifi_iface("").unwrap_or_else(|| "wlan0".to_owned());
        Self::start_with_iface(&iface, scratch, root_parent, s24_ultra)
    }

    /// Starts the takeover uplink manager for a specific Wi-Fi interface name (normally `"wlan0"`).
    pub fn start_with_iface(ifname: &str, scratch: &str, root_parent: Option<&str>, s24_ultra: bool) -> Option<Self> {
        if scratch.is_empty() {
            return None;
        }
        if let Err(e) = std::fs::create_dir_all(scratch) {
            loge!("ikernel: net uplink: cannot create scratch {}: {}", scratch, e);
            return None;
        }

        let scratch_trimmed = scratch.trim_end_matches('/');
        let mut restore = RestorePlan {
            scratch: scratch_trimmed.to_owned(),
            resolv_conf: format!("{scratch_trimmed}/resolv.conf"),
            uplink_state: format!("{scratch_trimmed}/uplink.state"),
            ..RestorePlan::default()
        };

        // 0. Scrub any host Wi-Fi credential/snapshot files staged into `<scratch>/` without ever reading them:
        //    iOS is a separate OS and must not inherit or auto-join Android/One UI's Wi-Fi networks.
        scrub_copied_wifi_files(scratch_trimmed);

        // 1. Ensure Wi-Fi netdev exists (if One UI had Wi-Fi off at the switch, IWifi HAL can start it).
        let mut wlan_exists = wlan::present(ifname);
        if !wlan_exists && chip::ensure(ifname, chip::START_MS, || wlan::present(ifname)) {
            restore.started_chip = true;
            wlan_exists = true;
        }

        // 2. Prepare `wlan0` clean and unassociated (`LINK_IDLE`, powered ON) for exclusive iOS control:
        //    bring UP, clear any leftover Android supplicant networks and IPv4 address, disable 802.11 power-save
        //    (re-applied after iOS joins), and pin PCIe runtime PM.
        let sink = SupSink::new();
        let mut supplicant: Option<Supplicant> = None;
        let mut ps = PsOutcome::default();
        let mut rtpm = "n/a";

        if wlan_exists {
            if !iface_is_admin_up(ifname) {
                if let Err(rc) = set_iface_up(ifname) {
                    loge!("ikernel: net uplink: cannot bring {} UP (errno {})", ifname, -rc);
                }
            }
            // Supplicant::open() issues STA_DISCONNECT and removes One UI's saved networks so iOS gets a clean radio.
            supplicant = Supplicant::open(ifname, 8000, Some(sink.callback()));
            flush_iface_ipv4(ifname);
            ps = disable_power_save(ifname, &mut restore, false);
            rtpm = pin_wifi_runtime_pm(ifname, &mut restore);
        }

        // 3. Discover any active Cellular data interface (`rmnet_data*` / `v4-rmnet_data*`).
        let cell_link = discover_cellular_link();

        // 4. Collect Cellular DNS props (if active) and build the route/DNS plan (Wi-Fi starts idle for iOS).
        let extra_dns = if cell_link.is_some() {
            collect_android_dns_props(&["net.dns1", "net.dns2", "net.dns3", "net.dns4"])
        } else {
            Vec::new()
        };
        let plan = build_route_plan(None, cell_link, &extra_dns);

        // 5. Apply non-destructive TCP/socket throughput tuning (saved for restore on stop).
        let (saved_sysctls, tcp_tuned) = tune_tcp_sysctls();
        restore.saved_sysctls = saved_sysctls;

        // 6. Install dedicated policy routing (table 208, pref 16015) if Cellular is active now (re-applied when iOS
        //    joins Wi-Fi).
        if plan.cell.is_some() && apply_route_plan(&plan) {
            restore.installed_rule_v4 = true;
        }

        // 7. Write `<scratch>/resolv.conf`, `<scratch>/uplink.state`, and `<root_parent>/network-v4`.
        let info = write_plan_files(&plan, &mut restore, root_parent);
        log_uplink_summary(&info, wlan_exists, &ps, tcp_tuned, rtpm);

        // 8. Start `<scratch>/wifi.sock` immediately with `wlan0` powered ON and unassociated (`LINK_IDLE`) so iOS
        //    (`wifid` + Settings -> Wi-Fi) has 100% exclusive control over scanning, joining, and disconnecting.
        let initial = LiveWifi::from_link(wlan_exists, None, false, read_mac(ifname), host_country());
        let resolv_conf = restore.resolv_conf.clone();
        let uplink_state = restore.uplink_state.clone();
        let sock_path = format!("{scratch_trimmed}/{CTL_SOCK_NAME}");
        let radio: Box<dyn Radio> = Box::new(RealRadio {
            ifname: ifname.to_owned(),
            restore,
            supplicant,
            sink: sink.clone(),
            root_parent: root_parent.filter(|p| !p.is_empty()).map(str::to_owned),
            extra_dns,
            lease: None,
            acquiring: None,
            plan,
            torn_down: false,
        });
        let (control, radio) = match WifiControl::start(&sock_path, radio, initial, Vec::new()) {
            Ok(c) => {
                sink.forward_to(&c.ctl);
                logi!("ikernel: wifi control: listening on {} (power, scan, join, leave, 802.11 events)", sock_path);
                (Some(c), None)
            }
            Err((e, radio)) => {
                loge!("ikernel: wifi control: cannot listen on {}: {} (iOS sees the link read-only)", sock_path, e);
                (None, Some(radio))
            }
        };

        let awdl = control.as_ref().and_then(|control| {
            let mut mac = read_mac(ifname)?;
            mac[0] = (mac[0] | 2) & !1;
            mac[5] ^= 1;
            let ctl = control.ctl.clone();
            let state = move || {
                let live = ctl.live.lock().unwrap_or_else(PoisonError::into_inner);
                (live.powered, awdl_infra(&live))
            };
            match AwdlLink::start(
                ifname,
                scratch_trimmed,
                mac,
                host_country(),
                state,
                control.ctl.coex.clone(),
                s24_ultra,
            ) {
                Ok(link) => {
                    if let Some(link) = &link {
                        let _ = control.ctl.awdl_wake.set(link.wake.clone());
                        awdl_link::wake(link.wake.as_raw_fd());
                    }
                    link
                }
                Err(error) => {
                    loge!("ikernel: native awdl unavailable: {error}");
                    None
                }
            }
        });

        Some(Self { resolv_conf, uplink_state, control, awdl, radio, stopped: AtomicBool::new(false) })
    }

    /// The live Wi-Fi state iOS sees (power, link, network, address).
    pub fn live(&self) -> Option<LiveWifi> {
        self.control.as_ref().map(|c| c.ctl.live_snapshot())
    }

    pub(super) fn radio_coex(&self) -> Option<Arc<RadioCoex>> {
        self.awdl.as_ref()?;
        self.control.as_ref().map(|control| control.ctl.coex.clone())
    }

    pub fn resolv_conf_path(&self) -> &str {
        &self.resolv_conf
    }

    pub fn uplink_state_path(&self) -> &str {
        &self.uplink_state
    }

    /// Cleanly restores every route, `ip rule`, power-save setting, sysctl, and supplicant handle so One UI
    /// resumes Wi-Fi and Cellular seamlessly. Idempotent.
    pub fn stop(&mut self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        drop(self.awdl.take());
        // The control first: its worker owns the radio while it runs (and may be in a scan or a DHCP exchange).
        if let Some(control) = self.control.take() {
            self.radio = Some(control.stop());
        }
        if let Some(mut radio) = self.radio.take() {
            radio.teardown();
        }
        logi!("ikernel: net uplink: restored host routes, sysctls, and Wi-Fi state");
    }
}

impl Drop for NetUplink {
    fn drop(&mut self) {
        self.stop();
    }
}

fn log_uplink_summary(info: &UplinkInfo, wlan_exists: bool, ps: &PsOutcome, sysctl_tuned: bool, rtpm: &str) {
    let wifi = match &info.wifi {
        Some(w) => format!(
            "{} {}/{} gw={} ssid={}",
            w.ifname,
            w.ip,
            w.prefix,
            w.gateway.map_or_else(|| "direct".into(), |g| g.to_string()),
            w.ssid.as_deref().unwrap_or("?")
        ),
        None if wlan_exists => "idle (iOS controlled)".into(),
        None => "down".into(),
    };
    let cell = match &info.cell {
        Some(c) => format!(
            "{} {}/{} gw={}",
            c.ifname,
            c.ip,
            c.prefix,
            c.gateway.map_or_else(|| "direct".into(), |g| g.to_string())
        ),
        None => "down".into(),
    };
    let dns: Vec<String> = info.dns.iter().map(ToString::to_string).collect();
    logi!(
        "ikernel: net uplink: primary={} wifi=[{}] cell=[{}] dns=[{}] ps_off={} tcp_tuned={} rtpm={}",
        info.primary_ifname.as_deref().unwrap_or("none"),
        wifi,
        cell,
        dns.join(","),
        ps.describe(),
        if sysctl_tuned { "yes" } else { "no" },
        rtpm,
    );
}

/// What the 802.11 power-save change came to (`ps_off=` in the summary line).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PsOutcome {
    /// Power save is off now (it was, or our set worked).
    pub off: bool,
    /// The driver's state before (`NL80211_PS_*`), `None` when the get failed.
    pub before: Option<u32>,
    /// The set's error (negative errno) when it failed; 0 when no set was needed or it worked.
    pub set_err: i32,
    /// The set worked only on the second try (after the link settled).
    pub retried: bool,
}

impl PsOutcome {
    pub fn describe(&self) -> String {
        if self.off {
            return if self.retried { "yes(retry)".into() } else { "yes".into() };
        }
        format!(
            "no(get={} set_errno={})",
            self.before.map_or_else(|| "failed".into(), |s| s.to_string()),
            -self.set_err
        )
    }
}

/// Turns 802.11 power save off on `ifname`, saving the previous state for the restore.
/// When `retry_on_busy` is true (right after iOS joins a network), a transient EBUSY/EAGAIN/ETIMEDOUT is retried
/// once after the driver's post-connect bookkeeping settles; the outcome names any errno on failure.
fn disable_power_save(ifname: &str, restore: &mut RestorePlan, retry_on_busy: bool) -> PsOutcome {
    let mut out = PsOutcome::default();
    let Some(ifindex) = ifindex_of(ifname) else {
        out.set_err = -libc::ENODEV;
        return out;
    };
    out.before = nl80211_get_power_save(ifindex);
    if out.before == Some(NL80211_PS_DISABLED) {
        out.off = true;
        return out;
    }
    let mut rc = nl80211_set_power_save(ifindex, NL80211_PS_DISABLED);
    if retry_on_busy && matches!(rc, Err(e) if e == -libc::EBUSY || e == -libc::EAGAIN || e == -libc::ETIMEDOUT) {
        std::thread::park_timeout(Duration::from_millis(300));
        rc = nl80211_set_power_save(ifindex, NL80211_PS_DISABLED);
        out.retried = rc.is_ok();
    }
    match rc {
        Ok(()) => {
            out.off = true;
            if restore.saved_ps.is_none() {
                restore.saved_ps = Some((ifname.to_owned(), out.before.unwrap_or(NL80211_PS_ENABLED)));
            }
        }
        Err(e) => out.set_err = e,
    }
    out
}

/// Acquires an IPv4 lease via RFC 2131 DHCPv4 on `ifname` after iOS joins a Wi-Fi network and returns the configured
/// Wi-Fi link. Never reuses Android snapshots or `dhcp.wlan0.*` properties.
fn acquire_wifi_link(
    ifname: &str,
    joined_ssid: &str,
    joined_bssid: Option<[u8; 6]>,
    supplicant: Option<&Supplicant>,
    restore: &mut RestorePlan,
    timer: &mut Option<LeaseTimer>,
) -> Option<InterfaceLink> {
    let mut dhcp_dns: Vec<Ipv4Addr> = Vec::new();
    let mut cur_ip = query_iface_ipv4(ifname);
    let mut cur_gw = query_iface_gateway(ifname);

    if cur_ip.is_none() || cur_gw.is_none() {
        if let Some(mac) = read_mac(ifname) {
            let requested = cur_ip.map(|(ip, _, _)| ip);
            if let Some(lease) = run_dhcpv4(ifname, mac, requested, Duration::from_secs(6)) {
                let prefix = netmask_to_prefix(lease.netmask);
                if cur_ip.map(|(ip, _, pfx)| (ip, pfx)) != Some((lease.ip, prefix)) {
                    if !assign_ipv4(ifname, lease.ip, prefix) {
                        return None;
                    }
                    restore.assigned_wlan_ip = Some((ifname.to_owned(), lease.ip, prefix));
                }
                *timer = LeaseTimer::from_ack(&lease, Instant::now());
                cur_ip = Some((lease.ip, lease.netmask, prefix));
                if let Some(gw) = lease.router {
                    cur_gw = Some(gw);
                }
                dhcp_dns.extend(lease.dns);
            }
        }
    }

    let (ip, netmask, prefix) = cur_ip?;
    let nl_info = ifindex_of(ifname).map(nl80211_get_link_info).unwrap_or_default();
    let sup_poll = supplicant.and_then(|s| s.status(4).ok()).map(|st| st.poll);
    let sup_freq = supplicant.map(Supplicant::frequency).filter(|&f| f > 0);
    let ssid = nl_info.ssid.or_else(|| (!joined_ssid.is_empty()).then(|| joined_ssid.to_owned()));
    let bssid = nl_info.bssid.or(joined_bssid);
    let freq_mhz =
        nl_info.freq_mhz.or_else(|| sup_poll.map(|p| p[4]).filter(|&f| f > 0).map(|f| f as u32)).or(sup_freq);
    let rssi_dbm = nl_info.rssi_dbm.or_else(|| sup_poll.map(|p| p[1]).filter(|&r| r < 0 && r > -127));
    let rate_mbps = nl_info.rate_mbps.or_else(|| sup_poll.map(|p| p[2].max(p[3])).filter(|&r| r > 0).map(|r| r as u32));
    Some(InterfaceLink {
        ifname: ifname.to_owned(),
        ip,
        prefix,
        netmask,
        gateway: cur_gw,
        mac: read_mac(ifname),
        mtu: read_mtu(ifname).unwrap_or(1500),
        dns: dhcp_dns,
        ssid,
        bssid,
        freq_mhz,
        rssi_dbm,
        rate_mbps,
    })
}

/// Writes `<scratch>/resolv.conf`, `<scratch>/uplink.state` and `<root_parent>/network-v4` for `plan`; returns the
/// matching [`UplinkInfo`].
fn write_plan_files(plan: &RoutePlan, restore: &mut RestorePlan, root_parent: Option<&str>) -> UplinkInfo {
    let info = UplinkInfo {
        wifi: plan.wifi.clone(),
        cell: plan.cell.clone(),
        primary_ifname: plan.primary_ifname.clone(),
        dns: plan.dns.clone(),
        resolv_conf: restore.resolv_conf.clone(),
        uplink_state: restore.uplink_state.clone(),
    };
    if let Err(e) = write_atomic(&info.resolv_conf, format_resolv_conf(&info.dns).as_bytes()) {
        loge!("ikernel: net uplink: failed writing {}: {}", info.resolv_conf, e);
    }
    if let Err(e) = write_atomic(&info.uplink_state, format_uplink_state(&info).as_bytes()) {
        loge!("ikernel: net uplink: failed writing {}: {}", info.uplink_state, e);
    }
    if let Some(parent) = root_parent.filter(|p| !p.is_empty()) {
        let net_v4_path = format!("{}/network-v4", parent.trim_end_matches('/'));
        let blob = encode_network_v4(plan);
        if blob.is_empty() {
            if restore.wrote_network_v4.is_some() {
                let _ = std::fs::remove_file(&net_v4_path);
            }
        } else if write_atomic(&net_v4_path, &blob).is_ok() {
            restore.wrote_network_v4 = Some(net_v4_path);
        }
    }
    info
}

/// The regulatory country iOS is told (APPLE80211_IOC_COUNTRY_CODE): the vendor's Wi-Fi country property, else US.
fn host_country() -> [u8; 2] {
    for prop in ["ro.boot.wificountrycode", "persist.vendor.wifi.country_code", "gsm.operator.iso-country"] {
        if let Some(v) = getprop(prop) {
            let b = v.trim().as_bytes();
            if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1].is_ascii_alphabetic() {
                return [b[0].to_ascii_uppercase(), b[1].to_ascii_uppercase()];
            }
        }
    }
    *b"US"
}

// ---------------------------------------------------------------- pure parsers & planners

fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let parts: Vec<&str> = text.trim().split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

fn is_usable_dns(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() && !ip.is_broadcast()
}

/// Selects the active routing and DNS plan from live Wi-Fi and Cellular interface snapshots.
/// Wi-Fi is preferred when up; Cellular stays active as metric-200 failover or becomes primary when Wi-Fi is down.
pub fn build_route_plan(wifi: Option<InterfaceLink>, cell: Option<InterfaceLink>, extra_dns: &[Ipv4Addr]) -> RoutePlan {
    let primary_ifname = wifi.as_ref().map(|w| w.ifname.clone()).or_else(|| cell.as_ref().map(|c| c.ifname.clone()));

    let mut dns: Vec<Ipv4Addr> = Vec::new();
    let mut push_unique = |ip: Ipv4Addr| {
        if is_usable_dns(ip) && !dns.contains(&ip) && dns.len() < 4 {
            dns.push(ip);
        }
    };
    if let Some(w) = &wifi {
        for &ip in &w.dns {
            push_unique(ip);
        }
    } else if let Some(c) = &cell {
        for &ip in &c.dns {
            push_unique(ip);
        }
        // These are Android cellular properties captured at takeover. They
        // must not receive queries for the Wi-Fi LAN or outlive the link.
        for &ip in extra_dns {
            push_unique(ip);
        }
    }

    RoutePlan { wifi, cell, primary_ifname, dns }
}

/// Renders standard `resolv.conf` contents from the selected DNS servers.
pub fn format_resolv_conf(dns: &[Ipv4Addr]) -> String {
    let mut out = String::from("# Generated by OneiOS ikernel net_uplink\n");
    // Leave an explicit, empty takeover file while offline. No inferred
    // resolver from a router address, stale secondary link or public list.
    for ip in dns {
        out.push_str(&format!("nameserver {ip}\n"));
    }
    out
}

/// Renders `<scratch>/uplink.state` so `ikernel` (`bsd_if.rs`, `bsd_net.rs`) and diagnostics can read the
/// live Wi-Fi and Cellular uplink parameters cleanly.
pub fn format_uplink_state(info: &UplinkInfo) -> String {
    let mut s = String::new();
    if let Some(primary) = &info.primary_ifname {
        s.push_str(&format!("primary={primary}\n"));
    }
    if let Some(w) = &info.wifi {
        s.push_str(&format!("wifi_ifname={}\n", w.ifname));
        s.push_str(&format!("wifi_ip={}\n", w.ip));
        s.push_str(&format!("wifi_mask={}\n", w.netmask));
        s.push_str(&format!("wifi_prefix={}\n", w.prefix));
        s.push_str(&format!("wifi_mtu={}\n", w.mtu));
        if let Some(gw) = w.gateway {
            s.push_str(&format!("wifi_gateway={gw}\n"));
        }
        if let Some(ssid) = &w.ssid {
            let safe: String = ssid.chars().filter(|&c| c != '\n' && c != '\r').collect();
            s.push_str(&format!("wifi_ssid={safe}\n"));
        }
        if let Some(bssid) = w.bssid {
            s.push_str(&format!(
                "wifi_bssid={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\n",
                bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5]
            ));
        }
        if let Some(freq) = w.freq_mhz {
            s.push_str(&format!("wifi_freq_mhz={freq}\n"));
        }
        if let Some(rssi) = w.rssi_dbm {
            s.push_str(&format!("wifi_rssi={rssi}\n"));
        }
        if let Some(rate) = w.rate_mbps {
            s.push_str(&format!("wifi_rate_mbps={rate}\n"));
        }
    }
    if let Some(c) = &info.cell {
        s.push_str(&format!("cell_ifname={}\n", c.ifname));
        s.push_str(&format!("cell_ip={}\n", c.ip));
        s.push_str(&format!("cell_mask={}\n", c.netmask));
        s.push_str(&format!("cell_prefix={}\n", c.prefix));
        s.push_str(&format!("cell_mtu={}\n", c.mtu));
        if let Some(gw) = c.gateway {
            s.push_str(&format!("cell_gateway={gw}\n"));
        }
    }
    for (i, ip) in info.dns.iter().enumerate() {
        s.push_str(&format!("dns{}={ip}\n", i + 1));
    }
    s
}

/// Encodes `network-v4` records (`[addr, mask, gateway, has_default]` as 4x big-endian/network-order `u32`, matching
/// `runtime/ikernel/src/bsd_if.rs`).
pub fn encode_network_v4(plan: &RoutePlan) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    for link in [plan.wifi.as_ref(), plan.cell.as_ref()].into_iter().flatten() {
        out.extend_from_slice(&link.ip.octets());
        out.extend_from_slice(&link.netmask.octets());
        out.extend_from_slice(&link.gateway.unwrap_or(Ipv4Addr::UNSPECIFIED).octets());
        out.extend_from_slice(&1u32.to_be_bytes());
    }
    out
}

/// Computes the network address (`ip & mask`) for connected subnet routing.
pub fn subnet_network(ip: Ipv4Addr, netmask: Ipv4Addr) -> Ipv4Addr {
    let a = u32::from(ip) & u32::from(netmask);
    Ipv4Addr::from(a)
}

pub fn prefix_to_netmask(prefix: u8) -> Ipv4Addr {
    if prefix == 0 {
        Ipv4Addr::UNSPECIFIED
    } else if prefix >= 32 {
        Ipv4Addr::BROADCAST
    } else {
        Ipv4Addr::from(!0u32 << (32 - prefix))
    }
}

pub fn netmask_to_prefix(mask: Ipv4Addr) -> u8 {
    u32::from(mask).leading_ones() as u8
}

/// Produces the exact `ip` invocations to install policy routing for `plan` into [`TABLE_IKERNEL`].
pub fn plan_ip_commands(plan: &RoutePlan) -> Vec<Vec<String>> {
    let table = TABLE_IKERNEL.to_string();
    let pref = RULE_PRIORITY.to_string();
    let mut cmds: Vec<Vec<String>> = Vec::new();
    cmds.push(vec!["-4".into(), "route".into(), "flush".into(), "table".into(), table.clone()]);

    if let Some(w) = &plan.wifi {
        if w.prefix > 0 && w.prefix < 32 {
            let net = subnet_network(w.ip, w.netmask);
            cmds.push(vec![
                "-4".into(),
                "route".into(),
                "replace".into(),
                format!("{net}/{}", w.prefix),
                "dev".into(),
                w.ifname.clone(),
                "proto".into(),
                "kernel".into(),
                "scope".into(),
                "link".into(),
                "src".into(),
                w.ip.to_string(),
                "table".into(),
                table.clone(),
            ]);
        }
        // Route IPv4 multicast (mDNS 224.0.0.251:5353, SSDP, AirPlay/RAOP discovery) on-link out wlan0 so
        // multicast packets never hit a gatewayed default route or fail policy lookup in table 208.
        cmds.push(vec![
            "-4".into(),
            "route".into(),
            "replace".into(),
            "224.0.0.0/4".into(),
            "dev".into(),
            w.ifname.clone(),
            "scope".into(),
            "link".into(),
            "src".into(),
            w.ip.to_string(),
            "metric".into(),
            WIFI_ROUTE_METRIC.to_string(),
            "table".into(),
            table.clone(),
        ]);
        let mut def = vec!["-4".into(), "route".into(), "replace".into(), "default".into()];
        if let Some(gw) = w.gateway {
            def.push("via".into());
            def.push(gw.to_string());
        }
        def.extend([
            "dev".into(),
            w.ifname.clone(),
            "src".into(),
            w.ip.to_string(),
            "metric".into(),
            WIFI_ROUTE_METRIC.to_string(),
            "table".into(),
            table.clone(),
        ]);
        cmds.push(def);
    }

    if let Some(c) = &plan.cell {
        let metric = if plan.wifi.is_some() { CELL_ROUTE_METRIC } else { WIFI_ROUTE_METRIC };
        let mut def = vec!["-4".into(), "route".into(), "replace".into(), "default".into()];
        if let Some(gw) = c.gateway {
            def.push("via".into());
            def.push(gw.to_string());
        }
        def.extend([
            "dev".into(),
            c.ifname.clone(),
            "src".into(),
            c.ip.to_string(),
            "metric".into(),
            metric.to_string(),
            "table".into(),
            table.clone(),
        ]);
        cmds.push(def);
    }

    if plan.wifi.is_some() || plan.cell.is_some() {
        // Remove any stale rule with our exact selector before adding ours.
        cmds.push(vec![
            "-4".into(),
            "rule".into(),
            "del".into(),
            "from".into(),
            "all".into(),
            "lookup".into(),
            table.clone(),
            "pref".into(),
            pref.clone(),
        ]);
        cmds.push(vec![
            "-4".into(),
            "rule".into(),
            "add".into(),
            "from".into(),
            "all".into(),
            "lookup".into(),
            table,
            "pref".into(),
            pref,
        ]);
    }

    cmds
}

/// Produces the exact `ip -6` invocations to route IPv6 link-local (`fe80::/64`) and multicast (`ff00::/8`,
/// including Bonjour/mDNS `ff02::fb:5353`) out the active Wi-Fi interface in [`TABLE_IKERNEL`] above Android `netd`'s
/// rules. Returns an empty list while Wi-Fi is idle/unassociated.
pub fn plan_ip6_commands(plan: &RoutePlan) -> Vec<Vec<String>> {
    let Some(w) = &plan.wifi else {
        return Vec::new();
    };
    let table = TABLE_IKERNEL.to_string();
    let pref = RULE_PRIORITY.to_string();
    vec![
        vec!["-6".into(), "route".into(), "flush".into(), "table".into(), table.clone()],
        vec![
            "-6".into(),
            "route".into(),
            "replace".into(),
            "fe80::/64".into(),
            "dev".into(),
            w.ifname.clone(),
            "proto".into(),
            "kernel".into(),
            "metric".into(),
            "256".into(),
            "table".into(),
            table.clone(),
        ],
        vec![
            "-6".into(),
            "route".into(),
            "replace".into(),
            "ff00::/8".into(),
            "dev".into(),
            w.ifname.clone(),
            "metric".into(),
            "256".into(),
            "table".into(),
            table.clone(),
        ],
        vec![
            "-6".into(),
            "rule".into(),
            "del".into(),
            "from".into(),
            "all".into(),
            "lookup".into(),
            table.clone(),
            "pref".into(),
            pref.clone(),
        ],
        vec![
            "-6".into(),
            "rule".into(),
            "add".into(),
            "from".into(),
            "all".into(),
            "lookup".into(),
            table,
            "pref".into(),
            pref,
        ],
    ]
}

/// Produces the exact `ip` cleanup commands to undo [`plan_ip_commands`], [`plan_ip6_commands`], and any DHCP address
/// we added.
pub fn plan_cleanup_commands(restore: &RestorePlan) -> Vec<Vec<String>> {
    let table = TABLE_IKERNEL.to_string();
    let pref = RULE_PRIORITY.to_string();
    let mut cmds = Vec::new();
    if restore.installed_rule_v4 {
        cmds.push(vec![
            "-4".into(),
            "rule".into(),
            "del".into(),
            "from".into(),
            "all".into(),
            "lookup".into(),
            table.clone(),
            "pref".into(),
            pref.clone(),
        ]);
        cmds.push(vec!["-4".into(), "route".into(), "flush".into(), "table".into(), table.clone()]);
    }
    if restore.installed_rule_v6 {
        cmds.push(vec![
            "-6".into(),
            "rule".into(),
            "del".into(),
            "from".into(),
            "all".into(),
            "lookup".into(),
            table.clone(),
            "pref".into(),
            pref,
        ]);
        cmds.push(vec!["-6".into(), "route".into(), "flush".into(), "table".into(), table]);
    }
    if let Some((ref dev, ip, prefix)) = restore.assigned_wlan_ip {
        cmds.push(vec!["-4".into(), "addr".into(), "del".into(), format!("{ip}/{prefix}"), "dev".into(), dev.clone()]);
    }
    cmds
}

/// Parses the IPv4 default gateway for `ifname` from `ip -4 route show table all dev <ifname>` output.
pub fn parse_ip_route_gateway(output: &str, ifname: &str) -> Option<Ipv4Addr> {
    for line in output.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.first().copied() != Some("default") {
            continue;
        }
        let dev_matches =
            words.iter().position(|&w| w == "dev").and_then(|i| words.get(i + 1)).is_none_or(|&d| d == ifname);
        if !dev_matches {
            continue;
        }
        if let Some(gw) = words.iter().position(|&w| w == "via").and_then(|i| words.get(i + 1)) {
            if let Ok(ip) = gw.parse::<Ipv4Addr>() {
                if !ip.is_unspecified() {
                    return Some(ip);
                }
            }
        }
    }
    None
}

/// Ensures a `tcp_rmem` / `tcp_wmem` `"min default max"` triplet has `max >= min_max_bytes` without lowering any
/// existing value. Returns `None` if already >= `min_max_bytes` or unparseable.
pub fn tune_tcp_mem_triplet(text: &str, min_max_bytes: u64) -> Option<String> {
    let nums: Vec<u64> = text.split_whitespace().filter_map(|w| w.parse::<u64>().ok()).collect();
    if nums.len() != 3 || nums[2] >= min_max_bytes {
        return None;
    }
    let default_val = nums[1].max(262_144).min(min_max_bytes);
    Some(format!("{} {} {}\n", nums[0], default_val, min_max_bytes))
}

/// Restores saved sysctl values in reverse order using the provided writer.
pub fn restore_sysctls_with(saved: &[(String, String)], mut write_fn: impl FnMut(&str, &str)) {
    for (path, orig) in saved.iter().rev() {
        write_fn(path, orig);
    }
}

// ---------------------------------------------------------------- built-in RFC 2131 DHCPv4 codec

/// Parsed DHCPv4 lease from an OFFER or ACK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhcpLease {
    pub msg_type: u8,
    pub xid: u32,
    pub ip: Ipv4Addr,
    pub server_id: Option<Ipv4Addr>,
    pub lifetime: Option<u32>,
    pub renewal: Option<u32>,
    pub rebinding: Option<u32>,
    pub netmask: Ipv4Addr,
    pub router: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
}

/// A joined network without an address has no lease to expire. Retry on the
/// existing radio worker's deadline, independently of T1/T2 and association.
#[derive(Clone, Copy, Debug)]
struct AcquireRetry {
    at: Instant,
    delay: Duration,
}

impl AcquireRetry {
    fn failed(previous: Option<Self>, now: Instant) -> Self {
        let delay = previous.map_or(Duration::from_millis(500), |p| (p.delay * 2).min(Duration::from_secs(15)));
        Self { at: now + delay, delay }
    }
}

#[derive(Clone, Copy, Debug)]
struct LeaseTimer {
    server: Option<Ipv4Addr>,
    next: Instant,
    rebind: Instant,
    expires: Instant,
}

impl LeaseTimer {
    fn from_ack(ack: &DhcpLease, now: Instant) -> Option<Self> {
        let secs = ack.lifetime?;
        if secs == u32::MAX || secs == 0 {
            return None;
        }
        let lifetime = Duration::from_secs(u64::from(secs));
        let (t1, t2) = match (ack.renewal, ack.rebinding) {
            (Some(a), Some(b)) if 0 < a && a < b && b < secs => {
                (Duration::from_secs(a.into()), Duration::from_secs(b.into()))
            }
            (Some(a), None) if a > 0 && Duration::from_secs(a.into()) < lifetime * 7 / 8 => {
                (Duration::from_secs(a.into()), lifetime * 7 / 8)
            }
            (None, Some(b)) if b > secs / 2 && b < secs => (lifetime / 2, Duration::from_secs(b.into())),
            _ => (lifetime / 2, lifetime * 7 / 8),
        };
        logi!("ikernel: wifi control: DHCP lease {}s, renew {}s, rebind {}s", secs, t1.as_secs(), t2.as_secs());
        Some(Self { server: ack.server_id, next: now + t1, rebind: now + t2, expires: now + lifetime })
    }

    fn retry(&mut self, sent: Instant) {
        let boundary = if sent < self.rebind { self.rebind } else { self.expires };
        self.next = boundary.min(sent + (boundary.saturating_duration_since(sent) / 2).max(Duration::from_secs(60)));
    }
}

fn ip_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, remainder) = data.as_chunks::<2>();
    for &chunk in chunks {
        sum += u32::from(u16::from_be_bytes(chunk));
    }
    if let Some(&last) = remainder.first() {
        sum += u32::from(last) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds an Ethernet + IPv4 + UDP (68 -> 67) broadcast DHCPv4 DISCOVER or REQUEST frame.
pub fn dhcp_build_frame(
    mac: [u8; 6],
    xid: u32,
    msg_type: u8,
    requested_ip: Option<Ipv4Addr>,
    server_id: Option<Ipv4Addr>,
) -> Vec<u8> {
    let mut bootp = vec![0u8; 240];
    bootp[0] = 1; // BOOTREQUEST
    bootp[1] = 1; // Ethernet
    bootp[2] = 6; // HLEN
    bootp[4..8].copy_from_slice(&xid.to_be_bytes());
    bootp[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // BROADCAST flag so replies arrive without IP yet
    bootp[28..34].copy_from_slice(&mac);
    bootp[236..240].copy_from_slice(&DHCP_MAGIC);
    // Option 53: DHCP Message Type
    bootp.extend_from_slice(&[53, 1, msg_type]);
    // Option 61: Client Identifier (type 1 + MAC)
    bootp.extend_from_slice(&[61, 7, 1]);
    bootp.extend_from_slice(&mac);
    if let Some(ip) = requested_ip {
        bootp.extend_from_slice(&[50, 4]);
        bootp.extend_from_slice(&ip.octets());
    }
    if let Some(sid) = server_id {
        bootp.extend_from_slice(&[54, 4]);
        bootp.extend_from_slice(&sid.octets());
    }
    // Include lease lifetime, renewal time (T1) and rebinding time (T2).
    bootp.extend_from_slice(&[55, 7, 1, 3, 6, 26, 51, 58, 59]);
    bootp.push(255); // End
    if bootp.len() < 300 {
        bootp.resize(300, 0);
    }

    let udp_len = (8 + bootp.len()) as u16;
    let ip_len = 20 + udp_len;
    let mut frame = Vec::with_capacity(14 + usize::from(ip_len));
    frame.extend_from_slice(&[0xff; 6]); // Broadcast dst MAC
    frame.extend_from_slice(&mac);
    frame.extend_from_slice(&ETH_P_IP.to_be_bytes());
    // IPv4 header
    let ip_off = frame.len();
    frame.extend_from_slice(&[0x45, 0x00]);
    frame.extend_from_slice(&ip_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 64, 17, 0x00, 0x00]);
    frame.extend_from_slice(&[0, 0, 0, 0]);
    frame.extend_from_slice(&[255, 255, 255, 255]);
    let csum = ip_checksum(&frame[ip_off..ip_off + 20]);
    frame[ip_off + 10..ip_off + 12].copy_from_slice(&csum.to_be_bytes());
    // UDP header (68 -> 67, checksum 0 allowed for IPv4 UDP)
    frame.extend_from_slice(&68u16.to_be_bytes());
    frame.extend_from_slice(&67u16.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(&bootp);
    frame
}

/// Parses an Ethernet + IPv4 + UDP (67 -> 68) DHCPv4 reply matching `expected_xid` and `expected_mac`.
pub fn dhcp_parse_reply(frame: &[u8], expected_xid: u32, expected_mac: [u8; 6]) -> Option<DhcpLease> {
    if frame.len() < 14 + 20 + 8 + 240 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != ETH_P_IP {
        return None;
    }
    let ip = &frame[14..];
    if (ip[0] >> 4) != 4 || ip[9] != 17 {
        return None;
    }
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if ihl < 20 || total_len < ihl + 8 + 240 || total_len > ip.len() {
        return None;
    }
    let udp = &ip[ihl..total_len];
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    if src_port != 67 || dst_port != 68 {
        return None;
    }
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    parse_bootp(udp.get(8..udp_len)?, expected_xid, expected_mac)
}

fn parse_bootp(bootp: &[u8], expected_xid: u32, expected_mac: [u8; 6]) -> Option<DhcpLease> {
    if bootp.len() < 240 || bootp[0] != 2 || bootp[236..240] != DHCP_MAGIC {
        return None;
    }
    let xid = u32::from_be_bytes(bootp[4..8].try_into().ok()?);
    if xid != expected_xid || bootp[28..34] != expected_mac {
        return None;
    }
    let yiaddr = Ipv4Addr::new(bootp[16], bootp[17], bootp[18], bootp[19]);
    let (mut lifetime, mut renewal, mut rebinding) = (None, None, None);
    let mut msg_type = 0u8;
    let mut server_id = None;
    let mut netmask = Ipv4Addr::new(255, 255, 255, 0);
    let mut router = None;
    let mut dns = Vec::new();
    let mut i = 240;
    while i < bootp.len() {
        let opt = bootp[i];
        i += 1;
        if opt == 0 {
            continue;
        }
        if opt == 255 {
            break;
        }
        if i >= bootp.len() {
            return None;
        }
        let olen = usize::from(bootp[i]);
        i += 1;
        if i + olen > bootp.len() {
            return None;
        }
        let data = &bootp[i..i + olen];
        match opt {
            53 if olen == 1 => msg_type = data[0],
            51 => lifetime = Some(u32::from_be_bytes(data.try_into().ok()?)),
            58 => renewal = Some(u32::from_be_bytes(data.try_into().ok()?)),
            59 => rebinding = Some(u32::from_be_bytes(data.try_into().ok()?)),
            54 if olen == 4 => server_id = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3])),
            1 if olen == 4 => netmask = Ipv4Addr::new(data[0], data[1], data[2], data[3]),
            3 if olen >= 4 => router = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3])),
            6 if olen >= 4 => {
                dns.extend(data.as_chunks::<4>().0.iter().copied().map(Ipv4Addr::from));
            }
            _ => {}
        }
        i += olen;
    }
    if msg_type == 0 || (msg_type != DHCP_NAK && (yiaddr.is_unspecified() || lifetime == Some(0))) {
        return None;
    }
    // An incomplete ACK must not turn a finite lease into an untracked address.
    // An explicit 0xffffffff lifetime is the permanent-lease case.
    if msg_type == DHCP_ACK && (lifetime.is_none() || server_id.is_none()) {
        return None;
    }
    Some(DhcpLease { msg_type, xid, ip: yiaddr, server_id, lifetime, renewal, rebinding, netmask, router, dns })
}

// ---------------------------------------------------------------- host Linux/Android I/O

fn write_atomic(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

fn run_cmd_stdout(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin)
        .env("PATH", "/system/bin:/vendor/bin:/sbin:/usr/sbin:/bin:/usr/bin")
        .args(args)
        .output()
        .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn run_ip(args: &[String]) -> bool {
    Command::new("ip")
        .env("PATH", "/system/bin:/vendor/bin:/sbin:/usr/sbin:/bin:/usr/bin")
        .args(args)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn getprop(name: &str) -> Option<String> {
    let text = run_cmd_stdout("getprop", &[name])?;
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn getprop_ipv4(name: &str) -> Option<Ipv4Addr> {
    getprop(name)?.parse::<Ipv4Addr>().ok().filter(|ip| !ip.is_unspecified())
}

fn collect_android_dns_props(names: &[&str]) -> Vec<Ipv4Addr> {
    names.iter().filter_map(|n| getprop_ipv4(n)).collect()
}

/// Unlinks any copied host Wi-Fi credential/snapshot files from `scratch`. Safe and idempotent.
pub fn scrub_copied_wifi_files(scratch: &str) {
    if scratch.is_empty() {
        return;
    }
    let dir = scratch.trim_end_matches('/');
    for name in SCRATCH_CRED_FILES {
        let _ = std::fs::remove_file(format!("{dir}/{name}"));
    }
}

fn ifindex_of(ifname: &str) -> Option<u32> {
    let c = CString::new(ifname).ok()?;
    // SAFETY: `c` is a valid NUL-terminated C string.
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    (idx != 0).then_some(idx)
}

fn read_mac(ifname: &str) -> Option<[u8; 6]> {
    let text = std::fs::read_to_string(format!("/sys/class/net/{ifname}/address")).ok()?;
    parse_mac(&text)
}

fn read_mtu(ifname: &str) -> Option<u32> {
    std::fs::read_to_string(format!("/sys/class/net/{ifname}/mtu")).ok()?.trim().parse::<u32>().ok()
}

fn iface_has_carrier(ifname: &str) -> bool {
    let oper = std::fs::read_to_string(format!("/sys/class/net/{ifname}/operstate")).unwrap_or_default();
    let carrier = std::fs::read_to_string(format!("/sys/class/net/{ifname}/carrier")).unwrap_or_default();
    oper.trim() == "up" && carrier.trim() == "1"
}

fn iface_is_admin_up(ifname: &str) -> bool {
    let Ok(fd) = open_sock(libc::AF_INET, libc::SOCK_DGRAM, 0) else { return false };
    let mut req = [0u8; 40];
    let n = ifname.len().min(15);
    req[..n].copy_from_slice(&ifname.as_bytes()[..n]);
    // SAFETY: valid AF_INET socket and 40-byte ifreq buffer for SIOCGIFFLAGS.
    if unsafe { libc::ioctl(fd.as_raw_fd(), SIOCGIFFLAGS as _, req.as_mut_ptr()) } != 0 {
        return false;
    }
    let flags = i16::from_ne_bytes([req[16], req[17]]);
    (i32::from(flags) & libc::IFF_UP) != 0
}

fn set_iface_up(ifname: &str) -> Result<(), i32> {
    let fd = open_sock(libc::AF_INET, libc::SOCK_DGRAM, 0)?;
    let mut req = [0u8; 40];
    let n = ifname.len().min(15);
    req[..n].copy_from_slice(&ifname.as_bytes()[..n]);
    // SAFETY: valid AF_INET socket and 40-byte ifreq buffer for SIOCGIFFLAGS / SIOCSIFFLAGS.
    unsafe {
        if libc::ioctl(fd.as_raw_fd(), SIOCGIFFLAGS as _, req.as_mut_ptr()) != 0 {
            return Err(-std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
        }
        let mut flags = i16::from_ne_bytes([req[16], req[17]]);
        flags |= (libc::IFF_UP | libc::IFF_MULTICAST) as i16;
        req[16..18].copy_from_slice(&flags.to_ne_bytes());
        if libc::ioctl(fd.as_raw_fd(), SIOCSIFFLAGS as _, req.as_mut_ptr()) != 0 {
            return Err(-std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
        }
    }
    Ok(())
}

/// Sets or clears `IFF_ALLMULTI` on `ifname` (keeping `IFF_MULTICAST` set), returning the prior `IFF_ALLMULTI` state.
/// On Qualcomm WCN785x (`kiwi_v2`) while Android's `WifiManager.MulticastLock` is absent, enabling `IFF_ALLMULTI`
/// while Wi-Fi is associated ensures firmware RX multicast filters pass mDNS (`224.0.0.251`, `ff02::fb`) and AirPlay
/// advertisements to userland sockets; `RestorePlan` restores the prior state on leave/teardown.
fn set_iface_allmulti(ifname: &str, enable: bool) -> Result<bool, i32> {
    let fd = open_sock(libc::AF_INET, libc::SOCK_DGRAM, 0)?;
    let mut req = [0u8; 40];
    let n = ifname.len().min(15);
    req[..n].copy_from_slice(&ifname.as_bytes()[..n]);
    // SAFETY: valid AF_INET socket and 40-byte ifreq buffer for SIOCGIFFLAGS / SIOCSIFFLAGS.
    unsafe {
        if libc::ioctl(fd.as_raw_fd(), SIOCGIFFLAGS as _, req.as_mut_ptr()) != 0 {
            return Err(-std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
        }
        let mut flags = i16::from_ne_bytes([req[16], req[17]]);
        let was = (i32::from(flags) & libc::IFF_ALLMULTI) != 0;
        if enable {
            flags |= (libc::IFF_ALLMULTI | libc::IFF_MULTICAST) as i16;
        } else {
            flags &= !(libc::IFF_ALLMULTI as i16);
        }
        req[16..18].copy_from_slice(&flags.to_ne_bytes());
        if libc::ioctl(fd.as_raw_fd(), SIOCSIFFLAGS as _, req.as_mut_ptr()) != 0 {
            return Err(-std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
        }
        Ok(was)
    }
}

fn open_sock(domain: i32, ty: i32, proto: i32) -> Result<OwnedFd, i32> {
    // SAFETY: creates a new socket with SOCK_CLOEXEC, owned by Returned OwnedFd.
    let fd = unsafe { libc::socket(domain, ty | libc::SOCK_CLOEXEC, proto) };
    if fd < 0 {
        return Err(-std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
    }
    // SAFETY: `fd` is a newly created open file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn query_iface_ipv4(ifname: &str) -> Option<(Ipv4Addr, Ipv4Addr, u8)> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` initializes `list`; freed before returning.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return None;
    }
    let mut found = None;
    let mut cur = list;
    while !cur.is_null() {
        // SAFETY: `cur` is a valid node in the linked list returned by `getifaddrs`.
        let ia = unsafe { &*cur };
        cur = ia.ifa_next;
        if ia.ifa_name.is_null() || ia.ifa_addr.is_null() || ia.ifa_netmask.is_null() {
            continue;
        }
        // SAFETY: `ifa_name` is a valid NUL-terminated interface name from the kernel.
        let name = unsafe { CStr::from_ptr(ia.ifa_name) }.to_str().unwrap_or("");
        if name != ifname {
            continue;
        }
        // SAFETY: checked non-null `ifa_addr` and `ifa_netmask`.
        let family = unsafe { (*ia.ifa_addr).sa_family } as i32;
        if family != libc::AF_INET {
            continue;
        }
        // SAFETY: `family == AF_INET` guarantees `sockaddr_in` layout.
        let sin = unsafe { &*(ia.ifa_addr.cast::<libc::sockaddr_in>()) };
        // SAFETY: `family == AF_INET` guarantees netmask uses `sockaddr_in` layout.
        let mask_sin = unsafe { &*(ia.ifa_netmask.cast::<libc::sockaddr_in>()) };
        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
        if ip.is_unspecified() || ip.is_loopback() || ip.is_link_local() {
            continue;
        }
        let mask = Ipv4Addr::from(u32::from_be(mask_sin.sin_addr.s_addr));
        found = Some((ip, mask, netmask_to_prefix(mask)));
        break;
    }
    // SAFETY: matches the successful `getifaddrs` call above.
    unsafe { libc::freeifaddrs(list) };
    found
}

fn query_iface_gateway(ifname: &str) -> Option<Ipv4Addr> {
    let out = run_cmd_stdout("ip", &["-4", "route", "show", "table", "all", "dev", ifname])?;
    parse_ip_route_gateway(&out, ifname)
}

fn assign_ipv4(ifname: &str, ip: Ipv4Addr, prefix: u8) -> bool {
    run_ip(&["-4".into(), "addr".into(), "replace".into(), format!("{ip}/{prefix}"), "dev".into(), ifname.into()])
}

/// Removes any leftover host IPv4 addresses on `ifname` so iOS starts with a clean, unassociated Wi-Fi interface.
fn flush_iface_ipv4(ifname: &str) {
    for _ in 0..8 {
        let Some((ip, _, prefix)) = query_iface_ipv4(ifname) else { break };
        if !run_ip(&["-4".into(), "addr".into(), "del".into(), format!("{ip}/{prefix}"), "dev".into(), ifname.into()]) {
            break;
        }
    }
}

fn discover_cellular_link() -> Option<InterfaceLink> {
    let data_prefix = getprop("ril.data.intfprefix");
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` initializes `list`; freed before returning.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return None;
    }
    let mut candidates: Vec<(String, Ipv4Addr, Ipv4Addr, u8)> = Vec::new();
    let mut cur = list;
    while !cur.is_null() {
        // SAFETY: valid node in `getifaddrs` list.
        let ia = unsafe { &*cur };
        cur = ia.ifa_next;
        if ia.ifa_name.is_null() || ia.ifa_addr.is_null() || ia.ifa_netmask.is_null() {
            continue;
        }
        if (ia.ifa_flags & libc::IFF_UP as u32) == 0 {
            continue;
        }
        // SAFETY: `ifa_name` is a NUL-terminated kernel string.
        let name = unsafe { CStr::from_ptr(ia.ifa_name) }.to_str().unwrap_or("");
        if kind_of(name, data_prefix.as_deref()) != UplinkKind::Cellular {
            continue;
        }
        // SAFETY: `ifa_addr` is non-null.
        if unsafe { (*ia.ifa_addr).sa_family } as i32 != libc::AF_INET {
            continue;
        }
        // SAFETY: `AF_INET` guarantees `sockaddr_in` layout.
        let sin = unsafe { &*(ia.ifa_addr.cast::<libc::sockaddr_in>()) };
        // SAFETY: `AF_INET` netmask has `sockaddr_in` layout.
        let mask_sin = unsafe { &*(ia.ifa_netmask.cast::<libc::sockaddr_in>()) };
        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
        if ip.is_unspecified() || ip.is_loopback() || ip.is_link_local() {
            continue;
        }
        let mask = Ipv4Addr::from(u32::from_be(mask_sin.sin_addr.s_addr));
        candidates.push((name.to_owned(), ip, mask, netmask_to_prefix(mask)));
    }
    // SAFETY: matches the successful `getifaddrs` call above.
    unsafe { libc::freeifaddrs(list) };

    // Prefer CLAT `v4-rmnet*` if present (provides IPv4 on IPv6-only carriers), otherwise lowest-numbered rmnet.
    candidates.sort_by(|a, b| {
        let a_clat = a.0.starts_with("v4-");
        let b_clat = b.0.starts_with("v4-");
        b_clat.cmp(&a_clat).then_with(|| a.0.cmp(&b.0))
    });
    let (ifname, ip, netmask, prefix) = candidates.into_iter().next()?;
    let gateway = query_iface_gateway(&ifname);
    let dns = collect_android_dns_props(&[
        &format!("net.{ifname}.dns1"),
        &format!("net.{ifname}.dns2"),
        "vendor.ril.data.dns1",
        "vendor.ril.data.dns2",
    ]);
    Some(InterfaceLink {
        mtu: read_mtu(&ifname).unwrap_or(1500),
        ifname,
        ip,
        prefix,
        netmask,
        gateway,
        mac: None,
        dns,
        ssid: None,
        bssid: None,
        freq_mhz: None,
        rssi_dbm: None,
        rate_mbps: None,
    })
}

fn apply_route_plan(plan: &RoutePlan) -> bool {
    let mut ok = true;
    for cmd in plan_ip_commands(plan) {
        let is_del = cmd.get(1).map(String::as_str) == Some("rule") && cmd.get(2).map(String::as_str) == Some("del");
        if !run_ip(&cmd) && !is_del {
            ok = false;
        }
    }
    ok
}

fn apply_ip6_route_plan(plan: &RoutePlan) -> bool {
    let cmds = plan_ip6_commands(plan);
    if cmds.is_empty() {
        return false;
    }
    let mut ok = true;
    for cmd in cmds {
        let is_del = cmd.get(1).map(String::as_str) == Some("rule") && cmd.get(2).map(String::as_str) == Some("del");
        if !run_ip(&cmd) && !is_del {
            ok = false;
        }
    }
    ok
}

/// The scalar networking sysctls the session raises to at least these values (never lowers one), restored on stop:
/// 16 MiB socket buffer ceilings, 1 MiB default socket buffers (UDP/QUIC sockets that never ask for more), and a
/// 4096-packet receive backlog so a 300-400 Mb/s burst from the Wi-Fi driver's NAPI is not dropped before TCP sees
/// it.
pub const SYSCTL_FLOORS: [(&str, u64); 5] = [
    ("/proc/sys/net/core/rmem_max", HIGH_THROUGHPUT_BUF_BYTES),
    ("/proc/sys/net/core/wmem_max", HIGH_THROUGHPUT_BUF_BYTES),
    ("/proc/sys/net/core/rmem_default", DEFAULT_SOCKET_BUF_BYTES),
    ("/proc/sys/net/core/wmem_default", DEFAULT_SOCKET_BUF_BYTES),
    ("/proc/sys/net/core/netdev_max_backlog", NETDEV_BACKLOG_MIN),
];

/// The new text for a scalar sysctl that is below `floor`; None when it is at or above it (or unreadable).
pub fn raise_scalar_sysctl(text: &str, floor: u64) -> Option<String> {
    let v = text.trim().parse::<u64>().ok()?;
    (v < floor).then(|| format!("{floor}\n"))
}

fn tune_tcp_sysctls() -> (Vec<(String, String)>, bool) {
    let mut saved = Vec::new();
    let mut checked = 0u32;
    let mut ok = 0u32;
    for (path, floor) in SYSCTL_FLOORS {
        let Ok(orig) = std::fs::read_to_string(path) else { continue };
        checked += 1;
        match raise_scalar_sysctl(&orig, floor) {
            None => ok += u32::from(orig.trim().parse::<u64>().is_ok()),
            Some(new) => {
                if std::fs::write(path, &new).is_ok() {
                    saved.push((path.to_owned(), orig));
                    ok += 1;
                }
            }
        }
    }
    for path in ["/proc/sys/net/ipv4/tcp_rmem", "/proc/sys/net/ipv4/tcp_wmem"] {
        if let Ok(orig) = std::fs::read_to_string(path) {
            checked += 1;
            if let Some(tuned) = tune_tcp_mem_triplet(&orig, HIGH_THROUGHPUT_BUF_BYTES) {
                if std::fs::write(path, &tuned).is_ok() {
                    saved.push((path.to_owned(), orig));
                    ok += 1;
                }
            } else {
                let nums: Vec<u64> = orig.split_whitespace().filter_map(|w| w.parse::<u64>().ok()).collect();
                if nums.len() == 3 && nums[2] >= HIGH_THROUGHPUT_BUF_BYTES {
                    ok += 1;
                }
            }
        }
    }
    for path in ["/proc/sys/net/ipv4/tcp_window_scaling", "/proc/sys/net/ipv4/tcp_sack"] {
        if let Ok(orig) = std::fs::read_to_string(path) {
            if orig.trim() == "0" && std::fs::write(path, "1\n").is_ok() {
                saved.push((path.to_owned(), orig));
            }
        }
    }
    (saved, checked > 0 && ok == checked)
}

/// Pins the Wi-Fi PCIe device's runtime power management `on` for the session (its `power/control`, saved for the
/// restore). The WCN785x's driver otherwise runtime-suspends the PCIe link between bursts (`kiwi_v2: ... WLAN
/// triggered wakeup: BPF_ALLOW ... (RTPM Suspend)` in dmesg during ikernel boot 17), and each resume costs a burst's
/// latency. Not under /sys/power (the way-back rule): one device's own attribute. Returns what it did, for the log.
fn pin_wifi_runtime_pm(ifname: &str, restore: &mut RestorePlan) -> &'static str {
    let Ok(dev) = std::fs::canonicalize(format!("/sys/class/net/{ifname}/device")) else { return "n/a" };
    let control = dev.join("power/control");
    let Ok(orig) = std::fs::read_to_string(&control) else { return "n/a" };
    if orig.trim() == "on" {
        return "on";
    }
    let path = control.to_string_lossy().into_owned();
    if std::fs::write(&control, "on\n").is_ok() {
        restore.saved_runtime_pm.push((path, orig));
        "pinned"
    } else {
        "refused"
    }
}

// ---------------------------------------------------------------- built-in DHCPv4 over AF_PACKET

fn run_dhcpv4(ifname: &str, mac: [u8; 6], requested_ip: Option<Ipv4Addr>, timeout: Duration) -> Option<DhcpLease> {
    let ifindex = ifindex_of(ifname)?;
    let fd = open_sock(libc::AF_PACKET, libc::SOCK_RAW, i32::from(ETH_P_IP.to_be())).ok()?;
    // SAFETY: zeroed sockaddr_ll bound to `ifindex` for ETH_P_IP.
    unsafe {
        let mut ll: libc::sockaddr_ll = std::mem::zeroed();
        ll.sll_family = libc::AF_PACKET as u16;
        ll.sll_protocol = ETH_P_IP.to_be();
        ll.sll_ifindex = ifindex as i32;
        if libc::bind(
            fd.as_raw_fd(),
            (&raw const ll).cast(),
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        ) != 0
        {
            return None;
        }
    }

    let mut xid_bytes = [0u8; 4];
    // SAFETY: fills 4 random bytes for the DHCP transaction id.
    let _ = unsafe { libc::getrandom(xid_bytes.as_mut_ptr().cast(), 4, 0) };
    let xid = u32::from_ne_bytes(xid_bytes).max(1);

    let send_raw = |frame: &[u8]| -> bool {
        // SAFETY: valid AF_PACKET socket and readable frame slice.
        unsafe { libc::send(fd.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) == frame.len() as isize }
    };
    let wait_reply = |want_type: u8, deadline: Instant| -> Option<DhcpLease> {
        let mut buf = [0u8; 1600];
        loop {
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let ms = (deadline - now).as_millis().min(i32::MAX as u128) as i32;
            let mut pfd = [libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 }];
            match xh_core::fd::poll_slice(&mut pfd, ms, false) {
                Ok(0) => return None,
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
            // SAFETY: reads one packet into `buf` from our AF_PACKET socket.
            let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
            if n <= 0 {
                continue;
            }
            if let Some(lease) = dhcp_parse_reply(&buf[..n as usize], xid, mac) {
                if lease.msg_type == want_type || (want_type == DHCP_ACK && lease.msg_type == DHCP_NAK) {
                    return Some(lease);
                }
            }
        }
    };

    // Event-driven DISCOVER with fast retransmit (handles the brief AP PTK-install window right after 4-way handshake).
    let start = Instant::now();
    let discover_end = start + (timeout * 3) / 5;
    let total_end = start + timeout;
    let discover = dhcp_build_frame(mac, xid, DHCP_DISCOVER, requested_ip, None);
    let mut offer = None;
    let retransmit = Duration::from_millis(750);
    while Instant::now() < discover_end {
        if !send_raw(&discover) {
            return None;
        }
        let step_end = (Instant::now() + retransmit).min(discover_end);
        if let Some(got) = wait_reply(DHCP_OFFER, step_end) {
            offer = Some(got);
            break;
        }
    }
    let offer = offer?;
    let request = dhcp_build_frame(mac, xid, DHCP_REQUEST, Some(offer.ip), offer.server_id);
    while Instant::now() < total_end {
        if !send_raw(&request) {
            return None;
        }
        let step_end = (Instant::now() + retransmit).min(total_end);
        if let Some(ack) = wait_reply(DHCP_ACK, step_end) {
            if ack.server_id == offer.server_id {
                return (ack.msg_type == DHCP_ACK && ack.ip == offer.ip).then_some(ack);
            }
        }
    }
    None // A server offer alone never grants the address.
}

fn renewal_payload(ip: Ipv4Addr, mac: [u8; 6], xid: u32) -> Vec<u8> {
    // Already configured: send from ciaddr, without a server identifier or a requested-IP option.
    let mut payload = dhcp_build_frame(mac, xid, DHCP_REQUEST, None, None).split_off(14 + 20 + 8);
    payload[10..12].fill(0);
    payload[12..16].copy_from_slice(&ip.octets());
    payload
}

fn renew_dhcpv4(link: &InterfaceLink, server: Option<Ipv4Addr>, budget: Duration) -> Option<DhcpLease> {
    use std::net::UdpSocket;
    let mac = link.mac?;
    let name = CString::new(link.ifname.as_str()).ok()?;
    let fd = open_sock(libc::AF_INET, libc::SOCK_DGRAM, 0).ok()?;
    let mut xid = [0; 4];
    // SAFETY: both socket options read the indicated buffers. Bind only this interface on DHCP client port 68.
    unsafe {
        let reuse = 1i32;
        let mut addr: libc::sockaddr_in = std::mem::zeroed();
        addr.sin_family = libc::AF_INET as _;
        addr.sin_port = 68u16.to_be();
        if libc::getrandom(xid.as_mut_ptr().cast(), 4, 0) != 4
            || libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                name.as_ptr().cast(),
                name.as_bytes_with_nul().len() as _,
            ) != 0
            || libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, (&raw const reuse).cast(), 4) != 0
            || libc::bind(fd.as_raw_fd(), (&raw const addr).cast(), std::mem::size_of_val(&addr) as _) != 0
        {
            return None;
        }
    }
    let socket = UdpSocket::from(fd);
    let xid = u32::from_ne_bytes(xid);
    socket.set_broadcast(server.is_none()).ok()?;
    socket.send_to(&renewal_payload(link.ip, mac, xid), (server.unwrap_or(Ipv4Addr::BROADCAST), 67)).ok()?;
    let end = Instant::now() + budget;
    let mut buf = [0u8; 1600];
    loop {
        socket.set_read_timeout(Some(end.checked_duration_since(Instant::now())?)).ok()?;
        let (len, source) = socket.recv_from(&mut buf).ok()?;
        if source.port() != 67 {
            continue;
        }
        if let Some(reply) = parse_bootp(&buf[..len], xid, mac) {
            if reply.server_id.is_some()
                && (server.is_none() || reply.server_id == server)
                && (reply.msg_type == DHCP_NAK || (reply.msg_type == DHCP_ACK && reply.ip == link.ip))
            {
                return Some(reply);
            }
        }
    }
}

// ---------------------------------------------------------------- lightweight nl80211 helpers

struct Genl {
    fd: OwnedFd,
    family: u16,
    scan_group: u32,
    seq: u32,
}

impl Genl {
    fn open_nl80211() -> Option<Self> {
        let fd = open_sock(libc::AF_NETLINK, libc::SOCK_RAW, NETLINK_GENERIC).ok()?;
        // SAFETY: zeroed sockaddr_nl bound to kernel-assigned pid.
        unsafe {
            let mut local: libc::sockaddr_nl = std::mem::zeroed();
            local.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            if libc::bind(
                fd.as_raw_fd(),
                (&raw const local).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            ) != 0
            {
                return None;
            }
        }
        let mut g = Genl { fd, family: GENL_ID_CTRL, scan_group: 0, seq: 0 };
        let mut w = nl::Writer::new(64);
        w.attr(CTRL_ATTR_FAMILY_NAME, b"nl80211\0");
        let (mut fam, mut scan_group) = (0u16, 0u32);
        g.call_to(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 0, w.finish()?, |attrs| {
            for (k, v) in nl::attrs(attrs) {
                if k == CTRL_ATTR_FAMILY_ID {
                    fam = nl::u16_of(v).unwrap_or(fam);
                } else if k == CTRL_ATTR_MCAST_GROUPS {
                    for (_, grp) in nl::attrs(v) {
                        let (mut name_ok, mut id) = (false, 0u32);
                        for (gk, gv) in nl::attrs(grp) {
                            if gk == CTRL_ATTR_MCAST_GRP_NAME && gv == b"scan\0" {
                                name_ok = true;
                            } else if gk == CTRL_ATTR_MCAST_GRP_ID {
                                id = nl::u32_of(gv).unwrap_or(id);
                            }
                        }
                        if name_ok && id != 0 {
                            scan_group = id;
                        }
                    }
                }
            }
        })
        .ok()?;
        if fam == 0 {
            return None;
        }
        g.family = fam;
        g.scan_group = scan_group;
        Some(g)
    }

    fn open_scan_events(&self) -> Option<OwnedFd> {
        if self.scan_group == 0 {
            return None;
        }
        let fd = open_sock(libc::AF_NETLINK, libc::SOCK_RAW, NETLINK_GENERIC).ok()?;
        // SAFETY: binds NETLINK_GENERIC socket and subscribes to nl80211's "scan" multicast group.
        unsafe {
            let mut local: libc::sockaddr_nl = std::mem::zeroed();
            local.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            if libc::bind(
                fd.as_raw_fd(),
                (&raw const local).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            ) != 0
            {
                return None;
            }
            if libc::setsockopt(
                fd.as_raw_fd(),
                SOL_NETLINK,
                NETLINK_ADD_MEMBERSHIP,
                (&raw const self.scan_group).cast(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            ) != 0
            {
                return None;
            }
        }
        Some(fd)
    }

    fn call(&mut self, cmd: u8, flags: u16, attrs: &[u8], each: impl FnMut(&[u8])) -> Result<(), i32> {
        self.call_to(self.family, cmd, flags, attrs, each)
    }

    fn call_to(
        &mut self,
        family: u16,
        cmd: u8,
        flags: u16,
        attrs: &[u8],
        mut each: impl FnMut(&[u8]),
    ) -> Result<(), i32> {
        let len = NLMSG_HDRLEN + GENL_HDRLEN + attrs.len();
        self.seq = self.seq.wrapping_add(1);
        let mut msg = Vec::with_capacity(len);
        msg.extend_from_slice(&(len as u32).to_ne_bytes());
        msg.extend_from_slice(&family.to_ne_bytes());
        msg.extend_from_slice(&(NLM_F_REQUEST | flags).to_ne_bytes());
        msg.extend_from_slice(&self.seq.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&[cmd, 1, 0, 0]);
        msg.extend_from_slice(attrs);
        // SAFETY: sends netlink message over our open NETLINK_GENERIC socket.
        if unsafe { libc::send(self.fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) } < 0 {
            return Err(-std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
        }

        let mut buf = vec![0u8; 32768];
        loop {
            let mut pfd = [libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 }];
            match xh_core::fd::poll_slice(&mut pfd, 2000, false) {
                Ok(0) => return Err(-libc::ETIMEDOUT),
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(-libc::EIO),
            }
            // SAFETY: reads netlink reply into `buf`.
            let n = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n <= 0 {
                return Err(-libc::EIO);
            }
            let mut rest = &buf[..n as usize];
            while rest.len() >= NLMSG_HDRLEN {
                let mlen = u32::from_ne_bytes(rest[..4].try_into().unwrap()) as usize;
                if mlen < NLMSG_HDRLEN || mlen > rest.len() {
                    break;
                }
                let m = &rest[..mlen];
                let kind = u16::from_ne_bytes([m[4], m[5]]);
                let mflags = u16::from_ne_bytes([m[6], m[7]]);
                let seq = u32::from_ne_bytes(m[8..12].try_into().unwrap());
                let step = (mlen + 3) & !3;
                rest = if step >= rest.len() { &[] } else { &rest[step..] };
                if seq != self.seq {
                    continue;
                }
                if kind == NLMSG_DONE {
                    return Ok(());
                }
                if kind == NLMSG_ERROR {
                    let err = m.get(16..20).map_or(-libc::EPROTO, |b| i32::from_ne_bytes(b.try_into().unwrap()));
                    return if err == 0 { Ok(()) } else { Err(err) };
                }
                if m.len() >= NLMSG_HDRLEN + GENL_HDRLEN {
                    each(&m[NLMSG_HDRLEN + GENL_HDRLEN..]);
                }
                if mflags & NLM_F_MULTI == 0 {
                    return Ok(());
                }
            }
        }
    }
}

/// Encodes `NL80211_CMD_SET_POWER_SAVE` attributes (`NL80211_ATTR_IFINDEX = 3`, `NL80211_ATTR_PS_STATE = 93` as u32).
pub fn encode_power_save_attrs(ifindex: u32, state: u32) -> Option<Vec<u8>> {
    let mut w = nl::Writer::new(24);
    w.u32(NL80211_ATTR_IFINDEX, ifindex).u32(NL80211_ATTR_PS_STATE, state);
    w.finish().map(<[u8]>::to_vec)
}

/// Extracts `NL80211_ATTR_PS_STATE` (93, u32) from an `NL80211_CMD_GET_POWER_SAVE` reply's netlink attributes.
pub fn parse_power_save_reply(attrs: &[u8]) -> Option<u32> {
    nl::attrs(attrs).find(|(k, _)| *k == NL80211_ATTR_PS_STATE).and_then(|(_, v)| nl::u32_of(v))
}

fn nl80211_get_power_save(ifindex: u32) -> Option<u32> {
    let mut g = Genl::open_nl80211()?;
    let mut w = nl::Writer::new(16);
    w.u32(NL80211_ATTR_IFINDEX, ifindex);
    let mut state = None;
    g.call(NL80211_CMD_GET_POWER_SAVE, 0, w.finish()?, |attrs| {
        if let Some(s) = parse_power_save_reply(attrs) {
            state = Some(s);
        }
    })
    .ok()?;
    state
}

/// NL80211_CMD_SET_POWER_SAVE on `ifindex`; the kernel's error (negative errno) when it refuses.
fn nl80211_set_power_save(ifindex: u32, state: u32) -> Result<(), i32> {
    let mut g = Genl::open_nl80211().ok_or(-libc::ENOENT)?;
    let attrs = encode_power_save_attrs(ifindex, state).ok_or(-libc::EMSGSIZE)?;
    g.call(NL80211_CMD_SET_POWER_SAVE, NLM_F_ACK, &attrs, |_| {})
}

#[derive(Clone, Debug, Default)]
struct NlLinkInfo {
    ssid: Option<String>,
    bssid: Option<[u8; 6]>,
    freq_mhz: Option<u32>,
    rssi_dbm: Option<i32>,
    rate_mbps: Option<u32>,
}

fn nl80211_get_link_info(ifindex: u32) -> NlLinkInfo {
    let mut info = NlLinkInfo::default();
    let Some(mut g) = Genl::open_nl80211() else { return info };
    let mut w = nl::Writer::new(16);
    w.u32(NL80211_ATTR_IFINDEX, ifindex);
    let Some(attrs) = w.finish() else { return info };
    let _ = g.call(NL80211_CMD_GET_INTERFACE, 0, attrs, |a| {
        for (k, v) in nl::attrs(a) {
            if k == NL80211_ATTR_SSID && !v.is_empty() && v.len() <= 32 {
                info.ssid = Some(String::from_utf8_lossy(v).into_owned());
            } else if k == NL80211_ATTR_WIPHY_FREQ {
                info.freq_mhz = nl::u32_of(v).filter(|&f| f > 0);
            }
        }
    });
    // Query the associated AP's station entry for true AP BSSID, RSSI (dBm), and TX bitrate (Mbps).
    let _ = g.call(NL80211_CMD_GET_STATION, NLM_F_DUMP, attrs, |a| {
        if info.bssid.is_some() {
            return;
        }
        for (k, v) in nl::attrs(a) {
            if k == NL80211_ATTR_MAC && v.len() == 6 {
                info.bssid = Some(v.try_into().unwrap());
            } else if k == NL80211_ATTR_STA_INFO {
                for (sk, sv) in nl::attrs(v) {
                    if sk == NL80211_STA_INFO_SIGNAL && !sv.is_empty() {
                        let sig = sv[0] as i8 as i32;
                        if (-126..0).contains(&sig) {
                            info.rssi_dbm = Some(sig);
                        }
                    } else if sk == NL80211_STA_INFO_TX_BITRATE {
                        let mut rate100k = 0u32;
                        for (rk, rv) in nl::attrs(sv) {
                            if rk == NL80211_RATE_INFO_BITRATE32 {
                                rate100k = nl::u32_of(rv).unwrap_or(rate100k);
                            } else if rk == NL80211_RATE_INFO_BITRATE && rate100k == 0 {
                                rate100k = nl::u16_of(rv).map(u32::from).unwrap_or(rate100k);
                            }
                        }
                        if rate100k >= 10 {
                            info.rate_mbps = Some(rate100k / 10);
                        }
                    }
                }
            }
        }
    });
    info
}

fn nl80211_dump_scan(g: &mut Genl, ifindex: u32) -> Vec<ScannedBss> {
    let mut w = nl::Writer::new(16);
    w.u32(NL80211_ATTR_IFINDEX, ifindex);
    let Some(attrs) = w.finish() else { return Vec::new() };
    let mut found: Vec<ScannedBss> = Vec::new();
    let _ = g.call(NL80211_CMD_GET_SCAN, NLM_F_DUMP, attrs, |a| {
        for (_, bss) in nl::attrs(a).filter(|(k, _)| *k == NL80211_ATTR_BSS) {
            let mut ies: &[u8] = &[];
            let mut rssi_dbm = -100i32;
            let mut freq_mhz = 0u32;
            let mut age_ms = u32::MAX;
            let mut bssid = None;
            let (mut beacon_interval, mut capability) = (100u16, 0u16);
            for (k, v) in nl::attrs(bss) {
                match k {
                    NL80211_BSS_BSSID if v.len() == 6 => bssid = Some(v.try_into().unwrap()),
                    NL80211_BSS_BEACON_INTERVAL => beacon_interval = nl::u16_of(v).unwrap_or(beacon_interval),
                    NL80211_BSS_CAPABILITY => capability = nl::u16_of(v).unwrap_or(capability),
                    NL80211_BSS_FREQUENCY => freq_mhz = nl::u32_of(v).unwrap_or(freq_mhz),
                    NL80211_BSS_SIGNAL_MBM => rssi_dbm = nl::u32_of(v).map_or(rssi_dbm, |m| m as i32 / 100),
                    NL80211_BSS_SEEN_MS_AGO => age_ms = nl::u32_of(v).unwrap_or(age_ms),
                    NL80211_BSS_INFORMATION_ELEMENTS => ies = v,
                    _ => {}
                }
            }
            let Some(bssid) = bssid else { continue };
            let mut i = 0;
            while i + 2 <= ies.len() {
                let (id, len) = (ies[i], ies[i + 1] as usize);
                if i + 2 + len > ies.len() {
                    break;
                }
                if id == 0 && len > 0 && len <= 32 {
                    let ssid = String::from_utf8_lossy(&ies[i + 2..i + 2 + len]).into_owned();
                    found.push(ScannedBss {
                        ssid,
                        bssid,
                        rssi_dbm,
                        freq_mhz,
                        age_ms,
                        ies: ies.to_vec(),
                        beacon_interval,
                        capability,
                    });
                    break;
                }
                i += 2 + len;
            }
        }
    });
    found.sort_by_key(|b| std::cmp::Reverse(b.rssi_dbm));
    found
}

fn wait_nl80211_scan_done(events: &OwnedFd, family: u16, ifindex: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let mut buf = vec![0u8; 16384];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let ms = (deadline - now).as_millis().min(i32::MAX as u128) as i32;
        let mut pfd = [libc::pollfd { fd: events.as_raw_fd(), events: libc::POLLIN, revents: 0 }];
        match xh_core::fd::poll_slice(&mut pfd, ms, false) {
            Ok(0) => return false,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
        // SAFETY: reads netlink multicast event datagram into `buf`.
        let n = unsafe { libc::recv(events.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
        if n <= 0 {
            continue;
        }
        let mut rest = &buf[..n as usize];
        while rest.len() >= NLMSG_HDRLEN {
            let mlen = u32::from_ne_bytes(rest[..4].try_into().unwrap()) as usize;
            if mlen < NLMSG_HDRLEN || mlen > rest.len() {
                break;
            }
            let m = &rest[..mlen];
            let mtype = u16::from_ne_bytes([m[4], m[5]]);
            let step = (mlen + 3) & !3;
            rest = if step >= rest.len() { &[] } else { &rest[step..] };
            if mtype != family || m.len() < NLMSG_HDRLEN + GENL_HDRLEN {
                continue;
            }
            let cmd = m[NLMSG_HDRLEN];
            if cmd != NL80211_CMD_NEW_SCAN_RESULTS && cmd != NL80211_CMD_SCAN_ABORTED {
                continue;
            }
            let ev_ifindex = nl::attrs(&m[NLMSG_HDRLEN + GENL_HDRLEN..])
                .find(|(k, _)| *k == NL80211_ATTR_IFINDEX)
                .and_then(|(_, v)| nl::u32_of(v));
            if ev_ifindex.is_none_or(|idx| idx == ifindex) {
                return cmd == NL80211_CMD_NEW_SCAN_RESULTS;
            }
        }
    }
}

/// One active nl80211 scan on `ifindex` (the wildcard probe, plus each of `ssids` for hidden networks), waited for
/// on the nl80211 `"scan"` multicast group (no polling), then every BSS the kernel holds, strongest first. A scan
/// already running (EBUSY, another client's) is waited for and its results taken. -ETIMEDOUT when no result came.
fn nl80211_active_scan(ifindex: u32, ssids: &[&[u8]]) -> Result<Vec<ScannedBss>, i32> {
    let mut g = Genl::open_nl80211().ok_or(-libc::ENOENT)?;
    // Subscribe to nl80211 "scan" multicast group BEFORE triggering the scan so NEW_SCAN_RESULTS cannot race.
    let events = g.open_scan_events().ok_or(-libc::ENOTSUP)?;
    let mut probe = nl::Writer::new(160);
    probe.flag(1); // wildcard SSID probe
    for (i, s) in ssids.iter().enumerate().take(4) {
        probe.attr(2 + i as u16, s);
    }
    let probe = probe.finish().ok_or(-libc::EMSGSIZE)?;
    let mut w = nl::Writer::new(224);
    w.u32(NL80211_ATTR_IFINDEX, ifindex).attr(NL80211_ATTR_SCAN_SSIDS, probe);
    let attrs = w.finish().ok_or(-libc::EMSGSIZE)?;
    match g.call(NL80211_CMD_TRIGGER_SCAN, NLM_F_ACK, attrs, |_| {}) {
        Ok(()) => {}
        Err(e) if e == -libc::EBUSY => {}
        Err(e) => return Err(e),
    }
    let done = wait_nl80211_scan_done(&events, g.family, ifindex, ACTIVE_SCAN_TIMEOUT);
    let scanned = nl80211_dump_scan(&mut g, ifindex);
    if !done && scanned.is_empty() {
        return Err(-libc::ETIMEDOUT);
    }
    Ok(scanned)
}

/// Checks if a file path exists (small helper for tests and callers).
#[allow(dead_code)]
fn path_exists(p: &str) -> bool {
    Path::new(p).exists()
}

// ---------------------------------------------------------------- live Wi-Fi control: <scratch>/wifi.sock
//
// iOS's wifid, configd and every other ikernel process reach the radio through this socket (runtime/ikernel/src/
// wifi.rs is the client; keep both sides' numbers in step). AF_UNIX SOCK_SEQPACKET, one message per packet, little
// endian:
//
//   request  u16 op, u16 0, u32 seq, payload
//   reply    u16 op | 0x8000, u16 0, u32 seq, i32 rc (0 or a negative Linux errno), payload
//
//   1  SUBSCRIBE   ()                                   no reply: the connection becomes a kernel-event socket, the
//                                                       server writes ready-made Darwin `kern_event_msg` packets to
//                                                       it (no header), those its filter takes
//   2  FILTER      u32 vendor, u32 class, u32 subclass  no reply (SIOCSKEVFILT); a new subscriber takes none, as XNU
//   10 GET_STATE   ()                     -> STATE (CTL_STATE_LEN bytes, [`LiveWifi::encode`])
//   11 SET_POWER   u8 on                  -> ()        POWER_CHANGED when it changes
//   12 SCAN        u8 len, [32] ssid      -> ()        SCAN_DONE when the radio's scan ends (-ENETDOWN: power off)
//   13 GET_SCAN    u32 start              -> u32 generation, u32 total, u32 start, u32 count, entries
//   14 JOIN        [`JoinRequest::encode`] -> ()       ASSOC_DONE / LINK_CHANGED ... when it ends (-ENXIO: off)
//   15 DISCONNECT  ()                     -> ()
//   16 SCAN_CLEAR  ()                     -> ()
//   19 CURRENT_BSS ()                     -> GET_SCAN page for the actual association only
//
// A GET_SCAN entry: [6] bssid, u8 ssid_len, [32] ssid, i16 rssi, i16 noise, u16 freq_mhz, u16 beacon_interval,
// u16 capability, u32 age_ms, u16 ie_len, ie_len bytes of information elements (at most CTL_MAX_IES).

/// The control socket's name under the scratch folder.
pub const CTL_SOCK_NAME: &str = "wifi.sock";
pub const CTL_OP_SUBSCRIBE: u16 = 1;
pub const CTL_OP_FILTER: u16 = 2;
pub const CTL_OP_GET_STATE: u16 = 10;
pub const CTL_OP_SET_POWER: u16 = 11;
pub const CTL_OP_SCAN: u16 = 12;
pub const CTL_OP_GET_SCAN: u16 = 13;
pub const CTL_OP_JOIN: u16 = 14;
pub const CTL_OP_DISCONNECT: u16 = 15;
pub const CTL_OP_SCAN_CLEAR: u16 = 16;
const CTL_OP_CURRENT_BSS: u16 = 19;
pub const CTL_REPLY: u16 = 0x8000;
pub const CTL_HDR_LEN: usize = 8;
pub const CTL_REPLY_HDR_LEN: usize = 12;
pub const CTL_STATE_LEN: usize = 104;
pub const CTL_JOIN_LEN: usize = 106;
pub const CTL_SCAN_ENTRY_FIXED: usize = 55;
pub const CTL_MAX_IES: usize = 1024;
/// The largest packet either side sends (a GET_SCAN page is cut to fit).
pub const CTL_MAX_MSG: usize = 32 * 1024;

/// `LiveWifi::link`: the station's state (APPLE80211_IOC_STATE maps it).
pub const LINK_OFF: u8 = 0;
pub const LINK_IDLE: u8 = 1;
pub const LINK_SCANNING: u8 = 2;
pub const LINK_AUTH: u8 = 3;
pub const LINK_ASSOC: u8 = 4;
pub const LINK_UP: u8 = 5;

/// APPLE80211_IOC_ASSOCIATE_RESULT as IO80211.framework reads it (`OneiOSWifi.cpp`): 0 while the join runs, 1
/// joined, 9 a timeout, 21 a wrong password, anything else a failure.
pub const ASSOC_RUNNING: u8 = 0;
pub const ASSOC_OK: u8 = 1;
pub const ASSOC_FAILED: u8 = 2;
pub const ASSOC_TIMEOUT: u8 = 9;
pub const ASSOC_BAD_KEY: u8 = 21;

/// `JoinRequest::key_kind`.
pub const KEY_NONE: u8 = 0;
pub const KEY_PASSPHRASE: u8 = 1;
pub const KEY_PMK: u8 = 2;

// Darwin kernel events (bsd/sys/kern_event.h, bsd/net/net_kev.h) and the Apple80211 event codes (`OneiOSWifi.cpp`).
pub const KEV_ANY: u32 = 0;
pub const KEV_VENDOR_APPLE: u32 = 1;
pub const KEV_NETWORK_CLASS: u32 = 1;
pub const KEV_INET_SUBCLASS: u32 = 1;
pub const KEV_DL_SUBCLASS: u32 = 2;
pub const KEV_IEEE80211_CLASS: u32 = 6;
pub const KEV_APPLE80211_EVENT_SUBCLASS: u32 = 1;
pub const KEV_INET_NEW_ADDR: u32 = 1;
pub const KEV_INET_ADDR_DELETED: u32 = 3;
pub const KEV_DL_LINK_OFF: u32 = 12;
pub const KEV_DL_LINK_ON: u32 = 13;
pub const APPLE80211_M_POWER_CHANGED: u32 = 1;
pub const APPLE80211_M_SSID_CHANGED: u32 = 2;
pub const APPLE80211_M_BSSID_CHANGED: u32 = 3;
pub const APPLE80211_M_LINK_CHANGED: u32 = 4;
pub const APPLE80211_M_ASSOC_DONE: u32 = 9;
pub const APPLE80211_M_SCAN_DONE: u32 = 10;
pub const APPLE80211_M_RSSI_CHANGED: u32 = 39;
/// `kern_event_msg`'s header (`KEV_MSG_HEADER_SIZE`): total_size, vendor, class, subclass, id, event_code.
pub const KEV_MSG_HEADER_SIZE: usize = 24;
/// The 592-byte link quality record of APPLE80211_M_RSSI_CHANGED (24A446's CoreWiFi; `OneiOSWifi.cpp` kLqmSize).
pub const LQM_SIZE: usize = 0x250;
/// The 540-byte ASSOC_DONE record of the 656-byte association layout (`OneiOSWifi.cpp` assoc_event27).
pub const ASSOC_EVENT27_SIZE: usize = 540;

/// A request within this long of the end of the last good scan gets its records again (`OneiOSWifi.cpp` 8 s).
const SCAN_REUSE: Duration = Duration::from_secs(8);
/// The reused scan's SCAN_DONE comes this long after the request (IO80211 marks its scan pending around the ioctl).
const SCAN_REUSE_DELAY: Duration = Duration::from_millis(20);
/// A join with no result in this long fails as a timeout (DHCP is after the result).
const JOIN_TIMEOUT: Duration = Duration::from_secs(20);
// Give a selected AP one scan cycle. The remaining join time is available
// for ordinary supplicant selection if the AP disappeared before auth.
const AP_SEARCH: Duration = Duration::from_secs(6);
/// While joined: the signal and carrier are sampled this often (the hosted host's OW_STATE is every 2 s).
const SIGNAL_PERIOD: Duration = Duration::from_secs(3);
/// A new RSSI_CHANGED record when the RSSI moved by this many dB (or the rate by a quarter).
const RSSI_STEP_DB: i32 = 3;

fn put_u16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn put_u32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn le_u16(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2).map_or(0, |s| u16::from_le_bytes([s[0], s[1]]))
}
fn le_u32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// The live Wi-Fi state iOS sees (GET_STATE).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveWifi {
    pub powered: bool,
    pub link: u8,
    pub assoc_result: u8,
    pub keyed: bool,
    pub ssid: Vec<u8>,
    pub bssid: [u8; 6],
    pub freq_mhz: u32,
    pub rssi_dbm: i32,
    pub noise_dbm: i32,
    pub tx_rate_mbps: u32,
    pub ipv4: Option<(Ipv4Addr, u8)>,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    pub scan_gen: u32,
    pub mac: [u8; 6],
    pub country: [u8; 2],
}

impl LiveWifi {
    fn from_link(
        radio_present: bool,
        link: Option<&InterfaceLink>,
        keyed: bool,
        mac: Option<[u8; 6]>,
        country: [u8; 2],
    ) -> Self {
        let mut s = LiveWifi {
            powered: radio_present,
            link: if radio_present { LINK_IDLE } else { LINK_OFF },
            noise_dbm: -95,
            mac: mac.unwrap_or_default(),
            country,
            ..LiveWifi::default()
        };
        if let Some(l) = link.filter(|_| radio_present) {
            s.set_up(l, keyed);
        }
        s
    }

    fn set_up(&mut self, l: &InterfaceLink, keyed: bool) {
        self.link = LINK_UP;
        self.assoc_result = ASSOC_OK;
        self.keyed = keyed;
        if let Some(ssid) = &l.ssid {
            self.ssid = ssid.as_bytes()[..ssid.len().min(32)].to_vec();
        }
        if let Some(b) = l.bssid {
            self.bssid = b;
        }
        self.freq_mhz = l.freq_mhz.unwrap_or(self.freq_mhz);
        self.rssi_dbm = l.rssi_dbm.unwrap_or(self.rssi_dbm);
        self.tx_rate_mbps = l.rate_mbps.unwrap_or(self.tx_rate_mbps);
        self.ipv4 = Some((l.ip, l.prefix));
        self.gateway = l.gateway;
        self.dns = l.dns.iter().copied().take(4).collect();
        if let Some(mac) = l.mac {
            self.mac = mac;
        }
    }

    fn set_down(&mut self) {
        self.link = if self.powered { LINK_IDLE } else { LINK_OFF };
        self.ssid.clear();
        self.bssid = [0; 6];
        self.freq_mhz = 0;
        self.rssi_dbm = 0;
        self.tx_rate_mbps = 0;
        self.ipv4 = None;
        self.gateway = None;
        self.dns.clear();
    }

    pub fn encode(&self) -> [u8; CTL_STATE_LEN] {
        let mut b = [0u8; CTL_STATE_LEN];
        b[0] = u8::from(self.powered);
        b[1] = self.link;
        b[2] = self.assoc_result;
        b[3] = u8::from(self.keyed);
        let n = self.ssid.len().min(32);
        b[4] = n as u8;
        b[5..5 + n].copy_from_slice(&self.ssid[..n]);
        b[37..43].copy_from_slice(&self.bssid);
        let dns: Vec<Ipv4Addr> = self.dns.iter().copied().take(4).collect();
        b[43] = dns.len() as u8;
        b[44..48].copy_from_slice(&self.freq_mhz.to_le_bytes());
        b[48..52].copy_from_slice(&self.rssi_dbm.to_le_bytes());
        b[52..56].copy_from_slice(&self.noise_dbm.to_le_bytes());
        b[56..60].copy_from_slice(&self.tx_rate_mbps.to_le_bytes());
        if let Some((ip, prefix)) = self.ipv4 {
            b[60..64].copy_from_slice(&ip.octets());
            b[64] = prefix;
        }
        if let Some(gw) = self.gateway {
            b[68..72].copy_from_slice(&gw.octets());
        }
        for (i, d) in dns.iter().enumerate() {
            b[72 + i * 4..76 + i * 4].copy_from_slice(&d.octets());
        }
        b[88..92].copy_from_slice(&self.scan_gen.to_le_bytes());
        b[92..98].copy_from_slice(&self.mac);
        b[98..100].copy_from_slice(&self.country);
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < CTL_STATE_LEN {
            return None;
        }
        let n = usize::from(b[4]).min(32);
        let ip = Ipv4Addr::new(b[60], b[61], b[62], b[63]);
        let gw = Ipv4Addr::new(b[68], b[69], b[70], b[71]);
        let dns = (0..usize::from(b[43]).min(4))
            .map(|i| Ipv4Addr::new(b[72 + i * 4], b[73 + i * 4], b[74 + i * 4], b[75 + i * 4]))
            .collect();
        Some(LiveWifi {
            powered: b[0] != 0,
            link: b[1],
            assoc_result: b[2],
            keyed: b[3] != 0,
            ssid: b[5..5 + n].to_vec(),
            bssid: b[37..43].try_into().ok()?,
            freq_mhz: le_u32(b, 44),
            rssi_dbm: le_u32(b, 48) as i32,
            noise_dbm: le_u32(b, 52) as i32,
            tx_rate_mbps: le_u32(b, 56),
            ipv4: (!ip.is_unspecified()).then_some((ip, b[64])),
            gateway: (!gw.is_unspecified()).then_some(gw),
            dns,
            scan_gen: le_u32(b, 88),
            mac: b[92..98].try_into().ok()?,
            country: [b[98], b[99]],
        })
    }
}

/// An iOS join (APPLE80211_IOC_ASSOCIATE's network) on the wire. The key is zeroed on drop.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JoinRequest {
    pub ssid: Vec<u8>,
    pub bssid: [u8; 6],
    pub key_kind: u8,
    pub key: Vec<u8>,
    /// The 656-byte association layout (24A446+): ASSOC_DONE carries the 540-byte result record.
    pub modern: bool,
}

impl Drop for JoinRequest {
    fn drop(&mut self) {
        for b in &mut self.key {
            // SAFETY: a valid, aligned byte of our own buffer.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
    }
}

impl JoinRequest {
    pub fn encode(&self) -> [u8; CTL_JOIN_LEN] {
        let mut b = [0u8; CTL_JOIN_LEN];
        let n = self.ssid.len().min(32);
        b[0] = n as u8;
        b[1..1 + n].copy_from_slice(&self.ssid[..n]);
        b[33..39].copy_from_slice(&self.bssid);
        b[39] = self.key_kind;
        let k = self.key.len().min(64);
        b[40] = k as u8;
        b[41..41 + k].copy_from_slice(&self.key[..k]);
        b[105] = u8::from(self.modern);
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < CTL_JOIN_LEN {
            return None;
        }
        let n = usize::from(b[0]);
        let k = usize::from(b[40]);
        if n == 0 || n > 32 || k > 64 {
            return None;
        }
        Some(JoinRequest {
            ssid: b[1..1 + n].to_vec(),
            bssid: b[33..39].try_into().ok()?,
            key_kind: b[39],
            key: b[41..41 + k].to_vec(),
            modern: b[105] != 0,
        })
    }

    /// Checks the request the way the hosted driver's `join()` does: a 32-byte PMK, a passphrase of 8 to 63 bytes,
    /// or no key (open). Returns the supplicant's join or -EINVAL.
    pub fn to_ow_join(&self) -> Result<OwJoin, i32> {
        if self.ssid.is_empty() || self.ssid.len() > 32 {
            return Err(-libc::EINVAL);
        }
        let mut j = OwJoin { ssid_length: self.ssid.len() as u8, bssid: self.bssid, ..OwJoin::default() };
        j.ssid[..self.ssid.len()].copy_from_slice(&self.ssid);
        match (self.key_kind, self.key.len()) {
            (KEY_NONE, 0) => j.security = OW_SECURITY_OPEN,
            (KEY_PMK, 32) => {
                j.security = OW_SECURITY_AUTO;
                j.key_raw = 1;
                j.key_length = 32;
                j.key[..32].copy_from_slice(&self.key);
            }
            (KEY_PASSPHRASE, n) if (8..=63).contains(&n) => {
                j.security = OW_SECURITY_AUTO;
                j.key_length = n as u8;
                j.key[..n].copy_from_slice(&self.key);
            }
            _ => return Err(-libc::EINVAL),
        }
        Ok(j)
    }
}

/// One GET_SCAN entry's bytes.
fn encode_scan_entry(b: &ScannedBss, elapsed_ms: u32, out: &mut Vec<u8>) {
    out.extend_from_slice(&b.bssid);
    let ssid = b.ssid.as_bytes();
    let n = ssid.len().min(32);
    out.push(n as u8);
    let mut s = [0u8; 32];
    s[..n].copy_from_slice(&ssid[..n]);
    out.extend_from_slice(&s);
    put_u16(out, (b.rssi_dbm.clamp(-127, 0) as i16) as u16);
    put_u16(out, (-95i16) as u16);
    put_u16(out, b.freq_mhz.min(u32::from(u16::MAX)) as u16);
    put_u16(out, b.beacon_interval);
    put_u16(out, b.capability);
    // Missing SEEN_MS_AGO: the dump is our first observation. Reserve MAX for unknown on the wire.
    let age_ms = if b.age_ms == u32::MAX { 0 } else { b.age_ms };
    put_u32(out, age_ms.saturating_add(elapsed_ms).min(u32::MAX - 1));
    let ies = &b.ies[..b.ies.len().min(CTL_MAX_IES)];
    put_u16(out, ies.len() as u16);
    out.extend_from_slice(ies);
}

/// One GET_SCAN page: as many entries from `start` as fit in a packet.
fn encode_scan_page(generation: u32, list: &[ScannedBss], start: usize, elapsed: Duration) -> Vec<u8> {
    let elapsed_ms = u32::try_from(elapsed.as_millis()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(4096);
    put_u32(&mut out, generation);
    put_u32(&mut out, list.len() as u32);
    put_u32(&mut out, start as u32);
    put_u32(&mut out, 0);
    let mut count = 0u32;
    for b in list.iter().skip(start) {
        let need = CTL_SCAN_ENTRY_FIXED + b.ies.len().min(CTL_MAX_IES);
        if CTL_REPLY_HDR_LEN + out.len() + need > CTL_MAX_MSG {
            break;
        }
        encode_scan_entry(b, elapsed_ms, &mut out);
        count += 1;
    }
    out[12..16].copy_from_slice(&count.to_le_bytes());
    out
}

/// A Darwin `kern_event_msg`: the 24-byte header and the data (`kev_post_msg`: total_size is the header plus the
/// data, no padding).
pub fn kev_message(id: u32, vendor: u32, class: u32, subclass: u32, code: u32, data: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(KEV_MSG_HEADER_SIZE + data.len());
    put_u32(&mut m, (KEV_MSG_HEADER_SIZE + data.len()) as u32);
    put_u32(&mut m, vendor);
    put_u32(&mut m, class);
    put_u32(&mut m, subclass);
    put_u32(&mut m, id);
    put_u32(&mut m, code);
    m.extend_from_slice(data);
    m
}

/// An Apple80211 event's data: the 16-byte interface name ("en0"), then the event's record.
pub fn apple80211_event_data(payload: &[u8]) -> Vec<u8> {
    let mut d = vec![0u8; 16 + payload.len()];
    d[..3].copy_from_slice(b"en0");
    d[16..].copy_from_slice(payload);
    d
}

/// `struct net_event_data` of en0: IFNET_FAMILY_ETHERNET (2), unit 0, name "en".
pub fn net_event_data() -> [u8; 24] {
    let mut d = [0u8; 24];
    d[0..4].copy_from_slice(&2u32.to_le_bytes());
    d[8..10].copy_from_slice(b"en");
    d
}

/// `struct kev_in_data` of en0's IPv4 address (bsd/netinet/in_var.h): the link data, the address, its network,
/// netmask, subnet, subnet mask, broadcast and destination (network byte order addresses, host order masks).
pub fn kev_in_data(ip: Ipv4Addr, prefix: u8) -> [u8; 52] {
    let mut d = [0u8; 52];
    d[..24].copy_from_slice(&net_event_data());
    let mask = u32::from(prefix_to_netmask(prefix));
    let addr = u32::from(ip);
    let net = addr & mask;
    d[24..28].copy_from_slice(&ip.octets());
    d[28..32].copy_from_slice(&net.to_ne_bytes());
    d[32..36].copy_from_slice(&mask.to_ne_bytes());
    d[36..40].copy_from_slice(&net.to_ne_bytes());
    d[40..44].copy_from_slice(&mask.to_ne_bytes());
    d[44..48].copy_from_slice(&(addr | !mask).to_be_bytes());
    d
}

/// APPLE80211_M_LINK_CHANGED's 32-byte record (`OneiOSWifi.cpp` link_event).
pub fn link_event_payload(up: bool, rssi: i32, noise: i32, involuntary: bool, reason: u32) -> [u8; 32] {
    let mut d = [0u8; 32];
    d[0] = u8::from(!up);
    d[4..8].copy_from_slice(&rssi.to_le_bytes());
    d[8..10].copy_from_slice(&((rssi - noise) as u16).to_le_bytes());
    d[10..12].copy_from_slice(&(noise as u16).to_le_bytes());
    d[16] = u8::from(involuntary);
    d[20..24].copy_from_slice(&reason.to_le_bytes());
    d
}

/// APPLE80211_M_RSSI_CHANGED's 592-byte link quality record: RSSI valid (0x00) and RSSI (0x04), noise valid (0x0e)
/// and noise (0x10), transmit and receive rate in kb/s (0x90, 0x98).
pub fn lqm_payload(rssi: i32, noise: i32, rate_mbps: u32) -> Vec<u8> {
    let mut d = vec![0u8; LQM_SIZE];
    d[0x00] = 1;
    d[0x04..0x08].copy_from_slice(&rssi.to_le_bytes());
    d[0x0e] = 1;
    d[0x10..0x12].copy_from_slice(&(noise as i16).to_le_bytes());
    let kbps = rate_mbps.saturating_mul(1000);
    d[0x90..0x94].copy_from_slice(&kbps.to_le_bytes());
    d[0x98..0x9c].copy_from_slice(&kbps.to_le_bytes());
    d
}

/// ASSOC_DONE's 540-byte record of the 656-byte layout: the first attempt's BSSID, the result at 0x214 and its
/// validity at 0x218.
pub fn assoc_done_payload(result: u8, bssid: [u8; 6]) -> Vec<u8> {
    let mut d = vec![0u8; ASSOC_EVENT27_SIZE];
    d[..6].copy_from_slice(&bssid);
    d[0x214..0x218].copy_from_slice(&u32::from(result).to_le_bytes());
    d[0x218..0x21c].copy_from_slice(&1u32.to_le_bytes());
    d
}

/// An event socket's filter (SIOCSKEVFILT), matched as XNU's `kev_post_msg` does: vendor first, then class, then
/// subclass, each 0 meaning any. A new socket's vendor is 0xffffffff: no event until the filter is set (kev_attach).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KevFilter {
    pub vendor: u32,
    pub class: u32,
    pub subclass: u32,
}

impl Default for KevFilter {
    fn default() -> Self {
        KevFilter { vendor: u32::MAX, class: 0, subclass: 0 }
    }
}

impl KevFilter {
    pub fn matches(&self, vendor: u32, class: u32, subclass: u32) -> bool {
        if self.vendor == KEV_ANY {
            return true;
        }
        if self.vendor != vendor {
            return false;
        }
        if self.class == KEV_ANY {
            return true;
        }
        self.class == class && (self.subclass == KEV_ANY || self.subclass == subclass)
    }
}

/// What the radio does for the control (the phone's [`RealRadio`]; a fake in the tests). Called on the worker
/// thread only, one call at a time; a join's result comes back as [`SupEvent`]s through [`Ctl::enqueue`].
trait Radio: Send {
    /// Power on: the interface up, ready to scan. Power off: leave the network, drop its address and route.
    fn power(&mut self, on: bool) -> Result<(), i32>;
    /// One active scan (probing `ssid` too when given); every BSS seen.
    fn scan(&mut self, ssid: Option<&[u8]>) -> Result<Vec<ScannedBss>, i32>;
    /// Starts a join; the result comes as `SupEvent::Joined` / `JoinFailed`.
    fn join(&mut self, join: &OwJoin, ies: Option<&[u8]>) -> Result<(), i32>;
    /// Only while scanning for a selected AP, before authentication starts.
    fn reselect(&mut self) -> bool {
        false
    }
    /// After `Joined`: address, routes, DNS, power save. The configured link, None without an address.
    fn configure(&mut self, ssid: &[u8], bssid: Option<[u8; 6]>) -> Option<InterfaceLink>;
    fn lease_deadline(&self) -> Option<Instant> {
        None
    }
    /// A changed IP configuration, including loss of a lease while still associated.
    fn refresh_lease(&mut self, _state: &LiveWifi) -> Option<Option<InterfaceLink>> {
        None
    }
    /// Leaves the network (or the join under way) and drops the address and route.
    fn leave(&mut self);
    /// The link went away by itself: drop the address and route.
    fn link_lost(&mut self);
    /// Read the current AP too, since an ordinary roam can change bands.
    fn sample(&mut self) -> (bool, NlLinkInfo);
    /// The way back to One UI: restores everything this session changed.
    fn teardown(&mut self);
}

enum Cmd {
    Power(bool),
    Scan(Option<Vec<u8>>),
    ScanReused,
    Join(JoinRequest),
    Disconnect,
    Sup(SupEvent),
}

#[derive(Default)]
struct ScanCache {
    // CURRENT_NETWORK must keep the associated AP's RSN and capabilities even when
    // a subsequent scan omits it or SCANCACHE_CLEAR clears the discovery list.
    current: Option<ScannedBss>,
    generation: u32,
    list: Vec<ScannedBss>,
    /// Only a fresh dump resets this anchor. Reuse advances generation, never the observation.
    stored_at: Option<Instant>,
    good_until: Option<Instant>,
    /// A scan is queued or running: another request gets its SCAN_DONE.
    busy: bool,
}

impl ScanCache {
    /// Persist neither a network nor an AP here. Scope selection to this
    /// iOS request, keeping the chosen BSSID and its security IEs together.
    fn association<'a>(&'a self, req: &JoinRequest, now: Instant) -> (Option<&'a ScannedBss>, bool) {
        let wildcard = req.bssid == [0; 6] || req.bssid == [0xff; 6];
        let same = self.list.iter().filter(|b| b.ssid.as_bytes() == req.ssid);
        let strongest = same.clone().filter(|b| wildcard || b.bssid == req.bssid).max_by_key(|b| b.rssi_dbm);
        let Some(reference) = strongest else { return (None, false) };
        let Some(stored) = self.stored_at.filter(|_| self.good_until.is_some_and(|end| now < end)) else {
            return (strongest, false);
        };
        let elapsed = now.saturating_duration_since(stored);
        let fresh = |b: &ScannedBss| {
            b.bssid != [0; 6]
                && b.bssid[0] & 1 == 0
                && !b.ies.is_empty()
                && (b.age_ms == u32::MAX || Duration::from_millis(b.age_ms.into()) + elapsed <= SCAN_REUSE)
        };
        if !wildcard {
            // A user or CoreWiFi choice wins, on any band. As on GET_SCAN,
            // a driver without SEEN_MS_AGO was first observed at dump time.
            return (strongest, fresh(reference));
        }
        // If iOS specified only the SSID, prefer a strong 5 GHz radio on
        // the same protected network. Leave weak, open, hidden, 6 GHz and
        // ambiguous security cases to the supplicant's normal scoring.
        if req.key_kind == KEY_NONE || same.clone().any(|b| b.freq_mhz >= 5925 && fresh(b)) {
            return (strongest, false);
        }
        let security = security_parse(&reference.ies);
        if !security.rsn || !(security.psk || security.psk_sha256 || security.sae) || security.eap || security.owe {
            return (strongest, false);
        }
        let preferred = same
            .filter(|b| {
                (5000..5925).contains(&b.freq_mhz)
                    && (-65..0).contains(&b.rssi_dbm)
                    && fresh(b)
                    && b.capability & 0x10 != 0
                    && security_parse(&b.ies) == security
            })
            .max_by_key(|b| b.rssi_dbm);
        (preferred.or(strongest), preferred.is_some())
    }
}

struct Client {
    fd: OwnedFd,
    subscriber: bool,
    filter: KevFilter,
}

/// The control's shared state: the server thread, the worker thread and [`NetUplink`].
struct Ctl {
    live: Mutex<LiveWifi>,
    scan: Mutex<ScanCache>,
    queue: Mutex<VecDeque<Cmd>>,
    cv: Condvar,
    clients: Mutex<Vec<Client>>,
    kev_id: AtomicU32,
    events_dropped: AtomicU32,
    stop: AtomicBool,
    awdl_wake: OnceLock<Arc<OwnedFd>>,
    coex: Arc<RadioCoex>,
}

fn awdl_infra(live: &LiveWifi) -> u16 {
    if live.link == LINK_UP {
        live.freq_mhz.try_into().unwrap_or(0)
    } else {
        0
    }
}

impl Ctl {
    fn new(initial: LiveWifi) -> Self {
        Ctl {
            live: Mutex::new(initial),
            scan: Mutex::new(ScanCache::default()),
            queue: Mutex::new(VecDeque::new()),
            cv: Condvar::new(),
            clients: Mutex::new(Vec::new()),
            kev_id: AtomicU32::new(0),
            events_dropped: AtomicU32::new(0),
            stop: AtomicBool::new(false),
            awdl_wake: OnceLock::new(),
            coex: Arc::new(RadioCoex::default()),
        }
    }

    fn live_snapshot(&self) -> LiveWifi {
        self.live.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn with_live<R>(&self, f: impl FnOnce(&mut LiveWifi) -> R) -> R {
        let mut live = self.live.lock().unwrap_or_else(PoisonError::into_inner);
        let old = (live.powered, awdl_infra(&live));
        let result = f(&mut live);
        let new = (live.powered, awdl_infra(&live));
        if old != new {
            self.coex.infra.store(new.1, Ordering::Release);
            if let Some(wake) = self.awdl_wake.get() {
                awdl_link::wake(wake.as_raw_fd());
            }
        }
        result
    }

    fn enqueue(&self, cmd: Cmd) {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner).push_back(cmd);
        self.cv.notify_all();
    }

    /// Sends one kernel event to every subscriber whose filter takes it. Never blocks: a subscriber whose socket is
    /// full loses the event (counted, the first ones logged).
    fn post(&self, vendor: u32, class: u32, subclass: u32, code: u32, data: &[u8]) {
        let id = self.kev_id.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let msg = kev_message(id, vendor, class, subclass, code, data);
        let clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        for c in clients.iter().filter(|c| c.subscriber && c.filter.matches(vendor, class, subclass)) {
            // SAFETY: a connected socket we own; `msg` is readable for its length.
            let n = unsafe {
                libc::send(c.fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL)
            };
            if n < 0 {
                let dropped = self.events_dropped.fetch_add(1, Ordering::Relaxed);
                if dropped < 8 {
                    loge!(
                        "ikernel: wifi control: event {}/{} not delivered to fd {}: {}",
                        class,
                        code,
                        c.fd.as_raw_fd(),
                        std::io::Error::last_os_error()
                    );
                }
            }
        }
    }

    fn post_80211(&self, code: u32, payload: &[u8]) {
        let data = apple80211_event_data(payload);
        self.post(KEV_VENDOR_APPLE, KEV_IEEE80211_CLASS, KEV_APPLE80211_EVENT_SUBCLASS, code, &data);
    }

    fn post_dl(&self, code: u32) {
        self.post(KEV_VENDOR_APPLE, KEV_NETWORK_CLASS, KEV_DL_SUBCLASS, code, &net_event_data());
    }

    fn post_inet(&self, code: u32, ip: Ipv4Addr, prefix: u8) {
        self.post(KEV_VENDOR_APPLE, KEV_NETWORK_CLASS, KEV_INET_SUBCLASS, code, &kev_in_data(ip, prefix));
    }

    /// One request of a client: the reply (rc, payload), or None when the op takes no reply.
    fn request(&self, client_fd: i32, op: u16, payload: &[u8]) -> Option<(i32, Vec<u8>)> {
        match op {
            CTL_OP_SUBSCRIBE | CTL_OP_FILTER => {
                let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(c) = clients.iter_mut().find(|c| c.fd.as_raw_fd() == client_fd) {
                    c.subscriber = true;
                    if op == CTL_OP_FILTER && payload.len() >= 12 {
                        c.filter = KevFilter {
                            vendor: le_u32(payload, 0),
                            class: le_u32(payload, 4),
                            subclass: le_u32(payload, 8),
                        };
                    }
                }
                None
            }
            CTL_OP_GET_STATE => {
                let mut st = self.live_snapshot();
                st.scan_gen = self.scan.lock().unwrap_or_else(PoisonError::into_inner).generation;
                Some((0, st.encode().to_vec()))
            }
            CTL_OP_SET_POWER => {
                let on = payload.first().copied().unwrap_or(0) != 0;
                self.enqueue(Cmd::Power(on));
                Some((0, Vec::new()))
            }
            CTL_OP_SCAN => {
                if !self.with_live(|l| l.powered) {
                    return Some((-libc::ENETDOWN, Vec::new()));
                }
                let ssid = payload
                    .first()
                    .map(|&n| usize::from(n).min(32))
                    .filter(|&n| n > 0 && payload.len() > n)
                    .map(|n| payload[1..1 + n].to_vec());
                let mut cache = self.scan.lock().unwrap_or_else(PoisonError::into_inner);
                if cache.busy {
                    return Some((0, Vec::new())); // gets the running scan's SCAN_DONE
                }
                cache.busy = true;
                let reuse = ssid.is_none() && cache.good_until.is_some_and(|t| Instant::now() < t);
                drop(cache);
                self.enqueue(if reuse { Cmd::ScanReused } else { Cmd::Scan(ssid) });
                Some((0, Vec::new()))
            }
            CTL_OP_CURRENT_BSS => {
                let cache = self.scan.lock().unwrap_or_else(PoisonError::into_inner);
                Some((0, encode_scan_page(cache.generation, cache.current.as_slice(), 0, Duration::ZERO)))
            }
            CTL_OP_GET_SCAN => {
                let start = le_u32(payload, 0) as usize;
                let cache = self.scan.lock().unwrap_or_else(PoisonError::into_inner);
                let elapsed = cache.stored_at.map_or(Duration::ZERO, |t| t.elapsed());
                Some((0, encode_scan_page(cache.generation, &cache.list, start, elapsed)))
            }
            CTL_OP_JOIN => {
                let Some(req) = JoinRequest::decode(payload) else { return Some((-libc::EINVAL, Vec::new())) };
                match req.to_ow_join() {
                    Ok(mut j) => j.wipe(),
                    Err(e) => return Some((e, Vec::new())),
                }
                if !self.with_live(|l| l.powered) {
                    self.with_live(|l| l.assoc_result = ASSOC_FAILED);
                    if req.modern {
                        self.post_80211(APPLE80211_M_ASSOC_DONE, &assoc_done_payload(ASSOC_FAILED, req.bssid));
                    } else {
                        self.post_80211(APPLE80211_M_ASSOC_DONE, &[]);
                    }
                    return Some((-libc::ENXIO, Vec::new()));
                }
                // The join is under way from the request on: ASSOCIATE_RESULT reads "running" at once.
                self.with_live(|l| {
                    l.assoc_result = ASSOC_RUNNING;
                    if l.link != LINK_UP {
                        l.link = LINK_AUTH;
                    }
                });
                self.enqueue(Cmd::Join(req));
                Some((0, Vec::new()))
            }
            CTL_OP_DISCONNECT => {
                self.enqueue(Cmd::Disconnect);
                Some((0, Vec::new()))
            }
            CTL_OP_SCAN_CLEAR => {
                let mut cache = self.scan.lock().unwrap_or_else(PoisonError::into_inner);
                cache.list.clear();
                cache.stored_at = None;
                cache.good_until = None;
                Some((0, Vec::new()))
            }
            _ => Some((-libc::EOPNOTSUPP, Vec::new())),
        }
    }
}

/// An iOS-initiated join under way.
struct Pending {
    ssid: Vec<u8>,
    bssid: [u8; 6],
    deadline: Instant,
    reselect_at: Option<Instant>,
    modern: bool,
    keyed: bool,
}

/// The worker: carries out the radio's commands one at a time, keeps [`LiveWifi`] and posts the events.
struct Worker {
    ctl: Arc<Ctl>,
    radio: Box<dyn Radio>,
    pending: Option<Pending>,
    reuse_done_at: Option<Instant>,
    next_sample: Option<Instant>,
    /// The last RSSI_CHANGED record's (RSSI, rate); None: the next joined state posts one.
    signal_sent: Option<(i32, u32)>,
}

impl Worker {
    fn run(mut self) -> Box<dyn Radio> {
        loop {
            let Some(cmd) = self.next_command() else { break };
            match cmd {
                Some(c) => self.handle(c),
                None => self.timers(),
            }
        }
        self.pending = None;
        self.radio
    }

    /// The next command, or Some(None) when a timer is due, or None when the control stops.
    fn next_command(&mut self) -> Option<Option<Cmd>> {
        let mut q = self.ctl.queue.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if self.ctl.stop.load(Ordering::Acquire) {
                return None;
            }
            if let Some(c) = q.pop_front() {
                return Some(Some(c));
            }
            let due = [
                self.pending.as_ref().map(|p| p.reselect_at.unwrap_or(p.deadline)),
                self.reuse_done_at,
                self.next_sample,
                self.radio.lease_deadline(),
            ]
            .into_iter()
            .flatten()
            .min();
            match due {
                Some(t) => {
                    let now = Instant::now();
                    if t <= now {
                        return Some(None);
                    }
                    q = self.ctl.cv.wait_timeout(q, t - now).unwrap_or_else(PoisonError::into_inner).0;
                }
                None => q = self.ctl.cv.wait(q).unwrap_or_else(PoisonError::into_inner),
            }
        }
    }

    fn handle(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Power(on) => self.power(on),
            Cmd::Scan(ssid) => self.scan(ssid.as_deref()),
            Cmd::ScanReused => {
                // A queued off-on cycle may have invalidated the scan since admission.
                let expiry = self.ctl.scan.lock().unwrap_or_else(PoisonError::into_inner).good_until;
                if expiry.is_some_and(|t| Instant::now() < t) {
                    self.reuse_done_at = Some(Instant::now() + SCAN_REUSE_DELAY);
                } else {
                    self.scan(None);
                }
            }
            Cmd::Join(req) => self.join(req),
            Cmd::Disconnect => self.disconnect(),
            Cmd::Sup(ev) => self.supplicant_event(ev),
        }
    }

    fn timers(&mut self) {
        let now = Instant::now();
        if self.pending.as_ref().is_some_and(|p| p.deadline <= now) {
            logi!("ikernel: wifi control: join: no result in {} s", JOIN_TIMEOUT.as_secs());
            self.radio.leave();
            self.join_failed(ASSOC_TIMEOUT);
        } else if self.pending.as_ref().and_then(|p| p.reselect_at).is_some_and(|t| t <= now) {
            self.retry_selection();
        }
        if self.reuse_done_at.is_some_and(|t| t <= now) {
            self.reuse_done_at = None;
            let mut cache = self.ctl.scan.lock().unwrap_or_else(PoisonError::into_inner);
            cache.busy = false;
            cache.generation = cache.generation.wrapping_add(1); // every reader starts the list again
            drop(cache);
            self.ctl.post_80211(APPLE80211_M_SCAN_DONE, &[]);
        }
        if self.next_sample.is_some_and(|t| t <= now) {
            self.sample();
        }
        if self.radio.lease_deadline().is_some_and(|t| t <= now) {
            let st = self.ctl.live_snapshot();
            if let Some(link) = self.radio.refresh_lease(&st) {
                self.update_address(link.as_ref());
            }
        }
    }

    // DHCP never tears down a healthy Wi-Fi association. Publish only actual IP address changes.
    fn update_address(&self, link: Option<&InterfaceLink>) {
        let (old, new, recovered) = self.ctl.with_live(|live| {
            let old = live.ipv4;
            if let (None, Some(l)) = (old, link) {
                // Initial DHCP can fail before configure() discovers the real BSSID
                // and channel. Complete that association on the successful retry.
                let prev_bssid = live.bssid;
                live.set_up(l, live.keyed);
                return (old, live.ipv4, Some((live.clone(), prev_bssid)));
            }
            live.ipv4 = link.map(|l| (l.ip, l.prefix));
            live.gateway = link.and_then(|l| l.gateway);
            live.dns = link.map_or_else(Vec::new, |l| l.dns.iter().copied().take(4).collect());
            (old, live.ipv4, None)
        });
        if let Some((st, prev_bssid)) = recovered {
            if st.bssid != prev_bssid {
                self.remember_current_bss(&st);
                self.ctl.post_80211(APPLE80211_M_BSSID_CHANGED, &[]);
            }
        }
        if old != new {
            if let Some((ip, prefix)) = old {
                self.ctl.post_inet(KEV_INET_ADDR_DELETED, ip, prefix);
            }
            if let Some((ip, prefix)) = new {
                self.ctl.post_inet(KEV_INET_NEW_ADDR, ip, prefix);
            }
        }
    }

    fn power(&mut self, on: bool) {
        let was = self.ctl.with_live(|l| l.powered);
        if was == on {
            return; // a set to the state it has says nothing (each POWER_CHANGED makes wifid redraw its clients)
        }
        if !on {
            if self.pending.is_some() {
                self.radio.leave();
                self.join_failed(ASSOC_FAILED);
            } else if self.ctl.with_live(|l| l.link == LINK_UP) {
                self.radio.leave();
                self.left(false, 0);
            }
            if let Err(e) = self.radio.power(false) {
                loge!("ikernel: wifi control: power off: errno {}", -e);
            }
            self.ctl.with_live(|l| {
                l.powered = false;
                l.set_down();
            });
            self.reuse_done_at = None;
            let mut cache = self.ctl.scan.lock().unwrap_or_else(PoisonError::into_inner);
            cache.list.clear();
            cache.stored_at = None;
            cache.generation = cache.generation.wrapping_add(1);
            cache.good_until = None;
            cache.busy = false;
            drop(cache);
            logi!("ikernel: wifi control: power 0");
            self.ctl.post_80211(APPLE80211_M_POWER_CHANGED, &[]);
            return;
        }
        if let Err(e) = self.radio.power(true) {
            loge!("ikernel: wifi control: power on: errno {}", -e);
            return;
        }
        self.ctl.with_live(|l| {
            l.powered = true;
            l.set_down();
        });
        logi!("ikernel: wifi control: power 1");
        self.ctl.post_80211(APPLE80211_M_POWER_CHANGED, &[]);
    }

    fn store_scan(&self, list: Vec<ScannedBss>, good: bool) -> usize {
        let mut cache = self.ctl.scan.lock().unwrap_or_else(PoisonError::into_inner);
        let n = list.len();
        if let Some(current) = &mut cache.current {
            if let Some(fresh) = list.iter().find(|b| b.bssid == current.bssid && b.ssid == current.ssid) {
                *current = fresh.clone();
            }
        }
        cache.list = list;
        cache.generation = cache.generation.wrapping_add(1);
        let now = Instant::now();
        cache.stored_at = Some(now);
        cache.good_until = good.then_some(now + SCAN_REUSE);
        cache.busy = false;
        n
    }

    fn scan(&mut self, ssid: Option<&[u8]>) {
        if !self.ctl.with_live(|l| l.powered) {
            self.ctl.scan.lock().unwrap_or_else(PoisonError::into_inner).busy = false;
            return;
        }
        self.ctl.with_live(|l| {
            if l.link == LINK_IDLE {
                l.link = LINK_SCANNING;
            }
        });
        let result = self.radio.scan(ssid);
        self.ctl.with_live(|l| {
            if l.link == LINK_SCANNING {
                l.link = LINK_IDLE;
            }
        });
        let (n, err) = match result {
            Ok(list) => (self.store_scan(list, true), 0),
            Err(e) => {
                self.ctl.scan.lock().unwrap_or_else(PoisonError::into_inner).busy = false;
                (0, e)
            }
        };
        static SHOWN: AtomicU32 = AtomicU32::new(0);
        if SHOWN.fetch_add(1, Ordering::Relaxed) < 20 {
            logi!("ikernel: wifi control: scan done: {} networks (errno {})", n, -err);
        }
        self.ctl.post_80211(APPLE80211_M_SCAN_DONE, &[]);
    }

    fn retry_selection(&mut self) -> bool {
        let Some(p) = self.pending.as_mut() else { return false };
        if p.reselect_at.take().is_none() || Instant::now() >= p.deadline || !self.radio.reselect() {
            return false;
        }
        p.bssid = [0; 6];
        self.ctl.with_live(|l| l.bssid = [0; 6]);
        logi!("ikernel: wifi control: AP unavailable before authentication, automatic selection");
        true
    }

    fn join(&mut self, req: JoinRequest) {
        // SET_POWER is asynchronous. A join admitted before the worker turned the radio off
        // must still finish the guest request without starting the supplicant.
        if !self.ctl.with_live(|l| l.powered) {
            self.ctl.with_live(|l| {
                l.assoc_result = ASSOC_FAILED;
                l.set_down();
            });
            self.post_assoc_done(ASSOC_FAILED, req.modern, req.bssid);
            return;
        }
        let Ok(mut join) = req.to_ow_join() else { return };
        if self.pending.is_some() {
            self.radio.leave(); // the earlier join is cut short: iOS's newest request wins
            self.pending = None;
        } else if self.ctl.with_live(|l| l.link == LINK_UP) {
            self.radio.leave();
            self.left(false, 0);
        }
        let ies = {
            let cache = self.ctl.scan.lock().unwrap_or_else(PoisonError::into_inner);
            let (entry, select) = cache.association(&req, Instant::now());
            join.bssid = entry.filter(|_| select).map_or([0; 6], |b| b.bssid);
            if let Some(b) = entry.filter(|_| select) {
                logi!(
                    "ikernel: wifi control: association target {} MHz ({}), {} dBm",
                    b.freq_mhz,
                    if req.bssid == b.bssid { "iOS" } else { "band preference" },
                    b.rssi_dbm
                );
            }
            entry.map(|b| b.ies.clone())
        };
        logi!(
            "ikernel: wifi control: join: a network name of {} bytes, {}{}",
            req.ssid.len(),
            match req.key_kind {
                KEY_PMK => "a PSK",
                KEY_PASSPHRASE => "a passphrase",
                _ => "open",
            },
            if ies.is_some() { "" } else { ", not in the last scan" }
        );
        let keyed = req.key_kind != KEY_NONE;
        // Only a preference invented by this worker may be relaxed. An
        // explicit BSSID from Apple80211 belongs to the guest.
        let prefer = join.bssid != [0; 6] && join.bssid != req.bssid;
        self.start_join(join, ies, req.modern, keyed, prefer);
    }

    fn start_join(&mut self, mut join: OwJoin, ies: Option<Vec<u8>>, modern: bool, keyed: bool, prefer: bool) {
        let rc = self.radio.join(&join, ies.as_deref());
        let ssid = join.ssid().to_vec();
        let bssid = join.bssid;
        join.wipe();
        match rc {
            Ok(()) => {
                self.ctl.with_live(|l| {
                    l.link = LINK_AUTH;
                    l.assoc_result = ASSOC_RUNNING;
                    l.ssid = ssid.clone();
                    l.bssid = bssid;
                    l.keyed = keyed;
                });
                let now = Instant::now();
                let reselect_at = prefer.then_some(now + AP_SEARCH);
                self.pending = Some(Pending { ssid, bssid, deadline: now + JOIN_TIMEOUT, reselect_at, modern, keyed });
            }
            Err(e) => {
                loge!("ikernel: wifi control: join could not start: errno {}", -e);
                self.ctl.with_live(|l| {
                    l.assoc_result = ASSOC_FAILED;
                    l.set_down();
                });
                self.post_assoc_done(ASSOC_FAILED, modern, bssid);
            }
        }
    }

    fn join_failed(&mut self, result: u8) {
        let Some(p) = self.pending.take() else { return };
        self.ctl.with_live(|l| {
            l.assoc_result = result;
            l.set_down();
        });
        logi!("ikernel: wifi control: join failed (result {})", result);
        self.post_assoc_done(result, p.modern, p.bssid);
    }

    fn post_assoc_done(&self, result: u8, modern: bool, bssid: [u8; 6]) {
        if modern {
            self.ctl.post_80211(APPLE80211_M_ASSOC_DONE, &assoc_done_payload(result, bssid));
        } else {
            self.ctl.post_80211(APPLE80211_M_ASSOC_DONE, &[]);
        }
    }

    fn disconnect(&mut self) {
        if self.pending.is_some() {
            logi!("ikernel: wifi control: leave (a join cut short)");
            self.radio.leave();
            self.join_failed(ASSOC_FAILED);
            return;
        }
        if self.ctl.with_live(|l| l.link == LINK_UP) {
            logi!("ikernel: wifi control: leave");
            self.radio.leave();
            self.left(false, 0);
        }
    }

    fn supplicant_event(&mut self, ev: SupEvent) {
        match ev {
            SupEvent::Joined => {
                let Some(p) = self.pending.take() else { return };
                let link = self.radio.configure(&p.ssid, (p.bssid != [0; 6]).then_some(p.bssid));
                self.joined(&p, link);
            }
            SupEvent::JoinFailed { status, code } => {
                if self.pending.is_none() {
                    return;
                }
                if matches!(
                    status,
                    onebridges::wifi::proto::OW_JOIN_NO_NETWORK | onebridges::wifi::proto::OW_JOIN_TIMEOUT
                ) && self.retry_selection()
                {
                    return;
                }
                logi!("ikernel: wifi control: join failed: status {} code {}", status, code);
                let result = match status {
                    onebridges::wifi::proto::OW_JOIN_AUTH => ASSOC_BAD_KEY,
                    onebridges::wifi::proto::OW_JOIN_TIMEOUT => ASSOC_TIMEOUT,
                    _ => ASSOC_FAILED,
                };
                self.radio.leave();
                self.join_failed(result);
            }
            SupEvent::Disconnected { code } => {
                // During a join the supplicant reports the old link's end too: the join's own result follows.
                if self.pending.is_none() && self.ctl.with_live(|l| l.link == LINK_UP) {
                    logi!("ikernel: wifi control: link down (reason {})", code);
                    self.radio.link_lost();
                    self.left(true, code);
                }
            }
            SupEvent::Died => {
                if self.pending.is_some() {
                    self.join_failed(ASSOC_FAILED);
                }
            }
        }
    }

    fn remember_current_bss(&self, st: &LiveWifi) {
        let mut cache = self.ctl.scan.lock().unwrap_or_else(PoisonError::into_inner);
        cache.current = cache.list.iter().find(|b| b.bssid == st.bssid && b.ssid.as_bytes() == st.ssid).cloned();
    }

    /// A join that worked, in the hosted driver's order: the link for the network configuration, the join's
    /// result, the network's name and access point, the Apple80211 link event, then the first signal record.
    fn joined(&mut self, p: &Pending, link: Option<InterfaceLink>) {
        let st = self.ctl.with_live(|l| {
            if let Some(link) = link.as_ref() {
                l.set_up(link, p.keyed);
            } else {
                l.link = LINK_UP;
                l.assoc_result = ASSOC_OK;
                l.ssid = p.ssid.clone();
                l.keyed = p.keyed;
            }
            l.clone()
        });
        self.remember_current_bss(&st);
        logi!(
            "ikernel: wifi control: join done: joined {} ({} MHz, {} dBm, {} Mb/s){}",
            String::from_utf8_lossy(&st.ssid),
            st.freq_mhz,
            st.rssi_dbm,
            st.tx_rate_mbps,
            st.ipv4.map_or_else(|| ", no address".into(), |(ip, pfx)| format!(", {ip}/{pfx}"))
        );
        self.ctl.post_dl(KEV_DL_LINK_ON);
        if let Some((ip, prefix)) = st.ipv4 {
            self.ctl.post_inet(KEV_INET_NEW_ADDR, ip, prefix);
        }
        self.post_assoc_done(ASSOC_OK, p.modern, st.bssid);
        self.ctl.post_80211(APPLE80211_M_SSID_CHANGED, &[]);
        self.ctl.post_80211(APPLE80211_M_BSSID_CHANGED, &[]);
        self.ctl.post_80211(APPLE80211_M_LINK_CHANGED, &link_event_payload(true, st.rssi_dbm, st.noise_dbm, false, 0));
        self.signal_sent = Some((st.rssi_dbm, st.tx_rate_mbps));
        self.ctl.post_80211(APPLE80211_M_RSSI_CHANGED, &lqm_payload(st.rssi_dbm, st.noise_dbm, st.tx_rate_mbps));
        self.next_sample = Some(Instant::now() + SIGNAL_PERIOD);
    }

    /// The joined network went away (a leave, the link's loss, power off): the events a driver sends.
    fn left(&mut self, involuntary: bool, reason: u32) {
        self.ctl.scan.lock().unwrap_or_else(PoisonError::into_inner).current = None;
        let old = self.ctl.with_live(|l| {
            let old = l.clone();
            l.set_down();
            old
        });
        self.next_sample = None;
        self.signal_sent = None;
        self.ctl.post_80211(APPLE80211_M_SSID_CHANGED, &[]);
        self.ctl.post_80211(APPLE80211_M_BSSID_CHANGED, &[]);
        self.ctl.post_dl(KEV_DL_LINK_OFF);
        if let Some((ip, prefix)) = old.ipv4 {
            self.ctl.post_inet(KEV_INET_ADDR_DELETED, ip, prefix);
        }
        self.ctl.post_80211(
            APPLE80211_M_LINK_CHANGED,
            &link_event_payload(false, old.rssi_dbm, old.noise_dbm, involuntary, reason),
        );
    }

    fn sample(&mut self) {
        if !self.ctl.with_live(|l| l.link == LINK_UP) {
            self.next_sample = None;
            return;
        }
        let (carrier, info) = self.radio.sample();
        if !carrier {
            logi!("ikernel: wifi control: link down (no carrier)");
            self.radio.link_lost();
            self.left(true, 0);
            return;
        }
        let (st, changed) = self.ctl.with_live(|l| {
            let changed = info.bssid.is_some_and(|b| b != l.bssid && b != [0; 6] && b[0] & 1 == 0);
            if changed {
                l.bssid = info.bssid.unwrap();
                l.freq_mhz = 0;
                l.rssi_dbm = 0;
                l.tx_rate_mbps = 0;
            }
            if let Some(f) = info.freq_mhz {
                l.freq_mhz = f;
            }
            if let Some(r) = info.rssi_dbm {
                l.rssi_dbm = r;
            }
            if let Some(r) = info.rate_mbps {
                l.tx_rate_mbps = r;
            }
            (l.clone(), changed)
        });
        if changed {
            self.remember_current_bss(&st);
            self.ctl.post_80211(APPLE80211_M_BSSID_CHANGED, &[]);
            self.signal_sent = None;
        }
        let due = match self.signal_sent {
            None => true,
            Some((r, t)) => {
                (st.rssi_dbm - r).abs() >= RSSI_STEP_DB
                    || if t == 0 { st.tx_rate_mbps != 0 } else { st.tx_rate_mbps.abs_diff(t) * 4 >= t }
            }
        };
        if due {
            self.signal_sent = Some((st.rssi_dbm, st.tx_rate_mbps));
            self.ctl.post_80211(APPLE80211_M_RSSI_CHANGED, &lqm_payload(st.rssi_dbm, st.noise_dbm, st.tx_rate_mbps));
        }
        self.next_sample = Some(Instant::now() + SIGNAL_PERIOD);
    }
}

/// The control's socket, server thread and worker thread.
pub struct WifiControl {
    ctl: Arc<Ctl>,
    path: String,
    wake: Arc<OwnedFd>,
    server: Option<JoinHandle<()>>,
    worker: Option<JoinHandle<Box<dyn Radio>>>,
}

impl WifiControl {
    /// Listens on `path` and starts the server and the worker with `radio`. On failure the radio comes back.
    #[allow(clippy::result_large_err)]
    fn start(
        path: &str,
        radio: Box<dyn Radio>,
        initial: LiveWifi,
        initial_scan: Vec<ScannedBss>,
    ) -> Result<WifiControl, (std::io::Error, Box<dyn Radio>)> {
        let listener = match listen_seqpacket(path) {
            Ok(fd) => fd,
            Err(e) => return Err((e, radio)),
        };
        // SAFETY: plain eventfd creation; owned below.
        let wake = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if wake < 0 {
            return Err((std::io::Error::last_os_error(), radio));
        }
        // SAFETY: `wake` is a new descriptor we own.
        let wake = Arc::new(unsafe { OwnedFd::from_raw_fd(wake) });
        // A link joined at the start is followed like one of the control's own: its signal from the first sample.
        let joined = initial.link == LINK_UP;
        let ctl = Arc::new(Ctl::new(initial));
        if !initial_scan.is_empty() {
            let mut cache = ctl.scan.lock().unwrap_or_else(PoisonError::into_inner);
            cache.list = initial_scan;
            cache.stored_at = Some(Instant::now());
            cache.generation = 1;
        }
        let worker = Worker {
            ctl: ctl.clone(),
            radio,
            pending: None,
            reuse_done_at: None,
            next_sample: joined.then(|| Instant::now() + SIGNAL_PERIOD),
            signal_sent: None,
        };
        let worker = std::thread::Builder::new().name("wifi-ctl-radio".into()).spawn(move || worker.run());
        let worker = match worker {
            Ok(h) => h,
            Err(e) => {
                // The radio moved into the closure that could not run: its Drop restored One UI's state.
                let _ = std::fs::remove_file(path);
                return Err((e, Box::new(NoRadio)));
            }
        };
        let (c2, w2) = (ctl.clone(), wake.clone());
        let server = std::thread::Builder::new().name("wifi-ctl".into()).spawn(move || serve(c2, listener, w2));
        let server = match server {
            Ok(h) => Some(h),
            Err(e) => {
                ctl.stop.store(true, Ordering::Release);
                ctl.cv.notify_all();
                let radio = worker.join().unwrap_or_else(|_| Box::new(NoRadio));
                let _ = std::fs::remove_file(path);
                return Err((e, radio));
            }
        };
        Ok(WifiControl { ctl, path: path.to_owned(), wake, server, worker: Some(worker) })
    }

    /// Stops both threads and gives the radio back (for its teardown). Removes the socket.
    fn stop(mut self) -> Box<dyn Radio> {
        self.ctl.stop.store(true, Ordering::Release);
        self.ctl.cv.notify_all();
        let one: u64 = 1;
        // SAFETY: writes 8 bytes to our eventfd to wake the server's poll.
        let _ = unsafe { libc::write(self.wake.as_raw_fd(), (&raw const one).cast(), 8) };
        if let Some(h) = self.server.take() {
            let _ = h.join();
        }
        let radio = self.worker.take().and_then(|h| h.join().ok()).unwrap_or_else(|| Box::new(NoRadio));
        self.ctl.clients.lock().unwrap_or_else(PoisonError::into_inner).clear();
        let _ = std::fs::remove_file(&self.path);
        radio
    }
}

/// The radio of a control whose worker could not be joined: nothing to restore from here.
struct NoRadio;

impl Radio for NoRadio {
    fn power(&mut self, _on: bool) -> Result<(), i32> {
        Err(-libc::ENODEV)
    }
    fn scan(&mut self, _ssid: Option<&[u8]>) -> Result<Vec<ScannedBss>, i32> {
        Err(-libc::ENODEV)
    }
    fn join(&mut self, _join: &OwJoin, _ies: Option<&[u8]>) -> Result<(), i32> {
        Err(-libc::ENODEV)
    }
    fn configure(&mut self, _ssid: &[u8], _bssid: Option<[u8; 6]>) -> Option<InterfaceLink> {
        None
    }
    fn leave(&mut self) {}
    fn link_lost(&mut self) {}
    fn sample(&mut self) -> (bool, NlLinkInfo) {
        (false, NlLinkInfo::default())
    }
    fn teardown(&mut self) {}
}

/// A SOCK_SEQPACKET listener on `path` (an old socket file is replaced), mode 0600: only xnuhost's own user (the
/// ikernel processes) connects.
pub(super) fn listen_seqpacket(path: &str) -> std::io::Result<OwnedFd> {
    let fd = open_sock(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK, 0)
        .map_err(|e| std::io::Error::from_raw_os_error(-e))?;
    // SAFETY: zeroed sockaddr_un with a bounded path copy.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_bytes();
    if bytes.len() >= addr.sun_path.len() {
        return Err(std::io::Error::from_raw_os_error(libc::ENAMETOOLONG));
    }
    for (d, s) in addr.sun_path.iter_mut().zip(bytes) {
        *d = *s as libc::c_char;
    }
    let _ = std::fs::remove_file(path);
    // SAFETY: binds and listens our socket on a valid sockaddr_un.
    unsafe {
        if libc::bind(fd.as_raw_fd(), (&raw const addr).cast(), std::mem::size_of::<libc::sockaddr_un>() as u32) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::listen(fd.as_raw_fd(), 64) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    let c = CString::new(path).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: valid C path.
    unsafe { libc::chmod(c.as_ptr(), 0o600) };
    Ok(fd)
}

/// The server: one thread, blocked in poll() on the listener, the wake eventfd and every client.
fn serve(ctl: Arc<Ctl>, listener: OwnedFd, wake: Arc<OwnedFd>) {
    let mut buf = vec![0u8; CTL_MAX_MSG];
    let mut pfds: Vec<libc::pollfd> = Vec::with_capacity(64);
    loop {
        pfds.clear();
        pfds.push(libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 });
        pfds.push(libc::pollfd { fd: wake.as_raw_fd(), events: libc::POLLIN, revents: 0 });
        {
            let clients = ctl.clients.lock().unwrap_or_else(PoisonError::into_inner);
            pfds.extend(clients.iter().map(|c| libc::pollfd {
                fd: c.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            }));
        }
        match xh_core::fd::poll_slice(&mut pfds, -1, false) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                loge!("ikernel: wifi control: poll: {}", e);
                break;
            }
        }
        if ctl.stop.load(Ordering::Acquire) {
            break;
        }
        if pfds[1].revents != 0 {
            let mut v = 0u64;
            // SAFETY: drains our eventfd into a local.
            let _ = unsafe { libc::read(wake.as_raw_fd(), (&raw mut v).cast(), 8) };
        }
        if pfds[0].revents & libc::POLLIN != 0 {
            accept_clients(&ctl, &listener);
        }
        let mut gone: Vec<i32> = Vec::new();
        for p in pfds.iter().skip(2).filter(|p| p.revents != 0) {
            if !serve_client(&ctl, p.fd, &mut buf) {
                gone.push(p.fd);
            }
        }
        if !gone.is_empty() {
            ctl.clients.lock().unwrap_or_else(PoisonError::into_inner).retain(|c| !gone.contains(&c.fd.as_raw_fd()));
        }
    }
}

fn accept_clients(ctl: &Ctl, listener: &OwnedFd) {
    loop {
        // SAFETY: accepts on our listening socket; the new descriptor is owned below.
        let fd = unsafe {
            libc::accept4(
                listener.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            )
        };
        if fd < 0 {
            return;
        }
        // Room for a burst of events (a join posts eight) and a full GET_SCAN page.
        let size: libc::c_int = 512 * 1024;
        // SAFETY: an int option on our socket.
        unsafe {
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, (&raw const size).cast(), 4);
        }
        // SAFETY: `fd` is a new descriptor we own.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        ctl.clients.lock().unwrap_or_else(PoisonError::into_inner).push(Client {
            fd,
            subscriber: false,
            filter: KevFilter::default(),
        });
    }
}

/// Reads and answers a client's packets; false when it is gone.
fn serve_client(ctl: &Ctl, fd: i32, buf: &mut [u8]) -> bool {
    loop {
        // SAFETY: reads one packet into `buf` from a socket of ours (non-blocking).
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
        if n == 0 {
            return false;
        }
        if n < 0 {
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            return e == libc::EAGAIN || e == libc::EINTR;
        }
        let msg = &buf[..n as usize];
        if msg.len() < CTL_HDR_LEN {
            continue;
        }
        let op = le_u16(msg, 0);
        let seq = le_u32(msg, 4);
        if let Some((rc, payload)) = ctl.request(fd, op, &msg[CTL_HDR_LEN..]) {
            let mut reply = Vec::with_capacity(CTL_REPLY_HDR_LEN + payload.len());
            put_u16(&mut reply, op | CTL_REPLY);
            put_u16(&mut reply, 0);
            put_u32(&mut reply, seq);
            put_u32(&mut reply, rc as u32);
            reply.extend_from_slice(&payload);
            // SAFETY: sends the reply on the client's socket.
            unsafe { libc::send(fd, reply.as_ptr().cast(), reply.len(), libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) };
        }
    }
}

/// Forwards the vendor supplicant's events to the control's worker.
struct SupSink {
    forward: Mutex<Option<Weak<Ctl>>>,
}

impl SupSink {
    fn new() -> Arc<Self> {
        Arc::new(SupSink { forward: Mutex::new(None) })
    }

    fn callback(self: &Arc<Self>) -> Box<dyn Fn(SupEvent) + Send + Sync> {
        let s = self.clone();
        Box::new(move |ev| s.push(ev))
    }

    fn push(&self, ev: SupEvent) {
        let fwd = self.forward.lock().unwrap_or_else(PoisonError::into_inner).as_ref().and_then(Weak::upgrade);
        if let Some(ctl) = fwd {
            ctl.enqueue(Cmd::Sup(ev));
        }
    }

    fn forward_to(&self, ctl: &Arc<Ctl>) {
        *self.forward.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::downgrade(ctl));
    }
}

/// The phone's radio: wlan0 through nl80211, the vendor's supplicant, our DHCP client and table 208.
struct RealRadio {
    ifname: String,
    restore: RestorePlan,
    supplicant: Option<Supplicant>,
    sink: Arc<SupSink>,
    root_parent: Option<String>,
    extra_dns: Vec<Ipv4Addr>,
    plan: RoutePlan,
    lease: Option<LeaseTimer>,
    acquiring: Option<AcquireRetry>,
    torn_down: bool,
}

impl Drop for RealRadio {
    /// The way back never depends on the control having run: a radio dropped without its teardown restores here.
    fn drop(&mut self) {
        self.teardown();
    }
}

impl RealRadio {
    fn supplicant(&mut self) -> Result<&mut Supplicant, i32> {
        if self.supplicant.is_none() {
            self.supplicant = Supplicant::open(&self.ifname, 8000, Some(self.sink.callback()));
        }
        self.supplicant.as_mut().ok_or(-libc::ENODEV)
    }

    /// Rebuilds the route plan with `wifi` (and the cellular link as it is now) and writes table 208 and the files.
    fn replan(&mut self, wifi: Option<InterfaceLink>) {
        let cell = discover_cellular_link();
        let plan = build_route_plan(wifi, cell, &self.extra_dns);
        if plan.wifi.is_some() || plan.cell.is_some() {
            if apply_route_plan(&plan) {
                self.restore.installed_rule_v4 = true;
            }
        } else if self.restore.installed_rule_v4 {
            let table = TABLE_IKERNEL.to_string();
            let pref = RULE_PRIORITY.to_string();
            run_ip(&[
                "-4".into(),
                "rule".into(),
                "del".into(),
                "from".into(),
                "all".into(),
                "lookup".into(),
                table.clone(),
                "pref".into(),
                pref,
            ]);
            run_ip(&["-4".into(), "route".into(), "flush".into(), "table".into(), table]);
            self.restore.installed_rule_v4 = false;
        }
        if plan.wifi.is_some() {
            if apply_ip6_route_plan(&plan) {
                self.restore.installed_rule_v6 = true;
            }
        } else if self.restore.installed_rule_v6 {
            let table = TABLE_IKERNEL.to_string();
            let pref = RULE_PRIORITY.to_string();
            run_ip(&[
                "-6".into(),
                "rule".into(),
                "del".into(),
                "from".into(),
                "all".into(),
                "lookup".into(),
                table.clone(),
                "pref".into(),
                pref,
            ]);
            run_ip(&["-6".into(), "route".into(), "flush".into(), "table".into(), table]);
            self.restore.installed_rule_v6 = false;
        }
        let parent = self.root_parent.clone();
        write_plan_files(&plan, &mut self.restore, parent.as_deref());
        self.plan = plan;
    }

    /// Drops the Wi-Fi address (ours, or the one the interface still carries), allmulti state, and Wi-Fi routes.
    fn drop_wifi_link(&mut self) {
        self.lease = None;
        self.acquiring = None;
        if let Some((dev, prev)) = self.restore.saved_allmulti.take() {
            let _ = set_iface_allmulti(&dev, prev);
        }
        let addr = self
            .restore
            .assigned_wlan_ip
            .take()
            .map(|(_, ip, prefix)| (ip, prefix))
            .or_else(|| self.plan.wifi.as_ref().map(|w| (w.ip, w.prefix)));
        if let Some((ip, prefix)) = addr {
            run_ip(&[
                "-4".into(),
                "addr".into(),
                "del".into(),
                format!("{ip}/{prefix}"),
                "dev".into(),
                self.ifname.clone(),
            ]);
        }
        if self.plan.wifi.is_some() {
            self.replan(None);
        }
    }
}

impl Radio for RealRadio {
    fn power(&mut self, on: bool) -> Result<(), i32> {
        if on {
            return if iface_is_admin_up(&self.ifname) { Ok(()) } else { set_iface_up(&self.ifname) };
        }
        if let Some(s) = self.supplicant.as_mut() {
            let _ = s.leave();
        }
        self.drop_wifi_link();
        Ok(())
    }

    fn scan(&mut self, ssid: Option<&[u8]>) -> Result<Vec<ScannedBss>, i32> {
        let ifindex = ifindex_of(&self.ifname).ok_or(-libc::ENODEV)?;
        let ssids: Vec<&[u8]> = ssid.into_iter().filter(|s| !s.is_empty() && s.len() <= 32).collect();
        nl80211_active_scan(ifindex, &ssids)
    }

    fn join(&mut self, join: &OwJoin, ies: Option<&[u8]>) -> Result<(), i32> {
        self.supplicant()?.join_selected(join, ies)
    }

    fn reselect(&mut self) -> bool {
        self.supplicant.as_mut().is_some_and(Supplicant::try_unpin_and_reselect)
    }

    fn configure(&mut self, ssid: &[u8], bssid: Option<[u8; 6]>) -> Option<InterfaceLink> {
        if let Some(s) = self.supplicant.as_mut() {
            let _ = s.release_bssid();
        }
        let ssid = String::from_utf8_lossy(ssid).into_owned();
        let previous = self.acquiring.take();
        self.lease = None;
        let link =
            acquire_wifi_link(&self.ifname, &ssid, bssid, self.supplicant.as_ref(), &mut self.restore, &mut self.lease);
        if link.is_none() {
            self.acquiring = Some(AcquireRetry::failed(previous, Instant::now()));
            // Keep the already published cellular/offline plan. A retry did
            // not change any addresses, multicast state or power settings.
            if previous.is_some() {
                return None;
            }
        }
        let ps = disable_power_save(&self.ifname, &mut self.restore, true);
        let allmulti = if link.is_some() {
            match set_iface_allmulti(&self.ifname, true) {
                Ok(prev) => {
                    if self.restore.saved_allmulti.is_none() {
                        self.restore.saved_allmulti = Some((self.ifname.clone(), prev));
                    }
                    "on"
                }
                Err(_) => "failed",
            }
        } else {
            "off"
        };
        self.replan(link.clone());
        logi!(
            "ikernel: wifi control: {} configured: ps_off={} mcast_route={} allmulti={}",
            self.ifname,
            ps.describe(),
            if link.is_some() { "224.0.0.0/4+ff00::/8" } else { "none" },
            allmulti
        );
        link
    }

    fn lease_deadline(&self) -> Option<Instant> {
        self.acquiring.map(|r| r.at).or_else(|| self.lease.map(|l| l.next))
    }

    fn refresh_lease(&mut self, state: &LiveWifi) -> Option<Option<InterfaceLink>> {
        if !state.powered || state.link != LINK_UP {
            self.acquiring = None;
            self.lease = None;
            return None;
        }
        let now = Instant::now();
        if let Some(retry) = self.acquiring {
            if now < retry.at {
                return None;
            }
            return self.configure(&state.ssid, (state.bssid != [0; 6]).then_some(state.bssid)).map(Some);
        }
        let mut timer = self.lease.take()?;
        if now < timer.expires {
            let mut link = self.plan.wifi.clone()?;
            let server = if now < timer.rebind { timer.server } else { None };
            let budget = (timer.expires - now).min(Duration::from_millis(750));
            match renew_dhcpv4(&link, server, budget) {
                Some(ack) if ack.msg_type == DHCP_ACK => {
                    self.lease = LeaseTimer::from_ack(&ack, now);
                    if ack.router.is_some() {
                        link.gateway = ack.router;
                    }
                    if !ack.dns.is_empty() {
                        link.dns = ack.dns;
                    }
                    if self.plan.wifi.as_ref() == Some(&link) {
                        return None;
                    }
                    self.replan(Some(link.clone()));
                    return Some(Some(link));
                }
                None => {
                    timer.retry(now);
                    self.lease = Some(timer);
                    return None;
                }
                _ => logi!("ikernel: wifi control: DHCP lease refused"),
            }
        }
        self.drop_wifi_link();
        Some(self.configure(&state.ssid, (state.bssid != [0; 6]).then_some(state.bssid)))
    }

    fn leave(&mut self) {
        if let Some(s) = self.supplicant.as_mut() {
            let _ = s.leave();
        }
        self.drop_wifi_link();
    }

    fn link_lost(&mut self) {
        self.drop_wifi_link();
    }

    fn sample(&mut self) -> (bool, NlLinkInfo) {
        let carrier = iface_has_carrier(&self.ifname);
        let info = ifindex_of(&self.ifname).map(nl80211_get_link_info).unwrap_or_default();
        (carrier, info)
    }

    fn teardown(&mut self) {
        if std::mem::replace(&mut self.torn_down, true) {
            return;
        }
        restore_sysctls_with(&self.restore.saved_sysctls, |path, val| {
            let _ = std::fs::write(path, val);
        });
        if let Some((ref dev, prev_ps)) = self.restore.saved_ps {
            if let Some(ifindex) = ifindex_of(dev) {
                let _ = nl80211_set_power_save(ifindex, prev_ps);
            }
        }
        for (path, val) in self.restore.saved_runtime_pm.drain(..) {
            let _ = std::fs::write(&path, val);
        }
        if let Some((ref dev, prev)) = self.restore.saved_allmulti.take() {
            let _ = set_iface_allmulti(dev, prev);
        }
        for argv in plan_cleanup_commands(&self.restore) {
            run_ip(&argv);
        }
        // Drop supplicant handle cleanly (disconnects our added network and removes any added STA interface).
        self.supplicant.take();
        if self.restore.started_chip {
            chip::give_back();
        }
        scrub_copied_wifi_files(&self.restore.scratch);
        let _ = std::fs::remove_file(&self.restore.resolv_conf);
        let _ = std::fs::remove_file(&self.restore.uplink_state);
        if let Some(ref p) = self.restore.wrote_network_v4 {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_dhcp_retry_is_prompt_bounded_and_independent_of_renewal() {
        let now = Instant::now();
        let mut prior = None;
        for delay in [500, 1000, 2000, 4000, 8000, 15000, 15000] {
            let retry = AcquireRetry::failed(prior, now);
            assert_eq!(retry.at - now, Duration::from_millis(delay));
            prior = Some(retry);
        }
        assert_eq!(AcquireRetry::failed(None, now).at - now, Duration::from_millis(500));
    }

    #[test]
    fn route_plan_prefers_wifi_with_cellular_failover_and_generates_resolv_conf() {
        let wifi = InterfaceLink {
            ifname: "wlan0".into(),
            ip: Ipv4Addr::new(192, 168, 1, 103),
            prefix: 24,
            netmask: Ipv4Addr::new(255, 255, 255, 0),
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            mac: Some([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]),
            mtu: 1500,
            dns: vec![Ipv4Addr::new(192, 168, 1, 1)],
            ssid: Some("HomeWiFi".into()),
            bssid: Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            freq_mhz: Some(5745),
            rssi_dbm: Some(-52),
            rate_mbps: Some(866),
        };
        let cell = InterfaceLink {
            ifname: "rmnet_data0".into(),
            ip: Ipv4Addr::new(10, 42, 0, 5),
            prefix: 30,
            netmask: Ipv4Addr::new(255, 255, 255, 252),
            gateway: None,
            mac: None,
            mtu: 1420,
            dns: vec![Ipv4Addr::new(198, 51, 100, 53)],
            ssid: None,
            bssid: None,
            freq_mhz: None,
            rssi_dbm: None,
            rate_mbps: None,
        };

        // Both active: Wi-Fi primary (metric 100), Cellular failover (metric 200).
        let plan = build_route_plan(Some(wifi.clone()), Some(cell.clone()), &[Ipv4Addr::new(127, 0, 0, 1)]);
        assert_eq!(plan.primary_ifname.as_deref(), Some("wlan0"));
        assert_eq!(plan.dns, wifi.dns);
        let resolv = format_resolv_conf(&plan.dns);
        assert!(resolv.contains("nameserver 192.168.1.1\n"));
        assert_eq!(resolv.matches("nameserver").count(), 1);
        let offline = build_route_plan(None, None, &cell.dns);
        assert!(offline.dns.is_empty());
        assert!(!format_resolv_conf(&offline.dns).contains("nameserver"));
        let mut changed = wifi.clone();
        changed.dns.clear();
        assert!(build_route_plan(Some(changed.clone()), Some(cell.clone()), &cell.dns).dns.is_empty());
        let advertised = Ipv4Addr::new(1, 1, 1, 1);
        changed.dns = vec![Ipv4Addr::LOCALHOST, advertised, advertised, Ipv4Addr::BROADCAST];
        assert_eq!(build_route_plan(Some(changed), None, &[]).dns, vec![advertised]);

        let cmds = plan_ip_commands(&plan);
        let joined: Vec<String> = cmds.iter().map(|c| c.join(" ")).collect();
        assert!(joined
            .iter()
            .any(|l| l.contains("default via 192.168.1.1 dev wlan0 src 192.168.1.103 metric 100 table 208")));
        assert!(joined
            .iter()
            .any(|l| l == "-4 route replace 224.0.0.0/4 dev wlan0 scope link src 192.168.1.103 metric 100 table 208"));
        assert!(joined.iter().any(|l| l.contains("default dev rmnet_data0 src 10.42.0.5 metric 200 table 208")));
        assert!(joined.iter().any(|l| l == "-4 rule add from all lookup 208 pref 16015"));

        let v6_joined: Vec<String> = plan_ip6_commands(&plan).iter().map(|c| c.join(" ")).collect();
        assert!(v6_joined
            .iter()
            .any(|l| l == "-6 route replace fe80::/64 dev wlan0 proto kernel metric 256 table 208"));
        assert!(v6_joined.iter().any(|l| l == "-6 route replace ff00::/8 dev wlan0 metric 256 table 208"));
        assert!(v6_joined.iter().any(|l| l == "-6 rule add from all lookup 208 pref 16015"));

        // network-v4 encodes both records (2 * 16 = 32 bytes).
        let nv4 = encode_network_v4(&plan);
        assert_eq!(nv4.len(), 32);
        assert_eq!(&nv4[0..4], &[192, 168, 1, 103]);
        assert_eq!(&nv4[8..12], &[192, 168, 1, 1]);
        assert_eq!(&nv4[16..20], &[10, 42, 0, 5]);

        // Wi-Fi unavailable: Cellular automatically becomes primary (metric 100); no Wi-Fi multicast or IPv6 rules.
        let cell_only = build_route_plan(None, Some(cell.clone()), &[]);
        assert_eq!(cell_only.dns, cell.dns);
        assert_eq!(cell_only.primary_ifname.as_deref(), Some("rmnet_data0"));
        let cell_cmds: Vec<String> = plan_ip_commands(&cell_only).iter().map(|c| c.join(" ")).collect();
        assert!(cell_cmds.iter().any(|l| l.contains("default dev rmnet_data0 src 10.42.0.5 metric 100 table 208")));
        assert!(!cell_cmds.iter().any(|l| l.contains("224.0.0.0/4")));
        assert!(plan_ip6_commands(&cell_only).is_empty());
    }

    #[test]
    fn dhcp_frame_round_trip_extracts_lease_and_dns() {
        let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        let xid = 0x1234_5678;
        let discover = dhcp_build_frame(mac, xid, DHCP_DISCOVER, None, None);
        assert!(discover.len() >= 14 + 20 + 8 + 300);
        assert_eq!(&discover[6..12], &mac);

        // Turn the discover frame into a synthetic server OFFER (op=2, ports 67->68, yiaddr + options).
        let mut reply = discover.clone();
        reply[14 + 20..14 + 22].copy_from_slice(&67u16.to_be_bytes());
        reply[14 + 22..14 + 24].copy_from_slice(&68u16.to_be_bytes());
        let bootp = 14 + 20 + 8;
        reply[bootp] = 2; // BOOTREPLY
        reply[bootp + 16..bootp + 20].copy_from_slice(&[192, 168, 1, 103]);
        let opts: &[u8] = &[
            53, 1, DHCP_OFFER, 54, 4, 192, 168, 1, 1, 1, 4, 255, 255, 255, 0, 3, 4, 192, 168, 1, 1, 6, 8, 192, 168, 1,
            1, 1, 1, 1, 1, 255,
        ];
        reply[bootp + 240..bootp + 240 + opts.len()].copy_from_slice(opts);

        let lease = dhcp_parse_reply(&reply, xid, mac).expect("valid OFFER");
        assert_eq!(lease.msg_type, DHCP_OFFER);
        assert_eq!(lease.ip, Ipv4Addr::new(192, 168, 1, 103));
        assert_eq!(lease.netmask, Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(lease.router, Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(lease.dns, vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(1, 1, 1, 1)]);
        assert!(dhcp_parse_reply(&reply, xid + 1, mac).is_none(), "wrong xid rejected");
    }

    #[test]
    fn lease_deadlines_and_renewal_keep_the_configured_address() {
        let mac = [2, 3, 4, 5, 6, 7];
        let ip = Ipv4Addr::new(192, 168, 1, 103);
        let mut packet = renewal_payload(ip, mac, 123);
        assert_eq!(&packet[10..12], &[0; 2]);
        assert_eq!(&packet[12..16], &ip.octets());
        assert_eq!(&packet[240..243], &[53, 1, DHCP_REQUEST]);
        assert_eq!(packet[252], 55, "no requested IP or server identifier on renew");
        packet[0] = 2;
        packet[16..20].copy_from_slice(&ip.octets());
        let opts =
            [53, 1, DHCP_ACK, 54, 4, 192, 168, 1, 1, 51, 4, 0, 0, 0, 120, 58, 4, 0, 0, 0, 50, 59, 4, 0, 0, 0, 100, 255];
        packet[240..240 + opts.len()].copy_from_slice(&opts);
        let mut ack = parse_bootp(&packet, 123, mac).unwrap();
        let now = Instant::now();
        let mut timer = LeaseTimer::from_ack(&ack, now).unwrap();
        assert_eq!(timer.next, now + Duration::from_secs(50));
        assert_eq!(timer.rebind, now + Duration::from_secs(100));
        timer.retry(timer.next);
        assert_eq!(timer.next, timer.rebind);
        timer.retry(timer.next);
        assert_eq!(timer.next, now + Duration::from_secs(120));
        ack.renewal = Some(101);
        let timer = LeaseTimer::from_ack(&ack, now).unwrap();
        assert_eq!(timer.next, now + Duration::from_secs(60));
        assert_eq!(timer.rebind, now + Duration::from_secs(105));
        ack.lifetime = Some(u32::MAX);
        assert!(LeaseTimer::from_ack(&ack, now).is_none());
        let mut incomplete = packet.clone();
        incomplete[249] = 255; // end before option 51
        assert!(parse_bootp(&incomplete, 123, mac).is_none());
        packet[16..20].fill(0);
        assert!(parse_bootp(&packet, 123, mac).is_none());
        packet[242] = DHCP_NAK;
        assert_eq!(parse_bootp(&packet, 123, mac).unwrap().msg_type, DHCP_NAK);
    }

    #[test]
    fn cleanup_and_sysctl_restoration_are_exact() {
        let restore = RestorePlan {
            scratch: "/tmp".into(),
            installed_rule_v4: true,
            installed_rule_v6: true,
            assigned_wlan_ip: Some(("wlan0".into(), Ipv4Addr::new(192, 168, 1, 103), 24)),
            saved_allmulti: Some(("wlan0".into(), false)),
            saved_ps: Some(("wlan0".into(), 1)),
            saved_sysctls: vec![
                ("/proc/sys/net/core/rmem_max".into(), "212992\n".into()),
                ("/proc/sys/net/ipv4/tcp_rmem".into(), "4096 131072 2097152\n".into()),
            ],
            saved_runtime_pm: Vec::new(),
            started_chip: false,
            wrote_network_v4: None,
            resolv_conf: "/tmp/resolv.conf".into(),
            uplink_state: "/tmp/uplink.state".into(),
        };
        let cmds: Vec<String> = plan_cleanup_commands(&restore).iter().map(|c| c.join(" ")).collect();
        assert_eq!(
            cmds,
            vec![
                "-4 rule del from all lookup 208 pref 16015",
                "-4 route flush table 208",
                "-6 rule del from all lookup 208 pref 16015",
                "-6 route flush table 208",
                "-4 addr del 192.168.1.103/24 dev wlan0",
            ]
        );
        let mut restored = Vec::new();
        restore_sysctls_with(&restore.saved_sysctls, |p, v| restored.push((p.to_owned(), v.to_owned())));
        assert_eq!(
            restored,
            vec![
                ("/proc/sys/net/ipv4/tcp_rmem".into(), "4096 131072 2097152\n".into()),
                ("/proc/sys/net/core/rmem_max".into(), "212992\n".into()),
            ]
        );
        assert_eq!(
            tune_tcp_mem_triplet("4096 131072 2097152\n", HIGH_THROUGHPUT_BUF_BYTES).as_deref(),
            Some("4096 262144 16777216\n")
        );
        assert_eq!(tune_tcp_mem_triplet("4096 262144 16777216\n", HIGH_THROUGHPUT_BUF_BYTES), None);
        assert_eq!(
            parse_ip_route_gateway(
                "default via 192.168.1.1 dev wlan0 table wlan0 proto static\n192.168.1.0/24 dev wlan0\n",
                "wlan0"
            ),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
    }

    #[test]
    fn nl80211_power_save_attrs_use_exact_linux_abi_and_scrub_deletes_android_files() {
        // Verified against <linux/nl80211.h>: CMD_SET=61, CMD_GET=62, ATTR_IFINDEX=3, ATTR_PS_STATE=93 (u32).
        assert_eq!(NL80211_CMD_SET_POWER_SAVE, 61);
        assert_eq!(NL80211_CMD_GET_POWER_SAVE, 62);
        assert_eq!(NL80211_ATTR_IFINDEX, 3);
        assert_eq!(NL80211_ATTR_PS_STATE, 93);

        let attrs = encode_power_save_attrs(7, NL80211_PS_DISABLED).expect("encode ps off");
        let parsed: Vec<(u16, Option<u32>)> = nl::attrs(&attrs).map(|(k, v)| (k, nl::u32_of(v))).collect();
        assert_eq!(parsed, vec![(3, Some(7)), (93, Some(0))]);
        assert_eq!(parse_power_save_reply(&attrs), Some(NL80211_PS_DISABLED));

        let attrs_on = encode_power_save_attrs(7, NL80211_PS_ENABLED).expect("encode ps on");
        assert_eq!(parse_power_save_reply(&attrs_on), Some(NL80211_PS_ENABLED));

        // Any host Wi-Fi credential files copied by older switch scripts are scrubbed without being read.
        let tmp_dir = std::env::temp_dir().join(format!("oneios-net-uplink-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let tmp_str = tmp_dir.to_str().unwrap();
        for name in SCRATCH_CRED_FILES {
            std::fs::write(tmp_dir.join(name), "android-secret").unwrap();
        }
        scrub_copied_wifi_files(tmp_str);
        for name in SCRATCH_CRED_FILES {
            assert!(!tmp_dir.join(name).exists(), "{name} must be unlinked after scrub");
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);

        // uplink.state carries Wi-Fi telemetry fields for bsd_if SIOCGA80211 once iOS joins.
        let info = UplinkInfo {
            wifi: Some(InterfaceLink {
                ifname: "wlan0".into(),
                ip: Ipv4Addr::new(192, 168, 1, 42),
                prefix: 24,
                netmask: Ipv4Addr::new(255, 255, 255, 0),
                gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
                mac: Some([0x02, 0xd2, 0x7a, 0x00, 0x00, 0x01]),
                mtu: 1500,
                dns: vec![Ipv4Addr::new(192, 168, 1, 1)],
                ssid: Some("Samsung6E".into()),
                bssid: Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]),
                freq_mhz: Some(5745),
                rssi_dbm: Some(-48),
                rate_mbps: Some(1200),
            }),
            cell: None,
            primary_ifname: Some("wlan0".into()),
            dns: vec![Ipv4Addr::new(192, 168, 1, 1)],
            resolv_conf: "/tmp/resolv.conf".into(),
            uplink_state: "/tmp/uplink.state".into(),
        };
        let state = format_uplink_state(&info);
        assert!(state.contains("wifi_ssid=Samsung6E\n"));
        assert!(state.contains("wifi_bssid=aa:bb:cc:dd:ee:01\n"));
        assert!(state.contains("wifi_freq_mhz=5745\n"));
        assert!(state.contains("wifi_rssi=-48\n"));
        assert!(state.contains("wifi_rate_mbps=1200\n"));
    }

    // ------------------------------------------------------------ live Wi-Fi control

    fn jreq(ssid: &[u8], key_kind: u8, key: &[u8], modern: bool) -> JoinRequest {
        JoinRequest { ssid: ssid.to_vec(), bssid: [0; 6], key_kind, key: key.to_vec(), modern }
    }

    fn dual_band(now: Instant) -> ScanCache {
        let ap = |id, freq_mhz, rssi_dbm| ScannedBss {
            ssid: "Home".into(),
            bssid: [id; 6],
            freq_mhz,
            rssi_dbm,
            capability: 0x11,
            // CCMP and PSK in an RSN information element.
            ies: vec![48, 20, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 2, 0, 0],
            ..Default::default()
        };
        ScanCache {
            list: vec![ap(2, 2422, -20), ap(4, 5220, -39), ap(6, 5220, -76)],
            stored_at: Some(now),
            good_until: Some(now + SCAN_REUSE),
            ..Default::default()
        }
    }

    #[test]
    fn association_prefers_strong_matching_5ghz_and_honors_explicit_access_point() {
        let now = Instant::now();
        let cache = dual_band(now);
        let mut req = jreq(b"Home", KEY_PMK, &[7; 32], true);
        assert_eq!(cache.association(&req, now), (Some(&cache.list[1]), true));
        req.bssid = [255; 6];
        assert_eq!(cache.association(&req, now), (Some(&cache.list[1]), true));
        req.bssid = [2; 6];
        assert_eq!(cache.association(&req, now), (Some(&cache.list[0]), true));
        req.bssid = [8; 6];
        assert_eq!(cache.association(&req, now), (None, false));
        req.bssid = [0; 6];
        assert_eq!(cache.association(&req, now + SCAN_REUSE), (Some(&cache.list[0]), false));
    }

    #[test]
    fn association_leaves_open_weak_stale_mixed_security_and_6ghz_selection_alone() {
        let now = Instant::now();
        let req = jreq(b"Home", KEY_PASSPHRASE, b"test-only", false);
        let open = jreq(b"Home", KEY_NONE, b"", false);
        let mut cache = dual_band(now);
        assert!(!cache.association(&open, now).1);
        cache.list[1].rssi_dbm = -66;
        assert!(!cache.association(&req, now).1);
        cache.list[1].rssi_dbm = -65;
        assert!(cache.association(&req, now).1);
        cache.list[1].age_ms = 7000;
        assert!(!cache.association(&req, now + Duration::from_secs(2)).1);
        cache.list[1].age_ms = 0;
        cache.list[1].ies[19] = 8; // SAE only
        assert!(!cache.association(&req, now).1);
        cache.list[1].ies[19] = 2;
        cache.list[1].bssid = [1; 6];
        assert!(!cache.association(&req, now).1);
        cache.list[1].bssid = [4; 6];
        cache.list[2].freq_mhz = 6015;
        assert!(!cache.association(&req, now).1);
        cache.list[2].ssid = "Other".into();
        assert!(cache.association(&req, now).1);
        cache.list[1].ssid = "Other".into();
        assert!(!cache.association(&req, now).1);
    }

    #[test]
    fn live_state_and_join_wire_formats_round_trip_at_fixed_offsets() {
        let st = LiveWifi {
            powered: true,
            link: LINK_UP,
            assoc_result: ASSOC_OK,
            keyed: true,
            ssid: b"Home".to_vec(),
            bssid: [1, 2, 3, 4, 5, 6],
            freq_mhz: 5180,
            rssi_dbm: -41,
            noise_dbm: -95,
            tx_rate_mbps: 1201,
            ipv4: Some((Ipv4Addr::new(192, 168, 1, 103), 24)),
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            dns: vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(1, 1, 1, 1)],
            scan_gen: 7,
            mac: [0xaa; 6],
            country: *b"IN",
        };
        let b = st.encode();
        // The offsets runtime/ikernel/src/wifi.rs decodes (its test checks the same bytes).
        assert_eq!(&b[..5], &[1, LINK_UP, ASSOC_OK, 1, 4]);
        assert_eq!(&b[5..9], b"Home");
        assert_eq!(&b[37..43], &[1, 2, 3, 4, 5, 6]);
        assert_eq!(b[43], 2);
        assert_eq!(&b[44..48], &5180u32.to_le_bytes());
        assert_eq!(&b[48..52], &(-41i32).to_le_bytes());
        assert_eq!(&b[60..65], &[192, 168, 1, 103, 24]);
        assert_eq!(&b[68..72], &[192, 168, 1, 1]);
        assert_eq!(&b[76..80], &[1, 1, 1, 1]);
        assert_eq!(&b[88..92], &7u32.to_le_bytes());
        assert_eq!(&b[98..100], b"IN");
        assert_eq!(LiveWifi::decode(&b), Some(st));
        assert_eq!(LiveWifi::decode(&b[..CTL_STATE_LEN - 1]), None);

        let req = JoinRequest {
            ssid: b"Cafe".to_vec(),
            bssid: [9; 6],
            key_kind: KEY_PASSPHRASE,
            key: b"password1".to_vec(),
            modern: true,
        };
        let wire = req.encode();
        assert_eq!((wire[0], &wire[1..5], wire[39], wire[40], wire[105]), (4, &b"Cafe"[..], KEY_PASSPHRASE, 9, 1));
        let back = JoinRequest::decode(&wire).unwrap();
        assert_eq!(back, req);
        let j = back.to_ow_join().unwrap();
        assert_eq!((j.ssid(), j.key(), j.security, j.key_raw), (&b"Cafe"[..], &b"password1"[..], OW_SECURITY_AUTO, 0));
        let pmk = jreq(b"X", KEY_PMK, &[7; 32], false);
        let j = pmk.to_ow_join().unwrap();
        assert_eq!((j.key_raw, j.key_length), (1, 32));
        let open = jreq(b"Open", KEY_NONE, &[], false);
        assert_eq!(open.to_ow_join().unwrap().security, OW_SECURITY_OPEN);
        let short = jreq(b"X", KEY_PASSPHRASE, b"1234", true);
        assert_eq!(short.to_ow_join().err(), Some(-libc::EINVAL));
        let bad_pmk = jreq(b"X", KEY_PMK, &[1; 31], true);
        assert_eq!(bad_pmk.to_ow_join().err(), Some(-libc::EINVAL));
        assert_eq!(JoinRequest::decode(&[0u8; CTL_JOIN_LEN]), None, "an empty network name is refused");
    }

    #[test]
    fn kernel_event_records_match_darwin_layouts() {
        let m = kev_message(5, KEV_VENDOR_APPLE, KEV_IEEE80211_CLASS, 1, APPLE80211_M_SCAN_DONE, &[0xee; 16]);
        assert_eq!(m.len(), KEV_MSG_HEADER_SIZE + 16);
        let words: Vec<u32> = m[..24].chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
        assert_eq!(words, vec![40, 1, 6, 1, 5, 10]);

        let d = apple80211_event_data(&[1, 2]);
        assert_eq!((&d[..4], d.len(), &d[16..]), (&b"en0\0"[..], 18, &[1u8, 2][..]));

        let n = net_event_data();
        assert_eq!((&n[..4], &n[8..11]), (&2u32.to_le_bytes()[..], &b"en\0"[..]));

        let inet = kev_in_data(Ipv4Addr::new(192, 168, 1, 103), 24);
        assert_eq!(&inet[24..28], &[192, 168, 1, 103]);
        assert_eq!(&inet[32..36], &0xffff_ff00u32.to_ne_bytes());
        assert_eq!(&inet[44..48], &[192, 168, 1, 255]);

        let link = link_event_payload(false, -60, -95, true, 4);
        assert_eq!(
            (link[0], &link[4..8], link[16], &link[20..24]),
            (1, &(-60i32).to_le_bytes()[..], 1, &4u32.to_le_bytes()[..])
        );
        assert_eq!(link_event_payload(true, -50, -95, false, 0)[0], 0);

        let lqm = lqm_payload(-48, -92, 866);
        assert_eq!(lqm.len(), 592);
        assert_eq!((lqm[0], &lqm[4..8], lqm[0x0e]), (1, &(-48i32).to_le_bytes()[..], 1));
        assert_eq!(&lqm[0x10..0x12], &(-92i16).to_le_bytes());
        assert_eq!(&lqm[0x90..0x94], &866_000u32.to_le_bytes());
        assert_eq!(&lqm[0x98..0x9c], &866_000u32.to_le_bytes());

        let a = assoc_done_payload(ASSOC_BAD_KEY, [4; 6]);
        assert_eq!(a.len(), 540);
        assert_eq!(
            (&a[..6], &a[0x214..0x218], &a[0x218..0x21c]),
            (&[4u8; 6][..], &21u32.to_le_bytes()[..], &1u32.to_le_bytes()[..])
        );

        // XNU's filter: a new socket takes nothing; vendor, then class, then subclass, 0 meaning any.
        assert!(!KevFilter::default().matches(1, 6, 1));
        let any = KevFilter { vendor: 0, class: 5, subclass: 5 };
        assert!(any.matches(9, 9, 9));
        let apple = KevFilter { vendor: 1, class: 0, subclass: 9 };
        assert!(apple.matches(1, 6, 1) && apple.matches(1, 1, 2) && !apple.matches(2, 6, 1));
        let wifi = KevFilter { vendor: 1, class: 6, subclass: 0 };
        assert!(wifi.matches(1, 6, 1) && !wifi.matches(1, 1, 2));
        let dl = KevFilter { vendor: 1, class: 1, subclass: 2 };
        assert!(dl.matches(1, 1, 2) && !dl.matches(1, 1, 1));
    }

    #[test]
    fn scan_pages_age_from_the_dump_once_and_reserve_the_unknown_sentinel() {
        let list = [125, u32::MAX, u32::MAX - 10].map(|age_ms| ScannedBss { age_ms, ..ScannedBss::default() });
        let ages = |elapsed| {
            let page = encode_scan_page(3, &list, 0, elapsed);
            [0, 1, 2].map(|index| le_u32(&page, 16 + index * CTL_SCAN_ENTRY_FIXED + 49))
        };
        assert_eq!(ages(Duration::ZERO), [125, 0, u32::MAX - 10]);
        assert_eq!(ages(Duration::from_secs(6)), [6125, 6000, u32::MAX - 1]);
        assert_eq!(ages(Duration::from_millis(7999)), [8124, 7999, u32::MAX - 1]);
        assert_eq!(ages(Duration::MAX), [u32::MAX - 1; 3]);
    }

    #[test]
    fn scan_pages_fit_one_packet_and_continue_where_they_stopped() {
        let list: Vec<ScannedBss> = (0..64u8)
            .map(|i| ScannedBss {
                ssid: format!("net{i}"),
                bssid: [i; 6],
                rssi_dbm: -40 - i32::from(i),
                freq_mhz: 2412,
                age_ms: u32::from(i),
                ies: vec![i; 1500], // cut to CTL_MAX_IES on the wire
                beacon_interval: 100,
                capability: 0x431,
            })
            .collect();
        let p0 = encode_scan_page(3, &list, 0, Duration::ZERO);
        assert!(CTL_REPLY_HDR_LEN + p0.len() <= CTL_MAX_MSG);
        let (generation, total, start, count) = (le_u32(&p0, 0), le_u32(&p0, 4), le_u32(&p0, 8), le_u32(&p0, 12));
        assert_eq!((generation, total, start), (3, 64, 0));
        assert!(count > 0 && count < 64, "a page holds part of 64 large records: {count}");
        // The first entry, field by field.
        let e = &p0[16..];
        assert_eq!((&e[..6], e[6], &e[7..11]), (&[0u8; 6][..], 4, &b"net0"[..]));
        assert_eq!(le_u16(e, 39) as i16, -40);
        assert_eq!(le_u16(e, 43), 2412);
        assert_eq!((le_u16(e, 45), le_u16(e, 47)), (100, 0x431));
        assert_eq!(le_u16(e, 53) as usize, CTL_MAX_IES);
        let p1 = encode_scan_page(3, &list, count as usize, Duration::from_millis(7000));
        assert_eq!(le_u32(&p1, 16 + 49), count + 7000);
        assert_eq!(le_u32(&p1, 8), count);
        assert_eq!(p1[16], count as u8, "the next page starts at the first entry not sent");
        assert_eq!(le_u32(&encode_scan_page(3, &list, 64, Duration::ZERO), 12), 0);
    }

    #[test]
    fn throughput_sysctl_floors_and_power_save_outcome_text() {
        assert_eq!(raise_scalar_sysctl("212992\n", HIGH_THROUGHPUT_BUF_BYTES).as_deref(), Some("16777216\n"));
        assert_eq!(raise_scalar_sysctl("33554432\n", HIGH_THROUGHPUT_BUF_BYTES), None, "never lowered");
        assert_eq!(raise_scalar_sysctl("1000\n", NETDEV_BACKLOG_MIN).as_deref(), Some("4096\n"));
        assert_eq!(raise_scalar_sysctl("junk", 1), None);
        assert!(SYSCTL_FLOORS.iter().any(|(p, v)| p.ends_with("rmem_default") && *v == 1 << 20));
        assert_eq!(PsOutcome { off: true, ..PsOutcome::default() }.describe(), "yes");
        assert_eq!(PsOutcome { off: true, retried: true, ..PsOutcome::default() }.describe(), "yes(retry)");
        assert_eq!(
            PsOutcome { off: false, before: Some(1), set_err: -libc::EOPNOTSUPP, retried: false }.describe(),
            format!("no(get=1 set_errno={})", libc::EOPNOTSUPP)
        );
        assert_eq!(
            PsOutcome { set_err: -libc::ENODEV, ..PsOutcome::default() }.describe(),
            "no(get=failed set_errno=19)"
        );
    }

    // A radio for the control's tests: joins answer through the same SupSink the phone's supplicant uses.
    struct FakeRadio {
        log: Arc<Mutex<Vec<String>>>,
        sink: Arc<SupSink>,
        scan: Vec<ScannedBss>,
        wrong_password_ssid: Vec<u8>,
    }

    impl FakeRadio {
        fn note(&self, s: String) {
            self.log.lock().unwrap().push(s);
        }
    }

    impl Radio for FakeRadio {
        fn reselect(&mut self) -> bool {
            self.note("automatic".into());
            true
        }
        fn power(&mut self, on: bool) -> Result<(), i32> {
            self.note(format!("power {}", u8::from(on)));
            Ok(())
        }
        fn scan(&mut self, ssid: Option<&[u8]>) -> Result<Vec<ScannedBss>, i32> {
            self.note(format!("scan {}", ssid.map_or(0, <[u8]>::len)));
            Ok(self.scan.clone())
        }
        fn join(&mut self, join: &OwJoin, ies: Option<&[u8]>) -> Result<(), i32> {
            self.note(format!(
                "join {} key={} ies={}",
                String::from_utf8_lossy(join.ssid()),
                join.key_length,
                ies.is_some()
            ));
            if join.ssid() == self.wrong_password_ssid.as_slice() {
                self.sink.push(SupEvent::JoinFailed { status: onebridges::wifi::proto::OW_JOIN_AUTH, code: 15 });
            } else {
                self.sink.push(SupEvent::Joined);
            }
            Ok(())
        }
        fn configure(&mut self, ssid: &[u8], bssid: Option<[u8; 6]>) -> Option<InterfaceLink> {
            self.note(format!("configure {}", String::from_utf8_lossy(ssid)));
            Some(InterfaceLink {
                ifname: "wlan0".into(),
                ip: Ipv4Addr::new(192, 168, 7, 20),
                prefix: 24,
                netmask: Ipv4Addr::new(255, 255, 255, 0),
                gateway: Some(Ipv4Addr::new(192, 168, 7, 1)),
                mac: Some([2; 6]),
                mtu: 1500,
                dns: vec![Ipv4Addr::new(192, 168, 7, 1)],
                ssid: Some(String::from_utf8_lossy(ssid).into_owned()),
                bssid: bssid.or(Some([7; 6])),
                freq_mhz: Some(5180),
                rssi_dbm: Some(-40),
                rate_mbps: Some(1200),
            })
        }
        fn leave(&mut self) {
            self.note("leave".into());
        }
        fn link_lost(&mut self) {
            self.note("lost".into());
        }
        fn sample(&mut self) -> (bool, NlLinkInfo) {
            (true, NlLinkInfo { rssi_dbm: Some(-40), rate_mbps: Some(1200), ..Default::default() })
        }
        fn teardown(&mut self) {
            self.note("teardown".into());
        }
    }

    #[test]
    fn automatic_reselection_only_before_auth_and_inside_the_first_join_deadline() {
        use onebridges::wifi::proto::{OW_JOIN_AUTH, OW_JOIN_NO_NETWORK};
        let ctl = Arc::new(Ctl::new(LiveWifi::from_link(true, None, false, None, *b"IN")));
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut worker = Worker {
            ctl: ctl.clone(),
            radio: Box::new(FakeRadio {
                log: log.clone(),
                sink: SupSink::new(),
                scan: Vec::new(),
                wrong_password_ssid: Vec::new(),
            }),
            pending: None,
            reuse_done_at: None,
            next_sample: None,
            signal_sent: None,
        };
        worker.store_scan(dual_band(Instant::now()).list, true);
        let req = jreq(b"Home", KEY_PMK, &[1; 32], true);
        let missing = || SupEvent::JoinFailed { status: OW_JOIN_NO_NETWORK, code: 0 };
        worker.join(req.clone());
        assert_eq!(ctl.live_snapshot().bssid, [4; 6]);
        let deadline = worker.pending.as_ref().unwrap().deadline;
        worker.pending.as_mut().unwrap().reselect_at = Some(Instant::now());
        worker.timers();
        assert_eq!(worker.pending.as_ref().unwrap().deadline, deadline);
        assert_eq!(ctl.live_snapshot().bssid, [0; 6]);
        worker.supplicant_event(missing());
        assert!(worker.pending.is_none());
        worker.join(req.clone());
        worker.supplicant_event(SupEvent::JoinFailed { status: OW_JOIN_AUTH, code: 15 });
        assert_eq!(ctl.live_snapshot().assoc_result, ASSOC_BAD_KEY);
        let mut explicit = req.clone();
        explicit.bssid = [2; 6];
        worker.join(explicit);
        worker.supplicant_event(missing());
        assert!(worker.pending.is_none());
        worker.join(req);
        worker.supplicant_event(missing());
        worker.supplicant_event(SupEvent::Joined);
        assert_eq!(ctl.live_snapshot().bssid, [7; 6], "report the actual AP after fallback");
        worker.disconnect();
        assert_eq!(ctl.live_snapshot().rssi_dbm, 0);
        let events = log.lock().unwrap();
        assert_eq!(events.iter().filter(|e| e.as_str() == "automatic").count(), 2);
        assert_eq!(events.iter().filter(|e| e.as_str() == "leave").count(), 4);
    }

    #[test]
    fn delayed_dhcp_completes_the_association_without_a_second_join() {
        let ctl = Arc::new(Ctl::new(LiveWifi::from_link(true, None, false, None, *b"IN")));
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut worker = Worker {
            ctl: ctl.clone(),
            radio: Box::new(FakeRadio {
                log: log.clone(),
                sink: SupSink::new(),
                scan: Vec::new(),
                wrong_password_ssid: Vec::new(),
            }),
            pending: None,
            reuse_done_at: None,
            next_sample: None,
            signal_sent: None,
        };
        let p = Pending {
            ssid: b"Home".to_vec(),
            bssid: [0; 6],
            deadline: Instant::now(),
            reselect_at: None,
            modern: true,
            keyed: true,
        };
        worker.store_scan(vec![ScannedBss { ssid: "Home".into(), bssid: [7; 6], ..ScannedBss::default() }], true);
        worker.joined(&p, None);
        assert!(ctl.live_snapshot().ipv4.is_none());
        let link = worker.radio.configure(&p.ssid, None).unwrap();
        worker.update_address(Some(&link));
        let live = ctl.live_snapshot();
        assert_eq!((live.link, live.keyed, live.bssid, live.freq_mhz), (LINK_UP, true, [7; 6], 5180));
        assert_eq!(live.ipv4, Some((link.ip, 24)));
        assert_eq!(ctl.scan.lock().unwrap().current.as_ref().unwrap().bssid, [7; 6]);
        worker.update_address(None);
        assert_eq!(ctl.live_snapshot().link, LINK_UP);
        assert!(ctl.live_snapshot().ipv4.is_none());
        assert_eq!(*log.lock().unwrap(), ["configure Home"]);
    }

    #[test]
    fn power_off_fences_queued_join_and_reused_scan_until_fresh_request() {
        let ctl = Arc::new(Ctl::new(LiveWifi::from_link(true, None, false, None, *b"IN")));
        let log = Arc::new(Mutex::new(Vec::new()));
        let sink = SupSink::new();
        sink.forward_to(&ctl);
        let mut worker = Worker {
            ctl: ctl.clone(),
            radio: Box::new(FakeRadio { log: log.clone(), sink, scan: Vec::new(), wrong_password_ssid: Vec::new() }),
            pending: None,
            reuse_done_at: None,
            next_sample: None,
            signal_sent: None,
        };
        worker.store_scan(vec![ScannedBss::default()], true);
        let join = jreq(b"Cafe", KEY_NONE, &[], true).encode();
        // Server accepts these before the worker has processed POWER 0.
        assert_eq!(ctl.request(-1, CTL_OP_SET_POWER, &[0]).unwrap().0, 0);
        assert_eq!(ctl.request(-1, CTL_OP_SCAN, &[0]).unwrap().0, 0);
        assert_eq!(ctl.request(-1, CTL_OP_JOIN, &join).unwrap().0, 0);
        let queued = std::mem::take(&mut *ctl.queue.lock().unwrap());
        for cmd in queued {
            worker.handle(cmd);
        }
        let state = ctl.live_snapshot();
        assert_eq!((state.powered, state.link, state.assoc_result), (false, LINK_OFF, ASSOC_FAILED));
        assert!(worker.pending.is_none() && worker.reuse_done_at.is_none());
        assert!(ctl.scan.lock().unwrap().list.is_empty());
        assert_eq!(*log.lock().unwrap(), ["power 0"]);
        worker.power(true);
        worker.handle(Cmd::ScanReused); // queued after off-on: must scan afresh
        assert!(worker.reuse_done_at.is_none());
        worker.handle(Cmd::ScanReused);
        assert!(worker.reuse_done_at.is_some());
        worker.power(false);
        assert!(worker.reuse_done_at.is_none());
        worker.power(true);
        assert_eq!(ctl.live_snapshot().link, LINK_IDLE);
        assert_eq!(*log.lock().unwrap(), ["power 0", "power 1", "scan 0", "power 0", "power 1"]);
    }

    fn connect_ctl(path: &str) -> OwnedFd {
        let fd = open_sock(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0).unwrap();
        // SAFETY: test-only sockaddr_un connect and a 5 s receive timeout (a missing event fails the test, no hang).
        unsafe {
            let mut addr: libc::sockaddr_un = std::mem::zeroed();
            addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
            for (d, s) in addr.sun_path.iter_mut().zip(path.as_bytes()) {
                *d = *s as libc::c_char;
            }
            assert_eq!(
                libc::connect(
                    fd.as_raw_fd(),
                    (&raw const addr).cast(),
                    std::mem::size_of::<libc::sockaddr_un>() as u32
                ),
                0
            );
            let tv = libc::timeval { tv_sec: 5, tv_usec: 0 };
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const tv).cast(),
                std::mem::size_of::<libc::timeval>() as u32,
            );
        }
        fd
    }

    fn send_msg(fd: &OwnedFd, op: u16, seq: u32, payload: &[u8]) {
        let mut m = Vec::new();
        put_u16(&mut m, op);
        put_u16(&mut m, 0);
        put_u32(&mut m, seq);
        m.extend_from_slice(payload);
        // SAFETY: test socket send.
        assert_eq!(unsafe { libc::send(fd.as_raw_fd(), m.as_ptr().cast(), m.len(), 0) }, m.len() as isize);
    }

    fn recv_msg(fd: &OwnedFd) -> Vec<u8> {
        let mut buf = vec![0u8; CTL_MAX_MSG];
        // SAFETY: test socket receive (SO_RCVTIMEO bounds it).
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        assert!(n > 0, "no packet within 5 s: {}", std::io::Error::last_os_error());
        buf.truncate(n as usize);
        buf
    }

    fn call(fd: &OwnedFd, op: u16, payload: &[u8]) -> (i32, Vec<u8>) {
        send_msg(fd, op, u32::from(op) * 3, payload);
        let r = recv_msg(fd);
        assert_eq!((le_u16(&r, 0), le_u32(&r, 4)), (op | CTL_REPLY, u32::from(op) * 3));
        (le_u32(&r, 8) as i32, r[CTL_REPLY_HDR_LEN..].to_vec())
    }

    /// (class, subclass, code, data) of the next event.
    fn next_event(fd: &OwnedFd) -> (u32, u32, u32, Vec<u8>) {
        let m = recv_msg(fd);
        assert_eq!(le_u32(&m, 0) as usize, m.len(), "total_size is the packet");
        assert_eq!(le_u32(&m, 4), KEV_VENDOR_APPLE);
        (le_u32(&m, 8), le_u32(&m, 12), le_u32(&m, 20), m[KEV_MSG_HEADER_SIZE..].to_vec())
    }

    fn codes_until(fd: &OwnedFd, last: (u32, u32)) -> Vec<(u32, u32, u32, Vec<u8>)> {
        let mut out = Vec::new();
        loop {
            let e = next_event(fd);
            let done = (e.0, e.2) == last;
            out.push(e);
            if done {
                return out;
            }
        }
    }

    #[test]
    fn control_socket_serves_state_power_scan_join_leave_and_kernel_events() {
        let dir = std::env::temp_dir().join(format!("oneios-wifictl-{}-{}", std::process::id(), line!()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(CTL_SOCK_NAME).to_string_lossy().into_owned();
        let log = Arc::new(Mutex::new(Vec::new()));
        let sink = SupSink::new();
        let bss = |ssid: &str, b: u8, ies: Vec<u8>| ScannedBss {
            ssid: ssid.into(),
            bssid: [b; 6],
            rssi_dbm: -40,
            freq_mhz: 5180,
            ies,
            beacon_interval: 100,
            capability: 0x11,
            ..ScannedBss::default()
        };
        let scan = vec![
            bss("Home", 1, vec![0, 4, b'H', b'o', b'm', b'e']),
            bss("Cafe", 2, vec![0, 4, b'C', b'a', b'f', b'e']),
        ];
        let radio = Box::new(FakeRadio {
            log: log.clone(),
            sink: sink.clone(),
            scan: scan.clone(),
            wrong_password_ssid: b"Locked".to_vec(),
        });
        // Clean unassociated handoff: powered ON, LINK_IDLE, no inherited Android SSID or IPv4.
        let initial = LiveWifi::from_link(true, None, false, Some([2; 6]), *b"IN");
        let control = WifiControl::start(&path, radio, initial, Vec::new()).map_err(|(e, _)| e).unwrap();
        sink.forward_to(&control.ctl);

        let cmd = connect_ctl(&path);
        let all = connect_ctl(&path); // every Apple event
        let wifi = connect_ctl(&path); // IEEE 802.11 class only
        let none = connect_ctl(&path); // subscribed, never filtered: takes nothing (XNU)
        send_msg(&all, CTL_OP_FILTER, 0, &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        send_msg(&wifi, CTL_OP_FILTER, 0, &[1, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0]);
        send_msg(&none, CTL_OP_SUBSCRIBE, 0, &[]);
        // Subscribe/filter takes no reply. A reply on each listener socket proves its preceding request ran
        // before the command socket can start the scan; sending on different sockets does not order the server.
        for listener in [&all, &wifi, &none] {
            assert_eq!(call(listener, CTL_OP_GET_STATE, &[]).0, 0);
        }

        // GET_STATE: clean unassociated handoff to iOS (no Android network inherited).
        let (rc, st) = call(&cmd, CTL_OP_GET_STATE, &[]);
        let st = LiveWifi::decode(&st).unwrap();
        assert_eq!((rc, st.powered, st.link, st.assoc_result), (0, true, LINK_IDLE, 0));
        assert_eq!((st.ssid.as_slice(), st.ipv4, st.country), (&b""[..], None, *b"IN"));
        assert_eq!(le_u32(&call(&cmd, CTL_OP_GET_SCAN, &0u32.to_le_bytes()).1, 4), 0);

        // SCAN: a radio scan and SCAN_DONE; a second request within 8 s reuses it (no radio scan, SCAN_DONE again).
        assert_eq!(call(&cmd, CTL_OP_SCAN, &[0; 33]).0, 0);
        assert_eq!(next_event(&wifi).2, APPLE80211_M_SCAN_DONE);
        assert_eq!(next_event(&all).2, APPLE80211_M_SCAN_DONE);
        let (rc, page) = call(&cmd, CTL_OP_GET_SCAN, &0u32.to_le_bytes());
        assert_eq!((rc, le_u32(&page, 4), le_u32(&page, 12)), (0, 2, 2));
        assert_eq!(&page[16 + 7..16 + 11], b"Home");
        assert_eq!(call(&cmd, CTL_OP_SCAN, &[0; 33]).0, 0);
        assert_eq!(next_event(&wifi).2, APPLE80211_M_SCAN_DONE);
        assert_eq!(next_event(&all).2, APPLE80211_M_SCAN_DONE);
        assert_eq!(log.lock().unwrap().iter().filter(|l| l.starts_with("scan")).count(), 1);
        let (rc, reused) = call(&cmd, CTL_OP_GET_SCAN, &0u32.to_le_bytes());
        assert_eq!(rc, 0);
        assert_ne!(le_u32(&reused, 0), le_u32(&page, 0));
        assert!(
            le_u32(&reused, 16 + 49) >= le_u32(&page, 16 + 49) + SCAN_REUSE_DELAY.as_millis() as u32,
            "GET_SCAN must include at least the reuse delay in the BSS age"
        );

        // JOIN (open, 656-byte layout): link on, address, ASSOC_DONE(1), names, link up, the first signal record.
        let mut join = jreq(b"Cafe", KEY_NONE, &[], true);
        join.bssid = [2; 6];
        assert_eq!(call(&cmd, CTL_OP_JOIN, &join.encode()).0, 0);
        let ev = codes_until(&all, (KEV_IEEE80211_CLASS, APPLE80211_M_RSSI_CHANGED));
        let order: Vec<(u32, u32)> = ev.iter().map(|e| (e.0, e.2)).collect();
        assert_eq!(
            order,
            vec![
                (1, KEV_DL_LINK_ON),
                (1, KEV_INET_NEW_ADDR),
                (6, APPLE80211_M_ASSOC_DONE),
                (6, APPLE80211_M_SSID_CHANGED),
                (6, APPLE80211_M_BSSID_CHANGED),
                (6, APPLE80211_M_LINK_CHANGED),
                (6, APPLE80211_M_RSSI_CHANGED),
            ]
        );
        assert_eq!(ev[1].3[24..28], [192, 168, 7, 20]);
        assert_eq!(ev[2].3.len(), 16 + ASSOC_EVENT27_SIZE);
        assert_eq!(le_u32(&ev[2].3, 16 + 0x214), u32::from(ASSOC_OK));
        assert_eq!(ev[5].3[16], 0, "LINK_CHANGED up");
        assert_eq!(ev[6].3.len(), 16 + LQM_SIZE);
        assert_eq!(le_u32(&ev[6].3, 16 + 4) as i32, -40);
        let (_, st) = call(&cmd, CTL_OP_GET_STATE, &[]);
        let st = LiveWifi::decode(&st).unwrap();
        assert_eq!((st.link, st.assoc_result, st.ssid.as_slice()), (LINK_UP, ASSOC_OK, &b"Cafe"[..]));
        assert_eq!((st.ipv4, st.tx_rate_mbps, st.freq_mhz), (Some((Ipv4Addr::new(192, 168, 7, 20), 24)), 1200, 5180));
        assert_eq!(
            codes_until(&wifi, (KEV_IEEE80211_CLASS, APPLE80211_M_RSSI_CHANGED))
                .iter()
                .map(|e| e.2)
                .collect::<Vec<_>>(),
            vec![9, 2, 3, 4, 39]
        );
        assert!(log.lock().unwrap().iter().any(|l| l == "join Cafe key=0 ies=true"), "{:?}", log.lock().unwrap());

        // Clearing scan results cannot change the associated AP's advertised security.
        assert_eq!(call(&cmd, CTL_OP_SCAN_CLEAR, &[]).0, 0);
        assert_eq!(le_u32(&call(&cmd, CTL_OP_GET_SCAN, &[0; 4]).1, 4), 0);
        let current = call(&cmd, CTL_OP_CURRENT_BSS, &[]).1;
        assert_eq!(le_u32(&current, 4), 1);
        assert_eq!(&current[16..22], &[2; 6]);
        assert_eq!(&current[16 + CTL_SCAN_ENTRY_FIXED..], &scan[1].ies);

        // DISCONNECT: the leave's events in the driver's order.
        assert_eq!(call(&cmd, CTL_OP_DISCONNECT, &[]).0, 0);
        let ev = codes_until(&all, (KEV_IEEE80211_CLASS, APPLE80211_M_LINK_CHANGED));
        assert_eq!(le_u32(&call(&cmd, CTL_OP_CURRENT_BSS, &[]).1, 4), 0);
        let order: Vec<(u32, u32, u32)> = ev.iter().map(|e| (e.0, e.1, e.2)).collect();
        assert_eq!(
            order,
            vec![
                (6, 1, APPLE80211_M_SSID_CHANGED),
                (6, 1, APPLE80211_M_BSSID_CHANGED),
                (1, 2, KEV_DL_LINK_OFF),
                (1, 1, KEV_INET_ADDR_DELETED),
                (6, 1, APPLE80211_M_LINK_CHANGED),
            ]
        );
        assert_eq!(&ev[2].3[8..10], b"en", "net_event_data of en0");
        assert_eq!(&ev[3].3[24..28], &[192, 168, 7, 20]);
        assert_eq!((&ev[4].3[..3], ev[4].3[16]), (&b"en0"[..], 1), "LINK_CHANGED down");
        let w: Vec<u32> =
            codes_until(&wifi, (KEV_IEEE80211_CLASS, APPLE80211_M_LINK_CHANGED)).iter().map(|e| e.2).collect();
        assert_eq!(w, vec![2, 3, 4]);
        let (_, st) = call(&cmd, CTL_OP_GET_STATE, &[]);
        let st = LiveWifi::decode(&st).unwrap();
        assert_eq!((st.link, st.ipv4, st.ssid.len()), (LINK_IDLE, None, 0));

        // A malformed join is refused at once; a wrong password ends in ASSOC_DONE 21 (Settings' "incorrect password").
        let short = jreq(b"Cafe", KEY_PASSPHRASE, b"123", true);
        assert_eq!(call(&cmd, CTL_OP_JOIN, &short.encode()).0, -libc::EINVAL);
        let locked = jreq(b"Locked", KEY_PASSPHRASE, b"wrongpass", true);
        assert_eq!(call(&cmd, CTL_OP_JOIN, &locked.encode()).0, 0);
        let ev = codes_until(&wifi, (KEV_IEEE80211_CLASS, APPLE80211_M_ASSOC_DONE));
        assert_eq!(le_u32(&ev.last().unwrap().3, 16 + 0x214), u32::from(ASSOC_BAD_KEY));
        let (_, st) = call(&cmd, CTL_OP_GET_STATE, &[]);
        assert_eq!(LiveWifi::decode(&st).unwrap().assoc_result, ASSOC_BAD_KEY);

        // SET_POWER 0: POWER_CHANGED once; scans and joins are refused while off.
        assert_eq!(call(&cmd, CTL_OP_SET_POWER, &[0]).0, 0);
        assert_eq!(codes_until(&wifi, (KEV_IEEE80211_CLASS, APPLE80211_M_POWER_CHANGED)).len(), 1);
        let (_, st) = call(&cmd, CTL_OP_GET_STATE, &[]);
        let st = LiveWifi::decode(&st).unwrap();
        assert_eq!((st.powered, st.link), (false, LINK_OFF));
        assert_eq!(call(&cmd, CTL_OP_SCAN, &[0; 33]).0, -libc::ENETDOWN);
        assert_eq!(call(&cmd, CTL_OP_JOIN, &join.encode()).0, -libc::ENXIO);
        assert_eq!(next_event(&wifi).2, APPLE80211_M_ASSOC_DONE, "a refused join still ends iOS's wait");
        // A second power-off changes nothing and says nothing; power-on stays LINK_IDLE (iOS decides what to join).
        assert_eq!(call(&cmd, CTL_OP_SET_POWER, &[0]).0, 0);
        assert_eq!(call(&cmd, CTL_OP_SET_POWER, &[1]).0, 0);
        assert_eq!(next_event(&wifi).2, APPLE80211_M_POWER_CHANGED);
        let (_, st) = call(&cmd, CTL_OP_GET_STATE, &[]);
        let st = LiveWifi::decode(&st).unwrap();
        assert_eq!((st.powered, st.link, st.ssid.as_slice()), (true, LINK_IDLE, &b""[..]));
        assert_eq!(
            log.lock().unwrap().iter().filter(|l| l.starts_with("join ")).count(),
            2,
            "power on must never auto-join any Android network"
        );

        // SCAN_CLEAR empties the list.
        assert_eq!(call(&cmd, CTL_OP_SCAN_CLEAR, &[]).0, 0);
        assert_eq!(le_u32(&call(&cmd, CTL_OP_GET_SCAN, &0u32.to_le_bytes()).1, 4), 0);
        assert_eq!(call(&cmd, 999, &[]).0, -libc::EOPNOTSUPP);

        // The unfiltered subscriber never got anything.
        let mut b = [0u8; 64];
        // SAFETY: test socket non-blocking receive.
        let n = unsafe { libc::recv(none.as_raw_fd(), b.as_mut_ptr().cast(), b.len(), libc::MSG_DONTWAIT) };
        assert!(n < 0, "a subscriber without a filter takes no event (XNU's kev_attach)");

        let mut radio = control.stop();
        assert!(!Path::new(&path).exists(), "the socket is removed at the stop");
        radio.teardown();
        assert_eq!(log.lock().unwrap().last().map(String::as_str), Some("teardown"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
