// SPDX-License-Identifier: MIT
//! The adapters together: OneiOS's drivers on one side, ikernel's links on the other. The supervisor (run.rs) makes
//! the bridge once the panel is up and before ikernel starts: the device readers start, the scratch folder is watched
//! for the battery and torch sockets (unixlink.rs), and every link line of the children's logs (childlog.rs) connects
//! its link then, no timer. At the end the bridge stops before the children are killed.

use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use onebridges::audio::{AudioBackend, AudioHelper};
use onebridges::brightness::{self as bright, Bright};
use onebridges::sensors::{self as ssc, Kind as SensorKind};
use onecamera::backend_hal::{
    sysfs_torch_brightness, SYSFS_SAMSUNG_REAR_FLASH, SYSFS_TORCH_LEDS, SYSFS_TORCH_SWITCHES,
};
use onecamera::link::Camera;
use xh_core::{loge, logi};

use crate::config::{GpuLevel, Haptics};

use super::baseband_link::BasebandServer;
use super::brightness_link::BrightnessServer;
use super::bt_link::BtServer;
use super::camera_link::{CameraServer, SharedCamera};
use super::carplay_link::{CarPlayConfig, CarPlayServer};
use super::cell_link::CellLink;
use super::childlog::Event;
use super::codec_link::{CodecConfig, CodecServer};
use super::control_link::{BridgeState, Bridges, ControlReporter};
use super::devices::{self, Battery, Volume};
use super::gnss_link::GnssServer;
use super::haptic::HapticServer;
use super::kgsl_boost::KgslBoost;
use super::mic_link::{self, MicLink};
use super::net_uplink::NetUplink;
use super::panel::Panel;
use super::pen_link::{PenConfig, PenMode, PenReader};
use super::scanout_link::ScanoutReceiver;
use super::sensors::{Rates, Sensors};
use super::thermal_link::{AlsCallback, Environment, ReturnCallback, ThermalAlsLink, ThermalConfig};
use super::touch::{Reader, WakePolicy};
use super::unixlink::{self, Watch};
use super::wire::{self, TorchRequest, TorchStatus};

/// Cloneable/Debug wrapper around [`ReturnCallback`] so [`Paths`] remains `Clone + Debug`.
#[derive(Clone)]
pub struct ReturnHook(pub ReturnCallback);

impl std::fmt::Debug for ReturnHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReturnHook(..)")
    }
}

/// Where the bridge finds its helpers and ikernel's sockets.
#[derive(Clone, Debug)]
pub struct Paths {
    /// `<runtime>/bin`: oneios-audio, oneios-camera
    pub bin: String,
    /// ikernel's scratch folder: battery.sock, torch.sock, bt.sock, resolv.conf
    pub scratch: String,
    /// Parent directory of `ikernel-root` (for `network-v4`; empty to skip writing it)
    pub root_parent: String,
    pub battery_socket: String,
    pub torch_socket: String,
    /// The flashlight route is independent of the SM-S928 network and thermal policies.
    pub torch_mode: TorchMode,
    pub s24_ultra: bool,
    pub s25_ultra: bool,
    /// Session runs in Android takeover (`SessionMode::Takeover`), enabling the mandatory 55 °C battery safeguard.
    pub takeover: bool,
    /// Optional return callback for the mandatory 55 °C battery safeguard (standalone GSI falls back to SIGTERM).
    pub on_return: Option<ReturnHook>,
    pub touch_wake: WakePolicy,
    /// Haptics mode (`haptics=auto|sim|off`).
    pub haptics: Haptics,
    /// Host-served haptics socket (`<parent of ikernel-root>/haptic.sock`, empty to disable in tests)
    pub haptic_socket: String,
    /// Where the microphone FIFOs go (`<parent of ikernel-root>`, `mic_link.rs`; empty: no microphone for iOS)
    pub mic_dir: String,
    /// The microphone link's headroom in dB (`ONEIOS_IKERNEL_MIC_HEADROOM_DB`, default iDroid's 18)
    pub mic_headroom_db: f32,
    /// Host-served camera stream socket (`<parent of ikernel-root>/camera.sock`, empty to disable in tests)
    pub camera_socket: String,
    /// Host-served H4 Bluetooth HCI socket (`<scratch>/bt.sock`, empty to disable in tests)
    pub bt_socket: String,
    /// Host-served brightness & ALS socket (`<scratch>/brightness.sock`, empty to disable in tests)
    pub brightness_socket: String,
    /// Host-served GNSS/GPS HAL socket (`<scratch>/gnss.sock`, empty to disable in tests)
    pub gnss_socket: String,
    /// Host-served Cellular Baseband QMUX/QRTR socket (`<scratch>/baseband.sock`, empty to disable)
    pub baseband_socket: String,
    /// Opt-in gate for Boot #19 A/B validation (`native-cellular=1` / `ONEIOS_IKERNEL_BASEBAND=1`)
    pub baseband_enabled: bool,
    pub s25_pdn: bool,
    /// Use simulated QRTR/QMUX endpoint (`ONEIOS_BASEBAND_SIM=1`, host tests)
    pub baseband_sim: bool,
    /// Host-served VideoToolbox paravirtualization codec socket (`<scratch>/codec.sock`, empty to disable)
    pub codec_socket: String,
    /// Opt-in experimental Wireless CarPlay bridge (`ikernel-carplay=1`)
    pub carplay_enabled: bool,
    pub carplay_socket: String,
    pub avc_socket: String,
    pub carplay_encoder_sim: bool,
    /// Use simulated Bluetooth controller (`bluetooth=sim`, host tests)
    pub bt_sim: bool,
    /// Disable Bluetooth bridge (`bluetooth=virtual`)
    pub bt_disabled: bool,
    /// Enable S Pen reader (`pen=auto`)
    pub pen_enabled: bool,
    pub pen_rotate: Option<u32>,
    pub pen_mirror: bool,
    pub panel_width: u32,
    pub panel_height: u32,
    /// Panel density in pixels per inch (the value ikernel is told with `--panel`), used to size touch rim snap.
    pub touch_panel_height_mm: u32,
    /// Top/bottom touch rim snap in millimetres (0 disables; the S26 Ultra row sets 5).
    pub touch_rim_mm: u32,
    /// Host-written thermal pressure level file (`<scratch>/thermal.level`, empty to disable)
    pub thermal_level_file: String,
    /// Guest-visible mirror of Apple's thermal pressure level (`<ikernel-root>/private/var/oneios/run/thermal.level`)
    pub guest_thermal_level_file: String,
    pub thermal_cap_dwell_ms: u32,
    pub sensor_hub: Option<ssc::Options>,
    pub require_ssc_light: bool,
    pub cell_iradio: bool,
    /// GPU host zero-copy scanout link (`@oneios-scanout`; empty to disable in tests)
    pub scanout_socket: String,
    /// Panel refresh rate in Hz (reported in scanout `READY` as `refresh_mhz`)
    pub panel_hz: u32,
    /// GPU clock floor policy (`gpu-level=hold|deadline|governor`)
    pub gpu_level: GpuLevel,
    /// Animation boost hold duration in milliseconds (`gpu-anim-hold-ms`)
    pub gpu_anim_hold_ms: u32,
}

impl Default for Paths {
    fn default() -> Self {
        Self {
            bin: String::new(),
            scratch: String::new(),
            root_parent: String::new(),
            battery_socket: String::new(),
            torch_socket: String::new(),
            torch_mode: TorchMode::SysfsFirst,
            s24_ultra: false,
            s25_ultra: false,
            takeover: false,
            on_return: None,
            touch_wake: WakePolicy::Disabled,
            haptics: Haptics::Auto,
            haptic_socket: String::new(),
            mic_dir: String::new(),
            mic_headroom_db: mic_link::DEFAULT_HEADROOM_DB,
            camera_socket: String::new(),
            bt_socket: String::new(),
            brightness_socket: String::new(),
            gnss_socket: String::new(),
            baseband_socket: String::new(),
            baseband_enabled: false,
            s25_pdn: false,
            baseband_sim: false,
            codec_socket: String::new(),
            carplay_enabled: false,
            carplay_socket: String::new(),
            avc_socket: String::new(),
            carplay_encoder_sim: false,
            bt_sim: false,
            bt_disabled: false,
            pen_enabled: false,
            pen_rotate: None,
            pen_mirror: false,
            panel_width: 0,
            panel_height: 0,
            touch_panel_height_mm: 0,
            touch_rim_mm: 0,
            thermal_level_file: String::new(),
            guest_thermal_level_file: String::new(),
            thermal_cap_dwell_ms: 0,
            sensor_hub: None,
            require_ssc_light: false,
            cell_iradio: false,
            scanout_socket: String::new(),
            panel_hz: 0,
            gpu_level: GpuLevel::Governor,
            gpu_anim_hold_ms: 0,
        }
    }
}

pub struct Bridge {
    pub panel: Arc<Panel>,
    paths: Paths,
    control: Option<ControlReporter>,
    rates: Arc<Rates>,
    bright: Arc<Mutex<Option<Arc<Bright>>>>,
    kgsl: Arc<Mutex<Option<Arc<KgslBoost>>>>,
    net_uplink: Mutex<Option<NetUplink>>,
    cell: Mutex<Option<CellLink>>,
    input: Mutex<Option<Reader>>,
    pen: Mutex<Option<PenReader>>,
    sensors: Mutex<Option<Sensors>>,
    environment: Arc<Environment>,
    environmental_mask: AtomicU8,
    bt: Mutex<Option<BtServer>>,
    brightness_link: Mutex<Option<Arc<BrightnessServer>>>,
    gnss: Mutex<Option<GnssServer>>,
    baseband: Mutex<Option<BasebandServer>>,
    codec: Mutex<Option<CodecServer>>,
    carplay: Mutex<Option<CarPlayServer>>,
    thermal_als: Mutex<Option<ThermalAlsLink>>,
    battery: Arc<Mutex<Battery>>,
    volume: Arc<Volume>,
    audio: Arc<Mutex<Option<AudioHelper>>>,
    mic: Mutex<Option<MicLink>>,
    haptic: Mutex<Option<HapticServer>>,
    camera: Mutex<Option<CameraServer>>,
    scanout: Mutex<Option<ScanoutReceiver>>,
    torch: Arc<Mutex<Option<TorchHandle>>>,
    stopped: Arc<AtomicBool>,
    watch_stop: Mutex<Option<OwnedFd>>,
}

fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn environmental_sensor_mask(has: impl Fn(SensorKind) -> bool) -> u8 {
    u8::from(has(SensorKind::Light))
        | (u8::from(has(SensorKind::Proximity)) << 1)
        | (u8::from(has(SensorKind::Pressure)) << 2)
}

impl Bridge {
    pub(super) fn s25_pdn(&self) -> bool {
        self.paths.s25_pdn
    }

    pub(super) fn is_s24_ultra(&self) -> bool {
        self.paths.s24_ultra
    }
    pub fn new(cpus: usize, paths: Paths) -> Arc<Bridge> {
        Self::new_with_control(cpus, paths, None)
    }

    pub fn new_with_control(cpus: usize, paths: Paths, control: Option<ControlReporter>) -> Arc<Bridge> {
        let rates = Arc::new(Rates::default());
        let r = rates.clone();
        let bright: Arc<Mutex<Option<Arc<Bright>>>> = Arc::new(Mutex::new(None));
        let br = bright.clone();
        let kgsl: Arc<Mutex<Option<Arc<KgslBoost>>>> = Arc::new(Mutex::new(None));
        let kg = kgsl.clone();
        let control_power = control.clone();
        let environment_rate: Arc<Mutex<Option<Arc<Environment>>>> = Arc::new(Mutex::new(None));
        let env_r = environment_rate.clone();
        let panel = Panel::new(
            cpus,
            Box::new(move |s, us| {
                if s == wire::Sensor::AmbientLight {
                    if let Some(env) = env_r.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                        env.on_als_rate(us);
                    }
                } else {
                    Sensors::on_rate(&r, s, us);
                }
            }),
            Box::new(move |on, hz| {
                let mode = super::panel::classify_power(on, hz);
                if let Some(c) = &control_power {
                    let is_aod = matches!(mode, super::panel::PowerMode::Aod);
                    let is_off = matches!(mode, super::panel::PowerMode::Off);
                    c.report(|r| {
                        r.display.aod = Some(is_aod);
                        if is_off {
                            r.display.fps = None;
                        }
                    });
                }
                match mode {
                    super::panel::PowerMode::Off => {
                        ssc::display(false);
                        if let Some(b) = br.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                            b.display_power(bright::DisplayPower::Off, Some("ikernel IDPW"));
                            b.set_output_cap(None);
                        }
                    }
                    super::panel::PowerMode::Aod => {
                        ssc::display(true);
                        if let Some(b) = br.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                            b.display_power(bright::DisplayPower::Aod, Some("ikernel IDPW (AOD)"));
                        }
                    }
                    super::panel::PowerMode::On => {
                        ssc::display(true);
                        if let Some(b) = br.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                            b.display_power(bright::DisplayPower::On, Some("ikernel IDPW"));
                            b.set_output_cap(None);
                        }
                    }
                }
                if let Some(k) = kg.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                    k.on_display_power(mode);
                }
            }),
        );
        let environment = Arc::new(Environment::new(panel.clone()));
        *environment_rate.lock().unwrap_or_else(|e| e.into_inner()) = Some(environment.clone());
        Arc::new(Bridge {
            panel,
            paths,
            control,
            rates,
            bright,
            kgsl,
            net_uplink: Mutex::new(None),
            cell: Mutex::new(None),
            input: Mutex::new(None),
            pen: Mutex::new(None),
            sensors: Mutex::new(None),
            environment,
            environmental_mask: AtomicU8::new(0),
            bt: Mutex::new(None),
            brightness_link: Mutex::new(None),
            gnss: Mutex::new(None),
            baseband: Mutex::new(None),
            codec: Mutex::new(None),
            carplay: Mutex::new(None),
            thermal_als: Mutex::new(None),
            battery: Arc::new(Mutex::new(Battery::open())),
            volume: Arc::new(Volume::default()),
            audio: Arc::new(Mutex::new(None)),
            mic: Mutex::new(None),
            haptic: Mutex::new(None),
            camera: Mutex::new(None),
            scanout: Mutex::new(None),
            torch: Arc::new(Mutex::new(None)),
            stopped: Arc::new(AtomicBool::new(false)),
            watch_stop: Mutex::new(None),
        })
    }

    pub fn resolv_conf(&self) -> Option<String> {
        self.net_uplink.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|u| u.resolv_conf_path().to_owned())
    }

    pub fn environmental_mask(&self) -> u8 {
        self.environmental_mask.load(Ordering::Relaxed)
    }

    /// True when the S Pen reader started in native `IDPN` stylus/hover mode (`StylusHover`).
    /// Used by `run.rs` to set `IDROID_PEN=1` so `ikernel` publishes the `0x0D/0x20` pencil digitizer.
    pub fn pen_stylus_active(&self) -> bool {
        self.pen.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|p| p.mode() == PenMode::StylusWire)
    }

    /// The device readers (backlight/touch IC, touch and side keys never grabbed, motion sensors), the zero-copy
    /// scanout listener (`@oneios-scanout`, bound before the GPU host starts), and the watch on the scratch folder.
    /// Before ikernel and the GPU host start, so their sockets are not missed.
    pub fn start_devices(&self) {
        if !self.paths.mic_dir.is_empty() {
            // Its own helper process: the speaker's never waits on the microphone's reads, nor the other way round.
            let helper = format!("{}/oneios-audio", self.paths.bin);
            let open: mic_link::OpenBackend =
                Box::new(move || AudioHelper::spawn(&helper).map(|h| Arc::new(h) as Arc<dyn AudioBackend>));
            *self.mic.lock().unwrap_or_else(|e| e.into_inner()) =
                MicLink::start(self.paths.mic_dir.clone().into(), self.paths.mic_headroom_db, open);
        }
        if !self.paths.scratch.is_empty() {
            let root_parent = (!self.paths.root_parent.is_empty()).then_some(self.paths.root_parent.as_str());
            *self.net_uplink.lock().unwrap_or_else(|e| e.into_inner()) =
                NetUplink::start(&self.paths.scratch, root_parent, self.paths.s24_ultra);
        }
        if self.paths.cell_iradio {
            *self.cell.lock().unwrap_or_else(|e| e.into_inner()) = CellLink::start();
        }
        let boost = KgslBoost::start(self.paths.gpu_level, self.paths.gpu_anim_hold_ms);
        if let (Some(k), Some(control)) = (&boost, &self.control) {
            k.set_control_reporter(control.clone());
        }
        *self.kgsl.lock().unwrap_or_else(|e| e.into_inner()) = boost.clone();
        if !self.paths.scanout_socket.is_empty() {
            match ScanoutReceiver::start_drm_with_control(
                &self.paths.scanout_socket,
                self.paths.panel_hz,
                boost.clone(),
                self.control.clone(),
            ) {
                Ok(rx) => *self.scanout.lock().unwrap_or_else(|e| e.into_inner()) = Some(rx),
                Err(e) => loge!("ikernel: scanout: cannot listen on {}: {}", self.paths.scanout_socket, e),
            }
        }
        let mut bo = bright::Options::from_env();
        bo.aot_enable &= self.paths.touch_wake != WakePolicy::Disabled;
        if self.paths.pen_enabled && PenReader::probe_present() {
            bo.pen_ic = true;
        }
        let hub = self.paths.sensor_hub.clone().and_then(|mut options| {
            options.light &= !bo.no_als;
            Sensors::open(&options)
        });
        let mask = environmental_sensor_mask(|kind| hub.as_ref().is_some_and(|hub| hub.has(kind)));
        let front_light = mask & 1 != 0;
        if front_light {
            bo.als_external = Some("the sensor hub's front ambient_light (SSC, on change)".into());
        } else if self.paths.require_ssc_light {
            bo.no_als = true;
        }
        let bright_arc = Bright::open(&bo).map(Arc::new);
        *self.bright.lock().unwrap_or_else(|e| e.into_inner()) = bright_arc.clone();
        let bright_srv = if !self.paths.brightness_socket.is_empty() {
            bright_arc
                .as_ref()
                .and_then(|b| BrightnessServer::start(self.paths.brightness_socket.clone(), b.clone()))
                .map(Arc::new)
        } else {
            None
        };
        *self.brightness_link.lock().unwrap_or_else(|e| e.into_inner()) = bright_srv.clone();
        let br = self.bright.clone();
        let on_power_key = Box::new(move || {
            if let Some(b) = br.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                b.key();
            }
        });
        let rim = super::touch::Rim::from_mm(self.paths.touch_rim_mm, self.paths.touch_panel_height_mm);
        *self.input.lock().unwrap_or_else(|e| e.into_inner()) =
            Reader::start(self.panel.clone(), on_power_key, boost.clone(), self.paths.touch_wake, rim);
        if self.paths.pen_enabled {
            let kg_pen = boost;
            let on_pen_touch = Box::new(move || {
                if let Some(k) = &kg_pen {
                    k.on_touch();
                }
            });
            let pcfg = PenConfig {
                rotate: self.paths.pen_rotate,
                mirror: self.paths.pen_mirror,
                panel_width: self.paths.panel_width.max(1),
                panel_height: self.paths.panel_height.max(1),
                mode: super::touch::pen_mode_from_env(),
            };
            let pen_volume = self.volume.clone();
            let on_pen_mute = Box::new(move || {
                let muted = pen_volume.toggle_muted();
                logi!("ikernel: audio: speaker {}", if muted { "muted" } else { "unmuted" });
                muted
            });
            *self.pen.lock().unwrap_or_else(|e| e.into_inner()) =
                PenReader::start(self.panel.clone(), pcfg, on_pen_touch, on_pen_mute);
        }
        if !self.paths.bt_disabled && !self.paths.bt_socket.is_empty() {
            let coex =
                self.net_uplink.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(NetUplink::radio_coex);
            *self.bt.lock().unwrap_or_else(|e| e.into_inner()) =
                BtServer::start(self.paths.bt_socket.clone(), self.paths.bt_sim, coex);
        }
        if !self.paths.gnss_socket.is_empty() {
            *self.gnss.lock().unwrap_or_else(|e| e.into_inner()) = GnssServer::start(self.paths.gnss_socket.clone());
        }
        if self.paths.baseband_enabled && !self.paths.baseband_socket.is_empty() {
            *self.baseband.lock().unwrap_or_else(|e| e.into_inner()) = BasebandServer::start_configured(
                self.paths.baseband_socket.clone(),
                self.paths.baseband_sim,
                self.paths.s25_pdn.then(|| self.paths.scratch.clone()),
            );
        }
        if !self.paths.codec_socket.is_empty() && !self.paths.bin.is_empty() {
            let helper = format!("{}/oneios-encoder", self.paths.bin);
            let sim =
                std::env::var("ONEIOS_IKERNEL_CODEC_SIM").is_ok_and(|v| v == "1") || self.paths.carplay_encoder_sim;
            *self.codec.lock().unwrap_or_else(|e| e.into_inner()) = CodecServer::start(CodecConfig {
                socket: self.paths.codec_socket.clone(),
                helper,
                codecs: if oneencoder::switches::decoder() { oneencoder::switches::decoder_codecs() } else { 0 },
                sim,
                ..CodecConfig::default()
            });
        }
        if self.paths.carplay_enabled && !self.paths.carplay_socket.is_empty() && !self.paths.avc_socket.is_empty() {
            let helper = format!("{}/oneios-encoder", self.paths.bin);
            *self.carplay.lock().unwrap_or_else(|e| e.into_inner()) = CarPlayServer::start(CarPlayConfig {
                carplay_socket: self.paths.carplay_socket.clone(),
                avc_socket: self.paths.avc_socket.clone(),
                encoder_helper: helper,
                encoder_sim: self.paths.carplay_encoder_sim,
                ..CarPlayConfig::default()
            });
        }
        let on_als = bright_srv.as_ref().map(|s| {
            let weak = Arc::downgrade(s);
            Arc::new(move |mlx, clear, ir| {
                if let Some(srv) = weak.upgrade() {
                    srv.notify_als_channels(mlx, clear, ir);
                }
            }) as AlsCallback
        });
        let tcfg = ThermalConfig {
            case_first: self.paths.s24_ultra && std::env::var_os("ONEIOS_THERMAL_SOC").is_none(),
            s25_ultra: self.paths.s25_ultra,
            takeover: self.paths.takeover,
            battery_safeguard: true,
            on_return: self.paths.on_return.as_ref().map(|h| h.0.clone()),
            pressure_file: (!self.paths.thermal_level_file.is_empty()).then(|| self.paths.thermal_level_file.clone()),
            guest_pressure_file: (!self.paths.guest_thermal_level_file.is_empty())
                .then(|| self.paths.guest_thermal_level_file.clone()),
            emit_als_wire: true,
            auto_brightness: false,
            cap_dwell_ms: self.paths.thermal_cap_dwell_ms,
            bg_backoff: true,
            control: self.control.clone(),
        };
        *self.thermal_als.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(ThermalAlsLink::start_with_als_cb(self.environment.clone(), bright_arc.clone(), false, tcfg, on_als));
        let s = hub.and_then(|hub| {
            Sensors::start(hub, self.panel.clone(), self.rates.clone(), bright_arc.clone(), self.environment.clone())
        });
        let available = (if s.is_some() { mask } else { 0 })
            | u8::from(!front_light && bright_arc.as_ref().is_some_and(|bright| bright.info().als));
        self.environmental_mask.store(available, Ordering::Relaxed);
        *self.sensors.lock().unwrap_or_else(|e| e.into_inner()) = s;
        if !self.paths.haptic_socket.is_empty() {
            *self.haptic.lock().unwrap_or_else(|e| e.into_inner()) = match self.paths.haptics {
                Haptics::Off => {
                    logi!("ikernel: haptics: off (haptics=off): iOS gets no actuator");
                    None
                }
                Haptics::Sim => HapticServer::start_sim(self.paths.haptic_socket.clone()),
                Haptics::Auto => HapticServer::start(self.paths.haptic_socket.clone()),
            };
        }
        if !self.paths.camera_socket.is_empty() {
            let helper = format!("{}/oneios-camera", self.paths.bin);
            *self.camera.lock().unwrap_or_else(|e| e.into_inner()) =
                CameraServer::start(self.paths.camera_socket.clone(), helper);
        }
        if let Some(control) = &self.control {
            let state_of = |configured: bool, running: bool| {
                if !configured {
                    BridgeState::Disabled
                } else if running {
                    BridgeState::Ready
                } else {
                    BridgeState::Unavailable
                }
            };
            let wifi = {
                let net = self.net_uplink.lock().unwrap_or_else(|e| e.into_inner());
                match net.as_ref() {
                    Some(u) if u.live().is_some() => BridgeState::Ready,
                    Some(_) => BridgeState::Idle,
                    None if self.paths.scratch.is_empty() => BridgeState::Disabled,
                    None => BridgeState::Unavailable,
                }
            };
            let bt = state_of(
                !self.paths.bt_disabled && !self.paths.bt_socket.is_empty(),
                self.bt.lock().unwrap_or_else(|e| e.into_inner()).is_some(),
            );
            let camera = state_of(
                !self.paths.camera_socket.is_empty(),
                self.camera.lock().unwrap_or_else(|e| e.into_inner()).is_some(),
            );
            let gnss = state_of(
                !self.paths.gnss_socket.is_empty(),
                self.gnss.lock().unwrap_or_else(|e| e.into_inner()).is_some(),
            );
            let baseband = state_of(
                self.paths.baseband_enabled && !self.paths.baseband_socket.is_empty(),
                self.baseband.lock().unwrap_or_else(|e| e.into_inner()).is_some(),
            );
            let brightness = state_of(
                !self.paths.brightness_socket.is_empty(),
                self.brightness_link.lock().unwrap_or_else(|e| e.into_inner()).is_some(),
            );
            let haptics = state_of(
                self.paths.haptics != Haptics::Off && !self.paths.haptic_socket.is_empty(),
                self.haptic.lock().unwrap_or_else(|e| e.into_inner()).is_some(),
            );
            let dt2w = self.input.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|r| r.dt2w_enabled());
            let vrr = crate::display::panel_vrr_active();
            control.report(|r| {
                r.display.dt2w = dt2w;
                r.display.vrr = vrr;
                r.bridges = Bridges { wifi, bt, camera, audio: BridgeState::Idle, gnss, baseband, brightness, haptics };
            });
        }
        self.start_watch();
    }

    fn start_watch(&self) {
        let watch = match Watch::new(&self.paths.scratch) {
            Ok(w) => w,
            Err(e) => {
                loge!("ikernel: cannot watch {} for the battery and torch links: {}", self.paths.scratch, e);
                return;
            }
        };
        // SAFETY: a new eventfd.
        let efd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if efd < 0 {
            return;
        }
        // SAFETY: fresh descriptor.
        let stop = unsafe { OwnedFd::from_raw_fd(efd) };
        let Ok(stop2) = stop.try_clone() else { return };
        *self.watch_stop.lock().unwrap_or_else(|e| e.into_inner()) = Some(stop);
        let (paths, battery, torch, stopped) =
            (self.paths.clone(), self.battery.clone(), self.torch.clone(), self.stopped.clone());
        let camera = self
            .camera
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|server| server.helper.clone())
            .unwrap_or_else(|| SharedCamera::from_path(format!("{}/oneios-camera", paths.bin)));
        let spawned = std::thread::Builder::new().name("xh-ik-links".into()).spawn(move || {
            let names = [base(&paths.battery_socket).to_owned(), base(&paths.torch_socket).to_owned()];
            let names: [&str; 2] = [&names[0], &names[1]];
            while let Some(i) = watch.next(&names, Some(&stop2)) {
                if stopped.load(Ordering::Acquire) {
                    break;
                }
                let path = if i == 0 { &paths.battery_socket } else { &paths.torch_socket };
                let sock = match unixlink::connect_listening(path) {
                    Ok(s) => s,
                    Err(e) => {
                        loge!("ikernel: cannot connect to {}: {}", path, e);
                        continue;
                    }
                };
                if i == 0 {
                    battery.lock().unwrap_or_else(|e| e.into_inner()).connected(sock);
                } else {
                    if let Some(mut prev) = torch.lock().unwrap_or_else(|e| e.into_inner()).take() {
                        prev.stop();
                    }
                    let handle = TorchHandle::start(sock, camera.clone(), "", paths.torch_mode);
                    if stopped.load(Ordering::Acquire) {
                        if let Some(mut h) = handle {
                            h.stop();
                        }
                        break;
                    }
                    *torch.lock().unwrap_or_else(|e| e.into_inner()) = handle;
                }
            }
        });
        if let Err(e) = spawned {
            loge!("ikernel: link watch thread: {}", e);
        }
    }

    /// A link line of a child's log.
    pub fn on_event(&self, e: Event) {
        match e {
            Event::Panel(addr) => {
                self.panel.connect(addr);
                self.environment.replay();
            }
            Event::Audio(addr) => {
                let (helper, volume, audio, control) = (
                    format!("{}/oneios-audio", self.paths.bin),
                    self.volume.clone(),
                    self.audio.clone(),
                    self.control.clone(),
                );
                let t = std::thread::Builder::new()
                    .name("xh-ik-audio".into())
                    .spawn(move || devices::audio_main(addr, helper, volume, audio, control));
                if let Err(e) = t {
                    loge!("ikernel: audio thread: {}", e);
                }
            }
            Event::Volume(path) => {
                let volume = self.volume.clone();
                let t = std::thread::Builder::new()
                    .name("xh-ik-volume".into())
                    .spawn(move || devices::volume_main(path, volume));
                if let Err(e) = t {
                    loge!("ikernel: volume thread: {}", e);
                }
            }
            Event::GpuHost => logi!("ikernel: gpu host up"),
        }
    }

    /// The readers stopped and the links closed (the end, before the children are killed). Twice is harmless.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(mut mic) = self.mic.lock().unwrap_or_else(|e| e.into_inner()).take() {
            mic.stop();
        }
        if let Some(mut cell) = self.cell.lock().unwrap_or_else(|e| e.into_inner()).take() {
            cell.stop();
        }
        if let Some(mut s) = self.scanout.lock().unwrap_or_else(|e| e.into_inner()).take() {
            s.stop();
        }
        if let Some(stop) = self.watch_stop.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let one: u64 = 1;
            // SAFETY: writes 8 bytes to our eventfd (the watch thread then ends; the descriptor closes here).
            unsafe { libc::write(stop.as_raw_fd(), (&one as *const u64).cast(), 8) };
        }
        if let Some(mut torch) = self.torch.lock().unwrap_or_else(|e| e.into_inner()).take() {
            torch.stop();
        }
        if let Some(mut r) = self.input.lock().unwrap_or_else(|e| e.into_inner()).take() {
            r.stop();
        }
        if let Some(mut p) = self.pen.lock().unwrap_or_else(|e| e.into_inner()).take() {
            p.stop();
        }
        if let Some(mut b) = self.bt.lock().unwrap_or_else(|e| e.into_inner()).take() {
            b.stop();
        }
        if let Some(mut g) = self.gnss.lock().unwrap_or_else(|e| e.into_inner()).take() {
            g.stop();
        }
        if let Some(mut bb) = self.baseband.lock().unwrap_or_else(|e| e.into_inner()).take() {
            bb.stop();
        }
        if let Some(mut cp) = self.carplay.lock().unwrap_or_else(|e| e.into_inner()).take() {
            cp.stop();
        }
        if let Some(mut c) = self.codec.lock().unwrap_or_else(|e| e.into_inner()).take() {
            c.stop();
        }
        self.sensors.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(mut ta) = self.thermal_als.lock().unwrap_or_else(|e| e.into_inner()).take() {
            ta.stop();
        }
        if let Some(bs) = self.brightness_link.lock().unwrap_or_else(|e| e.into_inner()).take() {
            if let Ok(mut srv) = Arc::try_unwrap(bs) {
                srv.stop();
            }
        }
        self.battery.lock().unwrap_or_else(|e| e.into_inner()).close();
        if let Some(mut c) = self.camera.lock().unwrap_or_else(|e| e.into_inner()).take() {
            c.stop();
        }
        if let Some(mut h) = self.haptic.lock().unwrap_or_else(|e| e.into_inner()).take() {
            h.stop();
        }
        if let Some(a) = self.audio.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = a.stop(true);
        }
        if let Some(k) = self.kgsl.lock().unwrap_or_else(|e| e.into_inner()).take() {
            k.stop();
        }
        if let Some(mut net) = self.net_uplink.lock().unwrap_or_else(|e| e.into_inner()).take() {
            net.stop();
        }
        if let Some(b) = self.bright.lock().unwrap_or_else(|e| e.into_inner()).take() {
            b.shutdown();
        }
        self.panel.close();
    }
}

// ---- flashlight (shared camera HAL and direct sysfs) ----------------------------------------------------------------

/// Maximum torch strength advertised to iOS (`ikernel/src/torch.rs::kMaxStrengthBound`).
const TORCH_MAX_STRENGTH_BOUND: u32 = 1024;
/// Wire size of one `IDTR` torch request record.
const TORCH_REQ_BYTES: usize = 12;

fn join_sysfs(root: &str, path: &str) -> String {
    if root.is_empty() {
        path.to_owned()
    } else {
        format!("{root}{path}")
    }
}

fn is_writable_file(path: &str) -> bool {
    Path::new(path).is_file() && std::fs::OpenOptions::new().write(true).open(path).is_ok()
}

fn read_sysfs_u32(path: &str) -> Option<u32> {
    std::fs::read_to_string(path).ok()?.trim().parse::<u32>().ok()
}

/// Direct kernel LED-class / Samsung flash sysfs driver (< 1 ms toggle, zero subprocess / Binder latency).
///
/// Preserves One UI's issue #121 invariant on Qualcomm flash LED drivers (`led:switch_N` + `led:torch_N`):
/// - `led:torch_N/brightness` holds the torch current One UI's camera HAL expects; OFF clears ONLY
///   `led:switch_N/brightness` and never writes `0` to `led:torch_N/brightness`.
/// - On session exit (`shutdown` / `Drop`), `led:switch_N/brightness` is set to `0` and any modified
///   `led:torch_N/brightness` is restored to One UI's saved non-zero value.
#[derive(Debug)]
enum SysfsTorch {
    QualcommSwitch {
        torch_path: String,
        switch_path: String,
        max_brightness: u32,
        saved_current: Option<u32>,
        last_written_current: Option<u32>,
        modified_current: bool,
        active: bool,
    },
    DirectLed {
        torch_path: String,
        max_brightness: u32,
        last_written: Option<u32>,
        active: bool,
    },
    RearFlash {
        path: String,
        active: bool,
    },
}

impl SysfsTorch {
    fn probe(root: &str) -> Option<Self> {
        let has_switch_file =
            SYSFS_TORCH_SWITCHES.iter().any(|dir| Path::new(&join_sysfs(root, &format!("{dir}/brightness"))).is_file());
        if has_switch_file {
            let switch_path = SYSFS_TORCH_SWITCHES
                .iter()
                .map(|dir| join_sysfs(root, &format!("{dir}/brightness")))
                .find(|p| is_writable_file(p));
            if let Some(switch_path) = switch_path {
                for dir in SYSFS_TORCH_LEDS {
                    let torch_path = join_sysfs(root, &format!("{dir}/brightness"));
                    if !is_writable_file(&torch_path) {
                        continue;
                    }
                    let max_path = join_sysfs(root, &format!("{dir}/max_brightness"));
                    let max_brightness = read_sysfs_u32(&max_path).filter(|&m| m > 0).unwrap_or(100);
                    let saved_current = read_sysfs_u32(&torch_path).filter(|&v| v > 0);
                    return Some(Self::QualcommSwitch {
                        torch_path,
                        switch_path,
                        max_brightness,
                        saved_current,
                        last_written_current: None,
                        modified_current: false,
                        active: false,
                    });
                }
            }
        } else {
            for dir in SYSFS_TORCH_LEDS {
                let torch_path = join_sysfs(root, &format!("{dir}/brightness"));
                if !is_writable_file(&torch_path) {
                    continue;
                }
                let max_path = join_sysfs(root, &format!("{dir}/max_brightness"));
                let max_brightness = read_sysfs_u32(&max_path).filter(|&m| m > 0).unwrap_or(100);
                return Some(Self::DirectLed { torch_path, max_brightness, last_written: None, active: false });
            }
        }
        let rear_flash = join_sysfs(root, SYSFS_SAMSUNG_REAR_FLASH);
        if is_writable_file(&rear_flash) {
            return Some(Self::RearFlash { path: rear_flash, active: false });
        }
        None
    }

    fn backend_name(&self) -> &'static str {
        match self {
            Self::QualcommSwitch { .. } => "sysfs-qcom-switch",
            Self::DirectLed { .. } => "sysfs-led",
            Self::RearFlash { .. } => "sysfs-rear-flash",
        }
    }

    fn max_strength(&self) -> u32 {
        match self {
            Self::QualcommSwitch { max_brightness, .. } | Self::DirectLed { max_brightness, .. } => {
                (*max_brightness).clamp(1, TORCH_MAX_STRENGTH_BOUND)
            }
            Self::RearFlash { .. } => 1,
        }
    }

    fn set(&mut self, level_milli: u32) -> std::io::Result<()> {
        match self {
            Self::QualcommSwitch {
                torch_path,
                switch_path,
                max_brightness,
                last_written_current,
                modified_current,
                active,
                ..
            } => {
                if level_milli > 0 {
                    let val = sysfs_torch_brightness(level_milli, *max_brightness);
                    if *active && *last_written_current == Some(val) {
                        return Ok(());
                    }
                    std::fs::write(&*torch_path, format!("{val}\n"))?;
                    *last_written_current = Some(val);
                    *modified_current = true;
                    std::fs::write(&*switch_path, "1\n")?;
                    *active = true;
                } else {
                    // Never write 0 to led:torch_N/brightness (issue #121): clear only the switch node.
                    std::fs::write(&*switch_path, "0\n")?;
                    *active = false;
                }
                Ok(())
            }
            Self::DirectLed { torch_path, max_brightness, last_written, active } => {
                if level_milli > 0 {
                    let val = sysfs_torch_brightness(level_milli, *max_brightness);
                    if *last_written != Some(val) {
                        std::fs::write(&*torch_path, format!("{val}\n"))?;
                        *last_written = Some(val);
                    }
                    *active = true;
                } else {
                    std::fs::write(&*torch_path, "0\n")?;
                    *last_written = Some(0);
                    *active = false;
                }
                Ok(())
            }
            Self::RearFlash { path, active } => {
                if level_milli > 0 {
                    std::fs::write(&*path, "1\n")?;
                    *active = true;
                } else {
                    std::fs::write(&*path, "0\n")?;
                    *active = false;
                }
                Ok(())
            }
        }
    }

    fn shutdown(&mut self) {
        match self {
            Self::QualcommSwitch { torch_path, switch_path, saved_current, modified_current, active, .. } => {
                if *active {
                    let _ = std::fs::write(&*switch_path, "0\n");
                    *active = false;
                }
                if *modified_current {
                    if let Some(orig) = *saved_current {
                        let _ = std::fs::write(&*torch_path, format!("{orig}\n"));
                    }
                    *modified_current = false;
                }
            }
            Self::DirectLed { torch_path, last_written, active, .. } => {
                if *active {
                    let _ = std::fs::write(&*torch_path, "0\n");
                    *last_written = Some(0);
                    *active = false;
                }
            }
            Self::RearFlash { path, active } => {
                if *active {
                    let _ = std::fs::write(&*path, "0\n");
                    *active = false;
                }
            }
        }
    }
}

impl Drop for SysfsTorch {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TorchMode {
    SysfsFirst,
    HelperFirst,
    HelperOnly,
}

impl TorchMode {
    pub(super) fn select(model: &str, backend: &str) -> Self {
        // On the S24 Ultra, base S25 (#308) and Z Fold5 (#416), accepting a write to the first
        // Qualcomm switch does not prove that it controls the rear LED.
        let prefer_helper = ["SM-S928", "SM-S931", "SM-F946"].iter().any(|m| model.starts_with(m));
        if backend.eq_ignore_ascii_case("helper") {
            Self::HelperOnly
        } else if prefer_helper && !backend.eq_ignore_ascii_case("sysfs") {
            Self::HelperFirst
        } else {
            Self::SysfsFirst
        }
    }
}

struct TorchController {
    sysfs: Option<SysfsTorch>,
    helper: Option<Arc<Camera>>,
    source: SharedCamera,
    on: bool,
    level: f32,
}

impl TorchController {
    fn open(source: SharedCamera, sysfs_root: &str, mode: TorchMode) -> Self {
        let (sysfs, helper) = match mode {
            TorchMode::SysfsFirst => match SysfsTorch::probe(sysfs_root) {
                Some(led) => (Some(led), None),
                None => (None, Self::warm(&source)),
            },
            TorchMode::HelperFirst => match Self::warm(&source) {
                Some(cam) => (None, Some(cam)),
                None => (SysfsTorch::probe(sysfs_root), None),
            },
            TorchMode::HelperOnly => (None, Self::warm(&source)),
        };
        Self { sysfs, helper, source, on: false, level: 0.0 }
    }

    fn warm(source: &SharedCamera) -> Option<Arc<Camera>> {
        // Enumeration does not open a sensor. Pre-warm once, outside the tap/animation path.
        let cam = source.acquire()?;
        let cameras = cam.list(onecamera::proto::OC_MAX_CAMERAS as usize, std::time::Duration::from_secs(3));
        if !cameras.iter().any(|c| c.facing == onecamera::proto::OC_FACING_BACK as u32) {
            return None;
        }
        Some(cam)
    }

    fn backend_name(&self) -> &'static str {
        if let Some(s) = &self.sysfs {
            s.backend_name()
        } else if self.helper.is_some() {
            "camera-helper"
        } else {
            "none"
        }
    }

    fn available(&self) -> bool {
        self.sysfs.is_some() || self.helper.is_some()
    }

    fn max_strength(&self) -> u32 {
        if let Some(s) = &self.sysfs {
            s.max_strength()
        } else if let Some(cam) = &self.helper {
            cam.torch_steps().clamp(1, TORCH_MAX_STRENGTH_BOUND)
        } else {
            0
        }
    }

    fn status(&self) -> TorchStatus {
        let available = self.available();
        let mut flags = wire::TORCH_BRIDGE_ENABLED | wire::TORCH_CAPABILITY;
        if available {
            flags |= wire::TORCH_AVAILABLE | wire::TORCH_HAS_FLASH;
        }
        let on = self.on && available;
        if on {
            flags |= wire::TORCH_ON;
        }
        TorchStatus { flags, max_strength: self.max_strength(), level: if on { self.level } else { 0.0 } }
    }

    fn apply(&mut self, req: TorchRequest) -> bool {
        let milli = devices::torch_level(req);
        if milli == 0 && !self.on {
            // A release from an idle flashlight must not turn off Camera's own torch.
            return false;
        }
        if let Some(sysfs) = self.sysfs.as_mut() {
            match sysfs.set(milli) {
                Ok(()) => {
                    self.on = milli > 0;
                    self.level = if self.max_strength() == 1 && self.on { 1.0 } else { milli as f32 / 1000.0 };
                    return true;
                }
                Err(e) => {
                    loge!("ikernel: torch: {} write failed ({}); trying camera helper", sysfs.backend_name(), e);
                    let Some(cam) = Self::warm(&self.source) else { return false };
                    // Once the helper owns the torch, OFF must go to the same helper.
                    self.sysfs.take();
                    self.helper = Some(cam);
                }
            }
        }
        if self.helper.as_ref().is_none_or(|cam| cam.is_gone()) {
            self.on = false;
            self.level = 0.0;
            self.helper = Self::warm(&self.source);
        }
        let Some(cam) = &self.helper else { return false };
        // Bound the wait below the guest's 500 ms confirmation deadline. The helper socket
        // orders any compensating OFF after a late ON even if the HAL is still busy.
        match cam.set_rear_torch(milli, std::time::Duration::from_millis(450)) {
            Ok(changed) => {
                let max = self.max_strength();
                self.on = milli > 0;
                self.level = onecamera::meta::torch_strength_level(milli, max as i32) as f32 / max as f32;
                changed
            }
            Err(e) => {
                loge!("ikernel: torch: helper rejected level {} (errno {})", milli, e);
                if e == libc::ETIMEDOUT || milli == 0 {
                    let _ = cam.set_torch(0, 0);
                }
                if e == libc::ETIMEDOUT || cam.is_gone() {
                    self.on = false;
                    self.level = 0.0;
                }
                false
            }
        }
    }

    fn shutdown(&mut self) {
        if let Some(sysfs) = self.sysfs.as_mut() {
            sysfs.shutdown();
        }
        if let Some(cam) = self.helper.take() {
            if self.on {
                let _ = cam.set_torch(0, 0);
            }
            // The camera server keeps the helper across flashlight reconnects.
        }
        self.on = false;
        self.level = 0.0;
    }
}

impl Drop for TorchController {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct TorchHandle {
    stop: Arc<AtomicBool>,
    sock: Option<UnixStream>,
    thread: Option<JoinHandle<()>>,
}

impl TorchHandle {
    fn start(sock: UnixStream, source: SharedCamera, sysfs_root: &str, mode: TorchMode) -> Option<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_t = stop.clone();
        let sock_wake = sock.try_clone().ok();
        let root = sysfs_root.to_owned();
        match std::thread::Builder::new()
            .name("xh-ik-torch".into())
            .spawn(move || torch_link_main(sock, source, &root, mode, &stop_t))
        {
            Ok(thread) => Some(Self { stop, sock: sock_wake, thread: Some(thread) }),
            Err(e) => {
                loge!("ikernel: torch thread: {}", e);
                None
            }
        }
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(sock) = self.sock.take() {
            let _ = sock.shutdown(Shutdown::Both);
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for TorchHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Nonblocking drain of any additional queued 12-byte `TorchRequest` records after reading the first one,
/// preserving any trailing partial bytes in `carry[..carry_len]`.
fn drain_coalesced_requests(
    sock: &UnixStream,
    latest: &mut TorchRequest,
    carry: &mut [u8; TORCH_REQ_BYTES],
    carry_len: &mut usize,
) -> (u32, bool, bool) {
    let mut coalesced = 0u32;
    let mut eof_after = false;
    let mut proto_err = false;
    let mut scratch = [0u8; TORCH_REQ_BYTES * 16];
    let mut pending = Vec::new();
    loop {
        // SAFETY: `scratch` is a valid mutable byte buffer and `sock` is an open Unix stream descriptor.
        let n = unsafe { libc::recv(sock.as_raw_fd(), scratch.as_mut_ptr().cast(), scratch.len(), libc::MSG_DONTWAIT) };
        if n > 0 {
            pending.extend_from_slice(&scratch[..n as usize]);
            continue;
        }
        if n == 0 {
            eof_after = true;
            break;
        }
        let err = xh_core::sys::errno();
        if err == libc::EINTR {
            continue;
        }
        if err != libc::EAGAIN && err != libc::EWOULDBLOCK {
            eof_after = true;
        }
        break;
    }
    let mut offset = 0usize;
    while pending.len().saturating_sub(offset) >= TORCH_REQ_BYTES {
        let mut frame = [0u8; TORCH_REQ_BYTES];
        frame.copy_from_slice(&pending[offset..offset + TORCH_REQ_BYTES]);
        offset += TORCH_REQ_BYTES;
        match TorchRequest::decode(&frame) {
            Ok(req) => {
                *latest = req;
                coalesced += 1;
            }
            Err(e) => {
                loge!("ikernel: torch link: {}: closed", e);
                proto_err = true;
                break;
            }
        }
    }
    let rem = pending.len().saturating_sub(offset);
    if !proto_err && rem > 0 {
        carry[..rem].copy_from_slice(&pending[offset..]);
        *carry_len = rem;
    }
    (coalesced, eof_after, proto_err)
}

/// Serves `torch.sock` using the selected camera helper or direct sysfs route.
/// Coalesces rapid bursts and guarantees LED OFF + One UI current restoration on EOF or `Bridge::stop()`.
fn torch_link_main(mut sock: UnixStream, source: SharedCamera, sysfs_root: &str, mode: TorchMode, stop: &AtomicBool) {
    let mut controller = TorchController::open(source, sysfs_root, mode);
    let _ = sock.write_all(&controller.status().encode());
    logi!(
        "ikernel: torch link: connected (backend {}, max_strength {})",
        controller.backend_name(),
        controller.max_strength()
    );

    let mut carry = [0u8; TORCH_REQ_BYTES];
    let mut carry_len = 0usize;
    while !stop.load(Ordering::Acquire) {
        while carry_len < TORCH_REQ_BYTES {
            match sock.read(&mut carry[carry_len..]) {
                Ok(0) => {
                    carry_len = 0;
                    break;
                }
                Ok(n) => carry_len += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {
                    if stop.load(Ordering::Acquire) {
                        carry_len = 0;
                        break;
                    }
                }
                Err(_) => {
                    carry_len = 0;
                    break;
                }
            }
        }
        if carry_len < TORCH_REQ_BYTES || stop.load(Ordering::Acquire) {
            break;
        }
        let mut req = match TorchRequest::decode(&carry) {
            Ok(r) => r,
            Err(e) => {
                loge!("ikernel: torch link: {}: closed", e);
                break;
            }
        };
        carry_len = 0;

        let (coalesced, eof_after, proto_err) = drain_coalesced_requests(&sock, &mut req, &mut carry, &mut carry_len);
        if proto_err {
            break;
        }

        let t0 = xh_core::time::monotonic_ns();
        let changed = controller.apply(req);
        let elapsed_us = xh_core::time::monotonic_ns().saturating_sub(t0) / 1000;
        let status = controller.status();
        if changed {
            logi!(
                "ikernel: torch {:?}: {} (level {:.2}, backend {}, {} us, coalesced {})",
                req,
                if controller.on { "on" } else { "off" },
                status.level,
                controller.backend_name(),
                elapsed_us,
                coalesced
            );
        }
        if eof_after {
            break;
        }
        if sock.write_all(&status.encode()).is_err() {
            break;
        }
    }
    let backend = controller.backend_name();
    controller.shutdown();
    logi!("ikernel: torch link ended (backend {})", backend);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn decode_status(buf: &[u8; 16]) -> TorchStatus {
        assert_eq!(&buf[..4], b"IDTS");
        TorchStatus {
            flags: u32::from_le_bytes(buf[4..8].try_into().unwrap()),
            max_strength: u32::from_le_bytes(buf[8..12].try_into().unwrap()),
            level: f32::from_bits(u32::from_le_bytes(buf[12..16].try_into().unwrap())),
        }
    }

    #[test]
    fn guest_sensor_mask_only_advertises_discovered_environmental_sensors() {
        assert_eq!(environmental_sensor_mask(|kind| kind == SensorKind::Accel), 0);
        assert_eq!(environmental_sensor_mask(|kind| kind == SensorKind::Proximity), 0b010);
        assert_eq!(environmental_sensor_mask(|kind| kind != SensorKind::Proximity), 0b101);
    }

    #[test]
    fn bridge_routes_ambient_light_idsr_to_environment_without_waking_motion_rates() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let bridge = Bridge::new(2, Paths::default());
        bridge.environment.publish(super::super::thermal_link::EnvironmentalSample::light_daylight(150_000));
        bridge.panel.connect(addr);
        let (mut server, _) = listener.accept().unwrap();
        server.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

        let mut opt_in = [0u8; 20];
        server.read_exact(&mut opt_in).unwrap();
        assert_eq!(wire::ClientMsg::decode(&opt_in), Ok(Some((wire::ClientMsg::ColorOptIn(true), 20))));

        // Server asks for AmbientLight (sensor 6): bridge must keep the link up, replay CIE XYZ,
        // and leave motion `Rates::any()` false.
        server
            .write_all(
                &wire::PanelMsg::SensorRate { sensor: wire::Sensor::AmbientLight, interval_us: 100_000 }.encode(),
            )
            .unwrap();
        let mut frame = [0u8; 40];
        server.read_exact(&mut frame).unwrap();
        assert!(matches!(wire::ClientMsg::decode(&frame[..20]), Ok(Some((wire::ClientMsg::Time(_), 20)))));
        let expected_xyz =
            super::super::color_transform::lux_kelvin_to_xyz(150.0, super::super::color_transform::DAYLIGHT_K);
        assert_eq!(
            wire::ClientMsg::decode(&frame[20..]),
            Ok(Some((
                wire::ClientMsg::Sensor { sensor: super::super::thermal_link::SENSOR_ALS, xyz: expected_xyz },
                20
            )))
        );
        assert!(!bridge.rates.any(), "ALS rate must not mark motion rates active");

        bridge.panel.close();
        drop(server);
    }

    #[test]
    fn sysfs_torch_qualcomm_switch_toggles_and_restores_oneui_current() {
        let dir = std::env::temp_dir().join(format!("oneios-torch-qcom-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let torch_dir = dir.join("sys/class/leds/led:torch_0");
        let switch_dir = dir.join("sys/class/leds/led:switch_0");
        std::fs::create_dir_all(&torch_dir).unwrap();
        std::fs::create_dir_all(&switch_dir).unwrap();
        std::fs::write(torch_dir.join("max_brightness"), "500\n").unwrap();
        std::fs::write(torch_dir.join("brightness"), "10\n").unwrap();
        std::fs::write(switch_dir.join("brightness"), "0\n").unwrap();

        let root = dir.to_str().unwrap();
        let mut torch = SysfsTorch::probe(root).expect("qualcomm switch torch detected");
        assert_eq!(torch.backend_name(), "sysfs-qcom-switch");
        assert_eq!(torch.max_strength(), 500);

        torch.set(500).unwrap();
        assert_eq!(std::fs::read_to_string(torch_dir.join("brightness")).unwrap().trim(), "250");
        assert_eq!(std::fs::read_to_string(switch_dir.join("brightness")).unwrap().trim(), "1");

        // OFF clears only the switch and never zeroes led:torch_0/brightness (issue #121).
        torch.set(0).unwrap();
        assert_eq!(std::fs::read_to_string(switch_dir.join("brightness")).unwrap().trim(), "0");
        assert_eq!(std::fs::read_to_string(torch_dir.join("brightness")).unwrap().trim(), "250");

        // Shutdown restores One UI's original saved torch current (10) and leaves switch 0.
        torch.set(1000).unwrap();
        assert_eq!(std::fs::read_to_string(torch_dir.join("brightness")).unwrap().trim(), "500");
        assert_eq!(std::fs::read_to_string(switch_dir.join("brightness")).unwrap().trim(), "1");
        torch.shutdown();
        assert_eq!(std::fs::read_to_string(switch_dir.join("brightness")).unwrap().trim(), "0");
        assert_eq!(std::fs::read_to_string(torch_dir.join("brightness")).unwrap().trim(), "10");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sysfs_torch_direct_led_and_rear_flash_fallback() {
        let dir = std::env::temp_dir().join(format!("oneios-torch-direct-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let torch_dir = dir.join("sys/class/leds/led:torch_0");
        std::fs::create_dir_all(&torch_dir).unwrap();
        std::fs::write(torch_dir.join("max_brightness"), "2000\n").unwrap();
        std::fs::write(torch_dir.join("brightness"), "0\n").unwrap();

        let root = dir.to_str().unwrap();
        let mut direct = SysfsTorch::probe(root).expect("direct led detected");
        assert_eq!(direct.backend_name(), "sysfs-led");
        assert_eq!(direct.max_strength(), TORCH_MAX_STRENGTH_BOUND);
        direct.set(500).unwrap();
        assert_eq!(std::fs::read_to_string(torch_dir.join("brightness")).unwrap().trim(), "1000");
        direct.shutdown();
        assert_eq!(std::fs::read_to_string(torch_dir.join("brightness")).unwrap().trim(), "0");

        let _ = std::fs::remove_dir_all(&dir);
        let flash_dir = dir.join("sys/class/camera/flash");
        std::fs::create_dir_all(&flash_dir).unwrap();
        std::fs::write(flash_dir.join("rear_flash"), "0\n").unwrap();

        let mut rear = SysfsTorch::probe(root).expect("rear_flash detected");
        assert_eq!(rear.backend_name(), "sysfs-rear-flash");
        assert_eq!(rear.max_strength(), 1);
        rear.set(750).unwrap();
        assert_eq!(std::fs::read_to_string(flash_dir.join("rear_flash")).unwrap().trim(), "1");
        drop(rear);
        assert_eq!(std::fs::read_to_string(flash_dir.join("rear_flash")).unwrap().trim(), "0");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn torch_camera_preference_is_model_scoped_and_overridable() {
        for model in ["SM-S931U", "SM-F946B", "SM-S931B", "SM-S928B"] {
            assert_eq!(TorchMode::select(model, ""), TorchMode::HelperFirst, "{model}");
            assert_eq!(TorchMode::select(model, "sysfs"), TorchMode::SysfsFirst);
            assert_eq!(TorchMode::select(model, "helper"), TorchMode::HelperOnly);
        }
        for model in ["SM-S936B", "SM-S938U", "SM-S948B", ""] {
            assert_eq!(TorchMode::select(model, ""), TorchMode::SysfsFirst, "{model}");
            assert_eq!(TorchMode::select(model, "HELPER"), TorchMode::HelperOnly);
        }
    }

    #[test]
    fn torch_hal_uses_acknowledged_steps_instead_of_writable_qcom_nodes() {
        use onecamera::msg::{self, Kind, Msg};
        use onecamera::pod::Pod;
        use onecamera::proto::{OcCamera, OC_ROLE_WIDE};
        use std::os::fd::AsFd;
        let dir = std::env::temp_dir().join(format!("oneios-torch-hal-{}", std::process::id()));
        let root = dir.to_str().unwrap();
        for name in ["led:torch_0", "led:switch_0"] {
            let node = dir.join("sys/class/leds").join(name);
            std::fs::create_dir_all(&node).unwrap();
            std::fs::write(node.join("brightness"), "0\n").unwrap();
        }
        let (ours, peer) = xh_core::fd::socket_pair(libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC).unwrap();
        let camera = Mutex::new(Camera::from_socket(ours, 0));
        let source = SharedCamera::new(Box::new(move || camera.lock().unwrap().take()));
        let worker = std::thread::spawn(move || {
            let fd = peer.as_fd();
            let wide =
                OcCamera { role: OC_ROLE_WIDE, facing: onecamera::proto::OC_FACING_BACK as u32, ..Default::default() };
            msg::send(fd, &Msg { a: 1, b: 5, ..Msg::new(Kind::Cameras) }, wide.as_bytes(), None).unwrap();
            // Retry a failed step. After success 0.999 -> 1.0 needs no further HAL work.
            // Shutdown owes an OFF to this helper.
            for (level, error) in [(996, libc::EBUSY), (999, 0), (557, 0), (0, 0)] {
                let mut m = Msg::default();
                let (n, _) = msg::recv(fd, m.as_bytes_mut()).unwrap();
                assert_eq!(n, std::mem::size_of::<Msg>());
                assert_eq!((m.kind, m.a, m.b), (Kind::Torch as u32, 0, level));
                if level != 0 {
                    assert_ne!(m.seq, 0);
                    // A stale reply must not confirm the currently pending step.
                    msg::send(fd, &Msg { seq: m.seq.wrapping_sub(1), ..m }, &[], None).unwrap();
                    msg::send(fd, &Msg { status: error as u32, ..m }, &[], None).unwrap();
                }
            }
        });
        let mut torch = TorchController::open(source, root, TorchMode::select("SM-S931U", ""));
        assert_eq!(torch.backend_name(), "camera-helper");
        assert_eq!(torch.status().max_strength, 5);
        assert!(!torch.apply(TorchRequest::On(0.99592274)));
        assert_eq!(torch.status().flags & wire::TORCH_ON, 0);
        assert!(torch.apply(TorchRequest::On(0.99945045)));
        assert!(!torch.apply(TorchRequest::On(1.0)));
        assert!(torch.apply(TorchRequest::On(0.55676264)));
        assert_eq!(torch.status().level, 0.6);
        drop(torch);
        worker.join().unwrap();
        assert_eq!(read_sysfs_u32(&join_sysfs(root, "/sys/class/leds/led:torch_0/brightness")), Some(0));
        assert_eq!(read_sysfs_u32(&join_sysfs(root, "/sys/class/leds/led:switch_0/brightness")), Some(0));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn torch_link_coalesces_queued_requests_and_turns_off_on_stop() {
        let dir = std::env::temp_dir().join(format!("oneios-torch-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let torch_dir = dir.join("sys/class/leds/led:torch_0");
        let switch_dir = dir.join("sys/class/leds/led:switch_0");
        std::fs::create_dir_all(&torch_dir).unwrap();
        std::fs::create_dir_all(&switch_dir).unwrap();
        std::fs::write(torch_dir.join("max_brightness"), "200\n").unwrap();
        std::fs::write(torch_dir.join("brightness"), "10\n").unwrap();
        std::fs::write(switch_dir.join("brightness"), "0\n").unwrap();

        let (mut peer, host) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        // An unavailable camera helper still falls back to the direct switch (#308).
        let mut handle = TorchHandle::start(
            host,
            SharedCamera::from_path(String::new()),
            dir.to_str().unwrap(),
            TorchMode::select("SM-S931U", ""),
        )
        .unwrap();

        let mut init_buf = [0u8; 16];
        peer.read_exact(&mut init_buf).unwrap();
        let init = decode_status(&init_buf);
        assert_eq!(init.max_strength, 200);
        assert_ne!(init.flags & wire::TORCH_AVAILABLE, 0);
        assert_eq!(init.flags & wire::TORCH_ON, 0);

        // Send a rapid multi-step slider burst in one write; controller coalesces to the latest request.
        let t0 = Instant::now();
        let mut burst = Vec::with_capacity(TORCH_REQ_BYTES * 3);
        burst.extend_from_slice(&TorchRequest::On(0.25).encode());
        burst.extend_from_slice(&TorchRequest::On(0.50).encode());
        burst.extend_from_slice(&TorchRequest::On(0.80).encode());
        peer.write_all(&burst).unwrap();

        let mut reply_buf = [0u8; 16];
        peer.read_exact(&mut reply_buf).unwrap();
        assert!(t0.elapsed() < Duration::from_millis(250));
        let st = decode_status(&reply_buf);
        assert_ne!(st.flags & wire::TORCH_ON, 0);
        assert!((st.level - 0.80).abs() < 0.01);
        assert_eq!(std::fs::read_to_string(torch_dir.join("brightness")).unwrap().trim(), "160");
        assert_eq!(std::fs::read_to_string(switch_dir.join("brightness")).unwrap().trim(), "1");

        // Stopping the handle (session exit / return to One UI) always turns the LED off and restores One UI's 10.
        handle.stop();
        assert_eq!(std::fs::read_to_string(switch_dir.join("brightness")).unwrap().trim(), "0");
        assert_eq!(std::fs::read_to_string(torch_dir.join("brightness")).unwrap().trim(), "10");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
