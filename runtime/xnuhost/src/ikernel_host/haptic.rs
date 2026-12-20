// SPDX-License-Identifier: MIT
//! Host haptics link for `ikernel` (`<parent of ikernel-root>/haptic.sock`, `SOCK_SEQPACKET`).
//!
//! `ikernel`'s `/dev/idroid-haptic` (opened by `audiomxd` through `iDroidAudio.driver`) streams 48 kHz mono 16-bit
//! little-endian PCM actuator waveforms. [`HapticDetector`] (ported from iDroid's `HapticDetector.java`) extracts
//! discrete taps and sustained vibrations and drives OneiOS's [`onebridges::haptics::Haptic`] (the Galaxy S24 Ultra's
//! Cirrus CS40L26A LRA on `/dev/input/event8 "sec_vibrator_inputff"`) through its haptic router: each tap keeps
//! iOS's intensity and a sharpness from the waveform's pitch, and a sustained vibration starts once and is then
//! re-levelled in place (docs/hardware.md 5, "The haptic router").

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Instant;

use onebridges::haptics::{router, Haptic};
use xh_core::{loge, logi};

const RATE: i64 = 48_000;
const STOPPED_MS: i32 = 100;
/// A continuous event's length: the detector re-tells a sustain at least every second, and the sink re-arms it after
/// [`REARM_MS`]; the detector's end (100 ms of silence) stops it before that.
const SUSTAIN_MS: u32 = 3_000;
const REARM_MS: u128 = 1_500;

/// Receiver of detected haptic events.
pub trait Sink {
    fn tap(&mut self, strength: f32, hz: f32);
    fn sustain(&mut self, strength: f32, hz: f32);
    fn sustain_end(&mut self);
}

/// Envelope / half-wave detector for iOS's 48 kHz actuator waveform.
pub struct HapticDetector<S: Sink> {
    sink: S,
    rate: i64,
    now: i64,
    started: i64,
    last_loud: i64,
    last_tap: i64,
    lobe_start: i64,
    lobe_top: i64,
    lobe_peak: i32,
    lobe_sign: i32,
    previous_peak: i32,
    tap_peak: i32,
    sustained: bool,
    window_peak: i32,
    window_start: i64,
    told_at: i64,
    told: f32,
    pitch: f32,
}

impl<S: Sink> HapticDetector<S> {
    const AGAIN_MS: i64 = 1_000;
    const FLOOR: i32 = 250;
    const FULL: f32 = 24_000.0;
    const FAINT: i32 = 1_500;
    const LEAD_MS: i64 = 12;
    const RATTLE_MS: i64 = 4;
    const QUIET_MS: i64 = 8;
    const STEADY_MS: i64 = 24;
    const ATTACK_MS: i64 = 15;
    const UPDATE_MS: i64 = 30;
    const STEADY: f32 = 0.7;
    const SWING_MS: i64 = 2;
    const LOWEST_HZ: f32 = 60.0;
    const HIGHEST_HZ: f32 = 400.0;

    pub fn new(rate: i64, sink: S) -> Self {
        Self {
            sink,
            rate: rate.max(1),
            now: 0,
            started: -1,
            last_loud: 0,
            last_tap: 0,
            lobe_start: 0,
            lobe_top: 0,
            lobe_peak: 0,
            lobe_sign: 0,
            previous_peak: 0,
            tap_peak: 0,
            sustained: false,
            window_peak: 0,
            window_start: 0,
            told_at: 0,
            told: 0.0,
            pitch: 0.0,
        }
    }

    pub fn active(&self) -> bool {
        self.started >= 0
    }

    pub fn end(&mut self) {
        if self.started >= 0 && self.sustained {
            self.sink.sustain_end();
        }
        self.started = -1;
    }

    pub fn feed(&mut self, pcm: &[u8]) {
        for &chunk in pcm.as_chunks::<2>().0 {
            self.sample(i32::from(i16::from_le_bytes(chunk)));
        }
    }

    fn ms(&self, n: i64) -> i64 {
        n * self.rate / 1_000
    }

    fn sample(&mut self, v: i32) {
        let t = self.now;
        self.now += 1;
        let level = v.abs();
        if level >= Self::FLOOR {
            self.last_loud = t;
        }
        if self.started < 0 {
            if level < Self::FLOOR {
                return;
            }
            self.started = t;
            self.lobe_start = t;
            self.last_tap = t;
            self.window_start = t;
            self.lobe_peak = 0;
            self.previous_peak = 0;
            self.tap_peak = 0;
            self.window_peak = 0;
            self.lobe_sign = if v < 0 { -1 } else { 1 };
            self.sustained = false;
            self.pitch = 0.0;
        } else if t - self.last_loud > self.ms(Self::QUIET_MS) {
            if self.tap_peak == 0 && self.previous_peak > Self::FAINT / 2 {
                let (peak, pitch) = (self.previous_peak, self.pitch);
                self.tap(peak, pitch);
            }
            self.end();
            return;
        }
        if self.tap_peak == 0 && self.previous_peak >= Self::FAINT && t - self.started >= self.ms(Self::RATTLE_MS) {
            let (peak, pitch) = (self.previous_peak, self.pitch);
            self.tap(peak, pitch);
        }
        let sign = if level < Self::FLOOR {
            0
        } else if v < 0 {
            -1
        } else {
            1
        };
        if sign != self.lobe_sign && self.lobe_sign != 0 {
            self.end_lobe(t);
        }
        if sign != self.lobe_sign {
            self.lobe_sign = sign;
            self.lobe_start = t;
            self.lobe_peak = 0;
        }
        if level > self.lobe_peak {
            self.lobe_peak = level;
            self.lobe_top = t;
        }
        self.window_peak = self.window_peak.max(level);
        if self.tap_peak != 0 && t - self.window_start >= self.ms(Self::UPDATE_MS) {
            let latest = self.previous_peak.max(self.lobe_peak);
            if self.sustained {
                self.sustain(t, self.window_peak);
            } else if t - self.last_loud <= self.ms(Self::SWING_MS)
                && (latest as f32) >= Self::STEADY * (self.window_peak as f32)
            {
                self.sustain(t, latest);
            } else {
                self.window_peak = 0;
                self.window_start = t;
            }
        }
    }

    fn tap(&mut self, peak: i32, hz: f32) {
        self.sink.tap((peak as f32 / Self::FULL).min(1.0), hz);
        self.last_tap = self.lobe_start;
        self.tap_peak = peak;
        self.window_peak = 0;
        self.window_start = self.now;
    }

    fn sustain(&mut self, t: i64, peak: i32) {
        let strength = (peak as f32 / Self::FULL).min(1.0);
        if !self.sustained || (strength - self.told).abs() > 0.08 || t - self.told_at >= self.ms(Self::AGAIN_MS) {
            self.sink.sustain(strength, self.pitch);
            self.told = strength;
            self.told_at = t;
        }
        self.sustained = true;
        self.window_peak = 0;
        self.window_start = t;
    }

    fn end_lobe(&mut self, t: i64) {
        let dt = (t - self.lobe_top).max(1) as f32;
        let hz = ((self.rate as f32) / 4.0 / dt).clamp(Self::LOWEST_HZ, Self::HIGHEST_HZ);
        self.pitch = if self.pitch == 0.0 { hz } else { self.pitch + (hz - self.pitch) / 8.0 };
        let first = self.tap_peak == 0;
        let highest = if first { self.lobe_peak.max(self.previous_peak) } else { self.lobe_peak };
        if first
            && ((highest < Self::FAINT && t - self.started < self.ms(Self::LEAD_MS))
                || (hz >= Self::HIGHEST_HZ && t - self.started < self.ms(Self::RATTLE_MS)))
        {
            self.previous_peak = highest;
            return;
        }
        if first
            || (t - self.last_tap >= self.ms(Self::ATTACK_MS)
                && self.lobe_peak > 2 * self.previous_peak
                && !self.sustained)
        {
            self.tap(highest, hz);
        } else if !self.sustained
            && t - self.last_tap >= self.ms(Self::STEADY_MS)
            && (self.lobe_peak as f32) >= 0.75 * (self.tap_peak.max(self.previous_peak) as f32)
        {
            self.sustain(t, self.lobe_peak);
        }
        self.previous_peak = self.lobe_peak;
    }
}

/// The detector's events onto the haptic router (onebridges::haptics::router): a tap keeps iOS's intensity and its
/// sharpness (from the waveform's pitch); a sustain starts once and is then re-levelled in place.
struct BridgeSink {
    haptic: Arc<Haptic>,
    /// when the continuous event that plays was started (None: none)
    sustaining: Option<Instant>,
}

impl BridgeSink {
    fn new(haptic: Arc<Haptic>) -> Self {
        Self { haptic, sustaining: None }
    }
}

impl Sink for BridgeSink {
    fn tap(&mut self, strength: f32, hz: f32) {
        if strength > 0.0 {
            self.haptic.transient(strength, router::sharpness_from_hz(hz));
            self.sustaining = None; // a tap replaces the continuous event
        }
    }

    fn sustain(&mut self, strength: f32, hz: f32) {
        if strength <= 0.0 {
            return;
        }
        let sharpness = router::sharpness_from_hz(hz);
        match self.sustaining {
            Some(t) if t.elapsed().as_millis() < REARM_MS => self.haptic.level(strength, sharpness),
            _ => {
                self.haptic.sustain(strength, sharpness, SUSTAIN_MS);
                self.sustaining = Some(Instant::now());
            }
        }
    }

    fn sustain_end(&mut self) {
        self.sustaining = None;
        self.haptic.stop();
    }
}

fn bind_seqpacket(path: &str) -> io::Result<OwnedFd> {
    let cpath = CString::new(path).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: sockaddr_un contains only an integer family and a byte array, both valid when zeroed.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = cpath.as_bytes_with_nul();
    if bytes.len() > addr.sun_path.len() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    for (d, &s) in addr.sun_path.iter_mut().zip(bytes.iter()) {
        *d = s as libc::c_char;
    }
    // SAFETY: unlinks stale socket path, binds AF_UNIX SOCK_SEQPACKET listener.
    unsafe {
        let _ = libc::unlink(cpath.as_ptr());
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = OwnedFd::from_raw_fd(fd);
        let len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len()) as libc::socklen_t;
        if libc::bind(owned.as_raw_fd(), (&raw const addr).cast(), len) != 0 || libc::listen(owned.as_raw_fd(), 4) != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(owned)
    }
}

fn same_uid(fd: RawFd) -> bool {
    // SAFETY: getsockopt(SO_PEERCRED) fills ucred.
    unsafe {
        let mut cred: libc::ucred = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut cred).cast(), &mut len) == 0
            && cred.uid == libc::getuid()
    }
}

/// Active `haptic.sock` listener backed by OneiOS's [`Haptic`] actuator driver.
pub struct HapticServer {
    path: String,
    stop: OwnedFd,
    stopped: Arc<AtomicBool>,
    haptic: Arc<Haptic>,
    thread: Option<JoinHandle<()>>,
}

impl HapticServer {
    /// Opens the host haptic motor and starts listening on `path` (`<parent of ikernel-root>/haptic.sock`).
    pub fn start(path: String) -> Option<Self> {
        let haptic = Arc::new(Haptic::open(None)?);
        Self::start_with(path, haptic)
    }

    /// Starts listening on `path` backed by the stand-in simulated actuator (`haptics=sim`).
    pub fn start_sim(path: String) -> Option<Self> {
        let haptic = Arc::new(Haptic::open_sim()?);
        Self::start_with(path, haptic)
    }

    pub fn start_with(path: String, haptic: Arc<Haptic>) -> Option<Self> {
        let listener = match bind_seqpacket(&path) {
            Ok(fd) => fd,
            Err(e) => {
                loge!("ikernel: haptics: cannot listen on {}: {}", path, e);
                haptic.shutdown();
                return None;
            }
        };
        // SAFETY: creates a non-blocking eventfd for clean shutdown without polling.
        let efd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if efd < 0 {
            haptic.shutdown();
            return None;
        }
        // SAFETY: fresh descriptor owned here.
        let stop = unsafe { OwnedFd::from_raw_fd(efd) };
        let Ok(stop_rx) = stop.try_clone() else {
            haptic.shutdown();
            return None;
        };
        let stopped = Arc::new(AtomicBool::new(false));
        let stopped_t = stopped.clone();
        let haptic_t = haptic.clone();
        let path_t = path.clone();
        logi!("ikernel: haptics: listening on {} ({})", path, haptic.name());
        let thread = std::thread::Builder::new()
            .name("xh-ik-haptic".into())
            .spawn(move || serve_loop(listener, stop_rx, stopped_t, haptic_t, &path_t))
            .ok()?;
        Some(Self { path, stop, stopped, haptic, thread: Some(thread) })
    }

    pub fn stop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        let one: u64 = 1;
        // SAFETY: wakes poll(2) in serve_loop.
        unsafe { libc::write(self.stop.as_raw_fd(), (&raw const one).cast(), 8) };
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        self.haptic.shutdown();
        if let Ok(cpath) = CString::new(self.path.as_str()) {
            // SAFETY: unlinks our socket path on shutdown.
            unsafe { libc::unlink(cpath.as_ptr()) };
        }
    }
}

impl Drop for HapticServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn serve_loop(listener: OwnedFd, stop: OwnedFd, stopped: Arc<AtomicBool>, haptic: Arc<Haptic>, path: &str) {
    while !stopped.load(Ordering::Acquire) {
        let mut fds = [
            libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: stop.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        // SAFETY: blocks in poll(2) until a connection arrives or stop fires.
        let r = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if r <= 0 {
            continue;
        }
        if fds[1].revents != 0 || stopped.load(Ordering::Acquire) {
            break;
        }
        // SAFETY: accepts one SOCK_SEQPACKET peer.
        let peer_fd = unsafe {
            libc::accept4(listener.as_raw_fd(), std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_CLOEXEC)
        };
        if peer_fd < 0 {
            continue;
        }
        // SAFETY: fresh descriptor.
        let peer = unsafe { OwnedFd::from_raw_fd(peer_fd) };
        if !same_uid(peer.as_raw_fd()) {
            continue;
        }
        play_peer(peer, &stop, &stopped, haptic.clone());
    }
    logi!("ikernel: haptics: stopped ({})", path);
}

fn play_peer(peer: OwnedFd, stop: &OwnedFd, stopped: &AtomicBool, haptic: Arc<Haptic>) {
    let mut detector = HapticDetector::new(RATE, BridgeSink::new(haptic));
    let mut buf = vec![0u8; 1 << 14];
    while !stopped.load(Ordering::Acquire) {
        let timeout = if detector.active() { STOPPED_MS } else { -1 };
        let mut fds = [
            libc::pollfd { fd: peer.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: stop.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        // SAFETY: blocks in poll(2) until waveform arrives, silence timeout, or stop.
        let r = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout) };
        if r == 0 {
            detector.end();
            continue;
        }
        if r < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if fds[1].revents != 0 || stopped.load(Ordering::Acquire) {
            break;
        }
        // SAFETY: reads one seqpacket record into buf.
        let n = unsafe { libc::read(peer.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break;
        }
        detector.feed(&buf[..n as usize]);
    }
    detector.end();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Record {
        taps: Vec<(f32, f32)>,
        sustains: Vec<(f32, f32)>,
        ends: usize,
    }

    impl Sink for &mut Record {
        fn tap(&mut self, strength: f32, hz: f32) {
            self.taps.push((strength, hz));
        }
        fn sustain(&mut self, strength: f32, hz: f32) {
            self.sustains.push((strength, hz));
        }
        fn sustain_end(&mut self) {
            self.ends += 1;
        }
    }

    fn sine_pcm(hz: f32, amp: f32, ms: usize) -> Vec<u8> {
        let n = (RATE as usize * ms) / 1000;
        let mut out = Vec::with_capacity(n * 2);
        for i in 0..n {
            let s = (2.0 * std::f32::consts::PI * hz * (i as f32) / (RATE as f32)).sin() * amp;
            out.extend_from_slice(&(s as i16).to_le_bytes());
        }
        out
    }

    #[test]
    fn detector_emits_tap_and_sustain_events() {
        let mut rec = Record::default();
        let mut det = HapticDetector::new(RATE, &mut rec);
        // Short 10 ms 180 Hz tap followed by 15 ms silence.
        det.feed(&sine_pcm(180.0, 20_000.0, 10));
        det.feed(&vec![0u8; (RATE as usize * 15 / 1000) * 2]);
        assert_eq!(det.sink.taps.len(), 1);
        assert!(det.sink.taps[0].0 > 0.7 && det.sink.taps[0].1 >= 140.0 && det.sink.taps[0].1 <= 220.0);
        assert_eq!(det.sink.sustains.len(), 0);

        // Sustained 80 ms 150 Hz vibration followed by 15 ms silence.
        det.feed(&sine_pcm(150.0, 18_000.0, 80));
        det.feed(&vec![0u8; (RATE as usize * 15 / 1000) * 2]);
        assert!(rec.taps.len() >= 2);
        assert!(!rec.sustains.is_empty());
        assert_eq!(rec.ends, 1);
    }

    /// The router through the sink: a crisp and a dull tap stay taps; a 600 ms swelling vibration starts one
    /// continuous event and is re-levelled, not restarted per change.
    #[test]
    fn sink_routes_taps_and_relevels_a_sustain() {
        let haptic = Arc::new(Haptic::open_sim().unwrap());
        let mut det = HapticDetector::new(RATE, BridgeSink::new(haptic.clone()));
        // The PCM arrives far faster than real time here. The bridge lets the newest request replace one that has not
        // started, so wait for the first tap to play before the second, as the 15 ms gap does on the phone.
        det.feed(&sine_pcm(220.0, 20_000.0, 8));
        det.feed(&vec![0u8; (RATE as usize * 15 / 1000) * 2]);
        haptic.flush();
        det.feed(&sine_pcm(90.0, 20_000.0, 12));
        det.feed(&vec![0u8; (RATE as usize * 15 / 1000) * 2]);
        haptic.flush();
        let taps = haptic.stats().played;
        assert!(taps >= 2, "{:?}", haptic.stats());
        // 600 ms at 150 Hz, the level rising from 30 % to 90 %.
        let n = RATE as usize * 600 / 1000;
        let mut swell = Vec::with_capacity(n * 2);
        for i in 0..n {
            let amp = 7_200.0 + 14_400.0 * i as f32 / n as f32;
            let s = (2.0 * std::f32::consts::PI * 150.0 * (i as f32) / (RATE as f32)).sin() * amp;
            swell.extend_from_slice(&(s as i16).to_le_bytes());
        }
        det.feed(&swell);
        det.end();
        haptic.flush();
        let st = haptic.stats();
        assert!(st.levels >= 2, "re-levelled in place: {st:?}");
        assert!(st.played - taps <= 2, "not restarted per change: {st:?}");
        assert!(st.stop >= 1, "the end stops it: {st:?}");
    }

    #[test]
    fn haptic_server_plays_waveform_on_sim_actuator() {
        use std::os::fd::AsFd;

        let dir = std::env::temp_dir().join(format!("oneios-ik-haptic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("haptic.sock");
        let haptic = Arc::new(Haptic::open_sim().unwrap());
        let mut srv = HapticServer::start_with(sock_path.display().to_string(), haptic.clone()).unwrap();

        let fd = crate::ikernel_host::scanout_link::connect_seqpacket(sock_path.to_str().unwrap()).unwrap();
        let pcm = sine_pcm(180.0, 20_000.0, 10);
        let sent = xh_core::fd::send_with_fds(fd.as_fd(), &[io::IoSlice::new(&pcm)], &[], 0).unwrap();
        assert_eq!(sent, pcm.len());

        // play_peer closes its socket after processing the waveform and reaching EOF.
        // SAFETY: fd owns the connected socket and SHUT_WR leaves it open for the hangup.
        assert_eq!(unsafe { libc::shutdown(fd.as_raw_fd(), libc::SHUT_WR) }, 0);
        let events = xh_core::fd::poll_one(fd.as_fd(), libc::POLLHUP, 2_000, false).unwrap();
        assert_ne!(events & libc::POLLHUP, 0, "haptic server did not finish the waveform");
        srv.stop();
        assert!(haptic.stats().vib >= 1, "expected at least one vib from haptic waveform");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
