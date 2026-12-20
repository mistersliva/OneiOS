// SPDX-License-Identifier: MIT
//! The thermal bridge's session (thermal.c's second half): the worker that reads the sensors from the start (the cap
//! is the host's own protection and does not wait for the guest), its listeners, the load line.

use super::procs::{self, Procs};
use super::{
    deci_text, decide, dwell_cap, from_hal, level_name, parse_limits, Clocks, HostLoad, Limits, Raw, Sensors, State,
    TrebleZones,
};
use super::{BY_BATTERY, BY_SKIN, BY_SOC, LOAD_MS, POLL_MS, SOC_SAMPLES_MAX, UNKNOWN};
use crate::battery::Units;
use crate::hal::{self, Temperature};
use crate::hw::{self, Backend, Bridge};
use crate::{br_error, br_info};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use xh_core::thread::lock;
use xh_core::time::monotonic_ms;

/// A listener; runs on the worker thread without the bridge's locks.
pub type Listener = Arc<dyn Fn(&State) + Send + Sync>;

/// How the bridge opens. [`Options::from_env`] is what xnuhost opens with (C: `br_thermal_open(NULL)`).
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// None: the phone's paths
    pub root: Option<String>,
    /// 0: POLL_MS
    pub poll_ms: u32,
    /// None: the defaults (and, with `environment`, ONEIOS_THERMAL_SKIN, _SOC, _BATTERY, _SOC_SAMPLES)
    pub limits: Option<Limits>,
    /// The SoC rule raised to the kernel's trips (ONEIOS_THERMAL_SOC_TRIPS=1 in from_env)
    pub soc_trips: bool,
    /// 0: LOAD_MS, the "thermal: N s: host CPU" line's period
    pub load_ms: u32,
    /// Samsung, Treble; Unset: the process's hw-backend
    pub backend: Backend,
    /// Treble: the binder device; None: ONEIOS_BINDER, else /dev/binder
    pub binder: Option<String>,
    /// The environment's limits and ONEIOS_THERMAL_CAP are read (C: options NULL)
    pub environment: bool,
    /// The critical cell step is off whatever the environment says (xnuhost's `thermal-cap=0`, the default): the
    /// level still goes to iOS, the CPU keeps every core. See [`cap_for`].
    pub cap_off: bool,
    /// 0: none (today). `thermal-cap-dwell-ms`: once the step stands, a lower one applies only after this long (a
    /// raise applies at once); see [`super::dwell_cap`] and the S24 Ultra's threshold ride it stops.
    pub cap_dwell_ms: u32,
}

/// The S25 Ultra profile for load accounting and native thermal backoff.
pub fn is_s25_ultra(facts: &crate::hw::HostFacts) -> bool {
    // SM8750 alone also matches the base S25. Require the Ultra's model or board.
    crate::hw::host_find("galaxy-s25-ultra").is_some_and(|device| {
        device.models.iter().any(|prefix| facts.model.starts_with(prefix))
            || device.devices.iter().any(|name| facts.device.eq_ignore_ascii_case(name))
    })
}

impl Options {
    /// The phone and the environment.
    pub fn from_env() -> Options {
        Options {
            soc_trips: std::env::var("ONEIOS_THERMAL_SOC_TRIPS").is_ok_and(|v| v == "1"),
            cap_dwell_ms: cap_dwell_from_env(),
            environment: true,
            ..Options::default()
        }
    }
}

fn limits_from_env(l: &mut Limits) {
    fn take<const N: usize>(name: &str, into: &mut [i32; N]) {
        let Ok(text) = std::env::var(name) else { return };
        match parse_limits::<N>(&text) {
            Some(v) => *into = v,
            None => br_error!(
                "thermal: {name}=\"{text}\" is not {N} ascending degrees (\"39,42,44,46,50\"): the defaults stay"
            ),
        }
    }
    take("ONEIOS_THERMAL_SKIN", &mut l.skin);
    take("ONEIOS_THERMAL_SOC", &mut l.soc);
    take("ONEIOS_THERMAL_BATTERY", &mut l.battery);
    if let Ok(n) = std::env::var("ONEIOS_THERMAL_SOC_SAMPLES") {
        if !n.is_empty() {
            match n.parse::<usize>() {
                Ok(v) if (1..=SOC_SAMPLES_MAX).contains(&v) && !n.starts_with('+') => l.soc_samples = v,
                _ => {
                    br_error!("thermal: ONEIOS_THERMAL_SOC_SAMPLES=\"{n}\" is not 1 to {SOC_SAMPLES_MAX}: one reading")
                }
            }
        }
    }
}

/// `ONEIOS_THERMAL_CAP_DWELL_MS`: the cap dwell in milliseconds, 0 (or unset): none, 1 to 600000. A bad value keeps
/// the default and says so.
fn cap_dwell_from_env() -> u32 {
    const MAX: u32 = 600_000;
    match std::env::var("ONEIOS_THERMAL_CAP_DWELL_MS") {
        Err(_) => 0,
        Ok(n) if n.is_empty() => 0,
        Ok(n) => match n.parse::<u32>() {
            Ok(v) if !n.starts_with('+') && v <= MAX => v,
            _ => {
                br_error!("thermal: ONEIOS_THERMAL_CAP_DWELL_MS=\"{n}\" is not 0 to {MAX} ms: no dwell");
                0
            }
        },
    }
}

/// Where the readings come from.
enum Source {
    Files,
    TrebleFiles(TrebleZones),
    Hal(hal::Hal),
}

/// The treble backend's reading: one getTemperatures call (code 3 of the frozen IThermal.aidl).
fn hal_read(h: &hal::Hal) -> Result<(Raw, usize), i32> {
    let temps = h.call(hal::THERMAL_GET_TEMPERATURES, &hal::parcel(hal::THERMAL), |r| {
        Temperature::decode_all(r, hal::TEMPS_MAX)
    })?;
    Ok((from_hal(&temps), temps.len()))
}

struct Run {
    quit: bool,
    cap_fn: Option<Listener>,
    report_fn: Option<Listener>,
    sample_fn: Option<Listener>,
    now: State,
    sent: State,
    sent_ms: u64,
    cap_told: u32,
    /// The cap as applied, and since when (`cap_dwell_ms`): a lower cap waits, a raise is at once.
    cap_eff: u32,
    cap_eff_ms: u64,
    /// The last load sample.
    load: HostLoad,
    battery_units: Units,
    /// The last clocks sample (the "thermal: N s clocks:" line, with the load line).
    clocks: Clocks,
    procs: Option<Procs>,
    watch: Vec<i32>,
    hal_failed: bool,
    /// Where the case came from in the treble backend: "SKIN" from the HAL, or "lrp"/"ap thermistor"/"unknown" when
    /// the HAL left SKIN out and the files answered (the open line says which).
    case_from: &'static str,
}

struct Shared {
    sensors: Sensors,
    treble_supplement: Option<TrebleZones>,
    source: Source,
    limits: Limits,
    poll: Duration,
    cap_off: bool,
    cap_dwell_ms: u32,
    load_ms: u32,
    run: Mutex<Run>,
    wake: Condvar,
}

fn say_level(s: &State, was: &State) {
    let held = if s.soc_n > 1 {
        // ONEIOS_THERMAL_SOC_SAMPLES > 1: what the SoC rule read
        format!("; {} the lowest of {}", deci_text(s.soc_held), s.soc_n)
    } else {
        String::new()
    };
    let by = |bit: u32, text: &'static str| if s.reason & bit != 0 { text } else { "" };
    br_info!(
        "thermal: {} (was {}; by{}{}{}): case {}, SoC {} ({}{held}), battery {}",
        level_name(s.level),
        level_name(was.level),
        by(BY_SKIN, " case"),
        by(BY_SOC, " SoC"),
        by(BY_BATTERY, " battery"),
        deci_text(s.raw.skin),
        deci_text(s.raw.soc),
        if s.raw.soc_zone.is_empty() { "-" } else { &s.raw.soc_zone },
        deci_text(s.raw.battery)
    );
}

impl Shared {
    /// The reading of either backend. A HAL that stops answering: one line, the readings unknown until it answers
    /// again.
    fn sensors_read(&self, run: &mut Run) -> Raw {
        let h = match &self.source {
            Source::Files => return self.sensors.read(),
            Source::TrebleFiles(tz) => {
                let (raw, case_from) = tz.read();
                run.case_from = case_from;
                return raw;
            }
            Source::Hal(h) => h,
        };
        match hal_read(h) {
            Ok((mut raw, _)) => {
                run.hal_failed = false;
                // The HAL does not always report every type: Samsung's may leave SKIN out, and non-Samsung Treble
                // HALs may omit SKIN or BATTERY. Supplement missing values from Samsung files first (unchanged
                // priority for S24/S25), then generic Treble thermal zones / power_supply if present.
                let need_supplement = raw.skin == UNKNOWN || raw.battery == UNKNOWN;
                let files = need_supplement.then(|| self.sensors.read());
                let treble_extra =
                    if need_supplement { self.treble_supplement.as_ref().map(TrebleZones::read) } else { None };
                if raw.skin != UNKNOWN {
                    run.case_from = "SKIN";
                } else if files.as_ref().is_some_and(|f| f.lrp != UNKNOWN) {
                    raw.skin = files.as_ref().unwrap().lrp;
                    run.case_from = "lrp";
                } else if files.as_ref().is_some_and(|f| f.ap != UNKNOWN) {
                    raw.skin = files.as_ref().unwrap().ap;
                    run.case_from = "ap thermistor";
                } else if let Some((extra, src)) = &treble_extra {
                    if extra.skin != UNKNOWN {
                        raw.skin = extra.skin;
                        run.case_from = src;
                    } else {
                        run.case_from = "unknown";
                    }
                } else {
                    run.case_from = "unknown";
                }
                if raw.battery == UNKNOWN {
                    raw.battery = if let Some(b) = files.as_ref().map(|f| f.battery).filter(|&b| b != UNKNOWN) {
                        b
                    } else {
                        treble_extra.as_ref().map_or(UNKNOWN, |(extra, _)| extra.battery)
                    };
                }
                raw
            }
            Err(rc) => {
                if !run.hal_failed {
                    br_error!(
                        "thermal: the thermal HAL's getTemperatures failed ({}): the readings are unknown until it \
                         answers",
                        hal::error_text(rc)
                    );
                }
                run.hal_failed = true;
                run.case_from = "unknown";
                from_hal(&[])
            }
        }
    }

    /// With the lock held.
    fn step(&self, run: &mut Run) {
        let raw = self.sensors_read(run);
        let mut next = decide(&self.limits, &raw, Some(&run.now));
        if self.cap_off {
            next.cap = 0;
        }
        if next.level != run.now.level {
            say_level(&next, &run.now);
        }
        run.now = next;
    }

    /// With the lock held: every load_ms, the "thermal: N s: host CPU ..." line. Checks the elapsed time before
    /// reading `/proc` and sysfs so intermediate 5 s polls do zero wasted file I/O, and shares the `/proc/stat` read
    /// with [`Clocks`].
    fn load_tick(&self, run: &mut Run) {
        if monotonic_ms().saturating_sub(run.load.ms) < u64::from(self.load_ms) {
            return;
        }
        let (now, stat_text) = HostLoad::read_with_stat(&self.sensors.root, &mut run.battery_units);
        let page = xh_core::sys::page_size();
        br_info!("thermal: {}", HostLoad::line(&run.load, &now, Some(&run.now.raw), page));
        if let Some(previous) = &run.procs {
            // Which processes the host CPU went to (procs.rs): iOS's task processes are not in xnuhost's share. The
            // threads of the processes that were busy in the last interval are read with it (the busy threads line).
            let root = &self.sensors.root;
            let mut procs = Procs::read(root, &run.watch);
            let named: std::collections::HashMap<i32, String> = procs::busiest_host(previous, &procs, 12)
                .into_iter()
                .filter_map(|pid| Some((pid, procs::read_program(root, pid)?)))
                .collect();
            let dt = now.total().saturating_sub(run.load.total());
            let ncpu = u64::from(now.ncpu.max(1));
            let seconds = (now.ms.saturating_sub(run.load.ms) + 500) / 1000;
            if let Some(line) = procs::line(previous, &procs, dt, ncpu, seconds, &|pid| named.get(&pid).cloned()) {
                br_info!("thermal: {line}");
            }
            let name = |pid: i32| {
                named.get(&pid).cloned().or_else(|| procs.procs.get(&pid).map(|p| p.comm.clone())).unwrap_or_default()
            };
            let doing = |pid: i32, tid: i32| procs::read_doing(root, pid, tid);
            if let Some(line) = procs::threads_line(previous, &procs, dt, ncpu, seconds, &name, &doing) {
                br_info!("thermal: {line}");
            }
            // The busy ones now: their threads are read at once (and again at the next reading), so the next line has
            // both ends.
            let hot = procs::hot(previous, &procs, dt, ncpu);
            let new: Vec<i32> = hot.iter().copied().filter(|p| !run.watch.contains(p)).collect();
            procs.read_threads(root, &new);
            run.watch = hot;
            run.procs = Some(procs);
        }
        run.load = now;
        let clocks = Clocks::sample(&self.sensors.root, stat_text.as_deref(), Some(&run.clocks), run.procs.is_some());
        if let Some(line) = Clocks::line(&run.clocks, &clocks) {
            br_info!("thermal: {line}");
        }
        run.clocks = clocks;
    }

    fn worker(&self) {
        let mut run = lock(&self.run);
        let mut last_sample = 0;
        while !run.quit {
            run = self.wake.wait_timeout(run, self.poll).unwrap_or_else(PoisonError::into_inner).0;
            if run.quit {
                break;
            }
            self.step(&mut run);
            // Preserve the existing readings between 30 s host summaries for
            // short motion tests. No extra sensor reads, even on listener wakes.
            let sample_ms = monotonic_ms();
            if sample_ms.saturating_sub(last_sample) >= u64::from(POLL_MS) {
                last_sample = sample_ms;
                let raw = &run.now.raw;
                br_info!("thermal: sample-ms {} case {} soc {}", sample_ms, deci_text(raw.skin), deci_text(raw.soc));
            }
            self.load_tick(&mut run);
            let now = monotonic_ms();
            // The dwell (`cap_dwell_ms`): the cap the session runs under. A raise, and every cap when the dwell is
            // off: `run.now.cap` as the rules decided it; a drop: the previous cap until it has stood long enough
            // (`dwell_cap`), so the pin does not flap with the case riding its threshold.
            let eff = dwell_cap(self.cap_dwell_ms, run.cap_eff, now.saturating_sub(run.cap_eff_ms), run.now.cap);
            if eff != run.now.cap {
                run.now.cap = eff;
            }
            if eff != run.cap_eff {
                run.cap_eff = eff;
                run.cap_eff_ms = now;
            }
            let state = run.now.clone();
            let cap_fn = if run.cap_told != state.cap { run.cap_fn.clone() } else { None };
            if cap_fn.is_some() {
                run.cap_told = state.cap;
            }
            let since = u32::try_from(now.saturating_sub(run.sent_ms)).unwrap_or(u32::MAX);
            let mut report_fn = None;
            if run.report_fn.is_some() && run.sent.changed(&state, since) {
                report_fn = run.report_fn.clone();
                run.sent = state.clone();
                run.sent_ms = now;
            }
            let sample_fn = run.sample_fn.clone();
            if cap_fn.is_none() && report_fn.is_none() && sample_fn.is_none() {
                continue;
            }
            drop(run);
            if let Some(f) = cap_fn {
                f(&state);
            }
            if let Some(f) = report_fn {
                f(&state); // takes the bridge's lock
            }
            if let Some(f) = sample_fn {
                f(&state);
            }
            run = lock(&self.run);
        }
    }
}

/// An open bridge; dropping it (or [`Thermal::close`]) stops the worker.
pub struct Thermal {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Thermal {
    /// None (with a log line) when there is nothing to read. The worker runs from the start.
    pub fn open(o: &Options) -> Option<Thermal> {
        let root = o.root.clone().unwrap_or_default();
        let mut found = None;
        let mut hal_why = String::new();
        let want_treble = hw::select(Bridge::Thermal, o.backend) == Backend::Treble;
        if want_treble {
            hal_why = match hal::Hal::open(o.binder.as_deref(), hal::THERMAL_INSTANCE, hal::THERMAL) {
                Err(why) => why,
                Ok(h) => match hal_read(&h) {
                    Ok((_, n)) if n > 0 => {
                        found = Some((h, n));
                        String::new()
                    }
                    Ok(_) => format!("{}: getTemperatures: no temperature", hal::THERMAL_INSTANCE),
                    Err(rc) => format!("{}: getTemperatures: {}", hal::THERMAL_INSTANCE, hal::error_text(rc)),
                },
            };
        }
        let (sensors, treble_supplement, source, hal_temps) = match found {
            Some((h, n)) => {
                let tz = TrebleZones::find(&root);
                let (trip_first, trip_hot, trip_zones) =
                    tz.as_ref().map_or((UNKNOWN, UNKNOWN, 0), |t| (t.trip_first, t.trip_hot, t.trip_zones));
                let sensors = Sensors { root, zones: Vec::new(), trip_first, trip_hot, trip_zones };
                (sensors, tz, Source::Hal(h), n)
            }
            None if !want_treble => {
                let Some(sensors) = Sensors::find(&root) else {
                    br_info!("thermal: off: no thermal zone, board thermistor or battery temperature can be read");
                    return None;
                };
                (sensors, None, Source::Files, 0)
            }
            None => {
                let samsung = Sensors::find(&root);
                let samsung_specific = samsung.as_ref().is_some_and(|s| {
                    if !s.zones.is_empty() {
                        return true;
                    }
                    let r = s.read();
                    r.lrp != UNKNOWN || r.ap != UNKNOWN
                });
                // On Samsung hosts with explicit hw-backend-fallback=1, prefer Samsung's Sensors path (preserving
                // existing S24/S25 fallback behavior). Otherwise allow vendor-neutral TrebleZones (classified
                // `/sys/class/thermal` zones or discovered battery supply) even when hw-backend-fallback=0, and
                // reserve hw::missing() strictly for gating fallback to Samsung-only paths (`lrp`/`ap`).
                let treble_zones =
                    TrebleZones::find(&root).filter(|tz| !tz.zones.is_empty() || tz.battery_supply.is_some());
                if samsung_specific && hw::fallback_allowed() {
                    if !hw::missing(Bridge::Thermal, &hal_why) {
                        return None;
                    }
                    let Some(sensors) = samsung else {
                        br_info!("thermal: off: no thermal zone, board thermistor or battery temperature can be read");
                        return None;
                    };
                    (sensors, None, Source::Files, 0)
                } else if let Some(tz) = treble_zones {
                    br_info!("hw: thermal: treble: {hal_why}; using vendor-neutral Treble sysfs thermal zones");
                    let sensors = Sensors {
                        root,
                        zones: Vec::new(),
                        trip_first: tz.trip_first,
                        trip_hot: tz.trip_hot,
                        trip_zones: tz.trip_zones,
                    };
                    (sensors, None, Source::TrebleFiles(tz), 0)
                } else {
                    if !hw::missing(Bridge::Thermal, &hal_why) {
                        return None;
                    }
                    let Some(sensors) = samsung else {
                        br_info!("thermal: off: no thermal zone, board thermistor or battery temperature can be read");
                        return None;
                    };
                    (sensors, None, Source::Files, 0)
                }
            }
        };
        // The limits: the caller's; else the defaults, with ONEIOS_THERMAL_SOC_TRIPS=1 (or options.soc_trips) the SoC's
        // raised to the phone's own trips (files and treble-files backends), then the environment's, which win.
        let mut from_trips = false;
        let limits = match o.limits {
            Some(l) => l,
            None => {
                let mut l = Limits::default();
                if matches!(source, Source::Files | Source::TrebleFiles(_)) && o.soc_trips {
                    from_trips = l.from_trips(sensors.trip_first, sensors.trip_hot);
                }
                if o.environment {
                    limits_from_env(&mut l);
                }
                l
            }
        };
        let cap_off = o.cap_off || (o.environment && std::env::var("ONEIOS_THERMAL_CAP").is_ok_and(|v| v == "0"));
        let cap_dwell_ms = if o.cap_dwell_ms != 0 {
            o.cap_dwell_ms
        } else if o.environment {
            cap_dwell_from_env()
        } else {
            0
        };
        let poll_ms = if o.poll_ms != 0 { o.poll_ms } else { POLL_MS };
        let load_ms = if o.load_ms != 0 { o.load_ms } else { LOAD_MS };
        let mut battery_units = Units::for_current(if o.environment { Units::current_override() } else { None });
        let (load, stat_text) = HostLoad::read_with_stat(&sensors.root, &mut battery_units);
        // Restrict additional /proc and cpufreq reads to the measured SM-S938 profile.
        let detailed = o.environment && crate::hw::host_read("", &sensors.root).is_ok_and(|facts| is_s25_ultra(&facts));
        let procs = detailed.then(|| Procs::read(&sensors.root, &[]));
        let clocks = Clocks::sample(&sensors.root, stat_text.as_deref(), None, detailed);
        let shared = Shared {
            sensors,
            treble_supplement,
            source,
            limits,
            poll: Duration::from_millis(poll_ms.into()),
            cap_off,
            cap_dwell_ms,
            load_ms,
            run: Mutex::new(Run { load, battery_units, clocks, procs, ..empty_run() }),
            wake: Condvar::new(),
        };
        let raw = {
            let mut run = lock(&shared.run);
            let raw = shared.sensors_read(&mut run);
            run.now = decide(&shared.limits, &raw, None);
            if shared.cap_off {
                run.now.cap = 0;
            }
            run.sent = run.now.clone();
            run.sent_ms = monotonic_ms();
            run.cap_eff = run.now.cap;
            run.cap_eff_ms = run.sent_ms;
            raw
        };
        let shared = Arc::new(shared);
        let worker = Arc::clone(&shared);
        let Ok(thread) = thread::Builder::new().name("thermal".into()).spawn(move || worker.worker()) else {
            br_error!("thermal: off: no thread");
            return None;
        };
        let t = Thermal { shared, thread: Some(thread) };
        let s = &t.shared;
        let (level, case_from) = {
            let run = lock(&s.run);
            (level_name(run.now.level), run.case_from)
        };
        let zone = if raw.soc_zone.is_empty() { "-" } else { &raw.soc_zone };
        let cap_note = if cap_off {
            "; thermal-cap=0 (ONEIOS_THERMAL_CAP=0): xnuhost does not hold itself back".to_owned()
        } else if cap_dwell_ms != 0 {
            format!("; the cap's dwell {cap_dwell_ms} ms (thermal-cap-dwell-ms)")
        } else {
            String::new()
        };
        let (skin, soc, battery) = (deci_text(raw.skin), deci_text(raw.soc), deci_text(raw.battery));
        match &s.source {
            Source::Hal(h) => br_info!(
                "thermal: on: the thermal HAL {} (version {}), {hal_temps} temperatures; case {skin} ({case_from}), SoC \
                 {soc} ({zone}), battery {battery}; {level}; read every {poll_ms} ms{cap_note}",
                hal::THERMAL_INSTANCE,
                h.version()
            ),
            Source::TrebleFiles(tz) => br_info!(
                "thermal: on: {} treble zones; case {skin} ({case_from}), SoC {soc} ({zone}), battery {battery}; \
                 {level}; read every {poll_ms} ms{cap_note}",
                tz.zones.len()
            ),
            Source::Files => br_info!(
                "thermal: on: {} zones; case {skin} ({}), SoC {soc} ({zone}), battery {battery}; {level}; read every \
                 {poll_ms} ms{cap_note}",
                s.sensors.zones.len(),
                if raw.lrp != UNKNOWN { "lrp" } else { "ap thermistor" }
            ),
        }
        // The SoC rule and the kernel's trips, on every phone (the files backend reads the trips once, in find): a
        // phone whose first passive trip sits at or under TRAPPING shows it here (docs/hardware.md 7h).
        let samples = s.limits.soc_samples.max(1);
        br_info!(
            "thermal: the SoC rule: heavy from {}, trapping from {}, on {}{samples} reading{}{}; the kernel's trips: \
             first passive {}, hot {} (the median of {} SoC zones)",
            deci_text(s.limits.soc[0]),
            deci_text(s.limits.soc[1]),
            if samples > 1 { "the lowest of the last " } else { "" },
            if samples > 1 { "s" } else { "" },
            if from_trips { ", raised to the kernel's trips (ONEIOS_THERMAL_SOC_TRIPS=1)" } else { "" },
            deci_text(s.sensors.trip_first),
            deci_text(s.sensors.trip_hot),
            s.sensors.trip_zones
        );
        Some(t)
    }

    /// Treble when the thermal HAL or Treble multi-SoC zones are read, Samsung for the Samsung files.
    pub fn backend(&self) -> Backend {
        match self.shared.source {
            Source::Hal(_) | Source::TrebleFiles(_) => Backend::Treble,
            Source::Files => Backend::Samsung,
        }
    }

    /// The last state (read at open, then by the worker).
    pub fn get(&self) -> State {
        lock(&self.shared.run).now.clone()
    }

    /// `cap` (xnuhost): runs on each new cap. None stops that listener. A new listener hears the current cap at the
    /// next read when it is not 0.
    pub fn on_cap(&self, listener: Option<Listener>) {
        let mut run = lock(&self.shared.run);
        run.cap_fn = listener;
        run.cap_told = 0;
        self.shared.wake.notify_all();
    }

    /// `report` (the bridge device): runs when State::changed says so. None stops it. The caller sends the current
    /// state itself (get).
    pub fn on_report(&self, listener: Option<Listener>) {
        let mut run = lock(&self.shared.run);
        run.report_fn = listener;
        run.sent = run.now.clone();
        run.sent_ms = monotonic_ms();
    }

    /// Optional host-side consumer of each sensor pass. Unlike guest reports this
    /// can refresh protection for newly launched threads at a steady level.
    pub fn on_sample(&self, listener: Option<Listener>) {
        lock(&self.shared.run).sample_fn = listener;
    }

    /// Stops the worker (the same as dropping it).
    pub fn close(self) {}
}

fn empty_run() -> Run {
    Run {
        quit: false,
        cap_fn: None,
        report_fn: None,
        sample_fn: None,
        now: State::default(),
        sent: State::default(),
        sent_ms: 0,
        cap_told: 0,
        cap_eff: 0,
        cap_eff_ms: 0,
        load: HostLoad::default(),
        battery_units: Units::default(),
        clocks: Clocks::default(),
        procs: None,
        watch: Vec::new(),
        hal_failed: false,
        case_from: "unknown",
    }
}

impl Drop for Thermal {
    fn drop(&mut self) {
        lock(&self.shared.run).quit = true;
        self.shared.wake.notify_all();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
