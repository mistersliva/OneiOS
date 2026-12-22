//! `oneios-tool phone ikernel`: iDroid's ikernel (each iOS process a Linux process, Darwin calls handled in the
//! process) on the phone beside One UI, for the native runtime's bring-up (docs/native-runtime.md). The C++
//! reference (`bin/ikernel-ref`, built from the pinned iDroid source) and the Rust port (`bin/ikernel`, built from
//! `runtime/ikernel`) run the same root with the same options, so the one-to-one port's log text can be compared
//! line for line (`diff`).
//!
//! - `stage [DIR]`: `oneios-tool build ikernel`'s output (default `out/ikernel`) to `/data/local/tmp/oneios/ikernel`:
//!   `bin/` (ikernel, ikernel-ref, fwprep), `guest/` (files for the iOS root, laid out as there) and `gpu/`
//!   (gpu-host and its library). Each file is checked by SHA-256 on the phone before it is put in place.
//! - `prepare-root`: iDroid's firmware (iPhone14,7, iOS 27.2.1 24B156) made into a root ON THE PHONE: the three
//!   IPSW members are downloaded there by the staged runtime's own `oneios-tool remotezip get` (no copy on this
//!   computer), then `fwprep install` (iDroid's, Go) makes `ikernel/root`. Detached; its log is `prepare`.
//! - `prepare-v54`: verify the takeover root, or create it once from the verified 24B156 image while One UI runs.
//! - `upgrade-v54`: prepare an independent V54 root and disk from pinned firmware, retaining the source Data tree.
//! - `update-v54`: OneOS's on-device 24B156 to 24C69 update. Select the new pair without starting iOS.
//! - `old-v54`: report or delete the installation `update-v54` replaced, once 24C69 is installed and whole.
//! - `run PROGRAM [ARGS]`: one guest program (iDroid's scripts/run.sh), its output printed and kept as a log.
//! - `boot`: `/sbin/launchd` in the background (iDroid's scripts/boot.sh), log `ikernel`. Headless: One UI's display
//!   is not touched (taking the screen over is the existing `phone switch` path's alone).
//! - `stop`: every process of the boot or a run ends (one cgroup, `cgroup.kill`).
//! - `diff PROGRAM [ARGS]`: `run` with the reference, then with the port; their logs compared on this computer.
//! - `status`: what is staged, the root, the running processes.
//! - `island`: saved Island preferences and installed SHA-256. `update --ultra-island` replaces an existing dylib.
//! - `bench --hz 120 --step 36`: drag on the live runtime's touch axes. Use `--allow-treble` on a GSI.
//! - `repair-setup-seed`: restore the install seed only for a stopped, migrated sentinel-only guest.
//! - `companion`: locate the native app, optionally pin its icon or restore a saved layout while stopped.
//! - `log`: the boot's (or a run's, or the root preparation's) log, through `phone log`'s reader.
//!
//! The rules (`adb.rs`'s and these): the phone is named (`--serial` or ANDROID_SERIAL; never the only one attached)
//! and must say it is the model named (default SM-S928, the S24 Ultra; ONEIOS_IKERNEL_MODELS names others);
//! serials listed in ONEIOS_ADB_DENY are refused; root first; refused while an xnuhost session is open; nothing
//! restarts the phone or writes under /sys/power; no walk of /proc: the processes are the cgroup's
//! `/sys/fs/cgroup/oneios_ikernel` (named files only). Every process of it is started at OOM score 0 (never
//! lower) with swap off for the cgroup (`memory.swap.max` 0) where the kernel offers it.

use crate::adb::{last_lines, Adb};
use crate::log;
use anyhow::{anyhow, bail, Context, Result};
use oneios_fwprep::data::{airplay_clock_default, AIRPLAY_PREFS};
pub use oneios_fwprep::launchd::DNS_UDP_MARKER;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
mod backup;
mod bench_input;
mod clockcheck;
mod companion;
mod home;
mod mercury_cache;
mod netbench;
mod prepare_v54;
mod setup_seed;
mod transitions;

pub use prepare_v54::guest::{compute_runtime_sha256, write_runtime_sha256};

/// Where ikernel lives on the phone.
pub const IK_DIR: &str = "/data/local/tmp/oneios/ikernel";
/// Preserve the original extension tree on the same filesystem. Never touch
/// the poster database, the lock-screen provider or any user photo directories.
const AMBIENT_CLOCK_REPAIR: &str = r#"
set -eu
S=/data/local/tmp/oneios
C=com.apple.ClockPoster.ClockPosterExtension
P="$S/ikernel-root/private/var/mobile/Library/Application Support/PRBPosterExtensionDataStore/61/Extensions"
refuse() { echo "ambient clock: $1"; exit 2; }
pidof xnuhost ikernel >/dev/null 2>&1 && refuse 'stop iOS first'
cd "$P/$C" || refuse 'no V54 clock store'
[ "$(pwd -P)" = "$P/$C" ] || refuse 'unexpected path'
for d in descriptors staticdescriptors suggestionDescriptors; do
    [ -d "$d" ] && [ ! -L "$d" ] || refuse 'unexpected descriptor path'
    entries=$(ls -A "$d") || refuse 'cannot read descriptors'
    [ -z "$entries" ] || refuse 'descriptor data present'
done
[ -d configurations ] && [ ! -L configurations ] || refuse 'no configurations'
hits=0
for item in configurations/*; do
    id=${item##*/}
    echo "$id" | grep -Eq '^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$' || refuse 'unexpected configuration'
    descriptor="$item/com.apple.posterkit.provider.descriptor.identifier"
    [ ! -e "$descriptor" ] && [ ! -L "$descriptor" ] || refuse 'configuration has a descriptor'
    [ -d "$item" ] && [ ! -L "$item" ] && [ -f "$item/com.apple.posterkit.role.identifier" ] &&
        [ ! -L "$item/com.apple.posterkit.role.identifier" ] &&
        [ "$(cat "$item/com.apple.posterkit.role.identifier")" = PRPosterRoleAmbient ] || refuse 'non-ambient configuration'
    n=$(grep -F 'descriptors must have descriptorIdentifiers' "$S/session/xnuhost.log" |
        grep -Fc "$C:configuration:$id/PRPosterRoleAmbient/" || true)
    if [ "$n" -ge 2 ]; then hits=$n; fi
done
[ "$hits" -ge 2 ] || refuse 'no matching crash loop'
cd "$P"
umask 077
backup=$(mktemp -d "$S/clock-recovery.XXXXXXXX") || exit 2
pidof xnuhost ikernel >/dev/null 2>&1 && refuse 'session started'
mv "$C" "$backup/$C"
echo "ambient clock: saved $C in $backup after $hits matching crashes"
"#;

/// adb's copy before root checks and places it.
const PUSH: &str = "/data/local/tmp/oneios-ikernel-push";
/// The cgroup of every process a boot or a run starts.
pub const CGROUP: &str = "/sys/fs/cgroup/oneios_ikernel";
/// The staged runtime's Android oneios-tool, for the download on the phone.
const PHONE_TOOL: &str = "/data/local/tmp/oneios/runtime/bin/oneios-tool";
/// iDroid's firmware (app/src/dev/idroid/panel/Device.java, PHONE; tools/fwprep/install.go, `firmwares`).
pub const IPSW_URL: &str = "https://updates.cdn-apple.com/2026FallFCS/c88fcdd7-5c0b-4f57-81f3-42fc081327fc/iPhone14,7_27.2.1_24B156_Restore.ipsw";
pub const IPSW_DEVICE: &str = "iPhone14,7";
/// The IPSW members `fwprep install` reads, by the names it opens them under.
pub const IPSW_MEMBERS: [&str; 3] =
    ["Firmware/all_flash/DeviceTree.d27ap.im4p", "141-09773-235.dmg.aea", "141-10327-223.dmg.aea"];
/// The default models: the Galaxy S24 Ultra (SM-S928B, SM-S928U, ...).
const DEFAULT_MODELS: &str = "SM-S928";

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum CameraLenses {
    /// Use the installed HAL inventory. Older S24 Ultra runtimes can use the original measured profile.
    Auto,
    /// Require a complete, read-only enumeration from the staged camctl.
    Hal,
    /// Use the original SM-S928 lens map, without contacting the camera provider.
    S24,
}

#[derive(clap::Subcommand)]
pub enum Command {
    /// Quarantine the generated ambient ClockPoster cache after repeated missing-descriptor crashes (iOS stopped).
    RepairAmbientClock,
    /// Restore the install-time setup seed after first-boot migration left only its launch sentinel
    RepairSetupSeed {
        /// Allow a named Treble phone outside the default model list
        #[arg(long)]
        allow_treble: bool,
    },
    /// Park takeover Mesa and Reims caches for a cold boot, or restore them after return.
    ColdGpuCache {
        /// Put the original caches back and retain the test caches separately.
        #[arg(long)]
        restore: bool,
    },
    /// Park generated pair previews for saved iOS 27 Mercury wallpapers while iOS is stopped.
    ColdMercuryCache {
        /// Restore the original previews and preserve any regenerated caches separately.
        #[arg(long)]
        restore: bool,
    },
    /// Find specific app identifiers in the saved native Dock and Home Screen. Slots are one-based.
    Home {
        #[arg(required = true, value_name = "BUNDLE_ID")]
        bundles: Vec<String>,
    },
    /// Locate OneiOS.app and its saved Home icon. No install or registration changes.
    Companion {
        /// While stopped, verify the installed system app against a built guest kit and pin its icon
        #[arg(long, value_name = "GUEST_DIR", conflicts_with = "restore")]
        pin: Option<PathBuf>,
        /// While stopped, undo a pin if the affected layouts have not since changed
        #[arg(long, value_name = "BACKUP")]
        restore: Option<String>,
        /// Allow a named Treble phone outside the default model list
        #[arg(long)]
        allow_treble: bool,
    },
    /// Save and verify the installed V54 runtime and guest update files before changing a stopped root
    Backup {
        /// New private output directory
        #[arg(long)]
        out: PathBuf,
    },
    /// Save the three largest V54 firmware directories to a new private tar.zst, omitting guest Data
    FirmwareBackup {
        #[arg(long, required_unless_present = "local", conflicts_with = "local")]
        out: Option<PathBuf>,
        /// Produce the source tree digest on the stopped phone
        #[arg(long, hide = true)]
        local: Option<PathBuf>,
    },
    /// Move three V54 firmware directories to an already verified archive, or restore them.
    FirmwareOffload {
        #[arg(long)]
        archive: PathBuf,
        /// Restore the archived folders to the matching V54 slot instead of freeing space.
        #[arg(long, conflicts_with = "check")]
        restore: bool,
        /// Only compare the archive with the current firmware
        #[arg(long)]
        check: bool,
        #[arg(long, hide = true, requires = "local")]
        verified: Option<String>,
        #[arg(long, hide = true, requires = "verified")]
        local: Option<PathBuf>,
    },
    /// Select a verified, stopped V54 root and its disk. Retains the previous pair in the other slot.
    SelectV54 {
        #[arg(value_parser = prepare_v54::upgrade::build_arg)]
        build: String,
        #[arg(long, value_name = "STAGE")]
        local: Option<PathBuf>,
    },
    /// Download, verify and select native iOS 27.3 from 27.2.1 on the phone. Does not start iOS.
    UpdateV54 {
        /// Stopped native stage on this phone
        #[arg(long, value_name = "STAGE")]
        local: PathBuf,
        /// Only identify the installed build. No network or changes.
        #[arg(long)]
        check: bool,
    },
    /// Report the installation iOS 27.3 replaced, or delete it. Needs iOS 27.3 installed, whole and stopped.
    OldV54 {
        /// Stopped native stage on this phone
        #[arg(long, value_name = "STAGE")]
        local: PathBuf,
        /// Delete the old system, its disk and its copy of the iOS data. There is no way back to it
        #[arg(long)]
        remove: bool,
    },
    /// Stage an independent iPhone18,2 root and disk. Does not select the new root or start iOS.
    UpgradeV54 {
        /// On the host, the verified AEA archives and DeviceTree from image fetch
        #[arg(long, required_unless_present = "local", conflicts_with = "local")]
        firmware: Option<PathBuf>,
        /// Trusted IPSW profile. Defaults to the named file under profiles/ from image fetch.
        #[arg(long, conflicts_with = "local")]
        profile: Option<PathBuf>,
        #[arg(long, hide = true, requires = "local", value_parser = prepare_v54::upgrade::build_arg)]
        build: Option<String>,
        /// Prepare an already staged private slot on this phone
        #[arg(long, value_name = "STAGE")]
        local: Option<PathBuf>,
    },
    /// Reclaim a verified duplicate SystemOS archive from a published V54 slot, even while iOS runs.
    CleanV54 {
        /// Host input directory retaining the original encrypted archive and fetch receipt
        #[arg(long)]
        firmware: PathBuf,
        /// Trusted IPSW profile, defaulting to the file named in the fetch receipt
        #[arg(long)]
        profile: Option<PathBuf>,
        /// Verify both copies and report reclaimable bytes without removing anything
        #[arg(long)]
        check: bool,
    },
    /// Show or change native iOS storage capacity. Shared disk space, no resizing or deleting files.
    Storage {
        /// Total iOS capacity in GiB, including the installed guest. Change while iOS is stopped.
        #[arg(long, conflicts_with = "auto")]
        gib: Option<std::num::NonZeroU64>,
        /// Use all available space above One UI's 2 GiB reserve (default)
        #[arg(long)]
        auto: bool,
        /// Emit a single JSON object with byte counts
        #[arg(long)]
        json: bool,
        /// Use the phone's local stage instead of adb
        #[arg(long, value_name = "STAGE")]
        local: Option<PathBuf>,
    },
    /// Push `oneios-tool build ikernel`'s output (bin/, guest/, gpu/) to /data/local/tmp/oneios/ikernel, checked
    Stage {
        /// The build's output folder
        #[arg(default_value = "out/ikernel")]
        dir: PathBuf,
        /// Allow staging on any Project Treble / GSI Android device (bypassing the default SM-S928 model guard)
        #[arg(long)]
        allow_treble: bool,
    },
    /// Prepare the native takeover root from an installed iPhone18,2 image or directly from a 24C69 firmware directory
    PrepareV54 {
        /// Only check the existing root or prerequisites. No writes, downloads or guest execution.
        #[arg(long)]
        check: bool,
        /// Repair a missing launchd, missing sbin directory or damaged OS cryptex in the default 24B156 root.
        #[arg(long, conflicts_with = "check")]
        repair: bool,
        /// Work on this machine's OneiOS stage directly instead of using adb (used by the phone switch)
        #[arg(long, value_name = "STAGE")]
        local: Option<PathBuf>,
        /// Local directory containing V54 firmware files (AEA archives, decrypted .dmg, or plain .img + DeviceTree)
        /// for fresh first-time root preparation without a hosted image/manifest.json
        #[arg(long, value_name = "DIR", conflicts_with = "repair")]
        firmware: Option<PathBuf>,
        /// Target iPhone18,2 Apple build identifier (defaults to 24C69 with --firmware; supports 24C69 and 24B156)
        #[arg(long, value_name = "BUILD", conflicts_with = "repair", value_parser = prepare_v54::upgrade::build_arg)]
        build: Option<String>,
        /// Allow preparing on any Project Treble / GSI Android device (bypassing the default SM-S928 model guard)
        #[arg(long)]
        allow_treble: bool,
    },
    /// Make the standalone iPhone14,7 root: download iDroid's IPSW members there and run fwprep install (detached; follow
    /// it with `phone ikernel log --file prepare --follow`)
    PrepareRoot {
        /// An https URL of the IPSW (default: iPhone14,7 iOS 27.2.1 24B156, iDroid's), or the path of a whole IPSW
        /// already on the phone (read in place with fwprep's -local-ipsw)
        #[arg(long, value_name = "URL|PHONE_PATH")]
        ipsw: Option<String>,
        /// Run fwprep's ikernel steps with the Rust port instead of the C++ reference
        #[arg(long)]
        rust: bool,
        /// Least free space on /data before it starts, in GB (the members are 10.8 GB, the root about 24 GB)
        #[arg(long, default_value_t = 40)]
        min_free_gb: u64,
        /// Make the root again when one is there
        #[arg(long)]
        force: bool,
    },
    /// Run one guest program under ikernel and print its output (iDroid's scripts/run.sh)
    Run {
        #[command(flatten)]
        opts: RunOpts,
        /// Seconds before the run is ended
        #[arg(long, default_value_t = 120)]
        timeout: u64,
        /// The program in the iOS root, then its arguments
        #[arg(required = true, num_args = 1.., allow_hyphen_values = true, trailing_var_arg = true)]
        program: Vec<String>,
    },
    /// Boot iOS's launchd in the background (iDroid's scripts/boot.sh); headless, One UI's display stays on
    Boot {
        #[command(flatten)]
        opts: RunOpts,
        /// Start the staged gpu-host first and give ikernel --gpu on its socket (scripts/boot-gpu.sh's options)
        #[arg(long)]
        gpu: bool,
        /// Further ikernel options, as they are (e.g. --only SpringBoard)
        #[arg(last = true)]
        extra: Vec<String>,
    },
    /// End the boot or a run: every process of the cgroup /sys/fs/cgroup/oneios_ikernel
    Stop,
    /// What is staged, whether the root is made, what runs, and the native GPU cache footprint
    Status,
    /// Run PROGRAM with ikernel-ref, then with the Rust ikernel, and compare their logs (one-to-one port check)
    Diff {
        /// ikernel's log classes for both runs
        #[arg(long, value_name = "CLASSES", default_value = "trap,missing")]
        log: String,
        /// Seconds before each run is ended
        #[arg(long, default_value_t = 120)]
        timeout: u64,
        /// Compare the text as it is (by default hexadecimal addresses of 5 digits or more read as 0x#)
        #[arg(long)]
        raw: bool,
        /// Keep both logs here (default: out/ikernel-diff/TIME)
        #[arg(long)]
        out: Option<PathBuf>,
        /// The program in the iOS root, then its arguments
        #[arg(required = true, num_args = 1.., allow_hyphen_values = true, trailing_var_arg = true)]
        program: Vec<String>,
    },
    /// The boot's log (or --file run, run-ref, prepare): print, filter, follow
    Log {
        /// boot (default), run, run-ref or prepare
        #[arg(long, default_value = "boot")]
        file: String,
        /// Keep reading as it grows; Ctrl-C ends it
        #[arg(long, short = 'f')]
        follow: bool,
        /// Only the last N lines
        #[arg(long)]
        tail: Option<u64>,
        /// Print only lines matching REGEX (repeatable)
        #[arg(long)]
        grep: Vec<String>,
        /// Also write every line read to PATH
        #[arg(long)]
        save: Option<String>,
    },
    /// Show the four saved Ultra Island display settings and installed dylib SHA-256 while iOS is stopped
    Island,
    /// Atomically update staged runtime binaries/libs (updating runtime.sha256 + runtime.ids so status stays ready 1)
    /// and/or ikernel-root files (registry.bin, reims-graphics.bundle) while iOS is stopped
    Update {
        /// Replace staged runtime/bin/ikernel-gpuhost with PATH
        #[arg(long)]
        gpuhost: Option<PathBuf>,
        /// Replace staged runtime/bin/ikernel with PATH
        #[arg(long)]
        ikernel: Option<PathBuf>,
        /// Replace staged runtime/bin/xnuhost with PATH
        #[arg(long)]
        xnuhost: Option<PathBuf>,
        /// Replace any staged runtime/<REL> with PATH (format: REL=LOCAL_PATH, repeatable)
        #[arg(long = "runtime-file", value_name = "REL=PATH")]
        runtime_files: Vec<String>,
        /// Replace /data/local/tmp/oneios/ikernel-root/System/Library/Caches/idroid/registry.bin with PATH
        #[arg(long)]
        registry: Option<PathBuf>,
        /// Replace /data/local/tmp/oneios/ikernel-root/System/Library/Extensions/reims-graphics.bundle/reims-graphics with PATH
        #[arg(long)]
        bundle: Option<PathBuf>,
        /// Replace the installed Ultra Island dylib in a stopped 24B156 root without changing settings or launchd
        #[arg(long, value_name = "PATH")]
        ultra_island: Option<PathBuf>,
    },
    /// Live takeover-session GPU/display diagnostic: signal ikernel-gpuhost (SIGUSR1, plus SIGUSR2 with --stacks) and
    /// summarize scanout, framebuffer swaps, surfaces, clients, and delivery latency from xnuhost.log
    Diag {
        /// Also send SIGUSR2 to ikernel-gpuhost to dump all thread stacks
        #[arg(long)]
        stacks: bool,
        /// Save the full xnuhost.log snapshot to PATH
        #[arg(long)]
        save: Option<PathBuf>,
    },
    /// Check Mach clocks, wake deadlines and local TimeSync on a stopped takeover root
    Clockcheck {
        /// Output directory of build ikernel guest --guest-parts tests
        #[arg(long, default_value = "out/ikernel")]
        from: PathBuf,
    },
    /// Check disk-backed audio reads, writes and completion waits on a stopped takeover root
    Aiocheck {
        /// Output directory of build ikernel guest --guest-parts tests
        #[arg(long, default_value = "out/ikernel")]
        from: PathBuf,
    },
    /// Check named semaphore counts and Mach send-right lifetimes on a stopped takeover root
    Ipccheck {
        /// Output directory of build ikernel guest --guest-parts tests
        #[arg(long, default_value = "out/ikernel")]
        from: PathBuf,
    },
    /// Exercise VM, Mach, UDP, kqueues, workgroups, dispatch_once and process exit on a stopped root
    Backportcheck {
        /// Output directory of build ikernel guest --guest-parts tests
        #[arg(long, default_value = "out/ikernel")]
        from: PathBuf,
    },
    /// Compare Android and native iOS loopback TCP on a stopped takeover root
    Netbench {
        /// Output directory of build ikernel guest --guest-parts netbench
        #[arg(long, default_value = "out/ikernel")]
        from: PathBuf,
    },
    /// Rapid launch and Home gestures or Control Center open and close swipes.
    Transitions(transitions::Options),
    /// Check actual app and Control Center visibility in a pulled guest log (offline).
    TransitionEvidence { path: PathBuf },
    /// Drive a true high-rate (default 120 Hz) continuous touch-drag benchmark on a live ikernel session with zero
    /// phone-side usleep forks, and report scanout FPS, delivery latency, KGSL clock, and temperatures
    Bench {
        /// Permit a named Treble phone outside the Samsung model list. Still requires a live iKernel session.
        #[arg(long)]
        allow_treble: bool,
        /// Duration of the continuous oscillating drag in seconds (default 6)
        #[arg(long, default_value_t = 6)]
        seconds: u64,
        /// Touch input rate in Hz (default 120)
        #[arg(long, default_value_t = 120)]
        hz: u32,
        /// Horizontal distance per move in raw touch units, clipped at each reversal
        #[arg(long, default_value_t = 36, value_parser = clap::value_parser!(i32).range(1..=2900))]
        step: i32,
        /// Save the full xnuhost.log snapshot to PATH
        #[arg(long)]
        save: Option<PathBuf>,
        /// Perform a bottom-edge unlock swipe before starting the oscillating drag
        #[arg(long)]
        unlock: bool,
    },
    /// Sync all hosted OneiOS iPhone18,2 (V54AP, 24B156) patches to the phone's staged ikernel-root:
    /// rebuilds V54AP registry.bin (exclaves stripped, sRGB gamut, 256-byte linear display pipe, IOMFBNumLayers dict),
    /// writes identity, merges hosted preferences and launchd jobs (restores duetexpertd on demand and CommCenter with native-cellular=1),
    /// patches V54/AVCaptureSession.plist and com.apple.camera.plist, optionally stages
    /// iDroidAudio.driver and ISP.mediacapture, and patches 24B156 preferredScale to @3x
    SyncV54 {
        /// Optional local DeviceTree.v54ap.im4p path (default: reads ikernel-root/System/Library/Caches/idroid/DeviceTree)
        #[arg(long)]
        devicetree: Option<PathBuf>,
        /// Optional local directory containing iDroidAudio.driver (iDroidAudio + Info.plist) to stage into
        /// ikernel-root/Library/Audio/Plug-Ins/HAL/iDroidAudio.driver/
        #[arg(long)]
        audio_driver: Option<PathBuf>,
        /// Optional local ISP.mediacapture binary to stage into
        /// ikernel-root/System/Library/MediaCapture/ISP.mediacapture
        #[arg(long)]
        camera_provider: Option<PathBuf>,
        /// Only refresh the V54 camera profile and provider on a previously prepared root.
        #[arg(long, requires="camera_provider", conflicts_with_all=["devicetree","audio_driver","gpsd","dns","ultra_island","oneios_app"])]
        camera_only: bool,
        /// Source for the V54 lens map. No sensor is opened for capture.
        #[arg(long, value_enum, default_value_t = CameraLenses::Auto)]
        camera_lenses: CameraLenses,
        /// Optional local ikernel-gpsd binary to stage into ikernel-root/usr/libexec/ikernel-gpsd
        #[arg(long)]
        gpsd: Option<PathBuf>,
        /// Stage the signed UDP-only idroid-dns helper and move DNS-SD back to stock mDNSResponder
        #[arg(long, value_name = "FILE")]
        dns: Option<PathBuf>,
        /// Stage an arm64e Ultra Island dylib for SpringBoard on supported Galaxy Ultras (24B156 only).
        #[arg(long)]
        ultra_island: Option<PathBuf>,
        /// Optional local OneiOS.app bundle directory (e.g. out/ikernel/guest/Applications/OneiOS.app)
        /// to stage into ikernel-root/Applications/OneiOS.app and add to the saved Home Screen layout
        #[arg(long)]
        oneios_app: Option<PathBuf>,
    },
}

#[derive(clap::Args, Clone, Debug, Default)]
pub struct RunOpts {
    /// The C++ reference (bin/ikernel-ref) instead of the Rust port (bin/ikernel)
    #[arg(long = "ref")]
    pub reference: bool,
    /// ikernel's log classes (--log), e.g. trap,missing
    #[arg(long, value_name = "CLASSES")]
    pub log: Option<String>,
}

/// The log files of `phone ikernel log --file` (also `phone log --file ikernel...`: oneios-common's logs table).
pub fn log_name(file: &str) -> Result<&'static str> {
    Ok(match file {
        "boot" | "ikernel" => "ikernel",
        "run" | "ikernel-run" => "ikernel-run",
        "run-ref" | "ikernel-run-ref" => "ikernel-run-ref",
        "prepare" | "ikernel-prepare" => "ikernel-prepare",
        other => bail!("--file {other}: boot, run, run-ref or prepare"),
    })
}

/// Which ikernel: the Rust port's file name or the reference's.
fn flavor(reference: bool) -> &'static str {
    if reference {
        "ikernel-ref"
    } else {
        "ikernel"
    }
}

/// A word for a root shell, put there single-quoted: letters, digits and `._+-/,=:@` (an ikernel option, a guest
/// path or argument). Nothing a shell reads as syntax, no quote, no space.
pub fn word(text: &str, what: &str) -> Result<String> {
    let ok = !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-/,=:@".contains(&b));
    if !ok {
        bail!("{what} \"{text}\" has characters this tool does not put into a root shell (letters, digits and ._+-/,=:@ only)");
    }
    Ok(format!("'{text}'"))
}

/// A guest program: an absolute path in the iOS root.
fn program_word(text: &str) -> Result<String> {
    if !text.starts_with('/') || text.split('/').any(|part| part == "..") {
        bail!("the program \"{text}\" is not an absolute path in the iOS root (e.g. /usr/local/bin/hello)");
    }
    word(text, "the program")
}

/// The ikernel options common to a run and a boot.
fn ikernel_args(opts: &RunOpts) -> Result<String> {
    let mut args = String::new();
    if let Some(log) = &opts.log {
        args += &format!(" --log {}", word(log, "--log")?);
    }
    Ok(args)
}

/// The phone, named and checked: a serial given (never "the only one attached"), not denied, adb ready, root, the
/// model one of ONEIOS_IKERNEL_MODELS (prefixes; default SM-S928; `*` matches any non-empty model).
pub fn connect(serial: Option<&str>) -> Result<Adb> {
    connect_with_treble(serial, false)
}

/// Like [`connect`], optionally bypassing the default `SM-S928` model guard when `allow_treble` is true
/// (used by `phone gsi` and `phone ikernel --allow-treble`). Serial selection, `ONEIOS_ADB_DENY`, adb
/// connectivity, and root are still enforced.
pub fn connect_with_treble(serial: Option<&str>, allow_treble: bool) -> Result<Adb> {
    let wanted = serial
        .map(str::to_string)
        .or_else(|| std::env::var("ANDROID_SERIAL").ok().filter(|s| !s.trim().is_empty()))
        .ok_or_else(|| {
            anyhow!("phone ikernel needs the phone named: --serial SERIAL or ANDROID_SERIAL (adb devices -l lists them); it never picks one by itself")
        })?;
    let denied = std::env::var("ONEIOS_ADB_DENY").unwrap_or_default();
    if denied.split([',', ' ']).any(|d| !d.is_empty() && d == wanted) {
        bail!("{wanted} is in ONEIOS_ADB_DENY: never a target of these commands");
    }
    let adb = Adb::connect(Some(&wanted))?;
    adb.need_root()?;
    let model = adb.shell("getprop ro.product.model")?.out.trim().to_string();
    let models = std::env::var("ONEIOS_IKERNEL_MODELS").ok().filter(|m| !m.trim().is_empty());
    let models = models.as_deref().unwrap_or(DEFAULT_MODELS);
    check_model_or_treble(&wanted, &model, models, allow_treble)?;
    Ok(adb)
}

/// Check whether `model` is permitted by `models` (`ONEIOS_IKERNEL_MODELS`, default `SM-S928`, or `*`
/// for any non-empty model) or an explicit `allow_treble` opt-in for Project Treble / GSI devices.
pub fn check_model_or_treble(serial: &str, model: &str, models: &str, allow_treble: bool) -> Result<()> {
    if model.trim().is_empty() {
        bail!("{serial} returned an empty ro.product.model: nothing was done");
    }
    if allow_treble || model_allowed(model, models) {
        return Ok(());
    }
    bail!(
        "{serial} says it is \"{model}\", not one of {models} (use --allow-treble or ONEIOS_IKERNEL_MODELS=* for Project Treble / GSI devices): nothing was done"
    );
}

pub fn model_allowed(model: &str, models: &str) -> bool {
    !model.is_empty() && models.split([',', ' ']).any(|m| !m.is_empty() && (m == "*" || model.starts_with(m)))
}

// ---------------------------------------------------------------- stage

/// What `stage` pushes: the build's output folder's files below bin/, guest/ and gpu/, with their sizes and SHA-256.
#[derive(Debug)]
pub struct StageFile {
    pub rel: String,
    pub size: u64,
    pub sha256: String,
    pub exec: bool,
}

/// The files of `dir` that go to the phone. `bin/` must hold at least one ikernel.
pub fn stage_files(dir: &Path) -> Result<Vec<StageFile>> {
    fn walk(top: &Path, rel: &str, out: &mut Vec<String>) -> Result<()> {
        let here = if rel.is_empty() { top.to_path_buf() } else { top.join(rel) };
        for entry in fs::read_dir(&here).with_context(|| here.display().to_string())? {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|n| anyhow!("{}: the name {n:?} is not UTF-8", here.display()))?;
            let path = if rel.is_empty() { name } else { format!("{rel}/{name}") };
            let kind = entry.file_type()?;
            if kind.is_dir() {
                walk(top, &path, out)?;
            } else if kind.is_file() {
                out.push(path);
            }
        }
        Ok(())
    }
    let mut rels = Vec::new();
    for top in ["bin", "guest", "gpu"] {
        if dir.join(top).is_dir() {
            walk(dir, top, &mut rels)?;
        }
    }
    rels.sort();
    if !rels.iter().any(|r| r == "bin/ikernel" || r == "bin/ikernel-ref") {
        bail!(
            "{} has no bin/ikernel or bin/ikernel-ref: build them first (oneios-tool build ikernel --out {})",
            dir.display(),
            dir.display()
        );
    }
    let mut files = Vec::new();
    for rel in rels {
        crate::adb::plain(&rel, "a staged file's name")?;
        let bytes = fs::read(dir.join(&rel)).with_context(|| rel.clone())?;
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.join(&rel))?.permissions().mode();
        let exec = rel.starts_with("bin/") || rel.starts_with("gpu/bin/") || mode & 0o111 != 0;
        files.push(StageFile { rel, size: bytes.len() as u64, sha256: hex(&Sha256::digest(&bytes)), exec });
    }
    Ok(files)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Root's script for `stage`: each pushed file checked (size, SHA-256) and moved into place whole; the list kept
/// as ikernel/stage.sha256. A file that does not match stops it before anything of it is placed.
pub fn stage_script(files: &[StageFile]) -> String {
    let mut s = format!("set -e\nI={IK_DIR}; P={PUSH}\n");
    s += "mkdir -p \"$I\"\n";
    for f in files {
        s += &format!(
            "[ \"$(stat -c %s \"$P/{rel}\")\" = {size} ] && [ \"$(sha256sum < \"$P/{rel}\" | cut -d' ' -f1)\" = {sha} ] || {{ echo \"@@BAD {rel}: not the file sent\"; exit 3; }}\n",
            rel = f.rel,
            size = f.size,
            sha = f.sha256
        );
    }
    for f in files {
        let mode = if f.exec { "0755" } else { "0644" };
        s += &format!(
            "mkdir -p \"$(dirname \"$I/{rel}\")\"; cp \"$P/{rel}\" \"$I/{rel}.new\"; chmod {mode} \"$I/{rel}.new\"; mv -f \"$I/{rel}.new\" \"$I/{rel}\"\n",
            rel = f.rel
        );
    }
    s += "{\n";
    for f in files {
        s += &format!("echo '{}  {}'\n", f.sha256, f.rel);
    }
    s += "} > \"$I/stage.sha256.new\"\n";
    s += "chmod 0600 \"$I/stage.sha256.new\" && cp \"$I/stage.sha256.new\" \"$I/runtime.sha256.new\" && chmod 0600 \"$I/runtime.sha256.new\" && mv -f \"$I/stage.sha256.new\" \"$I/stage.sha256\" && mv -f \"$I/runtime.sha256.new\" \"$I/runtime.sha256\"\n";
    s += &format!("rm -rf \"$P\"; echo \"@@STAGED {}\"\n", files.len());
    s
}

/// Temporary push staging folder for `stage_runtime_for_gsi`.
const GSI_RUNTIME_PUSH: &str = "/data/local/tmp/oneios-gsi-runtime-push";

/// Collect every regular file under a built OneiOS runtime directory (such as `out/runtime`)
/// for Treble / GSI staging into `/data/local/tmp/oneios/runtime`. Requires `bin/xnuhost` and
/// `bin/ikernel`, refuses symlinks, and honors executable modes from `runtime.json` when present.
pub fn gsi_runtime_files(dir: &Path) -> Result<Vec<StageFile>> {
    use std::collections::HashMap;
    use std::os::unix::fs::PermissionsExt;

    let meta = dir.symlink_metadata().with_context(|| dir.display().to_string())?;
    if !meta.is_dir() {
        bail!("{} is not a runtime directory", dir.display());
    }
    let mut manifest_exec: HashMap<String, bool> = HashMap::new();
    let manifest_path = dir.join("runtime.json");
    if manifest_path.is_file() {
        if let Ok(raw) = fs::read(&manifest_path) {
            if let Ok(j) = serde_json::from_slice::<serde_json::Value>(&raw) {
                if let Some(entries) = j.get("files").and_then(|v| v.as_array()) {
                    for entry in entries {
                        if let (Some(path), Some(mode)) =
                            (entry.get("path").and_then(|v| v.as_str()), entry.get("mode").and_then(|v| v.as_str()))
                        {
                            let is_exec = u32::from_str_radix(mode.trim_start_matches('0'), 8)
                                .map(|m| m & 0o111 != 0)
                                .unwrap_or(false);
                            manifest_exec.insert(path.to_owned(), is_exec);
                        }
                    }
                }
            }
        }
    }

    fn walk(top: &Path, rel: &str, out: &mut Vec<String>) -> Result<()> {
        let here = if rel.is_empty() { top.to_path_buf() } else { top.join(rel) };
        for entry in fs::read_dir(&here).with_context(|| here.display().to_string())? {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|n| anyhow!("{}: the name {n:?} is not UTF-8", here.display()))?;
            let path = if rel.is_empty() { name } else { format!("{rel}/{name}") };
            let kind = entry.file_type()?;
            if kind.is_symlink() {
                bail!("refusing symlink in GSI runtime directory: {path}");
            }
            if kind.is_dir() {
                walk(top, &path, out)?;
            } else if kind.is_file() {
                out.push(path);
            }
        }
        Ok(())
    }

    let mut rels = Vec::new();
    walk(dir, "", &mut rels)?;
    rels.sort();
    for required in ["bin/xnuhost", "bin/ikernel"] {
        if !rels.iter().any(|r| r == required) {
            bail!(
                "{} is missing {required}: build the OneiOS runtime with iKernel first (oneios-tool build runtime)",
                dir.display()
            );
        }
    }
    let mut files = Vec::with_capacity(rels.len());
    for rel in rels {
        crate::adb::plain(&rel, "a GSI runtime file's name")?;
        let full = dir.join(&rel);
        let (size, sha256) = oneios_common::sha256_file(&full)?;
        let mode = fs::metadata(&full)?.permissions().mode();
        let exec = manifest_exec.get(&rel).copied().unwrap_or_else(|| {
            rel.starts_with("bin/")
                || rel.ends_with(".so")
                || rel.contains(".so.")
                || rel.ends_with("/reims-graphics")
                || mode & 0o111 != 0
        });
        files.push(StageFile { rel, size, sha256, exec });
    }
    Ok(files)
}

/// Root shell script for staging a standalone OneiOS iKernel runtime into
/// `/data/local/tmp/oneios/runtime` without requiring `oneios_root.sh`. Verifies every file by
/// size and SHA-256 before swapping `runtime.new` into `runtime` and atomically writes both
/// `runtime.sha256` and `runtime.ids` (mode 0600).
pub fn gsi_runtime_stage_script(files: &[StageFile]) -> String {
    let stage = crate::adb::STAGE;
    let mut s = format!("set -e\nS={stage}; R=\"$S/runtime\"; P={GSI_RUNTIME_PUSH}\n");
    s += "mkdir -p \"$S\"\n";
    for f in files {
        s += &format!(
            "[ \"$(stat -c %s \"$P/{rel}\")\" = {size} ] && [ \"$(sha256sum < \"$P/{rel}\" | cut -d' ' -f1)\" = {sha} ] || {{ echo \"@@BAD {rel}: not the file sent\"; exit 3; }}\n",
            rel = f.rel,
            size = f.size,
            sha = f.sha256
        );
    }
    s += "rm -rf \"$R.new\" \"$R.prev\" && mkdir -p \"$R.new\"\n";
    for f in files {
        let mode = if f.exec { "0755" } else { "0644" };
        s += &format!(
            "mkdir -p \"$(dirname \"$R.new/{rel}\")\" && cp \"$P/{rel}\" \"$R.new/{rel}\" && chmod {mode} \"$R.new/{rel}\"\n",
            rel = f.rel
        );
    }
    s += "{\n";
    for f in files {
        s += &format!("echo '{}  {}'\n", f.sha256, f.rel);
    }
    s += "} > \"$S/runtime.sha256.new\"\n";
    s += "{\n";
    for f in files {
        s += &format!("echo \"$(stat -c '%d:%i:%s:%Y' \"$R.new/{rel}\") {rel}\"\n", rel = f.rel);
    }
    s += "} > \"$S/runtime.ids.new\"\n";
    s += "chmod 0600 \"$S/runtime.sha256.new\" \"$S/runtime.ids.new\"\n";
    s += "if [ -d \"$R\" ]; then mv \"$R\" \"$R.prev\"; fi\n";
    s += "mv \"$R.new\" \"$R\"\n";
    s += "mv -f \"$S/runtime.sha256.new\" \"$S/runtime.sha256\" && mv -f \"$S/runtime.ids.new\" \"$S/runtime.ids\"\n";
    s += &format!("rm -rf \"$R.prev\" \"$P\"; echo \"@@STAGED {}\"\n", files.len());
    s
}

/// Stage a OneiOS runtime directory (`bin/xnuhost`, `bin/ikernel`, `bin/oneios-tool`, guest kits,
/// libraries, profiles) onto any rooted Project Treble / GSI Android device at
/// `/data/local/tmp/oneios/runtime`, writing verified `runtime.sha256` and `runtime.ids` alongside
/// it with zero `oneios_root.sh` or `SM-S928` model restriction.
pub fn stage_runtime_for_gsi(adb: &Adb, runtime_dir: &Path) -> Result<()> {
    let files = gsi_runtime_files(runtime_dir)?;
    adb.need_root()?;
    adb.refuse_in_session()?;
    refuse_running(adb)?;
    let r = adb.shell(&format!("rm -rf {GSI_RUNTIME_PUSH}"))?;
    if !r.ok() {
        bail!("cannot clear {GSI_RUNTIME_PUSH} on the phone: {}", last_lines(&format!("{}{}", r.out, r.err), 2));
    }
    let dir_str = runtime_dir.display().to_string();
    adb.push(dir_str.trim_end_matches('/'), GSI_RUNTIME_PUSH)?;
    let out = adb.root_ok(&gsi_runtime_stage_script(&files), "staging GSI iKernel runtime")?;
    for line in out.lines() {
        println!("{line}");
    }
    println!("staged {} runtime files in {}/runtime (runtime.sha256 written)", files.len(), crate::adb::STAGE);
    Ok(())
}

/// Prepare a fresh first-time iOS 27.3 (`24C69`, iPhone18,2 / V54AP) iKernel root + sibling APFS
/// metadata disk (`disks/disk0s1`) on any rooted Project Treble / GSI Android device over ADB.
///
/// - When `firmware_dir` is `Some(dir)`: verifies and transfers the local 24C69 firmware files
///   (AEA archives, decrypted `.dmg`s, or plain `.img`s + DeviceTree) and builds `ikernel-root`
///   directly on the phone with zero hosted `image/manifest.json` or prior `24B156` root.
/// - When `firmware_dir` is `None`: uses an existing root or staged 24C69 image if present, or
///   downloads 24C69 directly on-device using the embedded profile.
pub fn prepare_24c69_root_for_gsi(adb: &Adb, firmware_dir: Option<&Path>, check: bool) -> Result<()> {
    adb.need_root()?;
    prepare_v54::remote_with_options(adb, firmware_dir, Some(oneios_fwprep::install::V54_24C69_BUILD), check, false)
}

/// On-device / local entrypoint for preparing a fresh first-time iOS 27.3 (`24C69`) iKernel root
/// inside `stage` (used by `phone gsi` local flows and host integration tests).
pub fn prepare_24c69_root_local_for_gsi(stage: &Path, firmware_dir: Option<&Path>, check: bool) -> Result<()> {
    prepare_v54::local_for_build(stage, firmware_dir, Some(oneios_fwprep::install::V54_24C69_BUILD), check, false)
}

pub fn stage(adb: &Adb, dir: &Path) -> Result<()> {
    let files = stage_files(dir)?;
    adb.refuse_in_session()?;
    refuse_running(adb)?;
    let r = adb.shell(&format!("rm -rf {PUSH} && mkdir -p {PUSH}"))?;
    if !r.ok() {
        bail!("cannot make {PUSH} on the phone: {}", last_lines(&format!("{}{}", r.out, r.err), 2));
    }
    for top in ["bin", "guest", "gpu"] {
        if dir.join(top).is_dir() {
            adb.push(&dir.join(top).display().to_string(), &format!("{PUSH}/"))?;
        }
    }
    let out = adb.root_ok(&stage_script(&files), "staging ikernel")?;
    for line in out.lines() {
        println!("{line}");
    }
    for f in &files {
        println!("{}  {} ({} bytes)", &f.sha256[..16], f.rel, f.size);
    }
    println!("staged {} files in {IK_DIR}", files.len());
    Ok(())
}

// ---------------------------------------------------------------- the cgroup

/// Root's shell lines that end every process of the cgroup (cgroup.kill; then SIGKILL to each pid it still
/// lists, up to 5 s) and remove it. Prints `@@ENDED N`.
pub fn stop_lines() -> String {
    let mut s = format!("CG={CGROUP}\n");
    s += "n=0\n";
    s += "if [ -d \"$CG\" ]; then\n";
    s += "  n=$(grep -c . \"$CG/cgroup.procs\" 2>/dev/null || true); [ -n \"$n\" ] || n=0\n";
    s += "  [ ! -e \"$CG/cgroup.kill\" ] || echo 1 > \"$CG/cgroup.kill\" 2>/dev/null || true\n";
    s += "  t=0; while [ -s \"$CG/cgroup.procs\" ] && [ $t -lt 50 ]; do\n";
    s += "    for p in $(cat \"$CG/cgroup.procs\" 2>/dev/null); do kill -9 \"$p\" 2>/dev/null || true; done\n";
    s += "    sleep 0.1; t=$((t + 1))\n";
    s += "  done\n";
    s += "  [ -s \"$CG/cgroup.procs\" ] && echo \"@@LEFT $(cat \"$CG/cgroup.procs\" | tr '\\n' ' ')\"\n";
    s += "  rmdir \"$CG\" 2>/dev/null || true\n";
    s += "fi\n";
    s += "echo \"@@ENDED $n\"\n";
    s
}

/// Root's shell lines that make the cgroup and turn its swap off where the kernel offers it (`@@SWAP off|none`).
fn cgroup_lines() -> String {
    let mut s = format!("CG={CGROUP}\n");
    s += "mkdir -p \"$CG\" || { echo \"@@REFUSED cannot make $CG\"; exit 3; }\n";
    s += "if [ -e \"$CG/memory.swap.max\" ] && echo 0 > \"$CG/memory.swap.max\" 2>/dev/null; then echo '@@SWAP off'; else echo '@@SWAP none'; fi\n";
    s
}

/// The command that starts PROGRAM inside the cgroup at OOM score 0: `sh -c` puts itself in, then execs it.
fn in_cgroup(command: &str) -> String {
    format!(
        "sh -c 'echo $$ > {CGROUP}/cgroup.procs || exit 125; echo 0 > /proc/self/oom_score_adj 2>/dev/null; exec {command}'"
    )
}

/// The lines that refuse when the cgroup has processes (a boot or a run is going).
fn busy_check() -> String {
    format!(
        "if [ -s {CGROUP}/cgroup.procs ]; then echo \"@@REFUSED ikernel is running ($(grep -c . {CGROUP}/cgroup.procs) processes): phone ikernel stop first\"; exit 3; fi\n"
    )
}

fn refuse_running(adb: &Adb) -> Result<()> {
    let r = adb.root(&busy_check())?;
    if !r.ok() {
        bail!("{}", refused(&r.out).unwrap_or_else(|| last_lines(&format!("{}{}", r.out, r.err), 3)));
    }
    Ok(())
}

fn refused(out: &str) -> Option<String> {
    out.lines().find_map(|l| l.strip_prefix("@@REFUSED ")).map(str::to_string)
}

/// The lines before a run or a boot: the ikernel and the root are there, the guest files into the root, and
/// fwprep's registry and Data steps (iDroid runs `fwprep data` before every run and boot; `registry -root` makes
/// it again only where an older fwprep made it).
fn prepare_lines(ik: &str) -> String {
    let mut s = format!("I={IK_DIR}; IK=$I/bin/{ik}\n");
    s += "[ -x \"$IK\" ] || { echo \"@@REFUSED no $IK: phone ikernel stage DIR first\"; exit 3; }\n";
    s += "[ -e \"$I/root/sbin/launchd\" ] || { echo \"@@REFUSED no iOS root in $I/root: phone ikernel prepare-root first\"; exit 3; }\n";
    s += "[ -x \"$I/bin/fwprep\" ] || { echo \"@@REFUSED no $I/bin/fwprep: stage a build that has it\"; exit 3; }\n";
    s += "mkdir -p \"$I/logs\"\n";
    s += "[ ! -d \"$I/guest\" ] || cp -R \"$I/guest/.\" \"$I/root/\" || { echo '@@REFUSED copying guest/ into the root failed'; exit 3; }\n";
    s += "\"$I/bin/fwprep\" registry -root \"$I/root\" >> \"$I/logs/fwprep.log\" 2>&1 || { echo '@@REFUSED fwprep registry failed (logs/fwprep.log)'; tail -n 5 \"$I/logs/fwprep.log\"; exit 3; }\n";
    s += "\"$I/bin/fwprep\" data -root \"$I/root\" -ikernel \"$IK\" >> \"$I/logs/fwprep.log\" 2>&1 || { echo '@@REFUSED fwprep data failed (logs/fwprep.log)'; tail -n 5 \"$I/logs/fwprep.log\"; exit 3; }\n";
    s
}

// ---------------------------------------------------------------- run

/// Root's script for one run: the cgroup, the preparation, the program under `timeout`, the cgroup's leftovers
/// ended, the log printed between @@LOG and @@STATUS.
pub fn run_script(opts: &RunOpts, program: &[String], timeout: u64, log_file: &str) -> Result<String> {
    let ik = flavor(opts.reference);
    let mut words = vec![program_word(&program[0])?];
    for arg in &program[1..] {
        words.push(word(arg, "an argument")?);
    }
    let args = ikernel_args(opts)?;
    let mut s = busy_check();
    s += &cgroup_lines();
    s += &prepare_lines(ik);
    s += &format!("L=$I/logs/{log_file}\n");
    s += "cd \"$I\"\n";
    let command = format!("\"$IK\" --root root --panel-port 0{args} {}", words.join(" "));
    // timeout ends ikernel itself; what it forked is the cgroup's and ends below
    s += &format!("timeout -s KILL {} {} > \"$L\" 2>&1 < /dev/null; st=$?\n", timeout.max(1), in_cgroup(&command));
    s += &stop_lines();
    s += "echo @@LOG; cat \"$L\"; echo \"@@STATUS $st\"\n";
    Ok(s)
}

/// What a run printed: its log and ikernel's exit status (137 when the timeout ended it).
#[derive(Debug)]
pub struct Ran {
    pub log: String,
    pub status: i32,
    pub swap: Option<String>,
}

pub fn parse_run(out: &str) -> Result<Ran> {
    if let Some(why) = refused(out) {
        bail!("{why}");
    }
    let swap = out.lines().find_map(|l| l.strip_prefix("@@SWAP ")).map(str::to_string);
    let (_, rest) = out.split_once("@@LOG\n").ok_or_else(|| anyhow!("the run gave no log: {}", last_lines(out, 4)))?;
    let at = rest.rfind("@@STATUS ").ok_or_else(|| anyhow!("the run gave no status"))?;
    let status = rest[at + 9..].trim().parse().map_err(|_| anyhow!("the run's status line: {}", &rest[at..]))?;
    Ok(Ran { log: rest[..at].to_string(), status, swap })
}

fn run_once(adb: &Adb, opts: &RunOpts, program: &[String], timeout: u64) -> Result<Ran> {
    let file = if opts.reference { "run-ref.log" } else { "run.log" };
    let r = adb.root(&run_script(opts, program, timeout, file)?)?;
    parse_run(&format!("{}{}", r.out, r.err))
}

pub fn run(adb: &Adb, opts: &RunOpts, program: &[String], timeout: u64) -> Result<i32> {
    adb.refuse_in_session()?;
    let ran = run_once(adb, opts, program, timeout)?;
    print!("{}", ran.log);
    let ik = flavor(opts.reference);
    match ran.status {
        0 => eprintln!("phone ikernel run: {ik} {} ended with status 0", program[0]),
        137 => eprintln!("phone ikernel run: {ik} {} was ended after {timeout} s (--timeout)", program[0]),
        st => eprintln!("phone ikernel run: {ik} {} ended with status {st}", program[0]),
    }
    Ok(ran.status)
}

// ---------------------------------------------------------------- boot, stop, status

/// The gpu-host socket and the guest options of iDroid's scripts/boot-gpu.sh (why each: that script).
const GPU_SOCKET: &str = "@oneios-ikernel-gpu";
const GPU_OPTIONS: &str = "--gpu-not cameracaptured --guest-env CA_DISABLE_PRECOMPILED_PIPELINES=1 --guest-env CA_DISABLE_COMPRESSED_CG_IMAGES=1 --guest-env RB_DISABLE_GPU=1 --guest-env CA_DISABLE_COMPUTE_BLUR=1 --guest-env CA_DISABLE_BACKDROP_COMPUTE=1";

/// Root's script for a boot: launchd under ikernel, detached, its log logs/boot.log (the last one kept as
/// boot.prev.log). With `gpu`, gpu-host first in the same cgroup, waited for (10 s) until it listens.
pub fn boot_script(opts: &RunOpts, gpu: bool, extra: &[String]) -> Result<String> {
    let ik = flavor(opts.reference);
    let mut args = ikernel_args(opts)?;
    for e in extra {
        args += &format!(" {}", word(e, "an ikernel option")?);
    }
    let mut s = busy_check();
    s += &cgroup_lines();
    s += &prepare_lines(ik);
    s += "cd \"$I\"\n";
    s += "[ ! -f logs/boot.log ] || mv -f logs/boot.log logs/boot.prev.log\n";
    let mut gpu_args = String::new();
    if gpu {
        s += "G=$I/gpu\n";
        s += "[ -x \"$G/bin/gpu-host\" ] || { echo '@@REFUSED no gpu/bin/gpu-host: stage a build with the GPU host (build ikernel gpu)'; exit 3; }\n";
        s += "mkdir -p \"$G/tmp\"; rm -f \"$G/host.log\"\n";
        let host = in_cgroup(&format!(
            "{BB} setsid env HOME=$G TMPDIR=$G/tmp $G/bin/gpu-host -v {GPU_SOCKET}",
            BB = crate::adb::BUSYBOX
        ));
        s += &format!("(cd \"$G\" && {host} > \"$G/host.log\" 2>&1 < /dev/null &)\n");
        s += "t=0; until grep -q 'listening on' \"$G/host.log\" 2>/dev/null || [ $t -ge 100 ]; do sleep 0.1; t=$((t + 1)); done\n";
        s += &format!("ikstop() {{\n{}}}\n", stop_lines());
        s += "grep -q 'listening on' \"$G/host.log\" 2>/dev/null || { echo '@@REFUSED gpu-host did not start (gpu/host.log):'; tail -n 5 \"$G/host.log\"; ikstop; exit 3; }\n";
        gpu_args = format!(" --gpu {GPU_SOCKET} {GPU_OPTIONS}");
    }
    let command = format!("{} setsid \"$IK\" --root root{gpu_args}{args} /sbin/launchd", crate::adb::BUSYBOX);
    s += &format!("({} > logs/boot.log 2>&1 < /dev/null &)\n", in_cgroup(&command));
    s += "sleep 1\n";
    s += &format!("echo \"@@BOOTED {ik} $(grep -c . {CGROUP}/cgroup.procs 2>/dev/null || echo 0)\"\n");
    s += "head -n 5 logs/boot.log 2>/dev/null\n";
    Ok(s)
}

pub fn boot(adb: &Adb, opts: &RunOpts, gpu: bool, extra: &[String]) -> Result<()> {
    adb.refuse_in_session()?;
    let r = adb.root(&boot_script(opts, gpu, extra)?)?;
    let out = format!("{}{}", r.out, r.err);
    if let Some(why) = refused(&out) {
        bail!("{why}{}", tail_after(&out, "@@REFUSED"));
    }
    if !r.ok() {
        bail!("the boot failed on the phone (status {}): {}", r.status, last_lines(&out, 5));
    }
    for line in out.lines() {
        if let Some(rest) = line.strip_prefix("@@BOOTED ") {
            let mut w = rest.split_whitespace();
            let ik = w.next().unwrap_or("ikernel");
            let n = w.next().unwrap_or("0");
            println!("{ik} booting /sbin/launchd: {n} processes in {CGROUP} one second in");
        } else if let Some(swap) = line.strip_prefix("@@SWAP ") {
            println!("swap for the cgroup: {swap}");
        } else {
            println!("{line}");
        }
    }
    println!("log: oneios-tool phone ikernel log --follow   end: oneios-tool phone ikernel stop");
    Ok(())
}

fn tail_after(out: &str, marker: &str) -> String {
    let lines: Vec<&str> = out.lines().skip_while(|l| !l.starts_with(marker)).skip(1).collect();
    if lines.is_empty() {
        String::new()
    } else {
        format!(": {}", lines.join(" | "))
    }
}

pub fn stop(adb: &Adb) -> Result<()> {
    let out = adb.root_ok(&stop_lines(), "ending ikernel")?;
    let n = out.lines().find_map(|l| l.strip_prefix("@@ENDED ")).unwrap_or("0").trim().to_string();
    if let Some(left) = out.lines().find_map(|l| l.strip_prefix("@@LEFT ")) {
        bail!("{n} processes were in {CGROUP}; still there after 5 s: {left}");
    }
    println!("ikernel stopped: {n} processes ended");
    Ok(())
}

// Summarize locally. No Wi-Fi names, IP addresses, request bodies, account details or
// free-form service errors may cross adb. A service log can outlive a takeover.
const TAKEOVER_DIAGNOSTICS: &str = r#"
if [ "$live" = 1 ]; then
    uplink="$S/data/ikernel-scratch/uplink.state"
    if [ ! -f "$uplink" ]; then uplink="/proc/$p/root/data/data/ikernel-scratch/uplink.state"; fi
    if [ -f "$uplink" ] && [ ! -L "$uplink" ]; then
        awk -F= '
            $1=="primary" {pri=$2}
            $1=="wifi_ifname" {wifi=$2}
            $1=="cell_ifname" {cell=$2}
            $1=="wifi_ip" && $2!="" && $2!="0.0.0.0" {ip=1}
            $1=="wifi_gateway" && $2!="" && $2!="0.0.0.0" {gw=1}
            $1~/^dns[0-9]+$/ && $2!="" {dns++}
            END {printf "@@UPLINK primary=%s wifi-ip=%s wifi-gateway=%s dns-servers=%d\n",
                (pri=="" ? "none" : pri==wifi ? "wifi" : pri==cell ? "cellular" : "other"),
                (ip ? "yes" : "no"), (gw ? "yes" : "no"), dns+0}' "$uplink"
    else
        echo '@@UPLINK state unavailable'
    fi
fi
service_log="$S/ikernel-root/private/var/tmp/oneios-sapd.log"
if [ -f "$service_log" ] && [ ! -L "$service_log" ]; then
    scope=saved
    if [ "$live" = 1 ] && [ "$service_log" -nt "$S/session/xnuhost.pid" ]; then scope=live; fi
    tail -c 65536 "$service_log" 2>/dev/null | awk -v scope="$scope" '
        function fault(line) {
            line=tolower(line)
            if (line~/dns|name resolution|resolve|lookup|getaddrinfo|name or service|nodename nor servname/) {dns++; return "dns"}
            if (line~/warm-up did not complete/) return "warmup"
            if (line~/certificate|tls|ssl/) return "tls"
            if (line~/connect|network|timed out|timeout|unreachable/) return "network"
            if (line~/asset|no such file|permission denied/) return "files"
            if (line~/http/) return "http"
            return "other"
        }
        /^sapd: listening on 127[.]0[.]0[.]1:8099/ {starts++; ok=deferred=bad=warm=ready=dns=0; last=""}
        /^sapd: signer ready/ {ready=1}
        /^warning: signer warm-up attempt .* failed/ {warm++; last=fault($0)}
        /^sign\([0-9]+ bytes\) -> signature / {ok++}
        /^sign\([0-9]+ bytes\) deferred:/ {deferred++}
        /^sign\([0-9]+ bytes\) (unavailable|failed):/ {bad++; last=fault($0)}
        END {printf "@@SAPD %s log tail (%s): ready-event=%d successes=%d deferred=%d failures=%d warmup-warnings=%d dns-errors=%d last-error=%s\n",
             scope, (starts ? "latest listener" : "partial"), ready+0, ok+0, deferred+0, bad+0, warm+0, dns+0, (last ? last : "none")}'
else
    echo '@@SAPD service log unavailable'
fi
# Numeric errno only. The kernel ring may have rotated since the disconnect.
dmesg 2>/dev/null | awk '
    {s=tolower($0)}
    s~/dwc3|gadget|configfs|udc|functionfs|ffs[._]/ && s~/fail|busy|not ready|cannot|unable|error|errno|could not|refused/ {
        errors++
        if (match(s, /(errno|error|failed|returned|status|ret)[ :=(]+-[0-9][0-9]?[0-9]?[0-9]?([^0-9]|$)/)) {
            code=substr(s,RSTART,RLENGTH)
            sub(/^[^-]+/, "", code)
            if (code+0 >= -4095 && code+0 < 0) last=code+0
        }
    }
    END {if (NR) printf "@@USB kernel buffer: matching errors=%d last-code=%s\n", errors+0, (last ? last : "unavailable")}'
"#;

// Each rename stays on the same filesystem. Restore is resumable after either move.
const COLD_GPU_CACHE: &str = r#"
set -eu
umask 077
cd /data/local/tmp/oneios
[ ! -L data ] && [ ! -L data/.cache ] || exit 1
cd data/.cache
saved=.oneios-warm
[ ! -L "$saved" ] || exit 1
if [ "$restore" = 0 ]; then
    mkdir "$saved"
else
    [ -d "$saved" ] || exit 1
    trial=.oneios-trial-$(date +%s)-$$
    mkdir "$trial"
fi
for name in mesa_shader_cache reims-vgpu-rt; do
    [ ! -L "$name" ] && [ ! -L "$saved/$name" ] || exit 1
    if [ "$restore" = 0 ]; then
        if [ -d "$name" ]; then
            mv "$name" "$saved/$name"
        elif [ ! -e "$name" ]; then
            mkdir "$saved/$name"
        else
            exit 1
        fi
    elif [ -d "$saved/$name" ]; then
        if [ -e "$name" ]; then
            [ -d "$name" ] || exit 1
            mv "$name" "$trial/$name"
        fi
        mv "$saved/$name" "$name"
    fi
done
if [ "$restore" = 1 ]; then
    rmdir "$saved"
    echo "Original GPU caches restored. Test caches in data/.cache/$trial"
else
    echo "GPU caches parked. After returning run phone ikernel cold-gpu-cache --restore"
fi
"#;

// Read the persistent takeover cache even between sessions. Report only totals, no driver keys.
const GPU_CACHE_STATUS: &str = r#"
base="$S/data/.cache"
mesa=absent
if [ -L "$base" ]; then
    mesa=unavailable
else
    for dir in "$base"/mesa_shader_cache*; do
        [ ! -L "$dir" ] && [ -d "$dir" ] || continue
        kib=$(du -sk "$dir" 2>/dev/null | awk 'NR==1 {print $1}')
        if [ -z "$kib" ]; then mesa=unknown; break; fi
        if [ "$mesa" = absent ]; then mesa=0; fi
        mesa=$((mesa + kib))
    done
fi
echo "@@GPUCACHE Turnip disk-kib=$mesa"
cache="$base/reims-vgpu-rt"
if [ -L "$base" ] || [ -L "$cache" ]; then
    echo '@@GPUCACHE Reims unavailable'
elif [ ! -d "$cache" ]; then
    echo '@@GPUCACHE Reims absent'
else
    kib=$(du -sk "$cache" 2>/dev/null | awk 'NR==1 {print $1}')
    count=0
    bytes=0
    for blob in "$cache"/pipelines-*; do
        key=${blob##*/pipelines-}
        case "$key" in *[!0-9a-fA-F]*) continue ;; esac
        [ "${#key}" = 64 ] && [ ! -L "$blob" ] && [ -f "$blob" ] || continue
        size=$(stat -c %s "$blob" 2>/dev/null) || continue
        count=$((count + 1))
        bytes=$((bytes + size))
    done
    echo "@@GPUCACHE Reims disk-kib=${kib:-unknown} pipeline-blobs=$count pipeline-bytes=$bytes"
fi
"#;

pub fn status_script() -> String {
    let mut s = format!("I={IK_DIR}; CG={CGROUP}\n");
    s += "for f in bin/ikernel bin/ikernel-ref bin/fwprep gpu/bin/gpu-host; do if [ -f \"$I/$f\" ]; then echo \"@@FILE $f $(sha256sum < \"$I/$f\" | cut -c1-16)\"; else echo \"@@FILE $f missing\"; fi; done\n";
    s += "if [ -e \"$I/root/sbin/launchd\" ]; then echo '@@ROOT made'; elif [ -d \"$I/root\" ]; then echo '@@ROOT partial'; else echo '@@ROOT none'; fi\n";
    s += "[ ! -f \"$I/prepare.pid\" ] || { p=$(cat \"$I/prepare.pid\"); if [ -n \"$p\" ] && [ -d /proc/$p ]; then echo \"@@PREPARE running $p\"; else echo \"@@PREPARE $(tail -n 1 \"$I/logs/prepare-root.log\" 2>/dev/null)\"; fi; }\n";
    s += "echo \"@@PROCS $(grep -c . \"$CG/cgroup.procs\" 2>/dev/null || echo 0)\"\n";
    s += "echo \"@@FREE $(df -k /data | tail -n 1 | awk '{print $4}')\"\n";
    s += &format!("S={}\n", crate::adb::STAGE);
    s += GPU_CACHE_STATUS;
    s += r#"
if [ -f "$S/ikernel-root/sbin/launchd" ]; then
    echo '@@TAKEOVER root present'
    "$S/runtime/bin/oneios-tool" image patches --stage "$S" 2>/dev/null |
        awk '$1 == "@@PATCH" && $2 ~ /^sapd-(service|assets|mescal)$/ {print "@@KIT", $2, $3}'
    p=$(cat "$S/session/xnuhost.pid" 2>/dev/null)
    case "$p" in ''|*[!0-9]*) p=0 ;; esac
    if [ "$p" != 0 ] && tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null | grep -q -- '--mode ikernel'; then
        live=1
        # Only request the non-signing, non-warming readiness endpoint.
        reply=$(printf 'GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' |
            timeout 3 toybox nc -w 2 127.0.0.1 8099 2>/dev/null | tr -d '\r')
        case "$reply" in
            'HTTP/1.1 200 '*'
ok') echo '@@SAPD listener responded, signer ready' ;;
            'HTTP/1.1 503 '*'
warming') echo '@@SAPD listener responded, signer not ready' ;;
            *) echo '@@SAPD no verified readiness reply' ;;
        esac
    else
        live=0
        echo '@@SAPD no live native takeover'
    fi
"#;
    s += TAKEOVER_DIAGNOSTICS;
    s += r#"
fi
"#;
    s
}

pub fn status(adb: &Adb) -> Result<()> {
    let out = adb.root_ok(&status_script(), "the ikernel status")?;
    for line in out.lines() {
        let Some((tag, rest)) = line.strip_prefix("@@").and_then(|l| l.split_once(' ')) else { continue };
        match tag {
            "FILE" => println!("staged: {rest}"),
            "TAKEOVER" => println!("native takeover: {rest}"),
            "GPUCACHE" => println!("native GPU cache: {rest}"),
            "KIT" => println!("image add-on: {rest}"),
            "SAPD" => println!("native SAPD: {rest}"),
            "UPLINK" => println!("native network: {rest}"),
            "USB" => println!("USB: {rest}"),
            "ROOT" => println!("root: {rest} ({IK_DIR}/root)"),
            "PREPARE" => println!("prepare-root: {rest}"),
            "PROCS" => println!("running: {rest} processes in {CGROUP}"),
            "FREE" => {
                let gb = rest.trim().parse::<u64>().map(|k| format!("{:.1} GB", k as f64 / 1e6)).unwrap_or(rest.into());
                println!("free on /data: {gb}");
            }
            _ => {}
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- prepare-root

/// Where the IPSW comes from.
#[derive(Debug, PartialEq)]
pub enum Ipsw {
    Url(String),
    OnPhone(String),
}

pub fn parse_ipsw(given: Option<&str>) -> Result<Ipsw> {
    match given {
        None => Ok(Ipsw::Url(IPSW_URL.to_string())),
        Some(u) if u.starts_with("https://") => {
            if u.bytes().any(|b| b == b'\'' || b.is_ascii_whitespace() || b.is_ascii_control()) {
                bail!("--ipsw: the URL has a quote or a space");
            }
            Ok(Ipsw::Url(u.to_string()))
        }
        Some(p) if p.starts_with('/') => {
            word(p, "--ipsw")?;
            Ok(Ipsw::OnPhone(p.to_string()))
        }
        Some(other) => bail!(
            "--ipsw {other}: an https URL or the absolute path of an IPSW on the phone (a file on this computer: adb push it to /data/local/tmp first; the phone downloads the default by itself)"
        ),
    }
}

/// The detached script that makes the root (written to ikernel/prepare-root.sh, its output logs/prepare-root.log):
/// the members downloaded (resumable), `fwprep install`, the downloaded members removed. Ends with `@@DONE` or
/// `@@FAILED step`.
pub fn prepare_root_script(ipsw: &Ipsw, rust: bool) -> String {
    let ik = flavor(!rust);
    let mut s = format!("I={IK_DIR}; IK=$I/bin/{ik}; FW=$I/fw; T={PHONE_TOOL}\n");
    s += "fail() { echo \"@@FAILED $1\"; rm -f \"$I/prepare.pid\"; exit 1; }\n";
    s += "echo \"@@STEP start $(date '+%Y-%m-%d %H:%M:%S')\"\n";
    match ipsw {
        Ipsw::Url(url) => {
            s += "echo '@@STEP download (three IPSW members, resumable: run prepare-root again after a stop)'\n";
            s += &format!(
                "\"$T\" remotezip get '{url}' \"$FW\" -j 8 {} || fail download\n",
                IPSW_MEMBERS.iter().map(|m| format!("'{m}'")).collect::<Vec<_>>().join(" ")
            );
            s += &format!("echo '@@STEP install' && \"$I/bin/fwprep\" install -firmware \"$FW\" -root \"$I/root\" -ikernel \"$IK\" -device {IPSW_DEVICE} || fail install\n");
        }
        Ipsw::OnPhone(path) => {
            s += &format!("echo '@@STEP install (local IPSW {path})' && \"$I/bin/fwprep\" install -local-ipsw -firmware \"$FW\" -root \"$I/root\" -ikernel \"$IK\" -device {IPSW_DEVICE} < '{path}' || fail install\n");
        }
    }
    s += "rm -rf \"$FW\"\n";
    s += "[ -e \"$I/root/sbin/launchd\" ] || fail 'check: no sbin/launchd in the root'\n";
    s += "rm -f \"$I/prepare.pid\"; echo \"@@DONE $(date '+%Y-%m-%d %H:%M:%S')\"\n";
    s
}

/// Root's script that checks and starts the detached preparation.
pub fn prepare_start_script(script: &str, min_free_gb: u64, force: bool, url: bool) -> String {
    let mut s = format!("I={IK_DIR}\n");
    s += busy_check().as_str();
    s += "[ -x \"$I/bin/fwprep\" ] || { echo '@@REFUSED no bin/fwprep: phone ikernel stage DIR first (a build with fwprep)'; exit 3; }\n";
    if url {
        s += &format!(
            "[ -x {PHONE_TOOL} ] || {{ echo '@@REFUSED no {PHONE_TOOL}: stage a OneiOS runtime (phone stage runtime DIR); its oneios-tool downloads the IPSW members'; exit 3; }}\n"
        );
    }
    s += "if [ -f \"$I/prepare.pid\" ]; then p=$(cat \"$I/prepare.pid\"); if [ -n \"$p\" ] && [ -d /proc/$p ]; then echo \"@@REFUSED a root preparation is running (pid $p): phone ikernel log --file prepare --follow\"; exit 3; fi; fi\n";
    if !force {
        s += "[ ! -e \"$I/root/sbin/launchd\" ] || { echo '@@REFUSED the root is made already (--force makes it again)'; exit 3; }\n";
    }
    // before a removal: a refusal leaves the root as it was (with --force its own space is not counted)
    s += &format!(
        "free=$(df -k /data | tail -n 1 | awk '{{print $4}}'); [ -n \"$free\" ] && [ \"$free\" -ge {} ] || {{ echo \"@@REFUSED /data has $free KB free, less than {min_free_gb} GB (--min-free-gb)\"; exit 3; }}\n",
        min_free_gb * 1_000_000
    );
    s += "mkdir -p \"$I/logs\"\n";
    s += "cat > \"$I/prepare-root.sh\" <<'ONEIOS_PREPARE'\n";
    s += script;
    s += "ONEIOS_PREPARE\n";
    s += "[ ! -f \"$I/logs/prepare-root.log\" ] || mv -f \"$I/logs/prepare-root.log\" \"$I/logs/prepare-root.prev.log\"\n";
    s += &format!(
        "({} setsid sh \"$I/prepare-root.sh\" > \"$I/logs/prepare-root.log\" 2>&1 < /dev/null & echo $! > \"$I/prepare.pid\")\n",
        crate::adb::BUSYBOX
    );
    if force {
        s += "rm -rf \"$I/root\"\n";
    }
    s += "echo \"@@STARTED $(cat \"$I/prepare.pid\")\"\n";
    s
}

pub fn prepare_root(adb: &Adb, ipsw: Option<&str>, rust: bool, min_free_gb: u64, force: bool) -> Result<()> {
    let ipsw = parse_ipsw(ipsw)?;
    adb.refuse_in_session()?;
    let script = prepare_root_script(&ipsw, rust);
    let r = adb.root(&prepare_start_script(&script, min_free_gb, force, matches!(ipsw, Ipsw::Url(_))))?;
    let out = format!("{}{}", r.out, r.err);
    if let Some(why) = refused(&out) {
        bail!("{why}");
    }
    let pid = out
        .lines()
        .find_map(|l| l.strip_prefix("@@STARTED "))
        .ok_or_else(|| anyhow!("the preparation did not start (status {}): {}", r.status, last_lines(&out, 4)))?;
    println!("prepare-root started on the phone (pid {}):", pid.trim());
    match &ipsw {
        Ipsw::Url(u) => {
            println!("  download of {} members of {u} into {IK_DIR}/fw, then fwprep install", IPSW_MEMBERS.len())
        }
        Ipsw::OnPhone(p) => println!("  fwprep install from {p}"),
    }
    println!("  into {IK_DIR}/root (about 24 GB; the members are removed after)");
    println!("follow: oneios-tool phone ikernel log --file prepare --follow   (ends with @@DONE or @@FAILED)");
    Ok(())
}

// ---------------------------------------------------------------- diff

/// The text of a log as compared: CRs gone, and unless `raw` hexadecimal numbers of 5 digits or more as 0x#
/// (addresses differ between two runs of the same program).
pub fn normalize(log: &str, raw: bool) -> Vec<String> {
    let hex = regex::Regex::new(r"0x[0-9a-fA-F]{5,}").expect("a valid pattern");
    log.lines()
        .map(|l| l.trim_end_matches('\r'))
        .map(|l| if raw { l.to_string() } else { hex.replace_all(l, "0x#").into_owned() })
        .collect()
}

/// Line differences (an LCS walk): `-` the reference's line, `+` the port's. Empty when the two are the same.
pub fn line_diff(a: &[String], b: &[String]) -> Vec<String> {
    let (n, m) = (a.len(), b.len());
    // a band would be faster; logs of a test program are small (thousands of lines)
    if n.saturating_mul(m) > 50_000_000 {
        let mut out = vec![format!("(too long for a line diff: {n} and {m} lines; first difference only)")];
        if let Some(i) = (0..n.min(m)).find(|&i| a[i] != b[i]).or(if n != m { Some(n.min(m)) } else { None }) {
            out.push(format!("@@ line {}", i + 1));
            if let Some(l) = a.get(i) {
                out.push(format!("-{l}"));
            }
            if let Some(l) = b.get(i) {
                out.push(format!("+{l}"));
            }
        }
        return out;
    }
    let mut lcs = vec![0u32; (n + 1) * (m + 1)];
    let at = |i: usize, j: usize| i * (m + 1) + j;
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[at(i, j)] =
                if a[i] == b[j] { lcs[at(i + 1, j + 1)] + 1 } else { lcs[at(i + 1, j)].max(lcs[at(i, j + 1)]) };
        }
    }
    let (mut i, mut j, mut out) = (0, 0, Vec::new());
    while i < n || j < m {
        if i < n && j < m && a[i] == b[j] {
            i += 1;
            j += 1;
        } else if j < m && (i == n || lcs[at(i, j + 1)] >= lcs[at(i + 1, j)]) {
            out.push(format!("+{}", b[j]));
            j += 1;
        } else {
            out.push(format!("-{}", a[i]));
            i += 1;
        }
    }
    out
}

pub fn diff(adb: &Adb, log: &str, timeout: u64, raw: bool, out: Option<&Path>, program: &[String]) -> Result<bool> {
    adb.refuse_in_session()?;
    let mut logs = Vec::new();
    for reference in [true, false] {
        let opts = RunOpts { reference, log: Some(log.to_string()) };
        let ran = run_once(adb, &opts, program, timeout)?;
        eprintln!(
            "phone ikernel diff: {} ended with status {} ({} lines)",
            flavor(reference),
            ran.status,
            ran.log.lines().count()
        );
        logs.push(ran);
    }
    let dir = match out {
        Some(d) => d.to_path_buf(),
        None => {
            let (date, time) = crate::cycle::local_date_time();
            crate::cycle::repo_root()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join("out/ikernel-diff")
                .join(format!("{date}-{time}"))
        }
    };
    fs::create_dir_all(&dir).with_context(|| dir.display().to_string())?;
    fs::write(dir.join("ikernel-ref.log"), &logs[0].log)?;
    fs::write(dir.join("ikernel.log"), &logs[1].log)?;
    let (a, b) = (normalize(&logs[0].log, raw), normalize(&logs[1].log, raw));
    let d = line_diff(&a, &b);
    let same_status = logs[0].status == logs[1].status;
    if d.is_empty() && same_status {
        println!("same: {} lines, status {} for both (logs in {})", a.len(), logs[0].status, dir.display());
        return Ok(true);
    }
    for l in &d {
        println!("{l}");
    }
    println!(
        "differ: {} lines only in ikernel-ref, {} only in ikernel; status {} and {} (logs in {})",
        d.iter().filter(|l| l.starts_with('-')).count(),
        d.iter().filter(|l| l.starts_with('+')).count(),
        logs[0].status,
        logs[1].status,
        dir.display()
    );
    Ok(false)
}

// ---------------------------------------------------------------- runtime update & live diag

/// One file to atomically install into `/data/local/tmp/oneios/runtime/<rel>` (or `/data/local/tmp/oneios/ikernel-root/<rel>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateItem {
    pub local: PathBuf,
    pub rel: String,
    pub sha256: String,
    pub mode: &'static str,
    pub in_root: bool,
}

fn sha256_file_local(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| path.display().to_string())?;
    let mut h = Sha256::new();
    h.update(&bytes);
    Ok(format!("{:x}", h.finalize()))
}

fn valid_rel_path(rel: &str, what: &str) -> Result<()> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.split('/').any(|p| p.is_empty() || p == "." || p == "..")
        || !rel.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-/@".contains(&b))
    {
        bail!("{what} \"{rel}\" is not a safe relative path");
    }
    Ok(())
}

pub fn collect_update_items(
    gpuhost: Option<&Path>,
    ikernel: Option<&Path>,
    xnuhost: Option<&Path>,
    runtime_files: &[String],
    registry: Option<&Path>,
    bundle: Option<&Path>,
    ultra_island: Option<&Path>,
) -> Result<Vec<UpdateItem>> {
    let mut items = Vec::new();
    let mut push_rt = |rel: &str, local: &Path| -> Result<()> {
        valid_rel_path(rel, "runtime file")?;
        use oneios_package::pack;
        let guest_executable = Path::new(rel).strip_prefix(pack::IKERNEL_GUEST).is_ok_and(|path| {
            path == Path::new(pack::IKERNEL_ISLAND)
                || path == Path::new(pack::IKERNEL_CAMERA_ZOOM)
                || pack::ikernel_guest_files()
                    .chain(pack::IKERNEL_APP_FILES)
                    .any(|(file, mode)| path == Path::new(file) && mode & 0o111 != 0)
        });
        // Match the runtime package on update and rollback, even when the
        // local input is a private (0600) copy from phone ikernel backup.
        let gpu_executable = matches!(
            rel,
            "lib/guest/reims-graphics.bundle/reims-graphics" | "lib/libreims_vgpu.so" | "lib/libvulkan_freedreno.so"
        );
        let mode = if rel.starts_with("bin/") || gpu_executable || guest_executable { "0755" } else { "0644" };
        items.push(UpdateItem {
            local: local.to_path_buf(),
            rel: rel.to_string(),
            sha256: sha256_file_local(local)?,
            mode,
            in_root: false,
        });
        Ok(())
    };
    if let Some(p) = gpuhost {
        push_rt("bin/ikernel-gpuhost", p)?;
    }
    if let Some(p) = ikernel {
        push_rt("bin/ikernel", p)?;
    }
    if let Some(p) = xnuhost {
        push_rt("bin/xnuhost", p)?;
    }
    for spec in runtime_files {
        let (rel, path) =
            spec.split_once('=').ok_or_else(|| anyhow!("--runtime-file \"{spec}\" must be REL=LOCAL_PATH"))?;
        push_rt(rel, Path::new(path))?;
    }
    if let Some(p) = registry {
        items.push(UpdateItem {
            local: p.to_path_buf(),
            rel: "System/Library/Caches/idroid/registry.bin".into(),
            sha256: sha256_file_local(p)?,
            mode: "0644",
            in_root: true,
        });
    }
    if let Some(p) = bundle {
        items.push(UpdateItem {
            local: p.to_path_buf(),
            rel: "System/Library/Extensions/reims-graphics.bundle/reims-graphics".into(),
            sha256: sha256_file_local(p)?,
            mode: "0755",
            in_root: true,
        });
    }
    if let Some(path) = ultra_island {
        let bytes = fs::read(path).with_context(|| path.display().to_string())?;
        validate_island_header(&bytes)?;
        items.push(UpdateItem {
            local: path.to_owned(),
            rel: ISLAND_LIB.trim_start_matches('/').into(),
            sha256: format!("{:x}", Sha256::digest(&bytes)),
            mode: "0755",
            in_root: true,
        });
    }
    if items.is_empty() {
        bail!(
            "nothing to update: pass --gpuhost, --ikernel, --xnuhost, --runtime-file REL=PATH, --registry, --bundle or --ultra-island"
        );
    }
    Ok(items)
}

const CAMERA_PREFS: &str = "private/var/mobile/Library/Preferences/com.apple.camera.plist";
const NETWORK_DIR: &str = "private/var/preferences/SystemConfiguration";
const NETWORK_SEEDS: [&str; 3] = ["com.apple.wifi.plist", "NetworkInterfaces.plist", "preferences.plist"];

fn is_network_seed(item: &UpdateItem) -> bool {
    item.in_root
        && item.rel.rsplit_once('/').is_some_and(|(dir, name)| dir == NETWORK_DIR && NETWORK_SEEDS.contains(&name))
}

fn update_script(items: &[UpdateItem], original_files: &[(String, String)]) -> String {
    let mut s = format!("set -e\nS=/data/local/tmp/oneios\nP={PUSH}-upd\ncd \"$S\"\n");
    s += "if pidof xnuhost ikernel >/dev/null 2>&1; then echo '@@REFUSED iOS session is open: stop it before updating'; exit 1; fi\n";
    // Only a targeted update supplies the original Island hash. sync-v54 also
    // supports first-time installation, including the launchd entry.
    if let Some((rel, hash)) = original_files.iter().find(|(rel, _)| rel == ISLAND_LIB.trim_start_matches('/')) {
        s += &format!(
            r#"f="$S/ikernel-root/{rel}"
[ -f "$f" ] && [ ! -L "$f" ] && [ "$(realpath "$f")" = "$f" ] && [ "$(sha256sum "$f" | cut -d' ' -f1)" = "{hash}" ] || {{ echo '@@REFUSED installed Island dylib changed'; exit 1; }}
"#
        );
    }
    if items.iter().any(|i| !i.in_root) {
        s += "[ -d runtime ] && [ -f runtime.sha256 ] && [ -f runtime.ids ] || { echo '@@REFUSED no staged runtime in /data/local/tmp/oneios'; exit 1; }\n";
    }
    for (idx, item) in items.iter().enumerate() {
        let src = format!("$P/f{idx}");
        let dst =
            if item.in_root { format!("$S/ikernel-root/{}", item.rel) } else { format!("$S/runtime/{}", item.rel) };
        s += &format!(
            "got=$(sha256sum \"{src}\" | cut -d' ' -f1)\n\
             [ \"$got\" = \"{sha}\" ] || {{ echo \"@@MISMATCH {rel}: $got != {sha}\"; exit 1; }}\n",
            sha = item.sha256,
            rel = item.rel,
        );
        if is_network_seed(item) {
            // fwprep generated defaults against an empty local directory. Existing
            // iOS Wi-Fi settings, DNS and interface IDs belong to the guest. Never
            // pull these files off-device or replace them on a routine update.
            s += &format!(
                r#"D="$S/ikernel-root/{NETWORK_DIR}"
if [ -e "{dst}" ] || [ -L "{dst}" ] || [ -L "$D" ]; then
    echo "@@SKIPPED {rel} already configured"
else
    mkdir -p "$D"
    tmp=$(mktemp "$D/.oneios-seed.XXXXXX")
    trap 'rm -f "$tmp"' EXIT
    cat "{src}" > "$tmp"
    chmod {mode} "$tmp"
    if ln "$tmp" "{dst}" 2>/dev/null; then
        echo "@@UPDATED ikernel-root/{rel} {sha}"
    elif [ -e "{dst}" ] || [ -L "{dst}" ]; then
        echo "@@SKIPPED {rel} created during sync"
    else
        exit 1
    fi
    rm -f "$tmp"
    trap - EXIT
fi
"#,
                rel = item.rel,
                sha = item.sha256,
                mode = item.mode,
            );
            continue;
        }
        if let Some((_, original_sha)) = original_files.iter().find(|(rel, _)| item.in_root && *rel == item.rel) {
            // Mobile's guest owner/mode can differ from Linux's via user.idroid.{owner,mode}.
            let preserve =
                if matches!(item.rel.as_str(), CAMERA_PREFS | AIRPLAY_PREFS) { " -p --preserve=xattr" } else { " -p" };
            s += &format!(
                "if [ ! -L \"{dst}\" ] && [ -f \"{dst}\" ] && [ \"$(sha256sum \"{dst}\" | cut -d' ' -f1)\" = \"{original_sha}\" ]; then\n\
                   rm -f \"{dst}.part\"\n\
                   cp{preserve} \"{dst}\" \"{dst}.part\"\n\
                   cat \"{src}\" > \"{dst}.part\"\n\
                   mv -f \"{dst}.part\" \"{dst}\"\n\
                   echo \"@@UPDATED ikernel-root/{rel} {sha}\"\n\
                 else\n\
                   echo \"@@SKIPPED {rel} changed after reading; run sync-v54 again\"\n\
                 fi\n",
                rel = item.rel,
                sha = item.sha256,
            );
            continue;
        }
        if item.in_root && matches!(item.rel.as_str(), CAMERA_PREFS | AIRPLAY_PREFS) {
            // A first-run seed has no previous hash. Never replace a file created since the pull.
            // Root creates the host file. Without an owner xattr, ikernel's darwin::default_owner
            // maps /private/var/mobile to guest 501:501, so mode 0600 gives mobile read/write.
            s += &format!(
                "mkdir -p \"$(dirname \"{dst}\")\"\n\
                 rm -f \"{dst}.part\"\n\
                 cp \"{src}\" \"{dst}.part\"\n\
                 chmod {mode} \"{dst}.part\"\n\
                 if ln \"{dst}.part\" \"{dst}\" 2>/dev/null; then\n\
                   echo \"@@UPDATED ikernel-root/{rel} {sha}\"\n\
                 elif [ -e \"{dst}\" ]; then\n\
                   echo \"@@SKIPPED {rel} created after reading; run sync-v54 again\"\n\
                 else rm -f \"{dst}.part\"; exit 1; fi\n\
                 rm -f \"{dst}.part\"\n",
                mode = item.mode,
                rel = item.rel,
                sha = item.sha256,
            );
            continue;
        }
        s += &format!(
            "mkdir -p \"$(dirname \"{dst}\")\"\n\
             cp \"{src}\" \"{dst}.part\" && chown root:root \"{dst}.part\" && chmod {mode} \"{dst}.part\" && mv -f \"{dst}.part\" \"{dst}\"\n",
            mode = item.mode,
        );
        if !item.in_root {
            s += &format!(
                "id=$(stat -c '%d:%i:%s:%Y' \"{dst}\")\n\
                 awk -v p='{rel}' -v s='{sha}' '$2 == p {{ print s \"  \" p; d = 1; next }} {{ print }} END {{ if (!d) print s \"  \" p }}' runtime.sha256 > runtime.sha256.new && mv -f runtime.sha256.new runtime.sha256\n\
                 awk -v p='{rel}' -v i=\"$id\" '$2 == p {{ print i \" \" p; d = 1; next }} {{ print }} END {{ if (!d) print i \" \" p }}' runtime.ids > runtime.ids.new && mv -f runtime.ids.new runtime.ids\n\
                 echo \"@@UPDATED runtime/{rel} {sha}\"\n",
                rel = item.rel,
                sha = item.sha256,
            );
        } else {
            s += &format!("echo \"@@UPDATED ikernel-root/{rel} {sha}\"\n", rel = item.rel, sha = item.sha256,);
        }
    }
    if items.iter().any(|i| !i.in_root) {
        s += "chmod 0600 runtime.sha256 runtime.ids\n";
    }
    s += "sync; rm -rf \"$P\"\n";
    s
}

fn update_staged(adb: &Adb, items: &[UpdateItem], original_files: &[(String, String)]) -> Result<()> {
    let push_dir = format!("{PUSH}-upd");
    let setup = adb.shell(&format!("umask 077; rm -rf {push_dir} && mkdir {push_dir}"))?;
    if !setup.ok() {
        bail!("creating private update directory failed");
    }
    for (idx, item) in items.iter().enumerate() {
        let dest = format!("{push_dir}/f{idx}");
        adb.push(&item.local.display().to_string(), &dest)
            .with_context(|| format!("push {} -> {dest}", item.local.display()))?;
    }
    let script = update_script(items, original_files);
    let r = adb.root(&script)?;
    if !r.ok() {
        let _ = adb.shell(&format!("rm -rf {push_dir}"));
        bail!("phone ikernel update failed:\n{}{}", r.out, r.err);
    }
    for line in r.out.lines() {
        if let Some(rest) = line.strip_prefix("@@UPDATED ") {
            println!("updated {rest}");
        } else if let Some(rest) = line.strip_prefix("@@SKIPPED ") {
            eprintln!("left unchanged: {rest}");
        }
    }
    Ok(())
}

const PANEL_SAMPLE: &str = r#"
crtc=/sys/class/drm/sde-crtc-0
panel=/sys/class/lcd/panel
for node in "$crtc/measured_fps" "$crtc/retire_frame_event" "$panel/vrr" "$panel/alpm" "$panel/vrr_lfd"; do
    [ -r "$node" ] || continue
    echo "${node##*/}:"
    cat "$node"
done
note=/sys/module/msm_drm/notes/.note.gnu.build-id
if [ -r "$note" ]; then
    printf '\n@@MSM_DRM_NOTE\n'
    od -An -v -tx1 "$note"
fi
"#;

fn module_build_id(dump: &str) -> Option<String> {
    // Little-endian ELF NT_GNU_BUILD_ID. Only the descriptor is the ID.
    let bytes = dump.split_whitespace().map(|b| u8::from_str_radix(b, 16)).collect::<Result<Vec<_>, _>>().ok()?;
    let [4, 0, 0, 0, a, b, c, d, 3, 0, 0, 0, b'G', b'N', b'U', 0, desc @ ..] = bytes.as_slice() else {
        return None;
    };
    let size = u32::from_le_bytes([*a, *b, *c, *d]) as usize;
    (size > 0 && desc.len() == size.checked_next_multiple_of(4)?).then(|| hex(&desc[..size]))
}

pub fn diag(adb: &Adb, stacks: bool, save: Option<&Path>) -> Result<()> {
    let panel = adb.root(PANEL_SAMPLE)?;
    let (sample, note) = panel.out.split_once("\n@@MSM_DRM_NOTE\n").unwrap_or((&panel.out, ""));
    if !sample.trim().is_empty() {
        println!("Controller sample and panel limits (physical OLED refresh unknown)\n{}", sample.trim());
    }
    if let Some(id) = module_build_id(note) {
        println!("msm_drm GNU build ID: {id}");
    }
    let sig_script = if stacks {
        "GPID=$(pidof ikernel-gpuhost 2>/dev/null | awk '{print $1}'); \
         if [ -n \"$GPID\" ]; then kill -USR1 \"$GPID\" 2>/dev/null || true; kill -USR2 \"$GPID\" 2>/dev/null || true; echo \"@@GPID $GPID\"; \
         else echo \"@@GPID none\"; fi\n"
    } else {
        "GPID=$(pidof ikernel-gpuhost 2>/dev/null | awk '{print $1}'); \
         if [ -n \"$GPID\" ]; then kill -USR1 \"$GPID\" 2>/dev/null || true; echo \"@@GPID $GPID\"; \
         else echo \"@@GPID none\"; fi\n"
    };
    let sig = adb.root(sig_script)?;
    let gpid = sig.out.lines().find_map(|l| l.strip_prefix("@@GPID ")).unwrap_or("unknown");
    println!("ikernel-gpuhost pid: {gpid}");
    if stacks {
        // Linux truncates multiple distinct Reims worker names to reims-vgpu.grap.
        // Match the second (interval) top sample to the stack dump by TID. Sampling
        // also gives the asynchronous SIGUSR2 handler time to publish its records.
        if let Ok(pid) = gpid.trim().parse::<std::num::NonZeroU32>() {
            let sample = adb.root(&format!("top -b -H -p {pid} -m 24 -d 1 -n 2\n"))?;
            if sample.out.contains("TID") {
                println!("\n=== GPU host threads (last interval) ===");
                if let Some(header) = sample
                    .out
                    .lines()
                    .enumerate()
                    .filter(|(_, line)| line.trim_start().starts_with("TID "))
                    .map(|(i, _)| i)
                    .last()
                {
                    for line in sample.out.lines().skip(header) {
                        println!("{line}");
                    }
                }
            }
        }
    }

    let log_res = adb.root("cat /data/local/tmp/oneios/session/xnuhost.log 2>/dev/null || true\n")?;
    let text = &log_res.out;
    if let Some(path) = save {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).with_context(|| parent.display().to_string())?;
            }
        }
        fs::write(path, text).with_context(|| path.display().to_string())?;
        println!("saved {} lines to {}", text.lines().count(), path.display());
    }

    println!("\n=== scanout / display / framebuffer ===");
    let mut display_lines: Vec<&str> = text
        .lines()
        .filter(|l| {
            l.contains("scanout:")
                || l.contains("framebuffer:")
                || l.contains("first frame")
                || l.contains("window shown")
                || l.contains("frame hint:")
                || l.contains("still in flight")
                || l.contains("answered 5")
                || l.contains("TwoPlaneBlend")
                || l.contains("surface release")
        })
        .collect();
    if display_lines.len() > 30 {
        display_lines = display_lines.split_off(display_lines.len() - 30);
    }
    for l in display_lines {
        println!("{l}");
    }

    println!("\n=== latest gpu-host surfaces & clients ===");
    let summary_lines: Vec<&str> = text
        .lines()
        .filter(|l| {
            l.contains("gpu-host: display:")
                || l.contains("gpu-host: surfaces:")
                || l.contains("gpu-host: client ")
                || l.contains("gpu-host: control ring:")
        })
        .collect();
    for l in summary_lines.iter().rev().take(20).rev() {
        println!("{l}");
    }

    println!("\n=== latest delivery latency (last 10) ===");
    let delivery_lines: Vec<&str> = text.lines().filter(|l| l.contains("gpu-host: delivery")).collect();
    for l in delivery_lines.iter().rev().take(10).rev() {
        println!("{l}");
    }

    if stacks {
        println!("\n=== latest thread stacks (tail) ===");
        let stack_lines: Vec<&str> = text
            .lines()
            .filter(|l| {
                l.contains("gpu-host: thread ")
                    || l.contains("gpu-host:   ")
                        && !l.contains("posted:")
                        && !l.contains("answers:")
                        && !l.contains("queue 0x")
                        && !l.contains("surface ")
            })
            .collect();
        for l in stack_lines.iter().rev().take(120).rev() {
            println!("{l}");
        }
    }
    Ok(())
}

fn pack_evdev_octal(kind: u16, code: u16, value: i32) -> String {
    let mut out = String::with_capacity(24 * 4);
    crate::session::event(&mut out, kind, code, value);
    out
}

const BENCH_LOG: &str = "/data/local/tmp/oneios/session/xnuhost.log";

fn log_position(header: &str) -> Result<(u64, usize)> {
    let (inode, bytes) = header.trim().split_once(' ').context("missing benchmark log position")?;
    Ok((inode.parse()?, bytes.parse()?))
}

// A last-line marker can occur many times. Split at the original byte count, before
// decoding UTF-8 or normalizing line endings, and reject a replaced or truncated log.
fn bench_snapshot(before: (u64, usize), snapshot: &[u8]) -> Result<(&[u8], &[u8])> {
    let newline = snapshot.iter().position(|&b| b == b'\n').context("missing benchmark log header")?;
    let (inode, size) = log_position(std::str::from_utf8(&snapshot[..newline])?)?;
    if inode != before.0 || size < before.1 {
        bail!("session log replaced or truncated during benchmark");
    }
    let log = snapshot[newline + 1..].get(..size).context("short benchmark log read")?;
    Ok((log, &log[before.1..]))
}

struct ScanoutWindow {
    end: Option<f64>,
    frames: u32,
    seconds: f64,
    drops: Option<u32>,
    waits: Option<u32>,
    commits: Option<[u64; 6]>,
}

fn commit_counts(line: &str) -> Option<[u64; 6]> {
    let mut fields = line.split_once(") commits: ")?.1.split(", ");
    let mut result = [0; 6];
    for (field, suffix) in result.iter_mut().zip([" intervals", " ns", " >12.5ms", " >20ms", " max-us", " unshown"]) {
        *field = fields.next()?.strip_suffix(suffix)?.parse::<u64>().ok()?;
    }
    Some(result)
}

fn scanout_window(line: &str) -> Option<ScanoutWindow> {
    let (prefix, sample) = line.split_once("gpu-host: the scanout: ")?;
    let (frames, rest) = sample.split_once(" frames to the panel in ")?;
    let (duration, counters) = rest.split_once(" s (")?;
    let seconds = duration.parse::<f64>().ok()?;
    if !seconds.is_finite() || seconds <= 0.0 {
        return None;
    }
    let end = prefix
        .trim_start()
        .strip_prefix('[')
        .and_then(|s| s.split_once(']'))
        .and_then(|(stamp, _)| stamp.parse::<f64>().ok())
        .filter(|n| n.is_finite());
    let counter = |suffix: &str| {
        counters.trim_end_matches(')').split(',').find_map(|v| v.trim().strip_suffix(suffix)?.parse().ok())
    };
    Some(ScanoutWindow {
        end,
        frames: frames.parse().ok()?,
        seconds,
        drops: counter(" dropped"),
        waits: counter(" waits for release"),
        commits: commit_counts(line),
    })
}

// SwapEnd and KMS have independent reporting clocks. Drop each stream's own
// boundary reports rather than treating a pair of maxima as the same frame.
fn bench_swaps(log: &str) -> Option<String> {
    let reports: Vec<_> = log.lines().filter(|l| l.contains("framebuffer: swaps parsed ")).collect();
    if reports.len() < 3 {
        return None;
    }
    let complete = &reports[1..reports.len() - 1];
    let mut late = 0u64;
    let mut max_us = 0u64;
    for line in complete {
        let (_, stats) = line.split_once(", SwapEnd ")?;
        let (count, longest) = stats.split_once(" >12.5ms, ")?;
        late = late.checked_add(count.parse().ok()?)?;
        max_us = max_us.max(longest.strip_suffix(" max-us")?.parse().ok()?);
    }
    let mut summary = format!(
        "guest SwapEnd: {} complete windows, {late} >12.5ms, max {:.3} ms",
        complete.len(),
        max_us as f64 / 1000.0
    );
    let timings = complete.iter().try_fold((0u64, 0u64, 0u64), |(total, queue, present), line| {
        let (_, fields) = line.split_once(" publications, ")?;
        let (count, fields) = fields.split_once(" coalesced, queue ")?;
        let (wait, fields) = fields.split_once(" max-us, present ")?;
        let (elapsed, _) = fields.split_once(" max-us, SwapEnd ")?;
        Some((
            total.checked_add(count.parse().ok()?)?,
            queue.max(wait.parse().ok()?),
            present.max(elapsed.parse().ok()?),
        ))
    });
    if let Some((total, queue, present)) = timings {
        summary.push_str(&format!(
            "\nswap worker: {total} coalesced, peak queue {:.3} ms, peak present {:.3} ms",
            queue as f64 / 1000.,
            present as f64 / 1000.
        ));
    }
    Some(summary)
}

fn bench_scanout(log: &str) -> String {
    // gpuhost resets its counters after every report. The receiver's ten-second
    // "frames flipped" reports cover the same frames and must never be added.
    let mut last_end = None;
    let mut windows = Vec::new();
    for window in log.lines().filter_map(scanout_window) {
        if let Some(end) = window.end {
            // Durations are rounded to 10 ms, log timestamps to 1 ms.
            if last_end.is_some_and(|last| end - window.seconds < last - 0.006_001) {
                continue;
            }
            last_end = Some(end);
        }
        windows.push(window);
    }
    // Omit reports that can include idle time before touch or adb latency after release.
    if windows.len() < 3 {
        return "scanout: insufficient complete windows".into();
    }
    let complete = &windows[1..windows.len() - 1];
    let fps = |w: &ScanoutWindow| f64::from(w.frames) / w.seconds;
    let worst = complete.iter().min_by(|a, b| fps(a).total_cmp(&fps(b))).expect("at least one complete window");
    let frames: u64 = complete.iter().map(|w| u64::from(w.frames)).sum();
    let elapsed: f64 = complete.iter().map(|w| w.seconds).sum();
    let total = |field: fn(&ScanoutWindow) -> Option<u32>| {
        complete
            .iter()
            .map(|w| field(w).map(u64::from))
            .sum::<Option<u64>>()
            .map_or_else(|| "unknown".to_owned(), |v| v.to_string())
    };
    let stamp = worst.end.map(|t| format!(" ending [{t:.3}]")).unwrap_or_default();
    let mut summary = format!(
        "scanout: {} complete windows, {frames} frames / {elapsed:.2} s, weighted mean {:.2} FPS, \
         lowest window {:.2} FPS ({} frames / {:.2} s{stamp}), {} dropped, {} waits for release",
        complete.len(),
        frames as f64 / elapsed,
        fps(worst),
        worst.frames,
        worst.seconds,
        total(|w| w.drops),
        total(|w| w.waits)
    );
    if let Some(rows) = complete.iter().map(|w| w.commits).collect::<Option<Vec<_>>>() {
        let sum = |i: usize| rows.iter().map(|w| w[i] as u128).sum::<u128>();
        if sum(1) != 0 {
            let rate = sum(0) as f64 * 1e9 / sum(1) as f64;
            let max_ms = rows.iter().map(|w| w[4]).max().unwrap_or_default() as f64 / 1000.0;
            summary.push_str(&format!(
                "\nKMS commits: {rate:.2} FPS over {} intervals, {} >12.5ms, {} >20ms, max {max_ms:.3} ms, {} unshown",
                sum(0),
                sum(2),
                sum(3),
                sum(5)
            ));
        }
    }
    summary
}

fn present_warning(line: &str) -> bool {
    line.contains("gpu-host: the display: surface ") && line.contains("present is still in flight after 50 ms")
}

fn present_warnings(log: &str) -> usize {
    log.lines().filter(|line| present_warning(line)).collect::<std::collections::HashSet<_>>().len()
}

fn drag_move(x: &mut i32, delta: &mut i32, (left, right): (i32, i32)) -> bool {
    *x = (*x + *delta).clamp(left, right);
    if *x == left || *x == right {
        *delta = -*delta;
        return true;
    }
    false
}

// Keep absolute deadlines under ordinary scheduling jitter. If a host write
// took more than half the next slot, restart there instead of bursting moves.
fn pace(target: std::time::Instant) {
    if let Some(remaining) = target.checked_duration_since(std::time::Instant::now()) {
        std::thread::sleep(remaining);
    }
}

fn drag_rebase(late: std::time::Duration, interval: std::time::Duration) -> bool {
    late > interval / 2
}

pub fn bench(adb: &Adb, seconds: u64, hz: u32, step: i32, save: Option<&Path>, unlock: bool) -> Result<()> {
    use std::io::Write;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let seconds = seconds.clamp(1, 30);
    let hz = hz.clamp(10, 240);
    let log_path = log::resolve_path(adb, "xnuhost")?;
    let touch = bench_input::Touch::current(adb, &log_path)?;
    let edges = (touch.x(600), touch.x(3500));
    println!("bench: {touch:?}, drag x {}..{}, log {log_path}", edges.0, edges.1);

    let read_hw = || -> String {
        adb.root(
            "echo \"case=$(cat /sys/class/power_supply/battery/lrp 2>/dev/null) \
             batt=$(cat /sys/class/power_supply/battery/temp 2>/dev/null) \
             min_pwr=$(cat /sys/class/kgsl/kgsl-3d0/min_pwrlevel 2>/dev/null) \
             gpu_clk=$(cat /sys/class/kgsl/kgsl-3d0/clock_mhz 2>/dev/null)MHz \
             gpu_busy=$(cat /sys/class/kgsl/kgsl-3d0/gpu_busy_percentage 2>/dev/null)\"\n",
        )
        .map(|r| r.out.trim().to_string())
        .unwrap_or_default()
    };

    println!("before: {}", read_hw());

    // Stream pre-packed frames into a single mksh loop (zero phone-side forks: only builtin `read` + `print`).
    let remote = adb.root_cmd(&touch.injector());
    let mut child = adb
        .adb()
        .args(["shell", &remote])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .context("spawning high-rate evdev injector")?;
    let mut stdin = child.stdin.take().ok_or_else(|| anyhow!("missing injector stdin"))?;

    if unlock {
        let u_down = format!(
            "{}{}{}{}{}{}{}{}\n",
            pack_evdev_octal(3, 47, 0),
            pack_evdev_octal(3, 57, 4241),
            pack_evdev_octal(3, 53, touch.x(2048)),
            pack_evdev_octal(3, 54, touch.y(4080)),
            pack_evdev_octal(3, 48, 8),
            pack_evdev_octal(1, 330, 1),
            pack_evdev_octal(1, 325, 1),
            pack_evdev_octal(0, 0, 0),
        );
        stdin.write_all(u_down.as_bytes())?;
        stdin.flush()?;
        for step in 1..=20i32 {
            std::thread::sleep(Duration::from_millis(8));
            let uy = touch.y(4080 - step * 180);
            let mv = format!("{}{}\n", pack_evdev_octal(3, 54, uy), pack_evdev_octal(0, 0, 0));
            stdin.write_all(mv.as_bytes())?;
            stdin.flush()?;
        }
        let u_up = format!(
            "{}{}{}{}\n",
            pack_evdev_octal(3, 57, -1),
            pack_evdev_octal(1, 330, 0),
            pack_evdev_octal(1, 325, 0),
            pack_evdev_octal(0, 0, 0),
        );
        stdin.write_all(u_up.as_bytes())?;
        stdin.flush()?;
        std::thread::sleep(Duration::from_millis(900));
    }

    let position = format!("stat -c \"%i %s\" {log_path}");
    let before = log_position(&adb.root_ok(&format!("{position}\n"), "reading benchmark boundary")?)?;
    let total_steps = (seconds as usize).saturating_mul(hz as usize);
    let interval = Duration::from_nanos(1_000_000_000 / u64::from(hz));
    let y = touch.y(2048);
    let mut x = touch.x(3400);
    let mut dir = -step;
    let mut reversals = 0;
    let mut rebases = 0;
    let mut missed = 0;
    let mut max_late = Duration::ZERO;

    // Finger down
    let down = format!(
        "{}{}{}{}{}{}{}{}\n",
        pack_evdev_octal(3, 47, 0),
        pack_evdev_octal(3, 57, 4242),
        pack_evdev_octal(3, 53, x),
        pack_evdev_octal(3, 54, y),
        pack_evdev_octal(3, 48, 8),
        pack_evdev_octal(1, 330, 1),
        pack_evdev_octal(1, 325, 1),
        pack_evdev_octal(0, 0, 0),
    );
    stdin.write_all(down.as_bytes())?;
    stdin.flush()?;

    let start = Instant::now();
    let mut target = start + interval;
    for _ in 0..total_steps {
        if drag_move(&mut x, &mut dir, edges) {
            reversals += 1;
        }
        let mv = format!("{}{}\n", pack_evdev_octal(3, 53, x), pack_evdev_octal(0, 0, 0));
        pace(target);
        stdin.write_all(mv.as_bytes())?;
        stdin.flush()?;
        let sent = Instant::now();
        let late = sent.saturating_duration_since(target);
        max_late = max_late.max(late);
        missed += late.as_nanos() / interval.as_nanos();
        if drag_rebase(late, interval) {
            target = sent;
            rebases += 1;
        }
        target += interval;
    }
    let elapsed = start.elapsed();

    // Finger up
    let up = format!(
        "{}{}{}{}\n",
        pack_evdev_octal(3, 57, -1),
        pack_evdev_octal(1, 330, 0),
        pack_evdev_octal(1, 325, 0),
        pack_evdev_octal(0, 0, 0),
    );
    stdin.write_all(up.as_bytes())?;
    stdin.flush()?;
    drop(stdin);
    let status = child.wait()?;
    if !status.success() {
        bail!("evdev injector exited with {status}");
    }
    println!(
        "injected {total_steps} touch moves in {} ms ({:.1} Hz)",
        elapsed.as_millis(),
        total_steps as f64 / elapsed.as_secs_f64()
    );
    println!("host injector: step {step}, {reversals} reversals, {missed} missed slots, {rebases} rebases, max late {:.3} ms", max_late.as_secs_f64()*1000.0);

    let snapshot = adb.exec_out(&adb.root_cmd(&format!("{position} && cat {log_path}")))?.wait_with_output()?;
    if !snapshot.status.success() {
        bail!("reading benchmark log failed with {}", snapshot.status);
    }
    let (log, gesture) = bench_snapshot(before, &snapshot.stdout)?;
    println!("after:  {}", read_hw());
    if let Some(path) = save {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).with_context(|| parent.display().to_string())?;
            }
        }
        fs::write(path, log).with_context(|| path.display().to_string())?;
        println!("saved {} lines to {}", log.iter().filter(|&&b| b == b'\n').count(), path.display());
    }
    let gesture = String::from_utf8_lossy(gesture);
    println!("{}", bench_scanout(&gesture));
    if let Some(summary) = bench_swaps(&gesture) {
        println!("{summary}");
    }
    println!("gesture: {} distinct >50 ms present warnings (rate-limited)", present_warnings(&gesture));
    println!("\n=== gesture scanout and delivery latency ===");
    let lines: Vec<&str> = gesture
        .lines()
        .filter(|l| {
            l.contains("the scanout: ")
                || l.contains("ikernel: scanout: ")
                || present_warning(l)
                || (l.contains("gpu-host: delivery") && l.contains("backboardd"))
        })
        .collect();
    for l in lines {
        println!("{l}");
    }
    Ok(())
}

// ---------------------------------------------------------------- the command

pub fn main(serial: Option<&str>, command: Command) -> Result<i32> {
    if let Command::UpdateV54 { local, check } = &command {
        if serial.is_some() {
            bail!("choose --local or --serial");
        }
        return prepare_v54::upgrade::update(local, *check).map(|_| 0);
    }
    if let Command::OldV54 { local, remove } = &command {
        if serial.is_some() {
            bail!("choose --local or --serial");
        }
        return prepare_v54::upgrade::old(local, *remove).map(|_| 0);
    }
    if let Command::Storage { local: Some(stage), gib, auto, json } = &command {
        if serial.is_some() {
            bail!("choose --local or --serial");
        }
        let change = if *auto { Some(0) } else { gib.map(|n| n.get()) };
        return prepare_v54::storage::local(stage, change, *json).map(|_| 0);
    }
    if let Command::TransitionEvidence { path } = &command {
        return transitions::evidence::report(path).map(|_| 0);
    }
    if let Command::FirmwareBackup { local: Some(stage), .. } = &command {
        if serial.is_some() {
            bail!("choose --local or --serial");
        }
        return backup::local_digest(stage).map(|_| 0);
    }
    if let Command::FirmwareOffload { local: Some(stage), verified: Some(record), archive, restore, check } = &command {
        if serial.is_some() || archive != Path::new("-") || *check {
            bail!("invalid local firmware offload");
        }
        return backup::local_offload(stage, record, *restore).map(|_| 0);
    }
    if let Command::SelectV54 { local: Some(stage), build } = &command {
        if serial.is_some() {
            bail!("choose --local or --serial");
        }
        return prepare_v54::upgrade::select(stage, build).map(|_| 0);
    }
    if let Command::UpgradeV54 { local: Some(stage), build, .. } = &command {
        if serial.is_some() {
            bail!("choose --local or --serial");
        }
        return prepare_v54::upgrade::prepare(stage, build.as_deref().context("missing --build")?).map(|_| 0);
    }
    if let Command::PrepareV54 { local: Some(stage), check, repair, firmware, build, .. } = &command {
        if serial.is_some() {
            bail!("choose --local or --serial");
        }
        return prepare_v54::local_for_build(stage, firmware.as_deref(), build.as_deref(), *check, *repair).map(|_| 0);
    }
    if let Command::Stage { dir, .. } = &command {
        // the files are read before the phone is asked anything
        stage_files(dir)?;
    }
    let update_items = if let Command::Update {
        gpuhost,
        ikernel,
        xnuhost,
        runtime_files,
        registry,
        bundle,
        ultra_island,
    } = &command
    {
        Some(collect_update_items(
            gpuhost.as_deref(),
            ikernel.as_deref(),
            xnuhost.as_deref(),
            runtime_files,
            registry.as_deref(),
            bundle.as_deref(),
            ultra_island.as_deref(),
        )?)
    } else {
        None
    };
    let allow_treble = matches!(
        &command,
        Command::Stage { allow_treble: true, .. }
            | Command::PrepareV54 { allow_treble: true, .. }
            | Command::Bench { allow_treble: true, .. }
            | Command::RepairSetupSeed { allow_treble: true }
            | Command::Companion { allow_treble: true, .. }
    );
    let adb = connect_with_treble(serial, allow_treble)?;
    match command {
        Command::UpdateV54 { .. } => unreachable!("on-device update handled before connecting to adb"),
        Command::OldV54 { .. } => unreachable!("on-device cleanup handled before connecting to adb"),
        Command::Stage { dir, .. } => stage(&adb, &dir).map(|_| 0),
        Command::Clockcheck { from } => clockcheck::run(&adb, &from, clockcheck::Check::Clock).map(|_| 0),
        Command::Aiocheck { from } => clockcheck::run(&adb, &from, clockcheck::Check::Aio).map(|_| 0),
        Command::Ipccheck { from } => clockcheck::run(&adb, &from, clockcheck::Check::Ipc).map(|_| 0),
        Command::Backportcheck { from } => clockcheck::backports(&adb, &from).map(|_| 0),
        Command::Netbench { from } => netbench::run(&adb, &from).map(|_| 0),
        Command::PrepareV54 { check, repair, firmware, build, .. } => {
            prepare_v54::remote_with_options(&adb, firmware.as_deref(), build.as_deref(), check, repair).map(|_| 0)
        }
        Command::Backup { out } => backup::run(&adb, &out).map(|_| 0),
        Command::FirmwareBackup { out, .. } => backup::firmware(&adb, &out.context("missing --out")?).map(|_| 0),
        Command::FirmwareOffload { archive, restore, check, .. } => {
            backup::offload(&adb, &archive, restore, check).map(|_| 0)
        }
        Command::SelectV54 { build, .. } => {
            adb.refuse_in_session()?;
            refuse_running(&adb)?;
            let cmd = format!("{PHONE_TOOL} phone ikernel select-v54 {build} --local {}", crate::adb::STAGE);
            print!("{}", adb.root_ok(&cmd, "selecting the native V54 installation")?);
            Ok(0)
        }
        Command::UpgradeV54 { firmware, profile, .. } => {
            prepare_v54::upgrade::remote(&adb, &firmware.context("missing --firmware")?, profile.as_deref()).map(|_| 0)
        }
        Command::CleanV54 { firmware, profile, check } => {
            prepare_v54::upgrade::clean(&adb, &firmware, profile.as_deref(), check).map(|_| 0)
        }
        Command::Storage { gib, auto, json, .. } => {
            let mut cmd = format!("{PHONE_TOOL} phone ikernel storage --local {}", crate::adb::STAGE);
            if let Some(size) = gib {
                cmd.push_str(&format!(" --gib {size}"));
            } else if auto {
                cmd.push_str(" --auto");
            }
            if json {
                cmd.push_str(" --json");
            }
            print!("{}", adb.root_ok(&cmd, "native iOS storage")?);
            Ok(0)
        }
        Command::Home { bundles } => home::run(&adb, &bundles).map(|_| 0),
        Command::Companion { pin, restore, .. } => companion::run(&adb, pin.as_deref(), restore.as_deref()).map(|_| 0),
        Command::PrepareRoot { ipsw, rust, min_free_gb, force } => {
            prepare_root(&adb, ipsw.as_deref(), rust, min_free_gb, force).map(|_| 0)
        }
        Command::Run { opts, timeout, program } => run(&adb, &opts, &program, timeout),
        Command::Boot { opts, gpu, extra } => boot(&adb, &opts, gpu, &extra).map(|_| 0),
        Command::Stop => stop(&adb).map(|_| 0),
        Command::RepairSetupSeed { .. } => setup_seed::repair(&adb).map(|_| 0),
        Command::RepairAmbientClock => {
            adb.refuse_in_session()?;
            let reply = adb.root_ok(AMBIENT_CLOCK_REPAIR, "quarantining invalid ambient clock cache")?;
            println!("{}", reply.trim());
            Ok(0)
        }
        Command::ColdGpuCache { restore } => {
            adb.refuse_in_session()?;
            let script = format!("restore={}\n{COLD_GPU_CACHE}", u8::from(restore));
            println!("{}", adb.root_ok(&script, "switching GPU caches")?.trim());
            Ok(0)
        }
        Command::ColdMercuryCache { restore } => mercury_cache::run(&adb, restore).map(|_| 0),
        Command::Status => status(&adb).map(|_| 0),
        Command::Diff { log, timeout, raw, out, program } => {
            diff(&adb, &log, timeout, raw, out.as_deref(), &program).map(|same| if same { 0 } else { 1 })
        }
        Command::Log { file, follow, tail, grep, save } => {
            let name = log_name(&file)?;
            let filter = log::Filter::new(&grep, &[], false, None)?;
            log::log(&adb, &log::Options { file: name.to_string(), tail, follow, save, analyze: false }, filter)
                .map(|_| 0)
        }
        Command::Island => island_status(&adb).map(|_| 0),
        Command::Update { ultra_island, .. } => {
            let mut originals = Vec::new();
            if ultra_island.is_some() {
                island_model(&adb)?;
                originals.push((ISLAND_LIB.trim_start_matches('/').to_owned(), island_sha(&adb)?));
            }
            update_staged(&adb, update_items.as_deref().unwrap(), &originals).map(|_| 0)
        }
        Command::Diag { stacks, save } => diag(&adb, stacks, save.as_deref()).map(|_| 0),
        Command::Transitions(opts) => transitions::run(&adb, opts).map(|_| 0),
        Command::TransitionEvidence { .. } => unreachable!(),
        Command::Bench { seconds, hz, step, save, unlock, .. } => {
            bench(&adb, seconds, hz, step, save.as_deref(), unlock).map(|_| 0)
        }
        Command::SyncV54 {
            devicetree,
            audio_driver,
            camera_provider,
            camera_only,
            camera_lenses,
            gpsd,
            dns,
            ultra_island,
            oneios_app,
        } => sync_v54(
            &adb,
            V54Input {
                devicetree: devicetree.as_deref(),
                audio_driver: audio_driver.as_deref(),
                camera_provider: camera_provider.as_deref(),
                camera_only,
                camera_lenses,
                gpsd: gpsd.as_deref(),
                dns: dns.as_deref(),
                ultra_island: ultra_island.as_deref(),
                oneios_app: oneios_app.as_deref(),
            },
        )
        .map(|_| 0),
    }
}

/// Validates optional `--audio-driver` and `--camera-provider` local artifacts for `sync-v54` and builds their
/// root-staged [`UpdateItem`] entries.
pub fn sync_v54_extra_items(
    audio_driver: Option<&Path>,
    camera_provider: Option<&Path>,
    gpsd: Option<&Path>,
) -> Result<Vec<UpdateItem>> {
    let mut items = Vec::new();
    if let Some(dir) = audio_driver {
        let bin = dir.join("iDroidAudio");
        let plist = dir.join("Info.plist");
        if !bin.is_file() || !plist.is_file() {
            bail!("--audio-driver {} must contain both iDroidAudio and Info.plist", dir.display());
        }
        items.push(UpdateItem {
            local: bin,
            rel: "Library/Audio/Plug-Ins/HAL/iDroidAudio.driver/iDroidAudio".into(),
            sha256: String::new(),
            mode: "0755",
            in_root: true,
        });
        items.push(UpdateItem {
            local: plist,
            rel: "Library/Audio/Plug-Ins/HAL/iDroidAudio.driver/Info.plist".into(),
            sha256: String::new(),
            mode: "0644",
            in_root: true,
        });
    }
    if let Some(provider) = camera_provider {
        if !provider.is_file() {
            bail!("--camera-provider {} is not a file", provider.display());
        }
        items.push(UpdateItem {
            local: provider.to_path_buf(),
            rel: "System/Library/MediaCapture/ISP.mediacapture".into(),
            sha256: String::new(),
            mode: "0755",
            in_root: true,
        });
    }
    if let Some(gpsd_bin) = gpsd {
        if !gpsd_bin.is_file() {
            bail!("--gpsd {} is not a file", gpsd_bin.display());
        }
        items.push(UpdateItem {
            local: gpsd_bin.to_path_buf(),
            rel: "usr/libexec/ikernel-gpsd".into(),
            sha256: String::new(),
            mode: "0755",
            in_root: true,
        });
    }
    Ok(items)
}

/// Builds the `IdentityProfile` for `sync-v54` from `/data/local/tmp/oneios/config/xnuhost.conf` (when present)
/// and the host phone's `gsm.version.baseband` property when available.
pub fn load_sync_identity_profile(
    conf_text: Option<&str>,
    host_baseband: Option<&str>,
) -> oneios_fwprep::registry::IdentityProfile {
    let mut profile = conf_text.map(oneios_fwprep::registry::IdentityProfile::from_xnuhost_conf).unwrap_or_default();
    // Use the first populated slot, as in xnuhost's native baseband link. An empty slot list
    // supplies no firmware evidence. Keep the value safe for the line-based identity file.
    profile.baseband_version = host_baseband
        .and_then(|raw| raw.split(',').map(str::trim).find(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unknown")))
        .filter(|s| s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic()))
        .map(str::to_owned);
    profile
}

/// Appends the resolved `IdentityProfile` keys (`serial`, `mlb`, `imei`, `model_number`, `udid`, `baseband_version`,
/// etc.) to `System/Library/Caches/idroid/identity`.
pub fn enrich_identity_file(path: &Path, profile: &oneios_fwprep::registry::IdentityProfile) -> Result<()> {
    let mut text = fs::read_to_string(path).with_context(|| path.display().to_string())?;
    profile.append_identity_lines(0x8150, &mut text);
    fs::write(path, text.as_bytes()).with_context(|| path.display().to_string())
}

/// Root shell cleanup for `sync-v54`: removes any stale `Managed Preferences/mobile/com.apple.springboard.plist`
/// (`SBDontLockEver = true`) left by upstream `fwprep install` so the physical Power Button can lock/wake iOS.
pub fn sync_v54_cleanup_script() -> &'static str {
    "set -e\n\
     R=/data/local/tmp/oneios/ikernel-root\n\
     MP=\"$R/private/var/Managed Preferences/mobile/com.apple.springboard.plist\"\n\
     if [ -f \"$MP\" ]; then rm -f \"$MP\"; echo '@@CLEANED managed-springboard-dont-lock'; fi\n\
     for MG in \"$R\"/private/var/containers/Shared/SystemGroup/*/Library/Caches/com.apple.MobileGestalt.plist; do\n\
       if [ -f \"$MG\" ]; then rm -f \"$MG\"; echo '@@CLEANED mobilegestalt-cache'; fi\n\
     done\n"
}

fn sync_native_cellular(conf: &str) -> Result<bool> {
    session_flag(conf, "native-cellular", false)
}

fn session_flag(conf: &str, key: &str, mut enabled: bool) -> Result<bool> {
    for line in conf.lines() {
        // Match xnuhost's boolean values and trim only the outside of the line.
        let Some(value) = line.trim_ascii().strip_prefix(key).and_then(|rest| rest.strip_prefix('=')) else {
            continue;
        };
        enabled = match value {
            "1" | "yes" | "true" => true,
            "0" | "no" | "false" => false,
            _ => bail!("xnuhost.conf: invalid {key} value {value:?}"),
        };
    }
    Ok(enabled)
}

const ISLAND_LIB: &str = "/usr/local/lib/liboneios-ultra-island.dylib";
const ONEIOS_APP_BUNDLE_ID: &str = "org.oneios.ControlCenter";
const ONEIOS_APP_ROOT_REL: &str = "Applications/OneiOS.app";
const CACHE_UUID_READ: &str = r#"C=/data/local/tmp/oneios/ikernel-root/private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld
UUID=$(dd if="$C/dyld_shared_cache_arm64e" bs=1 skip=88 count=16 2>/dev/null | od -An -tx1 | tr -d ' \n')"#;
const UUID_24B156: &str = "78b55cff20f43a3981afb6530b7e9789";

fn validate_island_header(header: &[u8]) -> Result<()> {
    // Little-endian mach_header_64, CPU_TYPE_ARM64, ARM64E, MH_DYLIB.
    if header.len() < 32
        || header[..4] != 0xfeedfacfu32.to_le_bytes()
        || header[4..8] != 0x0100000cu32.to_le_bytes()
        || header[8] != 2
        || header[12..16] != 6u32.to_le_bytes()
    {
        bail!("--ultra-island requires an arm64e Mach-O dylib");
    }
    Ok(())
}

/// Validates a 32-byte Mach-O header for `OneiOS.app/OneiOS`: little-endian `mach_header_64`
/// (`0xfeedfacf`), `CPU_TYPE_ARM64` (`0x0100000c`), `CPU_SUBTYPE_ARM64E` (`2`), `MH_EXECUTE` (`2`).
pub fn validate_oneios_app_header(header: &[u8]) -> Result<()> {
    if header.len() < 32
        || header[..4] != 0xfeedfacfu32.to_le_bytes()
        || header[4..8] != 0x0100000cu32.to_le_bytes()
        || header[8] != 2
        || header[12..16] != 2u32.to_le_bytes()
    {
        bail!("--oneios-app requires an arm64e Mach-O MH_EXECUTE binary at <DIR>/OneiOS");
    }
    Ok(())
}

/// Validates a local `OneiOS.app` bundle directory (`OneiOS` arm64e `MH_EXECUTE` + `Info.plist`)
/// and collects all regular files in deterministic order as root-staged [`UpdateItem`] entries.
pub fn collect_oneios_app_items(bundle_dir: &Path) -> Result<Vec<UpdateItem>> {
    use std::io::Read;
    if !bundle_dir.is_dir() {
        bail!("--oneios-app {} is not a directory", bundle_dir.display());
    }
    let bin = bundle_dir.join("OneiOS");
    if !bin.is_file() {
        bail!("--oneios-app {} is missing OneiOS executable", bundle_dir.display());
    }
    let mut header = [0u8; 32];
    fs::File::open(&bin)
        .and_then(|mut f| f.read_exact(&mut header))
        .with_context(|| format!("reading --oneios-app Mach-O header from {}", bin.display()))?;
    validate_oneios_app_header(&header)?;

    let plist = bundle_dir.join("Info.plist");
    if !plist.is_file() {
        bail!("--oneios-app {} is missing Info.plist", bundle_dir.display());
    }

    fn walk(base: &Path, rel: &str, out: &mut Vec<String>) -> Result<()> {
        let dir = if rel.is_empty() { base.to_path_buf() } else { base.join(rel) };
        for entry in fs::read_dir(&dir).with_context(|| dir.display().to_string())? {
            let entry = entry?;
            let name =
                entry.file_name().into_string().map_err(|n| anyhow!("{}: non-UTF-8 entry {n:?}", dir.display()))?;
            let child_rel = if rel.is_empty() { name } else { format!("{rel}/{name}") };
            let meta = fs::symlink_metadata(entry.path())?;
            if meta.is_dir() {
                walk(base, &child_rel, out)?;
            } else if meta.is_file() {
                out.push(child_rel);
            } else {
                bail!("--oneios-app {}: unsupported non-regular entry {}", bundle_dir_display(base), child_rel);
            }
        }
        Ok(())
    }
    fn bundle_dir_display(p: &Path) -> std::path::Display<'_> {
        p.display()
    }

    let mut rels = Vec::new();
    walk(bundle_dir, "", &mut rels)?;
    rels.sort();

    let mut items = Vec::with_capacity(rels.len());
    for rel in rels {
        valid_rel_path(&rel, "OneiOS.app bundle file")?;
        let local = bundle_dir.join(&rel);
        let mode = if rel == "OneiOS" { "0755" } else { "0644" };
        items.push(UpdateItem {
            local,
            rel: format!("{ONEIOS_APP_ROOT_REL}/{rel}"),
            sha256: String::new(),
            mode,
            in_root: true,
        });
    }
    Ok(items)
}

/// Root shell prep before staging `OneiOS.app`: wipes any stale copy so removed resources do not linger.
pub fn sync_v54_oneios_app_pre_script() -> &'static str {
    "set -e\n\
     R=/data/local/tmp/oneios/ikernel-root\n\
     if pidof xnuhost ikernel >/dev/null 2>&1; then echo '@@REFUSED iOS session is open: stop it before updating'; exit 1; fi\n\
     rm -rf \"$R/Applications/OneiOS.app\"\n"
}

/// Root shell finalize after staging `OneiOS.app`: sets `0:0` ownership, `0755` executable / `0644` resources,
/// and deletes stale LaunchServices `.csstore` caches so `lsd` rescans `/Applications/OneiOS.app` on boot.
pub fn sync_v54_oneios_app_post_script() -> &'static str {
    "set -e\n\
     R=/data/local/tmp/oneios/ikernel-root\n\
     APP=\"$R/Applications/OneiOS.app\"\n\
     chown -R 0:0 \"$APP\"\n\
     chmod 0755 \"$APP\" \"$APP/OneiOS\"\n\
     find \"$R/private/var\" -name '*LaunchServices*.csstore' -delete 2>/dev/null || true\n\
     echo '@@ONEIOS_APP_STAGED'\n"
}

/// Adds `bundle_id` on a new last Home Screen page, so existing icons and widgets keep their slots.
/// If the app is already placed (including the Dock or a folder) or no pages have been saved, returns the original
/// bytes. Preserves the binary or XML encoding.
pub fn pin_bundle_in_icon_state(bytes: &[u8], bundle_id: &str) -> Result<Vec<u8>> {
    use oneios_fwprep::plistx::{marshal_binary, marshal_xml_indent, strs, unmarshal};

    let mut plist = unmarshal(bytes).map_err(|e| anyhow!("reading IconState.plist: {e}"))?;
    let root = plist.as_dictionary_mut().context("IconState.plist root must be a dictionary")?;
    let mut stack: Vec<_> = [root.get("buttonBar"), root.get("iconLists")].into_iter().flatten().collect();
    while let Some(node) = stack.pop() {
        if node.as_string() == Some(bundle_id) {
            return Ok(bytes.to_vec());
        }
        if let Some(arr) = node.as_array() {
            stack.extend(arr);
        } else if let Some(dict) = node.as_dictionary() {
            stack.extend([dict.get("buttonBar"), dict.get("iconLists")].into_iter().flatten());
        }
    }
    let Some(icon_lists) = root.get_mut("iconLists") else { return Ok(bytes.to_vec()) };
    let pages = icon_lists.as_array_mut().context("IconState.plist iconLists must be an array")?;
    if pages.is_empty() {
        return Ok(bytes.to_vec());
    }
    if pages.iter().any(|page| page.as_array().is_none()) {
        bail!("IconState.plist pages must be arrays");
    }
    pages.push(strs(&[bundle_id]));

    if bytes.starts_with(b"bplist") {
        marshal_binary(&plist).map_err(|e| anyhow!("encoding IconState.plist: {e}"))
    } else {
        marshal_xml_indent(&plist).map_err(|e| anyhow!("encoding IconState.plist: {e}"))
    }
}

const ISLAND_PREFS: &str = "private/var/mobile/Library/Preferences/com.oneios.island.plist";

fn island_model(adb: &Adb) -> Result<String> {
    let model = adb.root_ok("getprop ro.product.model", "reading Ultra model")?;
    let uuid = adb.root_ok(&format!("set -e\n{CACHE_UUID_READ}\necho \"$UUID\""), "reading dyld cache UUID")?;
    validate_island_target(model.trim(), uuid.trim())?;
    Ok(model.trim().to_owned())
}

fn island_sha(adb: &Adb) -> Result<String> {
    adb.refuse_in_session()?;
    let path = format!("{}/ikernel-root{ISLAND_LIB}", crate::adb::STAGE);
    let response = adb.root_ok(
        &format!(
            r#"set -e
pidof xnuhost ikernel >/dev/null 2>&1 && exit 1
f={path}
[ -f "$f" ] && [ ! -L "$f" ] && [ "$(realpath "$f")" = "$f" ] || exit 1
sha256sum "$f""#
        ),
        "checking installed Ultra Island dylib in the stopped guest",
    )?;
    let hash = response.split_whitespace().next().unwrap_or_default();
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid installed Ultra Island hash");
    }
    Ok(hash.to_owned())
}

fn island_preferences(bytes: &[u8]) -> Result<String> {
    if bytes.is_empty() {
        return Ok("no saved Island preferences".into());
    }
    let value = oneios_fwprep::plistx::unmarshal(bytes).ok().context("invalid Island preferences")?;
    let d = value.as_dictionary().context("expected Island preferences dictionary")?;
    let mode = d
        .get("mode")
        .and_then(|v| v.as_string())
        .filter(|m| matches!(*m, "standard" | "off" | "punch_dot"))
        .unwrap_or("unknown");
    let number = |key: &str| {
        d.get(key)
            .and_then(|v| v.as_real().or_else(|| v.as_signed_integer().map(|x| x as f64)))
            .filter(|v| v.is_finite())
            .map_or_else(|| "unknown".into(), |n| n.to_string())
    };
    // NSNumber.boolValue accepts both CFBoolean and numeric plists.
    let hide = d
        .get("hideActive")
        .and_then(|v| {
            v.as_boolean()
                .or_else(|| v.as_signed_integer().map(|n| n != 0))
                .or_else(|| v.as_real().filter(|n| n.is_finite()).map(|n| n != 0.0))
        })
        .map_or_else(|| "unknown".into(), |h| h.to_string());
    Ok(format!(
        "mode={mode} topOffsetPt={} compactScale={} hideActive={hide}",
        number("topOffsetPt"),
        number("compactScale")
    ))
}

fn island_status(adb: &Adb) -> Result<()> {
    let hash = island_sha(adb)?;
    const MAX: usize = 64 * 1024;
    let path = format!("{}/ikernel-root/{ISLAND_PREFS}", crate::adb::STAGE);
    let command = format!(
        r#"set -e
pidof xnuhost ikernel >/dev/null 2>&1 && exit 1
f={path}
[ -e "$f" ] || exit 0
[ -f "$f" ] && [ ! -L "$f" ] && [ "$(realpath "$f")" = "$f" ] || exit 1
exec 3<"$f"
[ "$(readlink /proc/$$/fd/3)" = "$f" ] || exit 1
head -c {} <&3"#,
        MAX + 1
    );
    let output = adb.exec_out(&adb.root_cmd(&command))?.wait_with_output()?;
    if !output.status.success() || output.stdout.len() > MAX {
        bail!("cannot read saved Island preferences from the stopped guest");
    }
    println!("Ultra Island sha256={hash}\n{}", island_preferences(&output.stdout)?);
    Ok(())
}

fn validate_island_target(model: &str, uuid: &str) -> Result<()> {
    if !["SM-S928", "SM-S938", "SM-S948"].iter().any(|prefix| model.starts_with(prefix)) {
        bail!("--ultra-island requires SM-S928, SM-S938 or SM-S948, got {model:?}");
    }
    if uuid != UUID_24B156 {
        bail!("--ultra-island requires a readable 24B156 dyld cache, got UUID {uuid:?}");
    }
    Ok(())
}

fn inject_island(bytes: &[u8], model: &str) -> Result<Vec<u8>> {
    configure_island(bytes, IslandInstall::Manual(model))?.context("no SpringBoard configuration")
}

enum IslandInstall<'a> {
    Manual(&'a str),
    Home { model: Option<&'a str>, installed: bool },
}

fn home_grid_model(model: &str) -> bool {
    model.starts_with("SM-S928") || model == "Mi A3"
}

// A runtime may supply the same signed helper for the Home grid alone.
// Never take ownership of a user's separately installed Island or preferences.
fn configure_island(bytes: &[u8], install: IslandInstall<'_>) -> Result<Option<Vec<u8>>> {
    use oneios_fwprep::plistx::{dict, marshal_binary, s, unmarshal};
    let mut plist = unmarshal(bytes).map_err(|e| anyhow!("reading launchd.plist: {e}"))?;
    let jobs = plist
        .as_dictionary_mut()
        .and_then(|d| d.get_mut("LaunchDaemons"))
        .and_then(|v| v.as_dictionary_mut())
        .context("launchd.plist requires a LaunchDaemons dictionary")?;
    let job = jobs
        .iter_mut()
        .filter_map(|(_, v)| v.as_dictionary_mut())
        .find(|d| d.get("Label").and_then(|v| v.as_string()) == Some("com.apple.SpringBoard"))
        .context("launchd.plist requires a com.apple.SpringBoard job dictionary")?;
    if !job.contains_key("EnvironmentVariables") {
        job.insert("EnvironmentVariables".into(), dict([]));
    }
    let env = job
        .get_mut("EnvironmentVariables")
        .and_then(|v| v.as_dictionary_mut())
        .context("SpringBoard EnvironmentVariables must be a dictionary")?;
    let key = "DYLD_INSERT_LIBRARIES";
    let existing = env
        .get(key)
        .map(|v| v.as_string().context("SpringBoard DYLD_INSERT_LIBRARIES must be a string"))
        .transpose()?
        .unwrap_or_default();
    let managed = env.get("ONEIOS_HOME_GRID_ONLY").and_then(|v| v.as_string()) == Some("1");
    let model = match install {
        IslandInstall::Manual(model) => Some(model),
        IslandInstall::Home { model, installed } => {
            let eligible = model.filter(|m| home_grid_model(m));
            if !managed
                && (eligible.is_none()
                    || installed
                    || existing.split(':').any(|s| s == ISLAND_LIB)
                    || env.contains_key("ONEIOS_HOME_GRID")
                    || env.contains_key("ONEIOS_ULTRA_MODEL"))
            {
                return Ok(None);
            }
            eligible
        }
    };
    let mut libs = Vec::new();
    for lib in existing.split(':').filter(|lib| *lib != ISLAND_LIB).chain(model.map(|_| ISLAND_LIB)) {
        if !lib.is_empty() && !libs.contains(&lib) {
            libs.push(lib);
        }
    }
    if libs.is_empty() {
        env.remove(key);
    } else {
        env.insert(key.into(), s(&libs.join(":")));
    }
    if let Some(model) = model {
        env.insert("ONEIOS_ULTRA_MODEL".into(), s(model));
    } else {
        env.remove("ONEIOS_ULTRA_MODEL");
    }
    if matches!(install, IslandInstall::Home { .. }) {
        env.insert("ONEIOS_HOME_GRID_ONLY".into(), s("1"));
        env.insert("ONEIOS_HOME_GRID".into(), s(if model.is_some() { "1" } else { "0" }));
    } else if managed {
        env.remove("ONEIOS_HOME_GRID_ONLY");
    }
    marshal_binary(&plist).map(Some).map_err(|e| anyhow!("encoding launchd.plist: {e}"))
}

/// Syncs all hosted OneiOS iPhone18,2 (V54AP, 24B156) patches to `/data/local/tmp/oneios/ikernel-root`:
/// 1. Pulls `/data/local/tmp/oneios/config/xnuhost.conf` (`identity-*`) and host `gsm.version.baseband`, then
///    rebuilds V54AP `registry.bin` (exclaves stripped, sRGB gamut, 256-byte linear display pipe, `AppleARMBacklight`,
///    `AppleSPUHapticsAudioDriver`, OLED/AOD properties, optional `/baseband` IMEI and firmware version, serial/MLB/model)
///    and enriches `System/Library/Caches/idroid/identity`.
/// 2. Pulls existing preferences, `disabled.plist`, and `System/Library/xpc/launchd.plist`, merges hosted
///    `prefs.toml` (including Always-On Display + `Preferences` watchdog exemptions + clearing `SBDontLockEver`) +
///    `launchd.rs` disables + `ensure_own_jobs()` (`dev.idroid.dns` & `dev.idroid.installd`), and stages them back
///    atomically with SHA-256 verification. CommCenter and its mobile helper are enabled when the session
///    configuration sets `native-cellular=1`. Re-run this command after changing that setting.
/// 3. Rebuilds the V54 rear groups and front camera from the saved original for 1080p NV12 preview
///    and 12 MP stills, and seeds JPEG only if Camera has no saved format.
/// 4. Optionally stages `Library/Audio/Plug-Ins/HAL/iDroidAudio.driver/{iDroidAudio,Info.plist}` and
///    `System/Library/MediaCapture/ISP.mediacapture`.
/// 5. Applies the verified 24B156 `-[CADisplayMode preferredScale]` @3x patch to `dyld_shared_cache_arm64e.01`
///    (gated on UUID `78b55cff20f43a3981afb6530b7e9789` and exact original/patched words).
struct V54Input<'a> {
    camera_only: bool,
    devicetree: Option<&'a Path>,
    audio_driver: Option<&'a Path>,
    camera_provider: Option<&'a Path>,
    camera_lenses: CameraLenses,
    gpsd: Option<&'a Path>,
    dns: Option<&'a Path>,
    ultra_island: Option<&'a Path>,
    oneios_app: Option<&'a Path>,
}

fn dns_payload(path: &Path) -> Result<Vec<u8>> {
    let binary = fs::read(path).with_context(|| format!("reading --dns {}", path.display()))?;
    if validate_oneios_app_header(&binary).is_err() {
        bail!("--dns requires an arm64e Mach-O executable");
    }
    let slices = oneios_tweaks::macho::describe(&binary).map_err(|e| anyhow!("--dns signature: {e}"))?;
    if !matches!(slices.as_slice(), [s] if s.identifier=="idroid-dns")
        || !binary.windows(DNS_UDP_MARKER.len()).any(|w| w == DNS_UDP_MARKER.as_bytes())
    {
        bail!("--dns requires the UDP-only idroid-dns from 'oneios-tool build ikernel guest --guest-parts dns'");
    }
    Ok(binary)
}

// This backend only enumerates characteristics. Never borrow an Android
// CameraService client or open a stream while preparing an inactive root.
const CAMERA_INVENTORY: &str = r#"
if pidof xnuhost ikernel >/dev/null 2>&1; then exit 2; fi
ctl=/data/local/tmp/oneios/runtime/bin/camctl
[ ! -L "$ctl" ] || exit 2
if [ ! -x "$ctl" ] || ! grep -aFq oneios-camera-v1 "$ctl"; then
    echo @@NO_INVENTORY
    exit 0
fi
exec toybox timeout -k 1 12 "$ctl" --backend hal inventory
"#;

fn camera_lens_map(
    model: &str,
    mode: CameraLenses,
    inventory: Option<&str>,
) -> Result<std::collections::HashMap<String, oneios_fwprep::camera::CameraLens>> {
    let s24 = model.starts_with(DEFAULT_MODELS);
    if mode == CameraLenses::S24 || (mode == CameraLenses::Auto && inventory.is_none() && s24) {
        if !s24 {
            bail!("--camera-lenses s24 requires an SM-S928");
        }
        eprintln!("sync-v54 camera: using the SM-S928 baseline lens map");
        return Ok(oneios_fwprep::camera::s24_ultra_default_lenses());
    }
    let records = inventory.context("stage a matching runtime/bin/camctl with HAL inventory support first")?;
    let mut lenses = oneios_fwprep::camera_inventory::parse_inventory(records)
        .map_err(|e| anyhow!("invalid HAL camera inventory: {e}"))?;
    // A busy or partially enumerated logical group must not quietly remove a
    // real S24 lens. Other Samsung models can have fewer physical cameras.
    let roles: Vec<_> = records.split_whitespace().filter_map(|v| v.strip_prefix("role=")).collect();
    if s24 && !["ultrawide", "tele3", "tele5"].iter().all(|r| roles.contains(r)) {
        bail!("incomplete SM-S928 camera inventory, preserve the current profile or use --camera-lenses s24");
    }
    if model.starts_with("SM-S948") {
        oneios_fwprep::camera::normalize_s26_ultra_stills(&mut lenses);
    }
    eprintln!("sync-v54 camera: HAL roles {}", roles.join(", "));
    Ok(lenses)
}

const V54_CAMERA: &str = "System/Library/PrivateFrameworks/CMCapture.framework/V54/AVCaptureSession.plist";

fn camera_profile_item(adb: &Adb, camera_lenses: CameraLenses, source: &[u8], work: &Path) -> Result<UpdateItem> {
    let model = adb.root_ok("getprop ro.product.model", "reading camera model")?;
    let raw = if camera_lenses == CameraLenses::S24 {
        None
    } else {
        let result = adb.root(CAMERA_INVENTORY)?;
        if !result.ok() {
            bail!("camctl HAL enumeration failed (status {}), leaving the profile unchanged", result.status);
        }
        (result.out.trim() != "@@NO_INVENTORY").then_some(result.out)
    };
    let lenses = camera_lens_map(model.trim(), camera_lenses, raw.as_deref())?;
    let patched = oneios_fwprep::camera::configure_camera_profile(source, &lenses, model.trim())
        .map_err(|e| anyhow!("configure_camera_profile(V54): {e}"))?;
    let cam_out = work.join("AVCaptureSession.patched.plist");
    fs::write(&cam_out, &patched)?;
    Ok(UpdateItem { local: cam_out, rel: V54_CAMERA.into(), sha256: String::new(), mode: "0644", in_root: true })
}

fn sync_v54(adb: &Adb, input: V54Input<'_>) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let V54Input {
        devicetree,
        audio_driver,
        camera_provider,
        camera_only,
        camera_lenses,
        gpsd,
        dns,
        ultra_island,
        oneios_app,
    } = input;
    let dns_binary = dns.map(dns_payload).transpose()?;
    let island = if let Some(path) = ultra_island {
        use std::io::Read;
        let mut header = [0; 32];
        fs::File::open(path)
            .and_then(|mut f| f.read_exact(&mut header))
            .with_context(|| format!("reading --ultra-island Mach-O header from {}", path.display()))?;
        validate_island_header(&header)?;
        Some((path, island_model(adb)?))
    } else {
        None
    };
    let oneios_app_items = match oneios_app {
        Some(dir) => collect_oneios_app_items(dir)?,
        None => Vec::new(),
    };
    let extra_items = sync_v54_extra_items(audio_driver, camera_provider, gpsd)?;
    let work = std::env::temp_dir().join(format!("oneios-sync-v54-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    fs::DirBuilder::new().mode(0o700).create(&work)?;
    struct WorkGuard<'a>(&'a Path);
    impl Drop for WorkGuard<'_> {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(self.0);
        }
    }
    let _guard = WorkGuard(&work);
    if camera_only {
        use crate::adb::STAGE;
        // A pending guest refresh would overwrite both camera files on the next switch.
        let check = adb.root_ok(
            &format!("{STAGE}/runtime/bin/oneios-tool phone ikernel prepare-v54 --local {STAGE} --check"),
            "checking for a pending V54 guest update",
        )?;
        if check.contains("V54 guest update") {
            bail!("run phone ikernel prepare-v54 before --camera-only to apply the pending guest update");
        }
        let cmd = format!(
            "f={STAGE}/ikernel-root/{V54_CAMERA}.idroid-original\n\
            [ -f \"$f\" ] && [ ! -L \"$f\" ] && [ \"$(stat -c %s \"$f\")\" -le 16777216 ] && cat \"$f\""
        );
        let original = adb.exec_out(&adb.root_cmd(&cmd))?.wait_with_output()?;
        if !original.status.success() || original.stdout.is_empty() {
            bail!("--camera-only requires the original V54 profile saved by a full sync");
        }
        let mut items = extra_items;
        items.push(camera_profile_item(adb, camera_lenses, &original.stdout, &work)?);
        for item in &mut items {
            item.sha256 = sha256_file_local(&item.local)?;
        }
        return update_staged(adb, &items, &[]);
    }
    let root_tmp = work.join("root");
    let idroid_dir = root_tmp.join("System/Library/Caches/idroid");
    let cs_dir = root_tmp.join("System/Library/CoreServices");
    let xpc_dir = root_tmp.join("System/Library/xpc");
    let libexec_dir = root_tmp.join("usr/libexec");
    let var_dir = root_tmp.join("private/var");
    let prefs_dir = var_dir.join("mobile/Library/Preferences");
    let root_prefs_dir = var_dir.join("root/Library/Preferences");
    let sys_prefs_dir = var_dir.join("preferences");
    let launchd_dir = var_dir.join("db/com.apple.xpc.launchd");
    fs::create_dir_all(&idroid_dir)?;
    fs::create_dir_all(&cs_dir)?;
    fs::create_dir_all(&xpc_dir)?;
    fs::create_dir_all(&libexec_dir)?;
    fs::create_dir_all(&prefs_dir)?;
    fs::create_dir_all(&root_prefs_dir)?;
    fs::create_dir_all(&sys_prefs_dir)?;
    fs::create_dir_all(&launchd_dir)?;

    let pull_dir = format!("{PUSH}-v54pull");
    let pref_files = [
        ".GlobalPreferences.plist",
        "com.apple.springboard.plist",
        "com.apple.frontboard.plist",
        "com.apple.PosterBoard.plist",
        "com.apple.Preferences.plist",
        "com.apple.assistant.support.plist",
        "com.apple.purplebuddy.notbackedup.plist",
    ];
    let v54_cam_rel = V54_CAMERA;
    let launchd_rel = "System/Library/xpc/launchd.plist";

    let mut pull_script = format!(
        "set -e\nR=/data/local/tmp/oneios/ikernel-root\nP={pull_dir}\n\
         if pidof xnuhost ikernel >/dev/null 2>&1; then echo '@@REFUSED iOS session is open: return to One UI first'; exit 1; fi\n\
         [ -d \"$R/System/Library/Caches/idroid\" ] || {{ echo '@@REFUSED no ikernel-root on phone'; exit 1; }}\n\
         rm -rf \"$P\" && mkdir -p \"$P\"\n\
         CONF=/data/local/tmp/oneios/config/xnuhost.conf\n\
         if [ -e \"$CONF\" ]; then cp \"$CONF\" \"$P/xnuhost.conf\"; else touch \"$P/xnuhost.conf\"; fi\n\
         getprop gsm.version.baseband > \"$P/baseband_version\" 2>/dev/null || : > \"$P/baseband_version\"\n\
         cp \"$R/System/Library/CoreServices/SystemVersion.plist\" \"$P/SystemVersion.plist\" 2>/dev/null || true\n\
         if [ -f \"$R/private/var/db/com.apple.xpc.launchd/disabled.plist\" ]; then\n\
           cp \"$R/private/var/db/com.apple.xpc.launchd/disabled.plist\" \"$P/disabled.plist\"\n\
           echo '@@V54_DISABLED_PRESENT'\n\
         fi\n\
         if [ -e \"$R/{CAMERA_PREFS}\" ]; then cp \"$R/{CAMERA_PREFS}\" \"$P/com.apple.camera.plist\"; else echo '@@CAMERA_PREFS_ABSENT'; fi\n\
         if [ -L \"$R/{AIRPLAY_PREFS}\" ]; then echo '@@REFUSED symlink at AirPlay preferences'; exit 1; fi\n\
         if [ -e \"$R/{AIRPLAY_PREFS}\" ]; then\n\
           [ -f \"$R/{AIRPLAY_PREFS}\" ] || exit 1\n\
           digest=$(sha256sum \"$R/{AIRPLAY_PREFS}\" | cut -d' ' -f1)\n\
           echo \"@@AIRPLAY_PREFS $digest\"\n\
         else echo '@@AIRPLAY_PREFS absent'; fi\n\
         cp \"$R/private/var/root/Library/Preferences/.GlobalPreferences.plist\" \"$P/root_GlobalPreferences.plist\" 2>/dev/null || true\n\
         cp \"$R/private/var/preferences/.GlobalPreferences.plist\" \"$P/sys_GlobalPreferences.plist\" 2>/dev/null || true\n\
         LP=\"$R/{launchd_rel}\"\n\
         if [ -f \"$LP\" ]; then\n\
           [ -f \"$LP.oneios-bak\" ] || cp \"$LP\" \"$LP.oneios-bak\"\n\
           cp \"$LP\" \"$P/launchd.plist\"\n\
         fi\n\
         if [ -f \"$R/usr/libexec/idroid-dns\" ]; then\n\
           cp \"$R/usr/libexec/idroid-dns\" \"$P/idroid-dns\"\n\
           echo '@@V54_DNS_PRESENT'\n\
         fi\n\
         CAM=\"$R/{v54_cam_rel}\"\n\
         if [ -f \"$CAM.idroid-original\" ] || [ -f \"$CAM\" ]; then\n\
           if [ ! -f \"$CAM.idroid-original\" ]; then\n\
             cp \"$CAM\" \"$CAM.idroid-original.part\"\n\
             mv \"$CAM.idroid-original.part\" \"$CAM.idroid-original\"\n\
           fi\n\
           cp \"$CAM.idroid-original\" \"$P/AVCaptureSession.plist\"\n\
         else echo '@@V54_CAMERA_ABSENT'\n\
         fi\n"
    );
    if devicetree.is_none() {
        pull_script += "cp \"$R/System/Library/Caches/idroid/DeviceTree\" \"$P/DeviceTree\"\n";
    }
    for name in pref_files {
        pull_script +=
            &format!("cp \"$R/private/var/mobile/Library/Preferences/{name}\" \"$P/{name}\" 2>/dev/null || true\n");
    }
    let sb_icon_files = ["IconState.plist", "DesiredIconState.plist"];
    if oneios_app.is_some() {
        for name in sb_icon_files {
            pull_script += &format!(
                "cp \"$R/private/var/mobile/Library/SpringBoard/{name}\" \"$P/sb_{name}\" 2>/dev/null || true\n"
            );
        }
    }
    pull_script += "chmod -R 0644 \"$P\"/* 2>/dev/null || true\nchmod 0755 \"$P\"\n";
    let r = adb.root(&pull_script)?;
    if !r.ok() {
        let _ = fs::remove_dir_all(&work);
        bail!("sync-v54 pull failed:\n{}{}", r.out, r.err);
    }

    let dt_path = if let Some(p) = devicetree {
        p.to_path_buf()
    } else {
        let dst = work.join("DeviceTree");
        adb.pull(&format!("{pull_dir}/DeviceTree"), &dst.display().to_string())?;
        dst
    };
    let conf_local = work.join("xnuhost.conf");
    adb.pull(&format!("{pull_dir}/xnuhost.conf"), &conf_local.display().to_string())?;
    let conf_text = fs::read_to_string(&conf_local).with_context(|| conf_local.display().to_string())?;
    let native_cellular = sync_native_cellular(&conf_text)?;
    let bb_local = work.join("baseband_version");
    let host_baseband = adb
        .pull(&format!("{pull_dir}/baseband_version"), &bb_local.display().to_string())
        .ok()
        .and_then(|_| fs::read_to_string(&bb_local).ok());
    let profile = load_sync_identity_profile(Some(&conf_text), host_baseband.as_deref());

    let _ =
        adb.pull(&format!("{pull_dir}/SystemVersion.plist"), &cs_dir.join("SystemVersion.plist").display().to_string());
    if r.out.lines().any(|line| line == "@@V54_DISABLED_PRESENT") {
        adb.pull(&format!("{pull_dir}/disabled.plist"), &launchd_dir.join("disabled.plist").display().to_string())?;
    }
    // Only an explicit absence permits first-run defaults. An adb transfer failure must
    // never replace the saved format, last lens or other Camera preferences.
    let camera_prefs = root_tmp.join(CAMERA_PREFS);
    let original_camera_sha = if r.out.lines().any(|line| line == "@@CAMERA_PREFS_ABSENT") {
        None
    } else {
        adb.pull(&format!("{pull_dir}/com.apple.camera.plist"), &camera_prefs.display().to_string())?;
        Some(sha256_file_local(&camera_prefs)?)
    };
    let _ = adb.pull(
        &format!("{pull_dir}/root_GlobalPreferences.plist"),
        &root_prefs_dir.join(".GlobalPreferences.plist").display().to_string(),
    );
    let _ = adb.pull(
        &format!("{pull_dir}/sys_GlobalPreferences.plist"),
        &sys_prefs_dir.join(".GlobalPreferences.plist").display().to_string(),
    );
    let launchd_local = xpc_dir.join("launchd.plist");
    let has_launchd_plist =
        adb.pull(&format!("{pull_dir}/launchd.plist"), &launchd_local.display().to_string()).is_ok()
            && launchd_local.exists();
    if island.is_some() && !has_launchd_plist {
        bail!("--ultra-island requires a readable {launchd_rel} in ikernel-root");
    }
    if has_launchd_plist {
        let original = format!("{pull_dir}/launchd.plist.orig");
        let out = adb.root_ok(
            &format!(
                "set -e\nORIG=/data/local/tmp/oneios/ikernel-root/{launchd_rel}.orig\n\
                 if [ -f \"$ORIG\" ]; then cp \"$ORIG\" {original}; chmod 0644 {original}; echo present; fi"
            ),
            "copying the original launchd cache",
        )?;
        if out.trim() == "present" {
            adb.pull(&original, &xpc_dir.join("launchd.plist.orig").display().to_string())?;
        }
    }
    let dns_local = libexec_dir.join("idroid-dns");
    if let Some(binary) = dns_binary {
        if !has_launchd_plist {
            bail!("--dns requires a readable {launchd_rel} in ikernel-root");
        }
        // fwprep and the phone must both see the exact bytes that passed preflight.
        fs::write(&dns_local, binary)?;
    } else if r.out.lines().any(|s| s == "@@V54_DNS_PRESENT") {
        // Missing and legacy helpers have different service ownership. A failed
        // pull must never silently turn an installed helper into an absent one.
        adb.pull(&format!("{pull_dir}/idroid-dns"), &dns_local.display().to_string())?;
    }
    let cam_orig_local = work.join("AVCaptureSession.plist");
    let has_v54_cam = !r.out.lines().any(|line| line == "@@V54_CAMERA_ABSENT");
    if has_v54_cam {
        adb.pull(&format!("{pull_dir}/AVCaptureSession.plist"), &cam_orig_local.display().to_string())?;
    } else if camera_provider.is_some() {
        bail!("--camera-provider requires {v54_cam_rel} or its .idroid-original backup");
    }
    for name in pref_files {
        let _ = adb.pull(&format!("{pull_dir}/{name}"), &prefs_dir.join(name).display().to_string());
    }
    let sb_dir = var_dir.join("mobile/Library/SpringBoard");
    let mut pulled_sb_icons = Vec::new();
    if oneios_app.is_some() {
        fs::create_dir_all(&sb_dir)?;
        for name in sb_icon_files {
            let local = sb_dir.join(name);
            if adb.pull(&format!("{pull_dir}/sb_{name}"), &local.display().to_string()).is_ok() && local.is_file() {
                pulled_sb_icons.push((name, local));
            }
        }
    }
    let _ = adb.shell(&format!("rm -rf {pull_dir}"));

    // 1. Rebuild V54AP registry.bin & identity using oneios-fwprep (including xnuhost.conf identity-* & baseband).
    let dt_raw = fs::read(&dt_path).with_context(|| dt_path.display().to_string())?;
    let payload = oneios_fwprep::registry::im4p_payload(&dt_raw).map_err(|e| anyhow!("im4p: {e}"))?;
    let dt = oneios_fwprep::registry::parse_dt(&payload).map_err(|e| anyhow!("parse_dt: {e}"))?;
    let reg = oneios_fwprep::registry::build_registry_with_identity(&dt, true, &profile);
    let reg_bin = oneios_fwprep::registry::serialize_registry(&oneios_fwprep::registry::node_value(&reg));
    let reg_path = idroid_dir.join("registry.bin");
    fs::write(&reg_path, &reg_bin)?;
    oneios_fwprep::identity::write_identity(&idroid_dir, &dt).map_err(|e| anyhow!("write_identity: {e}"))?;
    enrich_identity_file(&idroid_dir.join("identity"), &profile)?;

    // 2. Merge hosted prefs.toml + Wi-Fi defaults + launchd disables + own launchd jobs + camera defaults.
    oneios_fwprep::data::apply_hosted_ios_prefs(&var_dir).map_err(|e| anyhow!("apply_hosted_ios_prefs: {e}"))?;
    oneios_fwprep::data::seed_wifi_config(&var_dir).map_err(|e| anyhow!("seed_wifi_config: {e}"))?;
    oneios_fwprep::launchd::sync_ikernel_daemons(&root_tmp, native_cellular)
        .map_err(|e| anyhow!("sync_ikernel_daemons: {e}"))?;
    if has_launchd_plist {
        oneios_fwprep::launchd::ensure_own_jobs(&root_tmp).map_err(|e| anyhow!("ensure_own_jobs: {e}"))?;
        if dns.is_some() {
            oneios_fwprep::launchd::validate_native_dns(&launchd_local).map_err(|e| anyhow!("--dns: {e}"))?;
        }
    }
    if let Some((_, model)) = &island {
        fs::write(&launchd_local, inject_island(&fs::read(&launchd_local)?, model)?)?;
    }
    oneios_fwprep::camera::default_camera_encoding(&root_tmp).map_err(|e| anyhow!("default_camera_encoding: {e}"))?;
    if adb.root_ok("getprop ro.product.model", "reading camera model")?.trim().starts_with("SM-S948") {
        oneios_fwprep::camera::disable_s26_smart_framing(&root_tmp)
            .map_err(|e| anyhow!("disable_s26_smart_framing: {e}"))?;
    }

    // 3. Stage all updated files into ikernel-root atomically with SHA-256 verification.
    let mut items = vec![
        UpdateItem {
            local: reg_path,
            rel: "System/Library/Caches/idroid/registry.bin".into(),
            sha256: String::new(),
            mode: "0644",
            in_root: true,
        },
        UpdateItem {
            local: idroid_dir.join("identity"),
            rel: "System/Library/Caches/idroid/identity".into(),
            sha256: String::new(),
            mode: "0644",
            in_root: true,
        },
        UpdateItem {
            local: launchd_dir.join("disabled.plist"),
            rel: "private/var/db/com.apple.xpc.launchd/disabled.plist".into(),
            sha256: String::new(),
            mode: "0644",
            in_root: true,
        },
    ];
    let mut original_files = Vec::new();
    // Read this domain directly. It can contain user data and must never
    // pass through the shared, readable pull directory. A failed transfer
    // or a changed hash cannot be interpreted as a missing preference.
    let stamp =
        r.out.lines().find_map(|s| s.strip_prefix("@@AIRPLAY_PREFS ")).context("missing AirPlay snapshot status")?;
    let existing = if stamp == "absent" {
        None
    } else {
        let file = format!("/data/local/tmp/oneios/ikernel-root/{AIRPLAY_PREFS}");
        let cmd = adb.root_cmd(&format!("[ ! -L {file} ] && cat {file}"));
        let raw = adb.exec_out(&cmd)?.wait_with_output()?;
        if !raw.status.success() || hex(&Sha256::digest(&raw.stdout)) != stamp {
            bail!("could not verify the existing AirPlay preferences, leaving them unchanged");
        }
        Some(raw.stdout)
    };
    if let Some(bytes) = airplay_clock_default(existing.as_deref()).map_err(|e| anyhow!("AirPlay clock: {e}"))? {
        if existing.is_some() {
            original_files.push((AIRPLAY_PREFS.into(), stamp.to_owned()));
        }
        let local = root_tmp.join(AIRPLAY_PREFS);
        fs::write(&local, bytes)?;
        items.push(UpdateItem { local, rel: AIRPLAY_PREFS.into(), sha256: String::new(), mode: "0600", in_root: true });
    }
    if original_camera_sha.as_ref() != Some(&sha256_file_local(&camera_prefs)?) {
        if let Some(sha) = original_camera_sha {
            original_files.push((CAMERA_PREFS.into(), sha));
        }
        items.push(UpdateItem {
            local: camera_prefs,
            rel: CAMERA_PREFS.into(),
            sha256: String::new(),
            mode: "0600",
            in_root: true,
        });
    }
    if let Some((artifact, _)) = island {
        items.push(UpdateItem {
            local: artifact.to_owned(),
            rel: ISLAND_LIB.trim_start_matches('/').into(),
            sha256: String::new(),
            mode: "0755",
            in_root: true,
        });
    }
    if dns.is_some() {
        items.push(UpdateItem {
            local: dns_local,
            rel: "usr/libexec/idroid-dns".into(),
            sha256: String::new(),
            mode: "0755",
            in_root: true,
        });
    }
    if has_launchd_plist {
        items.push(UpdateItem {
            local: launchd_local,
            rel: launchd_rel.into(),
            sha256: String::new(),
            mode: "0644",
            in_root: true,
        });
    }
    for name in pref_files {
        items.push(UpdateItem {
            local: prefs_dir.join(name),
            rel: format!("private/var/mobile/Library/Preferences/{name}"),
            sha256: String::new(),
            mode: "0600",
            in_root: true,
        });
    }
    items.push(UpdateItem {
        local: root_prefs_dir.join(".GlobalPreferences.plist"),
        rel: "private/var/root/Library/Preferences/.GlobalPreferences.plist".into(),
        sha256: String::new(),
        mode: "0644",
        in_root: true,
    });
    items.push(UpdateItem {
        local: sys_prefs_dir.join(".GlobalPreferences.plist"),
        rel: "private/var/preferences/.GlobalPreferences.plist".into(),
        sha256: String::new(),
        mode: "0644",
        in_root: true,
    });
    let sc_dir = var_dir.join("preferences/SystemConfiguration");
    for sc_name in NETWORK_SEEDS {
        let local = sc_dir.join(sc_name);
        if local.is_file() {
            items.push(UpdateItem {
                local,
                rel: format!("{NETWORK_DIR}/{sc_name}"),
                sha256: String::new(),
                mode: "0644",
                in_root: true,
            });
        }
    }
    for ff_name in ["CoreLocation.plist", "Andromeda.plist"] {
        let ff = sys_prefs_dir.join("FeatureFlags/Domain").join(ff_name);
        if ff.is_file() {
            items.push(UpdateItem {
                local: ff,
                rel: format!("private/var/preferences/FeatureFlags/Domain/{ff_name}"),
                sha256: String::new(),
                mode: "0644",
                in_root: true,
            });
        }
    }
    if has_v54_cam {
        items.push(camera_profile_item(adb, camera_lenses, &fs::read(&cam_orig_local)?, &work)?);
    }
    items.extend(oneios_app_items);
    for (name, local) in pulled_sb_icons {
        let raw = fs::read(&local).with_context(|| local.display().to_string())?;
        let updated = match pin_bundle_in_icon_state(&raw, ONEIOS_APP_BUNDLE_ID) {
            Ok(updated) => updated,
            Err(e) => {
                eprintln!("left {name} unchanged: {e}");
                continue;
            }
        };
        if updated != raw {
            fs::write(&local, &updated).with_context(|| local.display().to_string())?;
            let rel = format!("private/var/mobile/Library/SpringBoard/{name}");
            original_files.push((rel.clone(), hex(&Sha256::digest(&raw))));
            items.push(UpdateItem { local, rel, sha256: String::new(), mode: "0644", in_root: true });
        }
    }
    items.extend(extra_items);
    for item in &mut items {
        item.sha256 = sha256_file_local(&item.local)?;
    }
    if oneios_app.is_some() {
        let pre = adb.root(sync_v54_oneios_app_pre_script())?;
        if !pre.ok() {
            let _ = fs::remove_dir_all(&work);
            bail!("sync-v54 OneiOS.app clean failed:\n{}{}", pre.out, pre.err);
        }
    }
    update_staged(adb, &items, &original_files)?;
    let _ = fs::remove_dir_all(&work);
    if oneios_app.is_some() {
        let post = adb.root(sync_v54_oneios_app_post_script())?;
        if !post.ok() {
            bail!("sync-v54 OneiOS.app finalize failed:\n{}{}", post.out, post.err);
        }
        for line in post.out.lines() {
            if line.starts_with("@@ONEIOS_APP_") {
                println!("app: {line}");
            }
        }
    }

    // 3b. Clear stale Managed Preferences/mobile/com.apple.springboard.plist (SBDontLockEver = true).
    let cr = adb.root(sync_v54_cleanup_script())?;
    if !cr.ok() {
        bail!("sync-v54 managed-prefs cleanup failed:\n{}{}", cr.out, cr.err);
    }
    for line in cr.out.lines() {
        if line.starts_with("@@CLEANED ") {
            println!("prefs: {line}");
        }
    }

    // 4. Apply 24B156 -[CADisplayMode preferredScale] @3x patch to dyld_shared_cache_arm64e.01 on device
    //    (strictly gated on cache UUID 78b55cff20f43a3981afb6530b7e9789 and original/patched words).
    let patch_script = format!("set -e\n{CACHE_UUID_READ}\nif [ \"$UUID\" != \"{UUID_24B156}\" ]; then\n")
        + r#"    echo "@@CACHE_SKIPPED uuid=$UUID"
    exit 0
fi
SUB="$C/dyld_shared_cache_arm64e.01"
W1=$(dd if="$SUB" bs=1 skip=66705220 count=4 2>/dev/null | od -An -tx1 | tr -d ' \n')
W2=$(dd if="$SUB" bs=1 skip=66705240 count=8 2>/dev/null | od -An -tx1 | tr -d ' \n')
if [ "$W1" = "69008052" ] && [ "$W2" = "680080521f2003d5" ]; then
    echo "@@CACHE_OK already-patched"
    exit 0
fi
if [ "$W1" != "49008052" ] || [ "$W2" != "280080520895889a" ]; then
    echo "@@CACHE_MISMATCH w1=$W1 w2=$W2"
    exit 1
fi
chmod u+w "$SUB"
printf '\151\000\200\122' | dd of="$SUB" bs=1 seek=66705220 count=4 conv=notrunc 2>/dev/null
printf '\150\000\200\122\037\040\003\325' | dd of="$SUB" bs=1 seek=66705240 count=8 conv=notrunc 2>/dev/null
V1=$(dd if="$SUB" bs=1 skip=66705220 count=4 2>/dev/null | od -An -tx1 | tr -d ' \n')
V2=$(dd if="$SUB" bs=1 skip=66705240 count=8 2>/dev/null | od -An -tx1 | tr -d ' \n')
[ "$V1" = "69008052" ] && [ "$V2" = "680080521f2003d5" ] || { echo "@@CACHE_VERIFY_FAIL v1=$V1 v2=$V2"; exit 1; }
sync
echo "@@CACHE_OK patched-3x"
"#;
    let pr = adb.root(&patch_script)?;
    if !pr.ok() {
        bail!("24B156 preferredScale @3x cache patch failed:\n{}{}", pr.out, pr.err);
    }
    for line in pr.out.lines() {
        if line.starts_with("@@CACHE_") {
            println!("cache: {line}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn cold_gpu_cache_preserves_both_runs_and_refuses_double_parking() {
        use std::fs;
        let root = std::env::temp_dir().join(format!("oneios-cold-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let base = root.join("data/.cache");
        let mesa = base.join("mesa_shader_cache");
        fs::create_dir_all(&mesa).unwrap();
        fs::write(mesa.join("warm"), "old").unwrap();
        let run = |restore| {
            let script = super::COLD_GPU_CACHE.replace("/data/local/tmp/oneios", ".");
            std::process::Command::new("sh")
                .args(["-c", &script])
                .env("restore", restore)
                .current_dir(&root)
                .output()
                .unwrap()
                .status
                .success()
        };
        assert!(run("0"));
        assert!(!mesa.exists());
        assert!(!run("0"));
        fs::create_dir(&mesa).unwrap();
        fs::write(mesa.join("trial"), "new").unwrap();
        assert!(run("1"));
        assert_eq!(fs::read(mesa.join("warm")).unwrap(), b"old");
        assert!(fs::read_dir(&base).unwrap().flatten().any(|e| e.path().join("mesa_shader_cache/trial").is_file()));
        assert!(!run("1"));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn module_id_decodes_only_the_gnu_descriptor() {
        use super::module_build_id;
        let note = "04 00 00 00 14 00 00 00 03 00 00 00 47 4e 55 00\n\
                    cb 7b 05 0b 2f fb 62 f3 ad be 08 3c a5 83 12 ef\n9f 0f ab 44";
        assert_eq!(module_build_id(note).as_deref(), Some("cb7b050b2ffb62f3adbe083ca58312ef9f0fab44"));
        assert_eq!(module_build_id(&note.replace("03 00", "01 00")), None);
        assert_eq!(module_build_id(&note[..note.len() - 3]), None);
        assert_eq!(module_build_id(""), None);
    }

    #[cfg(unix)]
    #[test]
    fn panel_sample_keeps_lfd_clients_and_result_without_module_note() {
        let sample = "- client: aod\nscope=normal: scalability=6\n[result]\nscope=normal: LFD freq: 1.0hz ~ 120.0hz\n";
        let script = super::PANEL_SAMPLE.replace("/sys/", "sys/");
        let root = std::env::temp_dir().join(format!("oneios-panel-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir_all(root.join("sys/class/lcd/panel")).unwrap();
        std::fs::write(root.join("sys/class/lcd/panel/vrr_lfd"), sample).unwrap();
        let output = std::process::Command::new("sh").args(["-c", &script]).current_dir(&root).output().unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        assert!(output.status.success());
        assert_eq!(String::from_utf8(output.stdout).unwrap(), format!("vrr_lfd:\n{sample}"));
    }

    #[test]
    fn bench_reversals_clip_at_both_edges_and_keep_original_default() {
        for (step, first, traverse) in [(18, 156, 162), (36, 78, 81), (54, 52, 54), (2900, 1, 1)] {
            let (mut x, mut delta) = (3400, -step);
            for n in 1..=first + traverse {
                assert_eq!(super::drag_move(&mut x, &mut delta, (600, 3500)), n == first || n == first + traverse);
                if n == first {
                    assert_eq!((x, delta), (600, step));
                }
            }
            assert_eq!((x, delta), (3500, -step));
        }
    }

    #[test]
    fn bench_host_stalls_restart_pacing_without_replaying_overdue_moves() {
        use std::time::Duration;
        let period = Duration::from_nanos(8_333_333);
        assert!(!super::drag_rebase(period / 2, period));
        assert!(super::drag_rebase(period / 2 + Duration::from_nanos(1), period));
        assert!(super::drag_rebase(period * 3, period));
    }

    #[test]
    fn bench_boundary_uses_original_bytes_even_with_repeated_lines() {
        let old = b"same\n\xff\r\nsame\n";
        let new = b"current\nsame\n";
        let end = old.len() + new.len();
        let snapshot = [format!("123 {end}\n").as_bytes(), old, new, b"after\n"].concat();
        let (log, gesture) = super::bench_snapshot((123, old.len()), &snapshot).unwrap();
        assert_eq!(gesture, new);
        assert_eq!(log.len(), end);
        assert!(super::bench_snapshot((124, 0), &snapshot).is_err());
        assert!(super::bench_snapshot((123, end + 1), &snapshot).is_err());
        assert!(super::bench_snapshot((123, 0), b"123 10\nshort").is_err());
    }

    #[test]
    fn bench_native_windows_ignore_overlap_and_count_only_reported_warnings() {
        let sample = |stamp, frames, duration, drops, waits| {
            format!(
                "[{stamp}] xnuhost I gpu-host: the scanout: {frames} frames to the panel in {duration} s \
                 (88 presents asked, 88 released, {drops} dropped, {waits} waits for release, 2 held)"
            )
        };
        let warning = "[320029.334] xnuhost I gpu-host: the display: surface 3's present is still in flight after 50 ms (9 so far)";
        let log = [
            sample("319933.391", 1, "39.01", 99, 99),
            sample("319934.397", 78, "1.01", 1, 2),
            sample("319934.397", 78, "1.01", 1, 2),
            sample("319934.897", 999, "1.00", 99, 99),
            "ikernel: scanout: 1060 frames flipped (0 skipped, 0 dropped, 0 ebusy) in 10 s".into(),
            sample("319935.397", 120, "1.00", 3, 4),
            sample("319936.397", 1, "1.00", 99, 99),
            warning.into(),
            warning.into(),
            warning.replace("9 so far", "10 so far"),
            "gpu-host: delivery p99 50 ms".into(),
        ]
        .join("\n");
        assert_eq!(
            super::bench_scanout(&log),
            "scanout: 2 complete windows, 198 frames / 2.01 s, weighted mean 98.51 FPS, \
             lowest window 77.23 FPS (78 frames / 1.01 s ending [319934.397]), 4 dropped, 6 waits for release"
        );
        assert_eq!(super::present_warnings(&log), 2);
    }

    #[test]
    fn swap_reports_exclude_their_own_boundaries() {
        let row = |n, us| format!("ikernel: framebuffer: swaps parsed 42, SwapEnd {n} >12.5ms, {us} max-us\n");
        let edge = row(60, 900000);
        let log = format!("{edge}{}unrelated\n{}{edge}", row(3, 45802), row(1, 40013));
        assert_eq!(
            super::bench_swaps(&log).as_deref(),
            Some("guest SwapEnd: 2 complete windows, 4 >12.5ms, max 45.802 ms")
        );
        assert_eq!(super::bench_swaps(&edge.repeat(2)), None);
        let timed = log.replace(
            ", SwapEnd",
            ", IDFB 0 publications, 3 coalesced, queue 1200 max-us, present 9700 max-us, SwapEnd",
        );
        assert!(super::bench_swaps(&timed)
            .unwrap()
            .ends_with("swap worker: 6 coalesced, peak queue 1.200 ms, peak present 9.700 ms"));
        assert_eq!(super::bench_swaps(&timed.replacen("9700", "bad", 2)), super::bench_swaps(&log));
        assert_eq!(super::bench_swaps(&log.replace("45802", "unknown")), None);
        assert_eq!(super::bench_swaps(&"framebuffer: swaps parsed 42\n".repeat(4)), None);
    }

    #[test]
    fn bench_uses_commit_times_and_excludes_boundary_intervals() {
        let edge = "gpu-host: the scanout: 1 frames to the panel in 1.00 s (idle)";
        let line = "gpu-host: the scanout: 120 frames to the panel in 1.00 s (0 dropped, 0 waits for release, 3 held) commits: 118 intervals, 1000000000 ns, 2 >12.5ms, 1 >20ms, 21121 max-us, 2 unshown";
        let summary = super::bench_scanout(&[edge, line, line, edge].join("\n"));
        assert!(
            summary
                .ends_with("KMS commits: 118.00 FPS over 236 intervals, 4 >12.5ms, 2 >20ms, max 21.121 ms, 4 unshown"),
            "{summary}"
        );
        assert!(super::commit_counts(&line.replace("21121", "?")).is_none());
    }

    #[test]
    fn bench_excludes_partial_window_and_weights_by_duration() {
        let start = "gpu-host: the scanout: 1 frames to the panel in 45.0 s (idle)\n";
        assert_eq!(super::bench_scanout(start), "scanout: insufficient complete windows");
        assert_eq!(super::bench_scanout(&start.repeat(2)), "scanout: insufficient complete windows");
        let log = format!(
            "{start}gpu-host: the scanout: 120 frames to the panel in 1 s (ok)\n\
            gpu-host: the scanout: 120 frames to the panel in 2 s (slow)\n\
            gpu-host: the scanout: 9 frames to the panel in 0 s (bad)\ngpu-host: the scanout: 1 frames to the panel in 1 s (after release)"
        );
        assert_eq!(
            super::bench_scanout(&log),
            "scanout: 2 complete windows, 240 frames / 3.00 s, weighted mean 80.00 FPS, \
             lowest window 60.00 FPS (120 frames / 2.00 s), unknown dropped, unknown waits for release"
        );
    }
    #[cfg(unix)]
    #[test]
    fn ambient_clock_quarantine_requires_matching_crashes_and_missing_descriptors() {
        use std::{fs, os::unix::fs::symlink, process::Command};
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!("oneios-clock-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let provider = "com.apple.ClockPoster.ClockPosterExtension";
        let uuid = "00F6A5E1-6F85-41C6-8BF8-E77E3DB8E7CC";
        let store =
            root.join("ikernel-root/private/var/mobile/Library/Application Support/PRBPosterExtensionDataStore/61");
        let extension = store.join("Extensions").join(provider);
        let item = extension.join("configurations").join(uuid);
        fs::create_dir_all(&item).unwrap();
        for name in ["descriptors", "staticdescriptors", "suggestionDescriptors"] {
            fs::create_dir(extension.join(name)).unwrap();
        }
        let db = store.join("database.sqlite3");
        fs::write(&db, "unchanged").unwrap();
        let role = item.join("com.apple.posterkit.role.identifier");
        let descriptor = item.join("com.apple.posterkit.provider.descriptor.identifier");
        fs::write(&role, "PRPosterRoleAmbient").unwrap();
        fs::create_dir(root.join("session")).unwrap();
        let log = root.join("session/xnuhost.log");
        let line = format!(
            "descriptors must have descriptorIdentifiers {provider}:configuration:{uuid}/PRPosterRoleAmbient/80-0\n"
        );
        let run = |active| {
            let script = super::AMBIENT_CLOCK_REPAIR
                .replace("S=/data/local/tmp/oneios", "S=$FIXTURE")
                .replace("pidof xnuhost ikernel", if active { "true" } else { "false" });
            Command::new("sh").args(["-c", &script]).env("FIXTURE", &root).output().unwrap().status.success()
        };
        fs::write(&log, &line).unwrap();
        assert!(!run(false));
        fs::write(&log, line.repeat(2)).unwrap();
        assert!(!run(true));
        symlink("missing", &descriptor).unwrap();
        assert!(!run(false));
        fs::remove_file(&descriptor).unwrap();
        fs::write(&role, "PRPosterRoleLockScreen").unwrap();
        assert!(!run(false));
        fs::write(&role, "PRPosterRoleAmbient").unwrap();
        let data = extension.join("descriptors/.descriptor");
        fs::write(&data, "valid").unwrap();
        assert!(!run(false));
        fs::remove_file(data).unwrap();
        assert!(run(false));
        assert!(!extension.exists());
        assert!(fs::read_dir(&root).unwrap().any(|entry| entry
            .unwrap()
            .path()
            .join(provider)
            .join("configurations")
            .join(uuid)
            .is_dir()));
        assert_eq!(fs::read_to_string(db).unwrap(), "unchanged");
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn takeover_cache_status_counts_only_finished_pipeline_blobs() {
        use std::{os::unix::fs::symlink, process::Command};
        let root = std::env::temp_dir().join(format!("oneios-cache-status-{}", std::process::id()));
        let cache = root.join("data/.cache/reims-vgpu-rt");
        let run = || {
            let output = Command::new("sh").args(["-c", GPU_CACHE_STATUS]).env("S", &root).output().unwrap();
            assert!(output.status.success());
            assert!(output.stderr.is_empty());
            String::from_utf8(output.stdout).unwrap()
        };
        assert!(status_script().contains(GPU_CACHE_STATUS));
        assert_eq!(run(), "@@GPUCACHE Turnip disk-kib=absent\n@@GPUCACHE Reims absent\n");
        let mesa = cache.parent().unwrap().join("mesa_shader_cache_db");
        fs::create_dir_all(&mesa).unwrap();
        fs::write(mesa.join("shader"), [0xab; 8192]).unwrap();
        let mesa_line = run().lines().next().unwrap().to_owned();
        assert!(mesa_line.strip_prefix("@@GPUCACHE Turnip disk-kib=").unwrap().parse::<u64>().unwrap() > 0);
        fs::create_dir_all(&cache).unwrap();
        assert!(run().ends_with("pipeline-blobs=0 pipeline-bytes=0\n"));
        let blob = |c: &str| cache.join(format!("pipelines-{}", c.repeat(64)));
        fs::write(blob("a"), "123").unwrap();
        fs::write(blob("b"), "4567").unwrap();
        fs::write(blob("c").with_extension("tmp"), "unfinished").unwrap();
        symlink(blob("a"), blob("d")).unwrap();
        let report = run();
        let reims = report.lines().nth(1).unwrap();
        let kib = reims.strip_prefix("@@GPUCACHE Reims disk-kib=").unwrap().split_once(' ').unwrap().0;
        assert!(kib.parse::<u64>().is_ok());
        assert_eq!(report, format!("{mesa_line}\n@@GPUCACHE Reims disk-kib={kib} pipeline-blobs=2 pipeline-bytes=7\n"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn takeover_status_checks_readiness_without_signing() {
        let script = status_script();
        assert!(script.contains("ikernel-root/sbin/launchd"));
        assert!(script.contains("--mode ikernel"));
        assert!(script.contains("GET /readyz"));
        assert!(script.contains("503 "));
        assert!(!script.contains("POST "));
        assert!(!script.contains("/sign"));
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn takeover_reports_only_safe_network_and_service_counts() {
        use std::process::Command;
        let root = std::env::temp_dir().join(format!("oneios-status-{}", std::process::id()));
        let service = root.join("ikernel-root/private/var/tmp/oneios-sapd.log");
        let state = root.join("data/ikernel-scratch/uplink.state");
        fs::create_dir_all(service.parent().unwrap()).unwrap();
        fs::create_dir_all(state.parent().unwrap()).unwrap();
        fs::create_dir_all(root.join("session")).unwrap();
        let run = |live: &str| {
            let script = format!("dmesg() {{ echo 'gadget bind failed: -16 private'; echo 'usb 3-1: gadget busy'; }}\n{TAKEOVER_DIAGNOSTICS}");
            let output = Command::new("sh").args(["-c", &script]).env("S", &root).env("live", live).output().unwrap();
            assert!(output.status.success());
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(!text.contains("private") && !text.contains("10.0.") && !text.contains("wlan0"));
            assert!(text.contains("matching errors=2 last-code=-16"));
            text
        };
        fs::write(&state, "wifi_ssid=private\ndns1=10.0.0.1\n").unwrap();
        let missing = run("1");
        assert!(missing.contains("primary=none wifi-ip=no wifi-gateway=no dns-servers=1"));
        assert!(missing.contains("service log unavailable"));
        fs::write(&state, "primary=wlan0\nwifi_ifname=wlan0\nwifi_ip=10.0.0.2\nwifi_gateway=10.0.0.1\ndns1=10.0.0.1\n")
            .unwrap();
        let marker = root.join("session/xnuhost.pid");
        fs::File::create(&marker).unwrap().set_modified(std::time::UNIX_EPOCH).unwrap();
        fs::write(&service, "sign(1 bytes) failed: private\nsapd: listening on 127.0.0.1:8099\nwarning: signer warm-up attempt 1 failed (will retry): DNS private\nsign(2 bytes) deferred: signer warming up\nsapd: signer ready\nsign(3 bytes) -> signature 512 bytes\n").unwrap();
        let live = run("1");
        assert!(live.contains("primary=wifi wifi-ip=yes wifi-gateway=yes dns-servers=1"));
        assert!(live.contains("live log tail (latest listener): ready-event=1 successes=1 deferred=1 failures=0 warmup-warnings=1 dns-errors=1 last-error=dns"), "{live}");
        fs::write(&service, "warning: signer warm-up attempt 2 failed: DNS private\nsapd: listening on 127.0.0.1:8099\nwarning: signer warm-up attempt 10 failed: nodename nor servname provided\nsign(3 bytes) unavailable: signer warm-up did not complete\n").unwrap();
        assert!(run("1").contains("failures=1 warmup-warnings=1 dns-errors=1 last-error=warmup"));
        let saved = run("0");
        assert!(saved.contains("saved log tail") && !saved.contains("@@UPLINK"));
        fs::File::open(&service).unwrap().set_modified(std::time::UNIX_EPOCH).unwrap();
        assert!(run("1").contains("saved log tail"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn island_reports_only_known_fields() {
        use oneios_fwprep::plistx::{b, dict, int, marshal_binary, marshal_xml_indent, s};
        let saved = dict([
            ("mode", s("punch_dot")),
            ("topOffsetPt", int(-7)),
            ("compactScale", 0.5f64.into()),
            ("hideActive", b(false)),
            ("other", s("private")),
        ]);
        for bytes in [marshal_binary(&saved).unwrap(), marshal_xml_indent(&saved).unwrap()] {
            assert_eq!(
                island_preferences(&bytes).unwrap(),
                "mode=punch_dot topOffsetPt=-7 compactScale=0.5 hideActive=false"
            );
        }
        assert_eq!(island_preferences(&[]).unwrap(), "no saved Island preferences");
        assert!(island_preferences(b"garbage").is_err());
        for (number, hide) in [(int(0), false), (int(1), true), (0.0f64.into(), false), (1.0f64.into(), true)] {
            let bytes = marshal_binary(&dict([("hideActive", number)])).unwrap();
            assert!(island_preferences(&bytes).unwrap().ends_with(&format!("hideActive={hide}")));
        }
        let unknown = marshal_binary(&dict([("mode", s("private"))])).unwrap();
        assert_eq!(
            island_preferences(&unknown).unwrap(),
            "mode=unknown topOffsetPt=unknown compactScale=unknown hideActive=unknown"
        );
    }

    #[test]
    fn update_existing_island_is_scoped_and_checks_original() {
        use clap::Parser;
        #[derive(Parser)]
        struct Cli {
            #[command(subcommand)]
            cmd: Command,
        }
        assert!(matches!(Cli::try_parse_from(["ikernel", "island"]).unwrap().cmd, Command::Island));
        let dir = std::env::temp_dir().join(format!("oneios-test-island-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let payload = dir.join("new.dylib");
        let parsed = Cli::try_parse_from(["ikernel", "update", "--ultra-island", payload.to_str().unwrap()]).unwrap();
        assert!(matches!(parsed.cmd,Command::Update{ultra_island:Some(ref path),..} if path==&payload));
        let collect = || collect_update_items(None, None, None, &[], None, None, Some(&payload));
        fs::write(&payload, b"invalid").unwrap();
        assert!(collect().is_err());
        let header = [0xfeedfacfu32, 0x0100000c, 0x80000002, 6, 0, 0, 0, 0].map(u32::to_le_bytes).concat();
        fs::write(&payload, &header).unwrap();
        let items = collect().unwrap();
        assert_eq!(items.len(), 1);
        let rel = ISLAND_LIB.trim_start_matches('/');
        assert_eq!(items[0].rel, rel);
        assert!(items[0].in_root);
        let root = dir.join("ikernel-root");
        let dest = root.join(rel);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        let staged = dir.join("staged");
        fs::create_dir_all(&staged).unwrap();
        fs::copy(&payload, staged.join("f0")).unwrap();
        let original = format!("{:x}", Sha256::digest(b"original"));
        let script = update_script(&items, &[(rel.to_owned(), original)])
            .replace("S=/data/local/tmp/oneios\n", &format!("S={}\n", dir.display()))
            .replace(&format!("P={PUSH}-upd\n"), &format!("P={}\n", staged.display()));
        assert!(
            !script.contains("runtime.sha256") && !script.contains("launchd.plist") && !script.contains(ISLAND_PREFS)
        );
        let run = |session: bool| {
            std::process::Command::new("sh")
                .args(["-c", &format!("pidof() {{ return {}; }}\n{script}", u8::from(!session))])
                .output()
                .unwrap()
                .status
                .success()
        };
        assert!(!run(false));
        fs::write(&dest, b"changed").unwrap();
        assert!(!run(false));
        assert_eq!(fs::read(&dest).unwrap(), b"changed");
        fs::write(&dest, b"original").unwrap();
        assert!(!run(true));
        assert_eq!(fs::read(&dest).unwrap(), b"original");
        assert!(run(false));
        assert_eq!(fs::read(&dest).unwrap(), header);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn island_requires_ultra_and_matching_cache() {
        for model in ["SM-S928B", "SM-S938U", "SM-S948N"] {
            validate_island_target(model, UUID_24B156).unwrap();
        }
        assert!(validate_island_target("SM-S927B", UUID_24B156).is_err());
        assert!(validate_island_target("SM-S928B", "other").is_err());
    }

    #[test]
    fn island_requires_arm64e_dylib() {
        let header = [0xfeedfacfu32, 0x0100000c, 0x80000002, 6, 0, 0, 0, 0].map(u32::to_le_bytes).concat();
        validate_island_header(&header).unwrap();
        assert!(validate_island_header(&header[..31]).is_err());
        for index in [0, 4, 8, 12] {
            let mut bad = header.clone();
            bad[index] ^= 1;
            assert!(validate_island_header(&bad).is_err());
        }
    }

    #[test]
    fn island_preserves_springboard_environment_and_deduplicates() {
        use oneios_fwprep::plistx::{dict, marshal_binary, s, unmarshal};
        let key = "DYLD_INSERT_LIBRARIES";
        let env = dict([("KEEP", s("yes")), (key, s("/a:/b:/a"))]);
        let job = dict([("Label", s("com.apple.SpringBoard")), ("EnvironmentVariables", env)]);
        let other = dict([("Label", s("other"))]);
        let bytes =
            marshal_binary(&dict([("LaunchDaemons", dict([("/sb.plist", job), ("other", other.clone())]))])).unwrap();
        let updated = inject_island(&bytes, "SM-S928B").unwrap();
        assert_eq!(inject_island(&updated, "SM-S928B").unwrap(), updated);
        let plist = unmarshal(&updated).unwrap();
        let jobs = plist.as_dictionary().unwrap()["LaunchDaemons"].as_dictionary().unwrap();
        assert_eq!(jobs["other"], other);
        let env = jobs["/sb.plist"].as_dictionary().unwrap()["EnvironmentVariables"].as_dictionary().unwrap();
        assert_eq!(env["KEEP"], s("yes"));
        assert_eq!(env["ONEIOS_ULTRA_MODEL"], s("SM-S928B"));
        assert_eq!(env[key], s(&format!("/a:/b:{ISLAND_LIB}")));
    }

    #[test]
    fn home_grid_preserves_existing_island_and_unrelated_jobs_and_can_revert() {
        use oneios_fwprep::plistx::{dict, marshal_binary, s, unmarshal};
        let key = "DYLD_INSERT_LIBRARIES";
        let initial = dict([("KEEP", s("yes")), (key, s("/other"))]);
        let sb = dict([("Label", s("com.apple.SpringBoard")), ("EnvironmentVariables", initial)]);
        let original = marshal_binary(&dict([("LaunchDaemons", dict([("sb", sb)]))])).unwrap();
        let home =
            |bytes: &[u8], model, installed| configure_island(bytes, IslandInstall::Home { model, installed }).unwrap();
        let model = Some("SM-S928B");
        assert!(home(&original, None, false).is_none());
        assert!(home(&original, Some("SM-S938B"), false).is_none());
        assert!(home(&original, model, true).is_none());
        let manual = inject_island(&original, "SM-S928B").unwrap();
        assert!(home(&manual, model, true).is_none());
        let active = home(&original, model, false).unwrap();
        assert_eq!(home(&active, model, true).unwrap(), active);
        let check = |bytes: &[u8], list: &str, flag: &str| {
            let plist = unmarshal(bytes).unwrap();
            let jobs = plist.as_dictionary().unwrap()["LaunchDaemons"].as_dictionary().unwrap();
            let env = jobs["sb"].as_dictionary().unwrap()["EnvironmentVariables"].as_dictionary().unwrap();
            assert_eq!(env["KEEP"], s("yes"));
            assert_eq!(env[key], s(list));
            assert_eq!(env["ONEIOS_HOME_GRID_ONLY"], s("1"));
            assert_eq!(env["ONEIOS_HOME_GRID"], s(flag));
        };
        check(&active, &format!("/other:{ISLAND_LIB}"), "1");
        let compact = home(&original, Some("Mi A3"), false).unwrap();
        check(&compact, &format!("/other:{ISLAND_LIB}"), "1");
        assert!(home(&original, Some("Mi A3 Lite"), false).is_none());
        check(&home(&compact, None, true).unwrap(), "/other", "0");
        let stock = home(&active, None, true).unwrap();
        check(&stock, "/other", "0");
        assert_eq!(home(&stock, model, true).unwrap(), active);
        assert!(session_flag("", "ikernel-home-grid", true).unwrap());
        assert!(session_flag("ikernel-home-grid=2", "ikernel-home-grid", true).is_err());
        assert!(!session_flag("ikernel-home-grid=1\nikernel-home-grid=0", "ikernel-home-grid", true).unwrap());
    }

    #[test]
    fn island_creates_missing_env_and_rejects_malformed_jobs() {
        use oneios_fwprep::plistx::{dict, marshal_binary, s};
        let label = ("Label", s("com.apple.SpringBoard"));
        let apply =
            |job| inject_island(&marshal_binary(&dict([("LaunchDaemons", dict([("job", job)]))])).unwrap(), "SM-S928B");
        apply(dict([label.clone()])).unwrap();
        assert!(apply(s("bad")).is_err());
        for env in [s("bad"), dict([("DYLD_INSERT_LIBRARIES", dict([]))])] {
            assert!(apply(dict([label.clone(), ("EnvironmentVariables", env)])).is_err());
        }
    }
    use super::*;

    #[test]
    fn words_for_the_root_shell() {
        assert_eq!(word("trap,missing", "x").unwrap(), "'trap,missing'");
        assert_eq!(word("--guest-env", "x").unwrap(), "'--guest-env'");
        assert_eq!(word("A=1", "x").unwrap(), "'A=1'");
        for bad in ["", "a b", "a'b", "$(id)", "a;b", "a`b`", "a\nb", "a\"b"] {
            assert!(word(bad, "x").is_err(), "{bad:?}");
        }
        assert!(program_word("/usr/local/bin/hello").is_ok());
        assert!(program_word("hello").is_err());
        assert!(program_word("/usr/../etc/x").is_err());
    }

    #[test]
    fn models_are_prefixes() {
        assert!(model_allowed("SM-S928B", "SM-S928"));
        assert!(model_allowed("SM-S928U1", "SM-S938,SM-S928"));
        assert!(!model_allowed("iPhone", "SM-S928"));
        assert!(!model_allowed("", "SM-S928"));
        assert!(!model_allowed("SM-S918B", "SM-S928"));
        // Wildcard `*` allows any non-empty Project Treble / GSI model.
        assert!(model_allowed("Pixel 9 Pro", "*"));
        assert!(model_allowed("CPH2581", "SM-S928,*"));
        assert!(!model_allowed("", "*"));
    }

    #[test]
    fn check_model_or_treble_keeps_s24_default_guard_and_supports_opt_in() {
        // Default SM-S928 guard stays strict when allow_treble is false.
        check_model_or_treble("SER1", "SM-S928B", DEFAULT_MODELS, false).unwrap();
        let err = check_model_or_treble("SER1", "Pixel 9 Pro", DEFAULT_MODELS, false).unwrap_err();
        assert!(err.to_string().contains("--allow-treble"));
        assert!(err.to_string().contains("ONEIOS_IKERNEL_MODELS=*"));

        // Explicit --allow-treble or ONEIOS_IKERNEL_MODELS=* unlocks Treble / GSI devices.
        check_model_or_treble("SER1", "Pixel 9 Pro", DEFAULT_MODELS, true).unwrap();
        check_model_or_treble("SER1", "Pixel 9 Pro", "*", false).unwrap();

        // Empty model is always rejected.
        assert!(check_model_or_treble("SER1", "", DEFAULT_MODELS, true).is_err());
        assert!(check_model_or_treble("SER1", "   ", "*", true).is_err());
    }

    #[test]
    fn log_names() {
        assert_eq!(log_name("boot").unwrap(), "ikernel");
        assert_eq!(log_name("prepare").unwrap(), "ikernel-prepare");
        assert_eq!(log_name("run-ref").unwrap(), "ikernel-run-ref");
        assert!(log_name("../x").is_err());
        for name in ["ikernel", "ikernel-run", "ikernel-run-ref", "ikernel-prepare"] {
            assert!(oneios_common::logs::rel_path_of(name).unwrap().starts_with("ikernel/logs/"));
        }
    }

    #[test]
    fn run_script_quotes_and_cleans_up() {
        let opts = RunOpts { reference: true, log: Some("trap,missing".into()) };
        let s = run_script(&opts, &["/usr/local/bin/hello".into(), "a=1".into()], 30, "run-ref.log").unwrap();
        assert!(s.contains("IK=$I/bin/ikernel-ref"));
        assert!(s.contains("timeout -s KILL 30 sh -c 'echo $$ > /sys/fs/cgroup/oneios_ikernel/cgroup.procs"));
        assert!(s.contains("--root root --panel-port 0 --log 'trap,missing' '/usr/local/bin/hello' 'a=1'"));
        // the cgroup's leftovers end before the log is printed
        assert!(s.find("@@ENDED").unwrap() < s.find("@@LOG").unwrap());
        assert!(!s.contains("/sys/power"));
        assert!(run_script(&opts, &["/bin/x".into(), "$(reboot)".into()], 30, "run.log").is_err());
        let rust = run_script(&RunOpts::default(), &["/bin/x".into()], 1, "run.log").unwrap();
        assert!(rust.contains("IK=$I/bin/ikernel\n") && !rust.contains("--log"));
    }

    #[test]
    fn boot_script_is_detached_and_headless() {
        let s = boot_script(&RunOpts::default(), false, &["--only".into(), "SpringBoard".into()]).unwrap();
        assert!(
            s.contains("--root root --only' 'SpringBoard' /sbin/launchd")
                || s.contains("'--only' 'SpringBoard' /sbin/launchd")
        );
        assert!(s.contains("> logs/boot.log 2>&1 < /dev/null &)"));
        assert!(!s.contains("--gpu "));
        for never in ["stop surfaceflinger", "/sys/power", "reboot", "svc power"] {
            assert!(!s.contains(never), "{never}");
        }
        let g = boot_script(&RunOpts { reference: true, log: None }, true, &[]).unwrap();
        assert!(g.contains("--gpu @oneios-ikernel-gpu --gpu-not cameracaptured"));
        assert!(g.contains("gpu-host -v @oneios-ikernel-gpu"));
        assert!(boot_script(&RunOpts::default(), false, &["a;b".into()]).is_err());
    }

    #[test]
    fn run_output_parses() {
        let ran = parse_run("@@SWAP off\n@@ENDED 2\n@@LOG\nhello\nworld\n@@STATUS 0\n").unwrap();
        assert_eq!(ran.log, "hello\nworld\n");
        assert_eq!(ran.status, 0);
        assert_eq!(ran.swap.as_deref(), Some("off"));
        assert_eq!(parse_run("@@LOG\n@@STATUS 137\n").unwrap().status, 137);
        assert!(parse_run("@@REFUSED ikernel is running\n").unwrap_err().to_string().contains("running"));
        assert!(parse_run("nothing\n").is_err());
    }

    #[test]
    fn ipsw_sources() {
        assert_eq!(parse_ipsw(None).unwrap(), Ipsw::Url(IPSW_URL.into()));
        assert_eq!(parse_ipsw(Some("/sdcard/x.ipsw")).unwrap(), Ipsw::OnPhone("/sdcard/x.ipsw".into()));
        assert!(parse_ipsw(Some("x.ipsw")).is_err());
        assert!(parse_ipsw(Some("https://a/b c")).is_err());
        assert!(parse_ipsw(Some("/sdcard/a b")).is_err());
        let s = prepare_root_script(&Ipsw::Url(IPSW_URL.into()), false);
        assert!(s.contains("remotezip get '") && s.contains("'141-10327-223.dmg.aea'"));
        assert!(s.contains("IK=$I/bin/ikernel-ref"));
        assert!(s.contains("install -firmware \"$FW\" -root \"$I/root\" -ikernel \"$IK\" -device iPhone14,7"));
        let l = prepare_root_script(&Ipsw::OnPhone("/sdcard/x.ipsw".into()), true);
        assert!(l.contains("-local-ipsw") && l.contains("< '/sdcard/x.ipsw'") && l.contains("IK=$I/bin/ikernel;"));
        let start = prepare_start_script(&s, 40, false, true);
        assert!(start.contains("-ge 40000000"));
        assert!(start.contains("the root is made already"));
        assert!(prepare_start_script(&s, 40, true, true).contains("rm -rf \"$I/root\""));
    }

    #[test]
    fn diff_lines() {
        let a: Vec<String> = ["a", "b", "c"].map(String::from).to_vec();
        let b: Vec<String> = ["a", "x", "c", "d"].map(String::from).to_vec();
        assert_eq!(line_diff(&a, &b), ["+x", "-b", "+d"]);
        assert!(line_diff(&a, &a).is_empty());
        assert_eq!(normalize("at 0x1000abcd pid 5\r\nsmall 0x10", false), ["at 0x# pid 5", "small 0x10"]);
        assert_eq!(normalize("at 0x1000abcd", true), ["at 0x1000abcd"]);
    }

    #[test]
    fn stage_files_needs_an_ikernel_and_checks_names() {
        let dir = std::env::temp_dir().join(format!("oneios-ikernel-stage-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::create_dir_all(dir.join("cache")).unwrap();
        fs::write(dir.join("cache/big"), b"not staged").unwrap();
        assert!(stage_files(&dir).is_err());
        fs::write(dir.join("bin/ikernel-ref"), b"ref").unwrap();
        fs::create_dir_all(dir.join("guest/usr/local/bin")).unwrap();
        fs::write(dir.join("guest/usr/local/bin/hello"), b"hi").unwrap();
        let files = stage_files(&dir).unwrap();
        let rels: Vec<&str> = files.iter().map(|f| f.rel.as_str()).collect();
        assert_eq!(rels, ["bin/ikernel-ref", "guest/usr/local/bin/hello"]);
        assert!(files[0].exec);
        let s = stage_script(&files);
        assert!(s.contains(&files[0].sha256) && s.contains("@@STAGED 2"));
        assert!(s.contains("stage.sha256") && s.contains("runtime.sha256"));
        fs::write(dir.join("guest/usr/local/bin/a b"), b"x").unwrap();
        assert!(stage_files(&dir).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn gsi_runtime_staging_writes_runtime_sha256_and_ids_without_oneios_root_sh() {
        let dir = std::env::temp_dir().join(format!("oneios-gsi-stage-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::create_dir_all(dir.join("lib/guest/reims-graphics.bundle")).unwrap();
        fs::write(dir.join("bin/ikernel"), b"ikernel").unwrap();
        // Missing bin/xnuhost must fail.
        assert!(gsi_runtime_files(&dir).unwrap_err().to_string().contains("bin/xnuhost"));

        fs::write(dir.join("bin/xnuhost"), b"xnuhost").unwrap();
        fs::write(dir.join("lib/libreims_vgpu.so"), b"so").unwrap();
        fs::write(dir.join("lib/guest/reims-graphics.bundle/reims-graphics"), b"reims").unwrap();
        fs::write(dir.join("lib/guest/reims-graphics.bundle/Info.plist"), b"<plist/>").unwrap();
        fs::write(
            dir.join("runtime.json"),
            r#"{"files":[{"path":"bin/xnuhost","mode":"0755"},{"path":"lib/guest/reims-graphics.bundle/Info.plist","mode":"0644"}]}"#,
        )
        .unwrap();

        let files = gsi_runtime_files(&dir).unwrap();
        assert!(files.iter().any(|f| f.rel == "bin/xnuhost" && f.exec));
        assert!(files.iter().any(|f| f.rel == "bin/ikernel" && f.exec));
        assert!(files.iter().any(|f| f.rel == "lib/libreims_vgpu.so" && f.exec));
        assert!(files.iter().any(|f| f.rel == "lib/guest/reims-graphics.bundle/reims-graphics" && f.exec));
        assert!(files.iter().any(|f| f.rel == "lib/guest/reims-graphics.bundle/Info.plist" && !f.exec));

        let script = gsi_runtime_stage_script(&files);
        assert!(script.contains("/data/local/tmp/oneios"));
        assert!(script.contains("runtime.sha256"));
        assert!(script.contains("runtime.ids"));
        assert!(!script.contains("oneios_root.sh"));
        assert!(!script.contains("/sys/power"));

        // Symlinks in runtime directory are refused.
        std::os::unix::fs::symlink(dir.join("bin/ikernel"), dir.join("bin/link")).unwrap();
        assert!(gsi_runtime_files(&dir).unwrap_err().to_string().contains("symlink"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prepare_v54_and_stage_cli_support_firmware_build_and_allow_treble() {
        use clap::Parser;
        #[derive(Parser)]
        struct Cli {
            #[command(subcommand)]
            cmd: Command,
        }
        let parsed = Cli::try_parse_from([
            "ikernel",
            "prepare-v54",
            "--firmware",
            "/tmp/fw-24c69",
            "--build",
            "24C69",
            "--allow-treble",
            "--check",
        ])
        .unwrap();
        match parsed.cmd {
            Command::PrepareV54 { check: true, repair: false, local: None, firmware, build, allow_treble: true } => {
                assert_eq!(firmware.as_deref(), Some(Path::new("/tmp/fw-24c69")));
                assert_eq!(build.as_deref(), Some("24C69"));
            }
            _ => panic!("expected PrepareV54"),
        }
        // --repair conflicts with --firmware and --build.
        assert!(Cli::try_parse_from(["ikernel", "prepare-v54", "--repair", "--firmware", "/tmp/fw"]).is_err());
        assert!(Cli::try_parse_from(["ikernel", "prepare-v54", "--repair", "--build", "24C69"]).is_err());
        // Stage --allow-treble parses cleanly.
        let stage_parsed = Cli::try_parse_from(["ikernel", "stage", "--allow-treble", "out/ikernel"]).unwrap();
        assert!(matches!(stage_parsed.cmd, Command::Stage { allow_treble: true, .. }));
    }

    #[test]
    fn update_items_and_script_refresh_sha_and_ids() {
        let dir = std::env::temp_dir().join(format!("oneios-ikernel-upd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let gh = dir.join("ikernel-gpuhost");
        let reg = dir.join("registry.bin");
        fs::write(&gh, b"fake-gpuhost").unwrap();
        fs::write(&reg, b"fake-reg").unwrap();
        let items = collect_update_items(Some(&gh), None, None, &[], Some(&reg), None, None).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].rel, "bin/ikernel-gpuhost");
        assert_eq!(items[0].mode, "0755");
        assert!(!items[0].in_root);
        assert_eq!(items[1].rel, "System/Library/Caches/idroid/registry.bin");
        assert!(items[1].in_root);
        let script = update_script(&items, &[]);
        assert!(script.contains("runtime.sha256") && script.contains("runtime.ids"));
        assert!(script.contains("ikernel-root/System/Library/Caches/idroid/registry.bin"));
        let root_only = update_script(&items[1..], &[]);
        assert!(root_only.find("pidof xnuhost ikernel").unwrap() < root_only.find("cp ").unwrap());
        assert!(!root_only.contains("runtime.sha256"));
        assert!(collect_update_items(None, None, None, &["../bad=x".into()], None, None, None).is_err());
        let bundle = collect_update_items(
            None,
            None,
            None,
            &[
                format!("lib/guest/reims-graphics.bundle/reims-graphics={}", gh.display()),
                format!("lib/guest/reims-graphics.build.json={}", reg.display()),
                format!("lib/libreims_vgpu.so={}", gh.display()),
                format!("lib/libvulkan_freedreno.so={}", gh.display()),
                format!("lib/LICENSES.ikernel-gpu.txt={}", reg.display()),
                format!("lib/guest/ikernel/24B156/System/Library/MediaCapture/ISP.mediacapture={}", gh.display()),
                format!(
                    "lib/guest/ikernel/24B156/Library/Audio/Plug-Ins/HAL/iDroidAudio.driver/Info.plist={}",
                    reg.display()
                ),
                format!("lib/guest/ikernel/24B156/Applications/OneiOS.app/OneiOS={}", gh.display()),
                format!("lib/guest/ikernel/24B156/Applications/OneiOS.app/AppIcon60x60-3x.png={}", reg.display()),
            ],
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(bundle[0].mode, "0755");
        assert_eq!(bundle[1].mode, "0644");
        assert_eq!(bundle[2].mode, "0755");
        assert_eq!(bundle[3].mode, "0755");
        assert_eq!(bundle[4].mode, "0644");
        assert_eq!(bundle[5].mode, "0755");
        assert_eq!(bundle[6].mode, "0644");
        assert_eq!(bundle[7].mode, "0755");
        assert_eq!(bundle[8].mode, "0644");
        assert!(dns_payload(&gh).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sync_v54_cli_and_extra_items_stage_audio_and_camera_provider() {
        use clap::Parser;
        #[derive(Parser)]
        struct Cli {
            #[command(subcommand)]
            cmd: Command,
        }
        let camera = ["ikernel", "sync-v54", "--camera-only", "--camera-provider", "ISP.mediacapture"];
        assert!(Cli::try_parse_from(camera).is_ok());
        assert!(Cli::try_parse_from(&camera[..3]).is_err());
        assert!(Cli::try_parse_from(camera.into_iter().chain(["--dns", "dns"])).is_err());
        let parsed = Cli::try_parse_from([
            "ikernel",
            "sync-v54",
            "--devicetree",
            "/tmp/dt.im4p",
            "--audio-driver",
            "/tmp/audio.driver",
            "--camera-provider",
            "/tmp/ISP.mediacapture",
            "--gpsd",
            "/tmp/ikernel-gpsd",
            "--dns",
            "/tmp/idroid-dns",
            "--ultra-island",
            "/tmp/island.dylib",
            "--oneios-app",
            "/tmp/OneiOS.app",
        ])
        .unwrap();
        match parsed.cmd {
            Command::SyncV54 {
                devicetree,
                audio_driver,
                camera_provider,
                camera_only: false,
                camera_lenses,
                gpsd,
                dns,
                ultra_island,
                oneios_app,
            } => {
                assert_eq!(camera_lenses, CameraLenses::Auto);
                assert_eq!(dns.as_deref(), Some(Path::new("/tmp/idroid-dns")));
                assert_eq!(devicetree.as_deref(), Some(Path::new("/tmp/dt.im4p")));
                assert_eq!(audio_driver.as_deref(), Some(Path::new("/tmp/audio.driver")));
                assert_eq!(camera_provider.as_deref(), Some(Path::new("/tmp/ISP.mediacapture")));
                assert_eq!(ultra_island.as_deref(), Some(Path::new("/tmp/island.dylib")));
                assert_eq!(gpsd.as_deref(), Some(Path::new("/tmp/ikernel-gpsd")));
                assert_eq!(oneios_app.as_deref(), Some(Path::new("/tmp/OneiOS.app")));
            }
            _ => panic!("expected SyncV54"),
        }

        let dir = std::env::temp_dir().join(format!("oneios-sync-v54-extras-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let drv = dir.join("iDroidAudio.driver");
        fs::create_dir_all(&drv).unwrap();
        fs::write(drv.join("iDroidAudio"), b"bin").unwrap();
        fs::write(drv.join("Info.plist"), b"plist").unwrap();
        let cam = dir.join("ISP.mediacapture");
        fs::write(&cam, b"isp").unwrap();
        let gpsd_bin = dir.join("ikernel-gpsd");
        fs::write(&gpsd_bin, b"gpsd").unwrap();

        let items = sync_v54_extra_items(Some(&drv), Some(&cam), Some(&gpsd_bin)).unwrap();
        assert_eq!(items.len(), 4);
        assert_eq!(items[0].rel, "Library/Audio/Plug-Ins/HAL/iDroidAudio.driver/iDroidAudio");
        assert_eq!(items[0].mode, "0755");
        assert_eq!(items[1].rel, "Library/Audio/Plug-Ins/HAL/iDroidAudio.driver/Info.plist");
        assert_eq!(items[1].mode, "0644");
        assert_eq!(items[2].rel, "System/Library/MediaCapture/ISP.mediacapture");
        assert_eq!(items[2].mode, "0755");
        assert_eq!(items[3].rel, "usr/libexec/ikernel-gpsd");
        assert_eq!(items[3].mode, "0755");
        assert!(items.iter().all(|i| i.in_root));

        assert!(sync_v54_extra_items(None, Some(&dir.join("missing")), None).is_err());
        assert!(sync_v54_extra_items(None, None, Some(&dir.join("missing"))).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sync_v54_lenses_use_single_complete_hal_observations_and_scoped_rollback() {
        let pair = "oneios-camera-v1 role=wide id_hex=30 parent_hex=- facing=back logical=1 orientation=90 still_w=4080 still_h=3060 min_focus_d=10 equiv35_mm=22 pixel_um=2.4 focal_mm=6.3 aperture=1.7\n\
                    oneios-camera-v1 role=front id_hex=31 parent_hex=- facing=front logical=0 orientation=270 still_w=4000 still_h=3000 min_focus_d=5 equiv35_mm=25 pixel_um=1.12 focal_mm=3.25 aperture=2.2";
        assert!(CAMERA_INVENTORY.contains("pidof xnuhost ikernel"));
        assert!(CAMERA_INVENTORY.ends_with(" --backend hal inventory\n"));
        assert_eq!(camera_lens_map("SM-S928B", CameraLenses::Auto, None).unwrap().len(), 4);
        assert!(camera_lens_map("SM-S928B", CameraLenses::Hal, None).is_err());
        assert!(camera_lens_map("SM-S928B", CameraLenses::Auto, Some(pair)).is_err());
        assert!(camera_lens_map("SM-S928B", CameraLenses::Auto, Some("")).is_err());
        assert!(camera_lens_map("SM-S918", CameraLenses::S24, None).is_err());
        assert!(camera_lens_map("SM-S918", CameraLenses::Auto, None).is_err());
        let lenses = camera_lens_map("SM-S918", CameraLenses::Auto, Some(pair)).unwrap();
        assert_eq!(lenses.len(), 2);
        assert_eq!(lenses["Back Camera"].width, 4080);
        assert_eq!(lenses["Back Camera"].equiv35_mm, Some(22.0));
        let s26 = camera_lens_map("SM-S948B", CameraLenses::Auto, Some(pair)).unwrap();
        assert_eq!((s26["Back Camera"].width, s26["Back Camera"].height), (4000, 3000));
        assert_eq!(s26["Back Camera"].equiv35_mm, Some(23.0));
        assert_eq!((s26["Front Camera"].width, s26["Front Camera"].height), (4000, 3000));
    }

    #[test]
    fn sync_v54_reads_native_cellular_from_session_config() {
        assert!(!sync_native_cellular("").unwrap());
        assert!(!sync_native_cellular("# native-cellular=1\nother-native-cellular=1\n").unwrap());
        for value in ["1", "yes", "true"] {
            assert!(sync_native_cellular(&format!("  native-cellular={value}\r\n")).unwrap());
        }
        for value in ["0", "no", "false"] {
            assert!(!sync_native_cellular(&format!("native-cellular=1\nnative-cellular={value}\n")).unwrap());
        }
        assert!(sync_native_cellular("native-cellular= 1").is_err());
        assert!(sync_native_cellular("native-cellular=auto\nnative-cellular=1").is_err());
    }

    #[test]
    fn sync_v54_baseband_version_requires_a_host_observation() {
        for raw in [None, Some(""), Some("  \r\n"), Some(", ,"), Some("Unknown"), Some("bad\nserial=other")] {
            let profile = load_sync_identity_profile(None, raw);
            assert_eq!(profile.baseband_version, None, "{raw:?}");
            let mut identity = String::new();
            profile.append_identity_lines(0x8150, &mut identity);
            assert!(!identity.contains("baseband_version="));
        }
        for raw in ["S928BXXS6EZJ1,S928BXXS6EZJ1\n", ", S928BXXS6EZJ1", "unknown,S928BXXS6EZJ1"] {
            let profile = load_sync_identity_profile(None, Some(raw));
            assert_eq!(profile.baseband_version.as_deref(), Some("S928BXXS6EZJ1"));
        }
    }

    #[test]
    fn sync_v54_identity_profile_enriches_identity_and_clears_dont_lock_ever() {
        let conf = "\
identity-serial=BCDFGH2345
identity-mlb=BCDFGHJKLMNPQRSTV
identity-imei=352099001761481
identity-model=MXYZ3HN/A
identity-ecid=0x1A2B3C4D5E6F
identity-udid-version=2
";
        let profile = load_sync_identity_profile(Some(conf), Some("S928BXXS6EZJ1\n"));
        assert_eq!(profile.serial.as_deref(), Some("BCDFGH2345"));
        assert_eq!(profile.imei.as_deref(), Some("352099001761481"));
        assert_eq!(profile.baseband_version.as_deref(), Some("S928BXXS6EZJ1"));

        let dir = std::env::temp_dir().join(format!("oneios-sync-v54-id-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let id_path = dir.join("identity");
        fs::write(&id_path, "machine=iPhone18,2\nboard=V54AP\n").unwrap();
        enrich_identity_file(&id_path, &profile).unwrap();
        let out = fs::read_to_string(&id_path).unwrap();
        assert!(out.contains("machine=iPhone18,2\n"));
        assert!(out.contains("serial=BCDFGH2345\n"));
        assert!(out.contains("imei=352099001761481\n"));
        assert!(out.contains("mlb=BCDFGHJKLMNPQRSTV\n"));
        assert!(out.contains("model_number=MXYZ3HN/A\n"));
        assert!(out.contains("udid=00008150-00001A2B3C4D5E6F\n"));
        assert!(out.contains("baseband_version=S928BXXS6EZJ1\n"));
        fs::remove_dir_all(&dir).unwrap();

        let cleanup = sync_v54_cleanup_script();
        assert!(cleanup.contains("Managed Preferences/mobile/com.apple.springboard.plist"));
        assert!(!cleanup.contains("/sys/power"));
    }

    #[test]
    fn oneios_app_validation_collects_bundle_and_rejects_bad_macho() {
        let exe_hdr = [0xfeedfacfu32, 0x0100000c, 0x80000002, 2, 0, 0, 0, 0].map(u32::to_le_bytes).concat();
        validate_oneios_app_header(&exe_hdr).unwrap();
        assert!(validate_oneios_app_header(&exe_hdr[..31]).is_err());
        // MH_DYLIB (6) must be rejected; OneiOS must be MH_EXECUTE (2).
        let dylib_hdr = [0xfeedfacfu32, 0x0100000c, 0x80000002, 6, 0, 0, 0, 0].map(u32::to_le_bytes).concat();
        assert!(validate_oneios_app_header(&dylib_hdr).is_err());

        let dir = std::env::temp_dir().join(format!("oneios-app-stage-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let bundle = dir.join("OneiOS.app");
        fs::create_dir_all(&bundle).unwrap();
        fs::write(bundle.join("OneiOS"), &exe_hdr).unwrap();
        assert!(collect_oneios_app_items(&bundle).is_err(), "missing Info.plist must fail");

        fs::write(bundle.join("Info.plist"), b"<plist/>").unwrap();
        fs::write(bundle.join("AppIcon60x60@3x.png"), b"\x89PNG").unwrap();
        fs::write(bundle.join("AppIcon60x60@2x.png"), b"\x89PNG").unwrap();

        let items = collect_oneios_app_items(&bundle).unwrap();
        let rels: Vec<(&str, &str)> = items.iter().map(|i| (i.rel.as_str(), i.mode)).collect();
        assert_eq!(
            rels,
            [
                ("Applications/OneiOS.app/AppIcon60x60@2x.png", "0644"),
                ("Applications/OneiOS.app/AppIcon60x60@3x.png", "0644"),
                ("Applications/OneiOS.app/Info.plist", "0644"),
                ("Applications/OneiOS.app/OneiOS", "0755"),
            ]
        );
        assert!(items.iter().all(|i| i.in_root));

        let pre = sync_v54_oneios_app_pre_script();
        assert!(pre.contains("rm -rf \"$R/Applications/OneiOS.app\""));
        let post = sync_v54_oneios_app_post_script();
        assert!(post.contains("chown -R 0:0 \"$APP\""));
        assert!(post.contains("*LaunchServices*.csstore"));
        assert!(!post.contains("/sys/power"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pin_bundle_appends_a_page_without_reordering_widgets_or_icons() {
        use oneios_fwprep::plistx::{dict, int, marshal_binary, marshal_xml_indent, s, strs, unmarshal};

        let widget = dict([("listType", s("widget")), ("widgetIdentifier", s("today")), ("slot", int(4))]);
        let mut folder_pages = strs(&[]);
        folder_pages.as_array_mut().unwrap().push(strs(&["com.apple.calculator"]));
        let folder = dict([("displayName", s("Tools")), ("iconLists", folder_pages)]);
        let mut first_page = strs(&["com.apple.MobileSMS"]);
        first_page.as_array_mut().unwrap().extend([widget.clone(), folder]);
        let mut second_page = strs(&["com.apple.Preferences"]);
        second_page.as_array_mut().unwrap().push(widget);
        let mut pages = strs(&[]);
        pages.as_array_mut().unwrap().extend([first_page, second_page]);
        let root = dict([
            ("buttonBar", strs(&["com.apple.mobilephone"])),
            ("iconLists", pages),
            ("hiddenPages", strs(&["existing-page-id"])),
        ]);
        for raw in [marshal_binary(&root).unwrap(), marshal_xml_indent(&root).unwrap()] {
            let pinned = pin_bundle_in_icon_state(&raw, ONEIOS_APP_BUNDLE_ID).unwrap();
            assert_eq!(pinned.starts_with(b"bplist"), raw.starts_with(b"bplist"));
            let mut parsed = unmarshal(&pinned).unwrap();
            let pages = parsed.as_dictionary_mut().unwrap().get_mut("iconLists").unwrap().as_array_mut().unwrap();
            assert_eq!(pages.pop().unwrap(), strs(&[ONEIOS_APP_BUNDLE_ID]));
            assert_eq!(parsed, root, "every existing page and widget keeps its position and metadata");
            assert_eq!(pin_bundle_in_icon_state(&pinned, ONEIOS_APP_BUNDLE_ID).unwrap(), pinned);
        }
    }

    #[test]
    fn pin_bundle_preserves_existing_placement_and_defers_unsaved_layouts() {
        use oneios_fwprep::plistx::{dict, marshal_binary, s, strs};

        let mut pages = strs(&[]);
        pages.as_array_mut().unwrap().push(strs(&["com.apple.MobileSMS", ONEIOS_APP_BUNDLE_ID]));
        let mut folder_pages = strs(&[]);
        folder_pages.as_array_mut().unwrap().push(strs(&[ONEIOS_APP_BUNDLE_ID, "com.apple.calculator"]));
        let folder = dict([("displayName", s("Tools")), ("iconLists", folder_pages)]);
        let mut folder_page = strs(&["com.apple.MobileSMS"]);
        folder_page.as_array_mut().unwrap().push(folder);
        let mut with_folder = strs(&[]);
        with_folder.as_array_mut().unwrap().push(folder_page);
        for root in [
            dict([("iconLists", pages)]),
            dict([("iconLists", with_folder)]),
            dict([("buttonBar", strs(&[ONEIOS_APP_BUNDLE_ID]))]),
            dict([("buttonBar", strs(&["com.apple.mobilephone"]))]),
            dict([("iconLists", strs(&[]))]),
        ] {
            let raw = marshal_binary(&root).unwrap();
            assert_eq!(pin_bundle_in_icon_state(&raw, ONEIOS_APP_BUNDLE_ID).unwrap(), raw);
        }
        let invalid = marshal_binary(&dict([("iconLists", strs(&["not a page"]))])).unwrap();
        assert!(pin_bundle_in_icon_state(&invalid, ONEIOS_APP_BUNDLE_ID).is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn sync_seeds_only_missing_network_files_and_leaves_user_configuration_private() {
        use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("oneios-network-sync-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let sc = dir.join("ikernel-root").join(NETWORK_DIR);
        let run = || {
            let upload = dir.join("upload");
            fs::create_dir(&upload).unwrap();
            let items = NETWORK_SEEDS
                .iter()
                .enumerate()
                .map(|(i, name)| {
                    let local = upload.join(format!("f{i}"));
                    fs::write(&local, format!("default-{i}")).unwrap();
                    UpdateItem {
                        sha256: sha256_file_local(&local).unwrap(),
                        local,
                        in_root: true,
                        rel: format!("{NETWORK_DIR}/{name}"),
                        mode: "0644",
                    }
                })
                .collect::<Vec<_>>();
            let script = update_script(&items, &[])
                .replace(&format!("{PUSH}-upd"), "$PWD/upload")
                .replace("/data/local/tmp/oneios", "$PWD");
            let output = std::process::Command::new("sh")
                .current_dir(&dir)
                .args(["-c", &format!("pidof() {{ return 1; }}\nsync() {{ :; }}\n{script}")])
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            String::from_utf8(output.stdout).unwrap()
        };
        assert_eq!(run().matches("@@UPDATED").count(), 3);
        let wifi = sc.join(NETWORK_SEEDS[0]);
        let interfaces = sc.join(NETWORK_SEEDS[1]);
        let prefs = sc.join(NETWORK_SEEDS[2]);
        fs::write(&wifi, "private network choices").unwrap();
        fs::set_permissions(&wifi, fs::Permissions::from_mode(0o600)).unwrap();
        let before = fs::metadata(&wifi).unwrap();
        fs::remove_file(&interfaces).unwrap();
        fs::write(&prefs, "custom DNS and service order").unwrap();
        let second = run();
        assert_eq!(second.matches("@@UPDATED").count(), 1);
        assert_eq!(second.matches("@@SKIPPED").count(), 2);
        assert!(!second.contains("private network choices"));
        let after = fs::metadata(&wifi).unwrap();
        assert_eq!((before.ino(), before.mode()), (after.ino(), after.mode()));
        assert_eq!(fs::read_to_string(&wifi).unwrap(), "private network choices");
        assert_eq!(fs::read_to_string(&interfaces).unwrap(), "default-1");
        assert_eq!(fs::read_to_string(&prefs).unwrap(), "custom DNS and service order");
        fs::remove_file(&wifi).unwrap();
        symlink("absent", &wifi).unwrap();
        assert_eq!(run().matches("@@SKIPPED").count(), 3);
        assert!(wifi.is_symlink() && !sc.join("absent").exists());
        assert_eq!(fs::read_dir(&sc).unwrap().count(), 3);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn camera_sync_seeds_once_and_rejects_stale_preference_updates() {
        for path in [CAMERA_PREFS, AIRPLAY_PREFS] {
            check_mobile_preference_sync(path);
        }
    }

    #[cfg(target_os = "linux")]
    fn check_mobile_preference_sync(path: &str) {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("oneios-camera-sync-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let prefs = dir.join("ikernel-root").join(path);
        let run = |contents: &str, old: Option<&str>| {
            let upload = dir.join("upload");
            fs::create_dir(&upload).unwrap();
            let local = upload.join("f0");
            fs::write(&local, contents).unwrap();
            let item = UpdateItem {
                sha256: sha256_file_local(&local).unwrap(),
                local,
                in_root: true,
                rel: path.into(),
                mode: "0600",
            };
            let snapshots = old.map(|sha| (path.to_owned(), sha.to_owned()));
            let script = update_script(&[item], snapshots.as_slice())
                .replace(&format!("{PUSH}-upd"), "$PWD/upload")
                .replace("/data/local/tmp/oneios", "$PWD");
            assert!(!script.contains("/data/"));
            if old.is_some() {
                assert!(script.contains("cp -p --preserve=xattr "));
            }
            let output = std::process::Command::new("sh")
                .current_dir(&dir)
                .args(["-c", &format!("pidof() {{ return 1; }}\nsync() {{ :; }}\n{script}")])
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            String::from_utf8(output.stdout).unwrap()
        };
        assert!(run("seed", None).contains("@@UPDATED"));
        assert_eq!(fs::metadata(&prefs).unwrap().permissions().mode() & 0o777, 0o600);
        let seed_sha = sha256_file_local(&prefs).unwrap();
        fs::write(&prefs, "user choice").unwrap();
        assert!(run("second seed", None).contains("@@SKIPPED"));
        assert!(run("old merge", Some(&seed_sha)).contains("@@SKIPPED"));
        assert_eq!(fs::read_to_string(&prefs).unwrap(), "user choice");
        fs::set_permissions(&prefs, fs::Permissions::from_mode(0o640)).unwrap();
        let before = fs::metadata(&prefs).unwrap();
        assert!(run("merged", Some(&sha256_file_local(&prefs).unwrap())).contains("@@UPDATED"));
        assert_eq!(fs::read_to_string(&prefs).unwrap(), "merged");
        let after = fs::metadata(&prefs).unwrap();
        assert_eq!((after.uid(), after.gid(), after.mode()), (before.uid(), before.gid(), before.mode()));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn icon_state_update_preserves_metadata_and_rejects_stale_snapshots() {
        let rel = "private/var/mobile/Library/SpringBoard/IconState.plist";
        let item = UpdateItem {
            local: rel.into(),
            rel: rel.into(),
            sha256: "patched-sha".into(),
            mode: "0644",
            in_root: true,
        };
        let script = update_script(&[item], &[(rel.into(), "original-sha".into())]);
        assert!(script.contains("original-sha"));
        assert!(script.contains(&format!("cp -p \"$S/ikernel-root/{rel}\" \"$S/ikernel-root/{rel}.part\"")));
        assert!(script.contains(&format!("@@SKIPPED {rel} changed after reading")));
        assert!(!script.contains("chown root:root"));
    }
}
