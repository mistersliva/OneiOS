# Native `iKernel` Apple Account & App Store Audit (`24B156` / `SM-S931B`)

**Baseline checkout:** `5ca05ecc` (`main`)
**Reference phone bundle:** `oneios-report-20261222-185352-300277768746023838.zip` (`SM-S931B`, `pa1q`, `SM8750`, Galaxy S25; runtime `0.1.114`, guest `iOS 27.2.1 24B156 format 1`, OneOS `versionCode 350`, **`engine=ikernel`**)
**Scope:** Native `iKernel` (`runtime/ikernel`, `runtime/xnuhost/src/ikernel_host`, `tools/oneios-tool/crates/oneios-sapd`, `tools/sapd/compat`, `userland/store`). Hosted XNU (`kernel/patches/oneios-hosted/*`) is intentionally left untouched.

---

## 1. Findings from the Samsung S931B `iKernel` Session Log

The attached phone report contains `summary.txt`, `redaction-manifest.txt`, and `xnuhost-session.log` (13,447 lines; no separate guest unified `ioslog.txt` was captured in this bundle). Five concrete root causes explain why Apple Account sign-in and App Store downloads could not complete in that session:

1. **No SAPD kit was staged on the phone (`xnuhost-session.log:28`):**
   - `ikernel: sapd: off (no staged SAPD kit in /data/image/kernel.kc.gpuaddon, /data/image/overlay/userland/sapd, or /data/sapd-kit)`
   - Phone-built `iKernel` sets have no `kernel.kc.gpuaddon`. Unless `oneios-tool sapd kit-fetch --out /data/sapd-kit` (or the OneOS app's SAPD kit fetch) stages `/data/sapd-kit`, `xnuhost` skips starting `sapd` and sets `ONEIOS_NATIVE_SAPD=0` (`runtime/xnuhost/src/ikernel_host/sapd.rs:64-156`, `runtime/xnuhost/src/ikernel_host/run.rs:797`).
2. **`IOPlatformExpertDevice` was missing from `IOService` on runtime `0.1.114` (`xnuhost-session.log:361,364,608,612,1028,7473`):**
   - `amsaccountsd[113]`, `akd[116]`, `appstored[119]`, `itunesstored[143]`, `Preferences[207]`, and `accountsd[29]` all failed `IOServiceMatching("IOPlatformExpertDevice")`.
   - Without `IOPlatformExpertDevice`, `AMSDevice` (`deviceGUID` / `serialNumber`), `AKDevice`, and `ISSDevice` obtain `nil` hardware identity fields.
   - Commit `3d066a8b` (landed after `0.1.114`) added `iokit::inject_platform_identity` (`runtime/ikernel/src/main.rs:628`, `runtime/ikernel/src/iokit.rs:283-408`), promoting `dt_root` (`device-tree`) into `IOPlatformExpertDevice` (`planes |= 1`). However, pre-existing `registry.bin` files still lacked in-memory healing for missing root `region-info`, `regulatory-model-number`, `model-number`, and `/product` `udid-version = 2` / `V54` `product-id`.
3. **`ctkd` `SIGTRAP` (`brk`) crash loop every 10 s + `Preferences` 105 s `0x8BADF00D` hang (`xnuhost-session.log:568..12747, 6375`):**
   - On `0.1.114`, `AppleKeyStore` selector `43` (`kAksRefKeyOperation`) returned `0` with an empty output struct, causing `ctkd` to abort at `pc 0x187eefa30` (`Unexpected aks_key_type 0`) 20 times during the session and stalling `identityservicesd` and `Preferences`.
   - Commit `381650dd` (merged to `main` after `0.1.114`) fixed `AppleKeyStore` selector `43` on phone profiles (`runtime/ikernel/src/iokit.rs`) to return `kIOReturnUnsupported`, unblocking software fallback.
4. **`com_apple_driver_FairPlayIOKit` is absent in native `iKernel` (`xnuhost-session.log:5023`):**
   - `ikernel: appleid: fairplaydeviceid[277] IOKit lookup failed: no service: <dict><key>IOProviderClass</key><string>com_apple_driver_FairPlayIOKit</string></dict>`
   - Hosted XNU has `OneiOSFairPlay.cpp` (patch `0118`), whereas `runtime/ikernel/src/iokit.rs` had **no** `FairPlayIOKit` service or user client. `tools/oneios-tool/crates/oneios-ioslog/src/appleid.rs:214` explicitly marks this as the Step 3 (`fairplay`) blocker on native `iKernel`.
5. **Even at `HEAD` (`5ca05ecc`), `liboneios-appleid.dylib` and its companion shims were never staged or injected on native `iKernel`:**
   - The published `sapd-kit-<VERSION>.tar.zst` (`tools/oneios-tool/crates/oneios-sapd/src/kit.rs:123-132`) already ships signed iOS `arm64e` Mach-Os for `sapd-ios`, `lib/libhakios-mescal.dylib`, `lib/libhakios-store.dylib`, `lib/liboneios-fairplay.dylib`, `lib/liboneios-appleid.dylib`, `lib/liboneios-activation.dylib`, and `lib/liboneios-location.dylib`.
   - Yet `tools/oneios-tool/crates/oneios-sapd/src/native.rs:124` staged **only** `sapd-ios`, `lib/libhakios-mescal.dylib`, and the 4 Apple assets into `<scratch>/native-sapd/payload` (`/private/var/oneios/native-sapd`), and `runtime/ikernel/src/proc.rs:815-855` injected **only** `libhakios-mescal.dylib` (which hooks `AMSMescal` for signed-out catalog browse, **not** `SSVFairPlaySAPSession`, `SecItemAdd`/`SecItemUpdate`/`ACDKeychain`, `ISAMSBagShim`, or `AMSURLSession`).

---

## 2. Component Readiness Matrix (`5ca05ecc` Audit Baseline vs Native `iKernel`)

Status levels follow `docs/sapd.md` and `docs/changelogs/v0.1.72.md`:
`implemented` -> `host-tested` -> `staged` -> `booted` -> `phone-verified`.

| Subsystem / Artifact | Exact Location (`file:line`) | Hosted XNU (`5ca05ecc`) | Native `iKernel` (`5ca05ecc` before this work) | Native `iKernel` Gap Addressed Here |
|---|---|---|---|---|
| Persistent device identity (`serial`, `uuid`, `mlb`, `ecid`) | `runtime/ikernel/src/device_id.rs:34-184`, `runtime/ikernel/src/main.rs:621-629` | `booted` (`machine.rs`) | `host-tested` (`3d066a8b`; post-`0.1.114`) | Heal missing root `region-info`, `regulatory-model-number`, `model-number`, and `/product` `udid-version=2` + `V54` `product-id` in `iokit.rs` |
| `IOPlatformExpertDevice` in `IOService` plane | `runtime/ikernel/src/iokit.rs:336-366` | `phone-verified` | `host-tested` (`3d066a8b`; missing in `0.1.114` log) | Keep `dt_root` in `IOService \| IODeviceTree` (`planes \|= 1`) with full `V54` properties |
| `AppleCredentialManager` (`acm`) no-passcode stand-in | `runtime/ikernel/src/iokit/acm.rs:1-342`, `iokit.rs:2200-2202` | `not present` (`-5` on Hosted) | `host-tested` (published on phone profiles) | Already present on `iKernel`; answers selectors `0, 2, 7, 8, 12, 16` |
| `AppleKeyStore` selector `43` (`ctkd` SEP ref-key probe) | `runtime/ikernel/src/iokit.rs` (`381650dd`) | `booted` (`0115`/`0120`) | `host-tested` (crashed `ctkd` 20x in `0.1.114`) | Fixed on `main` (`381650dd`); pair with nested keychain + opt-in `SecKeyCreateRandomKey` fallback |
| `FairPlayIOKit` software device-identity bridge (`OFP1`/`OFS1`/`OHW1` + sel `100`) | `kernel/patches/oneios-hosted/fairplay/OneiOSFairPlay.cpp:1-700` | `host-tested` & `staged` (`0118`; sel `100` not yet phone-booted per `v0.1.72.md:8`) | **Missing** (`fairplaydeviceid[277]` lookup failed in S931B log) | Add `runtime/ikernel/src/iokit/fairplay.rs` publishing `com_apple_driver_FairPlayIOKit` (`selectors 0..5, 7, 8, 21, 22, 23, 26, 100`) |
| Native SAPD host/guest broker (`sapd` + `/private/var/oneios/sapd.sock`) | `runtime/xnuhost/src/ikernel_host/sapd.rs:1-215`, `oneios-sapd/src/native.rs:1-190` | `phone-verified` (`vsock:4099` catalog browse) | `host-tested` (off in S931B log because `/data/sapd-kit` absent) | Stage optional compat shims (`liboneios-{appleid,activation,location,fairplay}.dylib`) + `oneios-ipa` in `native.rs` |
| Exec-time shim injection (`akd`, `adid`, `accountsd`, `appstored`, `itunesstored`, `amsaccountsd`, `AppStore`, `mobileactivationd`, `locationd`, `fairplayd.H2`) | `runtime/ikernel/src/proc.rs:814-989` | `staged` (`0124` `oneios-appleid-compat=1`) | **Missing** (only `libhakios-mescal.dylib` injected) | Extend `proc.rs` to merge colon-joined `DYLD_INSERT_LIBRARIES` per daemon when shims exist under `/private/var/oneios/native-sapd/lib` |
| Guarded production fuses (`effective-production-status-ap = 1` + `liboneios-activation.dylib`) | `oneios-fwprep/src/registry.rs:544-560`, `ikernel_host/run.rs:793-802` | `host-tested` (`resolve_production_fuses`) | **Missing** (always `effective-production-status-ap = 0`) | Gate `ONEIOS_IKERNEL_PROD_FUSES=1` on active `sapd`, `compat != 0`, `identity-production-fuses != 0`, and staged `liboneios-activation.dylib` |
| `OneiOSAppleID.mm` iOS 27 `reversePushSamplingPercentageForTask:` (`APSR` disable) | `tools/sapd/compat/OneiOSAppleID.mm:1927-1940`, `docs/sapd.md:361` | **Broken on iOS 27** (hooked `"d"`, iOS 27 returns `"@"` `AMSBagValue *`) | **Broken on iOS 27** + never injected | Support both `"@"` (`AMSBagValue *` frozen `0.0`) and `"d"` (`double` `0.0`) |
| `OneiOSAppleID.mm` nested Keychain attributes & opt-in software SEP key | `tools/sapd/compat/OneiOSAppleID.mm:111-235` | Top-level `akpu`/ACL only | Not injected | Recursively downgrade `kSecPrivateKeyAttrs`/`kSecPublicKeyAttrs`; add opt-in `ONEIOS_APPLEID_SOFT_SEP_KEY=1` on `SecKeyCreateRandomKey` |
| Opt-in App Store download path (`STDRDL` / `STDQ` -> `volumeStoreDownloadProduct`) | `tools/sapd/compat/OneiOSAppleID.mm:1245-1790` (`ONEIOS_STORE_DOWNLOAD=1`) | `implemented` & `host-tested` (no boot-arg wiring) | **Not wired** | Add opt-in `oneios-store-download=1` switch -> `ONEIOS_STORE_DOWNLOAD=1` scoped strictly to the 5 store processes |
| Local IPA installer (`oneios-ipa`) on native `iKernel` | `userland/store/oneios_adhocsign.m:48-68`, `userland/store/oneios_ipa.m:1341-1370` | `implemented` (calls `kern.oneios_trust_load`; binds `0.0.0.0:8098`) | **Fails on `ENOENT`** (`no kern.oneios_trust_load`); binds `0.0.0.0` | Treat missing `kern.oneios_trust_load` (`ENOENT`/`ENOTSUP`) as non-fatal on `iKernel`; bind `127.0.0.1` by default (`--bind` opt-in) |
| FairPlay-encrypted App Store Mach-O handling (`LC_ENCRYPTION_INFO_64` `cryptid != 0`) | `runtime/ikernel/src/loader.rs:1535-1697` | Kernel requires `mremap_encrypted` / Apple keys | **Silent crash** (maps ciphertext -> `SIGILL`) | Detect `LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64` (`cryptid != 0`), log explicit diagnostic, and fail cleanly with `ENOEXEC` |

---

## 3. Answers to the 12 Mandatory Audit Questions

1. **Where are `libhakios-mescal.dylib`, `liboneios-appleid.dylib`, `liboneios-activation.dylib`, and `liboneios-location.dylib` built, signed, staged, and injected on Native `iKernel`?**
   - **Built & ad-hoc signed:** `tools/sapd/build-ios.sh` (invoked by `oneios-tool sapd kit-pack` in `tools/oneios-tool/crates/oneios-sapd/src/kit.rs:123-175`) cross-compiles and ad-hoc signs all six guest dylibs plus `sapd-ios` into `sapd-kit-<VERSION>.tar.zst`.
   - **Staged on Native `iKernel`:** `xnuhost` calls `oneios_sapd::native::prepare` (`runtime/xnuhost/src/ikernel_host/sapd.rs:124`, `tools/oneios-tool/crates/oneios-sapd/src/native.rs:88-165`), copying verified binaries from `/data/sapd-kit` (or `/data/image/overlay/userland/sapd`) into `<scratch>/native-sapd/payload`, which `ikernel` bind-mounts at `/private/var/oneios/native-sapd`. At `5ca05ecc`, `native.rs:124` only copied `libhakios-mescal.dylib`; after our change it stages `liboneios-{appleid,activation,location,fairplay}.dylib` (and `bin/oneios-ipa` if present).
   - **Injected on Native `iKernel`:** `runtime/ikernel/src/proc.rs` merges `DYLD_INSERT_LIBRARIES` at `posix_spawn` / `execve` (`copy_env_strings`). AMFI call `90` in `runtime/ikernel/src/bsd.rs:2958` returns `0x3ff`, allowing `DYLD_INSERT_LIBRARIES` and `__DATA,__interpose`, and `runtime/ikernel/src/bsd/sandbox.rs:391-420` leaves `/private/var/oneios/native-sapd` readable to containerized daemons and apps.

2. **Is `ONEIOS_STORE_DOWNLOAD=1` wired anywhere in `runtime/`, `userland/`, or launchd overlays?**
   - At `5ca05ecc`, **no** — `ONEIOS_STORE_DOWNLOAD` existed only inside `tools/sapd/compat/OneiOSAppleID.mm:100` (`store_download_enabled()`) and `docs/sapd.md:331`. Nothing in `runtime/` or `oneios-fwprep` ever passed it.
   - We wire it as an explicit opt-in switch `boot-args-add=oneios-store-download=1` (default `0`), forwarded by `xnuhost` as `ONEIOS_IKERNEL_STORE_DOWNLOAD=1` and injected by `runtime/ikernel/src/proc.rs` as `ONEIOS_STORE_DOWNLOAD=1` **only** into `accountsd`, `appstored`, `itunesstored`, `amsaccountsd`, and `AppStore`.

3. **How does `OneiOS` currently install third-party apps on Native `iKernel`, and what is missing for `oneios-ipa`?**
   - Native `iKernel` currently prepares `/usr/libexec/idroid-installd` (`dev.idroid.installd` in `tools/oneios-tool/crates/oneios-fwprep/src/launchd.rs:1013`), which scans host-staged bundles at boot, and leaves stock `/usr/libexec/installd` (`com.apple.mobile.installd`) + `installcoordinationd` enabled for `IXAppInstallCoordinator` / `LSApplicationWorkspace`.
   - `userland/store/oneios-ipa` (`oneios_ipa.m`, `oneios_adhocsign.m`, `oneios_ipainstall.m`) implements full ZIP extraction, framework/PlugIn traversal, `CMSDecoder` entitlements preservation, SHA-256 `CodeDirectory` v2.4 ad-hoc signing, and `IXAppInstallCoordinator` -> `LSApplicationWorkspace` fallback. On Native `iKernel`, it had two bugs: `load_trustcache_sysctl` failed hard when `sysctlbyname("kern.oneios_trust_load", ...)` returned `ENOENT` (even though `iKernel` executes ad-hoc signed Mach-Os without a kernel TrustCache), and `oneios-ipa watch` bound `0.0.0.0:8098` instead of `127.0.0.1:8098`.

4. **Why did `fairplaydeviceid` fail on S931B, and what does `FairPlayIOKit` actually solve vs not solve?**
   - On S931B (`xnuhost-session.log:5023`), `IOServiceMatching("com_apple_driver_FairPlayIOKit")` returned `no service` because `runtime/ikernel/src/iokit.rs` never registered `FairPlayIOKit`.
   - Adding `runtime/ikernel/src/iokit/fairplay.rs` provides a deterministic per-device software `FairPlayIOKit` service (`OFP1` 104-byte device certificate, `OFS1` 140-byte scoped signature, `OHW1` 24-byte hardware info slots `1..=20`, keyseed selector `7`, device-type selector `26`, and `adid` selector `100` 144-byte provisioning frame).
   - **Honest limit:** A software `FairPlayIOKit` unblocks `fairplaydeviceid` and `AMSUserAgent` local IOKit queries without hanging or crashing, and answers `adid` selector `100` with `0x0`. It **cannot** synthesize Apple factory-provisioned FairPlay private keys or decrypt FairPlay content/app keys (552-byte obfuscated DRM frames on selector `21` honestly return `kIOReturnUnsupported` `0xe00002c7`). Whether Apple's server-side `CoreADI` (`ADIProvisioningEnd`) accepts software selector `100` on `24B156` or still returns `-43004` requires a live phone boot verification (`docs/changelogs/v0.1.72.md:8`).

5. **What caused `ACMContextCreate failed: -5` / `Error Domain=AKAuthenticationError Code=-7066` in earlier OneiOS logs, and how does Native `iKernel` behave?**
   - On Hosted XNU (`docs/sapd.md:389-407`), `AppleCredentialManager` is absent (`-5`), and without `AppleKeyStore` selector `43` returning `kIOReturnUnsupported` or keychain `akpu`/ACL downgrade, `akd` falls into SEP/biometric token paths (`LAError -1000` -> `AKAuthenticationError -7066`).
   - Native `iKernel` **already** publishes a software `AppleCredentialManager` (`runtime/ikernel/src/iokit/acm.rs:1-342`) for unlocked no-passcode phone profiles (`selectors 0, 2, 7, 8, 12, 16`) and returns `kIOReturnUnsupported` on `AppleKeyStore` selector `43` (`381650dd`). Combining that with `liboneios-appleid.dylib` keychain downgrade (including nested `kSecPrivateKeyAttrs`/`kSecPublicKeyAttrs` and opt-in `ONEIOS_APPLEID_SOFT_SEP_KEY=1`) addresses the local SEP/passcode keychain failure modes.

6. **Why did `+[AMSPurchaseProtocolHandler reversePushSamplingPercentageForTask:]` fail to hook on iOS 27 (`24A446`/`24B156`)?**
   - `tools/sapd/compat/OneiOSAppleID.mm:1933` required Objective-C return type `"d"` (`double`, from iOS 16). On iOS 27 (`docs/sapd.md:361`), Apple changed that class method's signature to `@24@0:8@16` — returning an `AMSBagValue *` (`"@"`), not a `double`! Because `oneios_hook_method_checked` refused the type mismatch, APSR reverse-push sampling stayed enabled, risking 30 s IDS push timeouts (`Code=501` / `failureType=5002`) during `buyProduct`. Hooking `"@"` (returning `[AMSBagValue frozenBagValueWithKey:@"aps-sampling-percentage" value:@(0.0) valueType:2]`) alongside `"d"` resolves this ABI change.

7. **How is the production-fuse vs `mobileactivationd` hactivation conflict resolved on Native `iKernel`?**
   - `oneios-fwprep` (`registry.rs:555`) writes `effective-production-status-ap = 0` in `/chosen` so `mobileactivationd` hactivates without SEP/baseband activation tickets. However, Apple Account / Media Services expect production fuses (`1`) plus retail `region-info` (`LL/A`) and `regulatory-model-number` (`A3257`).
   - When `liboneios-activation.dylib` is staged and injected into `mobileactivationd` (forcing `CertificateProductionStatus=0` and `EffectiveProductionStatusAp=0` **only** inside `mobileactivationd` via `MGCopyAnswer` interposition), `xnuhost` sets `ONEIOS_IKERNEL_PROD_FUSES=1` and `iKernel` promotes `/chosen` `effective-production-status-ap` to `1` in-memory while keeping dev-fused `0` whenever the activation shim is absent or disabled.

8. **Which device-tree / MobileGestalt properties were missing or mismatched for `iPhone18,2` (`V54`) on Native `iKernel`?**
   - Pre-built `registry.bin` roots could miss `region-info` (`LL/A\0`), `regulatory-model-number` (`A3257\0`), or `model-number` (`MYW33\0`), and `/product` could miss `udid-version = 2` (needed for `CHIPID-ECID` UDID formatting) and the 20-byte `V54` `product-id` (`198f22780020de24b092bead6616e6f88085e33c`, `MGIsDeviceOfType`). Healing these in `runtime/ikernel/src/iokit.rs` (`apply_platform_identity`) fixes existing image sets without forcing the user to rebuild `os.img` from IPSW.

9. **Why is `iTunes/12.6.5 (Macintosh; OS X 10.15.7) ...` bound together with SAP (`setup_cert_bytes` / `SSVFairPlaySAPSession`) and `volumeStoreDownloadProduct`?**
   - As documented in `docs/sapd.md:310-375` and `DenialOfGravity/ios-redfin` (`phone/store/README.md`), `sapd` executes macOS `CoreFP` mode `200` / `210` (the macOS iTunes `sign-sap-setup-cert` contract). Apple's `MZAuth` / `MZFinance` endpoints validate the SAP prime/exchange flavor against the `User-Agent` (`iTunes/12.6.5`), normalize macOS storefront suffix `,32` back to iOS `,29`, and serve DRM-free / account-bound re-downloads (`STDRDL`) and free-item claims (`STDQ`) via `MZFinance.woa/wa/volumeStoreDownloadProduct`.

10. **What happens after `appstored` downloads an IPA from the App Store on Native `iKernel` (`LC_ENCRYPTION_INFO_64`)?**
    - This is the most important architectural distinction to state honestly:
      - **Local / developer / ad-hoc / unencrypted IPAs (`cryptid=0`)** installed via `oneios-ipa` (or `IXAppInstallCoordinator`) map and execute cleanly on Native `iKernel`.
      - **App Store binaries delivered with FairPlay Mach-O page encryption (`LC_ENCRYPTION_INFO_64` with `cryptid=1`)**: on real Apple silicon or macOS iTunes/Apple Configurator workflows, FairPlay segments are decrypted only when authorized `fairplayd` + kernel `mremap_encrypted` keys exist (unless the endpoint delivers unencrypted pages or `cryptid=0`). Native `iKernel` (`runtime/ikernel/src/loader.rs`) has no FairPlay decryption keys and **must not** attempt DRM circumvention. Previously, `map_macho` mapped `cryptid=1` ciphertext directly into executable memory, causing an opaque `SIGILL` crash; we add explicit `LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64` detection in `loader.rs` so `iKernel` logs `FairPlay-encrypted (cryptid=...)` clearly and returns `ENOEXEC`.

11. **Are any launchd daemons required by Apple Account / App Store disabled by `oneios-fwprep` on Native `iKernel`?**
    - Audited `tools/oneios-tool/crates/oneios-fwprep/src/launchd.rs`: `akd`, `adid`, `accountsd`, `amsaccountsd`, `amsengagementd`, `appstored`, `itunesstored`, `itunescloudd`, `installd`, `installcoordinationd`, `fairplayd.H2`, `passd`, `nsurlsessiond`, `trustd`, and `securityd` are **all kept enabled**. Only hardware/daemon crash loops unrelated to Store/Account (`biokitaggdd`, `nfcd`, `seld`, `NearField`, telemetry uploaders) are disabled.

12. **What security invariants and CI gates govern these changes?**
    - Zero Apple binaries, certificates, keys, or `.py` scripts in git (`.github/scripts/check-tracked-files.sh`, `.github/scripts/check-invariants.sh`).
    - Zero logging or persistence of Apple ID passwords, 2FA codes, cookies, `X-Apple-HB-Token`, PETs, or `authorization.fpauth`.
    - `oneios-store-download` defaults to `0` (strictly opt-in).
    - `oneios-ipa watch` binds `127.0.0.1` by default (never `0.0.0.0` without explicit `--bind`).

---

## 4. iOS 27.3 (`24C69`) `akd` `-7005` Investigation & Separate `MZAuth` Path Analysis

### 4.1 Exact Cause of `AKAuthenticationError Code=-7005` After `Successful SRP!`

Static analysis of `iOS 27.3 (24C69)` `akd` (`arm64e`, `/System/Library/PrivateFrameworks/AuthKit.framework/akd`) and live comparison of Apple's `gsa.apple.com/grandslam/GsService2/lookup` URL bags revealed the exact post-SRP continuation path:

1. **`AKAuthenticationServerResponse` (`initWithSRPContext:scopedTokenHarvesterProvider:`)** parses `Status` and `spd` fields from the GSA SRP `complete` response:
   - `hsc` (`HTTP status code`): `409` (`0x199`) -> `isSecondaryActionRequired = YES`, `433` -> Anisette resync, `434` -> Anisette reprovision, `435` -> URL switch, `436` -> retry, `443` -> time adjustment (`st`) + retry, `503` -> server backoff.
   - `au` -> `secondaryActionURLKey` (bag key such as `trustedDeviceSecondaryAuth` or `secondaryAuth`); `autype == 1` -> `isSecondaryActionURLGSEndpoint = YES`; `apb` -> `allowPiggybacking`; `fidoAuth` -> `isFidoAuthRequired`; `naurl` -> native action URL key; `ec`/`em`/`tt`/`sm` -> error/secondary action metadata; `t` -> tokens (`GsIdmsToken`, `PET`, `CK`, `PRK`, `continuationKey`).
2. **Post-SRP continuation in `akd` (`0x1000cc4a0..0x1000cc880`, `0x1000d4d50..0x1000d71b0`)**:
   - First checks `[response allowPiggybacking]` (`apb`). On native iOS clients, `apb=1` enters `startPiggybackingForServerResponse:` (`ENTER_VERIFICATION_CODE_PIG` / `ClientUIPresentSecondFactor`).
   - Otherwise checks `[response isSecondaryActionRequired]` (`hsc == 409`) -> `_performSecondaryActionWithServerResponse:context:client:completion:`.
   - Inside `_performSecondaryActionWithServerResponse:`:
     - If `secondaryActionURLKey` (`au`) is non-nil and not a GS endpoint, `akd` calls `_beginServerDrivenSecondaryActionWithURLKey:` -> `[bag _urlAtKey:secondaryActionURLKey]` (`0x1000d7094`). If `_urlAtKey:` returns `nil`, `akd` logs `"There was no URL in the bag for key: %@"` and returns **`AKAuthenticationError -7005`** (`0x1000d71ac`).
     - If `secondaryActionURLKey` is `nil` (and neither `masterKeyEligible` nor `isFidoAuthRequired`), `akd` logs `"Secondary action server URL is missing"` and returns **`AKAuthenticationError -7005`** (`0x1000d5808`).
3. **Windows iTunes vs iOS 27.3 URL Bag Contamination (live-verified)**:
   - Fetching `https://gsa.apple.com/grandslam/GsService2/lookup` with iOS 27.3 `X-MMe-Client-Info` returns **185** URL keys (including `hsa2TwoFactorAuthApprovalFlowUrl`, `hsa2SmsAuthApprovalFlowUrl`, `validActiveSmsCodeUrl`).
   - Fetching the same endpoint with Windows iTunes `X-MMe-Client-Info` returns only **123** URL keys (**62 iOS keys omitted**).
   - Previously, `OneiOSAppleID.mm` rewrote `X-MMe-Client-Info` and `User-Agent` for *all* requests to `gsa.apple.com`, including `/grandslam/GsService2/lookup`, contaminating `akd`'s URL bag with the 123-key Windows bag.
   - **Fix (`OneiOSCompatLogic.h` + `OneiOSAppleID.mm`)**: Restrict `X-MMe-Client-Info` and `User-Agent` alignment via `oneios_anisette_should_align_client_info_c(host, path)` so `/grandslam/GsService2/lookup` and `/grandslam/GsService2/fetchGlobalConfigs` always use native iOS headers (preserving all 185 iOS bag keys), while SRP/auth endpoints (`/grandslam/GsService2`, `/grandslam/GsService2/fetchAuthMode`, `idmsa.apple.com`) stay aligned with the Anisette provider.
   - **Safe diagnostics**: Hook `-[AKAuthenticationServerResponse initWithSRPContext:scopedTokenHarvesterProvider:]` and `initWithSRPContext:` read-only to log non-secret protocol metadata (`ec`, `secAct`, `secKey`, `gsEnd`, `apb`, `fido`, `resync`, `reprov`, `urlSw`, `retry`, `hasPET`, `hasMaster`) with zero secret/token/password/2FA logging and zero response spoofing.

### 4.2 Separate `MZAuth` Path via `sapd` for App Store (Independent of Full iCloud Login)

- **Native two-stage App Store path (`AMSAuthenticateTask` -> `akd` -> `MZAuth` + `sapd`)**:
  - `AppStore` / `amsaccountsd` uses `akd` (`AKServiceTypeStore`, independent of iCloud) to obtain a PET via SRP + real 2FA, then exchanges it at `auth.itunes.apple.com/auth/v1/native*` (`MZAuth`) signed by `sapd` (`SSVFairPlaySAPSession` -> `127.0.0.1:8099/sign`, `iTunes/12.6.5` UA, storefront `,32 -> ,29`). Fixing `akd`'s post-SRP 2FA continuation keeps the native App Store UI and `ACAccountStore` `iTunesStore` account intact without requiring iCloud login.
- **Standalone `MZAuth` path via `sapd` (no `akd` / no Anisette / no iCloud)**:
  - Apple's Store authentication endpoint (`auth.itunes.apple.com/auth/v1/native/fast` / `buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate`) accepts `iTunes/12.6.5` + `X-Apple-ActionSignature` from `sapd` directly (the `ipatool` / Apple Configurator 2 contract): attempt 1 triggers a real 2FA push to the user's trusted device; attempt 2 submits the user's real 6-digit 2FA code to obtain `passwordToken` (`X-Token`) and `dsPersonId` (`DSID`), which can call `volumeStoreDownloadProduct` and install unencrypted/compatible IPAs via `oneios-ipa`.
  - **Tradeoff**: A standalone `MZAuth` CLI completely avoids `akd`/Anisette/iCloud, but does not by itself populate the stock `AppStore.app`'s `ACAccountStore` session unless bridged into `com.apple.account.iTunesStore`; therefore fixing the native `akd` 2FA continuation remains the cleanest path for stock `AppStore.app`, with standalone `sapd` `MZAuth` as a viable fallback for CLI/store downloads.

---

## 5. iOS 27.3 (`24C69`) Separation of iCloud NAC/Absinthe (`-42184`) vs App Store `MZAuth` (`HTTP 200`, `content-length: 0`)

Live testing on `SM-S931B` (`iOS 27.3 24C69`, Native `iKernel`) with macOS `CoreADI-26.x86_64` Anisette confirmed that **Apple ID SRP + real 6-digit 2FA + PET handoff succeed**, and that the two remaining failures are **completely independent subsystems** that must not be conflated.

### 5.1 Confirmed PET Issuance (Direct Log Evidence)

On S931B (`24C69`), after entering a real 6-digit 2FA code on the native prompt:
- `AppStore`: `AMSUIAuthenticateTask: Sending PET to auth plugin. PET = H:8b3d3442c3` (and subsequent session `H:aa230fd395`)
- `accountsd[28]` (`15:17:45.052295Z`): `AMSVerifyCredentialsTask: [47FCEE1F] Using PET for auth request. PET = H:aa230fd395 | source = options`
- `akd`: `OneiOSAppleID: SRPResponse ec=0 secAct=0 secKey=(nil) gsEnd=0 apb=0 fido=0 resync=0 reprov=0 urlSw=0 retry=0 hasPET=1 hasMaster=1`

*(All hashes `H:...` are Apple's own redacted os_log digests; no raw PETs, passwords, or 2FA codes are logged or stored.)*

### 5.2 Path A — iCloud Sign-In (`Preferences` / `AAAbsintheError = -42184`)

**Observed failure chain in `Preferences[225]` and `launchd[1]` (`ioslog`, 2026-12-24 15:26:01–02Z):**
```text
15:26:01.744008Z Preferences[225] Error [com.apple.authkit:core] Invalid state found, sending no BAA headers.
15:26:01.747052Z Preferences[225] Default [com.apple.appleaccount:signpost] BEGIN [153]: InitializeAbsinthe
15:26:01.961931Z launchd[1] Simpledump [user/501:] failed lookup: name = com.apple.fairplayd.versioned, flags = 0x1, requestor = absd[234], error = 3: No such process
15:26:01.962197Z launchd[1] Simpledump [user/501:] failed lookup: name = com.apple.fairplayd, flags = 0x1, requestor = absd[234], error = 3: No such process
15:26:01.962432Z Preferences[225] Error [com.apple.appleaccount:log] Failed to initialize context: -42184
15:26:01.962475Z Preferences[225] Error [com.apple.appleaccount:log] Failed to fetch request info Error Domain=com.apple.AppleAccount.Error Code=-4403 UserInfo={AAAbsintheError=-42184}
15:26:01.962490Z Preferences[225] Error [com.apple.appleaccount:log] Failed to initialize NAC session, error: Error Domain=com.apple.AppleAccount.Error Code=-4403 UserInfo={AAAbsintheError=-42184}
15:26:02.153414Z Preferences[225] Default [com.apple.cfnetwork:h3stream] ... received response, status 400
15:26:02.574565Z Preferences[225] Error [com.apple.appleaccount:log] AASignInFlowController: Sign in - validation failed with error: Error Domain=com.apple.appleaccount Code=400
```

**Root cause (two distinct layers — NOT a malformed `setup.icloud.com` request format):**
1. **Immediate proximate cause of `-42184` (missing Mach service):** `absd[234]` is running and attempts `bootstrap_look_up("com.apple.fairplayd.versioned")` followed by `bootstrap_look_up("com.apple.fairplayd")`. Both fail with `error = 3: No such process` (`0.23 ms` before `Failed to initialize context: -42184`), because OneiOS's v26 native launchd policy (`tools/oneios-tool/crates/oneios-fwprep/src/launchd.rs:716-750`, `docs/sapd.md:105`) intentionally omits `com.apple.fairplayd.H2` (`"On native 24B156 the H2 program exits immediately, leaving clients waiting for a Mach listener"`).
   - Note: Section 3 item 11 above reflected the pre-v26 launchd audit; the live v26 policy explicitly prunes stock `com.apple.fairplayd.H2` unless overridden in `disabled.plist`.
2. **Underlying architectural blocker (SEP / factory FairPlay & BAA attestation):** `com.apple.fairplayd.H2` was omitted because on Native `iKernel` it sends Apple's 552-byte obfuscated FairPlay/Absinthe RPC to `FairPlayIOKit` selector `21` (and requires SEP/factory FairPlay keys), which `runtime/ikernel/src/iokit/fairplay.rs:483` deliberately refuses with `kIOReturnUnsupported` (`0xe00002c7`) rather than faking hardware DRM. In parallel, `Preferences[225]` logs `Invalid state found, sending no BAA headers` (no Apple hardware Basic Attestation keys). Because both Absinthe/NAC (`-42184`) and BAA headers are absent, `setup.icloud.com` rejects `AALoginAccountRequest` (`1298 B` over HTTP/3) with `HTTP 400` (`response_bytes=496` -> `com.apple.appleaccount Code=400`).

**Conclusion for Path A:** Full iCloud sign-in (`setup.icloud.com`) is blocked by Apple's hardware-backed Absinthe/NAC (`fairplayd.H2` -> SEP/factory keys) and BAA attestation, not by a request-encoding bug. It is **not** required for App Store Media & Purchases.

### 5.3 Path B — App Store `MZAuth` (`auth.itunes.apple.com/auth/v1/native` `HTTP 200`, `content-length: 0`)

App Store sign-in (`accountsd` -> `AMSVerifyCredentialsTask` -> `https://auth.itunes.apple.com/auth/v1/native`) does **not** use `absd` / `AAAbsintheError -42184`. Instead, it uses **Mescal / SAP** (`X-Apple-ActionSignature`) plus Anisette headers and the PET from `akd`.

#### Live HTTP Probe Matrix (`auth.itunes.apple.com` & `buy.itunes.apple.com`, zero credentials)

| Endpoint | Method | `User-Agent` | `Content-Type` / `Accept` | `X-Apple-ActionSignature` | HTTP Status & Key Headers |
|---|---|---|---|---|---|
| `/auth/v1/native` | `GET` | iOS 27.3 `Accounts/113` | — | none | `405`, `allow: POST,OPTIONS` |
| `/auth/v1/native` | `POST` | iOS 27.3 `Accounts/113` | `application/json` / `application/json` | none | `406`, `content-length: 0` |
| `/auth/v1/native` | `POST` | iOS 27.3 `Accounts/113` | `application/x-apple-plist` / `application/x-apple-plist` | none | `406`, `content-length: 0` (`MZAuth` responds with `text/xml`, not `application/x-apple-plist`) |
| `/auth/v1/native` | `POST` | iOS 27.3 `Accounts/113` | `application/x-apple-plist` / `*/*` or `text/xml` | none | **`200`**, `content-length: 0`, `g: t`, `apple-originating-system: MZAuth`, `x-runtime: 0.0008s` |
| `/auth/v1/native` | `POST` | iOS 27.3 `Accounts/113` | `application/x-apple-plist` / `*/*` | `AAAA` (malformed 3 B) | `500`, `text/html` (170 B) |
| `/auth/v1/native` | `POST` | iOS 27.3 `Accounts/113` | `application/x-apple-plist` / `*/*` | base64(501 B invalid SAP) | **`200`**, `content-length: 0`, `g: t`, `apple-originating-system: MZAuth`, `x-runtime: 0.0035s` |
| `/auth/v1/native` | `POST` | `iTunes/12.6.5` | `application/x-apple-plist` | none | `404` (or `301` in `accountsd`) |
| `/auth/v1/native/fast?guid=...` | `POST` | iOS 27.3 `Accounts/113` | `application/x-apple-plist` | none or 501 B invalid | `400`, `content-type: text/xml`, `content-length: 0`, `x-runtime: 0.004s` |
| `/auth/v1/native/fast?guid=...` | `POST` | `iTunes/12.6.5` | `application/x-apple-plist` | none | `204` (no body) |
| `buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate` | `POST` | `iTunes/12.6.5` | `application/x-apple-plist` | none | `404 Not Found` (un-sharded host deprecated) |

**What `HTTP 200, content-length: 0, g: t` means:**
Apple's `MZAuth` (`daiquiri-amp-commerce-l7services-int-003-st`) returns an **empty `HTTP/2 200` (`content-length: 0`, header `g: t`, no `Content-Type`, no XML plist body)** whenever a `POST /auth/v1/native` request has a missing or **unaccepted/invalid** `X-Apple-ActionSignature` (runtime rises from `0.8 ms` with no header to `3.5 ms` with a 501-byte blob, proving the server parses and rejects the SAP signature silently with an empty 200 rather than a 401/403). `AMSURLSession` then logs `Object decoding produced no object. Continuing request completion handling without object.` and `AMSVerifyCredentialsTask` fails with `AMSErrorDomain Code=0` (`result.object = (null)`).

#### Live iOS 27 URL Bag vs `tools/sapd` Signature Format Audit

Fetched live from `https://init.itunes.apple.com/bag.xml?ix=6` (iOS 27.3 `Accounts/113` UA):
- `authenticateAccount`: `https://auth.itunes.apple.com/auth/v1/native`
- `sign-sap-version`: **`200`** (matches `tools/sapd/src/lib.rs` `SAP_VERSION = 200`)
- `sign-sap-setup-cert`: `https://s.mzstatic.com/sap/setupCert.plist` (matches `sapd`)
- `sign-sap-setup`: **`https://fpinit.itunes.apple.com/v1/signSapSetup`** — **differs from `tools/sapd/src/lib.rs:60`**, which uses `https://fpinit.itunes.apple.com/v1/signSapSetup/legacy`
- `sign-sap-request`: includes `'auth/v1': ['native']` and `'auth/v1/native': ['fast']` (standard full-body SAP v200; `/auth/v1/native` is **not** in `signed-actions` partial-field signing)

**Concrete blockers identified in `accountsd` -> `MZAuth`:**
1. **SAP setup endpoint / client-flavor mismatch:** `sapd` runs macOS 10.9 `CoreFP` against `/v1/signSapSetup/legacy` with `SAP_HARDWARE_ID = \x02ONEIOS`, producing a 501-byte raw binary signature (`application/octet-stream`) that `OneiOSAppleID.mm` base64-encodes into `X-Apple-ActionSignature`. `accountsd` sends that signature to `/auth/v1/native` with an **iOS 27.3 `Accounts/113`** `User-Agent`, whereas `/auth/v1/native` expects a session established via `/v1/signSapSetup` matching the client's device/session context — and silently drops unaccepted signatures with `HTTP 200, content-length: 0, g: t`.
2. **Cross-platform Anisette / GUID gaps in `accountsd`:** In `accountsd[28]` (`[47FCEE1F]`), `AMSURLRequestEncoder` logged `Failed to add GUID parameters` / `Failed to add GUID header` (`AMSErrorDomain code=2`) and `AMSAnisette (type: 2)` failed locally with `-45061`, after which `OneiOSAppleID.mm` (`aligned MZAuth request ... sapd=1 ani=1 hadMD=1 body=1263`) attached macOS `CoreADI-26.x86_64` `X-Apple-I-MD*` headers to an iOS 27.3 `iPhone18,2` request. Also note `sapd=1` confirms `X-Apple-ActionSignature` was still empty when `NSURLSession` dispatched the request, so `OneiOSAppleID.mm`'s fallback signed the 1263-byte body directly.

### 5.4 Verified Experimental Results & Next Compatible Path (No Attestation/DRM Bypass)

1. **Tested `SAPD_SETUP_URL = https://fpinit.itunes.apple.com/v1/signSapSetup` (from iOS 27 bag) with live `sapd-host`:**
   - `CoreFP` SAP v200 setup against `/v1/signSapSetup` **succeeds** (`sapd: signer ready`, 501-byte signature / 668-char base64).
   - However, `POST https://auth.itunes.apple.com/auth/v1/native` **still returns empty `HTTP/2 200 (content-length: 0, g: t, x-runtime: 4 ms)`** under both iOS 27 `com.apple.accountsd/1.0` UA and `AppStore/3.0 MacOS/15.2` UA.
   - **Definitive conclusion for `/auth/v1/native`:** The blocker is **not** `/legacy` vs `/v1/signSapSetup` URL, **not** `Content-Encoding` (`magic=3c3f` uncompressed XML plist), and **not** missing `X-Apple-ActionSignature` (`AMSMescalSession signData:bag: 1263 B -> sapd 501 B`, `sig=668->668`, `hasGuid=1`). Apple's `MZAuth` `/auth/v1/native` endpoint rejects macOS 10.9 `CoreFP` SAP v200 signatures (`SAP_HARDWARE_ID=\x02ONEIOS`) silently with empty `HTTP 200 (g: t)`.
2. **Tested `p25-buy` / `p55-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate`:**
   - Accepts `sapd`'s real 668-char `X-Apple-ActionSignature` with `User-Agent: iTunes/12.6.5` and returns `HTTP/2 200`, `content-type: text/xml; charset=UTF-8`, `apple-originating-system: MZFinance` (live-verified `pod=25` / `pod=55`).
   - Routing iOS 27 `accountsd`'s PET payload (`credentialSource`, `isSilentAuthentication`, `passwordSettings`, `deviceOffersCheck`) to `p55-buy` is incompatible (triggers `x-apple-amd-action: SP` -> `/auth/v1/otp/1.5/finish` and `HTTP 403 Forbidden` on retries).
3. **Live-tested standalone `oneios-ipa auth-login` (`p25-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate`, `iTunes/12.6.5` + `sapd`):**
   - Without Anisette headers: `p25-buy` accepts the `sapd` signature and returns `HTTP 200`, `text/xml`, `customerMessage = AMD-Action:authenticate:SP` (`x-apple-amd-action: SP` + 347-byte base64 `SPIM` in `x-apple-amd-data`) — Apple requires **Type 2 AMD** ADI provisioning rather than Type 1 GSA Anisette.
   - With Type 1 GSA `X-Apple-I-MD*` headers (`dsid = -2`) or extra `X-Apple-AMD-RINFO`: `p25-buy` returns `HTTP 204` (empty body).

### 5.5 Breakthrough — Type 2 AMD (`dsid = -1`) + HTTP 307 Redirect -> Live Native App Store Sign-In (S931B, iOS 27.3 `24C69`)

Separating the four App Store stages (`akd` SRP+2FA+PET -> Type 2 AMD ADI provisioning -> `MZFinance` authentication & pod redirect -> Media & Purchases session vs. FairPlay DRM) resolved native App Store sign-in on S931B:

1. **Type 2 AMD ADI Provisioning (`dsid = -1`, distinct from Type 1 GSA `dsid = -2`):**
   - `MZFinance` ignores Type 1 GSA `X-Apple-I-MD*` (`dsid = -2`) and responds with `x-apple-amd-action: SP` + 347-byte `SPIM` (`x-apple-amd-data`).
   - Provisioning against `CoreADI` with **`dsid = -1`** (Type 2 AMD; `dsid = -2` fails `ADIProvisioningEnd` with `Adi(-45034)`):
     1. `ADIProvisioningStart(dsid = -1, spim)` -> 276-byte `CPIM`.
     2. `POST https://auth.itunes.apple.com/auth/v1/otp/1.5/finish` with XML plist `<key>clientData</key><string><base64(cpim)></string>` -> `HTTP 200` (`797 B`: `settingInfo` 375 B + `transportKey` 16 B).
     3. `ADIProvisioningEnd(session, settingInfo, transportKey)` -> succeeds cleanly.
     4. `ADIOTPRequest(dsid = -1)` -> produces **`X-Apple-AMD`** (24 B / 32 ch) and **`X-Apple-AMD-M`** (60 B / 80 ch), with **no** `X-Apple-AMD-RINFO` and **no** Type 1 `X-Apple-I-MD*` headers.
2. **Preserving `iTunes/12.6.5` UA + Type 2 AMD Across `HTTP 307` Pod Redirect:**
   - `accountsd` (`OneiOSAppleID.mm`) strips Type 1 `X-Apple-I-MD*`, attaches Type 2 `X-Apple-AMD` / `X-Apple-AMD-M` (from `/private/var/oneios/amd.url` or `ONEIOS_AMD_URL`), keeps `sapd`'s 668-char `X-Apple-ActionSignature`, and routes `/auth/v1/native` to `p25-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate?guid=<guid>` with `User-Agent: iTunes/12.6.5`.
   - `p25-buy` returns **`HTTP 307`** redirecting to the account's home pod (`p36-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate`).
   - Hooking `-[AMSURLSession URLSession:task:willPerformHTTPRedirection:newRequest:completionHandler:]` (wrapping `completionHandler` so `AMSURLSession`'s post-redirect re-encoding cannot revert `User-Agent` to iOS 27 or drop Type 2 AMD) preserves `iTunes/12.6.5` + fresh `X-Apple-AMD` / `X-Apple-AMD-M` on the redirected POST.
3. **Live Verification on Samsung S931B (`24C69`, Native `iKernel`, `000000000000003c.tracev3`):**
   - `akd[124]`: `SRPResponse ec=0 ... hasPET=1 hasMaster=1` (real Apple 2FA + PET).
   - `accountsd[29]`: `aligned MZAuth POST /auth/v1/native -> p25-buy.itunes.apple.com (sapd=0 ani=1 amd=1 hadMD=1 sig=668->668 body=1263 magic=3c3f ctype=application/x-apple-plist hasGuid=1)`.
   - `p25-buy` -> `http=307 loc=p36-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate`.
   - `accountsd[29]`: `preserved iTunes UA + Type 2 AMD on redirect -> p36-buy.itunes.apple.com (sig=668)`.
   - `p36-buy` -> **`http=200 ctype=text/xml; charset=UTF-8 clen=1048 pod=36 ck=1`** (authenticated `MZFinance` session + cookies; App Store UI confirmed signed in on device).
4. **Honest Remaining Boundaries (No Attestation / DRM Bypass):**
   - **Verified working on Native `iKernel`:** `akd` Apple ID SRP + real 2FA + PET, Type 2 AMD (`dsid = -1`) provisioning, native App Store Media & Purchases sign-in (`p36-buy` `HTTP 200` + cookies), App Store catalog browsing via `sapd`, local/unencrypted IPA installation via `oneios-ipa`, and in-place `Restart OneiOS` button in `OneiOS.app` (note: in-place `exec /proc/self/exe` currently keeps the prior `launchd.plist` bind mount, so a full restart via `Return to One UI` is needed when `sapd-native` re-staging is required).
   - **Still gated by Apple hardware/DRM:** Full iCloud sign-in (`setup.icloud.com` Absinthe/NAC `-42184` via `fairplayd.H2`/SEP + BAA headers) and FairPlay-encrypted (`cryptid = 1`) App Store Mach-O binary decryption remain intentionally un-bypassed.
