#!/bin/sh
# OneiOS Standalone Project Treble boot entrypoint (/system/bin/oneios-treble-init).
# Started by /system/etc/init/oneios-treble.rc after /data is mounted on FBE or unencrypted devices.
# Boots iOS 27.3 (24C69) directly with the native iKernel runtime over unmodified /vendor Treble
# HALs (no Gunyah virtualization, full CPU/RAM/GPU access, zero Android framework).
#
# Safety contract (AGENTS.md / oneos/interface.md):
# - Never touches /sys/power, never grabs side keys, never reboots.
# - Never auto-marks slot _b successful (bootloader auto-rolls back to slot _a on failure
#   until the host explicitly runs `oneios-tool phone gsi mark-good`).
# - Always keeps adbd running so root ADB debugging/recovery works even if staging is missing.
# - Leaves thermal / 55 C battery safeguard enforcement active in xnuhost (session-mode=takeover).
set -eu

STAGE=/data/local/tmp/oneios
LOG_DIR=$STAGE/logs
SESSION_DIR=$STAGE/session
CONF_DIR=$STAGE/config
DATA_DIR=$STAGE/data
INIT_LOG=$LOG_DIR/treble-init.log
XNUHOST_LOG=$LOG_DIR/xnuhost.log
XNUHOST_BIN=$STAGE/runtime/bin/xnuhost
IKERNEL_BIN=$STAGE/runtime/bin/ikernel
DEFAULT_IKERNEL_ROOT=$STAGE/ikernel-root
IMAGE_MANIFEST=$STAGE/image/manifest.json
CONF_FILE=$CONF_DIR/xnuhost.conf
A64_TABLE=$CONF_DIR/a64-patch-table.bin

mkdir -p "$LOG_DIR" "$SESSION_DIR" "$CONF_DIR" "$DATA_DIR" "$DATA_DIR/ikernel-scratch" 2>/dev/null || true

log_line() {
	ts=$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "boot")
	printf '[%s] oneios-treble: %s\n' "$ts" "$*" >>"$INIT_LOG" 2>/dev/null || true
}

klog() {
	log_line "$*"
	if [ -w /dev/kmsg ]; then
		printf '<6>oneios-treble: %s\n' "$*" >/dev/kmsg 2>/dev/null || true
	fi
}

conf_get() {
	key=$1
	[ -r "$CONF_FILE" ] || return 0
	sed -n "s/^[[:space:]]*${key}[[:space:]]*=[[:space:]]*//p" "$CONF_FILE" 2>/dev/null | tail -n 1 | tr -d '\r'
}

slot=$(getprop ro.boot.slot_suffix 2>/dev/null || echo "unknown")
crypto=$(getprop ro.crypto.state 2>/dev/null || echo "unknown")
klog "init starting (slot=${slot} crypto=${crypto})"

# Ensure adb_root, adbd, and USB configfs UDC are active so root ADB is always reachable
# without system_server's UsbDeviceManager (works on both g1/b.1 and vendor-named gadgets).
setprop ro.oneios.treble.standalone 1 2>/dev/null || true
setprop persist.sys.usb.config adb 2>/dev/null || true
setprop service.adb.root 1 2>/dev/null || true
stop vendor.usbgadget-hal 2>/dev/null || true
start adb_root 2>/dev/null || true
setprop sys.usb.configfs 1 2>/dev/null || true
setprop sys.usb.config adb 2>/dev/null || true
start adbd 2>/dev/null || true

usb_cfgfs=$(getprop sys.usb.configfs 2>/dev/null || true)
usb_ctrl=$(getprop sys.usb.controller 2>/dev/null || true)
if [ -z "$usb_ctrl" ]; then
	for u in /sys/class/udc/*; do
		[ -e "$u" ] || continue
		usb_ctrl=$(basename "$u")
		setprop sys.usb.controller "$usb_ctrl" 2>/dev/null || true
		break
	done
fi
usb_ffs=$(getprop sys.usb.ffs.ready 2>/dev/null || true)

bind_usb_gadget() {
	gadget=$1
	[ -d "$gadget" ] || return 1
	[ -n "$usb_ctrl" ] || return 1
	[ -d "$gadget/functions/ffs.adb" ] || return 1
	cur_udc=$(cat "$gadget/UDC" 2>/dev/null || true)
	[ -z "$cur_udc" ] || return 0
	cfg=""
	for c in "$gadget/configs/b.1" "$gadget/configs/c.1" "$gadget/configs"/*; do
		if [ -d "$c" ]; then
			cfg=$c
			break
		fi
	done
	[ -n "$cfg" ] || return 1
	cfg_name=$(basename "$cfg")
	echo 0x18d1 >"$gadget/idVendor" 2>/dev/null || true
	echo 0x4e11 >"$gadget/idProduct" 2>/dev/null || true
	echo adb >"$cfg/strings/0x409/configuration" 2>/dev/null || true
	if [ ! -e "$cfg/f1" ] && [ ! -e "$cfg/function0" ] && [ ! -e "$cfg/ffs.adb" ]; then
		ln -s "$gadget/functions/ffs.adb" "$cfg/f1" 2>/dev/null || true
	fi
	if [ -d "$gadget/os_desc" ] && [ ! -e "$gadget/os_desc/$cfg_name" ]; then
		ln -s "$cfg" "$gadget/os_desc/$cfg_name" 2>/dev/null || true
	fi
	echo "$usb_ctrl" >"$gadget/UDC" 2>/dev/null || true
	setprop sys.usb.state adb 2>/dev/null || true
	return 0
}

usb_udc=""
for g in /config/usb_gadget/g1 /config/usb_gadget/*; do
	[ -d "$g" ] || continue
	bind_usb_gadget "$g" || true
	usb_udc=$(cat "$g/UDC" 2>/dev/null || true)
	[ -z "$usb_udc" ] || break
done
klog "adbd ensured active (configfs=${usb_cfgfs:-?} ctrl=${usb_ctrl:-?} ffs_ready=${usb_ffs:-?} udc=${usb_udc:-empty})"

# Guard against duplicate invocation if already running.
if [ -r "$SESSION_DIR/xnuhost.pid" ]; then
	old_pid=$(cat "$SESSION_DIR/xnuhost.pid" 2>/dev/null || true)
	if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null; then
		if tr '\0' ' ' <"/proc/$old_pid/cmdline" 2>/dev/null | grep -q xnuhost; then
			klog "xnuhost already running (pid=${old_pid}); exiting duplicate init"
			exit 0
		fi
	fi
fi

# Resolve engine: iKernel is the Treble GSI default (full system resources, zero Gunyah virtualization).
engine=$(conf_get engine)
if [ -z "$engine" ]; then
	engine=$(getprop ro.oneios.treble.engine 2>/dev/null || true)
fi
[ -n "$engine" ] || engine=ikernel

case "$engine" in
ikernel) ;;
xnu) ;;
gunyah)
	klog "REFUSING engine=gunyah in Treble GSI (Gunyah virtualization is disabled here; use engine=ikernel)"
	exit 0
	;;
*)
	klog "unknown engine='${engine}'; defaulting to ikernel"
	engine=ikernel
	;;
esac

if [ ! -x "$XNUHOST_BIN" ]; then
	klog "missing xnuhost at ${XNUHOST_BIN}; stage runtime with 'oneios-tool phone gsi stage' (adbd stays up)"
	exit 0
fi

ikernel_root=$(conf_get ikernel-root)
[ -n "$ikernel_root" ] || ikernel_root=$DEFAULT_IKERNEL_ROOT

if [ "$engine" = "ikernel" ]; then
	if [ ! -x "$IKERNEL_BIN" ]; then
		klog "missing ikernel at ${IKERNEL_BIN}; stage iKernel runtime with 'oneios-tool phone gsi stage' (adbd stays up)"
		exit 0
	fi
	if [ ! -x "$ikernel_root/sbin/launchd" ]; then
		klog "missing prepared iKernel root at ${ikernel_root}/sbin/launchd; run 'oneios-tool phone gsi stage --profile 24C69' (adbd stays up)"
		exit 0
	fi
	if [ -r "$ikernel_root/System/Library/Caches/idroid/identity" ]; then
		ios_id=$(tr '\n' ' ' <"$ikernel_root/System/Library/Caches/idroid/identity" 2>/dev/null || true)
		klog "ikernel root verified (${ikernel_root}; ${ios_id})"
	else
		klog "ikernel root verified (${ikernel_root})"
	fi
else
	if [ ! -f "$IMAGE_MANIFEST" ]; then
		klog "hosted engine=xnu requested but ${IMAGE_MANIFEST} is missing; leaving adbd up"
		exit 0
	fi
fi

# Stop any running HIDL or AIDL vendor HWC composer so DRM master is free for xnuhost.
for svc in \
	vendor.hwcomposer-3 \
	vendor.graphics.composer-3 \
	vendor.hwcomposer-2-4 \
	vendor.hwcomposer-2-3 \
	vendor.hwcomposer-2-2 \
	vendor.hwcomposer-2-1 \
	vendor.qti.hardware.display.composer \
	vendor.qti.hardware.display.composer-service \
	vendor.samsung.hardware.graphics.composer; do
	stop "$svc" 2>/dev/null || true
done

dyn_hwc=$(getprop 2>/dev/null | sed -n 's/^\[init\.svc\.\([^]]*composer[^]]*\)\]: \[\(running\|restarting\)\]/\1/p' || true)
for svc in $dyn_hwc; do
	klog "stopping vendor composer service: ${svc}"
	stop "$svc" 2>/dev/null || true
done

# Unblank backlight and ensure visible (>= 25% -> 50%) brightness before KMS modeset.
# Never touches /sys/power.
for bl_dir in /sys/class/backlight/* /sys/class/leds/lcd-backlight; do
	[ -d "$bl_dir" ] || continue
	if [ -w "$bl_dir/bl_power" ]; then
		bl_pwr=$(cat "$bl_dir/bl_power" 2>/dev/null || true)
		if [ -n "$bl_pwr" ] && [ "$bl_pwr" != "0" ]; then
			echo 0 >"$bl_dir/bl_power" 2>/dev/null || true
			log_line "unblanked ${bl_dir}/bl_power (was ${bl_pwr})"
		fi
	fi
	[ -w "$bl_dir/brightness" ] && [ -r "$bl_dir/max_brightness" ] || continue
	bl_max=$(cat "$bl_dir/max_brightness" 2>/dev/null || true)
	bl_cur=$(cat "$bl_dir/brightness" 2>/dev/null || true)
	case "$bl_max" in ''|*[!0-9]*|0) continue ;; esac
	case "$bl_cur" in ''|*[!0-9]*) bl_cur=0 ;; esac
	bl_min=$((bl_max / 4))
	bl_boot=$((bl_max / 2))
	[ "$bl_boot" -ge 1 ] || bl_boot=1
	if [ "$bl_cur" -lt "$bl_min" ]; then
		echo "$bl_boot" >"$bl_dir/brightness" 2>/dev/null || true
		log_line "bumped ${bl_dir}/brightness from ${bl_cur} to ${bl_boot} (max=${bl_max})"
	fi
done

# Drop page cache and compact zram so MemAvailable is maximized without forcing unsafe clock locks.
sync 2>/dev/null || true
echo 3 >/proc/sys/vm/drop_caches 2>/dev/null || true
if [ -w /sys/block/zram0/compact ]; then
	echo 1 >/sys/block/zram0/compact 2>/dev/null || true
fi

rm -f "$SESSION_DIR/xnuhost.pid" "$SESSION_DIR/ready"
if [ -f "$XNUHOST_LOG" ]; then
	mv -f "$XNUHOST_LOG" "$LOG_DIR/xnuhost.prev.log" 2>/dev/null || true
fi

if [ "$engine" = "ikernel" ]; then
	set -- \
		--mode ikernel \
		--runtime "$STAGE/runtime" \
		--data "$DATA_DIR" \
		--session "$SESSION_DIR" \
		--display drm \
		--set session-mode=takeover \
		--set hw-backend=auto \
		--set hw-backend-fallback=1 \
		--set "ikernel-root=$ikernel_root" \
		--set ram-session-reserve=256M
else
	ncpu=$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo 8)
	case "$ncpu" in ''|*[!0-9]*|0) ncpu=8 ;; esac
	set -- \
		--image "$STAGE/image" \
		--data "$DATA_DIR" \
		--session "$SESSION_DIR" \
		--runtime "$STAGE/runtime" \
		--display drm \
		--cpus "$ncpu" \
		--mode takeover \
		--set hw-backend=auto \
		--set hw-backend-fallback=1 \
		--set ram-session-reserve=256M
	if [ -f "$A64_TABLE" ]; then
		if ! [ -f "$CONF_FILE" ] || ! grep -Eq '^[[:space:]]*a64-table[[:space:]]*=' "$CONF_FILE"; then
			set -- "$@" --set "a64-table=$A64_TABLE"
		fi
	fi
fi

if [ -f "$CONF_FILE" ]; then
	set -- "$@" --config "$CONF_FILE"
fi

klog "launching xnuhost (engine=${engine}, display=drm, hw-backend=auto, log=${XNUHOST_LOG})"
log_line "argv: $XNUHOST_BIN $*"

if "$XNUHOST_BIN" "$@" </dev/null >"$XNUHOST_LOG" 2>&1; then
	rc=0
else
	rc=$?
fi

klog "xnuhost exited (engine=${engine}, rc=${rc}); adbd remains active for diagnostics"
exit "$rc"
