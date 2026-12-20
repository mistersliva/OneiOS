//! Drive the exact direct touchscreen iKernel selected. A GSI may have neither
//! Samsung's device name nor getevent. xnuhost already reads both ABS axes.
use crate::{
    adb::{Adb, STAGE},
    screenshot::SESSION,
};
use anyhow::{ensure, Context, Result};
use regex::Regex;

#[derive(Debug)]
pub(super) struct Touch {
    pid: u32,
    device: String,
    name: String,
    x: (i32, i32),
    y: (i32, i32),
}

// The original gestures use Samsung's 0..4095 range. Keep the same fraction
// of the panel on other devices. --step remains in native touch units.
fn scale((min, max): (i32, i32), v: i32) -> i32 {
    min + (((max - min) as i64 * i64::from(v) + 2047) / 4095) as i32
}

impl Touch {
    pub(super) fn x(&self, v: i32) -> i32 {
        scale(self.x, v)
    }
    pub(super) fn y(&self, v: i32) -> i32 {
        scale(self.y, v)
    }

    pub(super) fn current(adb: &Adb, log: &str) -> Result<Self> {
        let probe = format!(
            r#"s={STAGE}
{SESSION}
live || exit 1
[ ! -L "{log}" ] && [ -f "{log}" ] || exit 1
head -n 256 "{log}" | grep -E "xnuhost: session ABI |ikernel: input /dev/input/event"
"#
        );
        Self::parse(&adb.root_ok(&probe, "checking the live iKernel touchscreen")?)
    }

    fn parse(probe: &str) -> Result<Self> {
        let mut lines = probe.lines();
        let pid: u32 = lines
            .next()
            .and_then(|s| s.strip_suffix(" ikernel"))
            .context("a running iKernel session is required")?
            .parse()?;
        let start = format!("xnuhost: session ABI 1, mode takeover, pid {pid}");
        ensure!(
            pid > 1 && lines.next().is_some_and(|s| s.ends_with(&start)),
            "the log does not match the live iKernel PID"
        );
        // Only the event number and a plain device name can enter the root shell.
        let re = Regex::new(
            r#"xnuhost I ikernel: input /dev/input/(event[0-9]+) "([a-zA-Z0-9 ._:+-]+)" touch \(x (-?[0-9]+)\.\.(-?[0-9]+), y (-?[0-9]+)\.\.(-?[0-9]+)\), not grabbed$"#,
        )?;
        let mut matches = lines.filter_map(|s| re.captures(s));
        let c = matches.next().context("no current direct touchscreen in the iKernel log")?;
        ensure!(matches.next().is_none(), "ambiguous iKernel touchscreen");
        let axis = |i: usize| -> Result<_> {
            let (min, max) = (c[i].parse::<i32>()?, c[i + 1].parse::<i32>()?);
            ensure!(min >= -1_000_000 && max <= 1_000_000 && max > min + 1, "invalid touch range");
            Ok((min, max))
        };
        Ok(Self { pid, device: c[1].to_owned(), name: c[2].to_owned(), x: axis(3)?, y: axis(5)? })
    }

    pub(super) fn injector(&self) -> String {
        let Self { pid, device, name, .. } = self;
        format!(
            r#"s={STAGE}
{SESSION}
[ "$(live)" = "{pid} ikernel" ] || exit 1
[ ! -L /dev/input/{device} ] && [ -c /dev/input/{device} ] &&
    [ "$(cat /sys/class/input/{device}/device/name)" = "{name}" ] || exit 2
exec 3>/dev/input/{device} || exit 2
while IFS= read -r f; do
    [ -d /proc/{pid} ] && [ ! -e "$s/session/return.request" ] || exit 3
    print -nu3 "$f" || exit 4
done
exec 3>&-
"#
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const PROBE: &str = "42 ikernel\n[  3141.021] xnuhost I xnuhost: session ABI 1, mode takeover, pid 42\n\
    [  3151.383] xnuhost I ikernel: input /dev/input/event0 \"qpnp_pon\" keys, not grabbed\n\
    [  3151.384] xnuhost I ikernel: input /dev/input/event2 \"fts_ts\" touch (x 0..720, y 0..1560), not grabbed\n";

    #[test]
    fn bench_scales_only_the_current_direct_touch_device() {
        let t = Touch::parse(PROBE).unwrap();
        assert_eq!((t.x(600), t.x(3500), t.y(2048), t.y(4080)), (105, 615, 780, 1554));
        let shell = t.injector();
        assert!(shell.contains("exec 3>/dev/input/event2") && !shell.contains("event0") && !shell.contains('\''));
        let samsung =
            Touch::parse(&PROBE.replace("fts_ts", "sec_touchscreen").replace("720", "4095").replace("1560", "4095"))
                .unwrap();
        assert_eq!((samsung.x(3400), samsung.y(4080)), (3400, 4080));
        assert_eq!(scale((-100, 100), 2048), 0);
        for bad in [
            PROBE.replace("pid 42", "pid 43"),
            PROBE.replace("event2", "event2;id"),
            PROBE.replace("fts_ts", "$(id)"),
            PROBE.replace("0..720", "10..9"),
            PROBE.repeat(2),
        ] {
            assert!(Touch::parse(&bad).is_err());
        }
    }
}
