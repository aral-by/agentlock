//! Human-facing terminal output. Everything here goes to stderr so stdout
//! stays clean for payloads and JSON.

use std::{
    io::IsTerminal,
    sync::OnceLock,
    time::{SystemTime, UNIX_EPOCH},
};

fn color_enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    // NO_COLOR wins; CLICOLOR_FORCE forces colour into pipes (https://bixense.com/clicolors/).
    *ON.get_or_init(|| {
        let forced = std::env::var_os("CLICOLOR_FORCE").is_some_and(|v| v != "0");
        std::env::var_os("NO_COLOR").is_none() && (forced || std::io::stderr().is_terminal())
    })
}

fn paint(code: &str, s: &str) -> String {
    if color_enabled() {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_owned()
    }
}

pub fn green(s: &str) -> String {
    paint("32", s)
}
pub fn red(s: &str) -> String {
    paint("31", s)
}
pub fn yellow(s: &str) -> String {
    paint("33", s)
}
pub fn bold(s: &str) -> String {
    paint("1", s)
}
pub fn dim(s: &str) -> String {
    paint("2", s)
}

/// A dimmed, left-aligned label. Pads *before* painting: ANSI escape codes
/// must not count towards the column width.
pub fn label_col(text: &str, width: usize) -> String {
    dim(&format!("{text:<width$}"))
}

pub fn ok(label: &str, detail: &str) {
    eprintln!("  {} {:<10} {detail}", green("✓"), label);
}

pub fn warn(label: &str, detail: &str) {
    eprintln!("  {} {:<10} {detail}", yellow("!"), label);
}

pub fn fail(label: &str, detail: &str) {
    eprintln!("  {} {:<10} {detail}", red("✗"), label);
}

pub fn info(label: &str, detail: &str) {
    eprintln!("    {} {detail}", label_col(label, 11));
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// "3s ago", "in 2m", "5h ago".
pub fn relative(ts: u64) -> String {
    let now = now();
    let (delta, future) = if ts > now {
        (ts - now, true)
    } else {
        (now - ts, false)
    };
    let human = match delta {
        0..60 => format!("{delta}s"),
        60..3600 => format!("{}m", delta / 60),
        3600..86_400 => format!("{}h", delta / 3600),
        _ => format!("{}d", delta / 86_400),
    };
    if future {
        format!("in {human}")
    } else {
        format!("{human} ago")
    }
}

/// `86400` → `24h`, `300` → `5m`, `90` → `90s`.
pub fn duration(secs: u64) -> String {
    match secs {
        s if s >= 86_400 && s % 86_400 == 0 => format!("{}d", s / 86_400),
        s if s >= 3600 && s % 3600 == 0 => format!("{}h", s / 3600),
        s if s >= 60 && s % 60 == 0 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}

/// RFC 3339 UTC timestamp without pulling in a date crate
/// (days-from-civil inverse, H. Hinnant).
pub fn rfc3339(ts: u64) -> String {
    let days = i64::try_from(ts / 86_400).unwrap_or(i64::MAX);
    let secs = ts % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(duration(86_400), "1d");
        assert_eq!(duration(7200), "2h");
        assert_eq!(duration(300), "5m");
        assert_eq!(duration(90), "90s");
    }

    #[test]
    fn rfc3339_known_values() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_800_000_000), "2027-01-15T08:00:00Z");
    }
}
