//! Opt-in diagnostic logging on stderr (issue #1175).
//!
//! Disabled by default. Enabled with `SOROBAN_GUARD_LOG=<level>` or the CLI's
//! `--log-level <level>`, where level is `error`, `warn`, `info`, `debug` or
//! `trace`. Output always goes to **stderr**, so JSON, SARIF and Markdown on
//! stdout stay machine-readable.
//!
//! Lines look like `[  12.345ms DEBUG walk] skip target/foo.rs: ignored path`:
//! time since the logger was configured, level, area, message.

use std::fmt;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::OnceLock;
use std::time::Instant;

/// Environment variable read by [`init`].
pub const ENV_VAR: &str = "SOROBAN_GUARD_LOG";

/// Log levels, least to most verbose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Off = 0,
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
    Trace = 5,
}

impl Level {
    fn label(self) -> &'static str {
        match self {
            Level::Off => "OFF",
            Level::Error => "ERROR",
            Level::Warn => "WARN",
            Level::Info => "INFO",
            Level::Debug => "DEBUG",
            Level::Trace => "TRACE",
        }
    }

    fn from_u8(v: u8) -> Level {
        match v {
            1 => Level::Error,
            2 => Level::Warn,
            3 => Level::Info,
            4 => Level::Debug,
            5 => Level::Trace,
            _ => Level::Off,
        }
    }
}

impl std::str::FromStr for Level {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "0" => Ok(Level::Off),
            "error" => Ok(Level::Error),
            "warn" | "warning" => Ok(Level::Warn),
            "info" => Ok(Level::Info),
            "debug" => Ok(Level::Debug),
            "trace" => Ok(Level::Trace),
            other => Err(format!(
                "unknown log level `{other}`. Expected one of: off, error, warn, info, debug, trace"
            )),
        }
    }
}

static LEVEL: AtomicU8 = AtomicU8::new(0);
static START: OnceLock<Instant> = OnceLock::new();

/// Set the active level directly.
pub fn set_level(level: Level) {
    START.get_or_init(Instant::now);
    LEVEL.store(level as u8, Ordering::Relaxed);
}

/// The active level.
pub fn level() -> Level {
    Level::from_u8(LEVEL.load(Ordering::Relaxed))
}

/// Whether messages at `level` are currently written.
pub fn enabled(level: Level) -> bool {
    level != Level::Off && level <= self::level()
}

/// Configure from a CLI flag value, falling back to [`ENV_VAR`]. The flag wins
/// when both are set. Returns an error for an unrecognised level so the CLI
/// can reject it instead of silently logging nothing.
pub fn init(flag: Option<&str>) -> Result<Level, String> {
    let env = std::env::var(ENV_VAR).ok().filter(|v| !v.trim().is_empty());
    let level = match flag.or(env.as_deref()) {
        Some(raw) => raw.parse::<Level>()?,
        None => Level::Off,
    };
    set_level(level);
    Ok(level)
}

/// Write one line to stderr. Prefer the [`gdebug!`](crate::gdebug) family of
/// macros, which skip formatting entirely when the level is disabled.
pub fn write(level: Level, area: &str, args: fmt::Arguments<'_>) {
    if !enabled(level) {
        return;
    }
    let elapsed = START.get_or_init(Instant::now).elapsed();
    eprintln!(
        "[{:>10.3}ms {:<5} {}] {}",
        elapsed.as_secs_f64() * 1000.0,
        level.label(),
        area,
        args
    );
}

/// Log at debug level: `gdebug!("walk", "skip {}", path.display())`.
#[macro_export]
macro_rules! gdebug {
    ($area:expr, $($arg:tt)+) => {
        if $crate::diag::enabled($crate::diag::Level::Debug) {
            $crate::diag::write($crate::diag::Level::Debug, $area, format_args!($($arg)+));
        }
    };
}

/// Log at trace level: `gtrace!("check", "{} took {:?}", name, dur)`.
#[macro_export]
macro_rules! gtrace {
    ($area:expr, $($arg:tt)+) => {
        if $crate::diag::enabled($crate::diag::Level::Trace) {
            $crate::diag::write($crate::diag::Level::Trace, $area, format_args!($($arg)+));
        }
    };
}

/// Log at info level.
#[macro_export]
macro_rules! ginfo {
    ($area:expr, $($arg:tt)+) => {
        if $crate::diag::enabled($crate::diag::Level::Info) {
            $crate::diag::write($crate::diag::Level::Info, $area, format_args!($($arg)+));
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_levels_case_insensitively_and_rejects_unknown() {
        assert_eq!("DEBUG".parse::<Level>(), Ok(Level::Debug));
        assert_eq!(" trace ".parse::<Level>(), Ok(Level::Trace));
        assert_eq!("warning".parse::<Level>(), Ok(Level::Warn));
        assert!("verbose".parse::<Level>().is_err());
    }

    #[test]
    fn enabled_respects_ordering() {
        set_level(Level::Info);
        assert!(enabled(Level::Error));
        assert!(enabled(Level::Info));
        assert!(!enabled(Level::Debug));
        set_level(Level::Off);
        assert!(!enabled(Level::Error));
    }
}
