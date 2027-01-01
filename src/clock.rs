//! The clocks of the crate. `std::time` has no clock on
//! `wasm32-unknown-unknown`; there the time comes from `Date.now()`.

use crate::error::{Error, Result};
use crate::rejection::{Reason, Rejection};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn unusable() -> Error {
    Error::Other("system time error".into())
}

/// Where a verifier reads the time. Give it a clock of your own in tests and
/// when messages are verified at another time than the present.
pub trait Clock: Send + Sync {
    /// The time since the Unix epoch. With an error the message is refused.
    fn now(&self) -> Result<Duration>;
}

/// The clock of the system.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Result<Duration> {
        since_epoch()
    }
}

/// The time of `clock`. A clock that stands at the epoch was not set.
pub(crate) fn read(clock: &dyn Clock) -> std::result::Result<Duration, Rejection> {
    clock
        .now()
        .ok()
        .filter(|now| *now > Duration::ZERO)
        .ok_or_else(|| Rejection::new(Reason::Clock, "the clock failed"))
}

/// The time in whole Unix seconds.
pub(crate) fn unix_seconds() -> Result<i64> {
    i64::try_from(since_epoch()?.as_secs()).map_err(|_| unusable())
}

/// The present as a [`SystemTime`].
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub(crate) fn system_time() -> SystemTime {
    SystemTime::now()
}

/// The present as a [`SystemTime`]. A clock before 1970 reads as 1970.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub(crate) fn system_time() -> SystemTime {
    UNIX_EPOCH + since_epoch().unwrap_or_default()
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub(crate) fn since_epoch() -> Result<Duration> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| unusable())
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub(crate) fn since_epoch() -> Result<Duration> {
    Duration::try_from_secs_f64(js_sys::Date::now() / 1000.0).map_err(|_| unusable())
}

/// The time since a fixed moment, to measure how long ago something happened.
/// Setting the system time does not change it, except in WebAssembly.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub(crate) fn elapsed() -> Result<Duration> {
    use std::{sync::OnceLock, time::Instant};
    static START: OnceLock<Instant> = OnceLock::new();
    Ok(START.get_or_init(Instant::now).elapsed())
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub(crate) fn elapsed() -> Result<Duration> {
    since_epoch()
}
