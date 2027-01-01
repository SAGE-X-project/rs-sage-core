//! The clocks of the HTTP signature code. `std::time` has no clock on
//! `wasm32-unknown-unknown`; there both functions read `Date.now()`.

use crate::error::{Error, Result};
use std::time::Duration;

fn unusable() -> Error {
    Error::Other("system time error".into())
}

/// The time in whole Unix seconds.
pub(crate) fn unix_seconds() -> Result<i64> {
    i64::try_from(since_epoch()?.as_secs()).map_err(|_| unusable())
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn since_epoch() -> Result<Duration> {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| unusable())
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
fn since_epoch() -> Result<Duration> {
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
