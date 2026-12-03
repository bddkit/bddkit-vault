//! The login lifecycle (`login.rs`) reads elapsed time to decide when a
//! lease needs renewing. Injectable so a test can move time without
//! sleeping: `Instant` itself cannot be constructed at an arbitrary value, so
//! `now()` returns a plain `Duration` since an arbitrary, process-local
//! start instead.

use std::sync::LazyLock;
#[cfg(test)]
use std::sync::Mutex;
#[cfg(test)]
use std::sync::PoisonError;
use std::time::{Duration, Instant};

pub trait Clock: Send + Sync {
    fn now(&self) -> Duration;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Duration {
        static START: LazyLock<Instant> = LazyLock::new(Instant::now);
        Instant::now().duration_since(*START)
    }
}

/// A clock a test can move by calling `set`.
#[cfg(test)]
pub struct FakeClock(Mutex<Duration>);

#[cfg(test)]
impl FakeClock {
    pub fn new(start: Duration) -> Self {
        Self(Mutex::new(start))
    }

    pub fn set(&self, t: Duration) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = t;
    }
}

#[cfg(test)]
impl Clock for FakeClock {
    fn now(&self) -> Duration {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
