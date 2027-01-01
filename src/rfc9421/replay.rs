//! Replay protection of requests (sage-spec `03-rfc9421.md` §5): a signer uses
//! a nonce once.

use crate::clock::{self, Clock};
use crate::did::Did;
use crate::error::{Error, Result};
use crate::rejection::{Reason, Rejection};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How long a nonce is kept after `created`: the largest `MaxAge` and the
/// largest `MaxClockSkew`, so that verifiers with other settings can share a
/// guard.
const RETENTION: Duration = Duration::from_secs(600);
/// Most nonces of one signer, and most nonces, in a guard without other limits.
const DEFAULT_PER_SIGNER: usize = 16_384;
const DEFAULT_TOTAL: usize = 131_072;
/// The largest `MaxClockSkew`.
const MAX_SKEW: Duration = Duration::from_secs(300);

/// A nonce to reserve. Every other check of the request has passed.
#[derive(Debug, Clone, Copy)]
pub struct Reservation<'a> {
    /// The signer. `to_string` gives the canonical form.
    pub signer: &'a Did,
    /// The nonce, 16 to 64 characters.
    pub nonce: &'a str,
    /// `created` of the signature, in Unix seconds.
    pub created: i64,
    /// `max_clock_skew` of the verifier.
    pub max_clock_skew: Duration,
}

/// Why a nonce was not reserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReplayError {
    /// The signer has used the nonce.
    #[error("the nonce was already used")]
    Seen,
    /// There is no room for another nonce.
    #[error("the replay store is full")]
    Full,
    /// The signature is older than the store, which may have lost its nonce.
    #[error("the signature is older than the replay store")]
    Restored,
    /// The store cannot tell.
    #[error("the replay store failed")]
    Unavailable,
}

impl From<ReplayError> for Rejection {
    fn from(error: ReplayError) -> Self {
        match error {
            ReplayError::Seen => Rejection::new(Reason::Replay, "the nonce was already used"),
            ReplayError::Full => Rejection::new(Reason::ReplayFull, "the replay store is full"),
            ReplayError::Restored => Rejection::new(
                Reason::Replay,
                "the signature is older than the replay store",
            ),
            ReplayError::Unavailable => {
                Rejection::new(Reason::ReplayUnavailable, "the replay store failed")
            }
        }
    }
}

/// Keeps the nonces that were accepted. [`MemoryReplayGuard`] does it for one
/// process.
///
/// A store of a host, for example in a database that several processes share,
/// must
///
/// - look up and record the canonical DID and the nonce in one atomic step, so
///   that only one of two calls at the same time succeeds;
/// - keep the pair at least until 600 seconds after `created`. When there is
///   no room it returns [`ReplayError::Full`] and never drops a pair that it
///   still has to keep. It limits what one signer can use;
/// - return [`ReplayError::Restored`] when `created` is before the time since
///   which the store holds every pair, plus `max_clock_skew`. That time is the
///   present after a start without the pairs or from a backup;
/// - return [`ReplayError::Unavailable`] when it cannot tell.
pub trait ReplayGuard: Send + Sync {
    /// Record a nonce, or return why the request must be refused. Nothing is
    /// recorded with an error.
    fn reserve(&self, reservation: &Reservation<'_>) -> std::result::Result<(), ReplayError>;
}

/// Nonces in the memory of one process.
///
/// It knows nothing of the time before it was made, so it refuses signatures
/// that were created earlier than that time plus `max_clock_skew`. Make it
/// when the process starts and keep it; share one guard between verifiers
/// that accept the same requests.
pub struct MemoryReplayGuard {
    clock: Arc<dyn Clock>,
    restored_at: Duration,
    per_signer: usize,
    total: usize,
    entries: Mutex<Entries>,
}

#[derive(Default)]
struct Entries {
    nonces: HashMap<Arc<str>, HashSet<Arc<str>>>,
    expiry: BinaryHeap<Reverse<Entry>>,
}

/// Ordered by the first member.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Entry {
    /// The end by the clock of the guard.
    until: Duration,
    /// The end by [`clock::elapsed`].
    elapsed_until: Duration,
    signer: Arc<str>,
    nonce: Arc<str>,
}

impl MemoryReplayGuard {
    /// A guard for at most 16,384 nonces of one signer and 131,072 nonces in
    /// all. Use the clock of the verifier.
    ///
    /// Each nonce is kept until 600 seconds after `created`, so this guard
    /// allows about 27 requests per second of one signer and 218 in all over any
    /// ten minutes. More are refused with [`ReplayError::Full`]: give a busier
    /// service its own limits with [`MemoryReplayGuard::with_limits`].
    pub fn new(clock: Arc<dyn Clock>) -> Result<Self> {
        Self::with_limits(clock, DEFAULT_PER_SIGNER, DEFAULT_TOTAL)
    }

    /// A guard for at most `per_signer` nonces of one signer and `total`
    /// nonces in all. Each nonce is kept until 600 seconds after `created`: for
    /// `n` requests per second the limit is `600 * n`.
    pub fn with_limits(clock: Arc<dyn Clock>, per_signer: usize, total: usize) -> Result<Self> {
        if per_signer == 0 || per_signer > total {
            return Err(Error::InvalidInput(
                "the limit of a signer must be between 1 and the total".into(),
            ));
        }
        let restored_at = clock::read(&*clock)?;
        Ok(MemoryReplayGuard {
            clock,
            restored_at,
            per_signer,
            total,
            entries: Mutex::default(),
        })
    }

    /// [`ReplayGuard::reserve`] at a time that the caller gives.
    pub(crate) fn reserve_at(
        &self,
        reservation: &Reservation<'_>,
        now: Duration,
        elapsed: Duration,
    ) -> std::result::Result<(), ReplayError> {
        let created = u64::try_from(reservation.created)
            .map(Duration::from_secs)
            .map_err(|_| ReplayError::Unavailable)?;
        if created < self.restored_at.saturating_add(reservation.max_clock_skew) {
            return Err(ReplayError::Restored);
        }
        let until = created.saturating_add(RETENTION);
        // Other values mean that the verifier has another clock.
        let left = until
            .checked_sub(now)
            .filter(|left| *left <= RETENTION + MAX_SKEW)
            .ok_or(ReplayError::Unavailable)?;
        let mut entries = self.entries.lock().map_err(|_| ReplayError::Unavailable)?;
        entries.expire(now, elapsed);
        let signer: Arc<str> = reservation.signer.to_string().into();
        let used = entries.nonces.get(&signer);
        if used.is_some_and(|nonces| nonces.contains(reservation.nonce)) {
            return Err(ReplayError::Seen);
        }
        if used.map_or(0, HashSet::len) >= self.per_signer || entries.expiry.len() >= self.total {
            return Err(ReplayError::Full);
        }
        entries.insert(Entry {
            until,
            elapsed_until: elapsed.saturating_add(left),
            signer,
            nonce: reservation.nonce.into(),
        });
        Ok(())
    }
}

impl ReplayGuard for MemoryReplayGuard {
    fn reserve(&self, reservation: &Reservation<'_>) -> std::result::Result<(), ReplayError> {
        let now = clock::read(&*self.clock).map_err(|_| ReplayError::Unavailable)?;
        let elapsed = clock::elapsed().map_err(|_| ReplayError::Unavailable)?;
        self.reserve_at(reservation, now, elapsed)
    }
}

impl Entries {
    fn insert(&mut self, entry: Entry) {
        self.nonces
            .entry(entry.signer.clone())
            .or_default()
            .insert(entry.nonce.clone());
        self.expiry.push(Reverse(entry));
    }

    /// Remove what both clocks have passed. The clock of the guard alone would
    /// drop nonces when it is set forward and back again; the elapsed time
    /// alone would drop them before the signature is too old when the clock is
    /// set back.
    fn expire(&mut self, now: Duration, elapsed: Duration) {
        while let Some(Reverse(entry)) = self.expiry.peek() {
            if now <= entry.until || elapsed <= entry.elapsed_until {
                return;
            }
            if let Some(nonces) = self.nonces.get_mut(&entry.signer) {
                nonces.remove(&entry.nonce);
                if nonces.is_empty() {
                    self.nonces.remove(&entry.signer);
                }
            }
            self.expiry.pop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: i64 = 1_788_264_000;
    const NONCE: &str = "0123456789abcdef";

    struct Fixed(i64);

    impl Clock for Fixed {
        fn now(&self) -> Result<Duration> {
            Ok(seconds(self.0))
        }
    }

    fn seconds(time: i64) -> Duration {
        Duration::from_secs(time.try_into().unwrap())
    }

    fn guard(per_signer: usize, total: usize) -> MemoryReplayGuard {
        MemoryReplayGuard::with_limits(Arc::new(Fixed(START)), per_signer, total).unwrap()
    }

    /// Reserves at `START + now` by both clocks, without a skew.
    fn reserve(
        guard: &MemoryReplayGuard,
        (signer, nonce): (&str, &str),
        created: i64,
        now: i64,
    ) -> std::result::Result<(), ReplayError> {
        reserve_by(guard, (signer, nonce), created, (now, now))
    }

    fn reserve_by(
        guard: &MemoryReplayGuard,
        (signer, nonce): (&str, &str),
        created: i64,
        (now, elapsed): (i64, i64),
    ) -> std::result::Result<(), ReplayError> {
        let reservation = Reservation {
            signer: &Did::parse(&format!("did:sage:{signer}")).unwrap(),
            nonce,
            created: START + created,
            max_clock_skew: Duration::ZERO,
        };
        guard.reserve_at(&reservation, seconds(START + now), seconds(elapsed))
    }

    #[test]
    fn a_signer_uses_a_nonce_once() {
        let guard = guard(9, 9);
        let a = ("ethereum:0xa", NONCE);
        assert_eq!(reserve(&guard, a, 0, 0), Ok(()));
        assert_eq!(reserve(&guard, a, 0, 0), Err(ReplayError::Seen));
        assert_eq!(reserve(&guard, a, 5, 5), Err(ReplayError::Seen));
        let alias = ("ETH:0xa", NONCE);
        assert_eq!(reserve(&guard, alias, 0, 0), Err(ReplayError::Seen));
        for other in [
            ("ethereum:0xA", NONCE),
            ("solana:0xa", NONCE),
            ("ethereum:0xa", "0123456789ABCDEF"),
        ] {
            assert_eq!(reserve(&guard, other, 0, 0), Ok(()), "{other:?}");
        }
    }

    #[test]
    fn a_nonce_is_kept_for_600_seconds_after_created() {
        let guard = guard(1, 1);
        let (a, b) = (("ethereum:0xa", NONCE), ("ethereum:0xb", NONCE));
        reserve(&guard, a, 10, 0).unwrap();
        assert_eq!(reserve(&guard, a, 500, 610), Err(ReplayError::Seen));
        assert_eq!(reserve(&guard, b, 500, 610), Err(ReplayError::Full));
        assert_eq!(reserve(&guard, b, 500, 611), Ok(()));
        assert_eq!(reserve(&guard, a, 1101, 1101), Ok(()));
    }

    #[test]
    fn a_nonce_is_kept_until_both_clocks_have_passed() {
        let guard = guard(9, 9);
        let a = ("ethereum:0xa", NONCE);
        reserve(&guard, a, 0, 0).unwrap();
        for now in [(700, 1), (1, 700), (600, 700), (700, 600)] {
            let other = ("ethereum:0xb", &*format!("{NONCE}{now:?}"));
            reserve_by(&guard, other, now.0, now).unwrap();
            assert_eq!(reserve_by(&guard, a, now.0, now), Err(ReplayError::Seen));
        }
        assert_eq!(reserve(&guard, a, 1400, 1400), Ok(()));
    }

    #[test]
    fn a_full_guard_refuses_and_drops_nothing() {
        let guard = guard(2, 3);
        let nonces = ["0000000000000000", "1111111111111111", "2222222222222222"];
        let of = |signer, nonce: usize| (signer, nonces[nonce]);
        reserve(&guard, of("ethereum:0xa", 0), 0, 0).unwrap();
        reserve(&guard, of("ethereum:0xa", 1), 0, 0).unwrap();
        let full = Err(ReplayError::Full);
        assert_eq!(reserve(&guard, of("ethereum:0xa", 2), 0, 0), full);
        reserve(&guard, of("ethereum:0xb", 0), 0, 0).unwrap();
        assert_eq!(reserve(&guard, of("ethereum:0xb", 1), 0, 0), full);
        assert_eq!(reserve(&guard, of("ethereum:0xc", 0), 0, 0), full);
        for nonce in 0..2 {
            let again = reserve(&guard, of("ethereum:0xa", nonce), 0, 0);
            assert_eq!(again, Err(ReplayError::Seen));
        }
    }

    #[test]
    fn a_signature_older_than_the_guard_is_refused() {
        let guard = guard(9, 9);
        let did = Did::parse("did:sage:ethereum:0xa").unwrap();
        for (skew, created, want) in [
            (0, -1, Err(ReplayError::Restored)),
            (60, 59, Err(ReplayError::Restored)),
            (60, 60, Ok(())),
        ] {
            let reservation = Reservation {
                signer: &did,
                nonce: NONCE,
                created: START + created,
                max_clock_skew: seconds(skew),
            };
            let now = seconds(START + created.max(0));
            assert_eq!(guard.reserve_at(&reservation, now, seconds(0)), want);
        }
    }

    #[test]
    fn a_guard_with_another_clock_refuses() {
        let guard = guard(9, 9);
        let a = ("ethereum:0xa", NONCE);
        let unavailable = Err(ReplayError::Unavailable);
        assert_eq!(reserve(&guard, a, 0, 601), unavailable);
        assert_eq!(reserve(&guard, a, 301, 0), unavailable);
        assert_eq!(reserve(&guard, a, 300, 0), Ok(()));
    }

    #[test]
    fn limits_are_positive_and_a_clock_is_needed() {
        let clock: Arc<dyn Clock> = Arc::new(Fixed(START));
        for (per_signer, total) in [(0, 1), (2, 1), (0, 0)] {
            assert!(MemoryReplayGuard::with_limits(clock.clone(), per_signer, total).is_err());
        }
        assert!(MemoryReplayGuard::new(clock).is_ok());
        assert!(MemoryReplayGuard::new(Arc::new(Fixed(0))).is_err());
    }
}
