//! The one answer for everything that verification refuses (sage-spec
//! `03-rfc9421.md` §5, `00-overview.md` §7).

use std::fmt;

/// Why a record or a message was refused, for the local log.
///
/// `to_string` gives a short code such as `key_not_eligible`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Reason {
    /// The DID did not resolve to a usable record.
    Resolution,
    /// The record was read too long ago, or its date is in the future.
    ResolutionStale,
    /// The agent is not active.
    Inactive,
    /// No listed signing key has a valid proof of possession.
    KeyNotEligible,
}

impl Reason {
    /// The code of the reason.
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Resolution => "resolution",
            Reason::ResolutionStale => "resolution_stale",
            Reason::Inactive => "inactive",
            Reason::KeyNotEligible => "key_not_eligible",
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A refused record or message.
///
/// `to_string` is `authentication failed` for every reason and can be sent to
/// the peer. [`Rejection::reason`] and [`Rejection::detail`] are for the local
/// log: an answer must not depend on them. Neither holds text of the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rejection {
    reason: Reason,
    detail: &'static str,
}

impl Rejection {
    pub(crate) fn new(reason: Reason, detail: &'static str) -> Self {
        Rejection { reason, detail }
    }

    /// Which check refused.
    pub fn reason(&self) -> Reason {
        self.reason
    }

    /// What the check found, in words.
    pub fn detail(&self) -> &'static str {
        self.detail
    }
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("authentication failed")
    }
}

impl std::error::Error for Rejection {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;

    #[test]
    fn the_message_does_not_depend_on_the_reason() {
        for reason in [
            Reason::Resolution,
            Reason::ResolutionStale,
            Reason::Inactive,
            Reason::KeyNotEligible,
        ] {
            let rejection = Rejection::new(reason, "a detail");
            assert_eq!(rejection.to_string(), "authentication failed");
            assert_eq!(Error::from(rejection).to_string(), "authentication failed");
            assert_eq!(
                (rejection.reason(), rejection.detail()),
                (reason, "a detail")
            );
            assert_eq!(reason.to_string(), reason.as_str());
        }
    }
}
