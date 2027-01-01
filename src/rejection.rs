//! The one answer for everything that verification refuses (sage-spec
//! `03-rfc9421.md` §5, `00-overview.md` §7).

use std::borrow::Cow;
use std::fmt;

/// Why a record or a message was refused, for the local log.
///
/// `to_string` gives a short code such as `key_not_eligible`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Reason {
    /// The message or a part of it is over its size limit.
    TooLarge,
    /// A field cannot be read.
    Malformed,
    /// A value is not in the one form that is accepted.
    NonCanonical,
    /// A field line, a label or a parameter is repeated.
    Duplicate,
    /// The signature has a parameter that is not defined.
    UnknownMember,
    /// A DID is not a `did:sage` DID, or `keyid` not one with an optional
    /// `#key-<n>`.
    Identifier,
    /// The parameters of the signature are not the ones of the profile.
    Parameters,
    /// The covered components are not the ones of the profile.
    Coverage,
    /// `alg` is unknown or is not the algorithm of the key.
    Algorithm,
    /// `X-SAGE-DID` does not name the signer.
    HeaderMismatch,
    /// The signer, `keyid` or authority is not the one that is expected.
    PeerMismatch,
    /// The request that a response answers is not signed. This is a fault of
    /// the caller, not of the responder.
    UnsignedRequest,
    /// The signed text cannot be rebuilt from the message.
    Canonicalize,
    /// The clock of the verifier failed.
    Clock,
    /// `created` is too long ago.
    Stale,
    /// `created` is too far in the future.
    Future,
    /// `expires` has passed, or is not after `created`.
    Expired,
    /// The signature does not verify, or the record of a session does not open.
    Signature,
    /// `Content-Digest` is missing or does not match the body.
    Digest,
    /// The nonce was used, or the signature is older than the replay store. Also
    /// a record of a session that was opened before or is too old.
    Replay,
    /// The replay store is full.
    ReplayFull,
    /// The replay store failed.
    ReplayUnavailable,
    /// The DID did not resolve to a usable record.
    Resolution,
    /// The record was read too long ago, or its date is in the future.
    ResolutionStale,
    /// The agent is not active.
    Inactive,
    /// No listed signing key has a valid proof of possession, or the one that was
    /// checked is not valid.
    KeyNotEligible,
}

impl Reason {
    /// The code of the reason.
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::TooLarge => "too_large",
            Reason::Malformed => "malformed",
            Reason::NonCanonical => "non_canonical",
            Reason::Duplicate => "duplicate",
            Reason::UnknownMember => "unknown_member",
            Reason::Identifier => "identifier",
            Reason::Parameters => "parameters",
            Reason::Coverage => "coverage",
            Reason::Algorithm => "algorithm",
            Reason::HeaderMismatch => "header_mismatch",
            Reason::PeerMismatch => "peer_mismatch",
            Reason::UnsignedRequest => "unsigned_request",
            Reason::Canonicalize => "canonicalize",
            Reason::Clock => "clock",
            Reason::Stale => "stale",
            Reason::Future => "future",
            Reason::Expired => "expired",
            Reason::Signature => "signature",
            Reason::Digest => "digest",
            Reason::Replay => "replay",
            Reason::ReplayFull => "replay_full",
            Reason::ReplayUnavailable => "replay_unavailable",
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
/// log: an answer must not depend on them. Neither holds text of the message,
/// except that a [`RecordResolver`](crate::did::RecordResolver) may put some
/// into its error, which is part of the detail: escape it in a log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    reason: Reason,
    detail: Cow<'static, str>,
}

impl Rejection {
    pub(crate) fn new(reason: Reason, detail: impl Into<Cow<'static, str>>) -> Self {
        Rejection {
            reason,
            detail: detail.into(),
        }
    }

    /// Which check refused.
    pub fn reason(&self) -> Reason {
        self.reason
    }

    /// What the check found, in words.
    pub fn detail(&self) -> &str {
        &self.detail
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
        for reason in [Reason::TooLarge, Reason::Resolution, Reason::Digest] {
            let rejection = Rejection::new(reason, "a detail");
            assert_eq!(rejection.to_string(), "authentication failed");
            assert_eq!(
                (rejection.reason(), rejection.detail()),
                (reason, "a detail")
            );
            assert_eq!(Error::from(rejection).to_string(), "authentication failed");
            assert_eq!(reason.to_string(), reason.as_str());
        }
    }
}
