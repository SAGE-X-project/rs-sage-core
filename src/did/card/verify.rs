//! Verification of a received card against the registry (sage-spec
//! `07-a2a.md` §3).

use super::parse::Content;
use super::CardService;
use crate::clock::{Clock, SystemClock};
use crate::did::eligible::has_eligible_key;
use crate::did::record::{resolve_agent, MAX_RESOLUTION_AGE};
use crate::did::{Agent, Did, RecordResolver};
use crate::error::{Error, Result};
use crate::rejection::{Reason, Rejection};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

/// Verifies agent cards. It always asks the registry.
///
/// ```
/// use sage_crypto_core::did::{CardVerifier, Did, RecordResolver, ResolvedRecord};
/// use sage_crypto_core::{Error, Result};
/// use std::sync::Arc;
///
/// struct Registry;
///
/// impl RecordResolver for Registry {
///     fn resolve(&self, did: &Did) -> Result<ResolvedRecord> {
///         // Read the registry of the chain here.
///         Err(Error::Other(format!("{did} is not registered")))
///     }
/// }
///
/// # fn main() -> Result<()> {
/// let verifier = CardVerifier::new(Arc::new(Registry));
/// let wanted = Did::parse("did:sage:ethereum:0xabc")?;
/// let received = br#"{"id":"did:sage:ethereum:0xabc"}"#;
/// let refused = verifier.verify(received, Some(&wanted)).unwrap_err();
/// assert_eq!(refused.reason().as_str(), "malformed"); // for the local log
/// # Ok(())
/// # }
/// ```
pub struct CardVerifier {
    resolver: Arc<dyn RecordResolver>,
    clock: Arc<dyn Clock>,
    max_resolution_age: Duration,
}

impl CardVerifier {
    /// A verifier that reads the time of the system and uses a registry record
    /// for 60 seconds after it was read.
    pub fn new(resolver: Arc<dyn RecordResolver>) -> Self {
        CardVerifier {
            resolver,
            clock: Arc::new(SystemClock),
            max_resolution_age: Duration::from_secs(60),
        }
    }

    /// Read the time from `clock`.
    pub fn with_clock(self, clock: Arc<dyn Clock>) -> Self {
        CardVerifier { clock, ..self }
    }

    /// How long a registry record may be used after it was read: more than 0
    /// and at most 300 seconds.
    pub fn with_max_resolution_age(self, age: Duration) -> Result<Self> {
        if age.is_zero() || age > Duration::from_secs(MAX_RESOLUTION_AGE) {
            return Err(Error::InvalidInput(
                "max_resolution_age must be in (0, 300] seconds".into(),
            ));
        }
        Ok(CardVerifier {
            max_resolution_age: age,
            ..self
        })
    }

    /// Verify the card in `card`, the JSON text as it was received.
    ///
    /// `wanted` is the agent whose card was asked for. Every agent has a valid
    /// card, whatever name it shows, so pass `None` only when any agent will
    /// do, and compare [`Agent::did`] before you rely on whose card it is.
    ///
    /// The card is refused unless its parts agree with each other, its proof
    /// verifies, and the registry has the agent as active, with the key of the
    /// proof as an eligible signing key and the same endpoint. The registry is
    /// asked only when the proof verifies.
    pub fn verify(
        &self,
        card: &[u8],
        wanted: Option<&Did>,
    ) -> std::result::Result<VerifiedCard, Rejection> {
        let content = Content::parse(card)?;
        if wanted.is_some_and(|did| *did != content.id) {
            return Err(Rejection::new(
                Reason::PeerMismatch,
                "the card is not the one of the wanted agent",
            ));
        }
        content.check_proof()?;
        let (agent, record) = resolve_agent(
            &*self.resolver,
            &content.id,
            &*self.clock,
            self.max_resolution_age,
        )?;
        if !has_eligible_key(&record, &content.key) {
            return Err(Rejection::new(
                Reason::KeyNotEligible,
                "the key of the proof is not an eligible key of the record",
            ));
        }
        content.check_endpoint(&record.endpoint)?;
        Ok(VerifiedCard {
            agent,
            endpoint: record.endpoint,
            name: content.name,
            description: content.description,
            capabilities: content.capabilities,
            services: content.services,
        })
    }
}

/// A card that passed every check. Only a [`CardVerifier`] makes one.
///
/// The agent, its keys and the endpoint are the ones of the registry record.
/// The other texts are the agent's own words: the proof shows who wrote them,
/// not that they are true or recent. Escape them before you show or log them,
/// and check an address before you open it.
///
/// A later change in the registry does not show here. Verify the card again
/// instead of keeping the result.
#[derive(Clone)]
pub struct VerifiedCard {
    agent: Agent,
    endpoint: String,
    name: String,
    description: String,
    capabilities: Vec<String>,
    services: Vec<CardService>,
}

impl VerifiedCard {
    /// The agent as the registry has it. Use its keys; those that the card
    /// lists are not given.
    pub fn agent(&self) -> &Agent {
        &self.agent
    }

    /// The endpoint of the record, which is also the `MessageService` of the
    /// card.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// The name in the card. It does not identify the agent.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The description in the card.
    pub fn description(&self) -> &str {
        &self.description
    }

    /// The capability names in the card. They grant nothing.
    pub fn capabilities(&self) -> &[String] {
        &self.capabilities
    }

    /// The services in the card. Every `MessageService` is the endpoint of the
    /// record; nobody checked the others.
    pub fn services(&self) -> &[CardService] {
        &self.services
    }
}

/// Without the texts of the card.
impl fmt::Debug for VerifiedCard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedCard")
            .field("did", self.agent.did())
            .finish_non_exhaustive()
    }
}
