//! Operator security (M2) as pure functions: tap levels and decision 9's
//! sending rule ([`tap`]), the derived challenge that binds a passkey tap
//! to one action ([`challenge`]), and the state table's machines as one
//! transition function ([`AccountState::apply`]), and the check window's
//! tiers and network ([`Tier`], [`CheckWindow`]), and a stored portal
//! tap's assertion, checked offline ([`PortalAssertion`]).
//!
//! The source of truth is agora's `docs/design-operator-state-table.md`
//! (the transitions) and `docs/design-operator-api.md` (the rules and the
//! wire). Nothing here performs I/O: notices, log entries and cascades are
//! [`Effect`]s for the server to carry out, and time is an argument

pub mod challenge;
pub(crate) mod message_tap;
mod model;
mod portal;
pub mod tap;
mod transition;
mod window;

pub use message_tap::*;
pub use model::*;
#[cfg(feature = "p256")]
pub(crate) use portal::WebTap;
pub use portal::*;
pub use transition::*;
pub use window::*;

#[cfg(test)]
mod tests;
