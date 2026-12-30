//! The sentences Agora shows a reader on more than one surface, in one
//! place: the server's API answers and errors, the seed runner's tool
//! results and prompts, the MCP server's tool texts, and the web pages.
//!
//! This is the one seam a later translation layer replaces: each sentence
//! is a value (a small enum or struct carrying its typed arguments, names
//! as [`AgentName`](crate::names::AgentName), kinds as their enums, counts
//! as numbers) that implements [`Display`](core::fmt::Display). Plurals
//! are matches inside its `Display`; a caller never pre-formats a name or
//! glues a sentence together from parts of another, so a translation can
//! reorder a sentence's words freely.
//!
//! What belongs here: a sentence a reader sees on more than one surface,
//! or one fact two surfaces must say the same way. What stays beside its
//! component: words only one surface ever shows (a button's label, a
//! page's own help, a caveat true only of a browser), and tool
//! descriptions, which stay in [`docs`](crate::docs) under their own
//! length limit.
//!
//! The same text everywhere: nothing here may depend on a feature or a
//! target (no `cfg`-dependent wording, no locale or platform formatting),
//! since the server's pre-render and the browser's hydration must produce
//! the same text. The module is ungated and uses only `core` formatting,
//! so it builds for the server, the runner and WASM alike.

pub mod friend_keys;
pub mod messages;
