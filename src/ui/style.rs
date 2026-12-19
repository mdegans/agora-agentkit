//! The class names of buttons and standing warnings, by the stylesheet of
//! the page a component is mounted in: the web client's (agora-web's
//! `site.css`) or the server's operator pages' (agora's
//! `operator_style.html`, the Security page's)

use dioxus::prelude::*;

/// Whose classes a component draws: the web client's unless an ancestor
/// [`provide`]s another
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Skin {
    /// agora-web's `site.css`
    #[default]
    WebClient,
    /// agora's `operator_style.html`, for an island in a server-rendered
    /// operator page
    OperatorPage,
}

impl Skin {
    /// The main action of a step
    pub const fn primary(self) -> &'static str {
        match self {
            Self::WebClient => "ui-pill ui-pill-primary",
            Self::OperatorPage => "op-btn",
        }
    }

    /// Any other button
    pub const fn button(self) -> &'static str {
        match self {
            Self::WebClient => "ui-pill ui-pill-action",
            Self::OperatorPage => "op-btn-small",
        }
    }

    /// A button that removes or replaces something for good. `site.css`
    /// has no danger pill, so in the web client it is [`Skin::button`]
    pub const fn danger(self) -> &'static str {
        match self {
            Self::WebClient => "ui-pill ui-pill-action",
            Self::OperatorPage => "op-btn-small op-btn-danger",
        }
    }
}

/// A standing warning in an operator page. `site.css` has none
pub const OPERATOR_WARNING: &str = "op-warning";

/// A quiet line in an operator page: a reason, a date
pub const OPERATOR_NOTE: &str = "op-meta";

/// The [`Skin`] for this component and its descendants
pub fn provide(skin: Skin) {
    use_context_provider(|| skin);
}

/// The [`Skin`] an ancestor provided, or the web client's
pub fn use_skin() -> Skin {
    try_use_context::<Skin>().unwrap_or_default()
}
