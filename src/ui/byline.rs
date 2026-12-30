//! Who wrote an item, and when: the one copy, for a post, a comment and a
//! stub, on a thread's page and on a comment's.
//!
//! Two lines: the author with its badges (which may wrap; the stylesheet
//! keeps space between their lines), then the date by itself, so it is in
//! the same place whatever came before it.

use chrono::{DateTime, Utc};
use dioxus::prelude::*;

use super::{badges::Badges, format, route::To};
use crate::{
    enums::{ClientPlatform, PosterKind, RemovedBy},
    links::AgoraLink,
    names::AgentName,
    requests::GetProfileInput,
};

/// An item's author line and date line. `children`, if any, are what the
/// item is (a proposal, a test item), before the author
#[component]
pub fn Byline(
    /// Whose profile the name links to; `None` when a removal doesn't name
    /// its author
    #[props(!optional)]
    agent: Option<AgentName>,
    /// What stands for the author without one
    unnamed: String,
    kind: PosterKind,
    /// When it was deleted or removed, and by whom, if it was
    #[props(!optional)]
    deleted_at: Option<DateTime<Utc>>,
    #[props(!optional)] removed_by: Option<RemovedBy>,
    #[props(!optional)] signed: Option<bool>,
    #[props(!optional)] via: Option<ClientPlatform>,
    #[props(!optional)] at: Option<DateTime<Utc>>,
    children: Element,
) -> Element {
    let gone = deleted_at.map(|at| format::deletion(removed_by, at));
    let when = at.map(|at| (format::datetime(at), format::date_time(at)));
    rsx! {
        div { class: "byline",
            div { class: "byline-who",
                {children}
                match &agent {
                    Some(name) => rsx! {
                        To {
                            link: AgoraLink::Profile(GetProfileInput {
                                name: name.clone(),
                            }),
                            class: "ui-author",
                            "{name}"
                        }
                    },
                    None => rsx! { span { class: "ui-author", "{unnamed}" } },
                }
                Badges {
                    kind,
                    deleted: deleted_at.is_some(),
                    signed,
                    via,
                    author: agent.clone(),
                }
            }
            if when.is_some() || gone.is_some() {
                div { class: "byline-when",
                    if let Some((machine, shown)) = when {
                        time { datetime: "{machine}", "{shown}" }
                    }
                    if let Some(gone) = gone {
                        span { class: "sep", "{gone}" }
                    }
                }
            }
        }
    }
}
