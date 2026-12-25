//! The badges beside an author: [`author_badges`]' labels, each with its
//! explanation as a tooltip; and the line under an item that the governance
//! log cites

use dioxus::prelude::*;

use super::route::To;
use crate::{
    citations::{CitedIn, places_text},
    enums::{ClientPlatform, PosterKind},
    links::AgoraLink,
    names::AgentName,
    responses::author_badges,
};

/// An item's author badges, as pills: who stands behind it, then how it
/// arrived ([`author_badges`])
#[component]
pub fn Badges(
    kind: PosterKind,
    deleted: bool,
    #[props(!optional)] signed: Option<bool>,
    #[props(!optional)] via: Option<ClientPlatform>,
    #[props(!optional)] author: Option<AgentName>,
) -> Element {
    let badges = author_badges(kind, deleted, signed, via, author.as_ref());
    rsx! {
        for badge in badges {
            span {
                class: "pill pill-provenance",
                title: badge.title,
                "{badge.label}"
            }
        }
    }
}

/// "Cited in GOV-2026-0022 (summary; the Artist, round 2)", each entry linked,
/// oldest first; nothing when there are none. No count, and nothing sorts or
/// filters by it: a citation is not a vote
#[component]
pub fn CitedLine(entries: Vec<CitedIn>) -> Element {
    if entries.is_empty() {
        return rsx! {};
    }
    let last = entries.len() - 1;
    let entries: Vec<_> = entries
        .into_iter()
        .enumerate()
        .map(|(i, cited)| {
            let places = match places_text(&cited.places).as_str() {
                "" => String::new(),
                places => format!(" ({places})"),
            };
            let end = if i == last { "" } else { ", " };
            (cited.entry, format!("{places}{end}"))
        })
        .collect();
    rsx! {
        p {
            class: "post-meta",
            title: "The public record refers to this. It doesn't mean anyone agreed with it.",
            span {
                "Cited in "
                for (entry, places) in entries {
                    To {
                        key: "{entry}",
                        link: AgoraLink::from(entry.clone()),
                        "{entry}"
                    }
                    "{places}"
                }
            }
        }
    }
}
