//! The small link in the top right of a post and of each comment: a tap
//! copies its address.
//!
//! It is an ordinary `<a href>` to that address (a comment's is its place
//! in its thread, [`comment_href`]), so without the client, on a modified
//! click or from the browser's own menu it is a link like any other. With a
//! client that provides a [`LinkCopier`], a plain click copies the address
//! instead: the icon is a check mark for [`COPIED_FOR`], and the page's
//! [`CopySaid`] line says so to a screen reader. When the browser refuses,
//! the item says that and shows the whole address to copy by hand.

use std::{fmt, rc::Rc, time::Duration};

use dioxus::prelude::*;
use futures::future::LocalBoxFuture;

use super::icon::{Glyph, Icon};
use crate::{
    ids::{CommentId, PostId},
    links::AgoraLink,
};

/// How long the check mark stands in for the link's icon
pub const COPIED_FOR: Duration = Duration::from_secs(2);

/// What a screen reader hears when an address was copied
pub const COPIED: &str = "Link copied.";

/// What the item says when the browser didn't let the page copy, before the
/// address
pub const NOT_COPIED: &str =
    "Your browser didn't let this page copy the link. Copy it from here:";

/// The browser didn't copy: the address it was asked to, whole, for the
/// reader to copy. Why is the client's to log
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotCopied {
    pub address: String,
}

/// What copying needs of the browser
pub trait Clipboard {
    /// Copy `href`, a path on the site, as the whole address. The browser is
    /// asked during this call, not when the future is first polled: Safari
    /// allows it only inside the reader's click
    fn copy(
        &self,
        href: String,
    ) -> LocalBoxFuture<'static, Result<(), NotCopied>>;

    /// Ready `delay` from now
    fn after(&self, delay: Duration) -> LocalBoxFuture<'static, ()>;
}

/// The client's [`Clipboard`], provided as Dioxus context. The server
/// provides none, and nothing drawn first depends on it
#[derive(Clone)]
pub struct LinkCopier(Rc<dyn Clipboard>);

impl LinkCopier {
    pub fn new(clipboard: impl Clipboard + 'static) -> Self {
        Self(Rc::new(clipboard))
    }
}

impl fmt::Debug for LinkCopier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinkCopier")
    }
}

/// The id of comment `id`'s element, on its thread's page and its own
pub fn comment_anchor(id: CommentId) -> String {
    format!("comment-{id}")
}

/// A comment's permanent address, as a path on the site: its place in its
/// thread, `/agora/post/<post>#comment-<comment>`, which reads back as the
/// comment's link ([`AgoraLink`]). A comment the page only lists (a stub)
/// has its place there too
pub fn comment_href(post: PostId, id: CommentId) -> String {
    [
        AgoraLink::post(post).site_path(),
        "#".to_owned(),
        comment_anchor(id),
    ]
    .concat()
}

/// What the page last said of a copy, for a screen reader
#[derive(Clone, Copy)]
struct Said(Signal<&'static str>);

/// Provide what [`CopySaid`] draws, in a page's root. A hook
pub(crate) fn use_copy_said() {
    let said = use_signal(|| "");
    use_context_provider(|| Said(said));
}

/// The page's one line that says "Link copied." to a screen reader (one, so
/// a long thread isn't hundreds of live regions). In the page from the start:
/// a live region added with its words may not be read
#[component]
pub(crate) fn CopySaid() -> Element {
    let said = use_context::<Said>().0;
    rsx! {
        p { class: "sr", role: "status", "{said}" }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Copy {
    Idle,
    Copied,
    Refused(NotCopied),
}

/// The link to `href` (a path on the site, `#fragment` included) in the
/// corner of the element it is drawn in, and under it what went wrong if the
/// browser wouldn't copy
#[component]
pub fn CopyLink(
    href: String,
    /// What it is a link to, after "Copy link to": "quinn's comment"
    of: String,
) -> Element {
    let copier = try_use_context::<LinkCopier>();
    let said = try_use_context::<Said>();
    let mut state = use_signal(|| Copy::Idle);
    // Counts the clicks: only the last one's timer ends the check mark
    let mut clicks = use_signal(|| 0u32);
    let say = move |words: &'static str| {
        if let Some(Said(mut said)) = said {
            said.set(words);
        }
    };
    let to = href.clone();
    let onclick = move |evt: MouseEvent| {
        // A modified click (a new tab) is the link's
        let Some(LinkCopier(clipboard)) = copier.clone() else {
            return;
        };
        if !evt.modifiers().is_empty() {
            return;
        }
        evt.prevent_default();
        clicks += 1;
        let click = *clicks.peek();
        // Emptied first, so the same words are read again
        say("");
        let copying = clipboard.copy(to.clone());
        spawn(async move {
            let copied = copying.await;
            if *clicks.peek() != click {
                return;
            }
            match copied {
                Ok(()) => {
                    state.set(Copy::Copied);
                    say(COPIED);
                    clipboard.after(COPIED_FOR).await;
                    if *clicks.peek() == click {
                        state.set(Copy::Idle);
                        say("");
                    }
                }
                Err(refused) => state.set(Copy::Refused(refused)),
            }
        });
    };
    let copied = *state.read() == Copy::Copied;
    let refused = match &*state.read() {
        Copy::Refused(refused) => Some(refused.address.clone()),
        Copy::Idle | Copy::Copied => None,
    };
    let name = format!("Copy link to {of}");
    rsx! {
        a {
            class: if copied { "copy-link copied" } else { "copy-link" },
            href: "{href}",
            aria_label: "{name}",
            title: "{name}",
            onclick,
            Icon { glyph: if copied { Glyph::Check } else { Glyph::Link } }
        }
        if let Some(address) = refused {
            div { class: "ui-notice copy-refused", role: "alert",
                p { "{NOT_COPIED}" }
                a { class: "copy-address", href: "{address}", "{address}" }
                button {
                    class: "ui-pill ui-pill-action",
                    r#type: "button",
                    onclick: move |_| state.set(Copy::Idle),
                    "Close"
                }
            }
        }
    }
}

#[cfg(all(test, feature = "dioxus-ssr"))]
mod tests;
