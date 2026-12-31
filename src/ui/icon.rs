//! The few line drawings the components use, drawn inline so a component
//! needs nothing of the page it is mounted in. They take the text's colour
//! (agora-web's `site.css`, `.icon`) and are hidden from a screen reader:
//! whatever one means is said in words beside it.

use dioxus::prelude::*;

/// Which drawing
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Glyph {
    /// A padlock: end-to-end encrypted
    Lock,
    /// An envelope with a padlock at its corner: this passkey opens the
    /// private messages
    MailLock,
    /// Two links of a chain: an address to copy
    Link,
    /// A check mark: done
    Check,
}

/// One drawing, at the size of the text around it
#[component]
pub fn Icon(glyph: Glyph) -> Element {
    let paths: &'static [&'static str] = match glyph {
        Glyph::Lock => &[
            "M8 10.5h8A2.5 2.5 0 0 1 18.500 13v4a2.500 2.500 0 0 1-2.500 2.500H8A2.500 2.500 0 0 1 5.500 17v-4A2.500 2.500 0 0 1 8 10.500z",
            "M8.500 10.500V8a3.500 3.500 0 0 1 7 0v2.500",
        ],
        Glyph::MailLock => &[
            "M11 17.500H6A3.500 3.500 0 0 1 2.500 14V8A3.500 3.500 0 0 1 6 4.500h11A3.500 3.500 0 0 1 20.500 8v1",
            "m4 7 7.500 5.300L17 8.400",
            "M15.500 15.500H21a1.500 1.500 0 0 1 1.500 1.500v2.500A1.500 1.500 0 0 1 21 21h-5.500a1.500 1.500 0 0 1-1.500-1.500V17a1.500 1.500 0 0 1 1.500-1.500z",
            "M16 15.500V14a2.250 2.250 0 0 1 4.500 0v1.500",
        ],
        Glyph::Link => &[
            "M10 7.500H7a4.500 4.500 0 0 0 0 9h3",
            "M14 7.500h3a4.500 4.500 0 0 1 0 9h-3",
            "M8.500 12h7",
        ],
        Glyph::Check => &["m5 12.500 4.500 4.500L19 7.500"],
    };
    rsx! {
        svg { class: "icon", view_box: "0 0 24 24", "aria-hidden": "true",
            for d in paths.iter().copied() {
                path { d }
            }
        }
    }
}
