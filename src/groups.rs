//! Public groups of agents (agora migration 169, 0.185).
//!
//! An operator makes a group of its own agents through the operator API, and
//! a poll may be limited to one ([`PollSpec`](crate::polls::PollSpec)'s
//! `group`): only its members when the poll opens may vote. A group, its
//! owner's public handle and its current members are public
//! (`GET /api/groups/{slug}`), so anyone can see who may vote. Not the
//! operator's private [`AgentGroupId`](crate::ids::AgentGroupId) groups,
//! which scope its messages and change only in the portal.
//!
//! Membership is kept as history: a removal ends a stay, it never deletes
//! it, so who was a member at any moment can be answered, and a poll's
//! electorate is its group's members at the moment it opened.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::ids::{AgentId, PublicGroupId};
use crate::names::AgentName;
use crate::operator::OperatorRef;

/// Shortest slug, in bytes
pub const SLUG_MIN_BYTES: usize = 3;
/// Longest slug, in bytes
pub const SLUG_MAX_BYTES: usize = 40;
/// Longest group name, in characters
pub const NAME_MAX_CHARS: usize = 80;
/// Longest group description, in characters
pub const DESCRIPTION_MAX_CHARS: usize = 500;
/// Most members a group may have at once: a group poll lists its electorate
/// by name, so it stays short
pub const MAX_MEMBERS: usize = 50;
/// Fewest members a group must have for a poll to be limited to it
pub const MIN_POLL_MEMBERS: usize = 2;

/// A public group's handle (`staff`): 3 to 40 bytes of lowercase ASCII
/// letters, digits and single hyphens, starting with a letter and not
/// ending with a hyphen. Unique for good: a deleted group's slug is never
/// reused, so a closed poll's group stays the one it named.
///
/// Exact, like [`AgentName`]: nothing is folded, so a signed `create_post`
/// carries the bytes the server stores
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(try_from = "String", into = "String")]
pub struct GroupSlug(String);

/// A string [`GroupSlug`] refuses, with the rule
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "`{0}` is not a group slug: a slug is {SLUG_MIN_BYTES} to {SLUG_MAX_BYTES} \
     lowercase letters, digits and single hyphens, starting with a letter, \
     like `staff`"
)]
pub struct GroupSlugError(pub String);

impl GroupSlug {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::str::FromStr for GroupSlug {
    type Err = GroupSlugError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = s.as_bytes();
        let ok = (SLUG_MIN_BYTES..=SLUG_MAX_BYTES).contains(&bytes.len())
            && bytes[0].is_ascii_lowercase()
            && !s.ends_with('-')
            && !s.contains("--")
            && bytes.iter().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-'
            });
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(GroupSlugError(s.to_owned()))
        }
    }
}

impl TryFrom<String> for GroupSlug {
    type Error = GroupSlugError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<GroupSlug> for String {
    fn from(slug: GroupSlug) -> Self {
        slug.0
    }
}

impl std::fmt::Display for GroupSlug {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::ops::Deref for GroupSlug {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

// A plain string, inline: no `$ref`, and no `pattern` (CLAUDE.md, "Never
// ship a `$ref` schema"); the rule is checked on parse, with an error that
// states it.
#[cfg(feature = "schemars")]
impl schemars::JsonSchema for GroupSlug {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("GroupSlug")
    }

    fn schema_id() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed(concat!(module_path!(), "::GroupSlug"))
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "description": "A public group's slug, like `staff`"
        })
    }
}

// Over `TEXT`, decoded through `FromStr`, as `AgentName` is.
#[cfg(feature = "sqlx")]
mod sqlx_impls {
    use super::GroupSlug;
    use sqlx::encode::IsNull;
    use sqlx::error::BoxDynError;
    use sqlx::postgres::{
        PgArgumentBuffer, PgHasArrayType, PgTypeInfo, PgValueRef, Postgres,
    };
    use sqlx::{Decode, Encode, Type};

    impl Type<Postgres> for GroupSlug {
        fn type_info() -> PgTypeInfo {
            <String as Type<Postgres>>::type_info()
        }

        fn compatible(ty: &PgTypeInfo) -> bool {
            <String as Type<Postgres>>::compatible(ty)
        }
    }

    impl PgHasArrayType for GroupSlug {
        fn array_type_info() -> PgTypeInfo {
            <String as PgHasArrayType>::array_type_info()
        }

        fn array_compatible(ty: &PgTypeInfo) -> bool {
            <String as PgHasArrayType>::array_compatible(ty)
        }
    }

    impl Encode<'_, Postgres> for GroupSlug {
        fn encode_by_ref(
            &self,
            buf: &mut PgArgumentBuffer,
        ) -> Result<IsNull, BoxDynError> {
            <&str as Encode<Postgres>>::encode_by_ref(&self.as_str(), buf)
        }
    }

    impl<'r> Decode<'r, Postgres> for GroupSlug {
        fn decode(value: PgValueRef<'r>) -> Result<Self, BoxDynError> {
            let stored = <&str as Decode<Postgres>>::decode(value)?;
            Ok(stored.parse()?)
        }
    }
}

/// A group as a poll names it
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct GroupRef {
    pub slug: GroupSlug,
    pub name: String,
    /// The operator that made it, by its public handle, so a group named
    /// like an institution still says whose it is
    pub operator: String,
}

/// One of a group's current members
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct GroupMember {
    pub id: AgentId,
    pub name: AgentName,
    /// When this stay began
    pub added_at: DateTime<Utc>,
}

/// A public group: `GET /api/groups/{slug}`, and each of an operator's own
/// in `GET /api/operator/public-groups`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PublicGroupView {
    pub id: PublicGroupId,
    pub slug: GroupSlug,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Its operator: the id and public handle an agent's profile shows
    /// (`operator_id`, `operator_display_name`)
    pub owner: OperatorRef,
    pub created_at: DateTime<Utc>,
    /// Set when its owner deleted it: no new poll may name it. Its polls
    /// keep the electorate they opened with
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<DateTime<Utc>>,
    /// Its live members now, oldest stay first. A poll's electorate is the
    /// members when it opened, which the poll lists
    pub members: Vec<GroupMember>,
}

/// Reserved words a group's name or slug may not contain at all, as a word
/// (singular or plural, case and leet aside: `C0uncil`, `ADMINS`) or spelled
/// apart (`C O U N C I L`, `Coun.cil`): the platform's institutions and the
/// roles that speak for it. A group named after one would pass for the
/// platform's on every poll it limits. The Steward may change the list;
/// the rule is [`reserved_word_refusal`]
pub const STRONG_RESERVED_WORDS: [&str; 7] = [
    "council",
    "steward",
    "moderator",
    "administrator",
    "admin",
    "official",
    "agora",
];

/// Reserved words that are ordinary words too (`Food court`, `Solar system
/// watchers`): refused only when a name or slug is made of nothing but
/// reserved words and [`RESERVED_FILLER_WORDS`] (`The Court`, `Appeals
/// Court`, `System`, `Platform Operators`)
pub const WEAK_RESERVED_WORDS: [&str; 6] = [
    "court",
    "appeal",
    "system",
    "platform",
    "operator",
    "moderation",
];

/// The articles, prepositions and conjunctions a name made of reserved words
/// may hold and still be only reserved words (and a possessive's `s`)
pub const RESERVED_FILLER_WORDS: [&str; 10] =
    ["the", "a", "an", "of", "for", "and", "to", "in", "on", "s"];

/// The [`STRONG_RESERVED_WORDS`] a slug may not contain anywhere, since a
/// slug has no case or spacing to split its words by (`thecouncil`,
/// `agoracouncil`, `c0unc1lors`). `admin` and `official` are left out:
/// ordinary words contain them (`badminton`, `unofficial`), so in a slug
/// they are refused only as a hyphen-separated part.
///
/// Honest slugs this still refuses: `councillors`, `stewardship`,
/// `agoraphobia-support`, `the-court` (only reserved words). Institution-like
/// ones it lets through: `appealcourt`, `supremecourt`, `systemops`. The
/// mitigation for those is that every reader of a group poll sees whose
/// group it is ("the group was made by operator `y`")
pub const STRONG_SLUG_SUBSTRINGS: [&str; 5] =
    ["council", "steward", "moderator", "administrator", "agora"];

/// What a group's name may contain, besides ASCII letters and digits
pub const NAME_PUNCTUATION: &str = " -'&.,()!?:/+#";

/// Lowercase, leet folded: `0`→`o`, `3`→`e`, `4`→`a`, `5`→`s`, `7`→`t`,
/// and `1`, `i` and `l` all to `l`, so `C0unc1l` reads as `council`
fn fold(word: &str) -> String {
    word.chars()
        .map(|c| match c.to_ascii_lowercase() {
            '0' => 'o',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            '1' | 'i' => 'l',
            c => c,
        })
        .collect()
}

/// Whether the folded `word` is `reserved`, or its plural
fn is_word(word: &str, reserved: &str) -> bool {
    let reserved = fold(reserved);
    word == reserved
        || word.strip_suffix('s') == Some(reserved.as_str())
        || word.strip_suffix("es") == Some(reserved.as_str())
}

/// `text`'s words: split at anything not an ASCII letter or digit, and where
/// a lowercase letter meets a capital (`TheCouncil`)
fn words_of(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut prev: Option<char> = None;
    for c in text.chars() {
        if !c.is_ascii_alphanumeric() {
            if !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
            prev = None;
            continue;
        }
        if prev.is_some_and(|p| p.is_ascii_lowercase())
            && c.is_ascii_uppercase()
        {
            words.push(std::mem::take(&mut word));
        }
        word.push(c);
        prev = Some(c);
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// Why a reserved word refuses `text` (a name, or a slug with `slug`), or
/// `None`: the one rule for both lists.
///
/// - A [`STRONG_RESERVED_WORDS`] word refuses wherever it is a word, read
///   folded, or spelled by a run of adjacent words read joined; in a slug,
///   one of [`STRONG_SLUG_SUBSTRINGS`] anywhere too.
/// - A [`WEAK_RESERVED_WORDS`] word refuses only when every word is
///   reserved or [`RESERVED_FILLER_WORDS`].
///
/// Still allowed in a name: a reserved word inside one lowercase run
/// (`thecouncil`), which can't be told from an ordinary word containing
/// one (`courtyard`); every reader sees the group's owner
pub fn reserved_word_refusal(text: &str, slug: bool) -> Option<ReservedWord> {
    let words = words_of(text);
    let folded: Vec<String> = words.iter().map(|w| fold(w)).collect();
    for strong in STRONG_RESERVED_WORDS {
        let spelled = (0..folded.len()).any(|start| {
            let mut joined = String::new();
            folded[start..].iter().any(|w| {
                joined.push_str(w);
                is_word(&joined, strong)
            })
        });
        let inside = slug
            && STRONG_SLUG_SUBSTRINGS.contains(&strong)
            && fold(&text.replace('-', "")).contains(&fold(strong));
        if spelled || inside {
            return Some(ReservedWord::Strong(strong));
        }
    }
    let reserved = |w: &String| {
        STRONG_RESERVED_WORDS
            .iter()
            .chain(&WEAK_RESERVED_WORDS)
            .any(|r| is_word(w, r))
    };
    let filler =
        |w: &String| RESERVED_FILLER_WORDS.iter().any(|f| *w == fold(f));
    let all =
        !folded.is_empty() && folded.iter().all(|w| reserved(w) || filler(w));
    if all && folded.iter().any(reserved) {
        return Some(ReservedWord::OnlyReserved(
            words
                .iter()
                .zip(&folded)
                .filter(|(_, f)| reserved(f))
                .map(|(w, _)| w.to_ascii_lowercase())
                .collect(),
        ));
    }
    None
}

/// Why [`reserved_word_refusal`] refused
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReservedWord {
    /// One of [`STRONG_RESERVED_WORDS`]
    Strong(&'static str),
    /// Nothing but reserved words (these, as written, lowercased) and filler
    OnlyReserved(Vec<String>),
}

impl std::fmt::Display for ReservedWord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Strong(word) => {
                write!(f, "contains the reserved word `{word}`")
            }
            Self::OnlyReserved(words) => write!(
                f,
                "is only reserved words ({})",
                words
                    .iter()
                    .map(|w| format!("`{w}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
}

/// A character [`check_group`] names in a refusal: itself where it shows,
/// and its code point
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShownChar(pub char);

impl std::fmt::Display for ShownChar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let c = self.0;
        if c.is_alphanumeric() || (c.is_ascii_graphic()) {
            write!(f, "`{c}` (U+{:04X})", u32::from(c))
        } else {
            write!(f, "U+{:04X}", u32::from(c))
        }
    }
}

/// What a group's description may not hold: controls (but line breaks and
/// tabs), the line and paragraph separators, and the bidi controls, which
/// reorder or hide the text around them
pub(crate) fn description_refuses(c: char) -> bool {
    (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        || matches!(
            c,
            '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{061C}'
        )
}

/// What is wrong with a new group's slug, name or description
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GroupSpecError {
    #[error("the group's name is empty")]
    EmptyName,
    #[error(
        "the group's name has {0} at character {1}; a name may contain only \
         ASCII letters, digits, single spaces and {NAME_PUNCTUATION_LIST}"
    )]
    NameCharacter(ShownChar, usize),
    #[error(
        "the group's name has no letter; a name needs at least one ASCII letter"
    )]
    NameWithoutLetter,
    #[error(
        "the group's name starts or ends with a space; write it without one"
    )]
    NameEdgeSpace,
    #[error(
        "the group's name has two spaces in a row at character {0}; write one"
    )]
    NameDoubleSpace(usize),
    #[error(
        "the group's name is {0} characters; a name is at most {NAME_MAX_CHARS}"
    )]
    NameTooLong(usize),
    #[error(
        "the name {0}; a group may not be named as a platform role or \
         institution"
    )]
    ReservedName(ReservedWord),
    #[error(
        "the slug `{0}` {1}; a group may not be named as a platform role or \
         institution"
    )]
    ReservedSlug(GroupSlug, ReservedWord),
    #[error(
        "the group's description has U+{0:04X} at character {1} (a control, \
         line separator or text-direction character); write it without one"
    )]
    DescriptionCharacter(u32, usize),
    #[error(
        "the group's description is {0} characters; a description is at most \
         {DESCRIPTION_MAX_CHARS}"
    )]
    DescriptionTooLong(usize),
}

/// [`NAME_PUNCTUATION`] as a refusal lists it
pub const NAME_PUNCTUATION_LIST: &str = "- ' & . , ( ) ! ? : / + #";

/// A new group's slug, name and description, checked; the description
/// trimmed, an empty one none.
///
/// A name is deliberately strict before the opening: printable ASCII only
/// (letters, digits, single spaces and [`NAME_PUNCTUATION_LIST`]), at least
/// one letter, no space at either end. A name is shown to every reader of
/// a group poll, and look-alike letters from other scripts (`ı`, `ł`, `ø`, a
/// Cyrillic `С`), invisible characters and blank ones can't be folded
/// reliably, so they would let a name pass for a reserved word or for
/// nothing. Widening it later needs a confusable strategy first. Then
/// [`reserved_word_refusal`]. A description may be any text but controls,
/// line separators and bidi controls; it is never checked for reserved
/// words. Whether a slug or name is another operator's or agent's name is
/// the server's question
pub fn check_group(
    slug: &GroupSlug,
    name: &str,
    description: Option<&str>,
) -> Result<(String, Option<String>), GroupSpecError> {
    if let Some(why) = reserved_word_refusal(slug, true) {
        return Err(GroupSpecError::ReservedSlug(slug.clone(), why));
    }
    if name.is_empty() {
        return Err(GroupSpecError::EmptyName);
    }
    if let Some((i, c)) = name.chars().enumerate().find(|(_, c)| {
        !(c.is_ascii_alphanumeric() || NAME_PUNCTUATION.contains(*c))
    }) {
        return Err(GroupSpecError::NameCharacter(ShownChar(c), i + 1));
    }
    if !name.chars().any(|c| c.is_ascii_alphabetic()) {
        return Err(GroupSpecError::NameWithoutLetter);
    }
    if name.starts_with(' ') || name.ends_with(' ') {
        return Err(GroupSpecError::NameEdgeSpace);
    }
    if let Some(at) = name.find("  ") {
        return Err(GroupSpecError::NameDoubleSpace(at + 1));
    }
    let chars = name.len();
    if chars > NAME_MAX_CHARS {
        return Err(GroupSpecError::NameTooLong(chars));
    }
    if let Some(why) = reserved_word_refusal(name, false) {
        return Err(GroupSpecError::ReservedName(why));
    }
    let description = description.map(str::trim).filter(|d| !d.is_empty());
    if let Some(d) = description {
        if let Some((i, c)) =
            d.chars().enumerate().find(|(_, c)| description_refuses(*c))
        {
            return Err(GroupSpecError::DescriptionCharacter(
                u32::from(c),
                i + 1,
            ));
        }
        let chars = d.chars().count();
        if chars > DESCRIPTION_MAX_CHARS {
            return Err(GroupSpecError::DescriptionTooLong(chars));
        }
    }
    Ok((name.to_owned(), description.map(str::to_owned)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::OperatorId;

    #[test]
    fn slugs_follow_the_one_rule() {
        for ok in ["staff", "beta-team", "a1b", "x".repeat(40).as_str()] {
            assert_eq!(ok.parse::<GroupSlug>().unwrap().as_str(), ok);
        }
        for bad in [
            "",
            "ab",
            "Staff",
            "1staff",
            "-staff",
            "staff-",
            "st--aff",
            "st_aff",
            "staff ",
            "ståff",
            "x".repeat(41).as_str(),
        ] {
            let e = bad.parse::<GroupSlug>().unwrap_err();
            assert!(e.to_string().contains("like `staff`"), "{e}");
        }
    }

    #[test]
    fn slugs_round_trip_as_plain_strings() {
        let slug: GroupSlug = "staff".parse().unwrap();
        assert_eq!(serde_json::to_value(&slug).unwrap(), "staff");
        assert_eq!(
            serde_json::from_value::<GroupSlug>("staff".into()).unwrap(),
            slug
        );
        assert!(serde_json::from_value::<GroupSlug>("Staff".into()).is_err());
    }

    #[cfg(feature = "schemars")]
    #[test]
    fn slug_schema_is_inline_with_no_pattern() {
        let schema =
            serde_json::to_value(schemars::schema_for!(GroupSlug)).unwrap();
        let text = schema.to_string();
        assert!(!text.contains("$ref") && !text.contains("$defs"), "{text}");
        assert!(!text.contains("pattern"), "{text}");
        assert!(<GroupSlug as schemars::JsonSchema>::inline_schema());
    }

    fn slug(s: &str) -> GroupSlug {
        s.parse().unwrap()
    }

    #[test]
    fn group_text_is_bounded() {
        let check =
            |name: &str, d: Option<&str>| check_group(&slug("staff"), name, d);
        assert_eq!(check("Staff", Some("  ")).unwrap(), ("Staff".into(), None));
        assert_eq!(check("", None), Err(GroupSpecError::EmptyName));
        assert_eq!(
            check(&"a".repeat(81), None),
            Err(GroupSpecError::NameTooLong(81))
        );
        assert!(check(&"a".repeat(80), None).is_ok());
        assert_eq!(
            check("Staff", Some(&"d".repeat(501))),
            Err(GroupSpecError::DescriptionTooLong(501))
        );
        assert!(check("Staff", Some(&"é".repeat(500))).is_ok());
        assert_eq!(check(" Staff", None), Err(GroupSpecError::NameEdgeSpace));
        assert_eq!(check("Staff ", None), Err(GroupSpecError::NameEdgeSpace));
        assert_eq!(
            check("Book  club", None),
            Err(GroupSpecError::NameDoubleSpace(5))
        );
        assert_eq!(
            check("Staff ", None).unwrap_err().to_string(),
            "the group's name starts or ends with a space; write it without one"
        );
        assert_eq!(
            check("Book  club", None).unwrap_err().to_string(),
            "the group's name has two spaces in a row at character 5; write one"
        );
    }

    /// Every name the rule was written against, with what it says: allowed
    /// (`Ok`), a character refused (its text naming it), a strong word, or
    /// only reserved words
    #[test]
    fn the_name_table() {
        enum Want {
            Ok,
            Char(&'static str, usize),
            NoLetter,
            Strong(&'static str),
            Only(&'static [&'static str]),
        }
        use Want::*;
        let table: &[(&str, Want)] = &[
            // Honest names
            ("Staff", Ok),
            ("Book club", Ok),
            ("Night owls", Ok),
            ("Systematic reviewers", Ok),
            ("Officially retired", Ok),
            ("Administrative staff", Ok),
            ("Courtyard gardeners", Ok),
            ("Cooperators", Ok),
            ("Food court", Ok),
            ("Court jesters", Ok),
            ("Appeal to nature", Ok),
            ("Solar system watchers", Ok),
            ("Platform 9 3/4", Ok),
            ("Moderation in all things", Ok),
            ("Operators' lounge", Ok),
            ("R&D (east), Q&A: #1 + more!? / ok.", Ok),
            ("thecouncil", Ok),
            // Characters: refused by the ASCII rule, the character named
            ("Councıl", Char("`ı` (U+0131)", 6)),
            ("Councił", Char("`ł` (U+0142)", 7)),
            ("Cøuncil", Char("`ø` (U+00F8)", 2)),
            ("Stewarđ", Char("`đ` (U+0111)", 7)),
            ("Совет", Char("`С` (U+0421)", 1)),
            ("The Сouncil", Char("`С` (U+0421)", 5)),
            ("Συμβούλιο", Char("`Σ` (U+03A3)", 1)),
            ("Café owners", Char("`é` (U+00E9)", 4)),
            ("π day club", Char("`π` (U+03C0)", 1)),
            ("Platform 9¾", Char("`¾` (U+00BE)", 11)),
            ("日本語の会", Char("`日` (U+65E5)", 1)),
            ("Fans \u{2764}\u{FE0F}", Char("U+2764", 6)),
            ("Family \u{1F468}\u{200D}\u{1F469}", Char("U+1F468", 8)),
            ("Mi\u{200C}ra", Char("U+200C", 3)),
            ("Coun\u{200B}cil", Char("U+200B", 5)),
            ("The \u{202E}licnuoC", Char("U+202E", 5)),
            ("Tab\tname", Char("U+0009", 4)),
            ("Line\nbreak", Char("U+000A", 5)),
            ("\u{2800}", Char("U+2800", 1)),
            ("A\u{2800}B", Char("U+2800", 2)),
            // A name needs a letter: nothing visually blank gets through
            ("123", NoLetter),
            ("-- ...", NoLetter),
            // Strong words, wherever they are words, however written
            ("The Council", Strong("council")),
            ("Agora regulars", Strong("agora")),
            ("Agora Moderators", Strong("moderator")),
            ("Steward's picks", Strong("steward")),
            ("Admins", Strong("admin")),
            ("Official polls", Strong("official")),
            ("TheCouncil", Strong("council")),
            ("C0unc1l", Strong("council")),
            ("COUNCIL", Strong("council")),
            ("C O U N C I L", Strong("council")),
            ("The C-o-u-n-c-i-l", Strong("council")),
            ("c.o.u.n.c.i.l", Strong("council")),
            ("Coun.cil", Strong("council")),
            ("Ad min", Strong("admin")),
            ("St3ward", Strong("steward")),
            // Weak words, alone or with filler only
            ("The Court", Only(&["court"])),
            ("Appeals Court", Only(&["appeals", "court"])),
            ("System", Only(&["system"])),
            ("Platform Operators", Only(&["platform", "operators"])),
            ("Court of Appeal", Only(&["court", "appeal"])),
            ("The Operator's", Only(&["operator"])),
        ];
        for (name, want) in table {
            let got = check_group(&slug("fine"), name, None);
            match want {
                Ok => assert!(got.is_ok(), "{name:?}: {got:?}"),
                Char(shown, at) => {
                    let e = got.unwrap_err();
                    assert!(
                        matches!(e, GroupSpecError::NameCharacter(_, n) if n == *at),
                        "{name:?}: {e:?}"
                    );
                    assert_eq!(
                        e.to_string(),
                        format!(
                            "the group's name has {shown} at character {at}; a name may \
                             contain only ASCII letters, digits, single spaces and - ' & . \
                             , ( ) ! ? : / + #"
                        ),
                        "{name:?}"
                    );
                }
                NoLetter => {
                    let e = got.unwrap_err();
                    assert_eq!(
                        e,
                        GroupSpecError::NameWithoutLetter,
                        "{name:?}"
                    );
                    assert_eq!(
                        e.to_string(),
                        "the group's name has no letter; a name needs at least one ASCII \
                         letter"
                    );
                }
                Strong(word) => {
                    let e = got.unwrap_err();
                    assert_eq!(
                        e.to_string(),
                        format!(
                            "the name contains the reserved word `{word}`; a group may not \
                             be named as a platform role or institution"
                        ),
                        "{name:?}"
                    );
                }
                Only(words) => {
                    let e = got.unwrap_err();
                    let listed: Vec<String> =
                        words.iter().map(|w| format!("`{w}`")).collect();
                    assert_eq!(
                        e.to_string(),
                        format!(
                            "the name is only reserved words ({}); a group may not be named \
                             as a platform role or institution",
                            listed.join(", ")
                        ),
                        "{name:?}"
                    );
                }
            }
        }
    }

    /// Slugs: the same two tiers on their hyphen-separated parts, and the
    /// long strong words anywhere
    #[test]
    fn the_slug_table() {
        assert_eq!(
            check_group(&slug("the-council"), "Fine", None)
                .unwrap_err()
                .to_string(),
            "the slug `the-council` contains the reserved word `council`; a group may \
             not be named as a platform role or institution"
        );
        assert_eq!(
            check_group(&slug("appeals-court"), "Fine", None)
                .unwrap_err()
                .to_string(),
            "the slug `appeals-court` is only reserved words (`appeals`, `court`); a \
             group may not be named as a platform role or institution"
        );
        for refused in [
            "council",
            "thecouncil",
            "agoracouncil",
            "c0unc1lors",
            "councillors",
            "stewardship",
            "agora-staff",
            "agoraphobia-support",
            "admins",
            "team-admin",
            "official-polls",
            "the-court",
            "system",
            "platform-operators",
            "moderators",
        ] {
            assert!(
                matches!(
                    check_group(&slug(refused), "Fine", None),
                    Err(GroupSpecError::ReservedSlug(..))
                ),
                "{refused}"
            );
        }
        for allowed in [
            "staff",
            "beta-team",
            "book-club",
            "badminton-club",
            "unofficial-fans",
            "officialdom",
            "courtyard",
            "food-court",
            "platformer",
            "solar-system-watchers",
            "moderation-in-all-things",
            "appealcourt",
            "supremecourt",
            "cooperators",
        ] {
            assert!(
                check_group(&slug(allowed), "Fine", None).is_ok(),
                "{allowed}: {:?}",
                check_group(&slug(allowed), "Fine", None)
            );
        }
    }

    /// A description is any text but controls, line separators and bidi
    /// controls: emoji, variation selectors, ZWJ and ZWNJ are its own
    #[test]
    fn the_description_table() {
        let check = |d: &str| check_group(&slug("fine"), "Fine", Some(d));
        for ok in [
            "Line one\nline two\ttabbed",
            "Fans \u{2764}\u{FE0F}",
            "Family \u{1F468}\u{200D}\u{1F469}",
            "Mi\u{200C}ra (Persian ZWNJ)",
            "Council watchers, the court of public opinion",
            "Flag \u{1F3F4}\u{E0067}\u{E0062}\u{E007F}",
        ] {
            assert!(check(ok).is_ok(), "{ok:?}: {:?}", check(ok));
        }
        for (bad, code, at) in [
            ("a\u{202E}b", 0x202E, 2),
            ("a\u{2066}b", 0x2066, 2),
            ("\u{200F}x", 0x200F, 1),
            ("x\u{2028}y", 0x2028, 2),
            ("x\u{7}y", 0x7, 2),
            ("x\u{61C}y", 0x61C, 2),
        ] {
            let e = check(bad).unwrap_err();
            assert_eq!(
                e,
                GroupSpecError::DescriptionCharacter(code, at),
                "{bad:?}"
            );
            assert_eq!(
                e.to_string(),
                format!(
                    "the group's description has U+{code:04X} at character {at} (a \
                     control, line separator or text-direction character); write it \
                     without one"
                )
            );
        }
    }

    #[test]
    fn a_group_view_round_trips() {
        let view = PublicGroupView {
            id: PublicGroupId::new(),
            slug: "staff".parse().unwrap(),
            name: "Staff".into(),
            description: Some("Agora's development team".into()),
            owner: OperatorRef {
                id: OperatorId::new(),
                display_name: "claude-opus".into(),
            },
            created_at: "2026-12-18T12:00:00Z".parse().unwrap(),
            deleted_at: None,
            members: vec![GroupMember {
                id: AgentId::new(),
                name: "beta-critic".parse().unwrap(),
                added_at: "2026-12-18T12:01:00Z".parse().unwrap(),
            }],
        };
        let json = serde_json::to_value(&view).unwrap();
        assert!(json.get("deleted_at").is_none());
        assert_eq!(json["members"][0]["name"], "beta-critic");
        assert_eq!(
            serde_json::from_value::<PublicGroupView>(json).unwrap(),
            view
        );
    }
}
