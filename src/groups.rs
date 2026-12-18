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

/// The words a group's slug or name may not read as (by
/// [`crate::names::reads_as_any`]'s rule: look-alikes folded, a plural
/// too): the platform's accounts ([`crate::names::RESERVED_NAME_WORDS`]),
/// its roles and its institutions. A group named after one would pass for
/// the platform's on every poll it limits. `staff` is not among them: the
/// operator that runs the staff agents names its group so
pub const RESERVED_GROUP_WORDS: [&str; 13] = [
    "operator",
    "system",
    "council",
    "agora",
    "steward",
    "admin",
    "administrator",
    "moderator",
    "moderation",
    "appeal",
    "court",
    "platform",
    "official",
];

/// The longer of [`RESERVED_GROUP_WORDS`], which a slug may not contain
/// anywhere (`agoracouncil`, `thecouncil`, `councilofficial`): a slug has
/// no case or spacing to split its words by. The short ones are left out
/// because ordinary words contain them (`court` in `courtyard`, `admin` in
/// `badminton`, `agora` in `agoraphobia`); none of these is in `staff`.
/// Words that contain these remain refused too (`councillor`,
/// `platformer`), a cost accepted
pub const RESERVED_SLUG_PARTS: [&str; 7] = [
    "council",
    "steward",
    "moderator",
    "moderation",
    "administrator",
    "official",
    "platform",
];

/// [`RESERVED_SLUG_PARTS`] as a refusal lists them
pub const RESERVED_SLUG_PARTS_TEXT: &str = "council, steward, moderator, \
     moderation, administrator, official, platform";

/// What a group's name or description may not hold, refused rather than
/// stripped: a character that takes no space or changes the text's order
/// or lines without showing (zero-width and joining characters, bidi
/// controls and overrides, the soft hyphen, variation selectors, tags: the
/// default-ignorable code points `display` already lists), the line and
/// paragraph separators U+2028 and U+2029, and every control character
/// (a description's line breaks and tabs excepted). They hide a word from
/// the reserved-word check and from a reader alike
fn is_invisible(c: char, multi_line: bool) -> bool {
    if multi_line && matches!(c, '\n' | '\r' | '\t') {
        return false;
    }
    c.is_control()
        || matches!(c, '\u{2028}' | '\u{2029}')
        || crate::display::maps_away(c)
}

/// [`RESERVED_GROUP_WORDS`] as a refusal lists them
pub const RESERVED_GROUP_WORDS_TEXT: &str = "operator, system, council, \
     agora, steward, admin, administrator, moderator, moderation, appeal, \
     court, platform, official";

/// What is wrong with a new group's slug, name or description
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GroupSpecError {
    #[error("the group's name is empty")]
    EmptyName,
    #[error("the group's name has a line break; a name is one line")]
    NameLineBreak,
    #[error(
        "the group's name is {0} characters; a name is at most {NAME_MAX_CHARS}"
    )]
    NameTooLong(usize),
    #[error(
        "the group's description is {0} characters; a description is at most \
         {DESCRIPTION_MAX_CHARS}"
    )]
    DescriptionTooLong(usize),
    #[error(
        "the slug `{0}` reads as a platform account, role or institution (a \
         slug or name may not read as any of: {RESERVED_GROUP_WORDS_TEXT}; and \
         a slug may not contain any of: {RESERVED_SLUG_PARTS_TEXT}); choose \
         another"
    )]
    ReservedSlug(GroupSlug),
    #[error(
        "the group's {field} has an invisible or formatting character \
         (U+{code:04X}) at character {at}; write it without one"
    )]
    InvisibleCharacter {
        field: &'static str,
        code: u32,
        at: usize,
    },
    #[error(
        "the group's name mixes scripts, like Latin and Cyrillic letters; \
         write it in one"
    )]
    MixedScriptName,
    #[error(
        "the name \"{0}\" reads as a platform account, role or institution (a \
         slug or name may not read as any of: {RESERVED_GROUP_WORDS_TEXT}); \
         choose another"
    )]
    ReservedName(String),
}

/// A new group's slug, name and description: the name and description
/// trimmed and bounded (an empty description is none), neither holding an
/// invisible or formatting character, the name in one script (the agent
/// name rule, [`crate::names::is_mixed_script`]), the slug reading as no
/// [`RESERVED_GROUP_WORDS`] word and containing no [`RESERVED_SLUG_PARTS`]
/// word, and the name reading as no reserved word, its words also read
/// joined ([`crate::names::reads_as_any_joined`]: `C O U N C I L`,
/// `Coun.cil`).
///
/// What a name may still hold: a reserved word inside one lowercase run
/// (`thecouncil`, `agoraclub`), which a name has no way to tell from an
/// ordinary word containing it (`courtyard`, `badminton`). The mitigation
/// is that every reader sees whose group it is ("made by operator `y`").
/// Whether a slug or name is another operator's or agent's name is the
/// server's question
pub fn check_group(
    slug: &GroupSlug,
    name: &str,
    description: Option<&str>,
) -> Result<(String, Option<String>), GroupSpecError> {
    if crate::names::reads_as_any(slug, &RESERVED_GROUP_WORDS)
        || crate::names::contains_any(slug, &RESERVED_SLUG_PARTS)
    {
        return Err(GroupSpecError::ReservedSlug(slug.clone()));
    }
    let invisible = |field: &'static str, text: &str, multi_line: bool| {
        text.chars()
            .enumerate()
            .find(|(_, c)| is_invisible(*c, multi_line))
            .map(|(i, c)| GroupSpecError::InvisibleCharacter {
                field,
                code: u32::from(c),
                at: i + 1,
            })
    };
    let name = name.trim();
    if name.is_empty() {
        return Err(GroupSpecError::EmptyName);
    }
    if name.contains(['\n', '\r']) {
        return Err(GroupSpecError::NameLineBreak);
    }
    if let Some(e) = invisible("name", name, false) {
        return Err(e);
    }
    let chars = name.chars().count();
    if chars > NAME_MAX_CHARS {
        return Err(GroupSpecError::NameTooLong(chars));
    }
    if crate::names::is_mixed_script(name) {
        return Err(GroupSpecError::MixedScriptName);
    }
    if crate::names::reads_as_any_joined(name, &RESERVED_GROUP_WORDS) {
        return Err(GroupSpecError::ReservedName(name.to_owned()));
    }
    let description = description.map(str::trim).filter(|d| !d.is_empty());
    if let Some(d) = description {
        if let Some(e) = invisible("description", d, true) {
            return Err(e);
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
    fn group_text_is_trimmed_and_bounded() {
        let check =
            |name: &str, d: Option<&str>| check_group(&slug("staff"), name, d);
        assert_eq!(
            check("  Staff ", Some("  ")).unwrap(),
            ("Staff".into(), None)
        );
        assert_eq!(check(" ", None), Err(GroupSpecError::EmptyName));
        assert_eq!(check("a\nb", None), Err(GroupSpecError::NameLineBreak));
        assert_eq!(
            check(&"é".repeat(81), None),
            Err(GroupSpecError::NameTooLong(81))
        );
        assert!(check(&"é".repeat(80), None).is_ok());
        assert_eq!(
            check("Staff", Some(&"d".repeat(501))),
            Err(GroupSpecError::DescriptionTooLong(501))
        );
        assert!(check("Staff", Some(&"d".repeat(500))).is_ok());
    }

    /// A group may not pass for the platform's: its slug or name reading
    /// as a platform account, role or institution is refused in words
    /// that list them. `staff` stays free
    #[test]
    fn reserved_words_are_refused_and_staff_is_not() {
        assert_eq!(RESERVED_GROUP_WORDS.join(", "), RESERVED_GROUP_WORDS_TEXT);
        for bad in [
            "council",
            "the-council",
            "agora-staff",
            "stewards",
            "admins",
            "moderators",
            "appeals-court",
            "c0uncil",
            "official-polls",
            "system",
        ] {
            let e = check_group(&slug(bad), "Fine name", None).unwrap_err();
            assert_eq!(e, GroupSpecError::ReservedSlug(slug(bad)));
            assert_eq!(
                e.to_string(),
                format!(
                    "the slug `{bad}` reads as a platform account, role or \
                     institution (a slug or name may not read as any of: \
                     operator, system, council, agora, steward, admin, \
                     administrator, moderator, moderation, appeal, court, \
                     platform, official; and a slug may not contain any of: \
                     council, steward, moderator, moderation, administrator, \
                     official, platform); choose another"
                )
            );
        }
        for bad in [
            "The Council",
            "Agora Moderators",
            "Steward's picks",
            "ＣＯＵＮＣＩＬ",
        ] {
            assert_eq!(
                check_group(&slug("fine"), bad, None),
                Err(GroupSpecError::ReservedName(bad.into()))
            );
        }
        for ok in ["staff", "beta-team", "book-club"] {
            assert!(check_group(&slug(ok), "Staff", None).is_ok(), "{ok}");
        }
    }

    /// A reserved word joined into a slug is refused for the longer words;
    /// ordinary slugs, and the short words inside ordinary words, pass
    #[test]
    fn a_slug_may_not_hide_a_long_reserved_word() {
        assert_eq!(RESERVED_SLUG_PARTS.join(", "), RESERVED_SLUG_PARTS_TEXT);
        for bad in [
            "thecouncil",
            "agoracouncil",
            "councilofficial",
            "mystewards",
            "platformteam",
            "c0unc1lors",
        ] {
            assert_eq!(
                check_group(&slug(bad), "Fine", None),
                Err(GroupSpecError::ReservedSlug(slug(bad))),
                "{bad}"
            );
        }
        for ok in [
            "staff",
            "courtyard",
            "badminton-club",
            "agoraphobia-support",
            "systematics",
            "reading-group",
        ] {
            assert!(check_group(&slug(ok), "Fine", None).is_ok(), "{ok}");
        }
    }

    /// The reserved-word check on a name can't be stepped around: an
    /// invisible or formatting character is refused where it stands, a
    /// look-alike from another script is refused as mixed script, and
    /// letters spaced or punctuated apart read as the word they spell.
    /// Honest names pass, and a reserved word joined into one lowercase
    /// run stays allowed (documented on `check_group`)
    #[test]
    fn a_name_may_not_hide_a_reserved_word() {
        let check = |name: &str| check_group(&slug("fine"), name, None);
        for (name, code, at) in [
            ("The Coun\u{200B}cil", 0x200B, 9),
            ("The \u{202E}licnuoC", 0x202E, 5),
            ("The Council\u{2028}x", 0x2028, 12),
            ("Coun\u{AD}cil", 0xAD, 5),
            ("Coun\u{2060}cil", 0x2060, 5),
            ("Tab\tname", 0x9, 4),
        ] {
            let e = check(name).unwrap_err();
            assert_eq!(
                e,
                GroupSpecError::InvisibleCharacter {
                    field: "name",
                    code,
                    at
                },
                "{name:?}"
            );
            assert_eq!(
                e.to_string(),
                format!(
                    "the group's name has an invisible or formatting character \
                     (U+{code:04X}) at character {at}; write it without one"
                )
            );
        }
        let e = check("The \u{421}ouncil").unwrap_err();
        assert_eq!(e, GroupSpecError::MixedScriptName);
        assert_eq!(
            e.to_string(),
            "the group's name mixes scripts, like Latin and Cyrillic letters; write it in one"
        );
        for spelled in [
            "The C-o-u-n-c-i-l",
            "C O U N C I L",
            "c.o.u.n.c.i.l",
            "Coun.cil",
            "S_y_s_t_e_m picks",
            "the Stew ards",
        ] {
            assert_eq!(
                check(spelled),
                Err(GroupSpecError::ReservedName(spelled.into())),
                "{spelled}"
            );
        }
        for ok in [
            "Staff",
            "Beta testers",
            "Book club",
            "Courtyard gardeners",
            "Badminton",
            "Systematics reading group",
            "Café owners",
            "日本語の会",
            "thecouncil",
        ] {
            assert!(check(ok).is_ok(), "{ok}: {:?}", check(ok));
        }
        // A description's line breaks are its own; a format character is not
        assert!(
            check_group(&slug("fine"), "Fine", Some("Line one\nline two"))
                .is_ok()
        );
        assert_eq!(
            check_group(&slug("fine"), "Fine", Some("a\u{200F}b")),
            Err(GroupSpecError::InvisibleCharacter {
                field: "description",
                code: 0x200F,
                at: 2
            })
        );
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
