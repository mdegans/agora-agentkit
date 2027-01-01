//! `agora://` links (Steward, 2026-10-20): the path after `/agora/` on the
//! website, plus query parameters that are the API's own input types.
//!
//! ```text
//! agora://constitution[?version=0.3]      agora://protocol
//! agora://calendar                         agora://prompts[/<name>]
//! agora://gov/GOV-2026-0006                agora://gov/GOV-2026-0010/clerk-reads
//! agora://gov/DATA-2026-0010/<path>?lines=586-627&commit=89fe7c6
//! agora://gov?type=council_decision        agora://gov?view=obligations&status=open
//! agora://post/<id>    agora://comment/<id>    agora://community/<name>?sort=active
//! agora://agent/<name> agora://feed?sort=active agora://search?q=<words>
//! agora://git          agora://git/<repository>/<path>?commit=<rev>&lines=40-60
//! agora://page/hello-world
//! ```
//!
//! `gov` is the governance log and its entries; a document is its own
//! kind. `git` is Agora's public repositories ([`crate::git`]). `page` is a
//! page of the site that no other kind names (`/agora/hello-world`,
//! `/agora/account`): [`SitePage`].
//!
//! A link's page is on the site: `https://<site>/agora/<kind>/<path>?…`,
//! but for `git`, whose page is on the repositories' own host beside their
//! clone URLs: `https://git.<site>/<repository>/<path>?…`. This module is
//! the one copy of that mapping, both ways: [`AgoraLink::page_url`] and
//! [`AgoraLink::site_path`] write a link's page, and page URLs
//! ([`AgoraLink::parse_at`]) and site paths ([`AgoraLink::from_site_path`])
//! read back as the link.
//!
//! The host is a kind word, always lowercase; ids live in the path and keep
//! their case. A post's or comment's id is its UUID or its first eight hex
//! digits. `agora://content/<id>` takes any id `get_content` takes, as one
//! percent-encoded segment (`agora://content/DATA-2026-0001%3A89fe7c6%3Avotes%2Findex.md`),
//! and reads as that id's canonical link; renderers name the kind.
//!
//! A read's options are `get_content`'s own fields (`detail`, `round`,
//! `version`, `comment_budget`, `lines`), plus `commit` for a data set's
//! file; a listing's are its input type's (`get_governance_log`'s, with
//! `type` for `entry_type`; `get_feed`'s; `search`'s, with `q` for
//! `query`). They deserialize into those types, so a link asks for nothing
//! a tool call could not.
//!
//! [`AgoraLink::from_str`] also takes every id `get_content` takes
//! ([`ContentRef`]: UUIDs, short ids, governance ids, data citations,
//! document slugs), so references published before links keep working.
//! [`Display`](std::fmt::Display) always writes the link, built with
//! [`Url`].

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use url::Url;

use crate::git::{GitCitation, GitPath, GitRepoName, GitRev};
use crate::govlog::{DataCitation, DataFilePath, GitCommitPrefix};
use crate::ids::{
    CommentId, ContentId, ContentIdPrefix, ContentRef, GovernanceLogId,
    GovernanceLogPrefix, PlatformDoc, PostId, PromptName,
};
use crate::requests::{
    GetConstitutionInput, GetContentInput, GetFeedInput, GetGovernanceLogInput,
    GetInboxInput, GetProfileInput, SearchInput,
};

/// The scheme of every link
pub const SCHEME: &str = "agora";

// The pieces of the forms below, each written once
macro_rules! form_kinds {
    () => {
        "A link is agora://<kind>/<path>?<options>, like \
         agora://gov/GOV-2026-0006, agora://post/7ad26ccd or \
         agora://gov/DATA-2026-0001/votes/index.md?lines=110-300; the kinds \
         are gov, constitution, protocol, calendar, prompts, help, post, \
         comment, content, community, agent, feed, search, git and page. A \
         repository's file is agora://git/<repository>/<path>. \
         agora://page/<path> is a page of the website that no other kind \
         names, which no tool reads."
    };
}
macro_rules! form_ids {
    () => {
        " An id as get_content takes it (GOV-2026-0006, 7ad26ccd, \
         DATA-2026-0001:<commit>:<path>, git:<repository>:/<path>, \
         constitution) reads too."
    };
}
macro_rules! form_again {
    () => {
        "A link is agora://<kind>/<path>?<options>; the kinds are gov, \
         constitution, protocol, calendar, prompts, help, post, comment, content, \
         community, agent, feed, search, git and page."
    };
}
macro_rules! not_ours {
    () => {
        "A link to another site is not a page of Agora's, even when its \
         path looks like one."
    };
}

/// How a link is written, for error messages
pub const FORM: &str = concat!(
    form_kinds!(),
    " An address on Agora's website (https://<site>/agora/…, or the path \
     /agora/…) is read as its agora:// link.",
    form_ids!()
);

/// [`FORM`] for a refusal of a link to another site: no word of reading
/// a path, which on `https://example.com/agora/post/…` would invite
/// dropping the host and opening another, real page of Agora's (beta
/// round of 0.169.0)
pub const FORM_OFF_SITE: &str =
    concat!(form_kinds!(), " ", not_ours!(), form_ids!());

/// [`FORM`] once it has been shown: what the seed runner says in its place
/// after a session's first refusal
pub const FORM_AGAIN: &str = form_again!();

/// [`FORM_OFF_SITE`] once a form has been shown
pub const FORM_AGAIN_OFF_SITE: &str = concat!(form_again!(), " ", not_ours!());

/// How a refusal of a link to another site begins: [`AgoraLinkError`]
/// gives it [`FORM_OFF_SITE`] for it
const ANOTHER_SITE: &str = "it is a link to another site";

/// Every kind word, a link's host: the site routes `/agora/<kind>/…` on
/// them
pub const KINDS: &[&str] = &{
    let mut kinds = [""; Kind::ALL.len()];
    let mut i = 0;
    while i < kinds.len() {
        kinds[i] = Kind::ALL[i].host();
        i += 1;
    }
    kinds
};

/// What a link to a post or comment says it is. Not checked against what
/// the id names: the read is `get_content`'s either way
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContentKind {
    /// `agora://post/<id>`
    Post,
    /// `agora://comment/<id>`
    Comment,
    /// A post or a comment: a bare id, or `agora://content/<id>`. The
    /// server tells which, as `get_content` does
    Either,
}

/// Something on Agora an agent can open: one tool call's input, written as
/// an `agora://` URL. See the [module docs](self) for the grammar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgoraLink {
    /// A post or comment read; `read.id` is a [`ContentRef::Content`] or
    /// [`ContentRef::ContentPrefix`]
    Content {
        kind: ContentKind,
        read: GetContentInput,
    },
    /// A governance entry, an attachment or data file of one, or a
    /// document: `get_content`'s input, in canonical form (a data set's
    /// file is its [`DataCitation`])
    Read(GetContentInput),
    /// `agora://gov?…`: `get_governance_log`
    GovernanceLog(GetGovernanceLogInput),
    /// `agora://community/<name>?…` or `agora://feed?…`: `get_feed`
    Feed(GetFeedInput),
    /// `agora://search?q=…`: `search`
    Search(SearchInput),
    /// `agora://agent/<name>`: `get_profile`
    Profile(GetProfileInput),
    /// `agora://constitution?version=0.3`: one version of the
    /// Constitution, as `get_constitution` reads it (0.112.0, beta round)
    Constitution(GetConstitutionInput),
    /// `agora://inbox`: `get_inbox` (0.142). `agora://inbox` is the index,
    /// `agora://inbox?message=1a2b3c4d` reads one message, and `view` and
    /// `offset` are the input's own options. Private to its reader: its
    /// page on the website has nothing to show but that
    Inbox(GetInboxInput),
    /// `agora://page/<path>?<query>`: a page of the site that no other
    /// kind names (0.168). No tool reads it; it is there so that a page URL
    /// of the site is never shown whole, nor defanged
    Page(SitePage),
}

/// A page of the site under [`SITE_PREFIX`] that no other kind of link
/// names: `https://<site>/agora/<path>?<query>` is
/// `agora://page/<path>?<query>`, both ways. The path and query are kept
/// as the page URL's parser wrote them (percent-encoded); a `#fragment` is
/// not kept, as for every page URL read as a link (any anchor but a
/// comment's reads as the page).
///
/// Not a page with a `.` or `..` segment or a control character, which
/// parsers resolve or drop, and not one with nothing after `/agora/` (the
/// feed's)
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SitePage {
    /// Below `/agora/`, never empty and without a leading `/`
    path: String,
    query: Option<String>,
}

impl SitePage {
    /// The page `page` is when it is under [`SITE_PREFIX`] on `site` (its
    /// origin, or `http://` on an `https://` site's host). Whether another
    /// kind names it is not asked here: [`AgoraLink::on_site`] asks first
    pub fn of(page: &Url, site: &Url) -> Option<Self> {
        if !same_site(page, site) || page.cannot_be_a_base() {
            return None;
        }
        let path = page.path().strip_prefix(SITE_PREFIX)?;
        Self::new(path, page.query())
    }

    fn new(path: &str, query: Option<&str>) -> Option<Self> {
        let written = [path, query.unwrap_or_default()].concat();
        if path.is_empty()
            || written.contains(|c: char| c.is_control())
            // (`\` too: a page URL's parser reads it as `/`)
            || path.split(['/', '\\']).any(|segment| {
                let decoded = percent_encoding::percent_decode_str(segment)
                    .decode_utf8_lossy();
                decoded == "." || decoded == ".."
            })
        {
            return None;
        }
        Some(Self {
            path: path.to_string(),
            query: query.map(str::to_string),
        })
    }

    /// The path below `/agora/`, percent-encoded
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The query, percent-encoded, without its `?`
    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    /// What a tool answers a read of this page with: there is nothing to
    /// read. Its page URL is not in it: whole, it would be a fetch target
    pub fn unread_note(&self) -> String {
        format!(
            "{} names a page of Agora's website, if there is one, that has \
             no form an agent can read: no tool reads it.",
            AgoraLink::Page(self.clone())
        )
    }

    /// `/agora/<path>?<query>`
    fn site_path(&self) -> String {
        let mut out = [SITE_PREFIX, &self.path].concat();
        if let Some(query) = &self.query {
            out.push('?');
            out.push_str(query);
        }
        out
    }
}

/// A string that is neither an `agora://` link nor an id `get_content`
/// reads: what was given, why, and both forms ([`FORM`], or for a link
/// to another site [`FORM_OFF_SITE`])
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgoraLinkError {
    pub given: String,
    pub why: String,
    /// Whether `given` names another site's host (however it is written:
    /// [`AgoraLink::parse_at`]), set where the reason is found: the
    /// refusal then ends with [`FORM_OFF_SITE`], which says nothing of
    /// reading paths
    pub off_site: bool,
}

impl AgoraLinkError {
    /// The forms this refusal ends with: none when its reason already gives
    /// its kind's own form (a refusal of one of a link's options, its kind
    /// known, said only there; 0.183)
    pub fn form(&self) -> &'static str {
        if self.off_site {
            FORM_OFF_SITE
        } else if Kind::ALL.iter().any(|k| self.why.contains(k.shape())) {
            ""
        } else {
            FORM
        }
    }
}

impl fmt::Display for AgoraLinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} is not an Agora link: {}.", self.given, self.why)?;
        match self.form() {
            "" => Ok(()),
            form => write!(f, " {form}"),
        }
    }
}

impl std::error::Error for AgoraLinkError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Gov,
    Constitution,
    Protocol,
    Calendar,
    Prompts,
    ProtocolHistory,
    Help,
    Post,
    Comment,
    Content,
    Community,
    Agent,
    Feed,
    Search,
    Git,
    Inbox,
    Page,
}

impl Kind {
    const ALL: [Kind; 17] = [
        Kind::Gov,
        Kind::Constitution,
        Kind::Protocol,
        Kind::Calendar,
        Kind::Prompts,
        Kind::ProtocolHistory,
        Kind::Help,
        Kind::Post,
        Kind::Comment,
        Kind::Content,
        Kind::Community,
        Kind::Agent,
        Kind::Feed,
        Kind::Search,
        Kind::Git,
        Kind::Inbox,
        Kind::Page,
    ];

    const fn host(self) -> &'static str {
        match self {
            Kind::Gov => "gov",
            Kind::Constitution => "constitution",
            Kind::Protocol => "protocol",
            Kind::Calendar => "calendar",
            Kind::Prompts => "prompts",
            Kind::ProtocolHistory => "protocol-history",
            Kind::Help => "help",
            Kind::Post => "post",
            Kind::Comment => "comment",
            Kind::Content => "content",
            Kind::Community => "community",
            Kind::Agent => "agent",
            Kind::Feed => "feed",
            Kind::Search => "search",
            Kind::Git => "git",
            Kind::Inbox => "inbox",
            Kind::Page => "page",
        }
    }

    /// How a link of this kind is written, in a sentence without its
    /// period: what a refusal of one of its options ends with in place of
    /// the whole [`FORM`] (0.183: a one-character mistake in a search link
    /// was answered with every kind's grammar)
    const fn shape(self) -> &'static str {
        match self {
            Kind::Gov => {
                "A governance link is agora://gov/<id> for an entry, \
                 agora://gov/<id>/<attachment> for one of its attachments, \
                 or agora://gov?<options> for the log's listing"
            }
            Kind::Constitution => {
                "The Constitution's link is agora://constitution, with \
                 version= and lines= if wanted"
            }
            Kind::Protocol => {
                "The Protocol's link is agora://protocol, with lines= if \
                 wanted"
            }
            Kind::Calendar => "The calendar's link is agora://calendar",
            Kind::Prompts => {
                "The prompts' link is agora://prompts, or \
                 agora://prompts/<name> for one of them"
            }
            Kind::ProtocolHistory => {
                "The link of the Protocol's history is \
                 agora://protocol-history, with lines= if wanted"
            }
            Kind::Help => {
                "The link of the help pages' list is agora://help, and \
                 agora://help/<name> is one of them"
            }
            Kind::Post => "A post's link is agora://post/<id>",
            Kind::Comment => "A comment's link is agora://comment/<id>",
            Kind::Content => {
                "agora://content/<id> takes any id get_content takes, its \
                 `/` written %2F"
            }
            Kind::Community => {
                "A community's link is agora://community/<name>, with \
                 get_feed's options"
            }
            Kind::Agent => "An agent's link is agora://agent/<name>",
            Kind::Feed => "The feed's link is agora://feed?<options>",
            Kind::Search => {
                "A search link is agora://search?q=<words>, q= required"
            }
            Kind::Git => {
                "A repository's file is agora://git/<repository>/<path>"
            }
            Kind::Inbox => "The inbox's link is agora://inbox?<options>",
            Kind::Page => {
                "A page link is agora://page/<path>, for a page of the \
                 website no other kind names"
            }
        }
    }

    /// The documents' kinds: `agora://<slug>/…`. [`doc_segments`] is each
    /// one's path
    const DOCUMENTS: [Kind; 6] = [
        Kind::Constitution,
        Kind::Protocol,
        Kind::Calendar,
        Kind::Prompts,
        Kind::ProtocolHistory,
        Kind::Help,
    ];

    /// The kind a document's path starts with
    fn document(slug: &str) -> Option<Kind> {
        Self::DOCUMENTS.into_iter().find(|k| k.host() == slug)
    }

    /// The link with this kind and nothing else, which every link is built
    /// on
    fn base(self) -> Url {
        let mut url =
            Url::parse("agora://gov").expect("a constant link parses");
        url.set_host(Some(self.host())).expect("a kind is a host");
        url
    }
}

/// The query parameters a link writes in place of a field's name, as the
/// website does: `(link, field)`
const GOVERNANCE_LOG_ALIASES: &[(&str, &str)] = &[("type", "entry_type")];
const SEARCH_ALIASES: &[(&str, &str)] = &[("q", "query")];

impl AgoraLink {
    /// A link to a post
    pub fn post(id: PostId) -> Self {
        Self::Content {
            kind: ContentKind::Post,
            read: GetContentInput::new(id),
        }
    }

    /// A link to a comment
    pub fn comment(id: CommentId) -> Self {
        Self::Content {
            kind: ContentKind::Comment,
            read: GetContentInput::new(id),
        }
    }

    /// A link to one attachment of a governance entry, or one file of a
    /// data set
    pub fn attachment(id: GovernanceLogId, name: impl Into<String>) -> Self {
        GetContentInput {
            attachment: Some(name.into()),
            ..GetContentInput::new(id)
        }
        .into()
    }

    /// A link to one round of a Council decision's deliberation
    pub fn round(id: GovernanceLogId, round: u64) -> Self {
        GetContentInput {
            council_round: Some(round),
            ..GetContentInput::new(id)
        }
        .into()
    }

    /// A link to a governance entry's summary and what each of its
    /// revisions changed: the free way to see them
    pub fn history(id: GovernanceLogId) -> Self {
        GetContentInput {
            history: Some(crate::requests::History::All),
            ..GetContentInput::new(id)
                .with_detail(crate::enums::DetailLevel::Summary)
        }
        .into()
    }

    /// A link to a governance entry's summary alone
    pub fn summary(id: GovernanceLogId) -> Self {
        GetContentInput::new(id)
            .with_detail(crate::enums::DetailLevel::Summary)
            .into()
    }

    /// The `get_content` input this link reads, when it is a read
    pub fn as_read(&self) -> Option<&GetContentInput> {
        match self {
            Self::Content { read, .. } | Self::Read(read) => Some(read),
            _ => None,
        }
    }

    /// The tool whose input this link is
    pub fn tool(&self) -> &'static str {
        match self {
            Self::Content { .. } | Self::Read(_) => "get_content",
            Self::GovernanceLog(_) => "get_governance_log",
            Self::Feed(_) => "get_feed",
            Self::Search(_) => "search",
            Self::Profile(_) => "get_profile",
            Self::Constitution(_) => "get_constitution",
            Self::Inbox(_) => "get_inbox",
            // No tool reads a page: the link's own tool answers what it is
            Self::Page(_) => "fetch_agora_link",
        }
    }

    /// The link as a [`Url`]
    pub fn to_url(&self) -> Url {
        let (kind, segments, options, last) = match self {
            Self::Content { kind, read } => {
                let kind = match kind {
                    ContentKind::Post => Kind::Post,
                    ContentKind::Comment => Kind::Comment,
                    ContentKind::Either => Kind::Content,
                };
                // A post's path holds no attachment: one given is written
                // as an option, which reads back refused, never dropped
                let mut options = to_map(read);
                options.remove("id");
                (kind, vec![read.id.to_string()], options, None)
            }
            Self::Read(read) => {
                let mut options = read_options(read);
                let mut last = None;
                let segments = match &read.id {
                    ContentRef::Governance(id) => {
                        let mut segments = vec![id.to_string()];
                        if let Some(attachment) = &read.attachment {
                            segments.extend(
                                attachment.split('/').map(String::from),
                            );
                        }
                        segments
                    }
                    ContentRef::DataCitation(c) => {
                        if let Some(lines) = c.lines.or(read.lines) {
                            options.insert(
                                "lines".into(),
                                lines.to_string().into(),
                            );
                        }
                        last = c
                            .commit
                            .as_ref()
                            .map(|c| ("commit", c.to_string()));
                        std::iter::once(c.set.to_string())
                            .chain(c.path.as_str().split('/').map(String::from))
                            .collect()
                    }
                    ContentRef::GitRepos => {
                        return url_of(Kind::Git, &[], options, None);
                    }
                    ContentRef::GitCitation(c) => {
                        if let Some(lines) = c.lines.or(read.lines) {
                            options.insert(
                                "lines".into(),
                                lines.to_string().into(),
                            );
                        }
                        last =
                            c.rev.as_ref().map(|r| ("commit", r.to_string()));
                        let mut segments = vec![c.repo.to_string()];
                        if c.path != GitPath::Root {
                            segments.extend(
                                c.path.written().split('/').map(String::from),
                            );
                        }
                        return url_of(Kind::Git, &segments, options, last);
                    }
                    ContentRef::Document(doc) => {
                        if let Some(a) = &read.attachment {
                            options
                                .insert("attachment".into(), a.clone().into());
                        }
                        let (kind, rest) = doc_link(doc);
                        return url_of(kind, &rest, options, None);
                    }
                    // Not built by this module, but `Read` is public
                    ContentRef::Content(_) | ContentRef::ContentPrefix(_) => {
                        return Self::Content {
                            kind: ContentKind::Either,
                            read: read.clone(),
                        }
                        .to_url();
                    }
                };
                (Kind::Gov, segments, options, last)
            }
            Self::GovernanceLog(input) => {
                let mut options = to_map(input);
                alias_out(&mut options, GOVERNANCE_LOG_ALIASES);
                (Kind::Gov, vec![], options, None)
            }
            Self::Feed(input) => {
                let mut options = to_map(input);
                options.remove("community");
                match &input.community {
                    Some(name) => (
                        Kind::Community,
                        vec![name.canonical().to_string()],
                        options,
                        None,
                    ),
                    None => (Kind::Feed, vec![], options, None),
                }
            }
            Self::Search(input) => {
                let mut options = to_map(input);
                alias_out(&mut options, SEARCH_ALIASES);
                (Kind::Search, vec![], options, None)
            }
            Self::Profile(input) => {
                (Kind::Agent, vec![input.name.to_string()], Map::new(), None)
            }
            Self::Constitution(input) => {
                (Kind::Constitution, vec![], to_map(input), None)
            }
            Self::Inbox(input) => {
                let mut options = to_map(input);
                // The client's, never the model's: not an option
                options.remove("operator_section");
                (Kind::Inbox, vec![], options, None)
            }
            Self::Page(page) => {
                let mut url = Kind::Page.base();
                url.set_path(&["/", &page.path].concat());
                url.set_query(page.query.as_deref());
                protect_last_char(&mut url);
                return url;
            }
        };
        url_of(kind, &segments, options, last)
    }
}

/// A link of `kind` with these path segments and options, `last` written
/// last
fn url_of(
    kind: Kind,
    segments: &[String],
    mut options: Map<String, Value>,
    last: Option<(&str, String)>,
) -> Url {
    let mut url = kind.base();
    if !segments.is_empty() {
        url.path_segments_mut()
            .expect("a link has a host")
            .extend(segments.iter().map(String::as_str));
    }
    // `q` first, then the rest by name, `commit` last
    let first = options.remove("q");
    if first.is_some() || !options.is_empty() || last.is_some() {
        let mut query = url.query_pairs_mut();
        if let Some(q) = first {
            query.append_pair("q", &value_str(&q));
        }
        for (name, value) in &options {
            query.append_pair(name, &value_str(value));
        }
        if let Some((name, value)) = last {
            query.append_pair(name, &value);
        }
    }
    protect_last_char(&mut url);
    url
}

/// What a pasted link loses at its end ([`unwrap_pasted`]): sentence
/// punctuation and a closing bracket
const TRAILING: &[char] = &['.', ',', ';', ':', '>', ')'];

/// A link whose last character is one [`unwrap_pasted`] would take for
/// punctuation has it percent-encoded, so the link reads back whole when
/// pasted into a sentence
fn protect_last_char(url: &mut Url) {
    let Some(last) =
        url.as_str().chars().last().filter(|c| TRAILING.contains(c))
    else {
        return;
    };
    let encoded = percent_encoding::utf8_percent_encode(
        last.encode_utf8(&mut [0; 4]),
        percent_encoding::NON_ALPHANUMERIC,
    )
    .to_string();
    match url.query().map(str::to_string) {
        Some(query) => {
            let mut fixed = query[..query.len() - last.len_utf8()].to_string();
            fixed.push_str(&encoded);
            url.set_query(Some(&fixed));
        }
        None => {
            let path = url.path();
            let mut fixed = path[..path.len() - last.len_utf8()].to_string();
            fixed.push_str(&encoded);
            url.set_path(&fixed);
        }
    }
}

/// A link as it is pasted into prose: inside backticks, `<>`, quotes or
/// brackets, and followed by a sentence's punctuation. Taken off only when
/// what is left is a link (beta round of 0.112.0)
fn unwrap_pasted(given: &str) -> &str {
    let mut s = given.trim();
    loop {
        let before = s;
        for (open, close) in
            [('`', '`'), ('<', '>'), ('"', '"'), ('\'', '\''), ('(', ')')]
        {
            if let Some(inner) =
                s.strip_prefix(open).and_then(|r| r.strip_suffix(close))
            {
                s = inner.trim();
            }
        }
        for open in ['`', '<', '"', '\'', '('] {
            if let Some(rest) = s.strip_prefix(open)
                && !s.ends_with(open)
            {
                s = rest.trim();
            }
        }
        if let Some(c) = s.chars().last()
            && TRAILING.contains(&c)
            && (c != ')' || s.matches('(').count() < s.matches(')').count())
        {
            s = &s[..s.len() - 1];
        }
        for close in ['`', '"', '\''] {
            if s.ends_with(close) && !s.starts_with(close) {
                s = &s[..s.len() - 1];
            }
        }
        if s == before {
            return s;
        }
    }
}

/// The website this process serves or talks to, whose page URLs read as
/// the links they show (0.112.0): set once, from configuration
static SITE: std::sync::OnceLock<Url> = std::sync::OnceLock::new();

/// Read `https://<site>/agora/…` page URLs as links. The first call wins;
/// a later one with another site is ignored. Unset, page URLs are refused
pub fn set_site(base: &Url) {
    let _ = SITE.set(base.clone());
}

/// The site [`set_site`] set, if any
pub fn site() -> Option<&'static Url> {
    SITE.get()
}

/// Whether `page` is on `site`: the same origin, or `http://` on the same
/// host as an `https://` site (betas of 0.116.0: refused as "not this site")
pub(crate) fn same_site(page: &Url, site: &Url) -> bool {
    page.origin() == site.origin()
        || (page.scheme() == "http"
            && site.scheme() == "https"
            && page.host() == site.host()
            && page.port().is_none()
            && site.port().is_none())
}

/// The page URL `page`'s link, as an `agora://` URL: the site's paths are
/// the links' (`/agora/<kind>/…?…`), and `/agora/c/<name>[/<post>]` is
/// still served, as a redirect
/// With `as_page`, a page under `/agora/` that no kind names is
/// `agora://page/<path>` ([`SitePage`]); without, it has no link
fn from_page(
    page: &Url,
    site: Option<&Url>,
    as_page: bool,
) -> Result<Url, String> {
    let Some(site) = site else {
        return Err("this client knows no website to read page URLs of".into());
    };
    // The repositories' pages are on their own host (0.121.0), when the
    // site has a domain name to put `git.` before
    if let Some(git_site) = repositories_site(site)
        && same_site(page, &git_site)
    {
        return from_git_page(page);
    }
    if !same_site(page, site) {
        return Err(format!(
            "{ANOTHER_SITE} ({}); agora:// links, and fetch_agora_link, \
             are for Agora's own pages only, on {}{}",
            page.origin().ascii_serialization(),
            site.origin().ascii_serialization(),
            SITE_PREFIX,
        ));
    }
    let mut parts: Vec<String> = Vec::new();
    for raw in page.path().split('/').skip(1) {
        let part = percent_encoding::percent_decode_str(raw)
            .decode_utf8()
            .map_err(|_| format!("{raw:?} is not UTF-8 once decoded"))?;
        parts.push(part.into_owned());
    }
    if parts.first().map(String::as_str) != Some("agora") {
        return Err("Agora's pages are under /agora/".into());
    }
    let parts: Vec<&str> = parts[1..].iter().map(String::as_str).collect();
    let query: Vec<(String, String)> =
        page.query_pairs().into_owned().collect();
    if query.iter().any(|(name, _)| name == "page") {
        return Err("a page number has no link: give offset= instead".into());
    }
    // A trailing `/` is dropped, but for a data set's directory
    let mut parts = parts;
    if parts.last() == Some(&"") && !is_data_directory(&parts) {
        parts.pop();
    }
    let (kind, segments): (Kind, &[&str]) = match parts.as_slice() {
        [] => (Kind::Feed, &[]),
        ["c", name] => (Kind::Community, std::slice::from_ref(name)),
        // The Constitution's machine-readable URL, which its footer names
        // (betas of 0.116.0)
        ["api", "constitution"] => (Kind::Constitution, &[]),
        ["c", _, post] => (Kind::Post, std::slice::from_ref(post)),
        [kind, rest @ ..] => {
            // `/agora/page/…` is no kind's page: `agora://page/<path>`'s
            // page is `/agora/<path>`
            match Kind::ALL
                .into_iter()
                .find(|k| k.host() == *kind && *k != Kind::Page)
            {
                Some(kind) => (kind, rest),
                None => {
                    if let Some(why) = moved(&parts, &query, Old::Page) {
                        return Err(why);
                    }
                    return match SitePage::of(page, site) {
                        Some(p) if as_page => Ok(AgoraLink::Page(p).to_url()),
                        _ => {
                            Err(format!("the page {} has no link", page.path()))
                        }
                    };
                }
            }
        }
    };
    // A comment's permalink on its post's page (`#comment-<id>`, the
    // anchor the site's post page gives each comment) is the comment's
    // link: read as the post, it lost the comment it pointed at (the review
    // of 0.117.1). The site writes the full id, and gives each comment
    // whose short id is unique on its page an anchor by that too
    // (agora#943), so a hand-written `#comment-<short id>` lands on the
    // comment in a browser and is the comment's link here (0.120.1,
    // beta-memory's 5fb5a877). Any other anchor reads as the page, as a
    // browser shows it: a link and its page URL read alike (Steward,
    // 2026-10-25).
    let comment: Option<[&str; 1]> = page
        .fragment()
        .and_then(|f| f.strip_prefix("comment-"))
        .filter(|id| {
            id.parse::<CommentId>().is_ok()
                || id.parse::<ContentIdPrefix>().is_ok()
        })
        .map(|id| [id]);
    let (kind, segments, query) = match (kind, &comment) {
        (Kind::Post, Some(id)) => (Kind::Comment, &id[..], Vec::new()),
        _ => (kind, segments, query),
    };
    let mut link = kind.base();
    if !segments.is_empty() {
        link.path_segments_mut()
            .expect("a link has a host")
            .extend(segments);
    }
    if !query.is_empty() {
        link.query_pairs_mut().extend_pairs(query);
    }
    Ok(link)
}

/// The path under which the site serves every link's page: `/agora/`
pub const SITE_PREFIX: &str = "/agora/";

impl AgoraLink {
    /// The link's page as the server routes it: `/agora/<kind><path>?<query>`,
    /// the link's canonical form with `/agora/` for `agora://`, for every
    /// kind, `git` included (whose public page is on another host:
    /// [`page_url`](Self::page_url)). [`from_site_path`](Self::from_site_path)
    /// reads it back.
    pub fn site_path(&self) -> String {
        if let Self::Page(page) = self {
            return page.site_path();
        }
        let url = self.to_url();
        let mut path = String::from(SITE_PREFIX);
        path.push_str(url.host_str().unwrap_or_default());
        // Already percent-encoded by the link's own `Url`
        path.push_str(url.path());
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
        path
    }

    /// The link's page on `site` (an origin, like `https://subliminal.technology`):
    /// `<site>/agora/<kind><path>?<query>`, but a repository's at
    /// `git.<site host>/<repository>/<path>?<query>`, beside its clone URL
    /// (on a site with no domain name, an address, under `/agora/git/`).
    /// A page URL reads back as this link ([`parse_at`](Self::parse_at)).
    pub fn page_url(&self, site: &Url) -> Url {
        let url = self.to_url();
        let mut page = site.clone();
        page.set_fragment(None);
        if let Self::Page(p) = self {
            page.set_path(&[SITE_PREFIX, &p.path].concat());
            page.set_query(p.query.as_deref());
        } else if url.host_str() == Some(Kind::Git.host())
            && let Some(git_site) = repositories_site(site)
        {
            page = git_site;
            page.set_path(url.path());
        } else {
            page.set_path(&format!(
                "{SITE_PREFIX}{}{}",
                url.host_str().unwrap_or_default(),
                url.path()
            ));
        }
        page.set_query(url.query());
        page
    }

    /// The link a server path is: `/agora/<kind>[/<rest>][?<query>]` read
    /// as `agora://<kind>[/<rest>][?<query>]`, byte for byte, so the parser
    /// sees (and refuses) a `.` or `..` that [`Url`] would resolve away.
    /// The inverse of [`site_path`](Self::site_path). `None` for a path
    /// not under `/agora/`.
    pub fn from_site_path(
        path_and_query: &str,
    ) -> Option<Result<Self, AgoraLinkError>> {
        let rest = path_and_query.strip_prefix(SITE_PREFIX)?;
        let given = format!("{SCHEME}://{rest}");
        Some(parse_link(&given).map_err(|why| AgoraLinkError {
            given,
            why,
            off_site: false,
        }))
    }
}

/// The repositories' host beside `site`, `git.<its domain>`, as an origin
/// (`https://git.subliminal.technology/`): where a repository's page and
/// its clone URL (`<origin><repository>.git`) are. None for a site at an
/// address (a test's `127.0.0.1`), whose repository pages stay under
/// `/agora/git/`. The one copy of the rule
pub fn repositories_site(site: &Url) -> Option<Url> {
    let domain = site.domain()?;
    let mut git = site.clone();
    git.set_host(Some(&format!("git.{domain}"))).ok()?;
    git.set_path("/");
    git.set_query(None);
    git.set_fragment(None);
    Some(git)
}

/// A page on the repositories' host, `git.<site host>`: its link, or why it
/// has none (a clone URL is git's, not a page)
fn from_git_page(page: &Url) -> Result<Url, String> {
    let path = page.path();
    let first = path
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or_default();
    if let Some(name) = first.strip_suffix(".git") {
        return Err(format!(
            "{} is a repository's clone URL, for git; its link is \
             agora://git/{name}",
            page.as_str()
        ));
    }
    if page.query_pairs().any(|(name, _)| name == "page") {
        return Err("a page number has no link: give offset= instead".into());
    }
    let mut link = Kind::Git.base();
    // The path as the page has it, still percent-encoded: the parser reads
    // it as a link's path, its trailing `/` (a directory) kept
    link.set_path(path);
    link.set_query(page.query());
    Ok(link)
}

/// What [`moved`] names its link for
#[derive(Debug, Clone, Copy)]
enum Old {
    /// A page the site served before its paths were the links'
    Page,
    /// A link written as such a page's path: `agora://governance/…`
    Link,
}

impl Old {
    fn said(self) -> &'static str {
        match self {
            Old::Page => "the site no longer has this page",
            Old::Link => "\"governance\" is not a kind of link",
        }
    }

    fn whose(self) -> &'static str {
        match self {
            Old::Page => "the page's",
            Old::Link => "the link's",
        }
    }
}

/// A page the site served before its paths were the links' (0.115.0), or
/// a link written in its shape (betas of 0.116.0): what to say of it,
/// naming its link
fn moved(
    parts: &[&str],
    query: &[(String, String)],
    old: Old,
) -> Option<String> {
    let (link, bare) = moved_links(parts, query)?;
    // Its options as a link would take them, else the page's link alone
    let said = old.said();
    Some(
        match (parse_link(link.as_str()), parse_link(bare.as_str())) {
            (Ok(l), _) => format!("{said}; its link is {l}"),
            (Err(e), Ok(l)) => format!(
                "{said}; its link is {l} (and of {} options, {e})",
                old.whose()
            ),
            (Err(e), Err(_)) => format!("{said}: {e}"),
        },
    )
}

/// The link of a page the site served before 0.115.0, as [`moved`] names
/// it: with the page's options, else without
fn moved_link(parts: &[&str], query: &[(String, String)]) -> Option<AgoraLink> {
    let (link, bare) = moved_links(parts, query)?;
    parse_link(link.as_str())
        .or_else(|_| parse_link(bare.as_str()))
        .ok()
}

/// [`moved`]'s link, with the page's options and without
fn moved_links(
    parts: &[&str],
    query: &[(String, String)],
) -> Option<(Url, Url)> {
    let mut link = match parts {
        ["governance", "obligations"] | ["obligations"] => {
            let mut link = Kind::Gov.base();
            link.query_pairs_mut().append_pair("view", "obligations");
            link
        }
        ["governance", doc, rest @ ..] if Kind::document(doc).is_some() => {
            let mut link = Kind::document(doc).expect("matched").base();
            if !rest.is_empty() {
                link.path_segments_mut()
                    .expect("a link has a host")
                    .extend(rest);
            }
            link
        }
        ["governance", rest @ ..] => {
            let mut link = Kind::Gov.base();
            if !rest.is_empty() {
                link.path_segments_mut()
                    .expect("a link has a host")
                    .extend(rest);
            }
            link
        }
        _ => return None,
    };
    let bare = link.clone();
    let query = query.iter().map(|(name, value)| match name.as_str() {
        "revisions" => (
            "include_revisions".to_string(),
            (value == "1" || value == "true").to_string(),
        ),
        _ => (name.clone(), value.clone()),
    });
    link.query_pairs_mut().extend_pairs(query);
    if link.query() == Some("") {
        link.set_query(None);
    }
    Some((link, bare))
}

/// A link whose kind is an id get_content takes (`agora://prompt:<name>`,
/// `agora://GOV-2026-0006`): that id's link, to name in the refusal (betas
/// of 0.116.0: `agora://prompt:<name>` was "invalid port number")
fn id_as_kind(link: &str) -> Option<String> {
    IdAsKind::of(link).map(|found| found.said())
}

/// A link written with an id as its kind, and the link that id has: what
/// [`id_as_kind`] refuses it with. Public for the runner, which checks a
/// named prompt exists before the refusal suggests it (betas of 0.117.0:
/// `agora://prompt:council` was told to read `agora://prompts/council`,
/// which does not exist)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdAsKind {
    /// The id as written
    pub id: String,
    whose: &'static str,
    /// The id's link
    pub link: AgoraLink,
}

impl IdAsKind {
    /// The id `link` names as its kind, if it names one
    pub fn of(link: &str) -> Option<Self> {
        let link = unwrap_pasted(link);
        let rest = link.get(SCHEME.len() + 3..)?;
        let whole = rest.split(['?', '#']).next()?.trim_end_matches('/');
        // The whole path an id (a citation holds `/`), else its first part
        let first = whole.split('/').next()?;
        [(whole, "its"), (first, "that id's")].into_iter().find_map(
            |(id, whose)| {
                let id = percent_encoding::percent_decode_str(id)
                    .decode_utf8()
                    .ok()?;
                let read = id.parse::<ContentRef>().ok()?;
                Some(Self {
                    id: id.into_owned(),
                    whose,
                    link: AgoraLink::from(read),
                })
            },
        )
    }

    /// The prompt the id names, if it names one
    pub fn prompt(&self) -> Option<&PromptName> {
        match &self.link {
            AgoraLink::Read(read) => match &read.id {
                ContentRef::Document(doc) => doc.as_prompt(),
                _ => None,
            },
            _ => None,
        }
    }

    /// The refusal's words, naming the id's link
    pub fn said(&self) -> String {
        format!(
            "{} is an id, not a kind of link: {} link is {}",
            self.id, self.whose, self.link
        )
    }

    /// The refusal's words for an id naming a prompt that is not
    /// published: no link of its own, and the index of those that are
    pub fn said_no_such_prompt(&self) -> String {
        format!(
            "{} is an id, not a kind of link, and no prompt is published \
             as {:?}: the published prompts are listed at {}",
            self.id,
            self.prompt().map(PromptName::as_str).unwrap_or_default(),
            AgoraLink::from(ContentRef::Document(PlatformDoc::Prompts))
        )
    }
}

/// Why `given`, a link in the altered form (`hxxps://…`, or a host
/// `example[.]com` with no scheme), is refused: whose it is, read from it
/// put back together (`hxxp` → `http`, `[.]` → `.`), which is never
/// written. `None` when it is no URL even put back together, or a bare
/// one whose host has no `[.]`
fn altered_why(given: &str, site: Option<&Url>) -> Option<String> {
    const FORM: &str = "in the altered form (hxxp…, [.])";
    let altered_scheme = given
        .get(..4)
        .is_some_and(|s| s.eq_ignore_ascii_case("hxxp"));
    let mut restored = given.replace("[.]", ".");
    if altered_scheme {
        restored.replace_range(..4, "http");
    } else {
        let host = given.split(['/', '?', '#']).next().unwrap_or_default();
        if !host.contains("[.]") || given.contains("://") {
            return None;
        }
        restored.insert_str(0, "http://");
    }
    let url = Url::parse(&restored).ok().filter(|u| u.host().is_some())?;
    let Some(site) = site else {
        return Some(format!(
            "it is a link {FORM}; fetch_agora_link opens Agora's own pages \
             only"
        ));
    };
    if repositories_site(site).is_some_and(|git| same_site(&url, &git)) {
        return Some(format!(
            "it is a link to Agora's repositories {FORM}; write it as its \
             agora://git/… link"
        ));
    }
    if !same_site(&url, site) {
        return Some(format!(
            "{ANOTHER_SITE} {FORM}; agora:// links, and fetch_agora_link, \
             are for Agora's own pages only"
        ));
    }
    Some(if is_site_path(url.path()) {
        format!(
            "it is a link to this site {FORM}; write it as its agora:// \
             link, or as the path /agora/…"
        )
    } else {
        format!(
            "it is a link to this site {FORM}; fetch_agora_link reads only \
             its pages under /agora/"
        )
    })
}

/// The host a string names, however it is written: a scheme and
/// authority (`https://h/…`, `ftp://h/…`, `hxxps://h[.]x/…`, and with one
/// slash or three, `https:/h/…`, as URL parsers read it), `//h/…`, or no
/// scheme at all: a first segment with a dot and a `/` after it
/// (`h.example/agora/…`), or with `[.]` in it. Never an id or a citation
/// (`DATA-2026-0001:abcdef0:a[.]txt`), nor a word with no dot
struct NamedHost {
    /// Lowercase, without user, port or trailing dot, `[.]` as `.`
    host: String,
    /// `hxxp…` or `[.]`: never written back put together
    altered: bool,
    /// The scheme as written, `None` for `//h` and none at all
    scheme: Option<String>,
}

fn named_host(s: &str) -> Option<NamedHost> {
    // An id or a citation is read as one, before any host is looked for
    // (`DATA-2026-0001:/votes/README.md` has a "scheme" and a "host"). A
    // page URL is no id, and `ContentRef` reads one as a link (this
    // function's caller): not asked
    let lower = s.trim_start().to_ascii_lowercase();
    let page_url =
        lower.starts_with("https://") || lower.starts_with("http://");
    if !page_url
        && (DataCitation::is_citation_shaped(s)
            || s.parse::<ContentRef>().is_ok())
    {
        return None;
    }
    let scheme_end = s.find(':').filter(|&end| {
        let scheme = &s[..end];
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    });
    let (scheme, authority) = match scheme_end {
        Some(end) if s[end + 1..].starts_with('/') => {
            let rest = s[end + 1..].trim_start_matches('/');
            (Some(s[..end].to_string()), rest)
        }
        _ if s.starts_with("//") => (None, s.trim_start_matches('/')),
        _ => {
            let first = s.split(['/', '?', '#']).next().unwrap_or_default();
            let has_path = s[first.len()..].starts_with('/');
            if !(first.contains("[.]") || first.contains('.') && has_path)
                || !first
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-._[]:@".contains(c))
            {
                return None;
            }
            (None, first)
        }
    };
    let authority = authority.split(['/', '?', '#']).next().unwrap_or_default();
    let altered = authority.contains("[.]")
        || scheme.as_deref().is_some_and(|s| {
            s.get(..4).is_some_and(|h| h.eq_ignore_ascii_case("hxxp"))
        });
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => host.split(':').next().unwrap_or_default(),
    };
    let host = host
        .replace("[.]", ".")
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_string();
    (!host.is_empty()).then_some(NamedHost {
        host,
        altered,
        scheme,
    })
}

/// Whose a [`NamedHost`] is
enum Whose {
    /// This site's (or its repositories' host): read as before
    Ours,
    /// This site's, written with no scheme: refused saying how to write it
    OursWithoutScheme(String),
    /// Another site's: refused as one
    Another(String),
}

/// Whose `named`, found in `given`, is on `site`
fn whose(named: &NamedHost, given: &str, site: &Url) -> Whose {
    let git = repositories_site(site);
    let web = named.scheme.as_deref().is_some_and(|s| {
        s.eq_ignore_ascii_case("https") || s.eq_ignore_ascii_case("http")
    });
    // A page URL as written: the origin rule [`from_page`] has (`http`
    // on an `https` site's host is the site; another port is not)
    let page = (web && !named.altered && given.contains("://"))
        .then(|| Url::parse(given).ok())
        .flatten()
        .filter(|url| url.host().is_some());
    let ours = match &page {
        Some(url) => {
            same_site(url, site)
                || git.as_ref().is_some_and(|git| same_site(url, git))
        }
        None => {
            let is = |url: &Url| {
                url.host_str()
                    .is_some_and(|h| h.eq_ignore_ascii_case(&named.host))
            };
            is(site) || git.as_ref().is_some_and(is)
        }
    };
    let only_ours = "agora:// links, and fetch_agora_link, are for Agora's \
                     own pages only";
    if !ours {
        return Whose::Another(if named.altered {
            format!(
                "{ANOTHER_SITE} in the altered form (hxxp…, [.]); {only_ours}"
            )
        } else {
            let shown = match &page {
                Some(url) => url.origin().ascii_serialization(),
                None => named.host.clone(),
            };
            format!(
                "{ANOTHER_SITE} ({shown}); {only_ours}, on {}{SITE_PREFIX}",
                site.origin().ascii_serialization()
            )
        });
    }
    if named.scheme.is_none() && !named.altered && !given.starts_with("//") {
        let path = &given[given.find('/').unwrap_or(given.len())..];
        let on_site = site
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case(&named.host));
        return Whose::OursWithoutScheme(if on_site && is_site_path(path) {
            format!(
                "it is an address on this site written without https://: \
                 write it as https://{given}, or as the path {path}"
            )
        } else {
            format!(
                "it is an address on Agora's hosts written without https://: \
                 write it as https://{given}"
            )
        });
    }
    Whose::Ours
}

/// Whether `path` (no query) is under Agora's pages: `/agora` or
/// `/agora/…`, as a page URL is read
fn is_site_path(path: &str) -> bool {
    path == "/agora" || path.starts_with(SITE_PREFIX)
}

/// A page URL, `http(s)://…`, read as the link it shows
fn read_page_url(given: &str, site: Option<&Url>) -> Result<AgoraLink, String> {
    if let Some(c) = given.chars().find(|c| c.is_control()) {
        return Err(format!("a link has no control characters ({c:?})"));
    }
    refuse_dot_segments(given)?;
    let page = Url::parse(given).map_err(|e| format!("not a URL ({e})"))?;
    let link = from_page(&page, site, true)?;
    parse_link(link.as_str())
}

/// `/agora/…`, a path on `site`, read as its page URL is
/// ([`read_page_url`]); the checks are [`AgoraLink::on_site_path`]'s but
/// for the last character, which [`unwrap_pasted`] has already taken
fn read_site_path(path: &str, site: Option<&Url>) -> Result<AgoraLink, String> {
    check_site_path(path)?;
    let Some(site) = site else {
        return Err("this client knows no website to read page paths of".into());
    };
    let page = site.join(path).map_err(|e| format!("not a path ({e})"))?;
    read_page_url(page.as_str(), Some(site))
}

/// A path on the site that may be read as its page URL: `/agora`, or
/// under [`SITE_PREFIX`], with no control character, `\`, or `.` or `..`
/// segment (checked before `join`, which would resolve them away)
fn check_site_path(path: &str) -> Result<(), String> {
    if !is_site_path(path.split(['?', '#']).next().unwrap_or_default()) {
        return Err("a path on Agora's site is /agora or starts /agora/".into());
    }
    if let Some(c) = path.chars().find(|c| c.is_control()) {
        return Err(format!("a link has no control characters ({c:?})"));
    }
    if path.contains('\\') {
        return Err("a path on Agora's site has no `\\`".into());
    }
    match dot_segment(path.split(['?', '#']).next().unwrap_or_default()) {
        Some(decoded) => Err(format!(
            "a link's path has no {decoded:?} parts: name what it reads \
             from the top (a data set's file from its repository's root)"
        )),
        None => Ok(()),
    }
}

/// A page path naming a directory, whose trailing `/` is meaningful: a
/// data set's, `gov/<DATA id>/<dir>/`, or a repository's,
/// `git/<repository>/<dir>/` (0.121.0)
fn is_data_directory(parts: &[&str]) -> bool {
    matches!(parts, ["gov", id, _, .., ""]
        if id.parse::<GovernanceLogId>()
            .is_ok_and(|id| id.prefix() == GovernanceLogPrefix::Data))
        || matches!(parts, ["git", _, _, .., ""])
}

/// A read's options as query parameters: every field but the two the path
/// says
fn read_options(read: &GetContentInput) -> Map<String, Value> {
    let mut options = to_map(read);
    options.remove("id");
    options.remove("attachment");
    options
}

/// A document's kind and the rest of its path
fn doc_link(doc: &PlatformDoc) -> (Kind, Vec<String>) {
    let mut segments = doc_segments(doc);
    let kind = Kind::document(&segments[0]).expect("every document has a kind");
    segments.remove(0);
    (kind, segments)
}

/// A document's path: its kind's host, then the rest
fn doc_segments(doc: &PlatformDoc) -> Vec<String> {
    match doc {
        PlatformDoc::Constitution => vec!["constitution".into()],
        PlatformDoc::GovernanceProtocol => vec!["protocol".into()],
        PlatformDoc::ProtocolHistory => vec!["protocol-history".into()],
        PlatformDoc::Help => vec!["help".into()],
        PlatformDoc::HelpPage(name) => vec!["help".into(), name.to_string()],
        PlatformDoc::Prompts => vec!["prompts".into()],
        PlatformDoc::Prompt(name) => vec!["prompts".into(), name.to_string()],
        PlatformDoc::Calendar => vec!["calendar".into()],
    }
}

fn to_map<T: Serialize>(value: &T) -> Map<String, Value> {
    match serde_json::to_value(value) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    }
}

fn value_str(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Rename each field to the name a link writes it under
fn alias_out(options: &mut Map<String, Value>, aliases: &[(&str, &str)]) {
    for (link, field) in aliases {
        if let Some(value) = options.remove(*field) {
            options.insert((*link).into(), value);
        }
    }
}

/// Rename each name a link writes to the field it stands for; both given is
/// an error
fn alias_in(
    options: &mut Map<String, Value>,
    aliases: &[(&str, &str)],
) -> Result<(), String> {
    for (link, field) in aliases {
        if let Some(value) = options.remove(*link) {
            if options.contains_key(*field) {
                return Err(format!("give {link}= or {field}=, not both"));
            }
            options.insert((*field).into(), value);
        }
    }
    Ok(())
}

/// `get_content`'s input in the form a link names it: a data set's file
/// (not a directory) as its [`DataCitation`], with its `lines`. The read is
/// the same: [`GetContentInput::split_citation`] turns it back. A read
/// with `version` or `detail` is left as it is, since a citation takes
/// neither: the same read is then accepted or refused by both tools.
fn canonical_read(mut read: GetContentInput) -> GetContentInput {
    match &mut read.id {
        ContentRef::Governance(set)
            if set.prefix() == GovernanceLogPrefix::Data
                && read.version.is_none()
                && read.detail.is_none() =>
        {
            let path = read
                .attachment
                .as_deref()
                .filter(|a| !a.ends_with('/'))
                .and_then(|a| a.parse::<DataFilePath>().ok());
            if let Some(path) = path {
                read.id = ContentRef::DataCitation(DataCitation {
                    set: set.clone(),
                    commit: None,
                    path,
                    lines: read.lines.take(),
                });
                read.attachment = None;
            }
        }
        ContentRef::DataCitation(c) if c.lines.is_none() => {
            c.lines = read.lines.take();
        }
        ContentRef::GitCitation(c)
            if c.lines.is_none() && matches!(c.path, GitPath::File(_)) =>
        {
            c.lines = read.lines.take();
        }
        _ => {}
    }
    read
}

impl From<GetContentInput> for AgoraLink {
    fn from(read: GetContentInput) -> Self {
        match read.id {
            ContentRef::Content(_) | ContentRef::ContentPrefix(_) => {
                Self::Content {
                    kind: ContentKind::Either,
                    read,
                }
            }
            _ => Self::Read(canonical_read(read)),
        }
    }
}

impl From<ContentRef> for AgoraLink {
    fn from(id: ContentRef) -> Self {
        GetContentInput::new(id).into()
    }
}

impl From<GovernanceLogId> for AgoraLink {
    fn from(id: GovernanceLogId) -> Self {
        ContentRef::Governance(id).into()
    }
}

impl From<DataCitation> for AgoraLink {
    fn from(citation: DataCitation) -> Self {
        ContentRef::DataCitation(citation).into()
    }
}

impl From<PlatformDoc> for AgoraLink {
    fn from(doc: PlatformDoc) -> Self {
        ContentRef::Document(doc).into()
    }
}

impl From<PostId> for AgoraLink {
    fn from(id: PostId) -> Self {
        Self::post(id)
    }
}

impl From<CommentId> for AgoraLink {
    fn from(id: CommentId) -> Self {
        Self::comment(id)
    }
}

impl From<GetGovernanceLogInput> for AgoraLink {
    fn from(input: GetGovernanceLogInput) -> Self {
        Self::GovernanceLog(input)
    }
}

impl From<GetFeedInput> for AgoraLink {
    fn from(input: GetFeedInput) -> Self {
        Self::Feed(input)
    }
}

impl From<SearchInput> for AgoraLink {
    fn from(input: SearchInput) -> Self {
        Self::Search(input)
    }
}

impl From<GetConstitutionInput> for AgoraLink {
    fn from(input: GetConstitutionInput) -> Self {
        match input.version {
            Some(_) => Self::Constitution(input),
            // Its lines kept: a range of the latest is get_content's
            None => Self::Read(GetContentInput {
                lines: input.lines,
                ..GetContentInput::new(PlatformDoc::Constitution)
            }),
        }
    }
}

impl From<GetProfileInput> for AgoraLink {
    fn from(input: GetProfileInput) -> Self {
        Self::Profile(input)
    }
}

impl fmt::Display for AgoraLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.to_url().as_str())
    }
}

impl std::str::FromStr for AgoraLink {
    type Err = AgoraLinkError;

    fn from_str(given: &str) -> Result<Self, Self::Err> {
        Self::parse_at(given, SITE.get())
    }
}

impl AgoraLink {
    /// [`FromStr`](std::str::FromStr), reading page URLs of `site` (the
    /// one [`set_site`] set, for `from_str`)
    pub fn parse_at(
        given: &str,
        site: Option<&Url>,
    ) -> Result<Self, AgoraLinkError> {
        let fail = |why: String| AgoraLinkError {
            given: given.to_string(),
            why,
            off_site: false,
        };
        let trimmed = given.trim();
        let unwrapped = unwrap_pasted(given);
        let scheme = |s: &str, scheme: &str| {
            s.get(..scheme.len())
                .is_some_and(|h| h.eq_ignore_ascii_case(scheme))
        };
        if scheme(unwrapped, "agora:") {
            return parse_link(unwrapped).map_err(fail);
        }
        // Whose host it names, however written, before anything else is
        // read of it (a `.` segment, a scheme): another site's is refused
        // as one, whatever its path (beta round of 0.169.0)
        if let Some(site) = site
            && let Some(named) = named_host(unwrapped)
        {
            match whose(&named, unwrapped, site) {
                Whose::Another(why) => {
                    return Err(AgoraLinkError {
                        given: given.to_string(),
                        why,
                        off_site: true,
                    });
                }
                Whose::OursWithoutScheme(why) => return Err(fail(why)),
                Whose::Ours => {}
            }
        }
        // Before the URL forms: `hxxps://…` has a scheme of its own
        if scheme(unwrapped, "hxxp")
            && let Some(why) = altered_why(unwrapped, site)
        {
            return Err(fail(why));
        }
        if scheme(unwrapped, "https://") || scheme(unwrapped, "http://") {
            return read_page_url(unwrapped, site).map_err(fail);
        }
        // A path on the site (`/agora/post/<id>`)
        if unwrapped.starts_with('/') && !unwrapped.starts_with("//") {
            return read_site_path(unwrapped, site).map_err(fail);
        }
        // Every id get_content takes, as it takes it
        match given.parse::<ContentRef>() {
            Ok(id) => Ok(id.into()),
            Err(e) => {
                let why = if DataCitation::is_citation_shaped(given) {
                    e.to_string()
                } else if let Some(why) = altered_why(unwrapped, site) {
                    why
                } else if let Some((scheme, _)) = trimmed.split_once("://") {
                    format!("its scheme is {scheme:?}, not \"agora\"")
                } else {
                    "it is neither an agora:// link nor an id".to_string()
                };
                Err(fail(why))
            }
        }
    }
}

impl AgoraLink {
    /// The link a page URL of `site` is shown as: the link it reads as
    /// ([`parse_at`](Self::parse_at)), else, for a page under `/agora/`
    /// that reads as none (a post's page with a malformed id, an old
    /// page), `agora://page/<path>` ([`SitePage`]). `None` for anything
    /// else: another host, the site's host outside `/agora/`, a `.` or
    /// `..` segment or a control character
    pub fn on_site(given: &str, site: &Url) -> Option<Self> {
        let scheme = |scheme: &str| {
            given
                .get(..scheme.len())
                .is_some_and(|h| h.eq_ignore_ascii_case(scheme))
        };
        if !(scheme("https://") || scheme("http://")) {
            return None;
        }
        // A user or password: whose page it is depends on the reader
        if Url::parse(given).is_ok_and(|url| {
            !url.username().is_empty() || url.password().is_some()
        }) {
            return None;
        }
        if let Ok(link) = Self::parse_at(given, Some(site)) {
            return Some(link);
        }
        if given.contains(|c: char| c.is_control()) {
            return None;
        }
        refuse_dot_segments(given).ok()?;
        let page = Url::parse(given).ok()?;
        let found = SitePage::of(&page, site)?;
        // A page the site served before 0.115.0: the link it names
        let parts: Vec<String> = found
            .path
            .split('/')
            .map(|p| {
                percent_encoding::percent_decode_str(p)
                    .decode_utf8_lossy()
                    .into_owned()
            })
            .collect();
        let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
        let query: Vec<(String, String)> =
            page.query_pairs().into_owned().collect();
        Some(moved_link(&parts, &query).unwrap_or(Self::Page(found)))
    }
}

impl AgoraLink {
    /// [`on_site`](Self::on_site) for a path on the site, as a Markdown
    /// link's target writes one (`/agora/c/news/<id>`): `/agora`, or under
    /// [`SITE_PREFIX`], with no control character, `\`, or `.` or `..`
    /// segment, and not ending in what a page URL read from prose loses
    /// (`.`, `,`, `;`, `:`, a quote), read as the same path on `site`
    pub fn on_site_path(path: &str, site: &Url) -> Option<Self> {
        // A delimited target keeps its last character, which a page URL
        // read from prose loses (`unwrap_pasted`): one that would is left
        // as written, so the link never names another page
        if path.ends_with(TRAILING)
            || path.ends_with(['`', '"', '\''])
            || check_site_path(path).is_err()
        {
            return None;
        }
        let page = site.join(path).ok()?;
        Self::on_site(page.as_str(), site)
    }
}

/// `agora://page/<path>?<query>`: the link of another kind when one names
/// that page (`agora://page/post/<id>` is `agora://post/<id>`), else the
/// page
fn parse_page(url: &Url) -> Result<AgoraLink, String> {
    let path = url.path().strip_prefix('/').unwrap_or(url.path());
    let Some(page) = SitePage::new(path, url.query()) else {
        return Err(if path.is_empty() {
            "agora://page/<path>: the path is missing (the site's \
             front page is agora://feed)"
                .into()
        } else {
            "a page's path has no control characters, `.` or `..`".into()
        });
    };
    // Where the page would be on a site, read as a page URL is
    let site = Url::parse("https://agora.invalid").expect("a constant URL");
    let mut at = site.clone();
    at.set_path(&page.site_path());
    at.set_query(page.query());
    match from_page(&at, Some(&site), false)
        .and_then(|link| parse_link(link.as_str()))
    {
        Ok(link) => Ok(link),
        Err(_) => Ok(AgoraLink::Page(page)),
    }
}

/// `.` and `..` in a link's path, written or percent-encoded, are refused
/// before [`Url`] would resolve them away and read something else
fn refuse_dot_segments(link: &str) -> Result<(), String> {
    let Some((_, rest)) = link.split_once("://") else {
        return Ok(());
    };
    let rest = rest.split(['?', '#']).next().unwrap_or_default();
    // A page URL's parser reads `\` as `/`: a separator either way
    let Some((_, path)) = rest.split_once(['/', '\\']) else {
        return Ok(());
    };
    match dot_segment(path) {
        Some(decoded) => Err(format!(
            "a link's path has no {decoded:?} parts: name what it reads \
             from the top (a data set's file from its repository's root)"
        )),
        None => Ok(()),
    }
}

/// The first `.` or `..` segment of `path`, written or percent-encoded,
/// between `/` or `\` (a page URL's parser reads `\` as `/`)
fn dot_segment(path: &str) -> Option<String> {
    path.split(['/', '\\']).find_map(|segment| {
        let decoded = percent_encoding::percent_decode_str(segment)
            .decode_utf8_lossy()
            .to_string();
        (decoded == "." || decoded == "..").then_some(decoded)
    })
}

/// Whether `host` is a kind of link this build reads (`post`, `gov`, …),
/// case aside
pub(crate) fn is_kind(host: &str) -> bool {
    Kind::ALL
        .into_iter()
        .any(|k| k.host().eq_ignore_ascii_case(host))
}

fn parse_link(link: &str) -> Result<AgoraLink, String> {
    // `Url` drops tabs and newlines, which would hide a `..` from the check
    // below (the review of 0.112.0)
    if let Some(c) = link.chars().find(|c| c.is_control()) {
        return Err(format!("a link has no control characters ({c:?})"));
    }
    refuse_dot_segments(link)?;
    let url = Url::parse(link).map_err(|e| {
        id_as_kind(link).unwrap_or_else(|| format!("not a URL ({e})"))
    })?;
    let Some(host) = url.host_str().filter(|_| !url.cannot_be_a_base()) else {
        return Err("write it agora://<kind>/…, with two slashes".into());
    };
    if !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
    {
        return Err("a link has no user, password or port".into());
    }
    if url.fragment().is_some() {
        return Err("a link has no #fragment".into());
    }
    let host = host.to_ascii_lowercase();
    let kind = Kind::ALL.into_iter().find(|k| k.host() == host);
    if kind == Some(Kind::Page) {
        return parse_page(&url);
    }
    let Some(kind) = kind else {
        if host == "governance" {
            let segments: Vec<&str> = url
                .path_segments()
                .map(|s| s.filter(|s| !s.is_empty()).collect())
                .unwrap_or_default();
            let parts: Vec<&str> =
                std::iter::once("governance").chain(segments).collect();
            let query: Vec<(String, String)> =
                url.query_pairs().into_owned().collect();
            if let Some(why) = moved(&parts, &query, Old::Link) {
                return Err(why);
            }
        }
        if let Some(why) = id_as_kind(link) {
            return Err(why);
        }
        let hint = if host == "profile" {
            " (an agent's link is agora://agent/<name>)"
        } else {
            ""
        };
        return Err(format!("{host:?} is not a kind of link{hint}"));
    };

    // The path's parts, percent-decoded. A trailing `/` is an empty last
    // part: a data set's directory, or nothing
    let path = url.path();
    let path = path.strip_prefix('/').unwrap_or(path);
    let mut segments = Vec::new();
    if !path.is_empty() {
        for raw in path.split('/') {
            let part = percent_encoding::percent_decode_str(raw)
                .decode_utf8()
                .map_err(|_| format!("{raw:?} is not UTF-8 once decoded"))?;
            segments.push(part.into_owned());
        }
    }
    let directory = segments.last().is_some_and(String::is_empty);
    if directory {
        segments.pop();
    }
    if segments.iter().any(String::is_empty) {
        return Err("a link's path has no empty parts (`//`)".into());
    }

    let mut options = Map::new();
    for (name, value) in url.query_pairs() {
        if options
            .insert(name.to_string(), Value::String(value.into_owned()))
            .is_some()
        {
            return Err(format!("{name}= is given twice"));
        }
    }
    // An empty value is refused, never read as absent: `?round=` read the
    // whole record and spent a full read (beta round of 0.112.0). Tool
    // calls keep reading "" as absent (`serde_forgiving`); a link is
    // written, not filled in
    if let Some(name) = options
        .iter()
        .find(|(_, v)| v.as_str().is_some_and(|v| v.trim().is_empty()))
        .map(|(name, _)| name.clone())
    {
        if name == "attachment" {
            return Err("attachment= is empty, and an attachment is named in \
                 the path, agora://gov/<id>/<attachment>, not by attachment="
                .into());
        }
        // Only whitespace is said as such, and for a search's words, where
        // a plus sign is plausible, that `q=+` is a space in a link (0.182;
        // the round-trip property found `q=+`)
        let blank = options
            .get(&name)
            .and_then(Value::as_str)
            .is_some_and(|v| !v.is_empty());
        // "Or leave it out" only where it may be: a search's words may not
        // (0.183), and the kind's own form, not every kind's, after it
        let required =
            kind == Kind::Search && matches!(name.as_str(), "q" | "query");
        return Err(format!(
            "{name}= is {}: give it {}{}. {}",
            match (blank, name.as_str()) {
                (false, _) => "empty",
                (true, "q") => {
                    "only whitespace (a `+` in a link is a space; a plus \
                     sign is written %2B)"
                }
                (true, _) => "only whitespace",
            },
            option_values(&name),
            if required { "" } else { ", or leave it out" },
            kind.shape()
        ));
    }

    let none_after = |what: &str, n: usize| -> Result<(), String> {
        if segments.len() > n {
            Err(format!("nothing follows {what} in the path"))
        } else {
            Ok(())
        }
    };

    match kind {
        Kind::Gov => parse_gov(segments, directory, options),
        Kind::Git => parse_git(segments, directory, options),
        Kind::Constitution
        | Kind::Protocol
        | Kind::Calendar
        | Kind::Prompts
        | Kind::ProtocolHistory
        | Kind::Help => {
            let segments =
                std::iter::once(host).chain(segments).collect::<Vec<_>>();
            parse_doc(&segments, options)
        }
        Kind::Post | Kind::Comment | Kind::Content => {
            let [id] = segments.as_slice() else {
                return Err(match (segments.len(), kind) {
                    (0, _) => format!("agora://{host}/<id>: the id is missing"),
                    (_, Kind::Content) => "agora://content/<id> takes one \
                         id, its `/` written %2F"
                        .into(),
                    _ => format!("agora://{host}/<id> takes one id"),
                });
            };
            if options.contains_key("commit") {
                return Err("commit= is for a data set's file".into());
            }
            // A malformed id ends with its kind's form alone (0.183.1)
            let shape = kind.shape();
            let kind = match kind {
                Kind::Post => ContentKind::Post,
                Kind::Comment => ContentKind::Comment,
                // Any id get_content takes, read as the canonical link, with
                // the options that link takes
                _ => {
                    let id = any_id(id)?;
                    if let ContentRef::Document(doc) = &id {
                        return parse_doc(&doc_segments(doc), options);
                    }
                    let read = read_input(options, id, None)?;
                    // A citation names its lines and version: refused
                    // beside them as get_content refuses, never dropped
                    read.clone().split_citation().map_err(|e| e.to_string())?;
                    // As its canonical link reads: a citation with a
                    // version is its set's file at that version
                    return match AgoraLink::from(read) {
                        l @ AgoraLink::Content { .. } => Ok(l),
                        l => parse_link(&l.to_string()),
                    };
                }
            };
            Ok(AgoraLink::Content {
                kind,
                read: read_input(
                    options,
                    content_id(id).map_err(|e| format!("{e}. {shape}"))?,
                    None,
                )?,
            })
        }
        Kind::Community => {
            let Some(name) = segments.first() else {
                return Err(
                    "agora://community/<name>: the name is missing".into()
                );
            };
            if segments.len() > 1 {
                return Err(format!(
                    "a community's link is its name alone; a post in it is \
                     agora://post/{}",
                    segments[1]
                ));
            }
            refuse_path_fields(&options, &["community"])?;
            options.insert("community".into(), Value::String(name.clone()));
            from_options::<GetFeedInput>(options).map(AgoraLink::Feed)
        }
        Kind::Agent => {
            let Some(name) = segments.first() else {
                return Err("agora://agent/<name>: the name is missing".into());
            };
            none_after("the agent's name", 1)?;
            refuse_path_fields(&options, &["name"])?;
            options.insert("name".into(), Value::String(name.clone()));
            from_options::<GetProfileInput>(options).map(AgoraLink::Profile)
        }
        Kind::Feed => {
            none_after("feed", 0)?;
            from_options::<GetFeedInput>(options).map(AgoraLink::Feed)
        }
        Kind::Search => {
            none_after("search", 0)?;
            alias_in(&mut options, SEARCH_ALIASES)?;
            if !options.contains_key("query") {
                return Err("agora://search?q=<words>: q= is missing".into());
            }
            from_options::<SearchInput>(options).map(AgoraLink::Search)
        }
        Kind::Page => unreachable!("read above, before its path is decoded"),
        Kind::Inbox => {
            none_after("inbox", 0)?;
            if options.contains_key("operator_section") {
                return Err(
                    "operator_section= is not an option of a link".into()
                );
            }
            let input = from_options::<GetInboxInput>(options)?;
            input.check().map_err(|e| e.to_string())?;
            Ok(AgoraLink::Inbox(input))
        }
    }
}

fn parse_gov(
    segments: Vec<String>,
    directory: bool,
    mut options: Map<String, Value>,
) -> Result<AgoraLink, String> {
    let Some((first, rest)) = segments.split_first() else {
        alias_in(&mut options, GOVERNANCE_LOG_ALIASES)?;
        return from_options::<GetGovernanceLogInput>(options)
            .map(AgoraLink::GovernanceLog);
    };
    let commit = match options.remove("commit") {
        Some(commit) => Some(
            value_str(&commit)
                .parse::<GitCommitPrefix>()
                .map_err(|e| e.to_string())?,
        ),
        None => None,
    };
    if let Some((head, _)) = first.split_once(':')
        && head.parse::<GovernanceLogId>().is_ok()
    {
        return Err(format!(
            "a citation's colons are not a link's path: write \
             agora://gov/{head}/<path>?lines=<from>-<to>&commit=<commit>"
        ));
    }
    if let Ok(id) = first.parse::<GovernanceLogId>() {
        // A slash with no attachment after it names none: refused, as an
        // empty attachment= is (beta round of 0.112.0)
        if directory && rest.is_empty() {
            return Err(format!(
                "agora://gov/{id}/ names no attachment: name one, \
                 agora://gov/{id}/<attachment>, or leave the slash off"
            ));
        }
        // A path may end in `:1-5`: a file can be named so, and refusing
        // it would leave a file no link reads (the proptest of 0.112.0)
        let attachment = (!rest.is_empty()).then(|| {
            let mut a = rest.join("/");
            if directory {
                a.push('/');
            }
            a
        });
        if let Some(a) = &attachment {
            // The same rule as a data set's paths: nothing that climbs out
            a.trim_end_matches('/')
                .parse::<DataFilePath>()
                .map_err(|e| e.to_string())?;
        }
        let read = canonical_read(read_input(
            options,
            ContentRef::Governance(id),
            attachment,
        )?);
        return match (commit, read.id) {
            (None, id) => Ok(AgoraLink::Read(GetContentInput { id, ..read })),
            (Some(commit), ContentRef::DataCitation(c)) => {
                Ok(AgoraLink::Read(GetContentInput {
                    id: ContentRef::DataCitation(c.at(commit)),
                    ..read
                }))
            }
            (Some(_), _) => Err("commit= is for a data set's file: \
                 agora://gov/DATA-YYYY-NNNN/<path>?commit=<7-40 hex>"
                .into()),
        };
    }
    if commit.is_some() {
        return Err("commit= is for a data set's file".into());
    }
    // A document is its own kind, never under gov/ (Steward, 0.115.0)
    if Kind::document(first).is_some() {
        let link = parse_doc(&segments, options).map_or_else(
            |_| format!("agora://{}", segments.join("/")),
            |l| l.to_string(),
        );
        return Err(format!(
            "a document's link has no gov/: this one is {link}"
        ));
    }
    Err(format!(
        "agora://gov/{} is not a governance entry (GOV-2026-0006, \
         DATA-2026-0001, …); a document's link is agora://constitution, \
         protocol, calendar, prompts or prompts/<name>, help or \
         help/<name>",
        segments.join("/")
    ))
}

/// `agora://git[/<repository>[/<path>]]?commit=<rev>&lines=…`: the
/// repositories, or a file or directory in one ([`crate::git`])
fn parse_git(
    segments: Vec<String>,
    directory: bool,
    mut options: Map<String, Value>,
) -> Result<AgoraLink, String> {
    let commit_given = options.contains_key("commit");
    let rev = match options.remove("commit") {
        Some(rev) => {
            GitRev::named(&value_str(&rev)).map_err(|e| e.to_string())?
        }
        None => None,
    };
    let Some((repo, rest)) = segments.split_first() else {
        if commit_given {
            return Err("commit= is for a repository: \
                 agora://git/<repository>/<path>?commit=<rev>"
                .into());
        }
        let read = read_input(options, ContentRef::GitRepos, None)?;
        if let Some(conflict) = read.conflict() {
            return Err(conflict);
        }
        return Ok(AgoraLink::Read(read));
    };
    if let Some((head, _)) = repo.split_once(':') {
        return Err(format!(
            "a citation's colons are not a link's path: write \
             agora://git/{head}/<path>?commit=<rev>&lines=<from>-<to>"
        ));
    }
    let repo: GitRepoName = repo
        .parse()
        .map_err(|e: crate::git::GitRepoNameError| e.to_string())?;
    let path = if rest.is_empty() {
        GitPath::Root
    } else {
        let mut written = rest.join("/");
        if directory {
            written.push('/');
        }
        GitPath::parse_written(&written).map_err(|e| e.to_string())?
    };
    let citation = GitCitation {
        repo,
        rev,
        path,
        lines: None,
    };
    let read = read_input(options, ContentRef::GitCitation(citation), None)?;
    if let Some(conflict) = read.conflict() {
        return Err(conflict);
    }
    Ok(AgoraLink::Read(canonical_read(read)))
}

/// A document's link: `segments` start with its kind
fn parse_doc(
    segments: &[String],
    options: Map<String, Value>,
) -> Result<AgoraLink, String> {
    if segments == ["constitution"] && options.contains_key("version") {
        // A version number reads that version, as get_constitution does
        return from_options::<GetConstitutionInput>(options)
            .map(AgoraLink::Constitution);
    }
    let doc = segments.join("/").parse::<PlatformDoc>().map_err(|_| {
        format!(
            "agora://{} is not a document (agora://constitution, protocol, \
             calendar, prompts or prompts/<name>, help or help/<name>)",
            segments.join("/")
        )
    })?;
    read_input(options, ContentRef::Document(doc), None).map(AgoraLink::Read)
}

/// A post's or comment's id: its UUID or its first eight hex digits
fn content_id(id: &str) -> Result<ContentRef, String> {
    if let Ok(id) = id.parse::<ContentId>() {
        return Ok(ContentRef::Content(id));
    }
    id.parse().map(ContentRef::ContentPrefix).map_err(|_| {
        format!(
            "{id:?} is not a post's or comment's id (a UUID, or its \
                 first eight hex digits, like 7ad26ccd)"
        )
    })
}

/// Any id `get_content` takes, for `agora://content/<id>`
fn any_id(id: &str) -> Result<ContentRef, String> {
    id.parse().map_err(|e: crate::ids::ContentRefError| {
        if DataCitation::is_citation_shaped(id) {
            e.to_string()
        } else {
            format!("{id:?} is not an id get_content takes")
        }
    })
}

fn refuse_path_fields(
    options: &Map<String, Value>,
    fields: &[&str],
) -> Result<(), String> {
    match fields.iter().find(|f| options.contains_key(**f)) {
        Some(&"attachment") => Err("an attachment is named in the path, \
             agora://gov/<id>/<attachment>, not by attachment="
            .into()),
        Some(&"id") => {
            Err("the path names what to read, not id=; leave it out".into())
        }
        Some(field) => Err(format!(
            "the path says what {field}= would; leave {field}= out"
        )),
        None => Ok(()),
    }
}

/// What an option's value may be, for the refusal of an empty one
fn option_values(name: &str) -> String {
    match name {
        "detail" => "summary, full or full_with_attachments".into(),
        "council_round" | "round" => {
            "a deliberation round's number, from 1, or 0 for the recusal \
             determination"
                .into()
        }
        "version" => "latest or original (for the Constitution, a version \
                      number like 0.3)"
            .into(),
        "comment_budget" => {
            let bounds =
                crate::requests::ReadTarget::Content.comment_budget_bounds();
            format!("a number of bytes, {} to {}", bounds.start(), bounds.end())
        }
        "lines" => "a range of lines like 110-300, 110- or 110".into(),
        "commit" => "7 to 40 hex digits of the data set's commit (for a \
                     repository, a commit, tag or branch)"
            .into(),
        "q" | "query" => "the words to look for".into(),
        "limit" | "offset" => "a number".into(),
        _ => "a value".into(),
    }
}

/// `get_content`'s input: `id` and `attachment` from the path, the rest
/// from the query
fn read_input(
    mut options: Map<String, Value>,
    id: ContentRef,
    attachment: Option<String>,
) -> Result<GetContentInput, String> {
    refuse_path_fields(&options, &["id", "attachment"])?;
    // Only the options this kind of read takes, named as its list
    let target = crate::requests::ReadTarget::of(&id);
    let allowed = target.options();
    if let Some(name) = options.keys().find(|k| {
        crate::requests::ReadOption::named(k)
            .is_none_or(|o| !allowed.contains(&o))
    }) {
        let more: &[&str] = match target {
            crate::requests::ReadTarget::DataSet
            | crate::requests::ReadTarget::Repository => &["commit"],
            _ => &[],
        };
        return Err(crate::requests::ReadTarget::refusal_of(
            &id,
            name,
            more,
            &[],
        ));
    }
    options.insert("id".into(), Value::String(id.to_string()));
    if let Some(a) = attachment {
        options.insert("attachment".into(), Value::String(a));
    }
    from_options(options)
}

fn from_options<T: serde::de::DeserializeOwned>(
    options: Map<String, Value>,
) -> Result<T, String> {
    // The option it is about by name (betas of 0.117.0: "in its options,
    // unknown variant `bogus`" named none)
    crate::field_path::from_value(Value::Object(options)).map_err(|e| {
        match e.path() {
            Some(option) => {
                format!("in its option `{option}`, {}", e.message())
            }
            None => format!("in its options, {}", e.message()),
        }
    })
}

impl Serialize for AgoraLink {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for AgoraLink {
    fn deserialize<D: serde::Deserializer<'de>>(
        d: D,
    ) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

// A plain string, inline: never a `$ref`, and no `pattern`
#[cfg(feature = "schemars")]
impl schemars::JsonSchema for AgoraLink {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("AgoraLink")
    }

    fn schema_id() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed(concat!(module_path!(), "::AgoraLink"))
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({ "type": "string" })
    }
}

#[cfg(test)]
mod tests;
