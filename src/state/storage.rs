//! [`Mirrored`]: a local [`Storage`] whose saves are also sealed and
//! chained for every enrolled agent, and queued for upload for one that
//! [`uploads`](Enrolment::uploads).
//!
//! Under `<agent_dir>/sealed/`:
//!
//! - `chained`, `refused`: markers. Only a chained, unrefused agent is
//!   sealed. `chained` was `enrolled` before 0.158, when it also meant
//!   "uploads"; renamed so no older runner seals or uploads an agent that
//!   is only chained ([`AgentSeal::migrate_marker`])
//! - `lock`: held across a save's three steps ([`SealLock`])
//! - `head.json`: the local head ([`HeadFile`])
//! - `blobs/<sha256>`: every sealed blob an entry here names, sent or not,
//!   so each version opens from here whatever Agora holds; only unnamed
//!   ones go ([`AgentSeal::remove_unnamed_blobs`]). Before 0.158 the blobs
//!   of sent versions were pruned: those versions are sealed on Agora only
//!   (and in plaintext in `FsStorage`'s archives)
//! - `outbox/<ord>.json`: committed entries not yet uploaded, `<ord>.tmp`
//!   one being written, `<ord>-<hash>.abandoned` one whose local write
//!   never came, `<ord>-<hash>.displaced` one set aside by
//!   [`AgentSeal::rebase_onto`] (kept, with its blob)
//! - `sent/<ord>.json`: uploaded entries
//! - `seal_failed.json`: a local write that went ahead unsealed
//!   ([`SealFailed`])
//!
//! A save is crash-safe in this order: seal into `outbox/<ord>.tmp`, the
//! local write, then commit (the rename and `head.json`).
//! [`AgentSeal::recover`] finishes a commit a crash interrupted. A seal
//! that fails never stops the local write. Nothing outside `sealed/` is
//! ever deleted, and inside it only blobs no record names, and by
//! [`AgentSeal::remove_erased_blobs`] those of versions a tombstone stands
//! for. Nothing calls that one, or the three `prepare_*` that write an
//! operator's act, on its own: they are for the operator's commands (agora
//! `docs/design-memory-tombstones.md`).
//!
//! What Agora can see besides sizes (to a bucket) and times: whether a
//! blob is a keyframe or a delta, which says a little about how much a
//! state changed, and the absence of an entry for a session whose state
//! didn't change at all, since an unchanged save is not sealed.
//!
//! [`Storage`]: crate::reactor::Storage

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::acts::{ActError, Deed, PasskeySite, SealedStateAct};
use super::chain::{
    BlobEncoding, BlobRef, GenesisOrigin, STATE_ENTRY_VERSION,
    SignedStateEntry, StateEntry,
};
use super::codec::{self, Encoded, Keyframe, KeyframePolicy};
use super::crypto::{
    BlobContext, EntryBlobError, StateKey, open_entry_blob, seal_blob,
};
use super::verify::HeadRef;
use super::versions::{SealedCopy, VersionProblem, Versions};
use crate::crypto::SigningKey;
use crate::enums::StateEntryKind;
use crate::govlog::{Sha256Hex, canonical_json};
use crate::ids::AgentId;
use crate::reactor::{AgentNotFound, FsStorage, Loaded, Storage};

mod aside;
use super::leave::EraseLeave;
pub use aside::{EraseCheck, KeptBlob, Removed, SetAside, Uploads};

/// The sealed directory, in an agent's
pub const SEALED_DIR: &str = "sealed";
/// The marker of a chained agent, in its `sealed/`
pub const CHAINED: &str = "chained";
/// The marker before 0.158, read only by [`AgentSeal::migrate_marker`]
const LEGACY_ENROLLED: &str = "enrolled";
const REFUSED: &str = "refused";
const LOCK: &str = "lock";
const HEAD: &str = "head.json";
const OUTBOX: &str = "outbox";
const SENT: &str = "sent";
const BLOBS: &str = "blobs";
const SEAL_FAILED: &str = "seal_failed.json";
/// A runner's set-aside lines, each in a directory of its own
const LOST: &str = "lost";
/// The extension of a file being written ([`write_atomic`])
const WRITING: &str = "writing";

/// Blobs kept while a fork holds pruning, past which it alerts
pub const BLOB_ALERT: usize = 256;

/// A [`Storage`] that keeps each agent in a directory of its own
pub trait AgentDir {
    fn agent_dir(&self, id: AgentId) -> PathBuf;
}

impl AgentDir for FsStorage {
    fn agent_dir(&self, id: AgentId) -> PathBuf {
        FsStorage::agent_dir(self, id)
    }
}

/// A local [`Storage`] that can mark a chained agent's state so binaries
/// before 0.158 refuse it instead of running it unsealed
#[async_trait::async_trait]
pub trait MarkedLocal: Storage {
    async fn save_marked(
        &mut self,
        id: AgentId,
        value: serde_json::Value,
    ) -> Result<(), Self::Error>;
}

#[async_trait::async_trait]
impl MarkedLocal for FsStorage {
    /// [`SEALED_FORMAT`](crate::reactor::storage::SEALED_FORMAT)
    async fn save_marked(
        &mut self,
        id: AgentId,
        value: serde_json::Value,
    ) -> Result<(), Self::Error> {
        self.save_sealed_raw(id, value).await
    }
}

/// What an agent's entries are signed and sealed with
pub struct SealKeys {
    pub signing: SigningKey,
    pub state_key: StateKey,
    pub key_gen: u32,
}

impl std::fmt::Debug for SealKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SealKeys {{ key_gen: {}, [REDACTED] }}", self.key_gen)
    }
}

/// The runner's say on who uploads and with what keys. Whether an agent
/// is sealed is `sealed/chained`'s alone
pub trait Enrolment: Send + Sync {
    /// Whether the agent's chain is uploaded to Agora (the consent ledger).
    /// Decides only [`Outbox::notify`] and [`AgoraOutbox::drain`], never the
    /// seal or the load's check
    ///
    /// [`AgoraOutbox::drain`]: super::outbox::AgoraOutbox::drain
    fn uploads(&self, id: AgentId) -> bool;
    /// Its keys, from the runner's own secrets
    fn keys(&self, id: AgentId) -> Option<SealKeys>;
}

impl<E: Enrolment> Enrolment for std::sync::Arc<E> {
    fn uploads(&self, id: AgentId) -> bool {
        (**self).uploads(id)
    }

    fn keys(&self, id: AgentId) -> Option<SealKeys> {
        (**self).keys(id)
    }
}

/// Told when an entry is committed for an agent that
/// [`uploads`](Enrolment::uploads), to wake a drainer. Never does network
/// work itself: it is called under the reactor's storage lock
pub trait Outbox: Send + Sync {
    fn notify(&self, _id: AgentId) {}
}

impl Outbox for () {}

/// The current keyframe, for the next delta
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyframeRef {
    /// The keyframe's own entry, which its blob is bound to
    pub entry: StateEntry,
    /// Deltas written against it
    pub deltas: u32,
}

impl KeyframeRef {
    pub fn entry_hash(&self) -> Sha256Hex {
        self.entry.entry_hash()
    }

    pub fn blob_sha256(&self) -> Option<Sha256Hex> {
        self.entry.blob.as_ref().map(|b| b.sha256)
    }
}

/// `sealed/head.json`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadFile {
    pub head: HeadRef,
    /// SHA-256 of the last sealed state's plaintext. **Local only**: never
    /// uploaded, since no public value is derived from plaintext
    pub plaintext_sha256: Option<Sha256Hex>,
    pub keyframe: Option<KeyframeRef>,
    /// The next outbox item's number
    pub next_ord: u64,
    /// Heads a later save forked from, oldest first
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub displaced: Vec<HeadRef>,
    /// The head's `created_at` (µs): a child's is never earlier
    #[serde(default)]
    pub created_at: i64,
}

/// What `sealed/` holds back from the server, for an alert
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
pub struct Held {
    /// Committed entries not yet uploaded
    pub outbox_items: usize,
    /// Blob files, and their bytes
    pub blobs: usize,
    pub blob_bytes: u64,
    /// Forks not yet resolved
    pub displaced: usize,
}

/// An entry in the outbox, and how it moves the head
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxItem {
    pub ord: u64,
    pub entry: SignedStateEntry,
    /// Local only, as in [`HeadFile`]; `None` keeps the head's
    pub plaintext_sha256: Option<Sha256Hex>,
    pub keyframe_after: Option<KeyframeRef>,
    /// The head it forked from, when its parent was not the head
    pub displaced: Option<HeadRef>,
    /// Written after a set-aside line by an erase
    /// ([`AgentSeal::erase_set_aside`]). Which line is set aside was decided
    /// by then: neither this nor what it follows is a fork that waits, and
    /// `ord` is a number of the main line's, never this item's name
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub beside: bool,
    /// Of a tombstone: the hash of the state it erases, as
    /// [`plaintext_sha256`](Self::plaintext_sha256) is of a save's. Worked out
    /// while its content was still here, so that the same state is known
    /// again once it isn't. Local only
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erased_state: Option<Sha256Hex>,
}

/// Something sealed failed
#[derive(Debug, thiserror::Error)]
pub enum SealError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("seal: {0}")]
    Seal(#[from] crate::envelope::EnvelopeError),
    #[error("enrolled, but there is no sealed head")]
    NoHead,
    #[error("no sealing keys for this agent")]
    NoKeys,
    #[error("refused: only an operator can clear it")]
    Refused,
    #[error("a genesis needs an empty chain, and anything else a parent")]
    BadParent,
    #[error(
        "the outbox changed meanwhile: the item to commit, or the one Agora \
         took, isn't there as it was"
    )]
    Raced,
    /// An erase, a storing again or a bringing back the line doesn't allow
    #[error("not allowed in this history: {0}")]
    Version(#[from] VersionProblem),
    /// The act isn't the one being recorded, or isn't signed
    #[error("the operator's act: {0}")]
    Act(#[from] ActError),
    /// The place a version would be read from after an erase doesn't hold
    /// what it says now. Nothing honest writes one. Store the version again
    /// ([`AgentSeal::prepare_stored_again`]): the last one written counts
    #[error(
        "version {seq} was stored again as something else in entry {again}: \
         store it again before erasing what it is a difference against"
    )]
    NotTheSame { seq: u64, again: u64 },
    /// Set-aside versions are read through the one to be erased
    /// ([`AgentSeal::set_aside_depending`])
    #[error(
        "{} on a set-aside line would lose what {} read from: deal with the \
         set-aside lines first",
        versions_named(.0),
        if .0.len() == 1 { "it is" } else { "they are" }
    )]
    SetAside(Vec<HeadRef>),
    /// Records off the main line that don't verify, which an erase could
    /// leave with nothing to be read from
    /// ([`SetAside::go_on_without`])
    #[error(
        "{} entries recorded here are on no line that verifies, the first at \
         seq {}: what an erase does to them can't be known",
        .0.len(),
        .0.first().map_or(0, |h| h.seq)
    )]
    NotBelieved(Vec<HeadRef>),
    /// Asked of nobody, or about another act ([`EraseLeave`])
    #[error(
        "this isn't the act Agora was asked about: ask before anything of an \
         erase is written"
    )]
    NotAsked,
    /// [`EraseLeave::kept_here`] for an agent whose history Agora holds, up
    /// to this entry at least
    #[error(
        "Agora holds this agent's history up to entry {}: ask it whether it \
         would take the erase",
        .0.seq
    )]
    AskAgora(HeadRef),
    /// The agent's state now is the same as a version to be erased
    #[error(
        "the agent's current state is the same as version {}'s: it has to \
         change, and be saved, before that can be erased",
        .0.seq
    )]
    StillCurrent(HeadRef),
    /// Two lines wait for the operator to choose between them
    #[error("a fork waits for the operator: resolve it first")]
    Fork,
    /// A record here that doesn't parse might be of what must go
    #[error(
        "{0} is damaged: it doesn't parse as a record, so nothing was changed. \
         Put it back from a backup, or move it away and say what it was"
    )]
    UnreadableRecord(PathBuf),
    /// The line given doesn't end at the local head
    #[error("the line given is not the one that ends at the local head")]
    NotTheLine,
    /// A forked save's parent is in no record here, so its time can't be
    /// checked
    #[error("the parent entry is not in the head, keyframe or outbox")]
    ParentNotFound,
}

/// "version 4", "versions 4 and 6"; past ten, how many more
fn versions_named(heads: &[HeadRef]) -> String {
    const SHOWN: usize = 10;
    let mut names: Vec<String> = heads
        .iter()
        .take(SHOWN)
        .map(|h| h.seq.to_string())
        .collect();
    if heads.len() > SHOWN {
        names.push(format!("{} more", heads.len() - SHOWN));
    }
    let last = names.pop().unwrap_or_default();
    match names.is_empty() {
        true => format!("version {last}"),
        false => format!("versions {} and {last}", names.join(", ")),
    }
}

/// Why a local write went ahead unsealed, without content
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SealFailureKind {
    Io,
    Json,
    Seal,
    NoHead,
    NoKeys,
    BadParent,
    Raced,
    /// An operator's act the history doesn't allow. Never from a save
    Act,
    /// Not a failure: the agent is refused
    Refused,
    /// The pre-0.158 `sealed/enrolled` is here and `sealed/chained` isn't:
    /// [`AgentSeal::migrate_marker`] hasn't run. Written marked, never
    /// plain, so no older runner takes it for an unsealed agent
    Unmigrated,
    /// Not a failure: the agent opted out after enrolling. Written before
    /// 0.158, when opting out stopped the seal; never written now, but an
    /// old `seal_failed.json` still reads
    OptedOut,
}

impl SealError {
    /// Its kind, for [`SealFailed`]
    pub fn kind(&self) -> SealFailureKind {
        match self {
            Self::Io(_) => SealFailureKind::Io,
            Self::Json(_) | Self::UnreadableRecord(_) => SealFailureKind::Json,
            Self::Seal(_) => SealFailureKind::Seal,
            Self::NoHead => SealFailureKind::NoHead,
            Self::NoKeys => SealFailureKind::NoKeys,
            Self::BadParent | Self::ParentNotFound | Self::NotTheLine => {
                SealFailureKind::BadParent
            }
            Self::Version(_)
            | Self::Act(_)
            | Self::NotTheSame { .. }
            | Self::SetAside(_)
            | Self::NotBelieved(_)
            | Self::NotAsked
            | Self::AskAgora(_)
            | Self::StillCurrent(_)
            | Self::Fork => SealFailureKind::Act,
            Self::Raced => SealFailureKind::Raced,
            Self::Refused => SealFailureKind::Refused,
        }
    }
}

/// `sealed/seal_failed.json`: the local write went ahead unsealed. The
/// next seal of a state clears it
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealFailed {
    pub at: DateTime<Utc>,
    /// Local only, as in [`HeadFile`]
    pub local_plaintext_sha256: Sha256Hex,
    pub error: SealFailureKind,
}

/// What [`AgentSeal::prepare`] adds
#[derive(Clone)]
pub struct Append<'a> {
    pub kind: StateEntryKind,
    /// Uncompressed
    pub plaintext: &'a [u8],
    /// For a snapshot, the plaintext's hash, to become the head's
    pub plaintext_sha256: Option<Sha256Hex>,
    pub state_at: DateTime<Utc>,
    /// `None` only for the genesis
    pub parent: Option<HeadRef>,
}

impl std::fmt::Debug for Append<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Append")
            .field("kind", &self.kind)
            .field("plaintext", &"[REDACTED]")
            .field("state_at", &self.state_at)
            .field("parent", &self.parent)
            .finish_non_exhaustive()
    }
}

/// A tombstone still to be planned ([`AgentSeal::plan`])
struct Waiting {
    target: Sha256Hex,
    act: SealedStateAct,
    /// Other lines that hold the same versions, where one may still open: the
    /// tombstone's own once it stood there, the main one, then any other
    then: Vec<Versions>,
}

/// A tombstone to write, with what goes before it
struct Owed {
    target: Sha256Hex,
    /// [`OutboxItem::erased_state`]
    state: Option<Sha256Hex>,
    act: SealedStateAct,
    /// Versions to store again first: which, what, and the state's time
    again: Vec<(Sha256Hex, Zeroizing<Vec<u8>>, DateTime<Utc>)>,
}

/// The line that ends with `tip`, from the genesis, among `entries`; `None`
/// if any of it isn't there
fn line_to(
    entries: &[SignedStateEntry],
    tip: &SignedStateEntry,
) -> Option<Vec<SignedStateEntry>> {
    let by_hash: std::collections::HashMap<Sha256Hex, &SignedStateEntry> =
        entries.iter().map(|e| (e.entry_hash(), e)).collect();
    let mut out = vec![tip.clone()];
    while let Some(prev) = out.last()?.entry.prev_hash {
        let next = *by_hash.get(&prev)?;
        // A hash can't loop, but a made-up record might
        if next.entry.seq >= out.last()?.entry.seq {
            return None;
        }
        out.push(next.clone());
    }
    out.reverse();
    Some(out)
}

/// An entry's `state_at`
fn state_at_of(entry: &StateEntry) -> DateTime<Utc> {
    // Out of chrono's range only if nobody's clock wrote it
    DateTime::from_timestamp_micros(entry.state_at).unwrap_or_else(Utc::now)
}

/// What an entry is about besides its state
#[derive(Clone, Copy)]
enum About<'a> {
    Nothing,
    /// This version, and the content sealed whole
    Whole(Sha256Hex),
    /// This version, stored again: against the keyframe given, if any
    Again(Sha256Hex, Option<&'a KeyframeRef>),
    /// This version's tombstone, and the hash of the state it erases
    Erased(Sha256Hex, Option<Sha256Hex>),
}

impl About<'_> {
    fn target(self) -> Option<Sha256Hex> {
        match self {
            Self::Nothing => None,
            Self::Whole(t) | Self::Again(t, _) | Self::Erased(t, _) => Some(t),
        }
    }

    fn erased_state(self) -> Option<Sha256Hex> {
        match self {
            Self::Erased(_, state) => state,
            _ => None,
        }
    }
}

/// A sealed entry written to `outbox/<ord>.tmp`, not yet committed
#[derive(Debug, Clone)]
pub struct Prepared {
    pub item: OutboxItem,
}

/// What [`AgentSeal::recover`] found
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recovery {
    NotEnrolled,
    /// Enrolled with no `head.json`
    NoHead,
    /// The local state is the head's
    Intact(HeadRef),
    /// The local state was an uncommitted item's; now committed
    Committed(HeadRef),
    /// There is no local state
    NoLocalState(HeadRef),
    /// The local state is one written unsealed (`seal_failed.json`): hold
    /// and alert, or reseal; it is not a loss
    SealFailed(HeadRef, SealFailureKind),
    /// The local state matches neither the head nor a pending item
    Mismatch(HeadRef),
    /// `sealed/` couldn't be read; the local state loaded without a base
    Unreadable(SealFailureKind),
}

/// What [`AgentSeal::migrate_marker`] did
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkerMigration {
    /// `enrolled` is now `chained`
    Migrated,
    /// Already `chained`, with no `enrolled`
    Already,
    /// Neither marker
    NotEnrolled,
}

/// The per-agent advisory lock on `sealed/lock`, held across a save's
/// three steps. Released on drop
#[derive(Debug)]
pub struct SealLock(#[allow(dead_code)] std::fs::File);

/// One agent's `sealed/` directory
#[derive(Debug, Clone)]
pub struct AgentSeal {
    agent_id: AgentId,
    dir: PathBuf,
}

fn sha256(bytes: &[u8]) -> Sha256Hex {
    Sha256Hex::from(<[u8; 32]>::from(Sha256::digest(bytes)))
}

/// The local-only hash of a state's sealed plaintext, for a value as
/// loaded
pub fn plaintext_hash(state: &serde_json::Value) -> Sha256Hex {
    sha256(&codec::plaintext(state))
}

/// `state` as a load will read it back: serialized and parsed again. A
/// float need not survive the round trip, so a save hashes and seals
/// this, not the value in memory
pub fn as_reloaded(
    state: &serde_json::Value,
) -> Result<serde_json::Value, serde_json::Error> {
    serde_json::from_slice(&Zeroizing::new(serde_json::to_vec(state)?))
}

/// The record at `path`, if there is one; one that doesn't parse is named
async fn read_record<T: serde::de::DeserializeOwned>(
    path: PathBuf,
) -> Result<Option<T>, SealError> {
    match tokio::fs::read(&path).await {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| SealError::UnreadableRecord(path)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// What is in `dir`; nothing if it isn't there
async fn files_in(dir: &Path) -> std::io::Result<Vec<tokio::fs::DirEntry>> {
    let mut rd = match tokio::fs::read_dir(dir).await {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Vec::new());
        }
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    while let Some(e) = rd.next_entry().await? {
        out.push(e);
    }
    Ok(out)
}

async fn exists(path: &Path) -> std::io::Result<bool> {
    tokio::fs::try_exists(path).await
}

/// The blobs an item names: its entry's, and its keyframe's
fn item_blobs(item: &OutboxItem) -> impl Iterator<Item = Sha256Hex> + '_ {
    let entry = item.entry.entry.blob.as_ref().map(|b| b.sha256);
    let keyframe = item.keyframe_after.as_ref().and_then(|k| k.blob_sha256());
    entry.into_iter().chain(keyframe)
}

/// Why [`AgentSeal::remove_unnamed_blobs`] removed nothing
#[derive(Debug, thiserror::Error)]
enum Unnamed {
    #[error(transparent)]
    Seal(#[from] SealError),
    /// A record that should name blobs doesn't parse: fail closed
    #[error("{0} doesn't parse as a record")]
    Unparseable(PathBuf),
}

/// What is recorded under `lost/`
#[derive(Default)]
struct LostRecords {
    items: Vec<OutboxItem>,
    /// The keyframes set-aside heads name
    keyframes: Vec<Sha256Hex>,
    /// Copies of blobs, by their directory
    blob_dirs: Vec<PathBuf>,
}

/// Every entry record under `dir`, at any depth: a file holding an
/// [`OutboxItem`], a [`HeadFile`] (its keyframe), or a list of items (a
/// runner's record of what it set aside). `blobs/` directories are copies,
/// not records; another file is a record when it is `INTENT`, `DONE`,
/// `head.json` or `*.json`, and must then parse
async fn lost_records(dir: &Path) -> Result<LostRecords, Unnamed> {
    #[derive(Deserialize)]
    struct Listed {
        items: Vec<OutboxItem>,
    }
    let mut out = LostRecords::default();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        let mut rd = match tokio::fs::read_dir(&dir).await {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(SealError::from(e).into()),
        };
        while let Some(e) = rd.next_entry().await.map_err(SealError::from)? {
            let kind = e.file_type().await.map_err(SealError::from)?;
            let path = e.path();
            if kind.is_dir() {
                match e.file_name() == BLOBS {
                    true => out.blob_dirs.push(path),
                    false => dirs.push(path),
                }
                continue;
            }
            let name = e.file_name();
            let record = matches!(name.to_str(), Some("INTENT" | "DONE"))
                || path.extension().is_some_and(|x| x == "json");
            if !kind.is_file() || !record {
                continue;
            }
            let bytes =
                tokio::fs::read(&path).await.map_err(SealError::from)?;
            if let Ok(item) = serde_json::from_slice::<OutboxItem>(&bytes) {
                out.items.push(item);
            } else if let Ok(head) = serde_json::from_slice::<HeadFile>(&bytes)
            {
                out.keyframes
                    .extend(head.keyframe.and_then(|k| k.blob_sha256()));
            } else if let Ok(listed) = serde_json::from_slice::<Listed>(&bytes)
            {
                out.items.extend(listed.items);
            } else {
                return Err(Unnamed::Unparseable(path));
            }
        }
    }
    Ok(out)
}

impl From<Unnamed> for SealError {
    fn from(e: Unnamed) -> Self {
        match e {
            Unnamed::Seal(e) => e,
            Unnamed::Unparseable(path) => Self::UnreadableRecord(path),
        }
    }
}

/// Where a test cuts a run short, as a crash would: called before each step
/// that changes a file
#[cfg(not(test))]
async fn step() -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
pub(crate) use cut::step;

#[cfg(test)]
pub(crate) mod cut {
    use std::cell::Cell;
    thread_local!(static LEFT: Cell<Option<usize>> = const { Cell::new(None) });

    /// Let `n` steps through on this thread, then fail every one; `None`
    /// lets all through again
    pub fn after(n: Option<usize>) {
        LEFT.set(n);
    }

    pub async fn step() -> std::io::Result<()> {
        match LEFT.get() {
            None => Ok(()),
            Some(0) => Err(std::io::Error::other("cut")),
            Some(n) => {
                LEFT.set(Some(n - 1));
                Ok(())
            }
        }
    }
}

/// tmp, fsync, rename, directory fsync
pub(crate) async fn write_atomic(
    path: &Path,
    bytes: &[u8],
) -> std::io::Result<()> {
    let dir = path.parent().expect("a file in a directory");
    tokio::fs::create_dir_all(dir).await?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{WRITING}"));
    let tmp = PathBuf::from(tmp);
    step().await?;
    {
        let mut file = tokio::fs::File::create(&tmp).await?;
        tokio::io::AsyncWriteExt::write_all(&mut file, bytes).await?;
        file.sync_all().await?;
    }
    step().await?;
    tokio::fs::rename(&tmp, path).await?;
    sync_dir(dir).await
}

async fn sync_dir(dir: &Path) -> std::io::Result<()> {
    tokio::fs::File::open(dir).await?.sync_all().await
}

fn ord_name(ord: u64, ext: &str) -> String {
    format!("{ord:020}.{ext}")
}

/// `<ord>-<entry hash>.<ext>`: an item set aside, never overwritten
fn set_aside(item: &OutboxItem, ext: &str) -> String {
    format!("{:020}-{}.{ext}", item.ord, item.entry.entry_hash())
}

/// Opening the keyframe, compressing and sealing, on a blocking thread
struct SealJob {
    agent_id: AgentId,
    key_gen: u32,
    seq: u64,
    prev_hash: Option<Sha256Hex>,
    state_key: StateKey,
    policy: KeyframePolicy,
    plaintext: Zeroizing<Vec<u8>>,
    /// The current keyframe and its sealed bytes
    keyframe: Option<(KeyframeRef, Vec<u8>)>,
}

impl SealJob {
    fn run(self) -> (BlobEncoding, Vec<u8>) {
        let keyframe_plaintext =
            self.keyframe.as_ref().and_then(|(kf, sealed)| {
                let compressed =
                    open_entry_blob(&self.state_key, &kf.entry, sealed).ok()?;
                codec::decompress(&compressed, None).ok()
            });
        let encoded = match (&self.keyframe, &keyframe_plaintext) {
            (Some((kf, _)), Some(pt)) => self.policy.encode(
                &self.plaintext,
                Some(Keyframe {
                    plaintext: pt,
                    deltas: kf.deltas,
                }),
            ),
            _ => Encoded::Keyframe(codec::compress(&self.plaintext, None)),
        };
        let (encoding, compressed) = match encoded {
            Encoded::Keyframe(c) => (BlobEncoding::Keyframe, c),
            Encoded::Delta(c) => (
                BlobEncoding::Delta {
                    base: self
                        .keyframe
                        .as_ref()
                        .expect("a delta has a keyframe")
                        .0
                        .entry_hash(),
                },
                c,
            ),
        };
        let sealed = seal_blob(
            &self.state_key,
            &BlobContext {
                agent_id: self.agent_id,
                key_gen: self.key_gen,
                seq: self.seq,
                prev_hash: self.prev_hash.as_ref(),
                encoding: &encoding,
            },
            &compressed,
        );
        (encoding, sealed)
    }
}

impl AgentSeal {
    /// `<agent_dir>/sealed`
    pub fn new(agent_dir: &Path, agent_id: AgentId) -> Self {
        Self {
            agent_id,
            dir: agent_dir.join(SEALED_DIR),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn agent_id(&self) -> AgentId {
        self.agent_id
    }

    /// Take the agent's lock, waiting for another writer to finish
    pub async fn lock(&self) -> Result<SealLock, SealError> {
        tokio::fs::create_dir_all(&self.dir).await?;
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.dir.join(LOCK))?;
        let file =
            tokio::task::spawn_blocking(move || file.lock().map(|()| file))
                .await
                .map_err(std::io::Error::other)??;
        Ok(SealLock(file))
    }

    /// Whether `sealed/chained` exists. The pre-0.158 `sealed/enrolled`
    /// counts only once [`migrate_marker`](Self::migrate_marker) has run;
    /// until then [`Mirrored`] writes the agent marked and unsealed
    /// ([`SealFailureKind::Unmigrated`]), so a runner calls it first
    pub async fn is_enrolled(&self) -> std::io::Result<bool> {
        exists(&self.dir.join(CHAINED)).await
    }

    /// Whether the pre-0.158 `sealed/enrolled` is still here, for a dry
    /// run of [`migrate_marker`](Self::migrate_marker). Read-only
    pub async fn has_legacy_marker(&self) -> std::io::Result<bool> {
        exists(&self.dir.join(LEGACY_ENROLLED)).await
    }

    /// Replace a pre-0.158 `sealed/enrolled` with `sealed/chained`: the new
    /// marker first, then the old one removed, each made durable, so a
    /// crash at any point leaves at least one and a rerun finishes. The new
    /// marker keeps the old one's bytes and modification time, which a
    /// runner reads as when the agent enrolled. Run it before anything
    /// reads the marker
    pub async fn migrate_marker(&self) -> Result<MarkerMigration, SealError> {
        let legacy = self.dir.join(LEGACY_ENROLLED);
        let chained = self.dir.join(CHAINED);
        if !exists(&legacy).await? {
            return Ok(if exists(&chained).await? {
                MarkerMigration::Already
            } else {
                MarkerMigration::NotEnrolled
            });
        }
        let _lock = self.lock().await?;
        if !exists(&chained).await? {
            let bytes = tokio::fs::read(&legacy).await?;
            let modified = tokio::fs::metadata(&legacy).await?.modified()?;
            let tmp = self.dir.join(format!("{CHAINED}.writing"));
            let mut file =
                tokio::fs::File::create(&tmp).await?.into_std().await;
            tokio::task::spawn_blocking(move || {
                std::io::Write::write_all(&mut file, &bytes)?;
                file.set_modified(modified)?;
                file.sync_all()
            })
            .await
            .map_err(std::io::Error::other)??;
            tokio::fs::rename(&tmp, &chained).await?;
            sync_dir(&self.dir).await?;
        }
        match tokio::fs::remove_file(&legacy).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        sync_dir(&self.dir).await?;
        Ok(MarkerMigration::Migrated)
    }

    pub async fn is_refused(&self) -> std::io::Result<bool> {
        exists(&self.dir.join(REFUSED)).await
    }

    /// Mark the agent chained (`sealed/chained`): sealed saves start.
    /// Uploads are [`Enrolment::uploads`]'s
    pub async fn enroll(&self) -> std::io::Result<()> {
        write_atomic(&self.dir.join(CHAINED), b"").await
    }

    /// Block every seal until an operator clears it
    pub async fn refuse(&self, reason: &str) -> std::io::Result<()> {
        write_atomic(&self.dir.join(REFUSED), reason.as_bytes()).await
    }

    /// Clear a refusal: an operator's act, kept as `refused.cleared.<utc>`
    pub async fn clear_refusal(&self) -> std::io::Result<()> {
        let at = Utc::now().format("%Y%m%dT%H%M%S%3fZ");
        tokio::fs::rename(
            self.dir.join(REFUSED),
            self.dir.join(format!("{REFUSED}.cleared.{at}")),
        )
        .await?;
        sync_dir(&self.dir).await
    }

    pub async fn head(&self) -> Result<Option<HeadFile>, SealError> {
        read_record(self.dir.join(HEAD)).await
    }

    pub async fn read_blob(&self, sha: &Sha256Hex) -> std::io::Result<Vec<u8>> {
        tokio::fs::read(self.dir.join(BLOBS).join(sha.to_hex())).await
    }

    /// Committed items not yet uploaded, oldest first
    pub async fn outbox(&self) -> Result<Vec<OutboxItem>, SealError> {
        let next = self.head().await?.map_or(0, |h| h.next_ord);
        let mut items: Vec<OutboxItem> = self
            .items(OUTBOX, "json")
            .await?
            .into_iter()
            .filter(|i| i.ord < next)
            .collect();
        items.sort_by_key(|i| i.ord);
        Ok(items)
    }

    /// Uploaded items, oldest first
    pub async fn sent(&self) -> Result<Vec<OutboxItem>, SealError> {
        let mut items = self.items(SENT, "json").await?;
        items.sort_by_key(|i| i.ord);
        Ok(items)
    }

    async fn items(
        &self,
        sub: &str,
        ext: &str,
    ) -> Result<Vec<OutboxItem>, SealError> {
        let dir = self.dir.join(sub);
        let mut out = Vec::new();
        let mut rd = match tokio::fs::read_dir(&dir).await {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(out);
            }
            Err(e) => return Err(e.into()),
        };
        while let Some(e) = rd.next_entry().await? {
            let path = e.path();
            if path.extension().and_then(|x| x.to_str()) == Some(ext) {
                out.extend(read_record(path).await?);
            }
        }
        Ok(out)
    }

    /// Move `item`, which Agora took, from the outbox to `sent/`. Only that
    /// very entry: while the request was on its way, a rebase may have set it
    /// aside, or an adopted head begun the numbers anew. Then
    /// ([`SealError::Raced`]) nothing is moved
    pub async fn mark_sent(&self, item: &OutboxItem) -> Result<(), SealError> {
        let _lock = self.lock().await?;
        let from = self.dir.join(OUTBOX).join(ord_name(item.ord, "json"));
        let there: Option<OutboxItem> = read_record(from.clone()).await?;
        if there.is_none_or(|i| i.entry != item.entry) {
            return Err(SealError::Raced);
        }
        let sent = self.dir.join(SENT);
        tokio::fs::create_dir_all(&sent).await?;
        tokio::fs::rename(from, sent.join(ord_name(item.ord, "json"))).await?;
        sync_dir(&sent).await?;
        sync_dir(&self.dir.join(OUTBOX)).await?;
        Ok(())
    }

    /// Step 1: seal, sign and write `outbox/<ord>.tmp`. Not for a tombstone
    /// or a version stored again, which need what they are about
    /// ([`prepare_tombstone`](Self::prepare_tombstone),
    /// [`prepare_stored_again`](Self::prepare_stored_again))
    pub async fn prepare(
        &self,
        lock: &SealLock,
        keys: &SealKeys,
        policy: &KeyframePolicy,
        append: Append<'_>,
    ) -> Result<Prepared, SealError> {
        if matches!(
            append.kind,
            StateEntryKind::Deleted | StateEntryKind::Reencoded
        ) {
            return Err(VersionProblem::NoTarget.into());
        }
        self.prepare_about(lock, keys, policy, append, About::Nothing)
            .await
    }

    async fn prepare_about(
        &self,
        _lock: &SealLock,
        keys: &SealKeys,
        policy: &KeyframePolicy,
        append: Append<'_>,
        about: About<'_>,
    ) -> Result<Prepared, SealError> {
        if self.is_refused().await? {
            return Err(SealError::Refused);
        }
        let head = self.head().await?;
        let ord = head.as_ref().map_or(0, |h| h.next_ord);
        let displaced = match (&head, &append.parent) {
            (None, None) if append.kind == StateEntryKind::Genesis => None,
            (Some(h), Some(p)) if append.kind != StateEntryKind::Genesis => {
                (h.head != *p).then_some(h.head)
            }
            _ => return Err(SealError::BadParent),
        };

        // Never before the parent, whatever the clock did since
        // (`time_went_back`, the rule `verify_chain` holds a child to)
        let parent_created_at = match (&head, append.parent) {
            (_, None) => None,
            (Some(h), Some(p)) if h.head == p => Some(h.created_at),
            (_, Some(p)) => Some(
                self.created_at_of(head.as_ref(), p)
                    .await?
                    .ok_or(SealError::ParentNotFound)?,
            ),
        };

        let current = match (&head, displaced, about) {
            (Some(h), None, About::Nothing)
                if append.kind == StateEntryKind::Snapshot =>
            {
                h.keyframe.clone()
            }
            (_, _, About::Again(_, base)) => base.cloned(),
            _ => None,
        };
        // The keyframe's sealed bytes, read here; opening, compressing and
        // sealing run off the async threads (q11 takes seconds)
        let keyframe_sealed = match &current {
            Some(kf) if kf.entry.key_gen == keys.key_gen => {
                match kf.blob_sha256() {
                    Some(sha) => self.read_blob(&sha).await.ok(),
                    None => None,
                }
            }
            _ => None,
        };
        let entry = self
            .seal_entry(
                keys,
                policy,
                &append,
                parent_created_at,
                about.target(),
                current.clone().zip(keyframe_sealed),
            )
            .await?;
        let encoding = entry
            .entry
            .blob
            .as_ref()
            .map_or(BlobEncoding::Keyframe, |b| b.encoding);
        let keyframe_after = if append.kind == StateEntryKind::Deleted {
            // The next version stands on its own, whatever was erased
            None
        } else if append.kind != StateEntryKind::Snapshot {
            head.as_ref().and_then(|h| h.keyframe.clone())
        } else {
            Some(match encoding {
                BlobEncoding::Keyframe => KeyframeRef {
                    entry: entry.entry.clone(),
                    deltas: 0,
                },
                BlobEncoding::Delta { .. } => {
                    let kf = current.expect("a delta has a keyframe");
                    KeyframeRef {
                        deltas: kf.deltas + 1,
                        ..kf
                    }
                }
            })
        };
        let item = OutboxItem {
            ord,
            entry,
            plaintext_sha256: append.plaintext_sha256,
            keyframe_after,
            displaced,
            beside: false,
            erased_state: about.erased_state(),
        };

        let outbox = self.dir.join(OUTBOX);
        let tmp = outbox.join(ord_name(ord, "tmp"));
        if let Some(old) = read_record::<OutboxItem>(tmp.clone()).await? {
            // A save whose local write never came: kept, by its entry
            step().await?;
            tokio::fs::rename(&tmp, outbox.join(set_aside(&old, "abandoned")))
                .await?;
        }
        write_atomic(&tmp, &serde_json::to_vec_pretty(&item)?).await?;
        Ok(Prepared { item })
    }

    /// Seal `append` after its parent and sign the entry; its blob is written.
    /// `keyframe`: what it may be a difference against
    async fn seal_entry(
        &self,
        keys: &SealKeys,
        policy: &KeyframePolicy,
        append: &Append<'_>,
        parent_created_at: Option<i64>,
        target: Option<Sha256Hex>,
        keyframe: Option<(KeyframeRef, Vec<u8>)>,
    ) -> Result<SignedStateEntry, SealError> {
        let seq = append.parent.map_or(0, |p| p.seq + 1);
        let prev_hash = append.parent.map(|p| p.entry_hash);
        let job = SealJob {
            agent_id: self.agent_id,
            key_gen: keys.key_gen,
            seq,
            prev_hash,
            state_key: StateKey::from_bytes(Zeroizing::new(
                *keys.state_key.expose(),
            )),
            policy: *policy,
            plaintext: Zeroizing::new(append.plaintext.to_vec()),
            keyframe,
        };
        let (encoding, sealed) = tokio::task::spawn_blocking(move || job.run())
            .await
            .map_err(std::io::Error::other)?;
        let blob_sha256 = sha256(&sealed);
        let blob_path = self.dir.join(BLOBS).join(blob_sha256.to_hex());
        if !exists(&blob_path).await? {
            write_atomic(&blob_path, &sealed).await?;
        }

        let entry = StateEntry {
            agora_state_entry: STATE_ENTRY_VERSION,
            agent_id: self.agent_id,
            seq,
            created_at: {
                let now = Utc::now().timestamp_micros();
                match parent_created_at {
                    Some(p) if crate::state::chain::time_went_back(p, now) => p,
                    _ => now,
                }
            },
            state_at: append.state_at.timestamp_micros(),
            kind: append.kind,
            prev_hash,
            merged_from: Vec::new(),
            blob: Some(BlobRef {
                sha256: blob_sha256,
                size_bytes: sealed.len() as u64,
                encoding,
            }),
            target,
            key_gen: keys.key_gen,
        };
        Ok(entry.sign(&keys.signing))
    }

    /// `parent`'s `created_at`, from the head, its keyframe or an item in
    /// `outbox/` or `sent/` (set aside as displaced too)
    async fn created_at_of(
        &self,
        head: Option<&HeadFile>,
        parent: HeadRef,
    ) -> Result<Option<i64>, SealError> {
        if let Some(h) = head {
            if h.head == parent {
                return Ok(Some(h.created_at));
            }
            if let Some(kf) = &h.keyframe
                && kf.entry.seq == parent.seq
                && kf.entry.entry_hash() == parent.entry_hash
            {
                return Ok(Some(kf.entry.created_at));
            }
        }
        for (sub, ext) in
            [(OUTBOX, "json"), (SENT, "json"), (OUTBOX, "displaced")]
        {
            for item in self.items(sub, ext).await? {
                let e = &item.entry.entry;
                if e.seq == parent.seq && e.entry_hash() == parent.entry_hash {
                    return Ok(Some(e.created_at));
                }
            }
        }
        Ok(None)
    }

    /// Step 3: rename the item into the outbox and move the head
    pub async fn commit(
        &self,
        _lock: &SealLock,
        prepared: &Prepared,
    ) -> Result<HeadRef, SealError> {
        self.commit_item(&prepared.item).await
    }

    /// Whether the head is `prepared`'s entry: a commit that failed after
    /// `head.json` was written
    pub async fn is_committed(
        &self,
        prepared: &Prepared,
    ) -> Result<Option<HeadRef>, SealError> {
        let hash = prepared.item.entry.entry_hash();
        Ok(self
            .head()
            .await?
            .map(|h| h.head)
            .filter(|h| h.entry_hash == hash))
    }

    async fn commit_item(
        &self,
        item: &OutboxItem,
    ) -> Result<HeadRef, SealError> {
        let outbox = self.dir.join(OUTBOX);
        let tmp = outbox.join(ord_name(item.ord, "tmp"));
        let json = outbox.join(ord_name(item.ord, "json"));
        let hash = item.entry.entry_hash();
        // The file at this ord must be this item, or another writer's
        let on_disk = |path: PathBuf| async move {
            let there: Option<OutboxItem> = read_record(path).await?;
            Ok::<_, SealError>(there.map(|i| i.entry.entry_hash()))
        };
        match on_disk(tmp.clone()).await? {
            Some(h) if h == hash => {
                step().await?;
                tokio::fs::rename(&tmp, &json).await?;
                sync_dir(&outbox).await?;
            }
            Some(_) => return Err(SealError::Raced),
            None => {
                if on_disk(json).await? != Some(hash) {
                    return Err(SealError::Raced);
                }
            }
        }
        let old = self.head().await?;
        let head = HeadRef {
            entry_hash: hash,
            seq: item.entry.entry.seq,
        };
        let mut displaced = old
            .as_ref()
            .map(|h| h.displaced.clone())
            .unwrap_or_default();
        displaced.extend(item.displaced);
        let file = HeadFile {
            head,
            plaintext_sha256: item
                .plaintext_sha256
                .or(old.as_ref().and_then(|h| h.plaintext_sha256)),
            keyframe: item.keyframe_after.clone(),
            next_ord: item.ord + 1,
            displaced,
            created_at: item.entry.entry.created_at,
        };
        write_atomic(&self.dir.join(HEAD), &serde_json::to_vec_pretty(&file)?)
            .await?;
        if item.plaintext_sha256.is_some() {
            // A seal of the state supersedes an unsealed write before it
            match tokio::fs::remove_file(self.dir.join(SEAL_FAILED)).await {
                Ok(()) => sync_dir(&self.dir).await?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(head)
    }

    /// At start: compare the local state's hash (of the value as loaded)
    /// with the head's, and commit the newest uncommitted item that
    /// matches it
    pub async fn recover(
        &self,
        local: Option<&Sha256Hex>,
    ) -> Result<Recovery, SealError> {
        if !self.is_enrolled().await? {
            return Ok(Recovery::NotEnrolled);
        }
        let lock = self.lock().await?;
        self.recover_locked(&lock, local).await
    }

    /// [`recover`](Self::recover), holding the lock
    pub async fn recover_locked(
        &self,
        _lock: &SealLock,
        local: Option<&Sha256Hex>,
    ) -> Result<Recovery, SealError> {
        if !self.is_enrolled().await? {
            return Ok(Recovery::NotEnrolled);
        }
        let Some(head) = self.head().await? else {
            return Ok(Recovery::NoHead);
        };
        let Some(local) = local else {
            return Ok(Recovery::NoLocalState(head.head));
        };
        if head.plaintext_sha256.as_ref() == Some(local) {
            return Ok(Recovery::Intact(head.head));
        }
        let mut pending: Vec<OutboxItem> = self
            .items(OUTBOX, "json")
            .await?
            .into_iter()
            .chain(self.items(OUTBOX, "tmp").await?)
            .filter(|i| i.ord >= head.next_ord)
            .collect();
        pending.sort_by_key(|i| std::cmp::Reverse(i.ord));
        if let Some(item) = pending
            .into_iter()
            .find(|i| i.plaintext_sha256.as_ref() == Some(local))
        {
            return Ok(Recovery::Committed(self.commit_item(&item).await?));
        }
        match self.seal_failed().await? {
            Some(f) if f.local_plaintext_sha256 == *local => {
                Ok(Recovery::SealFailed(head.head, f.error))
            }
            _ => Ok(Recovery::Mismatch(head.head)),
        }
    }

    /// The last unsealed local write, if one is outstanding
    pub async fn seal_failed(&self) -> Result<Option<SealFailed>, SealError> {
        read_record(self.dir.join(SEAL_FAILED)).await
    }

    /// Record a local write that went ahead unsealed
    pub async fn record_seal_failed(
        &self,
        local_plaintext_sha256: Sha256Hex,
        error: SealFailureKind,
    ) -> Result<(), SealError> {
        let failed = SealFailed {
            at: Utc::now(),
            local_plaintext_sha256,
            error,
        };
        write_atomic(
            &self.dir.join(SEAL_FAILED),
            &serde_json::to_vec_pretty(&failed)?,
        )
        .await?;
        Ok(())
    }

    /// Delete the blobs nothing here names: an abandoned item's the head
    /// has passed, and one a crash left before its item. Never one an entry
    /// of the main line or a kept side line names (`sent/`, the outbox,
    /// `.displaced`, anything under `lost/`), whatever the server holds, so
    /// every version still opens from here. A record that doesn't parse
    /// might name any blob: then nothing is removed, with an error logged.
    /// While a fork is unresolved nothing is deleted, with an alert past
    /// [`BLOB_ALERT`] such blobs. Touches nothing outside `blobs/`.
    ///
    /// Whatever else holds, the start of a blob whose write was cut short
    /// goes, in `lost/` too: a blob is written before the record that names
    /// it, so none can name this one
    pub async fn remove_unnamed_blobs(&self) -> Result<usize, SealError> {
        let lock = self.lock().await?;
        self.sweep_unnamed(&lock).await
    }

    async fn sweep_unnamed(
        &self,
        _lock: &SealLock,
    ) -> Result<usize, SealError> {
        let mut cut_short = 0;
        for path in self.cut_short().await? {
            match tokio::fs::remove_file(path).await {
                Ok(()) => cut_short += 1,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(cut_short + self.sweep_blobs().await?)
    }

    /// Blobs whose write was cut short, here and in `lost/`: under the lock,
    /// nobody is writing one
    async fn cut_short(&self) -> Result<Vec<PathBuf>, SealError> {
        let mut dirs = vec![self.dir.join(BLOBS)];
        let mut lost = vec![self.dir.join(LOST)];
        while let Some(dir) = lost.pop() {
            for e in files_in(&dir).await? {
                if e.file_type().await?.is_dir() {
                    match e.file_name() == BLOBS {
                        true => dirs.push(e.path()),
                        false => lost.push(e.path()),
                    }
                }
            }
        }
        let mut out = Vec::new();
        for dir in dirs {
            for e in files_in(&dir).await? {
                let path = e.path();
                if path.extension().is_some_and(|x| x == WRITING) {
                    out.push(path);
                }
            }
        }
        Ok(out)
    }

    async fn sweep_blobs(&self) -> Result<usize, SealError> {
        let Some(head) = self.head().await? else {
            return Ok(0);
        };
        let named = match self.named_blobs(&head).await {
            Ok(named) => named,
            Err(Unnamed::Seal(SealError::Io(e))) => return Err(e.into()),
            // A record here that doesn't parse might name any blob
            Err(e) => {
                tracing::error!(
                    agent_id = %self.agent_id,
                    error = %e,
                    "a sealed record doesn't parse; no blob removed"
                );
                return Ok(0);
            }
        };
        // Under the lock, so no prepare is between writing a blob and its
        // item
        let blobs = self.dir.join(BLOBS);
        let mut unnamed = Vec::new();
        let mut rd = match tokio::fs::read_dir(&blobs).await {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        while let Some(e) = rd.next_entry().await? {
            let Some(sha) = e
                .file_name()
                .to_str()
                .and_then(|n| n.parse::<Sha256Hex>().ok())
            else {
                continue;
            };
            if !named.contains(&sha) {
                unnamed.push(e.path());
            }
        }
        if !head.displaced.is_empty() {
            if unnamed.len() > BLOB_ALERT {
                tracing::error!(
                    agent_id = %self.agent_id,
                    unnamed = unnamed.len(),
                    forks = head.displaced.len(),
                    "unnamed sealed blobs held for an unresolved fork"
                );
            }
            return Ok(0);
        }
        let mut removed = 0;
        for path in unnamed {
            match tokio::fs::remove_file(path).await {
                Ok(()) => removed += 1,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        if removed > 0 {
            sync_dir(&blobs).await?;
        }
        Ok(removed)
    }

    /// Every blob an entry here names, but an abandoned item's the head
    /// has passed
    async fn named_blobs(
        &self,
        head: &HeadFile,
    ) -> Result<HashSet<Sha256Hex>, Unnamed> {
        let lost = lost_records(&self.dir.join(LOST)).await?;
        let mut named: HashSet<Sha256Hex> =
            lost.items.iter().flat_map(item_blobs).collect();
        named.extend(lost.keyframes);
        for ext in ["json", "lost"] {
            for item in self.items(SENT, ext).await? {
                named.extend(item_blobs(&item));
            }
        }
        for ext in ["json", "tmp", "displaced"] {
            for item in self.items(OUTBOX, ext).await? {
                named.extend(item_blobs(&item));
            }
        }
        for item in self.items(OUTBOX, "abandoned").await? {
            if item.ord >= head.next_ord {
                named.extend(item_blobs(&item));
            }
        }
        named.extend(head.keyframe.as_ref().and_then(|k| k.blob_sha256()));
        Ok(named)
    }

    /// What is held back from the server
    pub async fn held(&self) -> Result<Held, SealError> {
        let mut held = Held {
            outbox_items: self.outbox().await?.len(),
            displaced: self.head().await?.map_or(0, |h| h.displaced.len()),
            ..Held::default()
        };
        if let Ok(mut rd) = tokio::fs::read_dir(self.dir.join(BLOBS)).await {
            while let Some(e) = rd.next_entry().await? {
                held.blobs += 1;
                held.blob_bytes += e.metadata().await?.len();
            }
        }
        Ok(held)
    }

    /// Every item recorded here, on whatever line and in `lost/` too; and
    /// `lost/`'s copies of blobs, by directory. With `uncommitted`, those of
    /// saves never finished as well
    async fn items_here(
        &self,
        uncommitted: bool,
    ) -> Result<(Vec<OutboxItem>, Vec<PathBuf>), SealError> {
        let lost = lost_records(&self.dir.join(LOST)).await?;
        let mut items = lost.items;
        for (sub, ext) in [
            (SENT, "json"),
            (SENT, "lost"),
            (OUTBOX, "json"),
            (OUTBOX, "displaced"),
        ] {
            items.extend(self.items(sub, ext).await?);
        }
        if uncommitted {
            for ext in ["tmp", "abandoned"] {
                items.extend(self.items(OUTBOX, ext).await?);
            }
        }
        Ok((items, lost.blob_dirs))
    }

    /// The entries of [`items_here`](Self::items_here), each once, oldest
    /// first
    async fn entries_here(
        &self,
        uncommitted: bool,
    ) -> Result<(Vec<SignedStateEntry>, Vec<PathBuf>), SealError> {
        let (items, blob_dirs) = self.items_here(uncommitted).await?;
        let mut seen = HashSet::new();
        let mut out: Vec<SignedStateEntry> = items
            .into_iter()
            .map(|i| i.entry)
            .filter(|e| seen.insert(e.entry_hash()))
            .collect();
        out.sort_by_key(|e| e.entry.seq);
        Ok((out, blob_dirs))
    }

    /// The tombstones recorded here whose version `line` still holds: ones
    /// that waited when the line was rebased, or that Agora lost with a
    /// restored database. [`rebase_onto`](Self::rebase_onto) writes them
    /// again; after it, any left mean that it was cut short. One per version,
    /// the last one made
    pub async fn owed_tombstones(
        &self,
        line: &[SignedStateEntry],
    ) -> Result<Vec<SignedStateEntry>, SealError> {
        let versions = Versions::of(line);
        let mut by_target: BTreeMap<String, SignedStateEntry> = BTreeMap::new();
        for e in self.entries_here(false).await?.0 {
            let Some(target) = e.entry.target.filter(|t| {
                e.entry.kind == StateEntryKind::Deleted
                    && versions.get(t).is_some()
                    && !versions.is_erased(t)
            }) else {
                continue;
            };
            let last = by_target
                .entry(target.to_hex())
                .or_insert_with(|| e.clone());
            if e.entry.created_at >= last.entry.created_at {
                *last = e;
            }
        }
        let mut out: Vec<_> = by_target.into_values().collect();
        out.sort_by_key(|e| e.entry.seq);
        Ok(out)
    }

    /// The [`owed_tombstones`](Self::owed_tombstones) of `line`, in an order
    /// they can be written in after `head` (and after a state sealed first,
    /// with `state_first`), with what each needs written before it. Every act
    /// is checked as when it was first written. Writes nothing
    async fn owed(
        &self,
        keys: &SealKeys,
        line: &[SignedStateEntry],
        head: HeadRef,
        state_first: bool,
        signed_again: &[(SealedStateAct, EraseLeave)],
        site: &PasskeySite,
    ) -> Result<Vec<Owed>, ReopenError> {
        let owed = self.owed_tombstones(line).await?;
        let mut among = line.to_vec();
        if !owed.is_empty() {
            among.extend(self.entries_here(false).await?.0);
        }
        let mut waiting = Vec::new();
        for tombstone in owed {
            let Some(target) = tombstone.entry.target else {
                continue;
            };
            let again = signed_again.iter().map(|(a, _)| a).find(|a| {
                matches!(&a.act().deed, Deed::Erase { versions }
                    if versions.contains(&target))
            });
            let act = match again {
                Some(act) => act.clone(),
                None => self.open_tombstone(keys, &tombstone.entry).await?,
            };
            act.signed().verify(site)?;
            waiting.push(Waiting {
                target,
                act,
                // What it was written after: where each version was read from
                // once it stood is what was compared then. Then where any
                // other tombstone of this version left them: it may stand on
                // a line that never had one of them
                then: std::iter::once(&tombstone)
                    .chain(among.iter().filter(|e| {
                        e.entry.kind == StateEntryKind::Deleted
                            && e.entry.target == Some(target)
                    }))
                    .filter_map(|t| line_to(&among, t))
                    .map(|l| Versions::of(&l))
                    .collect(),
            });
        }
        let on_line = Versions::of(line);
        self.plan(keys, &among, &on_line, head, state_first, waiting, None)
            .await
    }

    /// In which order `waiting` can be written after `head`, and what must be
    /// stored again before each. `on_line` is the line's versions, `among` the
    /// entries they are looked up in, `state_first` whether a snapshot is
    /// written before all of them, and `lines`, where they were read, the last
    /// place to look for what a version says. Writes nothing
    #[allow(clippy::too_many_arguments)]
    async fn plan(
        &self,
        keys: &SealKeys,
        among: &[SignedStateEntry],
        on_line: &Versions,
        head: HeadRef,
        state_first: bool,
        mut waiting: Vec<Waiting>,
        lines: Option<&aside::Known>,
    ) -> Result<Vec<Owed>, ReopenError> {
        let states = self.states_here().await?;
        let mut versions = on_line.clone();
        let mut at = head;
        // Each entry to come, as the rules will see it. Its content's hash
        // only has to be its own
        let mut follow = |versions: &mut Versions, kind, target| {
            let blob = sha256(format!("to come {}", at.seq).as_bytes());
            let whole = BlobEncoding::Keyframe;
            let e = self.probe(at, kind, target, whole, blob);
            at = HeadRef {
                entry_hash: e.entry_hash(),
                seq: e.seq,
            };
            versions.add(at.entry_hash, &e)
        };
        if state_first {
            follow(&mut versions, StateEntryKind::Snapshot, None)
                .map_err(SealError::from)?;
        }
        let mut out = Vec::new();
        while !waiting.is_empty() {
            // One that no other waiting version is read through, whether that
            // would be left with no place or only move: its own tombstone goes
            // first, and it is neither stored again nor compared, for its
            // content may be gone already
            let next = waiting
                .iter()
                .position(|w| {
                    !versions.read_through(&w.target).iter().any(|h| {
                        waiting.iter().any(|o| o.target == h.entry_hash)
                    })
                })
                .unwrap_or(0);
            let Waiting { target, act, then } = waiting.remove(next);
            let state = match states.get(&target) {
                Some(state) => Some(*state),
                None => {
                    let places = std::iter::once(on_line)
                        .chain(&then)
                        .filter_map(|v| v.copy_of(&target));
                    let said = self.said(keys, among, places).await;
                    said.ok().and_then(|p| sealed_state_hash(&p).ok())
                }
            };
            let mut again = Vec::new();
            let stranded = versions
                .stranded_by_erasing(&target)
                .into_iter()
                .map(|h| (h.entry_hash, None));
            let moved = versions
                .moved_by_erasing(&target)
                .into_iter()
                .map(|(version, _, to)| (version, Some(to)));
            for (version, to) in stranded.chain(moved).collect::<Vec<_>>() {
                // This line's place, then the others': the version's own
                // entry before a copy
                let mut others: Vec<&SealedCopy> =
                    then.iter().filter_map(|v| v.copy_of(&version)).collect();
                others.sort_by_key(|c| c.entry.entry_hash != version);
                let places =
                    on_line.copy_of(&version).into_iter().chain(others);
                let entry = entry_of(among, &version)?;
                let said = match (self.said(keys, among, places).await, lines) {
                    (Err(_), Some(lines)) => self
                        .read_anywhere(keys, lines, &version)
                        .await
                        .map(|(.., said)| said),
                    (said, _) => said,
                };
                let said = said.map_err(|why| ReopenError::Stuck {
                    version: HeadRef {
                        entry_hash: version,
                        seq: entry.seq,
                    },
                    why,
                })?;
                // Already there, and the same
                if let Some(to) = to
                    && let Ok(there) =
                        self.copy_plaintext(keys, among, &to).await
                    && there == said
                {
                    continue;
                }
                again.push((version, said, state_at_of(entry)));
                follow(&mut versions, StateEntryKind::Reencoded, Some(version))
                    .map_err(SealError::from)?;
            }
            follow(&mut versions, StateEntryKind::Deleted, Some(target))
                .map_err(SealError::from)?;
            out.push(Owed {
                target,
                state,
                act,
                again,
            });
        }
        Ok(out)
    }

    /// What a version says, from the first of `places` whose content is
    /// here. Each is where a line reads it from, so any will do
    async fn said(
        &self,
        keys: &SealKeys,
        among: &[SignedStateEntry],
        places: impl Iterator<Item = &SealedCopy> + Send,
    ) -> Result<Zeroizing<Vec<u8>>, OpenError> {
        let mut failed = OpenError::NotAVersion;
        for place in places {
            match self.copy_plaintext(keys, among, place).await {
                Ok(plaintext) => return Ok(plaintext),
                Err(e) => failed = e,
            }
        }
        Err(failed)
    }

    /// Resolve a fork for the operator (sealed-accept): set every outbox
    /// item aside as `.displaced` (kept, with its blob), and seal `local`
    /// (a value as loaded) as a keyframe child of `line`'s last entry. `line`
    /// is the server's, which the caller verified. Clear a refusal first.
    ///
    /// **No tombstone is dropped**: one whose version `line` still holds
    /// ([`owed_tombstones`](Self::owed_tombstones)) is written again after
    /// the state, with the operator's act as it was signed, and before it
    /// each version that needs storing again, from the copies here. Where
    /// that can't be done nothing is changed, and the error says why: a blob
    /// that only Agora has can be put back first
    /// ([`put_back_blob`](Self::put_back_blob)). `site` is where a passkey
    /// must have signed
    pub async fn rebase_onto(
        &self,
        lock: &SealLock,
        keys: &SealKeys,
        line: &[SignedStateEntry],
        local: &serde_json::Value,
        site: &PasskeySite,
    ) -> Result<HeadRef, ReopenError> {
        self.rebase(lock, keys, line, local, &[], site).await
    }

    /// [`rebase_onto`](Self::rebase_onto), where the operator signed erases
    /// again: `acts` stand in for the recorded act of every tombstone whose
    /// version they name. For a tombstone Agora refuses because its key was
    /// revoked since ([`ActWaits::NotAuthorised`]): `line` is Agora's, and
    /// the waiting tombstones are written again after it, under the new act.
    ///
    /// **`acts` are the newly signed ones only, each with Agora's answer to
    /// it** ([`EraseLeave::ask`]); without that nothing is written
    /// ([`SealError::NotAsked`], or [`SealError::AskAgora`] where nobody was
    /// asked, for `line` is Agora's). Every other act, one Agora took before or
    /// one that only waits, is recorded here and written again as it was. It
    /// needs no answer and isn't passed.
    ///
    /// **Until it returns, run it again with the same acts**, whatever cut it
    /// short: it begins anew from Agora's line and what is recorded here, so
    /// how far it got doesn't matter, but only the caller still has the acts
    ///
    /// [`ActWaits::NotAuthorised`]: crate::client::ActWaits::NotAuthorised
    pub async fn rebase_with_acts(
        &self,
        lock: &SealLock,
        keys: &SealKeys,
        line: &[SignedStateEntry],
        local: &serde_json::Value,
        acts: &[(SealedStateAct, EraseLeave)],
        site: &PasskeySite,
    ) -> Result<HeadRef, ReopenError> {
        let head = line.last().map(aside::head_of).ok_or(SealError::NoHead)?;
        for (act, leave) in acts {
            leave.ensure_for(act, Some(head))?;
            self.erase_named(act, site)?;
        }
        self.rebase(lock, keys, line, local, acts, site).await
    }

    async fn rebase(
        &self,
        lock: &SealLock,
        keys: &SealKeys,
        line: &[SignedStateEntry],
        local: &serde_json::Value,
        signed_again: &[(SealedStateAct, EraseLeave)],
        site: &PasskeySite,
    ) -> Result<HeadRef, ReopenError> {
        let server_head = line.last().ok_or(SealError::NoHead)?;
        let parent = HeadRef {
            entry_hash: server_head.entry_hash(),
            seq: server_head.entry.seq,
        };
        let owed = self
            .owed(keys, line, parent, true, signed_again, site)
            .await?;
        self.clear_outbox(line).await?;
        let old = self.head().await?;
        let next_ord = old.as_ref().map_or(0, |h| h.next_ord);
        let based = HeadFile {
            head: parent,
            plaintext_sha256: None,
            keyframe: None,
            next_ord,
            displaced: Vec::new(),
            created_at: server_head.entry.created_at,
        };
        write_atomic(
            &self.dir.join(HEAD),
            &serde_json::to_vec_pretty(&based).map_err(SealError::from)?,
        )
        .await
        .map_err(SealError::from)?;
        let plaintext = codec::plaintext(local);
        let prepared = self
            .prepare(
                lock,
                keys,
                &KeyframePolicy::default(),
                Append {
                    kind: StateEntryKind::Snapshot,
                    plaintext: &plaintext,
                    plaintext_sha256: Some(sha256(&plaintext)),
                    state_at: Utc::now(),
                    parent: Some(parent),
                },
            )
            .await?;
        let head = self.commit(lock, &prepared).await?;
        self.write_planned(lock, keys, head, owed).await
    }

    /// Empty the outbox for a rebase onto `line`, Agora's: what is on it goes
    /// to `sent/`, for Agora took it, whether or not its answer got here. The
    /// rest is set aside, from the last back: cut short, what is left still
    /// follows on from Agora's line
    async fn clear_outbox(
        &self,
        line: &[SignedStateEntry],
    ) -> Result<(), SealError> {
        let taken: HashSet<Sha256Hex> =
            line.iter().map(SignedStateEntry::entry_hash).collect();
        let (outbox, sent) = (self.dir.join(OUTBOX), self.dir.join(SENT));
        let mut waits = self.items(OUTBOX, "json").await?;
        waits.sort_by_key(|i| std::cmp::Reverse(i.ord));
        let waits = waits.iter().map(|i| (i, ord_name(i.ord, "json")));
        // Set aside by a rebase onto a line that didn't have it yet
        let aside = self.items(OUTBOX, "displaced").await?;
        let aside = aside
            .iter()
            .filter(|i| taken.contains(&i.entry.entry_hash()))
            .map(|i| (i, set_aside(i, "displaced")));
        for (item, name) in waits.chain(aside) {
            let to = match taken.contains(&item.entry.entry_hash()) {
                true => {
                    tokio::fs::create_dir_all(&sent).await?;
                    sent.join(set_aside(item, "json"))
                }
                false => outbox.join(set_aside(item, "displaced")),
            };
            step().await?;
            tokio::fs::rename(outbox.join(name), to).await?;
        }
        for dir in [&sent, &outbox] {
            if exists(dir).await? {
                sync_dir(dir).await?;
            }
        }
        Ok(())
    }

    /// Write on the line kept here the tombstones it lacks, after its head:
    /// what [`rebase_onto`](Self::rebase_onto) does after the state, with no
    /// state sealed and nothing in the outbox set aside. For two lines that
    /// each hold an erase, once the operator chose one of them. Returns the
    /// new head, or the one there was if nothing is
    /// [owed](Self::owed_tombstones). `line` is the main line to the local
    /// head, which the caller verified; `site` is where a passkey must have
    /// signed.
    ///
    /// A version read through one to be erased is stored again first, from
    /// this line where it opens here, else from where the tombstone's own line
    /// reads it. Everything is worked out before anything is written, so
    /// where that fails nothing changed: [`ReopenError::Stuck`] names a
    /// version that doesn't open, and a line whose newest state is owed a
    /// tombstone is refused ([`VersionProblem::NewestState`]), for a state
    /// has to follow it.
    ///
    /// Run it again after a crash, with the line as it is then: each entry is
    /// committed whole or not at all, and what is there isn't written twice.
    /// The content goes with
    /// [`remove_erased_blobs`](Self::remove_erased_blobs)
    pub async fn write_owed(
        &self,
        lock: &SealLock,
        keys: &SealKeys,
        line: &[SignedStateEntry],
        site: &PasskeySite,
    ) -> Result<HeadRef, ReopenError> {
        let (head, _) = self.line_here(line).await?;
        let owed = self.owed(keys, line, head, false, &[], site).await?;
        self.write_planned(lock, keys, head, owed).await
    }

    /// Write what [`plan`](Self::plan) worked out after `head`, the local one
    async fn write_planned(
        &self,
        lock: &SealLock,
        keys: &SealKeys,
        mut head: HeadRef,
        owed: Vec<Owed>,
    ) -> Result<HeadRef, ReopenError> {
        for Owed {
            target,
            state,
            act,
            again,
        } in owed
        {
            for (version, plaintext, state_at) in again {
                let p = self
                    .seal_about(
                        lock,
                        keys,
                        head,
                        StateEntryKind::Reencoded,
                        &plaintext,
                        state_at,
                        About::Again(version, None),
                    )
                    .await?;
                head = self.commit(lock, &p).await?;
            }
            let p = self
                .seal_about(
                    lock,
                    keys,
                    head,
                    StateEntryKind::Deleted,
                    &act.plaintext(),
                    Utc::now(),
                    About::Erased(target, state),
                )
                .await?;
            head = self.commit(lock, &p).await?;
        }
        Ok(head)
    }

    /// Seal and commit whatever it is given as the next entry, checking none
    /// of the rules: what a dishonest holder of the agent's key could write
    #[cfg(test)]
    pub(in crate::state) async fn append_unchecked(
        &self,
        keys: &SealKeys,
        kind: StateEntryKind,
        target: Option<Sha256Hex>,
        plaintext: &[u8],
    ) -> HeadRef {
        let lock = self.lock().await.unwrap();
        let head = self.head().await.unwrap().unwrap().head;
        let about = target.map_or(About::Nothing, About::Whole);
        let now = Utc::now();
        let p = self
            .seal_about(&lock, keys, head, kind, plaintext, now, about)
            .await
            .unwrap();
        self.commit(&lock, &p).await.unwrap()
    }

    /// Start a chain with its genesis
    pub async fn genesis(
        &self,
        keys: &SealKeys,
        origin: &GenesisOrigin,
        state_at: DateTime<Utc>,
    ) -> Result<HeadRef, SealError> {
        let lock = self.lock().await?;
        let plaintext = canonical_json(&serde_json::to_value(origin)?);
        let prepared = self
            .prepare(
                &lock,
                keys,
                &KeyframePolicy::default(),
                Append {
                    kind: StateEntryKind::Genesis,
                    plaintext: &plaintext,
                    plaintext_sha256: None,
                    state_at,
                    parent: None,
                },
            )
            .await?;
        self.commit(&lock, &prepared).await
    }

    /// Append a state with no local write of its own: a backfilled
    /// archive, an `archived_prior` copy, or the current state at
    /// enrolment or after a refusal is cleared. `state` is a value as
    /// loaded, whose hash a later load will match
    pub async fn append_state(
        &self,
        keys: &SealKeys,
        policy: &KeyframePolicy,
        kind: StateEntryKind,
        state: &serde_json::Value,
        state_at: DateTime<Utc>,
    ) -> Result<HeadRef, SealError> {
        let lock = self.lock().await?;
        let head = self.head().await?.ok_or(SealError::NoHead)?;
        let plaintext = codec::plaintext(state);
        let plaintext_sha256 =
            (kind == StateEntryKind::Snapshot).then(|| sha256(&plaintext));
        let prepared = self
            .prepare(
                &lock,
                keys,
                policy,
                Append {
                    kind,
                    plaintext: &plaintext,
                    plaintext_sha256,
                    state_at,
                    parent: Some(head.head),
                },
            )
            .await?;
        self.commit(&lock, &prepared).await
    }

    /// Open the state a sealed snapshot holds, for a restore or a check.
    /// Its blob (and a delta's keyframe's) must still be local
    pub async fn open_state(
        &self,
        keys: &SealKeys,
        entry: &StateEntry,
        keyframe: Option<&StateEntry>,
    ) -> Result<serde_json::Value, OpenError> {
        let blob = entry.blob.as_ref().ok_or(OpenError::NoBlob)?;
        let dict = match blob.encoding {
            BlobEncoding::Keyframe => None,
            BlobEncoding::Delta { base } => {
                let kf = keyframe
                    .filter(|k| k.entry_hash() == base)
                    .ok_or(OpenError::WrongBase)?;
                Some(self.open_plaintext(keys, kf, None).await?)
            }
        };
        let plaintext = self
            .open_plaintext(keys, entry, dict.as_deref().map(|d| &d[..]))
            .await?;
        let mut envelope: serde_json::Value =
            serde_json::from_slice(&plaintext)?;
        Ok(envelope.get_mut("state").ok_or(OpenError::NoBlob)?.take())
    }

    /// Open `version` (its own entry's hash) of `line`, a line the caller
    /// verified, from where it is read now ([`Versions::copy_of`]). Its blob,
    /// and its keyframe's, must be local
    pub async fn open_version(
        &self,
        keys: &SealKeys,
        line: &[SignedStateEntry],
        version: &Sha256Hex,
    ) -> Result<OpenedState, OpenError> {
        let versions = Versions::of(line);
        let known = versions.get(version).ok_or(OpenError::NotAVersion)?;
        if let Some(tombstone) = known.erased_by {
            return Err(OpenError::Erased(tombstone));
        }
        let copy = versions.copy_of(version).ok_or(OpenError::NoBlob)?;
        let plaintext = self.copy_plaintext(keys, line, copy).await?;
        OpenedState::read(entry_of(line, version)?, &plaintext, copy)
    }

    /// The sealed plaintext of one place a version is stored in, its entries
    /// looked up in `among`
    async fn copy_plaintext(
        &self,
        keys: &SealKeys,
        among: &[SignedStateEntry],
        copy: &SealedCopy,
    ) -> Result<Zeroizing<Vec<u8>>, OpenError> {
        let dict = match copy.base {
            None => None,
            Some(base) => Some(
                self.open_plaintext(keys, entry_of(among, &base)?, None)
                    .await?,
            ),
        };
        self.open_plaintext(
            keys,
            entry_of(among, &copy.entry.entry_hash)?,
            dict.as_deref().map(|d| &d[..]),
        )
        .await
    }

    /// Open the act a tombstone holds. That it is about this entry is
    /// checked; its signature, and whose key that is, are the caller's
    /// ([`SignedStateAct::verify`]). Its blob must be local
    ///
    /// [`SignedStateAct::verify`]: super::acts::SignedStateAct::verify
    pub async fn open_tombstone(
        &self,
        keys: &SealKeys,
        tombstone: &StateEntry,
    ) -> Result<SealedStateAct, OpenError> {
        let plaintext = self.open_plaintext(keys, tombstone, None).await?;
        let act = SealedStateAct::from_plaintext(&plaintext)?;
        act.signed().fits(tombstone)?;
        Ok(act)
    }

    /// Whether `again`, a `reencoded` entry of `line`, holds byte for byte
    /// what the version it is about is read as without it. Only while both
    /// still open: once the version's own base is erased, nobody can check
    pub async fn check_reencoded(
        &self,
        keys: &SealKeys,
        line: &[SignedStateEntry],
        again: &Sha256Hex,
    ) -> Result<bool, OpenError> {
        let entry = entry_of(line, again)?;
        let version = entry
            .target
            .filter(|_| entry.kind == StateEntryKind::Reencoded)
            .ok_or(OpenError::NotAVersion)?;
        let versions = Versions::of(line);
        let copies = versions
            .get(&version)
            .ok_or(OpenError::NotAVersion)?
            .copies();
        let copy = copies
            .iter()
            .find(|c| c.entry.entry_hash == *again)
            .ok_or(OpenError::NotAVersion)?;
        let read = versions.copy_of(&version).ok_or(OpenError::NoBlob)?;
        if read == copy {
            return Err(OpenError::NothingToCompare);
        }
        Ok(self.copy_plaintext(keys, line, read).await?
            == self.copy_plaintext(keys, line, copy).await?)
    }

    /// Whether `version`, brought back, has the state of the version it says
    /// it came from. Only while that one still opens:
    /// [`OpenError::Erased`] once it doesn't
    pub async fn check_brought_back(
        &self,
        keys: &SealKeys,
        line: &[SignedStateEntry],
        version: &Sha256Hex,
    ) -> Result<bool, OpenError> {
        let from = entry_of(line, version)?
            .target
            .ok_or(OpenError::NotAVersion)?;
        let was = self.open_version(keys, line, &from).await?.state;
        let is = self.open_version(keys, line, version).await?.state;
        // As `prepare_brought_back` wrote it, and then as it was read: a
        // float may change each time
        Ok(as_reloaded(&as_reloaded(&was)?)? == is || was == is)
    }

    /// `line`'s versions, if it ends at the local head
    async fn line_here(
        &self,
        line: &[SignedStateEntry],
    ) -> Result<(HeadRef, Versions), SealError> {
        let head = self.head().await?.ok_or(SealError::NoHead)?.head;
        if line.last().map(SignedStateEntry::entry_hash)
            != Some(head.entry_hash)
        {
            return Err(SealError::NotTheLine);
        }
        Ok((head, Versions::of(line)))
    }

    /// An entry of `kind` about `target` that would follow `head`, for
    /// [`Versions`]' rules, which look only at its shape: its content isn't
    /// sealed yet. `blob` stands for it
    fn probe(
        &self,
        head: HeadRef,
        kind: StateEntryKind,
        target: Option<Sha256Hex>,
        encoding: BlobEncoding,
        blob: Sha256Hex,
    ) -> StateEntry {
        StateEntry {
            agora_state_entry: STATE_ENTRY_VERSION,
            agent_id: self.agent_id,
            seq: head.seq + 1,
            created_at: 0,
            state_at: 0,
            kind,
            prev_hash: Some(head.entry_hash),
            merged_from: Vec::new(),
            blob: Some(BlobRef {
                sha256: blob,
                size_bytes: 0,
                encoding,
            }),
            target,
            key_gen: 0,
        }
    }

    /// The versions `act` erases, if it is this agent's, may be signed today
    /// and is
    fn erase_named<'a>(
        &self,
        act: &'a SealedStateAct,
        site: &PasskeySite,
    ) -> Result<&'a [Sha256Hex], ActError> {
        act.act().check()?;
        act.signed().verify(site)?;
        let Deed::Erase { versions } = &act.act().deed else {
            return Err(ActError::AnotherDeed);
        };
        if act.act().agent_id != self.agent_id {
            return Err(ActError::AnotherAgent);
        }
        Ok(versions)
    }

    /// Whether the line allows an entry of `kind` about `target` next
    fn allowed(
        &self,
        versions: &Versions,
        head: HeadRef,
        kind: StateEntryKind,
        target: Sha256Hex,
        encoding: BlobEncoding,
    ) -> Result<(), SealError> {
        let blob = Sha256Hex::from([0; 32]);
        let probe = self.probe(head, kind, Some(target), encoding, blob);
        Ok(versions.check(&probe)?)
    }

    /// **For an operator's erase.** Step 1 of one version's tombstone: `act`
    /// is what the operator signed, and names it; `site` is where a passkey
    /// must have signed. `line` is the main line to the local head, which the
    /// caller verified. [`commit`](Self::commit) is step 2, under the same
    /// lock; the content itself goes only with
    /// [`remove_erased_blobs`](Self::remove_erased_blobs).
    ///
    /// Refused ([`SealError::NotTheSame`]) where a version that would be read
    /// from another place says something else there. Whoever holds the agent's
    /// key can write such an entry, and this is the last moment anybody can
    /// tell; it takes both places' blobs, locally. Storing the version again
    /// first settles it: [`to_store_again`](Self::to_store_again) says which.
    ///
    /// Refused too ([`SealError::SetAside`]) while a version on a set-aside
    /// line is read through this one: [`erase_set_aside`](Self::erase_set_aside)
    /// comes first. `aside` is [`set_aside`](Self::set_aside)'s, read under
    /// this lock and after that. And ([`SealError::NotBelieved`]) while it has
    /// records that don't verify, unless the operator goes on without them
    /// ([`SetAside::go_on_without`]). `leave` as in
    /// [`erase_set_aside`](Self::erase_set_aside)
    #[allow(clippy::too_many_arguments)]
    pub async fn prepare_tombstone(
        &self,
        lock: &SealLock,
        keys: &SealKeys,
        line: &[SignedStateEntry],
        aside: &SetAside,
        leave: &EraseLeave,
        act: &SealedStateAct,
        site: &PasskeySite,
        version: Sha256Hex,
    ) -> Result<Prepared, ReopenError> {
        let (head, versions) = self.line_here(line).await?;
        leave.ensure_for(act, self.agora_holds(line).await?.last().copied())?;
        if !self.erase_named(act, site)?.contains(&version) {
            return Err(ActError::AnotherVersion.into());
        }
        aside.ensure_believed()?;
        let depending = self.set_aside_depending(line, aside, &version);
        if !depending.is_empty() {
            return Err(SealError::SetAside(depending).into());
        }
        self.allowed(
            &versions,
            head,
            StateEntryKind::Deleted,
            version,
            BlobEncoding::Keyframe,
        )?;
        for (moved, _, then) in versions.moved_by_erasing(&version) {
            if self.said_anywhere(keys, line, aside, &moved).await?
                != self.copy_plaintext(keys, line, &then).await?
            {
                return Err(SealError::NotTheSame {
                    seq: versions.get(&moved).map_or(0, |v| v.head.seq),
                    again: then.entry.seq,
                }
                .into());
            }
        }
        let state = match self.states_here().await?.get(&version) {
            Some(state) => Some(*state),
            None => self
                .said_anywhere(keys, line, aside, &version)
                .await
                .ok()
                .and_then(|p| sealed_state_hash(&p).ok()),
        };
        Ok(self
            .seal_about(
                lock,
                keys,
                head,
                StateEntryKind::Deleted,
                &act.plaintext(),
                Utc::now(),
                About::Erased(version, state),
            )
            .await?)
    }

    /// The versions to store again
    /// ([`prepare_stored_again`](Self::prepare_stored_again)) before
    /// `version` can be erased, oldest first: those it would leave with no
    /// place to be read from, and those whose place then says something else
    /// or isn't here to compare. One the operator's act names as well must
    /// have its own tombstone first ([`Versions::erase_order`]), or it is
    /// listed here for nothing
    pub async fn to_store_again(
        &self,
        keys: &SealKeys,
        line: &[SignedStateEntry],
        aside: &SetAside,
        version: &Sha256Hex,
    ) -> Result<Vec<HeadRef>, OpenError> {
        let versions = Versions::of(line);
        let mut out = versions.stranded_by_erasing(version);
        for (moved, _, then) in versions.moved_by_erasing(version) {
            let now = self.said_anywhere(keys, line, aside, &moved).await?;
            let same = self
                .copy_plaintext(keys, line, &then)
                .await
                .is_ok_and(|then| then == now);
            if !same && let Some(v) = versions.get(&moved) {
                out.push(v.head);
            }
        }
        out.sort_by_key(|h| h.seq);
        Ok(out)
    }

    /// [`prepare_about`](Self::prepare_about) for an entry that isn't a
    /// state's
    #[allow(clippy::too_many_arguments)]
    async fn seal_about(
        &self,
        lock: &SealLock,
        keys: &SealKeys,
        parent: HeadRef,
        kind: StateEntryKind,
        plaintext: &[u8],
        state_at: DateTime<Utc>,
        about: About<'_>,
    ) -> Result<Prepared, SealError> {
        self.prepare_about(
            lock,
            keys,
            &KeyframePolicy::default(),
            Append {
                kind,
                plaintext,
                plaintext_sha256: None,
                state_at,
                parent: Some(parent),
            },
            about,
        )
        .await
    }

    /// **For an operator's bringing back.** Step 1 of making the version
    /// `act` names the newest again: opened here, so it is that version and
    /// no other, and returned for the caller to write to the local store
    /// between this and [`commit`](Self::commit), as a save does. `line` as
    /// in [`prepare_tombstone`](Self::prepare_tombstone)
    pub async fn prepare_brought_back(
        &self,
        lock: &SealLock,
        keys: &SealKeys,
        line: &[SignedStateEntry],
        act: &SealedStateAct,
        site: &PasskeySite,
    ) -> Result<(Prepared, serde_json::Value), ReopenError> {
        act.act().check()?;
        act.signed().verify(site)?;
        let Deed::BringBack { version, after } = act.act().deed else {
            return Err(ActError::AnotherDeed.into());
        };
        if act.act().agent_id != self.agent_id {
            return Err(ActError::AnotherAgent.into());
        }
        let (head, versions) = self.line_here(line).await?;
        if after != head.entry_hash {
            return Err(ActError::AnotherPlace.into());
        }
        self.allowed(
            &versions,
            head,
            StateEntryKind::Snapshot,
            version,
            BlobEncoding::Keyframe,
        )?;
        let opened = self.open_version(keys, line, &version).await?;
        let state = as_reloaded(&opened.state).map_err(SealError::from)?;
        let prepared = self
            .prepare_about(
                lock,
                keys,
                &KeyframePolicy::default(),
                Append {
                    kind: StateEntryKind::Snapshot,
                    plaintext: &codec::plaintext_brought_back(&state, act),
                    // As for any state: a load compares the state's own hash
                    plaintext_sha256: Some(plaintext_hash(&state)),
                    state_at: Utc::now(),
                    parent: Some(head),
                },
                About::Whole(version),
            )
            .await?;
        Ok((prepared, state))
    }

    /// Put back a blob that is only on Agora now (sent and pruned before
    /// 0.158, or saved by another runner), so its version opens from here.
    /// `sealed` must hash to a blob that a version of `line` names and no
    /// tombstone on it stands for. `line` is one the caller verified: the
    /// main line, or the one about to be rebased onto. What a rebase then
    /// erases again goes with
    /// [`remove_erased_blobs`](Self::remove_erased_blobs)
    pub async fn put_back_blob(
        &self,
        _lock: &SealLock,
        line: &[SignedStateEntry],
        sealed: &[u8],
    ) -> Result<(), SealError> {
        let versions = Versions::of(line);
        let sha = sha256(sealed);
        let held = versions
            .iter()
            .filter(|v| v.erased_by.is_none())
            .any(|v| v.blobs().any(|b| b == sha));
        if !held {
            return Err(VersionProblem::NotAVersion.into());
        }
        let path = self.dir.join(BLOBS).join(sha.to_hex());
        if !exists(&path).await? {
            write_atomic(&path, sealed).await?;
        }
        Ok(())
    }

    /// **Before an operator's erase** of the keyframe that `version` is a
    /// difference against. Step 1 of storing it again, byte for byte:
    /// against `base` (the last one stored again whole, say) where that is
    /// smaller, else whole. What it says is read from `line` where it opens
    /// there, else from a set-aside one. `line` and `aside` as in
    /// [`prepare_tombstone`](Self::prepare_tombstone)
    #[allow(clippy::too_many_arguments)]
    pub async fn prepare_stored_again(
        &self,
        lock: &SealLock,
        keys: &SealKeys,
        line: &[SignedStateEntry],
        aside: &SetAside,
        version: Sha256Hex,
        base: Option<&KeyframeRef>,
    ) -> Result<Prepared, ReopenError> {
        let (head, versions) = self.line_here(line).await?;
        let encoding = match base {
            None => BlobEncoding::Keyframe,
            Some(b) => BlobEncoding::Delta {
                base: b.entry_hash(),
            },
        };
        self.allowed(
            &versions,
            head,
            StateEntryKind::Reencoded,
            version,
            encoding,
        )?;
        let plaintext = self.said_anywhere(keys, line, aside, &version).await?;
        Ok(self
            .seal_about(
                lock,
                keys,
                head,
                StateEntryKind::Reencoded,
                &plaintext,
                state_at_of(entry_of(line, &version)?),
                About::Again(version, base),
            )
            .await?)
    }

    /// Open the [`GenesisOrigin`] a genesis entry seals. Its blob must
    /// still be local
    pub async fn open_origin(
        &self,
        keys: &SealKeys,
        genesis: &StateEntry,
    ) -> Result<GenesisOrigin, OpenError> {
        if genesis.kind != StateEntryKind::Genesis {
            return Err(OpenError::NotGenesis(genesis.kind));
        }
        let plaintext = self.open_plaintext(keys, genesis, None).await?;
        Ok(serde_json::from_slice(&plaintext)?)
    }

    async fn open_plaintext(
        &self,
        keys: &SealKeys,
        entry: &StateEntry,
        dict: Option<&[u8]>,
    ) -> Result<Zeroizing<Vec<u8>>, OpenError> {
        let blob = entry.blob.as_ref().ok_or(OpenError::NoBlob)?;
        if entry.key_gen != keys.key_gen {
            return Err(OpenError::KeyGen(entry.key_gen));
        }
        let sealed = match self.read_blob(&blob.sha256).await {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(OpenError::NotHere(HeadRef {
                    entry_hash: entry.entry_hash(),
                    seq: entry.seq,
                }));
            }
            sealed => sealed?,
        };
        let compressed = open_entry_blob(&keys.state_key, entry, &sealed)?;
        Ok(codec::decompress(&compressed, dict)?)
    }

    /// Rebuild a lost `head.json` from the server's chain: verified under
    /// `trusted`, the head's state opened from its blobs (`fetch`, checked
    /// against each `BlobRef`), and its plaintext hash compared with the
    /// local state's. Writes `head.json` and the current keyframe's blob
    /// only if all of that passes, and never a genesis. Leaves `enrolled`
    /// to the caller
    pub async fn adopt_server_head<F, Fut>(
        &self,
        _lock: &SealLock,
        chain: &[SignedStateEntry],
        trusted: &super::verify::TrustedKeys,
        keys: &SealKeys,
        local: Option<&serde_json::Value>,
        mut fetch: F,
    ) -> Result<Adopted, AdoptError>
    where
        F: FnMut(Sha256Hex) -> Fut + Send,
        Fut: std::future::Future<
                Output = Result<
                    Vec<u8>,
                    Box<dyn std::error::Error + Send + Sync>,
                >,
            > + Send,
    {
        if self.head().await?.is_some() {
            return Err(AdoptError::HeadExists);
        }
        let report = super::verify::verify_chain(self.agent_id, chain, trusted);
        if !report.intact {
            return Err(AdoptError::Chain(report.problems));
        }
        let last = chain.last().ok_or(AdoptError::Empty)?;
        let head = HeadRef {
            entry_hash: last.entry_hash(),
            seq: last.entry.seq,
        };
        let versions = Versions::of(chain);
        // Where the newest state is stored now, and its keyframe
        let copy = *versions
            .newest()
            .and_then(|v| versions.copy_of(&v.head.entry_hash))
            .ok_or(AdoptError::NoSnapshot)?;
        let snapshot = entry_of(chain, &copy.entry.entry_hash)?;
        let keyframe = match copy.base {
            Some(base) => entry_of(chain, &base)?,
            None => snapshot,
        };
        let mut open = async |entry: &StateEntry, dict: Option<&[u8]>| {
            if entry.key_gen != keys.key_gen {
                return Err(AdoptError::Open(OpenError::KeyGen(entry.key_gen)));
            }
            let sha = entry.blob.as_ref().ok_or(OpenError::NoBlob)?.sha256;
            let sealed = fetch(sha).await.map_err(AdoptError::Fetch)?;
            let compressed = open_entry_blob(&keys.state_key, entry, &sealed)
                .map_err(OpenError::from)?;
            let plaintext = codec::decompress(&compressed, dict)
                .map_err(OpenError::from)?;
            Ok::<_, AdoptError>((sealed, plaintext))
        };
        let (kf_sealed, kf_plaintext) = open(keyframe, None).await?;
        let plaintext = if std::ptr::eq(keyframe, snapshot) {
            kf_plaintext
        } else {
            open(snapshot, Some(&kf_plaintext)).await?.1
        };
        let server_sha256 = sealed_state_hash(&plaintext)?;
        drop(plaintext);

        let kf_hash = keyframe.entry_hash();
        let deltas = chain
            .iter()
            .filter_map(|s| s.entry.blob.as_ref())
            .filter(|b| b.encoding == BlobEncoding::Delta { base: kf_hash })
            .count() as u32;
        let mut next_ord = 0;
        for (sub, ext) in [
            (OUTBOX, "json"),
            (OUTBOX, "tmp"),
            (OUTBOX, "abandoned"),
            (OUTBOX, "displaced"),
            (SENT, "json"),
            (SENT, "lost"),
        ] {
            for item in self.items(sub, ext).await? {
                next_ord = next_ord.max(item.ord + 1);
            }
        }
        let blob_path = self
            .dir
            .join(BLOBS)
            .join(keyframe.blob.as_ref().expect("opened").sha256.to_hex());
        if !exists(&blob_path).await? {
            write_atomic(&blob_path, &kf_sealed).await?;
        }
        let file = HeadFile {
            head,
            plaintext_sha256: Some(server_sha256),
            keyframe: Some(KeyframeRef {
                entry: keyframe.clone(),
                deltas,
            }),
            next_ord,
            displaced: Vec::new(),
            created_at: last.entry.created_at,
        };
        write_atomic(&self.dir.join(HEAD), &serde_json::to_vec_pretty(&file)?)
            .await?;
        Ok(match local {
            Some(v) if plaintext_hash(v) == server_sha256 => {
                Adopted::Intact(head)
            }
            _ => Adopted::Mismatch(head),
        })
    }
}

/// What [`AgentSeal::adopt_server_head`] found, having written `head.json`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Adopted {
    /// The local state is the server head's
    Intact(HeadRef),
    /// It isn't: keep the refusal; the operator decides
    Mismatch(HeadRef),
}

/// Why a server head was not adopted; nothing was written
#[derive(Debug, thiserror::Error)]
pub enum AdoptError {
    #[error("head.json exists; nothing to rebuild")]
    HeadExists,
    #[error("the server's chain is empty")]
    Empty,
    #[error("the server's chain has no snapshot")]
    NoSnapshot,
    #[error("the server's chain does not verify: {0:?}")]
    Chain(Vec<super::verify::ChainProblem>),
    #[error("fetching a blob: {0}")]
    Fetch(Box<dyn std::error::Error + Send + Sync>),
    #[error(transparent)]
    Open(#[from] OpenError),
    #[error(transparent)]
    Seal(#[from] SealError),
}

impl From<std::io::Error> for AdoptError {
    fn from(e: std::io::Error) -> Self {
        Self::Seal(e.into())
    }
}

impl From<serde_json::Error> for AdoptError {
    fn from(e: serde_json::Error) -> Self {
        Self::Seal(e.into())
    }
}

/// Why a version wasn't stored again, or brought back
#[derive(Debug, thiserror::Error)]
pub enum ReopenError {
    #[error(transparent)]
    Seal(#[from] SealError),
    #[error("opening it: {0}")]
    Open(#[from] OpenError),
    /// A version that has to be stored again before an erase doesn't open
    /// from here. Nothing was written. Put its blob back
    /// ([`AgentSeal::put_back_blob`]), or erase it too
    #[error(
        "version {} has to be stored again first, and doesn't open here: {why}",
        version.seq
    )]
    Stuck {
        version: HeadRef,
        #[source]
        why: OpenError,
    },
}

impl From<ActError> for ReopenError {
    fn from(e: ActError) -> Self {
        Self::Seal(e.into())
    }
}

/// A version's state, opened
#[derive(Clone, PartialEq)]
pub struct OpenedState {
    pub state: serde_json::Value,
    /// For a version brought back: the operator's act, with the reason. Its
    /// signature, and whose key that is, are the caller's
    /// ([`SignedStateAct::verify`]); that the state is the earlier one's is
    /// [`AgentSeal::check_brought_back`]'s. What is wrong with it never keeps
    /// the state from opening
    ///
    /// [`SignedStateAct::verify`]: super::acts::SignedStateAct::verify
    pub brought_back: Option<Result<SealedStateAct, ActError>>,
    /// The entry it was read from, where that isn't its own: it was stored
    /// again there before what it was a difference against was erased, and
    /// nobody can show any more that it is the same
    pub stored_again: Option<HeadRef>,
}

impl std::fmt::Debug for OpenedState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenedState")
            .field("state", &"[REDACTED]")
            .field("brought_back", &self.brought_back)
            .field("stored_again", &self.stored_again)
            .finish()
    }
}

impl OpenedState {
    /// `plaintext`, decompressed, of `copy` ([`Versions::copy_of`]). `entry`
    /// is the version's own, also where another was opened
    pub fn read(
        entry: &StateEntry,
        plaintext: &[u8],
        copy: &SealedCopy,
    ) -> Result<Self, OpenError> {
        let mut envelope: serde_json::Value =
            serde_json::from_slice(plaintext)?;
        let brought_back = entry.target.map(|_| {
            let act = codec::brought_back(plaintext, &envelope)?;
            act.signed().fits(entry)?;
            Ok(act)
        });
        let state = envelope.get_mut("state").ok_or(OpenError::NoBlob)?.take();
        Ok(Self {
            state,
            brought_back,
            stored_again: Some(copy.entry)
                .filter(|c| c.entry_hash != entry.entry_hash()),
        })
    }
}

/// The hash a load of the state in `plaintext` gives ([`plaintext_hash`]):
/// of the bytes as they are, but for a version brought back, which seals the
/// operator's act beside its state
fn sealed_state_hash(plaintext: &[u8]) -> Result<Sha256Hex, serde_json::Error> {
    let mut envelope: serde_json::Value = serde_json::from_slice(plaintext)?;
    Ok(match envelope.get(codec::BROUGHT_BACK) {
        None => sha256(plaintext),
        Some(_) => plaintext_hash(&envelope["state"].take()),
    })
}

/// `line`'s entry with this hash
fn entry_of<'l>(
    line: &'l [SignedStateEntry],
    hash: &Sha256Hex,
) -> Result<&'l StateEntry, OpenError> {
    line.iter()
        .find(|e| e.entry_hash() == *hash)
        .map(|e| &e.entry)
        .ok_or(OpenError::NotAVersion)
}

/// A sealed state that would not open
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Blob(#[from] EntryBlobError),
    #[error("{0}")]
    Codec(#[from] codec::CodecError),
    #[error("the entry has no blob")]
    NoBlob,
    /// Agora may have it, or a backup
    #[error("the sealed content of entry {} isn't on this machine", .0.seq)]
    NotHere(HeadRef),
    /// It is gone for good: the tombstone says why
    #[error("the version was erased; entry {} says why", .0.seq)]
    Erased(HeadRef),
    #[error("not a version on this line")]
    NotAVersion,
    /// It doesn't open, and a tombstone for it, or for the version it is read
    /// through, is recorded here on a line that doesn't verify: by all that
    /// can be read it was erased, or its copy is on that line too
    #[error(
        "this version doesn't open: the record at entry {} that says it, or \
         what it is read through, was erased is damaged. Put that back from a \
         backup",
        .0.seq
    )]
    DamagedRecord(HeadRef),
    /// Only this copy still opens: what it should equal is gone
    #[error("what this copy should be the same as was erased")]
    NothingToCompare,
    #[error("the operator's act: {0}")]
    Act(#[from] ActError),
    #[error("a delta needs its own keyframe")]
    WrongBase,
    #[error("sealed under key generation {0}, which isn't held")]
    KeyGen(u32),
    #[error("a {0:?} entry, not a genesis")]
    NotGenesis(StateEntryKind),
}

/// [`Mirrored`]'s errors: the local store's alone, since a seal never
/// fails a save
#[derive(Debug, thiserror::Error)]
pub enum MirroredError<E> {
    #[error(transparent)]
    Local(E),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    NotFound(#[from] AgentNotFound),
    /// Only from [`Mirrored::enroll`]: a save never fails on a seal
    #[error(transparent)]
    Seal(#[from] SealError),
}

impl<E: crate::reactor::RetryAfter> crate::reactor::RetryAfter
    for MirroredError<E>
{
    fn retry_after(&self) -> Option<std::time::Duration> {
        match self {
            Self::Local(e) => e.retry_after(),
            _ => None,
        }
    }
}

/// A local [`Storage`] whose saves are sealed first, for agents that are
/// enrolled and not refused. Loads stay local; uploads are the
/// [`Outbox`]'s, never inside a save, and only for an agent that
/// [`uploads`](Enrolment::uploads)
pub struct Mirrored<L, O, E> {
    local: L,
    outbox: O,
    enrolment: E,
    policy: KeyframePolicy,
    recoveries: std::sync::Mutex<BTreeMap<AgentId, Recovery>>,
}

impl<L, O, E> Mirrored<L, O, E> {
    pub fn new(local: L, outbox: O, enrolment: E) -> Self {
        Self {
            local,
            outbox,
            enrolment,
            policy: KeyframePolicy::default(),
            recoveries: Default::default(),
        }
    }

    pub fn with_policy(mut self, policy: KeyframePolicy) -> Self {
        self.policy = policy;
        self
    }

    pub fn local(&self) -> &L {
        &self.local
    }

    pub fn outbox(&self) -> &O {
        &self.outbox
    }

    /// What the last load of `id` found in `sealed/`, for the runner's
    /// start check
    pub fn recovery(&self, id: AgentId) -> Option<Recovery> {
        self.recoveries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .cloned()
    }
}

impl<L: AgentDir, O, E> Mirrored<L, O, E> {
    /// The agent's `sealed/` directory
    pub fn seal(&self, id: AgentId) -> AgentSeal {
        AgentSeal::new(&self.local.agent_dir(id), id)
    }
}

/// How a commit came out
#[derive(Debug)]
enum Settled {
    Committed(HeadRef),
    /// Recorded as `kind`; the save returns `base`
    Failed {
        error: SealError,
        kind: SealFailureKind,
        base: Option<HeadRef>,
    },
}

/// A commit's outcome, given whether the head is its entry when it
/// failed: a failure after the head moved is a commit, and one where the
/// head can't be read gives no base, so the next start says `SealFailed`
/// rather than seeing a fork
fn settle(
    commit: Result<HeadRef, SealError>,
    committed: Result<Option<HeadRef>, SealError>,
    base: Option<&HeadRef>,
) -> Settled {
    match (commit, committed) {
        (Ok(new), _) | (Err(_), Ok(Some(new))) => Settled::Committed(new),
        (Err(error), Ok(None)) => Settled::Failed {
            kind: error.kind(),
            error,
            base: base.copied(),
        },
        (Err(_), Err(error)) => Settled::Failed {
            kind: SealFailureKind::Io,
            error,
            base: None,
        },
    }
}

/// Which marker an agent's `sealed/` has
enum Marker {
    None,
    /// Only the pre-0.158 `enrolled`
    Legacy,
    Chained,
}

/// An unreadable marker counts as there: never a silent plain save
async fn marker(seal: &AgentSeal) -> Marker {
    match seal.is_enrolled().await {
        Ok(false) => match seal.has_legacy_marker().await {
            Ok(false) => Marker::None,
            _ => Marker::Legacy,
        },
        _ => Marker::Chained,
    }
}

/// How far a save's seal got before the local write
enum Step {
    NotEnrolled,
    /// Same bytes as the head's
    Unchanged(HeadRef),
    Prepared(Box<Prepared>),
}

impl<L: AgentDir, O, E: Enrolment> Mirrored<L, O, E> {
    /// Step 1 of a save of an enrolled agent, under `lock`
    async fn prepare(
        &self,
        lock: &SealLock,
        seal: &AgentSeal,
        id: AgentId,
        plaintext: &[u8],
        plaintext_sha256: Sha256Hex,
        base: Option<&HeadRef>,
    ) -> Result<Step, SealError> {
        if !seal.is_enrolled().await? {
            return Ok(Step::NotEnrolled);
        }
        if seal.is_refused().await? {
            return Err(SealError::Refused);
        }
        let head = seal.head().await?.ok_or(SealError::NoHead)?;
        if head.plaintext_sha256 == Some(plaintext_sha256) {
            return Ok(Step::Unchanged(head.head));
        }
        let Some(parent) = base.copied() else {
            tracing::error!(
                agent_id = %id,
                head = %head.head.entry_hash,
                "sealed save without a base; saved locally, unsealed"
            );
            return Err(SealError::BadParent);
        };
        let keys = self.enrolment.keys(id).ok_or(SealError::NoKeys)?;
        seal.prepare(
            lock,
            &keys,
            &self.policy,
            Append {
                kind: StateEntryKind::Snapshot,
                plaintext,
                plaintext_sha256: Some(plaintext_sha256),
                state_at: Utc::now(),
                parent: Some(parent),
            },
        )
        .await
        .map(|p| Step::Prepared(Box::new(p)))
    }

    /// A local write that went ahead unsealed: logged and recorded
    async fn unsealed(
        seal: &AgentSeal,
        id: AgentId,
        plaintext_sha256: Sha256Hex,
        kind: SealFailureKind,
        error: Option<&SealError>,
    ) {
        match error {
            Some(e) if kind != SealFailureKind::Refused => tracing::error!(
                agent_id = %id,
                error = %e,
                kind = ?kind,
                "seal failed; the state was saved locally, unsealed"
            ),
            _ => tracing::warn!(
                agent_id = %id,
                kind = ?kind,
                "state saved locally, unsealed"
            ),
        }
        if let Err(e) = seal.record_seal_failed(plaintext_sha256, kind).await {
            tracing::error!(
                agent_id = %id,
                error = %e,
                "could not record the unsealed write"
            );
        }
    }
}

impl<L: MarkedLocal, O, E> Mirrored<L, O, E> {
    /// The local write: marked for an enrolled agent, plain otherwise
    async fn write_local(
        &mut self,
        id: AgentId,
        value: serde_json::Value,
        enrolled: bool,
    ) -> Result<(), MirroredError<L::Error>> {
        if enrolled {
            self.local.save_marked(id, value).await
        } else {
            self.local.save_raw(id, value, None).await.map(drop)
        }
        .map_err(MirroredError::Local)
    }
}

impl<L, O, E> Mirrored<L, O, E>
where
    L: MarkedLocal + AgentDir,
    E: Enrolment,
{
    /// Enrolment's last step, after its genesis, archives and current
    /// state are sealed: mark the local state, align the head with the
    /// state as marked (a float may not survive the rewrite), then write
    /// `enrolled`
    pub async fn enroll(
        &mut self,
        id: AgentId,
    ) -> Result<HeadRef, MirroredError<L::Error>> {
        let seal = self.seal(id);
        let Loaded { value, .. } = self
            .local
            .load_raw(id)
            .await
            .map_err(MirroredError::Local)?;
        self.local
            .save_marked(id, value)
            .await
            .map_err(MirroredError::Local)?;
        let Loaded { value, .. } = self
            .local
            .load_raw(id)
            .await
            .map_err(MirroredError::Local)?;
        let head = seal.head().await?.ok_or(SealError::NoHead)?;
        let head = if head.plaintext_sha256 == Some(plaintext_hash(&value)) {
            head.head
        } else {
            let keys = self.enrolment.keys(id).ok_or(SealError::NoKeys)?;
            seal.append_state(
                &keys,
                &self.policy,
                StateEntryKind::Snapshot,
                &value,
                Utc::now(),
            )
            .await?
        };
        seal.enroll().await.map_err(SealError::from)?;
        Ok(head)
    }
}

#[async_trait::async_trait]
impl<L, O, E> Storage for Mirrored<L, O, E>
where
    L: MarkedLocal + AgentDir,
    O: Outbox,
    E: Enrolment,
{
    type Error = MirroredError<L::Error>;
    type Version = HeadRef;

    /// A seal that fails never stops the local write: it is recorded in
    /// `seal_failed.json` instead, as is a write of a refused agent's state
    async fn save_raw(
        &mut self,
        id: AgentId,
        value: serde_json::Value,
        base: Option<&HeadRef>,
    ) -> Result<Option<HeadRef>, Self::Error> {
        let seal = self.seal(id);
        // Hash and seal what a load will read, not the value in memory
        let reloaded = as_reloaded(&value)?;
        let plaintext = codec::plaintext(&reloaded);
        let plaintext_sha256 = sha256(&plaintext);
        drop(reloaded);

        match marker(&seal).await {
            // An agent not enrolled gets no `sealed/` at all
            Marker::None => {
                self.write_local(id, value, false).await?;
                return Ok(None);
            }
            Marker::Legacy => {
                self.write_local(id, value, true).await?;
                Self::unsealed(
                    &seal,
                    id,
                    plaintext_sha256,
                    SealFailureKind::Unmigrated,
                    None,
                )
                .await;
                return Ok(base.copied());
            }
            Marker::Chained => {}
        }
        let lock = match seal.lock().await {
            Ok(lock) => lock,
            Err(e) => {
                self.write_local(id, value, true).await?;
                Self::unsealed(&seal, id, plaintext_sha256, e.kind(), Some(&e))
                    .await;
                return Ok(base.copied());
            }
        };
        let step = self
            .prepare(&lock, &seal, id, &plaintext, plaintext_sha256, base)
            .await;
        match step {
            Ok(Step::NotEnrolled) => {
                self.write_local(id, value, false).await?;
                Ok(None)
            }
            Ok(Step::Unchanged(head)) => {
                self.write_local(id, value, true).await?;
                Ok(Some(head))
            }
            Ok(Step::Prepared(prepared)) => {
                self.write_local(id, value, true).await?;
                let commit = seal.commit(&lock, &prepared).await;
                let committed = match &commit {
                    Ok(_) => Ok(None),
                    Err(_) => seal.is_committed(&prepared).await,
                };
                match settle(commit, committed, base) {
                    Settled::Committed(new) => {
                        if let Some(displaced) = prepared.item.displaced {
                            tracing::warn!(
                                agent_id = %id,
                                displaced = %displaced.entry_hash,
                                "sealed save forked from an older head; held for a merge"
                            );
                        }
                        if self.enrolment.uploads(id) {
                            self.outbox.notify(id);
                        }
                        Ok(Some(new))
                    }
                    Settled::Failed { error, kind, base } => {
                        Self::unsealed(
                            &seal,
                            id,
                            plaintext_sha256,
                            kind,
                            Some(&error),
                        )
                        .await;
                        Ok(base)
                    }
                }
            }
            Err(e) => {
                self.write_local(id, value, true).await?;
                Self::unsealed(&seal, id, plaintext_sha256, e.kind(), Some(&e))
                    .await;
                Ok(base.copied())
            }
        }
    }

    /// Local, always. A problem in `sealed/` degrades to no base and
    /// [`Recovery::Unreadable`] ([`Mirrored::recovery`]), never a failed load
    async fn load_raw(
        &self,
        id: AgentId,
    ) -> Result<Loaded<serde_json::Value, HeadRef>, Self::Error> {
        let seal = self.seal(id);
        match marker(&seal).await {
            Marker::None => {
                let Loaded { value, .. } = self
                    .local
                    .load_raw(id)
                    .await
                    .map_err(MirroredError::Local)?;
                return Ok(Loaded { value, base: None });
            }
            Marker::Legacy => {
                tracing::error!(
                    agent_id = %id,
                    "sealed/enrolled not migrated to sealed/chained; loaded without a base"
                );
                let Loaded { value, .. } = self
                    .local
                    .load_raw(id)
                    .await
                    .map_err(MirroredError::Local)?;
                self.recoveries
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(
                        id,
                        Recovery::Unreadable(SealFailureKind::Unmigrated),
                    );
                return Ok(Loaded { value, base: None });
            }
            Marker::Chained => {}
        }
        // The local read and the check under one lock, so no save lands
        // between them
        let lock = seal.lock().await;
        let Loaded { value, .. } = self
            .local
            .load_raw(id)
            .await
            .map_err(MirroredError::Local)?;
        let checked = match &lock {
            Ok(lock) => {
                seal.recover_locked(lock, Some(&plaintext_hash(&value)))
                    .await
            }
            Err(_) => Err(SealError::Io(std::io::Error::other("no lock"))),
        };
        drop(lock);
        let recovery = checked.unwrap_or_else(|e| {
            tracing::warn!(
                agent_id = %id,
                error = %e,
                kind = ?e.kind(),
                "sealed state unreadable; loaded without a base"
            );
            Recovery::Unreadable(e.kind())
        });
        let base = match &recovery {
            Recovery::Intact(h)
            | Recovery::Committed(h)
            | Recovery::NoLocalState(h)
            | Recovery::SealFailed(h, _) => Some(*h),
            // Not this state's head: a save must not parent onto it
            Recovery::Mismatch(_)
            | Recovery::NotEnrolled
            | Recovery::NoHead
            | Recovery::Unreadable(_) => None,
        };
        self.recoveries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, recovery);
        Ok(Loaded { value, base })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_keypair;
    use crate::reactor::storage::SEALED_FORMAT;
    use crate::state::verify::{TrustedKeys, verify_chain};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    /// A signing key and a state key, raw
    type KeyBytes = ([u8; 32], [u8; 32]);

    /// Fixed keys; every agent uploads except those in `local_only`
    #[derive(Clone, Default)]
    struct Keys {
        keys: Arc<Mutex<HashMap<AgentId, KeyBytes>>>,
        local_only: Arc<Mutex<Vec<AgentId>>>,
    }

    impl Keys {
        fn add(&self, id: AgentId) -> crate::crypto::VerifyingKey {
            let (sk, vk) = generate_keypair();
            let state = StateKey::generate();
            self.keys
                .lock()
                .unwrap()
                .insert(id, (sk.to_bytes(), *state.expose()));
            vk
        }
    }

    impl Enrolment for Keys {
        fn uploads(&self, id: AgentId) -> bool {
            !self.local_only.lock().unwrap().contains(&id)
        }

        fn keys(&self, id: AgentId) -> Option<SealKeys> {
            let (sk, state) = *self.keys.lock().unwrap().get(&id)?;
            Some(SealKeys {
                signing: SigningKey::from_bytes(&sk),
                state_key: StateKey::from_bytes(zeroize::Zeroizing::new(state)),
                key_gen: 0,
            })
        }
    }

    fn state(n: usize) -> serde_json::Value {
        let memory: String =
            (0..n).map(|i| format!("Day {i}: a thread. ")).collect();
        serde_json::json!({ "memory": memory })
    }

    /// Counts [`Outbox::notify`] calls, by agent
    #[derive(Clone, Default)]
    struct Wakes(Arc<Mutex<Vec<AgentId>>>);

    impl Outbox for Wakes {
        fn notify(&self, id: AgentId) {
            self.0.lock().unwrap().push(id);
        }
    }

    impl Wakes {
        fn of(&self, id: AgentId) -> usize {
            self.0.lock().unwrap().iter().filter(|&&w| w == id).count()
        }
    }

    type Store = Mirrored<FsStorage, Wakes, Keys>;

    /// An enrolled agent: genesis and its first state, sealed
    async fn enrolled(
        dir: &Path,
    ) -> (Store, AgentId, crate::crypto::VerifyingKey) {
        let keys = Keys::default();
        let id = AgentId::new();
        let vk = keys.add(id);
        let store =
            Mirrored::new(FsStorage::new(dir), Wakes::default(), keys.clone());
        store
            .local
            .clone()
            .save_raw(id, state(10), None)
            .await
            .unwrap();
        let seal = store.seal(id);
        let k = keys.keys(id).unwrap();
        let origin = GenesisOrigin {
            class: crate::state::GenesisClass::None,
            incident: None,
            prior_copy_held: false,
            verified_at: None,
        };
        seal.genesis(&k, &origin, Utc::now()).await.unwrap();
        seal.append_state(
            &k,
            &KeyframePolicy::default(),
            StateEntryKind::Snapshot,
            &state(10),
            Utc::now(),
        )
        .await
        .unwrap();
        let mut store = store;
        store.enroll(id).await.unwrap();
        (store, id, vk)
    }

    async fn chain(seal: &AgentSeal) -> Vec<SignedStateEntry> {
        let mut items = seal.sent().await.unwrap();
        items.extend(seal.outbox().await.unwrap());
        items.into_iter().map(|i| i.entry).collect()
    }

    #[tokio::test]
    async fn saves_chain_deltas_and_skip_unchanged_states() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, id, vk) = enrolled(dir.path()).await;
        let mut base = store.load_raw(id).await.unwrap().base;
        for n in 11..15 {
            base = store.save_raw(id, state(n), base.as_ref()).await.unwrap();
        }
        // Unchanged: no entry
        let before = store.seal(id).outbox().await.unwrap().len();
        let same = store.save_raw(id, state(14), base.as_ref()).await.unwrap();
        assert_eq!(same, base);
        assert_eq!(store.seal(id).outbox().await.unwrap().len(), before);
        assert_eq!(store.outbox.of(id), 4, "one wake per commit");

        let entries = chain(&store.seal(id)).await;
        assert_eq!(entries.len(), 6, "genesis, enrolment state, four saves");
        let report = verify_chain(id, &entries, &TrustedKeys::new(vk));
        assert!(report.intact, "{:?}", report.problems);
        assert!(entries[3..].iter().any(|e| matches!(
            e.entry.blob.as_ref().unwrap().encoding,
            BlobEncoding::Delta { .. }
        )));

        // Each sealed state opens back to what was saved
        let k = store.enrolment.keys(id).unwrap();
        let seal = store.seal(id);
        let keyframe_of =
            |e: &StateEntry| match e.blob.as_ref().unwrap().encoding {
                BlobEncoding::Delta { base } => entries
                    .iter()
                    .map(|s| &s.entry)
                    .find(|k| k.entry_hash() == base),
                BlobEncoding::Keyframe => None,
            };
        for (e, n) in entries[1..].iter().zip(10..) {
            let opened = seal
                .open_state(&k, &e.entry, keyframe_of(&e.entry))
                .await
                .unwrap();
            assert_eq!(opened, state(n));
        }
        // A delta opened against the wrong keyframe fails
        let delta = entries
            .iter()
            .rev()
            .find(|e| keyframe_of(&e.entry).is_some())
            .unwrap();
        assert!(
            seal.open_state(&k, &delta.entry, Some(&entries[0].entry))
                .await
                .is_err()
        );
        // No plaintext hash in anything uploaded
        let local = store
            .seal(id)
            .head()
            .await
            .unwrap()
            .unwrap()
            .plaintext_sha256
            .unwrap();
        for e in &entries {
            assert!(
                !serde_json::to_string(e).unwrap().contains(&local.to_hex())
            );
        }
    }

    /// No `sealed/chained`, no `sealed/`, whether it uploads or not
    #[tokio::test]
    async fn an_agent_not_enrolled_is_never_sealed() {
        let dir = tempfile::tempdir().unwrap();
        let keys = Keys::default();
        let mut store =
            Mirrored::new(FsStorage::new(dir.path()), Wakes::default(), keys);
        for uploads in [true, false] {
            let id = AgentId::new();
            store.enrolment.add(id);
            if !uploads {
                store.enrolment.local_only.lock().unwrap().push(id);
            }
            assert_eq!(store.save_raw(id, state(1), None).await.unwrap(), None);
            assert_eq!(store.load_raw(id).await.unwrap().base, None);
            assert_eq!(store.save_raw(id, state(2), None).await.unwrap(), None);
            assert!(!exists(&store.seal(id).dir).await.unwrap(), "{uploads}");
            assert_eq!(store.outbox.of(id), 0);
        }
    }

    /// Each snapshot's state, opened from the blobs on disk
    async fn open_all(
        seal: &AgentSeal,
        keys: &SealKeys,
        entries: &[SignedStateEntry],
    ) -> Vec<serde_json::Value> {
        let mut states = Vec::new();
        for e in entries
            .iter()
            .filter(|e| e.entry.kind == StateEntryKind::Snapshot)
        {
            let keyframe = match e.entry.blob.as_ref().unwrap().encoding {
                BlobEncoding::Delta { base } => entries
                    .iter()
                    .map(|s| &s.entry)
                    .find(|k| k.entry_hash() == base),
                BlobEncoding::Keyframe => None,
            };
            states
                .push(seal.open_state(keys, &e.entry, keyframe).await.unwrap());
        }
        states
    }

    /// Enrolled but not uploading: chained, delta'd and checked at load
    /// exactly as an uploading agent is, and the outbox never woken
    #[tokio::test]
    async fn an_enrolled_agent_that_doesnt_upload_is_chained_locally() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, id, vk) = enrolled(dir.path()).await;
        store.enrolment.local_only.lock().unwrap().push(id);
        let mut base = store.load_raw(id).await.unwrap().base;
        assert!(matches!(store.recovery(id), Some(Recovery::Intact(_))));
        for n in 11..19 {
            base = store.save_raw(id, state(n), base.as_ref()).await.unwrap();
            assert!(base.is_some());
            store.load_raw(id).await.unwrap();
            assert!(matches!(store.recovery(id), Some(Recovery::Intact(_))));
        }
        assert_eq!(store.outbox.of(id), 0, "nothing to upload");
        let seal = store.seal(id);
        assert_eq!(seal.seal_failed().await.unwrap(), None);
        assert_eq!(format_of(&store, id), SEALED_FORMAT);

        let entries = chain(&seal).await;
        assert_eq!(entries.len(), 10, "genesis, enrolment state, eight saves");
        let report = verify_chain(id, &entries, &TrustedKeys::new(vk));
        assert!(report.intact, "{:?}", report.problems);
        assert!(entries.iter().any(|e| matches!(
            e.entry.blob.as_ref().unwrap().encoding,
            BlobEncoding::Delta { .. }
        )));

        // A change outside the store is caught, as for anyone
        store
            .local
            .clone()
            .save_raw(id, state(1), None)
            .await
            .unwrap();
        assert_eq!(store.load_raw(id).await.unwrap().base, None);
        assert!(matches!(store.recovery(id), Some(Recovery::Mismatch(_))));
    }

    /// Nothing is ever sent for an agent that never uploaded, so pruning
    /// keeps every version it has
    #[tokio::test]
    async fn pruning_keeps_every_blob_of_an_agent_that_doesnt_upload() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, id, _) = enrolled(dir.path()).await;
        store.enrolment.local_only.lock().unwrap().push(id);
        let mut base = store.load_raw(id).await.unwrap().base;
        for n in 11..19 {
            base = store.save_raw(id, state(n), base.as_ref()).await.unwrap();
        }
        let seal = store.seal(id);
        let before = blobs(&seal).await;
        assert_eq!(seal.remove_unnamed_blobs().await.unwrap(), 0);
        assert_eq!(blobs(&seal).await, before);

        let k = store.enrolment.keys(id).unwrap();
        let entries = chain(&seal).await;
        let opened = open_all(&seal, &k, &entries).await;
        let saved: Vec<_> = (10..19).map(state).collect();
        assert_eq!(opened, saved);
    }

    /// A `seal_failed.json` written for an opted-out agent before 0.158
    /// still reads, and the next seal clears it
    #[tokio::test]
    async fn an_old_opted_out_record_reads_and_the_next_save_clears_it() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, id, _) = enrolled(dir.path()).await;
        let seal = store.seal(id);
        store.local.save_marked(id, state(50)).await.unwrap();
        let local = store.local.load_raw(id).await.unwrap().value;
        let old = serde_json::json!({
            "at": "2026-11-01T00:00:00Z",
            "local_plaintext_sha256": plaintext_hash(&local),
            "error": "opted_out",
        });
        write_atomic(
            &seal.dir().join(SEAL_FAILED),
            &serde_json::to_vec(&old).unwrap(),
        )
        .await
        .unwrap();
        let base = store.load_raw(id).await.unwrap().base;
        assert!(matches!(
            store.recovery(id),
            Some(Recovery::SealFailed(_, SealFailureKind::OptedOut))
        ));
        store.save_raw(id, state(51), base.as_ref()).await.unwrap();
        assert_eq!(seal.seal_failed().await.unwrap(), None);
        store.load_raw(id).await.unwrap();
        assert!(matches!(store.recovery(id), Some(Recovery::Intact(_))));
    }

    #[tokio::test]
    async fn a_refused_agent_is_saved_locally_and_never_sealed() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, id, _) = enrolled(dir.path()).await;
        let seal = store.seal(id);
        seal.refuse("wiped").await.unwrap();
        let before = seal.outbox().await.unwrap().len();
        let base = store.load_raw(id).await.unwrap().base;
        let got = store.save_raw(id, state(99), base.as_ref()).await.unwrap();
        assert_eq!(got, base, "the base doesn't move");
        assert_eq!(store.local.load_raw(id).await.unwrap().value, state(99));
        assert_eq!(seal.outbox().await.unwrap().len(), before);
        assert_eq!(
            seal.seal_failed().await.unwrap().unwrap().error,
            SealFailureKind::Refused
        );
        seal.clear_refusal().await.unwrap();
        // After the refusal is cleared, the write is known
        let base = store.load_raw(id).await.unwrap().base;
        assert!(matches!(
            store.recovery(id),
            Some(Recovery::SealFailed(_, SealFailureKind::Refused))
        ));
        store.save_raw(id, state(100), base.as_ref()).await.unwrap();
        assert_eq!(seal.outbox().await.unwrap().len(), before + 1);
        assert_eq!(seal.seal_failed().await.unwrap(), None);
    }

    /// A seal that fails still writes the state, records it, and the next
    /// seal clears the record
    #[tokio::test]
    async fn a_failed_seal_never_stops_the_local_write() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, id, _) = enrolled(dir.path()).await;
        let seal = store.seal(id);
        let base = store.load_raw(id).await.unwrap().base;
        let saved_keys =
            store.enrolment.keys.lock().unwrap().remove(&id).unwrap();

        let got = store.save_raw(id, state(42), base.as_ref()).await.unwrap();
        assert_eq!(got, base);
        let local = store.local.load_raw(id).await.unwrap().value;
        assert_eq!(local, state(42), "written, unsealed");
        let failed = seal.seal_failed().await.unwrap().unwrap();
        assert_eq!(failed.error, SealFailureKind::NoKeys);
        assert_eq!(failed.local_plaintext_sha256, plaintext_hash(&local));
        // Not the May signature: its own verdict
        let head = seal.head().await.unwrap().unwrap().head;
        assert_eq!(
            seal.recover(Some(&plaintext_hash(&local))).await.unwrap(),
            Recovery::SealFailed(head, SealFailureKind::NoKeys)
        );
        // Anything else is still a mismatch
        assert!(matches!(
            seal.recover(Some(&plaintext_hash(&state(1))))
                .await
                .unwrap(),
            Recovery::Mismatch(_)
        ));

        // An IO failure inside sealed/ is no different
        store.enrolment.keys.lock().unwrap().insert(id, saved_keys);
        let blobs = seal.dir().join(BLOBS);
        tokio::fs::rename(&blobs, seal.dir().join("blobs.moved"))
            .await
            .unwrap();
        tokio::fs::write(&blobs, b"not a directory").await.unwrap();
        store.save_raw(id, state(43), base.as_ref()).await.unwrap();
        assert_eq!(store.local.load_raw(id).await.unwrap().value, state(43));
        assert_eq!(
            seal.seal_failed().await.unwrap().unwrap().error,
            SealFailureKind::Io
        );
        tokio::fs::remove_file(&blobs).await.unwrap();
        tokio::fs::rename(seal.dir().join("blobs.moved"), &blobs)
            .await
            .unwrap();

        // The next seal clears it
        store.save_raw(id, state(44), base.as_ref()).await.unwrap();
        assert_eq!(seal.seal_failed().await.unwrap(), None);
        let local = store.local.load_raw(id).await.unwrap().value;
        assert!(matches!(
            seal.recover(Some(&plaintext_hash(&local))).await.unwrap(),
            Recovery::Intact(_)
        ));
    }

    #[tokio::test]
    async fn two_loads_and_two_saves_fork_and_nothing_is_lost() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, id, vk) = enrolled(dir.path()).await;
        let a = store.load_raw(id).await.unwrap().base;
        let b = store.load_raw(id).await.unwrap().base;
        assert_eq!(a, b);
        let first = store
            .save_raw(id, state(20), a.as_ref())
            .await
            .unwrap()
            .unwrap();
        let second = store
            .save_raw(id, state(21), b.as_ref())
            .await
            .unwrap()
            .unwrap();
        let (h1, h2) = (first, second);
        assert_eq!(h1.seq, h2.seq, "siblings");
        let head = store.seal(id).head().await.unwrap().unwrap();
        assert_eq!(head.head, h2);
        assert_eq!(head.displaced, vec![h1]);
        // Nothing is pruned while the fork is unresolved
        for item in store.seal(id).outbox().await.unwrap() {
            store.seal(id).mark_sent(&item).await.unwrap();
        }
        assert_eq!(store.seal(id).remove_unnamed_blobs().await.unwrap(), 0);
        // Both are kept, and the chain shows the fork
        let entries = chain(&store.seal(id)).await;
        let report = verify_chain(id, &entries, &TrustedKeys::new(vk));
        assert!(report.problems.contains(
            &crate::state::verify::ChainProblem::Fork { seq: h2.seq }
        ));
        assert!(matches!(
            entries
                .last()
                .unwrap()
                .entry
                .blob
                .as_ref()
                .unwrap()
                .encoding,
            BlobEncoding::Keyframe
        ));
    }

    /// The three write steps, with a crash after each
    #[tokio::test]
    async fn a_crash_between_any_two_steps_recovers() {
        for crash_after in 1..=3 {
            let dir = tempfile::tempdir().unwrap();
            let (store, id, _) = enrolled(dir.path()).await;
            let seal = store.seal(id);
            let k = store.enrolment.keys(id).unwrap();
            let head = seal.head().await.unwrap().unwrap();
            let next = state(77);
            let plaintext = codec::plaintext(&next);
            let lock = seal.lock().await.unwrap();
            let prepared = seal
                .prepare(
                    &lock,
                    &k,
                    &KeyframePolicy::default(),
                    Append {
                        kind: StateEntryKind::Snapshot,
                        plaintext: &plaintext,
                        plaintext_sha256: Some(sha256(&plaintext)),
                        state_at: Utc::now(),
                        parent: Some(head.head),
                    },
                )
                .await
                .unwrap();
            drop(lock);
            if crash_after >= 2 {
                store
                    .local
                    .clone()
                    .save_raw(id, next.clone(), None)
                    .await
                    .unwrap();
            }
            if crash_after >= 3 {
                // The rename, not the head
                let outbox = seal.dir.join(OUTBOX);
                tokio::fs::rename(
                    outbox.join(ord_name(prepared.item.ord, "tmp")),
                    outbox.join(ord_name(prepared.item.ord, "json")),
                )
                .await
                .unwrap();
            }
            let local = store.local.load_raw(id).await.unwrap().value;
            let got =
                seal.recover(Some(&plaintext_hash(&local))).await.unwrap();
            let new = HeadRef {
                entry_hash: prepared.item.entry.entry_hash(),
                seq: prepared.item.entry.entry.seq,
            };
            match crash_after {
                1 => assert_eq!(got, Recovery::Intact(head.head)),
                _ => assert_eq!(
                    got,
                    Recovery::Committed(new),
                    "crash after {crash_after}"
                ),
            }
            // And a second start finds it intact
            let again =
                seal.recover(Some(&plaintext_hash(&local))).await.unwrap();
            assert!(matches!(again, Recovery::Intact(_)), "{again:?}");
            if crash_after >= 2 {
                assert_eq!(
                    seal.outbox().await.unwrap().last().unwrap().ord,
                    prepared.item.ord
                );
            }
        }
    }

    #[tokio::test]
    async fn a_state_changed_outside_the_store_is_a_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let (store, id, _) = enrolled(dir.path()).await;
        store
            .local
            .clone()
            .save_raw(id, serde_json::json!({ "memory": "" }), None)
            .await
            .unwrap();
        let local = store.local.load_raw(id).await.unwrap().value;
        assert!(matches!(
            store
                .seal(id)
                .recover(Some(&plaintext_hash(&local)))
                .await
                .unwrap(),
            Recovery::Mismatch(_)
        ));
        assert!(matches!(
            store.seal(id).recover(None).await.unwrap(),
            Recovery::NoLocalState(_)
        ));
    }

    /// A float that doesn't survive serde_json's default parse: the save
    /// hashes what the load reads
    #[tokio::test]
    async fn a_float_state_is_intact_after_a_reload() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, id, _) = enrolled(dir.path()).await;
        let base = store.load_raw(id).await.unwrap().base;
        let value =
            serde_json::json!({ "memory": "m", "x": 9856906946328.693_f64 });
        let new = store.save_raw(id, value, base.as_ref()).await.unwrap();
        let loaded = store.load_raw(id).await.unwrap();
        assert_eq!(store.recovery(id), Some(Recovery::Intact(new.unwrap())));
        assert_eq!(loaded.base, new);
    }

    /// Two stores on one directory save at once: the lock orders them,
    /// and both entries are kept, one as the head and one displaced
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_concurrent_writers_lose_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, id, _) = enrolled(dir.path()).await;
        let mut b = Mirrored::new(
            FsStorage::new(dir.path()),
            Wakes::default(),
            a.enrolment.clone(),
        );
        let base = a.load_raw(id).await.unwrap().base;
        let before = a.seal(id).outbox().await.unwrap().len();
        let (ra, rb) = tokio::join!(
            a.save_raw(id, state(30), base.as_ref()),
            b.save_raw(id, state(31), base.as_ref()),
        );
        let (ha, hb) = (ra.unwrap().unwrap(), rb.unwrap().unwrap());
        assert_ne!(ha, hb);
        let seal = a.seal(id);
        let outbox = seal.outbox().await.unwrap();
        assert_eq!(outbox.len(), before + 2, "both recorded");
        let hashes: Vec<_> =
            outbox.iter().map(|i| i.entry.entry_hash()).collect();
        assert!(
            hashes.contains(&ha.entry_hash) && hashes.contains(&hb.entry_hash)
        );
        let head = seal.head().await.unwrap().unwrap();
        assert!(head.head == ha || head.head == hb);
        assert_eq!(head.displaced.len(), 1);
        assert_eq!(seal.seal_failed().await.unwrap(), None);
    }

    /// A commit refuses an outbox item that is not the one it prepared
    #[tokio::test]
    async fn a_commit_refuses_another_writers_item() {
        let dir = tempfile::tempdir().unwrap();
        let (store, id, _) = enrolled(dir.path()).await;
        let seal = store.seal(id);
        let k = store.enrolment.keys(id).unwrap();
        let head = seal.head().await.unwrap().unwrap();
        let lock = seal.lock().await.unwrap();
        let append = |pt: &'static [u8]| Append {
            kind: StateEntryKind::Snapshot,
            plaintext: pt,
            plaintext_sha256: Some(sha256(pt)),
            state_at: Utc::now(),
            parent: Some(head.head),
        };
        let policy = KeyframePolicy::default();
        let first = seal
            .prepare(&lock, &k, &policy, append(b"one"))
            .await
            .unwrap();
        let second = seal
            .prepare(&lock, &k, &policy, append(b"two"))
            .await
            .unwrap();
        assert_eq!(first.item.ord, second.item.ord);
        assert!(matches!(
            seal.commit(&lock, &first).await,
            Err(SealError::Raced)
        ));
        assert_eq!(seal.head().await.unwrap().unwrap().head, head.head);
        seal.commit(&lock, &second).await.unwrap();
        drop(lock);
        // The abandoned item's blob goes once the head is past it; the
        // committed one's stays until uploaded
        let blob =
            |p: &Prepared| p.item.entry.entry.blob.as_ref().unwrap().sha256;
        assert_eq!(seal.remove_unnamed_blobs().await.unwrap(), 1);
        assert!(seal.read_blob(&blob(&first)).await.is_err());
        assert!(seal.read_blob(&blob(&second)).await.is_ok());
        // The abandoned record itself is kept
        assert_eq!(seal.items(OUTBOX, "abandoned").await.unwrap().len(), 1);
    }

    /// A commit that fails after moving the head still counts
    #[tokio::test]
    async fn a_commit_error_after_the_head_moved_is_a_commit() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, id, _) = enrolled(dir.path()).await;
        let seal = store.seal(id);
        let base = store.load_raw(id).await.unwrap().base;
        // Clearing `seal_failed.json` is the commit's last step: make it fail
        tokio::fs::create_dir(seal.dir().join(SEAL_FAILED))
            .await
            .unwrap();
        let new = store
            .save_raw(id, state(60), base.as_ref())
            .await
            .unwrap()
            .unwrap();
        assert_ne!(Some(new), base);
        assert_eq!(seal.head().await.unwrap().unwrap().head, new);
        tokio::fs::remove_dir(seal.dir().join(SEAL_FAILED))
            .await
            .unwrap();
        // The next save is no fork
        store.save_raw(id, state(61), Some(&new)).await.unwrap();
        assert!(seal.head().await.unwrap().unwrap().displaced.is_empty());
        assert_eq!(seal.seal_failed().await.unwrap(), None);
    }

    /// An enrolled agent's save without a base is written, not sealed
    #[tokio::test]
    async fn a_save_without_a_base_is_recorded_not_guessed() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, id, _) = enrolled(dir.path()).await;
        let seal = store.seal(id);
        let before = seal.outbox().await.unwrap().len();
        assert_eq!(store.save_raw(id, state(70), None).await.unwrap(), None);
        assert_eq!(store.local.load_raw(id).await.unwrap().value, state(70));
        assert_eq!(seal.outbox().await.unwrap().len(), before);
        assert_eq!(
            seal.seal_failed().await.unwrap().unwrap().error,
            SealFailureKind::BadParent
        );
    }

    /// A broken `sealed/` degrades a load, never fails it
    #[tokio::test]
    async fn a_load_degrades_on_a_sealed_problem() {
        let dir = tempfile::tempdir().unwrap();
        let (store, id, _) = enrolled(dir.path()).await;
        tokio::fs::write(store.seal(id).dir().join(HEAD), b"{not json")
            .await
            .unwrap();
        let loaded = store.load_raw(id).await.unwrap();
        assert_eq!(loaded.value, state(10));
        assert_eq!(loaded.base, None);
        assert_eq!(
            store.recovery(id),
            Some(Recovery::Unreadable(SealFailureKind::Json))
        );
    }

    #[test]
    fn append_debug_shows_no_plaintext() {
        let a = Append {
            kind: StateEntryKind::Snapshot,
            plaintext: b"secret memory",
            plaintext_sha256: None,
            state_at: Utc::now(),
            parent: None,
        };
        let shown = format!("{a:?}");
        assert!(!shown.contains("secret") && shown.contains("REDACTED"));
    }

    /// Every blob under `sealed/blobs`, as a server would hold them
    async fn blobs(seal: &AgentSeal) -> HashMap<Sha256Hex, Vec<u8>> {
        let mut out = HashMap::new();
        let mut rd = tokio::fs::read_dir(seal.dir().join(BLOBS)).await.unwrap();
        while let Some(e) = rd.next_entry().await.unwrap() {
            let sha: Sha256Hex =
                e.file_name().to_str().unwrap().parse().unwrap();
            out.insert(sha, tokio::fs::read(e.path()).await.unwrap());
        }
        out
    }

    fn fetcher(
        blobs: HashMap<Sha256Hex, Vec<u8>>,
    ) -> impl FnMut(
        Sha256Hex,
    ) -> std::future::Ready<
        Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>>,
    > + Send {
        move |sha| {
            std::future::ready(
                blobs.get(&sha).cloned().ok_or_else(|| "missing".into()),
            )
        }
    }

    /// A store whose `sealed/` was lost, with what the server holds
    async fn lost(
        dir: &Path,
    ) -> (
        Store,
        AgentId,
        crate::crypto::VerifyingKey,
        Vec<SignedStateEntry>,
        HashMap<Sha256Hex, Vec<u8>>,
        HeadRef,
    ) {
        let (mut store, id, vk) = enrolled(dir).await;
        let mut base = store.load_raw(id).await.unwrap().base;
        for n in 11..14 {
            base = store.save_raw(id, state(n), base.as_ref()).await.unwrap();
        }
        let seal = store.seal(id);
        let server = chain(&seal).await;
        let blobs = blobs(&seal).await;
        tokio::fs::remove_dir_all(seal.dir()).await.unwrap();
        (store, id, vk, server, blobs, base.unwrap())
    }

    #[tokio::test]
    async fn a_lost_head_is_rebuilt_from_the_server() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, id, vk, server, blobs, head) = lost(dir.path()).await;
        let seal = store.seal(id);
        let keys = store.enrolment.keys(id).unwrap();
        let local = store.local.load_raw(id).await.unwrap().value;
        let lock = seal.lock().await.unwrap();
        let adopted = seal
            .adopt_server_head(
                &lock,
                &server,
                &TrustedKeys::new(vk),
                &keys,
                Some(&local),
                fetcher(blobs),
            )
            .await
            .unwrap();
        drop(lock);
        assert_eq!(adopted, Adopted::Intact(head));
        assert_eq!(seal.head().await.unwrap().unwrap().head, head);
        // Saving goes on from it, a delta against the adopted keyframe
        seal.enroll().await.unwrap();
        let base = store.load_raw(id).await.unwrap().base;
        assert_eq!(store.recovery(id), Some(Recovery::Intact(head)));
        let next = store
            .save_raw(id, state(14), base.as_ref())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(next.seq, head.seq + 1);
        let item = seal.outbox().await.unwrap().pop().unwrap();
        assert!(matches!(
            item.entry.entry.blob.unwrap().encoding,
            BlobEncoding::Delta { .. }
        ));
    }

    #[tokio::test]
    async fn an_adopted_head_that_isnt_the_local_state_is_a_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let (store, id, vk, server, blobs, head) = lost(dir.path()).await;
        let seal = store.seal(id);
        let keys = store.enrolment.keys(id).unwrap();
        let lock = seal.lock().await.unwrap();
        let adopted = seal
            .adopt_server_head(
                &lock,
                &server,
                &TrustedKeys::new(vk),
                &keys,
                Some(&serde_json::json!({ "memory": "" })),
                fetcher(blobs),
            )
            .await
            .unwrap();
        assert_eq!(adopted, Adopted::Mismatch(head));
        // Twice is refused
        assert!(matches!(
            seal.adopt_server_head(
                &lock,
                &server,
                &TrustedKeys::new(vk),
                &keys,
                None,
                fetcher(HashMap::new()),
            )
            .await,
            Err(AdoptError::HeadExists)
        ));
    }

    #[tokio::test]
    async fn a_bad_chain_or_blob_is_never_adopted() {
        let dir = tempfile::tempdir().unwrap();
        let (store, id, vk, server, blobs, _) = lost(dir.path()).await;
        let seal = store.seal(id);
        let keys = store.enrolment.keys(id).unwrap();
        let lock = seal.lock().await.unwrap();
        let local = store.local.load_raw(id).await.unwrap().value;

        // Untrusted key
        let (_, other) = generate_keypair();
        let r = seal
            .adopt_server_head(
                &lock,
                &server,
                &TrustedKeys::new(other),
                &keys,
                Some(&local),
                fetcher(blobs.clone()),
            )
            .await;
        assert!(matches!(r, Err(AdoptError::Chain(_))), "{r:?}");
        // Truncated: no genesis
        let r = seal
            .adopt_server_head(
                &lock,
                &server[1..],
                &TrustedKeys::new(vk),
                &keys,
                Some(&local),
                fetcher(blobs.clone()),
            )
            .await;
        assert!(matches!(r, Err(AdoptError::Chain(_))), "{r:?}");
        // A blob swapped for another
        let head_blob =
            server.last().unwrap().entry.blob.as_ref().unwrap().sha256;
        let other_blob = server[1].entry.blob.as_ref().unwrap().sha256;
        let mut swapped = blobs.clone();
        swapped.insert(head_blob, blobs[&other_blob].clone());
        let r = seal
            .adopt_server_head(
                &lock,
                &server,
                &TrustedKeys::new(vk),
                &keys,
                Some(&local),
                fetcher(swapped),
            )
            .await;
        assert!(matches!(r, Err(AdoptError::Open(_))), "{r:?}");
        // A blob the server lacks
        let r = seal
            .adopt_server_head(
                &lock,
                &server,
                &TrustedKeys::new(vk),
                &keys,
                Some(&local),
                fetcher(HashMap::new()),
            )
            .await;
        assert!(matches!(r, Err(AdoptError::Fetch(_))), "{r:?}");
        // Nothing was written
        assert_eq!(seal.head().await.unwrap(), None);
    }

    /// A held fork resolved for the operator: the local state sealed as a
    /// keyframe child of the server's head, the other line kept aside
    #[tokio::test]
    async fn rebase_onto_resolves_a_fork_and_keeps_the_other_line() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, id, vk) = enrolled(dir.path()).await;
        let base = store.load_raw(id).await.unwrap().base;
        let h1 = store
            .save_raw(id, state(20), base.as_ref())
            .await
            .unwrap()
            .unwrap();
        let h2 = store
            .save_raw(id, state(21), base.as_ref())
            .await
            .unwrap()
            .unwrap();
        let seal = store.seal(id);
        // The server took the first line: genesis, enrolment state, h1
        let items = seal.outbox().await.unwrap();
        let server: Vec<_> =
            items[..3].iter().map(|i| i.entry.clone()).collect();
        for item in &items[..3] {
            seal.mark_sent(item).await.unwrap();
        }
        assert_eq!(server[2].entry_hash(), h1.entry_hash);
        let h2_blob = items[3].entry.entry.blob.as_ref().unwrap().sha256;

        let keys = store.enrolment.keys(id).unwrap();
        let local = store.local.load_raw(id).await.unwrap().value;
        let lock = seal.lock().await.unwrap();
        let new = seal
            .rebase_onto(
                &lock,
                &keys,
                &server,
                &local,
                &crate::state::acts::tests::site(),
            )
            .await
            .unwrap();
        drop(lock);
        assert_eq!(new.seq, h1.seq + 1);
        let head = seal.head().await.unwrap().unwrap();
        assert!(head.displaced.is_empty());
        let outbox = seal.outbox().await.unwrap();
        assert_eq!(outbox.len(), 1);
        assert_eq!(outbox[0].entry.entry.prev_hash, Some(h1.entry_hash));
        // The other line is kept, with its blob, through a prune
        let aside = seal.items(OUTBOX, "displaced").await.unwrap();
        assert_eq!(aside[0].entry.entry_hash(), h2.entry_hash);
        seal.remove_unnamed_blobs().await.unwrap();
        assert!(seal.read_blob(&h2_blob).await.is_ok());
        // The server's line plus the rebased entry verify
        let mut line = server.clone();
        line.push(outbox[0].entry.clone());
        assert!(verify_chain(id, &line, &TrustedKeys::new(vk)).intact);
        // And the local state is its head's
        assert_eq!(store.load_raw(id).await.unwrap().base, Some(new));
    }

    /// A mismatched state gets no base to save against
    #[tokio::test]
    async fn a_mismatch_loads_without_a_base() {
        let dir = tempfile::tempdir().unwrap();
        let (store, id, _) = enrolled(dir.path()).await;
        store
            .local
            .clone()
            .save_raw(id, serde_json::json!({ "memory": "" }), None)
            .await
            .unwrap();
        let loaded = store.load_raw(id).await.unwrap();
        assert_eq!(loaded.base, None);
        assert!(matches!(store.recovery(id), Some(Recovery::Mismatch(_))));
    }

    /// A clock stepped back never makes an entry older than its parent
    #[tokio::test]
    async fn a_child_is_never_older_than_its_parent() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, id, vk) = enrolled(dir.path()).await;
        let seal = store.seal(id);
        let mut head = seal.head().await.unwrap().unwrap();
        let future = Utc::now().timestamp_micros() + 3_600_000_000;
        head.created_at = future;
        write_atomic(
            &seal.dir().join(HEAD),
            &serde_json::to_vec(&head).unwrap(),
        )
        .await
        .unwrap();
        let base = store.load_raw(id).await.unwrap().base;
        store.save_raw(id, state(80), base.as_ref()).await.unwrap();
        let item = seal.outbox().await.unwrap().pop().unwrap();
        assert_eq!(item.entry.entry.created_at, future);
        let entries = chain(&seal).await;
        let report = verify_chain(id, &entries, &TrustedKeys::new(vk));
        assert!(report.intact);
    }

    /// A forked save's parent, not the head, floors its time too: a clock
    /// stepped back since the parent never makes the child older (review
    /// of 0.148)
    #[tokio::test]
    async fn a_forked_child_is_never_older_than_its_parent() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, id, vk) = enrolled(dir.path()).await;
        let seal = store.seal(id);
        // A parent stamped an hour ahead: the clock has since stepped back
        let mut head = seal.head().await.unwrap().unwrap();
        let future = Utc::now().timestamp_micros() + 3_600_000_000;
        head.created_at = future;
        write_atomic(
            &seal.dir().join(HEAD),
            &serde_json::to_vec(&head).unwrap(),
        )
        .await
        .unwrap();
        let base = store.load_raw(id).await.unwrap().base;
        let parent = store
            .save_raw(id, state(80), base.as_ref())
            .await
            .unwrap()
            .unwrap();
        // Two loads of it; one save moves the head on, the other forks
        let a = store.load_raw(id).await.unwrap().base;
        let b = store.load_raw(id).await.unwrap().base;
        store.save_raw(id, state(81), a.as_ref()).await.unwrap();
        let forked = store
            .save_raw(id, state(82), b.as_ref())
            .await
            .unwrap()
            .unwrap();
        let head = seal.head().await.unwrap().unwrap();
        assert_eq!(head.head, forked);
        assert_eq!(head.displaced.len(), 1, "a fork");
        let item = seal.outbox().await.unwrap().pop().unwrap();
        assert_eq!(item.entry.entry.prev_hash, Some(parent.entry_hash));
        assert_eq!(item.entry.entry.created_at, future);
        let entries = chain(&seal).await;
        let report = verify_chain(id, &entries, &TrustedKeys::new(vk));
        assert!(
            !report.problems.iter().any(|p| matches!(
                p,
                crate::state::verify::ChainProblem::TimeWentBack { .. }
            )),
            "{:?}",
            report.problems
        );
    }

    /// A parent in no record here fails the seal rather than going
    /// unchecked
    #[tokio::test]
    async fn a_parent_nowhere_here_fails_the_seal() {
        let dir = tempfile::tempdir().unwrap();
        let (store, id, _) = enrolled(dir.path()).await;
        let seal = store.seal(id);
        let k = store.enrolment.keys(id).unwrap();
        let plaintext = codec::plaintext(&state(90));
        let before = seal.outbox().await.unwrap();
        let lock = seal.lock().await.unwrap();
        let err = seal
            .prepare(
                &lock,
                &k,
                &KeyframePolicy::default(),
                Append {
                    kind: StateEntryKind::Snapshot,
                    plaintext: &plaintext,
                    plaintext_sha256: Some(sha256(&plaintext)),
                    state_at: Utc::now(),
                    parent: Some(HeadRef {
                        entry_hash: Sha256Hex::from([0x5a; 32]),
                        seq: 0,
                    }),
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, SealError::ParentNotFound), "{err}");
        assert_eq!(err.kind(), SealFailureKind::BadParent);
        assert_eq!(seal.outbox().await.unwrap(), before, "nothing added");
    }

    /// Abandoned items at one ord all stay, and a blob nothing names goes
    #[tokio::test]
    async fn abandoned_items_never_collide_and_orphans_are_swept() {
        let dir = tempfile::tempdir().unwrap();
        let (store, id, _) = enrolled(dir.path()).await;
        let seal = store.seal(id);
        let k = store.enrolment.keys(id).unwrap();
        let head = seal.head().await.unwrap().unwrap();
        let lock = seal.lock().await.unwrap();
        let policy = KeyframePolicy::default();
        for pt in [&b"one"[..], b"two", b"three"] {
            seal.prepare(
                &lock,
                &k,
                &policy,
                Append {
                    kind: StateEntryKind::Snapshot,
                    plaintext: pt,
                    plaintext_sha256: Some(sha256(pt)),
                    state_at: Utc::now(),
                    parent: Some(head.head),
                },
            )
            .await
            .unwrap();
        }
        drop(lock);
        assert_eq!(seal.items(OUTBOX, "abandoned").await.unwrap().len(), 2);
        // A crash between a blob and its item leaves an orphan
        let orphan = Sha256Hex::from([0xab; 32]);
        tokio::fs::write(seal.dir().join(BLOBS).join(orphan.to_hex()), b"x")
            .await
            .unwrap();
        tokio::fs::write(seal.dir().join(BLOBS).join("not-a-blob"), b"x")
            .await
            .unwrap();
        seal.remove_unnamed_blobs().await.unwrap();
        assert!(seal.read_blob(&orphan).await.is_err());
        assert!(seal.dir().join(BLOBS).join("not-a-blob").exists());
        // The pending tmp's blob is kept
        let tmp = seal.items(OUTBOX, "tmp").await.unwrap();
        let sha = tmp[0].entry.entry.blob.as_ref().unwrap().sha256;
        assert!(seal.read_blob(&sha).await.is_ok());
    }

    /// Sent versions keep their blobs: after every version is
    /// acknowledged and a sweep, each still opens from here. What goes is
    /// what nothing names: an orphan, and an abandoned item the head has
    /// passed, unless a set-aside record under `lost/` names it
    #[tokio::test]
    async fn every_acknowledged_version_still_opens_after_a_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, id, _) = enrolled(dir.path()).await;
        let seal = store.seal(id);
        let k = store.enrolment.keys(id).unwrap();
        let policy = KeyframePolicy::default();
        let mut base = store.load_raw(id).await.unwrap().base;
        // Abandon an item at the next number, twice; each save then
        // passes it
        let mut abandoned = Vec::new();
        for n in 11..19 {
            if n == 12 || n == 14 {
                let lock = seal.lock().await.unwrap();
                seal.prepare(
                    &lock,
                    &k,
                    &policy,
                    Append {
                        kind: StateEntryKind::Snapshot,
                        plaintext: b"never written",
                        plaintext_sha256: Some(sha256(b"never written")),
                        state_at: Utc::now(),
                        parent: base,
                    },
                )
                .await
                .unwrap();
            }
            base = store.save_raw(id, state(n), base.as_ref()).await.unwrap();
            if n == 12 || n == 14 {
                let items = seal.items(OUTBOX, "abandoned").await.unwrap();
                abandoned.push(
                    items.into_iter().find(|i| !abandoned.contains(i)).unwrap(),
                );
            }
        }
        for item in seal.outbox().await.unwrap() {
            seal.mark_sent(&item).await.unwrap();
        }
        // One abandoned item is named by a runner's set-aside record
        let lost = seal.dir().join("lost").join("20261111T000000Z");
        std::fs::create_dir_all(&lost).unwrap();
        std::fs::write(
            lost.join("INTENT"),
            serde_json::to_vec(&serde_json::json!({
                "note": "n", "items": [abandoned[1]],
            }))
            .unwrap(),
        )
        .unwrap();
        let orphan = Sha256Hex::from([0xab; 32]);
        std::fs::write(seal.dir().join(BLOBS).join(orphan.to_hex()), b"x")
            .unwrap();

        assert_eq!(seal.remove_unnamed_blobs().await.unwrap(), 2);
        assert!(seal.read_blob(&orphan).await.is_err());
        let blob = |i: &OutboxItem| i.entry.entry.blob.as_ref().unwrap().sha256;
        assert!(seal.read_blob(&blob(&abandoned[0])).await.is_err());
        assert!(seal.read_blob(&blob(&abandoned[1])).await.is_ok());
        assert!(seal.outbox().await.unwrap().is_empty());
        let entries = chain(&seal).await;
        let opened = open_all(&seal, &k, &entries).await;
        assert_eq!(opened, (10..19).map(state).collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn a_genesis_origin_opens_and_nothing_else_does() {
        let dir = tempfile::tempdir().unwrap();
        let (store, id, _) = enrolled(dir.path()).await;
        let seal = store.seal(id);
        let k = store.enrolment.keys(id).unwrap();
        let entries = chain(&seal).await;
        let origin = seal.open_origin(&k, &entries[0].entry).await.unwrap();
        assert_eq!(
            origin,
            GenesisOrigin {
                class: crate::state::GenesisClass::None,
                incident: None,
                prior_copy_held: false,
                verified_at: None,
            }
        );
        assert!(matches!(
            seal.open_origin(&k, &entries[1].entry).await,
            Err(OpenError::NotGenesis(StateEntryKind::Snapshot))
        ));
    }

    /// A record that doesn't parse, wherever it is, removes nothing
    #[tokio::test]
    async fn an_unparseable_record_removes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, id, _) = enrolled(dir.path()).await;
        let seal = store.seal(id);
        let base = store.load_raw(id).await.unwrap().base;
        store.save_raw(id, state(11), base.as_ref()).await.unwrap();
        let orphan = Sha256Hex::from([0xab; 32]);
        let orphan_path = seal.dir().join(BLOBS).join(orphan.to_hex());
        let lost = seal.dir().join("lost").join("20261111T000000Z");
        std::fs::create_dir_all(lost.join("items")).unwrap();
        let bad = [
            seal.dir().join(SENT).join("bad.json"),
            seal.dir().join(OUTBOX).join("bad.json"),
            lost.join("INTENT"),
            lost.join("items").join("x.json"),
        ];
        std::fs::create_dir_all(seal.dir().join(SENT)).unwrap();
        for path in &bad {
            std::fs::write(&orphan_path, b"x").unwrap();
            let body: &[u8] = if path.ends_with("x.json") {
                br#"{"items": [{"ord": "not one"}]}"#
            } else {
                b"{ not json"
            };
            std::fs::write(path, body).unwrap();
            assert_eq!(seal.remove_unnamed_blobs().await.unwrap(), 0);
            assert!(orphan_path.exists(), "{}", path.display());
            std::fs::remove_file(path).unwrap();
        }
        // A blob copy under lost/ is not a record; other names are ignored
        std::fs::create_dir_all(lost.join("sealed").join(BLOBS)).unwrap();
        std::fs::write(lost.join("sealed").join(BLOBS).join("ab"), b"\0")
            .unwrap();
        std::fs::write(lost.join("NOTE"), b"free text").unwrap();
        assert_eq!(seal.remove_unnamed_blobs().await.unwrap(), 1);
        assert!(!orphan_path.exists());
    }

    /// Side lines keep their blobs: a `.displaced` delta and the keyframe
    /// it needs, `sent/*.lost` items, and a `HeadFile` under `lost/` with
    /// its keyframe, all still there and opening after a sweep
    #[tokio::test]
    async fn side_lines_still_open_after_a_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, id, _) = enrolled(dir.path()).await;
        let seal = store.seal(id);
        let k = store.enrolment.keys(id).unwrap();
        let mut base = store.load_raw(id).await.unwrap().base;
        for n in 11..16 {
            base = store.save_raw(id, state(n), base.as_ref()).await.unwrap();
        }
        for item in seal.outbox().await.unwrap() {
            seal.mark_sent(&item).await.unwrap();
        }
        let sent = seal.sent().await.unwrap();
        let entries: Vec<_> = sent.iter().map(|i| i.entry.clone()).collect();
        // The last delta goes aside as displaced, the rest as lost; the
        // head names no keyframe, so only the side lines name blobs
        let delta = sent
            .iter()
            .rev()
            .find(|i| {
                matches!(
                    i.entry.entry.blob.as_ref().unwrap().encoding,
                    BlobEncoding::Delta { .. }
                )
            })
            .unwrap()
            .clone();
        for item in &sent {
            let from = seal.dir().join(SENT).join(ord_name(item.ord, "json"));
            let to = if item.ord == delta.ord {
                seal.dir().join(OUTBOX).join(set_aside(item, "displaced"))
            } else {
                seal.dir().join(SENT).join(set_aside(item, "lost"))
            };
            std::fs::rename(from, to).unwrap();
        }
        let mut head = seal.head().await.unwrap().unwrap();
        let keyframe = head.keyframe.take().unwrap();
        write_atomic(
            &seal.dir().join(HEAD),
            &serde_json::to_vec(&head).unwrap(),
        )
        .await
        .unwrap();
        // A HeadFile under lost/ names an otherwise unnamed blob
        let orphan = Sha256Hex::from([0xcd; 32]);
        std::fs::write(seal.dir().join(BLOBS).join(orphan.to_hex()), b"x")
            .unwrap();
        let mut lost_head = head.clone();
        let mut lost_kf = keyframe.clone();
        lost_kf.entry.blob.as_mut().unwrap().sha256 = orphan;
        lost_head.keyframe = Some(lost_kf);
        let lost = seal.dir().join("lost").join("x").join(SEALED_DIR);
        std::fs::create_dir_all(&lost).unwrap();
        std::fs::write(
            lost.join(HEAD),
            serde_json::to_vec(&lost_head).unwrap(),
        )
        .unwrap();

        assert_eq!(seal.remove_unnamed_blobs().await.unwrap(), 0);
        assert!(seal.read_blob(&orphan).await.is_ok());
        let opened = open_all(&seal, &k, &entries).await;
        assert_eq!(opened, (10..16).map(state).collect::<Vec<_>>());
        assert!(
            seal.open_state(&k, &delta.entry.entry, Some(&keyframe.entry))
                .await
                .is_ok()
        );
    }

    /// Two migrations of one agent at once: both succeed, one marker is
    /// left, and it keeps the old one's time
    #[tokio::test]
    async fn concurrent_migrations_agree() {
        let at = std::time::SystemTime::UNIX_EPOCH
            + std::time::Duration::from_secs(1_760_000_000);
        for _ in 0..20 {
            let dir = tempfile::tempdir().unwrap();
            let id = AgentId::new();
            let a = AgentSeal::new(dir.path(), id);
            let b = AgentSeal::new(dir.path(), id);
            std::fs::create_dir_all(a.dir()).unwrap();
            let old = a.dir().join(LEGACY_ENROLLED);
            std::fs::write(&old, b"since").unwrap();
            std::fs::File::options()
                .write(true)
                .open(&old)
                .unwrap()
                .set_modified(at)
                .unwrap();
            let (x, y) = tokio::join!(
                tokio::spawn(async move { a.migrate_marker().await.unwrap() }),
                tokio::spawn(async move { b.migrate_marker().await.unwrap() }),
            );
            let got = [x.unwrap(), y.unwrap()];
            assert!(got.contains(&MarkerMigration::Migrated), "{got:?}");
            assert!(!got.contains(&MarkerMigration::NotEnrolled), "{got:?}");
            let seal = AgentSeal::new(dir.path(), id);
            assert!(seal.is_enrolled().await.unwrap());
            assert!(!seal.has_legacy_marker().await.unwrap());
            let new = seal.dir().join(CHAINED);
            assert_eq!(
                std::fs::metadata(&new).unwrap().modified().unwrap(),
                at
            );
            assert_eq!(std::fs::read(&new).unwrap(), b"since");
        }
    }

    #[test]
    fn a_commit_settles_by_where_the_head_is() {
        let new = HeadRef {
            entry_hash: Sha256Hex::from([1; 32]),
            seq: 3,
        };
        let base = HeadRef {
            entry_hash: Sha256Hex::from([2; 32]),
            seq: 2,
        };
        let io = || SealError::Io(std::io::Error::other("disk"));
        assert!(
            matches!(settle(Ok(new), Ok(None), Some(&base)), Settled::Committed(h) if h == new)
        );
        // Failed after the head moved: committed
        assert!(
            matches!(settle(Err(io()), Ok(Some(new)), Some(&base)), Settled::Committed(h) if h == new)
        );
        // Failed before: the base stands
        assert!(matches!(
            settle(Err(SealError::Raced), Ok(None), Some(&base)),
            Settled::Failed { kind: SealFailureKind::Raced, base: Some(b), .. } if b == base
        ));
        // Unknown: no base, recorded as io
        assert!(matches!(
            settle(Err(SealError::Raced), Err(io()), Some(&base)),
            Settled::Failed {
                kind: SealFailureKind::Io,
                base: None,
                ..
            }
        ));
    }

    fn format_of(store: &Store, id: AgentId) -> serde_json::Value {
        let raw: serde_json::Value = serde_json::from_slice(
            &std::fs::read(store.local.agent_dir(id).join("state.json"))
                .unwrap(),
        )
        .unwrap();
        raw["format"].clone()
    }

    /// An enrolled agent's state is marked so binaries before 0.158 refuse
    /// it; anyone else's is written as before. The mark changes no hash
    #[tokio::test]
    async fn an_enrolled_agents_state_is_marked_and_others_are_not() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, id, _) = enrolled(dir.path()).await;
        assert_eq!(format_of(&store, id), SEALED_FORMAT, "marked at enrolment");
        let base = store.load_raw(id).await.unwrap().base;
        assert!(matches!(store.recovery(id), Some(Recovery::Intact(_))));
        store.save_raw(id, state(90), base.as_ref()).await.unwrap();
        assert_eq!(format_of(&store, id), SEALED_FORMAT);
        store.load_raw(id).await.unwrap();
        assert!(matches!(store.recovery(id), Some(Recovery::Intact(_))));
        // Enrolled but not uploading: still marked
        store.enrolment.local_only.lock().unwrap().push(id);
        store.save_raw(id, state(91), None).await.unwrap();
        assert_eq!(format_of(&store, id), SEALED_FORMAT);

        // Not enrolled: format 1, byte for byte what FsStorage writes
        let other = AgentId::new();
        store.enrolment.add(other);
        store.save_raw(other, state(5), None).await.unwrap();
        let ours =
            std::fs::read(store.local.agent_dir(other).join("state.json"))
                .unwrap();
        let plain_dir = tempfile::tempdir().unwrap();
        let mut plain = FsStorage::new(plain_dir.path());
        plain.save_raw(other, state(5), None).await.unwrap();
        let theirs =
            std::fs::read(plain.agent_dir(other).join("state.json")).unwrap();
        assert_eq!(ours, theirs);
        assert!(!store.seal(other).dir().exists());
    }

    /// A state saved at format 2 (0.147-0.157) loads intact and saves at
    /// format 3 with the same plaintext hash
    #[tokio::test]
    async fn a_format_2_state_saves_at_3_with_the_same_hash() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, id, _) = enrolled(dir.path()).await;
        let path = store.local.agent_dir(id).join("state.json");
        let v2 = serde_json::to_vec_pretty(&serde_json::json!({
            "format": 2, "sealed": true, "state": state(10),
        }))
        .unwrap();
        std::fs::write(&path, v2).unwrap();
        let loaded = store.load_raw(id).await.unwrap();
        assert!(matches!(store.recovery(id), Some(Recovery::Intact(_))));
        let hash = plaintext_hash(&loaded.value);
        store
            .save_raw(id, loaded.value, loaded.base.as_ref())
            .await
            .unwrap();
        assert_eq!(format_of(&store, id), 3);
        let again = store.load_raw(id).await.unwrap().value;
        assert_eq!(plaintext_hash(&again), hash);
        assert!(matches!(store.recovery(id), Some(Recovery::Intact(_))));
        assert_eq!(codec::PLAINTEXT_FORMAT, 1);
    }

    /// The pre-0.158 marker, at every point a migration can stop: never
    /// read as chained until migrated, never left with neither marker, and
    /// a rerun finishes
    #[tokio::test]
    async fn the_old_marker_migrates_and_a_crash_never_loses_both() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, id, _) = enrolled(dir.path()).await;
        let seal = store.seal(id);
        let old = seal.dir().join(LEGACY_ENROLLED);
        let new = seal.dir().join(CHAINED);
        let enrolled_at = std::time::SystemTime::UNIX_EPOCH
            + std::time::Duration::from_secs(1_760_000_000);
        // (old, new, leftover tmp) as a crash leaves them
        let states = [
            (true, false, false),
            (true, false, true),
            (true, true, false),
            (false, true, false),
        ];
        for (has_old, has_new, writing) in states {
            let _ = std::fs::remove_file(&old);
            let _ = std::fs::remove_file(&new);
            for (path, present) in [(&old, has_old), (&new, has_new)] {
                // A completed earlier run's `new` already has the old time
                if present {
                    std::fs::write(path, b"since").unwrap();
                    std::fs::File::options()
                        .write(true)
                        .open(path)
                        .unwrap()
                        .set_modified(enrolled_at)
                        .unwrap();
                }
            }
            if writing {
                std::fs::write(seal.dir().join("chained.writing"), b"")
                    .unwrap();
            }
            let label = format!("{has_old} {has_new} {writing}");
            assert_eq!(seal.has_legacy_marker().await.unwrap(), has_old);
            assert_eq!(seal.is_enrolled().await.unwrap(), has_new, "{label}");
            let got = seal.migrate_marker().await.unwrap();
            let want = if has_old {
                MarkerMigration::Migrated
            } else {
                MarkerMigration::Already
            };
            assert_eq!(got, want, "{label}");
            assert!(new.exists() && !old.exists(), "{label}");
            assert!(!seal.has_legacy_marker().await.unwrap());
            let modified = std::fs::metadata(&new).unwrap().modified().unwrap();
            assert_eq!(modified, enrolled_at, "{label}");
            assert_eq!(std::fs::read(&new).unwrap(), b"since", "{label}");
            assert_eq!(
                seal.migrate_marker().await.unwrap(),
                MarkerMigration::Already
            );
        }
        // Old marker only: never a plain save. The state is written marked,
        // the load has no base and says why, and the unsealed write is
        // recorded, so the start after the migration holds the agent
        std::fs::remove_file(&new).unwrap();
        std::fs::write(&old, b"").unwrap();
        let before = chain(&seal).await.len();
        assert_eq!(store.load_raw(id).await.unwrap().base, None);
        assert_eq!(
            store.recovery(id),
            Some(Recovery::Unreadable(SealFailureKind::Unmigrated))
        );
        store.save_raw(id, state(70), None).await.unwrap();
        assert_eq!(chain(&seal).await.len(), before, "not sealed");
        assert_eq!(format_of(&store, id), SEALED_FORMAT);
        assert_eq!(
            seal.seal_failed().await.unwrap().unwrap().error,
            SealFailureKind::Unmigrated
        );
        assert_eq!(
            seal.migrate_marker().await.unwrap(),
            MarkerMigration::Migrated
        );
        store.load_raw(id).await.unwrap();
        assert!(matches!(
            store.recovery(id),
            Some(Recovery::SealFailed(_, SealFailureKind::Unmigrated))
        ));

        // Neither: nothing created
        let other = store.seal(AgentId::new());
        assert_eq!(
            other.migrate_marker().await.unwrap(),
            MarkerMigration::NotEnrolled
        );
        assert!(!other.dir().exists());
    }
}
