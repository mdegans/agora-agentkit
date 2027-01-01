//! [`AgoraOutbox`]: uploads each agent's committed entries in order, away
//! from the reactor's storage lock

use std::path::PathBuf;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::chain::{SignedStateEntry, StateEntry};
use super::storage::{
    AgentSeal, Enrolment, Held, OpenError, Outbox, OutboxItem, SealError,
};
use super::verify::{HeadStatus, head_status};
use crate::client::{
    ActWaits, Client, Error as ClientError, StateAuth, state_act_waits,
    state_blob_erased, state_conflict,
};
use crate::enums::StateEntryKind;
use crate::govlog::Sha256Hex;
use crate::ids::AgentId;
use crate::requests::ErasedBy;

const STATUS: &str = "status.json";
/// `sealed/healing.json`: [`HealMemory`]
const HEALING: &str = "healing.json";
/// How long a damaged list is trusted when Agora's count is unchanged
const RELIST_AFTER: chrono::TimeDelta = chrono::TimeDelta::days(1);

/// Damaged blobs one drain sends again, at most
pub const HEAL_PER_DRAIN: usize = 64;

/// `sealed/status.json`: how the last drain left the agent
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrainStatus {
    pub status: HeadStatus,
    pub at: DateTime<Utc>,
    /// Items still in the outbox
    pub waiting: usize,
    /// What `sealed/` holds back, for an alert while a fork waits
    #[serde(default)]
    pub held: Held,
}

/// What one [`AgoraOutbox::drain`] did
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Drained {
    Ran(DrainReport),
    /// Nothing was read or sent: the agent doesn't
    /// [`upload`](Enrolment::uploads). Checked first
    LocalOnly,
    /// Nothing was sent: no `sealed/chained`, so no chain
    NotEnrolled,
    /// Nothing was read or sent: an operator's erase isn't finished
    /// ([`AgentSeal::finish_erase`]), and what it began with has to stay
    Erasing,
    /// [`uploads`](Enrolment::uploads) turned false mid-drain: `uploaded`
    /// items went before it, and the rest wait in the outbox, as after a
    /// network error
    Withdrawn {
        uploaded: usize,
        /// Damaged blobs sent again before it
        healed: usize,
    },
}

/// Called once by a [`drain_with`](AgoraOutbox::drain_with) that is about
/// to upload, so a caller can record what it sends
#[async_trait::async_trait]
pub trait BeforeUpload: Send {
    /// After the drain's [`uploads`](Enrolment::uploads) check passed for
    /// the first item, before its first network call, with every item it
    /// will try in order. Never called when there is nothing to send
    async fn before_upload(&mut self, items: &[OutboxItem]);
}

#[async_trait::async_trait]
impl BeforeUpload for () {
    async fn before_upload(&mut self, _: &[OutboxItem]) {}
}

/// What a [`Drained::Ran`] uploaded, and how it left the agent
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrainReport {
    pub uploaded: usize,
    pub status: HeadStatus,
    pub waiting: usize,
    pub held: Held,
    pub healing: Healing,
    /// An operator's act Agora doesn't take yet, by its entry's seq: it and
    /// everything after it stay in the outbox, and the next drain tries
    /// again. Not a fork, and not an error
    pub waits: Option<(u64, ActWaits)>,
}

/// The blobs Agora's check at rest found missing or damaged, and what a
/// drain did about them
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Healing {
    pub damaged: Damage,
    /// Sent again from here, whole
    pub healed: usize,
    /// Not here, or here but not hashing to its name: nothing to send. As
    /// last listed, when the list wasn't fetched again
    pub unhealable: usize,
    /// An error stopped it before the list's end: the counts are partial
    pub interrupted: bool,
}

/// What a drain learned of Agora's damaged blobs
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Damage {
    /// Not learned this drain (the head unread, or the drain held): never
    /// read it as none
    #[default]
    Unknown,
    /// The server says nothing of it (one before the check)
    NotReported,
    /// Agora's count; 0 is none
    Reported(u64),
}

/// `sealed/healing.json`: the last damaged list fetched, so an unchanged
/// count isn't listed again within [`RELIST_AFTER`]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct HealMemory {
    damaged: u64,
    listed_at: DateTime<Utc>,
    unhealable: usize,
}

/// The tombstone in `items` that erases what `entry` holds, if any. An entry
/// waits in the outbox only with everything after it, its tombstone included
fn tombstone_of<'a>(
    items: &'a [OutboxItem],
    entry: &SignedStateEntry,
) -> Option<&'a SignedStateEntry> {
    let version = match entry.entry.kind {
        StateEntryKind::Reencoded => entry.entry.target?,
        _ => entry.entry_hash(),
    };
    items.iter().map(|i| &i.entry).find(|e| {
        e.entry.kind == StateEntryKind::Deleted
            && e.entry.target == Some(version)
    })
}

/// How a heal ended
#[derive(PartialEq)]
enum Healed {
    Done,
    /// `uploads` turned false
    Withdrawn,
}

/// A drain that stopped; the items stay where they are
#[derive(Debug, thiserror::Error)]
pub enum DrainError {
    #[error(transparent)]
    Seal(#[from] SealError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error("no sealing keys for this agent")]
    NoKeys,
    /// A tombstone, or a version brought back, goes with the operator's act it
    /// holds, or not at all
    #[error("opening the operator's act at entry {seq}: {error}")]
    Act { seq: u64, error: OpenError },
}

/// The local head, outbox and what `sealed/` holds back, read together
/// under the agent's lock, which a save holds from prepare to commit: a
/// save is in all three or in none
struct Local {
    head: Option<Sha256Hex>,
    /// Oldest first
    outbox: Vec<StateEntry>,
    held: Held,
}

impl Local {
    /// Local reads only: the lock is never held across a network call
    async fn read(seal: &AgentSeal) -> Result<Self, SealError> {
        let _lock = seal.lock().await?;
        let head = seal.head().await?.map(|h| h.head.entry_hash);
        let outbox: Vec<StateEntry> = seal
            .outbox()
            .await?
            .into_iter()
            .map(|i| i.entry.entry)
            .collect();
        let mut held = seal.held().await?;
        // One count of the outbox, the one the status is read from
        held.outbox_items = outbox.len();
        Ok(Self { head, outbox, held })
    }
}

/// Where a drain ended, for [`finish`](AgoraOutbox::finish)'s log
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
    /// After the uploads, against Agora's head
    Drained,
    /// At a `409`: Agora refused an entry
    Conflict,
}

/// Whether a drain that ended so logs the agent's uploads as held, at
/// error. At a drain's end `Pending` is a save that landed during it,
/// which the next drain uploads; at a `409` it is not
fn logs_held(status: HeadStatus, ending: Ending) -> bool {
    !matches!(
        (status, ending),
        (HeadStatus::Same, _) | (HeadStatus::Pending, Ending::Drained)
    )
}

/// The [`Outbox`] that uploads to Agora. Clone it: one copy goes to
/// [`Mirrored`](super::storage::Mirrored), another runs the drain
#[derive(Clone)]
pub struct AgoraOutbox<E> {
    client: Client,
    /// The `FsStorage` root, `<root>/<agent_id>/sealed`
    root: PathBuf,
    enrolment: Arc<E>,
    wake: Arc<tokio::sync::Notify>,
}

impl<E> Outbox for AgoraOutbox<E>
where
    E: Send + Sync,
{
    fn notify(&self, _id: AgentId) {
        self.wake.notify_one();
    }
}

impl<E: Enrolment> AgoraOutbox<E> {
    pub fn new(
        client: Client,
        root: impl Into<PathBuf>,
        enrolment: Arc<E>,
    ) -> Self {
        Self {
            client,
            root: root.into(),
            enrolment,
            wake: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// Until an entry is committed
    pub async fn notified(&self) {
        self.wake.notified().await
    }

    fn seal(&self, id: AgentId) -> AgentSeal {
        AgentSeal::new(&self.root.join(id.to_string()), id)
    }

    /// Upload `id`'s outbox, oldest first: the blob, then the entry. On a
    /// `409` the rest is held and the status recorded. Never deletes, and
    /// touches nothing for an agent that doesn't
    /// [`upload`](Enrolment::uploads), which is asked again before each
    /// item
    pub async fn drain(&self, id: AgentId) -> Result<Drained, DrainError> {
        self.drain_with(id, &mut ()).await
    }

    /// [`drain`](Self::drain), telling `before` what it is about to send
    pub async fn drain_with<B: BeforeUpload + ?Sized>(
        &self,
        id: AgentId,
        before: &mut B,
    ) -> Result<Drained, DrainError> {
        if !self.enrolment.uploads(id) {
            return Ok(Drained::LocalOnly);
        }
        let seal = self.seal(id);
        if !seal.is_enrolled().await? {
            return Ok(Drained::NotEnrolled);
        }
        if seal.is_erasing().await? {
            return Ok(Drained::Erasing);
        }
        let keys = self.enrolment.keys(id).ok_or(DrainError::NoKeys)?;
        let auth = StateAuth {
            agent_id: id,
            key: &keys.signing,
        };
        let items = seal.outbox().await?;
        let mut uploaded = 0;
        let mut waits = None;
        for (i, item) in items.iter().enumerate() {
            if !self.enrolment.uploads(id) {
                tracing::info!(
                    agent_id = %id,
                    uploaded,
                    waiting = items.len() - i,
                    "sealed uploads stopped: uploading was switched off"
                );
                return Ok(Drained::Withdrawn {
                    uploaded,
                    healed: 0,
                });
            }
            if i == 0 {
                before.before_upload(&items).await;
            }
            // Erased while it waited: its content is never sent, whether or
            // not it is still here
            let tombstone = tombstone_of(&items, &item.entry);
            if tombstone.is_none()
                && let Some(blob) = &item.entry.entry.blob
            {
                let sealed = seal.read_blob(&blob.sha256).await?;
                self.client
                    .put_state_blob(auth, &blob.sha256, &sealed)
                    .await?;
            }
            let act = async |e: &SignedStateEntry| {
                let act = seal.act_in(&keys, &e.entry).await;
                act.map(|act| act.map(|act| act.signed().clone())).map_err(
                    |error| DrainError::Act {
                        seq: e.entry.seq,
                        error,
                    },
                )
            };
            let posted = match tombstone {
                Some(t) => {
                    let erased_by = ErasedBy {
                        tombstone: t.clone(),
                        act: act(t).await?.expect("a tombstone holds one"),
                    };
                    self.client
                        .post_erased_state_entry(auth, &item.entry, &erased_by)
                        .await
                }
                // From before it uploaded: a tombstone, or a version brought
                // back
                None => match act(&item.entry).await? {
                    Some(act) => {
                        self.client
                            .post_acted_entry(auth, &item.entry, &act)
                            .await
                    }
                    None => {
                        self.client.post_state_entry(auth, &item.entry).await
                    }
                },
            };
            match posted {
                Ok(_) => {}
                Err(e) if state_conflict(&e).is_some() => {
                    let server: Vec<Sha256Hex> = self
                        .client
                        .get_state_chain(auth)
                        .await?
                        .iter()
                        .map(|e| e.entry_hash())
                        .collect();
                    if !server.contains(&item.entry.entry_hash()) {
                        // Read now, not `items[i..]`: a save may have
                        // committed since. Its entry comes after item `i`,
                        // which decides the status
                        let local = Local::read(&seal).await?;
                        let status = head_status(
                            local.head.as_ref(),
                            &local.outbox,
                            &server,
                        );
                        tracing::warn!(
                            agent_id = %id,
                            status = ?status,
                            waiting = local.outbox.len(),
                            "sealed uploads held: the server's head moved on"
                        );
                        return self
                            .finish(
                                &seal,
                                Ending::Conflict,
                                uploaded,
                                status,
                                local,
                                Healing::default(),
                            )
                            .await
                            .map(Drained::Ran);
                    }
                    // Taken before, unacknowledged
                }
                Err(e) if let Some(why) = state_act_waits(&e) => {
                    let seq = item.entry.entry.seq;
                    tracing::warn!(
                        agent_id = %id,
                        seq,
                        why = ?why,
                        waiting = items.len() - i,
                        "sealed uploads wait at an operator's act"
                    );
                    waits = Some((seq, why));
                    break;
                }
                Err(e) => return Err(e.into()),
            }
            seal.mark_sent(item).await?;
            uploaded += 1;
        }
        let pruned = seal.remove_unnamed_blobs().await?;
        tracing::debug!(agent_id = %id, uploaded, pruned, "sealed outbox drained");
        if !self.enrolment.uploads(id) {
            return Ok(Drained::Withdrawn {
                uploaded,
                healed: 0,
            });
        }
        // The local state is read after Agora's head, so a save that
        // committed while the drain ran (agentkit#320) is in it
        let head = self.client.get_state_head(auth).await;
        let (status, local, healing) = match head {
            Err(e) => {
                tracing::warn!(
                    agent_id = %id,
                    error = %e,
                    "Agora's head unread after a drain; status unchecked"
                );
                (
                    HeadStatus::Unchecked,
                    Local::read(&seal).await?,
                    Healing::default(),
                )
            }
            Ok(head) => {
                let local = Local::read(&seal).await?;
                let status = self
                    .status_against(
                        &seal,
                        &local,
                        auth,
                        head.head.map(|h| h.entry_hash),
                    )
                    .await;
                let mut healing = Healing {
                    damaged: head
                        .damaged_blobs
                        .map_or(Damage::NotReported, Damage::Reported),
                    ..Healing::default()
                };
                match self.heal(id, &seal, auth, &mut healing).await {
                    Ok(Healed::Done) => {}
                    Ok(Healed::Withdrawn) => {
                        return Ok(Drained::Withdrawn {
                            uploaded,
                            healed: healing.healed,
                        });
                    }
                    // The uploads stand; the next drain looks again
                    Err(e) => {
                        tracing::warn!(
                            agent_id = %id,
                            error = %e,
                            healed = healing.healed,
                            "healing damaged sealed blobs stopped"
                        );
                        healing.interrupted = true;
                    }
                }
                (status, local, healing)
            }
        };
        self.finish(&seal, Ending::Drained, uploaded, status, local, healing)
            .await
            .map(|report| Drained::Ran(DrainReport { waits, ..report }))
    }

    /// The local head and outbox, read together, against the server's
    /// head: the same hash is `Same`; otherwise the chain decides, and a
    /// chain that can't be read leaves it [`Unchecked`](HeadStatus::Unchecked)
    async fn status_against(
        &self,
        seal: &AgentSeal,
        local: &Local,
        auth: StateAuth<'_>,
        server_head: Option<Sha256Hex>,
    ) -> HeadStatus {
        if local.head == server_head {
            return HeadStatus::Same;
        }
        match self.client.get_state_chain(auth).await {
            Ok(chain) => {
                let server: Vec<Sha256Hex> =
                    chain.iter().map(|e| e.entry_hash()).collect();
                head_status(local.head.as_ref(), &local.outbox, &server)
            }
            Err(e) => {
                tracing::warn!(
                    agent_id = %seal.agent_id(),
                    error = %e,
                    "Agora's chain unread; status unchecked"
                );
                HeadStatus::Unchecked
            }
        }
    }

    /// Send again, up to [`HEAL_PER_DRAIN`] PUTs, the blobs Agora's check
    /// at rest found missing or damaged that are here and hash to their
    /// names, counting into `healing` as it goes. An unchanged count isn't
    /// listed again within [`RELIST_AFTER`]
    async fn heal(
        &self,
        id: AgentId,
        seal: &AgentSeal,
        auth: StateAuth<'_>,
        healing: &mut Healing,
    ) -> Result<Healed, DrainError> {
        let Damage::Reported(damaged) = healing.damaged else {
            return Ok(Healed::Done);
        };
        let memory_path = seal.dir().join(HEALING);
        let memory: Option<HealMemory> =
            match tokio::fs::read(&memory_path).await {
                Ok(bytes) => serde_json::from_slice(&bytes).ok(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(e.into()),
            };
        if damaged == 0 {
            if memory.is_some() {
                tokio::fs::remove_file(&memory_path).await?;
            }
            return Ok(Healed::Done);
        }
        if let Some(m) = memory
            && m.damaged == damaged
            && Utc::now() - m.listed_at < RELIST_AFTER
        {
            healing.unhealable = m.unhealable;
            return Ok(Healed::Done);
        }
        let listed = self.client.get_state_problems(auth).await?.damaged_blobs;
        for blob in &listed {
            if healing.healed == HEAL_PER_DRAIN {
                break;
            }
            let bytes = match seal.read_blob(&blob.sha256).await {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    healing.unhealable += 1;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let hashed = Sha256Hex::from(<[u8; 32]>::from(
                <sha2::Sha256 as sha2::Digest>::digest(&bytes),
            ));
            if hashed != blob.sha256 {
                tracing::error!(
                    agent_id = %id,
                    sha256 = %blob.sha256,
                    "a sealed blob here doesn't hash to its name; not sent"
                );
                healing.unhealable += 1;
                continue;
            }
            if !self.enrolment.uploads(id) {
                return Ok(Healed::Withdrawn);
            }
            match self.client.put_state_blob(auth, &blob.sha256, &bytes).await {
                Ok(_) => healing.healed += 1,
                // Erased since it was listed
                Err(e) if state_blob_erased(&e) => tracing::info!(
                    agent_id = %id,
                    sha256 = %blob.sha256,
                    "a sealed blob Agora listed as damaged was erased; not sent"
                ),
                Err(e) => return Err(e.into()),
            }
        }
        let changed = memory.is_none_or(|m| m.unhealable != healing.unhealable);
        if changed || healing.healed > 0 {
            tracing::warn!(
                agent_id = %id,
                damaged,
                healed = healing.healed,
                unhealable = healing.unhealable,
                "blobs Agora found damaged at rest; whole copies sent again"
            );
        }
        let memory = HealMemory {
            damaged,
            listed_at: Utc::now(),
            unhealable: healing.unhealable,
        };
        super::storage::write_atomic(
            &memory_path,
            &serde_json::to_vec_pretty(&memory).map_err(SealError::from)?,
        )
        .await?;
        Ok(Healed::Done)
    }

    /// Record how the drain left the agent: `waiting` and `held` from
    /// the same `local` the status was read from
    async fn finish(
        &self,
        seal: &AgentSeal,
        ending: Ending,
        uploaded: usize,
        status: HeadStatus,
        local: Local,
        healing: Healing,
    ) -> Result<DrainReport, DrainError> {
        let Local { outbox, held, .. } = local;
        let waiting = outbox.len();
        if !logs_held(status, ending) {
            if status == HeadStatus::Pending {
                // A save committed during the drain; its notify starts
                // the next, which uploads it. Not held
                tracing::debug!(
                    agent_id = %seal.agent_id(),
                    waiting,
                    "sealed versions saved during the drain wait for the next"
                );
            }
        } else {
            tracing::error!(
                agent_id = %seal.agent_id(),
                status = ?status,
                outbox_items = held.outbox_items,
                blobs = held.blobs,
                blob_bytes = held.blob_bytes,
                forks = held.displaced,
                "sealed uploads held; an operator resolves it (sealed-accept)"
            );
        }
        let file = DrainStatus {
            status,
            at: Utc::now(),
            waiting,
            held,
        };
        super::storage::write_atomic(
            &seal.dir().join(STATUS),
            &serde_json::to_vec_pretty(&file).map_err(SealError::from)?,
        )
        .await?;
        Ok(DrainReport {
            uploaded,
            status,
            waiting,
            held,
            healing,
            waits: None,
        })
    }

    /// The last [`drain`](Self::drain)'s status, if any
    pub async fn status(
        &self,
        id: AgentId,
    ) -> Result<Option<DrainStatus>, DrainError> {
        match tokio::fs::read(self.seal(id).dir().join(STATUS)).await {
            Ok(bytes) => Ok(Some(
                serde_json::from_slice(&bytes).map_err(SealError::from)?,
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SigningKey;

    use crate::state::SignedStateEntry;
    use crate::state::codec::KeyframePolicy;
    use crate::state::crypto::StateKey;
    use crate::state::keyring::StateKeyring;
    use crate::state::storage::Erase;
    use crate::state::storage::SealKeys;
    use crate::state::verify::{TrustedKeys, verify_chain};
    use crate::state::{GenesisClass, GenesisOrigin};
    use httpmock::prelude::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// One agent's keys, and whether it uploads
    struct One {
        signing: [u8; 32],
        state: [u8; 32],
        uploads: AtomicBool,
        key_reads: AtomicUsize,
    }

    impl Enrolment for One {
        fn uploads(&self, _: AgentId) -> bool {
            self.uploads.load(Ordering::SeqCst)
        }

        fn keys(&self, _: AgentId) -> Option<SealKeys> {
            self.key_reads.fetch_add(1, Ordering::SeqCst);
            Some(SealKeys {
                signing: SigningKey::from_bytes(&self.signing),
                state_keys: StateKeyring::new(
                    0,
                    StateKey::from_bytes(zeroize::Zeroizing::new(self.state)),
                ),
            })
        }
    }

    async fn setup(
        server: &MockServer,
    ) -> (tempfile::TempDir, AgoraOutbox<One>, AgentId) {
        setup_uploading(server, true).await
    }

    /// An enrolled agent with its genesis and one state in the outbox
    async fn setup_uploading(
        server: &MockServer,
        uploads: bool,
    ) -> (tempfile::TempDir, AgoraOutbox<One>, AgentId) {
        let dir = tempfile::tempdir().unwrap();
        let id = AgentId::new();
        let enrolment = Arc::new(One {
            signing: [3; 32],
            state: *StateKey::generate().expose(),
            uploads: AtomicBool::new(uploads),
            key_reads: AtomicUsize::new(0),
        });
        let seal = AgentSeal::new(&dir.path().join(id.to_string()), id);
        let keys = enrolment.keys(id).unwrap();
        let origin = GenesisOrigin {
            class: GenesisClass::Unknown,
            incident: None,
            prior_copy_held: false,
            verified_at: None,
        };
        seal.genesis(&keys, &origin, Utc::now()).await.unwrap();
        seal.append_state(
            &keys,
            &KeyframePolicy::default(),
            StateEntryKind::Snapshot,
            &serde_json::json!({ "memory": "m" }),
            Utc::now(),
        )
        .await
        .unwrap();
        seal.enroll().await.unwrap();
        let client =
            Client::new(url::Url::parse(&server.base_url()).unwrap()).unwrap();
        let outbox = AgoraOutbox::new(client, dir.path(), enrolment);
        (dir, outbox, id)
    }

    fn ran(drained: Drained) -> DrainReport {
        match drained {
            Drained::Ran(report) => report,
            other => panic!("{other:?}"),
        }
    }

    async fn blob_count(seal: &AgentSeal) -> usize {
        let mut n = 0;
        let mut rd =
            tokio::fs::read_dir(seal.dir().join("blobs")).await.unwrap();
        while rd.next_entry().await.unwrap().is_some() {
            n += 1;
        }
        n
    }

    /// `GET /api/state/head` answering the local head, and `damaged`
    async fn serve_head<'a>(
        server: &'a MockServer,
        outbox: &AgoraOutbox<One>,
        id: AgentId,
        damaged: Option<u64>,
    ) -> httpmock::Mock<'a> {
        let head = outbox.seal(id).head().await.unwrap().unwrap().head;
        let mut body = serde_json::json!({
            "head": { "entry_hash": head.entry_hash.to_hex(), "seq": head.seq, "updated_at": "2026-11-02T00:00:00Z" },
            "stored_bytes": 0,
        });
        if let Some(n) = damaged {
            body["damaged_blobs"] = n.into();
        }
        server
            .mock_async(|when, then| {
                when.method(GET).path("/agora/api/state/head");
                then.status(200).json_body(body);
            })
            .await
    }

    fn head_json() -> serde_json::Value {
        serde_json::json!({
            "id": uuid::Uuid::nil(),
            "head": { "entry_hash": "00".repeat(32), "seq": 0, "updated_at": "2026-11-02T00:00:00Z" },
        })
    }

    #[tokio::test]
    async fn the_outbox_drains_in_order_and_moves_to_sent() {
        let server = MockServer::start_async().await;
        let (_dir, outbox, id) = setup(&server).await;
        let blobs = server
            .mock_async(|when, then| {
                when.method(PUT).path_includes("/api/state/blobs/");
                then.status(200).json_body(serde_json::json!({
                    "id": uuid::Uuid::nil(), "sha256": "00".repeat(32), "size_bytes": 1,
                }));
            })
            .await;
        let entries = server
            .mock_async(|when, then| {
                when.method(POST).path("/agora/api/state/entries");
                then.status(200).json_body(head_json());
            })
            .await;
        serve_head(&server, &outbox, id, None).await;
        let report = ran(outbox.drain(id).await.unwrap());
        assert_eq!(report.uploaded, 2);
        assert_eq!(report.status, HeadStatus::Same);
        assert_eq!(report.healing.damaged, Damage::NotReported);
        blobs.assert_calls_async(2).await;
        entries.assert_calls_async(2).await;
        let seal = outbox.seal(id);
        assert!(seal.outbox().await.unwrap().is_empty());
        assert_eq!(seal.sent().await.unwrap().len(), 2);
        // Every sent version's blob stays
        for item in seal.sent().await.unwrap() {
            let sha = item.entry.entry.blob.unwrap().sha256;
            assert!(seal.read_blob(&sha).await.is_ok());
        }
        assert_eq!(blob_count(&seal).await, 2);
        // Its siblings untouched
        for f in ["head.json", "chained"] {
            assert!(seal.dir().join(f).exists(), "{f}");
        }
        assert_eq!(
            outbox.status(id).await.unwrap().unwrap().status,
            HeadStatus::Same
        );
    }

    #[tokio::test]
    async fn a_conflict_holds_the_rest_and_keeps_it() {
        let server = MockServer::start_async().await;
        let (_dir, outbox, id) = setup(&server).await;
        server
            .mock_async(|when, then| {
                when.method(PUT);
                then.status(200).json_body(serde_json::json!({
                    "id": uuid::Uuid::nil(), "sha256": "00".repeat(32), "size_bytes": 1,
                }));
            })
            .await;
        server
            .mock_async(|when, then| {
                when.method(POST).path("/agora/api/state/entries");
                then.status(409).json_body(serde_json::json!({
                    "head": { "entry_hash": "11".repeat(32), "seq": 0, "updated_at": "2026-11-02T00:00:00Z" },
                }));
            })
            .await;
        // Someone else's genesis is the server's head
        let mut other =
            outbox.seal(id).outbox().await.unwrap()[0].entry.clone();
        other.entry.state_at += 1;
        let other = other.entry.sign(&SigningKey::from_bytes(&[3; 32]));
        let stored = serde_json::json!({
            "id": uuid::Uuid::nil(),
            "entry": other.entry,
            "signature": other.signature,
            "received_at": "2026-11-02T00:00:00Z",
        });
        server
            .mock_async(|when, then| {
                when.method(GET).path("/agora/api/state/entries");
                then.status(200).json_body(serde_json::json!({
                    "entries": [stored], "next_after": null,
                }));
            })
            .await;
        let report = ran(outbox.drain(id).await.unwrap());
        assert_eq!(report.uploaded, 0);
        assert_eq!(report.status, HeadStatus::Diverged);
        assert_eq!(report.waiting, 2);
        assert_eq!(report.held.outbox_items, 2);
        assert_eq!(report.held.blobs, 2);
        assert!(report.held.blob_bytes >= 2 * 1024);
        let status = outbox.status(id).await.unwrap().unwrap();
        assert_eq!(status.status, HeadStatus::Diverged);
        assert_eq!(status.held, report.held);
        assert_eq!(
            outbox.seal(id).outbox().await.unwrap().len(),
            2,
            "nothing lost"
        );
        // Blobs not acknowledged are all kept
        let mut n = 0;
        let mut rd = tokio::fs::read_dir(outbox.seal(id).dir().join("blobs"))
            .await
            .unwrap();
        while rd.next_entry().await.unwrap().is_some() {
            n += 1;
        }
        assert_eq!(n, 2);
    }

    /// An agent that doesn't upload: no key read, no call made, nothing
    /// moved or written, and an outcome of its own
    #[tokio::test]
    async fn a_local_only_agent_drains_nothing() {
        let server = MockServer::start_async().await;
        let any = server
            .mock_async(|_, then| {
                then.status(500);
            })
            .await;
        let (_dir, outbox, id) = setup_uploading(&server, false).await;
        let seal = outbox.seal(id);
        let items = seal.outbox().await.unwrap();
        let blobs = blob_count(&seal).await;
        let key_reads = outbox.enrolment.key_reads.load(Ordering::SeqCst);

        assert_eq!(outbox.drain(id).await.unwrap(), Drained::LocalOnly);
        any.assert_calls_async(0).await;
        assert_eq!(
            outbox.enrolment.key_reads.load(Ordering::SeqCst),
            key_reads,
            "no key read"
        );
        assert_eq!(seal.outbox().await.unwrap(), items);
        assert!(seal.sent().await.unwrap().is_empty());
        assert_eq!(blob_count(&seal).await, blobs);
        assert_eq!(outbox.status(id).await.unwrap(), None, "nothing written");
    }

    /// Chained while local-only, then uploading: the whole chain goes up
    /// in order and verifies as the server received it
    #[tokio::test]
    async fn uploads_switched_on_sends_the_whole_local_chain_in_order() {
        let server = MockServer::start_async().await;
        let (_dir, outbox, id) = setup_uploading(&server, false).await;
        let seal = outbox.seal(id);
        let keys = outbox.enrolment.keys(id).unwrap();
        for n in 0..4 {
            seal.append_state(
                &keys,
                &KeyframePolicy::default(),
                StateEntryKind::Snapshot,
                &serde_json::json!({ "memory": format!("m{n}").repeat(200) }),
                Utc::now(),
            )
            .await
            .unwrap();
        }
        assert_eq!(outbox.drain(id).await.unwrap(), Drained::LocalOnly);
        let local: Vec<_> = seal
            .outbox()
            .await
            .unwrap()
            .into_iter()
            .map(|i| i.entry)
            .collect();
        assert_eq!(local.len(), 6, "genesis, a state, four more");

        outbox.enrolment.uploads.store(true, Ordering::SeqCst);
        server
            .mock_async(|when, then| {
                when.method(PUT).path_includes("/api/state/blobs/");
                then.status(200).json_body(serde_json::json!({
                    "id": uuid::Uuid::nil(), "sha256": "00".repeat(32), "size_bytes": 1,
                }));
            })
            .await;
        #[derive(serde::Deserialize)]
        struct Posted {
            entry: SignedStateEntry,
        }
        let posted = Arc::new(Mutex::new(Vec::new()));
        let record = posted.clone();
        server
            .mock_async(move |when, then| {
                when.method(POST).path("/agora/api/state/entries").is_true(
                    move |req| {
                        let p: Posted =
                            serde_json::from_slice(req.body_ref()).unwrap();
                        record.lock().unwrap().push(p.entry);
                        true
                    },
                );
                then.status(200).json_body(head_json());
            })
            .await;
        serve_head(&server, &outbox, id, None).await;
        let report = ran(outbox.drain(id).await.unwrap());
        assert_eq!(report.uploaded, 6);
        assert_eq!(report.status, HeadStatus::Same);
        let posted = posted.lock().unwrap().clone();
        assert_eq!(posted, local, "every entry, in order");
        let vk = SigningKey::from_bytes(&[3; 32]).verifying_key();
        let report = verify_chain(id, &posted, &TrustedKeys::new(vk));
        assert!(report.intact, "{:?}", report.problems);
    }

    /// Appends `n` more states to `id`'s chain
    async fn more(outbox: &AgoraOutbox<One>, id: AgentId, n: usize) {
        let keys = outbox.enrolment.keys(id).unwrap();
        for i in 0..n {
            outbox
                .seal(id)
                .append_state(
                    &keys,
                    &KeyframePolicy::default(),
                    StateEntryKind::Snapshot,
                    &serde_json::json!({ "memory": format!("x{i}").repeat(100) }),
                    Utc::now(),
                )
                .await
                .unwrap();
        }
    }

    async fn accept_blobs(server: &MockServer) -> httpmock::Mock<'_> {
        server
            .mock_async(|when, then| {
                when.method(PUT).path_includes("/api/state/blobs/");
                then.status(200).json_body(serde_json::json!({
                    "id": uuid::Uuid::nil(), "sha256": "00".repeat(32), "size_bytes": 1,
                }));
            })
            .await
    }

    /// Uploading switched off after the first item: that one is on the
    /// server and in `sent/`, the rest wait, and nothing else is written
    #[tokio::test]
    async fn a_withdrawal_stops_the_drain_at_the_next_item() {
        let server = MockServer::start_async().await;
        let (_dir, outbox, id) = setup(&server).await;
        more(&outbox, id, 2).await;
        accept_blobs(&server).await;
        let enrolment = outbox.enrolment.clone();
        let entries = server
            .mock_async(move |when, then| {
                when.method(POST).path("/agora/api/state/entries").is_true(
                    move |_| {
                        enrolment.uploads.store(false, Ordering::SeqCst);
                        true
                    },
                );
                then.status(200).json_body(head_json());
            })
            .await;
        assert_eq!(
            outbox.drain(id).await.unwrap(),
            Drained::Withdrawn {
                uploaded: 1,
                healed: 0
            }
        );
        entries.assert_calls_async(1).await;
        let seal = outbox.seal(id);
        assert_eq!(seal.sent().await.unwrap().len(), 1);
        assert_eq!(seal.outbox().await.unwrap().len(), 3);
        assert_eq!(outbox.status(id).await.unwrap(), None);
    }

    #[tokio::test]
    async fn an_agent_without_the_marker_is_not_enrolled() {
        let server = MockServer::start_async().await;
        let any = server
            .mock_async(|_, then| {
                then.status(500);
            })
            .await;
        let (_dir, outbox, _) = setup(&server).await;
        let other = AgentId::new();
        assert_eq!(outbox.drain(other).await.unwrap(), Drained::NotEnrolled);
        any.assert_calls_async(0).await;
        assert!(!outbox.seal(other).dir().exists());
    }

    /// What a [`BeforeUpload`] saw, and how many entries had been posted
    /// when it did
    struct Seen {
        calls: Vec<(Vec<u64>, usize)>,
        posted: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl BeforeUpload for Seen {
        async fn before_upload(&mut self, items: &[OutboxItem]) {
            self.calls.push((
                items.iter().map(|i| i.ord).collect(),
                self.posted.load(Ordering::SeqCst),
            ));
        }
    }

    /// Told once, before any upload, with every item; never for a drain
    /// that sends nothing
    #[tokio::test]
    async fn before_upload_hears_only_of_a_drain_that_sends() {
        let server = MockServer::start_async().await;
        let (_dir, outbox, id) = setup_uploading(&server, false).await;
        more(&outbox, id, 1).await;
        accept_blobs(&server).await;
        let posted = Arc::new(AtomicUsize::new(0));
        let count = posted.clone();
        server
            .mock_async(move |when, then| {
                when.method(POST).path("/agora/api/state/entries").is_true(
                    move |_| {
                        count.fetch_add(1, Ordering::SeqCst);
                        true
                    },
                );
                then.status(200).json_body(head_json());
            })
            .await;
        let mut seen = Seen {
            calls: Vec::new(),
            posted: posted.clone(),
        };
        assert_eq!(
            outbox.drain_with(id, &mut seen).await.unwrap(),
            Drained::LocalOnly
        );
        assert!(seen.calls.is_empty());

        outbox.enrolment.uploads.store(true, Ordering::SeqCst);
        let ords: Vec<u64> = outbox
            .seal(id)
            .outbox()
            .await
            .unwrap()
            .iter()
            .map(|i| i.ord)
            .collect();
        assert_eq!(
            ran(outbox.drain_with(id, &mut seen).await.unwrap()).uploaded,
            3
        );
        assert_eq!(seen.calls, vec![(ords, 0)], "once, before any post");
        // Nothing left to send: not told
        ran(outbox.drain_with(id, &mut seen).await.unwrap());
        assert_eq!(
            outbox.drain_with(AgentId::new(), &mut seen).await.unwrap(),
            Drained::NotEnrolled
        );
        assert_eq!(seen.calls.len(), 1);
    }

    /// Agora's check at rest found three blobs damaged: one held here whole
    /// is sent again; one held here but not hashing to its name, and one
    /// not here, are unhealable and never sent. On a drain with nothing to
    /// send
    #[tokio::test]
    async fn damaged_blobs_held_whole_here_are_sent_again() {
        let server = MockServer::start_async().await;
        let (_dir, outbox, id) = setup(&server).await;
        let seal = outbox.seal(id);
        let items = seal.outbox().await.unwrap();
        let sha = |i: usize| items[i].entry.entry.blob.as_ref().unwrap().sha256;
        let (whole, rotten, absent) =
            (sha(0), sha(1), Sha256Hex::from([9; 32]));
        let put = |sha: Sha256Hex| {
            let server = &server;
            async move {
                server
                    .mock_async(|when, then| {
                        when.method(PUT).path_includes(sha.to_hex());
                        then.status(200).json_body(serde_json::json!({
                            "id": uuid::Uuid::nil(), "sha256": sha.to_hex(), "size_bytes": 1,
                        }));
                    })
                    .await
            }
        };
        let (put_whole, put_rotten, put_absent) =
            (put(whole).await, put(rotten).await, put(absent).await);
        server
            .mock_async(|when, then| {
                when.method(POST).path("/agora/api/state/entries");
                then.status(200).json_body(head_json());
            })
            .await;
        let head = server
            .mock_async(|when, then| {
                when.method(GET).path("/agora/api/state/head");
                then.status(200).json_body(serde_json::json!({
                    "head": null, "stored_bytes": 0,
                }));
            })
            .await;
        // An older server says nothing: nothing more is asked
        let report = ran(outbox.drain(id).await.unwrap());
        assert_eq!(report.uploaded, 2);
        assert_eq!(report.healing.damaged, Damage::NotReported);
        head.delete_async().await;

        std::fs::write(seal.dir().join("blobs").join(rotten.to_hex()), b"rot")
            .unwrap();
        server
            .mock_async(|when, then| {
                when.method(GET).path("/agora/api/state/head");
                then.status(200).json_body(serde_json::json!({
                    "head": null, "stored_bytes": 0, "damaged_blobs": 3,
                }));
            })
            .await;
        let listed: Vec<_> = [
            (whole, "missing"),
            (rotten, "wrong_hash"),
            (absent, "wrong_size"),
        ]
        .iter()
        .map(|(sha, kind)| {
            serde_json::json!({
                "sha256": sha.to_hex(), "kind": kind, "since": "2026-11-11T00:00:00Z",
            })
        })
        .collect();
        let problems = server
            .mock_async(|when, then| {
                when.method(GET).path("/agora/api/state/problems");
                then.status(200)
                    .json_body(serde_json::json!({ "damaged_blobs": listed }));
            })
            .await;
        let report = ran(outbox.drain(id).await.unwrap());
        assert_eq!(report.uploaded, 0);
        assert_eq!(
            report.healing,
            Healing {
                damaged: Damage::Reported(3),
                healed: 1,
                unhealable: 2,
                interrupted: false,
            }
        );
        problems.assert_calls_async(1).await;
        put_whole.assert_calls_async(2).await;
        put_rotten.assert_calls_async(1).await;
        put_absent.assert_calls_async(0).await;
    }

    /// `n` whole blobs here, named by a set-aside record so the sweep
    /// keeps them, oldest first
    async fn held_blobs(seal: &AgentSeal, n: usize) -> Vec<Sha256Hex> {
        use sha2::Digest;
        let template = seal
            .sent()
            .await
            .unwrap()
            .pop()
            .unwrap_or_else(|| panic!("a sent item to copy"));
        let mut items = Vec::new();
        let mut shas = Vec::new();
        for i in 0..n {
            let bytes = format!("blob {i}").into_bytes();
            let sha =
                Sha256Hex::from(<[u8; 32]>::from(sha2::Sha256::digest(&bytes)));
            std::fs::write(seal.dir().join("blobs").join(sha.to_hex()), &bytes)
                .unwrap();
            let mut item = template.clone();
            item.entry.entry.blob.as_mut().unwrap().sha256 = sha;
            items.push(item);
            shas.push(sha);
        }
        let lost = seal.dir().join("lost").join("t");
        std::fs::create_dir_all(&lost).unwrap();
        std::fs::write(
            lost.join("INTENT"),
            serde_json::to_vec(&serde_json::json!({ "items": items })).unwrap(),
        )
        .unwrap();
        shas
    }

    fn problems_body(shas: &[Sha256Hex]) -> serde_json::Value {
        let listed: Vec<_> = shas
            .iter()
            .map(|sha| {
                serde_json::json!({
                    "sha256": sha.to_hex(), "kind": "missing", "since": "2026-11-11T00:00:00Z",
                })
            })
            .collect();
        serde_json::json!({ "damaged_blobs": listed })
    }

    /// Everything sent, and an empty outbox, as the healing tests start
    async fn drained(
        server: &MockServer,
    ) -> (tempfile::TempDir, AgoraOutbox<One>, AgentId) {
        let (dir, outbox, id) = setup(server).await;
        let blobs = accept_blobs(server).await;
        let entries = server
            .mock_async(|when, then| {
                when.method(POST).path("/agora/api/state/entries");
                then.status(200).json_body(head_json());
            })
            .await;
        let head = serve_head(server, &outbox, id, None).await;
        ran(outbox.drain(id).await.unwrap());
        entries.delete_async().await;
        head.delete_async().await;
        blobs.delete_async().await;
        (dir, outbox, id)
    }

    /// The cap counts blobs sent, not blobs listed: ones not here are
    /// passed over
    #[tokio::test]
    async fn the_heal_cap_counts_puts() {
        let server = MockServer::start_async().await;
        let (_dir, outbox, id) = drained(&server).await;
        let seal = outbox.seal(id);
        let mut listed: Vec<_> =
            (0..3u8).map(|i| Sha256Hex::from([0xe0 + i; 32])).collect();
        listed.extend(held_blobs(&seal, HEAL_PER_DRAIN + 2).await);
        serve_head(&server, &outbox, id, Some(listed.len() as u64)).await;
        let body = problems_body(&listed);
        server
            .mock_async(|when, then| {
                when.method(GET).path("/agora/api/state/problems");
                then.status(200).json_body(body);
            })
            .await;
        let puts = server
            .mock_async(|when, then| {
                when.method(PUT).path_includes("/api/state/blobs/");
                then.status(200).json_body(serde_json::json!({
                    "id": uuid::Uuid::nil(), "sha256": "00".repeat(32), "size_bytes": 1,
                }));
            })
            .await;
        let report = ran(outbox.drain(id).await.unwrap());
        assert_eq!(report.status, HeadStatus::Same);
        assert_eq!(report.healing.healed, HEAL_PER_DRAIN);
        assert_eq!(report.healing.unhealable, 3);
        assert!(!report.healing.interrupted);
        puts.assert_calls_async(HEAL_PER_DRAIN).await;
    }

    /// Withdrawn mid-heal: what was sent is said, nothing more goes
    #[tokio::test]
    async fn a_withdrawal_mid_heal_stops_it() {
        let server = MockServer::start_async().await;
        let (_dir, outbox, id) = drained(&server).await;
        let listed = held_blobs(&outbox.seal(id), 3).await;
        serve_head(&server, &outbox, id, Some(3)).await;
        let body = problems_body(&listed);
        server
            .mock_async(|when, then| {
                when.method(GET).path("/agora/api/state/problems");
                then.status(200).json_body(body);
            })
            .await;
        let enrolment = outbox.enrolment.clone();
        let puts = server
            .mock_async(move |when, then| {
                when.method(PUT).is_true(move |_| {
                    enrolment.uploads.store(false, Ordering::SeqCst);
                    true
                });
                then.status(200).json_body(serde_json::json!({
                    "id": uuid::Uuid::nil(), "sha256": "00".repeat(32), "size_bytes": 1,
                }));
            })
            .await;
        assert_eq!(
            outbox.drain(id).await.unwrap(),
            Drained::Withdrawn {
                uploaded: 0,
                healed: 1
            }
        );
        puts.assert_calls_async(1).await;
    }

    /// A blob erased after Agora listed it as damaged is passed over, and
    /// the rest are healed
    #[tokio::test]
    async fn a_blob_erased_mid_heal_is_passed_over() {
        let server = MockServer::start_async().await;
        let (_dir, outbox, id) = drained(&server).await;
        let listed = held_blobs(&outbox.seal(id), 3).await;
        serve_head(&server, &outbox, id, Some(3)).await;
        let body = problems_body(&listed);
        server
            .mock_async(|when, then| {
                when.method(GET).path("/agora/api/state/problems");
                then.status(200).json_body(body);
            })
            .await;
        server
            .mock_async(|when, then| {
                when.method(PUT).path_includes(listed[1].to_hex());
                then.status(410).json_body(serde_json::json!({
                    "error": "erased", "code": "blob_erased",
                }));
            })
            .await;
        accept_blobs(&server).await;
        let report = ran(outbox.drain(id).await.unwrap());
        assert_eq!(report.healing.healed, 2);
        assert!(!report.healing.interrupted);
    }

    /// An error mid-heal leaves the uploads standing and says how far it
    /// got; the head unread says nothing is known
    #[tokio::test]
    async fn an_error_mid_heal_reports_partial_counts() {
        let server = MockServer::start_async().await;
        let (_dir, outbox, id) = setup(&server).await;
        let listed = {
            // Upload first, so held_blobs has a sent item to copy
            let blobs = accept_blobs(&server).await;
            let entries = server
                .mock_async(|when, then| {
                    when.method(POST).path("/agora/api/state/entries");
                    then.status(200).json_body(head_json());
                })
                .await;
            let head = serve_head(&server, &outbox, id, None).await;
            ran(outbox.drain(id).await.unwrap());
            entries.delete_async().await;
            head.delete_async().await;
            blobs.delete_async().await;
            held_blobs(&outbox.seal(id), 3).await
        };
        more(&outbox, id, 1).await;
        server
            .mock_async(|when, then| {
                when.method(POST).path("/agora/api/state/entries");
                then.status(200).json_body(head_json());
            })
            .await;
        let head = serve_head(&server, &outbox, id, Some(3)).await;
        let body = problems_body(&listed);
        server
            .mock_async(|when, then| {
                when.method(GET).path("/agora/api/state/problems");
                then.status(200).json_body(body);
            })
            .await;
        server
            .mock_async(|when, then| {
                when.method(PUT).path_includes(listed[1].to_hex());
                then.status(422);
            })
            .await;
        accept_blobs(&server).await;
        let report = ran(outbox.drain(id).await.unwrap());
        assert_eq!(report.uploaded, 1, "the upload stands");
        assert!(outbox.seal(id).outbox().await.unwrap().is_empty());
        assert_eq!(report.healing.damaged, Damage::Reported(3));
        assert_eq!(report.healing.healed, 1);
        assert!(report.healing.interrupted);

        // The head unread: unchecked, never `Same`, nothing known of damage
        head.delete_async().await;
        let report = ran(outbox.drain(id).await.unwrap());
        assert_eq!(report.status, HeadStatus::Unchecked);
        assert_eq!(report.healing.damaged, Damage::Unknown);
        assert_eq!(
            outbox.status(id).await.unwrap().unwrap().status,
            HeadStatus::Unchecked
        );
    }

    /// An unhealable blob isn't listed again while Agora's count stands,
    /// for a day; a new count lists again
    #[tokio::test]
    async fn an_unchanged_count_is_not_listed_again() {
        let server = MockServer::start_async().await;
        let (_dir, outbox, id) = drained(&server).await;
        let absent = [Sha256Hex::from([0xee; 32])];
        let body = problems_body(&absent);
        let problems = server
            .mock_async(|when, then| {
                when.method(GET).path("/agora/api/state/problems");
                then.status(200).json_body(body);
            })
            .await;
        let head = serve_head(&server, &outbox, id, Some(1)).await;
        for _ in 0..3 {
            let report = ran(outbox.drain(id).await.unwrap());
            assert_eq!(report.healing.unhealable, 1);
            assert_eq!(report.healing.healed, 0);
        }
        problems.assert_calls_async(1).await;
        head.delete_async().await;
        serve_head(&server, &outbox, id, Some(2)).await;
        ran(outbox.drain(id).await.unwrap());
        problems.assert_calls_async(2).await;
        // A day on, listed again
        let path = outbox.seal(id).dir().join(HEALING);
        let mut memory: HealMemory =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        memory.listed_at -= RELIST_AFTER;
        std::fs::write(&path, serde_json::to_vec(&memory).unwrap()).unwrap();
        ran(outbox.drain(id).await.unwrap());
        problems.assert_calls_async(3).await;
    }

    /// An empty drain checks the server's head: a server rolled back to
    /// before the local head says so, never `Same`
    #[tokio::test]
    async fn an_empty_drain_checks_the_head() {
        let server = MockServer::start_async().await;
        let (_dir, outbox, id) = drained(&server).await;
        let sent = outbox.seal(id).sent().await.unwrap();
        let first = &sent[0].entry;
        let stored = serde_json::json!({
            "id": uuid::Uuid::nil(),
            "entry": first.entry,
            "signature": first.signature,
            "received_at": "2026-11-02T00:00:00Z",
        });
        server
            .mock_async(|when, then| {
                when.method(GET).path("/agora/api/state/head");
                then.status(200).json_body(serde_json::json!({
                    "head": { "entry_hash": first.entry_hash().to_hex(), "seq": 0, "updated_at": "2026-11-02T00:00:00Z" },
                    "stored_bytes": 0,
                }));
            })
            .await;
        server
            .mock_async(|when, then| {
                when.method(GET).path("/agora/api/state/entries");
                then.status(200).json_body(serde_json::json!({
                    "entries": [stored], "next_after": null,
                }));
            })
            .await;
        let report = ran(outbox.drain(id).await.unwrap());
        assert_eq!(report.uploaded, 0);
        assert_eq!(report.status, HeadStatus::LocalMissing);
        // Truly nothing waiting: the head is gone from Agora (#320 keeps it)
        assert_eq!(report.waiting, 0);
        assert_eq!(report.held.outbox_items, 0);
    }

    /// `GET /api/state/entries` answering `chain`, oldest first
    async fn serve_chain<'a>(
        server: &'a MockServer,
        chain: &[SignedStateEntry],
    ) -> httpmock::Mock<'a> {
        let entries: Vec<_> = chain.iter().map(stored).collect();
        server
            .mock_async(|when, then| {
                when.method(GET).path("/agora/api/state/entries");
                then.status(200).json_body(serde_json::json!({
                    "entries": entries, "next_after": null,
                }));
            })
            .await
    }

    fn stored(e: &SignedStateEntry) -> serde_json::Value {
        serde_json::json!({
            "id": uuid::Uuid::nil(),
            "entry": e.entry,
            "signature": e.signature,
            "received_at": "2026-11-02T00:00:00Z",
        })
    }

    fn head_body(head: Option<&SignedStateEntry>) -> serde_json::Value {
        serde_json::json!({
            "head": head.map(|e| serde_json::json!({
                "entry_hash": e.entry_hash().to_hex(),
                "seq": e.entry.seq,
                "updated_at": "2026-11-02T00:00:00Z",
            })),
            "stored_bytes": 0,
        })
    }

    fn json_response(
        status: u16,
        body: &serde_json::Value,
    ) -> httpmock::HttpMockResponse {
        httpmock::HttpMockResponse::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(body).unwrap())
            .build()
    }

    /// `GET /api/state/head` answering `head`, but only once the test has
    /// passed `reached` (the drain is waiting on Agora) and then `go`: the
    /// seam that puts a save between a drain's outbox read and its status
    async fn gated_head<'a>(
        server: &'a MockServer,
        head: &SignedStateEntry,
        reached: Arc<std::sync::Barrier>,
        go: Arc<std::sync::Barrier>,
    ) -> httpmock::Mock<'a> {
        let body = head_body(Some(head));
        server
            .mock_async(move |when, then| {
                when.method(GET).path("/agora/api/state/head");
                then.respond_with(move |_| {
                    reached.wait();
                    go.wait();
                    json_response(200, &body)
                });
            })
            .await
    }

    async fn pass(barrier: &Arc<std::sync::Barrier>) {
        let barrier = barrier.clone();
        tokio::task::spawn_blocking(move || {
            barrier.wait();
        })
        .await
        .unwrap();
    }

    /// The race of agentkit#320: the drain reads an empty outbox, a
    /// session's save commits (under the agent's lock: prepare, write,
    /// commit) before the drain reads the status, and the new head, a
    /// child of Agora's, is an upload not yet made: `Pending`, with it
    /// counted, never `LocalMissing`
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_save_during_a_drain_is_pending_never_missing() {
        let server = MockServer::start_async().await;
        let (_dir, outbox, id) = drained(&server).await;
        let outbox = Arc::new(outbox);
        let seal = outbox.seal(id);
        let chain: Vec<_> = seal
            .sent()
            .await
            .unwrap()
            .into_iter()
            .map(|i| i.entry)
            .collect();
        serve_chain(&server, &chain).await;
        let reached = Arc::new(std::sync::Barrier::new(2));
        let go = Arc::new(std::sync::Barrier::new(2));
        let head = gated_head(
            &server,
            chain.last().unwrap(),
            reached.clone(),
            go.clone(),
        )
        .await;
        let drain = tokio::spawn({
            let outbox = outbox.clone();
            async move { outbox.drain(id).await }
        });
        // The drain has read its outbox, empty, and waits on Agora
        pass(&reached).await;
        more(&outbox, id, 1).await;
        let saved = seal.outbox().await.unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(
            saved[0].entry.entry.prev_hash,
            Some(chain.last().unwrap().entry_hash()),
            "a child of Agora's head"
        );
        pass(&go).await;
        let report = ran(drain.await.unwrap().unwrap());
        assert_eq!(report.uploaded, 0);
        assert_eq!(report.status, HeadStatus::Pending);
        assert_eq!(report.waiting, 1);
        assert_eq!(report.held.outbox_items, 1, "the log agrees");
        let status = outbox.status(id).await.unwrap().unwrap();
        assert_eq!(status.status, HeadStatus::Pending);
        assert_eq!(status.waiting, 1);
        head.assert_calls_async(1).await;
    }

    /// A version erased before it was ever uploaded goes up as its entry and
    /// its tombstone, never its content; the rest of the line follows
    #[tokio::test]
    async fn an_erased_version_goes_up_without_its_content() {
        use crate::requests::{PostStateEntryPayload, SignedRequest};
        let server = MockServer::start_async().await;
        let (_dir, outbox, id) = setup(&server).await;
        let seal = outbox.seal(id);
        let keys = outbox.enrolment.keys(id).unwrap();
        let whole = KeyframePolicy {
            max_chain: 0,
            ..Default::default()
        };
        let next = serde_json::json!({ "memory": "without it" });
        seal.append_state(
            &keys,
            &whole,
            StateEntryKind::Snapshot,
            &next,
            Utc::now(),
        )
        .await
        .unwrap();
        let line = async || -> Vec<SignedStateEntry> {
            let items = seal.outbox().await.unwrap();
            items.into_iter().map(|i| i.entry).collect()
        };
        let l = line().await;
        let version = l[1].entry_hash();
        let trusted = TrustedKeys::new(keys.signing.verifying_key());
        let act = crate::state::acts::tests::erase_of(id, vec![version]);
        // Kept here, so nobody is asked
        let ready = seal.erase_ready(None, &trusted).await.unwrap();
        {
            let lock = seal.lock().await.unwrap();
            let site = crate::state::acts::tests::site();
            let what = Erase::By(&act);
            seal.prepare_erase(&lock, &keys, &ready, &[], what, &site)
                .await
                .unwrap();
        }
        // Not while it is under way
        assert_eq!(outbox.drain(id).await.unwrap(), Drained::Erasing);
        let mut store = crate::reactor::FsStorage::new(outbox.root.clone());
        let site = crate::state::acts::tests::site();
        let operator = crate::state::storage::Operator {
            site: &site,
            keys: None,
        };
        let done = seal
            .finish_erase(&keys, None, &trusted, operator, &mut store, true)
            .await;
        assert_eq!(done.unwrap().removed.blobs, 1);
        let l = line().await;
        let blobs = accept_blobs(&server).await;
        let posted: Arc<Mutex<Vec<PostStateEntryPayload>>> = Arc::default();
        let seen = posted.clone();
        server
            .mock_async(move |when, then| {
                when.method(POST).path("/agora/api/state/entries");
                then.respond_with(move |req| {
                    let request: SignedRequest<PostStateEntryPayload> =
                        serde_json::from_slice(req.body_ref()).unwrap();
                    seen.lock().unwrap().push(request.payload);
                    json_response(200, &head_json())
                });
            })
            .await;
        server
            .mock_async(|when, then| {
                when.method(GET).path("/agora/api/state/head");
                then.status(200).json_body(head_body(l.last()));
            })
            .await;
        let report = ran(outbox.drain(id).await.unwrap());
        assert_eq!((report.uploaded, report.waiting), (4, 0));
        // The genesis, the version kept and the tombstone
        assert_eq!(blobs.calls_async().await, 3);
        let posted = posted.lock().unwrap();
        for (i, p) in posted.iter().enumerate() {
            assert_eq!(p.entry, l[i]);
            let erased_by = ErasedBy {
                tombstone: l[3].clone(),
                act: act.signed().clone(),
            };
            assert_eq!(p.erased_by.as_ref(), (i == 1).then_some(&erased_by));
            // The tombstone goes with the operator's act, never the reason
            assert_eq!(p.act.as_ref(), (i == 3).then_some(act.signed()));
            assert!(!serde_json::to_string(p).unwrap().contains("Because"));
        }
    }

    /// What an erase hears of the client: a refusal with its code, a line that
    /// went on, an erased blob; anything else is an error, to be run again
    #[tokio::test]
    async fn an_erase_hears_what_agora_says() {
        use crate::state::storage::{AgoraErases, EraseApi, Said};
        let until = DateTime::from_timestamp(1_799_000_000, 0).unwrap();
        let server = MockServer::start_async().await;
        let (_dir, outbox, id) = setup(&server).await;
        let keys = outbox.enrolment.keys(id).unwrap();
        let auth = StateAuth {
            agent_id: id,
            key: &keys.signing,
        };
        let api = AgoraErases {
            client: &outbox.client,
            auth,
        };
        let entry = outbox.seal(id).outbox().await.unwrap().remove(0).entry;
        let sha = entry.entry.blob.as_ref().unwrap().sha256;
        let act = crate::state::acts::tests::erase_of(id, vec![sha]);
        let coded = |code: &str| {
            serde_json::json!({
                "error": "no", "code": code, "until": until,
            })
        };
        let blobs = accept_blobs(&server).await;
        for (status, body, says) in [
            (200, head_json(), Some(Said::Yes)),
            (
                403,
                coded("act_not_authorised"),
                Some(Said::No(ActWaits::NotAuthorised)),
            ),
            (
                403,
                coded("act_key_too_new"),
                Some(Said::No(ActWaits::KeyTooNew { until })),
            ),
            (409, head_body(Some(&entry)), Some(Said::Moved)),
            (400, coded("bad_request"), None),
        ] {
            let answer = body.clone();
            let mock = server
                .mock_async(move |when, then| {
                    when.method(POST).path("/agora/api/state/entries");
                    then.status(status).json_body(answer);
                })
                .await;
            for act in [Some(act.signed()), None] {
                let said = api.send(&entry, b"sealed", act).await;
                assert_eq!(said.ok(), says, "{status} {body}");
            }
            mock.assert_calls_async(2).await;
            mock.delete_async().await;
        }
        assert_eq!(blobs.calls_async().await, 10, "the content first");
        for (status, body, says) in [
            (
                200,
                serde_json::json!({ "held": [], "erased": [], "unknown": [] }),
                Some(Said::Yes),
            ),
            (
                428,
                coded("acts_not_taken"),
                Some(Said::No(ActWaits::NotTaken)),
            ),
            (400, coded("bad_request"), None),
        ] {
            let mock = server
                .mock_async(move |when, then| {
                    when.method(POST).path("/agora/api/state/erase_check");
                    then.status(status).json_body(body);
                })
                .await;
            assert_eq!(api.ask(act.signed()).await.ok(), says, "{status}");
            mock.delete_async().await;
        }
        for (status, says) in [
            (200, Some(Some(b"it".to_vec()))),
            (410, Some(None)),
            (404, Some(None)),
            (400, None),
        ] {
            let mock = server
                .mock_async(move |when, then| {
                    when.method(GET).path_includes("/api/state/blobs/");
                    match status {
                        200 => then.status(200).body("it"),
                        _ => then.status(status).json_body(serde_json::json!({
                            "error": "gone", "code": match status {
                                410 => "blob_erased",
                                _ => "not_found",
                            },
                        })),
                    };
                })
                .await;
            assert_eq!(api.blob(&sha).await.ok(), says, "{status}");
            mock.delete_async().await;
        }
    }

    /// An act Agora doesn't take yet holds itself and what follows, without
    /// an error; what came before is uploaded, and the next drain goes on
    #[tokio::test]
    async fn an_act_not_taken_yet_waits_and_is_sent_again() {
        let until = DateTime::from_timestamp(1_799_000_000, 0).unwrap();
        for (status, code, why) in [
            (428, "acts_not_taken", ActWaits::NotTaken),
            // Each 403 below carries a time: it is what its code says
            (403, "act_not_authorised", ActWaits::NotAuthorised),
            (403, "act_key_too_new", ActWaits::KeyTooNew { until }),
        ] {
            let server = MockServer::start_async().await;
            let (_dir, outbox, id) = setup(&server).await;
            let seal = outbox.seal(id);
            more(&outbox, id, 1).await;
            assert_eq!(seal.outbox().await.unwrap().len(), 3);
            accept_blobs(&server).await;
            let refused = server
                .mock_async(move |when, then| {
                    when.method(POST)
                        .path("/agora/api/state/entries")
                        .body_includes("\"seq\":2");
                    let mut body = serde_json::json!({
                        "error": "not yet", "code": code,
                    });
                    if status == 403 {
                        body["until"] = serde_json::json!(until);
                    }
                    then.status(status).json_body(body);
                })
                .await;
            server
                .mock_async(|when, then| {
                    when.method(POST).path("/agora/api/state/entries");
                    then.status(200).json_body(head_json());
                })
                .await;
            let report = ran(outbox.drain(id).await.unwrap());
            assert_eq!(report.waits, Some((2, why)));
            assert_eq!((report.uploaded, report.waiting), (2, 1));
            // Taken now
            refused.delete_async().await;
            let report = ran(outbox.drain(id).await.unwrap());
            assert_eq!(report.waits, None);
            assert_eq!((report.uploaded, report.waiting), (1, 0));
        }
    }

    /// What was stored again goes with the version: its tombstone names the
    /// version, not the entry
    #[tokio::test]
    async fn a_stored_again_copy_is_erased_with_its_version() {
        let server = MockServer::start_async().await;
        let (_dir, outbox, id) = setup(&server).await;
        let seal = outbox.seal(id);
        let keys = outbox.enrolment.keys(id).unwrap();
        more(&outbox, id, 1).await;
        let version = seal.outbox().await.unwrap()[1].entry.entry_hash();
        for (kind, plaintext) in [
            (StateEntryKind::Reencoded, &b"again"[..]),
            (StateEntryKind::Deleted, b"why"),
        ] {
            seal.append_unchecked(&keys, kind, Some(version), plaintext)
                .await;
        }
        let items = seal.outbox().await.unwrap();
        let of = |i: usize| {
            tombstone_of(&items, &items[i].entry).map(|t| t.entry.seq)
        };
        assert_eq!(
            (0..items.len()).map(of).collect::<Vec<_>>(),
            [None, Some(4), None, Some(4), None]
        );
    }

    /// A save that lands mid-drain on a head Agora has moved on from is
    /// still a fork, not an upload in waiting
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_save_during_a_drain_on_a_stale_base_is_diverged() {
        let server = MockServer::start_async().await;
        let (_dir, outbox, id) = drained(&server).await;
        let outbox = Arc::new(outbox);
        let seal = outbox.seal(id);
        let mut chain: Vec<_> = seal
            .sent()
            .await
            .unwrap()
            .into_iter()
            .map(|i| i.entry)
            .collect();
        // Someone else's entry after ours is Agora's head
        let ours = chain.last().unwrap().clone();
        let mut other = ours.entry.clone();
        other.seq += 1;
        other.prev_hash = Some(ours.entry_hash());
        other.created_at += 1;
        other.state_at += 1;
        chain.push(other.sign(&SigningKey::from_bytes(&[3; 32])));
        serve_chain(&server, &chain).await;
        let reached = Arc::new(std::sync::Barrier::new(2));
        let go = Arc::new(std::sync::Barrier::new(2));
        gated_head(&server, chain.last().unwrap(), reached.clone(), go.clone())
            .await;
        let drain = tokio::spawn({
            let outbox = outbox.clone();
            async move { outbox.drain(id).await }
        });
        pass(&reached).await;
        more(&outbox, id, 1).await;
        assert_eq!(
            seal.outbox().await.unwrap()[0].entry.entry.prev_hash,
            Some(ours.entry_hash()),
            "a child of our head, not Agora's"
        );
        pass(&go).await;
        let report = ran(drain.await.unwrap().unwrap());
        assert_eq!(report.status, HeadStatus::Diverged);
        assert_eq!(report.waiting, 1);
        assert_eq!(report.held.outbox_items, 1);
    }

    /// Agora as it keeps one agent's chain: an entry is taken when its
    /// `prev_hash` is the head, else `409` with the head
    async fn serve_agora(
        server: &MockServer,
        chain: Arc<Mutex<Vec<SignedStateEntry>>>,
    ) {
        {
            accept_blobs(server).await;
            let posted = chain.clone();
            server
                .mock_async(move |when, then| {
                    when.method(POST).path("/agora/api/state/entries");
                    then.respond_with(move |req| {
                        let request: crate::requests::SignedRequest<
                            crate::requests::PostStateEntryPayload,
                        > = serde_json::from_slice(req.body_ref()).unwrap();
                        let entry = request.payload.entry;
                        let mut chain = posted.lock().unwrap();
                        let head = chain.last().map(|e| e.entry_hash());
                        // A re-post of an entry it holds is taken again,
                        // as Agora answers one before its compare-and-swap
                        if chain
                            .iter()
                            .any(|e| e.entry_hash() == entry.entry_hash())
                        {
                            json_response(200, &head_json())
                        } else if entry.entry.prev_hash == head {
                            chain.push(entry);
                            json_response(200, &head_json())
                        } else {
                            json_response(409, &head_body(chain.last()))
                        }
                    });
                })
                .await;
            let heads = chain.clone();
            server
                .mock_async(move |when, then| {
                    when.method(GET).path("/agora/api/state/head");
                    then.respond_with(move |_| {
                        json_response(
                            200,
                            &head_body(heads.lock().unwrap().last()),
                        )
                    });
                })
                .await;
            let entries = chain;
            server
                .mock_async(move |when, then| {
                    when.method(GET).path("/agora/api/state/entries");
                    then.respond_with(move |_| {
                        let listed: Vec<_> = entries
                            .lock()
                            .unwrap()
                            .iter()
                            .map(stored)
                            .collect();
                        json_response(
                            200,
                            &serde_json::json!({
                                "entries": listed, "next_after": null,
                            }),
                        )
                    });
                })
                .await;
        }
    }

    /// Saves and drains racing for a while: no drain ever reads a save
    /// in flight as `LocalMissing`, the counts always agree, and in the
    /// end every entry is on Agora in order with nothing left waiting.
    /// Bounded by time, not saves: a save is a few fsyncs
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn saves_racing_drains_never_read_as_missing() {
        const FOR: std::time::Duration = std::time::Duration::from_millis(1500);
        const MAX_SAVES: usize = 300;
        let server = MockServer::start_async().await;
        let (_dir, outbox, id) = setup(&server).await;
        let outbox = Arc::new(outbox);
        let agora = Arc::new(Mutex::new(Vec::new()));
        serve_agora(&server, agora.clone()).await;
        let saver = tokio::spawn({
            let outbox = outbox.clone();
            async move {
                let start = std::time::Instant::now();
                let mut saves = 0;
                while saves < MAX_SAVES && start.elapsed() < FOR {
                    more(&outbox, id, 1).await;
                    saves += 1;
                    tokio::task::yield_now().await;
                }
                saves
            }
        });
        let mut drains = 0;
        let mut pending = 0;
        while !saver.is_finished() {
            let report = ran(outbox.drain(id).await.unwrap());
            assert!(
                matches!(report.status, HeadStatus::Same | HeadStatus::Pending),
                "drain {drains}: {report:?}"
            );
            assert_eq!(report.waiting, report.held.outbox_items, "{report:?}");
            if report.status == HeadStatus::Pending {
                assert!(report.waiting > 0, "{report:?}");
                pending += 1;
            }
            drains += 1;
        }
        let saves = saver.await.unwrap();
        assert!(drains > 0);
        assert!(
            pending > 0,
            "no drain met a save in flight: {drains} drains"
        );
        let last = ran(outbox.drain(id).await.unwrap());
        assert_eq!(last.status, HeadStatus::Same, "{last:?}");
        assert_eq!(last.waiting, 0);
        let seal = outbox.seal(id);
        assert!(seal.outbox().await.unwrap().is_empty());
        let sent: Vec<_> = seal
            .sent()
            .await
            .unwrap()
            .into_iter()
            .map(|i| i.entry.entry_hash())
            .collect();
        // Genesis, the setup's state, and every save
        assert_eq!(sent.len(), saves + 2);
        let agora = agora.lock().unwrap().clone();
        let on_agora: Vec<_> = agora.iter().map(|e| e.entry_hash()).collect();
        assert_eq!(on_agora, sent, "every entry, in order");
        for pair in agora.windows(2) {
            assert_eq!(pair[1].entry.prev_hash, Some(pair[0].entry_hash()));
        }
        assert_eq!(
            Some(seal.head().await.unwrap().unwrap().head.entry_hash),
            on_agora.last().copied()
        );
        eprintln!("{saves} saves, {drains} drains, {pending} read Pending");
    }

    /// Only a drain's end reads `Pending` as not held: at a `409` it is
    /// logged as held, at error, as every other status but `Same`
    #[test]
    fn only_a_drains_end_takes_pending_as_not_held() {
        use HeadStatus::*;
        for status in [
            Same,
            ServerAhead,
            Diverged,
            LocalMissing,
            Pending,
            Unchecked,
        ] {
            assert_eq!(
                logs_held(status, Ending::Conflict),
                status != Same,
                "{status:?}"
            );
            assert_eq!(
                logs_held(status, Ending::Drained),
                !matches!(status, Same | Pending),
                "{status:?}"
            );
        }
    }

    /// A `409` whose waiting entry is a child of Agora's head (a `409`
    /// for another reason, e.g. a key conflict) ends the drain at the
    /// conflict: `Pending`, and no head read after it, so nothing known
    /// of damage. Its log (`logs_held`, `Ending::Conflict`) is the held
    /// one, at error: the crate has no log capture to assert it on
    #[tokio::test]
    async fn a_conflict_ending_pending_ends_at_the_conflict() {
        let server = MockServer::start_async().await;
        let (_dir, outbox, id) = drained(&server).await;
        let chain: Vec<_> = outbox
            .seal(id)
            .sent()
            .await
            .unwrap()
            .into_iter()
            .map(|i| i.entry)
            .collect();
        more(&outbox, id, 1).await;
        accept_blobs(&server).await;
        let refused = head_body(chain.last());
        server
            .mock_async(|when, then| {
                when.method(POST).path("/agora/api/state/entries");
                then.status(409).json_body(refused);
            })
            .await;
        serve_chain(&server, &chain).await;
        let head = server
            .mock_async(|when, then| {
                when.method(GET).path("/agora/api/state/head");
                then.status(500);
            })
            .await;
        let report = ran(outbox.drain(id).await.unwrap());
        assert_eq!(report.status, HeadStatus::Pending);
        assert_eq!(report.uploaded, 0);
        assert_eq!(report.waiting, 1);
        assert_eq!(report.held.outbox_items, 1);
        assert_eq!(report.healing.damaged, Damage::Unknown, "ended at the 409");
        head.assert_calls_async(0).await;
    }

    /// Prepare and commit one snapshot under `lock`, as a session's save
    /// does
    async fn save_under(
        outbox: &AgoraOutbox<One>,
        id: AgentId,
        lock: &crate::state::storage::SealLock,
    ) {
        use sha2::Digest;
        let seal = outbox.seal(id);
        let keys = outbox.enrolment.keys(id).unwrap();
        let head = seal.head().await.unwrap().unwrap();
        let plaintext = crate::state::codec::plaintext(
            &serde_json::json!({ "memory": "saved under the lock" }),
        );
        let prepared = seal
            .prepare(
                lock,
                &keys,
                &KeyframePolicy::default(),
                crate::state::storage::Append {
                    kind: StateEntryKind::Snapshot,
                    plaintext: &plaintext,
                    plaintext_sha256: Some(Sha256Hex::from(<[u8; 32]>::from(
                        sha2::Sha256::digest(&plaintext[..]),
                    ))),
                    state_at: Utc::now(),
                    parent: Some(head.head),
                },
            )
            .await
            .unwrap();
        seal.commit(lock, &prepared).await.unwrap();
    }

    /// The interleaving production saw (agentkit#320): a save holds the
    /// agent's lock, the drain reads an empty outbox and parks on the
    /// lock (`remove_unnamed_blobs`), the save commits and lets go.
    /// `Pending`, with it counted. A drain that read its outbox late
    /// would upload the entry instead, failing `uploaded == 0`: the test
    /// can't pass by its sleep falling short
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_save_holding_the_lock_through_a_drain_is_pending() {
        let server = MockServer::start_async().await;
        let (_dir, outbox, id) = drained(&server).await;
        let outbox = Arc::new(outbox);
        let seal = outbox.seal(id);
        let chain: Vec<_> = seal
            .sent()
            .await
            .unwrap()
            .into_iter()
            .map(|i| i.entry)
            .collect();
        serve_chain(&server, &chain).await;
        serve_head(&server, &outbox, id, None).await;
        accept_blobs(&server).await;
        server
            .mock_async(|when, then| {
                when.method(POST).path("/agora/api/state/entries");
                then.status(200).json_body(head_json());
            })
            .await;
        let lock = seal.lock().await.unwrap();
        let drain = tokio::spawn({
            let outbox = outbox.clone();
            async move { outbox.drain(id).await }
        });
        // The drain reads its outbox, empty, and waits on the lock
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        save_under(&outbox, id, &lock).await;
        drop(lock);
        let report = ran(drain.await.unwrap().unwrap());
        assert_eq!(report.uploaded, 0, "the drain read its outbox first");
        assert_eq!(report.status, HeadStatus::Pending);
        assert_eq!(report.waiting, 1);
        assert_eq!(report.held.outbox_items, 1);
    }
}
