//! Withdrawing an operator's erase that Agora never took.
//!
//! Agora takes a tombstone only with an act signed by a key in effect. Where
//! nobody will sign one again (the key was a thief's, say), it and all that
//! follows it would wait for good, since a rebase writes every tombstone the
//! line lacks again. Withdrawn, it isn't: the line it stands on is set aside,
//! as in any rebase, and the state goes on from Agora's head.
//!
//! **Nothing of it is in the sealed history**, whose format has no word for
//! it: the withdrawal is a record of the runner's own
//! (`sealed/withdrawn/<utc>.json`), with the operator's reason, for the agent
//! to be shown. The tombstone stays where it was written. It only stops
//! counting: the version is one that wasn't erased.
//!
//! **What was already deleted doesn't come back.** The record says so of each
//! version, nothing here fetches or takes back such a blob, and a reader says
//! it in the version's place.

use super::*;
use crate::state::acts::ActReason;

const WITHDRAWN: &str = "withdrawn";

/// Erases an operator withdrew at once
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Withdrawal {
    pub at: DateTime<Utc>,
    /// Why, for the agent to read ([`ActReason::shown`])
    pub reason: ActReason,
    pub versions: Vec<WithdrawnErase>,
}

/// One version whose erase was withdrawn
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithdrawnErase {
    pub version: HeadRef,
    /// Its tombstones recorded here, none of which counts any more
    pub tombstones: Vec<HeadRef>,
    /// Its content had been deleted here by then, and isn't brought back. The
    /// agent is told so, whatever Agora still holds
    pub content_removed: bool,
}

/// The tombstones that don't count
pub(super) fn tombstones_of(all: &[Withdrawal]) -> HashSet<Sha256Hex> {
    all.iter()
        .flat_map(|w| &w.versions)
        .flat_map(|v| &v.tombstones)
        .map(|t| t.entry_hash)
        .collect()
}

/// The versions whose content isn't brought back
pub(super) fn removed_of(all: &[Withdrawal]) -> HashSet<Sha256Hex> {
    all.iter()
        .flat_map(|w| &w.versions)
        .filter(|v| v.content_removed)
        .map(|v| v.version.entry_hash)
        .collect()
}

impl AgentSeal {
    /// Every withdrawal recorded here, oldest first. One that doesn't parse
    /// is an error: the erase it is about would count again
    pub async fn withdrawals(&self) -> Result<Vec<Withdrawal>, SealError> {
        let mut out: Vec<Withdrawal> = Vec::new();
        let mut rd = match tokio::fs::read_dir(self.dir.join(WITHDRAWN)).await {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(out);
            }
            Err(e) => return Err(e.into()),
        };
        while let Some(e) = rd.next_entry().await? {
            let path = e.path();
            if path.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            let bytes = tokio::fs::read(&path).await?;
            out.push(
                serde_json::from_slice(&bytes)
                    .map_err(|_| SealError::UnreadableRecord(path))?,
            );
        }
        out.sort_by_key(|w| w.at);
        Ok(out)
    }

    /// **For the operator**: withdraw the erases of `versions` that Agora
    /// never took, and let the agent's uploads go on. `line` is Agora's, which
    /// the caller verified, and still holds each version; `local` the agent's
    /// state as loaded. The new head, and the record written.
    ///
    /// Refused ([`SealError::Taken`]) for one that Agora took: on `line`, or
    /// uploaded once and lost there with a restored database. That erase
    /// stands. And ([`SealError::NothingToWithdraw`]) for a version with no
    /// tombstone here.
    ///
    /// Then this is [`rebase_onto`](Self::rebase_onto) without them: any other
    /// tombstone the line lacks is written again. Whether that can be done is
    /// asked first, so where it can't nothing changed. Run it again after a
    /// crash: the record comes first, and a finished one is returned with the
    /// head as it is
    #[allow(clippy::too_many_arguments)]
    pub async fn withdraw_erases(
        &self,
        lock: &SealLock,
        keys: &SealKeys,
        line: &[SignedStateEntry],
        local: &serde_json::Value,
        versions: &[Sha256Hex],
        reason: ActReason,
        site: &PasskeySite,
    ) -> Result<(HeadRef, Withdrawal), ReopenError> {
        let on_line = Versions::of(line);
        let recorded = self.withdrawals().await?;
        let mut not_counted = tombstones_of(&recorded);
        let (entries, _) = self.entries_here(false).await?;
        let mut taken = HashSet::new();
        for ext in ["json", "lost"] {
            let sent = self.items(SENT, ext).await?;
            taken.extend(sent.iter().map(|i| i.entry.entry_hash()));
        }
        let mut record = Withdrawal {
            at: Utc::now(),
            reason,
            versions: Vec::new(),
        };
        for version in versions {
            let known = on_line
                .get(version)
                .ok_or(SealError::from(VersionProblem::NotAVersion))?;
            let tombstones: Vec<HeadRef> = entries
                .iter()
                .filter(|e| {
                    e.entry.kind == StateEntryKind::Deleted
                        && e.entry.target == Some(*version)
                })
                .map(|e| HeadRef {
                    entry_hash: e.entry_hash(),
                    seq: e.entry.seq,
                })
                .collect();
            if known.erased_by.is_some()
                || tombstones.iter().any(|t| taken.contains(&t.entry_hash))
            {
                return Err(SealError::Taken(known.head).into());
            }
            if tombstones.is_empty() {
                return Err(SealError::NothingToWithdraw(known.head).into());
            }
            if tombstones
                .iter()
                .all(|t| not_counted.contains(&t.entry_hash))
            {
                // Withdrawn before: a run cut short, or finished
                continue;
            }
            let mut held = false;
            for e in &entries {
                let of = match e.entry.kind {
                    StateEntryKind::Reencoded => e.entry.target,
                    _ => Some(e.entry_hash()),
                };
                if let Some(b) =
                    e.entry.blob.as_ref().filter(|_| of == Some(*version))
                {
                    held |=
                        exists(&self.dir.join(BLOBS).join(b.sha256.to_hex()))
                            .await
                            .map_err(SealError::from)?;
                }
            }
            record.versions.push(WithdrawnErase {
                version: known.head,
                tombstones,
                content_removed: !held,
            });
        }
        let parent = line
            .last()
            .map(|e| HeadRef {
                entry_hash: e.entry_hash(),
                seq: e.entry.seq,
            })
            .ok_or(SealError::NoHead)?;
        if record.versions.is_empty() {
            // Nothing new. Whether the line was rebased since
            let waits = self
                .items(OUTBOX, "json")
                .await?
                .iter()
                .any(|i| not_counted.contains(&i.entry.entry_hash()));
            let before = recorded
                .into_iter()
                .rev()
                .find(|w| {
                    w.versions
                        .iter()
                        .any(|v| versions.contains(&v.version.entry_hash))
                })
                .ok_or(SealError::from(VersionProblem::NotAVersion))?;
            let head = match waits {
                true => self.rebase(lock, keys, line, local, &[], site).await?,
                false => self.head().await?.ok_or(SealError::NoHead)?.head,
            };
            return Ok((head, before));
        }
        not_counted.extend(tombstones_of(std::slice::from_ref(&record)));
        self.owed(keys, line, parent, true, &[], &not_counted, site)
            .await?;
        let name = record.at.format("%Y%m%dT%H%M%S%6fZ.json").to_string();
        write_atomic(
            &self.dir.join(WITHDRAWN).join(name),
            &serde_json::to_vec_pretty(&record).map_err(SealError::from)?,
        )
        .await
        .map_err(SealError::from)?;
        let head = self.rebase(lock, keys, line, local, &[], site).await?;
        Ok((head, record))
    }
}
