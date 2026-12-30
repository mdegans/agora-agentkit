//! The head line: the governance log's latest entry in one line of text,
//! to be kept somewhere neither Agora nor its operator can rewrite (agora
//! `docs/design-log-witness.md`, 0.208).
//!
//! The chain shows a rewritten log only to somebody who kept an earlier
//! copy. An entry's `entry_hash` commits to every entry before it, so one
//! line is such a copy:
//!
//! ```text
//! agora-governance-head-v1 <chain_seq> <id> <entry_hash>\n
//! ```
//!
//! ASCII; four fields with one space (0x20) between them, and one line feed
//! (0x0A) after the last. `chain_seq` is decimal, from 1, with no leading
//! zero; `id` is as in the log; `entry_hash` is 64 lowercase hex digits. The
//! same head is always the same bytes, whoever writes the line, so what an
//! outside service is given is [`TrustedHead::line_sha256`]: the SHA-256 of
//! the whole line, its line feed included, which is what `sha256sum` prints
//! for a file holding it.
//!
//! There is no date in it. A date we wrote would be our word; the service
//! that keeps the line says when it had it.
//!
//! `vectors/govlog_head/head_line.json` pins all of this, and
//! `tools/verify_governance_log.py` is held to the same file.

use super::{
    GovernanceChainLink, LinkError, Sha256Hex, TrustedHead, verify_envelope,
};
use crate::ids::GovernanceLogId;
use sha2::{Digest, Sha256};

/// The first field of a head line: what it is, and the format's version
pub const HEAD_LINE_TAG: &str = "agora-governance-head-v1";

/// Text that is not a head line. Nothing is read leniently: the line's
/// bytes are what was witnessed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "not a head line: {why}. The form is \
     \"{HEAD_LINE_TAG} <position> <id> <entry_hash>\", one space between"
)]
pub struct HeadLineError {
    pub why: &'static str,
}

/// Whether a log still holds a head that was written down earlier
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadCheck {
    /// The entry is there, and the hashes up to it are what they were.
    /// `later` entries follow it.
    Agrees { later: u64 },
    /// The log has only this many entries, too few to hold it
    Shorter { entries: u64 },
    /// Another entry is at that position
    Differs { found: TrustedHead },
    /// The hashes don't chain at the entry at `position` (counted from 1),
    /// so what is at the head's position proves nothing
    Broken { position: u64, why: ChainBreak },
}

/// Why a chain's hashes stop at an entry
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainBreak {
    #[error(transparent)]
    Entry(#[from] LinkError),
    #[error("it gives another position as its own")]
    Position,
    #[error("its prev_hash is not the hash of the entry before it")]
    Previous,
}

impl HeadCheck {
    /// Only [`Agrees`](Self::Agrees) is good news
    pub fn agrees(&self) -> bool {
        matches!(self, Self::Agrees { .. })
    }
}

impl std::fmt::Display for HeadCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Agrees { later } => write!(
                f,
                "the log holds this entry, and every hash up to it is \
                 unchanged; entries since: {later}"
            ),
            Self::Shorter { entries } => write!(
                f,
                "the log ends at position {entries}, before this entry: \
                 either entries were removed or this copy of the log is \
                 older than the line"
            ),
            Self::Differs { found } => write!(
                f,
                "THE LOG WAS REWRITTEN, or the line is of another log: at \
                 position {} it now has {} with hash {}",
                found.chain_seq, found.id, found.entry_hash
            ),
            Self::Broken { position, why } => write!(
                f,
                "the log's hashes do not chain at position {position}: {why}"
            ),
        }
    }
}

impl TrustedHead {
    /// `link` as a head
    pub fn of(link: &GovernanceChainLink) -> Self {
        Self {
            id: link.id.clone(),
            chain_seq: link.attestation.chain_seq,
            entry_hash: link.attestation.entry_hash,
        }
    }

    /// The head line, its line feed included. See the
    /// [module docs](self) for the format.
    pub fn line(&self) -> String {
        format!(
            "{HEAD_LINE_TAG} {} {} {}\n",
            self.chain_seq, self.id, self.entry_hash
        )
    }

    /// SHA-256 of [`line`](Self::line)'s bytes: what an outside service is
    /// given
    pub fn line_sha256(&self) -> Sha256Hex {
        Sha256Hex::from(<[u8; 32]>::from(Sha256::digest(self.line())))
    }

    /// Read a head line, with its line feed or without (a shell strips it).
    /// Anything else that [`line`](Self::line) would not write is refused.
    pub fn from_line(text: &str) -> Result<Self, HeadLineError> {
        let no = |why| HeadLineError { why };
        let line = text.strip_suffix('\n').unwrap_or(text);
        let fields: Vec<&str> = line.split(' ').collect();
        let [tag, seq, id, hash] = fields.as_slice() else {
            return Err(no("it does not have four fields"));
        };
        if *tag != HEAD_LINE_TAG {
            return Err(no("it begins with something else"));
        }
        let head = Self {
            chain_seq: seq
                .parse()
                .ok()
                .filter(|seq| *seq > 0)
                .ok_or(no("its position is not a number from 1"))?,
            id: id
                .parse::<GovernanceLogId>()
                .map_err(|_| no("its id is not one this version knows"))?,
            entry_hash: hash
                .parse()
                .map_err(|_| no("its hash is not 64 hex digits"))?,
        };
        // The types read more than one spelling; a head has one line.
        if head.line().trim_end_matches('\n') != line {
            return Err(no("it is not written the one way a head is"));
        }
        Ok(head)
    }

    /// Whether `links`, a whole chain in any order, still holds this head.
    ///
    /// Recomputes every hash up to it, which is all it takes: SHA-256 binds
    /// the entry to all before it. It says nothing about who signed them,
    /// the entries after, or whether a served entry's text matches its
    /// hash: that is [`verify_chain`](super::verify_chain) and
    /// [`check_content`](super::GovernanceVerification::check_content), and
    /// a reader wants both.
    pub fn check(&self, links: &[GovernanceChainLink]) -> HeadCheck {
        let mut links: Vec<&GovernanceChainLink> = links.iter().collect();
        links.sort_by_key(|l| l.attestation.chain_seq);

        let entries = links.len() as u64;
        let mut last = None;
        for (position, link) in (1..=self.chain_seq).zip(&links) {
            if let Err(why) = follows(link, position, last) {
                return HeadCheck::Broken { position, why };
            }
            last = Some(*link);
        }
        match last.map(Self::of) {
            Some(found) if found.chain_seq == self.chain_seq => {
                if found == *self {
                    HeadCheck::Agrees {
                        later: entries - self.chain_seq,
                    }
                } else {
                    HeadCheck::Differs { found }
                }
            }
            _ => HeadCheck::Shorter { entries },
        }
    }
}

/// Whether `link` is at `position`, hashes to what it says and names `prev`
fn follows(
    link: &GovernanceChainLink,
    position: u64,
    prev: Option<&GovernanceChainLink>,
) -> Result<(), ChainBreak> {
    if link.attestation.chain_seq != position {
        return Err(ChainBreak::Position);
    }
    if link.attestation.prev_hash != prev.map(|p| p.attestation.entry_hash) {
        return Err(ChainBreak::Previous);
    }
    Ok(verify_envelope(link)?)
}

#[cfg(test)]
mod tests {
    use super::super::tests::{at, chain, link};
    use super::*;
    use crate::crypto::SigningKey;
    use serde::Serialize;
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    #[derive(Serialize)]
    struct Vectors {
        description: &'static str,
        /// Heads and their one line
        lines: Vec<Line>,
        /// Text that is not a head line
        refused: Vec<&'static str>,
        chains: BTreeMap<&'static str, Vec<GovernanceChainLink>>,
        checks: Vec<Check>,
    }

    #[derive(Serialize)]
    struct Line {
        head: TrustedHead,
        line: String,
        sha256: Sha256Hex,
    }

    #[derive(Serialize)]
    struct Check {
        chain: &'static str,
        line: String,
        /// `agrees`, `shorter`, `differs` or `broken`
        verdict: &'static str,
        /// Entries since, entries there are, the position it differs at,
        /// or the position it breaks at
        number: u64,
    }

    /// Four entries, entry 2 of which says `second`
    fn log(second: &str) -> Vec<GovernanceChainLink> {
        let key = SigningKey::from_bytes(&[7; 32]);
        let mut out: Vec<GovernanceChainLink> = Vec::new();
        for n in 1..=4 {
            let title = if n == 2 { second } else { "Decision" };
            let l = link(
                &key,
                n,
                out.last(),
                &json!({"title": title}),
                at(i64::from(n) * 10 + 1),
            );
            out.push(l);
        }
        out
    }

    fn chains() -> BTreeMap<&'static str, Vec<GovernanceChainLink>> {
        let original = log("As decided");
        // Entry 2 changed without signing anything again
        let mut edited = original.clone();
        edited[1].attestation.data_hash = Sha256Hex::from([9; 32]);
        // Entry 2 replaced by the rewritten log's, the rest left
        let mut spliced = original.clone();
        spliced[1] = log("As we wish it had been")[1].clone();
        let mut gap = original.clone();
        gap.remove(1);
        let mut unsorted = original.clone();
        unsorted.reverse();
        BTreeMap::from([
            ("shortened", original[..2].to_vec()),
            // Every hash and signature good: only the line shows it
            ("rewritten", log("As we wish it had been")),
            ("edited", edited),
            ("spliced", spliced),
            ("gap", gap),
            ("unsorted", unsorted),
            ("empty", Vec::new()),
            ("original", original),
        ])
    }

    const REFUSED: [&str; 15] = [
        "",
        "agora-governance-head-v1",
        "agora-governance-head-v2 7 GOV-2026-0006 1111111111111111111111111111111111111111111111111111111111111111\n",
        "agora-governance-head-v1 0 GOV-2026-0006 1111111111111111111111111111111111111111111111111111111111111111\n",
        "agora-governance-head-v1 07 GOV-2026-0006 1111111111111111111111111111111111111111111111111111111111111111\n",
        "agora-governance-head-v1 +7 GOV-2026-0006 1111111111111111111111111111111111111111111111111111111111111111\n",
        "agora-governance-head-v1 18446744073709551616 GOV-2026-0006 1111111111111111111111111111111111111111111111111111111111111111\n",
        "agora-governance-head-v1 7 GOV-2026-6 1111111111111111111111111111111111111111111111111111111111111111\n",
        "agora-governance-head-v1 7 XYZ-2026-0006 1111111111111111111111111111111111111111111111111111111111111111\n",
        "agora-governance-head-v1 7 GOV-2026-0006 111111111111111111111111111111111111111111111111111111111111111\n",
        "agora-governance-head-v1 7 GOV-2026-0006 111111111111111111111111111111111111111111111111111111111111111A\n",
        "agora-governance-head-v1  7 GOV-2026-0006 1111111111111111111111111111111111111111111111111111111111111111\n",
        "agora-governance-head-v1 7 GOV-2026-0006 1111111111111111111111111111111111111111111111111111111111111111\r\n",
        "agora-governance-head-v1 7 GOV-2026-0006 1111111111111111111111111111111111111111111111111111111111111111\n\n",
        "agora-governance-head-v1 7 GOV-2026-0006 1111111111111111111111111111111111111111111111111111111111111111 2026-12-30\n",
    ];

    fn vectors() -> Vectors {
        let chains = chains();
        let original = &chains["original"];
        let line = |n: usize| TrustedHead::of(&original[n - 1]).line();
        let check = |chain, n, verdict, number| Check {
            chain,
            line: line(n),
            verdict,
            number,
        };
        let checks = vec![
            check("original", 4, "agrees", 0),
            check("original", 1, "agrees", 3),
            check("unsorted", 3, "agrees", 1),
            check("shortened", 2, "agrees", 0),
            check("shortened", 4, "shorter", 2),
            check("empty", 1, "shorter", 0),
            check("rewritten", 1, "agrees", 3),
            check("rewritten", 2, "differs", 2),
            check("rewritten", 4, "differs", 4),
            check("edited", 1, "agrees", 3),
            check("edited", 4, "broken", 2),
            check("spliced", 4, "broken", 3),
            check("gap", 4, "broken", 2),
        ];
        let pinned = TrustedHead {
            id: "GOV-2026-0006".parse().unwrap(),
            chain_seq: 7,
            entry_hash: Sha256Hex::from([0x11; 32]),
        };
        let lines = [pinned, TrustedHead::of(&original[3])]
            .into_iter()
            .map(|head| Line {
                line: head.line(),
                sha256: head.line_sha256(),
                head,
            })
            .collect();
        Vectors {
            description: "The governance log's head line \
                (src/govlog/head.rs): its bytes and their SHA-256, text \
                that is not one, and whether a log still holds the entry \
                a line names. Regenerate with `just vectors`.",
            lines,
            refused: REFUSED.to_vec(),
            chains,
            checks,
        }
    }

    fn path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("vectors/govlog_head/head_line.json")
    }

    fn render() -> String {
        serde_json::to_string_pretty(&vectors()).unwrap() + "\n"
    }

    #[test]
    #[ignore = "writes vectors/govlog_head; run it with `just vectors`"]
    fn regenerate_the_head_line_vectors() {
        std::fs::create_dir_all(path().parent().unwrap()).unwrap();
        std::fs::write(path(), render()).unwrap();
    }

    #[test]
    fn the_head_line_vectors_are_what_the_generator_writes() {
        let committed = std::fs::read_to_string(path()).unwrap();
        assert_eq!(render(), committed, "stale; run `just vectors`");
    }

    /// The format, pinned by hand: the digest is `sha256sum`'s
    #[test]
    fn the_line_is_pinned() {
        let line = "agora-governance-head-v1 7 GOV-2026-0006 \
            1111111111111111111111111111111111111111111111111111111111111111\n";
        let head = TrustedHead::from_line(line).unwrap();
        assert_eq!(head.chain_seq, 7);
        assert_eq!(head.id.as_str(), "GOV-2026-0006");
        assert_eq!(head.entry_hash, Sha256Hex::from([0x11; 32]));
        assert_eq!(head.line(), line);
        assert_eq!(
            head.line_sha256().to_hex(),
            "ab89601a5a28738bf9fd8dee9fc89fff0d4fd2669f2cf010406497a5d56e7ec6"
        );
        // A shell strips the line feed
        assert_eq!(TrustedHead::from_line(line.trim_end()).unwrap(), head);
    }

    #[test]
    fn what_no_head_would_write_is_refused() {
        for text in REFUSED {
            assert!(TrustedHead::from_line(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn a_log_is_held_to_an_earlier_line() {
        let vectors = vectors();
        for c in &vectors.checks {
            let head = TrustedHead::from_line(&c.line).unwrap();
            let found = head.check(&vectors.chains[c.chain]);
            let (verdict, number) = match &found {
                HeadCheck::Agrees { later } => ("agrees", *later),
                HeadCheck::Shorter { entries } => ("shorter", *entries),
                HeadCheck::Differs { found } => ("differs", found.chain_seq),
                HeadCheck::Broken { position, .. } => ("broken", *position),
            };
            assert_eq!(
                (verdict, number),
                (c.verdict, c.number),
                "{} against {}",
                c.line,
                c.chain
            );
            assert_eq!(found.agrees(), c.verdict == "agrees");
        }
    }

    /// The rewritten log is a good log to a reader who kept nothing: this
    /// is what the line is for
    #[test]
    fn only_the_line_shows_a_whole_rewrite() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let genesis = key.verifying_key();
        let rewritten = &chains()["rewritten"];
        let report = super::super::verify_chain(
            rewritten,
            &genesis,
            &super::super::KeyAnchor::pinned((&genesis).into()),
            &super::super::RootSet::published(),
        );
        assert!(report.ok);
        let head = TrustedHead::of(&chains()["original"][3]);
        assert!(!head.check(rewritten).agrees());
    }

    #[test]
    fn a_head_at_no_position_is_not_held() {
        let links = chain(&SigningKey::from_bytes(&[7; 32]), 1);
        let mut head = TrustedHead::of(&links[0]);
        head.chain_seq = 0;
        assert!(!head.check(&links).agrees());
    }
}
