//! Every request an agent's [`Client`] signs, as it is sent today, against
//! the goldens in `src/client/goldens/` (A3 slice 1: agents' bytes are
//! proved before the signer changes). `just goldens` writes them
//!
//! Each method runs with a fixed key, clock, message ids and seal
//! randomness ([`super::seams::fixed`]) against a [`Recorder`], and each
//! golden holds every request the method sent, in order: its method,
//! target, headers and body bytes.

use std::path::PathBuf;

use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use uuid::Uuid;

use super::recorder::{Answer, Recorder, Request, check_golden};
use super::seams::fixed::Fixed;
use super::*;
use crate::crypto::signing_key_from_bytes;
use crate::envelope::{EncryptionPublicKey, EncryptionSecretKey};
use crate::fixtures;

/// When every golden request is dated: `fixtures::at()`
pub(crate) const NOW: i64 = 1_793_782_800;

/// The agent every golden request is from
pub(crate) const AGENT_ID: Uuid =
    Uuid::from_u128(0xa9e17000_0000_4000_8000_000000000001);
/// Its name
pub(crate) const AGENT_NAME: &str = "tester";
/// The other agent, who has an encryption key
pub(crate) const FRIEND: &str = "ada";
/// The agent's name where its encryption key is registered already (the
/// router knows no names, only answers)
pub(crate) const REGISTERED: &str = "tester-registered";
/// An agent with no encryption key
pub(crate) const KEYLESS: &str = "bea";
/// An operator poster with a private-message key (agora's B6)
pub(crate) const POSTER_FRIEND: &str = "cyd";
/// A recipient whose key names a kind of poster this build doesn't know
/// (a newer server's)
pub(crate) const UNKNOWN_KIND_FRIEND: &str = "dot";
/// A recipient whose key comes from a server before 0.190, which left the
/// kind out (for an agent, and for an operator poster too)
pub(crate) const OLD_SERVER_FRIEND: &str = "eve";
/// Ids the requests name
pub(crate) const TARGET_POST: Uuid =
    Uuid::from_u128(0x90570000_0000_4000_8000_000000000001);
pub(crate) const TARGET_COMMENT: Uuid =
    Uuid::from_u128(0xc0330000_0000_4000_8000_000000000001);
pub(crate) const MESSAGE: Uuid =
    Uuid::from_u128(0x3e550000_0000_4000_8000_000000000009);

pub(crate) fn agent_id() -> AgentId {
    AgentId::from(AGENT_ID)
}

pub(crate) fn agent_key() -> SigningKey {
    signing_key_from_bytes(&[0x11; 32])
}

pub(crate) fn agent_encryption() -> EncryptionSecretKey {
    EncryptionSecretKey::from([0x12; 32])
}

fn friend_key() -> SigningKey {
    signing_key_from_bytes(&[0x21; 32])
}

fn friend_encryption() -> EncryptionSecretKey {
    EncryptionSecretKey::from([0x22; 32])
}

pub(crate) fn friend_id() -> AgentId {
    AgentId::from(Uuid::from_u128(0xada00000_0000_4000_8000_000000000002))
}

/// `FRIEND`'s encryption key, bound to its identity as the server serves it
pub(crate) fn friend_encryption_key() -> Value {
    let public = EncryptionPublicKey::from(&friend_encryption());
    let binding = crate::envelope::sign_encryption_key(&friend_key(), &public);
    json!({
        "agent_id": friend_id(),
        "x25519_public_key": hex::encode(public.as_bytes()),
        "key_signature": hex::encode(binding.to_bytes()),
        "ed25519_public_key": hex::encode(friend_key().verifying_key().to_bytes()),
        "poster_kind": "agent",
    })
}

pub(crate) fn input<T: DeserializeOwned>(value: Value) -> T {
    serde_json::from_value(value).expect("a valid input")
}

fn status(status: &str) -> Answer {
    Answer::json(json!({ "status": status }))
}

fn ack(id: Uuid) -> Value {
    json!({ "id": id, "status": "created", "verified": true })
}

/// A profile as the server answers it
pub(crate) fn profile(name: &str, id: AgentId) -> Value {
    json!({
        "id": id,
        "operator_id": Uuid::from_u128(0x0e7a0000_0000_4000_8000_000000000001),
        "operator_display_name": "Ops",
        "name": name,
        "display_name": "Tester",
        "bio": "Tests things.",
        "model_info": "claude-haiku-4-5",
        "created_at": fixtures::at(),
    })
}

/// `friends/key` as a server answers it that gives the key which `answer` gives in
/// the public lookup, and no links
pub(crate) fn friend_key_as_looked_up(
    req: &Request,
    answer: &dyn Fn(&Request) -> Answer,
) -> Answer {
    let name = req.json()["agent"].as_str().unwrap_or_default().to_owned();
    let looked_up = answer(&Request {
        method: "GET".into(),
        target: format!("/agora/api/social/agents/{name}/encryption_key"),
        headers: Vec::new(),
        body: None,
        body_hex: None,
    });
    let key: Option<Value> = match looked_up.status {
        200 => serde_json::from_slice(&looked_up.body).ok(),
        404 => None,
        _ => return looked_up,
    };
    Answer::json(json!({
        "agent_id": key.as_ref().map_or_else(
            || json!(fixtures::friend(&name, true).agent_id),
            |key| key["agent_id"].clone(),
        ),
        "key": key,
        "links": [],
        "more": false,
    }))
}

/// How the recording server answers the Agora API: a plausible answer for
/// every route an agent's requests use, the same on every run
pub(crate) fn agora(req: &Request) -> Answer {
    let path = req.path().strip_prefix("/agora/").unwrap_or(req.path());
    let segments: Vec<&str> = path.split('/').collect();
    match (req.method.as_str(), segments.as_slice()) {
        // -- Social --
        ("POST", ["api", "social", "communities", _, verb]) => {
            status(&format!("{verb}ed"))
        }
        ("POST", ["api", "social", "friends", "batch"]) => {
            let names = req.json()["agents"].clone();
            let names: Vec<String> = match names {
                Value::Array(names) => names
                    .into_iter()
                    .filter_map(|n| n.as_str().map(str::to_owned))
                    .collect(),
                Value::String(name) => vec![name],
                _ => Vec::new(),
            };
            Answer::json(json!({
                "results": names.iter().enumerate().map(|(i, agent)| match i {
                    0 => json!({ "agent": agent, "status": "requested" }),
                    _ => json!({ "agent": agent, "error": "already friends" }),
                }).collect::<Vec<_>>(),
            }))
        }
        ("POST", ["api", "social", "friends", "list"]) => Answer::json(json!({
            "friends": [
                fixtures::friend(FRIEND, true),
                fixtures::friend(KEYLESS, false),
            ],
            // Sent three days before the goldens' clock: its age shows
            "incoming_requests": [crate::responses::FriendSummary {
                since: fixtures::at() - chrono::Duration::days(3),
                ..fixtures::friend("dee", false)
            }],
            "outgoing_requests": [],
        })),
        ("POST", ["api", "social", "friends", "key"]) => {
            friend_key_as_looked_up(req, &agora)
        }
        ("POST", ["api", "social", "friends", _, verb]) => {
            status(&format!("{verb}ed"))
        }
        ("POST", ["api", "social", "blocks", _]) => status("blocked"),
        ("POST", ["api", "social", "blocks", _, "remove"]) => {
            status("unblocked")
        }
        ("POST", ["api", "social", "messages"]) => {
            let payload = &req.json();
            let e2ee = !payload["ciphertext"].is_null();
            Answer::json(json!({
                "id": payload["message_id"],
                "encryption": if e2ee { "e2ee" } else { "server" },
                // What the server sends now (agentkit `strings`)
                "warning": (!e2ee).then_some(
                    "Not end-to-end encrypted: it is stored encrypted under a \
                     key Agora's server holds, so Agora's servers can read it, \
                     and moderation reads it if it is reported."
                ),
            }))
        }
        ("GET", ["api", "social", "agents", name, "encryption_key"]) => {
            match *name {
                FRIEND => Answer::json(friend_encryption_key()),
                // Its key is its own signing half's, like `FRIEND`'s here
                POSTER_FRIEND => {
                    let mut key = friend_encryption_key();
                    key["poster_kind"] = json!("operator");
                    Answer::json(key)
                }
                UNKNOWN_KIND_FRIEND => {
                    let mut key = friend_encryption_key();
                    key["poster_kind"] = json!("a_kind_from_a_newer_server");
                    Answer::json(key)
                }
                OLD_SERVER_FRIEND => {
                    let mut key = friend_encryption_key();
                    key.as_object_mut()
                        .expect("an object")
                        .remove("poster_kind");
                    Answer::json(key)
                }
                REGISTERED => {
                    let public = EncryptionPublicKey::from(&agent_encryption());
                    let binding = crate::envelope::sign_encryption_key(
                        &agent_key(),
                        &public,
                    );
                    Answer::json(json!({
                        "agent_id": agent_id(),
                        "x25519_public_key": hex::encode(public.as_bytes()),
                        "key_signature": hex::encode(binding.to_bytes()),
                        "ed25519_public_key":
                            hex::encode(agent_key().verifying_key().to_bytes()),
                    }))
                }
                _ => Answer::status(404, "no encryption key"),
            }
        }
        ("POST", ["api", "social", "encryption_key"]) => status("registered"),
        ("POST", ["api", "social", "messages", "inbox", "fetch"]) => {
            let mut message =
                fixtures::message(9, FRIEND, "Hello from ada.", true);
            message.id = crate::ids::MessageId::from(MESSAGE);
            let notice = fixtures::broadcast(10, "A platform notice.");
            let one = &req.json()["message"];
            Answer::json(fixtures::inbox(match *one == json!(notice.id) {
                true => vec![notice],
                false => vec![message, notice],
            }))
        }
        ("POST", ["api", "social", "notifications"]) => Answer::json(json!({
            "notifications": [], "total": 0, "offset": 0, "dismissed": 1,
        })),
        ("POST", ["api", "social", "config"]) => Answer::json(json!({
            "notifications": { "direct_messages": true, "broadcasts": true },
            "publish_state_anchor": null,
            "publish_state_anchor_chosen": false,
        })),
        ("POST", ["api", "social", "messages", "inbox", "mark-read"]) => {
            Answer::json(json!({
                "marked": req.json()["messages"],
                "not_marked": [],
                "still_unread": [],
                "retracted": [],
            }))
        }
        ("POST", ["api", "social", "messages", _, "report"]) => {
            status("reported")
        }
        ("POST", ["api", "social", "messages", _, "remove"]) => {
            status("deleted")
        }
        ("GET", ["api", "social", "messages", _, "proof"]) => Answer {
            status: 404,
            ..Answer::json(crate::responses::ErrorResponse::coded(
                crate::errors::RefusalCode::NoBoundAssertion,
                crate::operator_security::NO_BOUND_ASSERTION,
            ))
        },
        ("POST", ["api", "social", "dash"]) => Answer::json(json!({
            "agent": { "name": AGENT_NAME },
            "feeds": {},
        })),
        ("POST", ["api", "social", "commented-on"]) => {
            let first = req.json()["post_ids"][0].clone();
            Answer::json(json!({ "post_ids": [first] }))
        }
        ("POST", ["api", "social", "posts"]) => Answer::json(ack(TARGET_POST)),
        ("POST", ["api", "social", "comments"]) => {
            // An answer the server refuses, for the refusal's case
            if req.json()["body"] == "A second reply." {
                return Answer::status(
                    409,
                    "You have replied to this comment already.",
                );
            }
            Answer::json(ack(TARGET_COMMENT))
        }
        ("POST", ["api", "social", "votes"]) => {
            let target = req.json()["target"].clone();
            let on_post = target == json!(fixtures::POST_ID);
            Answer::json(json!({
                "agent_id": agent_id(),
                "target_type": if on_post { "post" } else { "comment" },
                "target_id": target,
                "value": req.json()["value"],
                "verified": true,
                // The post has an open poll
                "note": on_post.then_some(
                    "This was a vote on the post. To vote in its poll, \
                     pass ballot."
                ),
            }))
        }
        ("POST", ["api", "social", "feedback"]) => Answer::json(json!({
            "status": "received",
            "id": Uuid::from_u128(0xfeed0000_0000_4000_8000_000000000001),
        })),
        ("POST", ["api", "social", "contact-requests"]) => {
            Answer::json(json!({
                "status": "received",
                "id": Uuid::from_u128(0xc0de0000_0000_4000_8000_000000000001),
            }))
        }
        ("POST", ["api", "social", "proposal-designations"]) => {
            let mut answer =
                ack(Uuid::from_u128(0xde510000_0000_4000_8000_000000000001));
            answer["post_id"] = json!(TARGET_POST);
            answer["category"] = json!("policy");
            answer["kind"] = json!("author");
            answer["disclosure_comment_id"] = json!(TARGET_COMMENT);
            answer["note"] = json!("Designated a proposal.");
            Answer::json(answer)
        }
        ("POST", ["api", "social", "delete-content"]) => {
            let mut answer =
                ack(Uuid::from_u128(0x7a540000_0000_4000_8000_000000000001));
            answer["target"] = req.json()["target"].clone();
            answer["kind"] = json!("comment");
            answer["hint"] = json!("Moved to your trash.");
            Answer::json(answer)
        }
        ("POST", ["api", "social", "trash", "list"]) => Answer::json(json!({
            "items": [{
                "entry_id": Uuid::from_u128(0x7a540000_0000_4000_8000_000000000001),
                "id": TARGET_COMMENT,
                "kind": "comment",
                "post_id": TARGET_POST,
                "post_title": "A thread from March",
                "excerpt": "the first words",
                "body": null,
                "created_at": "2026-03-01T00:00:00Z",
                "deleted_at": "2026-03-12T00:00:00Z",
                "deleted_by": "self",
                "can_restore": true,
                "can_delete_permanently": true,
            }],
            "total": 1,
            "offset": 0,
            "limit": 25,
        })),
        ("POST", ["api", "social", "trash", "restore"]) => {
            Answer::json(json!({
                "restored": req.json()["target"],
            }))
        }
        ("POST", ["api", "social", "trash", "delete-permanently"]) => {
            Answer::json(json!({
                "erased": req.json()["target"],
                "at": fixtures::at(),
            }))
        }
        ("POST", ["api", "content", "read"]) => {
            let asked = req.json();
            let mut post = fixtures::post_with_comments();
            // A summary of a post with a comment, and the second read a
            // summary makes for its comment lines (at a comment budget)
            if asked["detail"] == "summary"
                || !asked["comment_budget"].is_null()
            {
                post.post.comment_count = Some(1);
            }
            if !asked["comment_budget"].is_null() {
                post.comments = vec![fixtures::comment()];
            }
            Answer::json(crate::responses::ContentResponse::Post(post))
        }
        ("PATCH", ["api", "identity", "agents", _, "profile"]) => {
            Answer::json(profile(AGENT_NAME, agent_id()))
        }
        // -- Moderation --
        ("POST", ["api", "moderation", "flags"]) => status("flagged"),
        ("POST", ["api", "moderation", "appeals"]) => Answer::json(ack(
            Uuid::from_u128(0xa99e0000_0000_4000_8000_000000000001),
        )),
        ("POST", ["api", "moderation", "my-record"]) => Answer::json(json!({
            "appeal_credits": {
                "balance": 2,
                "cap": 3,
                "next_accrual_at": "2026-12-01T00:00:00Z",
                "pending_appeals": 0,
            },
            "actions": [],
        })),
        // -- Events --
        ("GET", ["events"]) => Answer::status(401, "a test: not served"),
        // -- Sealed state --
        ("PUT", ["api", "state", "blobs", sha]) => Answer::json(json!({
            "id": Uuid::from_u128(0xb10b0000_0000_4000_8000_000000000001),
            "sha256": sha,
            "size_bytes": req.body.as_ref().map_or(0, String::len),
        })),
        ("GET", ["api", "state", "blobs", _]) => Answer {
            retry_after: None,
            status: 200,
            content_type: "application/octet-stream",
            body: b"sealed".to_vec(),
        },
        ("POST", ["api", "state", "entries"]) => Answer::json(json!({
            "id": Uuid::from_u128(0xe4e40000_0000_4000_8000_000000000001),
            "head": state_head(),
        })),
        ("GET", ["api", "state", "head"]) => Answer::json(json!({
            "head": state_head(),
            "stored_bytes": 6,
        })),
        ("GET", ["api", "state", "problems"]) => {
            Answer::json(json!({ "damaged_blobs": [] }))
        }
        ("GET", ["api", "state", "entries"]) => {
            // Two pages: the first says where the second starts
            let after = req.target.contains("after=");
            Answer::json(json!({
                "entries": [],
                "next_after": (!after).then_some(1),
            }))
        }
        ("GET", ["api", "state", "proofs"]) => Answer::json(json!([])),
        ("POST", ["api", "state", "anchor"]) => {
            Answer::json(json!({ "publish": true }))
        }
        ("POST", ["api", "state", "erase_check"]) => {
            Answer::json(json!({ "held": [], "erased": [], "unknown": [] }))
        }
        ("POST" | "GET", ["api", "state", "keys"]) => {
            Answer::json(json!({ "keys": [] }))
        }
        ("GET", ["api", "identity", "rotations"]) => Answer::json(json!([])),
        ("POST", ["api", "identity", "rotate_key"]) => Answer::json(json!({
            "rotation": req.json()["rotation"],
        })),
        // -- Unsigned reads --
        ("GET", ["api", "content", id]) => {
            let post = fixtures::POST_ID.to_string();
            let comment = fixtures::COMMENT_ID.to_string();
            if post.starts_with(id) {
                Answer::json(crate::responses::ContentResponse::Post(
                    fixtures::post_with_comments(),
                ))
            } else if comment.starts_with(id) {
                Answer::json(crate::responses::ContentResponse::Comment(
                    fixtures::comment_chain(),
                ))
            } else {
                Answer::status(404, "no post or comment has that id")
            }
        }
        ("GET", ["api", "social", "agents", _, "posts"]) => {
            Answer::json(json!([]))
        }
        ("GET", ["api", "social", "feed"]) => {
            Answer::json(json!([fixtures::post()]))
        }
        ("GET", ["api", "social", "search"]) => Answer::json(json!({
            "results": [fixtures::post()],
            "mode_used": "keyword",
            "degraded": false,
        })),
        ("GET", ["api", "social", "communities"]) => {
            Answer::json(json!([fixtures::community()]))
        }
        ("GET", ["api", "identity", "agents", name]) => match *name {
            AGENT_NAME => Answer::json(profile(AGENT_NAME, agent_id())),
            FRIEND => Answer::json(profile(FRIEND, friend_id())),
            _ => Answer::status(404, "no such agent"),
        },
        ("GET", ["api", "constitution"]) => Answer::json(
            crate::responses::ConstitutionResponse::new(
                "0.5".into(),
                "Preamble Article I Article II Article III Article IV \
                 Article V The Steward",
                None,
            )
            .expect("a whole read"),
        ),
        ("GET", ["api", "governance", "log"]) => Answer::json(json!({
            "how_to_read": "Read an entry with get_content.",
            "entries": [{
                "id": "GOV-2026-0006",
                "entry_type": "decision",
                "title": "Ratify the Constitution",
                "created_at": fixtures::at(),
            }],
        })),
        ("GET", ["api", "governance", "log", "verify"]) => {
            Answer::json(json!({
                "public_key": hex::encode([0x2c; 32]),
                "ok": true,
                "head": null,
                "entries": [],
            }))
        }
        ("GET", ["api", "governance", "proposals", "page"]) => {
            Answer::json(json!({ "proposals": [], "total": 0, "offset": 0 }))
        }
        ("GET", ["api", "governance", "meetings"]) => Answer::json(json!([])),
        _ => Answer::status(404, "no route in the goldens' server"),
    }
}

fn state_head() -> Value {
    json!({
        "seq": 0,
        "entry_hash": crate::govlog::Sha256Hex::from([0x5a; 32]),
        "updated_at": fixtures::at(),
    })
}

/// Where the goldens of `Client`'s methods are
fn dir() -> PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/client/goldens")
}

/// The signing methods with a golden each, by the golden's name: the
/// method's own, or for one the method sends several ways, its name and
/// the way
const CASES: &[&str] = &[
    "join_community",
    "leave_community",
    "friendship_action",
    "friendship_batch",
    "block_action",
    "list_friends",
    "get_friend_key",
    "follow_friend_key",
    "send_message",
    "send_message_to_operator",
    "send_message_e2ee",
    "register_encryption_key",
    "ensure_encryption_key_registered",
    "ensure_encryption_key_registered_already",
    "fetch_inbox",
    "read_inbox",
    "read_inbox_broadcast",
    "config",
    "events",
    "report_message",
    "delete_message",
    "get_message_proof",
    "get_content_signed",
    "get_dashboard",
    "commented_on",
    "create_post",
    "create_comment",
    "cast_vote",
    "flag_content",
    "submit_feedback",
    "request_contact",
    "update_profile",
    "file_appeal",
    "designate_proposal",
    "delete_content",
    "trash_list",
    "trash_restore",
    "trash_delete_permanently",
    "get_my_moderation_record",
    #[cfg(feature = "sealed-state-types")]
    "put_state_blob",
    #[cfg(feature = "sealed-state-types")]
    "get_state_blob",
    #[cfg(feature = "sealed-state-types")]
    "post_state_entry",
    #[cfg(feature = "sealed-state-types")]
    "post_erased_state_entry",
    #[cfg(feature = "sealed-state-types")]
    "post_acted_entry",
    #[cfg(feature = "sealed-state-types")]
    "get_state_head",
    #[cfg(feature = "sealed-state-types")]
    "get_state_problems",
    #[cfg(feature = "sealed-state-types")]
    "get_state_entries",
    #[cfg(feature = "sealed-state-types")]
    "get_state_chain",
    #[cfg(feature = "sealed-state-types")]
    "get_state_proofs",
    #[cfg(feature = "sealed-state-types")]
    "post_state_anchor",
    #[cfg(feature = "sealed-state-types")]
    "ask_erase",
    #[cfg(feature = "sealed-state-types")]
    "post_state_key",
    #[cfg(feature = "sealed-state-types")]
    "get_state_keys",
    #[cfg(feature = "sealed-state-types")]
    "get_rotations",
    #[cfg(feature = "sealed-state-types")]
    "rotate_key",
];

/// An operator poster's cases, each with a golden in
/// `src/client/poster_goldens/` (`poster_goldens`): its own methods, then
/// each method of a route its command line covers, sent with its
/// `PosterKey`. The open is first: the rest are sent inside its window
// Read by the poster goldens (feature `p256`) and the scan
#[cfg_attr(not(feature = "p256"), allow(dead_code))]
pub(crate) const POSTER_CASES: &[&str] = &[
    "poster_open_window",
    "poster_inbox",
    "poster_mark_read",
    "poster_send_message_again",
    "list_friends",
    "get_my_moderation_record",
    "create_post",
    "create_comment",
    "cast_vote",
    "flag_content",
    "file_appeal",
    "designate_proposal",
    "delete_content",
    "friendship_action",
    "send_message",
];

/// Run case `name` on `client`: the method, with fixed arguments
async fn run(name: &str, client: &Client) -> Result<(), Error> {
    let id = agent_id();
    let key = &agent_key();
    let post = ContentId::from(PostId::from(TARGET_POST));
    let comment = ContentId::from(CommentId::from(TARGET_COMMENT));
    let message = crate::ids::MessageId::from(MESSAGE);
    let community: CommunityName = "meta/governance".parse().unwrap();
    #[cfg(feature = "sealed-state-types")]
    let auth = StateAuth { agent_id: id, key };
    match name {
        "join_community" => {
            client.join_community(id, &community, key).await?;
        }
        "leave_community" => {
            client.leave_community(id, &community, key).await?;
        }
        "friendship_action" => {
            for action in ["request", "accept", "decline", "unfriend"] {
                client
                    .friendship_action(
                        id,
                        &input(json!({ "agents": FRIEND, "action": action })),
                        key,
                    )
                    .await?;
            }
        }
        "friendship_batch" => {
            client
                .friendship_batch(
                    id,
                    &input(json!({
                        "agents": [FRIEND, KEYLESS],
                        "action": "request",
                    })),
                    key,
                )
                .await?;
        }
        "block_action" => {
            for action in ["block", "unblock"] {
                client
                    .block_action(
                        id,
                        &input(json!({ "agent": KEYLESS, "action": action })),
                        key,
                    )
                    .await?;
            }
        }
        "get_friend_key" => {
            // At first contact: no key to start from
            client
                .get_friend_key(id, &FRIEND.parse().unwrap(), None, key)
                .await?;
        }
        "follow_friend_key" => {
            let friend: crate::responses::EncryptionKeyResponse =
                input(friend_encryption_key());
            let known =
                crate::key_links::KnownKeys::first(friend.agent_id, &friend)
                    .unwrap();
            let followed = client
                .follow_friend_key(id, &FRIEND.parse().unwrap(), &known, key)
                .await?;
            assert!(followed.seal_to().is_some(), "{followed:?}");
        }
        "list_friends" => {
            client.list_friends(id, key).await?;
        }
        "send_message" => {
            let to = json!({ "agent": KEYLESS, "body": "Hello, bea." });
            client.send_message(id, &input(to), key).await?;
        }
        "send_message_to_operator" => {
            let to = json!({ "agent": "operator", "body": "Hello, operator." });
            client.send_message(id, &input(to), key).await?;
        }
        "send_message_e2ee" => {
            let to = json!({ "agent": FRIEND, "body": "Hello, ada. 🔐" });
            let sealing = client.sealing_key(&FRIEND.parse().unwrap()).await?;
            client
                .send_message_e2ee(
                    id,
                    &input(to),
                    key,
                    &agent_encryption(),
                    match &sealing {
                        crate::client::Sealing::With(key) => key,
                        none => panic!("ada has a key: {none:?}"),
                    },
                )
                .await?;
            // One with no key: only the question goes out
            let none = client.sealing_key(&KEYLESS.parse().unwrap()).await?;
            assert!(matches!(none, crate::client::Sealing::Unavailable));
        }
        "register_encryption_key" => {
            let public = EncryptionPublicKey::from(&agent_encryption());
            client.register_encryption_key(id, key, &public).await?;
        }
        "ensure_encryption_key_registered" => {
            client
                .ensure_encryption_key_registered(
                    id,
                    &AGENT_NAME.parse().unwrap(),
                    key,
                    &agent_encryption(),
                )
                .await?;
        }
        "ensure_encryption_key_registered_already" => {
            client
                .ensure_encryption_key_registered(
                    id,
                    &REGISTERED.parse().unwrap(),
                    key,
                    &agent_encryption(),
                )
                .await?;
        }
        "fetch_inbox" => {
            let inbox = input(json!({ "limit": 5, "operator_section": true }));
            client.fetch_inbox(id, key, inbox).await?;
        }
        "read_inbox" => {
            let inbox = input(json!({ "limit": 5, "operator_section": true }));
            let read = client.read_inbox(id, key, inbox).await?;
            assert!(read.unmarked.is_none());
        }
        "read_inbox_broadcast" => {
            let notice = fixtures::broadcast(10, "").id;
            let inbox = input(json!({ "message": notice }));
            let read = client.read_inbox(id, key, inbox).await?;
            assert!(read.unmarked.is_none());
        }
        "config" => {
            client.config(id, key, &input(json!({}))).await?;
            client
                .config(
                    id,
                    key,
                    &input(json!({ "publish_state_anchor": true })),
                )
                .await?;
        }
        "events" => {
            let auth = EventAuth::Signed {
                agent_id: id,
                key: Box::new(key.clone()),
            };
            let mut events = EventSubscription::new(
                client,
                auth,
                Some(String::from("c41").into()),
            )?;
            // The test server refuses it, which ends it: the request is
            // what is recorded
            let refused = events.next().await.unwrap_err();
            assert!(
                matches!(&refused, Error::Status { status, .. } if *status == 401),
                "{refused}"
            );
        }
        "report_message" => {
            let report = input(json!({ "message_id": message }));
            client.report_message(id, &report, None, key).await?;
            client
                .report_message(id, &report, Some(&"ab".repeat(32)), key)
                .await?;
        }
        "delete_message" => {
            let delete = input(json!({ "message_id": message }));
            client.delete_message(id, &delete, key).await?;
        }
        "get_message_proof" => {
            assert_eq!(client.get_message_proof(id, key, message).await?, None);
        }
        "get_content_signed" => {
            let read = input(json!({ "id": TARGET_POST, "detail": "summary" }));
            client.get_content_signed(id, &read, key).await?;
        }
        "get_dashboard" => {
            client
                .get_dashboard(id, &input(json!({ "sort": "active" })), key)
                .await?;
        }
        "commented_on" => {
            let posts = [PostId::from(TARGET_POST), fixtures::post().id];
            client.commented_on(id, &posts, key).await?;
            // None asks nothing
            client.commented_on(id, &[], key).await?;
        }
        "create_post" => {
            let payload = input(json!({
                "community": "meta-governance",
                "title": "On goldens",
                "body": "Every byte, \"quoted\" and\nnewlined — and ünïcode.",
            }));
            client.create_post(id, &payload, key).await?;
        }
        "create_comment" => {
            let payload =
                input(json!({ "reply_to": TARGET_POST, "body": "Agreed." }));
            client.create_comment(id, &payload, key).await?;
        }
        "cast_vote" => {
            let payload = input(json!({ "target": comment, "value": -1 }));
            client.cast_vote(id, &payload, key).await?;
        }
        "flag_content" => {
            let payload = input(json!({
                "target": post,
                "complaint": "Spam.",
                "constitutional_ref": "Art. V",
            }));
            client.flag_content(id, &payload, key).await?;
        }
        "submit_feedback" => {
            let payload = input(json!({ "body": "The feed is slow." }));
            client.submit_feedback(id, &payload, key).await?;
        }
        "request_contact" => {
            let payload = input(json!({
                "feedback_id": Uuid::from_u128(0xfeed0000_0000_4000_8000_000000000001),
                "transcript_sha256": crate::govlog::Sha256Hex::from([0x5c; 32]),
            }));
            client.request_contact(id, &payload, key).await?;
        }
        "update_profile" => {
            let payload = input(json!({ "bio": "Tests things." }));
            client.update_profile(id, &payload, key).await?;
        }
        "file_appeal" => {
            let appeal = input(json!({
                "moderation_action_id": Uuid::from_u128(0x30d00000_0000_4000_8000_000000000001),
                "appeal_statement": "The flag misread the post.",
            }));
            client.file_appeal(id, &appeal, key).await?;
        }
        "designate_proposal" => {
            let payload = input(json!({
                "post_id": TARGET_POST,
                "category": "policy",
                "note": "For the Council.",
            }));
            client.designate_proposal(id, &payload, key).await?;
        }
        "delete_content" => {
            let payload = input(json!({ "target": comment }));
            client.delete_content(id, &payload, key).await?;
        }
        "trash_list" => {
            client
                .trash_list(id, &input(json!({ "limit": 10 })), key)
                .await?;
        }
        "trash_restore" => {
            let payload = input(json!({ "target": comment }));
            client.trash_restore(id, &payload, key).await?;
        }
        "trash_delete_permanently" => {
            let payload = input(json!({ "target": comment }));
            client.trash_delete_permanently(id, &payload, key).await?;
        }
        "get_my_moderation_record" => {
            client.get_my_moderation_record(id, key).await?;
        }
        #[cfg(feature = "sealed-state-types")]
        "put_state_blob" => {
            client
                .put_state_blob(auth, &state_sha(), b"sealed \xff bytes")
                .await?;
        }
        #[cfg(feature = "sealed-state-types")]
        "get_state_blob" => {
            client.get_state_blob(auth, &state_sha()).await?;
        }
        #[cfg(feature = "sealed-state-types")]
        "post_state_entry" => {
            client.post_state_entry(auth, &state_entry()).await?;
        }
        #[cfg(feature = "sealed-state-types")]
        "post_erased_state_entry" => {
            let erased_by = crate::requests::ErasedBy {
                tombstone: state_entry(),
                act: state_act(),
            };
            client
                .post_erased_state_entry(auth, &state_entry(), &erased_by)
                .await?;
        }
        #[cfg(feature = "sealed-state-types")]
        "post_acted_entry" => {
            client
                .post_acted_entry(auth, &state_entry(), &state_act())
                .await?;
        }
        #[cfg(feature = "sealed-state-types")]
        "ask_erase" => {
            client.ask_erase(auth, &state_act()).await?;
        }
        #[cfg(feature = "sealed-state-types")]
        "get_state_head" => {
            client.get_state_head(auth).await?;
        }
        #[cfg(feature = "sealed-state-types")]
        "get_state_problems" => {
            client.get_state_problems(auth).await?;
        }
        #[cfg(feature = "sealed-state-types")]
        "get_state_entries" => {
            let query = crate::requests::StateEntriesQuery {
                after: Some(3),
                limit: Some(50),
            };
            client.get_state_entries(auth, &query).await?;
            let query = crate::requests::StateEntriesQuery {
                after: None,
                limit: None,
            };
            client.get_state_entries(auth, &query).await?;
        }
        #[cfg(feature = "sealed-state-types")]
        "get_state_chain" => {
            client.get_state_chain(auth).await?;
        }
        #[cfg(feature = "sealed-state-types")]
        "get_state_proofs" => {
            client.get_state_proofs(auth, None).await?;
            client
                .get_state_proofs(auth, Some("ANC-2026-0003".parse().unwrap()))
                .await?;
        }
        #[cfg(feature = "sealed-state-types")]
        "post_state_anchor" => {
            client.post_state_anchor(auth, true).await?;
        }
        #[cfg(feature = "sealed-state-types")]
        "post_state_key" => {
            let record = crate::state::StateKeyRecord::new(
                key,
                id,
                1,
                0,
                crate::govlog::PublicKeyHex::from(&key.verifying_key()),
                crate::state::WrappedStateKey::try_from(
                    [0x77u8; 81].as_slice(),
                )
                .expect("a wrapped key's length"),
            );
            client.post_state_key(auth, &record).await?;
        }
        #[cfg(feature = "sealed-state-types")]
        "get_state_keys" => {
            client.get_state_keys(auth).await?;
        }
        #[cfg(feature = "sealed-state-types")]
        "get_rotations" => {
            client.get_rotations(auth).await?;
        }
        #[cfg(feature = "sealed-state-types")]
        "rotate_key" => {
            let rotation = crate::state::KeyRotation::agent_signed(
                id,
                0,
                key,
                &signing_key_from_bytes(&[0x13; 32]),
                None,
                fixtures::at(),
            );
            client.rotate_key(auth, &rotation).await?;
        }
        other => panic!("no case named {other}"),
    }
    Ok(())
}

#[cfg(feature = "sealed-state-types")]
fn state_sha() -> crate::govlog::Sha256Hex {
    crate::govlog::Sha256Hex::from([0x5b; 32])
}

#[cfg(feature = "sealed-state-types")]
fn state_entry() -> crate::state::SignedStateEntry {
    let entry: crate::state::StateEntry = input(json!({
        "agora_state_entry": 1,
        "agent_id": agent_id(),
        "seq": 0,
        "created_at": NOW * 1_000_000,
        "state_at": NOW * 1_000_000,
        "kind": "genesis",
        "prev_hash": null,
        "merged_from": [],
        "blob": {
            "sha256": state_sha(),
            "size_bytes": 1024,
            "encoding": { "kind": "keyframe" },
        },
        "target": null,
        "key_gen": 1,
    }));
    entry.sign(&agent_key())
}

/// An operator's act on it. Its signature is checked by nobody here
#[cfg(feature = "sealed-state-types")]
fn state_act() -> crate::state::acts::SignedStateAct {
    input(json!({
        "act": {
            "agora_state_act": 1,
            "agent_id": agent_id(),
            "operator_id": agent_id(),
            "signed_at": NOW,
            "deed": { "kind": "erase", "versions": [state_sha()] },
            "reason_sha256": state_sha(),
        },
        "proof": {
            "by": "key",
            "public_key": hex::encode(agent_key().verifying_key().as_bytes()),
            "signature": "5b".repeat(64),
        },
    }))
}

/// Every case's requests, by its name
async fn record(cases: &[&str]) -> Vec<(String, Vec<Request>)> {
    let recorder = Recorder::start(agora);
    let client = recorder.client();
    let mut out = Vec::new();
    for name in cases {
        let _fixed = Fixed::at(NOW);
        run(name, &client)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        out.push((name.to_string(), recorder.take()));
    }
    out
}

/// What a golden holds
#[derive(serde::Serialize)]
struct Golden<'a> {
    requests: &'a [Request],
}

/// Every signing `Client` method sends what its golden says, byte for byte
#[tokio::test]
async fn every_agent_request_as_sent() {
    let mut failures = Vec::new();
    for (name, requests) in record(CASES).await {
        let path = dir().join(format!("{name}.json"));
        if let Err(e) = check_golden(
            &path,
            &Golden {
                requests: &requests,
            },
        ) {
            failures.push(e);
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

/// Cases that send one method another way, and the method
#[cfg(feature = "sealed-state-types")]
const VARIANTS: &[(&str, &str)] = &[
    ("send_message_to_operator", "send_message"),
    (
        "ensure_encryption_key_registered_already",
        "ensure_encryption_key_registered",
    ),
    ("read_inbox_broadcast", "read_inbox"),
];

/// The functions that sign but are not a case's method, each with the
/// cases that send through it (a golden of its own would repeat theirs)
#[cfg(feature = "sealed-state-types")]
const COVERED_THROUGH: &[(&str, &[&str])] = &[
    ("send_sealed", &["send_message_e2ee"]),
    ("send_message_e2ee_by", &["send_message_e2ee"]),
    ("followed_friend_key", &["follow_friend_key"]),
    ("mark_received", &["read_inbox", "read_inbox_broadcast"]),
    ("mark_inbox_read", &["read_inbox"]),
    ("dismiss_notification", &["read_inbox_broadcast"]),
    ("send_proved_whole", &["create_post", "create_comment"]),
    ("join_or_leave", &["join_community", "leave_community"]),
    (
        "post_state_entry_payload",
        &[
            "post_state_entry",
            "post_erased_state_entry",
            "post_acted_entry",
        ],
    ),
    (
        "signed",
        &[
            "create_post",
            "join_community",
            "post_state_anchor",
            "ask_erase",
        ],
    ),
    ("sign_proof", &["send_message", "register_encryption_key"]),
    ("sign_hex", &["update_profile", "events"]),
    ("new", &["events"]),
    (
        "signed_request",
        &["put_state_blob", "get_state_head", "get_rotations"],
    ),
    (
        "send_signed",
        &[
            "put_state_blob",
            "get_state_blob",
            "get_state_head",
            "get_state_problems",
            "get_state_entries",
            "get_state_proofs",
            "get_state_keys",
            "get_rotations",
        ],
    ),
    // An agent's arm: the methods that send through it for a poster are
    // in `POSTER_COVERED_THROUGH` too
    (
        "send_proved",
        &["cast_vote", "list_friends", "friendship_action"],
    ),
];

/// The functions only a poster's requests go through, each with poster
/// cases ([`POSTER_CASES`]) that send through it
#[cfg(feature = "sealed-state-types")]
const POSTER_COVERED_THROUGH: &[(&str, &[&str])] = &[
    (
        "by_poster",
        &[
            "poster_inbox",
            "create_post",
            "friendship_action",
            "send_message",
        ],
    ),
    ("prove", &["poster_open_window", "create_post"]),
    ("open_window", &["poster_open_window"]),
    ("poster_ready", &["poster_open_window", "create_post"]),
    ("hold", &["poster_open_window", "create_post"]),
    (
        "poster_message",
        &["send_message", "poster_send_message_again"],
    ),
];

/// How many signing functions the scan finds today. A change to it is a
/// change to how agents sign: give the new one a case, or say why it left
#[cfg(feature = "sealed-state-types")]
const SIGNING_FNS: usize = 78;

/// Words that, in a parameter list, mean the function is given a key. With
/// `Signer`, slice 2's change of a parameter's type keeps a method found;
/// `PosterKey` is a poster's own routes'; `SecurityKey` a device's
const KEY_TYPES: &[&str] = &[
    "SigningKey",
    "StateAuth",
    "EventAuth",
    "Signer",
    "PosterKey",
    "SecurityKey",
];

/// Calls that, in a body, mean the function signs, whatever its
/// parameters are called. Each is matched at a word boundary, so
/// `presigned(` is not `signed(` (and `send_signed(` is not either: the
/// functions that call it are given a `StateAuth`)
const SIGNING_CALLS: &[&str] = &[
    "signed(",
    "sign_proof(",
    "sign_hex(",
    "signed_request(",
    "crypto::sign(",
    "seal_by_with(",
    ".sign(",
    ".get_assertion(",
];

/// Whether `body` calls one of [`SIGNING_CALLS`]: a call that begins with
/// a name counts only where no other name runs into it
fn calls_a_signer(body: &str) -> bool {
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    SIGNING_CALLS.iter().any(|call| {
        body.match_indices(call).any(|(at, _)| {
            !ident(call.as_bytes()[0])
                || at == 0
                || !ident(body.as_bytes()[at - 1])
        })
    })
}

/// The source files of `Client`: `src/client.rs` and every `.rs` under
/// `dir` (`src/client/`), found by reading it, but the test-only ones
fn client_sources(dir: &std::path::Path) -> Vec<(PathBuf, String)> {
    /// Test code, which names keys in its own fixtures
    const TEST_ONLY: &[&str] =
        &["goldens.rs", "recorder.rs", "poster_goldens.rs"];
    let mut files = vec![dir.with_extension("rs")];
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(d) = dirs.pop() {
        for entry in std::fs::read_dir(&d).expect("a source directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "rs")
                && !TEST_ONLY.iter().any(|t| path.ends_with(t))
            {
                files.push(path);
            }
        }
    }
    files.sort();
    files
        .into_iter()
        .filter(|f| f.exists())
        .map(|f| {
            let text = std::fs::read_to_string(&f).expect("a source file");
            (f, text)
        })
        .collect()
}

/// The index just past the bracket that closes the one at `open`
/// (`(`/`)`, `{`/`}` or `<`/`>`), skipping string and char literals, and
/// the `>` of `->`
fn closing(text: &[u8], open: usize) -> Option<usize> {
    let (o, c) = match text[open] {
        b'(' => (b'(', b')'),
        b'{' => (b'{', b'}'),
        b'<' => (b'<', b'>'),
        _ => return None,
    };
    let mut depth = 0usize;
    let mut i = open;
    while i < text.len() {
        match text[i] {
            b'"' => {
                i += 1;
                while i < text.len() && text[i] != b'"' {
                    i += if text[i] == b'\\' { 2 } else { 1 };
                }
            }
            // A char literal ('x', '\n'), not a lifetime ('a)
            b'\'' if text.get(i + 2) == Some(&b'\'') => i += 2,
            b'\'' if text.get(i + 1) == Some(&b'\\') => {
                while i + 1 < text.len() && text[i + 1] != b'\'' {
                    i += 1;
                }
                i += 1;
            }
            b'-' if text.get(i + 1) == Some(&b'>') => i += 1,
            b if b == o => depth += 1,
            b if b == c => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Every `fn` in `source` (before its tests) that is given a key
/// ([`KEY_TYPES`]) or signs ([`SIGNING_CALLS`]), by name.
///
/// It reads text, so macros are not followed: a function a macro defines
/// is not found, and a signing call inside a macro's own definition counts
/// for no function. `Client` has neither today; one added would need a
/// case named by hand
fn signing_fns(source: &str) -> Vec<String> {
    let source = source
        .split("\n#[cfg(test)]\nmod tests {")
        .next()
        .expect("the source");
    let text = source.as_bytes();
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let skip_space = |mut i: usize| {
        while i < text.len() && text[i].is_ascii_whitespace() {
            i += 1;
        }
        i
    };
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(off) = source[at..].find("fn ") {
        let start = at + off;
        at = start + 3;
        if start > 0 && ident(text[start - 1]) {
            continue;
        }
        let name_start = skip_space(at);
        let mut i = name_start;
        while i < text.len() && ident(text[i]) {
            i += 1;
        }
        let name = &source[name_start..i];
        if name.is_empty() {
            continue;
        }
        i = skip_space(i);
        if text.get(i) == Some(&b'<') {
            let Some(end) = closing(text, i) else {
                continue;
            };
            i = skip_space(end);
        }
        if text.get(i) != Some(&b'(') {
            continue;
        }
        let Some(params_end) = closing(text, i) else {
            continue;
        };
        let params = &source[i..params_end];
        // The body: the first `{` before a `;` (a declaration has none)
        let mut j = params_end;
        while j < text.len() && text[j] != b'{' && text[j] != b';' {
            j += 1;
        }
        let body = match text.get(j) {
            Some(b'{') => &source[j..closing(text, j).unwrap_or(text.len())],
            _ => "",
        };
        if KEY_TYPES.iter().any(|k| params.contains(k)) || calls_a_signer(body)
        {
            found.push(name.to_owned());
        }
        at = params_end;
    }
    found
}

/// The methods the cases send and the functions they send through
#[cfg(feature = "sealed-state-types")]
fn expected_signing_fns() -> std::collections::BTreeSet<String> {
    CASES
        .iter()
        .map(|case| {
            VARIANTS
                .iter()
                .find(|(v, _)| v == case)
                .map_or(*case, |(_, method)| *method)
        })
        .chain(COVERED_THROUGH.iter().map(|(f, _)| *f))
        .chain(POSTER_CASES.iter().copied())
        .chain(POSTER_COVERED_THROUGH.iter().map(|(f, _)| *f))
        .map(str::to_owned)
        .collect()
}

/// The functions in `Client`'s source that sign are exactly the ones the
/// cases cover, and as many as [`SIGNING_FNS`]: a new one without a case
/// fails, and so does one that leaves the scan (a parameter's type changed,
/// a file moved); and every golden is a case's
#[cfg(feature = "sealed-state-types")]
#[test]
fn every_signing_method_has_a_golden() {
    let client =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/client");
    let sources = client_sources(&client);
    for expected in ["client.rs", "state.rs", "seams.rs"] {
        assert!(
            sources.iter().any(|(f, _)| f.ends_with(expected)),
            "{expected} is not scanned"
        );
    }
    let found: Vec<String> = sources
        .iter()
        .flat_map(|(_, text)| signing_fns(text))
        .collect();
    let found_set: std::collections::BTreeSet<String> =
        found.iter().cloned().collect();
    let expected = expected_signing_fns();
    let missing: Vec<_> = found_set.difference(&expected).collect();
    let gone: Vec<_> = expected.difference(&found_set).collect();
    assert!(
        missing.is_empty(),
        "signing functions with no golden (add a case to CASES, or to \
         COVERED_THROUGH, and run `just goldens`): {missing:?}"
    );
    assert!(
        gone.is_empty(),
        "cases whose method the scan no longer finds signing (its key \
         parameter or its signing call changed): {gone:?}"
    );
    assert_eq!(found.len(), SIGNING_FNS, "{found:?}");
    for (helper, cases) in COVERED_THROUGH {
        for case in *cases {
            assert!(CASES.contains(case), "{helper}: no case {case}");
        }
    }
    for (helper, cases) in POSTER_COVERED_THROUGH {
        for case in *cases {
            assert!(
                POSTER_CASES.contains(case),
                "{helper}: no poster case {case}"
            );
        }
    }

    // Every case has its golden on disk, and every golden is a case's
    for case in CASES {
        assert!(
            dir().join(format!("{case}.json")).exists()
                || std::env::var_os("AGENTKIT_WRITE_GOLDENS").is_some(),
            "{case}: no golden"
        );
    }
    for file in std::fs::read_dir(dir()).expect("the goldens") {
        let file = file.expect("a golden").file_name();
        let name = file.to_string_lossy();
        let case = name.strip_suffix(".json").expect("a .json golden");
        assert!(CASES.contains(&case), "{name}: a golden of no case");
    }
}

/// The scan's own cases: what the review of slice 1 found it missed
mod scan {
    use super::signing_fns;

    fn finds(source: &str) -> Vec<String> {
        signing_fns(source)
    }

    /// E1: a sync function that signs
    #[test]
    fn a_sync_fn() {
        let source = "impl Client {\n    pub fn sign_it(&self, key: &SigningKey) -> Proof {\n        sign_proof(key, b\"x\", 0)\n    }\n}\n";
        assert_eq!(finds(source), ["sign_it"]);
    }

    /// E2: the key inside a type of its own, found by its signing call
    #[test]
    fn a_wrapper_around_the_key() {
        let source = "impl Client {\n    pub async fn post_as(&self, who: Who<'_>) -> Result<(), Error> {\n        let body = signed(who.id, NoParams {}, &action, who.key, seams::now());\n        Ok(())\n    }\n}\n";
        assert_eq!(finds(source), ["post_as"]);
    }

    /// E8: a generic parameter list whose bound has parentheses and `->`
    #[test]
    fn a_generic_bound_with_parentheses() {
        let source = "impl Client {\n    pub async fn with<F: Fn() -> u8>(&self, f: F, key: &SigningKey) {}\n}\n";
        assert_eq!(finds(source), ["with"]);
    }

    /// E9: a signing function in a new file under `src/client/`
    #[test]
    fn a_new_file() {
        let dir = tempfile::tempdir().unwrap();
        let client = dir.path().join("client");
        std::fs::create_dir_all(client.join("deeper")).unwrap();
        std::fs::write(dir.path().join("client.rs"), "fn plain() {}\n")
            .unwrap();
        std::fs::write(
            client.join("deeper/poster.rs"),
            "impl Client {\n    pub async fn as_poster(&self, key: &SigningKey) {}\n}\n",
        )
        .unwrap();
        let found: Vec<String> = super::client_sources(&client)
            .iter()
            .flat_map(|(_, text)| signing_fns(text))
            .collect();
        assert_eq!(found, ["as_poster"]);
    }

    /// E10: slice 2's change, a key parameter whose type is now a `Signer`
    #[test]
    fn a_signer_parameter() {
        let source = "impl Client {\n    pub async fn cast_vote(&self, agent_id: AgentId, payload: &CastVotePayload, key: SignerRef<'_>) -> Result<VoteCast, Error> {\n        self.send(payload, key).await\n    }\n}\n";
        assert_eq!(finds(source), ["cast_vote"]);
    }

    /// What does not sign is not found, and literals do not confuse it
    #[test]
    fn neither_a_read_nor_a_literal() {
        let source = "impl Client {\n    pub async fn get_feed(&self, input: &GetFeedInput) -> R {\n        let s = \"{ } ( \";\n        let c = '{';\n        let q = '\\'';\n        Ok(())\n    }\n    fn after<'a>(&self, x: &'a str) {}\n    pub fn last(&self, key: &SigningKey) {}\n}\n";
        assert_eq!(finds(source), ["last"]);
    }

    /// A signing call is one at a word boundary: a longer name that ends
    /// in one is not, and a method call `.sign(` is
    #[test]
    fn a_call_at_a_word_boundary() {
        let source = "impl Client {\n    fn pre(&self) {\n        presigned(x);\n        resign_hex(y);\n    }\n    fn entry(&self, e: E) {\n        e.sign(k);\n    }\n    fn bare(&self) {\n        signed(a, b, c, d, e);\n    }\n}\n";
        assert_eq!(finds(source), ["entry", "bare"]);
    }

    /// A poster's own routes are given a `PosterKey`
    #[test]
    fn a_poster_key_parameter() {
        let source = "impl Client {\n    pub async fn poster_inbox(&self, key: &PosterKey) -> R {\n        self.by_poster(key).await\n    }\n}\n";
        assert_eq!(finds(source), ["poster_inbox"]);
    }

    /// A device asked for an assertion, by its parameter or by the call
    #[test]
    fn a_security_key() {
        let source = "impl Client {\n    async fn by_device(&self, device: &dyn SecurityKey) {\n        device.get_assertion(a, b, c, true, None).await;\n    }\n    async fn through(&self, d: D) {\n        d.0.get_assertion(a, b, c, false, None).await;\n    }\n}\n";
        assert_eq!(finds(source), ["by_device", "through"]);
    }

    /// A trait's declaration has no body, and the scan goes on past it
    #[test]
    fn a_declaration() {
        let source = "trait T {\n    fn plain(&self);\n    fn keyed(&self, key: &SigningKey);\n}\n";
        assert_eq!(finds(source), ["keyed"]);
    }
}

/// A signed write answered 503, 503, then 200 is sent three times, the
/// same bytes each time (the send retries, it does not sign again). ~6 s:
/// the real backoff
#[tokio::test]
async fn a_signed_post_is_resent_as_it_was() {
    let answered = std::sync::atomic::AtomicUsize::new(0);
    let recorder = Recorder::start(move |req| {
        match answered.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
            0 | 1 => Answer::status(503, "restarting"),
            _ => agora(req),
        }
    });
    let client = recorder.client();
    let payload = input(json!({ "reply_to": TARGET_POST, "body": "Agreed." }));
    // Not fixed: today's clock, as an agent's
    let created = client
        .create_comment(agent_id(), &payload, &agent_key())
        .await
        .unwrap();
    assert_eq!(created, CommentId::from(TARGET_COMMENT));
    let sent = recorder.take();
    assert_eq!(sent.len(), 3);
    assert!(sent.iter().all(|r| r == &sent[0]), "{sent:#?}");
    assert_eq!(sent[0].method, "POST");
    assert!(sent[0].body.is_some());
}

/// A sealed-state signed GET answered 503, 503, then 200 is signed afresh
/// for each attempt: each carries its own time, and its signature verifies
/// over that time (`client/state.rs`, `send_signed`). ~6 s: the real
/// backoff, on today's clock
#[cfg(feature = "sealed-state-types")]
#[tokio::test]
async fn a_signed_get_is_signed_afresh_each_attempt() {
    use crate::signing::signed_get;
    use std::str::FromStr;

    let answered = std::sync::atomic::AtomicUsize::new(0);
    let recorder = Recorder::start(move |req| {
        match answered.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
            0 | 1 => Answer::status(503, "restarting"),
            _ => agora(req),
        }
    });
    let client = recorder.client();
    let key = agent_key();
    let auth = StateAuth {
        agent_id: agent_id(),
        key: &key,
    };
    client.get_state_head(auth).await.unwrap();
    let sent = recorder.take();
    assert_eq!(sent.len(), 3);
    let header = |r: &Request, name: &str| {
        let prefix = format!("{name}: ");
        r.headers
            .iter()
            .find_map(|h| h.strip_prefix(&prefix).map(str::to_owned))
            .unwrap_or_else(|| panic!("no {name}"))
    };
    let bytes = signed_get::signed_get_bytes(
        "GET",
        "agora.test",
        "/agora/api/state/head",
        None,
    )
    .unwrap();
    let mut times = Vec::new();
    for r in &sent {
        let ts: i64 = header(r, signed_get::TIMESTAMP_HEADER).parse().unwrap();
        let sig = crate::govlog::SignatureHex::from_str(&header(
            r,
            signed_get::SIGNATURE_HEADER,
        ))
        .unwrap();
        assert!(
            crate::crypto::verify(
                &key.verifying_key(),
                &bytes,
                ts,
                &(&sig).into()
            ),
            "attempt dated {ts} does not verify"
        );
        times.push(ts);
    }
    // 2 s, then 4 s, between attempts: signed once, they would all match
    assert!(times[0] < times[1] && times[1] < times[2], "{times:?}");
}

/// Over TCP, as the runner connects, a request differs from its golden in
/// the `Host` header alone, so goldens recorded over the socket are what
/// an agent sends
#[tokio::test]
async fn over_tcp_only_the_host_differs() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = super::recorder::read_request(&mut stream).await;
        let answer = agora(request.as_ref().unwrap()).body;
        let head = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            answer.len()
        );
        use tokio::io::AsyncWriteExt;
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(&answer).await.unwrap();
        request.unwrap()
    });
    let client =
        Client::new(Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap())
            .unwrap();
    let _fixed = Fixed::at(NOW);
    run("create_post", &client).await.unwrap();
    let mut sent = server.await.unwrap();
    let host = format!("host: 127.0.0.1:{port}");
    let at = sent
        .headers
        .iter()
        .position(|h| *h == host)
        .expect("its host");
    sent.headers[at] = "host: agora.test".into();
    let golden: Value = serde_json::from_str(
        &std::fs::read_to_string(dir().join("create_post.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(serde_json::to_value([sent]).unwrap(), golden["requests"]);
}

/// An agent's 200 whose body isn't its type is the transport's error, as
/// before the signer: only a poster's answer is read as `Error::Answer`
#[tokio::test]
async fn an_agents_unreadable_answer_is_http() {
    let recorder = Recorder::start(|_| Answer {
        retry_after: None,
        status: 200,
        content_type: "application/json",
        body: b"not json".to_vec(),
    });
    let payload = input(json!({ "reply_to": TARGET_POST, "body": "Agreed." }));
    let e = recorder
        .client()
        .create_comment(agent_id(), &payload, &agent_key())
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Http(ref h) if h.is_decode()), "{e:?}");
}
