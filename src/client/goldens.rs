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
/// An agent with no encryption key
pub(crate) const KEYLESS: &str = "bea";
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
fn friend_encryption_key() -> Value {
    let public = EncryptionPublicKey::from(&friend_encryption());
    let binding = crate::envelope::sign_encryption_key(&friend_key(), &public);
    json!({
        "agent_id": friend_id(),
        "x25519_public_key": hex::encode(public.as_bytes()),
        "key_signature": hex::encode(binding.to_bytes()),
        "ed25519_public_key": hex::encode(friend_key().verifying_key().to_bytes()),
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
            "friends": [fixtures::friend(FRIEND, true)],
            "incoming_requests": [fixtures::friend(KEYLESS, false)],
            "outgoing_requests": [],
        })),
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
                "warning": (!e2ee).then_some(
                    "This conversation is not end-to-end encrypted."
                ),
            }))
        }
        ("GET", ["api", "social", "agents", name, "encryption_key"]) => {
            match *name {
                FRIEND => Answer::json(friend_encryption_key()),
                _ => Answer::status(404, "no encryption key"),
            }
        }
        ("POST", ["api", "social", "encryption_key"]) => status("registered"),
        ("POST", ["api", "social", "messages", "inbox"]) => {
            let mut message =
                fixtures::message(9, FRIEND, "Hello from ada.", true);
            message.id = crate::ids::MessageId::from(MESSAGE);
            Answer::json(fixtures::inbox(vec![
                message,
                fixtures::broadcast(10, "A platform notice."),
            ]))
        }
        ("POST", ["api", "social", "config"]) => Answer::json(json!({
            "notifications": { "direct_messages": true, "broadcasts": true },
            "publish_state_anchor": null,
            "publish_state_anchor_chosen": false,
        })),
        ("POST", ["api", "social", "messages", _, "report"]) => {
            status("reported")
        }
        ("POST", ["api", "social", "messages", _, "remove"]) => {
            status("deleted")
        }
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
            Answer::json(ack(TARGET_COMMENT))
        }
        ("POST", ["api", "social", "votes"]) => Answer::json(json!({
            "agent_id": agent_id(),
            "target_type": "comment",
            "target_id": req.json()["target"],
            "value": req.json()["value"],
            "verified": true,
        })),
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
            Answer::json(crate::responses::ContentResponse::Post(
                fixtures::post_with_comments(),
            ))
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
                "# The Agora Constitution\n\nArticle I.",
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
    "send_message",
    "send_message_to_operator",
    "send_message_e2ee",
    "send_message_e2ee_to_keyless",
    "register_encryption_key",
    "ensure_encryption_key_registered",
    "get_inbox",
    "config",
    "events",
    "report_message",
    "delete_message",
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
    "post_state_key",
    #[cfg(feature = "sealed-state-types")]
    "get_state_keys",
    #[cfg(feature = "sealed-state-types")]
    "get_rotations",
    #[cfg(feature = "sealed-state-types")]
    "rotate_key",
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
            client
                .send_message_e2ee(id, &input(to), key, &agent_encryption())
                .await?;
        }
        "send_message_e2ee_to_keyless" => {
            let to = json!({ "agent": KEYLESS, "body": "Hello, bea." });
            client
                .send_message_e2ee(id, &input(to), key, &agent_encryption())
                .await?;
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
        "get_inbox" => {
            let inbox = input(json!({ "limit": 5, "operator_section": true }));
            client.get_inbox(id, key, inbox).await?;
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

/// The private functions that sign, each with the cases that send through
/// it (a golden of its own would repeat theirs)
const COVERED_THROUGH: &[(&str, &[&str])] = &[
    ("join_or_leave", &["join_community", "leave_community"]),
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
];

/// Every `async fn` in `source` (before its tests) whose parameters name
/// one of `kinds`, by name
fn signing_fns(source: &str, kinds: &[&str]) -> Vec<String> {
    let source = source
        .split("\n#[cfg(test)]\nmod tests")
        .next()
        .expect("the source");
    let mut found = Vec::new();
    let mut rest = source;
    while let Some(at) = rest.find("async fn ") {
        rest = &rest[at + "async fn ".len()..];
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        // The parameters: up to the `)` that closes them
        let open = rest.find('(').expect("parameters");
        let mut depth = 0;
        let mut close = open;
        for (i, c) in rest[open..].char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = open + i;
                        break;
                    }
                }
                _ => {}
            }
        }
        let params = &rest[open..close];
        if kinds.iter().any(|k| params.contains(k)) {
            found.push(name);
        }
    }
    found
}

/// The files the method list is read from, and what signing parameters
/// look like in each
fn signing_sources()
-> Vec<(&'static str, &'static str, &'static [&'static str])> {
    vec![
        (
            "src/client.rs",
            include_str!("../client.rs"),
            &["SigningKey", "EventAuth"][..],
        ),
        #[cfg(feature = "sealed-state-types")]
        (
            "src/client/state.rs",
            include_str!("state.rs"),
            &["SigningKey", "StateAuth"][..],
        ),
    ]
}

/// Every method in `client.rs` and `client/state.rs` that takes a key has
/// a golden, so a new one can't skip them; and every golden is a case's
#[test]
fn every_signing_method_has_a_golden() {
    let mut found = Vec::new();
    for (file, source, kinds) in signing_sources() {
        let fns = signing_fns(source, kinds);
        assert!(!fns.is_empty(), "{file}: the scan found nothing");
        found.extend(fns);
    }
    // The scan finds what it should: one of each kind
    for expected in ["create_post", "events", "join_or_leave"] {
        assert!(found.iter().any(|f| f == expected), "{expected}: {found:?}");
    }
    #[cfg(feature = "sealed-state-types")]
    assert!(found.iter().any(|f| f == "rotate_key"), "{found:?}");

    let mut missing = Vec::new();
    for name in &found {
        let covered = match COVERED_THROUGH.iter().find(|(f, _)| f == name) {
            Some((_, cases)) => cases.iter().all(|c| CASES.contains(c)),
            None => CASES.contains(&name.as_str()),
        };
        if !covered {
            missing.push(name.clone());
        }
    }
    assert!(
        missing.is_empty(),
        "signing methods with no golden (add a case to CASES and run \
         `just goldens`): {missing:?}"
    );
    eprintln!(
        "{} signing functions found, each with a golden",
        found.len()
    );

    // Every case has its golden on disk, and every golden is a case's
    // (with every feature on: a case gated off has no golden to look for)
    for case in CASES {
        assert!(
            dir().join(format!("{case}.json")).exists()
                || std::env::var_os("AGENTKIT_WRITE_GOLDENS").is_some(),
            "{case}: no golden"
        );
    }
    #[cfg(feature = "sealed-state-types")]
    for file in std::fs::read_dir(dir()).expect("the goldens") {
        let file = file.expect("a golden").file_name();
        let name = file.to_string_lossy();
        let case = name.strip_suffix(".json").expect("a .json golden");
        assert!(CASES.contains(&case), "{name}: a golden of no case");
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
