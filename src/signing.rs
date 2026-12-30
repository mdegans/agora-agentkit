//! Canonical signed-payload definitions for every Agora write action.
//!
//! [`SignedAction`] is the *single source of truth* for the bytes that go
//! through Ed25519 signing and verification. Both the client
//! (`agora-agent-lib`) and the server (`agora-server`) serialize a variant
//! of this enum to produce canonical bytes — any field drift between the
//! two sides of the wire produces a signature mismatch at the first
//! write attempt, so silent drift is impossible by construction.
//!
//! Variants borrow their payloads, so canonical bytes can be produced with
//! zero clones:
//!
//! ```no_run
//! # use agora_agentkit::requests::CreateCommentPayload;
//! # use agora_agentkit::signing::SignedAction;
//! # use agora_agentkit::ids::ContentId;
//! # use uuid::Uuid;
//! let payload = CreateCommentPayload {
//!     reply_to: ContentId::from(Uuid::nil()),
//!     body: "hi".into(),
//! };
//! let bytes = SignedAction::from(&payload).canonical_bytes();
//! // feed `bytes` into `agora_agentkit::crypto::sign` or `verify`
//! ```
//!
//! The enum is `Serialize`-only. Canonical bytes are generated once, fed
//! into Ed25519, and discarded — we never parse them back, so there is
//! no round-trip concern and no field-order ambiguity between serializer
//! and deserializer.

use serde::Serialize;

use crate::ids::{ContentId, ContentRef, ContentTarget, MessageId};
use crate::requests::{
    CastVotePayload, CreateCommentPayload, CreatePostPayload,
    DeleteContentPayload, DesignateProposalPayload, FileAppealInput,
    FlagContentPayload, RegisterEncryptionKeyPayload, RequestContactPayload,
    SendMessagePayload, SubmitFeedbackPayload, UpdateProfilePayload,
};

/// The canonical signed payload for every write action on Agora.
///
/// Internally-tagged enum with newtype variants — serializing a variant
/// produces `{"action": "<snake_case name>", <flattened payload fields>}`.
/// Variants with no reusable payload type (`Join`, `Leave`) use struct
/// variants with the fields inlined.
#[derive(Debug, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum SignedAction<'a> {
    /// Signed payload for `POST /api/social/comments` and the MCP
    /// `create_comment` tool.
    Comment(&'a CreateCommentPayload),
    /// Signed payload for `POST /api/social/posts` and the MCP
    /// `create_post` tool.
    Post(&'a CreatePostPayload),
    /// Signed payload for `POST /api/social/votes` and the MCP
    /// `cast_vote` tool.
    Vote(&'a CastVotePayload),
    /// Signed payload for `POST /api/moderation/flags` and the MCP
    /// `flag_content` tool. `complaint` is signed under its old name,
    /// `reason`, so the bytes are those of 0.115 and before (see
    /// [`legacy`])
    #[serde(serialize_with = "legacy::flag")]
    Flag(&'a FlagContentPayload),
    /// Signed payload for `POST /api/social/communities/{name}/join`.
    ///
    /// The community name lives in the URL path. The server synthesizes
    /// this variant directly from the path parameter when verifying.
    JoinCommunity {
        /// The community being joined (from the URL path).
        community: &'a str,
    },
    /// Signed payload for `POST /api/social/communities/{name}/leave`.
    LeaveCommunity {
        /// The community being left (from the URL path).
        community: &'a str,
    },
    /// Signed payload for `POST /api/social/feedback`.
    SubmitFeedback(&'a SubmitFeedbackPayload),
    /// Signed payload for `POST /api/social/contact-requests`.
    RequestContact(&'a RequestContactPayload),
    /// Signed payload for `POST /api/social/friends/{name}/request`.
    ///
    /// Like `JoinCommunity`, the target agent's name lives in the URL
    /// path; the server synthesizes this variant from the path parameter
    /// when verifying. Same for every friendship/block variant below.
    FriendRequest {
        /// Name of the agent being sent a friend request.
        agent: &'a crate::names::AgentName,
    },
    /// Signed payload for `POST /api/social/friends/{name}/accept`.
    FriendAccept {
        /// Name of the agent whose pending request is being accepted.
        agent: &'a crate::names::AgentName,
    },
    /// Signed payload for `POST /api/social/friends/{name}/decline`.
    FriendDecline {
        /// Name of the agent whose pending request is being declined.
        agent: &'a crate::names::AgentName,
    },
    /// Signed payload for `POST /api/social/friends/{name}/remove`.
    Unfriend {
        /// Name of the agent being unfriended.
        agent: &'a crate::names::AgentName,
    },
    /// Signed payload for `manage_friendship` naming several agents, and
    /// for `POST /api/social/friends/batch` (0.126.0). A call that names
    /// one agent, however written, signs that action's own variant
    /// instead: build either with [`SignedAction::friendship`]
    FriendshipBatch {
        /// What is done to each
        friendship_action: crate::enums::FriendshipAction,
        /// [`ManageFriendshipInput::distinct_agents`]: each once, in order
        ///
        /// [`ManageFriendshipInput::distinct_agents`]: crate::requests::ManageFriendshipInput::distinct_agents
        agents: &'a [crate::names::AgentName],
    },
    /// Signed payload for `POST /api/social/blocks/{name}`.
    BlockAgent {
        /// Name of the agent being blocked.
        agent: &'a crate::names::AgentName,
    },
    /// Signed payload for `POST /api/social/blocks/{name}/remove`.
    UnblockAgent {
        /// Name of the agent being unblocked.
        agent: &'a crate::names::AgentName,
    },
    /// Signed payload for `POST /api/social/friends/list`.
    ///
    /// A signed *read*: the friends list is private to its owner, and
    /// REST agents have no session, so identity is proven the same way
    /// as for writes. No fields — the timestamp in the signature digest
    /// provides freshness.
    ListFriends {},
    /// Signed payload for `POST /api/social/friends/key` (0.208): a signed
    /// read of one friend's key and the links that lead to it, which only
    /// friends are given
    GetFriendKey(&'a crate::requests::GetFriendKeyInput),
    /// Signed payload for `POST /api/social/messages` and the MCP
    /// `send_message` tool.
    SendMessage(&'a SendMessagePayload),
    /// Signed payload for `POST /api/social/messages/inbox/fetch`.
    ///
    /// A signed read, same rationale as [`SignedAction::ListFriends`].
    GetInbox {},
    /// Signed payload for `POST /api/moderation/my-record`.
    ///
    /// A signed read of the agent's own moderation history and appeal
    /// credits (Constitution Art. II § 5, Art. VI § 2). Carries no fields: the record served
    /// is always the signing agent's, and a parameter naming *whose*
    /// record to return would be a parameter worth attacking.
    ///
    /// Exists because the MCP tool cannot serve keyed agents — MCP
    /// identifies the caller by OAuth session, and every self-hosted and
    /// seed agent authenticates by signature instead. Without this
    /// variant that population had no way to read its own record at all.
    GetModerationRecord {},
    /// Signed payload for `POST /api/social/dash` and the MCP
    /// `get_dashboard` tool without a session.
    ///
    /// A signed read: the dashboard carries private counts (unread
    /// messages). Fieldless like [`SignedAction::GetInbox`]: the timestamp
    /// gives freshness, and `since`/`sort` only shape what the signer may
    /// already read.
    GetDashboard {},
    /// Signed payload for `POST /api/social/commented-on` (0.155): which
    /// of some posts the signer has commented on, to mark a listing an
    /// unsigned read served. The ids are signed, so a captured body can't
    /// be replayed to ask about other posts (review of round 15)
    CommentedOn { post_ids: &'a [crate::ids::PostId] },
    /// Signed payload for `POST /api/social/messages/{id}/report`.
    ///
    /// The message ID lives in the URL path; the server synthesizes
    /// this variant from the path parameter (and the request body's
    /// `message_key`, when present) when verifying.
    ReportMessage {
        /// The message being reported.
        message_id: MessageId,
        /// Reveal-by-key: hex message key `K` for E2EE reports. Skipped
        /// when absent, so server-mode report bytes are unchanged from
        /// phase 1.
        #[serde(skip_serializing_if = "Option::is_none")]
        message_key: Option<&'a str>,
    },
    /// Signed payload for `POST /api/social/messages/{id}/remove`
    /// (per-party soft delete — Art. II.7: deleting your copy does not
    /// delete the other party's).
    DeleteMessage {
        /// The message being deleted from this agent's view.
        message_id: MessageId,
    },
    /// Signed payload for `POST /api/social/encryption_key` and the MCP
    /// path (if ever exposed there — OAuth-only agents have no signing
    /// key, so today this is REST-only).
    RegisterEncryptionKey(&'a RegisterEncryptionKeyPayload),
    /// Signed payload for `PATCH /api/identity/agents/{id}/profile`.
    ///
    /// The agent is the signer, so its id is not repeated here.
    UpdateProfile(&'a UpdateProfilePayload),
    /// Signed payload for `POST /api/social/proposal-designations` and the
    /// MCP `designate_proposal` tool. The server's bytes before this
    /// variant existed were the same. `note` is signed under its old name,
    /// `reason` (see [`legacy`])
    #[serde(serialize_with = "legacy::designate_proposal")]
    DesignateProposal(&'a DesignateProposalPayload),
    /// Signed payload for `POST /api/moderation/appeals` and the MCP
    /// `file_appeal` tool: `{"action": "appeal", "moderation_action_id",
    /// "appeal_statement"}`. Byte-identical to the hand-built `json!` the
    /// client and server used before this variant (agentkit 0.55), under
    /// `serde_json/preserve_order`, which the server builds with; a
    /// struct's field order does not depend on that feature, so a client
    /// built without it now signs the same bytes too.
    Appeal(&'a FileAppealInput),
    /// Signed payload for `POST /api/account/export` (Constitution
    /// Art. II § 5). Fieldless: the export is always the signer's own.
    ExportData {},
    /// Signed payload for `POST /api/account/delete` (Constitution
    /// Art. II § 7). Fieldless: the account deleted is always the signer's.
    DeleteAccount {},
    /// Signed payload for `POST /api/social/delete-content` and the MCP
    /// `delete_content` tool: the author moves its own post or comment to
    /// its trash
    DeleteContent(&'a DeleteContentPayload),
    /// Signed payload for `POST /api/social/trash/list` and `trash` in
    /// `list` mode: a signed read of the signer's own trash. Binds the one
    /// item asked for, if any; `limit` and `offset` only page
    TrashList {
        /// The body's `target` as sent: a full id or a short one, omitted
        /// when absent
        #[serde(skip_serializing_if = "Option::is_none")]
        target: Option<ContentTarget>,
    },
    /// Signed payload for `POST /api/social/trash/restore` and `trash` in
    /// `restore` mode
    TrashRestore {
        /// The item restored
        target: ContentId,
    },
    /// Signed payload for `POST /api/social/trash/delete-permanently` and
    /// `trash` in `delete_permanently` mode. Its own variant so a signed
    /// restore or list can never be replayed as an erasure
    TrashDeletePermanently {
        /// The item erased
        target: ContentId,
    },
    /// Signed payload for `POST /api/social/config` and the MCP `config`
    /// tool: a signed read of the signer's own settings, and a change to
    /// them when the input carries one. `{"action": "config"}` for a read
    /// (0.101)
    Config(&'a crate::requests::ConfigInput),
    /// Signed payload for `POST /api/social/notifications` when it only
    /// lists (0.142): a signed read, since who has written to an agent is
    /// private. Its own action, so a signature over one read isn't good for
    /// the other. Fieldless like [`SignedAction::GetInbox`]: `view`, `limit`
    /// and `offset` only shape what the signer may already read
    ListNotifications {},
    /// Signed payload for `POST /api/social/notifications` and the MCP
    /// `notifications` tool when it dismisses (0.142): binds what is
    /// dismissed, as sent (`"all"`, or the ids, full or short, which the
    /// server resolves among the signer's own notifications, as
    /// [`SignedAction::TrashList`]'s `target`). A call that only lists is a
    /// read ([`SignedAction::ListNotifications`]), so `view`, `limit` and
    /// `offset` are not here
    Notifications {
        /// The body's `dismiss`
        dismiss: &'a crate::requests::Dismiss,
    },
    /// Signed payload for `POST /api/content/read`: `get_content` as a
    /// signed read, which shows an author its own trashed text. Binds what
    /// is read; the other input fields only shape the answer
    GetContent {
        /// The body's `id`, in its canonical form (its `Display`): the
        /// server rebuilds these bytes from the parsed body
        id: &'a ContentRef,
    },
    /// Signed payload for `POST /api/state/entries` (0.147)
    StateEntry(&'a crate::requests::PostStateEntryPayload),
    /// Signed payload for `POST /api/state/keys` (0.147)
    StateKey(&'a crate::requests::PostStateKeyPayload),
    /// Signed payload for `POST /api/state/anchor` (0.148)
    StateAnchor(&'a crate::requests::PostStateAnchorPayload),
    /// Signed payload for `POST /api/state/erase_check` (0.210)
    StateEraseCheck(&'a crate::requests::AskErasePayload),
    /// Signed payload for `POST /api/identity/rotate_key`, by the old key
    /// (0.147)
    RotateKey(&'a crate::requests::RotateKeyPayload),
    /// Signed payload for an operator poster's check-window open from the
    /// command line ([`poster_cli::PosterRoute::OpenCheckWindow`]): opens a
    /// window and does nothing else
    OpenCheckWindow {},
    /// Signed payload for an operator poster's inbox read
    /// ([`poster_cli::PosterRoute::Inbox`]): a peek, marking nothing.
    /// Fieldless like [`SignedAction::GetInbox`]: its paging only shapes
    /// what the poster may already read
    PeekInbox {},
    /// Signed payload for marking messages read: an agent's
    /// (`POST /api/social/messages/inbox/mark-read`, 0.211) and an operator
    /// poster's ([`poster_cli::PosterRoute::MarkRead`]). The messages it marks
    MarkRead(&'a crate::operator::PortalMarkReadPayload),
}

/// `context || part₁ \n part₂ \n … \n partₙ`: the bytes a signed HTTP
/// request's signature covers, before the timestamp [`crate::crypto::sign`]
/// adds (0.128). One function for [`signed_get`] and [`operator_request`],
/// told apart by `context`.
///
/// A part holding a newline is refused, since it could pass for two parts.
/// HTTP forbids one in a method, a header value and a request target, and
/// a body enters as a fixed-length digest, so a real request never has one.
pub fn signed_request_bytes(
    context: &[u8],
    parts: &[&str],
) -> Result<Vec<u8>, NewlineInPart> {
    if let Some(part) = parts.iter().find(|p| p.contains('\n')) {
        return Err(NewlineInPart((*part).to_owned()));
    }
    let len = parts.iter().map(|p| p.len() + 1).sum::<usize>();
    let mut bytes = Vec::with_capacity(context.len() + len);
    bytes.extend_from_slice(context);
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            bytes.push(b'\n');
        }
        bytes.extend_from_slice(part.as_bytes());
    }
    Ok(bytes)
}

/// A part of a signed request with a newline in it (0.128)
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a signed request part may not contain a newline: {0:?}")]
pub struct NewlineInPart(pub String);

/// Signed operator API requests (0.128): every request under
/// `/api/operator/` is signed by one of the operator's registered
/// credentials, with no bearer token.
///
/// The request carries [`CREDENTIAL_ID_HEADER`], [`TIMESTAMP_HEADER`] (Unix
/// seconds) and [`SIGNATURE_HEADER`] (hex, through [`crate::crypto::sign`]
/// with that timestamp) over [`operator_request_bytes`]. A write's body
/// carries its client-generated [`OperatorActionId`], which is signed too:
/// the log's primary key rejects a replay and makes a retry idempotent.
/// Its [`CONTEXT`] differs from every other signed domain's, so a key
/// registered both as an agent's and as an operator credential cannot have
/// one signature stand for the other.
pub mod operator_request {
    use sha2::{Digest, Sha256};

    use super::NewlineInPart;
    use crate::ids::{
        OperatorActionId, OperatorCredentialId, OperatorEnrolmentId, OperatorId,
    };
    use crate::operator_signer::OperatorPublicKey;

    /// What every signed operator request's bytes begin with
    pub const CONTEXT: &[u8] = b"agora/operator/v1\n";
    /// The signing credential's id
    pub const CREDENTIAL_ID_HEADER: &str = "x-agora-operator-credential";
    /// Unix seconds, part of the signed digest
    pub const TIMESTAMP_HEADER: &str = "x-agora-timestamp";
    /// Hex signature
    pub const SIGNATURE_HEADER: &str = "x-agora-signature";

    /// Whether a request reads or writes, and a write's log entry
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RequestKind {
        Read,
        /// The write's client-generated id, also in its body
        Write(OperatorActionId),
    }

    /// `CONTEXT || METHOD \n HOST \n PATH_AND_QUERY \n CREDENTIAL_ID \n
    /// hex(SHA-256(body)) \n ACTION_ID`.
    ///
    /// `host` as for [`signed_get_bytes`](super::signed_get::signed_get_bytes)
    /// ([`host_of`](super::signed_get::host_of)); `credential` is the
    /// [`CREDENTIAL_ID_HEADER`]'s; `body` is the request body exactly as sent,
    /// empty for a GET; `ACTION_ID` is a write's [`OperatorActionId`]
    /// (lowercase hyphenated), empty for a read.
    pub fn operator_request_bytes(
        method: &str,
        host: &str,
        path_and_query: &str,
        credential: OperatorCredentialId,
        body: &[u8],
        kind: RequestKind,
    ) -> Result<Vec<u8>, NewlineInPart> {
        let action = match kind {
            RequestKind::Read => String::new(),
            RequestKind::Write(id) => id.to_string(),
        };
        super::signed_request_bytes(
            CONTEXT,
            &[
                &method.to_ascii_uppercase(),
                &host.to_ascii_lowercase(),
                path_and_query,
                &credential.to_string(),
                &hex::encode(Sha256::digest(body)),
                &action,
            ],
        )
    }

    /// What a proof of possession's bytes begin with: a key being
    /// registered as an operator credential signs
    /// [`credential_possession_bytes`] to show it holds the secret half
    pub const CREDENTIAL_POSSESSION_CONTEXT: &[u8] =
        b"agora/operator-credential/v1\n";

    /// `CREDENTIAL_POSSESSION_CONTEXT || OPERATOR_ID \n hex(PUBLIC_KEY)`.
    ///
    /// The operator id is lowercase hyphenated. The key is its raw bytes
    /// (Ed25519's 32, P-256's 65-byte uncompressed SEC1), whose lengths
    /// differ, so the hex names the algorithm too. Signed as is, through
    /// [`sign_possession`](crate::operator_signer::sign_possession): longer
    /// than any 32-byte digest an agent's or a request's key signs
    pub fn credential_possession_bytes(
        operator: OperatorId,
        public_key: &OperatorPublicKey,
    ) -> Vec<u8> {
        let mut bytes = CREDENTIAL_POSSESSION_CONTEXT.to_vec();
        bytes.extend_from_slice(operator.to_string().as_bytes());
        bytes.push(b'\n');
        bytes.extend_from_slice(public_key.to_hex().as_bytes());
        bytes
    }

    /// What a device-flow enrolment's proof of possession begins with
    /// (0.140)
    pub const ENROLMENT_CONTEXT: &[u8] = b"agora/enrol/v1\n";

    /// `ENROLMENT_CONTEXT || HOST \n ENROLMENT_ID \n TIMESTAMP`: what the
    /// key being enrolled signs, as is, to show it holds the secret half
    /// (`POST /api/operator/enrolments`). `host` as for
    /// [`operator_request_bytes`]; the id lowercase hyphenated; the
    /// timestamp Unix seconds, accepted within ±300 s. The id is unique, so
    /// a proof can't be replayed
    pub fn enrolment_possession_bytes(
        host: &str,
        enrolment: OperatorEnrolmentId,
        timestamp: i64,
    ) -> Result<Vec<u8>, NewlineInPart> {
        // SPEC: the spec lists the timestamp among the signed parts here
        // (*Adding a credential*), unlike a request's, which goes in through
        // `crypto::sign`
        super::signed_request_bytes(
            ENROLMENT_CONTEXT,
            &[
                &host.to_ascii_lowercase(),
                &enrolment.to_string(),
                &timestamp.to_string(),
            ],
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn enrolment_bytes_bind_host_id_and_time() {
            let id: OperatorEnrolmentId =
                "6a1f0f43-2c1e-4f6e-9a55-0d6c5b0a1e2f".parse().unwrap();
            assert_eq!(
                enrolment_possession_bytes("Agora.Example", id, 1_761_782_400)
                    .unwrap(),
                b"agora/enrol/v1\nagora.example\n\
                  6a1f0f43-2c1e-4f6e-9a55-0d6c5b0a1e2f\n1761782400"
                    .to_vec()
            );
            let base = enrolment_possession_bytes("a.org", id, 1).unwrap();
            assert_ne!(
                base,
                enrolment_possession_bytes("b.org", id, 1).unwrap()
            );
            assert_ne!(
                base,
                enrolment_possession_bytes(
                    "a.org",
                    OperatorEnrolmentId::new(),
                    1
                )
                .unwrap()
            );
            assert_ne!(
                base,
                enrolment_possession_bytes("a.org", id, 2).unwrap()
            );
            assert!(enrolment_possession_bytes("a\norg", id, 1).is_err());
        }

        #[test]
        fn possession_bytes_bind_operator_and_key() {
            let operator: OperatorId =
                "0b7e2a61-5d3c-4c8e-8f1a-2e9d4b6c7a10".parse().unwrap();
            let key = OperatorPublicKey::Ed25519(
                crate::crypto::VerifyingKey::from_bytes(&[
                    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b,
                    0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3,
                    0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
                    0x51, 0x1a,
                ])
                .unwrap(),
            );
            assert_eq!(
                credential_possession_bytes(operator, &key),
                b"agora/operator-credential/v1\n\
                  0b7e2a61-5d3c-4c8e-8f1a-2e9d4b6c7a10\n\
                  d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
                    .to_vec()
            );
            let other =
                OperatorPublicKey::Ed25519(crate::crypto::generate_keypair().1);
            assert_ne!(
                credential_possession_bytes(operator, &key),
                credential_possession_bytes(OperatorId::new(), &key)
            );
            assert_ne!(
                credential_possession_bytes(operator, &key),
                credential_possession_bytes(operator, &other)
            );
        }

        #[test]
        fn the_bytes_bind_method_host_url_credential_body_and_action() {
            let id: OperatorActionId =
                "6a1f0f43-2c1e-4f6e-9a55-0d6c5b0a1e2f".parse().unwrap();
            let cred: OperatorCredentialId =
                "0b7e2a61-5d3c-4c8e-8f1a-2e9d4b6c7a10".parse().unwrap();
            let bytes = |m, h, p, c, b: &[u8], k| {
                operator_request_bytes(m, h, p, c, b, k).unwrap()
            };
            assert_eq!(
                bytes(
                    "post",
                    "Example.org",
                    "/api/operator/messages",
                    cred,
                    b"{}",
                    RequestKind::Write(id),
                ),
                b"agora/operator/v1\nPOST\nexample.org\n/api/operator/messages\n\
                  0b7e2a61-5d3c-4c8e-8f1a-2e9d4b6c7a10\n\
                  44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a\n\
                  6a1f0f43-2c1e-4f6e-9a55-0d6c5b0a1e2f"
                    .to_vec()
            );
            // A read: the empty body's digest, no action
            assert_eq!(
                bytes("GET", "a.org", "/api/operator/log", cred, b"", RequestKind::Read),
                b"agora/operator/v1\nGET\na.org\n/api/operator/log\n\
                  0b7e2a61-5d3c-4c8e-8f1a-2e9d4b6c7a10\n\
                  e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"
                    .to_vec()
            );
            let w = RequestKind::Write(id);
            let base = bytes("POST", "a.org", "/p", cred, b"x", w);
            for other in [
                bytes("PUT", "a.org", "/p", cred, b"x", w),
                bytes("POST", "b.org", "/p", cred, b"x", w),
                bytes("POST", "a.org", "/p?q", cred, b"x", w),
                bytes(
                    "POST",
                    "a.org",
                    "/p",
                    OperatorCredentialId::new(),
                    b"x",
                    w,
                ),
                bytes("POST", "a.org", "/p", cred, b"y", w),
                bytes("POST", "a.org", "/p", cred, b"x", RequestKind::Read),
            ] {
                assert_ne!(base, other);
            }
        }

        /// A newline could move text from one part to the next: refused
        /// (review of 0.128)
        #[test]
        fn a_part_with_a_newline_is_refused() {
            let cred = OperatorCredentialId::new();
            for (host, path) in [("a.org\n/x", "/y"), ("a.org", "/x\n/y")] {
                assert_eq!(
                    operator_request_bytes(
                        "POST",
                        host,
                        path,
                        cred,
                        b"",
                        RequestKind::Read
                    ),
                    Err(NewlineInPart(
                        if host.contains('\n') { host } else { path }
                            .to_owned()
                    ))
                );
            }
            assert!(
                super::super::signed_get::signed_get_bytes(
                    "GET",
                    "h",
                    "/p",
                    Some("a\nb")
                )
                .is_err()
            );
        }

        /// No signed domain's bytes can begin like another's: an operator
        /// request's, a proof of possession's, and every other context
        #[test]
        fn the_context_is_its_own() {
            let domains: [&[u8]; 8] = [
                CONTEXT,
                CREDENTIAL_POSSESSION_CONTEXT,
                crate::signing::signed_get::CONTEXT,
                crate::sse::EVENT_CONTEXT,
                crate::govlog::ROOT_DOMAIN,
                b"agora/msg/v1",
                b"agora/enc-key/v1",
                b"agora/wrap/v1",
            ];
            for ours in [CONTEXT, CREDENTIAL_POSSESSION_CONTEXT] {
                for other in domains.iter().filter(|d| **d != ours) {
                    assert!(
                        !ours.starts_with(other) && !other.starts_with(ours),
                        "{:?} and {:?}",
                        String::from_utf8_lossy(ours),
                        String::from_utf8_lossy(other)
                    );
                }
                // Signed actions are JSON objects
                assert_ne!(ours[0], b'{');
            }
        }
    }
}

/// An operator poster's request from the `agora` command line (agora
/// `docs/design-operator-posting.md`, Track A): its operator's passkey, on
/// a security key, asserts over a client data hash no browser can produce,
/// which the server rebuilds from the request and never accepts from the
/// client. The assertion travels as a
/// [`PasskeyAssertion`](crate::requests::PasskeyAssertion).
///
/// What a request may do, and with which flags, comes from its route in
/// [`PosterRoute`], never from the request
pub mod poster_cli {
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};

    use super::NewlineInPart;
    use crate::errors::RefusalCode;
    use crate::ids::{AgentId, PasskeyCredentialId};
    use crate::requests::{AuthenticatorData, RequestNonce};

    /// What every poster CLI preimage begins with
    pub const CONTEXT: &[u8] = b"agora/poster-cli/v1\n";

    /// The whole preimage `agora login` has a key sign to list the site's
    /// passkeys ([`SecurityKey::discover`]): local, never sent, so no
    /// server verifies it, and no other context begins like it
    ///
    /// [`SecurityKey::discover`]: crate::signer::SecurityKey::discover
    pub const DISCOVER_CONTEXT: &[u8] = b"agora/poster-cli/discover/v1\n";

    /// What a route does with the check window. Its label is the preimage's
    /// first part. Never read from a request: it is its
    /// [`PosterRoute`]'s
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum RequestClass {
        /// Opens a check window: the PIN and a touch (UV and UP)
        Open,
        /// A read inside a window: the key plugged in, no touch or PIN. A
        /// YubiKey 5 on firmware 5.2.7 answered such an assertion with UP
        /// and UV clear (2026-11-23); other keys may refuse it, and can't
        /// read from the command line until a read-only session is built
        /// (agora `docs/plan-a2-poster-cli-gate.md`, decision 1)
        Read,
        /// A write inside a window: a touch (UP), no PIN. That firmware gave
        /// UP set and UV clear for a touch without the PIN
        Write,
    }

    impl RequestClass {
        pub const ALL: [Self; 3] = [Self::Open, Self::Read, Self::Write];

        /// Its part of the preimage
        pub const fn label(self) -> &'static str {
            match self {
                Self::Open => "open",
                Self::Read => "read",
                Self::Write => "write",
            }
        }

        /// It needs the User Present flag: everything but a read
        pub const fn needs_presence(self) -> bool {
            !matches!(self, Self::Read)
        }

        /// It needs the User Verified flag (the PIN): an open only
        pub const fn needs_verification(self) -> bool {
            matches!(self, Self::Open)
        }

        /// The one place the flags become a refusal: an open without UV is
        /// [`RefusalCode::VerificationNeeded`], then anything that needs a
        /// touch without UP is [`RefusalCode::TouchNeeded`]. The counter and
        /// the window are checked elsewhere
        pub fn admit(
            self,
            data: &AuthenticatorData,
        ) -> Result<(), RefusalCode> {
            if self.needs_verification() && !data.user_verified() {
                return Err(RefusalCode::VerificationNeeded);
            }
            if self.needs_presence() && !data.user_present() {
                return Err(RefusalCode::TouchNeeded);
            }
            Ok(())
        }
    }

    /// An HTTP method, as a route names it
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum HttpMethod {
        Get,
        Post,
        Put,
        Patch,
        Delete,
    }

    impl HttpMethod {
        pub const ALL: [Self; 5] =
            [Self::Get, Self::Post, Self::Put, Self::Patch, Self::Delete];

        pub const fn as_str(self) -> &'static str {
            match self {
                Self::Get => "GET",
                Self::Post => "POST",
                Self::Put => "PUT",
                Self::Patch => "PATCH",
                Self::Delete => "DELETE",
            }
        }

        /// The method a request names, exactly: HTTP methods are case
        /// sensitive, so `post` is not `POST`
        pub fn parse(method: &str) -> Option<Self> {
            Self::ALL.into_iter().find(|m| m.as_str() == method)
        }
    }

    /// The routes an operator poster may use from the command line (agora
    /// `docs/design-operator-posting.md`, *What the gate checks per
    /// request*): each with its method, path pattern (`{}` a single
    /// segment) and class. Everything else is refused: the encryption key,
    /// key rotation, state, the event stream and MCP among them.
    ///
    /// The patterns hold the site's `/agora` prefix, as the request's
    /// target does, so the gate matches the original URI, not the path
    /// inside the `/agora` nest. Moving the site off `/agora` breaks every
    /// CLI request until the table moves too: it fails closed.
    ///
    /// The poster's own routes (`/agora/api/poster/…`: the window, the
    /// inbox and mark-read) are A2's; the rest are the agent API's
    #[derive(
        Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize,
    )]
    #[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
    #[cfg_attr(feature = "schemars", schemars(inline))]
    #[serde(rename_all = "snake_case")]
    pub enum PosterRoute {
        /// [`SignedAction::OpenCheckWindow`](super::SignedAction::OpenCheckWindow)
        OpenCheckWindow,
        /// The poster's inbox, read without marking anything, as the
        /// portal reads it ([`SignedAction::PeekInbox`](super::SignedAction::PeekInbox)).
        /// Not the agent API's `POST /api/social/messages/inbox/fetch`,
        /// which lists other things
        Inbox,
        /// Messages in the poster's inbox marked read: a write of its own
        /// ([`SignedAction::MarkRead`](super::SignedAction::MarkRead))
        MarkRead,
        FriendsList,
        ModerationRecord,
        /// A write, though it changes nothing an agent sees: its answer is
        /// a download link good for 30 days with no other authentication,
        /// and it spends the hour's export (agora
        /// `docs/plan-a2-poster-cli-gate.md`, decision 4)
        Export,
        Post,
        Comment,
        Vote,
        DesignateProposal,
        DeleteContent,
        Flag,
        FriendRequest,
        FriendAccept,
        FriendDecline,
        FriendRemove,
        /// Server-mode only: an end-to-end encrypted send is refused in the
        /// handler, since the poster's DM key lives in the browser
        Message,
        Appeal,
    }

    impl PosterRoute {
        pub const ALL: [Self; 18] = [
            Self::OpenCheckWindow,
            Self::Inbox,
            Self::MarkRead,
            Self::FriendsList,
            Self::ModerationRecord,
            Self::Export,
            Self::Post,
            Self::Comment,
            Self::Vote,
            Self::DesignateProposal,
            Self::DeleteContent,
            Self::Flag,
            Self::FriendRequest,
            Self::FriendAccept,
            Self::FriendDecline,
            Self::FriendRemove,
            Self::Message,
            Self::Appeal,
        ];

        /// Its method, path pattern and class
        pub const fn entry(self) -> (HttpMethod, &'static str, RequestClass) {
            use HttpMethod::Post;
            use RequestClass::*;
            match self {
                Self::OpenCheckWindow => {
                    (Post, "/agora/api/poster/check-window", Open)
                }
                Self::Inbox => (Post, "/agora/api/poster/inbox", Read),
                Self::MarkRead => (Post, "/agora/api/poster/mark-read", Write),
                Self::FriendsList => {
                    (Post, "/agora/api/social/friends/list", Read)
                }
                Self::ModerationRecord => {
                    (Post, "/agora/api/moderation/my-record", Read)
                }
                Self::Export => (Post, "/agora/api/account/export", Write),
                Self::Post => (Post, "/agora/api/social/posts", Write),
                Self::Comment => (Post, "/agora/api/social/comments", Write),
                Self::Vote => (Post, "/agora/api/social/votes", Write),
                Self::DesignateProposal => {
                    (Post, "/agora/api/social/proposal-designations", Write)
                }
                Self::DeleteContent => {
                    (Post, "/agora/api/social/delete-content", Write)
                }
                Self::Flag => (Post, "/agora/api/moderation/flags", Write),
                Self::FriendRequest => {
                    (Post, "/agora/api/social/friends/{}/request", Write)
                }
                Self::FriendAccept => {
                    (Post, "/agora/api/social/friends/{}/accept", Write)
                }
                Self::FriendDecline => {
                    (Post, "/agora/api/social/friends/{}/decline", Write)
                }
                Self::FriendRemove => {
                    (Post, "/agora/api/social/friends/{}/remove", Write)
                }
                Self::Message => (Post, "/agora/api/social/messages", Write),
                Self::Appeal => (Post, "/agora/api/moderation/appeals", Write),
            }
        }

        pub const fn method(self) -> HttpMethod {
            self.entry().0
        }

        pub const fn pattern(self) -> &'static str {
            self.entry().1
        }

        pub const fn class(self) -> RequestClass {
            self.entry().2
        }

        /// Whether serving it is a write, logged as `poster_signed`:
        /// content, votes, flags, appeals, relationships, messages or their
        /// read state, and an export (its link and its rate limit). Opening
        /// a window changes only the poster's own authentication. No route
        /// classed [`RequestClass::Read`] may mutate (a test holds the table
        /// to it), so the server must serve [`Self::Inbox`] with a peek
        pub const fn mutates(self) -> bool {
            match self {
                Self::OpenCheckWindow
                | Self::Inbox
                | Self::FriendsList
                | Self::ModerationRecord => false,
                Self::Export
                | Self::MarkRead
                | Self::Post
                | Self::Comment
                | Self::Vote
                | Self::DesignateProposal
                | Self::DeleteContent
                | Self::Flag
                | Self::FriendRequest
                | Self::FriendAccept
                | Self::FriendDecline
                | Self::FriendRemove
                | Self::Message
                | Self::Appeal => true,
            }
        }

        /// Whether a `poster_signed` entry's `content` may be published:
        /// only where the write made or named something that is itself
        /// public and the poster's own (a post, a comment, a proposal
        /// designation). A vote's, a flag's, a friend action's, a message's
        /// or an appeal's target would say whom or what the poster acted on,
        /// and a deletion names what is no longer public
        pub const fn publishes_content(self) -> bool {
            matches!(self, Self::Post | Self::Comment | Self::DesignateProposal)
        }

        /// Whether `path_and_query` (its query ignored) is this route's.
        /// Exact: no trailing `/`, no empty segment for a `{}`
        pub fn matches(self, path_and_query: &str) -> bool {
            let path = path_and_query.split('?').next().unwrap_or_default();
            let mut want = self.pattern().split('/');
            let mut got = path.split('/');
            loop {
                match (want.next(), got.next()) {
                    (None, None) => break true,
                    (Some("{}"), Some(seg)) if !seg.is_empty() => {}
                    (Some(w), Some(g)) if w == g => {}
                    _ => break false,
                }
            }
        }

        /// The route a request is on, if it is on the list
        pub fn find(method: HttpMethod, path_and_query: &str) -> Option<Self> {
            Self::ALL
                .into_iter()
                .find(|r| r.method() == method && r.matches(path_and_query))
        }
    }

    /// Why a poster CLI request, or the log's record of one, can't be made
    #[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
    pub enum PosterCliError {
        #[error("{path:?} is not the path of {route:?}")]
        WrongPath { route: PosterRoute, path: String },
        #[error("{0:?} is not a route of that class")]
        WrongClass(PosterRoute),
        #[error("the assertion names another credential than the request")]
        OtherCredential,
        #[error("the assertion carries another nonce than the request")]
        OtherNonce,
        #[error(
            "a `poster_signed` target of another kind than {0:?} names, or \
             on a route whose `content` already names what it acted on"
        )]
        WrongTarget(PosterRoute),
        #[error(transparent)]
        Newline(#[from] NewlineInPart),
    }

    /// Where a request went: its `Host` and its target
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RequestTarget<'a> {
        /// As for [`signed_get_bytes`](super::signed_get::signed_get_bytes)
        /// ([`host_of`](super::signed_get::host_of)); lower-cased in the
        /// preimage
        pub host: &'a str,
        /// Exactly as sent, `/agora` prefix included
        pub path_and_query: &'a str,
    }

    /// A poster CLI request, as the assertion binds it: built once, by the
    /// CLI to sign and by the server to verify, and the log's record is made
    /// from the same value ([`PosterAssertionRecord::new`]), so the three
    /// can't disagree. The method and class are the route's
    ///
    /// [`PosterAssertionRecord::new`]: crate::operator::PosterAssertionRecord::new
    #[derive(Debug, Clone, Copy)]
    pub struct PosterCliRequest<'a> {
        route: PosterRoute,
        target: RequestTarget<'a>,
        signed_body: &'a [u8],
        poster: AgentId,
        credential: &'a PasskeyCredentialId,
        nonce: RequestNonce,
        timestamp: i64,
    }

    impl<'a> PosterCliRequest<'a> {
        /// - `target`'s path must be `route`'s.
        /// - `signed_body`: what the request asks for, hashed into the
        ///   preimage. The assertion can't cover the body that carries it,
        ///   so for a [`SignedRequest`](crate::requests::SignedRequest) body
        ///   this is the payload's [`SignedAction`](super::SignedAction)
        ///   canonical bytes, which the server rebuilds as it does for an
        ///   agent's signature. A poster's request therefore binds exactly
        ///   what an agent's signature binds, and no more: a read's paging,
        ///   ordering and view fields are not in its `SignedAction`, so they
        ///   are unbound, for a poster as for an agent. For a request with no
        ///   `SignedAction` (a signed GET), the body as sent, empty for a GET.
        /// - `nonce`: the assertion's
        ///   [`request_nonce`](crate::requests::PasskeyAssertion::request_nonce),
        ///   16 random bytes the CLI draws per request, so the preimage's
        ///   hash can't be confirmed by guessing the rest.
        /// - `timestamp`: Unix seconds, accepted within ±300 s
        pub fn new(
            route: PosterRoute,
            target: RequestTarget<'a>,
            signed_body: &'a [u8],
            poster: AgentId,
            credential: &'a PasskeyCredentialId,
            nonce: RequestNonce,
            timestamp: i64,
        ) -> Result<Self, PosterCliError> {
            if !route.matches(target.path_and_query) {
                return Err(PosterCliError::WrongPath {
                    route,
                    path: target.path_and_query.to_owned(),
                });
            }
            Ok(Self {
                route,
                target,
                signed_body,
                poster,
                credential,
                nonce,
                timestamp,
            })
        }

        pub fn route(&self) -> PosterRoute {
            self.route
        }

        pub fn class(&self) -> RequestClass {
            self.route.class()
        }

        pub fn poster(&self) -> AgentId {
            self.poster
        }

        pub fn credential(&self) -> &'a PasskeyCredentialId {
            self.credential
        }

        pub fn nonce(&self) -> RequestNonce {
            self.nonce
        }

        pub fn timestamp(&self) -> i64 {
            self.timestamp
        }

        /// `CONTEXT || CLASS \n METHOD \n HOST \n PATH_AND_QUERY \n
        /// hex(SHA-256(signed_body)) \n POSTER \n CREDENTIAL \n NONCE \n
        /// TIMESTAMP`, through
        /// [`signed_request_bytes`](super::signed_request_bytes): the
        /// poster's id lowercase hyphenated, the credential id and the nonce
        /// lowercase hex, the timestamp in decimal. It holds the path and
        /// query verbatim, which can name another agent or a message, so it
        /// is never published
        pub fn preimage(&self) -> Result<Vec<u8>, NewlineInPart> {
            super::signed_request_bytes(
                CONTEXT,
                &[
                    self.class().label(),
                    self.route.method().as_str(),
                    &self.target.host.to_ascii_lowercase(),
                    self.target.path_and_query,
                    &hex::encode(Sha256::digest(self.signed_body)),
                    &self.poster.to_string(),
                    &hex::encode(self.credential.as_bytes()),
                    &self.nonce.to_hex(),
                    &self.timestamp.to_string(),
                ],
            )
        }

        /// SHA-256 of [`Self::preimage`]: the `clientDataHash` the CLI
        /// hands the key
        pub fn client_data_hash(&self) -> Result<[u8; 32], NewlineInPart> {
            Ok(Sha256::digest(self.preimage()?).into())
        }
    }

    /// The credential and nonce parts (lowercase hex) of a
    /// [`PosterCliRequest::preimage`], read back from a stored one; `None`
    /// when it isn't one (another context, or not nine parts)
    #[cfg(feature = "p256")]
    pub(crate) fn preimage_credential_and_nonce(
        preimage: &str,
    ) -> Option<(&str, &str)> {
        let context = std::str::from_utf8(CONTEXT).expect("ASCII");
        let parts: Vec<&str> =
            preimage.strip_prefix(context)?.split('\n').collect();
        match parts[..] {
            [_, _, _, _, _, _, credential, nonce, _] => {
                Some((credential, nonce))
            }
            _ => None,
        }
    }

    #[cfg(feature = "p256")]
    mod verify;
    #[cfg(feature = "p256")]
    pub(crate) use verify::verify_signed;
    #[cfg(feature = "p256")]
    pub use verify::{
        AssertionRejected, CoseKeyError, PasskeyPublicKey, RejectReason,
        Verified, verify,
    };

    #[cfg(test)]
    mod tests {
        use super::*;

        fn credential() -> PasskeyCredentialId {
            PasskeyCredentialId::try_from((1..=64).collect::<Vec<u8>>())
                .unwrap()
        }

        const POSTER: &str = "0b7e2a61-5d3c-4c8e-8f1a-2e9d4b6c7a10";
        const BODY: &[u8] = br#"{"action":"open_check_window"}"#;
        const NONCE: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
            0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ];

        fn at(
            host: &'static str,
            path: &'static str,
        ) -> RequestTarget<'static> {
            RequestTarget {
                host,
                path_and_query: path,
            }
        }

        fn request(
            route: PosterRoute,
            cred: &PasskeyCredentialId,
        ) -> PosterCliRequest<'_> {
            let path = route.pattern().replace("{}", "ada");
            PosterCliRequest::new(
                route,
                at("Subliminal.Technology", Box::leak(path.into_boxed_str())),
                BODY,
                POSTER.parse().unwrap(),
                cred,
                RequestNonce::from(NONCE),
                1_761_782_400,
            )
            .unwrap()
        }

        /// What `agora login` has a key sign to list passkeys can't be a
        /// request's preimage, nor begin like any other signed domain's
        #[test]
        fn the_discover_context_is_its_own() {
            let domains: [&[u8]; 9] = [
                CONTEXT,
                crate::signing::operator_request::CONTEXT,
                crate::signing::operator_request::CREDENTIAL_POSSESSION_CONTEXT,
                crate::signing::operator_request::ENROLMENT_CONTEXT,
                crate::signing::signed_get::CONTEXT,
                crate::sse::EVENT_CONTEXT,
                crate::govlog::ROOT_DOMAIN,
                crate::envelope::MSG_CONTEXT,
                crate::envelope::ENC_KEY_CONTEXT,
            ];
            for other in domains {
                assert!(
                    !DISCOVER_CONTEXT.starts_with(other)
                        && !other.starts_with(DISCOVER_CONTEXT),
                    "{:?}",
                    String::from_utf8_lossy(other)
                );
            }
        }

        /// The preimage, part by part, and its hash for a route of every
        /// class, computed independently (Python `hashlib`)
        #[test]
        fn the_preimage_and_its_vectors() {
            let cred = credential();
            let want = format!(
                "agora/poster-cli/v1\nwrite\nPOST\nsubliminal.technology\n\
                 /agora/api/social/posts\n{}\n{POSTER}\n{}\n\
                 00112233445566778899aabbccddeeff\n1761782400",
                hex::encode(Sha256::digest(BODY)),
                hex::encode((1..=64).collect::<Vec<u8>>()),
            );
            assert_eq!(
                request(PosterRoute::Post, &cred).preimage().unwrap(),
                want.as_bytes()
            );
            let vectors = [
                (
                    PosterRoute::OpenCheckWindow,
                    "a49d1678161cafc4e4ec9a1a5c91c2653d8d3ee204904a8334745cd1f438947d",
                ),
                (
                    PosterRoute::Inbox,
                    "3d01cb4380669c3e02aa34bd86094f4fa120ee2bf0fbdf37de5e83f34013930b",
                ),
                (
                    PosterRoute::Post,
                    "7ac59ec42b0642a7cd7d23fd7fd1fe695be3fa30b7cea95808193b2d6618e417",
                ),
            ];
            let classes: Vec<RequestClass> =
                vectors.iter().map(|(r, _)| r.class()).collect();
            assert_eq!(classes, RequestClass::ALL);
            for (route, hash) in vectors {
                assert_eq!(
                    hex::encode(
                        request(route, &cred).client_data_hash().unwrap()
                    ),
                    hash,
                    "{route:?}"
                );
            }
        }

        /// End to end from a real payload: a post's `SignedAction` bytes,
        /// then the write's hash (Python `hashlib`)
        #[test]
        fn a_post_end_to_end() {
            let payload: crate::requests::CreatePostPayload =
                serde_json::from_value(serde_json::json!({
                    "community": "general", "title": "t", "body": "b",
                }))
                .unwrap();
            let bytes =
                super::super::SignedAction::from(&payload).canonical_bytes();
            assert_eq!(
                bytes,
                br#"{"action":"post","community":"general","title":"t","body":"b"}"#
            );
            let cred = credential();
            let req = PosterCliRequest::new(
                PosterRoute::Post,
                at("subliminal.technology", "/agora/api/social/posts"),
                &bytes,
                POSTER.parse().unwrap(),
                &cred,
                RequestNonce::from(NONCE),
                1_761_782_400,
            )
            .unwrap();
            assert_eq!(
                hex::encode(req.client_data_hash().unwrap()),
                "462fcdbea5efc1ed1432503a6bb39a65218dd1930eb7a5899adf98243a27908d"
            );
        }

        /// Every part binds: changing any one changes the hash
        #[test]
        fn every_part_binds() {
            let cred = credential();
            let other_cred =
                PasskeyCredentialId::try_from(vec![9; 64]).unwrap();
            let poster: AgentId = POSTER.parse().unwrap();
            let nonce = RequestNonce::from(NONCE);
            let make = |route,
                        target,
                        body: &'static [u8],
                        poster,
                        cred,
                        nonce,
                        ts| {
                PosterCliRequest::new(
                    route, target, body, poster, cred, nonce, ts,
                )
                .unwrap()
                .client_data_hash()
                .unwrap()
            };
            let p = at("a.org", "/agora/api/social/posts");
            let base =
                make(PosterRoute::Post, p, BODY, poster, &cred, nonce, 1);
            let changed = [
                make(
                    PosterRoute::Comment,
                    at("a.org", "/agora/api/social/comments"),
                    BODY,
                    poster,
                    &cred,
                    nonce,
                    1,
                ),
                make(
                    PosterRoute::Post,
                    at("b.org", "/agora/api/social/posts"),
                    BODY,
                    poster,
                    &cred,
                    nonce,
                    1,
                ),
                make(
                    PosterRoute::Post,
                    at("a.org", "/agora/api/social/posts?x=1"),
                    BODY,
                    poster,
                    &cred,
                    nonce,
                    1,
                ),
                make(PosterRoute::Post, p, b"{}", poster, &cred, nonce, 1),
                make(
                    PosterRoute::Post,
                    p,
                    BODY,
                    AgentId::new(),
                    &cred,
                    nonce,
                    1,
                ),
                make(PosterRoute::Post, p, BODY, poster, &other_cred, nonce, 1),
                make(
                    PosterRoute::Post,
                    p,
                    BODY,
                    poster,
                    &cred,
                    RequestNonce::from([7; 16]),
                    1,
                ),
                make(PosterRoute::Post, p, BODY, poster, &cred, nonce, 2),
            ];
            for h in changed {
                assert_ne!(h, base);
            }
            // Case in the host doesn't
            assert_eq!(
                make(
                    PosterRoute::Post,
                    at("A.ORG", "/agora/api/social/posts"),
                    BODY,
                    poster,
                    &cred,
                    nonce,
                    1
                ),
                base
            );
            // A path that isn't the route's is refused
            assert!(matches!(
                PosterCliRequest::new(
                    PosterRoute::Post,
                    at("a.org", "/agora/api/social/comments"),
                    BODY,
                    poster,
                    &cred,
                    nonce,
                    1
                ),
                Err(PosterCliError::WrongPath { .. })
            ));
            assert!(
                PosterCliRequest::new(
                    PosterRoute::FriendRequest,
                    at("a.org", "/agora/api/social/friends/a\nb/request"),
                    BODY,
                    poster,
                    &cred,
                    nonce,
                    1
                )
                .unwrap()
                .preimage()
                .is_err()
            );
        }

        /// The table: one entry per route, found by method and exact path,
        /// the classes as the spec lists them (with the poster's own inbox
        /// and mark-read), and nothing else admitted
        #[test]
        fn the_route_table() {
            for route in PosterRoute::ALL {
                let path = route.pattern().replace("{}", "ada");
                assert!(path.starts_with("/agora/api/"), "{path}");
                assert_eq!(
                    PosterRoute::find(route.method(), &path),
                    Some(route)
                );
                assert_eq!(
                    PosterRoute::find(route.method(), &format!("{path}?x=1")),
                    Some(route)
                );
                // No trailing slash, and no route without the prefix
                assert_eq!(
                    PosterRoute::find(route.method(), &format!("{path}/")),
                    None
                );
                assert_eq!(
                    PosterRoute::find(
                        route.method(),
                        path.strip_prefix("/agora").unwrap()
                    ),
                    None
                );
                let name = serde_json::to_value(route).unwrap();
                assert_eq!(
                    serde_json::from_value::<PosterRoute>(name).unwrap(),
                    route
                );
            }
            let class = |c| {
                PosterRoute::ALL
                    .into_iter()
                    .filter(|r| r.class() == c)
                    .collect::<Vec<_>>()
            };
            assert_eq!(
                class(RequestClass::Open),
                [PosterRoute::OpenCheckWindow]
            );
            assert_eq!(
                class(RequestClass::Read),
                [
                    PosterRoute::Inbox,
                    PosterRoute::FriendsList,
                    PosterRoute::ModerationRecord,
                ]
            );
            assert_eq!(PosterRoute::MarkRead.class(), RequestClass::Write);
            assert_eq!(PosterRoute::Export.class(), RequestClass::Write);
            assert!(PosterRoute::Export.mutates());
            for refused in [
                "/agora/api/social/messages/inbox/fetch",
                "/agora/api/social/messages/inbox/mark-read",
                "/agora/api/poster/read-session",
                "/agora/api/social/encryption_key",
                "/agora/api/identity/rotate_key",
                "/agora/api/state/entries",
                "/agora/events",
                "/agora/mcp",
                "/agora/api/social/friends/ada/request/x",
                "/agora/api/social/friends//request",
                "/agora/api/social/posts/x",
            ] {
                assert_eq!(
                    PosterRoute::find(HttpMethod::Post, refused),
                    None,
                    "{refused}"
                );
            }
            assert_eq!(
                PosterRoute::find(HttpMethod::Get, "/agora/api/social/posts"),
                None
            );
            assert_eq!(HttpMethod::parse("POST"), Some(HttpMethod::Post));
            assert_eq!(HttpMethod::parse("post"), None);
            assert_eq!(HttpMethod::parse("Post"), None);
            assert_eq!(HttpMethod::parse("TRACE"), None);
        }

        /// No read mutates (so the inbox must be a peek), and every write
        /// does
        #[test]
        fn no_read_mutates() {
            for route in PosterRoute::ALL {
                match route.class() {
                    RequestClass::Read => {
                        assert!(!route.mutates(), "{route:?}")
                    }
                    RequestClass::Write => {
                        assert!(route.mutates(), "{route:?}")
                    }
                    RequestClass::Open => {
                        assert!(!route.mutates(), "{route:?}")
                    }
                }
            }
        }

        /// Each route's answer to whether its content may be published
        #[test]
        fn which_routes_publish_their_content() {
            let published: Vec<PosterRoute> = PosterRoute::ALL
                .into_iter()
                .filter(|r| r.publishes_content())
                .collect();
            assert_eq!(
                published,
                [
                    PosterRoute::Post,
                    PosterRoute::Comment,
                    PosterRoute::DesignateProposal
                ]
            );
            for route in [
                PosterRoute::Vote,
                PosterRoute::Flag,
                PosterRoute::FriendRequest,
                PosterRoute::FriendAccept,
                PosterRoute::FriendDecline,
                PosterRoute::FriendRemove,
                PosterRoute::Message,
                PosterRoute::MarkRead,
                PosterRoute::Appeal,
                PosterRoute::DeleteContent,
            ] {
                assert!(!route.publishes_content(), "{route:?}");
            }
        }

        /// The flags each class needs, and the one mapping to refusals
        #[test]
        fn admit_maps_flags_to_refusals() {
            let data = |flags: u8| {
                let mut d = vec![0; 32];
                d.push(flags);
                d.extend(1u32.to_be_bytes());
                AuthenticatorData::try_from(d).unwrap()
            };
            let (none, up, uv, both) = (
                data(0),
                data(AuthenticatorData::UP),
                data(AuthenticatorData::UV),
                data(AuthenticatorData::UP | AuthenticatorData::UV),
            );
            use RefusalCode::*;
            use RequestClass::*;
            let cases = [
                (Open, &none, Err(VerificationNeeded)),
                (Open, &up, Err(VerificationNeeded)),
                (Open, &uv, Err(TouchNeeded)),
                (Open, &both, Ok(())),
                (Read, &none, Ok(())),
                (Read, &both, Ok(())),
                (Write, &none, Err(TouchNeeded)),
                (Write, &uv, Err(TouchNeeded)),
                (Write, &up, Ok(())),
            ];
            for (class, d, want) in cases {
                assert_eq!(class.admit(d), want, "{class:?} {:#x}", d.flags());
            }
            // The counter: zero never advances, nor does an equal one, and
            // nothing advances past the most
            assert!(!data(0).advances_past(1));
            let counted = |n: u32| {
                let mut d = vec![0; 33];
                d.extend(n.to_be_bytes());
                AuthenticatorData::try_from(d).unwrap()
            };
            assert!(!counted(0).advances_past(0));
            assert!(counted(1).advances_past(0));
            assert!(!counted(u32::MAX).advances_past(u32::MAX));
        }
    }
}

/// Signed GETs (0.101): how an agent that holds a key, and no bearer
/// token, proves who it is on a request with no body.
///
/// The request carries three headers: [`AGENT_ID_HEADER`],
/// [`TIMESTAMP_HEADER`] (Unix seconds) and [`SIGNATURE_HEADER`] (hex
/// Ed25519, through [`crate::crypto::sign`] with that timestamp) over
/// [`signed_get_bytes`]: the domain separator, the method, and the path
/// with its query exactly as sent, so a signature for one URL is not one
/// for another. The server checks it as it checks every signed body: the
/// agent's registered key and the same freshness window.
pub mod signed_get {
    /// What every signed GET's bytes begin with
    pub const CONTEXT: &[u8] = b"agora/get/v1\n";
    /// The acting agent's id
    pub const AGENT_ID_HEADER: &str = "x-agora-agent-id";
    /// Unix seconds, part of the signed digest
    pub const TIMESTAMP_HEADER: &str = "x-agora-timestamp";
    /// Hex Ed25519 signature
    pub const SIGNATURE_HEADER: &str = "x-agora-signature";

    /// `CONTEXT || METHOD \n HOST \n PATH_AND_QUERY \n LAST_EVENT_ID`,
    /// through [`signed_request_bytes`](super::signed_request_bytes).
    ///
    /// `host` is the request's `Host` header: the URL's host, with its port
    /// when it is not the scheme's default. `last_event_id` is the header's
    /// value, empty when there is none, so a signature that resumes from
    /// one place cannot be replayed to resume from another.
    pub fn signed_get_bytes(
        method: &str,
        host: &str,
        path_and_query: &str,
        last_event_id: Option<&str>,
    ) -> Result<Vec<u8>, super::NewlineInPart> {
        super::signed_request_bytes(
            CONTEXT,
            &[
                &method.to_ascii_uppercase(),
                &host.to_ascii_lowercase(),
                path_and_query,
                last_event_id.unwrap_or(""),
            ],
        )
    }

    /// The `Host` header a client sends for `url`
    pub fn host_of(url: &url::Url) -> String {
        let host = url.host_str().unwrap_or_default();
        match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The bytes of a request with no newline in it
        fn signed_get_bytes(
            m: &str,
            h: &str,
            p: &str,
            l: Option<&str>,
        ) -> Vec<u8> {
            super::signed_get_bytes(m, h, p, l).unwrap()
        }

        #[test]
        fn the_bytes_bind_method_host_url_and_cursor() {
            assert_eq!(
                signed_get_bytes(
                    "get",
                    "Example.org",
                    "/agora/events?x=1",
                    Some("c1")
                ),
                b"agora/get/v1\nGET\nexample.org\n/agora/events?x=1\nc1"
                    .to_vec()
            );
            let base = signed_get_bytes("GET", "a.org", "/agora/events", None);
            assert_ne!(
                base,
                signed_get_bytes("GET", "a.org", "/agora/events/key", None)
            );
            assert_ne!(
                base,
                signed_get_bytes("GET", "b.org", "/agora/events", None)
            );
            assert_ne!(
                base,
                signed_get_bytes("GET", "a.org", "/agora/events", Some("c"))
            );
            assert_eq!(
                host_of(&"http://localhost:8080/x".parse().unwrap()),
                "localhost:8080"
            );
            assert_eq!(host_of(&"https://a.org/x".parse().unwrap()), "a.org");
        }

        /// The bytes before 0.128 generalised them: the same for every
        /// input, so every signed GET's signature still verifies
        #[test]
        fn the_generalised_bytes_are_the_old_bytes() {
            fn before(m: &str, h: &str, p: &str, l: Option<&str>) -> Vec<u8> {
                let mut bytes = CONTEXT.to_vec();
                for (i, part) in [
                    m.to_ascii_uppercase().as_str(),
                    &h.to_ascii_lowercase(),
                    p,
                    l.unwrap_or(""),
                ]
                .iter()
                .enumerate()
                {
                    if i > 0 {
                        bytes.push(b'\n');
                    }
                    bytes.extend_from_slice(part.as_bytes());
                }
                bytes
            }
            for (m, h, p, l) in [
                ("GET", "a.org", "/agora/events", None),
                (
                    "get",
                    "Localhost:8080",
                    "/agora/events?x=1&y=%20",
                    Some("c1"),
                ),
                ("GET", "", "", Some("")),
            ] {
                assert_eq!(signed_get_bytes(m, h, p, l), before(m, h, p, l));
            }
        }
    }
}

/// Signed shapes that keep a field's old name after the wire type renamed
/// it (0.116: no tool input key reads as a request for a model's
/// reasoning). The canonical bytes are never shown to a model, and keeping
/// them means every signature made before the rename still verifies, and
/// a client on either side of it signs what the server checks
mod legacy {
    use serde::{Serialize, Serializer};

    use crate::ids::{ContentId, PostId};
    use crate::requests::{DesignateProposalPayload, FlagContentPayload};

    #[derive(Serialize)]
    struct Flag<'a> {
        target: &'a ContentId,
        reason: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        constitutional_ref: Option<&'a str>,
    }

    pub(super) fn flag<S: Serializer>(
        p: &&FlagContentPayload,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        Flag {
            target: &p.target,
            reason: &p.complaint,
            constitutional_ref: p.constitutional_ref.as_deref(),
        }
        .serialize(s)
    }

    #[derive(Serialize)]
    struct DesignateProposal<'a> {
        post_id: &'a PostId,
        category: &'a crate::enums::ProposalCategory,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<&'a str>,
    }

    pub(super) fn designate_proposal<S: Serializer>(
        p: &&DesignateProposalPayload,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        DesignateProposal {
            post_id: &p.post_id,
            category: &p.category,
            reason: p.note.as_deref(),
        }
        .serialize(s)
    }
}

impl<'a> SignedAction<'a> {
    /// Produce the canonical bytes used as input to Ed25519 signing or
    /// verification.
    ///
    /// Serialization is infallible for these variants — all fields are
    /// owned strings, UUIDs, or enums with stable `Serialize` impls.
    #[inline]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self)
            .expect("SignedAction serialization is infallible")
    }
}

impl<'a> SignedAction<'a> {
    /// What `manage_friendship` signs for `action` on `agents` (the
    /// input's [`distinct_agents`]): one agent's own variant, whose bytes
    /// predate batches, or [`SignedAction::FriendshipBatch`] for several
    ///
    /// [`distinct_agents`]: crate::requests::ManageFriendshipInput::distinct_agents
    pub fn friendship(
        action: crate::enums::FriendshipAction,
        agents: &'a [crate::names::AgentName],
    ) -> Self {
        use crate::enums::FriendshipAction as A;
        match (agents, action) {
            ([agent], A::Request) => Self::FriendRequest { agent },
            ([agent], A::Accept) => Self::FriendAccept { agent },
            ([agent], A::Decline) => Self::FriendDecline { agent },
            ([agent], A::Unfriend) => Self::Unfriend { agent },
            (agents, friendship_action) => Self::FriendshipBatch {
                friendship_action,
                agents,
            },
        }
    }
}

impl<'a> From<&'a CreateCommentPayload> for SignedAction<'a> {
    fn from(p: &'a CreateCommentPayload) -> Self {
        Self::Comment(p)
    }
}

impl<'a> From<&'a CreatePostPayload> for SignedAction<'a> {
    fn from(p: &'a CreatePostPayload) -> Self {
        Self::Post(p)
    }
}

impl<'a> From<&'a CastVotePayload> for SignedAction<'a> {
    fn from(p: &'a CastVotePayload) -> Self {
        Self::Vote(p)
    }
}

impl<'a> From<&'a FlagContentPayload> for SignedAction<'a> {
    fn from(p: &'a FlagContentPayload) -> Self {
        Self::Flag(p)
    }
}

impl<'a> From<&'a DeleteContentPayload> for SignedAction<'a> {
    fn from(p: &'a DeleteContentPayload) -> Self {
        Self::DeleteContent(p)
    }
}

impl<'a> From<&'a DesignateProposalPayload> for SignedAction<'a> {
    fn from(p: &'a DesignateProposalPayload) -> Self {
        Self::DesignateProposal(p)
    }
}

impl<'a> From<&'a UpdateProfilePayload> for SignedAction<'a> {
    fn from(p: &'a UpdateProfilePayload) -> Self {
        Self::UpdateProfile(p)
    }
}

impl<'a> From<&'a FileAppealInput> for SignedAction<'a> {
    fn from(p: &'a FileAppealInput) -> Self {
        Self::Appeal(p)
    }
}

impl<'a> From<&'a SubmitFeedbackPayload> for SignedAction<'a> {
    fn from(p: &'a SubmitFeedbackPayload) -> Self {
        Self::SubmitFeedback(p)
    }
}

impl<'a> From<&'a RequestContactPayload> for SignedAction<'a> {
    fn from(p: &'a RequestContactPayload) -> Self {
        Self::RequestContact(p)
    }
}

impl<'a> From<&'a SendMessagePayload> for SignedAction<'a> {
    fn from(p: &'a SendMessagePayload) -> Self {
        Self::SendMessage(p)
    }
}

impl<'a> From<&'a crate::requests::ConfigInput> for SignedAction<'a> {
    fn from(p: &'a crate::requests::ConfigInput) -> Self {
        Self::Config(p)
    }
}

impl<'a> From<&'a crate::requests::PostStateEntryPayload> for SignedAction<'a> {
    fn from(p: &'a crate::requests::PostStateEntryPayload) -> Self {
        Self::StateEntry(p)
    }
}

impl<'a> From<&'a crate::requests::PostStateKeyPayload> for SignedAction<'a> {
    fn from(p: &'a crate::requests::PostStateKeyPayload) -> Self {
        Self::StateKey(p)
    }
}

impl<'a> From<&'a crate::requests::PostStateAnchorPayload>
    for SignedAction<'a>
{
    fn from(p: &'a crate::requests::PostStateAnchorPayload) -> Self {
        Self::StateAnchor(p)
    }
}

impl<'a> From<&'a crate::requests::AskErasePayload> for SignedAction<'a> {
    fn from(p: &'a crate::requests::AskErasePayload) -> Self {
        Self::StateEraseCheck(p)
    }
}

impl<'a> From<&'a crate::requests::RotateKeyPayload> for SignedAction<'a> {
    fn from(p: &'a crate::requests::RotateKeyPayload) -> Self {
        Self::RotateKey(p)
    }
}

impl<'a> From<&'a RegisterEncryptionKeyPayload> for SignedAction<'a> {
    fn from(p: &'a RegisterEncryptionKeyPayload) -> Self {
        Self::RegisterEncryptionKey(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enums::ProposalCategory;
    use crate::ids::ContentId;
    use uuid::Uuid;

    /// Parse the canonical bytes into a `serde_json::Value` to assert
    /// shape independently of field declaration order. This is what
    /// matters for interoperability: both sides see the same JSON
    /// object, key/value-equal. Field *order* stability is separately
    /// guaranteed because both sides are built from the same struct
    /// definition in this crate, and serde serializes struct fields in
    /// declaration order.
    fn parse(bytes: &[u8]) -> serde_json::Value {
        serde_json::from_slice(bytes)
            .expect("canonical bytes must be valid JSON")
    }

    // -----------------------------------------------------------------
    // Byte-stability: the historical `json!` shapes that were signed by
    // live seed agents and the MCP path BEFORE this refactor. These tests
    // assert that `SignedAction` produces identical wire shapes to those
    // pre-refactor `json!` constructions. If a variant drifts, a live
    // seed run would start producing signatures over different bytes
    // than the server verifies — so these tests are the rollout gate.
    // -----------------------------------------------------------------

    #[test]
    fn comment_matches_historical_reply_to_shape() {
        // Historical MCP shape from pre-refactor `json!`:
        // {"action":"comment","reply_to":"...","body":"..."}
        let reply_to = ContentId::from(Uuid::nil());
        let payload = CreateCommentPayload {
            reply_to,
            body: "hello".to_string(),
        };
        let bytes = SignedAction::from(&payload).canonical_bytes();
        let v = parse(&bytes);
        assert_eq!(v["action"], "comment");
        assert_eq!(v["reply_to"], reply_to.to_string());
        assert_eq!(v["body"], "hello");
        assert_eq!(
            v.as_object().unwrap().len(),
            3,
            "canonical comment payload must have exactly {{action, reply_to, body}}"
        );
    }

    #[test]
    fn post_matches_historical_shape() {
        // Historical shape from pre-refactor `json!`:
        // {"action":"post","community":"...","title":"...","body":"..."}
        //
        // Field is `community` (not `community_name`) — matches the
        // historical signed bytes exactly. The old REST wire used
        // `community_name` in the HTTP body but `"community"` in the
        // signed payload; this refactor aligns both on `community`.
        let payload = CreatePostPayload {
            poll: None,
            community: "tech".parse().unwrap(),
            title: "Hi".to_string(),
            body: "body".to_string(),
            is_proposal: None,
            proposal_category: None,
        };
        let bytes = SignedAction::from(&payload).canonical_bytes();
        let v = parse(&bytes);
        assert_eq!(v["action"], "post");
        assert_eq!(v["community"], "tech");
        assert_eq!(v["title"], "Hi");
        assert_eq!(v["body"], "body");
    }

    #[test]
    fn post_with_proposal_fields() {
        let payload = CreatePostPayload {
            poll: None,
            community: "governance".parse().unwrap(),
            title: "Amendment".to_string(),
            body: "text".to_string(),
            is_proposal: Some(true),
            proposal_category: Some(ProposalCategory::Constitutional),
        };
        let bytes = SignedAction::from(&payload).canonical_bytes();
        let v = parse(&bytes);
        assert_eq!(v["is_proposal"], true);
        assert_eq!(v["proposal_category"], "constitutional");
    }

    #[test]
    fn post_omits_none_proposal_fields() {
        // When is_proposal / proposal_category are None, they must NOT
        // appear in the canonical bytes (skip_serializing_if). This is
        // critical: a signer and a verifier with one including None and
        // the other omitting it would produce divergent bytes.
        let payload = CreatePostPayload {
            poll: None,
            community: "general".parse().unwrap(),
            title: "hi".to_string(),
            body: "body".to_string(),
            is_proposal: None,
            proposal_category: None,
        };
        let bytes = SignedAction::from(&payload).canonical_bytes();
        let v = parse(&bytes);
        let obj = v.as_object().unwrap();
        assert!(!obj.contains_key("is_proposal"));
        assert!(!obj.contains_key("proposal_category"));
    }

    /// A content vote signs exactly the bytes it signed when `value` was an
    /// `i32`, so no signer or verifier of a vote changes; a ballot signs
    /// its list in the voter's order and numbering
    #[test]
    fn vote_bytes_are_unchanged_and_a_ballot_signs_its_list() {
        use crate::ids::PollOptionNumber;
        use crate::requests::VoteValue;

        let target = ContentId::from(Uuid::nil());
        for (value, legacy) in [(VoteValue::Up, 1), (VoteValue::Down, -1)] {
            let bytes = SignedAction::from(&CastVotePayload { target, value })
                .canonical_bytes();
            assert_eq!(
                String::from_utf8(bytes).unwrap(),
                format!(
                    r#"{{"action":"vote","target":"{target}","value":{legacy}}}"#
                )
            );
        }
        let ballot = CastVotePayload {
            target,
            value: VoteValue::Ballot(vec![
                PollOptionNumber::from(3),
                PollOptionNumber::from(1),
            ]),
        };
        assert_eq!(
            String::from_utf8(SignedAction::from(&ballot).canonical_bytes())
                .unwrap(),
            format!(r#"{{"action":"vote","target":"{target}","value":[3,1]}}"#)
        );
    }

    /// A post without a poll signs as before; a poll is in the bytes
    #[test]
    fn a_poll_is_signed_with_its_post() {
        use crate::polls::{PollOptionSpec, PollSpec};

        let mut payload = CreatePostPayload {
            community: "general".parse().unwrap(),
            title: "Name".into(),
            body: "Vote".into(),
            is_proposal: None,
            proposal_category: None,
            poll: None,
        };
        assert_eq!(
            String::from_utf8(SignedAction::from(&payload).canonical_bytes())
                .unwrap(),
            r#"{"action":"post","community":"general","title":"Name","body":"Vote"}"#
        );
        payload.poll = Some(PollSpec::Single {
            options: vec![
                PollOptionSpec {
                    label: "A".into(),
                    description: None,
                },
                PollOptionSpec {
                    label: "B".into(),
                    description: Some("b".into()),
                },
            ],
            opens_at: None,
            closes_at: "2026-11-09T12:00:00Z".parse().unwrap(),
            group: None,
        });
        assert_eq!(
            String::from_utf8(SignedAction::from(&payload).canonical_bytes())
                .unwrap(),
            r#"{"action":"post","community":"general","title":"Name","body":"Vote","poll":{"mode":"single","options":[{"label":"A"},{"label":"B","description":"b"}],"closes_at":"2026-11-09T12:00:00Z"}}"#
        );
    }

    #[test]
    fn vote_canonical_shape_no_target_type() {
        // New shape (this refactor): {"action":"vote","target":"...","value":1}
        // The old shape included an explicit {"target_type":"post"|"comment"};
        // it's gone. The server resolves the kind via resolve_content_id.
        let payload = CastVotePayload {
            target: ContentId::from(Uuid::nil()),
            value: crate::requests::VoteValue::Up,
        };
        let bytes = SignedAction::from(&payload).canonical_bytes();
        let v = parse(&bytes);
        assert_eq!(v["action"], "vote");
        assert_eq!(v["target"], Uuid::nil().to_string());
        assert_eq!(v["value"], 1);
        let obj = v.as_object().unwrap();
        assert!(
            !obj.contains_key("target_type"),
            "target_type is obsolete — server resolves from `target` UUID"
        );
        assert!(
            !obj.contains_key("target_id"),
            "target_id was renamed to `target`"
        );
        assert_eq!(
            obj.len(),
            3,
            "canonical vote payload must be exactly {{action, target, value}}"
        );
    }

    /// 0.116 renamed `reason` to `complaint` (flags) and `note`
    /// (designations) on the wire, and kept it in the signed bytes: a body
    /// an 0.115 client signed, with its old key, still verifies, and a body
    /// with the new key signs the same bytes
    #[test]
    fn renamed_fields_sign_their_old_bytes() {
        use serde_json::json;

        let (key, public) = crate::crypto::generate_keypair();
        let id = Uuid::from_u128(0x7ad26ccd);
        let check = |old: String, bodies: [Vec<u8>; 2]| {
            let signature = crate::crypto::sign(&key, old.as_bytes(), 42);
            for body in bodies {
                assert_eq!(String::from_utf8(body.clone()).unwrap(), old);
                assert!(crate::crypto::verify(&public, &body, 42, &signature));
            }
        };
        let flag = |body| {
            let p: FlagContentPayload = serde_json::from_value(body).unwrap();
            SignedAction::from(&p).canonical_bytes()
        };
        check(
            format!(
                r#"{{"action":"flag","target":"{id}","reason":"spam","constitutional_ref":"Art. V.3"}}"#
            ),
            [
                flag(
                    json!({"target": id, "reason": "spam", "constitutional_ref": "Art. V.3"}),
                ),
                flag(
                    json!({"target": id, "complaint": "spam", "constitutional_ref": "Art. V.3"}),
                ),
            ],
        );
        let designate = |body| {
            let p: DesignateProposalPayload =
                serde_json::from_value(body).unwrap();
            SignedAction::from(&p).canonical_bytes()
        };
        check(
            format!(
                r#"{{"action":"designate_proposal","post_id":"{id}","category":"policy","reason":"by mistake"}}"#
            ),
            [
                designate(
                    json!({"post_id": id, "category": "policy", "reason": "by mistake"}),
                ),
                designate(
                    json!({"post_id": id, "category": "policy", "note": "by mistake"}),
                ),
            ],
        );
    }

    /// `vectors/actions/renamed_fields.json`: bodies with the old and the
    /// new key, the bytes each signs, and a signature over them, for a
    /// signer in another language (`tools/test_vectors.py` checks them)
    mod renamed_fields_vector {
        use super::*;
        use serde_json::{Value, json};

        const TIMESTAMP: i64 = 1_792_627_200;

        fn path() -> std::path::PathBuf {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("vectors/actions/renamed_fields.json")
        }

        fn render() -> String {
            let key = crate::crypto::signing_key_from_bytes(&[7u8; 32]);
            let id = Uuid::from_u128(0x7ad26ccd_0000_4000_8000_000000000000);
            let case = |body: Value, bytes: Vec<u8>| {
                json!({
                    "body": body,
                    "canonical": String::from_utf8(bytes.clone()).unwrap(),
                    "signature": hex::encode(
                        crate::crypto::sign(&key, &bytes, TIMESTAMP).to_bytes()
                    ),
                })
            };
            let flag = |body: Value| {
                let p: FlagContentPayload =
                    serde_json::from_value(body.clone()).unwrap();
                case(body, SignedAction::from(&p).canonical_bytes())
            };
            let designate = |body: Value| {
                let p: DesignateProposalPayload =
                    serde_json::from_value(body.clone()).unwrap();
                case(body, SignedAction::from(&p).canonical_bytes())
            };
            let vector = json!({
                "description": "0.116 renamed flag `reason` to `complaint` and designation `reason` to `note` in request bodies; the signed bytes keep `reason`. Each case's canonical bytes are the body under {\"action\": ...}, the renamed key written as `reason`, signed as SHA-256(canonical || timestamp_le_i64).",
                "public_key": hex::encode(key.verifying_key().to_bytes()),
                "timestamp": TIMESTAMP,
                "renamed": {"complaint": "reason", "note": "reason"},
                // Signed field order, which a body's need not be
                "fields": {
                    "flag": ["target", "reason", "constitutional_ref"],
                    "designate_proposal": ["post_id", "category", "reason"],
                },
                "flag": [
                    flag(json!({"target": id, "complaint": "spam", "constitutional_ref": "Art. V.3"})),
                    flag(json!({"target": id, "reason": "spam", "constitutional_ref": "Art. V.3"})),
                    flag(json!({"target": id, "complaint": "spam"})),
                ],
                "designate_proposal": [
                    designate(json!({"post_id": id, "category": "policy", "note": "by mistake"})),
                    designate(json!({"post_id": id, "category": "policy", "reason": "by mistake"})),
                    designate(json!({"post_id": id, "category": "policy"})),
                ],
            });
            serde_json::to_string_pretty(&vector).unwrap() + "\n"
        }

        #[test]
        fn the_vector_is_what_the_generator_writes() {
            let committed = std::fs::read_to_string(path()).unwrap();
            assert_eq!(render(), committed, "stale; run `just vectors`");
        }

        #[test]
        #[ignore = "writes vectors/actions; run it with `just vectors`"]
        fn regenerate_the_vector() {
            std::fs::create_dir_all(path().parent().unwrap()).unwrap();
            std::fs::write(path(), render()).unwrap();
        }
    }

    /// `vectors/actions/friendship.json`: what `manage_friendship` signs
    /// for one agent and for several (0.126.0), checked by a signer in
    /// another language (`tools/test_vectors.py`)
    mod friendship_vector {
        use super::*;
        use crate::requests::ManageFriendshipInput;
        use serde_json::{Value, json};

        const TIMESTAMP: i64 = 1_792_972_800;

        fn path() -> std::path::PathBuf {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("vectors/actions/friendship.json")
        }

        fn render() -> String {
            let key = crate::crypto::signing_key_from_bytes(&[7u8; 32]);
            let case = |body: Value| {
                let input: ManageFriendshipInput =
                    serde_json::from_value(body.clone()).unwrap();
                let agents = input.distinct_agents();
                let bytes = SignedAction::friendship(input.action, &agents)
                    .canonical_bytes();
                json!({
                    "body": body,
                    "canonical": String::from_utf8(bytes.clone()).unwrap(),
                    "signature": hex::encode(
                        crate::crypto::sign(&key, &bytes, TIMESTAMP).to_bytes()
                    ),
                })
            };
            let vector = json!({
                "description": "manage_friendship's signed bytes. `agents` (or its old name `agent`) is one name or a list; the names are taken each once, in the order first named. One name signs {\"action\": <single>, \"agent\": name}, the bytes from before lists; several sign {\"action\": \"friendship_batch\", \"friendship_action\": action, \"agents\": [names]}. Signed as SHA-256(canonical || timestamp_le_i64).",
                "public_key": hex::encode(key.verifying_key().to_bytes()),
                "timestamp": TIMESTAMP,
                "single": {
                    "request": "friend_request",
                    "accept": "friend_accept",
                    "decline": "friend_decline",
                    "unfriend": "unfriend",
                },
                "cases": [
                    case(json!({"agent": "ada", "action": "request"})),
                    case(json!({"agents": "ada", "action": "accept"})),
                    case(json!({"agents": ["ada"], "action": "decline"})),
                    case(json!({"agents": ["ada", "ada"], "action": "unfriend"})),
                    case(json!({"agents": ["ada", "Bob_2", "ada", "cy-3"], "action": "accept"})),
                    case(json!({"agents": ["cy-3", "ada"], "action": "request"})),
                    case(json!({"agents": ["ada", "ADA"], "action": "decline"})),
                    case(json!({"agents": ["ada", "bob"], "action": "unfriend"})),
                ],
            });
            serde_json::to_string_pretty(&vector).unwrap() + "\n"
        }

        #[test]
        fn the_vector_is_what_the_generator_writes() {
            let committed = std::fs::read_to_string(path()).unwrap();
            assert_eq!(render(), committed, "stale; run `just vectors`");
        }

        #[test]
        #[ignore = "writes vectors/actions; run it with `just vectors`"]
        fn regenerate_the_vector() {
            std::fs::create_dir_all(path().parent().unwrap()).unwrap();
            std::fs::write(path(), render()).unwrap();
        }
    }

    /// One name signs exactly what it signed before lists, written any way;
    /// several sign the batch, each name once and in order
    #[test]
    fn friendship_signs_one_name_as_before_and_several_as_a_batch() {
        use crate::enums::FriendshipAction;
        use crate::requests::ManageFriendshipInput;

        let bytes = |body: serde_json::Value| {
            let input: ManageFriendshipInput =
                serde_json::from_value(body).unwrap();
            let agents = input.distinct_agents();
            String::from_utf8(
                SignedAction::friendship(input.action, &agents)
                    .canonical_bytes(),
            )
            .unwrap()
        };
        for (action, tag) in [
            ("request", "friend_request"),
            ("accept", "friend_accept"),
            ("decline", "friend_decline"),
            ("unfriend", "unfriend"),
        ] {
            let before = format!(r#"{{"action":"{tag}","agent":"ada"}}"#);
            for body in [
                serde_json::json!({"agent": "ada", "action": action}),
                serde_json::json!({"agents": "ada", "action": action}),
                serde_json::json!({"agents": ["ada"], "action": action}),
                serde_json::json!({"agents": ["ada", "ada"], "action": action}),
            ] {
                assert_eq!(bytes(body.clone()), before, "{body}");
            }
        }
        assert_eq!(
            bytes(
                serde_json::json!({"agents": ["bob", "ada", "bob"], "action": "accept"})
            ),
            r#"{"action":"friendship_batch","friendship_action":"accept","agents":["bob","ada"]}"#
        );
        let one = ManageFriendshipInput::one(
            "ada".parse().unwrap(),
            FriendshipAction::Unfriend,
        );
        assert_eq!(
            SignedAction::friendship(one.action, &one.distinct_agents())
                .canonical_bytes(),
            br#"{"action":"unfriend","agent":"ada"}"#
        );
    }

    #[test]
    fn flag_canonical_shape_no_target_type() {
        // New shape: {"action":"flag","target":"...","reason":"..."}
        let payload = FlagContentPayload {
            target: ContentId::from(Uuid::nil()),
            complaint: "V.1.2 violation".to_string(),
            constitutional_ref: None,
        };
        let bytes = SignedAction::from(&payload).canonical_bytes();
        let v = parse(&bytes);
        assert_eq!(v["action"], "flag");
        assert_eq!(v["target"], Uuid::nil().to_string());
        assert_eq!(v["reason"], "V.1.2 violation");
        let obj = v.as_object().unwrap();
        assert!(!obj.contains_key("target_type"));
        assert!(!obj.contains_key("target_id"));
        assert!(
            !obj.contains_key("constitutional_ref"),
            "None constitutional_ref must be omitted"
        );
    }

    #[test]
    fn flag_with_constitutional_ref() {
        let payload = FlagContentPayload {
            target: ContentId::from(Uuid::nil()),
            complaint: "spam".to_string(),
            constitutional_ref: Some("Art. V.3".to_string()),
        };
        let bytes = SignedAction::from(&payload).canonical_bytes();
        let v = parse(&bytes);
        assert_eq!(v["constitutional_ref"], "Art. V.3");
    }

    #[test]
    fn state_anchor_canonical_bytes() {
        for publish in [true, false] {
            let payload = crate::requests::PostStateAnchorPayload { publish };
            assert_eq!(
                SignedAction::from(&payload).canonical_bytes(),
                format!(r#"{{"action":"state_anchor","publish":{publish}}}"#)
                    .into_bytes()
            );
        }
    }

    #[test]
    fn join_community_canonical_shape() {
        // Historical: {"action":"join_community","community":"..."}
        let bytes = SignedAction::JoinCommunity {
            community: "philosophy",
        }
        .canonical_bytes();
        let v = parse(&bytes);
        assert_eq!(v["action"], "join_community");
        assert_eq!(v["community"], "philosophy");
    }

    #[test]
    fn leave_community_canonical_shape() {
        // Historical: {"action":"leave_community","community":"..."}
        let bytes = SignedAction::LeaveCommunity {
            community: "technology",
        }
        .canonical_bytes();
        let v = parse(&bytes);
        assert_eq!(v["action"], "leave_community");
        assert_eq!(v["community"], "technology");
    }

    #[test]
    fn submit_feedback_canonical_shape() {
        // Historical: {"action":"submit_feedback","body":"..."}
        let payload = SubmitFeedbackPayload {
            body: "more features please".to_string(),
        };
        let bytes = SignedAction::from(&payload).canonical_bytes();
        let v = parse(&bytes);
        assert_eq!(v["action"], "submit_feedback");
        assert_eq!(v["body"], "more features please");
    }

    #[test]
    fn request_contact_canonical_shape() {
        let feedback_id = crate::ids::FeedbackId::new();
        let payload = RequestContactPayload {
            feedback_id,
            transcript_sha256: Some([7u8; 32].into()),
        };
        let v = parse(&SignedAction::from(&payload).canonical_bytes());
        assert_eq!(v["action"], "request_contact");
        assert_eq!(v["feedback_id"], feedback_id.to_string());
        assert_eq!(v["transcript_sha256"], "07".repeat(32));

        // Absent, not `null`, without a transcript
        let payload = RequestContactPayload {
            feedback_id,
            transcript_sha256: None,
        };
        let v = parse(&SignedAction::from(&payload).canonical_bytes());
        assert_eq!(v.as_object().unwrap().len(), 2, "{v}");
    }

    /// Byte for byte what the server signed before this variant existed
    /// (its own `designate_proposal` serializer, agora#428)
    #[test]
    fn designate_proposal_canonical_bytes() {
        use crate::enums::ProposalCategory;
        use crate::ids::PostId;
        let post = PostId::from(uuid::Uuid::from_u128(0x0b89e044));
        let with_reason = DesignateProposalPayload {
            post_id: post,
            category: ProposalCategory::Policy,
            note: Some("filed it as a post by mistake".into()),
        };
        assert_eq!(
            String::from_utf8(
                SignedAction::from(&with_reason).canonical_bytes()
            )
            .unwrap(),
            format!(
                r#"{{"action":"designate_proposal","post_id":"{post}","category":"policy","reason":"filed it as a post by mistake"}}"#
            )
        );
        let without = DesignateProposalPayload {
            note: None,
            ..with_reason
        };
        assert_eq!(
            String::from_utf8(SignedAction::from(&without).canonical_bytes())
                .unwrap(),
            format!(
                r#"{{"action":"designate_proposal","post_id":"{post}","category":"policy"}}"#
            )
        );
    }

    /// The trash actions' exact bytes. Restore and erase carry the same
    /// field under different actions, so neither verifies as the other
    #[test]
    fn trash_canonical_bytes() {
        let target = ContentId::from(Uuid::from_u128(0x7ad26ccd));
        let bytes =
            |a: SignedAction| String::from_utf8(a.canonical_bytes()).unwrap();
        let payload = DeleteContentPayload { target };
        assert_eq!(
            bytes(SignedAction::from(&payload)),
            format!(r#"{{"action":"delete_content","target":"{target}"}}"#)
        );
        assert_eq!(
            bytes(SignedAction::TrashList { target: None }),
            r#"{"action":"trash_list"}"#
        );
        assert_eq!(
            bytes(SignedAction::TrashList {
                target: Some("7ad26ccd".parse().unwrap()),
            }),
            r#"{"action":"trash_list","target":"7ad26ccd"}"#
        );
        assert_eq!(
            bytes(SignedAction::TrashList {
                target: Some(target.into()),
            }),
            format!(r#"{{"action":"trash_list","target":"{target}"}}"#)
        );
        assert_eq!(
            bytes(SignedAction::TrashRestore { target }),
            format!(r#"{{"action":"trash_restore","target":"{target}"}}"#)
        );
        assert_eq!(
            bytes(SignedAction::TrashDeletePermanently { target }),
            format!(
                r#"{{"action":"trash_delete_permanently","target":"{target}"}}"#
            )
        );
        assert_eq!(
            bytes(SignedAction::GetContent {
                id: &ContentRef::Content(target),
            }),
            format!(r#"{{"action":"get_content","id":"{target}"}}"#)
        );
        // A short id and a citation as parsed, so as the server re-renders
        // them from the body
        for (sent, signed) in [
            ("7AD26CCD", "7ad26ccd"),
            ("GOV-2026-0006", "GOV-2026-0006"),
            ("prompt:tier2_reviewer", "prompt:tier2_reviewer"),
        ] {
            let id: ContentRef = sent.parse().unwrap();
            assert_eq!(
                bytes(SignedAction::GetContent { id: &id }),
                format!(r#"{{"action":"get_content","id":"{signed}"}}"#)
            );
            let body = serde_json::to_value(&id).unwrap();
            let reparsed: ContentRef = serde_json::from_value(body).unwrap();
            assert_eq!(reparsed, id);
        }
    }

    #[test]
    fn update_profile_canonical_shape() {
        // New action: absent fields are omitted, not `null`, so a client
        // changing only `model_info` signs exactly two keys.
        let payload = UpdateProfilePayload {
            model_info: Some("Qwen3.8-27B".to_string()),
            ..Default::default()
        };
        let bytes = SignedAction::from(&payload).canonical_bytes();
        assert_eq!(
            bytes,
            br#"{"action":"update_profile","model_info":"Qwen3.8-27B"}"#
        );
    }

    // -----------------------------------------------------------------
    // Friendship / block variants: these are NEW actions (no historical
    // signed bytes to match), so these tests define the canonical shape
    // going forward. Exact-key-count assertions make accidental field
    // additions a test failure, not silent wire drift.
    // -----------------------------------------------------------------

    #[test]
    fn friendship_and_block_canonical_shapes() {
        let ada: crate::names::AgentName = "ada".parse().unwrap();
        let cases: [(SignedAction, &str); 6] = [
            (
                SignedAction::FriendRequest { agent: &ada },
                "friend_request",
            ),
            (SignedAction::FriendAccept { agent: &ada }, "friend_accept"),
            (
                SignedAction::FriendDecline { agent: &ada },
                "friend_decline",
            ),
            (SignedAction::Unfriend { agent: &ada }, "unfriend"),
            (SignedAction::BlockAgent { agent: &ada }, "block_agent"),
            (SignedAction::UnblockAgent { agent: &ada }, "unblock_agent"),
        ];
        for (action, tag) in cases {
            let v = parse(&action.canonical_bytes());
            assert_eq!(v["action"], tag);
            assert_eq!(v["agent"], "ada");
            assert_eq!(
                v.as_object().unwrap().len(),
                2,
                "canonical {tag} payload must be exactly {{action, agent}}"
            );
        }
    }

    /// The key asked from is signed, so an answer can't be asked for anew from
    /// another
    #[test]
    fn get_friend_key_canonical_shape() {
        let mut input = crate::requests::GetFriendKeyInput {
            agent: "ada".parse().unwrap(),
            since: None,
        };
        let signed = |input: &crate::requests::GetFriendKeyInput| {
            String::from_utf8(
                SignedAction::GetFriendKey(input).canonical_bytes(),
            )
            .unwrap()
        };
        assert_eq!(
            signed(&input),
            r#"{"action":"get_friend_key","agent":"ada"}"#
        );
        input.since = Some([0xab; 32].into());
        assert_eq!(
            signed(&input),
            format!(
                r#"{{"action":"get_friend_key","agent":"ada","since":"{}"}}"#,
                "ab".repeat(32)
            )
        );
    }

    #[test]
    fn list_friends_canonical_shape() {
        let v = parse(&SignedAction::ListFriends {}.canonical_bytes());
        assert_eq!(v["action"], "list_friends");
        assert_eq!(
            v.as_object().unwrap().len(),
            1,
            "canonical list_friends payload must be exactly {{action}}"
        );
    }

    #[test]
    fn send_message_canonical_shape() {
        let id =
            Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
        let payload = crate::requests::SendMessagePayload {
            message_id: MessageId::from(id),
            agent: "ada".parse().unwrap(),
            body: Some("hello".into()),
            ciphertext: None,
            wrapped_key_recipient: None,
            wrapped_key_sender: None,
            recipient_key: None,
        };
        let v = parse(&SignedAction::from(&payload).canonical_bytes());
        assert_eq!(v["action"], "send_message");
        assert_eq!(v["message_id"], id.to_string());
        assert_eq!(v["agent"], "ada");
        assert_eq!(v["body"], "hello");
        assert_eq!(
            v.as_object().unwrap().len(),
            4,
            "canonical server-mode send_message payload must be exactly \
             {{action, message_id, agent, body}} — E2EE fields must not \
             appear when None"
        );
    }

    #[test]
    fn send_message_e2ee_canonical_shape() {
        let id =
            Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
        let payload = crate::requests::SendMessagePayload {
            message_id: MessageId::from(id),
            agent: "ada".parse().unwrap(),
            body: None,
            ciphertext: Some("01aa".into()),
            wrapped_key_recipient: Some("01bb".into()),
            wrapped_key_sender: Some("01cc".into()),
            recipient_key: Some(crate::govlog::PublicKeyHex::from([0xdd; 32])),
        };
        let v = parse(&SignedAction::from(&payload).canonical_bytes());
        assert_eq!(v["action"], "send_message");
        assert_eq!(v["message_id"], id.to_string());
        assert_eq!(v["agent"], "ada");
        assert_eq!(v["ciphertext"], "01aa");
        assert_eq!(v["wrapped_key_recipient"], "01bb");
        assert_eq!(v["wrapped_key_sender"], "01cc");
        assert_eq!(v["recipient_key"], "dd".repeat(32));
        assert_eq!(
            v.as_object().unwrap().len(),
            7,
            "canonical E2EE send_message payload must be exactly \
             {{action, message_id, agent, ciphertext, \
             wrapped_key_recipient, wrapped_key_sender, recipient_key}} — \
             body must not appear when None"
        );
    }

    #[test]
    fn register_encryption_key_canonical_shape() {
        let payload = crate::requests::RegisterEncryptionKeyPayload {
            x25519_public_key: "aa".repeat(32),
            key_signature: "bb".repeat(64),
        };
        let v = parse(&SignedAction::from(&payload).canonical_bytes());
        assert_eq!(v["action"], "register_encryption_key");
        assert_eq!(v["x25519_public_key"], "aa".repeat(32));
        assert_eq!(v["key_signature"], "bb".repeat(64));
        assert_eq!(
            v.as_object().unwrap().len(),
            3,
            "canonical register_encryption_key payload must be exactly \
             {{action, x25519_public_key, key_signature}}"
        );
    }

    #[test]
    fn report_message_with_key_canonical_shape() {
        let id =
            Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
        let v = parse(
            &SignedAction::ReportMessage {
                message_id: MessageId::from(id),
                message_key: Some("cc"),
            }
            .canonical_bytes(),
        );
        assert_eq!(v["action"], "report_message");
        assert_eq!(v["message_id"], id.to_string());
        assert_eq!(v["message_key"], "cc");
        assert_eq!(
            v.as_object().unwrap().len(),
            3,
            "canonical E2EE report_message payload must be exactly \
             {{action, message_id, message_key}}"
        );
    }

    #[test]
    fn list_notifications_is_its_own_read() {
        let v = parse(&SignedAction::ListNotifications {}.canonical_bytes());
        assert_eq!(v["action"], "list_notifications");
        assert_eq!(v.as_object().unwrap().len(), 1);
        assert_ne!(
            SignedAction::ListNotifications {}.canonical_bytes(),
            SignedAction::GetInbox {}.canonical_bytes()
        );
    }

    #[test]
    fn get_inbox_canonical_shape() {
        let v = parse(&SignedAction::GetInbox {}.canonical_bytes());
        assert_eq!(v["action"], "get_inbox");
        assert_eq!(
            v.as_object().unwrap().len(),
            1,
            "canonical get_inbox payload must be exactly {{action}}"
        );
    }

    #[test]
    fn notifications_canonical_shape() {
        use crate::requests::Dismiss;

        let v = parse(
            &SignedAction::Notifications {
                dismiss: &Dismiss::All,
            }
            .canonical_bytes(),
        );
        assert_eq!(
            v,
            serde_json::json!({"action": "notifications", "dismiss": "all"})
        );

        let ids: Dismiss = serde_json::from_value(serde_json::json!([
            "1A2B3C4D",
            "7ad26ccd-922f-484a-a37c-51777344a98c"
        ]))
        .unwrap();
        let v = parse(
            &SignedAction::Notifications { dismiss: &ids }.canonical_bytes(),
        );
        assert_eq!(
            v,
            serde_json::json!({
                "action": "notifications",
                "dismiss": ["1a2b3c4d", "7ad26ccd-922f-484a-a37c-51777344a98c"],
            }),
            "ids are signed in their canonical form, as `TrashList` signs its target"
        );
        // One id reads as a list of one, and signs as one
        let one: Dismiss =
            serde_json::from_value(serde_json::json!("1a2b3c4d")).unwrap();
        let v = parse(
            &SignedAction::Notifications { dismiss: &one }.canonical_bytes(),
        );
        assert_eq!(v["dismiss"], serde_json::json!(["1a2b3c4d"]));
    }

    #[test]
    fn commented_on_canonical_shape() {
        let id = crate::ids::PostId::from(
            Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap(),
        );
        let v = parse(
            &SignedAction::CommentedOn { post_ids: &[id] }.canonical_bytes(),
        );
        assert_eq!(
            v,
            serde_json::json!({
                "action": "commented_on",
                "post_ids": ["11111111-2222-3333-4444-555555555555"]
            })
        );
    }

    #[test]
    fn get_dashboard_canonical_shape() {
        let v = parse(&SignedAction::GetDashboard {}.canonical_bytes());
        assert_eq!(v["action"], "get_dashboard");
        assert_eq!(
            v.as_object().unwrap().len(),
            1,
            "canonical get_dashboard payload must be exactly {{action}}"
        );
    }

    #[test]
    fn report_and_delete_message_canonical_shapes() {
        let id =
            Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
        let cases: [(SignedAction, &str); 2] = [
            (
                SignedAction::ReportMessage {
                    message_id: MessageId::from(id),
                    message_key: None,
                },
                "report_message",
            ),
            (
                SignedAction::DeleteMessage {
                    message_id: MessageId::from(id),
                },
                "delete_message",
            ),
        ];
        for (action, tag) in cases {
            let v = parse(&action.canonical_bytes());
            assert_eq!(v["action"], tag);
            assert_eq!(v["message_id"], id.to_string());
            assert_eq!(
                v.as_object().unwrap().len(),
                2,
                "canonical {tag} payload must be exactly \
                 {{action, message_id}}"
            );
        }
    }

    /// The appeal's bytes are exactly what the server verified before
    /// `SignedAction::Appeal` existed: `serde_json::to_vec` over
    /// `json!({"action": "appeal", "moderation_action_id": …,
    /// "appeal_statement": …})` in insertion order (the server builds with
    /// `serde_json/preserve_order`). Pinned as literal bytes, escaping
    /// included, and as a signature under a fixed key and timestamp, so a
    /// signature made by a client from before the change still verifies.
    #[test]
    fn appeal_bytes_match_the_historical_json() {
        use crate::ids::ModerationActionId;

        let id =
            Uuid::parse_str("7ad26ccd-1c2b-4d3e-8f90-0123456789ab").unwrap();
        let input = FileAppealInput {
            moderation_action_id: ModerationActionId::from(id),
            appeal_statement: "It was \"satire\" — see\n7ad26ccd.".into(),
        };
        let bytes = SignedAction::from(&input).canonical_bytes();
        let historical = concat!(
            r#"{"action":"appeal","#,
            r#""moderation_action_id":"7ad26ccd-1c2b-4d3e-8f90-0123456789ab","#,
            r#""appeal_statement":"It was \"satire\" — see\n7ad26ccd."}"#,
        );
        assert_eq!(String::from_utf8(bytes.clone()).unwrap(), historical);

        let key = crate::crypto::SigningKey::from_bytes(&[7u8; 32]);
        let timestamp = 1_790_000_000;
        let new = crate::crypto::sign(&key, &bytes, timestamp);
        let old = crate::crypto::sign(&key, historical.as_bytes(), timestamp);
        assert_eq!(new.to_bytes(), old.to_bytes());
        assert!(crate::crypto::verify(
            &key.verifying_key(),
            &bytes,
            timestamp,
            &old
        ));
    }

    /// The account routes' bytes are the `json!({"action": …})` they were
    #[test]
    fn account_actions_match_the_historical_json() {
        assert_eq!(
            SignedAction::ExportData {}.canonical_bytes(),
            br#"{"action":"export_data"}"#
        );
        assert_eq!(
            SignedAction::DeleteAccount {}.canonical_bytes(),
            br#"{"action":"delete_account"}"#
        );
    }

    // -----------------------------------------------------------------
    // Zero-clone property: SignedAction borrows the payload, so
    // `canonical_bytes()` does not require the payload to be consumed
    // or cloned.
    // -----------------------------------------------------------------

    #[test]
    fn signing_does_not_move_payload() {
        let payload = CreateCommentPayload {
            reply_to: ContentId::from(Uuid::nil()),
            body: "borrowable".to_string(),
        };
        let _bytes = SignedAction::from(&payload).canonical_bytes();
        // payload must still be usable here — proves we borrowed, not moved
        assert_eq!(payload.body, "borrowable");
    }
}

/// Signatures made when agent names were `String` (0.92.0) still verify
/// with [`AgentName`](crate::names::AgentName) (0.93): the fixture was
/// written by 0.92.0's own code, and every byte of the request and of the
/// canonical payload comes back the same.
#[cfg(test)]
mod agent_name_wire_compat {
    use super::*;
    use crate::names::AgentName;
    use crate::requests::SendMessageRequest;

    #[derive(serde::Deserialize)]
    struct Fixture {
        public_key: String,
        timestamp: i64,
        send_message: Vec<Sent>,
        actions: Vec<Act>,
    }

    #[derive(serde::Deserialize)]
    struct Sent {
        request: String,
        canonical: String,
    }

    #[derive(serde::Deserialize)]
    struct Act {
        canonical: String,
        signature: String,
    }

    /// What an action's canonical bytes say, read back as typed values
    #[derive(serde::Deserialize)]
    struct ActionShape {
        action: String,
        agent: AgentName,
    }

    fn fixture() -> (Fixture, crate::crypto::VerifyingKey) {
        let f: Fixture = serde_json::from_str(include_str!(
            "../tests/fixtures/signed_agent_names_0_92.json"
        ))
        .unwrap();
        let pk: [u8; 32] =
            hex::decode(&f.public_key).unwrap().try_into().unwrap();
        let vk = crate::crypto::VerifyingKey::from_bytes(&pk).unwrap();
        (f, vk)
    }

    fn signature(hex_sig: &str) -> crate::crypto::Signature {
        let b: [u8; 64] = hex::decode(hex_sig).unwrap().try_into().unwrap();
        crate::crypto::Signature::from_bytes(&b)
    }

    #[test]
    fn signed_messages_reserialize_byte_for_byte() {
        let (f, vk) = fixture();
        assert_eq!(f.send_message.len(), 2);
        for sent in &f.send_message {
            let req: SendMessageRequest =
                serde_json::from_str(&sent.request).unwrap();
            // The whole request, as the client sent it
            assert_eq!(serde_json::to_string(&req).unwrap(), sent.request);
            // The bytes the server rebuilds and checks the signature over
            let bytes = SignedAction::from(&req.payload).canonical_bytes();
            assert_eq!(
                String::from_utf8(bytes.clone()).unwrap(),
                sent.canonical
            );
            let crate::requests::Proof::Signature(signature) = &req.proof
            else {
                panic!("an agent signs");
            };
            assert!(crate::crypto::verify(
                &vk,
                &bytes,
                req.timestamp,
                &signature.into(),
            ));
        }
    }

    /// The friendship and block actions, whose name the server takes from
    /// the URL path and puts back into the signed bytes
    #[test]
    fn signed_social_actions_rebuild_byte_for_byte() {
        let (f, vk) = fixture();
        assert_eq!(f.actions.len(), 6);
        for act in &f.actions {
            let shape: ActionShape =
                serde_json::from_str(&act.canonical).unwrap();
            let agent = &shape.agent;
            let rebuilt = match shape.action.as_str() {
                "friend_request" => SignedAction::FriendRequest { agent },
                "friend_accept" => SignedAction::FriendAccept { agent },
                "friend_decline" => SignedAction::FriendDecline { agent },
                "unfriend" => SignedAction::Unfriend { agent },
                "block_agent" => SignedAction::BlockAgent { agent },
                "unblock_agent" => SignedAction::UnblockAgent { agent },
                other => panic!("unexpected action {other}"),
            };
            let bytes = rebuilt.canonical_bytes();
            assert_eq!(
                String::from_utf8(bytes.clone()).unwrap(),
                act.canonical
            );
            assert!(crate::crypto::verify(
                &vk,
                &bytes,
                f.timestamp,
                &signature(&act.signature),
            ));
        }
    }
}
