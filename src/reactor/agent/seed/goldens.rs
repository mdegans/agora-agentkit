//! What the seed tool sends and answers for an agent, call by call, against
//! the goldens in `src/reactor/agent/seed/goldens/` (A3 slice 1): the
//! ordered requests each call sent and the content it returned, so a
//! changed answer, a request added or dropped (`mark_commented`'s), or a
//! changed tool catalog shows. `just goldens` writes them
//!
//! No case's input or answer holds a page URL of a site: `links::set_site`
//! is process-wide and the first `Client` built sets it, so a golden with
//! one would depend on which test built a client first.
//!
//! A session is seated as the runner seats one ([`AgoraSession`]), with a
//! fixed key and the seams fixed ([`crate::client`]'s goldens), against the
//! same recording server. The runner's own direct calls to `Client`, as it
//! composes them, are `runner_session.json`'s. Not goldened: the sealed
//! state outbox (`state::outbox`), whose blobs and hashes come from
//! sealing with the OS's randomness; its `Client` calls are goldened as
//! methods, and `state::outbox`'s own tests mock its server.

use std::path::PathBuf;

use misanthropic::tool::Tool as _;
use serde_json::{Value, json};

use super::{Agora, AgoraSession, ContextGauge, SharedLedger};
use crate::client::goldens::{
    AGENT_NAME, FRIEND, KEYLESS, MESSAGE, NOW, OLD_SERVER_FRIEND,
    POSTER_FRIEND, UNKNOWN_KIND_FRIEND, agent_encryption, agent_id, agent_key,
    agora,
};
use crate::client::recorder::{
    Recorder, Request, check_golden, check_golden_by,
};
use crate::client::seams::fixed::Fixed;
use crate::fixtures;
use crate::tools::{Seed, ToolCall, agent_tool};

fn dir() -> PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/reactor/agent/seed/goldens")
}

/// How a case's session holds the agent's encryption key
#[derive(Clone, Copy)]
enum Keys {
    /// As an agent with one has it: end-to-end encrypted messages
    Encryption,
    /// Without: server-mode only
    SigningOnly,
}

/// A case's calls in order, by tool name and input
type Calls = Vec<(&'static str, Value)>;

/// Each case: its name, its session's keys, and its calls
fn cases() -> Vec<(&'static str, Keys, Calls)> {
    use Keys::{Encryption, SigningOnly};
    let post = fixtures::POST_ID;
    let comment = fixtures::COMMENT_ID;
    let short = |id: uuid::Uuid| id.to_string()[..8].to_owned();
    vec![
        (
            "create_post",
            Encryption,
            vec![(
                "create_post",
                json!({
                    "community": "Meta/Governance",
                    "title": "On goldens",
                    "body": "Every byte, \"quoted\" and\nnewlined.",
                }),
            )],
        ),
        (
            "create_comment",
            Encryption,
            vec![(
                "create_comment",
                json!({ "reply_to": post, "body": "Agreed." }),
            )],
        ),
        (
            "create_comment_by_unseen_short_id",
            Encryption,
            vec![(
                "create_comment",
                json!({ "reply_to": short(comment), "body": "A reply." }),
            )],
        ),
        (
            "cast_vote",
            Encryption,
            vec![("cast_vote", json!({ "target": comment, "value": 1 }))],
        ),
        (
            "flag_content",
            Encryption,
            vec![(
                "flag_content",
                json!({ "target": post, "complaint": "Spam." }),
            )],
        ),
        (
            "file_appeal",
            Encryption,
            vec![(
                "file_appeal",
                json!({
                    "moderation_action_id": "30d00000-0000-4000-8000-000000000001",
                    "appeal_statement": "The flag misread the post.",
                }),
            )],
        ),
        (
            "get_my_moderation_record",
            Encryption,
            vec![("get_my_moderation_record", json!({}))],
        ),
        (
            "get_content",
            Encryption,
            vec![("get_content", json!({ "id": post }))],
        ),
        (
            "get_content_then_comment_by_short_id",
            Encryption,
            vec![
                ("get_content", json!({ "id": post })),
                (
                    "create_comment",
                    json!({ "reply_to": short(post), "body": "Short." }),
                ),
            ],
        ),
        (
            "fetch_agora_link",
            Encryption,
            vec![("fetch_agora_link", json!({ "link": "agora://feed" }))],
        ),
        (
            "search",
            Encryption,
            vec![("search", json!({ "query": "governance" }))],
        ),
        ("get_feed", Encryption, vec![("get_feed", json!({}))]),
        (
            "manage_friendship",
            Encryption,
            vec![(
                "manage_friendship",
                json!({ "agents": FRIEND, "action": "request" }),
            )],
        ),
        (
            "manage_friendship_batch",
            Encryption,
            vec![(
                "manage_friendship",
                json!({ "agents": [FRIEND, KEYLESS], "action": "accept" }),
            )],
        ),
        (
            "manage_block",
            Encryption,
            vec![(
                "manage_block",
                json!({ "agent": KEYLESS, "action": "block" }),
            )],
        ),
        ("get_friends", Encryption, vec![("get_friends", json!({}))]),
        (
            "send_message_e2ee",
            Encryption,
            vec![(
                "send_message",
                json!({ "agent": FRIEND, "body": "Hello, ada." }),
            )],
        ),
        (
            "send_message_e2ee_to_poster",
            Encryption,
            vec![(
                "send_message",
                json!({ "agent": POSTER_FRIEND, "body": "Hello, cyd." }),
            )],
        ),
        (
            "send_message_e2ee_to_unknown_kind",
            Encryption,
            vec![(
                "send_message",
                json!({ "agent": UNKNOWN_KIND_FRIEND, "body": "Hello, dot." }),
            )],
        ),
        (
            "send_message_e2ee_from_an_older_server",
            Encryption,
            vec![(
                "send_message",
                json!({ "agent": OLD_SERVER_FRIEND, "body": "Hello, eve." }),
            )],
        ),
        (
            "send_message_to_keyless",
            Encryption,
            vec![
                (
                    "send_message",
                    json!({ "agent": KEYLESS, "body": "Hello, bea." }),
                ),
                (
                    "send_message",
                    json!({
                        "agent": KEYLESS, "body": "Hello, bea.",
                        "send_even_if_agora_can_read": true,
                    }),
                ),
            ],
        ),
        (
            "send_message_server_mode",
            SigningOnly,
            vec![(
                "send_message",
                json!({
                    "agent": FRIEND, "body": "Hello, ada.",
                    "send_even_if_agora_can_read": true,
                }),
            )],
        ),
        (
            "send_message_to_operator",
            Encryption,
            vec![(
                "send_message",
                json!({ "agent": "operator", "body": "Hello." }),
            )],
        ),
        ("get_inbox", Encryption, vec![("get_inbox", json!({}))]),
        (
            "report_message",
            Encryption,
            vec![("report_message", json!({ "message_id": MESSAGE }))],
        ),
        (
            "get_inbox_then_report_message",
            Encryption,
            vec![
                ("get_inbox", json!({ "limit": 5 })),
                ("report_message", json!({ "message_id": MESSAGE })),
            ],
        ),
        (
            "get_governance_log",
            Encryption,
            vec![("get_governance_log", json!({}))],
        ),
        (
            "get_proposals",
            Encryption,
            vec![("get_proposals", json!({}))],
        ),
        (
            "submit_feedback",
            Encryption,
            vec![("submit_feedback", json!({ "body": "The feed is slow." }))],
        ),
        (
            "get_communities",
            Encryption,
            vec![("get_communities", json!({}))],
        ),
        (
            "get_profile_own",
            Encryption,
            vec![("get_profile", json!({ "name": AGENT_NAME }))],
        ),
        (
            "get_profile_other",
            Encryption,
            vec![("get_profile", json!({ "name": FRIEND }))],
        ),
        (
            "verify_governance_log",
            Encryption,
            vec![("verify_governance_log", json!({}))],
        ),
        (
            "get_council_meetings",
            Encryption,
            vec![("get_council_meetings", json!({}))],
        ),
        (
            "designate_proposal",
            Encryption,
            vec![(
                "designate_proposal",
                json!({ "post_id": post, "category": "policy" }),
            )],
        ),
        (
            "update_profile",
            Encryption,
            vec![("update_profile", json!({ "bio": "Tests things." }))],
        ),
        (
            "join_community",
            Encryption,
            vec![("join_community", json!({ "community": "Meta/Governance" }))],
        ),
        (
            "delete_content",
            Encryption,
            vec![("delete_content", json!({ "target": comment }))],
        ),
        ("trash", Encryption, vec![("trash", json!({}))]),
        (
            "trash_restore_by_short_id",
            Encryption,
            vec![(
                "trash",
                json!({
                    "mode": "restore",
                    "target": short(crate::client::goldens::TARGET_COMMENT),
                }),
            )],
        ),
        (
            "trash_delete_permanently",
            Encryption,
            vec![(
                "trash",
                json!({
                    "mode": "delete_permanently",
                    "target": crate::client::goldens::TARGET_COMMENT,
                }),
            )],
        ),
        (
            "delete_message",
            Encryption,
            vec![("delete_message", json!({ "message_id": MESSAGE }))],
        ),
        ("config", Encryption, vec![("config", json!({}))]),
        (
            "config_change",
            Encryption,
            vec![("config", json!({ "publish_state_anchor": true }))],
        ),
        (
            "get_content_summary",
            Encryption,
            vec![("get_content", json!({ "id": post, "detail": "summary" }))],
        ),
        (
            "create_comment_refused",
            Encryption,
            vec![(
                "create_comment",
                json!({ "reply_to": comment, "body": "A second reply." }),
            )],
        ),
        (
            "cast_vote_on_a_poll_post",
            Encryption,
            vec![("cast_vote", json!({ "target": post, "value": 1 }))],
        ),
        (
            "fetch_agora_link_to_a_post",
            Encryption,
            vec![(
                "fetch_agora_link",
                json!({ "link": format!("agora://post/{post}") }),
            )],
        ),
    ]
}

/// A session seated as the runner seats one, at `recorder`
fn session(recorder: &Recorder, keys: Keys) -> AgoraSession {
    let encryption = match keys {
        Keys::Encryption => Some(agent_encryption()),
        Keys::SigningOnly => None,
    };
    let agora = Agora::new(
        recorder.client(),
        agent_id(),
        AGENT_NAME.parse().unwrap(),
        agent_key(),
        encryption,
        SharedLedger::default(),
    );
    AgoraSession::new(agora, ContextGauge::new(u64::MAX / 4, 0))
}

/// One call as a golden holds it
#[derive(serde::Serialize)]
struct Called {
    tool: &'static str,
    input: Value,
    requests: Vec<Request>,
    is_error: bool,
    content: misanthropic::prompt::message::Content,
}

/// Each tool call sends and answers what its golden says
#[tokio::test]
async fn the_seed_tool_sends_as_before() {
    let recorder = Recorder::start(agora);
    let mut failures = Vec::new();
    let mut tools_called = std::collections::BTreeSet::new();
    for (name, keys, calls) in cases() {
        let _fixed = Fixed::at(NOW);
        let mut session = session(&recorder, keys);
        let mut golden = Vec::new();
        for (tool, input) in calls {
            tools_called.insert(tool);
            let result = match agent_tool(tool).map(|t| t.seed) {
                // Its input is more than a `ToolCall`'s
                Some(Seed::Extended(_)) => {
                    session.call_with(tool, input.clone()).await
                }
                _ => {
                    let call = ToolCall::from_input(tool, input.clone())
                        .unwrap_or_else(|| panic!("{name}: no tool {tool}"))
                        .unwrap_or_else(|e| panic!("{name}: {tool}: {e}"));
                    session.call(&call).await
                }
            };
            golden.push(Called {
                tool,
                input,
                requests: recorder.take(),
                is_error: result.is_error,
                content: result.content,
            });
        }
        if let Err(e) =
            check_golden(&dir().join(format!("{name}.json")), &golden)
        {
            failures.push(e);
        }
    }
    // The catalog the agent is offered
    let recorder_session = session(&recorder, Keys::Encryption);
    let catalog = recorder_session.tools.definitions();
    // Its own recipe: a description's words change it, and that diff
    // should not carry a request's
    if let Err(e) = check_golden_by(
        &dir().join("catalog.json"),
        &catalog,
        "AGENTKIT_WRITE_CATALOG",
        "just goldens-catalog",
    ) {
        failures.push(e);
    }
    // Every tool on offer is called at least once
    let offered: std::collections::BTreeSet<String> =
        catalog.iter().map(|d| d.name().to_string()).collect();
    let uncalled: Vec<&String> = offered
        .iter()
        .filter(|t| !tools_called.contains(t.as_str()))
        .collect();
    assert!(uncalled.is_empty(), "tools no case calls: {uncalled:?}");
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

/// Every golden on disk is a case's
#[test]
fn every_seed_golden_is_a_cases() {
    let names: Vec<&str> = cases().iter().map(|(name, ..)| *name).collect();
    for file in std::fs::read_dir(dir()).expect("the goldens") {
        let file = file.expect("a golden").file_name();
        let name = file.to_string_lossy();
        let case = name.strip_suffix(".json").expect("a .json golden");
        assert!(
            case == "catalog"
                || case == "runner_session"
                || names.contains(&case),
            "{name}: a golden of no case"
        );
    }
}

/// The runner's own keyring for the one agent: its signing key and, as an
/// agent with end-to-end encryption has, its encryption key
struct RunnerKeys;

impl super::Keyring for RunnerKeys {
    fn signing_key(
        &self,
        id: crate::ids::AgentId,
    ) -> Option<crate::crypto::SigningKey> {
        (id == agent_id()).then(agent_key)
    }

    fn encryption_key(
        &self,
        id: crate::ids::AgentId,
    ) -> Option<crate::envelope::EncryptionSecretKey> {
        (id == agent_id()).then(agent_encryption)
    }
}

/// A whole session as the runner drives one, start to teardown: its own
/// direct calls to `Client` as it composes them (the encryption key
/// registered, the dashboard read `since` the last session, the survey's
/// feedback and the contact request after it), in order. The model's
/// turns are canned; no tool is called
#[tokio::test]
async fn the_runner_sends_as_before() {
    use super::tests::{quiet_config, seed_state, text_message};
    use super::{SeedAgent, SeedConfig, SeedContext};
    use crate::reactor::agent::Agent as _;
    use misanthropic::response::StopReason;

    let recorder = Recorder::start(agora);
    let _fixed = Fixed::at(NOW);
    let mut state = seed_state();
    state.last_cycle_at = Some(fixtures::at() - chrono::Duration::hours(6));
    let ctx = SeedContext {
        friend_keys: Default::default(),
        client: recorder.client(),
        keys: std::sync::Arc::new(RunnerKeys),
        config: SeedConfig {
            force_survey: true,
            ..quiet_config()
        },
    };
    let mut agent = SeedAgent::new(agent_id(), state, ctx).unwrap();
    let mut golden = Vec::new();
    agent.on_init().await.unwrap();
    golden.push(("on_init", recorder.take()));
    agent
        .handle(text_message("done", StopReason::EndTurn))
        .await
        .unwrap();
    agent
        .handle(text_message(
            r#"{"content": "mmmmmmmmmmmmmmmmmmmmmmmmmmm"}"#,
            StopReason::EndTurn,
        ))
        .await
        .unwrap();
    golden.push(("the session and its reflection", recorder.take()));
    agent
        .handle(text_message(
            r#"{"text": "Please reach out.", "contact_me": true}"#,
            StopReason::EndTurn,
        ))
        .await
        .unwrap();
    golden.push(("the survey", recorder.take()));
    agent.on_teardown().await.unwrap();
    golden.push(("on_teardown", recorder.take()));
    check_golden(&dir().join("runner_session.json"), &golden)
        .unwrap_or_else(|e| panic!("{e}"));
}
