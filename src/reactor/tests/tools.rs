//! The tool-dispatch half of the default [`Agent::handle`]: a `tool_use`
//! response is routed through the [`ToolBox`], its result seated as the next
//! user turn, and the drive continues — or, when no call progresses, stalls.
//!
//! [`Agent::handle`]: crate::reactor::Agent::handle
//! [`ToolBox`]: misanthropic::tool::ToolBox

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use misanthropic::prompt::message::{Block, Content};
use misanthropic::response::StopReason;
use misanthropic::tool::tool;
use schemars::JsonSchema;
use serde::Deserialize;

use super::*;

#[derive(Debug, Deserialize, JsonSchema)]
struct Echo {
    /// Text to echo back.
    text: String,
}

/// A tool that counts its calls and can be told to fail — so one tool exercises
/// both the progressing (`Continue`) and the no-progress (`Stalled`) branches of
/// the default `handle`. A failure returns a model-facing error, which the macro
/// renders as an `is_error` tool result.
struct CountingTool {
    calls: Arc<AtomicUsize>,
    fail: bool,
}

#[tool(name = "counting")]
impl CountingTool {
    /// Echo the text back.
    #[method]
    async fn echo(&mut self, args: Echo) -> Result<Content, Content> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            Err("tool failed".into())
        } else {
            Ok(format!("echo: {}", args.text).into())
        }
    }
}

/// An assistant response calling `name` with `input`, ended by `stop`.
fn tool_use_message(
    id: &str,
    name: &str,
    input: serde_json::Value,
    stop: StopReason,
) -> response::Message {
    serde_json::from_value(serde_json::json!({
        "id": "msg_test",
        "role": "assistant",
        "content": [{
            "type": "tool_use",
            "id": id,
            "name": name,
            "input": input,
        }],
        "model": "claude-3-5-haiku-latest",
        "stop_reason": stop_str(stop),
        "stop_sequence": null,
    }))
    .expect("valid tool_use response::Message fixture")
}

/// A `Complete` [`TestAgent`] with a [`CountingTool`] registered, alongside the
/// route the [`ToolBox`] minted for its one method — a mock scripts a `tool_use`
/// against that exact route, so the namespacing never has to be hardcoded.
fn tool_agent(calls: Arc<AtomicUsize>, fail: bool) -> (TestAgent, String) {
    let mut a = agent(Behavior::Complete, 1);
    a.tools.push_typed(CountingTool { calls, fail });
    let route = a
        .tools
        .method_names()
        .next()
        .expect("the tool registered one method")
        .to_string();
    (a, route)
}

/// A `tool_use` response is dispatched through the `ToolBox`, its result seated,
/// and the drive continues; the next (quiescent) response quiesces the agent to
/// `Complete`. The counter proves the tool actually ran.
#[tokio::test]
async fn tool_call_dispatches_and_continues() {
    let calls = Arc::new(AtomicUsize::new(0));
    let (a, route) = tool_agent(calls.clone(), false);
    let mock = MockInference::scripted([
        tool_use_message(
            "toolu_1",
            &route,
            serde_json::json!({ "text": "hi" }),
            StopReason::ToolUse,
        ),
        message(StopReason::EndTurn),
    ]);
    let mut reactor: Reactor<_, _, TestAgent> =
        Reactor::new(mock, MemStore::default(), [a]);
    let report = reactor.run().await.unwrap();

    assert_eq!(report.done, 1, "agent completed after the tool round");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "the tool was invoked once");
}

/// A `tool_use` whose dispatch fails makes no progress, so `handle` returns
/// `Stalled`; repeated, it hits the stall cap and the agent is failed. The tool
/// still ran each round.
#[tokio::test]
async fn failing_tool_call_stalls_to_cap() {
    const MAX: usize =
        Reactor::<MockInference, MemStore, TestAgent>::MAX_STALLS;
    let calls = Arc::new(AtomicUsize::new(0));
    let (a, route) = tool_agent(calls.clone(), true);
    let mock = MockInference::scripted((0..MAX).map(|i| {
        tool_use_message(
            &format!("toolu_{i}"),
            &route,
            serde_json::json!({ "text": "hi" }),
            StopReason::ToolUse,
        )
    }));
    let mut reactor: Reactor<_, _, TestAgent> =
        Reactor::new(mock, MemStore::default(), [a]);
    let report = reactor.run().await.unwrap();

    assert_eq!(report.failed, 1, "stalled to the cap");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        MAX,
        "the tool ran each stalling round"
    );
}

/// A clipped (`MaxTokens`) response is never dispatched, even when it carries a
/// well-formed `tool_use` — its arguments may be missing pieces the model never
/// got to emit. The default `handle` routes it to `on_truncate`: the tool never
/// runs, nothing is seated, and the round stalls.
#[tokio::test]
async fn truncated_tool_use_is_not_dispatched() {
    let calls = Arc::new(AtomicUsize::new(0));
    let (mut a, route) = tool_agent(calls.clone(), false);
    let seated = a.prompt.messages.len();

    let control = a
        .handle(tool_use_message(
            "toolu_1",
            &route,
            serde_json::json!({ "text": "hi" }),
            StopReason::MaxTokens,
        ))
        .await
        .unwrap();

    assert_eq!(control, Control::Stalled);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "the clipped call never ran"
    );
    assert_eq!(a.prompt.messages.len(), seated, "nothing was seated");
}

/// The text of the last message: what the model reads next.
fn tail_text(a: &TestAgent) -> String {
    let last = a.prompt.messages.last().expect("a non-empty prompt");
    assert_eq!(last.role, Role::User, "the prompt ends in a user turn");
    last.content
        .iter()
        .filter_map(|block| match block {
            Block::Text { text, .. } => Some(text.as_ref()),
            _ => None,
        })
        .collect::<Vec<&str>>()
        .join("\n")
}

/// Hand `a` a response that calls its tool but ended with `stop`, and return
/// what it is told. The call never runs, no assistant turn and no tool
/// result is seated, and the round stalls.
async fn unused_tool_call(stop: StopReason) -> String {
    let calls = Arc::new(AtomicUsize::new(0));
    let (mut a, route) = tool_agent(calls.clone(), false);
    let seated = a.prompt.messages.len();
    let budget = a.prompt.max_tokens;

    let control = a
        .handle(tool_use_message(
            "toolu_1",
            &route,
            serde_json::json!({ "text": "hi" }),
            stop,
        ))
        .await
        .unwrap();

    assert_eq!(control, Control::Stalled, "{stop:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 0, "{stop:?}: the call ran");
    assert_eq!(
        a.prompt.messages.len(),
        seated,
        "{stop:?}: no turn was seated; the note joined the user turn"
    );
    let request = serde_json::to_string(&a.prompt).unwrap();
    assert!(!request.contains("toolu_1"), "{stop:?}: {request}");
    assert!(!request.contains("tool_result"), "{stop:?}: {request}");
    assert_eq!(a.prompt.max_tokens, budget, "{stop:?}: no budget raise");
    let told = tail_text(&a);
    assert!(
        told.starts_with("start"),
        "the turn before it stands: {told}"
    );
    assert!(
        told.contains("Your previous attempt at this turn was not used"),
        "{told}"
    );
    assert!(told.contains("No tool call in it was run"), "{told}");
    told
}

/// A `schema_enforcement_failed` response is discarded whole: its call is
/// not run, and the model is told its output did not match a schema.
#[tokio::test]
async fn a_schema_failure_with_a_call_is_discarded_and_said() {
    let told = unused_tool_call(StopReason::SchemaEnforcementFailed).await;
    assert!(
        told.contains(
            "did not match the schema of a tool or of the output format \
             (stop reason `schema_enforcement_failed`), so it was discarded \
             whole"
        ),
        "{told}"
    );
    assert!(told.ends_with("Respond again, keeping to the schemas."));
}

/// A refusal can cut a call short: a refused turn's call is not run, and
/// the model is told the turn ended as a refusal.
#[tokio::test]
async fn a_refusal_with_a_call_runs_nothing_and_says_so() {
    let told = unused_tool_call(StopReason::Refusal).await;
    assert!(
        told.contains(
            "it carried a tool call but ended with stop reason `refusal`, \
             not `tool_use`"
        ),
        "{told}"
    );
}

/// A finished turn's calls never run: `end_turn` or a stop sequence (which
/// can cut a call's argument at the match) with a call in it.
#[tokio::test]
async fn a_finished_turn_with_a_call_runs_nothing_and_says_so() {
    for (stop, wire) in [
        (StopReason::EndTurn, "end_turn"),
        (StopReason::StopSequence, "stop_sequence"),
    ] {
        let told = unused_tool_call(stop).await;
        assert!(
            told.contains(&format!("ended with stop reason `{wire}`")),
            "{told}"
        );
        assert!(
            told.ends_with("If you meant to call a tool, call it again."),
            "{told}"
        );
    }
}

/// The context window clips like `max_tokens`, but a higher budget can't
/// cure it: the call is not run, the budget is not raised (asserted in
/// `unused_tool_call`), and the model is told which limit it was.
#[tokio::test]
async fn a_context_window_clip_runs_nothing_and_says_so() {
    let told = unused_tool_call(StopReason::ModelContextWindowExceeded).await;
    assert!(
        told.contains(
            "cut off because the model's context window is full (stop \
             reason `model_context_window_exceeded`)"
        ),
        "{told}"
    );
    assert!(told.ends_with("much more briefly: there is little room left."));
}

/// The stall cap bounds a model that keeps sending the same unusable turn:
/// after `MAX_STALLS` the session fails, the tool never having run. The
/// script holds exactly that many responses, so one more `infer` would
/// panic the mock.
#[tokio::test]
async fn unused_turns_stall_to_the_cap() {
    const MAX: usize =
        Reactor::<MockInference, MemStore, TestAgent>::MAX_STALLS;
    let calls = Arc::new(AtomicUsize::new(0));
    let (a, route) = tool_agent(calls.clone(), false);
    let mock = MockInference::scripted((0..MAX).map(|i| {
        tool_use_message(
            &format!("toolu_{i}"),
            &route,
            serde_json::json!({ "text": "hi" }),
            StopReason::SchemaEnforcementFailed,
        )
    }));
    let mut reactor: Reactor<_, _, TestAgent> =
        Reactor::new(mock, MemStore::default(), [a]);
    let report = reactor.run().await.unwrap();

    assert_eq!(report.failed, 1, "stalled to the cap");
    assert_eq!(report.done, 0);
    assert_eq!(calls.load(Ordering::SeqCst), 0, "no call ever ran");
}

/// A turn the model then gets right clears the stalls: one discarded turn
/// costs a round-trip, not the session.
#[tokio::test]
async fn a_discarded_turn_then_a_good_one_completes() {
    let calls = Arc::new(AtomicUsize::new(0));
    let (a, route) = tool_agent(calls.clone(), false);
    let call = |stop| {
        tool_use_message(
            "toolu_1",
            &route,
            serde_json::json!({ "text": "hi" }),
            stop,
        )
    };
    let mock = MockInference::scripted([
        call(StopReason::SchemaEnforcementFailed),
        call(StopReason::ToolUse),
        message(StopReason::EndTurn),
    ]);
    let mut reactor: Reactor<_, _, TestAgent> =
        Reactor::new(mock, MemStore::default(), [a]);
    let report = reactor.run().await.unwrap();

    assert_eq!(report.done, 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1, "only the good turn's call");
}

/// A provider that reports no stop reason still has its calls run: the
/// content is all there is to go on.
#[tokio::test]
async fn a_call_with_no_stop_reason_is_still_dispatched() {
    let calls = Arc::new(AtomicUsize::new(0));
    let (mut a, route) = tool_agent(calls.clone(), false);
    let mut call = tool_use_message(
        "toolu_1",
        &route,
        serde_json::json!({ "text": "hi" }),
        StopReason::ToolUse,
    );
    call.stop_reason = None;

    let control = a.handle(call).await.unwrap();

    assert_eq!(control, Control::Continue);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// A finished turn that leaves a server tool without a result can't be
/// seated (only an assistant continuation may follow one): it goes, with
/// the paused partial it continued, and the model is told.
#[tokio::test]
async fn a_finished_turn_with_a_server_tool_in_flight_is_dropped_whole() {
    let mut a = agent(Behavior::Complete, 1);
    let seated = a.prompt.messages.len();
    assert_eq!(a.handle(paused_message()).await.unwrap(), Control::Continue);
    assert_eq!(a.prompt.messages.len(), seated + 1, "the partial is seated");

    let control = a.handle(message(StopReason::EndTurn)).await.unwrap();

    assert_eq!(control, Control::Stalled);
    assert_eq!(a.prompt.messages.len(), seated, "the partial went too");
    let request = serde_json::to_string(&a.prompt).unwrap();
    assert!(!request.contains("srvtoolu_test"), "{request}");
    let told = tail_text(&a);
    assert!(
        told.contains(
            "it ended (stop reason `end_turn`) while a server tool call in \
             it had no result. Nothing in it was kept."
        ),
        "{told}"
    );
}

/// After a tool round the note joins the user turn that holds the round's
/// results, after them: the results still lead their turn, every pair of
/// neighbours is a legal turn order, and the next good round seats as usual.
#[tokio::test]
async fn the_note_follows_a_tool_result_turn_in_a_valid_order() {
    let calls = Arc::new(AtomicUsize::new(0));
    let (mut a, route) = tool_agent(calls.clone(), false);
    let call = |id: &str, stop| {
        tool_use_message(id, &route, serde_json::json!({ "text": "hi" }), stop)
    };
    let control = a
        .handle(call("toolu_1", StopReason::ToolUse))
        .await
        .unwrap();
    assert_eq!(control, Control::Continue);
    let seated = a.prompt.messages.len();

    let control = a
        .handle(call("toolu_2", StopReason::EndTurn))
        .await
        .unwrap();

    assert_eq!(control, Control::Stalled);
    assert_eq!(calls.load(Ordering::SeqCst), 1, "only the first call ran");
    assert_eq!(
        a.prompt.messages.len(),
        seated,
        "the note joined the results"
    );
    let last = a.prompt.messages.last().unwrap();
    assert_eq!(last.role, Role::User);
    assert!(
        matches!(last.content.first(), Some(Block::ToolResult { .. })),
        "the result leads its turn"
    );
    assert!(
        matches!(last.content.last(), Some(Block::Text { text, .. })
            if text.starts_with("Your previous attempt at this turn was not used")),
        "the note is last"
    );
    let valid = |a: &TestAgent| {
        for pair in a.prompt.messages.windows(2) {
            pair[0].may_precede(&pair[1]).expect("a legal turn order");
        }
        assert_eq!(a.prompt.messages.last().unwrap().role, Role::User);
    };
    valid(&a);
    let request = serde_json::to_string(&a.prompt).unwrap();
    assert!(!request.contains("toolu_2"), "{request}");
    assert_eq!(
        request.matches("toolu_1").count(),
        2,
        "a call and its result"
    );

    let control = a
        .handle(call("toolu_3", StopReason::ToolUse))
        .await
        .unwrap();
    assert_eq!(control, Control::Continue);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    valid(&a);
}
