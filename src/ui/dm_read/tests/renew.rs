//! The key replaced by the tap that unlocks: the prompt, what is sent, what is
//! said, and everything that can go wrong with the messages still opened
use super::super::renew::{RENEW_ASK, RENEW_ASKING_FOR, TAP_FIRST};
use super::*;
use crate::enums::DmKeyDueReason;
use crate::operator::{
    DmKeyChange, DmKeyDue, DmKeyEvent, DmKeyMade, DmKeyRenewalFailure,
    PasskeyStanding, PortalPasskey, renewal_failed_says,
};
use crate::sse::{Event, KeyNotice, SignedEvent};
use crate::ui::dm_key::DmKeyWrite;
use crate::ui::session::ApiError;

const NEW_KEY: &str = "Your messages now use a new key";

/// "Blue"'s copy of a key that is due since "Phone" was suspended, and a message
/// sealed to it
fn due() -> (PortalDmKeys, MessageSummary) {
    let mut g = generation(fixtures::at() - day());
    g.listed.rotation_due_at = Some(fixtures::at());
    let mut listing = listing_with(1, &[&g]);
    let DmCopyOpener::Passkey { passkey: blue, .. } = listing.copies[0].opener
    else {
        panic!("a passkey's");
    };
    let named = |id, nickname: &str, standing| PortalPasskey {
        id,
        nickname: nickname.to_owned(),
        created_at: fixtures::at(),
        standing,
        dm_copy_withheld: false,
    };
    let phone = OperatorPasskeyId::new();
    let since = fixtures::at();
    listing.passkeys = vec![
        named(blue, "Blue", PasskeyStanding::InEffect),
        named(phone, "Phone", PasskeyStanding::Suspended { since }),
    ];
    listing.due = vec![DmKeyDue {
        passkey: phone,
        reason: DmKeyDueReason::Suspended,
        at: since,
    }];
    (listing, sealed_to(1, &sender(), public_of(&g), "the words"))
}

fn blue(listing: &PortalDmKeys) -> OperatorPasskeyId {
    listing.passkeys[0].id
}

/// Its inbox, looked at
fn inbox(listing: PortalDmKeys, message: MessageSummary) -> FakePortal {
    let known = vec![(credential(1), blue(&listing))];
    let portal = portal(vec![message], listing);
    let mut fake = portal.0.borrow_mut();
    fake.dm_passkeys = known;
    fake.attention.visible = true;
    drop(fake);
    portal
}

fn writes(portal: &FakePortal) -> Vec<DmKeyWrite> {
    portal.0.borrow().dm_writes.clone()
}

/// The panel above the messages
fn panel(html: &str) -> &str {
    let from = html.find("<section class=\"ui-sealed\"").expect("a panel");
    let to = html[from..].find("</section>").expect("its end");
    &html[from..from + to]
}

/// With nothing listed to press, the panel's button is the way to unlock; with
/// a message that opens, that is. And a passkey the press lets in is named
#[tokio::test]
async fn the_unlock_button_is_there_only_with_no_message_to_press() {
    let (listing, message) = due();
    let empty = inbox(listing.clone(), message.clone());
    empty.0.borrow_mut().inbox_answers =
        std::iter::once(Ok(fixtures::inbox(vec![]))).collect();
    let (_h, html) = Harness::new(&empty).await;
    let top = panel(&html);
    assert!(
        top.contains("Until you unlock, new messages to you"),
        "{top}"
    );
    assert!(top.contains(&format!(">{UNLOCK}<")), "{top}");

    // Not due: Phone is back and lacks the key
    let mut back = listing;
    back.keys[0].rotation_due_at = None;
    back.due.clear();
    let mut phone = back.copies[0].clone();
    phone.id = OperatorDmCopyKeyId::new();
    if let DmCopyOpener::Passkey {
        passkey,
        credential: with,
        ..
    } = &mut phone.opener
    {
        *passkey = back.passkeys[1].id;
        *with = credential(2);
    }
    back.passkeys[1].standing = PasskeyStanding::InEffect;
    back.copies.push(phone);
    let portal = inbox(back, message);
    let (_h, html) = Harness::new(&portal).await;
    let top = panel(&html);
    assert!(
        top.contains("Your next unlock also lets “Phone” open new messages."),
        "{top}"
    );
    assert!(!top.contains("Agora's servers can read"), "{top}");
    assert!(!top.contains(&format!(">{UNLOCK}<")), "{top}");
}

/// Why the page said a replacement failed
fn reported(portal: &FakePortal) -> Vec<DmKeyRenewalFailure> {
    writes(portal)
        .iter()
        .filter_map(|w| match w {
            DmKeyWrite::AutoFailed(f) => Some(f.why),
            _ => None,
        })
        .collect()
}

/// Whether the last prompt was Agora's (its challenge) or the page's own
fn prompted_by_agora(portal: &FakePortal) -> bool {
    let fake = portal.0.borrow();
    let prompt = fake.prompts.last().expect("a prompt");
    fake.dm_taps
        .iter()
        .any(|t| t.tap()["challenge"] == prompt["challenge"])
}

fn lost() -> ApiError {
    ApiError::Status {
        status: 503,
        message: "away".into(),
        code: None,
    }
}

fn refused() -> ApiError {
    ApiError::Status {
        status: 409,
        message: "changed".into(),
        code: None,
    }
}

/// One prompt opens the messages and replaces the key; the page holds the new
/// one and can send with it; and it said why before and what happened after
#[tokio::test]
async fn one_tap_opens_and_renews() {
    let (listing, message) = due();
    let before = listing.clone();
    let portal = inbox(listing, message);
    let (mut h, html) = Harness::new(&portal).await;
    assert!(
        html.contains(
            "Until you open an encrypted message below, new messages to \
             you aren't end-to-end encrypted: Agora's servers can read them."
        ),
        "{html}"
    );
    assert!(html.contains(&format!("href=\"{HOW_PATH}\"")), "{html}");
    // Nobody gains, the cause is in the history, and the message is the button
    let top = panel(&html);
    for unsaid in ["Phone", "lets", UNLOCK] {
        assert!(!top.contains(unsaid), "{unsaid}: {top}");
    }
    assert!(portal.0.borrow().prompts.is_empty(), "asked, not prompted");

    let html = h.unlock(&portal, tap(1)).await;
    assert!(html.contains("the words"), "{html}");
    assert!(prompted_by_agora(&portal));
    let fake = portal.0.borrow();
    assert_eq!(fake.prompts.len(), 1, "one tap");
    // The page's own prompt in all but the challenge
    let mut own = unlock_options(&before);
    own["challenge"] = fake.prompts[0]["challenge"].clone();
    assert_eq!(fake.prompts[0], own);
    let [DmKeyWrite::AutoRotate(sent)] = fake.dm_writes.as_slice() else {
        panic!("{:?}", fake.dm_writes);
    };
    assert!(
        sent.assertion
            .pointer("/clientExtensionResults/prf/results")
            .is_none(),
        "no PRF result leaves the page"
    );
    // The key it replaced vouches for it, due as that was
    let poster = fixtures::portal_session(true).poster.unwrap().id;
    let live = fake.dm_keys.as_ref().unwrap().keys[0].public;
    assert_eq!(
        sent.link.links(poster, &before.keys[0].public, &live),
        Ok(())
    );
    drop(fake);
    assert!(!html.contains(NEW_KEY), "only in the history: {html}");
    assert!(html.contains(&unlocked_line(2, true)), "both held: {html}");
    let sealer = h.dom.in_scope(ScopeId::ROOT, || store().can_seal());
    let live = portal.0.borrow().dm_keys.as_ref().unwrap().keys[0].id;
    assert!(matches!(sealer, CanSeal::Ready(s) if s.key == live));
}

/// Nothing wants replacing: nothing is asked, as before
#[tokio::test]
async fn nothing_is_asked_unless_wanted_and_looked_at() {
    let (mut listing, message) = due();
    listing.keys[0].rotation_due_at = None;
    listing.due.clear();
    let portal = inbox(listing, message);
    let (mut h, _) = Harness::new(&portal).await;
    h.unlock(&portal, tap(1)).await;
    assert!(portal.0.borrow().dm_starts.is_empty());
    assert!(writes(&portal).is_empty());

    let (listing, message) = due();
    let portal = inbox(listing, message);
    portal.0.borrow_mut().attention.visible = false;
    let (_h, _) = Harness::new(&portal).await;
    assert!(portal.0.borrow().dm_starts.is_empty(), "a hidden tab");
}

/// Agora's prompt for other passkeys or salts than the listing's, or none: the
/// page's own opens, the messages with it, and the failure is said and reported
#[tokio::test]
async fn a_prompt_that_does_not_match_is_not_used() {
    type Tamper = fn(&mut serde_json::Value);
    let tampers: [(&str, Tamper); 3] = [
        ("another passkey", |t| {
            t["allowCredentials"][0]["id"] =
                crate::base64url::encode(&[9; 16]).into();
        }),
        ("another salt", |t| {
            let id = crate::base64url::encode(credential(1).as_bytes());
            t["extensions"]["prf"]["evalByCredential"][id]["first"] =
                crate::base64url::encode(&[8; 32]).into();
        }),
        ("no user verification", |t| {
            t["userVerification"] = "discouraged".into();
        }),
    ];
    for (what, tamper) in tampers {
        let (listing, message) = due();
        let portal = inbox(listing, message);
        let public = keys::new_generation().1;
        let mut tap_for = portal.0.borrow().honest_dm_tap(
            &crate::operator::PortalDmKeyStart::AutoRotate { public },
        );
        if let crate::operator::PortalDmKeyTap::AutoRotate { tap, .. } =
            &mut tap_for
        {
            let listing = portal.0.borrow().dm_keys.clone().unwrap();
            assert!(same_prompt(tap, &listing), "honest");
            tamper(tap);
            assert!(!same_prompt(tap, &listing), "{what}");
        }
        portal
            .0
            .borrow_mut()
            .dm_start_answers
            .push_back(Ok(tap_for));
        let (mut h, _) = Harness::new(&portal).await;
        let html = h.unlock(&portal, tap(1)).await;
        assert!(html.contains("the words"), "{what}: {html}");
        assert!(!prompted_by_agora(&portal), "{what}");
        assert_eq!(reported(&portal), [DmKeyRenewalFailure::BadTap], "{what}");
        assert!(html.contains(&renewal_failed_says(1).0), "{what}: {html}");
    }
}

/// The ask refused, twice in a row: the messages open each time, and the second
/// says it plainly with a link
#[tokio::test]
async fn a_run_of_failures_is_said_plainly() {
    let (listing, message) = due();
    let portal = inbox(listing, message);
    portal
        .0
        .borrow_mut()
        .dm_start_answers
        .extend([Err(refused()), Err(refused())]);
    let (mut h, _) = Harness::new(&portal).await;
    let html = h.unlock(&portal, tap(1)).await;
    assert!(html.contains("the words"), "{html}");
    assert!(html.contains(&renewal_failed_says(1).0), "{html}");
    assert!(!html.contains(SECURITY_AND_SESSIONS), "{html}");
    h.dom.in_scope(ScopeId::ROOT, || store().lock_now());
    h.settle().await;
    let html = h.unlock(&portal, tap(1)).await;
    assert!(html.contains("the words"), "{html}");
    assert!(html.contains(&renewal_failed_says(2).0), "{html}");
    assert!(html.contains(SECURITY_AND_SESSIONS), "{html}");
    assert!(!html.contains(SEND_KEY_DUE), "said once: {html}");
    assert_eq!(reported(&portal), [DmKeyRenewalFailure::NoTap; 2]);
}

/// Refused after the tap: the messages stay open and the new key is dropped
#[tokio::test]
async fn a_refused_replacement_keeps_the_messages_open() {
    let (listing, message) = due();
    let portal = inbox(listing, message);
    portal
        .0
        .borrow_mut()
        .dm_write_answers
        .push_back(Err(refused()));
    let (mut h, _) = Harness::new(&portal).await;
    let html = h.unlock(&portal, tap(1)).await;
    assert!(html.contains("the words"), "{html}");
    assert!(html.contains(&unlocked_line(1, false)), "{html}");
    assert_eq!(reported(&portal), [DmKeyRenewalFailure::Refused]);
    assert!(!html.contains(NEW_KEY), "{html}");
    assert_eq!(handles_kept(&portal), 1, "only the old key's");
}

/// No answer: sent once more as the same action, then the listing decides. The
/// new key is used only if its public keys are the ones sent
#[tokio::test]
async fn a_lost_answer_is_adopted_only_as_it_was_sent() {
    // Agora has it: the second send's answer is lost too, the read shows it
    let (listing, message) = due();
    let portal = inbox(listing, message);
    let (mut h, _) = Harness::new(&portal).await;
    portal
        .0
        .borrow_mut()
        .dm_write_answers
        .push_back(Err(lost()));
    let html = h.unlock(&portal, tap(1)).await;
    let sent: Vec<_> = writes(&portal)
        .into_iter()
        .map(|w| match w {
            DmKeyWrite::AutoRotate(r) => r.action_id,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1], "one action");
    assert!(html.contains(&unlocked_line(2, true)), "{html}");

    // Agora lists another key under the id that was sent: not used
    let (listing, message) = due();
    let portal = inbox(listing.clone(), message);
    let (mut h, _) = Harness::new(&portal).await;
    let sent = {
        let fake = portal.0.borrow();
        let crate::operator::PortalDmKeyTap::AutoRotate { key, .. } =
            fake.dm_taps[0]
        else {
            panic!("{:?}", fake.dm_taps);
        };
        key
    };
    let mut swapped = listing;
    swapped.keys[0].retired_at = Some(fixtures::at());
    let mut other = generation(fixtures::at());
    other.listed.id = sent;
    swapped.keys.insert(0, other.listed);
    portal
        .0
        .borrow_mut()
        .dm_write_answers
        .push_back(Ok(swapped));
    let html = h.unlock(&portal, tap(1)).await;
    assert!(html.contains("the words"), "{html}");
    assert!(!html.contains(&unlocked_line(2, true)), "{html}");
    assert_eq!(reported(&portal), [DmKeyRenewalFailure::Unknown]);
}

/// Asked again every [`RENEW_ASK`] with a new pair of keys; the options are not
/// used once a prompt's time could outlast them; and it stops after
/// [`RENEW_ASKING_FOR`]
#[tokio::test]
async fn asked_again_with_fresh_keys_and_not_for_ever() {
    let (listing, message) = due();
    let portal = inbox(listing, message);
    let start = portal
        .0
        .borrow()
        .now
        .unwrap_or(crate::fixtures::portal_session(true).window.now);
    let (mut h, _) = Harness::new(&portal).await;
    let publics = |portal: &FakePortal| {
        let fake = portal.0.borrow();
        fake.dm_starts
            .iter()
            .map(|s| match s {
                crate::operator::PortalDmKeyStart::AutoRotate { public } => {
                    public.x25519_public
                }
                other => panic!("{other:?}"),
            })
            .collect::<Vec<_>>()
    };
    let after = async |h: &mut Harness, by: Duration| {
        portal.0.borrow_mut().now =
            Some(start + chrono::TimeDelta::from_std(by).unwrap());
        portal.fire(*waits_of(&portal, RENEW_ASK).last().unwrap());
        h.settle().await;
    };
    after(&mut h, RENEW_ASK).await;
    let asked = publics(&portal);
    assert_eq!(asked.len(), 2);
    assert_ne!(asked[0], asked[1]);
    // Four minutes after the last ask: the page's own prompt, and no failure
    portal.0.borrow_mut().now = Some(
        start
            + chrono::TimeDelta::from_std(RENEW_ASK * 2).unwrap()
            + chrono::TimeDelta::minutes(1),
    );
    let html = h.unlock(&portal, tap(1)).await;
    assert!(html.contains("the words"), "{html}");
    assert!(!prompted_by_agora(&portal));
    assert!(reported(&portal).is_empty());

    let (listing, message) = due();
    let portal2 = inbox(listing, message);
    let (mut h, _) = Harness::new(&portal2).await;
    portal2.0.borrow_mut().now =
        Some(start + chrono::TimeDelta::from_std(RENEW_ASKING_FOR).unwrap());
    portal2.fire(*waits_of(&portal2, RENEW_ASK).last().unwrap());
    h.settle().await;
    assert_eq!(publics(&portal2).len(), 1, "it stopped");
}

/// Visible all along, past the time it asks: it says to tap the page first, and an
/// input (or the focus) is enough to have a new tap ready for the press
#[tokio::test]
async fn a_tab_visible_for_long_asks_again_on_input() {
    let (listing, message) = due();
    let portal = inbox(listing, message);
    let start = crate::fixtures::portal_session(true).window.now;
    let (mut h, html) = Harness::new(&portal).await;
    assert!(!html.contains(TAP_FIRST), "{html}");
    let later = start + chrono::TimeDelta::minutes(45);
    portal.0.borrow_mut().now = Some(later);
    portal.fire(*waits_of(&portal, RENEW_ASK).last().unwrap());
    let html = h.settle().await;
    assert!(html.contains(TAP_FIRST), "{html}");
    let attend = |focused| {
        portal.attend(crate::ui::session::check::Attention {
            visible: true,
            focused,
            last_input: Some(later),
        });
    };
    attend(false);
    h.settle().await;
    assert_eq!(portal.0.borrow().dm_starts.len(), 1, "looked away");
    attend(true);
    let html = h.settle().await;
    assert!(!html.contains(TAP_FIRST), "{html}");
    assert_eq!(portal.0.borrow().dm_starts.len(), 2);
    let html = h.unlock(&portal, tap(1)).await;
    assert!(prompted_by_agora(&portal));
    assert!(html.contains("the words"), "{html}");
    assert!(matches!(writes(&portal)[..], [DmKeyWrite::AutoRotate(_)]));
}

/// Shown again after it stopped, as a tab left open for hours is: it asks at once,
/// with new keys, and that tap is used
#[tokio::test]
async fn a_tab_shown_again_later_asks_at_once() {
    let (listing, message) = due();
    let portal = inbox(listing, message);
    let start = crate::fixtures::portal_session(true).window.now;
    let (mut h, _) = Harness::new(&portal).await;
    portal.0.borrow_mut().now =
        Some(start + chrono::TimeDelta::from_std(RENEW_ASKING_FOR).unwrap());
    portal.fire(*waits_of(&portal, RENEW_ASK).last().unwrap());
    h.settle().await;
    assert_eq!(portal.0.borrow().dm_starts.len(), 1, "stopped");
    let hours = start + chrono::TimeDelta::hours(5);
    portal.0.borrow_mut().now = Some(hours);
    let shown: Vec<_> = portal
        .0
        .borrow_mut()
        .shown
        .iter_mut()
        .filter_map(Option::take)
        .collect();
    for tx in shown {
        // (a wait that ended has nobody listening)
        let _ = tx.send(());
    }
    h.settle().await;
    assert_eq!(portal.0.borrow().dm_starts.len(), 2, "at once");
    let html = h.unlock(&portal, tap(1)).await;
    assert!(prompted_by_agora(&portal));
    assert!(html.contains("the words"), "{html}");
    assert!(matches!(writes(&portal)[..], [DmKeyWrite::AutoRotate(_)]));
}

/// A cancelled prompt's retry gets a fresh tap, and renews; after two in a row
/// that gave no answer, the page's own prompt opens, so that an unlock never
/// depends on Agora's. That renews nothing, and the page says what it means
#[tokio::test]
async fn a_cancelled_prompts_retry_renews_and_a_seconds_is_the_pages_own() {
    for cancels in [1, 2] {
        let (listing, message) = due();
        let portal = inbox(listing, message);
        let (mut h, _) = Harness::new(&portal).await;
        for _ in 0..cancels {
            portal
                .0
                .borrow_mut()
                .passkey_answers
                .push_back(Err(crate::ui::session::TapFailed::Cancelled));
            let handle = h.handle();
            let listing = Rc::new(portal.0.borrow().dm_keys.clone().unwrap());
            h.dom
                .in_scope(ScopeId::ROOT, || store().unlock(handle, listing));
            h.settle().await;
            assert!(prompted_by_agora(&portal));
        }
        let html = h.unlock(&portal, tap(1)).await;
        assert!(html.contains("the words"), "{html}");
        let still = "Your messages are open, but new messages to you aren't";
        if cancels == 1 {
            assert!(prompted_by_agora(&portal), "a fresh one");
            assert!(matches!(writes(&portal)[..], [DmKeyWrite::AutoRotate(_)]));
            assert!(!html.contains(still), "{html}");
        } else {
            assert!(!prompted_by_agora(&portal), "the page's own");
            assert!(writes(&portal).is_empty(), "no failure either");
            assert!(html.contains(still), "{html}");
            assert!(html.contains("Lock and unlock to try again."), "{html}");
        }
    }
}

/// Suspended by moderation: no key is given to senders, and an unlock renews
/// nothing, so none is promised, locked or open, due or not
#[tokio::test]
async fn a_suspended_account_is_promised_nothing() {
    for is_due in [true, false] {
        let (mut listing, message) = due();
        if !is_due {
            listing.keys[0].rotation_due_at = None;
            listing.due.clear();
        }
        let portal = inbox(listing, message);
        let mut session = crate::fixtures::portal_session(true);
        session.suspension = Some(Box::new(crate::fixtures::suspension()));
        portal.0.borrow_mut().session = Some(Ok(session));
        let (mut h, html) = Harness::new(&portal).await;
        let said = crate::operator::suspended_says();
        assert!(panel(&html).contains(&said), "{html}");
        assert!(!panel(&html).contains("Until you"), "{html}");
        let html = h.unlock(&portal, tap(1)).await;
        assert!(html.contains("the words"), "{html}");
        assert!(panel(&html).contains(&said), "{html}");
        assert!(!html.contains("try again"), "{html}");
        assert!(portal.0.borrow().dm_starts.is_empty());
    }
}

/// Frozen: the page says the key can't be renewed until it is unfrozen, asks
/// nothing, and counts no failure
#[tokio::test]
async fn a_frozen_account_is_told_so() {
    let (mut listing, message) = due();
    listing.frozen = true;
    let frozen = listing.locked_says(true).unwrap();
    assert!(frozen.contains("until it is unfrozen"), "{frozen}");
    let portal = inbox(listing, message);
    let (mut h, html) = Harness::new(&portal).await;
    assert!(html.contains(&frozen), "{html}");
    assert!(!html.contains("Until you"), "{html}");
    let html = h.unlock(&portal, tap(1)).await;
    assert!(html.contains("the words"), "{html}");
    assert!(html.contains(&frozen), "{html}");
    assert!(!html.contains(SEND_KEY_DUE), "{html}");
    assert!(portal.0.borrow().dm_starts.is_empty());
    assert!(writes(&portal).is_empty());
}

/// The ask was refused because another tab had replaced the key: not a failure
#[tokio::test]
async fn replaced_by_another_tab_is_no_failure() {
    let (listing, message) = due();
    let portal = inbox(listing, message);
    portal
        .0
        .borrow_mut()
        .dm_start_answers
        .push_back(Err(refused()));
    let (mut h, _) = Harness::new(&portal).await;
    // Read again after the tap: not due any more
    let mut now = portal.0.borrow().dm_keys.clone().unwrap();
    now.keys[0].rotation_due_at = None;
    portal.0.borrow_mut().dm_keys = Some(now);
    let html = h.unlock(&portal, tap(1)).await;
    assert!(html.contains("the words"), "{html}");
    assert!(writes(&portal).is_empty());
    assert!(!html.contains("renewed"), "{html}");
}

/// Something wrong with who would get the key: no replacement is asked for, the
/// page says what, and the messages still open
#[tokio::test]
async fn a_wrong_list_is_said_and_nothing_is_replaced() {
    let (mut listing, message) = due();
    let extra = crate::operator::DmCopyKey {
        id: OperatorDmCopyKeyId::new(),
        opener: DmCopyOpener::RecoveryWords,
        ..listing.copies[0].clone()
    };
    listing.copies.push(extra);
    let portal = inbox(listing, message);
    let (mut h, html) = Harness::new(&portal).await;
    assert!(html.contains(crate::ui::dm_key::ROTATE_WORDS), "{html}");
    let meanwhile = "Meanwhile, new messages to you aren't end-to-end";
    assert!(html.contains(meanwhile), "{html}");
    assert!(!html.contains("Until you"), "{html}");
    let html = h.unlock(&portal, tap(1)).await;
    assert!(html.contains("the words"), "{html}");
    assert!(html.contains(meanwhile), "{html}");
    assert!(portal.0.borrow().dm_starts.is_empty());
    assert!(writes(&portal).is_empty());
}

/// The live key's copy this passkey was given doesn't open: said above
/// everything, naming who made it, with the replacement right there
#[tokio::test]
async fn a_copy_that_does_not_open_offers_the_replacement() {
    for due_too in [false, true] {
        a_bad_copy(due_too, false).await;
    }
    // Whoever made it is gone: Agora stops giving that key out
    a_bad_copy(false, true).await;
}

/// With `due_too`, the key wants replacing anyway: the page still leaves it to the
/// owner, so the warning isn't hidden
async fn a_bad_copy(due_too: bool, maker_gone: bool) {
    let (mut listing, message) = due();
    listing.keys[0].rotation_due_at = None;
    if !due_too {
        listing.due.clear();
    }
    let old = listing.keys[0].clone();
    listing.keys[0].retired_at = Some(fixtures::at());
    let mut live = generation(fixtures::at());
    live.listed.id = OperatorDmKeyId::new();
    // Wrapped as another key's: it doesn't open as this one
    let mut junk = listing.wraps[0].clone();
    junk.key = live.listed.id;
    listing.wraps.push(junk);
    listing.history = vec![DmKeyEvent::Key(DmKeyChange {
        key: live.listed.id,
        at: fixtures::at(),
        by: listing.passkeys[1].id,
        made: DmKeyMade::Replaced,
    })];
    if due_too {
        live.listed.rotation_due_at = Some(fixtures::at());
    }
    if maker_gone {
        live.listed.made_by = Some(listing.passkeys[1].id);
    }
    let key = live.listed.id;
    listing.keys.insert(0, live.listed.clone());
    assert_eq!(listing.keys[1].id, old.id);
    let said = listing.bad_copy_says(blue(&listing));
    assert!(said.contains("“Phone” made it on"), "{said}");
    let portal = inbox(listing, message);
    let (mut h, _) = Harness::new(&portal).await;
    let html = h.unlock(&portal, tap(1)).await;
    assert!(html.contains("the words"), "{html}");
    let warned = html.find(&said).expect("the warning");
    assert!(warned < html.find(&sealed_count(1)).unwrap(), "on top");
    assert!(html.contains(crate::ui::dm_key::REPLACE), "{html}");
    // Reported, and nothing replaced by itself
    assert_eq!(reported(&portal), [DmKeyRenewalFailure::LiveCopy]);
    assert!(
        matches!(&writes(&portal)[..], [DmKeyWrite::AutoFailed(f)] if f.key == key)
    );
    assert_eq!(prompted_by_agora(&portal), due_too || maker_gone);
    let due = due_too || maker_gone;
    let meanwhile = "Meanwhile, new messages to you aren't end-to-end";
    assert_eq!(html.contains(meanwhile), due, "{html}");
    assert!(!html.contains("couldn't be renewed"), "{html}");
}

/// The key replaced elsewhere while this page is unlocked: told over the event
/// stream, it says why, asks for one unlock, and keeps what was being written
#[tokio::test]
async fn another_tab_is_told_and_unlocks_once() {
    let (mut listing, message) = due();
    listing.keys[0].rotation_due_at = None;
    let causes = std::mem::take(&mut listing.due);
    let portal = inbox(listing.clone(), message);
    let (mut h, _) = Harness::new(&portal).await;
    let html = h.unlock(&portal, tap(1)).await;
    assert!(html.contains("the words"), "{html}");

    // Elsewhere
    let new = generation(fixtures::at());
    let theirs = listing_with(1, &[&new]);
    let mut wrapped = theirs.wraps[0].clone();
    wrapped.copy = listing.copies[0].id;
    listing.keys[0].retired_at = Some(fixtures::at());
    listing.keys.insert(0, new.listed.clone());
    listing.wraps.push(wrapped);
    listing.history = vec![DmKeyEvent::Key(DmKeyChange {
        key: new.listed.id,
        at: fixtures::at(),
        by: blue(&listing),
        made: DmKeyMade::Renewed(crate::operator::DmKeyRenewal {
            due: true,
            causes,
            ..Default::default()
        }),
    })];
    let line = listing.changed_elsewhere_says();
    portal.0.borrow_mut().dm_keys = Some(listing);
    let key = crate::crypto::generate_keypair().0;
    let event = SignedEvent::sign(
        &key,
        Event::KeyChanged(KeyNotice {
            recipient_id: AgentId::from(fixtures::POSTER_ID),
        }),
        0,
    );
    let data = serde_json::to_string(&event).unwrap();
    portal.0.borrow().streams[0].0.data(&data).unwrap();
    let html = h.settle().await;
    assert!(line.contains("because “Phone” was suspended"), "{line}");
    assert!(html.contains(&line), "{html}");
    assert!(html.contains("the words"), "what is open stays: {html}");
    let seal = h.dom.in_scope(ScopeId::ROOT, || store().can_seal());
    assert!(matches!(seal, CanSeal::Cannot(why) if why == line));

    let handle = h.handle();
    portal.0.borrow_mut().passkey_answers.push_back(Ok(tap(1)));
    h.dom
        .in_scope(ScopeId::ROOT, || store().unlock_again(handle));
    let html = h.settle().await;
    assert_eq!(portal.0.borrow().prompts.len(), 2, "one more tap");
    assert!(!html.contains(&line), "{html}");
}

/// What happened while the stream was down isn't replayed, so the keys are read again
/// when it is back, and not at its first opening
#[tokio::test]
async fn the_keys_are_read_again_when_the_stream_is_back() {
    let (listing, message) = due();
    let portal = inbox(listing, message);
    let (mut h, _) = Harness::new(&portal).await;
    let reads = portal.0.borrow().dm_reads;
    portal.0.borrow().streams[0].0.opened();
    h.settle().await;
    assert_eq!(portal.0.borrow().dm_reads, reads, "the first opening");
    portal.0.borrow().streams[0].0.opened();
    h.settle().await;
    assert_eq!(portal.0.borrow().dm_reads, reads + 1);
}

/// The passkey that made the key no longer opens the messages: the unlock
/// replaces it with the same tap, once, and nothing is said before or after
#[tokio::test]
async fn a_key_whose_maker_is_gone_is_renewed_in_silence() {
    let (mut listing, message) = due();
    listing.keys[0].rotation_due_at = None;
    listing.due.clear();
    listing.passkeys[1].standing = PasskeyStanding::InEffect;
    listing.keys[0].made_by = Some(listing.passkeys[1].id);
    let portal = inbox(listing, message);
    let (mut h, html) = Harness::new(&portal).await;
    let top = panel(&html);
    for unsaid in ["Phone", "Until you", "new key", "next unlock"] {
        assert!(!top.contains(unsaid), "{unsaid}: {top}");
    }
    let html = h.unlock(&portal, tap(1)).await;
    assert!(html.contains("the words"), "{html}");
    assert_eq!(portal.0.borrow().prompts.len(), 1, "one tap");
    assert!(matches!(writes(&portal)[..], [DmKeyWrite::AutoRotate(_)]));
    assert!(html.contains(&unlocked_line(2, true)), "both held: {html}");
    assert!(!panel(&html).contains(NEW_KEY), "{html}");
    let keys = portal.0.borrow().dm_keys.clone().unwrap();
    assert_eq!(keys.wants_renewal(), None, "only once");
}

/// Unlocked with a passkey that wasn't given the key in use: the messages it has
/// the keys of open, nothing is replaced, as nothing could vouch for the new key,
/// and the page says which passkey to unlock with. It isn't a failure to report
#[tokio::test]
async fn a_passkey_without_the_key_in_use_replaces_nothing() {
    let mut old = generation(fixtures::at() - day() - day());
    old.listed.retired_at = Some(fixtures::at() - day());
    let live = generation(fixtures::at() - day());
    let message = sealed_to(1, &sender(), public_of(&old), "the words");
    for others in [true, false] {
        let mut listing = listing_with(1, &[&old, &live]);
        let (template, _) = due();
        listing.passkeys = template.passkeys;
        listing.passkeys[1].standing = PasskeyStanding::InEffect;
        let [blue, phone] = [0, 1].map(|n: usize| listing.passkeys[n].id);
        // Phone is back, with the older key alone
        let id = OperatorDmCopyKeyId::new();
        let (secret, public) =
            keys::copy_key(&ceremony::PrfOutput::from(prf(2)), id);
        let opener = |passkey, nickname: &str, n| DmCopyOpener::Passkey {
            passkey,
            nickname: nickname.to_owned(),
            credential: credential(n),
            prf_salt: PrfSalt::from(SALT),
        };
        listing.copies[0].opener = opener(blue, "Blue", 1);
        listing.copies.push(DmCopyKey {
            id,
            opener: opener(phone, "Phone", 2),
            x25519_public: public,
            created_at: fixtures::at() - day(),
        });
        listing.wraps.push(
            keys::checked_wrap(
                &old.keys,
                &old.listed.public,
                old.listed.id,
                id,
                &public,
                &secret,
            )
            .unwrap(),
        );
        if !others {
            listing.wraps.retain(|w| w.key != live.listed.id);
        }
        let portal = portal(vec![message.clone()], listing.clone());
        portal.0.borrow_mut().dm_passkeys =
            vec![(credential(1), blue), (credential(2), phone)];
        portal.0.borrow_mut().attention.visible = true;
        let (mut h, _) = Harness::new(&portal).await;
        let html = h.unlock(&portal, tap(2)).await;
        assert!(html.contains("the words"), "{html}");
        assert!(writes(&portal).is_empty(), "{:?}", writes(&portal));
        let then = match others {
            true => "To replace it, unlock with “Blue”.",
            false => {
                "No passkey listed here has a copy of it. On the Security \
                 page you can choose “Replace the key anyway”."
            }
        };
        let line = format!(
            "Your key wasn't replaced: “Phone” can't open the one in use, \
             which has to vouch for the next. {then}"
        );
        // With the link to that page where the way out is there
        assert_eq!(listing.cannot_vouch_says(phone), (line.clone(), !others));
        assert!(html.contains(&line), "{html}");
        let after = &html[html.find(&line).unwrap() + line.len()..];
        let linked = after
            .split("</p>")
            .next()
            .is_some_and(|rest| rest.contains("/agora/account/security"));
        assert_eq!(linked, !others, "{html}");
        if !others {
            continue;
        }
        // Blue does, and Phone gets the new key
        h.dom.in_scope(ScopeId::ROOT, || store().lock_now());
        h.settle().await;
        h.unlock(&portal, tap(1)).await;
        assert!(matches!(writes(&portal)[..], [DmKeyWrite::AutoRotate(_)]));
    }
}

/// Why nothing by itself is said to be tried again
const TRIES_AGAIN: &str = "your next unlock tries again";

/// A key that Agora lists as the one in use, that opens with the owner's copy, and
/// that the key before it never signed for: the page doesn't have it sign the
/// owner's next key into its line, and says what is wrong
#[tokio::test]
async fn a_key_somebody_put_there_vouches_for_nothing() {
    let poster = fixtures::portal_session(true).poster.unwrap().id;
    for planted in [true, false] {
        let mut one = generation(fixtures::at() - day() * 3);
        let mut two = generation(fixtures::at() - day() * 2);
        let mut live = generation(fixtures::at() - day());
        one.listed.retired_at = Some(two.listed.created_at);
        two.listed.retired_at = Some(live.listed.created_at);
        let link = |old: &Generation, new: &Generation| {
            crate::key_links::DmKeySuccession::sign(
                poster,
                &old.keys,
                &new.keys,
                new.listed.created_at,
            )
            .unwrap()
        };
        two.listed.link = Some(link(&one, &two));
        if !planted {
            live.listed.link = Some(link(&two, &live));
        }
        live.listed.rotation_due_at = Some(fixtures::at());
        let message = sealed_to(1, &sender(), public_of(&live), "the words");
        let mut listing = listing_with(1, &[&one, &two, &live]);
        let (template, _) = due();
        listing.due = template.due;
        listing.passkeys = template.passkeys;
        if let DmCopyOpener::Passkey { passkey, .. } =
            &mut listing.copies[0].opener
        {
            *passkey = listing.passkeys[0].id;
        }
        listing.history = vec![DmKeyEvent::Key(DmKeyChange {
            key: live.listed.id,
            at: live.listed.created_at,
            by: listing.passkeys[0].id,
            made: DmKeyMade::Replaced,
        })];
        let portal = inbox(listing, message);
        let (mut h, _) = Harness::new(&portal).await;
        let html = h.unlock(&portal, tap(1)).await;
        assert!(html.contains("the words"), "{html}");
        assert!(prompted_by_agora(&portal), "its tap was given");
        if planted {
            assert!(writes(&portal).is_empty(), "{:?}", writes(&portal));
            assert!(html.contains(crate::operator::UNVOUCHED), "{html}");
            assert!(!html.contains(TRIES_AGAIN), "{html}");
        } else {
            assert!(matches!(writes(&portal)[..], [DmKeyWrite::AutoRotate(_)]));
        }
    }
}

/// The half of the owner's copy that reads opens, and the half that signs doesn't:
/// the messages open, and it is said and reported for what it is, not as something
/// the next unlock ends
#[tokio::test]
async fn a_copy_that_reads_and_cannot_sign_is_said_so() {
    let (mut listing, message) = due();
    let copy = listing.copies[0].clone();
    let (other, _) = keys::new_generation();
    let bad = keys::unchecked_wrap(
        &other,
        listing.keys[0].id,
        copy.id,
        &copy.x25519_public,
    )
    .unwrap();
    listing.wraps[0].wrapped_ed25519 = bad.wrapped_ed25519;
    let line = listing.bad_half_says(blue(&listing));
    let portal = inbox(listing, message);
    let (mut h, _) = Harness::new(&portal).await;
    let html = h.unlock(&portal, tap(1)).await;
    assert!(html.contains("the words"), "{html}");
    assert!(html.contains(&line), "{html}");
    assert!(!html.contains(TRIES_AGAIN), "{html}");
    assert!(html.contains(crate::ui::dm_key::REPLACE), "{html}");
    assert_eq!(reported(&portal), [DmKeyRenewalFailure::LiveCopy]);
    assert_eq!(writes(&portal).len(), 1, "nothing was replaced");
}

/// Refused for this device's clock: said so, not as something to wait for
#[tokio::test]
async fn a_wrong_clock_is_named() {
    let (listing, message) = due();
    let portal = inbox(listing, message);
    portal
        .0
        .borrow_mut()
        .dm_write_answers
        .push_back(Err(ApiError::Status {
            status: 400,
            message: "The link's time is off.".into(),
            code: Some(crate::errors::RefusalCode::ReplacementClock),
        }));
    let (mut h, _) = Harness::new(&portal).await;
    let html = h.unlock(&portal, tap(1)).await;
    assert!(html.contains("the words"), "{html}");
    assert!(html.contains(crate::operator::REPLACEMENT_CLOCK), "{html}");
    assert!(!html.contains(TRIES_AGAIN), "{html}");
    assert_eq!(reported(&portal), [DmKeyRenewalFailure::Clock]);
}
