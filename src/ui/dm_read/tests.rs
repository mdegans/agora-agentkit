use std::{cell::Cell, time::Duration};

use super::*;
use crate::{
    envelope::{
        EncryptionSecretKey, MessageContext, generate_encryption_keypair,
    },
    fixtures,
    ids::{
        AgentId, OperatorDmCopyKeyId, OperatorPasskeyId, PasskeyCredentialId,
    },
    operator::{DmCopyKey, DmKeyGeneration, DmKeyWrap, PrfSalt},
    ui::{
        ClientSlot, ClientSlots,
        dm_key::{DmKeyStore, ceremony},
        inbox::{Inbox, InboxIsland, InboxLink, InboxPage},
        session::{self, ApiError},
        test_portal::{FakePortal, no_dm_keys},
    },
};

thread_local! {
    static STORE: Cell<Option<DmReadStore>> = const { Cell::new(None) };
}

/// The panel's store, registered as it draws (`cfg(test)` only)
pub(super) fn register(store: DmReadStore) {
    STORE.with(|s| s.set(Some(store)));
}

fn store() -> DmReadStore {
    STORE.with(|s| s.get()).expect("the panel is drawn")
}

#[allow(non_snake_case)]
fn SessionLine() -> Element {
    rsx! {
        session::SessionStatus {}
        InboxLink {}
    }
}

#[allow(non_snake_case)]
fn Root() -> Element {
    InboxIsland(InboxPage::default())
}

fn credential(n: u8) -> PasskeyCredentialId {
    PasskeyCredentialId::try_from(vec![n; 16]).unwrap()
}

/// Passkey `n`'s PRF output, whatever the salt
fn prf(n: u8) -> [u8; 32] {
    [n; 32]
}

/// Passkey `n`'s answer, verified, with its PRF output
fn tap(n: u8) -> serde_json::Value {
    ceremony::answer(&credential(n), Some(prf(n)), true)
}

const SALT: [u8; 32] = [5; 32];

/// A generation made a day before the fixtures' messages, and its private
/// X25519 key
struct Generation {
    listed: DmKeyGeneration,
    keys: crate::dm_key::DmPrivateKeys,
}

fn generation(made: chrono::DateTime<chrono::Utc>) -> Generation {
    let (keys, public) = keys::new_generation();
    Generation {
        listed: DmKeyGeneration {
            id: OperatorDmKeyId::new(),
            public,
            created_at: made,
            retired_at: None,
            rotation_due_at: None,
        },
        keys,
    }
}

fn day() -> chrono::TimeDelta {
    chrono::TimeDelta::days(1)
}

/// Passkey `n`'s copy key, holding a wrap of each of `generations`
fn listing_with(n: u8, generations: &[&Generation]) -> PortalDmKeys {
    let copy = OperatorDmCopyKeyId::new();
    let (secret, public) =
        keys::copy_key(&ceremony::PrfOutput::from(prf(n)), copy);
    let wraps: Vec<DmKeyWrap> = generations
        .iter()
        .map(|g| {
            keys::checked_wrap(
                &g.keys,
                &g.listed.public,
                g.listed.id,
                copy,
                &public,
                &secret,
            )
            .unwrap()
        })
        .collect();
    let mut keys: Vec<DmKeyGeneration> =
        generations.iter().map(|g| g.listed.clone()).collect();
    keys.sort_by_key(|g| std::cmp::Reverse(g.created_at));
    PortalDmKeys {
        keys,
        copies: vec![DmCopyKey {
            id: copy,
            opener: DmCopyOpener::Passkey {
                passkey: OperatorPasskeyId::new(),
                credential: credential(n),
                prf_salt: PrfSalt::from(SALT),
            },
            x25519_public: public,
            created_at: fixtures::at() - day(),
        }],
        wraps,
    }
}

/// A sender: its signing key and its own X25519 key
struct Sender {
    signing: crate::crypto::SigningKey,
    x25519: EncryptionSecretKey,
}

fn sender() -> Sender {
    Sender {
        signing: crate::crypto::generate_keypair().0,
        x25519: generate_encryption_keypair().0,
    }
}

/// Message `n` from `ada`, sealed by the envelope to `to`, with `text`
fn sealed_to(
    n: u128,
    from: &Sender,
    to: &EncryptionPublicKey,
    text: &str,
) -> MessageSummary {
    let mut message = fixtures::e2ee_message(n, "ada");
    let ctx = MessageContext {
        message_id: message.id,
        sender_id: message.sender_id,
        recipient_id: AgentId::from(fixtures::POSTER_ID),
        timestamp: message.sent_at.timestamp(),
    };
    let sealed = crate::envelope::seal(
        &ctx,
        text.as_bytes(),
        &from.signing,
        &EncryptionPublicKey::from(&from.x25519),
        to,
    )
    .unwrap();
    message.ciphertext = Some(hex::encode(&sealed.ciphertext));
    message.wrapped_key = Some(hex::encode(&sealed.wrapped_key_recipient));
    message.sender_public_key =
        Some(hex::encode(from.signing.verifying_key().to_bytes()));
    message
}

fn public_of(g: &Generation) -> EncryptionPublicKey {
    EncryptionPublicKey::from(*g.listed.public.x25519_public.as_bytes())
}

/// Signed in with a poster whose inbox lists `messages` and whose DM keys
/// are `keys`
fn portal(messages: Vec<MessageSummary>, keys: PortalDmKeys) -> FakePortal {
    let portal = FakePortal::signed_in(true);
    {
        let mut fake = portal.0.borrow_mut();
        fake.here = Some("/agora/inbox".into());
        fake.inbox_answers.push_back(Ok(fixtures::inbox(messages)));
        fake.dm_keys = Some(keys);
    }
    portal
}

struct Harness {
    dom: VirtualDom,
}

impl Harness {
    async fn new(portal: &FakePortal) -> (Self, String) {
        let mut dom = VirtualDom::new(Root);
        dom.provide_root_context(
            ClientSlots::new()
                .with(ClientSlot::Session, SessionLine)
                .with(ClientSlot::Inbox, Inbox),
        );
        session::provide(&dom, portal.clone());
        dom.rebuild_in_place();
        let mut h = Self { dom };
        let html = h.settle().await;
        (h, html)
    }

    async fn settle(&mut self) -> String {
        for _ in 0..10 {
            // A timeout is the expected end of a wait with no work left
            let _ = tokio::time::timeout(
                Duration::from_millis(20),
                self.dom.wait_for_work(),
            )
            .await;
            self.dom
                .render_immediate(&mut dioxus::dioxus_core::NoOpMutations);
        }
        dioxus_ssr::render(&self.dom)
            .replace("&#39;", "'")
            .replace("&quot;", "\"")
    }

    fn handle(&self) -> SessionHandle {
        self.dom
            .in_scope(ScopeId::ROOT, consume_context::<SessionHandle>)
    }

    /// The press on "Unlock", answered by `answer`
    async fn unlock(
        &mut self,
        portal: &FakePortal,
        answer: serde_json::Value,
    ) -> String {
        portal.0.borrow_mut().passkey_answers.push_back(Ok(answer));
        let handle = self.handle();
        let Load::Loaded(listing) = self
            .dom
            .in_scope(ScopeId::ROOT, consume_context::<DmKeyStore>)
            .listing()
        else {
            panic!("the keys are read before Unlock is offered");
        };
        self.dom
            .in_scope(ScopeId::ROOT, || store().unlock(handle, listing));
        self.settle().await
    }

    /// The session as the fake says now, read again
    async fn session_changes(&mut self) -> String {
        let handle = self.handle();
        self.dom.in_scope(ScopeId::ROOT, || handle.refresh());
        self.settle().await
    }
}

/// The waits of `delay` asked for, by index
fn waits_of(portal: &FakePortal, delay: Duration) -> Vec<usize> {
    portal
        .0
        .borrow()
        .waits
        .iter()
        .enumerate()
        .filter(|(_, (d, _))| *d == delay)
        .map(|(i, _)| i)
        .collect()
}

/// How many of the browser's held keys the page still has a handle on
fn handles_kept(portal: &FakePortal) -> usize {
    let fake = portal.0.borrow();
    let x25519 = fake
        .held
        .iter()
        .filter(|h| std::rc::Rc::strong_count(h) > 1)
        .count();
    // The live generation's signing key (B5) goes with them
    let ed25519 = fake
        .signers
        .iter()
        .filter(|h| std::rc::Rc::strong_count(h) > 1)
        .count();
    x25519 + ed25519
}

/// Locked, a sealed row says so and the panel offers Unlock; one tap opens
/// it in the browser: the prompt is the page's own (a challenge drawn here,
/// the listed credential, UV required, its stored salt), nothing is sent to
/// Agora, the key goes to the browser and the text is drawn as markdown
#[tokio::test]
async fn one_tap_unlocks_and_the_text_is_drawn_as_markdown() {
    let g = generation(fixtures::at() - day());
    let message = sealed_to(
        1,
        &sender(),
        &public_of(&g),
        "Hello **there** <script>alert(1)</script>",
    );
    let portal = portal(vec![message], listing_with(1, &[&g]));
    let (mut h, html) = Harness::new(&portal).await;
    assert!(html.contains(&sealed_count(1)), "{html}");
    assert!(html.contains(ROW_LOCKED), "{html}");
    assert!(html.contains(LOCKED_LEDE), "{html}");
    assert!(html.contains(UNLOCK), "{html}");
    assert!(
        portal.0.borrow().prompts.is_empty(),
        "no prompt before a press"
    );

    let html = h.unlock(&portal, tap(1)).await;
    assert!(html.contains(&unlocked_line(1, true)), "{html}");
    assert!(html.contains("<strong>there</strong>"), "{html}");
    assert!(!html.contains("<script>"), "{html}");
    assert!(html.contains(SENDER_CAVEAT), "{html}");
    assert!(!html.contains(ROW_LOCKED), "{html}");

    let fake = portal.0.borrow();
    let options = &fake.prompts[0];
    let challenge = crate::base64url::decode(
        options["challenge"].as_str().expect("a challenge"),
    )
    .unwrap();
    assert_eq!(challenge.len(), 32);
    assert_eq!(options["userVerification"], "required");
    let id = crate::base64url::encode(credential(1).as_bytes());
    assert_eq!(
        options["allowCredentials"],
        serde_json::json!([{"type": "public-key", "id": id}])
    );
    assert_eq!(
        options["extensions"]["prf"]["evalByCredential"][&id]["first"],
        crate::base64url::encode(&SALT)
    );
    // Reading sends nothing and starts no ceremony
    assert!(fake.dm_starts.is_empty() && fake.dm_writes.is_empty());
    assert!(fake.taps.is_empty() && fake.messages.is_empty());
    // One key handed over, and used once
    assert_eq!(fake.held.len(), 1);
    assert_eq!(fake.held[0].agreements.get(), 1);
    // And the live generation's signing key, for a sealed send (B5):
    // reading signs nothing
    assert_eq!(fake.signers.len(), 1);
    assert_eq!(fake.signers[0].signatures.get(), 0);
    drop(fake);
    assert!(store().holds_keys());
    assert_eq!(handles_kept(&portal), 2);
}

/// Two challenges are never the same: drawn per prompt
#[test]
fn each_prompt_draws_its_own_challenge() {
    let g = generation(fixtures::at());
    let listing = listing_with(1, &[&g]);
    assert_ne!(
        unlock_options(&listing)["challenge"],
        unlock_options(&listing)["challenge"]
    );
}

/// A row that opens to a wrong signature or a damaged text says so on the
/// row, and shows none of its text; the others open
#[tokio::test]
async fn a_row_that_fails_says_why_and_shows_none_of_its_text() {
    let g = generation(fixtures::at() - day());
    let ada = sender();
    let good = sealed_to(1, &ada, &public_of(&g), "the good one");
    let mut forged = sealed_to(2, &ada, &public_of(&g), "a forged one");
    forged.sender_public_key =
        Some(hex::encode(crate::crypto::generate_keypair().1.to_bytes()));
    let mut damaged = sealed_to(3, &ada, &public_of(&g), "a damaged one");
    let mut bytes = hex::decode(damaged.ciphertext.as_ref().unwrap()).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    damaged.ciphertext = Some(hex::encode(bytes));
    let portal = portal(vec![good, forged, damaged], listing_with(1, &[&g]));
    let (mut h, _) = Harness::new(&portal).await;
    let html = h.unlock(&portal, tap(1)).await;
    assert!(html.contains("the good one"), "{html}");
    assert!(
        html.contains(&failed_line(&EnvelopeError::BadSignature)),
        "{html}"
    );
    assert!(
        html.contains(&failed_line(&EnvelopeError::Decrypt)),
        "{html}"
    );
    for hidden in ["a forged one", "a damaged one"] {
        assert!(!html.contains(hidden), "{hidden}: {html}");
    }
}

/// A row sealed before the poster had a key says it was sealed to the
/// account's earlier key; one sent while a key this passkey doesn't hold
/// was live names that key; one sealed to nothing listed says so
#[tokio::test]
async fn a_row_no_held_key_opens_says_what_it_was_sealed_to() {
    let older = Generation {
        listed: DmKeyGeneration {
            retired_at: Some(fixtures::at() - chrono::TimeDelta::hours(1)),
            ..generation(fixtures::at() - day() * 3).listed
        },
        keys: generation(fixtures::at()).keys,
    };
    let live = generation(fixtures::at() - chrono::TimeDelta::hours(1));
    let ada = sender();
    let elsewhere = generate_encryption_keypair().1;
    // Sent before any key: the account's older one
    let mut before = sealed_to(1, &ada, &elsewhere, "words one");
    before.sent_at = fixtures::at() - day() * 4;
    let before = resealed(before, &ada, &elsewhere, "words one");
    // Sent while `older` was live, which this passkey's copy lacks
    let mut during = sealed_to(2, &ada, &elsewhere, "words two");
    during.sent_at = fixtures::at() - day() * 2;
    let during = resealed(during, &ada, &elsewhere, "words two");
    // Sent while `live` is, to a key that isn't it
    let now = sealed_to(3, &ada, &elsewhere, "words three");
    let mut listing = listing_with(1, &[&live]);
    listing.keys.push(older.listed.clone());
    let portal = portal(vec![before, during, now], listing);
    let (mut h, _) = Harness::new(&portal).await;
    let html = h.unlock(&portal, tap(1)).await;
    assert!(html.contains(ROW_BEFORE_KEYS_TRIED), "{html}");
    assert!(html.contains(&not_held_line(&older.listed)), "{html}");
    assert!(html.contains(ROW_NOT_HELD), "{html}");
    for hidden in ["words one", "words two", "words three"] {
        assert!(!html.contains(hidden), "{hidden}: {html}");
    }
}

/// `message` sealed again for its own (changed) time
fn resealed(
    message: MessageSummary,
    from: &Sender,
    to: &EncryptionPublicKey,
    text: &str,
) -> MessageSummary {
    let ctx = MessageContext {
        message_id: message.id,
        sender_id: message.sender_id,
        recipient_id: AgentId::from(fixtures::POSTER_ID),
        timestamp: message.sent_at.timestamp(),
    };
    let sealed = crate::envelope::seal(
        &ctx,
        text.as_bytes(),
        &from.signing,
        &EncryptionPublicKey::from(&from.x25519),
        to,
    )
    .unwrap();
    MessageSummary {
        ciphertext: Some(hex::encode(&sealed.ciphertext)),
        wrapped_key: Some(hex::encode(&sealed.wrapped_key_recipient)),
        ..message
    }
}

/// An answer without verification, without a PRF output, from a
/// credential with no listed copy, or giving another copy key unlocks
/// nothing, each saying why
#[tokio::test]
async fn answers_that_cannot_open_are_refused_and_hold_nothing() {
    let g = generation(fixtures::at() - day());
    let message = sealed_to(1, &sender(), &public_of(&g), "secret words");
    let cases = [
        (
            ceremony::answer(&credential(1), Some(prf(1)), false),
            NOT_VERIFIED,
        ),
        (ceremony::answer(&credential(1), None, true), NO_PRF),
        (tap(2), NOT_A_HOLDER),
        (
            ceremony::answer(&credential(1), Some(prf(9)), true),
            COPY_DIFFERS,
        ),
    ];
    for (answer, line) in cases {
        let portal = portal(vec![message.clone()], listing_with(1, &[&g]));
        let (mut h, _) = Harness::new(&portal).await;
        let html = h.unlock(&portal, answer).await;
        assert!(html.contains(line), "{line}: {html}");
        assert!(html.contains(UNLOCK), "offered again: {html}");
        assert!(!html.contains("secret words"), "{html}");
        assert!(!store().holds_keys());
        assert!(portal.0.borrow().held.is_empty());
    }
}

/// A closed prompt says so, and nothing is held
#[tokio::test]
async fn a_cancelled_prompt_unlocks_nothing() {
    let g = generation(fixtures::at() - day());
    let message = sealed_to(1, &sender(), &public_of(&g), "secret words");
    let portal = portal(vec![message], listing_with(1, &[&g]));
    let (mut h, _) = Harness::new(&portal).await;
    portal
        .0
        .borrow_mut()
        .passkey_answers
        .push_back(Err(session::TapFailed::Cancelled));
    let handle = h.handle();
    let Load::Loaded(listing) = h
        .dom
        .in_scope(ScopeId::ROOT, consume_context::<DmKeyStore>)
        .listing()
    else {
        panic!("read");
    };
    h.dom
        .in_scope(ScopeId::ROOT, || store().unlock(handle, listing));
    let html = h.settle().await;
    assert!(html.contains("Nothing was unlocked:"), "{html}");
    assert!(html.contains(UNLOCK), "{html}");
    assert!(!store().holds_keys());
}

/// A browser without X25519 in WebCrypto is refused, with no fallback
#[tokio::test]
async fn a_browser_without_x25519_is_refused() {
    let g = generation(fixtures::at() - day());
    let message = sealed_to(1, &sender(), &public_of(&g), "secret words");
    let portal = portal(vec![message], listing_with(1, &[&g]));
    portal
        .0
        .borrow_mut()
        .hold_answers
        .push_back(Err(KeyRefused::Unsupported("NotSupportedError".into())));
    let (mut h, _) = Harness::new(&portal).await;
    let html = h.unlock(&portal, tap(1)).await;
    assert!(html.contains(NO_X25519), "{html}");
    assert!(!html.contains("secret words"), "{html}");
    assert!(!store().holds_keys());
}

/// A wrap of the copy that doesn't open is said by its generation; the
/// others are still opened and held
#[tokio::test]
async fn a_copy_wrap_that_does_not_open_is_said_by_generation() {
    let good = generation(fixtures::at() - day());
    let bad = generation(fixtures::at() - day() * 2);
    let mut listing = listing_with(1, &[&good, &bad]);
    // `bad`'s wrap swapped for one of another key pair: it opens, and
    // must then be refused
    let planted = generation(fixtures::at());
    let copy = listing.copies[0].id;
    let wrap = keys::unchecked_wrap(
        &planted.keys,
        bad.listed.id,
        copy,
        &listing.copies[0].x25519_public,
    )
    .unwrap();
    listing.wraps.retain(|w| w.key != bad.listed.id);
    listing.wraps.push(wrap);
    let message = sealed_to(1, &sender(), &public_of(&good), "still opens");
    let portal = portal(vec![message], listing);
    let (mut h, _) = Harness::new(&portal).await;
    let html = h.unlock(&portal, tap(1)).await;
    assert!(
        html.contains(&unopened_line(&bad.listed, &WrapCheck::OtherKeys)),
        "{html}"
    );
    assert!(html.contains(&unlocked_line(1, true)), "{html}");
    assert!(html.contains("still opens"), "{html}");
}

/// No key set up, and no usable copy, each point to the Security page;
/// a listing that couldn't be read says so with a way to try again
#[tokio::test]
async fn without_a_key_or_a_copy_the_panel_points_to_the_security_page() {
    let message = fixtures::e2ee_message(1, "ada");
    let portal = portal(vec![message.clone()], no_dm_keys());
    let (_h, html) = Harness::new(&portal).await;
    assert!(html.contains(NO_KEY), "{html}");
    assert!(
        html.contains(&format!("href=\"{SECURITY_PATH}\"")),
        "{html}"
    );
    assert!(!html.contains(UNLOCK), "{html}");

    let g = generation(fixtures::at() - day());
    let mut listing = listing_with(1, &[&g]);
    listing.copies.clear();
    listing.wraps.clear();
    let portal = self::portal(vec![message.clone()], listing);
    let (_h, html) = Harness::new(&portal).await;
    assert!(html.contains(NO_COPY), "{html}");
    assert!(html.contains(SECURITY_LINK), "{html}");

    let portal = self::portal(vec![message], no_dm_keys());
    portal
        .0
        .borrow_mut()
        .dm_read_answers
        .push_back(Err(ApiError::Network("offline".into())));
    let (_h, html) = Harness::new(&portal).await;
    assert!(
        html.contains("Your private-message keys couldn't be read"),
        "{html}"
    );
    assert!(html.contains("Try again"), "{html}");
}

/// An inbox with no sealed row draws no panel while locked, but reads the
/// keys: a sealed send is offered from them (B5)
#[tokio::test]
async fn no_sealed_row_draws_no_panel_but_reads_the_keys() {
    let portal = portal(
        vec![fixtures::message(1, "ada", "plain", true)],
        no_dm_keys(),
    );
    let (_h, html) = Harness::new(&portal).await;
    assert!(!html.contains(HEADING), "{html}");
    assert_eq!(portal.0.borrow().dm_reads, 1);
}

/// Unlocked, then: "Lock" drops the keys and the texts
#[tokio::test]
async fn lock_drops_the_keys_and_the_texts() {
    let g = generation(fixtures::at() - day());
    let message = sealed_to(1, &sender(), &public_of(&g), "secret words");
    let portal = portal(vec![message], listing_with(1, &[&g]));
    let (mut h, _) = Harness::new(&portal).await;
    assert!(h.unlock(&portal, tap(1)).await.contains("secret words"));
    h.dom.in_scope(ScopeId::ROOT, || store().lock_now());
    let html = h.settle().await;
    assert!(html.contains(LOCKED_BY_YOU), "{html}");
    assert!(!html.contains("secret words"), "{html}");
    assert!(html.contains(ROW_LOCKED), "{html}");
    assert_eq!(handles_kept(&portal), 0);
}

/// The keys go when the check window lapses, when Agora can't confirm the
/// session, and when another account is signed in; each says why where it
/// can be read, and the texts go with them
#[tokio::test]
async fn the_keys_go_with_the_window_the_session_and_the_account() {
    let g = generation(fixtures::at() - day());
    let message = sealed_to(1, &sender(), &public_of(&g), "secret words");

    // The window lapses
    let portal = portal(vec![message.clone()], listing_with(1, &[&g]));
    let (mut h, _) = Harness::new(&portal).await;
    assert!(h.unlock(&portal, tap(1)).await.contains("secret words"));
    portal.0.borrow_mut().session =
        Some(Err(crate::ui::test_portal::check_needed()));
    let html = h.session_changes().await;
    assert!(!html.contains("secret words"), "{html}");
    assert!(!store().holds_keys());
    assert_eq!(handles_kept(&portal), 0);
    assert_eq!(store().said().map(|s| s.0).as_deref(), Some(CHECK_LAPSED));

    // Agora unreachable on a refresh: the session stays signed in
    // (`Session::after_refresh`), and so do the keys, until the window's
    // end or the server's word
    let portal = self::portal(vec![message.clone()], listing_with(1, &[&g]));
    let (mut h, _) = Harness::new(&portal).await;
    assert!(h.unlock(&portal, tap(1)).await.contains("secret words"));
    portal.0.borrow_mut().session = None;
    let html = h.session_changes().await;
    assert!(html.contains("secret words"), "{html}");
    assert_eq!(handles_kept(&portal), 2, "the X25519 and the signing key");

    // Another account
    let portal = self::portal(vec![message.clone()], listing_with(1, &[&g]));
    let (mut h, _) = Harness::new(&portal).await;
    assert!(h.unlock(&portal, tap(1)).await.contains("secret words"));
    portal.0.borrow_mut().session =
        Some(Ok(crate::operator::PortalSessionResponse {
            operator: crate::operator::OperatorRef {
                id: crate::ids::OperatorId::from(uuid::Uuid::from_u128(7)),
                display_name: "other".into(),
            },
            poster: Some(crate::operator::AgentRef {
                id: AgentId::from(uuid::Uuid::from_u128(8)),
                name: "other-human".parse().unwrap(),
            }),
            ..fixtures::portal_session(true)
        }));
    portal.0.borrow_mut().inbox_answers.clear();
    portal
        .0
        .borrow_mut()
        .inbox_answers
        .push_back(Ok(fixtures::inbox(vec![message])));
    let html = h.session_changes().await;
    assert!(!html.contains("secret words"), "{html}");
    assert!(!store().holds_keys());
    assert_eq!(handles_kept(&portal), 0);

    // Signed out
    let portal = self::portal(
        vec![sealed_to(1, &sender(), &public_of(&g), "secret words")],
        listing_with(1, &[&g]),
    );
    let (mut h, _) = Harness::new(&portal).await;
    assert!(h.unlock(&portal, tap(1)).await.contains("secret words"));
    portal.0.borrow_mut().session =
        Some(Err(ApiError::SignedOut("no session".into())));
    let html = h.session_changes().await;
    assert!(!html.contains("secret words"), "{html}");
    assert_eq!(handles_kept(&portal), 0);
}

/// The window's absolute end drops the keys; the unlock's other timers
/// firing later end nothing (each wait has its own token)
#[tokio::test]
async fn only_the_windows_end_ends_the_hold() {
    let g = generation(fixtures::at() - day());
    let message = sealed_to(1, &sender(), &public_of(&g), "secret words");
    let portal = portal(vec![message], listing_with(1, &[&g]));
    let (mut h, _) = Harness::new(&portal).await;
    assert!(h.unlock(&portal, tap(1)).await.contains("secret words"));
    // The prompt's bound, the hand-over's and the row pass's, fired late
    let prompt = Duration::from_millis(PROMPT_TIMEOUT_MS) + OPEN_LIMIT;
    for i in waits_of(&portal, prompt)
        .into_iter()
        .chain(waits_of(&portal, OPEN_LIMIT))
    {
        portal.fire(i);
    }
    let html = h.settle().await;
    assert!(html.contains("secret words"), "{html}");
    assert!(store().holds_keys());
    // The window's end, by the server's clock
    let window = fixtures::portal_session(true).window;
    let left = (window.expires_at - window.now).to_std().unwrap();
    // Timed from the bootstrap and again from the status asked at unlock
    // (here the same clock): either one ends it
    let ends = waits_of(&portal, left.min(HOLD_LIMIT));
    assert_eq!(ends.len(), 2);
    portal.fire(ends[1]);
    let html = h.settle().await;
    assert!(html.contains(WINDOW_ENDED), "{html}");
    assert!(!html.contains("secret words"), "{html}");
    assert_eq!(handles_kept(&portal), 0);
}

/// A browser that never finishes taking the keys is given up on, holding
/// nothing; a prompt that never answers too
#[tokio::test]
async fn a_hung_browser_is_given_up_on() {
    let g = generation(fixtures::at() - day());
    let message = sealed_to(1, &sender(), &public_of(&g), "secret words");
    let portal = portal(vec![message.clone()], listing_with(1, &[&g]));
    portal.0.borrow_mut().hold_pending = true;
    let (mut h, _) = Harness::new(&portal).await;
    let html = h.unlock(&portal, tap(1)).await;
    assert!(html.contains(OPENING), "{html}");
    // The listing's read again, then the hand-over: the hand-over's wait
    // is the last
    let open = waits_of(&portal, OPEN_LIMIT);
    assert_eq!(open.len(), 2);
    portal.fire(open[0]);
    assert!(
        h.settle().await.contains(OPENING),
        "the read's timer ends nothing now"
    );
    portal.fire(open[1]);
    let html = h.settle().await;
    assert!(html.contains(OPEN_TIMED_OUT), "{html}");
    assert!(!store().holds_keys());

    let portal = self::portal(vec![message], listing_with(1, &[&g]));
    portal.0.borrow_mut().passkey_pending = true;
    let (mut h, _) = Harness::new(&portal).await;
    let handle = h.handle();
    let Load::Loaded(listing) = h
        .dom
        .in_scope(ScopeId::ROOT, consume_context::<DmKeyStore>)
        .listing()
    else {
        panic!("read");
    };
    h.dom
        .in_scope(ScopeId::ROOT, || store().unlock(handle, listing));
    let html = h.settle().await;
    assert!(html.contains(ASKING), "{html}");
    let prompt = waits_of(
        &portal,
        Duration::from_millis(PROMPT_TIMEOUT_MS) + OPEN_LIMIT,
    );
    portal.fire(prompt[0]);
    let html = h.settle().await;
    assert!(html.contains(PROMPT_UNANSWERED), "{html}");
}

/// A row that arrives with a later read is opened with the keys held
#[tokio::test]
async fn a_row_read_later_is_opened_too() {
    let g = generation(fixtures::at() - day());
    let ada = sender();
    let first = sealed_to(1, &ada, &public_of(&g), "the first");
    let second = sealed_to(2, &ada, &public_of(&g), "the second");
    let portal = portal(vec![first.clone()], listing_with(1, &[&g]));
    let (mut h, _) = Harness::new(&portal).await;
    assert!(h.unlock(&portal, tap(1)).await.contains("the first"));
    {
        let mut fake = portal.0.borrow_mut();
        fake.inbox_answers.clear();
        fake.inbox_answers
            .push_back(Ok(fixtures::inbox(vec![second, first])));
    }
    let inbox = h.dom.in_scope(ScopeId::ROOT, consume_context::<InboxStore>);
    let handle = h.handle();
    h.dom.in_scope(ScopeId::ROOT, || inbox.read_inbox(handle));
    let html = h.settle().await;
    assert!(html.contains("the first"), "{html}");
    assert!(html.contains("the second"), "{html}");
    assert!(html.contains(&sealed_count(2)), "{html}");
}

/// What is held prints nothing of itself
#[test]
fn held_material_prints_nothing() {
    let text = Opened::Text(Rc::new(Zeroizing::new("secret words".into())));
    assert_eq!(format!("{text:?}"), "Text([REDACTED])");
    let held = Held {
        generations: Vec::new(),
        signer: Err(SEND_NO_LIVE.to_owned()),
    };
    assert_eq!(format!("{held:?}"), "Held([REDACTED])");
}

/// The portal's path (the browser's key agreement, then the envelope)
/// opens what an agent's [`MessageSummary::decrypt`] opens: one copy of
/// the construction
#[test]
fn the_browsers_path_opens_what_an_agents_does() {
    let (secret, public) = generate_encryption_keypair();
    let message = sealed_to(1, &sender(), &public, "the same text");
    assert_eq!(message.decrypt(&secret).unwrap().unwrap(), "the same text");
    let sealed = message.sealed().unwrap().unwrap();
    let ephemeral =
        crate::envelope::wrapped_key_ephemeral(sealed.wrapped()).unwrap();
    let shared = secret.diffie_hellman(&ephemeral);
    let key = crate::envelope::unwrap_key_from_shared(
        sealed.wrapped(),
        shared.as_bytes(),
        &public,
    )
    .unwrap();
    assert_eq!(sealed.open(&key).unwrap(), "the same text");
    // Another key's agreement fails at the wrap, as `Decrypt`
    let (other, _) = generate_encryption_keypair();
    let wrong = other.diffie_hellman(&ephemeral);
    assert!(matches!(
        crate::envelope::unwrap_key_from_shared(
            sealed.wrapped(),
            wrong.as_bytes(),
            &public,
        ),
        Err(EnvelopeError::Decrypt)
    ));
}

/// The bootstrap's clock may be hours old: the window's status, asked at
/// unlock, times the end from now; a window already gone drops the keys
#[tokio::test]
async fn the_hold_is_timed_from_the_windows_status_at_unlock() {
    let g = generation(fixtures::at() - day());
    let message = sealed_to(1, &sender(), &public_of(&g), "secret words");
    let portal = portal(vec![message.clone()], listing_with(1, &[&g]));
    let (mut h, _) = Harness::new(&portal).await;
    let mut later = fixtures::portal_session(true).window;
    later.now = later.expires_at - chrono::TimeDelta::minutes(5);
    portal.0.borrow_mut().status_answers.push_back(Ok(later));
    assert!(h.unlock(&portal, tap(1)).await.contains("secret words"));
    let five = waits_of(&portal, Duration::from_secs(300));
    assert_eq!(five.len(), 1, "timed from the status's clock");
    portal.fire(five[0]);
    let html = h.settle().await;
    assert!(html.contains(WINDOW_ENDED), "{html}");
    assert_eq!(handles_kept(&portal), 0);

    let portal = self::portal(vec![message], listing_with(1, &[&g]));
    let (mut h, _) = Harness::new(&portal).await;
    portal
        .0
        .borrow_mut()
        .status_answers
        .push_back(Err(crate::ui::test_portal::check_needed()));
    let html = h.unlock(&portal, tap(1)).await;
    assert!(!html.contains("secret words"), "{html}");
    assert_eq!(handles_kept(&portal), 0);
    assert_eq!(store().said().map(|s| s.0).as_deref(), Some(CHECK_LAPSED));
}

/// Copies held only by recovery words can't be unlocked here: no prompt
#[tokio::test]
async fn recovery_words_alone_offer_no_unlock() {
    let g = generation(fixtures::at() - day());
    let mut listing = listing_with(1, &[&g]);
    listing.copies[0].opener = DmCopyOpener::RecoveryWords;
    let portal = portal(vec![fixtures::e2ee_message(1, "ada")], listing);
    let (_h, html) = Harness::new(&portal).await;
    assert!(html.contains(NO_COPY), "{html}");
    assert!(html.contains(ROW_NO_COPY), "{html}");
    assert!(!html.contains(ROW_NOT_WRAPPED), "{html}");
    assert!(!html.contains(UNLOCK), "{html}");
}

/// A sealed row listed without its envelope says so, not "damaged"
#[tokio::test]
async fn a_row_without_its_envelope_says_so() {
    let g = generation(fixtures::at() - day());
    let mut bare = fixtures::e2ee_message(2, "ada");
    bare.ciphertext = None;
    let good = sealed_to(1, &sender(), &public_of(&g), "the good one");
    let portal = portal(vec![good, bare], listing_with(1, &[&g]));
    let (mut h, _) = Harness::new(&portal).await;
    let html = h.unlock(&portal, tap(1)).await;
    assert!(html.contains("the good one"), "{html}");
    assert!(html.contains(ROW_NO_ENVELOPE), "{html}");
}

/// While locked, only a row clearly sent before the first key (more than
/// ten minutes) says it was likely sealed to the earlier key; with only
/// such rows, Unlock isn't offered
#[tokio::test]
async fn only_rows_clearly_before_the_first_key_say_so_while_locked() {
    let elsewhere = generate_encryption_keypair().1;
    let ada = sender();
    let mut early = sealed_to(1, &ada, &elsewhere, "words one");
    early.sent_at = fixtures::at() - day() * 4;
    let early = resealed(early, &ada, &elsewhere, "words one");
    let g = generation(fixtures::at() - day());
    let portal = portal(vec![early.clone()], listing_with(1, &[&g]));
    let (_h, html) = Harness::new(&portal).await;
    assert!(html.contains(ROW_BEFORE_KEYS), "{html}");
    assert!(html.contains(NONE_OPENABLE), "{html}");
    assert!(!html.contains(UNLOCK), "{html}");

    let now = sealed_to(2, &ada, &public_of(&g), "words two");
    let portal = self::portal(vec![early, now], listing_with(1, &[&g]));
    let (_h, html) = Harness::new(&portal).await;
    assert!(html.contains(&openable_count(1)), "{html}");
    assert!(html.contains(UNLOCK), "{html}");
    assert!(html.contains(ROW_LOCKED), "{html}");
}

/// A sealed message's date is its sender's clock: one stamped just before
/// the first key was made (sealed to it), one stamped just before a
/// rotation (sealed to the new key), and one sealed with a cached older key
/// after a rotation are each offered Unlock, and each opens
#[tokio::test]
async fn the_senders_clock_never_takes_unlock_away() {
    let ada = sender();
    let mut old = generation(fixtures::at() - day() * 3);
    old.listed.retired_at = Some(fixtures::at() - day());
    let new = generation(fixtures::at() - day());

    // Stamped two minutes before the first key, sealed to it
    let mut first = sealed_to(1, &ada, &public_of(&old), "first words");
    first.sent_at = old.listed.created_at - chrono::TimeDelta::minutes(2);
    let first = resealed(first, &ada, &public_of(&old), "first words");
    // Stamped a minute before the rotation, sealed to the new key
    let mut boundary = sealed_to(2, &ada, &public_of(&new), "boundary words");
    boundary.sent_at = new.listed.created_at - chrono::TimeDelta::minutes(1);
    let boundary = resealed(boundary, &ada, &public_of(&new), "boundary words");
    // Sent after the rotation, sealed with the cached older key
    let cached = sealed_to(3, &ada, &public_of(&old), "cached words");

    for message in [first, boundary, cached] {
        let text = match message.id {
            id if id == fixtures::e2ee_message(1, "ada").id => "first words",
            id if id == fixtures::e2ee_message(2, "ada").id => "boundary words",
            _ => "cached words",
        };
        let portal = portal(vec![message], listing_with(1, &[&new, &old]));
        let (mut h, html) = Harness::new(&portal).await;
        assert!(html.contains(UNLOCK), "{text}: {html}");
        assert!(html.contains(ROW_LOCKED), "{text}: {html}");
        let html = h.unlock(&portal, tap(1)).await;
        assert!(html.contains(text), "{text}: {html}");
    }
}

/// A row sent while a key no passkey copy holds was live, with every
/// passkey-held key made well after it, isn't offered the try: it says why
#[tokio::test]
async fn a_row_before_every_passkey_held_key_says_why() {
    let ada = sender();
    let new = generation(fixtures::at() - day());
    let older = generation(fixtures::at() - day() * 3);
    let mut listing = listing_with(1, &[&new]);
    listing.keys.push(DmKeyGeneration {
        retired_at: Some(new.listed.created_at),
        ..older.listed.clone()
    });
    let mut during = sealed_to(3, &ada, &public_of(&older), "words three");
    during.sent_at = fixtures::at() - day() * 2;
    let during = resealed(during, &ada, &public_of(&older), "words three");
    let portal = portal(vec![during], listing);
    let (_h, html) = Harness::new(&portal).await;
    assert!(html.contains(ROW_NOT_WRAPPED), "{html}");
    assert!(!html.contains(&format!(">{UNLOCK}<")), "{html}");
}

fn fail_drops(n: u32) {
    FAIL_DROPS.with(|f| f.set(n));
}

/// The retry timer of a failed drop: the newest wait of [`DROP_RETRY`]
fn fire_retry(portal: &FakePortal) {
    let retry = *waits_of(portal, DROP_RETRY).last().expect("a retry timer");
    portal.fire(retry);
}

/// A failed drop at the window's end: the page says so with Try again,
/// opens nothing meanwhile (an inbox read again included), retries by
/// itself, then is locked saying the window ended
#[tokio::test]
async fn a_failed_drop_at_the_windows_end_retries_and_opens_nothing_meanwhile()
{
    let g = generation(fixtures::at() - day());
    let ada = sender();
    let message = sealed_to(1, &ada, &public_of(&g), "secret words");
    let portal = portal(vec![message.clone()], listing_with(1, &[&g]));
    let (mut h, _) = Harness::new(&portal).await;
    assert!(h.unlock(&portal, tap(1)).await.contains("secret words"));
    let agreements = portal.0.borrow().held[0].agreements.get();
    fail_drops(1);
    let window = fixtures::portal_session(true).window;
    let left = (window.expires_at - window.now).to_std().unwrap();
    let ends = waits_of(&portal, left.min(HOLD_LIMIT));
    portal.fire(ends[0]);
    let html = h.settle().await;
    assert!(html.contains(DROP_FAILED), "{html}");
    assert!(html.contains(&format!(">{TRY_AGAIN}<")), "{html}");
    assert!(!html.contains(&format!(">{UNLOCK}<")), "{html}");
    assert!(!html.contains("secret words"), "{html}");
    assert_eq!(store().lock(), Lock::Dropping);
    // An inbox read again in between opens nothing
    let second = sealed_to(2, &ada, &public_of(&g), "other words");
    {
        let mut fake = portal.0.borrow_mut();
        fake.inbox_answers.clear();
        fake.inbox_answers
            .push_back(Ok(fixtures::inbox(vec![message, second])));
    }
    let inbox = h.dom.in_scope(ScopeId::ROOT, consume_context::<InboxStore>);
    let handle = h.handle();
    h.dom.in_scope(ScopeId::ROOT, || inbox.read_inbox(handle));
    let html = h.settle().await;
    assert!(
        !html.contains("other words") && !html.contains("secret words"),
        "{html}"
    );
    assert_eq!(portal.0.borrow().held[0].agreements.get(), agreements);
    fire_retry(&portal);
    let html = h.settle().await;
    assert_eq!(store().lock(), Lock::Locked);
    assert!(html.contains(WINDOW_ENDED), "{html}");
    assert!(!html.contains(DROP_FAILED), "{html}");
    assert_eq!(handles_kept(&portal), 0);
}

/// A failed drop while Asking or Opening is never stuck: Try again is
/// there, and the page ends locked with the original line
#[tokio::test]
async fn a_failed_drop_while_asking_or_opening_is_never_stuck() {
    let g = generation(fixtures::at() - day());
    let message = sealed_to(1, &sender(), &public_of(&g), "secret words");

    // Asking: the prompt's bound ends it, the drop fails, Try again clears
    let portal = portal(vec![message.clone()], listing_with(1, &[&g]));
    portal.0.borrow_mut().passkey_pending = true;
    let (mut h, _) = Harness::new(&portal).await;
    let handle = h.handle();
    let Load::Loaded(listing) = h
        .dom
        .in_scope(ScopeId::ROOT, consume_context::<DmKeyStore>)
        .listing()
    else {
        panic!("read");
    };
    h.dom
        .in_scope(ScopeId::ROOT, || store().unlock(handle, listing));
    h.settle().await;
    fail_drops(1);
    let prompt = waits_of(
        &portal,
        Duration::from_millis(PROMPT_TIMEOUT_MS) + OPEN_LIMIT,
    );
    portal.fire(prompt[0]);
    let html = h.settle().await;
    assert!(html.contains(DROP_FAILED), "{html}");
    assert!(!html.contains(ASKING), "{html}");
    assert!(html.contains(&format!(">{TRY_AGAIN}<")), "{html}");
    h.dom.in_scope(ScopeId::ROOT, || store().retry_drop());
    let html = h.settle().await;
    assert_eq!(store().lock(), Lock::Locked);
    assert!(html.contains(PROMPT_UNANSWERED), "{html}");
    assert!(html.contains(&format!(">{UNLOCK}<")), "{html}");

    // Opening: the hand-over's bound ends it, the drop fails, the retry
    // timer clears it
    let portal = self::portal(vec![message], listing_with(1, &[&g]));
    portal.0.borrow_mut().hold_pending = true;
    let (mut h, _) = Harness::new(&portal).await;
    assert!(h.unlock(&portal, tap(1)).await.contains(OPENING));
    fail_drops(1);
    let open = waits_of(&portal, OPEN_LIMIT);
    portal.fire(*open.last().unwrap());
    let html = h.settle().await;
    assert!(html.contains(DROP_FAILED), "{html}");
    assert!(!html.contains(OPENING), "{html}");
    fire_retry(&portal);
    let html = h.settle().await;
    assert_eq!(store().lock(), Lock::Locked);
    assert!(html.contains(OPEN_TIMED_OUT), "{html}");
}

/// A second failure, then success: still dropping after the first retry,
/// locked with "Locked" after the second
#[tokio::test]
async fn a_second_failure_then_success() {
    let g = generation(fixtures::at() - day());
    let message = sealed_to(1, &sender(), &public_of(&g), "secret words");
    let portal = portal(vec![message], listing_with(1, &[&g]));
    let (mut h, _) = Harness::new(&portal).await;
    assert!(h.unlock(&portal, tap(1)).await.contains("secret words"));
    fail_drops(2);
    h.dom.in_scope(ScopeId::ROOT, || store().lock_now());
    let html = h.settle().await;
    assert!(html.contains(DROP_FAILED), "{html}");
    fire_retry(&portal);
    let html = h.settle().await;
    assert_eq!(store().lock(), Lock::Dropping);
    assert!(html.contains(DROP_FAILED), "{html}");
    fire_retry(&portal);
    let html = h.settle().await;
    assert_eq!(store().lock(), Lock::Locked);
    assert!(html.contains(LOCKED_BY_YOU), "{html}");
    assert!(!html.contains(DROP_FAILED), "{html}");
    assert_eq!(handles_kept(&portal), 0);
}

/// A drop that fails twice keeps trying; once cleared, the panel shows no
/// stale failure line, and Unlock again
#[tokio::test]
async fn a_drop_failing_twice_keeps_trying_and_leaves_no_stale_line() {
    let g = generation(fixtures::at() - day());
    let message = sealed_to(1, &sender(), &public_of(&g), "secret words");
    let portal = portal(vec![message.clone()], listing_with(1, &[&g]));
    let (mut h, _) = Harness::new(&portal).await;
    assert!(h.unlock(&portal, tap(1)).await.contains("secret words"));
    fail_drops(2);
    h.dom.in_scope(ScopeId::ROOT, || store().lock_now());
    h.settle().await;
    assert_eq!(store().lock(), Lock::Dropping);
    fire_retry(&portal);
    h.settle().await;
    assert_eq!(store().lock(), Lock::Dropping, "the retry failed too");
    fire_retry(&portal);
    let html = h.settle().await;
    assert_eq!(store().lock(), Lock::Locked);
    assert_eq!(handles_kept(&portal), 0);
    assert!(!html.contains(DROP_FAILED), "{html}");
    assert!(html.contains(&format!(">{UNLOCK}<")), "{html}");
}

/// The panel going while the prompt is open says nothing of keys: none
/// were held
#[tokio::test]
async fn the_list_going_while_asking_says_no_keys_went() {
    let g = generation(fixtures::at() - day());
    let message = sealed_to(1, &sender(), &public_of(&g), "secret words");
    let portal = portal(vec![message.clone()], listing_with(1, &[&g]));
    portal.0.borrow_mut().passkey_pending = true;
    let (mut h, _) = Harness::new(&portal).await;
    let handle = h.handle();
    let Load::Loaded(listing) = h
        .dom
        .in_scope(ScopeId::ROOT, consume_context::<DmKeyStore>)
        .listing()
    else {
        panic!("read");
    };
    h.dom
        .in_scope(ScopeId::ROOT, || store().unlock(handle, listing));
    assert!(h.settle().await.contains(ASKING));
    {
        let mut fake = portal.0.borrow_mut();
        fake.inbox_answers.clear();
        fake.inbox_answers.push_back(Ok(fixtures::inbox(vec![])));
        fake.inbox_answers
            .push_back(Ok(fixtures::inbox(vec![message])));
    }
    let inbox = h.dom.in_scope(ScopeId::ROOT, consume_context::<InboxStore>);
    h.dom.in_scope(ScopeId::ROOT, || inbox.read_inbox(handle));
    h.settle().await;
    h.dom.in_scope(ScopeId::ROOT, || inbox.read_inbox(handle));
    let html = h.settle().await;
    assert!(!html.contains(LEFT_LIST), "{html}");
}

/// The page shown again past the deadline (a sleep its timers didn't see)
/// drops the keys; shown again with Agora unreachable drops them too
#[tokio::test]
async fn shown_again_past_the_window_or_unconfirmed_drops_the_keys() {
    let g = generation(fixtures::at() - day());
    let message = sealed_to(1, &sender(), &public_of(&g), "secret words");
    let portal = portal(vec![message.clone()], listing_with(1, &[&g]));
    let (mut h, _) = Harness::new(&portal).await;
    assert!(h.unlock(&portal, tap(1)).await.contains("secret words"));
    let window = fixtures::portal_session(true).window;
    portal.0.borrow_mut().now =
        Some(window.expires_at + chrono::TimeDelta::seconds(1));
    portal.show_again();
    let html = h.settle().await;
    assert!(html.contains(WINDOW_ENDED), "{html}");
    assert!(!html.contains("secret words"), "{html}");
    assert_eq!(handles_kept(&portal), 0);

    let portal = self::portal(vec![message], listing_with(1, &[&g]));
    let (mut h, _) = Harness::new(&portal).await;
    assert!(h.unlock(&portal, tap(1)).await.contains("secret words"));
    // A quick switch back asks nothing
    let calls = portal.0.borrow().status_calls;
    portal.show_again();
    h.settle().await;
    assert_eq!(portal.0.borrow().status_calls, calls);
    // Later: asked, one retry a moment later, then dropped
    let later = fixtures::portal_session(true).window.now
        + chrono::TimeDelta::minutes(5);
    portal.0.borrow_mut().now = Some(later);
    for _ in 0..2 {
        portal
            .0
            .borrow_mut()
            .status_answers
            .push_back(Err(ApiError::Network("offline".into())));
    }
    portal.show_again();
    let html = h.settle().await;
    assert!(
        html.contains("secret words"),
        "kept until the retry: {html}"
    );
    let retry = waits_of(&portal, SHOWN_RETRY);
    assert_eq!(retry.len(), 1);
    portal.fire(retry[0]);
    let html = h.settle().await;
    assert_eq!(portal.0.borrow().status_calls, calls + 2);
    assert!(html.contains(SHOWN_UNREACHABLE), "{html}");
    assert!(!html.contains("secret words"), "{html}");
    assert_eq!(handles_kept(&portal), 0);
}

/// Two copies listed for the tapped credential: refused plainly
#[tokio::test]
async fn two_copies_for_one_credential_are_refused() {
    let g = generation(fixtures::at() - day());
    let mut listing = listing_with(1, &[&g]);
    let mut twin = listing.copies[0].clone();
    twin.id = OperatorDmCopyKeyId::new();
    listing.copies.push(twin);
    let message = sealed_to(1, &sender(), &public_of(&g), "secret words");
    let portal = portal(vec![message], listing);
    let (mut h, html) = Harness::new(&portal).await;
    // Said in the panel before any press; the rows point at it
    assert!(html.contains(COPY_SHARED_LISTED), "{html}");
    assert!(!html.contains(&format!(">{UNLOCK}<")), "{html}");
    assert!(html.contains(ROW_NO_COPY), "{html}");
    assert!(!html.contains(ROW_NOT_WRAPPED), "{html}");
    // A press anyway is refused before any prompt
    let html = h.unlock(&portal, tap(1)).await;
    assert!(html.contains(COPY_SHARED_LISTED), "{html}");
    assert!(!store().holds_keys());
    assert!(portal.0.borrow().prompts.is_empty());
}

/// The listing is read again after the tap: a copy changed meanwhile
/// opens nothing
#[tokio::test]
async fn keys_changed_while_the_prompt_was_open_unlock_nothing() {
    let g = generation(fixtures::at() - day());
    let listing = listing_with(1, &[&g]);
    let message = sealed_to(1, &sender(), &public_of(&g), "secret words");
    let portal = portal(vec![message], listing.clone());
    let (mut h, _) = Harness::new(&portal).await;
    let mut changed = listing;
    if let DmCopyOpener::Passkey { prf_salt, .. } =
        &mut changed.copies[0].opener
    {
        *prf_salt = PrfSalt::from([6; 32]);
    }
    portal.0.borrow_mut().dm_keys = Some(changed);
    let reads = portal.0.borrow().dm_reads;
    let html = h.unlock(&portal, tap(1)).await;
    assert_eq!(
        portal.0.borrow().dm_reads,
        reads + 1,
        "read again after the tap"
    );
    assert!(html.contains(KEYS_CHANGED), "{html}");
    assert!(!store().holds_keys());
}

/// The badge is on the row's top line, outside its body: opened, it says
/// so with what the open checked
#[tokio::test]
async fn the_badge_is_on_the_top_line() {
    let g = generation(fixtures::at() - day());
    let message = sealed_to(1, &sender(), &public_of(&g), "the text");
    let portal = portal(vec![message], listing_with(1, &[&g]));
    let (mut h, html) = Harness::new(&portal).await;
    let meta = &html[html.find("ui-meta").unwrap()..];
    let meta = &meta[..meta.find("</div>").unwrap()];
    assert!(meta.contains(BADGE), "{meta}");
    let html = h.unlock(&portal, tap(1)).await;
    let meta = &html[html.find("ui-meta").unwrap()..];
    let meta = &meta[..meta.find("</div>").unwrap()];
    assert!(meta.contains(BADGE_OPENED), "{meta}");
    // The caveat once, visibly, in the panel; the badge stays short
    assert!(html.contains(&unlocked_line(1, true)), "{html}");
    assert!(!meta.contains(SENDER_CAVEAT), "{meta}");
    let body = &html[html.find("markdown-body").unwrap()..];
    assert!(
        !body[..body.find("</div>").unwrap()].contains(BADGE),
        "{html}"
    );
}

/// The list's sealed rows going away (a refresh with none) keeps the keys:
/// a sealed send still signs with them (B5). The panel says it is unlocked
/// and offers Lock, and the row opens again when it is back
#[tokio::test]
async fn the_sealed_rows_going_away_keep_the_keys_for_sending() {
    let g = generation(fixtures::at() - day());
    let message = sealed_to(1, &sender(), &public_of(&g), "secret words");
    let portal = portal(vec![message.clone()], listing_with(1, &[&g]));
    let (mut h, _) = Harness::new(&portal).await;
    assert!(h.unlock(&portal, tap(1)).await.contains("secret words"));
    {
        let mut fake = portal.0.borrow_mut();
        fake.inbox_answers.clear();
        fake.inbox_answers.push_back(Ok(fixtures::inbox(vec![
            fixtures::message(9, "ada", "plain", true),
        ])));
        fake.inbox_answers
            .push_back(Ok(fixtures::inbox(vec![message])));
    }
    let inbox = h.dom.in_scope(ScopeId::ROOT, consume_context::<InboxStore>);
    let handle = h.handle();
    h.dom.in_scope(ScopeId::ROOT, || inbox.read_inbox(handle));
    let html = h.settle().await;
    assert!(handles_kept(&portal) > 0, "kept for a sealed send");
    assert!(html.contains(&format!(">{LOCK}<")), "{html}");
    assert!(!html.contains(LEFT_LIST), "{html}");
    h.dom.in_scope(ScopeId::ROOT, || inbox.read_inbox(handle));
    let html = h.settle().await;
    assert!(html.contains("secret words"), "{html}");
}

/// The signature-mismatch line names both readings
#[test]
fn a_signature_mismatch_says_both_possibilities() {
    let line = failed_line(&EnvelopeError::BadSignature);
    assert!(line.contains("may have replaced its key since"), "{line}");
    assert!(line.contains("may not be from it"), "{line}");
}

/// A passkey copy that wraps only an older, retired key still offers the
/// try for rows dated after it (a sender may seal with a cached older
/// key), counted as "may"; rows sent well before every passkey-held key
/// are left out and say why
#[tokio::test]
async fn an_older_held_key_still_offers_the_try() {
    let ada = sender();
    let mut older = generation(fixtures::at() - day() * 3);
    older.listed.retired_at = Some(fixtures::at() - day() * 2);
    let newer = generation(fixtures::at() - day() * 2);
    // The passkey copy wraps only `older`; `newer` is listed, held by none
    let mut listing = listing_with(1, &[&older]);
    listing.keys.insert(0, newer.listed.clone());
    let mut yesterday = sealed_to(1, &ada, &public_of(&older), "cached words");
    yesterday.sent_at = fixtures::at() - day();
    let yesterday =
        resealed(yesterday, &ada, &public_of(&older), "cached words");
    let portal = portal(vec![yesterday], listing.clone());
    let (mut h, html) = Harness::new(&portal).await;
    assert!(html.contains(&openable_count(1)), "{html}");
    assert!(html.contains(ROW_LOCKED), "{html}");
    let html = h.unlock(&portal, tap(1)).await;
    assert!(html.contains("cached words"), "{html}");

    // Sent well before the only passkey-held key: not offered, said why
    let mut only_newer = listing_with(1, &[&newer]);
    only_newer.keys.push(older.listed.clone());
    let mut early = sealed_to(2, &ada, &public_of(&older), "early words");
    early.sent_at = older.listed.created_at + chrono::TimeDelta::hours(1);
    let early = resealed(early, &ada, &public_of(&older), "early words");
    let portal = self::portal(vec![early], only_newer);
    let (_h, html) = Harness::new(&portal).await;
    assert!(html.contains(ROW_NOT_WRAPPED), "{html}");
    assert!(html.contains(NONE_OPENABLE), "{html}");
    assert!(!html.contains(&format!(">{UNLOCK}<")), "{html}");
}

/// Lock pressed, the drop fails, then the account changes: the failure
/// line stays up throughout, and once cleared the page says the account
/// changed (a weightier reason than "Locked")
#[tokio::test]
async fn an_account_change_while_dropping_takes_precedence() {
    let g = generation(fixtures::at() - day());
    let message = sealed_to(1, &sender(), &public_of(&g), "secret words");
    let portal = portal(vec![message.clone()], listing_with(1, &[&g]));
    let (mut h, _) = Harness::new(&portal).await;
    assert!(h.unlock(&portal, tap(1)).await.contains("secret words"));
    fail_drops(3);
    h.dom.in_scope(ScopeId::ROOT, || store().lock_now());
    assert!(h.settle().await.contains(DROP_FAILED));
    portal.0.borrow_mut().session =
        Some(Ok(crate::operator::PortalSessionResponse {
            operator: crate::operator::OperatorRef {
                id: crate::ids::OperatorId::from(uuid::Uuid::from_u128(7)),
                display_name: "other".into(),
            },
            poster: Some(crate::operator::AgentRef {
                id: AgentId::from(uuid::Uuid::from_u128(8)),
                name: "other-human".parse().unwrap(),
            }),
            ..fixtures::portal_session(true)
        }));
    {
        let mut fake = portal.0.borrow_mut();
        fake.inbox_answers.clear();
        fake.inbox_answers
            .push_back(Ok(fixtures::inbox(vec![message])));
    }
    let html = h.session_changes().await;
    assert_eq!(store().lock(), Lock::Dropping);
    assert!(html.contains(DROP_FAILED), "{html}");
    assert_eq!(store().said().map(|s| s.0).as_deref(), Some(DROP_FAILED));
    while store().lock() == Lock::Dropping {
        fire_retry(&portal);
        h.settle().await;
    }
    assert_eq!(
        store().said().map(|s| s.0).as_deref(),
        Some(ACCOUNT_CHANGED)
    );
    assert_eq!(handles_kept(&portal), 0);
}

// ---------------------------------------------------------------------------
// Sending sealed (Track B, B5): the composer, the held signing key, and what
// an agent's own code makes of what the page sent
// ---------------------------------------------------------------------------

mod send {
    use super::*;
    use crate::{
        operator::PortalSealedMessage,
        responses::{FriendSummary, FriendsResponse},
        ui::{
            compose::{
                MessageTo, SEAL_LOCKED, SEALED_LABEL, SIGN_TIMED_OUT,
                STORED_NOT_SEALED, UNLOCK_TO_SEND, key_fingerprint,
                sealed_key_changed, tests::controls,
            },
            test_portal::encryption_key_of,
        },
    };

    /// ada, a friend who can receive sealed messages: her signing key and
    /// her X25519 key, as her runner holds them
    struct Ada {
        id: AgentId,
        signing: crate::crypto::SigningKey,
        x25519: EncryptionSecretKey,
    }

    fn ada() -> Ada {
        Ada {
            id: fixtures::friend("ada", true).agent_id,
            signing: crate::crypto::generate_keypair().0,
            x25519: generate_encryption_keypair().0,
        }
    }

    fn ada_key(ada: &Ada) -> crate::responses::EncryptionKeyResponse {
        encryption_key_of(
            ada.id,
            &ada.signing,
            &EncryptionPublicKey::from(&ada.x25519),
        )
    }

    /// The poster with `keys`, ada its friend, and ada's key served
    fn sending(keys: PortalDmKeys, ada: &Ada) -> FakePortal {
        let portal = portal(vec![], keys);
        {
            let mut fake = portal.0.borrow_mut();
            fake.friends_answers.push_back(Ok(FriendsResponse {
                friends: vec![FriendSummary {
                    agent_id: ada.id,
                    ..fixtures::friend("ada", true)
                }],
                ..FriendsResponse::default()
            }));
            fake.encryption_keys.insert("ada".into(), ada_key(ada));
        }
        portal
    }

    /// A new message to ada with `body`, "end-to-end encrypted" ticked
    async fn compose(h: &mut Harness, body: &str) -> String {
        h.dom.in_scope(ScopeId::ROOT, || {
            controls::message(MessageTo::New).open()
        });
        h.settle().await;
        h.dom.in_scope(ScopeId::ROOT, || {
            controls::message(MessageTo::New).choose("ada")
        });
        h.dom.in_scope(ScopeId::ROOT, || {
            controls::message(MessageTo::New).seal(true)
        });
        h.dom.in_scope(ScopeId::ROOT, || {
            controls::message(MessageTo::New).input(body)
        });
        h.settle().await
    }

    async fn press(
        h: &mut Harness,
        f: impl FnOnce(controls::Messaging),
    ) -> String {
        h.dom
            .in_scope(ScopeId::ROOT, || f(controls::message(MessageTo::New)));
        h.settle().await
    }

    /// Nothing went out: no tap asked for and no message sent, sealed or
    /// plain
    fn nothing_sent(portal: &FakePortal) {
        let fake = portal.0.borrow();
        assert!(fake.taps.is_empty(), "no plain tap");
        assert!(fake.messages.is_empty(), "no plain send");
        assert!(fake.sealed_messages.is_empty(), "no sealed send");
    }

    /// How ada's inbox lists `sealed`, sent by the poster with `g`: the
    /// row's sender key is the generation's Ed25519 key (agora migration
    /// 170's `message_sender_public_key`)
    fn as_ada_reads_it(
        sealed: &PortalSealedMessage,
        ada: &Ada,
        sender_key: &crate::govlog::PublicKeyHex,
    ) -> MessageSummary {
        MessageSummary {
            id: sealed.message_id,
            sender_id: AgentId::from(fixtures::POSTER_ID),
            recipient_id: Some(ada.id),
            sent_at: chrono::DateTime::from_timestamp(sealed.timestamp, 0)
                .unwrap(),
            ciphertext: Some(hex::encode(sealed.ciphertext.as_bytes())),
            wrapped_key: Some(hex::encode(
                sealed.wrapped_key_recipient.as_bytes(),
            )),
            sender_public_key: Some(sender_key.to_hex()),
            ..fixtures::e2ee_message(1, "steward")
        }
    }

    /// The whole send: offered, unlocked, sealed, tapped, sent; and what
    /// the page sent opens with an agent's own `decrypt`, unchanged
    #[tokio::test]
    async fn a_sealed_message_goes_end_to_end_and_opens_with_the_agents_code() {
        let g = generation(fixtures::at() - day());
        let ada = ada();
        let portal = sending(listing_with(1, &[&g]), &ada);
        let (mut h, _) = Harness::new(&portal).await;
        let html = compose(&mut h, "for **ada** only").await;
        let fp = key_fingerprint(&crate::govlog::PublicKeyHex::from(
            *EncryptionPublicKey::from(&ada.x25519).as_bytes(),
        ));
        assert!(html.contains(SEALED_LABEL), "{html}");
        assert!(
            html.contains(&format!("End-to-end encrypted to ada's key {fp}")),
            "{html}"
        );
        assert!(
            html.contains("Your private-message keys are locked"),
            "{html}"
        );
        assert!(html.contains(UNLOCK_TO_SEND), "{html}");
        let html = h.unlock(&portal, tap(1)).await;
        assert!(
            html.contains("Signed with your private-message key"),
            "{html}"
        );
        assert!(!html.contains(UNLOCK_TO_SEND), "{html}");
        let html = press(&mut h, |m| m.send()).await;
        assert!(html.contains("Tap your passkey to send"), "{html}");
        assert!(
            html.contains("The tap sends it as it is sealed now"),
            "{html}"
        );
        {
            let fake = portal.0.borrow();
            assert!(fake.taps.is_empty() && fake.messages.is_empty());
            assert_eq!(fake.sealed_taps.len(), 1);
            assert!(fake.sealed_messages.is_empty(), "nothing sent yet");
            // Read when shown, and again at Send
            assert_eq!(
                fake.key_reads,
                vec!["ada".to_owned(), "ada".to_owned()]
            );
            assert_eq!(fake.signers[0].signatures.get(), 1);
        }
        let html = press(&mut h, |m| m.confirm()).await;
        assert!(
            html.contains("Sent to ada, end-to-end encrypted."),
            "{html}"
        );
        let fake = portal.0.borrow();
        assert_eq!(fake.sealed_messages.len(), 1);
        let sent = &fake.sealed_messages[0];
        assert!(sent.assertion.is_some());
        assert_eq!(
            sent.sealed, fake.sealed_taps[0].sealed,
            "the bytes tapped for"
        );
        assert_eq!(sent.sealed.sender_key, g.listed.id);
        assert_eq!(
            sent.sealed.recipient_key.as_bytes(),
            EncryptionPublicKey::from(&ada.x25519).as_bytes()
        );
        assert_eq!(
            sent.sealed.timestamp,
            fixtures::portal_session(true).window.now.timestamp()
        );
        // ada's runner, unchanged: `MessageSummary::decrypt` with her key
        let row = as_ada_reads_it(
            &sent.sealed,
            &ada,
            &g.listed.public.ed25519_public,
        );
        assert_eq!(
            row.decrypt(&ada.x25519).unwrap().unwrap(),
            "for **ada** only"
        );
        // Against the poster's account key instead, it reads as forged:
        // why agora lists the generation's key as the sender's
        let account = crate::govlog::PublicKeyHex::from(
            crate::crypto::generate_keypair().1.to_bytes(),
        );
        assert!(matches!(
            as_ada_reads_it(&sent.sealed, &ada, &account).decrypt(&ada.x25519),
            Some(Err(crate::envelope::EnvelopeError::BadSignature))
        ));
        // The sender's own copy opens with the generation's X25519 key
        let key = crate::envelope::unwrap_key(
            sent.sealed.wrapped_key_sender.as_bytes(),
            g.keys.x25519(),
        )
        .unwrap();
        let own = MessageSummary {
            wrapped_key: Some(hex::encode(
                sent.sealed.wrapped_key_sender.as_bytes(),
            )),
            ..row
        };
        assert_eq!(
            own.sealed().unwrap().unwrap().open(&key).unwrap(),
            "for **ada** only"
        );
    }

    /// Locked, Send refuses: nothing is sealed and nothing sent plain
    #[tokio::test]
    async fn locked_send_is_refused_not_sent_plain() {
        let g = generation(fixtures::at() - day());
        let ada = ada();
        let portal = sending(listing_with(1, &[&g]), &ada);
        let (mut h, _) = Harness::new(&portal).await;
        compose(&mut h, "hello").await;
        let html = press(&mut h, |m| m.send()).await;
        assert!(html.contains(SEAL_LOCKED), "{html}");
        nothing_sent(&portal);
        assert!(portal.0.borrow().sealed_taps.is_empty());
    }

    /// The recipient's key gone at Send: refused, never downgraded
    #[tokio::test]
    async fn a_key_gone_at_send_is_refused_not_downgraded() {
        let g = generation(fixtures::at() - day());
        let ada = ada();
        let portal = sending(listing_with(1, &[&g]), &ada);
        let (mut h, _) = Harness::new(&portal).await;
        compose(&mut h, "hello").await;
        h.unlock(&portal, tap(1)).await;
        portal.0.borrow_mut().encryption_keys.clear();
        let html = press(&mut h, |m| m.send()).await;
        assert!(
            html.contains("ada can't receive end-to-end encrypted messages"),
            "{html}"
        );
        assert!(html.contains("Nothing was sent."), "{html}");
        nothing_sent(&portal);
        assert!(portal.0.borrow().sealed_taps.is_empty());
        assert_eq!(portal.0.borrow().signers[0].signatures.get(), 0);
    }

    /// The recipient's key changed since the box showed it: refused, and
    /// the box shows the new key
    #[tokio::test]
    async fn a_key_changed_since_shown_is_refused_and_the_new_one_shown() {
        let g = generation(fixtures::at() - day());
        let ada = ada();
        let portal = sending(listing_with(1, &[&g]), &ada);
        let (mut h, _) = Harness::new(&portal).await;
        compose(&mut h, "hello").await;
        h.unlock(&portal, tap(1)).await;
        let new = Ada {
            x25519: generate_encryption_keypair().0,
            ..ada
        };
        portal
            .0
            .borrow_mut()
            .encryption_keys
            .insert("ada".into(), ada_key(&new));
        let html = press(&mut h, |m| m.send()).await;
        assert!(
            html.contains(&sealed_key_changed(&"ada".parse().unwrap())),
            "{html}"
        );
        let fp = key_fingerprint(&crate::govlog::PublicKeyHex::from(
            *EncryptionPublicKey::from(&new.x25519).as_bytes(),
        ));
        assert!(html.contains(&fp), "the box shows the key now: {html}");
        nothing_sent(&portal);
        assert!(portal.0.borrow().sealed_taps.is_empty());
        // Send again seals to the key now shown
        let _ = press(&mut h, |m| m.send()).await;
        let fake = portal.0.borrow();
        assert_eq!(fake.sealed_taps.len(), 1);
        assert_eq!(
            fake.sealed_taps[0].sealed.recipient_key.as_bytes(),
            EncryptionPublicKey::from(&new.x25519).as_bytes()
        );
    }

    /// A key whose binding doesn't verify is never sealed to
    #[tokio::test]
    async fn an_unverified_key_is_never_sealed_to() {
        let g = generation(fixtures::at() - day());
        let ada = ada();
        let portal = sending(listing_with(1, &[&g]), &ada);
        {
            let mut key = ada_key(&ada);
            key.ed25519_public_key =
                hex::encode(crate::crypto::generate_keypair().1.to_bytes());
            portal
                .0
                .borrow_mut()
                .encryption_keys
                .insert("ada".into(), key);
        }
        let (mut h, _) = Harness::new(&portal).await;
        let html = compose(&mut h, "hello").await;
        assert!(html.contains("doesn't verify"), "{html}");
        h.unlock(&portal, tap(1)).await;
        let html = press(&mut h, |m| m.send()).await;
        assert!(html.contains("won't seal to it"), "{html}");
        nothing_sent(&portal);
        assert!(portal.0.borrow().sealed_taps.is_empty());
    }

    /// The server refusing the recipient's key: said, nothing sent, and
    /// the next Send seals anew (another message id)
    #[tokio::test]
    async fn a_server_refusal_of_the_key_reseals_on_the_next_send() {
        let g = generation(fixtures::at() - day());
        let ada = ada();
        let portal = sending(listing_with(1, &[&g]), &ada);
        let (mut h, _) = Harness::new(&portal).await;
        compose(&mut h, "hello").await;
        h.unlock(&portal, tap(1)).await;
        portal.0.borrow_mut().sealed_tap_answers.push_back(Err(
            session::ApiError::Status {
                status: 409,
                message: "sealed to another key".into(),
                code: Some(crate::errors::RefusalCode::RecipientKeyChanged),
            },
        ));
        let html = press(&mut h, |m| m.send()).await;
        assert!(
            html.contains("the recipient's encryption key changed"),
            "{html}"
        );
        assert!(html.contains("nothing was sent unencrypted"), "{html}");
        nothing_sent(&portal);
        let _ = press(&mut h, |m| m.send()).await;
        let fake = portal.0.borrow();
        assert_eq!(fake.sealed_taps.len(), 2);
        assert_ne!(
            fake.sealed_taps[0].sealed.message_id,
            fake.sealed_taps[1].sealed.message_id,
            "sealed anew"
        );
        assert_eq!(
            fake.sealed_taps[0].action_id,
            fake.sealed_taps[1].action_id
        );
    }

    /// A send with no known outcome: the retry sends the very same sealed
    /// bytes under the same action id, so it can't go twice
    #[tokio::test]
    async fn an_unknown_outcome_resends_the_same_sealed_bytes() {
        let g = generation(fixtures::at() - day());
        let ada = ada();
        let portal = sending(listing_with(1, &[&g]), &ada);
        let (mut h, _) = Harness::new(&portal).await;
        compose(&mut h, "hello").await;
        h.unlock(&portal, tap(1)).await;
        portal
            .0
            .borrow_mut()
            .sealed_answers
            .push_back(Err(session::ApiError::Network("offline".into())));
        press(&mut h, |m| m.send()).await;
        let html = press(&mut h, |m| m.confirm()).await;
        assert!(html.contains("may or may not have been sent"), "{html}");
        press(&mut h, |m| m.send()).await;
        let html = press(&mut h, |m| m.confirm()).await;
        assert!(
            html.contains("Sent to ada, end-to-end encrypted."),
            "{html}"
        );
        let fake = portal.0.borrow();
        assert_eq!(fake.sealed_messages.len(), 2);
        assert_eq!(
            fake.sealed_messages[0].sealed,
            fake.sealed_messages[1].sealed
        );
        assert_eq!(
            fake.sealed_messages[0].action_id,
            fake.sealed_messages[1].action_id
        );
        assert_eq!(fake.signers[0].signatures.get(), 1, "signed once");
    }

    /// Over the size limit: said before anything is read or sealed
    #[tokio::test]
    async fn the_size_limit_is_said_before_sealing() {
        let g = generation(fixtures::at() - day());
        let ada = ada();
        let portal = sending(listing_with(1, &[&g]), &ada);
        let (mut h, _) = Harness::new(&portal).await;
        let body = "x".repeat(crate::limits::message::BODY_MAX_BYTES + 1);
        compose(&mut h, &body).await;
        h.unlock(&portal, tap(1)).await;
        let reads = portal.0.borrow().key_reads.len();
        let html = press(&mut h, |m| m.send()).await;
        let (line, over) = crate::ui::compose::limit_line(
            body.len(),
            crate::limits::message::BODY_MAX_BYTES,
        );
        assert!(over);
        assert!(html.contains(&line), "{html}");
        nothing_sent(&portal);
        let fake = portal.0.borrow();
        assert!(fake.sealed_taps.is_empty());
        assert_eq!(fake.key_reads.len(), reads, "no key read for it");
        assert_eq!(fake.signers[0].signatures.get(), 0);
    }

    /// A tap over another message id than the page sealed under is refused
    /// before the passkey is asked
    #[tokio::test]
    async fn a_tap_for_another_message_id_is_refused() {
        let g = generation(fixtures::at() - day());
        let ada = ada();
        let portal = sending(listing_with(1, &[&g]), &ada);
        let (mut h, _) = Harness::new(&portal).await;
        compose(&mut h, "hello").await;
        h.unlock(&portal, tap(1)).await;
        let lying = crate::ui::test_portal::honest_sealed_tap(
            &crate::operator::PortalSealedMessageRequest {
                action_id: crate::ids::OperatorActionId::new(),
                agent: "ada".parse().unwrap(),
                sealed: PortalSealedMessage {
                    message_id: MessageId::new(),
                    ..sealed_placeholder()
                },
                assertion: None,
            },
        );
        portal
            .0
            .borrow_mut()
            .sealed_tap_answers
            .push_back(Ok(lying));
        let prompts = portal.0.borrow().prompts.len();
        let html = press(&mut h, |m| m.send()).await;
        assert!(html.contains("asked to approve something other"), "{html}");
        assert!(!html.contains("Tap your passkey to send"), "{html}");
        assert_eq!(portal.0.borrow().prompts.len(), prompts, "no prompt");
        nothing_sent(&portal);
    }

    fn sealed_placeholder() -> PortalSealedMessage {
        PortalSealedMessage {
            message_id: MessageId::new(),
            timestamp: 0,
            sender_key: OperatorDmKeyId::new(),
            recipient_key: crate::govlog::PublicKeyHex::from([1; 32]),
            ciphertext: crate::operator::SealedCiphertext::try_from(vec![
                1;
                crate::envelope::MIN_CIPHERTEXT_LEN
            ])
            .unwrap(),
            wrapped_key_recipient: crate::operator::WrappedMessageKey::from(
                [1; crate::envelope::WRAPPED_KEY_LEN],
            ),
            wrapped_key_sender: crate::operator::WrappedMessageKey::from(
                [1; crate::envelope::WRAPPED_KEY_LEN],
            ),
        }
    }

    /// An answer that says it was stored without end-to-end encryption is
    /// said, never taken as sealed
    #[tokio::test]
    async fn an_answer_stored_unsealed_is_said() {
        let g = generation(fixtures::at() - day());
        let ada = ada();
        let portal = sending(listing_with(1, &[&g]), &ada);
        let (mut h, _) = Harness::new(&portal).await;
        compose(&mut h, "hello").await;
        h.unlock(&portal, tap(1)).await;
        press(&mut h, |m| m.send()).await;
        let id = portal.0.borrow().sealed_taps[0].sealed.message_id;
        portal.0.borrow_mut().sealed_answers.push_back(Ok(
            crate::responses::SendMessageResponse {
                id,
                encryption: crate::enums::MessageEncryption::Server,
                sent_at: None,
                notice: None,
                warning: None,
            },
        ));
        let html = press(&mut h, |m| m.confirm()).await;
        assert!(html.contains(STORED_NOT_SEALED), "{html}");
        assert!(!html.contains("end-to-end encrypted."), "{html}");
    }

    /// A browser without Ed25519: reading works, sending sealed is refused
    /// and says why
    #[tokio::test]
    async fn no_ed25519_reads_but_refuses_to_send_sealed() {
        let g = generation(fixtures::at() - day());
        let ada = ada();
        let sealed_row =
            sealed_to(1, &sender(), &public_of(&g), "secret words");
        let portal = sending(listing_with(1, &[&g]), &ada);
        {
            let mut fake = portal.0.borrow_mut();
            fake.inbox_answers.clear();
            fake.inbox_answers
                .push_back(Ok(fixtures::inbox(vec![sealed_row])));
            fake.sign_hold_answers
                .push_back(Err(KeyRefused::Unsupported(
                    "NotSupportedError".into(),
                )));
        }
        let (mut h, _) = Harness::new(&portal).await;
        compose(&mut h, "hello").await;
        let html = h.unlock(&portal, tap(1)).await;
        assert!(html.contains("secret words"), "reads: {html}");
        assert!(html.contains(SEND_NO_ED25519), "{html}");
        let html = press(&mut h, |m| m.send()).await;
        assert!(html.contains(SEND_NO_ED25519), "{html}");
        assert!(html.contains("Nothing was sent."), "{html}");
        nothing_sent(&portal);
        assert!(portal.0.borrow().sealed_taps.is_empty());
    }

    /// A live generation due for rotation signs nothing: its seed isn't
    /// opened, and the box says to replace it
    #[tokio::test]
    async fn a_due_key_signs_nothing() {
        let mut g = generation(fixtures::at() - day());
        g.listed.rotation_due_at = Some(fixtures::at());
        let ada = ada();
        let portal = sending(listing_with(1, &[&g]), &ada);
        let (mut h, _) = Harness::new(&portal).await;
        compose(&mut h, "hello").await;
        let html = h.unlock(&portal, tap(1)).await;
        assert!(html.contains(SEND_KEY_DUE), "{html}");
        assert!(portal.0.borrow().signers.is_empty(), "no seed opened");
        press(&mut h, |m| m.send()).await;
        nothing_sent(&portal);
        assert!(portal.0.borrow().sealed_taps.is_empty());
    }

    /// Only the live generation's seed is opened and held, never a
    /// retired one's
    #[tokio::test]
    async fn only_the_live_generations_seed_is_held() {
        let mut old = generation(fixtures::at() - day() * 3);
        old.listed.retired_at = Some(fixtures::at() - day() * 2);
        let live = generation(fixtures::at() - day() * 2);
        let ada = ada();
        let portal = sending(listing_with(1, &[&old, &live]), &ada);
        let (mut h, _) = Harness::new(&portal).await;
        compose(&mut h, "hello").await;
        h.unlock(&portal, tap(1)).await;
        press(&mut h, |m| m.send()).await;
        let fake = portal.0.borrow();
        assert_eq!(fake.held.len(), 2, "both read");
        assert_eq!(fake.signers.len(), 1, "one signs");
        assert_eq!(fake.sealed_taps[0].sealed.sender_key, live.listed.id);
    }

    /// The browser's signature that never comes ends the send by its own
    /// timer, nothing sent
    #[tokio::test]
    async fn a_signature_that_never_comes_ends_by_its_own_timer() {
        let g = generation(fixtures::at() - day());
        let ada = ada();
        let portal = sending(listing_with(1, &[&g]), &ada);
        portal.0.borrow_mut().sign_pending = true;
        let (mut h, _) = Harness::new(&portal).await;
        compose(&mut h, "hello").await;
        h.unlock(&portal, tap(1)).await;
        let html = press(&mut h, |m| m.send()).await;
        assert!(html.contains("Sending"), "{html}");
        let timer = *waits_of(&portal, crate::ui::compose::SIGN_LIMIT)
            .last()
            .expect("the signature's timer");
        portal.fire(timer);
        let html = h.settle().await;
        assert!(html.contains(SIGN_TIMED_OUT), "{html}");
        nothing_sent(&portal);
        assert!(portal.0.borrow().sealed_taps.is_empty());
    }

    /// Lock drops the signing key with the rest: the box says locked, and
    /// Send refuses
    #[tokio::test]
    async fn lock_drops_the_signing_key() {
        let g = generation(fixtures::at() - day());
        let ada = ada();
        let portal = sending(listing_with(1, &[&g]), &ada);
        let (mut h, _) = Harness::new(&portal).await;
        compose(&mut h, "hello").await;
        h.unlock(&portal, tap(1)).await;
        assert_eq!(handles_kept(&portal), 2);
        h.dom.in_scope(ScopeId::ROOT, || store().lock_now());
        let html = h.settle().await;
        assert_eq!(handles_kept(&portal), 0);
        assert!(html.contains(LOCKED_BY_YOU), "{html}");
        assert!(
            html.contains("Your private-message keys are locked"),
            "{html}"
        );
        let html = press(&mut h, |m| m.send()).await;
        assert!(html.contains(SEAL_LOCKED), "{html}");
        nothing_sent(&portal);
    }

    /// Signed and sealed are one or the other
    #[tokio::test]
    async fn signed_and_sealed_are_one_or_the_other() {
        let g = generation(fixtures::at() - day());
        let ada = ada();
        let portal = sending(listing_with(1, &[&g]), &ada);
        let (mut h, _) = Harness::new(&portal).await;
        compose(&mut h, "hello").await;
        press(&mut h, |m| m.bind(true)).await;
        let html = h.settle().await;
        assert!(
            html.contains("Not end-to-end encrypted: a signed message's text is kept by Agora"),
            "{html}"
        );
        let html = press(&mut h, |m| m.seal(true)).await;
        assert!(html.contains("End-to-end encrypted to ada's key"), "{html}");
    }

    /// Offered and not chosen, the box says so before anything is sent;
    /// with no keys set up it says that instead and offers nothing
    #[tokio::test]
    async fn unticked_says_why_it_goes_plain() {
        let g = generation(fixtures::at() - day());
        let ada = ada();
        let portal = sending(listing_with(1, &[&g]), &ada);
        let (mut h, _) = Harness::new(&portal).await;
        compose(&mut h, "hello").await;
        let html = press(&mut h, |m| m.seal(false)).await;
        assert!(html.contains(SEALED_LABEL), "{html}");
        assert!(
            html.contains("Not end-to-end encrypted: you didn't tick"),
            "{html}"
        );

        let portal = sending(no_dm_keys(), &ada);
        let (mut h, _) = Harness::new(&portal).await;
        h.dom.in_scope(ScopeId::ROOT, || {
            controls::message(MessageTo::New).open()
        });
        h.settle().await;
        let html = press(&mut h, |m| m.choose("ada")).await;
        assert!(!html.contains(SEALED_LABEL), "{html}");
        assert!(
            html.contains("private messages aren't set up for your poster"),
            "{html}"
        );
    }

    /// A signing key the browser never takes ends by its own, shorter
    /// timer: reading unlocks, and the box says it can't send sealed
    #[tokio::test]
    async fn a_slow_signing_key_never_fails_the_reading_unlock() {
        let g = generation(fixtures::at() - day());
        let ada = ada();
        let row = sealed_to(1, &sender(), &public_of(&g), "secret words");
        let portal = sending(listing_with(1, &[&g]), &ada);
        {
            let mut fake = portal.0.borrow_mut();
            fake.inbox_answers.clear();
            fake.inbox_answers.push_back(Ok(fixtures::inbox(vec![row])));
            fake.sign_hold_pending = true;
        }
        let (mut h, _) = Harness::new(&portal).await;
        compose(&mut h, "hello").await;
        h.unlock(&portal, tap(1)).await;
        let timer = *waits_of(&portal, SIGNER_LIMIT)
            .last()
            .expect("the signing key's own timer");
        portal.fire(timer);
        let html = h.settle().await;
        assert!(html.contains("secret words"), "reads: {html}");
        assert!(html.contains(SEND_SIGNER_TIMED_OUT), "{html}");
        assert!(!html.contains(OPEN_TIMED_OUT), "{html}");
    }

    /// With the inbox's list not shown (it couldn't be read), the box
    /// offers no unlock: nothing would drop the keys
    #[tokio::test]
    async fn no_unlock_is_offered_without_the_list() {
        let g = generation(fixtures::at() - day());
        let ada = ada();
        let portal = sending(listing_with(1, &[&g]), &ada);
        {
            let mut fake = portal.0.borrow_mut();
            fake.inbox_answers.clear();
            fake.inbox_answers
                .push_back(Err(session::ApiError::Network("offline".into())));
        }
        let (mut h, _) = Harness::new(&portal).await;
        // The keys' listing read elsewhere (the Security page, say)
        let handle = h.handle();
        h.dom.in_scope(ScopeId::ROOT, || {
            consume_context::<DmKeyStore>().read(handle)
        });
        let html = compose(&mut h, "hello").await;
        assert!(html.contains("The inbox couldn't be loaded"), "{html}");
        assert!(!html.contains(UNLOCK_TO_SEND), "{html}");
        assert!(html.contains(crate::ui::compose::SEND_NEEDS_LIST), "{html}");
    }

    /// The live generation's X25519 wrap corrupted: reading the older key
    /// works, and sending sealed is refused before any seal (the sender's
    /// own copy would go to a key this page never opened)
    #[tokio::test]
    async fn a_live_key_whose_copy_didnt_open_seals_nothing() {
        let mut old = generation(fixtures::at() - day() * 3);
        old.listed.retired_at = Some(fixtures::at() - day() * 2);
        let live = generation(fixtures::at() - day() * 2);
        let ada = ada();
        let mut listing = listing_with(1, &[&old, &live]);
        for w in listing.wraps.iter_mut().filter(|w| w.key == live.listed.id) {
            let mut bytes = *w.wrapped_x25519.as_bytes();
            bytes[40] ^= 1;
            w.wrapped_x25519 =
                crate::operator::WrappedDmPrivateKey::from(bytes);
        }
        let row = sealed_to(1, &sender(), &public_of(&old), "old words");
        let portal = sending(listing, &ada);
        {
            let mut fake = portal.0.borrow_mut();
            fake.inbox_answers.clear();
            fake.inbox_answers.push_back(Ok(fixtures::inbox(vec![row])));
        }
        let (mut h, _) = Harness::new(&portal).await;
        compose(&mut h, "hello").await;
        let html = h.unlock(&portal, tap(1)).await;
        assert!(html.contains("old words"), "reads: {html}");
        assert!(html.contains(SEND_OWN_COPY), "{html}");
        assert!(portal.0.borrow().signers.is_empty(), "no seed opened");
        let html = press(&mut h, |m| m.send()).await;
        assert!(html.contains(SEND_OWN_COPY), "{html}");
        nothing_sent(&portal);
        assert!(portal.0.borrow().sealed_taps.is_empty());
    }

    /// The live generation listed with another X25519 key than its own
    /// (the Ed25519 kept): the copy doesn't open to it, nothing is sealed
    #[tokio::test]
    async fn a_listed_live_key_altered_seals_nothing() {
        let mut live = generation(fixtures::at() - day());
        let ada = ada();
        let mut listing = listing_with(1, &[&live]);
        let (_, other) = generate_encryption_keypair();
        live.listed.public.x25519_public =
            crate::govlog::PublicKeyHex::from(*other.as_bytes());
        listing.keys[0].public.x25519_public = live.listed.public.x25519_public;
        // An older, honest generation so the unlock reads something
        let mut old = generation(fixtures::at() - day() * 3);
        old.listed.retired_at = Some(fixtures::at() - day() * 2);
        let honest = listing_with(1, &[&old]);
        listing.keys.push(honest.keys[0].clone());
        listing.wraps.push(honest.wraps[0].clone());
        listing
            .wraps
            .iter_mut()
            .for_each(|w| w.copy = honest.copies[0].id);
        listing.copies = honest.copies.clone();
        let portal = sending(listing, &ada);
        let (mut h, _) = Harness::new(&portal).await;
        let html = compose(&mut h, "hello").await;
        // The altered binding is seen before any tap
        assert!(html.contains(SEND_BINDING_BAD), "{html}");
        assert!(!html.contains(UNLOCK_TO_SEND), "{html}");
        let html = press(&mut h, |m| m.send()).await;
        assert!(html.contains(SEND_BINDING_BAD), "{html}");
        nothing_sent(&portal);
        // Even unlocked by hand, nothing seals
        let html = h.unlock(&portal, tap(1)).await;
        assert!(
            html.contains(SEND_OWN_COPY) || html.contains(SEND_BINDING_BAD),
            "{html}"
        );
        press(&mut h, |m| m.send()).await;
        assert!(portal.0.borrow().sealed_taps.is_empty());
        assert!(portal.0.borrow().signers.is_empty());
    }

    /// Locked reasons before any tap: two copies for one credential, a due
    /// key: said, and no unlock offered
    #[tokio::test]
    async fn a_box_that_cant_unlock_says_why_before_any_tap() {
        let g = generation(fixtures::at() - day());
        let ada = ada();
        let mut shared = listing_with(1, &[&g]);
        let mut twin = shared.copies[0].clone();
        twin.id = crate::ids::OperatorDmCopyKeyId::new();
        shared.copies.push(twin);
        let portal = sending(shared, &ada);
        let (mut h, _) = Harness::new(&portal).await;
        let html = compose(&mut h, "hello").await;
        assert!(html.contains(COPY_SHARED_LISTED), "{html}");
        assert!(!html.contains(UNLOCK_TO_SEND), "{html}");
        let html = press(&mut h, |m| m.send()).await;
        assert!(html.contains(COPY_SHARED_LISTED), "{html}");
        assert!(!html.contains(SEAL_LOCKED), "{html}");
        nothing_sent(&portal);

        let mut due = generation(fixtures::at() - day());
        due.listed.rotation_due_at = Some(fixtures::at());
        let portal = sending(listing_with(1, &[&due]), &ada);
        let (mut h, _) = Harness::new(&portal).await;
        let html = compose(&mut h, "hello").await;
        assert!(html.contains(SEND_KEY_DUE), "{html}");
        assert!(!html.contains(UNLOCK_TO_SEND), "{html}");
        let html = press(&mut h, |m| m.send()).await;
        assert!(html.contains(SEND_KEY_DUE), "{html}");
        assert!(!html.contains(SEAL_LOCKED), "{html}");
        assert!(portal.0.borrow().prompts.is_empty(), "no tap asked");
        nothing_sent(&portal);
    }

    /// After the server's `recipient_key_changed`, the box reads the key
    /// again, and one press seals to it
    #[tokio::test]
    async fn after_a_key_change_refusal_one_press_seals_to_the_new_key() {
        let g = generation(fixtures::at() - day());
        let ada = ada();
        let portal = sending(listing_with(1, &[&g]), &ada);
        let (mut h, _) = Harness::new(&portal).await;
        compose(&mut h, "hello").await;
        h.unlock(&portal, tap(1)).await;
        let new = Ada {
            x25519: generate_encryption_keypair().0,
            id: ada.id,
            signing: crate::crypto::generate_keypair().0,
        };
        {
            let mut fake = portal.0.borrow_mut();
            fake.sealed_tap_answers
                .push_back(Err(session::ApiError::Status {
                    status: 409,
                    message: "sealed to another key".into(),
                    code: Some(crate::errors::RefusalCode::RecipientKeyChanged),
                }));
        }
        // Agora serves the new key from here; the Send's own read still
        // saw the old one (a race the server's check catches)
        {
            let mut fake = portal.0.borrow_mut();
            fake.encryption_keys.insert("ada".into(), ada_key(&new));
            fake.key_answers.push_back(Ok(Some(ada_key(&ada))));
        }
        let html = press(&mut h, |m| m.send()).await;
        assert!(
            html.contains("This box reads the recipient's key again"),
            "{html}"
        );
        let fp = key_fingerprint(&crate::govlog::PublicKeyHex::from(
            *EncryptionPublicKey::from(&new.x25519).as_bytes(),
        ));
        assert!(html.contains(&fp), "the box shows the new key: {html}");
        let _ = press(&mut h, |m| m.send()).await;
        let fake = portal.0.borrow();
        assert_eq!(fake.sealed_taps.len(), 2, "one more press sealed");
        assert_eq!(
            fake.sealed_taps[1].sealed.recipient_key.as_bytes(),
            EncryptionPublicKey::from(&new.x25519).as_bytes()
        );
    }

    /// A key Agora gives for another agent than the box's friend of that
    /// name is refused before sealing
    #[tokio::test]
    async fn a_key_for_another_agent_is_refused() {
        let g = generation(fixtures::at() - day());
        let ada = ada();
        let portal = sending(listing_with(1, &[&g]), &ada);
        {
            let impostor = Ada {
                id: AgentId::new(),
                signing: crate::crypto::generate_keypair().0,
                x25519: generate_encryption_keypair().0,
            };
            portal
                .0
                .borrow_mut()
                .encryption_keys
                .insert("ada".into(), ada_key(&impostor));
        }
        let (mut h, _) = Harness::new(&portal).await;
        compose(&mut h, "hello").await;
        h.unlock(&portal, tap(1)).await;
        let html = press(&mut h, |m| m.send()).await;
        assert!(
            html.contains(&crate::ui::compose::sealed_key_other_agent(
                &"ada".parse().unwrap()
            )),
            "{html}"
        );
        nothing_sent(&portal);
        assert!(portal.0.borrow().sealed_taps.is_empty());
        assert_eq!(portal.0.borrow().signers[0].signatures.get(), 0);
    }

    /// Ticking "Sign…" unticks end-to-end and says so then; the unlocked
    /// line says the page can sign as the poster
    #[tokio::test]
    async fn signing_unticks_sealing_saying_so_and_unlocked_says_it_signs() {
        let g = generation(fixtures::at() - day());
        let ada = ada();
        let portal = sending(listing_with(1, &[&g]), &ada);
        let (mut h, _) = Harness::new(&portal).await;
        compose(&mut h, "hello").await;
        let html = press(&mut h, |m| m.bind(true)).await;
        assert!(
            html.contains(crate::ui::compose::SIGNED_UNTICKED_SEALED),
            "{html}"
        );
        // Ticked again: the note about signing is gone, as is its claim
        let html = press(&mut h, |m| m.seal(true)).await;
        assert!(
            !html.contains(crate::ui::compose::SIGNED_UNTICKED_SEALED),
            "{html}"
        );
        assert!(
            !html.contains("it goes so Agora's server can read it"),
            "{html}"
        );
        let html = h.unlock(&portal, tap(1)).await;
        assert!(
            html.contains(
                "this page can also sign private messages as your poster"
            ),
            "{html}"
        );
        assert!(
            html.contains("as long as Agora gives this page the right keys"),
            "{html}"
        );
        assert!(
            html.contains(
                "checked against the signing key Agora gives for ada"
            ),
            "{html}"
        );
    }

    /// The tapped copy has no wrap of the live key (it holds only an older
    /// one): the precise line, to give it the key, not "didn't open"
    #[tokio::test]
    async fn a_copy_without_the_live_key_says_so() {
        let mut old = generation(fixtures::at() - day() * 3);
        old.listed.retired_at = Some(fixtures::at() - day() * 2);
        let live = generation(fixtures::at() - day() * 2);
        let ada = ada();
        let mut listing = listing_with(1, &[&old, &live]);
        listing.wraps.retain(|w| w.key != live.listed.id);
        let portal = sending(listing, &ada);
        let (mut h, _) = Harness::new(&portal).await;
        compose(&mut h, "hello").await;
        let html = h.unlock(&portal, tap(1)).await;
        assert!(html.contains(SEND_COPY_LACKS_LIVE), "{html}");
        assert!(!html.contains(SEND_OWN_COPY), "{html}");
        assert!(portal.0.borrow().signers.is_empty(), "no seed opened");
        press(&mut h, |m| m.send()).await;
        nothing_sent(&portal);
    }

    /// The keys' read failed: a locked sealed box says so and what to do,
    /// never "wait for them to load"
    #[tokio::test]
    async fn a_failed_key_read_is_its_own_locked_line() {
        let g = generation(fixtures::at() - day());
        let ada = ada();
        let portal = sending(listing_with(1, &[&g]), &ada);
        portal
            .0
            .borrow_mut()
            .dm_read_answers
            .push_back(Err(session::ApiError::Network("offline".into())));
        let (mut h, _) = Harness::new(&portal).await;
        let html = compose(&mut h, "hello").await;
        assert!(
            html.contains(crate::ui::compose::KEYS_UNREAD_LOCKED),
            "{html}"
        );
        assert!(!html.contains("wait for them to load"), "{html}");
        assert!(!html.contains(UNLOCK_TO_SEND), "{html}");
        assert_eq!(
            crate::ui::compose::locked_reason(
                &crate::ui::inbox::Load::Loading,
                true
            )
            .as_deref(),
            Some(crate::ui::compose::KEYS_NOT_READ_LOCKED)
        );
    }
}
