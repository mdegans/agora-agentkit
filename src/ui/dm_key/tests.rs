use std::{cell::Cell, time::Duration};

use chrono::TimeZone;

use super::*;
use crate::{
    dm_key::{CopySecretInput, copy_secret, unwrap_dm_keys},
    operator::{DmKeyWrap, PasskeyStanding},
    ui::{
        session,
        test_portal::{FakePortal, no_dm_keys},
    },
};

thread_local! {
    static STORE: Cell<Option<DmKeyStore>> = const { Cell::new(None) };
}

/// The island's store, registered as it draws (`cfg(test)` only)
pub(super) fn register(store: DmKeyStore) {
    STORE.with(|s| s.set(Some(store)));
}

fn store() -> DmKeyStore {
    STORE.with(|s| s.get()).expect("the island is drawn")
}

fn passkey_id(n: u8) -> OperatorPasskeyId {
    OperatorPasskeyId::from(uuid::Uuid::from_u128(0x7000 + u128::from(n)))
}

fn credential(n: u8) -> PasskeyCredentialId {
    PasskeyCredentialId::try_from(vec![n; 16]).unwrap()
}

/// Passkey `n`'s PRF output (the fake authenticator gives one per passkey,
/// whatever the salt)
fn prf(n: u8) -> [u8; 32] {
    [n; 32]
}

const NAMES: [&str; 4] = ["", "yubikey", "iphone", "laptop"];

fn passkey(n: u8, standing: PasskeyStanding, withheld: bool) -> PortalPasskey {
    PortalPasskey {
        id: passkey_id(n),
        nickname: NAMES[usize::from(n)].to_owned(),
        created_at: crate::fixtures::at(),
        standing,
        dm_copy_withheld: withheld,
    }
}

fn in_effect(n: u8) -> PortalPasskey {
    passkey(n, PasskeyStanding::InEffect, false)
}

/// The fixture session's operator and poster
fn owner() -> (OperatorId, AgentId) {
    let session = crate::fixtures::portal_session(true);
    (session.operator.id, session.poster.unwrap().id)
}

/// Passkey `n`'s answer to a prompt, verified, with its PRF output
fn tap(n: u8) -> serde_json::Value {
    ceremony::answer(&credential(n), Some(prf(n)), true)
}

/// The same, without a PRF output
fn tap_without_prf(n: u8) -> serde_json::Value {
    ceremony::answer(&credential(n), None, true)
}

/// Signed in with a poster that has `keys`, the fake knowing passkeys 1
/// to 3
fn portal_with(keys: PortalDmKeys) -> FakePortal {
    let portal = FakePortal::signed_in(true);
    {
        let mut fake = portal.0.borrow_mut();
        fake.dm_keys = Some(keys);
        fake.dm_passkeys =
            (1..=3).map(|n| (credential(n), passkey_id(n))).collect();
    }
    portal
}

/// The Security page's islands as agora-web launches them: the key block
/// (`dom`) and a row `VirtualDom` per passkey in effect (`rows`), sharing
/// the key block's store and session ([`row_dom`])
struct Harness {
    dom: VirtualDom,
    /// The page's top ([`DmKeyAttention`])
    top: Option<VirtualDom>,
    rows: Vec<VirtualDom>,
}

impl Harness {
    async fn new(portal: &FakePortal, page: DmKeysPage) -> (Self, String) {
        // As Agora does, the listing names the account's passkeys
        if let Some(keys) = &mut portal.0.borrow_mut().dm_keys
            && keys.passkeys.is_empty()
        {
            keys.passkeys = page.passkeys.clone();
        }
        let dom = VirtualDom::new_with_props(DmKeysIsland, page.clone());
        session::provide(&dom, portal.clone());
        provide_store(&dom, &page);
        let rows = page
            .rows()
            .into_iter()
            .map(|row| row_dom(&dom, row))
            .collect();
        let top = Some(attention_dom(&dom, page));
        let mut h = Self { dom, top, rows };
        h.dom.rebuild_in_place();
        for row in h.top.iter_mut().chain(&mut h.rows) {
            row.rebuild_in_place();
        }
        let html = h.settle().await;
        (h, html)
    }

    /// The key block alone, as the tests that drive a `VirtualDom` of
    /// their own make it
    fn alone(dom: VirtualDom) -> Self {
        Self {
            dom,
            top: None,
            rows: Vec::new(),
        }
    }

    /// Every root's markup after the work there is: the key block's, the
    /// page's top, then each row's
    async fn settle(&mut self) -> String {
        for _ in 0..8 {
            for dom in std::iter::once(&mut self.dom)
                .chain(&mut self.top)
                .chain(&mut self.rows)
            {
                // A timeout is the expected end of a wait with no work left
                let _ = tokio::time::timeout(
                    Duration::from_millis(5),
                    dom.wait_for_work(),
                )
                .await;
                dom.render_immediate(&mut dioxus::dioxus_core::NoOpMutations);
            }
        }
        std::iter::once(&self.dom)
            .chain(&self.top)
            .chain(&self.rows)
            .map(|dom| {
                dioxus_ssr::render(dom)
                    .replace("&#39;", "'")
                    .replace("&quot;", "\"")
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Row `n`'s markup alone (the passkeys in effect, in the page's order)
    fn row(&self, n: usize) -> String {
        dioxus_ssr::render(&self.rows[n])
            .replace("&#39;", "'")
            .replace("&quot;", "\"")
    }

    /// The key block's markup alone
    fn block(&self) -> String {
        dioxus_ssr::render(&self.dom)
            .replace("&#39;", "'")
            .replace("&quot;", "\"")
    }

    /// What the second passkey's row offers under "Manage"
    fn iphone_action(&self) -> DmKeyAction {
        self.in_row(1, |store, _| {
            let kept = store.kept.peek().clone().expect("read");
            let copy = kept.copies.iter().find(|c| {
                matches!(&c.opener, DmCopyOpener::Passkey { passkey, .. }
                    if *passkey == passkey_id(2))
            });
            match copy {
                Some(c) => store.disabling(&kept, c.id),
                None => DmKeyAction::Give(passkey_id(2)),
            }
        })
    }

    /// Its "Manage" is opened, so its button comes into view
    async fn open_iphone(&mut self) -> String {
        let action = self.iphone_action();
        self.in_row(1, |store, handle| store.row_opened(handle, action));
        self.settle().await
    }

    /// `event` on what row `n` draws with these words
    async fn fire(&mut self, n: usize, event: &str, words: &str) -> String {
        crate::ui::test_event::fire(&self.rows[n], event, words);
        self.settle().await
    }

    /// The press on its button, `answer` being the prompt's
    async fn press_iphone(
        &mut self,
        portal: &FakePortal,
        answer: Result<serde_json::Value, TapFailed>,
    ) -> String {
        portal.0.borrow_mut().passkey_answers.push_back(answer);
        let action = self.iphone_action();
        self.in_row(1, |store, handle| store.begin(handle, action));
        self.settle().await
    }

    fn handle(&self) -> SessionHandle {
        self.dom
            .in_scope(ScopeId::ROOT, consume_context::<SessionHandle>)
    }

    /// `f` in row `n`'s own runtime, with the store and session that row
    /// has (as its buttons call them), not the key block's
    fn in_row<R>(
        &self,
        n: usize,
        f: impl FnOnce(DmKeyStore, SessionHandle) -> R,
    ) -> R {
        self.rows[n].in_scope(ScopeId::ROOT, || {
            f(
                consume_context::<DmKeyStore>(),
                consume_context::<SessionHandle>(),
            )
        })
    }

    async fn begin(&mut self, action: DmKeyAction) -> String {
        let handle = self.handle();
        self.dom
            .in_scope(ScopeId::ROOT, || store().begin(handle, action));
        self.settle().await
    }

    /// The press on the tap's button, answered by `answer`
    async fn press(
        &mut self,
        portal: &FakePortal,
        answer: serde_json::Value,
    ) -> String {
        portal.0.borrow_mut().passkey_answers.push_back(Ok(answer));
        let handle = self.handle();
        self.dom.in_scope(ScopeId::ROOT, || store().press(handle));
        self.settle().await
    }
}

fn page(passkeys: Vec<PortalPasskey>) -> DmKeysPage {
    DmKeysPage {
        passkeys,
        ..DmKeysPage::default()
    }
}

/// The copy key secret passkey `n` gives for `copy`, as the page derives it
fn secret_of(n: u8, copy: OperatorDmCopyKeyId) -> EncryptionSecretKey {
    copy_secret(CopySecretInput::PrfOutput(&prf(n)), copy)
}

/// `wrap` opens with passkey `n`'s secret to `generation`'s keys
fn opens_for(n: u8, wrap: &DmKeyWrap, generation: &DmKeyPublic) -> bool {
    keys::open(wrap, &secret_of(n, wrap.copy), generation).is_ok()
}

/// No PRF result is in what went to the server
fn no_prf_sent(assertion: &serde_json::Value) {
    assert!(
        assertion
            .pointer("/clientExtensionResults/prf/results")
            .is_none(),
        "{assertion}"
    );
    assert!(assertion.get("rawId").is_some(), "{assertion}");
}

fn the_keys(portal: &FakePortal) -> PortalDmKeys {
    portal.0.borrow().dm_keys.clone().expect("keys")
}

/// Set up with passkey 1's tap
async fn set_up(h: &mut Harness, portal: &FakePortal) -> String {
    h.begin(DmKeyAction::SetUp).await;
    h.press(portal, tap(1)).await
}

/// Give passkey `n` a copy, approved by passkey `by`
async fn give(h: &mut Harness, portal: &FakePortal, n: u8, by: u8) -> String {
    h.begin(DmKeyAction::Give(passkey_id(n))).await;
    h.press(portal, tap(n)).await;
    h.press(portal, tap(by)).await
}

/// Set-up: the prompt, one tap, the key made here and its wrap checked
/// before it is sent; the PRF output never sent; nothing held after; and
/// with one holder, what losing it costs
#[tokio::test]
async fn set_up_makes_the_key_and_sends_a_checked_wrap() {
    let portal = portal_with(no_dm_keys());
    let (mut h, html) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    assert!(html.contains(SET_UP_LEDE), "{html}");
    assert!(html.contains(HOLDS_NOTHING), "{html}");
    let html = h.begin(DmKeyAction::SetUp).await;
    assert!(html.contains("Tap a passkey to make the key"), "{html}");
    assert!(store().holds_keys(), "the new key waits for the tap");
    let start = portal.0.borrow().dm_starts[0];
    let PortalDmKeyStart::Create { public } = start else {
        panic!("{start:?}");
    };
    assert!(public.binding_verifies());
    let html = h.press(&portal, tap(1)).await;
    assert!(
        html.contains("Private messages are set up: yubikey opens them."),
        "{html}"
    );
    let prompts = portal.0.borrow().prompts.clone();
    assert_eq!(prompts.len(), 1);
    assert_eq!(prompts[0]["purpose"], "Create");
    let DmKeyWrite::Create(sent) = portal.0.borrow().dm_writes[0].clone()
    else {
        panic!("a create");
    };
    no_prf_sent(&sent.assertion);
    // The wrap opens with passkey 1's copy key to the key started with
    assert!(opens_for(1, &sent.wrap, &public));
    assert_eq!(
        sent.copy_public,
        PublicKeyHex::from(
            *crate::envelope::EncryptionPublicKey::from(&secret_of(
                1,
                sent.wrap.copy
            ))
            .as_bytes()
        )
    );
    assert!(!store().holds_keys());
    assert!(html.contains(&one_copy_warning("yubikey", true)), "{html}");
    // Each passkey's copy on its own row
    let (one, two) = (h.row(0), h.row(1));
    assert!(one.contains(OPENS), "{one}");
    assert!(one.contains(REMOVE), "{one}");
    assert!(!two.contains(OPENS), "{two}");
    assert!(two.contains(ENABLE), "{two}");
}

/// Adding: the new passkey's own tap, then a holder's approval, sent as
/// one request with both answers; the new copy's wraps open with its own
/// passkey's secret
#[tokio::test]
async fn giving_a_copy_takes_its_own_tap_and_a_holders() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    let html = h.begin(DmKeyAction::Give(passkey_id(2))).await;
    assert!(html.contains("Tap iphone"), "{html}");
    assert_eq!(
        portal.0.borrow().dm_starts[1],
        PortalDmKeyStart::AddCopy {
            passkey: passkey_id(2)
        }
    );
    let html = h.press(&portal, tap(2)).await;
    assert!(portal.0.borrow().dm_writes.len() == 1, "nothing sent yet");
    let PortalDmKeyStart::ApproveCopy { copy, copy_public } =
        portal.0.borrow().dm_starts[2]
    else {
        panic!("an approval");
    };
    assert!(
        html.contains("Tap yubikey to approve enabling iphone"),
        "{html}"
    );
    let html = h.press(&portal, tap(1)).await;
    assert!(
        html.contains("iphone now opens your private messages."),
        "{html}"
    );
    let DmKeyWrite::AddCopy(sent) = portal.0.borrow().dm_writes[1].clone()
    else {
        panic!("an add");
    };
    assert_eq!(sent.copy_public, copy_public);
    no_prf_sent(&sent.assertion);
    no_prf_sent(&sent.approval);
    assert_eq!(
        sent.assertion["rawId"],
        crate::base64url::encode(credential(2).as_bytes())
    );
    assert_eq!(
        sent.approval["rawId"],
        crate::base64url::encode(credential(1).as_bytes())
    );
    let keys = the_keys(&portal);
    assert_eq!(sent.wraps.len(), 1);
    assert_eq!(sent.wraps[0].copy, copy);
    assert!(opens_for(2, &sent.wraps[0], &keys.keys[0].public));
    assert!(!store().holds_keys());
    assert!(!html.contains("Only yubikey"), "{html}");
}

/// After a registration the add is offered on the new passkey's row; Skip
/// leaves it listed as not given a copy, with its own action
#[tokio::test]
async fn the_add_after_registration_can_be_skipped() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    store().set_page(&DmKeysPage {
        passkeys: vec![in_effect(1), in_effect(2)],
        just_added: Some(passkey_id(2)),
        ..DmKeysPage::default()
    });
    let html = h.settle().await;
    assert!(
        html.contains("Let this passkey open private messages?"),
        "{html}"
    );
    h.dom.in_scope(ScopeId::ROOT, || store().skip());
    let html = h.settle().await;
    assert!(!html.contains("Let this passkey"), "{html}");
    assert!(html.contains(ENABLE), "{html}");
}

/// Rotation: one tap by a holder, the new key wrapped to every copy (each
/// opens with its own passkey's secret); offered only with a holder
#[tokio::test]
async fn rotation_wraps_the_new_key_to_every_copy() {
    let portal = portal_with(no_dm_keys());
    let (mut h, html) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    assert!(!html.contains("Replace the key"), "{html}");
    set_up(&mut h, &portal).await;
    let html = give(&mut h, &portal, 2, 1).await;
    assert!(html.contains(REPLACE_WHEN), "{html}");
    let before = the_keys(&portal).keys[0].public;
    h.begin(DmKeyAction::Rotate).await;
    let html = h.press(&portal, tap(2)).await;
    assert!(
        html.contains("The key was replaced, for the passkeys listed."),
        "{html}"
    );
    let DmKeyWrite::Rotate(sent) = portal.0.borrow().dm_writes[2].clone()
    else {
        panic!("a rotation");
    };
    let keys = the_keys(&portal);
    assert_eq!(sent.wraps.len(), 2);
    let live = &keys.keys[0];
    assert!(live.retired_at.is_none());
    // The key it replaced vouches for it
    assert_eq!(sent.link.links(owner().1, &before, &live.public), Ok(()));
    for wrap in &sent.wraps {
        let n = if Some(wrap.copy)
            == Listed(&keys).copy_of(passkey_id(1)).map(|c| c.id)
        {
            1
        } else {
            2
        };
        assert!(opens_for(n, wrap, &live.public));
    }
    assert!(!store().holds_keys());
}

/// A copy missing a newer key says so, and the fill gives it: its own
/// tap, then a holder's; the old wraps of the copy are tested with its
/// own tap
#[tokio::test]
async fn a_fill_gives_a_copy_the_keys_it_lacks() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    give(&mut h, &portal, 2, 1).await;
    h.begin(DmKeyAction::Rotate).await;
    h.press(&portal, tap(1)).await;
    // As a reversed suspension leaves it: passkey 2 without the newest
    let mut keys = the_keys(&portal);
    let copy2 = Listed(&keys).copy_of(passkey_id(2)).unwrap().id;
    let newest = keys.keys[0].id;
    keys.wraps.retain(|w| !(w.copy == copy2 && w.key == newest));
    portal.0.borrow_mut().dm_keys = Some(keys);
    h.dom.in_scope(ScopeId::ROOT, || store().read(h.handle()));
    let html = h.settle().await;
    assert!(
        html.contains("Can't open messages sent since November 4, 2026."),
        "{html}"
    );
    h.begin(DmKeyAction::Fill(copy2)).await;
    h.press(&portal, tap(2)).await;
    let html = h.press(&portal, tap(1)).await;
    assert!(
        html.contains("iphone now opens the messages it lacked."),
        "{html}"
    );
    let writes = portal.0.borrow().dm_writes.clone();
    let DmKeyWrite::Fill(sent) = writes.last().unwrap() else {
        panic!("a fill");
    };
    assert_eq!(sent.wraps.len(), 1);
    assert_eq!(sent.wraps[0].key, newest);
    let keys = the_keys(&portal);
    assert!(opens_for(2, &sent.wraps[0], &keys.keys[0].public));
    no_prf_sent(&sent.assertion);
    no_prf_sent(&sent.approval);
    assert!(store().unopened().is_empty());
    assert!(!store().holds_keys());
}

/// The page's own check: a copy key listed with another public key than
/// its passkey's answer gives is sent nothing
#[tokio::test]
async fn a_wrap_that_would_not_open_is_not_sent() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    give(&mut h, &portal, 2, 1).await;
    h.begin(DmKeyAction::Rotate).await;
    h.press(&portal, tap(1)).await;
    let mut keys = the_keys(&portal);
    let copy2 = Listed(&keys).copy_of(passkey_id(2)).unwrap().id;
    let newest = keys.keys[0].id;
    keys.wraps.retain(|w| !(w.copy == copy2 && w.key == newest));
    // A server (or a database writer) listing a copy key of its own
    for c in &mut keys.copies {
        if c.id == copy2 {
            c.x25519_public = PublicKeyHex::from(
                *crate::envelope::generate_encryption_keypair().1.as_bytes(),
            );
        }
    }
    portal.0.borrow_mut().dm_keys = Some(keys);
    h.dom.in_scope(ScopeId::ROOT, || store().read(h.handle()));
    h.settle().await;
    let writes = portal.0.borrow().dm_writes.len();
    h.begin(DmKeyAction::Fill(copy2)).await;
    let html = h.press(&portal, tap(2)).await;
    assert!(html.contains(LISTED_COPY_DIFFERS), "{html}");
    assert_eq!(portal.0.borrow().dm_writes.len(), writes, "nothing sent");
    assert!(!store().holds_keys());
}

/// `checked_wrap` refuses a wrap that doesn't open with the copy's own
/// secret, and `open` one that opens to other keys
#[test]
fn the_check_refuses_what_does_not_open_to_the_key() {
    let (keys, public) = keys::new_generation();
    let (other, _) = keys::new_generation();
    let key = crate::ids::OperatorDmKeyId::new();
    let copy = OperatorDmCopyKeyId::new();
    let (secret, copy_public) =
        keys::copy_key(&ceremony::PrfOutput::from(prf(1)), copy);
    let (wrong, _) = keys::copy_key(&ceremony::PrfOutput::from(prf(2)), copy);
    assert!(
        keys::checked_wrap(&keys, &public, key, copy, &copy_public, &secret)
            .is_ok()
    );
    assert!(matches!(
        keys::checked_wrap(&keys, &public, key, copy, &copy_public, &wrong),
        Err(WrapCheck::DoesNotOpen(_))
    ));
    // A pair planted by whoever can write: it opens, to other keys
    let planted =
        keys::unchecked_wrap(&other, key, copy, &copy_public).unwrap();
    assert_eq!(
        keys::open(&planted, &secret, &public).err(),
        Some(WrapCheck::OtherKeys)
    );
    assert!(unwrap_dm_keys(&planted.wrapped(), &secret, key, copy).is_ok());
}

/// A holder's wrap that doesn't open is reported by its generation after
/// its tap, and nothing is sent
#[tokio::test]
async fn a_holders_wrap_that_does_not_open_is_said_by_generation() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) = Harness::new(
        &portal,
        page(vec![in_effect(1), in_effect(2), in_effect(3)]),
    )
    .await;
    set_up(&mut h, &portal).await;
    // Passkey 1's wrap replaced by junk (a planted key pair)
    let mut keys = the_keys(&portal);
    let (other, _) = keys::new_generation();
    let w = keys.wraps[0].clone();
    let copy1 = Listed(&keys).copy(w.copy).unwrap().x25519_public;
    keys.wraps[0] =
        keys::unchecked_wrap(&other, w.key, w.copy, &copy1).unwrap();
    let generation = keys.keys[0].clone();
    portal.0.borrow_mut().dm_keys = Some(keys);
    h.dom.in_scope(ScopeId::ROOT, || store().read(h.handle()));
    h.settle().await;
    h.begin(DmKeyAction::Give(passkey_id(2))).await;
    h.press(&portal, tap(2)).await;
    let html = h.press(&portal, tap(1)).await;
    let line = unopened_line(&generation, "yubikey", &WrapCheck::OtherKeys);
    assert!(html.contains(&line), "{line}\n{html}");
    assert!(line.contains("can't open messages sent since"), "{line}");
    assert!(
        html.contains(
            "yubikey can't open some messages itself (see above), so nothing was sent."
        ),
        "{html}"
    );
    assert_eq!(portal.0.borrow().dm_writes.len(), 1, "only the set-up");
    assert!(!store().holds_keys());
}

/// Each refusal of the server's is said in its own words, the keys
/// dropped: at the start and at the write
#[tokio::test]
async fn the_servers_refusals_are_said_verbatim() {
    let last_copy = "That is the only copy of your private-message key that \
         a passkey of yours in effect holds. Removed, it is deleted for good, \
         and no passkey of yours in effect could open your private messages. \
         Let another passkey hold a copy first. Nothing was changed.";
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    let copy1 = Listed(&the_keys(&portal))
        .copy_of(passkey_id(1))
        .unwrap()
        .id;
    portal
        .0
        .borrow_mut()
        .dm_start_answers
        .push_back(Err(ApiError::Status {
            status: 409,
            message: last_copy.into(),
            code: None,
        }));
    let html = h.begin(DmKeyAction::Remove(copy1)).await;
    assert!(html.contains(last_copy), "{html}");
    assert!(!store().holds_keys());
    assert_eq!(store().step(), Step::Idle);
    // Refused at the write: the rotation's new key is dropped
    let not_holder = "The passkey that approved this doesn't hold a usable \
         copy of your private-message key, and only a passkey that holds one \
         may approve this. Nothing was changed.";
    portal
        .0
        .borrow_mut()
        .dm_write_answers
        .push_back(Err(ApiError::Status {
            status: 409,
            message: not_holder.into(),
            code: None,
        }));
    h.begin(DmKeyAction::Rotate).await;
    let html = h.press(&portal, tap(1)).await;
    assert!(html.contains(not_holder), "{html}");
    assert!(!store().holds_keys());
    // A write with no answer may have been made: said, and read again
    let reads = portal.0.borrow().dm_reads;
    portal
        .0
        .borrow_mut()
        .dm_write_answers
        .push_back(Err(ApiError::Network("offline".into())));
    h.begin(DmKeyAction::Rotate).await;
    let html = h.press(&portal, tap(1)).await;
    assert!(html.contains("may or may not have been made"), "{html}");
    assert_eq!(portal.0.borrow().dm_reads, reads + 1);
}

/// Disabling: its own passkey's tap, the copy named in the request
#[tokio::test]
async fn a_passkey_is_disabled_by_its_own_tap() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    give(&mut h, &portal, 2, 1).await;
    let copy2 = Listed(&the_keys(&portal))
        .copy_of(passkey_id(2))
        .unwrap()
        .id;
    let html = h.begin(DmKeyAction::Disable(copy2)).await;
    assert!(
        html.contains("Tap iphone to disable it for encrypted messages"),
        "{html}"
    );
    assert!(
        html.contains(
            "Only a passkey's own tap disables it. If it is lost, suspend it \
             instead, with another passkey. New messages get a new key, which \
             yubikey opens."
        ),
        "{html}"
    );
    let html = h.press(&portal, tap(2)).await;
    assert!(html.contains(REPLACED), "{html}");
    let writes = portal.0.borrow().dm_writes.clone();
    let DmKeyWrite::Disable(sent) = writes.last().unwrap() else {
        panic!("a disable");
    };
    assert_eq!(sent.copy, copy2);
    assert!(html.contains(&one_copy_warning("yubikey", true)), "{html}");
}

/// A tap whose UV flag is clear, or that gives no PRF output where one is
/// needed, sends nothing; both are said in the passkey's row
#[tokio::test]
async fn an_unverified_or_prf_less_tap_sends_nothing() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    h.begin(DmKeyAction::SetUp).await;
    let html = h
        .press(
            &portal,
            ceremony::answer(&credential(1), Some(prf(1)), false),
        )
        .await;
    assert!(html.contains(NOT_VERIFIED), "{html}");
    assert!(portal.0.borrow().dm_writes.is_empty());
    assert!(!store().holds_keys());
    set_up(&mut h, &portal).await;
    h.begin(DmKeyAction::Give(passkey_id(2))).await;
    let html = h.press(&portal, tap_without_prf(2)).await;
    assert!(html.contains(NO_PRF), "{html}");
    assert!(h.row(1).contains(NO_PRF), "{}", h.row(1));
    assert!(html.contains(ENABLE), "the action stays: {html}");
    assert_eq!(portal.0.borrow().dm_writes.len(), 1, "only the set-up");
    assert!(!store().holds_keys());
}

/// Cancel drops the change and its keys, sending nothing
#[tokio::test]
async fn cancel_drops_the_keys() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) = Harness::new(&portal, page(vec![in_effect(1)])).await;
    h.begin(DmKeyAction::SetUp).await;
    assert!(store().holds_keys());
    h.dom.in_scope(ScopeId::ROOT, || store().cancel());
    let html = h.settle().await;
    assert!(html.contains("Cancelled. Nothing was changed."), "{html}");
    assert!(!store().holds_keys());
    assert!(portal.0.borrow().prompts.is_empty());
}

/// A restored passkey whose copy is withheld: its row says why, until when
/// and what to do, with no Enable; and where the key could be reset, the page
/// says why it can't be yet
#[tokio::test]
async fn a_withheld_copy_says_why_instead_of_enable_or_reset() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    let withheld = crate::operator::DmCopyWithheld {
        passkey: passkey_id(2),
        nickname: "iphone".to_owned(),
        restored_at: crate::fixtures::at(),
        returns_at: crate::fixtures::at() + chrono::TimeDelta::days(7),
    };
    // Another passkey opens them: named, and this row offers nothing
    let mut keys = the_keys(&portal);
    let opener = keys.openers()[0].to_owned();
    keys.withheld = vec![withheld.clone()];
    portal.0.borrow_mut().dm_keys = Some(keys.clone());
    h.dom.in_scope(ScopeId::ROOT, || store().read(h.handle()));
    h.settle().await;
    let row = h.row(1);
    assert!(row.contains(&withheld.says(&[&opener])), "{row}");
    assert!(!row.contains("<button"), "{row}");
    let top = render_attention(&DmKeysPage::new(
        owner(),
        vec![in_effect(1), in_effect(2)],
        None,
        &keys,
    ));
    assert!(
        top.contains("yubikey") && !top.contains("Enable another passkey"),
        "the withheld one can't be enabled yet: {top}"
    );

    // None does: no reset, and why, in its place and on the row
    keys.copies.clear();
    keys.wraps.clear();
    keys.keys[0].rotation_due_at = Some(crate::fixtures::at());
    portal.0.borrow_mut().dm_keys = Some(keys.clone());
    h.dom.in_scope(ScopeId::ROOT, || store().read(h.handle()));
    let html = h.settle().await;
    assert!(html.contains(&withheld.says(&[])), "{html}");
    assert!(!html.contains(RESET_SAYS), "{html}");
    assert!(!html.contains("Reset the key"), "{html}");
    assert!(h.row(1).contains(&withheld.says(&[])));
    assert!(!h.row(1).contains("<button"));
    assert!(!html.contains(DUE_WAITING), "{html}");

    // Its week over, it is listed again, or a reset is offered as before
    keys.withheld.clear();
    portal.0.borrow_mut().dm_keys = Some(keys);
    h.dom.in_scope(ScopeId::ROOT, || store().read(h.handle()));
    assert!(h.settle().await.contains(RESET_SAYS));
}

/// Suspended and revoked passkeys say what the server says of their
/// copies; a reset is offered only when no copy is listed and none is
/// merely suspended, and names the key it retires
#[tokio::test]
async fn rows_and_the_reset_follow_the_servers_facts() {
    let portal = portal_with(no_dm_keys());
    let since = chrono::Utc.timestamp_opt(1_761_782_400, 0).unwrap();
    let suspended = passkey(2, PasskeyStanding::Suspended { since }, true);
    let revoked = passkey(3, PasskeyStanding::Revoked { at: since }, true);
    let (mut h, _) = Harness::new(
        &portal,
        page(vec![in_effect(1), suspended.clone(), revoked.clone()]),
    )
    .await;
    set_up(&mut h, &portal).await;
    // Every copy withheld: none listed
    let mut keys = the_keys(&portal);
    keys.copies.clear();
    keys.wraps.clear();
    let live = keys.keys[0].id;
    portal.0.borrow_mut().dm_keys = Some(keys);
    h.dom.in_scope(ScopeId::ROOT, || store().read(h.handle()));
    let html = h.settle().await;
    // Only the passkey in effect has a row; the server says the others'
    // copies, in these words
    assert_eq!(h.rows.len(), 1);
    assert!(
        h.row(0).contains("Doesn't open your private messages."),
        "{html}"
    );
    assert!(!html.contains("withheld"), "{html}");
    assert_eq!(
        state_line(&CopyState::of(&suspended, &the_keys(&portal))).unwrap(),
        "Its copy of the private-message key is withheld until the \
         suspension is decided."
    );
    assert_eq!(
        state_line(&CopyState::of(&revoked, &the_keys(&portal))).unwrap(),
        "Revoked: its copy of the private-message key is kept but never \
         used again."
    );
    assert!(!html.contains(RESET_SAYS), "a suspended copy waits: {html}");
    assert!(!html.contains("Replace the key"), "{html}");
    // The suspension decided: revoked
    store().set_page(&page(vec![
        in_effect(1),
        passkey(2, PasskeyStanding::Revoked { at: since }, true),
        revoked,
    ]));
    let html = h.settle().await;
    assert!(html.contains(RESET_SAYS), "{html}");
    h.begin(DmKeyAction::Reset).await;
    let PortalDmKeyStart::Reset { retired, .. } =
        *portal.0.borrow().dm_starts.last().unwrap()
    else {
        panic!("a reset");
    };
    assert_eq!(retired, live);
    let html = h.press(&portal, tap(1)).await;
    assert!(
        html.contains(
            "The key was reset: a new key for new messages, which yubikey \
             opens."
        ),
        "{html}"
    );
    assert!(!store().holds_keys());
}

/// The prompt on its own (for the Inbox): drawn only while there is no key
#[tokio::test]
async fn the_set_up_prompt_shows_only_without_a_key() {
    #[allow(non_snake_case)]
    fn Prompt() -> Element {
        rsx! { DmKeySetUp {} }
    }
    let portal = portal_with(no_dm_keys());
    let mut dom = VirtualDom::new(Prompt);
    session::provide(&dom, portal.clone());
    dom.rebuild_in_place();
    let mut h = Harness::alone(dom);
    let html = h.settle().await;
    assert!(html.contains(SET_UP_LEDE), "{html}");
    let portal = portal_with(no_dm_keys());
    portal.0.borrow_mut().dm_keys = Some(PortalDmKeys {
        keys: vec![DmKeyGeneration {
            id: crate::ids::OperatorDmKeyId::new(),
            public: keys::new_generation().1,
            created_at: crate::fixtures::at(),
            retired_at: None,
            rotation_due_at: None,
            made_by: None,
            link: None,
        }],
        copies: Vec::new(),
        wraps: Vec::new(),
        withheld: Vec::new(),
        ..PortalDmKeys::default()
    });
    let mut dom = VirtualDom::new(Prompt);
    session::provide(&dom, portal.clone());
    dom.rebuild_in_place();
    let mut h = Harness::alone(dom);
    let html = h.settle().await;
    assert!(!html.contains(SET_UP_LEDE), "{html}");
}

/// What a change holds prints nothing
#[test]
fn held_keys_are_redacted() {
    let (keys, public) = keys::new_generation();
    let held = Held {
        asked_at: chrono::Utc::now(),
        action_id: OperatorActionId::new(),
        start: PortalDmKeyStart::Create { public },
        tap: None,
        stage: Stage::New { keys, public },
    };
    assert_eq!(format!("{held:?}"), "Held([REDACTED])");
}

/// Hostile nicknames are text, where the key block names a passkey
#[tokio::test]
async fn nicknames_are_drawn_as_text() {
    let portal = portal_with(no_dm_keys());
    let mut hostile = in_effect(1);
    hostile.nickname = "<script>alert(1)</script>".into();
    let (mut h, _) = Harness::new(&portal, page(vec![hostile])).await;
    let html = set_up(&mut h, &portal).await;
    assert!(!html.contains("<script>"), "{html}");
    assert!(html.contains("&#60;script&#62;"), "{html}");
}

/// A change goes to its own route as its request, untagged: the body is
/// the server's request type, nothing around it
#[test]
fn a_write_is_its_request_at_its_route() {
    let request = PortalDmCopyRemoveRequest {
        action_id: OperatorActionId::new(),
        copy: OperatorDmCopyKeyId::new(),
        assertion: serde_json::json!({"id": "a2V5"}),
    };
    let write = DmKeyWrite::Remove(request.clone());
    assert_eq!(
        write.path(),
        "/agora/api/portal/poster/dm-key/copies/remove"
    );
    assert_eq!(
        serde_json::to_value(&write).unwrap(),
        serde_json::to_value(&request).unwrap()
    );
}

/// A tap answered with an honest server's options for `start`, then `lie`
/// applied to it
fn lying_tap(
    portal: &FakePortal,
    start: &PortalDmKeyStart,
    lie: impl FnOnce(&mut PortalDmKeyTap),
) {
    let mut tap = portal.0.borrow().honest_dm_tap(start);
    lie(&mut tap);
    portal.0.borrow_mut().dm_start_answers.push_back(Ok(tap));
}

/// A tap over other bytes than the page asked for, with a challenge not
/// derived from them, or approving for another poster, is refused before
/// any prompt opens
#[tokio::test]
async fn a_tap_for_another_change_is_refused_before_the_prompt() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    // Bytes for another change: another key's set-up
    let (_, other) = keys::new_generation();
    lying_tap(&portal, &PortalDmKeyStart::Create { public: other }, |_| {});
    let html = h.begin(DmKeyAction::SetUp).await;
    assert!(html.contains(TAP_MISMATCH), "{html}");
    assert!(!store().holds_keys());
    // A challenge not derived from what it approves: the honest answer to
    // the page's own start, its challenge swapped
    portal
        .0
        .borrow_mut()
        .dm_start_answers
        .push_back(Err(ApiError::Status {
            status: 409,
            message: "once more".into(),
            code: None,
        }));
    h.begin(DmKeyAction::SetUp).await;
    let start = *portal.0.borrow().dm_starts.last().unwrap();
    let PortalDmKeyStart::Create { public } = start else {
        panic!("{start:?}");
    };
    // The page draws a new key each time: answer the next with its
    // bytes impossible to match, a bad challenge on any bytes
    lying_tap(&portal, &PortalDmKeyStart::Create { public }, |tap| {
        if let PortalDmKeyTap::Create { tap, .. } = tap {
            tap["challenge"] = "AAAAAAAAAAAAAAAAAAAAAA".into();
        }
    });
    let html = h.begin(DmKeyAction::SetUp).await;
    assert!(html.contains(TAP_MISMATCH), "{html}");
    assert!(portal.0.borrow().prompts.is_empty(), "no prompt opened");
    // An approval for another poster
    set_up(&mut h, &portal).await;
    h.begin(DmKeyAction::Give(passkey_id(2))).await;
    let Some(PortalDmKeyTap::AddCopy { copy, .. }) =
        portal.0.borrow().dm_taps.last().cloned()
    else {
        panic!("an add's tap");
    };
    let (_, copy_public) =
        keys::copy_key(&ceremony::PrfOutput::from(prf(2)), copy);
    lying_tap(
        &portal,
        &PortalDmKeyStart::ApproveCopy { copy, copy_public },
        |tap| {
            if let PortalDmKeyTap::ApproveCopy { poster, .. } = tap {
                *poster = AgentId::from(uuid::Uuid::from_u128(0xbad));
            }
        },
    );
    let prompts = portal.0.borrow().prompts.len();
    let html = h.press(&portal, tap(2)).await;
    assert!(html.contains(TAP_MISMATCH), "{html}");
    assert_eq!(portal.0.borrow().prompts.len(), prompts + 1, "only its own");
    assert!(!store().holds_keys());
    assert_eq!(portal.0.borrow().dm_writes.len(), 1, "only the set-up");
}

/// The approval tapped by a passkey that holds no listed copy, or whose
/// answer gives another copy key than listed, or unverified: nothing sent,
/// nothing held
#[tokio::test]
async fn approvals_that_cannot_be_used_send_nothing() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) = Harness::new(
        &portal,
        page(vec![in_effect(1), in_effect(2), in_effect(3)]),
    )
    .await;
    set_up(&mut h, &portal).await;
    // Not a holder
    h.begin(DmKeyAction::Give(passkey_id(2))).await;
    h.press(&portal, tap(2)).await;
    let html = h.press(&portal, tap(3)).await;
    assert!(html.contains(NOT_A_HOLDER_HERE), "{html}");
    assert!(!store().holds_keys());
    // Unverified
    h.begin(DmKeyAction::Give(passkey_id(2))).await;
    h.press(&portal, tap(2)).await;
    let html = h
        .press(
            &portal,
            ceremony::answer(&credential(1), Some(prf(1)), false),
        )
        .await;
    assert!(html.contains(NOT_VERIFIED), "{html}");
    assert!(!store().holds_keys());
    // The holder's listed copy key isn't the one its answer gives
    let mut keys = the_keys(&portal);
    keys.copies[0].x25519_public = PublicKeyHex::from(
        *crate::envelope::generate_encryption_keypair().1.as_bytes(),
    );
    portal.0.borrow_mut().dm_keys = Some(keys);
    h.dom.in_scope(ScopeId::ROOT, || store().read(h.handle()));
    h.settle().await;
    h.begin(DmKeyAction::Give(passkey_id(2))).await;
    h.press(&portal, tap(2)).await;
    let html = h.press(&portal, tap(1)).await;
    assert!(html.contains(&holder_differs("yubikey")), "{html}");
    assert_eq!(portal.0.borrow().dm_writes.len(), 1, "only the set-up");
    assert!(!store().holds_keys());
}

/// A copy no passkey on the page holds is drawn, and rotation is refused
/// while it is listed
#[tokio::test]
async fn rotation_is_refused_with_a_copy_the_page_does_not_show() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    give(&mut h, &portal, 2, 1).await;
    store().set_page(&page(vec![in_effect(1)]));
    let html = h.settle().await;
    assert!(html.contains(UNSHOWN_PASSKEY), "{html}");
    assert!(html.contains(ROTATE_UNSHOWN), "{html}");
    let starts = portal.0.borrow().dm_starts.len();
    let html = h.begin(DmKeyAction::Rotate).await;
    assert!(html.contains(ROTATE_UNSHOWN), "{html}");
    assert_eq!(portal.0.borrow().dm_starts.len(), starts, "nothing asked");
    assert!(!store().holds_keys());
}

/// A rotation checks the tapping holder's own new copy, names who gets the new
/// key, and refuses a tap without PRF, which couldn't open the key in use
#[tokio::test]
async fn a_rotation_checks_the_holders_own_copy() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    give(&mut h, &portal, 2, 1).await;
    let html = h.begin(DmKeyAction::Rotate).await;
    let added = crate::ui::format::date(crate::fixtures::at());
    for name in ["yubikey", "iphone"] {
        assert!(
            html.contains(&format!("<li>{name}, added {added}</li>")),
            "{html}"
        );
    }
    let writes = portal.0.borrow().dm_writes.len();
    let html = h.press(&portal, tap_without_prf(1)).await;
    assert!(html.contains("gave no PRF output here"), "{html}");
    assert_eq!(portal.0.borrow().dm_writes.len(), writes, "nothing sent");
    // That says nothing of the key in use
    assert!(!html.contains(UNLINKED_SAYS), "{html}");
    h.begin(DmKeyAction::Rotate).await;
    let html = h.press(&portal, tap(1)).await;
    assert!(
        html.contains(
            "yubikey was checked here and opens it; the others can't be \
             checked."
        ),
        "{html}"
    );
    let DmKeyWrite::Rotate(sent) =
        portal.0.borrow().dm_writes.last().unwrap().clone()
    else {
        panic!("a rotation");
    };
    no_prf_sent(&sent.assertion);
    assert!(!store().holds_keys());
}

/// A copy just made that Agora lists under another salt than the page
/// used is never called a success
#[tokio::test]
async fn a_copy_listed_with_another_salt_is_not_relied_on() {
    let portal = portal_with(no_dm_keys());
    portal.0.borrow_mut().dm_stored_salt = Some([6; 32]);
    let (mut h, _) = Harness::new(&portal, page(vec![in_effect(1)])).await;
    let html = set_up(&mut h, &portal).await;
    assert!(html.contains(COPY_MAY_NOT_OPEN), "{html}");
    assert!(!html.contains("Private messages are set up"), "{html}");
    assert!(!store().holds_keys());
}

/// A tap step left open past the options' timeout drops its keys
#[tokio::test]
async fn a_tap_left_open_times_out() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) = Harness::new(&portal, page(vec![in_effect(1)])).await;
    h.begin(DmKeyAction::SetUp).await;
    assert!(store().holds_keys());
    let n = portal
        .0
        .borrow()
        .waits
        .iter()
        .position(|(d, _)| *d == Duration::from_millis(60_000))
        .expect("the tap's timer");
    portal.fire(n);
    let html = h.settle().await;
    assert!(html.contains(TIMED_OUT), "{html}");
    assert!(!store().holds_keys());
    assert!(portal.0.borrow().prompts.is_empty());
}

/// Cancelled at the approval, or the island gone: the new copy's secret
/// is dropped, and a late answer changes nothing
#[tokio::test]
async fn cancel_or_unmount_at_the_approval_drops_the_keys() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    h.begin(DmKeyAction::Give(passkey_id(2))).await;
    h.press(&portal, tap(2)).await;
    assert!(store().holds_keys(), "the copy's secret waits for approval");
    h.dom.in_scope(ScopeId::ROOT, || store().cancel());
    let html = h.settle().await;
    assert!(html.contains("Cancelled. Nothing was changed."), "{html}");
    assert!(!store().holds_keys());

    #[component]
    fn Island(page: DmKeysPage) -> Element {
        DmKeysIsland(page)
    }
    #[allow(non_snake_case)]
    fn Toggled() -> Element {
        let show = use_context::<Signal<bool>>();
        rsx! {
            if show() {
                Island { page: page(vec![in_effect(1), in_effect(2)]) }
            }
        }
    }
    let portal = portal_with(no_dm_keys());
    let mut dom = VirtualDom::new(Toggled);
    let show = dom.in_scope(ScopeId::ROOT, || {
        provide_context(Signal::new_in_scope(true, ScopeId::ROOT))
    });
    session::provide(&dom, portal.clone());
    dom.rebuild_in_place();
    let mut h = Harness::alone(dom);
    h.settle().await;
    set_up(&mut h, &portal).await;
    h.begin(DmKeyAction::Give(passkey_id(2))).await;
    h.press(&portal, tap(2)).await;
    assert!(store().holds_keys());
    let mut show = show;
    h.dom.in_scope(ScopeId::ROOT, || show.set(false));
    h.settle().await;
    assert!(!store().holds_keys(), "dropped with the island");
}

/// Another account signed in mid-change: the change and its keys are
/// dropped, said, and the keys are read again for the new owner
#[tokio::test]
async fn another_account_mid_change_drops_it() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    h.begin(DmKeyAction::Give(passkey_id(2))).await;
    h.press(&portal, tap(2)).await;
    assert!(store().holds_keys());
    let reads = portal.0.borrow().dm_reads;
    {
        let mut session = crate::fixtures::portal_session(true);
        session.operator.id = OperatorId::from(uuid::Uuid::from_u128(
            0x0e7a_0000_0000_4000_8000_0000_0000_0099,
        ));
        let mut fake = portal.0.borrow_mut();
        fake.session = Some(Ok(session));
        fake.dm_keys = Some(no_dm_keys());
    }
    let handle = h.handle();
    h.dom.in_scope(ScopeId::ROOT, || handle.refresh());
    let html = h.settle().await;
    assert!(html.contains(ACCOUNT_CHANGED), "{html}");
    assert!(!store().holds_keys());
    assert_eq!(
        portal.0.borrow().dm_reads,
        reads + 1,
        "read for the new one"
    );
    assert!(html.contains(SET_UP_LEDE), "the new owner's keys: {html}");
}

/// `PortalDmKeyTap::check` refuses each way a tap can be for another
/// change: other bytes, a challenge not derived from them, another poster
#[test]
fn the_tap_check_refuses_each_mismatch() {
    let fake = crate::ui::test_portal::Fake::default();
    let session = crate::fixtures::portal_session(true);
    let (operator, poster) =
        (session.operator.id, session.poster.as_ref().unwrap().id);
    let (_, public) = keys::new_generation();
    let start = PortalDmKeyStart::Rotate { public };
    let honest = fake.honest_dm_tap(&start);
    assert!(honest.check(&start, operator, poster).is_ok());
    let mut challenge = honest.clone();
    if let PortalDmKeyTap::Rotate { tap, .. } = &mut challenge {
        tap["challenge"] = "AAAAAAAAAAAAAAAAAAAAAA".into();
    }
    assert_eq!(
        challenge.check(&start, operator, poster),
        Err("its challenge isn't derived from what it approves".to_owned())
    );
    let (_, other) = keys::new_generation();
    assert_eq!(
        honest.check(
            &PortalDmKeyStart::Rotate { public: other },
            operator,
            poster
        ),
        Err("it approves other bytes than the page asked for".to_owned())
    );
    let other_operator = OperatorId::from(uuid::Uuid::from_u128(0x99));
    assert!(honest.check(&start, other_operator, poster).is_err());
    let copy = OperatorDmCopyKeyId::new();
    let approve = PortalDmKeyStart::ApproveCopy {
        copy,
        copy_public: public.x25519_public,
    };
    let tap = fake.honest_dm_tap(&approve);
    assert_eq!(
        tap.check(&approve, operator, AgentId::from(uuid::Uuid::from_u128(1))),
        Err("the approval is for another poster".to_owned())
    );
}

/// The server's pre-render is the shell the client first draws, and its
/// data block (the reader's own, `Own`) reads back as the page; a hostile
/// nickname stays inert text through it
#[tokio::test]
async fn the_pre_render_and_its_own_data_block() {
    let mut hostile = in_effect(1);
    hostile.nickname = "</script><script>alert(1)</script><!--".into();
    let page = DmKeysPage {
        passkeys: vec![hostile, in_effect(2)],
        just_added: Some(passkey_id(2)),
        ..DmKeysPage::default()
    };
    let rendered = render(page.clone()).unwrap();
    assert!(
        rendered.script.starts_with(&format!(
            r#"<script type="application/json" id="{DATA_ID}">"#
        )),
        "{}",
        rendered.script
    );
    let text = rendered
        .script
        .strip_prefix(&format!(
            r#"<script type="application/json" id="{DATA_ID}">"#
        ))
        .and_then(|t| t.strip_suffix("</script>"))
        .unwrap();
    for markup in ["<", ">", "&"] {
        assert!(!text.contains(markup), "{text}");
    }
    assert_eq!(
        crate::ui::island::from_script_text::<DmKeysPage>(text).unwrap(),
        page
    );
    // The client's first render, with its session, is the server's shell
    let portal = portal_with(no_dm_keys());
    let mut client = VirtualDom::new_with_props(DmKeysIsland, page);
    session::provide(&client, portal);
    client.rebuild_in_place();
    assert_eq!(dioxus_ssr::pre_render(&client), rendered.html);
    assert!(rendered.html.contains(HEADING), "{}", rendered.html);
    assert!(!rendered.html.contains("alert"), "{}", rendered.html);
}

/// Each row's pre-render is what its client first draws, from the one
/// data block's props: the server's reading of its copy, no action, and
/// no session line; the key block's is [`PENDING`]. A passkey not in
/// effect gets no row
#[tokio::test]
async fn the_rows_pre_render_the_servers_reading() {
    let since = chrono::Utc.timestamp_opt(1_761_782_400, 0).unwrap();
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    let listing = the_keys(&portal);
    let page = DmKeysPage::new(
        owner(),
        vec![
            in_effect(1),
            in_effect(2),
            passkey(3, PasskeyStanding::Suspended { since }, true),
        ],
        None,
        &listing,
    );
    assert_eq!(
        page.served[&passkey_id(1)],
        CopyState::Given {
            copy: listing.copies[0].id,
            gap: None
        }
    );
    assert_eq!(page.served[&passkey_id(2)], CopyState::NotGiven);
    let rows = render_rows(&page);
    assert_eq!(
        rows.keys().copied().collect::<Vec<_>>(),
        vec![passkey_id(1), passkey_id(2)],
        "only passkeys in effect"
    );
    assert!(
        rows[&passkey_id(1)].contains(OPENS),
        "{}",
        rows[&passkey_id(1)]
    );
    assert!(!rows[&passkey_id(1)].contains("button"));
    // The client's first render of each, through the shared store and
    // session, is the server's
    let key = VirtualDom::new_with_props(DmKeysIsland, page.clone());
    session::provide(&key, portal.clone());
    provide_store(&key, &page);
    for row in page.rows() {
        let id = row.passkey.id;
        let mut client = row_dom(&key, row);
        client.rebuild_in_place();
        assert_eq!(dioxus_ssr::pre_render(&client), rows[&id]);
    }
    // So is the top's, which says from the server's reading that one
    // passkey alone opens them
    let top = render_attention(&page);
    let mut client = attention_dom(&key, page.clone());
    client.rebuild_in_place();
    assert_eq!(dioxus_ssr::pre_render(&client), top);
    assert!(top.contains("Only yubikey opens"), "{top}");
    assert!(top.contains("under its Manage"), "{top}");
    let alone = DmKeysPage {
        passkeys: vec![in_effect(1)],
        ..page.clone()
    };
    let top = render_attention(&alone);
    assert!(top.contains("Add another passkey, then"), "{top}");
    let block = render(page).unwrap().html.replace("&#39;", "'");
    assert!(block.contains(PENDING), "{block}");
    // No key: rows say nothing of copies
    let page =
        DmKeysPage::new(owner(), vec![in_effect(1)], None, &no_dm_keys());
    let rows = render_rows(&page);
    assert_eq!(
        rows[&passkey_id(1)],
        "<div class=\"ui-dm-key-row\" data-node-hydration=\"0\">\
         <!--placeholder1--><!--placeholder2--><!--placeholder3-->\
         <!--placeholder4--><!--placeholder5--></div>"
    );
    assert_eq!(
        row_id(passkey_id(1)),
        format!("agora-dm-key-row-{}", passkey_id(1))
    );
}

/// A passkey's change and its outcome are in its own row, and nowhere else;
/// the key's own are in the key block
#[tokio::test]
async fn a_change_and_its_outcome_are_where_it_was_started() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    assert!(h.block().contains("Private messages are set up"));
    let html = h.begin(DmKeyAction::Give(passkey_id(2))).await;
    assert_eq!(html.matches("Tap iphone").count(), 1, "{html}");
    let row = h.row(1);
    assert!(row.contains("Tap iphone"), "{row}");
    assert!(!row.contains(ENABLE), "the change takes its place: {row}");
    // The other row and the key block wait, and lead to it
    let beside = other_change_beside("iphone");
    let to = format!("href=\"#{}\"", change_id(passkey_id(2)));
    for waiting in [h.row(0), h.block()] {
        assert!(waiting.contains("disabled=true"), "{waiting}");
        assert!(waiting.contains(&beside), "{waiting}");
        assert!(waiting.contains(&to), "{waiting}");
    }
    h.dom.in_scope(ScopeId::ROOT, || store().cancel());
    let html = h.settle().await;
    assert_eq!(html.matches("Cancelled.").count(), 1, "{html}");
    assert!(h.row(1).contains("Cancelled. Nothing was changed."));
    assert!(h.row(1).contains(ENABLE), "{}", h.row(1));
    // A key-wide change is in no row, and clears the last one's outcome
    let html = h.begin(DmKeyAction::Rotate).await;
    assert!(h.block().contains("Tap an enabled passkey"), "{html}");
    assert!(!html.contains("Cancelled."), "{html}");
    assert!(h.row(1).contains(OTHER_CHANGE), "{}", h.row(1));
}

/// What the row says once iphone is disabled and the key replaced for yubikey
const REPLACED: &str = "iphone no longer opens your private messages. New \
     ones use a new key, which yubikey opens.";

/// Passkeys 1 and 2, the key set up with 1, and 2's row's "Manage" opened
async fn iphone_opened(portal: &FakePortal, enabled: bool) -> Harness {
    let (mut h, _) =
        Harness::new(portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, portal).await;
    if enabled {
        give(&mut h, portal, 2, 1).await;
    }
    h.open_iphone().await;
    h
}

fn counts(portal: &FakePortal) -> (usize, usize, usize) {
    let fake = portal.0.borrow();
    (
        fake.dm_starts.len(),
        fake.prompts.len(),
        fake.dm_writes.len(),
    )
}

/// Disable: opening "Manage" asks for the tap and does nothing else; the
/// press opens the prompt itself, and the row says what came of it
#[tokio::test]
async fn disable_takes_one_press() {
    let portal = portal_with(no_dm_keys());
    let mut h = iphone_opened(&portal, true).await;
    let (starts, prompts, writes) = counts(&portal);
    assert!(matches!(
        portal.0.borrow().dm_starts.last(),
        Some(PortalDmKeyStart::DisableReplace { .. })
    ));
    assert!(!h.row(1).contains("Asking"), "{}", h.row(1));
    // Shown again: the one ready is kept
    h.open_iphone().await;
    assert_eq!(counts(&portal), (starts, prompts, writes));

    h.press_iphone(&portal, Ok(tap(2))).await;
    let after = counts(&portal);
    assert_eq!((after.1, after.2), (prompts + 1, writes + 1), "one prompt");
    let row = h.row(1);
    assert!(row.contains(REPLACED), "{row}");
    assert!(row.contains(ENABLE), "{row}");
    assert!(!h.block().contains("no longer opens"), "{}", h.block());
}

/// Enable: one press for its own prompt, one for the approval, which names the
/// passkey to use now
#[tokio::test]
async fn enable_takes_two_presses() {
    let portal = portal_with(no_dm_keys());
    let mut h = iphone_opened(&portal, false).await;
    let (_, prompts, writes) = counts(&portal);
    h.press_iphone(&portal, Ok(tap(2))).await;
    let row = h.row(1);
    assert!(row.contains("Now use yubikey: it approves"), "{row}");
    assert!(
        row.contains("Tap yubikey to approve enabling iphone"),
        "{row}"
    );
    assert_eq!(counts(&portal).2, writes, "nothing yet");
    h.press(&portal, tap(1)).await;
    let after = counts(&portal);
    assert_eq!((after.1, after.2), (prompts + 2, writes + 1));
    let row = h.row(1);
    assert!(row.contains("iphone now opens"), "{row}");
    assert!(
        matches!(
            portal.0.borrow().dm_starts.last(),
            Some(PortalDmKeyStart::ApproveCopy { .. })
        ),
        "enabled, it isn't asked for again"
    );
    assert!(row.contains(REMOVE), "{row}");
}

/// The browser's prompt cancelled: the row says so, offers its button again,
/// and the next press opens a prompt again
#[tokio::test]
async fn a_cancelled_prompt_leaves_the_row_usable() {
    let portal = portal_with(no_dm_keys());
    let mut h = iphone_opened(&portal, true).await;
    let (_, prompts, writes) = counts(&portal);
    h.press_iphone(&portal, Err(TapFailed::Cancelled)).await;
    let row = h.row(1);
    assert!(row.contains("Nothing was changed"), "{row}");
    assert!(
        row.contains(REMOVE) && !row.contains("disabled=true"),
        "{row}"
    );
    h.press_iphone(&portal, Ok(tap(2))).await;
    let after = counts(&portal);
    assert_eq!((after.1, after.2), (prompts + 2, writes + 1));
}

/// None ready (refused, too old, or for another's): the press asks, and a
/// second one opens the prompt, in the row
#[tokio::test]
async fn without_a_tap_ready_the_press_asks_for_it() {
    for case in ["refused", "old", "account"] {
        let portal = portal_with(no_dm_keys());
        if case == "refused" {
            let (mut h, _) =
                Harness::new(&portal, page(vec![in_effect(1), in_effect(2)]))
                    .await;
            set_up(&mut h, &portal).await;
            give(&mut h, &portal, 2, 1).await;
            portal
                .0
                .borrow_mut()
                .dm_start_answers
                .push_back(Err(ApiError::Network("offline".into())));
            h.open_iphone().await;
            assert!(!h.row(1).contains("offline"), "not said: {}", h.row(1));
            two_steps(&mut h, &portal).await;
            continue;
        }
        let mut h = iphone_opened(&portal, true).await;
        if case == "old" {
            let then = h.handle().portal().now();
            portal.0.borrow_mut().now =
                Some(then + chrono::Duration::from_std(READY_FOR).unwrap());
        } else {
            h.dom.in_scope(ScopeId::ROOT, || {
                let mut ready = store().ready;
                ready.write().as_mut().unwrap().start =
                    PortalDmKeyStart::AddCopy {
                        passkey: passkey_id(2),
                    };
            });
        }
        two_steps(&mut h, &portal).await;
    }
}

async fn two_steps(h: &mut Harness, portal: &FakePortal) {
    let (starts, prompts, _) = counts(portal);
    let remove = h.iphone_action();
    h.in_row(1, |store, handle| store.begin(handle, remove));
    h.settle().await;
    assert_eq!(counts(portal).0, starts + 1);
    assert_eq!(counts(portal).1, prompts, "no prompt outside a press");
    assert!(h.row(1).contains("Tap iphone to disable"), "{}", h.row(1));
    h.press(portal, tap(2)).await;
    assert!(h.row(1).contains(REPLACED), "{}", h.row(1));
}

/// Every press through the row as it is drawn, not the store's methods
#[tokio::test]
async fn the_drawn_row_asks_once_at_a_time() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    give(&mut h, &portal, 2, 1).await;
    assert!(
        h.row(1)
            .contains("New messages get a new key, which yubikey opens.")
    );
    let (starts, prompts, _) = counts(&portal);
    // Pressed with nothing ready, and cancelled while Agora is asked
    let gate = portal.hold();
    h.fire(1, "click", REMOVE).await;
    assert_eq!(counts(&portal).0, starts + 1);
    h.fire(1, "click", "Cancel").await;
    assert!(h.row(1).contains("Cancelled."), "{}", h.row(1));
    // In view, and pressed again: the first is still on its way
    h.fire(1, "visible", REMOVE).await;
    h.fire(1, "click", REMOVE).await;
    assert_eq!(counts(&portal).0, starts + 1, "one on its way");
    assert!(h.row(1).contains(ASKING_TAP), "{}", h.row(1));
    drop(gate);
    portal.0.borrow_mut().gate = None;
    h.settle().await;
    assert_eq!(counts(&portal), (starts + 2, prompts, counts(&portal).2));
    // And cancelled with none on its way: the next press opens the prompt
    h.fire(1, "click", "Cancel").await;
    assert_eq!(counts(&portal).0, starts + 3);
    portal.0.borrow_mut().passkey_answers.push_back(Ok(tap(2)));
    h.fire(1, "click", REMOVE).await;
    assert_eq!(counts(&portal).1, prompts + 1);
    let row = h.row(1);
    assert!(row.contains(REPLACED), "{row}");
    assert!(!h.settle().await.contains(DUE_READABLE), "never due");
}

/// While the prompt is open the row says whose tap it waits for, and why
#[tokio::test]
async fn an_open_prompt_names_the_change() {
    let portal = portal_with(no_dm_keys());
    let mut h = iphone_opened(&portal, false).await;
    portal.0.borrow_mut().passkey_pending = true;
    let action = h.iphone_action();
    h.in_row(1, |store, handle| store.begin(handle, action));
    h.settle().await;
    let words =
        "Waiting for iphone's tap, to enable it for encrypted messages…";
    assert!(h.row(1).contains(words), "{}", h.row(1));

    let portal = portal_with(no_dm_keys());
    let mut h = iphone_opened(&portal, false).await;
    h.press_iphone(&portal, Ok(tap(2))).await;
    portal.0.borrow_mut().passkey_pending = true;
    h.fire(1, "click", "Tap yubikey").await;
    let words = "Waiting for yubikey's tap, to approve enabling iphone…";
    assert!(h.row(1).contains(words), "{}", h.row(1));

    let portal = portal_with(no_dm_keys());
    let mut h = iphone_opened(&portal, true).await;
    portal.0.borrow_mut().passkey_pending = true;
    h.fire(1, "click", REMOVE).await;
    let words =
        "Waiting for iphone's tap, to disable it for encrypted messages…";
    assert!(h.row(1).contains(words), "{}", h.row(1));
}

/// The approving passkey gives no PRF output: it is named, not the one being
/// enabled
#[tokio::test]
async fn an_approver_without_prf_is_named() {
    let portal = portal_with(no_dm_keys());
    let mut h = iphone_opened(&portal, false).await;
    h.press_iphone(&portal, Ok(tap(2))).await;
    h.press(&portal, tap_without_prf(1)).await;
    let row = h.row(1);
    assert!(row.contains("“yubikey” gave no PRF output here"), "{row}");
    assert!(!row.contains(NO_PRF), "{row}");
}

/// A tap step left open runs out and asks for nothing more; an approval's ends
/// with the copy's own tap, and so does its prompt
#[tokio::test]
async fn a_step_that_runs_out_is_not_asked_for_again() {
    let portal = portal_with(no_dm_keys());
    let mut h = iphone_opened(&portal, false).await;
    let start = h.handle().portal().now();
    let later = |n| {
        portal.0.borrow_mut().now = Some(start + chrono::TimeDelta::seconds(n))
    };
    later(10);
    h.press_iphone(&portal, Ok(tap(2))).await;
    let last = portal.0.borrow().waits.last().unwrap().0;
    let own = tap_timeout(portal.0.borrow().dm_taps.last().unwrap().tap());
    assert_eq!(last, own - Duration::from_secs(10), "ten seconds are gone");
    let n = portal.0.borrow().waits.len() - 1;
    let starts = counts(&portal).0;
    portal.fire(n);
    h.settle().await;
    assert!(h.row(1).contains(TIMED_OUT), "{}", h.row(1));
    assert_eq!(counts(&portal).0, starts, "nothing is asked");

    // Pressed in time, the prompt gets what is left
    let action = h.iphone_action();
    h.in_row(1, |store, handle| store.begin(handle, action));
    h.settle().await;
    h.press(&portal, tap(2)).await;
    later(30);
    h.press(&portal, tap(1)).await;
    let prompt = portal.0.borrow().prompts.last().unwrap().clone();
    let given = public_key(&prompt)["timeout"].as_u64().unwrap();
    assert_eq!(Duration::from_millis(given), own - Duration::from_secs(20));
}

/// What was left out before the live key's own entry is said there
#[tokio::test]
async fn a_gap_in_the_history_is_said_where_it_is() {
    let mut keys = no_dm_keys();
    let portal = portal_with(keys.clone());
    let (mut h, _) = Harness::new(&portal, page(vec![in_effect(1)])).await;
    set_up(&mut h, &portal).await;
    keys = the_keys(&portal);
    let by = passkey_id(1);
    let at = keys.keys[0].created_at;
    keys.history = vec![
        crate::operator::DmKeyEvent::Copy(crate::operator::DmCopyChange {
            at,
            passkey: by,
            by,
            change: crate::operator::DmCopyChanged::Disabled,
        }),
        crate::operator::DmKeyEvent::Key(crate::operator::DmKeyChange {
            key: keys.keys[0].id,
            at,
            by,
            made: crate::operator::DmKeyMade::SetUp,
        }),
    ];
    (keys.history_left_out, keys.history_gap) = (5, 3);
    portal.0.borrow_mut().dm_keys = Some(keys);
    h.dom.in_scope(ScopeId::ROOT, || store().read(h.handle()));
    h.settle().await;
    let block = h.block();
    let order: Vec<_> = [
        "disabled for messages",
        "3 more here",
        "set up with",
        "2 more:",
    ]
    .iter()
    .map(|w| block.find(w).unwrap_or_else(|| panic!("{w}: {block}")))
    .collect();
    assert!(order.is_sorted(), "{block}");
}

/// A press while the tap is still being asked for: no second ask beside it (the
/// later could reach Agora first), and the prompt waits for a press of its own
#[tokio::test]
async fn a_press_during_the_ask_waits_for_it() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    give(&mut h, &portal, 2, 1).await;
    let gate = portal.hold();
    h.open_iphone().await;
    let (starts, prompts, _) = counts(&portal);
    let remove = h.iphone_action();
    h.in_row(1, |store, handle| store.begin(handle, remove));
    h.settle().await;
    assert!(h.row(1).contains(ASKING_TAP), "{}", h.row(1));
    assert_eq!(counts(&portal).0, starts);
    drop(gate);
    portal.0.borrow_mut().gate = None;
    h.settle().await;
    assert_eq!(counts(&portal), (starts, prompts, counts(&portal).2));
    assert!(h.row(1).contains("Tap iphone to disable"), "{}", h.row(1));
    h.press(&portal, tap(2)).await;
    assert!(h.row(1).contains(REPLACED), "{}", h.row(1));
}

/// Opening a row beside a change in progress asks for nothing, as Agora would
/// drop that change's tap; once it ends, the open row's is asked for
#[tokio::test]
async fn opening_a_row_leaves_a_change_in_progress_alone() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    give(&mut h, &portal, 2, 1).await;
    h.begin(DmKeyAction::Rotate).await;
    let before = counts(&portal);
    h.open_iphone().await;
    assert_eq!(counts(&portal), before);
    assert!(h.block().contains("Tap an enabled passkey"));
    h.press(&portal, tap(1)).await;
    assert!(h.block().contains("The key was replaced"), "{}", h.block());
    assert!(matches!(
        portal.0.borrow().dm_starts.last(),
        Some(PortalDmKeyStart::DisableReplace { .. })
    ));
    // Closed: no more asks after a change
    h.in_row(1, |store, handle| {
        let Some((_, action)) = *store.opened.peek() else {
            panic!("open");
        };
        store.row_closed(action);
        store.begin(handle, DmKeyAction::Rotate);
    });
    h.settle().await;
    let before = counts(&portal).0;
    h.dom.in_scope(ScopeId::ROOT, || store().cancel());
    h.settle().await;
    assert_eq!(counts(&portal).0, before);
}

/// Outside a session that shows the keys, rows keep what they last knew
/// of each copy and offer no action; the key block says why
#[tokio::test]
async fn rows_offer_nothing_while_the_session_cannot_show_the_keys() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    portal.0.borrow_mut().session =
        Some(Err(crate::ui::test_portal::check_needed()));
    let handle = h.handle();
    h.dom.in_scope(ScopeId::ROOT, || handle.refresh());
    let html = h.settle().await;
    assert!(html.contains(CHECK_LINE), "{html}");
    assert!(h.row(0).contains(OPENS), "{}", h.row(0));
    assert!(!h.row(0).contains("button"), "{}", h.row(0));
    assert!(!h.row(1).contains("button"), "{}", h.row(1));
    // Signed out: the server's reading, which said nothing without a key
    let out = FakePortal::signed_out();
    let (h, html) =
        Harness::new(&out, page(vec![in_effect(1), in_effect(2)])).await;
    assert!(html.contains(SIGNED_OUT), "{html}");
    assert!(!h.row(0).contains("button"), "{}", h.row(0));
}

/// A re-read that fails after a change keeps the rows at what was last
/// read (never the page-load reading), and the change's outcome stays
/// said under the error
#[tokio::test]
async fn a_failed_reread_keeps_the_rows_and_the_outcome() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    give(&mut h, &portal, 2, 1).await;
    portal
        .0
        .borrow_mut()
        .dm_read_answers
        .push_back(Err(ApiError::Network("offline".into())));
    h.dom.in_scope(ScopeId::ROOT, || store().read(h.handle()));
    let html = h.settle().await;
    assert!(html.contains("couldn't be read"), "{html}");
    assert!(
        html.contains("iphone now opens your private messages."),
        "{html}"
    );
    assert!(h.row(1).contains(OPENS), "{}", h.row(1));
}

/// A page drawn for another account than the session's draws none of the
/// session's keys on its rows, and the key block says to reload
#[tokio::test]
async fn a_page_of_another_account_shows_no_keys() {
    let portal = portal_with(no_dm_keys());
    let mut page = page(vec![in_effect(1)]);
    page.operator = Some(OperatorId::from(uuid::Uuid::from_u128(0x99)));
    page.poster = Some(AgentId::from(uuid::Uuid::from_u128(0x98)));
    let (h, html) = Harness::new(&portal, page).await;
    assert!(html.contains(OTHER_ACCOUNT), "{html}");
    assert!(!html.contains(SET_UP), "{html}");
    assert!(!h.row(0).contains("button"), "{}", h.row(0));
    // The page's own account draws as usual
    let session = crate::fixtures::portal_session(true);
    let mut page = self::page(vec![in_effect(1)]);
    page.operator = Some(session.operator.id);
    page.poster = session.poster.as_ref().map(|p| p.id);
    let (_h, html) = Harness::new(&portal, page).await;
    assert!(html.contains(SET_UP), "{html}");
}

/// Rows whose buttons wait say why, linked to where it is: another row's
/// change, or an account that can't change the key
#[tokio::test]
async fn waiting_rows_say_why() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) = Harness::new(
        &portal,
        page(vec![in_effect(1), in_effect(2), in_effect(3)]),
    )
    .await;
    set_up(&mut h, &portal).await;
    h.begin(DmKeyAction::Give(passkey_id(2))).await;
    let beside = other_change_beside("iphone");
    assert!(!h.row(1).contains(&beside), "{}", h.row(1));
    assert!(h.row(2).contains(&beside), "{}", h.row(2));
    assert!(
        h.row(2)
            .contains(&format!("href=\"#{}\"", change_id(passkey_id(2)))),
        "{}",
        h.row(2)
    );
    let suspended = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&suspended, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &suspended).await;
    {
        let mut session = crate::fixtures::portal_session(true);
        session.suspension = Some(Box::new(crate::fixtures::suspension()));
        suspended.0.borrow_mut().session = Some(Ok(session));
    }
    let handle = h.handle();
    h.dom.in_scope(ScopeId::ROOT, || handle.refresh());
    h.settle().await;
    assert!(h.row(1).contains(ROW_BLOCKED), "{}", h.row(1));
}

/// The panel says something true in every state of the session: the site's
/// passkey check outside the window, "Try again" when Agora can't be
/// reached, a sign-in line, no poster, and why an account can't write
#[tokio::test]
async fn every_session_state_has_its_line() {
    let check = FakePortal::check_needed();
    let (_h, html) = Harness::new(&check, page(vec![in_effect(1)])).await;
    assert!(
        html.contains(crate::ui::session::check::CONFIRM),
        "the site's check: {html}"
    );
    let failed = FakePortal::default();
    let (_h, html) = Harness::new(&failed, page(vec![in_effect(1)])).await;
    assert!(html.contains("Try again"), "{html}");
    let out = FakePortal::signed_out();
    let (_h, html) = Harness::new(&out, page(vec![in_effect(1)])).await;
    assert!(html.contains(SIGNED_OUT), "{html}");
    assert!(html.contains(">Sign in</a>"), "{html}");
    let none = FakePortal::signed_in(false);
    let (_h, html) = Harness::new(&none, page(vec![in_effect(1)])).await;
    assert!(html.contains(NO_POSTER), "{html}");
    let suspended = portal_with(no_dm_keys());
    {
        let mut session = crate::fixtures::portal_session(true);
        session.suspension = Some(Box::new(crate::fixtures::suspension()));
        suspended.0.borrow_mut().session = Some(Ok(session));
    }
    let (_h, html) = Harness::new(&suspended, page(vec![in_effect(1)])).await;
    assert!(html.contains("suspended"), "{html}");
    assert!(
        html.contains(
            "Your private-message key can't be changed while it lasts."
        ),
        "{html}"
    );
    assert!(
        !html.contains("Nothing was changed."),
        "nothing was tried: {html}"
    );
}

/// Signed in with a poster and keys set up by passkeys 1 and 2, the page
/// showing `shown`
async fn two_holders(shown: Vec<PortalPasskey>) -> (Harness, FakePortal) {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    give(&mut h, &portal, 2, 1).await;
    store().set_page(&page(shown));
    h.settle().await;
    (h, portal)
}

/// Each listing the server should never give is refused for rotation,
/// with its own words, before anything is asked
#[tokio::test]
async fn rotation_is_refused_for_each_listing_it_should_never_get() {
    let since = crate::fixtures::at();
    // Shown suspended, yet listed
    let (mut h, portal) = two_holders(vec![
        in_effect(1),
        passkey(2, PasskeyStanding::Suspended { since }, false),
    ])
    .await;
    let starts = portal.0.borrow().dm_starts.len();
    let html = h.begin(DmKeyAction::Rotate).await;
    assert!(html.contains(ROTATE_NOT_IN_EFFECT), "{html}");
    // Withheld, yet listed
    store().set_page(&page(vec![
        in_effect(1),
        passkey(2, PasskeyStanding::InEffect, true),
    ]));
    let html = h.begin(DmKeyAction::Rotate).await;
    assert!(html.contains(ROTATE_WITHHELD), "{html}");
    // Two copies of one passkey
    store().set_page(&page(vec![in_effect(1), in_effect(2)]));
    let mut keys = the_keys(&portal);
    let mut twin = keys.copies[0].clone();
    twin.id = OperatorDmCopyKeyId::new();
    keys.copies.push(twin);
    portal.0.borrow_mut().dm_keys = Some(keys);
    h.dom.in_scope(ScopeId::ROOT, || store().read(h.handle()));
    h.settle().await;
    let html = h.begin(DmKeyAction::Rotate).await;
    assert!(html.contains(ROTATE_SHARED), "{html}");
    assert_eq!(portal.0.borrow().dm_starts.len(), starts, "nothing asked");
    assert!(!store().holds_keys());
}

/// The same checks run again after the tap, on the listing as it is then
#[tokio::test]
async fn rotation_checks_the_listing_again_after_the_tap() {
    let (mut h, portal) = two_holders(vec![in_effect(1), in_effect(2)]).await;
    h.begin(DmKeyAction::Rotate).await;
    // Meanwhile the page learns passkey 2 isn't on it
    store().set_page(&page(vec![in_effect(1)]));
    let writes = portal.0.borrow().dm_writes.len();
    let html = h.press(&portal, tap(1)).await;
    assert!(html.contains(ROTATE_UNSHOWN), "{html}");
    assert_eq!(portal.0.borrow().dm_writes.len(), writes, "nothing sent");
    assert!(!store().holds_keys());
}

/// A recovery-words copy, which no flow makes yet, is shown as not made
/// from here, refuses rotation and is never a recipient
#[tokio::test]
async fn recovery_words_refuse_rotation() {
    let (mut h, portal) = two_holders(vec![in_effect(1), in_effect(2)]).await;
    let mut keys = the_keys(&portal);
    let mut words = keys.copies[0].clone();
    words.id = OperatorDmCopyKeyId::new();
    words.opener = crate::operator::DmCopyOpener::RecoveryWords;
    words.x25519_public = PublicKeyHex::from(
        *crate::envelope::generate_encryption_keypair().1.as_bytes(),
    );
    keys.copies.push(words);
    portal.0.borrow_mut().dm_keys = Some(keys);
    h.dom.in_scope(ScopeId::ROOT, || store().read(h.handle()));
    let html = h.settle().await;
    assert!(html.contains(UNSHOWN_WORDS), "{html}");
    let starts = portal.0.borrow().dm_starts.len();
    let html = h.begin(DmKeyAction::Rotate).await;
    assert!(html.contains(ROTATE_WORDS), "{html}");
    assert_eq!(portal.0.borrow().dm_starts.len(), starts, "nothing asked");
}

/// The `n`th wait of `ANSWER_LIMIT` asked for, still armed
fn answer_limit(portal: &FakePortal, n: usize) -> usize {
    portal
        .0
        .borrow()
        .waits
        .iter()
        .enumerate()
        .filter(|(_, (d, _))| *d == ANSWER_LIMIT)
        .nth(n)
        .map(|(i, _)| i)
        .expect("that bound's timer")
}

/// A wait on Agora with keys held is bounded: a start drops them (Cancel
/// is offered meanwhile), a write says it may have been made and reads
/// again. Each timer ends only its own wait
#[tokio::test]
async fn waits_on_agora_are_bounded() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) = Harness::new(&portal, page(vec![in_effect(1)])).await;
    let gate = portal.hold();
    let html = h.begin(DmKeyAction::SetUp).await;
    assert!(html.contains("Asking Agora for the passkey tap…"), "{html}");
    assert!(html.contains(">Cancel</button>"), "{html}");
    portal.fire(answer_limit(&portal, 0));
    let html = h.settle().await;
    assert!(html.contains(ASK_TIMED_OUT), "{html}");
    assert!(!store().holds_keys());
    drop(gate);
    h.settle().await;
    portal.0.borrow_mut().gate = None;
    // The next change: its ask is answered, then the write hangs
    h.begin(DmKeyAction::SetUp).await;
    let _gate = portal.hold();
    let reads = portal.0.borrow().dm_reads;
    portal.0.borrow_mut().passkey_answers.push_back(Ok(tap(1)));
    let handle = h.handle();
    h.dom.in_scope(ScopeId::ROOT, || store().press(handle));
    let html = h.settle().await;
    assert!(html.contains("Sending…"), "{html}");
    assert!(
        !html.contains(">Cancel</button>"),
        "no Cancel once sent: {html}"
    );
    // The ask's timer, long answered, does nothing to the send
    portal.fire(answer_limit(&portal, 1));
    let html = h.settle().await;
    assert!(html.contains("Sending…"), "{html}");
    // The send's own does
    portal.fire(answer_limit(&portal, 2));
    let html = h.settle().await;
    assert!(html.contains(SEND_TIMED_OUT), "{html}");
    assert_eq!(portal.0.borrow().dm_reads, reads + 1);
    assert!(!store().holds_keys());
}

/// The ask's timer firing during the passkey prompt, or during the send,
/// changes nothing: a slow prompt keeps its tap, and a send's real answer
/// is said
#[tokio::test]
async fn the_asks_timer_never_ends_the_prompt_or_the_send() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) = Harness::new(&portal, page(vec![in_effect(1)])).await;
    h.begin(DmKeyAction::SetUp).await;
    portal.0.borrow_mut().passkey_pending = true;
    let handle = h.handle();
    h.dom.in_scope(ScopeId::ROOT, || store().press(handle));
    h.settle().await;
    portal.fire(answer_limit(&portal, 0));
    let html = h.settle().await;
    assert!(
        html.contains("Waiting for a passkey's tap, to make the key…"),
        "{html}"
    );
    assert!(store().holds_keys(), "the tap is still awaited");
    h.dom.in_scope(ScopeId::ROOT, || store().cancel());
    h.settle().await;
    portal.0.borrow_mut().passkey_pending = false;
    // During the send: the real answer is the one said
    h.begin(DmKeyAction::SetUp).await;
    let gate = portal.hold();
    portal.0.borrow_mut().passkey_answers.push_back(Ok(tap(1)));
    let handle = h.handle();
    h.dom.in_scope(ScopeId::ROOT, || store().press(handle));
    h.settle().await;
    portal.fire(answer_limit(&portal, 1));
    let html = h.settle().await;
    assert!(html.contains("Sending…"), "{html}");
    drop(gate);
    let html = h.settle().await;
    assert!(html.contains("Private messages are set up"), "{html}");
}

/// An add's first ask's timer, firing at the approval's tap step, does
/// nothing; the approval's own does
#[tokio::test]
async fn an_adds_first_ask_timer_leaves_the_approval_alone() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    let before = portal
        .0
        .borrow()
        .waits
        .iter()
        .filter(|(d, _)| *d == ANSWER_LIMIT)
        .count();
    h.begin(DmKeyAction::Give(passkey_id(2))).await;
    let html = h.press(&portal, tap(2)).await;
    assert!(html.contains("to approve enabling iphone"), "{html}");
    portal.fire(answer_limit(&portal, before));
    let html = h.settle().await;
    assert!(html.contains("to approve enabling iphone"), "{html}");
    assert!(store().holds_keys());
    // The tap step's own timer ends it
    let tap_timer = portal
        .0
        .borrow()
        .waits
        .iter()
        .rposition(|(d, s)| *d == Duration::from_secs(60) && s.is_some())
        .expect("the tap step's timer");
    portal.fire(tap_timer);
    let html = h.settle().await;
    assert!(html.contains(TIMED_OUT), "{html}");
    assert!(!store().holds_keys());
}

/// The check lapsing mid-change drops it, and says so when the panel is
/// back after the check; the keys read are kept
#[tokio::test]
async fn a_lapsed_check_mid_change_is_said_after_the_check() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) = Harness::new(&portal, page(vec![in_effect(1)])).await;
    h.begin(DmKeyAction::SetUp).await;
    assert!(store().holds_keys());
    let signed_in = portal.0.borrow().session.clone();
    portal.0.borrow_mut().session =
        Some(Err(crate::ui::test_portal::check_needed()));
    let handle = h.handle();
    h.dom.in_scope(ScopeId::ROOT, || handle.refresh());
    let html = h.settle().await;
    assert!(!store().holds_keys());
    assert!(html.contains(CHECK_LINE), "{html}");
    assert!(
        !html.contains("only what anyone can see"),
        "the site's line isn't true here: {html}"
    );
    portal.0.borrow_mut().session = signed_in;
    h.dom.in_scope(ScopeId::ROOT, || handle.refresh());
    let html = h.settle().await;
    assert!(html.contains(CHECK_LAPSED), "{html}");
    assert!(!html.contains(ACCOUNT_CHANGED), "{html}");
}

/// Unreachable: this page's line, with "Try again"
#[tokio::test]
async fn unreachable_says_what_it_means_here() {
    let failed = FakePortal::default();
    let (_h, html) = Harness::new(&failed, page(vec![in_effect(1)])).await;
    assert!(
        html.contains("so your private-message key can't be shown."),
        "{html}"
    );
    assert!(html.contains("Try again"), "{html}");
    assert!(!html.contains("draft"), "{html}");
}

/// The recipients changed while the tap step was open: nothing is sent
#[tokio::test]
async fn recipients_that_changed_during_the_tap_are_refused() {
    let (mut h, portal) =
        two_holders(vec![in_effect(1), in_effect(2), in_effect(3)]).await;
    h.begin(DmKeyAction::Rotate).await;
    // A copy for passkey 3 appears in the listing meanwhile
    let mut keys = the_keys(&portal);
    let mut third = keys.copies[0].clone();
    third.id = OperatorDmCopyKeyId::new();
    third.opener = crate::operator::DmCopyOpener::Passkey {
        passkey: passkey_id(3),
        nickname: "Key 3".to_owned(),
        credential: credential(3),
        prf_salt: [5; 32].into(),
    };
    third.x25519_public = PublicKeyHex::from(
        *crate::envelope::generate_encryption_keypair().1.as_bytes(),
    );
    keys.copies.push(third);
    portal.0.borrow_mut().dm_keys = Some(keys);
    h.dom.in_scope(ScopeId::ROOT, || store().read(h.handle()));
    h.settle().await;
    let writes = portal.0.borrow().dm_writes.len();
    let html = h.press(&portal, tap(1)).await;
    assert!(html.contains(ROTATE_CHANGED), "{html}");
    assert_eq!(portal.0.borrow().dm_writes.len(), writes, "nothing sent");
    assert!(!store().holds_keys());
}

/// An answer that doesn't hold what the page sent is never a success
#[tokio::test]
async fn an_answer_without_what_was_sent_is_said() {
    let (mut h, portal) = two_holders(vec![in_effect(1), in_effect(2)]).await;
    let unchanged = the_keys(&portal);
    portal
        .0
        .borrow_mut()
        .dm_write_answers
        .push_back(Ok(unchanged));
    h.begin(DmKeyAction::Rotate).await;
    let html = h.press(&portal, tap(1)).await;
    assert!(html.contains(STORED_OTHER), "{html}");
    assert!(!html.contains("The key was replaced"), "{html}");
}

/// The server's tap timeout is taken, up to ten minutes
#[test]
fn the_tap_timeout_is_clamped() {
    assert_eq!(
        tap_timeout(&serde_json::json!({"timeout": 60000})),
        Duration::from_secs(60)
    );
    assert_eq!(
        tap_timeout(&serde_json::json!({"timeout": 99_999_999})),
        TAP_LIMIT
    );
    assert_eq!(TAP_LIMIT, Duration::from_secs(600));
}

/// The last copy's Remove is drawn disabled, its reason beside it (which
/// describes it) and on its wrapper; with a second copy both are enabled
#[tokio::test]
async fn the_last_copys_remove_is_disabled_and_says_why() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    let html = set_up(&mut h, &portal).await;
    let reason_id = last_copy_id(passkey_id(1));
    let disabled = format!(
        "<span class=\"ui-dm-key-remove\" title=\"{LAST_COPY}\"><button \
         class=\"op-btn-small op-btn-danger\" type=\"button\" disabled=true \
         aria-describedby=\"{reason_id}\">{REMOVE}</button></span>"
    );
    assert!(html.contains(&disabled), "{html}");
    let reason = format!(
        "<span id=\"{reason_id}\" class=\"op-meta\">{LAST_COPY}</span>"
    );
    assert!(html.contains(&reason), "{html}");
    let html = give(&mut h, &portal, 2, 1).await;
    assert!(!html.contains(LAST_COPY), "{html}");
    assert!(!html.contains("disabled"), "{html}");
    let enabled = format!(
        "<button class=\"op-btn-small op-btn-danger\" type=\"button\">{REMOVE}</button>"
    );
    assert_eq!(html.matches(&enabled).count(), 2, "{html}");
}

/// The only copy a passkey in effect holds, the other listed copy a
/// revoked or suspended passkey's: its Remove is disabled with its own
/// reason
#[tokio::test]
async fn the_last_copy_in_effect_is_not_removable_either() {
    let since = chrono::Utc.timestamp_opt(1_761_782_400, 0).unwrap();
    for standing in [
        PasskeyStanding::Revoked { at: since },
        PasskeyStanding::Suspended { since },
    ] {
        let (mut h, _) =
            two_holders(vec![in_effect(1), passkey(2, standing, false)]).await;
        let html = h.settle().await;
        let reason_id = last_copy_id(passkey_id(1));
        let disabled = format!(
            "<span class=\"ui-dm-key-remove\" title=\"{LAST_IN_EFFECT}\"><button \
             class=\"op-btn-small op-btn-danger\" type=\"button\" \
             disabled=true aria-describedby=\"{reason_id}\">{REMOVE}</button></span> \
             <span id=\"{reason_id}\" class=\"op-meta\">{LAST_IN_EFFECT}</span>"
        );
        assert!(html.contains(&disabled), "{html}");
        assert!(!html.contains(LAST_COPY), "{html}");
    }
}

/// The Security page's classes: its warning for standing warnings, which
/// are not re-announced (`status`, not `alert`); its primary button for a
/// step's main action, its small one for the rest, its danger class for
/// Remove and Reset; the passkey check in place in the same style
#[tokio::test]
async fn the_panel_draws_the_security_pages_classes() {
    let portal = portal_with(no_dm_keys());
    let (mut h, html) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    assert!(
        html.contains(&format!(
            "<button class=\"op-btn\" type=\"button\">{SET_UP}</button>"
        )),
        "{html}"
    );
    let html = h.begin(DmKeyAction::SetUp).await;
    assert!(
        html.contains(
            "<button class=\"op-btn\" type=\"button\">Tap a passkey to make \
             the key</button> <button class=\"op-btn-small\" \
             type=\"button\">Cancel</button>"
        ),
        "{html}"
    );
    let html = h.press(&portal, tap(1)).await;
    assert!(
        html.contains(
            "<div class=\"ui-attention\"><p role=\"status\">Only yubikey \
             opens your private messages."
        ),
        "{html}"
    );
    assert!(
        html.contains(
            "<button class=\"op-btn-small\" type=\"button\">Enable for \
             encrypted messages</button>"
        ),
        "{html}"
    );
    assert!(
        html.contains(
            "<p class=\"op-notice\" role=\"status\">Private messages are set up: yubikey \
             opens them.</p>"
        ),
        "{html}"
    );
    assert!(
        html.contains(&format!("<p class=\"op-meta\">{HOLDS_NOTHING}</p>")),
        "{html}"
    );
    assert!(!html.contains("ui-notice"), "{html}");
    assert!(!html.contains("ui-muted"), "{html}");
    assert!(!html.contains("role=\"alert\""), "{html}");
    let failed = FakePortal::default();
    let (_h, html) = Harness::new(&failed, page(vec![in_effect(1)])).await;
    assert!(
        html.contains("<p class=\"op-error\">Agora couldn't be reached"),
        "{html}"
    );
    assert!(
        html.contains(
            "<button class=\"op-btn-small\" type=\"button\">Try again</button>"
        ),
        "{html}"
    );
    let check = FakePortal::check_needed();
    let (_h, html) = Harness::new(&check, page(vec![in_effect(1)])).await;
    assert!(
        html.contains(&format!(
            "<button class=\"op-btn\" type=\"button\">{}</button>",
            crate::ui::session::check::CONFIRM
        )),
        "{html}"
    );
}

/// After a failed re-read every row keeps the status last read, offers no
/// action, and says why, linked to the key block's "Try again"; a change
/// asked from a row's own runtime then starts nothing and says so truly.
/// A good read brings the actions back
#[tokio::test]
async fn a_failed_reread_leaves_no_row_action_and_says_why() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) = Harness::new(
        &portal,
        page(vec![in_effect(1), in_effect(2), in_effect(3)]),
    )
    .await;
    set_up(&mut h, &portal).await;
    give(&mut h, &portal, 2, 1).await;
    assert!(h.row(2).contains(ENABLE), "{}", h.row(2));
    assert!(h.row(1).contains(REMOVE), "{}", h.row(1));
    portal
        .0
        .borrow_mut()
        .dm_read_answers
        .push_back(Err(ApiError::Network("offline".into())));
    h.in_row(2, |store, handle| store.read(handle));
    let html = h.settle().await;
    assert!(html.contains("Try again"), "{html}");
    for n in 0..3 {
        let row = h.row(n);
        assert!(!row.contains("<button"), "{row}");
        assert!(row.contains(ROW_UNREAD), "{row}");
        assert!(row.contains(&format!("href=\"#{ROOT_ID}\"")), "{row}");
    }
    assert!(h.row(1).contains(OPENS), "{}", h.row(1));
    let starts = portal.0.borrow().dm_starts.len();
    h.in_row(2, |store, handle| {
        store.begin(handle, DmKeyAction::Give(passkey_id(3)))
    });
    let html = h.settle().await;
    assert!(html.contains(KEYS_UNREAD_BEGIN), "{html}");
    assert!(!html.contains("haven't been read yet"), "{html}");
    assert_eq!(portal.0.borrow().dm_starts.len(), starts, "nothing started");
    assert!(!store().holds_keys());
    h.in_row(0, |store, handle| store.read(handle));
    h.settle().await;
    assert!(h.row(2).contains(ENABLE), "{}", h.row(2));
    assert!(!h.row(2).contains(ROW_UNREAD), "{}", h.row(2));
}

/// The ANSWER_LIMIT timers made so far
fn answer_limits(portal: &FakePortal) -> usize {
    portal
        .0
        .borrow()
        .waits
        .iter()
        .filter(|(d, _)| *d == ANSWER_LIMIT)
        .count()
}

/// A change started from a row's own runtime (its ENABLE), its taps in
/// that row: the others wait, and every row's buttons return after it completes, and after an
/// ask that times out
#[tokio::test]
async fn a_change_started_from_a_row_runs_and_every_row_returns() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) = Harness::new(
        &portal,
        page(vec![in_effect(1), in_effect(2), in_effect(3)]),
    )
    .await;
    set_up(&mut h, &portal).await;
    let idle = |h: &Harness| {
        for n in 0..3 {
            let row = h.row(n);
            assert!(row.contains("<button"), "{row}");
            assert!(!row.contains("disabled=true"), "{row}");
            assert!(!row.contains("Waiting:"), "{row}");
        }
    };
    // Completed
    h.in_row(1, |store, handle| {
        store.begin(handle, DmKeyAction::Give(passkey_id(2)))
    });
    let html = h.settle().await;
    assert!(html.contains("Tap iphone"), "{html}");
    assert!(h.row(1).contains("Tap iphone"), "{}", h.row(1));
    let beside = other_change_beside("iphone");
    assert!(h.row(2).contains(&beside), "{}", h.row(2));
    assert!(h.row(2).contains("disabled=true"), "{}", h.row(2));
    h.press(&portal, tap(2)).await;
    let html = h.press(&portal, tap(1)).await;
    assert!(
        html.contains("iphone now opens your private messages."),
        "{html}"
    );
    idle(&h);
    // Timed out: pressed on laptop's row, Agora never answers the ask
    let before = answer_limits(&portal);
    let gate = portal.hold();
    h.in_row(2, |store, handle| {
        store.begin(handle, DmKeyAction::Give(passkey_id(3)))
    });
    let html = h.settle().await;
    assert!(html.contains("Asking Agora for the passkey tap…"), "{html}");
    assert!(h.row(2).contains(ASKING_TAP), "{}", h.row(2));
    let beside = other_change_beside("laptop");
    assert!(h.row(0).contains(&beside), "{}", h.row(0));
    assert!(h.row(1).contains(&beside), "{}", h.row(1));
    portal.fire(answer_limit(&portal, before));
    let html = h.settle().await;
    assert!(html.contains(ASK_TIMED_OUT), "{html}");
    assert!(!store().holds_keys());
    drop(gate);
    h.settle().await;
    portal.0.borrow_mut().gate = None;
    idle(&h);
}

/// Agora's own answer that it did nothing
fn conflict() -> ApiError {
    ApiError::Status {
        status: 409,
        message: "It changed. Nothing was changed.".into(),
        code: None,
    }
}

fn copy_of(keys: &PortalDmKeys, n: u8) -> OperatorDmCopyKeyId {
    Listed(keys).copy_of(passkey_id(n)).expect("a copy").id
}

/// The way out names the passkeys that can, and asks whether they are gone before it
/// offers to do without them
#[test]
fn the_other_way_is_a_passkey_first() {
    let (instead, before) = other_way(&["Tablet"]);
    assert_eq!(instead.as_deref(), Some("Use “Tablet”"));
    assert_eq!(
        before,
        "Don't have “Tablet” any more? Then replace the key anyway."
    );
    let (instead, before) = other_way(&["Tablet", "Phone"]);
    assert_eq!(instead.as_deref(), Some("Use another passkey"));
    assert!(
        before.contains("“Tablet” and “Phone” any more?"),
        "{before}"
    );
    let (instead, before) = other_way(&[]);
    assert_eq!(instead, None);
    assert!(before.starts_with("No other passkey of yours"), "{before}");
}

/// The names a press shows are of those it would send the key to: one gone from the
/// list since, or listed with another public key, isn't named as the one it was
#[tokio::test]
async fn recipients_are_named_only_as_shown() {
    let portal = FakePortal::signed_in(true);
    portal.0.borrow_mut().dm_passkeys =
        (1..=3).map(|n| (credential(n), passkey_id(n))).collect();
    let passkeys = vec![in_effect(1), in_effect(2)];
    let (mut h, _) = Harness::new(&portal, page(passkeys.clone())).await;
    set_up(&mut h, &portal).await;
    give(&mut h, &portal, 2, 1).await;
    let listing = the_keys(&portal);
    let shown = listing.recipients();
    let names = |listing: &PortalDmKeys, shown: &[_]| {
        let mut names = recipient_names(&passkeys, listing, shown);
        names.sort();
        names
    };
    let both = names(&listing, &shown);
    assert!(
        both[0].starts_with("iphone, added ")
            && both[1].starts_with("yubikey, added "),
        "{both:?}"
    );
    assert_eq!(names(&listing, &shown[..1]).len(), 1, "only those shown");
    let unknown = "A passkey not listed here";
    let place = |listing: &PortalDmKeys, n| {
        let id = copy_of(listing, n);
        listing.copies.iter().position(|c| c.id == id).unwrap()
    };
    let mut gone = listing.clone();
    gone.copies.remove(place(&listing, 1));
    let mut other = listing.clone();
    other.copies[place(&listing, 1)].x25519_public = [9; 32].into();
    for changed in [gone, other] {
        let now = names(&changed, &shown);
        assert_eq!(now, [unknown, &both[0]]);
    }
}

/// Passkeys 1 to 3 all hold a copy, and 2's row's "Manage" is open
async fn three_holders(portal: &FakePortal) -> Harness {
    let passkeys = vec![in_effect(1), in_effect(2), in_effect(3)];
    let (mut h, _) = Harness::new(portal, page(passkeys)).await;
    set_up(&mut h, portal).await;
    give(&mut h, portal, 2, 1).await;
    give(&mut h, portal, 3, 1).await;
    h.open_iphone().await;
    h
}

/// One press and one prompt disable a passkey and replace the key: both that
/// remain open the new one, the one that left has no copy of it, the key is
/// never due, and the row and the history say so
#[tokio::test]
async fn disabling_replaces_the_key_for_everyone_else() {
    let portal = portal_with(no_dm_keys());
    let mut h = three_holders(&portal).await;
    let before = the_keys(&portal);
    let (old, gone) = (before.keys[0].id, copy_of(&before, 2));
    let (starts, prompts, writes) = counts(&portal);
    let row = h.row(1);
    assert!(
        row.contains(
            "New messages get a new key, which yubikey and laptop open."
        ),
        "{row}"
    );
    assert!(!row.contains("Agora's servers can read"), "{row}");
    h.press_iphone(&portal, Ok(tap(2))).await;
    let after = counts(&portal);
    assert_eq!((after.1, after.2), (prompts + 1, writes + 1), "one of each");
    assert_eq!(after.0, starts, "and nothing more is asked");

    let sent = portal.0.borrow().dm_writes.last().unwrap().clone();
    assert!(sent.path().ends_with("/dm-key/copies/disable"));
    let DmKeyWrite::Disable(sent) = sent else {
        panic!("{sent:?}");
    };
    assert_eq!(sent.check(), Ok(()));
    let keys = the_keys(&portal);
    let live = Listed(&keys).live().unwrap();
    assert_ne!(live.id, old);
    assert_eq!(live.rotation_due_at, None);
    assert_eq!(live.made_by, Some(passkey_id(2)));
    assert_eq!(sent.wraps.len(), 2);
    for n in [1, 3] {
        let wrap = Listed(&keys).wrap(live.id, copy_of(&keys, n)).unwrap();
        assert!(opens_for(n, wrap, &live.public), "passkey {n} opens it");
        assert!(
            !opens_for(2, wrap, &live.public),
            "the one that left doesn't"
        );
    }
    assert!(sent.wraps.iter().all(|w| w.copy != gone));
    let row = h.row(1);
    assert!(
        row.contains(
            "iphone no longer opens your private messages. New ones use a \
             new key, which yubikey and laptop open."
        ),
        "{row}"
    );
    let html = h.settle().await;
    assert!(
        html.contains("“iphone” disabled for messages, and the key replaced"),
        "{html}"
    );
    assert!(!html.contains(DUE), "{html}");
    assert!(
        matches!(
            keys.wants_renewal(),
            Some(crate::operator::RenewalWanted::MakerGone(p)) if p == passkey_id(2)
        ),
        "the next unlock replaces it again"
    );
}

/// Where the key can't be replaced by the same tap, the button is the plain one,
/// says what it costs, and its press does only that
#[tokio::test]
async fn the_plain_disable_is_its_own_button_with_its_warning() {
    // Laptop came back and lacks the live key: an unlock says who gains
    let gains = |keys: &mut PortalDmKeys| {
        let (live, laptop) = (keys.keys[0].id, copy_of(keys, 3));
        keys.wraps.retain(|w| !(w.copy == laptop && w.key == live));
    };
    // A copy the page can't account for
    let unshown = |keys: &mut PortalDmKeys| {
        if let DmCopyOpener::Passkey { passkey, .. } =
            &mut keys.copies[2].opener
        {
            *passkey = passkey_id(9);
        }
    };
    let cases: [&dyn Fn(&mut PortalDmKeys); 2] = [&gains, &unshown];
    for change in cases {
        let portal = portal_with(no_dm_keys());
        let mut h = three_holders(&portal).await;
        let mut keys = the_keys(&portal);
        change(&mut keys);
        portal.0.borrow_mut().dm_keys = Some(keys.clone());
        h.dom.in_scope(ScopeId::ROOT, || store().read(h.handle()));
        h.settle().await;
        let copy = copy_of(&keys, 2);
        assert_eq!(h.iphone_action(), DmKeyAction::Remove(copy));
        let row = h.row(1);
        assert!(row.contains("If you disable it, new messages"), "{row}");
        assert!(!row.contains("a new key"), "{row}");
        h.open_iphone().await;
        assert_eq!(
            portal.0.borrow().dm_starts.last(),
            Some(&PortalDmKeyStart::RemoveCopy { copy })
        );
        h.press_iphone(&portal, Ok(tap(2))).await;
        assert!(matches!(
            portal.0.borrow().dm_writes.last(),
            Some(DmKeyWrite::Remove(_))
        ));
        let row = h.row(1);
        assert!(
            row.contains(
                "iphone is disabled for encrypted messages. Until you next \
                 unlock your inbox, new messages to you aren't"
            ),
            "{row}"
        );
    }
}

/// The rest of what decides which of the two a button is
#[tokio::test]
async fn what_makes_a_disable_plain() {
    let portal = portal_with(no_dm_keys());
    let _h = three_holders(&portal).await;
    let keys = the_keys(&portal);
    let shown = vec![in_effect(1), in_effect(2), in_effect(3)];
    let (live, phone) = (keys.keys[0].id, copy_of(&keys, 2));
    let is = |keys: &PortalDmKeys, tries: u32| {
        let tried = Tried {
            copy: phone,
            refused: tries,
            prompts: 0,
        };
        disables(keys, &shown, tried.gives_up(), phone)
            == DmKeyAction::Disable(phone)
    };
    assert!(is(&keys, 0) && is(&keys, 1));
    assert!(!is(&keys, TRIES_BEFORE_PLAIN));
    // It has no copy of the live key: nothing would become due
    let mut lacks = keys.clone();
    lacks.wraps.retain(|w| !(w.copy == phone && w.key == live));
    assert!(!is(&lacks, 0));
    assert_eq!(lacks.disabling_costs(phone), None);
    // Already due: replaced too, which ends the exposure sooner
    let at = crate::fixtures::at();
    let because = |n| crate::operator::DmKeyDue {
        passkey: passkey_id(n),
        reason: crate::enums::DmKeyDueReason::Suspended,
        at,
    };
    let mut due = keys.clone();
    due.keys[0].rotation_due_at = Some(at);
    assert!(is(&due, 0));
    // Its own coming back lets nobody else in; another's does
    due.due = vec![because(2)];
    assert!(is(&due, 0));
    due.due = vec![because(2), because(3)];
    assert!(!is(&due, 0));
    // Nobody would remain
    let mut alone = keys;
    alone.copies.retain(|c| c.id == phone);
    assert!(!is(&alone, 0));
}

/// Agora refuses it: nothing is written, the row says the passkey still opens the
/// messages and is ready again. After the second refusal the button is the plain
/// one, with its warning, and nothing became plain by itself
#[tokio::test]
async fn a_second_refusal_offers_the_plain_disable() {
    let portal = portal_with(no_dm_keys());
    let mut h = iphone_opened(&portal, true).await;
    let copy = copy_of(&the_keys(&portal), 2);
    for n in 1..=TRIES_BEFORE_PLAIN {
        assert_eq!(h.iphone_action(), DmKeyAction::Disable(copy));
        let reads = portal.0.borrow().dm_reads;
        portal
            .0
            .borrow_mut()
            .dm_write_answers
            .push_back(Err(conflict()));
        h.press_iphone(&portal, Ok(tap(2))).await;
        assert_eq!(portal.0.borrow().dm_reads, reads + 1, "read again");
        let row = h.row(1);
        assert!(
            row.contains(
                "iphone still opens your private messages. It changed. \
                 Nothing was changed."
            ),
            "{row}"
        );
        assert_eq!(row.contains("You can try again."), n == 1, "{row}");
        assert_eq!(row.contains("If you disable it, new"), n == 2, "{row}");
    }
    assert!(h.row(1).contains("disable it without a new key"));
    assert_eq!(h.iphone_action(), DmKeyAction::Remove(copy));
    assert_eq!(
        portal.0.borrow().dm_starts.last(),
        Some(&PortalDmKeyStart::RemoveCopy { copy }),
        "asked for as what the button now says"
    );
    assert!(
        portal
            .0
            .borrow()
            .dm_writes
            .iter()
            .all(|w| !matches!(w, DmKeyWrite::Remove(_)))
    );
    h.press_iphone(&portal, Ok(tap(2))).await;
    assert!(matches!(
        portal.0.borrow().dm_writes.last(),
        Some(DmKeyWrite::Remove(_))
    ));
}

/// The tap's start refused, and a failure that isn't a refusal: only the first
/// counts towards the plain one
#[tokio::test]
async fn only_agoras_refusals_count() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    give(&mut h, &portal, 2, 1).await;
    let begin = async |h: &mut Harness, answer| {
        portal
            .0
            .borrow_mut()
            .dm_start_answers
            .push_back(Err(answer));
        let action = h.iphone_action();
        h.in_row(1, |store, handle| store.begin(handle, action));
        h.settle().await;
    };
    for _ in 0..3 {
        begin(&mut h, ApiError::Network("offline".into())).await;
        assert!(!h.row(1).contains("still opens"), "{}", h.row(1));
    }
    assert!(matches!(h.iphone_action(), DmKeyAction::Disable(_)));
    // Told to wait, twice: nothing about this change
    for _ in 0..2 {
        let wait = ApiError::Status {
            status: 429,
            message: "Too many requests.".into(),
            code: None,
        };
        begin(&mut h, wait).await;
        assert!(h.row(1).contains("Too many requests."), "{}", h.row(1));
        assert!(!h.row(1).contains("still opens"), "{}", h.row(1));
    }
    assert!(matches!(h.iphone_action(), DmKeyAction::Disable(_)));
    begin(&mut h, conflict()).await;
    assert!(h.row(1).contains("iphone still opens"), "{}", h.row(1));
    assert!(matches!(h.iphone_action(), DmKeyAction::Disable(_)));
}

/// Refused, the keys are read before anything is said: another tab may have
/// disabled it, and a read that fails says nothing of who opens what
#[tokio::test]
async fn a_refusal_says_what_the_keys_say_now() {
    for gone in [true, false] {
        let portal = portal_with(no_dm_keys());
        let mut h = iphone_opened(&portal, true).await;
        let mut keys = the_keys(&portal);
        let copy = copy_of(&keys, 2);
        {
            let mut fake = portal.0.borrow_mut();
            fake.dm_write_answers.push_back(Err(conflict()));
            if gone {
                keys.copies.retain(|c| c.id != copy);
                keys.wraps.retain(|w| w.copy != copy);
                fake.dm_keys = Some(keys);
            } else {
                fake.dm_read_answers
                    .push_back(Err(ApiError::Network("offline".into())));
            }
        }
        h.press_iphone(&portal, Ok(tap(2))).await;
        let row = h.row(1);
        assert!(!row.contains("still opens"), "{row}");
        if gone {
            assert!(
                row.contains(
                    "iphone no longer opens your private messages: that was \
                     changed elsewhere."
                ),
                "{row}"
            );
            assert!(row.contains(ENABLE), "{row}");
        } else {
            assert!(row.contains(DISABLE_NOT_MADE), "{row}");
            assert!(!row.contains("It changed."), "{row}");
        }
        assert_eq!(*store().tried.peek(), None, "no refusal of a copy here");
    }
}

/// Two prompts in a row without an answer, a person's cancels among them, turn the
/// button into the plain one with its warning, and do nothing else. An answered
/// one in between starts the count again
#[tokio::test]
async fn prompts_that_fail_offer_the_plain_disable() {
    let portal = portal_with(no_dm_keys());
    let mut h = iphone_opened(&portal, true).await;
    let before = the_keys(&portal);
    let copy = copy_of(&before, 2);
    let writes = counts(&portal).2;
    h.press_iphone(&portal, Err(TapFailed::Cancelled)).await;
    assert_eq!(h.iphone_action(), DmKeyAction::Disable(copy));
    assert!(!h.row(1).contains("without a new key"), "{}", h.row(1));
    // Answered, and refused by Agora: that is counted apart
    portal
        .0
        .borrow_mut()
        .dm_write_answers
        .push_back(Err(conflict()));
    h.press_iphone(&portal, Ok(tap(2))).await;
    h.press_iphone(&portal, Err(TapFailed::Cancelled)).await;
    assert_eq!(h.iphone_action(), DmKeyAction::Disable(copy));
    h.press_iphone(&portal, Err(TapFailed::Cancelled)).await;
    assert_eq!(h.iphone_action(), DmKeyAction::Remove(copy));
    let row = h.row(1);
    assert!(row.contains("Nothing was changed"), "{row}");
    assert!(row.contains("disable it without a new key"), "{row}");
    assert!(row.contains("If you disable it, new messages"), "{row}");
    assert_eq!(counts(&portal).2, writes + 1, "only the refused one");
    assert_eq!(the_keys(&portal), before, "nothing was done");
    // Its tap is ready
    let asked = portal.0.borrow().dm_taps.last().unwrap().clone();
    assert!(matches!(asked, PortalDmKeyTap::RemoveCopy { .. }));
    h.press_iphone(&portal, Ok(tap_without_prf(2))).await;
    assert!(matches!(
        portal.0.borrow().dm_writes.last(),
        Some(DmKeyWrite::Remove(_))
    ));
}

/// A tap asked for ahead that arrives once the page's check has lapsed isn't kept,
/// nor the new key with it
#[tokio::test]
async fn a_tap_that_comes_too_late_is_not_kept() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    give(&mut h, &portal, 2, 1).await;
    let gate = portal.hold();
    h.open_iphone().await;
    portal.0.borrow_mut().session =
        Some(Err(crate::ui::test_portal::check_needed()));
    let handle = h.handle();
    h.dom.in_scope(ScopeId::ROOT, || handle.refresh());
    h.settle().await;
    drop(gate);
    portal.0.borrow_mut().gate = None;
    h.settle().await;
    let held = h
        .dom
        .in_scope(ScopeId::ROOT, || store().ready.peek().is_some());
    assert!(!held);
}

/// The keys changed after the tap was asked for: a press doesn't use it, and one
/// whose prompt was open sends nothing
#[tokio::test]
async fn a_disable_for_other_keys_sends_nothing() {
    // Before the press: asked for again, for who is listed now
    let portal = portal_with(no_dm_keys());
    let mut h = three_holders(&portal).await;
    let mut keys = the_keys(&portal);
    let laptop = copy_of(&keys, 3);
    keys.copies.retain(|c| c.id != laptop);
    keys.wraps.retain(|w| w.copy != laptop);
    portal.0.borrow_mut().dm_keys = Some(keys.clone());
    h.dom.in_scope(ScopeId::ROOT, || store().read(h.handle()));
    h.settle().await;
    let (starts, prompts, writes) = counts(&portal);
    let action = h.iphone_action();
    h.in_row(1, |store, handle| store.begin(handle, action));
    h.settle().await;
    assert_eq!(counts(&portal), (starts + 1, prompts, writes));
    // And changed again before the second press: no prompt either
    let yubikey = copy_of(&keys, 1);
    let mut other = keys.clone();
    other.copies.iter_mut().for_each(|c| {
        if c.id == yubikey {
            c.x25519_public = PublicKeyHex::from([9; 32]);
        }
    });
    portal.0.borrow_mut().dm_keys = Some(other);
    h.dom.in_scope(ScopeId::ROOT, || store().read(h.handle()));
    h.settle().await;
    h.press(&portal, tap(2)).await;
    portal.0.borrow_mut().passkey_answers.clear();
    assert_eq!(counts(&portal).1, prompts);
    assert!(h.row(1).contains(DISABLE_CHANGED), "{}", h.row(1));

    // While the prompt is open
    let portal = portal_with(no_dm_keys());
    let mut h = three_holders(&portal).await;
    let writes = counts(&portal).2;
    let mut keys = the_keys(&portal);
    keys.copies
        .retain(|c| c.id != copy_of(&the_keys(&portal), 3));
    let action = h.iphone_action();
    h.in_row(1, |store, handle| {
        portal.0.borrow_mut().passkey_answers.push_back(Ok(tap(2)));
        store.begin(handle, action);
        // Its answer is read after this
        store.answered(keys);
    });
    h.settle().await;
    assert_eq!(counts(&portal).2, writes, "nothing was sent");
    let row = h.row(1);
    assert!(row.contains("iphone still opens"), "{row}");
    assert!(row.contains(DISABLE_CHANGED), "{row}");
}

/// A press whose button has changed its meaning since it was drawn does nothing,
/// in either direction
#[tokio::test]
async fn neither_disable_becomes_the_other() {
    let portal = portal_with(no_dm_keys());
    let mut h = iphone_opened(&portal, true).await;
    let copy = copy_of(&the_keys(&portal), 2);
    let before = counts(&portal);
    h.in_row(1, |store, handle| {
        store.begin(handle, DmKeyAction::Remove(copy));
    });
    h.settle().await;
    assert!(h.row(1).contains(DISABLE_IS_OTHER), "{}", h.row(1));
    h.in_row(1, |store, handle| {
        store.count(copy, |t| t.refused = TRIES_BEFORE_PLAIN);
        store.begin(handle, DmKeyAction::Disable(copy));
    });
    h.settle().await;
    assert!(h.row(1).contains(DISABLE_IS_OTHER), "{}", h.row(1));
    assert_eq!(counts(&portal), before);
}

/// The new key made for a press that never came is dropped once its tap is too
/// old, and when the page's check lapses
#[tokio::test]
async fn an_unused_new_key_is_dropped() {
    let portal = portal_with(no_dm_keys());
    let mut h = iphone_opened(&portal, true).await;
    let held = |h: &Harness| {
        h.dom
            .in_scope(ScopeId::ROOT, || store().ready.peek().is_some())
    };
    assert!(held(&h));
    let timer = portal
        .0
        .borrow()
        .waits
        .iter()
        .rposition(|(d, _)| *d == READY_FOR)
        .expect("its timer");
    portal.fire(timer);
    h.settle().await;
    assert!(!held(&h));
    h.open_iphone().await;
    assert!(held(&h));
    h.dom.in_scope(ScopeId::ROOT, || store().drop_held());
    assert!(!held(&h));
}

/// A passkey whose copy of the key in use doesn't open can't have it vouch for a
/// new one: nothing is sent, and the replacement without that is offered, saying
/// first what it means for friends. Never by itself
#[tokio::test]
async fn a_key_that_cannot_vouch_is_replaced_only_when_asked() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    let html = give(&mut h, &portal, 2, 1).await;
    assert!(!html.contains(UNLINKED_SAYS), "{html}");
    // Passkey 2's copy of the key in use is of another
    {
        let mut fake = portal.0.borrow_mut();
        let keys = fake.dm_keys.as_mut().unwrap();
        let copy = Listed(keys).copy_of(passkey_id(2)).unwrap().clone();
        let (other, _) = keys::new_generation();
        let key = keys.keys[0].id;
        let bad =
            keys::unchecked_wrap(&other, key, copy.id, &copy.x25519_public)
                .unwrap();
        let wrap = keys.wraps.iter_mut().find(|w| w.copy == copy.id).unwrap();
        *wrap = bad;
    }
    let handle = h.handle();
    h.dom.in_scope(ScopeId::ROOT, || store().read(handle));
    h.settle().await;
    let writes = portal.0.borrow().dm_writes.len();
    h.begin(DmKeyAction::Rotate).await;
    let html = h.press(&portal, tap(2)).await;
    assert!(
        html.contains("“iphone” can't open your current key, so it can't"),
        "{html}"
    );
    assert_eq!(portal.0.borrow().dm_writes.len(), writes, "nothing sent");
    // In this order: the other passkey that has it (by the name the fake lists every
    // copy with), and only for whom that one is gone, what the rest means and its button
    let places = [
        "“iphone” can't open your current key",
        "Use “Key”",
        "Don't have “Key” any more?",
        UNLINKED_SAYS,
        super::super::dm_read::FRIENDS_PATH,
        REPLACE_UNLINKED,
    ]
    .map(|said| html.find(said).unwrap_or_else(|| panic!("{said}: {html}")));
    assert!(places.is_sorted(), "{places:?} {html}");
    // That offer goes with the key
    let retired = the_keys(&portal).keys[0].id;
    h.begin(DmKeyAction::ReplaceUnlinked).await;
    assert!(matches!(
        portal.0.borrow().dm_starts.last(),
        Some(PortalDmKeyStart::ReplaceUnlinked {
            retired: r,
            recipients_sha256: to,
            ..
        }) if *r == retired
            && *to.as_bytes()
                == dm_recipients_sha256(the_keys(&portal).recipients())
    ));
    let html = h.press(&portal, tap(2)).await;
    assert!(
        html.contains("Friends may be asked to check that it's yours."),
        "{html}"
    );
    assert!(!html.contains(REPLACE_UNLINKED), "{html}");
    assert!(html.contains("without opening the last one"), "{html}");
    let keys = the_keys(&portal);
    assert_eq!(keys.keys[0].link, None);
    let writes = portal.0.borrow().dm_writes.clone();
    let Some(DmKeyWrite::ReplaceUnlinked(sent)) = writes.last() else {
        panic!("one without a link: {writes:?}");
    };
    no_prf_sent(&sent.assertion);
    assert!(!store().holds_keys());
}

/// A disable whose passkey gives nothing to open the key in use with, or whose
/// copy of it doesn't open, changes nothing and becomes the plain one, which its
/// button says before the next press
#[tokio::test]
async fn a_disable_that_cannot_vouch_becomes_the_plain_one() {
    for prf_less in [true, false] {
        let portal = portal_with(no_dm_keys());
        let (mut h, _) =
            Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
        set_up(&mut h, &portal).await;
        give(&mut h, &portal, 2, 1).await;
        h.open_iphone().await;
        let copy = Listed(&the_keys(&portal))
            .copy_of(passkey_id(2))
            .unwrap()
            .id;
        assert_eq!(h.iphone_action(), DmKeyAction::Disable(copy));
        let writes = portal.0.borrow().dm_writes.len();
        let answer = match prf_less {
            true => tap_without_prf(2),
            // Another secret than the one its copy was made with
            false => ceremony::answer(&credential(2), Some(prf(3)), true),
        };
        h.press_iphone(&portal, Ok(answer)).await;
        assert_eq!(portal.0.borrow().dm_writes.len(), writes);
        let row = h.row(1);
        assert!(row.contains(DISABLE_CANNOT_VOUCH), "{row}");
        assert!(row.contains("disable it without a new key"), "{row}");
        assert!(row.contains("If you disable it, new messages"), "{row}");
        assert_eq!(h.iphone_action(), DmKeyAction::Remove(copy));
        assert!(!store().holds_keys());
    }
}

/// Agora's answer holds the new key without the link that was sent, or with
/// another: not what was sent, for each replacement that has one
#[tokio::test]
async fn a_link_that_was_not_stored_is_noticed() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    give(&mut h, &portal, 2, 1).await;
    h.begin(DmKeyAction::Rotate).await;
    h.press(&portal, tap(1)).await;
    let rotated = the_keys(&portal);
    let copy = copy_of(&rotated, 2);
    h.begin(DmKeyAction::Disable(copy)).await;
    h.press(&portal, tap(2)).await;
    let disabled = the_keys(&portal);
    let writes = portal.0.borrow().dm_writes.clone();
    let [.., rotate, disable] = writes.as_slice() else {
        panic!("two replacements: {writes:?}");
    };
    let DmKeyWrite::Rotate(r) = rotate else {
        panic!("a rotation");
    };
    let auto = DmKeyWrite::AutoRotate(r.clone());
    let another = disabled.keys[0].link;
    for (write, keys, other) in [
        (rotate, &rotated, another),
        (&auto, &rotated, another),
        (disable, &disabled, rotated.keys[0].link),
    ] {
        let live = Some(keys.keys[0].public);
        assert!(stored_as_sent(write, live, keys));
        for link in [None, other] {
            let mut keys = keys.clone();
            keys.keys[0].link = link;
            assert!(!stored_as_sent(write, live, &keys), "{link:?}");
        }
    }
}

/// A manual replacement and a disable with a key in use that the one before it
/// didn't sign for: nothing is signed with it. The page says so without being
/// asked, and offers the owner a key of their own
#[tokio::test]
async fn a_key_somebody_put_there_is_not_signed_with() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    give(&mut h, &portal, 2, 1).await;
    let html = h.press_rotate(&portal).await;
    let whence = "Your account's log says that it was set up, with “yubikey”.";
    assert!(html.contains(whence), "where it starts: {html}");
    assert!(!html.contains(UNVOUCHED), "{html}");
    let html = h.press_rotate(&portal).await;
    assert!(html.contains(whence), "{html}");
    // The last link is gone: that key may be anybody's
    portal.0.borrow_mut().dm_keys.as_mut().unwrap().keys[0].link = None;
    let handle = h.handle();
    h.dom.in_scope(ScopeId::ROOT, || store().read(handle));
    let html = h.settle().await;
    assert!(html.contains(UNVOUCHED), "{html}");
    assert!(html.contains(REPLACE_UNLINKED), "{html}");
    let writes = portal.0.borrow().dm_writes.len();
    let html = h.press_rotate(&portal).await;
    assert!(
        html.contains("this page won't use your current key"),
        "{html}"
    );
    let copy = copy_of(&the_keys(&portal), 2);
    h.begin(DmKeyAction::Disable(copy)).await;
    let html = h.press(&portal, tap(2)).await;
    assert!(!html.contains(DISABLE_CANNOT_VOUCH), "it opens it: {html}");
    assert!(html.contains("disable it without a new key"), "{html}");
    assert_eq!(portal.0.borrow().dm_writes.len(), writes, "nothing sent");
    // One of their own ends it
    h.begin(DmKeyAction::ReplaceUnlinked).await;
    let html = h.press(&portal, tap(1)).await;
    assert!(!html.contains(UNVOUCHED), "{html}");
    assert!(
        html.contains("put in place of one that couldn't be opened"),
        "{html}"
    );
}

/// The replacement without a link goes to the copy keys its tap binds, or nowhere
#[tokio::test]
async fn an_unlinked_replacement_goes_to_whom_the_tap_says() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) =
        Harness::new(&portal, page(vec![in_effect(1), in_effect(2)])).await;
    set_up(&mut h, &portal).await;
    let before = the_keys(&portal);
    // Asked for one, and another is listed before the tap is offered
    let gate = portal.hold();
    h.begin(DmKeyAction::ReplaceUnlinked).await;
    let mut keys = before.clone();
    let mut other = keys.copies[0].clone();
    other.id = OperatorDmCopyKeyId::new();
    if let DmCopyOpener::Passkey {
        passkey,
        credential: with,
        ..
    } = &mut other.opener
    {
        *passkey = passkey_id(2);
        *with = credential(2);
    }
    keys.copies.push(other);
    h.dom.in_scope(ScopeId::ROOT, || store().answered(keys));
    drop(gate);
    h.settle().await;
    let writes = portal.0.borrow().dm_writes.len();
    let html = h.press(&portal, tap(1)).await;
    assert!(html.contains(ROTATE_CHANGED), "{html}");
    assert_eq!(portal.0.borrow().dm_writes.len(), writes, "nothing sent");
}

/// Refused for this device's clock: the page names it
#[tokio::test]
async fn a_wrong_clock_is_named() {
    let portal = portal_with(no_dm_keys());
    let (mut h, _) = Harness::new(&portal, page(vec![in_effect(1)])).await;
    set_up(&mut h, &portal).await;
    portal
        .0
        .borrow_mut()
        .dm_write_answers
        .push_back(Err(ApiError::Status {
            status: 400,
            message: "The link's time is off.".into(),
            code: Some(crate::errors::RefusalCode::ReplacementClock),
        }));
    let html = h.press_rotate(&portal).await;
    assert!(html.contains(crate::operator::REPLACEMENT_CLOCK), "{html}");
}

impl Harness {
    /// "Replace the key", tapped with passkey 1
    async fn press_rotate(&mut self, portal: &FakePortal) -> String {
        self.begin(DmKeyAction::Rotate).await;
        self.press(portal, tap(1)).await
    }
}
