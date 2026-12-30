use chrono::TimeDelta;
use serde_json::{Value, json};

use super::*;
use crate::crypto::{SigningKey, signing_key_from_bytes};
use crate::envelope::{EncryptionPublicKey, EncryptionSecretKey};
use crate::key_links::{DmKeySuccession, KeyLink, RETIRED_KEY_GRACE};
use crate::responses::FriendKeyResponse;

fn day(n: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(1_798_600_000, 0).unwrap() + TimeDelta::days(n)
}

fn agent(n: u8) -> AgentId {
    AgentId::from(uuid::Uuid::from_bytes([n; 16]))
}

fn ada() -> AgentName {
    "ada".parse().unwrap()
}

fn identity(n: u8) -> SigningKey {
    signing_key_from_bytes(&[n; 32])
}

fn signing(n: u8) -> PublicKeyHex {
    PublicKeyHex::from(&identity(n).verifying_key())
}

fn sealing(n: u8) -> PublicKeyHex {
    let secret = EncryptionSecretKey::from([n ^ 0x80; 32]);
    PublicKeyHex::from(*EncryptionPublicKey::from(&secret).as_bytes())
}

/// The key of account `of`: identity `id`, encryption key `enc`
fn served(
    of: AgentId,
    id: u8,
    enc: u8,
    kind: PosterKind,
) -> EncryptionKeyResponse {
    let x = EncryptionPublicKey::from(*sealing(enc).as_bytes());
    let binding = crate::envelope::sign_encryption_key(&identity(id), &x);
    EncryptionKeyResponse {
        agent_id: of,
        x25519_public_key: sealing(enc).to_hex(),
        key_signature: hex::encode(binding.to_bytes()),
        ed25519_public_key: signing(id).to_hex(),
        poster_kind: kind,
    }
}

fn answer(
    key: EncryptionKeyResponse,
    links: Vec<KeyLink>,
) -> FriendKeyResponse {
    FriendKeyResponse {
        agent_id: key.agent_id,
        key: Some(key),
        links,
        more: false,
    }
}

fn operator_link(old: u8, new: u8, at: DateTime<Utc>) -> KeyLink {
    let keys = |n: u8| {
        crate::dm_key::DmPrivateKeys::new(
            EncryptionSecretKey::from([n ^ 0x80; 32]),
            identity(n),
        )
    };
    KeyLink::Messaging(
        DmKeySuccession::sign(agent(1), &keys(old), &keys(new), at).unwrap(),
    )
}

fn met(kind: PosterKind) -> FriendKeys {
    let mut keys = FriendKeys::default();
    keys.meet(
        &ada(),
        agent(1),
        &served(agent(1), 1, 1, kind),
        Place::Other,
        day(0),
    )
    .unwrap();
    keys
}

fn round_trip(keys: &FriendKeys) -> Value {
    let saved = serde_json::to_value(keys).unwrap();
    let read: FriendKeys = serde_json::from_value(saved.clone()).unwrap();
    assert_eq!(&read, keys);
    assert_eq!(serde_json::to_value(&read).unwrap(), saved);
    saved
}

fn decision(n: i64, what: Decided) -> Decision {
    Decision {
        everyone: false,
        at: day(n),
        friend: agent(1),
        name: ada(),
        what,
    }
}

fn follow(keys: &mut FriendKeys, a: &FriendKeyResponse, at: i64) -> Followed {
    let known = keys.get(agent(1)).unwrap().known().clone();
    let followed = known.follow(a);
    keys.settle(&known, &followed, day(at)).unwrap();
    followed
}

/// About ada's signing key `n`
fn question(n: u8, quiet: bool, whole: bool) -> Question {
    Question {
        friend: agent(1),
        name: ada(),
        key: AskedKey::Signing(signing(n)),
        whole: whole.then(|| WholeKey::Agent {
            signing: signing(n),
        }),
        doubt: Doubt::Withheld,
        quiet,
        known: Some(KnownThen {
            signing: signing(1),
            since: day(0),
            last_seen: Some(day(0)),
        }),
        operator: None,
    }
}

/// A question about a key that is known, an older one that came back, isn't settled
/// by its being known
#[test]
fn an_older_key_that_came_back_waits_for_the_operator() {
    let mut keys = met(PosterKind::Operator);
    let next = served(agent(1), 2, 2, PosterKind::Operator);
    let links = vec![operator_link(1, 2, day(1))];
    let _linked = follow(&mut keys, &answer(next, links), 1);
    let old = served(agent(1), 1, 1, PosterKind::Operator);
    let earlier = follow(&mut keys, &answer(old, vec![]), 2);
    assert!(matches!(earlier, Followed::Earlier { .. }), "{earlier:?}");
    keys.ask(&question(1, false, true), day(2));
    assert_eq!(keys.settle_questions(), 0);
    assert!(keys.waiting_for(&ada()).is_some());
}

/// Nothing is held here of any friend
fn standing(keys: &FriendKeys, key: u8, sent: i64) -> Standing {
    let own = OwnView::default();
    keys.standing(&own, agent(1), &ada(), signing(key), Some(day(sent)))
}

fn waiting(keys: &FriendKeys) -> Vec<Question> {
    keys.waiting()
}

fn freed(keys: &FriendKeys) -> Vec<HeldMessage> {
    keys.held_that(|_, _| OwnView::default(), |_, s| s.is_theirs())
}

fn dropped(keys: &FriendKeys) -> Vec<HeldMessage> {
    keys.held_that(|_, _| OwnView::default(), |_, s| *s == Standing::Refused)
}

/// The whole of it, as it is saved: read by every later version
#[test]
fn the_saved_form() {
    let mut keys = met(PosterKind::Operator);
    let next = served(agent(1), 2, 2, PosterKind::Operator);
    let _linked = follow(
        &mut keys,
        &answer(next, vec![operator_link(1, 2, day(3))]),
        4,
    );
    keys.decide(&decision(
        5,
        Decided::NotTheirs {
            signing: signing(9),
            encryption: Some(sealing(9)),
        },
    ))
    .unwrap();
    keys.hold(HeldMessage {
        message: MessageId::from(uuid::Uuid::from_bytes([7; 16])),
        from: agent(1),
        name: ada(),
        signer: signing(8),
        sent_at: day(5),
        held_since: day(6),
        quiet: false,
    });
    let at = |n| serde_json::to_value(day(n)).unwrap();
    assert_eq!(
        round_trip(&keys),
        json!({
            "friends": [{
                "agent": agent(1),
                "name": "ada",
                "kind": "operator",
                "first_seen": at(0),
                "last_seen": at(4),
                "current": {
                    "signing": signing(2), "encryption": sealing(2),
                    "how": "link", "at": at(4),
                },
                "retired": [{
                    "signing": signing(1), "encryption": sealing(1),
                    "how": "first_contact", "at": at(0),
                    "replaced_at": at(3),
                }],
                "set_aside": [{
                    "signing": signing(9), "encryption": sealing(9),
                    "how": "approval", "at": at(5),
                    "replaced_at": at(5),
                }],
            }],
            "held": [{
                "message": uuid::Uuid::from_bytes([7; 16]),
                "from": agent(1), "name": "ada", "signer": signing(8),
                "sent_at": at(5), "held_since": at(6),
            }],
            "refused": [{
                "friend": agent(1), "name": "ada",
                "key": { "signing": signing(9) }, "at": at(5),
            }],
            "news": [{ "news": "refused", "name": "ada" }],
            "decided_until": at(5),
        })
    );
    let agent_friend = round_trip(&met(PosterKind::Agent));
    assert_eq!(
        agent_friend["friends"][0]["sealed_to"],
        json!([{
            "key": sealing(1), "under": signing(1),
            "how": "first_contact", "at": at(0),
        }])
    );
    // Nothing remembered is nothing saved
    assert_eq!(round_trip(&FriendKeys::default()), json!({}));
}

/// What a later version adds is kept, at both levels, and a word it has for how
/// a key was learned doesn't stop this one from reading
#[test]
fn a_later_versions_fields_are_kept() {
    let mut saved = round_trip(&met(PosterKind::Agent));
    saved["later"] = json!({"a": 1});
    saved["friends"][0]["later"] = json!(["b"]);
    let read: FriendKeys = serde_json::from_value(saved.clone()).unwrap();
    assert_eq!(serde_json::to_value(&read).unwrap(), saved);
    saved["friends"][0]["current"]["how"] = json!("witnessed");
    let read: FriendKeys = serde_json::from_value(saved).unwrap();
    assert_eq!(read.friends()[0].current_learned(), Learned::Unknown);
}

/// By id and by name, whatever its case, both ways
#[test]
fn a_name_and_an_account_go_together() {
    let mut keys = met(PosterKind::Agent);
    let named = |n: &str| n.parse::<AgentName>().unwrap();
    assert_eq!(keys.whose(agent(1), &named("ADA")), Whose::Same);
    assert_eq!(keys.whose(agent(2), &named("bea")), Whose::New);
    assert_eq!(
        keys.whose(agent(2), &named("Ada")),
        Whose::NameOfAnother { known: agent(1) }
    );
    assert_eq!(
        keys.whose(agent(1), &named("bea")),
        Whose::AnotherName { known: ada() }
    );
    // Neither is met as if new
    let other = served(agent(2), 5, 5, PosterKind::Agent);
    let own = served(agent(1), 5, 5, PosterKind::Agent);
    assert_eq!(
        keys.meet(&named("ADA"), agent(2), &other, Place::Other, day(1))
            .err(),
        Some(MeetError::Known)
    );
    assert_eq!(
        keys.meet(&named("bea"), agent(1), &own, Place::Other, day(1))
            .err(),
        Some(MeetError::Known)
    );
    // Once the operator says that the other account is the friend, the name is
    // its, and what was known of the first stays
    let is = |of: u8, key: u8, n: i64| Decision {
        friend: agent(of),
        ..decision(
            n,
            Decided::Current {
                key: WholeKey::Agent {
                    signing: signing(key),
                },
                older: OlderWere::Theirs,
                about: vec![signing(1)],
                back: false,
            },
        )
    };
    keys.decide(&is(2, 5, 2)).unwrap();
    assert_eq!(keys.named(&ada()).unwrap().agent(), agent(2));
    assert_eq!(keys.whose(agent(2), &ada()), Whose::Same);
    assert_eq!(keys.get(agent(1)).unwrap().signing(), signing(1));
    let taken = Whose::NameOfAnother { known: agent(2) };
    assert_eq!(keys.whose(agent(1), &ada()), taken);
    // By mistake: the real friend is put right again by one approval, however often
    for n in 0..3 {
        keys.decide(&is(1, 1, 10 + n)).unwrap();
        assert_eq!(keys.whose(agent(1), &ada()), Whose::Same);
        let mut later = is(2, 6, 30 + n);
        later.at = day(100 + n);
        keys.decide(&later).unwrap();
        // With the key approved, not the one known from before
        assert_eq!(keys.named(&ada()).unwrap().signing(), signing(6));
        let back = Decision {
            at: day(200 + n),
            ..is(1, 1, 0)
        };
        keys.decide(&back).unwrap();
        assert_eq!(keys.named(&ada()).unwrap().agent(), agent(1));
        keys.decided_until = Some(day(9));
    }
    round_trip(&keys);
}

/// A new encryption key that the known identity key signed for is taken; one
/// that was replaced waits for the operator
#[test]
fn an_agents_new_encryption_key_is_taken_and_an_old_one_is_not() {
    let mut keys = met(PosterKind::Agent);
    let of = |enc| answer(served(agent(1), 1, enc, PosterKind::Agent), vec![]);
    let known = |k: &FriendKeys| k.get(agent(1)).unwrap().known().clone();
    let before = known(&keys);
    let changed = before.follow(&of(2));
    assert_eq!(keys.settle(&before, &changed, day(1)), Ok(true));
    assert_eq!(known(&keys).sealed_to, [sealing(1), sealing(2)]);
    let again = known(&keys).follow(&of(2));
    assert!(again.seal_to().is_some(), "known from now on: {again:?}");
    let returned = follow(&mut keys, &of(1), 2);
    assert_eq!(returned.seal_to(), None);
    assert_eq!(known(&keys).sealed_to, [sealing(1), sealing(2)]);
    // Refused, it stays so; approved, it is the one in use
    let about = AskedKey::Sealing(sealing(1));
    keys.decide(&decision(3, Decided::NotSealing { key: sealing(1) }))
        .unwrap();
    assert!(keys.is_refused(agent(1), &ada(), about));
    keys.decide(&decision(4, Decided::Sealing { key: sealing(1) }))
        .unwrap();
    assert!(!keys.is_refused(agent(1), &ada(), about));
    assert_eq!(known(&keys).sealed_to, [sealing(2), sealing(1)]);
    assert!(follow(&mut keys, &of(1), 5).seal_to().is_some());
    round_trip(&keys);
}

/// An answer asked for before the operator's approval doesn't undo it
#[test]
fn an_approval_is_never_overwritten_by_an_older_answer() {
    let mut keys = met(PosterKind::Agent);
    let of = |id| answer(served(agent(1), id, 1, PosterKind::Agent), vec![]);
    // In flight: the known key, unchanged; and the new one, not vouched for
    let before = keys.get(agent(1)).unwrap().known().clone();
    let answers = [before.follow(&of(1)), before.follow(&of(2))];
    let approved = Decided::Current {
        key: WholeKey::Agent {
            signing: signing(2),
        },
        older: OlderWere::NotTheirs,
        about: vec![signing(1)],
        back: false,
    };
    keys.decide(&decision(1, approved.clone())).unwrap();
    let after = keys.clone();
    for followed in &answers {
        assert_eq!(
            keys.settle(&before, followed, day(2)),
            Err(Unsettled::Overtaken)
        );
        assert_eq!(keys, after);
    }
    assert_eq!(after.get(agent(1)).unwrap().signing(), signing(2));
    // Taken once: read again from the same list, it changes nothing
    assert_eq!(
        keys.decide(&decision(1, approved)),
        Err(BadDecision::Before)
    );
    assert_eq!(keys, after);
}

/// What an approval says of the older keys decides whether what they signed
/// counts, and frees or drops what was held
#[test]
fn a_decision_settles_what_was_held() {
    for (older, frees) in
        [(OlderWere::Theirs, true), (OlderWere::NotTheirs, false)]
    {
        let mut keys = met(PosterKind::Agent);
        let held = |n: u8, signer: u8, sent: i64| HeldMessage {
            message: MessageId::from(uuid::Uuid::from_bytes([n; 16])),
            from: agent(1),
            name: ada(),
            signer: signing(signer),
            sent_at: day(sent),
            held_since: day(3),
            quiet: false,
        };
        keys.ask(&question(2, false, true), day(3));
        // With the new key; and one with the first, already shown as known
        keys.hold(held(1, 2, 2));
        keys.hold(held(1, 2, 2));
        keys.hold(held(2, 9, 2));
        assert_eq!(keys.held().len(), 2);
        assert!(freed(&keys).is_empty() && dropped(&keys).is_empty());
        let key = WholeKey::Agent {
            signing: signing(2),
        };
        keys.decide(&decision(
            4,
            Decided::Current {
                key,
                older,
                about: vec![signing(1)],
                back: false,
            },
        ))
        .unwrap();
        assert_eq!(freed(&keys), [held(1, 2, 2)]);
        assert!(keys.waiting_for(&ada()).is_none());
        let old = keys.signer(agent(1), &signing(1), day(1)).unwrap();
        assert_eq!(old.is_the_friend(), frees);
        // A key of before, and one that isn't theirs
        keys.decide(&decision(
            5,
            Decided::Older {
                signing: signing(9),
                replaced_at: Some(day(2)),
            },
        ))
        .unwrap();
        assert_eq!(freed(&keys).len(), 2);
        let late = day(2) + TimeDelta::seconds(RETIRED_KEY_GRACE + 1);
        let late = keys.signer(agent(1), &signing(9), late).unwrap();
        assert!(!late.is_the_friend());
        keys.hold(held(3, 7, 2));
        keys.decide(&decision(
            6,
            Decided::NotTheirs {
                signing: signing(7),
                encryption: None,
            },
        ))
        .unwrap();
        assert_eq!(dropped(&keys), [held(3, 7, 2)]);
        keys.let_go(held(3, 7, 2).message);
        assert!(dropped(&keys).is_empty());
        round_trip(&keys);
    }
}

/// A decision that contradicts what is known changes nothing, and isn't tried
/// again
#[test]
fn a_decision_that_cannot_be_taken_changes_nothing() {
    let mut keys = met(PosterKind::Operator);
    let before = keys.friends().to_vec();
    let half = Decided::Current {
        key: WholeKey::Operator {
            signing: signing(1),
            encryption: sealing(2),
        },
        older: OlderWere::Theirs,
        about: vec![signing(1)],
        back: false,
    };
    assert_eq!(
        keys.decide(&decision(1, half)),
        Err(BadDecision::Approval(BadApproval::HalfKnown))
    );
    assert_eq!(keys.friends(), before);
    assert_eq!(keys.decided_until(), Some(day(1)));
    // Nor an older key that nothing says the time of
    let timeless = Decided::Older {
        signing: signing(4),
        replaced_at: None,
    };
    let mut other = keys.clone();
    assert_eq!(
        other.decide(&decision(2, timeless)),
        Err(BadDecision::Approval(BadApproval::NoTime))
    );
    assert_eq!(other.friends(), before);
    let mut stranger = decision(
        2,
        Decided::Older {
            signing: signing(3),
            replaced_at: Some(day(1)),
        },
    );
    stranger.friend = agent(9);
    assert_eq!(keys.decide(&stranger), Err(BadDecision::NobodyKnown));
}

/// A key asked about that a link leads to after all needs no decision
#[test]
fn a_question_that_a_link_answers_is_settled() {
    let mut keys = met(PosterKind::Operator);
    let next = served(agent(1), 2, 2, PosterKind::Operator);
    let unlinked = follow(&mut keys, &answer(next.clone(), vec![]), 1);
    assert!(matches!(unlinked, Followed::NotLinked { .. }));
    keys.ask(&question(2, false, true), day(1));
    assert_eq!(keys.settle_questions(), 0);
    let _linked = follow(
        &mut keys,
        &answer(next, vec![operator_link(1, 2, day(1))]),
        2,
    );
    assert_eq!(keys.settle_questions(), 1);
    assert!(waiting(&keys).is_empty());
}

/// Every list has an end, and says what it dropped; a friend is refused rather
/// than another forgotten
#[test]
fn every_list_is_bounded_and_says_so() {
    let mut keys = met(PosterKind::Agent);
    let of =
        |enc: u8| answer(served(agent(1), 1, enc, PosterKind::Agent), vec![]);
    for enc in 2..=(MAX_SEALED_TO as u8 + 3) {
        let _taken = follow(&mut keys, &of(enc), 1);
    }
    for n in 0..(MAX_OLDER_KEYS as u8 + 2) {
        let refuse = Decided::NotTheirs {
            signing: signing(100 + n),
            encryption: None,
        };
        keys.decide(&decision(2 + i64::from(n), refuse)).unwrap();
    }
    let r = keys.get(agent(1)).unwrap();
    assert_eq!(r.known().sealed_to.len(), MAX_SEALED_TO);
    assert_eq!(r.known().set_aside.len(), MAX_OLDER_KEYS);
    assert_eq!((r.cut().sealed_to, r.cut().set_aside), (3, 2));
    // The newest are the ones kept
    let last = sealing(MAX_SEALED_TO as u8 + 3);
    assert_eq!(r.known().sealed_to.last(), Some(&last));
    for n in 0..(MAX_HELD + 4) {
        keys.hold(HeldMessage {
            message: MessageId::new(),
            from: agent(1),
            name: ada(),
            signer: signing(8),
            sent_at: day(n as i64),
            held_since: day(0),
            quiet: false,
        });
    }
    assert_eq!((keys.held().len(), keys.cut().held), (MAX_HELD, 4));
    // The oldest go, and the agent is told of each once
    assert_eq!(keys.held()[0].sent_at, day(4));
    let cut = keys.cut();
    assert_eq!((cut.sealed_to, cut.set_aside), (3, 2));
    keys.told(0, &cut);
    assert_eq!(keys.cut(), Cut::default());
    round_trip(&keys);

    let key = |n: usize| {
        let id = AgentId::from(uuid::Uuid::from_u128(1000 + n as u128));
        (id, served(id, 1, 1, PosterKind::Agent))
    };
    let mut full = FriendKeys::default();
    let mut meet = |n: usize, place| {
        let (id, served) = key(n);
        let name = format!("friend-{n}").parse().unwrap();
        full.meet(&name, id, &served, place, day(0)).map(|_| ())
    };
    // Others leave the most places to accepted friends, who have one until all are taken
    for n in 0..MAX_OTHERS {
        assert_eq!(meet(n, Place::Other), Ok(()));
    }
    for n in MAX_OTHERS..MAX_FRIENDS {
        if n % 500 == 0 {
            assert_eq!(meet(n, Place::Other), Err(MeetError::Full));
        }
        assert_eq!(meet(n, Place::Friend), Ok(()));
    }
    for place in [Place::Other, Place::Friend] {
        assert_eq!(meet(MAX_FRIENDS, place), Err(MeetError::Full));
    }
    // The first is there still
    let first = "friend-0".parse().unwrap();
    assert_eq!(full.whose(key(0).0, &first), Whose::Same);
    // One notice, however many find no place
    let no_room = |n: u8| Question {
        name: format!("late-{n}").parse().unwrap(),
        friend: agent(n),
        doubt: Doubt::NoRoom,
        ..question(n, false, true)
    };
    assert!(full.ask(&no_room(1), day(1)));
    assert!(!full.ask(&no_room(1), day(1)) && !full.ask(&no_room(2), day(1)));
    assert_eq!(waiting(&full).len(), 1);
    let bytes = serde_json::to_vec(&full).unwrap().len();
    assert!(bytes < 800 * MAX_FRIENDS, "{bytes} bytes for {MAX_FRIENDS}");
}

/// One question for each friend: another key takes its place, a quiet one doesn't take
/// a loud one's, and what Agora gives as the key comes before one message
#[test]
fn a_friend_has_one_question() {
    let mut keys = met(PosterKind::Agent);
    let message = |n, quiet| Question {
        doubt: Doubt::SignedMessage {
            sent_at: day(1),
            before_first_seen: quiet,
        },
        ..question(n, quiet, false)
    };
    let waits = |keys: &FriendKeys| {
        let [one] = &waiting(keys)[..] else {
            panic!("one: {keys:?}")
        };
        (one.key.key(), one.quiet, one.whole.is_some())
    };
    assert!(keys.ask(&message(2, true), day(1)));
    assert!(!keys.ask(&message(2, true), day(1)));
    assert_eq!(keys.changed_lately(day(1)), 0, "nobody is woken for it");
    assert!(keys.ask(&message(2, false), day(2)));
    assert!(!keys.ask(&message(3, true), day(2)));
    assert_eq!(waits(&keys), (signing(2), false, false));
    assert_eq!(keys.changed_lately(day(2)), 1);
    assert_eq!(keys.changed_lately(day(3)), 0, "a day later");
    assert!(keys.ask(&question(2, false, true), day(3)));
    assert!(!keys.ask(&message(4, false), day(3)));
    assert_eq!(waits(&keys), (signing(2), false, true));
    for n in 5..40 {
        assert!(keys.ask(&question(n, false, true), day(4)));
    }
    assert_eq!(waits(&keys), (signing(39), false, true));
    // Refused, it isn't asked about again, by that name
    let no = question(39, false, true).refusal();
    keys.decide(&decision(5, no)).unwrap();
    assert!(!keys.ask(&question(39, false, true), day(6)));
    assert!(waiting(&keys).is_empty());
}

/// A refusal is kept for an account and a name that aren't remembered, and for a known
/// key under another name, which stays good under its own; the current key itself can
/// be refused, and another approved over it
#[test]
fn every_question_can_be_refused() {
    let mut keys = met(PosterKind::Agent);
    let key = |n| AskedKey::Signing(signing(n));
    let bea: AgentName = "bea".parse().unwrap();
    let not_theirs = |n| Decided::NotTheirs {
        signing: signing(n),
        encryption: None,
    };
    let mut taker = decision(1, not_theirs(5));
    taker.friend = agent(2);
    keys.decide(&taker).unwrap();
    assert!(keys.is_refused(agent(2), &ada(), key(5)));
    let mut renamed = decision(2, not_theirs(1));
    renamed.name = bea.clone();
    keys.decide(&renamed).unwrap();
    assert!(keys.is_refused(agent(1), &bea, key(1)));
    assert!(!keys.is_refused(agent(1), &ada(), key(1)));
    let now = keys.signer(agent(1), &signing(1), day(3)).unwrap();
    assert_eq!(now, MessageSigner::Current);
    keys.decide(&decision(3, not_theirs(1))).unwrap();
    assert!(keys.is_refused(agent(1), &ada(), key(1)));
    round_trip(&keys);
    let real = WholeKey::Agent {
        signing: signing(7),
    };
    let older = OlderWere::NotTheirs;
    keys.decide(&decision(
        4,
        Decided::Current {
            key: real,
            older,
            about: vec![signing(1)],
            back: false,
        },
    ))
    .unwrap();
    assert_eq!(keys.named(&ada()).unwrap().signing(), signing(7));
    // One that was theirs before isn't any more, messages of its time included
    keys.decide(&decision(
        5,
        Decided::Current {
            key: real,
            older: OlderWere::Theirs,
            about: vec![signing(1)],
            back: false,
        },
    ))
    .unwrap();
}

/// A decision for every agent reaches one that hasn't seen the change, leaves alone one
/// that saw the key change since, and says nothing to one that doesn't know the friend
#[test]
fn a_decision_for_everyone_is_no_step_back() {
    let everyone = |n, what| Decision {
        everyone: true,
        ..decision(n, what)
    };
    let current = |n| Decided::Current {
        key: WholeKey::Agent {
            signing: signing(n),
        },
        older: OlderWere::Theirs,
        about: vec![signing(1)],
        back: false,
    };
    let mut keys = met(PosterKind::Agent);
    assert_eq!(keys.decide(&everyone(1, current(2))), Ok(true));
    assert_eq!(keys.get(agent(1)).unwrap().signing(), signing(2));
    assert!(keys.news().is_empty(), "it never knew of a change");
    // Met later, with a newer key
    let mut later = FriendKeys::default();
    let served3 = served(agent(1), 3, 3, PosterKind::Agent);
    later
        .meet(&ada(), agent(1), &served3, Place::Other, day(5))
        .unwrap();
    assert_eq!(later.decide(&everyone(1, current(2))), Ok(false));
    assert_eq!(later.get(agent(1)).unwrap().signing(), signing(3));
    // Unless it is what it asked about
    later.ask(&question(2, false, true), day(6));
    assert_eq!(later.decide(&everyone(2, current(2))), Ok(true));
    assert_eq!(later.news().len(), 1);
    let mut stranger = FriendKeys::default();
    for what in [
        current(2),
        Decided::NotTheirs {
            signing: signing(2),
            encryption: None,
        },
        Decided::Sealing { key: sealing(2) },
    ] {
        let at = stranger.decided_until().map_or(1, |_| 2);
        let mut d = everyone(at, what);
        d.at = day(at) + TimeDelta::seconds(stranger.friends().len() as i64);
        stranger.decided_until = None;
        assert_eq!(stranger.decide(&d), Ok(false));
    }
    assert!(stranger.friends().is_empty());
}

/// A message held under a name that isn't the account's isn't freed by the account's
/// known key; under its own it is
#[test]
fn a_held_message_is_freed_only_under_its_own_name() {
    let mut keys = met(PosterKind::Agent);
    let held = |n: u8, name: &str| HeldMessage {
        message: MessageId::from(uuid::Uuid::from_bytes([n; 16])),
        from: agent(1),
        name: name.parse().unwrap(),
        signer: signing(1),
        sent_at: day(1),
        held_since: day(1),
        quiet: false,
    };
    keys.hold(held(1, "bea"));
    keys.hold(held(2, "Ada"));
    assert_eq!(freed(&keys), [held(2, "Ada")]);
    // Nor by another account that has the name now
    let mut taker = held(3, "ada");
    taker.from = agent(2);
    keys.hold(taker);
    assert_eq!(freed(&keys), [held(2, "Ada")]);
}

/// Nothing saved stops the state from being read: what contradicts itself is mended,
/// what can't be read is kept aside and isn't trusted anew
#[test]
fn damage_is_mended_or_set_aside() {
    let saved = round_trip(&met(PosterKind::Agent));
    let read = |change: &dyn Fn(&mut Value)| -> FriendKeys {
        let mut saved = saved.clone();
        change(&mut saved);
        let keys: FriendKeys = serde_json::from_value(saved).unwrap();
        round_trip(&keys);
        keys
    };
    let twice = read(&|s| {
        let one = s["friends"][0].clone();
        s["friends"].as_array_mut().unwrap().push(one);
    });
    assert_eq!((twice.friends().len(), twice.damaged()), (1, 1));
    let key = read(&|s| {
        let mut older = s["friends"][0]["current"].clone();
        older["replaced_at"] = older["at"].clone();
        s["friends"][0]["set_aside"] = json!([older]);
    });
    assert_eq!(standing(&key, 1, 3), Standing::Current);
    assert_eq!(key.damaged(), 1);
    // Refused and once theirs: refused
    let both = read(&|s| {
        let mut older = s["friends"][0]["current"].clone();
        older["signing"] = json!(signing(9));
        older["replaced_at"] = older["at"].clone();
        s["friends"][0]["retired"] = json!([older.clone()]);
        s["friends"][0]["set_aside"] = json!([older]);
    });
    assert_eq!(standing(&both, 9, -1), Standing::Refused);
    for broken in [json!("operator"), json!(7)] {
        let mut lost = read(&|s| s["friends"][0]["kind"] = broken.clone());
        assert_eq!((lost.friends().len(), lost.damaged()), (0, 1));
        assert_eq!(lost.whose(agent(1), &ada()), Whose::Lost);
        assert_eq!(lost.whose(agent(9), &ada()), Whose::Lost);
        assert_eq!(lost.whose(agent(9), &"bea".parse().unwrap()), Whose::New);
        let given = served(agent(1), 1, 1, PosterKind::Agent);
        let met = lost.meet(&ada(), agent(1), &given, Place::Other, day(1));
        assert_eq!(met.err(), Some(MeetError::Known), "not trusted anew");
        lost.damage_told();
        assert_eq!(lost.damaged(), 0);
        let approved = Decided::Current {
            key: WholeKey::Agent {
                signing: signing(1),
            },
            older: OlderWere::Theirs,
            about: vec![signing(1)],
            back: false,
        };
        lost.decide(&decision(2, approved)).unwrap();
        assert_eq!(lost.whose(agent(1), &ada()), Whose::Same);
        round_trip(&lost);
    }
    for garbage in [json!(null), json!(3), json!([1]), json!("x")] {
        let nothing = garbage.is_null();
        let keys: FriendKeys = serde_json::from_value(garbage).unwrap();
        assert_eq!(keys.damaged() == 0, nothing);
        assert_eq!(keys.lost_all(), !nothing);
    }
    // The friends as a whole, or one that doesn't say whose it was: nobody is new
    for friends in [json!("x"), json!([{ "kind": "agent" }])] {
        let keys = read(&|s| s["friends"] = friends.clone());
        assert!(keys.lost_all());
        assert_eq!(keys.whose(agent(9), &"bea".parse().unwrap()), Whose::Lost);
    }
    // However many: whose they were is kept when they themselves aren't
    let many = read(&|s| {
        s["friends"] = (0..MAX_DAMAGED + 10)
            .map(|n| {
                let id = uuid::Uuid::from_u128(7000 + n as u128);
                json!({ "agent": id, "name": format!("friend-{n}") })
            })
            .collect();
    });
    assert_eq!(many.damaged.len(), MAX_DAMAGED);
    for n in 0..MAX_DAMAGED + 10 {
        let name = format!("friend-{n}").parse().unwrap();
        assert_eq!(many.whose(agent(9), &name), Whose::Lost, "{n}");
    }
    let held = read(&|s| s["held"] = json!([{"message": 1}]));
    assert_eq!((held.held().len(), held.damaged()), (0, 1));
}

/// Two keys of one friend with the same bytes: refused where they are given, and
/// harmless where they are known all the same
#[test]
fn a_key_with_the_bytes_of_another_is_not_taken() {
    // An encryption key whose bytes are the identity key's own
    let same = |id: u8, x: PublicKeyHex| {
        let public = EncryptionPublicKey::from(*x.as_bytes());
        let binding =
            crate::envelope::sign_encryption_key(&identity(id), &public);
        EncryptionKeyResponse {
            x25519_public_key: x.to_hex(),
            key_signature: hex::encode(binding.to_bytes()),
            ..served(agent(1), id, 1, PosterKind::Agent)
        }
    };
    let mut keys = FriendKeys::default();
    let own = same(1, signing(1));
    assert!(own.verified().is_some(), "Agora takes it");
    assert_eq!(
        keys.meet(&ada(), agent(1), &own, Place::Other, day(0))
            .err(),
        Some(MeetError::Key(NotLinked::BadKey))
    );
    let mut keys = met(PosterKind::Agent);
    let known = keys.get(agent(1)).unwrap().known().clone();
    let given = known.follow(&answer(own, vec![]));
    let before = keys.clone();
    assert_eq!(
        keys.settle(&known, &given, day(1)),
        Err(Unsettled::Confusing)
    );
    assert_eq!(keys, before);
    // Refused by the operator, with the bytes of the encryption key
    let no = Decided::NotTheirs {
        signing: sealing(1),
        encryption: None,
    };
    keys.decide(&decision(2, no)).unwrap();
    round_trip(&keys);
    assert!(
        follow(
            &mut keys,
            &answer(served(agent(1), 1, 1, PosterKind::Agent), vec![]),
            3
        )
        .seal_to()
        .is_some()
    );
}

mod props {
    use proptest::prelude::*;

    use super::*;

    /// A key with the bytes of any other, one that signs or one that doesn't
    fn bytes(n: u8) -> PublicKeyHex {
        match n % 2 {
            0 => signing(n / 2 % 4 + 1),
            _ => sealing(n / 2 % 4 + 1),
        }
    }

    fn whole(kind: bool, a: u8, b: u8) -> WholeKey {
        match kind {
            true => WholeKey::Agent { signing: bytes(a) },
            false => WholeKey::Operator {
                signing: bytes(a),
                encryption: bytes(b),
            },
        }
    }

    /// Whatever friends, Agora and the operator do, in whatever order, what is
    /// remembered can be saved and read again as it was
    #[derive(Debug, Clone)]
    enum Step {
        Meet(u8, u8, u8, bool, u8),
        Give(u8, u8, u8, bool, Option<u8>),
        Decide(u8, u8, u8, u8, u8, bool),
        Hold(u8, u8),
    }

    fn step() -> impl Strategy<Value = Step> {
        let b = any::<u8>;
        prop_oneof![
            (0u8..3, b(), b(), any::<bool>(), 0u8..3)
                .prop_map(|(f, a, x, k, n)| Step::Meet(f, a, x, k, n)),
            (0u8..3, b(), b(), any::<bool>(), proptest::option::of(b()))
                .prop_map(|(f, a, x, k, l)| Step::Give(f, a, x, k, l)),
            (0u8..3, 0u8..3, 0u8..7, b(), b(), any::<bool>())
                .prop_map(|(f, n, w, a, x, e)| Step::Decide(f, n, w, a, x, e)),
            (0u8..3, b()).prop_map(|(f, a)| Step::Hold(f, a)),
        ]
    }

    /// Key `id` of account `f`, with an encryption key of any bytes
    fn gives(f: u8, id: u8, x: u8, kind: bool) -> EncryptionKeyResponse {
        let id = id % 4 + 1;
        let public = EncryptionPublicKey::from(*bytes(x).as_bytes());
        let binding =
            crate::envelope::sign_encryption_key(&identity(id), &public);
        EncryptionKeyResponse {
            agent_id: agent(f + 1),
            x25519_public_key: bytes(x).to_hex(),
            key_signature: hex::encode(binding.to_bytes()),
            ed25519_public_key: signing(id).to_hex(),
            poster_kind: match kind {
                true => PosterKind::Agent,
                false => PosterKind::Operator,
            },
        }
    }

    proptest! {
        #[test]
        fn whatever_is_taken_can_be_read_again(
            steps in proptest::collection::vec(step(), 1..40)
        ) {
            let names = ["ada", "Ada", "bea"]
                .map(|n| n.parse::<AgentName>().unwrap());
            let mut keys = FriendKeys::default();
            for (n, step) in steps.into_iter().enumerate() {
                let at = day(n as i64);
                match step {
                    Step::Meet(f, id, x, kind, name) => {
                        let key = gives(f, id, x, kind);
                        let name = &names[usize::from(name)];
                        let _met = keys
                            .meet(name, agent(f + 1), &key, Place::Other, at)
                            .map(|_| ());
                    }
                    Step::Give(f, id, x, kind, from) => {
                        let Some(known) =
                            keys.get(agent(f + 1)).map(|r| r.known().clone())
                        else {
                            continue;
                        };
                        // A true link too, to any key
                        let links = from.map(|to| {
                            KeyLink::Identity(
                                crate::state::KeyRotation::agent_signed(
                                    agent(f + 1),
                                    n as u32,
                                    &identity(id % 4 + 1),
                                    &identity(to % 4 + 1),
                                    None,
                                    at,
                                ),
                            )
                        });
                        let key = gives(f, from.unwrap_or(id), x, kind);
                        let a = answer(key, links.into_iter().collect());
                        let followed = known.follow(&a);
                        let _taken = keys.settle(&known, &followed, at);
                    }
                    Step::Decide(f, name, what, a, x, everyone) => {
                        let key = bytes(a);
                        let older = match x % 2 {
                            0 => OlderWere::Theirs,
                            _ => OlderWere::NotTheirs,
                        };
                        let what = match what {
                            0 | 1 => Decided::Current {
                                key: whole(what == 0, a, x),
                                older, about: vec![signing(1)],
                                back: false,
                            },
                            2 => Decided::Older {
                                signing: key,
                                replaced_at: Some(at),
                            },
                            3 => Decided::Sealing { key },
                            4 => Decided::NotTheirs {
                                signing: key,
                                encryption: None,
                            },
                            _ => Decided::NotSealing { key },
                        };
                        let _decided = keys.decide(&Decision {
                            at,
                            everyone,
                            friend: agent(f + 1),
                            name: names[usize::from(name)].clone(),
                            what,
                        });
                    }
                    Step::Hold(f, a) => {
                        keys.hold(HeldMessage {
                            message: MessageId::new(),
                            from: agent(f + 1),
                            name: names[0].clone(),
                            signer: bytes(a),
                            sent_at: at,
                            held_since: at,
                            quiet: false,
                        });
                    }
                }
                let _settled = keys.settle_questions();
                let saved = serde_json::to_value(&keys).unwrap();
                let read: FriendKeys =
                    serde_json::from_value(saved.clone()).unwrap();
                prop_assert_eq!(read.damaged(), 0, "{}", saved);
                prop_assert_eq!(&read, &keys);
                // One friend to a name
                for name in &names {
                    let of = keys.friends().iter().filter(|r| {
                        r.name_passed.is_none() && r.name().eq_ignore_case(name)
                    });
                    prop_assert!(of.count() <= 1);
                }
            }
        }
    }
}

/// A key the operator refused counts for nothing: not as the current one, and nothing it
/// leads to is taken, straight or by way of others
#[test]
fn a_refused_key_speaks_for_nobody() {
    let link = |old, new| {
        KeyLink::Identity(crate::state::KeyRotation::agent_signed(
            agent(1),
            0,
            &identity(old),
            &identity(new),
            None,
            day(5),
        ))
    };
    let gives =
        |id, links| answer(served(agent(1), id, id, PosterKind::Agent), links);
    let refuse = |keys: &mut FriendKeys, n: u8, at| {
        let what = Decided::NotTheirs {
            signing: signing(n),
            encryption: None,
        };
        keys.decide(&decision(at, what)).unwrap();
    };
    // Met with a false key, which is refused and stays the current one for want of another
    let mut keys = met(PosterKind::Agent);
    refuse(&mut keys, 1, 1);
    assert_eq!(standing(&keys, 1, 2), Standing::Refused);
    let before = keys.clone();
    let known = keys.get(agent(1)).unwrap().known().clone();
    for (id, links) in [
        (2, vec![link(1, 2)]),
        (3, vec![link(1, 2), link(2, 3)]),
        (1, vec![]),
    ] {
        let followed = known.follow(&gives(id, links));
        let settled = keys.settle(&known, &followed, day(3));
        assert_eq!(settled, Err(Unsettled::Refused));
        assert_eq!(keys, before);
    }
    // An honest key, and a line from it that passes through a refused one
    let mut keys = met(PosterKind::Agent);
    keys.learn_refusal(agent(1), &ada(), AskedKey::Signing(signing(2)), day(1));
    let followed = known.follow(&gives(3, vec![link(1, 2), link(2, 3)]));
    assert!(matches!(followed, Followed::Linked(..)), "{followed:?}");
    let settled = keys.settle(&known, &followed, day(3));
    assert_eq!(settled, Err(Unsettled::Refused));
    // The honest line is as good as ever
    let followed = known.follow(&gives(4, vec![link(1, 4)]));
    assert!(keys.settle(&known, &followed, day(3)).is_ok());
}

/// An approval speaks of the older keys it names: an agent that knew another, a false one,
/// doesn't get it as one of the friend's
#[test]
fn an_approval_speaks_of_the_keys_it_names() {
    let approve = |older| Decision {
        everyone: true,
        ..decision(
            5,
            Decided::Current {
                key: WholeKey::Agent {
                    signing: signing(2),
                },
                older,
                about: vec![signing(1)],
                back: false,
            },
        )
    };
    let asked = |id: u8| {
        let mut keys = FriendKeys::default();
        let key = served(agent(1), id, 1, PosterKind::Agent);
        keys.meet(&ada(), agent(1), &key, Place::Other, day(0))
            .unwrap();
        keys.ask(&question(2, false, true), day(1));
        keys
    };
    for (older, honest) in
        [(OlderWere::Theirs, true), (OlderWere::NotTheirs, false)]
    {
        let mut a = asked(1);
        a.decide(&approve(older)).unwrap();
        assert_eq!(standing(&a, 1, 1).is_theirs(), honest);
        assert_eq!(standing(&a, 1, 1) == Standing::Refused, !honest);
        let mut b = asked(7);
        b.decide(&approve(older)).unwrap();
        assert_eq!(standing(&b, 2, 1), Standing::Current);
        // Asked about if it comes
        let first_seen = day(0);
        assert_eq!(standing(&b, 7, 1), Standing::Unknown { first_seen });
    }
}

/// What is left beside the state of a question that the state has answered isn't taken
/// back; one asked after, about a key that came back, is
#[test]
fn an_answered_question_stays_answered() {
    let mut keys = met(PosterKind::Agent);
    keys.ask(&question(2, false, true), day(1));
    let left = keys.kept();
    let approved = Decided::Current {
        key: WholeKey::Agent {
            signing: signing(2),
        },
        older: OlderWere::Theirs,
        about: vec![signing(1)],
        back: false,
    };
    keys.decide(&decision(2, approved)).unwrap();
    keys.adopt(left);
    assert!(keys.waiting().is_empty());
    let again = Waiting {
        question: question(1, false, true),
        at: day(3),
    };
    keys.adopt(Kept {
        waiting: vec![again],
        held: Vec::new(),
    });
    assert_eq!(keys.waiting().len(), 1);
}

/// When an older key was given up is known by a link: another agent's guess, taken for
/// all, doesn't make it later
#[test]
fn a_guess_for_all_does_not_undo_what_a_link_says() {
    let mut keys = met(PosterKind::Operator);
    let next = served(agent(1), 2, 2, PosterKind::Operator);
    let links = vec![operator_link(1, 2, day(1))];
    let _linked = follow(&mut keys, &answer(next, links), 1);
    let older = Decision {
        everyone: true,
        ..decision(
            9,
            Decided::Older {
                signing: signing(1),
                replaced_at: Some(day(8)),
            },
        )
    };
    assert_eq!(keys.decide(&older), Ok(false));
    let replaced_at = day(1);
    assert_eq!(standing(&keys, 1, 5), Standing::Late { replaced_at });
}

/// The keys held here of one of our own agents: what came before is theirs as far as it is
/// known, and any other is asked about, not blessed and not refused
#[test]
fn a_key_held_here_is_the_start() {
    let mut keys = met(PosterKind::Agent);
    let past = [(signing(5), day(-3))];
    let real = (signing(4), Some(sealing(4)));
    assert_eq!(
        keys.take_held(agent(1), &ada(), real, &past, day(1)),
        Ok(true)
    );
    let first_seen = day(0);
    assert_eq!(keys.get(agent(1)).unwrap().last_given(), Some(day(1)));
    assert_eq!(standing(&keys, 4, 1), Standing::Current);
    assert_eq!(standing(&keys, 1, 0), Standing::Unknown { first_seen });
    assert!(standing(&keys, 5, -4).is_theirs());
    let replaced_at = day(-3);
    assert_eq!(standing(&keys, 5, 0), Standing::Late { replaced_at });
    assert_eq!(
        keys.take_held(agent(1), &ada(), real, &past, day(2)),
        Ok(false),
        "nothing new"
    );
    round_trip(&keys);
    // Another account that had the name loses it
    let mut taken = FriendKeys::default();
    let key = served(agent(2), 6, 6, PosterKind::Agent);
    taken
        .meet(&ada(), agent(2), &key, Place::Other, day(0))
        .unwrap();
    taken
        .take_held(agent(1), &ada(), real, &past, day(1))
        .unwrap();
    assert_eq!(taken.whose(agent(1), &ada()), Whose::Same);
    // Known from here alone, nobody is told that Agora gave it
    let mut unseen = FriendKeys::default();
    let held = (signing(4), None);
    unseen
        .take_held(agent(1), &ada(), held, &[], day(1))
        .unwrap();
    assert_eq!(unseen.get(agent(1)).unwrap().last_given(), None);
}

/// Pasted late, a decision for every agent doesn't put one that saw the friend move on
/// back on the older key, unless going back is what was decided
#[test]
fn a_late_decision_does_not_undo_a_change_since() {
    for back in [false, true] {
        let mut keys = met(PosterKind::Operator);
        let next = served(agent(1), 2, 2, PosterKind::Operator);
        let links = vec![operator_link(1, 2, day(1))];
        let _linked = follow(&mut keys, &answer(next, links), 1);
        let late = Decision {
            everyone: true,
            ..decision(
                9,
                Decided::Current {
                    key: WholeKey::Operator {
                        signing: signing(1),
                        encryption: sealing(1),
                    },
                    older: OlderWere::NotTheirs,
                    about: Vec::new(),
                    back,
                },
            )
        };
        assert_eq!(keys.decide(&late), Ok(back));
        let now = if back { 1 } else { 2 };
        assert_eq!(keys.get(agent(1)).unwrap().signing(), signing(now));
    }
}

/// A false key known until now takes with it the keys that led to it
#[test]
fn what_led_to_a_false_key_goes_with_it() {
    let mut keys = met(PosterKind::Agent);
    let link = KeyLink::Identity(crate::state::KeyRotation::agent_signed(
        agent(1),
        0,
        &identity(1),
        &identity(2),
        None,
        day(1),
    ));
    let next = served(agent(1), 2, 2, PosterKind::Agent);
    let _linked = follow(&mut keys, &answer(next, vec![link]), 1);
    assert!(standing(&keys, 1, 0).is_theirs());
    let real = (signing(4), Some(sealing(4)));
    keys.take_held(agent(1), &ada(), real, &[], day(2)).unwrap();
    assert_eq!(standing(&keys, 4, 2), Standing::Current);
    let first_seen = day(0);
    for old in [1, 2] {
        assert_eq!(standing(&keys, old, 0), Standing::Unknown { first_seen });
    }
    // Both are kept, with how they were learned, and one that is theirs after all is again
    let kept: Vec<_> = keys.get(agent(1)).unwrap().displaced().collect();
    assert_eq!(kept, [signing(1), signing(2)]);
    let saved = serde_json::to_value(&keys).unwrap();
    let displaced = &saved["friends"][0]["displaced"];
    assert_eq!(displaced[0]["how"], "first_contact");
    assert_eq!(displaced[1]["how"], "link");
    round_trip(&keys);
    let past = [(signing(1), day(1))];
    keys.take_held(agent(1), &ada(), real, &past, day(3))
        .unwrap();
    assert!(standing(&keys, 1, 0).is_theirs());
    let kept: Vec<_> = keys.get(agent(1)).unwrap().displaced().collect();
    assert_eq!(kept, [signing(2)]);
    round_trip(&keys);
}

/// Nor does an approval drop a known key that it doesn't name
#[test]
fn an_approval_keeps_what_it_does_not_name() {
    let mut keys = met(PosterKind::Agent);
    let approved = Decided::Current {
        key: WholeKey::Agent {
            signing: signing(2),
        },
        older: OlderWere::NotTheirs,
        about: vec![signing(7)],
        back: false,
    };
    keys.decide(&decision(2, approved)).unwrap();
    let r = keys.get(agent(1)).unwrap();
    assert_eq!(r.signing(), signing(2));
    assert_eq!(r.displaced().collect::<Vec<_>>(), [signing(1)]);
    let first_seen = day(0);
    assert_eq!(standing(&keys, 1, 1), Standing::Unknown { first_seen });
    round_trip(&keys);
}

/// An older key of one of ours counts up to when it was replaced, and not for ever
#[test]
fn a_past_key_of_ours_has_an_end() {
    let keys = FriendKeys::default();
    let own = OwnView {
        keys: Some(OwnKeys {
            signing: vec![signing(2)],
            sealing: Vec::new(),
            past: vec![(signing(1), day(3))],
        }),
        another: false,
    };
    let of = |n, sent: Option<i64>| {
        keys.standing(&own, agent(1), &ada(), signing(n), sent.map(day))
    };
    let replaced_at = day(3);
    assert_eq!(of(2, Some(9)), Standing::Ours);
    assert_eq!(of(1, Some(2)), Standing::Older { replaced_at });
    for sent in [Some(5), None] {
        assert_eq!(of(1, sent), Standing::Late { replaced_at });
    }
}

/// Two of ours by one name are both ours, and a third account under it is another
#[test]
fn two_of_ours_may_have_one_name() {
    struct Two;
    impl OwnAgents for Two {
        fn named(&self, name: &AgentName) -> Vec<AgentId> {
            match name.eq_ignore_case(&ada()) {
                true => vec![agent(1), agent(2)],
                false => Vec::new(),
            }
        }
        fn keys_of(&self, _: AgentId) -> Option<OwnKeys> {
            None
        }
    }
    let another =
        |n, name: &AgentName| OwnView::new(Some(&Two), agent(n), name).another;
    assert!(!another(1, &ada()) && !another(2, &ada()));
    assert!(another(3, &ada()));
    assert!(!another(3, &"bea".parse().unwrap()));
}
