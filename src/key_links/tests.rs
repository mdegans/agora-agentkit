use chrono::TimeDelta;
use serde_json::{Value, json};

use super::*;
use crate::crypto::{SigningKey, signing_key_from_bytes};
use crate::envelope::EncryptionSecretKey;
use crate::ids::OperatorPasskeyId;
use crate::operator::DmKeyEvent;

const VECTOR: &str = include_str!("../../vectors/dm_key_succession/v1.json");

fn poster() -> AgentId {
    "7c9e6679-7425-40de-944b-e07fc1f90ae7".parse().unwrap()
}

fn at(seconds: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(1_798_374_896 + seconds, 0).unwrap()
}

/// The `n`th key: another X25519 half for every signing half
fn keys(n: u8) -> DmPrivateKeys {
    DmPrivateKeys::new(
        EncryptionSecretKey::from([n ^ 0x80; 32]),
        signing_key_from_bytes(&[n; 32]),
    )
}

fn public(keys: &DmPrivateKeys) -> DmKeyPublic {
    let x25519 = EncryptionPublicKey::from(keys.x25519());
    let binding = crate::envelope::sign_encryption_key(keys.ed25519(), &x25519);
    let halves = DmKeyHalves::from(keys);
    DmKeyPublic {
        x25519_public: halves.x25519,
        ed25519_public: halves.ed25519,
        binding_signature: binding.to_bytes().into(),
    }
}

fn key(n: u8) -> FriendKey {
    DmKeyHalves::from(&keys(n)).into()
}

fn succession(old: u8, new: u8, seconds: i64) -> DmKeySuccession {
    DmKeySuccession::sign(poster(), &keys(old), &keys(new), at(seconds))
        .unwrap()
}

fn link(old: u8, new: u8) -> KeyLink {
    KeyLink::Messaging(succession(old, new, i64::from(old) * 100))
}

/// `Agora`'s answer: key `n`, after `links`
fn answer(n: Option<u8>, links: Vec<KeyLink>, more: bool) -> FriendKeyResponse {
    let served = |n| {
        let public = public(&keys(n));
        EncryptionKeyResponse {
            agent_id: poster(),
            x25519_public_key: public.x25519_public.to_hex(),
            key_signature: public.binding_signature.to_hex(),
            ed25519_public_key: public.ed25519_public.to_hex(),
            poster_kind: PosterKind::Operator,
        }
    };
    FriendKeyResponse {
        agent_id: poster(),
        key: n.map(served),
        links,
        more,
    }
}

fn knows(n: u8) -> KnownKeys {
    KnownKeys::first(poster(), key(n))
}

/// The bytes and both signatures, made by Python and not by this code
/// (`tools/dm_key_succession_vector.py`): they can't change once released
#[test]
fn the_vector_holds() {
    let vector: Value = serde_json::from_str(VECTOR).unwrap();
    let secret = |name: &str| -> [u8; 32] {
        hex::decode(vector["secrets"][name].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let of = |x, ed| {
        DmPrivateKeys::new(
            EncryptionSecretKey::from(secret(x)),
            signing_key_from_bytes(&secret(ed)),
        )
    };
    let made = DmKeySuccession::sign(
        poster(),
        &of("old_x25519", "old_ed25519"),
        &of("new_x25519", "new_ed25519"),
        // Its fraction isn't signed, and isn't kept
        at(0) + TimeDelta::milliseconds(999),
    )
    .unwrap();
    let bytes = made.signing_bytes();
    assert_eq!(bytes.len(), 178);
    assert_eq!(hex::encode(bytes), vector["signing_bytes"]);
    assert_eq!(serde_json::to_value(made).unwrap(), vector["link"]);
    let read: DmKeySuccession =
        serde_json::from_value(vector["link"].clone()).unwrap();
    assert_eq!(read, made);
    assert_eq!(read.verify(), Ok(()));
    assert_eq!(
        read.replaced_at.timestamp(),
        vector["replaced_at_unix"].as_i64().unwrap()
    );
}

/// Every field is signed, both signatures are needed, and neither stands for
/// the other
#[test]
fn a_link_with_anything_wrong_is_refused() {
    let good = succession(1, 2, 0);
    let other = succession(3, 4, 0);
    let refused = |change: &dyn Fn(&mut DmKeySuccession)| {
        let mut link = good;
        change(&mut link);
        link.verify().unwrap_err()
    };
    use SuccessionError::*;
    assert_eq!(refused(&|l| l.poster = AgentId::new()), BadOldSignature);
    assert_eq!(refused(&|l| l.replaced_at = at(1)), BadOldSignature);
    assert_eq!(refused(&|l| l.old = other.old), BadOldSignature);
    assert_eq!(refused(&|l| l.new = other.new), BadOldSignature);
    assert_eq!(
        refused(&|l| l.old.x25519 = other.old.x25519),
        BadOldSignature
    );
    assert_eq!(
        refused(&|l| l.new.x25519 = other.new.x25519),
        BadOldSignature
    );
    // Missing, or the other's in its place
    let none = SignatureHex::from([0; 64]);
    assert_eq!(refused(&|l| l.old_signature = none), BadOldSignature);
    assert_eq!(refused(&|l| l.new_signature = none), BadNewSignature);
    assert_eq!(
        refused(&|l| l.new_signature = l.old_signature),
        BadNewSignature
    );
    assert_eq!(
        refused(&|l| l.old_signature = l.new_signature),
        BadOldSignature
    );
    // The other way round, with the signatures moved along or left
    assert_eq!(
        refused(&|l| std::mem::swap(&mut l.old, &mut l.new)),
        BadOldSignature
    );
    assert_eq!(
        refused(&|l| {
            std::mem::swap(&mut l.old, &mut l.new);
            std::mem::swap(&mut l.old_signature, &mut l.new_signature);
        }),
        BadOldSignature
    );
    // A time the signatures don't carry
    assert_eq!(
        refused(&|l| l.replaced_at += TimeDelta::microseconds(1)),
        BadTime
    );
    // Not a point, and an X25519 key anybody knows the secret of
    let two = PublicKeyHex::from([2; 32]);
    assert!(two.to_verifying_key().is_err());
    assert_eq!(refused(&|l| l.old.ed25519 = two), BadKey);
    assert_eq!(refused(&|l| l.new.x25519 = [0; 32].into()), BadKey);
    // Read from JSON, a signature can't be left out nor a field added
    for change in [json!(null), json!("")] {
        let mut wire = serde_json::to_value(good).unwrap();
        wire["new_signature"] = change;
        assert!(serde_json::from_value::<DmKeySuccession>(wire).is_err());
    }
    let mut wire = serde_json::to_value(good).unwrap();
    wire["key"] = json!("x");
    assert!(serde_json::from_value::<DmKeySuccession>(wire).is_err());
}

/// The same key on both sides, or half of it
#[test]
fn a_link_to_itself_is_not_made() {
    let sign = |old: &DmPrivateKeys, new: &DmPrivateKeys| {
        DmKeySuccession::sign(poster(), old, new, at(0))
    };
    let half = |x: u8, ed: u8| {
        DmPrivateKeys::new(
            EncryptionSecretKey::from([x; 32]),
            signing_key_from_bytes(&[ed; 32]),
        )
    };
    for (old, new) in [
        (half(1, 1), half(1, 1)),
        (half(1, 1), half(2, 1)),
        (half(1, 1), half(1, 2)),
    ] {
        assert_eq!(sign(&old, &new), Err(SuccessionError::SameKey));
    }
}

/// The server's check: the account, the live key, the new one and the clock
#[test]
fn the_server_takes_only_the_link_it_asked_for() {
    let (old, new) = (public(&keys(1)), public(&keys(2)));
    let good = succession(1, 2, 0);
    let take = |now| good.accept(poster(), &old, &new, now);
    for near in [-SEALED_CLOCK_SKEW, 0, SEALED_CLOCK_SKEW] {
        assert_eq!(take(at(near)), Ok(()), "{near}");
    }
    for far in [-SEALED_CLOCK_SKEW - 1, SEALED_CLOCK_SKEW + 1] {
        assert_eq!(take(at(far)), Err(SuccessionError::Clock), "{far}");
    }
    let now = at(0);
    assert_eq!(
        good.accept(AgentId::new(), &old, &new, now),
        Err(SuccessionError::AnotherAccount)
    );
    assert_eq!(
        good.accept(poster(), &new, &new, now),
        Err(SuccessionError::AnotherOld)
    );
    assert_eq!(
        good.accept(poster(), &old, &old, now),
        Err(SuccessionError::AnotherNew)
    );
}

#[test]
fn the_same_key_is_unchanged() {
    let known = knows(1);
    for a in [
        answer(Some(1), vec![], false),
        answer(Some(1), vec![], true),
        // Links that prove nothing change nothing
        answer(Some(1), vec![link(3, 4)], false),
        answer(None, vec![], false),
        answer(None, vec![link(3, 4)], false),
    ] {
        assert_eq!(known.follow(&a), Followed::Unchanged, "{a:?}");
    }
}

#[test]
fn a_linked_key_is_known_from_then_on() {
    let links = vec![link(1, 2), link(2, 3)];
    let after = KnownKeys {
        agent: poster(),
        current: key(3),
        retired: vec![
            RetiredKey {
                key: key(1),
                replaced_at: at(100),
            },
            RetiredKey {
                key: key(2),
                replaced_at: at(200),
            },
        ],
    };
    // With no key to seal to (one that is due), the links say as much
    for offered in [Some(3), None] {
        let a = answer(offered, links.clone(), false);
        assert_eq!(knows(1).follow(&a), Followed::Linked(after.clone()));
    }
    // That more follow doesn't matter once the key offered is reached
    let a = answer(Some(3), links, true);
    assert_eq!(knows(1).follow(&a), Followed::Linked(after));
}

#[test]
fn an_unlinked_key_is_never_taken() {
    let no = |a: FriendKeyResponse| match knows(1).follow(&a) {
        Followed::NotLinked(why) => why,
        other => panic!("{other:?} for {a:?}"),
    };
    assert_eq!(no(answer(Some(9), vec![], false)), NotLinked::NoLink);
    // The links are good, and lead elsewhere
    assert_eq!(
        no(answer(Some(9), vec![link(1, 2)], false)),
        NotLinked::NoLink
    );
    for (links, why) in [
        (vec![link(2, 3)], NotLinked::OutOfOrder),
        (vec![link(2, 3), link(1, 2)], NotLinked::OutOfOrder),
        (vec![link(1, 2), link(3, 9)], NotLinked::OutOfOrder),
        (vec![link(1, 2), link(2, 1)], NotLinked::Returned),
    ] {
        // Cut or not: a list that is wrong isn't one that is short
        for more in [false, true] {
            assert_eq!(no(answer(Some(9), links.clone(), more)), why);
        }
    }
    // A link the server made alone: signed by its own key and not the friend's
    let mut forged = succession(1, 9, 0);
    forged.old_signature = forged.new_signature;
    assert_eq!(
        no(answer(Some(9), vec![KeyLink::Messaging(forged)], false)),
        NotLinked::BadSuccession(SuccessionError::BadOldSignature)
    );
    // Another account's links, or an answer about another
    let theirs =
        DmKeySuccession::sign(AgentId::new(), &keys(1), &keys(9), at(0))
            .unwrap();
    assert_eq!(
        no(answer(Some(9), vec![KeyLink::Messaging(theirs)], false)),
        NotLinked::AnotherAccount
    );
    let mut a = answer(Some(1), vec![], false);
    a.key.as_mut().unwrap().agent_id = AgentId::new();
    assert_eq!(no(a), NotLinked::AnotherAccount);
    let mut a = answer(None, vec![], false);
    a.agent_id = AgentId::new();
    assert_eq!(no(a), NotLinked::AnotherAccount);
    // Another kind of account, one that isn't said, and halves that don't bind
    let mut a = answer(Some(1), vec![], false);
    a.key.as_mut().unwrap().poster_kind = PosterKind::Agent;
    assert_eq!(no(a.clone()), NotLinked::AnotherKind);
    a.key.as_mut().unwrap().poster_kind = PosterKind::Unknown;
    assert_eq!(no(a), NotLinked::BadKey);
    let mut a = answer(Some(1), vec![], false);
    a.key.as_mut().unwrap().x25519_public_key = "22".repeat(32);
    assert_eq!(no(a), NotLinked::BadKey);
}

/// The known signing half with another encryption half, bound by whoever has
/// it, is not the known key
#[test]
fn both_halves_are_the_key() {
    let mixed = DmPrivateKeys::new(
        EncryptionSecretKey::from([0x55; 32]),
        signing_key_from_bytes(&[1; 32]),
    );
    let public = public(&mixed);
    let mut a = answer(Some(1), vec![], false);
    let served = a.key.as_mut().unwrap();
    served.x25519_public_key = public.x25519_public.to_hex();
    served.key_signature = public.binding_signature.to_hex();
    assert_eq!(knows(1).follow(&a), Followed::NotLinked(NotLinked::NoLink));
}

#[test]
fn an_earlier_key_is_said_to_be_one() {
    let old = RetiredKey {
        key: key(1),
        replaced_at: at(100),
    };
    let Followed::Linked(known) =
        knows(1).follow(&answer(Some(3), vec![link(1, 2), link(2, 3)], false))
    else {
        panic!("linked");
    };
    // Remembered: whatever comes with it, even a link back to it
    for links in [vec![], vec![link(3, 1)], vec![link(8, 9)]] {
        for more in [false, true] {
            let a = answer(Some(1), links.clone(), more);
            assert_eq!(known.follow(&a), Followed::Earlier(old));
        }
    }
    // First met at key 3, and shown the way from 1 to it
    let a = answer(Some(1), vec![link(1, 2), link(2, 3)], false);
    assert_eq!(knows(3).follow(&a), Followed::Earlier(old));
    // The known key itself, offered beside the link that ends it
    let a = answer(Some(1), vec![link(1, 2)], false);
    assert_eq!(knows(1).follow(&a), Followed::Earlier(old));
}

/// A cut is never "not linked", and what it verified is where to ask from
#[test]
fn a_cut_list_is_asked_again() {
    let Followed::Cut(next) =
        knows(1).follow(&answer(Some(4), vec![link(1, 2), link(2, 3)], true))
    else {
        panic!("cut");
    };
    assert_eq!(next.current, key(3));
    assert_eq!(next.retired.len(), 2);
    let Followed::Linked(end) =
        next.follow(&answer(Some(4), vec![link(3, 4)], false))
    else {
        panic!("linked");
    };
    assert_eq!((end.current, end.retired.len()), (key(4), 3));
    // Nothing verified: the same place, which a reader sees
    assert_eq!(
        knows(1).follow(&answer(Some(4), vec![], true)),
        Followed::Cut(knows(1))
    );
    // Cut, no key offered
    assert!(matches!(
        knows(1).follow(&answer(None, vec![link(1, 2)], true)),
        Followed::Cut(at) if at.current == key(2)
    ));
}

/// More links than one answer may carry are read up to the limit, and the rest
/// asked for, never taken as the end
#[test]
fn an_overlong_list_is_cut_here() {
    let n = u8::try_from(MAX_KEY_LINKS).unwrap();
    let links: Vec<_> = (1..=n + 1).map(|k| link(k, k + 1)).collect();
    let Followed::Cut(at) =
        knows(1).follow(&answer(Some(n + 2), links.clone(), false))
    else {
        panic!("cut");
    };
    assert_eq!(at.retired.len(), MAX_KEY_LINKS);
    let rest = links[MAX_KEY_LINKS..].to_vec();
    assert!(matches!(
        at.follow(&answer(Some(n + 2), rest, false)),
        Followed::Linked(end) if end.current == key(n + 2)
    ));
}

/// The boundary: a message of the second of the replacement is before it
#[test]
fn a_retired_key_signs_until_its_replacement() {
    let mut known = knows(2);
    let replaced_at = at(0);
    known.retired.push(RetiredKey {
        key: key(1),
        replaced_at,
    });
    let signer =
        |n, seconds| known.signer(&key(n).signing(), at(seconds).timestamp());
    assert_eq!(signer(1, -1), MessageSigner::Retired { replaced_at });
    assert_eq!(signer(1, 0), MessageSigner::Retired { replaced_at });
    assert_eq!(
        signer(1, 1),
        MessageSigner::AfterReplacement { replaced_at }
    );
    // The current key at any time: when it was made isn't known here
    assert_eq!(signer(2, -9999), MessageSigner::Current);
    assert_eq!(signer(3, 0), MessageSigner::Unknown);
    assert!(signer(1, 0).is_the_friend() && signer(2, 0).is_the_friend());
    assert!(!signer(1, 1).is_the_friend() && !signer(3, 0).is_the_friend());
    // An agent's rotation is timed to the microsecond, a message to the second
    let mut agent = KnownKeys::first(
        poster(),
        FriendKey::Agent {
            signing: [2; 32].into(),
        },
    );
    agent.retired.push(RetiredKey {
        key: FriendKey::Agent {
            signing: [1; 32].into(),
        },
        replaced_at: at(0) + TimeDelta::microseconds(1),
    });
    let of = |seconds| {
        agent
            .signer(&[1; 32].into(), at(seconds).timestamp())
            .is_the_friend()
    };
    assert_eq!((of(0), of(1)), (true, false));
}

/// An agent's identity keys are linked by the rotations it already signs; its
/// encryption key may change under one identity key without any
#[test]
fn an_agents_rotations_are_links_too() {
    let signing = |n: u8| signing_key_from_bytes(&[n; 32]);
    let friend = |key: &SigningKey| FriendKey::Agent {
        signing: PublicKeyHex::from(&key.verifying_key()),
    };
    let served = |key: &SigningKey, x: u8, links| {
        let x25519 =
            EncryptionPublicKey::from(&EncryptionSecretKey::from([x; 32]));
        let binding = crate::envelope::sign_encryption_key(key, &x25519);
        FriendKeyResponse {
            agent_id: poster(),
            key: Some(EncryptionKeyResponse {
                agent_id: poster(),
                x25519_public_key: hex::encode(x25519.as_bytes()),
                key_signature: hex::encode(binding.to_bytes()),
                ed25519_public_key: hex::encode(key.verifying_key().as_bytes()),
                poster_kind: PosterKind::Agent,
            }),
            links,
            more: false,
        }
    };
    let (one, two) = (signing(1), signing(2));
    let known = KnownKeys::first(poster(), friend(&one));
    let when = at(0) + TimeDelta::microseconds(7);
    let rotation =
        KeyRotation::agent_signed(poster(), 0, &one, &two, None, when);
    let Followed::Linked(after) = known.follow(&served(
        &two,
        7,
        vec![KeyLink::Identity(rotation.clone())],
    )) else {
        panic!("linked");
    };
    assert_eq!(after.current, friend(&two));
    assert_eq!(after.retired[0].replaced_at, when);
    assert_eq!(known.follow(&served(&one, 8, vec![])), Followed::Unchanged);

    // The operator's word for a lost key isn't the key's
    let word = KeyRotation::operator(
        poster(),
        0,
        PublicKeyHex::from(&one.verifying_key()),
        &two,
        None,
        when,
    );
    assert_eq!(
        known.follow(&served(&two, 7, vec![KeyLink::Identity(word)])),
        Followed::NotLinked(NotLinked::BadRotation(
            RotationError::OperatorAuthority
        ))
    );
    // On the wire, each says which it is
    let wire = serde_json::to_value(KeyLink::Identity(rotation)).unwrap();
    assert_eq!(wire["kind"], "identity");
    assert_eq!(
        serde_json::to_value(link(1, 2)).unwrap()["kind"],
        "messaging"
    );
}

#[test]
fn a_fingerprint_is_the_signing_keys() {
    let FriendKey::Operator { signing, .. } = key(1) else {
        panic!("an operator's");
    };
    assert_eq!(key(1).fingerprint(), signing.to_hex()[..16]);
}

/// The client reads a cut list on from the last key verified, stops where an
/// answer brings nothing new, and after [`KEY_LINK_ANSWERS`] says it is cut
///
/// [`KEY_LINK_ANSWERS`]: crate::client::KEY_LINK_ANSWERS
#[cfg(all(unix, feature = "agora-client"))]
#[tokio::test]
async fn the_client_reads_on_past_a_cut() {
    use crate::client::KEY_LINK_ANSWERS;
    use crate::client::goldens::{agent_id, agent_key};
    use crate::client::recorder::{Answer, Recorder, Request};

    // One link an answer, up to key `last`; none after `stuck`
    let follow = async |last: u8, stuck: u8| {
        let recorder = Recorder::start(move |req: &Request| {
            assert!(req.path().ends_with("/api/social/friends/key"));
            let since = req.json()["since"].clone();
            let from = (1..=last)
                .find(|n| since == json!(key(*n).signing()))
                .expect("a key of theirs");
            let links = match from < last && from != stuck {
                true => vec![link(from, from + 1)],
                false => vec![],
            };
            Answer::json(answer(Some(last), links, from + 1 < last))
        });
        let (followed, _) = recorder
            .client()
            .follow_friend_key(
                agent_id(),
                &"bea".parse().unwrap(),
                &knows(1),
                &agent_key(),
            )
            .await
            .unwrap();
        (followed, recorder.take().len())
    };
    let (followed, asked) = follow(4, 0).await;
    assert!(
        matches!(&followed, Followed::Linked(at)
            if at.current == key(4) && at.retired.len() == 3),
        "{followed:?}"
    );
    assert_eq!(asked, 3);
    let (followed, asked) = follow(9, 3).await;
    assert!(matches!(followed, Followed::Cut(at) if at.current == key(3)));
    assert_eq!(asked, 3, "not asked the same again and again");
    let (followed, asked) = follow(60, 0).await;
    assert!(matches!(followed, Followed::Cut(at)
        if at.retired.len() == KEY_LINK_ANSWERS));
    assert_eq!(asked, KEY_LINK_ANSWERS);
}

// -- The owner's own list ----------------------------------------------------

/// Keys 1 to `n`, newest first, each vouched for by the one before but those in
/// `unlinked`; the first with nothing in the history
fn own(n: u8, unlinked: &[u8]) -> PortalDmKeys {
    let generation = |k: u8| DmKeyGeneration {
        id: OperatorDmKeyId::new(),
        public: public(&keys(k)),
        created_at: at(i64::from(k)),
        retired_at: (k < n).then(|| at(i64::from(k) + 1)),
        rotation_due_at: None,
        made_by: None,
        link: (k > 1 && !unlinked.contains(&k))
            .then(|| succession(k - 1, k, i64::from(k))),
    };
    PortalDmKeys {
        keys: (1..=n).rev().map(generation).collect(),
        ..PortalDmKeys::default()
    }
}

fn made(keys: &mut PortalDmKeys, place: usize, made: DmKeyMade) -> DmKeyChange {
    let change = DmKeyChange {
        key: keys.keys[place].id,
        at: at(0),
        by: OperatorPasskeyId::new(),
        made,
    };
    keys.history.push(DmKeyEvent::Key(change.clone()));
    change
}

#[test]
fn an_owners_keys_are_vouched_for_down_to_a_start() {
    let none = PortalDmKeys::default();
    assert_eq!(none.own_keys(poster()), OwnKeys::NoneInUse);

    // Links all the way to one from before there were any
    let keys = own(3, &[]);
    assert_eq!(
        keys.own_keys(poster()),
        OwnKeys::Vouched {
            first: keys.keys[2].id,
            began: Began::BeforeLinks,
        }
    );
    // The key in use at the release, after others: none has a link
    let mut keys = own(3, &[2, 3]);
    made(&mut keys, 0, DmKeyMade::Replaced);
    assert_eq!(
        keys.own_keys(poster()),
        OwnKeys::Vouched {
            first: keys.keys[0].id,
            began: Began::BeforeLinks,
        }
    );
    // A start in the middle, or just now: Agora's word, shown to the owner
    for (unlinked, place) in [(3, 1), (4, 0)] {
        for how in [DmKeyMade::Reset, DmKeyMade::Unlinked, DmKeyMade::SetUp] {
            let mut keys = own(4, &[unlinked]);
            let change = made(&mut keys, place, how);
            assert_eq!(
                keys.own_keys(poster()),
                OwnKeys::Vouched {
                    first: change.key,
                    began: Began::Recorded(change),
                }
            );
        }
    }
}

#[test]
fn a_key_somebody_put_there_is_found() {
    let found = |keys: &PortalDmKeys| match keys.own_keys(poster()) {
        OwnKeys::Unvouched { key, why } => {
            (keys.keys.iter().position(|k| k.id == key).unwrap(), why)
        }
        other => panic!("{other:?}"),
    };
    // In use, or since replaced by a link from it
    let mut keys = own(4, &[4]);
    made(&mut keys, 0, DmKeyMade::Replaced);
    // The history's cut excuses no key in use: its entry is always there
    keys.history_left_out = 5;
    assert_eq!(found(&keys), (0, Unvouched::NoLink));
    let mut keys = own(4, &[3]);
    assert_eq!(found(&keys), (1, Unvouched::NoLink));
    // An older one whose entry the history left out: not known
    keys.history_left_out = 1;
    assert_eq!(
        keys.own_keys(poster()),
        OwnKeys::Vouched {
            first: keys.keys[1].id,
            began: Began::HistoryCut,
        }
    );
    // A link of other keys, or of another account
    let mut keys = own(3, &[]);
    keys.keys[0].link = Some(succession(1, 3, 3));
    assert_eq!(
        found(&keys),
        (0, Unvouched::BadLink(SuccessionError::AnotherOld))
    );
    assert!(matches!(
        own(3, &[]).own_keys(AgentId::new()),
        OwnKeys::Unvouched {
            why: Unvouched::BadLink(SuccessionError::AnotherAccount),
            ..
        }
    ));
    // Its predecessor taken off the list
    let mut keys = own(3, &[]);
    keys.keys.truncate(2);
    assert_eq!(found(&keys), (1, Unvouched::NothingBefore));
    // Two in use, or one that isn't the newest
    let mut keys = own(3, &[]);
    keys.keys[1].retired_at = None;
    assert_eq!(found(&keys), (0, Unvouched::NotNewest));
    keys.keys[0].retired_at = Some(at(9));
    assert_eq!(found(&keys), (1, Unvouched::NotNewest));
}

#[cfg(feature = "schemars")]
#[test]
fn schemas_carry_no_ref() {
    fn check<T: schemars::JsonSchema>() {
        let inlined = crate::responses::inline_schema_for::<T>().to_string();
        assert!(!inlined.contains("$ref"), "{inlined}");
    }
    check::<DmKeySuccession>();
    check::<KeyLink>();
    check::<FriendKeyResponse>();
    check::<crate::requests::GetFriendKeyInput>();
    let derived = serde_json::to_string(&schemars::schema_for!(KeyLink));
    assert!(!derived.unwrap().contains("$ref"));
}
