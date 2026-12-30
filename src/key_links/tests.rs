use chrono::TimeDelta;
use serde_json::{Value, json};

use super::*;
use crate::crypto::signing_key_from_bytes;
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

fn served(n: u8) -> EncryptionKeyResponse {
    let public = public(&keys(n));
    EncryptionKeyResponse {
        agent_id: poster(),
        x25519_public_key: public.x25519_public.to_hex(),
        key_signature: public.binding_signature.to_hex(),
        ed25519_public_key: public.ed25519_public.to_hex(),
        poster_kind: PosterKind::Operator,
    }
}

/// Agora's answer: key `n`, after `links`
fn answer(n: Option<u8>, links: Vec<KeyLink>, more: bool) -> FriendKeyResponse {
    FriendKeyResponse {
        agent_id: poster(),
        key: n.map(served),
        links,
        more,
    }
}

fn knows(n: u8) -> KnownKeys {
    KnownKeys::first(poster(), &served(n)).unwrap()
}

/// What a reader that first met key `first` knows once it saw every
/// replacement up to `last`
fn followed_to(first: u8, last: u8) -> KnownKeys {
    KnownKeys {
        current: key(last),
        retired: (first..last)
            .map(|n| RetiredKey::new(key(n), at(i64::from(n) * 100)))
            .collect(),
        ..knows(first)
    }
}

/// Key `n`'s encryption half, as an answer gives it to seal to
fn half(n: u8) -> SealTo {
    SealTo::Known(DmKeyHalves::from(&keys(n)).x25519)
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
    ] {
        assert_eq!(
            known.follow(&a),
            Followed::Unchanged(knows(1), half(1)),
            "{a:?}"
        );
    }
    let none = known.follow(&answer(None, vec![], false));
    assert_eq!(none, Followed::Unchanged(knows(1), SealTo::None));
    assert!(none.seal_to().is_none());
}

#[test]
fn a_linked_key_is_known_from_then_on() {
    let links = vec![link(1, 2), link(2, 3)];
    let after = followed_to(1, 3);
    let a = answer(Some(3), links.clone(), false);
    let linked = knows(1).follow(&a);
    assert_eq!(linked, Followed::Linked(after.clone(), half(3)));
    assert_eq!(
        linked.seal_to().unwrap(),
        EncryptionPublicKey::from(keys(3).x25519())
    );
    // With no key to seal to (one that is due), the links say as much
    let a = answer(None, links.clone(), false);
    assert_eq!(
        knows(1).follow(&a),
        Followed::Linked(after.clone(), SealTo::None)
    );
    // That more follow, or something that doesn't verify, doesn't matter once
    // the key offered is reached
    let a = answer(Some(3), links.clone(), true);
    assert_eq!(
        knows(1).follow(&a),
        Followed::Linked(after.clone(), half(3))
    );
    let a = answer(Some(3), [links, vec![link(8, 9)]].concat(), false);
    assert_eq!(knows(1).follow(&a), Followed::Linked(after, half(3)));
}

#[test]
fn an_unlinked_key_is_never_taken() {
    let no = |a: FriendKeyResponse| {
        let followed = knows(1).follow(&a);
        assert!(followed.seal_to().is_none(), "{followed:?}");
        match followed {
            // What was offered is given whole, for whoever may approve it, where it
            // is a key of theirs at all
            Followed::NotLinked {
                known,
                why,
                offered,
            } => {
                let is_one = !matches!(
                    why,
                    NotLinked::AnotherAccount
                        | NotLinked::AnotherKind
                        | NotLinked::BadKey
                );
                let key = a.key.as_ref().and_then(FriendKey::offered);
                if is_one || offered.is_some() {
                    assert_eq!(offered, key);
                }
                (known, why)
            }
            other => panic!("{other:?} for {a:?}"),
        }
    };
    let unmoved = |a, why| assert_eq!(no(a), (knows(1), why));
    unmoved(answer(Some(9), vec![], false), NotLinked::NoLink);
    // What does link is kept, whatever came after it
    let moved = |a, why| assert_eq!(no(a), (followed_to(1, 2), why));
    moved(answer(Some(9), vec![link(1, 2)], false), NotLinked::NoLink);
    // Cut or not: a list that is wrong isn't one that is short. With no key
    // offered it is still wrong
    for offered in [Some(9), None] {
        for more in [false, true] {
            unmoved(
                answer(offered, vec![link(2, 3)], more),
                NotLinked::OutOfOrder,
            );
            moved(
                answer(offered, vec![link(1, 2), link(3, 9)], more),
                NotLinked::OutOfOrder,
            );
            moved(
                answer(offered, vec![link(1, 2), link(2, 1)], more),
                NotLinked::Returned,
            );
        }
    }
    // A link the server made alone: signed by its own key and not the friend's
    let mut forged = succession(1, 9, 0);
    forged.old_signature = forged.new_signature;
    unmoved(
        answer(Some(9), vec![KeyLink::Messaging(forged)], false),
        NotLinked::BadSuccession(SuccessionError::BadOldSignature),
    );
    // Another account's links, or an answer about another
    let theirs =
        DmKeySuccession::sign(AgentId::new(), &keys(1), &keys(9), at(0))
            .unwrap();
    unmoved(
        answer(Some(9), vec![KeyLink::Messaging(theirs)], false),
        NotLinked::AnotherAccount,
    );
    let mut a = answer(Some(2), vec![link(1, 2)], false);
    a.key.as_mut().unwrap().agent_id = AgentId::new();
    moved(a, NotLinked::AnotherAccount);
    let mut a = answer(None, vec![], false);
    a.agent_id = AgentId::new();
    unmoved(a, NotLinked::AnotherAccount);
    // Another kind of account, one that isn't said, and halves that don't bind
    let mut a = answer(Some(1), vec![], false);
    a.key.as_mut().unwrap().poster_kind = PosterKind::Agent;
    unmoved(a.clone(), NotLinked::AnotherKind);
    a.key.as_mut().unwrap().poster_kind = PosterKind::Unknown;
    unmoved(a, NotLinked::BadKey);
    let mut a = answer(Some(1), vec![], false);
    a.key.as_mut().unwrap().x25519_public_key = "22".repeat(32);
    unmoved(a, NotLinked::BadKey);
}

/// A key made of the halves `x` and `ed` of two of the friend's
fn mixed(x: u8, ed: u8) -> DmPrivateKeys {
    DmPrivateKeys::new(
        EncryptionSecretKey::from([x ^ 0x80; 32]),
        signing_key_from_bytes(&[ed; 32]),
    )
}

/// The known signing half with another encryption half, bound by whoever has
/// it, is not the known key
#[test]
fn both_halves_are_the_key() {
    let public = public(&mixed(7, 1));
    let mut a = answer(Some(1), vec![], false);
    let served = a.key.as_mut().unwrap();
    served.x25519_public_key = public.x25519_public.to_hex();
    served.key_signature = public.binding_signature.to_hex();
    assert_eq!(
        knows(1).follow(&a),
        Followed::NotLinked {
            known: knows(1),
            why: NotLinked::NoLink,
            offered: a.key.as_ref().and_then(FriendKey::offered),
        }
    );
}

/// Half of a key already replaced, beside a new one, is that key come back
#[test]
fn half_a_retired_key_does_not_return() {
    for (x, ed) in [(1, 9), (9, 1)] {
        let back =
            DmKeySuccession::sign(poster(), &keys(2), &mixed(x, ed), at(200))
                .unwrap();
        assert_eq!(back.verify(), Ok(()));
        let links = vec![link(1, 2), KeyLink::Messaging(back)];
        assert_eq!(
            knows(1).follow(&answer(None, links, false)),
            Followed::NotLinked {
                known: followed_to(1, 2),
                why: NotLinked::Returned,
                offered: None,
            },
            "{x} {ed}"
        );
    }
}

#[test]
fn an_earlier_key_is_said_to_be_one() {
    let old = RetiredKey::new(key(1), at(100));
    let known = followed_to(1, 3);
    // Remembered: whatever comes with it, even a link back to it
    for links in [vec![], vec![link(3, 1)], vec![link(8, 9)]] {
        for more in [false, true] {
            let a = answer(Some(1), links.clone(), more);
            let followed = known.follow(&a);
            assert!(followed.seal_to().is_none());
            assert_eq!(
                followed,
                Followed::Earlier {
                    old,
                    known: known.clone()
                }
            );
        }
    }
    // First met at key 3, and shown the way from 1 to it. Whoever stole key 3
    // could show that of a key of theirs, so key 1 isn't one known now
    let a = answer(Some(1), vec![link(1, 2), link(2, 3)], false);
    let followed = knows(3).follow(&a);
    assert_eq!(
        followed,
        Followed::Earlier {
            old,
            known: knows(3)
        }
    );
    assert_eq!(
        followed.known().signer(&key(1).signing(), 0),
        MessageSigner::Unknown
    );
    // The known key itself, offered beside the link that ends it, whether or
    // not something bad follows: never unchanged
    for links in [vec![link(1, 2)], vec![link(1, 2), link(8, 9)]] {
        assert_eq!(
            knows(1).follow(&answer(Some(1), links, false)),
            Followed::Earlier {
                old,
                known: followed_to(1, 2)
            }
        );
    }
}

/// A cut is never "not linked", and what it verified is where to ask from
#[test]
fn a_cut_list_is_asked_again() {
    let links = vec![link(1, 2), link(2, 3)];
    let Followed::Cut(next) =
        knows(1).follow(&answer(Some(4), links.clone(), true))
    else {
        panic!("cut");
    };
    assert_eq!(next, followed_to(1, 3));
    assert_eq!(
        next.follow(&answer(Some(4), vec![link(3, 4)], false)),
        Followed::Linked(followed_to(1, 4), half(4))
    );
    // Cut, no key offered
    assert_eq!(
        knows(1).follow(&answer(None, links, true)),
        Followed::Cut(followed_to(1, 3))
    );
}

/// Links said to be there and not given: no cut, which a reader would ask about
/// again for ever, and no key to seal to
#[test]
fn links_that_are_not_given_are_no_cut() {
    for offered in [Some(4), None] {
        let followed = knows(1).follow(&answer(offered, vec![], true));
        assert_eq!(followed, Followed::Withheld(knows(1)));
        assert!(followed.seal_to().is_none());
    }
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
        Followed::Linked(end, _) if end.current == key(n + 2)
    ));
}

/// The boundary: two clocks, each within the server's allowance, one either way
#[test]
fn a_retired_key_signs_until_the_clocks_agree() {
    assert_eq!(RETIRED_KEY_GRACE, 600);
    let known = followed_to(1, 2);
    let replaced_at = at(100);
    let signer = |n, seconds: i64| {
        known.signer(&key(n).signing(), at(100 + seconds).timestamp())
    };
    for before in [-9999, 0, 1, 599, 600] {
        assert_eq!(
            signer(1, before),
            MessageSigner::Retired { replaced_at },
            "{before}"
        );
    }
    for after in [601, 9999] {
        assert_eq!(
            signer(1, after),
            MessageSigner::AfterReplacement { replaced_at },
            "{after}"
        );
    }
    // The current key at any time: when it was made isn't known here
    assert_eq!(signer(2, -9999), MessageSigner::Current);
    assert_eq!(signer(3, 0), MessageSigner::Unknown);
    assert!(signer(1, 0).is_the_friend() && signer(2, 0).is_the_friend());
    assert!(!signer(1, 601).is_the_friend() && !signer(3, 0).is_the_friend());
}

/// An agent with identity key `n` and encryption key `x`, as Agora serves it
fn agent_key(n: u8, x: u8, links: Vec<KeyLink>) -> FriendKeyResponse {
    let signing = signing_key_from_bytes(&[n; 32]);
    let x25519 = EncryptionPublicKey::from(&EncryptionSecretKey::from([x; 32]));
    let binding = crate::envelope::sign_encryption_key(&signing, &x25519);
    FriendKeyResponse {
        agent_id: poster(),
        key: Some(EncryptionKeyResponse {
            agent_id: poster(),
            x25519_public_key: hex::encode(x25519.as_bytes()),
            key_signature: hex::encode(binding.to_bytes()),
            ed25519_public_key: hex::encode(signing.verifying_key().as_bytes()),
            poster_kind: PosterKind::Agent,
        }),
        links,
        more: false,
    }
}

fn first_met(answer: &FriendKeyResponse) -> KnownKeys {
    KnownKeys::first(poster(), answer.key.as_ref().unwrap()).unwrap()
}

fn sealed(x: u8) -> PublicKeyHex {
    let public = EncryptionPublicKey::from(&EncryptionSecretKey::from([x; 32]));
    PublicKeyHex::from(*public.as_bytes())
}

/// An agent's identity keys are linked by the rotations it already signs
#[test]
fn an_agents_rotations_are_links_too() {
    let signing = |n: u8| signing_key_from_bytes(&[n; 32]);
    let friend = |n| FriendKey::Agent {
        signing: PublicKeyHex::from(&signing(n).verifying_key()),
    };
    let known = first_met(&agent_key(1, 7, vec![]));
    let when = at(0) + TimeDelta::microseconds(7);
    let rotation = KeyRotation::agent_signed(
        poster(),
        0,
        &signing(1),
        &signing(2),
        None,
        when,
    );
    let links = vec![KeyLink::Identity(rotation.clone())];
    let Followed::Linked(after, to) =
        known.follow(&agent_key(2, 7, links.clone()))
    else {
        panic!("linked");
    };
    assert_eq!(after.current, friend(2));
    assert_eq!(after.retired[0].replaced_at, when);
    assert_eq!(to, SealTo::Known(sealed(7)));
    // Timed to the microsecond, and a message to the second
    let of = |seconds| {
        after
            .signer(&friend(1).signing(), at(seconds).timestamp())
            .is_the_friend()
    };
    assert_eq!((of(600), of(601)), (true, false));
    // Both keys changed: linked, and the other said to be another
    let Followed::Linked(both, to) = known.follow(&agent_key(2, 8, links))
    else {
        panic!("linked");
    };
    assert_eq!(to, SealTo::Changed(sealed(8)));
    assert_eq!(both.sealed_to, [sealed(7)], "not taken by itself");

    // The operator's word for a lost key isn't the key's
    let word = KeyRotation::operator(
        poster(),
        0,
        friend(1).signing(),
        &signing(2),
        None,
        when,
    );
    assert_eq!(
        known.follow(&agent_key(2, 7, vec![KeyLink::Identity(word)])),
        Followed::NotLinked {
            known: known.clone(),
            why: NotLinked::BadRotation(RotationError::OperatorAuthority),
            offered: Some(friend(2)),
        }
    );
    // On the wire, each says which it is
    let wire = serde_json::to_value(KeyLink::Identity(rotation)).unwrap();
    assert_eq!(wire["kind"], "identity");
    assert_eq!(
        serde_json::to_value(link(1, 2)).unwrap()["kind"],
        "messaging"
    );
}

/// Under one identity key, another encryption key is said to be one at every
/// answer until it is accepted, and until then nothing is sealed to it and nothing
/// changes; nor is anything to an earlier one
#[test]
fn an_agents_encryption_key_is_taken_only_when_accepted() {
    let follow = |known: &mut KnownKeys, x| {
        let followed = known.follow(&agent_key(1, x, vec![]));
        let to = followed.seal_to().is_some();
        let Followed::Unchanged(after, seal) = followed else {
            panic!("{followed:?}");
        };
        // Kept after every answer, as a reader does
        *known = after;
        (seal, to)
    };
    let changed = |x| (SealTo::Changed(sealed(x)), false);
    let known_as = |x| (SealTo::Known(sealed(x)), true);
    let returned = |x| (SealTo::Returned { offered: sealed(x) }, false);

    let mut known = first_met(&agent_key(1, 8, vec![]));
    assert_eq!(known.sealed_to, [sealed(8)]);
    // A server that serves an old key once doesn't end the real one
    for _ in 0..3 {
        assert_eq!(follow(&mut known, 7), changed(7));
        assert_eq!(follow(&mut known, 8), known_as(8));
    }
    assert_eq!(known.sealed_to, [sealed(8)]);
    // Accepted, it is the one; the one before it is earlier
    known.accept_sealed_to(sealed(9)).unwrap();
    assert_eq!(follow(&mut known, 9), known_as(9));
    for _ in 0..2 {
        assert_eq!(follow(&mut known, 8), returned(8));
    }
    // A backup restored: that one accepted, and listed once
    known.accept_sealed_to(sealed(8)).unwrap();
    assert_eq!(known.sealed_to, [sealed(9), sealed(8)]);
    assert_eq!(follow(&mut known, 8), known_as(8));
    assert_eq!(follow(&mut known, 9), returned(9));
    // None was offered before
    let mut bare = KnownKeys {
        sealed_to: vec![],
        ..known.clone()
    };
    assert_eq!(follow(&mut bare, 8).0, SealTo::First(sealed(8)));
    assert_eq!(follow(&mut bare, 8), known_as(8));
    // An operator's is half of its key
    let mut operator = knows(1);
    assert_eq!(
        operator.accept_sealed_to(sealed(9)),
        Err(BadApproval::AnotherKind)
    );
    assert_eq!(
        known.accept_sealed_to([0; 32].into()),
        Err(BadApproval::BadKey)
    );
    assert_eq!(operator, knows(1));
}

/// First contact is with the account asked about
#[test]
fn a_first_key_is_the_accounts_asked_about() {
    let refused = |agent, served: &EncryptionKeyResponse| {
        KnownKeys::first(agent, served).unwrap_err()
    };
    assert_eq!(
        refused(AgentId::new(), &served(1)),
        NotLinked::AnotherAccount
    );
    let mut bad = served(1);
    bad.x25519_public_key = "22".repeat(32);
    assert_eq!(refused(poster(), &bad), NotLinked::BadKey);
}

/// The server said it refused a replacement, kept its link, and moved the reader
/// along it to a key nobody holds. The friend's own key, retired by then, is
/// approved: it is the current one, and the same link leads nowhere again
#[test]
fn an_approval_brings_a_retired_key_back() {
    let trick = answer(None, vec![link(1, 2)], false);
    let Followed::Linked(moved, _) = knows(1).follow(&trick) else {
        panic!("linked");
    };
    let own = answer(Some(1), vec![], false);
    assert!(matches!(moved.follow(&own), Followed::Earlier { .. }));
    for older in [OlderKeys::Theirs, OlderKeys::NotTheirs] {
        let mut known = moved.clone();
        known.approve(key(1), older, at(500)).unwrap();
        assert_eq!(known.current, key(1));
        assert_eq!(
            known.follow(&own),
            Followed::Unchanged(known.clone(), half(1))
        );
        assert_eq!(
            known.signer(&key(1).signing(), i64::MAX),
            MessageSigner::Current
        );
        let back = NotLinked::Returned;
        assert_eq!(
            known.follow(&trick),
            Followed::NotLinked {
                known: known.clone(),
                why: back,
                offered: None,
            }
        );
        // Offered itself, that key is an earlier one
        assert!(matches!(
            known.follow(&answer(Some(2), vec![link(1, 2)], false)),
            Followed::Earlier { old, .. } if old.signing == key(2).signing()
        ));
        // The friend's next real replacement is followed as ever
        assert!(matches!(
            known.follow(&answer(Some(3), vec![link(1, 3)], false)),
            Followed::Linked(next, _) if next.current == key(3)
        ));
        // Whether that key's messages count is what the approval said
        assert_eq!(
            known
                .signer(&key(2).signing(), at(400).timestamp())
                .is_the_friend(),
            older == OlderKeys::Theirs
        );
        // One set aside can be approved too, and the same key again is nothing
        let before = known.clone();
        known.approve(key(1), OlderKeys::Theirs, at(600)).unwrap();
        assert_eq!(known, before);
        known.approve(key(2), OlderKeys::Theirs, at(700)).unwrap();
        assert_eq!(known.current, key(2));
        assert!(known.set_aside.is_empty());
    }
}

/// A key no link leads to, approved: what the old ones signed counts only if they
/// were the friend's
#[test]
fn an_approval_says_whose_the_older_keys_were() {
    let dated = at(150).timestamp();
    let counts = |known: &KnownKeys, n| {
        known.signer(&key(n).signing(), dated).is_the_friend()
    };
    for older in [OlderKeys::Theirs, OlderKeys::NotTheirs] {
        let mut known = followed_to(1, 2);
        known.approve(key(9), older, at(500)).unwrap();
        let theirs = older == OlderKeys::Theirs;
        assert_eq!(known.current, key(9));
        assert_eq!((counts(&known, 1), counts(&known, 2)), (theirs, theirs));
        for old in [1, 2] {
            assert!(matches!(
                known.follow(&answer(Some(old), vec![], false)),
                Followed::Earlier { .. }
            ));
        }
    }
}

/// The last key's messages count for as long after an approval as after a link, and
/// a set-aside one's not at all, which reads as decided and not as unknown
#[test]
fn an_approval_ends_the_older_keys() {
    let end = at(500).timestamp() + RETIRED_KEY_GRACE;
    let mut known = followed_to(1, 2);
    known.approve(key(9), OlderKeys::Theirs, at(500)).unwrap();
    let last = key(2).signing();
    let until = at(500);
    assert_eq!(
        known.signer(&last, end),
        MessageSigner::Retired { replaced_at: until }
    );
    assert_eq!(
        known.signer(&last, end + 1),
        MessageSigner::AfterReplacement { replaced_at: until }
    );
    let mut known = followed_to(1, 2);
    known
        .approve(key(9), OlderKeys::NotTheirs, at(500))
        .unwrap();
    for n in [1, 2] {
        let signer = known.signer(&key(n).signing(), 0);
        assert_eq!(signer, MessageSigner::SetAside);
        assert!(!signer.is_the_friend());
    }
    assert_eq!(known.signer(&key(7).signing(), 0), MessageSigner::Unknown);
}

/// A key from before the reader knew the friend, and one set aside by mistake, are
/// taken as older ones by themselves: the current key stays, and a time known for one
/// isn't lost
#[test]
fn an_older_key_is_approved_without_becoming_the_current_one() {
    let mut known = followed_to(3, 4);
    let old = key(1).signing();
    assert_eq!(known.signer(&old, 0), MessageSigner::Unknown);
    known.approve_older(old, Some(at(200))).unwrap();
    assert_eq!(known.current, key(4));
    let end = at(200).timestamp() + RETIRED_KEY_GRACE;
    assert!(known.signer(&old, end).is_the_friend());
    assert!(!known.signer(&old, end + 1).is_the_friend());
    // The time known stays unless another is given, and is needed once
    let once = known.clone();
    known.approve_older(old, None).unwrap();
    assert_eq!(known, once);
    let stranger = key(8).signing();
    assert_eq!(
        known.approve_older(stranger, None),
        Err(BadApproval::NoTime)
    );
    // Nothing leads back to it, and offered it is an earlier one
    let own = answer(Some(4), vec![], false);
    assert_eq!(
        known.follow(&own),
        Followed::Unchanged(known.clone(), half(4))
    );
    for links in [vec![], vec![link(4, 1)]] {
        assert!(matches!(
            known.follow(&answer(Some(1), links, false)),
            Followed::Earlier { old: said, .. } if said.signing == old
        ));
    }

    // One of two set aside together: the other stays there
    let mut known = followed_to(1, 3);
    known
        .approve(key(9), OlderKeys::NotTheirs, at(900))
        .unwrap();
    known.approve_older(old, None).unwrap();
    let was = MessageSigner::Retired {
        replaced_at: at(100),
    };
    assert_eq!(known.signer(&old, at(50).timestamp()), was, "its own time");
    assert_eq!(known.signer(&key(2).signing(), 0), MessageSigner::SetAside);
    assert_eq!(known.set_aside.len(), 2);
    // It can be the current one again, whole
    known.approve(key(1), OlderKeys::Theirs, at(950)).unwrap();
    assert_eq!(known.current, key(1));
    assert!(known.retired.iter().all(|r| r.signing != old));
}

/// An approval that would contradict what is known changes nothing: the current key
/// as an older one, one of another kind, one nobody can use, or half of a known key,
/// which could show the very fingerprint that was compared
#[test]
fn an_approval_that_contradicts_is_refused() {
    let before = followed_to(1, 2);
    let refused = |key: FriendKey| {
        let mut known = before.clone();
        let why = known.approve(key, OlderKeys::NotTheirs, at(500));
        assert_eq!(known, before);
        why.unwrap_err()
    };
    for (x, ed) in [(7, 2), (7, 1), (1, 2)] {
        let half: FriendKey = DmKeyHalves::from(&mixed(x, ed)).into();
        assert_eq!(refused(half), BadApproval::HalfKnown, "{x} {ed}");
    }
    let signing = key(9).signing();
    assert_eq!(
        refused(FriendKey::Agent { signing }),
        BadApproval::AnotherKind
    );
    let encryption = [0; 32].into();
    assert_eq!(
        refused(FriendKey::Operator {
            signing,
            encryption
        }),
        BadApproval::BadKey
    );
    // A signing half that is no point on the curve, whole or as an older one
    let mut nobody = [0; 32];
    nobody[0] = 2;
    assert!(PublicKeyHex::from(nobody).to_verifying_key().is_err());
    assert_eq!(
        refused(FriendKey::Operator {
            signing: nobody.into(),
            encryption: DmKeyHalves::from(&keys(9)).x25519
        }),
        BadApproval::BadKey
    );
    let mut known = before.clone();
    assert_eq!(
        known.approve_older(nobody.into(), Some(at(0))),
        Err(BadApproval::BadKey)
    );
    assert_eq!(
        known.approve_older(key(2).signing(), Some(at(0))),
        Err(BadApproval::Current)
    );
    assert_eq!(known, before);
}

/// The server met the reader with a signing key of its own over the friend's real
/// encryption half: what is sent opens for the friend, so nothing looks wrong. The
/// friend's real key can still be approved over it, and works from then on
#[test]
fn a_false_first_key_is_put_right() {
    let false_key: FriendKey = DmKeyHalves::from(&mixed(1, 7)).into();
    let met = KnownKeys {
        current: false_key,
        ..knows(1)
    };
    let own = answer(Some(1), vec![], false);
    let Followed::NotLinked { offered, .. } = met.follow(&own) else {
        panic!("not the friend's");
    };
    assert_eq!(offered, Some(key(1)));
    for older in [OlderKeys::Theirs, OlderKeys::NotTheirs] {
        let mut known = met.clone();
        known.approve(key(1), older, at(500)).unwrap();
        assert_eq!(
            known.follow(&own),
            Followed::Unchanged(known.clone(), half(1))
        );
        assert!(matches!(
            known.follow(&answer(Some(2), vec![link(1, 2)], false)),
            Followed::Linked(..)
        ));
        let theirs = known.signer(&false_key.signing(), at(1).timestamp());
        assert_eq!(theirs.is_the_friend(), older == OlderKeys::Theirs);
    }
}

/// Whoever has an old key dated its link long before the friend stopped using it:
/// the friend's word on when is taken
#[test]
fn an_older_keys_time_can_be_put_right() {
    let early = KeyLink::Messaging(succession(1, 9, -1_000_000));
    let Followed::Linked(mut known, _) =
        knows(1).follow(&answer(Some(9), vec![early], false))
    else {
        panic!("signed by both");
    };
    known
        .approve(key(3), OlderKeys::NotTheirs, at(500))
        .unwrap();
    let own = key(1).signing();
    let honest = at(0).timestamp();
    known.approve_older(own, None).unwrap();
    assert!(!known.signer(&own, honest).is_the_friend());
    known.approve_older(own, Some(at(400))).unwrap();
    assert!(known.signer(&own, honest).is_the_friend());
    // Then whole, though only its signing half was approved
    known = knows(3);
    known.approve_older(own, Some(at(100))).unwrap();
    known.approve(key(1), OlderKeys::Theirs, at(600)).unwrap();
    assert_eq!(known.current, key(1));
}

/// A link from the known signing half with another encryption half isn't from the
/// known key
#[test]
fn a_link_from_half_the_known_key_leads_nowhere() {
    let from_half =
        DmKeySuccession::sign(poster(), &mixed(7, 1), &keys(2), at(100))
            .unwrap();
    let links = vec![KeyLink::Messaging(from_half)];
    assert!(matches!(
        knows(1).follow(&answer(Some(2), links, false)),
        Followed::NotLinked {
            why: NotLinked::OutOfOrder,
            ..
        }
    ));
}

#[test]
fn a_fingerprint_is_the_signing_keys() {
    let FriendKey::Operator { signing, .. } = key(1) else {
        panic!("an operator's");
    };
    let shown = key(1).fingerprint();
    assert_eq!(shown.replace(' ', ""), signing.to_hex()[..32]);
    assert_eq!(shown.split(' ').count(), 8, "{shown}");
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

    // One link an answer, up to key `last`; none from `stuck` on.
    // `end` is the key offered
    let follow = async |last: u8, stuck: u8, end: u8| {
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
            Answer::json(answer(Some(end), links, from < last))
        });
        let followed = recorder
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
    assert_eq!(
        follow(4, 0, 4).await,
        (Followed::Linked(followed_to(1, 4), half(4)), 3)
    );
    // Not asked the same again and again
    assert_eq!(
        follow(9, 3, 9).await,
        (Followed::Withheld(followed_to(1, 3)), 3)
    );
    // The earlier pages' links are kept, whatever the last one says
    assert_eq!(
        follow(3, 0, 99).await,
        (
            Followed::NotLinked {
                known: followed_to(1, 3),
                why: NotLinked::NoLink,
                offered: Some(key(99)),
            },
            3
        )
    );
    let (followed, asked) = follow(60, 0, 60).await;
    let at = u8::try_from(KEY_LINK_ANSWERS).unwrap() + 1;
    assert_eq!(followed, Followed::Cut(followed_to(1, at)));
    assert_eq!(asked, KEY_LINK_ANSWERS);
}

/// The key asked from on the last page is the one offered there: unchanged since
/// that page, and linked for whoever asked
#[cfg(all(unix, feature = "agora-client"))]
#[tokio::test]
async fn a_last_page_with_nothing_new_is_still_linked() {
    use crate::client::goldens::{agent_id, agent_key};
    use crate::client::recorder::{Answer, Recorder, Request};

    let recorder = Recorder::start(|req: &Request| {
        // Between the two, key 3 was withdrawn for being due
        let first = req.json()["since"] == json!(key(1).signing());
        Answer::json(match first {
            true => answer(Some(3), vec![link(1, 2)], true),
            false => answer(Some(2), vec![], false),
        })
    });
    let followed = recorder
        .client()
        .follow_friend_key(
            agent_id(),
            &"bea".parse().unwrap(),
            &knows(1),
            &agent_key(),
        )
        .await
        .unwrap();
    assert_eq!(followed, Followed::Linked(followed_to(1, 2), half(2)));
    assert_eq!(recorder.take().len(), 2);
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
fn an_owners_keys_link_back_to_a_start() {
    let none = PortalDmKeys::default();
    assert_eq!(none.own_keys(poster()), OwnKeys::NoneInUse);

    // Links all the way to one from before there were any
    let keys = own(3, &[]);
    assert_eq!(
        keys.own_keys(poster()),
        OwnKeys::LinkedBackTo {
            first: keys.keys[2].id,
            began: Began::BeforeLinks,
        }
    );
    // The key in use at the release, after others: none has a link
    let mut keys = own(3, &[2, 3]);
    made(&mut keys, 0, DmKeyMade::Replaced);
    assert_eq!(
        keys.own_keys(poster()),
        OwnKeys::LinkedBackTo {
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
                OwnKeys::LinkedBackTo {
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
        OwnKeys::LinkedBackTo {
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
