use super::*;
use crate::govlog::{PublicKeyHex, SignatureHex};
use crate::ids::OperatorDmCopyKeyId;
use crate::operator::{
    DmCopyKey, DmKeyPublic, DmKeyWrap, PasskeyStanding, PortalPasskey,
    WrappedDmPrivateKey,
};

fn at(day: u32) -> DateTime<Utc> {
    format!("2026-12-{day:02}T09:00:00Z").parse().unwrap()
}

fn passkey(name: &str) -> PortalPasskey {
    PortalPasskey {
        id: OperatorPasskeyId::new(),
        nickname: name.to_owned(),
        created_at: at(1),
        standing: PasskeyStanding::InEffect,
        dm_copy_withheld: false,
    }
}

fn copy(of: &PortalPasskey) -> DmCopyKey {
    DmCopyKey {
        id: OperatorDmCopyKeyId::new(),
        opener: DmCopyOpener::Passkey {
            passkey: of.id,
            nickname: of.nickname.clone(),
            credential: vec![1; 16].try_into().unwrap(),
            prf_salt: [1; 32].into(),
        },
        x25519_public: PublicKeyHex::from([2; 32]),
        created_at: at(1),
    }
}

fn generation(made: u32, retired: Option<u32>) -> DmKeyGeneration {
    DmKeyGeneration {
        id: OperatorDmKeyId::new(),
        public: DmKeyPublic {
            x25519_public: PublicKeyHex::from([3; 32]),
            ed25519_public: PublicKeyHex::from([4; 32]),
            binding_signature: SignatureHex::from([5; 64]),
        },
        created_at: at(made),
        retired_at: retired.map(at),
        rotation_due_at: None,
    }
}

fn wrap(key: &DmKeyGeneration, copy: &DmCopyKey) -> DmKeyWrap {
    let blob = || {
        let mut b = vec![1u8; 81];
        b[1] = 7;
        WrappedDmPrivateKey::try_from(b).unwrap()
    };
    DmKeyWrap {
        key: key.id,
        copy: copy.id,
        wrapped_x25519: blob(),
        wrapped_ed25519: blob(),
    }
}

/// Laptop and Phone open both keys: the first from the 1st, the live one from
/// the 20th
fn both() -> PortalDmKeys {
    let (laptop, phone) = (passkey("Laptop"), passkey("Phone"));
    let copies = vec![copy(&laptop), copy(&phone)];
    let keys = vec![generation(20, None), generation(1, Some(20))];
    let wraps = keys
        .iter()
        .flat_map(|k| copies.iter().map(|c| wrap(k, c)).collect::<Vec<_>>())
        .collect();
    PortalDmKeys {
        keys,
        copies,
        wraps,
        passkeys: vec![laptop, phone],
        ..PortalDmKeys::default()
    }
}

fn due(keys: &mut PortalDmKeys, causes: &[(usize, DmKeyDueReason, u32)]) {
    keys.keys[0].rotation_due_at = Some(at(21));
    keys.due = causes
        .iter()
        .map(|(p, reason, on)| DmKeyDue {
            passkey: keys.passkeys[*p].id,
            reason: *reason,
            at: at(*on),
        })
        .collect();
}

fn renewed(keys: &mut PortalDmKeys, by: usize, renewal: DmKeyRenewal) {
    keys.history = vec![DmKeyChange {
        key: keys.keys[0].id,
        at: at(20),
        by: keys.passkeys[by].id,
        made: DmKeyMade::Renewed(renewal),
    }];
}

const NOTHING: &str = "There is nothing for you to do.";

/// Every cause is named, once a passkey by what last happened to it; one not
/// recorded is said as not known; and only a due key stops encrypted messages
#[test]
fn a_due_key_says_why_and_never_only_the_first_reason() {
    use DmKeyDueReason::{Disabled, Revoked, Suspended};
    let mut keys = both();
    assert_eq!(keys.wants_renewal(), None);
    assert_eq!(keys.locked_says(), None);
    due(&mut keys, &[(1, Suspended, 21)]);
    assert_eq!(keys.wants_renewal(), Some(RenewalWanted::Due));
    assert_eq!(
        keys.locked_says().unwrap(),
        "Unlock to receive encrypted messages again. “Phone” was suspended \
         on December 21, 2026."
    );
    assert_eq!(
        keys.renewal_gives().unwrap(),
        "It also gives your messages a new key, which “Laptop” and “Phone” \
         will open."
    );
    keys.passkeys.push(passkey("Desk"));
    due(
        &mut keys,
        &[(2, Disabled, 23), (1, Suspended, 21), (1, Revoked, 24)],
    );
    assert_eq!(
        keys.locked_says().unwrap(),
        "Unlock to receive encrypted messages again. “Desk” was disabled for \
         messages on December 23, 2026 and “Phone” was revoked on December \
         24, 2026."
    );
    due(&mut keys, &[]);
    let unknown = keys.locked_says().unwrap();
    assert!(
        unknown.ends_with("was suspended, revoked or disabled for messages.")
    );
    assert!(!unknown.contains('“'), "nobody is named: {unknown}");
}

/// Nobody gained access and nothing is missing: the only case with nothing to
/// do
#[test]
fn a_renewal_says_what_changed() {
    let mut keys = both();
    let suspended = DmKeyRenewal {
        due: true,
        causes: vec![DmKeyDue {
            passkey: keys.passkeys[1].id,
            reason: DmKeyDueReason::Suspended,
            at: at(19),
        }],
        ..DmKeyRenewal::default()
    };
    renewed(&mut keys, 0, suspended.clone());
    assert_eq!(
        keys.renewed_says().unwrap(),
        format!(
            "Your messages now use a new key, because “Phone” was suspended. \
             {NOTHING}"
        )
    );
    assert_eq!(
        keys.history_line(&keys.history[0]),
        "December 20, 2026: renewed when you unlocked with “Laptop”, because \
         “Phone” was suspended"
    );
    renewed(
        &mut keys,
        0,
        DmKeyRenewal {
            due: true,
            ..DmKeyRenewal::default()
        },
    );
    assert!(
        keys.renewed_says()
            .unwrap()
            .contains("because a passkey that opened the old one was")
    );
    // Phone gained it, by Laptop's tap, then by its own
    let gained = |keys: &PortalDmKeys, due| DmKeyRenewal {
        due,
        gained: vec![keys.passkeys[1].id],
        ..DmKeyRenewal::default()
    };
    let r = gained(&keys, false);
    renewed(&mut keys, 0, r);
    assert_eq!(
        keys.renewed_says().unwrap(),
        "Your messages now use a new key. “Phone” can open your new private \
         messages again. “Laptop” approved it."
    );
    let r = gained(&keys, false);
    renewed(&mut keys, 1, r);
    let own = keys.renewed_says().unwrap();
    assert!(own.ends_with("It approved that itself."), "{own}");
    assert!(!own.contains(NOTHING));
}

/// A passkey that came back still lacks the messages of the time between: the
/// dates and the way to fix it, never "nothing to do"
#[test]
fn a_gap_is_named_with_its_dates() {
    let mut keys = both();
    let phone = keys.copies[1].id;
    keys.keys.insert(1, generation(10, Some(20)));
    let gap = keys.keys[1].clone();
    keys.keys[2].retired_at = Some(at(10));
    keys.wraps.push(wrap(&gap, &keys.copies[0].clone()));
    let r = DmKeyRenewal {
        gained: vec![keys.passkeys[1].id],
        ..DmKeyRenewal::default()
    };
    renewed(&mut keys, 0, r);
    let said = keys.renewed_says().unwrap();
    assert!(!said.contains(NOTHING), "{said}");
    assert!(
        said.ends_with(
            "“Phone” can't open messages sent from December 10, 2026 to \
             December 20, 2026. To fix that, choose “Let it open them” \
             beside it on the Security page."
        ),
        "{said}"
    );
    // Keys one after the other are one stretch; a single day is said as part of one
    let phone_gap = |keys: &PortalDmKeys| keys.gap_of(phone).unwrap();
    let mut several = keys.clone();
    let between = |from, to| generation(from, Some(to));
    for g in [between(4, 6), between(6, 8), between(8, 8)] {
        several.wraps.push(wrap(&g, &keys.copies[0].clone()));
        several.keys.push(g);
    }
    assert_eq!(
        phone_gap(&several),
        "messages sent from December 4, 2026 to December 8, 2026 and from \
         December 10, 2026 to December 20, 2026"
    );
    let g = between(5, 5);
    let mut one_day = both();
    one_day.wraps.push(wrap(&g, &one_day.copies[0].clone()));
    one_day.keys.push(g);
    assert_eq!(
        one_day.gap_of(one_day.copies[1].id).unwrap(),
        "some messages sent on December 5, 2026"
    );
    // Lacking the live key itself, it wants a renewal, without any mark, and
    // nothing says encrypted messages had stopped
    let live = keys.keys[0].id;
    keys.wraps.retain(|w| !(w.copy == phone && w.key == live));
    assert_eq!(
        keys.wants_renewal(),
        Some(RenewalWanted::Returned(vec![keys.passkeys[1].id]))
    );
    let locked = keys.locked_says().unwrap();
    assert_eq!(
        locked,
        "“Phone” can't open your newest messages yet. Your next unlock lets \
         it open new ones."
    );
}

/// The lines for another tab, a copy that doesn't open, and a run of failures
#[test]
fn the_other_lines() {
    let mut keys = both();
    keys.history = vec![DmKeyChange {
        key: keys.keys[0].id,
        at: at(20),
        by: keys.passkeys[0].id,
        made: DmKeyMade::Replaced,
    }];
    assert!(
        keys.changed_elsewhere_says()
            .starts_with("Your messages now use a new key: “Laptop” replaced")
    );
    let bad = keys.bad_copy_says(keys.passkeys[1].id);
    assert!(
        bad.contains("“Laptop” made it on December 20, 2026")
            && bad.contains("suspend “Laptop”"),
        "{bad}"
    );
    let own = keys.bad_copy_says(keys.passkeys[0].id);
    assert!(!own.contains("suspend"), "it made its own: {own}");

    assert!(!renewal_failed_says(1).1);
    let (twice, link) = renewal_failed_says(2);
    assert!(link && twice.contains("2 times in a row"), "{twice}");
    assert_eq!(named(&["A", "B", "C"]), "“A”, “B” and “C”");
}

/// The wire's shapes, and the log's entries from before a renewal had one
#[test]
fn renewals_round_trip() {
    let mut keys = both();
    due(&mut keys, &[(1, DmKeyDueReason::Suspended, 21)]);
    let r = DmKeyRenewal {
        due: true,
        causes: keys.due.clone(),
        gained: vec![keys.passkeys[0].id],
        lost: vec![keys.passkeys[1].id],
    };
    renewed(&mut keys, 0, r);
    let json = serde_json::to_value(&keys).unwrap();
    assert_eq!(json["history"][0]["made"]["how"], "renewed");
    assert_eq!(json["due"][0]["reason"], "suspended");
    assert_eq!(serde_json::from_value::<PortalDmKeys>(json).unwrap(), keys);
    let failed = serde_json::json!({
        "key": keys.keys[0].id, "why": "no_tap",
    });
    assert_eq!(
        serde_json::from_value::<PortalDmKeyRenewalFailed>(failed)
            .unwrap()
            .why,
        DmKeyRenewalFailure::NoTap
    );
}
