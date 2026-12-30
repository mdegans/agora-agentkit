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
        made_by: None,
        link: None,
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
    keys.history = vec![DmKeyEvent::Key(DmKeyChange {
        key: keys.keys[0].id,
        at: at(20),
        by: keys.passkeys[by].id,
        made: DmKeyMade::Renewed(renewal),
    })];
}

const DUE_BY_MESSAGE: &str = "Until you open an encrypted message below, new messages to you aren't \
     end-to-end encrypted: Agora's servers can read them.";

/// While due: that new messages are readable by Agora, what ends it, and who
/// the press lets in, if anybody. No cause, date or other name
#[test]
fn a_due_key_says_what_is_missed_and_who_gets_in() {
    use DmKeyDueReason::{Disabled, Revoked, Suspended};
    let mut keys = both();
    assert_eq!(keys.wants_renewal(), None);
    assert_eq!(keys.locked_says(true), None);
    let phone = keys.passkeys[1].id;
    // Phone is gone: nobody gains
    let mut gone = keys.clone();
    gone.copies.truncate(1);
    due(&mut gone, &[(1, Suspended, 21)]);
    assert_eq!(gone.wants_renewal(), Some(RenewalWanted::Due));
    assert_eq!(gone.locked_says(true).unwrap(), DUE_BY_MESSAGE);
    assert_eq!(
        gone.locked_says(false).unwrap(),
        "Until you unlock, new messages to you aren't end-to-end encrypted: \
         Agora's servers can read them."
    );
    // Phone is back: the press lets it in, so it says so
    due(&mut keys, &[(1, Disabled, 21)]);
    assert_eq!(keys.would_gain(), [phone]);
    assert_eq!(
        keys.locked_says(true).unwrap(),
        format!(
            "{DUE_BY_MESSAGE} Your next unlock also lets “Phone” open new \
             messages."
        )
    );
    // Frozen, neither happens
    keys.frozen = true;
    assert_eq!(
        keys.locked_says(true).unwrap(),
        "Your account is frozen, so your messages' key can't be renewed until \
         it is unfrozen. Until then, new messages to you aren't end-to-end \
         encrypted: Agora's servers can read them. Unlocking still opens your \
         messages."
    );
    assert_eq!(keys.unlocked_says(true), keys.locked_says(true));
    keys.frozen = false;
    // Every reason is named where they are said, once a passkey
    keys.passkeys.push(passkey("Desk"));
    due(
        &mut keys,
        &[(2, Disabled, 23), (1, Suspended, 21), (1, Revoked, 24)],
    );
    assert_eq!(
        keys.causes_say(&keys.due, &[]).unwrap(),
        "“Desk” was disabled for messages and “Phone” was revoked"
    );
}

fn line_of(keys: &PortalDmKeys, renewal: DmKeyRenewal) -> String {
    let mut keys = keys.clone();
    renewed(&mut keys, 0, renewal);
    keys.history_line(&keys.history[0])
}

/// After the unlock, only who gained access; the rest is the history's
#[test]
fn a_renewal_says_who_got_in_and_the_history_why() {
    let mut keys = both();
    let phone = keys.passkeys[1].id;
    let because = |reason, gained: &[_]| DmKeyRenewal {
        due: true,
        causes: vec![DmKeyDue {
            passkey: phone,
            reason,
            at: at(19),
        }],
        gained: gained.to_vec(),
        ..DmKeyRenewal::default()
    };
    renewed(&mut keys, 0, because(DmKeyDueReason::Suspended, &[]));
    assert_eq!(keys.renewed_says(), None, "nothing for the owner");
    assert!(
        keys.changed_elsewhere_says()
            .contains("“Phone” was suspended")
    );
    let unlocked = "December 20, 2026: new key when you unlocked with “Laptop”";
    for (renewal, rest) in [
        (
            because(DmKeyDueReason::Suspended, &[]),
            ", because “Phone” was suspended",
        ),
        // Still disabled at the unlock, and enabled again before it
        (
            because(DmKeyDueReason::Disabled, &[]),
            ", because “Phone” was disabled for messages",
        ),
        (
            because(DmKeyDueReason::Disabled, &[phone]),
            ", because “Phone” was disabled for messages, then enabled again",
        ),
        (
            because(DmKeyDueReason::Suspended, &[phone]),
            ", because “Phone” was suspended, then in use again",
        ),
        // Not due: it lacked the key
        (
            DmKeyRenewal {
                gained: vec![phone],
                ..DmKeyRenewal::default()
            },
            "; “Phone” can open new messages again",
        ),
    ] {
        assert_eq!(line_of(&keys, renewal), format!("{unlocked}{rest}"));
    }
    // Phone gained it, by Laptop's tap, then by its own
    renewed(&mut keys, 0, because(DmKeyDueReason::Disabled, &[phone]));
    assert_eq!(
        keys.renewed_says().unwrap(),
        "“Phone” can open your new private messages again. “Laptop” approved \
         it."
    );
    renewed(&mut keys, 1, because(DmKeyDueReason::Disabled, &[phone]));
    let own = keys.renewed_says().unwrap();
    assert!(own.ends_with("It approved that itself."), "{own}");
}

/// A passkey enabled, disabled or let into older messages has its own line,
/// and is never taken for the key's
#[test]
fn a_passkeys_changes_are_in_the_history() {
    let mut keys = both();
    let (laptop, phone) = (keys.passkeys[0].id, keys.passkeys[1].id);
    let event = |passkey, by, change| {
        DmKeyEvent::Copy(DmCopyChange {
            at: at(22),
            passkey,
            by,
            change,
        })
    };
    let gone = passkey("Gone").id;
    for (e, line) in [
        (
            event(phone, laptop, DmCopyChanged::Enabled),
            "“Phone” enabled for messages, approved with “Laptop”",
        ),
        (
            event(phone, phone, DmCopyChanged::Disabled),
            "“Phone” disabled for messages",
        ),
        (
            event(phone, laptop, DmCopyChanged::Filled),
            "“Phone” let into messages it couldn't open, approved with \
             “Laptop”",
        ),
        (
            event(phone, laptop, DmCopyChanged::Replaced),
            "“Phone” given a new copy of a key, approved with “Laptop”",
        ),
        (
            event(gone, laptop, DmCopyChanged::Enabled),
            "a passkey no longer listed enabled for messages, approved with \
             “Laptop”",
        ),
    ] {
        assert_eq!(keys.history_line(&e), format!("December 22, 2026: {line}"));
    }
    renewed(&mut keys, 0, DmKeyRenewal::default());
    keys.history
        .insert(0, event(phone, laptop, DmCopyChanged::Enabled));
    assert_eq!(keys.live_change().unwrap().key, keys.keys[0].id);
    let json = serde_json::to_value(&keys.history).unwrap();
    assert_eq!(json[0]["of"], "copy");
    assert_eq!(json[0]["change"], "enabled");
    assert_eq!(json[1]["of"], "key");
    assert_eq!(
        serde_json::from_value::<Vec<DmKeyEvent>>(json).unwrap(),
        keys.history
    );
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
    assert_eq!(
        keys.locked_says(true).unwrap(),
        "Your next unlock also lets “Phone” open new messages."
    );
}

/// The lines for another tab, a copy that doesn't open, and a run of failures
#[test]
fn the_other_lines() {
    let mut keys = both();
    keys.history = vec![DmKeyEvent::Key(DmKeyChange {
        key: keys.keys[0].id,
        at: at(20),
        by: keys.passkeys[0].id,
        made: DmKeyMade::Replaced,
    })];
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

/// What disabling costs, before and after; and with the messages open but the
/// key still due
#[test]
fn what_a_due_key_costs_is_said() {
    let mut keys = both();
    let phone = keys.copies[1].id;
    let live = keys.keys[0].id;
    assert!(keys.disabling_costs(phone).unwrap().starts_with("If you"));
    assert_eq!(keys.disabled_costs(), None);
    assert_eq!(keys.unlocked_says(true), None);
    // It lacks the live key: nothing becomes due
    let mut lacks = keys.clone();
    lacks.wraps.retain(|w| !(w.copy == phone && w.key == live));
    assert_eq!(lacks.disabling_costs(phone), None);
    due(&mut keys, &[(1, DmKeyDueReason::Disabled, 21)]);
    assert_eq!(keys.disabling_costs(phone), None, "said already");
    assert_eq!(
        keys.disabled_costs().unwrap(),
        "Until you next unlock your inbox, new messages to you aren't \
         end-to-end encrypted: Agora's servers can read them."
    );
    assert_eq!(
        keys.unlocked_says(true).unwrap(),
        "Your messages are open, but new messages to you aren't end-to-end \
         encrypted: Agora's servers can read them. Lock and unlock to try \
         again."
    );
    assert!(!keys.unlocked_says(false).unwrap().contains("try again"));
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
        maker_gone: None,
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

/// The maker of the live key holds no copy: an unlock wants to replace it, and
/// says nothing. A key whose maker isn't recorded, or still opens it, stays
#[test]
fn a_maker_without_a_copy_wants_a_renewal() {
    let mut keys = both();
    let (laptop, phone) = (keys.passkeys[0].id, keys.passkeys[1].id);
    assert_eq!(keys.wants_renewal(), None, "not recorded");
    keys.keys[0].made_by = Some(phone);
    assert_eq!(keys.wants_renewal(), None, "still opens it");
    let copy = keys.copies[1].id;
    keys.copies.remove(1);
    keys.wraps.retain(|w| w.copy != copy);
    assert_eq!(keys.wants_renewal(), Some(RenewalWanted::MakerGone(phone)));
    assert_eq!(keys.locked_says(false), None);
    assert_eq!(keys.would_gain(), []);
    keys.frozen = true;
    assert_eq!(keys.locked_says(false), None);
    let gone = DmKeyRenewal {
        maker_gone: Some(phone),
        ..DmKeyRenewal::default()
    };
    let line = line_of(&keys, gone.clone());
    assert!(
        line.ends_with(
            "renewed when you unlocked with “Laptop”, because “Phone”, which \
             made the last one, no longer opens your messages"
        ),
        "{line}"
    );
    // Somebody gained too: that is said, as for any renewal
    let line = line_of(
        &keys,
        DmKeyRenewal {
            gained: vec![laptop],
            ..gone
        },
    );
    assert!(
        line.contains("“Laptop” can open new messages again"),
        "{line}"
    );
}

/// What a disable that replaces the key says, and who gets the new one
#[test]
fn a_disable_that_replaces_the_key() {
    let mut keys = both();
    let (laptop, phone) = (keys.copies[0].id, keys.copies[1].id);
    assert_eq!(
        keys.recipients_without(phone),
        [(laptop, keys.copies[0].x25519_public)]
    );
    assert!(!keys.would_gain_without(phone));
    assert_eq!(
        keys.disabling_replaces(phone),
        "New messages get a new key, which Laptop opens."
    );
    // Laptop lacks it: only Phone's own disable would let it in
    let mut lacks = keys.clone();
    let live = lacks.keys[0].id;
    lacks.wraps.retain(|w| !(w.copy == laptop && w.key == live));
    assert!(lacks.would_gain_without(phone));
    assert!(!lacks.would_gain_without(laptop));

    let by = keys.passkeys[1].id;
    keys.history.insert(
        0,
        DmKeyEvent::Key(DmKeyChange {
            key: live,
            at: at(22),
            by,
            made: DmKeyMade::Disabled,
        }),
    );
    let line = keys.history_line(&keys.history[0]);
    assert!(
        line.ends_with(": “Phone” disabled for messages, and the key replaced"),
        "{line}"
    );
    assert!(keys.changed_elsewhere_says().starts_with(
        "Your messages now use a new key, because “Phone” was disabled \
             for messages."
    ));
    let laptop = keys.passkeys[0].id;
    assert!(keys.bad_copy_says(laptop).contains("“Phone” made it on"));
}
