//! The state table's worked cases, decision 9's rule, and property tests of
//! §11's invariants over generated event sequences

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use proptest::prelude::*;

use super::challenge::{
    Approval, DmKeysPurpose, DmKeysSubject, TapKind, dm_recipients_sha256,
};
use super::tap::*;
use super::*;
use crate::enums::{OperatorActionKind, PinPolicy, TouchPolicy};
use crate::ids::*;
use crate::operator_signer::KeyPolicy;

// ---------------------------------------------------------------------------
// The universe
// ---------------------------------------------------------------------------

fn uuid(space: u128, i: u128) -> uuid::Uuid {
    uuid::Uuid::from_u128((space << 64) | i)
}
fn pk(i: u8) -> OperatorPasskeyId {
    uuid(1, i.into()).into()
}
fn cred(i: u8) -> OperatorCredentialId {
    uuid(2, i.into()).into()
}
fn sess(i: u8) -> OperatorSessionId {
    uuid(3, i.into()).into()
}
fn send_id(i: u8) -> OperatorActionId {
    uuid(4, i.into()).into()
}
fn change_id(i: u8) -> OperatorPendingChangeId {
    uuid(5, i.into()).into()
}
fn enrol(i: u8) -> OperatorEnrolmentId {
    uuid(6, i.into()).into()
}
fn agent(i: u32) -> AgentId {
    uuid(7, i.into()).into()
}
fn addr_id(i: u8) -> OperatorEmailAddressId {
    uuid(8, i.into()).into()
}
fn address(i: u8, tenant: &str) -> EmailAddress {
    EmailAddress {
        id: addr_id(i),
        address: NormalisedEmail(format!("a{i}@{tenant}")),
        tenant: MailTenant(tenant.into()),
        salt: AddressSalt::from_bytes([i; 32]),
    }
}
fn p(i: u8) -> FactorId {
    FactorId::Passkey(pk(i))
}
fn c(i: u8) -> FactorId {
    FactorId::Credential(cred(i))
}
fn agents(start: u32, len: u32) -> BTreeSet<AgentId> {
    (start..start + len).map(agent).collect()
}

fn t0() -> DateTime<Utc> {
    DateTime::from_timestamp(1_761_782_400, 0).unwrap()
}

const SYNCED: PasskeyClass = PasskeyClass {
    synced: true,
    yubikey: false,
};
const DEVICE: PasskeyClass = PasskeyClass {
    synced: false,
    yubikey: false,
};
const YUBIKEY: PasskeyClass = PasskeyClass {
    synced: false,
    yubikey: true,
};
const UNATTENDED: FactorKind = FactorKind::HardwareKey(KeyPolicy::UNATTENDED);
const SUDO: FactorKind = FactorKind::HardwareKey(KeyPolicy::SUDO);
const SUDO_PIN: FactorKind = FactorKind::HardwareKey(KeyPolicy::SUDO_WITH_PIN);

/// Sequential ids, so a run is reproducible
#[derive(Default)]
struct Counter(u128);

impl IdSource for Counter {
    fn action(&mut self) -> OperatorActionId {
        self.0 += 1;
        uuid(9, self.0).into()
    }
    fn case(&mut self) -> OperatorRecoveryCaseId {
        self.0 += 1;
        uuid(10, self.0).into()
    }
    fn freeze_link(&mut self) -> OperatorFreezeLinkId {
        self.0 += 1;
        uuid(11, self.0).into()
    }
}

fn tap(i: u8, kind: TapKind) -> Authority {
    Authority::PasskeyTap {
        passkey: pk(i),
        kind,
    }
}

/// A driver for worked cases: the state, a clock and ids
struct World {
    s: AccountState,
    now: DateTime<Utc>,
    ids: Counter,
    effects: Vec<Effect>,
}

impl World {
    fn new(s: AccountState) -> Self {
        Self {
            s,
            now: t0(),
            ids: Counter::default(),
            effects: Vec::new(),
        }
    }

    fn try_do(&mut self, event: Event, by: Authority) -> Result<(), Refusal> {
        let t = self.s.apply(&event, by, self.now, &mut self.ids)?;
        self.s = t.state;
        self.effects = t.effects;
        Ok(())
    }

    #[track_caller]
    fn ok(&mut self, event: Event, by: Authority) {
        if let Err(e) = self.try_do(event.clone(), by) {
            panic!("{event:?} by {by:?} refused: {e}");
        }
    }

    fn wait(&mut self, d: Duration) {
        self.now += d;
    }

    fn state(&self, f: FactorId) -> CredentialState {
        self.s.factor(f).unwrap().state
    }

    /// The freeze link on the last effects' contact copy
    fn link(&self) -> OperatorFreezeLinkId {
        self.effects
            .iter()
            .rev()
            .find_map(|e| match e {
                Effect::Notice(Notice {
                    freeze_link: Some((id, _)),
                    ..
                }) => Some(*id),
                _ => None,
            })
            .expect("a freeze link")
    }

    /// Add a passkey by a grant from passkey `by`'s tap
    #[track_caller]
    fn add_passkey(&mut self, i: u8, class: PasskeyClass, by: u8) {
        self.ok(
            Event::PasskeyAdd {
                passkey: pk(i),
                class,
            },
            tap(by, TapKind::PasskeyAdd),
        );
    }

    #[track_caller]
    fn sign_in(&mut self, session: u8, passkey: u8) {
        self.ok(
            Event::SignIn {
                session: sess(session),
                passkey: pk(passkey),
            },
            Authority::Assertion(pk(passkey)),
        );
    }

    /// A verified contact on another domain
    #[track_caller]
    fn contact(&mut self, by: u8) {
        self.ok(
            Event::ContactSetFirst {
                address: address(1, "contact.example"),
            },
            tap(by, TapKind::FirstContact),
        );
        self.ok(
            Event::AddressVerify {
                address: addr_id(1),
            },
            Authority::Email(addr_id(1)),
        );
    }
}

const LIMITS: Limits = Limits {
    suspend: 3,
    new_account_days: NEW_ACCOUNT_DAYS,
};

/// An account signed up at `t0` with passkey 0, signed in as session 0
fn signed_up(class: PasskeyClass) -> World {
    let s = AccountState::register(
        OperatorId::from(uuid(0, 1)),
        address(0, "primary.example"),
        pk(0),
        class,
        t0(),
        LIMITS,
    );
    let mut w = World::new(s);
    w.sign_in(0, 0);
    w
}

/// As [`signed_up`], but past `new_account`, its passkey 0 still added at `t0`
fn registered(class: PasskeyClass) -> World {
    let mut w = signed_up(class);
    w.s.created_at = t0() - Duration::days(30);
    w
}

// ---------------------------------------------------------------------------
// Decision 9
// ---------------------------------------------------------------------------

#[test]
fn required_tap_by_reach() {
    let r = |reach, immediate_reach| Reach {
        reach,
        immediate_reach,
    };
    use Delivery::*;
    use TapLevel as L;
    assert_eq!(required_tap(r(5, 5), Immediate), L::None);
    assert_eq!(required_tap(r(5, 5), Held), L::None);
    assert_eq!(required_tap(r(6, 5), Held), L::Unattended);
    assert_eq!(required_tap(r(6, 5), Immediate), L::Tap);
    assert_eq!(required_tap(r(6, 6), Immediate), L::YubikeyTap);
    // No cap: a YubiKey tap goes now at any reach (Steward, 2026-10-30)
    assert_eq!(required_tap(r(5000, 5000), Immediate), L::YubikeyTap);
    assert_eq!(required_tap(r(5000, 1), Immediate), L::Tap);
    assert_eq!(required_tap(r(5000, 5000), Held), L::Unattended);
    // An immediate reach above 5 needs a YubiKey tap even at reach ≤ 5
    assert_eq!(required_tap(r(1, 6), Immediate), L::YubikeyTap);
    assert_eq!(required_tap(r(1, 6), Held), L::None);
}

#[test]
fn levels_by_factor() {
    assert_eq!(FactorKind::SoftwareKey.tap_level(), TapLevel::None);
    assert_eq!(UNATTENDED.tap_level(), TapLevel::Unattended);
    let cached = FactorKind::HardwareKey(KeyPolicy {
        pin: PinPolicy::Never,
        touch: TouchPolicy::Cached,
    });
    assert_eq!(cached.tap_level(), TapLevel::Unattended);
    assert_eq!(SUDO.tap_level(), TapLevel::Tap);
    assert_eq!(SUDO_PIN.tap_level(), TapLevel::YubikeyTap);
    assert_eq!(FactorKind::Passkey(SYNCED).tap_level(), TapLevel::Tap);
    assert_eq!(
        FactorKind::Passkey(YUBIKEY).tap_level(),
        TapLevel::YubikeyTap
    );
    assert!(
        SUDO.gives_sudo() && SUDO_PIN.gives_sudo() && !UNATTENDED.gives_sudo()
    );
    assert!(SUDO_PIN.gives_yubikey_tap() && !SUDO.gives_yubikey_tap());
}

fn request<'a>(
    recipients: &'a BTreeSet<AgentId>,
    when: When,
    level: TapLevel,
    window: &'a [WindowMessage],
) -> SendRequest<'a> {
    SendRequest {
        recipients,
        when,
        level,
        contact_ok: true,
        sends_now: true,
        new_account: false,
        now: t0(),
        dm_hold: Duration::minutes(1),
        bulk_hold: Duration::hours(1),
        window,
    }
}

/// Decision 9's worked example: 400 held to tomorrow, then chats. A held send
/// isn't cover until it is released (Steward, 2026-11-14)
#[test]
fn decision_9_worked_example() {
    let tomorrow = t0() + Duration::hours(24);
    let fleet = agents(0, 400);
    let held =
        plan_send(&request(&fleet, When::At(tomorrow), TapLevel::Tap, &[]))
            .unwrap();
    assert_eq!(held.delivery, Delivery::Held);
    assert_eq!(held.reach.reach, 400);
    let window = |released| -> Vec<WindowMessage> {
        fleet
            .iter()
            .map(|a| WindowMessage {
                recipient: *a,
                deliver_at: tomorrow,
                immediate: false,
                delivered: released,
                covered: false,
                covered_told: None,
                level: TapLevel::None,
            })
            .collect()
    };
    let (unreleased, released) = (window(false), window(true));
    // A chat with one of the 400 before they have it: reach 400, a passkey
    // tap; immediate reach 1, so it may go now
    let one = agents(7, 1);
    assert_eq!(
        plan_send(&request(&one, When::Default, TapLevel::None, &unreleased)),
        Err(SendRefusal::NeedsTap {
            required: TapLevel::Unattended,
            reach: Reach {
                reach: 400,
                immediate_reach: 1
            }
        })
    );
    let tapped =
        plan_send(&request(&one, When::Now, TapLevel::Tap, &unreleased))
            .unwrap();
    assert_eq!(tapped.delivery, Delivery::Immediate);
    // Once released: reach 1, no tap, after dm_hold
    let chat =
        plan_send(&request(&one, When::Default, TapLevel::None, &released))
            .unwrap();
    assert_eq!(chat.reach.reach, 1);
    assert_eq!(chat.deliver_at, t0() + Duration::minutes(1));
    // Outside the 400: reach 401, a passkey tap; immediate reach 1, so now
    let outside = agents(1000, 1);
    for window in [&unreleased, &released] {
        assert_eq!(
            plan_send(&request(
                &outside,
                When::Default,
                TapLevel::None,
                window
            )),
            Err(SendRefusal::NeedsTap {
                required: TapLevel::Unattended,
                reach: Reach {
                    reach: 401,
                    immediate_reach: 1
                }
            })
        );
        let tapped =
            plan_send(&request(&outside, When::Now, TapLevel::Tap, window))
                .unwrap();
        assert_eq!(tapped.delivery, Delivery::Immediate);
        assert_eq!(tapped.reach.reach, 401);
        // The same 400 again: reach 400, another tap
        let again =
            plan_send(&request(&fleet, When::Default, TapLevel::None, window));
        assert!(matches!(again, Err(SendRefusal::NeedsTap { .. })));
    }
}

/// A held send never released doesn't excuse a later session send to its
/// agents; released (delivered), it does
#[test]
fn a_held_send_is_cover_only_once_released() {
    let mut w = registered(DEVICE);
    w.contact(0);
    let fleet = agents(0, 6);
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: fleet.clone(),
            when: When::Default,
        },
        tap(0, TapKind::Send),
    );
    let held = &w.s.sends[&send_id(0)];
    assert_eq!(held.delivery, Delivery::Held);
    let release_at = held.deliver_at;
    let chat = |i: u8| Event::SendAdmit {
        send: send_id(i),
        recipients: agents(0, 5),
        when: When::Default,
    };
    // Unreleased: a session chat with 5 of the 6 is a fresh reach of 6
    assert!(matches!(
        w.try_do(chat(1), Authority::Session(sess(0))),
        Err(Refusal::Send(SendRefusal::NeedsTap {
            reach: Reach { reach: 6, .. },
            ..
        }))
    ));
    // Still unreleased at its time (the platform hasn't delivered it)
    w.wait(release_at - w.now);
    assert!(w.try_do(chat(1), Authority::Session(sess(0))).is_err());
    // Released: reach 5, untapped
    w.ok(Event::SendDeliver { send: send_id(0) }, Authority::Platform);
    w.ok(chat(1), Authority::Session(sess(0)));
    assert_eq!(w.s.sends[&send_id(1)].reach.reach, 5);
    // Retracted, it reached them all the same
    w.ok(
        Event::Retract { send: send_id(0) },
        Authority::Session(sess(0)),
    );
    w.ok(chat(2), Authority::Session(sess(0)));
    assert_eq!(w.s.sends[&send_id(2)].reach.reach, 5);
}

/// A send stored immediate covers only once delivered: still scheduled, it
/// reached no one and can be cancelled after use (review of #309, probe A)
#[test]
fn a_scheduled_immediate_send_isnt_cover() {
    let mut w = registered(DEVICE);
    w.contact(0);
    w.s.settings.bulk_hold = Duration::hours(48);
    let s = Authority::Session(sess(0));
    let admit = |i: u8, start: u32, at| Event::SendAdmit {
        send: send_id(i),
        recipients: agents(start, 5),
        when: When::At(at),
    };
    let real_at = w.now + Duration::minutes(1);
    // A real send to 5 agents
    w.ok(admit(0, 100, w.now), s);
    // A phantom 24 h past the next: outside the first's window, stored
    // immediate under the 48 h hold, unannounced
    w.ok(admit(1, 0, real_at + Duration::hours(24)), s);
    assert_eq!(w.s.sends[&send_id(1)].delivery, Delivery::Immediate);
    assert!(!w.s.sends[&send_id(1)].announced);
    // The phantom's agents beside the real send: 10 agents, not 5
    assert!(matches!(
        w.try_do(admit(2, 0, real_at), s),
        Err(Refusal::Send(SendRefusal::NeedsTap {
            reach: Reach { reach: 10, .. },
            ..
        }))
    ));
}

/// A phantom near send can't hide a far one: 20 rounds of "5 agents in 59
/// minutes, cancelled; the same 5 a day later" (review of #309, probe C)
#[test]
fn phantom_cover_cant_gather_a_fleet() {
    let mut w = registered(DEVICE);
    w.contact(0);
    let s = Authority::Session(sess(0));
    let base = w.now;
    let mut admitted = 0;
    for k in 0..20u32 {
        let group = agents(k * 10, 5);
        let p_at = base + Duration::minutes(59 - i64::from(k));
        let (p, r) = (send_id((2 * k) as u8), send_id((2 * k + 1) as u8));
        w.ok(
            Event::SendAdmit {
                send: p,
                recipients: group.clone(),
                when: When::At(p_at),
            },
            s,
        );
        let real = w.try_do(
            Event::SendAdmit {
                send: r,
                recipients: group,
                when: When::At(p_at + Duration::hours(24)),
            },
            s,
        );
        admitted += usize::from(real.is_ok());
        w.ok(Event::SendCancel { send: p }, s);
    }
    // The first is 5 agents; every later one would widen the day
    assert_eq!(admitted, 1);
}

/// **SendLater** can't land a send in the past: counted from its admission,
/// it would go now unheld
#[test]
fn a_later_move_cant_land_in_the_past() {
    let mut w = registered(DEVICE);
    w.contact(0);
    let s = Authority::Session(sess(0));
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 5),
            when: When::At(w.now + Duration::minutes(10)),
        },
        s,
    );
    w.wait(Duration::hours(2));
    assert_eq!(
        w.try_do(
            Event::SendLater {
                send: send_id(0),
                deliver_at: w.now - Duration::minutes(30),
            },
            s,
        ),
        Err(Refusal::WrongState)
    );
    w.ok(
        Event::SendLater {
            send: send_id(0),
            deliver_at: w.now,
        },
        s,
    );
}

/// Cancelled before release, a held send never covers (nor counts)
#[test]
fn a_cancelled_held_send_never_covers() {
    let mut w = registered(DEVICE);
    w.contact(0);
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 6),
            when: When::Default,
        },
        tap(0, TapKind::Send),
    );
    w.ok(
        Event::SendCancel { send: send_id(0) },
        Authority::Session(sess(0)),
    );
    w.ok(
        Event::SendAdmit {
            send: send_id(1),
            recipients: agents(0, 5),
            when: When::Default,
        },
        Authority::Session(sess(0)),
    );
    assert_eq!(w.s.sends[&send_id(1)].reach.reach, 5);
}

#[test]
fn defaults_and_explicit_times() {
    let six = agents(0, 6);
    // Unattended: may not go now, so the default holds it
    let plan =
        plan_send(&request(&six, When::Default, TapLevel::Unattended, &[]))
            .unwrap();
    assert_eq!(plan.delivery, Delivery::Held);
    assert_eq!(plan.deliver_at, t0() + Duration::hours(1));
    // ... and an explicit send-now is refused with the level it needs
    assert_eq!(
        plan_send(&request(&six, When::Now, TapLevel::Unattended, &[])),
        Err(SendRefusal::NeedsTap {
            required: TapLevel::YubikeyTap,
            reach: Reach {
                reach: 6,
                immediate_reach: 6
            }
        })
    );
    // A YubiKey tap sends now
    let plan =
        plan_send(&request(&six, When::Default, TapLevel::YubikeyTap, &[]))
            .unwrap();
    assert_eq!(plan.delivery, Delivery::Immediate);
    // At any number
    let many = agents(0, 501);
    let plan = plan_send(&request(&many, When::Now, TapLevel::YubikeyTap, &[]))
        .unwrap();
    assert_eq!(plan.delivery, Delivery::Immediate);
    assert!(plan.names_to_contact() && plan.announced_now());
    // Held longer the more it reaches: 1 h to 50, 24 h above
    let fifty = agents(0, 50);
    let plan =
        plan_send(&request(&fifty, When::Default, TapLevel::Unattended, &[]))
            .unwrap();
    assert_eq!(plan.deliver_at, t0() + Duration::hours(1));
    let plan =
        plan_send(&request(&many, When::Default, TapLevel::Unattended, &[]))
            .unwrap();
    assert_eq!(plan.delivery, Delivery::Held);
    assert_eq!(plan.deliver_at, t0() + Duration::hours(24));
    assert!(plan.names_to_contact() && plan.announced_held());
    // Above 50, an hour off isn't held, so it's refused and not delayed
    assert_eq!(
        plan_send(&request(
            &many,
            When::At(t0() + Duration::hours(2)),
            TapLevel::Unattended,
            &[]
        )),
        Err(SendRefusal::NeedsTap {
            required: TapLevel::YubikeyTap,
            reach: Reach {
                reach: 501,
                immediate_reach: 501
            }
        })
    );
    // A software key never sends above 5
    assert!(
        plan_send(&request(&six, When::Default, TapLevel::None, &[])).is_err()
    );
    // No contact, no send above 5
    let mut no_contact =
        request(&six, When::Default, TapLevel::YubikeyTap, &[]);
    no_contact.contact_ok = false;
    assert!(matches!(
        plan_send(&no_contact),
        Err(SendRefusal::NeedsContact { .. })
    ));
}

/// Sends spread over a day can't land beside each other uncounted: the
/// window is ±24 h on deliver_at, both ends included
#[test]
fn window_is_on_deliver_at() {
    let at = t0() + Duration::hours(30);
    let window: Vec<WindowMessage> = agents(0, 5)
        .into_iter()
        .map(|a| WindowMessage {
            recipient: a,
            deliver_at: at,
            immediate: false,
            delivered: false,
            covered: false,
            covered_told: None,
            level: TapLevel::None,
        })
        .collect();
    let one = agents(100, 1);
    let r = reach(&one, at + Duration::hours(24), &window);
    assert_eq!(r.reach, 6);
    let r = reach(
        &one,
        at + Duration::hours(24) + Duration::seconds(1),
        &window,
    );
    assert_eq!(r.reach, 1);
}

/// Covered messages to `to` at `at`, delivered
fn covered_at(to: &BTreeSet<AgentId>, at: DateTime<Utc>) -> Vec<WindowMessage> {
    to.iter()
        .map(|a| WindowMessage {
            recipient: *a,
            deliver_at: at,
            immediate: true,
            delivered: true,
            covered: true,
            covered_told: None,
            level: TapLevel::None,
        })
        .collect()
}

/// Covered sends are counted together over a closed 24 h span containing the
/// send: not the window's ±24 h, and only covered messages
#[test]
fn covered_reach_is_over_a_24_hour_span() {
    let d = t0() + Duration::days(3);
    let one = agents(100, 1);
    let day = Duration::hours(24);
    let sec = Duration::seconds(1);
    // Both ends included, either side
    assert_eq!(
        covered_reach(&one, d, &covered_at(&agents(0, 5), d - day)),
        6
    );
    assert_eq!(
        covered_reach(&one, d, &covered_at(&agents(0, 5), d + day)),
        6
    );
    assert_eq!(
        covered_reach(&one, d, &covered_at(&agents(0, 5), d - day - sec)),
        1
    );
    // 3 agents 12 h before and 3 others 13 h after are 25 h apart: no 24 h
    // span holds both, though the ±24 h window would
    let mut split = covered_at(&agents(0, 3), d - Duration::hours(12));
    split.extend(covered_at(&agents(10, 3), d + Duration::hours(13)));
    assert_eq!(covered_reach(&one, d, &split), 4);
    // At 12 h after, one span holds all three parts
    let mut close = covered_at(&agents(0, 3), d - Duration::hours(12));
    close.extend(covered_at(&agents(10, 3), d + Duration::hours(12)));
    assert_eq!(covered_reach(&one, d, &close), 7);
    // The busiest span may start before the send and end after it
    let mut around = covered_at(&agents(0, 2), d - Duration::hours(30));
    around.extend(covered_at(&agents(10, 2), d - Duration::hours(6)));
    around.extend(covered_at(&agents(20, 2), d + Duration::hours(6)));
    around.extend(covered_at(&agents(30, 2), d + Duration::hours(30)));
    assert_eq!(covered_reach(&one, d, &around), 5);
    // Messages whose send wasn't covered don't count; repeats count once
    let mut mixed = covered_at(&agents(0, 5), d);
    mixed.iter_mut().for_each(|m| m.covered = false);
    mixed.extend(covered_at(&agents(100, 1), d));
    mixed.extend(covered_at(&agents(100, 1), d - Duration::hours(1)));
    mixed.extend(covered_at(&agents(7, 1), d - Duration::hours(1)));
    mixed.extend(covered_at(&agents(7, 1), d - Duration::hours(2)));
    assert_eq!(covered_reach(&one, d, &mixed), 2);
}

/// The baseline is the most told within 24 h either side, retracted sends
/// included (they are in the window); nothing told, 0
#[test]
fn covered_baseline_is_the_most_told_nearby() {
    let d = t0() + Duration::days(3);
    let day = Duration::hours(24);
    let told = |at, n| {
        let mut m = covered_at(&agents(0, 1), at);
        m[0].covered_told = n;
        m
    };
    assert_eq!(covered_baseline(d, &covered_at(&agents(0, 5), d)), 0);
    let mut w = told(d - day, Some(6));
    w.extend(told(d + Duration::hours(3), Some(12)));
    w.extend(told(d + day + Duration::seconds(1), Some(400)));
    w.extend(told(d, None));
    assert_eq!(covered_baseline(d, &w), 12);
}

/// plan_send: a covered send past 5 agents in the span is announced with its
/// count, and only announced: no tap is asked and nothing is refused. Once
/// told, it is told again only past twice the count
#[test]
fn a_covered_send_past_5_in_a_day_is_announced_not_refused() {
    let five = agents(0, 5);
    let mut window = covered_at(&five, t0() - Duration::hours(2));
    // A delivered, uncovered send that covers the next 5
    let next = agents(10, 5);
    window.extend(next.iter().map(|a| WindowMessage {
        recipient: *a,
        deliver_at: t0() - Duration::hours(1),
        immediate: true,
        delivered: true,
        covered: false,
        covered_told: None,
        level: TapLevel::None,
    }));
    let plan =
        plan_send(&request(&next, When::Default, TapLevel::None, &window))
            .unwrap();
    assert_eq!(plan.reach.reach, 5);
    assert_eq!(plan.required, TapLevel::None);
    assert!(plan.covered && plan.covered_reach == 10);
    assert!(plan.announced_covered() && plan.announced());
    assert_eq!(plan.covered_told(), Some(10));
    assert!(
        !plan.announced_held()
            && !plan.announced_now()
            && !plan.announced_tapped()
    );
    // The same 5 again: nobody new in the span, not announced
    let plan =
        plan_send(&request(&five, When::Default, TapLevel::None, &window))
            .unwrap();
    assert!(plan.covered && plan.covered_reach == 5 && !plan.announced());
    assert_eq!(plan.covered_told(), None);
    // Told 10 near it: 10 again, or 20, is quiet; 21 is told
    let told = |n| {
        let mut w = window.clone();
        w[0].covered_told = Some(n);
        w
    };
    let w10 = told(10);
    let plan = plan_send(&request(&next, When::Default, TapLevel::None, &w10))
        .unwrap();
    assert_eq!((plan.covered_reach, plan.covered_baseline), (10, 10));
    assert!(!plan.announced() && plan.covered_told().is_none());
    assert_eq!(plan.covered_count(), Some(10));
    let w5 = told(5);
    let plan =
        plan_send(&request(&next, When::Default, TapLevel::None, &w5)).unwrap();
    assert!(!plan.announced(), "10 is not more than twice 5");
    let w4 = told(4);
    let plan =
        plan_send(&request(&next, When::Default, TapLevel::None, &w4)).unwrap();
    assert!(plan.announced_covered(), "10 is more than twice 4");
    // An uncovered send is never counted this way
    let fresh = agents(50, 1);
    let plan = plan_send(&request(&fresh, When::Default, TapLevel::None, &[]))
        .unwrap();
    assert!(!plan.covered && plan.covered_reach == 0 && !plan.announced());
}

/// `covered_reach` is a sort and a sweep (review of #311: it was quadratic,
/// 3.7 s for a 1556-agent fleet sent 6 times and 12.6 s for 5000 × 3, under
/// the operator's lock). Measured after: about 30 ms for 5000 × 3 in a debug
/// build. The bound is loose so a slow machine doesn't flake
#[test]
fn covered_reach_is_fast_on_a_fleet() {
    let fleet = agents(0, 5000);
    let mut window = Vec::new();
    for r in 0..3 {
        window.extend(covered_at(&fleet, t0() - Duration::hours(1 + r)));
    }
    let one = agents(9000, 1);
    let started = std::time::Instant::now();
    assert_eq!(covered_reach(&fleet, t0(), &window), 5000);
    assert_eq!(covered_reach(&one, t0(), &window), 5001);
    let took = started.elapsed();
    eprintln!("covered_reach, 5000 x 3, twice: {took:?}");
    assert!(took < std::time::Duration::from_secs(2), "{took:?}");
}

/// Every scheduled send due by now, delivered
fn deliver_due(w: &mut World) {
    let due: Vec<OperatorActionId> =
        w.s.sends
            .iter()
            .filter(|(_, m)| {
                m.state == SendState::Scheduled && m.deliver_at <= w.now
            })
            .map(|(id, _)| *id)
            .collect();
    for send in due {
        w.ok(Event::SendDeliver { send }, Authority::Platform);
    }
}

/// Test send ids past the `u8` ones
fn sid(n: u128) -> OperatorActionId {
    uuid(12, n).into()
}

/// The covered notices of the last step, as (audience, count, cancel link,
/// freeze link)
fn covered_notices(
    w: &World,
    send: OperatorActionId,
) -> Vec<(Audience, Option<u32>, bool, bool)> {
    notices(w)
        .into_iter()
        .filter(|n| n.subject == NoticeSubject::SendCovered(send))
        .map(|n| {
            (
                n.to,
                n.count,
                n.cancel_link == Some(send),
                n.freeze_link.is_some(),
            )
        })
        .collect()
}

/// The keep-warm gather (independent review, 2026-11-14): a session holds 5
/// agents at a time to far-apart times, so each is a fresh reach of 5, keeps
/// every delivered group warm with covered chats every 12 h, and then reaches
/// all 40 in a burst of covered sends of 5. Each passes on `|R_this|`
/// untapped. As the gather grows it is told each time it doubles, with its
/// count, the operator with a cancel link and the contact with a freeze
/// link; nothing is refused
#[test]
fn a_keep_warm_gather_is_told_at_each_doubling() {
    let mut w = registered(DEVICE);
    w.contact(0);
    let s = Authority::Session(sess(0));
    let mut n = 0u128;
    let groups: Vec<BTreeSet<AgentId>> =
        (0..8).map(|k| agents(k * 10, 5)).collect();
    // Gather, 50 h apart: outside each other's windows, quiet
    let mut firsts = Vec::new();
    for (k, group) in groups.iter().enumerate() {
        n += 1;
        let at = w.now + Duration::hours(2 + 50 * k as i64);
        w.ok(
            Event::SendAdmit {
                send: sid(n),
                recipients: group.clone(),
                when: When::At(at),
            },
            s,
        );
        let m = &w.s.sends[&sid(n)];
        assert_eq!((m.reach.reach, m.announced), (5, false));
        firsts.push(sid(n));
    }
    let delivered = |w: &World, k: usize| {
        w.s.sends[&firsts[k]].state != SendState::Scheduled
    };
    // Every count told, by when the send lands
    let mut told: Vec<(DateTime<Utc>, u32)> = Vec::new();
    // Admit a covered chat with `group`, checking it against the doubling rule
    // restated over what was told
    let mut chat = |w: &mut World, n: &mut u128, group: &BTreeSet<AgentId>| {
        *n += 1;
        let before = w.s.window_messages();
        w.ok(
            Event::SendAdmit {
                send: sid(*n),
                recipients: group.clone(),
                when: When::Default,
            },
            s,
        );
        let m = w.s.sends[&sid(*n)].clone();
        assert!(m.covered, "kept warm");
        assert_eq!(m.reach.reach, 5);
        assert_eq!(required_tap(m.reach, m.delivery), TapLevel::None);
        let count = covered_reach(group, m.deliver_at, &before);
        let near = told
            .iter()
            .filter(|(at, _)| (*at - m.deliver_at).abs() <= Duration::hours(24))
            .map(|(_, c)| *c)
            .max()
            .unwrap_or(0);
        let notices = covered_notices(w, sid(*n));
        if count > 5 && count > 2 * near {
            assert_eq!(m.covered_told, Some(count));
            assert!(notices.contains(&(
                Audience::Primary,
                Some(count),
                true,
                false
            )));
            assert!(notices.contains(&(
                Audience::Contact,
                Some(count),
                false,
                true
            )));
            told.push((m.deliver_at, count));
        } else {
            assert!(notices.is_empty() && !m.announced, "{count} near {near}");
        }
        count
    };
    while !(0..groups.len()).all(|k| delivered(&w, k)) {
        deliver_due(&mut w);
        for (k, group) in groups.iter().enumerate() {
            if delivered(&w, k) {
                chat(&mut w, &mut n, group);
            }
        }
        w.wait(Duration::hours(2));
        deliver_due(&mut w);
        w.wait(Duration::hours(10));
    }
    deliver_due(&mut w);
    // The burst: 40 agents in 8 covered sends of 5, untapped
    let mut widest = 0;
    for group in &groups {
        widest = widest.max(chat(&mut w, &mut n, group));
    }
    assert_eq!(widest, 40);
    let counts: Vec<u32> = told.iter().map(|(_, c)| *c).collect();
    eprintln!("keep-warm gather, counts told: {counts:?}");
    // Told as it doubled: the 40 is within twice something told that day
    assert!(counts.iter().any(|c| *c >= 20), "{counts:?}");
    assert!(counts.contains(&10), "{counts:?}");
}

/// Ordinary conversation never announces: the same few agents, chatted with
/// every few hours for ten days, in whole and in part
#[test]
fn ordinary_conversation_is_never_announced() {
    let mut w = registered(DEVICE);
    w.contact(0);
    let s = Authority::Session(sess(0));
    let mine = agents(0, 5);
    let subsets: Vec<BTreeSet<AgentId>> = vec![
        mine.clone(),
        agents(0, 1),
        agents(2, 2),
        agents(4, 1),
        agents(1, 3),
    ];
    for n in 0..80u128 {
        let to = &subsets[(n % subsets.len() as u128) as usize];
        w.ok(
            Event::SendAdmit {
                send: sid(n),
                recipients: to.clone(),
                when: When::Default,
            },
            s,
        );
        let m = &w.s.sends[&sid(n)];
        assert!(!m.announced, "chat {n} announced");
        assert!(n == 0 || m.covered, "chat {n} covered");
        w.wait(Duration::minutes(2));
        deliver_due(&mut w);
        w.wait(Duration::hours(3));
    }
}

/// Ordinary conversation with 6 agents (review of #311, P1: 115 of 120 chats
/// were announced, 230 notices): told at most once in any 24 h, each time
/// with the count, 6
#[test]
fn ordinary_conversation_with_6_agents_is_told_once_a_day() {
    let mut w = registered(DEVICE);
    w.contact(0);
    let s = Authority::Session(sess(0));
    let mut n = 0u128;
    // A tapped hello to all six, held and announced as before, delivered
    n += 1;
    w.ok(
        Event::SendAdmit {
            send: sid(n),
            recipients: agents(0, 6),
            when: When::Default,
        },
        tap(0, TapKind::Send),
    );
    assert!(w.s.sends[&sid(n)].announced);
    w.now = w.s.sends[&sid(n)].deliver_at;
    deliver_due(&mut w);
    w.wait(Duration::hours(1));
    let (mut chats, mut all_notices) = (0, 0);
    let mut told: Vec<DateTime<Utc>> = Vec::new();
    for _day in 0..5 {
        for _round in 0..4 {
            for k in 0..6u32 {
                n += 1;
                w.ok(
                    Event::SendAdmit {
                        send: sid(n),
                        recipients: agents(k, 1),
                        when: When::Default,
                    },
                    s,
                );
                chats += 1;
                let m = &w.s.sends[&sid(n)];
                assert!(m.covered && m.reach.reach == 1);
                assert_eq!(required_tap(m.reach, m.delivery), TapLevel::None);
                let ns = notices(&w);
                all_notices += ns.len();
                if m.announced {
                    assert_eq!(m.covered_told, Some(6));
                    assert!(ns.iter().all(|x| x.count == Some(6)));
                    told.push(m.deliver_at);
                }
                w.wait(Duration::minutes(2));
                deliver_due(&mut w);
                w.wait(Duration::minutes(8));
            }
            w.wait(Duration::hours(3));
        }
        w.wait(Duration::hours(8));
    }
    eprintln!(
        "6-agent conversation: {chats} chats over 5 days, {} told, {all_notices} notices",
        told.len()
    );
    for pair in told.windows(2) {
        assert!(pair[1] - pair[0] > Duration::hours(24), "{told:?}");
    }
    assert!((1..=5).contains(&told.len()), "{told:?}");
}

/// A tapped covered send above 5 that goes now is told once, by its own rule,
/// with the count folded in (review of #311, P4: three notices, two freeze
/// links and a dead cancel link)
#[test]
fn a_tapped_covered_send_is_told_once() {
    let mut w = registered(YUBIKEY);
    w.contact(0);
    let t = tap(0, TapKind::Send);
    let shape = |w: &World| -> Vec<(Audience, NoticeSubject, bool, bool)> {
        notices(w)
            .iter()
            .map(|x| {
                (
                    x.to,
                    x.subject,
                    x.cancel_link.is_some(),
                    x.freeze_link.is_some(),
                )
            })
            .collect()
    };
    w.ok(
        Event::SendAdmit {
            send: sid(1),
            recipients: agents(0, 10),
            when: When::Now,
        },
        t,
    );
    let first = shape(&w);
    deliver_due(&mut w);
    w.wait(Duration::hours(1));
    w.ok(
        Event::SendAdmit {
            send: sid(2),
            recipients: agents(0, 10),
            when: When::Now,
        },
        t,
    );
    let second = shape(&w);
    assert_eq!(second.len(), first.len(), "{first:?} / {second:?}");
    assert!(second.iter().all(|(_, s, cancel, _)| *s
        == NoticeSubject::SendNow(sid(2))
        && !cancel));
    assert!(notices(&w).iter().all(|x| x.count == Some(10)));
    let m = &w.s.sends[&sid(2)];
    assert!(m.covered && !m.cancel_link && m.covered_told == Some(10));
}

/// Taking away can't buy quiet: a retracted told send still sets the
/// baseline (it reached its agents), and cancelling one lowers it, so the
/// next count is told again
#[test]
fn taking_away_a_told_send_never_quiets_the_next() {
    let mut w = registered(DEVICE);
    w.contact(0);
    let s = Authority::Session(sess(0));
    let (g1, g2) = (agents(0, 5), agents(10, 5));
    // Two fresh roots, outside each other's windows
    let t = w.now + Duration::hours(2);
    let t2 = t + Duration::hours(24) + Duration::seconds(1);
    let admit = |w: &mut World, n: u128, to: &BTreeSet<AgentId>, when| {
        w.ok(
            Event::SendAdmit {
                send: sid(n),
                recipients: to.clone(),
                when,
            },
            s,
        );
    };
    admit(&mut w, 1, &g1, When::At(t));
    admit(&mut w, 2, &g2, When::At(t2));
    w.now = t;
    deliver_due(&mut w);
    // g1 kept warm halfway
    w.wait(Duration::hours(12));
    admit(&mut w, 7, &g1, When::Default);
    w.wait(Duration::minutes(2));
    deliver_due(&mut w);
    w.now = t2;
    deliver_due(&mut w);
    // Both groups warm, then together: told 10
    admit(&mut w, 3, &g1, When::Default);
    admit(&mut w, 4, &g2, When::Default);
    assert_eq!(w.s.sends[&sid(4)].covered_told, Some(10));
    // Cancelled before it lands: its count goes with it, so the same 10
    // again is told again
    w.ok(Event::SendCancel { send: sid(4) }, s);
    admit(&mut w, 5, &g2, When::Default);
    assert_eq!(w.s.sends[&sid(5)].covered_told, Some(10));
    // Delivered and retracted, it still counts: the same 10 is quiet
    w.wait(Duration::hours(2));
    deliver_due(&mut w);
    w.ok(Event::Retract { send: sid(5) }, s);
    admit(&mut w, 6, &g2, When::Default);
    let m = &w.s.sends[&sid(6)];
    assert!(m.covered && !m.announced && m.covered_told.is_none());
}

/// Fifteen agents covered by one YubiKey send, then session chats with them
/// 5 at a time: the second is told 10, the third is quiet at 15
fn fifteen_warm() -> World {
    let mut w = registered(YUBIKEY);
    w.contact(0);
    w.ok(
        Event::SendAdmit {
            send: sid(1),
            recipients: agents(0, 15),
            when: When::Now,
        },
        tap(0, TapKind::Send),
    );
    deliver_due(&mut w);
    let s = Authority::Session(sess(0));
    for (n, start) in [(2, 0), (3, 5), (4, 10)] {
        w.ok(
            Event::SendAdmit {
                send: sid(n),
                recipients: agents(start, 5),
                when: When::Default,
            },
            s,
        );
    }
    assert_eq!(w.s.sends[&sid(3)].covered_told, Some(10));
    let quiet = &w.s.sends[&sid(4)];
    assert!(quiet.covered && !quiet.announced && quiet.covered_told.is_none());
    w
}

/// A quiet move stores no count: nothing was told, so nothing may raise the
/// baseline. Else each quiet move could lift it to what it counted, and the
/// baseline grow by doubling with no notice (review of #311, N5)
#[test]
fn a_quiet_move_tells_and_stores_no_count() {
    let mut w = fifteen_warm();
    let at = w.now + Duration::hours(2);
    w.ok(
        Event::SendLater {
            send: sid(4),
            deliver_at: at,
        },
        Authority::Session(sess(0)),
    );
    let m = &w.s.sends[&sid(4)];
    assert!(m.covered && !m.announced, "15 is not more than twice 10");
    assert_eq!(m.covered_told, None);
    assert!(notices(&w).is_empty());
    // So 21 there is still told: the baseline is the 10, not 15
    let more = agents(100, 6);
    w.ok(
        Event::SendAdmit {
            send: sid(5),
            recipients: more.clone(),
            when: When::Now,
        },
        tap(0, TapKind::Send),
    );
    deliver_due(&mut w);
    // Five of them beside it: 20, not more than twice 10
    for (n, start, len) in [(6, 100, 5), (7, 105, 1)] {
        w.ok(
            Event::SendAdmit {
                send: sid(n),
                recipients: agents(start, len),
                when: When::At(at),
            },
            Authority::Session(sess(0)),
        );
    }
    assert_eq!(w.s.sends[&sid(6)].covered_told, None);
    // The sixth: 21
    assert_eq!(w.s.sends[&sid(7)].covered_told, Some(21));
}

/// Only a count told on an untapped send feeds the baseline (Steward,
/// 2026-11-15)
#[test]
fn only_untapped_counts_feed_the_baseline() {
    let d = t0();
    let told = |level| {
        let mut m = covered_at(&agents(0, 1), d);
        m[0].covered_told = Some(40);
        m[0].level = level;
        m
    };
    assert_eq!(covered_baseline(d, &told(TapLevel::None)), 40);
    for level in [TapLevel::Unattended, TapLevel::Tap, TapLevel::YubikeyTap] {
        assert_eq!(feeds_baseline(&told(level)[0]), None);
        assert_eq!(covered_baseline(d, &told(level)), 0, "{level:?}");
    }
}

/// A stolen session can't ride the owner's tapped counts: the owner taps a
/// broadcast to `first` agents, then a covered one to `second` of them
/// (told `second`); the session then reaches every one of the first, 5 at a
/// time, untapped, and is told as it doubles (review of #311, Q2: it was
/// quiet up to twice the owner's count). Returns the counts told
fn session_after_the_owners_broadcast(first: u32, second: u32) -> Vec<u32> {
    let mut w = registered(YUBIKEY);
    w.contact(0);
    let t = tap(0, TapKind::Send);
    let s = Authority::Session(sess(0));
    w.ok(
        Event::SendAdmit {
            send: sid(1),
            recipients: agents(0, first),
            when: When::Now,
        },
        t,
    );
    deliver_due(&mut w);
    w.wait(Duration::hours(1));
    if second > 0 {
        w.ok(
            Event::SendAdmit {
                send: sid(2),
                recipients: agents(0, second),
                when: When::Now,
            },
            t,
        );
        assert_eq!(w.s.sends[&sid(2)].covered_told, Some(second));
        deliver_due(&mut w);
    }
    w.wait(Duration::hours(1));
    let mut told = Vec::new();
    for k in 0..first / 5 {
        let n = 100 + u128::from(k);
        w.ok(
            Event::SendAdmit {
                send: sid(n),
                recipients: agents(k * 5, 5),
                when: When::Default,
            },
            s,
        );
        let m = &w.s.sends[&sid(n)];
        assert!(m.covered && m.reach.reach == 5);
        assert_eq!(required_tap(m.reach, m.delivery), TapLevel::None);
        if let Some(c) = m.covered_told {
            assert!(notices(&w).iter().all(|x| x.count == Some(c)));
            told.push(c);
        }
    }
    told
}

#[test]
fn a_session_cant_ride_the_owners_told_count() {
    for (first, second) in [(100, 100), (200, 100), (100, 0)] {
        let told = session_after_the_owners_broadcast(first, second);
        eprintln!(
            "owner {first}, then {second} told: the session told {told:?}"
        );
        // The burst is told: the whole of it within twice the last count
        let last = *told.last().expect("told");
        assert!(2 * last >= first, "{first}/{second}: {told:?}");
    }
}

/// The owner's own session chats, one agent at a time, with the 100 agents
/// of a broadcast it tapped that day: a handful of notices as the count
/// doubles, each with its count
#[test]
fn the_owners_chats_after_a_tapped_broadcast_are_told_a_handful_of_times() {
    let mut w = registered(DEVICE);
    w.contact(0);
    let s = Authority::Session(sess(0));
    w.ok(
        Event::SendAdmit {
            send: sid(1),
            recipients: agents(0, 100),
            when: When::Default,
        },
        tap(0, TapKind::Send),
    );
    w.now = w.s.sends[&sid(1)].deliver_at;
    deliver_due(&mut w);
    let mut told = Vec::new();
    for k in 0..100u32 {
        let n = 100 + u128::from(k);
        w.ok(
            Event::SendAdmit {
                send: sid(n),
                recipients: agents(k, 1),
                when: When::Default,
            },
            s,
        );
        let m = &w.s.sends[&sid(n)];
        if let Some(c) = m.covered_told {
            assert!(notices(&w).iter().all(|x| x.count == Some(c)));
            told.push(c);
        }
        w.wait(Duration::minutes(5));
        deliver_due(&mut w);
    }
    eprintln!("the owner's 100 chats after a tapped broadcast: told {told:?}");
    assert_eq!(told, vec![6, 13, 27, 55]);
    // ceil(log2(100 / 5)) + 2
    assert!(told.len() <= 7);
}

/// A told send moved where it counts 5 or fewer, or out of cover, keeps no
/// count: its old one was told for where it was (review of #311, N13)
#[test]
fn a_told_send_moved_out_of_cover_keeps_no_count() {
    let mut w = fifteen_warm();
    // A day and an hour on: its cover is out of the window
    let at = w.now + Duration::hours(25);
    w.ok(
        Event::SendLater {
            send: sid(3),
            deliver_at: at,
        },
        Authority::Session(sess(0)),
    );
    let m = &w.s.sends[&sid(3)];
    assert!(!m.covered && m.announced, "announced before, so told again");
    assert_eq!(m.covered_told, None);
    let moved = notices(&w);
    assert_eq!(moved.len(), 2);
    assert!(moved.iter().all(|n| n.count.is_none()));
}

/// Admit a session send to `to` at `at`: (covered, announced)
fn admit_at(
    w: &mut World,
    n: u128,
    to: &BTreeSet<AgentId>,
    at: DateTime<Utc>,
) -> (bool, bool) {
    w.ok(
        Event::SendAdmit {
            send: sid(n),
            recipients: to.clone(),
            when: When::At(at),
        },
        Authority::Session(sess(0)),
    );
    let m = &w.s.sends[&sid(n)];
    (m.covered, m.announced)
}

/// A covered send moved later beside another group's covered send is told
/// (review of #311, probe_move). Reachable when the moved send is overdue
#[test]
fn a_move_later_that_gathers_covered_sends_is_told() {
    let mut w = registered(DEVICE);
    w.contact(0);
    let s = Authority::Session(sess(0));
    let (g1, g2) = (agents(0, 5), agents(10, 5));
    let t = w.now + Duration::hours(2);
    let day = Duration::hours(24);
    let sec = Duration::seconds(1);
    assert_eq!(admit_at(&mut w, 1, &g1, t), (false, false));
    assert_eq!(admit_at(&mut w, 2, &g2, t + day + sec), (false, false));
    w.now = t;
    w.ok(Event::SendDeliver { send: sid(1) }, Authority::Platform);
    assert_eq!(admit_at(&mut w, 3, &g1, t + day), (true, false));
    w.now = t + day;
    w.ok(Event::SendDeliver { send: sid(3) }, Authority::Platform);
    // g1's next piece, due in half a second
    assert_eq!(
        admit_at(&mut w, 5, &g1, t + day + Duration::milliseconds(500)),
        (true, false)
    );
    w.now = t + day + sec;
    // The worker hasn't got to #5 yet
    w.ok(Event::SendDeliver { send: sid(2) }, Authority::Platform);
    assert_eq!(admit_at(&mut w, 4, &g2, t + day + day + sec), (true, false));
    w.ok(
        Event::SendLater {
            send: sid(5),
            deliver_at: t + day + Duration::hours(1),
        },
        s,
    );
    let m = &w.s.sends[&sid(5)];
    let moved: Vec<Notice> = notices(&w)
        .into_iter()
        .filter(|n| n.subject == NoticeSubject::SendMoved(sid(5)))
        .collect();
    assert!(m.covered && m.announced && m.covered_told == Some(10));
    assert_eq!(moved.len(), 2);
    assert!(moved.iter().all(|n| n.count == Some(10)));
}

/// Admitted uncovered (its cover not yet out), moved later once it is: the
/// flag turns true, so the next group's covered send counts it (review of
/// #311, probe_move)
#[test]
fn a_move_later_recomputes_the_flag() {
    let mut w = registered(DEVICE);
    w.contact(0);
    let s = Authority::Session(sess(0));
    let (g1, g2) = (agents(0, 5), agents(10, 5));
    let t = w.now + Duration::hours(2);
    let day = Duration::hours(24);
    let sec = Duration::seconds(1);
    assert_eq!(admit_at(&mut w, 1, &g1, t), (false, false));
    // g1 again an hour on, admitted before the root is out: uncovered
    assert_eq!(
        admit_at(&mut w, 2, &g1, t + Duration::hours(1)),
        (false, false)
    );
    // g2's root, outside both windows
    assert_eq!(
        admit_at(&mut w, 3, &g2, t + Duration::hours(25) + sec),
        (false, false)
    );
    w.now = t;
    w.ok(Event::SendDeliver { send: sid(1) }, Authority::Platform);
    w.ok(
        Event::SendLater {
            send: sid(2),
            deliver_at: t + day,
        },
        s,
    );
    assert!(w.s.sends[&sid(2)].covered, "covered at the new time");
    w.now = t + day;
    w.ok(Event::SendDeliver { send: sid(2) }, Authority::Platform);
    w.now = t + Duration::hours(25) + sec;
    w.ok(Event::SendDeliver { send: sid(3) }, Authority::Platform);
    let (covered, announced) =
        admit_at(&mut w, 4, &g2, t + Duration::hours(25) + sec + sec);
    assert!(covered && announced, "10 covered agents within 61 minutes");
    assert_eq!(w.s.sends[&sid(4)].covered_told, Some(10));
}

/// **SendForward** works the flag out again at the new time: a send admitted
/// uncovered and brought forward once its cover is out counts toward the
/// next covered send
#[test]
fn a_forward_recomputes_the_flag() {
    let mut w = registered(YUBIKEY);
    w.contact(0);
    let (g1, g2) = (agents(0, 5), agents(10, 5));
    // g2's root, then g1's outside its window
    let r2 = w.now + Duration::hours(1);
    let r1 = r2 + Duration::hours(24) + Duration::seconds(1);
    assert_eq!(admit_at(&mut w, 1, &g2, r2), (false, false));
    assert_eq!(admit_at(&mut w, 2, &g1, r1), (false, false));
    // g1 again, before its root is out: uncovered, the union still 5
    assert_eq!(
        admit_at(&mut w, 3, &g1, r1 + Duration::hours(2)),
        (false, false)
    );
    // g2 kept warm halfway
    w.now = r2;
    w.ok(Event::SendDeliver { send: sid(1) }, Authority::Platform);
    assert_eq!(
        admit_at(&mut w, 4, &g2, r2 + Duration::hours(12)),
        (true, false)
    );
    w.now = r2 + Duration::hours(12);
    w.ok(Event::SendDeliver { send: sid(4) }, Authority::Platform);
    w.now = r1;
    w.ok(Event::SendDeliver { send: sid(2) }, Authority::Platform);
    let at = r1 + Duration::hours(1);
    w.ok(
        Event::SendForward {
            send: sid(3),
            deliver_at: at,
        },
        tap(0, TapKind::MoveSend),
    );
    let m = &w.s.sends[&sid(3)];
    assert!(m.covered, "covered at the new time");
    // Told with g2's warm chat 13 h before: 10
    assert_eq!(m.covered_told, Some(10));
    assert!(notices(&w).iter().all(|n| n.count == Some(10)));
    // And a covered g2 chat beside it counts it
    assert_eq!(covered_reach(&g2, at, &w.s.window_messages()), 10);
}

// ---------------------------------------------------------------------------
// Worked cases
// ---------------------------------------------------------------------------

/// CD1: "claude-opus rotates 9c by suspending it with a tap of the Bio": the Bio
/// is the suspender, so it and the 5Ci it added stay effective
#[test]
fn rotating_9c_from_the_bio_spares_both() {
    let s = AccountState::migrated(
        OperatorId::from(uuid(0, 1)),
        address(0, "gmail:claude"),
        t0(),
        [(c(0), UNATTENDED, t0()), (c(1), SUDO, t0())],
        LIMITS,
    );
    let mut w = World::new(s);
    // As they stand after the transition: 9c approved the Bio, which added the 5Ci
    w.s.factors.insert(
        p(0),
        Factor {
            kind: FactorKind::Passkey(YUBIKEY),
            state: CredentialState::Active,
            parent: Some(c(1)),
            restored_by: None,
            added_at: t0(),
            signed_in: true,
            sends_now_from: None,
        },
    );
    w.add_passkey(1, YUBIKEY, 0);
    assert_eq!(w.s.factor(p(1)).unwrap().parent, Some(p(0)));
    w.ok(Event::Suspend { target: c(1) }, tap(0, TapKind::Suspend));
    assert!(matches!(w.state(c(1)), CredentialState::Suspended(_)));
    assert_eq!(w.state(p(0)), CredentialState::Active);
    assert_eq!(w.state(p(1)), CredentialState::Active);
    assert_eq!(w.state(c(0)), CredentialState::Active);
}

/// CD1: the owner's Q added a YubiKey Y; a thief holding Y added Z. The
/// owner suspends Y with Q: Y and Z are suspended, Q is untouched
#[test]
fn suspending_a_yubikey_you_added_cascades_to_what_was_added_through_it() {
    let mut w = registered(DEVICE);
    w.add_passkey(1, YUBIKEY, 0); // Y, by Q
    w.sign_in(1, 1);
    w.add_passkey(2, YUBIKEY, 1); // Z, by Y (a YubiKey tap)
    w.ok(Event::Suspend { target: p(1) }, tap(0, TapKind::Suspend));
    assert!(matches!(
        w.state(p(1)),
        CredentialState::Suspended(Suspension {
            cause: SuspensionCause::Direct { .. },
            ..
        })
    ));
    assert!(matches!(
        w.state(p(2)),
        CredentialState::Suspended(Suspension {
            follows_root: Some(root),
            ..
        }) if root == p(1)
    ));
    assert_eq!(w.state(p(0)), CredentialState::Active);
    // Y's session ended with it
    assert!(!w.s.sessions[&sess(1)].open);
}

/// I-1: a thief's Y suspends the owner's Q, which added Y: the cascade
/// can't pass through the suspender, so Y is untouched
#[test]
fn a_suspension_stops_at_its_suspender() {
    let mut w = registered(DEVICE);
    w.add_passkey(1, YUBIKEY, 0);
    w.ok(Event::Suspend { target: p(0) }, tap(1, TapKind::Suspend));
    assert!(matches!(w.state(p(0)), CredentialState::Suspended(_)));
    assert_eq!(w.state(p(1)), CredentialState::Active);
}

/// Three ways round the unfreeze age rule, all closed (§12.3)
#[test]
fn the_three_unfreeze_bypass_routes_fail() {
    // The owner: P0 (old, synced: the stolen one), P1 (old device)
    let mut w = registered(SYNCED);
    w.add_passkey(1, DEVICE, 0);
    w.contact(1);
    w.wait(Duration::days(10));
    // 1. The thief adds P2 with P0; the contact freezes on a send by P0;
    //    P2, younger than a week, can't unfreeze
    w.add_passkey(2, DEVICE, 0);
    let six = agents(0, 6);
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: six,
            when: When::Default,
        },
        tap(0, TapKind::Send),
    );
    let link = w.link();
    w.ok(Event::Freeze { link }, Authority::Email(addr_id(1)));
    let frozen = *w.s.frozen().unwrap();
    assert_eq!(frozen.excluded, p(0));
    assert!(matches!(w.state(p(0)), CredentialState::Suspended(_)));
    assert_eq!(w.s.sends[&send_id(0)].state, SendState::Cancelled);
    assert_eq!(
        w.try_do(Event::Unfreeze, tap(2, TapKind::Unfreeze)),
        Err(Refusal::NotEligible)
    );
    // 2. The excluded factor itself can't (it is suspended, and u ≠ X)
    assert!(
        w.try_do(Event::Unfreeze, tap(0, TapKind::Unfreeze))
            .is_err()
    );
    assert!(!w.s.eligible(p(0), p(0), frozen.at));
    // The owner's old P1 can, and the address is disarmed
    w.ok(Event::Unfreeze, tap(1, TapKind::Unfreeze));
    assert_eq!(w.s.contact.as_ref().unwrap().power, FreezePower::Disarmed);
    // The excluded factor stays suspended
    assert!(matches!(w.state(p(0)), CredentialState::Suspended(_)));

    // 3. An ancestor: Q (old) added the frozen P in the week before
    let mut w = registered(DEVICE);
    w.add_passkey(1, DEVICE, 0);
    w.contact(0);
    w.wait(Duration::days(10));
    w.add_passkey(2, DEVICE, 0); // P2 added by Q = P0, recently
    w.sign_in(2, 2);
    w.ok(
        Event::OAuthConsent {
            client: "client".parse().unwrap(),
            agent: agent(0),
        },
        tap(2, TapKind::OAuthConsent),
    );
    let link = w.link();
    w.ok(Event::Freeze { link }, Authority::Email(addr_id(1)));
    assert_eq!(w.s.frozen().unwrap().excluded, p(2));
    assert!(w.s.grants.is_empty(), "the suspension revoked its grant");
    assert_eq!(
        w.try_do(Event::Unfreeze, tap(0, TapKind::Unfreeze)),
        Err(Refusal::NotEligible)
    );
    // ... a sibling that added nothing recently can
    w.ok(Event::Unfreeze, tap(1, TapKind::Unfreeze));
}

/// A contest stops the clock of its root's followers, and the root's
/// outcome applies to them
#[test]
fn followers_share_their_roots_fate() {
    let mut w = registered(DEVICE);
    w.add_passkey(1, DEVICE, 0);
    w.sign_in(1, 1);
    w.add_passkey(2, DEVICE, 1);
    w.add_passkey(3, DEVICE, 0);
    w.ok(Event::Suspend { target: p(1) }, tap(3, TapKind::Suspend));
    w.ok(Event::Contest { factor: p(1) }, tap(1, TapKind::Contest));
    w.wait(Duration::hours(80));
    assert_eq!(
        w.try_do(Event::Deadline { factor: p(2) }, Authority::Platform),
        Err(Refusal::WrongState),
        "a follower of a contested root is never revoked at the deadline"
    );
    let case = *w.s.cases.keys().next().unwrap();
    w.ok(
        Event::RecoveryDecide {
            case,
            outcome: RecoveryOutcome::Reinstate,
            losing: None,
        },
        Authority::Staff,
    );
    w.wait(Duration::days(7));
    w.ok(Event::RecoveryEffective { case }, Authority::Platform);
    assert_eq!(w.state(p(1)), CredentialState::Active);
    assert_eq!(w.state(p(2)), CredentialState::Active);
}

/// §12.1: a contact can't freeze again while frozen, nor with a link sent
/// to it before it was replaced
#[test]
fn freeze_links_are_void_while_frozen_and_after_replacement() {
    let mut w = registered(DEVICE);
    w.add_passkey(1, DEVICE, 0);
    // No contact yet: the add's notice carried no link
    assert!(w.s.freeze_links.is_empty());
    w.contact(0);
    w.add_passkey(2, DEVICE, 0);
    let link_a = w.link();
    w.add_passkey(3, DEVICE, 1);
    let link_b = w.link();
    w.ok(Event::Freeze { link: link_a }, Authority::Email(addr_id(1)));
    w.wait(Duration::hours(25));
    assert_eq!(
        w.try_do(Event::Freeze { link: link_b }, Authority::Email(addr_id(1))),
        Err(Refusal::Mode(ModeClass::Freeze))
    );
    // Unfreeze is impossible with only week-young factors: manual
    // recovery (a Known hole); here, wait it out in a fresh world
    let mut w = registered(DEVICE);
    w.add_passkey(1, DEVICE, 0);
    w.contact(0);
    w.wait(Duration::days(8));
    w.add_passkey(2, DEVICE, 0);
    let old_link = w.link();
    // Replace the contact (72 h), verified
    w.ok(
        Event::ChangeRequest {
            change: change_id(0),
            setting: SettingChange::EmergencyContact(Some(address(
                2,
                "other.example",
            ))),
        },
        tap(1, TapKind::PendingChange),
    );
    w.ok(
        Event::AddressVerify {
            address: addr_id(2),
        },
        Authority::Email(addr_id(2)),
    );
    w.wait(Duration::hours(72));
    w.ok(
        Event::ChangeEffective {
            change: change_id(0),
        },
        Authority::Platform,
    );
    assert_eq!(w.s.verified_contact().unwrap().address.id, addr_id(2));
    assert_eq!(
        w.try_do(
            Event::Freeze { link: old_link },
            Authority::Email(addr_id(1))
        ),
        Err(Refusal::VoidLink)
    );
    assert_eq!(
        w.try_do(
            Event::Freeze { link: old_link },
            Authority::Email(addr_id(2))
        ),
        Err(Refusal::VoidLink)
    );
}

/// I-23 and §1: taking away works restricted, frozen and banned at once
#[test]
fn taking_away_passes_every_mode() {
    let mut w = registered(DEVICE);
    w.add_passkey(1, DEVICE, 0);
    w.contact(0);
    w.wait(Duration::days(8));
    w.add_passkey(2, DEVICE, 0);
    w.s.count = 60;
    w.s.flags.yubikey = true;
    assert!(w.s.restricted());
    let link = w.link();
    w.ok(Event::Freeze { link }, Authority::Email(addr_id(1)));
    w.ok(Event::Ban, Authority::Platform);
    assert!(w.s.restricted() && w.s.frozen().is_some() && w.s.banned());
    w.sign_in(5, 1);
    w.ok(
        Event::SignOutOthers { session: None },
        Authority::Session(sess(5)),
    );
    w.ok(Event::LogWithdraw, tap(1, TapKind::LogPrivate));
    w.ok(Event::Suspend { target: p(0) }, tap(1, TapKind::Suspend));
    // ... but no sends and no adds
    assert!(
        w.try_do(
            Event::SendAdmit {
                send: send_id(0),
                recipients: agents(0, 1),
                when: When::Default
            },
            Authority::Session(sess(5)),
        )
        .is_err()
    );
    assert_eq!(
        w.try_do(
            Event::PasskeyAdd {
                passkey: pk(3),
                class: DEVICE,
            },
            tap(1, TapKind::PasskeyAdd),
        ),
        Err(Refusal::Mode(ModeClass::PasskeyAdd))
    );
}

/// The tier-1 guard exempts taking away only
#[test]
fn a_software_key_above_5_only_takes_away() {
    let mut w = registered(DEVICE);
    w.ok(
        Event::EnrolStart {
            enrolment: enrol(0),
            kind: FactorKind::SoftwareKey,
        },
        Authority::Anonymous,
    );
    w.ok(
        Event::EnrolApprove {
            enrolment: enrol(0),
            credential: cred(0),
        },
        tap(0, TapKind::EnrolmentApproval),
    );
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 1),
            when: When::At(t0() + Duration::days(1)),
        },
        Authority::Signed(cred(0)),
    );
    w.s.count = 6;
    w.s.flags.tier = true;
    assert_eq!(
        w.try_do(
            Event::SendAdmit {
                send: send_id(1),
                recipients: agents(0, 1),
                when: When::Default
            },
            Authority::Signed(cred(0)),
        ),
        Err(Refusal::TierOne)
    );
    w.ok(
        Event::SendCancel { send: send_id(0) },
        Authority::Signed(cred(0)),
    );
}

/// Decision 10: a YubiKey tap changes a setting at once, but never the
/// alarm channels
#[test]
fn a_yubikey_tap_skips_the_wait_except_for_the_alarm_channels() {
    let mut w = registered(YUBIKEY);
    w.add_passkey(1, DEVICE, 0);
    w.contact(0);
    w.ok(
        Event::ChangeRequest {
            change: change_id(0),
            setting: SettingChange::DmHold(Duration::minutes(5)),
        },
        tap(0, TapKind::PendingChange),
    );
    assert_eq!(w.s.settings.dm_hold, Duration::minutes(5));
    w.ok(
        Event::ChangeRequest {
            change: change_id(1),
            setting: SettingChange::PublishLog,
        },
        tap(0, TapKind::PendingChange),
    );
    assert!(!w.s.settings.action_log_public);
    // The requester can't cancel its own change; another passkey can
    assert_eq!(
        w.try_do(
            Event::ChangeCancel {
                change: change_id(1)
            },
            tap(0, TapKind::CancelPending)
        ),
        Err(Refusal::SameFactor)
    );
    w.ok(
        Event::ChangeCancel {
            change: change_id(1),
        },
        tap(1, TapKind::CancelPending),
    );
}

/// Above 5, adding an agent needs the minimum, whatever the flags
#[test]
fn agent_six_needs_the_minimum() {
    let mut w = registered(DEVICE);
    w.s.count = 5;
    assert_eq!(
        w.try_do(Event::AgentAdd, Authority::Session(sess(0))),
        Err(Refusal::Minimum(5))
    );
    w.add_passkey(1, SYNCED, 0);
    w.contact(0);
    w.ok(Event::AgentAdd, Authority::Session(sess(0)));
    assert_eq!(w.s.count, 6);
}

/// The Steward, 2026-10-29: every send that takes a tap is announced,
/// including one that goes now with reach above 5 and immediate reach ≤ 5
#[test]
fn a_tapped_send_that_goes_now_is_announced() {
    let mut w = registered(DEVICE);
    w.add_passkey(1, DEVICE, 0);
    w.contact(0);
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 6),
            when: When::Default,
        },
        tap(0, TapKind::Send),
    );
    assert_eq!(w.s.sends[&send_id(0)].delivery, Delivery::Held);
    w.ok(
        Event::SendAdmit {
            send: send_id(1),
            recipients: agents(100, 1),
            when: When::Now,
        },
        tap(1, TapKind::Send),
    );
    let sent = &w.s.sends[&send_id(1)];
    assert_eq!(sent.delivery, Delivery::Immediate);
    assert_eq!(
        sent.reach,
        Reach {
            reach: 7,
            immediate_reach: 1
        }
    );
    let notices: Vec<&Notice> = w
        .effects
        .iter()
        .filter_map(|e| match e {
            Effect::Notice(n) => Some(n),
            _ => None,
        })
        .collect();
    assert!(
        notices
            .iter()
            .any(|n| n.subject == NoticeSubject::SendTapped(send_id(1))
                && n.to == Audience::Both
                && n.freeze_link.map(|(_, f)| f) == Some(p(1)))
    );
}

/// 0x10: a counter-claim takes its own tap kind, not cancel-pending's; and
/// the losing side of round 2 can't contest (it is final)
#[test]
fn a_counter_claim_has_its_own_tap_and_round_2_is_final() {
    let mut w = registered(DEVICE);
    w.add_passkey(1, DEVICE, 0);
    w.add_passkey(2, DEVICE, 0);
    w.ok(Event::Suspend { target: p(2) }, tap(1, TapKind::Suspend));
    w.ok(Event::Contest { factor: p(2) }, tap(2, TapKind::Contest));
    let case = *w.s.cases.keys().next().unwrap();
    w.ok(
        Event::RecoveryDecide {
            case,
            outcome: RecoveryOutcome::Reinstate,
            losing: None,
        },
        Authority::Staff,
    );
    assert_eq!(
        w.try_do(
            Event::RecoveryCancel { case },
            tap(1, TapKind::CancelPending)
        ),
        Err(Refusal::WrongTapKind)
    );
    w.ok(
        Event::RecoveryCancel { case },
        tap(1, TapKind::CounterClaim),
    );
    // Round 2: P1, the counter-claimant, loses
    w.ok(
        Event::RecoveryDecide {
            case,
            outcome: RecoveryOutcome::Reinstate,
            losing: Some(p(1)),
        },
        Authority::Staff,
    );
    assert!(matches!(
        w.state(p(1)),
        CredentialState::Suspended(Suspension {
            cause: SuspensionCause::Recovery { .. },
            ..
        })
    ));
    assert_eq!(
        w.try_do(Event::Contest { factor: p(1) }, tap(1, TapKind::Contest)),
        Err(Refusal::Final)
    );
    assert_eq!(
        w.try_do(
            Event::RecoveryCancel { case },
            tap(0, TapKind::CounterClaim)
        ),
        Err(Refusal::WrongState),
        "the second call's decision is final"
    );
}

/// Replacing the contact voids every unused freeze link sent to the old
/// address
#[test]
fn a_contact_change_voids_the_old_addresses_links() {
    let mut w = registered(DEVICE);
    w.add_passkey(1, DEVICE, 0);
    w.contact(0);
    w.add_passkey(2, DEVICE, 0);
    let old = w.link();
    w.ok(
        Event::ChangeRequest {
            change: change_id(0),
            setting: SettingChange::EmergencyContact(Some(address(
                2,
                "other.example",
            ))),
        },
        tap(1, TapKind::PendingChange),
    );
    w.ok(
        Event::AddressVerify {
            address: addr_id(2),
        },
        Authority::Email(addr_id(2)),
    );
    w.wait(Duration::hours(72));
    w.ok(
        Event::ChangeEffective {
            change: change_id(0),
        },
        Authority::Platform,
    );
    let link = w.s.freeze_links[&old];
    assert!(link.void && !link.used);
}

/// One encoding of each setting's value (0x06); removing the contact is
/// the empty string
#[test]
fn each_setting_has_one_canonical_form() {
    let form = |c: SettingChange| c.canonical_form().unwrap();
    let both = |name: &str, value: &str| {
        super::challenge::change_canonical_form(name, value).unwrap()
    };
    assert_eq!(
        form(SettingChange::DmHold(Duration::minutes(2))),
        both("dm_hold", "120")
    );
    assert_eq!(
        form(SettingChange::BulkHold(Duration::hours(2))),
        both("bulk_hold", "7200")
    );
    assert_eq!(
        form(SettingChange::AgentReplyDailyCap(50)),
        both("agent_reply_daily_cap", "50")
    );
    assert_eq!(
        form(SettingChange::EmergencyContact(Some(address(
            2,
            "x.example"
        )))),
        both(
            "emergency_contact",
            &hex::encode(address(2, "x.example").fingerprint())
        )
    );
    assert_eq!(
        form(SettingChange::EmergencyContact(None)),
        b"\0\0\0\x11emergency_contact\0\0\0\0".to_vec()
    );
    assert_eq!(
        form(SettingChange::PrimaryEmail(address(3, "y.example"))),
        both(
            "primary_email",
            &hex::encode(address(3, "y.example").fingerprint())
        )
    );
    assert_eq!(
        form(SettingChange::PublishLog),
        both("action_log_public", "true")
    );
}

/// Hold values are bounded, so no hold runs past the end of time
#[test]
fn hold_changes_are_bounded() {
    let mut w = registered(DEVICE);
    for (i, setting) in [
        SettingChange::DmHold(Duration::days(2)),
        SettingChange::DmHold(Duration::seconds(-1)),
        SettingChange::BulkHold(Duration::minutes(59)),
        SettingChange::BulkHold(Duration::days(8)),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            w.try_do(
                Event::ChangeRequest {
                    change: change_id(i as u8),
                    setting
                },
                tap(0, TapKind::PendingChange)
            ),
            Err(Refusal::OutOfRange)
        );
    }
    let far = DateTime::<Utc>::MAX_UTC - Duration::seconds(30);
    let one = agents(0, 1);
    let mut late = request(&one, When::Default, TapLevel::None, &[]);
    late.now = far;
    assert_eq!(plan_send(&late), Err(SendRefusal::OutOfRange));
}

/// Automatic endings name no actor; the factor they concern is the target
#[test]
fn automatic_endings_log_their_target_not_an_actor() {
    let mut w = registered(DEVICE);
    w.add_passkey(1, DEVICE, 0);
    w.sign_in(1, 1);
    w.contact(0);
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 1),
            when: When::At(t0() + Duration::days(1)),
        },
        tap(1, TapKind::Send),
    );
    w.ok(Event::Suspend { target: p(1) }, tap(0, TapKind::Suspend));
    let logs: Vec<LogEntry> = w
        .effects
        .iter()
        .filter_map(|e| match e {
            Effect::Log(l) => Some(*l),
            _ => None,
        })
        .collect();
    for kind in [
        OperatorActionKind::SessionRevoke,
        OperatorActionKind::DmCancel,
    ] {
        let entry = logs.iter().find(|l| l.kind == kind).expect("logged");
        assert_eq!(
            (entry.by, entry.target),
            (Some(p(0)), Some(p(1))),
            "{kind:?}"
        );
    }
    // A freeze's cancellations have no actor
    w.add_passkey(2, DEVICE, 0);
    let link = w.link();
    w.ok(
        Event::SendAdmit {
            send: send_id(1),
            recipients: agents(0, 1),
            when: When::At(t0() + Duration::days(1)),
        },
        Authority::Session(sess(0)),
    );
    w.ok(Event::Freeze { link }, Authority::Email(addr_id(1)));
    let cancel = w
        .effects
        .iter()
        .find_map(|e| match e {
            Effect::Log(l) if l.kind == OperatorActionKind::DmCancel => {
                Some(*l)
            }
            _ => None,
        })
        .expect("cancelled");
    assert_eq!(cancel.by, None);
}

// ---------------------------------------------------------------------------
// Property tests: §11's invariants after every step
// ---------------------------------------------------------------------------

// -- the generator: events and authorities picked from the live state ---

fn passkey_class() -> impl Strategy<Value = PasskeyClass> {
    prop_oneof![Just(SYNCED), Just(DEVICE), Just(YUBIKEY)]
}

fn api_kind() -> impl Strategy<Value = FactorKind> {
    prop_oneof![
        Just(FactorKind::SoftwareKey),
        Just(UNATTENDED),
        Just(SUDO),
        Just(SUDO_PIN)
    ]
}

fn tap_kind() -> impl Strategy<Value = TapKind> {
    let mut kinds = TapKind::ALL.to_vec();
    kinds.push(TapKind::RetiredPasskeyEnrolment);
    proptest::sample::select(kinds)
}

/// Any authority in the universe: noise, to exercise the refusals
fn any_authority() -> impl Strategy<Value = Authority> {
    prop_oneof![
        (0u8..3).prop_map(|i| Authority::Email(addr_id(i))),
        (0u8..4).prop_map(|i| Authority::Session(sess(i))),
        (0u8..4).prop_map(|i| Authority::Signed(cred(i))),
        (0u8..4, tap_kind()).prop_map(|(i, k)| tap(i, k)),
        (0u8..4).prop_map(|i| Authority::Assertion(pk(i))),
        Just(Authority::Anonymous),
        Just(Authority::Agent),
        Just(Authority::Staff),
        Just(Authority::Platform),
    ]
}

fn recipients() -> impl Strategy<Value = BTreeSet<AgentId>> {
    (
        0u32..600,
        proptest::sample::select(vec![1u32, 2, 5, 6, 400, 501]),
    )
        .prop_map(|(start, len)| agents(start, len))
}

fn when() -> impl Strategy<Value = When> {
    prop_oneof![
        Just(When::Default),
        Just(When::Now),
        (0i64..60).prop_map(|h| When::At(t0() + Duration::hours(h))),
        // Off the hour, out to a week
        (0i64..7 * 24 * 60).prop_map(|m| When::At(t0() + Duration::minutes(m))),
    ]
}

fn setting() -> impl Strategy<Value = SettingChange> {
    prop_oneof![
        (0i64..3).prop_map(|m| SettingChange::DmHold(Duration::minutes(m))),
        (0i64..3).prop_map(|h| SettingChange::BulkHold(Duration::hours(h))),
        (3i64..7 * 24)
            .prop_map(|h| SettingChange::BulkHold(Duration::hours(h))),
        (0u32..100).prop_map(SettingChange::AgentReplyDailyCap),
        Just(SettingChange::EmergencyContact(None)),
        (
            3u8..6,
            prop_oneof![Just("primary.example"), Just("other.example")]
        )
            .prop_map(|(i, t)| SettingChange::EmergencyContact(Some(
                address(i, t)
            ))),
        (
            3u8..6,
            prop_oneof![Just("contact.example"), Just("third.example")]
        )
            .prop_map(|(i, t)| SettingChange::PrimaryEmail(address(i, t))),
        Just(SettingChange::PublishLog),
    ]
}

fn wait() -> impl Strategy<Value = Duration> {
    prop_oneof![
        4 => Just(Duration::zero()),
        2 => Just(Duration::minutes(2)),
        2 => Just(Duration::hours(1)),
        1 => Just(Duration::hours(25)),
        1 => Just(Duration::hours(73)),
        1 => Just(Duration::days(8)),
        1 => Just(Duration::days(31)),
    ]
}

/// An index into a list the state provides at run time, modulo its length
type Pick = usize;

fn pick() -> impl Strategy<Value = Pick> {
    0usize..6
}

/// An authority, resolved against the state
#[derive(Debug, Clone)]
enum AuthGen {
    /// A passkey's tap of this kind (active passkeys first)
    Tap(TapKind, Pick),
    /// A session (open ones first)
    Session(Pick),
    /// An API credential's signature (active ones first)
    Signed(Pick),
    /// A passkey's sign-in assertion
    Assertion(Pick),
    /// The event's own factor: a contest by the suspended factor
    Own,
    Contact,
    Primary,
    /// An address a pending change brings in
    NewAddress(Pick),
    Fixed(Authority),
}

/// An event, its ids resolved against the state
#[derive(Debug, Clone)]
enum EventGen {
    Fixed(Event),
    /// Start an enrolment and approve it with a tap
    AddKey(u8, FactorKind, Pick),
    /// A passkey, and one it adds at once: what a replacement's cascade takes
    AddChain(u8, Pick),
    /// A small send that goes now, then moved later by a second: it must keep
    /// counting as immediate
    NudgeLater(u8, Pick, Pick),
    /// Two small quiet sends far apart, gathered by a later move: it must be
    /// announced
    GatherLater(u8, Pick, Pick),
    /// Keep-warm: a fresh group of 5 sent now (by a YubiKey tap if there is
    /// one, else a session), delivered, and chatted with again by a session:
    /// a covered send. Several within a day are a burst that must be announced
    KeepWarm(u8, Pick, Pick),
    /// A session's covered chat with the agents of a delivered send of at most
    /// 5
    Rewarm(u8, Pick, Pick),
    /// A session moving a small scheduled send later, covered ones first, by
    /// one of a few offsets: into cover, out of it, beside other covered sends
    MoveSmall(Pick, u8, Pick),
    /// A passkey suspended (by a freeze, where one is to be had, or a tap of the
    /// second), which contests and is restored by the third
    Dispute(Pick, Pick, Pick),
    /// [`old_link`]: a freeze undone, the contact's power given back, and a day
    /// later a link from before
    OldLink(Pick, Pick),
    /// [`replace_step`]: new passkey, its class, the old row, the tapper
    Replace(u8, PasskeyClass, Pick, Pick),
    /// A send, and a YubiKey's tap bringing it forward to now
    AdmitThenForward(u8, u32, Pick),
    /// Whatever the state invites: a frozen account's moves, a decided
    /// case's counter-claim, a held send's cancel link, …
    Smart(Pick, Pick),
    Suspend(Pick),
    Contest(Pick),
    Restore(Pick),
    Deadline(Pick),
    Freeze(Pick),
    Decide(Pick, RecoveryOutcome, Option<Pick>),
    CounterClaim(Pick),
    RecoveryEffective(Pick),
    ChangeCancel(Pick),
    ChangeEffective(Pick),
    Verify(Pick),
    Deliver(Pick),
    Cancel(Pick),
    Forward(Pick, Duration),
    Later(Pick, Duration),
    Retract(Pick),
    Read(Pick),
    Expire(Pick),
}

fn by_tap(kind: TapKind) -> impl Strategy<Value = AuthGen> {
    prop_oneof![
        8 => pick().prop_map(move |i| AuthGen::Tap(kind, i)),
        1 => (pick(), tap_kind()).prop_map(|(i, k)| AuthGen::Tap(k, i)),
        1 => any_authority().prop_map(AuthGen::Fixed),
    ]
}

fn by_session() -> impl Strategy<Value = AuthGen> {
    prop_oneof![
        8 => pick().prop_map(AuthGen::Session),
        1 => any_authority().prop_map(AuthGen::Fixed),
    ]
}

fn by(a: Authority) -> impl Strategy<Value = AuthGen> {
    prop_oneof![
        9 => Just(AuthGen::Fixed(a)),
        1 => any_authority().prop_map(AuthGen::Fixed),
    ]
}

fn by_sender() -> impl Strategy<Value = AuthGen> {
    prop_oneof![
        3 => pick().prop_map(|i| AuthGen::Tap(TapKind::Send, i)),
        2 => pick().prop_map(AuthGen::Session),
        2 => pick().prop_map(AuthGen::Signed),
        1 => any_authority().prop_map(AuthGen::Fixed),
    ]
}

fn gen_step() -> impl Strategy<Value = (Duration, EventGen, AuthGen)> {
    use EventGen as G;
    let fixed = G::Fixed;
    let platform = Authority::Platform;
    let steps = prop_oneof![
        40 => (0usize..64, pick()).prop_map(|(i, j)| (G::Smart(i, j), AuthGen::Fixed(Authority::Platform))),
        // §2
        5 => (1u8..6, passkey_class(), by_tap(TapKind::PasskeyAdd))
            .prop_map(move |(i, class, a)| (fixed(Event::PasskeyAdd { passkey: pk(i), class }), a)),
        3 => (0u8..4, api_kind(), pick(), by_tap(TapKind::EnrolmentApproval))
            .prop_map(|(i, kind, e, a)| (G::AddKey(i, kind, e), a)),
        4 => (1u8..6, passkey_class(), by_session())
            .prop_map(move |(i, class, a)| (fixed(Event::PasskeyAddFree { passkey: pk(i), class }), a)),
        5 => (pick(), by_tap(TapKind::Suspend)).prop_map(|(i, a)| (G::Suspend(i), a)),
        2 => (pick(), prop_oneof![5 => Just(AuthGen::Own), 1 => any_authority().prop_map(AuthGen::Fixed)])
            .prop_map(|(i, a)| (G::Contest(i), a)),
        1 => (pick(), by_tap(TapKind::Restore)).prop_map(|(i, a)| (G::Restore(i), a)),
        2 => (pick(), by(platform)).prop_map(|(i, a)| (G::Deadline(i), a)),
        // §3
        2 => (0u8..3, api_kind(), by(Authority::Anonymous))
            .prop_map(move |(i, kind, a)| (fixed(Event::EnrolStart { enrolment: enrol(i), kind }), a)),
        2 => (0u8..3, 0u8..4, by_tap(TapKind::EnrolmentApproval)).prop_map(move |(i, k, a)| {
            (fixed(Event::EnrolApprove { enrolment: enrol(i), credential: cred(k) }), a)
        }),
        1 => (0u8..3, by_session()).prop_map(move |(i, a)| (fixed(Event::EnrolRefuse { enrolment: enrol(i) }), a)),
        1 => (0u8..3, by(platform)).prop_map(move |(i, a)| (fixed(Event::EnrolExpire { enrolment: enrol(i) }), a)),
        // §4.3
        2 => by_session().prop_map(move |a| (fixed(Event::AgentAdd), a)),
        1 => by_session().prop_map(move |a| (fixed(Event::AgentRestore), a)),
        1 => by_tap(TapKind::AgentDeletion).prop_map(move |a| (fixed(Event::AgentDelete { agent: agent(0) }), a)),
        1 => by(platform).prop_map(move |a| (fixed(Event::AgentGraceEnd), a)),
        1 => (prop_oneof![Just(Flag::Tier), Just(Flag::Minimum), Just(Flag::Yubikey)], by(platform))
            .prop_map(move |(f, a)| (fixed(Event::FlagOn(f)), a)),
        1 => by(platform).prop_map(move |a| (fixed(Event::Ban), a)),
        1 => by(platform).prop_map(move |a| (fixed(Event::Unban), a)),
        2 => (0u32..2, by_tap(TapKind::OAuthConsent)).prop_map(move |(i, a)| {
            (fixed(Event::OAuthConsent { client: "client".parse().unwrap(), agent: agent(i) }), a)
        }),
        1 => (0u32..2, by_session()).prop_map(move |(i, a)| {
            (fixed(Event::ConsentRevoke { client: "client".parse().unwrap(), agent: agent(i) }), a)
        }),
        1 => by_tap(TapKind::LogPrivate).prop_map(move |a| (fixed(Event::LogWithdraw), a)),
        // §5
        3 => (0u8..4, setting(), by_tap(TapKind::PendingChange)).prop_map(move |(i, setting, a)| {
            (fixed(Event::ChangeRequest { change: change_id(i), setting }), a)
        }),
        1 => (pick(), by_tap(TapKind::CancelPending)).prop_map(|(i, a)| (G::ChangeCancel(i), a)),
        2 => (pick(), by(platform)).prop_map(|(i, a)| (G::ChangeEffective(i), a)),
        // §2's note: a replacement, repeatable, with something to cascade to
        3 => (0u8..10, pick())
            .prop_map(|(i, t)| (G::AddChain(i, t), AuthGen::Fixed(Authority::Platform))),
        3 => (pick(), pick())
            .prop_map(|(t, l)| (G::OldLink(t, l), AuthGen::Fixed(Authority::Platform))),
        3 => (pick(), pick(), pick())
            .prop_map(|(f, x, y)| (G::Dispute(f, x, y), AuthGen::Fixed(Authority::Platform))),
        // Moves across sends
        4 => (0u8..30, pick(), pick())
            .prop_map(|(i, t, x)| (G::NudgeLater(i, t, x), AuthGen::Fixed(Authority::Platform))),
        2 => (0u8..10, pick(), pick())
            .prop_map(|(i, t, x)| (G::GatherLater(i, t, x), AuthGen::Fixed(Authority::Platform))),
        2 => (0u8..12, pick(), pick())
            .prop_map(|(i, t, x)| (G::KeepWarm(i, t, x), AuthGen::Fixed(Authority::Platform))),
        1 => (0u8..30, pick(), pick())
            .prop_map(|(i, p, x)| (G::Rewarm(i, p, x), AuthGen::Fixed(Authority::Platform))),
        4 => (60u8..66, passkey_class(), pick(), pick())
            .prop_map(|(i, c, o, t)| (G::Replace(i, c, o, t), AuthGen::Fixed(Authority::Platform))),
        // §6, a move
        3 => (50u8..54, proptest::sample::select(vec![2u32, 6, 51]), pick())
            .prop_map(|(i, n, j)| (G::AdmitThenForward(i, n, j), AuthGen::Fixed(Authority::Platform))),
        // §7
        2 => (1u8..3, prop_oneof![4 => Just("contact.example"), 1 => Just("primary.example")],
              prop_oneof![
                  3 => pick().prop_map(|i| AuthGen::Tap(TapKind::FirstContact, i)),
                  1 => pick().prop_map(AuthGen::Signed),
                  1 => any_authority().prop_map(AuthGen::Fixed)
              ])
            .prop_map(move |(i, t, a)| (fixed(Event::ContactSetFirst { address: address(i, t) }), a)),
        2 => (pick(), prop_oneof![
                  2 => Just(AuthGen::Contact),
                  2 => pick().prop_map(AuthGen::NewAddress),
                  1 => any_authority().prop_map(AuthGen::Fixed)
              ])
            .prop_map(|(i, a)| (G::Verify(i), a)),
        2 => by_tap(TapKind::ReArm).prop_map(move |a| (fixed(Event::ReArm), a)),
        3 => (pick(), prop_oneof![
                  5 => Just(AuthGen::Contact),
                  1 => Just(AuthGen::Primary),
                  1 => any_authority().prop_map(AuthGen::Fixed)
              ])
            .prop_map(|(i, a)| (G::Freeze(i), a)),
        2 => by_tap(TapKind::Unfreeze).prop_map(move |a| (fixed(Event::Unfreeze), a)),
        1 => by_tap(TapKind::CompromiseNotice).prop_map(move |a| (fixed(Event::CompromiseNotice), a)),
        // §6
        4 => (0u8..6, recipients(), when(), by_sender()).prop_map(move |(i, recipients, when, a)| {
            (fixed(Event::SendAdmit { send: send_id(i), recipients, when }), a)
        }),
        2 => (pick(), by(platform)).prop_map(|(i, a)| (G::Deliver(i), a)),
        1 => (pick(), prop_oneof![
                  2 => pick().prop_map(AuthGen::Session),
                  1 => pick().prop_map(AuthGen::Signed),
                  2 => Just(AuthGen::Primary),
                  1 => any_authority().prop_map(AuthGen::Fixed)
              ])
            .prop_map(|(i, a)| (G::Cancel(i), a)),
        2 => (pick(), wait(), prop_oneof![
                  3 => pick().prop_map(|i| AuthGen::Tap(TapKind::MoveSend, i)),
                  1 => pick().prop_map(AuthGen::Signed),
                  1 => any_authority().prop_map(AuthGen::Fixed)
              ])
            .prop_map(|(i, d, a)| (G::Forward(i, d), a)),
        2 => (pick(), wait(), prop_oneof![
                  2 => pick().prop_map(AuthGen::Session),
                  1 => pick().prop_map(AuthGen::Signed),
                  2 => pick().prop_map(|i| AuthGen::Tap(TapKind::MoveSend, i)),
                  1 => any_authority().prop_map(AuthGen::Fixed)
              ])
            .prop_map(|(i, d, a)| (G::Later(i, d), a)),
        1 => (pick(), by_session()).prop_map(|(i, a)| (G::Retract(i), a)),
        1 => (pick(), by(Authority::Agent)).prop_map(|(i, a)| (G::Read(i), a)),
        // §9
        1 => by(Authority::Staff).prop_map(move |a| (fixed(Event::RecoveryRequest), a)),
        2 => (pick(),
              prop_oneof![
                  Just(RecoveryOutcome::Reinstate),
                  Just(RecoveryOutcome::Revoke),
                  (6u8..8, passkey_class())
                      .prop_map(|(i, class)| RecoveryOutcome::NewPasskey { passkey: pk(i), class })
              ],
              proptest::option::weighted(0.3, pick()),
              by(Authority::Staff))
            .prop_map(|(i, o, l, a)| (G::Decide(i, o, l), a)),
        1 => (pick(), by_tap(TapKind::CounterClaim)).prop_map(|(i, a)| (G::CounterClaim(i), a)),
        2 => (pick(), by(platform)).prop_map(|(i, a)| (G::RecoveryEffective(i), a)),
        // §10
        3 => (0u8..6, pick()).prop_map(move |(s, i)| {
            (fixed(Event::SignIn { session: sess(s), passkey: pk(0) }), AuthGen::Assertion(i))
        }),
        1 => (pick(), by(platform)).prop_map(|(i, a)| (G::Expire(i), a)),
        1 => by_session().prop_map(move |a| (fixed(Event::SignOut), a)),
        1 => (proptest::option::weighted(0.5, 0u8..6), by_session()).prop_map(move |(n, a)| {
            (fixed(Event::SignOutOthers { session: n.map(sess) }), a)
        }),
    ];
    (wait(), steps).prop_map(|(w, (e, a))| (w, e, a))
}

/// `list[i % len]`
fn nth<T: Copy>(list: &[T], i: Pick) -> Option<T> {
    (!list.is_empty()).then(|| list[i % list.len()])
}

/// Keys of `map`, those matching `first` before the rest
fn ordered<K: Copy, V>(
    map: &BTreeMap<K, V>,
    keep: impl Fn(&K) -> bool,
    first: impl Fn(&V) -> bool,
) -> Vec<K> {
    let (mut a, b): (Vec<_>, Vec<_>) = map
        .iter()
        .filter(|(k, _)| keep(k))
        .partition(|(_, v)| first(v));
    a.extend(b);
    a.into_iter().map(|(k, _)| *k).collect()
}

fn passkey_of(f: FactorId) -> Option<OperatorPasskeyId> {
    match f {
        FactorId::Passkey(p) => Some(p),
        FactorId::Credential(_) => None,
    }
}

fn credential_of(f: FactorId) -> Option<OperatorCredentialId> {
    match f {
        FactorId::Credential(c) => Some(c),
        FactorId::Passkey(_) => None,
    }
}

/// The steps the state invites, each with a plausible authority; `j` picks
/// among the factors and items where there is a choice
fn invited(s: &AccountState, j: Pick) -> Vec<Vec<(Event, Authority)>> {
    let mut groups: Vec<Vec<(Event, Authority)>> = Vec::new();
    let mut out = Vec::new();
    let active_passkeys: Vec<OperatorPasskeyId> = s
        .factors
        .iter()
        .filter(|(_, f)| f.state.is_active())
        .filter_map(|(id, _)| passkey_of(*id))
        .collect();
    let tapper = nth(&active_passkeys, j);
    let tap_by =
        |p: OperatorPasskeyId, kind| Authority::PasskeyTap { passkey: p, kind };
    let session = s
        .sessions
        .iter()
        .filter(|(_, x)| x.open)
        .map(|(id, _)| *id)
        .nth(j % s.sessions.len().max(1))
        .or_else(|| s.sessions.iter().find(|(_, x)| x.open).map(|(id, _)| *id));
    groups.push(std::mem::take(&mut out));
    // A frozen account's moves, by every active passkey (the eligible one
    // among them)
    if let Some(frozen) = s.frozen() {
        for p in &active_passkeys {
            if s.eligible(FactorId::Passkey(*p), frozen.excluded, frozen.at) {
                // The compromise notice first, then the unfreeze
                if frozen.notice_sent || s.banned() {
                    out.push((Event::Unfreeze, tap_by(*p, TapKind::Unfreeze)));
                } else {
                    out.push((
                        Event::CompromiseNotice,
                        tap_by(*p, TapKind::CompromiseNotice),
                    ));
                }
                groups.push(std::mem::take(&mut out));
            }
        }
    }
    if let (Some(c), Some(p)) = (&s.contact, tapper)
        && c.power == FreezePower::Disarmed
    {
        out.push((Event::ReArm, tap_by(p, TapKind::ReArm)));
    }
    groups.push(std::mem::take(&mut out));
    // An unused freeze link
    if s.frozen().is_none()
        && let Some(c) = &s.contact
    {
        for (id, l) in &s.freeze_links {
            if !l.used && l.address == c.address.id {
                out.push((
                    Event::Freeze { link: *id },
                    Authority::Email(c.address.id),
                ));
                break;
            }
        }
    }
    groups.push(std::mem::take(&mut out));
    // Recovery: decide, counter-claim, round 2 with a loser, take effect
    for (case, c) in &s.cases {
        match (c.state, c.subject) {
            (CaseState::Open { round }, CaseSubject::Contest(_)) => {
                let outcome = if j.is_multiple_of(2) {
                    RecoveryOutcome::Reinstate
                } else {
                    RecoveryOutcome::Revoke
                };
                // In round 2, a loser that is still active, or none
                let losers: Vec<FactorId> = c
                    .effective_at_open
                    .iter()
                    .copied()
                    .filter(|f| s.effective(*f))
                    .collect();
                let losing = (round == 2 && !j.is_multiple_of(5))
                    .then(|| nth(&losers, j))
                    .flatten();
                out.push((
                    Event::RecoveryDecide {
                        case: *case,
                        outcome,
                        losing,
                    },
                    Authority::Staff,
                ));
            }
            (CaseState::Open { .. }, CaseSubject::NoFactor) => out.push((
                Event::RecoveryDecide {
                    case: *case,
                    outcome: RecoveryOutcome::NewPasskey {
                        passkey: pk(7),
                        class: DEVICE,
                    },
                    losing: None,
                },
                Authority::Staff,
            )),
            (CaseState::Decided { round: 1, .. }, _) => {
                // A counter-claim (three times in four), or the outcome
                // taking effect
                let claimant = active_passkeys.iter().find(|p| {
                    c.effective_at_open.contains(&FactorId::Passkey(**p))
                });
                match claimant {
                    Some(p) if !j.is_multiple_of(4) => out.push((
                        Event::RecoveryCancel { case: *case },
                        tap_by(*p, TapKind::CounterClaim),
                    )),
                    _ => out.push((
                        Event::RecoveryEffective { case: *case },
                        Authority::Platform,
                    )),
                }
            }
            (CaseState::Decided { .. }, _) => {
                out.push((
                    Event::RecoveryEffective { case: *case },
                    Authority::Platform,
                ));
            }
            _ => {}
        }
    }
    groups.push(std::mem::take(&mut out));
    // A suspended factor contests
    for (id, f) in &s.factors {
        if let CredentialState::Suspended(_) = f.state {
            let by = match id {
                FactorId::Passkey(p) => tap_by(*p, TapKind::Contest),
                FactorId::Credential(c) => Authority::Signed(*c),
            };
            out.push((Event::Contest { factor: *id }, by));
            break;
        }
    }
    groups.push(std::mem::take(&mut out));
    // A contested passkey restored, by each key that may
    for (id, f) in &s.factors {
        if let (FactorId::Passkey(passkey), CredentialState::Contested { .. }) =
            (id, f.state)
        {
            for p in &active_passkeys {
                if s.may_restore(FactorId::Passkey(*p), *id).is_ok() {
                    out.push((
                        Event::Restore { passkey: *passkey },
                        tap_by(*p, TapKind::Restore),
                    ));
                }
            }
        }
    }
    groups.push(std::mem::take(&mut out));
    // Sends: the cancel link of a held one, a retract, a delivery
    for (id, m) in &s.sends {
        match m.state {
            SendState::Scheduled if m.cancel_link => {
                out.push((
                    Event::SendCancel { send: *id },
                    Authority::Email(s.primary.id),
                ));
            }
            SendState::Delivered => {
                if let Some(x) = session {
                    out.push((
                        Event::Retract { send: *id },
                        Authority::Session(x),
                    ));
                }
            }
            _ => {}
        }
    }
    groups.push(std::mem::take(&mut out));
    // A change requested by a plain passkey (one that waits), cancelled by
    // another, or taking effect
    if !s.changes.values().any(|c| c.state == ChangeState::Pending)
        && let Some(p) = active_passkeys.iter().find(|p| {
            s.factor(FactorId::Passkey(**p))
                .is_some_and(|f| !f.kind.is_yubikey_passkey())
        })
    {
        out.push((
            Event::ChangeRequest {
                change: change_id(20 + (j % 8) as u8),
                setting: SettingChange::AgentReplyDailyCap(j as u32),
            },
            tap_by(*p, TapKind::PendingChange),
        ));
    }
    for (id, c) in &s.changes {
        if c.state != ChangeState::Pending {
            continue;
        }
        let other = active_passkeys
            .iter()
            .find(|p| FactorId::Passkey(**p) != c.requested_by);
        match other {
            Some(p) if j.is_multiple_of(2) => out.push((
                Event::ChangeCancel { change: *id },
                tap_by(*p, TapKind::CancelPending),
            )),
            _ => out.push((
                Event::ChangeEffective { change: *id },
                Authority::Platform,
            )),
        }
    }
    groups.push(std::mem::take(&mut out));
    // A factor that added others, suspended by an active passkey outside
    // what it added: a cascade
    for id in s.factors.keys() {
        if !s.effective(*id) || !s.children(*id).any(|c| s.effective(c)) {
            continue;
        }
        let below = s.desc(*id);
        if let Some(p) = active_passkeys.iter().find(|p| {
            let f = FactorId::Passkey(**p);
            f != *id && !below.contains(&f)
        }) {
            out.push((
                Event::Suspend { target: *id },
                tap_by(*p, TapKind::Suspend),
            ));
            break;
        }
    }
    groups.push(std::mem::take(&mut out));
    // A tapped send above 5, held; and, beside a held one, a chat with a new
    // agent that goes now (reach above 5, immediate reach 1: I-40's case)
    if let Some(p) = tapper {
        out.push((
            Event::SendAdmit {
                send: send_id(30 + (j % 4) as u8),
                recipients: agents(2000 + 10 * j as u32, 6),
                when: When::Default,
            },
            tap_by(p, TapKind::Send),
        ));
        if s.sends.values().any(|m| {
            m.state == SendState::Scheduled && m.reach.reach > UNTAPPED_REACH
        }) {
            groups.push(std::mem::take(&mut out));
            out.push((
                Event::SendAdmit {
                    send: send_id(40 + (j % 4) as u8),
                    recipients: agents(3000 + j as u32, 1),
                    when: When::Now,
                },
                tap_by(p, TapKind::Send),
            ));
        }
    }
    groups.push(std::mem::take(&mut out));
    // A send moved by a YubiKey tap, by one past its 72 h if there is one
    let yubikeys: Vec<_> = s
        .factors
        .iter()
        .filter(|(_, f)| f.state.is_active() && f.kind.is_yubikey_passkey())
        .collect();
    let yk = yubikeys
        .iter()
        .find(|(_, f)| f.sends_now_from.is_none())
        .or(yubikeys.first())
        .and_then(|(id, _)| passkey_of(**id));
    if let Some(yk) = yk {
        for (id, m) in s.sends.iter().rev() {
            if m.state != SendState::Scheduled {
                continue;
            }
            let earliest = m.admitted_at + long_hold();
            let deliver_at = if m.deliver_at > earliest {
                earliest
            } else {
                m.deliver_at - Duration::minutes(10)
            };
            out.push((
                Event::SendForward {
                    send: *id,
                    deliver_at,
                },
                tap_by(yk, TapKind::MoveSend),
            ));
        }
        groups.push(std::mem::take(&mut out));
        for (id, m) in &s.sends {
            if m.state == SendState::Scheduled {
                out.push((
                    Event::SendLater {
                        send: *id,
                        deliver_at: m.deliver_at + Duration::hours(30),
                    },
                    tap_by(yk, TapKind::MoveSend),
                ));
            }
        }
    }
    groups.push(std::mem::take(&mut out));
    // A send to more than 500, by a YubiKey passkey
    if let Some(yk) = s
        .factors
        .iter()
        .find(|(_, f)| f.state.is_active() && f.kind.is_yubikey_passkey())
        .and_then(|(id, _)| passkey_of(*id))
    {
        out.push((
            Event::SendAdmit {
                send: send_id(10 + (j % 4) as u8),
                recipients: agents(1000 * (j as u32 % 3), 501),
                when: When::Default,
            },
            tap_by(yk, TapKind::Send),
        ));
    }
    groups.push(std::mem::take(&mut out));
    // The contact, where there is none
    if s.contact.is_none()
        && let Some(p) = tapper
    {
        out.push((
            Event::ContactSetFirst {
                address: address(1, "contact.example"),
            },
            tap_by(p, TapKind::FirstContact),
        ));
    }
    if let Some(c) = &s.contact
        && c.state == ContactState::Unverified
    {
        out.push((
            Event::AddressVerify {
                address: c.address.id,
            },
            Authority::Email(c.address.id),
        ));
    }
    groups.push(out);
    groups.retain(|g| !g.is_empty());
    groups
}

/// Resolve a generated step against the state
fn resolve(
    s: &AccountState,
    event: &EventGen,
    auth: &AuthGen,
    now: DateTime<Utc>,
) -> Option<Vec<(Event, Authority)>> {
    use EventGen as G;
    match event {
        G::AddKey(i, kind, e) => {
            let enrolment = enrol(*e as u8 + 10 * *i);
            let approve = resolve(
                s,
                &G::Fixed(Event::EnrolApprove {
                    enrolment,
                    credential: cred(*i),
                }),
                auth,
                now,
            )?;
            let start = (
                Event::EnrolStart {
                    enrolment,
                    kind: *kind,
                },
                Authority::Anonymous,
            );
            return Some([vec![start], approve].concat());
        }
        G::AddChain(i, t) => {
            let active = ordered(
                &s.factors,
                |f| passkey_of(*f).is_some(),
                |f| f.state.is_active(),
            );
            let (first, second) = (pk(70 + 2 * *i), pk(71 + 2 * *i));
            return Some(vec![
                (
                    Event::PasskeyAdd {
                        passkey: first,
                        class: DEVICE,
                    },
                    Authority::PasskeyTap {
                        passkey: passkey_of(nth(&active, *t)?)?,
                        kind: TapKind::PasskeyAdd,
                    },
                ),
                (
                    Event::PasskeyAdd {
                        passkey: second,
                        class: DEVICE,
                    },
                    Authority::PasskeyTap {
                        passkey: first,
                        kind: TapKind::PasskeyAdd,
                    },
                ),
            ]);
        }
        G::Dispute(f, x, y) => {
            let active: Vec<_> = s
                .factors
                .iter()
                .filter(|(_, f)| f.state.is_active())
                .filter_map(|(id, _)| passkey_of(*id))
                .collect();
            let tap = |passkey, kind| Authority::PasskeyTap { passkey, kind };
            let link = s.freeze_links.iter().find_map(|(id, l)| {
                let f = passkey_of(l.factor)?;
                (!l.used && !l.void && active.contains(&f))
                    .then_some((*id, l.address, f))
            });
            let (f, first) = match link.filter(|_| x % 2 == 0) {
                Some((link, address, f)) => {
                    (f, (Event::Freeze { link }, Authority::Email(address)))
                }
                None => {
                    let f = nth(&active, *f)?;
                    let target = FactorId::Passkey(f);
                    let by = tap(nth(&active, *x)?, TapKind::Suspend);
                    (f, (Event::Suspend { target }, by))
                }
            };
            let factor = FactorId::Passkey(f);
            return Some(vec![
                first,
                (Event::Contest { factor }, tap(f, TapKind::Contest)),
                (
                    Event::Restore { passkey: f },
                    tap(nth(&active, *y)?, TapKind::Restore),
                ),
            ]);
        }
        G::NudgeLater(i, t, x) => {
            let active = ordered(
                &s.factors,
                |f| passkey_of(*f).is_some(),
                |f| f.state.is_active(),
            );
            let open = ordered(&s.sessions, |_| true, |x| x.open);
            let send = send_id(100 + *i);
            let last = s.sends.values().map(|m| m.deliver_at).max();
            let at = last.unwrap_or_else(t0) + Duration::seconds(1);
            return Some(vec![
                (
                    Event::SendAdmit {
                        send,
                        recipients: agents(10_000 + 5 * u32::from(*i), 5),
                        when: When::Default,
                    },
                    Authority::PasskeyTap {
                        passkey: passkey_of(nth(&active, *t)?)?,
                        kind: TapKind::Send,
                    },
                ),
                (
                    Event::SendLater {
                        send,
                        deliver_at: at,
                    },
                    Authority::Session(nth(&open, *x)?),
                ),
            ]);
        }
        G::KeepWarm(i, t, x) => {
            let yubikey = nth(
                &s.factors
                    .iter()
                    .filter(|(_, f)| {
                        f.state.is_active() && f.kind.is_yubikey_passkey()
                    })
                    .filter_map(|(id, _)| passkey_of(*id))
                    .collect::<Vec<_>>(),
                *t,
            );
            let open = ordered(&s.sessions, |_| true, |x| x.open);
            let session = Authority::Session(nth(&open, *x)?);
            // A YubiKey sends 30 now, in 6 groups of 5; a session 5
            let groups: u8 = if yubikey.is_some() { 6 } else { 1 };
            let id = |k: u8| -> OperatorActionId {
                uuid(13, u128::from(*i) * 16 + u128::from(k)).into()
            };
            let base = 40_000 + 100 * u32::from(*i);
            let group = |g: u8| agents(base + 5 * u32::from(g), 5);
            let admit = |k: u8, to, when, by| {
                (
                    Event::SendAdmit {
                        send: id(k),
                        recipients: to,
                        when,
                    },
                    by,
                )
            };
            let later = |k: u8, by: Duration| {
                (
                    Event::SendLater {
                        send: id(k),
                        deliver_at: now + by,
                    },
                    session,
                )
            };
            let mut steps = Vec::new();
            // A session's piece before its cover is out: uncovered, moved
            // into cover once it is
            if yubikey.is_none() {
                steps.push(admit(
                    15,
                    group(0),
                    When::At(now + Duration::minutes(30)),
                    session,
                ));
            }
            let fresh_by = match yubikey {
                Some(passkey) => Authority::PasskeyTap {
                    passkey,
                    kind: TapKind::Send,
                },
                None => session,
            };
            steps.push(admit(
                0,
                agents(base, 5 * u32::from(groups)),
                When::Now,
                fresh_by,
            ));
            steps.push((
                Event::SendDeliver { send: id(0) },
                Authority::Platform,
            ));
            // Covered chats with each group: told at 10 and 25 (doubling),
            // quiet between. Odd ones spread their landings over hours, so
            // spans are seen from either end
            for g in 0..groups {
                let when = if *i % 2 == 1 {
                    When::At(now + Duration::hours(1 + i64::from(g)))
                } else {
                    When::Default
                };
                steps.push(admit(1 + g, group(g), when, session));
            }
            if yubikey.is_none() {
                steps.push(later(15, Duration::minutes(90)));
            }
            // Moves of covered sends: a forward, a quiet move, a told one,
            // and one out of cover (refused when the union is too wide)
            if let (Some(passkey), 1) = (yubikey, *i % 2) {
                steps.push((
                    Event::SendForward {
                        send: id(2),
                        deliver_at: now + Duration::minutes(30),
                    },
                    Authority::PasskeyTap {
                        passkey,
                        kind: TapKind::MoveSend,
                    },
                ));
            }
            let quiet = [8, 12, 23][usize::from(*i % 3)];
            steps.push(later(1, Duration::hours(quiet)));
            steps.push(later(2, Duration::hours(9)));
            steps.push(later(3, Duration::hours(25)));
            return Some(steps);
        }
        G::Rewarm(i, p, x) => {
            let open = ordered(&s.sessions, |_| true, |x| x.open);
            let delivered: Vec<_> = s
                .sends
                .iter()
                .filter(|(_, m)| {
                    !matches!(
                        m.state,
                        SendState::Scheduled | SendState::Cancelled
                    ) && m.recipients.len() <= 5
                })
                .map(|(id, _)| *id)
                .collect();
            let earlier = nth(&delivered, *p)?;
            // Landing at various times within the earlier send's day, so
            // covered spans are seen from either end
            let from = s.sends[&earlier].deliver_at;
            let when = match *i % 4 {
                0 => When::Default,
                1 => When::At(from + Duration::hours(6)),
                2 => When::At(from + Duration::hours(18)),
                _ => When::At(from + Duration::hours(24)),
            };
            let mut steps = vec![(
                Event::SendAdmit {
                    send: send_id(200 + *i),
                    recipients: s.sends[&earlier].recipients.clone(),
                    when,
                },
                Authority::Session(nth(&open, *x)?),
            )];
            // Every other time, then move a small scheduled send later
            if i % 2 == 0 {
                let moved = G::MoveSmall(*p + 1, (*i / 2) % 6, *x);
                steps.extend(resolve(s, &moved, auth, now).unwrap_or_default());
            }
            return Some(steps);
        }
        G::MoveSmall(p, k, x) => {
            let open = ordered(&s.sessions, |_| true, |x| x.open);
            let (mut ids, rest): (Vec<_>, Vec<_>) = s
                .sends
                .iter()
                .filter(|(_, m)| {
                    m.state == SendState::Scheduled && m.recipients.len() <= 5
                })
                .partition(|(_, m)| m.covered);
            ids.extend(rest);
            let ids: Vec<OperatorActionId> =
                ids.into_iter().map(|(id, _)| *id).collect();
            let send = nth(&ids, *p)?;
            let by = [
                Duration::seconds(1),
                Duration::hours(1),
                Duration::hours(12),
                Duration::hours(23),
                Duration::hours(24) + Duration::seconds(1),
                Duration::hours(48),
            ][usize::from(*k)];
            return Some(vec![(
                Event::SendLater {
                    send,
                    deliver_at: s.sends[&send].deliver_at + by,
                },
                Authority::Session(nth(&open, *x)?),
            )]);
        }
        G::GatherLater(i, t, x) => {
            let active = ordered(
                &s.factors,
                |f| passkey_of(*f).is_some(),
                |f| f.state.is_active(),
            );
            let open = ordered(&s.sessions, |_| true, |x| x.open);
            let by = Authority::PasskeyTap {
                passkey: passkey_of(nth(&active, *t)?)?,
                kind: TapKind::Send,
            };
            let at = t0() + Duration::days(500 + 10 * i64::from(*i));
            let (a, b) = (send_id(140 + 2 * *i), send_id(141 + 2 * *i));
            let base = 20_000 + 10 * u32::from(*i);
            return Some(vec![
                (
                    Event::SendAdmit {
                        send: a,
                        recipients: agents(base, 5),
                        when: When::At(at),
                    },
                    by,
                ),
                (
                    Event::SendAdmit {
                        send: b,
                        recipients: agents(base + 5, 5),
                        when: When::At(at + Duration::days(3)),
                    },
                    by,
                ),
                (
                    Event::SendLater {
                        send: a,
                        deliver_at: at + Duration::days(3),
                    },
                    Authority::Session(nth(&open, *x)?),
                ),
            ]);
        }
        G::AdmitThenForward(i, n, j) => {
            let yubikeys: Vec<_> = s
                .factors
                .iter()
                .filter(|(_, f)| {
                    f.state.is_active() && f.kind.is_yubikey_passkey()
                })
                .filter_map(|(id, _)| passkey_of(*id))
                .collect();
            let t = nth(&yubikeys, *j)?;
            let send = send_id(*i);
            return Some(vec![
                (
                    Event::SendAdmit {
                        send,
                        recipients: agents(4000 + 100 * u32::from(*i), *n),
                        when: When::At(t0() + Duration::days(400)),
                    },
                    Authority::PasskeyTap {
                        passkey: t,
                        kind: TapKind::Send,
                    },
                ),
                (
                    // Clamped to now
                    Event::SendForward {
                        send,
                        deliver_at: t0(),
                    },
                    Authority::PasskeyTap {
                        passkey: t,
                        kind: TapKind::MoveSend,
                    },
                ),
            ]);
        }
        G::Smart(i, j) => {
            let groups = invited(s, *j);
            let n = groups.len();
            if n == 0 {
                return None;
            }
            let group = &groups[*i % n];
            return Some(vec![group[*j % group.len()].clone()]);
        }
        _ => {}
    }
    let active = |f: &Factor| f.state.is_active();
    let suspended =
        |f: &Factor| matches!(f.state, CredentialState::Suspended(_));
    let any_factor = ordered(&s.factors, |_| true, active);
    let event = match event {
        G::Fixed(e) => e.clone(),
        G::AddKey(..)
        | G::AddChain(..)
        | G::Dispute(..)
        | G::OldLink(..)
        | G::NudgeLater(..)
        | G::GatherLater(..)
        | G::KeepWarm(..)
        | G::Rewarm(..)
        | G::MoveSmall(..)
        | G::AdmitThenForward(..)
        | G::Smart(..)
        | G::Replace(..) => return None,
        G::Suspend(i) => {
            // Factors that added others first, so cascades happen
            let (mut parents, rest): (Vec<_>, Vec<_>) = any_factor
                .iter()
                .partition(|f| s.children(**f).any(|c| s.effective(c)));
            parents.extend(rest);
            Event::Suspend {
                target: nth(&parents, *i)?,
            }
        }
        G::Contest(i) => Event::Contest {
            factor: nth(&ordered(&s.factors, |_| true, suspended), *i)?,
        },
        G::Restore(i) => Event::Restore {
            passkey: nth(
                &ordered(
                    &s.factors,
                    |f| passkey_of(*f).is_some(),
                    |f| matches!(f.state, CredentialState::Contested { .. }),
                )
                .into_iter()
                .filter_map(passkey_of)
                .collect::<Vec<_>>(),
                *i,
            )?,
        },
        G::Deadline(i) => Event::Deadline {
            factor: nth(&ordered(&s.factors, |_| true, suspended), *i)?,
        },
        G::Freeze(i) => Event::Freeze {
            link: nth(&ordered(&s.freeze_links, |_| true, |l| !l.used), *i)?,
        },
        G::Decide(i, outcome, losing) => Event::RecoveryDecide {
            case: nth(&s.cases.keys().copied().collect::<Vec<_>>(), *i)?,
            outcome: *outcome,
            losing: losing.and_then(|l| nth(&any_factor, l)),
        },
        G::CounterClaim(i) => Event::RecoveryCancel {
            case: nth(&s.cases.keys().copied().collect::<Vec<_>>(), *i)?,
        },
        G::RecoveryEffective(i) => Event::RecoveryEffective {
            case: nth(&s.cases.keys().copied().collect::<Vec<_>>(), *i)?,
        },
        G::ChangeCancel(i) | G::ChangeEffective(i) => {
            let change = nth(
                &ordered(
                    &s.changes,
                    |_| true,
                    |c| c.state == ChangeState::Pending,
                ),
                *i,
            )?;
            match event {
                G::ChangeCancel(_) => Event::ChangeCancel { change },
                _ => Event::ChangeEffective { change },
            }
        }
        G::Verify(i) => {
            let mut addresses: Vec<_> =
                s.contact.iter().map(|c| c.address.id).collect();
            addresses.extend(
                s.changes
                    .values()
                    .filter_map(|c| c.change.new_address().map(|a| a.id)),
            );
            Event::AddressVerify {
                address: nth(&addresses, *i)?,
            }
        }
        G::Deliver(i) | G::Cancel(i) => {
            let send = nth(
                &ordered(
                    &s.sends,
                    |_| true,
                    |m| m.state == SendState::Scheduled,
                ),
                *i,
            )?;
            match event {
                G::Deliver(_) => Event::SendDeliver { send },
                _ => Event::SendCancel { send },
            }
        }
        G::Forward(i, d) | G::Later(i, d) => {
            let send = nth(
                &ordered(
                    &s.sends,
                    |_| true,
                    |m| m.state == SendState::Scheduled,
                ),
                *i,
            )?;
            let at = s.sends[&send].deliver_at;
            match event {
                G::Forward(..) => Event::SendForward {
                    send,
                    deliver_at: at - *d - Duration::seconds(1),
                },
                _ => Event::SendLater {
                    send,
                    deliver_at: at + *d + Duration::seconds(1),
                },
            }
        }
        G::Retract(i) | G::Read(i) => {
            let send = nth(
                &ordered(
                    &s.sends,
                    |_| true,
                    |m| m.state == SendState::Delivered,
                ),
                *i,
            )?;
            match event {
                G::Retract(_) => Event::Retract { send },
                _ => Event::Read { send },
            }
        }
        G::Expire(i) => Event::SessionExpire {
            session: nth(&ordered(&s.sessions, |_| true, |x| x.open), *i)?,
        },
    };
    let passkeys = ordered(&s.factors, |f| passkey_of(*f).is_some(), active);
    let credentials =
        ordered(&s.factors, |f| credential_of(*f).is_some(), active);
    let authority = match auth {
        AuthGen::Tap(kind, i) => Authority::PasskeyTap {
            passkey: passkey_of(nth(&passkeys, *i)?)?,
            kind: *kind,
        },
        AuthGen::Session(i) => Authority::Session(nth(
            &ordered(&s.sessions, |_| true, |x| x.open),
            *i,
        )?),
        AuthGen::Signed(i) => {
            Authority::Signed(credential_of(nth(&credentials, *i)?)?)
        }
        AuthGen::Assertion(i) => {
            let passkey = passkey_of(nth(&passkeys, *i)?)?;
            return Some(vec![match event {
                Event::SignIn { session, .. } => (
                    Event::SignIn { session, passkey },
                    Authority::Assertion(passkey),
                ),
                other => (other, Authority::Assertion(passkey)),
            }]);
        }
        AuthGen::Own => match &event {
            Event::Contest {
                factor: FactorId::Passkey(p),
            } => Authority::PasskeyTap {
                passkey: *p,
                kind: TapKind::Contest,
            },
            Event::Contest {
                factor: FactorId::Credential(c),
            } => Authority::Signed(*c),
            _ => Authority::Platform,
        },
        AuthGen::Contact => Authority::Email(s.contact.as_ref()?.address.id),
        AuthGen::Primary => Authority::Email(s.primary.id),
        AuthGen::NewAddress(i) => {
            let addresses: Vec<_> = s
                .changes
                .values()
                .filter_map(|c| c.change.new_address().map(|a| a.id))
                .collect();
            Authority::Email(nth(&addresses, *i)?)
        }
        AuthGen::Fixed(a) => *a,
    };
    Some(vec![(event, authority)])
}

/// A starting account: migrated with no passkey, or one or two; with some of the
/// four kinds of API key; past `new_account` or not; agents or none
fn start() -> impl Strategy<Value = AccountState> {
    (
        prop_oneof![Just(None), passkey_class().prop_map(Some)],
        proptest::option::of(passkey_class()),
        proptest::collection::vec(any::<bool>(), 4),
        any::<bool>(),
        proptest::sample::select(vec![0u32, 5, 6, 50, 51]),
        (any::<bool>(), any::<bool>(), any::<bool>()),
        0u8..3,
        any::<bool>(),
    )
        .prop_map(
            |(
                first,
                second,
                keys,
                old,
                count,
                (tier, minimum, yubikey),
                contact,
                established,
            )| {
                let added = if old { t0() - Duration::days(10) } else { t0() };
                let kinds =
                    [FactorKind::SoftwareKey, UNATTENDED, SUDO, SUDO_PIN];
                let mut factors: Vec<_> = keys
                    .iter()
                    .enumerate()
                    .filter(|(_, on)| **on)
                    .map(|(i, _)| (c(i as u8), kinds[i], added))
                    .collect();
                if let Some(class) = first {
                    factors.push((p(0), FactorKind::Passkey(class), added));
                    if let Some(class) = second {
                        factors.push((p(1), FactorKind::Passkey(class), added));
                    }
                }
                let created = if established {
                    t0() - Duration::days(30)
                } else {
                    t0() - Duration::days(1)
                };
                let mut s = AccountState::migrated(
                    OperatorId::from(uuid(0, 1)),
                    address(0, "primary.example"),
                    created,
                    factors,
                    Limits {
                        suspend: 2,
                        new_account_days: NEW_ACCOUNT_DAYS,
                    },
                );
                s.count = count;
                s.first_agent_at = (count > 0).then_some(created);
                s.flags = Flags {
                    tier,
                    minimum,
                    yubikey,
                };
                s.contact = match contact {
                    0 => None,
                    1 => Some(EmergencyContact {
                        address: address(1, "contact.example"),
                        state: ContactState::Verified,
                        power: FreezePower::Armed,
                    }),
                    _ => Some(EmergencyContact {
                        address: address(1, "contact.example"),
                        state: ContactState::Unverified,
                        power: FreezePower::Armed,
                    }),
                };
                if first.is_some() {
                    s.factors.get_mut(&p(0)).unwrap().signed_in = true;
                    s.sessions.insert(
                        sess(0),
                        Session {
                            passkey: pk(0),
                            last_used: t0(),
                            open: true,
                        },
                    );
                }
                s
            },
        )
}

/// What the harness remembers across steps
#[derive(Default)]
struct History {
    /// Every freeze, by address
    freezes: BTreeMap<OperatorEmailAddressId, Vec<DateTime<Utc>>>,
    /// Sends a YubiKey tap free to send now last admitted or brought forward
    free_sends: BTreeSet<OperatorActionId>,
    /// When each factor's 72 h last started, seen by the harness: its
    /// suspension, a key's suspension of one a freeze had suspended, or the
    /// restore of the root it followed
    clock_from: BTreeMap<FactorId, DateTime<Utc>>,
    /// Every freeze about each factor since its last restore
    about: BTreeMap<FactorId, Vec<(DateTime<Utc>, OperatorEmailAddressId)>>,
    /// Every link sent to an address before it last lost its power to freeze
    dead_links: BTreeSet<OperatorFreezeLinkId>,
    /// The step each send was last counted at: admitted, or moved. Steps,
    /// not times: two events can share an instant (#318)
    counted_step: BTreeMap<OperatorActionId, u64>,
    /// The step each delivered send was delivered at
    delivered_step: BTreeMap<OperatorActionId, u64>,
    /// Events seen, in order
    step: u64,
    /// For each send, at each of its counts (admission or a move): the
    /// step, where it then landed, and the covered count its notices told
    /// (`None` if they told none, or there were none)
    told: BTreeMap<OperatorActionId, Vec<Counted>>,
    /// The step each send was cancelled at
    cancelled_step: BTreeMap<OperatorActionId, u64>,
}

/// One count of a send: the step, where it then landed, the count told, and
/// whether it was then sent untapped (at `TapLevel::None`)
type Counted = (u64, DateTime<Utc>, Option<u32>, bool);

impl History {
    fn kill_links(&mut self, s: &AccountState, to: OperatorEmailAddressId) {
        self.dead_links.extend(
            s.freeze_links
                .iter()
                .filter(|(_, l)| l.address == to)
                .map(|(id, _)| *id),
        );
    }

    fn record(&mut self, a: &Applied) {
        self.step += 1;
        if let Event::SendAdmit { send, .. }
        | Event::SendForward { send, .. }
        | Event::SendLater { send, .. } = a.event
            && let Some(m) = a.post.sends.get(send)
            && a.pre.sends.get(send) != Some(m)
        {
            let about = |n: &&Notice| {
                matches!(
                    n.subject,
                    NoticeSubject::SendHeld(s)
                        | NoticeSubject::SendNow(s)
                        | NoticeSubject::SendTapped(s)
                        | NoticeSubject::SendCovered(s)
                        | NoticeSubject::SendMoved(s) if s == *send
                )
            };
            let count = a.notices().filter(about).find_map(|n| n.count);
            // Untapped: what admitted it, or the tap that last brought it
            // forward, was a session or a software key; a move later keeps
            // its sender
            let untapped = match a.event {
                Event::SendForward { .. } => false,
                Event::SendAdmit { .. } => a.pre.level(a.by) == TapLevel::None,
                _ => self
                    .told
                    .get(send)
                    .and_then(|t| t.last())
                    .is_some_and(|(.., u)| *u),
            };
            self.told.entry(*send).or_default().push((
                self.step,
                m.deliver_at,
                count,
                untapped,
            ));
        }
        for (id, m) in &a.post.sends {
            if m.state == SendState::Cancelled
                && a.pre
                    .sends
                    .get(id)
                    .is_some_and(|b| b.state != SendState::Cancelled)
            {
                self.cancelled_step.insert(*id, self.step);
            }
        }
        for (id, before, after) in a.changed() {
            let before = before.and_then(|b| b.state.suspension().copied());
            let Some(after) = after.state.suspension() else {
                continue;
            };
            let from_a_freeze = |s: &Suspension| {
                matches!(s.cause, SuspensionCause::Freeze { .. })
            };
            let starts = match &before {
                None => true,
                Some(b) => {
                    (from_a_freeze(b) && !from_a_freeze(after))
                        || (matches!(a.event, Event::Restore { .. })
                            && b.follows_root.is_some())
                }
            };
            if starts {
                self.clock_from.insert(id, a.now);
            }
        }
        match a.event {
            Event::SendAdmit { send, .. }
            | Event::SendForward { send, .. }
            | Event::SendLater { send, .. }
                if a.post.sends.get(send) != a.pre.sends.get(send) =>
            {
                self.counted_step.insert(*send, self.step);
            }
            Event::SendDeliver { send }
                if a.post
                    .sends
                    .get(send)
                    .is_some_and(|m| m.state == SendState::Delivered) =>
            {
                self.delivered_step.insert(*send, self.step);
            }
            _ => {}
        }
        let touched = match a.event {
            Event::SendAdmit { send, .. } | Event::SendForward { send, .. } => {
                Some(*send)
            }
            _ => None,
        };
        // A move later by a free tap may gather, as that tap could have sent
        if let (Event::SendLater { send, .. }, Some(f)) =
            (a.event, a.pre.factor_behind(a.by))
            && a.pre.level(a.by) == TapLevel::YubikeyTap
            && a.pre.sends_now(f, a.now)
        {
            self.free_sends.insert(*send);
        }
        if let (Some(send), Some(f)) = (touched, a.pre.factor_behind(a.by)) {
            let free = a.pre.level(a.by) == TapLevel::YubikeyTap
                && a.pre.sends_now(f, a.now);
            if free {
                self.free_sends.insert(send);
            } else {
                self.free_sends.remove(&send);
            }
        }
    }
}

/// Which step applied, for the invariants
struct Applied<'a> {
    pre: &'a AccountState,
    post: &'a AccountState,
    event: &'a Event,
    by: Authority,
    now: DateTime<Utc>,
    effects: &'a [Effect],
}

impl Applied<'_> {
    fn changed(
        &self,
    ) -> impl Iterator<Item = (FactorId, Option<&Factor>, &Factor)> {
        self.post
            .factors
            .iter()
            .map(|(id, f)| (*id, self.pre.factor(*id), f))
            .filter(|(_, before, after)| {
                before.map(|b| b.state) != Some(after.state)
            })
    }

    /// Factors added: absent before
    fn added(&self) -> Vec<FactorId> {
        self.changed()
            .filter(|(_, before, _)| before.is_none())
            .map(|(id, _, _)| id)
            .collect()
    }

    fn newly_suspended(&self) -> BTreeSet<FactorId> {
        self.changed()
            .filter(|(_, before, after)| {
                before.is_some_and(|b| b.state.is_active())
                    && matches!(after.state, CredentialState::Suspended(_))
            })
            .map(|(id, _, _)| id)
            .collect()
    }

    fn notices(&self) -> impl Iterator<Item = &Notice> {
        self.effects.iter().filter_map(|e| match e {
            Effect::Notice(n) => Some(n),
            _ => None,
        })
    }

    fn new_sends(
        &self,
    ) -> impl Iterator<Item = (&OperatorActionId, &super::Send)> {
        self.post
            .sends
            .iter()
            .filter(|(id, _)| !self.pre.sends.contains_key(id))
    }
}

/// What is reached from `target` in §1's words, independently of
/// [`provenance_cascade`]: each effective G that has a path up to T with S not on
/// it, and every factor after T on that path, G included, added after `since`.
/// An edge up is a parent, or the passkey that restored it as new
fn reached(
    s: &AccountState,
    target: FactorId,
    suspender: Option<FactorId>,
    since: DateTime<Utc>,
) -> BTreeSet<FactorId> {
    // Whether some path up from `at`, not through what is on it already,
    // reaches T
    fn climbs(
        s: &AccountState,
        at: FactorId,
        on_it: &mut Vec<FactorId>,
        target: FactorId,
        suspender: Option<FactorId>,
        since: DateTime<Utc>,
    ) -> bool {
        if at == target {
            return true;
        }
        let Some(f) = s.factor(at) else { return false };
        if Some(at) == suspender || f.added_at <= since || on_it.contains(&at) {
            return false;
        }
        on_it.push(at);
        let found = [f.parent, f.restored_by]
            .into_iter()
            .flatten()
            .any(|up| climbs(s, up, on_it, target, suspender, since));
        on_it.pop();
        found
    }
    let mut out = BTreeSet::from([target]);
    if suspender == Some(target) {
        return out;
    }
    out.extend(
        s.factors
            .iter()
            .filter(|(_, f)| f.state.is_active())
            .map(|(g, _)| *g)
            .filter(|g| {
                climbs(s, *g, &mut Vec::new(), target, suspender, since)
            }),
    );
    out
}

fn cascade_restated(
    s: &AccountState,
    target: FactorId,
    suspender: FactorId,
    t: DateTime<Utc>,
) -> BTreeSet<FactorId> {
    reached(s, target, Some(suspender), t - Duration::hours(72))
}

fn i1_and_i3_the_cascade(a: &Applied) -> Result<(), TestCaseError> {
    let (Event::Suspend { target }, Authority::PasskeyTap { passkey, .. }) =
        (a.event, a.by)
    else {
        return Ok(());
    };
    let s = FactorId::Passkey(passkey);
    let before = a.pre.factor(*target).unwrap().state;
    let newly = a.newly_suspended();
    match before {
        CredentialState::Active => {
            // I-3: exactly cascade(T, S, t)
            prop_assert_eq!(&newly, &a.pre.cascade(*target, Some(s), a.now));
            prop_assert_eq!(
                &newly,
                &cascade_restated(a.pre, *target, s, a.now),
                "I-3: the rule, in the table's words"
            );
        }
        CredentialState::Suspended(Suspension {
            cause: SuspensionCause::Freeze { .. },
            ..
        }) => {
            let mut expected = a.pre.cascade(*target, Some(s), a.now);
            expected.remove(target);
            prop_assert_eq!(&newly, &expected);
        }
        _ => prop_assert!(newly.is_empty()),
    }
    // I-1: S, and whatever is reached from T only through S, is untouched
    // With S above T (the owner's Q suspending the Y it added) nothing below T
    // is spared, unless a restore made a second way down
    if s != *target {
        let mut around_s = BTreeSet::new();
        let mut todo: Vec<_> = a.pre.children(*target).collect();
        while let Some(g) = todo.pop() {
            if g != s && around_s.insert(g) {
                todo.extend(a.pre.children(g));
            }
        }
        let mut spared: BTreeSet<_> = a
            .pre
            .desc(*target)
            .into_iter()
            .filter(|g| !around_s.contains(g) && g != target)
            .collect();
        spared.insert(s);
        for g in spared {
            prop_assert_eq!(
                a.pre.factor(g).map(|f| f.state),
                a.post.factor(g).map(|f| f.state),
                "I-1: {:?} was reached only through the suspender",
                g
            );
        }
    }
    Ok(())
}

fn i2_a_freeze_changes_one_factor(a: &Applied) -> Result<(), TestCaseError> {
    if matches!(a.event, Event::Freeze { .. }) {
        let changed = a.changed().count();
        prop_assert!(changed <= 1, "I-2: a freeze changed {} factors", changed);
    }
    Ok(())
}

fn i4_and_i9_status_at_execution(a: &Applied) -> Result<(), TestCaseError> {
    if let Some(f) = a.pre.factor_behind(a.by) {
        let own_contest =
            matches!(a.event, Event::Contest { factor } if *factor == f);
        prop_assert!(
            own_contest || a.pre.effective(f),
            "I-4/I-9: {:?} acted while not active",
            f
        );
    }
    if let Event::RecoveryCancel { .. } = a.event {
        prop_assert!(
            a.pre
                .factor_behind(a.by)
                .is_some_and(|f| a.pre.effective(f))
        );
    }
    Ok(())
}

fn i5_terminal_states(a: &Applied) -> Result<(), TestCaseError> {
    for (id, before) in &a.pre.factors {
        if before.state.is_terminal() {
            prop_assert_eq!(before.state, a.post.factors[id].state, "I-5");
        }
    }
    Ok(())
}

/// The decided case a `RecoveryEffective` applied, and its subject
fn effective_case(
    a: &Applied,
) -> Option<(RecoveryOutcome, DateTime<Utc>, FactorId)> {
    let Event::RecoveryEffective { case } = a.event else {
        return None;
    };
    let c = a.pre.cases.get(case)?;
    match (c.state, c.subject) {
        (CaseState::Decided { outcome, at, .. }, CaseSubject::Contest(f)) => {
            Some((outcome, at, f))
        }
        _ => None,
    }
}

/// `id` is `subject`, or followed it as root before the step
fn subject_or_follower(a: &Applied, id: FactorId, subject: FactorId) -> bool {
    id == subject
        || matches!(
            a.pre.factor(id).map(|f| f.state),
            Some(CredentialState::Suspended(s)) if s.follows_root == Some(subject)
        )
}

fn i6_and_i7_revocation(a: &Applied, h: &History) -> Result<(), TestCaseError> {
    for (id, before, after) in a.changed() {
        if after.state != CredentialState::Revoked {
            continue;
        }
        match a.event {
            Event::Deadline { factor } if *factor == id => {
                let Some(CredentialState::Suspended(sus)) =
                    before.map(|b| b.state)
                else {
                    return Err(TestCaseError::fail(
                        "I-6: revoked a factor not suspended",
                    ));
                };
                prop_assert!(
                    !matches!(sus.cause, SuspensionCause::Freeze { .. }),
                    "I-7: only a freeze suspended it, which has no clock"
                );
                prop_assert!(
                    sus.deadline.is_some_and(|d| a.now > d),
                    "I-7: at or before the deadline"
                );
                // ≥ 72 h after its own suspension, or its root's, as the
                // harness saw them happen
                let clock = sus.follows_root.unwrap_or(id);
                let started = h.clock_from.get(&clock).copied();
                prop_assert!(
                    started.is_some_and(|t| a.now >= t + suspension_deadline()),
                    "I-7: {:?} revoked under 72 h after {:?}'s suspension",
                    id,
                    clock
                );
                if let Some(root) = sus.follows_root {
                    prop_assert!(
                        !matches!(
                            a.pre.factor(root).map(|r| r.state),
                            Some(CredentialState::Contested { .. })
                        ),
                        "I-6: its root contested"
                    );
                }
            }
            Event::RecoveryEffective { .. } => {
                let Some((outcome, at, subject)) = effective_case(a) else {
                    return Err(TestCaseError::fail("I-7: no decided case"));
                };
                prop_assert_eq!(outcome, RecoveryOutcome::Revoke, "I-7");
                prop_assert!(
                    a.now >= at + recovery_lock(),
                    "I-7: within the lock"
                );
                prop_assert!(
                    subject_or_follower(a, id, subject),
                    "I-7: {:?} isn't the case's subject or a follower",
                    id
                );
            }
            other => {
                return Err(TestCaseError::fail(format!(
                    "I-7: {id:?} revoked by {other:?}"
                )));
            }
        }
    }
    Ok(())
}

fn i8_reinstatement(a: &Applied) -> Result<(), TestCaseError> {
    for (id, before, after) in a.changed() {
        let was_suspended =
            before.is_some_and(|b| b.state.suspension().is_some());
        if was_suspended && after.state.is_active() {
            if let Event::Restore { passkey } = a.event {
                prop_assert_eq!(id, FactorId::Passkey(*passkey), "I-8");
                continue;
            }
            let Some((outcome, at, subject)) = effective_case(a) else {
                return Err(TestCaseError::fail(format!(
                    "I-8: {id:?} reinstated by {:?}",
                    a.event
                )));
            };
            prop_assert_eq!(outcome, RecoveryOutcome::Reinstate, "I-8");
            prop_assert!(a.now >= at + recovery_lock(), "I-8: within the lock");
            prop_assert!(
                subject_or_follower(a, id, subject),
                "I-8: {:?} isn't the case's subject or a follower",
                id
            );
        }
    }
    if matches!(a.event, Event::Unfreeze) {
        prop_assert_eq!(
            a.changed().count(),
            0,
            "I-8: an unfreeze changed a factor"
        );
    }
    Ok(())
}

/// I-8's second way: **Restore**, its guards and effects in the design's words
/// (agora `docs/design-restore-key.md`, §2)
fn i8_restore(a: &Applied, h: &mut History) -> Result<(), TestCaseError> {
    let Event::Restore { passkey } = a.event else {
        return Ok(());
    };
    let f = FactorId::Passkey(*passkey);
    let s = a.pre.factor_behind(a.by).expect("a tap");
    let before = a.pre.factors[&f];
    let after = a.post.factors[&f];
    // Two keys: F, which contested (only its own tap does), and a working one
    let CredentialState::Contested { suspension, case } = before.state else {
        return Err(TestCaseError::fail("Restore: it hadn't contested"));
    };
    prop_assert!(a.pre.effective(s) && s != f, "Restore: one key");
    prop_assert!(!a.pre.banned(), "Restore: banned");
    prop_assert!(
        !matches!(suspension.cause, SuspensionCause::Recovery { .. }),
        "Restore: a decided case is final"
    );
    prop_assert_eq!(a.pre.cases[&case].state, CaseState::Open { round: 1 });
    prop_assert_eq!(a.post.cases[&case].state, CaseState::Settled { by: s });
    // Every freeze about F, as the harness saw them, and any open one
    let about = h.about.remove(&f).unwrap_or_default();
    for (at, _) in &about {
        prop_assert!(eligible_restated(a.pre, s, f, *at), "Restore: I-27");
    }
    if let Some(frozen) = a.pre.frozen() {
        prop_assert!(
            eligible_restated(a.pre, s, frozen.excluded, frozen.at),
            "Restore: the open freeze"
        );
        let added = reached(
            a.pre,
            frozen.excluded,
            None,
            frozen.at - Duration::days(7),
        );
        prop_assert_eq!(
            added,
            BTreeSet::from([frozen.excluded]),
            "Restore: the frozen key's own still work"
        );
        prop_assert_eq!(
            a.post.frozen().is_none(),
            frozen.excluded == f,
            "Restore ends the freeze about F, and no other"
        );
    }
    // Its age: kept, unless another key's suspension is overridden
    let kept = match suspension.cause {
        SuspensionCause::Freeze { .. } => true,
        SuspensionCause::Direct { by } => by == f || by == s,
        SuspensionCause::Cascade { by, .. } => by == Some(s),
        SuspensionCause::Recovery { .. } => false,
    };
    prop_assert!(after.state.is_active());
    let cell = |f: &Factor| (f.added_at, f.restored_by, f.sends_now_from);
    if kept {
        prop_assert_eq!(cell(&before), cell(&after), "Restore: as it was");
    } else {
        let free = a.pre.factors[&s].kind.gives_yubikey_tap()
            && a.pre.sends_now(s, a.now);
        let held = before.kind.gives_yubikey_tap() && !free;
        prop_assert_eq!(
            cell(&after),
            (a.now, Some(s), held.then(|| a.now + Duration::hours(72))),
            "Restore: as new"
        );
    }
    // Nothing it had comes back, and no session opens
    prop_assert!(
        a.post.authorised_is_empty(f),
        "Restore: something came back"
    );
    prop_assert_eq!(&a.pre.sessions, &a.post.sessions);
    // What followed it stays suspended, on its own clock
    for (g, before, after) in a.changed().filter(|(g, ..)| *g != f) {
        prop_assert!(
            matches!(
                (before.map(|b| b.state), after.state),
                (
                    Some(CredentialState::Suspended(b)),
                    CredentialState::Suspended(n),
                ) if b.follows_root == Some(f) && n.follows_root.is_none()
                    && n.deadline == Some(a.now + Duration::hours(72))
            ),
            "Restore changed {:?}",
            g
        );
    }
    for (g, factor) in &a.post.factors {
        prop_assert!(
            factor
                .state
                .suspension()
                .is_none_or(|n| n.follows_root != Some(f)),
            "Restore: {:?} still follows it",
            g
        );
    }
    // I-28: the addresses that froze about F lose their power, and the notice
    // that says so gives none back
    if let Some(c) = &a.post.contact {
        let lost = about.iter().any(|(_, address)| *address == c.address.id);
        if lost {
            prop_assert_eq!(c.power, FreezePower::Disarmed, "I-28");
        } else {
            prop_assert_eq!(
                c.power,
                a.pre.contact.as_ref().expect("the same").power
            );
        }
    }
    for (_, address) in &about {
        h.kill_links(a.pre, *address);
    }
    prop_assert_eq!(
        a.notices().any(|n| n.freeze_link.is_some()),
        about.is_empty() && a.pre.verified_contact().is_some(),
        "Restore: a freeze link goes out only if no freeze was about F"
    );
    prop_assert_eq!(
        a.effects.contains(&Effect::SecurityAlert),
        !about.is_empty()
    );
    Ok(())
}

fn i10_a_suspension_ends_what_it_authorised(
    a: &Applied,
) -> Result<(), TestCaseError> {
    for (id, before, after) in a.changed() {
        let newly = !before
            .is_some_and(|b| matches!(b.state, CredentialState::Suspended(_)))
            && matches!(after.state, CredentialState::Suspended(_));
        if newly {
            prop_assert!(a.post.authorised_is_empty(id), "I-10: {:?}", id);
        }
    }
    Ok(())
}

fn i11_to_i15_adds(a: &Applied) -> Result<(), TestCaseError> {
    let added = a.added();
    for id in &added {
        let factor = a.post.factors[id];
        // I-11: every add takes a tap, but the two exceptions
        let tapped = matches!(
            (a.event, a.by),
            (
                Event::PasskeyAdd { .. },
                Authority::PasskeyTap {
                    kind: TapKind::PasskeyAdd,
                    ..
                }
            ) | (
                Event::EnrolApprove { .. },
                Authority::PasskeyTap {
                    kind: TapKind::EnrolmentApproval,
                    ..
                }
            )
        );
        let excepted = match a.event {
            Event::PasskeyAddFree { .. } => {
                a.pre.no_agents() && a.pre.counted_passkeys() < MAX_PASSKEYS
            }
            Event::RecoveryEffective { .. } => true,
            _ => false,
        };
        prop_assert!(
            tapped || excepted,
            "I-11: {:?} added by {:?}",
            id,
            a.event
        );
        // I-12: one grant and nothing more, whatever the keys' kinds. The parent
        // is the tapper, and a tap adds one factor
        if tapped {
            prop_assert_eq!(factor.parent, a.pre.factor_behind(a.by), "I-12");
            prop_assert_eq!(added.len(), 1, "I-12");
        } else {
            prop_assert_eq!(factor.parent, None, "§1: no tap, no parent");
        }
        // I-13: no software key added while count > 5 ∧ TIER
        if a.pre.count > 5 && a.pre.flags.tier {
            prop_assert!(!factor.kind.is_software_key(), "I-13: add");
        }
        // I-41: the cell, from the table's words
        let free = factor.parent.is_some_and(|t| {
            a.pre.factor(t).is_some_and(|t| {
                t.kind.gives_yubikey_tap()
                    && t.sends_now_from.is_none_or(|from| from <= a.now)
            })
        });
        let held = tapped && factor.kind.gives_yubikey_tap() && !free;
        prop_assert_eq!(
            factor.sends_now_from,
            held.then(|| a.now + Duration::hours(72)),
            "I-41: {:?}",
            id
        );
        // I-14: the parent was active at the add
        if let Some(parent) = factor.parent {
            prop_assert!(a.pre.effective(parent), "I-14: parent not active");
        }
        // I-15
        prop_assert!(!a.pre.banned(), "I-15: an add while banned");
        if a.pre.restricted() || a.pre.frozen().is_some() {
            prop_assert!(factor.kind.is_passkey(), "I-15: a non-passkey add");
        }
    }
    // I-14: parent never changes; age, its 72 h and who restored it change only
    // by a Restore (`i8_restore` checks to what)
    for (id, before) in &a.pre.factors {
        let after = a.post.factors[id];
        prop_assert_eq!(before.parent, after.parent, "I-14");
        if !matches!(a.event, Event::Restore { passkey } if *id == FactorId::Passkey(*passkey))
        {
            prop_assert_eq!(before.sends_now_from, after.sends_now_from);
            prop_assert_eq!(before.added_at, after.added_at);
            prop_assert_eq!(before.restored_by, after.restored_by);
        }
    }
    // I-13: no use but taking away, or its own contest
    if let Authority::Signed(k) = a.by {
        let soft = a
            .pre
            .factor(FactorId::Credential(k))
            .is_some_and(|f| f.kind.is_software_key());
        if soft && a.pre.count > 5 && a.pre.flags.tier {
            prop_assert!(
                matches!(
                    a.event,
                    Event::SendCancel { .. }
                        | Event::Retract { .. }
                        | Event::Contest { .. }
                ),
                "I-13: a software key's {:?}",
                a.event
            );
        }
    }
    Ok(())
}

/// The settings §5 and §7.1 govern, as one comparable value
fn settings_view(
    s: &AccountState,
) -> (
    Settings,
    Option<OperatorEmailAddressId>,
    OperatorEmailAddressId,
) {
    (
        s.settings,
        s.verified_contact().map(|c| c.address.id),
        s.primary.id,
    )
}

fn i16_to_i19_and_i39_changes(a: &Applied) -> Result<(), TestCaseError> {
    // I-16
    if let (
        Event::ChangeCancel { change },
        Authority::PasskeyTap { passkey, .. },
    ) = (a.event, a.by)
    {
        prop_assert_ne!(
            a.pre.changes[change].requested_by,
            FactorId::Passkey(passkey)
        );
    }
    // I-17, I-39: what changes a setting, and when
    let (before, after) = (settings_view(a.pre), settings_view(a.post));
    if before != after {
        let ok = match a.event {
            Event::ChangeEffective { change } => {
                a.now >= a.pre.changes[change].at + change_wait()
            }
            Event::ChangeRequest { setting, .. } => {
                !setting.always_waits()
                    && a.pre.factor_behind(a.by).is_some_and(|f| {
                        a.pre
                            .factor(f)
                            .is_some_and(|f| f.kind.is_yubikey_passkey())
                    })
            }
            Event::LogWithdraw => {
                before.0.action_log_public
                    && !after.0.action_log_public
                    && (before.1, before.2) == (after.1, after.2)
            }
            // The first contact's verification fills an empty one
            Event::AddressVerify { .. } => {
                before.1.is_none() && before.0 == after.0 && before.2 == after.2
            }
            _ => false,
        };
        prop_assert!(ok, "I-17/I-39: {:?} changed a setting", a.event);
    }
    // I-18, and I-19's effect-time parts
    if let Event::ChangeEffective { change } = a.event {
        let applied = a.post.changes[change].state == ChangeState::Effective;
        if applied {
            let pending = &a.pre.changes[change];
            prop_assert!(a.pre.effective(pending.requested_by), "I-18");
            if pending.change == SettingChange::EmergencyContact(None) {
                prop_assert!(a.pre.count <= 5, "I-19: removal above 5");
            }
            if pending.change.new_address().is_some() {
                prop_assert!(pending.address_verified, "I-19: unverified");
            }
        }
    }
    // I-19: one pending per setting; domains_ok
    let mut seen = BTreeSet::new();
    for c in a.post.changes.values() {
        if c.state == ChangeState::Pending {
            prop_assert!(seen.insert(c.change.setting()), "I-19: two pending");
        }
    }
    prop_assert!(a.post.domains_ok(), "I-19: domains");
    Ok(())
}

fn i20_minimum_means_mode(s: &AccountState) -> Result<(), TestCaseError> {
    // Each flag's own part, stated from the minimums table
    let parts = [
        (s.flags.tier, 5, s.no_soft()),
        (s.flags.minimum, 5, s.contact_ok() && s.devices() >= 2),
        (s.flags.yubikey, 50, s.has_yk_passkey()),
    ];
    let failing = parts
        .iter()
        .any(|(on, above, holds)| *on && s.count > *above && !*holds);
    prop_assert_eq!(s.restricted(), failing, "I-20");
    Ok(())
}

fn i21_no_add_below_a_minimum(a: &Applied) -> Result<(), TestCaseError> {
    if matches!(a.event, Event::AgentAdd | Event::AgentRestore) {
        prop_assert!(a.post.count <= 5 || a.post.min5(), "I-21: > 5");
        prop_assert!(a.post.count <= 50 || a.post.min50(), "I-21: > 50");
    }
    Ok(())
}

/// §1's eight taking-away events, each with a valid authority where the
/// state has one
fn taking_away(s: &AccountState) -> Vec<(Event, Authority)> {
    let passkey = s
        .factors
        .iter()
        .find(|(id, f)| {
            matches!(id, FactorId::Passkey(_)) && f.state.is_active()
        })
        .and_then(|(id, _)| passkey_of(*id));
    let session = s
        .sessions
        .iter()
        .find(|(_, x)| x.open && s.effective(FactorId::Passkey(x.passkey)))
        .map(|(id, _)| *id);
    let send = s.sends.keys().next().copied().unwrap_or(send_id(99));
    let change = s.changes.keys().next().copied().unwrap_or(change_id(99));
    let target = s.factors.keys().next().copied().unwrap_or(p(99));
    let mut out = Vec::new();
    if let Some(t) = passkey {
        let by = |kind| Authority::PasskeyTap { passkey: t, kind };
        out.push((Event::Suspend { target }, by(TapKind::Suspend)));
        out.push((Event::ChangeCancel { change }, by(TapKind::CancelPending)));
        out.push((Event::LogWithdraw, by(TapKind::LogPrivate)));
    }
    if let Some(x) = session {
        let by = Authority::Session(x);
        out.push((Event::SendCancel { send }, by));
        out.push((Event::Retract { send }, by));
        out.push((Event::SignOutOthers { session: None }, by));
        out.push((
            Event::ConsentRevoke {
                client: "client".parse().unwrap(),
                agent: agent(0),
            },
            by,
        ));
        out.push((
            Event::EnrolRefuse {
                enrolment: enrol(0),
            },
            by,
        ));
    }
    out
}

/// I-23: in a restricted, frozen or banned state, no taking-away event is
/// refused by the mode check
fn i23_taking_away_passes_every_mode(
    s: &AccountState,
    now: DateTime<Utc>,
) -> Result<(u32, u32), TestCaseError> {
    if !(s.restricted() || s.frozen().is_some() || s.banned()) {
        return Ok((0, 0));
    }
    let mut tried = 0;
    let mut applied = 0;
    for (event, by) in taking_away(s) {
        tried += 1;
        match s.apply(&event, by, now, &mut Counter::default()) {
            Err(Refusal::Mode(class)) => {
                return Err(TestCaseError::fail(format!(
                    "I-23: {event:?} refused by the mode ({class:?})"
                )));
            }
            Ok(_) => applied += 1,
            Err(_) => {}
        }
    }
    Ok((tried, applied))
}

fn i24_flags_are_monotone(a: &Applied) -> Result<(), TestCaseError> {
    prop_assert!(a.pre.flags.none_turned_off(&a.post.flags), "I-24");
    Ok(())
}

/// `eligible(u, X, t)` from §1's words, independently of
/// `AccountState::eligible`: u is active, isn't X, was added a week before
/// t, and didn't add X (directly or through what it added) in that week
fn eligible_restated(
    s: &AccountState,
    u: FactorId,
    x: FactorId,
    t: DateTime<Utc>,
) -> bool {
    let week = Duration::days(7);
    let Some(fu) = s.factor(u) else { return false };
    if !fu.state.is_active() || u == x || fu.added_at > t - week {
        return false;
    }
    let Some(fx) = s.factor(x) else { return true };
    let recent = fx.added_at > t - week && fx.added_at <= t;
    // Everything above X, by parents and restores: is u among it?
    let mut above = BTreeSet::new();
    let mut todo = vec![fx];
    while let Some(f) = todo.pop() {
        for up in [f.parent, f.restored_by].into_iter().flatten() {
            if above.insert(up) {
                todo.extend(s.factor(up));
            }
        }
    }
    !(recent && above.contains(&u))
}

fn i25_to_i30_freezes(
    a: &Applied,
    h: &mut History,
) -> Result<(), TestCaseError> {
    if let (Event::Freeze { link }, Authority::Email(address)) = (a.event, a.by)
    {
        // I-25
        let times = h.freezes.entry(address).or_default();
        prop_assert!(
            times.iter().all(|t| a.now >= *t + freeze_interval()),
            "I-25"
        );
        times.push(a.now);
        // I-26
        let contact = a.pre.contact.as_ref().expect("a contact froze");
        prop_assert_eq!(contact.power, FreezePower::Armed, "I-26: disarmed");
        prop_assert_eq!(contact.address.id, address, "I-26: former contact");
        prop_assert_eq!(a.pre.freeze_links[link].address, address, "I-26");
        prop_assert!(
            !h.dead_links.contains(link),
            "I-26: a link from before its address lost its power"
        );
        h.about
            .entry(a.pre.freeze_links[link].factor)
            .or_default()
            .push((a.now, address));
        prop_assert!(a.pre.frozen().is_none(), "I-26: while frozen");
        // I-29
        prop_assert!(
            a.post
                .changes
                .values()
                .all(|c| c.state != ChangeState::Pending),
            "I-29: a pending change"
        );
        prop_assert!(
            a.post
                .sends
                .values()
                .all(|s| s.state != SendState::Scheduled),
            "I-29: a scheduled send"
        );
    }
    if let Event::Unfreeze = a.event {
        let frozen = a.pre.frozen().expect("was frozen");
        let u = a.pre.factor_behind(a.by).expect("a tap");
        // I-27
        prop_assert!(
            eligible_restated(a.pre, u, frozen.excluded, frozen.at),
            "I-27"
        );
        // I-28
        if let Some(c) = a
            .post
            .contact
            .as_ref()
            .filter(|c| c.address.id == frozen.address)
        {
            prop_assert_eq!(c.power, FreezePower::Disarmed, "I-28");
        }
        h.kill_links(a.pre, frozen.address);
    }
    // I-30
    if a.pre.frozen().is_some() {
        prop_assert_eq!(a.new_sends().count(), 0, "I-30: a send while frozen");
    }
    if a.effects.contains(&Effect::DeliverCompromiseNotice) {
        let frozen = a.pre.frozen().expect("I-30: notice while open");
        let t = a.pre.factor_behind(a.by).expect("a tap");
        prop_assert!(
            eligible_restated(a.pre, t, frozen.excluded, frozen.at),
            "I-30"
        );
        prop_assert!(!frozen.notice_sent && !a.pre.banned(), "I-30");
    }
    Ok(())
}

fn i31_to_i33_sends(a: &Applied) -> Result<(), TestCaseError> {
    for (_, send) in a.new_sends() {
        // I-31: recompute decision 9 over the window as it stood
        let window = a.pre.window_messages();
        let r = reach(&send.recipients, send.deliver_at, &window);
        prop_assert_eq!(r, send.reach);
        prop_assert!(
            a.pre.level(a.by) >= required_tap(r, send.delivery),
            "I-31: admitted below its level"
        );
        let new_account = a.pre.new_account(a.now);
        let hold = required_hold(r, a.pre.settings.bulk_hold, new_account);
        prop_assert_eq!(
            send.delivery == Delivery::Held,
            send.deliver_at >= a.now + hold,
            "I-31: held by its hold"
        );
        // I-32
        if r.reach > UNTAPPED_REACH {
            prop_assert!(
                a.pre.contact_ok(),
                "I-32: admitted without a contact"
            );
        }
    }
    if let Event::SendDeliver { send } = a.event
        && a.post.sends[send].state == SendState::Delivered
    {
        let m = &a.pre.sends[send];
        if m.reach.reach > UNTAPPED_REACH {
            prop_assert!(
                a.pre.contact_ok(),
                "I-32: delivered without a contact"
            );
        }
        // I-33
        let admitter = match m.admitted_by {
            AdmittedBy::Factor(f) => Some(f),
            AdmittedBy::Session(s) => a.pre.session_factor(s),
        };
        if let Some(f) = admitter {
            prop_assert!(a.pre.effective(f), "I-33: admitter not active");
        }
        prop_assert!(!a.pre.banned(), "I-33: banned");
    }
    Ok(())
}

/// I-34's ✓ rows: the factor behind each announced activity
fn announced_factor(a: &Applied) -> Option<FactorId> {
    let behind = a.pre.factor_behind(a.by);
    match a.event {
        Event::ChangeRequest { .. }
        | Event::PasskeyAdd { .. }
        | Event::EnrolApprove { .. }
        | Event::SendForward { .. }
        | Event::OAuthConsent { .. }
        | Event::AgentDelete { .. } => behind,
        Event::ChangeEffective { change }
            if a.post.changes[change].state == ChangeState::Effective =>
        {
            Some(a.pre.changes[change].requested_by)
        }
        Event::SendAdmit { send, .. } => {
            let s = &a.post.sends[send];
            let tapped = required_tap(s.reach, s.delivery) >= TapLevel::Tap;
            let announced = (s.delivery == Delivery::Held
                && s.reach.reach > UNTAPPED_REACH)
                || (s.delivery == Delivery::Immediate
                    && s.reach.immediate_reach > UNTAPPED_REACH)
                || tapped;
            announced.then_some(behind).flatten()
        }
        Event::Suspend { .. } if a.changed().next().is_some() => behind,
        Event::Restore { passkey }
            if !a
                .pre
                .freezes_about
                .contains_key(&FactorId::Passkey(*passkey)) =>
        {
            behind
        }
        Event::SignIn { passkey, .. }
            if !a.pre.factor(FactorId::Passkey(*passkey))?.signed_in =>
        {
            behind
        }
        _ => None,
    }
}

/// I-40: every send whose required tap is a passkey tap or more is
/// announced, to the primary and (with a contact) to the contact with a
/// freeze link excluding the factor that admitted it
fn i40_every_tapped_send_is_announced(
    a: &Applied,
) -> Result<(), TestCaseError> {
    for (id, send) in a.new_sends() {
        if required_tap(send.reach, send.delivery) < TapLevel::Tap {
            continue;
        }
        let about = |n: &&Notice| {
            matches!(
                n.subject,
                NoticeSubject::SendHeld(s) | NoticeSubject::SendNow(s) | NoticeSubject::SendTapped(s)
                    if s == *id
            )
        };
        prop_assert!(
            a.notices()
                .filter(about)
                .any(|n| matches!(n.to, Audience::Primary | Audience::Both)),
            "I-40: the primary wasn't told of {:?}",
            id
        );
        if a.pre.verified_contact().is_some() {
            let admitter = a.pre.factor_behind(a.by);
            prop_assert!(
                a.notices().filter(about).any(|n| n
                    .freeze_link
                    .map(|(_, x)| x)
                    == admitter
                    && admitter.is_some()),
                "I-40: the contact got no link for {:?}",
                id
            );
        }
    }
    Ok(())
}

fn i34_announced_with_a_link(a: &Applied) -> Result<(), TestCaseError> {
    let contact = a.pre.verified_contact().is_some()
        && a.post.verified_contact().is_some();
    if let Some(f) = announced_factor(a).filter(|_| contact) {
        prop_assert!(
            a.notices()
                .any(|n| n.freeze_link.is_some_and(|(_, x)| x == f)),
            "I-34: {:?} announced without a link excluding {:?}",
            a.event,
            f
        );
    }
    Ok(())
}

fn i35_email_never_widens(a: &Applied) -> Result<(), TestCaseError> {
    if !matches!(a.by, Authority::Email(_)) {
        return Ok(());
    }
    prop_assert!(
        matches!(
            a.event,
            Event::SendCancel { .. }
                | Event::Freeze { .. }
                | Event::AddressVerify { .. }
        ),
        "I-35: email caused {:?}",
        a.event
    );
    prop_assert!(a.added().is_empty(), "I-35: an add");
    prop_assert!(
        a.changed().all(|(_, _, f)| !f.state.is_active()),
        "I-35: a factor made active"
    );
    for (id, s) in &a.post.sessions {
        prop_assert!(
            !s.open || a.pre.sessions.get(id).is_some_and(|b| b.open),
            "I-35: a session opened"
        );
    }
    prop_assert_eq!(a.new_sends().count(), 0, "I-35: a send");
    for (id, c) in &a.post.changes {
        prop_assert!(
            a.pre.changes.get(id).is_some_and(|b| b.state == c.state)
                || c.state == ChangeState::Cancelled,
            "I-35: a change"
        );
    }
    prop_assert!(
        !(a.pre.frozen().is_some() && a.post.frozen().is_none()),
        "I-35: an unfreeze"
    );
    let power = |s: &AccountState| s.contact.as_ref().map(|c| c.power);
    prop_assert!(
        !(power(a.pre) == Some(FreezePower::Disarmed)
            && power(a.post) == Some(FreezePower::Armed)),
        "I-35: a re-arm"
    );
    Ok(())
}

fn i36_links_name_an_active_factor(a: &Applied) -> Result<(), TestCaseError> {
    for (id, link) in &a.post.freeze_links {
        if !a.pre.freeze_links.contains_key(id) {
            prop_assert!(
                a.pre.effective(link.factor),
                "I-36: {:?}",
                link.factor
            );
            let named: Vec<_> = a
                .notices()
                .filter_map(|n| n.freeze_link)
                .filter(|(l, _)| l == id)
                .collect();
            prop_assert_eq!(
                named,
                vec![(*id, link.factor)],
                "I-36: one factor"
            );
        }
    }
    Ok(())
}

fn i37_sessions(a: &Applied) -> Result<(), TestCaseError> {
    for s in a.post.sessions.values().filter(|s| s.open) {
        prop_assert!(a.post.effective(FactorId::Passkey(s.passkey)), "I-37");
    }
    Ok(())
}

/// I-41: a factor still in its 72 h admits nothing going now above 5, nor brings
/// anything forward to where it would be
fn i41_a_new_key_is_held(a: &Applied) -> Result<(), TestCaseError> {
    let Some(f) = a.pre.factor_behind(a.by) else {
        return Ok(());
    };
    let held = a
        .pre
        .factor(f)
        .and_then(|f| f.sends_now_from)
        .is_some_and(|from| a.now < from);
    if !held {
        return Ok(());
    }
    for (_, send) in a.new_sends() {
        prop_assert!(
            !(send.delivery == Delivery::Immediate
                && send.reach.immediate_reach > UNTAPPED_REACH),
            "I-41: {:?} sent now above 5 in its 72 h",
            f
        );
    }
    if let Event::SendForward { send, .. } = a.event {
        let m = &a.post.sends[send];
        let window = a.pre.window_without(Some(*send));
        let at_new = reach(&m.recipients, m.deliver_at, &window);
        prop_assert!(
            at_new.immediate_reach <= UNTAPPED_REACH,
            "I-41: {:?} brought a send forward above 5 in its 72 h",
            f
        );
    }
    Ok(())
}

/// A send, with its id
type Sent<'a> = (OperatorActionId, &'a super::Send);

/// For each 24 h span of `sends`, its members and the distinct recipients of
/// those not `excused`
fn days<'a>(
    sends: &[Sent<'a>],
    excused: impl Fn(OperatorActionId) -> bool,
) -> Vec<(usize, Vec<Sent<'a>>)> {
    let day = Duration::hours(24);
    sends
        .iter()
        .map(|(_, first)| {
            let span = first.deliver_at..=first.deliver_at + day;
            let members: Vec<Sent<'a>> = sends
                .iter()
                .copied()
                .filter(|(_, m)| span.contains(&m.deliver_at))
                .collect();
            let reach = members
                .iter()
                .filter(|(id, _)| !excused(*id))
                .flat_map(|(_, m)| m.recipients.iter())
                .collect::<BTreeSet<_>>()
                .len();
            (reach, members)
        })
        .collect()
}

/// The most agents `sends` reach in any day, `excused` aside
fn widest_day(
    sends: &[Sent<'_>],
    excused: impl Fn(OperatorActionId) -> bool,
) -> usize {
    days(sends, excused)
        .iter()
        .map(|(n, _)| *n)
        .max()
        .unwrap_or(0)
}

/// D9's `|R_this|` term, restated: a send whose every recipient had already
/// been delivered to, within 24 h of its `deliver_at`, when it was last
/// counted, reaches no one new (Steward, 2026-11-14: only what went out
/// counts). Judged by the harness's order of events, not the state's flags,
/// nor the clock: a delivery at the same instant as the count, but after it,
/// had not gone out when the send was counted, and the state then saw it
/// scheduled (#318)
fn reached_already(
    s: &AccountState,
    h: &History,
    send: OperatorActionId,
) -> bool {
    let (Some(m), Some(counted)) =
        (s.sends.get(&send), h.counted_step.get(&send))
    else {
        return false;
    };
    let reached: BTreeSet<&AgentId> = h
        .delivered_step
        .iter()
        .filter(|(o, step)| **o != send && *step < counted)
        .filter_map(|(o, _)| s.sends.get(o))
        .filter(|o| (o.deliver_at - m.deliver_at).abs() <= Duration::hours(24))
        .flat_map(|o| o.recipients.iter())
        .collect();
    m.recipients.iter().all(|r| reached.contains(r))
}

/// Across sends, on any event: what lands without having waited a hold reaches at
/// most 5 agents in a day, unless a YubiKey tap free to send now did it or they
/// were [reached already](reached_already), and never above 5 on a new account.
/// Judged from the times, not the stored flag. The shortest hold, since a send's
/// own depends on what the window was
fn no_fleet_goes_unheld(
    s: &AccountState,
    h: &History,
    now: DateTime<Utc>,
) -> Result<(), TestCaseError> {
    let unheld: Vec<Sent<'_>> = s
        .sends
        .iter()
        .filter(|(_, m)| {
            m.state != SendState::Cancelled
                && m.deliver_at < m.admitted_at + bulk_hold_floor()
        })
        .map(|(id, m)| (*id, m))
        .collect();
    let widest = widest_day(&unheld, |id| {
        h.free_sends.contains(&id) || reached_already(s, h, id)
    });
    prop_assert!(widest <= 5, "{} agents unheld in a day", widest);
    if s.new_account(now) {
        let all = widest_day(&unheld, |_| false);
        prop_assert!(all <= 5, "{} agents unheld on a new account", all);
    }
    Ok(())
}

/// Across sends, on any event: wherever a day's sends reach more than 5 agents
/// not [reached already](reached_already), one of them was announced
fn no_fleet_gathers_unannounced(
    s: &AccountState,
    h: &History,
) -> Result<(), TestCaseError> {
    let live: Vec<Sent<'_>> = s
        .sends
        .iter()
        .filter(|(_, m)| m.state != SendState::Cancelled)
        .map(|(id, m)| (*id, m))
        .collect();
    for (reach, members) in days(&live, |id| reached_already(s, h, id)) {
        if reach > 5 {
            // Not a covered send's notice: that tells of other agents
            prop_assert!(
                members
                    .iter()
                    .any(|(id, m)| m.announced && !reached_already(s, h, *id)),
                "{} agents in a day, none of their sends announced",
                reach
            );
        }
    }
    Ok(())
}

/// Keep-warm, across sends, on any event: wherever a day's sends that reached
/// no one new ([reached already](reached_already)) reach more than 5 agents
/// between them, the last of them to be counted was told at least that many,
/// or, when it was counted, a count at least half that stood within 24 h of
/// where it lands (Steward, 2026-11-14: announce, don't block; told again as
/// it doubles). A count stands from the notice that told it until its send
/// is counted again or cancelled. The other day rule excuses these sends;
/// this one counts only them. Judged from the counts the harness saw on
/// notices, not from the stored fields
fn no_covered_burst_untold(
    s: &AccountState,
    h: &History,
) -> Result<(), TestCaseError> {
    let warm: Vec<Sent<'_>> = s
        .sends
        .iter()
        .filter(|(id, m)| {
            m.state != SendState::Cancelled && reached_already(s, h, **id)
        })
        .map(|(id, m)| (*id, m))
        .collect();
    let day = Duration::hours(24);
    // A send's last count before `step`
    let as_of = |id: &OperatorActionId, step: u64| {
        h.told
            .get(id)?
            .iter()
            .rev()
            .find(|(at, ..)| *at < step)
            .copied()
    };
    for (reach, members) in days(&warm, |_| false) {
        if reach <= 5 {
            continue;
        }
        let (last, m) = *members
            .iter()
            .max_by_key(|(id, _)| {
                h.told.get(id).and_then(|t| t.last()).map(|t| t.0)
            })
            .expect("a member");
        let counted = h.told[&last].last().expect("counted").0;
        let own = as_of(&last, counted + 1).and_then(|(_, _, c, _)| c);
        let standing = h
            .told
            .keys()
            .filter(|id| **id != last)
            .filter(|id| h.cancelled_step.get(id).is_none_or(|c| *c > counted))
            .filter_map(|id| as_of(id, counted))
            .filter(|(_, at, ..)| (*at - m.deliver_at).abs() <= day)
            // Steward, 2026-11-15: only a count told on an untapped send
            .filter(|(.., untapped)| *untapped)
            .filter_map(|(_, _, c, _)| c)
            .max()
            .unwrap_or(0);
        prop_assert!(
            own.is_some_and(|c| c as usize >= reach)
                || 2 * standing as usize >= reach,
            "{} agents kept warm in a day: the last told {:?}, {} standing",
            reach,
            own,
            standing
        );
    }
    Ok(())
}

/// I-42: no **Suspend** leaves an account with no effective passkey
fn i42_no_suspend_strands(a: &Applied) -> Result<(), TestCaseError> {
    if matches!(a.event, Event::Suspend { .. }) {
        prop_assert!(!a.post.stranded(), "I-42: {:?}", a.event);
    }
    Ok(())
}

/// I-43: while new, nothing above 5 is delivered under 24 h after its admission
fn i43_a_new_account_sends_nothing_now(
    a: &Applied,
) -> Result<(), TestCaseError> {
    if !a.pre.new_account(a.now) {
        return Ok(());
    }
    let day = Duration::hours(24);
    for (_, send) in a.new_sends() {
        if send.reach.immediate_reach > UNTAPPED_REACH {
            prop_assert!(send.deliver_at >= a.now + day, "I-43: admitted");
        }
    }
    if let Event::SendDeliver { send } = a.event
        && a.post.sends[send].state == SendState::Delivered
    {
        let m = &a.pre.sends[send];
        if m.reach.immediate_reach > UNTAPPED_REACH {
            prop_assert!(a.now >= m.admitted_at + day, "I-43: delivered");
        }
    }
    Ok(())
}

fn check(a: &Applied, h: &mut History) -> Result<(), TestCaseError> {
    h.record(a);
    i1_and_i3_the_cascade(a)?;
    i2_a_freeze_changes_one_factor(a)?;
    i4_and_i9_status_at_execution(a)?;
    i5_terminal_states(a)?;
    i6_and_i7_revocation(a, h)?;
    i8_reinstatement(a)?;
    i8_restore(a, h)?;
    i10_a_suspension_ends_what_it_authorised(a)?;
    i11_to_i15_adds(a)?;
    i16_to_i19_and_i39_changes(a)?;
    i20_minimum_means_mode(a.post)?;
    i21_no_add_below_a_minimum(a)?;
    i23_taking_away_passes_every_mode(a.post, a.now)?;
    i24_flags_are_monotone(a)?;
    i25_to_i30_freezes(a, h)?;
    i31_to_i33_sends(a)?;
    i34_announced_with_a_link(a)?;
    i35_email_never_widens(a)?;
    i36_links_name_an_active_factor(a)?;
    i37_sessions(a)?;
    i40_every_tapped_send_is_announced(a)?;
    i41_a_new_key_is_held(a)?;
    i42_no_suspend_strands(a)?;
    i43_a_new_account_sends_nothing_now(a)?;
    no_fleet_goes_unheld(a.post, h, a.now)?;
    no_fleet_gathers_unannounced(a.post, h)?;
    no_covered_burst_untold(a.post, h)?;
    prop_assert!(
        a.post.counted_passkeys() <= MAX_PASSKEYS + 1,
        "the cap: {} live",
        a.post.counted_passkeys()
    );
    Ok(())
}

/// Run `steps` from `start`, calling `each` on every step that applied;
/// returns the final state and how many applied
fn drive(
    start: AccountState,
    steps: &[(Duration, EventGen, AuthGen)],
    mut each: impl FnMut(&Applied) -> Result<(), TestCaseError>,
) -> Result<(AccountState, usize), TestCaseError> {
    let mut s = start;
    let mut now = t0();
    let mut ids = Counter::default();
    let mut applied = 0;
    for (wait, event, auth) in steps {
        now += *wait;
        if let EventGen::OldLink(tapper, link) = event {
            // I-26 fails if the dead link applies; refused, nothing happens
            for stage in 0..6 {
                if stage == 5 {
                    now += Duration::hours(25);
                }
                let Some((event, by)) = old_link(&s, stage, *tapper, *link)
                else {
                    continue;
                };
                let Ok(t) = s.apply(&event, by, now, &mut ids) else {
                    continue;
                };
                applied += 1;
                each(&Applied {
                    pre: &s,
                    post: &t.state,
                    event: &event,
                    by,
                    now,
                    effects: &t.effects,
                })?;
                s = t.state;
            }
            continue;
        }
        if let EventGen::Replace(new, class, old, tapper) = event {
            if let Some(next) = replace_step(
                &s, *new, *class, *old, *tapper, now, &mut ids, &mut each,
            )? {
                applied += 2;
                s = next;
            }
            continue;
        }
        for (event, by) in resolve(&s, event, auth, now).unwrap_or_default() {
            let Ok(t) = s.apply(&event, by, now, &mut ids) else {
                break;
            };
            applied += 1;
            each(&Applied {
                pre: &s,
                post: &t.state,
                event: &event,
                by,
                now,
                effects: &t.effects,
            })?;
            s = t.state;
        }
    }
    Ok((s, applied))
}

/// [`EventGen::OldLink`]'s step number `stage`, against the state as it is by
/// then: two announced taps, so the contact has two links; a freeze on the
/// newest; its unfreeze; the power given back; and the older link, tried
fn old_link(
    s: &AccountState,
    stage: u8,
    tapper: Pick,
    link: Pick,
) -> Option<(Event, Authority)> {
    let contact = s.verified_contact()?;
    let active: Vec<_> = s
        .factors
        .iter()
        .filter(|(_, f)| f.state.is_active())
        .filter_map(|(id, _)| passkey_of(*id))
        .collect();
    let by = |passkey, kind| Authority::PasskeyTap { passkey, kind };
    let links = |used: bool| -> Vec<_> {
        s.freeze_links
            .iter()
            .filter(|(_, l)| l.used == used && l.address == contact.address.id)
            .map(|(id, _)| *id)
            .collect()
    };
    let freeze =
        |link| (Event::Freeze { link }, Authority::Email(contact.address.id));
    let any = nth(&active, tapper + usize::from(stage))?;
    Some(match stage {
        0 | 1 => (
            Event::ChangeRequest {
                change: change_id(200 + s.changes.len() as u8 % 50),
                setting: SettingChange::AgentReplyDailyCap(7),
            },
            by(any, TapKind::PendingChange),
        ),
        2 => freeze(*links(false).last()?),
        3 => {
            let z = s.frozen()?;
            let u = active.iter().find(|p| {
                s.eligible(FactorId::Passkey(**p), z.excluded, z.at)
            })?;
            (Event::Unfreeze, by(*u, TapKind::Unfreeze))
        }
        4 => (Event::ReArm, by(any, TapKind::ReArm)),
        _ => freeze(nth(&links(false), link)?),
    })
}

/// A generated replacement, checked as what §2's note says it is: a **Suspend**
/// and a **PasskeyAdd**, one transaction. Factors that added others are picked
/// first, so cascades happen
#[allow(clippy::too_many_arguments)]
fn replace_step(
    s: &AccountState,
    new: u8,
    class: PasskeyClass,
    old: Pick,
    tapper: Pick,
    now: DateTime<Utc>,
    ids: &mut Counter,
    each: &mut impl FnMut(&Applied) -> Result<(), TestCaseError>,
) -> Result<Option<AccountState>, TestCaseError> {
    let active: Vec<_> = s
        .factors
        .iter()
        .filter(|(_, f)| f.state.is_active())
        .filter_map(|(id, _)| passkey_of(*id))
        .collect();
    let adding = |p: &OperatorPasskeyId| {
        s.children(FactorId::Passkey(*p)).any(|c| {
            s.effective(c)
                && s.factor(c)
                    .is_some_and(|f| f.added_at + new_factor_window() > now)
        })
    };
    let (mut parents, rest): (Vec<_>, Vec<_>) =
        active.iter().copied().partition(adding);
    // Three times in four, a row with something to cascade to
    if parents.is_empty() || old.is_multiple_of(4) {
        parents.extend(rest);
    }
    let Some(old) = nth(&parents, old) else {
        return Ok(None);
    };
    // Outside what the old row added, where it can be, so the cascade runs
    let below = s.desc(FactorId::Passkey(old));
    let (mut outside, inside): (Vec<_>, Vec<_>) = active
        .iter()
        .copied()
        .partition(|p| !below.contains(&FactorId::Passkey(*p)));
    outside.extend(inside);
    let Some(tapper) = nth(&outside, tapper) else {
        return Ok(None);
    };
    let new = pk(new);
    let Ok(t) = s.replace_passkey(new, class, old, tapper, now, ids) else {
        return Ok(None);
    };
    let (new_id, old_id, tap_id) = (
        FactorId::Passkey(new),
        FactorId::Passkey(old),
        FactorId::Passkey(tapper),
    );
    prop_assert_eq!(t.state.factors[&new_id].parent, Some(tap_id));
    prop_assert!(t.state.effective(tap_id) && !t.state.effective(old_id));
    let mut mid = t.state.clone();
    mid.factors.remove(&new_id);
    each(&Applied {
        pre: s,
        post: &mid,
        event: &Event::Suspend { target: old_id },
        by: Authority::PasskeyTap {
            passkey: tapper,
            kind: TapKind::Suspend,
        },
        now,
        effects: &t.effects,
    })?;
    each(&Applied {
        pre: &mid,
        post: &t.state,
        event: &Event::PasskeyAdd {
            passkey: new,
            class,
        },
        by: Authority::PasskeyTap {
            passkey: tapper,
            kind: TapKind::PasskeyAdd,
        },
        now,
        effects: &t.effects,
    })?;
    Ok(Some(t.state))
}

/// Run `steps`, checking every invariant after each step that applied
fn run(
    start: AccountState,
    steps: &[(Duration, EventGen, AuthGen)],
) -> Result<(AccountState, usize), TestCaseError> {
    i20_minimum_means_mode(&start)?;
    let mut history = History::default();
    drive(start, steps, |a| check(a, &mut history))
}

/// Proptest cases per property; `PROPTEST_CASES` overrides
const CASES: u32 = 1024;

fn cases() -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(CASES)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases()))]

    /// I-1 to I-21 and I-23 to I-43 after every step of a generated run (I-38 by
    /// construction: `Authority` has no password)
    #[test]
    fn invariants_hold_after_every_step(
        start in start(),
        steps in proptest::collection::vec(gen_step(), 1..80),
    ) {
        run(start, &steps)?;
    }

    /// I-22: from any reachable restricted, unfrozen, unbanned state with an
    /// effective passkey, the restoring moves reach ¬restricted
    #[test]
    fn i22_restricted_mode_is_escapable(
        start in start(),
        steps in proptest::collection::vec(gen_step(), 0..60),
    ) {
        let (s, _) = run(start, &steps)?;
        let passkey = s
            .factors
            .iter()
            .find(|(id, f)| matches!(id, FactorId::Passkey(_)) && f.state.is_active())
            .map(|(id, _)| *id);
        let Some(FactorId::Passkey(t)) = passkey else { return Ok(()) };
        if !s.restricted() || s.frozen().is_some() || s.banned() {
            return Ok(());
        }
        let escaped = escape(s, t)?;
        prop_assert!(!escaped.restricted(), "I-22: still restricted");
    }
}

/// I-22's sequence, as the owner would run it, with fresh hardware and
/// addresses supplied
fn escape(
    s: AccountState,
    t: OperatorPasskeyId,
) -> Result<AccountState, TestCaseError> {
    let mut w = World::new(s);
    w.now = t0() + Duration::days(400);
    let owner = |kind| Authority::PasskeyTap { passkey: t, kind };
    let mut next = 100u8;
    w.ok(
        Event::SignIn {
            session: sess(99),
            passkey: t,
        },
        Authority::Assertion(t),
    );
    // Pending changes (the contact's included) run out first
    w.wait(Duration::hours(73));
    let pending: Vec<_> = w.s.changes.keys().copied().collect();
    for change in pending {
        let _ =
            w.try_do(Event::ChangeEffective { change }, Authority::Platform);
    }
    // Suspend each effective software key
    let keys: Vec<_> =
        w.s.factors
            .iter()
            .filter(|(_, f)| f.state.is_active() && f.kind.is_software_key())
            .map(|(id, _)| *id)
            .collect();
    for target in keys {
        w.wait(Duration::hours(1));
        if w.s.effective(target) {
            w.ok(Event::Suspend { target }, owner(TapKind::Suspend));
        }
    }
    // The contact
    let contact_ok = w.s.contact_ok();
    match w.s.contact.clone() {
        None => w.contact_with(owner(TapKind::FirstContact), 50),
        Some(c) if c.state == ContactState::Unverified => {
            w.contact_with(owner(TapKind::FirstContact), 50)
        }
        Some(_) if !contact_ok => {
            w.ok(
                Event::ChangeRequest {
                    change: change_id(50),
                    setting: SettingChange::EmergencyContact(Some(address(
                        50,
                        "fresh.example",
                    ))),
                },
                owner(TapKind::PendingChange),
            );
            w.ok(
                Event::AddressVerify {
                    address: addr_id(50),
                },
                Authority::Email(addr_id(50)),
            );
            w.wait(Duration::hours(72));
            w.ok(
                Event::ChangeEffective {
                    change: change_id(50),
                },
                Authority::Platform,
            );
        }
        Some(_) => {}
    }
    // Devices, then above 50 a YubiKey passkey
    while w.s.devices() < 2 {
        w.add_passkey_by(next, DEVICE, t);
        next += 1;
    }
    if w.s.count > 50 && !w.s.has_yk_passkey() {
        w.add_passkey_by(next, YUBIKEY, t);
    }
    Ok(w.s)
}

impl World {
    #[track_caller]
    fn contact_with(&mut self, by: Authority, i: u8) {
        self.ok(
            Event::ContactSetFirst {
                address: address(i, "fresh.example"),
            },
            by,
        );
        self.ok(
            Event::AddressVerify {
                address: addr_id(i),
            },
            Authority::Email(addr_id(i)),
        );
    }

    #[track_caller]
    fn add_passkey_by(
        &mut self,
        i: u8,
        class: PasskeyClass,
        by: OperatorPasskeyId,
    ) {
        self.ok(
            Event::PasskeyAdd {
                passkey: pk(i),
                class,
            },
            Authority::PasskeyTap {
                passkey: by,
                kind: TapKind::PasskeyAdd,
            },
        );
    }
}

/// The generator reaches the interesting states, so the properties aren't
/// vacuous: how often each kind of event applied over as many runs as
/// the property test has cases
#[test]
#[ignore = "slow (~16 s, one thread): CI runs it through `just test-slow`"]
fn the_generator_reaches_every_machine() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;
    let mut runner = TestRunner::deterministic();
    let mut seen: BTreeMap<&'static str, u32> = BTreeMap::new();
    for _ in 0..CASES {
        let start = start().new_tree(&mut runner).unwrap().current();
        let steps = proptest::collection::vec(gen_step(), 80)
            .new_tree(&mut runner)
            .unwrap()
            .current();
        drive(start, &steps, |a| {
            let cascaded = |s: &AccountState| {
                s.factors
                    .values()
                    .filter(|f| {
                        matches!(
                            f.state,
                            CredentialState::Suspended(Suspension {
                                cause: SuspensionCause::Cascade { .. },
                                ..
                            })
                        )
                    })
                    .count()
            };
            // Moves of covered sends: what the keep-warm rule recounts
            if let Event::SendLater { send, .. } | Event::SendForward { send, .. } =
                a.event
            {
                let (before, after) = (&a.pre.sends[send], &a.post.sends[send]);
                if before.covered || after.covered {
                    *seen.entry("covered move").or_default() += 1;
                    if before.covered != after.covered {
                        *seen.entry("covered flag changed").or_default() += 1;
                    }
                    if a.notices().any(|n| n.count.is_some()) {
                        *seen.entry("covered move told").or_default() += 1;
                    } else if !after.announced {
                        *seen.entry("covered move quiet").or_default() += 1;
                    }
                    if matches!(a.event, Event::SendForward { .. }) {
                        *seen.entry("covered forward").or_default() += 1;
                    }
                }
            }
            if let Event::SendAdmit { send, .. } = a.event
                && a.post.sends[send].covered_told.is_some_and(|c| c > 20)
            {
                *seen.entry("covered told above 20").or_default() += 1;
            }
            let decided_round =
                |case: &OperatorRecoveryCaseId| match a.pre.cases[case].state {
                    CaseState::Open { round } => round,
                    _ => 0,
                };
            if let Event::Restore { passkey } = a.event {
                let f = FactorId::Passkey(*passkey);
                let kind = if a.pre.freezes_about.contains_key(&f) {
                    "restore after a freeze"
                } else if a.post.factors[&f].restored_by.is_some() {
                    "restore as new"
                } else {
                    "restore as it was"
                };
                *seen.entry(kind).or_default() += 1;
            }
            let name = match a.event {
                Event::Suspend { .. } if cascaded(a.post) > cascaded(a.pre) => {
                    "cascade"
                }
                Event::Suspend { .. } => "suspend",
                Event::Freeze { .. } => "freeze",
                Event::Unfreeze => "unfreeze",
                Event::CompromiseNotice => "compromise notice",
                Event::ReArm => "re-arm",
                Event::Contest { .. } => "contest",
                Event::Restore { .. } => "restore",
                Event::Deadline { .. } => "deadline",
                Event::RecoveryCancel { .. } => "counter-claim",
                Event::RecoveryDecide { case, losing, .. }
                    if decided_round(case) == 2 =>
                {
                    let suspended = losing.is_some_and(|l| {
                        a.pre.effective(l)
                            && matches!(
                                a.post.factor(l).map(|f| f.state),
                                Some(CredentialState::Suspended(Suspension {
                                    cause: SuspensionCause::Recovery { .. },
                                    ..
                                }))
                            )
                    });
                    if suspended {
                        *seen.entry("recovery suspend").or_default() += 1;
                    }
                    "round 2"
                }
                Event::RecoveryDecide { .. } => "decide",
                Event::RecoveryEffective { .. }
                    if matches!(
                        effective_case(a),
                        Some((RecoveryOutcome::Reinstate, ..))
                    ) =>
                {
                    "reinstate"
                }
                Event::RecoveryEffective { .. } => "recovery effective",
                Event::ChangeEffective { .. } => "change effective",
                Event::ChangeCancel { .. } => "change cancel",
                Event::EnrolApprove { .. } => "enrol approve",
                Event::PasskeyAdd { passkey, .. }
                    if (60..66).any(|i| pk(i) == *passkey) =>
                {
                    let suspended = a
                        .effects
                        .iter()
                        .filter(|e| {
                            matches!(e, Effect::Log(l) if l.kind == OperatorActionKind::CredentialSuspend)
                        })
                        .count();
                    if suspended > 1 {
                        *seen.entry("replace with a cascade").or_default() += 1;
                    }
                    "replace"
                }
                Event::PasskeyAdd { .. } => "passkey add",
                Event::PasskeyAddFree { .. } => "free add",
                Event::SendForward { .. } => "forward",
                Event::SendLater { .. } => "later",
                Event::SignOut => "sign out",
                Event::SendAdmit { recipients, .. }
                    if recipients.len() > 500 =>
                {
                    "send > 500"
                }
                Event::SendAdmit { send, .. }
                    if a.notices().any(|n| {
                        n.subject == NoticeSubject::SendTapped(*send)
                    }) =>
                {
                    "tapped now (I-40)"
                }
                Event::SendAdmit { send, .. }
                    if a.notices().any(|n| {
                        n.subject == NoticeSubject::SendCovered(*send)
                    }) =>
                {
                    "covered burst"
                }
                Event::SendAdmit { recipients, .. } if recipients.len() > 5 => {
                    "send > 5"
                }
                Event::SendCancel { .. }
                    if matches!(a.by, Authority::Email(_)) =>
                {
                    "cancel link"
                }
                Event::Retract { .. } => "retract",
                Event::SendDeliver { .. } => "deliver",
                Event::AgentAdd => "agent add",
                _ => "other",
            };
            let (tried, _) = i23_taking_away_passes_every_mode(a.post, a.now)?;
            *seen.entry("I-23 attempts").or_default() += tried;
            *seen.entry(name).or_default() += 1;
            Ok(())
        })
        .unwrap();
    }
    eprintln!("{seen:?}");
    for (name, at_least) in [
        ("cascade", 20),
        ("suspend", 100),
        ("freeze", 20),
        ("unfreeze", 20),
        ("compromise notice", 20),
        ("re-arm", 20),
        ("contest", 20),
        ("restore", 50),
        ("restore after a freeze", 10),
        ("restore as new", 20),
        ("restore as it was", 10),
        ("deadline", 50),
        ("counter-claim", 20),
        ("round 2", 20),
        ("recovery suspend", 20),
        ("reinstate", 20),
        ("recovery effective", 20),
        ("change effective", 20),
        ("change cancel", 20),
        ("enrol approve", 50),
        ("passkey add", 100),
        ("replace", 50),
        ("replace with a cascade", 20),
        ("free add", 30),
        ("forward", 20),
        ("later", 20),
        ("sign out", 20),
        ("send > 5", 20),
        ("send > 500", 20),
        ("tapped now (I-40)", 20),
        ("covered burst", 20),
        ("covered move", 100),
        ("covered flag changed", 30),
        ("covered move told", 20),
        ("covered move quiet", 50),
        ("covered forward", 10),
        ("covered told above 20", 20),
        ("cancel link", 20),
        ("retract", 20),
        ("deliver", 50),
        ("agent add", 20),
        ("I-23 attempts", 1000),
    ] {
        let got = seen.get(name).copied().unwrap_or(0);
        assert!(got >= at_least, "{name}: {got} < {at_least} ({seen:?})");
    }
}

#[test]
fn log_kinds_cover_the_spec_list() {
    let labels: Vec<String> = OperatorActionKind::ALL
        .iter()
        .map(|k| k.to_string())
        .collect();
    for label in [
        "dm_send",
        "dm_cancel",
        "dm_retract",
        "credential_add",
        "credential_revoke",
        "config_change_requested",
        "config_change_effective",
        "config_change_cancelled",
        "log_visibility",
        "group_change",
        "credential_suspend",
        "credential_contest",
        "oauth_consent",
        "freeze",
        "unfreeze",
        "credential_reinstate",
        "session_revoke",
        "agent_delete",
    ] {
        assert!(labels.iter().any(|l| l == label), "{label}");
    }
}

#[test]
fn a_factor_kind_names_its_credential_kind() {
    use super::tap::{FactorKind, PasskeyClass};
    use crate::enums::OperatorCredentialKind as K;
    let passkey = PasskeyClass {
        synced: false,
        yubikey: false,
    };
    assert_eq!(FactorKind::Passkey(passkey).credential_kind(), None);
    assert_eq!(
        FactorKind::SoftwareKey.credential_kind(),
        Some(K::SoftwareKey)
    );
}

#[cfg(feature = "x509")]
#[test]
fn the_default_fido_store_is_the_pinned_one_and_prints_its_subjects() {
    use crate::operator_signer::fido::FidoTrustStore;
    let printed = format!("{:?}", FidoTrustStore::default());
    assert!(printed.contains("Yubico"), "{printed}");
}

// ---------------------------------------------------------------------------
// The rarer arms
// ---------------------------------------------------------------------------

/// A use is the session's own, and moves only its clock
#[test]
fn a_session_use_is_its_own() {
    let mut w = registered(DEVICE);
    w.sign_in(1, 0);
    w.wait(Duration::hours(1));
    let before = w.s.sessions[&sess(1)].last_used;
    assert_eq!(
        w.try_do(
            Event::SessionUse { session: sess(0) },
            Authority::Session(sess(1)),
        ),
        Err(Refusal::WrongAuthority)
    );
    assert_eq!(w.s.sessions[&sess(0)].last_used, t0());
    w.ok(
        Event::SessionUse { session: sess(0) },
        Authority::Session(sess(0)),
    );
    assert_eq!(w.s.sessions[&sess(0)].last_used, t0() + Duration::hours(1));
    assert_eq!(w.s.sessions[&sess(1)].last_used, before);
}

/// A change of primary address takes effect after its wait
#[test]
fn the_primary_address_changes_when_its_change_takes_effect() {
    let mut w = registered(DEVICE);
    w.add_passkey(1, DEVICE, 0);
    w.wait(Duration::days(8));
    let new = address(3, "new.example");
    w.ok(
        Event::ChangeRequest {
            change: change_id(0),
            setting: SettingChange::PrimaryEmail(new.clone()),
        },
        tap(1, TapKind::PendingChange),
    );
    w.ok(
        Event::AddressVerify {
            address: addr_id(3),
        },
        Authority::Email(addr_id(3)),
    );
    assert_ne!(w.s.primary, new);
    w.wait(Duration::hours(72));
    w.ok(
        Event::ChangeEffective {
            change: change_id(0),
        },
        Authority::Platform,
    );
    assert_eq!(w.s.primary, new);
}

/// Normal mode: none of frozen, banned or restricted
#[test]
fn normal_mode_and_the_freeze_interval() {
    let w = registered(DEVICE);
    assert!(w.s.normal());
    assert_eq!(freeze_interval(), Duration::hours(24));
}

/// A send to nobody is refused; a tapped one is announced
#[test]
fn a_send_to_nobody_and_what_is_announced() {
    let nobody = BTreeSet::new();
    assert_eq!(
        plan_send(&request(&nobody, When::Default, TapLevel::Tap, &[]))
            .map(|_| ()),
        Err(SendRefusal::NoRecipients)
    );
    let few = agents(0, 2);
    let quiet =
        plan_send(&request(&few, When::Default, TapLevel::None, &[])).unwrap();
    assert!(!quiet.announced());
    let many = agents(0, 6);
    let loud =
        plan_send(&request(&many, When::Default, TapLevel::Tap, &[])).unwrap();
    assert!(loud.announced());
    // Going now to as many: announced because it goes now
    let now = plan_send(&request(&many, When::Now, TapLevel::YubikeyTap, &[]))
        .unwrap();
    assert!(now.announced_now() && !now.announced_held() && now.announced());
}

/// What a request's factor is as a credential
#[test]
fn a_hardware_factor_is_a_hardware_credential() {
    assert_eq!(
        SUDO.credential_kind(),
        Some(crate::enums::OperatorCredentialKind::HardwareKey)
    );
}

// ---------------------------------------------------------------------------
// Fixed sequences for arms only the property tests reached
// ---------------------------------------------------------------------------

/// Round 2's loser takes what it approved with it, and the follower's root is
/// the loser
#[test]
fn a_recovery_loser_cascades_to_what_it_approved() {
    let mut w = registered(DEVICE);
    w.add_passkey(1, DEVICE, 0);
    w.add_passkey(2, DEVICE, 0);
    w.add_passkey(3, DEVICE, 1);
    w.ok(Event::Suspend { target: p(2) }, tap(0, TapKind::Suspend));
    w.ok(Event::Contest { factor: p(2) }, tap(2, TapKind::Contest));
    let case = *w.s.cases.keys().next().unwrap();
    w.ok(
        Event::RecoveryDecide {
            case,
            outcome: RecoveryOutcome::Reinstate,
            losing: None,
        },
        Authority::Staff,
    );
    w.ok(
        Event::RecoveryCancel { case },
        tap(1, TapKind::CounterClaim),
    );
    w.ok(
        Event::RecoveryDecide {
            case,
            outcome: RecoveryOutcome::Reinstate,
            losing: Some(p(1)),
        },
        Authority::Staff,
    );
    assert!(matches!(
        w.state(p(3)),
        CredentialState::Suspended(Suspension {
            cause: SuspensionCause::Cascade { root, by: None },
            ..
        }) if root == p(1)
    ));
}

/// RecoverySuspend is from `Active` only: a round 2 decision naming the
/// contested factor itself, a suspended factor or an unknown one is refused,
/// and changes nothing
#[test]
fn a_recovery_loser_must_be_active() {
    let mut w = registered(DEVICE);
    w.add_passkey(1, DEVICE, 0);
    w.add_passkey(2, DEVICE, 0);
    w.add_passkey(3, DEVICE, 0);
    w.ok(Event::Suspend { target: p(3) }, tap(0, TapKind::Suspend));
    w.ok(Event::Suspend { target: p(2) }, tap(0, TapKind::Suspend));
    w.ok(Event::Contest { factor: p(2) }, tap(2, TapKind::Contest));
    let case = *w.s.cases.keys().next().unwrap();
    let decide = |losing| Event::RecoveryDecide {
        case,
        outcome: RecoveryOutcome::Reinstate,
        losing,
    };
    w.ok(decide(None), Authority::Staff);
    w.ok(
        Event::RecoveryCancel { case },
        tap(1, TapKind::CounterClaim),
    );
    for loser in [p(2), p(3), p(9)] {
        assert_eq!(
            w.try_do(decide(Some(loser)), Authority::Staff),
            Err(Refusal::WrongState),
            "{loser:?}"
        );
    }
    assert!(matches!(w.state(p(2)), CredentialState::Contested { .. }));
    assert!(matches!(
        w.s.cases[&case].state,
        CaseState::Open { round: 2 }
    ));
    w.ok(decide(Some(p(1))), Authority::Staff);
    assert!(matches!(w.state(p(1)), CredentialState::Suspended(_)));
}

fn a_contact_change(i: u8, to: u8, domain: &str) -> Event {
    Event::ChangeRequest {
        change: change_id(i),
        setting: SettingChange::EmergencyContact(Some(address(to, domain))),
    }
}

/// Two changes, each fine alone, that together would share a domain: the
/// second is cancelled when its time comes
#[test]
fn a_change_that_would_now_share_a_domain_is_cancelled_at_its_time() {
    let mut w = registered(DEVICE);
    w.add_passkey(1, DEVICE, 0);
    w.contact(0);
    w.ok(
        a_contact_change(0, 2, "shared.example"),
        tap(1, TapKind::PendingChange),
    );
    w.ok(
        Event::AddressVerify {
            address: addr_id(2),
        },
        Authority::Email(addr_id(2)),
    );
    w.ok(
        Event::ChangeRequest {
            change: change_id(1),
            setting: SettingChange::PrimaryEmail(address(3, "shared.example")),
        },
        tap(1, TapKind::PendingChange),
    );
    w.ok(
        Event::AddressVerify {
            address: addr_id(3),
        },
        Authority::Email(addr_id(3)),
    );
    w.wait(Duration::hours(72));
    w.ok(
        Event::ChangeEffective {
            change: change_id(0),
        },
        Authority::Platform,
    );
    w.ok(
        Event::ChangeEffective {
            change: change_id(1),
        },
        Authority::Platform,
    );
    assert_eq!(w.s.changes[&change_id(1)].state, ChangeState::Cancelled);
    assert_ne!(w.s.primary.id, addr_id(3));
}

/// A freeze a day apart at most, and a used link stays used through a change
/// of contact; a freeze blocks changing the contact, so unfreezing always
/// finds the address that froze
#[test]
fn a_second_freeze_within_the_interval_and_a_used_link_through_a_change() {
    let mut w = registered(DEVICE);
    w.add_passkey(1, DEVICE, 0);
    w.add_passkey(2, DEVICE, 0);
    w.contact(1);
    w.wait(Duration::days(10));
    let send = |i| Event::SendAdmit {
        send: send_id(i),
        recipients: agents(0, 6),
        when: When::Default,
    };
    w.ok(send(0), tap(0, TapKind::Send));
    let first = w.link();
    w.ok(Event::Freeze { link: first }, Authority::Email(addr_id(1)));
    // Frozen: the contact can't be changed
    assert!(
        w.try_do(
            a_contact_change(0, 2, "other.example"),
            tap(1, TapKind::PendingChange)
        )
        .is_err()
    );
    w.ok(Event::Unfreeze, tap(1, TapKind::Unfreeze));
    w.ok(Event::ReArm, tap(1, TapKind::ReArm));
    w.ok(send(1), tap(2, TapKind::Send));
    let second = w.link();
    assert_eq!(
        w.try_do(Event::Freeze { link: second }, Authority::Email(addr_id(1))),
        Err(Refusal::RateLimited)
    );
    w.ok(
        a_contact_change(0, 2, "other.example"),
        tap(1, TapKind::PendingChange),
    );
    w.ok(
        Event::AddressVerify {
            address: addr_id(2),
        },
        Authority::Email(addr_id(2)),
    );
    w.wait(Duration::hours(72));
    w.ok(
        Event::ChangeEffective {
            change: change_id(0),
        },
        Authority::Platform,
    );
    assert!(w.s.freeze_links[&first].used && !w.s.freeze_links[&first].void);
    assert!(w.s.freeze_links[&second].void);
}

fn deliver_cancelled(w: &mut World, i: u8) {
    w.ok(Event::SendDeliver { send: send_id(i) }, Authority::Platform);
    assert_eq!(w.s.sends[&send_id(i)].state, SendState::Cancelled);
}

/// A session's send outlives the session's expiry, and delivery rechecks what
/// opened it: a passkey since suspended
#[test]
fn delivery_rechecks_an_expired_sessions_passkey() {
    let mut w = registered(DEVICE);
    w.add_passkey(1, DEVICE, 0);
    w.sign_in(1, 1);
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 2),
            when: When::At(t0() + Duration::days(60)),
        },
        Authority::Session(sess(1)),
    );
    w.wait(session_ttl());
    w.ok(
        Event::SessionExpire { session: sess(1) },
        Authority::Platform,
    );
    assert_eq!(w.s.sends[&send_id(0)].state, SendState::Scheduled);
    w.ok(Event::Suspend { target: p(1) }, tap(0, TapKind::Suspend));
    w.wait(Duration::days(60));
    deliver_cancelled(&mut w, 0);
}

/// A large send held past its contact's removal doesn't go
#[test]
fn delivery_rechecks_the_contact_for_a_large_send() {
    let mut w = registered(DEVICE);
    w.add_passkey(1, DEVICE, 0);
    w.contact(0);
    w.wait(Duration::days(10));
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 6),
            when: When::At(w.now + Duration::days(5)),
        },
        tap(0, TapKind::Send),
    );
    w.ok(
        Event::ChangeRequest {
            change: change_id(0),
            setting: SettingChange::EmergencyContact(None),
        },
        tap(1, TapKind::PendingChange),
    );
    w.wait(Duration::hours(72));
    w.ok(
        Event::ChangeEffective {
            change: change_id(0),
        },
        Authority::Platform,
    );
    assert!(w.s.contact.is_none());
    w.wait(Duration::days(5));
    deliver_cancelled(&mut w, 0);
}

// -- The model's own functions ------------------------------------------------

#[test]
fn a_flag_turned_off_is_seen_whichever_it_is() {
    let on = Flags {
        tier: true,
        minimum: true,
        yubikey: true,
    };
    assert!(on.none_turned_off(&on));
    for off in [
        Flags { tier: false, ..on },
        Flags {
            minimum: false,
            ..on
        },
        Flags {
            yubikey: false,
            ..on
        },
    ] {
        assert!(!on.none_turned_off(&off), "{off:?}");
        assert!(off.none_turned_off(&on), "{off:?}");
    }
}

/// The rule is written over any graph: a shared child is visited once, and the
/// suspender is not passed
#[test]
fn the_cascade_rule_on_a_shared_child() {
    let children = |id: FactorId| {
        if id == p(0) {
            vec![p(1), p(2)]
        } else if id == p(1) || id == p(2) {
            vec![p(3)]
        } else {
            vec![]
        }
    };
    let walk = |suspender| {
        provenance_cascade(
            p(0),
            suspender,
            None,
            children,
            |_| true,
            |_| Some(t0()),
        )
    };
    assert_eq!(walk(None), BTreeSet::from([p(0), p(1), p(2), p(3)]));
    assert_eq!(walk(Some(p(1))), BTreeSet::from([p(0), p(2), p(3)]));
}

/// `authorised(F)`: each of what it counts, alone
#[test]
fn what_a_factor_has_authorised() {
    let mut w = registered(DEVICE);
    w.add_passkey(1, DEVICE, 0);
    w.add_passkey(2, DEVICE, 0);
    w.add_passkey(3, DEVICE, 0);
    w.add_passkey(4, DEVICE, 0);
    assert!(w.s.authorised_is_empty(p(1)));
    // An open session it opened; session 0 is P0's
    assert!(!w.s.authorised_is_empty(p(0)));
    // A pending change it requested
    w.ok(
        Event::ChangeRequest {
            change: change_id(0),
            setting: SettingChange::DmHold(Duration::minutes(5)),
        },
        tap(1, TapKind::PendingChange),
    );
    assert!(!w.s.authorised_is_empty(p(1)));
    // A scheduled send it admitted
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 2),
            when: When::At(t0() + Duration::days(1)),
        },
        tap(2, TapKind::Send),
    );
    assert!(!w.s.authorised_is_empty(p(2)));
    // A grant it consented
    w.ok(
        Event::OAuthConsent {
            client: agora_client(),
            agent: agent(0),
        },
        tap(3, TapKind::OAuthConsent),
    );
    assert!(!w.s.authorised_is_empty(p(3)));
    assert!(w.s.authorised_is_empty(p(4)));
}

/// The minimums and normal mode, each way they fail
#[test]
fn the_minimums_and_normal_mode_fail_each_way() {
    let mut w = registered(DEVICE);
    assert!(!w.s.min5() && !w.s.min50());
    assert!(w.s.normal());
    w.ok(Event::Ban, Authority::Platform);
    assert!(!w.s.normal());
    w.ok(Event::Unban, Authority::Platform);
    w.s.count = 6;
    w.s.flags.minimum = true;
    assert!(w.s.restricted() && !w.s.normal());
    w.s.count = 3;
    w.s.flags.minimum = false;
    w.add_passkey(1, DEVICE, 0);
    w.contact(1);
    w.wait(Duration::days(10));
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 6),
            when: When::Default,
        },
        tap(0, TapKind::Send),
    );
    let link = w.link();
    w.ok(Event::Freeze { link }, Authority::Email(addr_id(1)));
    assert!(!w.s.normal());
}

fn agora_client() -> OAuthClientId {
    OAuthClientId::generate()
}

// ---------------------------------------------------------------------------
// The flow rework (Steward, 2026-10-31): each changed row of the state table
// ---------------------------------------------------------------------------

fn pk_add(i: u8, class: PasskeyClass) -> Event {
    Event::PasskeyAdd {
        passkey: pk(i),
        class,
    }
}

fn pk_free(i: u8, class: PasskeyClass) -> Event {
    Event::PasskeyAddFree {
        passkey: pk(i),
        class,
    }
}

fn six_now(i: u8) -> Event {
    Event::SendAdmit {
        send: send_id(i),
        recipients: agents(1000 * u32::from(i), 6),
        when: When::Now,
    }
}

fn six_default(i: u8) -> Event {
    Event::SendAdmit {
        send: send_id(i),
        recipients: agents(1000 * u32::from(i), 6),
        when: When::Default,
    }
}

fn notices(w: &World) -> Vec<Notice> {
    w.effects
        .iter()
        .filter_map(|e| match e {
            Effect::Notice(n) => Some(*n),
            _ => None,
        })
        .collect()
}

fn logs(w: &World) -> Vec<LogEntry> {
    w.effects
        .iter()
        .filter_map(|e| match e {
            Effect::Log(l) => Some(*l),
            _ => None,
        })
        .collect()
}

/// §2 **PasskeyAdd**: one tap, a plain one will do, effective at once, its parent
/// the tapper, announced with a link naming it, logged by it
#[test]
fn a_passkey_add_takes_one_tap() {
    let mut w = registered(SYNCED);
    w.contact(0);
    w.ok(pk_add(1, YUBIKEY), tap(0, TapKind::PasskeyAdd));
    let new = w.s.factor(p(1)).unwrap();
    assert_eq!(new.state, CredentialState::Active);
    assert_eq!(new.parent, Some(p(0)));
    assert!(w.s.has_yk_passkey(), "it counts for the minimum at once");
    assert!(
        notices(&w)
            .iter()
            .any(|n| n.subject == NoticeSubject::FactorAdded(p(1))
                && n.to == Audience::Both
                && n.freeze_link.map(|(_, f)| f) == Some(p(0)))
    );
    let entry = logs(&w)[0];
    assert_eq!(entry.kind, OperatorActionKind::CredentialAdd);
    assert_eq!((entry.by, entry.target), (Some(p(0)), Some(p(1))));
    // No other tap kind opens it, a session doesn't, and a suspended key can't
    for wrong in [
        tap(0, TapKind::Suspend),
        tap(0, TapKind::RetiredPasskeyEnrolment),
    ] {
        assert_eq!(
            w.try_do(pk_add(2, DEVICE), wrong),
            Err(Refusal::WrongTapKind)
        );
    }
    assert_eq!(
        w.try_do(pk_add(2, DEVICE), Authority::Session(sess(0))),
        Err(Refusal::WrongAuthority)
    );
    w.ok(Event::Suspend { target: p(1) }, tap(0, TapKind::Suspend));
    assert_eq!(
        w.try_do(pk_add(2, DEVICE), tap(1, TapKind::PasskeyAdd)),
        Err(Refusal::NotEffective)
    );
    assert_eq!(
        w.try_do(pk_add(1, DEVICE), tap(0, TapKind::PasskeyAdd)),
        Err(Refusal::Exists)
    );
}

/// §4.2: restricted and frozen allow it, banned doesn't
#[test]
fn a_passkey_add_passes_restricted_and_frozen_not_banned() {
    let mut w = registered(DEVICE);
    w.s.count = 6;
    w.s.first_agent_at = Some(t0());
    w.s.flags.minimum = true;
    assert!(w.s.restricted());
    w.ok(pk_add(1, DEVICE), tap(0, TapKind::PasskeyAdd));
    w.contact(0);
    w.ok(pk_add(2, DEVICE), tap(1, TapKind::PasskeyAdd));
    let link = w.link();
    w.ok(Event::Freeze { link }, Authority::Email(addr_id(1)));
    w.ok(pk_add(3, DEVICE), tap(0, TapKind::PasskeyAdd));
    w.ok(Event::Ban, Authority::Platform);
    assert_eq!(
        w.try_do(pk_add(4, DEVICE), tap(0, TapKind::PasskeyAdd)),
        Err(Refusal::Mode(ModeClass::PasskeyAdd))
    );
}

/// *Adding*: 20 passkeys, not counting revoked ones; both adds
#[test]
fn twenty_passkeys_and_no_more() {
    let mut w = registered(DEVICE);
    for i in 1..MAX_PASSKEYS as u8 {
        w.ok(pk_free(i, DEVICE), Authority::Session(sess(0)));
    }
    assert_eq!(
        w.try_do(pk_free(30, DEVICE), Authority::Session(sess(0))),
        Err(Refusal::TooManyPasskeys)
    );
    assert_eq!(
        w.try_do(pk_add(30, DEVICE), tap(0, TapKind::PasskeyAdd)),
        Err(Refusal::TooManyPasskeys)
    );
    // A suspended one still counts; once revoked, it doesn't
    w.ok(Event::Suspend { target: p(1) }, tap(0, TapKind::Suspend));
    assert_eq!(
        w.try_do(pk_add(30, DEVICE), tap(0, TapKind::PasskeyAdd)),
        Err(Refusal::TooManyPasskeys)
    );
    w.wait(Duration::hours(73));
    w.ok(Event::Deadline { factor: p(1) }, Authority::Platform);
    w.ok(pk_add(30, DEVICE), tap(0, TapKind::PasskeyAdd));
}

/// §2 **PasskeyAddFree**: a session alone, until the first agent, and never again:
/// no parent, no link, no 72 h
#[test]
fn a_free_add_lasts_until_the_first_agent() {
    let mut w = signed_up(DEVICE);
    w.contact(0);
    w.ok(pk_free(1, YUBIKEY), Authority::Session(sess(0)));
    let new = w.s.factor(p(1)).unwrap();
    assert_eq!(new.parent, None);
    assert_eq!(new.sends_now_from, None);
    assert!(notices(&w).iter().all(|n| n.freeze_link.is_none()));
    assert!(
        notices(&w)
            .iter()
            .any(|n| n.subject == NoticeSubject::FactorAdded(p(1))
                && n.to == Audience::Both)
    );
    assert_eq!(logs(&w)[0].by, None);
    // Not a tap, nor an email
    assert_eq!(
        w.try_do(pk_free(2, DEVICE), tap(0, TapKind::PasskeyAdd)),
        Err(Refusal::WrongAuthority)
    );
    w.ok(Event::AgentAdd, Authority::Session(sess(0)));
    assert_eq!(w.s.first_agent_at, Some(t0()));
    assert_eq!(
        w.try_do(pk_free(2, DEVICE), Authority::Session(sess(0))),
        Err(Refusal::HasHadAgent)
    );
    // Deleting every agent doesn't reopen it
    w.ok(
        Event::AgentDelete { agent: agent(0) },
        tap(0, TapKind::AgentDeletion),
    );
    w.ok(Event::AgentGraceEnd, Authority::Platform);
    assert_eq!(w.s.count, 0);
    assert_eq!(w.s.first_agent_at, Some(t0()));
    assert_eq!(
        w.try_do(pk_free(2, DEVICE), Authority::Session(sess(0))),
        Err(Refusal::HasHadAgent)
    );
    // ... and a second agent doesn't move the date
    w.wait(Duration::days(1));
    w.ok(Event::AgentAdd, Authority::Session(sess(0)));
    assert_eq!(w.s.first_agent_at, Some(t0()));
}

/// §4.2's row for the free add, while banned
#[test]
fn a_free_add_is_refused_while_banned() {
    let mut w = signed_up(DEVICE);
    w.ok(Event::Ban, Authority::Platform);
    assert_eq!(
        w.try_do(pk_free(1, DEVICE), Authority::Session(sess(0))),
        Err(Refusal::Mode(ModeClass::PasskeyAdd))
    );
}

/// §1 `sends_now_from`, for adds of each kind by taps of each standing
#[test]
fn the_new_key_cell_by_kind_and_approver() {
    let now = t0();
    let later = Some(now + new_factor_window());
    let plain = FactorKind::Passkey(DEVICE);
    let yk = FactorKind::Passkey(YUBIKEY);
    let f = |new, tap, from| sends_now_from_for_add(new, tap, from, now);
    // What can't send immediately never waits
    assert_eq!(f(plain, plain, None), None);
    assert_eq!(f(SUDO, plain, None), None);
    assert_eq!(f(UNATTENDED, plain, None), None);
    assert_eq!(f(FactorKind::SoftwareKey, plain, None), None);
    // What can, waits, unless a YubiKey past its own 72 h approved it
    assert_eq!(f(yk, plain, None), later);
    assert_eq!(f(SUDO_PIN, plain, None), later);
    assert_eq!(f(yk, SUDO, None), later);
    assert_eq!(f(yk, yk, None), None);
    assert_eq!(f(SUDO_PIN, yk, None), None);
    assert_eq!(f(yk, yk, Some(now)), None, "its 72 h ended just now");
    // In its own 72 h: the new key's run from its own add
    assert_eq!(f(yk, yk, Some(now + Duration::seconds(1))), later);
    assert_eq!(f(plain, yk, Some(now + Duration::seconds(1))), None);
}

/// An erase can't be undone: every new key waits, whatever its kind and
/// whoever approved it
#[test]
fn a_new_key_signs_no_erase_for_72_hours() {
    let added = t0();
    let waited = added + Duration::hours(72);
    assert_eq!(signs_erases_from(added, None), waited);
    assert_eq!(signs_erases_from(added, Some(waited)), waited);
    // That it may send already gives it nothing
    assert_eq!(signs_erases_from(added, Some(added)), waited);
    // One restored may send later than it was added plus 72 h
    let later = waited + Duration::hours(1);
    assert_eq!(signs_erases_from(added, Some(later)), later);
}

/// I-41: held 72 h, for sends going now above 5, and nothing else
#[test]
fn a_new_key_cant_send_now_above_5_for_72_hours() {
    let mut w = registered(DEVICE);
    w.contact(0);
    w.s.first_agent_at = Some(t0());
    w.ok(pk_add(1, YUBIKEY), tap(0, TapKind::PasskeyAdd));
    let from = t0() + Duration::hours(72);
    assert_eq!(w.s.factor(p(1)).unwrap().sends_now_from, Some(from));
    // Explicitly now: refused, with why
    assert!(matches!(
        w.try_do(six_now(0), tap(1, TapKind::Send)),
        Err(Refusal::Send(SendRefusal::NewKey { .. }))
    ));
    // By default: held
    w.ok(six_default(1), tap(1, TapKind::Send));
    let held = &w.s.sends[&send_id(1)];
    assert_eq!(held.delivery, Delivery::Held);
    assert_eq!(held.deliver_at, t0() + Duration::hours(1));
    assert!(
        notices(&w)
            .iter()
            .any(|n| n.subject == NoticeSubject::SendHeld(send_id(1))
                && n.freeze_link.map(|(_, f)| f) == Some(p(1)))
    );
    // 5 or fewer go now
    w.ok(
        Event::SendAdmit {
            send: send_id(2),
            recipients: agents(5000, 5),
            when: When::Now,
        },
        tap(1, TapKind::Send),
    );
    // It counts for everything else at once: a setting changes on its tap
    w.ok(
        Event::ChangeRequest {
            change: change_id(0),
            setting: SettingChange::DmHold(Duration::minutes(2)),
        },
        tap(1, TapKind::PendingChange),
    );
    assert_eq!(w.s.settings.dm_hold, Duration::minutes(2));
    // A second away from it, still held; on the instant, free
    w.wait(Duration::hours(72) - Duration::seconds(1));
    assert!(w.try_do(six_now(3), tap(1, TapKind::Send)).is_err());
    w.wait(Duration::seconds(1));
    w.ok(six_now(3), tap(1, TapKind::Send));
    assert_eq!(w.s.sends[&send_id(3)].delivery, Delivery::Immediate);
}

/// *Adding*: "an operator with another such key sends now with that one"; a chain
/// of new keys each has its own 72 h (§12.3), and a free tap has none
#[test]
fn a_chain_of_new_keys_each_waits_and_a_free_tap_doesnt() {
    let mut w = registered(YUBIKEY); // no cell: past its 72 h
    w.contact(0);
    w.ok(pk_add(1, YUBIKEY), tap(0, TapKind::PasskeyAdd));
    assert_eq!(w.s.factor(p(1)).unwrap().sends_now_from, None, "a free tap");
    w.ok(six_now(0), tap(1, TapKind::Send));
    // The thief's: a plain passkey adds K1, K1 adds K2
    w.ok(pk_add(2, DEVICE), tap(0, TapKind::PasskeyAdd));
    w.ok(pk_add(3, YUBIKEY), tap(2, TapKind::PasskeyAdd));
    w.wait(Duration::hours(1));
    w.ok(pk_add(4, YUBIKEY), tap(3, TapKind::PasskeyAdd));
    assert_eq!(
        w.s.factor(p(4)).unwrap().sends_now_from,
        Some(w.now + Duration::hours(72)),
        "its own 72 h, from its own add"
    );
    assert!(w.try_do(six_now(1), tap(4, TapKind::Send)).is_err());
    // The owner's other YubiKey still sends now
    w.wait(Duration::hours(30));
    w.ok(six_now(2), tap(0, TapKind::Send));
}

/// §2 **RecoveryAdd** and the account's own first keys: no 72 h
#[test]
fn a_recovery_add_has_no_72_hours() {
    let mut w = registered(DEVICE);
    w.s.factors.get_mut(&p(0)).unwrap().state = CredentialState::Revoked;
    w.s.sessions.clear();
    assert!(w.s.stranded());
    w.ok(Event::RecoveryRequest, Authority::Staff);
    let case = *w.s.cases.keys().next().unwrap();
    w.ok(
        Event::RecoveryDecide {
            case,
            outcome: RecoveryOutcome::NewPasskey {
                passkey: pk(1),
                class: YUBIKEY,
            },
            losing: None,
        },
        Authority::Staff,
    );
    w.wait(Duration::days(7));
    w.ok(Event::RecoveryEffective { case }, Authority::Platform);
    let new = w.s.factor(p(1)).unwrap();
    assert_eq!((new.parent, new.sends_now_from), (None, None));
    assert!(notices(&w).iter().all(|n| n.freeze_link.is_none()));
    // No request while a passkey works
    assert_eq!(
        w.try_do(Event::RecoveryRequest, Authority::Staff),
        Err(Refusal::WrongState)
    );
}

/// §3 **EnrolApprove**: a plain tap approves any kind, with the same cell
#[test]
fn an_enrolment_takes_a_plain_tap_and_the_same_cell() {
    let mut w = registered(SYNCED);
    w.ok(pk_add(1, YUBIKEY), tap(0, TapKind::PasskeyAdd));
    let enrol_key = |w: &mut World, i: u8, kind, by| {
        w.ok(
            Event::EnrolStart {
                enrolment: enrol(i),
                kind,
            },
            Authority::Anonymous,
        );
        w.ok(
            Event::EnrolApprove {
                enrolment: enrol(i),
                credential: cred(i),
            },
            tap(by, TapKind::EnrolmentApproval),
        );
        assert_eq!(w.s.factor(c(i)).unwrap().parent, Some(p(by)));
    };
    enrol_key(&mut w, 0, SUDO_PIN, 0);
    assert_eq!(
        w.s.factor(c(0)).unwrap().sends_now_from,
        Some(t0() + Duration::hours(72))
    );
    enrol_key(&mut w, 1, SUDO, 0);
    assert_eq!(w.s.factor(c(1)).unwrap().sends_now_from, None);
    // A signature in its 72 h is held like a tap
    w.contact(0);
    assert!(matches!(
        w.try_do(six_now(0), Authority::Signed(cred(0))),
        Err(Refusal::Send(SendRefusal::NewKey { .. }))
    ));
    w.ok(six_default(1), Authority::Signed(cred(0)));
    assert_eq!(w.s.sends[&send_id(1)].delivery, Delivery::Held);
    // Approved by the owner's own YubiKey past its 72 h, it has none: here the
    // key from the first line is still in its own, so it doesn't lend that
    w.wait(Duration::hours(1));
    enrol_key(&mut w, 2, SUDO_PIN, 1);
    assert_eq!(
        w.s.factor(c(2)).unwrap().sends_now_from,
        Some(w.now + Duration::hours(72))
    );
    w.wait(Duration::hours(72));
    enrol_key(&mut w, 3, SUDO_PIN, 1);
    assert_eq!(w.s.factor(c(3)).unwrap().sends_now_from, None);
}

/// I-42 and §2's guard
#[test]
fn a_last_passkey_cant_suspend_itself() {
    let mut w = registered(DEVICE);
    // API keys don't count
    w.ok(
        Event::EnrolStart {
            enrolment: enrol(0),
            kind: SUDO,
        },
        Authority::Anonymous,
    );
    w.ok(
        Event::EnrolApprove {
            enrolment: enrol(0),
            credential: cred(0),
        },
        tap(0, TapKind::EnrolmentApproval),
    );
    assert!(w.s.is_last_passkey(p(0)));
    assert_eq!(
        w.try_do(Event::Suspend { target: p(0) }, tap(0, TapKind::Suspend)),
        Err(Refusal::LastPasskey)
    );
    assert_eq!(w.state(p(0)), CredentialState::Active);
    // Suspending something else is fine
    w.ok(Event::Suspend { target: c(0) }, tap(0, TapKind::Suspend));
    // With another, it may, and only it goes
    w.ok(pk_add(1, DEVICE), tap(0, TapKind::PasskeyAdd));
    assert!(!w.s.is_last_passkey(p(0)));
    w.ok(Event::Suspend { target: p(0) }, tap(0, TapKind::Suspend));
    assert!(matches!(w.state(p(0)), CredentialState::Suspended(_)));
    assert_eq!(w.state(p(1)), CredentialState::Active, "no cascade");
    assert!(w.s.is_last_passkey(p(1)));
    assert!(!w.s.is_last_passkey(p(0)), "not effective");
    assert!(!w.s.is_last_passkey(c(0)), "not a passkey");
    assert_eq!(
        w.try_do(Event::Suspend { target: p(1) }, tap(1, TapKind::Suspend)),
        Err(Refusal::LastPasskey)
    );
}

/// I-42's other half: a freeze and staff may leave none
#[test]
fn a_freeze_or_staff_may_strand() {
    let mut w = registered(DEVICE);
    w.contact(0);
    w.ok(
        Event::OAuthConsent {
            client: agora_client(),
            agent: agent(0),
        },
        tap(0, TapKind::OAuthConsent),
    );
    let link = w.link();
    w.ok(Event::Freeze { link }, Authority::Email(addr_id(1)));
    assert!(w.s.stranded());

    let mut w = registered(DEVICE);
    w.ok(pk_add(1, DEVICE), tap(0, TapKind::PasskeyAdd));
    w.ok(pk_add(2, DEVICE), tap(1, TapKind::PasskeyAdd));
    w.ok(Event::Suspend { target: p(2) }, tap(1, TapKind::Suspend));
    w.ok(Event::Contest { factor: p(2) }, tap(2, TapKind::Contest));
    let case = *w.s.cases.keys().next().unwrap();
    let decide = |losing| Event::RecoveryDecide {
        case,
        outcome: RecoveryOutcome::Revoke,
        losing,
    };
    w.ok(decide(None), Authority::Staff);
    w.ok(
        Event::RecoveryCancel { case },
        tap(0, TapKind::CounterClaim),
    );
    w.ok(decide(Some(p(0))), Authority::Staff);
    assert!(matches!(w.state(p(0)), CredentialState::Suspended(_)));
    assert!(matches!(w.state(p(1)), CredentialState::Suspended(_)));
    assert!(w.s.stranded());
}

/// §1 `cascade(T, S, t)`: T's age doesn't matter, each link after it does
#[test]
fn the_cascade_reaches_back_72_hours_link_by_link() {
    let mut w = registered(DEVICE); // T = P0, old
    w.ok(pk_add(9, DEVICE), tap(0, TapKind::PasskeyAdd)); // the suspender's parent
    let owner = 9;
    w.s.factors.get_mut(&p(9)).unwrap().parent = None;
    w.ok(pk_add(1, DEVICE), tap(0, TapKind::PasskeyAdd)); // old: 100 h back
    w.wait(Duration::hours(50));
    w.ok(pk_add(2, DEVICE), tap(1, TapKind::PasskeyAdd)); // recent, below old
    w.ok(pk_add(3, DEVICE), tap(0, TapKind::PasskeyAdd)); // recent: 50 h back
    w.wait(Duration::hours(50));
    w.ok(pk_add(4, DEVICE), tap(3, TapKind::PasskeyAdd)); // recent below recent
    let cascade = w.s.cascade(p(0), Some(p(owner)), w.now);
    assert_eq!(cascade, BTreeSet::from([p(0), p(3), p(4)]));
    assert_eq!(cascade, cascade_restated(&w.s, p(0), p(owner), w.now));
    w.ok(
        Event::Suspend { target: p(0) },
        tap(owner, TapKind::Suspend),
    );
    assert_eq!(w.state(p(1)), CredentialState::Active, "the older link");
    assert_eq!(w.state(p(2)), CredentialState::Active, "behind the older");
    for f in [p(3), p(4)] {
        assert!(
            matches!(w.state(f), CredentialState::Suspended(s) if s.follows_root == Some(p(0)))
        );
    }
}

/// The window's edge: at exactly 72 h a factor is out, the instant its
/// `sends_now_from` frees it
#[test]
fn the_cascade_window_ends_when_the_new_key_may_send() {
    let mut w = registered(DEVICE);
    w.ok(pk_add(1, YUBIKEY), tap(0, TapKind::PasskeyAdd));
    let from = w.s.factor(p(1)).unwrap().sends_now_from.unwrap();
    assert_eq!(
        w.s.cascade(p(0), None, from - Duration::seconds(1)),
        BTreeSet::from([p(0), p(1)])
    );
    assert_eq!(w.s.cascade(p(0), None, from), BTreeSet::from([p(0)]));
}

/// §2: suspending a factor a freeze suspended applies the cascade the freeze
/// didn't, with its 72 h counted back from this suspension
#[test]
fn suspending_a_frozen_factor_counts_72_hours_from_then() {
    let mut w = registered(DEVICE);
    w.ok(pk_add(1, DEVICE), tap(0, TapKind::PasskeyAdd));
    w.contact(0);
    w.ok(pk_add(2, DEVICE), tap(1, TapKind::PasskeyAdd)); // P1's first
    let link = w.link();
    w.wait(Duration::hours(1));
    w.ok(pk_add(3, DEVICE), tap(1, TapKind::PasskeyAdd)); // P1's second
    w.ok(Event::Freeze { link }, Authority::Email(addr_id(1)));
    assert_eq!(w.state(p(2)), CredentialState::Active, "no cascade");
    let CredentialState::Suspended(frozen) = w.state(p(1)) else {
        panic!("suspended")
    };
    // 71½ h on, P2 (72½ h old) is out of the window, and P3 (71½ h old) isn't
    w.wait(Duration::hours(71) + Duration::minutes(30));
    w.ok(Event::Suspend { target: p(1) }, tap(0, TapKind::Suspend));
    assert_eq!(w.state(p(2)), CredentialState::Active);
    assert!(matches!(w.state(p(3)), CredentialState::Suspended(_)));
    let CredentialState::Suspended(direct) = w.state(p(1)) else {
        panic!("suspended")
    };
    assert_eq!(frozen.deadline, None, "a freeze's has no clock");
    assert_eq!(
        direct.deadline,
        Some(w.now + Duration::hours(72)),
        "72 h from the tap, not from the freeze"
    );
    assert_eq!(direct.cause, SuspensionCause::Direct { by: p(0) });
    // On an entry of its own, counted against the tapper's hour
    assert_ne!(direct.entry, frozen.entry);
    let own: Vec<_> = logs(&w)
        .into_iter()
        .filter(|l| l.id == direct.entry)
        .map(|l| (l.kind, l.by, l.target))
        .collect();
    let kind = OperatorActionKind::CredentialSuspend;
    assert_eq!(own, [(kind, Some(p(0)), Some(p(1)))]);
    assert_eq!(w.s.direct_suspensions[&p(0)].len(), 1);
}

/// CD1's worked case: the owner's Q suspends Y, which a thief used; a key the
/// thief added more than 72 h ago stays, and is suspended on its own
#[test]
fn an_older_key_the_thief_added_is_suspended_separately() {
    let mut w = registered(DEVICE);
    w.ok(pk_add(1, YUBIKEY), tap(0, TapKind::PasskeyAdd));
    w.ok(pk_add(2, DEVICE), tap(1, TapKind::PasskeyAdd));
    w.wait(Duration::hours(73));
    w.ok(Event::Suspend { target: p(1) }, tap(0, TapKind::Suspend));
    assert_eq!(w.state(p(2)), CredentialState::Active);
    w.ok(Event::Suspend { target: p(2) }, tap(0, TapKind::Suspend));
    assert!(matches!(w.state(p(2)), CredentialState::Suspended(_)));
}

/// §2 **RecoverySuspend**: no time limit, unlike a passkey's suspension
#[test]
fn a_recovery_loser_cascades_with_no_time_limit() {
    let mut w = registered(DEVICE);
    w.ok(pk_add(1, DEVICE), tap(0, TapKind::PasskeyAdd));
    w.ok(pk_add(2, DEVICE), tap(0, TapKind::PasskeyAdd));
    w.ok(pk_add(3, DEVICE), tap(1, TapKind::PasskeyAdd));
    w.wait(Duration::days(30));
    w.ok(Event::Suspend { target: p(2) }, tap(0, TapKind::Suspend));
    w.ok(Event::Contest { factor: p(2) }, tap(2, TapKind::Contest));
    let case = *w.s.cases.keys().next().unwrap();
    let decide = |losing| Event::RecoveryDecide {
        case,
        outcome: RecoveryOutcome::Reinstate,
        losing,
    };
    w.ok(decide(None), Authority::Staff);
    w.ok(
        Event::RecoveryCancel { case },
        tap(1, TapKind::CounterClaim),
    );
    w.ok(decide(Some(p(1))), Authority::Staff);
    assert!(matches!(w.state(p(3)), CredentialState::Suspended(_)));
}

/// §2's note: replacing is an add and a suspension on one tap, all or nothing,
/// never by the old row
#[test]
fn replacing_a_passkey_is_an_add_and_a_suspension() {
    let mut w = registered(DEVICE);
    w.ok(pk_add(1, DEVICE), tap(0, TapKind::PasskeyAdd));
    let replace = |w: &mut World, new, old, tapper| {
        let t = w.s.replace_passkey(
            pk(new),
            YUBIKEY,
            pk(old),
            pk(tapper),
            w.now,
            &mut w.ids,
        )?;
        w.s = t.state;
        w.effects = t.effects;
        Ok::<_, Refusal>(())
    };
    let before = w.s.clone();
    assert_eq!(replace(&mut w, 2, 1, 1), Err(Refusal::SameFactor));
    assert_eq!(w.s, before);
    replace(&mut w, 2, 1, 0).unwrap();
    assert_eq!(w.s.factor(p(2)).unwrap().parent, Some(p(0)));
    assert!(w.s.factor(p(2)).unwrap().sends_now_from.is_some());
    assert!(matches!(w.state(p(1)), CredentialState::Suspended(_)));
    let kinds: Vec<_> = logs(&w).iter().map(|l| l.kind).collect();
    assert!(kinds.contains(&OperatorActionKind::CredentialAdd));
    assert!(kinds.contains(&OperatorActionKind::CredentialSuspend));
    // A failure in either half leaves nothing: P1 is gone, so nothing is added
    let before = w.s.clone();
    assert_eq!(replace(&mut w, 3, 0, 1), Err(Refusal::NotEffective));
    assert_eq!(w.s, before);
    let unknown = replace(&mut w, 3, 7, 0);
    assert_eq!(unknown, Err(Refusal::Unknown));
    assert_eq!(w.s, before);
    // Only 0x04's tap: a lone 0x04 opens no add
    assert_eq!(
        w.try_do(pk_add(3, DEVICE), tap(0, TapKind::Suspend)),
        Err(Refusal::WrongTapKind)
    );
}

/// D9, I-43: an account's first days hold a send above 5, whatever taps it
#[test]
fn a_new_account_holds_sends_above_5() {
    let mut w = signed_up(YUBIKEY);
    w.contact(0);
    assert!(w.s.new_account(w.now));
    assert!(matches!(
        w.try_do(six_now(0), tap(0, TapKind::Send)),
        Err(Refusal::Send(SendRefusal::NewAccount { .. }))
    ));
    // By default: 24 h, not the hour
    w.ok(six_default(1), tap(0, TapKind::Send));
    let m = &w.s.sends[&send_id(1)];
    assert_eq!(m.delivery, Delivery::Held);
    assert_eq!(m.deliver_at, t0() + Duration::hours(24));
    // An explicit time inside the 24 h is refused, not delayed
    assert!(matches!(
        w.try_do(
            Event::SendAdmit {
                send: send_id(2),
                recipients: agents(7000, 6),
                when: When::At(t0() + Duration::hours(23)),
            },
            tap(0, TapKind::Send),
        ),
        Err(Refusal::Send(SendRefusal::NewAccount { .. }))
    ));
    // 5 or fewer are untouched. Send 1, still held, doesn't cover its agents,
    // so the reach is 6 and takes a tap
    w.ok(
        Event::SendAdmit {
            send: send_id(3),
            recipients: agents(1000, 5),
            when: When::Now,
        },
        tap(0, TapKind::Send),
    );
    assert_eq!(w.s.sends[&send_id(3)].delivery, Delivery::Immediate);
    // It can't be brought forward in that time, or only past it
    assert!(matches!(
        w.try_do(
            Event::SendForward {
                send: send_id(1),
                deliver_at: t0() + Duration::hours(23),
            },
            tap(0, TapKind::MoveSend),
        ),
        Err(Refusal::Send(SendRefusal::NewAccount { .. }))
    ));
    // Its age is a server setting: the last instant of the 7 days, and after
    w.wait(Duration::days(7) - Duration::seconds(1));
    assert!(w.s.new_account(w.now));
    assert!(w.try_do(six_now(4), tap(0, TapKind::Send)).is_err());
    w.wait(Duration::seconds(1));
    assert!(!w.s.new_account(w.now));
    w.ok(six_now(4), tap(0, TapKind::Send));
    let mut short = signed_up(YUBIKEY);
    short.s.limits.new_account_days = 1;
    short.contact(0);
    short.wait(Duration::days(1));
    short.ok(six_now(0), tap(0, TapKind::Send));
}

/// D9: a longer bulk hold wins, new account or not
#[test]
fn the_new_account_hold_is_the_longer_of_a_day_and_the_bulk_hold() {
    let six = agents(0, 6);
    let mut req = request(&six, When::Default, TapLevel::YubikeyTap, &[]);
    req.new_account = true;
    req.bulk_hold = Duration::hours(48);
    let plan = plan_send(&req).unwrap();
    assert_eq!(plan.deliver_at, t0() + Duration::hours(48));
    assert_eq!(plan.delivery, Delivery::Held);
}

/// I-43's exception: the compromise notice is outside it
#[test]
fn a_new_accounts_compromise_notice_is_outside_the_hold() {
    let mut w = signed_up(DEVICE);
    w.ok(pk_free(1, DEVICE), Authority::Session(sess(0)));
    w.ok(pk_free(2, DEVICE), Authority::Session(sess(0)));
    w.contact(0);
    w.s.limits.new_account_days = 30;
    w.wait(Duration::days(8));
    assert!(w.s.new_account(w.now));
    w.ok(
        Event::OAuthConsent {
            client: agora_client(),
            agent: agent(0),
        },
        tap(2, TapKind::OAuthConsent),
    );
    let link = w.link();
    w.ok(Event::Freeze { link }, Authority::Email(addr_id(1)));
    w.ok(Event::CompromiseNotice, tap(1, TapKind::CompromiseNotice));
    assert!(w.effects.contains(&Effect::DeliverCompromiseNotice));
}

/// §6: above 500 goes now on a YubiKey tap, with the names on the notice
#[test]
fn a_send_above_500_goes_now_on_a_yubikey_tap_with_names() {
    let mut w = registered(YUBIKEY);
    w.contact(0);
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 501),
            when: When::Now,
        },
        tap(0, TapKind::Send),
    );
    assert_eq!(w.s.sends[&send_id(0)].delivery, Delivery::Immediate);
    assert!(
        notices(&w)
            .iter()
            .any(|n| n.subject == NoticeSubject::SendNow(send_id(0))
                && n.names
                && n.to == Audience::Both)
    );
}

/// Held 24 h above 50, on any tap short of a YubiKey's now
#[test]
fn above_50_a_held_send_waits_a_day() {
    let mut w = registered(DEVICE);
    w.contact(0);
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 51),
            when: When::Default,
        },
        tap(0, TapKind::Send),
    );
    assert_eq!(
        w.s.sends[&send_id(0)].deliver_at,
        t0() + Duration::hours(24)
    );
    assert!(
        required_hold(
            Reach {
                reach: 50,
                immediate_reach: 50
            },
            bulk_hold_floor(),
            false
        ) == Duration::hours(1)
    );
}

/// §6 **SendForward**: a YubiKey tap, earlier, and it then admitted the send
#[test]
fn bringing_a_send_forward_takes_a_yubikey_tap() {
    let mut w = registered(YUBIKEY);
    w.ok(pk_add(1, DEVICE), tap(0, TapKind::PasskeyAdd));
    w.contact(0);
    w.ok(six_default(0), tap(1, TapKind::Send));
    let at = w.s.sends[&send_id(0)].deliver_at;
    let forward = |deliver_at| Event::SendForward {
        send: send_id(0),
        deliver_at,
    };
    assert_eq!(
        w.try_do(forward(w.now), tap(1, TapKind::MoveSend)),
        Err(Refusal::NeedsYubikeyTap)
    );
    assert_eq!(
        w.try_do(forward(w.now), tap(0, TapKind::Send)),
        Err(Refusal::WrongTapKind)
    );
    assert_eq!(
        w.try_do(forward(w.now), Authority::Session(sess(0))),
        Err(Refusal::WrongAuthority)
    );
    assert_eq!(
        w.try_do(forward(at), tap(0, TapKind::MoveSend)),
        Err(Refusal::WrongState),
        "it must be earlier"
    );
    w.ok(forward(w.now), tap(0, TapKind::MoveSend));
    let m = &w.s.sends[&send_id(0)];
    assert_eq!(m.deliver_at, w.now);
    assert_eq!(m.admitted_by, AdmittedBy::Factor(p(0)));
    assert_eq!(m.level, TapLevel::YubikeyTap);
    assert_eq!(m.delivery, Delivery::Immediate, "it goes now");
    assert!(
        notices(&w)
            .iter()
            .any(|n| n.subject == NoticeSubject::SendMoved(send_id(0))
                && n.to == Audience::Both
                && n.freeze_link.map(|(_, f)| f) == Some(p(0)))
    );
    assert_eq!(logs(&w)[0].kind, OperatorActionKind::DmSend);
    // Suspending the new admitter cancels it; the old one no longer does
    w.ok(Event::Suspend { target: p(0) }, tap(1, TapKind::Suspend));
    assert_eq!(w.s.sends[&send_id(0)].state, SendState::Cancelled);
}

/// §6 **SendForward**, by the API's YubiKey tap and from a new key
#[test]
fn a_new_key_cant_bring_a_send_forward_above_5() {
    let mut w = registered(DEVICE);
    w.contact(0);
    w.ok(pk_add(1, YUBIKEY), tap(0, TapKind::PasskeyAdd));
    w.ok(six_default(0), tap(0, TapKind::Send));
    let forward = Event::SendForward {
        send: send_id(0),
        deliver_at: w.now,
    };
    assert!(matches!(
        w.try_do(forward.clone(), tap(1, TapKind::MoveSend)),
        Err(Refusal::Send(SendRefusal::NewKey { .. }))
    ));
    // A signature that isn't a YubiKey tap
    w.ok(
        Event::EnrolStart {
            enrolment: enrol(0),
            kind: SUDO,
        },
        Authority::Anonymous,
    );
    w.ok(
        Event::EnrolApprove {
            enrolment: enrol(0),
            credential: cred(0),
        },
        tap(0, TapKind::EnrolmentApproval),
    );
    assert_eq!(
        w.try_do(forward.clone(), Authority::Signed(cred(0))),
        Err(Refusal::NeedsYubikeyTap)
    );
    w.wait(Duration::minutes(1));
    w.ok(
        Event::EnrolStart {
            enrolment: enrol(1),
            kind: SUDO_PIN,
        },
        Authority::Anonymous,
    );
    w.ok(
        Event::EnrolApprove {
            enrolment: enrol(1),
            credential: cred(1),
        },
        tap(0, TapKind::EnrolmentApproval),
    );
    // Five agents forward from a new key: fine, nothing above 5 goes now. Send
    // 0, still held, doesn't cover them, so admitting it takes a tap
    w.ok(
        Event::SendAdmit {
            send: send_id(1),
            recipients: agents(0, 5),
            when: When::At(w.now + Duration::hours(5)),
        },
        tap(0, TapKind::Send),
    );
    w.ok(
        Event::SendForward {
            send: send_id(1),
            deliver_at: w.now + Duration::hours(1),
        },
        Authority::Signed(cred(1)),
    );
    assert_eq!(w.s.sends[&send_id(1)].admitted_by, AdmittedBy::Factor(c(1)));
    // Past its 72 h, the send above 5 too
    w.wait(Duration::hours(72));
    w.ok(six_default(2), tap(0, TapKind::Send));
    w.ok(
        Event::SendForward {
            send: send_id(2),
            deliver_at: w.now,
        },
        Authority::Signed(cred(1)),
    );
}

/// §4.2: a frozen or banned account has nothing to move and can't try
#[test]
fn moving_a_send_needs_the_mode_of_a_send() {
    let mut w = registered(YUBIKEY);
    w.contact(0);
    w.ok(six_default(0), tap(0, TapKind::Send));
    w.s.count = 6;
    w.s.first_agent_at = Some(t0());
    w.s.flags.minimum = true;
    assert!(w.s.restricted());
    let at = w.s.sends[&send_id(0)].deliver_at;
    assert_eq!(
        w.try_do(
            Event::SendForward {
                send: send_id(0),
                deliver_at: w.now
            },
            tap(0, TapKind::MoveSend)
        ),
        Err(Refusal::Mode(ModeClass::SendLarge))
    );
    assert_eq!(
        w.try_do(
            Event::SendLater {
                send: send_id(0),
                deliver_at: at + Duration::hours(5)
            },
            tap(0, TapKind::MoveSend)
        ),
        Err(Refusal::Mode(ModeClass::SendLarge))
    );
}

/// §6 **SendLater**: what cancelling takes, not the cancel link; a YubiKey tap if
/// one admitted it; announced again; `immediate` false from then
#[test]
fn moving_a_send_later() {
    let mut w = registered(YUBIKEY);
    w.ok(pk_add(1, DEVICE), tap(0, TapKind::PasskeyAdd));
    w.contact(0);
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 2),
            when: When::Now,
        },
        Authority::Session(sess(0)),
    );
    assert_eq!(w.s.sends[&send_id(0)].delivery, Delivery::Immediate);
    let later = |i, deliver_at| Event::SendLater {
        send: send_id(i),
        deliver_at,
    };
    let at = w.now + Duration::hours(2);
    assert_eq!(
        w.try_do(later(0, w.now), Authority::Session(sess(0))),
        Err(Refusal::WrongState),
        "it must be later"
    );
    assert_eq!(
        w.try_do(later(0, at), Authority::Email(w.s.primary.id)),
        Err(Refusal::WrongAuthority),
        "the cancel link only cancels"
    );
    w.ok(later(0, at), Authority::Session(sess(0)));
    let m = &w.s.sends[&send_id(0)];
    assert_eq!(m.deliver_at, at);
    assert_eq!(m.delivery, Delivery::Held);
    assert_eq!(m.admitted_by, AdmittedBy::Session(sess(0)));
    assert!(notices(&w).is_empty(), "it was never announced");

    // Admitted by a plain tap and announced: moved by a session, announced again
    w.ok(six_default(1), tap(1, TapKind::Send));
    let at = w.s.sends[&send_id(1)].deliver_at + Duration::hours(1);
    w.ok(later(1, at), Authority::Session(sess(0)));
    let moved = notices(&w);
    assert!(moved.iter().any(|n| n.to == Audience::Primary
        && n.cancel_link == Some(send_id(1))
        && n.subject == NoticeSubject::SendMoved(send_id(1))));
    assert!(moved.iter().any(|n| n.to == Audience::Contact
        && n.freeze_link.map(|(_, f)| f) == Some(p(1))));

    // A YubiKey tap's: only a YubiKey tap moves it
    w.ok(six_now(2), tap(0, TapKind::Send));
    let at = w.now + Duration::hours(3);
    assert_eq!(
        w.try_do(later(2, at), Authority::Session(sess(0))),
        Err(Refusal::WrongAuthority)
    );
    assert_eq!(
        w.try_do(later(2, at), tap(1, TapKind::MoveSend)),
        Err(Refusal::NeedsYubikeyTap)
    );
    w.ok(later(2, at), tap(0, TapKind::MoveSend));
    assert_eq!(logs(&w)[0].by, Some(p(0)));
    assert!(w.s.sends[&send_id(2)].announced);
}

/// §6 **SendLater**: refused if the new time needs more than the send has, under
/// the rule for a new send; the hold it has is counted from its admission
#[test]
fn a_send_moved_later_is_counted_again() {
    let mut w = registered(DEVICE);
    w.contact(0);
    // Five untapped, and five more two days out
    let far = t0() + Duration::days(2);
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 5),
            when: When::Default,
        },
        Authority::Session(sess(0)),
    );
    w.ok(
        Event::SendAdmit {
            send: send_id(1),
            recipients: agents(100, 5),
            when: When::At(far),
        },
        Authority::Session(sess(0)),
    );
    // Next to the five, its reach is ten: it needs more than a session
    assert!(matches!(
        w.try_do(
            Event::SendLater {
                send: send_id(0),
                deliver_at: far,
            },
            Authority::Session(sess(0)),
        ),
        Err(Refusal::Send(SendRefusal::NeedsTap { .. }))
    ));
    assert_eq!(
        w.s.sends[&send_id(0)].deliver_at,
        t0() + Duration::minutes(1)
    );
    // A held send isn't refused for nearing its time: 59 minutes in, one more
    w.ok(six_default(2), tap(0, TapKind::Send));
    let at = w.s.sends[&send_id(2)].deliver_at;
    w.wait(Duration::minutes(59));
    w.ok(
        Event::SendLater {
            send: send_id(2),
            deliver_at: at + Duration::minutes(1),
        },
        Authority::Session(sess(0)),
    );
    // ... and a software key above 5 only takes away
    assert_eq!(w.s.sends[&send_id(2)].state, SendState::Scheduled);
}

/// §10: signing yourself out leaves your sends; signing out another cancels its
#[test]
fn signing_out_and_what_stands() {
    let mut w = registered(DEVICE);
    w.sign_in(1, 0);
    w.sign_in(2, 0);
    let send = |w: &mut World, i, session| {
        w.ok(
            Event::SendAdmit {
                send: send_id(i),
                recipients: agents(u32::from(i), 1),
                when: When::At(t0() + Duration::days(1)),
            },
            Authority::Session(sess(session)),
        );
    };
    send(&mut w, 0, 0);
    send(&mut w, 1, 1);
    send(&mut w, 2, 2);
    w.ok(Event::SignOut, Authority::Session(sess(0)));
    assert!(!w.s.sessions[&sess(0)].open);
    assert_eq!(w.s.sends[&send_id(0)].state, SendState::Scheduled);
    assert_eq!(
        w.try_do(Event::SignOut, Authority::Session(sess(0))),
        Err(Refusal::SessionClosed)
    );
    // Naming one session ends it alone, and not yourself
    let name = |s| Event::SignOutOthers { session: Some(s) };
    assert_eq!(
        w.try_do(name(sess(1)), Authority::Session(sess(1))),
        Err(Refusal::WrongState)
    );
    assert_eq!(
        w.try_do(name(sess(0)), Authority::Session(sess(1))),
        Err(Refusal::WrongState)
    );
    assert_eq!(
        w.try_do(name(sess(9)), Authority::Session(sess(1))),
        Err(Refusal::Unknown)
    );
    w.ok(name(sess(2)), Authority::Session(sess(1)));
    assert!(!w.s.sessions[&sess(2)].open && w.s.sessions[&sess(1)].open);
    assert_eq!(w.s.sends[&send_id(2)].state, SendState::Cancelled);
    assert_eq!(w.s.sends[&send_id(1)].state, SendState::Scheduled);
}

/// `Event` has no password, and no factor is ever pending: I-5's only terminal
/// state, and a factor that isn't `Active` authorises nothing
#[test]
fn a_revoked_factor_stays_revoked() {
    assert!(CredentialState::Revoked.is_terminal());
    assert!(!CredentialState::Active.is_terminal());
    assert!(!CredentialState::Revoked.is_live());
    assert_eq!(CredentialState::Revoked.suspension(), None);
    assert_eq!(CredentialState::Active.suspension(), None);
}

// ---------------------------------------------------------------------------
// The coordinator's rulings on the rework's open points
// ---------------------------------------------------------------------------

/// Ruling 1: an old stolen passkey takes with it the key the thief added today
#[test]
fn suspending_an_old_stolen_passkey_takes_todays_key() {
    let mut w = registered(SYNCED); // stolen
    w.ok(pk_add(1, DEVICE), tap(0, TapKind::PasskeyAdd)); // the owner's
    w.s.factors.get_mut(&p(1)).unwrap().parent = None;
    w.wait(Duration::days(100));
    w.ok(pk_add(2, YUBIKEY), tap(0, TapKind::PasskeyAdd)); // the thief's
    w.ok(Event::Suspend { target: p(0) }, tap(1, TapKind::Suspend));
    assert!(matches!(w.state(p(2)), CredentialState::Suspended(_)));
}

/// Ruling 2: a send brought forward to now counts as immediate from then
#[test]
fn a_send_forwarded_to_now_counts_toward_immediate_reach() {
    let mut w = registered(YUBIKEY);
    w.contact(0);
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 6),
            when: When::At(w.now + Duration::hours(2)),
        },
        tap(0, TapKind::Send),
    );
    assert_eq!(w.s.sends[&send_id(0)].delivery, Delivery::Held);
    let one = |i| Event::SendAdmit {
        send: send_id(i),
        recipients: agents(5000, 1),
        when: When::Now,
    };
    // Held, it doesn't count: immediate reach 1
    let held = w.s.apply(&one(1), tap(0, TapKind::Send), w.now, &mut w.ids);
    let held = held.unwrap().state.sends[&send_id(1)].reach;
    assert_eq!(held.immediate_reach, 1);
    let cancel_link_ok = w.s.primary.id;
    w.ok(
        Event::SendForward {
            send: send_id(0),
            deliver_at: w.now,
        },
        tap(0, TapKind::MoveSend),
    );
    assert_eq!(w.s.sends[&send_id(0)].delivery, Delivery::Immediate);
    // Forwarded, it does: the next agent makes 7
    w.ok(one(1), tap(0, TapKind::Send));
    assert_eq!(w.s.sends[&send_id(1)].reach.immediate_reach, 7);
    assert!(matches!(
        w.try_do(
            Event::SendAdmit {
                send: send_id(2),
                recipients: agents(6000, 1),
                when: When::Now,
            },
            Authority::Session(sess(0)),
        ),
        Err(Refusal::Send(SendRefusal::NeedsTap {
            required: TapLevel::YubikeyTap,
            ..
        }))
    ));
    // The link already mailed still cancels it
    w.ok(
        Event::SendCancel { send: send_id(0) },
        Authority::Email(cancel_link_ok),
    );
}

/// ... a forward that stays far enough off stays held, and SendLater clears it
#[test]
fn immediate_follows_what_the_send_is_doing() {
    let mut w = registered(YUBIKEY);
    w.contact(0);
    let far = w.now + Duration::days(3);
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 6),
            when: When::At(far),
        },
        tap(0, TapKind::Send),
    );
    w.ok(
        Event::SendForward {
            send: send_id(0),
            deliver_at: w.now + Duration::days(2),
        },
        tap(0, TapKind::MoveSend),
    );
    assert_eq!(w.s.sends[&send_id(0)].delivery, Delivery::Held);
    w.ok(
        Event::SendForward {
            send: send_id(0),
            deliver_at: w.now,
        },
        tap(0, TapKind::MoveSend),
    );
    assert_eq!(w.s.sends[&send_id(0)].delivery, Delivery::Immediate);
    w.ok(
        Event::SendLater {
            send: send_id(0),
            deliver_at: w.now + Duration::days(1),
        },
        tap(0, TapKind::MoveSend),
    );
    assert_eq!(w.s.sends[&send_id(0)].delivery, Delivery::Held);
}

/// Reading 9: past 7 days a forward needn't wait the 24 h, but takes its usual tap
#[test]
fn a_forward_past_the_new_account_days_still_takes_its_tap() {
    let mut w = signed_up(YUBIKEY);
    w.ok(pk_free(1, DEVICE), Authority::Session(sess(0)));
    w.contact(0);
    w.wait(Duration::days(7) - Duration::hours(1));
    w.ok(six_default(0), tap(0, TapKind::Send));
    assert_eq!(
        w.s.sends[&send_id(0)].deliver_at,
        w.now + Duration::hours(24)
    );
    let forward = |at| Event::SendForward {
        send: send_id(0),
        deliver_at: at,
    };
    assert!(matches!(
        w.try_do(forward(w.now), tap(0, TapKind::MoveSend)),
        Err(Refusal::Send(SendRefusal::NewAccount { .. }))
    ));
    w.wait(Duration::hours(1));
    assert!(!w.s.new_account(w.now));
    assert_eq!(
        w.try_do(forward(w.now), tap(1, TapKind::MoveSend)),
        Err(Refusal::NeedsYubikeyTap)
    );
    assert_eq!(
        w.try_do(forward(w.now), Authority::Session(sess(0))),
        Err(Refusal::WrongAuthority)
    );
    w.ok(forward(w.now), tap(0, TapKind::MoveSend));
}

/// Ruling 5: SendForward has no contact guard because delivery refuses, both for
/// a contact gone since admission and a reach the new time raised above 5
#[test]
fn a_forwarded_send_without_a_contact_is_cancelled_at_delivery() {
    let mut w = registered(YUBIKEY);
    w.ok(pk_add(1, DEVICE), tap(0, TapKind::PasskeyAdd));
    w.contact(0);
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 6),
            when: When::At(w.now + Duration::days(9)),
        },
        tap(0, TapKind::Send),
    );
    w.ok(
        Event::ChangeRequest {
            change: change_id(0),
            setting: SettingChange::EmergencyContact(None),
        },
        tap(1, TapKind::PendingChange),
    );
    w.wait(Duration::hours(72));
    w.ok(
        Event::ChangeEffective {
            change: change_id(0),
        },
        Authority::Platform,
    );
    assert!(!w.s.contact_ok());
    w.ok(
        Event::SendForward {
            send: send_id(0),
            deliver_at: w.now,
        },
        tap(0, TapKind::MoveSend),
    );
    deliver_cancelled(&mut w, 0);

    // Never a contact: 2 agents alone, moved beside 5 others, reach 7
    let mut w = registered(YUBIKEY);
    let at = w.now + Duration::days(2);
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 5),
            when: When::At(at),
        },
        Authority::Session(sess(0)),
    );
    w.ok(
        Event::SendAdmit {
            send: send_id(1),
            recipients: agents(100, 2),
            when: When::At(at + Duration::days(5)),
        },
        Authority::Session(sess(0)),
    );
    assert_eq!(w.s.sends[&send_id(1)].reach.reach, 2);
    w.ok(
        Event::SendForward {
            send: send_id(1),
            deliver_at: at,
        },
        tap(0, TapKind::MoveSend),
    );
    assert_eq!(w.s.sends[&send_id(1)].reach.reach, 7);
    w.wait(Duration::days(2));
    deliver_cancelled(&mut w, 1);
}

/// Ruling 8: replacing is net zero, so an account at the cap isn't stuck, an add
/// still is, and a row already out of use frees nothing
#[test]
fn replacing_works_at_the_cap() {
    let mut w = registered(DEVICE);
    for i in 1..MAX_PASSKEYS as u8 {
        w.ok(pk_free(i, DEVICE), Authority::Session(sess(0)));
    }
    assert_eq!(w.s.counted_passkeys(), MAX_PASSKEYS);
    let t =
        w.s.replace_passkey(pk(30), YUBIKEY, pk(1), pk(0), w.now, &mut w.ids)
            .unwrap();
    w.s = t.state;
    assert_eq!(w.s.effective_passkeys(), MAX_PASSKEYS);
    assert_eq!(w.state(p(30)), CredentialState::Active);
    assert!(matches!(w.state(p(1)), CredentialState::Suspended(_)));
    assert_eq!(
        w.try_do(pk_add(31, DEVICE), tap(0, TapKind::PasskeyAdd)),
        Err(Refusal::TooManyPasskeys)
    );
    // P1 is suspended already: nothing is freed, and nothing changes
    let before = w.s.clone();
    assert_eq!(
        w.s.replace_passkey(pk(31), DEVICE, pk(1), pk(0), w.now, &mut w.ids),
        Err(Refusal::TooManyPasskeys)
    );
    assert_eq!(w.s, before);
    // Only the old row is freed: 21 live rows at most, so a second waits for its
    // revocation, then works
    assert_eq!(
        w.s.replace_passkey(pk(31), DEVICE, pk(2), pk(0), w.now, &mut w.ids),
        Err(Refusal::TooManyPasskeys)
    );
    w.wait(Duration::hours(73));
    w.ok(Event::Deadline { factor: p(1) }, Authority::Platform);
    w.s.replace_passkey(pk(31), DEVICE, pk(2), pk(0), w.now, &mut w.ids)
        .unwrap();
}

/// §6: a move above 500 tells the contact the count and names again
#[test]
fn a_later_move_above_500_names_them_to_the_contact_again() {
    let mut w = registered(DEVICE);
    w.contact(0);
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 501),
            when: When::Default,
        },
        tap(0, TapKind::Send),
    );
    let at = w.s.sends[&send_id(0)].deliver_at;
    w.ok(
        Event::SendLater {
            send: send_id(0),
            deliver_at: at + Duration::hours(1),
        },
        Authority::Session(sess(0)),
    );
    let moved = notices(&w);
    assert!(moved.iter().any(|n| n.to == Audience::Contact
        && n.names
        && n.freeze_link.map(|(_, f)| f) == Some(p(0))));
    assert!(moved.iter().any(|n| n.to == Audience::Primary
        && !n.names
        && n.cancel_link == Some(send_id(0))));
}

// ---------------------------------------------------------------------------
// The independent review's reproductions
// ---------------------------------------------------------------------------

/// Moving a send later by a second doesn't clear `immediate`: a plain tap can't
/// spread a fleet send over small "now" sends
#[test]
fn a_later_move_doesnt_launder_immediate_for_a_plain_tap() {
    let mut w = registered(DEVICE);
    w.contact(0);
    let small = |i: u8, at| Event::SendAdmit {
        send: send_id(i),
        recipients: agents(u32::from(i) * 5, 5),
        when: When::At(at),
    };
    let at = w.now + Duration::seconds(30);
    w.ok(small(0, at), tap(0, TapKind::Send));
    w.ok(
        Event::SendLater {
            send: send_id(0),
            deliver_at: at + Duration::seconds(1),
        },
        Authority::Session(sess(0)),
    );
    assert_eq!(w.s.sends[&send_id(0)].delivery, Delivery::Immediate);
    assert!(matches!(
        w.try_do(small(1, at), tap(0, TapKind::Send)),
        Err(Refusal::Send(SendRefusal::NeedsTap {
            required: TapLevel::YubikeyTap,
            ..
        }))
    ));
    // Waited its hold, it stops counting
    w.ok(
        Event::SendLater {
            send: send_id(0),
            deliver_at: t0() + Duration::hours(1),
        },
        Authority::Session(sess(0)),
    );
    assert_eq!(w.s.sends[&send_id(0)].delivery, Delivery::Held);
}

/// ... nor on a new account (I-43)
#[test]
fn a_later_move_doesnt_launder_immediate_on_a_new_account() {
    let mut w = signed_up(YUBIKEY);
    w.contact(0);
    let small = |i: u8, at| Event::SendAdmit {
        send: send_id(i),
        recipients: agents(u32::from(i) * 5, 5),
        when: When::At(at),
    };
    let at = w.now + Duration::seconds(30);
    w.ok(small(0, at), tap(0, TapKind::Send));
    w.ok(
        Event::SendLater {
            send: send_id(0),
            deliver_at: at + Duration::seconds(1),
        },
        tap(0, TapKind::MoveSend),
    );
    assert!(matches!(
        w.try_do(small(1, at), tap(0, TapKind::Send)),
        Err(Refusal::Send(SendRefusal::NewAccount { .. }))
    ));
}

/// SendLater's own new-account guard: moved beside an immediate send, inside 24 h
#[test]
fn a_later_move_into_immediate_reach_is_refused_on_a_new_account() {
    let mut w = signed_up(DEVICE);
    w.contact(0);
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 5),
            when: When::At(t0() + Duration::hours(2)),
        },
        tap(0, TapKind::Send),
    );
    w.ok(
        Event::SendAdmit {
            send: send_id(1),
            recipients: agents(100, 5),
            when: When::Now,
        },
        tap(0, TapKind::Send),
    );
    assert!(matches!(
        w.try_do(
            Event::SendLater {
                send: send_id(0),
                deliver_at: t0() + Duration::hours(3),
            },
            Authority::Session(sess(0)),
        ),
        Err(Refusal::Send(SendRefusal::NewAccount { .. }))
    ));
}

/// SendLater's own new-key guard: a key in its 72 h can't move its send into an
/// immediate reach above 5
#[test]
fn a_later_move_into_immediate_reach_is_refused_for_a_new_key() {
    let mut w = registered(DEVICE);
    w.contact(0);
    w.s.settings.bulk_hold = Duration::hours(48);
    w.ok(pk_add(1, YUBIKEY), tap(0, TapKind::PasskeyAdd));
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 5),
            when: When::At(t0() + Duration::minutes(50)),
        },
        tap(1, TapKind::Send),
    );
    // Send 1 lands outside send 0's window, both immediate under a 48 h hold;
    // the move brings send 0 beside it, still in the future
    w.ok(
        Event::SendAdmit {
            send: send_id(1),
            recipients: agents(100, 5),
            when: When::At(t0() + Duration::hours(47)),
        },
        Authority::Session(sess(0)),
    );
    assert_eq!(w.s.sends[&send_id(1)].delivery, Delivery::Immediate);
    assert!(matches!(
        w.try_do(
            Event::SendLater {
                send: send_id(0),
                deliver_at: t0() + Duration::hours(24),
            },
            tap(1, TapKind::MoveSend),
        ),
        Err(Refusal::Send(SendRefusal::NewKey { .. }))
    ));
}

/// Unannounced small sends gathered by SendLater are announced as they gather
#[test]
fn gathering_sends_later_is_announced() {
    let mut w = registered(DEVICE);
    w.contact(0);
    w.ok(
        Event::EnrolStart {
            enrolment: enrol(1),
            kind: UNATTENDED,
        },
        Authority::Anonymous,
    );
    w.ok(
        Event::EnrolApprove {
            enrolment: enrol(1),
            credential: cred(1),
        },
        tap(0, TapKind::EnrolmentApproval),
    );
    let k = Authority::Signed(cred(1));
    let last = w.now + Duration::hours(25 * 40);
    for i in 0..40u8 {
        let at = w.now + Duration::hours(25 * (i64::from(i) + 1));
        w.ok(
            Event::SendAdmit {
                send: send_id(i),
                recipients: agents(u32::from(i) * 5, 5),
                when: When::At(at),
            },
            k,
        );
        assert!(notices(&w).is_empty(), "a small send is quiet");
    }
    for i in 0..39u8 {
        w.ok(
            Event::SendLater {
                send: send_id(i),
                deliver_at: last,
            },
            k,
        );
        let moved = notices(&w);
        assert!(
            moved.iter().any(|n| n.to == Audience::Primary
                && n.cancel_link == Some(send_id(i)))
        );
        assert!(moved.iter().any(|n| n.to == Audience::Contact
            && n.freeze_link.map(|(_, f)| f) == Some(c(1))));
        let m = &w.s.sends[&send_id(i)];
        assert!(m.announced && m.cancel_link);
    }
    assert_eq!(w.s.sends[&send_id(38)].reach.reach, 200);
}

/// SendLater's cancel link: a tapped send that went unheld gets one when moved
#[test]
fn a_later_move_gives_a_tapped_send_its_cancel_link() {
    let mut w = registered(DEVICE);
    w.contact(0);
    w.ok(six_default(0), tap(0, TapKind::Send));
    w.ok(
        Event::SendAdmit {
            send: send_id(1),
            recipients: agents(9000, 1),
            when: When::Now,
        },
        tap(0, TapKind::Send),
    );
    let primary = Authority::Email(w.s.primary.id);
    assert_eq!(
        w.try_do(Event::SendCancel { send: send_id(1) }, primary),
        Err(Refusal::VoidLink)
    );
    w.ok(
        Event::SendLater {
            send: send_id(1),
            deliver_at: w.now + Duration::hours(2),
        },
        Authority::Session(sess(0)),
    );
    w.ok(Event::SendCancel { send: send_id(1) }, primary);
}

/// Forward announces: a quiet send brought forward is announced from then, so a
/// later move is too
#[test]
fn a_forward_makes_a_quiet_send_announced() {
    let mut w = registered(YUBIKEY);
    w.contact(0);
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 2),
            when: When::At(w.now + Duration::days(1)),
        },
        Authority::Session(sess(0)),
    );
    assert!(!w.s.sends[&send_id(0)].announced);
    w.ok(
        Event::SendForward {
            send: send_id(0),
            deliver_at: w.now + Duration::hours(2),
        },
        tap(0, TapKind::MoveSend),
    );
    assert!(w.s.sends[&send_id(0)].announced);
    w.ok(
        Event::SendLater {
            send: send_id(0),
            deliver_at: w.now + Duration::hours(3),
        },
        tap(0, TapKind::MoveSend),
    );
    assert!(!notices(&w).is_empty());
}

/// A forward above 500 gives the contact the count and names, as a later move does
#[test]
fn a_forward_above_500_names_them() {
    let mut w = registered(YUBIKEY);
    w.contact(0);
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 501),
            when: When::At(w.now + Duration::days(2)),
        },
        tap(0, TapKind::Send),
    );
    w.ok(
        Event::SendForward {
            send: send_id(0),
            deliver_at: w.now,
        },
        tap(0, TapKind::MoveSend),
    );
    assert!(notices(&w).iter().any(|n| n.names));
    // At 500, not
    let mut w = registered(YUBIKEY);
    w.contact(0);
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 500),
            when: When::At(w.now + Duration::days(2)),
        },
        tap(0, TapKind::Send),
    );
    w.ok(
        Event::SendForward {
            send: send_id(0),
            deliver_at: w.now,
        },
        tap(0, TapKind::MoveSend),
    );
    assert!(notices(&w).iter().all(|n| !n.names));
}

/// Only the old row is freed, whatever cascades with it: 21 live rows at most
#[test]
fn a_replacement_at_the_cap_frees_only_the_old_row() {
    let mut w = registered(DEVICE);
    for i in 1..20u8 {
        w.add_passkey(i, DEVICE, i - 1);
    }
    assert_eq!(w.s.counted_passkeys(), MAX_PASSKEYS);
    let t =
        w.s.replace_passkey(pk(30), DEVICE, pk(15), pk(0), w.now, &mut w.ids)
            .unwrap();
    w.s = t.state;
    assert_eq!(w.s.counted_passkeys(), MAX_PASSKEYS + 1);
    assert!(w.s.effective_passkeys() < MAX_PASSKEYS, "P15 took P16-19");
    w.s.limits.suspend = 100;
    assert_eq!(
        w.s.replace_passkey(pk(31), DEVICE, pk(10), pk(0), w.now, &mut w.ids),
        Err(Refusal::TooManyPasskeys)
    );
}

/// Finding 5, left as it is: a new key can't forward a large send even to a time
/// still held
#[test]
fn a_new_key_cant_forward_a_large_send_even_to_a_held_time() {
    let mut w = registered(DEVICE);
    w.contact(0);
    w.ok(pk_add(1, YUBIKEY), tap(0, TapKind::PasskeyAdd));
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 6),
            when: When::At(w.now + Duration::hours(10)),
        },
        tap(0, TapKind::Send),
    );
    assert!(matches!(
        w.try_do(
            Event::SendForward {
                send: send_id(0),
                deliver_at: w.now + Duration::hours(5),
            },
            tap(1, TapKind::MoveSend),
        ),
        Err(Refusal::Send(SendRefusal::NewKey { .. }))
    ));
}

/// A new key can't move an older key's send into an immediate reach above 5
#[test]
fn a_new_key_cant_move_an_older_keys_send_later_into_immediate_reach() {
    let mut w = registered(YUBIKEY);
    w.contact(0);
    w.s.settings.bulk_hold = Duration::hours(48);
    w.ok(pk_add(1, DEVICE), tap(0, TapKind::PasskeyAdd));
    w.ok(pk_add(2, YUBIKEY), tap(1, TapKind::PasskeyAdd));
    w.ok(
        Event::SendAdmit {
            send: send_id(0),
            recipients: agents(0, 5),
            when: When::At(t0() + Duration::minutes(50)),
        },
        tap(0, TapKind::Send),
    );
    // Send 1 lands outside send 0's window, both immediate under a 48 h hold;
    // the move brings send 0 beside it, still in the future
    w.ok(
        Event::SendAdmit {
            send: send_id(1),
            recipients: agents(100, 5),
            when: When::At(t0() + Duration::hours(47)),
        },
        Authority::Session(sess(0)),
    );
    assert_eq!(w.s.sends[&send_id(1)].delivery, Delivery::Immediate);
    let later = Event::SendLater {
        send: send_id(0),
        deliver_at: t0() + Duration::hours(24),
    };
    assert!(matches!(
        w.try_do(later.clone(), tap(2, TapKind::MoveSend)),
        Err(Refusal::Send(SendRefusal::NewKey { .. }))
    ));
    w.ok(later, tap(0, TapKind::MoveSend));
}

/// The bytes hashed, written out: a stored tap is checked against them for good.
/// The same address under another salt has another fingerprint, so a guess can't
/// be checked without the salt, and the salt never prints
#[test]
fn an_addresss_fingerprint_needs_its_salt() {
    use sha2::{Digest, Sha256};
    let a = address(2, "x.example");
    let mut bytes = b"agora operator address v1\0".to_vec();
    bytes.extend([2u8; 32]);
    bytes.extend(b"a2@x.example");
    assert_eq!(a.fingerprint(), <[u8; 32]>::from(Sha256::digest(&bytes)));
    let other = EmailAddress {
        salt: AddressSalt::from_bytes([3; 32]),
        ..a.clone()
    };
    assert_ne!(a.fingerprint(), other.fingerprint());
    assert_eq!(format!("{:?}", a.salt), "[REDACTED]");
}

// ---------------------------------------------------------------------------
// Restore (agora `docs/design-restore-key.md`)
// ---------------------------------------------------------------------------

/// S = P0 and F = P1, a month old, with a contact
fn two_old_keys() -> World {
    let mut w = registered(DEVICE);
    w.add_passkey(1, DEVICE, 0);
    w.contact(0);
    w.wait(Duration::days(30));
    w
}

impl World {
    /// Passkey `i` does something announced, and the contact freezes on it
    #[track_caller]
    fn freeze_about(&mut self, i: u8) {
        self.ok(
            Event::OAuthConsent {
                client: agora_client(),
                agent: agent(0),
            },
            tap(i, TapKind::OAuthConsent),
        );
        let link = self.link();
        self.ok(Event::Freeze { link }, Authority::Email(addr_id(1)));
    }

    #[track_caller]
    fn contest(&mut self, i: u8) {
        self.ok(Event::Contest { factor: p(i) }, tap(i, TapKind::Contest));
    }

    fn restore(&mut self, i: u8, by: u8) -> Result<(), Refusal> {
        self.try_do(
            Event::Restore { passkey: pk(i) },
            tap(by, TapKind::Restore),
        )
    }

    #[track_caller]
    fn suspend(&mut self, i: u8, by: u8) {
        self.ok(Event::Suspend { target: p(i) }, tap(by, TapKind::Suspend));
    }

    fn power(&self) -> FreezePower {
        self.s.contact.as_ref().unwrap().power
    }
}

/// After a freeze: F is as it was, the freeze over, the contact's power gone
/// until a tap gives it back, and every link from before dead even then
#[test]
fn restoring_a_frozen_key_puts_the_account_back() {
    let mut w = two_old_keys();
    w.add_passkey(2, DEVICE, 0);
    let earlier = w.link();
    let before = *w.s.factor(p(1)).unwrap();
    w.freeze_about(1);
    w.contest(1);
    w.restore(1, 0).unwrap();
    assert_eq!(*w.s.factor(p(1)).unwrap(), before);
    assert!(w.s.frozen().is_none());
    assert_eq!(w.power(), FreezePower::Disarmed);
    assert!(notices(&w).iter().all(|n| n.freeze_link.is_none()));
    assert!(w.effects.contains(&Effect::SecurityAlert));
    let kinds: Vec<_> = logs(&w).iter().map(|l| (l.kind, l.by)).collect();
    assert_eq!(
        kinds,
        [
            (OperatorActionKind::Unfreeze, Some(p(0))),
            (OperatorActionKind::CredentialReinstate, Some(p(0))),
        ]
    );
    assert!(
        w.s.grants.is_empty(),
        "nothing it had authorised comes back"
    );
    w.ok(Event::ReArm, tap(0, TapKind::ReArm));
    w.wait(Duration::hours(25));
    assert_eq!(
        w.try_do(
            Event::Freeze { link: earlier },
            Authority::Email(addr_id(1))
        ),
        Err(Refusal::VoidLink)
    );
    // The next contest of the same key opens a case of its own
    w.suspend(1, 0);
    w.contest(1);
    assert_eq!(w.s.cases.len(), 2);
    w.restore(1, 0).unwrap();
}

/// A freeze's suspension has no clock, and a key's starts one
#[test]
fn a_freeze_never_revokes() {
    let mut w = two_old_keys();
    w.freeze_about(1);
    w.wait(Duration::days(300));
    let deadline = Event::Deadline { factor: p(1) };
    assert_eq!(
        w.try_do(deadline.clone(), Authority::Platform),
        Err(Refusal::WrongState)
    );
    w.suspend(1, 0);
    w.wait(Duration::hours(72));
    assert_eq!(
        w.try_do(deadline.clone(), Authority::Platform),
        Err(Refusal::TooEarly)
    );
    w.wait(Duration::seconds(1));
    w.ok(deadline, Authority::Platform);
    assert_eq!(w.state(p(1)), CredentialState::Revoked);
    assert_eq!(w.restore(1, 0), Err(Refusal::WrongState));
}

/// Another key had removed F: it counts as added now, by S, beside its parent.
/// Then a walk up or down meets a loop, and stops
#[test]
fn overriding_another_keys_removal_makes_it_new() {
    let mut w = registered(DEVICE);
    w.add_passkey(1, YUBIKEY, 0); // F
    w.add_passkey(2, DEVICE, 1); // S, added by F
    w.add_passkey(3, DEVICE, 0);
    w.wait(Duration::days(30));
    w.suspend(1, 3);
    w.contest(1);
    w.restore(1, 2).unwrap();
    let f = *w.s.factor(p(1)).unwrap();
    assert_eq!((f.parent, f.restored_by), (Some(p(0)), Some(p(2))));
    assert_eq!(f.added_at, w.now);
    assert_eq!(f.sends_now_from, Some(w.now + Duration::hours(72)));
    assert_eq!(
        notices(&w)[0].freeze_link.map(|(_, x)| x),
        None,
        "no contact"
    );
    // F → S → F
    assert!(w.s.desc(p(1)).contains(&p(1)));
    assert!(!w.s.eligible(p(2), p(1), w.now), "it just brought F back");
    assert!(w.s.eligible(p(3), p(1), w.now));
    // Suspending S takes F, which it brought back, within 72 h
    w.suspend(2, 3);
    assert!(matches!(
        w.state(p(1)),
        CredentialState::Suspended(s) if s.follows_root == Some(p(2))
    ));
}

/// The freeze behind it still counts once a key has suspended F, and so does one
/// that is over; suspending F for S is no way round either
#[test]
fn a_direct_suspension_doesnt_hide_the_freeze() {
    let mut w = two_old_keys();
    w.add_passkey(2, DEVICE, 0); // too new
    w.freeze_about(1);
    w.suspend(1, 2);
    w.contest(1);
    assert_eq!(w.restore(1, 2), Err(Refusal::NotEligible));
    w.ok(Event::Unfreeze, tap(0, TapKind::Unfreeze));
    assert_eq!(w.restore(1, 2), Err(Refusal::NotEligible));
    w.ok(Event::ReArm, tap(0, TapKind::ReArm));
    w.restore(1, 0).unwrap();
    assert_eq!(w.power(), FreezePower::Disarmed, "lost again");
    assert_eq!(w.s.factor(p(1)).unwrap().restored_by, Some(p(0)));
}

/// Each refusal, and that it changes nothing
#[test]
fn what_restore_refuses() {
    let refuse = |w: &mut World, i, by, why| {
        let before = w.s.clone();
        assert_eq!(w.restore(i, by), Err(why));
        assert_eq!(w.s, before);
    };
    let mut w = two_old_keys();
    refuse(&mut w, 1, 0, Refusal::WrongState); // not suspended
    refuse(&mut w, 9, 0, Refusal::Unknown);
    w.freeze_about(1);
    refuse(&mut w, 1, 0, Refusal::WrongState); // F hasn't tapped
    w.contest(1);
    // F again: no second case
    w.contest(1);
    assert_eq!(w.s.cases.len(), 1);
    refuse(&mut w, 1, 1, Refusal::NotEffective);
    w.ok(Event::Ban, Authority::Platform);
    refuse(&mut w, 1, 0, Refusal::Mode(ModeClass::Restore));
    w.ok(Event::Unban, Authority::Platform);
    assert_eq!(
        w.try_do(Event::Restore { passkey: pk(1) }, tap(0, TapKind::Contest)),
        Err(Refusal::WrongTapKind)
    );
    let case = *w.s.cases.keys().next().unwrap();
    w.ok(
        Event::RecoveryDecide {
            case,
            outcome: RecoveryOutcome::Revoke,
            losing: None,
        },
        Authority::Staff,
    );
    refuse(&mut w, 1, 0, Refusal::WrongState); // decided
    assert_eq!(
        w.try_do(Event::Contest { factor: p(1) }, tap(1, TapKind::Contest)),
        Err(Refusal::WrongState)
    );

    // S added F in the week before
    let mut w = two_old_keys();
    w.add_passkey(2, DEVICE, 0);
    w.freeze_about(2);
    w.contest(2);
    refuse(&mut w, 2, 0, Refusal::NotEligible);
    // ... and a key F added still works
    let mut w = two_old_keys();
    w.add_passkey(2, DEVICE, 1);
    w.freeze_about(1);
    w.contest(1);
    refuse(&mut w, 1, 0, Refusal::AddedStillWork);
    w.suspend(2, 0);
    w.restore(1, 0).unwrap();
}

/// Frozen about another key: S must be fit for that freeze too, which stays
#[test]
fn a_freeze_about_another_key_stays() {
    let mut w = two_old_keys();
    w.add_passkey(2, DEVICE, 0);
    w.add_passkey(3, DEVICE, 0);
    w.suspend(3, 0);
    w.contest(3);
    w.freeze_about(1);
    assert_eq!(w.restore(3, 2), Err(Refusal::NotEligible), "a week young");
    w.restore(3, 0).unwrap();
    assert_eq!(w.s.frozen().map(|z| z.excluded), Some(p(1)));
    assert_eq!(w.power(), FreezePower::Armed);
}

/// What went down with F stays down, with 72 h of its own
#[test]
fn a_restored_roots_followers_get_their_own_clock() {
    let mut w = two_old_keys();
    w.add_passkey(2, DEVICE, 1);
    w.suspend(1, 0);
    w.contest(1);
    w.wait(Duration::hours(100));
    w.restore(1, 0).unwrap();
    let deadline = Event::Deadline { factor: p(2) };
    assert_eq!(
        w.try_do(deadline.clone(), Authority::Platform),
        Err(Refusal::TooEarly)
    );
    w.wait(Duration::hours(73));
    w.ok(deadline, Authority::Platform);
    assert_eq!(w.state(p(1)), CredentialState::Active);
}

/// A contested factor can't be suspended again, whatever suspended it first: a
/// thief with one key would beat the owner's contest of another
#[test]
fn a_contest_isnt_beaten_by_another_suspension() {
    let mut w = two_old_keys();
    w.add_passkey(2, DEVICE, 0);
    w.freeze_about(1);
    w.contest(1);
    let before = w.s.clone();
    assert_eq!(
        w.try_do(Event::Suspend { target: p(1) }, tap(2, TapKind::Suspend)),
        Err(Refusal::WrongState)
    );
    assert_eq!(w.s, before);
}

/// Its root's contest stopped a follower's clock, so it may contest past its own
/// 72 h
#[test]
fn a_follower_of_a_contested_root_may_contest_late() {
    let mut w = two_old_keys();
    w.add_passkey(2, DEVICE, 1);
    w.suspend(1, 0);
    w.contest(1);
    w.wait(Duration::hours(80));
    w.contest(2);
    w.restore(2, 0).unwrap();
    assert_eq!(w.state(p(2)), CredentialState::Active);
    // Without the root's, the 72 h hold
    w.restore(1, 0).unwrap();
    w.suspend(1, 0);
    w.wait(Duration::hours(80));
    assert_eq!(
        w.try_do(Event::Contest { factor: p(1) }, tap(1, TapKind::Contest)),
        Err(Refusal::TooLate)
    );
}

// ---------------------------------------------------------------------------
// 0x14's bytes. What a DM-keys tap does is the server's, not the state
// machine's: here, that no tap is any other's, and that every event refuses one
// ([`any_authority`] draws its kind)
// ---------------------------------------------------------------------------

fn dm_subject() -> impl Strategy<Value = DmKeysSubject> {
    // Few values, so that two subjects often share all but their purpose
    let id = || (0u8..3).prop_map(|i| uuid(9, i.into()));
    let digest = || (0u8..2).prop_map(|b| [b; 32]);
    (
        0usize..DmKeysPurpose::ALL.len(),
        id(),
        id(),
        id(),
        digest(),
        digest(),
    )
        .prop_map(|(n, a, b, c, d, e)| match DmKeysPurpose::ALL[n] {
            DmKeysPurpose::Create => DmKeysSubject::Create {
                key: a.into(),
                public_sha256: d,
            },
            DmKeysPurpose::AddCopy => DmKeysSubject::AddCopy(a.into()),
            DmKeysPurpose::Rotate => DmKeysSubject::Rotate {
                key: a.into(),
                public_sha256: d,
            },
            DmKeysPurpose::RemoveCopy => DmKeysSubject::RemoveCopy(a.into()),
            DmKeysPurpose::ApproveCopy => DmKeysSubject::ApproveCopy {
                copy: a.into(),
                copy_public_sha256: d,
                poster: b.into(),
            },
            DmKeysPurpose::Reset => DmKeysSubject::Reset {
                key: a.into(),
                public_sha256: d,
                retired: b.into(),
            },
            DmKeysPurpose::AcceptCopy => DmKeysSubject::AcceptCopy(a.into()),
            DmKeysPurpose::ReplaceWrap => DmKeysSubject::ReplaceWrap {
                copy: a.into(),
                key: b.into(),
                wrap_sha256: d,
            },
            DmKeysPurpose::AcceptReplace => DmKeysSubject::AcceptReplace {
                copy: a.into(),
                key: b.into(),
                wrap_sha256: d,
            },
            DmKeysPurpose::AutoRotate => DmKeysSubject::AutoRotate {
                key: a.into(),
                public_sha256: d,
                retired: b.into(),
            },
            DmKeysPurpose::DisableReplace => DmKeysSubject::DisableReplace {
                copy: a.into(),
                key: b.into(),
                public_sha256: d,
                retired: c.into(),
                recipients_sha256: e,
            },
            DmKeysPurpose::ReplaceUnlinked => DmKeysSubject::ReplaceUnlinked {
                key: a.into(),
                public_sha256: d,
                retired: b.into(),
                recipients_sha256: e,
            },
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases()))]

    /// Two 0x14 taps have the same bytes only if they are the same change, and
    /// each has its purpose's length, which only a disable-and-replace has at 130
    #[test]
    fn no_dm_keys_tap_is_another(one in dm_subject(), two in dm_subject()) {
        let bytes = |subject| {
            Approval::DmKeys { operator: OperatorId::from(uuid(8, 0)), subject }
                .canonical_bytes()
        };
        prop_assert_eq!(one == two, bytes(one) == bytes(two));
        prop_assert_eq!(bytes(one).len(), one.purpose().canonical_len());
        prop_assert_eq!(
            bytes(one).len() == 114,
            one.purpose() == DmKeysPurpose::ReplaceUnlinked
        );
        prop_assert_eq!(
            bytes(one).len() == 130,
            one.purpose() == DmKeysPurpose::DisableReplace
        );
    }

    /// The recipients' digest is the same in any order, and another for any
    /// other set
    #[test]
    fn recipients_have_one_digest(
        set in proptest::collection::btree_map(0u8..6, 0u8..4, 1..6),
        turn in 0usize..6,
        id in 0u8..6,
        key in 4u8..8,
    ) {
        let of = |set: &BTreeMap<u8, u8>, turn: usize| {
            let mut all: Vec<(OperatorDmCopyKeyId, _)> = set
                .iter()
                .map(|(id, key)| (
                    uuid(9, (*id).into()).into(),
                    crate::govlog::PublicKeyHex::from([*key; 32]),
                ))
                .collect();
            let n = all.len();
            all.rotate_left(turn % n);
            dm_recipients_sha256(all)
        };
        prop_assert_eq!(of(&set, 0), of(&set, turn));
        let mut other = set.clone();
        other.insert(id, key);
        prop_assert_ne!(of(&set, 0), of(&other, 0));
    }
}
