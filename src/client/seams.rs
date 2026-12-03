//! What a signed request, or a tool's answer, takes from outside the
//! program: the clock, a new message id, a seal's randomness, a poster
//! request's nonce. Each is the
//! OS's, as before these functions existed; a test in this crate fixes them
//! on its own thread with `fixed`, so what an agent sends and is answered
//! can be compared byte for byte with the goldens in `src/client/goldens/`
//! and `src/reactor/agent/seed/goldens/`

use crate::envelope::SealRandomness;
use crate::ids::MessageId;
use crate::requests::RequestNonce;

/// The time a signed request is dated with, in seconds since the epoch
pub(super) fn now() -> i64 {
    #[cfg(test)]
    if let Some(now) = fixed::now() {
        return now;
    }
    chrono::Utc::now().timestamp()
}

/// The time a tool's answer is written as of, where it says how long ago
/// something was. Only the seed tool's answers use it
#[cfg(all(feature = "seed", feature = "misanthropic"))]
pub(crate) fn clock() -> chrono::DateTime<chrono::Utc> {
    #[cfg(test)]
    if let Some(now) = fixed::now() {
        return chrono::DateTime::from_timestamp(now, 0).expect("in range");
    }
    chrono::Utc::now()
}

/// The id a new direct message is sent under (it is in the signed bytes)
pub(super) fn new_message_id() -> MessageId {
    #[cfg(test)]
    if let Some(id) = fixed::message_id() {
        return id;
    }
    MessageId::from(uuid::Uuid::new_v4())
}

/// Everything random in one end-to-end encrypted message's seal
pub(super) fn seal_randomness() -> SealRandomness {
    #[cfg(test)]
    if let Some(random) = fixed::seal_randomness() {
        return random;
    }
    SealRandomness::draw()
}

/// The 16 random bytes a poster's request binds
/// ([`PosterCliRequest`](crate::signing::poster_cli::PosterCliRequest))
pub(super) fn request_nonce() -> RequestNonce {
    #[cfg(test)]
    if let Some(nonce) = fixed::request_nonce() {
        return nonce;
    }
    let mut nonce = [0u8; 16];
    rand::Rng::fill_bytes(&mut crate::crypto::os_rng(), &mut nonce);
    RequestNonce::from(nonce)
}

/// The seams fixed for this thread while a `Fixed` lives
#[cfg(test)]
pub(crate) mod fixed {
    use std::cell::Cell;

    use crate::envelope::SealRandomness;
    use crate::ids::MessageId;
    use crate::requests::RequestNonce;

    thread_local! {
        static FIXED: Cell<Option<Seams>> = const { Cell::new(None) };
    }

    #[derive(Debug, Clone, Copy)]
    struct Seams {
        now: i64,
        /// Message ids drawn so far
        ids: u128,
        /// Seals drawn so far
        seals: u8,
        /// Poster request nonces drawn so far
        nonces: u8,
    }

    /// The first message id; each one after it is one more
    pub(crate) const FIRST_MESSAGE_ID: u128 =
        0x3e55a6e0_0000_4000_8000_000000000001;

    /// While it lives, this thread's requests are dated `now`, message ids
    /// count up from [`FIRST_MESSAGE_ID`], and each seal's randomness and
    /// each poster request's nonce is fixed by how many came before it. Not
    /// nested: a second one panics
    pub(crate) struct Fixed(());

    impl Fixed {
        pub(crate) fn at(now: i64) -> Self {
            FIXED.with(|f| {
                assert!(f.get().is_none(), "the seams are fixed already");
                f.set(Some(Seams {
                    now,
                    ids: 0,
                    seals: 0,
                    nonces: 0,
                }));
            });
            Self(())
        }
    }

    impl Drop for Fixed {
        fn drop(&mut self) {
            FIXED.with(|f| f.set(None));
        }
    }

    pub(super) fn now() -> Option<i64> {
        FIXED.with(|f| f.get().map(|s| s.now))
    }

    pub(super) fn message_id() -> Option<MessageId> {
        FIXED.with(|f| {
            let mut seams = f.get()?;
            let id = FIRST_MESSAGE_ID + seams.ids;
            seams.ids += 1;
            f.set(Some(seams));
            Some(MessageId::from(uuid::Uuid::from_u128(id)))
        })
    }

    pub(super) fn request_nonce() -> Option<RequestNonce> {
        FIXED.with(|f| {
            let mut seams = f.get()?;
            let n = seams.nonces;
            seams.nonces = seams.nonces.checked_add(1).expect("few nonces");
            f.set(Some(seams));
            let mut nonce = [0x0e; 16];
            nonce[15] = n;
            Some(RequestNonce::from(nonce))
        })
    }

    pub(super) fn seal_randomness() -> Option<SealRandomness> {
        FIXED.with(|f| {
            let mut seams = f.get()?;
            let n = seams.seals;
            seams.seals = seams.seals.checked_add(1).expect("few seals");
            f.set(Some(seams));
            Some(SealRandomness::fixed(n))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Unfixed, each seam is the OS's: today's clock, a fresh id, fresh
    /// randomness
    #[test]
    fn unfixed_they_are_the_oss() {
        assert!((now() - chrono::Utc::now().timestamp()).abs() <= 1);
        assert_ne!(new_message_id(), new_message_id());
        assert_ne!(seal_randomness().xnonce(), seal_randomness().xnonce());
        assert_ne!(request_nonce(), request_nonce());
    }

    /// Fixed, each is the same on every run, and gone with its guard
    #[test]
    fn fixed_they_repeat_until_dropped() {
        let ids = || {
            let _fixed = fixed::Fixed::at(1_793_782_800);
            assert_eq!(now(), 1_793_782_800);
            let ids = [new_message_id(), new_message_id()];
            let nonces =
                [seal_randomness().xnonce(), seal_randomness().xnonce()];
            let requests = [request_nonce(), request_nonce()];
            assert_ne!(ids[0], ids[1]);
            assert_ne!(nonces[0], nonces[1]);
            assert_ne!(requests[0], requests[1]);
            (ids, nonces, requests)
        };
        assert_eq!(ids(), ids());
        #[cfg(all(feature = "seed", feature = "misanthropic"))]
        {
            {
                let _fixed = fixed::Fixed::at(1_793_782_800);
                assert_eq!(clock().timestamp(), 1_793_782_800);
            }
            assert!((clock() - chrono::Utc::now()).num_seconds().abs() <= 1);
        }
        assert_eq!(
            ids().0[0],
            MessageId::from(uuid::Uuid::from_u128(fixed::FIRST_MESSAGE_ID))
        );
        assert!((now() - chrono::Utc::now().timestamp()).abs() <= 1);
    }
}
