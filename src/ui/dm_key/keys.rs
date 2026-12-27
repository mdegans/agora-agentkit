//! The page's side of the DM keys: making a generation, deriving a copy
//! key from a PRF output, opening a holder's wraps, and wrapping with the
//! page's own check ([`checked_wrap`]); and what the listing says of each
//! passkey ([`CopyState`]).
//!
//! The construction is [`crate::dm_key`]'s; nothing here adds crypto.

use std::collections::BTreeSet;

use crate::dm_key::{
    CopySecretInput, DmPrivateKeys, copy_secret, unwrap_dm_keys, wrap_dm_keys,
};
use crate::envelope::{
    EncryptionPublicKey, EncryptionSecretKey, sign_encryption_key,
};
use crate::govlog::{PublicKeyHex, SignatureHex};
use crate::ids::{
    AgentId, OperatorDmCopyKeyId, OperatorDmKeyId, OperatorPasskeyId,
    PasskeyCredentialId,
};
use crate::key_links::{DmKeySuccession, OwnKeys, SuccessionError};
use crate::operator::{
    DmCopyKey, DmCopyOpener, DmKeyGeneration, DmKeyPublic, DmKeyWrap,
    MAX_DM_KEY_WRAPS, PasskeyStanding, PortalDmKeys, PortalPasskey,
    WrappedDmPrivateKey,
};

use super::ceremony::PrfOutput;

/// A new generation, made in the page: its private keys and its public
/// half, bound
pub fn new_generation() -> (DmPrivateKeys, DmKeyPublic) {
    let (x25519, x25519_public) =
        crate::envelope::generate_encryption_keypair();
    let (ed25519, ed25519_public) = crate::crypto::generate_keypair();
    let binding = sign_encryption_key(&ed25519, &x25519_public);
    let public = DmKeyPublic {
        x25519_public: PublicKeyHex::from(*x25519_public.as_bytes()),
        ed25519_public: PublicKeyHex::from(ed25519_public.to_bytes()),
        binding_signature: SignatureHex::from(binding.to_bytes()),
    };
    (DmPrivateKeys::new(x25519, ed25519), public)
}

/// The copy key a passkey's PRF output gives for copy key `copy`: its
/// secret and its public key
pub fn copy_key(
    prf: &PrfOutput,
    copy: OperatorDmCopyKeyId,
) -> (EncryptionSecretKey, PublicKeyHex) {
    let secret = copy_secret(CopySecretInput::PrfOutput(prf.as_bytes()), copy);
    let public =
        PublicKeyHex::from(*EncryptionPublicKey::from(&secret).as_bytes());
    (secret, public)
}

/// Why a wrap the page made or was given doesn't do what it must
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WrapCheck {
    /// No wrap of that generation to that copy key is listed
    #[error("no wrap of it is listed")]
    Missing,
    /// It didn't open with the copy key's secret
    #[error("{0}")]
    DoesNotOpen(crate::dm_key::DmKeyError),
    /// It opened to other keys than the generation's public ones
    #[error("it opens to another key")]
    OtherKeys,
}

/// `keys` are the private half of `generation`
fn matches(keys: &DmPrivateKeys, generation: &DmKeyPublic) -> bool {
    let Ok(ed) = crate::crypto::VerifyingKey::from_bytes(
        generation.ed25519_public.as_bytes(),
    ) else {
        return false;
    };
    keys.matches(
        &EncryptionPublicKey::from(*generation.x25519_public.as_bytes()),
        &ed,
    )
}

/// Opens `wrap` with `secret` and checks what it holds against
/// `generation` ([`DmPrivateKeys::matches`]): a wrap that opens proves
/// nothing until then
pub fn open(
    wrap: &DmKeyWrap,
    secret: &EncryptionSecretKey,
    generation: &DmKeyPublic,
) -> Result<DmPrivateKeys, WrapCheck> {
    let keys = unwrap_dm_keys(&wrap.wrapped(), secret, wrap.key, wrap.copy)
        .map_err(WrapCheck::DoesNotOpen)?;
    if matches(&keys, generation) {
        Ok(keys)
    } else {
        Err(WrapCheck::OtherKeys)
    }
}

/// Opens only `wrap`'s X25519 part with `secret`, checked against
/// `generation`'s X25519 public key: what reading needs, with the Ed25519
/// seed left wrapped
pub fn open_x25519(
    wrap: &DmKeyWrap,
    secret: &EncryptionSecretKey,
    generation: &DmKeyPublic,
) -> Result<EncryptionSecretKey, WrapCheck> {
    let opened = crate::dm_key::unwrap_dm_x25519(
        wrap.wrapped_x25519.as_bytes(),
        secret,
        wrap.key,
        wrap.copy,
    )
    .map_err(WrapCheck::DoesNotOpen)?;
    if EncryptionPublicKey::from(&opened).as_bytes()
        == generation.x25519_public.as_bytes()
    {
        Ok(opened)
    } else {
        Err(WrapCheck::OtherKeys)
    }
}

/// Opens only `wrap`'s Ed25519 part with `secret`, checked against
/// `generation`'s Ed25519 public key: what a sealed send signs with (the
/// live generation's alone)
pub fn open_ed25519(
    wrap: &DmKeyWrap,
    secret: &EncryptionSecretKey,
    generation: &DmKeyPublic,
) -> Result<crate::crypto::SigningKey, WrapCheck> {
    let opened = crate::dm_key::unwrap_dm_ed25519(
        wrap.wrapped_ed25519.as_bytes(),
        secret,
        wrap.key,
        wrap.copy,
    )
    .map_err(WrapCheck::DoesNotOpen)?;
    if opened.verifying_key().as_bytes() == generation.ed25519_public.as_bytes()
    {
        Ok(opened)
    } else {
        Err(WrapCheck::OtherKeys)
    }
}

/// `keys` (generation `key`, public half `generation`) wrapped to copy key
/// `copy` at `copy_public`, **checked before it is sent**: opened again
/// with `copy_secret` (from the copy's own passkey's PRF output, in hand
/// from its tap) and compared with `generation`. The server can't check
/// what a wrap holds; this is the page's check
pub fn checked_wrap(
    keys: &DmPrivateKeys,
    generation: &DmKeyPublic,
    key: OperatorDmKeyId,
    copy: OperatorDmCopyKeyId,
    copy_public: &PublicKeyHex,
    copy_secret: &EncryptionSecretKey,
) -> Result<DmKeyWrap, WrapCheck> {
    let wrap = unchecked_wrap(keys, key, copy, copy_public)?;
    open(&wrap, copy_secret, generation)?;
    Ok(wrap)
}

/// `keys` wrapped to `copy_public`, unchecked: a rotation's, whose tap
/// gives no copy key's secret
pub fn unchecked_wrap(
    keys: &DmPrivateKeys,
    key: OperatorDmKeyId,
    copy: OperatorDmCopyKeyId,
    copy_public: &PublicKeyHex,
) -> Result<DmKeyWrap, WrapCheck> {
    let wrapped = wrap_dm_keys(
        keys,
        &EncryptionPublicKey::from(*copy_public.as_bytes()),
        key,
        copy,
    )
    .map_err(WrapCheck::DoesNotOpen)?;
    Ok(DmKeyWrap {
        key,
        copy,
        wrapped_x25519: WrappedDmPrivateKey::from(wrapped.x25519),
        wrapped_ed25519: WrappedDmPrivateKey::from(wrapped.ed25519),
    })
}

/// Why the key in use couldn't vouch for a new one
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CannotVouch {
    #[error("no key is in use")]
    NoLive,
    /// Agora lists it, and the key before it didn't sign for it: it may not be
    /// the owner's, so nothing is signed with it
    /// ([`PortalDmKeys::own_keys`])
    #[error("the key in use isn't vouched for itself: {0}")]
    Unvouched(crate::key_links::Unvouched),
    /// The passkey that tapped has no copy of it, or one that doesn't open
    #[error("its copy of the key in use: {0}")]
    Copy(WrapCheck),
    #[error("{0}")]
    Link(SuccessionError),
}

/// `poster`'s key in use, opened whole with copy key `holder`'s `secret`,
/// signing for `new` at `now` ([`DmKeySuccession`]); then wiped. Due or not: a
/// key that is due is still the one friends know. Refused where the owner's own
/// list doesn't vouch for it, or a key somebody put there could have this page
/// sign the owner's next one into its line
pub fn vouch(
    listing: &PortalDmKeys,
    poster: AgentId,
    holder: OperatorDmCopyKeyId,
    secret: &EncryptionSecretKey,
    new: &DmPrivateKeys,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<DmKeySuccession, CannotVouch> {
    if let OwnKeys::Unvouched { why, .. } = listing.own_keys(poster) {
        return Err(CannotVouch::Unvouched(why));
    }
    let listed = Listed(listing);
    let live = listed.live().ok_or(CannotVouch::NoLive)?;
    let wrap = listed
        .wrap(live.id, holder)
        .ok_or(CannotVouch::Copy(WrapCheck::Missing))?;
    let old = open(wrap, secret, &live.public).map_err(CannotVouch::Copy)?;
    DmKeySuccession::sign(poster, &old, new, now).map_err(CannotVouch::Link)
}

/// The listing, read for what the page draws and does
pub struct Listed<'a>(pub &'a PortalDmKeys);

impl<'a> Listed<'a> {
    pub fn live(&self) -> Option<&'a DmKeyGeneration> {
        self.0.keys.iter().find(|g| g.retired_at.is_none())
    }

    pub fn generation(
        &self,
        key: OperatorDmKeyId,
    ) -> Option<&'a DmKeyGeneration> {
        self.0.keys.iter().find(|g| g.id == key)
    }

    /// The copy key `passkey` holds, if the listing has one (only usable
    /// ones are listed)
    pub fn copy_of(&self, passkey: OperatorPasskeyId) -> Option<&'a DmCopyKey> {
        self.0.copies.iter().find(|c| {
            matches!(c.opener, DmCopyOpener::Passkey { passkey: p, .. } if p == passkey)
        })
    }

    /// The copy key the credential that answered holds
    pub fn copy_by_credential(
        &self,
        credential: &PasskeyCredentialId,
    ) -> Option<&'a DmCopyKey> {
        self.0.copies.iter().find(|c| {
            matches!(&c.opener, DmCopyOpener::Passkey { credential: id, .. } if id == credential)
        })
    }

    pub fn copy(&self, copy: OperatorDmCopyKeyId) -> Option<&'a DmCopyKey> {
        self.0.copies.iter().find(|c| c.id == copy)
    }

    /// The generations `copy` has a wrap of
    pub fn opens(
        &self,
        copy: OperatorDmCopyKeyId,
    ) -> BTreeSet<OperatorDmKeyId> {
        self.0
            .wraps
            .iter()
            .filter(|w| w.copy == copy)
            .map(|w| w.key)
            .collect()
    }

    pub fn wrap(
        &self,
        key: OperatorDmKeyId,
        copy: OperatorDmCopyKeyId,
    ) -> Option<&'a DmKeyWrap> {
        self.0.wraps.iter().find(|w| w.key == key && w.copy == copy)
    }

    /// What `approver` gives a copy key that has `has`, as the server
    /// counts it: the generations it has a wrap of that the other lacks,
    /// newest first, at most [`MAX_DM_KEY_WRAPS`]; and how many more
    pub fn gives(
        &self,
        approver: OperatorDmCopyKeyId,
        has: &BTreeSet<OperatorDmKeyId>,
    ) -> (Vec<OperatorDmKeyId>, usize) {
        let opens = self.opens(approver);
        // The listing is newest first
        let all: Vec<OperatorDmKeyId> = self
            .0
            .keys
            .iter()
            .map(|g| g.id)
            .filter(|g| opens.contains(g) && !has.contains(g))
            .collect();
        let left = all.len().saturating_sub(MAX_DM_KEY_WRAPS);
        (all.into_iter().take(MAX_DM_KEY_WRAPS).collect(), left)
    }

    /// The passkeys whose copy keys are listed
    pub fn holders(&self) -> usize {
        self.0
            .copies
            .iter()
            .filter(|c| matches!(c.opener, DmCopyOpener::Passkey { .. }))
            .count()
    }
}

/// What a passkey's row says of the DM keys: the server's facts (the
/// listing, the passkey's standing). The server reads it too, for the
/// page it draws ([`super::DmKeysPage::served`])
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum CopyState {
    /// Private messages aren't set up: no key to hold a copy of
    NoKey,
    /// Listed: it was given a copy. `gap`: the messages it can't open and
    /// another passkey can ([`PortalDmKeys::gap_of`]; a fill gives it them)
    Given {
        copy: OperatorDmCopyKeyId,
        gap: Option<String>,
    },
    /// In effect, and never given one (or given none of this poster's)
    NotGiven,
    /// In effect, with a copy that can't be used yet: why, until when, and
    /// what to do ([`crate::operator::DmCopyWithheld::says`])
    Withheld {
        says: String,
    },
    Suspended {
        withheld: bool,
    },
    Revoked {
        withheld: bool,
    },
}

impl CopyState {
    pub fn of(passkey: &PortalPasskey, listing: &PortalDmKeys) -> Self {
        let listed = Listed(listing);
        match passkey.standing {
            PasskeyStanding::Suspended { .. } => {
                return Self::Suspended {
                    withheld: passkey.dm_copy_withheld,
                };
            }
            PasskeyStanding::Revoked { .. } => {
                return Self::Revoked {
                    withheld: passkey.dm_copy_withheld,
                };
            }
            PasskeyStanding::InEffect => {}
        }
        if let Some(copy) = listed.copy_of(passkey.id) {
            return Self::Given {
                copy: copy.id,
                gap: listing.gap_of(copy.id),
            };
        }
        if let Some(w) =
            listing.withheld.iter().find(|w| w.passkey == passkey.id)
        {
            return Self::Withheld {
                says: w.says(&listing.openers()),
            };
        }
        if listing.keys.is_empty() {
            Self::NoKey
        } else {
            Self::NotGiven
        }
    }
}

/// How many listed copies a passkey in effect may hold: those of passkeys
/// the page doesn't show as suspended or revoked
pub fn in_effect_holders(
    listing: &PortalDmKeys,
    passkeys: &[PortalPasskey],
) -> usize {
    listing
        .copies
        .iter()
        .filter(|c| match &c.opener {
            DmCopyOpener::Passkey { passkey, .. } => {
                !passkeys.iter().any(|p| {
                    p.id == *passkey
                        && !matches!(p.standing, PasskeyStanding::InEffect)
                })
            }
            DmCopyOpener::RecoveryWords => false,
        })
        .count()
}

/// The listed passkey copy keys whose passkey the page doesn't show. A
/// rotation would wrap the new key to them unseen
pub fn unshown<'a>(
    listing: &'a PortalDmKeys,
    passkeys: &[PortalPasskey],
) -> Vec<&'a DmCopyKey> {
    listing
        .copies
        .iter()
        .filter(|c| match &c.opener {
            DmCopyOpener::Passkey { passkey, .. } => {
                !passkeys.iter().any(|p| p.id == *passkey)
            }
            DmCopyOpener::RecoveryWords => false,
        })
        .collect()
}

/// Why the page won't rotate to the copies listed, if it won't: what it
/// found that the server should never list. Recovery words are refused too
/// while no flow makes them
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotateRefusal {
    /// A copy of a passkey the page shows as suspended or revoked
    NotInEffect,
    /// Two copies of one passkey, or of one credential
    Shared,
    /// A copy of a passkey whose copy the server says it withholds
    Withheld,
    /// A copy of a passkey the page doesn't show
    Unshown,
    /// A copy held by recovery words, which no flow makes yet
    Words,
}

/// The first [`RotateRefusal`] the listing gives, checked in this order
pub fn rotation_refusal(
    listing: &PortalDmKeys,
    passkeys: &[PortalPasskey],
) -> Option<RotateRefusal> {
    let mut seen_passkeys = BTreeSet::new();
    let mut seen_credentials = Vec::new();
    let mut found: Option<RotateRefusal> = None;
    let mut note = |r: RotateRefusal| {
        let rank = |r: RotateRefusal| match r {
            RotateRefusal::NotInEffect => 0,
            RotateRefusal::Shared => 1,
            RotateRefusal::Withheld => 2,
            RotateRefusal::Unshown => 3,
            RotateRefusal::Words => 4,
        };
        if found.is_none_or(|f| rank(r) < rank(f)) {
            found = Some(r);
        }
    };
    for copy in &listing.copies {
        let DmCopyOpener::Passkey {
            passkey,
            credential,
            ..
        } = &copy.opener
        else {
            // Recovery words: no flow makes them yet (this flips when one
            // does)
            note(RotateRefusal::Words);
            continue;
        };
        if !seen_passkeys.insert(*passkey)
            || seen_credentials.contains(&credential)
        {
            note(RotateRefusal::Shared);
        }
        seen_credentials.push(credential);
        match passkeys.iter().find(|p| p.id == *passkey) {
            None => note(RotateRefusal::Unshown),
            Some(p) => {
                if !matches!(p.standing, PasskeyStanding::InEffect) {
                    note(RotateRefusal::NotInEffect);
                }
                if p.dm_copy_withheld {
                    note(RotateRefusal::Withheld);
                }
            }
        }
    }
    found
}

/// What the key as a whole allows: rotation while a passkey holds a
/// usable copy; a reset only when none does, and none is merely suspended
/// with one or has one withheld for a while
pub fn may_rotate(listing: &PortalDmKeys) -> bool {
    Listed(listing).live().is_some() && Listed(listing).holders() > 0
}

pub fn may_reset(listing: &PortalDmKeys, passkeys: &[PortalPasskey]) -> bool {
    Listed(listing).live().is_some()
        && listing.copies.is_empty()
        && listing.withheld.is_empty()
        && !passkeys.iter().any(|p| {
            matches!(p.standing, PasskeyStanding::Suspended { .. })
                && p.dm_copy_withheld
        })
}
