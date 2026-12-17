//! The little CBOR a passkey's bytes need: an item's head and its length,
//! for reading attestation objects ([`super::fido`]) and COSE keys
//! ([`PasskeyPublicKey::from_cose`](crate::signing::poster_cli::PasskeyPublicKey::from_cose))

/// A CBOR item's head: major type, argument, head length. Definite lengths
/// only, as CTAP2's canonical form has it.
pub(crate) fn cbor_head(bytes: &[u8]) -> Option<(u8, u64, usize)> {
    let first = *bytes.first()?;
    let (major, info) = (first >> 5, first & 0x1f);
    let (argument, head) = match info {
        0..=23 => (u64::from(info), 1),
        24 => (u64::from(*bytes.get(1)?), 2),
        25 => (
            u64::from(u16::from_be_bytes(bytes.get(1..3)?.try_into().ok()?)),
            3,
        ),
        26 => (
            u64::from(u32::from_be_bytes(bytes.get(1..5)?.try_into().ok()?)),
            5,
        ),
        27 => (u64::from_be_bytes(bytes.get(1..9)?.try_into().ok()?), 9),
        _ => return None,
    };
    Some((major, argument, head))
}

/// How many bytes the CBOR item at the start of `bytes` takes. A COSE key or
/// an attestation statement nests a few levels at most.
pub(crate) fn cbor_item_len(bytes: &[u8], depth: u8) -> Option<usize> {
    const MAX_DEPTH: u8 = 8;
    if depth > MAX_DEPTH {
        return None;
    }
    let (major, argument, head) = cbor_head(bytes)?;
    let argument = usize::try_from(argument).ok()?;
    let len = match major {
        0 | 1 | 7 => head,
        2 | 3 => head.checked_add(argument)?,
        4 | 5 => {
            let items = if major == 5 {
                argument.checked_mul(2)?
            } else {
                argument
            };
            let mut at = head;
            for _ in 0..items {
                at = at
                    .checked_add(cbor_item_len(bytes.get(at..)?, depth + 1)?)?;
            }
            at
        }
        6 => head.checked_add(cbor_item_len(bytes.get(head..)?, depth + 1)?)?,
        _ => return None,
    };
    (len <= bytes.len()).then_some(len)
}
