//! An ECDSA signature's ASN.1 DER form, `SEQUENCE { r INTEGER, s INTEGER }`
//! (RFC 3279 `Ecdsa-Sig-Value`): the one codec for PIV signatures, X.509
//! chains, FIDO attestation and command-line assertions.
//!
//! Strict DER only: definite minimal lengths, minimal integers, no
//! negative integer, nothing after the sequence. Whether `r` and `s` are in
//! range for the curve is the curve's check, not this one's.

/// `r ‖ s`, each `N` bytes big-endian, from the DER form. `None` for
/// anything that isn't exactly one strict DER `Ecdsa-Sig-Value` whose
/// integers fit in `N` bytes
pub(crate) fn ecdsa_from_der<const N: usize>(der: &[u8]) -> Option<Vec<u8>> {
    let (sequence, rest) = tlv(der, SEQUENCE)?;
    if !rest.is_empty() {
        return None;
    }
    let (r, sequence) = tlv(sequence, INTEGER)?;
    let (s, sequence) = tlv(sequence, INTEGER)?;
    if !sequence.is_empty() {
        return None;
    }
    let mut out = vec![0u8; 2 * N];
    for (half, integer) in out.chunks_mut(N).zip([r, s]) {
        let value = unsigned(integer)?;
        let pad = N.checked_sub(value.len())?;
        half[pad..].copy_from_slice(value);
    }
    Some(out)
}

/// The DER form of `r ‖ s` (two equal halves): the inverse of
/// [`ecdsa_from_der`]
#[cfg(any(test, feature = "test-fixtures", feature = "mock-hardware-key"))]
pub(crate) fn ecdsa_to_der(r_s: &[u8]) -> Vec<u8> {
    assert!(
        r_s.len().is_multiple_of(2) && !r_s.is_empty(),
        "r ‖ s, equal halves"
    );
    let mut body = Vec::new();
    for half in r_s.chunks(r_s.len() / 2) {
        let skip = half.iter().take_while(|b| **b == 0).count();
        let value = &half[skip.min(half.len() - 1)..];
        let mut integer = Vec::with_capacity(value.len() + 1);
        if value[0] & 0x80 != 0 {
            integer.push(0);
        }
        integer.extend_from_slice(value);
        push_tlv(&mut body, INTEGER, &integer);
    }
    let mut out = Vec::with_capacity(body.len() + 3);
    push_tlv(&mut out, SEQUENCE, &body);
    out
}

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;

/// One tag-length-value of `tag`: its value and what follows. Lengths up to
/// 255 (a P-384 signature's sequence is at most 102 bytes), short form below
/// 128 and `0x81 n` from 128, as DER requires; longer is refused
fn tlv(bytes: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&got, rest) = bytes.split_first()?;
    if got != tag {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = match first {
        0..=0x7f => (usize::from(first), rest),
        0x81 => {
            let (&len, rest) = rest.split_first()?;
            if len < 0x80 {
                return None;
            }
            (usize::from(len), rest)
        }
        _ => return None,
    };
    rest.split_at_checked(len)
}

/// A DER INTEGER's content as an unsigned magnitude: refused when empty,
/// negative, or not minimal (a leading zero the next byte doesn't need)
fn unsigned(integer: &[u8]) -> Option<&[u8]> {
    match integer {
        [] => None,
        [0] => Some(integer),
        [0, next, ..] if *next < 0x80 => None,
        [0, rest @ ..] => Some(rest),
        [first, ..] if *first >= 0x80 => None,
        _ => Some(integer),
    }
}

#[cfg(any(test, feature = "test-fixtures", feature = "mock-hardware-key"))]
fn push_tlv(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.push(tag);
    match value.len() {
        len @ 0..=0x7f => out.push(len as u8),
        len @ 0x80..=0xff => out.extend([0x81, len as u8]),
        len => panic!("{len} bytes is no ECDSA signature part"),
    }
    out.extend_from_slice(value);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r_s(r: &[u8], s: &[u8]) -> Vec<u8> {
        let mut out = vec![0; 64];
        out[32 - r.len()..32].copy_from_slice(r);
        out[64 - s.len()..].copy_from_slice(s);
        out
    }

    #[test]
    fn round_trips_and_minimal_integers() {
        for (r, s) in [
            (vec![1], vec![2]),
            (vec![0x80], vec![0x7f]),
            (vec![0xff; 32], vec![0x01; 32]),
            (vec![0x00, 0x80], vec![0x00, 0x00, 0x01]),
        ] {
            let rs = r_s(&r, &s);
            let der = ecdsa_to_der(&rs);
            assert_eq!(ecdsa_from_der::<32>(&der).unwrap(), rs);
        }
        // 0x80 needs a leading zero; 0x7f doesn't
        assert_eq!(
            ecdsa_to_der(&r_s(&[0x80], &[0x7f])),
            [0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x7f]
        );
        // A zero is one zero byte, which reads back (the curve refuses it)
        assert_eq!(
            ecdsa_to_der(&[0; 64]),
            [0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00]
        );
        assert_eq!(
            ecdsa_from_der::<32>(&ecdsa_to_der(&[0; 64])).unwrap(),
            [0; 64]
        );
    }

    /// Every way to write the same pair other than the one DER allows
    #[test]
    fn non_canonical_forms_are_refused() {
        let good = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        assert!(ecdsa_from_der::<32>(&good).is_some());
        for bad in [
            // Long-form length where the short one fits
            &[0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02][..],
            &[0x30, 0x06, 0x02, 0x81, 0x01, 0x01, 0x02, 0x01, 0x02],
            // Indefinite length
            &[0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00, 0x00],
            // An unneeded leading zero
            &[0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x02],
            // A negative integer (0x80 without its zero)
            &[0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x02],
            // An empty integer
            &[0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x02],
            // Trailing bytes, inside and after the sequence
            &[0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00],
            &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00],
            // One integer, three integers
            &[0x30, 0x03, 0x02, 0x01, 0x01],
            &[
                0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01,
                0x03,
            ],
            // Truncated
            &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01],
            &[0x30],
            &[],
            // Wrong tags
            &[0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02],
            &[0x30, 0x06, 0x03, 0x01, 0x01, 0x02, 0x01, 0x02],
        ] {
            assert_eq!(ecdsa_from_der::<32>(bad), None, "{bad:02x?}");
        }
        // An integer wider than the curve's
        let mut wide = vec![0x30, 0x26, 0x02, 0x21, 0x01];
        wide.extend([0; 32]);
        wide.extend([0x02, 0x01, 0x01]);
        assert_eq!(ecdsa_from_der::<32>(&wide), None);
        // 33 bytes with the sign byte is 32 of magnitude: fine
        let mut signed = vec![0x30, 0x26, 0x02, 0x21, 0x00, 0x80];
        signed.extend([0; 31]);
        signed.extend([0x02, 0x01, 0x01]);
        assert!(ecdsa_from_der::<32>(&signed).is_some());
    }

    /// P-384's longest sequence is 102 bytes, short form; one of 66-byte
    /// integers (P-521's) takes the long form, which is read and written
    #[test]
    fn long_form_lengths() {
        let rs = [0xff; 96];
        let der = ecdsa_to_der(&rs);
        assert_eq!(&der[..2], [0x30, 0x66]);
        assert_eq!(ecdsa_from_der::<48>(&der).unwrap(), rs);
        let rs = [0xff; 132];
        let der = ecdsa_to_der(&rs);
        assert_eq!(&der[..3], [0x30, 0x81, 0x8a]);
        assert_eq!(ecdsa_from_der::<66>(&der).unwrap(), rs);
    }

    /// The `der` crate's reading, which this replaced (0.174)
    #[cfg(feature = "x509")]
    fn theirs<const N: usize>(der: &[u8]) -> Option<Vec<u8>> {
        use x509_cert::der::Decode;
        use x509_cert::der::asn1::Uint;
        let integers = Vec::<Uint>::from_der(der).ok()?;
        if integers.len() != 2 {
            return None;
        }
        let mut bytes = vec![0u8; 2 * N];
        for (half, integer) in bytes.chunks_mut(N).zip(&integers) {
            let value = integer.as_bytes();
            if value.len() > N {
                return None;
            }
            half[N - value.len()..].copy_from_slice(value);
        }
        Some(bytes)
    }

    #[cfg(feature = "x509")]
    /// The ways a length `len` is written: DER's own, then 0x81, 0x82,
    /// 0x83 and 0x84 forms whether minimal or not, indefinite, and one off
    /// either way
    fn lengths(len: usize) -> Vec<Vec<u8>> {
        let mut out = vec![if len < 0x80 {
            vec![len as u8]
        } else {
            vec![0x81, len as u8]
        }];
        if len < 0x100 {
            out.push(vec![0x81, len as u8]);
        }
        out.push(vec![0x82, (len >> 8) as u8, len as u8]);
        out.push(vec![0x83, 0, (len >> 8) as u8, len as u8]);
        out.push(vec![0x84, 0, 0, (len >> 8) as u8, len as u8]);
        out.push(vec![0x80]);
        if len + 1 < 0x80 {
            out.push(vec![len as u8 + 1]);
        }
        if (1..=0x80).contains(&len) {
            out.push(vec![len as u8 - 1]);
        }
        out
    }

    #[cfg(feature = "x509")]
    fn tlv_with(tag: u8, len: &[u8], value: &[u8]) -> Vec<u8> {
        [&[tag][..], len, value].concat()
    }

    #[cfg(feature = "x509")]
    /// Integers worth trying for an `N`-byte curve: empty, zero, minimal
    /// and padded, negative, and widths `N - 1` to `N + 2` with each kind
    /// of top byte
    fn integers<const N: usize>() -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = vec![
            vec![],
            vec![0],
            vec![0, 0],
            vec![1],
            vec![0x7f],
            vec![0x80],
            vec![0xff],
            vec![0, 1],
            vec![0, 0x7f],
            vec![0, 0x80],
            vec![0, 0, 0x80],
        ];
        for len in [N - 1, N, N + 1, N + 2] {
            for top in [0x00u8, 0x01, 0x7f, 0x80, 0xff] {
                for second in [0x00u8, 0x7f, 0x80] {
                    let mut i = vec![0x5a; len];
                    i[0] = top;
                    i[1] = second;
                    out.push(i);
                }
            }
        }
        out
    }

    /// Structured inputs, every one read the same as the `der` crate reads
    /// it: lengths in every form for the sequence and each integer, wrong
    /// tags, odd integers, one or three of them, and bytes after each
    /// integer and after the sequence. Returns how many were tried and how
    /// many accepted
    #[cfg(feature = "x509")]
    fn structured<const N: usize>() -> (usize, usize) {
        let (mut tried, mut accepted) = (0, 0);
        let mut check = |der: &[u8]| {
            let ours = ecdsa_from_der::<N>(der);
            assert_eq!(ours, theirs::<N>(der), "N = {N}: {der:02x?}");
            tried += 1;
            accepted += usize::from(ours.is_some());
        };
        let ints = integers::<N>();
        let plain = |i: &[u8]| tlv_with(INTEGER, &lengths(i.len())[0], i);
        // Every pair, in DER's own lengths, with what can go around it
        for r in &ints {
            for s in &ints {
                let body = [plain(r), plain(s)].concat();
                for inner in [&[][..], &[0], &[0x02, 0x01, 0x01], &[0x05, 0x00]]
                {
                    let body = [&body[..], inner].concat();
                    for tag in [SEQUENCE, 0x31, 0x10, 0xb0] {
                        let der = tlv_with(tag, &lengths(body.len())[0], &body);
                        check(&der);
                        check(&der[..der.len() - 1]);
                        check(&[&der[..], &[0]].concat());
                        check(&[&der[..], &[0, 0]].concat());
                    }
                }
            }
            // One integer, three
            check(&tlv_with(SEQUENCE, &lengths(r.len() + 2)[0], &plain(r)));
            let three = [plain(r), plain(r), plain(r)].concat();
            check(&tlv_with(SEQUENCE, &lengths(three.len())[0], &three));
        }
        // Every length form, on the sequence and on each integer, for a
        // few pairs; and other tags on the integers
        let some = [&ints[3], &ints[9], &ints[12], &ints[ints.len() - 8]];
        for r in some {
            for s in some {
                for rl in lengths(r.len()) {
                    for sl in lengths(s.len()) {
                        for rtag in [INTEGER, 0x22, 0x82, 0x03] {
                            let body = [
                                tlv_with(rtag, &rl, r),
                                tlv_with(INTEGER, &sl, s),
                            ]
                            .concat();
                            for ql in lengths(body.len()) {
                                check(&tlv_with(SEQUENCE, &ql, &body));
                            }
                        }
                    }
                }
            }
        }
        (tried, accepted)
    }

    #[cfg(feature = "x509")]
    #[test]
    fn agrees_with_the_der_crate() {
        let (tried, accepted) = structured::<32>();
        assert!(tried > 50_000 && accepted > 100, "{tried} {accepted}");
        let (tried, accepted) = structured::<48>();
        assert!(tried > 50_000 && accepted > 100, "{tried} {accepted}");
    }

    /// Random signatures and mutations of them, many: `just test-slow`
    #[cfg(feature = "x509")]
    #[test]
    #[ignore = "slow: run by `just test-slow`"]
    fn agrees_with_the_der_crate_at_random() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..400_000 {
            let n = if next() % 2 == 0 { 32 } else { 48 };
            let mut integer = || {
                let len = match next() % 6 {
                    0 => n - 1,
                    1 => n + 1,
                    2 => (next() % 4) as usize,
                    _ => n,
                };
                let mut v: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                if let Some(first) = v.first_mut() {
                    match next() % 4 {
                        0 => *first = 0,
                        1 => *first |= 0x80,
                        2 => *first &= 0x7f,
                        _ => {}
                    }
                }
                v
            };
            let (r, s) = (integer(), integer());
            let body = [
                tlv_with(INTEGER, &lengths(r.len())[0], &r),
                tlv_with(INTEGER, &lengths(s.len())[0], &s),
            ]
            .concat();
            let der = tlv_with(SEQUENCE, &lengths(body.len())[0], &body);
            for changes in 0..4 {
                let mut bad = der.clone();
                for _ in 0..changes {
                    let at = (next() as usize) % bad.len();
                    bad[at] = match next() % 4 {
                        0 => next() as u8,
                        1 => bad[at].wrapping_add(1),
                        2 => bad[at].wrapping_sub(1),
                        _ => [0, 0x80, 0x81, 0x82, 0x02, 0x30, 0x7f, 0xff]
                            [(next() % 8) as usize],
                    };
                }
                if n == 32 {
                    assert_eq!(ecdsa_from_der::<32>(&bad), theirs::<32>(&bad));
                } else {
                    assert_eq!(ecdsa_from_der::<48>(&bad), theirs::<48>(&bad));
                }
            }
        }
    }
}
