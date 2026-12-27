// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqproxy contributors
//! Server certificate pins (`--server-pin`): the SHA-256 of the certificate's
//! SubjectPublicKeyInfo, written as 43 characters of unpadded base64url, the form mqvpn's
//! links use.

/// Bytes of a pin (SHA-256).
pub const PIN_LEN: usize = 32;
/// Characters of a written pin.
pub const PIN_STR_LEN: usize = 43;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The written form of `pin`.
pub fn encode(pin: &[u8; PIN_LEN]) -> String {
    let mut out = String::with_capacity(PIN_STR_LEN);
    for chunk in pin.chunks(3) {
        let v = chunk.iter().fold(0u32, |v, &b| v << 8 | u32::from(b)) << (8 * (3 - chunk.len()));
        for k in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(v >> (18 - 6 * k) & 63) as usize]));
        }
    }
    out
}

/// `None` unless `s` is exactly 43 characters of canonical base64url: the alphabet
/// `A-Z a-z 0-9 - _`, no padding, and the two unused low bits of the last character zero.
pub fn decode(s: &str) -> Option<[u8; PIN_LEN]> {
    let s = s.as_bytes();
    if s.len() != PIN_STR_LEN {
        return None;
    }
    let mut v = [0u8; PIN_STR_LEN];
    for (d, c) in v.iter_mut().zip(s) {
        *d = ALPHABET.iter().position(|a| a == c)? as u8;
    }
    // 43 characters carry 258 bits for 256.
    if v[PIN_STR_LEN - 1] & 3 != 0 {
        return None;
    }
    let mut out = [0u8; PIN_LEN];
    let mut bytes = out.iter_mut();
    for group in v.chunks(4) {
        let x = group.iter().fold(0u32, |x, &d| x << 6 | u32::from(d)) << (6 * (4 - group.len()));
        for k in 0..group.len() - 1 {
            *bytes.next()? = (x >> (16 - 8 * k)) as u8;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let pins: [[u8; PIN_LEN]; 3] = [
            core::array::from_fn(|i| i as u8),
            [0; PIN_LEN],
            [0xff; PIN_LEN],
        ];
        for p in &pins {
            let s = encode(p);
            assert_eq!(s.len(), PIN_STR_LEN);
            assert_eq!(decode(&s), Some(*p), "{s}");
        }
        // mqvpn's tests/test_pin.c vector for 32 bytes of 0xff.
        assert_eq!(encode(&[0xff; PIN_LEN]), format!("{}8", "_".repeat(42)));
    }

    #[test]
    fn decode_rejects_non_canonical_forms() {
        let good = encode(&[0xff; PIN_LEN]);
        assert!(decode(&good).is_some());
        for bad in [
            String::new(),
            good[..42].to_string(),      // 42 characters
            format!("{good}_"),          // 44
            format!("{}=", &good[..42]), // padding for the last character
            good.replace('_', "/"),      // the standard base64 alphabet
            format!("{}9", &good[..42]), // '9' = 61: the unused low bits set
        ] {
            assert_eq!(decode(&bad), None, "{bad:?}");
        }
    }
}
