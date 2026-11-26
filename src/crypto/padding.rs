//! Length hiding with Padmé padding.
//!
//! Ciphertext length leaks plaintext length. Padmé (Nikitin et al., "Reducing
//! Metadata Leakage from Encrypted Files and Communication with PURBs",
//! PETS 2019) rounds a length `L` up so that only `O(log log L)` bits of it
//! remain visible, at a worst-case overhead of about 12% (lower for larger
//! messages).
//!
//! On the wire the padded plaintext is `payload || 0x80 || 0x00*`
//! (ISO/IEC 7816-4 style), so the original length is recoverable without a
//! separate length field.

/// Padmé: the padded length for an input of `len` bytes.
#[must_use]
pub fn padme_len(len: u64) -> u64 {
    if len < 2 {
        return len;
    }
    let e = u64::from(len.ilog2());
    let s = u64::from(e.ilog2()) + 1;
    let last_bits = e - s;
    let mask = (1u64 << last_bits) - 1;
    (len + mask) & !mask
}

/// Pad `payload` to its Padmé length (counting the mandatory `0x80` marker).
pub(crate) fn pad(payload: &[u8]) -> Vec<u8> {
    let target = usize::try_from(padme_len(payload.len() as u64 + 1))
        .expect("payload size is bounded by MAX_PAYLOAD");
    let mut out = Vec::with_capacity(target);
    out.extend_from_slice(payload);
    out.push(0x80);
    out.resize(target, 0);
    out
}

/// Strip padding. Only ever called on authenticated plaintext, so timing is
/// not a concern here.
pub(crate) fn unpad(padded: &[u8]) -> Option<&[u8]> {
    let end = padded.iter().rposition(|&b| b != 0)?;
    (padded[end] == 0x80).then(|| &padded[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_values() {
        // Values from the PURBs paper / reference implementation.
        assert_eq!(padme_len(0), 0);
        assert_eq!(padme_len(1), 1);
        assert_eq!(padme_len(9), 10);
        assert_eq!(padme_len(100), 104);
        assert_eq!(padme_len(1000), 1024);
        assert_eq!(padme_len(1025), 1088);
    }

    #[test]
    fn never_shrinks_and_overhead_is_bounded() {
        for len in 2..20_000u64 {
            let p = padme_len(len);
            assert!(p >= len);
            #[allow(clippy::cast_precision_loss)]
            let overhead = (p - len) as f64 / len as f64;
            assert!(overhead <= 0.12 + 1e-9, "len={len} padded={p}");
        }
    }

    #[test]
    fn roundtrip_including_trailing_zeros_and_markers() {
        for payload in [
            &b""[..],
            b"a",
            b"\x00\x00",
            b"\x80",
            b"hello\x80\x00",
            &[0u8; 300],
        ] {
            let padded = pad(payload);
            assert_eq!(unpad(&padded), Some(payload));
        }
    }

    #[test]
    fn rejects_missing_marker() {
        assert_eq!(unpad(&[1, 2, 3, 0, 0]), None);
        assert_eq!(unpad(&[0, 0]), None);
    }
}
