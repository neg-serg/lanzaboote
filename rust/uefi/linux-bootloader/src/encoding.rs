use alloc::{string::ToString, vec::Vec};

/// Encode a string as NUL-terminated UTF-16LE, matching systemd's `strsize16`.
pub fn utf16le_nul_bytes(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain(core::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// Normalize a raw UEFI LoadOptions byte slice to even-length, NUL-terminated UTF-16LE.
pub fn utf16le_bytes_with_nul(raw: &[u8]) -> Vec<u8> {
    let mut v = raw[..raw.len() & !1].to_vec();
    if !v.ends_with(&[0, 0]) {
        v.extend_from_slice(&[0, 0]);
    }
    v
}

/// Format a PCR index as a NUL-terminated UTF-16LE decimal string (`efivar_set_uint64_str16`).
pub fn pcr_efivar_bytes(pcr: u32) -> Vec<u8> {
    utf16le_nul_bytes(&pcr.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn utf16le_nul_appends_two_byte_nul() {
        assert_eq!(utf16le_nul_bytes("12"), vec![b'1', 0, b'2', 0, 0, 0]);
        assert_eq!(utf16le_nul_bytes(""), vec![0, 0]);
    }

    #[test]
    fn pcr_efivar_is_decimal_utf16_string() {
        assert_eq!(pcr_efivar_bytes(11), vec![b'1', 0, b'1', 0, 0, 0]);
        assert_eq!(pcr_efivar_bytes(13), vec![b'1', 0, b'3', 0, 0, 0]);
        assert_eq!(pcr_efivar_bytes(13).len(), 6);
    }

    #[test]
    fn load_options_bytes_normalized_without_duplicate_nul() {
        // Already NUL-terminated: [ 'a', 0 ] + [ 0, 0 ]
        assert_eq!(
            utf16le_bytes_with_nul(&[b'a', 0, 0, 0]),
            vec![b'a', 0, 0, 0]
        );
        // Missing NUL terminator
        assert_eq!(utf16le_bytes_with_nul(&[b'a', 0]), vec![b'a', 0, 0, 0]);
        // Odd byte count drops dangling byte
        assert_eq!(
            utf16le_bytes_with_nul(&[b'a', 0, 0x62]),
            vec![b'a', 0, 0, 0]
        );
        assert_eq!(utf16le_bytes_with_nul(&[]), vec![0, 0]);
        // U+0100 in LE is [0, 1]: must not be mistaken for trailing NUL
        assert_eq!(
            utf16le_bytes_with_nul(&[0x00, 0x01]),
            vec![0x00, 0x01, 0x00, 0x00]
        );
    }
}
