/// FNV-1a 64-bit offset basis.
pub const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a 64-bit prime.
pub const FNV1A_PRIME: u64 = 0x0100_0000_01b3;

/// Computes FNV-1a 64-bit hash over a byte slice.
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = FNV1A_OFFSET_BASIS;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
}

#[inline(always)]
fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

/// Computes SipHash-2-4 over a byte slice with a 128-bit key `(k0, k1)`.
pub fn siphash_2_4(k0: u64, k1: u64, bytes: &[u8]) -> u64 {
    let mut v0 = 0x736f_6d65_7073_6575u64 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573u64 ^ k1;

    let mut i = 0usize;
    while i + 8 <= bytes.len() {
        let m = u64::from_le_bytes([
            bytes[i],
            bytes[i + 1],
            bytes[i + 2],
            bytes[i + 3],
            bytes[i + 4],
            bytes[i + 5],
            bytes[i + 6],
            bytes[i + 7],
        ]);
        v3 ^= m;
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
        i += 8;
    }

    let mut tail = ((bytes.len() as u64) & 0xffu64) << 56;
    let rem = bytes.len() - i;
    let mut j = 0usize;
    while j < rem {
        tail |= (bytes[i + j] as u64) << (j * 8);
        j += 1;
    }

    v3 ^= tail;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= tail;

    v2 ^= 0xffu64;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);

    v0 ^ v1 ^ v2 ^ v3
}

/// Computes a keyed SipHash-2-4 integrity MAC over fixed unit metadata
/// `(unit_id, len, base_tag)` followed by `encrypted_bytes`.
pub fn compute_unit_integrity_mac(
    sip_key: [u64; 2],
    unit_id: u32,
    len: usize,
    base_tag: u8,
    encrypted_bytes: &[u8],
) -> u64 {
    let mut v0 = 0x736f_6d65_7073_6575u64 ^ sip_key[0];
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ sip_key[1];
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ sip_key[0];
    let mut v3 = 0x7465_6462_7974_6573u64 ^ sip_key[1];

    let meta_words = [unit_id as u64, len as u64, base_tag as u64];
    for m in meta_words {
        v3 ^= m;
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }

    let mut i = 0usize;
    while i + 8 <= encrypted_bytes.len() {
        let m = u64::from_le_bytes([
            encrypted_bytes[i],
            encrypted_bytes[i + 1],
            encrypted_bytes[i + 2],
            encrypted_bytes[i + 3],
            encrypted_bytes[i + 4],
            encrypted_bytes[i + 5],
            encrypted_bytes[i + 6],
            encrypted_bytes[i + 7],
        ]);
        v3 ^= m;
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
        i += 8;
    }

    let total_len = 24usize + encrypted_bytes.len();
    let mut tail = ((total_len as u64) & 0xffu64) << 56;
    let rem = encrypted_bytes.len() - i;
    let mut j = 0usize;
    while j < rem {
        tail |= (encrypted_bytes[i + j] as u64) << (j * 8);
        j += 1;
    }

    v3 ^= tail;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= tail;

    v2 ^= 0xffu64;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);

    v0 ^ v1 ^ v2 ^ v3
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_siphash_2_4_empty_and_vectors() {
        // Standard SipHash-2-4 test vector for key 00..0f, 0 bytes -> 0x726fdb47dd0e0e31
        let k0 = u64::from_le_bytes([0, 1, 2, 3, 4, 5, 6, 7]);
        let k1 = u64::from_le_bytes([8, 9, 10, 11, 12, 13, 14, 15]);
        assert_eq!(siphash_2_4(k0, k1, &[]), 0x726f_db47_dd0e_0e31u64);

        // 15 bytes test vector -> 0xa129ca6149be45e5
        let msg: Vec<u8> = (0u8..15u8).collect();
        assert_eq!(siphash_2_4(k0, k1, &msg), 0xa129_ca61_49be_45e5u64);
    }

    #[test]
    fn test_compute_unit_integrity_mac_sensitive_to_metadata_and_payload() {
        let key = [0x0102_0304_0506_0708u64, 0x1112_1314_1516_1718u64];
        let payload = [0xAAu8, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22, 0x33];
        let mac0 = compute_unit_integrity_mac(key, 0, payload.len(), 0x42, &payload);
        let mac_diff_uid = compute_unit_integrity_mac(key, 1, payload.len(), 0x42, &payload);
        let mac_diff_tag = compute_unit_integrity_mac(key, 0, payload.len(), 0x43, &payload);
        let mut tampered = payload;
        tampered[4] ^= 0x01;
        let mac_diff_bytes = compute_unit_integrity_mac(key, 0, tampered.len(), 0x42, &tampered);

        assert_ne!(mac0, mac_diff_uid);
        assert_ne!(mac0, mac_diff_tag);
        assert_ne!(mac0, mac_diff_bytes);
    }
}
