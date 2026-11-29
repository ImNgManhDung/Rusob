use crate::model::{ArenaEntry, VaultCipherProfile, VaultNames};
use obf_config::{ObfConfig, StringAlgorithm};
use rand::Rng;
use sha2::{Digest, Sha256};

pub(crate) fn compute_key_masks(
    off: usize,
    len: usize,
    arena_tag: u8,
    seed_salt: u64,
    profile: &VaultCipherProfile,
) -> [u64; 4] {
    let base = (off as u64).wrapping_mul(profile.mask_consts[0])
        ^ ((len as u64).wrapping_shl(16))
        ^ seed_salt
        ^ ((arena_tag as u64).wrapping_mul(0x0101_0101_0101_0101u64));
    let m0 = base ^ profile.mask_consts[1];
    let m1 = base.rotate_left(profile.key_rots[0]) ^ profile.mask_consts[2];
    let m2 = base
        .rotate_left(profile.key_rots[1])
        .wrapping_add(off as u64)
        ^ profile.mask_consts[3];
    let m3 =
        base.rotate_left(profile.key_rots[2]) ^ ((len as u64).wrapping_mul(profile.mask_consts[4]));
    [m0, m1, m2, m3]
}

pub(crate) fn arx_keystream_block(
    key_words: [u64; 4],
    block_ctr: u64,
    arena_tag: u8,
    mode: u8,
    guard_mask: u64,
    profile: &VaultCipherProfile,
) -> [u64; 4] {
    let mut v0 = key_words[0] ^ block_ctr.wrapping_mul(profile.mask_consts[0]);
    let mut v1 = key_words[1] ^ ((arena_tag as u64).wrapping_mul(profile.mask_consts[5]));
    let mut v2 = key_words[2] ^ guard_mask ^ ((mode as u64).wrapping_mul(profile.mask_consts[4]));
    let mut v3 = key_words[3] ^ guard_mask.rotate_left(23) ^ block_ctr.rotate_left(31);

    let mut r = 0usize;
    while r < 4 {
        v0 = v0.wrapping_add(v1);
        v3 ^= v0;
        v3 = v3.rotate_left(profile.arx_rots[0]);

        v2 = v2.wrapping_add(v3);
        v1 ^= v2;
        v1 = v1.rotate_left(profile.arx_rots[1]);

        v0 = v0.wrapping_add(v1);
        v3 ^= v0;
        v3 = v3.rotate_left(profile.arx_rots[2]);

        v2 = v2.wrapping_add(v3);
        v1 ^= v2;
        v1 = v1.rotate_left(profile.arx_rots[3]);

        v0 ^= v2.rotate_left(profile.mix_rots[0]).wrapping_add(r as u64);
        v1 = v1.wrapping_add(v3.rotate_left(profile.mix_rots[1]));
        r += 1;
    }

    [
        v0.wrapping_add(key_words[0]),
        v1.wrapping_add(key_words[1]),
        v2.wrapping_add(key_words[2]),
        v3.wrapping_add(key_words[3] ^ guard_mask),
    ]
}

/// RFC 8439 ChaCha20 20-round keystream block (64 bytes).
pub(crate) fn chacha20_keystream_block(
    key_words: [u64; 4],
    block_ctr: u32,
    arena_tag: u8,
    guard_mask: u64,
    profile: &VaultCipherProfile,
) -> [u32; 16] {
    #[inline(always)]
    fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(7);
    }

    let n0 = (guard_mask as u32) ^ (profile.mask_consts[0] as u32);
    let n1 = ((guard_mask >> 32) as u32) ^ ((profile.mask_consts[0] >> 32) as u32);
    let n2 = (arena_tag as u32).wrapping_mul(0x0101_0101u32) ^ (profile.mask_consts[5] as u32);

    let init: [u32; 16] = [
        0x6170_7865u32,
        0x3320_646eu32,
        0x7962_2d32u32,
        0x6b20_6574u32,
        key_words[0] as u32,
        (key_words[0] >> 32) as u32,
        key_words[1] as u32,
        (key_words[1] >> 32) as u32,
        key_words[2] as u32,
        (key_words[2] >> 32) as u32,
        key_words[3] as u32,
        (key_words[3] >> 32) as u32,
        block_ctr,
        n0,
        n1,
        n2,
    ];
    let mut state = init;
    for _ in 0..10 {
        qr(&mut state, 0, 4, 8, 12);
        qr(&mut state, 1, 5, 9, 13);
        qr(&mut state, 2, 6, 10, 14);
        qr(&mut state, 3, 7, 11, 15);
        qr(&mut state, 0, 5, 10, 15);
        qr(&mut state, 1, 6, 11, 12);
        qr(&mut state, 2, 7, 8, 13);
        qr(&mut state, 3, 4, 9, 14);
    }
    for i in 0..16 {
        state[i] = state[i].wrapping_add(init[i]);
    }
    state
}

pub(crate) fn compute_keystream_byte(
    key_words: [u64; 4],
    idx: usize,
    alg: StringAlgorithm,
    arena_tag: u8,
    guard_mask: u64,
    profile: &VaultCipherProfile,
) -> u8 {
    match alg {
        StringAlgorithm::Xor => {
            let block_ctr = (idx / 32) as u64;
            let block =
                arx_keystream_block(key_words, block_ctr, arena_tag, 0, guard_mask, profile);
            let lane = (idx % 32) / 8;
            let byte_shift = ((idx % 8) * 8) as u32;
            ((block[lane] >> byte_shift) & 0xFF) as u8
        }
        StringAlgorithm::ChaCha20 => {
            let block_ctr = (idx / 64) as u32;
            let block =
                chacha20_keystream_block(key_words, block_ctr, arena_tag, guard_mask, profile);
            let word = block[(idx % 64) / 4];
            let byte_shift = ((idx % 4) * 8) as u32;
            ((word >> byte_shift) & 0xFF) as u8
        }
    }
}

pub(crate) fn split_utf8_chunks(s: &str, max_chunk_bytes: usize) -> Vec<&str> {
    let step = max_chunk_bytes.max(1);
    let mut chunks = Vec::new();
    let mut start = 0;
    while start < s.len() {
        let mut end = (start + step).min(s.len());
        while end < s.len() && !s.is_char_boundary(end) {
            end += 1;
        }
        chunks.push(&s[start..end]);
        start = end;
    }
    if chunks.is_empty() {
        chunks.push("");
    }
    chunks
}

pub(crate) struct EncryptChunkParams<'a> {
    pub config: &'a ObfConfig,
    pub arena_tag: u8,
    pub seed_salt: u64,
    pub mod_depth: usize,
    pub vault_names: &'a VaultNames,
    pub cipher: &'a VaultCipherProfile,
    pub guard_expr: &'a str,
    pub raw_bytes: bool,
}

fn words_from_32_bytes(b: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
        u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
    ]
}

pub(crate) fn encrypt_bytes_chunk(
    bytes: &[u8],
    params: &EncryptChunkParams<'_>,
    rng: &mut impl Rng,
    arena_entries: &mut Vec<ArenaEntry>,
) -> String {
    let alg = params.config.strings.algorithm;
    let nonce: u64 = rng.gen();
    let mut hasher = Sha256::new();
    hasher.update(params.config.general.seed.to_le_bytes());
    hasher.update(nonce.to_le_bytes());
    let key_bytes: [u8; 32] = hasher.finalize().into();
    let raw_key_words = words_from_32_bytes(&key_bytes);

    let encrypted: Vec<u8> = bytes
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            let ks = compute_keystream_byte(
                raw_key_words,
                i,
                alg,
                params.arena_tag,
                0u64,
                params.cipher,
            );
            params.cipher.encrypt_byte(b, ks, i)
        })
        .collect();

    let mode_flag: u8 = match alg {
        StringAlgorithm::Xor => 0,
        StringAlgorithm::ChaCha20 => 1,
    };
    let prefix = "super::".repeat(params.mod_depth);
    let guard_expr = params.guard_expr;

    if params.config.strings.vault_pool {
        let entry_id = arena_entries.len();
        let byte_len = encrypted.len();
        arena_entries.push(ArenaEntry {
            entry_id,
            encrypted_bytes: encrypted,
            raw_key_words,
        });
        let key_placeholders = format!(
            "[__OBF_KEY_W0_{entry_id}u64, __OBF_KEY_W1_{entry_id}u64, __OBF_KEY_W2_{entry_id}u64, __OBF_KEY_W3_{entry_id}u64]"
        );
        if let Some((outer_fn, _)) = params.vault_names.wrapper_layers.last() {
            let total_shift: usize = params
                .vault_names
                .wrapper_layers
                .iter()
                .map(|(_, s)| *s)
                .fold(0usize, usize::wrapping_add);
            let fn_name = if params.raw_bytes {
                format!("{outer_fn}_raw")
            } else {
                outer_fn.clone()
            };
            format!(
                "{prefix}{fn_name}({prefix}__OBF_ARENA_OFFSET_{entry_id}usize.wrapping_add({total_shift}usize), {byte_len}usize, {key_placeholders}, {mode_flag}u8, {guard_expr})"
            )
        } else {
            let fn_name = if params.raw_bytes {
                &params.vault_names.decrypt_bytes_fn
            } else {
                &params.vault_names.decrypt_str_fn
            };
            let arena_name = &params.vault_names.arena_static;
            format!(
                "{prefix}{fn_name}(&{prefix}{arena_name}[{prefix}__OBF_ARENA_OFFSET_{entry_id}usize..({prefix}__OBF_ARENA_OFFSET_{entry_id}usize + {byte_len}usize)], {prefix}__OBF_ARENA_OFFSET_{entry_id}usize, {key_placeholders}, {mode_flag}u8, {guard_expr})"
            )
        }
    } else {
        let masks = compute_key_masks(
            0usize,
            encrypted.len(),
            params.arena_tag,
            params.seed_salt,
            params.cipher,
        );
        let masked = [
            raw_key_words[0] ^ masks[0],
            raw_key_words[1] ^ masks[1],
            raw_key_words[2] ^ masks[2],
            raw_key_words[3] ^ masks[3],
        ];
        let w0 = crate::vault::obfuscate_u64_const(masked[0], rng);
        let w1 = crate::vault::obfuscate_u64_const(masked[1], rng);
        let w2 = crate::vault::obfuscate_u64_const(masked[2], rng);
        let w3 = crate::vault::obfuscate_u64_const(masked[3], rng);
        let key_expr = format!("[{w0}, {w1}, {w2}, {w3}]");
        let data_elems = encrypted
            .iter()
            .map(|b| format!("{b}u8"))
            .collect::<Vec<_>>()
            .join(", ");
        let fn_name = if params.raw_bytes {
            &params.vault_names.decrypt_bytes_fn
        } else {
            &params.vault_names.decrypt_str_fn
        };
        format!(
            "{prefix}{fn_name}(&[{data_elems}], 0usize, {key_expr}, {mode_flag}u8, {guard_expr})"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chacha20_rfc8439_section_2_3_2_test_vector() {
        // RFC 8439 Section 2.3.2 test vector:
        // Key = 00:01:02:...:1f, Counter = 1, Nonce = 00:00:00:09:00:00:00:4a:00:00:00:00
        let mut key_bytes = [0u8; 32];
        for (i, b) in key_bytes.iter_mut().enumerate() {
            *b = i as u8;
        }
        let key_words = words_from_32_bytes(&key_bytes);
        let profile = VaultCipherProfile {
            mask_consts: [(0x4a00_0000u64 << 32) | 0x0900_0000u64, 0, 0, 0, 0, 0],
            key_rots: [0, 0, 0],
            arx_rots: [0, 0, 0, 0],
            mix_rots: [0, 0],
            post_op: 0,
            post_mul: 1,
            post_xor: 0,
            post_bit_rot: 0,
        };
        let words = chacha20_keystream_block(key_words, 1, 0, 0, &profile);
        let mut block = [0u8; 64];
        for (i, w) in words.iter().enumerate() {
            block[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        let expected: [u8; 64] = [
            0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20,
            0x71, 0xc4, 0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03, 0x04, 0x22, 0xaa, 0x9a,
            0xc3, 0xd4, 0x6c, 0x4e, 0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09, 0x14, 0xc2,
            0xd7, 0x05, 0xd9, 0x8b, 0x02, 0xa2, 0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9,
            0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e,
        ];
        assert_eq!(
            block, expected,
            "ChaCha20 block must match RFC 8439 Section 2.3.2"
        );
    }
}
