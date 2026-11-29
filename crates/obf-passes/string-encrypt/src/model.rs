use rand::Rng;

#[derive(Debug, Clone)]
pub(crate) struct ArenaEntry {
    pub entry_id: usize,
    pub encrypted_bytes: Vec<u8>,
    pub raw_key_words: [u64; 4],
}

/// Per-file polymorphic cipher parameters so static decryptors cannot share one fixed pattern.
#[derive(Debug, Clone)]
pub(crate) struct VaultCipherProfile {
    pub mask_consts: [u64; 6],
    pub key_rots: [u32; 3],
    pub arx_rots: [u32; 4],
    pub mix_rots: [u32; 2],
    pub post_op: u8,
    pub post_mul: u8,
    pub post_xor: u8,
    pub post_bit_rot: u32,
}

impl VaultCipherProfile {
    pub(crate) fn generate(rng: &mut impl Rng) -> Self {
        let mut odd_u64 = || -> u64 { rng.gen::<u64>() | 1 };
        Self {
            mask_consts: [
                odd_u64(),
                odd_u64(),
                odd_u64(),
                odd_u64(),
                odd_u64(),
                odd_u64(),
            ],
            key_rots: [
                rng.gen_range(5..=27),
                rng.gen_range(19..=43),
                rng.gen_range(35..=59),
            ],
            arx_rots: [
                rng.gen_range(17..=47),
                rng.gen_range(11..=37),
                rng.gen_range(7..=29),
                rng.gen_range(41..=63),
            ],
            mix_rots: [rng.gen_range(9..=31), rng.gen_range(5..=25)],
            post_op: rng.gen_range(0..=3),
            post_mul: rng.gen::<u8>() | 1,
            post_xor: rng.gen::<u8>(),
            post_bit_rot: rng.gen_range(1..=7),
        }
    }

    #[inline]
    pub(crate) fn encrypt_byte(&self, plain: u8, ks: u8, idx: usize) -> u8 {
        match self.post_op {
            1 => {
                let s = (idx as u8)
                    .wrapping_mul(self.post_mul)
                    .wrapping_add(self.post_xor);
                plain.wrapping_add(s) ^ ks
            }
            2 => plain.rotate_left(self.post_bit_rot) ^ ks,
            3 => {
                let s = (idx as u8).wrapping_mul(self.post_mul) ^ self.post_xor;
                (plain ^ ks).wrapping_add(s)
            }
            _ => plain ^ ks,
        }
    }

    pub(crate) fn decrypt_byte_expr(&self) -> String {
        let pm = self.post_mul;
        let px = self.post_xor;
        let r = self.post_bit_rot;
        match self.post_op {
            1 => format!(
                "(data[idx] ^ ks).wrapping_sub((idx as u8).wrapping_mul({pm}u8).wrapping_add({px}u8))"
            ),
            2 => format!("(data[idx] ^ ks).rotate_right({r}u32)"),
            3 => format!(
                "data[idx].wrapping_sub((idx as u8).wrapping_mul({pm}u8) ^ {px}u8) ^ ks"
            ),
            _ => "data[idx] ^ ks".to_string(),
        }
    }
}

/// Resolved identifiers for generated string-vault items and decryption helpers.
#[derive(Debug, Clone)]
pub(crate) struct VaultNames {
    pub arena_static: String,
    pub decrypt_bytes_fn: String,
    pub decrypt_str_fn: String,
    pub temp_str_struct: String,
    pub concat_temp_fn: String,
    pub offset_const_prefix: String,
    pub wrapper_layers: Vec<(String, usize)>,
}

const STEALTH_UPPER_PREFIXES: &[&str] = &[
    "SEGMENT_POOL",
    "FRAME_TABLE",
    "STATIC_BUF",
    "INDEX_CACHE",
    "SLOT_REGION",
    "PAYLOAD_MAP",
];

const STEALTH_FN_VERBS: &[&str] = &["decode", "resolve", "unpack", "read", "fetch", "lookup"];

const STEALTH_FN_NOUNS: &[&str] = &["frame", "slice", "slot", "segment", "entry", "record"];

const STEALTH_STRUCT_PREFIXES: &[&str] =
    &["ScopedSlice", "FrameBuffer", "SlotGuard", "SegmentView"];

impl VaultNames {
    /// Generates classic (`__obf_*` / `__RUSOB_ARENA`) or stealth seed-derived identifiers.
    pub(crate) fn generate(stealth: bool, wrapper_layers_count: usize, rng: &mut impl Rng) -> Self {
        let layer_count = wrapper_layers_count.min(3);
        if !stealth {
            let wrapper_layers = (0..layer_count)
                .map(|idx| {
                    let shift: usize = rng.gen_range(17..=251);
                    let w_id: u32 = rng.gen();
                    (format!("__obf_vault_proxy_{idx}_{w_id:08x}"), shift)
                })
                .collect();
            return Self {
                arena_static: "__RUSOB_ARENA".to_string(),
                decrypt_bytes_fn: "__obf_decrypt_bytes".to_string(),
                decrypt_str_fn: "__obf_decrypt_str".to_string(),
                temp_str_struct: "__ObfTempStr".to_string(),
                concat_temp_fn: "__obf_concat_temp".to_string(),
                offset_const_prefix: "__OBF_OFF_".to_string(),
                wrapper_layers,
            };
        }

        let tag_a: u16 = rng.gen();
        let tag_b: u16 = rng.gen();
        let tag_c: u16 = rng.gen();
        let tag_d: u16 = rng.gen();
        let tag_e: u16 = rng.gen();
        let tag_f: u16 = rng.gen();

        let upper_a = STEALTH_UPPER_PREFIXES[rng.gen_range(0..STEALTH_UPPER_PREFIXES.len())];
        let upper_b = STEALTH_UPPER_PREFIXES[rng.gen_range(0..STEALTH_UPPER_PREFIXES.len())];
        let v1 = STEALTH_FN_VERBS[rng.gen_range(0..STEALTH_FN_VERBS.len())];
        let n1 = STEALTH_FN_NOUNS[rng.gen_range(0..STEALTH_FN_NOUNS.len())];
        let v2 = STEALTH_FN_VERBS[rng.gen_range(0..STEALTH_FN_VERBS.len())];
        let n2 = STEALTH_FN_NOUNS[rng.gen_range(0..STEALTH_FN_NOUNS.len())];
        let v3 = STEALTH_FN_VERBS[rng.gen_range(0..STEALTH_FN_VERBS.len())];
        let n3 = STEALTH_FN_NOUNS[rng.gen_range(0..STEALTH_FN_NOUNS.len())];
        let st = STEALTH_STRUCT_PREFIXES[rng.gen_range(0..STEALTH_STRUCT_PREFIXES.len())];

        let wrapper_layers = (0..layer_count)
            .map(|idx| {
                let shift: usize = rng.gen_range(17..=251);
                let w_id: u32 = rng.gen();
                let vw = STEALTH_FN_VERBS[rng.gen_range(0..STEALTH_FN_VERBS.len())];
                let nw = STEALTH_FN_NOUNS[rng.gen_range(0..STEALTH_FN_NOUNS.len())];
                (format!("{vw}_{nw}_{idx}_{w_id:08x}"), shift)
            })
            .collect();

        Self {
            arena_static: format!("{upper_a}_{tag_a:04x}"),
            decrypt_bytes_fn: format!("{v1}_{n1}_raw_{tag_b:04x}"),
            decrypt_str_fn: format!("{v2}_{n2}_utf8_{tag_c:04x}"),
            temp_str_struct: format!("{st}{tag_d:04x}"),
            concat_temp_fn: format!("{v3}_{n3}_join_{tag_e:04x}"),
            offset_const_prefix: format!("{upper_b}_{tag_f:04x}_"),
            wrapper_layers,
        }
    }
}
