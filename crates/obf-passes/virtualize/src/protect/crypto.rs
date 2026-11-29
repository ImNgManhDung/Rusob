use rand::Rng;
use sha2::{Digest, Sha256};

use crate::compiler::CompiledUnit;
use crate::isa::encoding::Instruction;
use crate::protect::integrity::compute_unit_integrity_mac;

/// Per-build randomized parameters for the non-cryptographic VM bytecode obfuscation mixer
/// and immediate masks (see `Docs/adr/0001-vm-cipher-and-integrity.md`).
#[derive(Debug, Clone)]
pub struct VmCipherProfile {
    pub mask_consts: [u64; 4],
    pub arx_rots: [u32; 4],
    pub domain_stream: u64,
    pub domain_imm: u64,
    pub sip_key: [u64; 2],
    pub sip_mask: [u64; 2],
}

impl VmCipherProfile {
    pub fn generate<R: Rng>(rng: &mut R) -> Self {
        let mask_consts = [
            rng.gen::<u64>() | 1u64,
            rng.gen::<u64>() | 1u64,
            rng.gen::<u64>() | 1u64,
            rng.gen::<u64>() | 1u64,
        ];
        let arx_rots = [
            rng.gen_range(5..=27),
            rng.gen_range(7..=29),
            rng.gen_range(9..=31),
            rng.gen_range(11..=37),
        ];
        let domain_stream = rng.gen::<u64>() | 0x1010_0001u64;
        let domain_imm = (rng.gen::<u64>() | 0x2020_0003u64) ^ domain_stream;
        let sip_key = [rng.gen::<u64>(), rng.gen::<u64>()];
        let sip_mask = [rng.gen::<u64>(), rng.gen::<u64>()];
        Self {
            mask_consts,
            arx_rots,
            domain_stream,
            domain_imm,
            sip_key,
            sip_mask,
        }
    }
}

/// Encrypted and integrity-tagged VM unit ready to embed in generated Rust source.
#[derive(Debug, Clone)]
pub struct ProtectedBlob {
    pub unit_id: u32,
    pub encrypted: bool,
    pub encrypt_immediates: bool,
    pub plain_len: usize,
    pub encrypted_bytes: Vec<u8>,
    pub nonce: [u8; 16],
    pub masked_key_words: [u64; 4],
    pub base_tag: u8,
    pub expected_mac: u64,
    pub local_slots: usize,
    pub stack_depth: usize,
}

#[inline]
pub fn words_from_32_bytes(b: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
        u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
    ]
}

/// Derives the 256-bit key mask from `(unit_id, base_tag)` and build-specific constants.
/// Never depends on `runtime_tag` so tampered/debugged runs fail cleanly without leaking the mask.
#[inline]
pub fn derive_key_mask_words(unit_id: u32, base_tag: u8, profile: &VmCipherProfile) -> [u64; 4] {
    let base = (unit_id as u64).wrapping_mul(profile.mask_consts[0])
        ^ ((base_tag as u64).wrapping_mul(0x0101_0101_0101_0101u64))
        ^ profile.mask_consts[1];
    let m0 = base.rotate_left(profile.arx_rots[0]) ^ profile.mask_consts[2];
    let m1 = m0
        .wrapping_add(profile.mask_consts[3])
        .rotate_left(profile.arx_rots[1]);
    let m2 = m1
        ^ base
            .wrapping_mul(profile.mask_consts[2])
            .rotate_left(profile.arx_rots[2]);
    let m3 = m2.wrapping_add(m0).rotate_left(profile.arx_rots[3]) ^ profile.mask_consts[0];
    [m0, m1, m2, m3]
}

/// Obfuscation-grade, non-cryptographic 4-round 64-bit ARX stream mixer over the 256-bit unit
/// key, `unit_id`, `ip`, and `runtime_tag`.
///
/// Chosen for compact `#![no_std]` zero-allocation VM interpreters rather than cryptographic
/// secrecy; see `Docs/adr/0001-vm-cipher-and-integrity.md`.
#[inline]
pub fn arx_vm_mix(
    key_words: [u64; 4],
    unit_id: u32,
    ip: usize,
    runtime_tag: u8,
    domain: u64,
    profile: &VmCipherProfile,
) -> u64 {
    let tag_lane = (runtime_tag as u64).wrapping_mul(0x0101_0101_0101_0101u64);
    let mut v0 = key_words[0] ^ (ip as u64).wrapping_mul(profile.mask_consts[0]);
    let mut v1 = key_words[1] ^ ((unit_id as u64).wrapping_mul(profile.mask_consts[1]));
    let mut v2 = key_words[2] ^ tag_lane ^ domain;
    let mut v3 = key_words[3] ^ (ip as u64).rotate_left(19) ^ tag_lane.rotate_left(7);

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

        v0 ^= v2.rotate_left(13).wrapping_add(r as u64);
        v1 = v1.wrapping_add(v3.rotate_left(29));
        r += 1;
    }

    v0.wrapping_add(key_words[0])
        ^ v1.wrapping_add(key_words[1])
        ^ v2.wrapping_add(key_words[2])
        ^ v3.wrapping_add(key_words[3] ^ tag_lane)
}

/// Derives the per-unit 256-bit stream key and optionally encrypts immediate operands and VM bytecode.
pub fn protect_unit<R: Rng>(
    unit: &CompiledUnit,
    encrypt_bytecode: bool,
    encrypt_immediates: bool,
    stack_depth: usize,
    profile: &VmCipherProfile,
    rng: &mut R,
) -> ProtectedBlob {
    let mut nonce = [0u8; 16];
    rng.fill(&mut nonce);

    let base_tag: u8 = rng.gen_range(1..=255);

    let mut hasher = Sha256::new();
    hasher.update(b"rusob-vm-v2");
    hasher.update(unit.id.to_le_bytes());
    hasher.update(nonce);
    let digest = hasher.finalize();

    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    let key_words = words_from_32_bytes(&key);
    let key_mask = derive_key_mask_words(unit.id, base_tag, profile);
    let masked_key_words = [
        key_words[0] ^ key_mask[0],
        key_words[1] ^ key_mask[1],
        key_words[2] ^ key_mask[2],
        key_words[3] ^ key_mask[3],
    ];

    let mut plain = unit.plain_bytecode.clone();
    if encrypt_immediates {
        let mut ip = 0usize;
        for instr in &unit.instrs {
            let op_len = instr.encoded_len();
            let operand_ip = ip + 1usize;
            let imm32_val = match *instr {
                Instruction::PushImm32(v) => Some(v as u32),
                Instruction::Jmp(addr) | Instruction::Jz(addr) | Instruction::Jnz(addr) => {
                    Some(addr)
                }
                _ => None,
            };
            if let Some(raw) = imm32_val {
                let mask =
                    imm_operand_mask64(key_words, unit.id, operand_ip, base_tag, profile) as u32;
                plain[operand_ip..operand_ip + 4].copy_from_slice(&(raw ^ mask).to_le_bytes());
            } else if let Instruction::PushImm64(v) = *instr {
                let mask = imm_operand_mask64(key_words, unit.id, operand_ip, base_tag, profile);
                plain[operand_ip..operand_ip + 8].copy_from_slice(&(v ^ mask).to_le_bytes());
            }
            ip += op_len;
        }
        debug_assert_eq!(ip, plain.len());
    }

    let effective_encrypt = encrypt_bytecode;
    let encrypted_bytes = if effective_encrypt {
        let mut out = Vec::with_capacity(plain.len());
        for (idx, &b) in plain.iter().enumerate() {
            let ks = keystream_byte(key_words, unit.id, idx, base_tag, profile);
            out.push(b ^ ks);
        }
        out
    } else {
        plain
    };

    let expected_mac = compute_unit_integrity_mac(
        profile.sip_key,
        unit.id,
        unit.plain_bytecode.len(),
        base_tag,
        &encrypted_bytes,
    );

    ProtectedBlob {
        unit_id: unit.id,
        encrypted: effective_encrypt,
        encrypt_immediates,
        plain_len: unit.plain_bytecode.len(),
        encrypted_bytes,
        nonce,
        masked_key_words,
        base_tag,
        expected_mac,
        local_slots: unit.local_slots,
        stack_depth,
    }
}

/// Derives a 64-bit operand mask from the full 256-bit unit key, `unit_id`, `ip`, and `runtime_tag`.
#[inline]
pub fn imm_operand_mask64(
    key_words: [u64; 4],
    unit_id: u32,
    ip: usize,
    tag: u8,
    profile: &VmCipherProfile,
) -> u64 {
    arx_vm_mix(key_words, unit_id, ip, tag, profile.domain_imm, profile)
}

#[inline]
pub fn keystream_byte(
    key_words: [u64; 4],
    unit_id: u32,
    idx: usize,
    tag: u8,
    profile: &VmCipherProfile,
) -> u8 {
    let w = arx_vm_mix(
        key_words,
        unit_id,
        idx >> 3,
        tag,
        profile.domain_stream,
        profile,
    );
    ((w >> (((idx & 7) * 8) as u32)) & 0xFF) as u8
}
