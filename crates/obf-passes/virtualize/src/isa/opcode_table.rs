use crate::isa::opcode::Opcode;
use rand::seq::SliceRandom;
use rand::Rng;

/// Deterministic per-build randomized opcode permutation table (metamorphic VM encoding).
#[derive(Debug, Clone)]
pub struct OpcodeTable {
    encode_map: [u8; Opcode::COUNT],
    decode_map: [Option<Opcode>; 256],
}

impl OpcodeTable {
    pub fn generate(rng: &mut impl Rng) -> Self {
        let mut pool: Vec<u8> = (0u8..=255u8).collect();
        pool.shuffle(rng);

        let mut encode_map = [0u8; Opcode::COUNT];
        let mut decode_map = [None; 256];
        for (idx, &op) in Opcode::ALL.iter().enumerate() {
            let byte_code = pool[idx];
            encode_map[op as usize] = byte_code;
            decode_map[byte_code as usize] = Some(op);
        }

        Self {
            encode_map,
            decode_map,
        }
    }

    #[inline]
    pub fn encode(&self, op: Opcode) -> u8 {
        self.encode_map[op as usize]
    }

    #[inline]
    pub fn decode(&self, byte: u8) -> Option<Opcode> {
        self.decode_map[byte as usize]
    }
}
