/// Stack-based VM instruction set operating on 64-bit word slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Opcode {
    PushImm8 = 0,
    PushImm32,
    PushImm64,
    PushLocal,
    StoreLocal,
    Pop,
    Dup,
    Swap,

    Add,
    Sub,
    Mul,
    Neg,
    SDiv,
    UDiv,
    SMod,
    UMod,
    BitAnd,
    BitOr,
    BitXor,
    BitNot,
    Shl,
    SShr,
    UShr,
    RotL,
    RotR,
    BitUnary,

    Cast,

    CmpEq,
    CmpNe,
    SCmpLt,
    UCmpLt,
    SCmpLe,
    UCmpLe,
    SCmpGt,
    UCmpGt,
    SCmpGe,
    UCmpGe,

    Jmp,
    Jz,
    Jnz,

    SliceLen,
    SliceLoadU8,
    MutSliceLen,
    MutSliceLoadU8,
    MutSliceStoreU8,
    HostCall,
    Ret,
    RetPair,
    Nop,
}

impl Opcode {
    pub const COUNT: usize = 49;

    pub const ALL: [Opcode; Self::COUNT] = [
        Opcode::PushImm8,
        Opcode::PushImm32,
        Opcode::PushImm64,
        Opcode::PushLocal,
        Opcode::StoreLocal,
        Opcode::Pop,
        Opcode::Dup,
        Opcode::Swap,
        Opcode::Add,
        Opcode::Sub,
        Opcode::Mul,
        Opcode::Neg,
        Opcode::SDiv,
        Opcode::UDiv,
        Opcode::SMod,
        Opcode::UMod,
        Opcode::BitAnd,
        Opcode::BitOr,
        Opcode::BitXor,
        Opcode::BitNot,
        Opcode::Shl,
        Opcode::SShr,
        Opcode::UShr,
        Opcode::RotL,
        Opcode::RotR,
        Opcode::BitUnary,
        Opcode::Cast,
        Opcode::CmpEq,
        Opcode::CmpNe,
        Opcode::SCmpLt,
        Opcode::UCmpLt,
        Opcode::SCmpLe,
        Opcode::UCmpLe,
        Opcode::SCmpGt,
        Opcode::UCmpGt,
        Opcode::SCmpGe,
        Opcode::UCmpGe,
        Opcode::Jmp,
        Opcode::Jz,
        Opcode::Jnz,
        Opcode::SliceLen,
        Opcode::SliceLoadU8,
        Opcode::MutSliceLen,
        Opcode::MutSliceLoadU8,
        Opcode::MutSliceStoreU8,
        Opcode::HostCall,
        Opcode::Ret,
        Opcode::RetPair,
        Opcode::Nop,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CastMode {
    Bool = 0,
    U8 = 1,
    I8 = 2,
    U16 = 3,
    I16 = 4,
    U32 = 5,
    I32 = 6,
    U64 = 7,
    I64 = 8,
    Usize = 9,
    Isize = 10,
    Char = 11,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BitUnaryKind {
    CountOnes = 0,
    LeadingZeros = 1,
    TrailingZeros = 2,
    SwapBytes = 3,
}

impl BitUnaryKind {
    /// Packs `(kind, width_code)` into 1 operand byte (`width_code`: 0=8, 1=16, 2=32, 3=64, 4=ptr).
    pub fn pack(self, bits: u8) -> u8 {
        let w = match bits {
            8 => 0u8,
            16 => 1u8,
            32 => 2u8,
            64 => 3u8,
            _ => 4u8,
        };
        ((self as u8) << 4) | w
    }
}
