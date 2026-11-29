use crate::isa::opcode::Opcode;
use crate::isa::opcode_table::OpcodeTable;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Instruction {
    PushImm8(i8),
    PushImm32(i32),
    PushImm64(u64),
    PushLocal(u8),
    StoreLocal(u8),
    Pop,
    Dup,
    Swap,

    Add,
    Sub,
    Mul,
    Neg,
    SDiv(u8),
    UDiv,
    SMod(u8),
    UMod,
    BitAnd,
    BitOr,
    BitXor,
    BitNot,
    Shl(u8),
    SShr(u8),
    UShr(u8),
    RotL(u8),
    RotR(u8),
    BitUnary(u8),

    Cast(u8),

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

    Jmp(u32),
    Jz(u32),
    Jnz(u32),

    SliceLen(u8),
    SliceLoadU8(u8),
    MutSliceLen(u8),
    MutSliceLoadU8(u8),
    MutSliceStoreU8(u8),
    HostCall(u16, u8),
    Ret,
    RetPair,
    Nop,
}

impl Instruction {
    pub fn opcode(&self) -> Opcode {
        match self {
            Instruction::PushImm8(_) => Opcode::PushImm8,
            Instruction::PushImm32(_) => Opcode::PushImm32,
            Instruction::PushImm64(_) => Opcode::PushImm64,
            Instruction::PushLocal(_) => Opcode::PushLocal,
            Instruction::StoreLocal(_) => Opcode::StoreLocal,
            Instruction::Pop => Opcode::Pop,
            Instruction::Dup => Opcode::Dup,
            Instruction::Swap => Opcode::Swap,
            Instruction::Add => Opcode::Add,
            Instruction::Sub => Opcode::Sub,
            Instruction::Mul => Opcode::Mul,
            Instruction::Neg => Opcode::Neg,
            Instruction::SDiv(_) => Opcode::SDiv,
            Instruction::UDiv => Opcode::UDiv,
            Instruction::SMod(_) => Opcode::SMod,
            Instruction::UMod => Opcode::UMod,
            Instruction::BitAnd => Opcode::BitAnd,
            Instruction::BitOr => Opcode::BitOr,
            Instruction::BitXor => Opcode::BitXor,
            Instruction::BitNot => Opcode::BitNot,
            Instruction::Shl(_) => Opcode::Shl,
            Instruction::SShr(_) => Opcode::SShr,
            Instruction::UShr(_) => Opcode::UShr,
            Instruction::RotL(_) => Opcode::RotL,
            Instruction::RotR(_) => Opcode::RotR,
            Instruction::BitUnary(_) => Opcode::BitUnary,
            Instruction::Cast(_) => Opcode::Cast,
            Instruction::CmpEq => Opcode::CmpEq,
            Instruction::CmpNe => Opcode::CmpNe,
            Instruction::SCmpLt => Opcode::SCmpLt,
            Instruction::UCmpLt => Opcode::UCmpLt,
            Instruction::SCmpLe => Opcode::SCmpLe,
            Instruction::UCmpLe => Opcode::UCmpLe,
            Instruction::SCmpGt => Opcode::SCmpGt,
            Instruction::UCmpGt => Opcode::UCmpGt,
            Instruction::SCmpGe => Opcode::SCmpGe,
            Instruction::UCmpGe => Opcode::UCmpGe,
            Instruction::Jmp(_) => Opcode::Jmp,
            Instruction::Jz(_) => Opcode::Jz,
            Instruction::Jnz(_) => Opcode::Jnz,
            Instruction::SliceLen(_) => Opcode::SliceLen,
            Instruction::SliceLoadU8(_) => Opcode::SliceLoadU8,
            Instruction::MutSliceLen(_) => Opcode::MutSliceLen,
            Instruction::MutSliceLoadU8(_) => Opcode::MutSliceLoadU8,
            Instruction::MutSliceStoreU8(_) => Opcode::MutSliceStoreU8,
            Instruction::HostCall(_, _) => Opcode::HostCall,
            Instruction::Ret => Opcode::Ret,
            Instruction::RetPair => Opcode::RetPair,
            Instruction::Nop => Opcode::Nop,
        }
    }

    pub fn encoded_len(&self) -> usize {
        1 + match self {
            Instruction::PushImm8(_)
            | Instruction::PushLocal(_)
            | Instruction::StoreLocal(_)
            | Instruction::SDiv(_)
            | Instruction::SMod(_)
            | Instruction::Shl(_)
            | Instruction::SShr(_)
            | Instruction::UShr(_)
            | Instruction::RotL(_)
            | Instruction::RotR(_)
            | Instruction::BitUnary(_)
            | Instruction::Cast(_)
            | Instruction::SliceLen(_)
            | Instruction::SliceLoadU8(_)
            | Instruction::MutSliceLen(_)
            | Instruction::MutSliceLoadU8(_)
            | Instruction::MutSliceStoreU8(_) => 1,
            Instruction::HostCall(_, _) => 3,
            Instruction::PushImm32(_)
            | Instruction::Jmp(_)
            | Instruction::Jz(_)
            | Instruction::Jnz(_) => 4,
            Instruction::PushImm64(_) => 8,
            _ => 0,
        }
    }

    pub fn encode(&self, table: &OpcodeTable, out: &mut Vec<u8>) {
        out.push(table.encode(self.opcode()));
        match *self {
            Instruction::PushImm8(v) => out.push(v as u8),
            Instruction::PushImm32(v) => out.extend_from_slice(&v.to_le_bytes()),
            Instruction::PushImm64(v) => out.extend_from_slice(&v.to_le_bytes()),
            Instruction::PushLocal(slot)
            | Instruction::StoreLocal(slot)
            | Instruction::SDiv(slot)
            | Instruction::SMod(slot)
            | Instruction::Shl(slot)
            | Instruction::SShr(slot)
            | Instruction::UShr(slot)
            | Instruction::RotL(slot)
            | Instruction::RotR(slot)
            | Instruction::BitUnary(slot)
            | Instruction::Cast(slot)
            | Instruction::SliceLen(slot)
            | Instruction::SliceLoadU8(slot)
            | Instruction::MutSliceLen(slot)
            | Instruction::MutSliceLoadU8(slot)
            | Instruction::MutSliceStoreU8(slot) => out.push(slot),
            Instruction::Jmp(addr) | Instruction::Jz(addr) | Instruction::Jnz(addr) => {
                out.extend_from_slice(&addr.to_le_bytes());
            }
            Instruction::HostCall(call_id, argc) => {
                out.extend_from_slice(&call_id.to_le_bytes());
                out.push(argc);
            }
            _ => {}
        }
    }
}
