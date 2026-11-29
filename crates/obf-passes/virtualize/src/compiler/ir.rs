use crate::compiler::types::VmType;
use proc_macro2::TokenStream;

pub type Reg = u32;
pub type Label = u32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostCallKind {
    FnCall,
    SelfFieldRead,
    SelfFieldWrite,
}

#[derive(Debug, Clone)]
pub struct HostCallSpec {
    pub id: u16,
    pub kind: HostCallKind,
    pub callee: TokenStream,
    pub arg_types: Vec<VmType>,
    pub ret_type: VmType,
    pub discard_ret: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrBinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
    RotL,
    RotR,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrUnOp {
    Neg,
    Not,
    CountOnes,
    LeadingZeros,
    TrailingZeros,
    SwapBytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrCmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone)]
pub enum IrInstr {
    Const {
        dst: Reg,
        val: u64,
    },
    LoadLocal {
        dst: Reg,
        slot: u8,
    },
    StoreLocal {
        slot: u8,
        src: Reg,
    },
    Move {
        dst: Reg,
        src: Reg,
    },
    BinOp {
        op: IrBinOp,
        ty: VmType,
        dst: Reg,
        lhs: Reg,
        rhs: Reg,
    },
    UnOp {
        op: IrUnOp,
        ty: VmType,
        dst: Reg,
        src: Reg,
    },
    Cast {
        dst: Reg,
        src: Reg,
        to: VmType,
    },
    Cmp {
        op: IrCmpOp,
        signed: bool,
        dst: Reg,
        lhs: Reg,
        rhs: Reg,
    },
    Jump {
        target: Label,
    },
    BranchIfZero {
        cond: Reg,
        target: Label,
    },
    BranchIfNonZero {
        cond: Reg,
        target: Label,
    },
    LabelDef(Label),
    SliceLen {
        dst: Reg,
        slice_idx: u8,
    },
    SliceLoadU8 {
        dst: Reg,
        slice_idx: u8,
        idx: Reg,
    },
    MutSliceLen {
        dst: Reg,
        slice_idx: u8,
    },
    MutSliceLoadU8 {
        dst: Reg,
        slice_idx: u8,
        idx: Reg,
    },
    MutSliceStoreU8 {
        slice_idx: u8,
        idx: Reg,
        val: Reg,
    },
    HostCall {
        dst: Option<Reg>,
        call_id: u16,
        args: Vec<Reg>,
    },
    Return(Option<Reg>),
    ReturnPair {
        tag: Reg,
        payload: Reg,
    },
}

#[derive(Debug, Clone)]
pub struct ParamBinding {
    pub name: String,
    pub ty: VmType,
}

#[derive(Debug, Clone)]
pub struct IrFunction {
    pub name: String,
    pub params: Vec<ParamBinding>,
    pub ret_type: VmType,
    pub named_locals_count: usize,
    pub host_calls: Vec<HostCallSpec>,
    pub reg_count: usize,
    pub body: Vec<IrInstr>,
}
