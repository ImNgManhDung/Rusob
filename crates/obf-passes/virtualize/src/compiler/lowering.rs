use crate::compiler::ir::{IrBinOp, IrCmpOp, IrFunction, IrInstr, IrUnOp, Label, Reg};
use crate::compiler::type_infer::UnsupportedReason;
use crate::compiler::types::VmType;
use crate::isa::encoding::Instruction;
use crate::isa::opcode::BitUnaryKind;
use crate::isa::opcode_table::OpcodeTable;
use std::collections::HashMap;

/// Maps virtual IR registers into reusable local slots (liveness-aware across back-edges)
/// and emits two-pass label-resolved VM instructions.
pub fn lower_ir_to_instructions(
    func: &IrFunction,
    max_locals: usize,
) -> Result<(Vec<Instruction>, usize), UnsupportedReason> {
    let reg_slots = allocate_reg_slots(func, max_locals)?;
    let total_locals = reg_slots.total_locals;

    // Pass 1: emit instructions with placeholder label indices and track label -> instr index
    #[derive(Clone, Copy)]
    enum JumpKind {
        Jmp,
        Jz,
        Jnz,
    }

    let mut emitted: Vec<(Instruction, Option<(JumpKind, Label)>)> = Vec::new();
    let mut label_instr_pos: HashMap<Label, usize> = HashMap::new();

    for instr in &func.body {
        match instr {
            IrInstr::LabelDef(lbl) => {
                label_instr_pos.insert(*lbl, emitted.len());
            }
            IrInstr::Const { dst, val } => {
                emitted.push((emit_const_instr(*val), None));
                emitted.push((Instruction::StoreLocal(reg_slots.slot_of(*dst)), None));
            }
            IrInstr::LoadLocal { dst, slot } => {
                emitted.push((Instruction::PushLocal(*slot), None));
                emitted.push((Instruction::StoreLocal(reg_slots.slot_of(*dst)), None));
            }
            IrInstr::StoreLocal { slot, src } => {
                emitted.push((Instruction::PushLocal(reg_slots.slot_of(*src)), None));
                emitted.push((Instruction::StoreLocal(*slot), None));
            }
            IrInstr::Move { dst, src } => {
                let d_slot = reg_slots.slot_of(*dst);
                let s_slot = reg_slots.slot_of(*src);
                if d_slot != s_slot {
                    emitted.push((Instruction::PushLocal(s_slot), None));
                    emitted.push((Instruction::StoreLocal(d_slot), None));
                }
            }
            IrInstr::BinOp {
                op,
                ty,
                dst,
                lhs,
                rhs,
            } => {
                emitted.push((Instruction::PushLocal(reg_slots.slot_of(*lhs)), None));
                emitted.push((Instruction::PushLocal(reg_slots.slot_of(*rhs)), None));
                let bin_instr = match op {
                    IrBinOp::Add => Instruction::Add,
                    IrBinOp::Sub => Instruction::Sub,
                    IrBinOp::Mul => Instruction::Mul,
                    IrBinOp::Div => {
                        if ty.is_signed() {
                            Instruction::SDiv(ty.bit_width())
                        } else {
                            Instruction::UDiv
                        }
                    }
                    IrBinOp::Mod => {
                        if ty.is_signed() {
                            Instruction::SMod(ty.bit_width())
                        } else {
                            Instruction::UMod
                        }
                    }
                    IrBinOp::BitAnd => Instruction::BitAnd,
                    IrBinOp::BitOr => Instruction::BitOr,
                    IrBinOp::BitXor => Instruction::BitXor,
                    IrBinOp::Shl => Instruction::Shl(ty.bit_width()),
                    IrBinOp::Shr => {
                        if ty.is_signed() {
                            Instruction::SShr(ty.bit_width())
                        } else {
                            Instruction::UShr(ty.bit_width())
                        }
                    }
                    IrBinOp::RotL => Instruction::RotL(ty.bit_width()),
                    IrBinOp::RotR => Instruction::RotR(ty.bit_width()),
                };
                emitted.push((bin_instr, None));
                if let Some(cm) = ty.cast_mode() {
                    if !matches!(ty, VmType::U64 | VmType::I64) {
                        emitted.push((Instruction::Cast(cm as u8), None));
                    }
                }
                emitted.push((Instruction::StoreLocal(reg_slots.slot_of(*dst)), None));
            }
            IrInstr::UnOp { op, ty, dst, src } => {
                emitted.push((Instruction::PushLocal(reg_slots.slot_of(*src)), None));
                match op {
                    IrUnOp::Neg => {
                        emitted.push((Instruction::Neg, None));
                        if let Some(cm) = ty.cast_mode() {
                            if !matches!(ty, VmType::U64 | VmType::I64) {
                                emitted.push((Instruction::Cast(cm as u8), None));
                            }
                        }
                    }
                    IrUnOp::Not => {
                        if *ty == VmType::Bool {
                            emitted.push((Instruction::PushImm8(1), None));
                            emitted.push((Instruction::BitXor, None));
                        } else {
                            emitted.push((Instruction::BitNot, None));
                            if let Some(cm) = ty.cast_mode() {
                                if !matches!(ty, VmType::U64 | VmType::I64) {
                                    emitted.push((Instruction::Cast(cm as u8), None));
                                }
                            }
                        }
                    }
                    IrUnOp::CountOnes => {
                        let packed =
                            ty.pack_bit_unary(BitUnaryKind::CountOnes).ok_or_else(|| {
                                UnsupportedReason("count_ones on non-int".to_string())
                            })?;
                        emitted.push((Instruction::BitUnary(packed), None));
                    }
                    IrUnOp::LeadingZeros => {
                        let packed =
                            ty.pack_bit_unary(BitUnaryKind::LeadingZeros)
                                .ok_or_else(|| {
                                    UnsupportedReason("leading_zeros on non-int".to_string())
                                })?;
                        emitted.push((Instruction::BitUnary(packed), None));
                    }
                    IrUnOp::TrailingZeros => {
                        let packed =
                            ty.pack_bit_unary(BitUnaryKind::TrailingZeros)
                                .ok_or_else(|| {
                                    UnsupportedReason("trailing_zeros on non-int".to_string())
                                })?;
                        emitted.push((Instruction::BitUnary(packed), None));
                    }
                    IrUnOp::SwapBytes => {
                        let packed =
                            ty.pack_bit_unary(BitUnaryKind::SwapBytes).ok_or_else(|| {
                                UnsupportedReason("swap_bytes on non-int".to_string())
                            })?;
                        emitted.push((Instruction::BitUnary(packed), None));
                        if let Some(cm) = ty.cast_mode() {
                            if !matches!(ty, VmType::U64 | VmType::I64) {
                                emitted.push((Instruction::Cast(cm as u8), None));
                            }
                        }
                    }
                }
                emitted.push((Instruction::StoreLocal(reg_slots.slot_of(*dst)), None));
            }
            IrInstr::Cast { dst, src, to } => {
                emitted.push((Instruction::PushLocal(reg_slots.slot_of(*src)), None));
                if let Some(cm) = to.cast_mode() {
                    emitted.push((Instruction::Cast(cm as u8), None));
                }
                emitted.push((Instruction::StoreLocal(reg_slots.slot_of(*dst)), None));
            }
            IrInstr::Cmp {
                op,
                signed,
                dst,
                lhs,
                rhs,
            } => {
                emitted.push((Instruction::PushLocal(reg_slots.slot_of(*lhs)), None));
                emitted.push((Instruction::PushLocal(reg_slots.slot_of(*rhs)), None));
                let cmp_instr = match (op, *signed) {
                    (IrCmpOp::Eq, _) => Instruction::CmpEq,
                    (IrCmpOp::Ne, _) => Instruction::CmpNe,
                    (IrCmpOp::Lt, true) => Instruction::SCmpLt,
                    (IrCmpOp::Lt, false) => Instruction::UCmpLt,
                    (IrCmpOp::Le, true) => Instruction::SCmpLe,
                    (IrCmpOp::Le, false) => Instruction::UCmpLe,
                    (IrCmpOp::Gt, true) => Instruction::SCmpGt,
                    (IrCmpOp::Gt, false) => Instruction::UCmpGt,
                    (IrCmpOp::Ge, true) => Instruction::SCmpGe,
                    (IrCmpOp::Ge, false) => Instruction::UCmpGe,
                };
                emitted.push((cmp_instr, None));
                emitted.push((Instruction::StoreLocal(reg_slots.slot_of(*dst)), None));
            }
            IrInstr::Jump { target } => {
                emitted.push((Instruction::Jmp(0), Some((JumpKind::Jmp, *target))));
            }
            IrInstr::BranchIfZero { cond, target } => {
                emitted.push((Instruction::PushLocal(reg_slots.slot_of(*cond)), None));
                emitted.push((Instruction::Jz(0), Some((JumpKind::Jz, *target))));
            }
            IrInstr::BranchIfNonZero { cond, target } => {
                emitted.push((Instruction::PushLocal(reg_slots.slot_of(*cond)), None));
                emitted.push((Instruction::Jnz(0), Some((JumpKind::Jnz, *target))));
            }
            IrInstr::SliceLen { dst, slice_idx } => {
                emitted.push((Instruction::SliceLen(*slice_idx), None));
                emitted.push((Instruction::StoreLocal(reg_slots.slot_of(*dst)), None));
            }
            IrInstr::SliceLoadU8 {
                dst,
                slice_idx,
                idx,
            } => {
                emitted.push((Instruction::PushLocal(reg_slots.slot_of(*idx)), None));
                emitted.push((Instruction::SliceLoadU8(*slice_idx), None));
                emitted.push((Instruction::StoreLocal(reg_slots.slot_of(*dst)), None));
            }
            IrInstr::MutSliceLen { dst, slice_idx } => {
                emitted.push((Instruction::MutSliceLen(*slice_idx), None));
                emitted.push((Instruction::StoreLocal(reg_slots.slot_of(*dst)), None));
            }
            IrInstr::MutSliceLoadU8 {
                dst,
                slice_idx,
                idx,
            } => {
                emitted.push((Instruction::PushLocal(reg_slots.slot_of(*idx)), None));
                emitted.push((Instruction::MutSliceLoadU8(*slice_idx), None));
                emitted.push((Instruction::StoreLocal(reg_slots.slot_of(*dst)), None));
            }
            IrInstr::MutSliceStoreU8 {
                slice_idx,
                idx,
                val,
            } => {
                emitted.push((Instruction::PushLocal(reg_slots.slot_of(*idx)), None));
                emitted.push((Instruction::PushLocal(reg_slots.slot_of(*val)), None));
                emitted.push((Instruction::MutSliceStoreU8(*slice_idx), None));
            }
            IrInstr::HostCall { dst, call_id, args } => {
                for arg_r in args {
                    emitted.push((Instruction::PushLocal(reg_slots.slot_of(*arg_r)), None));
                }
                emitted.push((Instruction::HostCall(*call_id, args.len() as u8), None));
                if let Some(d) = dst {
                    emitted.push((Instruction::StoreLocal(reg_slots.slot_of(*d)), None));
                } else {
                    emitted.push((Instruction::Pop, None));
                }
            }
            IrInstr::Return(opt_r) => {
                if let Some(r) = opt_r {
                    emitted.push((Instruction::PushLocal(reg_slots.slot_of(*r)), None));
                } else {
                    emitted.push((Instruction::PushImm8(0), None));
                }
                emitted.push((Instruction::Ret, None));
            }
            IrInstr::ReturnPair { tag, payload } => {
                emitted.push((Instruction::PushLocal(reg_slots.slot_of(*tag)), None));
                emitted.push((Instruction::PushLocal(reg_slots.slot_of(*payload)), None));
                emitted.push((Instruction::RetPair, None));
            }
        }
    }

    // Pass 2: compute exact byte offsets for each instruction index and patch jump targets
    let mut byte_offsets = Vec::with_capacity(emitted.len() + 1);
    let mut cur_off = 0usize;
    for (instr, _) in &emitted {
        byte_offsets.push(cur_off);
        cur_off += instr.encoded_len();
    }
    byte_offsets.push(cur_off);

    let mut final_instrs = Vec::with_capacity(emitted.len());
    for (instr, jump_patch) in emitted {
        if let Some((kind, target_lbl)) = jump_patch {
            let target_instr_idx = label_instr_pos
                .get(&target_lbl)
                .copied()
                .ok_or_else(|| UnsupportedReason("unresolved IR label".to_string()))?;
            let target_byte_off = u32::try_from(byte_offsets[target_instr_idx])
                .map_err(|_| UnsupportedReason("bytecode too large".to_string()))?;
            let patched = match kind {
                JumpKind::Jmp => Instruction::Jmp(target_byte_off),
                JumpKind::Jz => Instruction::Jz(target_byte_off),
                JumpKind::Jnz => Instruction::Jnz(target_byte_off),
            };
            final_instrs.push(patched);
        } else {
            final_instrs.push(instr);
        }
    }

    Ok((final_instrs, total_locals))
}

pub fn encode_instructions(instrs: &[Instruction], table: &OpcodeTable) -> Vec<u8> {
    let mut out = Vec::new();
    for instr in instrs {
        instr.encode(table, &mut out);
    }
    out
}

fn emit_const_instr(val: u64) -> Instruction {
    let signed = val as i64;
    if let Ok(v8) = i8::try_from(signed) {
        Instruction::PushImm8(v8)
    } else if let Ok(v32) = i32::try_from(signed) {
        Instruction::PushImm32(v32)
    } else {
        Instruction::PushImm64(val)
    }
}

struct RegSlotMap {
    map: Vec<u8>,
    total_locals: usize,
}

impl RegSlotMap {
    fn slot_of(&self, r: Reg) -> u8 {
        self.map[r as usize]
    }
}

fn allocate_reg_slots(
    func: &IrFunction,
    max_locals: usize,
) -> Result<RegSlotMap, UnsupportedReason> {
    let reg_count = func.reg_count;
    if reg_count == 0 {
        return Ok(RegSlotMap {
            map: Vec::new(),
            total_locals: func.named_locals_count,
        });
    }

    let mut def_pos = vec![usize::MAX; reg_count];
    let mut last_use = vec![0usize; reg_count];
    let mut label_pos = HashMap::new();

    for (idx, instr) in func.body.iter().enumerate() {
        if let IrInstr::LabelDef(l) = instr {
            label_pos.insert(*l, idx);
        }
        let mut defs = Vec::new();
        let mut uses = Vec::new();
        visit_instr_regs(instr, |d| defs.push(d as usize), |u| uses.push(u as usize));
        for d in defs {
            if def_pos[d] == usize::MAX {
                def_pos[d] = idx;
            }
            last_use[d] = last_use[d].max(idx);
        }
        for u in uses {
            last_use[u] = last_use[u].max(idx);
        }
    }

    // Extend register lifetimes across backward branches (loops) so loop-invariant values aren't clobbered.
    let mut back_edges = Vec::new();
    for (idx, instr) in func.body.iter().enumerate() {
        let target = match instr {
            IrInstr::Jump { target }
            | IrInstr::BranchIfZero { target, .. }
            | IrInstr::BranchIfNonZero { target, .. } => Some(*target),
            _ => None,
        };
        if let Some(lbl) = target {
            if let Some(&t_idx) = label_pos.get(&lbl) {
                if t_idx <= idx {
                    back_edges.push((t_idx, idx));
                }
            }
        }
    }

    for &(loop_start, loop_end) in &back_edges {
        for r in 0..reg_count {
            if def_pos[r] != usize::MAX && def_pos[r] < loop_start && last_use[r] >= loop_start {
                last_use[r] = last_use[r].max(loop_end);
            }
        }
    }

    // Also keep forward branch targets safe when a register is defined before a branch and used after it.
    let mut intervals: Vec<(usize, usize, usize)> = (0..reg_count)
        .filter(|&r| def_pos[r] != usize::MAX)
        .map(|r| (def_pos[r], last_use[r], r))
        .collect();
    intervals.sort_by_key(|&(start, _, r)| (start, r));

    let base = func.named_locals_count;
    let mut slot_free_after: Vec<usize> = Vec::new();
    let mut map = vec![0u8; reg_count];

    for (start, end, r) in intervals {
        let mut chosen = None;
        for (idx, free_at) in slot_free_after.iter_mut().enumerate() {
            if *free_at < start {
                *free_at = end;
                chosen = Some(base + idx);
                break;
            }
        }
        let slot_idx = match chosen {
            Some(s) => s,
            None => {
                let s = base + slot_free_after.len();
                if s >= max_locals || s >= 255 {
                    return Err(UnsupportedReason(format!(
                        "VM register allocation exceeded max_locals ({max_locals})"
                    )));
                }
                slot_free_after.push(end);
                s
            }
        };
        map[r] = slot_idx as u8;
    }

    Ok(RegSlotMap {
        map,
        total_locals: base + slot_free_after.len(),
    })
}

fn visit_instr_regs(instr: &IrInstr, mut on_def: impl FnMut(Reg), mut on_use: impl FnMut(Reg)) {
    match instr {
        IrInstr::Const { dst, .. }
        | IrInstr::LoadLocal { dst, .. }
        | IrInstr::SliceLen { dst, .. }
        | IrInstr::MutSliceLen { dst, .. } => on_def(*dst),
        IrInstr::StoreLocal { src, .. }
        | IrInstr::BranchIfZero { cond: src, .. }
        | IrInstr::BranchIfNonZero { cond: src, .. } => on_use(*src),
        IrInstr::Move { dst, src }
        | IrInstr::UnOp { dst, src, .. }
        | IrInstr::Cast { dst, src, .. } => {
            on_use(*src);
            on_def(*dst);
        }
        IrInstr::BinOp { dst, lhs, rhs, .. } | IrInstr::Cmp { dst, lhs, rhs, .. } => {
            on_use(*lhs);
            on_use(*rhs);
            on_def(*dst);
        }
        IrInstr::SliceLoadU8 { dst, idx, .. } | IrInstr::MutSliceLoadU8 { dst, idx, .. } => {
            on_use(*idx);
            on_def(*dst);
        }
        IrInstr::MutSliceStoreU8 { idx, val, .. } => {
            on_use(*idx);
            on_use(*val);
        }
        IrInstr::HostCall { dst, args, .. } => {
            for &a in args {
                on_use(a);
            }
            if let Some(d) = dst {
                on_def(*d);
            }
        }
        IrInstr::Return(Some(r)) => on_use(*r),
        IrInstr::ReturnPair { tag, payload } => {
            on_use(*tag);
            on_use(*payload);
        }
        IrInstr::Return(None) | IrInstr::Jump { .. } | IrInstr::LabelDef(_) => {}
    }
}
