use crate::compiler::ir::{
    HostCallKind, HostCallSpec, IrBinOp, IrCmpOp, IrFunction, IrInstr, IrUnOp, Label, ParamBinding,
    Reg,
};
use crate::compiler::type_infer::{
    block_definitely_diverges, expr_definitely_diverges, extract_self_field_member,
    is_noop_unit_stmt, is_self_expr, is_shield_injected_stmt, parse_assoc_int_const_type,
    parse_variant_path, unwrap_expr_parens, FileFnSigMap, ResolvedTypes, UnsupportedReason,
    VariantKind,
};
use crate::compiler::types::{
    VmType, OPTION_TAG_NONE, OPTION_TAG_SOME, RESULT_TAG_ERR, RESULT_TAG_OK,
};
use proc_macro2::TokenStream;
use quote::quote;
use std::collections::HashMap;
use syn::{BinOp, Block, Expr, ImplItemFn, ItemFn, Lit, Pat, RangeLimits, Signature, Stmt, UnOp};

/// Single-word register or `(tag, payload)` register pair for `Option`/`Result`.
#[derive(Debug, Clone, Copy)]
enum IrVal {
    Word(Reg),
    Pair { tag: Reg, payload: Reg },
}

/// VM slot binding for a named local variable or parameter.
#[derive(Debug, Clone, Copy)]
enum LocalSlot {
    Word(u8),
    Pair { tag_slot: u8, payload_slot: u8 },
    ReadOnlySlice(u8),
}

struct LoopTarget {
    label: Option<String>,
    break_label: Label,
    continue_label: Label,
    result_val: Option<IrVal>,
    has_value_break: bool,
}

struct AstLowerer<'a> {
    types: &'a ResolvedTypes,
    scopes: Vec<HashMap<String, LocalSlot>>,
    next_local: u8,
    max_locals: u8,
    next_reg: Reg,
    next_label: Label,
    loop_stack: Vec<LoopTarget>,
    host_calls: Vec<HostCallSpec>,
    host_call_dedup: HashMap<(HostCallKind, String, Vec<VmType>, VmType, bool), u16>,
    instrs: Vec<IrInstr>,
    ret_type: VmType,
}

impl<'a> AstLowerer<'a> {
    fn alloc_local(&mut self) -> Result<u8, UnsupportedReason> {
        if self.next_local >= self.max_locals {
            return Err(UnsupportedReason(format!(
                "function requires more than max_locals ({}) VM slots",
                self.max_locals
            )));
        }
        let slot = self.next_local;
        self.next_local += 1;
        Ok(slot)
    }

    fn alloc_local_slot(&mut self, ty: VmType) -> Result<LocalSlot, UnsupportedReason> {
        if ty.is_tagged_enum() {
            let tag_slot = self.alloc_local()?;
            let payload_slot = self.alloc_local()?;
            Ok(LocalSlot::Pair {
                tag_slot,
                payload_slot,
            })
        } else {
            Ok(LocalSlot::Word(self.alloc_local()?))
        }
    }

    fn alloc_reg(&mut self) -> Reg {
        let r = self.next_reg;
        self.next_reg += 1;
        r
    }

    fn alloc_val_regs(&mut self, ty: VmType) -> IrVal {
        if ty.is_tagged_enum() {
            IrVal::Pair {
                tag: self.alloc_reg(),
                payload: self.alloc_reg(),
            }
        } else {
            IrVal::Word(self.alloc_reg())
        }
    }

    fn alloc_label(&mut self) -> Label {
        let l = self.next_label;
        self.next_label += 1;
        l
    }

    fn lookup_local(&self, name: &str) -> Option<LocalSlot> {
        for s in self.scopes.iter().rev() {
            if let Some(&slot) = s.get(name) {
                return Some(slot);
            }
        }
        None
    }

    fn bind_local(&mut self, name: String, slot: LocalSlot) {
        if let Some(cur) = self.scopes.last_mut() {
            cur.insert(name, slot);
        }
    }

    fn emit(&mut self, instr: IrInstr) {
        self.instrs.push(instr);
    }

    fn emit_const(&mut self, val: u64) -> Reg {
        let dst = self.alloc_reg();
        self.emit(IrInstr::Const { dst, val });
        dst
    }

    fn emit_dummy_val(&mut self, ty: VmType) -> IrVal {
        if ty.is_tagged_enum() {
            IrVal::Pair {
                tag: self.emit_const(0),
                payload: self.emit_const(0),
            }
        } else {
            IrVal::Word(self.emit_const(0))
        }
    }

    fn as_word(val: IrVal) -> Result<Reg, UnsupportedReason> {
        match val {
            IrVal::Word(r) => Ok(r),
            IrVal::Pair { .. } => Err(UnsupportedReason(
                "expected scalar value, got Option/Result pair".to_string(),
            )),
        }
    }

    fn as_pair(val: IrVal) -> Result<(Reg, Reg), UnsupportedReason> {
        match val {
            IrVal::Pair { tag, payload } => Ok((tag, payload)),
            IrVal::Word(_) => Err(UnsupportedReason(
                "expected Option/Result pair, got scalar value".to_string(),
            )),
        }
    }

    fn load_local(&mut self, slot: LocalSlot) -> IrVal {
        match slot {
            LocalSlot::Word(s) => {
                let dst = self.alloc_reg();
                self.emit(IrInstr::LoadLocal { dst, slot: s });
                IrVal::Word(dst)
            }
            LocalSlot::Pair {
                tag_slot,
                payload_slot,
            } => {
                let tag = self.alloc_reg();
                let payload = self.alloc_reg();
                self.emit(IrInstr::LoadLocal {
                    dst: tag,
                    slot: tag_slot,
                });
                self.emit(IrInstr::LoadLocal {
                    dst: payload,
                    slot: payload_slot,
                });
                IrVal::Pair { tag, payload }
            }
            LocalSlot::ReadOnlySlice(_) => IrVal::Word(self.emit_const(0)),
        }
    }

    fn store_local(&mut self, slot: LocalSlot, val: IrVal) -> Result<(), UnsupportedReason> {
        match (slot, val) {
            (LocalSlot::Word(s), IrVal::Word(src)) => {
                self.emit(IrInstr::StoreLocal { slot: s, src });
                Ok(())
            }
            (
                LocalSlot::Pair {
                    tag_slot,
                    payload_slot,
                },
                IrVal::Pair { tag, payload },
            ) => {
                self.emit(IrInstr::StoreLocal {
                    slot: tag_slot,
                    src: tag,
                });
                self.emit(IrInstr::StoreLocal {
                    slot: payload_slot,
                    src: payload,
                });
                Ok(())
            }
            _ => Err(UnsupportedReason(
                "local slot/value representation mismatch".to_string(),
            )),
        }
    }

    fn move_val(&mut self, dst: IrVal, src: IrVal) -> Result<(), UnsupportedReason> {
        match (dst, src) {
            (IrVal::Word(d), IrVal::Word(s)) => {
                self.emit(IrInstr::Move { dst: d, src: s });
                Ok(())
            }
            (
                IrVal::Pair {
                    tag: dt,
                    payload: dp,
                },
                IrVal::Pair {
                    tag: st,
                    payload: sp,
                },
            ) => {
                self.emit(IrInstr::Move { dst: dt, src: st });
                self.emit(IrInstr::Move { dst: dp, src: sp });
                Ok(())
            }
            _ => Err(UnsupportedReason(
                "register move representation mismatch".to_string(),
            )),
        }
    }

    fn emit_cast_if_needed(&mut self, src: Reg, from: VmType, to: VmType) -> Reg {
        if from == to || to == VmType::Unit {
            return src;
        }
        let dst = self.alloc_reg();
        self.emit(IrInstr::Cast { dst, src, to });
        dst
    }

    fn cast_val_if_needed(
        &mut self,
        val: IrVal,
        from: VmType,
        to: VmType,
    ) -> Result<IrVal, UnsupportedReason> {
        if from == to {
            return Ok(val);
        }
        match (from, to, val) {
            (_, VmType::Unit, IrVal::Word(_)) => Ok(val),
            (f, t, IrVal::Word(r)) if f.is_word_value() && t.is_word_value() => {
                Ok(IrVal::Word(self.emit_cast_if_needed(r, f, t)))
            }
            (VmType::Option(fs), VmType::Option(ts), IrVal::Pair { tag, payload }) => {
                let norm = self.emit_cast_if_needed(payload, fs.to_vm_type(), ts.to_vm_type());
                Ok(IrVal::Pair { tag, payload: norm })
            }
            (VmType::Result(fo, fe), VmType::Result(to_s, te_s), IrVal::Pair { tag, payload })
                if fo == to_s && fe == te_s =>
            {
                Ok(IrVal::Pair { tag, payload })
            }
            _ => Err(UnsupportedReason(format!(
                "incompatible VM type conversion: {from:?} -> {to:?}"
            ))),
        }
    }

    fn emit_return_val(&mut self, val: Option<IrVal>) -> Result<(), UnsupportedReason> {
        if self.ret_type == VmType::Unit {
            self.emit(IrInstr::Return(None));
            return Ok(());
        }
        let val = val.ok_or_else(|| {
            UnsupportedReason("non-unit return statement missing value".to_string())
        })?;
        if self.ret_type.is_tagged_enum() {
            let (tag, payload) = Self::as_pair(val)?;
            self.emit(IrInstr::ReturnPair { tag, payload });
        } else {
            let r = Self::as_word(val)?;
            self.emit(IrInstr::Return(Some(r)));
        }
        Ok(())
    }

    fn emit_cmp_eq_const(&mut self, lhs: Reg, rhs_const: u64, signed: bool) -> Reg {
        let c = self.emit_const(rhs_const);
        let dst = self.alloc_reg();
        self.emit(IrInstr::Cmp {
            op: IrCmpOp::Eq,
            signed,
            dst,
            lhs,
            rhs: c,
        });
        dst
    }

    fn resolve_slice_index(&self, expr: &Expr) -> Option<u8> {
        match expr {
            Expr::Paren(p) => self.resolve_slice_index(&p.expr),
            Expr::Group(g) => self.resolve_slice_index(&g.expr),
            Expr::Path(ep) if ep.qself.is_none() && ep.path.segments.len() == 1 => {
                let name = ep.path.segments[0].ident.to_string();
                match self.lookup_local(&name) {
                    Some(LocalSlot::ReadOnlySlice(idx)) => Some(idx),
                    _ => None,
                }
            }
            Expr::MethodCall(mc) if mc.method == "as_bytes" && mc.args.is_empty() => {
                self.resolve_slice_index(&mc.receiver)
            }
            _ => None,
        }
    }

    fn resolve_mut_slice_index(&self, expr: &Expr) -> Option<u8> {
        match expr {
            Expr::Paren(p) => self.resolve_mut_slice_index(&p.expr),
            Expr::Group(g) => self.resolve_mut_slice_index(&g.expr),
            Expr::Path(ep) if ep.qself.is_none() && ep.path.segments.len() == 1 => {
                let name = ep.path.segments[0].ident.to_string();
                self.types.mut_slice_indices.get(&name).copied()
            }
            _ => None,
        }
    }

    fn alloc_pat_binding_slots(
        &mut self,
        pat: &Pat,
        scrut_ty: VmType,
    ) -> Result<HashMap<String, (LocalSlot, VmType)>, UnsupportedReason> {
        let mut binding_types = HashMap::new();
        collect_pat_binding_types(pat, scrut_ty, &mut binding_types)?;
        let mut binding_slots = HashMap::with_capacity(binding_types.len());
        for (name, bty) in binding_types {
            let slot = self.alloc_local_slot(bty)?;
            binding_slots.insert(name, (slot, bty));
        }
        Ok(binding_slots)
    }

    fn bind_pat_slots_in_scope(&mut self, binding_slots: &HashMap<String, (LocalSlot, VmType)>) {
        for (name, &(slot, _)) in binding_slots {
            self.bind_local(name.clone(), slot);
        }
    }

    /// Emits pattern tests routing control to `lbl_ok` (after storing all bindings) or `lbl_fail`.
    fn emit_pat_test(
        &mut self,
        pat: &Pat,
        scrut_slot: LocalSlot,
        scrut_ty: VmType,
        lbl_ok: Label,
        lbl_fail: Label,
        binding_slots: &HashMap<String, (LocalSlot, VmType)>,
    ) -> Result<(), UnsupportedReason> {
        match pat {
            Pat::Wild(_) => {
                self.emit(IrInstr::Jump { target: lbl_ok });
                Ok(())
            }
            Pat::Paren(p) => self.emit_pat_test(
                &p.pat,
                scrut_slot,
                scrut_ty,
                lbl_ok,
                lbl_fail,
                binding_slots,
            ),
            Pat::Tuple(pt) if pt.elems.is_empty() => {
                self.emit(IrInstr::Jump { target: lbl_ok });
                Ok(())
            }
            Pat::Lit(pl) => {
                let LocalSlot::Word(slot) = scrut_slot else {
                    return Err(UnsupportedReason(
                        "literal pattern requires scalar scrutinee".to_string(),
                    ));
                };
                let val = lit_to_word(&pl.lit, scrut_ty)?;
                let s_r = self.alloc_reg();
                self.emit(IrInstr::LoadLocal { dst: s_r, slot });
                let eq_r = self.emit_cmp_eq_const(s_r, val, scrut_ty.is_signed());
                self.emit(IrInstr::BranchIfNonZero {
                    cond: eq_r,
                    target: lbl_ok,
                });
                self.emit(IrInstr::Jump { target: lbl_fail });
                Ok(())
            }
            Pat::Path(pp) => {
                let Some((VariantKind::OptionNone, _)) = parse_variant_path(&pp.path)? else {
                    return Err(UnsupportedReason(
                        "unsupported path pattern in lowering".to_string(),
                    ));
                };
                self.emit_tag_test(scrut_slot, OPTION_TAG_NONE, lbl_ok, lbl_fail)
            }
            Pat::Ident(pi) => {
                let name = pi.ident.to_string();
                if name == "None" && pi.mutability.is_none() {
                    return self.emit_tag_test(scrut_slot, OPTION_TAG_NONE, lbl_ok, lbl_fail);
                }
                let &(dst_slot, _) = binding_slots.get(&name).ok_or_else(|| {
                    UnsupportedReason(format!("missing slot for pattern binding `{name}`"))
                })?;
                let val = self.load_local(scrut_slot);
                self.store_local(dst_slot, val)?;
                self.emit(IrInstr::Jump { target: lbl_ok });
                Ok(())
            }
            Pat::TupleStruct(pts) => {
                let Some((kind, _)) = parse_variant_path(&pts.path)? else {
                    return Err(UnsupportedReason(
                        "unsupported tuple struct pattern in lowering".to_string(),
                    ));
                };
                if kind == VariantKind::OptionNone || pts.elems.len() != 1 {
                    return Err(UnsupportedReason(
                        "variant pattern expects single payload pattern".to_string(),
                    ));
                }
                let LocalSlot::Pair {
                    tag_slot,
                    payload_slot,
                } = scrut_slot
                else {
                    return Err(UnsupportedReason(
                        "Option/Result variant pattern requires Option/Result scrutinee"
                            .to_string(),
                    ));
                };
                let (expected_tag, inner_ty) = match (kind, scrut_ty) {
                    (VariantKind::OptionSome, VmType::Option(s)) => {
                        (OPTION_TAG_SOME, s.to_vm_type())
                    }
                    (VariantKind::ResultOk, VmType::Result(ok_s, _)) => {
                        (RESULT_TAG_OK, ok_s.to_vm_type())
                    }
                    (VariantKind::ResultErr, VmType::Result(_, err_s)) => {
                        (RESULT_TAG_ERR, err_s.to_vm_type())
                    }
                    _ => {
                        return Err(UnsupportedReason(format!(
                            "variant pattern {kind:?} mismatches scrutinee type {scrut_ty:?}"
                        )));
                    }
                };
                let tag_r = self.alloc_reg();
                self.emit(IrInstr::LoadLocal {
                    dst: tag_r,
                    slot: tag_slot,
                });
                let tag_ok = self.emit_cmp_eq_const(tag_r, expected_tag, false);
                self.emit(IrInstr::BranchIfZero {
                    cond: tag_ok,
                    target: lbl_fail,
                });
                self.emit_pat_test(
                    &pts.elems[0],
                    LocalSlot::Word(payload_slot),
                    inner_ty,
                    lbl_ok,
                    lbl_fail,
                    binding_slots,
                )
            }
            Pat::Or(po) => {
                let total = po.cases.len();
                for (idx, case) in po.cases.iter().enumerate() {
                    let is_last = idx + 1 == total;
                    let case_fail = if is_last {
                        lbl_fail
                    } else {
                        self.alloc_label()
                    };
                    self.emit_pat_test(
                        case,
                        scrut_slot,
                        scrut_ty,
                        lbl_ok,
                        case_fail,
                        binding_slots,
                    )?;
                    if !is_last {
                        self.emit(IrInstr::LabelDef(case_fail));
                    }
                }
                Ok(())
            }
            _ => Err(UnsupportedReason(
                "unsupported pattern in lowering".to_string(),
            )),
        }
    }

    fn emit_tag_test(
        &mut self,
        scrut_slot: LocalSlot,
        expected_tag: u64,
        lbl_ok: Label,
        lbl_fail: Label,
    ) -> Result<(), UnsupportedReason> {
        let LocalSlot::Pair { tag_slot, .. } = scrut_slot else {
            return Err(UnsupportedReason(
                "None pattern requires Option scrutinee".to_string(),
            ));
        };
        let tag_r = self.alloc_reg();
        self.emit(IrInstr::LoadLocal {
            dst: tag_r,
            slot: tag_slot,
        });
        let eq_r = self.emit_cmp_eq_const(tag_r, expected_tag, false);
        self.emit(IrInstr::BranchIfNonZero {
            cond: eq_r,
            target: lbl_ok,
        });
        self.emit(IrInstr::Jump { target: lbl_fail });
        Ok(())
    }

    fn bind_unconditional_pat(
        &mut self,
        pat: &Pat,
        scrut_slot: LocalSlot,
        binding_slots: &HashMap<String, (LocalSlot, VmType)>,
    ) -> Result<(), UnsupportedReason> {
        match pat {
            Pat::Wild(_) => Ok(()),
            Pat::Tuple(pt) if pt.elems.is_empty() => Ok(()),
            Pat::Paren(p) => self.bind_unconditional_pat(&p.pat, scrut_slot, binding_slots),
            Pat::Ident(pi) => {
                let name = pi.ident.to_string();
                let &(dst_slot, _) = binding_slots.get(&name).ok_or_else(|| {
                    UnsupportedReason(format!("missing slot for binding `{name}`"))
                })?;
                let val = self.load_local(scrut_slot);
                self.store_local(dst_slot, val)
            }
            _ => Err(UnsupportedReason(
                "expected unconditional pattern".to_string(),
            )),
        }
    }

    fn lower_block(
        &mut self,
        block: &Block,
        want_value: bool,
    ) -> Result<Option<IrVal>, UnsupportedReason> {
        self.scopes.push(HashMap::new());
        let mut tail_val = None;
        let total = block.stmts.len();
        let is_top_level_block = self.scopes.len() <= 2;
        let mut saw_non_shield = false;

        for (idx, stmt) in block.stmts.iter().enumerate() {
            let is_last = idx + 1 == total;
            if is_shield_injected_stmt(stmt) {
                if !is_top_level_block || saw_non_shield {
                    return Err(UnsupportedReason(
                        "mid-function runtime shield statement cannot be safely moved to stub"
                            .to_string(),
                    ));
                }
                continue;
            }
            saw_non_shield = true;
            match stmt {
                Stmt::Local(local) => {
                    if is_noop_unit_stmt(stmt) {
                        continue;
                    }
                    let init = local
                        .init
                        .as_ref()
                        .ok_or_else(|| UnsupportedReason("uninitialized local".to_string()))?;
                    let local_ty = self.types.local_ty(local)?;
                    if init.diverge.is_none() && local_ty.is_slice() && !local_ty.is_mut_slice() {
                        let slice_idx = self.resolve_slice_index(&init.expr).ok_or_else(|| {
                            UnsupportedReason(
                                "local slice variables must alias a slice param or .as_bytes()"
                                    .to_string(),
                            )
                        })?;
                        if let Some(name) = extract_local_name(&local.pat) {
                            self.bind_local(name, LocalSlot::ReadOnlySlice(slice_idx));
                        }
                        continue;
                    }
                    let init_val = self.lower_expr(&init.expr)?;
                    let init_ty = self.types.expr_ty(&init.expr)?;

                    if let Some((_, diverge_expr)) = &init.diverge {
                        let scrut_val = self.cast_val_if_needed(init_val, init_ty, local_ty)?;
                        let scrut_slot = self.alloc_local_slot(local_ty)?;
                        self.store_local(scrut_slot, scrut_val)?;
                        let binding_slots = self.alloc_pat_binding_slots(&local.pat, local_ty)?;
                        let lbl_ok = self.alloc_label();
                        let lbl_diverge = self.alloc_label();
                        self.emit_pat_test(
                            &local.pat,
                            scrut_slot,
                            local_ty,
                            lbl_ok,
                            lbl_diverge,
                            &binding_slots,
                        )?;
                        self.emit(IrInstr::LabelDef(lbl_diverge));
                        let _ = self.lower_expr(diverge_expr)?;
                        self.emit(IrInstr::LabelDef(lbl_ok));
                        self.bind_pat_slots_in_scope(&binding_slots);
                        continue;
                    }

                    let norm = self.cast_val_if_needed(init_val, init_ty, local_ty)?;
                    if let Some(name) = extract_local_name(&local.pat) {
                        let slot = self.alloc_local_slot(local_ty)?;
                        self.store_local(slot, norm)?;
                        self.bind_local(name, slot);
                    }
                }
                Stmt::Expr(expr, semi) => {
                    if is_last && semi.is_none() && want_value {
                        let v = self.lower_expr(expr)?;
                        tail_val = Some(v);
                    } else {
                        let _ = self.lower_expr(expr)?;
                    }
                    if expr_definitely_diverges(expr) {
                        break;
                    }
                }
                Stmt::Item(_) | Stmt::Macro(_) => {
                    return Err(UnsupportedReason(
                        "unsupported statement in block".to_string(),
                    ));
                }
            }
        }

        self.scopes.pop();
        Ok(tail_val)
    }

    fn lower_expr(&mut self, expr: &Expr) -> Result<IrVal, UnsupportedReason> {
        let expr_ty = self.types.expr_ty(expr)?;
        match expr {
            Expr::Paren(p) => self.lower_expr(&p.expr),
            Expr::Group(g) => self.lower_expr(&g.expr),
            Expr::Tuple(t) if t.elems.is_empty() => Ok(IrVal::Word(self.emit_const(0))),
            Expr::Block(b) => {
                let want = expr_ty != VmType::Unit && !block_definitely_diverges(&b.block);
                let res = self.lower_block(&b.block, want)?;
                Ok(res.unwrap_or_else(|| self.emit_dummy_val(expr_ty)))
            }
            Expr::Lit(el) => Ok(IrVal::Word(self.lower_lit(&el.lit, expr_ty)?)),
            Expr::Unary(u) => {
                if let UnOp::Neg(_) = u.op {
                    if let Some(lit_int) = unwrap_int_lit(&u.expr) {
                        return Ok(IrVal::Word(self.lower_negated_int_lit(lit_int, expr_ty)?));
                    }
                }
                let src = Self::as_word(self.lower_expr(&u.expr)?)?;
                let dst = self.alloc_reg();
                let op = match u.op {
                    UnOp::Neg(_) => IrUnOp::Neg,
                    UnOp::Not(_) => IrUnOp::Not,
                    _ => return Err(UnsupportedReason("unsupported unary op".to_string())),
                };
                self.emit(IrInstr::UnOp {
                    op,
                    ty: expr_ty,
                    dst,
                    src,
                });
                Ok(IrVal::Word(dst))
            }
            Expr::Path(ep) => {
                if ep.path.leading_colon.is_none() && ep.path.segments.len() == 1 {
                    let seg = &ep.path.segments[0];
                    if seg.arguments.is_empty() {
                        let name = seg.ident.to_string();
                        if let Some(slot) = self.lookup_local(&name) {
                            if matches!(slot, LocalSlot::ReadOnlySlice(_)) {
                                return Err(UnsupportedReason(
                                    "local slice variable cannot be used as a scalar value"
                                        .to_string(),
                                ));
                            }
                            return Ok(self.load_local(slot));
                        }
                    }
                }
                if let Some((kind, _)) = parse_variant_path(&ep.path)? {
                    if kind != VariantKind::OptionNone {
                        return Err(UnsupportedReason(
                            "variant constructor requires payload".to_string(),
                        ));
                    }
                    let tag = self.emit_const(OPTION_TAG_NONE);
                    let payload = self.emit_const(0);
                    return Ok(IrVal::Pair { tag, payload });
                }
                if let Some(val) = eval_assoc_int_const(&ep.path) {
                    Ok(IrVal::Word(self.emit_const(val)))
                } else {
                    Err(UnsupportedReason("unsupported path expression".to_string()))
                }
            }
            Expr::Cast(c) => {
                let src = Self::as_word(self.lower_expr(&c.expr)?)?;
                let from_ty = self.types.expr_ty(&c.expr)?;
                Ok(IrVal::Word(self.emit_cast_if_needed(src, from_ty, expr_ty)))
            }
            Expr::Field(ef) => {
                if !is_self_expr(&ef.base) {
                    return Err(UnsupportedReason(
                        "field access on non-self value is not supported".to_string(),
                    ));
                }
                let member = &ef.member;
                let reg = self.emit_host_op(
                    HostCallKind::SelfFieldRead,
                    quote!(#member),
                    Vec::new(),
                    Vec::new(),
                    expr_ty,
                    false,
                )?;
                Ok(IrVal::Word(reg))
            }
            Expr::Assign(a) => {
                if let Some(member) = extract_self_field_member(&a.left) {
                    let rhs = Self::as_word(self.lower_expr(&a.right)?)?;
                    let target_ty = self.types.expr_ty(&a.left)?;
                    let rhs_ty = self.types.expr_ty(&a.right)?;
                    let val = self.emit_cast_if_needed(rhs, rhs_ty, target_ty);
                    let _ = self.emit_host_op(
                        HostCallKind::SelfFieldWrite,
                        quote!(#member),
                        vec![val],
                        vec![target_ty],
                        VmType::Unit,
                        true,
                    )?;
                    return Ok(IrVal::Word(self.emit_const(0)));
                }
                if let Expr::Index(ei) = unwrap_expr_parens(&a.left) {
                    let slice_idx = self.resolve_mut_slice_index(&ei.expr).ok_or_else(|| {
                        UnsupportedReason("index assignment requires &mut [u8] param".to_string())
                    })?;
                    let rhs = Self::as_word(self.lower_expr(&a.right)?)?;
                    let val =
                        self.emit_cast_if_needed(rhs, self.types.expr_ty(&a.right)?, VmType::U8);
                    let idx = Self::as_word(self.lower_expr(&ei.index)?)?;
                    self.emit(IrInstr::MutSliceStoreU8 {
                        slice_idx,
                        idx,
                        val,
                    });
                    return Ok(IrVal::Word(self.emit_const(0)));
                }
                let target_name = extract_ident_name(&a.left)?;
                let slot = self.lookup_local(&target_name).ok_or_else(|| {
                    UnsupportedReason(format!("unknown assign target `{target_name}`"))
                })?;
                let rhs = self.lower_expr(&a.right)?;
                let target_ty = self.types.expr_ty(&a.left)?;
                let rhs_ty = self.types.expr_ty(&a.right)?;
                let norm = self.cast_val_if_needed(rhs, rhs_ty, target_ty)?;
                self.store_local(slot, norm)?;
                Ok(IrVal::Word(self.emit_const(0)))
            }
            Expr::Binary(b) => self.lower_binary(b, expr_ty),
            Expr::If(ei) => self.lower_if(ei, expr_ty),
            Expr::While(ew) => self.lower_while(ew, expr_ty),
            Expr::Loop(el) => {
                let lbl_head = self.alloc_label();
                let lbl_break = self.alloc_label();
                let want = expr_ty != VmType::Unit;
                let res_val = want.then(|| self.alloc_val_regs(expr_ty));
                self.emit(IrInstr::LabelDef(lbl_head));
                self.loop_stack.push(LoopTarget {
                    label: el.label.as_ref().map(|l| l.name.ident.to_string()),
                    break_label: lbl_break,
                    continue_label: lbl_head,
                    result_val: res_val,
                    has_value_break: false,
                });
                let _ = self.lower_block(&el.body, false)?;
                let target_ctx = self.loop_stack.pop().ok_or_else(|| {
                    UnsupportedReason("internal loop stack underflow".to_string())
                })?;
                self.emit(IrInstr::Jump { target: lbl_head });
                self.emit(IrInstr::LabelDef(lbl_break));
                if target_ctx.has_value_break {
                    if let Some(rv) = res_val {
                        return Ok(rv);
                    }
                }
                Ok(self.emit_dummy_val(expr_ty))
            }
            Expr::ForLoop(ef) => self.lower_for_loop(ef, expr_ty),
            Expr::Break(eb) => {
                let target_idx = match &eb.label {
                    Some(lbl) => {
                        let name = lbl.ident.to_string();
                        self.loop_stack
                            .iter()
                            .rposition(|l| l.label.as_deref() == Some(name.as_str()))
                            .ok_or_else(|| UnsupportedReason("unknown break label".to_string()))?
                    }
                    None => self
                        .loop_stack
                        .len()
                        .checked_sub(1)
                        .ok_or_else(|| UnsupportedReason("break outside loop".to_string()))?,
                };
                if let Some(val_expr) = &eb.expr {
                    let vr = self.lower_expr(val_expr)?;
                    if !expr_definitely_diverges(val_expr) {
                        if let Some(rr) = self.loop_stack[target_idx].result_val {
                            self.move_val(rr, vr)?;
                            self.loop_stack[target_idx].has_value_break = true;
                        }
                    }
                }
                let brk_lbl = self.loop_stack[target_idx].break_label;
                self.emit(IrInstr::Jump { target: brk_lbl });
                Ok(self.emit_dummy_val(expr_ty))
            }
            Expr::Continue(ec) => {
                let cont_lbl = match &ec.label {
                    Some(lbl) => {
                        let name = lbl.ident.to_string();
                        self.loop_stack
                            .iter()
                            .rev()
                            .find(|l| l.label.as_deref() == Some(name.as_str()))
                            .map(|l| l.continue_label)
                            .ok_or_else(|| {
                                UnsupportedReason("unknown continue label".to_string())
                            })?
                    }
                    None => self
                        .loop_stack
                        .last()
                        .map(|l| l.continue_label)
                        .ok_or_else(|| UnsupportedReason("continue outside loop".to_string()))?,
                };
                self.emit(IrInstr::Jump { target: cont_lbl });
                Ok(self.emit_dummy_val(expr_ty))
            }
            Expr::Return(er) => {
                if let Some(val_expr) = &er.expr {
                    let vr = self.lower_expr(val_expr)?;
                    let casted =
                        self.cast_val_if_needed(vr, self.types.expr_ty(val_expr)?, self.ret_type)?;
                    self.emit_return_val(Some(casted))?;
                } else {
                    self.emit_return_val(None)?;
                }
                Ok(self.emit_dummy_val(expr_ty))
            }
            Expr::Try(et) => self.lower_try(&et.expr),
            Expr::Match(em) => self.lower_match(em, expr_ty),
            Expr::MethodCall(mc) => self.lower_method_call(mc, expr_ty),
            Expr::Index(ei) => {
                let idx_reg = Self::as_word(self.lower_expr(&ei.index)?)?;
                let dst = self.alloc_reg();
                if let Some(slice_idx) = self.resolve_slice_index(&ei.expr) {
                    self.emit(IrInstr::SliceLoadU8 {
                        dst,
                        slice_idx,
                        idx: idx_reg,
                    });
                } else if let Some(slice_idx) = self.resolve_mut_slice_index(&ei.expr) {
                    self.emit(IrInstr::MutSliceLoadU8 {
                        dst,
                        slice_idx,
                        idx: idx_reg,
                    });
                } else {
                    return Err(UnsupportedReason("indexing non-slice in VM".to_string()));
                }
                Ok(IrVal::Word(dst))
            }
            Expr::Call(ec) => self.lower_call(ec, expr_ty),
            _ => Err(UnsupportedReason(
                "unsupported expr in lowering".to_string(),
            )),
        }
    }

    fn lower_if(&mut self, ei: &syn::ExprIf, expr_ty: VmType) -> Result<IrVal, UnsupportedReason> {
        let lbl_else = self.alloc_label();
        let lbl_end = self.alloc_label();
        let want = expr_ty != VmType::Unit;
        let res_val = want.then(|| self.alloc_val_regs(expr_ty));
        let mut wrote_res = false;

        if let Expr::Let(el) = &*ei.cond {
            let scrut_ty = self.types.expr_ty(&el.expr)?;
            let scrut_val = self.lower_expr(&el.expr)?;
            let scrut_slot = self.alloc_local_slot(scrut_ty)?;
            self.store_local(scrut_slot, scrut_val)?;
            let binding_slots = self.alloc_pat_binding_slots(&el.pat, scrut_ty)?;
            let lbl_then = self.alloc_label();
            self.emit_pat_test(
                &el.pat,
                scrut_slot,
                scrut_ty,
                lbl_then,
                lbl_else,
                &binding_slots,
            )?;
            self.emit(IrInstr::LabelDef(lbl_then));
            self.scopes.push(HashMap::new());
            self.bind_pat_slots_in_scope(&binding_slots);
            let then_r = self.lower_block(
                &ei.then_branch,
                want && !block_definitely_diverges(&ei.then_branch),
            )?;
            self.scopes.pop();
            if let (Some(rv), Some(tr)) = (res_val, then_r) {
                if !block_definitely_diverges(&ei.then_branch) {
                    self.move_val(rv, tr)?;
                    wrote_res = true;
                }
            }
        } else {
            let cond = Self::as_word(self.lower_expr(&ei.cond)?)?;
            self.emit(IrInstr::BranchIfZero {
                cond,
                target: lbl_else,
            });
            let then_r = self.lower_block(
                &ei.then_branch,
                want && !block_definitely_diverges(&ei.then_branch),
            )?;
            if let (Some(rv), Some(tr)) = (res_val, then_r) {
                if !block_definitely_diverges(&ei.then_branch) {
                    self.move_val(rv, tr)?;
                    wrote_res = true;
                }
            }
        }
        self.emit(IrInstr::Jump { target: lbl_end });

        self.emit(IrInstr::LabelDef(lbl_else));
        if let Some((_, else_expr)) = &ei.else_branch {
            let er = self.lower_expr(else_expr)?;
            if let Some(rv) = res_val {
                if !expr_definitely_diverges(else_expr) {
                    let casted =
                        self.cast_val_if_needed(er, self.types.expr_ty(else_expr)?, expr_ty)?;
                    self.move_val(rv, casted)?;
                    wrote_res = true;
                }
            }
        } else if let Some(rv) = res_val {
            let z = self.emit_dummy_val(expr_ty);
            self.move_val(rv, z)?;
            wrote_res = true;
        }
        self.emit(IrInstr::LabelDef(lbl_end));

        if wrote_res {
            if let Some(rv) = res_val {
                return Ok(rv);
            }
        }
        Ok(self.emit_dummy_val(expr_ty))
    }

    fn lower_while(
        &mut self,
        ew: &syn::ExprWhile,
        expr_ty: VmType,
    ) -> Result<IrVal, UnsupportedReason> {
        let lbl_head = self.alloc_label();
        let lbl_break = self.alloc_label();

        if let Expr::Let(el) = &*ew.cond {
            let scrut_ty = self.types.expr_ty(&el.expr)?;
            let scrut_slot = self.alloc_local_slot(scrut_ty)?;
            let binding_slots = self.alloc_pat_binding_slots(&el.pat, scrut_ty)?;
            let lbl_body = self.alloc_label();

            self.emit(IrInstr::LabelDef(lbl_head));
            let scrut_val = self.lower_expr(&el.expr)?;
            self.store_local(scrut_slot, scrut_val)?;
            self.emit_pat_test(
                &el.pat,
                scrut_slot,
                scrut_ty,
                lbl_body,
                lbl_break,
                &binding_slots,
            )?;
            self.emit(IrInstr::LabelDef(lbl_body));
            self.scopes.push(HashMap::new());
            self.bind_pat_slots_in_scope(&binding_slots);
            self.loop_stack.push(LoopTarget {
                label: ew.label.as_ref().map(|l| l.name.ident.to_string()),
                break_label: lbl_break,
                continue_label: lbl_head,
                result_val: None,
                has_value_break: false,
            });
            let _ = self.lower_block(&ew.body, false)?;
            self.loop_stack.pop();
            self.scopes.pop();
        } else {
            self.emit(IrInstr::LabelDef(lbl_head));
            let cond = Self::as_word(self.lower_expr(&ew.cond)?)?;
            self.emit(IrInstr::BranchIfZero {
                cond,
                target: lbl_break,
            });
            self.loop_stack.push(LoopTarget {
                label: ew.label.as_ref().map(|l| l.name.ident.to_string()),
                break_label: lbl_break,
                continue_label: lbl_head,
                result_val: None,
                has_value_break: false,
            });
            let _ = self.lower_block(&ew.body, false)?;
            self.loop_stack.pop();
        }

        self.emit(IrInstr::Jump { target: lbl_head });
        self.emit(IrInstr::LabelDef(lbl_break));
        Ok(self.emit_dummy_val(expr_ty))
    }

    fn lower_for_loop(
        &mut self,
        ef: &syn::ExprForLoop,
        expr_ty: VmType,
    ) -> Result<IrVal, UnsupportedReason> {
        let Expr::Range(range) = ef.expr.as_ref() else {
            return Err(UnsupportedReason("for-loop requires range".to_string()));
        };
        let (Some(start_expr), Some(end_expr)) = (range.start.as_deref(), range.end.as_deref())
        else {
            return Err(UnsupportedReason(
                "for-loop range must have both start and end bounds".to_string(),
            ));
        };
        let iter_ty = self.types.expr_ty(start_expr)?;
        let signed = iter_ty.is_signed();

        let start_r = Self::as_word(self.lower_expr(start_expr)?)?;
        let end_r = Self::as_word(self.lower_expr(end_expr)?)?;
        let slot_i = self.alloc_local()?;
        let slot_end = self.alloc_local()?;
        self.emit(IrInstr::StoreLocal {
            slot: slot_i,
            src: start_r,
        });
        self.emit(IrInstr::StoreLocal {
            slot: slot_end,
            src: end_r,
        });

        let lbl_head = self.alloc_label();
        let lbl_cont = self.alloc_label();
        let lbl_break = self.alloc_label();

        let is_inclusive = matches!(range.limits, RangeLimits::Closed(_));
        if is_inclusive {
            let cur_i = self.alloc_reg();
            let cur_end = self.alloc_reg();
            self.emit(IrInstr::LoadLocal {
                dst: cur_i,
                slot: slot_i,
            });
            self.emit(IrInstr::LoadLocal {
                dst: cur_end,
                slot: slot_end,
            });
            let cond = self.alloc_reg();
            self.emit(IrInstr::Cmp {
                op: IrCmpOp::Le,
                signed,
                dst: cond,
                lhs: cur_i,
                rhs: cur_end,
            });
            self.emit(IrInstr::BranchIfZero {
                cond,
                target: lbl_break,
            });
        }

        self.emit(IrInstr::LabelDef(lbl_head));
        if !is_inclusive {
            let cur_i = self.alloc_reg();
            let cur_end = self.alloc_reg();
            self.emit(IrInstr::LoadLocal {
                dst: cur_i,
                slot: slot_i,
            });
            self.emit(IrInstr::LoadLocal {
                dst: cur_end,
                slot: slot_end,
            });
            let cond = self.alloc_reg();
            self.emit(IrInstr::Cmp {
                op: IrCmpOp::Lt,
                signed,
                dst: cond,
                lhs: cur_i,
                rhs: cur_end,
            });
            self.emit(IrInstr::BranchIfZero {
                cond,
                target: lbl_break,
            });
        }

        if iter_ty == VmType::Char {
            return Err(UnsupportedReason(
                "for-loop over char ranges is not supported (surrogate gap)".to_string(),
            ));
        }
        self.scopes.push(HashMap::new());
        if let Some(name) = extract_local_name(&ef.pat) {
            // Isolate user loop variable from internal counter slot so `for mut i in a..b { i = ...; }`
            // cannot corrupt the loop counter or cause an infinite loop.
            let LocalSlot::Word(slot_user) = self.alloc_local_slot(iter_ty)? else {
                return Err(UnsupportedReason(
                    "for-loop counter must be a word scalar".to_string(),
                ));
            };
            let cur_val = self.alloc_reg();
            self.emit(IrInstr::LoadLocal {
                dst: cur_val,
                slot: slot_i,
            });
            self.emit(IrInstr::StoreLocal {
                slot: slot_user,
                src: cur_val,
            });
            self.bind_local(name, LocalSlot::Word(slot_user));
        }
        self.loop_stack.push(LoopTarget {
            label: ef.label.as_ref().map(|l| l.name.ident.to_string()),
            break_label: lbl_break,
            continue_label: lbl_cont,
            result_val: None,
            has_value_break: false,
        });
        let _ = self.lower_block(&ef.body, false)?;
        self.loop_stack.pop();
        self.scopes.pop();

        self.emit(IrInstr::LabelDef(lbl_cont));
        if is_inclusive {
            let cur_i = self.alloc_reg();
            let cur_end = self.alloc_reg();
            self.emit(IrInstr::LoadLocal {
                dst: cur_i,
                slot: slot_i,
            });
            self.emit(IrInstr::LoadLocal {
                dst: cur_end,
                slot: slot_end,
            });
            let done = self.alloc_reg();
            self.emit(IrInstr::Cmp {
                op: IrCmpOp::Eq,
                signed,
                dst: done,
                lhs: cur_i,
                rhs: cur_end,
            });
            self.emit(IrInstr::BranchIfNonZero {
                cond: done,
                target: lbl_break,
            });
        }
        let cur_i2 = self.alloc_reg();
        self.emit(IrInstr::LoadLocal {
            dst: cur_i2,
            slot: slot_i,
        });
        let one = self.emit_const(1);
        let next_i = self.alloc_reg();
        self.emit(IrInstr::BinOp {
            op: IrBinOp::Add,
            ty: iter_ty,
            dst: next_i,
            lhs: cur_i2,
            rhs: one,
        });
        self.emit(IrInstr::StoreLocal {
            slot: slot_i,
            src: next_i,
        });
        self.emit(IrInstr::Jump { target: lbl_head });
        self.emit(IrInstr::LabelDef(lbl_break));
        Ok(self.emit_dummy_val(expr_ty))
    }

    fn lower_try(&mut self, inner_expr: &Expr) -> Result<IrVal, UnsupportedReason> {
        let inner_ty = self.types.expr_ty(inner_expr)?;
        let inner_val = self.lower_expr(inner_expr)?;
        let (tag_r, payload_r) = Self::as_pair(inner_val)?;
        let lbl_ok = self.alloc_label();

        match (inner_ty, self.ret_type) {
            (VmType::Option(_), VmType::Option(_)) => {
                let is_some = self.emit_cmp_eq_const(tag_r, OPTION_TAG_SOME, false);
                self.emit(IrInstr::BranchIfNonZero {
                    cond: is_some,
                    target: lbl_ok,
                });
                let none_tag = self.emit_const(OPTION_TAG_NONE);
                let none_payload = self.emit_const(0);
                self.emit(IrInstr::ReturnPair {
                    tag: none_tag,
                    payload: none_payload,
                });
                self.emit(IrInstr::LabelDef(lbl_ok));
                Ok(IrVal::Word(payload_r))
            }
            (VmType::Result(_, err_s), VmType::Result(_, ret_err_s)) => {
                let is_ok = self.emit_cmp_eq_const(tag_r, RESULT_TAG_OK, false);
                self.emit(IrInstr::BranchIfNonZero {
                    cond: is_ok,
                    target: lbl_ok,
                });
                let err_tag = self.emit_const(RESULT_TAG_ERR);
                let err_payload = Self::as_word(self.cast_val_if_needed(
                    IrVal::Word(payload_r),
                    err_s.to_vm_type(),
                    ret_err_s.to_vm_type(),
                )?)?;
                self.emit(IrInstr::ReturnPair {
                    tag: err_tag,
                    payload: err_payload,
                });
                self.emit(IrInstr::LabelDef(lbl_ok));
                Ok(IrVal::Word(payload_r))
            }
            _ => Err(UnsupportedReason(
                "`?` operator requires matching Option or Result return type".to_string(),
            )),
        }
    }

    fn lower_call(
        &mut self,
        ec: &syn::ExprCall,
        expr_ty: VmType,
    ) -> Result<IrVal, UnsupportedReason> {
        let Expr::Path(callee_path) = ec.func.as_ref() else {
            return Err(UnsupportedReason("non-path call".to_string()));
        };
        if let Some((kind, _)) = parse_variant_path(&callee_path.path)? {
            if kind == VariantKind::OptionNone || ec.args.len() != 1 {
                return Err(UnsupportedReason(
                    "Option::Some / Result::Ok / Result::Err expects 1 argument".to_string(),
                ));
            }
            let arg = &ec.args[0];
            let arg_val = self.lower_expr(arg)?;
            let arg_ty = self.types.expr_ty(arg)?;
            let (tag_const, inner_ty) = match (kind, expr_ty) {
                (VariantKind::OptionSome, VmType::Option(s)) => (OPTION_TAG_SOME, s.to_vm_type()),
                (VariantKind::ResultOk, VmType::Result(ok_s, _)) => {
                    (RESULT_TAG_OK, ok_s.to_vm_type())
                }
                (VariantKind::ResultErr, VmType::Result(_, err_s)) => {
                    (RESULT_TAG_ERR, err_s.to_vm_type())
                }
                _ => {
                    return Err(UnsupportedReason(format!(
                        "constructor {kind:?} mismatches resolved type {expr_ty:?}"
                    )));
                }
            };
            let payload = Self::as_word(self.cast_val_if_needed(arg_val, arg_ty, inner_ty)?)?;
            let tag = self.emit_const(tag_const);
            return Ok(IrVal::Pair { tag, payload });
        }

        let (arg_tys, ret_ty, discard_ret) = self
            .types
            .call_sig(ec)
            .cloned()
            .ok_or_else(|| UnsupportedReason("missing resolved host call sig".to_string()))?;
        let callee_ts = quote!(#callee_path);
        let mut arg_regs = Vec::with_capacity(ec.args.len());
        for (arg, &target_ty) in ec.args.iter().zip(arg_tys.iter()) {
            let val = Self::as_word(self.lower_expr(arg)?)?;
            let from_ty = self.types.expr_ty(arg)?;
            arg_regs.push(self.emit_cast_if_needed(val, from_ty, target_ty));
        }

        let dst = self.emit_host_op(
            HostCallKind::FnCall,
            callee_ts,
            arg_regs,
            arg_tys,
            ret_ty,
            discard_ret,
        )?;
        Ok(IrVal::Word(dst))
    }

    fn emit_host_op(
        &mut self,
        kind: HostCallKind,
        callee_ts: TokenStream,
        arg_regs: Vec<Reg>,
        arg_tys: Vec<VmType>,
        ret_ty: VmType,
        discard_ret: bool,
    ) -> Result<Reg, UnsupportedReason> {
        let callee_str = callee_ts.to_string();
        let key = (kind, callee_str, arg_tys.clone(), ret_ty, discard_ret);
        let call_id = if let Some(&existing_id) = self.host_call_dedup.get(&key) {
            existing_id
        } else {
            let id = u16::try_from(self.host_calls.len()).map_err(|_| {
                UnsupportedReason("too many distinct host calls in one function".to_string())
            })?;
            self.host_calls.push(HostCallSpec {
                id,
                kind,
                callee: callee_ts,
                arg_types: arg_tys,
                ret_type: ret_ty,
                discard_ret,
            });
            self.host_call_dedup.insert(key, id);
            id
        };

        let dst = if ret_ty == VmType::Unit || discard_ret {
            self.emit(IrInstr::HostCall {
                dst: None,
                call_id,
                args: arg_regs,
            });
            self.emit_const(0)
        } else {
            let r = self.alloc_reg();
            self.emit(IrInstr::HostCall {
                dst: Some(r),
                call_id,
                args: arg_regs,
            });
            r
        };
        Ok(dst)
    }

    fn lower_binary(
        &mut self,
        b: &syn::ExprBinary,
        expr_ty: VmType,
    ) -> Result<IrVal, UnsupportedReason> {
        match b.op {
            BinOp::And(_) => {
                let lbl_false = self.alloc_label();
                let lbl_end = self.alloc_label();
                let res = self.alloc_reg();
                let l = Self::as_word(self.lower_expr(&b.left)?)?;
                self.emit(IrInstr::BranchIfZero {
                    cond: l,
                    target: lbl_false,
                });
                let r = Self::as_word(self.lower_expr(&b.right)?)?;
                self.emit(IrInstr::Move { dst: res, src: r });
                self.emit(IrInstr::Jump { target: lbl_end });
                self.emit(IrInstr::LabelDef(lbl_false));
                let z = self.emit_const(0);
                self.emit(IrInstr::Move { dst: res, src: z });
                self.emit(IrInstr::LabelDef(lbl_end));
                return Ok(IrVal::Word(res));
            }
            BinOp::Or(_) => {
                let lbl_true = self.alloc_label();
                let lbl_end = self.alloc_label();
                let res = self.alloc_reg();
                let l = Self::as_word(self.lower_expr(&b.left)?)?;
                self.emit(IrInstr::BranchIfNonZero {
                    cond: l,
                    target: lbl_true,
                });
                let r = Self::as_word(self.lower_expr(&b.right)?)?;
                self.emit(IrInstr::Move { dst: res, src: r });
                self.emit(IrInstr::Jump { target: lbl_end });
                self.emit(IrInstr::LabelDef(lbl_true));
                let one = self.emit_const(1);
                self.emit(IrInstr::Move { dst: res, src: one });
                self.emit(IrInstr::LabelDef(lbl_end));
                return Ok(IrVal::Word(res));
            }
            _ => {}
        }

        if let Some(bin_op) = compound_assign_op(&b.op) {
            if let Some(member) = extract_self_field_member(&b.left) {
                let lhs_ty = self.types.expr_ty(&b.left)?;
                let rhs_raw = Self::as_word(self.lower_expr(&b.right)?)?;
                let rhs = if matches!(bin_op, IrBinOp::Shl | IrBinOp::Shr) {
                    rhs_raw
                } else {
                    self.emit_cast_if_needed(rhs_raw, self.types.expr_ty(&b.right)?, lhs_ty)
                };
                let cur = self.emit_host_op(
                    HostCallKind::SelfFieldRead,
                    quote!(#member),
                    Vec::new(),
                    Vec::new(),
                    lhs_ty,
                    false,
                )?;
                let out = self.alloc_reg();
                self.emit(IrInstr::BinOp {
                    op: bin_op,
                    ty: lhs_ty,
                    dst: out,
                    lhs: cur,
                    rhs,
                });
                let _ = self.emit_host_op(
                    HostCallKind::SelfFieldWrite,
                    quote!(#member),
                    vec![out],
                    vec![lhs_ty],
                    VmType::Unit,
                    true,
                )?;
                return Ok(IrVal::Word(self.emit_const(0)));
            }
            if let Expr::Index(ei) = unwrap_expr_parens(&b.left) {
                let slice_idx = self.resolve_mut_slice_index(&ei.expr).ok_or_else(|| {
                    UnsupportedReason(
                        "compound index assignment requires &mut [u8] param".to_string(),
                    )
                })?;
                let rhs = Self::as_word(self.lower_expr(&b.right)?)?;
                let idx = Self::as_word(self.lower_expr(&ei.index)?)?;
                let cur = self.alloc_reg();
                self.emit(IrInstr::MutSliceLoadU8 {
                    dst: cur,
                    slice_idx,
                    idx,
                });
                let out = self.alloc_reg();
                self.emit(IrInstr::BinOp {
                    op: bin_op,
                    ty: VmType::U8,
                    dst: out,
                    lhs: cur,
                    rhs,
                });
                self.emit(IrInstr::MutSliceStoreU8 {
                    slice_idx,
                    idx,
                    val: out,
                });
                return Ok(IrVal::Word(self.emit_const(0)));
            }
            let name = extract_ident_name(&b.left)?;
            let LocalSlot::Word(slot) = self
                .lookup_local(&name)
                .ok_or_else(|| UnsupportedReason(format!("unknown compound assign `{name}`")))?
            else {
                return Err(UnsupportedReason(
                    "compound assign on Option/Result is not supported".to_string(),
                ));
            };
            let lhs_ty = self.types.expr_ty(&b.left)?;
            // Evaluate RHS BEFORE loading LHS local to preserve Rust's evaluation order
            // for compound assignments like `x += { x = 10; 2 }`.
            let rhs = Self::as_word(self.lower_expr(&b.right)?)?;
            let cur = self.alloc_reg();
            self.emit(IrInstr::LoadLocal { dst: cur, slot });
            let out = self.alloc_reg();
            self.emit(IrInstr::BinOp {
                op: bin_op,
                ty: lhs_ty,
                dst: out,
                lhs: cur,
                rhs,
            });
            self.emit(IrInstr::StoreLocal { slot, src: out });
            return Ok(IrVal::Word(self.emit_const(0)));
        }

        let lhs_ty = self.types.expr_ty(&b.left)?;
        let lhs_val = self.lower_expr(&b.left)?;
        let rhs_val = self.lower_expr(&b.right)?;

        if lhs_ty.is_tagged_enum() {
            let is_ne = match b.op {
                BinOp::Eq(_) => false,
                BinOp::Ne(_) => true,
                _ => {
                    return Err(UnsupportedReason(
                        "only `==` and `!=` are supported on Option/Result".to_string(),
                    ));
                }
            };
            let (lt, lp) = Self::as_pair(lhs_val)?;
            let (rt, rp) = Self::as_pair(rhs_val)?;
            let tag_eq = self.alloc_reg();
            self.emit(IrInstr::Cmp {
                op: IrCmpOp::Eq,
                signed: false,
                dst: tag_eq,
                lhs: lt,
                rhs: rt,
            });
            let pay_eq = self.alloc_reg();
            self.emit(IrInstr::Cmp {
                op: IrCmpOp::Eq,
                signed: false,
                dst: pay_eq,
                lhs: lp,
                rhs: rp,
            });
            let both_eq = self.alloc_reg();
            self.emit(IrInstr::BinOp {
                op: IrBinOp::BitAnd,
                ty: VmType::Bool,
                dst: both_eq,
                lhs: tag_eq,
                rhs: pay_eq,
            });
            if is_ne {
                let dst = self.alloc_reg();
                self.emit(IrInstr::UnOp {
                    op: IrUnOp::Not,
                    ty: VmType::Bool,
                    dst,
                    src: both_eq,
                });
                return Ok(IrVal::Word(dst));
            }
            return Ok(IrVal::Word(both_eq));
        }

        let lhs = Self::as_word(lhs_val)?;
        let rhs = Self::as_word(rhs_val)?;

        if let Some(cmp_op) = cmp_op_kind(&b.op) {
            let dst = self.alloc_reg();
            self.emit(IrInstr::Cmp {
                op: cmp_op,
                signed: lhs_ty.is_signed(),
                dst,
                lhs,
                rhs,
            });
            return Ok(IrVal::Word(dst));
        }

        let bin_op = regular_bin_op(&b.op)
            .ok_or_else(|| UnsupportedReason("unsupported binary op".to_string()))?;
        let dst = self.alloc_reg();
        self.emit(IrInstr::BinOp {
            op: bin_op,
            ty: expr_ty,
            dst,
            lhs,
            rhs,
        });
        Ok(IrVal::Word(dst))
    }

    fn lower_method_call(
        &mut self,
        mc: &syn::ExprMethodCall,
        expr_ty: VmType,
    ) -> Result<IrVal, UnsupportedReason> {
        if is_self_expr(&mc.receiver) {
            let (arg_tys, ret_ty, discard_ret) =
                self.types.method_call_sig(mc).cloned().ok_or_else(|| {
                    UnsupportedReason("missing resolved self method call sig".to_string())
                })?;
            let mut arg_regs = Vec::with_capacity(mc.args.len());
            for (arg, &target_ty) in mc.args.iter().zip(arg_tys.iter()) {
                let val = Self::as_word(self.lower_expr(arg)?)?;
                let from_ty = self.types.expr_ty(arg)?;
                arg_regs.push(self.emit_cast_if_needed(val, from_ty, target_ty));
            }
            let method_ident = &mc.method;
            let dst = self.emit_host_op(
                HostCallKind::FnCall,
                quote!(self.#method_ident),
                arg_regs,
                arg_tys,
                ret_ty,
                discard_ret,
            )?;
            return Ok(IrVal::Word(dst));
        }
        let method = mc.method.to_string();
        match method.as_str() {
            "len" => {
                let dst = self.alloc_reg();
                if let Some(slice_idx) = self.resolve_slice_index(&mc.receiver) {
                    self.emit(IrInstr::SliceLen { dst, slice_idx });
                } else if let Some(slice_idx) = self.resolve_mut_slice_index(&mc.receiver) {
                    self.emit(IrInstr::MutSliceLen { dst, slice_idx });
                } else {
                    return Err(UnsupportedReason(
                        ".len() receiver is not a slice".to_string(),
                    ));
                }
                Ok(IrVal::Word(dst))
            }
            "is_empty" => {
                let len_r = self.alloc_reg();
                if let Some(slice_idx) = self.resolve_slice_index(&mc.receiver) {
                    self.emit(IrInstr::SliceLen {
                        dst: len_r,
                        slice_idx,
                    });
                } else if let Some(slice_idx) = self.resolve_mut_slice_index(&mc.receiver) {
                    self.emit(IrInstr::MutSliceLen {
                        dst: len_r,
                        slice_idx,
                    });
                } else {
                    return Err(UnsupportedReason(
                        ".is_empty() receiver is not a slice".to_string(),
                    ));
                }
                Ok(IrVal::Word(self.emit_cmp_eq_const(len_r, 0, false)))
            }
            "as_bytes" => Err(UnsupportedReason(
                "standalone .as_bytes() binding is not supported; chain .len() or [i]".to_string(),
            )),
            "is_some" | "is_none" => {
                let (tag_r, _) = Self::as_pair(self.lower_expr(&mc.receiver)?)?;
                let target_tag = if method == "is_some" {
                    OPTION_TAG_SOME
                } else {
                    OPTION_TAG_NONE
                };
                Ok(IrVal::Word(
                    self.emit_cmp_eq_const(tag_r, target_tag, false),
                ))
            }
            "is_ok" | "is_err" => {
                let (tag_r, _) = Self::as_pair(self.lower_expr(&mc.receiver)?)?;
                let target_tag = if method == "is_ok" {
                    RESULT_TAG_OK
                } else {
                    RESULT_TAG_ERR
                };
                Ok(IrVal::Word(
                    self.emit_cmp_eq_const(tag_r, target_tag, false),
                ))
            }
            "unwrap_or" => {
                let recv_ty = self.types.expr_ty(&mc.receiver)?;
                let (tag_r, payload_r) = Self::as_pair(self.lower_expr(&mc.receiver)?)?;
                let def_val = self.lower_expr(&mc.args[0])?;
                let def_r = Self::as_word(self.cast_val_if_needed(
                    def_val,
                    self.types.expr_ty(&mc.args[0])?,
                    expr_ty,
                )?)?;
                let present_tag = match recv_ty {
                    VmType::Option(_) => OPTION_TAG_SOME,
                    VmType::Result(_, _) => RESULT_TAG_OK,
                    _ => {
                        return Err(UnsupportedReason(
                            ".unwrap_or() requires Option or Result receiver".to_string(),
                        ));
                    }
                };
                let is_present = self.emit_cmp_eq_const(tag_r, present_tag, false);
                let lbl_def = self.alloc_label();
                let lbl_end = self.alloc_label();
                let res = self.alloc_reg();
                self.emit(IrInstr::BranchIfZero {
                    cond: is_present,
                    target: lbl_def,
                });
                self.emit(IrInstr::Move {
                    dst: res,
                    src: payload_r,
                });
                self.emit(IrInstr::Jump { target: lbl_end });
                self.emit(IrInstr::LabelDef(lbl_def));
                self.emit(IrInstr::Move {
                    dst: res,
                    src: def_r,
                });
                self.emit(IrInstr::LabelDef(lbl_end));
                Ok(IrVal::Word(res))
            }
            "ok_or" => {
                let (opt_tag, opt_payload) = Self::as_pair(self.lower_expr(&mc.receiver)?)?;
                let err_val = self.lower_expr(&mc.args[0])?;
                let err_ty = match expr_ty {
                    VmType::Result(_, es) => es.to_vm_type(),
                    _ => {
                        return Err(UnsupportedReason(
                            ".ok_or() must produce Result".to_string(),
                        ));
                    }
                };
                let err_r = Self::as_word(self.cast_val_if_needed(
                    err_val,
                    self.types.expr_ty(&mc.args[0])?,
                    err_ty,
                )?)?;
                let is_some = self.emit_cmp_eq_const(opt_tag, OPTION_TAG_SOME, false);
                let lbl_none = self.alloc_label();
                let lbl_end = self.alloc_label();
                let out_tag = self.alloc_reg();
                let out_payload = self.alloc_reg();
                self.emit(IrInstr::BranchIfZero {
                    cond: is_some,
                    target: lbl_none,
                });
                let ok_c = self.emit_const(RESULT_TAG_OK);
                self.emit(IrInstr::Move {
                    dst: out_tag,
                    src: ok_c,
                });
                self.emit(IrInstr::Move {
                    dst: out_payload,
                    src: opt_payload,
                });
                self.emit(IrInstr::Jump { target: lbl_end });
                self.emit(IrInstr::LabelDef(lbl_none));
                let err_c = self.emit_const(RESULT_TAG_ERR);
                self.emit(IrInstr::Move {
                    dst: out_tag,
                    src: err_c,
                });
                self.emit(IrInstr::Move {
                    dst: out_payload,
                    src: err_r,
                });
                self.emit(IrInstr::LabelDef(lbl_end));
                Ok(IrVal::Pair {
                    tag: out_tag,
                    payload: out_payload,
                })
            }
            "ok" => self.lower_result_to_option(&mc.receiver, RESULT_TAG_OK),
            "err" => self.lower_result_to_option(&mc.receiver, RESULT_TAG_ERR),
            "wrapping_add" | "wrapping_sub" | "wrapping_mul" | "rotate_left" | "rotate_right"
            | "wrapping_shl" | "wrapping_shr" => {
                let recv_ty = self.types.expr_ty(&mc.receiver)?;
                let lhs = Self::as_word(self.lower_expr(&mc.receiver)?)?;
                let rhs = Self::as_word(self.lower_expr(&mc.args[0])?)?;
                let op = match method.as_str() {
                    "wrapping_add" => IrBinOp::Add,
                    "wrapping_sub" => IrBinOp::Sub,
                    "wrapping_mul" => IrBinOp::Mul,
                    "rotate_left" => IrBinOp::RotL,
                    "rotate_right" => IrBinOp::RotR,
                    "wrapping_shl" => IrBinOp::Shl,
                    _ => IrBinOp::Shr,
                };
                let dst = self.alloc_reg();
                self.emit(IrInstr::BinOp {
                    op,
                    ty: recv_ty,
                    dst,
                    lhs,
                    rhs,
                });
                Ok(IrVal::Word(dst))
            }
            "wrapping_neg" | "count_ones" | "leading_zeros" | "trailing_zeros" | "swap_bytes" => {
                let recv_ty = self.types.expr_ty(&mc.receiver)?;
                let src = Self::as_word(self.lower_expr(&mc.receiver)?)?;
                let op = match method.as_str() {
                    "wrapping_neg" => IrUnOp::Neg,
                    "count_ones" => IrUnOp::CountOnes,
                    "leading_zeros" => IrUnOp::LeadingZeros,
                    "trailing_zeros" => IrUnOp::TrailingZeros,
                    _ => IrUnOp::SwapBytes,
                };
                let dst = self.alloc_reg();
                self.emit(IrInstr::UnOp {
                    op,
                    ty: recv_ty,
                    dst,
                    src,
                });
                Ok(IrVal::Word(dst))
            }
            _ => Err(UnsupportedReason(format!("unsupported method `{method}`"))),
        }
    }

    fn lower_result_to_option(
        &mut self,
        recv: &Expr,
        want_tag: u64,
    ) -> Result<IrVal, UnsupportedReason> {
        let (res_tag, res_payload) = Self::as_pair(self.lower_expr(recv)?)?;
        let matches_tag = self.emit_cmp_eq_const(res_tag, want_tag, false);
        let lbl_miss = self.alloc_label();
        let lbl_end = self.alloc_label();
        let out_tag = self.alloc_reg();
        let out_payload = self.alloc_reg();
        self.emit(IrInstr::BranchIfZero {
            cond: matches_tag,
            target: lbl_miss,
        });
        let some_c = self.emit_const(OPTION_TAG_SOME);
        self.emit(IrInstr::Move {
            dst: out_tag,
            src: some_c,
        });
        self.emit(IrInstr::Move {
            dst: out_payload,
            src: res_payload,
        });
        self.emit(IrInstr::Jump { target: lbl_end });
        self.emit(IrInstr::LabelDef(lbl_miss));
        let none_c = self.emit_const(OPTION_TAG_NONE);
        let zero = self.emit_const(0);
        self.emit(IrInstr::Move {
            dst: out_tag,
            src: none_c,
        });
        self.emit(IrInstr::Move {
            dst: out_payload,
            src: zero,
        });
        self.emit(IrInstr::LabelDef(lbl_end));
        Ok(IrVal::Pair {
            tag: out_tag,
            payload: out_payload,
        })
    }

    fn lower_match(
        &mut self,
        em: &syn::ExprMatch,
        expr_ty: VmType,
    ) -> Result<IrVal, UnsupportedReason> {
        let scrut_ty = self.types.expr_ty(&em.expr)?;
        let scrut_val = self.lower_expr(&em.expr)?;
        let scrut_slot = self.alloc_local_slot(scrut_ty)?;
        self.store_local(scrut_slot, scrut_val)?;

        let lbl_end = self.alloc_label();
        let want = expr_ty != VmType::Unit;
        let res_val = want.then(|| self.alloc_val_regs(expr_ty));
        let mut wrote_res = false;
        let mut dangling_fail_label = None;

        let arm_count = em.arms.len();
        for (arm_idx, arm) in em.arms.iter().enumerate() {
            let is_last_arm = arm_idx + 1 == arm_count;
            let binding_slots = self.alloc_pat_binding_slots(&arm.pat, scrut_ty)?;

            let skip_test = is_last_arm && pat_is_irrefutable_simple(&arm.pat);
            let lbl_next_arm = if skip_test {
                self.bind_unconditional_pat(&arm.pat, scrut_slot, &binding_slots)?;
                None
            } else {
                let lbl_arm_body = self.alloc_label();
                let lbl_fail = self.alloc_label();
                self.emit_pat_test(
                    &arm.pat,
                    scrut_slot,
                    scrut_ty,
                    lbl_arm_body,
                    lbl_fail,
                    &binding_slots,
                )?;
                self.emit(IrInstr::LabelDef(lbl_arm_body));
                Some(lbl_fail)
            };

            self.scopes.push(HashMap::new());
            self.bind_pat_slots_in_scope(&binding_slots);
            let arm_val = self.lower_expr(&arm.body)?;
            self.scopes.pop();

            if let Some(rv) = res_val {
                if !expr_definitely_diverges(&arm.body) {
                    let casted =
                        self.cast_val_if_needed(arm_val, self.types.expr_ty(&arm.body)?, expr_ty)?;
                    self.move_val(rv, casted)?;
                    wrote_res = true;
                }
            }
            self.emit(IrInstr::Jump { target: lbl_end });
            if let Some(lbl_fail) = lbl_next_arm {
                if is_last_arm {
                    dangling_fail_label = Some(lbl_fail);
                } else {
                    self.emit(IrInstr::LabelDef(lbl_fail));
                }
            }
        }

        if let Some(lbl_fail) = dangling_fail_label {
            self.emit(IrInstr::LabelDef(lbl_fail));
            if let Some(rv) = res_val {
                let dummy = self.emit_dummy_val(expr_ty);
                self.move_val(rv, dummy)?;
                wrote_res = true;
            }
        }

        self.emit(IrInstr::LabelDef(lbl_end));
        if wrote_res {
            if let Some(rv) = res_val {
                return Ok(rv);
            }
        }
        Ok(self.emit_dummy_val(expr_ty))
    }

    fn lower_lit(&mut self, lit: &Lit, ty: VmType) -> Result<Reg, UnsupportedReason> {
        Ok(self.emit_const(lit_to_word(lit, ty)?))
    }

    fn lower_negated_int_lit(
        &mut self,
        li: &syn::LitInt,
        ty: VmType,
    ) -> Result<Reg, UnsupportedReason> {
        let neg_str = format!("-{}", li.base10_digits());
        let parsed = neg_str
            .parse::<i128>()
            .map_err(|_| UnsupportedReason("negated integer literal out of range".to_string()))?;
        Ok(self.emit_const(normalize_word(parsed as i64 as u64, ty)))
    }
}

fn lit_to_word(lit: &Lit, ty: VmType) -> Result<u64, UnsupportedReason> {
    match lit {
        Lit::Bool(lb) => Ok(u64::from(lb.value)),
        Lit::Char(lc) => Ok(lc.value() as u32 as u64),
        Lit::Byte(lb) => Ok(lb.value() as u64),
        Lit::Int(li) => {
            let digits = li.base10_digits();
            if digits.starts_with('-') {
                let parsed = digits
                    .parse::<i128>()
                    .map_err(|_| UnsupportedReason("integer literal overflow".to_string()))?;
                Ok(normalize_word(parsed as i64 as u64, ty))
            } else {
                let raw = digits
                    .parse::<u128>()
                    .map_err(|_| UnsupportedReason("integer literal exceeds u128".to_string()))?;
                Ok(normalize_word(raw as u64, ty))
            }
        }
        _ => Err(UnsupportedReason("unsupported literal".to_string())),
    }
}

fn collect_pat_binding_types(
    pat: &Pat,
    scrut_ty: VmType,
    out: &mut HashMap<String, VmType>,
) -> Result<(), UnsupportedReason> {
    match pat {
        Pat::Wild(_) | Pat::Lit(_) | Pat::Path(_) => Ok(()),
        Pat::Tuple(pt) if pt.elems.is_empty() => Ok(()),
        Pat::Paren(p) => collect_pat_binding_types(&p.pat, scrut_ty, out),
        Pat::Ident(pi) => {
            let name = pi.ident.to_string();
            if name == "None" && pi.mutability.is_none() {
                return Ok(());
            }
            if let Some(&existing) = out.get(&name) {
                if existing != scrut_ty {
                    return Err(UnsupportedReason(format!(
                        "inconsistent binding type for `{name}` in pattern"
                    )));
                }
            } else {
                out.insert(name, scrut_ty);
            }
            Ok(())
        }
        Pat::TupleStruct(pts) => {
            let Some((kind, _)) = parse_variant_path(&pts.path)? else {
                return Err(UnsupportedReason(
                    "unsupported tuple struct pattern".to_string(),
                ));
            };
            if kind == VariantKind::OptionNone || pts.elems.len() != 1 {
                return Err(UnsupportedReason(
                    "variant pattern expects single payload pattern".to_string(),
                ));
            }
            let inner_ty = match (kind, scrut_ty) {
                (VariantKind::OptionSome, VmType::Option(s)) => s.to_vm_type(),
                (VariantKind::ResultOk, VmType::Result(ok_s, _)) => ok_s.to_vm_type(),
                (VariantKind::ResultErr, VmType::Result(_, err_s)) => err_s.to_vm_type(),
                _ => {
                    return Err(UnsupportedReason(format!(
                        "variant pattern {kind:?} mismatches type {scrut_ty:?}"
                    )));
                }
            };
            collect_pat_binding_types(&pts.elems[0], inner_ty, out)
        }
        Pat::Or(po) => {
            for case in &po.cases {
                collect_pat_binding_types(case, scrut_ty, out)?;
            }
            Ok(())
        }
        _ => Err(UnsupportedReason(
            "unsupported pattern in lowering".to_string(),
        )),
    }
}

fn pat_is_irrefutable_simple(pat: &Pat) -> bool {
    match pat {
        Pat::Wild(_) => true,
        Pat::Tuple(pt) if pt.elems.is_empty() => true,
        Pat::Paren(p) => pat_is_irrefutable_simple(&p.pat),
        Pat::Ident(pi) => {
            let name = pi.ident.to_string();
            !(name == "None" && pi.mutability.is_none())
        }
        _ => false,
    }
}

fn normalize_word(raw: u64, ty: VmType) -> u64 {
    match ty {
        VmType::Bool => u64::from((raw & 1) != 0),
        VmType::U8 => raw & 0xFF,
        VmType::I8 => (raw as i8) as i64 as u64,
        VmType::U16 => raw & 0xFFFF,
        VmType::I16 => (raw as i16) as i64 as u64,
        VmType::U32 | VmType::Char => raw & 0xFFFF_FFFF,
        VmType::I32 => (raw as i32) as i64 as u64,
        _ => raw,
    }
}

fn unwrap_int_lit(expr: &Expr) -> Option<&syn::LitInt> {
    match expr {
        Expr::Paren(p) => unwrap_int_lit(&p.expr),
        Expr::Group(g) => unwrap_int_lit(&g.expr),
        Expr::Lit(el) => match &el.lit {
            Lit::Int(li) => Some(li),
            _ => None,
        },
        _ => None,
    }
}

fn extract_local_name(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pi) => Some(pi.ident.to_string()),
        Pat::Type(pt) => extract_local_name(&pt.pat),
        _ => None,
    }
}

fn extract_ident_name(expr: &Expr) -> Result<String, UnsupportedReason> {
    match expr {
        Expr::Paren(p) => extract_ident_name(&p.expr),
        Expr::Path(ep) if ep.qself.is_none() && ep.path.segments.len() == 1 => {
            Ok(ep.path.segments[0].ident.to_string())
        }
        _ => Err(UnsupportedReason("expected identifier".to_string())),
    }
}

fn eval_assoc_int_const(path: &syn::Path) -> Option<u64> {
    let _ty = parse_assoc_int_const_type(path)?;
    let ty_name = path.segments[0].ident.to_string();
    let const_name = path.segments[1].ident.to_string();
    match (ty_name.as_str(), const_name.as_str()) {
        ("i8", "MIN") => Some(i8::MIN as i64 as u64),
        ("i8", "MAX") => Some(i8::MAX as i64 as u64),
        ("i8", "BITS") | ("u8", "BITS") => Some(8),
        ("u8", "MIN") => Some(0),
        ("u8", "MAX") => Some(u8::MAX as u64),
        ("i16", "MIN") => Some(i16::MIN as i64 as u64),
        ("i16", "MAX") => Some(i16::MAX as i64 as u64),
        ("i16", "BITS") | ("u16", "BITS") => Some(16),
        ("u16", "MIN") => Some(0),
        ("u16", "MAX") => Some(u16::MAX as u64),
        ("i32", "MIN") => Some(i32::MIN as i64 as u64),
        ("i32", "MAX") => Some(i32::MAX as i64 as u64),
        ("i32", "BITS") | ("u32", "BITS") => Some(32),
        ("u32", "MIN") => Some(0),
        ("u32", "MAX") => Some(u32::MAX as u64),
        ("i64", "MIN") => Some(i64::MIN as u64),
        ("i64", "MAX") => Some(i64::MAX as u64),
        ("i64", "BITS") | ("u64", "BITS") => Some(64),
        ("u64", "MIN") => Some(0),
        ("u64", "MAX") => Some(u64::MAX),
        _ => None,
    }
}

fn compound_assign_op(op: &BinOp) -> Option<IrBinOp> {
    match op {
        BinOp::AddAssign(_) => Some(IrBinOp::Add),
        BinOp::SubAssign(_) => Some(IrBinOp::Sub),
        BinOp::MulAssign(_) => Some(IrBinOp::Mul),
        BinOp::DivAssign(_) => Some(IrBinOp::Div),
        BinOp::RemAssign(_) => Some(IrBinOp::Mod),
        BinOp::BitAndAssign(_) => Some(IrBinOp::BitAnd),
        BinOp::BitOrAssign(_) => Some(IrBinOp::BitOr),
        BinOp::BitXorAssign(_) => Some(IrBinOp::BitXor),
        BinOp::ShlAssign(_) => Some(IrBinOp::Shl),
        BinOp::ShrAssign(_) => Some(IrBinOp::Shr),
        _ => None,
    }
}

fn cmp_op_kind(op: &BinOp) -> Option<IrCmpOp> {
    match op {
        BinOp::Eq(_) => Some(IrCmpOp::Eq),
        BinOp::Ne(_) => Some(IrCmpOp::Ne),
        BinOp::Lt(_) => Some(IrCmpOp::Lt),
        BinOp::Le(_) => Some(IrCmpOp::Le),
        BinOp::Gt(_) => Some(IrCmpOp::Gt),
        BinOp::Ge(_) => Some(IrCmpOp::Ge),
        _ => None,
    }
}

fn regular_bin_op(op: &BinOp) -> Option<IrBinOp> {
    match op {
        BinOp::Add(_) => Some(IrBinOp::Add),
        BinOp::Sub(_) => Some(IrBinOp::Sub),
        BinOp::Mul(_) => Some(IrBinOp::Mul),
        BinOp::Div(_) => Some(IrBinOp::Div),
        BinOp::Rem(_) => Some(IrBinOp::Mod),
        BinOp::BitAnd(_) => Some(IrBinOp::BitAnd),
        BinOp::BitOr(_) => Some(IrBinOp::BitOr),
        BinOp::BitXor(_) => Some(IrBinOp::BitXor),
        BinOp::Shl(_) => Some(IrBinOp::Shl),
        BinOp::Shr(_) => Some(IrBinOp::Shr),
        _ => None,
    }
}

pub fn lower_fn_to_ir(
    func: &ItemFn,
    types: &ResolvedTypes,
    _file_sigs: &FileFnSigMap,
    _current_mod: &[String],
    max_locals: u8,
) -> Result<IrFunction, UnsupportedReason> {
    lower_sig_and_block(&func.sig, &func.block, types, max_locals)
}

pub fn lower_impl_fn_to_ir(
    func: &ImplItemFn,
    types: &ResolvedTypes,
    _file_sigs: &FileFnSigMap,
    _current_mod: &[String],
    max_locals: u8,
) -> Result<IrFunction, UnsupportedReason> {
    lower_sig_and_block(&func.sig, &func.block, types, max_locals)
}

fn lower_sig_and_block(
    sig: &Signature,
    block: &Block,
    types: &ResolvedTypes,
    max_locals: u8,
) -> Result<IrFunction, UnsupportedReason> {
    let mut root_scope = HashMap::new();
    let mut params = Vec::new();
    let mut next_local = 0u8;

    for (name, ty) in &types.param_types {
        params.push(ParamBinding {
            name: name.clone(),
            ty: *ty,
        });
        if ty.is_tagged_enum() {
            if next_local.saturating_add(1) >= max_locals {
                return Err(UnsupportedReason(
                    "too many params for max_locals".to_string(),
                ));
            }
            root_scope.insert(
                name.clone(),
                LocalSlot::Pair {
                    tag_slot: next_local,
                    payload_slot: next_local + 1,
                },
            );
            next_local += 2;
        } else if ty.is_word_value() {
            if next_local >= max_locals {
                return Err(UnsupportedReason(
                    "too many params for max_locals".to_string(),
                ));
            }
            root_scope.insert(name.clone(), LocalSlot::Word(next_local));
            next_local += 1;
        } else if let Some(&slice_idx) = types.slice_indices.get(name) {
            root_scope.insert(name.clone(), LocalSlot::ReadOnlySlice(slice_idx));
        }
    }

    let mut lowerer = AstLowerer {
        types,
        scopes: vec![root_scope],
        next_local,
        max_locals,
        next_reg: 0,
        next_label: 0,
        loop_stack: Vec::new(),
        host_calls: Vec::new(),
        host_call_dedup: HashMap::new(),
        instrs: Vec::new(),
        ret_type: types.ret_type,
    };

    let want_ret = types.ret_type != VmType::Unit;
    let diverges = block_definitely_diverges(block);
    let tail_val = lowerer.lower_block(block, want_ret && !diverges)?;
    if diverges {
        // Unreachable fallback return keeps register allocation and static CFG balanced.
        let fallback = want_ret.then(|| lowerer.emit_dummy_val(types.ret_type));
        lowerer.emit_return_val(fallback)?;
    } else if want_ret {
        let val = tail_val.ok_or_else(|| {
            UnsupportedReason("missing tail value for non-unit function".to_string())
        })?;
        lowerer.emit_return_val(Some(val))?;
    } else {
        lowerer.emit(IrInstr::Return(None));
    }

    Ok(IrFunction {
        name: sig.ident.to_string(),
        params,
        ret_type: types.ret_type,
        named_locals_count: lowerer.next_local as usize,
        host_calls: lowerer.host_calls,
        reg_count: lowerer.next_reg as usize,
        body: lowerer.instrs,
    })
}
