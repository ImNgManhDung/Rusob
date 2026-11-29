use obf_config::ObfConfig;
use obf_parser::{
    collect_pat_idents, has_obf_flag, is_runtime_guard_or_reserved, is_test_ctx_attrs,
    is_valid_guard_ident_in_file, item_impl_type_ident, runtime_guard_ident_for, ObfError, ObfPass,
    PassContext,
};
use rand::Rng;
use std::collections::HashMap;
use syn::visit_mut::{self, VisitMut};
use syn::{
    Attribute, BinOp, Expr, ExprAssign, ExprBinary, ExprCall, ExprCast, ExprClosure, ExprIf,
    ExprIndex, ExprMatch, ExprMethodCall, ExprParen, ExprRepeat, ExprReturn, ExprUnary, FnArg,
    ImplItemFn, ItemConst, ItemFn, ItemMod, ItemStatic, Lit, Pat, ReturnType, Stmt, Type,
    TypeArray, UnOp,
};

#[derive(Debug, Default)]
pub struct NumericPass;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IntRepr {
    Fixed {
        bits: u32,
        signed: bool,
        suffix: &'static str,
    },
    PtrSize {
        signed: bool,
        suffix: &'static str,
    },
}

impl IntRepr {
    fn from_suffix(s: &str) -> Option<Self> {
        match s {
            "u8" => Some(Self::Fixed {
                bits: 8,
                signed: false,
                suffix: "u8",
            }),
            "i8" => Some(Self::Fixed {
                bits: 8,
                signed: true,
                suffix: "i8",
            }),
            "u16" => Some(Self::Fixed {
                bits: 16,
                signed: false,
                suffix: "u16",
            }),
            "i16" => Some(Self::Fixed {
                bits: 16,
                signed: true,
                suffix: "i16",
            }),
            "u32" => Some(Self::Fixed {
                bits: 32,
                signed: false,
                suffix: "u32",
            }),
            "i32" => Some(Self::Fixed {
                bits: 32,
                signed: true,
                suffix: "i32",
            }),
            "u64" => Some(Self::Fixed {
                bits: 64,
                signed: false,
                suffix: "u64",
            }),
            "i64" => Some(Self::Fixed {
                bits: 64,
                signed: true,
                suffix: "i64",
            }),
            "usize" => Some(Self::PtrSize {
                signed: false,
                suffix: "usize",
            }),
            "isize" => Some(Self::PtrSize {
                signed: true,
                suffix: "isize",
            }),
            _ => None,
        }
    }

    fn from_type(ty: &Type) -> Option<Self> {
        if let Type::Path(tp) = ty {
            if tp.qself.is_none() && tp.path.segments.len() == 1 {
                let ident = tp.path.segments[0].ident.to_string();
                return Self::from_suffix(&ident);
            }
        }
        None
    }

    fn suffix_str(self) -> &'static str {
        match self {
            Self::Fixed { suffix, .. } | Self::PtrSize { suffix, .. } => suffix,
        }
    }

    fn unsigned_suffix(bits: u32) -> &'static str {
        match bits {
            8 => "u8",
            16 => "u16",
            32 => "u32",
            _ => "u64",
        }
    }

    fn mask_for_bits(bits: u32) -> u64 {
        if bits >= 64 {
            u64::MAX
        } else {
            (1u64 << bits) - 1
        }
    }

    fn format_bits(self, bits_val: u64) -> String {
        match self {
            Self::Fixed {
                bits,
                signed: false,
                suffix,
            } => {
                let masked = bits_val & Self::mask_for_bits(bits);
                format!("0x{masked:x}{suffix}")
            }
            Self::Fixed {
                bits,
                signed: true,
                suffix,
            } => {
                let masked = bits_val & Self::mask_for_bits(bits);
                let sign_bit = 1u64 << (bits - 1);
                if (masked & sign_bit) == 0 {
                    format!("0x{masked:x}{suffix}")
                } else {
                    let u_suf = Self::unsigned_suffix(bits);
                    format!("(0x{masked:x}{u_suf} as {suffix})")
                }
            }
            Self::PtrSize { suffix, .. } => format!("0x{bits_val:x}{suffix}"),
        }
    }
}

/// Computes the exact multiplicative inverse of an odd integer `a` modulo `2^bits`
/// via 6-step Hensel lifting (`inv = inv * (2 - a * inv)` mod `2^W`), valid for `8, 16, 32, 64`.
pub fn odd_inverse(a: u64, bits: u32) -> u64 {
    obf_parser::odd_inverse(a, bits)
}

fn float_type_from_type(ty: &Type) -> Option<&'static str> {
    if let Type::Path(tp) = ty {
        if tp.qself.is_none() && tp.path.segments.len() == 1 {
            let ident = tp.path.segments[0].ident.to_string();
            return match ident.as_str() {
                "f32" => Some("f32"),
                "f64" => Some("f64"),
                _ => None,
            };
        }
    }
    None
}

fn format_mba_xor(a: &str, b: &str, ty: &str, variant: u8) -> String {
    match variant % 4 {
        0 => format!("({a}.wrapping_add({b})).wrapping_sub(({a} & {b}).wrapping_mul(2{ty}))"),
        1 => format!("({a} | {b}).wrapping_sub({a} & {b})"),
        2 => format!("(({a} | {b}) & !({a} & {b}))"),
        _ => format!(
            "(({a} & {b}).wrapping_add({a} | {b})).wrapping_sub(({a} & {b}).wrapping_mul(2{ty}))"
        ),
    }
}

struct NumericVisitor<'a, 'b> {
    ctx: &'a mut PassContext<'b>,
    in_const_context: bool,
    in_shared_ref: bool,
    active_in_scope: bool,
    force_numeric_in_scope: bool,
    rewritten_count: usize,
    in_test_scope: bool,
    in_fast_scope: bool,
    no_shield_coupling: bool,
    mod_depth: usize,
    guard_ident: String,
    has_valid_guard: bool,
    expected_ty: Option<IntRepr>,
    fn_return_ty: Option<IntRepr>,
    var_types: HashMap<String, Option<IntRepr>>,
    expected_float_ty: Option<&'static str>,
    fn_return_float_ty: Option<&'static str>,
    var_float_types: HashMap<String, Option<&'static str>>,
}

impl<'a, 'b> NumericVisitor<'a, 'b> {
    fn should_transform(&mut self) -> bool {
        if !self.force_numeric_in_scope
            && self
                .ctx
                .config
                .budget
                .max_numeric_per_file
                .is_some_and(|cap| self.rewritten_count >= cap)
        {
            return false;
        }
        let pct = self.ctx.config.numeric.threshold_pct.min(100);
        if pct == 0 {
            return false;
        }
        if pct >= 100 {
            return true;
        }
        self.ctx.rng.gen_range(0..100) < pct
    }

    fn is_bypassed(&self) -> bool {
        self.in_const_context || !self.active_in_scope || self.in_test_scope || self.in_fast_scope
    }

    fn guard_call_expr(&self) -> Option<String> {
        if !self.ctx.config.runtime_shield.key_coupling
            || !self.has_valid_guard
            || self.in_test_scope
            || self.in_fast_scope
            || self.no_shield_coupling
            || self.in_shared_ref
        {
            return None;
        }
        Some(format!(
            "{}{}()",
            "super::".repeat(self.mod_depth),
            self.guard_ident
        ))
    }

    fn infer_expr_int_type(&self, expr: &Expr) -> Option<IntRepr> {
        match expr {
            Expr::Lit(el) => {
                if let Lit::Int(li) = &el.lit {
                    IntRepr::from_suffix(li.suffix())
                } else {
                    None
                }
            }
            Expr::Path(ep) if ep.qself.is_none() => ep
                .path
                .get_ident()
                .and_then(|id| self.var_types.get(&id.to_string()).copied().flatten()),
            Expr::Cast(ExprCast { ty, .. }) => IntRepr::from_type(ty),
            Expr::Paren(ExprParen { expr, .. }) => self.infer_expr_int_type(expr),
            Expr::Unary(ExprUnary {
                op: UnOp::Neg(_) | UnOp::Not(_),
                expr,
                ..
            }) => self.infer_expr_int_type(expr),
            Expr::Binary(ExprBinary {
                op:
                    BinOp::Add(_)
                    | BinOp::Sub(_)
                    | BinOp::Mul(_)
                    | BinOp::Div(_)
                    | BinOp::Rem(_)
                    | BinOp::BitAnd(_)
                    | BinOp::BitOr(_)
                    | BinOp::BitXor(_),
                left,
                right,
                ..
            }) => self
                .infer_expr_int_type(left)
                .or_else(|| self.infer_expr_int_type(right)),
            Expr::MethodCall(mc) if is_same_type_int_ret_method(&mc.method.to_string()) => {
                self.infer_expr_int_type(&mc.receiver)
            }
            _ => None,
        }
    }

    fn infer_expr_float_type(&self, expr: &Expr) -> Option<&'static str> {
        match expr {
            Expr::Lit(el) => {
                if let Lit::Float(lf) = &el.lit {
                    match lf.suffix() {
                        "f32" => Some("f32"),
                        "f64" => Some("f64"),
                        _ => None,
                    }
                } else {
                    None
                }
            }
            Expr::Path(ep) if ep.qself.is_none() => ep
                .path
                .get_ident()
                .and_then(|id| self.var_float_types.get(&id.to_string()).copied().flatten()),
            Expr::Cast(ExprCast { ty, .. }) => float_type_from_type(ty),
            Expr::Paren(ExprParen { expr, .. }) => self.infer_expr_float_type(expr),
            Expr::Unary(ExprUnary {
                op: UnOp::Neg(_),
                expr,
                ..
            }) => self.infer_expr_float_type(expr),
            Expr::Binary(ExprBinary {
                op: BinOp::Add(_) | BinOp::Sub(_) | BinOp::Mul(_) | BinOp::Div(_) | BinOp::Rem(_),
                left,
                right,
                ..
            }) => self
                .infer_expr_float_type(left)
                .or_else(|| self.infer_expr_float_type(right)),
            _ => None,
        }
    }

    fn is_int_like_expr(&self, expr: &Expr) -> bool {
        if self.infer_expr_int_type(expr).is_some() {
            return true;
        }
        match expr {
            Expr::Lit(el) => matches!(el.lit, Lit::Int(_)),
            Expr::Paren(ExprParen { expr, .. }) => self.is_int_like_expr(expr),
            Expr::Unary(ExprUnary {
                op: UnOp::Neg(_) | UnOp::Not(_),
                expr,
                ..
            }) => self.is_int_like_expr(expr),
            Expr::Binary(ExprBinary {
                op:
                    BinOp::Add(_)
                    | BinOp::Sub(_)
                    | BinOp::Mul(_)
                    | BinOp::Div(_)
                    | BinOp::Rem(_)
                    | BinOp::BitAnd(_)
                    | BinOp::BitOr(_)
                    | BinOp::BitXor(_),
                left,
                right,
                ..
            }) => self.is_int_like_expr(left) && self.is_int_like_expr(right),
            _ => false,
        }
    }

    fn is_float_like_expr(&self, expr: &Expr) -> bool {
        if self.infer_expr_float_type(expr).is_some() {
            return true;
        }
        match expr {
            Expr::Lit(el) => matches!(el.lit, Lit::Float(_)),
            Expr::Paren(ExprParen { expr, .. }) => self.is_float_like_expr(expr),
            Expr::Unary(ExprUnary {
                op: UnOp::Neg(_),
                expr,
                ..
            }) => self.is_float_like_expr(expr),
            Expr::Binary(ExprBinary {
                op: BinOp::Add(_) | BinOp::Sub(_) | BinOp::Mul(_) | BinOp::Div(_) | BinOp::Rem(_),
                left,
                right,
                ..
            }) => self.is_float_like_expr(left) && self.is_float_like_expr(right),
            _ => false,
        }
    }

    fn gen_odd_and_bias(&mut self, bits: u32) -> (u64, u64, u64, u64) {
        let mask = IntRepr::mask_for_bits(bits);
        let odd_a: u64 = match bits {
            8 => ((self.ctx.rng.gen_range(1u64..=127) << 1) | 1) & 0xFF,
            16 => ((self.ctx.rng.gen_range(1u64..=0x7FFF) << 1) | 1) & 0xFFFF,
            32 => ((self.ctx.rng.gen_range(1u64..=0x7FFF_FFFF) << 1) | 1) & 0xFFFF_FFFF,
            _ => self.ctx.rng.gen::<u64>() | 1,
        };
        let inv_a = odd_inverse(odd_a, bits);
        let max_const: u64 = match bits {
            8 => 0xFF,
            16 => 0xFFFF,
            32 => 0xFFFF_FFFF,
            _ => u64::MAX,
        };
        let bias: u64 = self.ctx.rng.gen_range(1u64..=max_const) & mask;
        let m1: u64 = self.ctx.rng.gen_range(1u64..=max_const) & mask;
        (odd_a, inv_a, bias, m1)
    }

    fn build_fixed_mba(&mut self, val_bits: u64, repr: IntRepr, bits: u32, depth: usize) -> String {
        let mask = IntRepr::mask_for_bits(bits);
        let val_m = val_bits & mask;
        let ty = repr.suffix_str();
        let max_mask: u64 = match bits {
            8 => 0xFF,
            16 => 0xFFFF,
            32 => 0xFFFF_FFFF,
            _ => u64::MAX,
        };

        if self.in_shared_ref {
            let m1: u64 = self.ctx.rng.gen_range(1..=max_mask) & mask;
            let m2: u64 = self.ctx.rng.gen_range(1..=max_mask) & mask;
            let enc = (val_m ^ m1 ^ m2) & mask;
            let comb = (m1 ^ m2) & mask;
            let e_lit = repr.format_bits(enc);
            let m1_lit = repr.format_bits(m1);
            let m2_lit = repr.format_bits(m2);
            let c_lit = repr.format_bits(comb);
            return if depth == 1 {
                let e1 = (val_m ^ m1) & mask;
                format!("({} ^ {})", repr.format_bits(e1), m1_lit)
            } else {
                format!("((({e_lit} ^ {m1_lit}) ^ {m2_lit}) | ({c_lit} ^ {c_lit}))")
            };
        }

        if depth == 1 {
            let m1: u64 = self.ctx.rng.gen_range(1..=max_mask) & mask;
            let enc = (val_m ^ m1) & mask;
            return format!(
                "(::core::hint::black_box({}) ^ {})",
                repr.format_bits(enc),
                repr.format_bits(m1)
            );
        }

        let guard_xor = self
            .guard_call_expr()
            .map(|g| format!(" ^ ({g} as {ty})"))
            .unwrap_or_default();

        let (odd_a1, inv_a1, bias1, m1) = self.gen_odd_and_bias(bits);
        let p1 = self.ctx.rng.gen_range(1u64..=max_mask) & mask;
        let p2 = (m1 ^ p1) & mask;
        let s1 = (val_m ^ m1) & mask;
        let s2 = (s1.wrapping_mul(odd_a1).wrapping_add(bias1)) & mask;

        let stealth = self.ctx.config.rename.stealth_names;
        let (n_r, n_m, n_s1, n_s2, n_s3, n_m1, n_m2) = if stealth {
            ("v_r", "v_m", "v_s1", "v_s2", "v_s3", "v_m1", "v_m2")
        } else {
            (
                "__obf_r", "__obf_m", "__obf_s1", "__obf_s2", "__obf_s3", "__obf_m1", "__obf_m2",
            )
        };
        let xor_v1: u8 = self.ctx.rng.gen_range(0..4);

        if depth == 2 {
            let enc_lit = repr.format_bits(s2);
            let b1_lit = repr.format_bits(bias1);
            let inv1_lit = repr.format_bits(inv_a1);
            let p1_lit = repr.format_bits(p1);
            let p2_lit = repr.format_bits(p2);
            let xor_expr = format_mba_xor(n_r, n_m, ty, xor_v1);
            return format!(
                "({{ let {n_r}: {ty} = ::core::hint::black_box({enc_lit}).wrapping_sub({b1_lit}).wrapping_mul({inv1_lit}); let {n_m}: {ty} = ::core::hint::black_box({p1_lit}) ^ ({p2_lit}{guard_xor}); {xor_expr} }})"
            );
        }

        // depth >= 3: two-layer invertible modular ring + dual non-linear MBA XOR identities
        let (odd_a2, inv_a2, bias2, m2) = self.gen_odd_and_bias(bits);
        let s3 = (s2 ^ m2) & mask;
        let enc = (s3.wrapping_mul(odd_a2).wrapping_add(bias2)) & mask;

        let enc_lit = repr.format_bits(enc);
        let b2_lit = repr.format_bits(bias2);
        let inv2_lit = repr.format_bits(inv_a2);
        let m2_lit = repr.format_bits(m2);
        let b1_lit = repr.format_bits(bias1);
        let inv1_lit = repr.format_bits(inv_a1);
        let p1_lit = repr.format_bits(p1);
        let p2_lit = repr.format_bits(p2);
        let xor_v2: u8 = self.ctx.rng.gen_range(0..4);
        let xor_expr_outer = format_mba_xor(n_s3, n_m2, ty, xor_v2);
        let xor_expr_inner = format_mba_xor(n_s1, n_m1, ty, xor_v1);

        format!(
            "({{ let {n_s3}: {ty} = ::core::hint::black_box({enc_lit}).wrapping_sub({b2_lit}).wrapping_mul({inv2_lit}); let {n_m2}: {ty} = ::core::hint::black_box({m2_lit}); let {n_s2}: {ty} = {xor_expr_outer}; let {n_s1}: {ty} = {n_s2}.wrapping_sub({b1_lit}).wrapping_mul({inv1_lit}); let {n_m1}: {ty} = ::core::hint::black_box({p1_lit}) ^ ({p2_lit}{guard_xor}); {xor_expr_inner} }})"
        )
    }

    fn build_ptr_size_mba(&mut self, val: u64, repr: IntRepr, depth: usize) -> String {
        let ty = repr.suffix_str();
        if !self.in_shared_ref && depth >= 2 && val <= 0x3FFF_FFFF {
            let inner = self.build_fixed_mba(
                val,
                IntRepr::Fixed {
                    bits: 32,
                    signed: false,
                    suffix: "u32",
                },
                32,
                depth,
            );
            return format!("(({inner}) as {ty})");
        }

        let m1: u64 = self.ctx.rng.gen_range(1..=0x7FFF);
        let m2: u64 = self.ctx.rng.gen_range(1..=0x7FFF);

        if self.in_shared_ref {
            return if depth == 1 {
                let enc = val ^ m1;
                format!("((0x{enc:x}{ty}) ^ (0x{m1:x}{ty}))")
            } else {
                let enc = val ^ m1 ^ m2;
                let comb = m1 ^ m2;
                format!(
                    "(((0x{enc:x}{ty}) ^ (0x{m1:x}{ty})) ^ (0x{m2:x}{ty}) ^ ((0x{comb:x}{ty}) ^ (0x{comb:x}{ty})))"
                )
            };
        }

        if depth == 1 {
            let enc = val ^ m1;
            return format!("(::core::hint::black_box(0x{enc:x}{ty}) ^ (0x{m1:x}{ty}))");
        }

        let guard_xor = self
            .guard_call_expr()
            .map(|g| format!(" ^ ({g} as {ty})"))
            .unwrap_or_default();

        // Bitwidth-independent identities so 32-bit and 64-bit targets never disagree.
        // Keep bias addition strictly bounded when val <= 0x3FFF_FFFF so enc < i32::MAX on all targets.
        let s1 = val ^ m1;
        let bias1: u64 = if val <= 0x3FFF_FFFF {
            self.ctx.rng.gen_range(0x4000..=0x7FFF)
        } else {
            0
        };

        let stealth = self.ctx.config.rename.stealth_names;
        let (n_r, n_m, n_s1, n_s2, n_m1, n_m2) = if stealth {
            ("v_r", "v_m", "v_s1", "v_s2", "v_m1", "v_m2")
        } else {
            (
                "__obf_r", "__obf_m", "__obf_s1", "__obf_s2", "__obf_m1", "__obf_m2",
            )
        };
        let xor_v1: u8 = self.ctx.rng.gen_range(0..4);

        if depth == 2 {
            let enc = s1 + bias1;
            let xor_expr = format_mba_xor(n_r, n_m, ty, xor_v1);
            return format!(
                "({{ let {n_r}: {ty} = ::core::hint::black_box(0x{enc:x}{ty}).wrapping_sub(0x{bias1:x}{ty}); let {n_m}: {ty} = ::core::hint::black_box(0x{m1:x}{ty}){guard_xor}; {xor_expr} }})"
            );
        }

        let s2 = s1 ^ m2;
        let bias2: u64 = if val <= 0x3FFF_FFFF {
            self.ctx.rng.gen_range(1..=0x3FFF)
        } else {
            0
        };
        let enc = s2 + bias1 - bias2;
        let xor_v2: u8 = self.ctx.rng.gen_range(0..4);
        let xor_expr_outer = format_mba_xor(n_s2, n_m2, ty, xor_v2);
        let xor_expr_inner = format_mba_xor(n_s1, n_m1, ty, xor_v1);
        format!(
            "({{ let {n_s2}: {ty} = ::core::hint::black_box(0x{enc:x}{ty}).wrapping_add(0x{bias2:x}{ty}).wrapping_sub(0x{bias1:x}{ty}); let {n_m2}: {ty} = ::core::hint::black_box(0x{m2:x}{ty}); let {n_s1}: {ty} = {xor_expr_outer}; let {n_m1}: {ty} = ::core::hint::black_box(0x{m1:x}{ty}){guard_xor}; {xor_expr_inner} }})"
        )
    }

    fn build_unknown_unsuffixed_mba(&mut self, val: u64, depth: usize) -> Option<String> {
        if val > 0x3FFF_FFFF {
            return None;
        }
        let max_mask: u64 = if val <= 0xFF { 0x7F } else { 0x7FFF };
        let m1: u64 = self.ctx.rng.gen_range(1..=max_mask);

        if self.in_shared_ref {
            let enc = val ^ m1;
            return Some(format!("((0x{enc:x}) ^ (0x{m1:x}))"));
        }
        if depth == 1 {
            let enc = val ^ m1;
            return Some(format!("(::core::hint::black_box(0x{enc:x}) ^ (0x{m1:x}))"));
        }
        if val <= 63 {
            let m_small: u64 = self.ctx.rng.gen_range(1..=63);
            let enc = val ^ m_small;
            return Some(format!(
                "((::core::hint::black_box(0x{enc:x}) + (0x{m_small:x})) - (2 * (::core::hint::black_box(0x{enc:x}) & (0x{m_small:x}))))"
            ));
        }
        let enc = val ^ m1;
        Some(format!(
            "((::core::hint::black_box(0x{enc:x}) | (0x{m1:x})) - (::core::hint::black_box(0x{enc:x}) & (0x{m1:x})))"
        ))
    }
    fn visit_fn_like_mut(
        &mut self,
        attrs: &[Attribute],
        sig: &syn::Signature,
        block: &mut syn::Block,
    ) {
        let fn_name = sig.ident.to_string();
        if sig.constness.is_some()
            || has_obf_flag(attrs, "skip")
            || self.ctx.symbols.vm_exec_fns.contains(&fn_name)
            || is_runtime_guard_or_reserved(
                &fn_name,
                self.ctx.config.general.seed,
                &self.ctx.current_file,
                self.ctx.config.rename.stealth_names,
            )
        {
            return;
        }
        let prev_active = self.active_in_scope;
        let prev_force = self.force_numeric_in_scope;
        let prev_test = self.in_test_scope;
        let prev_fast = self.in_fast_scope;
        let prev_no_coupling = self.no_shield_coupling;
        let prev_ret_ty = self.fn_return_ty;
        let prev_expected = self.expected_ty.take();
        let prev_vars = self.var_types.clone();
        let prev_ret_float = self.fn_return_float_ty;
        let prev_expected_float = self.expected_float_ty.take();
        let prev_float_vars = self.var_float_types.clone();

        if is_test_ctx_attrs(attrs) {
            self.in_test_scope = true;
        }
        if has_obf_flag(attrs, "fast") {
            self.in_fast_scope = true;
        }
        if has_obf_flag(attrs, "no_shield_coupling")
            || self
                .ctx
                .symbols
                .no_shield_coupling_items
                .contains(&sig.ident.to_string())
        {
            self.no_shield_coupling = true;
        }
        let has_attr = has_obf_flag(attrs, "numeric");
        self.active_in_scope = prev_active || has_attr;
        self.force_numeric_in_scope = prev_force || has_attr;

        self.var_types.clear();
        self.var_float_types.clear();
        for arg in &sig.inputs {
            if let FnArg::Typed(pt) = arg {
                if let Pat::Ident(pi) = pt.pat.as_ref() {
                    if pi.by_ref.is_none() {
                        self.var_types
                            .insert(pi.ident.to_string(), IntRepr::from_type(&pt.ty));
                        self.var_float_types
                            .insert(pi.ident.to_string(), float_type_from_type(&pt.ty));
                    }
                }
            }
        }
        self.fn_return_ty = if sig.asyncness.is_none() {
            match &sig.output {
                ReturnType::Type(_, ty) => IntRepr::from_type(ty),
                ReturnType::Default => None,
            }
        } else {
            None
        };
        self.fn_return_float_ty = if sig.asyncness.is_none() {
            match &sig.output {
                ReturnType::Type(_, ty) => float_type_from_type(ty),
                ReturnType::Default => None,
            }
        } else {
            None
        };

        self.expected_ty = self.fn_return_ty;
        self.expected_float_ty = self.fn_return_float_ty;
        self.visit_block_mut(block);

        self.var_float_types = prev_float_vars;
        self.expected_float_ty = prev_expected_float;
        self.fn_return_float_ty = prev_ret_float;
        self.var_types = prev_vars;
        self.expected_ty = prev_expected;
        self.fn_return_ty = prev_ret_ty;
        self.no_shield_coupling = prev_no_coupling;
        self.in_fast_scope = prev_fast;
        self.in_test_scope = prev_test;
        self.force_numeric_in_scope = prev_force;
        self.active_in_scope = prev_active;
    }
}

fn is_same_type_int_arg_method(name: &str) -> bool {
    matches!(
        name,
        "wrapping_add"
            | "wrapping_sub"
            | "wrapping_mul"
            | "saturating_add"
            | "saturating_sub"
            | "saturating_mul"
            | "checked_add"
            | "checked_sub"
            | "checked_mul"
            | "overflowing_add"
            | "overflowing_sub"
            | "overflowing_mul"
    )
}

fn is_same_type_int_ret_method(name: &str) -> bool {
    matches!(
        name,
        "wrapping_add"
            | "wrapping_sub"
            | "wrapping_mul"
            | "saturating_add"
            | "saturating_sub"
            | "saturating_mul"
    )
}

fn collect_expr_let_idents(expr: &Expr, out: &mut Vec<String>) {
    match expr {
        Expr::Let(el) => {
            collect_pat_idents(&el.pat, out);
            collect_expr_let_idents(&el.expr, out);
        }
        Expr::Binary(eb) => {
            collect_expr_let_idents(&eb.left, out);
            collect_expr_let_idents(&eb.right, out);
        }
        Expr::Paren(ep) => collect_expr_let_idents(&ep.expr, out),
        Expr::Group(eg) => collect_expr_let_idents(&eg.expr, out),
        _ => {}
    }
}

fn is_internal_obf_callee(
    expr: &Expr,
    guard_ident: &str,
    vm_exec_fns: &std::collections::HashSet<String>,
) -> bool {
    let mut cur = expr;
    while let Expr::Paren(p) = cur {
        cur = &p.expr;
    }
    if let Expr::Path(ep) = cur {
        return ep.path.segments.last().is_some_and(|seg| {
            let ident = seg.ident.to_string();
            ident == guard_ident
                || ident.starts_with("__obf_")
                || ident.starts_with("_vm_core_exec_")
                || vm_exec_fns.contains(&ident)
        });
    }
    false
}

fn is_const_promotable_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(_) => true,
        Expr::Path(ep) => {
            ep.qself.is_none()
                && ep.path.segments.last().is_some_and(|seg| {
                    seg.ident
                        .to_string()
                        .chars()
                        .next()
                        .is_some_and(|ch| ch.is_ascii_uppercase())
                })
        }
        Expr::Paren(p) => is_const_promotable_expr(&p.expr),
        Expr::Group(g) => is_const_promotable_expr(&g.expr),
        Expr::Reference(r) => is_const_promotable_expr(&r.expr),
        Expr::Unary(u) => is_const_promotable_expr(&u.expr),
        Expr::Cast(c) => is_const_promotable_expr(&c.expr),
        Expr::Array(a) => a.elems.iter().all(is_const_promotable_expr),
        Expr::Repeat(r) => is_const_promotable_expr(&r.expr) && is_const_promotable_expr(&r.len),
        Expr::Index(idx) => {
            is_const_promotable_expr(&idx.expr)
                && matches!(&*idx.index, Expr::Range(_) | Expr::Lit(_))
        }
        Expr::Tuple(t) => t.elems.iter().all(is_const_promotable_expr),
        Expr::Struct(s) => {
            s.fields.iter().all(|f| is_const_promotable_expr(&f.expr))
                && s.rest.as_ref().is_none_or(|r| is_const_promotable_expr(r))
        }
        Expr::Binary(b) => is_const_promotable_expr(&b.left) && is_const_promotable_expr(&b.right),
        Expr::Call(c) => {
            let is_ctor_like = if let Expr::Path(ep) = c.func.as_ref() {
                ep.qself.is_none()
                    && ep.path.segments.last().is_some_and(|seg| {
                        seg.ident
                            .to_string()
                            .chars()
                            .next()
                            .is_some_and(|ch| ch.is_ascii_uppercase())
                    })
            } else {
                false
            };
            is_ctor_like && c.args.iter().all(is_const_promotable_expr)
        }
        _ => false,
    }
}

impl<'a, 'b> VisitMut for NumericVisitor<'a, 'b> {
    fn visit_attribute_mut(&mut self, _node: &mut Attribute) {}

    fn visit_item_const_mut(&mut self, node: &mut ItemConst) {
        let prev = self.in_const_context;
        self.in_const_context = true;
        visit_mut::visit_item_const_mut(self, node);
        self.in_const_context = prev;
    }

    fn visit_item_static_mut(&mut self, node: &mut ItemStatic) {
        let prev = self.in_const_context;
        self.in_const_context = true;
        visit_mut::visit_item_static_mut(self, node);
        self.in_const_context = prev;
    }

    fn visit_impl_item_const_mut(&mut self, _node: &mut syn::ImplItemConst) {}

    fn visit_trait_item_const_mut(&mut self, _node: &mut syn::TraitItemConst) {}

    fn visit_expr_const_mut(&mut self, _node: &mut syn::ExprConst) {}

    fn visit_item_enum_mut(&mut self, _node: &mut syn::ItemEnum) {}

    fn visit_generic_argument_mut(&mut self, node: &mut syn::GenericArgument) {
        if let syn::GenericArgument::Const(_) = node {
            return;
        }
        visit_mut::visit_generic_argument_mut(self, node);
    }

    fn visit_item_mod_mut(&mut self, node: &mut ItemMod) {
        if node.content.is_some() {
            if has_obf_flag(&node.attrs, "skip") || node.ident.to_string().starts_with("__obf_") {
                return;
            }
            let prev_active = self.active_in_scope;
            let prev_force = self.force_numeric_in_scope;
            let prev_test = self.in_test_scope;
            let prev_fast = self.in_fast_scope;
            let prev_no_coupling = self.no_shield_coupling;
            if has_obf_flag(&node.attrs, "numeric") {
                self.active_in_scope = true;
                self.force_numeric_in_scope = true;
            }
            if is_test_ctx_attrs(&node.attrs) {
                self.in_test_scope = true;
            }
            if has_obf_flag(&node.attrs, "fast") {
                self.in_fast_scope = true;
            }
            if has_obf_flag(&node.attrs, "no_shield_coupling") {
                self.no_shield_coupling = true;
            }
            self.mod_depth += 1;
            visit_mut::visit_item_mod_mut(self, node);
            self.mod_depth -= 1;
            self.no_shield_coupling = prev_no_coupling;
            self.in_fast_scope = prev_fast;
            self.in_test_scope = prev_test;
            self.force_numeric_in_scope = prev_force;
            self.active_in_scope = prev_active;
        }
    }

    fn visit_item_impl_mut(&mut self, node: &mut syn::ItemImpl) {
        if has_obf_flag(&node.attrs, "skip") {
            return;
        }
        let prev_active = self.active_in_scope;
        let prev_force = self.force_numeric_in_scope;
        let prev_test = self.in_test_scope;
        let prev_fast = self.in_fast_scope;
        let prev_no_coupling = self.no_shield_coupling;
        if has_obf_flag(&node.attrs, "numeric") {
            self.active_in_scope = true;
            self.force_numeric_in_scope = true;
        }
        if is_test_ctx_attrs(&node.attrs) {
            self.in_test_scope = true;
        }
        if has_obf_flag(&node.attrs, "fast") {
            self.in_fast_scope = true;
        }
        let type_uncoupled = item_impl_type_ident(node)
            .is_some_and(|id| self.ctx.symbols.no_shield_coupling_items.contains(&id));
        if has_obf_flag(&node.attrs, "no_shield_coupling") || type_uncoupled {
            self.no_shield_coupling = true;
        }
        visit_mut::visit_item_impl_mut(self, node);
        self.no_shield_coupling = prev_no_coupling;
        self.in_fast_scope = prev_fast;
        self.in_test_scope = prev_test;
        self.force_numeric_in_scope = prev_force;
        self.active_in_scope = prev_active;
    }

    fn visit_item_fn_mut(&mut self, node: &mut ItemFn) {
        self.visit_fn_like_mut(&node.attrs, &node.sig, &mut node.block);
    }

    fn visit_impl_item_fn_mut(&mut self, node: &mut ImplItemFn) {
        self.visit_fn_like_mut(&node.attrs, &node.sig, &mut node.block);
    }

    fn visit_trait_item_fn_mut(&mut self, node: &mut syn::TraitItemFn) {
        if let Some(ref mut block) = node.default {
            self.visit_fn_like_mut(&node.attrs, &node.sig, block);
        }
    }

    fn visit_expr_async_mut(&mut self, node: &mut syn::ExprAsync) {
        let prev_ret = self.fn_return_ty.take();
        let prev_expected = self.expected_ty.take();
        let prev_ret_f = self.fn_return_float_ty.take();
        let prev_expected_f = self.expected_float_ty.take();
        self.visit_block_mut(&mut node.block);
        self.expected_float_ty = prev_expected_f;
        self.fn_return_float_ty = prev_ret_f;
        self.expected_ty = prev_expected;
        self.fn_return_ty = prev_ret;
    }

    fn visit_expr_for_loop_mut(&mut self, node: &mut syn::ExprForLoop) {
        let outer = self.expected_ty.take();
        let outer_f = self.expected_float_ty.take();
        self.expected_ty = None;
        self.expected_float_ty = None;
        self.visit_expr_mut(&mut node.expr);
        let prev_vars = self.var_types.clone();
        let prev_f_vars = self.var_float_types.clone();
        let mut bound = Vec::new();
        collect_pat_idents(&node.pat, &mut bound);
        for name in bound {
            self.var_types.insert(name.clone(), None);
            self.var_float_types.insert(name, None);
        }
        self.expected_ty = None;
        self.expected_float_ty = None;
        self.visit_block_mut(&mut node.body);
        self.var_float_types = prev_f_vars;
        self.var_types = prev_vars;
        self.expected_float_ty = outer_f;
        self.expected_ty = outer;
    }

    fn visit_expr_while_mut(&mut self, node: &mut syn::ExprWhile) {
        let outer = self.expected_ty.take();
        let outer_f = self.expected_float_ty.take();
        self.expected_ty = None;
        self.expected_float_ty = None;
        self.visit_expr_mut(&mut node.cond);
        let prev_vars = self.var_types.clone();
        let prev_f_vars = self.var_float_types.clone();
        let mut bound = Vec::new();
        collect_expr_let_idents(&node.cond, &mut bound);
        for name in bound {
            self.var_types.insert(name.clone(), None);
            self.var_float_types.insert(name, None);
        }
        self.expected_ty = None;
        self.expected_float_ty = None;
        self.visit_block_mut(&mut node.body);
        self.var_float_types = prev_f_vars;
        self.var_types = prev_vars;
        self.expected_float_ty = outer_f;
        self.expected_ty = outer;
    }

    fn visit_block_mut(&mut self, block: &mut syn::Block) {
        let prev_vars = self.var_types.clone();
        let prev_f_vars = self.var_float_types.clone();
        let outer_expected = self.expected_ty.take();
        let outer_expected_f = self.expected_float_ty.take();
        let len = block.stmts.len();
        for (idx, stmt) in block.stmts.iter_mut().enumerate() {
            let is_tail_expr = idx + 1 == len && matches!(stmt, Stmt::Expr(_, None));
            match stmt {
                Stmt::Local(local) => {
                    let (local_expected, local_expected_f) = if let Pat::Type(pt) = &local.pat {
                        (IntRepr::from_type(&pt.ty), float_type_from_type(&pt.ty))
                    } else {
                        (None, None)
                    };
                    if let Some(init) = &mut local.init {
                        self.expected_ty = local_expected;
                        self.expected_float_ty = local_expected_f;
                        self.visit_expr_mut(&mut init.expr);
                        if let Some((_, diverge)) = &mut init.diverge {
                            self.expected_ty = None;
                            self.expected_float_ty = None;
                            self.visit_expr_mut(diverge);
                        }
                    }
                    let mut bound = Vec::new();
                    collect_pat_idents(&local.pat, &mut bound);
                    for name in bound {
                        self.var_types.insert(name.clone(), None);
                        self.var_float_types.insert(name, None);
                    }
                    if let Pat::Type(pt) = &local.pat {
                        if let Pat::Ident(pi) = pt.pat.as_ref() {
                            if pi.by_ref.is_none() {
                                self.var_types
                                    .insert(pi.ident.to_string(), IntRepr::from_type(&pt.ty));
                                self.var_float_types
                                    .insert(pi.ident.to_string(), float_type_from_type(&pt.ty));
                            }
                        }
                    }
                }
                Stmt::Expr(expr, _) => {
                    self.expected_ty = if is_tail_expr { outer_expected } else { None };
                    self.expected_float_ty = if is_tail_expr { outer_expected_f } else { None };
                    self.visit_expr_mut(expr);
                }
                Stmt::Item(item) => {
                    self.expected_ty = None;
                    self.expected_float_ty = None;
                    self.visit_item_mut(item);
                }
                Stmt::Macro(mac) => {
                    self.expected_ty = None;
                    self.expected_float_ty = None;
                    self.visit_stmt_macro_mut(mac);
                }
            }
        }
        self.expected_float_ty = outer_expected_f;
        self.expected_ty = outer_expected;
        self.var_float_types = prev_f_vars;
        self.var_types = prev_vars;
    }

    fn visit_type_array_mut(&mut self, node: &mut TypeArray) {
        let prev = self.in_const_context;
        self.in_const_context = true;
        visit_mut::visit_type_array_mut(self, node);
        self.in_const_context = prev;
    }

    fn visit_expr_repeat_mut(&mut self, node: &mut ExprRepeat) {
        self.expected_ty = None;
        self.expected_float_ty = None;
        self.visit_expr_mut(&mut node.expr);
    }

    fn visit_expr_index_mut(&mut self, node: &mut ExprIndex) {
        self.expected_ty = None;
        self.expected_float_ty = None;
        self.visit_expr_mut(&mut node.expr);
        self.expected_ty = None;
        self.expected_float_ty = None;
        self.visit_expr_mut(&mut node.index);
    }

    fn visit_expr_reference_mut(&mut self, node: &mut syn::ExprReference) {
        let prev = self.in_shared_ref;
        if node.mutability.is_none() {
            self.in_shared_ref = is_const_promotable_expr(&node.expr);
        }
        self.expected_ty = None;
        self.expected_float_ty = None;
        visit_mut::visit_expr_reference_mut(self, node);
        self.in_shared_ref = prev;
    }

    fn visit_expr_return_mut(&mut self, node: &mut ExprReturn) {
        let prev = self.expected_ty.take();
        let prev_f = self.expected_float_ty.take();
        if let Some(expr) = &mut node.expr {
            self.expected_ty = self.fn_return_ty;
            self.expected_float_ty = self.fn_return_float_ty;
            self.visit_expr_mut(expr);
        }
        self.expected_float_ty = prev_f;
        self.expected_ty = prev;
    }

    fn visit_expr_closure_mut(&mut self, node: &mut ExprClosure) {
        let prev_ret = self.fn_return_ty.take();
        let prev_expected = self.expected_ty.take();
        let prev_vars = self.var_types.clone();
        let prev_ret_f = self.fn_return_float_ty.take();
        let prev_expected_f = self.expected_float_ty.take();
        let prev_f_vars = self.var_float_types.clone();
        for pat in &node.inputs {
            let mut bound = Vec::new();
            collect_pat_idents(pat, &mut bound);
            for name in bound {
                self.var_types.insert(name.clone(), None);
                self.var_float_types.insert(name, None);
            }
            if let Pat::Type(pt) = pat {
                if let Pat::Ident(pi) = pt.pat.as_ref() {
                    self.var_types
                        .insert(pi.ident.to_string(), IntRepr::from_type(&pt.ty));
                    self.var_float_types
                        .insert(pi.ident.to_string(), float_type_from_type(&pt.ty));
                }
            }
        }
        if let ReturnType::Type(_, ty) = &node.output {
            self.fn_return_ty = IntRepr::from_type(ty);
            self.fn_return_float_ty = float_type_from_type(ty);
        }
        self.expected_ty = self.fn_return_ty;
        self.expected_float_ty = self.fn_return_float_ty;
        self.visit_expr_mut(&mut node.body);
        self.var_float_types = prev_f_vars;
        self.expected_float_ty = prev_expected_f;
        self.fn_return_float_ty = prev_ret_f;
        self.var_types = prev_vars;
        self.expected_ty = prev_expected;
        self.fn_return_ty = prev_ret;
    }

    fn visit_expr_if_mut(&mut self, node: &mut ExprIf) {
        let outer = self.expected_ty.take();
        let outer_f = self.expected_float_ty.take();
        self.expected_ty = None;
        self.expected_float_ty = None;
        self.visit_expr_mut(&mut node.cond);
        let prev_vars = self.var_types.clone();
        let prev_f_vars = self.var_float_types.clone();
        let mut bound = Vec::new();
        collect_expr_let_idents(&node.cond, &mut bound);
        for name in bound {
            self.var_types.insert(name.clone(), None);
            self.var_float_types.insert(name, None);
        }
        self.expected_ty = outer;
        self.expected_float_ty = outer_f;
        self.visit_block_mut(&mut node.then_branch);
        self.var_float_types = prev_f_vars;
        self.var_types = prev_vars;
        if let Some((_, else_expr)) = &mut node.else_branch {
            self.expected_ty = outer;
            self.expected_float_ty = outer_f;
            self.visit_expr_mut(else_expr);
        }
        self.expected_float_ty = outer_f;
        self.expected_ty = outer;
    }

    fn visit_expr_match_mut(&mut self, node: &mut ExprMatch) {
        let outer = self.expected_ty.take();
        let outer_f = self.expected_float_ty.take();
        self.expected_ty = None;
        self.expected_float_ty = None;
        self.visit_expr_mut(&mut node.expr);
        for arm in &mut node.arms {
            let prev_vars = self.var_types.clone();
            let prev_f_vars = self.var_float_types.clone();
            let mut bound = Vec::new();
            collect_pat_idents(&arm.pat, &mut bound);
            for name in bound {
                self.var_types.insert(name.clone(), None);
                self.var_float_types.insert(name, None);
            }
            if let Some((_, guard)) = &mut arm.guard {
                self.expected_ty = None;
                self.expected_float_ty = None;
                self.visit_expr_mut(guard);
            }
            self.expected_ty = outer;
            self.expected_float_ty = outer_f;
            self.visit_expr_mut(&mut arm.body);
            self.var_float_types = prev_f_vars;
            self.var_types = prev_vars;
        }
        self.expected_float_ty = outer_f;
        self.expected_ty = outer;
    }

    fn visit_expr_paren_mut(&mut self, node: &mut ExprParen) {
        self.visit_expr_mut(&mut node.expr);
    }

    fn visit_expr_cast_mut(&mut self, node: &mut ExprCast) {
        self.expected_ty = None;
        self.expected_float_ty = None;
        self.visit_expr_mut(&mut node.expr);
    }

    fn visit_expr_assign_mut(&mut self, node: &mut ExprAssign) {
        let lhs_ty = self.infer_expr_int_type(&node.left);
        let lhs_float = self.infer_expr_float_type(&node.left);
        self.expected_ty = None;
        self.expected_float_ty = None;
        self.visit_expr_mut(&mut node.left);
        self.expected_ty = lhs_ty;
        self.expected_float_ty = lhs_float;
        self.visit_expr_mut(&mut node.right);
        self.expected_float_ty = None;
        self.expected_ty = None;
    }

    fn visit_expr_binary_mut(&mut self, node: &mut ExprBinary) {
        let outer = self.expected_ty.take();
        let outer_f = self.expected_float_ty.take();
        match node.op {
            BinOp::Add(_)
            | BinOp::Sub(_)
            | BinOp::Mul(_)
            | BinOp::Div(_)
            | BinOp::Rem(_)
            | BinOp::BitAnd(_)
            | BinOp::BitOr(_)
            | BinOp::BitXor(_) => {
                let lhs_ty = self.infer_expr_int_type(&node.left);
                let rhs_ty = self.infer_expr_int_type(&node.right);
                let lhs_f = self.infer_expr_float_type(&node.left);
                let rhs_f = self.infer_expr_float_type(&node.right);
                let rhs_int_like = rhs_ty.is_some() || self.is_int_like_expr(&node.right);
                let lhs_int_like = lhs_ty.is_some() || self.is_int_like_expr(&node.left);
                let rhs_float_like = rhs_f.is_some() || self.is_float_like_expr(&node.right);
                let lhs_float_like = lhs_f.is_some() || self.is_float_like_expr(&node.left);
                self.expected_ty = rhs_ty.or_else(|| rhs_int_like.then_some(outer).flatten());
                self.expected_float_ty =
                    rhs_f.or_else(|| rhs_float_like.then_some(outer_f).flatten());
                self.visit_expr_mut(&mut node.left);
                self.expected_ty = lhs_ty.or_else(|| lhs_int_like.then_some(outer).flatten());
                self.expected_float_ty =
                    lhs_f.or_else(|| lhs_float_like.then_some(outer_f).flatten());
                self.visit_expr_mut(&mut node.right);
            }
            BinOp::Eq(_)
            | BinOp::Ne(_)
            | BinOp::Lt(_)
            | BinOp::Le(_)
            | BinOp::Gt(_)
            | BinOp::Ge(_) => {
                let lhs_ty = self.infer_expr_int_type(&node.left);
                let rhs_ty = self.infer_expr_int_type(&node.right);
                let lhs_f = self.infer_expr_float_type(&node.left);
                let rhs_f = self.infer_expr_float_type(&node.right);
                self.expected_ty = rhs_ty;
                self.expected_float_ty = rhs_f;
                self.visit_expr_mut(&mut node.left);
                self.expected_ty = lhs_ty;
                self.expected_float_ty = lhs_f;
                self.visit_expr_mut(&mut node.right);
            }
            BinOp::AddAssign(_)
            | BinOp::SubAssign(_)
            | BinOp::MulAssign(_)
            | BinOp::DivAssign(_)
            | BinOp::RemAssign(_)
            | BinOp::BitAndAssign(_)
            | BinOp::BitOrAssign(_)
            | BinOp::BitXorAssign(_) => {
                let lhs_ty = self.infer_expr_int_type(&node.left);
                let lhs_f = self.infer_expr_float_type(&node.left);
                self.expected_ty = None;
                self.expected_float_ty = None;
                self.visit_expr_mut(&mut node.left);
                self.expected_ty = lhs_ty;
                self.expected_float_ty = lhs_f;
                self.visit_expr_mut(&mut node.right);
            }
            _ => {
                self.expected_ty = None;
                self.expected_float_ty = None;
                self.visit_expr_mut(&mut node.left);
                self.expected_ty = None;
                self.expected_float_ty = None;
                self.visit_expr_mut(&mut node.right);
            }
        }
        self.expected_float_ty = None;
        self.expected_ty = None;
    }

    fn visit_expr_call_mut(&mut self, node: &mut ExprCall) {
        self.expected_ty = None;
        self.expected_float_ty = None;
        if is_internal_obf_callee(&node.func, &self.guard_ident, &self.ctx.symbols.vm_exec_fns) {
            return;
        }
        self.visit_expr_mut(&mut node.func);
        for arg in &mut node.args {
            self.expected_ty = None;
            self.expected_float_ty = None;
            self.visit_expr_mut(arg);
        }
        self.expected_float_ty = None;
        self.expected_ty = None;
    }

    fn visit_expr_method_call_mut(&mut self, node: &mut ExprMethodCall) {
        let outer = self.expected_ty.take();
        self.expected_float_ty = None;
        let recv_ty = self.infer_expr_int_type(&node.receiver);
        let method_name = node.method.to_string();
        let is_same_arg = is_same_type_int_arg_method(&method_name) && node.args.len() == 1;
        let is_same_ret = is_same_type_int_ret_method(&method_name) && node.args.len() == 1;
        self.expected_ty = None;
        self.expected_float_ty = None;
        self.visit_expr_mut(&mut node.receiver);
        for (i, arg) in node.args.iter_mut().enumerate() {
            self.expected_ty = if is_same_arg && i == 0 {
                if is_same_ret {
                    recv_ty.or(outer)
                } else {
                    recv_ty
                }
            } else {
                None
            };
            self.expected_float_ty = None;
            self.visit_expr_mut(arg);
        }
        self.expected_float_ty = None;
        self.expected_ty = None;
    }

    fn visit_pat_mut(&mut self, _node: &mut Pat) {}

    fn visit_expr_mut(&mut self, expr: &mut Expr) {
        if self.is_bypassed() {
            return;
        }

        if let Expr::Unary(ExprUnary {
            op: UnOp::Neg(_),
            expr: inner,
            ..
        }) = expr
        {
            if let Expr::Lit(expr_lit) = inner.as_ref() {
                if let Lit::Int(lit_int) = &expr_lit.lit {
                    let suffix = lit_int.suffix();
                    let repr_opt = if !suffix.is_empty() {
                        IntRepr::from_suffix(suffix)
                    } else {
                        self.expected_ty
                    };
                    match repr_opt {
                        Some(
                            repr @ IntRepr::Fixed {
                                bits, signed: true, ..
                            },
                        ) => {
                            if !self.in_shared_ref {
                                if let Ok(mag) = lit_int.base10_parse::<u64>() {
                                    let max_mag = 1u64 << (bits - 1);
                                    if mag <= max_mag && self.should_transform() {
                                        let val_bits =
                                            mag.wrapping_neg() & IntRepr::mask_for_bits(bits);
                                        let depth = self.ctx.config.numeric.mba_depth.clamp(1, 3);
                                        let expr_str =
                                            self.build_fixed_mba(val_bits, repr, bits, depth);
                                        match syn::parse_str::<Expr>(&expr_str) {
                                            Ok(new_expr) => {
                                                *expr = new_expr;
                                                self.rewritten_count += 1;
                                                return;
                                            }
                                            Err(e) => {
                                                debug_assert!(false, "numeric failed to parse neg fixed expr `{expr_str}`: {e}");
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        Some(repr @ IntRepr::PtrSize { signed: true, .. })
                            if !self.in_shared_ref =>
                        {
                            if let Ok(mag) = lit_int.base10_parse::<u64>() {
                                if mag <= 0x3FFF_FFFF && self.should_transform() {
                                    let depth = self.ctx.config.numeric.mba_depth.clamp(1, 3);
                                    let expr_str = format!(
                                        "({}).wrapping_neg()",
                                        self.build_ptr_size_mba(mag, repr, depth)
                                    );
                                    match syn::parse_str::<Expr>(&expr_str) {
                                        Ok(new_expr) => {
                                            *expr = new_expr;
                                            self.rewritten_count += 1;
                                            return;
                                        }
                                        Err(e) => {
                                            debug_assert!(false, "numeric failed to parse neg ptrsize expr `{expr_str}`: {e}");
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                    return;
                }
            }
        }

        if let Expr::Lit(expr_lit) = expr {
            match &expr_lit.lit {
                Lit::Int(lit_int) => {
                    let suffix = lit_int.suffix();
                    if matches!(
                        suffix,
                        "" | "i8"
                            | "u8"
                            | "i16"
                            | "u16"
                            | "i32"
                            | "u32"
                            | "i64"
                            | "u64"
                            | "usize"
                            | "isize"
                    ) {
                        let repr_opt = if !suffix.is_empty() {
                            IntRepr::from_suffix(suffix)
                        } else {
                            self.expected_ty
                        };
                        if let Ok(val) = lit_int.base10_parse::<u64>() {
                            let depth = self.ctx.config.numeric.mba_depth.clamp(1, 3);
                            let expr_str = match repr_opt {
                                Some(repr @ IntRepr::Fixed { bits, signed, .. }) => {
                                    let fits = if signed {
                                        val <= ((1u64 << (bits - 1)) - 1)
                                    } else {
                                        val <= IntRepr::mask_for_bits(bits)
                                    };
                                    if fits && self.should_transform() {
                                        Some(self.build_fixed_mba(val, repr, bits, depth))
                                    } else {
                                        None
                                    }
                                }
                                Some(repr @ IntRepr::PtrSize { .. }) => {
                                    if self.should_transform() {
                                        Some(self.build_ptr_size_mba(val, repr, depth))
                                    } else {
                                        None
                                    }
                                }
                                None => {
                                    if val <= 0x3FFF_FFFF && self.should_transform() {
                                        self.build_unknown_unsuffixed_mba(val, depth)
                                    } else {
                                        None
                                    }
                                }
                            };
                            if let Some(src) = expr_str {
                                match syn::parse_str::<Expr>(&src) {
                                    Ok(new_expr) => {
                                        *expr = new_expr;
                                        self.rewritten_count += 1;
                                        return;
                                    }
                                    Err(e) => {
                                        debug_assert!(
                                            false,
                                            "numeric failed to parse int expr `{src}`: {e}"
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                Lit::Float(lit_float) => {
                    let suffix = lit_float.suffix();
                    let eff_float = match suffix {
                        "f32" => Some("f32"),
                        "f64" => Some("f64"),
                        "" => self.expected_float_ty,
                        _ => None,
                    };
                    let depth = self.ctx.config.numeric.mba_depth.clamp(1, 3);
                    match eff_float {
                        Some("f32") if !self.in_shared_ref => {
                            if let Ok(val) = lit_float.base10_parse::<f32>() {
                                if self.should_transform() {
                                    let mba = self.build_fixed_mba(
                                        val.to_bits() as u64,
                                        IntRepr::Fixed {
                                            bits: 32,
                                            signed: false,
                                            suffix: "u32",
                                        },
                                        32,
                                        depth,
                                    );
                                    let expr_str = format!("f32::from_bits({mba})");
                                    match syn::parse_str::<Expr>(&expr_str) {
                                        Ok(new_expr) => {
                                            *expr = new_expr;
                                            self.rewritten_count += 1;
                                            return;
                                        }
                                        Err(e) => {
                                            debug_assert!(false, "numeric failed to parse f32 expr `{expr_str}`: {e}");
                                        }
                                    }
                                }
                            }
                        }
                        Some("f64") if !self.in_shared_ref => {
                            if let Ok(val) = lit_float.base10_parse::<f64>() {
                                if self.should_transform() {
                                    let mba = self.build_fixed_mba(
                                        val.to_bits(),
                                        IntRepr::Fixed {
                                            bits: 64,
                                            signed: false,
                                            suffix: "u64",
                                        },
                                        64,
                                        depth,
                                    );
                                    let expr_str = format!("f64::from_bits({mba})");
                                    match syn::parse_str::<Expr>(&expr_str) {
                                        Ok(new_expr) => {
                                            *expr = new_expr;
                                            self.rewritten_count += 1;
                                            return;
                                        }
                                        Err(e) => {
                                            debug_assert!(false, "numeric failed to parse f64 expr `{expr_str}`: {e}");
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
            return;
        }

        // Prevent outer `expected_ty` / `expected_float_ty` from leaking into children of structural
        // expressions (calls, tuples, arrays, struct literals, etc.) unless handled explicitly above.
        if !matches!(
            expr,
            Expr::Binary(_)
                | Expr::Assign(_)
                | Expr::If(_)
                | Expr::Match(_)
                | Expr::Block(_)
                | Expr::Paren(_)
                | Expr::MethodCall(_)
                | Expr::Return(_)
                | Expr::Closure(_)
        ) {
            if !matches!(
                expr,
                Expr::Unary(ExprUnary {
                    op: UnOp::Not(_) | UnOp::Neg(_),
                    ..
                })
            ) {
                self.expected_ty = None;
            }
            if !matches!(
                expr,
                Expr::Unary(ExprUnary {
                    op: UnOp::Neg(_),
                    ..
                })
            ) {
                self.expected_float_ty = None;
            }
        }

        visit_mut::visit_expr_mut(self, expr);
    }
}

impl ObfPass for NumericPass {
    fn name(&self) -> &'static str {
        "numeric"
    }

    fn enabled(&self, cfg: &ObfConfig) -> bool {
        cfg.numeric.enabled
    }

    fn obf_attr_flag(&self) -> Option<&'static str> {
        Some("numeric")
    }

    fn run(&self, file: &mut syn::File, ctx: &mut PassContext) -> Result<(), ObfError> {
        if has_obf_flag(&file.attrs, "skip") {
            return Ok(());
        }
        let globally_enabled = ctx.config.numeric.enabled;
        let guard_ident = runtime_guard_ident_for(
            ctx.config.general.seed,
            &ctx.current_file,
            ctx.config.rename.stealth_names,
        );
        let has_valid_guard = is_valid_guard_ident_in_file(file, &guard_ident);
        let file_fast = has_obf_flag(&file.attrs, "fast");
        let file_no_coupling = has_obf_flag(&file.attrs, "no_shield_coupling");

        let mut visitor = NumericVisitor {
            ctx,
            in_const_context: false,
            in_shared_ref: false,
            active_in_scope: globally_enabled,
            force_numeric_in_scope: has_obf_flag(&file.attrs, "numeric"),
            rewritten_count: 0,
            in_test_scope: false,
            in_fast_scope: file_fast,
            no_shield_coupling: file_no_coupling,
            mod_depth: 0,
            guard_ident,
            has_valid_guard,
            expected_ty: None,
            fn_return_ty: None,
            var_types: HashMap::new(),
            expected_float_ty: None,
            fn_return_float_ty: None,
            var_float_types: HashMap::new(),
        };
        visitor.visit_file_mut(file);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use obf_codegen::generate_rust_code;
    use obf_config::LevelPreset;
    use obf_mapping::MappingStore;
    use obf_parser::{parse_rust_file, resolve_symbols};

    #[test]
    fn test_numeric_pass_obfuscates_integer_and_float_literals_in_expr() {
        let src = r#"
pub fn get_magic() -> i32 {
    let x: i32 = 1337;
    let ratio: f64 = 2.5f64;
    let _ = ratio;
    x + 42
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(99));
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        NumericPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(!code.contains("= 1337;"));
        assert!(!code.contains("= 2.5f64;"));
        assert!(code.contains('^'));
        assert!(code.contains("0x"));
    }

    #[test]
    fn test_numeric_pass_preserves_u8_i8_range_and_skips_attributes() {
        let src = r#"
#[doc = "12345"]
pub fn byte_bounds() -> u8 {
    let a: u8 = 100;
    let b: u8 = 250;
    a.wrapping_add(b)
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(42));
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        NumericPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        // Any hex literal generated for u8 values (100, 250) must be <= 0xff (2 digits max)
        for token in code.split(|c: char| !c.is_alphanumeric() && c != '_') {
            if let Some(hex) = token.strip_prefix("0x") {
                let hex_digits = hex.trim_end_matches("u8").trim_end_matches("i8");
                let val = u64::from_str_radix(hex_digits, 16).unwrap();
                assert!(
                    val <= 0xFF,
                    "Generated mask/value 0x{hex} ({val}) overflows u8"
                );
            }
        }
    }

    #[test]
    fn test_numeric_pass_is_no_std_compatible() {
        let src = r#"
#![no_std]
pub fn calc(x: i32) -> i32 {
    let a: i32 = 1337;
    let b: f64 = 2.5f64;
    let _ = b;
    x + a
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(77));
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx =
            PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs").with_no_std(true);

        NumericPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(
            !code.contains("::std::"),
            "numeric pass must emit ::core:: rather than ::std:::\n{code}"
        );
        assert!(code.contains("::core::hint::black_box"));
    }

    #[test]
    fn test_numeric_mba_depth_1_uses_black_box_except_shared_ref() {
        let src = r#"
pub fn depth_one(x: i32) -> i32 {
    let y: i32 = 42;
    let r: &i32 = &7;
    x + y + *r
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::Medium, Some(11));
        cfg.numeric.mba_depth = 1;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        NumericPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(
            code.contains("::core::hint::black_box"),
            "depth 1 must wrap literal operand in black_box:\n{code}"
        );
        let r_line = code.lines().find(|l| l.contains("let r:")).unwrap();
        assert!(
            !r_line.contains("black_box"),
            "shared ref constant must not call black_box to preserve static promotion:\n{code}"
        );
    }

    #[test]
    fn test_numeric_mba_depth_2_and_3_use_nonlinear_modular_ring_and_usize_safe_identities() {
        let src = r#"
pub fn ring_math(a: u8, b: i8, c: i64, d: u64, u: usize, s: isize) -> u64 {
    let v0: u8 = 0u8;
    let v1: i8 = -1i8;
    let v2: i8 = -128i8;
    let v3: i64 = 0x7fff_ffff_ffff_ffffi64;
    let v4: u64 = 0xffff_ffff_ffff_ffffu64;
    let v5: usize = 12345usize;
    let v6: isize = 777isize;
    (a as u64)
        .wrapping_add(v0 as u64)
        .wrapping_add((b as i64 + v1 as i64 + v2 as i64) as u64)
        .wrapping_add((c + v3) as u64)
        .wrapping_add(d ^ v4)
        .wrapping_add((u + v5) as u64)
        .wrapping_add((s + v6) as u64)
}
"#;
        for depth in [2usize, 3usize] {
            let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(42));
            cfg.numeric.mba_depth = depth;
            cfg.runtime_shield.key_coupling = false;
            let mut ast = parse_rust_file(src).unwrap();
            let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
            let mut mapping = MappingStore::new(cfg.general.seed);
            let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

            NumericPass.run(&mut ast, &mut ctx).unwrap();
            let code = generate_rust_code(&ast);

            assert!(
                code.contains("wrapping_mul"),
                "depth {depth} must emit modular wrapping_mul:\n{code}"
            );
            assert!(
                code.contains("wrapping_sub") && code.contains("wrapping_add"),
                "depth {depth} must emit wrapping_add/wrapping_sub:\n{code}"
            );
            assert!(
                !code.contains("0x7fffffffffffffffi64") && !code.contains("0xffffffffffffffffu64"),
                "depth {depth} must obfuscate MAX edge literals too:\n{code}"
            );
        }
    }

    #[test]
    fn test_numeric_respects_fast_and_test_ctx_and_guard_coupling() {
        let guard_ident = obf_parser::runtime_guard_ident_for(42, "src/lib.rs", true);
        let src = format!(
            r#"
pub(crate) fn {guard_ident}() -> u64 {{
    0u64
}}

pub fn coupled(x: u64) -> u64 {{
    x.wrapping_add(12345u64)
}}

#[obf(no_shield_coupling)]
pub fn uncoupled(x: u64) -> u64 {{
    x.wrapping_add(67890u64)
}}

#[obf(fast)]
pub fn hot_loop(x: i32) -> i32 {{
    let k: i32 = 1337;
    x + k
}}

mod inner {{
    pub fn nested(x: u32) -> u32 {{
        x.wrapping_add(555u32)
    }}
}}

#[cfg(test)]
mod tests {{
    #[test]
    fn verify() {{
        let t: i32 = 9999;
        assert_eq!(t, 9999);
    }}
}}
"#
        );

        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(42));
        let mut ast = parse_rust_file(&src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        NumericPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        let coupled_section = code
            .split("pub fn coupled")
            .nth(1)
            .unwrap()
            .split("pub fn uncoupled")
            .next()
            .unwrap();
        assert!(
            coupled_section.contains(&format!("{guard_ident}()")),
            "coupled fn must mix runtime guard at depth >= 2:\n{coupled_section}"
        );

        let uncoupled_section = code
            .split("pub fn uncoupled")
            .nth(1)
            .unwrap()
            .split("pub fn hot_loop")
            .next()
            .unwrap();
        assert!(
            !uncoupled_section.contains(&guard_ident),
            "no_shield_coupling fn must not call guard:\n{uncoupled_section}"
        );

        let hot_section = code
            .split("pub fn hot_loop")
            .nth(1)
            .unwrap()
            .split("mod inner")
            .next()
            .unwrap();
        assert!(
            hot_section.contains("1337")
                && !hot_section.contains("wrapping_mul")
                && !hot_section.contains("black_box"),
            "#[obf(fast)] must bypass heavy numeric expansion:\n{hot_section}"
        );

        let inner_section = code
            .split("mod inner")
            .nth(1)
            .unwrap()
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        assert!(
            inner_section.contains(&format!("super::{guard_ident}()")),
            "nested module must reference guard via super:::\n{inner_section}"
        );

        let test_section = code.split("#[cfg(test)]").nth(1).unwrap();
        assert!(
            test_section.contains("9999")
                && !test_section.contains("black_box")
                && !test_section.contains(&guard_ident),
            "#[cfg(test)] must bypass numeric expansion and guard coupling:\n{test_section}"
        );
    }

    #[test]
    fn test_odd_inverse_hensel_lifting_exact_across_widths() {
        for a in (1u64..=255).step_by(2) {
            let inv = odd_inverse(a, 8);
            assert_eq!(
                (a.wrapping_mul(inv)) & 0xFF,
                1,
                "8-bit inverse failed for {a}"
            );
        }
        let odd_samples = [
            1u64,
            3,
            5,
            17,
            255,
            0x7FFF,
            0xFFFF,
            0xDEAD_BEEF,
            0xFFFF_FFFF,
            0x9E37_79B9_7F4A_7C15,
            u64::MAX,
        ];
        for bits in [16u32, 32, 64] {
            let mask = IntRepr::mask_for_bits(bits);
            for &raw in &odd_samples {
                let a = (raw | 1) & mask;
                let inv = odd_inverse(a, bits);
                assert_eq!(
                    (a.wrapping_mul(inv)) & mask,
                    1,
                    "{bits}-bit inverse failed for {a:#x}"
                );
            }
        }
    }

    #[test]
    fn test_modular_ring_mba_identities_evaluate_exact_on_edge_values() {
        // Verify exact equivalence of our depth-2 and depth-3 ring + non-linear XOR identities
        // across 8-bit, 32-bit, and 64-bit signed/unsigned boundary inputs.
        fn eval_nonlinear_xor(x: u64, y: u64, mask: u64) -> u64 {
            let sum = x.wrapping_add(y) & mask;
            let twice_and = (x & y).wrapping_mul(2) & mask;
            sum.wrapping_sub(twice_and) & mask
        }

        let cases_8: &[(u64, u64)] = &[
            (0, 0xFF),
            (1, 0xFF),
            (0xFF, 0xFF), // -1i8 / u8::MAX
            (0x80, 0xFF), // i8::MIN
            (0x7F, 0xFF), // i8::MAX
        ];
        for &(val, mask) in cases_8 {
            for odd_a in [3u64, 17, 137, 253] {
                let inv_a = odd_inverse(odd_a, 8);
                let bias = 0xA7u64;
                let m1 = 0x5Du64;
                let s1 = (val ^ m1) & mask;
                let enc = s1.wrapping_mul(odd_a).wrapping_add(bias) & mask;
                let r = (enc.wrapping_sub(bias) & mask).wrapping_mul(inv_a) & mask;
                assert_eq!(eval_nonlinear_xor(r, m1, mask), val);
            }
        }

        let cases_64: &[u64] = &[
            0u64,
            1u64,
            u64::MAX,
            i64::MAX as u64,
            i64::MIN as u64,
            0x7331_CAFE_BABE_1337u64,
        ];
        for &val in cases_64 {
            let odd_a1 = 0x9E37_79B9_7F4A_7C15u64;
            let odd_a2 = 0x517C_C1B7_2722_0A95u64;
            let inv_a1 = odd_inverse(odd_a1, 64);
            let inv_a2 = odd_inverse(odd_a2, 64);
            let b1 = 0x1234_5678_9ABC_DEF1u64;
            let b2 = 0x0FED_CBA9_8765_4321u64;
            let m1 = 0xA5A5_5A5A_F00D_CAFEu64;
            let m2 = 0x3333_CCCC_7777_1111u64;

            let s1 = val ^ m1;
            let s2 = s1.wrapping_mul(odd_a1).wrapping_add(b1);
            let s3 = s2 ^ m2;
            let enc = s3.wrapping_mul(odd_a2).wrapping_add(b2);

            let d_s3 = enc.wrapping_sub(b2).wrapping_mul(inv_a2);
            let d_s2 =
                ((d_s3 & m2).wrapping_add(d_s3 | m2)).wrapping_sub((d_s3 & m2).wrapping_mul(2));
            let d_s1 = d_s2.wrapping_sub(b1).wrapping_mul(inv_a1);
            let clean_guard = 0u64;
            let decoded_clean = eval_nonlinear_xor(d_s1, m1 ^ clean_guard, u64::MAX);
            assert_eq!(decoded_clean, val);

            // Tampered guard corrupts decoded constant deterministically
            let decoded_tampered = eval_nonlinear_xor(d_s1, m1 ^ 0xA5A5_0001u64, u64::MAX);
            assert_ne!(decoded_tampered, val);
        }
    }

    fn strip_obf_attrs_for_rustc(file: &mut syn::File) {
        struct ObfAttrStripper;
        impl syn::visit_mut::VisitMut for ObfAttrStripper {
            fn visit_attribute_mut(&mut self, _: &mut syn::Attribute) {}
            fn visit_item_fn_mut(&mut self, i: &mut syn::ItemFn) {
                i.attrs.retain(|a| !a.path().is_ident("obf"));
                syn::visit_mut::visit_item_fn_mut(self, i);
            }
            fn visit_item_mod_mut(&mut self, i: &mut syn::ItemMod) {
                i.attrs.retain(|a| !a.path().is_ident("obf"));
                syn::visit_mut::visit_item_mod_mut(self, i);
            }
        }
        let mut s = ObfAttrStripper;
        syn::visit_mut::VisitMut::visit_file_mut(&mut s, file);
    }

    fn rustc_compile_and_maybe_run(
        tag: &str,
        code: &str,
        crate_type: &str,
        opt: bool,
    ) -> std::process::Output {
        let dir =
            std::env::temp_dir().join(format!("rusob_numeric_test_{}_{}", tag, std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let rs_path = dir.join("test_mod.rs");
        let out_path = dir.join(if crate_type == "bin" {
            "test_bin"
        } else {
            "libtest_mod.rlib"
        });
        std::fs::write(&rs_path, code).unwrap();

        let mut cmd = std::process::Command::new("rustc");
        cmd.arg("--edition")
            .arg("2021")
            .arg("--crate-type")
            .arg(crate_type)
            .arg("-D")
            .arg("warnings");
        if opt {
            cmd.arg("-O");
        }
        cmd.arg(&rs_path).arg("-o").arg(&out_path);
        let compile = cmd.output().unwrap();
        assert!(
            compile.status.success(),
            "rustc failed for {tag}:\nstdout:\n{}\nstderr:\n{}\n--- code ---\n{}",
            String::from_utf8_lossy(&compile.stdout),
            String::from_utf8_lossy(&compile.stderr),
            code
        );

        let res = if crate_type == "bin" {
            let run = std::process::Command::new(&out_path).output().unwrap();
            assert!(
                run.status.success(),
                "binary {tag} failed:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&run.stdout),
                String::from_utf8_lossy(&run.stderr)
            );
            run
        } else {
            compile
        };
        let _ = std::fs::remove_dir_all(&dir);
        res
    }

    #[test]
    fn test_numeric_pass_compiles_and_executes_with_rustc_std_and_no_std() {
        let std_guard = obf_parser::runtime_guard_ident_for(55, "src/main.rs", true);
        let std_src = format!(
            r#"
#![deny(unsafe_code)]
use core::sync::atomic::{{AtomicU64, Ordering}};

static TAMPER_FLAG: AtomicU64 = AtomicU64::new(0);

#[inline(never)]
#[allow(dead_code)]
pub fn {std_guard}() -> u64 {{
    TAMPER_FLAG.load(Ordering::Relaxed)
}}

fn coupled_math(x: u64) -> u64 {{
    let a: i8 = -1i8;
    let b: i8 = -128i8;
    let c: u8 = 255u8;
    let d: i16 = -1234i16;
    let e: u16 = 60000u16;
    let f: i32 = -987654i32;
    let g: u32 = 0xDEAD_BEEFu32;
    let h: i64 = -1234567890123i64;
    let k: usize = 77usize;
    let m: isize = -42isize;
    let r: &i32 = &42;
    let mut sum = x.wrapping_add(0x1337_CAFE_BABEu64);
    for i in 0..5u64 {{
        sum = sum.wrapping_add(i);
    }}
    let mix = ((a as i64) + (b as i64) + (c as i64) + (d as i64) + (e as i64)
        + (f as i64) + (g as i64) + h + (k as i64) + (m as i64) + (*r as i64)) as u64;
    let branch = match mix & 1 {{
        0 => 111u64,
        _ => 222u64,
    }};
    if sum != 0 {{
        sum ^ mix ^ branch
    }} else {{
        0
    }}
}}

#[obf(no_shield_coupling)]
fn uncoupled_magic() -> u64 {{
    0xCAFE_BABE_1234_5678u64
}}

#[obf(fast)]
fn fast_magic() -> u32 {{
    0x1234_5678u32
}}

mod nested {{
    pub fn sub_val() -> u64 {{
        0x55AA_1122_3344_5566u64
    }}
}}

fn main() {{
    let clean = coupled_math(10);
    let expected_sum: u64 = 10u64.wrapping_add(0x1337_CAFE_BABEu64) + 10;
    let expected_mix: i64 = -1 + -128 + 255 + -1234 + 60000 + -987654 + (0xDEAD_BEEFu32 as i64)
        + -1234567890123i64 + 77 + -42 + 42;
    let expected_branch: u64 = if ((expected_mix as u64) & 1) == 0 {{ 111 }} else {{ 222 }};
    let expected = expected_sum ^ (expected_mix as u64) ^ expected_branch;

    assert_eq!(clean, expected);
    assert_eq!(uncoupled_magic(), 0xCAFE_BABE_1234_5678u64);
    assert_eq!(fast_magic(), 0x1234_5678u32);
    assert_eq!(nested::sub_val(), 0x55AA_1122_3344_5566u64);

    TAMPER_FLAG.store(0xA5A5_0001u64, Ordering::Relaxed);
    let after_tamper = coupled_math(10);
    let sub_after_tamper = nested::sub_val();
    assert_eq!(uncoupled_magic(), 0xCAFE_BABE_1234_5678u64);
    println!("OK:{{}}:{{}}:{{}}", clean == expected, after_tamper != expected, sub_after_tamper != 0x55AA_1122_3344_5566u64);
}}
"#
        );
        for depth in [1usize, 2usize, 3usize] {
            let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(55));
            cfg.numeric.mba_depth = depth;
            cfg.runtime_shield.key_coupling = true;
            let mut ast = parse_rust_file(&std_src).unwrap();
            let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
            let mut mapping = MappingStore::new(cfg.general.seed);
            let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");
            NumericPass.run(&mut ast, &mut ctx).unwrap();
            strip_obf_attrs_for_rustc(&mut ast);
            let code = generate_rust_code(&ast);
            let out =
                rustc_compile_and_maybe_run(&format!("std_d{depth}"), &code, "bin", depth >= 2);
            let stdout = String::from_utf8_lossy(&out.stdout);
            if depth >= 2 {
                assert_eq!(
                    stdout.trim(),
                    "OK:true:true:true",
                    "depth={depth}: {stdout}"
                );
            } else {
                assert_eq!(
                    stdout.trim(),
                    "OK:true:false:false",
                    "depth={depth}: {stdout}"
                );
            }
        }

        // #![no_std] + #![deny(unsafe_code)] lib compile with -D warnings (including active guard coupling)
        let ns_guard = obf_parser::runtime_guard_ident_for(55, "src/lib.rs", true);
        let no_std_src = format!(
            r#"
#![no_std]
#![deny(unsafe_code)]

#[inline(never)]
#[allow(dead_code)]
pub fn {ns_guard}() -> u64 {{
    0
}}

pub fn nostd_compute(x: isize) -> usize {{
    let a: i8 = -7i8;
    let b: u16 = 40000u16;
    let c: usize = 99usize;
    let r: &u32 = &1234u32;
    ((x.wrapping_add(a as isize)) as usize)
        .wrapping_add(b as usize)
        .wrapping_add(c)
        .wrapping_add(*r as usize)
}}
"#
        );
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(55));
        let mut ast_ns = parse_rust_file(&no_std_src).unwrap();
        let mut symbols_ns = resolve_symbols(&ast_ns, &cfg.rename.keep);
        let mut mapping_ns = MappingStore::new(cfg.general.seed);
        let mut ctx_ns = PassContext::new(&cfg, &mut symbols_ns, &mut mapping_ns, "src/lib.rs")
            .with_no_std(true);
        NumericPass.run(&mut ast_ns, &mut ctx_ns).unwrap();
        let code_ns = generate_rust_code(&ast_ns);
        assert!(code_ns.contains(&ns_guard));
        rustc_compile_and_maybe_run("nostd", &code_ns, "lib", true);
    }

    #[test]
    fn test_numeric_skips_internal_obf_call_arguments_when_guard_coupled() {
        let guard_name = obf_parser::runtime_guard_ident_for(55, "src/main.rs", true);
        let src = format!(
            r#"
use core::sync::atomic::{{AtomicU64, Ordering}};

static TAMPER: AtomicU64 = AtomicU64::new(0);

#[inline(never)]
#[allow(dead_code)]
pub fn {guard_name}() -> u64 {{
    TAMPER.load(Ordering::Relaxed)
}}

#[inline(never)]
pub fn __obf_vm_exec_deadbeef(unit_id: usize, args: &[u64]) -> u64 {{
    let table: [u64; 2] = [100, 200];
    table[unit_id].wrapping_add(args[0])
}}

#[inline(never)]
pub fn _vm_core_exec_cafebabe(unit_id: usize, args: &[u64]) -> u64 {{
    let table: [u64; 1] = [300];
    table[unit_id].wrapping_add(args[0]).wrapping_add(13u64)
}}

#[inline(never)]
fn normal_helper(v: u64) -> u64 {{
    v.wrapping_add(7u64)
}}

pub fn entry(x: u64) -> u64 {{
    let extra = normal_helper(77u64);
    let vm_res = __obf_vm_exec_deadbeef(0usize, &[x as u64, 42u64]);
    let core_res = _vm_core_exec_cafebabe(0usize, &[x as u64]);
    extra.wrapping_add(vm_res).wrapping_add(core_res)
}}

mod nested {{
    pub fn sub_entry(x: u64) -> u64 {{
        super::__obf_vm_exec_deadbeef(1usize, &[x as u64])
    }}

    pub fn sub_core(x: u64) -> u64 {{
        super::_vm_core_exec_cafebabe(0usize, &[x as u64])
    }}
}}

fn main() {{
    assert_eq!(entry(5), (77 + 7) + (100 + 5) + (300 + 5 + 13));
    assert_eq!(nested::sub_entry(9), 209);
    assert_eq!(nested::sub_core(5), 318);
    // Tamper guard: unit_id MUST stay 0usize / 1usize (no OOB panic!),
    // while normal_helper and _vm_core_exec_cafebabe's body silently corrupt output.
    TAMPER.store(0xA5A5_0001u64, Ordering::Relaxed);
    let tampered_entry = entry(5);
    assert_ne!(tampered_entry, (77 + 7) + (100 + 5) + (300 + 5 + 13));
    assert_eq!(nested::sub_entry(9), 209);
    assert_ne!(nested::sub_core(5), 318);
    println!("VM_CALL_OK");
}}
"#
        );

        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(55));
        cfg.numeric.mba_depth = 3;
        cfg.runtime_shield.key_coupling = true;
        let mut ast = parse_rust_file(&src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");

        NumericPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(
            code.contains("__obf_vm_exec_deadbeef(0usize"),
            "expected VM call unit_id 0usize preserved intact:\n{code}"
        );
        assert!(
            code.contains("super::__obf_vm_exec_deadbeef(1usize"),
            "expected qualified super:: VM call unit_id 1usize preserved intact:\n{code}"
        );
        assert!(
            code.contains("_vm_core_exec_cafebabe(0usize"),
            "expected _vm_core_exec_* call unit_id 0usize preserved intact:\n{code}"
        );
        assert!(
            code.contains("super::_vm_core_exec_cafebabe(0usize"),
            "expected qualified super::_vm_core_exec_* call unit_id 0usize preserved intact:\n{code}"
        );
        let core_body = code
            .split("pub fn _vm_core_exec_cafebabe")
            .nth(1)
            .unwrap()
            .split("fn normal_helper")
            .next()
            .unwrap();
        assert!(
            !core_body.contains("wrapping_add(13u64)"),
            "expected _vm_core_exec_* body to still be hardened:\n{core_body}"
        );
        assert!(
            !code.contains("normal_helper(77u64)"),
            "expected normal call arg 77u64 to still be obfuscated:\n{code}"
        );
        assert!(code.contains(&guard_name));

        let out = rustc_compile_and_maybe_run("vm_call_skip", &code, "bin", true);
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "VM_CALL_OK");
    }

    #[test]
    fn test_numeric_stealth_guard_couples_without_self_recursion() {
        let seed = 88u64;
        let guard_name = runtime_guard_ident_for(seed, "src/main.rs", true);
        assert!(!guard_name.starts_with("__obf_"));
        let src = format!(
            r#"
use core::sync::atomic::{{AtomicU64, Ordering}};

static TAMPER: AtomicU64 = AtomicU64::new(0);

#[inline(never)]
pub fn {guard_name}() -> u64 {{
    let marker: u64 = 0x1234_5678;
    TAMPER.load(Ordering::Relaxed) ^ (marker ^ 0x1234_5678)
}}

pub fn compute(x: u64) -> u64 {{
    x.wrapping_add(1337u64)
}}

fn main() {{
    TAMPER.store(0, Ordering::Relaxed);
    assert_eq!(compute(10), 1347);
    TAMPER.store(0xA5A5_0001u64, Ordering::Relaxed);
    assert_ne!(compute(10), 1347);
    println!("STEALTH_NUM_OK");
}}
"#
        );

        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(seed));
        cfg.numeric.mba_depth = 3;
        cfg.runtime_shield.key_coupling = true;
        cfg.rename.stealth_names = true;

        let mut ast = parse_rust_file(&src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");

        NumericPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(code.contains(&format!("{guard_name}()")));
        // Guard function body itself must NOT be obfuscated (would self-recurse)
        let guard_fn_tokens = ast
            .items
            .iter()
            .find_map(|i| match i {
                syn::Item::Fn(f) if f.sig.ident == guard_name => {
                    let block = &f.block;
                    Some(quote::quote!(#block).to_string())
                }
                _ => None,
            })
            .expect("guard fn present");
        assert!(
            guard_fn_tokens.contains("0x1234_5678")
                && !guard_fn_tokens.contains(&guard_name),
            "stealth guard body must remain untouched and never call itself recursively:\n{guard_fn_tokens}"
        );

        let out = rustc_compile_and_maybe_run("stealth_num_guard", &code, "bin", true);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "STEALTH_NUM_OK"
        );
    }

    #[test]
    fn test_float_bit_exact_and_unary_neg_non_lit_recursion() {
        let src = r#"
pub fn get_tiny_f32() -> f32 {
    1e-8f32
}

pub fn get_tenth_f32() -> f32 {
    0.1f32
}

pub fn get_tenth_f64() -> f64 {
    0.1f64
}

pub fn neg_expr(x: i32) -> i32 {
    -(x + 1337)
}

fn main() {
    let a = get_tiny_f32();
    let b = get_tenth_f32();
    let c = get_tenth_f64();
    assert_eq!(a.to_bits(), 0x322b_cc77u32);
    assert_eq!(b.to_bits(), 0x3dcc_cccd_u32);
    assert_eq!(c.to_bits(), 0x3fb9_9999_9999_999a_u64);
    assert_eq!(neg_expr(10), -1347);
    assert_eq!(neg_expr(-1337), 0);
    println!("FLOAT_AND_NEG_OK");
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(1234));
        cfg.numeric.threshold_pct = 100;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");

        NumericPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(
            code.contains("f32::from_bits"),
            "expected bit-exact f32::from_bits:\n{code}"
        );
        assert!(
            code.contains("f64::from_bits"),
            "expected bit-exact f64::from_bits:\n{code}"
        );
        assert!(
            !code.contains("1e-8f32") && !code.contains("0.1f32") && !code.contains("0.1f64"),
            "expected float literals to be obfuscated:\n{code}"
        );

        let neg_body = code
            .split("pub fn neg_expr")
            .nth(1)
            .unwrap()
            .split("fn main")
            .next()
            .unwrap();
        assert!(
            !neg_body.contains("1337"),
            "expected inner literal 1337 inside -(x + 1337) to be obfuscated:\n{neg_body}"
        );

        let out = rustc_compile_and_maybe_run("float_bit_exact_neg", &code, "bin", true);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "FLOAT_AND_NEG_OK"
        );
    }

    #[test]
    fn test_numeric_64bit_entropy_mba_pool_unsuffixed_float_and_stealth() {
        let src = r#"
pub fn compute_wide(x: u64) -> u64 {
    let a: u64 = 0x1234_5678_9abc_def0u64;
    let b: u64 = 0x0fed_cba9_8765_4321u64;
    let c: u64 = 42u64;
    (x.wrapping_add(a) ^ b).wrapping_add(c)
}

pub fn unsuffixed_floats() -> f64 {
    let x: f64 = 3.25;
    let y: f32 = 1.5;
    x + (y as f64)
}

fn main() {
    assert_eq!(
        compute_wide(7),
        (7u64.wrapping_add(0x1234_5678_9abc_def0u64) ^ 0x0fed_cba9_8765_4321u64).wrapping_add(42u64)
    );
    assert_eq!(unsuffixed_floats(), 4.75);
    println!("WIDE_FLOAT_STEALTH_OK");
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(7777));
        cfg.numeric.threshold_pct = 100;
        cfg.numeric.mba_depth = 3;
        cfg.rename.stealth_names = true;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");

        NumericPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(
            !code.contains("__obf_"),
            "stealth_names = true must emit zero __obf_ locals:\n{code}"
        );
        assert!(
            !code.contains("3.25") && !code.contains("1.5"),
            "unsuffixed typed floats should be obfuscated:\n{code}"
        );
        assert!(
            code.contains("f64::from_bits") && code.contains("f32::from_bits"),
            "expected f32/f64 bit reconstruction:\n{code}"
        );
        let has_wide_hex = code
            .split(|c: char| !c.is_ascii_hexdigit() && c != 'x')
            .any(|tok| {
                tok.strip_prefix("0x").is_some_and(|hex| {
                    hex.len() > 8 && !hex.starts_with("322b") && !hex.starts_with("40")
                })
            });
        assert!(
            has_wide_hex,
            "expected >32-bit random MBA constants for u64:\n{code}"
        );

        let out = rustc_compile_and_maybe_run("wide_float_stealth", &code, "bin", true);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "WIDE_FLOAT_STEALTH_OK"
        );
    }

    #[test]
    fn test_numeric_inherits_flag_from_item_mod_and_impl() {
        let src = r#"
#[obf(numeric)]
mod m {
    pub fn calc(x: i32) -> i32 {
        x.wrapping_add(123456)
    }
}

struct S;
#[obf(numeric)]
impl S {
    pub fn val(x: i32) -> i32 {
        x.wrapping_add(654321)
    }
}

pub fn plain(x: i32) -> i32 {
    x + 987654
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::Low, Some(333));
        cfg.numeric.enabled = false;
        cfg.numeric.threshold_pct = 100;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");
        NumericPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(
            !code.contains("123456"),
            "mod #[obf(numeric)] failed:\n{code}"
        );
        assert!(
            !code.contains("654321"),
            "impl #[obf(numeric)] failed:\n{code}"
        );
        assert!(
            code.contains("987654"),
            "unannotated fn should remain:\n{code}"
        );
    }

    #[test]
    fn test_numeric_in_shared_ref_preserves_black_box_for_runtime_calls_and_blocks() {
        let src = r#"
#[inline(never)]
fn check(v: u32) -> u32 { v ^ 0x55 }

pub fn runtime_ref(a: u32) -> (u32, u32, u32) {
    let r_call = *(&check(0xDEAD_BEEFu32));
    let r_block = *(&{ let y = a ^ 1u32; check(0x1337u32.wrapping_add(y)) });
    let r_const = *(&42u32);
    (r_call, r_block, r_const)
}

fn main() {
    let (a, b, c) = runtime_ref(10);
    println!("{a}|{b}|{c}");
}
"#;
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(919));
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");
        NumericPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        let check_line = code
            .split("let r_call")
            .nth(1)
            .unwrap()
            .split("let r_block")
            .next()
            .unwrap();
        assert!(
            check_line.contains("black_box"),
            "&check(...) runtime call must keep black_box barriers:\n{code}"
        );
        let block_line = code
            .split("let r_block")
            .nth(1)
            .unwrap()
            .split("let r_const")
            .next()
            .unwrap();
        assert!(
            block_line.contains("black_box"),
            "&{{ ... }} runtime block must keep black_box barriers:\n{code}"
        );
        let out = rustc_compile_and_maybe_run("numeric_shared_ref_runtime", &code, "bin", true);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "3735928506|4887|42"
        );
    }

    #[test]
    fn test_numeric_honors_file_level_obf_skip() {
        let src = "#![obf(skip)]\npub fn keep_lit() -> u32 { 0x1234_5678u32 }\n";
        let cfg = ObfConfig::from_preset(LevelPreset::High, Some(1));
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");
        NumericPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(
            code.contains("0x1234_5678u32"),
            "#![obf(skip)] must skip NumericPass:\n{code}"
        );
    }

    #[test]
    fn test_numeric_index_neg_isize_not_float_ptrsize_depth3_and_by_ref() {
        let src = r#"
pub fn compute(arr: &[u32; 4], x: i32) -> (u32, isize, u32, f32, f64, usize, u32, i32) {
    let idx_val = arr[2usize];
    let neg_i: isize = -42;
    let not_u: u32 = !0xFF;
    let f32_v: f32 = 3.25;
    let f64_v: f64 = -12.5;
    let usize_v: usize = 0x1337usize;
    let unsuffixed_v = 1000 + 2000;
    let ref r_ref: i32 = x;
    (idx_val, neg_i, not_u, f32_v, f64_v, usize_v, unsuffixed_v, *r_ref + 1)
}

fn main() {
    let arr = [10u32, 20, 30, 40];
    let (a, b, c, d, e, f, g, h) = compute(&arr, 99);
    println!("{a}|{b}|{c}|{d}|{e}|{f}|{g}|{h}");
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(2029));
        cfg.numeric.mba_depth = 3;
        cfg.numeric.threshold_pct = 100;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/main.rs");
        NumericPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(
            !code.contains("arr[2usize]"),
            "index must be obfuscated:\n{code}"
        );
        assert!(
            !code.contains("-42"),
            "negative isize must be obfuscated:\n{code}"
        );
        assert!(!code.contains("0xFF"), "!0xFF must be obfuscated:\n{code}");
        assert!(!code.contains("3.25"), "f32 must be MBA-encoded:\n{code}");
        assert!(!code.contains("12.5"), "f64 must be MBA-encoded:\n{code}");
        assert!(
            code.contains("wrapping_neg") && code.contains("wrapping_mul"),
            "expected multi-depth modular-ring MBA for ptr-size/neg/float:\n{code}"
        );
        assert!(
            !code.contains("^ 0x0)") && !code.contains("0x3e8 ^"),
            "unsuffixed > 63 should use MBA XOR (| / -), not degenerate XOR with zero:\n{code}"
        );

        let out = rustc_compile_and_maybe_run("numeric_batch16_coverage", &code, "bin", true);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            format!("30|-42|{}|3.25|-12.5|4919|3000|100", !0xFFu32)
        );
    }

    #[test]
    fn test_numeric_skips_vm_exec_fns() {
        let src = r#"
pub fn _vm_custom_exec(x: u32) -> u32 {
    x ^ 0x1234_5678u32
}

pub fn normal_fn(x: u32) -> u32 {
    x ^ 0x1234_5678u32
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(42));
        cfg.numeric.threshold_pct = 100;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        symbols.vm_exec_fns.insert("_vm_custom_exec".to_string());
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");
        NumericPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        let vm_part = code
            .split("pub fn _vm_custom_exec")
            .nth(1)
            .unwrap()
            .split("pub fn normal_fn")
            .next()
            .unwrap();
        let norm_part = code.split("pub fn normal_fn").nth(1).unwrap();
        assert!(
            vm_part.contains("0x1234_5678u32"),
            "vm_exec_fn should be skipped:\n{vm_part}"
        );
        assert!(
            !norm_part.contains("0x1234_5678u32"),
            "normal fn should be transformed:\n{norm_part}"
        );
    }

    #[test]
    fn test_float_shared_ref_promoted_and_heterogeneous_add_keeps_rhs_unsuffixed() {
        let src = r#"
struct Custom(u32);
impl core::ops::Add<usize> for Custom {
    type Output = u32;
    fn add(self, rhs: usize) -> u32 {
        self.0 + rhs as u32
    }
}

pub fn check_ref_and_custom() -> (f64, u32) {
    let r: &'static f64 = &1.5_f64;
    let c = Custom(10);
    let out: u32 = c + 1;
    (*r, out)
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::High, Some(91));
        cfg.numeric.threshold_pct = 100;
        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");
        NumericPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);
        assert!(
            code.contains("&1.5_f64") || code.contains("&1.5f64"),
            "shared ref to float literal must not use f64::from_bits runtime call:\n{code}"
        );
        assert!(
            !code.contains("1u32") && !code.contains("u32::"),
            "heterogeneous `Custom + 1` must not force outer `u32` onto RHS `1`:\n{code}"
        );
    }

    #[test]
    fn test_numeric_respects_max_numeric_per_file_cap_and_obf_numeric_bypass() {
        let src = r#"
pub fn limited() -> i32 {
    let a: i32 = 1001;
    let b: i32 = 1002;
    let c: i32 = 1003;
    a + b + c
}

#[obf(numeric)]
pub fn forced() -> i32 {
    let d: i32 = 1004;
    d
}
"#;
        let mut cfg = ObfConfig::from_preset(LevelPreset::Balanced, Some(55));
        cfg.numeric.threshold_pct = 100;
        cfg.budget.max_numeric_per_file = Some(2);

        let mut ast = parse_rust_file(src).unwrap();
        let mut symbols = resolve_symbols(&ast, &cfg.rename.keep);
        let mut mapping = MappingStore::new(cfg.general.seed);
        let mut ctx = PassContext::new(&cfg, &mut symbols, &mut mapping, "src/lib.rs");

        NumericPass.run(&mut ast, &mut ctx).unwrap();
        let code = generate_rust_code(&ast);

        assert!(!code.contains("1001"), "first literal should be obfuscated");
        assert!(
            !code.contains("1002"),
            "second literal should be obfuscated"
        );
        assert!(
            code.contains("1003"),
            "third literal should stay plain due to max_numeric_per_file=2:\n{code}"
        );
        assert!(
            !code.contains("1004"),
            "#[obf(numeric)] literal must bypass max_numeric_per_file:\n{code}"
        );
    }
}
