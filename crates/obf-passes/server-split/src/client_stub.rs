use obf_config::ServerSplitMode;
use quote::quote;
use rand::RngCore;
use sha2::{Digest, Sha256};
use syn::visit::Visit;
use syn::visit_mut::{self, VisitMut};
use syn::{Block, Expr, Item, ItemFn, Lit, Type};

pub const DEV_FALLBACK_HASH: u64 = 0xA5A5_5A5A_1357_2468u64;

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Generates an independent 256-bit master session key from OS CSPRNG entropy.
pub fn generate_random_master_session_key(stealth_names: bool) -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let prefix = if stealth_names { "sk_" } else { "rusob_sk_" };
    format!("{prefix}{}", encode_hex_lower(&bytes))
}

/// Derives a deterministic 256-bit master session key string from `seed` via SHA-256
/// (retained for deterministic seed-based callers; `ServerSplitPass` prefers `OsRng`).
pub fn derive_master_session_key_with_stealth(seed: u64, stealth_names: bool) -> String {
    let mut input = Vec::with_capacity(22 + 8);
    input.extend_from_slice(b"rusob-server-master-v2");
    input.extend_from_slice(&seed.to_le_bytes());
    let digest = sha256_bytes(&input);
    let prefix = if stealth_names { "sk_" } else { "rusob_sk_" };
    format!("{prefix}{}", encode_hex_lower(&digest))
}

/// Derives a 64-bit keyed SipHash-2-4 digest over `msg` keyed by `ticket`.
pub fn derive_ticket_commit(ticket: u64, msg: u64) -> u64 {
    let k0 = ticket;
    let k1 = ticket.rotate_left(31) ^ 0x9e37_79b9_7f4a_7c15u64;
    let mut v0 = 0x736f_6d65_7073_6575u64 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573u64 ^ k1;
    #[inline(always)]
    fn sr(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
        *v0 = v0.wrapping_add(*v1);
        *v1 = v1.rotate_left(13);
        *v1 ^= *v0;
        *v0 = v0.rotate_left(32);
        *v2 = v2.wrapping_add(*v3);
        *v3 = v3.rotate_left(16);
        *v3 ^= *v2;
        *v0 = v0.wrapping_add(*v3);
        *v3 = v3.rotate_left(21);
        *v3 ^= *v0;
        *v2 = v2.wrapping_add(*v1);
        *v1 = v1.rotate_left(17);
        *v1 ^= *v2;
        *v2 = v2.rotate_left(32);
    }
    v3 ^= msg;
    sr(&mut v0, &mut v1, &mut v2, &mut v3);
    sr(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= msg;
    v2 ^= 0xffu64;
    sr(&mut v0, &mut v1, &mut v2, &mut v3);
    sr(&mut v0, &mut v1, &mut v2, &mut v3);
    sr(&mut v0, &mut v1, &mut v2, &mut v3);
    sr(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^ v1 ^ v2 ^ v3
}

/// Derive a deterministic 256-bit SHA-256 master session key string from `seed`.
pub fn derive_master_session_key(seed: u64) -> String {
    derive_master_session_key_with_stealth(seed, false)
}

/// Standard SHA-256 (FIPS 180-4) using `sha2` crate for host-side HMAC-SHA256 derivation.
fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Standard HMAC-SHA256 (RFC 2104) over `fn_domain` keyed by `raw_key`, truncated to 64 bits.
/// Matches the inline runtime verifier emitted by [`build_server_session_verifier_item`].
pub fn derive_fn_session_mac(raw_key: &[u8], fn_domain: u64) -> u64 {
    let mut key_block = [0u8; 64];
    if raw_key.len() > 64 {
        let hashed = sha256_bytes(raw_key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..raw_key.len()].copy_from_slice(raw_key);
    }
    let mut inner = Vec::with_capacity(64 + 8);
    let mut outer = Vec::with_capacity(64 + 32);
    for &b in &key_block {
        inner.push(b ^ 0x36u8);
        outer.push(b ^ 0x5cu8);
    }
    inner.extend_from_slice(&fn_domain.to_le_bytes());
    let inner_hash = sha256_bytes(&inner);
    outer.extend_from_slice(&inner_hash);
    let mac = sha256_bytes(&outer);
    u64::from_le_bytes([
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], mac[6], mac[7],
    ])
}

fn is_prim_int_ident_str(s: &str) -> bool {
    matches!(
        s,
        "i8" | "u8" | "i16" | "u16" | "i32" | "u32" | "i64" | "u64" | "isize" | "usize"
    )
}

fn is_signed_prim_int_str(s: &str) -> bool {
    matches!(s, "i8" | "i16" | "i32" | "i64" | "isize")
}

struct EarlyReturnDetector {
    found: bool,
}

impl<'ast> Visit<'ast> for EarlyReturnDetector {
    fn visit_item(&mut self, _node: &'ast Item) {}

    fn visit_expr_closure(&mut self, _node: &'ast syn::ExprClosure) {}

    fn visit_expr_async(&mut self, _node: &'ast syn::ExprAsync) {}

    fn visit_expr_return(&mut self, _node: &'ast syn::ExprReturn) {
        self.found = true;
    }

    fn visit_expr_try(&mut self, _node: &'ast syn::ExprTry) {
        self.found = true;
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        let s = node.tokens.to_string();
        if s.contains("return") {
            self.found = true;
        }
    }
}

fn block_has_early_return_or_try(block: &Block) -> bool {
    let mut d = EarlyReturnDetector { found: false };
    d.visit_block(block);
    d.found
}

fn primitive_return_ty_ident(ty: &Type) -> Option<syn::Ident> {
    if let Type::Path(tp) = ty {
        if tp.qself.is_none() && tp.path.segments.len() == 1 {
            let id = &tp.path.segments[0].ident;
            if tp.path.segments[0].arguments.is_empty() && is_prim_int_ident_str(&id.to_string()) {
                return Some(id.clone());
            }
        }
    }
    None
}

struct KeyGatedInnerCoupler {
    expected_salted: u64,
    active_key_ident: syn::Ident,
    mix_fn_ident: syn::Ident,
    cell_ident: syn::Ident,
    fn_domain: u64,
    lit_counter: u64,
    in_shared_ref: bool,
}

impl KeyGatedInnerCoupler {
    fn next_domain(&mut self) -> u64 {
        self.lit_counter = self.lit_counter.wrapping_add(1);
        self.fn_domain ^ self.lit_counter.wrapping_mul(0x9e37_79b9_7f4a_7c15u64)
    }

    fn encrypt_int_u64(&mut self, raw_u64: u64, suffix: &str) -> Option<Expr> {
        let dom = self.next_domain();
        let mask = derive_ticket_commit(self.expected_salted, dom);
        let enc = raw_u64 ^ mask;
        let ty_ident = syn::Ident::new(suffix, proc_macro2::Span::call_site());
        let active_key = &self.active_key_ident;
        let mix_fn = &self.mix_fn_ident;
        syn::parse2(quote! {
            ((#enc ^ #mix_fn(#active_key, #dom)) as #ty_ident)
        })
        .ok()
    }
}

impl VisitMut for KeyGatedInnerCoupler {
    fn visit_attribute_mut(&mut self, _node: &mut syn::Attribute) {}

    fn visit_pat_mut(&mut self, _node: &mut syn::Pat) {}

    fn visit_expr_const_mut(&mut self, _node: &mut syn::ExprConst) {}

    fn visit_item_const_mut(&mut self, _node: &mut syn::ItemConst) {}

    fn visit_item_static_mut(&mut self, _node: &mut syn::ItemStatic) {}

    fn visit_type_array_mut(&mut self, _node: &mut syn::TypeArray) {}

    fn visit_macro_mut(&mut self, _node: &mut syn::Macro) {}

    fn visit_expr_repeat_mut(&mut self, node: &mut syn::ExprRepeat) {
        self.visit_expr_mut(&mut node.expr);
    }

    fn visit_generic_argument_mut(&mut self, node: &mut syn::GenericArgument) {
        if !matches!(node, syn::GenericArgument::Const(_)) {
            visit_mut::visit_generic_argument_mut(self, node);
        }
    }

    fn visit_item_fn_mut(&mut self, _node: &mut syn::ItemFn) {}

    fn visit_item_enum_mut(&mut self, _node: &mut syn::ItemEnum) {}

    fn visit_impl_item_const_mut(&mut self, _node: &mut syn::ImplItemConst) {}

    fn visit_trait_item_const_mut(&mut self, _node: &mut syn::TraitItemConst) {}

    fn visit_expr_reference_mut(&mut self, node: &mut syn::ExprReference) {
        if matches!(
            &*node.expr,
            Expr::Array(_) | Expr::Repeat(_) | Expr::Tuple(_) | Expr::Struct(_) | Expr::Lit(_)
        ) {
            let prev = self.in_shared_ref;
            self.in_shared_ref = true;
            visit_mut::visit_expr_reference_mut(self, node);
            self.in_shared_ref = prev;
        } else {
            visit_mut::visit_expr_reference_mut(self, node);
        }
    }

    fn visit_expr_mut(&mut self, expr: &mut Expr) {
        if self.in_shared_ref {
            visit_mut::visit_expr_mut(self, expr);
            return;
        }
        if let Expr::Unary(u) = expr {
            if matches!(u.op, syn::UnOp::Neg(_)) {
                if let Expr::Lit(el) = &*u.expr {
                    if el.attrs.is_empty() {
                        if let Lit::Int(li) = &el.lit {
                            let suffix = li.suffix();
                            if is_signed_prim_int_str(suffix) {
                                if let Ok(mag) = li.base10_parse::<u64>() {
                                    let neg_u64 = (mag as i128).wrapping_neg() as i64 as u64;
                                    if let Some(new_expr) = self.encrypt_int_u64(neg_u64, suffix) {
                                        *expr = new_expr;
                                        return;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Expr::Lit(el) = expr {
            if el.attrs.is_empty() {
                match &el.lit {
                    Lit::Str(ls) => {
                        let s = ls.value();
                        if !s.is_empty() {
                            let bytes = s.as_bytes();
                            let dom = self.next_domain();
                            let mut enc_bytes = Vec::with_capacity(bytes.len());
                            for (i, &b) in bytes.iter().enumerate() {
                                let w = derive_ticket_commit(
                                    self.expected_salted,
                                    dom ^ ((i / 8) as u64),
                                );
                                let ks = ((w >> ((i % 8) * 8)) & 0xFF) as u8;
                                enc_bytes.push(b ^ ks);
                            }
                            let cell_ident = &self.cell_ident;
                            let mix_fn = &self.mix_fn_ident;
                            let active_key = &self.active_key_ident;
                            if let Ok(new_expr) = syn::parse2(quote! {
                                {
                                    static #cell_ident: ::std::sync::OnceLock<::std::string::String> = ::std::sync::OnceLock::new();
                                    #cell_ident.get_or_init(|| {
                                        let __enc: &[u8] = &[#(#enc_bytes),*];
                                        let mut __out = ::std::vec::Vec::with_capacity(__enc.len());
                                        let mut __i = 0usize;
                                        while __i < __enc.len() {
                                            let __w = #mix_fn(#active_key, #dom ^ ((__i / 8usize) as u64));
                                            let __ks = ((__w >> ((__i % 8usize) * 8usize)) & 0xFFu64) as u8;
                                            __out.push(__enc[__i] ^ __ks);
                                            __i += 1usize;
                                        }
                                        ::std::string::String::from_utf8_lossy(&__out).into_owned()
                                    }).as_str()
                                }
                            }) {
                                *expr = new_expr;
                                return;
                            }
                        }
                    }
                    Lit::Int(li) => {
                        let suffix = li.suffix();
                        if is_prim_int_ident_str(suffix) {
                            if let Ok(val) = li.base10_parse::<u64>() {
                                let fits =
                                    !is_signed_prim_int_str(suffix) || val <= i64::MAX as u64;
                                if fits {
                                    if let Some(new_expr) = self.encrypt_int_u64(val, suffix) {
                                        *expr = new_expr;
                                        return;
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        visit_mut::visit_expr_mut(self, expr);
    }
}

/// Transforms a client-side function/method block for server-split protection.
#[allow(clippy::too_many_arguments)]
pub fn transform_client_block(
    block: &mut Block,
    mode: ServerSplitMode,
    verifier_fn_name: &str,
    mod_depth: usize,
    fn_domain: u64,
    expected_token_hash: u64,
    secret_mask: u64,
    allow_dev_fallback: bool,
) {
    transform_client_block_with_stealth(
        block,
        mode,
        verifier_fn_name,
        mod_depth,
        fn_domain,
        expected_token_hash,
        secret_mask,
        allow_dev_fallback,
        false,
    );
}

/// Stealth-aware variant of [`transform_client_block`].
#[allow(clippy::too_many_arguments)]
pub fn transform_client_block_with_stealth(
    block: &mut Block,
    mode: ServerSplitMode,
    verifier_fn_name: &str,
    mod_depth: usize,
    fn_domain: u64,
    expected_token_hash: u64,
    secret_mask: u64,
    allow_dev_fallback: bool,
    stealth_names: bool,
) {
    transform_client_block_with_options(
        block,
        mode,
        verifier_fn_name,
        mod_depth,
        fn_domain,
        expected_token_hash,
        secret_mask,
        allow_dev_fallback,
        stealth_names,
        None,
        &[],
    );
}

fn collect_all_idents_in_block(block: &Block) -> std::collections::HashSet<String> {
    struct IdentGather(std::collections::HashSet<String>);
    impl<'ast> syn::visit::Visit<'ast> for IdentGather {
        fn visit_ident(&mut self, i: &'ast syn::Ident) {
            self.0.insert(i.to_string());
        }
    }
    let mut g = IdentGather(std::collections::HashSet::new());
    syn::visit::visit_block(&mut g, block);
    g.0
}

fn pick_non_colliding_ident(
    base: &str,
    used: &mut std::collections::HashSet<String>,
) -> syn::Ident {
    if used.insert(base.to_string()) {
        return syn::Ident::new(base, proc_macro2::Span::call_site());
    }
    let mut idx = 1usize;
    loop {
        let cand = format!("{base}_{idx}");
        if used.insert(cand.clone()) {
            return syn::Ident::new(&cand, proc_macro2::Span::call_site());
        }
        idx += 1;
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn transform_client_block_with_options(
    block: &mut Block,
    mode: ServerSplitMode,
    verifier_fn_name: &str,
    mod_depth: usize,
    fn_domain: u64,
    expected_token_hash: u64,
    secret_mask: u64,
    allow_dev_fallback: bool,
    stealth_names: bool,
    ret_ty: Option<&Type>,
    param_names: &[String],
) {
    let verifier_ident = syn::Ident::new(verifier_fn_name, proc_macro2::Span::call_site());
    let mut used_idents = collect_all_idents_in_block(block);
    for p in param_names {
        used_idents.insert(p.clone());
    }
    let sfx = (fn_domain as u32) & 0xFFFF;
    let (ticket_base, active_key_base, delta_base, mix_fn_base, cell_base, res_base) =
        if stealth_names {
            (
                format!("session_ticket_{sfx:04x}"),
                format!("session_key_{sfx:04x}"),
                format!("ticket_delta_{sfx:04x}"),
                format!("derive_slot_mix_{sfx:04x}"),
                format!("CACHED_SRV_STR_{sfx:04x}"),
                format!("srv_out_{sfx:04x}"),
            )
        } else {
            (
                "__obf_srv_ticket".to_string(),
                "__obf_srv_key".to_string(),
                "__obf_srv_delta".to_string(),
                "__obf_srv_mix".to_string(),
                "__OBF_SRV_CELL".to_string(),
                "__obf_srv_res".to_string(),
            )
        };
    let ticket_ident = pick_non_colliding_ident(&ticket_base, &mut used_idents);
    let active_key_ident = pick_non_colliding_ident(&active_key_base, &mut used_idents);
    let delta_ident = pick_non_colliding_ident(&delta_base, &mut used_idents);
    let mix_fn_ident = pick_non_colliding_ident(&mix_fn_base, &mut used_idents);
    let cell_ident = pick_non_colliding_ident(&cell_base, &mut used_idents);
    let res_ident = pick_non_colliding_ident(&res_base, &mut used_idents);
    let mut segments = syn::punctuated::Punctuated::<syn::PathSegment, syn::Token![::]>::new();
    for _ in 0..mod_depth {
        segments.push(syn::PathSegment::from(syn::Ident::new(
            "super",
            proc_macro2::Span::call_site(),
        )));
    }
    segments.push(syn::PathSegment::from(verifier_ident));
    let verifier_path = syn::Path {
        leading_colon: None,
        segments,
    };
    let mut inner_block = block.clone();
    let expected_salted = expected_token_hash ^ secret_mask;
    let expected_commit = derive_ticket_commit(expected_salted, fn_domain);

    let new_block: Block = match mode {
        ServerSplitMode::KeyGated => {
            let mut coupler = KeyGatedInnerCoupler {
                expected_salted,
                active_key_ident: active_key_ident.clone(),
                mix_fn_ident: mix_fn_ident.clone(),
                cell_ident,
                fn_domain,
                lit_counter: 0,
                in_shared_ref: false,
            };
            coupler.visit_block_mut(&mut inner_block);

            let prim_ret = ret_ty
                .and_then(primitive_return_ty_ident)
                .filter(|_| !block_has_early_return_or_try(&inner_block));
            let guarded_body = if let Some(ret_ident) = prim_ret {
                quote! {
                    if #delta_ident == 0u64 {
                        let #res_ident: #ret_ident = #inner_block;
                        (((#res_ident as u64) ^ #delta_ident) as #ret_ident)
                    } else {
                        panic!()
                    }
                }
            } else {
                quote! {
                    if #delta_ident == 0u64 {
                        #inner_block
                    } else {
                        panic!()
                    }
                }
            };

            let active_key_stmt = if allow_dev_fallback {
                let dev_fallback_salted = secret_mask ^ DEV_FALLBACK_HASH;
                quote! {
                    let #active_key_ident: u64 = if cfg!(debug_assertions) && #ticket_ident == #dev_fallback_salted {
                        #expected_salted
                    } else {
                        #ticket_ident
                    };
                }
            } else {
                quote! {
                    let #active_key_ident: u64 = #ticket_ident;
                }
            };

            syn::parse2(quote! {
                {
                    #[inline(always)]
                    fn #mix_fn_ident(k: u64, msg: u64) -> u64 {
                        let k0 = k;
                        let k1 = k.rotate_left(31u32) ^ 0x9e37_79b9_7f4a_7c15u64;
                        let mut v0 = 0x736f_6d65_7073_6575u64 ^ k0;
                        let mut v1 = 0x646f_7261_6e64_6f6du64 ^ k1;
                        let mut v2 = 0x6c79_6765_6e65_7261u64 ^ k0;
                        let mut v3 = 0x7465_6462_7974_6573u64 ^ k1;
                        #[inline(always)]
                        fn sr(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
                            *v0 = v0.wrapping_add(*v1);
                            *v1 = v1.rotate_left(13u32);
                            *v1 ^= *v0;
                            *v0 = v0.rotate_left(32u32);
                            *v2 = v2.wrapping_add(*v3);
                            *v3 = v3.rotate_left(16u32);
                            *v3 ^= *v2;
                            *v0 = v0.wrapping_add(*v3);
                            *v3 = v3.rotate_left(21u32);
                            *v3 ^= *v0;
                            *v2 = v2.wrapping_add(*v1);
                            *v1 = v1.rotate_left(17u32);
                            *v1 ^= *v2;
                            *v2 = v2.rotate_left(32u32);
                        }
                        v3 ^= msg;
                        sr(&mut v0, &mut v1, &mut v2, &mut v3);
                        sr(&mut v0, &mut v1, &mut v2, &mut v3);
                        v0 ^= msg;
                        v2 ^= 0xffu64;
                        sr(&mut v0, &mut v1, &mut v2, &mut v3);
                        sr(&mut v0, &mut v1, &mut v2, &mut v3);
                        sr(&mut v0, &mut v1, &mut v2, &mut v3);
                        sr(&mut v0, &mut v1, &mut v2, &mut v3);
                        v0 ^ v1 ^ v2 ^ v3
                    }
                    let #ticket_ident: u64 = ::core::hint::black_box(#verifier_path(#secret_mask, #fn_domain));
                    #active_key_stmt
                    let #delta_ident: u64 = ::core::hint::black_box(#mix_fn_ident(#active_key_ident, #fn_domain) ^ #expected_commit);
                    #guarded_body
                }
            })
            .expect("valid key-gated client block")
        }
        ServerSplitMode::RemoteStub => syn::parse2(quote! {
            {
                let _ = ::core::hint::black_box(#verifier_path(#secret_mask, #fn_domain));
                panic!()
            }
        })
        .expect("valid remote-stub client block"),
    };

    *block = new_block;
}

/// Transforms the client-side body for functions marked `#[obf(server)]` or listed in `server_split.targets`.
#[allow(clippy::too_many_arguments)]
pub fn transform_client_function_body(
    func: &mut ItemFn,
    mode: ServerSplitMode,
    verifier_fn_name: &str,
    mod_depth: usize,
    fn_domain: u64,
    expected_token_hash: u64,
    secret_mask: u64,
    allow_dev_fallback: bool,
) {
    transform_client_function_body_with_stealth(
        func,
        mode,
        verifier_fn_name,
        mod_depth,
        fn_domain,
        expected_token_hash,
        secret_mask,
        allow_dev_fallback,
        false,
    );
}

/// Stealth-aware variant of [`transform_client_function_body`].
#[allow(clippy::too_many_arguments)]
pub fn transform_client_function_body_with_stealth(
    func: &mut ItemFn,
    mode: ServerSplitMode,
    verifier_fn_name: &str,
    mod_depth: usize,
    fn_domain: u64,
    expected_token_hash: u64,
    secret_mask: u64,
    allow_dev_fallback: bool,
    stealth_names: bool,
) {
    let ret_ty = match &func.sig.output {
        syn::ReturnType::Type(_, ty) => Some((**ty).clone()),
        syn::ReturnType::Default => None,
    };
    let mut param_names = Vec::new();
    for arg in &func.sig.inputs {
        if let syn::FnArg::Typed(pat_ty) = arg {
            obf_parser::collect_pat_idents(&pat_ty.pat, &mut param_names);
        }
    }
    transform_client_block_with_options(
        &mut func.block,
        mode,
        verifier_fn_name,
        mod_depth,
        fn_domain,
        expected_token_hash,
        secret_mask,
        allow_dev_fallback,
        stealth_names,
        ret_ty.as_ref(),
        &param_names,
    );
}

/// Generates the runtime session-key verifier using standard HMAC-SHA256 (RFC 2104)
/// over `(RUSOB_SERVER_KEY, fn_domain)`.
///
/// Supports multiple `#[obf(server)]` functions under a single `RUSOB_SERVER_KEY` master secret,
/// with per-function domain separation and no hex pass-the-hash backdoor.
pub fn build_server_session_verifier_item(
    verifier_fn_name: &str,
    endpoint_env: &str,
    allow_dev_fallback: bool,
) -> Result<Item, syn::Error> {
    let fallback_expr = if allow_dev_fallback {
        "if cfg!(debug_assertions) { ::core::hint::black_box(salt ^ 0xA5A5_5A5A_1357_2468u64) } else { 0u64 }"
    } else {
        "0u64"
    };
    let src = format!(
        r#"
#[allow(dead_code)]
#[inline(never)]
fn {verifier_fn_name}(salt: u64, fn_domain: u64) -> u64 {{
    fn sha256(data: &[u8]) -> [u8; 32] {{
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        ];
        let mut h: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
        ];
        let mut msg = ::std::vec::Vec::from(data);
        let bit_len = (data.len() as u64).wrapping_mul(8u64);
        msg.push(0x80u8);
        while (msg.len() % 64usize) != 56usize {{
            msg.push(0u8);
        }}
        msg.extend_from_slice(&bit_len.to_be_bytes());
        let mut off = 0usize;
        while off < msg.len() {{
            let mut w = [0u32; 64];
            let mut i = 0usize;
            while i < 16usize {{
                let b = off + i * 4usize;
                w[i] = u32::from_be_bytes([msg[b], msg[b + 1usize], msg[b + 2usize], msg[b + 3usize]]);
                i += 1usize;
            }}
            while i < 64usize {{
                let s0 = w[i - 15usize].rotate_right(7u32) ^ w[i - 15usize].rotate_right(18u32) ^ (w[i - 15usize] >> 3u32);
                let s1 = w[i - 2usize].rotate_right(17u32) ^ w[i - 2usize].rotate_right(19u32) ^ (w[i - 2usize] >> 10u32);
                w[i] = w[i - 16usize].wrapping_add(s0).wrapping_add(w[i - 7usize]).wrapping_add(s1);
                i += 1usize;
            }}
            let mut a = h[0]; let mut b = h[1]; let mut c = h[2]; let mut d = h[3];
            let mut e = h[4]; let mut f = h[5]; let mut g = h[6]; let mut hh = h[7];
            let mut r = 0usize;
            while r < 64usize {{
                let s1 = e.rotate_right(6u32) ^ e.rotate_right(11u32) ^ e.rotate_right(25u32);
                let ch = (e & f) ^ ((!e) & g);
                let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[r]).wrapping_add(w[r]);
                let s0 = a.rotate_right(2u32) ^ a.rotate_right(13u32) ^ a.rotate_right(22u32);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                hh = g; g = f; f = e; e = d.wrapping_add(t1);
                d = c; c = b; b = a; a = t1.wrapping_add(t2);
                r += 1usize;
            }}
            h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
            h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
            off += 64usize;
        }}
        let mut out = [0u8; 32];
        let mut i = 0usize;
        while i < 8usize {{
            let bytes = h[i].to_be_bytes();
            out[i * 4usize] = bytes[0];
            out[i * 4usize + 1usize] = bytes[1];
            out[i * 4usize + 2usize] = bytes[2];
            out[i * 4usize + 3usize] = bytes[3];
            i += 1usize;
        }}
        out
    }}
    if let Ok(raw_token) = ::std::env::var({endpoint_env:?}) {{
        if raw_token == "INVALID" || raw_token.is_empty() {{
            return 0u64;
        }}
        let bytes = raw_token.as_bytes();
        let mut key_block = [0u8; 64];
        if bytes.len() > 64usize {{
            let hashed = sha256(bytes);
            key_block[..32usize].copy_from_slice(&hashed);
        }} else {{
            key_block[..bytes.len()].copy_from_slice(bytes);
        }}
        let mut inner = ::std::vec::Vec::with_capacity(72usize);
        let mut outer = ::std::vec::Vec::with_capacity(96usize);
        for &b in &key_block {{
            inner.push(b ^ 0x36u8);
            outer.push(b ^ 0x5cu8);
        }}
        inner.extend_from_slice(&fn_domain.to_le_bytes());
        let inner_hash = sha256(&inner);
        outer.extend_from_slice(&inner_hash);
        let digest = sha256(&outer);
        let mac = u64::from_le_bytes([
            digest[0], digest[1], digest[2], digest[3],
            digest[4], digest[5], digest[6], digest[7],
        ]);
        return ::core::hint::black_box(mac ^ salt);
    }}
    {fallback_expr}
}}
"#
    );
    syn::parse_str::<Item>(&src)
}
