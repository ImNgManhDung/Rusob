use proc_macro2::{Ident, Span};
use quote::quote;
use syn::{Block, FnArg, Pat, Signature, Stmt};

use crate::compiler::{
    is_shield_injected_stmt, CompiledUnit, HostCallKind, VmScalar, VmType, OPTION_TAG_NONE,
    OPTION_TAG_SOME, PAIR_TAG_UNINIT, RESULT_TAG_ERR, RESULT_TAG_OK,
};

/// Replaces a compiled function's body with a stub that delegates execution to the VM runtime,
/// preserving any leading `runtime-shield` probe statements and normalizing `mut` param bindings.
pub fn replace_fn_body_with_stub(
    sig: &mut Signature,
    block: &mut Block,
    unit: &CompiledUnit,
    exec_ident: &Ident,
    mod_depth: usize,
    stealth_names: bool,
) {
    // Strip `mut` on parameter idents to avoid unused_mut warnings in the stub wrapper.
    for input in &mut sig.inputs {
        if let FnArg::Typed(pt) = input {
            if let Pat::Ident(pi) = pt.pat.as_mut() {
                pi.mutability = None;
            }
        }
    }

    let preserved_shields: Vec<Stmt> = block
        .stmts
        .iter()
        .take_while(|s| is_shield_injected_stmt(s))
        .cloned()
        .collect();

    let mut word_arg_exprs = Vec::new();
    let mut slice_arg_exprs = Vec::new();
    let mut mut_slice_arg_exprs = Vec::new();
    for (name, ty) in &unit.param_bindings {
        let p_ident = Ident::new(name, Span::call_site());
        if ty.is_word_value() {
            word_arg_exprs.push(ty.to_u64_expr(quote!(#p_ident)));
        } else {
            match ty {
                VmType::Option(s) => {
                    let tag_some = OPTION_TAG_SOME;
                    let tag_none = OPTION_TAG_NONE;
                    word_arg_exprs.push(quote! {
                        match #p_ident {
                            ::core::option::Option::Some(_) => #tag_some,
                            ::core::option::Option::None => #tag_none,
                        }
                    });
                    let pay_expr = if *s == VmScalar::Unit {
                        quote! {
                            match #p_ident {
                                ::core::option::Option::Some(_) => 0u64,
                                ::core::option::Option::None => 0u64,
                            }
                        }
                    } else {
                        let conv = s.to_vm_type().to_u64_expr(quote!(__v));
                        quote! {
                            match #p_ident {
                                ::core::option::Option::Some(__v) => #conv,
                                ::core::option::Option::None => 0u64,
                            }
                        }
                    };
                    word_arg_exprs.push(pay_expr);
                }
                VmType::Result(ok_s, err_s) => {
                    let tag_ok = RESULT_TAG_OK;
                    let tag_err = RESULT_TAG_ERR;
                    word_arg_exprs.push(quote! {
                        match #p_ident {
                            ::core::result::Result::Ok(_) => #tag_ok,
                            ::core::result::Result::Err(_) => #tag_err,
                        }
                    });
                    let ok_arm = if *ok_s == VmScalar::Unit {
                        quote! { ::core::result::Result::Ok(_) => 0u64, }
                    } else {
                        let conv = ok_s.to_vm_type().to_u64_expr(quote!(__v));
                        quote! { ::core::result::Result::Ok(__v) => #conv, }
                    };
                    let err_arm = if *err_s == VmScalar::Unit {
                        quote! { ::core::result::Result::Err(_) => 0u64, }
                    } else {
                        let conv = err_s.to_vm_type().to_u64_expr(quote!(__e));
                        quote! { ::core::result::Result::Err(__e) => #conv, }
                    };
                    word_arg_exprs.push(quote! {
                        match #p_ident {
                            #ok_arm
                            #err_arm
                        }
                    });
                }
                VmType::ByteSlice => slice_arg_exprs.push(quote!(#p_ident)),
                VmType::StrSlice => slice_arg_exprs.push(quote!(#p_ident.as_bytes())),
                VmType::MutByteSlice => mut_slice_arg_exprs.push(quote!(#p_ident)),
                _ => unreachable!(),
            }
        }
    }

    let word_count = word_arg_exprs.len();
    let slice_count = slice_arg_exprs.len();
    let mut_slice_count = mut_slice_arg_exprs.len();

    let unit_id = unit.id as usize;
    let stub_tag = ((unit_id as u32).wrapping_mul(0x9e37_79b9) ^ 0x5a3c_a5c3) & 0x00ff_ffff;
    let pfx = if stealth_names { "rt" } else { "__vm" };
    let vm_args_ident = Ident::new(&format!("{pfx}_args_{stub_tag:06x}"), Span::call_site());
    let vm_slices_ident = Ident::new(&format!("{pfx}_slices_{stub_tag:06x}"), Span::call_site());
    let vm_mut_slices_ident = Ident::new(
        &format!("{pfx}_mut_slices_{stub_tag:06x}"),
        Span::call_site(),
    );
    let vm_host_ident = Ident::new(&format!("{pfx}_host_{stub_tag:06x}"), Span::call_site());
    let vm_out_ident = Ident::new(&format!("{pfx}_out_{stub_tag:06x}"), Span::call_site());
    let vm_raw_ident = Ident::new(&format!("{pfx}_raw_{stub_tag:06x}"), Span::call_site());

    let args_stmt = quote! {
        let #vm_args_ident: [u64; #word_count] = [ #(#word_arg_exprs),* ];
    };
    let slices_stmt = quote! {
        let #vm_slices_ident: [&[u8]; #slice_count] = [ #(#slice_arg_exprs),* ];
    };
    let (mut_slices_stmt, mut_slices_arg) = if mut_slice_count == 0 {
        (quote! {}, quote! { &mut [] })
    } else {
        (
            quote! {
                let mut #vm_mut_slices_ident: [&mut [u8]; #mut_slice_count] = [ #(#mut_slice_arg_exprs),* ];
            },
            quote! { &mut #vm_mut_slices_ident },
        )
    };

    let host_closure = if unit.host_calls.is_empty() {
        quote! {
            let mut #vm_host_ident = |_hc_id: u16, _hc_args: &[u64]| -> u64 { 0u64 };
        }
    } else {
        let mut match_arms = Vec::with_capacity(unit.host_calls.len());
        for hc in &unit.host_calls {
            let id_lit = hc.id;
            let callee = &hc.callee;
            let mut conv_args = Vec::with_capacity(hc.arg_types.len());
            for (idx, &arg_ty) in hc.arg_types.iter().enumerate() {
                if !arg_ty.is_word_value() {
                    // Unsupported non-word host args shouldn't occur because type_infer rejects them.
                    continue;
                }
                conv_args.push(arg_ty.from_u64_expr(quote!(_hc_args[#idx])));
            }
            match hc.kind {
                HostCallKind::SelfFieldRead => {
                    let ret_conv = hc.ret_type.to_u64_expr(quote!(self.#callee));
                    match_arms.push(quote! {
                        #id_lit => {
                            #ret_conv
                        }
                    });
                }
                HostCallKind::SelfFieldWrite => {
                    let val_expr = conv_args.into_iter().next().unwrap_or_else(|| quote!(0u64));
                    match_arms.push(quote! {
                        #id_lit => {
                            self.#callee = #val_expr;
                            0u64
                        }
                    });
                }
                HostCallKind::FnCall => {
                    if hc.ret_type == VmType::Unit || hc.discard_ret {
                        match_arms.push(quote! {
                            #id_lit => {
                                #callee(#(#conv_args),*);
                                0u64
                            }
                        });
                    } else {
                        let ret_conv = hc.ret_type.to_u64_expr(quote!(#callee(#(#conv_args),*)));
                        match_arms.push(quote! {
                            #id_lit => {
                                #ret_conv
                            }
                        });
                    }
                }
            }
        }
        quote! {
            let mut #vm_host_ident = |__hc_id: u16, _hc_args: &[u64]| -> u64 {
                match __hc_id {
                    #(#match_arms)*
                    _ => 0u64,
                }
            };
        }
    };

    let super_prefix: Vec<Ident> = (0..mod_depth)
        .map(|_| Ident::new("super", Span::call_site()))
        .collect();
    let exec_call_path = if super_prefix.is_empty() {
        quote!(#exec_ident)
    } else {
        quote!(#(#super_prefix)::*::#exec_ident)
    };

    let (exec_stmt, ret_expr) = match unit.ret_type {
        VmType::Option(inner_s) => {
            let some_val = inner_s
                .to_vm_type()
                .from_u64_expr(quote!(#vm_out_ident[1usize]));
            let tag_uninit = PAIR_TAG_UNINIT;
            let tag_some = OPTION_TAG_SOME;
            let tag_none = OPTION_TAG_NONE;
            (
                quote! {
                    let mut #vm_out_ident: [u64; 2] = [#tag_uninit, 0u64];
                    let _ = #exec_call_path(#unit_id, &#vm_args_ident, &#vm_slices_ident, #mut_slices_arg, &mut #vm_out_ident, &mut #vm_host_ident);
                },
                quote! {
                    if #vm_out_ident[0usize] == #tag_some {
                        ::core::option::Option::Some(#some_val)
                    } else if #vm_out_ident[0usize] == #tag_none {
                        ::core::option::Option::None
                    } else {
                        ::core::panic!()
                    }
                },
            )
        }
        VmType::Result(ok_s, err_s) => {
            let ok_val = ok_s
                .to_vm_type()
                .from_u64_expr(quote!(#vm_out_ident[1usize]));
            let err_val = err_s
                .to_vm_type()
                .from_u64_expr(quote!(#vm_out_ident[1usize]));
            let tag_uninit = PAIR_TAG_UNINIT;
            let tag_ok = RESULT_TAG_OK;
            let tag_err = RESULT_TAG_ERR;
            (
                quote! {
                    let mut #vm_out_ident: [u64; 2] = [#tag_uninit, 0u64];
                    let _ = #exec_call_path(#unit_id, &#vm_args_ident, &#vm_slices_ident, #mut_slices_arg, &mut #vm_out_ident, &mut #vm_host_ident);
                },
                quote! {
                    if #vm_out_ident[0usize] == #tag_ok {
                        ::core::result::Result::Ok(#ok_val)
                    } else if #vm_out_ident[0usize] == #tag_err {
                        ::core::result::Result::Err(#err_val)
                    } else {
                        ::core::panic!()
                    }
                },
            )
        }
        other => (
            quote! {
                let #vm_raw_ident: u64 = #exec_call_path(#unit_id, &#vm_args_ident, &#vm_slices_ident, #mut_slices_arg, &mut [], &mut #vm_host_ident);
            },
            other.from_u64_expr(quote!(#vm_raw_ident)),
        ),
    };

    let new_block_ts = quote! {{
        #(#preserved_shields)*
        #args_stmt
        #slices_stmt
        #mut_slices_stmt
        #host_closure
        #exec_stmt
        #ret_expr
    }};

    *block = syn::parse2(new_block_ts).expect("valid virtualized stub block");
}
