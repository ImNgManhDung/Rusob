use crate::compiler::ast_lower::{lower_fn_to_ir, lower_impl_fn_to_ir};
use crate::compiler::ir::{HostCallSpec, IrFunction};
use crate::compiler::lowering::{encode_instructions, lower_ir_to_instructions};
use crate::compiler::type_infer::{
    validate_and_infer, validate_impl_fn_in_type_and_infer, FileFnSigMap, ResolvedTypes,
    UnsupportedReason,
};
use crate::compiler::types::VmType;
use crate::isa::encoding::Instruction;
use crate::isa::opcode_table::OpcodeTable;
use syn::{ImplItemFn, ItemFn};

#[derive(Debug, Clone)]
pub struct CompiledUnit {
    pub id: u32,
    pub fn_name: String,
    pub param_bindings: Vec<(String, VmType)>,
    pub ret_type: VmType,
    pub instrs: Vec<Instruction>,
    pub plain_bytecode: Vec<u8>,
    pub local_slots: usize,
    pub host_calls: Vec<HostCallSpec>,
}

fn finish_compiled_unit(
    unit_id: u32,
    types: ResolvedTypes,
    ir: IrFunction,
    table: &OpcodeTable,
    max_locals: usize,
) -> Result<CompiledUnit, UnsupportedReason> {
    let (instrs, local_slots) = lower_ir_to_instructions(&ir, max_locals)?;
    let plain_bytecode = encode_instructions(&instrs, table);

    Ok(CompiledUnit {
        id: unit_id,
        fn_name: ir.name,
        param_bindings: types.param_types,
        ret_type: types.ret_type,
        instrs,
        plain_bytecode,
        local_slots,
        host_calls: ir.host_calls,
    })
}

pub fn compile_item_fn(
    unit_id: u32,
    func: &ItemFn,
    file_sigs: &FileFnSigMap,
    current_mod: &[String],
    table: &OpcodeTable,
    max_locals: usize,
) -> Result<CompiledUnit, UnsupportedReason> {
    let types = validate_and_infer(func, file_sigs, current_mod)?;
    let max_u8 = max_locals.min(255) as u8;
    let ir = lower_fn_to_ir(func, &types, file_sigs, current_mod, max_u8)?;
    finish_compiled_unit(unit_id, types, ir, table, max_locals)
}

pub fn compile_impl_item_fn(
    unit_id: u32,
    func: &ImplItemFn,
    file_sigs: &FileFnSigMap,
    current_mod: &[String],
    table: &OpcodeTable,
    max_locals: usize,
) -> Result<CompiledUnit, UnsupportedReason> {
    compile_impl_item_fn_in_type(
        unit_id,
        func,
        file_sigs,
        current_mod,
        None,
        table,
        max_locals,
    )
}

pub fn compile_impl_item_fn_in_type(
    unit_id: u32,
    func: &ImplItemFn,
    file_sigs: &FileFnSigMap,
    current_mod: &[String],
    current_impl_ty: Option<&str>,
    table: &OpcodeTable,
    max_locals: usize,
) -> Result<CompiledUnit, UnsupportedReason> {
    let types = validate_impl_fn_in_type_and_infer(func, file_sigs, current_mod, current_impl_ty)?;
    let max_u8 = max_locals.min(255) as u8;
    let ir = lower_impl_fn_to_ir(func, &types, file_sigs, current_mod, max_u8)?;
    finish_compiled_unit(unit_id, types, ir, table, max_locals)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    fn compile_src(src: &str, max_locals: usize) -> Result<CompiledUnit, UnsupportedReason> {
        let file: syn::File = syn::parse_str(src).expect("valid rust source");
        let file_sigs = FileFnSigMap::collect(&file);
        let func = file
            .items
            .iter()
            .find_map(|item| match item {
                syn::Item::Fn(f) => Some(f),
                _ => None,
            })
            .expect("expected a function");
        let mut rng = StdRng::seed_from_u64(0x1234_5678);
        let table = OpcodeTable::generate(&mut rng);
        compile_item_fn(0, func, &file_sigs, &[], &table, max_locals)
    }

    #[test]
    fn test_rejects_function_exceeding_max_locals_in_params() {
        let src = r#"
            fn too_many_params(a: u64, b: u64, c: u64, d: u64, e: u64) -> u64 {
                a.wrapping_add(b).wrapping_add(c).wrapping_add(d).wrapping_add(e)
            }
        "#;
        let err = compile_src(src, 4)
            .expect_err("expected Err(UnsupportedReason) when params exceed max_locals");
        assert!(
            err.0.contains("max_locals"),
            "unexpected error message: {}",
            err.0
        );
    }

    #[test]
    fn test_rejects_function_exceeding_max_locals_in_body() {
        let src = r#"
            fn too_many_locals(x: u64) -> u64 {
                let a = x.wrapping_add(1);
                let b = a.wrapping_add(2);
                let c = b.wrapping_add(3);
                let d = c.wrapping_add(4);
                let e = d.wrapping_add(5);
                a.wrapping_add(b).wrapping_add(c).wrapping_add(d).wrapping_add(e)
            }
        "#;
        let err = compile_src(src, 4)
            .expect_err("expected Err(UnsupportedReason) when locals exceed max_locals");
        assert!(
            err.0.contains("max_locals"),
            "unexpected error message: {}",
            err.0
        );
    }

    #[test]
    fn test_rejects_function_exceeding_max_locals_in_reg_alloc() {
        let src = r#"
            fn too_many_live_regs(x: u64) -> u64 {
                (x.wrapping_add(1).wrapping_mul(3))
                    .wrapping_add(x.wrapping_add(2).wrapping_mul(5))
            }
        "#;
        let err = compile_src(src, 2)
            .expect_err("expected Err(UnsupportedReason) when reg alloc exceeds max_locals");
        assert!(
            err.0.contains("max_locals"),
            "unexpected error message: {}",
            err.0
        );
    }
}
