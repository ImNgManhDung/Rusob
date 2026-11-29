pub mod ast_lower;
pub mod codegen;
pub mod ir;
pub mod lowering;
pub mod type_infer;
pub mod types;

pub use codegen::{
    compile_impl_item_fn, compile_impl_item_fn_in_type, compile_item_fn, CompiledUnit,
};
pub use ir::HostCallKind;
pub use type_infer::{
    impl_target_type_name, inherent_impl_type_name, is_shield_injected_stmt, FileFnSigMap,
    UnsupportedReason,
};
pub use types::{
    VmScalar, VmType, OPTION_TAG_NONE, OPTION_TAG_SOME, PAIR_TAG_UNINIT, RESULT_TAG_ERR,
    RESULT_TAG_OK,
};
