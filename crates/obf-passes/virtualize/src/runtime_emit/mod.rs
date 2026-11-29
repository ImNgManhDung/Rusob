pub mod antidebug_emit;
pub mod stub_codegen;
pub mod vm_codegen;

pub use stub_codegen::replace_fn_body_with_stub;
pub use vm_codegen::{emit_vm_runtime_items, VmRuntimeNames};
