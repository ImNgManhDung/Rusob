use crate::isa::opcode::{BitUnaryKind, CastMode};
use proc_macro2::TokenStream;
use quote::quote;
use syn::{GenericArgument, PathArguments, ReturnType, Type};

pub const OPTION_TAG_NONE: u64 = 0;
pub const OPTION_TAG_SOME: u64 = 1;
pub const RESULT_TAG_OK: u64 = 0;
pub const RESULT_TAG_ERR: u64 = 1;
pub const PAIR_TAG_UNINIT: u64 = u64::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VmScalar {
    Unit,
    Bool,
    Char,
    I8,
    I16,
    I32,
    I64,
    Isize,
    U8,
    U16,
    U32,
    U64,
    Usize,
}

impl VmScalar {
    pub fn to_vm_type(self) -> VmType {
        match self {
            Self::Unit => VmType::Unit,
            Self::Bool => VmType::Bool,
            Self::Char => VmType::Char,
            Self::I8 => VmType::I8,
            Self::I16 => VmType::I16,
            Self::I32 => VmType::I32,
            Self::I64 => VmType::I64,
            Self::Isize => VmType::Isize,
            Self::U8 => VmType::U8,
            Self::U16 => VmType::U16,
            Self::U32 => VmType::U32,
            Self::U64 => VmType::U64,
            Self::Usize => VmType::Usize,
        }
    }

    pub fn from_vm_type(ty: VmType) -> Option<Self> {
        match ty {
            VmType::Unit => Some(Self::Unit),
            VmType::Bool => Some(Self::Bool),
            VmType::Char => Some(Self::Char),
            VmType::I8 => Some(Self::I8),
            VmType::I16 => Some(Self::I16),
            VmType::I32 => Some(Self::I32),
            VmType::I64 => Some(Self::I64),
            VmType::Isize => Some(Self::Isize),
            VmType::U8 => Some(Self::U8),
            VmType::U16 => Some(Self::U16),
            VmType::U32 => Some(Self::U32),
            VmType::U64 => Some(Self::U64),
            VmType::Usize => Some(Self::Usize),
            VmType::Option(_)
            | VmType::Result(_, _)
            | VmType::ByteSlice
            | VmType::MutByteSlice
            | VmType::StrSlice => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VmType {
    Unit,
    Bool,
    Char,
    I8,
    I16,
    I32,
    I64,
    Isize,
    U8,
    U16,
    U32,
    U64,
    Usize,
    Option(VmScalar),
    Result(VmScalar, VmScalar),
    ByteSlice,
    MutByteSlice,
    StrSlice,
}

impl VmType {
    pub fn from_syn_type(ty: &Type) -> Option<Self> {
        match ty {
            Type::Tuple(tup) if tup.elems.is_empty() => Some(Self::Unit),
            Type::Paren(p) => Self::from_syn_type(&p.elem),
            Type::Group(g) => Self::from_syn_type(&g.elem),
            Type::Path(tp) if tp.qself.is_none() => {
                if tp.path.leading_colon.is_none() && tp.path.segments.len() == 1 {
                    let seg = &tp.path.segments[0];
                    if seg.arguments.is_empty() {
                        return match seg.ident.to_string().as_str() {
                            "bool" => Some(Self::Bool),
                            "char" => Some(Self::Char),
                            "i8" => Some(Self::I8),
                            "i16" => Some(Self::I16),
                            "i32" => Some(Self::I32),
                            "i64" => Some(Self::I64),
                            "isize" => Some(Self::Isize),
                            "u8" => Some(Self::U8),
                            "u16" => Some(Self::U16),
                            "u32" => Some(Self::U32),
                            "u64" => Some(Self::U64),
                            "usize" => Some(Self::Usize),
                            _ => None,
                        };
                    }
                }
                parse_option_or_result_type(&tp.path)
            }
            Type::Reference(r) if r.mutability.is_none() => match &*r.elem {
                Type::Path(tp)
                    if tp.qself.is_none()
                        && tp.path.segments.len() == 1
                        && tp.path.segments[0].ident == "str" =>
                {
                    Some(Self::StrSlice)
                }
                Type::Slice(sl) if matches!(Self::from_syn_type(&sl.elem), Some(Self::U8)) => {
                    Some(Self::ByteSlice)
                }
                _ => None,
            },
            Type::Reference(r) if r.mutability.is_some() => match &*r.elem {
                Type::Slice(sl) if matches!(Self::from_syn_type(&sl.elem), Some(Self::U8)) => {
                    Some(Self::MutByteSlice)
                }
                _ => None,
            },
            _ => None,
        }
    }

    pub fn from_return_type(ret: &ReturnType) -> Option<Self> {
        match ret {
            ReturnType::Default => Some(Self::Unit),
            ReturnType::Type(_, ty) => Self::from_syn_type(ty),
        }
    }

    /// Parses a Rust integer literal suffix into a `VmType`.
    ///
    /// Returns `Ok(None)` for unsuffixed literals (`""`), `Ok(Some(ty))` for supported
    /// integer widths, and `Err(suffix)` for unsupported suffixes such as `"i128"` or `"u128"`.
    pub fn from_int_suffix(suffix: &str) -> Result<Option<Self>, &str> {
        match suffix {
            "" => Ok(None),
            "i8" => Ok(Some(Self::I8)),
            "i16" => Ok(Some(Self::I16)),
            "i32" => Ok(Some(Self::I32)),
            "i64" => Ok(Some(Self::I64)),
            "isize" => Ok(Some(Self::Isize)),
            "u8" => Ok(Some(Self::U8)),
            "u16" => Ok(Some(Self::U16)),
            "u32" => Ok(Some(Self::U32)),
            "u64" => Ok(Some(Self::U64)),
            "usize" => Ok(Some(Self::Usize)),
            other => Err(other),
        }
    }

    pub fn is_integer(self) -> bool {
        matches!(
            self,
            Self::I8
                | Self::I16
                | Self::I32
                | Self::I64
                | Self::Isize
                | Self::U8
                | Self::U16
                | Self::U32
                | Self::U64
                | Self::Usize
        )
    }

    pub fn is_word_value(self) -> bool {
        !matches!(
            self,
            Self::Option(_)
                | Self::Result(_, _)
                | Self::ByteSlice
                | Self::MutByteSlice
                | Self::StrSlice
        )
    }

    pub fn is_tagged_enum(self) -> bool {
        matches!(self, Self::Option(_) | Self::Result(_, _))
    }

    pub fn as_scalar(self) -> Option<VmScalar> {
        VmScalar::from_vm_type(self)
    }

    pub fn is_slice(self) -> bool {
        matches!(self, Self::ByteSlice | Self::MutByteSlice | Self::StrSlice)
    }

    pub fn is_mut_slice(self) -> bool {
        matches!(self, Self::MutByteSlice)
    }

    pub fn is_signed(self) -> bool {
        matches!(
            self,
            Self::I8 | Self::I16 | Self::I32 | Self::I64 | Self::Isize
        )
    }

    /// Returns bit width (8/16/32/64) or 0 for pointer-sized `usize`/`isize`.
    pub fn bit_width(self) -> u8 {
        match self {
            Self::I8 | Self::U8 => 8,
            Self::I16 | Self::U16 => 16,
            Self::I32 | Self::U32 | Self::Char => 32,
            Self::I64 | Self::U64 => 64,
            Self::Isize | Self::Usize => 0,
            Self::Bool => 1,
            _ => 64,
        }
    }

    pub fn cast_mode(self) -> Option<CastMode> {
        match self {
            Self::Bool => Some(CastMode::Bool),
            Self::U8 => Some(CastMode::U8),
            Self::I8 => Some(CastMode::I8),
            Self::U16 => Some(CastMode::U16),
            Self::I16 => Some(CastMode::I16),
            Self::U32 => Some(CastMode::U32),
            Self::I32 => Some(CastMode::I32),
            Self::U64 => Some(CastMode::U64),
            Self::I64 => Some(CastMode::I64),
            Self::Usize => Some(CastMode::Usize),
            Self::Isize => Some(CastMode::Isize),
            Self::Char => Some(CastMode::Char),
            Self::Unit
            | Self::Option(_)
            | Self::Result(_, _)
            | Self::ByteSlice
            | Self::MutByteSlice
            | Self::StrSlice => None,
        }
    }

    pub fn pack_bit_unary(self, kind: BitUnaryKind) -> Option<u8> {
        if !self.is_integer() {
            return None;
        }
        Some(kind.pack(self.bit_width()))
    }

    pub fn to_u64_expr(self, expr: TokenStream) -> TokenStream {
        match self {
            Self::Unit => quote! { { #expr; 0u64 } },
            Self::Bool => quote! { if #expr { 1u64 } else { 0u64 } },
            Self::Char => quote! { ((#expr) as u32) as u64 },
            Self::I8 | Self::I16 | Self::I32 | Self::I64 | Self::Isize => {
                quote! { ((#expr) as i64) as u64 }
            }
            Self::U8 | Self::U16 | Self::U32 | Self::U64 | Self::Usize => {
                quote! { (#expr) as u64 }
            }
            Self::Option(_)
            | Self::Result(_, _)
            | Self::ByteSlice
            | Self::MutByteSlice
            | Self::StrSlice => {
                unreachable!("non-word type does not convert to single u64")
            }
        }
    }

    pub fn from_u64_expr(self, val_expr: TokenStream) -> TokenStream {
        match self {
            Self::Unit => quote! { { let _ = #val_expr; () } },
            Self::Bool => quote! { (#val_expr) != 0u64 },
            Self::Char => quote! { ::core::char::from_u32((#val_expr) as u32).unwrap_or('\0') },
            Self::I8 => quote! { (#val_expr) as i8 },
            Self::I16 => quote! { (#val_expr) as i16 },
            Self::I32 => quote! { (#val_expr) as i32 },
            Self::I64 => quote! { (#val_expr) as i64 },
            Self::Isize => quote! { (#val_expr) as isize },
            Self::U8 => quote! { (#val_expr) as u8 },
            Self::U16 => quote! { (#val_expr) as u16 },
            Self::U32 => quote! { (#val_expr) as u32 },
            Self::U64 => quote! { #val_expr },
            Self::Usize => quote! { (#val_expr) as usize },
            Self::Option(_)
            | Self::Result(_, _)
            | Self::ByteSlice
            | Self::MutByteSlice
            | Self::StrSlice => {
                unreachable!("non-word type cannot be reconstructed from single u64")
            }
        }
    }
}

fn parse_option_or_result_type(path: &syn::Path) -> Option<VmType> {
    if path.segments.is_empty() {
        return None;
    }
    let last_idx = path.segments.len() - 1;
    for seg in path.segments.iter().take(last_idx) {
        if !seg.arguments.is_empty() {
            return None;
        }
    }
    let idents: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    let names: Vec<&str> = idents.iter().map(String::as_str).collect();
    let last_args = match &path.segments[last_idx].arguments {
        PathArguments::AngleBracketed(ab) => &ab.args,
        _ => return None,
    };

    let is_option = if path.leading_colon.is_some() {
        matches!(
            names.as_slice(),
            ["core", "option", "Option"] | ["std", "option", "Option"]
        )
    } else {
        matches!(
            names.as_slice(),
            ["Option"] | ["core", "option", "Option"] | ["std", "option", "Option"]
        )
    };
    if is_option {
        if last_args.len() != 1 {
            return None;
        }
        let GenericArgument::Type(inner_ty) = &last_args[0] else {
            return None;
        };
        let scalar = VmType::from_syn_type(inner_ty)?.as_scalar()?;
        return Some(VmType::Option(scalar));
    }

    let is_result = if path.leading_colon.is_some() {
        matches!(
            names.as_slice(),
            ["core", "result", "Result"] | ["std", "result", "Result"]
        )
    } else {
        matches!(
            names.as_slice(),
            ["Result"] | ["core", "result", "Result"] | ["std", "result", "Result"]
        )
    };
    if is_result {
        if last_args.len() != 2 {
            return None;
        }
        let (GenericArgument::Type(ok_ty), GenericArgument::Type(err_ty)) =
            (&last_args[0], &last_args[1])
        else {
            return None;
        };
        let ok_scalar = VmType::from_syn_type(ok_ty)?.as_scalar()?;
        let err_scalar = VmType::from_syn_type(err_ty)?.as_scalar()?;
        return Some(VmType::Result(ok_scalar, err_scalar));
    }

    None
}
