use crate::advisor::CandidateRecommendation;
use quote::quote;
use serde::{Deserialize, Serialize};
use syn::{ImplItemFn, ItemFn, Signature};

/// Metadata and source of a function extracted for server execution (`#[obf(server)]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedServerFunction {
    pub fn_name: String,
    pub file: String,
    #[serde(default)]
    pub mod_path: Vec<String>,
    #[serde(default)]
    pub fn_domain: String,
    #[serde(default)]
    pub impl_type: Option<String>,
    pub route_path: String,
    pub session_token_hash: String,
    pub signature: String,
    pub original_rust_source: String,
}

/// Server manifest containing extracted functions and recommended sensitive candidates.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerLogicManifest {
    pub seed: u64,
    #[serde(default)]
    pub master_session_key: String,
    pub extracted_functions: Vec<ExtractedServerFunction>,
    pub recommended_candidates: Vec<CandidateRecommendation>,
}

fn sanitize_route_segment(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect()
}

fn extract_server_function_parts(
    sig: &Signature,
    original_rust_source: String,
    file_path: &str,
    fn_domain: u64,
    token_hash: u64,
    impl_type: Option<&str>,
    mod_path: &[String],
) -> ExtractedServerFunction {
    let fn_name = sig.ident.to_string();
    let signature = quote!(#sig).to_string();
    let route_path = if mod_path.is_empty() && impl_type.is_none() {
        format!("/rpc/v1/{fn_name}")
    } else {
        let mut parts: Vec<String> = mod_path.to_vec();
        if let Some(ty) = impl_type {
            let sanitized = sanitize_route_segment(ty);
            if !sanitized.is_empty() {
                parts.push(sanitized);
            }
        }
        parts.push(fn_name.clone());
        format!("/rpc/v1/{}", parts.join("/"))
    };

    ExtractedServerFunction {
        route_path,
        fn_name,
        file: file_path.to_string(),
        mod_path: mod_path.to_vec(),
        fn_domain: format!("0x{fn_domain:016x}"),
        impl_type: impl_type.map(ToOwned::to_owned),
        session_token_hash: format!("0x{token_hash:016x}"),
        signature,
        original_rust_source,
    }
}

pub fn extract_server_function(
    func: &ItemFn,
    file_path: &str,
    fn_domain: u64,
    token_hash: u64,
) -> ExtractedServerFunction {
    extract_server_function_in_mod(func, file_path, fn_domain, token_hash, &[])
}

pub fn extract_server_function_in_mod(
    func: &ItemFn,
    file_path: &str,
    fn_domain: u64,
    token_hash: u64,
    mod_path: &[String],
) -> ExtractedServerFunction {
    extract_server_function_parts(
        &func.sig,
        quote!(#func).to_string(),
        file_path,
        fn_domain,
        token_hash,
        None,
        mod_path,
    )
}

pub fn extract_server_impl_fn(
    func: &ImplItemFn,
    file_path: &str,
    fn_domain: u64,
    token_hash: u64,
    impl_type: Option<&str>,
) -> ExtractedServerFunction {
    extract_server_impl_fn_in_mod(func, file_path, fn_domain, token_hash, impl_type, &[])
}

pub fn extract_server_impl_fn_in_mod(
    func: &ImplItemFn,
    file_path: &str,
    fn_domain: u64,
    token_hash: u64,
    impl_type: Option<&str>,
    mod_path: &[String],
) -> ExtractedServerFunction {
    extract_server_function_parts(
        &func.sig,
        quote!(#func).to_string(),
        file_path,
        fn_domain,
        token_hash,
        impl_type,
        mod_path,
    )
}
