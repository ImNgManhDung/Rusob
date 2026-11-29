use serde::{Deserialize, Serialize};
use syn::visit::{self, Visit};
use syn::{BinOp, Block, Expr, ImplItemFn, ItemFn, Lit, Signature};

/// Candidate recommendation for server-side extraction (`#[obf(server)]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateRecommendation {
    pub fn_name: String,
    pub file: String,
    #[serde(default)]
    pub mod_path: Vec<String>,
    pub score: u32,
    pub reasons: Vec<String>,
}

struct SensitivityScanner {
    score: u32,
    bitwise_ops: usize,
    sensitive_literals: usize,
    reasons: Vec<String>,
}

const SENSITIVE_KEYWORDS: &[&str] = &[
    "license",
    "secret",
    "token",
    "key",
    "auth",
    "verify",
    "signature",
    "decrypt",
    "encrypt",
    "score",
    "enterprise",
];

impl<'ast> Visit<'ast> for SensitivityScanner {
    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if matches!(
            node.op,
            BinOp::BitXor(_)
                | BinOp::BitAnd(_)
                | BinOp::BitOr(_)
                | BinOp::Shl(_)
                | BinOp::Shr(_)
                | BinOp::Mul(_)
        ) {
            self.bitwise_ops += 1;
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_lit(&mut self, node: &'ast Lit) {
        if let Lit::Str(s) = node {
            let lower = s.value().to_lowercase();
            if SENSITIVE_KEYWORDS.iter().any(|kw| lower.contains(kw)) {
                self.sensitive_literals += 1;
            }
        }
        visit::visit_lit(self, node);
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        visit::visit_expr(self, node);
    }
}

fn analyze_sensitivity_parts(
    sig: &Signature,
    block: &Block,
    file_path: &str,
) -> Option<CandidateRecommendation> {
    let fn_name = sig.ident.to_string();
    if fn_name.starts_with("__obf_") || fn_name == "main" {
        return None;
    }

    let mut scanner = SensitivityScanner {
        score: 0,
        bitwise_ops: 0,
        sensitive_literals: 0,
        reasons: Vec::new(),
    };

    let lower_name = fn_name.to_lowercase();
    if SENSITIVE_KEYWORDS.iter().any(|kw| lower_name.contains(kw)) {
        scanner.score += 40;
        scanner.reasons.push(format!(
            "Function name '{fn_name}' matches sensitive domain keyword"
        ));
    }

    scanner.visit_signature(sig);
    scanner.visit_block(block);

    if scanner.bitwise_ops >= 2 {
        scanner.score += (scanner.bitwise_ops as u32 * 10).min(40);
        scanner.reasons.push(format!(
            "Contains {} arithmetic/bitwise operations",
            scanner.bitwise_ops
        ));
    }
    if scanner.sensitive_literals > 0 {
        scanner.score += (scanner.sensitive_literals as u32 * 25).min(50);
        scanner.reasons.push(format!(
            "References {} security/license string literal(s)",
            scanner.sensitive_literals
        ));
    }

    if scanner.score >= 40 {
        Some(CandidateRecommendation {
            fn_name,
            file: file_path.to_string(),
            mod_path: Vec::new(),
            score: scanner.score.min(100),
            reasons: scanner.reasons,
        })
    } else {
        None
    }
}

/// Scores an AST function by sensitivity heuristics to recommend server extraction.
pub fn analyze_function_sensitivity(
    func: &ItemFn,
    file_path: &str,
) -> Option<CandidateRecommendation> {
    analyze_sensitivity_parts(&func.sig, &func.block, file_path)
}

/// Scores an `impl` method by sensitivity heuristics to recommend server extraction.
pub fn analyze_impl_fn_sensitivity(
    func: &ImplItemFn,
    file_path: &str,
) -> Option<CandidateRecommendation> {
    analyze_sensitivity_parts(&func.sig, &func.block, file_path)
}
