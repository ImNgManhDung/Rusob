use obf_config::{NameGeneratorStyle, ObfConfig};
use obf_mapping::{MappingStore, SymbolKind};
use obf_parser::{is_runtime_guard_or_reserved, SymbolInfo};
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use std::collections::{HashMap, HashSet};

const BASE52_CHARS: &[u8; 52] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

const STEALTH_VERBS: &[&str] = &[
    "compute", "resolve", "verify", "dispatch", "encode", "fold", "align", "probe", "track",
    "decode", "update", "sample",
];
const STEALTH_NOUNS: &[&str] = &[
    "slot", "frame", "ledger", "window", "cursor", "buffer", "bucket", "index", "header", "epoch",
    "digest", "shard",
];
const STEALTH_TAGS: &[&str] = &[
    "tag", "state", "offset", "bound", "mask", "guard", "check", "token", "stride", "slice", "key",
    "node",
];
const STEALTH_TYPE_NOUNS: &[&str] = &[
    "Buffer", "Frame", "Slot", "Ledger", "Epoch", "Cursor", "Index", "Header", "Shard", "Bucket",
    "State", "Token",
];
const STEALTH_TYPE_ROLES: &[&str] = &[
    "Guard", "Entry", "Codec", "Scope", "Table", "Proxy", "Meter", "Latch", "Cache", "Index",
    "Range", "Frame",
];

pub struct IdentifierGenerator<'a> {
    seed: u64,
    style: NameGeneratorStyle,
    stealth_names: bool,
    pub(crate) prefix: &'a str,
    dictionary: &'a [String],
    shuffled_alphabet: [u8; 52],
}

impl<'a> IdentifierGenerator<'a> {
    pub fn new(cfg: &'a ObfConfig) -> Self {
        let mut shuffled = *BASE52_CHARS;
        if cfg.rename.style == NameGeneratorStyle::ShuffledBase52 {
            let mut rng = ChaCha8Rng::seed_from_u64(cfg.general.seed ^ 0xA5A5_5A5A_F0F0_0F0F);
            shuffled.shuffle(&mut rng);
        }
        Self {
            seed: cfg.general.seed,
            style: cfg.rename.style,
            stealth_names: cfg.rename.stealth_names,
            prefix: &cfg.rename.prefix,
            dictionary: &cfg.rename.dictionary,
            shuffled_alphabet: shuffled,
        }
    }

    fn fnv1a_symbol_hash(&self, symbol: &str) -> u64 {
        let mut h: u64 = self.seed ^ 0xcbf2_9ce4_8422_2325;
        for b in symbol.bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h
    }

    fn mix64(z: u64) -> u64 {
        obf_parser::mix64(z)
    }

    fn encode_alphabet(mut num: u64, alphabet: &[u8; 52], len: usize) -> String {
        let mut buf = Vec::with_capacity(len);
        for _ in 0..len {
            let idx = (num % 52) as usize;
            buf.push(alphabet[idx] as char);
            num /= 52;
        }
        buf.into_iter().collect()
    }

    fn generate_stealth(&self, original_symbol: &str, pascal_case: bool) -> String {
        let h = Self::mix64(self.fnv1a_symbol_hash(original_symbol));
        let tag = ((h >> 48) & 0xFFFF) as u16;
        if pascal_case {
            let i1 = (h as usize) % STEALTH_TYPE_NOUNS.len();
            let mut i2 = ((h >> 12) as usize) % STEALTH_TYPE_ROLES.len();
            if STEALTH_TYPE_NOUNS[i1] == STEALTH_TYPE_ROLES[i2] {
                i2 = (i2 + 1) % STEALTH_TYPE_ROLES.len();
            }
            // Omit underscore so generated PascalCase type names pass `non_camel_case_types` under `-D warnings`.
            format!(
                "{}{}{:04X}",
                STEALTH_TYPE_NOUNS[i1], STEALTH_TYPE_ROLES[i2], tag
            )
        } else {
            let v = STEALTH_VERBS[(h as usize) % STEALTH_VERBS.len()];
            let n = STEALTH_NOUNS[((h >> 10) as usize) % STEALTH_NOUNS.len()];
            let t = STEALTH_TAGS[((h >> 22) as usize) % STEALTH_TAGS.len()];
            format!("{v}_{n}_{t}_{tag:04x}")
        }
    }

    pub fn generate_for_kind(&self, original_symbol: &str, kind: SymbolKind) -> String {
        if self.stealth_names {
            if matches!(kind, SymbolKind::Const) {
                let h = Self::mix64(self.fnv1a_symbol_hash(original_symbol));
                let tag = ((h >> 48) & 0xFFFF) as u16;
                let v = STEALTH_VERBS[(h as usize) % STEALTH_VERBS.len()].to_ascii_uppercase();
                let n =
                    STEALTH_NOUNS[((h >> 10) as usize) % STEALTH_NOUNS.len()].to_ascii_uppercase();
                let t =
                    STEALTH_TAGS[((h >> 22) as usize) % STEALTH_TAGS.len()].to_ascii_uppercase();
                return format!("{v}_{n}_{t}_{tag:04X}");
            }
            let is_type = matches!(kind, SymbolKind::Struct | SymbolKind::Enum);
            return self.generate_stealth(original_symbol, is_type);
        }
        self.generate(original_symbol)
    }

    pub fn generate(&self, original_symbol: &str) -> String {
        if self.stealth_names {
            let is_pascal = original_symbol
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_uppercase());
            return self.generate_stealth(original_symbol, is_pascal);
        }
        let h = Self::mix64(self.fnv1a_symbol_hash(original_symbol));
        let prefix = if self.prefix.is_empty() {
            "_obf_"
        } else {
            self.prefix
        };
        match self.style {
            NameGeneratorStyle::Hex => {
                let id = (h ^ (h >> 32)) as u32;
                format!("{prefix}{id:08x}")
            }
            NameGeneratorStyle::Base52 => {
                let encoded = Self::encode_alphabet(h, BASE52_CHARS, 6);
                format!("{prefix}{encoded}")
            }
            NameGeneratorStyle::ShuffledBase52 => {
                let encoded = Self::encode_alphabet(h, &self.shuffled_alphabet, 6);
                format!("{prefix}{encoded}")
            }
            NameGeneratorStyle::Dictionary => {
                let default_words = ["core", "node", "slot", "guard", "span", "cell"];
                let (w1, w2) = if self.dictionary.len() >= 2 {
                    let i1 = (h as usize) % self.dictionary.len();
                    let i2 = ((h >> 16) as usize) % self.dictionary.len();
                    (self.dictionary[i1].as_str(), self.dictionary[i2].as_str())
                } else {
                    let i1 = (h as usize) % default_words.len();
                    let i2 = ((h >> 16) as usize) % default_words.len();
                    (default_words[i1], default_words[i2])
                };
                let tag = ((h >> 32) & 0xFFFF) as u16;
                format!("{prefix}{w1}_{w2}_{tag:04x}")
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn assign_new_name(
    name: &str,
    table_map: &mut HashMap<String, SymbolInfo>,
    protected: bool,
    id_gen: &IdentifierGenerator,
    ctx_mapping: &mut MappingStore,
    rng: &mut impl Rng,
    current_file: &str,
    used_names: &mut HashSet<String>,
) -> Option<(SymbolKind, String)> {
    if protected
        || name.starts_with('_')
        || is_runtime_guard_or_reserved(name, id_gen.seed, current_file, id_gen.stealth_names)
        || (!id_gen.stealth_names && !id_gen.prefix.is_empty() && name.starts_with(id_gen.prefix))
    {
        return None;
    }
    // Always advance PRNG once per eligible symbol so `--apply-mapping` does not shift downstream RNG state
    let _ = rng.gen::<u32>();
    let sym_kind = table_map.get(name)?.kind;
    let existing_name = table_map
        .get(name)
        .and_then(|s| s.renamed_to.clone())
        .or_else(|| {
            ctx_mapping
                .lookup_existing_new_name_scoped(current_file, sym_kind, name)
                .map(|s| s.to_string())
        });

    let is_valid_plain_ident =
        |s: &str| -> bool { !s.starts_with("r#") && syn::parse_str::<syn::Ident>(s).is_ok() };

    let new_name = match existing_name {
        Some(n) if is_valid_plain_ident(&n) && used_names.insert(n.clone()) => n,
        _ => {
            let mut attempt: u32 = 0;
            loop {
                let key = if attempt == 0 {
                    name.to_string()
                } else {
                    format!("{name}#{attempt}")
                };
                let cand = id_gen.generate_for_kind(&key, sym_kind);
                if is_valid_plain_ident(&cand) && used_names.insert(cand.clone()) {
                    break cand;
                }
                attempt = attempt.wrapping_add(1);
                if attempt > 1024 {
                    let r = rng.gen::<u32>();
                    let fallback = if id_gen.stealth_names {
                        match sym_kind {
                            SymbolKind::Struct | SymbolKind::Enum => format!("Node{r:08x}"),
                            SymbolKind::Const => format!("CONST_{r:08x}"),
                            _ => format!("item_{r:08x}"),
                        }
                    } else {
                        format!("_obf_{r:08x}")
                    };
                    if used_names.insert(fallback.clone()) {
                        break fallback;
                    }
                }
            }
        }
    };

    if let Some(info) = table_map.get_mut(name) {
        info.renamed_to = Some(new_name.clone());
        ctx_mapping.record(
            name.to_string(),
            new_name.clone(),
            info.kind,
            current_file.to_string(),
            info.line,
        );
        Some((info.kind, new_name))
    } else {
        None
    }
}
