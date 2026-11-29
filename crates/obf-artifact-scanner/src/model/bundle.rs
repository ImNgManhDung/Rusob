use crate::model::artifact::ArtifactCategory;
use serde::{Deserialize, Serialize};

pub const DIST_MANIFEST_FILENAME: &str = "dist-manifest.json";
pub const DIST_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Single file entry recorded in `dist-manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistManifestEntry {
    pub rel_path: String,
    pub size: u64,
    pub sha256: String,
    pub category: ArtifactCategory,
    #[serde(default)]
    pub is_binary: bool,
}

/// Integrity manifest written alongside staged release artifacts (excludes itself from `entries`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistManifest {
    pub schema_version: u32,
    pub entries: Vec<DistManifestEntry>,
}
