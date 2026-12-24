//! Resource bounds applied before and during package parsing.

/// Bounds that keep hostile or accidentally huge packages from exhausting
/// memory. Defaults are deliberately small enough for the C01 narrow slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Maximum compressed XLSX byte length accepted by `open`/`from_bytes`.
    pub max_package_bytes: usize,
    /// Maximum number of ZIP entries (directory entries included).
    pub max_entries: usize,
    /// Maximum uncompressed size of one part.
    pub max_part_bytes: usize,
    /// Maximum total uncompressed size across all parts.
    pub max_uncompressed_bytes: usize,
    /// Maximum worksheet count.
    pub max_sheets: usize,
    /// Maximum total number of explicit cells across all worksheets.
    pub max_cells: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_package_bytes: 64 * 1024 * 1024,
            max_entries: 512,
            max_part_bytes: 32 * 1024 * 1024,
            max_uncompressed_bytes: 128 * 1024 * 1024,
            max_sheets: 256,
            max_cells: 1_000_000,
        }
    }
}
