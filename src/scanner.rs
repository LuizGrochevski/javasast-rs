use anyhow::{bail, Context, Result};
use ignore::WalkBuilder;
use std::path::{Path, PathBuf};

/// Returns a list of .java file paths under `path`. If `path` is a single
/// file, returns it directly. If it's a directory, walks it recursively
/// using .gitignore-aware traversal — any .gitignore found in the tree
/// (plus .git/info/exclude and global git excludes) is respected
/// automatically, so build output, node_modules, etc. are skipped without
/// any extra config. `excludes` adds extra substrings to skip on top of
/// that, for cases with no .gitignore or extra exclusions (e.g. a
/// generated/ or test-fixtures/ folder you don't want scanned).
///
/// A path that doesn't exist is an error, not an empty result: a typo in a
/// CI workflow must fail the build instead of reporting "no findings".
pub fn collect_java_files(path: &str, excludes: &[String]) -> Result<Vec<PathBuf>> {
    let root = Path::new(path);
    if !root.exists() {
        bail!("path not found: {}", path);
    }

    let mut files = Vec::new();

    if root.is_file() {
        if root.extension().map(|e| e == "java").unwrap_or(false) {
            files.push(root.to_path_buf());
        }
        return Ok(files);
    }

    let mut builder = WalkBuilder::new(root);
    builder.git_ignore(true).git_exclude(true).hidden(false);

    for entry in builder.build().filter_map(|e| e.ok()) {
        let p = entry.path();
        if p.is_file() && p.extension().map(|e| e == "java").unwrap_or(false) {
            let path_str = p.to_string_lossy();
            if excludes.iter().any(|ex| path_str.contains(ex.as_str())) {
                continue;
            }
            files.push(p.to_path_buf());
        }
    }

    Ok(files)
}

/// Source text of a file, plus whether it had to be decoded as Latin-1.
pub struct SourceFile {
    pub content: String,
    pub latin1_fallback: bool,
}

/// Reads a source file as UTF-8, falling back to ISO-8859-1 (Latin-1)
/// when the bytes aren't valid UTF-8. Legacy Java codebases — very common
/// in Brazil — are often saved as ISO-8859-1/Windows-1252; skipping them
/// silently would be a false negative. Latin-1 maps every byte to a char,
/// so decoding never fails and the ASCII code the rules match on stays
/// byte-for-byte intact.
pub fn read_source(path: &Path) -> Result<SourceFile> {
    let bytes =
        std::fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    match String::from_utf8(bytes) {
        Ok(content) => Ok(SourceFile {
            content,
            latin1_fallback: false,
        }),
        Err(e) => Ok(SourceFile {
            content: e.into_bytes().iter().map(|&b| b as char).collect(),
            latin1_fallback: true,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("javasast-{}-{}", std::process::id(), name))
    }

    #[test]
    fn missing_path_is_an_error() {
        let missing = temp_path("does-not-exist");
        let err = collect_java_files(missing.to_str().unwrap(), &[]).unwrap_err();
        assert!(err.to_string().contains("path not found"));
    }

    #[test]
    fn reads_utf8_without_fallback() {
        let path = temp_path("Utf8.java");
        std::fs::write(&path, "// configuração\nclass A {}\n").unwrap();
        let src = read_source(&path).unwrap();
        std::fs::remove_file(&path).ok();
        assert!(!src.latin1_fallback);
        assert!(src.content.contains("configuração"));
    }

    #[test]
    fn reads_latin1_with_fallback() {
        let path = temp_path("Latin1.java");
        // "configuração" in ISO-8859-1: ç = 0xE7, ã = 0xE3
        let mut bytes = b"// configura".to_vec();
        bytes.extend_from_slice(&[0xE7, 0xE3]);
        bytes.extend_from_slice(b"o\nclass A {}\n");
        std::fs::write(&path, &bytes).unwrap();
        let src = read_source(&path).unwrap();
        std::fs::remove_file(&path).ok();
        assert!(src.latin1_fallback);
        assert!(src.content.contains("configuração"));
        assert!(src.content.contains("class A {}"));
    }
}
