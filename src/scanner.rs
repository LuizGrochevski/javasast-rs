use anyhow::Result;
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
pub fn collect_java_files(path: &str, excludes: &[String]) -> Result<Vec<PathBuf>> {
    let root = Path::new(path);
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
