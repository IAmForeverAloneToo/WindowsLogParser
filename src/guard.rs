//! Refuses input and output locations that would make WLP read live system
//! state or write into the evidence. WLP processes collected copies only.

use std::path::{Path, PathBuf};

fn norm(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    let s = s.strip_prefix("//?/").map(str::to_string).unwrap_or(s);
    s.trim_end_matches('/').to_ascii_lowercase()
}

fn under(child: &str, parent: &str) -> bool {
    child == parent || child.starts_with(&format!("{parent}/"))
}

/// Why `input` (canonical) looks like a live system location, if it does.
pub fn live_source_reason(input: &Path) -> Option<String> {
    let n = norm(input);
    if n.contains("harddiskvolumeshadowcopy")
        || n.starts_with("globalroot")
        || n.starts_with("//./")
    {
        return Some(
            "shadow-copy or device paths are not read; copy the artifacts out first".into(),
        );
    }
    if cfg!(windows) {
        // A drive root such as C:\ (normalised "c:").
        if n.len() <= 2 && n.ends_with(':') {
            return Some("a whole volume is not an evidence directory".into());
        }
        let sysroot = std::env::var_os("SystemRoot")
            .map(|v| norm(Path::new(&v)))
            .unwrap_or_else(|| "c:/windows".into());
        if under(&n, &sysroot) {
            return Some(format!(
                "{} is the live Windows directory (live logs, hives); collect copies first",
                input.display()
            ));
        }
        if let Some(home) = std::env::var_os("USERPROFILE") {
            let h = norm(Path::new(&home));
            if !h.is_empty() && n == h {
                return Some("a live user profile is not read; collect copies first".into());
            }
        }
    } else {
        if n.is_empty() {
            return Some("the filesystem root is not an evidence directory".into());
        }
        for live in ["/proc", "/sys", "/dev"] {
            if under(&n, live) {
                return Some(format!("{live} is live system state"));
            }
        }
    }
    None
}

/// Output must not be inside the input (it would be written into the evidence
/// and read back as input) and the input must not be inside the output.
pub fn overlap_reason(input: &Path, out: &Path) -> Option<String> {
    let (i, o) = (norm(input), norm(out));
    if under(&o, &i) {
        return Some("the output directory is inside the input directory".into());
    }
    if under(&i, &o) {
        return Some("the input directory is inside the output directory".into());
    }
    None
}

/// Canonical form of a path that may not exist yet (its nearest existing
/// ancestor is canonicalised).
pub fn canonical_future(p: &Path) -> std::io::Result<PathBuf> {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()?.join(p)
    };
    let mut existing = abs.clone();
    let mut rest = Vec::new();
    while !existing.exists() {
        match (existing.file_name(), existing.parent()) {
            (Some(n), Some(parent)) => {
                rest.push(n.to_os_string());
                existing = parent.to_path_buf();
            }
            _ => break,
        }
    }
    let mut c = existing.canonicalize()?;
    for n in rest.into_iter().rev() {
        c.push(n);
    }
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlap() {
        assert!(overlap_reason(Path::new("/e/case"), Path::new("/e/case/out")).is_some());
        assert!(overlap_reason(Path::new("/e/case/in"), Path::new("/e/case")).is_some());
        assert!(overlap_reason(Path::new("/e/case"), Path::new("/e/case-out")).is_none());
    }

    #[test]
    fn shadow_copies_refused() {
        assert!(live_source_reason(Path::new(
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\Windows"
        ))
        .is_some());
    }

    #[cfg(not(windows))]
    #[test]
    fn unix_live_paths() {
        assert!(live_source_reason(Path::new("/")).is_some());
        assert!(live_source_reason(Path::new("/proc/1")).is_some());
        assert!(live_source_reason(Path::new("/cases/x")).is_none());
    }
}
