//! Which DLLs come from the title's own folder: what `run` maps from it and
//! `census` looks for in it.

use std::path::Path;

use anyhow::Result;

/// Microsoft's C++ runtime DLLs our runtime serves (`msvcp140.dll` and its
/// satellites). A package that ships them has them mapped from its folder
/// by default, Microsoft's code being what ours imitates: `run` and
/// `census --from` add those present beside the executable to the
/// preferred list unless `--own-runtime` says to serve them ourselves.
pub(crate) const MICROSOFT_RUNTIME: [&str; 5] = [
    "msvcp140.dll",
    "msvcp140_1.dll",
    "msvcp140_2.dll",
    "msvcp140_atomic_wait.dll",
    "msvcp140_codecvt_ids.dll",
];

/// DLLs the host or our runtime provide are never taken from the title,
/// unless they are among `preferred` (`--prefer`, lower-case).
pub(crate) fn title_dll(host: &victory_hle::HostPolicy, dll: &str, preferred: &[String]) -> bool {
    is_preferred(preferred, dll)
        || (!host.allows(dll) && !victory_hle::registry().iter().any(|m| m.serves(dll)))
}

/// Whether `dll` (any case) is among `preferred`.
pub(crate) fn is_preferred(preferred: &[String], dll: &str) -> bool {
    preferred.iter().any(|p| p.eq_ignore_ascii_case(dll))
}

/// The `--prefer` list, lower-case: the DLLs to map from the folder even
/// though our runtime serves them (a package that ships Microsoft's
/// runtime, `msvcp140.dll` and the like). `vcruntime140.dll` and
/// `vcruntime140_1.dll` are refused: their exception handlers must be ours.
pub(crate) fn preferred(list: &[String]) -> Result<Vec<String>> {
    let mut preferred = Vec::new();
    for dll in list.iter().map(|d| d.trim().to_ascii_lowercase()) {
        if dll.is_empty() || preferred.contains(&dll) {
            continue;
        }
        anyhow::ensure!(
            !dll.starts_with("vcruntime140"),
            "--prefer {dll}: vcruntime140.dll and vcruntime140_1.dll are always VIctory's, \
             because the exception handlers in them (`__C_specific_handler`, \
             `__CxxFrameHandler4`) must be ours to unwind the title's code"
        );
        preferred.push(dll);
    }
    Ok(preferred)
}

/// `preferred` plus the DLLs of [`MICROSOFT_RUNTIME`] whose file lies in
/// `dir` (file names compared ignoring case), each once.
pub(crate) fn with_microsoft_runtime(mut preferred: Vec<String>, dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return preferred;
    };
    let present: Vec<String> = entries
        .flatten()
        .filter_map(|entry| entry.file_name().to_str().map(str::to_ascii_lowercase))
        .collect();
    for dll in MICROSOFT_RUNTIME {
        if present.iter().any(|name| name == dll) && !is_preferred(&preferred, dll) {
            preferred.push(dll.to_owned());
        }
    }
    preferred
}

#[cfg(test)]
mod tests {
    use super::*;
    use victory_hle::HostPolicy;

    #[test]
    fn microsofts_runtime_beside_the_executable_is_preferred() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            "MSVCP140.dll",
            "msvcp140_codecvt_ids.dll",
            "other.dll",
            "vcruntime140.dll",
        ] {
            std::fs::write(dir.path().join(name), b"MZ").unwrap();
        }
        let preferred = with_microsoft_runtime(vec!["concrt140.dll".to_owned()], dir.path());
        assert_eq!(
            preferred,
            ["concrt140.dll", "msvcp140.dll", "msvcp140_codecvt_ids.dll"]
        );
        // Already in the list: once.
        let again = with_microsoft_runtime(preferred.clone(), dir.path());
        assert_eq!(again, preferred);
        // A folder that cannot be read adds nothing.
        let none = with_microsoft_runtime(Vec::new(), &dir.path().join("missing"));
        assert!(none.is_empty());
        // Every name of the list is one our runtime serves.
        let host = HostPolicy::none();
        for dll in MICROSOFT_RUNTIME {
            assert!(!title_dll(&host, dll, &[]), "{dll}");
        }
    }

    fn list(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn a_preferred_dll_is_taken_from_the_folder() {
        let host = HostPolicy::none();
        // Our runtime serves it: not from the folder unless preferred.
        assert!(!title_dll(&host, "MSVCP140.dll", &[]));
        let preferred = preferred(&list(&["Msvcp140.DLL", " concrt140.dll"])).unwrap();
        assert_eq!(preferred, ["msvcp140.dll", "concrt140.dll"]);
        assert!(title_dll(&host, "MSVCP140.dll", &preferred));
        // The others as before.
        assert!(!title_dll(&host, "msvcp140_1.dll", &preferred));
        assert!(title_dll(&host, "SyntheticTitle.dll", &preferred));
        assert!(title_dll(&host, "SyntheticTitle.dll", &[]));
    }

    #[test]
    fn the_exception_handlers_dlls_are_refused() {
        for dll in ["vcruntime140.dll", "VCRUNTIME140_1.dll"] {
            let error = preferred(&list(&["msvcp140.dll", dll])).unwrap_err();
            let message = error.to_string();
            assert!(message.contains(&dll.to_ascii_lowercase()), "{message}");
            assert!(message.contains("exception handlers"), "{message}");
        }
        assert!(preferred(&list(&["", "vcomp140.dll", "vccorlib140.dll"])).is_ok());
    }
}
