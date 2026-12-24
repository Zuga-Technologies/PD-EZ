//! Replace a file without ever holding the only copy half-written: write the
//! new contents to a temporary file in the same folder, flush it to the disk,
//! read it back and check it, and only then put it in the old file's place.

use std::io::Write;
use std::path::{Path, PathBuf};

use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Storage::FileSystem::{ReplaceFileW, REPLACE_FILE_FLAGS};

/// Write `bytes` to `target`. `check` gets what was read back from the disk; if
/// it or any earlier step fails, `target` is left exactly as it was.
pub fn write(
    target: &Path,
    bytes: &[u8],
    check: impl FnOnce(Vec<u8>) -> Result<(), String>,
) -> Result<(), String> {
    // Saving through a shortcut link updates the file it leads to.
    let target = &std::fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    if std::fs::metadata(target).is_ok_and(|m| m.permissions().readonly()) {
        return Err("This file is read-only. Use Save as to keep your changes in a new file.".into());
    }
    let temp = temp_beside(target)?;
    let result = fill(&temp, bytes, check).and_then(|_| replace(&temp, target));
    // If the old file is gone and could not be replaced, the temporary file is
    // the only copy: keep it, the error names it.
    if result.is_err() && (target.exists() || !holds(&temp, bytes)) {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

fn temp_beside(target: &Path) -> Result<PathBuf, String> {
    let name = target.file_name().ok_or("That is not a file name")?.to_string_lossy();
    let folder = target.parent().ok_or("That is not a file name")?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    Ok(folder.join(format!(".{name}.{}-{nonce}.tmp", std::process::id())))
}

fn fill(
    temp: &Path,
    bytes: &[u8],
    check: impl FnOnce(Vec<u8>) -> Result<(), String>,
) -> Result<(), String> {
    let failed = |e: std::io::Error| {
        format!("Could not write in this folder, so the original was left as it was: {e}")
    };
    let mut file =
        std::fs::File::options().write(true).create_new(true).open(temp).map_err(failed)?;
    file.write_all(bytes).and_then(|_| file.sync_all()).map_err(failed)?;
    drop(file);
    let written = std::fs::read(temp).map_err(failed)?;
    if written != bytes {
        return Err("The saved copy did not read back correctly, so the original was left as it was".into());
    }
    check(written)
        .map_err(|e| format!("The saved copy failed its check, so the original was left as it was: {e}"))
}

fn holds(path: &Path, bytes: &[u8]) -> bool {
    std::fs::read(path).is_ok_and(|b| b == bytes)
}

fn replace(temp: &Path, target: &Path) -> Result<(), String> {
    if !target.exists() {
        return std::fs::rename(temp, target).map_err(|e| format!("Save failed: {e}"));
    }
    // ReplaceFile, not a rename: it keeps the old file's permissions,
    // encryption and creation date.
    let (new, old) = (HSTRING::from(temp), HSTRING::from(target));
    let swap =
        || unsafe { ReplaceFileW(&old, &new, PCWSTR::null(), REPLACE_FILE_FLAGS(0), None, None) };
    let mut swapped = swap();
    // Virus scanners and Explorer's preview hold a file for a moment; wait them out.
    for _ in 0..10 {
        if swapped.is_ok() || !target.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        swapped = swap();
    }
    let Err(e) = swapped else { return Ok(()) };
    if target.exists() {
        return Err(format!("Could not replace the file, so it was left as it was: {}", e.message()));
    }
    // Windows can fail after taking the old name away; finish the job.
    std::fs::rename(temp, target)
        .map_err(|e| format!("Save failed: {e}. Your document is in {}", temp.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pdez-safe-write-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn names(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn writes_new_and_existing_files_and_leaves_nothing_behind() {
        let dir = folder("ok");
        let file = dir.join("a.md");
        write(&file, b"one", |_| Ok(())).unwrap();
        write(&file, b"two", |b| (b == b"two").then_some(()).ok_or("bad".into())).unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"two");
        assert_eq!(names(&dir), ["a.md"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_failed_check_leaves_the_original() {
        let dir = folder("check");
        let file = dir.join("a.pdf");
        std::fs::write(&file, b"original").unwrap();
        assert!(write(&file, b"broken", |_| Err("does not open".into())).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"original");
        assert_eq!(names(&dir), ["a.pdf"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_file_in_use_or_read_only_is_left_alone() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = folder("locked");
        let file = dir.join("a.pdf");
        std::fs::write(&file, b"original").unwrap();

        let held = std::fs::File::options().read(true).share_mode(1).open(&file).unwrap();
        assert!(write(&file, b"new", |_| Ok(())).is_err());
        drop(held);

        let set_read_only = |on: bool| {
            let mut p = std::fs::metadata(&file).unwrap().permissions();
            p.set_readonly(on);
            std::fs::set_permissions(&file, p).unwrap();
        };
        set_read_only(true);
        assert!(write(&file, b"new", |_| Ok(())).unwrap_err().contains("read-only"));
        set_read_only(false);

        assert_eq!(std::fs::read(&file).unwrap(), b"original");
        assert_eq!(names(&dir), ["a.pdf"]);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
