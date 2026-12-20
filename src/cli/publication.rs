//! Best-effort group publication in trusted private directories.
use super::{NamedTempFile, Outcome};
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};

pub(super) fn destination(path: &Path) -> Outcome<PathBuf> {
    let name = path.file_name().ok_or("Nama file tujuan tidak valid")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(parent.canonicalize()?.join(name))
}

pub(super) fn publish_group(files: Vec<(NamedTempFile, PathBuf)>) -> Outcome<()> {
    let mut unique = HashSet::new();
    for (tmp, path) in &files {
        if !unique.insert(destination(path)?) {
            return Err("Tujuan hasil harus berbeda.".into());
        }
        tmp.as_file().sync_all()?;
    }

    // Do not report success until every no-clobber publication succeeded.
    let mut published = Vec::new();
    for (tmp, path) in files {
        if let Err(error) = tmp.persist_noclobber(&path) {
            for created in published.iter().rev() {
                if let Err(e) = fs::remove_file(created) {
                    eprintln!("Periksa sisa file {} — {e}", Path::new(created).display());
                }
            }
            return Err(format!("Gagal menyimpan {} — {}", path.display(), error.error).into());
        }
        published.push(path);
    }
    for path in published {
        println!("Tersimpan {}", path.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aliases_and_late_collisions_leave_no_partial_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir(root.join("sub")).unwrap();
        let temp = || NamedTempFile::new_in(root).unwrap();
        let a = root.join("a");
        let b = root.join("b");
        assert!(publish_group(vec![(temp(), a.clone()), (temp(), root.join("sub/../a"))]).is_err());
        assert!(!a.exists());
        let c = root.join("existing");
        fs::write(&c, b"keep").unwrap();
        assert!(
            publish_group(vec![
                (temp(), a.clone()),
                (temp(), b.clone()),
                (temp(), c.clone())
            ])
            .is_err()
        );
        assert!(!a.exists() && !b.exists());
        assert_eq!(fs::read(&c).unwrap(), b"keep");
        assert_eq!(fs::read_dir(root).unwrap().count(), 2);
        publish_group(vec![(temp(), a.clone()), (temp(), b.clone())]).unwrap();
        assert!(a.exists() && b.exists());
    }
}
