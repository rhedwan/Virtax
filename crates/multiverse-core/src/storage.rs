//! Small synchronous critical sections. No metadata lock is held over an RPC.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub fn operation_id() -> io::Result<String> {
    let mut bytes = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn suffix(path: &Path, name: &str) -> PathBuf {
    let mut path = path.as_os_str().to_os_string();
    path.push(".");
    path.push(name);
    path.into()
}

/// The filename determines the lock namespace and the atomic rename target.
/// Two names for the same file would bypass exclusion and diverge on rename.
/// symlink_metadata also detects dangling symlinks, unlike try_exists alone.
pub fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() && metadata.nlink() == 1 => Ok(true),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{} must be a regular file without symlinks or hard links",
                path.display()
            ),
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub fn read(path: &Path) -> io::Result<String> {
    exists(path)?;
    fs::read_to_string(path)
}

fn lock_file(path: &Path, name: &str) -> io::Result<File> {
    fs::create_dir_all(parent(path))?;
    let lock = suffix(path, name);
    exists(&lock)?;
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&lock)?;
    let opened = file.metadata()?;
    let current = fs::symlink_metadata(&lock)?;
    if !current.is_file()
        || current.nlink() != 1
        || (current.dev(), current.ino()) != (opened.dev(), opened.ino())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ambiguous lock file",
        ));
    }
    Ok(file)
}

pub fn metadata_lock(path: &Path) -> io::Result<File> {
    let file = lock_file(path, "metadata.lock")?;
    file.lock()?;
    exists(path)?;
    Ok(file)
}

// Conflicts fail immediately, including recursive attempts in the same CLI.
// Lock files deliberately stay in place so all processes use the same inode.
pub fn scope(path: &Path, exclusive: bool, names: &[&str]) -> io::Result<Vec<File>> {
    exists(path)?;
    let gate = lock_file(path, "cluster.lock")?;
    if exclusive {
        gate.try_lock()?;
    } else {
        gate.try_lock_shared()?;
    }
    let mut guards = vec![gate];
    for name in names
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>()
    {
        if name.is_empty()
            || name.len() > 100
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid branch name",
            ));
        }
        let guard = lock_file(path, &format!("branch-{name}.lock"))?;
        guard.try_lock()?;
        guards.push(guard);
    }
    Ok(guards)
}

pub fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    exists(path)?;
    let dir = parent(path);
    fs::create_dir_all(dir)?;
    let tmp = suffix(path, &format!("{}.tmp", operation_id()?));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = (|| {
        file.write_all(data)?;
        file.sync_all()?;
        exists(path)?;
        fs::rename(&tmp, path)?;
        File::open(dir)?.sync_all()
    })();
    if result.is_err() && tmp.try_exists()? {
        fs::remove_file(tmp)?;
    }
    result
}

pub fn remove(path: &Path) -> io::Result<()> {
    if exists(path)? {
        fs::remove_file(path)?;
        File::open(parent(path))?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn state() -> PathBuf {
        std::env::temp_dir()
            .join(operation_id().unwrap())
            .join("state")
    }
    #[test]
    fn rejects_aliases_for_state_and_lock_files() {
        use std::os::unix::fs::symlink;
        let path = state();
        let alias = path.with_file_name("alias");
        write_atomic(&path, b"original").unwrap();
        for hardlink in [false, true] {
            if hardlink {
                fs::hard_link(&path, &alias).unwrap();
                assert!(scope(&path, false, &["main"]).is_err());
            } else {
                symlink(&path, &alias).unwrap();
            }
            assert!(read(&alias).is_err());
            assert!(scope(&alias, true, &[]).is_err());
            assert!(write_atomic(&alias, b"wrong").is_err());
            assert!(remove(&alias).is_err());
            fs::remove_file(&alias).unwrap();
            assert_eq!(read(&path).unwrap(), "original");
        }
        symlink(&alias, suffix(&path, "cluster.lock")).unwrap();
        assert!(scope(&path, true, &[]).is_err());
        assert!(!alias.try_exists().unwrap());
        assert!(exists(&path.join("state")).is_err());
        fs::remove_dir_all(parent(&path)).unwrap();
    }
    #[test]
    fn conflicting_scopes_and_independent_branches() {
        let path = state();
        let a = scope(&path, false, &["main", "child"]).unwrap();
        for names in [
            vec!["main"],
            vec!["child"],
            vec!["child", "main"],
            vec!["other", "main"],
        ] {
            assert!(scope(&path, false, &names).is_err());
        }
        assert!(scope(&path, true, &[]).is_err());
        assert!(scope(&path, false, &["another"]).is_ok());
        drop(a);
        let all = scope(&path, true, &[]).unwrap();
        assert!(scope(&path, false, &["another"]).is_err());
        drop(all);
        assert!(scope(&path, false, &["../bad"]).is_err());
        fs::remove_dir_all(parent(&path)).unwrap();
    }
    #[test]
    fn concurrent_updates_do_not_lose_data() {
        let path = state();
        write_atomic(&path, b"0").unwrap();
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..8 {
                        let _guard = metadata_lock(&path).unwrap();
                        let n = fs::read_to_string(&path).unwrap().parse::<u32>().unwrap();
                        write_atomic(&path, (n + 1).to_string().as_bytes()).unwrap();
                    }
                });
            }
        });
        assert_eq!(fs::read_to_string(&path).unwrap(), "64");
        remove(&path).unwrap();
        remove(&path).unwrap();
        fs::remove_dir_all(parent(&path)).unwrap();
    }
    #[test]
    fn incomplete_temporary_file_never_replaces_committed_state() {
        let path = state();
        write_atomic(&path, b"committed").unwrap();
        fs::write(suffix(&path, "interrupted.tmp"), b"{").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"committed");
        fs::remove_dir_all(parent(&path)).unwrap();
    }
}
