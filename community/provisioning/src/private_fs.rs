// SPDX-License-Identifier: AGPL-3.0-only
//! Linux private files and SQLite anchors. Root and this effective UID are trusted.
//! Kept identical in the two independent history/provisioning workspaces.
use anyhow::{Result, ensure};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::Read,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path, PathBuf},
};

fn uid() -> u32 {
    // SAFETY: geteuid has no pointer arguments or side effects.
    unsafe { libc::geteuid() }
}
fn valid(path: &Path) -> bool {
    path.is_absolute()
        && path.as_os_str().len() <= 4096
        && path.components().count() <= 128
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}
fn private(meta: &std::fs::Metadata) -> bool {
    meta.is_file() && meta.uid() == uid() && meta.mode() & 0o077 == 0 && meta.nlink() == 1
}
fn directory_ok(meta: &std::fs::Metadata, leaf: bool) -> bool {
    meta.is_dir()
        && if leaf {
            meta.uid() == uid() && meta.mode() & 0o077 == 0
        } else {
            (meta.uid() == 0 || meta.uid() == uid())
                && (meta.mode() & 0o022 == 0 || meta.uid() == 0 && meta.mode() & libc::S_ISVTX != 0)
        }
}
fn open_at(parent: &File, name: &CStr, flags: i32) -> std::io::Result<File> {
    // SAFETY: descriptor and NUL-terminated name are valid; ownership transfers once.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            0o600,
        )
    };
    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}
fn directory(path: &Path, leaf: bool) -> Result<File> {
    ensure!(valid(path), "invalid private filesystem path");
    let mut current = File::open("/")?;
    ensure!(
        directory_ok(&current.metadata()?, false),
        "untrusted filesystem root"
    );
    for component in path.components() {
        if let Component::Normal(name) = component {
            current = open_at(
                &current,
                &CString::new(name.as_bytes())?,
                libc::O_RDONLY | libc::O_DIRECTORY,
            )?;
            ensure!(
                directory_ok(&current.metadata()?, false),
                "untrusted directory ancestry"
            );
        }
    }
    ensure!(
        directory_ok(&current.metadata()?, leaf),
        "private directory required"
    );
    Ok(current)
}
fn parent(path: &Path, leaf: bool) -> Result<(File, CString)> {
    ensure!(valid(path), "invalid private filesystem path");
    let name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("missing private filename"))?;
    Ok((
        directory(
            path.parent()
                .ok_or_else(|| anyhow::anyhow!("missing parent"))?,
            leaf,
        )?,
        CString::new(name.as_bytes())?,
    ))
}
fn same_entry(parent: &File, name: &CStr, file: &File) -> Result<()> {
    let meta = file.metadata()?;
    ensure!(
        private(&meta),
        "effective-UID private single-link regular file required"
    );
    let mut entry = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: output storage is writable and entry itself is inspected without following links.
    ensure!(
        unsafe {
            libc::fstatat(
                parent.as_raw_fd(),
                name.as_ptr(),
                entry.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0,
        "private file entry unavailable"
    );
    let entry = unsafe { entry.assume_init() };
    ensure!(
        entry.st_dev == meta.dev()
            && entry.st_ino == meta.ino()
            && entry.st_uid == meta.uid()
            && entry.st_mode == meta.mode()
            && entry.st_nlink == meta.nlink(),
        "private file identity changed"
    );
    Ok(())
}
/// Anchored, bounded private configuration/token read. Relative paths are not accepted.
pub fn read_private(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let ceiling = u64::try_from(limit)?
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("invalid read bound"))?;
    let (parent, name) = parent(path, false)?;
    let file = open_at(&parent, &name, libc::O_RDONLY)?;
    same_entry(&parent, &name, &file)?;
    ensure!(
        file.metadata()?.len() <= limit as u64,
        "private file exceeds bound"
    );
    let mut bytes = Vec::new();
    (&file).take(ceiling).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "private file exceeds bound");
    same_entry(&parent, &name, &file)?;
    Ok(bytes)
}

/// Lifetime-held DB lock/parent inode. Only one cooperating file-backed App may use a DB.
pub(crate) struct Database {
    parent: File,
    parent_path: PathBuf,
    name: CString,
    file: File,
    sqlite_path: PathBuf,
}
pub(crate) struct Sidecars(Vec<(CString, File)>);
impl Database {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let (parent, name) = parent(path, true)?;
        // O_CREAT never truncates; existing entries must pass the same descriptor checks.
        let file = open_at(&parent, &name, libc::O_RDWR | libc::O_CREAT)?;
        same_entry(&parent, &name, &file)?;
        file.try_lock()
            .map_err(|_| anyhow::anyhow!("database is already in use"))?;
        same_entry(&parent, &name, &file)?;
        file.sync_all()?;
        parent.sync_all()?;
        let sqlite_path = PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd()))
            .join(path.file_name().unwrap());
        let value = Self {
            parent,
            parent_path: path.parent().unwrap().to_owned(),
            name,
            file,
            sqlite_path,
        };
        value.verify()?;
        Ok(value)
    }
    pub(crate) fn path(&self) -> &Path {
        &self.sqlite_path
    }
    pub(crate) fn lock_clone(&self) -> Result<File> {
        Ok(self.file.try_clone()?)
    }
    pub(crate) fn pin_sidecars(&self) -> Result<Sidecars> {
        // Relocating/replacing the configured state root requires a stopped service.
        // The SQLite filename remains descriptor-relative, while each acquisition
        // also fences accidental configured-path replacement by the trusted owner.
        let configured = directory(&self.parent_path, true)?.metadata()?;
        let held = self.parent.metadata()?;
        ensure!(
            configured.dev() == held.dev() && configured.ino() == held.ino(),
            "configured database directory identity changed"
        );
        same_entry(&self.parent, &self.name, &self.file)?;
        let mut pins = Vec::new();
        for suffix in [
            b"-wal".as_slice(),
            b"-shm".as_slice(),
            b"-journal".as_slice(),
        ] {
            let mut bytes = self.name.as_bytes().to_vec();
            bytes.extend_from_slice(suffix);
            let name = CString::new(bytes)?;
            match open_at(&self.parent, &name, libc::O_RDONLY) {
                Ok(file) => {
                    same_entry(&self.parent, &name, &file)?;
                    pins.push((name, file));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    // A dangling link is not an absent entry.
                    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
                    let result = unsafe {
                        libc::fstatat(
                            self.parent.as_raw_fd(),
                            name.as_ptr(),
                            stat.as_mut_ptr(),
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    };
                    ensure!(
                        result != 0
                            && std::io::Error::last_os_error().kind()
                                == std::io::ErrorKind::NotFound,
                        "invalid database sidecar"
                    );
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(Sidecars(pins))
    }
    pub(crate) fn verify_pins(&self, pins: &Sidecars) -> Result<()> {
        for (name, file) in &pins.0 {
            same_entry(&self.parent, name, file)?;
        }
        self.verify()
    }
    pub(crate) fn verify(&self) -> Result<()> {
        self.pin_sidecars().map(|_| ())
    }
}

#[cfg(test)]
#[path = "private_fs_tests.rs"]
mod tests;
