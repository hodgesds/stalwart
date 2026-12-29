// SPDX-License-Identifier: AGPL-3.0-only
//! Descriptor-relative local filesystem operations for a single effective UID.
use crate::{OperationError as E, Result};
use std::{
    ffi::{CStr, CString},
    fs::{File, Metadata},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

fn current_uid() -> u32 {
    // SAFETY: geteuid has no pointer arguments or side effects.
    unsafe { libc::geteuid() }
}
fn trusted_owner(uid: u32) -> bool {
    uid == 0 || uid == current_uid()
}
fn valid_path(path: &Path) -> bool {
    path.is_absolute()
        && path.as_os_str().len() <= 4096
        && path.components().count() <= 128
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}
fn private_regular(m: &Metadata) -> bool {
    m.is_file() && m.uid() == current_uid() && m.mode() & 0o077 == 0 && m.nlink() == 1
}
fn directory_ok(m: &Metadata, private: bool) -> bool {
    m.is_dir()
        && if private {
            m.uid() == current_uid() && m.mode() & 0o077 == 0
        } else {
            trusted_owner(m.uid())
                && (m.mode() & 0o022 == 0 || (m.uid() == 0 && m.mode() & libc::S_ISVTX != 0))
        }
}
fn open_at(parent: &File, name: &CStr, flags: i32, mode: libc::mode_t) -> std::io::Result<File> {
    // SAFETY: parent is an open directory, name is NUL terminated, and flags
    // include O_NOFOLLOW. The returned descriptor is transferred exactly once.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode,
        )
    };
    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}
fn directory(path: &Path, private: bool) -> Result<File> {
    if !valid_path(path) {
        return Err(E::Invalid);
    }
    let root = CString::new("/").map_err(|_| E::Invalid)?;
    // SAFETY: root is a valid C string and the descriptor is owned below.
    let fd = unsafe {
        libc::open(
            root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(E::Unavailable);
    }
    let mut dir = unsafe { File::from_raw_fd(fd) };
    if !directory_ok(&dir.metadata().map_err(|_| E::Unavailable)?, false) {
        return Err(E::Invalid);
    }
    for component in path.components() {
        if let Component::Normal(name) = component {
            let name = CString::new(name.as_bytes()).map_err(|_| E::Invalid)?;
            dir = open_at(&dir, &name, libc::O_RDONLY | libc::O_DIRECTORY, 0)
                .map_err(|_| E::Invalid)?;
            if !directory_ok(&dir.metadata().map_err(|_| E::Unavailable)?, false) {
                return Err(E::Invalid);
            }
        }
    }
    if !directory_ok(&dir.metadata().map_err(|_| E::Unavailable)?, private) {
        return Err(E::Invalid);
    }
    Ok(dir)
}
fn parent(path: &Path, private: bool) -> Result<(File, CString)> {
    if !valid_path(path) {
        return Err(E::Invalid);
    }
    let name = path.file_name().ok_or(E::Invalid)?;
    Ok((
        directory(path.parent().ok_or(E::Invalid)?, private)?,
        CString::new(name.as_bytes()).map_err(|_| E::Invalid)?,
    ))
}
fn entry(parent: &File, name: &CStr) -> Result<Option<libc::stat>> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: pointers are valid and AT_SYMLINK_NOFOLLOW inspects the entry itself.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
    {
        Ok(Some(unsafe { stat.assume_init() }))
    } else if std::io::Error::last_os_error().kind() == std::io::ErrorKind::NotFound {
        Ok(None)
    } else {
        Err(E::Unavailable)
    }
}
fn matches_entry(parent: &File, name: &CStr, file: &File) -> Result<bool> {
    let metadata = file.metadata().map_err(|_| E::Unavailable)?;
    Ok(entry(parent, name)?.is_some_and(|s| {
        s.st_dev == metadata.dev()
            && s.st_ino == metadata.ino()
            && s.st_uid == metadata.uid()
            && s.st_mode == metadata.mode()
            && s.st_nlink == metadata.nlink()
    }))
}

pub fn private_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let ceiling = u64::try_from(limit)
        .ok()
        .and_then(|v| v.checked_add(1))
        .ok_or(E::Invalid)?;
    let (dir, name) = parent(path, false)?;
    let file =
        open_at(&dir, &name, libc::O_RDONLY | libc::O_NONBLOCK, 0).map_err(|_| E::Unavailable)?;
    let metadata = file.metadata().map_err(|_| E::Unavailable)?;
    if !private_regular(&metadata) || !matches_entry(&dir, &name, &file)? {
        return Err(E::Invalid);
    }
    if metadata.len() > limit as u64 {
        return Err(E::Capacity);
    }
    let mut bytes = Vec::new();
    file.take(ceiling)
        .read_to_end(&mut bytes)
        .map_err(|_| E::Unavailable)?;
    if bytes.len() > limit {
        return Err(E::Capacity);
    }
    Ok(bytes)
}
pub fn same_regular(a: &Metadata, b: &Metadata) -> bool {
    private_regular(a) && private_regular(b) && a.dev() == b.dev() && a.ino() == b.ino()
}
pub fn private_dir(path: &Path) -> Result<()> {
    directory(path, true).map(|_| ())
}
pub fn create_dir(path: &Path) -> Result<()> {
    let (parent, name) = parent(path, true)?;
    // SAFETY: the parent descriptor and NUL-terminated child name are valid.
    if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
        return Err(E::Conflict);
    }
    let child = open_at(&parent, &name, libc::O_RDONLY | libc::O_DIRECTORY, 0)
        .map_err(|_| E::Unavailable)?;
    if !directory_ok(&child.metadata().map_err(|_| E::Unavailable)?, true) {
        return Err(E::Invalid);
    }
    child
        .sync_all()
        .and_then(|_| parent.sync_all())
        .map_err(|_| E::Unavailable)
}
pub fn sync_dir(path: &Path) -> Result<()> {
    directory(path, false)?
        .sync_all()
        .map_err(|_| E::Unavailable)
}
pub fn create_file(path: &Path) -> Result<File> {
    let (dir, name) = parent(path, false)?;
    let file = open_at(
        &dir,
        &name,
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NONBLOCK,
        0o600,
    )
    .map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            E::Conflict
        } else {
            E::Unavailable
        }
    })?;
    if !private_regular(&file.metadata().map_err(|_| E::Unavailable)?)
        || !matches_entry(&dir, &name, &file)?
    {
        return Err(E::Invalid);
    }
    Ok(file)
}

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
struct Temporary<'a> {
    parent: &'a File,
    name: CString,
    live: bool,
    device: u64,
    inode: u64,
}
impl Drop for Temporary<'_> {
    fn drop(&mut self) {
        if self.live
            && entry(self.parent, &self.name)
                .ok()
                .flatten()
                .is_some_and(|s| s.st_dev == self.device && s.st_ino == self.inode)
        {
            // SAFETY: only this call's still-matching O_EXCL-created entry is removed, without following links.
            unsafe {
                libc::unlinkat(self.parent.as_raw_fd(), self.name.as_ptr(), 0);
            }
        }
    }
}
pub fn atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    atomic_before_rename(path, bytes, || Ok(()))
}
fn atomic_before_rename(
    path: &Path,
    bytes: &[u8],
    before_rename: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let (parent, name) = parent(path, true)?;
    let existing = entry(&parent, &name)?;
    if existing.as_ref().is_some_and(|s| s.st_nlink == 0) {
        return Err(E::Conflict);
    }
    if let Some(s) = existing
        && (s.st_mode & libc::S_IFMT != libc::S_IFREG
            || s.st_uid != current_uid()
            || s.st_mode & 0o077 != 0
            || s.st_nlink != 1)
    {
        return Err(E::Invalid);
    }
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut allocated = None;
    for _ in 0..32 {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let name = CString::new(format!(
            ".operations-{}-{timestamp:x}-{sequence:x}.next",
            std::process::id()
        ))
        .map_err(|_| E::Invalid)?;
        match open_at(
            &parent,
            &name,
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
            0o600,
        ) {
            Ok(file) => {
                let metadata = file.metadata().map_err(|_| E::Unavailable)?;
                allocated = Some((
                    file,
                    Temporary {
                        parent: &parent,
                        name,
                        live: true,
                        device: metadata.dev(),
                        inode: metadata.ino(),
                    },
                ));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(E::Unavailable),
        }
    }
    let (mut file, mut temporary) = allocated.ok_or(E::Capacity)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| E::Unavailable)?;
    if !matches_entry(&parent, &temporary.name, &file)? {
        return Err(E::Conflict);
    }
    before_rename()?;
    // SAFETY: both entries are in the same anchored private directory. renameat
    // replaces the entry atomically; it does not follow a target symlink.
    if unsafe {
        libc::renameat(
            parent.as_raw_fd(),
            temporary.name.as_ptr(),
            parent.as_raw_fd(),
            name.as_ptr(),
        )
    } != 0
    {
        return Err(E::Unavailable);
    }
    temporary.live = false;
    parent.sync_all().map_err(|_| E::Unavailable)
}
pub fn canonical(path: &Path) -> Result<PathBuf> {
    if !valid_path(path) {
        return Err(E::Invalid);
    }
    std::fs::canonicalize(path).map_err(|_| E::Unavailable)
}
fn checked_lock(state: &Path, after_lock: impl FnOnce()) -> Result<File> {
    let parent = directory(state, true)?;
    let name = CString::new("operations.lock").map_err(|_| E::Invalid)?;
    let file = open_at(
        &parent,
        &name,
        libc::O_RDWR | libc::O_CREAT | libc::O_NONBLOCK,
        0o600,
    )
    .map_err(|_| E::Unavailable)?;
    let metadata = file.metadata().map_err(|_| E::Unavailable)?;
    if !private_regular(&metadata) || metadata.len() != 0 || !matches_entry(&parent, &name, &file)?
    {
        return Err(E::Invalid);
    }
    file.sync_all()
        .and_then(|_| parent.sync_all())
        .map_err(|_| E::Unavailable)?;
    file.try_lock().map_err(|_| E::Conflict)?;
    after_lock();
    if !matches_entry(&parent, &name, &file)? {
        return Err(E::Conflict);
    }
    Ok(file)
}
pub fn lock(state: &Path) -> Result<File> {
    checked_lock(state, || {})
}

/// Root/effective-UID-owned, non-writable executable, opened through trusted ancestors.
/// The process runner executes this descriptor rather than reopening the path.
pub(crate) fn executable(path: &Path) -> Result<File> {
    let (parent, name) = parent(path, false)?;
    let file = open_at(&parent, &name, libc::O_RDONLY | libc::O_NONBLOCK, 0)
        .map_err(|_| E::Unavailable)?;
    let m = file.metadata().map_err(|_| E::Unavailable)?;
    if !m.is_file()
        || !trusted_owner(m.uid())
        || m.mode() & 0o022 != 0
        || m.mode() & 0o6000 != 0
        || m.mode() & 0o111 == 0
        || !matches_entry(&parent, &name, &file)?
    {
        return Err(E::Invalid);
    }
    Ok(file)
}

#[cfg(test)]
#[path = "fsutil_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "helper_tests_support.rs"]
pub(crate) mod test_support;
