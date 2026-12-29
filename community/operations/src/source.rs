// SPDX-License-Identifier: AGPL-3.0-only
//! Pin source ancestry before quiesced local reads. Source owners remain trusted.
use crate::{
    OperationError as E, Result,
    backup::{Source, SourceKind},
};
use std::{
    ffi::{CString, OsString},
    fs::{File, Metadata},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path, PathBuf},
};

pub(crate) struct Handle {
    parent: File,
    leaf: File,
    name: OsString,
    path: PathBuf,
    owner: Option<u32>,
}
impl Handle {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
    pub(crate) fn check(&self, m: &Metadata) -> Result<()> {
        metadata(m, self.owner, false)
    }
    pub(crate) fn verify(&self) -> Result<()> {
        let current = std::fs::symlink_metadata(
            PathBuf::from(format!("/proc/self/fd/{}", self.parent.as_raw_fd())).join(&self.name),
        )
        .map_err(|_| E::Unavailable)?;
        let held = self.leaf.metadata().map_err(|_| E::Unavailable)?;
        self.check(&current)?;
        if current.dev() != held.dev() || current.ino() != held.ino() {
            return Err(E::Conflict);
        }
        Ok(())
    }
}
fn metadata(m: &Metadata, owner: Option<u32>, sticky_tmp: bool) -> Result<()> {
    // SAFETY: geteuid has no arguments or ownership preconditions.
    let uid = unsafe { libc::geteuid() };
    if m.file_type().is_symlink()
        || (!m.is_file() && !m.is_dir())
        || ![Some(0), Some(uid), owner].contains(&Some(m.uid()))
        || (m.mode() & 0o022 != 0
            && !(sticky_tmp && m.is_dir() && m.uid() == 0 && m.mode() & 0o1000 != 0))
    {
        return Err(E::Invalid);
    }
    Ok(())
}
pub(crate) fn open(source: &Source) -> Result<Handle> {
    if !crate::backup::absolute(&source.path) {
        return Err(E::Invalid);
    }
    let mut parent = File::open("/").map_err(|_| E::Unavailable)?;
    metadata(
        &parent.metadata().map_err(|_| E::Unavailable)?,
        source.trusted_owner_uid,
        false,
    )?;
    let parts: Vec<_> = source
        .path
        .components()
        .filter_map(|c| {
            if let Component::Normal(n) = c {
                Some(n.to_owned())
            } else {
                None
            }
        })
        .collect();
    if parts.is_empty() {
        return Err(E::Invalid);
    }
    let mut prefix = PathBuf::from("/");
    for (i, name) in parts.iter().enumerate() {
        let last = i + 1 == parts.len();
        let bytes = CString::new(name.as_bytes()).map_err(|_| E::Invalid)?;
        let flags = libc::O_PATH
            | libc::O_NOFOLLOW
            | libc::O_CLOEXEC
            | if !last || source.kind == SourceKind::Tree {
                libc::O_DIRECTORY
            } else {
                0
            };
        // SAFETY: parent is an owned open directory and bytes is NUL terminated.
        let fd = unsafe { libc::openat(parent.as_raw_fd(), bytes.as_ptr(), flags) };
        if fd < 0 {
            return Err(E::Unavailable);
        }
        // SAFETY: successful openat returned a new owned descriptor.
        let next = unsafe { File::from_raw_fd(fd) };
        let meta = next.metadata().map_err(|_| E::Unavailable)?;
        prefix.push(name);
        metadata(
            &meta,
            source.trusted_owner_uid,
            !last && prefix == Path::new("/tmp"),
        )?;
        if last {
            if (source.kind == SourceKind::Tree) != meta.is_dir() {
                return Err(E::Invalid);
            }
            let path = if source.kind == SourceKind::Tree {
                PathBuf::from(format!("/proc/self/fd/{}", next.as_raw_fd()))
            } else {
                PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd())).join(name)
            };
            return Ok(Handle {
                parent,
                leaf: next,
                name: name.clone(),
                path,
                owner: source.trusted_owner_uid,
            });
        }
        if !meta.is_dir() {
            return Err(E::Invalid);
        }
        parent = next;
    }
    Err(E::Invalid)
}
