// SPDX-License-Identifier: AGPL-3.0-only
//! Descriptor-based private files for independent native Community features.
//! Adapted from the independently authored AGPL Community operations helper;
//! no protected or Enterprise source is used. Root and the effective UID remain
//! trusted. Other local users cannot supply path components or private leaves.
//! The descriptor implementation is Linux-specific; other platforms reject these
//! opt-in native private-storage operations until an implementation is validated.
#[cfg(not(target_os = "linux"))]
use std::{fs::File, path::Path};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Unavailable,
    Capacity,
    Conflict,
}
pub type Result<T> = std::result::Result<T, Error>;
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Invalid => "invalid_private_file",
            Self::Unavailable => "private_storage_unavailable",
            Self::Capacity => "private_file_limit",
            Self::Conflict => "private_file_identity_conflict",
        })
    }
}
impl std::error::Error for Error {}
#[cfg(target_os = "linux")]
#[path = "private_fs_unix.rs"]
mod platform;
#[cfg(target_os = "linux")]
pub use platform::{
    atomic, create_file, ensure_private_dir, lock, private_dir, private_file, private_file_mode,
    remove_file, same_regular, sync_dir, verify_lock,
};
#[cfg(not(target_os = "linux"))]
pub fn private_file(_path: &Path, _limit: usize) -> Result<Vec<u8>> {
    Err(Error::Invalid)
}
#[cfg(not(target_os = "linux"))]
pub fn private_file_mode(_path: &Path, _limit: usize, _read_only: bool) -> Result<Vec<u8>> {
    Err(Error::Invalid)
}
#[cfg(not(target_os = "linux"))]
pub fn private_dir(_path: &Path) -> Result<()> {
    Err(Error::Invalid)
}
#[cfg(not(target_os = "linux"))]
pub fn ensure_private_dir(_path: &Path) -> Result<()> {
    Err(Error::Invalid)
}
#[cfg(not(target_os = "linux"))]
pub fn sync_dir(_path: &Path) -> Result<()> {
    Err(Error::Invalid)
}
#[cfg(not(target_os = "linux"))]
pub fn create_file(_path: &Path) -> Result<File> {
    Err(Error::Invalid)
}
#[cfg(not(target_os = "linux"))]
pub fn lock(_path: &Path) -> Result<File> {
    Err(Error::Invalid)
}
#[cfg(not(target_os = "linux"))]
pub fn verify_lock(_path: &Path, _held: &File) -> Result<()> {
    Err(Error::Invalid)
}
#[cfg(not(target_os = "linux"))]
pub fn remove_file(_path: &Path) -> Result<()> {
    Err(Error::Invalid)
}
#[cfg(not(target_os = "linux"))]
pub fn atomic(_path: &Path, _bytes: &[u8], _replace: bool) -> Result<()> {
    Err(Error::Invalid)
}
#[cfg(not(target_os = "linux"))]
pub fn same_regular(_a: &std::fs::Metadata, _b: &std::fs::Metadata) -> bool {
    false
}
