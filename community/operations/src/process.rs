// SPDX-License-Identifier: AGPL-3.0-only
use crate::{OperationError as E, Result, fsutil};
use std::{
    collections::BTreeMap,
    os::{fd::AsRawFd, unix::process::CommandExt},
    path::Path,
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    process::{Child, Command},
};

pub struct Output {
    pub success: bool,
    pub stdout: Vec<u8>,
}

struct ManagedChild {
    child: Child,
    pid: libc::pid_t,
    armed: bool,
}
impl ManagedChild {
    fn kill_group(&self) {
        if self.armed {
            // SAFETY: the unreaped owned child reserves this process-group ID.
            unsafe {
                libc::kill(-self.pid, libc::SIGKILL);
            }
        }
    }
}
impl Drop for ManagedChild {
    fn drop(&mut self) {
        self.kill_group();
    }
}

// Observe exit without reaping. Keeping the leader unreaped reserves its numeric
// PID until its entire group has been killed, including on future cancellation.
fn child_exited_without_reaping(pid: libc::pid_t) -> Result<bool> {
    let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
    // SAFETY: info is writable siginfo storage; the child belongs to this invocation.
    let result = unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            info.as_mut_ptr(),
            libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
        )
    };
    if result != 0 {
        if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(E::Unavailable);
    }
    // SAFETY: successful waitid initializes the structure; it was zeroed for WNOHANG.
    Ok(unsafe { info.assume_init().si_pid() } == pid)
}
async fn exited_without_reaping(pid: libc::pid_t) -> Result<()> {
    loop {
        if child_exited_without_reaping(pid)? {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Linux-local fixed executable and structured arguments. No ambient credentials,
/// loaders, proxy, restic, SSH, or server configuration environment is inherited.
/// Cancellation, output overflow and timeout synchronously kill the owned group.
pub async fn run(
    binary: &Path,
    args: &[String],
    env: &BTreeMap<String, String>,
    cwd: Option<&Path>,
    timeout: Duration,
) -> Result<Output> {
    run_inner(binary, args, env, cwd, timeout, None).await
}

/// Restic alone receives the pinned rclone program path. The option and remote
/// command are authored by this crate, never supplied as configuration strings.
pub(crate) async fn run_with_rclone(
    binary: &Path,
    args: &[String],
    env: &BTreeMap<String, String>,
    cwd: Option<&Path>,
    timeout: Duration,
    rclone: &Path,
) -> Result<Output> {
    let helper = fsutil::executable(rclone)?;
    let mut fixed = vec![
        "-o".into(),
        format!("rclone.program=/proc/self/fd/{}", helper.as_raw_fd()),
    ];
    fixed.extend_from_slice(args);
    run_inner(binary, &fixed, env, cwd, timeout, Some(helper)).await
}
async fn run_inner(
    binary: &Path,
    args: &[String],
    env: &BTreeMap<String, String>,
    cwd: Option<&Path>,
    timeout: Duration,
    helper: Option<std::fs::File>,
) -> Result<Output> {
    if timeout.is_zero()
        || timeout > Duration::from_secs(86_400)
        || args.len() > 256
        || args.iter().any(|v| v.len() > 16_384 || v.contains('\0'))
        || env.len() > 64
        || env.iter().any(|(k, v)| {
            k.is_empty()
                || k.len() > 128
                || k.contains(['=', '\0'])
                || v.len() > 16_384
                || v.contains('\0')
        })
    {
        return Err(E::Invalid);
    }
    let executable = fsutil::executable(binary)?;
    if let Some(path) = cwd {
        fsutil::private_dir(path)?;
    }
    let fd = executable.as_raw_fd();
    let descriptors = [fd, helper.as_ref().map(AsRawFd::as_raw_fd).unwrap_or(-1)];
    let descriptor_path = format!("/proc/self/fd/{fd}");
    if !Path::new("/proc/self/fd").is_dir() {
        return Err(E::Unavailable);
    }
    let mut command = Command::new(descriptor_path);
    command.as_std_mut().arg0(binary.as_os_str());
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C")
        .envs(env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .process_group(0);
    if let Some(path) = cwd {
        command.current_dir(path);
    }
    // SAFETY: pre_exec uses only async-signal-safe fcntl. Clearing close-on-exec
    // in the child lets a script interpreter open its pinned descriptor; no
    // descriptor flag is changed in the parent or another thread.
    unsafe {
        command.pre_exec(move || {
            for descriptor in descriptors {
                if descriptor >= 0 {
                    let flags = libc::fcntl(descriptor, libc::F_GETFD);
                    if flags < 0
                        || libc::fcntl(descriptor, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                }
            }
            Ok(())
        });
    }
    let child = command.spawn().map_err(|_| E::Unavailable)?;
    let pid = child
        .id()
        .and_then(|v| libc::pid_t::try_from(v).ok())
        .ok_or(E::Unavailable)?;
    let mut managed = ManagedChild {
        child,
        pid,
        armed: true,
    };
    let mut stdout = managed.child.stdout.take().ok_or(E::Unavailable)?;
    let operation = async {
        let output = async {
            let mut bytes = Vec::new();
            (&mut stdout)
                .take(1024 * 1024 + 1)
                .read_to_end(&mut bytes)
                .await
                .map_err(|_| E::Unavailable)?;
            if bytes.len() > 1024 * 1024 {
                return Err(E::Capacity);
            }
            Ok(bytes)
        };
        let (bytes, ()) = tokio::try_join!(output, exited_without_reaping(pid))?;
        managed.kill_group();
        let status = managed.child.wait().await.map_err(|_| E::Unavailable)?;
        managed.armed = false;
        Ok(Output {
            success: status.success(),
            stdout: bytes,
        })
    };
    let result = tokio::time::timeout(timeout, operation)
        .await
        .unwrap_or(Err(E::Unavailable));
    if result.is_err() {
        managed.kill_group();
        let _ = managed.child.kill().await;
        let _ = managed.child.wait().await;
        managed.armed = false;
    }
    // Keep the executable pinned through spawn and all child work.
    drop(executable);
    drop(helper);
    result
}

#[cfg(test)]
#[path = "process_tests.rs"]
mod tests;
