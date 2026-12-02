use std::{
    io,
    path::{Path, PathBuf},
};

/// Runs a synchronous socket or interface operation on a disposable OS thread.
#[cfg(target_os = "linux")]
pub fn enter<T: Send>(
    namespace: &Path,
    operation: impl FnOnce() -> io::Result<T> + Send,
) -> io::Result<T> {
    use std::os::fd::AsRawFd;
    let path = if namespace.is_absolute() {
        namespace.to_owned()
    } else {
        Path::new("/run/netns").join(namespace)
    };
    let file = std::fs::File::open(path)?;
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("cheese-netns".into())
            .spawn_scoped(scope, move || {
                // SAFETY: The descriptor is held open for setns, and this thread owns no runtime workers.
                if unsafe { libc::setns(file.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                operation()
            })?
            .join()
            .unwrap_or_else(|error| std::panic::resume_unwind(error))
    })
}

/// Reports that named network namespaces are unsupported.
#[cfg(not(target_os = "linux"))]
pub fn enter<T>(_: &Path, _: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "network namespaces require Linux",
    ))
}

/// Configuration and lifecycle of one managed Linux network namespace.
#[derive(Debug)]
pub struct Managed {
    pid_file: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    holder: std::sync::Mutex<Option<Holder>>,
}

impl PartialEq for Managed {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for Managed {}

impl Managed {
    /// Creates a namespace declaration without changing the host.
    pub fn new(pid_file: Option<PathBuf>) -> Self {
        Self {
            pid_file,
            #[cfg(target_os = "linux")]
            holder: std::sync::Mutex::default(),
        }
    }

    /// Starts the holder and returns its namespace path.
    #[cfg(target_os = "linux")]
    pub fn start(&self) -> io::Result<PathBuf> {
        let mut state = self.holder.lock().unwrap();
        if let Some(holder) = state.as_ref() {
            return Ok(holder.path());
        }
        let holder = Holder::start(self.pid_file.as_deref())?;
        let path = holder.path();
        *state = Some(holder);
        Ok(path)
    }

    /// Reports that managed namespaces require Linux.
    #[cfg(not(target_os = "linux"))]
    pub fn start(&self) -> io::Result<PathBuf> {
        let _ = &self.pid_file;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "managed network namespaces require Linux",
        ))
    }

    /// Stops the holder and removes the PID file it owns.
    pub fn stop(&self) {
        #[cfg(target_os = "linux")]
        drop(self.holder.lock().unwrap().take());
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct Holder {
    process: std::process::Child,
    pid_file: Option<(PathBuf, std::fs::File)>,
}

#[cfg(target_os = "linux")]
impl Holder {
    fn start(pid_file: Option<&Path>) -> io::Result<Self> {
        use std::{
            io::{BufRead, BufReader, Write},
            process::{Command, Stdio},
        };
        let mut holder = Self {
            process: Command::new("unshare")
                .args([
                    "--net",
                    "--",
                    "sh",
                    "-c",
                    "ip link set dev lo up && printf 'ready\\n' && exec cat >/dev/null",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?,
            pid_file: None,
        };
        let mut ready = String::new();
        BufReader::new(holder.process.stdout.take().unwrap()).read_line(&mut ready)?;
        if ready != "ready\n" {
            return Err(io::Error::other(
                "network namespace holder did not initialize",
            ));
        }
        if let Some(path) = pid_file {
            let file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)?;
            holder.pid_file = Some((path.to_owned(), file));
            writeln!(
                holder.pid_file.as_mut().unwrap().1,
                "{}",
                holder.process.id()
            )?;
        }
        Ok(holder)
    }

    fn path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/{}/ns/net", self.process.id()))
    }
}

#[cfg(target_os = "linux")]
impl Drop for Holder {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;

        drop(self.process.stdin.take());
        let _ = self.process.kill();
        let _ = self.process.wait();
        if let Some((path, file)) = &self.pid_file
            && let Ok(owned) = file.metadata()
            && let Ok(current) = std::fs::symlink_metadata(path)
            && (owned.dev(), owned.ino()) == (current.dev(), current.ino())
            && let Err(error) = std::fs::remove_file(path)
        {
            tracing::warn!(%error, "remove namespace PID file");
        }
    }
}
