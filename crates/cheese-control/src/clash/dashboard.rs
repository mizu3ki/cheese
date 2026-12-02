use std::{
    fs, io,
    path::{Component, Path, PathBuf},
};

use hyper::{
    StatusCode,
    header::{self, HeaderValue},
};
use percent_encoding::percent_decode_str;
use serde_json::json;
use tempfile::TempDir;
use tokio::sync::{Mutex, RwLock};

use super::{
    Backend, Error, Options, Runtime,
    response::{self, Reply},
};

const DEFAULT_URL: &str = "https://github.com/MetaCubeX/Yacd-meta/archive/gh-pages.zip";
const MAX_ARCHIVE: u64 = 64 * 1024 * 1024;
const MAX_EXTRACTED: u64 = 256 * 1024 * 1024;
const MAX_FILES: usize = 16_384;

pub(super) struct Dashboard {
    directory: PathBuf,
    update: Mutex<()>,
    assets: RwLock<()>,
}

impl Dashboard {
    pub(super) fn new(options: &Options) -> io::Result<Option<Self>> {
        options
            .external_ui
            .as_deref()
            .filter(|path| !path.as_os_str().is_empty())
            .map(|path| {
                let directory = std::path::absolute(path)?;
                if directory.file_name().is_none() {
                    return Err(invalid(
                        "external_ui requires a directory below the filesystem root",
                    ));
                }
                Ok(Self {
                    directory,
                    update: Mutex::new(()),
                    assets: RwLock::new(()),
                })
            })
            .transpose()
    }

    pub(super) async fn asset(&self, path: &str, head: bool) -> Result<Reply, Error> {
        let path = percent_decode_str(path)
            .decode_utf8()
            .map_err(|_| Error::not_found())?;
        let path = if path.is_empty() {
            Path::new("index.html")
        } else {
            Path::new(path.as_ref())
        };
        if !path
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
        {
            return Err(Error::not_found());
        }
        let _access = self.assets.read().await;
        let root = tokio::fs::canonicalize(&self.directory)
            .await
            .map_err(|_| Error::not_found())?;
        let file = tokio::fs::canonicalize(root.join(path))
            .await
            .map_err(|_| Error::not_found())?;
        if !file.starts_with(&root) {
            return Err(Error::not_found());
        }
        let metadata = tokio::fs::metadata(&file)
            .await
            .map_err(|_| Error::not_found())?;
        if !metadata.is_file() || metadata.len() > MAX_ARCHIVE {
            return Err(Error::not_found());
        }
        let mut reply = if head {
            response::empty(StatusCode::OK)
        } else {
            response::body(
                StatusCode::OK,
                tokio::fs::read(&file)
                    .await
                    .map_err(|_| Error::not_found())?,
            )
        };
        reply
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static(mime(&file)));
        let length =
            HeaderValue::from_str(&metadata.len().to_string()).expect("valid content length");
        reply.headers_mut().insert(header::CONTENT_LENGTH, length);
        Ok(reply)
    }

    async fn install(
        &self,
        backend: &impl Backend,
        options: &Options,
        only_empty: bool,
    ) -> io::Result<()> {
        let _update = self.update.lock().await;
        if only_empty && directory_has_entries(&self.directory).await? {
            return Ok(());
        }
        if let Ok(directory) = tokio::fs::canonicalize(&self.directory).await
            && std::env::current_dir()?.starts_with(directory)
        {
            return Err(invalid(
                "cannot replace the application's working directory",
            ));
        }
        let parent = self.directory.parent().expect("dashboard path is absolute");
        tokio::fs::create_dir_all(parent).await?;
        let staging = tempfile::tempdir_in(parent)?;
        let zip = staging.path().join("dashboard.zip");
        backend
            .download(
                options
                    .external_ui_download_url
                    .as_deref()
                    .filter(|url| !url.is_empty())
                    .unwrap_or(DEFAULT_URL),
                options
                    .external_ui_download_detour
                    .as_deref()
                    .filter(|tag| !tag.is_empty()),
                &zip,
            )
            .await?;
        let (staging, next) = tokio::task::spawn_blocking(move || stage(staging, &zip))
            .await
            .map_err(io::Error::other)??;
        let _access = self.assets.write().await;
        // Commit under the asset lock so requests see either the old or new directory.
        publish(staging, &next, &self.directory)
    }
}

impl<B: Backend> Runtime<B> {
    pub(super) fn start_dashboard(self: &std::sync::Arc<Self>) {
        if self.dashboard.is_none() {
            return;
        }
        let runtime = self.clone();
        self.tasks.spawn(async move {
            let ui = runtime.dashboard.as_ref().expect("dashboard configured");
            tokio::select! {
                () = runtime.stop.cancelled() => (),
                result = ui.install(runtime.backend.as_ref(), &runtime.options, true) => {
                    if let Err(error) = result { tracing::warn!(%error, "could not download Clash dashboard"); }
                }
            }
        });
    }

    pub(super) async fn upgrade_dashboard(&self) -> Result<Reply, Error> {
        let ui = self
            .dashboard
            .as_ref()
            .ok_or_else(|| Error::new(StatusCode::NOT_FOUND, "external UI not enabled"))?;
        ui.install(self.backend.as_ref(), &self.options, false)
            .await?;
        Ok(response::json(StatusCode::OK, json!({"status":"ok"})))
    }
}

async fn directory_has_entries(directory: &Path) -> io::Result<bool> {
    match tokio::fs::read_dir(directory).await {
        Ok(mut entries) => Ok(entries.next_entry().await?.is_some()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn stage(staging: TempDir, archive_path: &Path) -> io::Result<(TempDir, PathBuf)> {
    let file = fs::File::open(archive_path)?;
    if file.metadata()?.len() > MAX_ARCHIVE {
        return Err(invalid("dashboard archive is too large"));
    }
    let mut archive = zip::ZipArchive::new(file)?;
    if archive.len() > MAX_FILES {
        return Err(invalid("too many dashboard archive entries"));
    }
    let mut entries = Vec::new();
    let mut size = 0u64;
    for index in 0..archive.len() {
        let entry = archive.by_index(index)?;
        let path = entry
            .enclosed_name()
            .ok_or_else(|| invalid("unsafe dashboard archive path"))?;
        if entry.is_symlink()
            || !path
                .components()
                .all(|part| matches!(part, Component::Normal(_)))
        {
            return Err(invalid("unsafe dashboard archive entry"));
        }
        if entry.is_file() {
            size = size.saturating_add(entry.size());
            if size > MAX_EXTRACTED {
                return Err(invalid("dashboard archive expands beyond size limit"));
            }
            entries.push((index, path));
        }
    }
    let strip_prefix = entries
        .first()
        .and_then(|(_, path)| path.components().next())
        .filter(|first| {
            entries.iter().all(|(_, path)| {
                path.components().count() > 1 && path.components().next().as_ref() == Some(first)
            })
        })
        .map(|part| PathBuf::from(part.as_os_str()));

    let output = staging.path().join("next");
    fs::create_dir(&output)?;
    let mut remaining = MAX_EXTRACTED;
    for (index, path) in &entries {
        let relative = strip_prefix
            .as_ref()
            .and_then(|prefix| path.strip_prefix(prefix).ok())
            .unwrap_or(path);
        let target = output.join(relative);
        fs::create_dir_all(target.parent().expect("archive entry inside destination"))?;
        let mut out = fs::File::create_new(target)?;
        let mut entry = archive.by_index(*index)?;
        let size = io::copy(&mut io::Read::take(&mut entry, remaining + 1), &mut out)?;
        remaining = remaining
            .checked_sub(size)
            .ok_or_else(|| invalid("dashboard archive expands beyond size limit"))?;
    }
    if !output.join("index.html").is_file() {
        return Err(invalid("dashboard archive has no index.html"));
    }
    Ok((staging, output))
}

fn publish(staging: TempDir, next: &Path, directory: &Path) -> io::Result<()> {
    let backup = staging.path().join("previous");
    match fs::symlink_metadata(directory) {
        Ok(metadata) if metadata.is_dir() => {
            if swap::directories(next, directory)? {
                return Ok(());
            }
            fs::rename(directory, &backup)?;
        }
        Ok(_) => return Err(invalid("external_ui is not a directory")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return fs::rename(next, directory);
        }
        Err(error) => return Err(error),
    }
    if let Err(error) = fs::rename(next, directory) {
        if let Err(rollback) = fs::rename(&backup, directory) {
            let kept = staging.keep();
            return Err(io::Error::other(format!(
                "dashboard publish failed: {error}; restore failed: {rollback}; previous assets at {}",
                kept.join("previous").display()
            )));
        }
        return Err(error);
    }
    Ok(())
}

mod swap {
    use std::{io, path::Path};

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(super) fn directories(next: &Path, current: &Path) -> io::Result<bool> {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};
        let next = CString::new(next.as_os_str().as_bytes()).map_err(io::Error::other)?;
        let current = CString::new(current.as_os_str().as_bytes()).map_err(io::Error::other)?;
        // SAFETY: both pointers refer to valid, zero-terminated paths for the duration of the call.
        #[cfg(target_os = "linux")]
        let result = unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                next.as_ptr(),
                libc::AT_FDCWD,
                current.as_ptr(),
                libc::RENAME_EXCHANGE,
            )
        };
        // SAFETY: both pointers refer to valid, zero-terminated paths for the duration of the call.
        #[cfg(target_os = "macos")]
        let result =
            unsafe { libc::renamex_np(next.as_ptr(), current.as_ptr(), libc::RENAME_SWAP) };
        if result == 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::ENOSYS | libc::ENOTSUP | libc::EINVAL) => Ok(false),
            _ => Err(error),
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub(super) fn directories(_: &Path, _: &Path) -> io::Result<bool> {
        Ok(false)
    }
}

fn mime(path: &Path) -> &'static str {
    match path.extension().and_then(|value| value.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json" | "map") => "application/json",
        Some("webmanifest") => "application/manifest+json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("wasm") => "application/wasm",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        _ => "application/octet-stream",
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
