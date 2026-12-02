use std::{
    ffi::OsString,
    fs,
    io::{self, Write},
    os::windows::{ffi::OsStringExt, fs::MetadataExt},
    path::{Path, PathBuf},
    ptr,
};

use windows_sys::Win32::{
    Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT,
    System::Com::CoTaskMemFree,
    UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath},
};

const DLL: &[u8] = include_bytes!("../../../vendor/windivert-2.2.2-A/WinDivert.dll");
const DRIVER: &[u8] = include_bytes!("../../../vendor/windivert-2.2.2-A/WinDivert64.sys");

/// Stages the signed driver beside its DLL in an administrator-writable directory.
pub(super) fn prepare() -> io::Result<PathBuf> {
    let directory = program_files()?.join("Cheese-WinDivert-2.2.2-A");
    match fs::create_dir(&directory) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let metadata = directory.symlink_metadata()?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other(format!(
            "invalid WinDivert directory: {}",
            directory.display()
        )));
    }

    install(&directory.join("WinDivert64.sys"), DRIVER)?;
    let dll = directory.join("WinDivert.dll");
    install(&dll, DLL)?;
    Ok(dll)
}

fn install(path: &Path, content: &[u8]) -> io::Result<()> {
    match verify(path, content) {
        Ok(()) => return Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    let directory = path
        .parent()
        .expect("driver path is inside the staging directory");
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(content)?;
    match file.into_temp_path().persist_noclobber(path) {
        Ok(()) => Ok(()),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => verify(path, content),
        Err(error) => Err(error.error),
    }
}

fn verify(path: &Path, content: &[u8]) -> io::Result<()> {
    let metadata = path.symlink_metadata()?;
    if metadata.is_file()
        && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
        && metadata.len() == content.len() as u64
        && fs::read(path)? == content
    {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("unexpected WinDivert file: {}", path.display()),
    ))
}

fn program_files() -> io::Result<PathBuf> {
    let mut wide = ptr::null_mut();
    // SAFETY: The arguments request the Program Files known folder for the current process.
    let status =
        unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, ptr::null_mut(), &mut wide) };
    let directory = if status < 0 {
        Err(io::Error::from_raw_os_error(status))
    } else {
        // SAFETY: On success Windows returns an allocated, NUL-terminated UTF-16 path.
        let path = unsafe {
            let mut length = 0;
            while *wide.add(length) != 0 {
                length += 1;
            }
            OsString::from_wide(std::slice::from_raw_parts(wide, length))
        };
        Ok(PathBuf::from(path))
    };
    // SAFETY: The Shell API uses the COM task allocator for the path. It also accepts null.
    unsafe { CoTaskMemFree(wide.cast()) };
    directory
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_driver_files_are_reused_and_mismatches_are_rejected() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("WinDivert64.sys");
        install(&path, DRIVER)?;
        install(&path, DRIVER)?;
        assert_eq!(fs::read(&path)?, DRIVER);

        fs::write(&path, vec![0; DRIVER.len()])?;
        assert_eq!(
            install(&path, DRIVER).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        Ok(())
    }
}
