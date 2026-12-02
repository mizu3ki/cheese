use std::{
    ffi::{CStr, c_char, c_void},
    io,
    sync::OnceLock,
};

use libloading::Library;
use windows_sys::Win32::Foundation::{ERROR_NO_DATA, HANDLE, INVALID_HANDLE_VALUE};

const OUTBOUND: u32 = 1 << 17;
const IPV6: u32 = 1 << 20;
const NETWORK_LAYER: u32 = 0;
const SHUTDOWN_RECEIVE: u32 = 1;

#[repr(C)]
#[derive(Default)]
pub(super) struct Address {
    timestamp: i64,
    flags: u32,
    reserved: u32,
    data: [u64; 8],
}

type Open = unsafe extern "system" fn(*const c_char, u32, i16, u64) -> HANDLE;
type Recv = unsafe extern "system" fn(HANDLE, *mut c_void, u32, *mut u32, *mut Address) -> i32;
type Send = unsafe extern "system" fn(HANDLE, *const c_void, u32, *mut u32, *const Address) -> i32;
type Shutdown = unsafe extern "system" fn(HANDLE, u32) -> i32;
type Close = unsafe extern "system" fn(HANDLE) -> i32;
type DecrementTtl = unsafe extern "system" fn(*mut c_void, u32) -> i32;
type Checksums = unsafe extern "system" fn(*mut c_void, u32, *mut Address, u64) -> i32;

struct LibraryApi {
    open: Open,
    recv: Recv,
    send: Send,
    shutdown: Shutdown,
    close: Close,
    checksums: Checksums,
    decrement_ttl: DecrementTtl,
    _library: Library,
}

pub(super) struct Handle(HANDLE, &'static LibraryApi);

// SAFETY: WinDivert supports simultaneous Send, Recv and Shutdown on the same handle.
unsafe impl std::marker::Send for Handle {}
// SAFETY: Each operation uses independent caller-owned packet buffers.
unsafe impl Sync for Handle {}

impl LibraryApi {
    fn load() -> io::Result<&'static Self> {
        static LOADED: OnceLock<Result<LibraryApi, String>> = OnceLock::new();
        LOADED
            .get_or_init(|| {
                let path = std::env::current_exe()
                    .map_err(|error| error.to_string())?
                    .with_file_name("WinDivert.dll");
                if !path.is_file() {
                    return Err("WinDivert.dll must be next to the executable".into());
                }
                // SAFETY: This explicit path selects the expected distribution-provided Windows driver API DLL.
                let library = unsafe { Library::new(path) }.map_err(|error| error.to_string())?;
                // SAFETY: The declared signatures are the WinDivert 2.x API and the library is retained.
                unsafe {
                    Ok(Self {
                        open: *library
                            .get(b"WinDivertOpen\0")
                            .map_err(|error| error.to_string())?,
                        recv: *library
                            .get(b"WinDivertRecv\0")
                            .map_err(|error| error.to_string())?,
                        send: *library
                            .get(b"WinDivertSend\0")
                            .map_err(|error| error.to_string())?,
                        shutdown: *library
                            .get(b"WinDivertShutdown\0")
                            .map_err(|error| error.to_string())?,
                        close: *library
                            .get(b"WinDivertClose\0")
                            .map_err(|error| error.to_string())?,
                        checksums: *library
                            .get(b"WinDivertHelperCalcChecksums\0")
                            .map_err(|error| error.to_string())?,
                        decrement_ttl: *library
                            .get(b"WinDivertHelperDecrementTTL\0")
                            .map_err(|error| error.to_string())?,
                        _library: library,
                    })
                }
            })
            .as_ref()
            .map_err(|error| io::Error::other(error.clone()))
    }
}

impl Handle {
    pub(super) fn open(filter: &CStr, priority: i16) -> io::Result<Self> {
        let api = LibraryApi::load()?;
        // SAFETY: The filter is terminated and all remaining arguments are valid network-layer settings.
        let handle = unsafe { (api.open)(filter.as_ptr(), NETWORK_LAYER, priority, 0) };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle, api))
    }

    pub(super) fn receive(&self, buffer: &mut [u8]) -> io::Result<Option<(usize, Address)>> {
        let mut size = 0;
        let mut address = Address::default();
        // SAFETY: This handle remains live and both writable outputs live through the call.
        let ok = unsafe {
            (self.1.recv)(
                self.0,
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
                &mut size,
                &mut address,
            )
        };
        if ok == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_NO_DATA.cast_signed()) {
                return Ok(None);
            }
            return Err(error);
        }
        Ok(Some((size as usize, address)))
    }

    pub(super) fn inject(&self, bytes: &mut [u8]) -> io::Result<()> {
        // SAFETY: The checked IP frame remains writable for the call.
        if unsafe { (self.1.decrement_ttl)(bytes.as_mut_ptr().cast(), bytes.len() as u32) } == 0 {
            return Ok(());
        }
        let ipv6 = if bytes[0] >> 4 == 6 { IPV6 } else { 0 };
        let mut address = Address {
            flags: OUTBOUND | ipv6,
            ..Default::default()
        };
        // SAFETY: The packet is a validated IP frame and the synchronous API only touches the supplied buffer.
        let checksums = unsafe {
            (self.1.checksums)(
                bytes.as_mut_ptr().cast(),
                bytes.len() as u32,
                &mut address,
                0,
            )
        };
        if checksums == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WinDivert rejected bridge checksums",
            ));
        }
        self.pass(bytes, &mut address)
    }

    pub(super) fn pass(&self, bytes: &[u8], address: &mut Address) -> io::Result<()> {
        let mut written = 0;
        // SAFETY: The handle is owned and the data and address are valid for the synchronous send.
        if unsafe {
            (self.1.send)(
                self.0,
                bytes.as_ptr().cast(),
                bytes.len() as u32,
                &mut written,
                address,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if written as usize != bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short WinDivert injection",
            ));
        }
        Ok(())
    }

    pub(super) fn stop(&self) {
        // SAFETY: This unblocks the concurrent receive without closing or replacing the handle.
        unsafe { (self.1.shutdown)(self.0, SHUTDOWN_RECEIVE) };
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: This is the last owner. No outstanding call uses the handle.
        unsafe { (self.1.close)(self.0) };
    }
}
