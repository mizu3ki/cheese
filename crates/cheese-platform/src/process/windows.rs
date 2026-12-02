use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::windows::ffi::OsStringExt,
    path::PathBuf,
    ptr::null_mut,
};

use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, NO_ERROR},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
    Security::{GetTokenInformation, LookupAccountSidW, TOKEN_QUERY, TOKEN_USER, TokenUser},
    System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    },
};

use super::{Owner, canonical, score};

pub(super) fn find(tcp: bool, local: SocketAddr, remote: Option<SocketAddr>) -> Option<Owner> {
    let find = |src, dst, pid| {
        score(tcp, local, remote, canonical(src), canonical(dst)).map(|rank| (rank, pid))
    };
    let socket = |ip: IpAddr, port: u32| SocketAddr::new(ip, u16::from_be(port as u16));
    let (_, pid) = match (tcp, local.is_ipv4()) {
        (true, true) => rows::<MIB_TCPROW_OWNER_PID, _>(AF_INET, true, |row| {
            find(
                socket(
                    Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).into(),
                    row.dwLocalPort,
                ),
                socket(
                    Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()).into(),
                    row.dwRemotePort,
                ),
                row.dwOwningPid,
            )
        }),
        (true, false) => rows::<MIB_TCP6ROW_OWNER_PID, _>(AF_INET6, true, |row| {
            find(
                socket(Ipv6Addr::from(row.ucLocalAddr).into(), row.dwLocalPort),
                socket(Ipv6Addr::from(row.ucRemoteAddr).into(), row.dwRemotePort),
                row.dwOwningPid,
            )
        }),
        (false, true) => rows::<MIB_UDPROW_OWNER_PID, _>(AF_INET, false, |row| {
            find(
                socket(
                    Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).into(),
                    row.dwLocalPort,
                ),
                socket(Ipv4Addr::UNSPECIFIED.into(), 0),
                row.dwOwningPid,
            )
        }),
        (false, false) => rows::<MIB_UDP6ROW_OWNER_PID, _>(AF_INET6, false, |row| {
            find(
                socket(Ipv6Addr::from(row.ucLocalAddr).into(), row.dwLocalPort),
                socket(Ipv6Addr::UNSPECIFIED.into(), 0),
                row.dwOwningPid,
            )
        }),
    }?;
    owner(pid)
}

fn rows<T: Copy, F: FnMut(T) -> Option<(u8, u32)>>(
    family: u16,
    tcp: bool,
    mut select: F,
) -> Option<(u8, u32)> {
    let query = |buffer, size| {
        // SAFETY: The supplied buffer and size follow the two-call API contract.
        unsafe {
            if tcp {
                GetExtendedTcpTable(
                    buffer,
                    size,
                    0,
                    u32::from(family),
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            } else {
                GetExtendedUdpTable(buffer, size, 0, u32::from(family), UDP_TABLE_OWNER_PID, 0)
            }
        }
    };
    let mut size = 0;
    if query(null_mut(), &mut size) != ERROR_INSUFFICIENT_BUFFER {
        return None;
    }
    let mut entry = vec![0_u32; (size as usize).div_ceil(4)];
    if query(entry.as_mut_ptr().cast(), &mut size) != NO_ERROR {
        return None;
    }
    if align_of::<T>() > align_of::<u32>()
        || (entry[0] as usize) > (size as usize).saturating_sub(4) / size_of::<T>()
    {
        return None;
    }
    // SAFETY: T is the matching IP Helper row. The table uses four-byte alignment.
    let table =
        unsafe { std::slice::from_raw_parts(entry.as_ptr().add(1).cast::<T>(), entry[0] as usize) };
    table
        .iter()
        .copied()
        .filter_map(&mut select)
        .max_by_key(|row| row.0)
}

fn owner(pid: u32) -> Option<Owner> {
    // SAFETY: OpenProcess returns a caller-owned handle on success.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut buffer = vec![0_u16; 32768];
    let mut size = buffer.len() as u32;
    // SAFETY: The handle is live and the writable buffer matches its length in WCHARs.
    let result = unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size) };
    let user = username(handle);
    // SAFETY: This call releases the only owned handle.
    unsafe { CloseHandle(handle) };
    let path = (result != 0)
        .then(|| PathBuf::from(std::ffi::OsString::from_wide(&buffer[..size as usize])));
    Some(Owner {
        path,
        uid: None,
        user,
    })
}

fn username(process: HANDLE) -> Option<String> {
    let mut token = null_mut();
    // SAFETY: This is a live process handle and token is an initialized out-pointer.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    let name = token_user(token);
    // SAFETY: This is the only owned token handle.
    unsafe { CloseHandle(token) };
    name
}

fn token_user(token: HANDLE) -> Option<String> {
    let mut size = 0;
    // SAFETY: The first call reads no output buffer and reports its required size.
    unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut size) };
    if size < size_of::<TOKEN_USER>() as u32 {
        return None;
    }
    let mut info = vec![0_usize; (size as usize).div_ceil(size_of::<usize>())];
    // SAFETY: The aligned buffer is sized for the returned token user structure.
    if unsafe { GetTokenInformation(token, TokenUser, info.as_mut_ptr().cast(), size, &mut size) }
        == 0
    {
        return None;
    }
    // SAFETY: A successful query initialized TOKEN_USER and its SID within the buffer.
    let sid = unsafe { (*info.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut name_len = 0;
    let mut domain_len = 0;
    let mut kind = 0;
    // SAFETY: The live SID is readable and the first lookup reports the required string lengths.
    unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            sid,
            null_mut(),
            &mut name_len,
            null_mut(),
            &mut domain_len,
            &mut kind,
        )
    };
    if name_len == 0 {
        return None;
    }
    let mut name = vec![0; name_len as usize];
    let mut domain = vec![0; domain_len as usize];
    // SAFETY: The SID and its correctly sized output buffers are live for the call.
    if unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            sid,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    } == 0
    {
        return None;
    }
    String::from_utf16(&name[..name_len as usize]).ok()
}
