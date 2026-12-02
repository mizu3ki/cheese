use std::ptr::{null, null_mut};

use windows_sys::Win32::NetworkManagement::{
    IpHelper::{GetIfEntry2, MIB_IF_ROW2},
    WiFi::{
        WLAN_CONNECTION_ATTRIBUTES, WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory,
        WlanOpenHandle, WlanQueryInterface, wlan_interface_state_connected,
        wlan_intf_opcode_current_connection,
    },
};

use super::{InterfaceType, Wifi};

pub(super) fn classify(index: u32) -> InterfaceType {
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: index,
        ..Default::default()
    };
    // SAFETY: The initialized structure contains the input index and writable output.
    if unsafe { GetIfEntry2(&mut row) } != 0 {
        return InterfaceType::Other;
    }
    match row.Type {
        6 => InterfaceType::Ethernet,
        71 => InterfaceType::Wifi,
        243 | 244 => InterfaceType::Cellular,
        _ => InterfaceType::Other,
    }
}

pub(super) fn wifi(_: &str) -> Option<Wifi> {
    let mut handle = null_mut();
    let mut version = 0;
    // SAFETY: The reserved parameter is null and output pointers are writable.
    if unsafe { WlanOpenHandle(2, null(), &mut version, &mut handle) } != 0 {
        return None;
    }
    let mut list = null_mut();
    // SAFETY: The handle is owned by this function and list is an initialized out-pointer.
    let wifi = unsafe {
        let result = if WlanEnumInterfaces(handle, null(), &mut list) == 0 && !list.is_null() {
            let entries = std::slice::from_raw_parts(
                (&raw const (*list).InterfaceInfo)
                    .cast::<windows_sys::Win32::NetworkManagement::WiFi::WLAN_INTERFACE_INFO>(),
                (*list).dwNumberOfItems as usize,
            );
            let wifi = entries
                .iter()
                .find(|entry| entry.isState == wlan_interface_state_connected)
                .and_then(|entry| {
                    let mut data = null_mut();
                    let mut len = 0;
                    if WlanQueryInterface(
                        handle,
                        &entry.InterfaceGuid,
                        wlan_intf_opcode_current_connection,
                        null(),
                        &mut len,
                        &mut data,
                        null_mut(),
                    ) != 0
                        || data.is_null()
                    {
                        return None;
                    }
                    let wifi = if (len as usize) >= size_of::<WLAN_CONNECTION_ATTRIBUTES>() {
                        let association =
                            &(*data.cast::<WLAN_CONNECTION_ATTRIBUTES>()).wlanAssociationAttributes;
                        let ssid = &association.dot11Ssid;
                        let ssid = ssid
                            .ucSSID
                            .get(..ssid.uSSIDLength as usize)
                            .and_then(|bytes| std::str::from_utf8(bytes).ok())
                            .map(str::to_owned);
                        let bssid = association
                            .dot11Bssid
                            .iter()
                            .map(|byte| format!("{byte:02x}"))
                            .collect::<Vec<_>>()
                            .join(":");
                        Some(Wifi {
                            ssid,
                            bssid: Some(bssid),
                        })
                    } else {
                        None
                    };
                    WlanFreeMemory(data);
                    wifi
                });
            WlanFreeMemory(list.cast());
            wifi
        } else {
            None
        };
        WlanCloseHandle(handle, null());
        result
    };
    wifi
}
