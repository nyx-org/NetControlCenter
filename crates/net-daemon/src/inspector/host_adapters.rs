//! Full host network adapter discovery via `GetAdaptersAddresses` and WLAN SSID lookup.

use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::ptr;

use shared_proto::policy::HostAdapterInfo;
use thiserror::Error;
use windows::core::GUID;
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS, HANDLE};
use windows::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_INCLUDE_ALL_INTERFACES, GAA_FLAG_INCLUDE_GATEWAYS,
    GAA_FLAG_INCLUDE_PREFIX, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211, IF_TYPE_PPP,
    IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::NetworkManagement::WiFi::{
    wlan_interface_state_connected, wlan_intf_opcode_current_connection, WlanCloseHandle,
    WlanFreeMemory, WlanOpenHandle, WlanQueryInterface, WLAN_CONNECTION_ATTRIBUTES,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC, SOCKADDR_IN};

#[derive(Debug, Error)]
pub enum AdapterDiscoveryError {
    #[error("GetAdaptersAddresses failed with Win32 error {0}")]
    GetAdaptersAddresses(u32),
    #[error("GetAdaptersAddresses required buffer retries exhausted")]
    BufferRetryExhausted,
}

struct WlanClientGuard(HANDLE);

impl Drop for WlanClientGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` was obtained from `WlanOpenHandle` and is closed once on drop.
            unsafe {
                let _ = WlanCloseHandle(self.0, None);
            }
        }
    }
}

struct WlanMemGuard(*mut c_void);

impl Drop for WlanMemGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `WlanQueryInterface` and freed once with `WlanFreeMemory`.
            unsafe {
                WlanFreeMemory(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

/// Formats up to 6-8 hardware address bytes as uppercase colon-separated hex (e.g. `AA:BB:CC:DD:EE:FF`).
pub fn format_mac(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "00:00:00:00:00:00".to_owned();
    }
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Parses a braced or unbraced Windows adapter GUID string (`{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`).
pub fn parse_guid(raw: &str) -> Option<GUID> {
    let trimmed = raw.trim().trim_start_matches('{').trim_end_matches('}');
    let mut parts = trimmed.split('-');
    let p1 = parts.next()?;
    let p2 = parts.next()?;
    let p3 = parts.next()?;
    let p4 = parts.next()?;
    let p5 = parts.next()?;
    if parts.next().is_some()
        || p1.len() != 8
        || p2.len() != 4
        || p3.len() != 4
        || p4.len() != 4
        || p5.len() != 12
    {
        return None;
    }
    let data1 = u32::from_str_radix(p1, 16).ok()?;
    let data2 = u16::from_str_radix(p2, 16).ok()?;
    let data3 = u16::from_str_radix(p3, 16).ok()?;
    let mut data4 = [0u8; 8];
    for (idx, chunk) in [
        &p4[0..2],
        &p4[2..4],
        &p5[0..2],
        &p5[2..4],
        &p5[4..6],
        &p5[6..8],
        &p5[8..10],
        &p5[10..12],
    ]
    .iter()
    .enumerate()
    {
        data4[idx] = u8::from_str_radix(chunk, 16).ok()?;
    }
    Some(GUID::from_values(data1, data2, data3, data4))
}

/// Excludes software loopback, Wintun/NetControlCenter tunnels, NDIS LightWeight Filter / Miniport
/// shims (`-0000`, `-QoS Packet Scheduler`, `-WFP `, `-Native WiFi Filter Driver`, etc.), Hyper-V
/// `vSwitch` bridges, and Windows pseudo-interfaces (`6to4`, `Teredo`, `IP-HTTPS`, `Kernel Debugger`,
/// unaddressed `Local Area Connection*`).
pub fn is_excluded_adapter(
    if_type: u32,
    friendly_name: &str,
    description: &str,
    ipv4_addr: Option<[u8; 4]>,
) -> bool {
    if if_type == IF_TYPE_SOFTWARE_LOOPBACK {
        return true;
    }
    let f_low = friendly_name.trim().to_ascii_lowercase();
    let d_low = description.trim().to_ascii_lowercase();
    let combined = format!("{f_low} {d_low}");

    if f_low.ends_with("-0000") || d_low.ends_with("-0000") {
        return true;
    }

    const EXCLUDED_SUBSTRINGS: [&str; 17] = [
        "wintun",
        "netcontrolcenter",
        "-qos packet scheduler",
        "-wfp ",
        "-native wifi filter driver",
        "-virtualbox ndis light-weight filter",
        "-hyper-v virtual switch extension",
        "lightweight filter",
        "light-weight filter",
        "vmswitch extension",
        "vswitch",
        "6to4",
        "teredo",
        "microsoft ip-https",
        "ip-https",
        "kernel debugger",
        "isatap",
    ];
    if EXCLUDED_SUBSTRINGS.iter().any(|pat| combined.contains(pat)) {
        return true;
    }

    if f_low.starts_with("local area connection*") && ipv4_addr.is_none() {
        return true;
    }

    false
}

/// Flags host-only, WSL vEthernet, and third-party VPN/tunnel virtual adapters (`is_virtual = true`).
/// These remain discoverable in `+ ADD SOURCE` but are never auto-selected as default WAN links.
pub fn is_virtual_adapter(friendly_name: &str, description: &str) -> bool {
    let combined = format!(
        "{} {}",
        friendly_name.to_ascii_lowercase(),
        description.to_ascii_lowercase()
    );
    const VIRTUAL_PATTERNS: [&str; 9] = [
        "virtualbox host-only",
        "vethernet (wsl",
        "vethernet",
        "tailscale",
        "openvpn",
        "speedify",
        "vmware",
        "zerotier",
        "tap-windows",
    ];
    VIRTUAL_PATTERNS.iter().any(|pat| combined.contains(pat))
}

/// Classifies an interface into a human-friendly link kind label (and attaches Wi-Fi SSID when present).
pub fn classify_adapter_kind(
    if_type: u32,
    friendly_name: &str,
    description: &str,
    wifi_ssid: Option<&str>,
) -> String {
    let combined = format!(
        "{} {}",
        friendly_name.to_ascii_lowercase(),
        description.to_ascii_lowercase()
    );
    if if_type == IF_TYPE_IEEE80211 {
        return match wifi_ssid.filter(|s| !s.is_empty()) {
            Some(ssid) => format!("Wi-Fi · {ssid}"),
            None => "Wi-Fi".to_owned(),
        };
    }
    if combined.contains("rndis")
        || combined.contains("remote ndis")
        || combined.contains("ncm")
        || combined.contains("apple mobile")
        || combined.contains("android")
        || combined.contains("tether")
        || combined.contains("usb")
    {
        return "USB Tethering".to_owned();
    }
    if combined.contains("bluetooth") || combined.contains("bthpan") || if_type == IF_TYPE_PPP {
        return "Bluetooth PAN".to_owned();
    }
    if if_type == IF_TYPE_ETHERNET_CSMACD {
        return "Ethernet".to_owned();
    }
    "Network".to_owned()
}

fn query_wifi_ssid_with_handle(client: HANDLE, guid: &GUID) -> Option<String> {
    let mut data_size: u32 = 0;
    let mut raw_ptr: *mut c_void = ptr::null_mut();
    // SAFETY: `client` is an open WLAN handle, `guid` is valid, and `raw_ptr` is freed by `WlanMemGuard`.
    let status = unsafe {
        WlanQueryInterface(
            client,
            guid,
            wlan_intf_opcode_current_connection,
            None,
            &mut data_size,
            &mut raw_ptr,
            None,
        )
    };
    let _mem = WlanMemGuard(raw_ptr);

    if status != ERROR_SUCCESS.0
        || raw_ptr.is_null()
        || (data_size as usize) < std::mem::size_of::<WLAN_CONNECTION_ATTRIBUTES>()
    {
        return None;
    }

    // SAFETY: `raw_ptr` points to a valid `WLAN_CONNECTION_ATTRIBUTES` verified by `data_size`.
    let attrs = unsafe { &*(raw_ptr.cast::<WLAN_CONNECTION_ATTRIBUTES>()) };
    if attrs.isState != wlan_interface_state_connected {
        return None;
    }
    let ssid = &attrs.wlanAssociationAttributes.dot11Ssid;
    let len = (ssid.uSSIDLength as usize).min(ssid.ucSSID.len());
    if len == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&ssid.ucSSID[..len]).into_owned())
}

/// Queries the currently associated Wi-Fi SSID for an adapter GUID (returns `None` if disconnected or WLAN service unavailable).
pub fn query_wifi_ssid(adapter_guid: &str) -> Option<String> {
    let guid = parse_guid(adapter_guid)?;
    let mut negotiated_version: u32 = 0;
    let mut client = HANDLE::default();
    // SAFETY: opens a transient WLAN client handle closed by `WlanClientGuard`.
    let err = unsafe { WlanOpenHandle(2, None, &mut negotiated_version, &mut client) };
    if err != ERROR_SUCCESS.0 || client.is_invalid() {
        return None;
    }
    let _guard = WlanClientGuard(client);
    query_wifi_ssid_with_handle(client, &guid)
}

unsafe fn pstr_to_string(ptr: windows::core::PSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // SAFETY: caller ensures `ptr` points to a valid NUL-terminated ANSI string from Win32 IP Helper.
    unsafe { ptr.to_string() }.unwrap_or_default()
}

unsafe fn pwstr_to_string(ptr: windows::core::PWSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // SAFETY: caller ensures `ptr` points to a valid NUL-terminated UTF-16 string from Win32 IP Helper.
    unsafe { ptr.to_string() }.unwrap_or_default()
}

unsafe fn extract_first_ipv4_unicast(adapter: &IP_ADAPTER_ADDRESSES_LH) -> Option<[u8; 4]> {
    let mut fallback: Option<[u8; 4]> = None;
    let mut cur = adapter.FirstUnicastAddress;
    while !cur.is_null() {
        // SAFETY: `cur` is a valid node in the Win32 `FirstUnicastAddress` linked list.
        let node = unsafe { &*cur };
        let sa = node.Address.lpSockaddr;
        if !sa.is_null() {
            // SAFETY: `sa` points to a WinSock `SOCKADDR` structure.
            let family = unsafe { (*sa).sa_family };
            if family == AF_INET {
                // SAFETY: `sa_family == AF_INET`, so `sa` is a `SOCKADDR_IN`.
                let sin = unsafe { &*(sa.cast::<SOCKADDR_IN>()) };
                let b = unsafe { sin.sin_addr.S_un.S_un_b };
                let octets = [b.s_b1, b.s_b2, b.s_b3, b.s_b4];
                if !Ipv4Addr::from(octets).is_link_local() {
                    return Some(octets);
                }
                if fallback.is_none() {
                    fallback = Some(octets);
                }
            }
        }
        cur = node.Next;
    }
    fallback
}

unsafe fn extract_first_ipv4_gateway(adapter: &IP_ADAPTER_ADDRESSES_LH) -> Option<[u8; 4]> {
    let mut cur = adapter.FirstGatewayAddress;
    while !cur.is_null() {
        // SAFETY: `cur` is a valid node in the Win32 `FirstGatewayAddress` linked list.
        let node = unsafe { &*cur };
        let sa = node.Address.lpSockaddr;
        if !sa.is_null() {
            // SAFETY: `sa` points to a WinSock `SOCKADDR` structure.
            let family = unsafe { (*sa).sa_family };
            if family == AF_INET {
                // SAFETY: `sa_family == AF_INET`, so `sa` is a `SOCKADDR_IN`.
                let sin = unsafe { &*(sa.cast::<SOCKADDR_IN>()) };
                let b = unsafe { sin.sin_addr.S_un.S_un_b };
                return Some([b.s_b1, b.s_b2, b.s_b3, b.s_b4]);
            }
        }
        cur = node.Next;
    }
    None
}

/// Enumerates all host network adapters (including disconnected NICs, USB tethers, Bluetooth PAN, and Wi-Fi SSIDs),
/// excluding software loopback and Wintun virtual interfaces.
pub fn discover_host_adapters() -> Result<Vec<HostAdapterInfo>, AdapterDiscoveryError> {
    let flags =
        GAA_FLAG_INCLUDE_ALL_INTERFACES | GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX;
    let mut buf_len: u32 = 32 * 1024;
    let mut buf: Vec<u8> = vec![0u8; buf_len as usize];

    for _attempt in 0..4 {
        // SAFETY: `buf` is at least `buf_len` bytes long and aligned enough or queried again if overflowed.
        let err = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                &mut buf_len,
            )
        };
        if err == ERROR_SUCCESS.0 {
            break;
        }
        if err == ERROR_BUFFER_OVERFLOW.0 {
            buf.resize(buf_len as usize, 0);
            continue;
        }
        return Err(AdapterDiscoveryError::GetAdaptersAddresses(err));
    }

    if buf_len as usize > buf.len() {
        return Err(AdapterDiscoveryError::BufferRetryExhausted);
    }

    // Open one WLAN client handle for all IEEE 802.11 adapters (optional if WLAN service is absent).
    let mut negotiated: u32 = 0;
    let mut wlan_handle = HANDLE::default();
    // SAFETY: opens a transient WLAN client handle; closed by `_wlan_guard` if valid.
    let wlan_err = unsafe { WlanOpenHandle(2, None, &mut negotiated, &mut wlan_handle) };
    let _wlan_guard = if wlan_err == ERROR_SUCCESS.0 && !wlan_handle.is_invalid() {
        Some(WlanClientGuard(wlan_handle))
    } else {
        None
    };

    let mut out = Vec::new();
    let mut cur = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !cur.is_null() {
        // SAFETY: `cur` points within `buf` populated by `GetAdaptersAddresses`.
        let adapter = unsafe { &*cur };
        // SAFETY: `AdapterName`, `FriendlyName`, `Description` are Win32 NUL-terminated strings within `buf`.
        let (adapter_guid, friendly, description) = unsafe {
            (
                pstr_to_string(adapter.AdapterName),
                pwstr_to_string(adapter.FriendlyName),
                pwstr_to_string(adapter.Description),
            )
        };

        // SAFETY: linked lists reside inside `buf` owned by this function.
        let (ipv4_addr, gateway_ipv4) = unsafe {
            (
                extract_first_ipv4_unicast(adapter),
                extract_first_ipv4_gateway(adapter),
            )
        };

        if !is_excluded_adapter(adapter.IfType, &friendly, &description, ipv4_addr) {
            // SAFETY: `Anonymous1.Anonymous.IfIndex` is always active in `IP_ADAPTER_ADDRESSES_LH`.
            let if_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
            let mac_len = (adapter.PhysicalAddressLength as usize).min(adapter.PhysicalAddress.len());
            let mac_address = format_mac(&adapter.PhysicalAddress[..mac_len]);
            let link_speed_mbps = if adapter.TransmitLinkSpeed == u64::MAX
                || adapter.TransmitLinkSpeed == 0
            {
                0
            } else {
                adapter.TransmitLinkSpeed / 1_000_000
            };
            let is_up = adapter.OperStatus == IfOperStatusUp;
            let is_virtual = is_virtual_adapter(&friendly, &description);

            let wifi_ssid = if adapter.IfType == IF_TYPE_IEEE80211 {
                if let Some(guard) = _wlan_guard.as_ref() {
                    parse_guid(&adapter_guid)
                        .and_then(|g| query_wifi_ssid_with_handle(guard.0, &g))
                } else {
                    None
                }
            } else {
                None
            };

            let kind_label = classify_adapter_kind(
                adapter.IfType,
                &friendly,
                &description,
                wifi_ssid.as_deref(),
            );

            out.push(HostAdapterInfo {
                if_index,
                adapter_guid,
                windows_friendly_name: friendly,
                hardware_description: description,
                mac_address,
                ipv4_addr,
                gateway_ipv4,
                link_speed_mbps,
                is_up,
                kind_label,
                is_virtual,
            });
        }

        cur = adapter.Next;
    }

    out.sort_by(|a, b| {
        b.is_up
            .cmp(&a.is_up)
            .then_with(|| a.is_virtual.cmp(&b.is_virtual))
            .then_with(|| b.gateway_ipv4.is_some().cmp(&a.gateway_ipv4.is_some()))
            .then_with(|| a.windows_friendly_name.cmp(&b.windows_friendly_name))
    });
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_formatting_handles_empty_and_six_bytes() {
        assert_eq!(
            format_mac(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
            "02:00:00:00:00:01"
        );
        assert_eq!(format_mac(&[]), "00:00:00:00:00:00");
    }

    #[test]
    fn guid_parser_roundtrips_valid_and_rejects_malformed() {
        let g = parse_guid("{12345678-9ABC-DEF0-1234-56789ABCDEF0}");
        assert!(g.is_some());
        if let Some(parsed) = g {
            assert_eq!(parsed.data1, 0x1234_5678);
            assert_eq!(parsed.data2, 0x9ABC);
            assert_eq!(parsed.data3, 0xDEF0);
            assert_eq!(parsed.data4, [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0]);
        }
        assert!(parse_guid("not-a-guid").is_none());
    }

    #[test]
    fn exclusion_and_kind_classification_cover_all_hardware_classes() {
        assert!(is_excluded_adapter(
            IF_TYPE_SOFTWARE_LOOPBACK,
            "Loopback",
            "Software Loopback",
            Some([127, 0, 0, 1])
        ));
        assert!(is_excluded_adapter(
            53,
            "NetControlCenter",
            "Wintun Userspace Tunnel",
            None
        ));
        assert!(is_excluded_adapter(
            IF_TYPE_ETHERNET_CSMACD,
            "Wi-Fi-QoS Packet Scheduler-0000",
            "Intel Wi-Fi-QoS Packet Scheduler-0000",
            None
        ));
        assert!(is_excluded_adapter(
            IF_TYPE_ETHERNET_CSMACD,
            "Wi-Fi-WFP Native MAC Layer LightWeight Filter-0000",
            "WFP Native MAC Layer LightWeight Filter",
            None
        ));
        assert!(is_excluded_adapter(
            IF_TYPE_ETHERNET_CSMACD,
            "vSwitch (WSL (Hyper-V firewall))",
            "Hyper-V Virtual Switch",
            None
        ));
        assert!(is_excluded_adapter(
            131,
            "Teredo Tunneling Pseudo-Interface",
            "Microsoft Teredo Tunneling Adapter",
            None
        ));
        assert!(is_excluded_adapter(
            IF_TYPE_ETHERNET_CSMACD,
            "Local Area Connection* 6",
            "Microsoft Wi-Fi Direct Virtual Adapter",
            None
        ));
        assert!(!is_excluded_adapter(
            IF_TYPE_ETHERNET_CSMACD,
            "Ethernet",
            "Realtek PCIe 2.5GbE",
            Some([192, 168, 1, 10])
        ));

        assert!(is_virtual_adapter("Ethernet 2", "VirtualBox Host-Only Ethernet Adapter"));
        assert!(is_virtual_adapter("vEthernet (WSL (Hyper-V firewall))", "Hyper-V Virtual Ethernet Adapter"));
        assert!(is_virtual_adapter("Tailscale", "Tailscale Tunnel"));
        assert!(!is_virtual_adapter("Wi-Fi", "Intel(R) Wi-Fi 6E AX211"));

        assert_eq!(
            classify_adapter_kind(IF_TYPE_IEEE80211, "Wi-Fi", "Intel Wi-Fi 6E", Some("Studio5G")),
            "Wi-Fi · Studio5G"
        );
        assert_eq!(
            classify_adapter_kind(IF_TYPE_ETHERNET_CSMACD, "Ethernet 2", "Remote NDIS based Internet Sharing Device", None),
            "USB Tethering"
        );
        assert_eq!(
            classify_adapter_kind(IF_TYPE_ETHERNET_CSMACD, "Bluetooth Network Connection", "Bluetooth Device (Personal Area Network)", None),
            "Bluetooth PAN"
        );
        assert_eq!(
            classify_adapter_kind(IF_TYPE_ETHERNET_CSMACD, "Ethernet", "Intel(R) I225-V", None),
            "Ethernet"
        );
    }

    #[test]
    #[ignore = "queries live Windows host adapters via IpHelper/WLAN"]
    fn live_host_adapter_enumeration_smoke() {
        let res = discover_host_adapters();
        assert!(res.is_ok());
    }
}
