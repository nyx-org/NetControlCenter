//! RAII Zero-Blackhole Route Guard.
//!
//! Injects volatile Active-Store split-default IPv4 routes (`0.0.0.0/1`, `128.0.0.0/1`)
//! bound to the Wintun `NET_LUID` plus `/32` bypass host routes for physical gateways and
//! upstream endpoints. Never alters persistent registry default gateways or NIC DNS servers.

use std::net::Ipv4Addr;

use thiserror::Error;
use windows::core::{GUID, PCSTR, PCWSTR, PWSTR};
use windows::Win32::Foundation::{FreeLibrary, BOOLEAN, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToGuid, CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
    DeleteIpForwardEntry2, GetIpInterfaceEntry, InitializeIpForwardEntry,
    InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry, SetInterfaceDnsSettings,
    SetIpInterfaceEntry, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1,
    DNS_SETTING_NAMESERVER, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{
    AF_INET, IN_ADDR, IN_ADDR_0, IN_ADDR_0_0, MIB_IPPROTO_NETMGMT, NlroManual, SOCKADDR_IN,
};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};

/// Static CGNAT IPv4 assigned to the Wintun L3 tunnel adapter (`100.64.250.2/30`)
/// so outbound packets use a deterministic tunnel source IP instead of APIPA `169.254.x.x`.
pub const WINTUN_STATIC_IPV4: Ipv4Addr = Ipv4Addr::new(100, 64, 250, 2);
pub const WINTUN_PREFIX_LEN: u8 = 30;
pub const WINTUN_INTERFACE_METRIC: u32 = 5;
pub const WINTUN_MTU: u32 = 1500;
pub const WINTUN_DNS_SERVERS: &str = "1.1.1.1,8.8.8.8";

#[derive(Debug, Error)]
pub enum RouteGuardError {
    #[error("{op} failed with Win32 error {code}")]
    Win32 { op: &'static str, code: u32 },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TeardownReport {
    pub attempted: usize,
    pub deleted: usize,
    pub failed: usize,
}

/// Constructs an Active-Store `MIB_IPFORWARD_ROW2` entry for an IPv4 route.
pub fn build_ipv4_route_row(
    interface_luid: u64,
    dest_prefix: Ipv4Addr,
    prefix_len: u8,
    next_hop: Ipv4Addr,
    metric: u32,
) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: `InitializeIpForwardEntry` fills Win32 sentinel defaults for an uninitialized row.
    unsafe {
        InitializeIpForwardEntry(&mut row);
    }

    let d = dest_prefix.octets();
    let nh = next_hop.octets();

    row.InterfaceLuid = NET_LUID_LH {
        Value: interface_luid,
    };
    row.DestinationPrefix.Prefix.si_family = AF_INET;
    row.DestinationPrefix.Prefix.Ipv4 = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_addr: IN_ADDR {
            S_un: IN_ADDR_0 {
                S_un_b: IN_ADDR_0_0 {
                    s_b1: d[0],
                    s_b2: d[1],
                    s_b3: d[2],
                    s_b4: d[3],
                },
            },
        },
        ..Default::default()
    };
    row.DestinationPrefix.PrefixLength = prefix_len;

    row.NextHop.si_family = AF_INET;
    row.NextHop.Ipv4 = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_addr: IN_ADDR {
            S_un: IN_ADDR_0 {
                S_un_b: IN_ADDR_0_0 {
                    s_b1: nh[0],
                    s_b2: nh[1],
                    s_b3: nh[2],
                    s_b4: nh[3],
                },
            },
        },
        ..Default::default()
    };

    row.Metric = metric;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row.Origin = NlroManual;
    row.ValidLifetime = u32::MAX;
    row.PreferredLifetime = u32::MAX;
    row
}

/// Builds a `MIB_UNICASTIPADDRESS_ROW` entry for assigning a static IPv4/prefix to Wintun.
pub fn build_unicast_ipv4_row(
    interface_luid: u64,
    ip: Ipv4Addr,
    prefix_len: u8,
) -> MIB_UNICASTIPADDRESS_ROW {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: `InitializeUnicastIpAddressEntry` populates Win32 defaults.
    unsafe {
        InitializeUnicastIpAddressEntry(&mut row);
    }
    let b = ip.octets();
    row.InterfaceLuid = NET_LUID_LH {
        Value: interface_luid,
    };
    row.Address.si_family = AF_INET;
    row.Address.Ipv4 = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_addr: IN_ADDR {
            S_un: IN_ADDR_0 {
                S_un_b: IN_ADDR_0_0 {
                    s_b1: b[0],
                    s_b2: b[1],
                    s_b3: b[2],
                    s_b4: b[3],
                },
            },
        },
        ..Default::default()
    };
    row.OnLinkPrefixLength = prefix_len;
    row.ValidLifetime = u32::MAX;
    row.PreferredLifetime = u32::MAX;
    row
}

/// Disables Duplicate Address Detection (`DadTransmits = 0`) and assigns `100.64.250.2/30`
/// to the Wintun `InterfaceLuid` so flows source immediately from CGNAT instead of APIPA.
pub fn configure_wintun_static_ipv4(wintun_luid: u64) -> Result<(), RouteGuardError> {
    let mut if_row = MIB_IPINTERFACE_ROW::default();
    // SAFETY: `InitializeIpInterfaceEntry` fills defaults before `GetIpInterfaceEntry`.
    unsafe {
        InitializeIpInterfaceEntry(&mut if_row);
    }
    if_row.Family = AF_INET;
    if_row.InterfaceLuid = NET_LUID_LH { Value: wintun_luid };

    // SAFETY: `if_row` has valid `Family` and `InterfaceLuid`.
    let get_err = unsafe { GetIpInterfaceEntry(&mut if_row) };
    if get_err != NO_ERROR {
        return Err(RouteGuardError::Win32 {
            op: "GetIpInterfaceEntry",
            code: get_err.0,
        });
    }
    if_row.SitePrefixLength = 0;
    if_row.DadTransmits = 0;
    if_row.UseAutomaticMetric = BOOLEAN(0);
    if_row.Metric = WINTUN_INTERFACE_METRIC;
    if_row.NlMtu = WINTUN_MTU;
    // SAFETY: `if_row` was fetched via `GetIpInterfaceEntry` and cleared for IPv4 `SitePrefixLength`.
    let set_err = unsafe { SetIpInterfaceEntry(&mut if_row) };
    if set_err != NO_ERROR {
        return Err(RouteGuardError::Win32 {
            op: "SetIpInterfaceEntry",
            code: set_err.0,
        });
    }

    let addr_row = build_unicast_ipv4_row(wintun_luid, WINTUN_STATIC_IPV4, WINTUN_PREFIX_LEN);
    // SAFETY: `addr_row` is initialized for `wintun_luid` with `100.64.250.2/30`.
    let add_err = unsafe { CreateUnicastIpAddressEntry(&addr_row) };
    if add_err != NO_ERROR && add_err != ERROR_OBJECT_ALREADY_EXISTS {
        return Err(RouteGuardError::Win32 {
            op: "CreateUnicastIpAddressEntry",
            code: add_err.0,
        });
    }
    Ok(())
}

/// Assigns volatile IPv4 DNS servers (comma-separated, e.g. `"1.1.1.1,8.8.8.8"`) on the Wintun
/// interface via `SetInterfaceDnsSettings` so Windows `Dnscache` routes DNS over Wintun without
/// altering any physical NIC's persistent DNS settings.
pub fn configure_wintun_dns_servers(
    wintun_luid: u64,
    servers_csv: &str,
) -> Result<(), RouteGuardError> {
    let luid = NET_LUID_LH { Value: wintun_luid };
    let mut guid = GUID::zeroed();
    // SAFETY: `luid` and `guid` point to valid storage for `ConvertInterfaceLuidToGuid`.
    let conv_err = unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) };
    if conv_err != NO_ERROR {
        return Err(RouteGuardError::Win32 {
            op: "ConvertInterfaceLuidToGuid",
            code: conv_err.0,
        });
    }

    let mut wide_servers: Vec<u16> = servers_csv.encode_utf16().chain(std::iter::once(0)).collect();
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(DNS_SETTING_NAMESERVER),
        NameServer: PWSTR(wide_servers.as_mut_ptr()),
        ..Default::default()
    };
    // SAFETY: `guid` identifies the Wintun adapter and `wide_servers` lives across the call.
    let dns_err = unsafe { SetInterfaceDnsSettings(guid, &settings) };
    if dns_err != NO_ERROR {
        return Err(RouteGuardError::Win32 {
            op: "SetInterfaceDnsSettings",
            code: dns_err.0,
        });
    }
    Ok(())
}

/// Flushes the Windows `Dnscache` resolver cache via `dnsapi.dll!DnsFlushResolverCache`.
pub fn flush_dns_resolver_cache() -> bool {
    type FnDnsFlushResolverCache = unsafe extern "system" fn() -> i32;
    let dll_name: Vec<u16> = "dnsapi.dll\0".encode_utf16().collect();
    // SAFETY: loads `dnsapi.dll` strictly from System32 (`LOAD_LIBRARY_SEARCH_SYSTEM32`).
    let Ok(module) = (unsafe {
        LoadLibraryExW(
            PCWSTR(dll_name.as_ptr()),
            None,
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    }) else {
        return false;
    };
    // SAFETY: `DnsFlushResolverCache` takes no parameters and returns `BOOL` (`i32`).
    let ok = unsafe {
        if let Some(proc) = GetProcAddress(module, PCSTR(c"DnsFlushResolverCache".as_ptr().cast()))
        {
            let func: FnDnsFlushResolverCache = std::mem::transmute_copy(&proc);
            func() != 0
        } else {
            false
        }
    };
    // SAFETY: `module` was loaded above via `LoadLibraryExW` and is freed once here.
    unsafe {
        let _ = FreeLibrary(module);
    }
    ok
}

/// Deterministic RAII guard tracking every volatile route injected by the daemon.
#[derive(Default)]
pub struct RouteGuard {
    tracked_routes: Vec<MIB_IPFORWARD_ROW2>,
}

impl RouteGuard {
    pub fn new() -> Self {
        Self {
            tracked_routes: Vec::new(),
        }
    }

    pub fn tracked_count(&self) -> usize {
        self.tracked_routes.len()
    }

    /// Injects volatile split-default IPv4 routes (`0.0.0.0/1` and `128.0.0.0/1`) bound to `wintun_luid`.
    /// Rolls back `0.0.0.0/1` immediately if inserting `128.0.0.0/1` fails.
    pub fn install_split_default_routes(
        &mut self,
        wintun_luid: u64,
        metric: u32,
    ) -> Result<(), RouteGuardError> {
        let lower = build_ipv4_route_row(
            wintun_luid,
            Ipv4Addr::new(0, 0, 0, 0),
            1,
            Ipv4Addr::UNSPECIFIED,
            metric,
        );
        let upper = build_ipv4_route_row(
            wintun_luid,
            Ipv4Addr::new(128, 0, 0, 0),
            1,
            Ipv4Addr::UNSPECIFIED,
            metric,
        );

        self.create_and_track(lower)?;
        if let Err(err) = self.create_and_track(upper) {
            if let Some(inserted_lower) = self.tracked_routes.pop() {
                // SAFETY: `inserted_lower` was just added via `CreateIpForwardEntry2`.
                unsafe {
                    let _ = DeleteIpForwardEntry2(&inserted_lower);
                }
            }
            return Err(err);
        }
        Ok(())
    }

    /// Injects a `/32` bypass host route so physical gateway / upstream control traffic never loops into Wintun.
    pub fn install_bypass_host_route(
        &mut self,
        dst_ip: Ipv4Addr,
        next_hop: Ipv4Addr,
        nic_luid: u64,
        metric: u32,
    ) -> Result<(), RouteGuardError> {
        let row = build_ipv4_route_row(nic_luid, dst_ip, 32, next_hop, metric);
        self.create_and_track(row)
    }

    fn create_and_track(&mut self, row: MIB_IPFORWARD_ROW2) -> Result<(), RouteGuardError> {
        // SAFETY: `row` was properly initialized via `InitializeIpForwardEntry`.
        let status = unsafe { CreateIpForwardEntry2(&row) };
        if status != NO_ERROR {
            return Err(RouteGuardError::Win32 {
                op: "CreateIpForwardEntry2",
                code: status.0,
            });
        }
        self.tracked_routes.push(row);
        Ok(())
    }

    /// Deterministically deletes all tracked volatile routes in reverse insertion order.
    pub fn emergency_teardown(&mut self) -> TeardownReport {
        let mut report = TeardownReport {
            attempted: self.tracked_routes.len(),
            ..TeardownReport::default()
        };

        while let Some(row) = self.tracked_routes.pop() {
            // SAFETY: `row` was registered via `CreateIpForwardEntry2` and tracked by this guard.
            let err = unsafe { DeleteIpForwardEntry2(&row) };
            if err == NO_ERROR {
                report.deleted += 1;
            } else {
                report.failed += 1;
                tracing::warn!(error = err.0, "DeleteIpForwardEntry2 failed during route teardown");
            }
        }
        report
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        if !self.tracked_routes.is_empty() {
            let _ = self.emergency_teardown();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_rows_encode_split_default_and_host_bypass_correctly() {
        let split_hi = build_ipv4_route_row(
            0x0035_0000_0001,
            Ipv4Addr::new(128, 0, 0, 0),
            1,
            Ipv4Addr::UNSPECIFIED,
            5,
        );
        // SAFETY: reading union fields initialized by `build_ipv4_route_row`.
        unsafe {
            assert_eq!(split_hi.InterfaceLuid.Value, 0x0035_0000_0001);
            assert_eq!(split_hi.DestinationPrefix.PrefixLength, 1);
            assert_eq!(split_hi.DestinationPrefix.Prefix.si_family, AF_INET);
            let b = split_hi.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_un_b;
            assert_eq!([b.s_b1, b.s_b2, b.s_b3, b.s_b4], [128, 0, 0, 0]);
        }
        assert_eq!(split_hi.Metric, 5);
        assert_eq!(split_hi.ValidLifetime, u32::MAX);

        let host = build_ipv4_route_row(
            0x0006_0000_0002,
            Ipv4Addr::new(1, 1, 1, 1),
            32,
            Ipv4Addr::new(192, 168, 1, 1),
            10,
        );
        // SAFETY: reading union fields initialized by `build_ipv4_route_row`.
        unsafe {
            assert_eq!(host.DestinationPrefix.PrefixLength, 32);
            let dst = host.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_un_b;
            let nh = host.NextHop.Ipv4.sin_addr.S_un.S_un_b;
            assert_eq!([dst.s_b1, dst.s_b2, dst.s_b3, dst.s_b4], [1, 1, 1, 1]);
            assert_eq!([nh.s_b1, nh.s_b2, nh.s_b3, nh.s_b4], [192, 168, 1, 1]);
        }
    }

    #[test]
    fn unicast_row_assigns_static_cgnat_ipv4() {
        let row = build_unicast_ipv4_row(0x0035_0000_0001, WINTUN_STATIC_IPV4, WINTUN_PREFIX_LEN);
        // SAFETY: reading union fields initialized by `build_unicast_ipv4_row`.
        unsafe {
            assert_eq!(row.InterfaceLuid.Value, 0x0035_0000_0001);
            assert_eq!(row.Address.si_family, AF_INET);
            let b = row.Address.Ipv4.sin_addr.S_un.S_un_b;
            assert_eq!([b.s_b1, b.s_b2, b.s_b3, b.s_b4], [100, 64, 250, 2]);
        }
        assert_eq!(row.OnLinkPrefixLength, 30);
        assert_eq!(WINTUN_MTU, 1500);
    }

    #[test]
    #[ignore = "mutates live Windows routing table; run manually with elevated privileges"]
    fn live_route_guard_roundtrip_smoke() {
        let mut guard = RouteGuard::new();
        assert_eq!(guard.tracked_count(), 0);
        let report = guard.emergency_teardown();
        assert_eq!(report.attempted, 0);
    }
}
