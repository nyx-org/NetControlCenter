//! Windows Filtering Platform (WFP) dynamic DNS leak guard and bypass redirect filter.
//!
//! Opens the BFE engine with `FWPM_SESSION_FLAG_DYNAMIC` so Windows automatically purges
//! all registered sublayers and filters if `net-daemon.exe` terminates unexpectedly.

use std::ffi::c_void;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::ptr;

use shared_proto::policy::Steer as RoutePolicy;
use thiserror::Error;
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
    FwpmSubLayerAdd0, FWPM_ACTION0, FWPM_ACTION0_0, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_REMOTE_ADDRESS,
    FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_CONNECT_REDIRECT_V4, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0,
    FWP_ACTION_BLOCK, FWP_ACTION_CALLOUT_TERMINATING, FWP_ACTION_PERMIT, FWP_BYTE_BLOB,
    FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_UINT16,
    FWP_UINT64, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK,
    FWP_V6_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0,
};
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

/// Dedicated NetControlCenter WFP sublayer GUID.
pub const NCC_SUBLAYER_GUID: GUID =
    GUID::from_u128(0x9c4e_17a2_4d8b_4103_9f2a_7b6e_0011_2233);

/// Filter weight ordering within `NCC_SUBLAYER_GUID` (higher wins).
pub const WEIGHT_PERMIT_DAEMON: u8 = 15;
pub const WEIGHT_PERMIT_LOOPBACK: u8 = 14;
pub const WEIGHT_PERMIT_LINK_LOCAL: u8 = 13;
pub const WEIGHT_REDIRECT_BYPASS: u8 = 12;
pub const WEIGHT_BLOCK_IPV6_GLOBAL: u8 = 11;
pub const WEIGHT_BLOCK_DNS_LEAK: u8 = 10;

#[derive(Debug, Error)]
pub enum WfpError {
    #[error("{op} failed with WFP/Win32 status {code:#x}")]
    Win32 { op: &'static str, code: u32 },
    #[error("route policy {0:?} is not eligible for ALE_CONNECT_REDIRECT bypass rule")]
    InvalidBypassPolicy(RoutePolicy),
}

struct FwpMemGuard(*mut FWP_BYTE_BLOB);

impl Drop for FwpMemGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `FwpmGetAppIdFromFileName0` and freed by `FwpmFreeMemory0`.
            unsafe {
                let mut raw: *mut c_void = self.0.cast();
                FwpmFreeMemory0(&mut raw);
            }
            self.0 = ptr::null_mut();
        }
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Validates that only `RoutePolicy::Bypass` installs an `ALE_CONNECT_REDIRECT_V4` bypass rule.
pub fn validate_bypass_policy(policy: RoutePolicy) -> Result<(), WfpError> {
    if policy == RoutePolicy::Bypass {
        Ok(())
    } else {
        Err(WfpError::InvalidBypassPolicy(policy))
    }
}

/// Converts an IPv4 CIDR `(addr, mask)` into a host-order `FWP_V4_ADDR_AND_MASK`.
pub const fn v4_addr_mask(addr: Ipv4Addr, mask: Ipv4Addr) -> FWP_V4_ADDR_AND_MASK {
    FWP_V4_ADDR_AND_MASK {
        addr: u32::from_be_bytes(addr.octets()),
        mask: u32::from_be_bytes(mask.octets()),
    }
}

/// Converts an IPv6 CIDR `(addr, prefix_len)` into `FWP_V6_ADDR_AND_MASK`.
pub const fn v6_addr_mask(addr: Ipv6Addr, prefix_len: u8) -> FWP_V6_ADDR_AND_MASK {
    FWP_V6_ADDR_AND_MASK {
        addr: addr.octets(),
        prefixLength: prefix_len,
    }
}

/// Dynamic WFP session guard. Automatically releases all BFE filters on `Drop` or crash.
pub struct WfpGuard {
    engine: HANDLE,
    sublayer_key: GUID,
    installed_filter_ids: Vec<u64>,
}

// SAFETY: WFP engine `HANDLE` returned by `FwpmEngineOpen0` is RPC-backed and thread-safe.
unsafe impl Send for WfpGuard {}
// SAFETY: methods take `&mut self` when mutating filters; handle close is synchronized on drop.
unsafe impl Sync for WfpGuard {}

impl WfpGuard {
    /// Opens a dynamic WFP engine session (`FWPM_SESSION_FLAG_DYNAMIC`) and creates the NCC sublayer.
    pub fn open_dynamic(session_name: &str) -> Result<Self, WfpError> {
        let mut wide_name = to_wide_nul(session_name);
        let session = FWPM_SESSION0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(wide_name.as_mut_ptr()),
                description: PWSTR(wide_name.as_mut_ptr()),
            },
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };

        let mut engine = HANDLE::default();
        // SAFETY: `session` and `wide_name` live across the synchronous `FwpmEngineOpen0` call.
        let status = unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                None,
                Some(&session),
                &mut engine,
            )
        };
        if status != ERROR_SUCCESS.0 || engine.is_invalid() {
            return Err(WfpError::Win32 {
                op: "FwpmEngineOpen0",
                code: status,
            });
        }

        let mut sub_name = to_wide_nul("NetControlCenter Dynamic Sublayer");
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: NCC_SUBLAYER_GUID,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(sub_name.as_mut_ptr()),
                description: PWSTR(sub_name.as_mut_ptr()),
            },
            weight: 0xFFFE,
            ..Default::default()
        };

        // SAFETY: `engine` is open and `sublayer` references valid UTF-16 `sub_name`.
        let sub_status = unsafe { FwpmSubLayerAdd0(engine, &sublayer, None) };
        if sub_status != ERROR_SUCCESS.0 {
            // SAFETY: close engine handle before returning error.
            unsafe {
                let _ = FwpmEngineClose0(engine);
            }
            return Err(WfpError::Win32 {
                op: "FwpmSubLayerAdd0",
                code: sub_status,
            });
        }

        Ok(Self {
            engine,
            sublayer_key: NCC_SUBLAYER_GUID,
            installed_filter_ids: Vec::new(),
        })
    }

    pub fn installed_filter_count(&self) -> usize {
        self.installed_filter_ids.len()
    }

    /// Blocks direct external UDP/TCP port 53 DNS leaks strictly on physical NIC LUIDs while
    /// permitting `daemon_exe_path`, loopback (`127.0.0.0/8`), and Wintun-routed DNS resolvers
    /// (`wintun_luid`) so Windows `Dnscache` / `Resolve-DnsName` queries traverse Wintun cleanly.
    pub fn install_dns_leak_guard(
        &mut self,
        daemon_exe_path: &Path,
        wintun_luid: u64,
        physical_nic_luids: &[u64],
    ) -> Result<(), WfpError> {
        let wide_exe = to_wide_nul(&daemon_exe_path.to_string_lossy());
        let mut app_id_blob: *mut FWP_BYTE_BLOB = ptr::null_mut();

        // SAFETY: `wide_exe` is NUL-terminated UTF-16; `app_id_blob` is freed by `FwpMemGuard`.
        let app_err =
            unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wide_exe.as_ptr()), &mut app_id_blob) };
        if app_err != ERROR_SUCCESS.0 || app_id_blob.is_null() {
            return Err(WfpError::Win32 {
                op: "FwpmGetAppIdFromFileName0",
                code: app_err,
            });
        }
        let _app_guard = FwpMemGuard(app_id_blob);

        // 1. Permit daemon's own outbound port 53 traffic.
        let cond_daemon_port = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 53 },
            },
        };
        let cond_daemon_app = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    byteBlob: app_id_blob,
                },
            },
        };
        self.add_filter(
            "NCC Permit Daemon DNS",
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            WEIGHT_PERMIT_DAEMON,
            FWPM_ACTION0 {
                r#type: FWP_ACTION_PERMIT,
                Anonymous: FWPM_ACTION0_0::default(),
            },
            &mut [cond_daemon_port, cond_daemon_app],
        )?;

        // 2. Permit loopback (127.0.0.0/8) port 53 so local DNS proxies remain reachable.
        let mut loopback_mask = v4_addr_mask(Ipv4Addr::new(127, 0, 0, 0), Ipv4Addr::new(255, 0, 0, 0));
        let cond_loop_port = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 53 },
            },
        };
        let cond_loop_addr = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V4_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v4AddrMask: &mut loopback_mask,
                },
            },
        };
        self.add_filter(
            "NCC Permit Loopback DNS",
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            WEIGHT_PERMIT_LOOPBACK,
            FWPM_ACTION0 {
                r#type: FWP_ACTION_PERMIT,
                Anonymous: FWPM_ACTION0_0::default(),
            },
            &mut [cond_loop_port, cond_loop_addr],
        )?;

        // 3. Explicitly permit port 53 routed out through the Wintun tunnel LUID.
        if wintun_luid != 0 {
            let mut tun_luid_val = wintun_luid;
            let cond_tun_port = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 53 },
                },
            };
            let cond_tun_iface = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT64,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint64: &mut tun_luid_val,
                    },
                },
            };
            self.add_filter(
                "NCC Permit Wintun DNS",
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                WEIGHT_PERMIT_LOOPBACK,
                FWPM_ACTION0 {
                    r#type: FWP_ACTION_PERMIT,
                    Anonymous: FWPM_ACTION0_0::default(),
                },
                &mut [cond_tun_port, cond_tun_iface],
            )?;
        }

        // 4. Bind outbound port-53 DNS leak blocks strictly to physical NIC LUIDs (never globally),
        //    so unconnected UDP sockets routed via Wintun are never blocked before entering Wintun.
        let mut seen = Vec::with_capacity(physical_nic_luids.len());
        for &nic_luid in physical_nic_luids {
            if nic_luid == 0 || nic_luid == wintun_luid || seen.contains(&nic_luid) {
                continue;
            }
            seen.push(nic_luid);

            let mut nic_luid_val = nic_luid;
            let cond_block_port = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 53 },
                },
            };
            let cond_block_iface = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT64,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint64: &mut nic_luid_val,
                    },
                },
            };
            self.add_filter(
                "NCC Block Physical NIC DNS Leak",
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                WEIGHT_BLOCK_DNS_LEAK,
                FWPM_ACTION0 {
                    r#type: FWP_ACTION_BLOCK,
                    Anonymous: FWPM_ACTION0_0::default(),
                },
                &mut [cond_block_port, cond_block_iface],
            )?;
        }

        Ok(())
    }

    /// Blocks outbound global IPv6 (`2000::/3`) and external IPv6 port-53 DNS traffic from non-daemon
    /// processes on `FWPM_LAYER_ALE_AUTH_CONNECT_V6` (while keeping `::1/128` loopback and `fe80::/10`
    /// link-local intact) so Windows Happy Eyeballs falls back cleanly to the steered IPv4 Wintun path.
    pub fn install_ipv6_bypass_and_dns_guard(
        &mut self,
        daemon_exe_path: &Path,
    ) -> Result<(), WfpError> {
        let wide_exe = to_wide_nul(&daemon_exe_path.to_string_lossy());
        let mut app_id_blob: *mut FWP_BYTE_BLOB = ptr::null_mut();

        // SAFETY: `wide_exe` is NUL-terminated UTF-16; `app_id_blob` is freed by `FwpMemGuard`.
        let app_err =
            unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wide_exe.as_ptr()), &mut app_id_blob) };
        if app_err != ERROR_SUCCESS.0 || app_id_blob.is_null() {
            return Err(WfpError::Win32 {
                op: "FwpmGetAppIdFromFileName0",
                code: app_err,
            });
        }
        let _app_guard = FwpMemGuard(app_id_blob);

        // 1. Permit daemon's own IPv6 outbound traffic.
        let cond_daemon_app = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    byteBlob: app_id_blob,
                },
            },
        };
        self.add_filter(
            "NCC Permit Daemon IPv6",
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            WEIGHT_PERMIT_DAEMON,
            FWPM_ACTION0 {
                r#type: FWP_ACTION_PERMIT,
                Anonymous: FWPM_ACTION0_0::default(),
            },
            &mut [cond_daemon_app],
        )?;

        // 2. Permit IPv6 loopback (`::1/128`).
        let mut v6_loopback = v6_addr_mask(Ipv6Addr::LOCALHOST, 128);
        let cond_loop = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V6_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v6AddrMask: &mut v6_loopback,
                },
            },
        };
        self.add_filter(
            "NCC Permit IPv6 Loopback",
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            WEIGHT_PERMIT_LOOPBACK,
            FWPM_ACTION0 {
                r#type: FWP_ACTION_PERMIT,
                Anonymous: FWPM_ACTION0_0::default(),
            },
            &mut [cond_loop],
        )?;

        // 3. Permit IPv6 link-local (`fe80::/10`).
        let mut v6_link_local = v6_addr_mask(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10);
        let cond_ll = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V6_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v6AddrMask: &mut v6_link_local,
                },
            },
        };
        self.add_filter(
            "NCC Permit IPv6 Link-Local",
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            WEIGHT_PERMIT_LINK_LOCAL,
            FWPM_ACTION0 {
                r#type: FWP_ACTION_PERMIT,
                Anonymous: FWPM_ACTION0_0::default(),
            },
            &mut [cond_ll],
        )?;

        // 4. Block global unicast IPv6 (`2000::/3`) so apps fall back cleanly to IPv4 Wintun.
        let mut v6_global = v6_addr_mask(Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);
        let cond_global = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V6_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v6AddrMask: &mut v6_global,
                },
            },
        };
        self.add_filter(
            "NCC Block Global IPv6 Bypass",
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            WEIGHT_BLOCK_IPV6_GLOBAL,
            FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                Anonymous: FWPM_ACTION0_0::default(),
            },
            &mut [cond_global],
        )?;

        // 5. Block external IPv6 port 53 DNS leaks.
        let cond_v6_dns_port = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 53 },
            },
        };
        self.add_filter(
            "NCC Block IPv6 External DNS Leak",
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            WEIGHT_BLOCK_DNS_LEAK,
            FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                Anonymous: FWPM_ACTION0_0::default(),
            },
            &mut [cond_v6_dns_port],
        )?;

        Ok(())
    }

    /// Registers a `FWPM_LAYER_ALE_CONNECT_REDIRECT_V4` filter for `RoutePolicy::Bypass` executables.
    /// When `callout_key` is `Some(guid)`, binds `FWP_ACTION_CALLOUT_TERMINATING`; otherwise permits
    /// direct ALE connect classification within our sublayer.
    pub fn install_bypass_redirect_v4(
        &mut self,
        policy: RoutePolicy,
        exe_path: &Path,
        callout_key: Option<GUID>,
    ) -> Result<u64, WfpError> {
        validate_bypass_policy(policy)?;

        let wide_exe = to_wide_nul(&exe_path.to_string_lossy());
        let mut app_id_blob: *mut FWP_BYTE_BLOB = ptr::null_mut();
        // SAFETY: `wide_exe` is NUL-terminated UTF-16; `app_id_blob` is freed by `FwpMemGuard`.
        let err = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wide_exe.as_ptr()), &mut app_id_blob) };
        if err != ERROR_SUCCESS.0 || app_id_blob.is_null() {
            return Err(WfpError::Win32 {
                op: "FwpmGetAppIdFromFileName0",
                code: err,
            });
        }
        let _app_guard = FwpMemGuard(app_id_blob);

        let action = match callout_key {
            Some(key) => FWPM_ACTION0 {
                r#type: FWP_ACTION_CALLOUT_TERMINATING,
                Anonymous: FWPM_ACTION0_0 { calloutKey: key },
            },
            None => FWPM_ACTION0 {
                r#type: FWP_ACTION_PERMIT,
                Anonymous: FWPM_ACTION0_0::default(),
            },
        };

        let mut cond = [FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    byteBlob: app_id_blob,
                },
            },
        }];

        self.add_filter(
            "NCC ALE Connect Redirect Bypass",
            FWPM_LAYER_ALE_CONNECT_REDIRECT_V4,
            WEIGHT_REDIRECT_BYPASS,
            action,
            &mut cond,
        )
    }

    fn add_filter(
        &mut self,
        name: &str,
        layer_key: GUID,
        weight: u8,
        action: FWPM_ACTION0,
        conditions: &mut [FWPM_FILTER_CONDITION0],
    ) -> Result<u64, WfpError> {
        let mut wide_name = to_wide_nul(name);
        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(wide_name.as_mut_ptr()),
                description: PWSTR(wide_name.as_mut_ptr()),
            },
            layerKey: layer_key,
            subLayerKey: self.sublayer_key,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: weight },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action,
            ..Default::default()
        };

        let mut filter_id: u64 = 0;
        // SAFETY: `self.engine` is an active dynamic session handle; `filter` and `conditions` live for the call.
        let status = unsafe { FwpmFilterAdd0(self.engine, &filter, None, Some(&mut filter_id)) };
        if status != ERROR_SUCCESS.0 {
            return Err(WfpError::Win32 {
                op: "FwpmFilterAdd0",
                code: status,
            });
        }
        self.installed_filter_ids.push(filter_id);
        Ok(filter_id)
    }
}

impl Drop for WfpGuard {
    fn drop(&mut self) {
        if !self.engine.is_invalid() {
            // SAFETY: closing dynamic session triggers BFE to purge all sublayers & filters automatically.
            unsafe {
                let _ = FwpmEngineClose0(self.engine);
            }
            self.engine = HANDLE::default();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weights_and_policy_validation_are_ordered() {
        const {
            assert!(WEIGHT_PERMIT_DAEMON > WEIGHT_PERMIT_LOOPBACK);
            assert!(WEIGHT_PERMIT_LOOPBACK > WEIGHT_PERMIT_LINK_LOCAL);
            assert!(WEIGHT_PERMIT_LINK_LOCAL > WEIGHT_REDIRECT_BYPASS);
            assert!(WEIGHT_REDIRECT_BYPASS > WEIGHT_BLOCK_IPV6_GLOBAL);
            assert!(WEIGHT_BLOCK_IPV6_GLOBAL > WEIGHT_BLOCK_DNS_LEAK);
        }

        assert!(validate_bypass_policy(RoutePolicy::Bypass).is_ok());
        assert!(matches!(
            validate_bypass_policy(RoutePolicy::Auto),
            Err(WfpError::InvalidBypassPolicy(RoutePolicy::Auto))
        ));
        assert!(matches!(
            validate_bypass_policy(RoutePolicy::Block),
            Err(WfpError::InvalidBypassPolicy(RoutePolicy::Block))
        ));
    }

    #[test]
    fn ipv6_addr_masks_encode_cidr_prefixes() {
        let global = v6_addr_mask(Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);
        assert_eq!(global.prefixLength, 3);
        assert_eq!(global.addr[0..2], [0x20, 0x00]);

        let ll = v6_addr_mask(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10);
        assert_eq!(ll.prefixLength, 10);
        assert_eq!(ll.addr[0..2], [0xfe, 0x80]);

        let loop6 = v6_addr_mask(Ipv6Addr::LOCALHOST, 128);
        assert_eq!(loop6.prefixLength, 128);
        assert_eq!(loop6.addr[15], 1);
    }

    #[test]
    fn loopback_addr_mask_encodes_host_order() {
        let m = v4_addr_mask(Ipv4Addr::new(127, 0, 0, 0), Ipv4Addr::new(255, 0, 0, 0));
        assert_eq!(m.addr, 0x7F00_0000);
        assert_eq!(m.mask, 0xFF00_0000);
    }

    #[test]
    #[ignore = "opens live BFE WFP dynamic session; requires elevated privileges"]
    fn live_wfp_dynamic_session_smoke() {
        let guard = WfpGuard::open_dynamic("NetControlCenter Test Session");
        assert!(guard.is_ok());
    }
}
