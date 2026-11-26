//! Minimalist LocalSystem supervisor and emergency route cleaner for NetControlCenter.
//!
//! Intentionally avoids async runtimes and heavy dependencies so its working set
//! stays strictly under 3 MB while monitoring `net-daemon.exe` and purging volatile
//! Wintun split-default routes (`0.0.0.0/1`, `128.0.0.0/1`) within < 50 ms on crash.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::todo,
    clippy::unimplemented
)]

use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use std::time::Instant;

use windows::Win32::Foundation::{CloseHandle, HANDLE, NO_ERROR, WAIT_OBJECT_0};
use windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToAlias, DeleteIpForwardEntry2, FreeMibTable, GetIpForwardTable2,
    IF_TYPE_OTHER, IF_TYPE_PROP_VIRTUAL, IF_TYPE_TUNNEL, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::AF_INET;
use windows::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, WaitForSingleObject, INFINITE,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
};

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliMode {
    EmergencyCleanup,
    WatchPid(u32),
    SpawnAndWatch(PathBuf),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CleanupReport {
    pub scanned: usize,
    pub matched: usize,
    pub deleted: usize,
    pub failed: usize,
    pub elapsed_ms: u128,
}

struct MibTableGuard(*mut MIB_IPFORWARD_TABLE2);

impl Drop for MibTableGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `GetIpForwardTable2` and must be freed once with `FreeMibTable`.
            unsafe {
                FreeMibTable(self.0.cast());
            }
            self.0 = ptr::null_mut();
        }
    }
}

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is a valid Win32 handle owned by this guard.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn default_daemon_path() -> PathBuf {
    match std::env::current_exe() {
        Ok(exe) => match exe.parent() {
            Some(dir) => dir.join("net-daemon.exe"),
            None => PathBuf::from("net-daemon.exe"),
        },
        Err(_) => PathBuf::from("net-daemon.exe"),
    }
}

fn parse_cli_args<I>(args: I) -> Result<CliMode, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let _bin = iter.next();

    let Some(first) = iter.next() else {
        return Ok(CliMode::SpawnAndWatch(default_daemon_path()));
    };

    match first.as_str() {
        "--emergency-cleanup" => {
            if let Some(extra) = iter.next() {
                return Err(format!("unexpected argument after --emergency-cleanup: {extra}"));
            }
            Ok(CliMode::EmergencyCleanup)
        }
        "--watch-pid" => {
            let pid_str = iter
                .next()
                .ok_or_else(|| "missing PID after --watch-pid".to_owned())?;
            if let Some(extra) = iter.next() {
                return Err(format!("unexpected argument after --watch-pid <PID>: {extra}"));
            }
            let pid = pid_str
                .parse::<u32>()
                .map_err(|_| format!("invalid PID '{pid_str}'"))?;
            if pid == 0 {
                return Err("PID 0 is not a valid daemon process".to_owned());
            }
            Ok(CliMode::WatchPid(pid))
        }
        "--spawn" => {
            let path = iter
                .next()
                .map(PathBuf::from)
                .unwrap_or_else(default_daemon_path);
            if let Some(extra) = iter.next() {
                return Err(format!("unexpected argument after --spawn [path]: {extra}"));
            }
            Ok(CliMode::SpawnAndWatch(path))
        }
        other => Err(format!(
            "unknown option '{other}'. Usage: net-watchdog [--emergency-cleanup | --watch-pid <PID> | --spawn [path]]"
        )),
    }
}

/// Returns `true` for the two split-default IPv4 prefixes injected by `RouteGuard`:
/// `0.0.0.0/1` and `128.0.0.0/1`.
pub const fn is_split_default_v4(prefix: [u8; 4], prefix_len: u8) -> bool {
    prefix_len == 1 && ((prefix[0] == 0 || prefix[0] == 128) && prefix[1] == 0 && prefix[2] == 0 && prefix[3] == 0)
}

/// Extracts the 16-bit NDIS `IfType` from a raw `NET_LUID` (`bits 48..64` on little-endian Windows).
pub const fn luid_if_type(luid: u64) -> u32 {
    ((luid >> 48) & 0xFFFF) as u32
}

/// Returns `true` for virtual/tunnel/other interface types used by Wintun and non-physical TUN drivers.
pub const fn is_non_physical_if_type(if_type: u32) -> bool {
    matches!(if_type, IF_TYPE_OTHER | IF_TYPE_PROP_VIRTUAL | IF_TYPE_TUNNEL)
}

fn is_wintun_alias(alias: &str) -> bool {
    let lower = alias.to_ascii_lowercase();
    lower.contains("wintun") || lower.contains("netcontrolcenter")
}

fn query_luid_alias(luid: NET_LUID_LH) -> Option<String> {
    let mut buf = [0u16; 260];
    // SAFETY: `luid` is a valid NET_LUID_LH value and `buf` is a mutable UTF-16 buffer of length 260.
    let err = unsafe { ConvertInterfaceLuidToAlias(&luid, &mut buf) };
    if err != NO_ERROR {
        return None;
    }
    let nul_pos = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..nul_pos]))
}

fn is_virtual_or_wintun_interface(luid: NET_LUID_LH) -> bool {
    // SAFETY: `NET_LUID_LH::Value` holds the raw 64-bit LUID bitfield representation.
    let raw_luid = unsafe { luid.Value };
    if is_non_physical_if_type(luid_if_type(raw_luid)) {
        return true;
    }
    query_luid_alias(luid)
        .as_deref()
        .is_some_and(is_wintun_alias)
}

/// Enumerates active IPv4 routes via `GetIpForwardTable2` and deletes lingering
/// volatile split-default routes (`0.0.0.0/1`, `128.0.0.0/1`) bound to non-physical/Wintun interfaces.
pub fn emergency_cleanup_routes() -> Result<CleanupReport, u32> {
    let start = Instant::now();
    let mut raw_table: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();

    // SAFETY: `raw_table` receives a heap-allocated `MIB_IPFORWARD_TABLE2` freed by `MibTableGuard`.
    let status = unsafe { GetIpForwardTable2(AF_INET, &mut raw_table) };
    if status != NO_ERROR {
        return Err(status.0);
    }
    let _table_guard = MibTableGuard(raw_table);

    if raw_table.is_null() {
        return Ok(CleanupReport {
            elapsed_ms: start.elapsed().as_millis(),
            ..CleanupReport::default()
        });
    }

    // SAFETY: `GetIpForwardTable2` succeeded and `raw_table` is non-null with `NumEntries` valid rows.
    let rows: &[MIB_IPFORWARD_ROW2] = unsafe {
        let count = (*raw_table).NumEntries as usize;
        std::slice::from_raw_parts((*raw_table).Table.as_ptr(), count)
    };

    let mut report = CleanupReport {
        scanned: rows.len(),
        ..CleanupReport::default()
    };

    for row in rows {
        // SAFETY: inspecting union tag `si_family`, then `Ipv4` only when `si_family == AF_INET`.
        let v4_prefix = unsafe {
            if row.DestinationPrefix.Prefix.si_family != AF_INET {
                continue;
            }
            let b = row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_un_b;
            [b.s_b1, b.s_b2, b.s_b3, b.s_b4]
        };

        if !is_split_default_v4(v4_prefix, row.DestinationPrefix.PrefixLength) {
            continue;
        }
        if !is_virtual_or_wintun_interface(row.InterfaceLuid) {
            continue;
        }

        report.matched += 1;
        // SAFETY: `row` is a valid `MIB_IPFORWARD_ROW2` entry copied from the live forward table.
        let del_err = unsafe { DeleteIpForwardEntry2(row) };
        if del_err == NO_ERROR {
            report.deleted += 1;
        } else {
            report.failed += 1;
            eprintln!(
                "net-watchdog: DeleteIpForwardEntry2 failed for {}.{}.{}.{}/{}: Win32 error {}",
                v4_prefix[0],
                v4_prefix[1],
                v4_prefix[2],
                v4_prefix[3],
                row.DestinationPrefix.PrefixLength,
                del_err.0
            );
        }
    }

    report.elapsed_ms = start.elapsed().as_millis();
    Ok(report)
}

fn run_cleanup_and_report(reason: &str) -> i32 {
    match emergency_cleanup_routes() {
        Ok(report) => {
            eprintln!(
                "net-watchdog: {reason}: scanned={} matched={} deleted={} failed={} elapsed={}ms",
                report.scanned, report.matched, report.deleted, report.failed, report.elapsed_ms
            );
            if report.failed == 0 { 0 } else { 2 }
        }
        Err(code) => {
            eprintln!("net-watchdog: {reason}: GetIpForwardTable2 failed with Win32 error {code}");
            2
        }
    }
}

fn watch_pid(pid: u32) -> i32 {
    // SAFETY: opening target daemon PID strictly for wait synchronization and exit code query.
    let handle = match unsafe {
        OpenProcess(
            PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )
    } {
        Ok(h) => HandleGuard(h),
        Err(err) => {
            eprintln!("net-watchdog: OpenProcess(pid={pid}) failed ({err}); running emergency cleanup");
            return run_cleanup_and_report("OpenProcess failed");
        }
    };

    // SAFETY: `handle.0` is an open process handle with `PROCESS_SYNCHRONIZE`.
    let wait_res = unsafe { WaitForSingleObject(handle.0, INFINITE) };
    if wait_res != WAIT_OBJECT_0 {
        return run_cleanup_and_report(&format!("WaitForSingleObject returned {}", wait_res.0));
    }

    let mut exit_code: u32 = 1;
    // SAFETY: `handle.0` is open with `PROCESS_QUERY_LIMITED_INFORMATION` and `exit_code` is writable.
    if let Err(err) = unsafe { GetExitCodeProcess(handle.0, &mut exit_code) } {
        eprintln!("net-watchdog: GetExitCodeProcess failed: {err}");
        return run_cleanup_and_report("GetExitCodeProcess failed");
    }

    if exit_code == 0 {
        eprintln!("net-watchdog: daemon PID {pid} exited cleanly (code 0)");
        0
    } else {
        let code = run_cleanup_and_report(&format!("daemon PID {pid} exited abnormally (code {exit_code:#x})"));
        if code == 0 { 1 } else { code }
    }
}

fn spawn_and_watch(daemon_path: &Path) -> i32 {
    let mut child = match Command::new(daemon_path).spawn() {
        Ok(c) => c,
        Err(err) => {
            eprintln!(
                "net-watchdog: failed to spawn {}: {err}",
                daemon_path.display()
            );
            return 1;
        }
    };

    let pid = child.id();
    let raw_handle = HANDLE(child.as_raw_handle());

    // SAFETY: `raw_handle` belongs to live `child` process until `child` is dropped/waited.
    let wait_res = unsafe { WaitForSingleObject(raw_handle, INFINITE) };
    if wait_res != WAIT_OBJECT_0 {
        let _ = child.try_wait();
        return run_cleanup_and_report(&format!(
            "spawned daemon PID {pid} wait returned {}",
            wait_res.0
        ));
    }

    let mut exit_code: u32 = 1;
    // SAFETY: `raw_handle` is a valid process handle owned by `child`.
    let got_code = unsafe { GetExitCodeProcess(raw_handle, &mut exit_code) }.is_ok();
    let _ = child.wait();

    if got_code && exit_code == 0 {
        eprintln!("net-watchdog: spawned daemon PID {pid} exited cleanly (code 0)");
        0
    } else {
        let reason = if got_code {
            format!("spawned daemon PID {pid} terminated abnormally (code {exit_code:#x})")
        } else {
            format!("spawned daemon PID {pid} terminated with unknown exit code")
        };
        let code = run_cleanup_and_report(&reason);
        if code == 0 { 1 } else { code }
    }
}

fn main() {
    let mode = match parse_cli_args(std::env::args()) {
        Ok(m) => m,
        Err(msg) => {
            eprintln!("net-watchdog: {msg}");
            std::process::exit(2);
        }
    };

    let exit_code = match mode {
        CliMode::EmergencyCleanup => run_cleanup_and_report("manual --emergency-cleanup"),
        CliMode::WatchPid(pid) => watch_pid(pid),
        CliMode::SpawnAndWatch(path) => spawn_and_watch(&path),
    };

    std::process::exit(exit_code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_mode_parses_all_variants() {
        let cleanup = parse_cli_args([
            "net-watchdog.exe".to_owned(),
            "--emergency-cleanup".to_owned(),
        ]);
        assert_eq!(cleanup, Ok(CliMode::EmergencyCleanup));

        let watch = parse_cli_args([
            "net-watchdog.exe".to_owned(),
            "--watch-pid".to_owned(),
            "4242".to_owned(),
        ]);
        assert_eq!(watch, Ok(CliMode::WatchPid(4242)));

        let spawn = parse_cli_args([
            "net-watchdog.exe".to_owned(),
            "--spawn".to_owned(),
            "C:\\Program Files\\NCC\\net-daemon.exe".to_owned(),
        ]);
        assert_eq!(
            spawn,
            Ok(CliMode::SpawnAndWatch(PathBuf::from(
                "C:\\Program Files\\NCC\\net-daemon.exe"
            )))
        );

        assert!(parse_cli_args(["net-watchdog.exe".to_owned(), "--watch-pid".to_owned(), "0".to_owned()]).is_err());
        assert!(parse_cli_args(["net-watchdog.exe".to_owned(), "--unknown".to_owned()]).is_err());
    }

    #[test]
    fn split_default_route_matcher_is_exact() {
        assert!(is_split_default_v4([0, 0, 0, 0], 1));
        assert!(is_split_default_v4([128, 0, 0, 0], 1));
        assert!(!is_split_default_v4([0, 0, 0, 0], 0));
        assert!(!is_split_default_v4([192, 168, 1, 0], 24));
        assert!(!is_split_default_v4([64, 0, 0, 0], 1));
    }

    #[test]
    fn non_physical_luid_if_types_detected() {
        let wintun_luid = (IF_TYPE_PROP_VIRTUAL as u64) << 48 | (7u64 << 24);
        assert_eq!(luid_if_type(wintun_luid), IF_TYPE_PROP_VIRTUAL);
        assert!(is_non_physical_if_type(luid_if_type(wintun_luid)));
        assert!(is_non_physical_if_type(IF_TYPE_TUNNEL));
        assert!(is_non_physical_if_type(IF_TYPE_OTHER));
        assert!(!is_non_physical_if_type(6)); // IF_TYPE_ETHERNET_CSMACD
        assert!(!is_non_physical_if_type(71)); // IF_TYPE_IEEE80211
        assert!(is_wintun_alias("NetControlCenter Wintun"));
        assert!(!is_wintun_alias("Ethernet 2"));
    }

    #[test]
    #[ignore = "touches live Windows IPv4 routing table; run manually with elevated privileges"]
    fn live_emergency_cleanup_smoke() {
        assert!(emergency_cleanup_routes().is_ok());
    }
}
