//! Hybrid ETW + IP Helper Socket-to-PID Resolver with `(PID, ProcessCreationTime)` caching.
//!
//! Architecture:
//! - A dedicated OS thread runs a real-time ETW trace session on `Microsoft-Windows-Kernel-Network`
//!   and populates a lock-free `DashMap<SocketKey, ResolvedProcess>` asynchronously.
//! - On first-packet cache miss (before ETW delivery catches up), `resolve_socket` falls back
//!   synchronously to `GetExtendedTcpTable` / `GetExtendedUdpTable`.
//! - Executable image paths are cached under `(pid, creation_time)` to defeat PID-reuse races,
//!   and `self_pid` flows are strictly excluded to prevent self-routing loops.

use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use dashmap::DashMap;
use thiserror::Error;
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, FILETIME, HANDLE, NO_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCPTABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::AF_INET;
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0, EVENT_TRACE_LOGFILEW_1, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

/// `Microsoft-Windows-Kernel-Network` ETW provider GUID `{7dd42a49-5329-4832-8dfd-43d979153a88}`.
pub const KERNEL_NETWORK_PROVIDER_GUID: GUID =
    GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);

const INVALID_TRACE_HANDLE_VAL: u64 = u64::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketKey {
    pub proto: Proto,
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub creation_time: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedProcess {
    pub pid: u32,
    pub creation_time: u64,
    pub exe_path: String,
    pub exe_name: String,
}

#[derive(Debug, Error)]
pub enum PidResolverError {
    #[error("ETW operation '{op}' failed with Win32 error {code}")]
    Etw { op: &'static str, code: u32 },
    #[error("failed to spawn ETW consumer thread: {0}")]
    ThreadSpawn(#[from] std::io::Error),
}

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` was opened via `OpenProcess`.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

fn exe_name_from_path(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_owned())
}

/// Parses an IPv4 event payload from `Microsoft-Windows-Kernel-Network`.
/// Standard payload layout for TCP (10/12/15) and UDP (42/43/49):
/// `[0..4] PID (u32 LE), [4..8] size (u32 LE), [8..12] daddr, [12..16] saddr, [16..18] dport (BE), [18..20] sport (BE)`.
pub fn parse_kernel_network_v4_event(
    event_id: u16,
    header_pid: u32,
    user_data: &[u8],
) -> Option<(SocketKey, u32)> {
    let proto = match event_id {
        10 | 12 | 15 => Proto::Tcp,
        42 | 43 | 49 => Proto::Udp,
        _ => return None,
    };
    if user_data.len() < 20 {
        return None;
    }

    let payload_pid = u32::from_le_bytes([user_data[0], user_data[1], user_data[2], user_data[3]]);
    let pid = if payload_pid != 0 {
        payload_pid
    } else {
        header_pid
    };
    if pid == 0 {
        return None;
    }

    let dst_ip = IpAddr::V4(Ipv4Addr::new(
        user_data[8],
        user_data[9],
        user_data[10],
        user_data[11],
    ));
    let src_ip = IpAddr::V4(Ipv4Addr::new(
        user_data[12],
        user_data[13],
        user_data[14],
        user_data[15],
    ));
    let dst_port = u16::from_be_bytes([user_data[16], user_data[17]]);
    let src_port = u16::from_be_bytes([user_data[18], user_data[19]]);

    Some((
        SocketKey {
            proto,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
        },
        pid,
    ))
}

fn query_process_identity_and_path(
    pid: u32,
    proc_cache: &DashMap<ProcessIdentity, (String, String)>,
) -> Option<ResolvedProcess> {
    if pid == 0 {
        return None;
    }
    // SAFETY: read-only process metadata query for creation time & full executable path.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let guard = HandleGuard(handle);

    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: `guard.0` has `PROCESS_QUERY_LIMITED_INFORMATION` and FILETIME pointers are writable.
    unsafe {
        GetProcessTimes(
            guard.0,
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
        .ok()?;
    }
    let creation_time = filetime_to_u64(created);
    let identity = ProcessIdentity { pid, creation_time };

    if let Some(cached) = proc_cache.get(&identity) {
        return Some(ResolvedProcess {
            pid,
            creation_time,
            exe_path: cached.0.clone(),
            exe_name: cached.1.clone(),
        });
    }

    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `guard.0` is open and `buf` holds `len` UTF-16 code units.
    unsafe {
        QueryFullProcessImageNameW(
            guard.0,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .ok()?;
    }
    let exe_path = String::from_utf16_lossy(&buf[..len as usize]);
    let exe_name = exe_name_from_path(&exe_path);
    proc_cache.insert(identity, (exe_path.clone(), exe_name.clone()));

    Some(ResolvedProcess {
        pid,
        creation_time,
        exe_path,
        exe_name,
    })
}

fn lookup_tcp_pid_ip_helper(key: SocketKey) -> Option<u32> {
    let (IpAddr::V4(src_v4), IpAddr::V4(dst_v4)) = (key.src_ip, key.dst_ip) else {
        return None;
    };
    let mut size: u32 = 0;
    // SAFETY: first call probes required byte size into `size`.
    let first = unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if first != ERROR_INSUFFICIENT_BUFFER.0 && first != ERROR_SUCCESS.0 {
        return None;
    }

    let mut buf = vec![0u8; (size as usize).max(std::mem::size_of::<MIB_TCPTABLE_OWNER_PID>())];
    // SAFETY: `buf` is at least `size` bytes long for `GetExtendedTcpTable`.
    let err = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if err != ERROR_SUCCESS.0 {
        return None;
    }

    // SAFETY: `GetExtendedTcpTable` populated `MIB_TCPTABLE_OWNER_PID` header and `dwNumEntries` rows.
    let rows = unsafe {
        let table = &*(buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>());
        let max_rows = (buf.len().saturating_sub(std::mem::size_of::<u32>()))
            / std::mem::size_of::<windows::Win32::NetworkManagement::IpHelper::MIB_TCPROW_OWNER_PID>();
        let count = (table.dwNumEntries as usize).min(max_rows);
        std::slice::from_raw_parts(table.table.as_ptr(), count)
    };

    let src_u32 = u32::from_ne_bytes(src_v4.octets());
    let dst_u32 = u32::from_ne_bytes(dst_v4.octets());

    for row in rows {
        let lport = u16::from_be(row.dwLocalPort as u16);
        let rport = u16::from_be(row.dwRemotePort as u16);
        if row.dwLocalAddr == src_u32
            && lport == key.src_port
            && row.dwRemoteAddr == dst_u32
            && rport == key.dst_port
        {
            return Some(row.dwOwningPid);
        }
    }
    None
}

fn lookup_udp_pid_ip_helper(key: SocketKey) -> Option<u32> {
    let IpAddr::V4(src_v4) = key.src_ip else {
        return None;
    };
    let mut size: u32 = 0;
    // SAFETY: first call probes required byte size into `size`.
    let first = unsafe {
        GetExtendedUdpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if first != ERROR_INSUFFICIENT_BUFFER.0 && first != ERROR_SUCCESS.0 {
        return None;
    }

    let mut buf = vec![0u8; (size as usize).max(std::mem::size_of::<MIB_UDPTABLE_OWNER_PID>())];
    // SAFETY: `buf` is at least `size` bytes long for `GetExtendedUdpTable`.
    let err = unsafe {
        GetExtendedUdpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut size,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if err != ERROR_SUCCESS.0 {
        return None;
    }

    // SAFETY: `GetExtendedUdpTable` populated `MIB_UDPTABLE_OWNER_PID` header and `dwNumEntries` rows.
    let rows = unsafe {
        let table = &*(buf.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>());
        let max_rows = (buf.len().saturating_sub(std::mem::size_of::<u32>()))
            / std::mem::size_of::<windows::Win32::NetworkManagement::IpHelper::MIB_UDPROW_OWNER_PID>();
        let count = (table.dwNumEntries as usize).min(max_rows);
        std::slice::from_raw_parts(table.table.as_ptr(), count)
    };

    let src_u32 = u32::from_ne_bytes(src_v4.octets());
    let mut wildcard_pid = None;

    for row in rows {
        let lport = u16::from_be(row.dwLocalPort as u16);
        if lport != key.src_port {
            continue;
        }
        if row.dwLocalAddr == src_u32 {
            return Some(row.dwOwningPid);
        }
        if row.dwLocalAddr == 0 && wildcard_pid.is_none() {
            wildcard_pid = Some(row.dwOwningPid);
        }
    }
    wildcard_pid
}

fn collect_tcp_pids(counts: &mut HashMap<u32, u32>, self_pid: u32) {
    let mut size: u32 = 0;
    // SAFETY: probes required size for `MIB_TCPTABLE_OWNER_PID`.
    let first = unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if first != ERROR_INSUFFICIENT_BUFFER.0 && first != ERROR_SUCCESS.0 {
        return;
    }
    let mut buf = vec![0u8; (size as usize).max(std::mem::size_of::<MIB_TCPTABLE_OWNER_PID>())];
    // SAFETY: `buf` is at least `size` bytes long for `GetExtendedTcpTable`.
    let err = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if err != ERROR_SUCCESS.0 {
        return;
    }
    // SAFETY: buffer contains valid `MIB_TCPTABLE_OWNER_PID` header and `dwNumEntries` rows.
    let rows = unsafe {
        let table = &*(buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>());
        let max_rows = (buf.len().saturating_sub(std::mem::size_of::<u32>()))
            / std::mem::size_of::<windows::Win32::NetworkManagement::IpHelper::MIB_TCPROW_OWNER_PID>();
        let count = (table.dwNumEntries as usize).min(max_rows);
        std::slice::from_raw_parts(table.table.as_ptr(), count)
    };
    for row in rows {
        if row.dwOwningPid != 0 && row.dwOwningPid != self_pid {
            let entry = counts.entry(row.dwOwningPid).or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }
}

fn collect_udp_pids(counts: &mut HashMap<u32, u32>, self_pid: u32) {
    let mut size: u32 = 0;
    // SAFETY: probes required size for `MIB_UDPTABLE_OWNER_PID`.
    let first = unsafe {
        GetExtendedUdpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if first != ERROR_INSUFFICIENT_BUFFER.0 && first != ERROR_SUCCESS.0 {
        return;
    }
    let mut buf = vec![0u8; (size as usize).max(std::mem::size_of::<MIB_UDPTABLE_OWNER_PID>())];
    // SAFETY: `buf` is at least `size` bytes long for `GetExtendedUdpTable`.
    let err = unsafe {
        GetExtendedUdpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut size,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if err != ERROR_SUCCESS.0 {
        return;
    }
    // SAFETY: buffer contains valid `MIB_UDPTABLE_OWNER_PID` header and `dwNumEntries` rows.
    let rows = unsafe {
        let table = &*(buf.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>());
        let max_rows = (buf.len().saturating_sub(std::mem::size_of::<u32>()))
            / std::mem::size_of::<windows::Win32::NetworkManagement::IpHelper::MIB_UDPROW_OWNER_PID>();
        let count = (table.dwNumEntries as usize).min(max_rows);
        std::slice::from_raw_parts(table.table.as_ptr(), count)
    };
    for row in rows {
        if row.dwOwningPid != 0 && row.dwOwningPid != self_pid {
            let entry = counts.entry(row.dwOwningPid).or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }
}

struct EtwSharedContext {
    self_pid: u32,
    flow_cache: Arc<DashMap<SocketKey, ResolvedProcess>>,
    proc_cache: Arc<DashMap<ProcessIdentity, (String, String)>>,
    stop_flag: Arc<AtomicBool>,
}

unsafe extern "system" fn etw_event_record_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    // SAFETY: ETW invokes this callback with a valid `EVENT_RECORD` and our `Box`-owned `EtwSharedContext`.
    let rec = unsafe { &*record };
    if rec.UserContext.is_null() || rec.UserData.is_null() || rec.UserDataLength == 0 {
        return;
    }
    let ctx = unsafe { &*(rec.UserContext.cast::<EtwSharedContext>()) };
    if ctx.stop_flag.load(Ordering::Relaxed) {
        return;
    }
    let user_data = unsafe { std::slice::from_raw_parts(rec.UserData.cast::<u8>(), rec.UserDataLength as usize) };
    let Some((key, pid)) = parse_kernel_network_v4_event(
        rec.EventHeader.EventDescriptor.Id,
        rec.EventHeader.ProcessId,
        user_data,
    ) else {
        return;
    };
    if pid == ctx.self_pid {
        return;
    }
    if let Some(resolved) = query_process_identity_and_path(pid, &ctx.proc_cache) {
        ctx.flow_cache.insert(key, resolved);
    }
}

struct EtwConsumerGuard {
    session_name: String,
    session_handle: CONTROLTRACE_HANDLE,
    trace_handle: PROCESSTRACE_HANDLE,
    stop_flag: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    _context: Box<EtwSharedContext>,
}

impl Drop for EtwConsumerGuard {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);

        let name_w = to_wide_nul(&self.session_name);
        let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + name_w.len() * 2;
        let mut buf = vec![0u8; props_size];
        let props = buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
        // SAFETY: `props` points to `props_size` zeroed bytes for `ControlTraceW(..., STOP)`.
        unsafe {
            (*props).Wnode.BufferSize = props_size as u32;
            (*props).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
            let _ = ControlTraceW(
                self.session_handle,
                PCWSTR(name_w.as_ptr()),
                props,
                EVENT_TRACE_CONTROL_STOP,
            );
            if self.trace_handle.Value != INVALID_TRACE_HANDLE_VAL {
                let _ = CloseTrace(self.trace_handle);
            }
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Hybrid ETW + IP Helper Socket-to-PID resolver.
pub struct PidResolver {
    self_pid: u32,
    flow_cache: Arc<DashMap<SocketKey, ResolvedProcess>>,
    proc_cache: Arc<DashMap<ProcessIdentity, (String, String)>>,
    etw_guard: Option<EtwConsumerGuard>,
}

impl PidResolver {
    /// Creates an in-memory resolver without starting a live ETW session (useful for unit tests
    /// or non-elevated IP-Helper fallback mode).
    pub fn new(self_pid: u32) -> Self {
        Self {
            self_pid,
            flow_cache: Arc::new(DashMap::new()),
            proc_cache: Arc::new(DashMap::new()),
            etw_guard: None,
        }
    }

    pub fn self_pid(&self) -> u32 {
        self.self_pid
    }

    pub fn cached_flow_count(&self) -> usize {
        self.flow_cache.len()
    }

    pub fn cached_process_count(&self) -> usize {
        self.proc_cache.len()
    }

    /// Inserts a resolved flow entry directly into the lock-free `DashMap` (for ETW/test updates).
    /// Entries matching `self_pid` are ignored so daemon egress traffic never loops.
    pub fn insert_cached_flow(&self, key: SocketKey, process: ResolvedProcess) {
        if process.pid == self.self_pid || process.pid == 0 {
            return;
        }
        self.proc_cache.insert(
            ProcessIdentity {
                pid: process.pid,
                creation_time: process.creation_time,
            },
            (process.exe_path.clone(), process.exe_name.clone()),
        );
        self.flow_cache.insert(key, process);
    }

    /// Looks up process identity strictly by `(pid, creation_time)` in the process cache.
    pub fn lookup_cached_process(&self, identity: ProcessIdentity) -> Option<(String, String)> {
        self.proc_cache
            .get(&identity)
            .map(|entry| (entry.0.clone(), entry.1.clone()))
    }

    /// Starts the dedicated OS ETW consumer thread listening on `Microsoft-Windows-Kernel-Network`.
    pub fn start_etw(&mut self, session_name: &str) -> Result<(), PidResolverError> {
        if self.etw_guard.is_some() {
            return Ok(());
        }

        let name_w = to_wide_nul(session_name);
        let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + name_w.len() * 2;
        let mut props_buf = vec![0u8; props_size];
        let props = props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();

        // SAFETY: `props_buf` holds `EVENT_TRACE_PROPERTIES` followed by room for the session name.
        unsafe {
            (*props).Wnode.BufferSize = props_size as u32;
            (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            (*props).Wnode.ClientContext = 1; // QPC timestamps
            (*props).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            (*props).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        }

        let mut session_handle = CONTROLTRACE_HANDLE::default();
        // SAFETY: starts a real-time ETW trace session named `name_w`.
        let start_err =
            unsafe { StartTraceW(&mut session_handle, PCWSTR(name_w.as_ptr()), props) };
        if start_err != NO_ERROR {
            return Err(PidResolverError::Etw {
                op: "StartTraceW",
                code: start_err.0,
            });
        }

        // SAFETY: enables `Microsoft-Windows-Kernel-Network` on our newly started real-time session.
        let enable_err = unsafe {
            EnableTraceEx2(
                session_handle,
                &KERNEL_NETWORK_PROVIDER_GUID,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                TRACE_LEVEL_INFORMATION as u8,
                u64::MAX,
                0,
                0,
                None,
            )
        };
        if enable_err != NO_ERROR {
            // SAFETY: stop session on failure before returning.
            unsafe {
                let _ = ControlTraceW(
                    session_handle,
                    PCWSTR(name_w.as_ptr()),
                    props,
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
            return Err(PidResolverError::Etw {
                op: "EnableTraceEx2",
                code: enable_err.0,
            });
        }

        let stop_flag = Arc::new(AtomicBool::new(false));
        let mut ctx_box = Box::new(EtwSharedContext {
            self_pid: self.self_pid,
            flow_cache: Arc::clone(&self.flow_cache),
            proc_cache: Arc::clone(&self.proc_cache),
            stop_flag: Arc::clone(&stop_flag),
        });
        let ctx_ptr: *mut c_void = (&raw mut *ctx_box).cast();

        let mut logger_name_w = to_wide_nul(session_name);
        let mut logfile = EVENT_TRACE_LOGFILEW {
            LoggerName: PWSTR(logger_name_w.as_mut_ptr()),
            Anonymous1: EVENT_TRACE_LOGFILEW_0 {
                ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
            },
            Anonymous2: EVENT_TRACE_LOGFILEW_1 {
                EventRecordCallback: Some(etw_event_record_callback),
            },
            Context: ctx_ptr,
            ..Default::default()
        };

        // SAFETY: `logfile` references valid UTF-16 `logger_name_w` and `ctx_ptr` outlives `etw_guard`.
        let trace_handle = unsafe { OpenTraceW(&mut logfile) };
        if trace_handle.Value == INVALID_TRACE_HANDLE_VAL {
            // SAFETY: stop session on `OpenTraceW` failure.
            unsafe {
                let _ = ControlTraceW(
                    session_handle,
                    PCWSTR(name_w.as_ptr()),
                    props,
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
            return Err(PidResolverError::Etw {
                op: "OpenTraceW",
                code: 1,
            });
        }

        let thread_trace_val = trace_handle.Value;
        let thread_stop = Arc::clone(&stop_flag);
        let thread = thread::Builder::new()
            .name("ncc-etw-consumer".to_owned())
            .spawn(move || {
                let handles = [PROCESSTRACE_HANDLE {
                    Value: thread_trace_val,
                }];
                // SAFETY: `ProcessTrace` blocks until `ControlTraceW(..., STOP)` or `CloseTrace`.
                let res = unsafe { ProcessTrace(&handles, None, None) };
                if !thread_stop.load(Ordering::Acquire) && res != NO_ERROR {
                    tracing::warn!(win32 = res.0, "ETW ProcessTrace exited unexpectedly");
                }
            })?;

        self.etw_guard = Some(EtwConsumerGuard {
            session_name: session_name.to_owned(),
            session_handle,
            trace_handle,
            stop_flag,
            thread: Some(thread),
            _context: ctx_box,
        });
        Ok(())
    }

    /// Resolves a 5-tuple socket to its owning process via lock-free ETW cache first,
    /// falling back synchronously to `GetExtendedTcpTable` / `GetExtendedUdpTable` on cache miss.
    pub fn resolve_socket(&self, key: SocketKey) -> Option<ResolvedProcess> {
        if let Some(hit) = self.flow_cache.get(&key) {
            if hit.pid == self.self_pid {
                return None;
            }
            return Some(hit.clone());
        }

        let pid = match key.proto {
            Proto::Tcp => lookup_tcp_pid_ip_helper(key)?,
            Proto::Udp => lookup_udp_pid_ip_helper(key)?,
        };
        if pid == self.self_pid || pid == 0 {
            return None;
        }
        let resolved = query_process_identity_and_path(pid, &self.proc_cache)?;
        self.flow_cache.insert(key, resolved.clone());
        Some(resolved)
    }

    /// Enumerates all live socket-owning processes (TCP + UDP) via IP Helper tables so the UI
    /// Process Matrix immediately reflects active networked apps even before Wintun traffic arrives.
    pub fn enumerate_active_socket_processes(&self) -> Vec<(u32, String, String, u32)> {
        let mut pid_counts: HashMap<u32, u32> = HashMap::new();
        collect_tcp_pids(&mut pid_counts, self.self_pid);
        collect_udp_pids(&mut pid_counts, self.self_pid);

        let mut out = Vec::with_capacity(pid_counts.len());
        for (pid, count) in pid_counts {
            if let Some(resolved) = query_process_identity_and_path(pid, &self.proc_cache) {
                out.push((pid, resolved.exe_name, resolved.exe_path, count));
            }
        }
        out.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| a.1.cmp(&b.1)).then(a.0.cmp(&b.0)));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_key(proto: Proto, sport: u16) -> SocketKey {
        SocketKey {
            proto,
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            src_port: sport,
            dst_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            dst_port: 443,
        }
    }

    #[test]
    fn self_pid_flows_are_excluded_from_resolution() {
        let resolver = PidResolver::new(9001);
        let key = sample_key(Proto::Tcp, 51234);

        resolver.insert_cached_flow(
            key,
            ResolvedProcess {
                pid: 9001,
                creation_time: 100,
                exe_path: "C:\\Program Files\\NCC\\net-daemon.exe".to_owned(),
                exe_name: "net-daemon.exe".to_owned(),
            },
        );
        assert_eq!(resolver.cached_flow_count(), 0);

        // Even if directly present in the map, `resolve_socket` rejects `self_pid`.
        resolver.flow_cache.insert(
            key,
            ResolvedProcess {
                pid: 9001,
                creation_time: 100,
                exe_path: "C:\\Program Files\\NCC\\net-daemon.exe".to_owned(),
                exe_name: "net-daemon.exe".to_owned(),
            },
        );
        assert!(resolver.resolve_socket(key).is_none());
    }

    #[test]
    fn pid_and_creation_time_composite_key_prevents_stale_reuse() {
        let resolver = PidResolver::new(100);
        let key1 = sample_key(Proto::Tcp, 50001);
        let key2 = sample_key(Proto::Tcp, 50002);

        resolver.insert_cached_flow(
            key1,
            ResolvedProcess {
                pid: 4242,
                creation_time: 1_000_000,
                exe_path: "C:\\Windows\\System32\\curl.exe".to_owned(),
                exe_name: "curl.exe".to_owned(),
            },
        );
        resolver.insert_cached_flow(
            key2,
            ResolvedProcess {
                pid: 4242,
                creation_time: 2_000_000,
                exe_path: "C:\\Program Files\\App\\browser.exe".to_owned(),
                exe_name: "browser.exe".to_owned(),
            },
        );

        assert_eq!(resolver.cached_process_count(), 2);
        assert_eq!(
            resolver
                .lookup_cached_process(ProcessIdentity {
                    pid: 4242,
                    creation_time: 1_000_000
                })
                .map(|(_, n)| n),
            Some("curl.exe".to_owned())
        );
        assert_eq!(
            resolver
                .lookup_cached_process(ProcessIdentity {
                    pid: 4242,
                    creation_time: 2_000_000
                })
                .map(|(_, n)| n),
            Some("browser.exe".to_owned())
        );
    }

    #[test]
    fn parses_etw_kernel_network_v4_payload() {
        let mut payload = [0u8; 20];
        payload[0..4].copy_from_slice(&777u32.to_le_bytes()); // PID
        payload[8..12].copy_from_slice(&[8, 8, 8, 8]); // daddr
        payload[12..16].copy_from_slice(&[10, 0, 0, 5]); // saddr
        payload[16..18].copy_from_slice(&53u16.to_be_bytes()); // dport
        payload[18..20].copy_from_slice(&54321u16.to_be_bytes()); // sport

        let parsed = parse_kernel_network_v4_event(42, 0, &payload);
        assert_eq!(
            parsed,
            Some((
                SocketKey {
                    proto: Proto::Udp,
                    src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                    src_port: 54321,
                    dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                    dst_port: 53,
                },
                777
            ))
        );
    }
}
