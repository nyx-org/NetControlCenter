//! Wintun 0.14.1 Layer-3 ring-buffer adapter & bounded Tokio channel bridge.
//!
//! Security & threading guarantees:
//! - `wintun.dll` SHA-256 is verified against `EXPECTED_WINTUN_SHA256` before loading.
//! - Loaded exclusively from the application directory via `LoadLibraryExW` with
//!   `LOAD_LIBRARY_SEARCH_APPLICATION_DIR` (preventing DLL planting in working dirs / PATH).
//! - Dedicated OS ingress & egress threads own all blocking Wintun FFI ring calls and
//!   bridge packets to Tokio via bounded `mpsc::channel(8192)` (drop-tail on saturation).

use std::ffi::{c_void, CStr};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::mpsc;
use windows::core::{GUID, PCSTR, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, FreeLibrary, GetLastError, ERROR_NO_MORE_ITEMS, HANDLE, HMODULE, WAIT_OBJECT_0,
};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_APPLICATION_DIR,
};
use windows::Win32::System::Threading::{
    CreateEventW, SetEvent, WaitForMultipleObjects, INFINITE,
};

/// Pinned SHA-256 of `assets/wintun.dll` (Wintun 0.14.1 amd64).
pub const EXPECTED_WINTUN_SHA256: &str =
    "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";

/// 4 MiB ring buffer capacity (`0x0040_0000`) passed to `WintunStartSession`.
pub const WINTUN_RING_CAPACITY: u32 = 0x0040_0000;

/// Bounded ingress/egress packet channel capacity between Win32 OS threads and Tokio.
pub const TUN_CHANNEL_CAPACITY: usize = 8192;

#[derive(Debug, Error)]
pub enum WintunError {
    #[error("failed to read wintun.dll at {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("wintun.dll SHA-256 mismatch: expected {expected}, got {actual}")]
    Sha256Mismatch { expected: &'static str, actual: String },
    #[error("LoadLibraryExW failed for {path} with Win32 error {code}")]
    LoadLibrary { path: PathBuf, code: u32 },
    #[error("missing Wintun export symbol '{0}'")]
    MissingSymbol(&'static str),
    #[error("Win32 Wintun operation '{op}' failed with error {code}")]
    Win32 { op: &'static str, code: u32 },
}

pub type WintunAdapterHandle = *mut c_void;
pub type WintunSessionHandle = *mut c_void;

type FnCreateAdapter = unsafe extern "system" fn(
    name: PCWSTR,
    tunnel_type: PCWSTR,
    requested_guid: *const GUID,
) -> WintunAdapterHandle;
type FnCloseAdapter = unsafe extern "system" fn(adapter: WintunAdapterHandle);
type FnGetAdapterLuid = unsafe extern "system" fn(adapter: WintunAdapterHandle, luid: *mut u64);
type FnStartSession =
    unsafe extern "system" fn(adapter: WintunAdapterHandle, capacity: u32) -> WintunSessionHandle;
type FnEndSession = unsafe extern "system" fn(session: WintunSessionHandle);
type FnGetReadWaitEvent = unsafe extern "system" fn(session: WintunSessionHandle) -> HANDLE;
type FnReceivePacket =
    unsafe extern "system" fn(session: WintunSessionHandle, packet_size: *mut u32) -> *mut u8;
type FnReleaseReceivePacket =
    unsafe extern "system" fn(session: WintunSessionHandle, packet: *const u8);
type FnAllocateSendPacket =
    unsafe extern "system" fn(session: WintunSessionHandle, packet_size: u32) -> *mut u8;
type FnSendPacket = unsafe extern "system" fn(session: WintunSessionHandle, packet: *const u8);

struct WintunApi {
    create_adapter: FnCreateAdapter,
    close_adapter: FnCloseAdapter,
    get_adapter_luid: FnGetAdapterLuid,
    start_session: FnStartSession,
    end_session: FnEndSession,
    get_read_wait_event: FnGetReadWaitEvent,
    receive_packet: FnReceivePacket,
    release_receive_packet: FnReleaseReceivePacket,
    allocate_send_packet: FnAllocateSendPacket,
    send_packet: FnSendPacket,
}

/// Computes the lowercase hex SHA-256 digest of a file on disk.
pub fn compute_file_sha256(path: &Path) -> Result<String, WintunError> {
    let mut file = File::open(path).map_err(|source| WintunError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|source| WintunError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Verifies `path` against `EXPECTED_WINTUN_SHA256` (or a caller-supplied expected hex hash).
pub fn verify_wintun_sha256_with_expected(
    path: &Path,
    expected_hex: &'static str,
) -> Result<String, WintunError> {
    let actual = compute_file_sha256(path)?;
    if !actual.eq_ignore_ascii_case(expected_hex) {
        return Err(WintunError::Sha256Mismatch {
            expected: expected_hex,
            actual,
        });
    }
    Ok(actual)
}

/// Verifies `path` against the pinned `EXPECTED_WINTUN_SHA256`.
pub fn verify_wintun_sha256(path: &Path) -> Result<String, WintunError> {
    verify_wintun_sha256_with_expected(path, EXPECTED_WINTUN_SHA256)
}

unsafe fn resolve_symbol<T>(module: HMODULE, name: &'static CStr) -> Result<T, WintunError> {
    // SAFETY: `module` is a loaded DLL handle and `name` is a static NUL-terminated ASCII symbol name.
    let proc = unsafe { GetProcAddress(module, PCSTR(name.as_ptr().cast())) };
    let Some(f) = proc else {
        return Err(WintunError::MissingSymbol(
            name.to_str().unwrap_or("<non-utf8>"),
        ));
    };
    // SAFETY: caller guarantees `T` matches the exact Wintun 0.14.1 C ABI function pointer signature.
    Ok(unsafe { std::mem::transmute_copy(&f) })
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Verified, securely loaded `wintun.dll` instance.
pub struct WintunLibrary {
    module: HMODULE,
    api: WintunApi,
}

// SAFETY: `WintunLibrary` holds an OS `HMODULE` and function pointers that are thread-safe across threads.
unsafe impl Send for WintunLibrary {}
// SAFETY: all resolved Wintun entrypoints are safe to invoke concurrently on separate handles/sessions.
unsafe impl Sync for WintunLibrary {}

impl Drop for WintunLibrary {
    fn drop(&mut self) {
        if !self.module.is_invalid() {
            // SAFETY: `self.module` was loaded via `LoadLibraryExW` and is freed once on drop.
            unsafe {
                let _ = FreeLibrary(self.module);
            }
        }
    }
}

impl WintunLibrary {
    /// Verifies `app_dir/wintun.dll` SHA-256 and loads it exclusively from `LOAD_LIBRARY_SEARCH_APPLICATION_DIR`.
    pub fn load_verified(app_dir: &Path) -> Result<Arc<Self>, WintunError> {
        let dll_path = app_dir.join("wintun.dll");
        verify_wintun_sha256(&dll_path)?;

        let wide_path = to_wide_nul(&dll_path.to_string_lossy());
        // SAFETY: `wide_path` is NUL-terminated UTF-16; `LOAD_LIBRARY_SEARCH_APPLICATION_DIR` restricts search scope.
        let module = unsafe {
            LoadLibraryExW(
                PCWSTR(wide_path.as_ptr()),
                None,
                LOAD_LIBRARY_SEARCH_APPLICATION_DIR,
            )
        }
        .map_err(|e| WintunError::LoadLibrary {
            path: dll_path.clone(),
            code: e.code().0 as u32,
        })?;

        // SAFETY: symbol names and signatures strictly match Wintun 0.14.1 `wintun.h`.
        let api = unsafe {
            WintunApi {
                create_adapter: resolve_symbol(module, c"WintunCreateAdapter")?,
                close_adapter: resolve_symbol(module, c"WintunCloseAdapter")?,
                get_adapter_luid: resolve_symbol(module, c"WintunGetAdapterLUID")?,
                start_session: resolve_symbol(module, c"WintunStartSession")?,
                end_session: resolve_symbol(module, c"WintunEndSession")?,
                get_read_wait_event: resolve_symbol(module, c"WintunGetReadWaitEvent")?,
                receive_packet: resolve_symbol(module, c"WintunReceivePacket")?,
                release_receive_packet: resolve_symbol(module, c"WintunReleaseReceivePacket")?,
                allocate_send_packet: resolve_symbol(module, c"WintunAllocateSendPacket")?,
                send_packet: resolve_symbol(module, c"WintunSendPacket")?,
            }
        };

        Ok(Arc::new(Self { module, api }))
    }
}

struct OwnedAdapter {
    lib: Arc<WintunLibrary>,
    handle: WintunAdapterHandle,
}

// SAFETY: `WINTUN_ADAPTER_HANDLE` is opaque thread-safe kernel object handle managed via Wintun API.
unsafe impl Send for OwnedAdapter {}
// SAFETY: `WINTUN_ADAPTER_HANDLE` supports concurrent queries and lifecycle teardown.
unsafe impl Sync for OwnedAdapter {}

impl Drop for OwnedAdapter {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` was returned by `WintunCreateAdapter`.
            unsafe {
                (self.lib.api.close_adapter)(self.handle);
            }
            self.handle = ptr::null_mut();
        }
    }
}

struct SharedSession {
    lib: Arc<WintunLibrary>,
    handle: WintunSessionHandle,
    _adapter: OwnedAdapter,
}

// SAFETY: Wintun ring sessions permit one concurrent reader thread and one concurrent writer thread.
unsafe impl Send for SharedSession {}
// SAFETY: access is partitioned strictly between dedicated ingress reader and egress writer threads.
unsafe impl Sync for SharedSession {}

impl Drop for SharedSession {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` was returned by `WintunStartSession` and both worker threads have already joined.
            unsafe {
                (self.lib.api.end_session)(self.handle);
            }
            self.handle = ptr::null_mut();
        }
    }
}

struct EventHandle(HANDLE);

// SAFETY: Win32 event `HANDLE` is kernel-synchronized and thread-safe to signal/wait across threads.
unsafe impl Send for EventHandle {}
// SAFETY: Win32 event `HANDLE` is thread-safe for `SetEvent` and `WaitForMultipleObjects`.
unsafe impl Sync for EventHandle {}

impl Drop for EventHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` was created by `CreateEventW`.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Metrics exported by the Wintun ring-buffer worker threads.
#[derive(Debug, Default)]
pub struct TunCounters {
    pub ingress_packets: AtomicU64,
    pub ingress_dropped_tail: AtomicU64,
    pub egress_packets: AtomicU64,
    pub egress_alloc_failures: AtomicU64,
}

/// Running Wintun Layer-3 session bridged to Tokio via bounded channels (`TUN_CHANNEL_CAPACITY = 8192`).
pub struct TunSession {
    luid: u64,
    stop_flag: Arc<AtomicBool>,
    stop_event: Arc<EventHandle>,
    counters: Arc<TunCounters>,
    ingress_rx: Option<mpsc::Receiver<Vec<u8>>>,
    egress_tx: Option<std::sync::mpsc::SyncSender<Vec<u8>>>,
    ingress_thread: Option<JoinHandle<()>>,
    egress_thread: Option<JoinHandle<()>>,
    _session: Arc<SharedSession>,
}

impl TunSession {
    /// Creates the Wintun adapter, starts a 4 MiB ring session (`0x0040_0000`), and spawns
    /// dedicated OS ingress/egress threads bridged to Tokio bounded channels (`8192` packets).
    pub fn start(
        lib: Arc<WintunLibrary>,
        adapter_name: &str,
        tunnel_type: &str,
        requested_guid: Option<GUID>,
    ) -> Result<Self, WintunError> {
        let name_w = to_wide_nul(adapter_name);
        let type_w = to_wide_nul(tunnel_type);
        let guid_ptr = requested_guid
            .as_ref()
            .map_or(ptr::null(), std::ptr::from_ref);

        // SAFETY: strings are NUL-terminated UTF-16 and `guid_ptr` is valid or null.
        let adapter_handle = unsafe {
            (lib.api.create_adapter)(PCWSTR(name_w.as_ptr()), PCWSTR(type_w.as_ptr()), guid_ptr)
        };
        if adapter_handle.is_null() {
            // SAFETY: reads thread-local Win32 error immediately after `WintunCreateAdapter` failure.
            let code = unsafe { GetLastError().0 };
            return Err(WintunError::Win32 {
                op: "WintunCreateAdapter",
                code,
            });
        }
        let owned_adapter = OwnedAdapter {
            lib: Arc::clone(&lib),
            handle: adapter_handle,
        };

        let mut luid: u64 = 0;
        // SAFETY: `owned_adapter.handle` is valid and `luid` is writable.
        unsafe {
            (lib.api.get_adapter_luid)(owned_adapter.handle, &mut luid);
        }

        // SAFETY: `owned_adapter.handle` is valid and `WINTUN_RING_CAPACITY` is 4 MiB (power of 2).
        let session_handle =
            unsafe { (lib.api.start_session)(owned_adapter.handle, WINTUN_RING_CAPACITY) };
        if session_handle.is_null() {
            // SAFETY: reads thread-local Win32 error immediately after `WintunStartSession` failure.
            let code = unsafe { GetLastError().0 };
            return Err(WintunError::Win32 {
                op: "WintunStartSession",
                code,
            });
        }

        let session = Arc::new(SharedSession {
            lib: Arc::clone(&lib),
            handle: session_handle,
            _adapter: owned_adapter,
        });

        // SAFETY: creates an unnamed manual-reset Win32 event initially unsignaled.
        let raw_stop_event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
            .map_err(|e| WintunError::Win32 {
                op: "CreateEventW",
                code: e.code().0 as u32,
            })?;
        let stop_event = Arc::new(EventHandle(raw_stop_event));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(TunCounters::default());

        let (ingress_tx, ingress_rx) = mpsc::channel::<Vec<u8>>(TUN_CHANNEL_CAPACITY);
        let (egress_tx, egress_rx) =
            std::sync::mpsc::sync_channel::<Vec<u8>>(TUN_CHANNEL_CAPACITY);

        let ing_session = Arc::clone(&session);
        let ing_stop = Arc::clone(&stop_flag);
        let ing_event = Arc::clone(&stop_event);
        let ing_counters = Arc::clone(&counters);

        let ingress_thread = thread::Builder::new()
            .name("ncc-wintun-ingress".to_owned())
            .spawn(move || {
                // SAFETY: `ing_session.handle` is active until both threads join on `TunSession::drop`.
                let read_evt = unsafe { (ing_session.lib.api.get_read_wait_event)(ing_session.handle) };
                let wait_handles = [read_evt, ing_event.0];

                while !ing_stop.load(Ordering::Acquire) {
                    let mut pkt_size: u32 = 0;
                    // SAFETY: `ing_session.handle` is valid; received packet is released after copying.
                    let pkt_ptr = unsafe {
                        (ing_session.lib.api.receive_packet)(ing_session.handle, &mut pkt_size)
                    };
                    if !pkt_ptr.is_null() {
                        // SAFETY: `pkt_ptr` is valid for `pkt_size` bytes until `WintunReleaseReceivePacket`.
                        let packet = unsafe {
                            std::slice::from_raw_parts(pkt_ptr, pkt_size as usize).to_vec()
                        };
                        // SAFETY: releasing the Wintun ring slot immediately after copy.
                        unsafe {
                            (ing_session.lib.api.release_receive_packet)(ing_session.handle, pkt_ptr);
                        }
                        ing_counters.ingress_packets.fetch_add(1, Ordering::Relaxed);
                        if ingress_tx.try_send(packet).is_err() {
                            // Drop-tail on saturation to keep ring buffer draining without blocking kernel.
                            ing_counters
                                .ingress_dropped_tail
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }

                    // SAFETY: checking Win32 error for `WintunReceivePacket` null return.
                    let err = unsafe { GetLastError() };
                    if err != ERROR_NO_MORE_ITEMS {
                        tracing::error!(win32 = err.0, "WintunReceivePacket failed");
                        break;
                    }

                    // SAFETY: blocks efficiently on either ring data or `stop_event`.
                    let wait = unsafe { WaitForMultipleObjects(&wait_handles, false, INFINITE) };
                    if wait != WAIT_OBJECT_0 {
                        break;
                    }
                }
            })
            .map_err(|e| WintunError::Io {
                path: PathBuf::from("wintun-ingress-thread"),
                source: e,
            })?;

        let eg_session = Arc::clone(&session);
        let eg_stop = Arc::clone(&stop_flag);
        let eg_counters = Arc::clone(&counters);

        let egress_thread = thread::Builder::new()
            .name("ncc-wintun-egress".to_owned())
            .spawn(move || {
                while !eg_stop.load(Ordering::Acquire) {
                    let packet = match egress_rx.recv_timeout(std::time::Duration::from_millis(50)) {
                        Ok(pkt) => pkt,
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    };
                    let Ok(len_u32) = u32::try_from(packet.len()) else {
                        continue;
                    };
                    if len_u32 == 0 {
                        continue;
                    }
                    // SAFETY: allocates `len_u32` bytes in Wintun send ring; non-null buffer is written then committed.
                    let dst = unsafe {
                        (eg_session.lib.api.allocate_send_packet)(eg_session.handle, len_u32)
                    };
                    if dst.is_null() {
                        eg_counters
                            .egress_alloc_failures
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    // SAFETY: `dst` points to `packet.len()` writable bytes inside the Wintun ring.
                    unsafe {
                        ptr::copy_nonoverlapping(packet.as_ptr(), dst, packet.len());
                        (eg_session.lib.api.send_packet)(eg_session.handle, dst);
                    }
                    eg_counters.egress_packets.fetch_add(1, Ordering::Relaxed);
                }
            })
            .map_err(|e| WintunError::Io {
                path: PathBuf::from("wintun-egress-thread"),
                source: e,
            })?;

        Ok(Self {
            luid,
            stop_flag,
            stop_event,
            counters,
            ingress_rx: Some(ingress_rx),
            egress_tx: Some(egress_tx),
            ingress_thread: Some(ingress_thread),
            egress_thread: Some(egress_thread),
            _session: session,
        })
    }

    pub fn interface_luid(&self) -> u64 {
        self.luid
    }

    pub fn counters(&self) -> &Arc<TunCounters> {
        &self.counters
    }

    pub fn take_ingress_receiver(&mut self) -> Option<mpsc::Receiver<Vec<u8>>> {
        self.ingress_rx.take()
    }

    pub fn egress_sender(&self) -> Option<std::sync::mpsc::SyncSender<Vec<u8>>> {
        self.egress_tx.clone()
    }

    /// Signals ingress & egress Wintun threads to stop immediately and closes channel ends.
    pub fn signal_stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        // SAFETY: wakes ingress `WaitForMultipleObjects` immediately.
        unsafe {
            let _ = SetEvent(self.stop_event.0);
        }
        // Dropping `egress_tx` closes the channel and wakes `recv_timeout()` on the egress thread.
        self.egress_tx.take();
        self.ingress_rx.take();
    }
}

impl Drop for TunSession {
    fn drop(&mut self) {
        self.signal_stop();

        if let Some(handle) = self.ingress_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.egress_thread.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_wintun_dll_matches_pinned_sha256() {
        let dll = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../assets/wintun.dll");
        let verified = verify_wintun_sha256(&dll);
        assert_eq!(verified.ok().as_deref(), Some(EXPECTED_WINTUN_SHA256));
    }

    #[test]
    fn mismatched_sha256_is_rejected() {
        let dll = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../assets/wintun.dll");
        let res = verify_wintun_sha256_with_expected(
            &dll,
            "0000000000000000000000000000000000000000000000000000000000000000",
        );
        assert!(matches!(res, Err(WintunError::Sha256Mismatch { .. })));
    }

    #[test]
    #[ignore = "creates live Wintun kernel adapter; requires Administrator/LocalSystem"]
    fn live_wintun_session_smoke() {
        let exe_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../assets");
        let lib = WintunLibrary::load_verified(&exe_dir);
        assert!(lib.is_ok());
    }
}
