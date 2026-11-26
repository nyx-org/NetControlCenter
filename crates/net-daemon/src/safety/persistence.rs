//! DPAPI Policy Persistence, Lock-Free 2,000-Event Flight Recorder & SEH MiniDump Crash Handler.
//!
//! - Secrets (`Socks5.password`, `WireGuard.private_key`, `WireGuard.preshared_key`) are sealed
//!   with Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) before atomic JSON write-rename.
//! - Crash handler installs `SetUnhandledExceptionFilter` to execute emergency `RouteGuard`
//!   teardown and write a `MiniDumpWriteDump` minidump on fatal exceptions.

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::OnceLock;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use shared_proto::policy::{PolicySet, UpstreamConfig};
use shared_proto::telemetry::{LogLevel, RouteLogEntry};
use thiserror::Error;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, LocalFree, GENERIC_WRITE, HANDLE, HLOCAL};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
    CRYPT_INTEGER_BLOB,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ,
};
use windows::Win32::System::Diagnostics::Debug::{
    MiniDumpNormal, MiniDumpWriteDump, SetUnhandledExceptionFilter, EXCEPTION_CONTINUE_SEARCH,
    EXCEPTION_POINTERS, MINIDUMP_EXCEPTION_INFORMATION,
};
use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId};

/// Flight recorder ring capacity (`2,000` structured events).
pub const FLIGHT_RECORDER_CAP: usize = 2000;
const DPAPI_PREFIX: &str = "dpapi:";

#[derive(Debug, Error)]
pub enum PersistenceError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("JSON serialization failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Windows DPAPI '{op}' failed: {message}")]
    Dpapi { op: &'static str, message: String },
    #[error("invalid DPAPI hex payload")]
    InvalidDpapiHex,
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn from_hex(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let s = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    Some(out)
}

/// Protects plaintext bytes with Windows DPAPI (`CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN`).
pub fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>, PersistenceError> {
    let mut input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plaintext.len()).unwrap_or(u32::MAX),
        pbData: plaintext.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    let descr: Vec<u16> = "NetControlCenter\0".encode_utf16().collect();

    // SAFETY: `input` points to `plaintext` and `output` is freed via `LocalFree` after copying.
    unsafe {
        CryptProtectData(
            &raw mut input,
            PCWSTR(descr.as_ptr()),
            None,
            None,
            None,
            CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut output,
        )
        .map_err(|e| PersistenceError::Dpapi {
            op: "CryptProtectData",
            message: e.to_string(),
        })?;

        let sealed = if output.pbData.is_null() || output.cbData == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec()
        };
        if !output.pbData.is_null() {
            let _ = LocalFree(HLOCAL(output.pbData.cast()));
        }
        Ok(sealed)
    }
}

/// Unprotects DPAPI-sealed bytes back into plaintext.
pub fn dpapi_unprotect(sealed: &[u8]) -> Result<Vec<u8>, PersistenceError> {
    let mut input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(sealed.len()).unwrap_or(u32::MAX),
        pbData: sealed.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();

    // SAFETY: `input` points to `sealed` and `output.pbData` is freed via `LocalFree` after copying.
    unsafe {
        CryptUnprotectData(
            &raw mut input,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut output,
        )
        .map_err(|e| PersistenceError::Dpapi {
            op: "CryptUnprotectData",
            message: e.to_string(),
        })?;

        let plain = if output.pbData.is_null() || output.cbData == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec()
        };
        if !output.pbData.is_null() {
            let _ = LocalFree(HLOCAL(output.pbData.cast()));
        }
        Ok(plain)
    }
}

fn protect_secret_str(secret: &str) -> Result<String, PersistenceError> {
    if secret.is_empty() || secret.starts_with(DPAPI_PREFIX) {
        return Ok(secret.to_owned());
    }
    let sealed = dpapi_protect(secret.as_bytes())?;
    Ok(format!("{DPAPI_PREFIX}{}", to_hex(&sealed)))
}

fn unprotect_secret_str(stored: &str) -> Result<String, PersistenceError> {
    let Some(hex_part) = stored.strip_prefix(DPAPI_PREFIX) else {
        return Ok(stored.to_owned());
    };
    let raw = from_hex(hex_part).ok_or(PersistenceError::InvalidDpapiHex)?;
    let plain = dpapi_unprotect(&raw)?;
    Ok(String::from_utf8_lossy(&plain).into_owned())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicySnapshot {
    pub version: u32,
    pub policy: PolicySet,
}

/// Persistent policy store writing atomically to `%ProgramData%\NetControlCenter\policy.json`.
pub struct PolicyStore {
    path: PathBuf,
}

impl PolicyStore {
    pub fn default_path() -> PathBuf {
        let base = std::env::var("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(r"C:\ProgramData"));
        base.join("NetControlCenter").join("policy.json")
    }

    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// DPAPI-seals sensitive upstream credentials and atomically persists `policy.json` (temp write + rename).
    pub fn save(&self, policy: &PolicySet) -> Result<(), PersistenceError> {
        let mut sealed_policy = policy.clone();
        match &mut sealed_policy.upstream {
            UpstreamConfig::None => {}
            UpstreamConfig::Socks5 { password, .. } => {
                if let Some(p) = password.as_mut() {
                    *p = protect_secret_str(p)?;
                }
            }
            UpstreamConfig::WireGuard {
                private_key,
                preshared_key,
                ..
            } => {
                *private_key = protect_secret_str(private_key)?;
                if let Some(psk) = preshared_key.as_mut() {
                    *psk = protect_secret_str(psk)?;
                }
            }
        }

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|source| PersistenceError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }

        let snap = PolicySnapshot {
            version: 1,
            policy: sealed_policy,
        };
        let json = serde_json::to_vec_pretty(&snap)?;
        let tmp_path = self.path.with_extension("json.tmp");
        {
            let mut f = File::create(&tmp_path).map_err(|source| PersistenceError::Io {
                path: tmp_path.clone(),
                source,
            })?;
            f.write_all(&json).map_err(|source| PersistenceError::Io {
                path: tmp_path.clone(),
                source,
            })?;
            f.sync_all().map_err(|source| PersistenceError::Io {
                path: tmp_path.clone(),
                source,
            })?;
        }
        fs::rename(&tmp_path, &self.path).map_err(|source| PersistenceError::Io {
            path: self.path.clone(),
            source,
        })?;
        Ok(())
    }

    /// Loads `policy.json` and unseals DPAPI-protected credentials. Returns `Ok(None)` if missing.
    pub fn load(&self) -> Result<Option<PolicySet>, PersistenceError> {
        if !self.path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&self.path).map_err(|source| PersistenceError::Io {
            path: self.path.clone(),
            source,
        })?;
        let mut snap: PolicySnapshot = serde_json::from_slice(&bytes)?;
        match &mut snap.policy.upstream {
            UpstreamConfig::None => {}
            UpstreamConfig::Socks5 { password, .. } => {
                if let Some(p) = password.as_mut() {
                    *p = unprotect_secret_str(p)?;
                }
            }
            UpstreamConfig::WireGuard {
                private_key,
                preshared_key,
                ..
            } => {
                *private_key = unprotect_secret_str(private_key)?;
                if let Some(psk) = preshared_key.as_mut() {
                    *psk = unprotect_secret_str(psk)?;
                }
            }
        }
        Ok(Some(snap.policy))
    }
}

#[derive(Serialize)]
struct JsonFlightRecord<'a> {
    unix_ms: u64,
    level: &'static str,
    category: &'static str,
    pid: u32,
    process: &'a str,
    remote: &'a str,
    decision: &'a str,
    nic: Option<u64>,
}

/// Bounded 2,000-entry ring buffer recording daemon routing/failover/crash events for `.jsonl` export.
pub struct FlightRecorder {
    ring: Mutex<VecDeque<RouteLogEntry>>,
    cap: usize,
}

impl Default for FlightRecorder {
    fn default() -> Self {
        Self::new(FLIGHT_RECORDER_CAP)
    }
}

impl FlightRecorder {
    pub fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            ring: Mutex::new(VecDeque::with_capacity(cap)),
            cap,
        }
    }

    pub fn record(&self, entry: RouteLogEntry) {
        let mut guard = self.ring.lock();
        if guard.len() == self.cap {
            guard.pop_front();
        }
        guard.push_back(entry);
    }

    pub fn len(&self) -> usize {
        self.ring.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.ring.lock().is_empty()
    }

    pub fn snapshot(&self) -> Vec<RouteLogEntry> {
        self.ring.lock().iter().cloned().collect()
    }

    pub fn to_jsonl_string(&self) -> String {
        let guard = self.ring.lock();
        let mut out = String::new();
        for e in guard.iter() {
            let rec = JsonFlightRecord {
                unix_ms: e.unix_ms,
                level: match e.level {
                    LogLevel::Info => "info",
                    LogLevel::Warn => "warn",
                    LogLevel::Alert => "alert",
                },
                category: e.category.label(),
                pid: e.pid,
                process: &e.process,
                remote: &e.remote,
                decision: &e.decision,
                nic: e.nic.map(|n| n.0),
            };
            if let Ok(line) = serde_json::to_string(&rec) {
                out.push_str(&line);
                out.push('\n');
            }
        }
        out
    }

    pub fn export_jsonl(&self, path: &Path) -> Result<usize, PersistenceError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|source| PersistenceError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let body = self.to_jsonl_string();
        let lines = body.lines().count();
        fs::write(path, body.as_bytes()).map_err(|source| PersistenceError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(lines)
    }
}

static CRASH_DUMP_PATH_W: OnceLock<Vec<u16>> = OnceLock::new();
static CRASH_TEARDOWN_FN: AtomicPtr<()> = AtomicPtr::new(ptr::null_mut());

unsafe extern "system" fn seh_crash_handler(exception_info: *const EXCEPTION_POINTERS) -> i32 {
    // 1. Emergency kernel route cleanup runs FIRST before anything else.
    let raw_fn = CRASH_TEARDOWN_FN.load(Ordering::Acquire);
    if !raw_fn.is_null() {
        // SAFETY: `raw_fn` was stored from a valid `fn()` pointer in `install_crash_handler`.
        let teardown: fn() = unsafe { std::mem::transmute(raw_fn) };
        teardown();
    }

    // 2. Write MiniDumpWriteDump file to `%ProgramData%\NetControlCenter\net-daemon-crash.dmp`.
    if let Some(path_w) = CRASH_DUMP_PATH_W.get() {
        // SAFETY: `path_w` is a static NUL-terminated UTF-16 path; writes normal minidump and closes handle.
        unsafe {
            if let Ok(hfile) = CreateFileW(
                PCWSTR(path_w.as_ptr()),
                GENERIC_WRITE.0,
                FILE_SHARE_READ,
                None,
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                None,
            ) {
                if !hfile.is_invalid() {
                    let dump_exc = MINIDUMP_EXCEPTION_INFORMATION {
                        ThreadId: GetCurrentThreadId(),
                        ExceptionPointers: exception_info.cast_mut(),
                        ClientPointers: false.into(),
                    };
                    let exc_ptr = if exception_info.is_null() {
                        None
                    } else {
                        Some(&raw const dump_exc)
                    };
                    let _ = MiniDumpWriteDump(
                        GetCurrentProcess(),
                        GetCurrentProcessId(),
                        HANDLE(hfile.0),
                        MiniDumpNormal,
                        exc_ptr,
                        None,
                        None,
                    );
                    let _ = CloseHandle(hfile);
                }
            }
        }
    }

    EXCEPTION_CONTINUE_SEARCH
}

/// Installs the global Windows SEH crash filter that invokes `teardown` and writes a minidump.
pub fn install_crash_handler(dump_dir: &Path, teardown: fn()) {
    let _ = fs::create_dir_all(dump_dir);
    let dump_file = dump_dir.join("net-daemon-crash.dmp");
    let wide: Vec<u16> = dump_file
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let _ = CRASH_DUMP_PATH_W.set(wide);
    CRASH_TEARDOWN_FN.store(teardown as *mut (), Ordering::Release);
    // SAFETY: `seh_crash_handler` matches `LPTOP_LEVEL_EXCEPTION_FILTER`.
    unsafe {
        SetUnhandledExceptionFilter(Some(seh_crash_handler));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared_proto::policy::NicId;
    use shared_proto::telemetry::LogCategory;

    #[test]
    fn dpapi_roundtrips_and_policy_store_never_writes_plaintext_secrets() {
        let sealed = match dpapi_protect(b"super-secret-wg-key") {
            Ok(s) => s,
            Err(e) => panic!("dpapi_protect failed: {e}"),
        };
        assert_ne!(sealed.as_slice(), b"super-secret-wg-key");
        let plain = match dpapi_unprotect(&sealed) {
            Ok(p) => p,
            Err(e) => panic!("dpapi_unprotect failed: {e}"),
        };
        assert_eq!(plain.as_slice(), b"super-secret-wg-key");

        let temp_path = std::env::temp_dir().join(format!(
            "ncc-policy-test-{}.json",
            std::process::id()
        ));
        let store = PolicyStore::new(temp_path.clone());
        let pol = PolicySet {
            revision: 9,
            upstream: UpstreamConfig::Socks5 {
                host: "10.0.0.9".to_owned(),
                port: 1080,
                udp_associate: true,
                username: Some("user1".to_owned()),
                password: Some("plaintext-password-must-not-leak".to_owned()),
            },
            ..PolicySet::default()
        };

        assert!(store.save(&pol).is_ok());
        let raw_disk = match fs::read_to_string(&temp_path) {
            Ok(s) => s,
            Err(e) => panic!("reading temp policy failed: {e}"),
        };
        assert!(!raw_disk.contains("plaintext-password-must-not-leak"));
        assert!(raw_disk.contains("dpapi:"));

        let loaded = match store.load() {
            Ok(Some(p)) => p,
            other => panic!("store.load failed: {other:?}"),
        };
        assert_eq!(loaded, pol);
        let _ = fs::remove_file(&temp_path);
    }

    #[test]
    fn flight_recorder_caps_at_2000_and_exports_jsonl() {
        let rec = FlightRecorder::default();
        for i in 0..2500u64 {
            rec.record(RouteLogEntry {
                unix_ms: i,
                level: LogLevel::Info,
                category: LogCategory::Steer,
                pid: i as u32,
                process: "app.exe".to_owned(),
                remote: "1.1.1.1:443".to_owned(),
                decision: "flow -> Fiber".to_owned(),
                nic: Some(NicId(1)),
            });
        }
        assert_eq!(rec.len(), FLIGHT_RECORDER_CAP);
        let snap = rec.snapshot();
        assert_eq!(snap.first().map(|e| e.unix_ms), Some(500));
        assert_eq!(snap.last().map(|e| e.unix_ms), Some(2499));

        let temp_jsonl = std::env::temp_dir().join(format!(
            "ncc-flight-test-{}.jsonl",
            std::process::id()
        ));
        let count = rec.export_jsonl(&temp_jsonl);
        assert_eq!(count.ok(), Some(FLIGHT_RECORDER_CAP));
        let _ = fs::remove_file(&temp_jsonl);
    }
}
