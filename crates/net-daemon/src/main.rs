//! NetControlCenter privileged core daemon binary (`--console`, `--service`, diagnostics).
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::todo,
    clippy::unimplemented
)]

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use net_daemon::inspector::host_adapters::discover_host_adapters;
use net_daemon::ipc_server::{self, DaemonState};
use net_daemon::safety::persistence::{install_crash_handler, PolicyStore};
use net_daemon::tun::adapter::{verify_wintun_sha256, EXPECTED_WINTUN_SHA256};
use shared_proto::codec::{encode_frame, FrameDecoder, FrameFlags};
use shared_proto::message::{Request, Response};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::ClientOptions;
use windows::core::PCWSTR;
use windows::Win32::Foundation::NO_ERROR;
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_STOP, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_TABLE_ENTRYW,
    SERVICE_WIN32_OWN_PROCESS,
};

static GLOBAL_DAEMON_STATE: OnceLock<Arc<DaemonState>> = OnceLock::new();
static SERVICE_STOP_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();

fn app_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn exe_path() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("net-daemon.exe"))
}

fn crash_emergency_teardown() {
    if let Some(state) = GLOBAL_DAEMON_STATE.get() {
        state.emergency_sync_teardown();
    }
}

fn build_state() -> Arc<DaemonState> {
    let store_path = PolicyStore::default_path();
    let dump_dir = store_path
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(app_dir);
    let state = DaemonState::new(app_dir(), exe_path(), PolicyStore::new(store_path));
    let _ = GLOBAL_DAEMON_STATE.set(Arc::clone(&state));
    install_crash_handler(&dump_dir, crash_emergency_teardown);
    state
}

fn spawn_watchdog_if_present() -> Option<std::process::Child> {
    let watchdog = app_dir().join("net-watchdog.exe");
    if !watchdog.exists() {
        return None;
    }
    let pid = std::process::id().to_string();
    Command::new(watchdog)
        .args(["--watch-pid", &pid])
        .spawn()
        .ok()
}

fn run_console_mode() {
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("net-daemon-rt")
        .build()
    else {
        eprintln!("net-daemon: failed to create Tokio runtime");
        std::process::exit(1);
    };

    let state = build_state();
    let shutdown = Arc::new(AtomicBool::new(false));
    let mut watchdog = spawn_watchdog_if_present();

    println!(
        "net-daemon console mode listening on {} (Ctrl+C to exit cleanly)",
        net_daemon::PIPE_NAME
    );

    rt.block_on(async {
        let srv_state = Arc::clone(&state);
        let srv_stop = Arc::clone(&shutdown);
        let server_task = tokio::spawn(async move {
            if let Err(err) = ipc_server::serve(srv_state, srv_stop).await {
                eprintln!("net-daemon IPC server error: {err}");
            }
        });

        let _ = tokio::signal::ctrl_c().await;
        println!("net-daemon: Ctrl+C received; tearing down routes, WFP, and Wintun...");
        shutdown.store(true, Ordering::Release);
        state.disconnect_data_plane(false).await;
        let _ = server_task.await;
    });

    if let Some(mut child) = watchdog.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn report_service_status(handle: SERVICE_STATUS_HANDLE, state: SERVICE_STATUS_CURRENT_STATE, exit_code: u32) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP
        } else {
            0
        },
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 2_000,
    };
    // SAFETY: `handle` is an active SCM `SERVICE_STATUS_HANDLE` and `status` lives across the call.
    unsafe {
        let _ = SetServiceStatus(handle, &raw const status);
    }
}

unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    if control == SERVICE_CONTROL_STOP {
        if let Some(stop) = SERVICE_STOP_FLAG.get() {
            stop.store(true, Ordering::Release);
        }
        if let Some(state) = GLOBAL_DAEMON_STATE.get() {
            state.emergency_sync_teardown();
        }
    }
    NO_ERROR.0
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows::core::PWSTR) {
    let name: Vec<u16> = "NetControlCenterDaemon\0".encode_utf16().collect();
    // SAFETY: registers the SCM control handler for `NetControlCenterDaemon`.
    let Ok(handle) =
        (unsafe { RegisterServiceCtrlHandlerExW(PCWSTR(name.as_ptr()), Some(service_ctrl_handler), None) })
    else {
        return;
    };
    report_service_status(handle, SERVICE_START_PENDING, 0);

    let stop = Arc::new(AtomicBool::new(false));
    let _ = SERVICE_STOP_FLAG.set(Arc::clone(&stop));
    let state = build_state();
    let mut watchdog = spawn_watchdog_if_present();

    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("net-daemon-svc")
        .build()
    else {
        report_service_status(handle, windows::Win32::System::Services::SERVICE_STOPPED, 1);
        return;
    };

    report_service_status(handle, SERVICE_RUNNING, 0);
    rt.block_on(async {
        let _ = ipc_server::serve(Arc::clone(&state), Arc::clone(&stop)).await;
        state.disconnect_data_plane(false).await;
    });

    if let Some(mut child) = watchdog.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
    report_service_status(handle, windows::Win32::System::Services::SERVICE_STOPPED, 0);
}

fn run_service_mode() {
    let mut svc_name: Vec<u16> = "NetControlCenterDaemon\0".encode_utf16().collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: windows::core::PWSTR(svc_name.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: `table` is null-terminated by `SERVICE_TABLE_ENTRYW::default()` and `svc_name` outlives the call.
    if let Err(err) = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } {
        eprintln!("net-daemon: StartServiceCtrlDispatcherW failed ({err}); try --console for interactive execution");
        std::process::exit(1);
    }
}

fn dump_live_flight_recorder(out_path: &Path) -> Result<usize, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to start tokio runtime: {e}"))?;

    rt.block_on(async {
        let mut client = ClientOptions::new()
            .open(net_daemon::PIPE_NAME)
            .map_err(|e| format!("failed to connect to {}: {e}", net_daemon::PIPE_NAME))?;
        let req_frame = encode_frame(FrameFlags::default(), &Request::DumpFlightRecorder)
            .map_err(|e| format!("frame encode error: {e}"))?;
        client
            .write_all(&req_frame)
            .await
            .map_err(|e| format!("pipe write error: {e}"))?;

        let mut dec = FrameDecoder::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = client
                .read(&mut buf)
                .await
                .map_err(|e| format!("pipe read error: {e}"))?;
            if n == 0 {
                return Err("pipe closed before Response::FlightRecorder".to_owned());
            }
            dec.feed(&buf[..n]);
            while let Some((resp, _flags)) = dec
                .try_next::<Response>()
                .map_err(|e| format!("frame decode error: {e}"))?
            {
                match resp {
                    Response::FlightRecorder { count, jsonl } => {
                        if let Some(parent) = out_path.parent() {
                            if !parent.as_os_str().is_empty() {
                                let _ = std::fs::create_dir_all(parent);
                            }
                        }
                        std::fs::write(out_path, jsonl.as_bytes())
                            .map_err(|e| format!("failed to write {}: {e}", out_path.display()))?;
                        return Ok(count);
                    }
                    Response::Error { code, message } => {
                        return Err(format!("daemon returned E{code}: {message}"));
                    }
                    _ => {}
                }
            }
        }
    })
}

fn main() {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("--check-wintun") => {
            let dll = app_dir().join("wintun.dll");
            match verify_wintun_sha256(&dll) {
                Ok(hash) => println!("wintun.dll verified at {}: {hash}", dll.display()),
                Err(err) => {
                    eprintln!(
                        "wintun.dll verification failed (expected {EXPECTED_WINTUN_SHA256}): {err}"
                    );
                    std::process::exit(1);
                }
            }
        }
        Some("--list-adapters") => match discover_host_adapters() {
            Ok(adapters) => {
                for a in adapters {
                    println!(
                        "if={} up={} virtual={} kind='{}' name='{}' ip={} gw={} speed={}Mbps",
                        a.if_index,
                        a.is_up,
                        a.is_virtual,
                        a.kind_label,
                        a.windows_friendly_name,
                        a.ipv4_string(),
                        a.gateway_string(),
                        a.link_speed_mbps
                    );
                }
            }
            Err(err) => {
                eprintln!("adapter discovery failed: {err}");
                std::process::exit(1);
            }
        },
        Some("--dump-flight-recorder") => {
            let out = args
                .next()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("flight-recorder.jsonl"));
            match dump_live_flight_recorder(&out) {
                Ok(n) => println!(
                    "exported {n} live events from {} to {}",
                    net_daemon::PIPE_NAME,
                    out.display()
                ),
                Err(ipc_err) => {
                    eprintln!("live IPC dump unavailable ({ipc_err}); falling back to empty local recorder");
                    let state = build_state();
                    match state.dump_flight_recorder(&out) {
                        Ok(n) => println!("exported {n} events to {}", out.display()),
                        Err(err) => {
                            eprintln!("export failed: {err}");
                            std::process::exit(1);
                        }
                    }
                }
            }
        }
        Some("--service") => run_service_mode(),
        Some("--console") | None => run_console_mode(),
        Some(other) => {
            eprintln!("unknown flag '{other}'. Usage: net-daemon [--console | --service | --check-wintun | --list-adapters | --dump-flight-recorder <path>]");
            std::process::exit(2);
        }
    }
}
