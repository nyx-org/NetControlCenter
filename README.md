# NetControlCenter

Windows Multi-WAN Network Control Center written in Rust: split-default Wintun Layer-3 interception, per-process & multi-WAN steering, dual-hop health probing with transparent failover, lock-free HTB RX/TX bandwidth shaping, WFP DNS/IPv6 leak guards, and an unprivileged `egui`/`wgpu` desktop dashboard.

---

## Architecture

NetControlCenter splits privileged packet processing from the desktop UI across four workspace crates:

- **`crates/net-daemon`** — Privileged Windows Service (`LocalSystem`) or interactive `--console` daemon:
  - **Wintun L3 Data Plane (`tun::adapter`):** Loads SHA-256-verified `wintun.dll` exclusively from the application directory (`LOAD_LIBRARY_SEARCH_APPLICATION_DIR`) and assigns static CGNAT IPv4 `100.64.250.2/30` (`RouteGuard` volatile `0.0.0.0/1`, `128.0.0.0/1` split-default routes + `/32` physical gateway bypass routes).
  - **WFP Guards (`tun::wfp_dns`):** Dynamic BFE WFP session (`FWPM_SESSION_FLAG_DYNAMIC`) that blocks external IPv4 UDP/TCP port `53` bypasses outside `net-daemon`, closes global unicast IPv6 (`2000::/3`) bypasses cleanly so Windows falls back to steered IPv4, and supports per-process `Bypass` filters. All WFP rules automatically disappear if the daemon handle closes.
  - **Multi-WAN Decision Engine (`engine::router`):** Four routing modes — `FailoverRecover` (priority rank, hysteresis, recovery cooldown & preemptive switchback, `TCP RST` flush), `WeightedLoadBalance` (`StickyIpHash`, `WeightedRoundRobin`, `LeastUtilized`), `CostLatencySmart` (with `AutoEco` avoiding metered adapters), and `BandwidthSpillover` (EWMA utilization + hold window).
  - **Userspace TCP Proxy & Stateful UDP NAT (`engine::stack`):** Terminates Wintun TCP flows in `smoltcp` with 512 KiB RX/TX buffers, binds physical egress sockets with `IP_UNICAST_IF` + explicit source IP (`egress::binder`), performs transparent in-flow TCP fallback on immediate local dead-NIC errors, and tracks stateful UDP NAT sessions (`512/PID` LRU + TTL reaper).
  - **Lock-Free HTB Shaper (`engine::htb_shaper`):** Enforces per-NIC and per-PID RX/TX caps while tracking real-time RX/TX byte rates and unmetered/metered process totals.
  - **Dual-Hop Prober (`probe::health`):** Concurrent gateway ICMP/TCP + WAN TCP probes, RFC 3550 jitter, rolling packet loss, and on-demand Bufferbloat latency-under-load diagnostics.
  - **Encrypted Persistence & Flight Recorder (`safety::persistence`):** Atomic `%ProgramData%\NetControlCenter\policy.json` with Windows DPAPI (`CryptProtectData`, `CRYPTPROTECT_LOCAL_MACHINE`) for SOCKS5 passwords and WireGuard keys, plus a bounded 2,000-event ring-buffer Flight Recorder.
- **`crates/net-ui`** — Unprivileged `egui`/`wgpu` desktop dashboard communicating over `\\.\pipe\NetControlCenter_IPC_v1` (supports `--mock` offline simulation mode).
- **`crates/net-watchdog`** — Minimalist (`< 3 MB` RSS target, zero async runtime) supervisor and SCM failure action (`--watch-pid`, `--spawn`, `--emergency-cleanup`) that purges lingering volatile Wintun split-default routes if the daemon crashes abnormally.
- **`crates/shared-proto`** — Length-prefixed `postcard` IPC frame codec and shared policy, inspector, and telemetry definitions.

---

## System Requirements

- **OS:** Windows 10 version 2004 / 20H1 (build `19041`+) or Windows 11, **64-bit (`x64` / `AMD64`)**.
- **Privileges:** Administrator privileges are required to install the Windows Service, open Wintun adapters, register dynamic WFP filters, and manage volatile Active-Store routes (`net-ui.exe` runs unprivileged as a normal desktop user).
- **Build Toolchain:** Rust `1.80+` (`rustup` MSVC toolchain on Windows).
- **Runtime Assets:**
  - `assets/wintun.dll` — Wintun `0.14.1` (`amd64`), copied alongside `net-daemon.exe` by `crates/net-daemon/build.rs` and verified against its pinned SHA-256 hash on startup.
  - `assets/JetBrainsMono-Regular.ttf` — Optional bundled UI monospace font (gracefully falls back to Windows `Consolas` if omitted).

---

## Building from Source

```powershell
# Verify compilation and lints (MSRV 1.80+)
cargo clippy --workspace --all-targets -- -D warnings

# Run unit tests (live OS route/WFP/Wintun tests are #[ignore] by default)
cargo test --workspace

# Build optimized release binaries (staged into target\release\)
cargo build --workspace --release
```

`crates/net-daemon/build.rs` automatically copies `assets/wintun.dll` into `target/debug` or `target/release` next to `net-daemon.exe`.

---

## Installation & Usage

### 1. Install as a Windows Service (Recommended)

Run an elevated PowerShell prompt from the repository root after building `--release`:

```powershell
# Deploy to "$env:ProgramFiles\NetControlCenter" and register NetControlCenterDaemon service
.\scripts\install-service.ps1

# Optional: enable Automatic startup on boot
.\scripts\install-service.ps1 -AutoStart
```

`install-service.ps1`:
1. Verifies x64 (`AMD64`) architecture and checks release artifacts (`net-daemon.exe`, `net-watchdog.exe`, `net-ui.exe`, `wintun.dll`).
2. Copies files to `$env:ProgramFiles\NetControlCenter` and verifies `wintun.dll` integrity via `net-daemon.exe --check-wintun`.
3. Adds an outbound Windows Firewall allow rule for `net-daemon.exe`.
4. Registers `NetControlCenterDaemon` and configures `net-watchdog.exe --emergency-cleanup` as the Service Control Manager (SCM) crash-recovery action.

Launch the desktop UI (auto-starts the service if needed, or launches elevated `--console` fallback when running directly from `target\release`):

```powershell
.\scripts\NetControlCenter.cmd
```

To run the standalone UI in simulated offline `--mock` mode without the daemon:

```powershell
.\target\release\net-ui.exe --mock
```

### 2. Uninstall Service & Emergency Route Cleanup

From an elevated PowerShell prompt:

```powershell
# Stop & remove NetControlCenterDaemon, remove firewall rule, and run emergency route cleanup
.\scripts\uninstall-service.ps1

# Also delete deployed binaries from "$env:ProgramFiles\NetControlCenter"
.\scripts\uninstall-service.ps1 -RemoveFiles
```

### 3. CLI Utilities

`net-daemon.exe` supports:
- `--console` — Interactive foreground console mode (Ctrl+C tears down Wintun, WFP, and routes).
- `--service` — Windows Service Control Manager entrypoint (`NetControlCenterDaemon`).
- `--check-wintun` — Verifies `wintun.dll` SHA-256 alongside `net-daemon.exe`.
- `--list-adapters` — Lists discovered Windows adapters, IPv4 addresses, gateways, and virtual/physical classification.
- `--dump-flight-recorder <path>` — Exports the last 2,000 structured routing/failover events from the running daemon to JSONL.

`net-watchdog.exe` supports:
- `--emergency-cleanup` — Scans IPv4 forward entries and removes volatile `0.0.0.0/1` and `128.0.0.0/1` routes bound to non-physical/Wintun interfaces.
- `--watch-pid <PID>` / `--spawn [path]` — Monitors daemon process exit and cleans up volatile routes on abnormal termination.

### 4. Continuous Failover Testing

While connected in `FailoverRecover` mode, run:

```powershell
.\scripts\Watch-Failover.ps1
```

This polls `https://cloudflare.com/cdn-cgi/trace` using Windows built-in `curl.exe` every second and reports latency and active outbound public IP transitions across adapter failovers/recoveries.

---

## Security & Safety Model

- **Zero Persistent Registry Mutations:** `RouteGuard` only creates volatile Active-Store routes (`ValidLifetime = u32::MAX` without persistent store commits) and never alters physical adapter DNS or registry default gateway settings.
- **Dynamic WFP Filtering:** All WFP sublayers and filters live under `FWPM_SESSION_FLAG_DYNAMIC`; Windows BFE automatically destroys every filter if `net-daemon` closes or crashes.
- **Multi-Layer Crash Cleanup:** Covered by RAII `Drop` guards, `SetUnhandledExceptionFilter` SEH crash teardown + minidump (`%ProgramData%\NetControlCenter\net-daemon-crash.dmp`), SCM failure actions, and `net-watchdog.exe`.
- **Safe DLL Loading:** `wintun.dll` is SHA-256 verified and loaded strictly with `LOAD_LIBRARY_SEARCH_APPLICATION_DIR`.
- **Least-Privilege IPC:** Named Pipe `\\.\pipe\NetControlCenter_IPC_v1` uses an explicit SDDL (`D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)`) so unprivileged UI sessions can control policy without elevating the GUI process, while secrets in `policy.json` are DPAPI-sealed.

---

## License & Third-Party Notices

This workspace's Rust source code and scripts are licensed under the [MIT License](LICENSE).
See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for license terms covering bundled assets (`assets/wintun.dll` under GPL-2.0 / WireGuard LLC terms and `assets/JetBrainsMono-Regular.ttf` under SIL OFL 1.1) and crate dependencies.
