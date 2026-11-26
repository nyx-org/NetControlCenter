# Third-Party Notices

This repository redistributes or links the following third-party components and assets under their respective licenses.

---

## 1. Wintun (`assets/wintun.dll`)

- **Component:** Wintun 0.14.1 (`amd64` / x64 prebuilt Windows driver & library)
- **Copyright:** WireGuard LLC
- **Website & Source Code:** https://www.wintun.net/ · https://git.zx2c4.com/wintun
- **License:** GNU General Public License version 2 (GPL-2.0) for Wintun itself; prebuilt `wintun.dll` includes signed Wintun driver distribution terms provided by WireGuard LLC.
- **Verification:** `net-daemon` verifies the SHA-256 digest of `wintun.dll` (`e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`) before loading it exclusively from the application directory (`LOAD_LIBRARY_SEARCH_APPLICATION_DIR`). `wintun.dll` is loaded as an external prebuilt shared library at runtime rather than statically linked into the Rust binaries.

---

## 2. JetBrains Mono (`assets/JetBrainsMono-Regular.ttf`)

- **Component:** JetBrains Mono monospace font
- **Copyright:** JetBrains s.r.o.
- **Website & Source Code:** https://www.jetbrains.com/lp/mono/ · https://github.com/JetBrains/JetBrainsMono
- **License:** SIL Open Font License 1.1 (OFL-1.1)

---

## 3. Rust Workspace Dependencies

All Cargo dependencies resolved in `Cargo.lock` use permissive open-source licenses compatible with MIT distribution (predominantly `MIT`, `Apache-2.0`, `Unicode-3.0`, `BSD-2-Clause`, `BSD-3-Clause`, `Zlib`, `ISC`, `BSL-1.0`, `0BSD`, `CC0-1.0`, `Unlicense`, and `r-efi` under `MIT OR Apache-2.0 OR LGPL-2.1-or-later`). Run `cargo metadata` or inspect `Cargo.lock` for the complete dependency graph.
