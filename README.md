<p align="center">
  <img src="assets/logo-mark.png" width="160" alt="Orion logo">
</p>

<h1 align="center">Orion Injector</h1>

<p align="center">
  Lightweight command-line injector for the Orion executor: patches the Roblox Windows client and loads <code>Module.dll</code> through the Windows thread pool.
</p>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Windows%20x64-0078D4">
  <img alt="C++" src="https://img.shields.io/badge/C%2B%2B-20-00599C">
  <img alt="Toolset" src="https://img.shields.io/badge/MSVC-v143-68217A">
  <img alt="Status" src="https://img.shields.io/badge/status-active-brightgreen">
</p>

> **Injector version:** `1.2`
> **Target client:** `0.751.0.7511605` (`version-52ce6b53b208434f`)
> **Repository:** [Orion-Executor/Injector](https://github.com/Orion-Executor/Injector)

---

## Related Repositories

| Repository | Role |
| --- | --- |
| [Orion-Executor/Injector](https://github.com/Orion-Executor/Injector) | This repository: the `Orion.exe` injector, client patch set and thread-pool loader. |
| [Orion-Executor/Module](https://github.com/Orion-Executor/Module) | The native `Module.dll` runtime, Luau API, overlay UI and diagnostics server. |
| [Orion-Executor/Emulator](https://github.com/Orion-Executor/Emulator) | The `RobloxPlayerBeta.dll` emulator alternative for loading `Module.dll`. |

---

## Table of Contents

- [Related Repositories](#related-repositories)
- [Overview](#overview)
- [Features](#features)
- [How It Works](#how-it-works)
- [Requirements](#requirements)
- [Usage](#usage)
- [Command Line](#command-line)
- [Patch Set](#patch-set)
- [Build](#build)
- [Release Assets](#release-assets)
- [Repository Layout](#repository-layout)
- [Troubleshooting](#troubleshooting)
- [Security and Responsible Use](#security-and-responsible-use)
- [Credits](#credits)

---

## Overview

**Orion Injector** is the standalone loader for [Orion Module](https://github.com/Orion-Executor/Module). It attaches to a running stock Roblox Windows x64 client (`RobloxPlayerBeta.exe`), applies the client patch set, remaps the `.byfron` section, and loads `Module.dll` without creating a new visible thread.

After `Module.dll` is mapped, the injector calls its exported `orion_emu_attach` entry point so the module starts its runtime thread even when no Orion emulator is present. The module's emulator bridge stays optional; it connects automatically when the client is launched through the Orion Emulator instead.

The injector is intentionally small and dependency-free: it is a single native executable built with the Windows SDK and MSVC.

---

## Features

- **Automatic process discovery** for `RobloxPlayerBeta.exe`, with optional explicit PID.
- **Client patch pipeline** with 90 patch locations across 13 groups, applied in randomized order while the target's threads are suspended.
- **`.byfron` section remap** so the on-disk client image and in-memory image no longer match.
- **External scanner hooks** prepared before touching the game process.
- **Thread-pool injection** using `NtQueryInformationProcess` handle snapshotting, `IoCompletion` lookup and `NtSetIoCompletion`, avoiding a classic `CreateRemoteThread` call.
- **Dedicated task allocation** for the thread-pool task block so game/module heap reuse cannot corrupt the callback.
- **Direct module startup** by invoking `orion_emu_attach(nullptr)` in the target process.
- **Interactive console UI**: mouse-clickable buttons (`Refresh`, `Browse…`, `Clear`, `INJECT`), editable DLL name/path field, hover highlighting, spinner and live progress logs.
- **DLL picker**: type any DLL name or full path, paste with `Ctrl+V`, or pick a file with the Windows Open File dialog.
- **Keyboard controls**: `TAB` switches focus, `ENTER` injects, `F5`/`Ctrl+R` refreshes the target, `ESC` exits.
- **Background injection**: injection runs on a worker thread while the UI stays responsive with animated progress and clear success/error status.
- **Clean console output** with the ORION gradient header, green/yellow/red status rows, UTF-8 output and ANSI colors when a console is attached.
- **Non-interactive friendly**: the classic command-line mode remains active when arguments are passed or output is redirected.
- **Optional module path** so different `Module.dll` builds can be tested without replacing the default next to `Orion.exe`.

---

## How It Works

1. **Resolve the target** — finds `RobloxPlayerBeta.exe` by name (or uses the PID passed as the first argument).
2. **Open the process** — requests the access needed for memory reads, thread suspension and injection.
3. **Locate `RobloxPlayerBeta.dll`** — resolves the game module base inside the target process.
4. **Prepare external scanner hooks** — installs the external-check hooks before modifying the client.
5. **Suspend threads** — pauses the target while patches are written.
6. **Remap `.byfron`** — replaces the section's memory copy so file integrity checks no longer see the original bytes.
7. **Apply patches** — writes all patch groups in randomized order and reports `<applied>/<total>` in the console.
8. **Resume threads** — lets the client continue running with the patched code.
9. **Inject the loader stub** — allocates a loader stub and `inject_context` in the target and queues the stub through a duplicated `IoCompletion` handle with `NtSetIoCompletion`.
10. **Load `Module.dll`** — the stub calls `LoadLibraryA` on the resolved `Module.dll` path and the injector waits for the module to appear in the process.
11. **Start the module** — if `Module.dll` exports `orion_emu_attach`, the injector queues a tiny stub that calls `orion_emu_attach(nullptr)` through the same thread-pool mechanism. The module starts its main thread with the emulator bridge left unattached.
12. **Report status** — prints the patch count and module name, then waits for a key when interactive.

The injection task block is allocated with its own `VirtualAllocEx` call in `thread_pool.cpp`; older heap-scanning approaches could let the game or module reuse that memory and corrupt the queued callback.

---

## Requirements

- Windows 10 or Windows 11, x64.
- A running Roblox Windows client matching the supported version (`0.751.0.7511605` / `version-52ce6b53b208434f`).
- Administrator privileges (the injector opens the Roblox process with broad access).
- `Module.dll` from the matching [Orion Module release](https://github.com/Orion-Executor/Module/releases) placed next to `Orion.exe` (or passed as the second argument).
- To build: Visual Studio 2022 or newer with the **Desktop development with C++** workload and the MSVC v143 toolset (the project includes a v143 Release configuration and a v145 Debug configuration).

---

## Usage

1. Download the latest [Orion Injector release](https://github.com/Orion-Executor/Injector/releases).
2. Download the matching `Module.dll` from [Orion Module releases](https://github.com/Orion-Executor/Module/releases).
3. Put `Orion.exe` and `Module.dll` in the same folder.
4. Start Roblox and join (or open) the game.
5. Run `Orion.exe` as administrator:

```powershell
.\Orion.exe
```

6. Wait for the status rows:

```text
  ORION
  ─────────────────────────────

  ✓  Process   RobloxPlayerBeta (12345)
  ✓  Patches   90/90
  ✓  Module    Module.dll

  Press any key to exit
```

The module's own runtime hooks the script scheduler after the game's DataModel is ready. If the game was already open, the module initializes on the next available scheduler step.

> **Note:** The injector reads `Module.dll` from the current working directory. Run `Orion.exe` from the folder that contains the DLL, or pass the full path as the second argument.

---

## Command Line

```text
Orion.exe [pid] [module_dll]
```

| Argument | Description |
| --- | --- |
| `pid` | Optional. Target `RobloxPlayerBeta.exe` PID. If omitted, the injector finds the first matching process by name. |
| `module_dll` | Optional. Module DLL file name or relative path. Default: `Module.dll`. |

Examples:

```powershell
# Auto-detect Roblox and inject .\Module.dll
.\Orion.exe

# Target a specific process
.\Orion.exe 12345

# Use a different module build
.\Orion.exe 12345 .\Module-test.dll
```

---

## Patch Set

All patches live in [`src/patches.h`](src/patches.h). The current set contains **90 patch locations** in **13 groups**:

| Group | Purpose | Locations |
| --- | --- | --- |
| `cfg` | Control Flow Guard | 1 |
| `remap_patch` | Remap check | 1 |
| `external_check` | `NtCreateThreadEx` external checks | 2 |
| `dll_intercept` | `LoadLibrary` intercept | 1 |
| `dll_sig_check` | DLL signature check | 1 |
| `nt_section_block` | `NtSection` block | 1 |
| `whitelist_check` | Whitelist check | 1 |
| `console_check` | Console check | 1 |
| `yara_caller` | YARA caller | 1 |
| `process_scan` | Process scan | 1 |
| `trampolines_check` | Trampoline integrity check | 1 |
| `nop_6bytes` | Integrity checks | 12 |
| `jmp_short_eb` | Static checks | 66 |
| **Total** |  | **90** |

Patch RVAs target the supported Roblox client version. Running the injector against a different Roblox build will report fewer than `90/90` patches; update the RVAs in `patches.h` for the new client version instead of forcing an inject.

Patch credits: **leaf** (see the comment at the top of `src/patches.h`).

---

## Build

### Visual Studio

1. Open `Integ.slnx` (or `src/Integ.vcxproj`).
2. Select **Release | x64**.
3. Build the project.

### MSBuild CLI

```powershell
msbuild src\Integ.vcxproj /p:Configuration=Release /p:Platform=x64 /m /nologo /v:minimal
```

Build output:

```text
build\Release\Orion.exe
```

The project file is named `Integ.vcxproj` for historical reasons; the output target is `Orion`.

---

## Release Assets

Each GitHub release provides:

| Asset | Description |
| --- | --- |
| `Orion.exe` | Standalone release executable. |
| `Orion-Injector-v<version>-x64.zip` | Archive containing `Orion.exe` and this README. |
| `SHA256SUMS.txt` | SHA-256 hashes for the release assets. |

`Module.dll` is distributed separately through [Orion Module releases](https://github.com/Orion-Executor/Module/releases).

---

## Repository Layout

```text
Injector/
├── Integ.slnx                 Visual Studio solution
├── assets/
│   └── logo-mark.png          README logo
└── src/
    ├── Integ.vcxproj          Project file (target name: Orion)
    ├── main.cpp               Console UI and injection orchestration
    ├── inject.cpp/.h          Loader stub, context and orion_emu_attach call
    ├── thread_pool.cpp/.h     IoCompletion lookup and NtSetIoCompletion dispatch
    ├── process.cpp/.h         Process, module and remote export resolution
    ├── memory.cpp/.h          PE parsing, patch writing and .byfron remap
    ├── shellcode.cpp/.h       Function copying, rebasing and thread suspension
    ├── external.cpp/.h        External scanner hooks
    ├── ntdll.h                Native NT types and prototypes
    └── patches.h              90-location patch table
```

---

## Troubleshooting

| Problem | Likely cause / solution |
| --- | --- |
| `Roblox is not running` | Start Roblox first, or pass the correct PID. Make sure the process name is `RobloxPlayerBeta.exe`. |
| `Could not open Roblox process` | Run `Orion.exe` as administrator. |
| `RobloxPlayerBeta.dll not found` | Roblox has not finished loading the game/module, or the process is not the actual game process. Wait until the game window is loaded and retry. |
| `Could not inject Module.dll` | `Module.dll` is missing next to `Orion.exe`, the path is wrong, or the process is not compatible. Place `Module.dll` beside `Orion.exe` or pass the full path. |
| `Patches  <90/90` | The Roblox client version does not match the patch set in `src/patches.h`. Use the supported client or update the RVAs. |
| Injection succeeds but no menu/scripts work | `Module.dll` version and client version must match. Check the module's `Logs.log` next to `Module.dll` and the Orion Module release notes. |

---

## Security and Responsible Use

This project modifies the memory of a running Roblox client. Use it only in environments where you are authorized to do so, and only with accounts and machines you own or have permission to test. The patch set is tied to a specific client build and may break on updates. The authors do not guarantee compatibility with anti-cheat updates, third-party modifications, or modified game clients.

---

## Credits

- **leaf** — Roblox client patch offsets used in `src/patches.h`.
- **Orion Executor** contributors and community. 
