# Architecture v1.0 — THERMION Flashing Tool
2026-12-25 | Design only | Windows 11 x64 | C++23 (compiler support to be qualified)

## Scope and decisions
69 selected features, F001–F072 with F025/F066/F072 excluded. [Machine-readable graph and trace](ARCHITECTURE.json) is authoritative for ownership and dependencies; [recovery contract](RECOVERY-CONTRACT.md), [verification plan](VERIFICATION.md) and [project state](../PROJECT-STATE.md) govern implementation. No firmware or hardware work authorized by this design. No reference implementation copied. Use public Espressif/Microsoft contracts and review licenses before admitting dependencies. The separately maintained THERMION firmware is not a build dependency; [Agent 03 research](https://github.com/decopa-eng/THERMION/blob/7ae33ab2ad79283bd98d3b26ef651b67a1abf424/research/agent03/CONSOLIDATED-RESEARCH.md) is analyst evidence, not an executable or approved board profile.

## Composition and ownership
- **M01 core** (production): Typed result, checked integers, cancellation, limits, clocks; no device or UI access. Depends on: none.
- **M02 platform** (production): Windows handles, ACL files, atomic journal storage, CNG hashes; no domain policy. Depends on: M01.
- **M03 device_discovery** (production): Passive SetupAPI enumeration, stable identity candidates and hotplug events. Depends on: M01, M02.
- **M04 serial_transport** (production): Exclusive overlapped COM I/O; cancellation, bounded reads, explicit line control. Depends on: M01, M02.
- **M05 image_inspector** (production): Bounded ESP image, partition and segment parser; metadata only; no device I/O. Depends on: M01.
- **M06 package_intake** (production): Bounded import, immutable local staging and manifest/digest validation; no device I/O. Depends on: M01, M02, M05.
- **M07 flash_protocol** (production): Typed read and privileged mutation interfaces, ROM/stub capability providers; internal transport only. Depends on: M01, M04.
- **M08 device_session** (production): Single device lease, connection identity/generation, read-only operations and controlled reset capability. Depends on: M01, M03, M04, M07.
- **M09 compatibility_policy** (production): Board/security profile, package trust and thermal-isolation gate evaluation; no transport. Depends on: M01, M05.
- **M10 recovery_planner** (production): Pure sector-level plan, dependency/order, retained data and erase footprint, dry run. Depends on: M01, M05, M09.
- **M11 backup_vault** (production): Restricted local backup, exact identity/geometry, durable completion and compare; read-only session. Depends on: M01, M02, M08, M05.
- **M12 verification** (production): Read-back digest/bytes, region and sector postconditions; read-only session. Depends on: M01, M02, M05, M08.
- **M13 operation_journal** (production): Bounded crash-consistent state and checkpoint receipts; never auto-resume writes. Depends on: M01, M02.
- **M14 flash_executor** (production): SOLE flash mutation capability holder; consume immutable authorized plan, bounded retry, reconcile readback. Depends on: M01, M07, M08, M09, M10, M12, M13.
- **M15 diagnostics** (production): Offline metadata/compare, bounded read-only serial monitor, diagnostic log parser; no command injection. Depends on: M01, M05, M08, M11.
- **M16 reporting** (production): Redacted immutable event projection, local history and report export. Depends on: M01, M02, M13.
- **M17 workflow** (production): Coordinates intake, explicit user authorization, backup, execution, verification, recovery and reset gates. Depends on: M01, M03, M06, M08, M09, M10, M11, M12, M13, M14, M15, M16.
- **M18 presentation** (production): Typed view model, TR/EN resources, accessibility, Basic/Expert, original theme; no device access. Depends on: M01, M17.
- **M19 win32_ui** (production): Win32/Direct2D/DirectWrite, OLE file drop, native accessibility and bounded UI event queue. Depends on: M01, M02, M18.
- **M20 composition** (production): Static dependency wiring, startup/self-test, platform entry; no direct raw flash use. Depends on: M01, M02, M03, M04, M05, M06, M07, M08, M09, M10, M11, M12, M13, M14, M15, M16, M17, M18, M19.
- **T01 simulation** (test-only): Host fake serial/device, flash model, clock and failures; test-only. Depends on: M01, M04, M07, M08.
- **T02 verification_harness** (test-only): Contract, mutation, scenario, integration and resource benchmark tests; test-only. Depends on: M01, M05, M06, M09, M10, M11, M12, M13, M14, M15, M16, M17, M18, T01.
Dependencies are directed consumer → provider, acyclic; public typed contracts versioned (v1 initial), private state hidden. Compatible private changes require no unrelated module source edits. Composition root is the only wiring location; it cannot issue raw commands. Build target/include/link checks enforce declared graph; no global mutable device state, shared writable buffers, service locator or dynamic plugins. Test-only modules excluded from release. One UI thread and one serialized operation worker; bounded I/O completion/event queues, coalesced progress, cancellable reads, no background scanning that opens ports or toggles reset lines. Diagnostics has no writer. Transport cannot be obtained from UI or package modules. M07 exports separate read-only, session-control and mutation capabilities; only M14 receives mutation capability, M08 owns session-control, M11/M12/M15 receive read-only session views. Dependency does not grant authority. Capability construction private to composition; privileged provider entry requires non-forgeable operation token bound to immutable plan hash, device lease/generation and approved sector set. M14 revalidates token per destructive operation; no reusable raw write/erase interface, memory/register/eFuse command escape hatch, shell invocation, arbitrary offset entry or expert override. M08 reset permit is separate and single-use. No direct output-control interface exists.

## Contract inventory (v1)
| Contract | Producer → consumer | Invariants |
|---|---|---|
| DeviceCandidate / DeviceLease | M03/M08 → M17 | Passive descriptor is not proof of board; strong identity, transport generation, exclusive handle, ambiguous reconnect blocked |
| SecuritySnapshot / BoardQualification / IsolationEvidence | M08/M09 → M17/M14 | Unknown != false; explicit owner physical isolation confirmation and qualified profile; invalidate on disconnect/reset/change |
| PackageSnapshot | M06 → M09/M10/M17 | immutable local bytes, role/length/digest, trust source, selected board profile; no executable import |
| ImageMetadata / PartitionLayout | M05 → M06/M10/M15 | checked intervals and segment bounds, invalid/unknown explicit |
| RecoveryPlan | M10 → M17/M14/M12 | sorted checked write and erase footprint, retained ranges, expected postconditions, sector before/after digest, plan ID |
| BackupReceipt | M11 → M17/M14 | durable complete same-device/geometry snapshot, manifest digest and readable files, not merely file created |
| OperationPermit | M17 via M09 → M14 | single operation, prerequisites, immutable plan and lease binding; no UI construction, revoke on change |
| JournalReceipt | M13 → M14/M17 | durable intent before destructive step, verified completion only after readback; torn/unknown stays recovery-required |
| VerificationReceipt | M12 → M17 | exact ranges, observed digest, method and success; no assumption from transfer ACK |
| BootObservation | M08/M15 → M17 | reset separately authorized, bounded passive logs; no load/thermal proof |
| ProgressSnapshot / DiagnosticReport | M17/M16 → M18 | immutable generation-tagged event, bounded/redacted, unknown states visible |

## Platform and dependencies
C++23 native static composition, CMake + pinned Windows compiler/SDK candidate (MSVC/clang-cl evaluation; no unsupported flag assumptions). Win32 SetupAPI discovery; overlapped COM I/O with cancellation, RAII handles and exclusive access; USB serial/JTAG versus UART bridge reset behavior separately qualified. Windows CNG SHA-256; filesystem ACL and atomic publish with flush/error checks. Direct2D/DirectWrite cached resources, DPI-aware layout, keyboard and native accessibility provider; software rendering fallback and device-loss recreation. OLE Initialize/RegisterDragDrop/IDropTarget/ RevokeDragDrop lifecycle on UI message-pump thread. Copy-only CF_HDROP local regular files (or selected directory via file dialog), no virtual file execution or move; drop callback queues bounded intake work, never parses large files or opens device. Accessible Browse alternative. Unsupported paths rejected with explanation. Treat imports as untrusted; strict versioned manifest, no arbitrary URLs, script, vendor exe, executable archive entries, traversal, symlink/reparse points, nested archive or unbounded decompression. Proposed v1 limits: 64 entries, 32 MiB compressed/uncompressed aggregate each, 8 MiB per image (profile further restricts), path 1024 UTF-16 units, parser depth 16; measured/admitted before release. Check opened file identity and immutable staged bytes, not just path. Five loose files without trusted manifest can be inspected but cannot be flashed unless exactly recognized by an owner-authorized trusted catalog. Public builds use synthetic assets only. Owner-local packaging can embed exact original five images and signed/pinned manifest in a single EXE without distribution. No external interpreter, service, installer or network needed; existing compatible driver remains a prerequisite. Native bounded ROM implementation from public protocol; stub provider selected only after exact licensing, provenance, compatible chip/security mode, payload digest and test review. Until admitted, stub-dependent writes/backups are blocked, not replaced with insecure workarounds. No claim that ROM supports full readback on every profile.

## UX / branding
Original approved THERMION logo (brushed-metal hexagon, silver T, cyan accents, amber/orange core, power-symbol O), premium dark theme and exact approved palette; do not redraw or substitute. Exact original asset bytes and palette source have not been identified in this repository; release asset gate open. TR/EN resource tables, accessible labels, contrast, high DPI, reduced motion. Basic screen: passive device, package/trust, isolation, recovery action, clear destructive consequence, live timeline and verification result. Expert tabs: Inspector, Recovery, Backup, Diagnostics, History; same authority. Drag & Drop leads only to import review; action button disabled until preflight. No hidden expert override. Idle event-driven UI, render only changed view, bounded ring logs, lazy optional views; no web runtime.

## Upstream design references (retrieved 2026-12-25; pin exact versions during research)
- [ESP32-C3 serial protocol](https://docs.espressif.com/projects/esptool/en/latest/esp32c3/advanced-topics/serial-protocol.html)
- [ESP32-C3 basic commands](https://docs.espressif.com/projects/esptool/en/latest/esp32c3/esptool/basic-commands.html)
- [ESP32-C3 advanced commands](https://docs.espressif.com/projects/esptool/en/latest/esp32c3/esptool/advanced-commands.html)
- [ESP32-C3 restricted download limitations](https://docs.espressif.com/projects/esptool/en/latest/esp32c3/troubleshooting.html)
- [Win32 RegisterDragDrop](https://learn.microsoft.com/windows/win32/api/ole2/nf-ole2-registerdragdrop), [IDropTarget](https://learn.microsoft.com/en-us/windows/win32/api/oleidl/nn-oleidl-idroptarget), [Direct2D resource lifecycle](https://learn.microsoft.com/en-us/windows/win32/learnwin32/drawing-with-direct2d).
These are public contracts, not qualified implementation evidence. SDK version in the factory image is unrelated to the Windows application compiler.
