# P01-05 — Board, USB, reset and security evidence

2026-12-25 | DESIGN | [Machine record](BOARD-EVIDENCE.json). Reconciled pinned factory and provider records, the [original firmware research](https://github.com/decopa-eng/THERMION/blob/7ae33ab2ad79283bd98d3b26ef651b67a1abf424/research/agent03/CONSOLIDATED-RESEARCH.md), public platform contracts and a historical owner report. No live device connection. Prior serial access and reported disabled security flags are historical only; do not establish current state, board identity, unrestricted download mode or safe access. No device identifiers or raw logs published.

| ID | Topic | Status | Required disposition |
|---|---|---|---|
| B01 | Product board and PCB revision | UNKNOWN | P07-01: Qualified non-actuating board inventory and provenance; distinct compatible board profile. |
| B02 | Historical ROM connection | HISTORICAL_USER_REPORT | P07-02: Current authorized isolated session, fresh device identity and transport evidence. |
| B03 | Chip family and ECO | STATIC_ONLY | P07-02: Qualified fresh ROM identification, revision and image compatibility. |
| B04 | Flash capacity and geometry | STATIC_ONLY | P07-02: Read-only qualified JEDEC/capacity and provider profile; no guessed geometry. |
| B05 | USB transport type | UNKNOWN | P07-01: Passive Windows interface/driver inventory plus board wiring evidence; classify before opening. |
| B06 | Windows endpoint identity | UNKNOWN | P07-02: Unambiguous same-device mapping, generation, qualified board evidence and fresh target identity. |
| B07 | Open/configure/close line behavior | UNKNOWN | P07-01: Qualify actual driver/transport/open/close and failure behavior while loads isolated; no generic reset assumption. |
| B08 | Download entry and exit/reset | UNKNOWN | P07-01: Qualified board-specific entry and safe release behavior; separate optional boot authorization. |
| B09 | Secure Boot | HISTORICAL_USER_REPORT | P07-02: Fresh typed security observation; unknown, enabled or contradictory state blocks recovery under current scope. |
| B10 | Flash encryption | HISTORICAL_USER_REPORT | P07-02: Fresh qualified encryption status and read capability, with unknown fail closed. |
| B11 | Download disable/restrictions | HISTORICAL_USER_REPORT | P07-02: Separate fresh checks for download availability, restricted mode and transport-specific restrictions. |
| B12 | Full raw backup and verification | UNKNOWN | P07-02: Verified full geometry read proof in authorized isolated session, provider and capability binding. |
| B13 | RAM stub admission | DEFERRED_PROVIDER | P04-02: Independently verified fixed payload and tests; separate authorization for active RAM execution, then P07. |
| B14 | Physical heater/load isolation | UNKNOWN | P07-01: Qualified physical isolation of hazardous loads and independent verification; no firmware-only guarantee. |
| B15 | Power/reset transients and independent protection | UNKNOWN | P07-01: Qualified board-specific safety evidence; no energized load tests in flashing workflow. |
| B16 | Installed boot slot and residual OTA risk | UNKNOWN | P07-03: Qualified current layout/retained image disposition and expected boot identity; boot separately authorized. |
| B17 | Actual erase footprint and finalization | DEFERRED_PROVIDER | P04-10: Independent synthetic/provider contract proof then isolated target qualification P07-03. |
| B18 | Current operation authorization | NOT_GRANTED | P07-01: Fresh scope-specific authorization and isolation; P08 separate mutation permit. |

## Authority and lifecycle
- **passive:** OS metadata enumeration only; no handle to serial endpoint, control-line change, target traffic, loader bootstrap or reset.
- **safeOpen:** requires unique candidate, qualified board/isolation and transport/open-close profile, current explicit read-only authorization, and exclusive endpoint ownership. Fresh target security is collected only after authorized safe opening; no circular demand for a live snapshot before opening.
- **read:** fresh generation-bound identity/security/geometry and qualified read capability, within read-only scope. Restricted or unknown states deny raw flash backup. No generic register or memory interface.
- **mutation:** requires architecture's 14 current prerequisites, exact board, verified full backup, qualified provider and separate explicit mutation consent; any current uncertainty denies. No eFuse writes, force, security bypass or automatic fallback.
- **boot:** Separate current one-shot reset permit and explicit consent, fresh qualified identity/security/isolation, verified storage result (FLASH_VERIFIED or NO_WRITE_VERIFIED), expected boot image and qualified exit/reset profile. No implicit reset on connect, complete, failure or close. Retire generation and permits.
- **lifetime:** COM change, unplug, suspend, unexpected reset, identity mismatch, cancel or authorization withdrawal invalidate session/permit; stop dispatch, retain OVERLAPPED storage until completion, classify uncertain flash state, never reuse stale generation. Never auto-rebind a live write.
- **privacy:** Keep MAC, serial numbers, device instance IDs, raw eFuse dumps, logs and board images local. Public records use sanitized classifications; no secret values.

No physical admission from static evidence. Distinguish pre-open board/isolation qualification from fresh live security observations after a separately authorized safe open. A read-only operation does not imply electrically passive connection. Native USB Serial/JTAG and UART bridge require distinct qualified profiles; do not infer reset wiring from COM or VID/PID. Windows can restore prior serial settings on open, so setting DTR/RTS after opening is not proof of harmless opening. Cancel completion is checked before freeing buffers. No default reset sequence, arbitrary command or eFuse write is admitted. 

## Public references
- [R01](https://docs.espressif.com/projects/esptool/en/latest/esp32c3/advanced-topics/boot-mode-selection.html) — Bridge wiring and reset dependency; no board-specific mapping inferred.
- [R02](https://documentation.espressif.com/projects/esptool/en/latest/esp32c3/esptool/advanced-options.html) — Distinct reset modes and default reset behavior not adopted.
- [R03](https://documentation.espressif.com/projects/esp-idf/en/latest/esp32c3/api-guides/usb-serial-jtag-console.html) — Native controller distinct from external bridge; application/sleep can affect visibility.
- [R04](https://docs.espressif.com/projects/esp-idf/en/latest/esp32c3/security/flash-encryption.html) — Restricted download command set; no recovery bypass.
- [R05](https://documentation.espressif.com/projects/esptool/en/latest/esp32c3/troubleshooting.html) — C3 secure boot stub restriction and transport-specific behavior.
- [R06](https://learn.microsoft.com/en-us/windows/win32/devio/communications-resource-handles) — Exclusive handle contract.
- [R07](https://learn.microsoft.com/en-us/windows/win32/devio/modification-of-communications-resource-settings) — Opening may restore prior settings.
- [R08](https://learn.microsoft.com/en-us/windows/desktop/api/winbase/ns-winbase-dcb) — Explicit control/flow configuration; no assumed line behavior.
- [R09](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex) — Cancellation request not completion.
- [R10](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/device-instance-ids) — OS-local device identity.
- [R11](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/overview-of-container-ids) — Container groups endpoints, not proof of board authenticity.

## Review
18 gap rows, all admission flags false; 47/47 synthetic decisions match expected, 729 ternary safe-open combinations with one all-YES combination. Tests include unknown security, stale generation, missing separate permission, unknown boot/exit, and safe-open before live security inspection. This is a design predicate check only; actual implementation, authorization, electrical isolation, driver behavior and target qualification remain open. P03/P04 synthetic work is not blocked by physical gaps; P07/P08 remain separately authorized. Next P01-06.

Second review corrected the abstract boot predicate: it now requires a prior verified storage result, fresh qualified session and separate one-shot boot permit, in addition to consent and expected boot identity. Ten negative cases added and passed. This aligns with the existing architecture; no architecture or scope change.
