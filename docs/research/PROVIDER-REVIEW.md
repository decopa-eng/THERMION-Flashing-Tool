# P01-03 — ESP32-C3 provider capability and license review

2026-12-25 | DESIGN | [Versioned machine matrix](PROVIDER-MATRIX.json)

The five pinned protocol documents and four upstream behavioral source files were inspected at `0c7cc45fb2a35a8e3208f2079c146abe46739767`. GPL source is analytical reference only, not imported or adapted. Source and release identities are separate: candidate ESP Flasher Stub v2.2.0 resolves to `7eb09614639193a69d17446ce15c001f9a186a2d`; its actual esp-stub-lib gitlink is `a42b0902a4bd19727fb5337268daa84735dcae7b`. Release metadata identifies esp32c3.json (10,652 bytes, reported SHA-256 `f7a743c914f8c79e59f2aa5d534f34216129ef7006d710986390017ad2c3923d`). Direct asset acquisition via connector failed with 404; no independent payload digest, exact decoded payload, generated-license closure or target behavior established. This is explicitly deferred and both physical providers remain disabled. Root dual license alone is not release admission.

| Capability | ROM (normal) | Stub candidate | Secure Download Mode |
|---|---|---|---|
| Session synchronization | DOCUMENTED | DOCUMENTED | DOCUMENTED |
| Chip/security identification | DOCUMENTED | ROM_SNAPSHOT_REQUIRED | DOCUMENTED |
| Flash geometry/JEDEC ID | CONDITIONAL | CONDITIONAL | UNAVAILABLE |
| Full raw flash read | DOCUMENTED_SLOW | DOCUMENTED_STREAM | UNAVAILABLE |
| Flash digest | DOCUMENTED_MD5 | DOCUMENTED_MD5 | UNAVAILABLE |
| Uncompressed flash write | DOCUMENTED | DOCUMENTED | DOCUMENTED |
| Compressed flash write | DOCUMENTED | DOCUMENTED | UNAVAILABLE |
| Erase scheduling | BEGIN_UPFRONT | JUST_IN_TIME | RESTRICTED |
| Differential/no-write | HOST_COMPOSITION | HOST_COMPOSITION | UNAVAILABLE |
| Adaptive baud | DOCUMENTED | DOCUMENTED | DOCUMENTED_RESTRICTED |
| Fixed RAM stub bootstrap | CONDITIONAL | NOT_APPLICABLE | UNAVAILABLE |
| End/exit/reset | CONDITIONAL | CONDITIONAL | CONDITIONAL |
| Encrypted or secure-boot recovery | OUT_OF_SCOPE | OUT_OF_SCOPE | OUT_OF_SCOPE |
| Generic register/RAM access, plugins, arbitrary command passthrough | PROHIBITED | PROHIBITED | PROHIBITED |
| Whole-chip erase | PROHIBITED | PROHIBITED | PROHIBITED |

## Contract reconciliation
- **D01 Framing and responses:** SLIP, little-endian header, bounded declared length, response direction and operation correlation; ordinary ROM has four status/reserved bytes, stub two. P04 must test exact expected response length, malformed escape/short/oversize/duplicate/unexpected reply and timeout; do not infer success from any ACK.
- **D02 ROM full read feasibility:** C3 inherits ESP32ROM read behavior in pinned reference; 64-byte response buffer per request, last logical read may be shorter. 4 MiB /64 = 65,536 requests per full read (arithmetic, not measured throughput). Capability depends on actual ROM/security/geometry; no secure download read.
- **D03 Stub streaming read:** Narrative and pinned reference agree on four input words; table says four but names five fields. Treat table as ambiguous; reference behavior is candidate for P04 independent wire fixture, no guessing. Raw data frames then cumulative ACK and final 16-byte MD5; bounded streaming host SHA-256, exact count and final digest; no unbounded whole-flash buffers.
- **D04 Compressed framing and size:** Documentation calls gzip Deflate generically; reference uses zlib.compress, i.e. RFC1950 wrapped DEFLATE. Documentation describes additional encryption word as ROM-only; pinned host includes it for stub too. Provider-specific shape must be resolved against exact release and synthetic fixtures before enabling. No encryption mode or header patch.
- **D05 Erase and padding:** ROM begins erase before data; stub erases just in time (4 KiB/64 KiB noted). Transfer padding and rounded size are not permission to affect retained bytes. Model actual provider footprint and compare whole geometry; otherwise deny. Uncertain command outcome retires permit, never blindly replays.
- **D06 Finish semantics:** Documentation describes ending download as potentially leaving loader or starting user code. No automatic reset/end command from recovery completion; qualify nonbooting finalization separately in P04/P07, then optional approved observation. OHAI handshake is not payload integrity or board authentication.
- **D07 Security restriction:** SDM forbids raw flash/RAM reads and stub; basic write can be available upstream but THERMION denies because mandatory verified backup/readback impossible. Pinned troubleshooting also reports C3 secure-boot RAM stub execution restriction; do not attempt workaround. Unknown security fails closed.

## Decisions
ROM and stub remain distinct typed providers behind M07. ROM read feasibility is supported by upstream C3 inheritance, not measured; 65,536 requests for 4 MiB at the reference 64-byte limit is arithmetic only. Stub may reduce overhead but neither speed nor real capability established. No automatic fallback, no unqualified reset, generic passthrough or security workaround. MD5 transport diagnostic never substitutes whole-geometry host SHA-256 and exact retained-byte verification. P04 must prove exact provider-specific erase and finish behavior before any physical admission.

Compression candidate: zlib 1.4, exact tag and source identity above/in JSON; root Zlib license, release notes include CVE-2026-4738 fix. No dependency imported, comprehensive advisory review and bounded stream tests remain open. Original native implementation and no vendor file publication maintained.

Primary source links: [pinned protocol](https://github.com/espressif/esptool/blob/0c7cc45fb2a35a8e3208f2079c146abe46739767/docs/en/advanced-topics/serial-protocol.rst), [troubleshooting](https://github.com/espressif/esptool/blob/0c7cc45fb2a35a8e3208f2079c146abe46739767/docs/en/troubleshooting.rst), [stub release](https://github.com/espressif/esp-flasher-stub/releases/tag/v2.2.0), [stub architecture](https://github.com/espressif/esp-flasher-stub/blob/7eb09614639193a69d17446ce15c001f9a186a2d/docs/architecture.md), [zlib 1.4](https://github.com/madler/zlib/releases/tag/v1.4). All 15 capability rows have explicit policies and physical admission false. This completes the P01-03 research matrix, not P04 implementation, feature acceptance or P07/P08 physical authorization. Next P01-04.
