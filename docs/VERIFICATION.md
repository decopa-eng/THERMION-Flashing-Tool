# Verification and delivery plan v1.0
All implementation/host/target/physical gates OPEN. Architecture structural self-review is not any of these gates. [ARCHITECTURE.json](ARCHITECTURE.json) owns all feature acceptance tests.

## Gates
- **A01 Passive discovery:** Synthetic hotplug + real supported interface inventory; no reset.
- **A02 Qualified session:** Identity across port changes, exclusive lease, safe connection/reset; hardware qualification required.
- **A03 Preflight / trust:** Every missing or false prerequisite denies mutation; identity/security/isolation/trust checks.
- **A04 Durable backup:** Byte/geometry/digest and restricted local path proof; power-loss and no-space tests.
- **A05 Protocol providers:** Pinned upstream contracts, ROM/stub capability matrix and differential wire fixture comparison; physical isolated target pending.
- **A06 Static inspection:** Malformed image/partition corpus and offline comparison; no runtime inference.
- **A07 Pure recovery plan:** Checked sectors, exact roles, unaffected byte preservation, destructive consent and no-write dry run.
- **A08 Failure recovery:** Every interruption/cancel/disconnect/identity mismatch and torn journal; explicit fresh approval.
- **A09 Verification and boot:** Strong full affected-sector readback; separate safe boot and physical acceptance.
- **A10 Diagnostics and privacy:** Bounded parsers, redaction/ACL/history, actual vs unknown results.
- **A11 UI and import:** DPI/keyboard/automation/accessibility, drop rejection, device-loss and UI responsiveness.
- **A12 Build and resources:** Clean Win11 offline run, reproducible unsigned build, license and asset review, measured budgets.
- **A13 Simulation regression:** Deterministic fixtures, mutation and fault matrix, no production inclusion.
Every feature must have exact test receipt (commit, fixture identity, expected/observed result, profile, limitations). Production and simulator separated; test-only hooks cannot enter release. Negative tests intentionally violate each safety precondition, including all 2^10 Boolean prerequisite combinations (one permits under abstract model, not device proof); stale tokens, duplicate leases, mutation from UI, unsupported provider fallback, tampered hashes, overflow, sector alignment, overlap, wrong identity, insecure/unknown eFuse state, denied backup, USB cancel, torn journal, drop path traversal/reparse/zip bomb, UI device loss, disclosure. All failure injections before/during/after erase/write/verify/receipt; simulator models sector erase and 1→0 writes, random disconnect, ACK without write and short reads; test against pinned upstream reference fixture where licensed. No real heater, reset, erase or write during CI.

## Delivery order (dependencies before consumers)
1. Research/admit exact Windows toolchain and USB transport/reset profile, Espressif ROM/stub support/licensing, package provenance and original brand asset.
2. Host contracts, checked parsers, pure planning and simulation harness together; fail-closed model first, no device access.
3. Passive discovery and isolated session/transport tests; read-only security/geometry/identity, no load.
4. Qualified provider implementation and reference differential tests; durable backup/journal/verification; executor with fault injection before physical mutation.
5. Workflow, package manager, Basic/Expert UI and drag/drop, diagnostics/reporting; full integration and synthetic regression.
6. Benchmark, harden, reproducible unsigned build, clean Windows 11 offline test; owner-local packaging and approval.
7. Separately authorized isolated real-device read-only evidence, then reviewed recovery procedure and controlled physical validation; release only after all applicable gates. Never equate software build with safe physical recovery.

## Resource goals, not measurements
Single EXE <5,000,000 bytes including personal embedded factory data; public synthetic and owner-local sizes reported separately. No extra runtime install; test clean supported Win11 x64, preexisting USB driver caveat. Idle private bytes <20,000,000 after 60 s settle and 60 s observation, peak working set/private bytes and startup/operation peak also reported; idle CPU <1% of one logical CPU by process CPU time / elapsed wall time over same window. Test with/without attached device, UI minimized/visible, no active operation; state OS/build/CPU/GPU and DPI. GPU fallback and no continuous idle redraw. Measure transfer useful payload B/s, wall time including backup/verify, retries, latency and memory peak per engine, baud and device. No speed claim without matched profile; do not remove safety/verification to hit budget. Size/latency regressions require recorded trade-off, not arbitrary stripping. Deterministic unsigned build; sign if appropriate and record signing delta; no self-update, no CLI, no app-managed backup encryption. 
## Release blockers
Actual device/board/reset/thermal isolation evidence; complete readback capability and exact stub license/identity; qualified boot selection and sector plan; original logo/palette exact asset source and rights; private owner-local packaging and distribution rights; all 69 feature receipts, all relevant gates and measured goals or explicit owner disposition. No physical perfection or universal recovery promise.
