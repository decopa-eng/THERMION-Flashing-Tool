# P01-07 — Research exit and host-only entry decision

2026-12-25 | DESIGN | [Machine record](RESEARCH-EXIT.json)

**Decision: P02_HOST_ONLY_ADMITTED.** All six prerequisite research receipts reviewed; P01-07 closes only research, not product gates. No production implementation or live device activity in this review.

| Task | Evidence | Scope |
|---|---|---|
| P01-01 | [SOURCE-REGISTER.json](SOURCE-REGISTER.json) | DESIGN |
| P01-02 | [TOOLCHAIN-PROFILE.json](TOOLCHAIN-PROFILE.json) | WINDOWS_HOST |
| P01-03 | [PROVIDER-MATRIX.json](PROVIDER-MATRIX.json) | DESIGN |
| P01-04 | [FACTORY-EVIDENCE.json](FACTORY-EVIDENCE.json) | DESIGN |
| P01-05 | [BOARD-EVIDENCE.json](BOARD-EVIDENCE.json) | DESIGN |
| P01-06 | [BRAND-PACKAGING.json](BRAND-PACKAGING.json) | DESIGN |

Six receipt files matched ledger; six artifact blob identities matched source revisions (toolchain profile recorded after test commit). Five JSON digests recomputed and EXE digest reconciled with original CI log. All six dependency and scope checks matched. Fifteen cross-record checks passed, including factory geometry (1,371,568 exact bytes, 1,376,256 nominal sector bytes, 4,688 retained tail bytes), provider disabled state, board gaps and packaging arithmetic. Five toolchain fixture blobs matched tested commit. [Windows run 51812867275](https://github.com/decopa-eng/THERMION-Flashing-Tool/actions/runs/51812867275) and [prior ledger CI 51816468935](https://github.com/decopa-eng/THERMION-Flashing-Tool/actions/runs/51816468935) succeeded. No repeated original archive or binary experiment and no new product test.

## Deferred obligations — all open

| ID | Topic | Responsible task | Condition |
|---|---|---|---|
| G01 | Toolchain drift and stable C++23 | P02-01 | Requalify actual compiler/profile before host receipt; use tested subset. Stable candidate at P06-02. |
| G02 | Local compiler/SDK/CRT entitlement and redistribution | P06-04 | Check exact local tool license; final distribution P09-02. |
| G03 | Independent ROM wire, erase and finish contracts | P04-01 | Original typed engine; qualify response and erase/finalization before live use, P04-10/P07. |
| G04 | Stub exact bytes, digest and transitive licensing | P04-02 | Metadata only; obtain fixed payload, verify identity and capability. |
| G05 | Compression/archive security | P04-02 | Exact version/license/advisories and bounded streams; archive P04-03; no codec import in P02. |
| G06 | Factory trust and local rights | P04-03 | Catalog equality distinct from provenance; no verified vendor signature or public distribution; P06-04/P09-02. |
| G07 | Original brand asset/palette/font rights | P05-06 | Exact asset absent; no substitute; mandatory before P06-04. |
| G08 | Personal EXE, performance and Windows 11 | P06-03 | Measure actual product and packaging choice; P06-04 and P06-05. |
| G09 | Project licensing and release authority | P09-02 | No implied open-source grant; verify rights and approval. |
| G10 | Physical board and authority | P07-01 | 18 board gaps preserved; separate P08 mutation and boot consent. |
| G11 | Feature and gate evidence | P09-01 | All 69 features/13 gates open; no acceptance for disabled features. |

All 18 [board evidence gaps](BOARD-EVIDENCE.json) retain existing task routes. No physical admission or safety waiver.

## P02 scope

Allowed:
- Original C++23 subset pure host code and standard library; tested MSVC profile or independently qualified host compiler; record actual version
- Synthetic images, checked arithmetic, typed result, immutable data, cancellation and clock contracts, original planner and test-only simulator
- Synthetic evidence and deterministic fixtures; no actual device or OS I/O in pure host modules
- Standard free hosted runners; no private artifacts, paid runners or physical operations

Denied:
- Vendor code or binaries, copied reference implementation, unqualified stub payload or runtime dependency
- Actual USB/serial handles, device enumeration or active probing in P02; flash mutation, reset or eFuse writes
- Real permit or physical admission inferred from synthetic model
- Public owner-local package or unapproved brand assets/distribution; no feature/gate acceptance from research

Next P02-01: M01 typed result, checked arithmetic, immutable values, cancellation, clocks and ownership contracts; host build, bounds/overflow/lifetime tests and dependency checks. P02-02 through P02-06 follow unchanged graph. No runtime dependency or physical admission.

## Review correction
AGENTS.md stale P01-01 routing pointers replaced with live ledger routing. Architecture and workflow Rev 1.1 unchanged; all features/gates open. Same-agent review only. Stop repeating P01 without concrete new evidence.
