# Project state — 2026-12-25

Status: P01_RESEARCH_ACTIVE / IMPLEMENTATION_NOT_STARTED / ALL PRODUCT ACCEPTANCE OPEN.
Architecture Rev 1.1/schema 2 and binding workflow Rev 1.1 unchanged; 49 tasks, 69 features, 13 gates. Two scoped tasks passed: P01-01 DESIGN and P01-02 WINDOWS_HOST. No feature/gate PASS. Free standard hosted runners only, synthetic tests only. No product code, manufacturer bytes or hardware activity.

P01-01: [source register](docs/research/SOURCE-REGISTER.md), [receipt](evidence/P01-01-source-register-001.json).
P01-02: [tested profile](docs/research/TOOLCHAIN-PROFILE.json), [review](docs/research/TOOLCHAIN-RESULT.md), [receipt](evidence/P01-02-toolchain-probe-001.json). Windows run [51812867275](https://github.com/decopa-eng/THERMION-Flashing-Tool/actions/runs/51812867275) at 8224bb106a469b7a7d3fe944551d56f9136f6b18, CTest 1/1 and PE/direct-import checks passed. Two earlier failures and fixes recorded. Exact MSVC 14.44/SDK 26100 baseline for scoped host development; requalify drift and evaluate stable /std:c++23 toolchain before release. No full conformance, product performance or Windows 11 client acceptance. Local tool entitlement/redistribution and CRT servicing remain release conditions.

Next ready **P01-03 — ROM/stub protocol and license admission**. Read exact pinned upstream docs, evaluate payload licensing and capabilities, mark unqualified capabilities disabled. Then P01-04 factory trust, P01-05 board evidence gaps, P01-06 brand/packaging and P01-07 research exit. All 69 features PLANNED, 13 gates OPEN. P07/P08/P09 separate authority. [Design CI baseline](docs/WORKFLOW-CI-RECEIPT.json); new ledger regression checked separately.

Canonical: [Architecture](docs/ARCHITECTURE.md), [workflow](docs/WORKFLOW.md), [ledger](docs/PROGRESS.json), [directive](AGENTS.md).
