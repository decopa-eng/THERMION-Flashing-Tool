# Project state — 2026-12-25

Status: P01_RESEARCH_CLOSED / P02_HOST_IMPLEMENTATION_ACTIVE / ALL PRODUCT ACCEPTANCE OPEN.
Architecture Rev 1.1/schema 2 and binding workflow Rev 1.1 unchanged. 8/49 scoped tasks PASS, all seven P01 research tasks complete; 69 features PLANNED, 13 gates OPEN. No physical or release admission. Standard free hosted runners only.

Research records: [source register](docs/research/SOURCE-REGISTER.md), [toolchain](docs/research/TOOLCHAIN-RESULT.md), [provider](docs/research/PROVIDER-REVIEW.md), [factory](docs/research/FACTORY-REVIEW.md), [board](docs/research/BOARD-REVIEW.md), [brand/packaging](docs/research/BRAND-PACKAGING.md). [Research exit](docs/research/RESEARCH-EXIT.md), [machine decision](docs/research/RESEARCH-EXIT.json), [receipt](evidence/P01-07-research-exit-001.json). Six prior receipts verified, five JSON hashes recomputed and original EXE digest matched CI log; 15 cross-record checks, five fixture pins, 11 deferred categories and 18 board gaps routed. Prior design CI 51816468935 success; new ledger CI check separately. AGENTS.md now directs to live taskNext.

P02-01 M01 core v1 implemented and scoped HOST_MODEL PASS. [Contract](docs/development/CORE-V1.md), [test result](docs/development/CORE-TEST-RESULT.json), [receipt](evidence/P02-01-core-host-001.json). Exact code commit 46f09d136e3ccff225970d0d3473c7022975a120; [host CI](https://github.com/decopa-eng/THERMION-Flashing-Tool/actions/runs/51817986458) Windows Release and Linux Release/ASan/UBSan passed, six groups per profile, four Windows tool identities matched; [design CI](https://github.com/decopa-eng/THERMION-Flashing-Tool/actions/runs/51817986440) passed. No actual product executable or hardware action.

Next ready **P02-02 — Static image and partition inspection (M05)**. Original bounded parser and static metadata, synthetic malformed corpus; M01 only dependency, no physical access. P02-03 through P02-06 follow dependencies. No private artifacts, unqualified runtime dependencies, actual serial/device access or real permissions from mocks.

Open: exact stub payload/license and codec admission, board/security/reset/isolation/readback, exact approved logo/palette/rights, local package rights/toolchain entitlement, clean Windows 11 and measured product resources; see research exit gap routes. P07/P08/P09 separately authorized. No product code or actual device action in P01-07.

Canonical: [Architecture](docs/ARCHITECTURE.md), [workflow](docs/WORKFLOW.md), [ledger](docs/PROGRESS.json), [directive](AGENTS.md).
