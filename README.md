# THERMION Flashing Tool

**Factory Recovery Edition v1.0.0 — architecture Rev 1.1 reviewed, P02 host foundation closed; P03 Windows host admitted (2026-12-25)**

Native offline Windows 11 x64 recovery and diagnostics tool for the owner-authorized Panda Breath ESP32-C3 profile. Independent of THERMION firmware. 69/72 features approved including F057 Drag & Drop. F025 app-managed backup encryption, F066 CLI, F072 self-update excluded.

- [Architecture and module contracts](docs/ARCHITECTURE.md)
- [Machine-readable architecture and feature trace](docs/ARCHITECTURE.json)
- [Recovery and safety contract](docs/RECOVERY-CONTRACT.md)
- [Verification and delivery plan](docs/VERIFICATION.md)
- [Architecture review](docs/ARCHITECTURE-REVIEW.md)
- [Current project state](PROJECT-STATE.md)
- [Binding development directive](AGENTS.md)
- [Binding task workflow](docs/WORKFLOW.md) · [Machine-readable task graph](docs/WORKFLOW.json) · [Live progress](docs/PROGRESS.json)
- [Workflow review](docs/WORKFLOW-REVIEW.md)

Design verification: `node tools/check_architecture.cjs` and `node tools/check_workflow.cjs`. Current task: [live progress](docs/PROGRESS.json). M01 [core contract](docs/development/CORE-V1.md) and [host result](docs/development/CORE-TEST-RESULT.json); M05 [image inspector contract](docs/development/IMAGE-INSPECTOR-V1.md) and [host result](docs/development/IMAGE-INSPECTOR-TEST-RESULT.json). Host tests: `cmake -S . -B build -DCMAKE_BUILD_TYPE=Release`, `cmake --build build --config Release`, `ctest --test-dir build -C Release --output-on-failure`; use qualified compiler environment and `node tools/check_core.cjs` / `node tools/check_inspector.cjs`. M10 [sector planner contract](docs/development/SECTOR-PLANNER-V1.md) and [host result](docs/development/SECTOR-PLANNER-TEST-RESULT.json). Run `node tools/check_planner.cjs`. T01 [test-only simulation](docs/development/SIMULATION-V1.md) and [host result](docs/development/SIMULATION-TEST-RESULT.json); `node tools/check_simulation.cjs`. M09 [host-only permit model](docs/development/PERMIT-MODEL-V1.md) and [host result](docs/development/PERMIT-MODEL-TEST-RESULT.json); `node tools/check_policy.cjs`. T02 [foundation integration](docs/development/FOUNDATION-INTEGRATION.md) and [host result](docs/development/FOUNDATION-INTEGRATION-RESULT.json); configured graph guard via CMake file API in CI. M02/M03 [passive discovery](docs/development/PASSIVE-DISCOVERY-V1.md) and [host result](docs/development/PASSIVE-DISCOVERY-RESULT.json); `node tools/check_discovery.cjs`. M04 [exclusive transport](docs/development/SERIAL-TRANSPORT-V1.md) and [host result](docs/development/SERIAL-TRANSPORT-RESULT.json); `node tools/check_transport.cjs`. M08 [typed session model](docs/development/SESSION-MODEL-V1.md) and [host result](docs/development/SESSION-MODEL-RESULT.json); `node tools/check_session.cjs`. M15 [USB diagnostic classifier](docs/development/USB-DIAGNOSTICS-V1.md) and [host result](docs/development/USB-DIAGNOSTICS-RESULT.json); `node tools/check_diagnostics.cjs`. P03 scoped Windows host stage closed; P04 host model admitted. No actual application executable target yet.

Original THERMION logo and theme required; exact asset source and rights outstanding. Canonical docs English; UI Turkish/English. Public repository: no proprietary BINs, manufacturer executables, raw vendor assets, device dumps, backups, credentials, or private config. Owner-local packaging may embed the five authorized images into a personal single EXE. Public CI synthetic only. No eFuse writes, force flash, security bypass, automatic reset into application firmware or load control. Actual physical and implementation gates open.
