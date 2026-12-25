# THERMION Flashing Tool

**Factory Recovery Edition v1.0.0 — architecture Rev 1.1 reviewed, implementation not started (2026-12-25)**

Native offline Windows 11 x64 recovery and diagnostics tool for the owner-authorized Panda Breath ESP32-C3 profile. Independent of THERMION firmware. 69/72 features approved including F057 Drag & Drop. F025 app-managed backup encryption, F066 CLI, F072 self-update excluded.

- [Architecture and module contracts](docs/ARCHITECTURE.md)
- [Machine-readable architecture and feature trace](docs/ARCHITECTURE.json)
- [Recovery and safety contract](docs/RECOVERY-CONTRACT.md)
- [Verification and delivery plan](docs/VERIFICATION.md)
- [Architecture review](docs/ARCHITECTURE-REVIEW.md)
- [Current project state](PROJECT-STATE.md)
- [Binding development directive](AGENTS.md)

Design-only verification: `node tools/check_architecture.cjs`. Next stage P01 (research/admission), see P01–P09 in verification plan.

Original THERMION logo and theme required; exact asset source and rights outstanding. Canonical docs English; UI Turkish/English. Public repository: no proprietary BINs, manufacturer executables, raw vendor assets, device dumps, backups, credentials, or private config. Owner-local packaging may embed the five authorized images into a personal single EXE. Public CI synthetic only. No eFuse writes, force flash, security bypass, automatic reset into application firmware or load control. Actual physical and implementation gates open.
