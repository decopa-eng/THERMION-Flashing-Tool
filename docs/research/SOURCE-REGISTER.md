# P01-01 — Source and license register

2026-12-25 | DESIGN | Same-agent review | [Machine register](SOURCE-REGISTER.json)

Reviewed exact immutable upstream source/license snapshots, not moving branch dependencies. Root licenses were retrieved from the pinned commits; S02 protocol document blob identities were retrieved from the pinned tree, full semantic/target review deferred to P01-03. The stub submodule was resolved from its actual gitlink rather than master. No third-party code or binary imported.

| ID | Upstream | License finding | Disposition |
|---|---|---|---|
| S01 | [espressif/esptool](https://github.com/espressif/esptool/tree/0c7cc45fb2a35a8e3208f2079c146abe46739767) | GPL-2.0-or-later (README; file-specific exceptions must be checked) | REFERENCE_ONLY |
| S02 | [espressif/esptool](https://github.com/espressif/esptool/tree/0c7cc45fb2a35a8e3208f2079c146abe46739767) | Repository GPL-2.0-or-later statement; per-document terms not independently adjudicated | REFERENCE_ONLY |
| S03 | [espressif/esp-flasher-stub](https://github.com/espressif/esp-flasher-stub/tree/8681bcbb97cbaff32e4b9147fd2ba59a71252e63) | Apache-2.0 OR MIT (upstream README and licenses) | DEFERRED_PROVIDER |
| S04 | [espressif/esp-stub-lib](https://github.com/espressif/esp-stub-lib/tree/a42b0902a4bd19727fb5337268daa84735dcae7b) | Apache-2.0 OR MIT | DEFERRED_PROVIDER |
| S05 | [espressif/esp-serial-flasher](https://github.com/espressif/esp-serial-flasher/tree/00a147df784c5556a89b6db6aa3c6f98dbe55961) | Apache-2.0; bundled stubs separately Apache-2.0 OR MIT per README | REFERENCE_ONLY |
| S06 | [MicrosoftDocs/win32](https://github.com/MicrosoftDocs/win32/tree/bc82a65f74ef2c4f2f44a3d7db5f7cfebfdc3583) | CC-BY-4.0 documentation; MIT separately designated code | ADMITTED_REFERENCE |
| S07 | [microsoft/STL](https://github.com/microsoft/STL/tree/7581ffdf333eb8d85f5daf254687a0cc332f9336) | Apache-2.0 WITH LLVM-exception | DEFERRED_TOOLCHAIN |
| S08 | [Kitware/CMake](https://github.com/Kitware/CMake/tree/c5e1c06734bc90071a24045c1c7e9781b5709664) | BSD-3-Clause | ADMITTED_BUILD_TOOL_CLASS |
| S09 | [madler/zlib](https://github.com/madler/zlib/tree/99623ef7097352da7993ba614161fd6a311e046e) | Zlib | DEFERRED_DEPENDENCY |
| S10 | [llvm/llvm-project](https://github.com/llvm/llvm-project/tree/222947bd011ec062bb3f2881949ffeab7f9a511b) | Apache-2.0 WITH LLVM-exception, component-specific exceptions | DEFERRED_TOOLCHAIN |
| S11 | [actions/checkout](https://github.com/actions/checkout/tree/de0fac2e4500dabe0009e67214ff5f5447ce83dd) | MIT | ADMITTED_CI_ONLY |

## Decisions
- Original C++23 native host implementation remains the architectural direction. GPL esptool is a reference only; no linked/bundled Python tool or adapted source. Independently authored ROM engine using public protocol contracts. Espressif serial flasher is a comparison source, not imported implementation.
- The separately dual-licensed stub is a viable candidate, not admitted payload. Pin actual C3 artifact, transitive notices, exact build inputs and allowed capability. Its linked esp-stub-lib commit is a42b0902a4bd19727fb5337268daa84735dcae7b, not the tip observed on the submodule repository.
- Native Windows APIs remain the lightweight choice. Documentation and sample code license do not establish rights to compiler/SDK/CRT binaries. MSVC versus clang-cl, static CRT and eligible edition/license are P01-02 decisions. A portable EXE must still be rebuilt when its statically linked runtime needs security servicing.
- CMake build-only; zlib is a bounded compression candidate requiring exact stable version, wire compatibility, security and size review. No unnecessary UI/runtime dependency. No actual performance claim.
- Public source repository is not a blanket license grant. Owner-local factory bytes and approved brand assets remain private or deferred until rights are established; no project license selected without owner direction.

## Review and exit
The 11 source rows include exact commits and relevant blob identities. All license claims are scoped to retrieved source notices; no guarantee about every transitive component, installed binary or release artifact. Microsoft distribution terms remain explicitly deferred, not presumed from STL license. See machine register for actual source paths, use rules, non-Git terms and private input dispositions. P01-01 exit is a source-register decision only; next P01-02, and P01-03 provider qualification. No implementation, hardware activity, feature or gate acceptance.
