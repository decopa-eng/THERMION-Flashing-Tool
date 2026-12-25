# P01-02 — Windows toolchain probe

Candidate: native MSVC v143 x64 on standard free windows-2022 runner, CMake/Ninja, explicit /std:c++23preview and /Zc:__cplusplus, /MT static CRT. Evaluate actual installed version and direct imports in CI; not a product build. clang-cl remains an alternative, not admitted; it does not eliminate MSVC ABI/SDK/CRT obligations when using the MSVC ecosystem. No full C++23 conformance claim. Probe calls CNG SHA-256, Direct2D/DirectWrite factories, OLE initialization and an empty SetupAPI set; no actual device, USB port or network access. Test is a console fixture only; no product CLI. No artifact upload.

References reviewed 2026-12-25:
- https://learn.microsoft.com/cpp/build/reference/std-specify-language-standard-version (language mode, preview qualification)
- https://learn.microsoft.com/en-us/cpp/build/reference/md-mt-ld-use-run-time-library (consistent static CRT)
- https://learn.microsoft.com/en-us/cpp/windows/deployment-in-visual-cpp (static linking requires rebuild for servicing)
- https://learn.microsoft.com/en-us/cpp/windows/redistributing-visual-cpp-files (licensed users and redistributable terms)
- https://learn.microsoft.com/visualstudio/releases/2022/redistribution (distributable list)
- https://www.microsoft.com/licensing/guidance/Visual-Studio (license eligibility)
- https://github.com/actions/runner-images/blob/main/images/windows/Windows2022-Readme.md (floating image, actual tool versions recorded from CI)

License boundary: hosted build/testing using preinstalled tools only; no compiler or SDK distribution, no paid installation. Public visibility is not an open-source license. Exact local tool license and rights for distribution, notices and static CRT servicing remain release conditions. Do not infer owner entitlement from runner availability. Native system DLLs remain OS dependencies; direct import screen is not a clean Windows 11 deployment test. No real toolchain acceptance until exact probe receipt reviewed.
