# P06-05 / P09-02 — Toolchain rights and servicing evidence checklist

2026-12-26, preparation-only review at 814302434d69aca239bb11b42968af0a3bc5a013. No formal admission, legal certification, license grant, purchase, toolchain upgrade or product release. Historical P01 receipts remain immutable.

## Evidence already available

- Exact scoped development profile: Visual Studio 17.0, MSVC 14.44.35207, SDK/UCRT 10.0.26100.0, compiler MSVC 19.44.35230.0; tool SHA-256 identities in [TOOLCHAIN-PROFILE.json](../research/TOOLCHAIN-PROFILE.json). Existing hosted synthetic candidate proofs are not the owner's installed-product entitlement or redistributable-license receipt.
- Canonical unsigned preview statically links the CRT (/MT). Actual inspected preview directly imports eight OS DLLs; no separate Visual C++ runtime DLL or compiler/SDK installer accompanies the preview. This does not establish the full linked-object inventory, transitive OS dependency closure or redistribution permission.
- Official [Visual Studio 2022 redistribution list](https://learn.microsoft.com/en-us/visualstudio/releases/2022/redistribution) identifies permitted unmodified distributable files subject to software terms, and excludes nonredistributable debug runtime directories. It is not evidence of entitlement for this owner, and is not by itself a grant for every object embedded by /MT.
- Official [license directory](https://visualstudio.microsoft.com/license-terms/) identifies [Community 2022 terms](https://visualstudio.microsoft.com/license-terms/vs2022-ga-community/) and [Diagnostic Build Tools 2022 terms](https://visualstudio.microsoft.com/license-terms/vs2022-ga-diagnosticbuildtools/). The directory and landing pages were located; exact installed-edition agreement text and entitlement were not established from them. Do not treat a public repository, free CI, or absence of a separate DLL as a license determination. [Redistribution guidance](https://learn.microsoft.com/en-us/cpp/windows/redistributing-visual-cpp-files?view=msvc-170) also conditions redistribution on applicable terms.
- Microsoft [deployment guidance](https://learn.microsoft.com/en-us/cpp/windows/choosing-a-deployment-method?view=msvc-170) prefers dynamically linked libraries for servicing: a statically linked program needs replacement following applicable security fixes. Preserve the owner-selected single-file/no-install/offline profile for development; do not silently change it to DLL deployment.
- Microsoft [Visual Studio 2022 servicing policy](https://learn.microsoft.com/en-us/visualstudio/releases/2022/servicing-vs2022) and [lifecycle record](https://learn.microsoft.com/en-us/lifecycle/products/visual-studio-2022) are the appropriate sources for support and servicing status. A historical pinned hash proves identity, not current patch status.

## Release evidence to collect (all open)

| ID | Required evidence | Disposition |
| --- | --- | --- |
| R01 | Actual build edition, product/installer channel, license terms applicable to the installed instance and authorized developer/use; record only sanitized entitlement conclusion, not account or license keys. | OPEN |
| R02 | Exact MSVC/SDK/UCRT toolset version and hashes; identify linked static libraries and applicable object-code terms, applicable SDK and third-party notices. Review generated linker input evidence for the exact release profile. | OPEN |
| R03 | Confirm permission for intended distribution; separate project-source licensing, embedded third-party code, manufacturer firmware and logo provenance. Local authorized use is not public redistribution. Owner decision where required. | OPEN |
| R04 | Record supported build/servicing status and relevant security advisories at release; when an applicable fix changes embedded CRT/toolchain code, rebuild under a reviewed profile, rerun exact host, reproducibility, import, resource, clean-client and applicable device acceptance checks; retire superseded release identity. No auto-update or unapproved upgrade. | OPEN |
| R05 | Review actual package contents and signed/unsigned release identity, applicable notices and no forbidden binaries. No private or vendor artifact to public CI. | OPEN |

These are evidence prompts within existing P06/P09 conditions, not new formal task IDs or waived gates. No independent legal opinion; owner/appropriate licensing authority must resolve the rights decision. The native security scanner launcher is not available in this environment. A full scan can be initiated separately using Daybreak New Scan, without claiming one here. No further unchanged hosted reruns warranted by these documentation-only observations.
