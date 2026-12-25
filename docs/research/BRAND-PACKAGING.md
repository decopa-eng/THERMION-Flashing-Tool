# P01-06 — Brand and owner-local single-EXE packaging

2026-12-25 | DESIGN | [Machine record](BRAND-PACKAGING.json).

## Approved identity, exact asset deferred
Brushed-metal hexagon, silver central T monogram, cyan/turquoise precision accents, thermal-orange core, power-symbol O in THERMION wordmark, dark anthracite premium theme. Tagline: **Precision Thermal Intelligence**. Recovered from prior owner approval; exact source bytes, palette and typography not recovered. The two complete main tree inventories at 53ed7e8f98a44484f4d49267ba28d90a17b4662a and 292dae267621f81b2ae30553779daa0837a5b574, mounted files and conversation/Library retrieval did not identify an exact approved asset. This is a bounded search, not proof the asset never exists. Concept SVG colors are not evidence of the approved palette. Do not redraw or replace the approved asset.
- Original master source or exact owner-approved raster/vector export and approved palette reference
- Source provenance and owner permission for intended local use; separate permission for public redistribution
- SHA-256 of original, asset version, dimensions/format, exact palette and typography identity (if applicable)
- Derived icon/scale variants have their own digest and transformation record; owner-approved visual comparison, no invented replacement
- P05-06 remains BLOCKED if exact source or rights unavailable; P06-04 depends on P05-06. Neutral synthetic UI placeholder permitted only for development and never accepted as brand.

## Packaging contract
- **publicProfile:** Synthetic-only development/CI; no factory BIN, private brand bytes, personal EXE, dumps or credentials; no real device operation from CI. Synthetic package cannot obtain a real mutation permit.
- **localProfile:** Owner-local controlled build outside public checkout/artifact upload paths, exact five immutable verified inputs and approved brand assets, no network fetch, no installer, no app updater or CLI. No personal EXE publication or redistribution absent rights.
- **format:** Candidate Win32 PE RCDATA, fixed versioned role IDs and independent length/hash metadata, standard icon/version/manifest resources; asInvoker, Per-Monitor V2. Read resource spans with checked size and bounds; never execute resource data, extract helper executable or trust package metadata as permit.
- **integrity:** Independent trusted catalog and owner-authorized acquisition, exact decompressed size/hash, no missing/duplicate/extra role, staged bytes reverified. Host executable signing distinct from firmware authenticity; if signed, sign final artifact after resource embedding and verify signature; record unsigned/signed identities separately. No signing key or paid service assumed.
- **performance:** Raw RCDATA is default baseline for minimal code and memory; independent per-role compressed resources candidate only after P04 codec/security and P06 paired EXE/working-set/time measurements. No whole-package decompression at startup; bounded streaming on demand, exact output cap, complete stream, no trailing data; release never weakens backup/readback to hit size. Compression storage framing separate from serial transfer.
- **privacy:** Local restricted non-reparse output path, no public uploads/logs, no private paths in receipts. Portable executable creates ACL-restricted local data only as needed. No claim encryption or self-update. Verify exact artifact on clean Windows 11 offline, native dependencies and preexisting USB driver caveat.

Win32 [RCDATA](https://learn.microsoft.com/en-us/windows/win32/menurc/rcdata-resource) and [resource loading](https://learn.microsoft.com/en-us/windows/win32/menurc/finding-and-loading-resources) are native candidates, [Per-Monitor V2](https://learn.microsoft.com/en-us/windows/win32/hidpi/high-dpi-desktop-application-development-on-windows) the proposed DPI profile, and [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) an optional later signing/verification mechanism. No dependency or certificate admitted by this record.

## Actual local payload experiment
Five exact source members, hash/length match; zlib 1.3.1, individual RFC1950 streams, 20/20 byte-exact bounded round trips. No private bytes or compressed streams committed.

| Role | Raw | L1 | L3 | L6 | L9 |
|---|---:|---:|---:|---:|---:|
| bootloader | 21648 | 13696 | 13511 | 13235 | 13234 |
| partition | 3072 | 165 | 162 | 148 | 148 |
| nvs | 20480 | 113 | 113 | 43 | 43 |
| ota_metadata | 8192 | 59 | 59 | 31 | 31 |
| application | 1318176 | 728217 | 709792 | 685710 | 684756 |
| Total | 1371568 | 742250 | 723637 | 699167 | 698212 |

Raw payload leaves 3628432 bytes against the 5,000,000-byte exclusive goal before all other PE overhead. Level 6 saves 672401 bytes in isolated payload; level 9 adds only 955 bytes of saving. Raw baseline chosen to avoid unqualified codec and startup cost; compare compressed option only with actual product benchmark. No actual EXE, CPU, memory or startup measurement.

## Review and exit
31/31 abstract policy decisions matched expected; hypothetical qualifying local flags are not actual rights or physical permission. Public profile denies vendor bytes, real device, private upload and brand claim; local profile denies missing exact inputs, provenance, brand, rights, unsafe output, unverified resources and unqualified compression. All admission flags false. P01-06 design task may close with explicit deferred asset disposition as required by plan; P05-06/P06-04 remain open. Next P01-07.

Second review: public prohibitions now require explicit false, rather than accepting falsy unknown values. All 26 previous decisions replayed and five unknown-field cases added; 31/31 passed. Asset and executable admission remain false.
