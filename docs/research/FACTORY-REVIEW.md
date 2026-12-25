# P01-04 — Factory evidence and trust policy

2026-12-25 | DESIGN | [Machine record](FACTORY-EVIDENCE.json). Reopened original owner-supplied archive locally. Both ZIP CRC checks passed, archive SHA-256 matched architecture, five exact backup-folder files and configuration offsets matched all pinned roles. Config was not UTF-8; strict GB18030 decode succeeded. No raw private configuration, logs, device identifiers, manufacturer binaries or executable published or executed.

| Role | Offset | Bytes | SHA-256 |
|---|---:|---:|---|
| bootloader | 0x000000 | 21648 | d4321f3f93aac5205c59d49901d9c6f745481a8f7d05a34a1457e9e8ff4ae29a |
| partition | 0x008000 | 3072 | 44a9e7571711282ceae73a5210ca53483080bab41e0229ad3b0c467e93254a92 |
| nvs | 0x009000 | 20480 | 1f55ffcddc1fce4d4ab43d09da1f8e58730a19bf3aadd78331c3eaaa8b9b4410 |
| ota_metadata | 0x00e000 | 8192 | 7d2c7ac4888bfd75cd5f56e8d61f69595121183afc81556c876732fd3782c62f |
| application | 0x010000 | 1318176 | dff7b17f1366da40e551246ea4813b050d7d0753bf4688a18e9c0c6db8efd79a |

Two ESP32-C3 images passed segment bounds, XOR and appended SHA-256 (3 and 6 segments), DIO and 4 MiB header declarations. Partition table: six nonoverlapping bounded entries, MD5 and erased padding verified; NVS and OTA metadata are entirely FF. Header declarations do not prove installed capacity/security or board identity. Utility sector protection is disabled in original configuration; not a tool policy. Total exact role bytes 1371568, nominal 4 KiB footprint 1376256 bytes / 336 sectors. **4688 bytes within nominal sectors lie outside exact role lengths and must be retained.** 2822736 total bytes outside roles preserved, including OTA1/SPIFFS/coredump. Actual physical erase footprint remains provider-qualified only. No full chip erase, header patch or automatic boot.

## Trust and intake rules
- Manifest identity is a comparison anchor, not a trust grant. Never trust a manifest supplied alongside unknown bytes without independent trust.
- Use strict schema and unique role identifiers; reject missing/extra/duplicate roles, wrong length/hash/offset, unknown board profile, malformed or oversized content. Filename alone cannot confer trust. No executable or configuration ingestion.
- For this factory profile only use the exact five catalog identities; if loose files are recognized by hash and length, map role from pinned catalog, not filename or external offsets. Recheck bytes after immutable staging, immediately before planning and use; reject mismatches. No automatic device action from import.
- Separate content-match, owner-authorized provenance, board/geometry/security qualification, provider capability, verified full backup, physical isolation and explicit destructive permit. A package result cannot issue a permit.
- Full-image expected-after comparison retains every byte not in the five exact role intervals, including partial sector tails and all unlisted regions. Actual provider erase footprint remains unqualified; reject if preservation cannot be proven.
- Source manufacturer config provides historical mapping only. Do not execute original utility, reuse its settings or infer its security protection from configured range. NVS and OTA erased source bytes reset those regions only; optional configuration preservation is a distinct plan, not exact factory recovery.
- Retain old OTA1 risk disposition; no auto boot. Owner-local packaging only; public CI synthetic only; private data and binaries never committed. Vendor cryptographic authenticity and redistribution rights remain unverified.

## Review
Architecture source role equality 5/5, outer/inner CRC 2/2, image checks 2/2, partition table 6 records, erased stores 2/2. Abstract in-memory policy fixtures 15/15 expected outcomes, including missing/duplicate/extra role, incorrect digest/length/address, changed staging, unknown provenance/schema/profile and implicit device access. These are model decisions, not implementation or archive-parser security tests. Manufacturer signature and redistribution rights not established. Physical admission false. Exact source content match is distinct from authenticity, authorization and real device compatibility. P01-05 next.
