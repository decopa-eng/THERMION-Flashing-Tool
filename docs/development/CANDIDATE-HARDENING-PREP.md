# P06-05 candidate hardening preparation

Baseline 9af59991e602042c32adb7ba0d274730b6b492a7. P06-01 remains IN_PROGRESS; no formal P06-05 admission. Same-agent scoped review.

Observed gap: design CI checked a short filename blacklist only; it did not reject Git symlinks/gitlinks, nested private directories, disguised binary content, LFS pointers or unreviewed action pins. The new indexed-blob hygiene check uses bounded UTF-8 validation, a path/type allowlist and exact conventional block-style action pins; includes self-tests. It is deliberately not a secret scanner, complete YAML parser, malware detector, SBOM or independent security certification. Text can still contain private data. Explicitly review new file types and actions before changing the allowlist.

CI-only dependency license supplement to the historical P01 register (not altering its receipts):
- actions/upload-artifact at cf430e030ddbb5b0abf93d22962f4752f3646cd9, LICENSE blob a67dca8b4f65d6bd351f6b1e333ce2cd84d843a5, MIT.
- actions/download-artifact at 9000827ccba6bdab643e8b6fd33ac0654aef8333, LICENSE blob a67dca8b4f65d6bd351f6b1e333ce2cd84d843a5, MIT.
Both LICENSE files read at exact pins; checkout already in S11. CI-only, not a runtime dependency or a complete transitive license review. Static CRT entitlement, SDK terms, project license, vendor and brand rights, stub payload and licenses remain unresolved. No GPL source/runtime admission. No new third-party dependency or hardware operation.

Prior exact packaging candidate 6151d0c5f8d7ed5682574912cc99b863e91a7862: five push workflows verified completed success (51872843928, 51872843974, 51872843995, 51872844083, 51872843959). Baseline 9af59991e602042c32adb7ba0d274730b6b492a7 design run 51873512795 completed success. These are prior results, not evidence that the new check passed. New commit must be verified separately; full host/regression, feature trace, native dependency closure, license and security audit remain open. No release or physical admission.
