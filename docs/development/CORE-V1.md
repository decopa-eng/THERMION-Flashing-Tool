# M01 core v1 — P02-01

Pure C++23 subset, no OS/device/UI I/O or imported runtime dependencies. Header-only target thermion_core. No permission, lease, device or cryptographic identity construction. M09 remains sole mutation-permit issuer. Original implementation.

Contracts:
- Result<T> = std::expected<T, Error>; typed finite error codes, no secret strings. Unsigned arithmetic only (explicit checked domain; reject signed inputs at compile time); zero alignment invalid; non-power-of-two alignment supported. Callers must check every result.
- ByteRange half-open [begin,end), empty allowed at boundary. Logical caller limit does not authorize flash. Construction checked before addition.
- OwnedBytes copies input and enforces caller-supplied cap before allocation. Move-only, no mutable or temporary view; borrow requires live unmoved owner. Caller must provide valid input span and independently bounded cap. Allocation errors converted to typed error. Not a secure memory/zeroization facility.
- CancellationSource sole movable source; token can be copied, default/moved-from/orphaned token fails closed. Standard stop-state thread safety, source lifetime must outlive concurrent request. Cooperative only, not proof that I/O completed.
- Clock abstract injectable monotonic microsecond domain; Deadline checked addition and zero at expiry; ClockCursor detects backward samples, propagates errors and requires serialized access. Never mix clock domains. No OS clock or sleep.
- M01 exports no authority. Header and link boundary checked; broader graph and production composition still P02-06 and later.

Test fixture: exhaustive 8-bit add/sub/mul and alignment operand pairs; small half-open range triples, 64-bit extremes, type-level ownership and immutability, cancellation source destruction/move/cross-thread request, clock regressions and overflow. Linux normal and ASan/UBSan; Windows pinned observed P01-02 toolchain with explicit identity drift check. Standard free runners only. No hardware, vendor bytes, product release or feature/gate acceptance. No test artifact uploaded.

Review refinement: explicitly exclude cv-qualified integer template parameters and bool from arithmetic contracts, add compile-time negative checks, and check immediate deadline construction before dereference. The source/target boundary scanner is a narrow guard, not general semantic dependency proof.
