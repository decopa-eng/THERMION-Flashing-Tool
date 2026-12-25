# Independent standard-library zlib decoder; test-only, never product dependency.
import subprocess, sys, zlib
rows = subprocess.check_output([sys.argv[1], "--fixtures"], text=True, timeout=30).splitlines()
assert len(rows) == 568, len(rows)
compressed = stored = 0
for row in rows:
    original, wire = map(bytes.fromhex, row.split())
    assert 0 < len(original) <= 4096 and len(wire) <= len(original) + 11
    d = zlib.decompressobj()
    decoded = d.decompress(wire, len(original) + 1)
    assert decoded == original and d.eof and not d.unconsumed_tail and not d.unused_data
    assert int.from_bytes(wire[-4:], "big") == zlib.adler32(original)
    # Negative reference checks: checksum damage and truncation cannot succeed.
    damaged = wire[:-1] + bytes([wire[-1] ^ 1])
    try:
        zlib.decompress(damaged)
    except zlib.error:
        pass
    else:
        raise AssertionError("corrupt checksum accepted")
    truncated = zlib.decompressobj()
    truncated.decompress(wire[:-1], len(original) + 1)
    assert not truncated.eof
    mode = (wire[2] >> 1) & 3
    assert mode in (0, 1)
    compressed += mode == 1
    stored += mode == 0
assert compressed and stored
print(f"RFC1950_ORACLE_PASS fixtures={len(rows)} fixed={compressed} stored={stored} runtime={zlib.ZLIB_RUNTIME_VERSION}")
