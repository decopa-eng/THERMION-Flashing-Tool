"""P06-04 synthetic-only Windows resource packaging experiment.

No vendor inputs, private paths, network client, device operations or release
output. Requires Python 3.10+ as a development tool, not an app dependency.
"""
from __future__ import annotations
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import stat
import struct

# Reviewed exact two-builder canonical source identity, not a caller-provided hash.
# 2453f59e6950e064e4fa3a2b29105371fa05b35a, run 51977701379, A/B actual build logs and compare.
BASE_HASH = "446a217ac67f250f4c04dbf9196c1b1da8389b971e5347722136cf85d89efa00"
BASE_SIZE = 365056
# Exact linked identities from two clean static-audited builds in run 51977701270.
# Resource readback and execution were blocked by the superseded base hash pin;
# fresh complete packaging verification required. No caller pin or auto-admission.
LINKED_HASH = "f6953fbe3489c67681c0b69bde7aafefe0659e53c1868d5b4f1948c04477b0ab"
LINKED_SIZE = 1737216
MAGIC = b"THMSYN01"
RESOURCE_ID = 31000
RESOURCE_TYPE = 10  # RT_RCDATA
ROLES = ((0, 0, 21648), (1, 32768, 3072), (2, 36864, 20480),
         (3, 57344, 8192), (4, 65536, 1318176))
HEADER = struct.Struct("<8sII")
ENTRY = struct.Struct("<III32s")
PAYLOAD_SIZE = sum(length for _, _, length in ROLES)
RESOURCE_SIZE = HEADER.size + len(ROLES) * ENTRY.size + PAYLOAD_SIZE
EXE_CAP = 5_000_000


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fixture(role: int, length: int) -> bytes:
    # Explicit synthetic marker, not bootable firmware. Repeat deterministic
    # SHA-256 blocks to exercise byte-for-byte preservation.
    seed = hashlib.sha256(f"THERMION SYNTHETIC ONLY ROLE {role}".encode("ascii")).digest()
    marker = b"NOT-FIRMWARE-SYNTHETIC-ONLY\x00"
    return (marker + seed * ((length + len(seed) - 1) // len(seed)))[:length]


def build_resource() -> bytes:
    entries, bodies = [], []
    for role, address, length in ROLES:
        body = fixture(role, length)
        entries.append(ENTRY.pack(role, address, length, hashlib.sha256(body).digest()))
        bodies.append(body)
    result = HEADER.pack(MAGIC, 1, len(ROLES)) + b"".join(entries + bodies)
    verify_resource(result)
    return result


def verify_resource(data: bytes) -> list[dict]:
    if len(data) != RESOURCE_SIZE:
        raise ValueError("resource length")
    if HEADER.unpack_from(data) != (MAGIC, 1, len(ROLES)):
        raise ValueError("synthetic format/version/count")
    pos = HEADER.size + len(ROLES) * ENTRY.size
    identities = []
    for n, expected in enumerate(ROLES):
        role, address, length, sha = ENTRY.unpack_from(data, HEADER.size + n * ENTRY.size)
        if (role, address, length) != expected:
            raise ValueError("role/layout/size")
        body = data[pos:pos + length]
        if hashlib.sha256(body).digest() != sha or body != fixture(role, length):
            raise ValueError("synthetic identity")
        identities.append(dict(role=role, offset=address, bytes=length, sha256=sha.hex()))
        pos += length
    if pos != len(data):
        raise ValueError("trailing bytes")
    return identities


def pe_sections(data: bytes) -> dict:
    if len(data) < 264 or len(data) >= EXE_CAP or data[:2] != b"MZ":
        raise ValueError("bounded DOS image")
    pe, = struct.unpack_from("<I", data, 60)
    if pe < 64 or pe > len(data) - 264 or data[pe:pe + 4] != b"PE\x00\x00":
        raise ValueError("PE header")
    machine, count = struct.unpack_from("<HH", data, pe + 4)
    opt_size, = struct.unpack_from("<H", data, pe + 20)
    opt = pe + 24
    if machine != 0x8664 or not 1 <= count <= 96 or opt_size < 240:
        raise ValueError("x64 PE layout")
    if opt + opt_size + 40 * count > len(data):
        raise ValueError("PE section table")
    magic, = struct.unpack_from("<H", data, opt)
    subsystem, flags = struct.unpack_from("<HH", data, opt + 68)
    if magic != 0x20B or subsystem != 2 or flags & 0x4160 != 0x4160:
        raise ValueError("PE mitigations")
    security = struct.unpack_from("<II", data, opt + 112 + 4 * 8)
    if security != (0, 0):
        raise ValueError("signed image not admitted")
    result = {}
    for n in range(count):
        at = opt + opt_size + n * 40
        name = data[at:at+8].rstrip(b"\x00").decode("ascii")
        vsize, va, size, raw = struct.unpack_from("<IIII", data, at + 8)
        if not name or name in result or raw + size > len(data):
            raise ValueError("section bounds")
        result[name] = dict(va=va, vsize=vsize, bytes=size, sha256=digest(data[raw:raw+size]))
    return result


def regular_bytes(path: Path, cap: int) -> bytes:
    # This is a trusted development workspace, not a hostile-path boundary.
    # Reject leaf reparse points and cap reads; exact content identity is the
    # admission criterion. No arbitrary manufacturer file is ever read.
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("regular local file required")
    with path.open("rb") as stream:
        data = stream.read(cap + 1)
    if not data or len(data) > cap:
        raise ValueError("input size")
    return data


def win_api():
    if os.name != "nt":
        raise OSError("Windows resource APIs required")
    from ctypes import wintypes as w
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    def bind(name, restype, *args):
        f = getattr(k, name)
        f.restype, f.argtypes = restype, args
        return f
    ptr = ctypes.c_void_p
    return (
        bind("LoadLibraryExW", w.HMODULE, w.LPCWSTR, w.HANDLE, w.DWORD),
        bind("FindResourceExW", w.HRSRC, w.HMODULE, ptr, ptr, w.WORD),
        bind("SizeofResource", w.DWORD, w.HMODULE, w.HRSRC),
        bind("LoadResource", w.HGLOBAL, w.HMODULE, w.HRSRC),
        bind("LockResource", ptr, w.HGLOBAL),
        bind("FreeLibrary", w.BOOL, w.HMODULE),
    )


def extract(path: Path, *, required: bool = True) -> bytes | None:
    load, find, size, resource, lock, free = win_api()
    # Datafile + image-resource only, no DLL initialization or code execution.
    h = load(str(path.resolve(strict=True)), None, 0x22)
    if not h:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        r = find(h, RESOURCE_TYPE, RESOURCE_ID, 0)
        if not r:
            error = ctypes.get_last_error()
            if not required and error in (1812, 1813, 1814, 1815):
                return None
            raise ctypes.WinError(error)
        n = size(h, r)
        if n != RESOURCE_SIZE:
            raise ValueError("resource size")
        block = resource(h, r)
        pointer = lock(block) if block else None
        if not pointer:
            raise ValueError("resource read")
        return ctypes.string_at(pointer, n)
    finally:
        if not free(h):
            raise ctypes.WinError(ctypes.get_last_error())


def write_exact(path: Path, data: bytes) -> None:
    if path.exists():
        if regular_bytes(path, len(data)) != data:
            raise ValueError("generated file identity differs; use fresh build directory")
        return
    with path.open("xb") as stream:
        stream.write(data)


def generate(directory: Path) -> None:
    root = directory.resolve(strict=True)
    if any((p / ".git").exists() for p in (root, *root.parents)):
        raise ValueError("generated resource must be outside repository")
    payload = root / "fixture.payload"
    path = payload.as_posix()
    if any(c in path for c in ('"', '\r', '\n')):
        raise ValueError("resource path")
    write_exact(payload, build_resource())
    # Neutral language; quote the exact generated path for the SDK compiler.
    rc = f'LANGUAGE 0, 0\n{RESOURCE_ID} RCDATA "{path}"\n'.encode("utf-8")
    write_exact(root / "fixture.rc", rc)


def require_linked_identity(data: bytes) -> None:
    if len(data) != LINKED_SIZE or digest(data) != LINKED_HASH:
        raise ValueError("exact previously tested synthetic linked preview required")


def inspect_linked(base: Path, linked: Path) -> dict:
    original = regular_bytes(base, BASE_SIZE)
    if len(original) != BASE_SIZE or digest(original) != BASE_HASH:
        raise ValueError("exact previously tested canonical preview required")
    pe_sections(original)
    if extract(base, required=False) is not None:
        raise ValueError("base already has reserved resource")
    output = regular_bytes(linked, EXE_CAP - 1)
    require_linked_identity(output)
    sections = pe_sections(output)
    recovered = extract(linked)
    if recovered != build_resource():
        raise ValueError("resource readback mismatch")
    identities = verify_resource(recovered)
    if regular_bytes(base, BASE_SIZE) != original:
        raise ValueError("base changed")
    if regular_bytes(linked, EXE_CAP - 1) != output:
        raise ValueError("linked image changed")
    return dict(schema=1, scope="SYNTHETIC_PACKAGING_PREPARATION_ONLY",
                baseSha256=BASE_HASH, exeSha256=digest(output), exeBytes=len(output),
                resourceSha256=digest(recovered), resourceBytes=len(recovered),
                payloadBytes=PAYLOAD_SIZE, roles=identities, sections=sections,
                linkTimeResource=True, vendorData=False, physicalAccess=False,
                runtimePackageAdmission=False, brandVerified=False, finalRelease=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", type=Path, required=True)
    args = parser.parse_args()
    generate(args.generate)


if __name__ == "__main__":
    main()
