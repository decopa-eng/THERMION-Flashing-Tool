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
import tempfile

BASE_HASH = "35315967eef67a5031fa37d6d11246ed74e379ffdabe327445a207e429eed789"
BASE_SIZE = 258560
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
        bind("BeginUpdateResourceW", w.HANDLE, w.LPCWSTR, w.BOOL),
        bind("UpdateResourceW", w.BOOL, w.HANDLE, ptr, ptr, w.WORD, ptr, w.DWORD),
        bind("EndUpdateResourceW", w.BOOL, w.HANDLE, w.BOOL),
        bind("LoadLibraryExW", w.HMODULE, w.LPCWSTR, w.HANDLE, w.DWORD),
        bind("FindResourceExW", w.HRSRC, w.HMODULE, ptr, ptr, w.WORD),
        bind("SizeofResource", w.DWORD, w.HMODULE, w.HRSRC),
        bind("LoadResource", w.HGLOBAL, w.HMODULE, w.HRSRC),
        bind("LockResource", ptr, w.HGLOBAL),
        bind("FreeLibrary", w.BOOL, w.HMODULE),
    )


def extract(path: Path, *, required: bool = True) -> bytes | None:
    _, _, _, load, find, size, resource, lock, free = win_api()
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


def embed(path: Path, data: bytes) -> None:
    verify_resource(data)
    begin, update, end, *_ = win_api()
    h = begin(str(path.resolve(strict=True)), False)
    if not h:
        raise ctypes.WinError(ctypes.get_last_error())
    buffer = ctypes.create_string_buffer(data)
    if not update(h, RESOURCE_TYPE, RESOURCE_ID, 0, buffer, len(data)):
        err = ctypes.get_last_error()
        end(h, True)
        raise ctypes.WinError(err)
    if not end(h, False):
        raise ctypes.WinError(ctypes.get_last_error())


def package(base: Path, destination: Path) -> dict:
    original = regular_bytes(base, BASE_SIZE)
    if len(original) != BASE_SIZE or digest(original) != BASE_HASH:
        raise ValueError("exact previously tested canonical preview required")
    before = pe_sections(original)
    if extract(base, required=False) is not None:
        raise ValueError("base already has reserved resource")
    # Caller must use a new trusted local folder outside any repository.
    # Publish without overwriting. No upload or device/provider operation.
    parent = destination.parent.resolve(strict=True)
    if any((p / ".git").exists() for p in (parent, *parent.parents)):
        raise ValueError("output inside repository")
    if destination.name != "THERMION-Synthetic-Preview.exe":
        raise ValueError("synthetic-only output name")
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("output exists")
    payload = build_resource()
    with tempfile.TemporaryDirectory(prefix="thermion-synthetic-", dir=parent) as temp:
        staged = Path(temp) / destination.name
        staged.write_bytes(original)
        embed(staged, payload)
        output = regular_bytes(staged, EXE_CAP - 1)
        after = pe_sections(output)
        # Ensure the original code/data sections are unchanged, including RVA.
        if {k:v for k,v in before.items() if k != ".rsrc"} != {k:v for k,v in after.items() if k != ".rsrc"}:
            raise ValueError("non-resource PE sections changed")
        recovered = extract(staged)
        if recovered != payload:
            raise ValueError("resource readback mismatch")
        identities = verify_resource(recovered)
        if regular_bytes(base, BASE_SIZE) != original:
            raise ValueError("base changed")
        # Windows rename fails if destination already exists. No replace.
        os.rename(staged, destination)
    return dict(schema=1, scope="SYNTHETIC_PACKAGING_PREPARATION_ONLY",
                baseSha256=BASE_HASH, exeSha256=digest(output), exeBytes=len(output),
                resourceSha256=digest(payload), resourceBytes=len(payload),
                payloadBytes=PAYLOAD_SIZE, roles=identities, nonResourceSectionsUnchanged=True,
                vendorData=False, physicalAccess=False, runtimePackageAdmission=False,
                brandVerified=False, finalRelease=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = package(args.base, args.output)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
