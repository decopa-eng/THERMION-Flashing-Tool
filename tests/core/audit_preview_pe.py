"""Bounded static PE import audit for the unsigned offline preview only.

Never load or execute an input. Not a general PE loader, SBOM, dynamic
dependency analysis, or proof of absence of hardware/network behavior.
"""
import hashlib
import pathlib
import re
import struct
import sys

CAP = 8 * 1024 * 1024
DLLS = frozenset(("comdlg32.dll", "d2d1.dll", "dwrite.dll", "gdi32.dll",
                  "kernel32.dll", "ntdll.dll", "ole32.dll", "user32.dll"))
ORDINALS = frozenset((("d2d1.dll", 1),))
# Reviewed normal preview artifacts 17892970225 and 17892224285.
# Case-normalized DLL, exact symbol; sort without deduplicating.
# Prior verified inventory plus exactly USER32!LoadIconW for the fixed PE icon.
INVENTORY_SHA256 = "3675d6118ba3c41f4c56c05620f52276ee3ba1ade72034a2f6f3f607dc665304"
FORBIDDEN = re.compile(
    r"^(?:SetupDi|CM_Get_Device_Interface|WinUsb_|HidD_|HidP_|"
    r"WinHttp|InternetOpen|InternetConnect|HttpSendRequest|WSA|"
    r"(?:Set|Get)Comm(?:State|Timeouts|Properties|Mask|ModemStatus|Config)|"
    r"(?:Set|Get)DefaultCommConfig|ClearCommError|ClearCommBreak|SetCommBreak|"
    r"PurgeComm|EscapeComm|TransmitComm|WaitComm|SetupComm|"
    r"DeviceIoControl|NtDeviceIoControlFile|CreateProcess|ShellExecute)"
    , re.I)


class Invalid(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Invalid(reason)


def inspect(data, expected=DLLS, expected_ordinals=ORDINALS):
    def read(fmt, at):
        size = struct.calcsize(fmt)
        require(0 <= at <= len(data) - size, "field bounds")
        return struct.unpack_from(fmt, data, at)[0]

    require(64 <= len(data) <= CAP and data[:2] == b"MZ", "DOS/size")
    pe = read("<I", 60)
    require(pe >= 64 and data[pe:pe + 4] == b"PE\0\0", "PE signature")
    count, opt_size = read("<H", pe + 6), read("<H", pe + 20)
    opt = pe + 24
    require(read("<H", pe + 4) == 0x8664 and 1 <= count <= 96
            and opt_size >= 240 and opt + opt_size + count * 40 <= len(data),
            "x64 section/optional header")
    require(read("<H", opt) == 0x20B and read("<H", opt + 68) == 2
            and read("<H", opt + 70) & 0x4160 == 0x4160, "GUI mitigations")
    require(read("<I", opt + 108) == 16, "data-directory count")
    hdr = read("<I", opt + 60)
    require(opt + opt_size + count * 40 <= hdr <= len(data), "header span")
    sections = []
    initialized = []
    entry = read("<I", opt + 16)
    executable_entry = False
    for i in range(count):
        off = opt + opt_size + i * 40
        vs, va, rs, rp = (read("<I", off + k) for k in (8, 12, 16, 20))
        extent = max(vs, rs)
        flags = read("<I", off + 36)
        executable = bool(flags & 0x20000000)
        writable = bool(flags & 0x80000000)
        require(not (executable and writable), "writable executable section")
        # Entry must be initialized executable bytes, not virtual zero-fill,
        # raw alignment padding or a header. This is a scoped preview policy.
        if executable and va <= entry < va + min(vs, rs):
            executable_entry = True
        require(extent > 0 and va >= hdr and va + extent <= 2**32, "virtual section")
        require(not rs or (rp >= hdr and rp + rs <= len(data)), "raw section")
        for v, e, p, n in sections:
            require(va + extent <= v or v + e <= va, "overlapping RVA sections")
            if rs and n:
                require(rp + rs <= p or p + n <= rp, "overlapping raw sections")
        sections.append((va, extent, rp, rs))
        initialized.append((va, min(vs, rs), rp, executable))
    require(entry != 0 and executable_entry, "entry not in file-backed executable section")

    def locate(rva, length):
        for va, _, rp, rs in sections:
            if va <= rva and rva - va + length <= rs:
                return rp + rva - va, rs - (rva - va)
        raise Invalid("unmapped file-backed RVA")

    def name(rva):
        off, remain = locate(rva, 1)
        end = data.find(b"\0", off, off + min(remain, 256))
        require(end > off, "invalid import string")
        raw = data[off:end]
        require(all(0x21 <= b <= 0x7e for b in raw), "non-ASCII import string")
        return raw.decode("ascii")

    def directory(index):
        return read("<I", opt + 112 + index * 8), read("<I", opt + 116 + index * 8)

    # No signed, bound, or delay-loaded preview images are admitted here.
    for index in (4, 11, 13):
        require(directory(index) == (0, 0), "unexpected certificate/bound/delay directory")
    # No TLS directory is expected in this exact preview profile; reject
    # loader callbacks/implicit TLS rather than attempting to interpret them.
    require(directory(9) == (0, 0), "unexpected TLS directory")
    # Scoped x64 load-config policy. Microsoft PE Format and PE metadata:
    # https://learn.microsoft.com/en-us/windows/desktop/debug/pe-format
    # https://learn.microsoft.com/en-us/windows/win32/secbp/pe-metadata
    # A header CFG flag alone is not evidence of a valid GFIDS table.
    def initialized_offset(rva, length, reason, executable_only=False):
        for va, extent, rp, executable in initialized:
            if (va <= rva and rva - va + length <= extent
                    and (not executable_only or executable)):
                return rp + rva - va
        raise Invalid(reason)

    config_rva, config_size = directory(10)
    require(config_rva and 148 <= config_size <= 4096, "CFG load-config directory")
    config = initialized_offset(config_rva, config_size, "CFG load-config bounds")
    require(148 <= read("<I", config) <= config_size, "CFG load-config structure size")
    base = read("<Q", opt + 24)
    flags = read("<I", config + 144)
    require(flags & 0x500 == 0x500, "CFG instrumentation/table flags")
    stride = 4 + (flags >> 28)
    # This preview uses a cookie, check and dispatch pointer storage; their
    # file-backed locations are checked, not the runtime values stored there.
    for field in (88, 112, 120):
        va = read("<Q", config + field)
        require(base != 0 and va >= base and va - base <= 0xffffffff, "CFG pointer VA")
        initialized_offset(va - base, 8, "CFG pointer bounds")
    table_va, targets = read("<Q", config + 128), read("<Q", config + 136)
    require(1 <= targets <= 4096, "CFG target count")
    require(table_va >= base and table_va - base <= 0xffffffff, "CFG table VA")
    table = initialized_offset(table_va - base, targets * stride, "CFG table bounds")
    previous = -1
    for i in range(targets):
        target = read("<I", table + i * stride)
        require(target > previous, "CFG target ordering")
        initialized_offset(target, 1, "CFG target not initialized executable", True)
        previous = target

    # Scoped AMD64 base-relocation policy. ASLR header bits alone do not
    # establish a usable relocation table. Do not apply relocations.
    require(not (read("<H", pe + 22) & 1), "relocations stripped")
    reloc_rva, reloc_size = directory(5)
    require(reloc_rva and 12 <= reloc_size <= 65536 and reloc_size % 4 == 0,
            "relocation directory size")
    reloc = initialized_offset(reloc_rva, reloc_size, "relocation directory bounds")
    pos, end = reloc, reloc + reloc_size
    last_page = -1
    relocated = set()
    while pos < end:
        require(end - pos >= 8, "relocation block header")
        page, block_size = read("<I", pos), read("<I", pos + 4)
        require(page % 4096 == 0 and page > last_page, "relocation page order/alignment")
        require(12 <= block_size <= end - pos and block_size % 4 == 0,
                "relocation block size")
        last_page = page
        for item in range(pos + 8, pos + block_size, 2):
            value = read("<H", item)
            if value == 0:  # reviewed ABSOLUTE padding
                continue
            require(value >> 12 == 10, "relocation type")
            target = page + (value & 0xfff)
            require(target <= 0xfffffff8, "relocation target overflow")
            initialized_offset(target, 8, "relocation target bounds")
            require(target + 8 <= reloc_rva or target >= reloc_rva + reloc_size,
                    "relocation modifies relocation table")
            require(target not in relocated, "duplicate relocation target")
            relocated.add(target)
            require(len(relocated) <= 8192, "relocation target count")
        pos += block_size
    require(pos == end and relocated, "empty relocation table")
    ordered = sorted(relocated)
    require(all(b - a >= 8 for a, b in zip(ordered, ordered[1:])),
            "overlapping relocation targets")
    require(all(config_rva + field in relocated for field in (88, 112, 120, 128)),
            "CFG VA field missing relocation")

    rva, size = directory(1)
    require(rva and 40 <= size <= 65536, "import directory size")
    off, _ = locate(rva, size)
    found = {}
    seen_ordinals = set()
    terminated = False
    for pos in range(off, off + size - 19, 20):
        lookup, stamp, forward, n, iat = struct.unpack_from("<IIIII", data, pos)
        if not any((lookup, stamp, forward, n, iat)):
            terminated = True
            break
        require(lookup and n and iat and stamp == 0 and forward == 0,
                "unexpected import descriptor")
        dll = name(n).lower()
        require(dll in expected and dll not in found, "unreviewed or duplicate DLL")
        symbols = []
        for idx in range(4096):
            lo, _ = locate(lookup + 8 * idx, 8)
            io, _ = locate(iat + 8 * idx, 8)
            thunk = read("<Q", lo)
            require(read("<Q", io) == thunk, "IAT/lookup mismatch")
            if not thunk:
                break
            if thunk >> 63:
                require(thunk & 0x7FFFFFFFFFFF0000 == 0, "malformed ordinal thunk")
                pair = (dll, thunk & 0xFFFF)
                require(pair in expected_ordinals and pair not in seen_ordinals,
                        "unreviewed or duplicate ordinal import: " + dll + ":" + str(pair[1]))
                seen_ordinals.add(pair)
                symbols.append("#" + str(pair[1]))
                continue
            require(thunk <= 0xFFFFFFFD, "invalid named thunk")
            locate(thunk, 2)
            sym = name(thunk + 2)
            require(not FORBIDDEN.match(sym), "forbidden direct capability import: " + sym)
            symbols.append(sym)
        else:
            raise Invalid("unterminated thunk table")
        require(symbols, "empty import descriptor")
        found[dll] = symbols
    require(terminated and set(found) == expected, "missing terminator or DLL inventory mismatch")
    require(seen_ordinals == expected_ordinals, "ordinal inventory mismatch")
    return found


def inventory_hash(found):
    lines = "".join(f"{dll}\t{sym}\n" for dll in sorted(found)
                    for sym in sorted(found[dll]))
    return hashlib.sha256(lines.encode("ascii")).hexdigest()


def require_inventory(found, expected_hash):
    digest = inventory_hash(found)
    require(digest == expected_hash, "unreviewed import inventory: " + digest)
    return digest


def fixture():
    # Minimal non-executable byte fixture. Exactly one synthetic named import.
    data = bytearray(0x600)
    pe, opt = 0x80, 0x98
    data[:2] = b"MZ"
    data[pe:pe + 4] = b"PE\0\0"
    def put(fmt, off, val):
        struct.pack_into(fmt, data, off, val)
    for fmt, off, val in [
        ("<I", 60, pe), ("<H", pe+4, 0x8664), ("<H", pe+6, 1),
        ("<H", pe+20, 240), ("<H", opt, 0x20b), ("<I", opt+60, 0x200),
        ("<I", opt+16, 0x1200), ("<I", opt+240+36, 0x60000020),
        ("<Q", opt+24, 0x140000000),
        ("<I", opt+112+10*8, 0x1200), ("<I", opt+116+10*8, 148),
        ("<I", 0x400, 148), ("<Q", 0x400+88, 0x1400012b0),
        ("<Q", 0x400+112, 0x1400012b8), ("<Q", 0x400+120, 0x1400012c0),
        ("<Q", 0x400+128, 0x1400012a0), ("<Q", 0x400+136, 2),
        ("<I", 0x400+144, 0x10000500),
        ("<I", 0x4a0, 0x1200), ("<I", 0x4a5, 0x1210),
        ("<I", opt+112+5*8, 0x12d0), ("<I", opt+116+5*8, 16),
        ("<I", 0x4d0, 0x1000), ("<I", 0x4d4, 16),
        ("<H", 0x4d8, 0xa258), ("<H", 0x4da, 0xa270),
        ("<H", 0x4dc, 0xa278), ("<H", 0x4de, 0xa280),
        ("<H", opt+68, 2), ("<H", opt+70, 0x4160), ("<I", opt+108, 16),
        ("<I", opt+120, 0x1000), ("<I", opt+124, 40),
        ("<I", opt+240+8, 0x400), ("<I", opt+240+12, 0x1000),
        ("<I", opt+240+16, 0x400), ("<I", opt+240+20, 0x200),
        ("<I", 0x200, 0x1100), ("<I", 0x20c, 0x1080), ("<I", 0x210, 0x1120),
        ("<Q", 0x300, 0x1180), ("<Q", 0x320, 0x1180)
    ]:
        put(fmt, off, val)
    data[0x280:0x28d] = b"kernel32.dll\0"
    data[0x382:0x38e] = b"GetLastError"
    return data


def self_test():
    good = fixture()
    expected = frozenset(("kernel32.dll",))
    require(inspect(good, expected, frozenset()) == {"kernel32.dll": ["GetLastError"]}, "fixture")
    command_line = good[:]
    command_line[0x382:0x392] = b"GetCommandLineW\0"
    require(inspect(command_line, expected, frozenset()) == {"kernel32.dll": ["GetCommandLineW"]}, "legitimate CRT import")
    denied = 0
    def reject(data):
        nonlocal denied
        try:
            inspect(data, expected, frozenset())
        except Invalid:
            denied += 1
        else:
            raise RuntimeError("negative PE fixture survived")
    # Reason-specific negatives: the import inventory is unchanged.
    for fmt, off, value, reason in [
        ("<I", 0x98+240+36, 0xe0000020, "writable executable section"),
        ("<I", 0x98+240+36, 0x40000040, "entry not in file-backed executable section"),
        ("<I", 0x98+16, 0, "entry not in file-backed executable section"),
        ("<I", 0x98+16, 0x100, "entry not in file-backed executable section"),
        ("<I", 0x98+16, 0x1400, "entry not in file-backed executable section"),
        ("<I", 0x98+240+8, 0x100, "entry not in file-backed executable section"),
        ("<I", 0x98+240+16, 0x100, "entry not in file-backed executable section"),
        ("<I", 0x98+112+9*8, 0x1100, "unexpected TLS directory"),
        ("<I", 0x98+116+9*8, 40, "unexpected TLS directory"),
    ]:
        mutant = good[:]
        struct.pack_into(fmt, mutant, off, value)
        try:
            inspect(mutant, expected, frozenset())
        except Invalid as exc:
            require(str(exc) == reason, "wrong loader-policy rejection: " + str(exc))
            denied += 1
        else:
            raise RuntimeError("negative loader-policy fixture survived")
    print("PE_LOADER_POLICY_SELF_TEST_PASS denials=9")
    # CFG mutations retain the reviewed import inventory and header CFG bit.
    cfg_denials = [
        ("<I", 0x98+112+10*8, 0, "CFG load-config directory"),
        ("<I", 0x98+116+10*8, 147, "CFG load-config directory"),
        ("<I", 0x98+112+10*8, 0x13ff, "CFG load-config bounds"),
        ("<I", 0x400, 149, "CFG load-config structure size"),
        ("<I", 0x400+144, 0x10000100, "CFG instrumentation/table flags"),
        ("<Q", 0x400+88, 0, "CFG pointer VA"),
        ("<Q", 0x400+112, 0x1400013ff, "CFG pointer bounds"),
        ("<Q", 0x400+136, 0, "CFG target count"),
        ("<Q", 0x400+136, 4097, "CFG target count"),
        ("<Q", 0x400+128, 0x13ff, "CFG table VA"),
        ("<Q", 0x400+128, 0x1400013ff, "CFG table bounds"),
        ("<I", 0x4a5, 0x1200, "CFG target ordering"),
        ("<I", 0x4a5, 0x11ff, "CFG target ordering"),
        ("<I", 0x4a5, 0x1400, "CFG target not initialized executable"),
    ]
    for fmt, off, value, reason in cfg_denials:
        mutant = good[:]
        struct.pack_into(fmt, mutant, off, value)
        try:
            inspect(mutant, expected, frozenset())
        except Invalid as exc:
            require(str(exc) == reason, "wrong CFG rejection: " + str(exc))
            denied += 1
        else:
            raise RuntimeError("negative CFG fixture survived")
    print(f"PE_CFG_POLICY_SELF_TEST_PASS denials={len(cfg_denials)}")
    relocation_denials = [
        ("<H", 0x80+22, 1, "relocations stripped"),
        ("<I", 0x98+112+5*8, 0, "relocation directory size"),
        ("<I", 0x98+116+5*8, 14, "relocation directory size"),
        ("<I", 0x98+112+5*8, 0x13ff, "relocation directory bounds"),
        ("<I", 0x4d0, 0x1001, "relocation page order/alignment"),
        ("<I", 0x4d4, 8, "relocation block size"),
        ("<I", 0x4d4, 20, "relocation block size"),
        ("<H", 0x4d8, 0x3258, "relocation type"),
        ("<H", 0x4d8, 0xa3ff, "relocation target bounds"),
        ("<H", 0x4d8, 0xa2d0, "relocation modifies relocation table"),
        ("<H", 0x4da, 0xa258, "duplicate relocation target"),
        ("<H", 0x4da, 0xa259, "overlapping relocation targets"),
        ("<H", 0x4d8, 0, "CFG VA field missing relocation"),
        ("<H", 0x4d8, 0x0001, "relocation type"),
    ]
    for fmt, off, value, reason in relocation_denials:
        mutant = good[:]
        struct.pack_into(fmt, mutant, off, value)
        try:
            inspect(mutant, expected, frozenset())
        except Invalid as exc:
            require(str(exc) == reason, "wrong relocation rejection: " + str(exc))
            denied += 1
        else:
            raise RuntimeError("negative relocation fixture survived")
    print(f"PE_RELOCATION_POLICY_SELF_TEST_PASS denials={len(relocation_denials)}")
    for fmt, off, val in [
        ("<I", 60, 0xffffffff), ("<H", 0x84, 0x14c), ("<H", 0x86, 97),
        ("<H", 0x94, 72), ("<H", 0x98+70, 0), ("<I", 0x98+108, 15),
        ("<I", 0x98+112+4*8, 0x1000), ("<I", 0x98+112+11*8, 1),
        ("<I", 0x98+112+13*8+4, 1), ("<I", 0x98+120, 0xffffffff),
        ("<I", 0x98+124, 20), ("<I", 0x98+240+20, 0x5ff),
        ("<I", 0x204, 1), ("<I", 0x20c, 0x1400), ("<I", 0x200, 0),
        ("<Q", 0x300, 0x8000000000000001), ("<Q", 0x320, 0x1182),
        ("<Q", 0x300, 0x1400), ("<I", 0x214, 1)
    ]:
        mutant = good[:]
        struct.pack_into(fmt, mutant, off, val)
        reject(mutant)
    for offset, value in ((0x280, b"unknownx.dll\0"), (0x382, b"SetCommState\0"),
                          (0x382, b"DeviceIoControl\0"), (0x382, b"WinHttpOpen\0"),
                          (0x280, b"X"*256)):
        mutant = good[:]
        mutant[offset:offset+len(value)] = value
        reject(mutant)
    for end in (0, 63, 0x97, 0x180, 0x200, 0x300, 0x5ff):
        reject(good[:end])
    ordinal = good[:]
    ordinal[0x280:0x289] = b"d2d1.dll\0"
    for off in (0x300, 0x320):
        struct.pack_into("<Q", ordinal, off, 0x8000000000000001)
    require(inspect(ordinal, frozenset(("d2d1.dll",))) == {"d2d1.dll": ["#1"]},
            "reviewed ordinal fixture")
    for v in (0x8000000000000002, 0x8000000000010001, 0x1180):
        mutant = ordinal[:]
        for off in (0x300, 0x320):
            struct.pack_into("<Q", mutant, off, v)
        try:
            inspect(mutant, frozenset(("d2d1.dll",)))
        except Invalid:
            denied += 1
        else:
            raise RuntimeError("ordinal mutation survived")
    baseline = {"kernel32.dll": ["GetLastError", "GetCommandLineW"],
                "d2d1.dll": ["#1"]}
    digest = inventory_hash(baseline)
    require(require_inventory({"d2d1.dll": ["#1"],
                              "kernel32.dll": ["GetCommandLineW", "GetLastError"]},
                              digest) == digest, "stable order-independent inventory")
    for changed in ({"kernel32.dll": ["GetLastError", "GetCommandLineA"], "d2d1.dll": ["#1"]},
                    {"kernel32.dll": ["GetLastError"], "d2d1.dll": ["#1"]},
                    {"kernel32.dll": ["GetLastError", "GetCommandLineW", "GetLastError"], "d2d1.dll": ["#1"]},
                    {"kernel32.dll": ["GetLastError"], "d2d1.dll": ["#1", "GetCommandLineW"]}):
        try:
            require_inventory(changed, digest)
        except Invalid:
            denied += 1
        else:
            raise RuntimeError("import inventory mutation survived")
    print(f"PE_IMPORT_SELF_TEST_PASS positive=4 denials={denied}")
    return denied


def main():
    self_test()
    if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
        return
    require(len(sys.argv) == 2, "expected preview path or --self-test")
    with pathlib.Path(sys.argv[1]).open("rb") as src:
        data = src.read(CAP + 1)
    found = inspect(data)
    inventory = require_inventory(found, INVENTORY_SHA256)
    ordinal_count = sum(sym.startswith("#") for symbols in found.values() for sym in symbols)
    print("PE_IMPORT_AUDIT_PASS "
          f"bytes={len(data)} sha256={hashlib.sha256(data).hexdigest()} "
          f"dlls={len(found)} named_imports={sum(map(len, found.values())) - ordinal_count} "
          f"delay=0 bound=0 certificate=0 reviewed_ordinals={ordinal_count} inventory_sha256={inventory} "
          "writable_executable_sections=0 file_backed_executable_entry=1 tls=0 cfg_metadata=1 relocations=1")


if __name__ == "__main__":
    main()
