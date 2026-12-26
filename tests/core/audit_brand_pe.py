"""Windows data-only resource audit of the exact branded preview.
No image is executed. Resource handles are mapped with DATAFILE|IMAGE_RESOURCE.
Only the fixed owner-approved icon derivative is admitted.
"""
import ctypes
from ctypes import wintypes as w
import hashlib
import pathlib
import struct
import sys

EXPECTED = "bcc205e838492e632a62ebae1aad354fc6a15738c7fe83fb7fb50cb87cd990eb"
SIZES = (16, 32, 48, 64)
GROUP = 101
PIXELS = "b30012d2a102d78a3066dc406892f7447e58e3588fcbed6dc32b13a8fb71f7dd"
def require(ok, why):
    if not ok:
        raise ValueError(why)

def read_icon(path):
    raw = path.read_bytes()
    require(len(raw) == 19633 and hashlib.sha256(raw).hexdigest() == EXPECTED, "ICO identity")
    require(struct.unpack_from("<HHH", raw) == (0, 1, 4), "ICO header")
    entries = {}
    end = 6 + 16 * 4
    for i, size in enumerate(SIZES):
        fields = struct.unpack_from("<BBBBHHII", raw, 6 + i * 16)
        width, height, colors, reserved, planes, bpp, length, offset = fields
        require((width, height, colors, reserved, planes, bpp) == (size,size,0,0,1,32), "ICO entry")
        require(offset == end and 0 < length <= 16384 and offset + length <= len(raw), "ICO range")
        data = raw[offset:offset+length]
        require(data[:8] == b"\x89PNG\r\n\x1a\n" and struct.unpack_from(">II", data, 16) == (size,size), "PNG geometry")
        entries[size] = (fields[:7], data)
        end += length
    require(end == len(raw), "ICO tail")
    return entries

def verify(exe, source):
    entries = read_icon(source)
    pixels = source.with_name("thermion-logo-128.bgra").read_bytes()
    require(len(pixels)==65536 and hashlib.sha256(pixels).hexdigest()==PIXELS and all(v==255 for v in pixels[3::4]), "full logo identity/opacity")
    require(exe.is_file() and 0 < exe.stat().st_size <= 8*1024*1024, "PE input bounds")
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    ptr = ctypes.c_void_p
    def bind(name, restype, *args):
        f = getattr(k, name)
        f.restype, f.argtypes = restype, args
        return f
    load = bind("LoadLibraryExW", w.HMODULE, w.LPCWSTR, w.HANDLE, w.DWORD)
    find = bind("FindResourceExW", w.HRSRC, w.HMODULE, ptr, ptr, w.WORD)
    size = bind("SizeofResource", w.DWORD, w.HMODULE, w.HRSRC)
    load_res = bind("LoadResource", w.HGLOBAL, w.HMODULE, w.HRSRC)
    lock = bind("LockResource", ptr, w.HGLOBAL)
    free = bind("FreeLibrary", w.BOOL, w.HMODULE)
    h = load(str(exe.resolve(strict=True)), None, 0x22)
    require(h, "PE resource-only map")
    def resource(kind, identity, cap):
        r = find(h, kind, identity, 0)
        require(r, "missing neutral icon resource")
        n = size(h, r)
        require(0 < n <= cap, "resource bounds")
        block = load_res(h, r)
        require(block, "resource load")
        p = lock(block)
        require(p, "resource lock")
        return ctypes.string_at(p, n)
    try:
        group = resource(14, GROUP, 128)
        require(len(group) == 6+14*4 and struct.unpack_from("<HHH", group) == (0,1,4), "group header")
        seen = set()
        ids = set()
        for i in range(4):
            fields = struct.unpack_from("<BBBBHHIH", group, 6 + i*14)
            key, rid = fields[0], fields[-1]
            require(key in entries and key not in seen and rid > 0 and rid not in ids, "group entry")
            require(fields[:-1] == entries[key][0], "group metadata")
            require(resource(3, rid, 16384) == entries[key][1], "icon bytes differ")
            seen.add(key)
            ids.add(rid)
        require(seen == set(SIZES), "missing icon size")
        require(resource(10,102,65536)==pixels, "full logo bytes differ")
    finally:
        require(free(h), "resource map release")
    print("BRAND_ICON_PE_PASS group=101 images=4 sha256="+EXPECTED)
    print("BRAND_FULL_PE_PASS resource=102 width=128 height=128 bytes=65536 sha256="+PIXELS)
if __name__ == "__main__":
    require(len(sys.argv)==2, "usage: audit_brand_pe.py preview.exe")
    verify(pathlib.Path(sys.argv[1]), pathlib.Path(__file__).resolve().parents[2]/"assets/branding/thermion-logo.ico")
