"""Independent synthetic known-answer fixture reproduction; test-only."""
import hashlib
import pathlib
import struct

header=bytearray(24)
header[:4]=bytes([0xe9,2,2,0x2f])
struct.pack_into("<I",header,4,0x42000020)
header[8]=0xee
struct.pack_into("<H",header,12,5)
struct.pack_into("<HH",header,15,3,199)
header[23]=1
desc=bytearray(256)
struct.pack_into("<II",desc,0,0xabcd5432,7)
desc[16:19]=b"1.0"
desc[48:52]=b"test"
desc[112:117]=b"5.1.4"
code=bytes(range(1,9))
image=header+struct.pack("<II",0x3c000020,len(desc))+desc+struct.pack("<II",0x42000020,len(code))+code
checksum=0xef
for value in desc+code:
    checksum ^= value
image+=bytes(15-len(image)%16)+bytes([checksum])
partition=b"".join(struct.pack("<HBBII16sI",0x50aa,kind,sub,off,size,label,0)
    for kind,sub,off,size,label in [(1,2,0x9000,0x5000,b"nvs"),(0,16,0x10000,0x10000,b"app0")])
sha=hashlib.sha256(image).hexdigest()
md5=hashlib.md5(partition,usedforsecurity=False).hexdigest()
source=pathlib.Path(__file__).with_name("inspector_tests.cpp").read_text(encoding="utf-8")
if len(image)!=320 or len(partition)!=64 or sha not in source or md5 not in source:
    raise SystemExit("Synthetic digest fixture drift")
print(f"INSPECTOR_ORACLE_PASS sha256={sha} md5={md5}")
