"""Synthetic resource format and actual Windows embedding checks."""
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import synthetic_package as p


class Contract(unittest.TestCase):
    def test_deterministic_fixture(self):
        data = p.build_resource()
        self.assertEqual(data, p.build_resource())
        self.assertEqual(len(data), p.RESOURCE_SIZE)
        self.assertEqual(len(p.verify_resource(data)), 5)
        self.assertEqual(p.PAYLOAD_SIZE, 1371568)

    def test_denials(self):
        data = p.build_resource()
        variants = [data[:-1], data+b"\x00", b"", b"BAD"+data[3:]]
        for off in (8, 12, 16, 20, 24, 28, p.HEADER.size+p.ENTRY.size,
                    p.HEADER.size+5*p.ENTRY.size, len(data)-1):
            altered = bytearray(data)
            altered[off] ^= 1
            variants.append(bytes(altered))
        # A modified payload with a recomputed digest must still fail the
        # deterministic synthetic identity check.
        altered = bytearray(data)
        start = p.HEADER.size+5*p.ENTRY.size
        altered[start] ^= 1
        altered[28:60] = hashlib.sha256(altered[start:start+p.ROLES[0][2]]).digest()
        variants.append(bytes(altered))
        for n, mutant in enumerate(variants):
            with self.subTest(case=n), self.assertRaises(ValueError):
                p.verify_resource(mutant)
        print(f"P06_04_FORMAT_PASS negative_cases={len(variants)}")


def integration(base: Path, root: Path):
    with tempfile.TemporaryDirectory(prefix="thermion-synthetic-test-", dir=root) as temp:
        parent = Path(temp)
        a, b = parent/"a", parent/"b"
        a.mkdir(); b.mkdir()
        name = "THERMION-Synthetic-Preview.exe"
        out_a, out_b = a/name, b/name
        ra, rb = p.package(base, out_a), p.package(base, out_b)
        if ra != rb or out_a.read_bytes() != out_b.read_bytes():
            raise AssertionError("packaging is not byte reproducible")
        before = out_a.read_bytes()
        try:
            p.package(base, out_a)
        except FileExistsError:
            pass
        else:
            raise AssertionError("overwrite accepted")
        if out_a.read_bytes() != before:
            raise AssertionError("output changed")
        bad = parent/"bad.exe"
        raw = bytearray(base.read_bytes()); raw[100] ^= 1
        bad.write_bytes(raw)
        try:
            p.package(bad, parent/name)
        except ValueError:
            pass
        else:
            raise AssertionError("modified base accepted")
        if (parent/name).exists():
            raise AssertionError("bad output published")
        if p.extract(out_a) != p.build_resource():
            raise AssertionError("actual resource readback")
        # Copy only the synthetic test EXE to a fresh runner temp folder
        # for the existing native smoke test. Never publish the EXE.
        target = root/name
        with target.open("xb") as f:
            f.write(before)
        receipt = root/"packaging-result.json"
        with receipt.open("x", encoding="ascii") as f:
            json.dump(ra, f, sort_keys=True, indent=2)
        print("P06_04_RESOURCE_PASS packages=2 roles=5 identical=1 overwrite_denied=1 modified_base_denied=1 "
              f"exe_bytes={ra['exeBytes']} sha256={ra['exeSha256']} resource_bytes={ra['resourceBytes']}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("test_synthetic_package.py BASE_EXE TEMP_DIRECTORY")
    base, root = map(Path, sys.argv[1:])
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Contract))
    if not result.wasSuccessful():
        raise SystemExit(1)
    integration(base, root)
