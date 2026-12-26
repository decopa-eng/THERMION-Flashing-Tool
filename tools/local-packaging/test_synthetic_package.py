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


def integration(base: Path, first: Path, second: Path, root: Path):
    ra, rb = p.inspect_linked(base, first), p.inspect_linked(base, second)
    if ra != rb or first.read_bytes() != second.read_bytes():
        raise AssertionError("packaging is not byte reproducible")
    # The normal preview has no reserved resource; tampered base and
    # non-packaged preview cannot serve as a synthetic linked result.
    with tempfile.TemporaryDirectory(prefix="thermion-synthetic-test-", dir=root) as temp:
        parent = Path(temp)
        bad = parent/"bad.exe"
        raw = bytearray(base.read_bytes()); raw[100] ^= 1
        bad.write_bytes(raw)
        try:
            p.inspect_linked(bad, first)
        except ValueError:
            pass
        else:
            raise AssertionError("modified base accepted")
        try:
            p.inspect_linked(base, base)
        except (OSError, ValueError):
            pass
        else:
            raise AssertionError("missing resource accepted")
        generated = parent/"generated"; generated.mkdir()
        p.generate(generated); p.generate(generated)
        payload = generated/"fixture.payload"
        payload.write_bytes(b"modified")
        try:
            p.generate(generated)
        except ValueError:
            pass
        else:
            raise AssertionError("modified generated input accepted")
        if payload.read_bytes() != b"modified":
            raise AssertionError("modified input overwritten")
    receipt = root/"packaging-result.json"
    with receipt.open("x", encoding="ascii") as f:
        json.dump(ra, f, sort_keys=True, indent=2)
    print("P06_04_RESOURCE_PASS packages=2 roles=5 identical=1 modified_base_denied=1 "
          "missing_resource_denied=1 generated_mutation_denied=1 "
          f"exe_bytes={ra['exeBytes']} sha256={ra['exeSha256']} resource_bytes={ra['resourceBytes']}")


if __name__ == "__main__":
    if len(sys.argv) != 5:
        raise SystemExit("test_synthetic_package.py BASE FIRST SECOND TEMP_DIRECTORY")
    base, first, second, root = map(Path, sys.argv[1:])
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Contract))
    if not result.wasSuccessful():
        raise SystemExit(1)
    integration(base, first, second, root)
