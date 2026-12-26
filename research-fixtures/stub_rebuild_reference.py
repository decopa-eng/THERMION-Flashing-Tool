"""Isolated public-reference rebuild; never install/upload/execute a target stub.
Only the pinned public upstream source/toolchain is built on a temporary runner.
No product dependency, payload persistence, private inputs or device access.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import urllib.request

SOURCE = "7eb09614639193a69d17446ce15c001f9a186a2d"
LIB = "a42b0902a4bd19727fb5337268daa84735dcae7b"
TOOLCHAIN = "https://github.com/espressif/crosstool-NG/releases/download/esp-15.1.0_20250607/riscv32-esp-elf-15.1.0_20250607-x86_64-linux-gnu.tar.xz"
TOOLCHAIN_SHA = "9bfe9b4fe08bd07614d085482301f5206a15a075ce4e9cf1c9c3d9d3e0d6b110"
TOOLCHAIN_SIZE = 267310332
RELEASE_SHA = "f7a743c914f8c79e59f2aa5d534f34216129ef7006d710986390017ad2c3923d"
WHEEL_SHA = "f215ad5f47d3f1373a21496a6c9e0707c622840d0622f23ff7ce08678b020036"

def run(args, cwd, env, timeout=120, capture=False):
    return subprocess.run(args, cwd=cwd, env=env, timeout=timeout, check=True,
                          text=True, stdout=subprocess.PIPE if capture else None).stdout

def clone_exact(url, sha, dest, env):
    dest.mkdir(exist_ok=True)
    run(["git", "init", "-q"], dest, env)
    run(["git", "-c", "core.hooksPath=/dev/null", "fetch", "--depth=1", "--no-tags", url, sha], dest, env)
    run(["git", "-c", "core.hooksPath=/dev/null", "checkout", "--detach", "FETCH_HEAD"], dest, env)
    if run(["git", "rev-parse", "HEAD"], dest, env, capture=True).strip() != sha:
        raise RuntimeError("source identity mismatch")

def get_toolchain(path):
    digest = hashlib.sha256()
    size = 0
    with urllib.request.urlopen(TOOLCHAIN, timeout=45) as response, path.open("xb") as out:
        while chunk := response.read(1024 * 1024):
            size += len(chunk)
            if size > TOOLCHAIN_SIZE:
                raise RuntimeError("toolchain size overflow")
            digest.update(chunk)
            out.write(chunk)
    if size != TOOLCHAIN_SIZE or digest.hexdigest() != TOOLCHAIN_SHA:
        raise RuntimeError("toolchain identity mismatch")
    print("STUB_TOOLCHAIN_DIGEST_PASS", size, digest.hexdigest(), flush=True)

def bounded_file(path, cap):
    if not path.is_file() or path.is_symlink() or path.stat().st_size > cap:
        raise RuntimeError("unexpected reference output")
    return path.read_bytes()

def one(root, name):
    files = list(root.rglob(name))
    if len(files) != 1:
        raise RuntimeError("missing or duplicate reference output: " + name)
    return files[0]

def parse_ninja_deps(output):
    # Ninja's deps log, not a source-tree guess. Require complete counted records.
    records = []
    current = None
    for line in output.splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r"(.+): #deps (\d+), deps mtime \d+ \(VALID\)", line)
        if match:
            if current is not None and len(current[2]) != current[1]:
                raise RuntimeError("incomplete Ninja dependency record")
            current = (match[1], int(match[2]), [])
            records.append(current)
            if len(records) > 256 or current[1] > 1024:
                raise RuntimeError("dependency inventory cap")
        elif line.startswith("    ") and current is not None:
            current[2].append(line.strip())
        else:
            raise RuntimeError("unexpected Ninja dependency record")
    if not records or len(current[2]) != current[1] or len({r[0] for r in records}) != len(records):
        raise RuntimeError("incomplete or duplicate Ninja dependency inventory")
    return records

def dependency_report(root, src, tools, env, compiled):
    records = parse_ninja_deps(run(["ninja", "-C", str(root), "-t", "deps"], src, env, capture=True))
    scopes = (("generated", root.resolve()), ("source", src.resolve()), ("toolchain", tools.resolve()))
    def classify(path):
        for label, base in scopes:
            if path.is_relative_to(base):
                return label, path.relative_to(base).as_posix()
        raise RuntimeError("dependency outside pinned public inputs")
    files = set()
    for _, _, deps in records:
        for name in deps:
            p = Path(name)
            p = (p if p.is_absolute() else root / p).resolve(strict=True)
            classify(p)
            files.add(p)
    if not files or len(files) > 2048:
        raise RuntimeError("dependency file count")
    # Linker scripts generated under the build root may not be compiler deps.
    generated_ld = set(p.resolve(strict=True) for p in root.rglob("*.ld"))
    if len(generated_ld) > 32:
        raise RuntimeError("generated linker script cap")
    files.update(generated_ld)
    totals = {label: 0 for label, _ in scopes}
    for path in sorted(files):
        label, relative = classify(path)
        if len(relative) > 512 or not re.fullmatch(r"[A-Za-z0-9_./+@-]+", relative):
            raise RuntimeError("unexpected dependency path")
        data = bounded_file(path, 2*1024*1024)
        head = data[:16384].decode("utf-8", errors="replace")
        notices = re.findall(r"SPDX-License-Identifier:\s*([^\r\n*]+)", head)
        # A missing marker is not evidence of absence of copyright or obligations.
        copyright_marker = bool(re.search(r"copyright|public domain|permission is hereby granted", head, re.I))
        print("STUB_DEP_NOTICE", json.dumps({"scope": label, "path": relative,
              "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
              "spdx": notices[:4], "noticeMarker": copyright_marker,
              "generatedLinker": path in generated_ld}, sort_keys=True), flush=True)
        totals[label] += 1
    missing = sorted(classify(p)[1] for p in compiled - files)
    print("STUB_DEP_SUMMARY", json.dumps({"records": len(records), "files": len(files),
          "scopes": totals, "compiledSourcesNotInDeps": missing,
          "generatedLinkerScripts": len(generated_ld)}, sort_keys=True), flush=True)

def report(root, src, tools, env):
    payload = bounded_file(root / "esp32c3.json", 64 * 1024)
    digest = hashlib.sha256(payload).hexdigest()
    print("STUB_REBUILD_JSON", len(payload), digest, flush=True)
    obj = json.loads(payload)
    if not isinstance(obj, dict) or not isinstance(obj.get("plugins"), dict):
        raise RuntimeError("unexpected JSON schema")
    print("STUB_REBUILD_PLUGINS", sorted(obj["plugins"]), flush=True)
    for stem in ("stub-esp32c3", "stub-esp32c3-spi-plugin"):
        elf = one(root, stem + ".elf")
        map_path = one(root, stem + ".map")
        elf_bytes = bounded_file(elf, 2 * 1024 * 1024)
        map_bytes = bounded_file(map_path, 2 * 1024 * 1024)
        print("STUB_ELF_MAP_IDENTITY", stem, len(elf_bytes),
              hashlib.sha256(elf_bytes).hexdigest(), len(map_bytes),
              hashlib.sha256(map_bytes).hexdigest(), flush=True)
        sections = run(["riscv32-esp-elf-readelf", "-W", "-S", str(elf)], src, env, capture=True)
        for line in sections.splitlines():
            if re.search(r"\]\s+\.(text|bss|data)\s", line):
                print("STUB_ELF_SECTION", stem, line.strip(), flush=True)
        undefined = run(["riscv32-esp-elf-nm", "--undefined-only", str(elf)], src, env, capture=True)
        print("STUB_UNDEFINED_SYMBOL_LINES", stem, len(undefined.splitlines()), flush=True)
        # Map mentions are evidence for review, not a complete LTO object/rights inventory.
        members = sorted(set(re.findall(r"([A-Za-z0-9_.+-]+\.a\([A-Za-z0-9_.+/-]+\))",
                                        map_bytes.decode("utf-8", errors="replace"))))
        if len(members) > 256:
            raise RuntimeError("unexpected map member count")
        print("STUB_MAP_ARCHIVE_MEMBER_MENTIONS", stem, json.dumps(members), flush=True)
    commands = json.loads(bounded_file(root / "compile_commands.json", 2 * 1024 * 1024))
    if not isinstance(commands, list) or len(commands) > 256:
        raise RuntimeError("unexpected compilation inventory")
    files = set()
    for item in commands:
        p = Path(item["file"])
        if not p.is_absolute():
            p = Path(item["directory"]) / p
        p = p.resolve()
        if not p.is_relative_to(src.resolve()):
            raise RuntimeError("out-of-tree source in reference compilation inventory")
        files.add(p)
    for p in sorted(files):
        data = bounded_file(p, 512 * 1024)
        notices = re.findall(r"SPDX-License-Identifier:\s*([^\r\n*]+)", data[:8192].decode("utf-8", errors="replace"))
        print("STUB_COMPILED_SOURCE_NOTICE", str(p.relative_to(src)), hashlib.sha256(data).hexdigest(),
              json.dumps(notices[:4]), flush=True)
    print("STUB_COMPILED_SOURCE_COUNT", len(files), flush=True)
    dependency_report(root, src, tools, env, files)
    if len(payload) != 10652 or digest != RELEASE_SHA:
        raise RuntimeError("reference rebuild differs from release: no equivalence claim")
    print("STUB_RELEASE_REBUILD_MATCH: exact JSON bytes; not device or redistribution acceptance", flush=True)

def main():
    if not os.environ.get("GITHUB_ACTIONS") or os.environ.get("RUNNER_OS") != "Linux":
        raise RuntimeError("reference build restricted to isolated hosted Linux CI")
    env = dict(os.environ)
    # Do not pass GitHub tokens/secrets or user config to reference build subprocesses.
    env = {k: v for k, v in env.items() if k in ("PATH", "HOME", "LANG", "LC_ALL", "TZ", "SYSTEMROOT")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", GIT_TERMINAL_PROMPT="0")
    with tempfile.TemporaryDirectory(prefix="thermion-stub-reference-") as tmp:
        root = Path(tmp)
        src = root / "source"
        clone_exact("https://github.com/espressif/esp-flasher-stub.git", SOURCE, src, env)
        gitlink = run(["git", "ls-tree", "HEAD", "esp-stub-lib"], src, env, capture=True).strip()
        if gitlink != "160000 commit " + LIB + "\tesp-stub-lib":
            raise RuntimeError("unexpected stub library gitlink")
        clone_exact("https://github.com/espressif/esp-stub-lib.git", LIB, src / "esp-stub-lib", env)
        archive = root / "toolchain.tar.xz"
        get_toolchain(archive)
        tools = root / "toolchain"
        tools.mkdir()
        with tarfile.open(archive, "r:xz") as t:
            t.extractall(tools, filter="data")
        compiler = one(tools, "riscv32-esp-elf-gcc")
        venv = root / "venv"
        run(["python3", "-m", "venv", str(venv)], root, env)
        req = root / "requirements.txt"
        req.write_text("pyelftools==0.33 --hash=sha256:" + WHEEL_SHA + "\n", encoding="ascii")
        run([str(venv / "bin/python"), "-m", "pip", "install", "--no-deps",
             "--only-binary=:all:", "--require-hashes", "-r", str(req)], root, env)
        env["PATH"] = str(venv / "bin") + os.pathsep + str(compiler.parent) + os.pathsep + env["PATH"]
        run(["riscv32-esp-elf-gcc", "--version"], root, env)
        run(["cmake", "--version"], root, env)
        run(["ninja", "--version"], root, env)
        run(["python3", "--version"], root, env)
        build = src / "build-esp32c3"
        run(["cmake", "-G", "Ninja", "-B", str(build), "-DTARGET_CHIP=esp32c3",
             "--fresh", "-Wno-dev", "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"], src, env)
        run(["ninja", "-C", str(build)], src, env, timeout=180)
        report(build, src, tools, env)

if __name__ == "__main__":
    main()
