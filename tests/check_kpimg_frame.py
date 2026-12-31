#!/usr/bin/env python3
"""Post-build disassembly invariants for kpimg.elf.

The >= 5.4 tail return in start() restores _paging_init's frame. That frame
layout is produced by the compiler when _paging_init() is built, so verify it
against the actual ELF (not only the source comment):
  * _paging_init allocates a 0x2a0 frame and sets x29 = sp + 0x10
  * start() tail return loads x29/sp from that frame and does
    `add sp, x10, #0x290`
  * .setup.map stays below MAP_MAX_SIZE (0x1000)
If kernel/kpimg.elf does not exist yet the check is skipped (it is a
post-build invariant, run after `make` in kernel/).
"""
import os
import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
ELF = ROOT / "kernel" / "kpimg.elf"


def find_objdump():
    candidates = []
    if os.environ.get("OBJDUMP"):
        candidates.append(os.environ["OBJDUMP"])
    tc = os.environ.get("TARGET_COMPILE")
    if tc:
        candidates.append(tc + "objdump")
    candidates += [
        "aarch64-none-elf-objdump",
        "aarch64-linux-gnu-objdump",
        "llvm-objdump",
    ]
    for c in candidates:
        path = shutil.which(c) or (c if os.path.isfile(c) and os.access(c, os.X_OK) else None)
        if path:
            return path
    sys.stderr.write("check_kpimg_frame: no objdump found (set OBJDUMP or TARGET_COMPILE)\n")
    sys.exit(1)


def function_block(disasm, name):
    lines = disasm.splitlines()
    start = None
    header = re.compile(r"^[0-9a-fA-F]+\s+<" + re.escape(name) + r">:\s*$")
    for i, line in enumerate(lines):
        if header.match(line):
            start = i
            break
    if start is None:
        raise AssertionError(f"function {name} not found in disassembly")
    end = len(lines)
    any_sym = re.compile(r"^[0-9a-fA-F]+\s+<[^>]+>:\s*$")
    for j in range(start + 1, len(lines)):
        if any_sym.match(lines[j]):
            end = j
            break
    return "\n".join(lines[start:end])


def main():
    if not ELF.exists():
        print("check_kpimg_frame: kernel/kpimg.elf absent, skipping post-build check")
        return 0
    objdump = find_objdump()

    disasm = subprocess.run(
        [objdump, "-d", str(ELF)], check=True, capture_output=True, text=True
    ).stdout

    paging = function_block(disasm, "_paging_init")
    m = re.search(r"\bsub\s+sp,\s+sp,\s+#0x2a0\b", paging)
    assert m, "_paging_init frame is not 0x2a0 (sub sp, sp, #0x2a0)"
    m = re.search(r"\badd\s+x29,\s+sp,\s+#0x10\b", paging)
    assert m, "_paging_init does not set x29 = sp + 0x10"

    start = function_block(disasm, "start")
    required = [
        (r"\bldr\s+x10,\s+\[x29\]", "ldr x10, [x29]"),
        (r"\bldp\s+x19,\s+x20,\s+\[x10,\s+#16\]", "ldp x19, x20, [x10, #16]"),
        (r"\bldp\s+x27,\s+x28,\s+\[x10,\s+#80\]", "ldp x27, x28, [x10, #80]"),
        (r"\bldr\s+x29,\s+\[x10\]", "ldr x29, [x10]"),
        (r"\bldr\s+x30,\s+\[x10,\s+#8\]", "ldr x30, [x10, #8]"),
        (r"\badd\s+sp,\s+x10,\s+#0x290\b", "add sp, x10, #0x290"),
    ]
    last = -1
    for pattern, label in required:
        m = re.search(pattern, start[last + 1:])
        assert m, f"start tail return missing {label}"
        last += 1 + m.start()
    # also make sure the tail block ends with ret right after add sp
    tail = start[last:]
    assert re.search(r"\badd\s+sp,\s+x10,\s+#0x290\b[\s\S]{0,120}?\bret\b", tail), \
        "start tail return ret does not follow add sp, x10, #0x290"

    src = (ROOT / "kernel" / "base" / "start.c").read_text(encoding="utf-8")
    assert "add sp, x10, #0x290" in src, "source tail return offset differs from ELF"

    sect = subprocess.run(
        [objdump, "-h", str(ELF)], check=True, capture_output=True, text=True
    ).stdout
    m = re.search(r"^\s*\d+\s+\.setup\.map\s+([0-9a-fA-F]+)\s", sect, re.M)
    assert m, ".setup.map section not found"
    map_size = int(m.group(1), 16)
    assert 0 < map_size < 0x1000, f".setup.map size 0x{map_size:x} exceeds 0x1000"

    print(
        f"check_kpimg_frame: ok (_paging_init frame 0x2a0 x29=sp+0x10, "
        f"start tail add sp,x10,#0x290, .setup.map 0x{map_size:x} < 0x1000)"
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AssertionError as e:
        sys.stderr.write(f"check_kpimg_frame: FAIL: {e}\n")
        sys.exit(1)
