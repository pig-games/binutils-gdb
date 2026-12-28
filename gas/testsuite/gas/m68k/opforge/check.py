#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check Apollo GAS with and without opForge, optionally against an installed SDK."""
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent


def run(*args, fail=False):
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       env=dict(os.environ, LC_ALL="C"))
    if (p.returncode != 0) != fail or p.returncode < 0:
        raise RuntimeError(f"{args} returned {p.returncode}\n{p.stderr.decode(errors='replace')}")
    return p.stderr.decode(errors="replace") if fail or p.stderr else p.stdout.decode()


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def assemble(assembler, source, cpu="-m68080", fail=False):
    Path("unit.s").write_bytes(source)
    obj = Path("unit.o")
    obj.unlink(missing_ok=True)
    messages = run(assembler, "--traditional-format", cpu, "-o", obj, "unit.s", fail=fail)
    if fail:
        check("Error:" in messages and not obj.exists(), (source, messages))
        return messages
    data = obj.read_bytes()
    check(data[:4] == bytes.fromhex("000003e7"), "expected HUNK_UNIT")
    return data, messages


def symbolic(stock, enabled, prefix):
    source = (HERE / "external.s").read_bytes()
    ordinary = source.replace(b'.opforge "move.l #_External,d0"', b'move.l #_External,d0')
    # HUNK_EXT, EXT_REF32 with three name words, one reference at byte 4.
    record = struct.pack(">II12sII", 0x3ef, 0x81000003, b"_External", 1, 4)
    for expr, addend in [(b"_External", 0), (b"_External+4", 4), (b"4+_External", 4),
                         (b"_External-4", -4), (b"-4+_External", -4),
                         (b"_External+2147483647", 2147483647),
                         (b"_External-2147483648", -2147483648)]:
        obj, warnings = assemble(stock, ordinary.replace(b"_External", expr))
        actual = assemble(enabled, source.replace(b"_External", expr))
        check(not warnings and actual == (obj, warnings), ("external Hunk mismatch", expr))
        code = bytes.fromhex("4e71 203c") + struct.pack(">i", addend) + bytes.fromhex("4e75 0000")
        check(code + record in obj, ("expected addend and EXT_REF32", expr))
        if prefix:
            dump = run(prefix / "bin/m68k-amigaos-objdump", "-drt", "unit.o")
            check(re.search(r"4: RELOC32\s+_External$", dump, re.M), dump)
    # A widened branch shifts the field. GAS must also honor a symbol
    # later defined in a different section instead of forcing an import.
    def variant(text, expr, head, tail):
        body = text.replace(b"_External", expr)
        return body.replace(b"probe:\n", b"probe:\n" + head) + tail

    for head, tail in [(b" bne after\n .space 150\n", b""),
                       (b" .byte 0\n", b""),
                       (b" move.l #_External,d1\n", b""),
                       (b"", b".data\n_External:\n .long 1\n")]:
        for expr in (b"_External", b"4+_External", b"_External-4"):
            check(assemble(enabled, variant(source, expr, head, tail))
                  == assemble(stock, variant(ordinary, expr, head, tail)),
                  ("GAS did not adjust the symbol fixup", expr, head, tail))
    print("PASS external ABS32, signed addends, branch relaxation and section binding")


def direct(disabled, enabled, prefix):
    stock = prefix / "m68k-amigaos/bin/as" if prefix else disabled
    source = (HERE / "direct.s").read_bytes()
    ordinary = b".text\n.globl probe,after\nprobe:\n nop\n add.l d1,d0\n addq.l #3,d0\n move.l d0,(a0)\nafter:\n rts\n"
    original = assemble(stock, ordinary)
    check(bytes.fromhex("4e71 d081 5680 2080 4e75") in original[0], "reference bytes")
    for tool in (disabled, enabled):
        if tool == stock:
            continue
        check(assemble(tool, ordinary) == original, "ordinary GAS changed")
        check(assemble(tool, b'.ascii "unterminated') == assemble(stock, b'.ascii "unterminated'),
              "ordinary EOF recovery changed")
    check(assemble(enabled, source) == original, "direct object differs")
    check("unknown pseudo-op" in assemble(disabled, source, fail=True), "disabled assembler")
    assemble(enabled, source, "-m68000", fail=True)
    assemble(enabled, b'.arch 68000\n .opforge "nop"\n', fail=True)
    # Force GAS to widen its own forward branch around the fragment.
    branch = b".text\n bne after\n %s\n .space 150\n.globl after\nafter:\n rts\n"
    check(assemble(enabled, branch % b'.opforge "MoVeQ  #$2A, d0"')
          == assemble(stock, branch % b"moveq #42,d0"), "quoted text or branch relaxation")
    for count in (1, 2):
        template = (b".text\n.space %d\n.globl before,after\nbefore:\n %%s\nafter:\n rts\n" % count)
        baseline = assemble(stock, template % b"nop")
        actual = assemble(enabled, template % b'.opforge "nop"')
        check(actual == baseline, ("label layout or warning", count, baseline[1], actual[1]))
        warnings = actual[1]
        if count == 1:
            for line, label in ((4, "before"), (6, "after")):
                check(f"unit.s:{line}: Warning: text label `{label}' aligned to odd boundary" in warnings, warnings)
        else:
            check(not warnings, warnings)
        # HUNK_EXT contains two EXT_DEF records with two-longword names.
        # Check both offsets even on hosts without an Amiga objdump.
        definitions = struct.pack(">II8sII8sIII", 0x3ef, 0x01000002, b"before", count,
                                  0x01000002, b"after", count + 2, 0, 0x3f2)
        check(actual[0].endswith(definitions), ("Hunk label offsets", actual[0].hex()))
        if prefix:
            dump = prefix / "bin/m68k-amigaos-objdump"
            symbols = run(dump, "-t", "unit.o")
            for offset, label in ((count, "before"), (count + 2, "after")):
                check(re.search(rf"^{offset:08x}\s+.*\s{label}$", symbols, re.M), symbols)
    for body in (b'nop', b'1 "nop"', b'""', b'"nop" junk', b'"nop"; nop', b'"nop" "nop"',
                 b'"nop', b'"no\x00p"', b'"nop\\000"', b'"n\\op"', b'"nop\\n"', b'"nop\nnop"',
                 b'"nop; nop"', b'"badop d1"', b'".word 42"', b'"bra 4"', b'"bra _external"',
                 b'"move.l #4-_external,d0"', b'"move.w #_external,d0"', b'"move.l #_external,a0"',
                 b'"move.l #_external+4+1,d0"', b'"move.l #_external+_other,d0"',
                 b'"move.l #_external-2147483649,d0"', b'"move.l #4294967296+_external,d0"',
                 b'"move.l #_external-_other,d0"', b'"move.l _external,d0"', b'"move.l (pc),d0"', b'"addq.l #9,d0"'):
        assemble(enabled, b".text\n .opforge " + body + b"\n", fail=True)
    for body in (b'move.l #0,d0', b'add.l #1,d0', b'sub.l #1,d0'):
        assemble(enabled, b'.opforge "' + body + b'"\n', fail=True)
    symbols = assemble(enabled, b'.text\n.opforge "move.l #_external+_other,d0"\n', fail=True)
    check("unit.s:2:" in symbols and "column 8" in symbols, symbols)
    overflow = assemble(enabled, b'.text\n.opforge "move.l #_external+2147483648,d0"\n', fail=True)
    check("column 19" in overflow and "signed 32-bit relocation addend" in overflow, overflow)
    for pad in (0, 32752, 32755, 65536):
        assemble(enabled, b"\n" * pad + b'.opforge "nop', fail=True)
    Path("child.s").write_text(' .opforge "nop"\n')
    assemble(enabled, b'.include "child.s"\n .opforge "nop', fail=True)
    Path("child.s").write_text(' .opforge "nop')
    assemble(enabled, b'.include "child.s"\n .opforge "nop"\n', fail=True)
    ammx, warnings = assemble(enabled, (HERE / "ammx.s").read_bytes())
    check(not warnings and bytes.fromhex("fe00 1210 4e75") in ammx, "Core 12895 PADD.B")
    print("PASS direct instructions, labels, diagnostics, disabled build and AMMX")
    symbolic(stock, enabled, prefix)


def external_link(gcc, flags, level, use, fixture, symbol, entry):
    source = HERE / f"{fixture}.c"
    run(gcc, *flags, level, "-c", HERE / f"{fixture}-main.c", "-o", "external-main.o")
    if fixture == "addends":
        run(gcc, *flags, level, use, "-S", source, "-o", "addends.s")
        text = Path("addends.s").read_text()
        for offset in (4, -4):
            check(re.search(rf'\.opforge "move\.l #{offset}\+_Table,d[0-7]"', text), text)

    def build(option):
        run(gcc, *flags, level, option, "-c", source, "-o", "external.o")
        run(gcc, *flags, level, "external-main.o", "external.o", "-o", "external-probe")
        return Path("external.o").read_bytes(), Path("external-probe").read_bytes()

    reference = build("-DGAS_REFERENCE")
    actual = build(use)
    check(symbol.encode() in actual[0] and actual == reference,
          f"{fixture} object or executable mismatch at {level}")
    missing = run(gcc, *flags, level, "-nostdlib", f"-Wl,-e,{entry}", "external.o",
                  "-o", "missing-definition", fail=True)
    check("undefined reference" in missing and symbol.lstrip("_") in missing, missing)
    print(f"PASS {level} GCC {fixture}, C definition and missing definition")


def compiler(prefix, disabled, enabled):
    gcc = prefix / "bin/m68k-amigaos-gcc"
    gxx = prefix / "bin/m68k-amigaos-g++"
    target = prefix / "m68k-amigaos"
    flags = ["-noixemul", "-m68080", "-m68881", "-ffast-math", "-fomit-frame-pointer",
             "-DREGPARM=4", "-g", "-I."] + ["-I" + str(target / d) for d in
                                             ("libnix/include", "sys-include", "ndk-include")]
    use = "-B" + str(enabled.parent) + "/"
    for level in ("-O0", "-O2"):
        external_link(gcc, flags, level, use, "external", "_External", "_address")
        external_link(gcc, flags, level, use, "addends", "_Table", "_second")
        run(gcc, *flags, level, "-c", HERE / "main.c", "-o", "main.o")
        for driver in (gcc, gxx):
            if driver == gxx and not driver.is_file():
                print("SKIP C++ target frontend unavailable")
                continue
            args = [driver, *flags, level, HERE / "inline.c"]
            trace = run(*args, use, "-###", "-c")
            check(str(enabled) + " --traditional-format -m68080" in trace, trace)
            run(*args, use, "-S", "-o", "inline.s")
            text = Path("inline.s").read_text()
            for pattern in (r'add\.l d[0-7],d[0-7]', r'addq\.l #3,d[0-7]', r'move\.l d[0-7],\(a[0-7]\)'):
                check(re.search(r'\.opforge "' + pattern + '"', text), text)
            check("subq.l #1," in text, "missing ordinary instruction")

            def compile_and_link(*extra):
                run(*args, *extra, "-c", "-o", "inline.o")
                # No -B at link time. Use exactly the installed linker and startup objects.
                run(gcc, *flags, level, "main.o", "inline.o", "-o", "probe")
                obj = Path("inline.o").read_bytes()
                exe = Path("probe").read_bytes()
                check(exe[:4] == bytes.fromhex("000003f3"), "expected HUNK_HEADER")
                check(b"_finish" in obj and b"_add" in obj and b".stab" in obj, "symbols/debug")
                return obj, exe

            reference = compile_and_link("-DGAS_REFERENCE")
            for tool in (disabled, enabled):
                check(compile_and_link("-DGAS_REFERENCE", "-B" + str(tool.parent) + "/") == reference,
                      f"ordinary compilation changed with {tool}")
            check(compile_and_link(use) == reference, f"inline Hunk mismatch at {level}")
            print(f"PASS {driver.name} {level} substitution, complete debug object and executable")
        run(gcc, *flags, level, use, "-c", HERE / "ammx.c", "-o", "ammx.o")
        check(bytes.fromhex("fe00 1210") in Path("ammx.o").read_bytes(), "inline PADD.B")
        run(gcc, *flags, level, "-c", HERE / "fixture.c", "-o", "fixture.o")
        run(gcc, *flags, level, "fixture.o", "inline.o", "ammx.o", "-o", "probe-ammx")
        probe = Path("probe-ammx").read_bytes()
        check(probe.startswith(bytes.fromhex("000003f3")) and bytes.fromhex("fe00 1210") in probe,
              "expected PADD.B in linked Hunk fixture")
        print(f"PASS {level} inline PADD.B encoding and hardware fixture link")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: check.py (GCC_PREFIX | --gas-only) DISABLED_DIR ENABLED_DIR")
    disabled, enabled = (Path(arg).resolve() / "bin/as" for arg in sys.argv[2:])
    prefix = None if sys.argv[1] == "--gas-only" else Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as work:
        os.chdir(work)
        direct(disabled, enabled, prefix)
        if prefix:
            compiler(prefix, disabled, enabled)
