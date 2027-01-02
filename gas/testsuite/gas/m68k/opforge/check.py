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
STRICT = ("--opforge",)
INLINE = ("--opforge-inline",)
FALLBACK = ("--opforge-gas-fallback",)
MIXED = STRICT + FALLBACK
INLINE_MIXED = INLINE + FALLBACK
GCC_STRICT = "-Wa," + ",".join(STRICT)
GCC_MIXED = "-Wa," + ",".join(MIXED)
GCC_INLINE = "-Wa," + ",".join(INLINE)
GCC_INLINE_MIXED = "-Wa," + ",".join(INLINE_MIXED)
# Two VMOVE16 loads, VADD.B V0,V1,V2 and a VMOVE16 store. The add alone
# shares its words with a retired 64-bit instruction.
AMMX_ADD = bytes.fromhex("0ed8 5400 0ed8 5401 fe00 1210 0ec2 5410")


def run(*args, fail=False):
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       env=dict(os.environ, LC_ALL="C"))
    if (p.returncode != 0) != fail or p.returncode < 0:
        raise RuntimeError(f"{args} returned {p.returncode}\n{p.stderr.decode(errors='replace')}")
    return p.stderr.decode(errors="replace") if fail or p.stderr else p.stdout.decode()


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def assemble(assembler, source, cpu="-m68080", fail=False, options=()):
    Path("unit.s").write_bytes(source)
    obj = Path("unit.o")
    obj.unlink(missing_ok=True)
    messages = run(assembler, "--traditional-format", cpu, *options, "-o", obj, "unit.s", fail=fail)
    if fail:
        check("Error:" in messages and not obj.exists(), (source, messages))
        return messages
    data = obj.read_bytes()
    check(data[:4] == bytes.fromhex("000003e7"), "expected HUNK_UNIT")
    return data, messages


def fixed_addresses(stock, enabled):
    # This GAS fork maps BNE to BNE.W. JNE lets GAS choose the width.
    # Export both boundaries so padding cannot hide a length error.
    def compare(instruction, pad=122, reference=None):
        layout = (b".text\n.globl before,after\n jne done\nbefore:\n %%s\nafter:\n"
                  b" .space %d\ndone: rts\n" % pad)
        ordinary = layout % (reference or instruction)
        expected = assemble(stock, ordinary)
        actual = assemble(enabled, layout % (b'.opforge "%s"' % instruction))
        check(not expected[1] and actual == expected, ("fixed address", instruction, pad))
        check(assemble(enabled, ordinary) == expected, ("ordinary GAS changed", instruction))
        return actual[0]

    for instruction in (
            b"rts", b"extb.l d2", b"exg d2,a3", b"and.l d0,d1", b"eor.l d2,d0",
            b"or.w (a3),d4", b"not.l (a0)", b"cmp.l (a0),d7", b"lea (a0),a1",
            b"move.l (a1)+,-(sp)", b"movea.l (a1)+,a0", b"move16 (a0)+,(a1)+",
            b"cmpm.l (a0)+,(a1)+", b"addx.l -(a1),-(a2)", b"lsl.w (a1)+", b"tst.b -(a2)",
            b"lea -12(sp),a3", b"move.l d0,4(a2)", b"addq.l #1,4(a3)", b"subq.l #2,-(a6)"):
        compare(instruction)
    check(bytes.fromhex("667c 4845") in compare(b"swap d5"), "byte branch")
    # GAS otherwise shortens a zero displacement to plain indirection.
    zero = compare(b"move.l 0(a4),d5", reference=b"move.l 0.w(a4),d5")
    check(bytes.fromhex("667e 2a2c 0000") in zero, "explicit displacement word")
    both = b"move.l 32767(a0),-32768(a7)"
    check(bytes.fromhex("6600 0082 2f68 7fff 8000") in compare(both), "word branch")
    check(bytes.fromhex("66ff 0000 8002 2f68 7fff 8000") in compare(both, 32760), "long branch")

    # Single-result long multiply reserves the low six extension bits.
    check(bytes.fromhex("4c01 2800") in compare(b"muls.l d1,d2"), "signed long multiply")
    check(bytes.fromhex("4c01 2000") in compare(b"mulu.l d1,d2"), "unsigned long multiply")

    # Apollo extensions without a stock GAS reference. Include both V banks.
    instructions = (b"vsub.b v0,v1,v2", b"storemask v1,d0,(a0)+", b"vand (a2)+,v17,v31",
                    b"and.l a1,d0", b"or.w sp,d0", b"clr.l a1")
    body = b"".join(b' .opforge "%s"\n' % insn for insn in instructions)
    obj, warnings = assemble(enabled, b".text\n" + body + b" rts\n")
    code = bytes.fromhex("fe00 1212 fe18 1004 feda 1f08 c089 804f 4289 4e75")
    check(not warnings and code in obj, "Apollo fixed instruction encodings")

    for instruction in (b"move.l 32768(a0),d1", b"move.l d1,-32769(sp)", b"move.l 4+2(a0),d1",
                        b"move.l here(a0),d0", b"move.l d1,here-here(sp)", b"lea ($,a0),a1",
                        b"move.l 4(a0,d0),d1", b"move.l (d0)+,d1", b"move.l -(a0)+,d1",
                        b"move.l d0,4(a1)+", b"move.l (pc)+,d1", b"lea (a0)+,a1",
                        b"addq.l #9,(a0)+", b"move.l #1+2,(a0)+", b"swap a0", b"rts d0",
                        b"bne.s d0", b"dbra.l d0,d1", b"fbne.w d0",
                        b"vadd.b d0,d1,d2", b"vadd.b v32,v1,v2", b"vmove16 _External,v0"):
        messages = assemble(enabled, b'.text\nhere: .opforge "%s"\n' % instruction, fail=True)
        check("unit.s:2:" in messages, (instruction, messages))
    print("PASS fixed register and memory forms, displacement limits and layout independence")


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
                       (b" jne after\n .space 150\n", b""),
                       (b" .byte 0\n", b""),
                       (b" move.l #_External,d1\n", b""),
                       (b"", b".data\n_External:\n .long 1\n")]:
        for expr in (b"_External", b"4+_External", b"_External-4"):
            check(assemble(enabled, variant(source, expr, head, tail))
                  == assemble(stock, variant(ordinary, expr, head, tail)),
                  ("GAS did not adjust the symbol fixup", expr, head, tail))
    print("PASS external ABS32, signed addends, branch relaxation and section binding")


def absolute_fields(stock, enabled):
    template = b".text\n.globl before,after\nbefore:\n nop\n %s\nafter:\n rts\n"
    # Specify the bytes on both sides of the relocation independently of
    # the encoder. EXT_REF32 counts from the section, including the NOP.
    for instruction, before, addend, after in [
            (b"move.l _External,d0", "2039", 0, ""),
            (b"move.l 4+_External,d7", "2e39", 4, ""),
            (b"move.l d1,_External-4", "23c1", -4, ""),
            (b"move.l d7,8+_External", "23c7", 8, ""),
            (b"movea.l #_External,a0", "207c", 0, ""),
            (b"move.l #_External+4,a2", "247c", 4, ""),
            (b"movea.l _External,a3", "2679", 0, ""),
            (b"move.l _External,a4", "2879", 0, ""),
            (b"lea _External,a5", "4bf9", 0, ""),
            (b"lea.l _External,a6", "4df9", 0, ""),
            (b"lea -4+_External,a0", "41f9", -4, ""),
            (b"move.b d2,_External", "13c2", 0, ""),
            (b"move.w _External,d0", "3039", 0, ""),
            (b"movea.w _External,a0", "3079", 0, ""),
            (b"move.l _External,(a0)", "20b9", 0, ""),
            (b"move.l (a1)+,_External", "23d9", 0, ""),
            (b"move.l _External,-(sp)", "2f39", 0, ""),
            (b"move.l 4(a0),_External-4", "23e8 0004", -4, ""),
            (b"move.l -8+_External,12(a1)", "2379", -8, "000c"),
            (b"move.l #_External+8,-16(a0)", "217c", 8, "fff0"),
            (b"movem.l d2-d4/a2-a3,4+_External", "48f9 0c1c", 4, ""),
            (b"movem.l _External-4,d0/d2/a0-a1", "4cf9 0305", -4, ""),
            (b"movem.l d0-d3,_External+8", "48f9 000f", 8, ""),
            (b"movem.w _External-4,a1-a3", "4cb9 0e00", -4, ""),
            (b"cas.l d0,d1,_External", "0ef9 0040", 0, ""),
            (b"cmp2.l _External,d1", "04f9 1000", 0, ""),
            (b"moves.l d2,_External", "0eb9 2800", 0, ""),
            (b"add.l _External,d0", "d0b9", 0, ""),
            (b"add.l d1,_External", "d3b9", 0, ""),
            (b"addq.l #2,_External", "54b9", 0, ""),
            (b"add.l #2,4+_External", "54b9", 4, ""),
            (b"btst #7,_External+8", "0839 0007", 8, ""),
            (b"move.b #-1,_External", "13fc 00ff", 0, ""),
            (b"move.l #0,_External-4", "23fc 0000 0000", -4, ""),
            (b"and.l #0xff,_External", "02b9 0000 00ff", 0, ""),
            (b"cmp.l _External,d1", "b2b9", 0, ""),
            (b"cmpa.l #_External,a1", "b3fc", 0, ""),
            (b"and.w _External,d1", "c279", 0, ""),
            (b"eor.b d0,_External", "b139", 0, ""),
            (b"clr.l _External", "42b9", 0, ""),
            (b"btst d1,_External", "0339", 0, ""),
            (b"seq _External", "57f9", 0, ""),
            (b"asl.w _External", "e1f9", 0, ""),
            (b"pea _External", "4879", 0, ""),
            (b"jsr _External+4", "4eb9", 4, ""),
            (b"jmp _External", "4ef9", 0, "")]:
        ordinary = template % instruction
        source = template % (b'.opforge "%s"' % instruction)
        obj, warnings = assemble(enabled, source)
        check(not warnings and (obj, warnings) == assemble(stock, ordinary), instruction)
        check(assemble(enabled, ordinary, options=STRICT) == (obj, warnings),
              ("automatic external field", instruction))
        head = bytes.fromhex("4e71 " + before)
        code = head + struct.pack(">i", addend) + bytes.fromhex(after + " 4e75")
        code += b"\0" * (-len(code) % 4)
        record = struct.pack(">II12sII", 0x3ef, 0x81000003, b"_External", 1, len(head))
        check(code + record in obj, ("wrong ABS32 field or extension words", instruction))
        data = b".data\n .long 0\n_External:\n .long 1,2,3\n"
        check(assemble(enabled, source + data) == assemble(stock, ordinary + data),
              ("data section binding", instruction))
        # A nearby address can shrink only if GAS allows a PC-relative
        # effective address. Also check masks and trailing displacements.
        local = ordinary + b"_External:\n .long 1,2,3\n"
        check(assemble(enabled, local, options=STRICT) == assemble(stock, local),
              ("automatic local field", instruction))

    # GAS may shorten nearby loads and LEA to PC-relative addressing.
    # Compare fixed-size fragments with an explicit absolute-long operand.
    for instruction in (b"move.l local,d1", b"movea.l local,a2", b"lea local,a0",
                        b"add.l local,d1", b"jsr local", b"movem.l local,d1-d3",
                        b"move.l local,-8(a0)", b"move.l 4(a1),local"):
        layout = b".text\n bne after\n %s\n .space 150\nafter:\n rts\nlocal:\n .long 0\n"
        absolute = instruction.replace(b"local", b"local.l")
        check(assemble(enabled, layout % (b'.opforge "%s"' % instruction))
              == assemble(stock, layout % absolute), ("absolute local", instruction))

    # A branch that widens before several fields changes their section offsets.
    # A variable tail or a leading extension must not change the addend.
    for prefix in (b" jne after\n", b" .byte 1\n"):
        layout = (b".text\n.globl before,after\n" + prefix + b"before:\n%s"
                  b" .space 33000\nafter: rts\n")
        lines = (b"movem.l d0-d3,_External-2147483648", b"move.l 4(a0),_External-4",
                 b"move.l _External+2147483647,12(a1)")
        ordinary = layout % b"".join(b" %s\n" % line for line in lines)
        quoted = layout % b"".join(b' .opforge "%s"\n' % line for line in lines)
        expected = assemble(stock, ordinary)
        check(assemble(enabled, quoted) == expected, ("shifted ABS32 fields", prefix))
        check(assemble(enabled, ordinary) == expected, ("ordinary GAS changed", prefix))
    print("PASS single ABS32 at variable offsets, extension words, addends and symbol binding")


def pc_relative(stock, enabled):
    def compare(layout, *instructions, reference=None):
        ordinary = layout % (reference or b"\n ".join(instructions))
        source = layout % b"\n ".join(b'.opforge "%s"' % insn for insn in instructions)
        actual = assemble(enabled, source)
        reference = assemble(stock, ordinary)
        check(actual == reference, ("PC-relative layout", source))
        check(assemble(enabled, ordinary) == reference, ("ordinary PC-relative changed", ordinary))
        return actual[0]

    forward = b".text\n.globl before,after\nbefore:\n %s\nafter:\n rts\ntarget: .long 1,2,3\n"
    backward = b".text\ntarget: .long 1,2,3\n nop\n %s\n rts\n"
    for layout in (forward, backward, forward.replace(b"target:", b" .space 33000\ntarget:"),
                   backward.replace(b" nop", b" .space 33000")):
        for instruction in (b"lea target(pc),a0", b"lea.l target-4(pc),a7",
                            b"move.l 4+target(pc),d7", b"movea.l target+4(pc),a2",
                            b"move.l -4+target(pc),a1"):
            compare(layout, instruction)
        # GAS can fold a zero displacement into plain indirection.
        compare(layout, b"move.w target(pc),0(a3)", reference=b"move.w target(pc),0.w(a3)")
        compare(layout, b"pea target(pc)", b"jsr target+2(pc)",
                b"jmp target(pc)", b"movem.l target-8(pc),d0-d3", b"movem.w target(pc),a1-a2",
                b"movem.l target(pc),d1", b"movem.w 2+target(pc),a4",
                b"move.l 4+target(pc),-32768(a5)",
                b"move.b target(pc),32767(a1)", b"move.b target(pc),(a3)+",
                b"move.w target(pc),d2", b"movea.w target(pc),a1", b"move.l target(pc),-(a4)",
                b"add.l target(pc),d2", b"sub.b target(pc),d3", b"cmpa.w target(pc),a0",
                b"and.w target(pc),d0", b"or.b target(pc),d3", b"muls.w target(pc),d1",
                b"divu.w target(pc),d7", b"tst.l target(pc)", b"chk.w target(pc),d1")

    # Apollo SDK vasm 2.0g -m68080. Stock GAS lacks these modifying forms.
    for pad, expected in [(b"", "42ba 0006 467a 0002"),
                          (b" .space 33000\n", "42bb 0170 0000 80f6 467b 0170 0000 80ee")]:
        source = (b'.text\n .opforge "clr.l target(pc)"\n .opforge "not.w target(pc)"\n'
                  + pad + b"target: rts\n")
        obj, warnings = assemble(enabled, source)
        check(not warnings and bytes.fromhex(expected) in obj, ("Apollo PC-relative", pad))

    # Growing a forward instruction moves its own target by four more bytes.
    for size, expected in [(32765, "41fa 7fff"), (32766, "41fb 0170 0000 8004")]:
        layout = b".text\n %s\n .space " + str(size).encode() + b"\ntarget: .long 1\n"
        check(bytes.fromhex(expected) in compare(layout, b"lea target(pc),a0"), expected)
    for expr, expected in [(b"target", "41fa 8000"), (b"target-1", "41fb 0170 ffff 7fff")]:
        layout = b".text\ntarget:\n .space 32766\n %s\n rts\n"
        check(bytes.fromhex(expected) in compare(layout, b"lea " + expr + b"(pc),a0"), expected)

    # With JNE, widening the operand forces the preceding branch out of byte range.
    for branch in (b"bne", b"jne"):
        layout = b".text\n " + branch + b" after\n %s\n .space 122\nafter: nop\n .space 33000\ntarget: rts\n"
        obj = compare(layout, b"lea target(pc),a1")
        check(bytes.fromhex("6600 0084 43fb 0170 0000 816a") in obj, ("branch and LEA", branch))
    compare(b".text\n .byte 1\nodd: %s\n .balign 4\ntarget: rts\n", b"move.l target(pc),d0")
    # A growing PC field shifts a trailing word, another PC field, the
    # preceding branch and the Hunk relocation for the external address.
    for prefix in (b" jne after\n", b" .byte 1\n"):
        layout = (b".text\n.globl before,after\n" + prefix + b"before: %s\n"
                  b" .space 106\nafter: nop\n .space 33000\ntarget: rts\n")
        obj = compare(layout, b"move.l target+4(pc),-12(a1)", b"movem.l target(pc),d0-d3",
                      b"move.l _External-4,8(a0)")
        if prefix.startswith(b" jne"):
            check(bytes.fromhex("6600 0088 237b 0170") in obj, "cascading relaxation")
    # Cross multiple GAS frag allocations. The same label needs both
    # widths. Force ABS32 in the reference so its fixups keep source order
    # relative to the ordinary .long reference to the same external.
    mixed = (b"movem.l target(pc),d0-d3", b"move.l 4+_External,8(a0)",
             b"move.w target-2(pc),-12(a1)") * 1800
    layout = (b".text\n.globl before,target\nbefore: jne target\n %s\n"
              b" .long _External+8\n .balign 8\ntarget: rts\n")
    ordinary = b"\n ".join(mixed).replace(b"_External", b"_External.l")
    compare(layout, *mixed, reference=ordinary)
    pc_extensions(compare, enabled)
    # Check the final signed long limits, including the growth of the
    # forward reference itself. One more byte must fail in either direction.
    for layout, expr, field in [
            (b".text\n %s\ntarget: rts\n", b"target+2147483641", "7fffffff"),
            (b".text\ntarget: %s\n", b"target-2147483646", "80000000")]:
        obj = compare(layout, b"lea " + expr + b"(pc),a0")
        check(bytes.fromhex("41fb 0170 " + field) in obj, field)
    for tail in (b"", b".data\ntarget: .long 0\n", b".bss\ntarget: .space 4\n",
                 b".equ target,42\n", b".weak target\ntarget: rts\n",
                 b".comm target,4\n", b".set target,external\n"):
        error = assemble(enabled, b'.text\n .opforge "lea target(pc),a0"\n' + tail, fail=True)
        check("unit.s:2:" in error and "same section" in error, error)
    # Only opForge imposes the same-section restriction. Ordinary GAS
    # must still generate imports and inter-section relocations.
    for tail in (b"", b".data\ntarget: .long 0\n"):
        ordinary = b".text\n lea target(pc),a0\n" + tail
        check(assemble(enabled, ordinary) == assemble(stock, ordinary), ordinary)
    for layout in (b'.text\n .opforge "lea target+2147483642(pc),a0"\ntarget: rts\n',
                   b'.text\ntarget: .opforge "lea target-2147483647(pc),a0"\n'):
        check("out of range" in assemble(enabled, layout, fail=True), layout)
    for body in (b"lea target.w(pc),a0", b"lea target(pc,d1),a0", b"move.l d1,target(pc)",
                 b"movem.l d0-d3,target(pc)", b"movem.l target(pc),d1-other",
                 b"move.l target(pc),other", b"move.l target(pc),target(pc)",
                 b"move.w target(pc),other(a0)", b"move.w target(pc),32768(a0)",
                 b"jsr target.l(pc)", b"pea target(pc,d1)", b"jmp target+4+4(pc)",
                 b"lea target+another(pc),a1", b"move.l #target(pc),d0", b"lea 4(pc),a0"):
        assemble(enabled, b'.text\n .opforge "' + body + b'"\ntarget: rts\n', fail=True)
    print("PASS same-section PC-relative relaxation, signed ranges and rejection of imports")


def pc_extensions(compare, enabled):
    # The register mask moves the architectural PC forward to byte 4.
    # A trailing destination word increases the distance to forward targets.
    for insn, head, wide, tail, pc in [
            (b"movem.l %s(pc),d2-d4/a2-a3", "4cfa 0c1c", "4cfb 0c1c 0170", "", 4),
            (b"movem.l %s(pc),d0-d3", "4cfa 000f", "4cfb 000f 0170", "", 4),
            (b"move.l %s(pc),-12(a1)", "237a", "237b 0170", "fff4", 2)]:
        for disp, encoded in [(32767, "7fff"), (32768, "0000 8004")]:
            pad = disp - (6 - pc)
            layout = b".text\n %s\n .space " + str(pad).encode() + b"\ntarget: rts\n"
            obj = compare(layout, insn % b"target")
            opcode = head if disp == 32767 else wide
            check(bytes.fromhex(opcode + " " + encoded + " " + tail) in obj, (insn, disp))
        layout = b".text\ntarget:\n .space " + str(32768 - pc).encode() + b"\n %s\n rts\n"
        for expr, expected in [(b"target", head + " 8000"), (b"target-1", wide + " ffff 7fff")]:
            check(bytes.fromhex(expected + " " + tail) in compare(layout, insn % expr), (insn, expr))

        for layout, limit, step, expected in [
                (b".text\n %s\ntarget: rts\n", 2147483647 - (10 - pc), 1, "7fffffff"),
                (b".text\ntarget: %s\n", -2147483648 + pc, -1, "80000000")]:
            obj = compare(layout, insn % (b"target%+d" % limit))
            check(bytes.fromhex(wide + " " + expected + " " + tail) in obj, (insn, limit))
            bad = insn % (b"target%+d" % (limit + step))
            msg = assemble(enabled, layout % (b'.opforge "%s"' % bad), fail=True)
            check("unit.s:2:" in msg and "out of range" in msg, msg)
        for other in (b"", b".data\ntarget: .long 1\n", b".weak target\ntarget: rts\n"):
            source = b'.text\n .opforge "%s"\n' % (insn % b"target")
            msg = assemble(enabled, source + other, fail=True)
            check("unit.s:2:" in msg and "same section" in msg, msg)
    print("PASS PC-relative masks, trailing words and exact 16/32-bit limits")


def integer_branches(stock, enabled):
    # Compare complete objects (including exported offsets and relocations)
    # and diagnostics. Also check the first code bytes independently.
    def compare(layout, *pairs):
        ordinary = layout % tuple(ref for _, ref in pairs)
        quoted = layout % tuple(b'.opforge "%s"' % insn for insn, _ in pairs)
        expected = assemble(stock, ordinary)
        check(assemble(enabled, ordinary) == expected, ("ordinary branch changed", ordinary))
        actual = assemble(enabled, quoted)
        check(actual == expected, ("branch object or diagnostic", quoted))
        plain = layout % tuple(insn for insn, _ in pairs)
        check(assemble(enabled, plain, options=MIXED) == expected, ("unquoted branches", plain))
        obj, messages = actual
        start = obj.index(struct.pack(">I", 0x3e9)) + 8  # HUNK_CODE, size
        return obj[start:], messages

    # The j forms select BRANCHBWL. Unsuffixed GAS b forms default to word.
    names = b"bra bsr bhi bls bcc bcs bne beq bvc bvs bpl bmi bge blt bgt ble".split()
    references = b"jra jbsr jhi jls jcc jcs jne jeq jvc jvs jpl jmi jge jlt jgt jle".split()
    forms = list(zip(names, references, range(0x60, 0x70)))
    forms += [(b"bhs", b"jcc", 0x64), (b"blo", b"jcs", 0x65)]
    for op, ref, opcode in forms:
        for pad, field in [(2, "02"), (150, "00 0098"), (33000, "ff 0000 80ec")]:
            # A fill-only frag can look empty to the next-label check.
            filler = b" nop\n" + (b" .space %d\n" % (pad - 2) if pad > 2 else b"")
            layout = b".text\n.globl before,after\nbefore: %s\n" + filler + b".L2:\nafter: rts\n"
            code, warnings = compare(layout, (op + b" .L2", ref + b" .L2"))
            check(not warnings and code.startswith(bytes([opcode]) + bytes.fromhex(field)), (op, pad))

    # Keep a backward anchor fixed while changing the signed displacement.
    # Byte 00 and ff signal extensions. Ordinary JNE diagnoses -1, so use
    # a real word instruction as the reference for that reserved byte.
    here = b".text\nhere: %s\n rts\n"
    for disp, encoded in [(-2147483648, "ff 80000000"), (-32769, "ff ffff7fff"),
                          (-32768, "00 8000"), (-129, "00 ff7f"), (-128, "80"),
                          (-2, "fe"), (-1, "00 ffff"), (0, "00 0000"), (1, "01"),
                          (127, "7f"), (128, "00 0080"), (32767, "00 7fff"),
                          (32768, "ff 00008000")]:
        target = b"here%+d" % (disp + 2)
        ref = b"bne.w " if disp == -1 else b"jne "
        code, _ = compare(here, (b"bne " + target, ref + target))
        check(code.startswith(bytes.fromhex("66 " + encoded + " 4e75")), (disp, code[:8]))
    reserved = here % b"jne here+1"
    check(assemble(stock, reserved, fail=True) == assemble(enabled, reserved, fail=True),
          "ordinary reserved-byte diagnostic changed")

    forward = b".text\n %s\nnext: rts\n"
    for expr, encoded in [(b"next", "6000 0002"), (b"next+2147483643", "60ff 7fffffff")]:
        code, _ = compare(forward, (b"bra " + expr, b"jra " + expr))
        check(code.startswith(bytes.fromhex(encoded + " 4e75")), expr)
    for layout, expr in [(forward, b"next+2147483644"), (here, b"here-2147483647")]:
        error = assemble(enabled, layout % (b'.opforge "bra %s"' % expr), fail=True)
        check("unit.s:2:" in error and "out of range" in error, error)

    # Growing the inner branch to long pushes the outer branch past +127.
    # Keep an ordinary branch, a PC operand and a Hunk import in the mix.
    layout = (b".text\n.globl before,after\nbefore: %s\n %s\n .space 124\n"
              b"after: jne before\n %s\n %s\n .space 33000\nfar: rts\n")
    code, _ = compare(layout, (b"bne after", b"jne after"), (b"bsr far", b"jbsr far"),
                      (b"lea far(pc),a0", b"lea far(pc),a0"),
                      (b"move.l #_External-4,d0", b"move.l #_External-4,d0"))
    check(code.startswith(bytes.fromhex("6600 0084 61ff")), "cascading branch growth")
    # The BSR growing from 2 to 6 bytes changes the outer reach from -5
    # to the reserved -1. Widening the BNE moves its own target again.
    layout = b".text\n %s\n %s\nafter: nop\n .space 33000\nfar: rts\n"
    code, _ = compare(layout, (b"bne after-7", b"bne.w after-7"), (b"bsr far", b"jbsr far"))
    check(code.startswith(bytes.fromhex("6600 0001 61ff")), "reserved byte after growth")
    # Local labels retain the dot and case even alongside similar names.
    compare(b".text\n.L1: nop\n_L1: nop\n %s\n %s\n %s\n.Lcase: nop\n.LCase: rts\n",
            (b"bgt -2+.L1", b"jgt -2+.L1"), (b"blo _L1", b"jcs _L1"),
            (b"bHs 4+.LCase", b"jcc 4+.LCase"))
    _, warnings = compare(b".text\n.byte 0\nodd: %s\nafter: nop\n.balign 2\nfar: rts\n",
                          (b"beq far", b"jeq far"))
    check("unit.s:3: Warning:" in warnings and "unit.s:4: Warning:" in warnings, warnings)

    for tail in (b"", b".data\ntarget: .long 1\n", b".bss\ntarget: .space 4\n",
                 b".weak target\ntarget: rts\n", b".equ target,42\n", b".comm target,4\n",
                 b".set target,external\n"):
        error = assemble(enabled, b'.text\n .opforge "bsr target"\n' + tail, fail=True)
        check("unit.s:2:" in error and "same section" in error, error)
    for tail in (b"", b".data\ntarget: .long 1\n"):
        ordinary = b".text\n jbsr target\n" + tail
        check(assemble(enabled, ordinary) == assemble(stock, ordinary), ordinary)
    for insn in (b"bra.x t", b"dbra a0,t", b"dbra.b d0,t", b"fbne.s t", b"fdbne d8,t",
                 b"bra #t", b"bra t(pc)", b"bra t-t", b"bra .L1+2+4", b"bra 1b+1f", b"bra $",
                 b"bra .L1-2147483649", b"bra .L1+2147483648", b"bra .L1 junk"):
        error = assemble(enabled, b'.text\n .opforge "%s"\n.L1:\nt: rts\n' % insn, fail=True)
        check("unit.s:2:" in error and "same section" not in error, error)
    print("PASS integer branches, reserved bytes, cascading relaxation and signed limits")


def inline_control_flow(stock, enabled):
    def block(body):
        return b"#NO_APP\n.text\n#APP\n" + body + b"\n#NO_APP\n rts\n"

    def compare(body, reference=None):
        expected = assemble(stock, block(reference or body))
        actual = assemble(enabled, block(body), options=INLINE)
        check(actual == expected, ("inline branch layout", body, actual[1], expected[1]))
        check(assemble(enabled, block(body), options=INLINE_MIXED) == actual, body)
        code = actual[0]
        return code[code.index(struct.pack(">I", 0x3e9)) + 8:]

    # Every explicit width is binding, even with a nearby target. Multiple
    # instances of a GAS numeric label can straddle the inline boundary.
    compare(b"0: nop\n bra.s 1f\n nop\n1: bne.b 0b\n bsr.w 1f\n1: bgt.l 1b\n"
            b" dbra d4,1b\n dbne.w d7,0b\n dbra.l d0,1b\n fbne 1b\n fbeq.l 0b\n fdbne d3,0b")
    compare(b"12: nop\n bra.w 12b+2\n bne.w 2+12f\n12: nop\n"
            b"#NO_APP\n bra.w 12b\n7: nop\n#APP\n dbra d3,7b\n bra.l 7f\n#NO_APP\n7: nop\n#APP")
    compare(b"1: nop\n bne 1b", b"1: nop\n jne 1b")
    compare(b" dbra d0,done\n nop\ndone: nop")
    compare(b" dbra d0,far\n .space 33000\nfar: nop")
    compare(b" fbeq far\n .space 33000\nfar: nop", b" fbeq.l far\n .space 33000\nfar: nop")
    layout = (b" bne near\n dbra d2,far\n .space 122\nnear: move.l #_Ext+4,d1\n"
              b" .space 33000\nfar: nop")
    check(compare(layout, layout.replace(b"bne", b"jne")).startswith(
          bytes.fromhex("6600 0088 51ca 0004 6006 60ff")), "loop expansion moves branch and Hunk field")

    # Independent byte checks also cover spellings the stock assembler lacks.
    for source, expected in [
            (b"bra.s here-126", "6080"), (b"bsr.b here+129", "617f"),
            (b"bne.w here-32766", "6600 8000"), (b"bra.l here+2", "60ff 00000000"),
            (b"fbne.w here+32769", "f28e 7fff"), (b"fbne.l here+1", "f2ce ffffffff"),
            (b"dbra.l d0,here-32766", "51c8 8001"), (b"dblo.w d3,here", "55cb fffe"),
            (b"dbhs.l d31,here", "710f 54cf fffd"), (b"dbne e0,here", "7105 56c8 fffc"),
            (b"fdbne.w d1,here", "f249 000e fffc"), (b"fdbra.l d3,here", "f24b 0000 fffd"),
            (b"dbra d0,here-2147483640", "51c8 0004 6006 60ff 80000000")]:
        for insn, options in [(source, INLINE), (b'.opforge "%s"' % source, ())]:
            obj, warnings = assemble(enabled, block(b"here: " + insn), options=options)
            start = obj.index(struct.pack(">I", 0x3e9)) + 8
            check(not warnings and obj[start:].startswith(bytes.fromhex(expected)), (insn, obj, warnings))

    # Check every predicate in one batch. The repeated local labels make
    # assertions independent of the preceding instruction's length.
    lines, words = [], []
    for family, predicates in [
            ("db", "t f hi ls cc cs ne eq vc vs pl mi ge lt gt le"),
            ("fb", "f eq ogt oge olt ole ogl or un ueq ugt uge ult ule ne t "
                   "sf seq gt ge lt le gl gle ngle ngl nle nlt nge ngt sne st")]:
        for i, cond in enumerate(predicates.split()):
            if family == "db":
                lines.append(f"1: db{cond} d5,1b")
                words.extend([0x50cd + (i << 8), 0xfffe])
            else:
                lines.extend([f"1: fb{cond} 1b", f"1: fdb{cond}.l d1,1b"])
                words.extend([0xf280 + i, 0xfffe, 0xf249, i, 0xfffd])
    obj, warnings = assemble(enabled, block("\n".join(lines).encode()), options=INLINE)
    start = obj.index(struct.pack(">I", 0x3e9)) + 8
    check(not warnings and obj[start:].startswith(struct.pack(f">{len(words)}H", *words)),
          "integer and floating predicates")

    for body, diagnostic in [
            (b"1: bra.b 1b+1", "out of range"), (b"1: bsr.s 1b+2", "out of range"),
            (b"1: bne.b 1b-127", "out of range"), (b"1: bne.s 1b+130", "out of range"),
            (b"1: bne.w 1b+32770", "out of range"), (b"1: fbne.w 1b-32767", "out of range"),
            (b"1: bra.l 1b-2147483647", "out of range"),
            (b"1: dbra d0,1b-2147483642", "out of range"),
            (b"1: dbra.w d0,1b+32770", "out of range"), (b"1: dbra.l d0,1b-32768", "out of range"),
            (b"1: fdbne d0,1b+32772", "out of range"),
            (b"1: dbra d0,1b+1", "must be even"), (b"1: dbra.l d0,1b-1", "must be even"),
            (b"1: fdbne.w d0,1b+1", "must be even"),
            (b" bra.s 2b", "same section"), (b" dbra d2,12f", "same section"),
            (b" fdbne d2,other\n.data\nother: .long 1", "same section"),
            (b" bne.s after\n bsr far\n .space 122\nafter: nop\n .space 33000\nfar: nop", "out of range")]:
        for options in (INLINE, INLINE_MIXED):
            error = assemble(enabled, block(body), options=options, fail=True)
            check("unit.s:4:" in error and diagnostic in error and "\x02" not in error, (body, error))
    print("PASS inline numeric labels, fixed widths, counter and floating branches, layout and range errors")


def host_symbols(stock, enabled):
    def unit(body, before=b"", after=b""):
        return (b"#NO_APP\n.text\n" + before + b"#APP\n " + body
                + b"\n#NO_APP\n rts\n" + after)

    for body, before, after in [
            (b"move.b #K,d0\n move.w #K,d1", b".equ K,8\n", b""),
            (b"move.w #K,d2", b".set K,-12\n", b""),
            (b"move.l #.LC0,d0", b"", b".data\n.LC0: .long 1\n"),
            (b"movel _count.1234,d0", b"", b".data\n_count.1234: .long 2\n"),
            (b"lea .LC0+4(pc),a0", b".LC0: nop\n_LC0: nop\n", b""),
            (b"move.l 4+_count.1234,d0", b"", b".data\n_count.1234: .long 2\n"),
            (b"movel d1,d0", b"", b"")]:
        source = unit(body, before, after)
        for options in (STRICT, INLINE, INLINE_MIXED):
            check(assemble(enabled, source, options=options) == assemble(stock, source),
                  ("GAS constants and GCC names", body, options))
    warn = ("--opforge-warn-fallback",)
    for op in (b"bsr target", b"bra target", b"jsr target(pc)", b"lea target(pc),a0",
               b"lea target+4(pc),a1", b"move.l target(pc),4(a0)", b"bne.w target",
               b"fbne target"):
        for before, after in [(b"", b""), (b".data\ntarget: .long 0\n.text\n", b""),
                              (b"", b".data\ntarget: .long 0\n")]:
            source = unit(op, before, after)
            expected = assemble(stock, source)
            for options in (STRICT, INLINE):
                check("same section" in assemble(enabled, source, options=options, fail=True), op)
                check(assemble(enabled, source, options=options + FALLBACK) == expected,
                      ("nonlocal Hunk relocation", op, options, before, after))
            obj, message = assemble(enabled, source, options=INLINE_MIXED + warn)
            check(obj == expected[0] and message.count("opForge fallback") == 1, (op, message))
    # Untyped runtime errors must never trigger the native retry.
    message = assemble(enabled, unit(b"swap a0"), options=INLINE_MIXED + warn, fail=True)
    check("--opforge-inline" in message and "opForge fallback" not in message, message)
    source = unit(b"move.b #K+1,d0", b".equ K,8\n")
    obj, message = assemble(enabled, source, options=INLINE_MIXED + warn)
    check(obj == assemble(stock, source)[0] and message.count("opForge fallback") == 1, message)
    source = unit(b"move.l #1+2,d0\n nop")
    obj, message = assemble(enabled, source, options=INLINE_MIXED + warn)
    check(obj == assemble(stock, source)[0] and message.count("opForge fallback") == 1
          and "move.l #1+2,d0" in message, message)
    check("requires" in run(enabled, *INLINE, *warn, "unit.s", fail=True), source)
    source = unit(b"bne here\n nop\nhere: nop")
    check(assemble(enabled, source, options=INLINE_MIXED + warn)
          == assemble(stock, source.replace(b"bne", b"jne")), "local relaxation must stay active")
    for body in (b'.opforge "bsr target"', b'.opforge "lea target(pc),a0"'):
        check("same section" in assemble(enabled, unit(body), options=INLINE_MIXED, fail=True), body)
    print("PASS absolute constants, GCC names, opt-in relocation policy and fallback warnings")


def unquoted(stock, disabled, enabled):
    help_text = run(enabled, "--help")
    check("--opforge" not in run(disabled, "--help"), "disabled help advertises opForge")
    for option in MIXED + INLINE:
        check(option + " " in help_text, help_text)
        check(option in run(disabled, option, "--help", fail=True), option)
    error = run(enabled, "-m68080", *FALLBACK, "-o", "bad.o", "unit.s", fail=True)
    check("requires --opforge" in error and not Path("bad.o").exists(), error)
    for options in (STRICT + INLINE, INLINE + STRICT):
        error = run(enabled, "-m68080", *options, "-o", "bad.o", "unit.s", fail=True)
        check("mutually exclusive" in error and not Path("bad.o").exists(), error)

    # Neither a bare VADD.B nor the retained zero displacement can be
    # reproduced by trying the native assembler first.
    plain = (b".text\n.globl before,after\nbefore: add.l d1,d0\n"
             b" VADD.B v0,v1,v2\n move.l 0(a0),d0\n bne .L012\n nop\n.L012:\n"
             b" lea after(pc),a0\n move.l #_A0b+4,d1\nafter: rts\n")
    quoted = (b'.text\n.globl before,after\nbefore: .opforge "add.l d1,d0"\n'
              b' .opforge "vadd.b v0,v1,v2"\n .opforge "move.l 0(a0),d0"\n'
              b' .opforge "bne .L012"\n nop\n.L012:\n .opforge "lea after(pc),a0"\n'
              b' .opforge "move.l #_A0b+4,d1"\nafter: rts\n')
    expected = assemble(enabled, quoted)
    check(not expected[1] and bytes.fromhex("d081 fe00 1210 2028 0000 6602 4e71") in expected[0],
          "opForge instruction widths")
    check(assemble(enabled, plain, fail=True) == assemble(stock, plain, fail=True),
          "automatic encoding enabled by default")
    for mode in (STRICT, MIXED, MIXED[::-1]):
        check(assemble(enabled, plain, options=mode) == expected, ("opForge precedence", mode))
    for mode in (STRICT, MIXED):
        for cpu, source in [("-m68000", b" nop\n"), ("-m68080", b".arch 68000\n nop\n")]:
            error = assemble(enabled, source, cpu, fail=True, options=mode)
            check("--opforge requires the 68080 target" in error, error)
        # A quoted request is always strict. Late errors cannot retry
        # after a relaxation decision, even if ordinary GAS accepts the line.
        for source, reason in [(b'.opforge "move.l #1+2,d0"', ".opforge at instruction column"),
                               (b"bra here-2147483647", "out of range")]:
            error = assemble(enabled, b".text\nhere: " + source + b"\n", fail=True, options=mode)
            check("unit.s:2:" in error and reason in error, (source, error))

    # The GAS reader still owns macros, includes, separators and pseudo-ops.
    Path("macros.s").write_bytes(b".macro sum reg\n add.l \\reg,d0\n.endm\n")
    directives = (b'.include "macros.s"\n.text\n.globl _start\n_start: sum d1 | comment\n'
                  b' dc.w 3\n .word 2\n nop; rts\n.data\n .long _start\n')
    check(assemble(enabled, directives, options=STRICT) == assemble(stock, directives),
          "GAS reader or Motorola pseudo-op changed")
    for pad in (1, 2):
        body = b".text\n.space %d\n.globl before,after\nbefore: nop\nafter: rts\n" % pad
        check(assemble(enabled, body, options=STRICT) == assemble(stock, body),
              ("automatic code label or odd-address warning", pad))

    # These are genuine GAS forms. In particular 010 is octal, 1b names
    # a backward label and fp is a register. Never reinterpret them silently.
    for instruction in (b"move.l #1+2,d0", b"jne done", b"move.l 4(a0,d0),d1",
                        b"add.l %d0,%d1", b"moveq #010,d0", b"moveq #0b10,d0",
                        b"move.l #$10,d0", b"move.l _a0b+010,d0", b"move.l #1b,d0", b"move.l fp,d0",
                        b"move.l #_" + b"x" * 256 + b",d0"):
        source = b".text\n1: nop\n " + instruction + b"\ndone: rts\n"
        error = assemble(enabled, source, fail=True, options=STRICT)
        check("unit.s:3:" in error and "--opforge" in error, (instruction, error))
        check(assemble(enabled, source, options=MIXED) == assemble(stock, source),
              ("fallback changed native assembly", instruction))
    for option in ("--pcrel", "-S", "-k"):
        source = b".text\n jsr done\n move.l done,4(a2)\ndone: rts\n"
        check(assemble(enabled, source, options=(*STRICT, option))
              == assemble(stock, source, options=(option,)), ("GAS sizing option", option))
    for destination in (b".data\n", b".space 33000\n"):
        source = (b".text\n jsr done\n movem.l done,d1-d3\n move.l done,4(a2)\n rts\n"
                  + destination + b"done: .long 0\n")
        check(assemble(enabled, source, options=STRICT) == assemble(stock, source),
              ("retained absolute field", destination))
    source = b".text\n jsr _External\n"
    check(assemble(enabled, source, options=(*MIXED, "--pcrel"), fail=True)
          == assemble(stock, source, options=("--pcrel",), fail=True),
          "fallback masked GAS range policy")
    for invalid in (b"badop d1", b"addq.l #9,d1", b".not_a_directive d0"):
        source = b".text\n " + invalid + b"\n"
        check(assemble(enabled, source, options=MIXED, fail=True)
              == assemble(stock, source, fail=True), ("fallback diagnostic", invalid))
    print("PASS strict unquoted opForge, explicit GAS fallback, syntax and layout safeguards")


def inline_scope(stock, enabled):
    # Apollo GCC suppresses ordinary input scrubbing with the first line.
    # Keep distinguishable encodings on both sides of each #APP boundary.
    head = b"#NO_APP\n\t.text\n\t.globl before,inside,after\nbefore:\n\tmove.l d0,a0\n"
    load = b"\tmove.l 0(a0),d0\n"
    wide = b"\tmove.l 0.w(a0),d0\n"
    tail = b"\tpea 2.w\nafter:\n\trts\n"

    def app(body):
        return b'#APP\n| 7 "fixture.c" 1\n' + body + b'| 0 "" 2\n#NO_APP\n'

    def layout(insn, branch):
        return (head + load + app(b"inside:\n" + insn + branch) + load
                + app(insn) + load + tail)

    source = layout(load, b"\tbne after\n")
    reference = assemble(stock, layout(wide, b"\tjne after\n"))
    code = bytes.fromhex("2040 2010 2028 0000 660c 2010 2028 0000 2010 4878 0002 4e75")
    check(code in reference[0] and not reference[1], "inline control layout")
    for mode in (INLINE, INLINE_MIXED, INLINE_MIXED[::-1]):
        check(assemble(enabled, source, options=mode) == reference, ("inline boundaries", mode))
    check(assemble(enabled, source) == assemble(stock, source) != reference, "default changed")
    # Both modes now accept MOVE to An. The GAS-only PEA after the
    # final #NO_APP must still fail in whole-file mode.
    error = assemble(enabled, source, options=STRICT, fail=True)
    check(error.count("Error:") == 1 and "pea 2.w" in error, ("whole-file scope", error))

    # -fverbose-asm omits the initial #NO_APP. Exercise both the raw GCC
    # path and the normal scrubber, including a split marker, a multi-buffer
    # block and a marker inside an ordinary trailing comment.
    for header in (b"#NO_APP\n", b"| compiler options\n"):
        marks = b"#APPLE\n# APP\n#APP1\n#APP extra\n"
        body = b"\tnop | #NO_APP\n" + b"\n" * 32768 + load
        prefix = header + b"\t.text\n" + marks + load
        prefix += b"\n" * (32766 - len(prefix))
        marked = prefix + b"#APP\n" + body + b"#NO_APP\n" + load
        check(assemble(enabled, marked, options=INLINE)
              == assemble(stock, b".text\n" + load + b" nop\n" + wide + load),
              ("marker handling", header))
    verbose = source.replace(b"#NO_APP\n", b"| compiler options\n", 1)
    check(assemble(enabled, verbose, options=INLINE) == reference, "verbose GCC scope")
    check(assemble(enabled, verbose) == assemble(stock, verbose), "native verbose input changed")
    check(assemble(enabled, b"#APP\n" + load + b"#NO_APP\n" + load, options=INLINE)
          == assemble(stock, wide + load), "opening line scope")

    # A macro is scoped where it is expanded. Repeats and includes inherit
    # that scope. A final file-scope asm can run to EOF without #NO_APP.
    Path("load.s").write_bytes(load)
    nested = (b'#NO_APP\n\t.text\n\t.macro load\n' + load + b'\t.endm\n'
              + app(b'\t.rept 2\n\tload\n\t.endr\n\t.include "load.s"\n')
              + b'\tload\n\t.include "load.s"\n#APP\n' + load)
    check(assemble(enabled, nested, options=INLINE)
          == assemble(stock, b".text\n" + wide * 3 + load * 2 + wide),
          "nested input or trailing APP scope")
    Path("one.s").write_bytes(b"#APP\n" + load)
    Path("two.s").write_bytes(load)
    run(enabled, "--traditional-format", "-m68080", *INLINE, "-o", "unit.o", "one.s", "two.s")
    check(Path("unit.o").read_bytes() == assemble(stock, wide + load)[0], "scope leaked to next file")

    # Plain source without compiler markers and instructions following
    # #NO_APP stay native. Explicit .opforge remains strict in any scope.
    vector = b"\tvadd.b v0,v1,v2\n"
    for native in (b".text\n" + load, b"#NO_APP\n\t.text\n" + app(b"") + load):
        check(assemble(enabled, native, options=INLINE) == assemble(stock, native), native)
        check(assemble(enabled, native + vector, options=INLINE, fail=True)
              == assemble(stock, native + vector, fail=True), "inline scope escaped")
    body = b"#NO_APP\n\t.text\n" + app(vector)
    check(assemble(enabled, body, options=INLINE)
          == assemble(enabled, b'.text\n .opforge "vadd.b v0,v1,v2"\n'), "inline VADD.B")
    for mode in (INLINE, INLINE_MIXED):
        error = assemble(enabled, body, "-m68000", fail=True, options=mode)
        check("--opforge-inline requires the 68080 target" in error, error)
        error = assemble(enabled, body + b'.opforge "add.l #1+1,d0"\n', fail=True, options=mode)
        check(".opforge at instruction column" in error, error)
    missing = body + app(b"\tbra _Missing\n")
    check("same section" in assemble(enabled, missing, fail=True, options=INLINE), missing)
    check(assemble(enabled, missing, options=INLINE_MIXED)[0], missing)
    print("PASS inline-only scope, compiler instructions, nested input and labels across blocks")


def register_operands(stock, enabled):
    head = b"#NO_APP\n\t.text\n\t.globl before,after\nbefore:\n#APP\n"
    tail = b"#NO_APP\nafter:\n\trts\n"

    def block(forms):
        return head + b"".join(b"\t%s\n" % form for form in forms) + tail

    forms = [
        b"move.l d0,a0", b"movea.l d0,a0", b"move.w d0,sp", b"lea.l -12(sp),a3",
        b"movem.l d2-d4/a2-a3,-(sp)", b"movem.l (sp)+,d2-d4/a2-a3",
        b"movem.w (a1)+,d1/d3/a6", b"movem.l d0-d3,(a0)",
        b"movem.l d2-d4/a2-a3,(a0,d1.l*4)", b"movem.l 8(a1),d2-d4/a2-a3",
        b"movem.l d2-d4/a2-a3,([4,sp],8)", b"movem.l 4+_Cells,d2-d4/a2-a3",
        b"movem.l after(pc),d0/d2/a0-a1", b"mulu.l d0,d1:d2", b"muls.l (a0),d3:d2",
        b"divu.l 6(a3,d2.l*4),d6:d3", b"divs.l #5,d4:d3", b"divul.l #4,d0:d1",
        b"divsl.l d1,d3:d2", b"cas2.l d1:d2,d3:d4,(a0):(a1)",
    ]
    for op in (b"move", b"add", b"sub", b"cmp"):
        for size in (b"w", b"l"):
            for src in (b"d2", b"(a1)", b"(a1)+", b"-(sp)", b"4(a1,d3.l*2)",
                        b"#12345", b"_Cells+4", b"after(pc)"):
                forms.append(op + b"." + size + b" " + src + b",a0")
    source = block(forms)
    expected = assemble(stock, source)
    check(not expected[1] and bytes.fromhex("2040 2040 3e40 47ef fff4 48e7 3830 4cdf 0c1c")
          in expected[0], expected)
    for mode in ((), INLINE, INLINE_MIXED):
        check(assemble(enabled, source, options=mode) == expected, ("register operands", mode))

    # Stock GAS can treat high register names as external symbols. The
    # selected opForge scope uses the current 68080 package instead.
    banked = block([b"add.l d8,d9", b"add.l e0,d9", b"mulu.l d17,d31:d19",
                    b"cmp.l a15,d24", b"movex.l b0,d25", b"move2.w (a8)+,.pair(d10,d25)",
                    b"maac.l 6(a8),d17,acc0", b"movec d1,acc1"])
    code = bytes.fromhex("7105 d280 7105 d280 4c01 369f 710f c187 0e88 11d0"
                         " 0e58 2571 4c28 11a0 0006 4e7b 181d 4e75")
    for mode in (INLINE, INLINE_MIXED):
        obj, warnings = assemble(enabled, banked, options=mode)
        check(not warnings and code in obj, ("banked registers", mode))
    for bad in (b"move.b d0,a0", b"movem.l d0/d0,-(sp)", b"movem.l d0-d8,-(sp)",
                b"movem.l d0/a1,(sp)+", b"movem.l d0/_bad,_Table", b"movem.l d0-d2/d1,(a0)",
                b"mulu.l d0,d1:d1", b"mulu.l d0,d1/d2", b"divu.l d0,d1:_sym",
                b"mulu.l d0,d1:a2", b"mulu.l d0,d1:d2:d3", b"move.l d0,a8",
                b"add.l d15,(a8)", b"movem.l d0/d1,(a8)", b"move.l _Cells,d8"):
        error = assemble(enabled, block([bad]), options=INLINE, fail=True)
        check("--opforge-inline" in error and bad.decode() in error, (bad, error))
    # Single-result division repeats the quotient register in the low
    # field. A zero there requests a D0 remainder for nonzero destinations.
    forms = [b"div%s.l %s,d%d" % (sign, src, dst)
             for sign in (b"u", b"s") for dst in range(8)
             for src in (b"d1", b"#5", b"(a0)", b"6(a3,d2.l*4)")]
    single = block(forms)
    obj, warnings = assemble(enabled, single, options=INLINE)
    check(not warnings and (obj, warnings) == assemble(stock, single)
          and bytes.fromhex("4c41 2002 4c7c 2002 0000 0005") in obj
          and bytes.fromhex("4c41 2802 4c7c 2802 0000 0005") in obj,
          "single-result division must preserve unrelated registers")
    # The current 68080 encoder rejects memory indirection for long
    # arithmetic. An explicit fallback can still request stock GAS.
    indirect = block([b"divu.l ([4,sp],8),d1:d2"])
    error = assemble(enabled, indirect, options=INLINE, fail=True)
    check("memory-indirect" in error and "--opforge-inline" in error, error)
    check(assemble(enabled, indirect, options=INLINE_MIXED) == assemble(stock, indirect),
          "explicit fallback for memory-indirect pair")
    print("PASS inline address aliases, MOVEM masks, register pairs and 68080 register banks")


def immediates(stock, enabled):
    head = b"#NO_APP\n\t.text\n\t.globl before,after\nbefore:\n#APP\n"
    tail = b"#NO_APP\nafter:\n\trts\n"
    forms = [
        b"move.l #12345,d0", b"add.l #2,d0", b"and.l #255,d0", b"lsl.l #2,d0",
        b"btst #7,d0", b"move.b #-1,d1", b"move.l #0Xffffffff,d1",
        b"move.l #-0x80,d0", b"move.l #0x80,d0", b"moveq #0x10,d0",
        b"move.l #0,(a0)+", b"move.l #1,a0", b"move.w #65535,d2",
        b"add.l #8,a0", b"sub.w #1,(a0)", b"subi.w #1,(a0)", b"cmp.l #-1,d1",
        b"eor.b #0xff,4(a3)", b"or.l #0x80000000,d3", b"ror.w #8,d4",
        b"and.l #0xFF,8(a0,d0.l*4)", b"add.l #2,([4,sp],8)", b"bset #31,d1",
        b"move.l #+0XfF,d0", b"move.l # 0xff,d2", b"move.l #0xffffffff,a0",
        b"mulu.l #12345,d4", b"muls.w #42,d3", b"divu.w #3,d3", b"chk.w #5,d1",
        b"move.l #12345,4+_Cells", b"add.l #2,4+_Cells", b"move.l #4+_Cells,a0",
    ]
    for value in (-2147483648, -129, -128, -1, 0, 1, 8, 9, 127, 128, 4294967295):
        forms.extend(op + b".l #%d,d2" % value for op in (b"move", b"add", b"sub"))
    source = head + b"".join(b"\t%s\n" % s for s in forms) + tail
    expected = assemble(stock, source)
    check(not expected[1] and bytes.fromhex("203c 00003039 5480 0280 000000ff e588"
                                           " 0800 0007 123c 00ff 72ff 7080 203c 00000080")
          in expected[0], expected)
    for mode in ((), INLINE, INLINE_MIXED):
        check(assemble(enabled, source, options=mode) == expected, ("immediates", mode))
    # ADDI retains the literal extension, putting the branch beyond byte range.
    for op, prefix in ((b"add", "667e 5480"), (b"addi", "6600 0084 0680 00000002")):
        block = head + b"\tbne after\n\t%s.l #2,d0\n\t.space 124\n" % op + tail
        expected = assemble(stock, block.replace(b"bne", b"jne"))
        check(bytes.fromhex(prefix) in expected[0], expected)
        check(assemble(enabled, block, options=INLINE) == expected, ("immediate branch", op))
    # A widened branch shifts both ABS32 fields. Only GAS can bind the
    # destination, whether it is an import or defined in a later section.
    block = (head + b"\tbne after\n\tmove.l #12345,4+_Cells\n\tadd.l #2,4+_Cells\n"
             b"\t.space 150\n" + tail)
    for definition in (b"", b".data\n_Cells: .long 1,2,3\n"):
        expected = assemble(stock, block.replace(b"bne", b"jne") + definition)
        check(assemble(enabled, block + definition, options=INLINE) == expected,
              "GAS binding after branch relaxation")
    overflow = head + b"\tmove.l #0x10,_x+2147483648\n" + tail
    error = assemble(enabled, overflow, options=INLINE, fail=True)
    check("column 17" in error and "signed 32-bit relocation addend" in error, error)
    for bad in (b"move.l #0x,d0", b"move.l #0x1g,d0", b"move.l #0x100000000,d0",
                b"move.l #0x10+_Cells,d0", b"move.b #256,d0", b"move.w #-32769,d0",
                b"add.b #2,a0", b"lsl.l #0,d0", b"asr.w #9,d1", b"btst #256,(a0)",
                b"sub.l #1,#_Cells", b"move.l #_One,_Two", b"move.l #1b,d0"):
        error = assemble(enabled, head + b"\t%s\n" % bad + tail, options=INLINE, fail=True)
        check(error.count("Error:") == 1 and "--opforge-inline" in error and bad.decode() in error,
              (bad, error))
    print("PASS inline integer literals, quick forms, explicit widths and external fields")


def ordinary_indexed(stock, enabled):
    head = b"#NO_APP\n\t.text\n\t.globl before,after\nbefore:\n#APP\n"
    tail = b"#NO_APP\nafter:\n\trts\n"
    forms = [
        b"move.l (a0,d0.l*4),d1", b"move.l 8(a0,d0.l*4),d1", b"move.w (a1,d2.w*2),d3",
        b"move.b (-128,sp,a3.w*8),d2", b"move.l d1,(127,a2,d7.l)",
        b"move.l -129(a0,d1.l*4),d1", b"move.l (128,a0,d1.l*4),d1",
        b"move.l (a0,d0.l*4),(a1,d0.l*4)", b"move.l (a0,d0.l*4),([4,sp],4)",
        b"add.l 128(a0,d2.w*4),d0", b"addq.l #1,(a0,d1.l*4)", b"lea (a2,sp.l*2),a1",
    ]
    for offset in (-2147483648, -32769, -32768, 0, 32767, 32768, 2147483647):
        forms.append(b"move.l (%d,a4,d1.w*1),d2" % offset)
    source = head + b"".join(b"\t%s\n" % s for s in forms) + tail
    expected = assemble(stock, source)
    check(not expected[1] and bytes.fromhex("2230 0c00 2230 0c08 3631 2200 1437 b680"
                                           " 2581 787f 2230 1d20 ff7f 2230 1d20 0080")
          in expected[0], expected)
    for mode in ((), INLINE, INLINE_MIXED):
        check(assemble(enabled, source, options=mode) == expected, ("indexed", mode))

    # A two-byte change in the indexed field pushes BNE beyond byte range.
    for disp, prefix in ((127, "667e 2230 0c7f"), (128, "6600 0082 2230 0d20 0080")):
        block = head + b"\tbne after\n\tmove.l %d(a0,d0.l*4),d1\n\t.space 122\n" % disp + tail
        expected = assemble(stock, block.replace(b"bne", b"jne"))
        check(bytes.fromhex(prefix) in expected[0], expected)
        check(assemble(enabled, block, options=INLINE) == expected, ("indexed branch", disp))

    for operand in (b"(a0,d0)", b"(a0,d0.l*3)", b"(a0,d0.l*2*4)", b"(a0,d0.l*0)",
                    b"(a0,d8.l)", b"(d0,d1.l)", b"a0(d1.l*4)", b"(pc,d1.l*2)",
                    b"before(a0,d1.l*2)",
                    b"(4+4,a0,d0.w)", b"(2147483648,a0,d1.l)", b"-2147483649(a0,d1.l)"):
        error = assemble(enabled, head + b"\tmove.l %s,d0\n" % operand + tail,
                         options=INLINE, fail=True)
        check(error.count("Error:") == 1 and "--opforge-inline" in error
              and operand.decode() in error, error)
    native = head + b"\tmove.l (a0,d0),d1\n" + tail
    check(assemble(enabled, native, options=INLINE_MIXED) == assemble(stock, native),
          "unsized index fallback")
    print("PASS ordinary inline indexing, scale, displacement widths and branch layout")


def memory_indirect(stock, enabled):
    head = (b"#NO_APP\n\t.text\n\t.globl before,after\n\tpea 2.w\n"
            b"\tjne after\nbefore:\n#APP\n")
    tail = b"#NO_APP\nafter:\n\trts\n"
    # Native GAS controls the outer branch, symbol positions and debug layout.
    # Include two extensions in one MOVE and independent displacement widths.
    body = [
        b"move.l ([4,sp],4),d0", b"move.l d0,([4,sp],8)", b"add.l ([8,sp]),d0",
        b"not.l ([4,sp],-4)", b"addq.l #1,([4,sp],-4)",
        b"move.l ([8,sp],8),([4,sp],4)", b"move.l ([4,sp],d0.l*4),d0",
        b"move.l ([sp,d0.l*4],8),d0", b"move.l ([-8,a5,d0.l*4],8),d0",
        b"move.l ([sp,d0.l*4],8),([4,a3],d1.l*2,-8)", b"move.l ([a0,d0.l*4]),d0",
        b"move.b ([a0]),d3", b"move.w ([0,a1],0),d7",
        b"move.l ([-32768,a2],32767),d1", b"move.l d2,([32768,a3],-32769)",
        b"move.l ([-2147483648,a4],2147483647),d4", b"move.l ([8,a5],4),a2",
        b"or.b ([-4,a6],a3.w*2,-8),d2", b"sub.w d2,([4,a7],d3.l*8,32768)",
    ]
    source = head + b"".join(b"\t%s\n" % s for s in body) + tail
    expected = assemble(stock, source)
    check(not expected[1] and bytes.fromhex("2037 0162 0004 0004 2f80 0162 0004 0008"
                                           " d0b7 0161 0008") in expected[0], expected)
    for mode in ((), INLINE, INLINE_MIXED):
        check(assemble(enabled, source, options=mode) == expected, ("memory-indirect", mode))
    quoted = head + b"".join(b'\t.opforge "%s"\n' % s for s in body) + tail
    check(assemble(enabled, quoted) == expected, "quoted memory-indirect")

    # Four long displacements make a 22-byte MOVE. GAS must account for
    # every byte when relaxing the inline branch at the signed byte limit.
    longest = (b"\tmove.l ([-2147483648,sp,d1.w*8],2147483647),"
               b"([2147483647,a1],sp.l*2,-2147483648)\n")
    for pad, prefix in ((104, "667e"), (106, "6600 0082")):
        block = (b"#NO_APP\n\t.text\n#APP\n\tbne after\n" + longest
                 + b"#NO_APP\n\t.space %d\nafter:\n\trts\n" % pad)
        expected = assemble(stock, block.replace(b"bne", b"jne"))
        check(bytes.fromhex(prefix + " 23b7 1733") in expected[0], (pad, expected))
        check(assemble(enabled, block, options=INLINE) == expected, ("longest MOVE", pad))

    # Prove opForge handled the same instruction even in mixed mode. GAS
    # shortens the other operand's 0(a0) unless forced to keep the word.
    both = head + b"\tmove.l ([4,sp]),0(a0)\n\tmove.l 0(a0),([4,sp])\n" + tail
    wide = assemble(stock, both.replace(b"0(a0)", b"0.w(a0)"))
    check(wide != assemble(stock, both), "zero-displacement controls must differ")
    for mode in (INLINE, INLINE_MIXED):
        check(assemble(enabled, both, options=mode) == wide, ("memory-indirect route", mode))

    # No guessing at index width, no hidden symbol or PC, no partial object.
    for operand in (b"([4,sp],d0)", b"([4,sp],d0.l*3)", b"([4,sp,d1.l*4],d2.l)",
                    b"([sp,d0])", b"([sp,d0.l*0])", b"([4,pc,d0.l])",
                    b"([before,sp])", b"([4,sp],_offset)", b"([4,pc])",
                    b"([4,d1])", b"([4,sp],)", b"(([4,sp]),4)", b"([2147483648,a0])",
                    b"([4,a0],-2147483649)", b"([4,sp],d0.l*2*4)"):
        bad = head + b"\tmove.l %s,d0\n" % operand + tail
        error = assemble(enabled, bad, options=INLINE, fail=True)
        check(error.count("Error:") == 1 and "--opforge-inline" in error
              and operand.decode() in error, error)
    native = head + b"\tmove.l ([4,sp],d0),d1\n" + tail
    check(assemble(enabled, native, options=INLINE_MIXED) == assemble(stock, native),
          "indirect memory fallback")
    print("PASS strict inline memory indirection, independent extensions and opt-in fallback")


def composed_memory(stock, enabled):
    head = b"#NO_APP\n.text\n#APP\n"
    tail = b"#NO_APP\n\trts\n"
    addresses = ["(a0,d2.l)", "([8,a5])", "([a3],-32769)", "([4,sp],8)",
                 "([8,a5],d0.w*2,-8)", "([-32769,a0],d1.l*4,32768)",
                 "([4,a3,d2.l*4],8)", "([a3,d0.w])"]
    for disp in (-2147483648, -32769, -32768, -129, -128, -1, 1, 127, 128, 32767, 32768, 2147483647):
        addresses.append(f"{disp}(a3,a0.l*2)")
    for symbol, definition in (("4+_External", b""), ("_External-4", b""),
                               ("_value.123-2", b".data\n_value.123: .long 1\n"),
                               (".LC0", b".LC0: .long 0\n")):
        forms = []
        for ea in addresses:
            for size in "bwl":
                forms.extend([f"move.{size} {symbol},{ea}", f"move.{size} {ea},{symbol}"])
            for op in ("move", "add", "sub", "cmp", "and", "or", "eor"):
                forms.append(f"{op}.l #{symbol},{ea}")
        source = head + "".join(f"\t{s}\n" for s in forms).encode() + tail + definition
        expected = assemble(stock, source)
        check(not expected[1], expected[1])
        if not definition:
            value = "0000 0004" if symbol.startswith("4+") else "ffff fffc"
            check(bytes.fromhex(f"2fb9 {value} 0162 0004 0008") in expected[0], symbol)
            check(bytes.fromhex(f"33f7 0162 0004 0008 {value}") in expected[0], symbol)
        for mode in (INLINE, INLINE_MIXED + ("--opforge-warn-fallback",)):
            check(assemble(enabled, source, options=mode) == expected, (symbol, mode))

    # GAS may shorten the read field. The entire destination must follow it
    # at its new offset. A writable address or a pointer value stays long.
    for pad, opcode in ((0, "2fba"), (33000, "2fb9")):
        source = (head + b"\tmove.l near,([4,sp],8)\n\tmove.l ([4,sp],8),near\n"
                  b"\tmove.l #near,([4,sp],8)\n" + tail + b".space %d\nnear: .long 1\n" % pad)
        expected = assemble(stock, source)
        check(bytes.fromhex(opcode) in expected[0], ("source width", pad))
        check(assemble(enabled, source, options=INLINE) == expected, ("local fields", pad))

    for bad in (b"move.l _src,([_base,sp],8)", b"move.l ([4,sp],_offset),_dst",
                b"move.l _src(pc),([4,sp])", b"move.l _src,(_base,a0,d0.l)",
                b"move.l _src,_dst", b"move.w #_src,([4,sp])"):
        error = assemble(enabled, head + b"\t%s\n" % bad + tail, options=INLINE, fail=True)
        check(error.count("Error:") == 1 and "--opforge-inline" in error, error)
    print("PASS one GAS relocation before or after a fixed indexed or indirect operand")


def multiline_block(stock, enabled):
    # Exercise the GCC block even on hosts without the Apollo SDK. One
    # fallback must leave both surrounding branches eligible for relaxation.
    block = (b".text\n#APP\n add.l d1,d0\n beq .Ldone7\n add.l #2,d0\n"
             b" bne .Ldone7\n moveq #-1,d0\n.Ldone7:\n#NO_APP\n")
    control = assemble(stock, block.replace(b"beq ", b"jeq ").replace(b"bne ", b"jne "))
    check(bytes.fromhex("d081 6706 5480 6602 70ff") in control[0] and not control[1], control)
    check(assemble(stock, block)[0] != control[0], "expected word branches from stock GAS")
    for mode, source in ((STRICT, block), (INLINE, block), (INLINE, b"#NO_APP\n" + block)):
        check(assemble(enabled, source, options=mode) == control, "strict ADD in inline block")
        expr = source.replace(b"add.l #2", b"add.l #1+1")
        error = assemble(enabled, expr, options=mode, fail=True)
        check(error.count("Error:") == 1 and mode[0] in error and "add.l #1+1" in error, error)
        check(assemble(enabled, expr, options=mode + FALLBACK) == control, "inline fallback")
        strict = source.replace(b"add.l #2", b"addq.l #2")
        check(assemble(enabled, strict, options=mode) == control, "strict inline block")
    print("PASS multiline inline block, strict rejection and short branches around GAS fallback")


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
    # Keep an ordinary fixed-width branch around the quoted fragment.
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
                 b'"move.l #4-_external,d0"', b'"move.w #_external,d0"', b'"movea.w #_external,a0"',
                 b'"move.l _external,_other"', b'"move.l d0,#_external"', b'"move.l _external,_external"',
                 b'"move.l #_external,_other"', b'"move.l 4(pc),_external"', b'"move.l _external,0(pc)"',
                 b'"move.l (a0),#_external"', b'"movem.l d0-d3,#_external"', b'"addq.l #2,#_external"',
                 b'"movem.l d0-_other,_external"', b'"movem.l d0-d3,_external-2147483649"',
                 b'"move.l _external,32768(a0)"', b'"move.l 4+_other(a0),_external"', b'"jsr #_external"',
                 b'"lea #_external,a0"', b'"lea _external,d0"', b'"movea.l _external,d1"',
                 b'"move.l d0,_external+2147483648"', b'"lea _external(pc),a0"',
                 b'"move.l #_external+4+1,d0"', b'"move.l #_external+_other,d0"',
                 b'"move.l #_external-2147483649,d0"', b'"move.l #4294967296+_external,d0"',
                 b'"move.l #_external-_other,d0"', b'"move.w #_external,(a0)"', b'"move.l (pc),d0"', b'"addq.l #9,d0"'):
        assemble(enabled, b".text\n .opforge " + body + b"\n", fail=True)
    for body in (b'move.l #0,d0', b'add.l #1,d0', b'sub.l #1,d0'):
        check(assemble(enabled, b'.opforge "' + body + b'"\n') == assemble(stock, body + b'\n'),
              ("quoted immediate", body))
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
    source = (HERE / "ammx.s").read_bytes()
    ammx, warnings = assemble(enabled, source)
    code = AMMX_ADD + bytes.fromhex("4e75 0000")  # RTS and Hunk padding
    hunk = struct.pack(">II", 0x3e9, len(code) // 4) + code
    check(not warnings and hunk in ammx, "128-bit AMMX code hunk")
    plain = re.sub(rb'\.opforge "([^"]+)"', rb'\1', source)
    check(b".opforge" not in plain and assemble(enabled, plain, options=STRICT) == (ammx, warnings),
          "unquoted 128-bit AMMX object")
    for old in (b"padd.b d0,d1,d2", b"psub.b d0,d1,d2", b"store d1,(a0)+"):
        for line, options in ((b'.opforge "%s"' % old, ()), (old, STRICT)):
            error = assemble(enabled, b".text\n " + line + b"\n", options=options, fail=True)
            check("legacy 64-bit AMMX" in error, (line, error))
    print("PASS direct instructions, labels, diagnostics, disabled build and AMMX")
    fixed_addresses(stock, enabled)
    symbolic(stock, enabled, prefix)
    absolute_fields(stock, enabled)
    pc_relative(stock, enabled)
    integer_branches(stock, enabled)
    inline_control_flow(stock, enabled)
    host_symbols(stock, enabled)
    unquoted(stock, disabled, enabled)
    inline_scope(stock, enabled)
    immediates(stock, enabled)
    register_operands(stock, enabled)
    ordinary_indexed(stock, enabled)
    memory_indirect(stock, enabled)
    composed_memory(stock, enabled)
    multiline_block(stock, enabled)


def probe_link(gcc, flags, level, use, fixture, symbol, entry=None):
    source = HERE / f"{fixture}.c"
    run(gcc, *flags, level, "-c", HERE / f"{fixture}-main.c", "-o", "external-main.o")
    patterns = {
        "branches": [r"beq \.L[0-9]+", r"bra \.L[0-9]+", r"bne \.Lcount",
                     r"bsr \.Lfar\+2", r"bra \.Lreturn"],
        "fixed": [r"move\.l \(a[0-7]\)\+,d[0-7]", r"eor\.l d[0-7],d[0-7]",
                  r"move\.l d[0-7],-\(a[0-7]\)", r"not\.l \(a[0-7]\)",
                  r"move\.l 4\(a[0-7]\),d[0-7]", r"move\.l d[0-7],-4\(a[0-7]\)"],
        "external": [r"move\.l #_External,d[0-7]"],
        "addends": [r"move\.l #4\+_Table,d[0-7]", r"move\.l #-4\+_Table,d[0-7]"],
        "absolute": [r"move\.l 4\(a[0-7]\),4\+_Cells", r"move\.l 8\+_Cells,8\(a[0-7]\)",
                     r"movem\.l 4\+_Cells,d[0-7]", r"add\.l 8\+_Cells,d[0-7]"],
        "memory": [r"move\.l 4\+_Table,d[0-7]", r"move\.l d[0-7],8\+_Table",
                   r"lea 4\+_Table,a[0-7]", r"movea\.l #8\+_Table,a[0-7]",
                   r"movea\.l _Pointer,a[0-7]"],
        "pcrel": [r"lea 4\+_PcFar\(pc\),a[0-7]", r"movea\.l _PcPointer\(pc\),a[0-7]",
                  r"move\.l 4\+_PcNear\(pc\),d[0-7]", r"move\.l 4\+_PcFar\(pc\),d[0-7]"],
        "pcext": [r"movem\.l 4\+_ExtFar\(pc\),d0-d1", r"movem\.l 4\+_ExtNear\(pc\),d0-d1",
                  r"move\.l 8\+_ExtFar\(pc\),16\(a[0-7]\)", r"move\.l 4\+_ExtNear\(pc\),20\(a[0-7]\)",
                  r"add\.l 8\+_ExtNear\(pc\),d[0-7]"],
    }
    run(gcc, *flags, level, use, "-S", source, "-o", "external.s")
    text = Path("external.s").read_text()
    for pattern in patterns[fixture]:
        check(re.search(r'\.opforge "' + pattern + '"', text), (pattern, text))

    def build(*options):
        run(gcc, *flags, level, *options, "-c", source, "-o", "external.o")
        run(gcc, *flags, level, "external-main.o", "external.o", "-o", "external-probe")
        if entry is not None:
            missing = run(gcc, *flags, level, "-nostdlib", f"-Wl,-e,{entry}", "external.o",
                          "-o", "missing-definition", fail=True)
            check("undefined reference" in missing and symbol.lstrip("_") in missing, missing)
        return Path("external.o").read_bytes(), Path("external-probe").read_bytes()

    reference = build("-DGAS_REFERENCE")
    actual = build(use)
    check(symbol.encode() in actual[0] and actual == reference,
          f"{fixture} object or executable mismatch at {level}")
    plain = "-DPLAIN_ASM" if fixture == "branches" else "-DGAS_REFERENCE"
    check(build(use, plain, GCC_MIXED) == reference,
          f"unquoted {fixture} object or executable mismatch at {level}")
    # Quoted ABS32 controls force .l. The inline spelling leaves the width
    # to GAS, which may change the order of Hunk reference records.
    if fixture in ("absolute", "memory"):
        plain = "-DPLAIN_ASM"
        reference = build(plain)
    check(build(use, plain, GCC_INLINE) == reference,
          f"inline-only {fixture} object or executable mismatch at {level}")
    if entry is None:
        print(f"PASS {level} GCC {fixture}, complete debug object and executable")
        return
    print(f"PASS {level} GCC {fixture}, C definition and missing definition")


def plain_c(gcc, flags, level, use, enabled):
    source, caller = HERE / "plain.c", HERE / "plain-main.c"
    args = [gcc, *flags, level]
    trace = run(*args, use, GCC_MIXED, "-###", "-c", source)
    check(f"{enabled} --traditional-format -m68080 {' '.join(MIXED)}" in trace, trace)
    run(*args, use, GCC_STRICT, "-S", source, "-o", "plain.s")
    text = Path("plain.s").read_text()
    check(".opforge" not in text and re.search(r'add\.l d[0-7],d[0-7]', text), text)

    def build(*options):
        run(*args, *options, "-c", source, "-o", "plain.o")
        return Path("plain.o").read_bytes()

    def link(*options):
        run(*args, *options, "-c", caller, "-o", "plain-main.o")
        run(*args, "plain-main.o", "plain.o", "-o", "plain")
        return Path("plain-main.o").read_bytes(), Path("plain").read_bytes()

    obj = build()
    reference = link()
    check(build(use, GCC_INLINE) == obj, f"inline-only add object at {level}")
    check(link(use, GCC_INLINE) == reference, f"ordinary C caller changed at {level}")
    check(build(use, GCC_STRICT) == obj, f"strict add object at {level}")
    error = run(*args, use, GCC_STRICT, "-c", caller, "-o", "strict.o", fail=True)
    check("--opforge" in error and "pea " in error, error)
    check(link(use, GCC_MIXED) == reference, f"mixed caller and executable at {level}")
    check(build(use, GCC_MIXED) == obj, f"mixed add object at {level}")
    print(f"PASS {level} plain C inline assembly, strict rejection and opt-in GAS fallback")


def multiline_c(gcc, flags, level, use):
    args = [gcc, *flags, level]
    source = HERE / "multiline.c"
    run(*args, "-c", HERE / "multiline-main.c", "-o", "multiline-main.o")
    run(*args, "-DGAS_ADD", "-S", source, "-o", "multiline.s")
    text = Path("multiline.s").read_text()
    labels = re.findall(r"\.Ldone[0-9]+", text)
    check(text.count("#APP") == 1 and ".opforge" not in text and "add.l #2" in text
          and len(labels) == 3 and len(set(labels)) == 1, text)
    for option in (GCC_STRICT, GCC_INLINE):
        error = run(*args, use, option, "-DGAS_EXPRESSION", "-c", source, "-o", "rejected.o", fail=True)
        check(error.count("Error:") == 1 and option.split(",")[1] in error and "add.l #1+1" in error
              and not Path("rejected.o").exists(), error)

    def build(*options):
        run(*args, *options, "-c", source, "-o", "multiline.o")
        run(*args, "multiline-main.o", "multiline.o", "-o", "multiline")
        return Path("multiline.o").read_bytes(), Path("multiline").read_bytes()

    reference = build("-DGAS_REFERENCE")
    check(build("-DGAS_REFERENCE", "-DGAS_ADD") == reference, f"stock ADD controls at {level}")
    check(build(use, GCC_STRICT) == reference, f"strict multiline mismatch at {level}")
    check(build(use, GCC_STRICT, "-DGAS_ADD") == reference, f"strict ADD mismatch at {level}")
    check(build(use, GCC_MIXED, "-DGAS_EXPRESSION") == reference, f"multiline fallback at {level}")
    check(build(use, GCC_INLINE) == reference, f"inline-only multiline mismatch at {level}")
    check(build(use, GCC_INLINE, "-DGAS_ADD") == reference, f"inline ADD mismatch at {level}")
    check(build(use, GCC_INLINE_MIXED, "-DGAS_EXPRESSION") == reference, f"inline fallback at {level}")
    check(build(use, GCC_INLINE, "-fverbose-asm") == build("-DGAS_REFERENCE", "-fverbose-asm"),
          f"verbose inline block mismatch at {level}")
    print(f"PASS {level} multiline C inline assembly, local label and per-instruction fallback")


def inline_program(args, use, name):
    source = HERE / (name + ".c")
    run(*args, "-S", source, "-o", name + ".s")
    text = Path(name + ".s").read_text()
    blocks = "\n".join(re.findall(r"^#APP\n(.*?)^#NO_APP", text, re.M | re.S))
    check(".opforge" not in text and blocks, (name, blocks))

    def build(*options):
        run(*args, *options, "-c", source, "-o", name + ".o")
        run(*args, *options, "-c", HERE / (name + "-main.c"), "-o", name + "-main.o")
        run(*args, name + "-main.o", name + ".o", "-o", name)
        return tuple(Path(file).read_bytes() for file in (name + ".o", name + "-main.o", name))

    reference = build()
    check(build(use, GCC_INLINE) == reference, ("strict inline object or executable", name, args))
    return blocks


def inline_operands_c(gcc, flags, level, use):
    for frame, base, first, second in (("-fomit-frame-pointer", "sp", 4, 8),
                                        ("-fno-omit-frame-pointer", "a5", 8, 12)):
        args = [gcc, *flags, level, frame]
        blocks = inline_program(args, use, "indirect")
        p, q = f"[{first},{base}]", f"[{second},{base}]"
        check(f"add.l ({q})," in blocks, (frame, blocks))
        if level == "-O2":
            for value in (f"move.l ({p},4),", f",({p},8)", f"not.l ({p},-4)",
                          f"addq.l #1,({p},-4)", f"move.l ({q},8),({p},4)"):
                check(value in blocks, (value, blocks))
            check(re.search(re.escape(f"move.l ({p},") + r"d[0-7]\.l\*4\),", blocks), blocks)
            table = "sp" if base == "sp" else "-8,a5"
            check(re.search(re.escape(f"move.l ([{table},") + r"d[0-7]\.l\*4\],8\),", blocks),
                  blocks)
        else:
            check(re.search(r"move\.l \(a[0-7]\),d[0-7]", blocks), blocks)

        blocks = inline_program(args, use, "indexed")
        check(re.search(r"move\.l 8\(a[0-7],d[0-7]\.l\*4\),d[0-7]", blocks), blocks)
        check(re.search(r"add\.l 128\(a[0-7],d[0-7]\.w\*4\),d[0-7]", blocks), blocks)
        ea = r"\(a[0-7],d[0-7]\.l\*4\)" if level == "-O2" else r"\(a[0-7]\)"
        check(re.search(r"move\.l " + ea + r",d[0-7]", blocks), blocks)
        check(re.search(r"move\.l d[0-7]," + ea, blocks), blocks)

        blocks = inline_program(args, use, "composed")
        index = r"\(a[0-7],d[0-7]\.l\*4\)"
        check(re.search(r"move\.l 8\+_src," + index, blocks), blocks)
        check(re.search(r"move\.l " + index + r",4\+_dst", blocks), blocks)
        if level == "-O2":
            for value in (f"move.l 4+_src,({p},8)", f"move.l ({p},4),8+_dst",
                          f"move.l #8+_src,({p},4)"):
                check(value in blocks, (frame, value, blocks))
            indexed = re.escape(f"({p},") + r"d[0-7]\.l\*4\)"
            check(re.search(r"move\.l 4\+_src," + indexed, blocks), blocks)
            check(re.search(r"move\.l " + indexed + r",12\+_dst", blocks), blocks)
        missing = run(*args, "-nostdlib", "-Wl,-e,_store", "composed.o",
                      "-o", "missing-composed", fail=True)
        check("undefined reference" in missing and "src" in missing and "dst" in missing, missing)

        blocks = inline_program(args, use, "control")
        for pattern in (r"bmi\.l \.L[0-9]+", r"beq\.w 1f", r"dbra d[0-7],2b",
                        r"bra\.s 1f", r"bra\.b 1f"):
            check(re.search(pattern, blocks), (pattern, blocks))

        blocks = inline_program(args, use, "divide")
        for op in ("divu.l d1,d2", "divs.l d1,d2"):
            check(op in blocks, (op, blocks))

        blocks = inline_program(args, use, "registers")
        for pattern in (r"movem\.l d2-d4/a2-a3,-\(sp\)", r"move\.l d[0-7],a2",
                        r"move\.l d[0-7],a3", r"mulu\.l d4,d3:d2", r"divu\.l 4\(a2\),d3:d2",
                        r"movem\.l \(sp\)\+,d2-d4/a2-a3"):
            check(re.search(pattern, blocks), (pattern, blocks))

        blocks = inline_program(args, use, "immediate")
        for pattern in (r"and\.l #255,d[0-7]", r"add\.l #2,d[0-7]", r"lsl\.l #2,d[0-7]",
                        r"eor\.l #0x80000000,d[0-7]", r"move\.l #12345,4\+_Cells",
                        r"add\.l #2,4\+_Cells", r"move\.l #4\+_Cells,a[0-7]"):
            check(re.search(pattern, blocks), (pattern, blocks))
        missing = run(*args, "-nostdlib", "-Wl,-e,_seed_cell", "immediate.o",
                      "-o", "missing-cell", fail=True)
        check("undefined reference" in missing and "Cells" in missing, missing)
    print(f"PASS {level} GCC indirect and indexed inline operands with and without a frame pointer")
    print(f"PASS {level} GCC symbolic operands alongside indexed and indirect memory")
    print(f"PASS {level} GCC asm goto, forced widths, DBRA and repeated numeric labels")
    print(f"PASS {level} GCC single-result division with a live D0 marker")
    print(f"PASS {level} GCC address aliases, register lists and paired arithmetic")
    print(f"PASS {level} GCC i and n constraints, external destination and symbolic immediate")


def compiler(prefix, disabled, enabled):
    gcc = prefix / "bin/m68k-amigaos-gcc"
    gxx = prefix / "bin/m68k-amigaos-g++"
    target = prefix / "m68k-amigaos"
    flags = ["-noixemul", "-m68080", "-m68881", "-ffast-math", "-fomit-frame-pointer",
             "-DREGPARM=4", "-g", "-I."] + ["-I" + str(target / d) for d in
                                             ("libnix/include", "sys-include", "ndk-include")]
    use = "-B" + str(enabled.parent) + "/"
    for level in ("-O0", "-O2"):
        plain_c(gcc, flags, level, use, enabled)
        multiline_c(gcc, flags, level, use)
        inline_operands_c(gcc, flags, level, use)
        probe_link(gcc, flags, level, use, "fixed", "_transform")
        probe_link(gcc, flags, level, use, "external", "_External", "_address")
        probe_link(gcc, flags, level, use, "addends", "_Table", "_second")
        probe_link(gcc, flags, level, use, "memory", "_Table", "_load_element")
        probe_link(gcc, flags, level, use, "absolute", "_Cells", "_transfer")
        probe_link(gcc, flags, level, use, "pcrel", "_PcFar")
        probe_link(gcc, flags, level, use, "pcext", "_ExtFar")
        probe_link(gcc, flags, level, use, "branches", "_branch_calls")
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
            if driver == gcc:
                check(compile_and_link(use, "-DGAS_REFERENCE", GCC_MIXED) == reference,
                      f"unquoted extended assembly mismatch at {level}")
                check(compile_and_link(use, "-DPLAIN_ASM", GCC_INLINE) == reference,
                      f"inline-only extended assembly mismatch at {level}")
            print(f"PASS {driver.name} {level} substitution, complete debug object and executable")
        run(gcc, *flags, level, use, "-c", HERE / "ammx.c", "-o", "ammx.o")
        quoted = Path("ammx.o").read_bytes()
        check(AMMX_ADD in quoted, "inline 128-bit vector load, add and store")
        run(gcc, *flags, level, use, GCC_STRICT, "-DPLAIN_ASM",
            "-c", HERE / "ammx.c", "-o", "ammx.o")
        check(Path("ammx.o").read_bytes() == quoted, f"unquoted vector block at {level}")
        run(gcc, *flags, level, "-c", HERE / "fixture.c", "-o", "fixture.o")
        run(gcc, *flags, level, "fixture.o", "inline.o", "ammx.o", "-o", "probe-ammx")
        probe = Path("probe-ammx").read_bytes()
        check(probe.startswith(bytes.fromhex("000003f3")) and AMMX_ADD in probe,
              "expected 128-bit vector block in linked Hunk fixture")
        print(f"PASS {level} inline VMOVE16 and VADD.B encoding and hardware fixture link")

        # A natural +a constraint lets GCC load the address itself. Its
        # setup and spill instructions must work without enabling fallback.
        source = HERE / "inline-ammx.c"
        run(gcc, *flags, level, use, GCC_INLINE, "-S", source, "-o", "vector.s")
        text = Path("vector.s").read_text()
        block = re.search(r"^#APP\n(.*?)^#NO_APP$", text, re.M | re.S)
        check(block and ".opforge" not in text and block[1].count("vmove16") == 3, text)
        run(gcc, *flags, level, use, GCC_INLINE, "-c", source, "-o", "vector.o")
        run(gcc, *flags, level, use, GCC_INLINE, "-c", HERE / "fixture.c", "-o", "fixture.o")
        run(gcc, *flags, level, "fixture.o", "inline.o", "vector.o", "-o", "probe-inline")
        for path in ("vector.o", "probe-inline"):
            check(Path(path).read_bytes().count(AMMX_ADD) == 1, (level, path))
        print(f"PASS {level} inline-only AMMX with GCC address register and native C caller")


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
