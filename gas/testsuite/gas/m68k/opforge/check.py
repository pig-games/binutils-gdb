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

    # Apollo SDK vasm 2.0g -m68080 -m68881 (PSUBB spelling). Stock GAS
    # lacks these extensions or uses different long multiply extension bits.
    instructions = (b"psub.b d0,d1,d2", b"store d1,(a0)+", b"and.l a1,d0", b"or.w sp,d0",
                    b"muls.l d1,d2", b"mulu.l d1,d2", b"clr.l a1")
    body = b"".join(b' .opforge "%s"\n' % insn for insn in instructions)
    obj, warnings = assemble(enabled, b".text\n" + body + b" rts\n")
    code = bytes.fromhex("fe00 1212 fe18 1004 c089 804f 4c01 2802 4c01 2002 4289 4e75")
    check(not warnings and code in obj, "Apollo fixed instruction encodings")

    for instruction in (b"move.l 32768(a0),d1", b"move.l d1,-32769(sp)", b"move.l 4+2(a0),d1",
                        b"move.l here(a0),d0", b"move.l d1,here-here(sp)", b"lea ($,a0),a1",
                        b"move.l 4(a0,d0),d1", b"move.l (d0)+,d1", b"move.l -(a0)+,d1",
                        b"move.l d0,4(a1)+", b"move.l (pc)+,d1", b"lea (a0)+,a1",
                        b"addq.l #9,(a0)+", b"move.l #0,(a0)+", b"swap a0", b"rts d0",
                        b"bne.s d0", b"dbra.l d0,d1", b"fbne.w d0"):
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
            (b"movem.l d0-d3,_External+8", "48f9 000f", 8, ""),
            (b"movem.w _External-4,a1-a3", "4cb9 0e00", -4, ""),
            (b"cas.l d0,d1,_External", "0ef9 0040", 0, ""),
            (b"cmp2.l _External,d1", "04f9 1000", 0, ""),
            (b"moves.l d2,_External", "0eb9 2800", 0, ""),
            (b"add.l _External,d0", "d0b9", 0, ""),
            (b"add.l d1,_External", "d3b9", 0, ""),
            (b"addq.l #2,_External", "54b9", 0, ""),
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
        head = bytes.fromhex("4e71 " + before)
        code = head + struct.pack(">i", addend) + bytes.fromhex(after + " 4e75")
        code += b"\0" * (-len(code) % 4)
        record = struct.pack(">II12sII", 0x3ef, 0x81000003, b"_External", 1, len(head))
        check(code + record in obj, ("wrong ABS32 field or extension words", instruction))
        data = b".data\n .long 0\n_External:\n .long 1,2,3\n"
        check(assemble(enabled, source + data) == assemble(stock, ordinary + data),
              ("data section binding", instruction))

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
    # Only .opforge imposes the same-section restriction. Ordinary GAS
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
    fixed_addresses(stock, enabled)
    symbolic(stock, enabled, prefix)
    absolute_fields(stock, enabled)
    pc_relative(stock, enabled)


def probe_link(gcc, flags, level, use, fixture, symbol, entry=None):
    source = HERE / f"{fixture}.c"
    run(gcc, *flags, level, "-c", HERE / f"{fixture}-main.c", "-o", "external-main.o")
    patterns = {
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

    def build(option):
        run(gcc, *flags, level, option, "-c", source, "-o", "external.o")
        run(gcc, *flags, level, "external-main.o", "external.o", "-o", "external-probe")
        return Path("external.o").read_bytes(), Path("external-probe").read_bytes()

    reference = build("-DGAS_REFERENCE")
    actual = build(use)
    check(symbol.encode() in actual[0] and actual == reference,
          f"{fixture} object or executable mismatch at {level}")
    if entry is None:
        print(f"PASS {level} GCC {fixture}, complete debug object and executable")
        return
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
        probe_link(gcc, flags, level, use, "fixed", "_transform")
        probe_link(gcc, flags, level, use, "external", "_External", "_address")
        probe_link(gcc, flags, level, use, "addends", "_Table", "_second")
        probe_link(gcc, flags, level, use, "memory", "_Table", "_load_element")
        probe_link(gcc, flags, level, use, "absolute", "_Cells", "_transfer")
        probe_link(gcc, flags, level, use, "pcrel", "_PcFar")
        probe_link(gcc, flags, level, use, "pcext", "_ExtFar")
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
