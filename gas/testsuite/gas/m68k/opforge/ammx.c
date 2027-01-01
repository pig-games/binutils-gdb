/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Two consecutive 16-byte inputs followed by one 16-byte output.
   GCC supplies the pointer. Keep all V registers local to one asm block. */
#ifdef PLAIN_ASM
#define INSN(text) text "\n\t"
#else
#define INSN(text) ".opforge \"" text "\"\n\t"
#endif

void packed_add(unsigned vectors[3][4])
{
    __asm__ volatile (
        INSN("movea.l %0,a0")
        INSN("vmove16 (a0)+,v0")
        INSN("vmove16 (a0)+,v1")
        INSN("vadd.b v0,v1,v2")
        INSN("vmove16 v2,(a0)")
        : : "d"(vectors) : "a0", "cc", "memory");
}
