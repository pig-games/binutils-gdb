/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifdef __cplusplus
extern "C" {
#endif

extern unsigned finish(unsigned);

unsigned add(unsigned a, unsigned b, unsigned *out)
{
#if defined(GAS_REFERENCE) || defined(PLAIN_ASM)
#define INSN(text) text
#else
#define INSN(text) ".opforge \"" text "\""
#endif
    __asm__ volatile (INSN("add.l %1,%0") : "+d"(a) : "d"(b) : "cc");
    __asm__ volatile (INSN("addq.l %1,%0") : "+d"(a) : "i"(3) : "cc");
    __asm__ volatile ("subq.l #1,%0" : "+d"(a) : : "cc");
    __asm__ volatile (INSN("move.l %0,(%1)") : : "d"(a), "a"(out) : "memory", "cc");
    return finish(a);
}

#ifdef __cplusplus
}
#endif
