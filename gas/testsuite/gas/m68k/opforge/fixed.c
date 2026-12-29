/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifdef GAS_REFERENCE
#define INSN(text) text
#else
#define INSN(text) ".opforge \"" text "\""
#endif

unsigned *transform(const unsigned *src, unsigned *dst, unsigned mask)
{
    unsigned value;

    /* Each update is visible to the compiler and to the next instruction. */
    __asm__ volatile (INSN("move.l (%1)+,%0") : "=d"(value), "+a"(src) : : "cc", "memory");
    __asm__ volatile (INSN("eor.l %1,%0") : "+d"(value) : "d"(mask) : "cc");
    __asm__ volatile (INSN("move.l %1,-(%0)") : "+a"(dst) : "d"(value) : "cc", "memory");
    __asm__ volatile (INSN("not.l (%0)") : : "a"(dst) : "cc", "memory");
    __asm__ volatile (INSN("move.l 4(%1),%0") : "=d"(value) : "a"(src) : "cc", "memory");
    __asm__ volatile (INSN("move.l %1,-4(%0)") : : "a"(dst), "d"(value) : "cc", "memory");
    return dst;
}
