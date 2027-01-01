/* SPDX-License-Identifier: GPL-3.0-or-later */
extern unsigned Cells[4];

#if defined(GAS_REFERENCE) || defined(PLAIN_ASM)
#define INSN(text) text
#else
#define INSN(text) ".opforge \"" text "\""
#endif
#ifdef GAS_REFERENCE
#define ABS_LONG ".l"
#else
#define ABS_LONG ""
#endif

unsigned transfer(unsigned *p)
{
    unsigned value;

    /* A displacement before the address, then one after it. Use %c with
       an address constant to keep the symbol even at -O2. The memory
       operands separately describe the reads and writes to GCC. */
    __asm__ volatile (INSN("move.l 4(%1),%c2")
                      : "=m"(Cells[1]) : "a"(p), "i"(&Cells[1]), "m"(p[1]) : "cc");
    __asm__ volatile (INSN("move.l %c1" ABS_LONG ",8(%2)")
                      : "=m"(p[2]) : "i"(&Cells[2]), "a"(p), "m"(Cells[2]) : "cc");

    /* The register mask precedes the MOVEM address. */
    __asm__ volatile (INSN("movem.l %c1" ABS_LONG ",%0")
                      : "=d"(value) : "i"(&Cells[1]), "m"(Cells[1]));
    __asm__ volatile (INSN("add.l %c1" ABS_LONG ",%0")
                      : "+d"(value) : "i"(&Cells[2]), "m"(Cells[2]) : "cc");
    return value;
}
