/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Force both widths in one section. The first long in each table is a guard. */
__asm__ (".text\n"
         ".balign 4\n"
         ".globl _ExtFar,_ExtNear\n"
         "_ExtFar: .long 0,0x11223344,0x55667788\n"
         ".space 33000\n"
         "_ExtNear: .long 0,0x10203040,0x50607080\n");
extern const unsigned ExtFar[3], ExtNear[3];

#ifdef GAS_REFERENCE
#define INSN(text) text
#else
#define INSN(text) ".opforge \"" text "\""
#endif

unsigned read_extensions(unsigned *out)
{
    /* A contiguous pair fixes the mask. Name both outputs and describe
       the memory reads separately from the symbolic address constants. */
    register unsigned first __asm__("d0");
    register unsigned second __asm__("d1");
    unsigned sum;

    /* Each MOVE has a destination word after the variable field. Do these
       before the C stores so Apollo GCC cannot postincrement the base. */
    __asm__ volatile (INSN("move.l %c1(pc),16(%2)")
                      : "=m"(out[4]) : "i"(&ExtFar[2]), "a"(out), "m"(ExtFar[2]) : "cc");
    __asm__ volatile (INSN("move.l %c1(pc),20(%2)")
                      : "=m"(out[5]) : "i"(&ExtNear[1]), "a"(out), "m"(ExtNear[1]) : "cc");

    __asm__ volatile (INSN("movem.l %c2(pc),%0-%1")
                      : "=d"(first), "=d"(second)
                      : "i"(&ExtFar[1]), "m"(ExtFar[1]), "m"(ExtFar[2]));
    out[0] = first;
    out[1] = second;
    __asm__ volatile (INSN("movem.l %c2(pc),%0-%1")
                      : "=d"(first), "=d"(second)
                      : "i"(&ExtNear[1]), "m"(ExtNear[1]), "m"(ExtNear[2]));
    out[2] = first;
    out[3] = second;

    sum = out[0];
    __asm__ volatile (INSN("add.l %c1(pc),%0")
                      : "+d"(sum) : "i"(&ExtNear[2]), "m"(ExtNear[2]) : "cc");
    return sum;
}
