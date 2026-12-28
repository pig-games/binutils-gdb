/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Keep the constants and all references in one text section. */
__asm__ (".text\n"
         ".balign 4\n"
         ".globl _PcFar,_PcNear\n"
         "_PcFar: .long 0,0x11223344\n"
         ".space 33000\n"
         "_PcNear: .long 0,0x55667788\n"
         "_PcPointer: .long _PcFar+4\n");
extern const unsigned PcFar[2], PcNear[2];
extern const unsigned *const PcPointer;

#ifdef GAS_REFERENCE
#define INSN(text) text
#else
#define INSN(text) ".opforge \"" text "\""
#endif

const unsigned *far_address(void)
{
    const unsigned *p;
    __asm__ volatile (INSN("lea %1(pc),%0") : "=a"(p) : "m"(PcFar[1]));
    return p;
}

const unsigned *near_pointer(void)
{
    const unsigned *p;
    __asm__ volatile (INSN("movea.l %1(pc),%0") : "=a"(p) : "m"(PcPointer));
    return p;
}

unsigned read_near(void)
{
    unsigned value;
    __asm__ volatile (INSN("move.l %1(pc),%0") : "=d"(value) : "m"(PcNear[1]) : "cc");
    return value;
}

unsigned read_far(void)
{
    unsigned value;
    __asm__ volatile (INSN("move.l %1(pc),%0") : "=d"(value) : "m"(PcFar[1]) : "cc");
    return value;
}
