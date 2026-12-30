/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Apollo GAS enables automatic branch sizing with the j mnemonics. */
#ifdef GAS_REFERENCE
#define BRANCH(op, gas, target) gas " " target
#elif defined(PLAIN_ASM)
#define BRANCH(op, gas, target) op " " target
#else
#define BRANCH(op, gas, target) ".opforge \"" op " " target "\""
#endif

/* Keep the flag producer and consumer in one asm goto. GCC owns both
   label names and knows the possible edges, including fallthrough. */
unsigned choose_branch(unsigned value)
{
    __asm__ goto ("tst.l %0\n\t" BRANCH("beq", "jeq", "%l[zero]")
                  : : "d"(value) : "cc" : zero);
    __asm__ goto (BRANCH("bra", "jra", "%l[nonzero]") : : : : nonzero);
    return 0;
zero:
    return 0x11223344;
nonzero:
    return 0x55667788;
}

/* Keep the BSR caller in assembly so GCC holds no live values across the
   call. D0 is the return register. Exercise all three branch widths and
   skip the two-byte guard at the subroutine entry via a signed addend. */
__asm__ (".text\n"
         ".balign 2\n"
         ".globl _branch_calls\n"
         "_branch_calls: moveq #3,d0\n"
         ".Lcount: subq.l #1,d0\n"
         BRANCH("bne", "jne", ".Lcount") "\n"
         BRANCH("bsr", "jbsr", ".Lfar+2") "\n"
         " addq.l #1,d0\n"
         BRANCH("bra", "jra", ".Lreturn") "\n"
         " .space 150\n"
         ".Lreturn: rts\n"
         " .space 33000\n"
         ".Lfar: moveq #-1,d0\n"
         " addq.l #7,d0\n"
         " rts\n");
