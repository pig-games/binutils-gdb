/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Use the j forms only for the automatically sized stock GAS control. */
#ifdef GAS_REFERENCE
#define BEQ "jeq"
#define BNE "jne"
#else
#define BEQ "beq"
#define BNE "bne"
#endif

unsigned adjust_sum(unsigned value, unsigned rhs)
{
    __asm__ volatile (
        "add.l %[rhs],%[value]\n\t"
        BEQ " .Ldone%=\n\t"
#if defined(GAS_EXPRESSION)
        "add.l #1+1,%[value]\n\t"
#elif defined(GAS_ADD)
        "add.l #2,%[value]\n\t"
#else
        "addq.l #2,%[value]\n\t"
#endif
        BNE " .Ldone%=\n\t"
        "moveq #-1,%[value]\n\t"
        ".Ldone%=:"
        : [value] "+d" (value)
        : [rhs] "d" (rhs)
        : "cc"
    );
    return value;
}
