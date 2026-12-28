/* SPDX-License-Identifier: GPL-3.0-or-later */
extern unsigned Table[2];

#ifdef GAS_REFERENCE
#define LOAD_ADDRESS "move.l %1,%0"
#else
#define LOAD_ADDRESS ".opforge \"move.l %1,%0\""
#endif

unsigned *second(void)
{
    unsigned long value;
    __asm__ volatile (LOAD_ADDRESS : "=d"(value) : "i"(&Table[1]) : "cc");
    return (unsigned *)value;
}

unsigned long before_table(void)
{
    unsigned long value;
    /* Keep this an integer. Do not form an out-of-bounds C pointer. */
    __asm__ volatile (LOAD_ADDRESS : "=d"(value)
                      : "i"((unsigned long)Table - sizeof Table[0]) : "cc");
    return value;
}
