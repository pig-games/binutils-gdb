/* SPDX-License-Identifier: GPL-3.0-or-later */
extern unsigned External;

unsigned *address(void)
{
    unsigned value;
#ifdef GAS_REFERENCE
#define LOAD_ADDRESS "move.l %1,%0"
#else
#define LOAD_ADDRESS ".opforge \"move.l %1,%0\""
#endif
    __asm__ volatile (LOAD_ADDRESS : "=d"(value) : "i"(&External) : "cc");
    return (unsigned *)value;
}
