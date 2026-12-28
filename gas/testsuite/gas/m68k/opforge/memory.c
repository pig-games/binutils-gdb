/* SPDX-License-Identifier: GPL-3.0-or-later */
extern unsigned Table[3];
extern unsigned *Pointer;

/* Force the same fixed field width so GAS need not defer read fixups
   until relaxation and reorder the Hunk reference list. */
#ifdef GAS_REFERENCE
#define INSN(text) text
#define ABS_LONG ".l"
#else
#define INSN(text) ".opforge \"" text "\""
#define ABS_LONG ""
#endif

unsigned load_element(void)
{
    unsigned value;
    __asm__ volatile (INSN("move.l %1" ABS_LONG ",%0") : "=d"(value) : "m"(Table[1]) : "cc");
    return value;
}

void store_element(unsigned value)
{
    __asm__ volatile (INSN("move.l %1,%0") : "=m"(Table[2]) : "d"(value) : "cc");
}

unsigned *element_address(void)
{
    unsigned *p;
    __asm__ volatile (INSN("lea %1" ABS_LONG ",%0") : "=a"(p) : "m"(Table[1]));
    return p;
}

unsigned *destination_address(void)
{
    unsigned *p;
    __asm__ volatile (INSN("movea.l %1,%0") : "=a"(p) : "i"(&Table[2]));
    return p;
}

unsigned *load_pointer(void)
{
    unsigned *p;
    __asm__ volatile (INSN("movea.l %1" ABS_LONG ",%0") : "=a"(p) : "m"(Pointer));
    return p;
}
