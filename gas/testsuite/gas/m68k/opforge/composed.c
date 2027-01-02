/* SPDX-License-Identifier: GPL-3.0-or-later */
extern unsigned src[4], dst[4];

/* GCC chooses the complete memory operands, including whether the pointer
   stays on the stack. Each instruction needs just one host relocation. */
void store(unsigned *p)
{
    __asm__ volatile ("move.l %1,%0" : "=m" (p[2]) : "m" (src[1]) : "cc");
}

void load(unsigned *p)
{
    __asm__ volatile ("move.l %1,%0" : "=m" (dst[2]) : "m" (p[1]) : "cc");
}

void scatter(unsigned *p, int i)
{
    __asm__ volatile ("move.l %1,%0" : "=m" (p[i]) : "m" (src[1]) : "cc");
}

void gather(unsigned *p, int i)
{
    __asm__ volatile ("move.l %1,%0" : "=m" (dst[3]) : "m" (p[i]) : "cc");
}

void address(unsigned **p)
{
    __asm__ volatile ("move.l %1,%0" : "=m" (p[1]) : "i" (&src[2]) : "cc");
}

/* Also exercise the ordinary indexed EA independently of optimization. */
void indexed_copy(unsigned *p, int i)
{
    __asm__ volatile ("move.l %[src],(%[base],%[index].l*4)\n\t"
                      "move.l (%[base],%[index].l*4),%[dst]"
                      : [dst] "=m" (dst[1])
                      : [base] "a" (p), [index] "d" (i), [src] "m" (src[2])
                      : "memory", "cc");
}
