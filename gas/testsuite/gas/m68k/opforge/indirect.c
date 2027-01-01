/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Let GCC choose each memory operand, including the address of the pointer.
   The constraints describe the exact objects read and written.  */
unsigned read_next(const unsigned *p)
{
    unsigned value;
    __asm__ volatile ("move.l %[src],%[value]"
                      : [value] "=d" (value) : [src] "m" (p[1]) : "cc");
    return value;
}

void store_third(unsigned *p, unsigned value)
{
    __asm__ volatile ("move.l %[value],%[dst]"
                      : [dst] "=m" (p[2]) : [value] "d" (value) : "cc");
}

unsigned add_cell(unsigned sum, const unsigned *p)
{
    __asm__ volatile ("add.l %[src],%[sum]"
                      : [sum] "+d" (sum) : [src] "m" (*p) : "cc");
    return sum;
}

void negate_previous(unsigned *p)
{
    __asm__ volatile ("not.l %[cell]\n\t"
                      "addq.l #1,%[cell]"
                      : [cell] "+m" (p[-1]) : : "cc");
}

void copy_cell(unsigned *dst, const unsigned *src)
{
    __asm__ volatile ("move.l %[src],%[dst]"
                      : [dst] "=m" (dst[1]) : [src] "m" (src[2]) : "cc");
}

unsigned read_index(const unsigned *p, int i)
{
    unsigned value;
    __asm__ volatile ("move.l %[src],%[value]"
                      : [value] "=d" (value) : [src] "m" (p[i]) : "cc");
    return value;
}

unsigned read_table(const unsigned *left, const unsigned *right, int i)
{
    const unsigned *slots[] = { left, right };
    unsigned value;
    __asm__ volatile ("move.l %[src],%[value]"
                      : [value] "=d" (value) : [src] "m" (slots[i][2]) : "cc");
    return value;
}
