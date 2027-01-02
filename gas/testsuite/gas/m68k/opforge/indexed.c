/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Let GCC choose the final addressing mode after loading a row pointer.  */
unsigned read_column(unsigned *const *rows, int row, int column)
{
    unsigned value;
    __asm__ volatile ("move.l %[cell],%[value]"
                      : [value] "=d" (value)
                      : [cell] "m" (rows[row][column]) : "cc");
    return value;
}

void write_column(unsigned *const *rows, int row, int column, unsigned value)
{
    __asm__ volatile ("move.l %[value],%[cell]"
                      : [cell] "=m" (rows[row][column])
                      : [value] "d" (value) : "cc");
}

/* Exercise both extension sizes even when GCC precomputes the "m" operands.
   The early-clobber result must stay separate from the second index.  */
unsigned indexed_sum(const unsigned *base, int i, unsigned j)
{
    unsigned value;
    __asm__ volatile ("move.l 8(%[base],%[i].l*4),%[value]\n\t"
                      "add.l 128(%[base],%[j].w*4),%[value]"
                      : [value] "=&d" (value)
                      : [base] "a" (base), [i] "d" (i), [j] "d" (j)
                      : "cc", "memory");
    return value;
}
