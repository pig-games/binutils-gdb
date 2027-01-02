/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdio.h>

extern unsigned read_column(unsigned *const *, int, int);
extern void write_column(unsigned *const *, int, int, unsigned);
extern unsigned indexed_sum(const unsigned *, int, unsigned);

int main(void)
{
    unsigned a[33] = { 11, 12, 13, 14 };
    unsigned b[] = { 21, 22, 0x12345678, 24 };
    unsigned *rows[] = { a, b };
    unsigned result[3];
    a[31] = 28;
    result[0] = read_column(rows, 1, 2);
    write_column(rows, 0, 1, 0xaabbccdd);
    result[1] = a[1];
    /* The low word of the second index is -1. Read a[3] and a[31].  */
    result[2] = indexed_sum(a, 1, 0x1ffff);
    if (result[0] != 0x12345678 || result[1] != 0xaabbccdd || result[2] != 42
        || a[0] != 11 || a[2] != 13 || b[1] != 22)
        return 10;
    printf("indexed %08x %08x %u\n", result[0], result[1], result[2]);
#ifndef CONSOLE_ONLY
    FILE *file = fopen("output.bin", "wb");
    if (!file)
        return 20;
    size_t written = fwrite(result, sizeof result[0], 3, file);
    if (fclose(file) || written != 3)
        return 21;
#endif
    return 0;
}
