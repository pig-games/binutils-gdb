/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdio.h>

extern unsigned read_next(const unsigned *);
extern void store_third(unsigned *, unsigned);
extern unsigned add_cell(unsigned, const unsigned *);
extern void negate_previous(unsigned *);
extern void copy_cell(unsigned *, const unsigned *);
extern unsigned read_index(const unsigned *, int);
extern unsigned read_table(const unsigned *, const unsigned *, int);

int main(void)
{
    const unsigned src[] = { 40, 0x11223344, 0x55667788, 0xaabbccdd };
    const unsigned row[] = { 1, 2, 0xc0decafe, 4 };
    unsigned dst[] = { 0x01234567, 0, 0, 7, 0x89abcdef };
    unsigned result[6];
    store_third(dst, read_next(src));
    copy_cell(dst, src);
    negate_previous(&dst[4]);
    result[0] = add_cell(2, src);
    result[1] = dst[1];
    result[2] = dst[2];
    result[3] = dst[3];
    result[4] = read_index(src, 3);
    result[5] = read_table(src, row, 1);
    if (dst[0] != 0x01234567 || dst[4] != 0x89abcdef)
        return 10;
    if (result[0] != 42 || result[1] != src[2] || result[2] != src[1]
        || result[3] != 0xfffffff9 || result[4] != src[3] || result[5] != row[2])
        return 11;
    printf("indirect %u %08x %08x %08x %08x %08x\n", result[0], result[1],
           result[2], result[3], result[4], result[5]);
#ifndef CONSOLE_ONLY
    FILE *file = fopen("output.bin", "wb");
    if (!file)
        return 20;
    size_t written = fwrite(result, sizeof result[0], 6, file);
    if (fclose(file) || written != 6)
        return 21;
#endif
    return 0;
}
