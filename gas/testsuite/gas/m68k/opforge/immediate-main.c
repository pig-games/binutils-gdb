/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdio.h>

unsigned Cells[3] = { 11, 0xabcdef28, 33 };
extern unsigned transform(const unsigned *, int);
extern unsigned *seed_cell(void);

int main(void)
{
    unsigned result[2];
    result[0] = transform(Cells, 1);
    if (seed_cell() != &Cells[1] || Cells[0] != 11 || Cells[2] != 33)
        return 10;
    result[1] = Cells[1];
    if (result[0] != 0x800000a8 || result[1] != 12347)
        return 11;
    printf("immediate %08x %u\n", result[0], result[1]);
#ifndef CONSOLE_ONLY
    FILE *file = fopen("output.bin", "wb");
    if (!file)
        return 20;
    size_t written = fwrite(result, sizeof result[0], 2, file);
    if (fclose(file) || written != 2)
        return 21;
#endif
    return 0;
}
