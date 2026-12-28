/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdio.h>

unsigned Table[2] = { 0x13579bdf, 0x2468ace0 };
extern unsigned *second(void);
extern unsigned long before_table(void);

int main(void)
{
    unsigned *element = second();
    unsigned long base = before_table() + sizeof Table[0];
    unsigned result[2];
    FILE *file;
    size_t written;

    if (element != &Table[1] || base != (unsigned long)Table)
        return 10;
    result[0] = *element;
    result[1] = *(unsigned *)base;
    printf("offsets matched, values=%08x %08x\n", result[0], result[1]);
    file = fopen("output.bin", "wb");
    if (!file)
        return 20;
    written = fwrite(result, sizeof result[0], 2, file);
    if (fclose(file) || written != 2)
        return 20;
    return 0;
}
