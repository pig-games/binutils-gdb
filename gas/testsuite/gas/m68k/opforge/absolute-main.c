/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdio.h>

unsigned Cells[4] = { 0xfeedface, 0xdeadbeef, 0x55667788, 0xcafef00d };
extern unsigned transfer(unsigned *);

int main(void)
{
    unsigned local[4] = { 0x13579bdf, 0x11223344, 0, 0x2468ace0 };
    unsigned values[3];
    FILE *file;
    size_t written;

    values[2] = transfer(local);
    if (Cells[0] != 0xfeedface || Cells[1] != 0x11223344
        || Cells[2] != 0x55667788 || Cells[3] != 0xcafef00d)
        return 10;
    if (local[0] != 0x13579bdf || local[1] != 0x11223344
        || local[2] != 0x55667788 || local[3] != 0x2468ace0)
        return 11;
    if (values[2] != 0x6688aacc)
        return 12;

    values[0] = Cells[1];
    values[1] = local[2];
    printf("absolute matched, values=%08x %08x %08x\n", values[0], values[1], values[2]);
    file = fopen("output.bin", "wb");
    if (!file)
        return 20;
    written = fwrite(values, sizeof values[0], 3, file);
    if (fclose(file) || written != 3)
        return 20;
    return 0;
}
