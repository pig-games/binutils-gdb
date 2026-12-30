/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdio.h>

extern unsigned read_extensions(unsigned *);

int main(void)
{
    unsigned storage[9] = { 0xfeedface, 0, 0, 0, 0, 0, 0, 0, 0xcafef00d };
    unsigned *values = storage + 1;
    FILE *file;
    size_t written;

    values[6] = read_extensions(values);
    if (storage[0] != 0xfeedface || storage[8] != 0xcafef00d)
        return 10;
    if (values[0] != 0x11223344 || values[1] != 0x55667788
        || values[2] != 0x10203040 || values[3] != 0x50607080)
        return 11;
    if (values[4] != values[1] || values[5] != values[2] || values[6] != 0x6182a3c4)
        return 12;

    printf("PC extensions matched, sum=%08x\n", values[6]);
    file = fopen("output.bin", "wb");
    if (!file)
        return 20;
    written = fwrite(values, sizeof values[0], 7, file);
    if (fclose(file) || written != 7)
        return 20;
    return 0;
}
