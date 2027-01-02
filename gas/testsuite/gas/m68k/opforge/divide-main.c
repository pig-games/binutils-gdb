/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdio.h>

extern void divide_probe(unsigned out[4]);

int main(void)
{
    unsigned out[4];
    divide_probe(out);
    printf("divide %08x %08x %08x %08x\n", out[0], out[1], out[2], out[3]);
    FILE *file = fopen("output.bin", "wb");
    if (!file)
        return 20;
    size_t written = fwrite(out, sizeof out[0], 4, file);
    if (fclose(file) || written != 4)
        return 21;
    return out[0] == 0x13579bdf && out[1] == 3
        && out[2] == 0x2468ace0 && out[3] == -3u ? 0 : 10;
}
