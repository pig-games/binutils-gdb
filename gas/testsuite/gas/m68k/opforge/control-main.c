/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdio.h>

extern unsigned control_probe(unsigned);

int main(void)
{
    unsigned result[] = { control_probe(0), control_probe(1),
                          control_probe(7), control_probe(0x80000000) };
    if (result[0] != 1 || result[1] != 4 || result[2] != 22
        || result[3] != 0x80000000)
        return 10;
    printf("control %08x %08x %08x %08x\n",
           result[0], result[1], result[2], result[3]);
#ifndef CONSOLE_ONLY
    FILE *file = fopen("output.bin", "wb");
    if (!file)
        return 20;
    size_t written = fwrite(result, sizeof result[0], 4, file);
    if (fclose(file) || written != 4)
        return 21;
#endif
    return 0;
}
