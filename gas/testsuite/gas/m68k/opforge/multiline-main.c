/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdio.h>

extern unsigned adjust_sum(unsigned, unsigned);

int main(void)
{
    /* Take BNE, take BEQ, then fall through both branches. */
    unsigned v[] = {
        adjust_sum(39, 1),
        adjust_sum(0xffffffffu, 1),
        adjust_sum(0xfffffffdu, 1)
    };
    printf("multiline %u %u %08x\n", v[0], v[1], v[2]);
#ifndef CONSOLE_ONLY
    FILE *file = fopen("output.bin", "wb");
    if (!file)
        return 20;
    size_t written = fwrite(v, sizeof v[0], 3, file);
    if (fclose(file) || written != 3)
        return 21;
#endif
    return v[0] != 42 || v[1] != 0 || v[2] != 0xffffffffu;
}
