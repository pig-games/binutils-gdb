/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdio.h>

extern void register_probe(const unsigned *, unsigned *);

int main(void)
{
    const unsigned input[] = { 0x80000001, 7, 3 };
    unsigned result[4] = { 0 };
    register_probe(input, result);
    /* Low and high product words, then quotient and remainder. */
    if (result[0] != 0x80000003 || result[1] != 1
        || result[2] != 0x36db6db7 || result[3] != 2)
        return 10;
    printf("registers %08x %08x %08x %08x\n",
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
