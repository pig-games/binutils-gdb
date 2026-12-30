/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdio.h>

extern unsigned choose_branch(unsigned);
extern unsigned branch_calls(void);

int main(void)
{
    unsigned values[3];
    FILE *file;
    size_t written;

    values[0] = choose_branch(0);
    values[1] = choose_branch(1);
    values[2] = branch_calls();
    if (values[0] != 0x11223344 || values[1] != 0x55667788 || values[2] != 8)
        return 10;

    printf("branches matched, calls=%u\n", values[2]);
    file = fopen("output.bin", "wb");
    if (!file)
        return 20;
    written = fwrite(values, sizeof values[0], 3, file);
    if (fclose(file) || written != 3)
        return 20;
    return 0;
}
