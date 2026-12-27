/* SPDX-License-Identifier: GPL-3.0-or-later */
/* AmigaCtl probe. Supply the definition from a separate C translation unit. */
#include <stdio.h>

unsigned External = 0x13579bdf;
extern unsigned *address(void);

int main(void)
{
    unsigned *resolved = address();
    FILE *file;
    size_t written;

    if (resolved != &External)
        return 10;
    printf("address matched, value=%08x\n", *resolved);
    file = fopen("output.bin", "wb");
    if (!file)
        return 20;
    written = fwrite(resolved, sizeof *resolved, 1, file);
    if (fclose(file) || written != 1)
        return 20;
    return 0;
}
