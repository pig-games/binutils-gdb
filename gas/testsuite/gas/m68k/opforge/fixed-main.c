/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdio.h>

extern unsigned *transform(const unsigned *, unsigned *, unsigned);

int main(void)
{
    const unsigned src[] = { 0x11223344, 0xdeadbeef, 0x55667788 };
    unsigned dst[] = { 0x12345678, 0, 0, 0x89abcdef };
    unsigned *result = transform(src, &dst[3], 0x00ff00ff);
    FILE *file;
    size_t written;

    if (result != &dst[2] || dst[0] != 0x12345678 || dst[3] != 0x89abcdef)
        return 10;
    if (dst[1] != src[2] || dst[2] != 0xee22cc44)
        return 11;

    printf("fixed matched, values=%08x %08x\n", dst[1], dst[2]);
    file = fopen("output.bin", "wb");
    if (!file)
        return 20;
    written = fwrite(&dst[1], sizeof dst[0], 2, file);
    if (fclose(file) || written != 2)
        return 20;
    return 0;
}
