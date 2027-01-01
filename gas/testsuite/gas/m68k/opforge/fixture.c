/* SPDX-License-Identifier: GPL-3.0-or-later */
/* AmigaCtl native probe. Requires a 68080 core with 128-bit AMMX. */
#include <stdio.h>

extern unsigned add(unsigned, unsigned, unsigned *);
extern void packed_add(unsigned vectors[3][4]);

unsigned finish(unsigned value)
{
    return value + 1;
}

int main(void)
{
    /* No expected byte is FF, so even a skipped zero lane is visible. */
    static unsigned vectors[3][4] __attribute__((aligned(16))) = {
        {0x01122334, 0xff00fffe, 0x7f80aa55, 0x11223344},
        {0x02030405, 0x01010103, 0x018057ad, 0xa2b4c6d8},
        {0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff}
    };
    _Static_assert(sizeof vectors[0] == 16, "VMOVE16 requires 16-byte rows");
    unsigned words[6] = {0};
    FILE *file;
    size_t written;

    words[1] = add(10, 20, &words[0]);
    packed_add(vectors);
    for (unsigned i = 0; i < 4; ++i)
        words[2 + i] = vectors[2][i];
    printf("stored=%u returned=%u packed=%08x %08x %08x %08x\n",
           words[0], words[1], words[2], words[3], words[4], words[5]);

    file = fopen("output.bin", "wb");
    if (!file)
        return 20;
    written = fwrite(words, sizeof words, 1, file);
    if (fclose(file) || written != 1)
        return 20;
    if (words[0] != 32 || words[1] != 33 ||
        words[2] != 0x03152739 || words[3] != 0x00010001 ||
        words[4] != 0x80000102 || words[5] != 0xb3d6f91c)
        return 10;
    return 0;
}
