/* SPDX-License-Identifier: GPL-3.0-or-later */
/* AmigaCtl native probe. Run only on an AMMX-capable Apollo 68080. */
#include <stdio.h>

extern unsigned add(unsigned, unsigned, unsigned *);
extern unsigned packed_add(unsigned, unsigned);

unsigned finish(unsigned value)
{
    return value + 1;
}

int main(void)
{
    unsigned words[4] = {0};
    FILE *file;
    size_t written;

    words[1] = add(10, 20, &words[0]);
    /* Observe the low four byte lanes, including independent wraparound. */
    words[2] = packed_add(0x01122334, 0x02030405);
    words[3] = packed_add(0xff00fffe, 0x01010103);
    printf("stored=%u returned=%u packed=%08x wrap=%08x\n",
           words[0], words[1], words[2], words[3]);

    file = fopen("output.bin", "wb");
    if (!file)
        return 20;
    written = fwrite(words, sizeof words[0], 4, file);
    if (fclose(file) || written != 4)
        return 20;
    if (words[0] != 32 || words[1] != 33 ||
        words[2] != 0x03152739 || words[3] != 0x00010001)
        return 10;
    return 0;
}
