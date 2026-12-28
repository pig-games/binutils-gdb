/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdio.h>

extern const unsigned PcFar[2], PcNear[2];
extern const unsigned *far_address(void);
extern const unsigned *near_pointer(void);
extern unsigned read_near(void);
extern unsigned read_far(void);

int main(void)
{
    unsigned values[2];
    FILE *file;
    size_t written;
    if (far_address() != &PcFar[1] || near_pointer() != &PcFar[1])
        return 10;
    values[0] = read_far();
    values[1] = read_near();
    if (values[0] != 0x11223344 || values[1] != 0x55667788
        || values[0] != PcFar[1] || values[1] != PcNear[1])
        return 11;
    printf("PC-relative matched, values=%08x %08x\n", values[0], values[1]);
    file = fopen("output.bin", "wb");
    if (!file)
        return 20;
    written = fwrite(values, sizeof values[0], 2, file);
    if (fclose(file) || written != 2)
        return 20;
    return 0;
}
