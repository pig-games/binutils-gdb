/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdio.h>

extern void store(unsigned *), load(unsigned *);
extern void scatter(unsigned *, int), gather(unsigned *, int);
extern void address(unsigned **), indexed_copy(unsigned *, int);

unsigned src[4] = { 0, 0x12345678, 0x89abcdef, 0 };
unsigned dst[4] = { 42, 0, 0, 0 };

int main(void)
{
    unsigned data[6] = { 43, 0x2468ace0, 0, 0, 0, 44 };
    unsigned *ptr[3] = { data, NULL, dst };
    store(data);
    load(data);
    scatter(data, 3);
    gather(data, 3);
    address(ptr);
    indexed_copy(data, 4);
    if (data[0] != 43 || data[1] != 0x2468ace0 || data[2] != src[1]
        || data[3] != src[1] || data[4] != src[2] || data[5] != 44
        || ptr[0] != data || ptr[1] != &src[2] || ptr[2] != dst
        || dst[0] != 42 || dst[1] != src[2] || dst[2] != data[1] || dst[3] != src[1])
        return 10;
    printf("composed %08x %08x %08x %08x\n", data[2], dst[1], dst[2], dst[3]);
    FILE *file = fopen("output.bin", "wb");
    if (!file)
        return 20;
    size_t written = fwrite(dst, sizeof dst[0], 4, file);
    if (fclose(file) || written != 4)
        return 21;
    return 0;
}
