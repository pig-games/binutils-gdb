/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdio.h>

unsigned Table[3] = { 0x11223344, 0x55667788, 0xdeadbeef };
unsigned *Pointer = Table;
extern unsigned load_element(void);
extern void store_element(unsigned);
extern unsigned *element_address(void);
extern unsigned *destination_address(void);
extern unsigned *load_pointer(void);

int main(void)
{
    unsigned *first = load_pointer();
    unsigned *source = element_address();
    unsigned *dest = destination_address();
    unsigned value = load_element();
    FILE *file;
    size_t written;

    if (first != Table || source != &Table[1] || dest != &Table[2])
        return 10;
    if (value != 0x55667788 || *source != value || *dest != 0xdeadbeef)
        return 11;
    store_element(value ^ 0xffffffffU);
    if (*first != 0x11223344 || *source != value || *dest != 0xaa998877)
        return 12;

    printf("memory matched, values=%08x %08x %08x\n", *first, *source, *dest);
    file = fopen("output.bin", "wb");
    if (!file)
        return 20;
    written = fwrite(Table, sizeof Table[0], 3, file);
    if (fclose(file) || written != 3)
        return 20;
    return 0;
}
