/* SPDX-License-Identifier: GPL-3.0-or-later */
extern unsigned Cells[3];

/* GCC supplies the # prefix on substituted i and n operands. */
unsigned transform(const unsigned *base, int index)
{
    unsigned value;
    __asm__ volatile (
        "move.l (%[base],%[index].l*4),%[value]\n\t"
        "and.l %[mask],%[value]\n\t"
        "add.l %[delta],%[value]\n\t"
        "lsl.l %[shift],%[value]\n\t"
        "eor.l #0x80000000,%[value]"
        : [value] "=&d" (value)
        : [base] "a" (base), [index] "d" (index), [mask] "i" (255),
          [delta] "n" (2), [shift] "n" (2)
        : "cc", "memory");
    return value;
}

/* A full immediate, a quick value and an address each leave one GAS
   relocation at a different position in the instruction stream. */
unsigned *seed_cell(void)
{
    unsigned *address;
    __asm__ volatile (
        "move.l %[seed],%[cell]\n\t"
        "add.l %[step],%[cell]\n\t"
        "move.l %[where],%[address]"
        : [cell] "=m" (Cells[1]), [address] "=a" (address)
        : [seed] "i" (12345), [step] "n" (2), [where] "i" (&Cells[1])
        : "cc");
    return address;
}
