/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Encoding probe. Pin ordinary D registers to match the decoder example. */
unsigned packed_add(unsigned a, unsigned b)
{
    register unsigned x __asm__("d0") = a;
    register unsigned y __asm__("d1") = b;
    register unsigned result __asm__("d2");
    __asm__ volatile (".opforge \"padd.b %1,%2,%0\"" : "=d"(result) : "d"(x), "d"(y) : "cc");
    return result;
}
