/* SPDX-License-Identifier: GPL-3.0-or-later */
unsigned add(unsigned a, unsigned b)
{
    __asm__ ("add.l %[rhs],%[sum]"
             : [sum] "+d" (a)
             : [rhs] "d" (b)
             : "cc");
    return a;
}
