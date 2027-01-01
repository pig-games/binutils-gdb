/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Use -Wa,--opforge-inline. The two loads advance the pointer to the
   output row. GCC owns the address register and its surrounding code. */
void packed_add(unsigned vectors[3][4])
{
    __asm__ volatile (
        "vmove16 (%[p])+,v0\n\t"
        "vmove16 (%[p])+,v1\n\t"
        "vadd.b v0,v1,v2\n\t"
        "vmove16 v2,(%[p])"
        : [p] "+a" (vectors)
        :
        : "cc", "memory");
}
