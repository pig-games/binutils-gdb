/* SPDX-License-Identifier: GPL-3.0-or-later */

/* Copy both GCC inputs before reusing any data register. The block
   restores every scratch register and the original stack pointer. */
void register_probe(const unsigned *input, unsigned *output)
{
    __asm__ volatile (
        "movem.l d2-d4/a2-a3,-(sp)\n\t"
        "move.l %[src],a2\n\t"
        "move.l %[dst],a3\n\t"
        "movem.l (a2),d2-d4\n\t"
        "mulu.l d4,d3:d2\n\t"
        "movem.l d2-d3,(a3)\n\t"
        "divu.l 4(a2),d3:d2\n\t"
        "movem.l d2-d3,8(a3)\n\t"
        "movem.l (sp)+,d2-d4/a2-a3"
        :
        : [src] "d" (input), [dst] "d" (output)
        : "cc", "memory");
}
