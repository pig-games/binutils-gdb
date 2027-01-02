/* SPDX-License-Identifier: GPL-3.0-or-later */

/* Exercise a GCC label and repeated numeric labels in two inline blocks.
   The counter and running sum are live at the same time.  */
unsigned control_probe(unsigned count)
{
    unsigned sum;
    __asm__ goto ("tst.l %0\n\t"
                  "bmi.l %l[negative]"
                  : : "d" (count) : "cc" : negative);
    __asm__ volatile ("moveq #0,%[sum]\n\t"
                      "tst.l %[count]\n\t"
                      "beq.w 1f\n\t"
                      "subq.l #1,%[count]\n\t"
                      "2: addq.l #3,%[sum]\n\t"
                      "dbra %[count],2b\n\t"
                      "bra.s 1f\n\t"
                      "moveq #-1,%[sum]\n"
                      "1: addq.l #1,%[sum]\n\t"
                      "bra.b 1f\n\t"
                      "moveq #-1,%[sum]\n"
                      "1: nop"
                      : [sum] "=&d" (sum), [count] "+d" (count)
                      : : "cc");
    return sum;
negative:
    return count;
}
