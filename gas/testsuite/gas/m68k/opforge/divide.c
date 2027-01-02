/* SPDX-License-Identifier: GPL-3.0-or-later */

/* D0 is live across each single-result division. Read it back even when
   the quotient is correct. Neither operation declares a remainder.  */
void divide_probe(unsigned out[4])
{
    register unsigned marker __asm__("d0") = 0x13579bdf;
    register unsigned divisor __asm__("d1") = 5;
    register unsigned value __asm__("d2") = 17;
    __asm__ volatile ("divu.l %2,%1" : "+d" (marker), "+d" (value)
                      : "d" (divisor) : "cc");
    out[0] = marker;
    out[1] = value;

    marker = 0x2468ace0;
    value = -17;
    __asm__ volatile ("divs.l %2,%1" : "+d" (marker), "+d" (value)
                      : "d" (divisor) : "cc");
    out[2] = marker;
    out[3] = value;
}
