/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdio.h>

extern unsigned add(unsigned, unsigned);

int main(void)
{
    unsigned result = add(40, 2);
    printf("40 + 2 = %u\n", result);
    return result != 42;
}
