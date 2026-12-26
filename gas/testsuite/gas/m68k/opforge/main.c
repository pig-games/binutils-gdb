/* SPDX-License-Identifier: GPL-3.0-or-later */
extern unsigned add(unsigned, unsigned, unsigned *);

unsigned finish(unsigned value)
{
    return value + 1;
}

int main(void)
{
    unsigned out = 0;
    unsigned result = add(10, 20, &out);
    return result != 33 || out != 32;
}
