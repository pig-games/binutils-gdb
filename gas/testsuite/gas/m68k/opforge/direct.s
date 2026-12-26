	.text
	.globl probe,after
probe:
	nop
	.opforge "add.l d1,d0"
	.opforge "addq.l #3,d0"
	.opforge "move.l d0,(a0)"
after:
	rts
