	.text
	.globl probe,after
probe:
	nop
	.opforge "move.l #_External,d0"
after:
	rts
