	.text
	.globl ammx_probe
ammx_probe:
	.opforge "vmove16 (a0)+,v0"
	.opforge "vmove16 (a0)+,v1"
	.opforge "vadd.b v0,v1,v2"
	.opforge "vmove16 v2,(a0)"
	rts
