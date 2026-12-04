// Package fake stands in for a Go dispatch file in asmcheck tests.
package fake

func nttMul(out, lhs, rhs *nttElement) {
	if useASIMDRDM {
		nttMulNEON(lhs, rhs, out)
		return
	}
	nttMulGeneric(out, lhs, rhs)
}

// internalNTT lost its guard: this file is what a regression looks like.
func internalNTT(f *ringElement) {
	internalNTTNEON(f)
}
