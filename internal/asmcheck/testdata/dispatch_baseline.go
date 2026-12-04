// Package fake stands in for a Go dispatch file in asmcheck tests.
package fake

func nttMul(out, lhs, rhs *nttElement) {
	if useASIMDRDM {
		nttMulNEON(lhs, rhs, out)
		return
	}
	nttMulBaseNEON(lhs, rhs, out)
}

func internalNTT(f *ringElement) {
	if useASIMDRDM {
		internalNTTNEON(f)
		return
	}
	internalNTTBaseNEON(f)
}

// polyAddAssignNEON uses baseline ASIMD only, so it is not gated.
func polyAddAssign(dst, src *ringElement) {
	polyAddAssignNEON(dst, src)
}

// decomposeSubToR0 uses a different condition and must not be counted.
func decomposeSubToR0(dst *[n]int32, w, cs2 *ringElement, gamma2 uint32) {
	if hasBarrett {
		decomposeSubToR0Gamma32ARM64(&(*w)[0], &(*cs2)[0], &(*dst)[0])
		return
	}
	decomposeSubToR0Generic(dst, w, cs2, gamma2)
}
