// Package fake stands in for a Go dispatch file in asmcheck tests.
package fake

func nttMul(out, lhs, rhs *nttElement) {
	if useASIMDRDM {
		nttMulNEON(lhs, rhs, out)
		return
	}
	nttMulGeneric(out, lhs, rhs)
}

func internalNTT(f *ringElement) {
	if useASIMDRDM {
		internalNTTNEON(f)
		return
	}
	internalNTTGeneric(f)
}

// polyAddAssignNEON never needed the guard: keeping it here is a stale entry.
func polyAddAssign(dst, src *ringElement) {
	if useASIMDRDM {
		polyAddAssignNEON(dst, src)
		return
	}
	polyAddAssignGeneric(dst, src)
}
