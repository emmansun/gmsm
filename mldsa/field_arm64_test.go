// Copyright 2026 Sun Yimin. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build arm64 && !purego

package mldsa

import (
	mathrand "math/rand/v2"
	"testing"
)

// requireASIMDRDM skips tests that execute NEON kernels built with SQRDMLAH,
// which requires FEAT_RDM (ARMv8.1); baseline ARMv8.0 cores trap on it.
func requireASIMDRDM(tb testing.TB) {
	tb.Helper()
	if !useASIMDRDM {
		tb.Skip("CPU does not implement FEAT_RDM (ARMv8.1); skipping NEON kernel")
	}
}

func TestNTTMulNEONMatchesGeneric(t *testing.T) {
	requireASIMDRDM(t)
	for range 64 {
		var lhs, rhs, got, want nttElement
		for i := range lhs {
			lhs[i] = fieldElement(mathrand.IntN(q))
			rhs[i] = fieldElement(mathrand.IntN(q))
		}

		nttMulNEON(&lhs, &rhs, &got)
		nttMulGeneric(&want, &lhs, &rhs)

		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("index %d: got %d, want %d", i, got[i], want[i])
			}
		}
	}
}

func TestNTTMulAccNEONMatchesGeneric(t *testing.T) {
	requireASIMDRDM(t)
	for range 64 {
		var lhs, rhs, got, want nttElement
		for i := range lhs {
			lhs[i] = fieldElement(mathrand.IntN(q))
			rhs[i] = fieldElement(mathrand.IntN(q))
			// pre-populate accumulator with random values
			got[i] = fieldElement(mathrand.IntN(q))
			want[i] = got[i]
		}

		nttMulAccNEON(&lhs, &rhs, &got)
		nttMulAccGeneric(&want, &lhs, &rhs)

		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("index %d: got %d, want %d", i, got[i], want[i])
			}
		}
	}
}

func TestInternalNTTNEONMatchesGeneric(t *testing.T) {
	requireASIMDRDM(t)
	for range 32 {
		var got, want ringElement
		for i := range got {
			v := fieldElement(mathrand.IntN(q))
			got[i] = v
			want[i] = v
		}

		internalNTTNEON(&got)
		internalNTTGeneric(&want)

		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("index %d: got %d, want %d", i, got[i], want[i])
			}
		}
	}
}

func TestInternalInverseNTTNEONMatchesGeneric(t *testing.T) {
	requireASIMDRDM(t)
	for range 32 {
		var got, want nttElement
		for i := range got {
			v := fieldElement(mathrand.IntN(q))
			got[i] = v
			want[i] = v
		}

		internalInverseNTTNEON(&got)
		internalInverseNTTGeneric(&want)

		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("index %d: got %d, want %d", i, got[i], want[i])
			}
		}
	}
}

func TestPolyAddAssignNEONMatchesGeneric(t *testing.T) {
	for range 64 {
		var dstNEON, dstGeneric, src [n]fieldElement
		for i := range dstNEON {
			dstNEON[i] = fieldElement(mathrand.IntN(q))
			dstGeneric[i] = dstNEON[i]
			src[i] = fieldElement(mathrand.IntN(q))
		}

		polyAddAssignNEON(&dstNEON[0], &src[0])
		polyAddGeneric(&dstGeneric, &src)

		for i := range dstNEON {
			if dstNEON[i] != dstGeneric[i] {
				t.Fatalf("index %d: got %d, want %d", i, dstNEON[i], dstGeneric[i])
			}
		}
	}
}

func TestPolySubAssignNEONMatchesGeneric(t *testing.T) {
	for range 64 {
		var dstNEON, dstGeneric, src [n]fieldElement
		for i := range dstNEON {
			dstNEON[i] = fieldElement(mathrand.IntN(q))
			dstGeneric[i] = dstNEON[i]
			src[i] = fieldElement(mathrand.IntN(q))
		}

		polySubAssignNEON(&dstNEON[0], &src[0])
		polySubGeneric(&dstGeneric, &src)

		for i := range dstNEON {
			if dstNEON[i] != dstGeneric[i] {
				t.Fatalf("index %d: got %d, want %d", i, dstNEON[i], dstGeneric[i])
			}
		}
	}
}

func TestPolyInfinityNormNEONMatchesGeneric(t *testing.T) {
	for range 64 {
		var a [n]fieldElement
		for i := range a {
			a[i] = fieldElement(mathrand.IntN(q))
		}
		base := mathrand.IntN(int(qMinus1Div2))

		got := int(maxUint32(uint32(base), polyInfinityNormNEON(&a[0])))
		want := polyInfinityNormGeneric(&a, base)
		if got != want {
			t.Fatalf("got %d, want %d", got, want)
		}
	}
}

func TestPolyInfinityNormSignedNEONMatchesGeneric(t *testing.T) {
	for range 64 {
		var a [n]int32
		for i := range a {
			left := int32(mathrand.IntN(1 << 30))
			right := int32(mathrand.IntN(1 << 30))
			a[i] = left - right
		}
		base := mathrand.IntN(1 << 29)

		got := int(maxUint32(uint32(base), polyInfinityNormSignedNEON(&a[0])))
		want := polyInfinityNormSignedGeneric(&a, base)
		if got != want {
			t.Fatalf("got %d, want %d", got, want)
		}
	}
}

func TestDecomposeSubToR0Gamma32ARM64(t *testing.T) {
	for i := 0; i < 16; i++ {
		w := randomRingElement()
		cs2 := randomRingElement()

		var got [n]int32
		decomposeSubToR0Gamma32ARM64(&w[0], &cs2[0], &got[0])

		var want [n]int32
		decomposeSubToR0Generic(&want, &w, &cs2, gamma2QMinus1Div32)

		if got != want {
			t.Fatalf("decomposeSubToR0Gamma32ARM64 mismatch on iteration %d", i)
		}
	}
}

func TestDecomposeSubToR0Gamma88ARM64(t *testing.T) {
	for i := 0; i < 16; i++ {
		w := randomRingElement()
		cs2 := randomRingElement()

		var got [n]int32
		decomposeSubToR0Gamma88ARM64(&w[0], &cs2[0], &got[0])

		var want [n]int32
		decomposeSubToR0Generic(&want, &w, &cs2, gamma2QMinus1Div88)

		if got != want {
			t.Fatalf("decomposeSubToR0Gamma88ARM64 mismatch on iteration %d", i)
		}
	}
}

func TestDecomposeSubToR0ARM64Dispatch(t *testing.T) {
	for i := 0; i < 16; i++ {
		w := randomRingElement()
		cs2 := randomRingElement()

		for _, gamma2 := range []uint32{gamma2QMinus1Div32, gamma2QMinus1Div88} {
			var got [n]int32
			decomposeSubToR0(&got, &w, &cs2, gamma2)

			var want [n]int32
			decomposeSubToR0Generic(&want, &w, &cs2, gamma2)

			if got != want {
				t.Fatalf("decomposeSubToR0 mismatch on iteration %d gamma2=%d", i, gamma2)
			}
		}
	}
}

func TestUseHintPolyGamma32ARM64(t *testing.T) {
	for i := 0; i < 16; i++ {
		h := randomRingElement()
		r := randomRingElement()
		for j := range h {
			h[j] &= 1
		}

		var got ringElement
		useHintPolyGamma32ARM64(&h[0], &r[0], &got[0])

		var want ringElement
		useHintPolyGeneric(&want, &h, &r, gamma2QMinus1Div32)

		if got != want {
			t.Fatalf("useHintPolyGamma32ARM64 mismatch on iteration %d", i)
		}
	}
}

func TestUseHintPolyGamma88ARM64(t *testing.T) {
	for i := 0; i < 16; i++ {
		h := randomRingElement()
		r := randomRingElement()
		for j := range h {
			h[j] &= 1
		}

		var got ringElement
		useHintPolyGamma88ARM64(&h[0], &r[0], &got[0])

		var want ringElement
		useHintPolyGeneric(&want, &h, &r, gamma2QMinus1Div88)

		if got != want {
			t.Fatalf("useHintPolyGamma88ARM64 mismatch on iteration %d", i)
		}
	}
}

func TestUseHintPolyARM64Dispatch(t *testing.T) {
	for i := 0; i < 16; i++ {
		h := randomRingElement()
		r := randomRingElement()
		for j := range h {
			h[j] &= 1
		}

		for _, gamma2 := range []uint32{gamma2QMinus1Div32, gamma2QMinus1Div88} {
			var got ringElement
			useHintPoly(&got, &h, &r, gamma2)

			var want ringElement
			useHintPolyGeneric(&want, &h, &r, gamma2)

			if got != want {
				t.Fatalf("useHintPoly mismatch on iteration %d gamma2=%d", i, gamma2)
			}
		}
	}
}

func TestMakeHintPolyGamma32NEON(t *testing.T) {
	for i := 0; i < 64; i++ {
		ct0 := randomRingElement()
		cs2 := randomRingElement()
		w := randomRingElement()

		var got ringElement
		makeHintPolyGamma32NEON(&ct0[0], &cs2[0], &w[0], &got[0])

		var want ringElement
		for j := range n {
			want[j] = makeHint(ct0[j], cs2[j], w[j], gamma2QMinus1Div32)
		}

		if got != want {
			t.Fatalf("makeHintPolyGamma32NEON mismatch on iteration %d", i)
		}
	}
}

func TestMakeHintPolyGamma88NEON(t *testing.T) {
	for i := 0; i < 64; i++ {
		ct0 := randomRingElement()
		cs2 := randomRingElement()
		w := randomRingElement()

		var got ringElement
		makeHintPolyGamma88NEON(&ct0[0], &cs2[0], &w[0], &got[0])

		var want ringElement
		for j := range n {
			want[j] = makeHint(ct0[j], cs2[j], w[j], gamma2QMinus1Div88)
		}

		if got != want {
			t.Fatalf("makeHintPolyGamma88NEON mismatch on iteration %d", i)
		}
	}
}

// TestNTTDispatchFallback pins the dispatch variable to the state of an
// ARMv8.0 host and checks that every gated entry point selects the generic
// kernels. This covers the feature-absent path on hardware that cannot
// exercise it, and would fail if a kernel were reconnected unconditionally.
func TestNTTDispatchFallback(t *testing.T) {
	restore := useASIMDRDM
	useASIMDRDM = false
	t.Cleanup(func() { useASIMDRDM = restore })

	for range 8 {
		lhs := nttElement(randomRingElement())
		rhs := nttElement(randomRingElement())

		var got, want nttElement
		nttMul(&got, &lhs, &rhs)
		nttMulGeneric(&want, &lhs, &rhs)
		if got != want {
			t.Fatal("nttMul did not fall back to the generic kernel")
		}

		accGot, accWant := got, got
		nttMulAcc(&accGot, &lhs, &rhs)
		nttMulAccGeneric(&accWant, &lhs, &rhs)
		if accGot != accWant {
			t.Fatal("nttMulAcc did not fall back to the generic kernel")
		}

		var vec, mat [3]nttElement
		for i := range vec {
			vec[i] = nttElement(randomRingElement())
			mat[i] = nttElement(randomRingElement())
		}
		var dstGot, dstWant nttElement
		nttMatRowVecMul(&dstGot, &vec[0], &mat[0], len(vec))
		nttMatRowVecMulGeneric(&dstWant, &vec[0], &mat[0], len(vec))
		if dstGot != dstWant {
			t.Fatal("nttMatRowVecMul did not fall back to the generic kernel")
		}

		f := randomRingElement()
		fGot, fWant := f, f
		internalNTT(&fGot)
		internalNTTGeneric(&fWant)
		if fGot != fWant {
			t.Fatal("internalNTT did not fall back to the generic kernel")
		}

		in := nttElement(f)
		invGot, invWant := in, in
		internalInverseNTT(&invGot)
		internalInverseNTTGeneric(&invWant)
		if invGot != invWant {
			t.Fatal("internalInverseNTT did not fall back to the generic kernel")
		}
	}
}

func TestVectorMakeHintARM64(t *testing.T) {
	for _, gamma2 := range []uint32{gamma2QMinus1Div32, gamma2QMinus1Div88} {
		for i := 0; i < 16; i++ {
			k := 4
			ct0 := make([]ringElement, k)
			cs2 := make([]ringElement, k)
			w := make([]ringElement, k)
			for j := range k {
				ct0[j] = randomRingElement()
				cs2[j] = randomRingElement()
				w[j] = randomRingElement()
			}

			got := make([]ringElement, k)
			vectorMakeHint(ct0, cs2, w, got, gamma2)

			want := make([]ringElement, k)
			vectorMakeHintGeneric(ct0, cs2, w, want, gamma2)

			for j := range k {
				if got[j] != want[j] {
					t.Fatalf("vectorMakeHint mismatch on i=%d j=%d gamma2=%d", i, j, gamma2)
				}
			}
		}
	}
}
