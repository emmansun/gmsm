// Copyright 2026 Sun Yimin. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build arm64 && !purego

package mlkem

import (
	"testing"

	"github.com/emmansun/gmsm/internal/cpuid"
	"github.com/emmansun/gmsm/internal/cryptotest/diff"
)

// diffDispatchAvailable reports whether the runtime dispatch engages on this
// host. The remaining NEON kernels (compress/encode, CBD, rejection sampling)
// are unconditional, but the NTT family needs FEAT_RDM, so the diff suites are
// skipped on ARMv8.0 cores.
func diffDispatchAvailable() bool { return useASIMDRDM }

// diffMontMulConvention reports whether the NTT-domain multiplication and
// inverse-NTT kernels follow the scalar Montgomery convention of
// field_mont.go (true) or the generic kernels' plain convention (false).
func diffMontMulConvention() bool { return true }

// diffForceDispatch pins the dispatch variable to the accelerated path.
func diffForceDispatch(t testing.TB) {
	diff.WithValue(t, &useASIMDRDM, true)
}

// diffRejUniform is the arch-neutral handle for the arm64
// rejection-sampling kernel.
func diffRejUniform(buf []byte, a *nttElement, j int) int {
	return rejUniformARM64(buf, a, j)
}

// checkDispatch asserts that the dispatch variables match the CPU detection
// state.
func checkDispatch(t *testing.T) {
	if useASIMDRDM != cpuid.HasASIMDRDM {
		t.Errorf("useASIMDRDM = %v, want cpuid.HasASIMDRDM = %v", useASIMDRDM, cpuid.HasASIMDRDM)
	}
}

// diffCheckRequiredKernel validates the kernel classes this package owns.
func diffCheckRequiredKernel(t *testing.T, name string) {
	switch name {
	case "mlkem-neon":
		if !useASIMDRDM {
			t.Errorf("kernel %q required but FEAT_RDM is unavailable on this host", name)
		}
	}
}
