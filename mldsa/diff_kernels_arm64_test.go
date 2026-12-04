// Copyright 2026 Sun Yimin. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build arm64 && !purego

package mldsa

import (
	"testing"

	"github.com/emmansun/gmsm/internal/cpuid"
	"github.com/emmansun/gmsm/internal/cryptotest/diff"
)

// diffDispatchAvailable reports whether the runtime dispatch engages on this
// host. The dispatch always lands on a NEON kernel on arm64; FEAT_RDM only
// decides which twin runs, so the diff suites no longer skip on ARMv8.0 cores.
func diffDispatchAvailable() bool { return true }

// diffForceDispatch pins the dispatch variable to the fastest kernel the host
// supports: the SQRDMLAH twin when FEAT_RDM is present, the SQRDMULH+VADD twin
// otherwise.
func diffForceDispatch(t testing.TB) {
	diff.WithValue(t, &useASIMDRDM, cpuid.HasASIMDRDM)
}

// checkDispatch asserts that the dispatch variable matches the CPU
// detection state.
func checkDispatch(t *testing.T) {
	if useASIMDRDM != cpuid.HasASIMDRDM {
		t.Errorf("useASIMDRDM = %v, want cpuid.HasASIMDRDM = %v", useASIMDRDM, cpuid.HasASIMDRDM)
	}
}

// diffCheckRequiredKernel validates the kernel classes this package owns.
func diffCheckRequiredKernel(t *testing.T, name string) {
	switch name {
	case "mldsa-neon":
		// The dispatch always lands on a NEON kernel; FEAT_RDM only selects
		// between the two twins, so any disagreement with the CPU report means
		// the dispatch variable was left pinned by another test.
		if useASIMDRDM != cpuid.HasASIMDRDM {
			t.Errorf("kernel %q required but the dispatch is pinned to %v while the CPU reports %v", name, useASIMDRDM, cpuid.HasASIMDRDM)
		}
	}
}
