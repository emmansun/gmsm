// Copyright 2026 Sun Yimin. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

package mldsa

import (
	"testing"

	"github.com/emmansun/gmsm/internal/asmcheck"
)

// TestNEONRDMKernelsAreDispatched keeps the FEAT_RDM instructions in
// field_arm64.s in sync with the runtime dispatch in field_arm64.go, and with
// the baseline twin in field_arm64_base.s. It runs on every architecture
// because it only reads the sources: a kernel that starts using SQRDMLAH
// without being gated on useASIMDRDM would otherwise only show up as a SIGILL
// on an ARMv8.0 machine, and an ARMv8.0 core without a baseline twin would
// silently lose the vectorized path.
func TestNEONRDMKernelsAreDispatched(t *testing.T) {
	for _, check := range []struct {
		name string
		run  func() ([]string, error)
	}{
		{"gated", func() ([]string, error) {
			return asmcheck.CheckFEATRDMDispatch("field_arm64.s", "field_arm64.go", "useASIMDRDM")
		}},
		{"baseline twin", func() ([]string, error) {
			return asmcheck.CheckBaselineTwin("field_arm64.s", asmcheck.BaselinePath("field_arm64.s"))
		}},
		{"baseline dispatch", func() ([]string, error) {
			return asmcheck.CheckBaselineDispatch("field_arm64.s", "field_arm64.go", "useASIMDRDM")
		}},
	} {
		t.Run(check.name, func(t *testing.T) {
			problems, err := check.run()
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range problems {
				t.Error(p)
			}
		})
	}
}
