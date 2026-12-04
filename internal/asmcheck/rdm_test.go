// Copyright 2026 Sun Yimin. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

package asmcheck

import (
	"sort"
	"strings"
	"testing"
)

func sortedKeys(m map[string][]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func TestFEATRDMUsage(t *testing.T) {
	usage, err := FEATRDMUsage("testdata/kernels.s")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(sortedKeys(usage), ",")
	// polyAddAssignNEON only uses SQRDMULH, which is baseline ARMv8.0.
	if want := "internalNTTNEON,nttMulNEON"; got != want {
		t.Errorf("kernels with a FEAT_RDM instruction = %q, want %q", got, want)
	}
	if len(usage["nttMulNEON"]) != 2 {
		t.Errorf("nttMulNEON hits = %v, want both the SQRDMLAH and SQRDMLSH lines", usage["nttMulNEON"])
	}
	if len(usage["internalNTTNEON"]) != 1 {
		t.Errorf("internalNTTNEON hits = %v, want the single macro invocation line", usage["internalNTTNEON"])
	}
}

func TestGatedCalls(t *testing.T) {
	calls, err := GatedCalls("testdata/dispatch.go", "useASIMDRDM")
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(calls))
	for k := range calls {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if got, want := strings.Join(keys, ","), "internalNTTNEON,nttMulNEON"; got != want {
		t.Errorf("guarded kernels = %q, want %q", got, want)
	}
	if _, err := GatedCalls("testdata/kernels.s", "useASIMDRDM"); err == nil {
		t.Error("GatedCalls accepted an assembly file with no guard")
	}
}

func TestCheckFEATRDMDispatch(t *testing.T) {
	tests := []struct {
		name     string
		goPath   string
		wantSubs []string
	}{
		{"matching dispatch", "testdata/dispatch.go", nil},
		{"ungated kernel", "testdata/dispatch_ungated.go", []string{"internalNTTNEON contains a FEAT_RDM instruction"}},
		{"stale guard", "testdata/dispatch_stale.go", []string{"guards polyAddAssignNEON with useASIMDRDM"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			problems, err := CheckFEATRDMDispatch("testdata/kernels.s", tt.goPath, "useASIMDRDM")
			if err != nil {
				t.Fatal(err)
			}
			if len(problems) != len(tt.wantSubs) {
				t.Fatalf("problems = %v, want %d problem(s)", problems, len(tt.wantSubs))
			}
			for i, sub := range tt.wantSubs {
				if !strings.Contains(problems[i], sub) {
					t.Errorf("problem %d = %q, want it to contain %q", i, problems[i], sub)
				}
			}
		})
	}
}
