// Copyright 2026 Sun Yimin. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

package asmcheck

import (
	"fmt"
	"strings"
	"testing"
)

func TestMissingVZEROUPPER(t *testing.T) {
	report, err := MissingVZEROUPPER("testdata/vzeroupper.s")
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]string)
	for name, lines := range report {
		got[name] = fmt.Sprint(lines)
	}
	want := map[string]string{
		"missing":     "[32]",
		"earlyExit":   "[44]",
		"unreachable": "[50]",
		"tailJump":    "[70]",
	}
	if strings.Join(sortedKeys(report), ",") != "earlyExit,missing,tailJump,unreachable" {
		t.Errorf("reported symbols = %v, want %v", sortedKeys(report), []string{"earlyExit", "missing", "tailJump", "unreachable"})
	}
	for name, lines := range want {
		if got[name] != lines {
			t.Errorf("%s: exits = %s, want %s", name, got[name], lines)
		}
	}
}

// TestRepoVZEROUPPER fails if any amd64 routine in the module can return to Go
// with a dirty upper AVX state.
func TestRepoVZEROUPPER(t *testing.T) {
	problems, err := CheckVZEROUPPER("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
}
