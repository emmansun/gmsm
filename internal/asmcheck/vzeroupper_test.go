// Copyright 2026 Sun Yimin. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

package asmcheck

import (
	"fmt"
	"os"
	"path/filepath"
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
		"paramOnly":   "[70]",
		"tailJump":    "[81]",
	}
	if strings.Join(sortedKeys(report), ",") != "earlyExit,missing,paramOnly,tailJump,unreachable" {
		t.Errorf("reported symbols = %v, want %v", sortedKeys(report), []string{"earlyExit", "missing", "paramOnly", "tailJump", "unreachable"})
	}
	for name, lines := range want {
		if got[name] != lines {
			t.Errorf("%s: exits = %s, want %s", name, got[name], lines)
		}
	}
}

func TestMissingVZEROUPPERNoFile(t *testing.T) {
	if _, err := MissingVZEROUPPER("testdata/no_such_amd64.s"); err == nil {
		t.Error("MissingVZEROUPPER accepted a missing file")
	}
}

// TestParseMacroObjectLike guards the C preprocessor rule that the "(" must
// follow the macro name directly. Without it, an object-like define whose body
// starts with a parenthesis (keccak_amd64.s has #define A00 (0*32)) reads as a
// parameter list and loses its body.
func TestParseMacroObjectLike(t *testing.T) {
	d := parseMacro([]string{"#define A00 (0*32)"})
	if len(d.params) != 0 || d.sub != nil {
		t.Errorf("params = %v, want none", d.params)
	}
	if got := strings.TrimSpace(d.body[0]); got != "(0*32)" {
		t.Errorf("body[0] = %q, want %q", got, "(0*32)")
	}

	d = parseMacro([]string{"#define ADD_Y(a, b) \\", "\tVPADDD a, b, b"})
	if strings.Join(d.params, ",") != "a,b" {
		t.Errorf("params = %v, want [a b]", d.params)
	}
	if got := d.substitute("VPADDD a, b, b", []string{"Y0", "Y1"}); got != "VPADDD Y0, Y1, Y1" {
		t.Errorf("substituted = %q, want %q", got, "VPADDD Y0, Y1, Y1")
	}
	if got := d.substitute("VPADDD a, b, b", []string{"Y0"}); got != "VPADDD a, b, b" {
		t.Errorf("substituted with a short argument list = %q, want the text unchanged", got)
	}
}

func TestCheckVZEROUPPER(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const dirty = "TEXT ·dirty(SB), $0\n\tDIRTY\n\tRET\n"
	// go_asm.h is not in the directory and is skipped; DIRTY comes from the
	// included macros file, which is only checked through its includer.
	write("bad_amd64.s", "#include \"textflag.h\"\n#include \"go_asm.h\"\n#include \"bad_macros_amd64.s\"\n\n"+dirty)
	write("bad_macros_amd64.s", "#define DIRTY VPXOR Y0, Y0, Y0\n")
	write("clean_amd64.s", "TEXT ·clean(SB), $0\n\tVPXOR Y0, Y0, Y0\n\tVZEROUPPER\n\tRET\n")
	write("other_arm64.s", "TEXT ·other(SB), $0\n\tVPXOR Y0, Y0, Y0\n\tRET\n")
	// testdata and hidden directories are not walked.
	write("testdata/skip_amd64.s", "TEXT ·skip(SB), $0\n\tVPXOR Y0, Y0, Y0\n\tRET\n")
	write(".hidden/skip_amd64.s", "TEXT ·skip(SB), $0\n\tVPXOR Y0, Y0, Y0\n\tRET\n")

	problems, err := CheckVZEROUPPER(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Reported paths are relative to the root that CheckVZEROUPPER was given.
	want := "bad_amd64.s:7: dirty can return with a dirty upper AVX state (no VZEROUPPER on this path)"
	if len(problems) != 1 || problems[0] != want {
		t.Errorf("problems = %q, want [%q]", problems, want)
	}

	if _, err := CheckVZEROUPPER(filepath.Join(dir, "missing")); err == nil {
		t.Error("CheckVZEROUPPER accepted a missing root")
	}
	if err := os.Symlink(filepath.Join(dir, "nowhere.s"), filepath.Join(dir, "dangling_amd64.s")); err != nil {
		t.Skipf("cannot create a symlink: %v", err)
	}
	if _, err := CheckVZEROUPPER(dir); err == nil {
		t.Error("CheckVZEROUPPER ignored an unreadable amd64 file")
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
