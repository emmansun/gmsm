// Copyright 2026 Sun Yimin. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

// Command derivebaseline regenerates field_base_arm64.s, the baseline-ARMv8.0
// twin of the FEAT_RDM kernels in field_arm64.s.
//
// Usage:
//
//	go run ./internal/asmcheck/cmd/derivebaseline ./mldsa ./mlkem
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/emmansun/gmsm/internal/asmcheck"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: derivebaseline <package dir>...")
		os.Exit(2)
	}
	for _, dir := range os.Args[1:] {
		src := filepath.Join(dir, "field_arm64.s")
		dst := asmcheck.BaselinePath(src)
		in, err := os.ReadFile(src) // #nosec G304 G703 -- a developer-supplied package directory inside the repository
		if err != nil {
			fatal(err)
		}
		out, err := asmcheck.DeriveBaseline(in)
		if err != nil {
			fatal(err)
		}
		if err := os.WriteFile(dst, out, 0o644); err != nil { // #nosec G306 G703 -- generated sources are world-readable like the rest of the tree
			fatal(err)
		}
		fmt.Printf("wrote %s (%d bytes)\n", dst, len(out))
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "derivebaseline:", err)
	os.Exit(1)
}
