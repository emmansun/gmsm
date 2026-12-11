// Copyright 2026 Sun Yimin. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

package asmcheck

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var (
	// wideRegRE matches the registers whose use leaves the upper half of the
	// AVX state dirty: Y0-Y15 and Z0-Z15. Z16-Z31 have no legacy-SSE alias and
	// X0-X15 under VEX already zero the upper half, so neither is matched.
	wideRegRE = regexp.MustCompile(`\b[YZ](?:1[0-5]|[0-9])\b`)
	labelRE   = regexp.MustCompile(`^(\w+):\s*(.*)$`)
	jumpRE    = regexp.MustCompile(`^(J[A-Z]+|LOOP)\s+(\w+)$`)
	includeRE = regexp.MustCompile(`^#include\s+"([^"]+)"`)
)

// vzStmt is one assembly statement of a TEXT body after macro expansion,
// together with the source line it came from.
type vzStmt struct {
	text string
	line int
}

// MissingVZEROUPPER reports, for the amd64 assembly file at path, every exit
// of a TEXT symbol (RET or a tail JMP to another symbol) that can be reached
// after a Y0-Y15/Z0-Z15 register was used without a VZEROUPPER or VZEROALL in
// between. Returning to Go with a dirty upper AVX state costs an SSE/AVX
// transition (or a false dependency) on the next legacy-SSE instruction, which
// Go emits for most XMM code.
//
// The check runs a may-be-dirty dataflow over the basic blocks of each TEXT
// body, so a VZEROUPPER that is only executed on one branch, or that sits after
// the RET and is therefore unreachable, does not hide the omission. Macros from
// #define (including those of #include'd files in the same directory) are
// expanded in place. CALLs are assumed not to change the state: the callees in
// this repository are scalar helpers.
//
// The result maps "symbol" to the 1-based lines of the offending exits.
func MissingVZEROUPPER(path string) (map[string][]int, error) {
	lines, err := readLines(path)
	if err != nil {
		return nil, err
	}
	macros, inMacro := scanMacros(lines)
	for _, line := range lines {
		if m := includeRE.FindStringSubmatch(strings.TrimSpace(line)); m != nil && m[1] != "textflag.h" {
			inc, err := readLines(filepath.Join(filepath.Dir(path), m[1]))
			if err != nil {
				continue // a GOROOT header; it defines no AVX macros
			}
			incMacros, _ := scanMacros(inc)
			for name, body := range incMacros {
				if _, ok := macros[name]; !ok {
					macros[name] = body
				}
			}
		}
	}

	report := make(map[string][]int)
	name := ""
	var body []vzStmt
	flush := func() {
		if name != "" {
			if exits := dirtyExits(body); len(exits) > 0 {
				report[name] = exits
			}
		}
		body = nil
	}
	for i, line := range lines {
		if m := textRE.FindStringSubmatch(line); m != nil {
			flush()
			name = m[1]
			continue
		}
		if name == "" || inMacro[i] {
			continue
		}
		body = append(body, expandStmts(stripComment(line), i+1, macros, 0)...)
	}
	flush()
	return report, nil
}

// expandStmts splits a source line into statements and inlines macro
// invocations, keeping the line number of the invocation.
func expandStmts(src string, line int, macros map[string][]string, depth int) []vzStmt {
	var out []vzStmt
	for _, s := range strings.Split(src, ";") {
		s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), `\`))
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if id := identRE.FindString(s); depth < 16 {
			if mbody, ok := macros[id]; ok {
				for k, ml := range mbody {
					ml = stripComment(ml)
					if k == 0 {
						// Drop "#define NAME(args)" and keep what follows it.
						ml = defineRE.ReplaceAllString(ml, "")
						if strings.HasPrefix(ml, "(") {
							if j := strings.Index(ml, ")"); j >= 0 {
								ml = ml[j+1:]
							}
						}
					}
					out = append(out, expandStmts(ml, line, macros, depth+1)...)
				}
				continue
			}
		}
		out = append(out, vzStmt{s, line})
	}
	return out
}

// dirtyExits runs the dataflow over one TEXT body and returns the lines of
// the exits reachable with a dirty upper state.
func dirtyExits(body []vzStmt) []int {
	type block struct {
		stmts []vzStmt
		succ  []int
	}
	var blocks []*block
	labels := make(map[string]int)
	cur := &block{}
	blocks = append(blocks, cur)
	startBlock := func() {
		if len(cur.stmts) > 0 {
			cur = &block{}
			blocks = append(blocks, cur)
		}
	}
	for _, st := range body {
		s := st.text
		for {
			m := labelRE.FindStringSubmatch(s)
			if m == nil {
				break
			}
			startBlock()
			labels[m[1]] = len(blocks) - 1
			s = strings.TrimSpace(m[2])
		}
		if s == "" {
			continue
		}
		cur.stmts = append(cur.stmts, vzStmt{s, st.line})
		op := strings.Fields(s)[0]
		if op == "RET" || strings.HasPrefix(op, "J") || op == "LOOP" {
			cur = &block{}
			blocks = append(blocks, cur)
		}
	}

	// Wire successors: fall-through unless the block ends in RET/JMP.
	for i, b := range blocks {
		fall := i+1 < len(blocks)
		if n := len(b.stmts); n > 0 {
			last := b.stmts[n-1].text
			op := strings.Fields(last)[0]
			if m := jumpRE.FindStringSubmatch(last); m != nil {
				if t, ok := labels[m[2]]; ok {
					b.succ = append(b.succ, t)
				}
			}
			if op == "RET" || op == "JMP" {
				fall = false
			}
		}
		if fall {
			b.succ = append(b.succ, i+1)
		}
	}

	// Forward may-be-dirty analysis: dirtyIn[b] is true if some path reaches b
	// with a dirty state.
	dirtyIn := make([]bool, len(blocks))
	visited := make([]bool, len(blocks))
	work := []int{0}
	visited[0] = true
	exits := make(map[int]bool)
	for len(work) > 0 {
		i := work[len(work)-1]
		work = work[:len(work)-1]
		dirty := dirtyIn[i]
		for _, st := range blocks[i].stmts {
			op := strings.Fields(st.text)[0]
			switch {
			case op == "VZEROUPPER" || op == "VZEROALL":
				dirty = false
			case op == "RET" || op == "JMP" && strings.HasSuffix(st.text, "(SB)"):
				if dirty {
					exits[st.line] = true
				}
			case wideRegRE.MatchString(st.text):
				dirty = true
			}
		}
		for _, s := range blocks[i].succ {
			if !visited[s] || dirty && !dirtyIn[s] {
				visited[s] = true
				dirtyIn[s] = dirtyIn[s] || dirty
				work = append(work, s)
			}
		}
	}
	var out []int
	for l := range exits {
		out = append(out, l)
	}
	sort.Ints(out)
	return out
}

// CheckVZEROUPPER walks root for amd64 assembly files and reports every exit
// that can return with a dirty upper AVX state, one problem per exit. Files
// whose name ends in _macros_amd64.s only hold #define bodies and are checked
// through the files that include them.
func CheckVZEROUPPER(root string) ([]string, error) {
	var problems []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); path != root && (strings.HasPrefix(n, ".") || n == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_amd64.s") {
			return nil
		}
		report, err := MissingVZEROUPPER(path)
		if err != nil {
			return err
		}
		for name, lines := range report {
			for _, l := range lines {
				problems = append(problems, fmt.Sprintf("%s:%d: %s can return with a dirty upper AVX state (no VZEROUPPER on this path)", path, l, name))
			}
		}
		return nil
	})
	sort.Strings(problems)
	return problems, err
}
