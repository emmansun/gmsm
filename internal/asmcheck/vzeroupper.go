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
	// defineParamsRE matches the parameter list of a function-like #define. As
	// in the C preprocessor, the "(" must directly follow the name: an
	// object-like #define NAME (value) is not a parameter list.
	defineParamsRE = regexp.MustCompile(`^#define\s+\w+\(([^)]*)\)`)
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
// expanded in place with their arguments substituted, so a register that only
// enters through a macro argument still counts. CALLs are assumed not to change
// the state: the callees in this repository are scalar helpers.
//
// The analysis answers "can this exit be reached dirty", which makes it
// conservative in three ways: a write that in fact zeroes the upper half
// (VPXOR Y0, Y0, Y0) still counts as dirty, a tail JMP to another symbol counts
// as an exit even when that symbol starts with its own VZEROUPPER, and
// conditional assembly (#ifdef and friends) is not modelled, so every branch is
// treated as live.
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
	exp := newExpander(macros)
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
		body = append(body, exp.expandStmts(stripComment(line), i+1, 0)...)
	}
	flush()
	return report, nil
}

// macroDef is a parsed #define block: the parameter names, the body lines with
// the "#define NAME(args)" prefix removed from the first one, and the pattern
// that substitutes the parameters. sub is nil for an object-like macro.
type macroDef struct {
	params []string
	body   []string
	sub    *regexp.Regexp
}

// expander inlines the macro invocations of one file. The parse of each
// definition is cached, since a kernel invokes the same macro hundreds of
// times and expandStmts re-visits every statement at each nesting level.
type expander struct {
	macros map[string][]string
	parsed map[string]*macroDef
}

func newExpander(macros map[string][]string) *expander {
	return &expander{macros: macros, parsed: make(map[string]*macroDef, len(macros))}
}

// def returns the parsed definition of name, or nil when name is not a macro.
func (e *expander) def(name string) *macroDef {
	if d, ok := e.parsed[name]; ok {
		return d
	}
	raw, ok := e.macros[name]
	if !ok {
		return nil
	}
	d := parseMacro(raw)
	e.parsed[name] = d
	return d
}

// parseMacro splits a #define block into its parameters and its body lines.
func parseMacro(raw []string) *macroDef {
	d := &macroDef{body: append([]string(nil), raw...)}
	if len(raw) == 0 {
		return d
	}
	if m := defineParamsRE.FindStringSubmatch(raw[0]); m != nil {
		for _, p := range strings.Split(m[1], ",") {
			if p = strings.TrimSpace(p); p != "" {
				d.params = append(d.params, p)
			}
		}
	}
	d.body[0] = defineRE.ReplaceAllString(d.body[0], "")
	if strings.HasPrefix(d.body[0], "(") {
		if j := strings.Index(d.body[0], ")"); j >= 0 {
			d.body[0] = d.body[0][j+1:]
		}
	}
	if len(d.params) > 0 {
		quoted := make([]string, len(d.params))
		for i, p := range d.params {
			quoted[i] = regexp.QuoteMeta(p)
		}
		d.sub = regexp.MustCompile(`\b(?:` + strings.Join(quoted, "|") + `)\b`)
	}
	return d
}

// substitute replaces the parameters in text with the arguments of one
// invocation. A count mismatch leaves text untouched instead of guessing, so a
// malformed invocation cannot invent a wide register.
func (d *macroDef) substitute(text string, args []string) string {
	if d.sub == nil || len(args) != len(d.params) {
		return text
	}
	return d.sub.ReplaceAllStringFunc(text, func(m string) string {
		for i, p := range d.params {
			if p == m {
				return args[i]
			}
		}
		return m
	})
}

// expandStmts splits a source line into statements and inlines macro
// invocations, keeping the line number of the invocation.
func (e *expander) expandStmts(src string, line, depth int) []vzStmt {
	var out []vzStmt
	for _, s := range strings.Split(src, ";") {
		s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), `\`))
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		// A label can share a line with a macro invocation ("done: CLEAR").
		// Peel it first and keep it as its own statement, otherwise the macro
		// would not be recognised and its VZEROUPPER would go unseen. Almost no
		// statement holds a colon, so this test keeps labelRE off the hot path.
		if strings.IndexByte(s, ':') >= 0 {
			for s != "" {
				m := labelRE.FindStringSubmatch(s)
				if m == nil {
					break
				}
				out = append(out, vzStmt{m[1] + ":", line})
				s = strings.TrimSpace(m[2])
			}
			if s == "" {
				continue
			}
		}
		if loc := identRE.FindStringIndex(s); loc != nil && depth < 16 {
			if d := e.def(s[loc[0]:loc[1]]); d != nil {
				args := macroArgs(s[loc[1]:])
				for _, ml := range d.body {
					ml = d.substitute(stripComment(ml), args)
					out = append(out, e.expandStmts(ml, line, depth+1)...)
				}
				continue
			}
		}
		out = append(out, vzStmt{s, line})
	}
	return out
}

// macroArgs returns the arguments of an invocation, given the text that follows
// the macro name. Splitting on commas is enough: x86 assembly operands never
// contain a comma inside parentheses.
func macroArgs(rest string) []string {
	rest = strings.TrimSpace(rest)
	if !strings.HasPrefix(rest, "(") {
		return nil
	}
	end := strings.LastIndexByte(rest, ')')
	if end < 0 {
		return nil
	}
	inner := strings.TrimSpace(rest[1:end])
	if inner == "" {
		return nil
	}
	args := strings.Split(inner, ",")
	for i := range args {
		args[i] = strings.TrimSpace(args[i])
	}
	return args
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
			case op == "RET" || (op == "JMP" && strings.HasSuffix(st.text, "(SB)")):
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
// through the files that include them. Only *_amd64.s names are inspected, so
// an assembly file that is amd64-only through a //go:build line under another
// name is not covered. Hidden directories, testdata and vendor are skipped, and
// reported paths are relative to root.
func CheckVZEROUPPER(root string) ([]string, error) {
	var problems []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); path != root && (strings.HasPrefix(n, ".") || n == "testdata" || n == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_amd64.s") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = path
		}
		report, err := MissingVZEROUPPER(path)
		if err != nil {
			return err
		}
		for name, lines := range report {
			for _, l := range lines {
				problems = append(problems, fmt.Sprintf("%s:%d: %s can return with a dirty upper AVX state (no VZEROUPPER on this path)", rel, l, name))
			}
		}
		return nil
	})
	sort.Strings(problems)
	return problems, err
}
