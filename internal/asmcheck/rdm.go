// Copyright 2026 Sun Yimin. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

// Package asmcheck provides static checks over the hand-written assembly
// sources, so that instruction-set requirements can be verified on hosts that
// cannot execute the instructions in question.
package asmcheck

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	defineRE = regexp.MustCompile(`^#define\s+(\w+)`)
	textRE   = regexp.MustCompile(`^TEXT\s+·?(\w+)`)
	wordRE   = regexp.MustCompile(`\bWORD\s+\$0x([0-9a-fA-F]{8})\b`)
	identRE  = regexp.MustCompile(`[A-Za-z_]\w*`)
	callRE   = regexp.MustCompile(`^\s*(\w+)\s*\(`)
)

// FEATRDMUsage reports every TEXT symbol of the ARM64 assembly file at path
// whose instructions include a FEAT_RDM (ARMv8.1-RDMA) one, i.e. SQRDMLAH or
// SQRDMLSH, mapped to the source lines that pull the instruction in. Macros
// defined with #define are resolved transitively, so a kernel that only calls
// such a macro is reported as well.
//
// Only the Advanced SIMD three-register-same forms (8H and 4S) are recognised.
// A kernel that switches to the by-element encoding needs isFEATRDM widened.
func FEATRDMUsage(path string) (map[string][]int, error) {
	lines, err := readLines(path)
	if err != nil {
		return nil, err
	}
	return featRDMUsageLines(lines)
}

// featRDMUsageLines is FEATRDMUsage over an already split source.
func featRDMUsageLines(lines []string) (map[string][]int, error) {
	macros, inMacro := scanMacros(lines)

	direct := make(map[string]bool)
	callees := make(map[string][]string)
	for name, body := range macros {
		for _, line := range body {
			if word, ok := wordOf(line); ok && isFEATRDM(word) {
				direct[name] = true
			}
			for _, id := range identRE.FindAllString(stripComment(line), -1) {
				if id != name {
					if _, ok := macros[id]; ok {
						callees[name] = append(callees[name], id)
					}
				}
			}
		}
	}

	memo := make(map[string]bool)
	var reachesRDM func(string) bool
	reachesRDM = func(name string) bool {
		if v, ok := memo[name]; ok {
			return v
		}
		memo[name] = false // guards against a cyclic macro definition
		hit := direct[name]
		for _, callee := range callees[name] {
			if reachesRDM(callee) {
				hit = true
			}
		}
		memo[name] = hit
		return hit
	}

	type text struct {
		name  string
		start int
	}
	var texts []text
	for i, line := range lines {
		if m := textRE.FindStringSubmatch(line); m != nil {
			texts = append(texts, text{m[1], i})
		}
	}

	usage := make(map[string][]int)
	for k, tx := range texts {
		end := len(lines)
		if k+1 < len(texts) {
			end = texts[k+1].start
		}
		for i := tx.start; i < end; i++ {
			if inMacro[i] {
				continue
			}
			line := lines[i]
			hit := false
			if word, ok := wordOf(line); ok && isFEATRDM(word) {
				hit = true
			} else {
				for _, id := range identRE.FindAllString(stripComment(line), -1) {
					if _, ok := macros[id]; ok && reachesRDM(id) {
						hit = true
						break
					}
				}
			}
			if hit {
				usage[tx.name] = append(usage[tx.name], i+1)
			}
		}
	}
	return usage, nil
}

// GatedCalls reports the function names the Go file at path calls on the first
// statement of an `if <cond> {` branch, i.e. the kernels guarded by cond. The
// dispatch in this repository is written as
//
//	if useASIMDRDM {
//		nttMulNEON(lhs, rhs, out)
//		return
//	}
//
// so a kernel that is guarded in another shape is not reported and the caller
// will flag it as ungated.
func GatedCalls(path, cond string) (map[string]bool, error) {
	lines, err := readLines(path)
	if err != nil {
		return nil, err
	}
	gate := regexp.MustCompile(`^\s*if\s+` + regexp.QuoteMeta(cond) + `\s*\{\s*$`)
	calls := make(map[string]bool)
	for i, line := range lines {
		if !gate.MatchString(line) {
			continue
		}
		// Skip blank and comment lines between the condition and the call.
		for j := i + 1; j < len(lines) && j <= i+4; j++ {
			body := stripComment(lines[j])
			if body == "" {
				continue
			}
			if m := callRE.FindStringSubmatch(body); m != nil {
				calls[m[1]] = true
			}
			break
		}
	}
	if len(calls) == 0 {
		return nil, fmt.Errorf("%s: no kernel is guarded by %q", path, cond)
	}
	return calls, nil
}

// CheckFEATRDMDispatch verifies that every kernel of the assembly file that
// contains a FEAT_RDM instruction is guarded by cond in the Go dispatch file,
// and that no guarded kernel has lost its FEAT_RDM instruction. It reports the
// discrepancies it finds; an empty result means the dispatch matches the
// assembly.
func CheckFEATRDMDispatch(asmPath, goPath, cond string) ([]string, error) {
	usage, err := FEATRDMUsage(asmPath)
	if err != nil {
		return nil, err
	}
	if len(usage) == 0 {
		return []string{fmt.Sprintf("%s: no FEAT_RDM instruction found; the scanner no longer matches the assembly", asmPath)}, nil
	}
	gated, err := GatedCalls(goPath, cond)
	if err != nil {
		return nil, err
	}
	var problems []string
	for name, lines := range usage {
		if !gated[name] {
			problems = append(problems, fmt.Sprintf("%s contains a FEAT_RDM instruction (asm lines %v) but %s does not guard it with %s", name, lines, goPath, cond))
		}
	}
	for name := range gated {
		if _, ok := usage[name]; !ok {
			problems = append(problems, fmt.Sprintf("%s guards %s with %s but the assembly no longer contains a FEAT_RDM instruction", goPath, name, cond))
		}
	}
	sort.Strings(problems)
	return problems, nil
}

// isFEATRDM reports whether word is SQRDMLAH or SQRDMLSH in its Advanced SIMD
// three-register-same form:
//
//	0 Q U 01110 size Rm 100001|100011 Vn Vd
//
// with Q=1, U=1 and size 01 (8H) or 10 (4S), which is where 0x6E comes from.
func isFEATRDM(word uint32) bool {
	if word&0xFF00FC00 != 0x6E008400 && word&0xFF00FC00 != 0x6E008C00 {
		return false
	}
	size := (word >> 22) & 3
	return size == 1 || size == 2
}

func wordOf(line string) (uint32, bool) {
	m := wordRE.FindStringSubmatch(line)
	if m == nil {
		return 0, false
	}
	v, err := strconv.ParseUint(m[1], 16, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

func stripComment(line string) string {
	if i := strings.Index(line, "//"); i >= 0 {
		line = line[:i]
	}
	return strings.TrimRight(line, " \t")
}

func readLines(path string) ([]string, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- callers pass checked-in assembly sources
	if err != nil {
		return nil, err
	}
	return splitSource(string(b)), nil
}

func splitSource(src string) []string {
	return strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
}

// scanMacros collects the #define bodies of an assembly source and marks the
// lines that belong to them: a macro body sits between TEXT blocks and must not
// be attributed to the preceding kernel.
func scanMacros(lines []string) (macros map[string][]string, inMacro []bool) {
	macros = make(map[string][]string)
	inMacro = make([]bool, len(lines))
	current := ""
	for i, line := range lines {
		if m := defineRE.FindStringSubmatch(line); m != nil {
			current = m[1]
			macros[current] = nil
		} else if current == "" {
			continue
		}
		macros[current] = append(macros[current], line)
		inMacro[i] = true
		// The assembler's preprocessor drops // comments before looking for the
		// continuation backslash, so "WORD $0x…  \  // note" still continues.
		if !strings.HasSuffix(stripComment(line), `\`) {
			current = ""
		}
	}
	return macros, inMacro
}
