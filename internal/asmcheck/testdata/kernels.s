// Copyright 2026 Sun Yimin. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

#include "textflag.h"

// Montgomery multiply macro: the correction step needs FEAT_RDM.
#define MONT_MUL(VOUT) \
	WORD $0x4e619c14                  \ // MUL   V20.8H, V0.8H, V1.8H
	WORD $0x6e5f86d5                  \ // SQRDMLAH V21.8H, V22.8H, V31.8H
	VADD V21.H8, V24.H8, VOUT.H8

// Inline FEAT_RDM instruction.
TEXT ·nttMulNEON(SB), NOSPLIT, $0-24
	WORD $0x6e9f86d5                  // SQRDMLAH V21.4S, V22.4S, V31.4S
	WORD $0x6e9f8ed5                  // SQRDMLSH V21.4S, V22.4S, V31.4S
	RET

// Reaches SQRDMLAH only through the macro above.
TEXT ·internalNTTNEON(SB), NOSPLIT, $0-8
	MONT_MUL(V0)
	RET

// Shared twiddle table: the twin must reference it, not copy it.
DATA ·twiddles+0(SB)/8, $0x0102030405060708
GLOBL ·twiddles(SB), RODATA, $8

// Baseline ASIMD only, so it must not be reported.
TEXT ·polyAddAssignNEON(SB), NOSPLIT, $0-16
	VADD V1.H8, V0.H8, V0.H8
	// SQRDMULH needs no FEAT_RDM and must be ignored as well.
	WORD $0x6e61b415                  // SQRDMULH V21.8H, V0.8H, V1.8H
	RET
