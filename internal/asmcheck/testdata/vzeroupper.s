// Test input for MissingVZEROUPPER. Not assembled: testdata is ignored by the
// go tool.

#include "textflag.h"

#define CLEAR VZEROUPPER

#define ADD_Y(a, b) \
	VPADDD a, b, b

// Scalar code needs no VZEROUPPER.
TEXT ·scalar(SB), NOSPLIT, $0
	MOVQ AX, BX
	RET

// Clean on the only path.
TEXT ·clean(SB), NOSPLIT, $0
	VMOVDQU (SI), Y0
	VMOVDQU Y0, (DI)
	VZEROUPPER
	RET

// 128-bit VEX and Z16-Z31 do not dirty the upper state.
TEXT ·xmmOnly(SB), NOSPLIT, $0
	VPXOR X0, X1, X2
	VMOVDQU64 Z16, Z17
	RET

// Missing entirely.
TEXT ·missing(SB), NOSPLIT, $0
	VPXOR Y0, Y1, Y2
	RET

// The early exit skips the VZEROUPPER.
TEXT ·earlyExit(SB), NOSPLIT, $0
	VMOVDQU (SI), Y0
	CMPQ CX, $0
	JEQ  done
	VMOVDQU Y0, (DI)
	VZEROUPPER
	RET

done:
	RET

// The VZEROUPPER after RET is dead code.
TEXT ·unreachable(SB), NOSPLIT, $0
	VMOVDQU (SI), Y0
	VMOVDQU Y0, (DI)
	RET
	VZEROUPPER

// Both branches join at a VZEROUPPER; the loop itself carries the dirty state.
TEXT ·loopJoin(SB), NOSPLIT, $0
loop:
	VPADDD Y1, Y0, Y0
	DECQ CX
	JNZ  loop
	CMPQ BX, $0
	JEQ  tail
	VMOVDQU Y0, (DI)

tail:
	CLEAR
	RET

// The dirty state only enters through the macro arguments.
TEXT ·paramOnly(SB), NOSPLIT, $0
	ADD_Y(Y0, Y1)
	RET

// A macro invoked on a label line is still expanded, so CLEAR is seen.
TEXT ·labelMacro(SB), NOSPLIT, $0
	VPXOR Y0, Y1, Y2
clear:	CLEAR
	RET

// A tail JMP to another symbol is an exit too.
TEXT ·tailJump(SB), NOSPLIT, $0
	VPXOR Y0, Y0, Y0
	JMP ·scalar(SB)
