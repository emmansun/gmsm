package padding

import (
	"crypto/subtle"
	"errors"

	"github.com/emmansun/gmsm/internal/byteorder"
)

// The padded data comprises (in this order):
//
// - The length of the unpadded data (in bits) expressed in big-endian binary in n bits (i.e. one cipher block)
// - The unpadded data
// - As many (possibly none) bits with value 0 as are required to bring the total length to a multiple of n bits
// It is not necessary to transmit or store the padding bits, because the recipient can regenerate them, knowing the length of the unpadded data and the padding method used.
//
// This implementation supports the 128-bit block case (n = 128, e.g. SM4/AES):
// the length block is 16 bytes — 8 zero bytes followed by the 64-bit big-endian
// bit length of the unpadded data. The high 64 bits are required to be zero.
//
// https://en.wikipedia.org/wiki/ISO/IEC_9797-1#Padding_method_3
// also GB/T 17964-2021 C.4 Padding method 3
type iso9797M3Padding uint

func (pad iso9797M3Padding) BlockSize() int {
	return int(pad)
}

func (pad iso9797M3Padding) Pad(src []byte) []byte {
	srcLen := len(src)
	overhead := pad.BlockSize() - srcLen%pad.BlockSize()
	if overhead == pad.BlockSize() && srcLen > 0 {
		overhead = 0
	}

	if srcLen > (int(^uint(0)>>1) - overhead - pad.BlockSize()) {
		panic("padding: total length overflow")
	}

	var head, tail []byte
	total := srcLen + overhead + pad.BlockSize()

	if cap(src) >= total {
		head = src[:total]
	} else {
		head = make([]byte, total)
	}

	tail = head[srcLen+pad.BlockSize():]
	clear(head[:pad.BlockSize()])
	copy(head[pad.BlockSize():], src)
	if overhead > 0 {
		clear(tail)
	}
	byteorder.BEPutUint64(head[8:], uint64(srcLen*8))
	return head
}

// Unpad decrypted plaintext, non-constant-time
func (pad iso9797M3Padding) Unpad(src []byte) ([]byte, error) {
	srcLen := len(src)
	if srcLen < 2*pad.BlockSize() || srcLen%pad.BlockSize() != 0 {
		return nil, errors.New("padding: invalid src length")
	}
	for _, b := range src[:8] {
		if b != 0 {
			return nil, errors.New("padding: invalid padding header")
		}
	}
	dstLenBits := byteorder.BEUint64(src[8:pad.BlockSize()])
	if dstLenBits%8 != 0 || dstLenBits/8 > uint64(srcLen-pad.BlockSize()) {
		return nil, errors.New("padding: invalid padding header")
	}
	dstLen := int(dstLenBits / 8)
	padded := src[pad.BlockSize()+dstLen:]
	for _, b := range padded {
		if b != 0 {
			return nil, errors.New("padding: invalid padding bytes")
		}
	}
	return src[pad.BlockSize() : pad.BlockSize()+dstLen], nil
}

// ConstantTimeUnpad removes ISO/IEC 9797-1 Method 3 padding in constant time.
func (pad iso9797M3Padding) ConstantTimeUnpad(src []byte) ([]byte, error) {
	srcLen := len(src)

	// Basic length validation (can be non-constant-time as it's a structural check)
	if srcLen < 2*pad.BlockSize() || srcLen%pad.BlockSize() != 0 {
		return nil, errors.New("padding: invalid src length")
	}

	// Constant-time check: first 8 bytes must be 0x00
	headerOk := 1
	for i := range 8 {
		headerOk &= subtle.ConstantTimeByteEq(src[i], 0x00)
	}

	// Read data length from bytes 8-15 (big-endian, in bits)
	dstLenBits := byteorder.BEUint64(src[8:pad.BlockSize()])
	dstLen64 := dstLenBits >> 3

	// Constant-time validation: the bit length must be a multiple of 8 and
	// 0 <= dstLen <= srcLen - blockSize. Compare as uint64 to avoid int
	// truncation overflow on 32-bit platforms.
	aligned := subtle.ConstantTimeEq(int32(dstLenBits&7), 0)
	validLen := aligned & constantTimeLessOrEqUint64(dstLen64, uint64(srcLen-pad.BlockSize()))

	// Constant-time check: all padding bytes (after data) must be 0x00
	// We must check all possible padding positions to maintain constant time
	paddingOk := 1
	maxPaddingLen := srcLen - pad.BlockSize()

	for i := range maxPaddingLen {
		pos := pad.BlockSize() + i

		// Check if this position is in the padding range (i >= dstLen)
		inPadding := constantTimeLessOrEqUint64(dstLen64, uint64(i))

		// Verify the byte is 0x00
		isZero := subtle.ConstantTimeByteEq(src[pos], 0x00)

		// Update paddingOk only if this position should be padding
		paddingOk &= subtle.ConstantTimeSelect(inPadding, isZero, 1)
	}

	// Combine all validation checks
	if (headerOk & validLen & paddingOk) == 0 {
		return nil, errors.New("padding: invalid padding")
	}

	dstLen := int(dstLen64)
	return src[pad.BlockSize() : pad.BlockSize()+dstLen], nil
}

// constantTimeLessOrEqUint64 returns 1 if a <= b and 0 otherwise, in constant time.
// Both a and b must be less than 1<<63.
func constantTimeLessOrEqUint64(a, b uint64) int {
	// When a <= b, a-b-1 underflows and sets the most significant bit.
	return int((a - b - 1) >> 63)
}
