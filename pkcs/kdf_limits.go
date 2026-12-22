package pkcs

import (
	"errors"
	"fmt"
	"sync/atomic"
)

// Default resource limits for key derivation parameters decoded from
// untrusted input, such as encrypted PKCS #8 private keys.
const (
	// DefaultMaxKDFIterations is the default maximum iteration count accepted
	// for PBES1 and PBKDF2 key derivation. The default rejects excessive
	// iteration counts while still accepting typical legacy files.
	DefaultMaxKDFIterations = 2_000_000
	// DefaultMaxScryptMemory is the default maximum memory, in bytes, that
	// scrypt key derivation may request. The estimate is 128*r*(N+p+2),
	// covering the v (128*N*r), b (128*p*r) and xy (256*r) buffers allocated
	// by RFC 7914 scrypt.
	DefaultMaxScryptMemory = 256 << 20
	// DefaultMaxScryptWork is the default maximum scrypt CPU work factor,
	// calculated as N*r*p. It bounds the total work independently of memory
	// so that a large p with a small r cannot exhaust CPU within the memory
	// limit. The RFC 7914 test vector (N=2^20, r=8, p=1) has work 2^23.
	DefaultMaxScryptWork = 1 << 23
)

var (
	// ErrKDFParametersOutOfRange is returned when key derivation parameters from
	// untrusted input are invalid or exceed the configured resource limits.
	ErrKDFParametersOutOfRange = errors.New("pkcs: KDF parameters out of range")
	// ErrInvalidKDFLimits is returned by SetKDFLimits when any limit is not positive.
	ErrInvalidKDFLimits = errors.New("pkcs: invalid KDF limits: MaxIterations, MaxScryptMemory and MaxScryptWork must be positive")

	errScryptMemoryLimit = errors.New("scrypt parameters require too much memory")
	errScryptWorkLimit   = errors.New("scrypt work factor N*r*p exceeds limit")
)

// KDFLimits bounds the resource consumption that attacker-controlled key
// derivation parameters may cause during decryption. The limits are enforced
// when deriving keys from decoded parameters; encryption options such as
// PBKDF2Opts and ScryptOpts are not checked, so lowering the limits below the
// parameters used for encryption can make existing files undecryptable.
type KDFLimits struct {
	// MaxIterations is the maximum accepted iteration count for PBES1 and
	// PBKDF2. It must be positive.
	MaxIterations int
	// MaxScryptMemory is the maximum accepted estimated scrypt memory usage
	// in bytes, calculated as 128*r*(N+p+2). It must be positive.
	MaxScryptMemory uint64
	// MaxScryptWork is the maximum accepted scrypt CPU work factor, calculated
	// as N*r*p. It must be positive.
	MaxScryptWork uint64
}

var currentKDFLimits atomic.Pointer[KDFLimits]

func init() {
	limits := KDFLimits{
		MaxIterations:   DefaultMaxKDFIterations,
		MaxScryptMemory: DefaultMaxScryptMemory,
		MaxScryptWork:   DefaultMaxScryptWork,
	}
	currentKDFLimits.Store(&limits)
}

// SetKDFLimits replaces the limits applied when decrypting data with PBES1,
// PBES2, PBKDF2 or scrypt parameters decoded from untrusted input. All limits
// must be positive; otherwise SetKDFLimits returns an error and leaves the
// current limits unchanged. SetKDFLimits is safe for concurrent use.
func SetKDFLimits(limits KDFLimits) error {
	if limits.MaxIterations <= 0 || limits.MaxScryptMemory == 0 || limits.MaxScryptWork == 0 {
		return ErrInvalidKDFLimits
	}
	currentKDFLimits.Store(&limits)
	return nil
}

// GetKDFLimits returns the limits currently applied to key derivation
// parameters decoded from untrusted input.
func GetKDFLimits() KDFLimits {
	return *currentKDFLimits.Load()
}

func validateIterationCount(iteration int) error {
	limits := GetKDFLimits()
	if iteration < 1 {
		return fmt.Errorf("%w: iteration count %d must be at least 1", ErrKDFParametersOutOfRange, iteration)
	}
	if iteration > limits.MaxIterations {
		return fmt.Errorf("%w: iteration count %d exceeds maximum %d", ErrKDFParametersOutOfRange, iteration, limits.MaxIterations)
	}
	return nil
}

func validateScryptParams(n, r, p int) error {
	if n <= 1 || n&(n-1) != 0 {
		return fmt.Errorf("%w: scrypt N must be greater than 1 and a power of 2", ErrKDFParametersOutOfRange)
	}
	if r <= 0 || p <= 0 {
		return fmt.Errorf("%w: scrypt r and p must be positive", ErrKDFParametersOutOfRange)
	}
	limits := GetKDFLimits()
	maxMemory := limits.MaxScryptMemory
	// Estimated peak memory is v (128*N*r) + b (128*p*r) + xy (256*r)
	// = 128*r*(N+p+2) bytes. The checks below avoid integer overflow and
	// reject oversized parameters before scrypt allocates any memory.
	rn := uint64(r)
	if rn > maxMemory/128 {
		return fmt.Errorf("%w: %w (limit %d bytes)", ErrKDFParametersOutOfRange, errScryptMemoryLimit, maxMemory)
	}
	maxSum := maxMemory / 128 / rn // maximum allowed N+p+2
	un, up := uint64(n), uint64(p)
	if up+2 > maxSum || un > maxSum-up-2 {
		return fmt.Errorf("%w: %w (limit %d bytes)", ErrKDFParametersOutOfRange, errScryptMemoryLimit, maxMemory)
	}
	// CPU work is proportional to N*r*p. Bound it separately because memory
	// only grows with r*(N+p), so a large p with a small r can stay within the
	// memory budget while consuming excessive CPU time.
	maxWork := limits.MaxScryptWork
	if un > maxWork/up || un*up > maxWork/rn {
		return fmt.Errorf("%w: %w (limit %d)", ErrKDFParametersOutOfRange, errScryptWorkLimit, maxWork)
	}
	return nil
}
