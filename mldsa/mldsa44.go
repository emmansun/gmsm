// Copyright 2025 Sun Yimin. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

// Package mldsa implements the quantum-resistant digital signature algorithm
// ML-DSA (Module-Lattice-Based Digital Signature Standard) as specified in [NIST FIPS 204].
//
// This implementations referenced OpenSSL's implementation of ML-DSA and part of Golang ML-KEM
// [OpenSSL ML-DSA]: https://github.com/openssl/openssl/blob/master/crypto/ml_dsa
// [Golang ML-KEM]: https://github.com/golang/go/blob/master/src/crypto/internal/fips140/mlkem
//
// [NIST FIPS 204]: https://doi.org/10.6028/NIST.FIPS.204
package mldsa

import (
	"crypto"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/asn1"
	"errors"
	"io"
	"sync"
	"unsafe"
)

const (
	// ML-DSA global constants.
	n           = 256     // # of coefficients in the polynomials
	q           = 8380417 // 2²³ - 2¹³ + 1
	qMinus1Div2 = (q - 1) / 2
	d           = 13 // # of dropped bits from t

	encodingSize10 = n * 10 / 8 // encoding size for bitlen=10
	encodingSize3  = n * 3 / 8  // encoding size for bitlen=3
	encodingSize4  = n * 4 / 8  // encoding size for bitlen=4
	encodingSize6  = n * 6 / 8  // encoding size for bitlen=6
	encodingSize13 = n * 13 / 8 // encoding size for bitlen=13
	encodingSize18 = n * 18 / 8 // encoding size for bitlen=18
	encodingSize20 = n * 20 / 8 // encoding size for bitlen=20

	SeedSize = 32

	gamma2QMinus1Div88 = (q - 1) / 88 // low-order rounding range for ML-DSA-44
	gamma2QMinus1Div32 = (q - 1) / 32 // low-order rounding range for ML-DSA-65 and ML-DSA-87

	gamma1TwoPower17 = 1 << 17 // coefficient range of y for ML-DSA-44
	gamma1TwoPower19 = 1 << 19 // coefficient range of y for ML-DSA-65 and ML-DSA-87

	eta2         = 2 // private key range for ML-DSA-44 and ML-DSA-87
	bitLenOfETA2 = 3
	eta4         = 4 // private key range for ML-DSA-65
	bitLenOfETA4 = 4

	lambda128 = 128 // collision strength of c tilde for ML-DSA-44
	lambda192 = 192 // collision strength of c tilde for ML-DSA-65
	lambda256 = 256 // collision strength of c tilde for ML-DSA-87

	tau39 = 39 // security parameter for ML-DSA-44
	tau49 = 49 // security parameter for ML-DSA-65
	tau60 = 60 // security parameter for ML-DSA-87

	omega80 = 80 // max# of 1 in the hint for ML-DSA-44
	omega55 = 55 // max# of 1 in the hint for ML-DSA-65
	omega75 = 75 // max# of 1 in the hint for ML-DSA-87
)

// ML-DSA-44 parameters.
const (
	k44    = 4
	l44    = 4
	beta44 = eta2 * tau39

	PublicKeySize44  = 32 + 32*k44*10
	PrivateKeySize44 = 32 + 32 + 64 + 32*((k44+l44)*bitLenOfETA2+d*k44)

	sigEncodedLen44 = lambda128/4 + encodingSize18*l44 + omega80 + k44
)

// ML-DSA-65 parameters.
const (
	k65    = 6
	l65    = 5
	beta65 = eta4 * tau49

	PublicKeySize65  = 32 + 32*k65*10
	PrivateKeySize65 = 32 + 32 + 64 + 32*((k65+l65)*bitLenOfETA4+d*k65)

	sigEncodedLen65 = lambda192/4 + encodingSize20*l65 + omega55 + k65
)

// ML-DSA-87 parameters.
const (
	k87    = 8
	l87    = 7
	beta87 = eta2 * tau60

	PublicKeySize87  = 32 + 32*k87*10
	PrivateKeySize87 = 32 + 32 + 64 + 32*((k87+l87)*bitLenOfETA2+d*k87)

	sigEncodedLen87 = lambda256/4 + encodingSize20*l87 + omega75 + k87
)

var _ crypto.Signer = (*PrivateKey44)(nil)
var _ crypto.Signer = (*Key44)(nil)

// A PrivateKey44 is the private key for the ML-DSA-44 signature scheme.
type PrivateKey44 struct {
	rho        [32]byte         // public random seed
	k          [32]byte         // private random seed for signing
	tr         [64]byte         // pre-cached public key Hash, H(pk, 64)
	s1         [l44]ringElement // private secret of size L with short coefficients (-4..4) or (-2..2)
	s2         [k44]ringElement // private secret of size K with short coefficients (-4..4) or (-2..2)
	t0         [k44]ringElement // the Polynomial encoding of the 13 LSB of each coefficient of the uncompressed public key polynomial t. This is saved as part of the private key.
	t1         [k44]ringElement // the Polynomial encoding of the 10 MSB of each coefficient of the uncompressed public key polynomial t. This is saved as part of the public key.
	s1NTTCache [l44]nttElement
	s2NTTCache [k44]nttElement
	t0NTTCache [k44]nttElement
	a          [k44 * l44]nttElement // a is generated and stored in NTT representation
	nttOnce    sync.Once
	t1Once     sync.Once
}

// Public returns the public key corresponding to the private key.
// Although we can derive the public key from the private key,
// but we do NOT need to derive it at most of the time.
func (sk *PrivateKey44) Public() crypto.PublicKey {
	sk.ensureT1()
	return &PublicKey44{
		rho: sk.rho,
		t1:  sk.t1,
		tr:  sk.tr,
		a:   sk.a,
	}
}

func (sk *PrivateKey44) ensureNTT() {
	sk.nttOnce.Do(func() {
		for i := range sk.s1NTTCache {
			nttAssign(&sk.s1NTTCache[i], &sk.s1[i])
		}
		for i := range sk.s2NTTCache {
			nttAssign(&sk.s2NTTCache[i], &sk.s2[i])
		}
		for i := range sk.t0NTTCache {
			nttAssign(&sk.t0NTTCache[i], &sk.t0[i])
		}
	})
}

func (sk *PrivateKey44) ensureT1() {
	sk.ensureNTT()
	sk.t1Once.Do(func() {
		// t = NTT_inv(A' * NTT(s1)) + s2
		s1NTT := &sk.s1NTTCache
		A := &sk.a
		var nttT [k44]nttElement

		for i := range nttT {
			nttMatRowVecMul(&nttT[i], &s1NTT[0], &A[i*l44], l44)
		}
		var t [k44]ringElement
		t1 := &sk.t1
		for i := range nttT {
			inverseNTTAssign(&t[i], &nttT[i])
			polyAddAssign(&t[i], &sk.s2[i])
			// compress t
			for j := range n {
				t1[i][j], _ = power2Round(t[i][j])
			}
		}
	})
}

// A Key44 is the key pair for the ML-DSA-44 signature scheme.
type Key44 struct {
	PrivateKey44
	xi [32]byte // input seed
}

// A PublicKey44 is the public key for the ML-DSA-44 signature scheme.
type PublicKey44 struct {
	rho       [32]byte
	t1        [k44]ringElement
	tr        [64]byte // H(pk, 64), need to further check if public key requires it
	tNTTCache [k44]nttElement
	a         [k44 * l44]nttElement // a is generated and stored in NTT representation
	nttOnce   sync.Once
}

// Public generates and returns the corresponding public key for the given
// Key44 instance.
func (sk *Key44) Public() crypto.PublicKey {
	return &PublicKey44{
		rho: sk.rho,
		t1:  sk.t1,
		tr:  sk.tr,
		a:   sk.a,
	}
}

// Seed returns a byte slice of the secret key's seed value.
func (sk *Key44) Seed() []byte {
	var b [SeedSize]byte
	copy(b[:], sk.xi[:])
	return b[:]
}

func (pk *PublicKey44) Equal(x crypto.PublicKey) bool {
	xx, ok := x.(*PublicKey44)
	if !ok {
		return false
	}
	eq := subtle.ConstantTimeCompare(pk.rho[:], xx.rho[:]) &
		constantTimeEqualRingElementArray(pk.t1[:], xx.t1[:])
	return eq == 1
}

// Bytes converts the PublicKey44 instance into a byte slice.
// See FIPS 204, Algorithm 22, pkEncode()
func (pk *PublicKey44) Bytes() []byte {
	// The actual logic is in a separate function to outline this allocation.
	b := make([]byte, 0, PublicKeySize44)
	return pk.bytes(b)
}

func (pk *PublicKey44) bytes(b []byte) []byte {
	b = append(b, pk.rho[:]...)
	for _, f := range pk.t1 {
		b = simpleBitPack10Bits(b, f)
	}
	return b
}

func (pk *PublicKey44) ensureNTT() {
	pk.nttOnce.Do(func() {
		for i := range k44 {
			for j := range n {
				pk.tNTTCache[i][j] = pk.t1[i][j] << d
			}
			internalNTT((*ringElement)(&pk.tNTTCache[i]))
		}
	})
}

// Bytes converts the PrivateKey44 instance into a byte slice.
// See FIPS 204, Algorithm 24, skEncode()
func (sk *PrivateKey44) Bytes() []byte {
	b := make([]byte, 0, PrivateKeySize44)
	return sk.bytes(b)
}

func (sk *PrivateKey44) bytes(b []byte) []byte {
	b = append(b, sk.rho[:]...)
	b = append(b, sk.k[:]...)
	b = append(b, sk.tr[:]...)
	for _, f := range sk.s1 {
		b = bitPackSigned2(b, f)
	}
	for _, f := range sk.s2 {
		b = bitPackSigned2(b, f)
	}
	for _, f := range sk.t0 {
		b = bitPackSigned4096(b, f)
	}
	return b
}

// Equal reports whether sk and x are the same private key. x can be a
// *PrivateKey44 or a *Key44; Key44 inherits this method by embedding.
func (sk *PrivateKey44) Equal(x any) bool {
	var xx *PrivateKey44
	switch k := x.(type) {
	case *PrivateKey44:
		xx = k
	case *Key44:
		xx = &k.PrivateKey44
	default:
		return false
	}
	eq := subtle.ConstantTimeCompare(sk.rho[:], xx.rho[:]) &
		subtle.ConstantTimeCompare(sk.k[:], xx.k[:]) &
		subtle.ConstantTimeCompare(sk.tr[:], xx.tr[:]) &
		constantTimeEqualRingElementArray(sk.s1[:], xx.s1[:]) &
		constantTimeEqualRingElementArray(sk.s2[:], xx.s2[:]) &
		constantTimeEqualRingElementArray(sk.t0[:], xx.t0[:])
	return eq == 1
}

// GenerateKey44 generates a new Key44 (ML-DSA-44) using the provided random source.
func GenerateKey44(rand io.Reader) (*Key44, error) {
	// The actual logic is in a separate function to outline this allocation.
	sk := &Key44{}
	return generateKey44(sk, rand)
}

func generateKey44(sk *Key44, rand io.Reader) (*Key44, error) {
	// Generate a random seed.
	var seed [SeedSize]byte
	if _, err := io.ReadFull(rand, seed[:]); err != nil {
		return nil, err
	}
	dsaKeyGen44(sk, &seed)
	return sk, nil
}

// NewKey44 creates a new instance of Key44 using the provided seed.
func NewKey44(seed []byte) (*Key44, error) {
	// The actual logic is in a separate function to outline this allocation.
	sk := &Key44{}
	return newPrivateKey44FromSeed(sk, seed)
}

func newPrivateKey44FromSeed(sk *Key44, seed []byte) (*Key44, error) {
	if len(seed) != SeedSize {
		return nil, errors.New("mldsa: invalid seed length")
	}
	xi := (*[32]byte)(seed)
	dsaKeyGen44(sk, xi)
	return sk, nil
}

func dsaKeyGen44(sk *Key44, xi *[32]byte) {
	sk.xi = *xi
	H := sha3.NewSHAKE256()
	H.Write(xi[:])
	H.Write([]byte{k44, l44})
	var K [128]byte
	H.Read(K[:])
	rho, rho1 := K[:32], K[32:96]
	k := K[96:]

	sk.rho = [32]byte(rho)
	sk.k = [32]byte(k)

	s1 := &sk.s1
	s2 := &sk.s2
	// Algorithm 33, ExpandS
	for s := range byte(l44) {
		s1[s] = rejBoundedPoly(H, rho1, eta2, 0, s)
	}
	for r := range byte(k44) {
		s2[r] = rejBoundedPoly(H, rho1, eta2, 0, r+l44)
	}

	// Using rho generate A' = A in NTT form
	A := &sk.a
	// Algorithm 32, ExpandA — batch 4 elements at a time using rejNTTPolyx4
	{
		total := k44 * l44
		idx := 0
		for ; idx+4 <= total; idx += 4 {
			var indices [4][2]byte
			for b := range 4 {
				elem := idx + b
				indices[b] = [2]byte{byte(elem % l44), byte(elem / l44)}
			}
			res := rejNTTPolyx4(rho, indices)
			A[idx], A[idx+1], A[idx+2], A[idx+3] = res[0], res[1], res[2], res[3]
		}
		if idx < total {
			G128 := sha3.NewSHAKE128()
			for ; idx < total; idx++ {
				A[idx] = rejNTTPoly(G128, rho, byte(idx%l44), byte(idx/l44))
			}
		}
	}

	// t = NTT_inv(A' * NTT(s1)) + s2
	var s1NTT [l44]nttElement
	var nttT [k44]nttElement
	for i := range s1 {
		nttAssign(&s1NTT[i], &s1[i])
	}
	for i := range nttT {
		nttMatRowVecMul(&nttT[i], &s1NTT[0], &A[i*l44], l44)
	}
	var t [k44]ringElement
	t0 := &sk.t0
	t1 := &sk.t1
	for i := range nttT {
		inverseNTTAssign(&t[i], &nttT[i])
		polyAddAssign(&t[i], &s2[i])
		// compress t
		for j := range n {
			t1[i][j], t0[i][j] = power2Round(t[i][j])
		}
	}
	H.Reset()
	H.Write(sk.rho[:])
	var ekBuf [encodingSize10]byte
	for _, f := range sk.t1 {
		packed := simpleBitPack10Bits(ekBuf[:0], f)
		H.Write(packed)
	}
	H.Read(sk.tr[:])
}

// NewPublicKey44 decode an public key from its encoded form.
// See FIPS 204, Algorithm 23 pkDecode()
func NewPublicKey44(b []byte) (*PublicKey44, error) {
	// The actual logic is in a separate function to outline this allocation.
	pk := &PublicKey44{}
	return parsePublicKey44(pk, b)
}

// See FIPS 204, Algorithm 23 pkDecode()
func parsePublicKey44(pk *PublicKey44, b []byte) (*PublicKey44, error) {
	if len(b) != PublicKeySize44 {
		return nil, errors.New("mldsa: invalid public key length")
	}

	H := sha3.NewSHAKE256()
	H.Write(b)
	H.Read(pk.tr[:])

	copy(pk.rho[:], b[:32])
	b = b[32:]
	for i := range k44 {
		simpleBitUnpack10Bits(b, &pk.t1[i])
		b = b[encodingSize10:]
	}

	A := &pk.a
	rho := pk.rho[:]
	// Algorithm 32, ExpandA — batch 4 elements at a time using rejNTTPolyx4
	{
		total := k44 * l44
		idx := 0
		for ; idx+4 <= total; idx += 4 {
			var indices [4][2]byte
			for b := range 4 {
				elem := idx + b
				indices[b] = [2]byte{byte(elem % l44), byte(elem / l44)}
			}
			res := rejNTTPolyx4(rho, indices)
			A[idx], A[idx+1], A[idx+2], A[idx+3] = res[0], res[1], res[2], res[3]
		}
		if idx < total {
			G128 := sha3.NewSHAKE128()
			for ; idx < total; idx++ {
				A[idx] = rejNTTPoly(G128, rho, byte(idx%l44), byte(idx/l44))
			}
		}
	}
	return pk, nil
}

// NewPrivateKey44 decode an private key from its encoded form.
// See FIPS 204, Algorithm 25 skDecode()
func NewPrivateKey44(b []byte) (*PrivateKey44, error) {
	// The actual logic is in a separate function to outline this allocation.
	sk := &PrivateKey44{}
	return parsePrivateKey44(sk, b)
}

// See FIPS 204, Algorithm 25 skDecode()
// Decode a private key from its encoded form.
func parsePrivateKey44(sk *PrivateKey44, b []byte) (*PrivateKey44, error) {
	if len(b) != PrivateKeySize44 {
		return nil, errors.New("mldsa: invalid private key length")
	}
	copy(sk.rho[:], b[:32])
	copy(sk.k[:], b[32:64])
	copy(sk.tr[:], b[64:128])
	b = b[128:]
	for i := range l44 {
		f, err := bitUnpackSigned2(b)
		if err != nil {
			return nil, err
		}
		sk.s1[i] = f
		b = b[encodingSize3:]
	}
	for i := range k44 {
		f, err := bitUnpackSigned2(b)
		if err != nil {
			return nil, err
		}
		sk.s2[i] = f
		b = b[encodingSize3:]
	}
	for i := range k44 {
		bitUnpackSigned4096(b, &sk.t0[i])
		b = b[encodingSize13:]
	}
	A := &sk.a
	rho := sk.rho[:]
	// Algorithm 32, ExpandA — batch 4 elements at a time using rejNTTPolyx4
	{
		total := k44 * l44
		idx := 0
		for ; idx+4 <= total; idx += 4 {
			var indices [4][2]byte
			for b := range 4 {
				elem := idx + b
				indices[b] = [2]byte{byte(elem % l44), byte(elem / l44)}
			}
			res := rejNTTPolyx4(rho, indices)
			A[idx], A[idx+1], A[idx+2], A[idx+3] = res[0], res[1], res[2], res[3]
		}
		if idx < total {
			G128 := sha3.NewSHAKE128()
			for ; idx < total; idx++ {
				A[idx] = rejNTTPoly(G128, rho, byte(idx%l44), byte(idx/l44))
			}
		}
	}
	return sk, nil
}

// Sign signs the provided digest using the private key. It is a wrapper around SignMessage.
// It satisfies the crypto.Signer interface.
func (sk *PrivateKey44) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return sk.SignMessage(rand, digest, opts)
}

// SignMessage signs a message with the private key.
// It satisfies the crypto.MessageSigner interface.
//
// The function supports pre-hashing the message by providing a hash OID in the options.
// Context data can also be provided, but is limited to 255 bytes.
//
// The message may be empty: FIPS 204 places no lower bound on its length.
func (sk *PrivateKey44) SignMessage(rand io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	var (
		context   []byte
		hashOID   asn1.ObjectIdentifier
		indicator byte = 0
	)
	if opts, ok := opts.(*Options); ok {
		context = opts.Context
		hashOID = opts.PrehashOID
	}
	if len(hashOID) != 0 {
		var err error
		if message, err = preHash(hashOID, message); err != nil {
			return nil, err
		}
		indicator = 1
	}
	if len(context) > 255 {
		return nil, errors.New("mldsa: context too long")
	}
	var seed [SeedSize]byte
	if _, err := io.ReadFull(rand, seed[:]); err != nil {
		return nil, err
	}
	H := sha3.NewSHAKE256()
	H.Write(sk.tr[:])
	H.Write([]byte{indicator, byte(len(context))})
	if len(context) > 0 {
		H.Write(context)
	}
	H.Write(message)
	var mu [64]byte
	H.Read(mu[:])

	return sk.signInternal(seed[:], mu[:])
}

// See FIPS 204, Algorithm 7 ML-DSA.Sign_internal()
func (sk *PrivateKey44) signInternal(seed, mu []byte) ([]byte, error) {
	var rho2 [64 + 2]byte
	H := sha3.NewSHAKE256()
	H.Write(sk.k[:])
	H.Write(seed[:])
	H.Write(mu[:])
	H.Read(rho2[:64])
	A := &sk.a

	sk.ensureNTT()
	zNormThreshold := int(gamma1TwoPower17 - beta44)
	r0NormThreshold := int(gamma2QMinus1Div88 - beta44)

	// rejection sampling loop
	for kappa := 0; ; kappa += l44 {
		// expand mask and compute y in NTT form
		var (
			y    [l44]ringElement
			yNTT [l44]nttElement
		)
		for i := range l44 {
			index := kappa + i
			rho2[64] = byte(index)
			rho2[65] = byte(index >> 8)
			expandMaskInto(&y[i], rho2[:], gamma1TwoPower17)
			nttAssign(&yNTT[i], &y[i])
		}
		// compute w and absorb packed HighBits(w) into the commitment hash input
		var (
			cTilde    [lambda128 / 4]byte
			w1Encoded [encodingSize6]byte
			wNTT      [k44]nttElement
		)
		w := unsafe.Slice((*ringElement)(unsafe.Pointer(&wNTT[0])), k44)
		H.Reset()
		H.Write(mu[:])
		for i := range k44 {
			nttMatRowVecMul(&wNTT[i], &yNTT[0], &A[i*l44], l44)
			internalInverseNTT(&wNTT[i])
			simpleBitPack6BitsHighBits(w1Encoded[:], &w[i], gamma2QMinus1Div88)
			H.Write(w1Encoded[:])
		}
		// commitment hash
		H.Read(cTilde[:])
		// verifier's challenge
		var c ringElement
		sampleInBallInto(&c, cTilde[:], tau39)
		var cNTT nttElement
		nttAssign(&cNTT, &c)

		var (
			z  [l44]ringElement
			r0 [k44][n]int32
		)
		// compute z = <<cs1>> + y
		for i := range l44 {
			nttMul((*nttElement)(&z[i]), &cNTT, &sk.s1NTTCache[i])
			internalInverseNTT((*nttElement)(&z[i]))
			polyAddAssign(&z[i], &y[i])
		}

		zNorm := vectorInfinityNorm(z[:], 0)

		// if zNorm >= gamma1 - beta, then continue
		if subtle.ConstantTimeLessOrEq(zNormThreshold, zNorm) == 1 {
			continue
		}

		var (
			ct0 [k44]ringElement
			cs2 [k44]ringElement
		)
		r0Norm := 0
		// compute cs2 and r0 = LowBits(w - <<cs2>>)
		for i := range k44 {
			nttMul((*nttElement)(&cs2[i]), &cNTT, &sk.s2NTTCache[i])
			internalInverseNTT((*nttElement)(&cs2[i]))
			decomposeSubToR0(&r0[i], &w[i], &cs2[i], gamma2QMinus1Div88)
			r0Norm = polyInfinityNormSigned(&r0[i], r0Norm)
		}

		// if r0Norm >= gamma2 - beta, then continue
		if subtle.ConstantTimeLessOrEq(r0NormThreshold, r0Norm) == 1 {
			continue
		}

		ct0Norm := 0
		for i := range k44 {
			nttMul((*nttElement)(&ct0[i]), &cNTT, &sk.t0NTTCache[i])
			internalInverseNTT((*nttElement)(&ct0[i]))
			ct0Norm = polyInfinityNorm(&ct0[i], ct0Norm)
		}

		// if ct0Norm >= gamma2, then continue
		if subtle.ConstantTimeLessOrEq(gamma2QMinus1Div88, ct0Norm) == 1 {
			continue
		}
		// make hint
		var hints [k44]ringElement
		vectorMakeHint(ct0[:], cs2[:], w[:], hints[:], gamma2QMinus1Div88)
		// if the number of 1 in the hint is greater than omega, then continue
		if subtle.ConstantTimeLessOrEq(int(omega80+1), vectorCountOnes(hints[:])) == 1 {
			continue
		}
		// signature encoding
		sig := make([]byte, 0, sigEncodedLen44)
		sig = append(sig, cTilde[:]...)
		for i := range l44 {
			sig = bitPackSignedTwoPower17(sig, &z[i])
		}
		return hintBitPack(sig, hints[:], omega80), nil
	}
}

// VerifyWithOptions verifies a signature against a message using the public key with additional options.
func (pk *PublicKey44) VerifyWithOptions(sig []byte, message []byte, opts crypto.SignerOpts) bool {
	var (
		context   []byte
		hashOID   asn1.ObjectIdentifier
		indicator byte = 0
	)
	if opts, ok := opts.(*Options); ok {
		context = opts.Context
		hashOID = opts.PrehashOID
	}
	if len(hashOID) != 0 {
		var err error
		if message, err = preHash(hashOID, message); err != nil {
			return false
		}
		indicator = 1
	}

	if len(context) > 255 {
		return false
	}
	if len(sig) != sigEncodedLen44 {
		return false
	}
	H := sha3.NewSHAKE256()
	H.Write(pk.tr[:])
	H.Write([]byte{indicator, byte(len(context))})
	if len(context) > 0 {
		H.Write(context)
	}
	H.Write(message)
	var mu [64]byte
	H.Read(mu[:])

	return pk.verifyInternal(sig, mu[:])
}

// See FIPS 204, Algorithm 8 ML-DSA.Verify_internal()
func (pk *PublicKey44) verifyInternal(sig, mu []byte) bool {
	// Decode the signature
	cTilde := sig[:lambda128/4]
	sig = sig[lambda128/4:]

	var zNTT [l44]nttElement
	zNorm := 0
	for i := range l44 {
		zPoly := (*ringElement)(&zNTT[i])
		bitUnpackSignedTwoPower17(sig, zPoly)
		zNorm = polyInfinityNorm(zPoly, zNorm)
		internalNTT(zPoly)
		sig = sig[encodingSize18:]
	}
	// Early check: if zNorm >= gamma1 - beta, reject
	if subtle.ConstantTimeLessOrEq(int(gamma1TwoPower17-beta44), zNorm) == 1 {
		return false
	}

	var hints [k44]ringElement
	if !hintBitUnpack(sig, hints[:], omega80) {
		return false
	}
	// verifier's challenge
	var c ringElement
	sampleInBallInto(&c, cTilde[:], tau39)
	var cNTT nttElement
	nttAssign(&cNTT, &c)

	pk.ensureNTT()
	H := sha3.NewSHAKE256()
	H.Write(mu[:])
	var (
		w1        ringElement
		w1Encoded [encodingSize6]byte
	)
	for i := range k44 {
		var wApprox nttElement
		nttMatRowVecMul(&wApprox, &zNTT[0], &pk.a[i*l44], l44)
		var product nttElement
		nttMul(&product, &pk.tNTTCache[i], &cNTT)
		polySubAssign((*ringElement)(&wApprox), (*ringElement)(&product))
		internalInverseNTT(&wApprox)
		useHintPoly(&w1, &hints[i], (*ringElement)(&wApprox), gamma2QMinus1Div88)
		H.Write(simpleBitPack6Bits(w1Encoded[:0], &w1))
	}
	var cTilde1 [lambda128 / 4]byte
	H.Read(cTilde1[:])
	return subtle.ConstantTimeCompare(cTilde, cTilde1[:]) == 1
}
