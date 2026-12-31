// Copyright 2025 Sun Yimin. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

package slhdsa

import (
	"crypto/hmac"
	"crypto/sha3"
	"hash"
)

// hashContext holds the mutable hash state for a single key generation,
// signing, or verification operation. A fresh context is created per top-level
// operation so that keys remain immutable and safe for concurrent use.
type hashContext struct {
	md    hash.Hash
	mdBig hash.Hash
	shake *sha3.SHAKE
}

func newHashContext(p *params) *hashContext {
	if p.isShake {
		return &hashContext{shake: sha3.NewSHAKE256()}
	}
	return &hashContext{
		md:    p.mdFactory(),
		mdBig: p.mdBigFactory(),
	}
}

// hashOperations defines the interface for hash function operations used in SLH-DSA.
// It provides different implementations for SHAKE-based and traditional hash-based variants.
type hashOperations interface {
	// f computes the tweakable hash function F used in WOTS+ chain computation
	f(hc *hashContext, pk *PublicKey, address adrsOperations, m1, out []byte)
	// h computes the tweakable hash function H used in tree node hashing
	h(hc *hashContext, pk *PublicKey, address adrsOperations, m1, m2, out []byte)
	// t computes the tweakable hash function T used in WOTS+ public key compression
	t(hc *hashContext, pk *PublicKey, address adrsOperations, ml, out []byte)
	// hMsg computes the message digest for signature generation and verification
	hMsg(hc *hashContext, pk *PublicKey, R, mPrefix, M, out []byte)
	// prf computes the pseudorandom function for generating secret values
	prf(hc *hashContext, sk *PrivateKey, address adrsOperations, out []byte)
	// prfMsg computes the pseudorandom function for message randomization
	prfMsg(hc *hashContext, sk *PrivateKey, optRand, mPrefix, m, out []byte)
}

// shakeOperations implements hashOperations using SHAKE256 extendable-output function.
// This is used for SLH-DSA-SHAKE variants.
type shakeOperations struct{}

func (shakeOperations) f(hc *hashContext, pk *PublicKey, address adrsOperations, m1, out []byte) {
	hc.shake.Reset()
	hc.shake.Write(pk.seed[:pk.params.n])
	hc.shake.Write(address.bytes())
	hc.shake.Write(m1[:pk.params.n])
	hc.shake.Read(out[:pk.params.n])
}

func (shakeOperations) h(hc *hashContext, pk *PublicKey, address adrsOperations, m1, m2, out []byte) {
	hc.shake.Reset()
	hc.shake.Write(pk.seed[:pk.params.n])
	hc.shake.Write(address.bytes())
	hc.shake.Write(m1[:pk.params.n])
	hc.shake.Write(m2[:pk.params.n])
	hc.shake.Read(out[:pk.params.n])
}

func (shakeOperations) t(hc *hashContext, pk *PublicKey, address adrsOperations, ml, out []byte) {
	hc.shake.Reset()
	hc.shake.Write(pk.seed[:pk.params.n])
	hc.shake.Write(address.bytes())
	hc.shake.Write(ml)
	hc.shake.Read(out[:pk.params.n])
}

func (shakeOperations) hMsg(hc *hashContext, pk *PublicKey, R, mPrefix, M, out []byte) {
	hc.shake.Reset()
	hc.shake.Write(R[:pk.params.n])
	hc.shake.Write(pk.seed[:pk.params.n])
	hc.shake.Write(pk.root[:pk.params.n])
	hc.shake.Write(mPrefix)
	hc.shake.Write(M)
	hc.shake.Read(out[:pk.params.m])
}

func (shakeOperations) prf(hc *hashContext, sk *PrivateKey, address adrsOperations, out []byte) {
	hc.shake.Reset()
	hc.shake.Write(sk.PublicKey.seed[:sk.params.n])
	hc.shake.Write(address.bytes())
	hc.shake.Write(sk.seed[:sk.params.n])
	hc.shake.Read(out[:sk.params.n])
}

func (shakeOperations) prfMsg(hc *hashContext, sk *PrivateKey, optRand, mPrefix, m, out []byte) {
	hc.shake.Reset()
	hc.shake.Write(sk.prf[:sk.params.n])
	hc.shake.Write(optRand)
	hc.shake.Write(mPrefix)
	hc.shake.Write(m)
	hc.shake.Read(out[:sk.params.n])
}

// traditionalHashOperations implements hashOperations using traditional hash functions
// (SHA-2 or SM3). This is used for SLH-DSA-SHA2 and SLH-DSA-SM3 variants.
type traditionalHashOperations struct{}

func (traditionalHashOperations) f(hc *hashContext, pk *PublicKey, address adrsOperations, m1, out []byte) {
	var zeros [64]byte
	hc.md.Reset()
	hc.md.Write(pk.seed[:pk.params.n])
	hc.md.Write(zeros[:64-pk.params.n])
	hc.md.Write(address.bytes())
	hc.md.Write(m1[:pk.params.n])
	hc.md.Sum(zeros[:0])
	copy(out, zeros[:pk.params.n])
}

func (traditionalHashOperations) h(hc *hashContext, pk *PublicKey, address adrsOperations, m1, m2, out []byte) {
	var zeros [128]byte
	hc.mdBig.Reset()
	hc.mdBig.Write(pk.seed[:pk.params.n])
	hc.mdBig.Write(zeros[:uint32(hc.mdBig.BlockSize())-pk.params.n])
	hc.mdBig.Write(address.bytes())
	hc.mdBig.Write(m1[:pk.params.n])
	hc.mdBig.Write(m2[:pk.params.n])
	hc.mdBig.Sum(zeros[:0])
	copy(out, zeros[:pk.params.n])
}

func (traditionalHashOperations) t(hc *hashContext, pk *PublicKey, address adrsOperations, ml, out []byte) {
	var zeros [128]byte
	hc.mdBig.Reset()
	hc.mdBig.Write(pk.seed[:pk.params.n])
	hc.mdBig.Write(zeros[:uint32(hc.mdBig.BlockSize())-pk.params.n])
	hc.mdBig.Write(address.bytes())
	hc.mdBig.Write(ml)
	hc.mdBig.Sum(zeros[:0])
	copy(out, zeros[:pk.params.n])
}

// prfMsg creates a fresh HMAC instance on every call, so it does not use hc.
func (traditionalHashOperations) prfMsg(_ *hashContext, sk *PrivateKey, optRand, mPrefix, m, out []byte) {
	var buf [128]byte
	mac := hmac.New(sk.params.mdBigFactory, sk.prf[:sk.params.n])
	mac.Write(optRand)
	mac.Write(mPrefix)
	mac.Write(m)
	mac.Sum(buf[:0])
	copy(out, buf[:sk.params.n])
}

func (traditionalHashOperations) prf(hc *hashContext, sk *PrivateKey, address adrsOperations, out []byte) {
	var zeros [128]byte
	hc.md.Reset()
	hc.md.Write(sk.PublicKey.seed[:sk.params.n])
	hc.md.Write(zeros[:64-sk.params.n])
	hc.md.Write(address.bytes())
	hc.md.Write(sk.seed[:sk.params.n])
	hc.md.Sum(zeros[:0])
	copy(out, zeros[:sk.params.n])
}

func (traditionalHashOperations) hMsg(hc *hashContext, pk *PublicKey, R, mPrefix, M, out []byte) {
	var buf [128]byte
	hc.mdBig.Reset()
	hc.mdBig.Write(R[:pk.params.n])
	hc.mdBig.Write(pk.seed[:pk.params.n])
	hc.mdBig.Write(pk.root[:pk.params.n])
	hc.mdBig.Write(mPrefix)
	hc.mdBig.Write(M)
	hc.mdBig.Sum(buf[:0])
	mgf1([][]byte{R[:pk.params.n], pk.seed[:pk.params.n], buf[:hc.mdBig.Size()]}, hc.mdBig, out[:pk.params.m])
}

func mgf1(seeds [][]byte, h hash.Hash, out []byte) {
	var counter uint32
	var buff [128]byte
	size := h.Size()
	maskLen := len(out)
	for i := 0; i < maskLen; i += size {
		h.Reset()
		for _, seed := range seeds {
			h.Write(seed)
		}
		h.Write([]byte{byte(counter >> 24), byte(counter >> 16), byte(counter >> 8), byte(counter)})
		h.Sum(buff[:0])
		copy(out[i:], buff[:size])
		counter++
	}
}
