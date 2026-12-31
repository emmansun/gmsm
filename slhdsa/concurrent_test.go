// Copyright 2025 Sun Yimin. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

package slhdsa

import (
	"bytes"
	"crypto/rand"
	"sync"
	"testing"
)

func TestConcurrentVerify(t *testing.T) {
	const (
		workers    = 4
		iterations = 8
	)
	message := []byte("concurrent slh-dsa verification")
	for _, tc := range []struct {
		name   string
		params *params
	}{
		{"SLH-DSA-SHA2-128f", &SLHDSA128FastSHA2},
		{"SLH-DSA-SHA2-192f", &SLHDSA192FastSHA2},
		{"SLH-DSA-SHAKE-128f", &SLHDSA128FastSHAKE},
		{"SLH-DSA-SM3-128f", &SLHDSA128FastSM3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sk, err := GenerateKey(rand.Reader, tc.params)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := sk.SignMessage(rand.Reader, message, nil)
			if err != nil {
				t.Fatal(err)
			}
			pk := sk.Public().(*PublicKey)

			var wg sync.WaitGroup
			for range workers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for range iterations {
						if !pk.VerifyWithOptions(sig, message, nil) {
							t.Error("VerifyWithOptions returned false for a valid signature")
							return
						}
					}
				}()
			}
			wg.Wait()
		})
	}
}

func TestConcurrentHedgedSign(t *testing.T) {
	const (
		workers    = 2
		iterations = 2
	)
	message := []byte("concurrent hedged slh-dsa signing")
	for _, tc := range []struct {
		name   string
		params *params
	}{
		{"SLH-DSA-SHA2-128f", &SLHDSA128FastSHA2},
		{"SLH-DSA-SHA2-192f", &SLHDSA192FastSHA2},
		{"SLH-DSA-SHAKE-128f", &SLHDSA128FastSHAKE},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sk, err := GenerateKey(rand.Reader, tc.params)
			if err != nil {
				t.Fatal(err)
			}
			pk := sk.Public().(*PublicKey)
			opts := &Options{AddRand: bytes.Repeat([]byte{0x42}, int(tc.params.n))}
			want, err := sk.SignMessage(rand.Reader, message, opts)
			if err != nil {
				t.Fatal(err)
			}

			var wg sync.WaitGroup
			for range workers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for range iterations {
						sig, err := sk.SignMessage(rand.Reader, message, opts)
						if err != nil {
							t.Errorf("hedged SignMessage failed: %v", err)
							return
						}
						if !bytes.Equal(sig, want) {
							t.Error("concurrent hedged SignMessage returned a different signature")
							return
						}
						if !pk.VerifyWithOptions(sig, message, nil) {
							t.Error("VerifyWithOptions rejected a valid hedged signature")
							return
						}
					}
				}()
			}
			wg.Wait()
		})
	}
}

func TestConcurrentSignAndVerify(t *testing.T) {
	const (
		workers    = 2
		iterations = 2
	)
	message := []byte("concurrent slh-dsa signing")
	for _, tc := range []struct {
		name   string
		params *params
	}{
		{"SLH-DSA-SHA2-128f", &SLHDSA128FastSHA2},
		{"SLH-DSA-SHA2-192f", &SLHDSA192FastSHA2},
		{"SLH-DSA-SHAKE-128f", &SLHDSA128FastSHAKE},
		{"SLH-DSA-SM3-128f", &SLHDSA128FastSM3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sk, err := GenerateKey(rand.Reader, tc.params)
			if err != nil {
				t.Fatal(err)
			}
			pk := sk.Public().(*PublicKey)
			// Deterministic signing (AddRand nil) must return the same signature in every goroutine.
			want, err := sk.SignMessage(rand.Reader, message, nil)
			if err != nil {
				t.Fatal(err)
			}

			var wg sync.WaitGroup
			for range workers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for range iterations {
						sig, err := sk.SignMessage(rand.Reader, message, nil)
						if err != nil {
							t.Errorf("SignMessage failed: %v", err)
							return
						}
						if !bytes.Equal(sig, want) {
							t.Error("concurrent SignMessage returned a different signature")
							return
						}
					}
				}()
				wg.Add(1)
				go func() {
					defer wg.Done()
					for range iterations {
						if !pk.VerifyWithOptions(want, message, nil) {
							t.Error("VerifyWithOptions returned false during concurrent signing")
							return
						}
					}
				}()
			}
			wg.Wait()
		})
	}
}
