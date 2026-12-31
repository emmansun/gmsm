// Copyright 2025 Sun Yimin. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

package smx509

import (
	"crypto/rand"
	"crypto/x509/pkix"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/emmansun/gmsm/slhdsa"
)

func TestConcurrentSLHDSACertificateVerification(t *testing.T) {
	for _, name := range []string{
		"SLH-DSA-SHA2-128f",
		"SLH-DSA-SHAKE-128f",
	} {
		t.Run(name, func(t *testing.T) {
			params, ok := slhdsa.GetParameterSet(name)
			if !ok {
				t.Fatal("unknown parameter set")
			}
			priv, err := slhdsa.GenerateKey(rand.Reader, params)
			if err != nil {
				t.Fatal(err)
			}
			serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
			if err != nil {
				t.Fatal(err)
			}
			template := &Certificate{
				SerialNumber: serialNumber,
				Subject: pkix.Name{
					Organization: []string{"IETF"},
					CommonName:   "Test SLH-DSA Root CA",
				},
				NotBefore:             time.Now().Add(-1 * time.Hour),
				NotAfter:              time.Now().Add(365 * 24 * time.Hour),
				KeyUsage:              KeyUsageDigitalSignature | KeyUsageCertSign | KeyUsageCRLSign,
				BasicConstraintsValid: true,
				IsCA:                  true,
			}
			certDER, err := CreateCertificate(rand.Reader, template, template, priv.Public(), priv)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := ParseCertificate(certDER)
			if err != nil {
				t.Fatal(err)
			}
			if err := cert.CheckSignatureFrom(cert); err != nil {
				t.Fatalf("failed to verify self-signed certificate: %v", err)
			}

			var wg sync.WaitGroup
			for range 4 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for range 8 {
						if err := cert.CheckSignatureFrom(cert); err != nil {
							t.Errorf("CheckSignatureFrom failed: %v", err)
							return
						}
					}
				}()
			}
			wg.Wait()
		})
	}
}
