package pkcs7

import (
	"bytes"
	"encoding/asn1"
	"testing"

	"github.com/emmansun/gmsm/pkcs"
)

func TestDecrypt(t *testing.T) {
	fixture := UnmarshalTestFixture(EncryptedTestFixture)
	p7, err := Parse(fixture.Input)
	if err != nil {
		t.Fatal(err)
	}
	recipents, err := p7.GetRecipients()
	if err != nil {
		t.Fatal(err)
	}
	if len(recipents) != 1 {
		t.Errorf("Expected 1 recipient, got %d", len(recipents))
	}
	if recipents[0].SerialNumber.Cmp(fixture.Certificate.SerialNumber) != 0 {
		t.Errorf("Recipient serial number does not match.\n\tExpected:%s\n\tActual:%s", fixture.Certificate.SerialNumber, recipents[0].SerialNumber)
	}
	if !bytes.Equal(recipents[0].RawIssuer, fixture.Certificate.RawIssuer) {
		t.Errorf("Recipient issuer name does not match.\n\tExpected:%x\n\tActual:%x", fixture.Certificate.RawIssuer, recipents[0].RawIssuer)
	}
	content, err := p7.Decrypt(fixture.Certificate, fixture.PrivateKey)
	if err != nil {
		t.Errorf("Cannot Decrypt with error: %v", err)
	}
	expected := []byte("This is a test")
	if !bytes.Equal(content, expected) {
		t.Errorf("Decrypted result does not match.\n\tExpected:%s\n\tActual:%s", expected, content)
	}
}

// echo -n "This is a test" > test.txt
// openssl cms -encrypt -in test.txt cert.pem
var EncryptedTestFixture = `
-----BEGIN PKCS7-----
MIIBGgYJKoZIhvcNAQcDoIIBCzCCAQcCAQAxgcwwgckCAQAwMjApMRAwDgYDVQQK
EwdBY21lIENvMRUwEwYDVQQDEwxFZGRhcmQgU3RhcmsCBQDL+CvWMA0GCSqGSIb3
DQEBAQUABIGAyFz7bfI2noUs4FpmYfztm1pVjGyB00p9x0H3gGHEYNXdqlq8VG8d
iq36poWtEkatnwsOlURWZYECSi0g5IAL0U9sj82EN0xssZNaK0S5FTGnB3DPvYgt
HJvcKq7YvNLKMh4oqd17C6GB4oXyEBDj0vZnL7SUoCAOAWELPeC8CTUwMwYJKoZI
hvcNAQcBMBQGCCqGSIb3DQMHBAhEowTkot3a7oAQFD//J/IhFnk+JbkH7HZQFA==
-----END PKCS7-----
-----BEGIN CERTIFICATE-----
MIIB1jCCAUGgAwIBAgIFAMv4K9YwCwYJKoZIhvcNAQELMCkxEDAOBgNVBAoTB0Fj
bWUgQ28xFTATBgNVBAMTDEVkZGFyZCBTdGFyazAeFw0xNTA1MDYwMzU2NDBaFw0x
NjA1MDYwMzU2NDBaMCUxEDAOBgNVBAoTB0FjbWUgQ28xETAPBgNVBAMTCEpvbiBT
bm93MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDK6NU0R0eiCYVquU4RcjKc
LzGfx0aa1lMr2TnLQUSeLFZHFxsyyMXXuMPig3HK4A7SGFHupO+/1H/sL4xpH5zg
8+Zg2r8xnnney7abxcuv0uATWSIeKlNnb1ZO1BAxFnESc3GtyOCr2dUwZHX5mRVP
+Zxp2ni5qHNraf3wE2VPIQIDAQABoxIwEDAOBgNVHQ8BAf8EBAMCAKAwCwYJKoZI
hvcNAQELA4GBAIr2F7wsqmEU/J/kLyrCgEVXgaV/sKZq4pPNnzS0tBYk8fkV3V18
sBJyHKRLL/wFZASvzDcVGCplXyMdAOCyfd8jO3F9Ac/xdlz10RrHJT75hNu3a7/n
9KNwKhfN4A1CQv2x372oGjRhCW5bHNCWx4PIVeNzCyq/KZhyY9sxHE6f
-----END CERTIFICATE-----
-----BEGIN PRIVATE KEY-----
MIICXgIBAAKBgQDK6NU0R0eiCYVquU4RcjKcLzGfx0aa1lMr2TnLQUSeLFZHFxsy
yMXXuMPig3HK4A7SGFHupO+/1H/sL4xpH5zg8+Zg2r8xnnney7abxcuv0uATWSIe
KlNnb1ZO1BAxFnESc3GtyOCr2dUwZHX5mRVP+Zxp2ni5qHNraf3wE2VPIQIDAQAB
AoGBALyvnSt7KUquDen7nXQtvJBudnf9KFPt//OjkdHHxNZNpoF/JCSqfQeoYkeu
MdAVYNLQGMiRifzZz4dDhA9xfUAuy7lcGQcMCxEQ1dwwuFaYkawbS0Tvy2PFlq2d
H5/HeDXU4EDJ3BZg0eYj2Bnkt1sJI35UKQSxblQ0MY2q0uFBAkEA5MMOogkgUx1C
67S1tFqMUSM8D0mZB0O5vOJZC5Gtt2Urju6vywge2ArExWRXlM2qGl8afFy2SgSv
Xk5eybcEiQJBAOMRwwbEoW5NYHuFFbSJyWll4n71CYuWuQOCzehDPyTb80WFZGLV
i91kFIjeERyq88eDE5xVB3ZuRiXqaShO/9kCQQCKOEkpInaDgZSjskZvuJ47kByD
6CYsO4GIXQMMeHML8ncFH7bb6AYq5ybJVb2NTU7QLFJmfeYuhvIm+xdOreRxAkEA
o5FC5Jg2FUfFzZSDmyZ6IONUsdF/i78KDV5nRv1R+hI6/oRlWNCtTNBv/lvBBd6b
dseUE9QoaQZsn5lpILEvmQJAZ0B+Or1rAYjnbjnUhdVZoy9kC4Zov+4UH3N/BtSy
KJRWUR0wTWfZBPZ5hAYZjTBEAFULaYCXlQKsODSp0M1aQA==
-----END PRIVATE KEY-----`

func TestDecryptWithMalformedParameters(t *testing.T) {
	fixture := UnmarshalTestFixture(EncryptedTestFixture)
	p7, err := Parse(fixture.Input)
	if err != nil {
		t.Fatal(err)
	}
	ed, ok := p7.raw.(envelopedData)
	if !ok {
		t.Fatal("expected enveloped data")
	}
	if _, err := p7.Decrypt(fixture.Certificate, fixture.PrivateKey); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// The content-encryption CBC IV is not one block long.
	badIV, err := asn1.Marshal([]byte{0x00})
	if err != nil {
		t.Fatal(err)
	}
	tampered := ed
	tampered.EncryptedContentInfo.ContentEncryptionAlgorithm.Parameters = asn1.RawValue{FullBytes: badIV}
	if _, err := (&PKCS7{raw: tampered, session: p7.session}).Decrypt(fixture.Certificate, fixture.PrivateKey); err == nil {
		t.Errorf("should be error")
	}

	// The ciphertext is not a multiple of the block size.
	tampered = ed
	tampered.EncryptedContentInfo.EncryptedContent = asn1.RawValue{Tag: 0, Class: asn1.ClassContextSpecific, Bytes: make([]byte, 17)}
	if _, err := (&PKCS7{raw: tampered, session: p7.session}).Decrypt(fixture.Certificate, fixture.PrivateKey); err == nil {
		t.Errorf("should be error")
	}
}

func TestDecryptUsingPSKWithMalformedParameters(t *testing.T) {
	key := make([]byte, 32)
	der, err := EncryptUsingPSK(pkcs.AES256CBC, []byte("This is a test"), key)
	if err != nil {
		t.Fatal(err)
	}
	p7, err := Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	ed, ok := p7.raw.(encryptedData)
	if !ok {
		t.Fatal("expected encrypted data")
	}
	if content, err := p7.DecryptUsingPSK(key); err != nil || !bytes.Equal(content, []byte("This is a test")) {
		t.Fatalf("unexpected result: %s, %v", content, err)
	}

	// The content-encryption CBC IV is not one block long.
	badIV, err := asn1.Marshal([]byte{0x00})
	if err != nil {
		t.Fatal(err)
	}
	tampered := ed
	tampered.EncryptedContentInfo.ContentEncryptionAlgorithm.Parameters = asn1.RawValue{FullBytes: badIV}
	if _, err := (&PKCS7{raw: tampered}).DecryptUsingPSK(key); err == nil {
		t.Errorf("should be error")
	}

	// The ciphertext is not a multiple of the block size.
	tampered = ed
	tampered.EncryptedContentInfo.EncryptedContent = asn1.RawValue{Tag: 0, Class: asn1.ClassContextSpecific, Bytes: make([]byte, 17)}
	if _, err := (&PKCS7{raw: tampered}).DecryptUsingPSK(key); err == nil {
		t.Errorf("should be error")
	}
}

func TestGetCiphertextRejectsMalformedConstructedContent(t *testing.T) {
	part1, err := asn1.Marshal([]byte("hello "))
	if err != nil {
		t.Fatal(err)
	}
	part2, err := asn1.Marshal([]byte("world"))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		eci  encryptedContentInfo
	}{
		{"malformed tail", encryptedContentInfo{EncryptedContent: asn1.RawValue{IsCompound: true, Bytes: append(append([]byte{}, part1...), 0x04, 0x05, 0x00)}}},
		{"malformed only", encryptedContentInfo{EncryptedContent: asn1.RawValue{IsCompound: true, Bytes: []byte{0x04, 0x05, 0x00}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := tt.eci.getCiphertext(); err == nil {
				t.Errorf("getCiphertext accepted malformed constructed content")
			}
		})
	}

	compound := encryptedContentInfo{EncryptedContent: asn1.RawValue{IsCompound: true, Bytes: append(append([]byte{}, part1...), part2...)}}
	got, err := compound.getCiphertext()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Equal(got, []byte("hello world")) {
		t.Errorf("got %q, want %q", got, "hello world")
	}
}

func TestDecryptRejectsMalformedConstructedContent(t *testing.T) {
	key := make([]byte, 32)
	der, err := EncryptUsingPSK(pkcs.AES256CBC, []byte("This is a test"), key)
	if err != nil {
		t.Fatal(err)
	}
	p7, err := Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	ed, ok := p7.raw.(encryptedData)
	if !ok {
		t.Fatal("expected encrypted data")
	}
	tampered := ed
	tampered.EncryptedContentInfo.EncryptedContent = asn1.RawValue{
		Tag:        0,
		Class:      asn1.ClassContextSpecific,
		IsCompound: true,
		Bytes:      []byte{0x04, 0x05, 0x00},
	}
	if _, err := (&PKCS7{raw: tampered}).DecryptUsingPSK(key); err == nil {
		t.Fatal("DecryptUsingPSK accepted malformed constructed content")
	}
}
