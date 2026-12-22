package pkcs8

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"testing"
)

func TestDecryptPrivateKeyRejectsTrailingPBES2Parameters(t *testing.T) {
	// An empty PBES2-params SEQUENCE followed by an ASN.1 NULL value.
	params := []byte{0x30, 0x00, 0x05, 0x00}
	privKey := &encryptedPrivateKeyInfo{
		EncryptionAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm:  asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}, // PBES2
			Parameters: asn1.RawValue{FullBytes: params},
		},
	}
	if _, _, err := decryptPrivateKey(privKey, []byte("password")); !errors.Is(err, ErrInvalidPBES2Parameters) {
		t.Errorf("expected %v, got %v", ErrInvalidPBES2Parameters, err)
	}
}
