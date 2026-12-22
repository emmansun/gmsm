package pkcs

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"testing"
)

func TestPBES1RejectsTrailingParameters(t *testing.T) {
	params, err := asn1.Marshal(pbeParameter{Salt: []byte("12345678"), Iteration: 1})
	if err != nil {
		t.Fatal(err)
	}
	params = append(params, 0x05, 0x00)
	pbes1 := &PBES1{Algorithm: pkix.AlgorithmIdentifier{
		Algorithm:  pbeWithMD5AndDESCBC,
		Parameters: asn1.RawValue{FullBytes: params},
	}}
	if _, _, err := pbes1.Decrypt([]byte("password"), make([]byte, 16)); err == nil {
		t.Fatal("PBES1 Decrypt accepted trailing parameters")
	} else {
		var syntaxErr asn1.SyntaxError
		if !errors.As(err, &syntaxErr) || syntaxErr.Msg != "trailing data" {
			t.Errorf("got error %v, want trailing data syntax error", err)
		}
	}
}

func TestPBES2DecryptRejectsTrailingKDFParameters(t *testing.T) {
	kdfParams, err := asn1.Marshal(pbkdf2Params{
		Salt:           []byte("saltsalt"),
		IterationCount: 1,
		KeyLen:         32,
		PRF:            pkix.AlgorithmIdentifier{Algorithm: oidHMACWithSHA256, Parameters: asn1.NullRawValue},
	})
	if err != nil {
		t.Fatal(err)
	}
	iv, err := asn1.Marshal(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	kdfParams = append(kdfParams, 0x05, 0x00)
	params := PBES2Params{
		KeyDerivationFunc: pkix.AlgorithmIdentifier{
			Algorithm:  oidPKCS5PBKDF2,
			Parameters: asn1.RawValue{FullBytes: kdfParams},
		},
		EncryptionScheme: pkix.AlgorithmIdentifier{
			Algorithm:  oidAES256CBC,
			Parameters: asn1.RawValue{FullBytes: iv},
		},
	}
	if _, _, err := params.Decrypt([]byte("password"), make([]byte, 16)); !errors.Is(err, errInvalidKDFParameters) {
		t.Errorf("expected %v, got %v", errInvalidKDFParameters, err)
	}
}

func TestCipherDecryptRejectsTrailingParameters(t *testing.T) {
	key := make([]byte, 32)
	iv, err := asn1.Marshal(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	cbcParams := append(append([]byte(nil), iv...), 0x05, 0x00)
	if _, err := AES256CBC.Decrypt(key, &asn1.RawValue{FullBytes: cbcParams}, make([]byte, 16)); !errors.Is(err, errInvalidCipherParameters) {
		t.Errorf("CBC: expected %v, got %v", errInvalidCipherParameters, err)
	}

	gcmParams, err := asn1.Marshal(gcmParameters{Nonce: make([]byte, 12), ICVLen: 12})
	if err != nil {
		t.Fatal(err)
	}
	gcmParams = append(gcmParams, 0x05, 0x00)
	if _, err := AES256GCM.Decrypt(key, &asn1.RawValue{FullBytes: gcmParams}, make([]byte, 16)); !errors.Is(err, errInvalidCipherParameters) {
		t.Errorf("GCM: expected %v, got %v", errInvalidCipherParameters, err)
	}
}
