package pkcs

import (
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"testing"
)

func TestKDFLimitsConfig(t *testing.T) {
	original := GetKDFLimits()
	t.Cleanup(func() {
		if err := SetKDFLimits(original); err != nil {
			t.Errorf("failed to restore KDF limits: %v", err)
		}
	})

	if original.MaxIterations != DefaultMaxKDFIterations ||
		original.MaxScryptMemory != DefaultMaxScryptMemory ||
		original.MaxScryptWork != DefaultMaxScryptWork {
		t.Fatalf("unexpected default limits: %+v", original)
	}
	invalid := []KDFLimits{
		{},
		{MaxIterations: -1, MaxScryptMemory: 1, MaxScryptWork: 1},
		{MaxIterations: 0, MaxScryptMemory: 1, MaxScryptWork: 1},
		{MaxIterations: 1, MaxScryptMemory: 0, MaxScryptWork: 1},
		{MaxIterations: 1, MaxScryptMemory: 1, MaxScryptWork: 0},
	}
	for _, limits := range invalid {
		if err := SetKDFLimits(limits); !errors.Is(err, ErrInvalidKDFLimits) {
			t.Errorf("SetKDFLimits(%+v) = %v, want %v", limits, err, ErrInvalidKDFLimits)
		}
		if got := GetKDFLimits(); got != original {
			t.Fatalf("limits changed after invalid update: got %+v, want %+v", got, original)
		}
	}

	want := KDFLimits{MaxIterations: 1234, MaxScryptMemory: 4096, MaxScryptWork: 1 << 20}
	if err := SetKDFLimits(want); err != nil {
		t.Fatalf("SetKDFLimits(%+v) failed: %v", want, err)
	}
	if got := GetKDFLimits(); got != want {
		t.Errorf("GetKDFLimits() = %+v, want %+v", got, want)
	}
}

func TestKDFIterationLimits(t *testing.T) {
	original := GetKDFLimits()
	t.Cleanup(func() {
		if err := SetKDFLimits(original); err != nil {
			t.Errorf("failed to restore KDF limits: %v", err)
		}
	})
	if err := SetKDFLimits(KDFLimits{
		MaxIterations:   100,
		MaxScryptMemory: original.MaxScryptMemory,
		MaxScryptWork:   original.MaxScryptWork,
	}); err != nil {
		t.Fatal(err)
	}

	for _, iterations := range []int{-1, 0, 101} {
		params := pbkdf2Params{Salt: []byte("saltsalt"), IterationCount: iterations}
		if _, err := params.DeriveKey(oidPKCS5PBKDF2, []byte("password"), 16); !errors.Is(err, ErrKDFParametersOutOfRange) {
			t.Errorf("PBKDF2 iteration count %d: got error %v, want %v", iterations, err, ErrKDFParametersOutOfRange)
		}
	}
	allowed := pbkdf2Params{Salt: []byte("saltsalt"), IterationCount: 100}
	if _, err := allowed.DeriveKey(oidPKCS5PBKDF2, []byte("password"), 16); err != nil {
		t.Errorf("PBKDF2 at configured limit failed: %v", err)
	}

	for _, iterations := range []int{-1, 0, 101} {
		raw, err := asn1.Marshal(pbeParameter{Salt: []byte("12345678"), Iteration: iterations})
		if err != nil {
			t.Fatal(err)
		}
		pbes1 := &PBES1{Algorithm: pkix.AlgorithmIdentifier{
			Algorithm:  pbeWithMD5AndDESCBC,
			Parameters: asn1.RawValue{FullBytes: raw},
		}}
		if _, _, err := pbes1.Decrypt([]byte("password"), make([]byte, 16)); !errors.Is(err, ErrKDFParametersOutOfRange) {
			t.Errorf("PBES1 iteration count %d: got error %v, want %v", iterations, err, ErrKDFParametersOutOfRange)
		}
	}
	pbes1, err := newPBES1(rand.Reader, pbeWithMD5AndDESCBC, 8, 100)
	if err != nil {
		t.Fatal(err)
	}
	_, ciphertext, err := pbes1.Encrypt(rand.Reader, []byte("password"), []byte("pbes1"))
	if err != nil {
		t.Fatalf("PBES1 at configured limit failed to encrypt: %v", err)
	}
	if _, _, err := pbes1.Decrypt([]byte("password"), ciphertext); err != nil {
		t.Errorf("PBES1 at configured limit failed to decrypt: %v", err)
	}
}

func TestKDFScryptLimits(t *testing.T) {
	original := GetKDFLimits()
	t.Cleanup(func() {
		if err := SetKDFLimits(original); err != nil {
			t.Errorf("failed to restore KDF limits: %v", err)
		}
	})
	const maxMemory = 128 * (16 + 1 + 2) // allows N=16, r=1, p=1 including the xy buffer
	if err := SetKDFLimits(KDFLimits{
		MaxIterations:   original.MaxIterations,
		MaxScryptMemory: maxMemory,
		MaxScryptWork:   original.MaxScryptWork,
	}); err != nil {
		t.Fatal(err)
	}

	invalid := []struct {
		name   string
		params scryptParams
	}{
		{name: "N too small", params: scryptParams{CostParameter: 1, BlockSize: 1, ParallelizationParameter: 1}},
		{name: "N not power of two", params: scryptParams{CostParameter: 3, BlockSize: 1, ParallelizationParameter: 1}},
		{name: "r zero", params: scryptParams{CostParameter: 16, BlockSize: 0, ParallelizationParameter: 1}},
		{name: "r negative", params: scryptParams{CostParameter: 16, BlockSize: -1, ParallelizationParameter: 1}},
		{name: "p zero", params: scryptParams{CostParameter: 16, BlockSize: 1, ParallelizationParameter: 0}},
		{name: "p negative", params: scryptParams{CostParameter: 16, BlockSize: 1, ParallelizationParameter: -1}},
		{name: "p exceeds memory", params: scryptParams{CostParameter: 16, BlockSize: 1, ParallelizationParameter: 2}},
		{name: "N exceeds memory", params: scryptParams{CostParameter: 1 << 30, BlockSize: 8, ParallelizationParameter: 1}},
		{name: "r exceeds memory", params: scryptParams{CostParameter: 16, BlockSize: 1 << 30, ParallelizationParameter: 1}},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			tc.params.Salt = []byte("saltsalt")
			_, err := tc.params.DeriveKey(oidScrypt, []byte("password"), 16)
			if !errors.Is(err, ErrKDFParametersOutOfRange) {
				t.Errorf("got error %v, want %v", err, ErrKDFParametersOutOfRange)
			}
		})
	}

	allowed := scryptParams{Salt: []byte("saltsalt"), CostParameter: 16, BlockSize: 1, ParallelizationParameter: 1}
	if _, err := allowed.DeriveKey(oidScrypt, []byte("password"), 16); err != nil {
		t.Errorf("scrypt at configured limit failed: %v", err)
	}
}

func TestKDFScryptWorkLimits(t *testing.T) {
	t.Run("default limits", func(t *testing.T) {
		original := GetKDFLimits()
		t.Cleanup(func() {
			if err := SetKDFLimits(original); err != nil {
				t.Errorf("failed to restore KDF limits: %v", err)
			}
		})
		if err := SetKDFLimits(KDFLimits{
			MaxIterations:   DefaultMaxKDFIterations,
			MaxScryptMemory: DefaultMaxScryptMemory,
			MaxScryptWork:   DefaultMaxScryptWork,
		}); err != nil {
			t.Fatal(err)
		}

		// Memory is below the default limit, but N*r*p far exceeds the work limit.
		over := scryptParams{
			Salt:                     []byte("saltsalt"),
			CostParameter:            1 << 16,
			BlockSize:                1,
			ParallelizationParameter: 2_000_000,
		}
		if _, err := over.DeriveKey(oidScrypt, []byte("password"), 16); !errors.Is(err, ErrKDFParametersOutOfRange) || !errors.Is(err, errScryptWorkLimit) {
			t.Errorf("got error %v, want scrypt work limit error", err)
		}

		// N+p+2 hits the memory limit exactly; the work check must still reject.
		over = scryptParams{
			Salt:                     []byte("saltsalt"),
			CostParameter:            1 << 20,
			BlockSize:                1,
			ParallelizationParameter: (1 << 20) - 2,
		}
		if _, err := over.DeriveKey(oidScrypt, []byte("password"), 16); !errors.Is(err, ErrKDFParametersOutOfRange) || !errors.Is(err, errScryptWorkLimit) {
			t.Errorf("got error %v, want scrypt work limit error", err)
		}
	})

	t.Run("configured limit", func(t *testing.T) {
		original := GetKDFLimits()
		t.Cleanup(func() {
			if err := SetKDFLimits(original); err != nil {
				t.Errorf("failed to restore KDF limits: %v", err)
			}
		})
		const maxWork = 1 << 20
		if err := SetKDFLimits(KDFLimits{
			MaxIterations:   original.MaxIterations,
			MaxScryptMemory: original.MaxScryptMemory,
			MaxScryptWork:   maxWork,
		}); err != nil {
			t.Fatal(err)
		}

		allowed := scryptParams{
			Salt:                     []byte("saltsalt"),
			CostParameter:            1 << 10,
			BlockSize:                1,
			ParallelizationParameter: 1,
		}
		if _, err := allowed.DeriveKey(oidScrypt, []byte("password"), 16); err != nil {
			t.Errorf("scrypt within configured work limit failed: %v", err)
		}

		over := scryptParams{
			Salt:                     []byte("saltsalt"),
			CostParameter:            1 << 12,
			BlockSize:                1,
			ParallelizationParameter: 1 << 10,
		}
		if _, err := over.DeriveKey(oidScrypt, []byte("password"), 16); !errors.Is(err, ErrKDFParametersOutOfRange) || !errors.Is(err, errScryptWorkLimit) {
			t.Errorf("got error %v, want scrypt work limit error", err)
		}
	})
}

func TestPBES2DecryptRejectsExcessiveKDFCost(t *testing.T) {
	iv, err := asn1.Marshal(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	encryptionScheme := pkix.AlgorithmIdentifier{
		Algorithm:  oidAES256CBC,
		Parameters: asn1.RawValue{FullBytes: iv},
	}

	t.Run("PBKDF2", func(t *testing.T) {
		kdfParams, err := asn1.Marshal(pbkdf2Params{
			Salt:           []byte("saltsalt"),
			IterationCount: DefaultMaxKDFIterations + 1,
			KeyLen:         32,
			PRF:            pkix.AlgorithmIdentifier{Algorithm: oidHMACWithSHA256, Parameters: asn1.NullRawValue},
		})
		if err != nil {
			t.Fatal(err)
		}
		params := PBES2Params{
			KeyDerivationFunc: pkix.AlgorithmIdentifier{
				Algorithm:  oidPKCS5PBKDF2,
				Parameters: asn1.RawValue{FullBytes: kdfParams},
			},
			EncryptionScheme: encryptionScheme,
		}
		if _, _, err := params.Decrypt([]byte("password"), make([]byte, 16)); !errors.Is(err, ErrKDFParametersOutOfRange) {
			t.Errorf("got error %v, want %v", err, ErrKDFParametersOutOfRange)
		}
	})

	t.Run("scrypt", func(t *testing.T) {
		kdfParams, err := asn1.Marshal(scryptParams{
			Salt:                     []byte("saltsalt"),
			CostParameter:            1 << 30,
			BlockSize:                8,
			ParallelizationParameter: 1,
			KeyLen:                   32,
		})
		if err != nil {
			t.Fatal(err)
		}
		params := PBES2Params{
			KeyDerivationFunc: pkix.AlgorithmIdentifier{
				Algorithm:  oidScrypt,
				Parameters: asn1.RawValue{FullBytes: kdfParams},
			},
			EncryptionScheme: encryptionScheme,
		}
		if _, _, err := params.Decrypt([]byte("password"), make([]byte, 16)); !errors.Is(err, ErrKDFParametersOutOfRange) {
			t.Errorf("got error %v, want %v", err, ErrKDFParametersOutOfRange)
		}
	})
}
