package sm2

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"

	"github.com/emmansun/gmsm/sm3"
)

func bigFromHex(s string) *big.Int {
	b, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("sm2/elliptic: internal error: invalid encoding")
	}
	return b
}

func TestParseRawPrivateKey(t *testing.T) {
	c := P256()
	// test nil
	_, err := ParseRawPrivateKey(nil)
	if err == nil || err.Error() != "invalid scalar length" {
		t.Errorf("should throw invalid scalar length")
	}
	// test all zero
	key := make([]byte, c.Params().BitSize/8)
	_, err = ParseRawPrivateKey(key)
	if err == nil || err.Error() != "sm2: private key is zero" {
		t.Errorf("should throw sm2: invalid public key encoding, got %v", err)
	}
	// test N-1
	_, err = ParseRawPrivateKey(new(big.Int).Sub(c.Params().N, big.NewInt(1)).Bytes())
	if err == nil || err.Error() != "sm2: private key is N-1" {
		t.Errorf("should throw sm2: private key is N-1")
	}
	// test N
	_, err = ParseRawPrivateKey(P256().Params().N.Bytes())
	if err == nil || err.Error() != "input overflows the modulus" {
		t.Errorf("should throw input overflows the modulus, got %v", err)
	}
	// test 1
	key[31] = 1
	_, err = ParseRawPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	// test N-2
	_, err = ParseRawPrivateKey(new(big.Int).Sub(c.Params().N, big.NewInt(2)).Bytes())
	if err != nil {
		t.Error(err)
	}
}

func TestNewPrivateKeyFromInt(t *testing.T) {
	// test nil
	_, err := NewPrivateKeyFromInt(nil)
	if err == nil || err.Error() != "sm2: private key is nil" {
		t.Errorf("should throw sm2: private key is nil")
	}
	// test 1
	_, err = NewPrivateKeyFromInt(big.NewInt(1))
	if err != nil {
		t.Fatal(err)
	}
	// test N
	_, err = NewPrivateKeyFromInt(P256().Params().N)
	if err == nil || err.Error() != "input overflows the modulus" {
		t.Errorf("should throw input overflows the modulus, got %v", err)
	}

	// test N + 1
	_, err = NewPrivateKeyFromInt(new(big.Int).Add(P256().Params().N, big.NewInt(1)))
	if err == nil || err.Error() != "input overflows the modulus" {
		t.Errorf("should throw input overflows the modulus")
	}

	// test N - 1
	_, err = NewPrivateKeyFromInt(new(big.Int).Sub(P256().Params().N, big.NewInt(1)))
	if err == nil || err.Error() != "sm2: private key is N-1" {
		t.Errorf("should throw sm2: private key is N-1")
	}
}

func TestParseUncompressedPublicKey(t *testing.T) {
	// test nil
	_, err := ParseUncompressedPublicKey(nil)
	if !errors.Is(err, errInvalidPublicKey) {
		t.Errorf("nil: got %v, want %v", err, errInvalidPublicKey)
	}
	// test without point format prefix byte
	keypoints, _ := hex.DecodeString("8356e642a40ebd18d29ba3532fbd9f3bbee8f027c3f6f39a5ba2f870369f9988981f5efe55d1c5cdf6c0ef2b070847a14f7fdf4272a8df09c442f3058af94ba1")
	_, err = ParseUncompressedPublicKey(keypoints)
	if !errors.Is(err, errInvalidPublicKey) {
		t.Errorf("missing prefix: got %v, want %v", err, errInvalidPublicKey)
	}
	// test correct point
	keypoints, _ = hex.DecodeString("048356e642a40ebd18d29ba3532fbd9f3bbee8f027c3f6f39a5ba2f870369f9988981f5efe55d1c5cdf6c0ef2b070847a14f7fdf4272a8df09c442f3058af94ba1")
	if _, err := ParseUncompressedPublicKey(keypoints); err != nil {
		t.Fatal(err)
	}
	// test compressed and hybrid prefixes: they used to be decoded into a key
	// with a zero Y coordinate instead of being rejected
	for _, prefix := range []byte{2, 3, 6, 7} {
		encoded := append([]byte{prefix}, keypoints[1:]...)
		if _, err := ParseUncompressedPublicKey(encoded); !errors.Is(err, errInvalidPublicKey) {
			t.Errorf("prefix %#x: got %v, want %v", prefix, err, errInvalidPublicKey)
		}
	}
	// test point not on curve
	keypoints, _ = hex.DecodeString("048356e642a40ebd18d29ba3532fbd9f3bbee8f027c3f6f39a5ba2f870369f9988981f5efe55d1c5cdf6c0ef2b070847a14f7fdf4272a8df09c442f3058af94ba2")
	_, err = ParseUncompressedPublicKey(keypoints)
	if err == nil || err.Error() != "point not on SM2 P256 curve" {
		t.Errorf("should throw point not on SM2 P256 curve, got %v", err)
	}
}

func testRecoverPublicKeysFromSM2Signature(t *testing.T, priv *PrivateKey) {
	tests := []struct {
		name      string
		plainText string
	}{
		{"less than 32", "encryption standard"},
		{"equals 32", "encryption standard encryption "},
		{"long than 32", "encryption standard encryption standard"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hashValue, err := CalculateSM2Hash(&priv.PublicKey, []byte(tt.plainText), nil)
			if err != nil {
				t.Fatalf("hash failed %v", err)
			}
			sig, err := priv.Sign(rand.Reader, hashValue, nil)
			if err != nil {
				t.Fatalf("sign failed %v", err)
			}

			pubs, err := RecoverPublicKeysFromSM2Signature(hashValue, sig)
			if err != nil {
				t.Fatalf("recover sig=%x, priv=%x, failed %v", sig, priv.D.Bytes(), err)
			}
			found := false
			for _, pub := range pubs {
				if !VerifyASN1(pub, hashValue, sig) {
					t.Errorf("failed to verify hash for sig=%x, priv=%x", sig, priv.D.Bytes())
				}
				if pub.Equal(&priv.PublicKey) {
					found = true
				}
			}
			if !found {
				t.Errorf("recover failed, not found public key for sig=%x, priv=%x", sig, priv.D.Bytes())
			}
		})
	}
}

func TestRecoverPublicKeysFromSM2Signature(t *testing.T) {
	priv, _ := GenerateKey(rand.Reader)
	testRecoverPublicKeysFromSM2Signature(t, priv)
	keyInt := bigFromHex("d6833540d019e0438a5dd73b414f26ab43d8064b99671206944e284dbd969093")
	priv, _ = NewPrivateKeyFromInt(keyInt)
	testRecoverPublicKeysFromSM2Signature(t, priv)

	// failed case
	hashValue, _ := CalculateSM2Hash(&priv.PublicKey, []byte("encryption standard encryption "), nil)
	signature, _ := hex.DecodeString("3045022000cd0b56bf6be810032d28ff27d6f3468f1f1a09bcf8581f30a5de6692c85ea602210096ba29c086134af1be139dd572f2f2908f30e01fd0c28e06a687cbb0ff6e33ce")
	// verify signature with public key
	if !VerifyASN1(&priv.PublicKey, hashValue, signature) {
		t.Errorf("failed to verify hash for sig=%x, priv=%x", signature, priv.D.Bytes())
	}
	pubs, err := RecoverPublicKeysFromSM2Signature(hashValue, signature)
	if err != nil {
		t.Fatalf("recover failed %v", err)
	}
	found := false
	for _, pub := range pubs {
		if !VerifyASN1(pub, hashValue, signature) {
			t.Errorf("failed to verify hash for sig=%x, priv=%x", signature, priv.D.Bytes())
		}
		if pub.Equal(&priv.PublicKey) {
			found = true
		}
	}
	if !found {
		t.Errorf("recover failed, not found public key for sig=%x, priv=%x", signature, priv.D.Bytes())
	}
}

// Check that signatures remain non-deterministic with a functional entropy source.
func TestINDCCA(t *testing.T) {
	priv, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Errorf("failed to generate key")
	}

	hashed := []byte("testing")
	r0, s0, err := Sign(rand.Reader, &priv.PrivateKey, hashed)
	if err != nil {
		t.Errorf("SM2: error signing: %s", err)
		return
	}

	r1, s1, err := Sign(rand.Reader, &priv.PrivateKey, hashed)
	if err != nil {
		t.Errorf("SM2: error signing: %s", err)
		return
	}

	if s0.Cmp(s1) == 0 {
		t.Error("SM2: two signatures of the same message produced the same result")
	}

	if r0.Cmp(r1) == 0 {
		t.Error("SM2: two signatures of the same message produced the same nonce")
	}
}

// zeroReader is a broken RNG that always returns zeros.
// This simulates a catastrophic RNG failure.
type zeroReader struct{}

func (z zeroReader) Read(p []byte) (n int, err error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

// TestHedgedSignature_RNGFailure verifies that even when the RNG is completely
// broken (always returns zeros), the hedged signature construction still
// produces valid, non-repeating signatures that do not leak the private key.
// This is the core security property of the hedged construction per
// draft-irtf-cfrg-det-sigs-with-noise-04, Section 4.
func TestHedgedSignature_RNGFailure(t *testing.T) {
	priv, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	msg := []byte("hedged rng failure test")

	// Sign with a broken RNG that always returns zeros
	sig1, err := SignASN1(zeroReader{}, priv, msg, DefaultSM2SignerOpts)
	if err != nil {
		t.Fatalf("SignASN1 with zero RNG failed: %v", err)
	}

	// The signature should still be valid
	if !VerifyASN1WithSM2(&priv.PublicKey, nil, msg, sig1) {
		t.Errorf("hedged signature with zero RNG is invalid")
	}

	// A second signature with the same broken RNG should produce the same
	// signature (since Z is always zero, the DRBG becomes deterministic,
	// effectively equivalent to deterministic signing)
	sig2, err := SignASN1(zeroReader{}, priv, msg, DefaultSM2SignerOpts)
	if err != nil {
		t.Fatalf("SignASN1 with zero RNG (2nd) failed: %v", err)
	}
	if !VerifyASN1WithSM2(&priv.PublicKey, nil, msg, sig2) {
		t.Errorf("second hedged signature with zero RNG is invalid")
	}

	// With zero RNG, both signatures should be identical (degraded to
	// deterministic), but critically, different keys produce different signatures
	priv2, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate second key: %v", err)
	}
	sig3, err := SignASN1(zeroReader{}, priv2, msg, DefaultSM2SignerOpts)
	if err != nil {
		t.Fatalf("SignASN1 with zero RNG (key2) failed: %v", err)
	}
	if bytes.Equal(sig1, sig3) {
		t.Errorf("hedged signatures with zero RNG produced same output for different keys")
	}

	// Different messages should also produce different signatures with zero RNG
	msg2 := []byte("different message")
	sig4, err := SignASN1(zeroReader{}, priv, msg2, DefaultSM2SignerOpts)
	if err != nil {
		t.Fatalf("SignASN1 with zero RNG (msg2) failed: %v", err)
	}
	if bytes.Equal(sig1, sig4) {
		t.Errorf("hedged signatures with zero RNG produced same output for different messages")
	}
}

func TestNegativeInputs(t *testing.T) {
	key, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Errorf("failed to generate key")
	}

	var hash [32]byte
	r := new(big.Int).SetInt64(1)
	r.Lsh(r, 550 /* larger than any supported curve */)
	r.Neg(r)

	if Verify(&key.PublicKey, hash[:], r, r) {
		t.Errorf("bogus signature accepted")
	}
}

func TestZeroHashSignature(t *testing.T) {
	zeroHash := make([]byte, 64)

	privKey, err := GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}

	// Sign a hash consisting of all zeros.
	r, s, err := Sign(rand.Reader, &privKey.PrivateKey, zeroHash)
	if err != nil {
		panic(err)
	}

	// Confirm that it can be verified.
	if !Verify(&privKey.PublicKey, zeroHash, r, s) {
		t.Errorf("zero hash signature verify failed")
	}
}

func TestZeroSignature(t *testing.T) {
	privKey, err := GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	if Verify(&privKey.PublicKey, make([]byte, 64), big.NewInt(0), big.NewInt(0)) {
		t.Error("Verify with r,s=0 succeeded")
	}
}

func TestNegtativeSignature(t *testing.T) {
	zeroHash := make([]byte, 64)

	privKey, err := GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	r, s, err := Sign(rand.Reader, &privKey.PrivateKey, zeroHash)
	if err != nil {
		panic(err)
	}

	r = r.Neg(r)
	if Verify(&privKey.PublicKey, zeroHash, r, s) {
		t.Error("Verify with r=-r succeeded")
	}
}

func TestRPlusNSignature(t *testing.T) {
	zeroHash := make([]byte, 64)

	privKey, err := GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	r, s, err := Sign(rand.Reader, &privKey.PrivateKey, zeroHash)
	if err != nil {
		panic(err)
	}

	r = r.Add(r, P256().Params().N)
	if Verify(&privKey.PublicKey, zeroHash, r, s) {
		t.Error("Verify with r=r+n succeeded")
	}
}

func TestRMinusNSignature(t *testing.T) {
	zeroHash := make([]byte, 64)

	privKey, err := GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	r, s, err := Sign(rand.Reader, &privKey.PrivateKey, zeroHash)
	if err != nil {
		panic(err)
	}

	r = r.Sub(r, P256().Params().N)
	if Verify(&privKey.PublicKey, zeroHash, r, s) {
		t.Error("Verify with r=r-n succeeded")
	}
}

func TestEqual(t *testing.T) {
	private, _ := GenerateKey(rand.Reader)
	public := &private.PublicKey

	if !public.Equal(public) {
		t.Errorf("public key is not equal to itself: %q", public)
	}
	if !public.Equal(crypto.Signer(private).Public()) {
		t.Errorf("private.Public() is not Equal to public: %q", public)
	}
	if !private.Equal(private) {
		t.Errorf("private key is not equal to itself: %q", private.PrivateKey)
	}

	otherPriv, _ := GenerateKey(rand.Reader)
	otherPub := &otherPriv.PublicKey
	if public.Equal(otherPub) {
		t.Errorf("different public keys are Equal")
	}
	if private.Equal(otherPriv) {
		t.Errorf("different private keys are Equal")
	}
}

func TestPublicKeyToECDH(t *testing.T) {
	priv, _ := GenerateKey(rand.Reader)
	_, err := PublicKeyToECDH(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, err = PublicKeyToECDH(&p256.PublicKey)
	if err == nil {
		t.Fatal("should be error")
	}
}

func TestSignVerify(t *testing.T) {
	priv, _ := GenerateKey(rand.Reader)
	tests := []struct {
		name      string
		plainText string
	}{
		// TODO: Add test cases.
		{"less than 32", "encryption standard"},
		{"equals 32", "encryption standard encryption "},
		{"long than 32", "encryption standard encryption standard"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hashed := sm3.Sum([]byte(tt.plainText))
			signature, err := priv.Sign(rand.Reader, hashed[:], nil)
			if err != nil {
				t.Fatalf("sign failed %v", err)
			}
			result := VerifyASN1(&priv.PublicKey, hashed[:], signature)
			if !result {
				t.Fatal("verify failed")
			}
			hashed[0] ^= 0xff
			if VerifyASN1(&priv.PublicKey, hashed[:], signature) {
				t.Errorf("VerifyASN1 always works!")
			}
		})
	}
}

func TestSignVerifyHashLengths(t *testing.T) {
	priv, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	for _, n := range []int{1, 15, 65, 100} {
		hash := bytes.Repeat([]byte{0x42}, n)
		if sig, err := SignASN1(rand.Reader, priv, hash, nil); err != nil {
			t.Errorf("SignASN1 with %d-byte hash: %v", n, err)
		} else if !VerifyASN1(&priv.PublicKey, hash, sig) {
			t.Errorf("VerifyASN1 with %d-byte hash failed", n)
		}
		if sig, err := SignDeterministic(priv, hash, nil); err != nil {
			t.Errorf("SignDeterministic with %d-byte hash: %v", n, err)
		} else if !VerifyASN1(&priv.PublicKey, hash, sig) {
			t.Errorf("VerifyASN1 with %d-byte deterministic hash failed", n)
		}
		if _, err := priv.Sign(rand.Reader, hash, nil); err != nil {
			t.Errorf("PrivateKey.Sign with %d-byte hash: %v", n, err)
		}
		if sig, err := priv.Sign(nil, hash, nil); err != nil {
			t.Errorf("PrivateKey.Sign (deterministic) with %d-byte hash: %v", n, err)
		} else if !VerifyASN1(&priv.PublicKey, hash, sig) {
			t.Errorf("PrivateKey.Sign deterministic signature with %d-byte hash failed to verify", n)
		}
		r, s, err := Sign(rand.Reader, &priv.PrivateKey, hash)
		if err != nil {
			t.Errorf("Sign with %d-byte hash: %v", n, err)
		} else if !Verify(&priv.PublicKey, hash, r, s) {
			t.Errorf("Verify with %d-byte hash failed", n)
		}
	}
}

func TestVerifyASN1RejectsMalformedSignature(t *testing.T) {
	privateKey, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("malformed signature verification")
	hashed := sm3.Sum(message)
	verifiers := []struct {
		name   string
		verify func([]byte) bool
	}{
		{"VerifyASN1", func(sig []byte) bool { return VerifyASN1(&privateKey.PublicKey, hashed[:], sig) }},
		{"VerifyASN1WithSM2", func(sig []byte) bool { return VerifyASN1WithSM2(&privateKey.PublicKey, nil, message, sig) }},
	}
	tests := []struct {
		name string
		sig  string
	}{
		{"empty_signature", ""},
		{"sm9_empty_bit_string", "30050400030100"},
		{"empty_sequence", "3000"},
		{"empty_integers", "300402000200"},
		{"empty_r", "30050200020101"},
		{"empty_s", "30050201010200"},
		{"zero_r", "3006020100020101"},
		{"zero_s", "3006020101020100"},
		{"negative_r", "30060201ff020101"},
		{"nonminimal_r", "300702020001020101"},
		{"truncated_s", "30060201010201"},
		{"trailing_data", "300602010102010100"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			signature, err := hex.DecodeString(test.sig)
			if err != nil {
				t.Fatal(err)
			}
			for _, verifier := range verifiers {
				t.Run(verifier.name, func(t *testing.T) {
					if verifier.verify(signature) {
						t.Fatal("accepted malformed signature")
					}
				})
			}
		})
	}
}

func TestSignMessage(t *testing.T) {
	priv, _ := GenerateKey(rand.Reader)
	tests := []struct {
		name      string
		plainText string
	}{
		// TODO: Add test cases.
		{"less than 32", "encryption standard"},
		{"equals 32", "encryption standard encryption "},
		{"long than 32", "encryption standard encryption standard"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signature, err := priv.SignMessage(rand.Reader, []byte(tt.plainText), nil)
			if err != nil {
				t.Fatalf("SignMessage failed %v", err)
			}
			result := VerifyASN1WithSM2(&priv.PublicKey, nil, []byte(tt.plainText), signature)
			if !result {
				t.Fatal("verify failed")
			}
			signature, err = priv.SignMessage(rand.Reader, []byte(tt.plainText), NewSM2SignerOption(true, []byte("testid")))
			if err != nil {
				t.Fatalf("SignMessage failed %v", err)
			}
			result = VerifyASN1WithSM2(&priv.PublicKey, []byte("testid"), []byte(tt.plainText), signature)
			if !result {
				t.Fatal("verify failed")
			}
		})
	}
}

func TestSM2Hasher(t *testing.T) {
	tobeHashed := []byte("hello world")
	keypoints, _ := hex.DecodeString("048356e642a40ebd18d29ba3532fbd9f3bbee8f027c3f6f39a5ba2f870369f9988981f5efe55d1c5cdf6c0ef2b070847a14f7fdf4272a8df09c442f3058af94ba1")
	pub, err := NewPublicKey(keypoints)
	if err != nil {
		t.Fatal(err)
	}
	md := sm3.New()
	hasher1, err := NewHash(pub)
	if err != nil {
		t.Fatal(err)
	}
	if hasher1.BlockSize() != md.BlockSize() {
		t.Errorf("expected %d, got %d", md.BlockSize(), hasher1.BlockSize())
	}
	if hasher1.Size() != md.Size() {
		t.Errorf("expected %d, got %d", md.Size(), hasher1.Size())
	}
	hasher1.Write(tobeHashed)
	hash1 := hasher1.Sum(nil)
	expected, err := CalculateSM2Hash(pub, tobeHashed, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(hash1, expected) {
		t.Errorf("expected %x, got %x", expected, hash1)
	}

	hasher2, err := NewHashWithUserID(pub, []byte("john snow"))
	if err != nil {
		t.Fatal(err)
	}
	hasher2.Write(tobeHashed)
	hash2 := hasher2.Sum(nil)
	expected, err = CalculateSM2Hash(pub, tobeHashed, []byte("john snow"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(hash2, expected) {
		t.Errorf("expected %x, got %x", expected, hash2)
	}
}

func TestSM2HasherReset(t *testing.T) {
	tobeHashed := []byte("hello world")
	keypoints, _ := hex.DecodeString("048356e642a40ebd18d29ba3532fbd9f3bbee8f027c3f6f39a5ba2f870369f9988981f5efe55d1c5cdf6c0ef2b070847a14f7fdf4272a8df09c442f3058af94ba1")
	pub, err := NewPublicKey(keypoints)
	if err != nil {
		t.Fatal(err)
	}

	hasher, err := NewHash(pub)
	if err != nil {
		t.Fatal(err)
	}

	hasher.Write(tobeHashed)
	hashBeforeReset := hasher.Sum(nil)

	hasher.Reset()
	hasher.Write(tobeHashed)
	hashAfterReset := hasher.Sum(nil)

	if !bytes.Equal(hashBeforeReset, hashAfterReset) {
		t.Errorf("expected %x, got %x", hashBeforeReset, hashAfterReset)
	}
}

func TestCalculateZACache(t *testing.T) {
	keypoints, _ := hex.DecodeString("048356e642a40ebd18d29ba3532fbd9f3bbee8f027c3f6f39a5ba2f870369f9988981f5efe55d1c5cdf6c0ef2b070847a14f7fdf4272a8df09c442f3058af94ba1")
	pub, err := NewPublicKey(keypoints)
	if err != nil {
		t.Fatal(err)
	}

	za1, err := CalculateZA(pub, []byte("alice"))
	if err != nil {
		t.Fatalf("first CalculateZA failed: %v", err)
	}
	za2, err := CalculateZA(pub, []byte("alice"))
	if err != nil {
		t.Fatalf("second CalculateZA failed: %v", err)
	}
	if !bytes.Equal(za1, za2) {
		t.Fatalf("CalculateZA returned different results for the same key and uid: %x vs %x", za1, za2)
	}

	za3, err := CalculateZA(pub, []byte("bob"))
	if err != nil {
		t.Fatalf("third CalculateZA failed: %v", err)
	}
	if bytes.Equal(za1, za3) {
		t.Fatalf("CalculateZA reused the cached value across different uids: %x", za3)
	}
}

func TestKeyConversionCacheInvalidation(t *testing.T) {
	priv1, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	priv2, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	pubInternal1, err := publicKeyToInternal(&priv1.PublicKey)
	if err != nil {
		t.Fatalf("first publicKeyToInternal failed: %v", err)
	}
	pubInternal1Bytes := append([]byte(nil), pubInternal1.Bytes()...)

	priv1.PublicKey.X = priv2.PublicKey.X
	priv1.PublicKey.Y = priv2.PublicKey.Y
	pubInternal2, err := publicKeyToInternal(&priv1.PublicKey)
	if err != nil {
		t.Fatalf("second publicKeyToInternal failed: %v", err)
	}
	if bytes.Equal(pubInternal1Bytes, pubInternal2.Bytes()) {
		t.Fatal("publicKeyToInternal returned a cached value after the public key contents changed")
	}

	privInternal1, err := privateKeyToInternal(priv1)
	if err != nil {
		t.Fatalf("first privateKeyToInternal failed: %v", err)
	}
	privInternal1Bytes := append([]byte(nil), privInternal1.Bytes()...)

	priv1.D = priv2.D
	priv1.PublicKey.X = priv2.PublicKey.X
	priv1.PublicKey.Y = priv2.PublicKey.Y
	privInternal2, err := privateKeyToInternal(priv1)
	if err != nil {
		t.Fatalf("second privateKeyToInternal failed: %v", err)
	}
	if bytes.Equal(privInternal1Bytes, privInternal2.Bytes()) {
		t.Fatal("privateKeyToInternal returned a cached value after the private key contents changed")
	}
}

func TestVerifyZeroHash(t *testing.T) {
	pubBytes, _ := hex.DecodeString("04ef4de57af00ae424c00c4caadff7193f804a19dd73a7e2954db9d0d15ab4cbba67728c3f4572878b7a674735da9fde1682fe2d9e0799c4a5cde57e3d473039a2")
	pub, err := NewPublicKey(pubBytes)
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := hex.DecodeString("3046022100BE0EA64E1EC06F0D247093F3CCBBADCFB6260224272F86DDB78326E7CD6C7560022100E9F6AB2FCC48A2CEF94838E66B5C7E21FD8E4DE25990DD98CA5243F4966F2853")
	hashed := make([]byte, 32)
	if !VerifyASN1(pub, hashed, sig) {
		t.Fatal("verify failed")
	}
}

func BenchmarkGenerateKey_SM2(b *testing.B) {
	r := bufio.NewReaderSize(rand.Reader, 1<<15)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := GenerateKey(r); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSign_SM2(b *testing.B) {
	r := bufio.NewReaderSize(rand.Reader, 1<<15)
	priv, err := GenerateKey(r)
	if err != nil {
		b.Fatal(err)
	}
	hashed := sm3.Sum([]byte("testing"))

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sig, err := SignASN1(rand.Reader, priv, hashed[:], nil)
		if err != nil {
			b.Fatal(err)
		}
		// Prevent the compiler from optimizing out the operation.
		hashed[0] = sig[0]
	}
}

func BenchmarkSign_SM2Specific(b *testing.B) {
	r := bufio.NewReaderSize(rand.Reader, 1<<15)
	priv, err := GenerateKey(r)
	if err != nil {
		b.Fatal(err)
	}
	hashed := []byte("testingtestingtestingtestingtestingtestingtestingtestingtestingtestingtestingtestingtestingtestingtestingtestingtestingtestingtestingtesting")
	b.RunParallel(func(p *testing.PB) {
		for p.Next() {
			_, err := priv.SignWithSM2(rand.Reader, nil, hashed)
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkVerify_SM2(b *testing.B) {
	rd := bufio.NewReaderSize(rand.Reader, 1<<15)
	priv, err := GenerateKey(rd)
	if err != nil {
		b.Fatal(err)
	}
	hashed := []byte("testing")
	r, s, err := Sign(rand.Reader, &priv.PrivateKey, hashed)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !Verify(&priv.PublicKey, hashed, r, s) {
			b.Fatal("verify failed")
		}
	}
}
