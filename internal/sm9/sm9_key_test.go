package sm9

import (
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/emmansun/gmsm/internal/sm9/bn256"
)

func TestMasterPrivateKeyAllowsOrderMinusOne(t *testing.T) {
	key := append([]byte(nil), bn256.OrderMinus1Bytes...)
	if _, err := NewSignMasterPrivateKey(key); err != nil {
		t.Fatalf("NewSignMasterPrivateKey(N-1): %v", err)
	}
	if _, err := NewEncryptMasterPrivateKey(key); err != nil {
		t.Fatalf("NewEncryptMasterPrivateKey(N-1): %v", err)
	}
}

func TestUnmarshalRejectsNonSubgroupG2Point(t *testing.T) {
	// Point of order 13 on the twist curve, outside the prime-order subgroup G2.
	const (
		order13PointHex = "79bb36adb803d88be606ff3b88d7c4036f95bae7931969f3f0f56e0c04f380ea" +
			"1257c42d5136edd906f880eb6566f905dafca6e88b9fe1c3201aa5813a3ccd20" +
			"7f5ea7f03e988993eae50e1626542518bda8384e67ed5a7963a3f2a27ab2448e" +
			"943824cc2bbe3fc9809c8e719008f6ec13465c4661affdb70607b25b832e5a5b"
		order13CompressedHex = "0379bb36adb803d88be606ff3b88d7c4036f95bae7931969f3f0f56e0c04f380ea" +
			"1257c42d5136edd906f880eb6566f905dafca6e88b9fe1c3201aa5813a3ccd20"
	)

	raw, err := hex.DecodeString(order13PointHex)
	if err != nil {
		t.Fatal(err)
	}
	compressed, err := hex.DecodeString(order13CompressedHex)
	if err != nil {
		t.Fatal(err)
	}
	uncompressed := append([]byte{4}, raw...)

	for _, data := range [][]byte{uncompressed, compressed} {
		var pub SignMasterPublicKey
		if err := pub.UnmarshalRaw(data); err == nil {
			t.Error("SignMasterPublicKey.UnmarshalRaw accepted an order-13 point")
		}
		var priv EncryptPrivateKey
		if err := priv.UnmarshalRaw(data); err == nil {
			t.Error("EncryptPrivateKey.UnmarshalRaw accepted an order-13 point")
		}
	}
}

func BenchmarkGenerateSignPrivKey(b *testing.B) {
	masterKey, err := GenerateSignMasterKey(rand.Reader)
	uid := []byte("emmansun")
	hid := byte(0x01)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		if _, err := masterKey.GenerateUserKey(uid, hid); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGenerateEncryptPrivKey(b *testing.B) {
	masterKey, err := GenerateEncryptMasterKey(rand.Reader)
	uid := []byte("emmansun")
	hid := byte(0x01)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		if _, err := masterKey.GenerateUserKey(uid, hid); err != nil {
			b.Fatal(err)
		}
	}
}
