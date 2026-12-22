package bn256

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"math/big"
	"testing"
)

func TestG2(t *testing.T) {
	k, Ga, err := RandomG2(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ma := Ga.Marshal()

	Gb, err := new(G2).ScalarBaseMult(NormalizeScalar(k.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	mb := Gb.Marshal()

	if !bytes.Equal(ma, mb) {
		t.Errorf("bytes are different, expected %v, got %v", hex.EncodeToString(ma), hex.EncodeToString(mb))
	}
}

func TestG2Marshal(t *testing.T) {
	_, Ga, err := RandomG2(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ma := Ga.Marshal()

	Gb := new(G2)
	_, err = Gb.Unmarshal(ma)
	if err != nil {
		t.Fatal(err)
	}
	mb := Gb.Marshal()

	if !bytes.Equal(ma, mb) {
		t.Errorf("bytes are different, expected %v, got %v", hex.EncodeToString(ma), hex.EncodeToString(mb))
	}
}

func TestG2UnmarshalRejectsNonSubgroupPoint(t *testing.T) {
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

	// Independently validate the fixture without going through Unmarshal.
	const numBytes = 256 / 8
	p := &twistPoint{}
	for i, coord := range []*gfP{&p.x.x, &p.x.y, &p.y.x, &p.y.y} {
		if err := coord.Unmarshal(raw[i*numBytes:]); err != nil {
			t.Fatal(err)
		}
	}
	montEncode(&p.x.x, &p.x.x)
	montEncode(&p.x.y, &p.x.y)
	montEncode(&p.y.x, &p.y.x)
	montEncode(&p.y.y, &p.y.y)
	p.z.SetOne()
	p.t.SetOne()
	if !p.IsOnCurve() {
		t.Fatal("test point is not on curve")
	}
	if !naiveTwistPointMul(p, big.NewInt(13)).IsInfinity() {
		t.Fatal("test point does not have order 13")
	}
	if naiveTwistPointMul(p, Order).IsInfinity() {
		t.Fatal("test point is unexpectedly in prime-order subgroup")
	}

	if _, err := new(G2).Unmarshal(raw); err == nil {
		t.Fatal("Unmarshal accepted an order-13 point")
	}
	compressed, err := hex.DecodeString(order13CompressedHex)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := new(G2).UnmarshalCompressed(compressed); err == nil {
		t.Fatal("UnmarshalCompressed accepted an order-13 point")
	}

	// Sanity check that valid G2 encodings are still accepted.
	if _, err := new(G2).Unmarshal(Gen2.Marshal()); err != nil {
		t.Fatalf("Unmarshal rejected generator: %v", err)
	}
	if _, err := new(G2).UnmarshalCompressed(Gen2.MarshalCompressed()); err != nil {
		t.Fatalf("UnmarshalCompressed rejected generator: %v", err)
	}
}

func TestG2IsInSubgroupTrivial(t *testing.T) {
	if !new(G2).isInSubgroup() {
		t.Fatal("nil G2 should be treated as infinity")
	}
	inf := &G2{p: NewTwistPoint()}
	if !inf.isInSubgroup() {
		t.Fatal("infinity should be in subgroup")
	}
}

func Test_G2MarshalCompressed(t *testing.T) {
	e, e2 := &G2{}, &G2{}
	ret := e.MarshalCompressed()
	_, err := e2.UnmarshalCompressed(ret)
	if err != nil {
		t.Fatal(err)
	}
	if !e2.p.IsInfinity() {
		t.Errorf("not same")
	}
	e.p.Set(twistGen)
	ret = e.MarshalCompressed()
	_, err = e2.UnmarshalCompressed(ret)
	if err != nil {
		t.Fatal(err)
	}
	if e2.p.x != e.p.x || e2.p.y != e.p.y || e2.p.z != e.p.z {
		t.Errorf("not same")
	}
	e.p.Neg(e.p)
	ret = e.MarshalCompressed()
	_, err = e2.UnmarshalCompressed(ret)
	if err != nil {
		t.Fatal(err)
	}
	if e2.p.x != e.p.x || e2.p.y != e.p.y || e2.p.z != e.p.z {
		t.Errorf("not same")
	}
	if e2.p.x == twistGen.x && e2.p.y == twistGen.y && e2.p.z == twistGen.z {
		t.Errorf("not expected")
	}
}

func TestScaleMult(t *testing.T) {
	k, e, err := RandomG2(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	e.p.MakeAffine()

	e2, e3 := &G2{}, &G2{}
	e3.p = naiveTwistPointMul(twistGen, k)
	e3.p.MakeAffine()

	_, err = e2.ScalarMult(Gen2, NormalizeScalar(k.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	e2.p.MakeAffine()
	if !e.Equal(e2) {
		t.Errorf("not same")
	}
}

// naiveTwistPointMul computes scalar*a with a plain square-and-multiply loop,
// as a reference for testing the optimized scalar multiplication.
func naiveTwistPointMul(a *twistPoint, scalar *big.Int) *twistPoint {
	sum, t := &twistPoint{}, &twistPoint{}
	sum.SetInfinity()
	for i := scalar.BitLen() - 1; i >= 0; i-- {
		t.Double(sum)
		if scalar.Bit(i) != 0 {
			sum.Add(t, a)
		} else {
			sum.Set(t)
		}
	}
	return sum
}

func TestG2AddNeg(t *testing.T) {
	g1, g2 := &G2{}, &G2{}

	g1.Neg(Gen2)
	g2.Add(g1, Gen2)
	if !g2.p.IsInfinity() {
		t.Fail()
	}
	g3 := &G2{}
	g3.Set(Gen2)
	if !g3.Equal(Gen2) {
		t.Fail()
	}
}

func BenchmarkG2(b *testing.B) {
	x, _ := rand.Int(rand.Reader, Order)
	xb := NormalizeScalar(x.Bytes())
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		new(G2).ScalarBaseMult(xb)
	}
}
