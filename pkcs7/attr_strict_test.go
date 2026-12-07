package pkcs7

import (
	"encoding/asn1"
	"strings"
	"testing"
)

// messageDigestAttributeIndex returns the position of the messageDigest
// attribute in the only signer of p7.
func messageDigestAttributeIndex(t *testing.T, p7 *PKCS7) int {
	t.Helper()
	for i, attr := range p7.Signers[0].AuthenticatedAttributes {
		if attr.Type.Equal(OIDAttributeMessageDigest) {
			return i
		}
	}
	t.Fatal("messageDigest attribute not found")
	return -1
}

func TestVerifyRejectsAmbiguousSignedAttributes(t *testing.T) {
	cert, key := newTestSignerCert(t)
	sd, err := NewSignedData([]byte("ambiguous signed attributes"))
	if err != nil {
		t.Fatalf("failed creating signed data: %v", err)
	}
	sd.SetDigestAlgorithm(OIDDigestAlgorithmSHA256)
	if err := sd.AddSigner(cert, key, SignerInfoConfig{}); err != nil {
		t.Fatalf("failed adding signer: %v", err)
	}
	der, err := sd.Finish()
	if err != nil {
		t.Fatalf("failed signing data: %v", err)
	}

	p7, err := Parse(der)
	if err != nil {
		t.Fatalf("failed parsing signed data: %v", err)
	}
	if err := p7.Verify(); err != nil {
		t.Fatalf("control verification failed: %v", err)
	}

	// A second messageDigest attribute leaves the choice of digest to whoever
	// reads the message, which many implementations resolve differently.
	p7, err = Parse(der)
	if err != nil {
		t.Fatalf("failed parsing signed data: %v", err)
	}
	i := messageDigestAttributeIndex(t, p7)
	attrs := p7.Signers[0].AuthenticatedAttributes
	p7.Signers[0].AuthenticatedAttributes = append(attrs, attrs[i])
	err = p7.Verify()
	if err == nil || !strings.Contains(err.Error(), "duplicate attribute") {
		t.Fatalf("expected a duplicate attribute error, got %v", err)
	}

	// The same attribute holding two values must not be resolved to the first
	// one either: 04 01 41 04 01 42 is a SET of "A" and "B".
	p7, err = Parse(der)
	if err != nil {
		t.Fatalf("failed parsing signed data: %v", err)
	}
	i = messageDigestAttributeIndex(t, p7)
	p7.Signers[0].AuthenticatedAttributes[i].Value = asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSet,
		IsCompound: true,
		Bytes:      []byte{0x04, 0x01, 0x41, 0x04, 0x01, 0x42},
	}
	err = p7.Verify()
	if err == nil || !strings.Contains(err.Error(), "more than one value") {
		t.Fatalf("expected a multi-valued attribute error, got %v", err)
	}
}
