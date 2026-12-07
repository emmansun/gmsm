package pkcs7

import (
	"crypto"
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

func TestVerifyChecksContentTypeAttribute(t *testing.T) {
	cert, key := newTestSignerCert(t)
	sd, err := NewSignedData([]byte("content-type binding"))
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
	if !p7.ContentType.Equal(OIDData) {
		t.Fatalf("expected the parsed content type to be id-data, got %v", p7.ContentType)
	}
	if err := p7.Verify(); err != nil {
		t.Fatalf("control verification failed: %v", err)
	}

	// The same signature presented as a different encapsulated content type.
	p7, err = Parse(der)
	if err != nil {
		t.Fatalf("failed parsing signed data: %v", err)
	}
	p7.ContentType = OIDEnvelopedData
	err = p7.Verify()
	if err == nil || !strings.Contains(err.Error(), "does not match the encapsulated content type") {
		t.Fatalf("expected a content-type mismatch error, got %v", err)
	}

	// RFC 5652 allows id-data signatures without the attribute: drop it and
	// sign the remaining attribute set again.
	p7, err = Parse(der)
	if err != nil {
		t.Fatalf("failed parsing signed data: %v", err)
	}
	var kept []attribute
	for _, attr := range p7.Signers[0].AuthenticatedAttributes {
		if !attr.Type.Equal(OIDAttributeContentType) {
			kept = append(kept, attr)
		}
	}
	signature, err := signAttributes(kept, key, crypto.SHA256)
	if err != nil {
		t.Fatalf("failed signing attributes: %v", err)
	}
	p7.Signers[0].AuthenticatedAttributes = kept
	p7.Signers[0].EncryptedDigest = signature
	if err := p7.Verify(); err != nil {
		t.Fatalf("an id-data signature may omit the content-type attribute: %v", err)
	}

	// For any other content type the attribute is mandatory.
	p7.ContentType = OIDSignedData
	err = p7.Verify()
	if err == nil || !strings.Contains(err.Error(), "requires a content-type signed attribute") {
		t.Fatalf("expected the missing content-type attribute to be rejected, got %v", err)
	}
}
