package pkcs7

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/emmansun/gmsm/smx509"
)

// newTestSignerCert returns an RSA key with a self-signed certificate that is
// valid around the current time.
func newTestSignerCert(t *testing.T) (*smx509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed generating RSA key: %v", err)
	}
	template := &smx509.Certificate{
		SerialNumber: big.NewInt(702),
		Subject:      pkix.Name{CommonName: "pq digest position"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     smx509.KeyUsageDigitalSignature,
	}
	der, err := smx509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("failed creating certificate: %v", err)
	}
	cert, err := smx509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("failed parsing certificate: %v", err)
	}
	return cert, key
}

// signatureOIDs are the identifiers that getHashForOID accepts although they
// name a signature algorithm rather than a content digest.
var signatureOIDs = []asn1.ObjectIdentifier{
	OIDSignatureMLDSA44,
	OIDSignatureMLDSA65,
	OIDSignatureMLDSA87,
	OIDSignatureSLHDSASHA2128s,
	OIDSignatureSLHDSASHA2128f,
	OIDSignatureSLHDSASHAKE256f,
}

func TestVerifyRejectsSignatureOIDAsDigestAlgorithm(t *testing.T) {
	cert, key := newTestSignerCert(t)
	sd, err := NewSignedData([]byte("pq digest position"))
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

	for _, oid := range signatureOIDs {
		p7, err := Parse(der)
		if err != nil {
			t.Fatalf("failed parsing signed data: %v", err)
		}
		// getSignatureAlgorithm accepts a post-quantum signature identifier
		// without looking at the digest field, so both identifiers have to be
		// replaced to reach the digest setup. Before the guard this wrote to a
		// nil hash and panicked before the signature was checked.
		p7.Signers[0].DigestEncryptionAlgorithm.Algorithm = oid
		p7.Signers[0].DigestAlgorithm.Algorithm = oid
		err = p7.Verify()
		if err == nil {
			t.Errorf("%v: expected an error, got nil", oid)
			continue
		}
		if !strings.Contains(err.Error(), "is not a content digest algorithm") {
			t.Errorf("%v: unexpected error: %v", oid, err)
		}
	}
}

func TestSignRejectsSignatureOIDAsDigestAlgorithm(t *testing.T) {
	cert, key := newTestSignerCert(t)
	sd, err := NewSignedData([]byte("pq digest position"))
	if err != nil {
		t.Fatalf("failed creating signed data: %v", err)
	}
	sd.SetDigestAlgorithm(OIDSignatureMLDSA44)
	err = sd.AddSigner(cert, key, SignerInfoConfig{})
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	if !strings.Contains(err.Error(), "is not a content digest algorithm") {
		t.Fatalf("unexpected error: %v", err)
	}
}
