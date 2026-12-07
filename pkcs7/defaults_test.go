package pkcs7

import "testing"

func TestNewSignedDataDefaultsToSHA256(t *testing.T) {
	cert, key := newTestSignerCert(t)
	sd, err := NewSignedData([]byte("default digest"))
	if err != nil {
		t.Fatalf("failed creating signed data: %v", err)
	}
	if !sd.digestOid.Equal(OIDDigestAlgorithmSHA256) {
		t.Fatalf("expected the default digest to be SHA-256, got %v", sd.digestOid)
	}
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
	signer := p7.Signers[0]
	if !signer.DigestAlgorithm.Algorithm.Equal(OIDDigestAlgorithmSHA256) {
		t.Errorf("expected a SHA-256 digest algorithm, got %v", signer.DigestAlgorithm.Algorithm)
	}
	if !signer.DigestEncryptionAlgorithm.Algorithm.Equal(OIDEncryptionAlgorithmRSASHA256) {
		t.Errorf("expected sha256WithRSA, got %v", signer.DigestEncryptionAlgorithm.Algorithm)
	}
	if err := p7.Verify(); err != nil {
		t.Fatalf("verification of the default signature failed: %v", err)
	}
}
