package pkcs7

import (
	"crypto/subtle"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"time"

	"github.com/emmansun/gmsm/smx509"
)

// Verify is a wrapper around VerifyWithChain() that initializes an empty
// trust store, effectively disabling certificate verification when validating
// a signature.
func (p7 *PKCS7) Verify() (err error) {
	return p7.VerifyWithChain(nil)
}

// VerifyAsDigest verifies the PKCS7 signature, treats the content as a digest.
// It returns an error if the verification fails.
func (p7 *PKCS7) VerifyAsDigest() (err error) {
	return p7.verifyWithChain(nil, true)
}

// VerifyWithChain checks the signatures of a PKCS7 object.
//
// If truststore is not nil, it also verifies the chain of trust of
// the end-entity signer cert to one of the roots in the
// truststore. When the PKCS7 object includes the signing time
// authenticated attr verifies the chain at that time and UTC now
// otherwise.
func (p7 *PKCS7) VerifyWithChain(truststore *smx509.CertPool) (err error) {
	return p7.verifyWithChain(truststore, false)
}

// VerifyAsDigestWithChain verifies the PKCS7 signature using the provided truststore
// and treats the content as a precomputed digest. It returns an error if the verification fails.
func (p7 *PKCS7) VerifyAsDigestWithChain(truststore *smx509.CertPool) (err error) {
	return p7.verifyWithChain(truststore, true)
}

func (p7 *PKCS7) verifyWithChain(truststore *smx509.CertPool, isDigest bool) (err error) {
	if len(p7.Signers) == 0 {
		return errors.New("pkcs7: Message has no signers")
	}
	for _, signer := range p7.Signers {
		if err := verifySignature(p7, signer, truststore, nil, isDigest); err != nil {
			return err
		}
	}
	return nil
}

// VerifyWithChainAtTime checks the signatures of a PKCS7 object.
//
// If truststore is not nil, it also verifies the chain of trust of
// the end-entity signer cert to a root in the truststore at
// currentTime, instead of the signing time authenticated attribute.
// The attribute is still compared with the certificate validity, as it
// is for VerifyWithChain, so a signature claiming to have been made
// outside of that window is rejected even when currentTime falls inside
// it.
func (p7 *PKCS7) VerifyWithChainAtTime(truststore *smx509.CertPool, currentTime *time.Time) (err error) {
	return p7.verifyWithChainAtTime(truststore, currentTime, false)
}

func (p7 *PKCS7) verifyWithChainAtTime(truststore *smx509.CertPool, currentTime *time.Time, isDigest bool) (err error) {
	if len(p7.Signers) == 0 {
		return errors.New("pkcs7: Message has no signers")
	}
	for _, signer := range p7.Signers {
		if err := verifySignature(p7, signer, truststore, currentTime, isDigest); err != nil {
			return err
		}
	}
	return nil
}

// InvalidSigningTimeError is returned when the signing time attribute
// falls outside of the signer certificate validity.
type InvalidSigningTimeError struct {
	SigningTime time.Time
	NotBefore   time.Time // NotBefore of signer
	NotAfter    time.Time // NotAfter of signer
}

func (e *InvalidSigningTimeError) Error() string {
	return fmt.Sprintf("pkcs7: signing time %q is outside of certificate validity %q to %q",
		e.SigningTime.Format(time.RFC3339),
		e.NotBefore.Format(time.RFC3339),
		e.NotAfter.Format(time.RFC3339))
}

func verifySignature(p7 *PKCS7, signer signerInfo, truststore *smx509.CertPool, currentTime *time.Time, isDigest bool) (err error) {
	signedData := p7.Content
	ee := getCertFromCertsByIssuerAndSerial(p7.Certificates, signer.IssuerAndSerialNumber)
	if ee == nil {
		return errors.New("pkcs7: No certificate for signer")
	}
	signingTime := time.Now().UTC()
	sigalg, err := getSignatureAlgorithm(signer.DigestEncryptionAlgorithm, signer.DigestAlgorithm)
	if err != nil {
		return err
	}
	if len(signer.AuthenticatedAttributes) > 0 {
		// RFC 5652 section 5.3: the content-type attribute binds the signature
		// to the type of the encapsulated content. It may only be omitted for
		// id-data, and when present it must name that type, otherwise a
		// signature made for one content type can be presented as another.
		var contentType asn1.ObjectIdentifier
		attrErr := unmarshalAttribute(signer.AuthenticatedAttributes, OIDAttributeContentType, &contentType)
		if attrErr != nil {
			if !errors.Is(attrErr, errAttributeNotFound) {
				return attrErr
			}
			if !isDataContentType(p7.ContentType) {
				return fmt.Errorf("pkcs7: content type %v requires a content-type signed attribute", p7.ContentType)
			}
		} else if !contentType.Equal(p7.ContentType) {
			return fmt.Errorf("pkcs7: content-type attribute %v does not match the encapsulated content type %v",
				contentType, p7.ContentType)
		}
		var digest []byte
		err := unmarshalAttribute(signer.AuthenticatedAttributes, OIDAttributeMessageDigest, &digest)
		if err != nil {
			return err
		}
		hasher, err := getHashForOID(signer.DigestAlgorithm.Algorithm)
		if err != nil {
			return err
		}
		computed := signedData
		if !isDigest {
			h := newHash(hasher, signer.DigestAlgorithm.Algorithm)
			if h == nil {
				// getHashForOID also accepts the ML-DSA and SLH-DSA signature
				// identifiers, which newHash resolves to nil because they do not
				// hash their input. Writing to that nil hash would panic, so an
				// identifier that cannot act as a content digest is rejected here.
				return fmt.Errorf("pkcs7: %v is not a content digest algorithm", signer.DigestAlgorithm.Algorithm)
			}
			h.Write(p7.Content)
			computed = h.Sum(nil)
		}
		if subtle.ConstantTimeCompare(digest, computed) != 1 {
			return &MessageDigestMismatchError{
				ExpectedDigest: digest,
				ActualDigest:   computed,
			}
		}
		signedData, err = marshalAttributes(signer.AuthenticatedAttributes)
		if err != nil {
			return err
		}
		err = unmarshalAttribute(signer.AuthenticatedAttributes, OIDAttributeSigningTime, &signingTime)
		if err == nil {
			// The signing time is a signed claim, so it is checked against the
			// certificate validity even when the caller supplied currentTime:
			// a signature that claims to predate the certificate or to follow
			// its expiry is rejected rather than silently re-anchored.
			if signingTime.After(ee.NotAfter) || signingTime.Before(ee.NotBefore) {
				return &InvalidSigningTimeError{
					SigningTime: signingTime,
					NotBefore:   ee.NotBefore,
					NotAfter:    ee.NotAfter,
				}
			}
		}
	}
	if truststore != nil {
		if currentTime != nil {
			signingTime = *currentTime
		}
		_, err = verifyCertChain(ee, p7.Certificates, truststore, signingTime)
		if err != nil {
			return err
		}
	}
	if isDigest && len(signer.AuthenticatedAttributes) == 0 {
		return ee.CheckSignatureWithDigest(sigalg, signedData, signer.EncryptedDigest)
	}
	return ee.CheckSignature(sigalg, signedData, signer.EncryptedDigest)
}

// GetOnlySigner returns an x509.Certificate for the first signer of the signed
// data payload. If there are more or less than one signer, nil is returned
func (p7 *PKCS7) GetOnlySigner() *smx509.Certificate {
	if len(p7.Signers) != 1 {
		return nil
	}
	signer := p7.Signers[0]
	return getCertFromCertsByIssuerAndSerial(p7.Certificates, signer.IssuerAndSerialNumber)
}

// UnmarshalSignedAttribute decodes a single attribute from the signer info
func (p7 *PKCS7) UnmarshalSignedAttribute(attributeType asn1.ObjectIdentifier, out any) error {
	sd, ok := p7.raw.(signedData)
	if !ok {
		return errors.New("pkcs7: payload is not signedData content")
	}
	if len(sd.SignerInfos) < 1 {
		return errors.New("pkcs7: payload has no signers")
	}
	attributes := sd.SignerInfos[0].AuthenticatedAttributes
	return unmarshalAttribute(attributes, attributeType, out)
}

func parseSignedData(data []byte) (*PKCS7, error) {
	var sd signedData
	if err := unmarshalSingle(data, &sd); err != nil {
		return nil, err
	}
	certs, err := sd.Certificates.Parse()
	if err != nil {
		return nil, err
	}

	var compound asn1.RawValue
	var content unsignedData

	// The Content.Bytes maybe empty on PKI responses.
	if len(sd.ContentInfo.Content.Bytes) > 0 {
		if _, err := asn1.Unmarshal(sd.ContentInfo.Content.Bytes, &compound); err != nil {
			return nil, err
		}
	}
	// Compound octet string
	if compound.IsCompound && compound.Tag == 4 {
		if _, err = asn1.Unmarshal(compound.Bytes, &content); err != nil {
			return nil, err
		}
	} else {
		// assuming this is tag 04
		content = compound.Bytes
	}
	return &PKCS7{
		Content:      content,
		Certificates: certs,
		CRLs:         sd.CRLs,
		Signers:      sd.SignerInfos,
		ContentType:  sd.ContentInfo.ContentType,
		raw:          sd}, nil
}

// verifyCertChain takes an end-entity certs, a list of potential intermediates and a
// truststore, and built all potential chains between the EE and a trusted root.
//
// When verifying chains that may have expired, currentTime can be set to a past date
// to allow the verification to pass. If unset, currentTime is set to the current UTC time.
func verifyCertChain(ee *smx509.Certificate, certs []*smx509.Certificate, truststore *smx509.CertPool, currentTime time.Time) (chains [][]*smx509.Certificate, err error) {
	intermediates := smx509.NewCertPool()
	for _, intermediate := range certs {
		intermediates.AddCert(intermediate)
	}
	verifyOptions := smx509.VerifyOptions{
		Roots:         truststore,
		Intermediates: intermediates,
		KeyUsages:     []smx509.ExtKeyUsage{smx509.ExtKeyUsageAny},
		CurrentTime:   currentTime,
	}
	chains, err = ee.Verify(verifyOptions)
	if err != nil {
		return chains, fmt.Errorf("pkcs7: failed to verify certificate chain: %v", err)
	}
	return
}

// MessageDigestMismatchError is returned when the signer data digest does not
// match the computed digest for the contained content
type MessageDigestMismatchError struct {
	ExpectedDigest []byte
	ActualDigest   []byte
}

func (err *MessageDigestMismatchError) Error() string {
	return fmt.Sprintf("pkcs7: Message digest mismatch\n\tExpected: %X\n\tActual  : %X", err.ExpectedDigest, err.ActualDigest)
}

// matchDigestAlgorithm rejects a signer info whose fixed-hash signature
// identifier contradicts its digest algorithm. CMS requires both to name the
// same hash: when only the digest algorithm decides how to verify, a message
// that declares a strong signature identifier can still be checked with the
// weaker hash it actually names.
func matchDigestAlgorithm(digest pkix.AlgorithmIdentifier, want asn1.ObjectIdentifier) error {
	if digest.Algorithm.Equal(want) {
		return nil
	}
	return fmt.Errorf("pkcs7: digest algorithm %q contradicts the signature algorithm that requires %q",
		digest.Algorithm.String(), want.String())
}

func getSignatureAlgorithm(digestEncryption, digest pkix.AlgorithmIdentifier) (smx509.SignatureAlgorithm, error) {
	switch {
	case digestEncryption.Algorithm.Equal(OIDDigestAlgorithmECDSASHA1):
		return smx509.ECDSAWithSHA1, nil
	case digestEncryption.Algorithm.Equal(OIDDigestAlgorithmECDSASHA256):
		return smx509.ECDSAWithSHA256, nil
	case digestEncryption.Algorithm.Equal(OIDDigestAlgorithmECDSASHA384):
		return smx509.ECDSAWithSHA384, nil
	case digestEncryption.Algorithm.Equal(OIDDigestAlgorithmECDSASHA512):
		return smx509.ECDSAWithSHA512, nil
	case digestEncryption.Algorithm.Equal(OIDEncryptionAlgorithmRSA):
		// rsaEncryption names no hash, so the digest algorithm selects the RSA
		// signature scheme used to check the signature.
		switch {
		case digest.Algorithm.Equal(OIDDigestAlgorithmSHA1):
			return smx509.SHA1WithRSA, nil
		case digest.Algorithm.Equal(OIDDigestAlgorithmSHA256):
			return smx509.SHA256WithRSA, nil
		case digest.Algorithm.Equal(OIDDigestAlgorithmSHA384):
			return smx509.SHA384WithRSA, nil
		case digest.Algorithm.Equal(OIDDigestAlgorithmSHA512):
			return smx509.SHA512WithRSA, nil
		default:
			return -1, fmt.Errorf("pkcs7: unsupported digest %q for encryption algorithm %q",
				digest.Algorithm.String(), digestEncryption.Algorithm.String())
		}
	case digestEncryption.Algorithm.Equal(OIDEncryptionAlgorithmRSASHA1):
		if err := matchDigestAlgorithm(digest, OIDDigestAlgorithmSHA1); err != nil {
			return -1, err
		}
		return smx509.SHA1WithRSA, nil
	case digestEncryption.Algorithm.Equal(OIDEncryptionAlgorithmRSASHA256):
		if err := matchDigestAlgorithm(digest, OIDDigestAlgorithmSHA256); err != nil {
			return -1, err
		}
		return smx509.SHA256WithRSA, nil
	case digestEncryption.Algorithm.Equal(OIDEncryptionAlgorithmRSASHA384):
		if err := matchDigestAlgorithm(digest, OIDDigestAlgorithmSHA384); err != nil {
			return -1, err
		}
		return smx509.SHA384WithRSA, nil
	case digestEncryption.Algorithm.Equal(OIDEncryptionAlgorithmRSASHA512):
		if err := matchDigestAlgorithm(digest, OIDDigestAlgorithmSHA512); err != nil {
			return -1, err
		}
		return smx509.SHA512WithRSA, nil
	case digestEncryption.Algorithm.Equal(OIDDigestAlgorithmDSA),
		digestEncryption.Algorithm.Equal(OIDDigestAlgorithmDSASHA1):
		switch {
		case digest.Algorithm.Equal(OIDDigestAlgorithmSHA1):
			return smx509.DSAWithSHA1, nil
		case digest.Algorithm.Equal(OIDDigestAlgorithmSHA256):
			return smx509.DSAWithSHA256, nil
		default:
			return -1, fmt.Errorf("pkcs7: unsupported digest %q for encryption algorithm %q",
				digest.Algorithm.String(), digestEncryption.Algorithm.String())
		}
	case digestEncryption.Algorithm.Equal(OIDEncryptionAlgorithmECDSAP256),
		digestEncryption.Algorithm.Equal(OIDEncryptionAlgorithmECDSAP384),
		digestEncryption.Algorithm.Equal(OIDEncryptionAlgorithmECDSAP521):
		switch {
		case digest.Algorithm.Equal(OIDDigestAlgorithmSHA1):
			return smx509.ECDSAWithSHA1, nil
		case digest.Algorithm.Equal(OIDDigestAlgorithmSHA256):
			return smx509.ECDSAWithSHA256, nil
		case digest.Algorithm.Equal(OIDDigestAlgorithmSHA384):
			return smx509.ECDSAWithSHA384, nil
		case digest.Algorithm.Equal(OIDDigestAlgorithmSHA512):
			return smx509.ECDSAWithSHA512, nil
		default:
			return -1, fmt.Errorf("pkcs7: unsupported digest %q for encryption algorithm %q",
				digest.Algorithm.String(), digestEncryption.Algorithm.String())
		}
	case digestEncryption.Algorithm.Equal(OIDDigestEncryptionAlgorithmSM2):
		return smx509.SM2WithSM3, nil
	case digestEncryption.Algorithm.Equal(OIDSignatureMLDSA44):
		return smx509.MLDSA44, nil
	case digestEncryption.Algorithm.Equal(OIDSignatureMLDSA65):
		return smx509.MLDSA65, nil
	case digestEncryption.Algorithm.Equal(OIDSignatureMLDSA87):
		return smx509.MLDSA87, nil
	case digestEncryption.Algorithm.Equal(OIDSignatureSLHDSASHA2128s):
		return smx509.SLHDSASHA2128s, nil
	case digestEncryption.Algorithm.Equal(OIDSignatureSLHDSASHA2128f):
		return smx509.SLHDSASHA2128f, nil
	case digestEncryption.Algorithm.Equal(OIDSignatureSLHDSASHA2192s):
		return smx509.SLHDSASHA2192s, nil
	case digestEncryption.Algorithm.Equal(OIDSignatureSLHDSASHA2192f):
		return smx509.SLHDSASHA2192f, nil
	case digestEncryption.Algorithm.Equal(OIDSignatureSLHDSASHA2256s):
		return smx509.SLHDSASHA2256s, nil
	case digestEncryption.Algorithm.Equal(OIDSignatureSLHDSASHA2256f):
		return smx509.SLHDSASHA2256f, nil
	case digestEncryption.Algorithm.Equal(OIDSignatureSLHDSASHAKE128s):
		return smx509.SLHDSASHAKE128s, nil
	case digestEncryption.Algorithm.Equal(OIDSignatureSLHDSASHAKE128f):
		return smx509.SLHDSASHAKE128f, nil
	case digestEncryption.Algorithm.Equal(OIDSignatureSLHDSASHAKE192s):
		return smx509.SLHDSASHAKE192s, nil
	case digestEncryption.Algorithm.Equal(OIDSignatureSLHDSASHAKE192f):
		return smx509.SLHDSASHAKE192f, nil
	case digestEncryption.Algorithm.Equal(OIDSignatureSLHDSASHAKE256s):
		return smx509.SLHDSASHAKE256s, nil
	case digestEncryption.Algorithm.Equal(OIDSignatureSLHDSASHAKE256f):
		return smx509.SLHDSASHAKE256f, nil
	default:
		return -1, fmt.Errorf("pkcs7: unsupported algorithm %q",
			digestEncryption.Algorithm.String())
	}
}

func getCertFromCertsByIssuerAndSerial(certs []*smx509.Certificate, ias issuerAndSerial) *smx509.Certificate {
	for _, cert := range certs {
		if isCertMatchForIssuerAndSerial(cert, ias) {
			return cert
		}
	}
	return nil
}

// isDataContentType reports whether ct is id-data, the only content type for
// which a signer may omit the content-type signed attribute. The SM2 variant
// of id-data is accepted as well.
func isDataContentType(ct asn1.ObjectIdentifier) bool {
	return ct.Equal(OIDData) || ct.Equal(SM2OIDData)
}

// errAttributeNotFound reports that the requested attribute type is absent.
var errAttributeNotFound = errors.New("pkcs7: attribute type not in attributes")

func unmarshalAttribute(attrs []attribute, attributeType asn1.ObjectIdentifier, out any) error {
	found := false
	for _, attr := range attrs {
		if !attr.Type.Equal(attributeType) {
			continue
		}
		if found {
			return fmt.Errorf("pkcs7: duplicate attribute %v", attributeType)
		}
		found = true
		rest, err := asn1.Unmarshal(attr.Value.Bytes, out)
		if err != nil {
			return err
		}
		if len(rest) > 0 {
			// These attributes hold exactly one value, so a SET with a second
			// element leaves the choice of value to whoever reads it.
			return fmt.Errorf("pkcs7: attribute %v has more than one value", attributeType)
		}
	}
	if !found {
		return errAttributeNotFound
	}
	return nil
}
