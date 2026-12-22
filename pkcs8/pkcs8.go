// Package pkcs8 implements functions to parse and convert private keys in PKCS#8 format with ShangMi(SM) support, as defined in RFC5208 and RFC5958.
//
// Encrypted private keys may use PBES2 (including SM PBES2) or legacy PBES1.
// Unencrypted keys and key-specific encodings are handled by package smx509,
// which supports RSA, ECDSA, Ed25519, X25519, SM2, SM9, ML-DSA, ML-KEM and SLH-DSA keys.
// PBES, KDF and cipher configuration lives in package pkcs; the aliases and variables
// below are kept for compatibility with earlier versions of this package.
//
// An empty or nil password means "unencrypted": ParsePrivateKey parses DER as an
// unencrypted PrivateKeyInfo and MarshalPrivateKey emits an unencrypted PrivateKeyInfo.
package pkcs8

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"

	"github.com/emmansun/gmsm/pkcs"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/sm9"
	"github.com/emmansun/gmsm/smx509"
)

// Opts is an alias for [pkcs.PBES2Opts], kept for compatibility.
type Opts = pkcs.PBES2Opts

// PBKDF2Opts is an alias for [pkcs.PBKDF2Opts], kept for compatibility.
type PBKDF2Opts = pkcs.PBKDF2Opts

// ScryptOpts is an alias for [pkcs.ScryptOpts], kept for compatibility.
type ScryptOpts = pkcs.ScryptOpts

// DefaultOpts and the hash constants below are compatibility re-exports from package pkcs.
//
// DefaultOpts initially points to the same [pkcs.PBES2Opts] value as pkcs.DefaultOpts.
// Mutating it affects both packages, and reassigning either variable only affects its own
// package; neither form is safe for concurrent use. Prefer passing an explicit
// [pkcs.PBESEncrypter] to MarshalPrivateKey instead of changing DefaultOpts at runtime.
var (
	DefaultOpts = pkcs.DefaultOpts
	SM3         = pkcs.SM3
	SHA1        = pkcs.SHA1
	SHA224      = pkcs.SHA224
	SHA256      = pkcs.SHA256
	SHA384      = pkcs.SHA384
	SHA512      = pkcs.SHA512
	SHA512_224  = pkcs.SHA512_224
	SHA512_256  = pkcs.SHA512_256
)

// for encrypted private-key information
type encryptedPrivateKeyInfo struct {
	EncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedData       []byte
}

var (
	// ErrUnsupportedPBES is returned when the encryption algorithm is neither PBES1 nor PBES2.
	ErrUnsupportedPBES = errors.New("pkcs8: only part of PBES1/PBES2 supported")
	// ErrUnexpectedKeyType is returned by the typed parsers when the parsed key has a different type.
	ErrUnexpectedKeyType = errors.New("pkcs8: unexpected key type")
	// ErrPEMNotSupported is returned when an encrypted private key is supplied in PEM form instead of DER.
	ErrPEMNotSupported = errors.New("pkcs8: this method just supports DER-encoded key")
	// ErrInvalidEncryptedPrivateKey is returned when the input cannot be decoded as an
	// EncryptedPrivateKeyInfo. Its text is kept for compatibility with earlier releases.
	ErrInvalidEncryptedPrivateKey = errors.New("pkcs8: only PKCS #5 v2.0 supported")
	// ErrInvalidPBES2Parameters is returned when the PBES2 parameters are malformed or trailing data follows them.
	ErrInvalidPBES2Parameters = errors.New("pkcs8: invalid PBES2 parameters")
	// ErrTrailingData is returned when bytes follow the EncryptedPrivateKeyInfo structure.
	ErrTrailingData = errors.New("pkcs8: trailing data after encrypted private key")
	// ErrTooManyPasswords is returned when more than one password argument is provided.
	ErrTooManyPasswords = errors.New("pkcs8: at most one password argument is accepted")

	errNilEncryptionAlgorithm = errors.New("pkcs8: encrypter returned a nil algorithm identifier")
)

// ParsePrivateKey parses a DER-encoded PKCS#8 private key.
//
// If password is nil or empty, der is parsed as an unencrypted PrivateKeyInfo and the
// returned kdfParams is nil. Otherwise der is decrypted as an EncryptedPrivateKeyInfo:
// the returned kdfParams describes the KDF parameters used for decryption and is nil
// for PBES1 keys. Trailing data after the EncryptedPrivateKeyInfo structure is rejected.
func ParsePrivateKey(der []byte, password []byte) (any, pkcs.KDFParameters, error) {
	// No password provided, assume the private key is unencrypted
	if len(password) == 0 {
		privateKey, err := smx509.ParsePKCS8PrivateKey(der)
		return privateKey, nil, err
	}

	privKey, err := parseEncryptedPrivateKeyInfo(der)
	if err != nil {
		return nil, nil, err
	}
	decryptedKey, kdfParams, err := decryptPrivateKey(privKey, password)
	if err != nil {
		return nil, nil, err
	}
	defer clear(decryptedKey)

	key, err := smx509.ParsePKCS8PrivateKey(decryptedKey)
	if err != nil {
		return nil, nil, err
	}
	return key, kdfParams, nil
}

func parseEncryptedPrivateKeyInfo(der []byte) (*encryptedPrivateKeyInfo, error) {
	var privKey encryptedPrivateKeyInfo
	rest, err := asn1.Unmarshal(der, &privKey)
	if err != nil {
		if block, _ := pem.Decode(der); block != nil {
			return nil, ErrPEMNotSupported
		}
		return nil, ErrInvalidEncryptedPrivateKey
	}
	if len(rest) != 0 {
		return nil, ErrTrailingData
	}
	return &privKey, nil
}

func decryptPrivateKey(privKey *encryptedPrivateKeyInfo, password []byte) ([]byte, pkcs.KDFParameters, error) {
	switch {
	case pkcs.IsPBES2(privKey.EncryptionAlgorithm) || pkcs.IsSMPBES(privKey.EncryptionAlgorithm):
		var params pkcs.PBES2Params
		rest, err := asn1.Unmarshal(privKey.EncryptionAlgorithm.Parameters.FullBytes, &params)
		if err != nil || len(rest) != 0 {
			return nil, nil, ErrInvalidPBES2Parameters
		}
		return params.Decrypt(password, privKey.EncryptedData)
	case pkcs.IsPBES1(privKey.EncryptionAlgorithm):
		pbes1 := &pkcs.PBES1{Algorithm: privKey.EncryptionAlgorithm}
		return pbes1.Decrypt(password, privKey.EncryptedData)
	default:
		return nil, nil, ErrUnsupportedPBES
	}
}

// MarshalPrivateKey encodes a private key into DER-encoded PKCS#8 with the given options.
//
// If password is nil or empty, the result is an unencrypted PrivateKeyInfo and encrypter
// is ignored. Otherwise the key is encrypted with encrypter, or with DefaultOpts when
// encrypter is nil.
func MarshalPrivateKey(priv any, password []byte, encrypter pkcs.PBESEncrypter) ([]byte, error) {
	if len(password) == 0 {
		return smx509.MarshalPKCS8PrivateKey(priv)
	}

	if encrypter == nil {
		encrypter = DefaultOpts
	}

	// Convert private key into PKCS8 format
	pkey, err := smx509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	defer clear(pkey)

	encryptionAlgorithm, encryptedKey, err := encrypter.Encrypt(rand.Reader, password, pkey)
	if err != nil {
		return nil, err
	}
	if encryptionAlgorithm == nil {
		return nil, errNilEncryptionAlgorithm
	}

	encryptedPkey := encryptedPrivateKeyInfo{
		EncryptionAlgorithm: *encryptionAlgorithm,
		EncryptedData:       encryptedKey,
	}

	return asn1.Marshal(encryptedPkey)
}

func passwordArgument(v [][]byte) ([]byte, error) {
	switch len(v) {
	case 0:
		return nil, nil
	case 1:
		return v[0], nil
	default:
		return nil, ErrTooManyPasswords
	}
}

// ParsePKCS8PrivateKey parses encrypted/unencrypted private keys in PKCS#8 format.
// To parse encrypted private keys, at most one password of []byte type should be provided
// as the second parameter. A nil or empty password parses an unencrypted PrivateKeyInfo.
// It returns ErrTooManyPasswords if more than one password is provided.
func ParsePKCS8PrivateKey(der []byte, v ...[]byte) (any, error) {
	password, err := passwordArgument(v)
	if err != nil {
		return nil, err
	}
	privateKey, _, err := ParsePrivateKey(der, password)
	return privateKey, err
}

func parseTypedKey[T any](der []byte, v ...[]byte) (T, error) {
	var zero T
	key, err := ParsePKCS8PrivateKey(der, v...)
	if err != nil {
		return zero, err
	}
	typedKey, ok := key.(T)
	if !ok {
		return zero, ErrUnexpectedKeyType
	}
	return typedKey, nil
}

// ParsePKCS8PrivateKeyRSA parses encrypted/unencrypted private keys in PKCS#8 format.
// To parse encrypted private keys, at most one password of []byte type should be provided
// as the second parameter.
func ParsePKCS8PrivateKeyRSA(der []byte, v ...[]byte) (*rsa.PrivateKey, error) {
	return parseTypedKey[*rsa.PrivateKey](der, v...)
}

// ParsePKCS8PrivateKeyECDSA parses encrypted/unencrypted private keys in PKCS#8 format.
// To parse encrypted private keys, at most one password of []byte type should be provided
// as the second parameter.
func ParsePKCS8PrivateKeyECDSA(der []byte, v ...[]byte) (*ecdsa.PrivateKey, error) {
	return parseTypedKey[*ecdsa.PrivateKey](der, v...)
}

// ParsePKCS8PrivateKeySM2 parses encrypted/unencrypted SM2 private key in PKCS#8 format.
// To parse encrypted private keys, at most one password of []byte type should be provided
// as the second parameter.
func ParsePKCS8PrivateKeySM2(der []byte, v ...[]byte) (*sm2.PrivateKey, error) {
	return parseTypedKey[*sm2.PrivateKey](der, v...)
}

// ParseSM9SignMasterPrivateKey parses encrypted/unencrypted SM9 sign master private key in PKCS#8 format.
// To parse encrypted private keys, at most one password of []byte type should be provided
// as the second parameter.
func ParseSM9SignMasterPrivateKey(der []byte, v ...[]byte) (*sm9.SignMasterPrivateKey, error) {
	return parseTypedKey[*sm9.SignMasterPrivateKey](der, v...)
}

// ParseSM9SignPrivateKey parses encrypted/unencrypted SM9 sign private key in PKCS#8 format.
// To parse encrypted private keys, at most one password of []byte type should be provided
// as the second parameter.
func ParseSM9SignPrivateKey(der []byte, v ...[]byte) (*sm9.SignPrivateKey, error) {
	return parseTypedKey[*sm9.SignPrivateKey](der, v...)
}

// ParseSM9EncryptMasterPrivateKey parses encrypted/unencrypted SM9 encrypt master private key in PKCS#8 format.
// To parse encrypted private keys, at most one password of []byte type should be provided
// as the second parameter.
func ParseSM9EncryptMasterPrivateKey(der []byte, v ...[]byte) (*sm9.EncryptMasterPrivateKey, error) {
	return parseTypedKey[*sm9.EncryptMasterPrivateKey](der, v...)
}

// ParseSM9EncryptPrivateKey parses encrypted/unencrypted SM9 encrypt private key in PKCS#8 format.
// To parse encrypted private keys, at most one password of []byte type should be provided
// as the second parameter.
func ParseSM9EncryptPrivateKey(der []byte, v ...[]byte) (*sm9.EncryptPrivateKey, error) {
	return parseTypedKey[*sm9.EncryptPrivateKey](der, v...)
}

// ConvertPrivateKeyToPKCS8 converts the private key into DER-encoded PKCS#8 format.
// To encrypt the private key, at most one password of []byte type should be provided
// as the second parameter. A nil or empty password produces an unencrypted PrivateKeyInfo.
// It returns ErrTooManyPasswords if more than one password is provided.
func ConvertPrivateKeyToPKCS8(priv any, v ...[]byte) ([]byte, error) {
	password, err := passwordArgument(v)
	if err != nil {
		return nil, err
	}
	return MarshalPrivateKey(priv, password, nil)
}
